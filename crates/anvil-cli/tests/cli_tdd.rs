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

    // A source-less task with multiple required commands exercises digest parity.
    let verify_cmd_1 = "printf 'cli-e2e-ok-1'";
    let verify_cmd_2 = "printf 'cli-e2e-ok-2'";
    seed_sourceless_task(&state_dir, &[verify_cmd_1, verify_cmd_2]);

    // A manually created PRD and task have no managed source.
    let (ok, packet) = run_json(&state_dir, &["packet", "T001"]);
    assert!(ok, "{packet}");
    assert_eq!(packet["data"]["packet"]["packet_context_bytes"], 0);
    assert_eq!(
        packet["data"]["packet"]["required_proofs"][1]["command"],
        verify_cmd_2
    );

    // Claim and submit without a separate progress step.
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

    // Replay must reproduce the entire lifecycle, including the signed decision.
    let expected_count = fs::read_to_string(state_dir.join("events.jsonl"))
        .unwrap()
        .lines()
        .count();
    for suffix in ["", "-wal", "-shm"] {
        let p = state_dir.join(format!("state.db{suffix}"));
        if p.exists() {
            fs::remove_file(p).unwrap();
        }
    }
    let (ok, replay_json) = run_json(&state_dir, &["doctor", "--repair", "--yes"]);
    assert!(ok, "doctor --repair failed: {replay_json}");
    assert_eq!(replay_json["data"]["events_replayed"], expected_count);

    let (ok, task_json) = run_json(&state_dir, &["show", "T001"]);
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

// Source-less and cross-PRD records cannot be expressed by a single parsed PRD.
fn seed_ready_task(
    store: &anvil_store::Store,
    prd_id: &str,
    id: &str,
    checks: &[&str],
    dependencies: &[&str],
) {
    use anvil_core::{ActorId, PrdId, TaskId, TaskStatus, Timestamp, VerificationContract};
    let task_id = TaskId::new(id).unwrap();
    let actor = ActorId::new("lead").unwrap();
    store
        .create_task(
            anvil_store::CreateTaskInput {
                task_id: task_id.clone(),
                prd_id: PrdId::new(prd_id).unwrap(),
                title: "Submit work".to_owned(),
                acceptance_criteria: vec!["All checks pass".to_owned()],
                conflict_files: vec![],
                conflict_groups: vec![],
                depends_on: dependencies
                    .iter()
                    .map(|id| TaskId::new(*id).unwrap())
                    .collect(),
                verification_contract: VerificationContract {
                    required_commands: checks.iter().map(|check| check.to_string()).collect(),
                    require_independent_verification: true,
                    ..VerificationContract::default()
                },
            },
            actor.clone(),
            Timestamp::now(),
        )
        .unwrap();
    for status in [TaskStatus::Reviewed, TaskStatus::Ready] {
        store
            .transition_task(&task_id, status, None, actor.clone(), Timestamp::now())
            .unwrap();
    }
}

fn seed_sourceless_task(state: &Path, checks: &[&str]) {
    use anvil_core::{ActorId, PrdId, Timestamp, sha256_hex};
    let store = anvil_store::Store::open(state).unwrap();
    store
        .create_prd(
            PrdId::new("PRD-001").unwrap(),
            "Submission",
            sha256_hex(b"Submission"),
            ActorId::new("lead").unwrap(),
            Timestamp::now(),
        )
        .unwrap();
    let (ok, reply) = run_json(state, &["prd", "approve", "--id", "PRD-001"]);
    assert!(ok, "{reply}");
    seed_ready_task(&store, "PRD-001", "T001", checks, &[]);
}

fn plan_source(repo: &Path, home: &str, slug: &str, source: &str, qualify: bool) {
    let file = format!("{slug}.md");
    fs::write(repo.join(&file), source).unwrap();
    for args in [
        &["prd", "parse", "--file", &file][..],
        &["prd", "approve"],
        if qualify {
            &["plan", "--qualify"]
        } else {
            &["plan"]
        },
    ] {
        let command = [&["--actor", "lead", "--json", "--prd", slug][..], args].concat();
        let (ok, data, _, err) = run_cli_with_env(Some(repo), &[("HOME", home)], &command);
        assert!(ok, "{command:?} {data} {err}");
    }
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

    let source = sample_prd_markdown("Default");
    plan_source(
        &repo,
        home,
        "default",
        source.split("### T002").next().unwrap(),
        true,
    );
    plan_source(
        &repo,
        home,
        "feature-x",
        &sample_prd_markdown("Feature X").replace("src/core.rs", "src/x.rs"),
        true,
    );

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
    {
        let (ok, result, _, _) = run_cli_with_env(
            None,
            &[("HOME", home)],
            &["--cwd", repo_s, "--json", "proof", "export", "T001"],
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
        &["prd", "approve"],
        &["plan"],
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
fn gap_surface_12_claim_and_release_return_the_holder_and_a_runnable_remedy() {
    let temp = claimed_project();
    let repo = temp.path();
    for (args, kind) in [
        (["claim", "T001"], RefusalKind::ClaimConflict),
        (["release", "CLM-A"], RefusalKind::ClaimNotHolder),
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
        for command in [&submit[..], &["release", "CLM-A"]] {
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
    for args in [
        &["submit", "T001", "--cmd", "printf 'core-ok'"][..],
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
    let stale = run(&["release", "CLM-A", "--session-id", "original"], false);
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
fn work_only_revives_an_expired_lease_for_the_same_holder_generation_and_session() {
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
    let resume = |actor: &str, generation: u64, session: &str| {
        store.resume_for_work(anvil_store::RenewClaimInput {
            claim_id: claim_id.clone(),
            actor: ActorId::new(actor).unwrap(),
            expected_generation: Some(generation),
            session_id: Some(session.to_owned()),
            lease_ttl_secs: 600,
            now: Timestamp::now(),
        })
    };
    assert!(resume("worker-b", 1, "test-worker").is_err());
    assert!(resume("worker-a", 2, "test-worker").is_err());
    assert!(resume("worker-a", 1, "wrong-worker").is_err());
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
    ] {
        lease_command(repo, "worker-a", args, false);
        assert_eq!(store.canonical_snapshot().unwrap(), before, "{args:?}");
    }
    resume("worker-a", 1, "test-worker").unwrap();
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
            for identity in [
                &["--session-id", "unrelated"][..],
                &["--session-id", "original", "--claim", "CLM-B"],
            ] {
                let rejected = lease_command(
                    repo,
                    "worker-a",
                    &[&["submit", "T001", "--cmd", ""][..], identity].concat(),
                    false,
                );
                assert_eq!(
                    rejected["error"]["code"],
                    RefusalKind::MissingEvidence.code(),
                    "{rejected}"
                );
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
    plan_source(
        repo,
        repo.to_str().unwrap(),
        "other",
        &sample_prd_markdown("Other"),
        true,
    );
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
        &["prd", "approve", "--id", prd],
        &["plan", "--prd", prd],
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
    let stale = lease_command(
        repo,
        "worker-a",
        &["submit", "T001", "--cmd", "mkdir stale-command-ran"],
        false,
    );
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
        &["release", "CLM-A"][..],
        &["claim", "T001"],
        &["claim", "T001", "--claim-id", "CLM-A"],
        &["claim", "T001", "--acknowledge-release", "CLM-A"],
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
        &["--actor", "worker-a", "release", "CLM-A"],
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
    let source = sample_prd_markdown("Default")
        .replace("**Dependencies:** T001", "")
        .replace("src/core.rs", "src/shared.rs")
        .replace("src/cli.rs", "src/shared.rs");
    plan_source(&repo, home, "default", &source, false);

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
            "--cwd", repo_s, "--json", "--actor", "worker-b", "claim", "T002",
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
    let help = offline(&["prd", "template", "--help"]);
    for flag in ["--profile", "--title", "--output", "--force"] {
        assert!(help.contains(flag), "{help}");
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
fn cli_rich_prd_show_never_substitutes_the_checkout_default_for_a_named_prd() {
    let temp = rich_prd_checkout();
    let repo = temp.path().join("repo");
    let default = sample_prd_markdown("Default");
    let release = sample_prd_markdown("Release");
    fs::write(repo.join("prd.md"), &default).unwrap();
    fs::write(repo.join("release.md"), &release).unwrap();
    run_rich_prd(&temp, &["prd", "parse", "--json"]);
    let assess = [
        "prd",
        "show",
        "--id",
        "default",
        "--profile",
        "rich",
        "--json",
    ];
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
        let (shown, _) = run_rich_prd(&temp, &["prd", "show", option, "v4", "--json"]);
        assert_eq!(shown["source_sha256"], parsed["source_sha256"]);
        assert_eq!(shown.get("readiness"), Some(&Value::Null));
        assert_eq!(shown.get("open_decisions"), Some(&Value::Null));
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
    let rich = ["prd", "show", "--profile", "rich"];
    let assessment = data(&rich);
    assert_eq!(assessment["source_sha256"], first["source_sha256"]);
    assert_eq!(assessment, data(&rich));
    assert_eq!(assessment["readiness"]["advisory_only"], true);
    let report = &assessment["readiness"];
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
    let standard = data(&["prd", "show"]);
    assert_eq!(standard, data(&["prd", "show", "--profile", "standard"]));
    assert_eq!(standard["readiness"]["profile"], "standard");
    let lean = data(&["prd", "show", "--profile", "lean"]);
    assert_eq!(lean["readiness"]["profile"], "lean");
    for result in [standard, lean] {
        assert!(!result.to_string().contains("BR-RICH-"));
    }
    let (ok, error, _, _) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home.to_str().unwrap())],
        &["prd", "show", "--profile", "release", "--json"],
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
    assert_eq!(data(&rich)["readiness"]["findings"], serde_json::json!([]));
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
fn cli_full_surface_prd_parse_plan_next_packet_preflight_snapshot_and_proof() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();

    let prd_file = repo.join("prd.md");
    fs::write(&prd_file, sample_prd_markdown("Full Surface")).unwrap();

    // Initialize, parse, inspect and approve the current PRD.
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
            "--cwd", repo_s, "--json", "--actor", "lead", "prd", "approve",
        ],
    );
    assert!(ok);

    // Plan and inspect the ready queue in compact and full modes.
    let (ok, plan_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "--actor", "lead", "plan"],
    );
    assert!(ok, "plan failed: {plan_json} / {err}");
    assert_eq!(plan_json["data"]["created_count"], 2);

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

    // Packet, evidence preflight and snapshot recovery.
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
    let manifest = anvil_store::verify_snapshot_backup(&backup_dir).unwrap();
    assert_eq!(
        snap_json["data"]["manifest"],
        serde_json::to_value(manifest).unwrap()
    );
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
fn cli_delegated_approval_requires_three_independent_receipts() {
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

    let source = sample_prd_markdown("Campaign").replace("printf 'core-ok'", "printf 'wave-ok'");
    plan_source(&repo, home, "default", &source, false);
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

    // Claim, submit and verify under the delegated policy.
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
    // Close the remaining work without accepting it.
    let (ok, closed, _, err) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home)],
        &[
            "--json",
            "apply",
            "T002",
            "--supersede",
            "--rationale",
            "Replaced by follow-up",
        ],
    );
    assert!(ok, "{closed} {err}");
    assert_eq!(closed["data"]["closed"].as_array().unwrap().len(), 1);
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
        "next",
        "show",
        "list",
        "add",
        "claim",
        "release",
        "packet",
        "evidence-preflight",
        "submit",
        "verify",
        "apply",
        "snapshot",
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

    plan_source(
        &repo,
        home,
        "default",
        &sample_prd_markdown("Anti-gaming test").replace("printf 'core-ok'", "printf 'real-pass'"),
        false,
    );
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
        &["prd", "approve"][..],
        &["plan"][..],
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

    // Every non-completion category MUST fail closed, leave task in `claimed`,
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
            show_json["data"]["status"], "claimed",
            "task must remain claimed after '{cat}' submit: {show_json}"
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
        &["prd", "approve"][..],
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
fn cli_linked_worktree_artifact_assertions_use_checkout_root() {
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

Verify linked worktree artifact assertions evaluate against active checkout_root.

## Goals

- Evaluate assertions against the active linked worktree.

## Non-Goals

- None.

## Assumptions

### A001: Linked worktrees hold in-flight artifacts.

**Rationale:** Agents build inside linked worktrees before merging.

**Requirements:** R001

## Requirements

- R001: Evaluate artifact assertions against the active checkout root.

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
        &["prd", "approve"][..],
        &["plan"][..],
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
fn gap_new_17_v03_checkpoint_fixture_recovery_and_strict_schema_rejection() {
    use anvil_core::{
        ActorId, EventId, EvidenceGatePolicy, PrdId, PrdRequirementRecord, ProjectId, Timestamp,
        sha256_hex,
    };
    use anvil_store::{
        SNAPSHOT_DB_FILENAME, SNAPSHOT_EVENTS_FILENAME, SNAPSHOT_MANIFEST_FILENAME, Store,
    };
    use serde::Deserialize;
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    // Strict pre-rich v0.3 event schema: explicitly forbids `rich_context` and
    // `rich_reference_bindings` via `deny_unknown_fields`, matching v0.3 binary behavior.
    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct StrictV03Event {
        id: EventId,
        seq: u64,
        #[serde(default)]
        parent_id: Option<EventId>,
        timestamp: Timestamp,
        actor: ActorId,
        payload: StrictV03EventPayload,
    }

    #[derive(Debug, Deserialize)]
    #[serde(
        tag = "action",
        content = "data",
        rename_all = "snake_case",
        deny_unknown_fields
    )]
    #[allow(dead_code)]
    enum StrictV03EventPayload {
        ProjectInitialized(StrictV03ProjectInitialized),
        PrdParsed(StrictV03PrdParsed),
        PrdRevised(StrictV03PrdRevised),
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct StrictV03ProjectInitialized {
        project_id: ProjectId,
        name: String,
        policy: EvidenceGatePolicy,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct StrictV03PrdParsed {
        prd_id: PrdId,
        title: String,
        source_sha256: String,
        material_sha256: String,
        #[serde(default)]
        requirements: Vec<PrdRequirementRecord>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct StrictV03PrdRevised {
        prd_id: PrdId,
        title: String,
        revision: u64,
        source_sha256: String,
        material_sha256: String,
        #[serde(default)]
        requirements: Vec<PrdRequirementRecord>,
    }

    fn parse_strict_v03_events(log: &str) -> Result<Vec<StrictV03Event>, serde_json::Error> {
        log.lines()
            .filter(|line| !line.trim().is_empty())
            .map(serde_json::from_str::<StrictV03Event>)
            .collect()
    }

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

    let fixture_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v03_checkpoint");
    let fixture_events = fs::read_to_string(fixture_dir.join(SNAPSHOT_EVENTS_FILENAME)).unwrap();
    assert!(
        !fixture_events.contains("rich_context"),
        "committed v0.3 fixture must be strictly pre-rich"
    );
    let parsed_v03 = parse_strict_v03_events(&fixture_events)
        .expect("committed v0.3 fixture must deserialize under strict v0.3 schema");
    assert_eq!(parsed_v03.len(), 2);

    let fixture_markdown = fs::read_to_string(fixture_dir.join("PRD-default.md")).unwrap();
    let temp = tempfile::tempdir().unwrap();
    let home = temp.path().join("home");
    let backup_copy = temp.path().join("v03-backup");
    let upgraded_repo = temp.path().join("upgraded-repo");
    let recovery_repo = temp.path().join("recovery-repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&backup_copy).unwrap();
    for file in [
        SNAPSHOT_EVENTS_FILENAME,
        SNAPSHOT_DB_FILENAME,
        SNAPSHOT_MANIFEST_FILENAME,
    ] {
        fs::copy(fixture_dir.join(file), backup_copy.join(file)).unwrap();
    }
    for dir in [&upgraded_repo, &recovery_repo] {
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
    let run = |state: &Path, args: &[&str]| {
        let mut command = vec!["--state-dir", state.to_str().unwrap(), "--json"];
        command.extend_from_slice(args);
        let (ok, result, _, err) = run_cli_command_with_env(
            Command::new(current),
            Some(state.parent().unwrap()),
            &[("HOME", home.to_str().unwrap())],
            &command,
        );
        assert!(ok, "{args:?} failed: {result} / {err}");
        result["data"].clone()
    };

    let manifest = anvil_store::verify_snapshot_backup(&backup_copy).unwrap();
    assert_eq!(
        manifest.events_sha256,
        sha256_hex(fixture_events.as_bytes())
    );

    // 1. Restore the committed v0.3 checkpoint into an upgraded workspace and upgrade it with rich context.
    let upgraded_state = upgraded_repo.join(".anvil-rs");
    let restored_for_upgrade = run(
        &upgraded_state,
        &[
            "snapshot",
            "restore",
            backup_copy.to_str().unwrap(),
            "--target-state-dir",
            upgraded_state.to_str().unwrap(),
        ],
    );
    assert_eq!(restored_for_upgrade["matched_backup_db_snapshot"], true);
    assert_eq!(restored_for_upgrade["state_sha256"], manifest.state_sha256);

    let upgraded_source = upgraded_repo.join("prd.md");
    let rich_markdown = format!(
        "{fixture_markdown}\n## Architecture & Technical Constraints\nKeep writes atomic.\n"
    );
    fs::write(&upgraded_source, &rich_markdown).unwrap();
    let parsed_rich = run(
        &upgraded_state,
        &["prd", "parse", "--file", upgraded_source.to_str().unwrap()],
    );
    assert_eq!(parsed_rich["revision"], 2);
    let upgraded_events = fs::read_to_string(upgraded_state.join("events.jsonl")).unwrap();
    assert!(upgraded_events.contains("rich_context"));
    let upgraded_hashes_before = file_hashes(&upgraded_repo);

    // 2. Restore the pre-rich v0.3 fixture into an isolated recovery workspace without touching upgraded_repo.
    let recovered_state = recovery_repo.join("recovered");
    let report = run(
        &recovered_state,
        &[
            "snapshot",
            "restore",
            backup_copy.to_str().unwrap(),
            "--target-state-dir",
            recovered_state.to_str().unwrap(),
        ],
    );
    assert_eq!(report["matched_backup_db_snapshot"], true);
    assert_eq!(report["state_sha256"], manifest.state_sha256);
    assert_eq!(
        fs::read_to_string(recovered_state.join("events.jsonl")).unwrap(),
        fixture_events
    );
    let doctor_recovered = run(&recovered_state, &["doctor"]);
    let replay_finding = doctor_recovered["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "replay")
        .unwrap();
    assert_eq!(
        replay_finding["detail"]["replayed_state_sha256"],
        manifest.state_sha256
    );
    let recovered_source = recovered_state.join("prds/PRD-default.md");
    fs::create_dir_all(recovered_source.parent().unwrap()).unwrap();
    fs::write(&recovered_source, &fixture_markdown).unwrap();
    let recovered_prd = run(&recovered_state, &["prd", "show"]);
    assert_eq!(
        recovered_prd["lineage"]["current"]["source_sha256"],
        sha256_hex(fixture_markdown.as_bytes())
    );
    assert_eq!(
        Store::open(&recovered_state)
            .unwrap()
            .canonical_snapshot()
            .unwrap()
            .state_sha256,
        manifest.state_sha256
    );
    let recovered_hashes_before = file_hashes(&recovery_repo);

    // 3. Strict v0.3 schema MUST reject upgraded rich events and tampered events without mutating
    // either the recovered workspace or the upgraded workspace.
    let rich_err = parse_strict_v03_events(&upgraded_events).unwrap_err();
    assert!(
        rich_err.to_string().contains("rich_context"),
        "expected strict v0.3 parser to reject unknown rich_context field, got: {rich_err}"
    );
    let tampered_line = fixture_events.lines().last().unwrap().replacen(
        "\"title\":",
        "\"unknown_v04_field\":true,\"title\":",
        1,
    );
    let tampered_err = parse_strict_v03_events(&tampered_line).unwrap_err();
    assert!(
        tampered_err.to_string().contains("unknown_v04_field"),
        "expected strict v0.3 parser to reject tampered unknown field, got: {tampered_err}"
    );

    assert_eq!(file_hashes(&recovery_repo), recovered_hashes_before);
    assert_eq!(file_hashes(&upgraded_repo), upgraded_hashes_before);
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
    let snapshot = |state: &Path| Store::open(state).unwrap().canonical_snapshot().unwrap();
    let digest = |state: &Path| snapshot(state).state_sha256;
    // Only the pinned v0.3 reader exposes its original snapshot document via the CLI.
    let checkpoint_snapshot = |state: &Path| match pinned_reader {
        Some(reader) => checked(reader, state, &["--full", "snapshot", "state"]),
        None => serde_json::to_value(snapshot(state)).unwrap(),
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
    let checkpoint_state = checkpoint_snapshot(&state);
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
    let verified = match pinned_reader {
        Some(reader) => {
            checked(reader, &state, &["snapshot", "verify", backup_path])["manifest"].clone()
        }
        None => {
            serde_json::to_value(anvil_store::verify_snapshot_backup(&backup).unwrap()).unwrap()
        }
    };
    let manifest = &verified;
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
        let error = anvil_store::verify_snapshot_backup(&backup).unwrap_err();
        assert!(error.to_string().contains("original reader"), "{error}");
        let current_state = serde_json::to_value(snapshot(&state)).unwrap();
        assert_eq!(current_state["document"], expected_document);
    }
    let current_digest =
        anvil_core::domain_separated_sha256(anvil_core::DOMAIN_STATE_SNAPSHOT, &expected_document)
            .unwrap();
    assert_eq!(digest(&state), current_digest);
    let replay_sha = |state_dir: &Path| -> Value {
        run(state_dir, &["doctor"])["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["check"] == "replay")
            .unwrap()["detail"]["replayed_state_sha256"]
            .clone()
    };
    assert_eq!(replay_sha(&state), current_digest);
    assert_eq!(events(&state), lean_events);
    let original = run(&state, &["prd", "show"]);

    let rich = format!("{lean}\n## Architecture & Technical Constraints\nKeep writes atomic.\n");
    fs::write(&source, &rich).unwrap();
    assert_eq!(run(&state, &parse)["revision"], 2);
    let upgraded_digest = digest(&state);
    assert_ne!(upgraded_digest, current_digest);
    assert_eq!(replay_sha(&state), upgraded_digest);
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
    assert_eq!(&checkpoint_snapshot(&restored)["state_sha256"], lean_digest);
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
        &["prd", "approve"][..],
        &["plan"][..],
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
        &["prd", "approve"][..],
        &["plan"][..],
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
fn cli_prd_show_tracks_decisions_by_revision_and_prd() {
    let temp = ready_project();
    let repo = temp.path();
    let draft = format!(
        "{}\n## Open Questions\n\n- Which format?\n",
        sample_prd_markdown("Revision")
    );
    let run = |args: &[&str]| lease_command(repo, "lead", args, true)["data"].clone();
    fs::write(repo.join("other.md"), draft).unwrap();
    run(&["--prd", "other", "prd", "parse", "--file", "other.md"]);
    let show = || run(&["--prd", "other", "prd", "show"]);
    assert_eq!(show()["open_decisions"][0]["id"], "OQ001");
    let default = run(&["--prd", "default", "prd", "show"]);
    assert_eq!(default["open_decisions"], serde_json::json!([]));
    fs::write(repo.join("other.md"), sample_prd_markdown("Revision")).unwrap();
    run(&["--prd", "other", "prd", "parse", "--file", "other.md"]);
    assert_eq!(show()["revision"], 2);
    assert_eq!(show()["open_decisions"], serde_json::json!([]));
    assert_eq!(run(&["--prd", "default", "prd", "show"]), default);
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
         - R001: Plan and replay 1,000 tasks deterministically.\n\n\
         ## Acceptance Criteria\n\n\
         - All 1,000 tasks plan in under 1,000 ms.\n\n\
         ## Features\n\n\
         ### F001: Scale Planning\n\n\
         Bulk planning feature.\n\n\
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
fn cli_tdd_batched_plan_ready_1000_tasks_under_1000ms_and_replay_identical() {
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

    let (ok, app_prd, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &[
            "--cwd", repo_s, "--json", "--actor", "lead", "prd", "approve",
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

    // Every task is ready immediately. Replaying reconstructs the same document.
    let store_before = anvil_store::Store::open(&state_dir).unwrap();
    let snapshot = store_before.canonical_snapshot().unwrap();
    assert_eq!(snapshot.document.tasks.len(), 1000);
    assert!(
        snapshot
            .document
            .tasks
            .iter()
            .all(|t| t.status == anvil_core::TaskStatus::Ready)
    );
    let event_count = snapshot.document.status.last_event_seq;
    let live_sha = snapshot.state_sha256;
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
        &["--cwd", repo_s, "--json", "doctor", "--repair", "--yes"],
    );
    assert!(
        ok,
        "1000-task doctor --repair failed: {replay_json} / {err}"
    );
    assert_eq!(replay_json["data"]["state_sha256"], live_sha);
    assert_eq!(replay_json["data"]["events_replayed"], event_count);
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
    let (approval, _) = run_rich_prd(&temp, &["--json", "prd", "approve"]);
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

    // The previous plan must survive a new draft revision unchanged.
    let approve = |prd: &str| {
        let args = ["--json", "--actor", "lead", "--prd", prd, "prd", "approve"];
        let (ok, response, _, err) = run_cli_with_env(Some(&repo), &[("HOME", home)], &args);
        assert!(ok, "{args:?}: {response} / {err}");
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
        &["--cwd", repo_s, "--json", "--actor", "lead", "plan"],
    );
    assert!(
        !ok_rev_unapproved,
        "plan on unapproved PRD must fail atomically: {rev_unapproved_json}"
    );
    for tid in ["T001", "T002"] {
        assert_eq!(
            store
                .get_task(&anvil_core::TaskId::new(tid).unwrap())
                .unwrap()
                .status,
            anvil_core::TaskStatus::Ready,
            "failed plan must leave {tid} unchanged"
        );
    }
    assert!(store.verify_head_parity().is_ok());

    // A missing member aborts the whole batch, preserving the earlier ready task.
    let before = store.canonical_snapshot().unwrap();
    let (ok, refused, _, err) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home)],
        &[
            "--json",
            "apply",
            "T001",
            "T999",
            "--supersede",
            "--rationale",
            "Replaced",
        ],
    );
    assert!(!ok, "{refused} {err}");
    assert_eq!(refused["error"]["code"], "batch_partial_failure");
    assert_eq!(store.canonical_snapshot().unwrap(), before);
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

    let log_before_fault = fs::read(store.events_log_path()).unwrap();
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
    // Under T107 / R008, SQLite validates inside BEGIN IMMEDIATE BEFORE writing events.jsonl,
    // so a mid-batch SQLite fault rolls back cleanly with zero log writes and records a Rejection.
    assert_eq!(
        fs::read(store.events_log_path()).unwrap(),
        log_before_fault,
        "mid-batch SQLite failure must leave events.jsonl untouched (zero partial log writes)"
    );
    assert!(
        store
            .read_audit_log()
            .unwrap()
            .iter()
            .any(|rec| rec.kind == anvil_store::AuditKind::Rejection
                && rec.reason.contains("injected cli plan mid-batch fault")),
        "mid-batch SQLite plan failure must record Rejection in audit.jsonl"
    );

    let (ok_replay, replay_json, _, err) = run_cli_with_env(
        None,
        &[("HOME", home)],
        &["--cwd", repo_s, "--json", "doctor"],
    );
    assert!(
        ok_replay,
        "doctor verification failed: {replay_json} / {err}"
    );
    assert!(
        store
            .list_tasks_for_prd(&anvil_core::PrdId::new("PRD-wave2").unwrap())
            .unwrap()
            .is_empty(),
        "replay after rolled-back plan must preserve zero partial PRD-wave2 tasks"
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
                "--cwd", repo_s, "--json", "--actor", "lead", "--prd", prd_arg, "prd", "approve",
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
    }

    // Helper closure to claim -> submit -> verify a task and assert auto-exported 0600 proof
    let verify_task = |tid: &str, cmd_str: &str| -> (String, String) {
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
    let (t1_ver_ev, t1_ver_path) = verify_task("default:T001", "printf 'core-ok'");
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
    let (_t2_ver_ev, _t2_ver_path) = verify_task("default:T002", "printf 'cli-ok'");
    let (_fx_ver_ev, fx_ver_path) = verify_task("feature-x:T001", "printf 'core-ok'");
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

    assert!(lookup_text(&repo, &["proof", "--help"]).contains("export"));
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
            "--cwd", repo_s, "--json", "--actor", "lead", "prd", "approve",
        ],
        vec!["--cwd", repo_s, "--json", "--actor", "lead", "plan"],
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
fn cli_show_reads_cross_prd_conflicts_and_dependencies_without_writing() {
    let temp = ready_project();
    let repo = temp.path();
    let home = repo.to_str().unwrap();
    plan_source(
        repo,
        home,
        "other",
        &sample_prd_markdown("Other").replace("src/core.rs", "src"),
        true,
    );
    let state = lease_command(repo, "worker", &["status"], true);
    let state_dir = Path::new(state["data"]["state_dir"].as_str().unwrap());
    lease_command(repo, "worker", &["claim", "T001", "--prd", "default"], true);
    let events_before = fs::read(state_dir.join("events.jsonl")).unwrap();
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(state_dir.join("state.lock"))
        .unwrap();
    lock.lock().unwrap();
    let other = lease_command(repo, "lead", &["show", "other:T001"], true);
    let overlaps = other["data"]["overlaps"].as_array().unwrap();
    assert!(
        overlaps
            .iter()
            .any(|row| row["task_id"] == "T001" && row["holder"] == "worker")
    );
    let dependent = lease_command(
        repo,
        "lead",
        &["--full", "--prd", "other", "show", "T002"],
        true,
    );
    assert_eq!(
        dependent["data"]["depends_on"],
        serde_json::json!(["other:T001"])
    );
    for args in [
        &["show", "other:T001"][..],
        &["list"],
        &["prd", "list"],
        &["prd", "show", "--id", "other"],
    ] {
        assert!(!lookup_text(repo, args).is_empty());
    }
    assert_eq!(
        fs::read(state_dir.join("events.jsonl")).unwrap(),
        events_before
    );
}

#[test]
fn cli_tdd_retained_commands_cold_start_and_end_to_end() {
    let temp = tempfile::tempdir().unwrap();
    let home_dir = temp.path().join("home");
    let repo_dir = temp.path().join("v02-parity-repo");
    let uninit_dir = temp.path().join("uninit-cold-start");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();
    fs::create_dir_all(&uninit_dir).unwrap();

    let home = home_dir.to_str().unwrap();
    let repo_s = repo_dir.to_str().unwrap();

    let claim_help = lookup_text(&repo_dir, &["claim", "--help"]);
    for option in [
        "--worktree",
        "--shared-tree",
        "--worktree-path",
        "--base-ref",
    ] {
        assert!(claim_help.contains(option), "{claim_help}");
    }
    let proof_help = lookup_text(&repo_dir, &["proof", "export", "--help"]);
    assert!(
        proof_help.contains("--all") && proof_help.contains("--out-dir"),
        "{proof_help}"
    );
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

    let inspect = |args: &[&str]| {
        let mut command = vec!["--json", "--cwd", repo_s];
        command.extend_from_slice(args);
        let (ok, response, _, err) = run_cli_with_env(None, &[("HOME", home)], &command);
        assert!(ok, "{args:?}: {response} {err}");
        response["data"].clone()
    };
    inspect(&["prd", "parse"]);
    assert_eq!(
        inspect(&["prd", "show"])["open_decisions"][0]["id"],
        "OQ001"
    );
    let revised = default_prd_md
        .replace(
            "Should default cache mode remain read-only?",
            "Default cache mode remains read-only.",
        )
        .replace("## Open Questions", "## Decisions");
    fs::write(prds_dir.join("PRD-default.md"), revised).unwrap();

    for prd_name in ["default", "v2"] {
        for sub in [vec!["prd", "parse"], vec!["prd", "approve"], vec!["plan"]] {
            let mut argv = vec![
                "--cwd", repo_s, "--prd", prd_name, "--json", "--actor", "lead",
            ];
            argv.extend(sub);
            let (ok, j, _, e) = run_cli_with_env(None, &[("HOME", home)], &argv);
            assert!(ok, "command {argv:?} failed: {j} / {e}");
        }
    }

    let store = anvil_store::Store::open(&state_dir).unwrap();
    seed_ready_task(&store, "PRD-v2", "v2:T002", &["printf ok"], &["T001"]);
    let sibling = inspect(&["show", "v2:T001"]);
    assert_eq!(
        sibling["overlaps"][0]["file_paths"][0]["path"],
        "src/shared.py"
    );
    let dependent = inspect(&["show", "v2:T002"]);
    assert_eq!(dependent["depends_on"], serde_json::json!(["T001"]));
    assert_eq!(
        inspect(&["next", "--prd", "v2"])["offered_task_id"],
        "v2:T001"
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

    // Commit a change in the claimed linked checkout.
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
    // Submission must scrub PYTEST_ADDOPTS from the verification environment.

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

    // After approval, the previously blocked cross-PRD dependency can be claimed.
    let followup = inspect(&["claim", "v2:T002", "--actor", "followup"]);
    assert_eq!(followup["claim"]["task_id"], "v2:T002");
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
    success(&["prd", "approve"]);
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
    for (task_id, options, variant, limit) in [
        ("T001", &[][..], "lightweight", 2048),
        ("T002", &["--full"][..], "full", 8192),
    ] {
        let data = success(&[&["packet", task_id, "--write-to-packets-dir"][..], options].concat());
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
    let (ok, response) = run_json(&state, &["init", "--name", "Submission"]);
    assert!(ok, "{response}");
    seed_sourceless_task(&state, &["printf ok"]);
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
    assert!(run_json(&state, &["doctor"]).0);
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
            "--cmd",
            "",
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
    for (situation, expected) in situations::for_client(situations::Client::Cli) {
        let (actor, args): (&str, &[&str]) = match situation {
            PlanDraft | Plan | PlanAgain => ("lead", &["plan"]),
            // Only transports with explicit confirmation and renewal fields test those calls.
            ApproveWithoutConfirmation | Renew | RenewByOther | StaleRenew => unreachable!(),
            Approve => ("lead", &["prd", "approve"]),
            PlanOtherRevision => {
                fs::write(checkout.join("other.md"), sample_prd_markdown("Changed")).unwrap();
                ("lead", &["plan", "--file", "other.md"])
            }
            ClaimDirtyCheckout => ("author", &["claim", "T001"]),
            Claim => {
                fs::remove_file(checkout.join("other.md")).unwrap();
                ("author", &["claim", "T001", "--claim-id", "CLM-A"])
            }
            CompetingClaim => ("other", &["claim", "T001"]),
            OverlappingClaim => ("other", &["claim", "T002"]),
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
            SubmitWithoutChecks => ("author", &["submit", "T001", "--cmd", ""]),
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
    let gate = || call(&["evidence-preflight", id])["gate_preview"].clone();
    assert_eq!(gate()["passed"], false);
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
    for args in [&["list"][..], &["show", id], &["packet", id, "--attempt"]] {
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
    run(&["prd", "approve", "--id", "PRD-small"]);
    run(&["plan", "--prd", "small"]);
    // Before the second unplanned task exists, never retarget its public ID.
    assert_eq!(
        lease_command(repo, "lead", &["show", "small:T002"], false)["error"]["code"],
        "not_found"
    );
    assert_eq!(run(&["show", "PRD-small:T002"])["unplanned"], false);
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
    let status = run(&["status"]);
    let store = anvil_store::Store::open(status["state_dir"].as_str().unwrap()).unwrap();
    seed_ready_task(
        &store,
        "PRD-small",
        "PRD-small:T099",
        &["printf ok"],
        &["PRD-small:T001", "small:T001"],
    );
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
    for (args, key) in [(&["list"][..], "tasks"), (&["prd", "list"][..], "prds")] {
        let result = lease_command(repo, "lead", args, true);
        assert_eq!(result["data"][key], serde_json::json!([]));
    }
    assert_eq!(
        [
            lookup_text(repo, &["list"]),
            lookup_text(repo, &["prd", "list"])
        ],
        ["", ""]
    );
}

#[test]
fn gap_new_4_list_rows_identify_live_holders_and_unplanned_work() {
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

#[test]
fn gap_surface_5_help_lists_everyday_commands_first_and_keeps_a_bounded_surface() {
    let temp = tempfile::tempdir().unwrap();
    let help = lookup_text(temp.path(), &["--help"]);
    let (_, commands) = help
        .split_once("Everyday commands")
        .unwrap_or_else(|| panic!("{help}"));
    let (everyday, other) = commands
        .split_once("Other commands")
        .unwrap_or_else(|| panic!("{help}"));
    let rows = |section: &str| {
        section
            .lines()
            .filter_map(|line| {
                let line = line.trim_start();
                let name = line.split("  ").next()?.trim();
                name.starts_with(|c: char| c.is_ascii_lowercase())
                    .then(|| name.to_string())
            })
            .collect::<Vec<_>>()
    };
    let main = rows(everyday);
    assert_eq!(
        main,
        [
            "init",
            "status",
            "prd parse",
            "prd show",
            "prd list",
            "prd approve",
            "plan",
            "add",
            "next",
            "list",
            "show",
            "claim",
            "packet",
            "submit",
            "apply",
            "release"
        ]
    );
    let secondary = rows(other.split("Options:").next().unwrap());
    assert_eq!(
        secondary,
        [
            "doctor",
            "prd template",
            "snapshot create",
            "snapshot restore",
            "install",
            "mcp",
            "hook",
            "web",
            "verify",
            "evidence-preflight",
            "keygen",
            "proof"
        ]
    );
    for command in main.iter().chain(&secondary) {
        let mut args: Vec<_> = command.split_whitespace().collect();
        args.push("--help");
        let help = lookup_text(temp.path(), &args);
        assert!(help.contains("Usage:"), "{command}: {help}");
    }
    // Expand the two top-level groups that advertise several operations in a single row.
    let mut count = main.len() + secondary.len();
    for (group, commands) in [
        ("prd", &["parse", "show", "list", "approve", "template"][..]),
        ("snapshot", &["create", "restore"][..]),
        ("proof", &["list", "export", "inspect", "verify"][..]),
        (
            "web",
            &[
                "enroll",
                "list",
                "unenroll",
                "host-add",
                "host-list",
                "host-remove",
                "config",
                "healthcheck",
            ][..],
        ),
    ] {
        let help = lookup_text(temp.path(), &[group, "--help"]);
        let section = help
            .split_once("Commands:")
            .unwrap_or_else(|| panic!("{help}"))
            .1;
        let mut advertised: Vec<_> = section
            .split("Options:")
            .next()
            .unwrap()
            .lines()
            .filter_map(|line| line.strip_prefix("  ").filter(|row| !row.starts_with(' ')))
            .filter_map(|row| row.split_whitespace().next())
            .collect();
        advertised.sort_unstable();
        let mut expected = commands.to_vec();
        expected.sort_unstable();
        assert_eq!(advertised, expected, "{help}");
        match group {
            "web" => count += advertised.len(), // web itself starts the server
            "proof" => count += advertised.len() - 1,
            _ => (),
        }
    }
    assert!(count <= 40, "{count} commands");
}

#[test]
fn lean_removed_commands_refuse_with_specific_replacements_before_state_access() {
    let temp = tempfile::tempdir().unwrap();
    let mut failures = Vec::new();
    for (retired, replacement) in [
        ("score", "show"),
        ("review tasks", "plan"),
        ("review task", "show"),
        ("prd review", "prd approve"),
        ("prd find-decisions", "prd show"),
        ("prd assess", "prd show"),
        ("graph", "show"),
        ("conflicts", "show"),
        ("task create", "add"),
        ("task show", "show"),
        ("task list", "list"),
        ("progress", "submit"),
        ("renew", "hook heartbeat"),
        ("reap", "status"),
        ("describe", "--help"),
    ] {
        let args: Vec<_> = retired.split_whitespace().collect();
        let (ok, _, stdout, stderr) = run_cli_with_env(
            Some(temp.path()),
            &[("HOME", temp.path().to_str().unwrap())],
            &args,
        );
        if retired == "review tasks" {
            assert!(
                stderr.contains("anvil-rs web --allow-writes --actor <name>"),
                "{stderr}"
            );
        }
        if ok || !stderr.contains(&format!("anvil-rs {replacement}")) {
            failures.push(format!("{retired} -> {replacement}: {stdout} {stderr}"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
    assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 0);
}

#[test]
fn lean_plan_promotes_all_tasks_and_implicit_claim_skips_unmet_dependencies() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path();
    fs::write(
        repo.join("prd.md"),
        sample_prd_markdown("Ready").replace("high", "low"),
    )
    .unwrap();
    let run = |args: &[&str]| lease_command(repo, "lead", args, true)["data"].clone();
    run(&["init"]);
    run(&["prd", "parse"]);
    run(&["prd", "approve"]);
    run(&["plan"]);
    let status = run(&["--full", "status"]);
    assert_eq!(status["task_count"], 2);
    assert_eq!(status["task_counts_by_status"]["ready"], 2);
    assert!(
        status["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .all(|task| task["status"] == "ready")
    );
    assert_eq!(run(&["next"])["offered_task_id"], "T001");
    assert_eq!(run(&["claim"])["claim"]["task_id"], "T001");
    assert!(run(&["next"])["offered_task_id"].is_null());
}

#[test]
fn implicit_claim_never_consumes_a_forced_release_acknowledgment() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path();
    lease_command(repo, "lead", &["init"], true);
    for ready in [false, true] {
        if ready {
            lease_command(
                repo,
                "lead",
                &["add", "Check output", "--check", "cargo test"],
                true,
            );
        }
        let before = lease_command(repo, "lead", &["status"], true);
        let (ok, _, _, err) = run_cli_with_env(
            Some(repo),
            &[("HOME", repo.to_str().unwrap())],
            &["claim", "--acknowledge-release", "CLM-OLD"],
        );
        assert!(!ok);
        assert!(err.contains("TASK_ID"), "{err}");
        let after = lease_command(repo, "lead", &["status"], true);
        assert_eq!(before, after);
    }
}

#[test]
fn lean_implicit_claim_empty_queue_writes_no_lease_or_event() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path();
    lease_command(repo, "lead", &["init"], true);
    let before = lease_command(repo, "lead", &["status"], true);
    let denied = lease_command(repo, "lead", &["claim"], false);
    assert!(
        denied["error"]["message"]
            .as_str()
            .unwrap()
            .contains("No available work"),
        "{denied}"
    );
    let after = lease_command(repo, "lead", &["status"], true);
    assert_eq!(
        after["data"]["last_event_seq"],
        before["data"]["last_event_seq"]
    );
    assert_eq!(after["data"]["active_claim_count"], 0);
}

#[test]
fn gap_chk_11_next_and_implicit_claim_agree_on_priority_age_contention_and_draft_prds() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path();
    let run = |args: &[&str]| lease_command(repo, "lead", args, true)["data"].clone();
    run(&["init"]);
    // A higher priority task in a previously approved PRD is no longer eligible after editing.
    let source = sample_prd_markdown("Draft");
    fs::write(repo.join("prd.md"), &source).unwrap();
    run(&["prd", "parse", "--file", "prd.md"]);
    run(&["prd", "approve"]);
    run(&["plan"]);
    fs::write(
        repo.join("prd.md"),
        source.replace("Build core module", "Rebuild module"),
    )
    .unwrap();
    run(&["prd", "parse", "--file", "prd.md"]);
    assert_eq!(run(&["prd", "show"])["lineage"]["status"], "draft");

    // The first eligible task by age sorts last lexically.
    for (slug, priority) in [
        ("older-low", "low"),
        ("z", "medium"),
        ("a", "medium"),
        ("locked", "high"),
    ] {
        let document = sample_prd_markdown(slug)
            .replace("**Dependencies:** T001", "")
            .replace("high", priority)
            .replace("medium", priority)
            .replace("src/", &format!("{slug}/"));
        let path = format!("{slug}.md");
        fs::write(repo.join(&path), document).unwrap();
        run(&["--prd", slug, "prd", "parse", "--file", &path]);
        run(&["--prd", slug, "prd", "approve"]);
        run(&["--prd", slug, "plan"]);
    }
    lease_command(
        repo,
        "peer",
        &[
            "add",
            "Reserve folder",
            "--file",
            "locked",
            "--check",
            "cargo test",
            "--claim",
        ],
        true,
    );
    for task in ["locked:T001", "locked:T002"] {
        let refusal = lease_command(repo, "lead", &["claim", task], false);
        assert_eq!(refusal["error"]["code"], "file_conflict", "{refusal}");
    }
    let offered = run(&["next"]);
    assert_eq!(offered["offered_task_id"], "z:T001");
    assert_eq!(
        run(&["claim"])["claim"]["task_id"],
        offered["offered_task_id"]
    );
    assert_eq!(run(&["next", "--prd", "a"])["offered_task_id"], "a:T001");
    assert_eq!(run(&["claim", "--prd", "a"])["claim"]["task_id"], "a:T001");
}

#[test]
fn gap_surface_9_removed_settings_fail_closed_with_key_and_line() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path();
    let init = lease_command(repo, "lead", &["init"], true);
    let state = Path::new(init["data"]["state_dir"].as_str().unwrap());
    fs::write(
        state.join("config.yaml"),
        "# fixture\ndefault_lease_secs: 900\nreview_tier_max_min: 3\n",
    )
    .unwrap();
    let (ok, doctor, _, _) = run_cli_with_env(
        Some(repo),
        &[("HOME", repo.to_str().unwrap())],
        &["--json", "doctor", "--preflight"],
    );
    assert!(!ok);
    assert_eq!(doctor["data"]["go"], false);
    let findings = doctor["data"]["findings"].to_string();
    assert!(
        findings.contains("review_tier_max_min") && findings.contains("line 3"),
        "{findings}"
    );
    for args in [
        &["--json", "mcp"][..],
        &["--cwd", repo.to_str().unwrap(), "mcp"],
        &["--state-dir", state.to_str().unwrap(), "mcp"],
    ] {
        let (ok, _, stdout, stderr) =
            run_cli_with_env(Some(repo), &[("HOME", repo.to_str().unwrap())], args);
        assert!(!ok && stdout.is_empty(), "{args:?} {stdout} {stderr}");
        assert!(
            stderr.contains("review_tier_max_min") && stderr.contains("line 3"),
            "{args:?} {stderr}"
        );
    }
    for args in [
        &["status"][..],
        &["list"],
        &["claim"],
        &["hook", "smoke"],
        &["install", "claude-code", "--write"],
        &["prd", "template"],
        &["web", "list"],
        &["proof", "inspect", "example.json"],
        &[
            "proof",
            "verify",
            "example.json",
            "--trust-list",
            "trust.txt",
        ],
        &[
            "snapshot",
            "restore",
            "backup",
            "--target-state-dir",
            "restored",
        ],
        &["keygen", "--keys-dir", "keys"],
        &["hook", "heartbeat"],
        &["hook", "session-start"],
        &["hook", "stop-gate"],
        &["hook", "pre-edit"],
        &["hook", "post-edit"],
    ] {
        let result = lease_command(repo, "lead", args, false);
        let message = result["error"]["message"].as_str().unwrap();
        assert!(
            message.contains("review_tier_max_min") && message.contains("line 3"),
            "{result}"
        );
    }
}

#[test]
fn gap_plan_4_packet_and_task_keep_checks_and_dependencies_without_scores() {
    let project = ready_project();
    let run = |args: &[&str]| lease_command(project.path(), "lead", args, true)["data"].clone();
    let output = run(&["packet", "T002"]);
    let packet = &output["packet"];
    let task = run(&["--full", "show", "T002"]);
    let text = lookup_text(project.path(), &["show", "T002"]);
    assert!(text.contains("Dependencies: T001"));
    assert!(text.contains("Checks:\n  - printf 'cli-ok'"), "{text}");
    assert_eq!(packet["dependencies_open"][0]["id"], "T001");
    assert_eq!(packet["required_proofs"][0]["command"], "printf 'cli-ok'");
    assert_eq!(task["depends_on"], serde_json::json!(["T001"]));
    assert_eq!(
        task["verification_contract"]["required_commands"][0],
        "printf 'cli-ok'"
    );
    for view in [packet, &output, &task] {
        for key in ["score", "scores", "review_tier", "governor", "risk_ceiling"] {
            assert!(view.get(key).is_none(), "unexpected {key}: {view}");
        }
    }
}

#[test]
fn displayed_checks_distinguish_literal_commands_from_previews() {
    let command = "printf 'a\tb\u{2028}c\u{2029}d'";
    let project =
        prepare_project(&sample_prd_markdown("Checks").replace("printf 'cli-ok'", command));
    for action in ["show", "packet"] {
        let text = lookup_text(project.path(), &[action, "T002"]);
        assert!(
            text.contains("display only") && text.contains("--json"),
            "{text}"
        );
        assert!(!text.contains(['\u{2028}', '\u{2029}']), "{text}");
        if action == "packet" {
            assert_eq!(text.matches("display only").count(), 2, "{text}");
        }
        let output = lease_command(project.path(), "lead", &[action, "T002"], true);
        let data = &output["data"];
        let checks = if action == "show" {
            &data["verification_commands"]
        } else {
            &data["packet"]["verification"]["required_commands"]
        };
        assert_eq!(checks[0], command);
    }
}

#[test]
fn gap_plan_5_next_omits_review_tiers_risk_ceilings_and_governor_controls() {
    let project = ready_project();
    let repo = project.path();
    let next = lease_command(repo, "lead", &["next"], true);
    let data = &next["data"];
    assert_eq!(data["offered_task_id"], "T001");
    for view in [data, &data["task"]] {
        for key in ["review_tier", "risk_ceiling", "governor"] {
            assert!(view.get(key).is_none(), "unexpected {key}: {view}");
        }
    }
    let help = lookup_text(repo, &["next", "--help"]);
    for flag in ["--max-blast", "--max-review-risk", "--enable-governor"] {
        assert!(!help.contains(flag), "unexpected {flag}: {help}");
    }
}

#[test]
fn next_reads_released_claims_before_git_context_migration() {
    let temp = claimed_project();
    let repo = temp.path();
    lease_command(repo, "worker-a", &["release", "CLM-A"], true);
    let data = lease_command(repo, "lead", &["status"], true);
    let projection = anvil_store::open_connection(
        &Path::new(data["data"]["state_dir"].as_str().unwrap()).join("state.db"),
        false,
    )
    .unwrap();
    projection
        .execute_batch("ALTER TABLE claims DROP COLUMN git_context_json")
        .unwrap();
    let offer = lease_command(repo, "lead", &["next"], true);
    assert_eq!(offer["data"]["offered_task_id"], "T001");
    assert!(!projection.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('claims') WHERE name='git_context_json')", [], |row| row.get::<_,bool>(0)).unwrap());
}

#[test]
fn next_reference_reclaims_the_offered_task_across_prds() {
    for (plan_before_offer, plan_after_offer) in [(false, false), (true, false), (false, true)] {
        let temp = ready_project();
        let repo = temp.path();
        plan_source(
            repo,
            repo.to_str().unwrap(),
            "other",
            &sample_prd_markdown("Other"),
            true,
        );
        if plan_before_offer {
            lease_command(
                repo,
                "lead",
                &["plan", "--prd", "default", "--qualify"],
                true,
            );
        }
        let offer = lease_command(repo, "worker", &["next"], true);
        assert_eq!(offer["data"]["task"]["task_id"], "T001");
        let reference = offer["data"]["offered_task_id"].as_str().unwrap();
        let mut args = vec!["claim", reference];
        if plan_after_offer {
            lease_command(
                repo,
                "lead",
                &["plan", "--prd", "default", "--qualify"],
                true,
            );
        }
        assert_eq!(reference, "T001");
        args.extend(["--prd", offer["data"]["required_prd"].as_str().unwrap()]);
        let mut claim_args = args.clone();
        if plan_after_offer {
            claim_args.extend(["--session-id", "original"]);
        }
        let claim = lease_command(repo, "worker", &claim_args, true);
        assert_eq!(claim["data"]["claim"]["task_id"], "T001");
        args[0] = "packet";
        let packet = lease_command(repo, "worker", &args, true);
        let markdown = packet["data"]["markdown"].as_str().unwrap();
        let (prefix, _) = markdown.rsplit_once(" --cmd '<check>'").unwrap();
        let (_, submit) = prefix.rsplit_once("`anvil-rs ").unwrap();
        assert!(submit.contains(&format!(
            "--claim {}",
            claim["data"]["claim"]["claim_id"].as_str().unwrap()
        )));
        let mut command = vec!["--json"];
        command.extend(submit.split_ascii_whitespace());
        command.extend(["--cmd", "printf 'core-ok'"]);
        let mut env = vec![("HOME", repo.to_str().unwrap())];
        if plan_after_offer {
            env.extend([("ANVIL_PRD", "other"), ("ANVIL_SESSION_ID", "ambient")]);
            let (ok, rejected, _, _) = run_cli_with_env(Some(repo), &env, &command);
            assert!(!ok, "a different session must be refused");
            assert_eq!(rejected["error"]["code"], "stale_claim");
            assert!(markdown.contains("repeat the same `--session-id`"));
            command.extend(["--session-id", "original"]);
        }
        let (ok, result, _, err) = run_cli_with_env(Some(repo), &env, &command);
        assert!(ok, "{command:?} {result} {err}");
        assert_eq!(result["data"]["task_id"], "T001");
        assert_eq!(
            result["data"]["claim_id"],
            claim["data"]["claim"]["claim_id"]
        );
    }
}

#[test]
fn t103_cli_prd_plan_show_and_task_writes_preserve_d001_prose_and_reject_secrets() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    let home = temp.path().join("home");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&home).unwrap();
    let home_s = home.to_str().unwrap();

    let (ok_init, init_j, _, err_init) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s)],
        &["--json", "init", "--name", "D001 CLI Repo"],
    );
    assert!(ok_init, "init failed: {init_j} / {err_init}");
    let state_dir = std::path::PathBuf::from(init_j["data"]["state_dir"].as_str().unwrap());

    let prd_md = "\
# D001 CLI PRD

## Summary
Auth policy: reject unauthenticated requests and enforce Token limit: 4096.

## Goals
- Preserve allowed D001 prose, flags, and SSH URLs across plan and readback.

## Requirements
- R001: Pass `--token-env ANTHROPIC_API_KEY` and clone `ssh://git@example.test/org/repo.git`.

## Architecture & Technical Constraints
- Auth policy: reject unauthenticated requests; Token limit: 4096; password: hashed before storage.

## Features

### F001: D001 Persistence
**Requirements:** R001

## Tasks

### T001: Auth policy: enforce --token-env ANTHROPIC_API_KEY

**Feature:** F001
**Priority:** high
**Type:** feature
**Likely files:** src/auth.rs

Token limit: 4096; password: hashed before storage; clone ssh://git@example.test/org/repo.git.

**Acceptance criteria:**

- When max_tokens=4096, return structured response without mutating state.

**Verification:**

- `printf 'ok'`
";
    let prd_file = repo.join("prd.md");
    fs::write(&prd_file, prd_md).unwrap();

    let (ok_p, j_p, _, e_p) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "lead")],
        &[
            "--json",
            "prd",
            "parse",
            "--file",
            prd_file.to_str().unwrap(),
        ],
    );
    assert!(ok_p, "prd parse failed: {j_p} / {e_p}");
    let (ok_r, j_r, _, e_r) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "lead")],
        &["--json", "prd", "approve"],
    );
    assert!(ok_r, "prd approve failed: {j_r} / {e_r}");
    let (ok_pl, j_pl, _, e_pl) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "lead")],
        &["--json", "plan"],
    );
    assert!(ok_pl, "plan failed: {j_pl} / {e_pl}");

    // Readback via `prd show` and `show T001` preserves allowed D001 text verbatim.
    let (ok_ps, j_ps, _, e_ps) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s)],
        &["--json", "prd", "show", "--prd", "default"],
    );
    assert!(ok_ps, "prd show failed: {j_ps} / {e_ps}");
    let ps_str = j_ps.to_string();
    assert!(ps_str.contains("Token limit: 4096"), "{ps_str}");
    assert!(ps_str.contains("--token-env ANTHROPIC_API_KEY"), "{ps_str}");
    assert!(
        ps_str.contains("ssh://git@example.test/org/repo.git"),
        "{ps_str}"
    );

    let created_tasks = j_pl["data"]["created_tasks"].as_array().unwrap();
    assert!(!created_tasks.is_empty(), "plan must create T001: {j_pl}");
    let created_id = created_tasks[0].as_str().unwrap();

    let (ok_ts, j_ts, _, e_ts) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s)],
        &["--json", "show", created_id],
    );
    assert!(ok_ts, "show {created_id} failed: {j_ts} / {e_ts}");
    assert_eq!(
        j_ts["data"]["title"],
        "Auth policy: enforce --token-env ANTHROPIC_API_KEY"
    );
    let store = anvil_store::Store::open(&state_dir).unwrap();
    let stored_task = store
        .get_task(&anvil_core::TaskId::new(created_id).unwrap())
        .unwrap();
    assert_eq!(
        stored_task.title,
        "Auth policy: enforce --token-env ANTHROPIC_API_KEY"
    );
    assert_eq!(
        stored_task.acceptance_criteria,
        vec!["When max_tokens=4096, return structured response without mutating state.".to_owned()]
    );

    // Allowed D001 prose/flags/URLs persist verbatim on `add` as well.
    let allowed_add_title =
        "Token limit: 4096; --token-env ANTHROPIC_API_KEY; ssh://git@example.test/org/repo.git";
    let (ok_add, j_add, _, e_add) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "lead")],
        &["--json", "add", allowed_add_title, "--check", "cargo test"],
    );
    assert!(ok_add, "allowed D001 add failed: {j_add} / {e_add}");
    let added_id = j_add["data"]["task_id"].as_str().unwrap();
    let added_task = store
        .get_task(&anvil_core::TaskId::new(added_id).unwrap())
        .unwrap();
    assert_eq!(added_task.title, allowed_add_title);

    // Disallowed literals fail closed on `add` without echoing the secret or appending events.
    let events_before = fs::read(state_dir.join("events.jsonl")).unwrap();
    for secret in [
        "token=12345678",
        "Basic dXNlcjpwYXNz",
        "[REDACTED]ghp_0123456789abcdef0123456789abcdef0123",
        "-----BEGIN PRIVATE KEY-----",
    ] {
        let bad_title = format!("Leaked {secret}");
        let (ok_bad, j_bad, out_bad, err_bad) = run_cli_with_env(
            Some(&repo),
            &[("HOME", home_s), ("ANVIL_ACTOR", "lead")],
            &["--json", "add", &bad_title, "--check", "cargo test"],
        );
        assert!(!ok_bad, "secret `{secret}` must fail closed: {j_bad}");
        assert!(
            !out_bad.contains(secret) && !err_bad.contains(secret),
            "CLI error must never echo `{secret}`: stdout={out_bad} stderr={err_bad}"
        );
    }
    assert_eq!(
        fs::read(state_dir.join("events.jsonl")).unwrap(),
        events_before,
        "rejected CLI task writes must append zero events"
    );
}

#[test]
fn t102_cli_notice_delivery_readonly_fallback_unreadable_plan_and_clean_zero_notices() {
    let temp = tempfile::TempDir::new().unwrap();
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home_s = home.to_str().unwrap();

    // 1. Ordinary clean task run emits ZERO notices and does not create notices.jsonl.
    let (ok_init, j_init, _, err_init) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "init", "--name", "Notice Demo"],
    );
    assert!(ok_init, "init failed: {j_init} / {err_init}");
    let state_dir = std::path::PathBuf::from(j_init["data"]["state_dir"].as_str().unwrap());

    let (ok_add, j_add, _, err_add) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "add", "Clean task", "--check", "cargo test"],
    );
    assert!(ok_add, "add failed: {j_add} / {err_add}");
    assert!(
        err_add.trim().is_empty(),
        "clean add must emit zero notices: {err_add}"
    );

    let (ok_st, j_st, _, err_st) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "status"],
    );
    assert!(ok_st, "clean status failed: {j_st} / {err_st}");
    assert_eq!(j_st["data"]["open_notice_count"], 0);
    assert_eq!(j_st["data"]["notices"].as_array().unwrap().len(), 0);
    assert!(
        err_st.trim().is_empty(),
        "clean status must emit zero notices: {err_st}"
    );
    assert!(!anvil_core::notices_file_path(&state_dir).exists());

    // 2. Targeted one-time notice: bob sees nothing, alice sees it once on stderr without
    // breaking `--json` stdout, and subsequent `status` does not repeat it.
    let now = anvil_core::Timestamp::now();
    anvil_core::record_notice(
        &state_dir,
        anvil_core::NoticeInput {
            kind: anvil_core::NoticeKind::OneTimeEvent,
            code: "hook_post_edit_skipped".to_owned(),
            loss: "edit progress heartbeat was skipped while busy".to_owned(),
            next_command: "anvil-rs status".to_owned(),
            source: "hook:post-edit".to_owned(),
            audience: Some("alice".to_owned()),
        },
        now,
    )
    .unwrap();

    // Doctor is strictly read-only: inspecting notices must not mutate notices.jsonl.
    let notices_before_doctor = fs::read(anvil_core::notices_file_path(&state_dir)).unwrap();
    let (ok_doc, j_doc, _, err_doc) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "doctor"],
    );
    assert!(ok_doc, "doctor failed: {j_doc} / {err_doc}");
    assert_eq!(
        fs::read(anvil_core::notices_file_path(&state_dir)).unwrap(),
        notices_before_doctor,
        "doctor must remain strictly read-only and never consume notices"
    );
    assert!(
        j_doc["data"]["notices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["code"] == "hook_post_edit_skipped"),
        "doctor must surface open notices: {j_doc}"
    );

    // Bob does not see alice's targeted notice.
    let (ok_bob, j_bob, _, err_bob) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "bob")],
        &["--json", "list"],
    );
    assert!(ok_bob, "bob list failed: {j_bob} / {err_bob}");
    assert!(
        !err_bob.contains("hook_post_edit_skipped"),
        "bob must never receive alice's targeted notice: {err_bob}"
    );

    // Alice's next ordinary command (`list --json`) delivers the notice on stderr without
    // breaking JSON stdout, and the following `status` does not repeat it.
    let (ok_alice_1, j_alice_1, _, err_alice_1) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "list"],
    );
    assert!(ok_alice_1, "alice list failed: {j_alice_1} / {err_alice_1}");
    assert_eq!(j_alice_1["ok"], true);
    assert!(
        err_alice_1.contains("hook_post_edit_skipped") && err_alice_1.contains("anvil-rs status"),
        "alice list must deliver targeted notice on stderr: {err_alice_1}"
    );

    let (ok_alice_2, j_alice_2, _, err_alice_2) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "status"],
    );
    assert!(
        ok_alice_2,
        "alice status failed: {j_alice_2} / {err_alice_2}"
    );
    assert_eq!(j_alice_2["data"]["open_notice_count"], 0);
    assert!(
        !err_alice_2.contains("hook_post_edit_skipped"),
        "delivered one-time notice must not repeat on subsequent status: {err_alice_2}"
    );

    // 3. Unreadable/missing managed plan text (`prd.md`) surfaces cause, loss, and recovery
    // step in `status` without waiting for `packet` and clears once re-parsed.
    let prd_file = repo.join("prd.md");
    let prd_md = "# Notice Plan\n\n## Summary\n\nVerify unreadable plan detection.\n\n## Goals\n\n- Keep managed plan files readable.\n\n## Requirements\n\n- **R001:** Managed PRD stays readable.\n\n## Features\n\n### F001: Notice feature\n**Requirements:** R001\n\n## Tasks\n\n### T001: Exercise plan notice\n\n**Feature:** F001\n**Priority:** high\n**Type:** feature\n\n**Acceptance criteria:**\n\n- Passes cleanly.\n\n**Verification:**\n\n- `cargo test`\n";
    fs::write(&prd_file, prd_md).unwrap();
    let (ok_parse, j_parse, _, err_parse) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &[
            "--json",
            "prd",
            "parse",
            "--file",
            prd_file.to_str().unwrap(),
        ],
    );
    assert!(ok_parse, "prd parse failed: {j_parse} / {err_parse}");
    let managed_prd =
        std::path::PathBuf::from(j_parse["data"]["managed_prd_path"].as_str().unwrap());
    fs::remove_file(&managed_prd).unwrap();

    let (ok_st_bad, j_st_bad, _, err_st_bad) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "status"],
    );
    assert!(
        ok_st_bad,
        "status with unreadable plan failed: {j_st_bad} / {err_st_bad}"
    );
    assert_eq!(j_st_bad["data"]["open_notice_count"], 1);
    let prd_notice = &j_st_bad["data"]["notices"][0];
    assert_eq!(prd_notice["code"], "prd_unreadable");
    assert!(
        prd_notice["next_command"]
            .as_str()
            .unwrap()
            .contains("anvil-rs prd parse"),
        "missing recovery command: {prd_notice}"
    );
    assert!(
        !j_st_bad["data"]["notices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["code"] == "hook_post_edit_skipped"),
        "already-delivered one-time notice must not reappear alongside prd_unreadable"
    );

    // 4. Read-only `<state_dir>` fallback: still displays open notice on stderr and completes.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let orig_mode = fs::metadata(&state_dir).unwrap().permissions().mode();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o555)).unwrap();

        let (ok_ro, j_ro, _, err_ro) = run_cli_with_env(
            Some(&repo),
            &[("HOME", home_s), ("ANVIL_ACTOR", "charlie")],
            &["--json", "status"],
        );
        // Restore permissions immediately so TempDir cleanup always succeeds.
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(orig_mode)).unwrap();

        assert!(
            ok_ro,
            "read-only status must still succeed: {j_ro} / {err_ro}"
        );
        assert_eq!(j_ro["ok"], true);
        assert!(
            err_ro.contains("prd_unreadable") && err_ro.contains("anvil-rs prd parse"),
            "read-only fallback must still emit open notice on stderr: {err_ro}"
        );
    }

    // Re-parsing restores the managed PRD and clears `prd_unreadable` immediately before any
    // intervening `status`, without printing a stale `prd_unreadable` notice on stderr (`F10`).
    let (ok_reparse, j_reparse, _, err_reparse) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "bob")],
        &[
            "--json",
            "prd",
            "parse",
            "--file",
            prd_file.to_str().unwrap(),
        ],
    );
    assert!(
        ok_reparse,
        "prd re-parse failed: {j_reparse} / {err_reparse}"
    );
    assert!(
        !err_reparse.contains("prd_unreadable"),
        "fixing prd parse must not print stale prd_unreadable on stderr: {err_reparse}"
    );
    assert!(
        anvil_core::inspect_open_notices(&state_dir, Some("alice"), false)
            .unwrap()
            .is_empty(),
        "prd_unreadable must clear immediately after prd parse without waiting for status"
    );
    let (ok_st_fixed, j_st_fixed, _, _) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "status"],
    );
    assert!(ok_st_fixed, "status after re-parse failed: {j_st_fixed}");
    assert_eq!(
        j_st_fixed["data"]["open_notice_count"], 0,
        "prd_unreadable must clear once managed PRD is restored: {j_st_fixed}"
    );
}

#[test]
fn f001_status_home_layout_recovers_interrupted_check_from_repo_root() {
    let tmp = tempfile::TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home_s = home.to_str().unwrap();

    // Initialize a real Git repo with one committed file.
    for args in [
        &["init", "-b", "main"][..],
        &["config", "user.name", "Anvil Test"][..],
        &["config", "user.email", "test@example.test"][..],
    ] {
        let out = Command::new("git")
            .args(args)
            .current_dir(&repo)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?} failed");
    }
    fs::write(repo.join("check.txt"), "home-layout-ok\n").unwrap();
    for args in [&["add", "-A"][..], &["commit", "-m", "initial commit"][..]] {
        let out = Command::new("git")
            .args(args)
            .current_dir(&repo)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {args:?} failed");
    }
    let snap = anvil_git::snapshot_clean_checkout(&repo).unwrap();

    // Initialize Anvil in Home layout (`state_dir` lives under `$HOME/.anvil-rs/workspaces/...`,
    // distinct from `repo_root`).
    let (ok_init, j_init, _, err_init) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "init"],
    );
    assert!(ok_init, "init failed: {j_init} / {err_init}");
    let state_dir = std::path::PathBuf::from(j_init["data"]["state_dir"].as_str().unwrap());
    assert!(
        !state_dir.starts_with(&repo),
        "Home layout state_dir must be outside repo_root: {}",
        state_dir.display()
    );

    // Add a small task and inject a dead `Running` pending check (`worker_attempts = 1`).
    let store = anvil_store::Store::open(&state_dir).unwrap();
    let ts = anvil_core::Timestamp::parse_rfc3339_z("2026-12-14T00:00:00Z").unwrap();
    let actor = anvil_core::ActorId::new("alice").unwrap();
    let task_id = store
        .add_small_task("Home layout check", "cargo test", &[], actor.clone(), ts)
        .unwrap();
    store
        .record_check_queued(
            anvil_core::CheckQueuedData {
                check_id: "chk-home-dead-1".to_owned(),
                task_id: task_id.clone(),
                claim_id: None,
                commit_sha: snap.commit,
                tree_sha: snap.tree,
                commands: vec!["grep -q '^home-layout-ok$' check.txt".to_owned()],
                status: anvil_core::PendingCheckStatus::Running,
                worker_attempts: 1,
                worker_pid: Some(999_999),
                fresh: false,
            },
            actor,
            ts,
        )
        .unwrap();
    drop(store);

    // Running `status --json` must recover the interrupted check against `ws.repo_root`,
    // report zero recovery errors, and display refreshed post-recovery state.
    let (ok_st, j_st, _, err_st) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "status"],
    );
    assert!(ok_st, "status failed: {j_st} / {err_st}");
    assert_eq!(
        j_st["data"]["check_recovery_errors"]
            .as_array()
            .unwrap()
            .len(),
        0,
        "Home layout recovery must have zero errors: {j_st}"
    );
    let recovered = j_st["data"]["recovered_checks"].as_array().unwrap();
    assert_eq!(recovered.len(), 1, "expected 1 recovered check: {j_st}");
    assert_eq!(recovered[0]["action"], "restarted");
    assert_eq!(recovered[0]["outcome"], "passed");
    let pending = j_st["data"]["pending_checks"].as_array().unwrap();
    assert_eq!(
        pending[0]["status"], "completed",
        "refreshed status must reflect post-recovery completed row: {j_st}"
    );
}

#[test]
fn t104_t003_cli_automatic_submit_check_only_add_check_and_unchecked_resubmission() {
    let tmp = tempfile::TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(repo.join("scripts")).unwrap();
    let home_s = home.to_str().unwrap();

    let git = |dir: &Path, args: &[&str]| -> String {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.test")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.test")
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };

    git(&repo, &["init", "-q", "-b", "main"]);
    fs::write(repo.join("marker.txt"), "pass\n").unwrap();
    let check_script = repo.join("scripts/check");
    fs::write(
        &check_script,
        "#!/bin/sh\nset -e\ngrep -q pass marker.txt\n",
    )
    .unwrap();
    let extra_script = repo.join("scripts/extra");
    fs::write(
        &extra_script,
        "#!/bin/sh\nset -e\ngrep -q extra extra.txt\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for p in [&check_script, &extra_script] {
            let mut perms = fs::metadata(p).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(p, perms).unwrap();
        }
    }
    git(
        &repo,
        &["add", "marker.txt", "scripts/check", "scripts/extra"],
    );
    git(&repo, &["commit", "-q", "-m", "init"]);

    let (ok_init, j_init, _, err_init) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "init", "--name", "auto-cli"],
    );
    assert!(ok_init, "init failed: {j_init} / {err_init}");

    let (ok_add, j_add, _, err_add) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &[
            "--json",
            "add",
            "Automatic submit task",
            "--check",
            "./scripts/check",
            "--file",
            "marker.txt",
            "--claim",
        ],
    );
    assert!(ok_add, "add failed: {j_add} / {err_add}");
    let task_id = j_add["data"]["task_id"].as_str().unwrap().to_owned();
    let wt = std::path::PathBuf::from(j_add["data"]["worktree_path"].as_str().unwrap());

    // 1. Uncommitted folder rejected naming dirty paths; `--check-only` reports results with NO status change.
    fs::write(wt.join("dirty_note.txt"), "wip\n").unwrap();
    let (ok_dirty, j_dirty, _, _) = run_cli_with_env(
        Some(&wt),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "submit", &task_id],
    );
    assert!(!ok_dirty, "dirty submit must fail: {j_dirty}");
    assert_eq!(j_dirty["error"]["code"], "uncommitted_changes");
    let dirty_paths = j_dirty["error"]["dirty_paths"].as_array().unwrap();
    assert!(
        dirty_paths.iter().any(|p| p == "dirty_note.txt"),
        "dirty_paths must name uncommitted file: {j_dirty}"
    );

    let (ok_co, j_co, _, err_co) = run_cli_with_env(
        Some(&wt),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "submit", &task_id, "--check-only"],
    );
    assert!(ok_co, "check-only failed: {j_co} / {err_co}");
    assert_eq!(j_co["data"]["check_only"], true);
    assert_eq!(j_co["data"]["passed"], true);
    assert_eq!(j_co["data"]["has_uncommitted_changes"], true);
    assert_eq!(j_co["data"]["status"], "claimed");

    fs::remove_file(wt.join("dirty_note.txt")).unwrap();

    // 2. `--add-check` persists, `show` displays it as added, and failure blocks completion.
    let (ok_add_fail, j_add_fail, _, _) = run_cli_with_env(
        Some(&wt),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &[
            "--json",
            "submit",
            &task_id,
            "--add-check",
            "./scripts/extra",
            "--wait",
        ],
    );
    assert!(
        !ok_add_fail,
        "failing added check must block completion: {j_add_fail}"
    );
    assert_eq!(j_add_fail["error"]["details"]["status"], "claimed");

    let (ok_show_added, j_show_added, _, err_sa) = run_cli_with_env(
        Some(&wt),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "show", &task_id],
    );
    assert!(ok_show_added, "show failed: {j_show_added} / {err_sa}");
    assert_eq!(
        j_show_added["data"]["added_checks"],
        serde_json::json!(["./scripts/extra"])
    );
    // Text output also marks it `[added]`.
    let (ok_show_txt, _, txt_show, _) = run_cli_with_env(
        Some(&wt),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["show", &task_id],
    );
    assert!(ok_show_txt);
    assert!(
        txt_show.contains("./scripts/extra [added]"),
        "show text must display added check: {txt_show}"
    );

    // 3. R2-F01: Legacy `--category diagnostic` or `--diff-file` without `--cmd` must route to
    // legacy validation (`missing_evidence`), NEVER triggering automatic submit / `done`.
    fs::write(wt.join("extra.txt"), "extra\n").unwrap();
    git(&wt, &["add", "extra.txt"]);
    git(&wt, &["commit", "-q", "-m", "add extra.txt"]);
    let commit_pass = git(&wt, &["rev-parse", "HEAD"]);

    let (ok_cat, j_cat, _, _) = run_cli_with_env(
        Some(&wt),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "submit", &task_id, "--category", "diagnostic"],
    );
    assert!(
        !ok_cat,
        "legacy --category without --cmd must fail: {j_cat}"
    );
    assert_eq!(j_cat["error"]["code"], "missing_evidence");
    let (ok_diff, j_diff, _, _) = run_cli_with_env(
        Some(&wt),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "submit", &task_id, "--diff-file", "marker.txt"],
    );
    assert!(
        !ok_diff,
        "legacy --diff-file without --cmd must fail: {j_diff}"
    );
    assert_eq!(j_diff["error"]["code"], "missing_evidence");

    // Fix added check and submit once -> `done` with proof identifying checked commit (`T003`).

    let (ok_done, j_done, _, err_done) = run_cli_with_env(
        Some(&wt),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "submit", &task_id],
    );
    assert!(
        ok_done,
        "honest submit must finish task: {j_done} / {err_done}"
    );
    assert_eq!(j_done["data"]["status"], "done");
    assert_eq!(j_done["data"]["commit_sha"], commit_pass);

    // 4. Add a commit after pass -> `show` reports it as unchecked; failed resubmission returns task as `claimed` with reason.
    fs::write(wt.join("marker.txt"), "broken\n").unwrap();
    git(&wt, &["add", "marker.txt"]);
    git(&wt, &["commit", "-q", "-m", "break after pass"]);
    let commit_broken = git(&wt, &["rev-parse", "HEAD"]);

    let (ok_show_un, j_show_un, _, err_su) = run_cli_with_env(
        Some(&wt),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "show", &task_id],
    );
    assert!(ok_show_un, "show failed: {j_show_un} / {err_su}");
    assert_eq!(j_show_un["data"]["checked_commit"], commit_pass);
    assert_eq!(j_show_un["data"]["head_commit"], commit_broken);
    assert_eq!(j_show_un["data"]["head_unchecked"], true);
    assert_eq!(j_show_un["data"]["head_status"], "unchecked");

    // F11: `show` from main repo CWD (outside worktree) on a Done task still inspects the managed worktree!
    let (ok_show_main, j_show_main, _, err_sm) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "show", &task_id],
    );
    assert!(
        ok_show_main,
        "show from main failed: {j_show_main} / {err_sm}"
    );
    assert_eq!(j_show_main["data"]["head_unchecked"], true);
    assert_eq!(j_show_main["data"]["head_commit"], commit_broken);

    // F09: Mixing legacy `--cmd` with automatic `--wait` is rejected with `invalid_input`.
    let (ok_mix, j_mix, _, _) = run_cli_with_env(
        Some(&wt),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &[
            "--json",
            "submit",
            &task_id,
            "--cmd",
            "./scripts/check",
            "--wait",
        ],
    );
    assert!(!ok_mix, "mixed legacy+auto flags must fail: {j_mix}");
    assert_eq!(j_mix["error"]["code"], "invalid_input");

    let (ok_resub, j_resub, _, _) = run_cli_with_env(
        Some(&wt),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "submit", &task_id, "--wait"],
    );
    assert!(!ok_resub, "broken resubmission must fail: {j_resub}");
    assert_eq!(j_resub["error"]["details"]["status"], "claimed");
    assert_eq!(j_resub["error"]["details"]["returned_to_claimed"], true);
    assert!(
        !j_resub["error"]["details"]["reason"]
            .as_str()
            .unwrap_or("")
            .is_empty()
    );

    let (ok_show_after, j_show_after, _, _) = run_cli_with_env(
        Some(&wt),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "show", &task_id],
    );
    assert!(ok_show_after);
    assert_eq!(j_show_after["data"]["status"], "claimed");
    assert_eq!(j_show_after["data"]["holder"], "alice");
    assert_eq!(j_show_after["data"]["checked_commit"], commit_pass);
}

#[test]
fn t104_cli_detached_worker_survives_exit_and_wait_returns_final_result() {
    let tmp = tempfile::TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(repo.join("scripts")).unwrap();
    let home_s = home.to_str().unwrap();

    let git = |dir: &Path, args: &[&str]| -> String {
        let out = Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.test")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.test")
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };

    git(&repo, &["init", "-q", "-b", "main"]);
    fs::write(repo.join("marker.txt"), "pass\n").unwrap();
    let slow_script = repo.join("scripts/slow_check");
    fs::write(
        &slow_script,
        "#!/bin/sh\nset -e\nsleep 2\ngrep -q pass marker.txt\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&slow_script).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&slow_script, perms).unwrap();
    }
    git(&repo, &["add", "marker.txt", "scripts/slow_check"]);
    git(&repo, &["commit", "-q", "-m", "init slow check"]);

    let (ok_init, _, _, _) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "init", "--name", "bg-cli"],
    );
    assert!(ok_init);

    // Task 1: without `--wait` and wait budget = 0s, returns `"still checking"` and detached worker
    // finishes after CLI process exits without another call.
    let (ok_add1, j_add1, _, _) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &[
            "--json",
            "add",
            "Slow background task",
            "--check",
            "./scripts/slow_check",
            "--file",
            "marker.txt",
            "--claim",
        ],
    );
    assert!(ok_add1);
    let task1 = j_add1["data"]["task_id"].as_str().unwrap().to_owned();
    let wt1 = std::path::PathBuf::from(j_add1["data"]["worktree_path"].as_str().unwrap());

    let (ok_bg, j_bg, _, err_bg) = run_cli_with_env(
        Some(&wt1),
        &[
            ("HOME", home_s),
            ("ANVIL_ACTOR", "alice"),
            ("ANVIL_RS_SUBMIT_WAIT_SECS", "0"),
        ],
        &["--json", "submit", &task1],
    );
    assert!(ok_bg, "background handoff failed: {j_bg} / {err_bg}");
    assert_eq!(j_bg["data"]["still_checking"], true);
    assert_eq!(j_bg["data"]["message"], "still checking");

    // Wait for the detached child process to complete on its own without calling submit again.
    let mut became_done = false;
    for _ in 0..80 {
        let (ok_s, j_s, _, _) = run_cli_with_env(
            Some(&wt1),
            &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
            &["--json", "show", &task1],
        );
        if ok_s && j_s["data"]["status"] == "done" {
            became_done = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(
        became_done,
        "detached worker must finish task1 after CLI process exits"
    );

    // Task 2: with `--wait` (and `--fresh` to bypass R004 reuse), CLI waits past budget and returns `done`.
    let (ok_add2, j_add2, _, _) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &[
            "--json",
            "add",
            "Slow wait task",
            "--check",
            "./scripts/slow_check",
            "--file",
            "other.txt",
            "--claim",
        ],
    );
    assert!(ok_add2);
    let task2 = j_add2["data"]["task_id"].as_str().unwrap().to_owned();
    let wt2 = std::path::PathBuf::from(j_add2["data"]["worktree_path"].as_str().unwrap());

    let (ok_wait, j_wait, _, err_wait) = run_cli_with_env(
        Some(&wt2),
        &[
            ("HOME", home_s),
            ("ANVIL_ACTOR", "alice"),
            ("ANVIL_RS_SUBMIT_WAIT_SECS", "0"),
        ],
        &["--json", "submit", &task2, "--wait", "--fresh"],
    );
    assert!(ok_wait, "--wait submit failed: {j_wait} / {err_wait}");
    assert_eq!(j_wait["data"]["status"], "done");
}

#[test]
fn gap_trust_4_cli_release_blocked_apply_reject_reopen_landed_and_refuse_failed_accept() {
    let tmp = tempfile::TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home_s = home.to_str().unwrap();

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
    fs::create_dir_all(repo.join("scripts")).unwrap();
    let script_path = repo.join("scripts/check");
    fs::write(&script_path, "#!/bin/sh\ngrep -q '^ok$' check.txt\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    fs::write(repo.join("check.txt"), "fail\n").unwrap();
    for args in [&["add", "-A"][..], &["commit", "-m", "initial"][..]] {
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

    let (ok_init, j_init, _, err_init) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "init"],
    );
    assert!(ok_init, "init failed: {j_init} / {err_init}");
    let state_dir = std::path::PathBuf::from(j_init["data"]["state_dir"].as_str().unwrap());

    let store = anvil_store::Store::open(&state_dir).unwrap();
    let ts = anvil_core::Timestamp::parse_rfc3339_z("2026-12-14T00:00:00Z").unwrap();
    let actor = anvil_core::ActorId::new("alice").unwrap();
    let tid = store
        .add_small_task("Exit path test", "./scripts/check", &[], actor, ts)
        .unwrap();
    drop(store);

    // 1. Claim -> release --blocked -> apply --reopen.
    let (ok_clm, j_clm, _, err_clm) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "claim", tid.as_str()],
    );
    assert!(ok_clm, "claim failed: {j_clm} / {err_clm}");

    let (ok_blk, j_blk, _, err_blk) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &[
            "--json",
            "release",
            tid.as_str(),
            "--blocked",
            "waiting on upstream schema",
        ],
    );
    assert!(ok_blk, "release --blocked failed: {j_blk} / {err_blk}");
    assert_eq!(j_blk["data"]["status"], "blocked");
    assert_eq!(j_blk["data"]["reason"], "waiting on upstream schema");

    let (ok_reo, j_reo, _, err_reo) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &[
            "--json",
            "apply",
            tid.as_str(),
            "--reopen",
            "--rationale",
            "schema ready",
        ],
    );
    assert!(ok_reo, "apply --reopen failed: {j_reo} / {err_reo}");
    assert_eq!(j_reo["data"]["status"], "ready");

    // 2. Claim -> failed submit -> CLI `apply --decision approved` MUST refuse without changing state.
    let (ok_clm2, j_clm2, _, err_clm2) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "claim", tid.as_str()],
    );
    assert!(ok_clm2, "claim2 failed: {j_clm2} / {err_clm2}");
    let wt2 = j_clm2["data"]["worktree_path"]
        .as_str()
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| repo.clone());
    let (_ok_sub_fail, _, _, _) = run_cli_with_env(
        Some(&wt2),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "submit", tid.as_str(), "--wait"],
    );
    let (ok_acc, j_acc, _, _) = run_cli_with_env(
        Some(&wt2),
        &[("HOME", home_s), ("ANVIL_ACTOR", "bob")],
        &["--json", "apply", tid.as_str(), "--decision", "approved"],
    );
    assert!(!ok_acc, "CLI must refuse accepting failed checks: {j_acc}");
    let (ok_show, j_show, _, _) = run_cli_with_env(
        Some(&wt2),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "show", tid.as_str()],
    );
    assert!(ok_show);
    assert_eq!(j_show["data"]["status"], "claimed");

    // 3. Fix check -> submit -> done -> apply --landed -> show reports landed -> apply --reject -> ready.
    fs::write(wt2.join("check.txt"), "ok\n").unwrap();
    for args in [&["add", "-A"][..], &["commit", "-m", "fix"][..]] {
        assert!(
            Command::new("git")
                .args(args)
                .current_dir(&wt2)
                .output()
                .unwrap()
                .status
                .success()
        );
    }
    let (ok_sub, j_sub, _, err_sub) = run_cli_with_env(
        Some(&wt2),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "submit", tid.as_str(), "--wait"],
    );
    assert!(ok_sub, "submit failed: {j_sub} / {err_sub}");
    assert_eq!(j_sub["data"]["status"], "done");

    let (ok_land, j_land, _, err_land) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "bob")],
        &["--json", "apply", tid.as_str(), "--landed"],
    );
    assert!(ok_land, "apply --landed failed: {j_land} / {err_land}");
    assert_eq!(j_land["data"]["landed"], true);

    let (ok_rej, j_rej, _, err_rej) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "bob")],
        &[
            "--json",
            "apply",
            tid.as_str(),
            "--reject",
            "--rationale",
            "regression in prod",
        ],
    );
    assert!(ok_rej, "apply --reject failed: {j_rej} / {err_rej}");
    assert_eq!(j_rej["data"]["status"], "ready");
    assert_eq!(j_rej["data"]["reason"], "regression in prod");

    // F08: CLI JSON error envelope must surface custom `Refusal::with_next` in `next_command`.
    let (ok_ill, j_ill, _, _) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "bob")],
        &[
            "--json",
            "apply",
            tid.as_str(),
            "--reject",
            "--rationale",
            "cannot reject ready",
        ],
    );
    assert!(!ok_ill);
    assert_eq!(
        j_ill["error"]["next_command"],
        format!("anvil-rs claim {tid}")
    );

    // F03 & @rev-security #1: `--replace-check` rejects collect-only and keeps `--check-only` read-only.
    let (ok_col, _, _, _) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &[
            "--json",
            "submit",
            tid.as_str(),
            "--replace-check",
            "pytest --collect-only",
        ],
    );
    assert!(!ok_col, "collect-only --replace-check must be refused");

    let (ok_co, _, _, _) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &[
            "--json",
            "submit",
            tid.as_str(),
            "--check-only",
            "--replace-check",
            "./scripts/check",
        ],
    );
    let _ = ok_co;
    let (ok_show, j_show, _, _) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s), ("ANVIL_ACTOR", "alice")],
        &["--json", "show", tid.as_str()],
    );
    assert!(ok_show);
    assert!(
        j_show["data"]["labels"]
            .as_array()
            .is_none_or(|arr| arr.is_empty()),
        "--check-only --replace-check must not mutate task_labels: {j_show}"
    );
}

#[test]
fn t110_cli_show_projects_full_r015_proof_details_text_and_json() {
    use anvil_core::{
        ActorId, CheckCompletedData, CheckOutcomeKind, CheckReuseInputs, TaskId,
        TaskLabelRecordedData, Timestamp,
    };
    use anvil_store::Store;

    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home_s = home.to_str().unwrap();

    let (ok_init, init_json, _, _) =
        run_cli_with_env(Some(&repo), &[("HOME", home_s)], &["--json", "init"]);
    assert!(ok_init, "{init_json}");
    let state_dir = std::path::PathBuf::from(init_json["data"]["state_dir"].as_str().unwrap());
    let (ok_add, add_json, _, add_err) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s)],
        &[
            "--json",
            "add",
            "Verify show proof projection",
            "--check",
            "cargo test --locked",
            "--file",
            "src/lib.rs",
        ],
    );
    assert!(ok_add, "{add_json} / {add_err}");
    let tid = add_json["data"]["task_id"].as_str().unwrap().to_owned();
    let store = Store::open(&state_dir).unwrap();
    let task_id = TaskId::new(&tid).unwrap();
    let actor = ActorId::new("owner-bob").unwrap();
    let now = Timestamp::now();

    let reuse_inputs = CheckReuseInputs {
        tree: "abcdef1234567890abcdef1234567890abcdef12".to_owned(),
        command: "cargo test --locked".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux-x86_64".to_owned(),
        program_version: "1.98.1".to_owned(),
        setup_commands: Vec::new(),
        check_env: std::collections::BTreeMap::new(),
    };
    let reuse_key = reuse_inputs.reuse_key().unwrap();
    store
        .record_check_completed(
            CheckCompletedData {
                result_id: "CHKRES-CLI-SHOW".to_owned(),
                check_id: None,
                task_id: task_id.clone(),
                claim_id: None,
                commit_sha: Some("1234567890abcdef1234567890abcdef12345678".to_owned()),
                reuse_inputs,
                reuse_key,
                outcome: CheckOutcomeKind::PassedFlaky,
                exit_code: Some(0),
                attempt_count: 2,
                test_count: Some(25),
                output_extract: String::new(),
                next_step: None,
                reused_from_result_id: Some("CHKRES-001".to_owned()),
                duration_ms: 333,
            },
            actor.clone(),
            now,
        )
        .unwrap();
    store
        .record_task_label(
            TaskLabelRecordedData {
                task_id: task_id.clone(),
                label: "tests changed".to_owned(),
                commit_sha: Some("1234567890abcdef1234567890abcdef12345678".to_owned()),
                detail: Some(
                    "modified: tests/a.rs; deleted: tests/b.rs; skipped: tests/c.rs".to_owned(),
                ),
                replaced_check_old: None,
                replaced_check_new: None,
                review_command: None,
            },
            actor.clone(),
            now,
        )
        .unwrap();
    store
        .record_task_label(
            TaskLabelRecordedData {
                task_id: task_id.clone(),
                label: "owner:accept_failure".to_owned(),
                commit_sha: None,
                detail: Some("Accepted known flake".to_owned()),
                replaced_check_old: Some(
                    "cargo test --features a,b (check_failed); pytest -k x,y (timed_out)"
                        .to_owned(),
                ),
                replaced_check_new: None,
                review_command: None,
            },
            actor,
            now,
        )
        .unwrap();

    let (ok_txt, _, stdout, _) =
        run_cli_with_env(Some(&repo), &[("HOME", home_s)], &["show", tid.as_str()]);
    assert!(ok_txt, "{stdout}");
    assert!(stdout.contains("Check results:"), "{stdout}");
    assert!(stdout.contains("25 tests"), "{stdout}");
    assert!(stdout.contains("reused"), "{stdout}");
    assert!(stdout.contains("flaky"), "{stdout}");
    assert!(stdout.contains("1 retries"), "{stdout}");
    assert!(
        stdout.contains("Changed tests: tests/a.rs, tests/b.rs, tests/c.rs"),
        "{stdout}"
    );
    assert!(
        stdout.contains("Owner decision: accept_failure by owner-bob"),
        "{stdout}"
    );
    assert!(
        stdout.contains("local machine, not in an external CI environment"),
        "{stdout}"
    );

    let (ok_json, j, _, _) = run_cli_with_env(
        Some(&repo),
        &[("HOME", home_s)],
        &["--json", "show", tid.as_str()],
    );
    assert!(ok_json, "{j}");
    let d = &j["data"];
    assert_eq!(d["reused_count"], 1);
    assert_eq!(d["flaky_count"], 1);
    assert_eq!(d["total_retries"], 1);
    assert_eq!(
        d["changed_tests"],
        serde_json::json!(["tests/a.rs", "tests/b.rs", "tests/c.rs"])
    );
    assert_eq!(d["owner_decisions"][0]["decision"], "accept_failure");
    assert_eq!(d["owner_decisions"][0]["actor"], "owner-bob");
    assert_eq!(
        d["owner_decisions"][0]["failed_checks"],
        serde_json::json!([
            "cargo test --features a,b (check_failed)",
            "pytest -k x,y (timed_out)"
        ])
    );
    assert!(
        d["local_machine_statement"]
            .as_str()
            .unwrap()
            .contains("local machine")
    );
}
