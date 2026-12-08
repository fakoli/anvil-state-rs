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
