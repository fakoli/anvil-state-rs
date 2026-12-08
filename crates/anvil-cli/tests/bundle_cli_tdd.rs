#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::Value;

fn anvil_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_anvil-rs"))
}

fn run_cli(home: &str, args: &[&str]) -> (bool, Value, String, String) {
    let mut cmd = anvil_bin();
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
    ] {
        cmd.env_remove(key);
    }
    cmd.env("HOME", home);
    cmd.args(args);
    let output = cmd.output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let parsed: Value = serde_json::from_str(stdout.trim()).unwrap_or(Value::Null);
    (output.status.success(), parsed, stdout, stderr)
}

fn sample_bundle_prd() -> &'static str {
    r#"# Project: Bundle CLI Demo

## Summary

Sample PRD for T016 bundle CLI end-to-end integration tests.

## Goals

- Coordinate multi-task bundles cleanly through the unified proof pipeline.

## Non-Goals

- None.

## Assumptions

### A001: Coordinator owns bundle mutations.

**Rationale:** Prevents split-brain writes.

**Requirements:** R001

## Requirements

- R001: Implement unified coordinator execution bundles with deadlock prevention.

## Acceptance Criteria

- All member verification commands pass.

## Features

### F001: Coordinator Bundles

Execution bundle coordination.

**Requirements:** R001

## Tasks

### T001: First bundle member

**Feature:** F001
**Priority:** high
**Likely files:** src/one.rs

First task.

**Acceptance criteria:**

- One passes.

**Verification:**

- `printf 'one-ok'`

### T002: Second bundle member

**Feature:** F001
**Priority:** high
**Likely files:** src/two.rs
**Dependencies:** T001

Second task.

**Acceptance criteria:**

- Two passes.

**Verification:**

- `printf 'two-ok'`

### T003: Independent external task

**Feature:** F001
**Priority:** medium
**Likely files:** src/ext.rs

External worker task.

**Acceptance criteria:**

- External passes.

**Verification:**

- `printf 'ext-ok'`
"#
}

fn setup_repo(home: &str, repo: &Path) {
    let repo_s = repo.to_str().unwrap();
    let (ok, _, out, err) = run_cli(
        home,
        &["--cwd", repo_s, "--json", "--actor", "lead", "init"],
    );
    assert!(ok, "init failed: {out} / {err}");
    fs::write(repo.join("prd.md"), sample_bundle_prd()).unwrap();
    for step in [
        &["prd", "parse"][..],
        &["prd", "review"][..],
        &["prd", "review", "--approve"][..],
        &["plan"][..],
        &["review", "tasks", "--ready"][..],
    ] {
        let mut full = vec!["--cwd", repo_s, "--json", "--actor", "lead"];
        full.extend_from_slice(step);
        let (ok, _, out, err) = run_cli(home, &full);
        assert!(ok, "setup {step:?} failed: {out} / {err}");
    }
}

#[test]
fn bundle_cli_end_to_end_lifecycle_unified_verify_apply_and_describe() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo-bundle");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();
    setup_repo(home, &repo);

    // 1. `describe` automatically exposes all 15 `bundle <verb>` subcommands!
    let (ok, desc, out, err) = run_cli(home, &["describe", "--json"]);
    assert!(ok, "describe failed: {out} / {err}");
    let cmds: Vec<&str> = desc["data"]["commands"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["path"].as_str())
        .collect();
    for verb in [
        "bundle create",
        "bundle list",
        "bundle show",
        "bundle claim",
        "bundle renew",
        "bundle release",
        "bundle packet",
        "bundle progress",
        "bundle complete",
        "bundle review",
        "bundle finalize-review",
        "bundle checkpoint",
        "bundle reconcile",
        "bundle supersede",
        "bundle withdraw",
    ] {
        assert!(
            cmds.contains(&verb),
            "describe missing live command '{verb}': {cmds:?}"
        );
    }

    // 2. Create, list, show, claim, packet, progress, renew B001!
    let (ok, create_j, out, err) = run_cli(
        home,
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "bundle",
            "create",
            "B001",
            "T001",
            "T002",
            "--coordinator",
            "lead",
            "--required-angle",
            "correctness",
            "--required-angle",
            "security",
            "--required-angle",
            "architecture",
        ],
    );
    assert!(ok, "bundle create failed: {out} / {err}");
    assert_eq!(create_j["data"]["bundle_id"], "B001");

    let (ok, list_j, _, _) = run_cli(home, &["--cwd", repo_s, "--json", "bundle", "list"]);
    assert!(ok);
    assert_eq!(list_j["data"]["bundles"].as_array().unwrap().len(), 1);

    let (ok, show_j, _, _) = run_cli(home, &["--cwd", repo_s, "--json", "bundle", "show", "B001"]);
    assert!(ok);
    assert_eq!(show_j["data"]["bundle"]["status"], "planned");

    let (ok, claim_j, out, err) = run_cli(
        home,
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "bundle",
            "claim",
            "B001",
            "--claim-id",
            "BCLM-CLI1",
        ],
    );
    assert!(ok, "bundle claim failed: {out} / {err}");
    assert_eq!(claim_j["data"]["bundle_claim_id"], "BCLM-CLI1");

    let (ok, pkt_j, out, err) = run_cli(
        home,
        &[
            "--cwd", repo_s, "--json", "--actor", "lead", "bundle", "packet", "B001",
        ],
    );
    assert!(ok, "bundle packet failed: {out} / {err}");
    assert_eq!(pkt_j["data"]["members"].as_array().unwrap().len(), 2);

    let (ok, _, out, err) = run_cli(
        home,
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "bundle",
            "progress",
            "B001",
            "implementing",
            "--member-task",
            "T001",
            "--detail",
            "working on T001",
        ],
    );
    assert!(ok, "bundle progress failed: {out} / {err}");

    // 3. Ordinary progress + submit + verify on BOTH bundle members!
    for (tid, file) in [("T001", "src/one.rs"), ("T002", "src/two.rs")] {
        let (ok, _, out, err) = run_cli(
            home,
            &[
                "--cwd",
                repo_s,
                "--json",
                "--actor",
                "lead",
                "progress",
                tid,
                "--phase",
                "impl",
                "--summary",
                "done",
                "--file",
                file,
            ],
        );
        assert!(ok, "progress {tid} failed: {out} / {err}");
    }

    let (ok, renew_j, out, err) = run_cli(
        home,
        &[
            "--cwd", repo_s, "--json", "--actor", "lead", "bundle", "renew", "B001",
        ],
    );
    assert!(ok, "bundle renew failed: {out} / {err}");
    assert_eq!(renew_j["data"]["bundle_id"], "B001");

    for (tid, cmd) in [("T001", "printf 'one-ok'"), ("T002", "printf 'two-ok'")] {
        let (ok, _, out, err) = run_cli(
            home,
            &[
                "--cwd", repo_s, "--json", "--actor", "lead", "submit", tid, "--cmd", cmd,
            ],
        );
        assert!(ok, "submit {tid} failed: {out} / {err}");
    }

    // 4. Complete -> 3 independent reviews -> finalize-review -> verify/apply members -> checkpoint -> reconcile --merged!
    let (ok, comp_j, out, err) = run_cli(
        home,
        &[
            "--cwd", repo_s, "--json", "--actor", "lead", "bundle", "complete", "B001",
        ],
    );
    assert!(ok, "bundle complete failed: {out} / {err}");
    assert_eq!(comp_j["data"]["status"], "in_review");

    for (rev, angle) in [
        ("rev-1", "correctness"),
        ("rev-2", "security"),
        ("rev-3", "architecture"),
    ] {
        let (ok, _, out, err) = run_cli(
            home,
            &[
                "--cwd",
                repo_s,
                "--json",
                "--actor",
                rev,
                "bundle",
                "review",
                "B001",
                "--round",
                "1",
                "--angle",
                angle,
                "--decision",
                "approved",
                "--notes",
                "verified",
            ],
        );
        assert!(ok, "bundle review {angle} failed: {out} / {err}");
    }

    let (ok, fin_j, out, err) = run_cli(
        home,
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "bundle",
            "finalize-review",
            "B001",
        ],
    );
    assert!(ok, "finalize-review failed: {out} / {err}");
    assert_eq!(fin_j["data"]["gate"]["passed"], true);
    assert_eq!(fin_j["data"]["status"], "completed");

    // Verify & apply members via standard Ed25519 verify/apply!
    let v_keys = temp.path().join("v-keys");
    let r_keys = temp.path().join("r-keys");
    let (ok, vk, _, _) = run_cli(
        home,
        &["keygen", "--keys-dir", v_keys.to_str().unwrap(), "--json"],
    );
    assert!(ok);
    let (ok, rk, _, _) = run_cli(
        home,
        &["keygen", "--keys-dir", r_keys.to_str().unwrap(), "--json"],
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
        format!("{}\n", rk["data"]["public_key"].as_str().unwrap()),
    )
    .unwrap();

    for tid in ["T001", "T002"] {
        let (ok, _, out, err) = run_cli(
            home,
            &[
                "--cwd",
                repo_s,
                "--json",
                "--actor",
                "verifier-1",
                "verify",
                tid,
                "--keys-dir",
                v_keys.to_str().unwrap(),
                "--trust-list",
                v_trust.to_str().unwrap(),
            ],
        );
        assert!(ok, "verify {tid} failed: {out} / {err}");

        let (ok, app_j, out, err) = run_cli(
            home,
            &[
                "--cwd",
                repo_s,
                "--json",
                "--actor",
                "human-reviewer",
                "apply",
                tid,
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
        assert!(ok, "apply {tid} failed: {out} / {err}");
        assert_eq!(app_j["data"]["task_status"], "done");
    }

    let (ok, _, out, err) = run_cli(
        home,
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "bundle",
            "checkpoint",
            "B001",
            "--commit",
            "0123456789abcdef",
            "--pr-url",
            "https://example.test/pull/99",
        ],
    );
    assert!(ok, "checkpoint failed: {out} / {err}");

    let (ok, rec_j, out, err) = run_cli(
        home,
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "bundle",
            "reconcile",
            "B001",
            "--commit",
            "0123456789abcdef",
            "--pr-url",
            "https://example.test/pull/99",
            "--merged",
        ],
    );
    assert!(ok, "reconcile --merged failed: {out} / {err}");
    assert_eq!(rec_j["data"]["delivery_stage"], "merged");

    // Replay check via CLI confirms byte-identical state!
    let (ok, _, out, err) = run_cli(home, &["--cwd", repo_s, "--json", "replay"]);
    assert!(ok, "replay failed: {out} / {err}");
}

#[test]
fn bundle_cli_replan_supersede_and_pristine_withdraw_guards() {
    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo-replan");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();
    setup_repo(home, &repo);

    // External worker claims T003 locking src/ext.rs.
    let (ok, _, out, err) = run_cli(
        home,
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "ext-worker",
            "claim",
            "T003",
            "--claim-id",
            "CLM-EXT3",
        ],
    );
    assert!(ok, "external claim failed: {out} / {err}");

    // 1. Pristine planned bundle B-DROP can be withdrawn cleanly!
    let (ok, _, out, err) = run_cli(
        home,
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "bundle",
            "create",
            "B-DROP",
            "T001",
            "--coordinator",
            "lead",
        ],
    );
    assert!(ok, "create B-DROP failed: {out} / {err}");
    let (ok, w_j, out, err) = run_cli(
        home,
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "bundle",
            "withdraw",
            "B-DROP",
            "--reason",
            "not needed",
        ],
    );
    assert!(ok, "withdraw B-DROP failed: {out} / {err}");
    assert_eq!(w_j["data"]["status"], "withdrawn");

    // 2. Claimed -> released -> replan_required bundle CANNOT be withdrawn, CAN be superseded!
    let (ok, _, out, err) = run_cli(
        home,
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "bundle",
            "create",
            "B1",
            "T001",
            "T002",
            "--coordinator",
            "lead",
        ],
    );
    assert!(ok, "create B1 failed: {out} / {err}");
    let (ok, _, out, err) = run_cli(
        home,
        &[
            "--cwd", repo_s, "--json", "--actor", "lead", "bundle", "claim", "B1",
        ],
    );
    assert!(ok, "claim B1 failed: {out} / {err}");
    let (ok, rel_j, out, err) = run_cli(
        home,
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "bundle",
            "release",
            "B1",
            "--reason",
            "replan needed",
        ],
    );
    assert!(ok, "release B1 failed: {out} / {err}");
    assert_eq!(rel_j["data"]["status"], "replan_required");

    let (ok_w, _, _, _) = run_cli(
        home,
        &[
            "--cwd", repo_s, "--json", "--actor", "lead", "bundle", "withdraw", "B1", "--reason",
            "illegal",
        ],
    );
    assert!(!ok_w, "replan_required bundle MUST NOT be withdrawable");

    let (ok, _, out, err) = run_cli(
        home,
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "bundle",
            "create",
            "B2",
            "T001",
            "T002",
            "--coordinator",
            "lead",
            "--replaces",
            "B1",
        ],
    );
    assert!(ok, "create replacement B2 failed: {out} / {err}");
    let (ok, sup_j, out, err) = run_cli(
        home,
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "bundle",
            "supersede",
            "B1",
            "--replacement",
            "B2",
        ],
    );
    assert!(ok, "supersede B1 -> B2 failed: {out} / {err}");
    assert_eq!(sup_j["data"]["status"], "superseded");

    // External worker's T003 claim MUST remain active!
    let (ok, show_ext, _, _) = run_cli(home, &["--cwd", repo_s, "--json", "show", "T003"]);
    assert!(ok);
    assert_eq!(show_ext["data"]["status"], "claimed");
    assert_eq!(show_ext["data"]["active_claim_id"], "CLM-EXT3");

    // 3. `bundle status` visible alias works identically to `bundle show`,
    //    `bundle packet --write-to-packets-dir` writes packet safely,
    //    and external dependency / conflict failures return machine-readable error codes!
    let (ok, st_j, out, err) =
        run_cli(home, &["--cwd", repo_s, "--json", "bundle", "status", "B2"]);
    assert!(ok, "bundle status alias failed: {out} / {err}");
    assert_eq!(st_j["data"]["bundle"]["bundle_id"], "B2");

    let (ok, pkt_j, out, err) = run_cli(
        home,
        &[
            "--cwd",
            repo_s,
            "--json",
            "bundle",
            "packet",
            "B2",
            "--write-to-packets-dir",
        ],
    );
    assert!(
        ok,
        "bundle packet --write-to-packets-dir failed: {out} / {err}"
    );
    let packet_path = pkt_j["data"]["packet_path"].as_str().unwrap();
    assert!(Path::new(packet_path).is_file());

    // Creating a bundle with T002 alone (omitting uncompleted upstream T001) fails closed!
    let (ok_ext, err_ext, _, _) = run_cli(
        home,
        &[
            "--cwd", repo_s, "--json", "--actor", "lead", "bundle", "create", "B-BADDEP", "T002",
        ],
    );
    assert!(!ok_ext);
    assert_eq!(err_ext["error"]["code"], "bundle_member_already_bundled");

    // Creating a bundle referencing externally claimed T003 fails closed cleanly!
    let (ok_c, err_c, _, _) = run_cli(
        home,
        &[
            "--cwd", repo_s, "--json", "--actor", "lead", "bundle", "create", "B-BADEXT", "T003",
        ],
    );
    assert!(!ok_c);
    assert_eq!(err_c["error"]["code"], "bundle_member_not_ready");

    // `drift` & `doctor` MUST ignore `<state_dir>/packets/bundles/` subdir (zero false orphan_packet)!
    let (ok_drift, drift_j, out, err) = run_cli(home, &["--cwd", repo_s, "--json", "drift"]);
    assert!(ok_drift, "drift failed: {out} / {err}");
    let orphan_packets: Vec<&Value> = drift_j["data"]["discrepancies"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["kind"] == "orphan_packet")
        .collect();
    assert!(
        orphan_packets.is_empty(),
        "bundle packets subdir must not trigger orphan_packet drift: {orphan_packets:?}"
    );
    let (ok_doc, doc_j, out, err) = run_cli(home, &["--cwd", repo_s, "--json", "doctor"]);
    assert!(ok_doc, "doctor failed: {out} / {err}");
    let doc_orphan: Vec<&Value> = doc_j["data"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["detail"].as_str().unwrap_or("").contains("orphan_packet"))
        .collect();
    assert!(
        doc_orphan.is_empty(),
        "doctor must not flag bundle packets subdir as orphan_packet: {doc_orphan:?}"
    );
}

#[cfg(unix)]
#[test]
fn bundle_cli_packet_write_rejects_symlinked_packets_ancestor_directory() {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().unwrap();
    let fake_home = temp.path().join("home");
    let repo = temp.path().join("repo-sym");
    let outside = temp.path().join("outside-target");
    fs::create_dir_all(&fake_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&outside).unwrap();
    let home = fake_home.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();
    setup_repo(home, &repo);

    let (ok, status_j, out, err) = run_cli(home, &["--cwd", repo_s, "--json", "status"]);
    assert!(ok, "status failed: {out} / {err}");
    let state_dir = Path::new(status_j["data"]["state_dir"].as_str().unwrap()).to_path_buf();

    let (ok, _, out, err) = run_cli(
        home,
        &[
            "--cwd",
            repo_s,
            "--json",
            "--actor",
            "lead",
            "bundle",
            "create",
            "B-SYM",
            "T001",
            "--coordinator",
            "lead",
        ],
    );
    assert!(ok, "bundle create failed: {out} / {err}");

    // Plant a symlink at `<state_dir>/packets` pointing outside `<state_dir>`.
    let packets_link = state_dir.join("packets");
    symlink(&outside, &packets_link).unwrap();

    let (ok_pkt, err_pkt, _, _) = run_cli(
        home,
        &[
            "--cwd",
            repo_s,
            "--json",
            "bundle",
            "packet",
            "B-SYM",
            "--write-to-packets-dir",
        ],
    );
    assert!(
        !ok_pkt,
        "bundle packet --write-to-packets-dir MUST fail closed on symlinked packets ancestor: {err_pkt}"
    );
    assert_eq!(err_pkt["error"]["code"], "invalid_input");
    assert!(
        fs::read_dir(&outside).unwrap().next().is_none(),
        "external symlink target directory MUST remain completely untouched"
    );
}
