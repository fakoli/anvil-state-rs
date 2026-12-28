#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use anvil_core::{
    ActorId, CheckCompletedData, CheckOutcomeKind, CheckReuseInputs, ClaimId,
    ClosingFindingRecordedData, ClosingFindingStatus, ClosingFindingTestPhase,
    ClosingFindingTestRecordedData, ClosingOwnerDecisionKind, ClosingOwnerDecisionRecordedData,
    ClosingRequirementResult, ClosingRequirementStatus, ClosingResultIdentity,
    ClosingReviewRecordedData, ClosingReviewStatus, PrdId, TaskId, Timestamp,
};
use anvil_store::{ClaimTaskInput, Store};
use serde_json::Value;

const GIT_CONFIG_NULL_DEVICE: &str = if cfg!(windows) { "NUL" } else { "/dev/null" };

fn anvil_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_anvil-rs"))
}

fn strip_ambient_env(cmd: &mut Command) {
    for (raw_key, _) in std::env::vars_os() {
        let key = raw_key.to_string_lossy();
        if key.starts_with("GIT_")
            || key.starts_with("ANVIL_")
            || key.starts_with("CLAUDE")
            || key.starts_with("CODEX_")
            || key.starts_with("ANTIGRAVITY_")
            || key.starts_with("AGY_")
            || key.starts_with("PI_")
        {
            cmd.env_remove(&raw_key);
        }
    }
    for key in ["XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME"] {
        cmd.env_remove(key);
    }
}

fn git_cmd(dir: &Path, home: &Path, args: &[&str]) -> String {
    let mut cmd = Command::new("git");
    strip_ambient_env(&mut cmd);
    let out = cmd
        .current_dir(dir)
        .env("HOME", home)
        .env("GIT_AUTHOR_NAME", "Anvil Test")
        .env("GIT_AUTHOR_EMAIL", "anvil@example.test")
        .env("GIT_COMMITTER_NAME", "Anvil Test")
        .env("GIT_COMMITTER_EMAIL", "anvil@example.test")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", GIT_CONFIG_NULL_DEVICE)
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {:?} failed: stdout={} stderr={}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn init_git_repo(repo_dir: &Path, home: &Path) -> String {
    fs::create_dir_all(repo_dir).unwrap();
    fs::create_dir_all(home).unwrap();
    git_cmd(repo_dir, home, &["init", "-q", "-b", "main"]);
    fs::write(repo_dir.join("README.md"), "# Closing CLI test repo\n").unwrap();
    git_cmd(repo_dir, home, &["add", "README.md"]);
    git_cmd(repo_dir, home, &["commit", "-q", "-m", "initial commit"]);
    git_cmd(repo_dir, home, &["rev-parse", "HEAD"])
}

fn run_cli_raw(
    cwd: &Path,
    home: &Path,
    state_dir: &Path,
    extra_env: &[(&str, &str)],
    args: &[&str],
) -> (bool, String, String) {
    let mut cmd = anvil_bin();
    strip_ambient_env(&mut cmd);
    cmd.current_dir(cwd)
        .env("HOME", home)
        .env("ANVIL_RS_HOME", home.join(".anvil-rs"))
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", GIT_CONFIG_NULL_DEVICE)
        .arg("--state-dir")
        .arg(state_dir);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let out = cmd.args(args).output().expect("spawn anvil-rs");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn run_cli_json(
    cwd: &Path,
    home: &Path,
    state_dir: &Path,
    extra_env: &[(&str, &str)],
    args: &[&str],
) -> (bool, Value) {
    let mut full_args = vec!["--json"];
    full_args.extend_from_slice(args);
    let (ok, stdout, stderr) = run_cli_raw(cwd, home, state_dir, extra_env, &full_args);
    let raw = if !stdout.trim().is_empty() {
        stdout
    } else {
        stderr
    };
    let parsed: Value = serde_json::from_str(&raw).unwrap_or_else(|err| {
        panic!(
            "expected valid JSON from anvil-rs {:?}, got err={err}, raw={raw:?}",
            args
        )
    });
    (ok, parsed)
}

fn sample_prd_markdown(title: &str) -> String {
    format!(
        "# {title}\n\n\
## Summary\n\
Users need reliable delivery verification.\n\n\
## Goals\n\
- Verify delivered work cleanly.\n\n\
## Requirements\n\
- R001: First user requirement.\n\
- R002: Second user requirement.\n\
- R003: Third user requirement.\n\
- R004: Fourth user requirement.\n\n\
## Features\n\
### F001: Core Delivery\n\
Deliver the core feature.\n\n\
**Requirements:** R001, R002, R003, R004\n\n\
## Tasks\n\
### T001: Implement core feature\n\
**Feature:** F001\n\
**Likely files:** README.md\n\n\
**Acceptance criteria:**\n\
- Feature works.\n\n\
**Verification:**\n\
- `cargo test --locked -p demo`\n"
    )
}

fn setup_planned_prd(repo_dir: &Path, home: &Path, state_dir: &Path, prd_id: &str, title: &str) {
    let prd_file = repo_dir.join(format!("{prd_id}.md"));
    fs::write(&prd_file, sample_prd_markdown(title)).unwrap();
    let (ok, val) = run_cli_json(
        repo_dir,
        home,
        state_dir,
        &[],
        &[
            "prd",
            "parse",
            "--id",
            prd_id,
            "--file",
            prd_file.to_str().unwrap(),
        ],
    );
    assert!(ok, "prd parse failed: {val}");
    let (ok, val) = run_cli_json(
        repo_dir,
        home,
        state_dir,
        &[],
        &["prd", "approve", "--id", prd_id],
    );
    assert!(ok, "prd approve failed: {val}");
    let (ok, val) = run_cli_json(repo_dir, home, state_dir, &[], &["--prd", prd_id, "plan"]);
    assert!(ok, "plan failed: {val}");
}

fn mark_task_done_with_check(
    store: &Store,
    task_id: &TaskId,
    commit_sha: &str,
    tree_oid: &str,
    now: Timestamp,
) {
    let actor = ActorId::new("tester").unwrap();
    let claim_id = ClaimId::new(format!(
        "CLM-{}",
        task_id.as_str().replace(':', "-").to_ascii_lowercase()
    ))
    .unwrap();
    store
        .claim_task(ClaimTaskInput {
            claim_id: claim_id.clone(),
            task_id: task_id.clone(),
            holder: actor.clone(),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 7200,
            identity: Default::default(),
            now,
        })
        .unwrap();
    let reuse_inputs = CheckReuseInputs {
        tree: tree_oid.to_owned(),
        command: "cargo test --locked -p demo".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        program_version: "test".to_owned(),
        setup_commands: Vec::new(),
        check_env: BTreeMap::new(),
    };
    let reuse_key = reuse_inputs.reuse_key().unwrap();
    let result = CheckCompletedData {
        result_id: format!("CHKRES-{}", task_id.as_str().replace(':', "-")),
        check_id: None,
        task_id: task_id.clone(),
        claim_id: Some(claim_id.clone()),
        commit_sha: Some(commit_sha.to_owned()),
        reuse_inputs,
        reuse_key,
        outcome: CheckOutcomeKind::Passed,
        exit_code: Some(0),
        test_count: Some(1),
        duration_ms: 5,
        output_extract: "ok".to_owned(),
        next_step: None,
        reused_from_result_id: None,
        attempt_count: 1,
        host_id: None,
        os: None,
        arch: None,
    };
    let _ = store
        .commit_automatic_submit_pass(
            task_id,
            Some(&claim_id),
            vec![result],
            actor,
            now.checked_add_secs(1).unwrap(),
        )
        .unwrap();
}

#[test]
fn closing_cli_t105_ac1_all_six_delivery_states_and_finding_details() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    let home = tmp.path().join("home");
    let state_dir = tmp.path().join("state");
    let _base_sha = init_git_repo(&repo_dir, &home);

    let (ok, init_val) = run_cli_json(
        &repo_dir,
        &home,
        &state_dir,
        &[],
        &["init", "--name", "closing-cli-test"],
    );
    assert!(ok, "init failed: {init_val}");

    setup_planned_prd(&repo_dir, &home, &state_dir, "PRD-default", "Delivery Demo");

    // 1) BUILDING: task T001 is still Ready.
    let (ok, status_json) = run_cli_json(&repo_dir, &home, &state_dir, &[], &["status"]);
    assert!(ok, "status failed: {status_json}");
    let delivery = &status_json["data"]["prds"][0]["delivery"];
    assert_eq!(delivery["state"], "building");
    let (ok, status_text, _) = run_cli_raw(&repo_dir, &home, &state_dir, &[], &["status"]);
    assert!(ok);
    assert!(status_text.contains("PRD-default: building"));

    let (ok, show_json) = run_cli_json(
        &repo_dir,
        &home,
        &state_dir,
        &[],
        &["prd", "show", "--id", "PRD-default"],
    );
    assert!(ok, "prd show failed: {show_json}");
    assert_eq!(show_json["data"]["delivery"]["state"], "building");
    let (ok, show_text, _) = run_cli_raw(
        &repo_dir,
        &home,
        &state_dir,
        &[],
        &["prd", "show", "--id", "PRD-default"],
    );
    assert!(ok);
    assert!(show_text.contains("Delivery: building"));

    // 2) WAITING_TO_LAND: finish T001 on an unlanded branch commit and populate waiter progress.
    git_cmd(&repo_dir, &home, &["checkout", "-q", "-b", "feat/t001"]);
    fs::write(repo_dir.join("README.md"), "# Delivered change\n").unwrap();
    git_cmd(&repo_dir, &home, &["add", "README.md"]);
    git_cmd(&repo_dir, &home, &["commit", "-q", "-m", "implement T001"]);
    let unlanded_sha = git_cmd(&repo_dir, &home, &["rev-parse", "HEAD"]);
    let unlanded_tree = git_cmd(&repo_dir, &home, &["rev-parse", "HEAD^{tree}"]);
    git_cmd(&repo_dir, &home, &["checkout", "-q", "main"]);

    let store = Store::open(&state_dir).unwrap();
    let now = Timestamp::now();
    let t001 = TaskId::new("T001").unwrap();
    mark_task_done_with_check(&store, &t001, &unlanded_sha, &unlanded_tree, now);

    // Populate `<state_dir>/check-runner/closing-waiter.state` to exercise pending age, fetch error, and runner status.
    let runner_dir = state_dir.join("check-runner");
    fs::create_dir_all(&runner_dir).unwrap();
    let waiter_text = format!(
        "version=1\n\
pid=999999\n\
running=false\n\
last_fetch_at={}\n\
last_fetch_ok=false\n\
last_fetch_error=remote fetch timed out\n\
consecutive_fetch_failures=2\n\
fetch_failure_notice_emitted=false\n\
prd_wait_since=PRD-default={}\n",
        now.to_rfc3339_z(),
        now.to_rfc3339_z()
    );
    fs::write(runner_dir.join("closing-waiter.state"), waiter_text).unwrap();

    let (ok, status_json) = run_cli_json(&repo_dir, &home, &state_dir, &[], &["status"]);
    assert!(ok);
    let delivery = &status_json["data"]["prds"][0]["delivery"];
    assert_eq!(delivery["state"], "waiting_to_land");
    assert!(delivery["progress"]["pending_age_secs"].is_u64());
    assert_eq!(delivery["progress"]["last_fetch_ok"], false);
    assert_eq!(
        delivery["progress"]["last_fetch_error"],
        "remote fetch timed out"
    );
    assert_eq!(delivery["progress"]["runner_running"], false);

    let (ok, status_text, _) = run_cli_raw(&repo_dir, &home, &state_dir, &[], &["status"]);
    assert!(ok);
    assert!(status_text.contains("waiting_to_land"));
    assert!(status_text.contains("pending_age="));
    assert!(status_text.contains("fetch=error@"));
    assert!(status_text.contains("runner=idle"));

    let (ok, show_json) = run_cli_json(
        &repo_dir,
        &home,
        &state_dir,
        &[],
        &["prd", "show", "--id", "PRD-default"],
    );
    assert!(ok);
    assert_eq!(show_json["data"]["delivery"]["state"], "waiting_to_land");
    assert_eq!(
        show_json["data"]["delivery"]["progress"]["last_fetch_error"],
        "remote fetch timed out"
    );

    // 3) IN_REVIEW: merge feat/t001 onto main and record Due closing review.
    git_cmd(&repo_dir, &home, &["merge", "-q", "--ff-only", "feat/t001"]);
    let landed_sha = git_cmd(&repo_dir, &home, &["rev-parse", "HEAD"]);
    let prd_id = PrdId::new("PRD-default").unwrap();
    let actor = ActorId::new("tester").unwrap();
    let mut task_commits = BTreeMap::new();
    task_commits.insert(t001.clone(), landed_sha.clone());
    let identity = ClosingResultIdentity {
        prd_id: prd_id.clone(),
        approved_revision: 1,
        task_commits: task_commits.clone(),
    };
    let result_key = identity.result_key().unwrap();
    let review_id = identity.review_id().unwrap();
    store
        .record_closing_review(
            ClosingReviewRecordedData {
                review_id: review_id.clone(),
                prd_id: prd_id.clone(),
                approved_revision: 1,
                result_key: result_key.clone(),
                task_commits: task_commits.clone(),
                integrated_commit: landed_sha.clone(),
                status: ClosingReviewStatus::Due,
                manual: false,
                reason: None,
                requirement_results: Vec::new(),
            },
            actor.clone(),
            now.checked_add_secs(2).unwrap(),
        )
        .unwrap();

    let (ok, status_json) = run_cli_json(&repo_dir, &home, &state_dir, &[], &["status"]);
    assert!(ok);
    assert_eq!(
        status_json["data"]["prds"][0]["delivery"]["state"],
        "in_review"
    );
    assert_eq!(
        status_json["data"]["prds"][0]["delivery"]["review_id"],
        review_id
    );

    let (ok, show_json) = run_cli_json(
        &repo_dir,
        &home,
        &state_dir,
        &[],
        &["prd", "show", "--id", "PRD-default"],
    );
    assert!(ok);
    assert_eq!(show_json["data"]["delivery"]["state"], "in_review");
    assert_eq!(show_json["data"]["delivery"]["review_id"], review_id);

    // 4) OPEN_FINDINGS: complete review with requirement proofs + confirmed in-plan finding + test + linked task + outside-PRD findings.
    store
        .record_closing_review(
            ClosingReviewRecordedData {
                review_id: review_id.clone(),
                prd_id: prd_id.clone(),
                approved_revision: 1,
                result_key,
                task_commits,
                integrated_commit: landed_sha.clone(),
                status: ClosingReviewStatus::Completed,
                manual: false,
                reason: None,
                requirement_results: vec![
                    ClosingRequirementResult {
                        requirement_id: "R001".to_owned(),
                        status: ClosingRequirementStatus::Shown,
                        test_command: Some("cargo test --locked r001".to_owned()),
                        reason: Some("Verified end-to-end.".to_owned()),
                    },
                    ClosingRequirementResult {
                        requirement_id: "R002".to_owned(),
                        status: ClosingRequirementStatus::NotShown,
                        test_command: None,
                        reason: Some("No direct runtime check.".to_owned()),
                    },
                    ClosingRequirementResult {
                        requirement_id: "R003".to_owned(),
                        status: ClosingRequirementStatus::ReportedNotMet,
                        test_command: None,
                        reason: Some("Reviewer noted gap without repro.".to_owned()),
                    },
                    ClosingRequirementResult {
                        requirement_id: "R004".to_owned(),
                        status: ClosingRequirementStatus::Broken,
                        test_command: Some("cargo test --locked export_final_row".to_owned()),
                        reason: Some("Confirmed failing test.".to_owned()),
                    },
                ],
            },
            actor.clone(),
            now.checked_add_secs(3).unwrap(),
        )
        .unwrap();

    let linked_task_id = TaskId::new("T002").unwrap();
    store
        .record_closing_finding(
            ClosingFindingRecordedData {
                review_id: review_id.clone(),
                finding_id: "F001".to_owned(),
                prd_id: prd_id.clone(),
                requirement_id: Some("R004".to_owned()),
                title: "Export drops final row".to_owned(),
                user_impact: "Users lose the last exported record.".to_owned(),
                test_command: "cargo test --locked export_final_row".to_owned(),
                status: ClosingFindingStatus::Linked,
                high_impact: false,
                status_reason: None,
                test_commit_ref: Some(landed_sha.clone()),
                linked_task_id: Some(linked_task_id.clone()),
                disputed_reason: None,
            },
            actor.clone(),
            now.checked_add_secs(4).unwrap(),
        )
        .unwrap();
    store
        .record_closing_finding_test(
            ClosingFindingTestRecordedData {
                review_id: review_id.clone(),
                finding_id: "F001".to_owned(),
                prd_id: prd_id.clone(),
                phase: ClosingFindingTestPhase::Confirmation,
                run_number: 1,
                commit_sha: landed_sha.clone(),
                command: "cargo test --locked export_final_row".to_owned(),
                outcome: CheckOutcomeKind::CheckFailed,
                exit_code: Some(101),
                test_count: Some(1),
                output_extract: "assertion failed: missing final exported row".to_owned(),
                duration_ms: 42,
            },
            actor.clone(),
            now.checked_add_secs(5).unwrap(),
        )
        .unwrap();
    store
        .record_closing_finding(
            ClosingFindingRecordedData {
                review_id: review_id.clone(),
                finding_id: "F002".to_owned(),
                prd_id: prd_id.clone(),
                requirement_id: None,
                title: "Legacy CSV header spacing".to_owned(),
                user_impact: "Outside-PRD cosmetic spacing difference.".to_owned(),
                test_command: "cargo test --locked legacy_csv_header".to_owned(),
                status: ClosingFindingStatus::AwaitingOwner,
                high_impact: true,
                status_reason: Some("high impact outside PRD".to_owned()),
                test_commit_ref: Some(landed_sha.clone()),
                linked_task_id: None,
                disputed_reason: None,
            },
            actor.clone(),
            now.checked_add_secs(6).unwrap(),
        )
        .unwrap();
    store
        .record_closing_finding(
            ClosingFindingRecordedData {
                review_id: review_id.clone(),
                finding_id: "F003".to_owned(),
                prd_id: prd_id.clone(),
                requirement_id: None,
                title: "Unreproduced timeout note".to_owned(),
                user_impact: "Could not reproduce locally.".to_owned(),
                test_command: "cargo test --locked timeout_note".to_owned(),
                status: ClosingFindingStatus::Unconfirmed,
                high_impact: false,
                status_reason: Some("test passed".to_owned()),
                test_commit_ref: Some(landed_sha.clone()),
                linked_task_id: None,
                disputed_reason: None,
            },
            actor.clone(),
            now.checked_add_secs(7).unwrap(),
        )
        .unwrap();

    let (ok, status_json) = run_cli_json(&repo_dir, &home, &state_dir, &[], &["status"]);
    assert!(ok);
    let delivery = &status_json["data"]["prds"][0]["delivery"];
    assert_eq!(delivery["state"], "open_findings");
    assert_eq!(delivery["counts"]["confirmed_open_findings"], 2);
    assert_eq!(delivery["counts"]["awaiting_owner_findings"], 1);
    assert_eq!(delivery["counts"]["unconfirmed_findings"], 1);
    assert_eq!(delivery["counts"]["requirements_shown"], 1);
    assert_eq!(delivery["counts"]["requirements_not_shown"], 1);
    assert_eq!(delivery["counts"]["requirements_reported_not_met"], 1);
    assert_eq!(delivery["counts"]["requirements_broken"], 1);
    // `status` stays compact and never dumps detailed findings array.
    assert!(delivery.get("findings").is_none());

    let (ok, status_text, _) = run_cli_raw(&repo_dir, &home, &state_dir, &[], &["status"]);
    assert!(ok);
    assert!(status_text.contains("open_findings"));
    assert!(status_text.contains("confirmed_open=2"));
    assert!(!status_text.contains("assertion failed: missing final exported row"));

    // `prd show` displays full finding details: test command, test result, linked work.
    let (ok, show_json) = run_cli_json(
        &repo_dir,
        &home,
        &state_dir,
        &[],
        &["prd", "show", "--id", "PRD-default"],
    );
    assert!(ok);
    assert_eq!(show_json["data"]["delivery"]["state"], "open_findings");
    let findings = show_json["data"]["delivery"]["findings"]
        .as_array()
        .unwrap();
    assert_eq!(findings.len(), 3);
    let f001 = findings.iter().find(|f| f["finding_id"] == "F001").unwrap();
    assert_eq!(f001["test_command"], "cargo test --locked export_final_row");
    assert_eq!(f001["linked_task_id"], "T002");
    assert_eq!(f001["test_runs"][0]["outcome"], "check_failed");
    assert_eq!(
        f001["test_runs"][0]["output_extract"],
        "assertion failed: missing final exported row"
    );

    let (ok, show_text, _) = run_cli_raw(
        &repo_dir,
        &home,
        &state_dir,
        &[],
        &["prd", "show", "--id", "PRD-default"],
    );
    assert!(ok);
    assert!(show_text.contains("Delivery: open_findings"));
    assert!(show_text.contains("Test command: cargo test --locked export_final_row"));
    assert!(show_text.contains("assertion failed: missing final exported row"));
    assert!(show_text.contains("Linked work: T002"));

    // 5) DELIVERED: resolve F001, record owner decision on F002, and add an open outside-PRD finding F004.
    // A finding outside the PRD must NOT hold back `delivered` (`R012`).
    store
        .record_closing_finding(
            ClosingFindingRecordedData {
                review_id: review_id.clone(),
                finding_id: "F001".to_owned(),
                prd_id: prd_id.clone(),
                requirement_id: Some("R004".to_owned()),
                title: "Export drops final row".to_owned(),
                user_impact: "Users lose the last exported record.".to_owned(),
                test_command: "cargo test --locked export_final_row".to_owned(),
                status: ClosingFindingStatus::Resolved,
                high_impact: false,
                status_reason: Some("post-fix verification passed".to_owned()),
                test_commit_ref: Some(landed_sha.clone()),
                linked_task_id: Some(linked_task_id),
                disputed_reason: None,
            },
            actor.clone(),
            now.checked_add_secs(8).unwrap(),
        )
        .unwrap();
    store
        .record_closing_owner_decision(
            ClosingOwnerDecisionRecordedData {
                review_id: review_id.clone(),
                finding_id: "F002".to_owned(),
                prd_id: prd_id.clone(),
                decision: ClosingOwnerDecisionKind::LeaveIt,
                reason: "Intentional legacy compatibility".to_owned(),
                created_task_id: None,
            },
            ActorId::new("owner-alice").unwrap(),
            now.checked_add_secs(9).unwrap(),
        )
        .unwrap();
    store
        .record_closing_finding(
            ClosingFindingRecordedData {
                review_id: review_id.clone(),
                finding_id: "F002".to_owned(),
                prd_id: prd_id.clone(),
                requirement_id: None,
                title: "Legacy CSV header spacing".to_owned(),
                user_impact: "Outside-PRD cosmetic spacing difference.".to_owned(),
                test_command: "cargo test --locked legacy_csv_header".to_owned(),
                status: ClosingFindingStatus::LeftByOwner,
                high_impact: true,
                status_reason: Some("left by owner".to_owned()),
                test_commit_ref: Some(landed_sha.clone()),
                linked_task_id: None,
                disputed_reason: None,
            },
            actor.clone(),
            now.checked_add_secs(10).unwrap(),
        )
        .unwrap();
    store
        .record_closing_finding(
            ClosingFindingRecordedData {
                review_id,
                finding_id: "F004".to_owned(),
                prd_id,
                requirement_id: None,
                title: "Unrelated helper warning".to_owned(),
                user_impact: "Outside the PRD scope.".to_owned(),
                test_command: "cargo test --locked helper_warn".to_owned(),
                status: ClosingFindingStatus::Confirmed,
                high_impact: false,
                status_reason: None,
                test_commit_ref: Some(landed_sha.clone()),
                linked_task_id: None,
                disputed_reason: None,
            },
            actor.clone(),
            now.checked_add_secs(11).unwrap(),
        )
        .unwrap();

    let (ok, status_json) = run_cli_json(&repo_dir, &home, &state_dir, &[], &["status"]);
    assert!(ok);
    let delivery = &status_json["data"]["prds"][0]["delivery"];
    assert_eq!(delivery["state"], "delivered");
    assert_eq!(delivery["counts"]["resolved_findings"], 1);
    assert_eq!(delivery["counts"]["left_by_owner_findings"], 1);
    assert_eq!(delivery["counts"]["confirmed_open_findings"], 1);
    assert_eq!(delivery["counts"]["unconfirmed_findings"], 1);

    let (ok, show_json) = run_cli_json(
        &repo_dir,
        &home,
        &state_dir,
        &[],
        &["prd", "show", "--id", "PRD-default"],
    );
    assert!(ok);
    assert_eq!(show_json["data"]["delivery"]["state"], "delivered");
    let f002 = show_json["data"]["delivery"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["finding_id"] == "F002")
        .unwrap();
    assert_eq!(f002["owner_decision"]["decision"], "leave_it");
    assert_eq!(f002["owner_decision"]["actor"], "owner-alice");
    assert_eq!(
        f002["owner_decision"]["reason"],
        "Intentional legacy compatibility"
    );

    let (ok, show_text, _) = run_cli_raw(
        &repo_dir,
        &home,
        &state_dir,
        &[],
        &["prd", "show", "--id", "PRD-default"],
    );
    assert!(ok);
    assert!(show_text.contains("Delivery: delivered"));
    assert!(show_text.contains("Owner decision: leave_it by owner-alice"));
    assert!(show_text.contains("Intentional legacy compatibility"));

    // 6) NOT_REVIEWED: second PRD with explicit NotReviewed reason.
    setup_planned_prd(&repo_dir, &home, &state_dir, "PRD-norev", "No Reviewer PRD");
    let norev_prd = PrdId::new("PRD-norev").unwrap();
    let norev_task = TaskId::new("norev:T001").unwrap();
    mark_task_done_with_check(&store, &norev_task, &landed_sha, &unlanded_tree, now);
    let mut norev_commits = BTreeMap::new();
    norev_commits.insert(norev_task, landed_sha.clone());
    let norev_identity = ClosingResultIdentity {
        prd_id: norev_prd.clone(),
        approved_revision: 1,
        task_commits: norev_commits.clone(),
    };
    let norev_key = norev_identity.result_key().unwrap();
    let norev_review_id = norev_identity.review_id().unwrap();
    store
        .record_closing_review(
            ClosingReviewRecordedData {
                review_id: norev_review_id,
                prd_id: norev_prd,
                approved_revision: 1,
                result_key: norev_key,
                task_commits: norev_commits,
                integrated_commit: landed_sha,
                status: ClosingReviewStatus::NotReviewed,
                manual: false,
                reason: Some("no closing reviewer configured".to_owned()),
                requirement_results: Vec::new(),
            },
            actor,
            now.checked_add_secs(12).unwrap(),
        )
        .unwrap();

    let (ok, status_json) = run_cli_json(&repo_dir, &home, &state_dir, &[], &["status"]);
    assert!(ok);
    let norev_entry = status_json["data"]["prds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["prd_id"] == "PRD-norev")
        .unwrap();
    assert_eq!(norev_entry["delivery"]["state"], "not_reviewed");
    assert_eq!(
        norev_entry["delivery"]["reason"],
        "no closing reviewer configured"
    );

    let (ok, show_text, _) = run_cli_raw(
        &repo_dir,
        &home,
        &state_dir,
        &[],
        &["prd", "show", "--id", "PRD-norev"],
    );
    assert!(ok);
    assert!(show_text.contains("Delivery: not_reviewed"));
    assert!(show_text.contains("no closing reviewer configured"));
}

#[test]
fn closing_cli_t105_ac2_prd_close_manual_idempotent_and_closing_guard() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    let home = tmp.path().join("home");
    let state_dir = tmp.path().join("state");
    let landed_sha = init_git_repo(&repo_dir, &home);
    let landed_tree = git_cmd(&repo_dir, &home, &["rev-parse", "HEAD^{tree}"]);

    let (ok, init_val) = run_cli_json(
        &repo_dir,
        &home,
        &state_dir,
        &[],
        &["init", "--name", "manual-close-test"],
    );
    assert!(ok, "init failed: {init_val}");

    setup_planned_prd(
        &repo_dir,
        &home,
        &state_dir,
        "PRD-history",
        "Historical Landed PRD",
    );

    let store = Store::open(&state_dir).unwrap();
    let now = Timestamp::now();
    let task_id = TaskId::new("history:T001").unwrap();
    mark_task_done_with_check(&store, &task_id, &landed_sha, &landed_tree, now);

    // Before `prd close`, delivery state is `not_reviewed`.
    let (ok, show_before) = run_cli_json(
        &repo_dir,
        &home,
        &state_dir,
        &[],
        &["prd", "show", "--id", "PRD-history"],
    );
    assert!(ok);
    assert_eq!(show_before["data"]["delivery"]["state"], "not_reviewed");

    // Closing process guard (`ANVIL_RS_CLOSING=1`) must refuse `prd close` without mutating state.
    let (ok, refused_val) = run_cli_json(
        &repo_dir,
        &home,
        &state_dir,
        &[("ANVIL_RS_CLOSING", "1")],
        &["prd", "close", "PRD-history"],
    );
    assert!(!ok, "prd close must be refused under ANVIL_RS_CLOSING=1");
    assert_eq!(refused_val["ok"], false);
    assert!(
        store
            .list_closing_reviews(Some(&PrdId::new("PRD-history").unwrap()))
            .unwrap()
            .is_empty()
    );

    // First manual `prd close` creates one Due review.
    let (ok, first_close) = run_cli_json(
        &repo_dir,
        &home,
        &state_dir,
        &[],
        &["prd", "close", "PRD-history"],
    );
    assert!(ok, "first prd close failed: {first_close}");
    assert_eq!(first_close["data"]["prd_id"], "PRD-history");
    assert_eq!(first_close["data"]["status"], "due");
    assert_eq!(first_close["data"]["manual"], true);
    assert_eq!(first_close["data"]["created"], true);
    assert_eq!(first_close["data"]["approved_revision"], 1);
    assert_eq!(first_close["data"]["integrated_commit"], landed_sha);
    let review_id = first_close["data"]["review_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let result_key = first_close["data"]["result_key"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(!review_id.is_empty());
    assert!(!result_key.is_empty());

    // Second manual `prd close` (using `--id`) returns the same active review without creating a second one.
    let (ok, second_close) = run_cli_json(
        &repo_dir,
        &home,
        &state_dir,
        &[],
        &["prd", "close", "--id", "PRD-history"],
    );
    assert!(ok, "second prd close failed: {second_close}");
    assert_eq!(second_close["data"]["created"], false);
    assert_eq!(second_close["data"]["review_id"], review_id);
    assert_eq!(second_close["data"]["result_key"], result_key);

    let reviews = store
        .list_closing_reviews(Some(&PrdId::new("PRD-history").unwrap()))
        .unwrap();
    assert_eq!(reviews.len(), 1);
    assert_eq!(reviews[0].review_id, review_id);

    // New manual close launches a detached worker; without a configured reviewer it
    // eventually settles to `not_reviewed` with a "no reviewer" reason.
    let mut settled = None;
    for _ in 0..100 {
        let (ok, status_after) = run_cli_json(&repo_dir, &home, &state_dir, &[], &["status"]);
        assert!(ok);
        let delivery = &status_after["data"]["prds"][0]["delivery"];
        if delivery["state"] == "not_reviewed" {
            settled = Some(delivery.clone());
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let delivery = settled.expect("manual close worker did not settle to not_reviewed");
    assert!(
        delivery["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("no reviewer"),
        "unexpected not_reviewed reason: {delivery}"
    );
}

#[cfg(unix)]
#[test]
fn closing_cli_t105_manual_close_worker_qualification_and_review() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    let home = tmp.path().join("home");
    let state_dir = tmp.path().join("state");
    let landed_sha = init_git_repo(&repo_dir, &home);
    let landed_tree = git_cmd(&repo_dir, &home, &["rev-parse", "HEAD^{tree}"]);

    let (ok, init_val) = run_cli_json(
        &repo_dir,
        &home,
        &state_dir,
        &[],
        &["init", "--name", "manual-close-worker-test"],
    );
    assert!(ok, "init failed: {init_val}");

    setup_planned_prd(&repo_dir, &home, &state_dir, "PRD-old", "Old Landed PRD");
    setup_planned_prd(
        &repo_dir,
        &home,
        &state_dir,
        "PRD-other",
        "Other Landed PRD",
    );

    let store = Store::open(&state_dir).unwrap();
    let now = Timestamp::now();
    mark_task_done_with_check(
        &store,
        &TaskId::new("old:T001").unwrap(),
        &landed_sha,
        &landed_tree,
        now,
    );
    mark_task_done_with_check(
        &store,
        &TaskId::new("other:T001").unwrap(),
        &landed_sha,
        &landed_tree,
        now,
    );

    let old_prd = PrdId::new("PRD-old").unwrap();
    let actor = ActorId::new("tester").unwrap();
    anvil_actions::closing::record_manual_closing_due_outcome(
        &store, &repo_dir, "main", &old_prd, &actor, now,
    )
    .unwrap();
    let old_review_id = store.list_closing_reviews(Some(&old_prd)).unwrap()[0]
        .review_id
        .clone();
    let git_before = git_cmd(&repo_dir, &home, &["status", "--porcelain"]);

    let anvil_home = home.join(".anvil-rs");
    fs::create_dir_all(&anvil_home).unwrap();
    fs::write(
        anvil_home.join("config.yaml"),
        "closing_reviewer: \"pi local/demo high\"\n",
    )
    .unwrap();

    let bin_dir = tmp.path().join("bin");
    fs::create_dir_all(&bin_dir).unwrap();
    let launch_log = tmp.path().join("pi-launches.log");
    let stub_path = bin_dir.join("pi");
    fs::write(
        &stub_path,
        format!(
            r#"#!/bin/sh
echo launch >> "{log}"
if [ ! -f INSTRUCTIONS.md ]; then
  mkdir -p tests
  printf '#!/bin/sh\nexit 0\n' > tests/probe.sh
  chmod +x tests/probe.sh
  printf 'PASS\n' > test_run.log
  printf '{{"findings":[]}}' > findings.json
else
  printf '{{}}\n' > findings.json
fi
"#,
            log = launch_log.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&stub_path, fs::Permissions::from_mode(0o755)).unwrap();
    let path_env = format!("{}:/usr/bin:/bin", bin_dir.display());
    let extra_env = [("PATH", path_env.as_str())];

    // A status read must not start the closing worker.
    let (ok, status_start) = run_cli_json(&repo_dir, &home, &state_dir, &extra_env, &["status"]);
    assert!(ok, "status failed: {status_start}");
    assert_eq!(
        fs::read_to_string(&launch_log)
            .unwrap_or_default()
            .lines()
            .count(),
        0,
        "status read must not launch the worker"
    );

    // Manual positional close with --main-ref, then --id, both reuse the old Due ID.
    let (ok, first_close) = run_cli_json(
        &repo_dir,
        &home,
        &state_dir,
        &extra_env,
        &["prd", "close", "PRD-old", "--main-ref", "main"],
    );
    assert!(ok, "first close failed: {first_close}");
    assert_eq!(first_close["data"]["review_id"], old_review_id);
    assert_eq!(first_close["data"]["created"], false);
    let (ok, second_close) = run_cli_json(
        &repo_dir,
        &home,
        &state_dir,
        &extra_env,
        &["prd", "close", "--id", "PRD-old"],
    );
    assert!(ok, "second close failed: {second_close}");
    assert_eq!(second_close["data"]["review_id"], old_review_id);
    assert_eq!(second_close["data"]["created"], false);

    let mut settled = None;
    for _ in 0..100 {
        let (ok, status_after) =
            run_cli_json(&repo_dir, &home, &state_dir, &extra_env, &["status"]);
        assert!(ok, "status failed: {status_after}");
        let old_entry = status_after["data"]["prds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["prd_id"] == "PRD-old")
            .unwrap();
        if old_entry["delivery"]["state"] == "not_reviewed" {
            settled = Some(old_entry["delivery"].clone());
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let delivery = settled.expect("worker did not settle PRD-old to not_reviewed");
    assert!(
        delivery["reason"]
            .as_str()
            .unwrap_or_default()
            .contains("closing report"),
        "unexpected not_reviewed reason: {delivery}"
    );

    let launches = fs::read_to_string(&launch_log).unwrap_or_default();
    assert_eq!(
        launches.lines().count(),
        2,
        "expected only qualification and review launches, got: {launches:?}"
    );
    assert!(
        store
            .list_closing_reviews(Some(&PrdId::new("PRD-other").unwrap()))
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        git_cmd(&repo_dir, &home, &["status", "--porcelain"]),
        git_before
    );
}

#[test]
fn closing_cli_t105_packet_stays_silent_about_closing() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    let home = tmp.path().join("home");
    let state_dir = tmp.path().join("state");
    let _base_sha = init_git_repo(&repo_dir, &home);

    let (ok, _) = run_cli_json(
        &repo_dir,
        &home,
        &state_dir,
        &[],
        &["init", "--name", "quiet-packet-test"],
    );
    assert!(ok);
    setup_planned_prd(&repo_dir, &home, &state_dir, "PRD-default", "Quiet Packet");

    let (ok, packet_text, _) = run_cli_raw(&repo_dir, &home, &state_dir, &[], &["packet", "T001"]);
    assert!(ok);
    assert!(!packet_text.contains("Delivery:"));
    assert!(!packet_text.contains("closing review"));

    let (ok, packet_json) = run_cli_json(&repo_dir, &home, &state_dir, &[], &["packet", "T001"]);
    assert!(ok);
    assert!(packet_json["data"].get("delivery").is_none());
}

#[test]
fn closing_cli_t105_r1_review_regressions_squash_draft_and_not_reviewed_label() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    let home = tmp.path().join("home");
    let state_dir = tmp.path().join("state");
    let _base_sha = init_git_repo(&repo_dir, &home);

    let (ok, _) = run_cli_json(
        &repo_dir,
        &home,
        &state_dir,
        &[],
        &["init", "--name", "r1-regressions-test"],
    );
    assert!(ok);

    // 1) F001: Squash-merged commit on `main` (distinct SHA, matching patch-id) is recognized as landed.
    setup_planned_prd(
        &repo_dir,
        &home,
        &state_dir,
        "PRD-squash",
        "Squash Merge PRD",
    );
    git_cmd(&repo_dir, &home, &["checkout", "-q", "-b", "feat/squash"]);
    fs::write(repo_dir.join("README.md"), "# Squashed delivery change\n").unwrap();
    git_cmd(&repo_dir, &home, &["add", "README.md"]);
    git_cmd(&repo_dir, &home, &["commit", "-q", "-m", "branch commit"]);
    let branch_sha = git_cmd(&repo_dir, &home, &["rev-parse", "HEAD"]);
    let branch_tree = git_cmd(&repo_dir, &home, &["rev-parse", "HEAD^{tree}"]);
    git_cmd(&repo_dir, &home, &["checkout", "-q", "main"]);

    let store = Store::open(&state_dir).unwrap();
    let now = Timestamp::now();
    let squash_task = TaskId::new("squash:T001").unwrap();
    mark_task_done_with_check(&store, &squash_task, &branch_sha, &branch_tree, now);

    // Before squash merge, state is waiting_to_land.
    let (ok, before_squash) = run_cli_json(
        &repo_dir,
        &home,
        &state_dir,
        &[],
        &["prd", "show", "--id", "PRD-squash"],
    );
    assert!(ok);
    assert_eq!(
        before_squash["data"]["delivery"]["state"],
        "waiting_to_land"
    );

    // Squash-merge onto `main` (new SHA, not an ancestor of branch_sha).
    git_cmd(
        &repo_dir,
        &home,
        &["merge", "-q", "--squash", "feat/squash"],
    );
    git_cmd(
        &repo_dir,
        &home,
        &["commit", "-q", "-m", "squash feat/squash"],
    );
    let main_sha = git_cmd(&repo_dir, &home, &["rev-parse", "HEAD"]);
    assert_ne!(main_sha, branch_sha);

    let (ok, after_squash) = run_cli_json(
        &repo_dir,
        &home,
        &state_dir,
        &[],
        &["prd", "show", "--id", "PRD-squash"],
    );
    assert!(ok);
    assert_eq!(after_squash["data"]["delivery"]["state"], "not_reviewed");

    // 2) F003: Canonical `not reviewed: no reviewer set` is NOT double-prefixed.
    let squash_prd = PrdId::new("PRD-squash").unwrap();
    let mut task_commits = BTreeMap::new();
    task_commits.insert(squash_task, branch_sha);
    let identity = ClosingResultIdentity {
        prd_id: squash_prd.clone(),
        approved_revision: 1,
        task_commits: task_commits.clone(),
    };
    store
        .record_closing_review(
            ClosingReviewRecordedData {
                review_id: identity.review_id().unwrap(),
                prd_id: squash_prd,
                approved_revision: 1,
                result_key: identity.result_key().unwrap(),
                task_commits,
                integrated_commit: main_sha,
                status: ClosingReviewStatus::NotReviewed,
                manual: false,
                reason: Some("not reviewed: no reviewer set".to_owned()),
                requirement_results: Vec::new(),
            },
            ActorId::new("tester").unwrap(),
            now.checked_add_secs(5).unwrap(),
        )
        .unwrap();

    let (ok, norev_show) = run_cli_json(
        &repo_dir,
        &home,
        &state_dir,
        &[],
        &["prd", "show", "--id", "PRD-squash"],
    );
    assert!(ok);
    assert_eq!(
        norev_show["data"]["delivery"]["summary_label"],
        "not reviewed: no reviewer set"
    );
    let (ok, norev_text, _) = run_cli_raw(
        &repo_dir,
        &home,
        &state_dir,
        &[],
        &["prd", "show", "--id", "PRD-squash"],
    );
    assert!(ok);
    assert!(norev_text.contains("Delivery: not_reviewed (not reviewed: no reviewer set)"));
    assert!(!norev_text.contains("not reviewed: not reviewed:"));

    // 3) F002: Parsing a new unapproved draft rev 2 returns delivery state to `building` (matching `prd close`).
    let base_digest = norev_show["data"]["source_sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    let updated_prd = repo_dir.join("PRD-squash.md");
    let mut revised = sample_prd_markdown("Squash Merge PRD v2");
    revised.push_str("\n<!-- rev 2 draft -->\n");
    fs::write(&updated_prd, revised).unwrap();
    let (ok, parse_rev2) = run_cli_json(
        &repo_dir,
        &home,
        &state_dir,
        &[],
        &[
            "prd",
            "parse",
            "--id",
            "PRD-squash",
            "--file",
            updated_prd.to_str().unwrap(),
            "--base-revision",
            "1",
            "--base-digest",
            &base_digest,
        ],
    );
    assert!(ok, "parse rev 2 failed: {parse_rev2}");
    let (ok, draft_show) = run_cli_json(
        &repo_dir,
        &home,
        &state_dir,
        &[],
        &["prd", "show", "--id", "PRD-squash"],
    );
    assert!(ok);
    assert_eq!(draft_show["data"]["delivery"]["state"], "building");
}

// Exercise the installed command path, with a bounded local substitute for the model.
#[cfg(unix)]
mod dispatch {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    struct Project {
        _dir: tempfile::TempDir,
        repo: PathBuf,
        home: PathBuf,
        state: PathBuf,
        path: String,
    }

    fn eventually(mut condition: impl FnMut() -> bool) {
        let start = Instant::now();
        while !condition() {
            assert!(
                start.elapsed() < Duration::from_secs(12),
                "background worker did not progress"
            );
            std::thread::sleep(Duration::from_millis(40));
        }
    }

    impl Project {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let repo = dir.path().join("repo");
            let home = dir.path().join("home");
            let state = dir.path().join("state");
            init_git_repo(&repo, &home);
            let bin = dir.path().join("bin");
            fs::create_dir(&bin).unwrap();
            let path = format!("{}:/usr/bin:/bin", bin.display());
            let project = Self {
                _dir: dir,
                repo,
                home,
                state,
                path,
            };
            project.call(&project.repo, &["init", "--name", "local-queue"]);
            let config = project.home.join(".anvil-rs");
            fs::create_dir_all(&config).unwrap();
            fs::write(
                config.join("config.yaml"),
                "closing_reviewer: \"pi local/demo high\"\n",
            )
            .unwrap();
            fs::write(
                bin.join("pi"),
                r#"#!/bin/sh
set -eu
cat >/dev/null
test "$ANVIL_RS_CLOSING" = 1
if test ! -f INSTRUCTIONS.md; then
    mkdir tests
    echo true > tests/probe.sh
    echo PASS > test_run.log
    echo '{"findings":[]}' > findings.json
    exit 0
fi
id=$(sed -n 's/.*"prd_id": "\([^"]*\)".*/\1/p' INSTRUCTIONS.md)
echo "$id" >> "$HOME/calls"
if ! mkdir "$HOME/active"; then touch "$HOME/overlap"; exit 1; fi
trap 'rmdir "$HOME/active"' EXIT
echo "$PPID" > "$HOME/supervisor"
limit=0
while test -e "$HOME/pause"; do
    limit=$((limit + 1))
    if test "$limit" -gt 220; then exit 1; fi
    sleep 0.05
done
case "$id" in
    PRD-bad) exit 1 ;;
    PRD-retry) if test ! -e "$HOME/once"; then touch "$HOME/once"; exit 1; fi ;;
esac
{
    echo '{'
    sed -n '/^  "prd_id":/p; /^  "review_id":/p; /^  "integrated_commit":/p' INSTRUCTIONS.md
    echo '"findings":[],"requirements":['
    for req in R001 R002 R003 R004; do
        if test "$req" != R001; then echo ','; fi
        printf '{"req_id":"%s","status":"met","test_command":"pytest -q"}' "$req"
    done
    echo ']}'
} > findings.json
"#,
            )
            .unwrap();
            fs::write(bin.join("pytest"), "#!/bin/sh\necho '1 passed in 0.01s'\n").unwrap();
            for name in ["pi", "pytest"] {
                fs::set_permissions(bin.join(name), fs::Permissions::from_mode(0o755)).unwrap();
            }
            project
        }

        fn call(&self, cwd: &Path, args: &[&str]) -> Value {
            let (ok, value) =
                run_cli_json(cwd, &self.home, &self.state, &[("PATH", &self.path)], args);
            assert!(ok, "{args:?}: {value}");
            value["data"].clone()
        }

        fn plan(&self, slug: &str) {
            let prd = format!("PRD-{slug}");
            let markdown = self.home.join(format!("{slug}.md"));
            fs::write(
                &markdown,
                sample_prd_markdown(slug)
                    .replace("cargo test --locked -p demo", "git diff --check"),
            )
            .unwrap();
            self.call(
                &self.repo,
                &[
                    "prd",
                    "parse",
                    "--id",
                    &prd,
                    "--file",
                    markdown.to_str().unwrap(),
                ],
            );
            self.call(&self.repo, &["prd", "approve", "--id", &prd]);
            self.call(&self.repo, &["--prd", &prd, "plan"]);
        }

        fn submit(&self, slug: &str, reused: bool) -> String {
            self.plan(slug);
            self.submit_task(&format!("{slug}:T001"), reused)
        }

        fn submit_task(&self, task: &str, reused: bool) -> String {
            let claim = self.call(
                &self.repo,
                &["--actor", "test-author", "claim", task, "--worktree"],
            );
            let tree = PathBuf::from(claim["worktree_path"].as_str().unwrap());
            fs::write(tree.join("README.md"), "updated\n").unwrap();
            git_cmd(&tree, &self.home, &["add", "README.md"]);
            git_cmd(&tree, &self.home, &["commit", "-qm", task, "--allow-empty"]);
            let submit = self.call(&tree, &["--actor", "test-author", "submit", task, "--wait"]);
            assert_eq!(submit["status"], "done", "{submit}");
            assert_eq!(submit["checks"][0]["reused"], reused, "{submit}");
            git_cmd(&tree, &self.home, &["rev-parse", "HEAD"])
        }

        fn land(&self, slug: &str, sha: &str) {
            git_cmd(&self.repo, &self.home, &["merge", "--ff-only", sha]);
            self.call(
                &self.repo,
                &[
                    "apply",
                    &format!("{slug}:T001"),
                    "--landed",
                    "--commit",
                    sha,
                ],
            );
        }

        fn waiter(&self) -> anvil_actions::closing::ClosingWaiterStatus {
            anvil_actions::closing::inspect_closing_waiter(
                &self.state,
                anvil_actions::checks::default_is_pid_alive,
            )
            .unwrap()
        }

        fn settled(&self) {
            eventually(|| {
                !self
                    .state
                    .join("check-runner/closing-selected.json")
                    .exists()
                    && !self.home.join("active").exists()
                    && !self.waiter().running
            });
            assert!(!self.home.join("overlap").exists());
            assert_eq!(
                fs::read_to_string(self.home.join(".anvil-rs/config.yaml")).unwrap(),
                "closing_reviewer: \"pi local/demo high\"\n"
            );
        }
    }

    fn project_with_aged_wait() -> Project {
        use anvil_actions::closing::CLOSING_MAX_WAIT_SECS;
        let p = Project::new();
        // Seed only the older wait before starting the real CLI worker.
        let runner = p.state.join("check-runner");
        fs::create_dir_all(&runner).unwrap();
        let since = Timestamp::now()
            .checked_add_secs(-CLOSING_MAX_WAIT_SECS - 1)
            .unwrap();
        fs::write(
            runner.join("closing-waiter.state"),
            format!(
                "version=1\nrunning=false\nprd_wait_since=PRD-aged={}\n",
                since.to_rfc3339_z()
            ),
        )
        .unwrap();
        p
    }

    #[test]
    fn renew_a_stopped_wait_once_on_the_next_command() {
        let p = project_with_aged_wait();
        let aged = p.submit("aged", false);
        eventually(|| p.waiter().expired_at.is_some() && !p.waiter().running);
        p.call(&p.repo, &["status"]);
        let renewed = p.waiter();
        assert!(renewed.running && renewed.expired_at.is_none());
        p.call(&p.repo, &["status"]);
        assert_eq!(p.waiter().pid, renewed.pid);
        git_cmd(&p.repo, &p.home, &["merge", "--ff-only", &aged]);
        p.settled();
        assert_eq!(
            fs::read_to_string(p.home.join("calls")).unwrap(),
            "PRD-aged\n"
        );
    }

    #[test]
    fn recheck_expired_prd_without_restarting_another_prds_wait() {
        let p = project_with_aged_wait();
        let young = p.submit("young", false);
        eventually(|| p.waiter().prd_wait_since.contains_key("PRD-young"));
        let previous = p.waiter();
        #[cfg(target_os = "linux")]
        assert_eq!(
            fs::read_link(format!("/proc/{}/cwd", previous.pid.unwrap())).unwrap(),
            fs::canonicalize(&p.repo).unwrap()
        );
        let aged = p.submit("aged", true);
        eventually(|| p.waiter().expired_at.is_some());
        // A CLI command would resume the expired selection. Observe the same read model directly.
        let running = |id| {
            anvil_actions::closing::compute_prd_delivery_status(
                &anvil_store::ReadOnlyStore::open_consistent_read(&p.state).unwrap(),
                &p.repo,
                "main",
                &PrdId::new(id).unwrap(),
                Timestamp::now(),
            )
            .unwrap()
            .progress
            .unwrap()
            .runner_running
        };
        eventually(|| !running("PRD-aged"));
        assert!(running("PRD-young"));
        p.call(&p.repo, &["status"]);
        let renewed = p.waiter();
        assert!(renewed.running && renewed.expired_at.is_none());
        assert_eq!(renewed.pid, previous.pid);
        assert_eq!(
            renewed.prd_wait_since["PRD-young"],
            previous.prd_wait_since["PRD-young"]
        );
        assert!(renewed.prd_wait_since["PRD-aged"] > previous.prd_wait_since["PRD-aged"]);
        p.call(&p.repo, &["status"]);
        assert_eq!(p.waiter().prd_wait_since, renewed.prd_wait_since);
        git_cmd(&p.repo, &p.home, &["merge", "--ff-only", &aged]);
        git_cmd(&p.repo, &p.home, &["merge", "--no-edit", &young]);
        p.settled();
        let calls = fs::read_to_string(p.home.join("calls")).unwrap();
        assert_eq!(calls.lines().count(), 2);
        assert!(calls.contains("PRD-aged\n") && calls.contains("PRD-young\n"));
    }

    #[test]
    fn closing_error_preserves_a_committed_landing_and_access_to_status() {
        let p = Project::new();
        setup_planned_prd(&p.repo, &p.home, &p.state, "PRD-logged", "logged");
        let store = Store::open(&p.state).unwrap();
        let task = TaskId::new("logged:T001").unwrap();
        let sha = git_cmd(&p.repo, &p.home, &["rev-parse", "HEAD"]);
        let tree = git_cmd(&p.repo, &p.home, &["rev-parse", "HEAD^{tree}"]);
        mark_task_done_with_check(&store, &task, &sha, &tree, Timestamp::now());

        let queue = p.state.join("check-runner/closing-selected.json");
        fs::create_dir_all(&queue).unwrap();
        let result = anvil_actions::apply::apply_landed(
            &store,
            &task,
            Some(&sha),
            None,
            &ActorId::new("owner").unwrap(),
            Timestamp::now(),
        );
        assert_eq!(store.list_task_landings(Some(&task)).unwrap().len(), 1);
        assert!(result.unwrap().landed);
        assert!(
            anvil_core::inspect_open_notices(&p.state, None, true)
                .unwrap()
                .iter()
                .any(|n| n.next_command.contains("prd close") && n.next_command.contains("logged"))
        );
        p.call(&p.repo, &["status"]);
        fs::remove_dir(queue).unwrap();
        assert!(!p.home.join("calls").exists());
        p.call(&p.repo, &["prd", "close", "logged"]);
        p.settled();
        assert_eq!(
            fs::read_to_string(p.home.join("calls")).unwrap(),
            "PRD-logged\n"
        );
    }

    #[test]
    fn closing_error_preserves_a_due_review_until_the_next_command() {
        let p = Project::new();
        let lock =
            anvil_actions::closing::ClosingReviewPaths::for_state_dir(&p.state).run_lock_path;
        fs::create_dir_all(&lock).unwrap();
        let sha = p.submit("held", false);
        git_cmd(&p.repo, &p.home, &["merge", "--ff-only", &sha]);
        let store = Store::open(&p.state).unwrap();
        let id = PrdId::new("PRD-held").unwrap();
        eventually(|| store.current_closing_review(&id).unwrap().is_some() && !p.waiter().running);
        let due = store.current_closing_review(&id).unwrap().unwrap();
        assert_eq!(due.status, ClosingReviewStatus::Due);
        assert!(!p.home.join("calls").exists());
        fs::remove_dir(lock).unwrap();
        p.call(&p.repo, &["status"]);
        p.settled();
        let completed = store.current_closing_review(&id).unwrap().unwrap();
        assert_eq!(completed.review_id, due.review_id);
        assert_eq!(completed.status, ClosingReviewStatus::Completed);
        assert_eq!(
            fs::read_to_string(p.home.join("calls")).unwrap(),
            "PRD-held\n"
        );
    }

    #[test]
    fn recover_persisted_selection_before_first_spawn_and_ignore_the_backlog() {
        let p = Project::new();
        let sha = git_cmd(&p.repo, &p.home, &["rev-parse", "HEAD"]);
        let tree = git_cmd(&p.repo, &p.home, &["rev-parse", "HEAD^{tree}"]);
        let store = Store::open(&p.state).unwrap();
        for slug in ["prior", "explicit"] {
            setup_planned_prd(&p.repo, &p.home, &p.state, &format!("PRD-{slug}"), slug);
            let task = TaskId::new(format!("{slug}:T001")).unwrap();
            mark_task_done_with_check(&store, &task, &sha, &tree, Timestamp::now());
        }
        anvil_actions::apply::apply_landed(
            &store,
            &TaskId::new("explicit:T001").unwrap(),
            Some(&sha),
            None,
            &ActorId::new("owner").unwrap(),
            Timestamp::now(),
        )
        .unwrap();
        assert!(p.state.join("check-runner/closing-selected.json").exists());
        assert!(!p.home.join("calls").exists());
        p.call(&p.repo, &["status"]);
        p.settled();
        let reviews = store.list_closing_reviews(None).unwrap();
        assert_eq!(reviews.len(), 1);
        assert_eq!(reviews[0].prd_id.as_str(), "PRD-explicit");
        assert_eq!(reviews[0].status, ClosingReviewStatus::Completed);
        let replay = p.call(&p.repo, &["prd", "close", "explicit"]);
        assert_eq!(replay["created"], false);
        assert_eq!(replay["status"], "completed");
        p.settled();
        assert_eq!(
            fs::read_to_string(p.home.join("calls")).unwrap(),
            "PRD-explicit\n"
        );
    }

    fn revise_plan(p: &Project, slug: &str, markdown: &str) {
        let id = PrdId::new(format!("PRD-{slug}")).unwrap();
        let digest = p.call(&p.repo, &["prd", "show", "--id", id.as_str()])["source_sha256"]
            .as_str()
            .unwrap()
            .to_owned();
        let path = p.home.join(format!("{slug}.md"));
        fs::write(&path, markdown).unwrap();
        p.call(
            &p.repo,
            &[
                "prd",
                "parse",
                "--id",
                id.as_str(),
                "--file",
                path.to_str().unwrap(),
                "--base-revision",
                "1",
                "--base-digest",
                &digest,
            ],
        );
        p.call(&p.repo, &["prd", "approve", "--id", id.as_str()]);
        p.call(&p.repo, &["--prd", id.as_str(), "plan"]);
    }

    #[test]
    fn a_new_plan_supersedes_the_completed_review_and_runs_once_on_landing() {
        let p = Project::new();
        let first = p.submit("replan", false);
        p.land("replan", &first);
        p.settled();
        let store = Store::open(&p.state).unwrap();
        let id = PrdId::new("PRD-replan").unwrap();
        let markdown = fs::read_to_string(p.home.join("replan.md")).unwrap();
        let (_, first_task) = markdown.split_once("### T001:").unwrap();
        revise_plan(
            &p,
            "replan",
            &format!(
                "{markdown}\n### T002:{}",
                first_task.replace("core feature", "another feature")
            ),
        );
        assert!(store.current_closing_review(&id).unwrap().is_none());
        let second = p.submit_task("replan:T002", true);
        git_cmd(&p.repo, &p.home, &["merge", "--ff-only", &second]);
        p.settled();
        let history = store.list_closing_reviews(Some(&id)).unwrap();
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].status, ClosingReviewStatus::Superseded);
        assert_eq!(history[1].status, ClosingReviewStatus::Completed);
        assert_eq!(history[1].integrated_commit, second);
        assert_eq!(
            fs::read_to_string(p.home.join("calls")).unwrap(),
            "PRD-replan\nPRD-replan\n"
        );
    }

    #[test]
    fn project_config_cannot_enable_or_redirect_a_reviewer() {
        let p = Project::new();
        let owner = p.home.join(".anvil-rs/config.yaml");
        let original = fs::read_to_string(&owner).unwrap();
        fs::remove_file(&owner).unwrap();
        let settings = "closing_reviewer: \"pi project/override high\"\n";
        let config = p.state.join("config.yaml");
        fs::write(&config, settings).unwrap();
        let sha = p.submit("overridden", false);
        p.land("overridden", &sha);
        eventually(|| !p.state.join("check-runner/closing-selected.json").exists());
        let delivery = p.call(&p.repo, &["prd", "show", "--id", "overridden"]);
        assert_eq!(delivery["delivery"]["state"], "not_reviewed");
        assert!(
            delivery["delivery"]["reason"]
                .as_str()
                .unwrap()
                .contains("no reviewer")
        );
        assert_eq!(fs::read_to_string(&config).unwrap(), settings);
        fs::remove_file(config).unwrap();
        let tracked = p.repo.join(".anvil-rs/config.yaml");
        fs::create_dir_all(tracked.parent().unwrap()).unwrap();
        fs::write(&tracked, settings).unwrap();
        git_cmd(&p.repo, &p.home, &["add", "-f", ".anvil-rs/config.yaml"]);
        git_cmd(&p.repo, &p.home, &["commit", "-qm", "Project setting"]);
        for configured in [false, true] {
            if configured {
                fs::write(&owner, &original).unwrap();
            }
            let (ok, value) = run_cli_json(
                &p.repo,
                &p.home,
                &p.state,
                &[("PATH", &p.path)],
                &["prd", "close", "overridden"],
            );
            assert!(!ok, "{value}");
            assert!(value.to_string().contains("closing_reviewer"), "{value}");
            assert!(!p.home.join("calls").exists());
        }
        assert_eq!(fs::read_to_string(owner).unwrap(), original);
    }

    #[test]
    fn paused_author_checks_continue_and_reviews_have_separate_retry_limits() {
        let p = Project::new();
        let pause = p.home.join("pause");
        fs::write(&pause, "pause").unwrap();
        let first = p.submit("bad", false);
        p.land("bad", &first);
        eventually(|| p.home.join("active").exists());
        std::thread::scope(|scope| {
            for _ in 0..3 {
                scope.spawn(|| {
                    let close = p.call(&p.repo, &["prd", "close", "bad"]);
                    assert_eq!(close["created"], false);
                });
            }
        });
        let second = p.submit("retry", true);
        p.land("retry", &second);
        let state = p.call(&p.repo, &["status"]);
        assert_eq!(state["active_claim_count"], 0, "{state}");
        assert!(!p.home.join("overlap").exists());
        fs::remove_file(pause).unwrap();
        p.settled();
        let store = Store::open(&p.state).unwrap();
        for (id, status) in [
            ("PRD-bad", ClosingReviewStatus::NotReviewed),
            ("PRD-retry", ClosingReviewStatus::Completed),
        ] {
            let review = store
                .current_closing_review(&PrdId::new(id).unwrap())
                .unwrap()
                .unwrap();
            assert_eq!(review.status, status, "{review:?}");
            assert_eq!(
                store
                    .list_closing_review_attempts(Some(&review.review_id))
                    .unwrap()
                    .iter()
                    .filter(|attempt| attempt.outcome == anvil_core::ClosingAttemptOutcome::Started)
                    .count(),
                2
            );
        }
        assert_eq!(
            fs::read_to_string(p.home.join("calls")).unwrap(),
            "PRD-bad\nPRD-bad\nPRD-retry\nPRD-retry\n"
        );
    }

    #[test]
    fn recover_interrupted_landing_then_discard_an_orphan_reply_under_concurrent_wakeups() {
        let p = Project::new();
        let pause = p.home.join("pause");
        fs::write(&pause, "pause").unwrap();
        let sha = p.submit("fresh", false);
        eventually(|| p.waiter().running);
        let interrupt = || {
            let pid = p.waiter().pid.unwrap();
            assert!(pid > 1 && pid != std::process::id());
            assert!(
                Command::new("kill")
                    .args(["-KILL", &pid.to_string()])
                    .status()
                    .unwrap()
                    .success()
            );
            eventually(|| !anvil_actions::checks::default_is_pid_alive(pid));
        };
        interrupt();
        assert!(!p.home.join("calls").exists());
        git_cmd(&p.repo, &p.home, &["merge", "--ff-only", &sha]);
        p.call(&p.repo, &["status"]);
        eventually(|| {
            fs::read_to_string(p.home.join("supervisor"))
                .is_ok_and(|pid| pid.trim() == p.waiter().pid.unwrap().to_string())
        });
        interrupt();
        std::thread::scope(|scope| {
            for _ in 0..3 {
                scope.spawn(|| p.call(&p.repo, &["list"]));
            }
        });
        assert!(p.waiter().running);
        fs::remove_file(&pause).unwrap();
        p.settled();
        let store = Store::open(&p.state).unwrap();
        let records = store.list_closing_reviews(None).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].status,
            ClosingReviewStatus::Completed,
            "{:?}",
            records[0]
        );
        assert_eq!(records[0].requirement_results.len(), 4);
        assert_eq!(
            fs::read_to_string(p.home.join("calls")).unwrap(),
            "PRD-fresh\nPRD-fresh\n"
        );
    }

    #[test]
    fn linked_finding_resolves_when_a_second_planned_prd_lands() {
        let p = Project::new();
        let origin_sha = p.submit("origin", false);
        p.land("origin", &origin_sha);
        p.settled();
        run_linked_repair_flow(&p, true, None);
    }

    #[test]
    fn linked_finding_resolves_only_when_repair_reaches_origin_main_ref() {
        let p = Project::new();
        let origin_sha = git_cmd(&p.repo, &p.home, &["rev-parse", "HEAD"]);
        let origin_tree = git_cmd(&p.repo, &p.home, &["rev-parse", "HEAD^{tree}"]);
        setup_planned_prd(&p.repo, &p.home, &p.state, "PRD-origin", "origin");
        let store = Store::open(&p.state).unwrap();
        mark_task_done_with_check(
            &store,
            &TaskId::new("origin:T001").unwrap(),
            &origin_sha,
            &origin_tree,
            Timestamp::now(),
        );
        git_cmd(&p.repo, &p.home, &["branch", "release", &origin_sha]);
        p.call(
            &p.repo,
            &["prd", "close", "origin", "--main-ref", "release"],
        );
        p.settled();
        run_linked_repair_flow(&p, false, Some("release"));
    }

    fn setup_linked_repair(p: &Project, store: &Store, review_id: &str) -> TaskId {
        p.plan("repair");
        let repair_task = TaskId::new("repair:T001").unwrap();
        store
            .record_closing_finding(
                ClosingFindingRecordedData {
                    review_id: review_id.to_owned(),
                    finding_id: "F001".to_owned(),
                    prd_id: PrdId::new("PRD-origin").unwrap(),
                    requirement_id: None,
                    title: "Report omits linked repair detail".to_owned(),
                    user_impact: "Users lose a detail after cross-PRD repair.".to_owned(),
                    test_command: "pytest -q".to_owned(),
                    status: ClosingFindingStatus::Linked,
                    high_impact: false,
                    status_reason: None,
                    test_commit_ref: None,
                    linked_task_id: Some(repair_task.clone()),
                    disputed_reason: None,
                },
                ActorId::new("tester").unwrap(),
                Timestamp::now(),
            )
            .unwrap();
        repair_task
    }

    fn run_linked_repair_flow(
        p: &Project,
        reused_repair_check: bool,
        origin_main_ref: Option<&str>,
    ) {
        let store = Store::open(&p.state).unwrap();
        let origin_prd = PrdId::new("PRD-origin").unwrap();
        let review_before = store.current_closing_review(&origin_prd).unwrap().unwrap();
        assert_eq!(review_before.status, ClosingReviewStatus::Completed);

        let repair_task = setup_linked_repair(p, &store, &review_before.review_id);

        let repair_sha = p.submit_task("repair:T001", reused_repair_check);

        if let Some(main_ref) = origin_main_ref {
            git_cmd(&p.repo, &p.home, &["merge", "--ff-only", &repair_sha]);
            let repair_prd = PrdId::new("PRD-repair").unwrap();
            eventually(|| {
                store
                    .current_closing_review(&repair_prd)
                    .unwrap()
                    .is_some_and(|review| review.status == ClosingReviewStatus::Completed)
            });
            let findings = store
                .list_closing_findings(Some(&review_before.review_id))
                .unwrap();
            assert_eq!(findings.len(), 1, "expected the single linked finding");
            assert_eq!(findings[0].finding_id, "F001");
            assert_eq!(
                findings[0].status,
                ClosingFindingStatus::Linked,
                "origin finding resolved before repair landed on {main_ref}"
            );
            git_cmd(&p.repo, &p.home, &["branch", "-f", main_ref, &repair_sha]);
        } else {
            p.land("repair", &repair_sha);
        }
        p.settled();

        let findings = store
            .list_closing_findings(Some(&review_before.review_id))
            .unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].finding_id, "F001");
        assert_eq!(findings[0].status, ClosingFindingStatus::Resolved);
        assert_eq!(findings[0].linked_task_id.as_ref(), Some(&repair_task));

        assert_eq!(
            store.list_closing_reviews(Some(&origin_prd)).unwrap(),
            [review_before]
        );
        let calls = fs::read_to_string(p.home.join("calls")).unwrap();
        assert_eq!(calls, "PRD-origin\nPRD-repair\n");
    }

    #[test]
    fn linked_repair_unavailability_creates_one_correction_in_the_original_prd() {
        use anvil_core::TaskStatus;
        enum Case {
            Blocked,
            Withdrawn,
            SubmitRefusal,
            InterruptedClose,
        }
        for case in [
            Case::Blocked,
            Case::Withdrawn,
            Case::SubmitRefusal,
            Case::InterruptedClose,
        ] {
            let p = Project::new();
            let origin_sha = p.submit("origin", false);
            p.land("origin", &origin_sha);
            p.settled();
            let store = Store::open(&p.state).unwrap();
            let review = store
                .current_closing_review(&PrdId::new("PRD-origin").unwrap())
                .unwrap()
                .unwrap();
            let repair = setup_linked_repair(&p, &store, &review.review_id);
            let linked_task = || {
                let findings = store
                    .list_closing_findings(Some(&review.review_id))
                    .unwrap();
                assert_eq!(findings.len(), 1);
                findings[0].linked_task_id.clone().unwrap()
            };
            let closing_corrections = || {
                store
                    .list_tasks_for_prd(&review.prd_id)
                    .unwrap()
                    .iter()
                    .filter(|task| task.closing_review)
                    .count()
            };

            let claim_repair = || {
                p.call(
                    &p.repo,
                    &[
                        "--actor",
                        "test-author",
                        "claim",
                        repair.as_str(),
                        "--worktree",
                    ],
                )
            };
            let expected = match case {
                Case::Blocked => {
                    claim_repair();
                    p.call(
                        &p.repo,
                        &[
                            "--actor",
                            "test-author",
                            "release",
                            repair.as_str(),
                            "--blocked",
                            "waiting for inputs",
                        ],
                    );
                    TaskStatus::Blocked
                }
                Case::Withdrawn => {
                    let plan = fs::read_to_string(p.home.join("repair.md")).unwrap();
                    revise_plan(&p, "repair", &plan.replace("T001", "T002"));
                    TaskStatus::Withdrawn
                }
                Case::SubmitRefusal => {
                    let claim = claim_repair();
                    let tree = PathBuf::from(claim["worktree_path"].as_str().unwrap());
                    for attempt in 1..=3 {
                        let (ok, response) = run_cli_json(
                            &tree,
                            &p.home,
                            &p.state,
                            &[("PATH", &p.path)],
                            &[
                                "--actor",
                                "test-author",
                                "submit",
                                repair.as_str(),
                                "--fresh",
                                "--wait",
                                "--add-check",
                                "false",
                            ],
                        );
                        assert!(!ok, "{response}");
                        let task = store.get_task(&repair).unwrap();
                        assert_eq!(task.status == TaskStatus::Blocked, attempt == 3);
                        if attempt < 3 {
                            assert_eq!(linked_task(), repair);
                            assert_eq!(closing_corrections(), 0);
                        } else {
                            assert!(
                                task.block_reason
                                    .as_deref()
                                    .is_some_and(|reason| !reason.trim().is_empty())
                            );
                        }
                    }
                    // Submission returns when the check commits. Its worker then routes the finding.
                    eventually(|| linked_task() != repair);
                    TaskStatus::Blocked
                }
                Case::InterruptedClose => {
                    // Stop between the durable task change and the action's follow-up.
                    store
                        .close_task_with_resolution(
                            &repair,
                            anvil_core::ClosureResolution::Cancelled,
                            "cancelled".to_owned(),
                            ActorId::new("tester").unwrap(),
                            Timestamp::now(),
                        )
                        .unwrap();
                    assert_eq!(linked_task(), repair);
                    for _ in 0..2 {
                        let reply = p.call(&p.repo, &["prd", "close", "origin"]);
                        assert_eq!(reply["created"], false);
                        assert_eq!(reply["review_id"], review.review_id);
                    }
                    TaskStatus::Closed
                }
            };
            assert_eq!(store.get_task(&repair).unwrap().status, expected);
            let linked = linked_task();
            assert_ne!(linked, repair);
            let corrective = store.get_task(&linked).unwrap();
            assert!(corrective.closing_review);
            assert_eq!(corrective.prd_id, review.prd_id);
            assert_eq!(closing_corrections(), 1);
            assert!(!p.waiter().running);
            assert_eq!(
                fs::read_to_string(p.home.join("calls")).unwrap(),
                "PRD-origin\n"
            );
        }
    }
}
