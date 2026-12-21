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

    // Delivery state is now `in_review` in both `status` and `prd show`.
    let (ok, status_after) = run_cli_json(&repo_dir, &home, &state_dir, &[], &["status"]);
    assert!(ok);
    assert_eq!(
        status_after["data"]["prds"][0]["delivery"]["state"],
        "in_review"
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
