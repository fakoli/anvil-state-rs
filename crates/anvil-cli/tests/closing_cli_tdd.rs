#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::fs;

use anvil_core::{
    ActorId, CheckCompletedData, CheckOutcomeKind, CheckReuseInputs, ClaimId,
    ClosingFindingRecordedData, ClosingFindingStatus, ClosingFindingTestPhase,
    ClosingFindingTestRecordedData, ClosingOwnerDecisionKind, ClosingOwnerDecisionRecordedData,
    ClosingRequirementResult, ClosingRequirementStatus, ClosingResultIdentity,
    ClosingReviewRecordedData, ClosingReviewStatus, PrdId, TaskId, Timestamp,
};
use anvil_store::{ClaimTaskInput, Store};
use serde_json::Value;

#[path = "support/closing.rs"]
pub mod closing;
use closing::{CliCommand, Project};
#[cfg(unix)]
use closing::{PytestCase, cli, git, mcp, pytest, stub, wait_for_idle};

impl Project {
    fn initialized(name: &str) -> Self {
        let project = Self::empty();
        fs::write(project.repo.join("README.md"), "# Closing CLI test repo\n").unwrap();
        project.git(&["add", "README.md"]);
        project.git(&["commit", "-qm", "initial commit"]);
        project.cli().json(&["init", "--name", name]);
        project
    }

    fn text(&self, args: &[&str]) -> String {
        let (ok, _, stdout, stderr) = self.cli().run(args);
        assert!(ok, "{args:?}: {stderr}");
        stdout
    }

    fn plan_prd(&self, prd: &str, title: &str) {
        self.plan_file(
            prd,
            self.repo.join(format!("{prd}.md")),
            &sample_prd_markdown(title),
        );
    }

    fn plan_file(&self, prd: &str, file: std::path::PathBuf, source: &str) {
        fs::write(&file, source).unwrap();
        self.cli().json(&[
            "prd",
            "parse",
            "--id",
            prd,
            "--file",
            file.to_str().unwrap(),
        ]);
        self.cli().json(&["prd", "approve", "--id", prd]);
        self.cli().json(&["--prd", prd, "plan"]);
    }

    fn store(&self) -> Store {
        Store::open(&self.state).unwrap()
    }

    fn status(&self) -> Value {
        self.cli().json(&["status"])["data"].take()
    }

    fn show(&self, prd: &str) -> Value {
        self.cli().json(&["prd", "show", "--id", prd])["data"].take()
    }

    fn summary(&self, prd: &str) -> Value {
        self.status()["prds"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|entry| entry["prd_id"] == prd)
            .unwrap()["delivery"]
            .take()
    }

    fn delivery(&self, prd: &str, expected: &str) -> Value {
        let summary = self.summary(prd);
        let detail = self.show(prd)["delivery"].take();
        assert_eq!(summary["state"], expected, "{summary}");
        assert!(summary.get("findings").is_none());
        for key in ["state", "review_id", "counts", "reason"] {
            assert_eq!(
                summary[key], detail[key],
                "status and prd show disagree on {key}"
            );
        }
        for key in ["last_fetch_ok", "last_fetch_error", "runner_running"] {
            assert_eq!(summary["progress"][key], detail["progress"][key], "{key}");
        }
        detail
    }

    fn await_not_reviewed(&self, prd: &str, reason: &str) {
        for _ in 0..100 {
            let delivery = self.summary(prd);
            if delivery["state"] == "not_reviewed" {
                assert!(
                    delivery["reason"].as_str().unwrap().contains(reason),
                    "{delivery}"
                );
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        panic!("manual close worker did not settle {prd}");
    }
}

fn review(prd: &PrdId, task: TaskId, checked: &str, main: &str) -> ClosingReviewRecordedData {
    let identity = ClosingResultIdentity {
        prd_id: prd.clone(),
        approved_revision: 1,
        task_commits: BTreeMap::from([(task, checked.to_owned())]),
    };
    ClosingReviewRecordedData {
        review_id: identity.review_id().unwrap(),
        prd_id: prd.clone(),
        approved_revision: 1,
        result_key: identity.result_key().unwrap(),
        task_commits: identity.task_commits,
        integrated_commit: main.to_owned(),
        status: ClosingReviewStatus::Due,
        manual: false,
        reason: None,
        requirement_results: vec![],
    }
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
    let project = Project::initialized("closing-cli-test");

    project.plan_prd("PRD-default", "Delivery Demo");

    // 1) BUILDING: task T001 is still Ready.
    project.delivery("PRD-default", "building");
    let status_text = project.text(&["status"]);
    assert!(status_text.contains("PRD-default: building"));

    let show_text = project.text(&["prd", "show", "--id", "PRD-default"]);
    assert!(show_text.contains("Delivery: building"));

    // 2) WAITING_TO_LAND: finish T001 on an unlanded branch commit and populate waiter progress.
    project.git(&["checkout", "-q", "-b", "feat/t001"]);
    fs::write(project.repo.join("README.md"), "# Delivered change\n").unwrap();
    project.git(&["add", "README.md"]);
    project.git(&["commit", "-q", "-m", "implement T001"]);
    let unlanded_sha = project.git(&["rev-parse", "HEAD"]);
    let unlanded_tree = project.git(&["rev-parse", "HEAD^{tree}"]);
    project.git(&["checkout", "-q", "main"]);

    let store = project.store();
    let now = Timestamp::now();
    let t001 = TaskId::new("T001").unwrap();
    mark_task_done_with_check(&store, &t001, &unlanded_sha, &unlanded_tree, now);

    // Populate `<state_dir>/check-runner/closing-waiter.state` to exercise pending age, fetch error, and runner status.
    let runner_dir = project.state.join("check-runner");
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

    let delivery = project.delivery("PRD-default", "waiting_to_land");
    assert!(delivery["progress"]["pending_age_secs"].is_u64());
    assert_eq!(delivery["progress"]["last_fetch_ok"], false);
    assert_eq!(
        delivery["progress"]["last_fetch_error"],
        "remote fetch timed out"
    );
    assert_eq!(delivery["progress"]["runner_running"], false);

    let status_text = project.text(&["status"]);
    assert!(status_text.contains("waiting_to_land"));
    assert!(status_text.contains("pending_age="));
    assert!(status_text.contains("fetch=error@"));
    assert!(status_text.contains("runner=idle"));

    // 3) IN_REVIEW: merge feat/t001 onto main and record Due closing review.
    project.git(&["merge", "-q", "--ff-only", "feat/t001"]);
    let landed_sha = project.git(&["rev-parse", "HEAD"]);
    let prd_id = PrdId::new("PRD-default").unwrap();
    let actor = ActorId::new("tester").unwrap();
    let mut current = review(&prd_id, t001, &landed_sha, &landed_sha);
    let review_id = current.review_id.clone();
    store
        .record_closing_review(
            current.clone(),
            actor.clone(),
            now.checked_add_secs(2).unwrap(),
        )
        .unwrap();

    let delivery = project.delivery("PRD-default", "in_review");
    assert_eq!(delivery["review_id"], review_id);

    // The compact status and detailed PRD report must agree across all four outcomes.
    current.status = ClosingReviewStatus::Completed;
    current.requirement_results = [
        (
            "R001",
            ClosingRequirementStatus::Shown,
            Some("cargo test --locked r001"),
            "Verified end-to-end.",
        ),
        (
            "R002",
            ClosingRequirementStatus::NotShown,
            None,
            "No direct runtime check.",
        ),
        (
            "R003",
            ClosingRequirementStatus::ReportedNotMet,
            None,
            "Reviewer noted gap without repro.",
        ),
        (
            "R004",
            ClosingRequirementStatus::Broken,
            Some("cargo test --locked export_final_row"),
            "Confirmed failing test.",
        ),
    ]
    .into_iter()
    .map(|(id, status, command, reason)| ClosingRequirementResult {
        requirement_id: id.to_owned(),
        status,
        test_command: command.map(str::to_owned),
        reason: Some(reason.to_owned()),
    })
    .collect();
    store
        .record_closing_review(current, actor.clone(), now.checked_add_secs(3).unwrap())
        .unwrap();

    let finding =
        |id: &str, title: &str, impact: &str, test: &str, status| ClosingFindingRecordedData {
            review_id: review_id.clone(),
            finding_id: id.into(),
            prd_id: prd_id.clone(),
            requirement_id: None,
            title: title.into(),
            user_impact: impact.into(),
            test_command: format!("cargo test --locked {test}"),
            status,
            high_impact: false,
            status_reason: None,
            test_commit_ref: Some(landed_sha.clone()),
            linked_task_id: None,
            disputed_reason: None,
        };
    let record = |item, offset| {
        store
            .record_closing_finding(item, actor.clone(), now.checked_add_secs(offset).unwrap())
            .unwrap()
    };
    let export = ClosingFindingRecordedData {
        linked_task_id: Some(TaskId::new("T002").unwrap()),
        requirement_id: Some("R004".into()),
        ..finding(
            "F001",
            "Export drops final row",
            "Users lose the last exported record.",
            "export_final_row",
            ClosingFindingStatus::Linked,
        )
    };
    record(export.clone(), 4);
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
    let legacy = ClosingFindingRecordedData {
        high_impact: true,
        status_reason: Some("high impact outside PRD".into()),
        ..finding(
            "F002",
            "Legacy CSV header spacing",
            "Outside-PRD cosmetic spacing difference.",
            "legacy_csv_header",
            ClosingFindingStatus::AwaitingOwner,
        )
    };
    record(legacy, 6);
    record(
        ClosingFindingRecordedData {
            status_reason: Some("test passed".into()),
            ..finding(
                "F003",
                "Unreproduced timeout note",
                "Could not reproduce locally.",
                "timeout_note",
                ClosingFindingStatus::Unconfirmed,
            )
        },
        7,
    );

    let delivery = project.delivery("PRD-default", "open_findings");
    assert_eq!(delivery["counts"]["confirmed_open_findings"], 2);
    assert_eq!(delivery["counts"]["awaiting_owner_findings"], 1);
    assert_eq!(delivery["counts"]["unconfirmed_findings"], 1);
    assert_eq!(delivery["counts"]["requirements_shown"], 1);
    assert_eq!(delivery["counts"]["requirements_not_shown"], 1);
    assert_eq!(delivery["counts"]["requirements_reported_not_met"], 1);
    assert_eq!(delivery["counts"]["requirements_broken"], 1);

    let status_text = project.text(&["status"]);
    assert!(status_text.contains("open_findings"));
    assert!(status_text.contains("confirmed_open=2"));
    assert!(!status_text.contains("assertion failed: missing final exported row"));

    // `prd show` displays full finding details: test command, test result, linked work.
    let findings = delivery["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 3);
    let f001 = findings.iter().find(|f| f["finding_id"] == "F001").unwrap();
    assert_eq!(f001["test_command"], "cargo test --locked export_final_row");
    assert_eq!(f001["linked_task_id"], "T002");
    assert_eq!(f001["test_runs"][0]["outcome"], "check_failed");
    assert_eq!(
        f001["test_runs"][0]["output_extract"],
        "assertion failed: missing final exported row"
    );

    let show_text = project.text(&["prd", "show", "--id", "PRD-default"]);
    assert!(show_text.contains("Delivery: open_findings"));
    assert!(show_text.contains("Test command: cargo test --locked export_final_row"));
    assert!(show_text.contains("assertion failed: missing final exported row"));
    assert!(show_text.contains("Linked work: T002"));

    // An open finding outside the PRD does not hold up delivery.
    record(
        ClosingFindingRecordedData {
            status: ClosingFindingStatus::Resolved,
            status_reason: Some("post-fix verification passed".into()),
            ..export
        },
        8,
    );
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
    record(
        finding(
            "F004",
            "Unrelated helper warning",
            "Outside the PRD scope.",
            "helper_warn",
            ClosingFindingStatus::Confirmed,
        ),
        11,
    );

    let delivery = project.delivery("PRD-default", "delivered");
    assert_eq!(delivery["counts"]["resolved_findings"], 1);
    assert_eq!(delivery["counts"]["left_by_owner_findings"], 1);
    assert_eq!(delivery["counts"]["confirmed_open_findings"], 1);
    assert_eq!(delivery["counts"]["unconfirmed_findings"], 1);

    let f002 = delivery["findings"]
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

    let show_text = project.text(&["prd", "show", "--id", "PRD-default"]);
    assert!(show_text.contains("Delivery: delivered"));
    assert!(show_text.contains("Owner decision: leave_it by owner-alice"));
    assert!(show_text.contains("Intentional legacy compatibility"));

    // 6) NOT_REVIEWED: second PRD with explicit NotReviewed reason.
    project.plan_prd("PRD-norev", "No Reviewer PRD");
    let norev_prd = PrdId::new("PRD-norev").unwrap();
    let norev_task = TaskId::new("norev:T001").unwrap();
    mark_task_done_with_check(&store, &norev_task, &landed_sha, &unlanded_tree, now);
    store
        .record_closing_review(
            ClosingReviewRecordedData {
                status: ClosingReviewStatus::NotReviewed,
                reason: Some("no closing reviewer configured".into()),
                ..review(&norev_prd, norev_task, &landed_sha, &landed_sha)
            },
            actor,
            now.checked_add_secs(12).unwrap(),
        )
        .unwrap();

    let delivery = project.delivery("PRD-norev", "not_reviewed");
    assert_eq!(delivery["reason"], "no closing reviewer configured");

    let show_text = project.text(&["prd", "show", "--id", "PRD-norev"]);
    assert!(show_text.contains("Delivery: not_reviewed"));
    assert!(show_text.contains("no closing reviewer configured"));
}

#[test]
fn closing_cli_t105_ac2_prd_close_manual_idempotent_and_closing_guard() {
    let project = Project::initialized("manual-close-test");
    let landed_sha = project.git(&["rev-parse", "HEAD"]);
    let landed_tree = project.git(&["rev-parse", "HEAD^{tree}"]);

    project.plan_prd("PRD-history", "Historical Landed PRD");

    let store = project.store();
    let now = Timestamp::now();
    let task_id = TaskId::new("history:T001").unwrap();
    mark_task_done_with_check(&store, &task_id, &landed_sha, &landed_tree, now);

    // Before `prd close`, delivery state is `not_reviewed`.
    let show_before = project.show("PRD-history");
    assert_eq!(show_before["delivery"]["state"], "not_reviewed");

    // Closing process guard (`ANVIL_RS_CLOSING=1`) must refuse `prd close` without mutating state.
    let refused_val = project
        .cli()
        .with_env(&[("ANVIL_RS_CLOSING", "1")])
        .refused(&["prd", "close", "PRD-history"]);
    assert_eq!(refused_val["ok"], false);
    assert!(
        store
            .list_closing_reviews(Some(&PrdId::new("PRD-history").unwrap()))
            .unwrap()
            .is_empty()
    );

    // First manual `prd close` creates one Due review.
    let first_close = project.cli().json(&["prd", "close", "PRD-history"]);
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
    let second_close = project.cli().json(&["prd", "close", "--id", "PRD-history"]);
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
    project.await_not_reviewed("PRD-history", "no reviewer");
}

#[test]
fn closing_a_landed_task_preserves_a_completed_review_of_its_parent() {
    let project = Project::initialized("older-review");
    project.plan_prd("PRD-default", "Earlier review");
    let parent = project.git(&["rev-parse", "HEAD"]);
    project.git(&["switch", "-qc", "feature"]);
    fs::write(project.repo.join("README.md"), "Implemented\n").unwrap();
    project.git(&["commit", "-qam", "implement task"]);
    let landed = project.git(&["rev-parse", "HEAD"]);
    let tree = project.git(&["rev-parse", "HEAD^{tree}"]);
    project.git(&["switch", "-q", "main"]);

    // Older versions could queue a review at submission, before integration.
    let store = project.store();
    let now = Timestamp::now();
    let task = TaskId::new("T001").unwrap();
    let prd = PrdId::new("PRD-default").unwrap();
    mark_task_done_with_check(&store, &task, &landed, &tree, now);
    let mut record = review(&prd, task, &landed, &parent);
    let actor = ActorId::new("tester").unwrap();
    store
        .record_closing_review(
            record.clone(),
            actor.clone(),
            now.checked_add_secs(2).unwrap(),
        )
        .unwrap();
    project.git(&["merge", "--ff-only", "feature"]);
    record.status = ClosingReviewStatus::Completed;
    record.requirement_results = vec![ClosingRequirementResult {
        requirement_id: "R001".into(),
        status: ClosingRequirementStatus::ReportedNotMet,
        test_command: None,
        reason: Some("Implementation absent from the reviewed tree".into()),
    }];
    store
        .record_closing_review(record.clone(), actor, now.checked_add_secs(3).unwrap())
        .unwrap();

    let events = fs::read(project.state.join("events.jsonl")).unwrap();
    let restored = project.restore(&project.snapshot("historical"), "restored");
    for state in [&project.state, &restored] {
        for main_ref in [&landed[..], "main"] {
            let reply = closing::cli(&project.repo, &project.home, state).json(&[
                "prd",
                "close",
                "default",
                "--main-ref",
                main_ref,
            ]);
            let result = &reply["data"];
            assert_eq!(result["created"], false);
            assert_eq!(result["status"], "completed");
            assert_eq!(result["review_id"], record.review_id);
            assert_eq!(result["integrated_commit"], parent);
        }
        let reviews = Store::open(state)
            .unwrap()
            .list_closing_reviews(Some(&prd))
            .unwrap();
        assert_eq!(reviews.len(), 1);
        assert_eq!(reviews[0].requirement_results, record.requirement_results);
        assert_eq!(fs::read(state.join("events.jsonl")).unwrap(), events);
    }
}

#[cfg(unix)]
#[test]
fn closing_cli_t105_manual_close_worker_qualification_and_review() {
    let project = Project::initialized("manual-close-worker-test");
    let landed_sha = project.git(&["rev-parse", "HEAD"]);
    let landed_tree = project.git(&["rev-parse", "HEAD^{tree}"]);

    project.plan_prd("PRD-old", "Old Landed PRD");
    project.plan_prd("PRD-other", "Other Landed PRD");

    let store = project.store();
    let now = Timestamp::now();
    for id in ["old:T001", "other:T001"] {
        mark_task_done_with_check(
            &store,
            &TaskId::new(id).unwrap(),
            &landed_sha,
            &landed_tree,
            now,
        );
    }

    let old_prd = PrdId::new("PRD-old").unwrap();
    let actor = ActorId::new("tester").unwrap();
    anvil_actions::closing::record_manual_closing_due_outcome(
        &store,
        &project.repo,
        "main",
        &old_prd,
        &actor,
        now,
    )
    .unwrap();
    let old_review_id = store.list_closing_reviews(Some(&old_prd)).unwrap()[0]
        .review_id
        .clone();
    let git_before = project.git(&["status", "--porcelain"]);

    let anvil_home = project.home.join(".anvil-rs");
    fs::create_dir_all(&anvil_home).unwrap();
    fs::write(
        anvil_home.join("config.yaml"),
        "closing_reviewer: \"pi local/demo high\"\n",
    )
    .unwrap();

    let launch_log = project.root.join("pi-launches.log");
    stub(
        &project.home.join("bin"),
        "pi",
        &format!(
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
    );
    // A status read must not start the closing worker.
    project.status();
    assert_eq!(
        fs::read_to_string(&launch_log)
            .unwrap_or_default()
            .lines()
            .count(),
        0,
        "status read must not launch the worker"
    );

    // Manual positional close with --main-ref, then --id, both reuse the old Due ID.
    let first_close = project
        .cli()
        .json(&["prd", "close", "PRD-old", "--main-ref", "main"]);
    assert_eq!(first_close["data"]["review_id"], old_review_id);
    assert_eq!(first_close["data"]["created"], false);
    let second_close = project.cli().json(&["prd", "close", "--id", "PRD-old"]);
    assert_eq!(second_close["data"]["review_id"], old_review_id);
    assert_eq!(second_close["data"]["created"], false);

    project.await_not_reviewed("PRD-old", "closing report");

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
    assert_eq!(project.git(&["status", "--porcelain"]), git_before);
}

#[test]
fn closing_cli_t105_packet_stays_silent_about_closing() {
    let project = Project::initialized("quiet-packet-test");
    project.plan_prd("PRD-default", "Quiet Packet");

    let packet_text = project.text(&["packet", "T001"]);
    assert!(!packet_text.contains("Delivery:"));
    assert!(!packet_text.contains("closing review"));

    let packet_json = project.cli().json(&["packet", "T001"]);
    assert!(packet_json["data"].get("delivery").is_none());
}

#[test]
fn closing_cli_t105_r1_review_regressions_squash_draft_and_not_reviewed_label() {
    let project = Project::initialized("r1-regressions-test");

    // 1) F001: Squash-merged commit on `main` (distinct SHA, matching patch-id) is recognized as landed.
    project.plan_prd("PRD-squash", "Squash Merge PRD");
    project.git(&["checkout", "-q", "-b", "feat/squash"]);
    fs::write(
        project.repo.join("README.md"),
        "# Squashed delivery change\n",
    )
    .unwrap();
    project.git(&["add", "README.md"]);
    project.git(&["commit", "-q", "-m", "branch commit"]);
    let branch_sha = project.git(&["rev-parse", "HEAD"]);
    let branch_tree = project.git(&["rev-parse", "HEAD^{tree}"]);
    project.git(&["checkout", "-q", "main"]);

    let store = project.store();
    let now = Timestamp::now();
    let squash_task = TaskId::new("squash:T001").unwrap();
    mark_task_done_with_check(&store, &squash_task, &branch_sha, &branch_tree, now);

    // Before squash merge, state is waiting_to_land.
    let before_squash = project.show("PRD-squash");
    assert_eq!(before_squash["delivery"]["state"], "waiting_to_land");

    // Squash-merge onto `main` (new SHA, not an ancestor of branch_sha).
    project.git(&["merge", "-q", "--squash", "feat/squash"]);
    project.git(&["commit", "-q", "-m", "squash feat/squash"]);
    let main_sha = project.git(&["rev-parse", "HEAD"]);
    assert_ne!(main_sha, branch_sha);

    let after_squash = project.show("PRD-squash");
    assert_eq!(after_squash["delivery"]["state"], "not_reviewed");

    // 2) F003: Canonical `not reviewed: no reviewer set` is NOT double-prefixed.
    let squash_prd = PrdId::new("PRD-squash").unwrap();
    store
        .record_closing_review(
            ClosingReviewRecordedData {
                status: ClosingReviewStatus::NotReviewed,
                reason: Some("not reviewed: no reviewer set".into()),
                ..review(&squash_prd, squash_task, &branch_sha, &main_sha)
            },
            ActorId::new("tester").unwrap(),
            now.checked_add_secs(5).unwrap(),
        )
        .unwrap();
    let norev_show = project.show("PRD-squash");
    assert_eq!(
        norev_show["delivery"]["summary_label"],
        "not reviewed: no reviewer set"
    );
    let norev_text = project.text(&["prd", "show", "--id", "PRD-squash"]);
    assert!(norev_text.contains("Delivery: not_reviewed (not reviewed: no reviewer set)"));
    assert!(!norev_text.contains("not reviewed: not reviewed:"));

    // 3) F002: Parsing a new unapproved draft rev 2 returns delivery state to `building` (matching `prd close`).
    let base_digest = norev_show["source_sha256"].as_str().unwrap().to_owned();
    let updated_prd = project.repo.join("PRD-squash.md");
    let mut revised = sample_prd_markdown("Squash Merge PRD v2");
    revised.push_str("\n<!-- rev 2 draft -->\n");
    fs::write(&updated_prd, revised).unwrap();
    project.cli().json(&[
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
    ]);
    let draft_show = project.show("PRD-squash");
    assert_eq!(draft_show["delivery"]["state"], "building");
}

// Exercise the installed command path, with a bounded local substitute for the model.
#[cfg(unix)]
mod dispatch {
    use super::*;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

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
            let project = Project::initialized("local-queue");
            let bin = project.home.join("bin");
            // The repair test is already present at the original delivery. Its
            // code does not change when a second PRD fixes the missing detail.
            let tests = [
                PytestCase {
                    file: "tests/test_readme.py",
                    name: "test_readme",
                    marker: "repo",
                },
                PytestCase {
                    file: "tests/test_repair.py",
                    name: "test_repair",
                    marker: "repaired",
                },
            ];
            for test in &tests {
                test.write(&project.repo, "README.md");
            }
            project.git(&["add", "tests"]);
            project.git(&["commit", "-qm", "check for the linked repair detail"]);
            pytest(&bin, "README.md", &tests);
            let config = project.home.join(".anvil-rs");
            fs::create_dir_all(&config).unwrap();
            fs::write(
                config.join("config.yaml"),
                "closing_reviewer: \"pi local/demo high\"\n",
            )
            .unwrap();
            stub(
                &bin,
                "pi",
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
if test -d "$HOME/capture"; then
    review=$(sed -n 's/.*"review_id": "\([^"]*\)".*/\1/p' INSTRUCTIONS.md)
    inputs="$HOME/capture/$review"
    git -C copy diff --quiet HEAD
    head=$(git -C copy rev-parse HEAD)
    if test -d "$inputs"; then
        test "$(cat "$inputs/head")" = "$head"
        cmp "$inputs/APPROVED_PRD.md" APPROVED_PRD.md
        cmp "$inputs/COMBINED_DIFF.patch" COMBINED_DIFF.patch
    else
        mkdir "$inputs"
        echo "$head" > "$inputs/head"
        cp APPROVED_PRD.md COMBINED_DIFF.patch "$inputs/"
    fi
fi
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
        printf '{"req_id":"%s","status":"met","test_command":"pytest tests/test_readme.py"}' "$req"
    done
    echo ']}'
} > findings.json
"#,
            );
            project
        }

        fn call(&self, args: &[&str]) -> Value {
            self.cli().json(args)["data"].take()
        }

        fn concurrent_calls(&self, args: &[&str]) -> [Value; 3] {
            // On macOS a detached worker can inherit a sibling's response pipe.
            // Read each reply when its CLI exits, independent of the worker's lifetime.
            std::thread::scope(|scope| {
                let calls = std::array::from_fn(|_| {
                    scope.spawn(|| {
                        let reply = tempfile::NamedTempFile::new_in(&self.root).unwrap();
                        let status = self
                            .cli()
                            .arg("--json")
                            .args(args)
                            .stdin(std::process::Stdio::null())
                            .stdout(reply.reopen().unwrap())
                            .status()
                            .unwrap();
                        assert!(status.success(), "{args:?}: {status}");
                        let mut result: Value = serde_json::from_reader(reply).unwrap();
                        assert_eq!(result["ok"], true, "{result}");
                        result["data"].take()
                    })
                });
                calls.map(|call| call.join().unwrap())
            })
        }

        fn plan(&self, slug: &str) {
            self.plan_path(slug, "README.md");
        }

        fn plan_path(&self, slug: &str, file: &str) {
            let markdown = sample_prd_markdown(slug)
                .replace("README.md", file)
                .replace("cargo test --locked -p demo", "git diff --check");
            self.plan_file(
                &format!("PRD-{slug}"),
                self.home.join(format!("{slug}.md")),
                &markdown,
            );
        }

        fn submit(&self, slug: &str, reused: bool) -> String {
            self.plan(slug);
            self.submit_task(&format!("{slug}:T001"), reused)
        }

        fn submit_task(&self, task: &str, reused: bool) -> String {
            let (tree, sha) = self.commit_file(task, "README.md", "updated repo\n");
            self.submit_from(&tree, task, reused);
            sha
        }

        fn commit_file(&self, task: &str, file: &str, body: &str) -> (PathBuf, String) {
            let claim = self.call(&["--actor", "test-author", "claim", task, "--worktree"]);
            let tree = PathBuf::from(claim["worktree_path"].as_str().unwrap());
            fs::write(tree.join(file), body).unwrap();
            git(&tree, &self.home, &["add", file]);
            git(&tree, &self.home, &["commit", "-qm", task, "--allow-empty"]);
            let sha = git(&tree, &self.home, &["rev-parse", "HEAD"]);
            (tree, sha)
        }

        fn submit_from(&self, tree: &std::path::Path, task: &str, reused: bool) {
            let submitted = cli(tree, &self.home, &self.state).json(&[
                "--actor",
                "test-author",
                "submit",
                task,
                "--wait",
            ]);
            let submit = &submitted["data"];
            assert_eq!(submit["status"], "done", "{submit}");
            assert_eq!(submit["checks"][0]["reused"], reused, "{submit}");
        }

        fn land(&self, slug: &str, sha: &str) {
            self.git(&["merge", "--ff-only", sha]);
            self.call(&[
                "apply",
                &format!("{slug}:T001"),
                "--landed",
                "--commit",
                sha,
            ]);
        }

        fn reviewer_calls(&self) -> String {
            fs::read_to_string(self.home.join("calls")).unwrap()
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
        p.call(&["status"]);
        let renewed = p.waiter();
        assert!(renewed.running && renewed.expired_at.is_none());
        p.call(&["status"]);
        assert_eq!(p.waiter().pid, renewed.pid);
        p.git(&["merge", "--ff-only", &aged]);
        p.settled();
        assert_eq!(p.reviewer_calls(), "PRD-aged\n");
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
        p.call(&["status"]);
        let renewed = p.waiter();
        assert!(renewed.running && renewed.expired_at.is_none());
        assert_eq!(renewed.pid, previous.pid);
        assert_eq!(
            renewed.prd_wait_since["PRD-young"],
            previous.prd_wait_since["PRD-young"]
        );
        assert!(renewed.prd_wait_since["PRD-aged"] > previous.prd_wait_since["PRD-aged"]);
        p.call(&["status"]);
        assert_eq!(p.waiter().prd_wait_since, renewed.prd_wait_since);
        p.git(&["merge", "--ff-only", &aged]);
        p.git(&["merge", "--no-edit", &young]);
        p.settled();
        let calls = p.reviewer_calls();
        assert_eq!(calls.lines().count(), 2);
        assert!(calls.contains("PRD-aged\n") && calls.contains("PRD-young\n"));
    }

    #[test]
    fn closing_error_preserves_a_committed_landing_and_access_to_status() {
        let p = Project::new();
        p.plan_prd("PRD-logged", "logged");
        let store = p.store();
        let task = TaskId::new("logged:T001").unwrap();
        let sha = p.git(&["rev-parse", "HEAD"]);
        let tree = p.git(&["rev-parse", "HEAD^{tree}"]);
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
        p.call(&["status"]);
        fs::remove_dir(queue).unwrap();
        assert!(!p.home.join("calls").exists());
        p.call(&["prd", "close", "logged"]);
        p.settled();
        assert_eq!(p.reviewer_calls(), "PRD-logged\n");
    }

    #[test]
    fn closing_error_preserves_a_due_review_until_the_next_command() {
        let p = Project::new();
        let lock =
            anvil_actions::closing::ClosingReviewPaths::for_state_dir(&p.state).run_lock_path;
        fs::create_dir_all(&lock).unwrap();
        let sha = p.submit("held", false);
        p.git(&["merge", "--ff-only", &sha]);
        let store = p.store();
        let id = PrdId::new("PRD-held").unwrap();
        eventually(|| store.current_closing_review(&id).unwrap().is_some() && !p.waiter().running);
        let due = store.current_closing_review(&id).unwrap().unwrap();
        assert_eq!(due.status, ClosingReviewStatus::Due);
        assert!(!p.home.join("calls").exists());
        fs::remove_dir(lock).unwrap();
        p.call(&["status"]);
        p.settled();
        let completed = store.current_closing_review(&id).unwrap().unwrap();
        assert_eq!(completed.review_id, due.review_id);
        assert_eq!(completed.status, ClosingReviewStatus::Completed);
        assert_eq!(p.reviewer_calls(), "PRD-held\n");
    }

    #[test]
    fn recover_persisted_selection_before_first_spawn_and_ignore_the_backlog() {
        let p = Project::new();
        let sha = p.git(&["rev-parse", "HEAD"]);
        let tree = p.git(&["rev-parse", "HEAD^{tree}"]);
        let store = p.store();
        for slug in ["prior", "explicit"] {
            p.plan_prd(&format!("PRD-{slug}"), slug);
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
        p.call(&["status"]);
        p.settled();
        let reviews = store.list_closing_reviews(None).unwrap();
        assert_eq!(reviews.len(), 1);
        assert_eq!(reviews[0].prd_id.as_str(), "PRD-explicit");
        assert_eq!(reviews[0].status, ClosingReviewStatus::Completed);
        let replay = p.call(&["prd", "close", "explicit"]);
        assert_eq!(replay["created"], false);
        assert_eq!(replay["status"], "completed");
        p.settled();
        assert_eq!(p.reviewer_calls(), "PRD-explicit\n");
    }

    fn revise_plan(p: &Project, slug: &str, markdown: &str) {
        let id = PrdId::new(format!("PRD-{slug}")).unwrap();
        let digest = p.call(&["prd", "show", "--id", id.as_str()])["source_sha256"]
            .as_str()
            .unwrap()
            .to_owned();
        let path = p.home.join(format!("{slug}.md"));
        fs::write(&path, markdown).unwrap();
        p.call(&[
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
        ]);
        p.call(&["prd", "approve", "--id", id.as_str()]);
        p.call(&["--prd", id.as_str(), "plan"]);
    }

    #[test]
    fn overlapping_squash_landings_keep_each_review_patch_through_retry_and_replay() {
        use anvil_core::ClosingAttemptOutcome::{Crashed, Started, Succeeded};
        let project = Project::new();
        let home = &project.home;
        let capture = home.join("capture");
        fs::create_dir(&capture).unwrap();
        let store = project.store();
        let submit = |task, path, body| {
            let (tree, checked) = project.commit_file(task, path, body);
            project.submit_from(&tree, task, false);
            (tree, checked)
        };
        let squash = |sha: &str, subject: &str| {
            project.git(&["merge", "--squash", sha]);
            project.git(&["commit", "-qm", subject]);
            project.git(&["rev-parse", "HEAD"])
        };

        // Both checks start at the same base. Expose both squash commits to the
        // waiter in a single update so neither can be reviewed prematurely.
        project.plan("retry");
        project.plan_path("guide", "GUIDE.md");
        let (first_tree, journal) = submit("retry:T001", "README.md", "repo version one\n");
        let (_, guide) = submit("guide:T001", "GUIDE.md", "Guide to the board\n");
        let pre_landing = project.snapshot("pre-landing");
        project.git(&["checkout", "-qb", "integration"]);
        let first = squash(&journal, "land journal");
        let second = squash(&guide, "land guide");
        project.git(&["checkout", "-q", "main"]);
        project.git(&["merge", "--ff-only", "integration"]);
        project.settled();

        let current =
            |store: &Store, prd: &PrdId| store.current_closing_review(prd).unwrap().unwrap();
        let check = |slug: &str,
                     checked: &str,
                     landing: &str,
                     integrated: &str,
                     attempts: &[anvil_core::ClosingAttemptOutcome]| {
            let prd = PrdId::new(format!("PRD-{slug}")).unwrap();
            let review = current(&store, &prd);
            assert_eq!(review.status, ClosingReviewStatus::Completed);
            assert!(!review.manual);
            assert_eq!(review.integrated_commit, integrated);
            assert_eq!(
                review.task_commits[&TaskId::new(format!("{slug}:T001")).unwrap()],
                checked
            );
            let outcomes: Vec<_> = store
                .list_closing_review_attempts(Some(&review.review_id))
                .unwrap()
                .into_iter()
                .map(|a| a.outcome)
                .collect();
            assert_eq!(outcomes, attempts);

            let inputs = capture.join(&review.review_id);
            let read = |name: &str| fs::read_to_string(inputs.join(name)).unwrap();
            assert_eq!(
                read("APPROVED_PRD.md"),
                fs::read_to_string(home.join(format!("{slug}.md"))).unwrap()
            );
            assert_eq!(read("head").trim(), integrated);
            let patch = read("COMBINED_DIFF.patch");
            assert_ne!(checked, landing);
            for commit in [checked, landing] {
                let diff = project.git(&["diff", &format!("{commit}^"), commit]);
                assert_eq!(patch, format!("{diff}\n"), "{slug}");
            }
            review
        };
        let once = [Started, Succeeded];
        let retry = [Started, Crashed, Started, Succeeded];
        let original = check("retry", &journal, &first, &second, &retry);
        let neighbor = check("guide", &guide, &second, &second, &once);

        // Select explicitly from before landing. The stub compares each fresh
        // patch with the one it received for the same automatic review.
        let manual = project.restore(&pre_landing, "manual");
        let manual_store = Store::open(&manual).unwrap();
        for review in [&original, &neighbor] {
            let prd = review.prd_id.as_str();
            let reply = cli(&project.repo, home, &manual).json(&["prd", "close", "--id", prd]);
            assert_eq!(reply["data"]["created"], true);
            assert_eq!(reply["data"]["review_id"], review.review_id);
            wait_for_idle(&manual, "manual overlap review");
            let selected = current(&manual_store, &review.prd_id);
            assert!(selected.manual);
            assert_eq!(selected.status, ClosingReviewStatus::Completed);
            assert_eq!(selected.integrated_commit, second);
            assert_eq!(selected.requirement_results, review.requirement_results);
        }

        // Replace only the journal on the newer base.
        project.call(&[
            "apply",
            "retry:T001",
            "--reject",
            "--rationale",
            "revise the journal",
        ]);
        // Keep the first checkout but free the generated names for the new claim.
        git(&first_tree, home, &["branch", "-m", "first-journal"]);
        let previous = first_tree.to_str().unwrap();
        project.git(&["worktree", "move", previous, "../original"]);
        let (_, replacement) = submit("retry:T001", "README.md", "repo version two\n");
        let landed = squash(&replacement, "replace journal");
        project.call(&["apply", "retry:T001", "--landed", "--commit", &landed]);
        project.settled();
        let revised = check("retry", &replacement, &landed, &landed, &once);
        assert_ne!(revised.review_id, original.review_id);
        let history = store.list_closing_reviews(Some(&original.prd_id)).unwrap();
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].status, ClosingReviewStatus::Superseded);
        assert_eq!(current(&store, &neighbor.prd_id), neighbor);

        let calls = project.reviewer_calls();
        let restored = project.restore(&project.snapshot("completed"), "replayed");
        let (replayed, _) = Store::replay_from_empty(&restored).unwrap();
        assert_eq!(
            replayed.list_closing_reviews(None).unwrap(),
            store.list_closing_reviews(None).unwrap()
        );
        assert_eq!(
            replayed.list_closing_review_attempts(None).unwrap(),
            store.list_closing_review_attempts(None).unwrap()
        );
        let mut reader = mcp(&project.repo, home, &restored);
        for review in [&revised, &neighbor] {
            let prd = review.prd_id.as_str();
            let reused = project.call(&["prd", "close", prd]);
            assert_eq!(reused["created"], false);
            assert_eq!(reused["review_id"], review.review_id);
            let delivered = project.delivery(prd, "delivered");
            assert_eq!(delivered["counts"]["requirements_shown"], 4);
            assert_eq!(
                reader.call_ok("show_prd", serde_json::json!({"prd":prd}))["delivery"],
                delivered
            );
        }
        reader.shutdown_cleanly();
        project.settled();
        assert_eq!(project.reviewer_calls(), calls);
    }

    #[test]
    fn a_new_plan_supersedes_the_completed_review_and_runs_once_on_landing() {
        let p = Project::new();
        let first = p.submit("replan", false);
        p.land("replan", &first);
        p.settled();
        let store = p.store();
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
        p.git(&["merge", "--ff-only", &second]);
        p.settled();
        let history = store.list_closing_reviews(Some(&id)).unwrap();
        assert_eq!(history.len(), 2);
        assert_eq!(history[0].status, ClosingReviewStatus::Superseded);
        assert_eq!(history[1].status, ClosingReviewStatus::Completed);
        assert_eq!(history[1].integrated_commit, second);
        assert_eq!(p.reviewer_calls(), "PRD-replan\nPRD-replan\n");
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
        let delivery = p.show("overridden");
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
        p.git(&["add", "-f", ".anvil-rs/config.yaml"]);
        p.git(&["commit", "-qm", "Project setting"]);
        for configured in [false, true] {
            if configured {
                fs::write(&owner, &original).unwrap();
            }
            let value = p.cli().refused(&["prd", "close", "overridden"]);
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
        for close in p.concurrent_calls(&["prd", "close", "bad"]) {
            assert_eq!(close["created"], false);
        }
        let second = p.submit("retry", true);
        p.land("retry", &second);
        let state = p.call(&["status"]);
        assert_eq!(state["active_claim_count"], 0, "{state}");
        assert!(!p.home.join("overlap").exists());
        fs::remove_file(pause).unwrap();
        p.settled();
        let store = p.store();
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
            p.reviewer_calls(),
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
                std::process::Command::new("kill")
                    .args(["-KILL", &pid.to_string()])
                    .status()
                    .unwrap()
                    .success()
            );
            eventually(|| !anvil_actions::checks::default_is_pid_alive(pid));
        };
        interrupt();
        assert!(!p.home.join("calls").exists());
        p.git(&["merge", "--ff-only", &sha]);
        p.call(&["status"]);
        eventually(|| {
            fs::read_to_string(p.home.join("supervisor"))
                .is_ok_and(|pid| pid.trim() == p.waiter().pid.unwrap().to_string())
        });
        interrupt();
        p.concurrent_calls(&["list"]);
        assert!(p.waiter().running);
        fs::remove_file(&pause).unwrap();
        p.settled();
        let store = p.store();
        let records = store.list_closing_reviews(None).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].status,
            ClosingReviewStatus::Completed,
            "{:?}",
            records[0]
        );
        assert_eq!(records[0].requirement_results.len(), 4);
        assert_eq!(p.reviewer_calls(), "PRD-fresh\nPRD-fresh\n");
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
        let origin_sha = p.git(&["rev-parse", "HEAD"]);
        let origin_tree = p.git(&["rev-parse", "HEAD^{tree}"]);
        p.plan_prd("PRD-origin", "origin");
        let store = p.store();
        mark_task_done_with_check(
            &store,
            &TaskId::new("origin:T001").unwrap(),
            &origin_sha,
            &origin_tree,
            Timestamp::now(),
        );
        p.git(&["branch", "release", &origin_sha]);
        p.call(&["prd", "close", "origin", "--main-ref", "release"]);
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
                    test_command: "pytest tests/test_repair.py".to_owned(),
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
        let store = p.store();
        let origin_prd = PrdId::new("PRD-origin").unwrap();
        let review_before = store.current_closing_review(&origin_prd).unwrap().unwrap();
        assert_eq!(review_before.status, ClosingReviewStatus::Completed);

        let repair_task = setup_linked_repair(p, &store, &review_before.review_id);

        let (tree, repair_sha) = p.commit_file(
            repair_task.as_str(),
            "README.md",
            "updated repo with repaired detail\n",
        );
        if reused_repair_check {
            // The repair changes the tree. Seed reuse with a real pass on that exact tree.
            use anvil_actions::checks::{ApprovedChecksRequest, run_approved_checks_for_task};
            let result = run_approved_checks_for_task(
                &store,
                &ApprovedChecksRequest {
                    claim_id: store.get_task(&repair_task).unwrap().active_claim_id,
                    task_id: repair_task.clone(),
                    commit_sha: repair_sha.clone(),
                    tree_sha: git(&tree, &p.home, &["rev-parse", "HEAD^{tree}"]),
                    source_repo_dir: p.repo.clone(),
                    actor: ActorId::new("test-author").unwrap(),
                    now: Timestamp::now(),
                },
                &Default::default(),
            )
            .unwrap();
            assert!(!result[0].reused);
            assert_eq!(result[0].result.outcome, CheckOutcomeKind::Passed);
        }
        p.submit_from(&tree, repair_task.as_str(), reused_repair_check);
        let test_blob =
            |commit: &str| p.git(&["rev-parse", &format!("{commit}:tests/test_repair.py")]);
        assert_eq!(
            test_blob(&review_before.integrated_commit),
            test_blob(&repair_sha)
        );

        if let Some(main_ref) = origin_main_ref {
            p.git(&["merge", "--ff-only", &repair_sha]);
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
            p.git(&["branch", "-f", main_ref, &repair_sha]);
        } else {
            p.land("repair", &repair_sha);
        }
        p.settled();

        let findings = store
            .list_closing_findings(Some(&review_before.review_id))
            .unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].finding_id, "F001");
        assert_eq!(
            findings[0].status,
            ClosingFindingStatus::Resolved,
            "{findings:?}"
        );
        let runs = store
            .list_closing_finding_tests(Some(&review_before.review_id), Some("F001"))
            .unwrap();
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].phase, ClosingFindingTestPhase::Verification);
        // Legacy records have no assertion digest. Reproduce twice at origin
        // and run the same test once on the landed repair.
        assert_eq!(
            p.pytest_attempts("tests/test_repair.py"),
            ["fail", "fail", "pass"]
        );
        assert_eq!(runs[0].commit_sha, repair_sha);
        assert_eq!(runs[0].outcome, CheckOutcomeKind::Passed);
        assert!(
            runs[0]
                .output_extract
                .contains("tests/test_repair.py::test_repair")
        );
        assert_eq!(findings[0].linked_task_id.as_ref(), Some(&repair_task));

        assert_eq!(
            store.list_closing_reviews(Some(&origin_prd)).unwrap(),
            [review_before]
        );
        assert_eq!(p.reviewer_calls(), "PRD-origin\nPRD-repair\n");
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
            let store = p.store();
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
                p.call(&[
                    "--actor",
                    "test-author",
                    "claim",
                    repair.as_str(),
                    "--worktree",
                ])
            };
            let expected = match case {
                Case::Blocked => {
                    claim_repair();
                    p.call(&[
                        "--actor",
                        "test-author",
                        "release",
                        repair.as_str(),
                        "--blocked",
                        "waiting for inputs",
                    ]);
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
                        cli(&tree, &p.home, &p.state).refused(&[
                            "--actor",
                            "test-author",
                            "submit",
                            repair.as_str(),
                            "--fresh",
                            "--wait",
                            "--add-check",
                            "false",
                        ]);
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
                        let reply = p.call(&["prd", "close", "origin"]);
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
            assert_eq!(p.reviewer_calls(), "PRD-origin\n");
        }
    }
}
