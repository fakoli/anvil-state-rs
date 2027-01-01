//! End-to-end delivery-closing journey test (`v0.6-delivery-closing:T108`, `R001`–`R014`).
//!
//! Runs the public binary with a disposable Pi substitute. The fixture pauses the reviewer
//! to test the write guard and CLI/MCP progress, supplies one test-only commit, then proves
//! that a repair is verified against the original test before delivery.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};

#[path = "support/closing.rs"]
pub mod closing;
#[path = "support/stdio.rs"]
pub mod stdio;
use anvil_actions::closing::{
    ClosingReviewPaths, compute_prd_delivery_status, inspect_closing_waiter,
};
use anvil_actions::findings::{apply_closing_owner_decision, list_owner_closing_inbox};
use anvil_core::{
    ActorId, CheckOutcomeKind, ClosingFindingStatus, ClosingFindingTestPhase,
    ClosingOwnerDecisionKind, ClosingReviewStatus, PrdId, TaskPriority, TaskStatus, Timestamp,
    sha256_hex,
};
use anvil_store::{ReadOnlyStore, Store};
use closing::{ANVIL, CliCommand, Project, PytestCase, cli, git, pytest, stub};
use serde_json::{Value, json};
use stdio::StdioMcpProcess;

const FIXTURE_MARKER: &str = "private-fixture-input";

const JOURNEY_PRD: &str = "# PRD-default — Ledger Export Delivery\n\n\
## Summary\n\
Export every ledger row reliably and flush the trailing record on close.\n\n\
## Goals\n\
- Ensure exported ledgers never drop the final row.\n\n\
## Requirements\n\
- R001: Ledger export must flush the trailing record on close.\n\
- R002: Ledger header format remains stable.\n\
- R003: Legacy consumers can read the exported header.\n\
- R004: Rust export reader reads exported ledger rows.\n\n\
## Features\n\
### F001: Ledger Export\n\
Write and flush ledger output.\n\n\
**Requirements:** R001, R002, R003, R004\n\n\
## Tasks\n\
### T001: Implement ledger export\n\
**Feature:** F001\n\
**Likely files:** src/ledger.txt\n\n\
**Acceptance criteria:**\n\
- Export writes ledger output and passes ordinary checks.\n\n\
**Verification:**\n\
- `git diff --check && echo ok`\n";

const LEDGER: &str = "src/ledger.txt";
const CASES: [PytestCase; 6] = [
    PytestCase {
        file: "tests/test_header_format.py",
        name: "test_header_format",
        marker: "HEADER_OK",
    },
    PytestCase {
        file: "tests/test_closing_planted.py",
        name: "test_trailing_flush",
        marker: "FLUSH_OK",
    },
    PytestCase {
        file: "tests/test_closing_routine.py",
        name: "test_routine_cleanup",
        marker: "FORMAT_OK",
    },
    PytestCase {
        file: "tests/test_closing_wrong.py",
        name: "test_header_stable",
        marker: "HEADER_OK",
    },
    PytestCase {
        file: "tests/test_closing_serious.py",
        name: "test_serious_outside_plan",
        marker: "ARCHIVE_OK",
    },
    PytestCase {
        file: "tests/test_closing_prior.py",
        name: "test_legacy_count",
        marker: "COUNT_OK",
    },
];

fn mcp(repo: &Path, home: &Path, state: &Path) -> StdioMcpProcess {
    StdioMcpProcess::connect(
        cli(repo, home, state).arg("mcp"),
        "2024-11-05",
        "closing-journey-test",
        "1.0",
    )
}

fn write_stub_pi_reviewer(bin: &Path, report: &Path, state: &Path, guard: &Path) {
    #[cfg(unix)]
    let source = format!(
        r#"#!/bin/sh
set -eu
if [ "${{ANVIL_RS_CLOSING:-}}" != "1" ]; then
  echo "ANVIL_RS_CLOSING must be 1" >&2
  exit 11
fi
cat >/dev/null
if [ ! -f INSTRUCTIONS.md ]; then
  mkdir tests
  echo true >tests/probe.sh
  echo PASS >test_run.log
  echo '{{"findings":[]}}' >findings.json
  exit 0
fi
if "{anvil}" --state-dir "{state}" --json prd close PRD-default > "{marker}" 2>&1; then
  echo "ERROR: state mutation unexpectedly succeeded under ANVIL_RS_CLOSING=1" >&2
  exit 12
fi
touch "{marker}.ready"
i=0
until test -e "{fixture}"; do
    i=$((i+1))
    test "$i" -le 400 || exit 13
    sleep 0.05
done
cp "{fixture}" ./findings.json
"#,
        anvil = ANVIL,
        state = state.display(),
        marker = guard.display(),
        fixture = report.display()
    );
    #[cfg(windows)]
    let source = format!(
        r#"@echo off
if not "%ANVIL_RS_CLOSING%"=="1" exit /b 11
if not exist INSTRUCTIONS.md (
  mkdir tests
  echo true>tests\probe.cmd
  echo PASS>test_run.log
  echo {{"findings":[]}}>findings.json
  exit /b 0
)
"{anvil}" --state-dir "{state}" --json prd close PRD-default > "{marker}" 2>&1
if %errorlevel%==0 exit /b 12
echo ready>"{marker}.ready"
for /L %%i in (1,1,50) do (
  if exist "{fixture}" goto reply
  powershell.exe -NoProfile -Command "Start-Sleep -Milliseconds 100"
)
exit /b 13
:reply
copy /y "{fixture}" findings.json >nul
exit /b 0
"#,
        anvil = ANVIL,
        state = state.display(),
        marker = guard.display(),
        fixture = report.display()
    );
    stub(bin, "pi", &source);
}

fn mixed_result_findings_fixture(
    review: &anvil_store::ClosingReviewView,
    test_commit: &str,
) -> Value {
    let f1 = json!({
        "title": "Ledger export drops trailing record on close",
        "user_impact": "Users lose the final exported ledger row whenever a batch closes.",
        "test_command": "pytest tests/test_closing_planted.py",
        "requirement_id": "R001",
        "high_impact": false
    });
    let f2 = json!({
        "title": "Routine whitespace cleanup in unrelated helper",
        "user_impact": "Minor formatting inconsistency outside the PRD plan.",
        "test_command": "pytest tests/test_closing_routine.py",
        "high_impact": false
    });
    let f3 = json!({
        "title": "False alarm on stable header format",
        "user_impact": "Claimed mismatch does not actually fail.",
        "test_command": "pytest tests/test_closing_wrong.py",
        "high_impact": false
    });
    let f4 = json!({
        "title": "Legacy archive reader truncates oversized rows",
        "user_impact": "High-impact data truncation outside this PRD plan requiring owner decision.",
        "test_command": "pytest tests/test_closing_serious.py",
        "high_impact": true
    });
    let prior = json!({
        "title": "Legacy counter is absent even before the export change",
        "user_impact": "The old ledger counter is missing.",
        "test_command": "pytest tests/test_closing_prior.py",
        "requirement_id": "R002",
        "high_impact": true
    });
    let mut findings = [f1, f2, f3, f4, prior];
    for finding in &mut findings {
        finding["test_commit"] = json!(test_commit);
    }
    json!({
        "prd_id": review.prd_id.as_str(),
        "review_id": review.review_id,
        "integrated_commit": review.integrated_commit,
        "requirements": [
            {
                "req_id": "R001",
                "status": "not_met",
                "test_command": "pytest tests/test_closing_planted.py"
            },
            {
                "req_id": "R002",
                "status": "met",
                "test_command": "pytest tests/test_header_format.py"
            },
            {"req_id": "R003", "status": "could_not_tell"},
            {
                "req_id": "R004",
                "status": "met",
                "test_command": "cargo test --locked --test reader"
            }
        ],
        "findings": findings
    })
}

fn wait_until(label: &str, timeout_secs: u64, mut pending: impl FnMut() -> Option<&'static str>) {
    let started = std::time::Instant::now();
    while let Some(reason) = pending() {
        assert!(
            started.elapsed().as_secs() < timeout_secs,
            "timed out after {timeout_secs}s waiting for {label} ({reason})"
        );
        std::thread::sleep(std::time::Duration::from_millis(35));
    }
}

fn wait_for_idle(state_dir: &Path, phase: &str) {
    let selected = state_dir.join("check-runner/closing-selected.json");
    // One review can launch dozens of Git commands and repeat several checks.
    wait_until(phase, 60, || {
        if selected.exists() {
            return Some("selection pending");
        }
        inspect_closing_waiter(state_dir, anvil_actions::checks::default_is_pid_alive)
            .unwrap()
            .running
            .then_some("worker still running")
    });
}

fn delivery(
    repo: &Path,
    home: &Path,
    state: &Path,
    mcp: &mut StdioMcpProcess,
    expected: &str,
) -> Value {
    let status = cli(repo, home, state).json(&["status"]);
    let show = cli(repo, home, state).json(&["prd", "show", "--id", "PRD-default"]);
    let mcp_status = mcp.call_ok("status", json!({}));
    let mcp_show = mcp.call_ok("show_prd", json!({"prd": "PRD-default"}));
    let detail = &show["data"]["delivery"];
    assert_eq!(detail["state"], expected, "{detail}");
    for other in [
        &status["data"]["prds"][0]["delivery"],
        &mcp_status["prds"][0]["delivery"],
        &mcp_show["delivery"],
    ] {
        for key in [
            "state",
            "review_id",
            "approved_revision",
            "integrated_commit",
            "counts",
            "reason",
            "not_reviewed_reason",
        ] {
            assert_eq!(other[key], detail[key], "CLI and MCP disagree on {key}");
        }
        assert_eq!(
            other["progress"]["runner_running"],
            detail["progress"]["runner_running"]
        );
    }
    assert_eq!(detail["findings"], mcp_show["delivery"]["findings"]);
    assert_eq!(detail["requirements"], mcp_show["delivery"]["requirements"]);
    for (surface, payload) in [
        ("CLI status", &status),
        ("CLI show_prd", &show),
        ("MCP status", &mcp_status),
        ("MCP show_prd", &mcp_show),
    ] {
        assert!(
            !payload.to_string().contains(FIXTURE_MARKER),
            "{surface} exposed a private fixture path"
        );
    }
    let history = fs::read_to_string(state.join("events.jsonl")).unwrap();
    assert!(!history.contains(FIXTURE_MARKER));
    detail.clone()
}

fn submit_ledger(
    project: &Project,
    actor: &str,
    task: &str,
    retained_test: Option<&str>,
    ledger: &str,
) -> String {
    let claim = project.cli().json(&["--actor", actor, "claim", task]);
    let tree = PathBuf::from(claim["data"]["worktree_path"].as_str().unwrap());
    if let Some(reference) = retained_test {
        git(&tree, &project.home, &["cherry-pick", reference]);
    }
    fs::write(tree.join(LEDGER), ledger).unwrap();
    git(&tree, &project.home, &["add", LEDGER]);
    git(&tree, &project.home, &["commit", "-qm", task]);
    let submitted = cli(&tree, &project.home, &project.state)
        .json(&["--actor", actor, "submit", task, "--wait"]);
    assert_eq!(submitted["data"]["status"], "done");
    claim["data"]["branch"].as_str().unwrap().to_owned()
}

#[test]
fn closing_journey_t108_planted_fault_mixed_results_repair_and_delivered_parity() {
    let project = Project::empty();
    let Project {
        root,
        repo,
        home,
        state,
        ..
    } = &project;
    let bin = home.join("bin");

    // All three regressions pass here. The missing legacy counter predates this change.
    fs::create_dir(repo.join("src")).unwrap();
    fs::write(
        repo.join(LEDGER),
        "HEADER_OK\nFLUSH_OK\nFORMAT_OK\nARCHIVE_OK\n",
    )
    .unwrap();
    CASES[0].write(repo, LEDGER);
    project.git(&["add", "."]);
    project.git(&["commit", "-qm", "working ledger"]);
    let baseline = fs::read(repo.join(LEDGER)).unwrap();

    let prd_file = repo.join("PRD-default.md");
    fs::write(&prd_file, JOURNEY_PRD).unwrap();
    for args in [
        &["init", "--name", "journey"][..],
        &["prd", "parse", "--file", prd_file.to_str().unwrap()],
        &["prd", "approve"],
        &["plan"],
    ] {
        project.cli().json(args);
    }

    let report = root.join("reply.json");
    let guard_marker = root.join("guard");
    pytest(&bin, LEDGER, &CASES);
    write_stub_pi_reviewer(&bin, &report, state, &guard_marker);
    fs::create_dir_all(home.join(".anvil-rs")).unwrap();
    let missing = root.join(FIXTURE_MARKER);
    fs::write(
        home.join(".anvil-rs/config.yaml"),
        json!({
            "closing_reviewer": "pi local/demo high",
            "closing_fixture_inputs": {
                "toolchain": missing.join("toolchain"),
                "vendor": missing.join("vendor")
            }
        })
        .to_string(),
    )
    .unwrap();
    let mut current = mcp(repo, home, state);
    let mut check_delivery = |expected: &str| delivery(repo, home, state, &mut current, expected);
    check_delivery("building");

    let branch = submit_ledger(
        &project,
        "builder-a",
        "T001",
        None,
        "HEADER_OK\nBUG_MISSING_FLUSH\n",
    );
    check_delivery("waiting_to_land");
    let snapshot = root.join("pre-landing");
    project
        .cli()
        .json(&["snapshot", "create", "--out", snapshot.to_str().unwrap()]);
    let events_before_reviewer = fs::read(state.join("events.jsonl")).unwrap();
    project.git(&["merge", "-q", "--ff-only", &branch]);

    // The command has exited. Only the background worker can reach this marker.
    wait_until("paused reviewer", 20, || {
        (!root.join("guard.ready").exists()).then_some("guard marker missing")
    });
    let store = Store::open(state).unwrap();
    let id = PrdId::new("PRD-default").unwrap();
    let due_review = store.current_closing_review(&id).unwrap().unwrap();
    assert_eq!(due_review.status, ClosingReviewStatus::Running);
    assert!(!due_review.manual);
    let paused = check_delivery("in_review");
    assert_eq!(paused["progress"]["runner_running"], true);
    let guard_raw = fs::read_to_string(&guard_marker).expect("guard refusal output");
    let guard_json: Value = serde_json::from_str(guard_raw.trim()).unwrap_or_else(|err| {
        panic!("expected JSON refusal in guard marker: err={err}, raw={guard_raw:?}")
    });
    assert_eq!(guard_json["ok"], false);
    assert_eq!(
        guard_json["error"]["code"], "closing_review_read_only",
        "stub reviewer prd close must be refused specifically by ANVIL_RS_CLOSING guard: {guard_json}"
    );
    // The attempted reviewer mutation must not add an event.
    let events_after_reviewer = fs::read(state.join("events.jsonl")).unwrap();
    assert!(events_after_reviewer.starts_with(&events_before_reviewer));
    let appended_text =
        std::str::from_utf8(&events_after_reviewer[events_before_reviewer.len()..]).unwrap();
    let appended_events: Vec<Value> = appended_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid appended event JSON"))
        .collect();
    assert!(!appended_events.is_empty());
    for ev in &appended_events {
        let action = ev["payload"]["action"].as_str().unwrap_or("");
        assert!(
            matches!(
                action,
                "closing_review_recorded" | "closing_review_attempt_recorded"
            ),
            "unexpected event action appended during reviewer run: {ev}"
        );
        assert_eq!(ev["payload"]["data"]["review_id"], due_review.review_id);
        if action == "closing_review_recorded" {
            assert!(matches!(
                ev["payload"]["data"]["status"].as_str(),
                Some("due" | "running")
            ));
            assert_eq!(ev["payload"]["data"]["manual"], false);
        }
    }

    let run_dir = ClosingReviewPaths::for_state_dir(state)
        .run_dir(&due_review.review_id)
        .unwrap();
    let copy = run_dir.join("copy");
    for case in &CASES[1..] {
        case.write(&copy, LEDGER);
    }
    let reviewer_git = |args: &[&str]| git(&copy, home, args);
    reviewer_git(&["add", "tests"]);
    // Compute the expected control independently using the original ledger
    // and the exact test blobs staged by the reviewer.
    fs::write(copy.join(LEDGER), baseline).unwrap();
    reviewer_git(&["add", LEDGER]);
    let control_tree = reviewer_git(&["write-tree"]);
    reviewer_git(&[
        "restore",
        "--source=HEAD",
        "--staged",
        "--worktree",
        "--",
        LEDGER,
    ]);
    reviewer_git(&["commit", "-qm", "add closing review regression tests"]);
    let test_commit = reviewer_git(&["rev-parse", "HEAD"]);
    let reply = mixed_result_findings_fixture(&due_review, &test_commit);
    let tmp_reply = root.join("pending.json");
    fs::write(&tmp_reply, serde_json::to_vec(&reply).unwrap()).unwrap();
    fs::rename(tmp_reply, &report).unwrap();
    wait_for_idle(state, "automatic review");
    assert!(!run_dir.exists());
    let reviewed = store.current_closing_review(&id).unwrap().unwrap();
    assert_eq!(
        reviewed.status,
        ClosingReviewStatus::Completed,
        "{reviewed:?}"
    );
    let open = check_delivery("open_findings");
    assert_eq!(open["counts"]["requirements_shown"], 1);
    assert_eq!(open["counts"]["requirements_broken"], 1);
    assert_eq!(open["counts"]["requirements_not_shown"], 2);
    assert_eq!(open["counts"]["unconfirmed_findings"], 2);
    let requirements = open["requirements"].as_array().unwrap();
    let requirement = |id: &str| {
        requirements
            .iter()
            .find(|r| r["requirement_id"] == id)
            .unwrap_or_else(|| panic!("missing requirement {id}: {requirements:?}"))
    };
    assert_eq!(requirement("R001")["status"], "broken");
    assert_eq!(requirement("R002")["status"], "shown");
    let r003 = requirement("R003");
    assert_eq!(r003["status"], "not_shown", "{r003}");
    assert_eq!(r003["reason"], "reviewer reported could not tell", "{r003}");
    let r004 = requirement("R004");
    assert_eq!(r004["status"], "not_shown", "{r004}");
    let expected_rust_prereq = if cfg!(target_os = "linux") {
        "invalid isolated Rust toolchain"
    } else {
        "isolated Cargo tests require Linux and Bubblewrap"
    };
    assert!(
        r004["reason"]
            .as_str()
            .unwrap()
            .contains(expected_rust_prereq),
        "{r004}"
    );

    let finding_id = |number| format!("{}-F{number:03}", reviewed.review_id);
    let broken_finding_id = finding_id(1);
    let routine_finding_id = finding_id(2);
    let wrong_finding_id = finding_id(3);
    let serious_finding_id = finding_id(4);
    let prior_finding_id = finding_id(5);
    let findings = store
        .list_closing_findings(Some(&reviewed.review_id))
        .unwrap();
    assert_eq!(findings.len(), 5);
    let finding = |id: &str| findings.iter().find(|f| f.finding_id == id).unwrap();
    let runs = |id: &str| {
        store
            .list_closing_finding_tests(Some(&reviewed.review_id), Some(id))
            .unwrap()
    };
    let pair = format!(
        "delivered {} vs tree {control_tree} without this PRD",
        reviewed.integrated_commit
    );
    for id in [
        &broken_finding_id,
        &routine_finding_id,
        &serious_finding_id,
        &prior_finding_id,
    ] {
        let tests = runs(id);
        assert_eq!(tests.len(), 2, "{tests:?}");
        for (number, test) in tests.iter().enumerate() {
            assert_eq!(test.run_number, number as u32 + 1);
            assert_eq!(test.phase, ClosingFindingTestPhase::Confirmation);
            assert_eq!(test.commit_sha, test_commit);
            assert_eq!(test.test_count, Some(1));
            assert_eq!(test.exit_code, Some(1));
            assert_eq!(test.outcome, CheckOutcomeKind::CheckFailed);
            assert_eq!(test.command, finding(id).test_command);
        }
        let file = tests[0].command.strip_prefix("pytest ").unwrap();
        let case = CASES.iter().find(|case| case.file == file).unwrap();
        let test_id = sha256_hex(format!("{file}::{}", case.name).as_bytes());
        assert_eq!(tests[0].output_extract, tests[1].output_extract);
        let mut evidence = tests[0].output_extract.lines();
        let proof = evidence.next().unwrap();
        assert!(proof.starts_with(&format!("Test assertion v1 SHA-256 {test_id} ")));
        assert!(proof.ends_with(&sha256_hex(b"2:1")));
        let reason = finding(id).status_reason.as_deref().unwrap();
        assert!(reason.contains(&pair), "{reason}");
        let (classification, outcome, control) = if *id == prior_finding_id {
            ("pre-existing", "CheckFailed", "fail")
        } else {
            let receipt = evidence
                .next()
                .expect("confirmed finding must retain its comparison");
            assert_eq!(receipt, reason.split(" | Update: ").next().unwrap());
            ("confirmed regression", "Passed", "pass")
        };
        assert!(reason.contains(classification), "{reason}");
        assert_eq!(reason.matches(outcome).count(), 2, "{reason}");

        // Two delivered confirmations, one clean replay, two control runs.
        assert_eq!(
            project.pytest_attempts(file),
            ["fail", "fail", "fail", control, control],
            "{file}"
        );
    }
    let prior = finding(&prior_finding_id);
    assert_eq!(prior.status, ClosingFindingStatus::Unconfirmed);
    assert!(prior.linked_task_id.is_none());
    assert_eq!(runs(&wrong_finding_id)[0].outcome, CheckOutcomeKind::Passed);

    // A reviewer-supplied requirement ID alone cannot make an older fault a
    // broken requirement. Compare the read model and the public CLI/MCP view.
    let projected = compute_prd_delivery_status(
        &ReadOnlyStore::open_consistent_read(state).unwrap(),
        repo,
        "main",
        &id,
        Timestamp::now(),
    )
    .unwrap();
    let rows = open["findings"].as_array().unwrap();
    for (id, expected) in [
        (&broken_finding_id, Some("R001")),
        (&prior_finding_id, None),
    ] {
        let model = projected
            .findings
            .iter()
            .find(|f| &f.finding_id == id)
            .unwrap();
        let row = rows
            .iter()
            .find(|f| f["finding_id"] == id.as_str())
            .unwrap();
        assert_eq!(
            (
                model.broken_requirement_id.as_deref(),
                row["broken_requirement_id"].as_str()
            ),
            (expected, expected),
            "{id}"
        );
    }
    let finding_tests = runs(&broken_finding_id);
    let task_for = |id: &str, priority| {
        let task_id = finding(id).linked_task_id.clone().unwrap();
        let task = store.get_task(&task_id).unwrap();
        assert_eq!(task.priority, priority);
        assert!(task.closing_review);
        assert!(!task.unplanned);
        task_id
    };
    let fix_task_id = task_for(&broken_finding_id, TaskPriority::High);
    let routine_task_id = task_for(&routine_finding_id, TaskPriority::Low);
    assert_eq!(
        store
            .list_tasks()
            .unwrap()
            .iter()
            .filter(|t| t.closing_review)
            .count(),
        2
    );
    // Verify owner inbox has the serious outside-plan finding.
    let inbox = list_owner_closing_inbox(&store).unwrap();
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].finding_id, serious_finding_id);

    // A disputed routine fix also goes to the owner. Its comparison must
    // survive the dispute and the decision to keep the existing repair task.
    project
        .cli()
        .json(&["--actor", "builder-b", "claim", routine_task_id.as_str()]);
    project.cli().json(&[
        "--actor",
        "builder-b",
        "release",
        routine_task_id.as_str(),
        "--blocked",
        "Whitespace appears cosmetic",
    ]);
    assert_eq!(list_owner_closing_inbox(&store).unwrap().len(), 2);

    let owner = ActorId::new("human:owner").unwrap();
    let decisions = [
        (
            &routine_finding_id,
            ClosingOwnerDecisionKind::FixIt,
            "Consumers rely on consistent spacing",
        ),
        (
            &serious_finding_id,
            ClosingOwnerDecisionKind::LeaveIt,
            "Legacy archive format is scheduled for v0.7",
        ),
    ];
    for (id, decision, reason) in decisions {
        apply_closing_owner_decision(
            &store,
            &reviewed.review_id,
            id,
            decision,
            reason,
            &owner,
            Timestamp::now(),
        )
        .unwrap();
    }
    assert!(list_owner_closing_inbox(&store).unwrap().is_empty());
    assert_eq!(
        store.get_task(&routine_task_id).unwrap().status,
        TaskStatus::Ready
    );
    check_delivery("open_findings");

    // Author inspects corrective task packet (R006 clean, carries cherry-pick instruction), fixes the planted fault, submits, and merges to `main`.
    let fix_packet_str = project
        .cli()
        .json(&["packet", fix_task_id.as_str()])
        .to_string();
    let cherry_ref = format!(
        "refs/anvil/closing/{}/{broken_finding_id}",
        due_review.review_id
    );
    assert!(fix_packet_str.contains(&format!("git cherry-pick {cherry_ref}")));
    assert!(
        !fix_packet_str
            .to_ascii_lowercase()
            .contains("known_problems")
    );
    let branch_fix = submit_ledger(
        &project,
        "builder-b",
        fix_task_id.as_str(),
        Some(&cherry_ref),
        "HEADER_OK\nFLUSH_OK\n",
    );
    assert_eq!(
        store.get_task(&fix_task_id).unwrap().status,
        TaskStatus::Done
    );
    check_delivery("open_findings");
    project.git(&["merge", "-q", "--ff-only", &branch_fix]);
    let repair_commit = project.git(&["rev-parse", "HEAD"]);
    wait_for_idle(state, "repair verification");
    let after_repair_tests = runs(&broken_finding_id);
    assert_eq!(after_repair_tests.len(), 3, "{after_repair_tests:?}");
    assert_eq!(&after_repair_tests[..2], finding_tests.as_slice());
    let verification = &after_repair_tests[2];
    assert_eq!(verification.phase, ClosingFindingTestPhase::Verification);
    assert_eq!(verification.command, "pytest tests/test_closing_planted.py");
    assert_eq!(verification.commit_sha, repair_commit);
    assert_eq!(
        verification.outcome,
        CheckOutcomeKind::Passed,
        "repair verification failed: {}",
        verification.output_extract
    );
    assert!(
        verification
            .output_extract
            .contains("PASSED tests/test_closing_planted.py::test_trailing_flush")
    );
    assert_eq!(verification.exit_code, Some(0));
    assert_eq!(verification.test_count, Some(1));

    // The unrelated, low-priority task stays open and does not hold up delivery.
    let delivered = check_delivery("delivered");
    let counts = &delivered["counts"];
    for key in [
        "resolved_findings",
        "left_by_owner_findings",
        "confirmed_open_findings",
        "requirements_shown",
        "requirements_broken",
    ] {
        assert_eq!(counts[key], 1, "{key}");
    }
    assert_eq!(
        counts["requirements_not_shown"], 2,
        "requirements_not_shown"
    );
    assert_eq!(counts["unconfirmed_findings"], 2);
    let rows = delivered["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 5);
    let displayed = |id: &str| rows.iter().find(|f| f["finding_id"] == id).unwrap();
    for (id, expected, linked) in [
        (&broken_finding_id, "resolved", Some(&fix_task_id)),
        (&routine_finding_id, "linked", Some(&routine_task_id)),
        (&wrong_finding_id, "unconfirmed", None),
        (&prior_finding_id, "unconfirmed", None),
        (&serious_finding_id, "left_by_owner", None),
    ] {
        let row = displayed(id);
        assert_eq!(row["status"], expected, "{row}");
        if id != &wrong_finding_id {
            let proof = finding(id)
                .status_reason
                .as_deref()
                .unwrap()
                .split(" | Update: ")
                .next()
                .unwrap();
            assert!(
                row["status_reason"]
                    .as_str()
                    .is_some_and(|reason| reason.starts_with(proof)),
                "lost comparison for {id}: {}",
                row["status_reason"]
            );
        }
        assert_eq!(
            row["linked_task_id"].as_str(),
            linked.map(|task| task.as_str())
        );
    }
    for (id, decision, reason) in decisions {
        let recorded = &displayed(id)["owner_decision"];
        assert_eq!(recorded["decision"], decision.as_str());
        assert_eq!(recorded["reason"], reason);
    }
    // An upgrade or restore may expose older landed work. Reading cannot enqueue it.
    let restored = root.join("earlier");
    let restore = |target: &Path| {
        project.cli().json(&[
            "snapshot",
            "restore",
            snapshot.to_str().unwrap(),
            "--target-state-dir",
            target.to_str().unwrap(),
        ]);
    };
    restore(&restored);
    let mut earlier = mcp(repo, home, &restored);
    let older = delivery(repo, home, &restored, &mut earlier, "not_reviewed");
    assert!(older["review_id"].is_null());
    assert!(!restored.join("check-runner/closing-selected.json").exists());

    // The old report belongs to a different landing. Do not accept it for this review.
    fs::write(
        &report,
        r#"{"prd_id":"PRD-other","requirements":[],"findings":[]}"#,
    )
    .unwrap();
    let previous = || cli(repo, home, &restored);
    let first = previous().json(&["prd", "close", "default"]);
    assert_eq!(first["data"]["created"], true);
    wait_for_idle(&restored, "rejection of a mismatched report");
    let failed = delivery(repo, home, &restored, &mut earlier, "not_reviewed");
    assert_eq!(failed["review_id"], first["data"]["review_id"]);
    assert!(
        failed["reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("identity")),
        "{failed}"
    );
    let repeated = previous().json(&["prd", "close", "--id", "PRD-default"]);
    assert_eq!(repeated["data"]["created"], false);
    assert_eq!(repeated["data"]["review_id"], failed["review_id"]);
    wait_for_idle(&restored, "repeated manual close");
    assert_eq!(
        failed,
        delivery(repo, home, &restored, &mut earlier, "not_reviewed")
    );
    assert_eq!(delivered, check_delivery("delivered"));

    earlier.shutdown_cleanly();
    current.shutdown_cleanly();
    let earlier_reviews = Store::open(&restored)
        .unwrap()
        .list_closing_reviews(Some(&id))
        .unwrap();
    assert_eq!(earlier_reviews.len(), 1);
    assert!(earlier_reviews[0].manual);
    assert_eq!(earlier_reviews[0].review_id, failed["review_id"]);

    // The separate, original workspace has only its automatic review.
    let all_reviews = store.list_closing_reviews(Some(&id)).unwrap();
    assert_eq!(all_reviews.len(), 1);
    assert!(!all_reviews[0].manual);
    let final_findings = store
        .list_closing_findings(Some(&reviewed.review_id))
        .unwrap();
    assert_eq!(
        final_findings
            .iter()
            .filter(|f| f.status == ClosingFindingStatus::Unconfirmed)
            .count(),
        2
    );

    // Rebuilding the projection must retain the comparison and owner decisions.
    let (replayed, _) = Store::replay_from_empty(state).unwrap();
    assert_eq!(
        replayed
            .list_closing_findings(Some(&reviewed.review_id))
            .unwrap(),
        final_findings
    );
    assert_eq!(
        project.cli().json(&["prd", "show", "--id", "PRD-default"])["data"]["delivery"],
        delivered
    );

    // Explicit MCP landing with no waiter and no reviewer configuration.
    let no_reviewer = root.join("no-reviewer");
    fs::create_dir_all(&no_reviewer).unwrap();
    let mcp_landing_state = root.join("second-state");
    restore(&mcp_landing_state);
    let main_head = git(repo, home, &["rev-parse", "HEAD"]);
    let mut no_waiter = mcp(repo, &no_reviewer, &mcp_landing_state);
    let applied = no_waiter.call_ok(
        "apply",
        json!({"task_id": "T001", "landed": true, "commit": main_head}),
    );
    assert_eq!(applied["landed"], true);
    no_waiter.shutdown_cleanly();
    wait_for_idle(&mcp_landing_state, "explicit MCP landing");
    let landed_review = Store::open(&mcp_landing_state)
        .unwrap()
        .current_closing_review(&id)
        .unwrap()
        .expect("automatic closing review after explicit MCP landing");
    assert_eq!(landed_review.status, ClosingReviewStatus::NotReviewed);
    assert!(!landed_review.manual);
    assert_eq!(
        landed_review.reason.as_deref(),
        Some("not reviewed: no reviewer set")
    );
}
