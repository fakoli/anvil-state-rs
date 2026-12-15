//! TDD tests for `v0.6-delivery-closing:T003` — Confirm findings by running them (`R007`, `R008`, `R014`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anvil_actions::closing::{
    ClosingReviewFolderConfig, ClosingReviewWorkspace, NOTICE_CLOSING_REVIEW_FAILED,
    prepare_closing_review_folder,
};
use anvil_actions::findings::{
    ClosingVerificationConfig, parse_counted_test_command, verify_closing_report,
};
use anvil_core::{
    ActorId, ApprovalAuthority, CheckOutcomeKind, ClosingFindingStatus, ClosingRequirementStatus,
    ClosingResultIdentity, ClosingReviewRecordedData, ClosingReviewStatus, EvidenceGatePolicy,
    PrdId, PrdStatus, ProjectId, TaskId, Timestamp, inspect_doctor_notices, parse_prd,
};
use anvil_store::{ClosingReviewView, ParsedPrdSyncMetadata, Store};

fn git(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn init_git_repo(dir: &Path) -> String {
    git(dir, &["init", "-b", "main"]);
    git(dir, &["config", "user.name", "Test User"]);
    git(dir, &["config", "user.email", "test@example.test"]);
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::write(
        dir.join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    )
    .unwrap();
    git(dir, &["add", "."]);
    git(dir, &["commit", "-m", "initial"]);
    git(dir, &["rev-parse", "HEAD"])
}

#[cfg(unix)]
fn write_stub_executable(dir: &Path, name: &str, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\nset -eu\n{body}\n")).unwrap();
    let mut perms = fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms).unwrap();
    path
}

fn setup_repo_and_workspace(
    root: &Path,
    prd_markdown: &str,
) -> (
    PathBuf,
    PathBuf,
    Store,
    ClosingReviewView,
    ClosingReviewWorkspace,
) {
    let repo = root.join("repo");
    fs::create_dir_all(&repo).unwrap();
    let head = init_git_repo(&repo);

    let state_dir = root.join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let actor = ActorId::new("human:owner").unwrap();
    let now = Timestamp::now();
    let store = Store::init(
        &state_dir,
        ProjectId::new("closing-findings-test").unwrap(),
        "Closing Findings Test",
        actor.clone(),
        now,
        EvidenceGatePolicy::default(),
    )
    .unwrap();

    let prd_id = PrdId::new("PRD-closing-t003").unwrap();
    let parsed = parse_prd(prd_markdown).unwrap();
    store
        .sync_prd_bytes(
            prd_id.clone(),
            prd_markdown.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
            actor.clone(),
            now.checked_add_secs(1).unwrap(),
        )
        .unwrap();
    let auth = ApprovalAuthority::human_confirmed(actor.clone());
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Reviewed,
            Some("reviewed".to_owned()),
            None,
            actor.clone(),
            now.checked_add_secs(2).unwrap(),
        )
        .unwrap();
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Approved,
            Some("approved".to_owned()),
            Some(&auth),
            actor.clone(),
            now.checked_add_secs(3).unwrap(),
        )
        .unwrap();

    let mut task_commits = BTreeMap::new();
    task_commits.insert(TaskId::new("closing-t003:T001").unwrap(), head.clone());
    let ident = ClosingResultIdentity {
        prd_id: prd_id.clone(),
        approved_revision: 1,
        task_commits: task_commits.clone(),
    };
    let result_key = ident.result_key().unwrap();
    let review_id = ident.review_id().unwrap();
    let _ = store
        .record_closing_review(
            ClosingReviewRecordedData {
                review_id: review_id.clone(),
                prd_id: prd_id.clone(),
                approved_revision: 1,
                result_key,
                task_commits,
                integrated_commit: head,
                status: ClosingReviewStatus::Due,
                manual: false,
                reason: None,
                requirement_results: Vec::new(),
            },
            actor,
            now.checked_add_secs(2).unwrap(),
        )
        .unwrap();
    let review = store.current_closing_review(&prd_id).unwrap().unwrap();
    let ws = prepare_closing_review_folder(
        &store,
        &repo,
        &review,
        &ClosingReviewFolderConfig::default(),
    )
    .unwrap();
    (repo, state_dir, store, review, ws)
}

const TWO_REQ_PRD: &str = "\
# PRD-closing-t003 — Delivery Closing Verification

## Summary

Verify findings cleanly.

## Goals

- Confirm findings by running them.

## Requirements

- R001: Rejected tokens never leak in output.
- R002: Valid tokens are accepted cleanly.

## Features

### F001: Core

Core feature.

**Requirements:** R001, R002

## Tasks

### T001: Build

**Feature:** F001
**Likely files:** src/lib.rs

**Acceptance criteria:**
- Works.

**Verification:**
- `cargo test --locked -p demo`
";

const FOUR_REQ_PRD: &str = "\
# PRD-closing-t003 — Requirement Statuses

## Summary

Verify requirement statuses cleanly.

## Goals

- Classify shown, not shown, and reported not met.

## Requirements

- R001: First requirement backed by passing test.
- R002: Second requirement marked met with no test.
- R003: Third requirement marked met with failing test.
- R004: Fourth requirement reported not met with no failing test.

## Features

### F001: Core

Core feature.

**Requirements:** R001, R002, R003, R004

## Tasks

### T001: Build

**Feature:** F001
**Likely files:** src/lib.rs

**Acceptance criteria:**
- Works.

**Verification:**
- `cargo test --locked -p demo`
";

#[cfg(unix)]
#[test]
fn t003_confirmed_finding_fails_twice_records_both_runs_retains_commit_and_redacts_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let (repo, _state_dir, store, review, ws) = setup_repo_and_workspace(dir.path(), TWO_REQ_PRD);

    // Reviewer creates a test-only commit inside `workspace.copy_dir` touching ONLY `tests/`.
    fs::create_dir_all(ws.copy_dir.join("tests")).unwrap();
    fs::write(
        ws.copy_dir.join("tests/token_leak_tdd.rs"),
        "#[test] fn reproduces_token_leak() { assert!(false); }\n",
    )
    .unwrap();
    git(&ws.copy_dir, &["config", "user.name", "Reviewer"]);
    git(
        &ws.copy_dir,
        &["config", "user.email", "reviewer@example.test"],
    );
    git(&ws.copy_dir, &["add", "tests/token_leak_tdd.rs"]);
    git(&ws.copy_dir, &["commit", "-m", "add regression test"]);
    let test_commit = git(&ws.copy_dir, &["rev-parse", "HEAD"]);

    // Stub `cargo` that fails `token_leak_tdd` twice (with a counted failing test) and passes `valid_token_tdd`.
    let stub_bin = dir.path().join("bin");
    fs::create_dir_all(&stub_bin).unwrap();
    write_stub_executable(
        &stub_bin,
        "cargo",
        r#"
if printf '%s' "$*" | grep -q 'token_leak_tdd'; then
  echo "running 1 test"
  echo "test reproduces_token_leak ... FAILED"
  echo "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out"
  exit 101
fi
echo "running 2 tests"
echo "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out"
exit 0
"#,
    );
    let path_override =
        std::env::join_paths([stub_bin.as_path(), Path::new("/usr/bin"), Path::new("/bin")])
            .unwrap();

    // Finding mentions a literal credential — redaction MUST replace it in place and NEVER refuse the report.
    let report = format!(
        r#"{{
  "prd_id": "{}",
  "review_id": "{}",
  "integrated_commit": "{}",
  "requirements": [
    {{ "req_id": "R001", "status": "not_met", "test_command": "cargo test --locked --test token_leak_tdd" }},
    {{ "req_id": "R002", "status": "met", "test_command": "cargo test --locked --test valid_token_tdd" }}
  ],
  "findings": [
    {{
      "title": "Logs expose Authorization: Bearer sk-test-secret-1234567890abcdef",
      "user_impact": "Operator log contains token ghp_1234567890abcdefghijklmnopqrstuvwxyz",
      "test_command": "cargo test --locked --test token_leak_tdd",
      "requirement_id": "R001",
      "high_impact": true,
      "test_commit": "{}"
    }}
  ]
}}"#,
        review.prd_id, review.review_id, review.integrated_commit, test_commit
    );

    let actor = ActorId::new("closing-verifier").unwrap();
    let verification = verify_closing_report(
        &store,
        &repo,
        &ws,
        &review,
        &report,
        &ClosingVerificationConfig {
            timeout_secs: 15,
            low_priority: false,
            path_override: Some(path_override),
        },
        &actor,
        Timestamp::now(),
    )
    .unwrap();

    assert!(verification.accepted);
    assert_eq!(verification.review_status, ClosingReviewStatus::Completed);
    assert_eq!(verification.confirmed_count, 1);
    assert_eq!(verification.unconfirmed_count, 0);
    assert_eq!(verification.broken_requirements_count, 1);
    assert_eq!(verification.shown_requirements_count, 1);

    let f = &verification.findings[0];
    assert_eq!(f.status, ClosingFindingStatus::Confirmed);
    assert_eq!(f.runs.len(), 2);
    assert_eq!(f.runs[0].run_number, 1);
    assert_eq!(f.runs[1].run_number, 2);
    assert_eq!(f.runs[0].outcome, CheckOutcomeKind::CheckFailed);
    assert_eq!(f.runs[1].outcome, CheckOutcomeKind::CheckFailed);
    assert_eq!(f.runs[0].test_count, Some(1));
    assert_eq!(f.runs[1].test_count, Some(1));

    // Secret values redacted in place without refusing the report.
    assert!(!f.title.contains("sk-test-secret-1234567890abcdef"));
    assert!(
        !f.user_impact
            .contains("ghp_1234567890abcdefghijklmnopqrstuvwxyz")
    );

    // Reviewer test-only commit retained under `refs/anvil/closing/...` in main repo.
    let expected_ref = format!("refs/anvil/closing/{}/{}", review.review_id, f.finding_id);
    assert_eq!(f.test_commit_ref.as_deref(), Some(expected_ref.as_str()));
    assert_eq!(git(&repo, &["rev-parse", &expected_ref]), test_commit);

    // Persisted in store with both confirmation runs.
    let stored_findings = store
        .list_closing_findings(Some(review.review_id.as_str()))
        .unwrap();
    assert_eq!(stored_findings.len(), 1);
    assert_eq!(stored_findings[0].status, ClosingFindingStatus::Confirmed);
    let stored_runs = store
        .list_closing_finding_tests(Some(review.review_id.as_str()), Some(f.finding_id.as_str()))
        .unwrap();
    assert_eq!(stored_runs.len(), 2);
}

#[cfg(unix)]
#[test]
fn t003_unconfirmed_when_pass_fail_once_compile_error_no_tests_or_cannot_start() {
    let dir = tempfile::tempdir().unwrap();
    let (repo, _state_dir, store, review, ws) = setup_repo_and_workspace(dir.path(), TWO_REQ_PRD);

    let stub_bin = dir.path().join("bin");
    fs::create_dir_all(&stub_bin).unwrap();
    let flaky_marker = dir.path().join("flaky_once");
    write_stub_executable(
        &stub_bin,
        "cargo",
        &format!(
            r#"
case "$*" in
  *pass_case*)
    echo "running 1 test"
    echo "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out"
    exit 0
    ;;
  *flaky_case*)
    if [ ! -f '{marker}' ]; then
      : > '{marker}'
      echo "running 1 test"
      echo "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out"
      exit 101
    fi
    echo "running 1 test"
    echo "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out"
    exit 0
    ;;
  *compile_err*)
    echo "error[E0425]: cannot find value foo in this scope" >&2
    echo "error: could not compile crate due to 1 previous error" >&2
    exit 101
    ;;
  *zero_tests*)
    echo "running 0 tests"
    echo "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out"
    exit 0
    ;;
  *)
    echo "running 1 test"
    echo "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out"
    exit 0
    ;;
esac
"#,
            marker = flaky_marker.display()
        ),
    );
    // Note: `pytest` is intentionally NOT installed in `stub_bin` so `pytest -q` cannot start.
    let path_override = OsString::from(stub_bin.as_os_str());

    let report = r#"{
  "requirements": [
    { "req_id": "R001", "status": "met", "test_command": "cargo test --locked pass_case" },
    { "req_id": "R002", "status": "met", "test_command": "cargo test --locked pass_case" }
  ],
  "findings": [
    { "title": "Passes", "user_impact": "none", "test_command": "cargo test --locked pass_case" },
    { "title": "Flaky", "user_impact": "flaky", "test_command": "cargo test --locked flaky_case" },
    { "title": "Compile error", "user_impact": "broken", "test_command": "cargo test --locked compile_err" },
    { "title": "Zero tests", "user_impact": "none", "test_command": "cargo test --locked zero_tests" },
    { "title": "Missing runner", "user_impact": "none", "test_command": "pytest -q" }
  ]
}"#;

    let actor = ActorId::new("closing-verifier").unwrap();
    let v = verify_closing_report(
        &store,
        &repo,
        &ws,
        &review,
        report,
        &ClosingVerificationConfig {
            timeout_secs: 15,
            low_priority: false,
            path_override: Some(path_override),
        },
        &actor,
        Timestamp::now(),
    )
    .unwrap();

    assert!(v.accepted);
    assert_eq!(v.confirmed_count, 0);
    assert_eq!(v.unconfirmed_count, 5);
    assert_eq!(v.findings.len(), 5);

    // 1. Pass
    assert_eq!(v.findings[0].status, ClosingFindingStatus::Unconfirmed);
    assert!(
        v.findings[0]
            .status_reason
            .as_deref()
            .unwrap()
            .contains("passed")
    );
    // 2. Fails only once (flaky)
    assert_eq!(v.findings[1].status, ClosingFindingStatus::Unconfirmed);
    assert_eq!(v.findings[1].runs.len(), 2);
    assert!(
        v.findings[1]
            .status_reason
            .as_deref()
            .unwrap()
            .contains("only once")
    );
    // 3. Compile error (0 counted failing tests)
    assert_eq!(v.findings[2].status, ClosingFindingStatus::Unconfirmed);
    assert!(
        v.findings[2]
            .status_reason
            .as_deref()
            .unwrap()
            .contains("compile")
    );
    // 4. Matches no tests
    assert_eq!(v.findings[3].status, ClosingFindingStatus::Unconfirmed);
    assert_eq!(v.findings[3].runs[0].outcome, CheckOutcomeKind::NoTestsRan);
    assert!(
        v.findings[3]
            .status_reason
            .as_deref()
            .unwrap()
            .contains("no tests")
    );
    // 5. Cannot start
    assert_eq!(v.findings[4].status, ClosingFindingStatus::Unconfirmed);
    assert_eq!(v.findings[4].runs[0].outcome, CheckOutcomeKind::CouldNotRun);
    assert!(
        v.findings[4]
            .status_reason
            .as_deref()
            .unwrap()
            .contains("could not start")
    );
}

#[cfg(unix)]
#[test]
fn t003_rejects_unsupported_programs_without_running_them() {
    // Unit-level allowlist checks
    assert!(parse_counted_test_command("false").is_err());
    assert!(parse_counted_test_command("grep foo src/lib.rs").is_err());
    assert!(parse_counted_test_command("sh -c 'cargo test'").is_err());
    assert!(parse_counted_test_command("cargo test; false").is_err());
    assert!(parse_counted_test_command("/usr/bin/pytest -q").is_err());
    assert!(parse_counted_test_command("cargo test --no-run").is_err());
    assert!(parse_counted_test_command("pytest --collect-only").is_err());
    assert!(parse_counted_test_command("cargo test --locked -p anvil-core").is_ok());

    let dir = tempfile::tempdir().unwrap();
    let (repo, _state_dir, store, review, ws) = setup_repo_and_workspace(dir.path(), TWO_REQ_PRD);

    let stub_bin = dir.path().join("bin");
    fs::create_dir_all(&stub_bin).unwrap();
    let canary = dir.path().join("MUST_NOT_RUN");
    for prog in ["false", "grep", "sh"] {
        write_stub_executable(
            &stub_bin,
            prog,
            &format!("touch '{}'\nexit 1\n", canary.display()),
        );
    }
    let path_override =
        std::env::join_paths([stub_bin.as_path(), Path::new("/usr/bin"), Path::new("/bin")])
            .unwrap();

    let report = r#"{
  "requirements": [
    { "req_id": "R001", "status": "could_not_tell" },
    { "req_id": "R002", "status": "could_not_tell" }
  ],
  "findings": [
    { "title": "Uses false", "user_impact": "x", "test_command": "false" },
    { "title": "Uses grep", "user_impact": "x", "test_command": "grep needle src/lib.rs" },
    { "title": "Uses shell", "user_impact": "x", "test_command": "sh -c 'cargo test'" }
  ]
}"#;

    let actor = ActorId::new("closing-verifier").unwrap();
    let v = verify_closing_report(
        &store,
        &repo,
        &ws,
        &review,
        report,
        &ClosingVerificationConfig {
            timeout_secs: 15,
            low_priority: false,
            path_override: Some(path_override),
        },
        &actor,
        Timestamp::now(),
    )
    .unwrap();

    assert!(v.accepted);
    assert_eq!(v.confirmed_count, 0);
    assert_eq!(v.unconfirmed_count, 3);
    assert!(
        !canary.exists(),
        "unsupported program was executed despite allowlist!"
    );
    for f in &v.findings {
        assert_eq!(f.status, ClosingFindingStatus::Unconfirmed);
        assert!(f.runs.is_empty());
        assert!(f.status_reason.as_deref().unwrap().contains("unsupported"));
    }
}

#[cfg(unix)]
#[test]
fn t003_non_test_file_in_reviewer_commit_reports_path_and_stays_unconfirmed() {
    let dir = tempfile::tempdir().unwrap();
    let (repo, _state_dir, store, review, ws) = setup_repo_and_workspace(dir.path(), TWO_REQ_PRD);

    // Reviewer creates a commit that touches BOTH a test file AND production `src/lib.rs`.
    fs::create_dir_all(ws.copy_dir.join("tests")).unwrap();
    fs::write(
        ws.copy_dir.join("tests/repro_tdd.rs"),
        "#[test] fn fails() { assert!(false); }\n",
    )
    .unwrap();
    fs::write(
        ws.copy_dir.join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a - b }\n",
    )
    .unwrap();
    git(&ws.copy_dir, &["config", "user.name", "Reviewer"]);
    git(
        &ws.copy_dir,
        &["config", "user.email", "reviewer@example.test"],
    );
    git(&ws.copy_dir, &["add", "tests/repro_tdd.rs", "src/lib.rs"]);
    git(&ws.copy_dir, &["commit", "-m", "sabotage prod code"]);
    let bad_commit = git(&ws.copy_dir, &["rev-parse", "HEAD"]);

    let report = format!(
        r#"{{
  "requirements": [
    {{ "req_id": "R001", "status": "could_not_tell" }},
    {{ "req_id": "R002", "status": "could_not_tell" }}
  ],
  "findings": [
    {{
      "title": "Sabotaged add()",
      "user_impact": "add returns wrong result",
      "test_command": "cargo test --locked --test repro_tdd",
      "requirement_id": "R001",
      "test_commit": "{bad_commit}"
    }}
  ]
}}"#
    );

    let actor = ActorId::new("closing-verifier").unwrap();
    let v = verify_closing_report(
        &store,
        &repo,
        &ws,
        &review,
        &report,
        &ClosingVerificationConfig {
            timeout_secs: 15,
            low_priority: false,
            path_override: None,
        },
        &actor,
        Timestamp::now(),
    )
    .unwrap();

    assert!(v.accepted);
    assert_eq!(v.confirmed_count, 0);
    assert_eq!(v.unconfirmed_count, 1);
    let f = &v.findings[0];
    assert_eq!(f.status, ClosingFindingStatus::Unconfirmed);
    assert_eq!(f.rejected_non_test_paths, vec!["src/lib.rs".to_owned()]);
    assert!(
        f.status_reason.as_deref().unwrap().contains("src/lib.rs"),
        "expected non-test path in reason, got {:?}",
        f.status_reason
    );
    assert!(f.test_commit_ref.is_none());
    assert!(f.runs.is_empty());
}

#[cfg(unix)]
#[test]
fn t003_omitted_requirement_rejects_report_and_records_failed_review() {
    let dir = tempfile::tempdir().unwrap();
    let (repo, state_dir, store, review, ws) = setup_repo_and_workspace(dir.path(), TWO_REQ_PRD);

    // Report omits R002.
    let report = r#"{
  "requirements": [
    { "req_id": "R001", "status": "could_not_tell" }
  ],
  "findings": []
}"#;

    let actor = ActorId::new("closing-verifier").unwrap();
    let now = Timestamp::now();
    let v = verify_closing_report(
        &store,
        &repo,
        &ws,
        &review,
        report,
        &ClosingVerificationConfig::default(),
        &actor,
        now,
    )
    .unwrap();

    assert!(!v.accepted);
    assert_eq!(v.review_status, ClosingReviewStatus::NotReviewed);
    assert_eq!(v.omitted_requirements, vec!["R002".to_owned()]);
    assert!(v.rejection_reason.as_deref().unwrap().contains("R002"));

    let persisted = store
        .current_closing_review(&review.prd_id)
        .unwrap()
        .unwrap();
    assert_eq!(persisted.status, ClosingReviewStatus::NotReviewed);
    assert!(persisted.reason.as_deref().unwrap().contains("R002"));

    let notices = inspect_doctor_notices(&state_dir, now.checked_add_secs(5).unwrap()).unwrap();
    assert_eq!(
        notices
            .iter()
            .filter(|n| n.code == NOTICE_CLOSING_REVIEW_FAILED)
            .count(),
        1
    );
}

#[cfg(unix)]
#[test]
fn t003_requirement_met_without_passing_test_is_not_shown_and_not_met_counted_separately() {
    let dir = tempfile::tempdir().unwrap();
    let (repo, _state_dir, store, review, ws) = setup_repo_and_workspace(dir.path(), FOUR_REQ_PRD);

    let stub_bin = dir.path().join("bin");
    fs::create_dir_all(&stub_bin).unwrap();
    write_stub_executable(
        &stub_bin,
        "cargo",
        r#"
if printf '%s' "$*" | grep -q 'req_pass'; then
  echo "running 1 test"
  echo "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out"
  exit 0
fi
echo "running 1 test"
echo "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out"
exit 101
"#,
    );
    let path_override =
        std::env::join_paths([stub_bin.as_path(), Path::new("/usr/bin"), Path::new("/bin")])
            .unwrap();

    let report = r#"{
  "requirements": [
    { "req_id": "R001", "status": "met", "test_command": "cargo test --locked req_pass" },
    { "req_id": "R002", "status": "met" },
    { "req_id": "R003", "status": "met", "test_command": "cargo test --locked req_fail" },
    { "req_id": "R004", "status": "not_met" }
  ],
  "findings": []
}"#;

    let actor = ActorId::new("closing-verifier").unwrap();
    let v = verify_closing_report(
        &store,
        &repo,
        &ws,
        &review,
        report,
        &ClosingVerificationConfig {
            timeout_secs: 15,
            low_priority: false,
            path_override: Some(path_override),
        },
        &actor,
        Timestamp::now(),
    )
    .unwrap();

    assert!(v.accepted);
    assert_eq!(v.shown_requirements_count, 1);
    assert_eq!(v.not_shown_requirements_count, 2);
    assert_eq!(v.reported_not_met_count, 1);
    assert_eq!(v.broken_requirements_count, 0);

    let by_id: BTreeMap<&str, ClosingRequirementStatus> = v
        .requirement_results
        .iter()
        .map(|r| (r.requirement_id.as_str(), r.status))
        .collect();
    assert_eq!(by_id["R001"], ClosingRequirementStatus::Shown);
    assert_eq!(by_id["R002"], ClosingRequirementStatus::NotShown);
    assert_eq!(by_id["R003"], ClosingRequirementStatus::NotShown);
    assert_eq!(by_id["R004"], ClosingRequirementStatus::ReportedNotMet);

    // No work (tasks) created by a bare "not_met" claim without a confirmed failing test.
    let tasks = store.list_tasks().unwrap();
    assert!(tasks.is_empty());
}
