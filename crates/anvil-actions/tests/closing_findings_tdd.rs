//! TDD tests for `v0.6-delivery-closing:T003` — Confirm findings by running them (`R007`, `R008`, `R014`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
#[cfg(unix)]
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
    ActorId, ApprovalAuthority, ClosingFindingStatus, ClosingResultIdentity,
    ClosingReviewRecordedData, ClosingReviewStatus, EvidenceGatePolicy, PrdId, PrdStatus,
    ProjectId, TaskId, Timestamp, inspect_doctor_notices, parse_prd,
};
#[cfg(unix)]
use anvil_core::{CheckOutcomeKind, ClosingRequirementStatus};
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
    fs::create_dir_all(dir.join("tests")).unwrap();
    for name in [
        "case.test.mjs",
        "exit0_fail.test.mjs",
        "nonzero_zero.test.mjs",
        "flaky_once.test.mjs",
        "fail_twice.test.mjs",
    ] {
        fs::write(
            dir.join("tests").join(name),
            "import test from 'node:test';\ntest('case', () => {});\n",
        )
        .unwrap();
    }
    fs::write(
        dir.join("tests/cargo_cases.rs"),
        "#[test]\nfn flaky_case() {\n    assert!(false);\n}\n\n#[test]\nfn first_failure() {\n    assert!(false);\n}\n\n#[test]\nfn second_failure() {\n    assert!(false);\n}\n\n#[test]\nfn guard_case() {\n    assert!(false);\n}\n\n#[test]\nfn pass_case() {\n    assert!(true);\n}\n",
    )
    .unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("case.test.mjs", dir.join("tests/link.test.mjs")).unwrap();
    git(dir, &["add", "."]);
    git(dir, &["commit", "-m", "initial"]);
    git(dir, &["rev-parse", "HEAD"])
}

fn ran_in_private_owner_home(name: &str) -> bool {
    const CHILD_MARKER: &str = "ANVIL_CLOSING_TEST_PRIVATE_HOME_CHILD";
    if std::env::var_os(CHILD_MARKER).is_some() {
        return false;
    }
    let home = tempfile::tempdir().unwrap();
    let canonical_home = fs::canonicalize(home.path()).unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name])
        .env(CHILD_MARKER, "1")
        .env("ANVIL_RS_HOME", &canonical_home)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.lines().any(|line| {
            line.trim_start()
                .starts_with("test result: ok. 1 passed; 0 failed; 0 ignored;")
        }),
        "{output:?}"
    );
    true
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

#[cfg(unix)]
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

#[test]
fn t003_allowlist_and_all_five_runners_failed_count_parsers() {
    use anvil_actions::judge::{TestRunnerKind, parse_runner_failed_test_count};

    // Unsupported programs, shell operators, path-qualified binaries, and collect-only flags
    assert!(parse_counted_test_command("false").is_err());
    assert!(parse_counted_test_command("grep foo src/lib.rs").is_err());
    assert!(parse_counted_test_command("sh -c 'cargo test'").is_err());
    assert!(parse_counted_test_command("cargo test; false").is_err());
    assert!(parse_counted_test_command("/usr/bin/pytest -q").is_err());
    assert!(parse_counted_test_command("cargo test --no-run").is_err());
    assert!(parse_counted_test_command("pytest --collect-only").is_err());

    // F004 + R2-F001: Execution-hijacking, attached/bundled short flags, and external paths must be rejected
    assert!(parse_counted_test_command("go test -exec sh ./...").is_err());
    assert!(parse_counted_test_command("go test -toolexec=sh ./...").is_err());
    assert!(parse_counted_test_command("go test --list . ./...").is_err());
    assert!(parse_counted_test_command("go test -C /tmp ./...").is_err());
    assert!(parse_counted_test_command("cargo test --config build.rustc-wrapper=sh").is_err());
    assert!(parse_counted_test_command("cargo test -Zunstable-options").is_err());
    assert!(parse_counted_test_command("cargo test --target-dir /tmp/escape").is_err());
    assert!(parse_counted_test_command("cargo test --manifest-path /tmp/Cargo.toml").is_err());
    assert!(parse_counted_test_command("cargo nextest run --config-file /tmp/bad.toml").is_err());
    assert!(parse_counted_test_command("cargo nextest run --archive-file foo.tar.zst").is_err());
    assert!(parse_counted_test_command("pytest -c/tmp/evil.ini").is_err());
    assert!(parse_counted_test_command("pytest -oaddopts=--co").is_err());
    assert!(parse_counted_test_command("pytest -qc evil.ini").is_err());
    assert!(parse_counted_test_command("pytest --rootdir /tmp").is_err());
    assert!(parse_counted_test_command("pytest /tmp/forged_test.py").is_err());
    assert!(parse_counted_test_command("vitest -r /tmp").is_err());
    assert!(parse_counted_test_command("vitest -c/tmp/evil.config.ts").is_err());
    assert!(parse_counted_test_command("vitest run ../../forged.test.ts").is_err());
    assert!(parse_counted_test_command("npx vitest run").is_err());

    // Valid counted runner commands (including R3-F001 go flags and R3-F002 single-letter Rust filter)
    assert!(parse_counted_test_command("cargo test --locked -p anvil-core").is_ok());
    assert!(parse_counted_test_command("cargo test a::b").is_ok());
    assert!(parse_counted_test_command("cargo nextest run --locked").is_ok());
    assert!(parse_counted_test_command("pytest -q tests/test_ok.py").is_ok());
    assert!(parse_counted_test_command("vitest run").is_ok());
    assert!(parse_counted_test_command("npx --no-install vitest run").is_ok());
    assert!(parse_counted_test_command("go test ./...").is_ok());
    assert!(parse_counted_test_command("go test -count=1 ./...").is_ok());
    assert!(parse_counted_test_command("go test -cover -cpu=1 ./...").is_ok());
    assert!(parse_counted_test_command("go test -c ./...").is_err());
    assert!(parse_counted_test_command("go test -o out.bin ./...").is_err());

    // F003 + F009: Failed test count parsing across all 5 counted runners
    assert_eq!(
        parse_runner_failed_test_count(
            TestRunnerKind::CargoTest,
            "test result: FAILED. 2 passed; 3 failed; 0 ignored"
        ),
        Some(3)
    );
    assert_eq!(
        parse_runner_failed_test_count(
            TestRunnerKind::CargoTest,
            "error[E0425]: cannot find value `x`"
        ),
        None
    );
    assert_eq!(
        parse_runner_failed_test_count(
            TestRunnerKind::CargoNextest,
            "Summary [ 0.42s] 4 tests run: 3 passed, 1 failed, 0 skipped"
        ),
        Some(1)
    );
    assert_eq!(
        parse_runner_failed_test_count(
            TestRunnerKind::Pytest,
            "stdout line: 9 failed retries\n=== 2 failed, 1 passed in 0.14s ==="
        ),
        Some(2)
    );
    // R2-F004: pytest -q summary lines >= 60s include parenthesized duration
    assert_eq!(
        parse_runner_failed_test_count(
            TestRunnerKind::Pytest,
            "1 failed, 2 passed in 65.12s (0:01:05)"
        ),
        Some(1)
    );
    // F003: Collection error mentioning "<N> failed" in stdout/traceback must NOT confirm!
    assert_eq!(
        parse_runner_failed_test_count(
            TestRunnerKind::Pytest,
            "E   RuntimeError: 3 failed connections\n!!! Interrupted: 1 error during collection !!!"
        ),
        None
    );
    assert_eq!(
        parse_runner_failed_test_count(TestRunnerKind::Vitest, " Tests  1 failed | 4 passed (5)"),
        Some(1)
    );
    assert_eq!(
        parse_runner_failed_test_count(
            TestRunnerKind::GoTest,
            "--- FAIL: TestAlpha (0.01s)\n--- FAIL: TestBeta (0.02s)\nFAIL"
        ),
        Some(2)
    );
    assert_eq!(
        parse_runner_failed_test_count(
            TestRunnerKind::GoTest,
            "# pkg/foo [pkg/foo.test]\n./foo_test.go:10: undefined: bar\nFAIL\tpkg/foo [build failed]"
        ),
        None
    );
}

#[cfg(unix)]
#[test]
fn t003_confirmed_finding_fails_twice_records_both_runs_retains_commit_and_redacts_secrets() {
    if ran_in_private_owner_home(
        "t003_confirmed_finding_fails_twice_records_both_runs_retains_commit_and_redacts_secrets",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (repo, _state_dir, store, review, ws) = setup_repo_and_workspace(dir.path(), TWO_REQ_PRD);

    // Reviewer creates a test-only commit inside `workspace.copy_dir` touching ONLY `tests/`.
    fs::create_dir_all(ws.copy_dir.join("tests")).unwrap();
    fs::write(
        ws.copy_dir.join("tests/token_leak_tdd.rs"),
        "#[test]\nfn reproduces_token_leak() {\n    assert!(false);\n}\n",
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

    // Reset copy_dir back to integrated_commit so `test_commit` is an unadvertised detached OID (F005).
    git(
        &ws.copy_dir,
        &["checkout", "--force", "--detach", &review.integrated_commit],
    );

    // A fresh verification must discard ignored files too.
    let git_dir = PathBuf::from(git(&ws.copy_dir, &["rev-parse", "--absolute-git-dir"]));
    fs::create_dir_all(git_dir.join("info")).unwrap();
    fs::write(git_dir.join("info/exclude"), "run1_leak.tmp\n").unwrap();
    git(&ws.copy_dir, &["check-ignore", "run1_leak.tmp"]);

    // Stub `cargo` that:
    // - emits control bytes on a non-parsed diagnostic line (F001 sanitization coverage)
    // - emits strict single-target Cargo evidence on parsed lines
    // - creates a side-effect file in copy_dir on run 1 and passes if it leaked to run 2 (F006)
    let stub_bin = dir.path().join("bin");
    fs::create_dir_all(&stub_bin).unwrap();
    write_stub_executable(
        &stub_bin,
        "cargo",
        r#"
if printf '%s' "$*" | grep -q 'token_leak_tdd'; then
  if [ -f run1_leak.tmp ]; then
    echo "     Running tests/token_leak_tdd.rs (target/debug/deps/token_leak_tdd-abc123)"
    echo "test reproduces_token_leak ... ok"
    echo "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out"
    exit 0
  fi
  : > run1_leak.tmp
  printf '\033[31mwarning: fixture diagnostics\033[0m\007\342\200\256\n'
  echo "     Running tests/token_leak_tdd.rs (target/debug/deps/token_leak_tdd-abc123)"
  echo "test reproduces_token_leak ... FAILED"
  echo "thread 'reproduces_token_leak' (55) panicked at tests/token_leak_tdd.rs:3:5:"
  echo "assertion failed"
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

    // Finding 1 mentions literal credentials + multi-byte UTF-8 > 512 bytes (F002 + F009).
    // Finding 2 has a valid test_commit that PASSES (unconfirmed) so its ref must NOT be retained (F005).
    // Finding 3 places an `Authorization: Bearer ...` sentinel across the 512-byte boundary (R2-F002).
    let long_utf8_suffix = "日本語テスト".repeat(60);
    let boundary_pad = "a".repeat(485);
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
      "title": "Logs expose Authorization: Bearer sk-test-secret-1234567890abcdef {long_utf8_suffix}",
      "user_impact": "Operator log contains token ghp_1234567890abcdefghijklmnopqrstuvwxyz in audit trail",
      "test_command": "cargo test --locked --test token_leak_tdd",
      "requirement_id": "R001",
      "high_impact": true,
      "test_commit": "{test_commit}"
    }},
    {{
      "title": "Passing test with test_commit must not retain ref",
      "user_impact": "none",
      "test_command": "cargo test --locked --test valid_token_tdd",
      "test_commit": "{test_commit}"
    }},
    {{
      "title": "{boundary_pad} Authorization: Bearer sk-test-secret-9999999999abcdef",
      "user_impact": "boundary redaction check",
      "test_command": "cargo test --locked --test valid_token_tdd"
    }}
  ]
}}"#,
        review.prd_id, review.review_id, review.integrated_commit
    );

    let actor = ActorId::new("closing-verifier").unwrap();

    let verify = || {
        verify_closing_report(
            &store,
            &repo,
            &ws,
            &review,
            &report,
            &ClosingVerificationConfig {
                timeout_secs: 15,
                low_priority: false,
                path_override: Some(path_override.clone()),
            },
            &actor,
            Timestamp::now(),
        )
    };

    // A ref at the directory name prevents retaining any test below it.
    git(&repo, &["update-ref", "refs/anvil/closing", "HEAD"]);
    assert_eq!(
        verify().unwrap_err().kind,
        anvil_actions::RefusalKind::GitCommandFailed
    );
    let current = store
        .current_closing_review(&review.prd_id)
        .unwrap()
        .unwrap();
    assert_eq!(current.status, review.status);
    assert!(
        store
            .list_closing_findings(Some(&review.review_id))
            .unwrap()
            .is_empty()
    );
    assert!(
        store
            .list_closing_finding_tests(Some(&review.review_id), None)
            .unwrap()
            .is_empty()
    );

    git(&repo, &["update-ref", "-d", "refs/anvil/closing"]);
    // An interrupted attempt may already have retained a different test commit.
    git(
        &repo,
        &["commit", "--allow-empty", "-m", "unrelated sibling"],
    );
    let stale_ref = format!("refs/anvil/closing/{0}/{0}-F001", review.review_id);
    git(&repo, &["update-ref", &stale_ref, "HEAD"]);
    let verification = verify().unwrap();

    assert!(verification.accepted);
    assert_eq!(verification.review_status, ClosingReviewStatus::Completed);
    assert_eq!(verification.confirmed_count, 1);
    assert_eq!(verification.unconfirmed_count, 2);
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
    assert!(f.title.len() <= 512, "title must fit Store 512-byte cap");
    assert!(!f.runs[0].output_extract.contains('\x1b'));
    assert!(!f.runs[0].output_extract.contains('\x07'));

    // Secret values redacted in place with REDACTED marker while preserving surrounding prose (F009).
    assert!(!f.title.contains("sk-test-secret-1234567890abcdef"));
    assert!(f.title.contains("Logs expose"));
    assert!(f.title.contains(anvil_core::REDACTED));
    assert!(
        !f.user_impact
            .contains("ghp_1234567890abcdefghijklmnopqrstuvwxyz")
    );
    assert!(f.user_impact.contains("Operator log contains"));
    assert!(f.user_impact.contains(anvil_core::REDACTED));

    // Confirmed finding's test-only commit retained under `refs/anvil/closing/...` in main repo (F005).
    let expected_ref = format!("refs/anvil/closing/{}/{}", review.review_id, f.finding_id);
    assert_eq!(f.test_commit_ref.as_deref(), Some(expected_ref.as_str()));
    assert_eq!(git(&repo, &["rev-parse", &expected_ref]), test_commit);

    // Unconfirmed finding's test_commit must NOT be retained (F005).
    assert_eq!(
        verification.findings[1].status,
        ClosingFindingStatus::Unconfirmed
    );
    assert!(verification.findings[1].test_commit_ref.is_none());

    // Persisted in store with both confirmation runs.
    let stored_findings = store
        .list_closing_findings(Some(review.review_id.as_str()))
        .unwrap();
    assert_eq!(stored_findings.len(), 3);
    assert_eq!(stored_findings[0].status, ClosingFindingStatus::Confirmed);
    let stored_runs = store
        .list_closing_finding_tests(Some(review.review_id.as_str()), Some(f.finding_id.as_str()))
        .unwrap();
    assert_eq!(stored_runs.len(), 2);

    // F007: Re-verifying an already-Completed review with a stale Due snapshot must refuse!
    let stale_err = verify_closing_report(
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
    .unwrap_err();
    assert_eq!(stale_err.kind, anvil_actions::RefusalKind::InvalidInput);
}

#[test]
fn cargo_setup_errors_keep_owner_paths_out_of_evidence() {
    if ran_in_private_owner_home("cargo_setup_errors_keep_owner_paths_out_of_evidence") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (repo, state, store, review, ws) = setup_repo_and_workspace(dir.path(), TWO_REQ_PRD);
    let paths = anvil_actions::closing::ClosingReviewPaths::for_state_dir(&state);
    fs::create_dir(&paths.checks_lock_path).unwrap();
    let report = r#"{
        "requirements": [
            { "req_id": "R001", "status": "met", "test_command": "cargo test --locked" },
            { "req_id": "R002", "status": "could_not_tell" }
        ],
        "findings": []
    }"#;
    let verified = verify_closing_report(
        &store,
        &repo,
        &ws,
        &review,
        report,
        &ClosingVerificationConfig::default(),
        &ActorId::new("closing-verifier").unwrap(),
        Timestamp::now(),
    )
    .unwrap();
    assert_eq!(verified.not_shown_requirements_count, 2);
    let reason = verified.requirement_results[0].reason.as_deref().unwrap();
    assert!(reason.contains("closing lock"), "{reason}");
    assert!(!reason.contains("closing-checks.lock"));
    assert!(!reason.contains(&*state.to_string_lossy()));
}

#[cfg(unix)]
#[test]
fn t003_unconfirmed_when_pass_fail_once_compile_error_no_tests_or_cannot_start() {
    if ran_in_private_owner_home(
        "t003_unconfirmed_when_pass_fail_once_compile_error_no_tests_or_cannot_start",
    ) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let (repo, _state_dir, store, review, ws) = setup_repo_and_workspace(dir.path(), TWO_REQ_PRD);

    let stub_bin = dir.path().join("bin");
    fs::create_dir_all(&stub_bin).unwrap();
    let flaky_marker = dir.path().join("flaky_once");
    let two_failure_marker = dir.path().join("two_failures_once");
    write_stub_executable(
        &stub_bin,
        "cargo",
        &format!(
            r#"
emit_failure() {{
    echo "     Running tests/cargo_cases.rs (target/debug/deps/cargo_cases-abc123)"
    echo "test $1 ... FAILED"
    echo "thread '$1' (55) panicked at tests/cargo_cases.rs:$2:5:"
    echo "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out"
    exit 101
}}
case "$*" in
  *pass_case*)
    echo "     Running tests/cargo_cases.rs (target/debug/deps/cargo_cases-abc123)"
    echo "test pass_case ... ok"
    echo "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out"
    exit 0
    ;;
  *flaky_case*)
    if [ ! -f '{marker}' ]; then
      : > '{marker}'
      emit_failure flaky_case 3
    fi
    echo "     Running tests/cargo_cases.rs (target/debug/deps/cargo_cases-abc123)"
    echo "test flaky_case ... ok"
    echo "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out"
    exit 0
    ;;
  *two_failures_case*)
    if [ ! -f '{two_marker}' ]; then
      : > '{two_marker}'
      emit_failure first_failure 8
    fi
    emit_failure second_failure 13
    ;;
  *guard_case*)
    echo "Refusal {{ kind: ClosingReviewReadOnly, detail: private-sentinel }}"
    emit_failure guard_case 18
    ;;
  *count_only*)
    echo "     Running tests/cargo_cases.rs (target/debug/deps/cargo_cases-abc123)"
    echo "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out"
    exit 101
    ;;
  *interrupted_case*)
    echo "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out"
    kill -TERM "$$"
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
            marker = flaky_marker.display(),
            two_marker = two_failure_marker.display()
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
    { "title": "Missing runner", "user_impact": "none", "test_command": "pytest -q" },
    { "title": "Interrupted", "user_impact": "missing", "test_command": "cargo test --locked interrupted_case" },
    { "title": "Count only", "user_impact": "ambiguous", "test_command": "cargo test --locked count_only" },
    { "title": "Guarded setup", "user_impact": "none", "test_command": "cargo test --locked guard_case" },
    { "title": "Different failures", "user_impact": "ambiguous", "test_command": "cargo test --locked two_failures_case" }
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
    assert_eq!(v.unconfirmed_count, 9);
    assert_eq!(v.findings.len(), 9);
    assert_eq!(v.findings[5].runs.len(), 1);
    assert_eq!(v.findings[5].runs[0].exit_code, None);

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
    assert_eq!(v.findings[1].runs[0].outcome, CheckOutcomeKind::CheckFailed);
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
    // 6. Count-only failure cannot identify one test assertion.
    let count_only = &v.findings[6];
    assert_eq!(count_only.status, ClosingFindingStatus::Unconfirmed);
    assert_eq!(count_only.runs.len(), 1);
    assert_eq!(count_only.runs[0].outcome, CheckOutcomeKind::CouldNotRun);
    assert_eq!(count_only.runs[0].test_count, Some(1));
    // 7. Guarded setup refusal must not confirm or leak its private details.
    let guarded = &v.findings[7];
    assert_eq!(guarded.status, ClosingFindingStatus::Unconfirmed);
    assert_eq!(guarded.runs.len(), 1);
    assert_eq!(guarded.runs[0].outcome, CheckOutcomeKind::CouldNotRun);
    let guard_reason = guarded.status_reason.as_deref().unwrap();
    assert!(!guard_reason.contains("ClosingReviewReadOnly"));
    assert!(!guard_reason.contains("private-sentinel"));
    assert!(guarded.runs.iter().all(|run| {
        !run.output_extract.contains("ClosingReviewReadOnly")
            && !run.output_extract.contains("private-sentinel")
    }));
    let stored_guard_runs = store
        .list_closing_finding_tests(
            Some(review.review_id.as_str()),
            Some(guarded.finding_id.as_str()),
        )
        .unwrap();
    assert_eq!(stored_guard_runs.len(), 1);
    assert!(stored_guard_runs.iter().all(|run| {
        !run.output_extract.contains("ClosingReviewReadOnly")
            && !run.output_extract.contains("private-sentinel")
    }));
    // 8. Two runs failing at different named assertions stay unconfirmed.
    let different = &v.findings[8];
    assert_eq!(different.status, ClosingFindingStatus::Unconfirmed);
    assert_eq!(different.runs.len(), 2);
    assert_eq!(different.runs[0].outcome, CheckOutcomeKind::CheckFailed);
    assert_eq!(different.runs[1].outcome, CheckOutcomeKind::CheckFailed);
    assert_eq!(different.runs[0].test_count, Some(1));
    assert_eq!(different.runs[1].test_count, Some(1));
    assert!(
        different
            .status_reason
            .as_deref()
            .unwrap()
            .contains("different")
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
    for path in [
        "tests/config.yaml",
        "Cargo.lock",
        "README.md",
        "pytest.ini",
        "tests/vitest.config.js",
        "tests/APP.CONFIG.js",
        "tests/CONFTest.py",
    ] {
        fs::write(ws.copy_dir.join(path), "not a test").unwrap();
    }
    git(&ws.copy_dir, &["add", "-A"]);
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
    assert_eq!(
        f.rejected_non_test_paths,
        [
            "Cargo.lock",
            "README.md",
            "pytest.ini",
            "src/lib.rs",
            "tests/APP.CONFIG.js",
            "tests/CONFTest.py",
            "tests/config.yaml",
            "tests/vitest.config.js"
        ]
    );
    assert!(
        f.status_reason.as_deref().unwrap().contains("src/lib.rs"),
        "expected non-test path in reason, got {:?}",
        f.status_reason
    );
    assert!(f.test_commit_ref.is_none());
    assert!(f.runs.is_empty());
}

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
    if ran_in_private_owner_home(
        "t003_requirement_met_without_passing_test_is_not_shown_and_not_met_counted_separately",
    ) {
        return;
    }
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

#[test]
fn node_accepts_only_explicit_relative_files() {
    let parsed =
        parse_counted_test_command("node --test ./tests/a.test.mjs b.cjs lib/c.js").unwrap();
    assert_eq!(
        parsed.args,
        ["--test", "./tests/a.test.mjs", "b.cjs", "lib/c.js"]
    );
    for command in [
        "node --test",
        "NODE --test x.js",
        "node x.js",
        "node --test --watch x.js",
        "node --test x.js --require=setup.js",
        "node --test --foo.js",
        "node --test ./-x.js",
        "node --test foo.json",
        "node --test foo.js/../x.js",
        "node --test /tmp/x.js",
        "node --test C:/x.js",
        r"node --test a\b.js",
        "node --test **/x.js",
        "node --test x.js | tee log",
        "node --test $(cmd).js",
        "node --test x.js ''",
        "node --test 'x y.js'",
        "node --test x.js\n",
    ] {
        assert!(parse_counted_test_command(command).is_err(), "{command}");
    }
}

#[cfg(unix)]
#[test]
fn node_footers_and_two_run_confirmation() {
    let dir = tempfile::tempdir().unwrap();
    let (repo, _state_dir, store, review, ws) = setup_repo_and_workspace(dir.path(), FOUR_REQ_PRD);

    let stub_bin = dir.path().join("bin");
    fs::create_dir_all(&stub_bin).unwrap();
    let marker = stub_bin.join("flaky_once.marker");
    write_stub_executable(
        &stub_bin,
        "node",
        &format!(
            r#"
emit() {{ printf '%s\n' '# tests 2' '# suites 0' "$1" "$2" '# cancelled 0' '# skipped 0' '# todo 0' '# duration_ms 1.2'; }}
FAIL() {{ emit '# pass 0' '# fail 2'; }}
PASS() {{ emit '# pass 2' '# fail 0'; }}
case "$*" in
  "--test tests/case.test.mjs ./tests/fail_twice.test.mjs"|*tests/link.test.mjs*) PASS; exit 0 ;;
  *tests/exit0_fail.test.mjs*) FAIL; exit 0 ;;
  *tests/nonzero_zero.test.mjs*) PASS; exit 1 ;;
  *tests/flaky_once.test.mjs*)
    if [ -f '{marker}' ]; then PASS; exit 0; fi
    : > '{marker}'; FAIL; exit 1 ;;
  *) FAIL; exit 1 ;;
esac
"#,
            marker = marker.display()
        ),
    );
    let path_override = OsString::from(stub_bin.as_os_str());

    let report = r#"{
  "requirements": [
    { "req_id": "R001", "status": "met", "test_command": "node --test tests/case.test.mjs ./tests/fail_twice.test.mjs" },
    { "req_id": "R002", "status": "met", "test_command": "node --test tests/exit0_fail.test.mjs" },
    { "req_id": "R003", "status": "met", "test_command": "node --test tests/nonzero_zero.test.mjs" },
    { "req_id": "R004", "status": "met", "test_command": "node --test tests/link.test.mjs" }
  ],
  "findings": [
    { "title": "Exit zero with failures", "user_impact": "x", "test_command": "node --test tests/exit0_fail.test.mjs" },
    { "title": "Nonzero with zero failures", "user_impact": "x", "test_command": "node --test tests/nonzero_zero.test.mjs" },
    { "title": "Two failures in one run, then a pass", "user_impact": "x", "test_command": "node --test tests/flaky_once.test.mjs" },
    { "title": "Fails twice consistently", "user_impact": "x", "test_command": "node --test tests/fail_twice.test.mjs" }
  ]
}"#;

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
        &ActorId::new("closing-verifier").unwrap(),
        Timestamp::now(),
    )
    .unwrap();

    assert!(v.accepted);
    assert_eq!(v.review_status, ClosingReviewStatus::Completed);
    assert_eq!(v.shown_requirements_count, 1);
    assert_eq!(v.not_shown_requirements_count, 3);
    assert_eq!((v.confirmed_count, v.unconfirmed_count), (1, 3));
    assert!(
        v.findings[..3]
            .iter()
            .all(|f| f.status == ClosingFindingStatus::Unconfirmed)
    );
    assert_eq!(v.findings[2].runs.len(), 2);
    assert_eq!(v.findings[2].runs[0].outcome, CheckOutcomeKind::CheckFailed);
    assert_eq!(v.findings[2].runs[0].test_count, Some(2));
    assert!(marker.exists());
    let confirmed = &v.findings[3];
    assert_eq!(confirmed.status, ClosingFindingStatus::Confirmed);
    assert_eq!(confirmed.runs.len(), 2);
    assert!(
        confirmed
            .runs
            .iter()
            .all(|r| r.outcome == CheckOutcomeKind::CheckFailed && r.test_count == Some(2))
    );
    assert_eq!(
        v.requirement_results[0].status,
        ClosingRequirementStatus::Shown
    );
    assert!(
        v.requirement_results[1..]
            .iter()
            .all(|r| r.status == ClosingRequirementStatus::NotShown)
    );
    let runs = store
        .list_closing_finding_tests(
            Some(review.review_id.as_str()),
            Some(confirmed.finding_id.as_str()),
        )
        .unwrap();
    assert_eq!(runs.len(), 2);
}
