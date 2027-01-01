//! Closing report verification, counted runs and retained evidence.
#![allow(clippy::unwrap_used)]

#[path = "support/closing.rs"]
mod closing;
#[path = "support/project.rs"]
mod project;

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use anvil_actions::{
    apply::apply_landed,
    closing::{
        ClosingReviewWorkspace, NOTICE_CLOSING_REVIEW_FAILED, prepare_closing_review_folder,
        record_due_reviews_if_landed,
    },
    findings::{
        ClosingReportVerification, ClosingVerificationConfig, parse_counted_test_command,
        verify_closing_report,
    },
    plan::{approve, plan_approved},
};
use anvil_core::{
    ApprovalAuthority, ClosingFindingStatus, ClosingReviewStatus, Timestamp, inspect_doctor_notices,
};
#[cfg(unix)]
use anvil_core::{CheckOutcomeKind, ClosingRequirementStatus};
use anvil_store::{ClosingReviewView, Store};
use closing::{complete_task, git};
use project::{SOURCE, actor, fixture, reviewed};

struct Review {
    repo: PathBuf,
    store: Store,
    record: ClosingReviewView,
    workspace: ClosingReviewWorkspace,
    dir: tempfile::TempDir,
}

impl Review {
    fn new(requirements: usize) -> Self {
        let (dir, store) = fixture();
        let repo = dir.path().join("repo");
        let task = if requirements == 1 {
            closing::prepare(&store, &repo, false).remove(0)
        } else {
            fs::create_dir(&repo).unwrap();
            git(&repo, &["init", "-q", "-b", "main"]);
            let extra = (2..=requirements)
                .map(|i| format!("- R{i:03}: Confirm case {i}.\n"))
                .collect::<String>();
            let source = SOURCE.replace("## Features", &format!("{extra}## Features"));
            let draft = reviewed(&store, &source);
            let authority = ApprovalAuthority::human_confirmed(actor());
            approve(
                &store,
                &draft,
                None,
                Some(&authority),
                actor(),
                Timestamp::now(),
            )
            .unwrap();
            plan_approved(&store, &draft.prd_id, true, actor(), Timestamp::now())
                .unwrap()
                .created_tasks
                .remove(0)
        };
        Self::commit_inputs(&repo);
        fs::write(
            repo.join("src/lib.rs"),
            "pub fn add(a: i32, b: i32) -> i32 { a - b }\n",
        )
        .unwrap();
        git(&repo, &["commit", "-qam", "introduce regression"]);
        let (head, _) = complete_task(&store, &repo, &task, &actor(), Timestamp::now(), true);
        apply_landed(&store, &task, Some(&head), None, &actor(), Timestamp::now()).unwrap();
        let record =
            record_due_reviews_if_landed(&store, &repo, "main", &actor(), Timestamp::now())
                .unwrap()
                .remove(0);
        let workspace =
            prepare_closing_review_folder(&store, &repo, &record, &Default::default()).unwrap();
        Self {
            repo,
            store,
            record,
            workspace,
            dir,
        }
    }

    fn commit_inputs(dir: &Path) {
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
            "shared.test.mjs",
            "fail_twice.test.mjs",
        ] {
            fs::write(
                dir.join("tests").join(name),
                "import test from 'node:test';\ntest('case', () => {});\n",
            )
            .unwrap();
        }
        let tests = [
            "flaky_case",
            "first_failure",
            "second_failure",
            "guard_case",
            "pass_case",
        ]
        .map(|name| {
            let value = name == "pass_case";
            format!("#[test]\nfn {name}() {{\n    assert!({value});\n}}\n\n")
        })
        .concat();
        fs::write(dir.join("tests/cargo_cases.rs"), tests).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("case.test.mjs", dir.join("tests/link.test.mjs")).unwrap();
        git(dir, &["add", "."]);
        git(dir, &["commit", "-m", "initial"]);
    }

    fn verify(
        &self,
        report: &str,
        path_override: Option<OsString>,
    ) -> Result<ClosingReportVerification, anvil_actions::Refusal> {
        verify_closing_report(
            &self.store,
            &self.repo,
            &self.workspace,
            &self.record,
            report,
            &ClosingVerificationConfig {
                timeout_secs: 15,
                low_priority: false,
                path_override,
            },
            &actor(),
            Timestamp::now(),
        )
    }

    #[cfg(unix)]
    fn stub(&self, name: &str, body: &str) -> OsString {
        let dir = self.dir.path().join("bin");
        fs::create_dir_all(&dir).unwrap();
        write_stub_executable(&dir, name, body);
        std::env::join_paths([dir.as_path(), Path::new("/usr/bin"), Path::new("/bin")]).unwrap()
    }
}

fn ran_in_private_owner_home(name: &str) -> bool {
    use std::process::Command;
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
fn write_stub_executable(dir: &Path, name: &str, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\nset -eu\n{body}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn runner_allowlist_rejects_unsafe_flags_and_paths() {
    for command in [
        "false",
        "grep foo src/lib.rs",
        "sh -c 'cargo test'",
        "cargo test; false",
        "/usr/bin/pytest -q",
        "cargo test --no-run",
        "pytest --collect-only",
        "go test -exec sh ./...",
        "go test -toolexec=sh ./...",
        "go test --list . ./...",
        "go test -C /tmp ./...",
        "cargo test --config build.rustc-wrapper=sh",
        "cargo test -Zunstable-options",
        "cargo test --target-dir /tmp/escape",
        "cargo test --manifest-path /tmp/Cargo.toml",
        "cargo nextest run --config-file /tmp/bad.toml",
        "cargo nextest run --archive-file foo.tar.zst",
        "pytest -c/tmp/evil.ini",
        "pytest -oaddopts=--co",
        "pytest -qc evil.ini",
        "pytest --rootdir /tmp",
        "pytest /tmp/forged_test.py",
        "vitest -r /tmp",
        "vitest -c/tmp/evil.config.ts",
        "vitest run ../../forged.test.ts",
        "npx vitest run",
        "go test -c ./...",
        "go test -o out.bin ./...",
    ] {
        assert!(parse_counted_test_command(command).is_err(), "{command}");
    }
    for command in [
        "cargo test --locked -p anvil-core",
        "cargo test a::b",
        "cargo nextest run --locked",
        "pytest -q tests/test_ok.py",
        "vitest run",
        "npx --no-install vitest run",
        "go test ./...",
        "go test -count=1 ./...",
        "go test -cover -cpu=1 ./...",
    ] {
        assert!(parse_counted_test_command(command).is_ok(), "{command}");
    }
}

#[test]
fn runner_summaries_distinguish_failed_tests_from_build_and_collection_errors() {
    use anvil_actions::judge::{TestRunnerKind::*, parse_runner_failed_test_count};
    for (runner, output, expected) in [
        (
            CargoTest,
            "test result: FAILED. 2 passed; 3 failed; 0 ignored",
            Some(3),
        ),
        (CargoTest, "error[E0425]: cannot find value `x`", None),
        (
            CargoNextest,
            "Summary [ 0.42s] 4 tests run: 3 passed, 1 failed, 0 skipped",
            Some(1),
        ),
        (
            Pytest,
            "stdout line: 9 failed retries\n=== 2 failed, 1 passed in 0.14s ===",
            Some(2),
        ),
        (Pytest, "1 failed, 2 passed in 65.12s (0:01:05)", Some(1)),
        (
            Pytest,
            "E   RuntimeError: 3 failed connections\n!!! Interrupted: 1 error during collection !!!",
            None,
        ),
        (Vitest, " Tests  1 failed | 4 passed (5)", Some(1)),
        (
            GoTest,
            "--- FAIL: TestAlpha (0.01s)\n--- FAIL: TestBeta (0.02s)\nFAIL",
            Some(2),
        ),
        (
            GoTest,
            "# pkg/foo [pkg/foo.test]\n./foo_test.go:10: undefined: bar\nFAIL\tpkg/foo [build failed]",
            None,
        ),
    ] {
        assert_eq!(
            parse_runner_failed_test_count(runner, output),
            expected,
            "{output}"
        );
    }
}

#[cfg(unix)]
#[test]
fn t003_confirmed_finding_fails_twice_records_both_runs_retains_commit_and_redacts_secrets() {
    if ran_in_private_owner_home(
        "t003_confirmed_finding_fails_twice_records_both_runs_retains_commit_and_redacts_secrets",
    ) {
        return;
    }
    let case = Review::new(2);

    let copy = &case.workspace.copy_dir;
    // Reviewer creates a test-only commit inside `workspace.copy_dir` touching ONLY `tests/`.
    fs::create_dir_all(copy.join("tests")).unwrap();
    fs::write(
        copy.join("tests/token_leak_tdd.rs"),
        "#[test]\nfn reproduces_token_leak() {\n    assert!(demo::add(1, 1) == 2);\n}\n",
    )
    .unwrap();
    git(copy, &["add", "tests/token_leak_tdd.rs"]);
    git(copy, &["commit", "-m", "add regression test"]);
    let test_commit = git(copy, &["rev-parse", "HEAD"]);

    // Reset copy_dir back to integrated_commit so `test_commit` is an unadvertised detached OID (F005).
    git(
        copy,
        &[
            "checkout",
            "--force",
            "--detach",
            &case.record.integrated_commit,
        ],
    );

    // A fresh verification must discard ignored files too.
    let git_dir = PathBuf::from(git(copy, &["rev-parse", "--absolute-git-dir"]));
    fs::create_dir_all(git_dir.join("info")).unwrap();
    fs::write(git_dir.join("info/exclude"), "run1_leak.tmp\n").unwrap();
    git(copy, &["check-ignore", "run1_leak.tmp"]);

    // Stub `cargo` that:
    // - emits control bytes on a non-parsed diagnostic line (F001 sanitization coverage)
    // - emits strict single-target Cargo evidence on parsed lines
    // - creates a side-effect file in copy_dir on run 1 and passes if it leaked to run 2 (F006)
    let path_override = case.stub(
        "cargo",
        r#"
if printf '%s' "$*" | grep -q 'token_leak_tdd'; then
  if [ -f run1_leak.tmp ] || grep -q 'a + b' src/lib.rs; then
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
        case.record.prd_id, case.record.review_id, case.record.integrated_commit
    );

    let verify = || case.verify(&report, Some(path_override.clone()));
    // A ref at the directory name prevents retaining any test below it.
    git(&case.repo, &["update-ref", "refs/anvil/closing", "HEAD"]);
    assert_eq!(
        verify().unwrap_err().kind,
        anvil_actions::RefusalKind::GitCommandFailed
    );
    let current = case
        .store
        .current_closing_review(&case.record.prd_id)
        .unwrap()
        .unwrap();
    assert_eq!(current.status, case.record.status);
    assert!(
        case.store
            .list_closing_findings(Some(&case.record.review_id))
            .unwrap()
            .is_empty()
    );
    assert!(
        case.store
            .list_closing_finding_tests(Some(&case.record.review_id), None)
            .unwrap()
            .is_empty()
    );

    git(&case.repo, &["update-ref", "-d", "refs/anvil/closing"]);
    // An interrupted attempt may already have retained a different test commit.
    git(
        &case.repo,
        &["commit", "--allow-empty", "-m", "unrelated sibling"],
    );
    let stale_ref = format!("refs/anvil/closing/{0}/{0}-F001", case.record.review_id);
    git(&case.repo, &["update-ref", &stale_ref, "HEAD"]);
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
    for run in &f.runs {
        assert_eq!(run.outcome, CheckOutcomeKind::CheckFailed);
        assert_eq!(run.test_count, Some(1));
        assert!(!run.output_extract.contains(['\x1b', '\x07', '\u{202e}']));
    }
    assert!(f.title.len() <= 512, "title must fit Store 512-byte cap");
    let boundary = &verification.findings[2].title;
    assert!(boundary.len() <= 512 && boundary.starts_with(&boundary_pad));
    assert!(!boundary.contains("sk-test"));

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
    let expected_ref = format!(
        "refs/anvil/closing/{}/{}",
        case.record.review_id, f.finding_id
    );
    assert_eq!(f.test_commit_ref.as_deref(), Some(expected_ref.as_str()));
    assert_eq!(git(&case.repo, &["rev-parse", &expected_ref]), test_commit);

    // Unconfirmed finding's test_commit must NOT be retained (F005).
    assert_eq!(
        verification.findings[1].status,
        ClosingFindingStatus::Unconfirmed
    );
    assert!(verification.findings[1].test_commit_ref.is_none());

    // Persisted in store with both confirmation runs.
    let stored_findings = case
        .store
        .list_closing_findings(Some(case.record.review_id.as_str()))
        .unwrap();
    assert_eq!(stored_findings.len(), 3);
    assert_eq!(stored_findings[0].status, ClosingFindingStatus::Confirmed);
    let stored_runs = case
        .store
        .list_closing_finding_tests(
            Some(case.record.review_id.as_str()),
            Some(f.finding_id.as_str()),
        )
        .unwrap();
    assert_eq!(stored_runs.len(), 2);

    // F007: Re-verifying an already-Completed review with a stale Due snapshot must refuse!
    let stale_err = verify().unwrap_err();
    assert_eq!(stale_err.kind, anvil_actions::RefusalKind::InvalidInput);
}

#[test]
fn cargo_setup_errors_keep_owner_paths_out_of_evidence() {
    if ran_in_private_owner_home("cargo_setup_errors_keep_owner_paths_out_of_evidence") {
        return;
    }
    let case = Review::new(1);
    let paths = anvil_actions::closing::ClosingReviewPaths::for_state_dir(case.dir.path());
    fs::create_dir(&paths.checks_lock_path).unwrap();
    let report = r#"{
        "requirements": [
            { "req_id": "R001", "status": "met", "test_command": "cargo test --locked" }
        ],
        "findings": []
    }"#;
    let verified = case.verify(report, None).unwrap();
    assert_eq!(verified.not_shown_requirements_count, 1);
    let reason = verified.requirement_results[0].reason.as_deref().unwrap();
    assert!(reason.contains("closing lock"), "{reason}");
    assert!(!reason.contains("closing-checks.lock"));
    assert!(!reason.contains(&*case.store.state_dir().to_string_lossy()));
}

#[cfg(unix)]
#[test]
fn t003_unconfirmed_when_pass_fail_once_compile_error_no_tests_or_cannot_start() {
    if ran_in_private_owner_home(
        "t003_unconfirmed_when_pass_fail_once_compile_error_no_tests_or_cannot_start",
    ) {
        return;
    }
    let case = Review::new(2);

    let stub_bin = case.dir.path().join("bin");
    fs::create_dir_all(&stub_bin).unwrap();
    write_stub_executable(
        &stub_bin,
        "cargo",
        r#"
emit_failure() {
    echo "     Running tests/cargo_cases.rs (target/debug/deps/cargo_cases-abc123)"
    echo "test $1 ... FAILED"
    echo "thread '$1' (55) panicked at tests/cargo_cases.rs:$2:5:"
    echo "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out"
    exit 101
}
case "$*" in
  *pass_case*)
    echo "     Running tests/cargo_cases.rs (target/debug/deps/cargo_cases-abc123)"
    echo "test pass_case ... ok"
    echo "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out"
    exit 0
    ;;
  *flaky_case*)
    if [ ! -f "$0.flaky" ]; then
      : > "$0.flaky"
      emit_failure flaky_case 3
    fi
    echo "     Running tests/cargo_cases.rs (target/debug/deps/cargo_cases-abc123)"
    echo "test flaky_case ... ok"
    echo "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out"
    exit 0
    ;;
  *two_failures_case*)
    if [ ! -f "$0.switched" ]; then
      : > "$0.switched"
      emit_failure first_failure 8
    fi
    emit_failure second_failure 13
    ;;
  *guard_case*)
    echo "Refusal { kind: ClosingReviewReadOnly, detail: private-sentinel }"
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
    );
    // Only the stub exists on PATH, so the pytest command exercises a spawn error.
    use CheckOutcomeKind::{CheckFailed, CouldNotRun, NoTestsRan, Passed};
    let cases = [
        ("pass_case", Passed, 1, "passed"),
        ("flaky_case", CheckFailed, 2, "only once"),
        ("compile_err", CouldNotRun, 1, "compile"),
        ("zero_tests", NoTestsRan, 1, "no tests"),
        ("missing", CouldNotRun, 1, "could not start"),
        ("interrupted_case", CouldNotRun, 1, "assertion"),
        ("count_only", CouldNotRun, 1, "assertion"),
        ("guard_case", CouldNotRun, 1, "guard"),
        ("two_failures_case", CheckFailed, 2, "different"),
    ];
    let findings = cases.map(|(case, ..)| {
        let command = match case {
            "missing" => "pytest -q".to_owned(),
            _ => format!("cargo test --locked {case}"),
        };
        serde_json::json!({"title": case, "user_impact":"missing", "test_command":command})
    });
    let report = serde_json::json!({
        "requirements": (["R001", "R002"].map(|id| serde_json::json!({
            "req_id": id, "status":"met", "test_command":"cargo test --locked pass_case",
        }))),
        "findings":findings,
    });
    let verification = case
        .verify(&report.to_string(), Some(stub_bin.into()))
        .unwrap();
    assert!(verification.accepted);
    assert_eq!(verification.confirmed_count, 0);
    assert_eq!(verification.unconfirmed_count, cases.len());
    assert_eq!(verification.findings.len(), cases.len());
    for ((name, outcome, count, reason), finding) in cases.into_iter().zip(&verification.findings) {
        assert_eq!(finding.status, ClosingFindingStatus::Unconfirmed, "{name}");
        assert_eq!(finding.runs.len(), count, "{name}");
        assert_eq!(finding.runs[0].outcome, outcome, "{name}");
        let message = finding.status_reason.as_deref().unwrap();
        assert!(message.contains(reason), "{name}: {message}");
        match name {
            "interrupted_case" => assert_eq!(finding.runs[0].exit_code, None),
            "count_only" => assert_eq!(finding.runs[0].test_count, Some(1)),
            "two_failures_case" => {
                for run in &finding.runs {
                    assert_eq!(run.outcome, CheckFailed);
                    assert_eq!(run.test_count, Some(1));
                }
            }
            "guard_case" => {
                let stored = case
                    .store
                    .list_closing_finding_tests(
                        Some(&case.record.review_id),
                        Some(&finding.finding_id),
                    )
                    .unwrap();
                assert_eq!(stored.len(), 1);
                for evidence in [
                    message,
                    &finding.runs[0].output_extract,
                    &stored[0].output_extract,
                ] {
                    assert!(!evidence.contains("ClosingReviewReadOnly"));
                    assert!(!evidence.contains("private-sentinel"));
                }
            }
            _ => {}
        }
    }
}

#[cfg(unix)]
#[test]
fn t003_rejects_unsupported_programs_without_running_them() {
    let case = Review::new(2);

    let stub_bin = case.dir.path().join("bin");
    fs::create_dir_all(&stub_bin).unwrap();
    let canary = case.dir.path().join("MUST_NOT_RUN");
    let path_override =
        std::env::join_paths([stub_bin.as_path(), Path::new("/usr/bin"), Path::new("/bin")])
            .unwrap();
    for prog in ["false", "grep", "sh"] {
        write_stub_executable(
            &stub_bin,
            prog,
            &format!("touch '{}'\nexit 1\n", canary.display()),
        );
    }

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

    let v = case.verify(report, Some(path_override)).unwrap();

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
    let case = Review::new(2);

    let copy = &case.workspace.copy_dir;
    // Reviewer creates a commit that touches BOTH a test file AND production `src/lib.rs`.
    fs::create_dir_all(copy.join("tests")).unwrap();
    fs::write(
        copy.join("tests/repro_tdd.rs"),
        "#[test] fn fails() { assert!(false); }\n",
    )
    .unwrap();
    fs::write(
        copy.join("src/lib.rs"),
        "pub fn add(a: i32, b: i32) -> i32 { a * b }\n",
    )
    .unwrap();
    let rejected = [
        "Cargo.lock",
        "README.md",
        "pytest.ini",
        "src/lib.rs",
        "tests/APP.CONFIG.js",
        "tests/CONFTest.py",
        "tests/config.yaml",
        "tests/extra settings.config.ts",
        #[cfg(unix)]
        "tests/redirect.test.mjs",
        "tests/vitest.config.js",
    ];
    for path in rejected {
        match path {
            "src/lib.rs" => {}
            #[cfg(unix)]
            "tests/redirect.test.mjs" => {
                std::os::unix::fs::symlink("case.test.mjs", copy.join(path)).unwrap();
            }
            _ => fs::write(copy.join(path), "not a test").unwrap(),
        }
    }
    git(copy, &["add", "-A"]);
    git(copy, &["commit", "-m", "sabotage prod code"]);
    let bad_commit = git(copy, &["rev-parse", "HEAD"]);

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

    let v = case.verify(&report, None).unwrap();

    assert!(v.accepted);
    assert_eq!(v.confirmed_count, 0);
    assert_eq!(v.unconfirmed_count, 1);
    let f = &v.findings[0];
    assert_eq!(f.status, ClosingFindingStatus::Unconfirmed);
    assert_eq!(f.rejected_non_test_paths, rejected);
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
    let case = Review::new(2);

    // Report omits R002.
    let report = r#"{
  "requirements": [
    { "req_id": "R001", "status": "could_not_tell" }
  ],
  "findings": []
}"#;

    let now = Timestamp::now();
    let v = case.verify(report, None).unwrap();

    assert!(!v.accepted);
    assert_eq!(v.review_status, ClosingReviewStatus::NotReviewed);
    assert_eq!(v.omitted_requirements, vec!["R002".to_owned()]);
    assert!(v.rejection_reason.as_deref().unwrap().contains("R002"));

    let persisted = case
        .store
        .current_closing_review(&case.record.prd_id)
        .unwrap()
        .unwrap();
    assert_eq!(persisted.status, ClosingReviewStatus::NotReviewed);
    assert!(persisted.reason.as_deref().unwrap().contains("R002"));

    let notices =
        inspect_doctor_notices(case.store.state_dir(), now.checked_add_secs(5).unwrap()).unwrap();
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
    let case = Review::new(4);

    let path_override = case.stub(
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

    let report = r#"{
  "requirements": [
    { "req_id": "R001", "status": "met", "test_command": "cargo test --locked req_pass" },
    { "req_id": "R002", "status": "met" },
    { "req_id": "R003", "status": "met", "test_command": "cargo test --locked req_fail" },
    { "req_id": "R004", "status": "not_met" }
  ],
  "findings": []
}"#;

    let v = case.verify(report, Some(path_override)).unwrap();

    assert!(v.accepted);
    assert_eq!(v.shown_requirements_count, 1);
    assert_eq!(v.not_shown_requirements_count, 2);
    assert_eq!(v.reported_not_met_count, 1);
    assert_eq!(v.broken_requirements_count, 0);

    let by_id: std::collections::BTreeMap<&str, ClosingRequirementStatus> = v
        .requirement_results
        .iter()
        .map(|r| (r.requirement_id.as_str(), r.status))
        .collect();
    assert_eq!(by_id["R001"], ClosingRequirementStatus::Shown);
    assert_eq!(by_id["R002"], ClosingRequirementStatus::NotShown);
    assert_eq!(by_id["R003"], ClosingRequirementStatus::NotShown);
    assert_eq!(by_id["R004"], ClosingRequirementStatus::ReportedNotMet);

    // No work (tasks) created by a bare "not_met" claim without a confirmed failing test.
    assert!(
        case.store
            .list_tasks()
            .unwrap()
            .iter()
            .all(|task| !task.closing_review)
    );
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
fn node_footers_count_executions_without_proving_identity() {
    let case = Review::new(7);

    let stub_bin = case.dir.path().join("bin");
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
  *tests/shared.test.mjs*)
    if [ -f '{marker}.shared' ]; then PASS; exit 0; fi
    : > '{marker}.shared'; FAIL; exit 1 ;;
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
    { "req_id": "R004", "status": "met", "test_command": "node --test tests/link.test.mjs" },
    { "req_id": "R005", "status": "met", "test_command": "node  --test tests/flaky_once.test.mjs" },
    { "req_id": "R006", "status": "met", "test_command": "node --test tests/shared.test.mjs" },
    { "req_id": "R007", "status": "met", "test_command": "node --test   tests/shared.test.mjs" }
  ],
  "findings": [
    { "title": "Exit zero with failures", "user_impact": "x", "test_command": "node --test tests/exit0_fail.test.mjs" },
    { "title": "Nonzero with zero failures", "user_impact": "x", "test_command": "node --test tests/nonzero_zero.test.mjs" },
    { "title": "Two failures in one run, then a pass", "user_impact": "x", "test_command": "node --test tests/flaky_once.test.mjs" },
    { "title": "Fails twice consistently", "user_impact": "x", "test_command": "node --test tests/fail_twice.test.mjs" }
  ]
}"#;

    let v = case.verify(report, Some(path_override)).unwrap();

    assert!(v.accepted);
    assert_eq!(v.review_status, ClosingReviewStatus::Completed);
    // A third pass cannot turn contradictory results into proof.
    assert!(stub_bin.join("flaky_once.marker.shared").exists());
    assert_eq!(v.shown_requirements_count, 1, "{:?}", v.requirement_results);
    assert_eq!(v.not_shown_requirements_count, 6);
    assert_eq!((v.confirmed_count, v.unconfirmed_count), (0, 4));
    assert!(
        v.findings
            .iter()
            .all(|f| f.status == ClosingFindingStatus::Unconfirmed)
    );
    assert_eq!(v.findings[2].runs.len(), 2);
    assert_eq!(v.findings[2].runs[0].outcome, CheckOutcomeKind::CheckFailed);
    assert_eq!(v.findings[2].runs[0].test_count, Some(2));
    assert!(marker.exists());
    let count_only = &v.findings[3];
    assert!(
        count_only
            .status_reason
            .as_deref()
            .unwrap()
            .contains("identify")
    );
    assert_eq!(count_only.runs.len(), 2);
    assert!(
        count_only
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
    let runs = case
        .store
        .list_closing_finding_tests(
            Some(case.record.review_id.as_str()),
            Some(count_only.finding_id.as_str()),
        )
        .unwrap();
    assert_eq!(runs.len(), 2);
}

#[cfg(unix)]
#[test]
fn closing_requires_a_counted_pass_beyond_package_success_or_skips() {
    use ClosingRequirementStatus::{NotShown, Shown};
    let case = Review::new(4);
    case.stub(
        "go",
        r#"
echo '--- SKIP: TestOptional (0.00s)'
case "$*" in *mixed*) echo '--- PASS: TestRequired (0.00s)' ;; esac
printf 'PASS\nok  \texample.test/pkg\t0.001s\n'
"#,
    );
    let path = case.stub(
        "pytest",
        r#"
echo 'test_case.py::test_optional SKIPPED (only 2 passed earlier) [100%]'
case "$*" in *mixed*) printf '1 passed, ' ;; esac
echo '1 skipped in 0.01s'
"#,
    );
    let report = r#"{
        "requirements": [
            {"req_id":"R001", "status":"met", "test_command":"go test ./optional"},
            {"req_id":"R002", "status":"met", "test_command":"go test ./mixed"},
            {"req_id":"R003", "status":"met", "test_command":"pytest -v optional"},
            {"req_id":"R004", "status":"met", "test_command":"pytest -v mixed"}
        ],
        "findings":[]
    }"#;
    let result = case.verify(report, Some(path)).unwrap();
    assert!(result.accepted);
    let statuses: Vec<_> = result
        .requirement_results
        .iter()
        .map(|r| r.status)
        .collect();
    assert_eq!(statuses, [NotShown, Shown, NotShown, Shown], "{result:?}");
}

#[cfg(unix)]
#[test]
fn clipped_runner_output_cannot_show_a_requirement() {
    let case = Review::new(1);
    let path = case.stub(
        "pytest",
        r#"
echo "1 passed in 0.01s"
printf '%270000s\n' ''
echo "1 failed in 0.02s"
"#,
    );
    let report = r#"{
        "requirements": [{"req_id":"R001", "status":"met", "test_command":"pytest"}],
        "findings":[]
    }"#;
    let result = case.verify(report, Some(path)).unwrap();
    assert_eq!(result.not_shown_requirements_count, 1, "{result:?}");
    assert!(
        result.requirement_results[0]
            .reason
            .as_deref()
            .unwrap()
            .contains("truncated")
    );
}

#[cfg(unix)]
#[test]
fn only_the_original_approved_assertion_can_charge_an_existing_failure() {
    use anvil_actions::findings::route_confirmed_findings;
    let command = "pytest tests/test_history.py";
    for (scenario, confirmed) in [
        ("explicit requirement", 1),
        ("different criterion", 0),
        ("different command", 0),
        ("different source", 0),
    ] {
        let (dir, store) = fixture();
        let repo = dir.path().join("repo");
        fs::create_dir_all(repo.join("tests")).unwrap();
        git(&repo, &["init", "-q", "-b", "main"]);
        let mut plan = SOURCE
            .replace("cargo test", command)
            .replace("Refuse stale approval.", "Return all history rows.");
        if scenario != "different criterion" {
            plan = plan.replace("Changed plans are refused.", "Return all history rows.");
        }
        if scenario == "different command" {
            plan = plan.replace(command, "pytest tests/test_guide.py");
        }
        let task = closing::plan_review(&store, reviewed(&store, &plan)).remove(0);
        let test = repo.join("tests/test_history.py");
        fs::write(&test, "def test_rows():\n    assert all_rows()\n").unwrap();
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-qm", "accepted probe"]);
        fs::write(repo.join("guide.md"), "Read the history.").unwrap();
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-qm", "deliver the guide"]);
        let now = Timestamp::now();
        let (head, _) = complete_task(&store, &repo, &task, &actor(), now, true);
        apply_landed(&store, &task, Some(&head), None, &actor(), now).unwrap();

        // A neighbor breaks the product after the approved command passed.
        if scenario == "different source" {
            fs::write(&test, "def test_rows():\n    assert stricter()\n").unwrap();
        }
        fs::write(repo.join("missing-row"), "").unwrap();
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-qm", "neighbor removes a row"]);
        let record = record_due_reviews_if_landed(&store, &repo, "main", &actor(), now)
            .unwrap()
            .remove(0);
        let workspace =
            prepare_closing_review_folder(&store, &repo, &record, &Default::default()).unwrap();
        let case = Review {
            repo,
            store,
            record,
            workspace,
            dir,
        };
        // Comparison must use the recorded landing, never the reviewer's patch.
        fs::write(&case.workspace.combined_diff_path, "untrusted review input").unwrap();
        let path = case.stub(
            "pytest",
            r#"
if [ -f missing-row ]; then
  echo 'tests/test_history.py:2: AssertionError'
  echo 'FAILED tests/test_history.py::test_rows - assert False'
  echo '1 failed in 0.01s'
  exit 1
fi
echo 'PASSED tests/test_history.py::test_rows'
echo '1 passed in 0.01s'
"#,
        );
        let report = serde_json::json!({
            "requirements":[{"req_id":"R001","status":"not_met"}],
            "findings":[{"title":"A row is missing","user_impact":"Incomplete history",
                      "test_command":command,"requirement_id":"R001"}]
        });
        let outcome = case.verify(&report.to_string(), Some(path)).unwrap();
        assert_eq!(
            outcome.confirmed_count, confirmed,
            "{scenario}: {outcome:?}"
        );
        assert_eq!(outcome.broken_requirements_count, confirmed);
        let reason = outcome.findings[0].status_reason.as_ref().unwrap();
        let expected = if confirmed == 1 {
            "unmet approved requirement R001"
        } else {
            "pre-existing"
        };
        assert!(
            reason.contains(expected) && reason.contains("without this PRD"),
            "{scenario}: {reason}"
        );
        let route = || {
            route_confirmed_findings(&case.store, &case.record.review_id, &actor(), now).unwrap()
        };
        assert_eq!(route().created_tasks.len(), confirmed);
        assert!(route().created_tasks.is_empty());
        let persisted = case
            .store
            .list_closing_findings(Some(&case.record.review_id))
            .unwrap()
            .remove(0);
        assert_eq!(persisted.status_reason.as_ref(), Some(reason));
        assert_eq!(persisted.linked_task_id.is_some(), confirmed == 1);
    }
}
