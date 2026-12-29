use super::judge_cargo_test;
use crate::closing::ClosingCheckOutput;
use crate::refusal::{Refusal, RefusalKind};
use anvil_core::{CheckOutcomeKind, sha256_hex};
use std::fs;
use std::path::Path;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const FAILED_OUTPUT: &str = "     Running tests/probe.rs (target/debug/deps/probe-123)\ntest probe ... FAILED\nthread 'probe' (55) panicked at tests/probe.rs:2:5:\nprivate-sentinel\ntest result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n";

fn fixture(source: &str) -> std::io::Result<tempfile::TempDir> {
    let root = tempfile::tempdir()?;
    fs::create_dir(root.path().join("tests"))?;
    fs::write(root.path().join("tests/probe.rs"), source)?;
    Ok(root)
}

fn check(output: &str, exit_code: Option<i32>) -> ClosingCheckOutput {
    ClosingCheckOutput {
        exit_code,
        timed_out: false,
        duration_ms: 10,
        stdout: output.to_owned(),
        stderr: String::new(),
    }
}

#[test]
fn assertion_keys_are_stable_and_specific() -> TestResult {
    let source = "#[test] fn probe() {\n    assert!(false); }\n";
    let temp = fixture(source)?;
    let root = temp.path();
    let first = judge_cargo_test(root, FAILED_OUTPUT, &check(FAILED_OUTPUT, Some(101)), None);
    let native = FAILED_OUTPUT.replace(
        "tests/probe.rs",
        &Path::new("tests").join("probe.rs").to_string_lossy(),
    );
    let second = judge_cargo_test(root, &native, &check(&native, Some(101)), None);
    assert!(first.outcome == CheckOutcomeKind::CheckFailed);
    assert!(first.counted_failure.is_some());
    assert!(first.counted_failure == second.counted_failure);
    let wrong_line = FAILED_OUTPUT.replace("2:5", "1:5");
    let invalid = judge_cargo_test(root, &wrong_line, &check(&wrong_line, Some(101)), None);
    assert_eq!(invalid.outcome, CheckOutcomeKind::CouldNotRun);
    assert!(invalid.counted_failure.is_none());
    let expected = first
        .output_extract
        .strip_prefix(super::CARGO_TEST_PREFIX)
        .ok_or("missing test identity")?;
    let same = judge_cargo_test(
        root,
        FAILED_OUTPUT,
        &check(FAILED_OUTPUT, Some(101)),
        Some(expected),
    );
    assert_eq!(same.outcome, CheckOutcomeKind::CheckFailed);

    fs::write(
        root.join("tests/probe.rs"),
        "#[test] fn probe() {\n    assert!(true);\n    assert!(false); }\n",
    )?;
    let moved_output = FAILED_OUTPUT.replace("2:5", "3:5");
    let moved = judge_cargo_test(root, &moved_output, &check(&moved_output, Some(101)), None);
    assert!(moved.counted_failure.is_some());
    assert!(first.counted_failure != moved.counted_failure);

    fs::write(
        root.join("tests/probe.rs"),
        "#[test] fn other() {\n    assert!(false); }\n",
    )?;
    let other_output = FAILED_OUTPUT
        .replace("'probe'", "'other'")
        .replace("test probe", "test other");
    let other = judge_cargo_test(root, &other_output, &check(&other_output, Some(101)), None);
    assert!(other.counted_failure.is_some());
    assert!(first.counted_failure != other.counted_failure);
    let replay = judge_cargo_test(
        root,
        &other_output,
        &check(&other_output, Some(101)),
        Some(expected),
    );
    assert_eq!(replay.outcome, CheckOutcomeKind::CouldNotRun);
    assert!(replay.counted_failure.is_none());

    Ok(())
}

#[test]
fn setup_unwrap_is_could_not_run_without_sentinel() -> TestResult {
    let source = "#[test] fn probe() {\n    None::<()>.unwrap(); }\n";
    let temp = fixture(source)?;
    let root = temp.path();
    let expected = sha256_hex(b"tests/probe.rs\0probe");
    for _ in 0..2 {
        let result = judge_cargo_test(
            root,
            FAILED_OUTPUT,
            &check(FAILED_OUTPUT, Some(101)),
            Some(expected.as_str()),
        );
        assert!(result.outcome == CheckOutcomeKind::CouldNotRun);
        assert!(result.counted_failure.is_none());
        assert!(!result.output_extract.contains("private-sentinel"));
        assert!(!result.reason.contains("private-sentinel"));
    }
    Ok(())
}

#[test]
fn assertion_shaped_refusal_is_unavailable_without_sentinel() -> TestResult {
    let source = "#[test] fn probe() {\n    assert_eq!(RefusalKind::ClosingReviewReadOnly, RefusalKind::ClaimConflict);\n}\n";
    let temp = fixture(source)?;
    let refusal = Refusal::new(RefusalKind::ClosingReviewReadOnly).with_detail("private-sentinel");
    let guard_detail = format!(
        "refused `closing:verify_report` because {} is set; closing reviewers may run tests and write their report in the review copy without mutating Anvil state",
        crate::CLOSING_GUARD_ENV_VAR
    );
    let explicit_refusals = [format!("{refusal:?}"), refusal.to_string(), guard_detail];
    for rendered in explicit_refusals.iter().chain(&[
        format!(
            "assertion `left == right` failed\n  left: {:?}\n right: ClaimConflict",
            RefusalKind::ClosingReviewReadOnly
        ),
        format!(
            "setup failed\nfailures:\n{}",
            RefusalKind::ClosingReviewReadOnly.code()
        ),
        format!(
            "fixture setup failed with {}",
            RefusalKind::ClosingReviewReadOnly.code()
        ),
    ]) {
        let refusal_output = FAILED_OUTPUT
            .replace("private-sentinel", rendered)
            .replace("test result:", "\nfailures:\n    probe\n\ntest result:");
        let refused = judge_cargo_test(
            temp.path(),
            &refusal_output,
            &check(&refusal_output, Some(101)),
            None,
        );
        assert!(refused.outcome == CheckOutcomeKind::CouldNotRun);
        assert!(refused.counted_failure.is_none());
        assert!(!refused.output_extract.contains("private-sentinel"));
        assert!(!refused.reason.contains("private-sentinel"));
    }

    let guard_name = RefusalKind::ClosingReviewReadOnly.code();
    let two_failure_output = FAILED_OUTPUT
        .replace(
            "thread 'probe'",
            &format!("test {guard_name} ... FAILED\nthread 'probe'"),
        )
        .replace(
            "test result:",
            &format!("\nfailures:\n    probe\n    {guard_name}\n\ntest result:"),
        )
        .replace("1 failed", "2 failed");
    let ambiguous = judge_cargo_test(
        temp.path(),
        &two_failure_output,
        &check(&two_failure_output, Some(101)),
        None,
    );
    assert_eq!(ambiguous.outcome, CheckOutcomeKind::CouldNotRun);
    assert!(ambiguous.counted_failure.is_none());
    assert_eq!(
        ambiguous.reason,
        "Cargo failure could not be tied to one test assertion"
    );
    assert_eq!(ambiguous.output_extract, ambiguous.reason);

    for rendered in explicit_refusals {
        let explicit_output = two_failure_output.replace("private-sentinel", &rendered);
        let refused = judge_cargo_test(
            temp.path(),
            &explicit_output,
            &check(&explicit_output, Some(101)),
            None,
        );
        assert_eq!(refused.outcome, CheckOutcomeKind::CouldNotRun);
        assert!(refused.counted_failure.is_none());
        assert_eq!(
            refused.reason,
            "Anvil refused fixture setup under the closing guard"
        );
        assert_eq!(refused.output_extract, refused.reason);
    }

    let pass_output = "     Running tests/probe.rs (target/debug/deps/probe-abc)\ntest closing_review_read_only_case ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n";
    let passed = judge_cargo_test(temp.path(), pass_output, &check(pass_output, Some(0)), None);
    assert!(passed.outcome == CheckOutcomeKind::Passed);
    assert!(passed.counted_failure.is_none());

    for name in [
        "ordinary_assertion_mentions_closing_review_read_only_words",
        RefusalKind::ClosingReviewReadOnly.code(),
    ] {
        fs::write(
            temp.path().join("tests/probe.rs"),
            format!("#[test] fn {name}() {{\n    assert!(false); }}\n"),
        )?;
        let assertion_output = FAILED_OUTPUT
            .replace("'probe'", &format!("'{name}'"))
            .replace("test probe", &format!("test {name}"))
            .replace(
                "test result:",
                &format!("\nfailures:\n    {name}\n\ntest result:"),
            );
        let asserted = judge_cargo_test(
            temp.path(),
            &assertion_output,
            &check(&assertion_output, Some(101)),
            None,
        );
        assert!(asserted.outcome == CheckOutcomeKind::CheckFailed);
        assert!(asserted.counted_failure.is_some());
    }
    Ok(())
}

#[test]
fn pass_credit_requires_named_passing_test() -> TestResult {
    let source = "#[test] fn probe() {\n    assert!(true); }\n";
    let temp = fixture(source)?;
    let root = temp.path();
    let expected = sha256_hex(b"tests/probe.rs\0probe");
    let pass_output = "     Running tests/probe.rs (target/debug/deps/probe-abc)\ntest probe ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n";
    let good = judge_cargo_test(
        root,
        pass_output,
        &check(pass_output, Some(0)),
        Some(expected.as_str()),
    );
    assert!(good.outcome == CheckOutcomeKind::Passed);

    let guard = RefusalKind::ClosingReviewReadOnly.code();
    let guard_output =
        format!("thread 'probe' (55) panicked at tests/probe.rs:2:5:\n{guard}\n{pass_output}");
    let guarded = judge_cargo_test(
        root,
        &guard_output,
        &check(&guard_output, Some(0)),
        Some(expected.as_str()),
    );
    assert!(guarded.outcome == CheckOutcomeKind::CouldNotRun);
    assert_eq!(guarded.output_extract, guarded.reason);
    assert_eq!(
        guarded.reason,
        "Anvil refused fixture setup under the closing guard"
    );
    assert!(guarded.counted_failure.is_none());
    assert_eq!(fs::read_to_string(root.join("tests/probe.rs"))?, source);

    let two_binary_output = format!(
        "{pass_output}     Running tests/other.rs (target/debug/deps/other-456)\ntest other ... ok\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n"
    );
    let two_binary = judge_cargo_test(
        root,
        &two_binary_output,
        &check(&two_binary_output, Some(0)),
        None,
    );
    assert_eq!(two_binary.outcome, CheckOutcomeKind::Passed);
    assert_eq!(two_binary.test_count, Some(2));

    for ambiguous in [
        pass_output.replace("tests/probe.rs", "tests/other.rs"),
        format!("{pass_output}     Running tests/other.rs (target/debug/deps/other-456)\n"),
        format!("{pass_output}{pass_output}"),
    ] {
        let replay = judge_cargo_test(
            root,
            &ambiguous,
            &check(&ambiguous, Some(0)),
            Some(&expected),
        );
        assert_eq!(replay.outcome, CheckOutcomeKind::CouldNotRun);
        assert!(replay.counted_failure.is_none());
    }

    let zero_output = "running 0 tests\n\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n";
    let zero = judge_cargo_test(
        root,
        zero_output,
        &check(zero_output, Some(0)),
        Some(expected.as_str()),
    );
    assert!(zero.outcome == CheckOutcomeKind::NoTestsRan);
    assert!(zero.counted_failure.is_none());
    assert!(zero.reason.contains("no tests"));

    let other_output = pass_output.replace("test probe", "test other");
    let other = judge_cargo_test(
        root,
        &other_output,
        &check(&other_output, Some(0)),
        Some(expected.as_str()),
    );
    assert!(other.outcome == CheckOutcomeKind::CouldNotRun);
    assert!(other.counted_failure.is_none());

    let timed_check = ClosingCheckOutput {
        timed_out: true,
        exit_code: None,
        ..check(pass_output, None)
    };
    let timed = judge_cargo_test(root, pass_output, &timed_check, Some(expected.as_str()));
    assert!(timed.outcome == CheckOutcomeKind::CouldNotRun);
    assert!(timed.counted_failure.is_none());

    Ok(())
}

#[test]
fn retained_cargo_identity_accepts_current_and_legacy_forms() {
    let hash = sha256_hex(b"tests/probe.rs\0probe");
    let current = format!("Cargo assertion, test SHA-256 {hash}");
    let legacy = format!("Isolated Cargo assertion, test SHA-256 {hash}");
    assert_eq!(
        super::parse_cargo_test_identity(&current),
        Some(hash.as_str())
    );
    assert_eq!(
        super::parse_cargo_test_identity(&legacy),
        Some(hash.as_str())
    );
    for bad in [
        format!("Other Cargo assertion, test SHA-256 {hash}"),
        format!("Cargo assertion, test SHA-256 {}", &hash[..63]),
        format!("Cargo assertion, test SHA-256 {hash}0"),
        format!("Cargo assertion, test SHA-256 {}", "g".repeat(64)),
        "Cargo assertion, test SHA-256 ".to_owned(),
    ] {
        assert!(super::parse_cargo_test_identity(&bad).is_none());
    }
}

#[test]
fn historical_cargo_identity_requires_matching_proof_pair() -> TestResult {
    let command = "cargo test --test probe";
    let commit = "0123456789abcdef0123456789abcdef01234567";
    let first = anvil_store::ClosingFindingTestView {
        seq: 1,
        review_id: "review-fixture".to_owned(),
        finding_id: "finding-fixture".to_owned(),
        prd_id: anvil_core::PrdId::new("PRD-fixture")?,
        phase: anvil_core::ClosingFindingTestPhase::Confirmation,
        run_number: 1,
        commit_sha: commit.to_owned(),
        command: command.to_owned(),
        outcome: CheckOutcomeKind::CheckFailed,
        exit_code: Some(101),
        test_count: Some(1),
        output_extract: FAILED_OUTPUT.to_owned(),
        duration_ms: 1,
        recorded_by: anvil_core::ActorId::new("tester")?,
        recorded_at: anvil_core::Timestamp::now(),
    };
    let mut second = first.clone();
    second.seq = 2;
    second.run_number = 2;
    let mut runs = [first, second];
    let identity = |rows: &[_]| super::historical_cargo_identity(rows, command, commit);
    assert!(identity(&[]).is_err());
    assert!(identity(&runs[..1]).is_err());
    assert_eq!(identity(&runs)?, None);
    runs[1].commit_sha = commit.to_ascii_uppercase();
    assert_eq!(identity(&runs)?, None);
    let digest = sha256_hex(b"tests/probe.rs\0probe");
    runs[0].output_extract = format!("Cargo assertion, test SHA-256 {digest}");
    assert!(identity(&runs).is_err());
    runs[1].output_extract = format!("Isolated Cargo assertion, test SHA-256 {digest}");
    assert_eq!(identity(&runs)?.as_deref(), Some(digest.as_str()));
    runs[1].commit_sha = commit.to_ascii_uppercase().replacen('A', "B", 1);
    assert!(identity(&runs).is_err());
    runs[1].commit_sha = commit.to_ascii_uppercase();
    assert!(super::historical_cargo_identity(&runs, command, "other").is_err());
    assert!(super::historical_cargo_identity(&runs, "other", commit).is_err());
    runs[1].output_extract = format!("Cargo assertion, test SHA-256 {}", sha256_hex(b"other"));
    assert!(identity(&runs).is_err());
    for row in &mut runs {
        row.output_extract = "Cargo assertion, test SHA-256 truncated".to_owned();
    }
    assert!(identity(&runs).is_err());
    for row in &mut runs {
        row.output_extract = format!("Cargo assertion, test SHA-256 {digest}");
    }
    runs[1].run_number = runs[0].run_number;
    assert!(identity(&runs).is_err());
    runs[1].run_number = 2;
    runs[0].test_count = None;
    assert!(identity(&runs).is_err());
    runs[0].test_count = Some(0);
    assert!(identity(&runs).is_err());
    runs[0].test_count = Some(2);
    runs[1].test_count = Some(2);
    assert_eq!(identity(&runs)?, Some(digest));
    let mut extra = runs[1].clone();
    extra.seq = 3;
    extra.run_number = 3;
    assert!(identity(&[runs[0].clone(), runs[1].clone(), extra]).is_err());
    Ok(())
}

#[test]
fn changed_assertion_source_is_not_credited() -> TestResult {
    let temp = fixture("#[test] fn probe() {\n    assert!(false); }\n")?;
    let root = temp.path();
    assert!(
        super::git_command(root)
            .args(["init", "--quiet"])
            .status()?
            .success()
    );
    let before = super::cargo_source_digests(root);
    let original = judge_cargo_test(root, FAILED_OUTPUT, &check(FAILED_OUTPUT, Some(101)), None);
    assert!(original.counted_failure.is_some());
    assert!(super::cargo_counted_source_consistent(&original, &before));
    fs::write(
        root.join("tests/probe.rs"),
        "#[test] fn probe() {\n    assert!(false);\n    // changed\n}\n",
    )?;
    let changed = judge_cargo_test(root, FAILED_OUTPUT, &check(FAILED_OUTPUT, Some(101)), None);
    assert!(changed.counted_failure.is_some());
    assert!(!super::cargo_counted_source_consistent(&changed, &before));
    let missing = std::collections::BTreeMap::new();
    assert!(!super::cargo_counted_source_consistent(&original, &missing));
    Ok(())
}

#[test]
fn passing_repair_needs_the_same_target_sources() -> TestResult {
    use super::{CargoReplay, cargo_pass_source_consistent, cargo_source_digests};
    use crate::closing::{git_command, resolve_ref_oid};
    use std::collections::BTreeMap;

    let repo = tempfile::tempdir()?;
    let root = repo.path();
    let target = "tests/suite.rs";
    let path = "crates/demo/tests/suite.rs".to_owned();
    fs::create_dir_all(root.join("crates/demo/tests"))?;
    fs::write(root.join("crates/.gitattributes"), "*.rs text eol=crlf\n")?;
    fs::write(root.join(&path), "#[test] fn probe() { assert!(false); }\n")?;
    assert!(git_command(root).args(["init", "-q"]).status()?.success());
    let commit_sources = || -> Result<String, Box<dyn std::error::Error>> {
        assert!(
            git_command(root)
                .args(["add", "--", "crates"])
                .status()?
                .success()
        );
        assert!(
            git_command(root)
                .args([
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.test",
                    "commit",
                    "-qm",
                    "reviewed",
                ])
                .status()?
                .success()
        );
        Ok(resolve_ref_oid(root, "HEAD").ok_or("missing fixture commit")?)
    };
    let commit = commit_sources()?;
    fs::remove_file(root.join(&path))?;
    assert!(
        git_command(root)
            .args(["checkout", "--", &path])
            .status()?
            .success()
    );
    let checked_out = fs::read(root.join(&path))?;
    assert!(checked_out.ends_with(b"\r\n"));
    let blob = git_command(root)
        .args(["show", &format!("{commit}:{path}")])
        .output()?;
    assert!(blob.status.success());
    assert!(!blob.stdout.contains(&b'\r'));
    let scratch = tempfile::tempdir()?;
    let proof = CargoReplay {
        repo_dir: root,
        run_dir: scratch.path(),
        original_commit: &commit,
        identity: "probe",
    };
    let before = cargo_source_digests(root);
    let mut after = before.clone();
    after.insert("tests/other.rs".to_owned(), "unrelated".to_owned());
    assert!(cargo_pass_source_consistent(
        &proof, target, &before, &after
    ));
    assert!(fs::read_dir(scratch.path())?.next().is_none());
    assert!(!cargo_pass_source_consistent(
        &proof,
        target,
        &BTreeMap::new(),
        &after
    ));
    after.insert(target.to_owned(), "extra".to_owned());
    assert!(!cargo_pass_source_consistent(
        &proof, target, &before, &after
    ));
    after.remove(target);
    after.insert(path.clone(), "changed".to_owned());
    assert!(!cargo_pass_source_consistent(
        &proof, target, &before, &after
    ));
    after.remove(&path);
    assert!(!cargo_pass_source_consistent(
        &proof, target, &before, &after
    ));

    // Editing the same named assertion before the run is not a repair.
    fs::write(
        root.join(&path),
        "#[test] fn probe() { assert!(true); }\r\n",
    )?;
    let edited = cargo_source_digests(root);
    assert_ne!(edited, before);
    assert!(!cargo_pass_source_consistent(
        &proof, target, &edited, &edited
    ));

    // A target shared by two packages is ambiguous on the reviewed commit.
    fs::write(root.join(&path), &checked_out)?;
    let other = "crates/other/tests/suite.rs";
    fs::create_dir_all(root.join("crates/other/tests"))?;
    fs::write(root.join(other), &checked_out)?;
    let ambiguous = commit_sources()?;
    let ambiguous_proof = CargoReplay {
        repo_dir: root,
        run_dir: scratch.path(),
        original_commit: &ambiguous,
        identity: "probe",
    };
    // A repair deleting one of the two tests must not inherit credit from the survivor.
    let ambiguous_before = cargo_source_digests(root);
    assert_eq!(ambiguous_before.len(), 2);
    assert!(!cargo_pass_source_consistent(
        &ambiguous_proof,
        target,
        &ambiguous_before,
        &ambiguous_before
    ));
    fs::remove_file(root.join(other))?;
    let survivor = cargo_source_digests(root);
    assert_eq!(survivor, before);
    assert!(!cargo_pass_source_consistent(
        &ambiguous_proof,
        target,
        &ambiguous_before,
        &survivor
    ));
    assert!(!cargo_pass_source_consistent(
        &ambiguous_proof,
        target,
        &survivor,
        &survivor
    ));
    assert!(cargo_pass_source_consistent(
        &ambiguous_proof,
        &path,
        &ambiguous_before,
        &ambiguous_before
    ));
    Ok(())
}
