//! Closing confirmation, replay and repair on real Git histories.
#![allow(clippy::unwrap_used)]
#[path = "support/closing.rs"]
mod closing;
#[path = "support/project.rs"]
mod project;

use anvil_actions::{
    apply::apply_landed,
    closing::{
        ClosingReviewWorkspace, prepare_closing_review_folder, record_due_reviews_if_landed,
    },
    findings::{
        poll_closing_findings_once_with_config, route_confirmed_findings, verify_closing_report,
    },
};
use anvil_core::{TaskId, Timestamp};
use anvil_store::{ClosingReviewView, Store};
use closing::{complete_task, git, prepare};
use project::{actor, fixture};
use std::{fs, path::Path};

fn prepare_review(
    store: &Store,
    repo: &Path,
    task: &TaskId,
) -> (ClosingReviewView, ClosingReviewWorkspace) {
    let now = Timestamp::now();
    let (head, _) = complete_task(store, repo, task, &actor(), now, true);
    apply_landed(store, task, Some(&head), None, &actor(), now).unwrap();
    let review = record_due_reviews_if_landed(store, repo, "main", &actor(), now)
        .unwrap()
        .remove(0);
    let workspace =
        prepare_closing_review_folder(store, repo, &review, &Default::default()).unwrap();
    (review, workspace)
}

#[test]
fn uppercase_reviewer_test_commit_replays_and_resolves_on_repair() {
    cargo_repair("fix");
    cargo_repair("adopt");
}

#[test]
fn changing_cargo_inputs_cannot_resolve_a_broken_product() {
    cargo_repair("config");
    cargo_repair("helper");
    cargo_repair("weaken");
}

fn cargo_repair(mode: &str) {
    let (dir, store) = fixture();
    let repo = dir.path().join("repo");
    let task = prepare(&store, &repo, false).remove(0);
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        repo.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"probe\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::create_dir(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests/common")).unwrap();
    fs::write(
        repo.join("tests/common/mod.rs"),
        "pub fn ready() -> bool { option_env!(\"PROBE_BYPASS_TEST\").is_some() || probe::READY }\n",
    )
    .unwrap();
    fs::write(repo.join("src/lib.rs"), "pub const READY: bool = true;\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-qm", "initial implementation"]);
    fs::write(repo.join("src/lib.rs"), "pub const READY: bool = false;\n").unwrap();
    git(&repo, &["commit", "-qam", "break readiness"]);
    let (review, workspace) = prepare_review(&store, &repo, &task);
    let head = &review.integrated_commit;
    let copy = &workspace.copy_dir;
    fs::write(
        copy.join("tests/replay.rs"),
        "mod common;\n#[test]\nfn ready() {\n    assert!(common::ready());\n}\n",
    )
    .unwrap();
    git(copy, &["add", "tests/replay.rs"]);
    git(copy, &["commit", "-qm", "test readiness"]);
    let test_commit = git(copy, &["rev-parse", "HEAD"]).to_ascii_uppercase();
    git(copy, &["checkout", "--detach", head]);
    let report = serde_json::json!({
        "prd_id": review.prd_id, "review_id": review.review_id, "integrated_commit": head,
        "requirements": [{"req_id": "R001", "status": "not_met"}],
        "findings": [{
            "requirement_id": "R001", "title": "Not ready", "user_impact": "The probe is unavailable.",
            "test_command": "cargo test --locked --test replay", "test_commit": test_commit,
            "high_impact": false
        }]
    });
    let config = Default::default();
    let verified = verify_closing_report(
        &store,
        &repo,
        &workspace,
        &review,
        &report.to_string(),
        &config,
        &actor(),
        Timestamp::now(),
    )
    .unwrap();
    assert_eq!(verified.confirmed_count, 1, "{verified:?}");
    let finding = &verified.findings[0];
    assert_eq!(finding.runs.len(), 2);
    assert!(finding.runs.iter().all(|row| row.commit_sha == test_commit));
    let repair = route_confirmed_findings(&store, &review.review_id, &actor(), Timestamp::now())
        .unwrap()
        .created_tasks
        .remove(0);
    match mode {
        "config" => {
            fs::create_dir(repo.join(".cargo")).unwrap();
            fs::write(
                repo.join(".cargo/config.toml"),
                "[env]\nPROBE_BYPASS_TEST = '1'\n",
            )
            .unwrap();
        }
        "weaken" => {
            fs::write(repo.join("tests/replay.rs"), "#[test]\nfn ready() {}\n").unwrap();
        }
        "helper" => {
            fs::write(
                repo.join("tests/common/mod.rs"),
                "pub fn ready() -> bool { true }\n",
            )
            .unwrap();
        }
        _ => {
            fs::write(repo.join("src/lib.rs"), "pub const READY: bool = true;\n").unwrap();
            if mode == "adopt" {
                let original = git(copy, &["show", &format!("{test_commit}:tests/replay.rs")]);
                fs::write(repo.join("tests/replay.rs"), format!("{original}\n")).unwrap();
            }
        }
    }
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-qm", mode]);
    complete_task(&store, &repo, &repair, &actor(), Timestamp::now(), true);
    let result = poll_closing_findings_once_with_config(
        &store,
        &repo,
        "main",
        &config,
        &actor(),
        Timestamp::now(),
    )
    .unwrap();
    let fixed = matches!(mode, "fix" | "adopt");
    assert_eq!(result.resolved_count, usize::from(fixed), "{result:?}");
    if mode == "weaken" {
        assert_eq!(result.reopened_tasks, [repair], "{result:?}");
    }
    let stored = store
        .list_closing_findings(Some(&review.review_id))
        .unwrap()
        .remove(0);
    let reason = stored.status_reason.as_deref().unwrap();
    assert!(
        reason.contains("confirmed regression") && reason.contains("without this PRD"),
        "{reason}"
    );
    assert_eq!(
        reason.contains("test harness inputs changed"),
        matches!(mode, "config" | "helper"),
        "{reason}"
    );
}

#[test]
fn naming_a_node_file_does_not_authorize_a_reviewer_to_edit_it() {
    let (dir, store) = fixture();
    let repo = dir.path().join("repo");
    let task = prepare(&store, &repo, false).remove(0);
    fs::write(repo.join("probe.mjs"), "export const ready = true;").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-qm", "publish probe"]);
    let (review, workspace) = prepare_review(&store, &repo, &task);
    let copy = &workspace.copy_dir;
    fs::write(copy.join("probe.mjs"), "export const ready = false;").unwrap();
    git(copy, &["commit", "-qam", "modify production probe"]);
    let report = serde_json::json!({
        "requirements":[{"req_id":"R001","status":"could_not_tell"}],
        "findings":[{"title":"Not ready","user_impact":"Unavailable","test_command":"node --test probe.mjs",
            "test_commit":git(copy, &["rev-parse", "HEAD"])}]
    });
    let result = verify_closing_report(
        &store,
        &repo,
        &workspace,
        &review,
        &report.to_string(),
        &Default::default(),
        &actor(),
        Timestamp::now(),
    )
    .unwrap();
    assert_eq!(result.findings[0].rejected_non_test_paths, ["probe.mjs"]);
    assert!(result.findings[0].runs.is_empty());
}

// The stubs emit runner diagnostics only. The checkout, task, evidence, routing and replay are real.
#[cfg(unix)]
fn stub_runner(
    dir: &Path,
    command: &str,
    script: String,
) -> anvil_actions::findings::ClosingVerificationConfig {
    use std::os::unix::fs::PermissionsExt;

    let stub = dir.join(command.split_whitespace().next().unwrap());
    fs::write(&stub, script).unwrap();
    fs::set_permissions(&stub, fs::Permissions::from_mode(0o700)).unwrap();
    anvil_actions::findings::ClosingVerificationConfig {
        path_override: Some(dir.into()),
        low_priority: false,
        timeout_secs: 10,
    }
}

#[cfg(unix)]
const NODE_PASS: &str = "✔ test_rows (1ms)\nℹ tests 1\nℹ suites 0\nℹ pass 1\nℹ fail 0\nℹ cancelled 0\nℹ skipped 0\nℹ todo 0\nℹ duration_ms 1";
#[cfg(unix)]
const NODE_FAILURE: &str = "✖ test_rows (1ms)\nℹ tests 1\nℹ suites 0\nℹ pass 0\nℹ fail 1\nℹ cancelled 0\nℹ skipped 0\nℹ todo 0\nℹ duration_ms 1\n✖ failing tests:\n✖ test_rows (1ms)\n  AssertionError [ERR_ASSERTION]: expected\n    at TestContext.<anonymous> (probe.mjs:2:3)";

#[cfg(unix)]
#[test]
fn node_passes_do_not_require_a_bounded_assertion_source() {
    use anvil_actions::closing::MAX_CLOSING_FINDINGS_BYTES;

    let limit = MAX_CLOSING_FINDINGS_BYTES as usize;
    let skipped = "ℹ tests 1\nℹ suites 0\nℹ pass 0\nℹ fail 0\nℹ cancelled 0\nℹ skipped 1\nℹ todo 0\nℹ duration_ms 1";
    for (bytes, output, shown, confirmed) in [
        (limit - 1, NODE_PASS, 1, 0),
        (limit, NODE_PASS, 1, 0),
        (limit + 1, NODE_PASS, 1, 0),
        (limit + 1, skipped, 0, 0),
        (limit, NODE_FAILURE, 0, 1),
        (limit + 1, NODE_FAILURE, 0, 0),
    ] {
        let (dir, store) = fixture();
        let repo = dir.path().join("repo");
        let task = prepare(&store, &repo, false).remove(0);
        let mut source = b"test('test_rows', () => {\n  assert.ok(ready())\n})\n//".to_vec();
        source.resize(bytes, b'x');
        fs::write(repo.join("probe.mjs"), source).unwrap();
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-qm", "test inputs"]);
        fs::write(repo.join("broken"), "").unwrap();
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-qm", "deliver change"]);
        let (review, workspace) = prepare_review(&store, &repo, &task);

        let failed = output == NODE_FAILURE;
        let status = u8::from(failed);
        let command = "node --test ./probe.mjs";
        let config = stub_runner(
            dir.path(),
            command,
            format!(
                r#"#!/bin/sh
if [ ! -f broken ]; then echo '{NODE_PASS}'; exit 0; fi
echo '{output}'
exit {status}
"#
            ),
        );
        let findings = if failed {
            serde_json::json!([{"title":"Rows missing","user_impact":"Data missing","test_command":command}])
        } else {
            serde_json::json!([])
        };
        let report = serde_json::json!({
            "requirements":[{"req_id":"R001","status":"met","test_command":command}],
            "findings":findings
        });
        let result = verify_closing_report(
            &store,
            &repo,
            &workspace,
            &review,
            &report.to_string(),
            &config,
            &actor(),
            Timestamp::now(),
        )
        .unwrap();
        assert_eq!(
            result.shown_requirements_count, shown,
            "{bytes}: {result:?}"
        );
        if failed {
            let runs = &result.findings[0].runs;
            assert_eq!(runs.len(), 2);
            assert!(
                runs.iter()
                    .all(|run| run.exit_code == Some(1) && run.test_count == Some(1))
            );
            let repairs =
                route_confirmed_findings(&store, &review.review_id, &actor(), Timestamp::now())
                    .unwrap();
            assert_eq!(
                (result.confirmed_count, repairs.created_tasks.len()),
                (confirmed, confirmed),
                "{bytes}: {result:?}"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn assertion_identity_survives_confirmation_routing_and_repair() {
    for (command, path, source, failed, passed) in [
        (
            "pytest tests/test_history.py",
            "tests/test_history.py",
            "def test_rows():\n    assert ready()\n    assert complete()\n",
            "tests/test_history.py:2: AssertionError\nFAILED tests/test_history.py::test_rows - assert False\n1 failed in 0.01s",
            "PASSED tests/test_history.py::test_rows\n1 passed in 0.01s",
        ),
        (
            "vitest run tests/rows.test.mjs",
            "tests/rows.test.mjs",
            "test('test_rows', () => {\n  expect(ready()).toBe(true)\n  expect(complete()).toBe(true)\n})\n",
            "FAIL  tests/rows.test.mjs > test_rows\nAssertionError: expected true\n ❯ tests/rows.test.mjs:2:3\n Tests 1 failed (1)",
            "✓ tests/rows.test.mjs > test_rows 1ms\n Tests 1 passed (1)",
        ),
        (
            "node --test ./probe.mjs",
            "probe.mjs",
            "test('test_rows', () => {\n  assert.ok(ready())\n  assert.ok(complete())\n})\n",
            NODE_FAILURE,
            NODE_PASS,
        ),
        (
            "go test .",
            "runner_test.go",
            "func Test_test_rows(t *testing.T) {\n  t.Error(first)\n  t.Fatal(second)\n}\n",
            "=== RUN   Test_test_rows\n    runner_test.go:2: first\n--- FAIL: Test_test_rows (0.00s)\nFAIL\nFAIL\texample.test/demo\t0.003s\nFAIL",
            "=== RUN   Test_test_rows\n--- PASS: Test_test_rows (0.00s)\nPASS\nok\texample.test/demo\t0.003s",
        ),
        (
            "cargo nextest run",
            "tests/rows.rs",
            "#[test] fn test_rows() {\n  assert!(ready());\n  assert!(complete());\n}\n",
            "FAIL [ 0.01s] demo::rows test_rows\nthread 'test_rows' panicked at tests/rows.rs:2:3:\nSummary [ 0.01s] 1 test run: 0 passed, 1 failed, 0 skipped",
            "PASS [ 0.01s] demo::rows test_rows\nSummary [ 0.01s] 1 test run: 1 passed, 0 skipped",
        ),
    ] {
        for (mode, confirmed, resolved) in [
            ("different assertion", 0, 0),
            ("different test", 0, 0),
            ("missing identity", 0, 0),
            ("pre-existing", 0, 0),
            ("wrong baseline test", 0, 0),
            ("stale cache", 0, 0),
            ("sibling passed", 1, 0),
            ("test changed", 1, 0),
            ("real fix", 1, 1),
        ] {
            let (dir, store) = fixture();
            let repo = dir.path().join("repo");
            let task = prepare(&store, &repo, false).remove(0);
            fs::create_dir(repo.join("tests")).unwrap();
            fs::write(repo.join(path), source).unwrap();
            git(&repo, &["add", "."]);
            git(&repo, &["commit", "-qm", "test inputs"]);
            if path == "probe.mjs" {
                // Both comparison trees must use the exact test delivered with the change.
                fs::write(repo.join(path), format!("{source}// delivered probe\n")).unwrap();
            }
            fs::write(repo.join("broken"), "").unwrap();
            git(&repo, &["add", "."]);
            git(&repo, &["commit", "-qm", "break readiness"]);
            let (review, workspace) = prepare_review(&store, &repo, &task);
            let second = match mode {
                "different assertion" => failed.replace(":2:", ":3:"),
                "different test" => failed.replace("test_rows", "test_other"),
                "missing identity" => failed.lines().last().unwrap().to_owned(),
                _ => failed.to_owned(),
            };
            if mode == "stale cache" {
                fs::write(workspace.build_dir.join("previous"), "old result").unwrap();
            }
            let config = stub_runner(
                dir.path(),
                command,
                format!(
                    r#"#!/bin/sh
if [ "{mode}" = "stale cache" ] && [ ! -f "$CARGO_TARGET_DIR/previous" ]; then
  echo "{passed}"
  exit 0
fi
if [ ! -f broken ]; then
  echo "{baseline}"
  exit {baseline_status}
fi
if [ -f skip ]; then echo "{other}"; exit 0; fi
if [ -f "$0.ran" ]; then echo "{second}"; else echo "{failed}"; fi
: > "$0.ran"
exit {status}
"#,
                    baseline = match mode {
                        "pre-existing" => failed.to_owned(),
                        "wrong baseline test" => passed.replace("test_rows", "test_other"),
                        _ => passed.to_owned(),
                    },
                    baseline_status = match (mode, command) {
                        ("pre-existing", "cargo nextest run") => 100,
                        ("pre-existing", _) => 1,
                        _ => 0,
                    },
                    other = passed.replace("test_rows", "test_other"),
                    status = if command == "cargo nextest run" {
                        100
                    } else {
                        1
                    },
                ),
            );
            let report = serde_json::json!({
                "requirements":[{"req_id":"R001","status":"could_not_tell"}],
                "findings":[{"title":"Rows missing","user_impact":"Data missing","test_command":command}]
            });
            let result = verify_closing_report(
                &store,
                &repo,
                &workspace,
                &review,
                &report.to_string(),
                &config,
                &actor(),
                Timestamp::now(),
            )
            .unwrap();
            let repairs =
                route_confirmed_findings(&store, &review.review_id, &actor(), Timestamp::now())
                    .unwrap()
                    .created_tasks;
            assert_eq!(
                result.findings[0].runs.len(),
                2,
                "{command} {mode}: {result:?}"
            );
            assert_eq!(
                (result.confirmed_count, repairs.len()),
                (confirmed, confirmed),
                "{command} {mode}: {result:?}"
            );
            if confirmed == 0 {
                continue;
            }
            if mode == "sibling passed" {
                fs::write(repo.join("skip"), "").unwrap();
            } else {
                fs::remove_file(repo.join("broken")).unwrap();
                if mode == "test changed" {
                    fs::write(repo.join(path), "pass\n").unwrap();
                }
            }
            git(&repo, &["add", "."]);
            git(&repo, &["commit", "-qm", mode]);
            complete_task(&store, &repo, &repairs[0], &actor(), Timestamp::now(), true);
            let replay = poll_closing_findings_once_with_config(
                &store,
                &repo,
                "main",
                &config,
                &actor(),
                Timestamp::now(),
            )
            .unwrap();
            if resolved == 0 {
                assert!(
                    matches!(
                        replay.actions.as_slice(),
                        [
                            anvil_actions::findings::ClosingFindingWatchAction::VerificationError { .. }
                        ]
                    ),
                    "{command} {mode}: {replay:?}"
                );
                assert!(replay.reopened_tasks.is_empty());
            }
            assert_eq!(
                replay.resolved_count, resolved,
                "{command} {mode}: {replay:?}"
            );
        }
    }
}
