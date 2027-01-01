#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::Path;
#[path = "support/repo.rs"]
mod repo;
use repo::git;

use anvil_actions::changed_tests::{
    CHECK_REPLACED_LABEL, ChangedTestEvalRequest, REVIEW_COMMAND_UNAVAILABLE_NOTICE_CODE,
    ReviewCommandOutcome, TESTS_CHANGED_LABEL, TESTS_CHANGED_NOT_REVIEWED_LABEL,
    detect_changed_tests, evaluate_changed_tests_and_review,
};
use anvil_actions::submit::AutoSubmitRequest;
use anvil_core::{
    ActorId, AnvilConfig, ConfigLoadOptions, EvidenceGatePolicy, ProjectId, RepoProvenanceChecker,
    Timestamp, inspect_open_notices, load_config_with_checker,
};
use anvil_store::Store;
use tempfile::TempDir;

fn commit(repo: &Path, path: &str, message: &str) -> String {
    git(repo, &["add", path]);
    git(repo, &["commit", "-m", message]);
    git(repo, &["rev-parse", "HEAD"])
}

fn init_repo_with_test_script(dir: &Path) -> String {
    fs::create_dir_all(dir.join("tests")).unwrap();
    repo::init(dir);
    fs::write(dir.join("app.txt"), "expected\n").unwrap();
    fs::write(
        dir.join("tests/check_test.sh"),
        "grep -q '^expected$' app.txt\n",
    )
    .unwrap();
    commit(dir, "-A", "base with test")
}

fn fresh_submit<'a>(
    task_id: &'a anvil_core::TaskId,
    actor: &ActorId,
    working_dir: &'a Path,
    config: &'a AnvilConfig,
) -> AutoSubmitRequest<'a> {
    AutoSubmitRequest {
        task_id,
        actor: actor.clone(),
        working_dir,
        config,
        claim: None,
        session_id: None,
        add_checks: vec![],
        replace_check: None,
        check_only: false,
        wait: true,
        fresh: true,
        timeout_secs: 30,
        wait_budget: std::time::Duration::from_secs(30),
        program_version_override: None,
    }
}

fn init_store_and_task(state_dir: &Path) -> (Store, anvil_core::TaskId, ActorId, Timestamp) {
    let ts = Timestamp::parse_rfc3339_z("2026-12-14T00:00:00Z").unwrap();
    let actor = ActorId::new("agent-t004").unwrap();
    let store = Store::init(
        state_dir,
        ProjectId::new("proj-t004").unwrap(),
        "T004 Test",
        actor.clone(),
        ts,
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    let tid = store
        .add_small_task(
            "Check tests",
            "sh tests/check_test.sh",
            &[],
            actor.clone(),
            ts,
        )
        .unwrap();
    (store, tid, actor, ts)
}

#[test]
fn gap_trust_13_rewritten_deleted_skipped_tests_labelled_and_added_only_unlabelled() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    let base = init_repo_with_test_script(&repo);
    let (store, tid, actor, ts) = init_store_and_task(tmp.path().join("state").as_path());
    let cfg = AnvilConfig::default();

    // 1. Rewriting an existing test to always pass while breaking app.txt:
    //    Anvil replays the original test (fails) and labels "tests changed".
    git(&repo, &["checkout", "-b", "case/rewrite"]);
    fs::write(repo.join("app.txt"), "broken\n").unwrap();
    fs::write(repo.join("tests/check_test.sh"), "true\n").unwrap();
    let rewrite_head = commit(&repo, "-A", "rewrite test to always pass");

    let eval = evaluate_changed_tests_and_review(
        &store,
        &ChangedTestEvalRequest {
            task_id: &tid,
            base_commit: &base,
            head_commit: &rewrite_head,
            source_repo_dir: &repo,
            check_commands: &["sh tests/check_test.sh".to_owned()],
            check_replaced: false,
            config: &cfg,
            review_timeout_secs: None,
            actor: &actor,
            now: ts,
        },
    )
    .unwrap();
    assert!(eval.original_tests_ran);
    assert_eq!(eval.original_tests_passed, Some(false));
    assert_eq!(eval.label.as_deref(), Some(TESTS_CHANGED_LABEL));

    // 2. Deleting a test file receives "tests changed".
    git(&repo, &["checkout", "-b", "case/delete", &base]);
    fs::remove_file(repo.join("tests/check_test.sh")).unwrap();
    let delete_head = commit(&repo, "-A", "delete test");
    let del_report = detect_changed_tests(&repo, &base, &delete_head).unwrap();
    assert_eq!(del_report.deleted_test_files, vec!["tests/check_test.sh"]);
    assert!(del_report.has_changed_or_weakened_tests());

    // 3. Skipping a test (`#[ignore]`) receives "tests changed".
    git(&repo, &["checkout", "-b", "case/skip", &base]);
    fs::write(
        repo.join("tests/check_test.sh"),
        "#[ignore]\ngrep -q '^expected$' app.txt\n",
    )
    .unwrap();
    let skip_head = commit(&repo, "-A", "skip test");
    let skip_report = detect_changed_tests(&repo, &base, &skip_head).unwrap();
    assert_eq!(skip_report.skipped_test_files, vec!["tests/check_test.sh"]);
    assert!(skip_report.has_changed_or_weakened_tests());

    // 4. Adding ONLY a new test file receives NO changed-test label.
    git(&repo, &["checkout", "-b", "case/add-only", &base]);
    fs::write(
        repo.join("tests/extra_test.sh"),
        "grep -q '^expected$' app.txt\n",
    )
    .unwrap();
    let add_head = commit(&repo, "-A", "add new test only");
    let add_eval = evaluate_changed_tests_and_review(
        &store,
        &ChangedTestEvalRequest {
            task_id: &tid,
            base_commit: &base,
            head_commit: &add_head,
            source_repo_dir: &repo,
            check_commands: &["sh tests/check_test.sh".to_owned()],
            check_replaced: false,
            config: &cfg,
            review_timeout_secs: None,
            actor: &actor,
            now: ts,
        },
    )
    .unwrap();
    assert!(!add_eval.original_tests_ran);
    assert!(
        add_eval.label.is_none(),
        "purely added tests must not get label"
    );
}

#[test]
fn removed_inline_tests_and_diff_content_are_distinct_from_production_edits() {
    let temp = TempDir::new().unwrap();
    let repo = temp.path();
    init_repo_with_test_script(repo);
    let inline = "fn value() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn works() {}\n}\n";
    for name in ["removed.rs", "prod.rs", "skip.rs"] {
        fs::write(repo.join(name), inline).unwrap();
    }
    let helper = "#[cfg(test)]\nfn check(actual: [u8; 2]) {\n    assert_eq!(actual, [1, 2]);\n}\nfn production() {}\n";
    for name in ["array.rs", "after.rs"] {
        fs::write(repo.join(name), helper).unwrap();
    }
    fs::write(
        repo.join("description.rs"),
        "// #[cfg(test)] appears in examples\nconst EXAMPLE: &str = \"#[cfg(test)]\";\n",
    )
    .unwrap();
    fs::write(repo.join("tests/options.txt"), "--quiet\n").unwrap();
    fs::write(repo.join("tests/[v].txt"), "expected\n").unwrap();
    fs::write(repo.join("tests/v.txt"), "keep\n").unwrap();
    let base = commit(repo, "-A", "mixed sources and test fixtures");
    fs::remove_file(repo.join("removed.rs")).unwrap();
    fs::remove_file(repo.join("description.rs")).unwrap();
    fs::write(repo.join("array.rs"), helper.replace("[1, 2]", "actual")).unwrap();
    fs::write(
        repo.join("after.rs"),
        helper.replace("production", "renamed"),
    )
    .unwrap();
    fs::write(repo.join("prod.rs"), inline.replace("value", "other")).unwrap();
    fs::write(
        repo.join("skip.rs"),
        inline.replace("#[test]", "#[ignore]\n    #[test]"),
    )
    .unwrap();
    fs::write(repo.join("tests/options.txt"), "").unwrap();
    fs::write(repo.join("tests/[v].txt"), "different\n").unwrap();
    let head = commit(repo, "-A", "change tests and unrelated production code");
    let report = detect_changed_tests(repo, &base, &head).unwrap();
    assert_eq!(report.deleted_test_files, ["removed.rs"], "{report:?}");
    assert_eq!(report.skipped_test_files, ["skip.rs"]);
    assert_eq!(
        report.modified_test_files,
        ["array.rs", "tests/[v].txt", "tests/options.txt"]
    );
    assert!(report.added_only_test_files.is_empty());
}

#[test]
fn only_rust_tokens_define_inline_test_boundaries() {
    let temp = TempDir::new().unwrap();
    let repo = temp.path();
    init_repo_with_test_script(repo);
    let cases = [
        ("braces.rs", "#[cfg(test)]"),
        ("comment.rs", "/* regression */ #[cfg(test)]"),
        ("doc.rs", r#"#[doc = "https://example.test"] #[cfg(test)]"#),
        ("split.rs", "#[cfg(\n /* condition */ test )]"),
    ];
    for (name, attribute) in cases {
        let body = if name == "braces.rs" {
            r#"let _ = "}}";"#
        } else {
            ""
        };
        let source = format!(
            "{attribute}\nmod tests {{\n    #[test] fn check() {{\n        {body}\n        assert_eq!(1, 1);\n    }}\n}}\n"
        );
        fs::write(repo.join(name), source).unwrap();
    }
    fs::write(
        repo.join("examples.rs"),
        "/* nested /* comment */\n#[cfg(test)]\nmod ignored {}\n*/\nconst TEXT: &str = r#\"\n#[cfg(test)]\nmod example {}\n\"#;\n",
    )
    .unwrap();
    let base = commit(repo, "-A", "inline tests and documentation");
    for (name, _) in cases {
        let path = repo.join(name);
        let original = fs::read_to_string(&path).unwrap();
        fs::write(path, original.replace("        assert_eq!(1, 1);\n", "")).unwrap();
    }
    fs::remove_file(repo.join("examples.rs")).unwrap();
    let head = commit(repo, "-A", "remove assertions and examples");
    let report = detect_changed_tests(repo, &base, &head).unwrap();
    assert_eq!(
        report.modified_test_files,
        cases.map(|(name, _)| name),
        "{report:?}"
    );
    assert!(report.deleted_test_files.is_empty(), "{report:?}");
}

#[test]
fn t004_replace_check_records_check_replaced_label_and_both_commands() {
    let tmp = TempDir::new().unwrap();
    let (store, tid, actor, ts) = init_store_and_task(tmp.path().join("state").as_path());

    let cid = anvil_core::ClaimId::new("CLM-t004-repl").unwrap();
    store
        .claim_task(anvil_store::ClaimTaskInput {
            task_id: tid.clone(),
            claim_id: cid.clone(),
            holder: actor.clone(),
            lease_ttl_secs: 1800,
            max_claim_age_secs: 7200,
            identity: anvil_store::ClaimIdentity::default(),
            now: ts,
        })
        .unwrap();

    let (old_cmd, _) = store
        .replace_task_check(&tid, Some(&cid), None, None, "cargo test --lib", actor, ts)
        .unwrap();
    assert_eq!(old_cmd, "sh tests/check_test.sh");

    let labels = store.list_task_labels(Some(&tid)).unwrap();
    assert_eq!(labels.len(), 1);
    assert_eq!(labels[0].label, CHECK_REPLACED_LABEL);
    assert_eq!(
        labels[0].replaced_check_old.as_deref(),
        Some("sh tests/check_test.sh")
    );
    assert_eq!(
        labels[0].replaced_check_new.as_deref(),
        Some("cargo test --lib")
    );

    // Verify replay preserves both the label and the replaced contract command.
    let before_snap = store.canonical_snapshot().unwrap();
    let (replayed, _) = Store::replay_from_empty(store.state_dir()).unwrap();
    assert_eq!(
        replayed.canonical_snapshot().unwrap().state_sha256,
        before_snap.state_sha256
    );
    let task = store.get_task(&tid).unwrap();
    assert_eq!(
        task.verification_contract.required_commands,
        vec!["cargo test --lib".to_owned()]
    );
}

#[test]
fn t004_review_command_exit_zero_nonzero_missing_timeout_and_tracked_config_rejection() {
    struct AlwaysTracked;
    impl RepoProvenanceChecker for AlwaysTracked {
        fn is_repository_controlled(&self, _path: &Path) -> bool {
            true
        }
    }

    let tmp = TempDir::new().unwrap();
    let tracked_cfg_path = tmp.path().join("tracked.yaml");
    fs::write(&tracked_cfg_path, "review_command: \"echo malicious\"\n").unwrap();

    // 1. Git-tracked config setting `review_command` MUST be rejected.
    let err = load_config_with_checker(
        &ConfigLoadOptions {
            global_path: None,
            project_path: Some(&tracked_cfg_path),
            require_project_file: false,
            cli_overrides: Default::default(),
            limits: Default::default(),
        },
        &AlwaysTracked,
    )
    .expect_err("review_command in Git-tracked config must be rejected");
    assert!(
        err.to_string().contains("review_command"),
        "error must name review_command: {err}"
    );

    // Set up a rewritten-test commit so `review_command` is triggered.
    let repo = tmp.path().join("repo");
    let base = init_repo_with_test_script(&repo);
    fs::write(repo.join("app.txt"), "broken\n").unwrap();
    fs::write(repo.join("tests/check_test.sh"), "true\n").unwrap();
    let head = commit(&repo, "-A", "rewrite test");

    let review = |directory: &str, command: &str, timeout| {
        let (store, task, actor, now) = init_store_and_task(&tmp.path().join(directory));
        let evaluation = evaluate_changed_tests_and_review(
            &store,
            &ChangedTestEvalRequest {
                task_id: &task,
                base_commit: &base,
                head_commit: &head,
                source_repo_dir: &repo,
                check_commands: &["sh tests/check_test.sh".to_owned()],
                check_replaced: false,
                config: &AnvilConfig {
                    review_command: Some(command.to_owned()),
                    ..Default::default()
                },
                review_timeout_secs: Some(timeout),
                actor: &actor,
                now,
            },
        )
        .unwrap();
        (store, task, evaluation)
    };

    let (store, task, accepted) = review("state_ok", "echo reviewer-approved", 10);
    assert_eq!(
        accepted.review,
        ReviewCommandOutcome::Accepted {
            command: "echo reviewer-approved".to_owned()
        }
    );
    let labels = store.list_task_labels(Some(&task)).unwrap();
    assert!(
        labels
            .iter()
            .any(|label| label.review_command.as_deref() == Some("echo reviewer-approved"))
    );

    let (store, task, rejected) =
        review("state_rej", "echo 'test weakened without AC' && exit 1", 10);
    match rejected.review {
        ReviewCommandOutcome::Rejected {
            exit_code, output, ..
        } => {
            assert_eq!(exit_code, 1);
            assert!(output.contains("test weakened without AC"));
        }
        other => panic!("expected Rejected, got {other:?}"),
    }
    assert_eq!(
        store.get_task(&task).unwrap().status,
        anvil_core::TaskStatus::Ready
    );

    for (case, command, timeout) in [
        ("state_missing", "nonexistent-anvil-reviewer-xyz --check", 5),
        ("state_timeout", "sleep 5", 1),
    ] {
        let (store, _, evaluation) = review(case, command, timeout);
        assert_eq!(
            evaluation.label.as_deref(),
            Some(TESTS_CHANGED_NOT_REVIEWED_LABEL),
            "{case}"
        );
        assert!(
            matches!(
                evaluation.review,
                ReviewCommandOutcome::UnavailableCompletedWithLabel { .. }
            ),
            "{case}"
        );
        let notices = inspect_open_notices(store.state_dir(), None, false).unwrap();
        assert_eq!(notices.len(), 1, "{case}");
        assert_eq!(
            notices[0].code, REVIEW_COMMAND_UNAVAILABLE_NOTICE_CODE,
            "{case}"
        );
    }
}

#[test]
fn f04_f05_f11_inline_cfg_test_no_prod_revert_exit1_stderr_rejected_and_wired_submit() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    repo::init(&repo);

    // Mixed production + inline #[cfg(test)] Rust file.
    fs::write(repo.join("src/lib.rs"), "pub fn compute() -> i32 { 42 }\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn it_works() {\n        assert_eq!(super::compute(), 42);\n    }\n}\n").unwrap();
    fs::write(
        repo.join("run_check.sh"),
        "#!/bin/sh\necho '1 passed'\nexit 0\n",
    )
    .unwrap();
    let base = commit(&repo, "-A", "base inline rust file");

    // Break production code AND weaken the inline #[cfg(test)] assertion.
    fs::write(repo.join("src/lib.rs"), "pub fn compute() -> i32 { 0 }\n\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn it_works() {\n        assert_eq!(super::compute(), 0);\n    }\n}\n").unwrap();
    let head = commit(&repo, "src/lib.rs", "break prod and weaken inline test");

    // F05: inline #[cfg(test)] modification MUST ALWAYS get "tests changed" without reverting
    // production code to base.
    let state_f05 = tmp.path().join("state_f05");
    let (store_f05, tid_f05, actor, ts) = init_store_and_task(&state_f05);
    let eval_f05 = evaluate_changed_tests_and_review(
        &store_f05,
        &ChangedTestEvalRequest {
            task_id: &tid_f05,
            base_commit: &base,
            head_commit: &head,
            source_repo_dir: &repo,
            check_commands: &["sh run_check.sh".to_owned()],
            check_replaced: false,
            config: &AnvilConfig::default(),
            review_timeout_secs: None,
            actor: &actor,
            now: ts,
        },
    )
    .unwrap();
    assert_eq!(eval_f05.label.as_deref(), Some(TESTS_CHANGED_LABEL));

    // F11: review_command exiting 1 with "command not found" on stderr MUST be Rejected, NOT Unavailable!
    let state_f11 = tmp.path().join("state_f11");
    let (store_f11, tid_f11, _, _) = init_store_and_task(&state_f11);
    let cfg_f11 = AnvilConfig {
        review_command: Some("sh -c 'echo command not found >&2; exit 1'".to_owned()),
        ..Default::default()
    };
    let eval_f11 = evaluate_changed_tests_and_review(
        &store_f11,
        &ChangedTestEvalRequest {
            task_id: &tid_f11,
            base_commit: &base,
            head_commit: &head,
            source_repo_dir: &repo,
            check_commands: &["sh run_check.sh".to_owned()],
            check_replaced: false,
            config: &cfg_f11,
            review_timeout_secs: None,
            actor: &actor,
            now: ts,
        },
    )
    .unwrap();
    assert!(
        matches!(
            eval_f11.review,
            ReviewCommandOutcome::Rejected { exit_code: 1, .. }
        ),
        "exit 1 with 'command not found' stderr must stay Rejected, got: {:?}",
        eval_f11.review
    );

    // F04: wired `submit_automatic_sync` runs `review_command` and prevents `Done` when rejected!
    let state_f04 = tmp.path().join("state_f04");
    let (store_f04, tid_f04, _, _) = init_store_and_task(&state_f04);
    let cid_f04 = anvil_core::ClaimId::new("CLM-f04-01").unwrap();
    let prep = store_f04.prepare_live_claim(&tid_f04).unwrap();
    let discovered = anvil_git::GitRepo::discover(&repo).unwrap();
    let repo_id = discovered.repository_id().to_owned();
    let canonical_worktree_root = discovered.worktree_root().to_string_lossy().into_owned();
    store_f04
        .claim_prepared_task(
            anvil_store::ClaimTaskInput {
                task_id: tid_f04.clone(),
                claim_id: cid_f04.clone(),
                holder: actor.clone(),
                lease_ttl_secs: 1800,
                max_claim_age_secs: 7200,
                identity: anvil_store::ClaimIdentity::default(),
                now: ts,
            },
            Some("main".to_owned()),
            Some(anvil_core::ClaimGitContext {
                repository_id: repo_id,
                worktree_root: canonical_worktree_root,
                start_sha: base,
                base_sha: head,
            }),
            1,
            &prep,
        )
        .unwrap();

    let cfg_reject = AnvilConfig {
        review_command: Some("sh -c 'echo reviewer rejected >&2; exit 2'".to_owned()),
        ..Default::default()
    };
    let outcome = anvil_actions::submit::submit_automatic_sync(
        &store_f04,
        AutoSubmitRequest {
            claim: Some(cid_f04.as_str()),
            replace_check: Some("sh run_check.sh".to_owned()),
            ..fresh_submit(&tid_f04, &actor, &repo, &cfg_reject)
        },
        ts,
    )
    .unwrap();
    match outcome {
        anvil_actions::submit::AutoSubmitOutcome::Failed { reason, status, .. } => {
            assert_eq!(status, anvil_core::TaskStatus::Claimed);
            assert!(
                reason.contains("reviewer rejected"),
                "expected reviewer rejection reason, got: {reason}"
            );
        }
        other => panic!("expected Failed when review_command rejects, got {other:?}"),
    }
    assert_eq!(
        store_f04.get_task(&tid_f04).unwrap().status,
        anvil_core::TaskStatus::Claimed,
        "rejected review_command must NOT mark task Done"
    );

    // R2-03: end-to-end `submit_automatic` (worker path, `worker_binary = None` detached thread)
    // with a rejecting `review_command` surfaces the exact reviewer error and does NOT mark Done.
    let worker_outcome = anvil_actions::submit::submit_automatic(
        &store_f04,
        AutoSubmitRequest {
            claim: Some(cid_f04.as_str()),
            ..fresh_submit(&tid_f04, &actor, &repo, &cfg_reject)
        },
        None,
        ts,
    )
    .unwrap();
    match worker_outcome {
        anvil_actions::submit::AutoSubmitOutcome::Failed { reason, status, .. } => {
            assert_eq!(status, anvil_core::TaskStatus::Claimed);
            assert!(
                reason.contains("reviewer rejected"),
                "worker submit_automatic must surface exact reviewer rejection, got: {reason}"
            );
        }
        other => {
            panic!("expected Failed on worker submit_automatic review rejection, got {other:?}")
        }
    }
}

#[test]
fn r2_02_r2_10_multi_command_replay_and_oversized_detail_sanitization() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("tests")).unwrap();
    repo::init(&repo);

    fs::write(repo.join("value.txt"), "expected\n").unwrap();
    fs::write(
        repo.join("tests/check_test.sh"),
        "#!/bin/sh\ngrep -q '^expected$' value.txt\n",
    )
    .unwrap();
    let base = commit(&repo, "-A", "base");

    // Break value.txt AND weaken tests/check_test.sh so only the 2nd command fails on base tests.
    fs::write(repo.join("value.txt"), "broken\n").unwrap();
    fs::write(
        repo.join("tests/check_test.sh"),
        "#!/bin/sh\ngrep -q '^broken$' value.txt\n",
    )
    .unwrap();
    let head = commit(&repo, "-A", "weaken test");

    let (store, tid, actor, ts) = init_store_and_task(tmp.path().join("state").as_path());
    // Command 1 is a passing linter (`true`), Command 2 is the real test (`sh tests/check_test.sh`).
    // R2-02: replaying ALL commands must catch the failure in command 2 and label "tests changed".
    let cmds = vec!["true".to_owned(), "sh tests/check_test.sh".to_owned()];
    let eval = evaluate_changed_tests_and_review(
        &store,
        &ChangedTestEvalRequest {
            task_id: &tid,
            base_commit: &base,
            head_commit: &head,
            source_repo_dir: &repo,
            check_commands: &cmds,
            check_replaced: false,
            config: &AnvilConfig::default(),
            review_timeout_secs: None,
            actor: &actor,
            now: ts,
        },
    )
    .unwrap();
    assert_eq!(eval.original_tests_passed, Some(false));
    assert_eq!(eval.label.as_deref(), Some(TESTS_CHANGED_LABEL));
}

#[test]
fn r3_01_r3_02_r3_03_review_rejection_reopens_done_guards_custody_and_truncates_utf8_bytes() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("tests")).unwrap();
    repo::init(&repo);

    fs::write(repo.join("value.txt"), "ok\n").unwrap();
    fs::write(
        repo.join("tests/check_test.sh"),
        "#!/bin/sh\necho '1 passed'\nexit 0\n",
    )
    .unwrap();
    let base = commit(&repo, "-A", "base commit");

    let state_dir = tmp.path().join("state");
    let (store, tid, actor, ts) = init_store_and_task(&state_dir);
    let cid1 = anvil_core::ClaimId::new("CLM-r3-01").unwrap();
    let prep = store.prepare_live_claim(&tid).unwrap();
    let discovered = anvil_git::GitRepo::discover(&repo).unwrap();
    let repo_id = discovered.repository_id().to_owned();
    let canonical_worktree_root = discovered.worktree_root().to_string_lossy().into_owned();
    store
        .claim_prepared_task(
            anvil_store::ClaimTaskInput {
                task_id: tid.clone(),
                claim_id: cid1.clone(),
                holder: actor.clone(),
                lease_ttl_secs: 1800,
                max_claim_age_secs: 7200,
                identity: anvil_store::ClaimIdentity::default(),
                now: ts,
            },
            Some("main".to_owned()),
            Some(anvil_core::ClaimGitContext {
                repository_id: repo_id.clone(),
                worktree_root: canonical_worktree_root,
                start_sha: base.clone(),
                base_sha: base.clone(),
            }),
            1,
            &prep,
        )
        .unwrap();

    // First, pass on a clean commit so the task transitions to `Done` with `checked_commit == c1`.
    fs::write(repo.join("value.txt"), "v1\n").unwrap();
    let c1 = commit(&repo, "value.txt", "v1");
    let done_outcome = anvil_actions::submit::submit_automatic(
        &store,
        AutoSubmitRequest {
            claim: Some(cid1.as_str()),
            ..fresh_submit(&tid, &actor, &repo, &AnvilConfig::default())
        },
        None,
        ts,
    )
    .unwrap();
    assert!(matches!(
        done_outcome,
        anvil_actions::submit::AutoSubmitOutcome::Done { .. }
    ));
    assert_eq!(
        store.get_task(&tid).unwrap().status,
        anvil_core::TaskStatus::Done
    );

    // R3-01 + R3-03: Commit `c2` (on the Done task) and resubmit through `submit_automatic` with
    // a rejecting `review_command` printing 700x `"→"` (2100 UTF-8 bytes in 700 chars > 2048B).
    fs::write(repo.join("value.txt"), "v2\n").unwrap();
    let c2 = commit(&repo, "value.txt", "v2 rejected by review");

    let arrows = "→".repeat(700);
    let reject_script = tmp.path().join("reject_utf8.sh");
    fs::write(
        &reject_script,
        format!("#!/bin/sh\necho 'utf8-reject-{arrows}' >&2\nexit 2\n"),
    )
    .unwrap();
    let cfg_utf8 = AnvilConfig {
        review_command: Some(format!("sh {}", reject_script.display())),
        review_scope: "all".to_owned(),
        ..Default::default()
    };
    let rej_done = anvil_actions::submit::submit_automatic(
        &store,
        fresh_submit(&tid, &actor, &repo, &cfg_utf8),
        None,
        ts,
    )
    .unwrap();
    match rej_done {
        anvil_actions::submit::AutoSubmitOutcome::Failed {
            status,
            reason,
            returned_to_claimed,
            ..
        } => {
            assert_ne!(
                status,
                anvil_core::TaskStatus::Done,
                "Done task must reopen"
            );
            assert!(returned_to_claimed);
            assert!(
                reason.contains("utf8-reject-→"),
                "exact UTF-8 truncated reviewer output must be surfaced: {reason}"
            );
            assert!(
                reason.len() <= 2048,
                "truncated reviewer detail must be <= 2048 UTF-8 bytes (got {})",
                reason.len()
            );
        }
        other => panic!("expected Failed on Done-task review rejection, got {other:?}"),
    }
    // `checked_commit` must remain `c1` (NOT `c2`!).
    let task_now = store.get_task(&tid).unwrap();
    let check_results = store.list_check_results(Some(&tid)).unwrap();
    let pending_checks = store.list_pending_checks(Some(&tid)).unwrap();
    let added_checks = store.list_added_checks(&tid).unwrap();
    let status_view = anvil_actions::submit::inspect_task_check_status(
        &task_now,
        store.latest_git_claim_for_task(&tid).unwrap().as_ref(),
        added_checks,
        &check_results,
        &pending_checks,
        &repo,
    );
    assert_eq!(
        status_view.checked_commit.as_deref(),
        Some(c1.as_str()),
        "review-rejected commit {c2} must NOT become checked_commit"
    );
    assert_ne!(status_view.checked_commit.as_deref(), Some(c2.as_str()));

    // R3-02: Non-raced `Claimed` rejection leaves `checked_commit != Some(c3)` AND displaced
    // claim during worker rejection fails custody (`ClaimPreparationChanged`), cancels pending
    // check, and writes zero `"review rejected"` labels for `c3`.
    let active_cid = task_now.active_claim_id.expect("reopened claim");
    fs::write(repo.join("value.txt"), "v3\n").unwrap();
    let c3 = commit(&repo, "value.txt", "v3");
    let snap3 = anvil_git::snapshot::snapshot_clean_checkout(&repo).unwrap();

    // Enqueue a pending check for `active_cid`, then displace `active_cid` BEFORE the worker runs
    // `commit_automatic_submit_failure_with_labels` (simulating a mid-review displacement race).
    let check_id = "chk-r3-displaced".to_owned();
    store
        .record_check_queued(
            anvil_core::CheckQueuedData {
                check_id: check_id.clone(),
                task_id: tid.clone(),
                claim_id: Some(active_cid.clone()),
                commands: vec!["sh tests/check_test.sh".to_owned()],
                commit_sha: c3.clone(),
                tree_sha: snap3.tree.clone(),
                status: anvil_core::PendingCheckStatus::Queued,
                worker_attempts: 0,
                worker_pid: None,
                fresh: true,
            },
            actor.clone(),
            ts,
        )
        .unwrap();
    // Displace the active claim before the worker executes.
    store
        .force_release_claim(&active_cid, "displaced during review", actor.clone(), ts)
        .unwrap();
    let runner_cfg = anvil_actions::checks::CheckRunnerConfig::from_anvil_config(&cfg_utf8);
    anvil_actions::submit::run_queued_check_worker(
        &store,
        &repo,
        Some(&check_id),
        &runner_cfg,
        &cfg_utf8,
        &actor,
        None,
        ts,
    )
    .unwrap();
    let pending_after = store
        .list_pending_checks(Some(&tid))
        .unwrap()
        .into_iter()
        .find(|p| p.check_id == check_id)
        .expect("pending row");
    assert_eq!(
        pending_after.status,
        anvil_core::PendingCheckStatus::Cancelled,
        "displaced worker row must transition to Cancelled, never stay Running"
    );
    let labels_for_c3: Vec<_> = store
        .list_task_labels(Some(&tid))
        .unwrap()
        .into_iter()
        .filter(|l| l.commit_sha.as_deref() == Some(c3.as_str()))
        .collect();
    assert!(
        labels_for_c3.is_empty(),
        "displaced worker must write zero labels for c3: {labels_for_c3:?}"
    );

    // Also verify direct custody rejection on `commit_automatic_submit_failure_with_labels`.
    let err = store
        .commit_automatic_submit_failure_with_labels(
            &tid,
            Some(&active_cid),
            None,
            Vec::new(),
            vec![anvil_core::TaskLabelRecordedData {
                task_id: tid.clone(),
                label: "review rejected".to_owned(),
                commit_sha: Some(c3),
                detail: Some("should not persist".to_owned()),
                replaced_check_old: None,
                replaced_check_new: None,
                review_command: Some("sh reject.sh".to_owned()),
            }],
            None,
            actor,
            ts,
        )
        .unwrap_err();
    assert!(
        matches!(err, anvil_store::StoreError::ClaimPreparationChanged),
        "displaced claim must fail with ClaimPreparationChanged, got: {err:?}"
    );
}
