//! TDD tests for `T103` — atomic proof + completion commit, failed resubmission reopen,
//! `--check-only` working-folder checks, `--add-check`, and background handoff.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use anvil_actions::RefusalKind;
use anvil_actions::add::{AddClaim, AddRequest, add};
use anvil_actions::submit::{
    AutoSubmitOutcome, AutoSubmitRequest, submit_automatic, submit_automatic_sync,
};
use anvil_core::{
    ActorId, AnvilConfig, CheckOutcomeKind, EvidenceGatePolicy, ProjectId, TaskId, TaskStatus,
    Timestamp,
};
use anvil_store::{ClaimIdentity, Store};
use tempfile::TempDir;

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Test User")
        .env("GIT_AUTHOR_EMAIL", "test@example.test")
        .env("GIT_COMMITTER_NAME", "Test User")
        .env("GIT_COMMITTER_EMAIL", "test@example.test")
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

const CHECK_CMD: &str = if cfg!(windows) {
    "scripts\\check.cmd"
} else {
    "./scripts/check"
};

const EXTRA_FAIL_CMD: &str = if cfg!(windows) {
    "scripts\\extra_fail.cmd"
} else {
    "./scripts/extra_fail"
};

fn setup_repo_and_claimed_task(script_body: &str) -> (TempDir, Store, TaskId, std::path::PathBuf) {
    let tmp = TempDir::new().expect("tempdir");
    let repo_dir = tmp.path().join("repo");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(repo_dir.join("scripts")).expect("mkdir scripts");

    git(&repo_dir, &["init", "-q", "-b", "main"]);
    fs::write(repo_dir.join("marker.txt"), "pass\n").expect("write marker");
    let (script_rel, script_contents) = if cfg!(windows) {
        let win_body = match script_body {
            "grep -q pass marker.txt" => "findstr /c:\"pass\" marker.txt >nul\r\n",
            "test -f uncommitted.txt && grep -q ok uncommitted.txt" => {
                "if not exist uncommitted.txt exit /b 1\r\nfindstr /c:\"ok\" uncommitted.txt >nul\r\n"
            }
            "sleep 1\ngrep -q pass marker.txt" => {
                "ping -n 2 127.0.0.1 >nul\r\nfindstr /c:\"pass\" marker.txt >nul\r\n"
            }
            other => panic!("unsupported Windows script body in submit_tdd: {other}"),
        };
        ("scripts/check.cmd", format!("@echo off\r\n{win_body}"))
    } else {
        (
            "scripts/check",
            format!("#!/bin/sh\nset -e\n{script_body}\n"),
        )
    };
    let script_path = repo_dir.join(script_rel);
    fs::write(&script_path, script_contents).expect("write script");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&script_path).expect("meta").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script_path, perms).expect("chmod +x");
    }
    git(&repo_dir, &["add", "marker.txt", script_rel]);
    git(&repo_dir, &["commit", "-q", "-m", "initial commit"]);

    let store = Store::init(
        &state_dir,
        ProjectId::new("submit-tdd").expect("project id"),
        "Submit TDD".to_owned(),
        ActorId::new("tester").expect("actor"),
        Timestamp::now(),
        EvidenceGatePolicy::default(),
    )
    .expect("init store");

    let config = AnvilConfig::default();
    let added = add(
        &store,
        AddRequest {
            title: "Verify automatic submit".to_owned(),
            check: CHECK_CMD.to_owned(),
            files: vec!["marker.txt".to_owned()],
            actor: ActorId::new("builder-1").expect("actor"),
            now: Timestamp::now(),
            claim: Some(AddClaim {
                identity: ClaimIdentity::default(),
                config: &config,
                working_dir: &repo_dir,
            }),
        },
    )
    .expect("add and claim task");

    let worktree = added
        .claim
        .as_ref()
        .and_then(|c| c.worktree.as_ref())
        .map(|w| w.worktree_root.clone())
        .unwrap_or_else(|| repo_dir.clone());

    (tmp, store, added.task_id, worktree)
}

#[test]
fn t103_passing_commit_records_proof_and_done_in_one_atomic_transaction() {
    let (_tmp, store, task_id, wt) = setup_repo_and_claimed_task("grep -q pass marker.txt");
    let head = git(&wt, &["rev-parse", "HEAD"]);
    let config = AnvilConfig::default();

    let outcome = submit_automatic_sync(
        &store,
        AutoSubmitRequest {
            task_id: &task_id,
            claim: None,
            actor: ActorId::new("builder-1").expect("actor"),
            session_id: None,
            add_checks: Vec::new(),
            replace_check: None,
            check_only: false,
            wait: true,
            fresh: false,
            timeout_secs: 30,
            wait_budget: Duration::from_secs(60),
            working_dir: &wt,
            config: &config,
            program_version_override: Some("sh-test".to_owned()),
        },
        Timestamp::now(),
    )
    .expect("submit should succeed");

    match outcome {
        AutoSubmitOutcome::Done {
            task_id: done_id,
            commit_sha,
            checks,
            ..
        } => {
            assert_eq!(done_id, task_id);
            assert_eq!(commit_sha, head);
            assert_eq!(checks.len(), 1);
            assert_eq!(checks[0].outcome, CheckOutcomeKind::Passed);
        }
        other => panic!("expected Done, got {other:?}"),
    }

    let task = store.get_task(&task_id).expect("get task");
    assert_eq!(task.status, TaskStatus::Done);
    assert!(task.active_claim_id.is_none());

    let results = store
        .list_check_results(Some(&task_id))
        .expect("list check results");
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].commit_sha.as_deref(), Some(head.as_str()));
    assert_eq!(results[0].outcome, CheckOutcomeKind::Passed);
}

#[test]
fn t103_write_failure_publishes_neither_proof_nor_done() {
    let (_tmp, store, task_id, wt) = setup_repo_and_claimed_task("grep -q pass marker.txt");
    let config = AnvilConfig::default();

    // Simulate a write failure by making `events.jsonl` read-only.
    let events_path = store.state_dir().join("events.jsonl");
    let orig_perms = fs::metadata(&events_path).expect("meta").permissions();
    let mut ro = orig_perms.clone();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ro.set_mode(0o400);
    }
    #[cfg(not(unix))]
    {
        ro.set_readonly(true);
    }
    fs::set_permissions(&events_path, ro).expect("set read-only");

    let err = submit_automatic_sync(
        &store,
        AutoSubmitRequest {
            task_id: &task_id,
            claim: None,
            actor: ActorId::new("builder-1").expect("actor"),
            session_id: None,
            add_checks: Vec::new(),
            replace_check: None,
            check_only: false,
            wait: true,
            fresh: false,
            timeout_secs: 30,
            wait_budget: Duration::from_secs(60),
            working_dir: &wt,
            config: &config,
            program_version_override: Some("sh-test".to_owned()),
        },
        Timestamp::now(),
    )
    .expect_err("write failure must fail submission");
    assert!(
        matches!(err.kind, RefusalKind::StoreError | RefusalKind::IoError),
        "unexpected refusal kind: {:?}",
        err.kind
    );

    fs::set_permissions(&events_path, orig_perms).expect("restore perms");

    // Neither proof nor done status was published.
    let task = store.get_task(&task_id).expect("get task");
    assert_eq!(task.status, TaskStatus::Claimed);
    assert!(task.active_claim_id.is_some());
    let results = store
        .list_check_results(Some(&task_id))
        .expect("list check results");
    assert!(
        results.is_empty(),
        "write failure must not publish check proof, found {results:?}"
    );
}

#[test]
fn t103_failed_resubmission_returns_task_as_claimed_and_preserves_earlier_proof() {
    let (_tmp, store, task_id, wt) = setup_repo_and_claimed_task("grep -q pass marker.txt");
    let commit_1 = git(&wt, &["rev-parse", "HEAD"]);
    let config = AnvilConfig::default();

    // First submission passes -> Done.
    let first = submit_automatic_sync(
        &store,
        AutoSubmitRequest {
            task_id: &task_id,
            claim: None,
            actor: ActorId::new("builder-1").expect("actor"),
            session_id: None,
            add_checks: Vec::new(),
            replace_check: None,
            check_only: false,
            wait: true,
            fresh: false,
            timeout_secs: 30,
            wait_budget: Duration::from_secs(60),
            working_dir: &wt,
            config: &config,
            program_version_override: Some("sh-test".to_owned()),
        },
        Timestamp::now(),
    )
    .expect("first submit passes");
    assert!(matches!(first, AutoSubmitOutcome::Done { .. }));

    // Add a newer commit that breaks the check.
    fs::write(wt.join("marker.txt"), "broken\n").expect("write broken");
    git(&wt, &["add", "marker.txt"]);
    git(&wt, &["commit", "-q", "-m", "break marker"]);
    let commit_2 = git(&wt, &["rev-parse", "HEAD"]);
    assert_ne!(commit_1, commit_2);

    let second = submit_automatic_sync(
        &store,
        AutoSubmitRequest {
            task_id: &task_id,
            claim: None,
            actor: ActorId::new("builder-1").expect("actor"),
            session_id: None,
            add_checks: Vec::new(),
            replace_check: None,
            check_only: false,
            wait: true,
            fresh: false,
            timeout_secs: 30,
            wait_budget: Duration::from_secs(60),
            working_dir: &wt,
            config: &config,
            program_version_override: Some("sh-test".to_owned()),
        },
        Timestamp::now(),
    )
    .expect("resubmission returns structured Failed outcome");

    match second {
        AutoSubmitOutcome::Failed {
            status,
            returned_to_claimed,
            reason,
            claim_id,
            commit_sha,
            ..
        } => {
            assert_eq!(status, TaskStatus::Claimed);
            assert!(returned_to_claimed);
            assert!(claim_id.is_some());
            assert_eq!(commit_sha, commit_2);
            assert!(!reason.trim().is_empty());
        }
        other => panic!("expected Failed, got {other:?}"),
    }

    let task = store.get_task(&task_id).expect("get task");
    assert_eq!(task.status, TaskStatus::Claimed);
    let active_cid = task.active_claim_id.expect("reopened active claim");
    let claim = store.get_claim(&active_cid).expect("get claim");
    assert_eq!(claim.holder.as_str(), "builder-1");

    // Earlier passing proof still identifies ONLY commit_1.
    let results = store
        .list_check_results(Some(&task_id))
        .expect("list check results");
    let passing: Vec<_> = results
        .iter()
        .filter(|r| r.outcome.is_reusable_pass())
        .collect();
    assert_eq!(passing.len(), 1);
    assert_eq!(passing[0].commit_sha.as_deref(), Some(commit_1.as_str()));
}

#[test]
fn t103_check_only_runs_on_uncommitted_folder_with_no_task_transition() {
    let (_tmp, store, task_id, wt) =
        setup_repo_and_claimed_task("test -f uncommitted.txt && grep -q ok uncommitted.txt");
    let config = AnvilConfig::default();

    // Create an uncommitted untracked file that makes the check pass.
    fs::write(wt.join("uncommitted.txt"), "ok\n").expect("write uncommitted");

    // Normal submit MUST reject uncommitted changes and name the path.
    let refused = submit_automatic_sync(
        &store,
        AutoSubmitRequest {
            task_id: &task_id,
            claim: None,
            actor: ActorId::new("builder-1").expect("actor"),
            session_id: None,
            add_checks: Vec::new(),
            replace_check: None,
            check_only: false,
            wait: true,
            fresh: false,
            timeout_secs: 30,
            wait_budget: Duration::from_secs(60),
            working_dir: &wt,
            config: &config,
            program_version_override: Some("sh-test".to_owned()),
        },
        Timestamp::now(),
    )
    .expect_err("dirty checkout must be refused");
    assert_eq!(refused.kind, RefusalKind::UncommittedChanges);
    assert!(refused.to_string().contains("uncommitted.txt"));

    // `--check-only` runs against the uncommitted folder and returns a passing result with NO transition.
    let outcome = submit_automatic_sync(
        &store,
        AutoSubmitRequest {
            task_id: &task_id,
            claim: None,
            actor: ActorId::new("builder-1").expect("actor"),
            session_id: None,
            add_checks: Vec::new(),
            replace_check: None,
            check_only: true,
            wait: true,
            fresh: false,
            timeout_secs: 30,
            wait_budget: Duration::from_secs(60),
            working_dir: &wt,
            config: &config,
            program_version_override: Some("sh-test".to_owned()),
        },
        Timestamp::now(),
    )
    .expect("check-only should succeed");

    match outcome {
        AutoSubmitOutcome::CheckOnly {
            status,
            passed,
            has_uncommitted_changes,
            checks,
            ..
        } => {
            assert_eq!(status, TaskStatus::Claimed);
            assert!(passed);
            assert!(has_uncommitted_changes);
            assert_eq!(checks.len(), 1);
            assert_eq!(checks[0].outcome, CheckOutcomeKind::Passed);
        }
        other => panic!("expected CheckOnly, got {other:?}"),
    }

    // Task status is unchanged and no proof was published to the store.
    let task = store.get_task(&task_id).expect("get task");
    assert_eq!(task.status, TaskStatus::Claimed);
    assert!(
        store
            .list_check_results(Some(&task_id))
            .expect("list results")
            .is_empty()
    );
}

#[test]
fn t103_background_wait_budget_returns_still_checking_and_completes() {
    let (_tmp, store, task_id, wt) =
        setup_repo_and_claimed_task("sleep 1\ngrep -q pass marker.txt");
    let head = git(&wt, &["rev-parse", "HEAD"]);
    let config = AnvilConfig::default();

    let outcome = submit_automatic(
        &store,
        AutoSubmitRequest {
            task_id: &task_id,
            claim: None,
            actor: ActorId::new("builder-1").expect("actor"),
            session_id: None,
            add_checks: Vec::new(),
            replace_check: None,
            check_only: false,
            wait: false,
            fresh: false,
            timeout_secs: 30,
            wait_budget: Duration::from_millis(100),
            working_dir: &wt,
            config: &config,
            program_version_override: Some("sh-test".to_owned()),
        },
        None,
        Timestamp::now(),
    )
    .expect("submit should hand off cleanly");

    match outcome {
        AutoSubmitOutcome::StillChecking {
            message,
            commit_sha,
            claim_id,
            ..
        } => {
            assert_eq!(message, "still checking");
            assert_eq!(commit_sha, head);
            assert!(claim_id.is_some());
        }
        other => panic!("expected StillChecking, got {other:?}"),
    }

    // Claim stays live while checking.
    let mid = store.get_task(&task_id).expect("get task");
    assert!(matches!(mid.status, TaskStatus::Claimed | TaskStatus::Done));

    // Without another call, background worker finishes and marks task done.
    for _ in 0..80 {
        if store.get_task(&task_id).expect("get task").status == TaskStatus::Done {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let done = store.get_task(&task_id).expect("get task");
    assert_eq!(done.status, TaskStatus::Done);
    let results = store
        .list_check_results(Some(&task_id))
        .expect("list check results");
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].commit_sha.as_deref(), Some(head.as_str()));
}

#[test]
fn t103_added_check_persists_blocks_completion_and_replays_cleanly() {
    let (_tmp, store, task_id, wt) = setup_repo_and_claimed_task("grep -q pass marker.txt");
    let config = AnvilConfig::default();

    // Commit a failing extra script.
    let (extra_rel, extra_contents) = if cfg!(windows) {
        (
            "scripts/extra_fail.cmd",
            "@echo off\r\necho extra-failed 1>&2\r\nexit /b 1\r\n",
        )
    } else {
        (
            "scripts/extra_fail",
            "#!/bin/sh\necho extra-failed >&2\nexit 1\n",
        )
    };
    let extra = wt.join(extra_rel);
    fs::write(&extra, extra_contents).expect("write extra");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&extra).expect("meta").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&extra, perms).expect("chmod +x");
    }
    git(&wt, &["add", extra_rel]);
    git(&wt, &["commit", "-q", "-m", "add extra failing check"]);

    let outcome = submit_automatic_sync(
        &store,
        AutoSubmitRequest {
            task_id: &task_id,
            claim: None,
            actor: ActorId::new("builder-1").expect("actor"),
            session_id: None,
            add_checks: vec![EXTRA_FAIL_CMD.to_owned()],
            replace_check: None,
            check_only: false,
            wait: true,
            fresh: false,
            timeout_secs: 30,
            wait_budget: Duration::from_secs(60),
            working_dir: &wt,
            config: &config,
            program_version_override: Some("sh-test".to_owned()),
        },
        Timestamp::now(),
    )
    .expect("failing added check returns Failed outcome");

    match outcome {
        AutoSubmitOutcome::Failed {
            status,
            returned_to_claimed,
            reason,
            ..
        } => {
            assert_eq!(status, TaskStatus::Claimed);
            assert!(!returned_to_claimed);
            assert!(reason.contains(EXTRA_FAIL_CMD));
        }
        other => panic!("expected Failed, got {other:?}"),
    }

    // Added check is persisted and visible in both list_added_checks and verification_contract.
    let added = store.list_added_checks(&task_id).expect("list added");
    assert_eq!(added, vec![EXTRA_FAIL_CMD.to_owned()]);
    let task = store.get_task(&task_id).expect("get task");
    assert_eq!(task.status, TaskStatus::Claimed);
    assert!(
        task.verification_contract
            .required_commands
            .contains(&EXTRA_FAIL_CMD.to_owned())
    );

    // Replay equivalence holds across all events including task_check_added and check_completed.
    let mut ro = anvil_store::ReadOnlyStore::open(store.state_dir()).expect("open ro");
    let report = ro
        .verify_replay_equivalence_readonly()
        .expect("replay equivalence");
    assert!(report.matches);
}

#[test]
fn r1_f12_add_check_rejects_control_and_bidi_chars_and_is_idempotent() {
    let (_tmp, store, task_id, wt) = setup_repo_and_claimed_task("grep -q pass marker.txt");
    let config = AnvilConfig::default();

    for bad in ["./scripts/check\x1b[31m", "./scripts/check\u{202E}txt"] {
        let err = submit_automatic_sync(
            &store,
            AutoSubmitRequest {
                task_id: &task_id,
                claim: None,
                actor: ActorId::new("builder-1").expect("actor"),
                session_id: None,
                add_checks: vec![bad.to_owned()],
                replace_check: None,
                check_only: false,
                wait: true,
                fresh: false,
                timeout_secs: 30,
                wait_budget: Duration::from_secs(60),
                working_dir: &wt,
                config: &config,
                program_version_override: Some("sh-test".to_owned()),
            },
            Timestamp::now(),
        )
        .expect_err("control/bidi check must be refused");
        assert_eq!(err.kind, RefusalKind::InvalidInput);
        assert!(
            store
                .add_task_check(
                    &task_id,
                    bad,
                    ActorId::new("builder-1").expect("actor"),
                    Timestamp::now()
                )
                .is_err()
        );
    }

    // Adding an already-present check is a no-op (returns Ok(None), no duplicate event).
    let noop = store
        .add_task_check(
            &task_id,
            CHECK_CMD,
            ActorId::new("builder-1").expect("actor"),
            Timestamp::now(),
        )
        .expect("idempotent add");
    assert!(noop.is_none());
}

#[test]
fn r1_f03_f04_fresh_retry_returns_done_and_partial_multi_check_not_checked() {
    let (_tmp, store, task_id, wt) = setup_repo_and_claimed_task("grep -q pass marker.txt");
    let head = git(&wt, &["rev-parse", "HEAD"]);
    let config = AnvilConfig::default();

    // Record a failing check result on `head`, then run `submit_automatic` with `fresh: true`
    // and verify the worker outcome is `Done` (not polluted by the earlier failure on `head`).
    let tree = git(&wt, &["rev-parse", "HEAD^{tree}"]);
    let (reuse_inputs, reuse_key) = anvil_actions::checks::build_reuse_inputs(
        &tree,
        CHECK_CMD,
        &anvil_actions::checks::CheckRunnerConfig {
            program_version_override: Some("sh-test".to_owned()),
            ..Default::default()
        },
    )
    .expect("reuse inputs");
    store
        .record_check_completed(
            anvil_core::CheckCompletedData {
                result_id: "chkres-earlier-fail".to_owned(),
                check_id: Some("chk-earlier".to_owned()),
                task_id: task_id.clone(),
                claim_id: store.get_task(&task_id).expect("task").active_claim_id,
                commit_sha: Some(head.clone()),
                reuse_inputs,
                reuse_key,
                outcome: CheckOutcomeKind::CheckFailed,
                exit_code: Some(1),
                attempt_count: 1,
                test_count: None,
                output_extract: "earlier transient failure".to_owned(),
                next_step: Some("retry".to_owned()),
                reused_from_result_id: None,
                duration_ms: 1,
                host_id: None,
                os: None,
                arch: None,
            },
            ActorId::new("builder-1").expect("actor"),
            Timestamp::now(),
        )
        .expect("record earlier failure");

    let outcome = submit_automatic(
        &store,
        AutoSubmitRequest {
            task_id: &task_id,
            claim: None,
            actor: ActorId::new("builder-1").expect("actor"),
            session_id: None,
            add_checks: Vec::new(),
            replace_check: None,
            check_only: false,
            wait: true,
            fresh: true,
            timeout_secs: 30,
            wait_budget: Duration::from_secs(60),
            working_dir: &wt,
            config: &config,
            program_version_override: Some("sh-test".to_owned()),
        },
        None,
        Timestamp::now(),
    )
    .expect("fresh retry passes");
    assert!(
        matches!(outcome, AutoSubmitOutcome::Done { .. }),
        "expected Done after fresh retry, got {outcome:?}"
    );

    // F04: adding a second required check that hasn't passed on `head` means `head` is no longer checked.
    store
        .add_task_check(
            &task_id,
            "./scripts/second_check",
            ActorId::new("builder-1").expect("actor"),
            Timestamp::now(),
        )
        .expect("add second check");
    let task = store.get_task(&task_id).expect("task");
    let results = store.list_check_results(Some(&task_id)).expect("results");
    let pending = store.list_pending_checks(Some(&task_id)).expect("pending");
    let status = anvil_actions::submit::inspect_task_check_status(
        &task,
        None,
        store.list_added_checks(&task_id).expect("added"),
        &results,
        &pending,
        &wt,
    );
    assert!(
        status.checked_commit.is_none(),
        "commit with only 1 of 2 required checks passing must not be reported as checked: {status:?}"
    );
}

#[test]
fn r1_f02_f08_worker_custody_and_mid_run_add_check_cancel_pending_row() {
    let (_tmp, store, task_id, wt) = setup_repo_and_claimed_task("grep -q pass marker.txt");
    let head = git(&wt, &["rev-parse", "HEAD"]);
    let tree = git(&wt, &["rev-parse", "HEAD^{tree}"]);
    let config = AnvilConfig::default();
    let actor = ActorId::new("builder-1").expect("actor");
    let task = store.get_task(&task_id).expect("task");
    let cid = task.active_claim_id.clone().expect("active claim");

    // 1. Mid-run `--add-check` racing with a queued worker that only has the old command list (`F08`).
    let check_id = "chk-stale-cmds".to_owned();
    store
        .record_check_queued(
            anvil_core::CheckQueuedData {
                check_id: check_id.clone(),
                task_id: task_id.clone(),
                claim_id: Some(cid.clone()),
                commands: vec![CHECK_CMD.to_owned()],
                commit_sha: head.clone(),
                tree_sha: tree.clone(),
                status: anvil_core::PendingCheckStatus::Queued,
                worker_attempts: 0,
                worker_pid: None,
                fresh: false,
            },
            actor.clone(),
            Timestamp::now(),
        )
        .expect("enqueue");
    store
        .add_task_check(
            &task_id,
            "./scripts/extra_required",
            actor.clone(),
            Timestamp::now(),
        )
        .expect("add check mid-run");

    anvil_actions::submit::run_queued_check_worker(
        &store,
        &wt,
        Some(&check_id),
        &anvil_actions::checks::CheckRunnerConfig {
            program_version_override: Some("sh-test".to_owned()),
            ..Default::default()
        },
        &config,
        &actor,
        None,
        Timestamp::now(),
    )
    .expect("worker exits cleanly");

    // Task must NOT be Done and pending row must be Cancelled (never stranded in Running).
    assert_eq!(
        store.get_task(&task_id).expect("task").status,
        TaskStatus::Claimed
    );
    let row = store
        .list_pending_checks(Some(&task_id))
        .expect("pending")
        .into_iter()
        .find(|p| p.check_id == check_id)
        .expect("row");
    assert_eq!(row.status, anvil_core::PendingCheckStatus::Cancelled);

    // 2. Claim released before worker runs (`F02`): worker cancels pending row and never completes.
    anvil_actions::claims::release(
        &store,
        &cid,
        Some("handoff".to_owned()),
        actor.clone(),
        Timestamp::now(),
        false,
        None,
    )
    .expect("release");
    let check_id2 = "chk-released-claim".to_owned();
    store
        .record_check_queued(
            anvil_core::CheckQueuedData {
                check_id: check_id2.clone(),
                task_id: task_id.clone(),
                claim_id: Some(cid),
                commands: vec![CHECK_CMD.to_owned()],
                commit_sha: head,
                tree_sha: tree,
                status: anvil_core::PendingCheckStatus::Queued,
                worker_attempts: 0,
                worker_pid: None,
                fresh: false,
            },
            actor.clone(),
            Timestamp::now(),
        )
        .expect("enqueue 2");
    anvil_actions::submit::run_queued_check_worker(
        &store,
        &wt,
        Some(&check_id2),
        &anvil_actions::checks::CheckRunnerConfig::default(),
        &config,
        &actor,
        None,
        Timestamp::now(),
    )
    .expect("worker exits cleanly");
    let row2 = store
        .list_pending_checks(Some(&task_id))
        .expect("pending")
        .into_iter()
        .find(|p| p.check_id == check_id2)
        .expect("row2");
    assert_eq!(row2.status, anvil_core::PendingCheckStatus::Cancelled);
    assert_eq!(
        store.get_task(&task_id).expect("task").status,
        TaskStatus::Ready
    );
}

#[test]
fn r1_f05_f06_done_wrong_branch_refused_and_reopen_contention_falls_back_to_ready() {
    let (tmp, store, task_id, wt) = setup_repo_and_claimed_task("grep -q pass marker.txt");
    let main_repo = tmp.path().join("repo");
    let config = AnvilConfig::default();

    // Finish task 1 cleanly.
    let done = submit_automatic_sync(
        &store,
        AutoSubmitRequest {
            task_id: &task_id,
            claim: None,
            actor: ActorId::new("builder-1").expect("actor"),
            session_id: None,
            add_checks: Vec::new(),
            replace_check: None,
            check_only: false,
            wait: true,
            fresh: false,
            timeout_secs: 30,
            wait_budget: Duration::from_secs(60),
            working_dir: &wt,
            config: &config,
            program_version_override: Some("sh-test".to_owned()),
        },
        Timestamp::now(),
    )
    .expect("first submit passes");
    assert!(matches!(done, AutoSubmitOutcome::Done { .. }));

    // F06: Resubmitting a Done task from the wrong checkout/branch (`main`) must be refused with StaleClaim.
    let wrong_branch = submit_automatic_sync(
        &store,
        AutoSubmitRequest {
            task_id: &task_id,
            claim: None,
            actor: ActorId::new("builder-1").expect("actor"),
            session_id: None,
            add_checks: Vec::new(),
            replace_check: None,
            check_only: false,
            wait: true,
            fresh: false,
            timeout_secs: 30,
            wait_budget: Duration::from_secs(60),
            working_dir: &main_repo,
            config: &config,
            program_version_override: Some("sh-test".to_owned()),
        },
        Timestamp::now(),
    )
    .expect_err("wrong checkout resubmit must fail");
    assert_eq!(wrong_branch.kind, RefusalKind::StaleClaim);

    // F05: Another task claims `marker.txt` while task 1 is Done; task 1 gets a broken commit
    // and resubmits -> reopens cleanly to `Ready` without crashing on SQLite UNIQUE conflict lock.
    let _task2 = add(
        &store,
        AddRequest {
            title: "Overlapping task".to_owned(),
            check: CHECK_CMD.to_owned(),
            files: vec!["marker.txt".to_owned()],
            actor: ActorId::new("builder-2").expect("actor"),
            now: Timestamp::now(),
            claim: Some(AddClaim {
                identity: ClaimIdentity::default(),
                config: &config,
                working_dir: &main_repo,
            }),
        },
    )
    .expect("claim overlapping task2");

    fs::write(wt.join("marker.txt"), "broken\n").expect("break marker");
    git(&wt, &["add", "marker.txt"]);
    git(&wt, &["commit", "-q", "-m", "break after done"]);

    let reopened = submit_automatic_sync(
        &store,
        AutoSubmitRequest {
            task_id: &task_id,
            claim: None,
            actor: ActorId::new("builder-1").expect("actor"),
            session_id: None,
            add_checks: Vec::new(),
            replace_check: None,
            check_only: false,
            wait: true,
            fresh: false,
            timeout_secs: 30,
            wait_budget: Duration::from_secs(60),
            working_dir: &wt,
            config: &config,
            program_version_override: Some("sh-test".to_owned()),
        },
        Timestamp::now(),
    )
    .expect("contended reopen must return structured Failed without crashing");
    match reopened {
        AutoSubmitOutcome::Failed {
            status,
            returned_to_claimed,
            claim_id,
            ..
        } => {
            assert_eq!(status, TaskStatus::Ready);
            assert!(!returned_to_claimed);
            assert!(claim_id.is_none());
        }
        other => panic!("expected Failed(Ready), got {other:?}"),
    }
    assert_eq!(
        store.get_task(&task_id).expect("task").status,
        TaskStatus::Ready
    );
}

#[test]
fn r2_f02_stale_claim_id_rejected_on_done_pass_and_displaced_failure() {
    let (_tmp, store, task_id, wt) = setup_repo_and_claimed_task("grep -q pass marker.txt");
    let head = git(&wt, &["rev-parse", "HEAD"]);
    let tree = git(&wt, &["rev-parse", "HEAD^{tree}"]);
    let config = AnvilConfig::default();
    let actor = ActorId::new("builder-1").expect("actor");
    let orig_cid = store
        .get_task(&task_id)
        .expect("task")
        .active_claim_id
        .expect("active claim");

    // Finish task cleanly -> Done.
    let done = submit_automatic_sync(
        &store,
        AutoSubmitRequest {
            task_id: &task_id,
            claim: None,
            actor: actor.clone(),
            session_id: None,
            add_checks: Vec::new(),
            replace_check: None,
            check_only: false,
            wait: true,
            fresh: false,
            timeout_secs: 30,
            wait_budget: Duration::from_secs(60),
            working_dir: &wt,
            config: &config,
            program_version_override: Some("sh-test".to_owned()),
        },
        Timestamp::now(),
    )
    .expect("pass");
    assert!(matches!(done, AutoSubmitOutcome::Done { .. }));

    let (reuse_inputs, reuse_key) = anvil_actions::checks::build_reuse_inputs(
        &tree,
        CHECK_CMD,
        &anvil_actions::checks::CheckRunnerConfig {
            program_version_override: Some("sh-test".to_owned()),
            ..Default::default()
        },
    )
    .expect("reuse inputs");
    let stale_pass = anvil_core::CheckCompletedData {
        result_id: "chkres-stale-pass".to_owned(),
        check_id: None,
        task_id: task_id.clone(),
        claim_id: Some(orig_cid.clone()),
        commit_sha: Some(head.clone()),
        reuse_inputs: reuse_inputs.clone(),
        reuse_key: reuse_key.clone(),
        outcome: CheckOutcomeKind::Passed,
        exit_code: Some(0),
        attempt_count: 1,
        test_count: None,
        output_extract: String::new(),
        next_step: None,
        reused_from_result_id: None,
        duration_ms: 1,
        host_id: None,
        os: None,
        arch: None,
    };

    // R2-F02: `commit_automatic_submit_pass` on Done task MUST reject `Some(&orig_cid)`.
    let pass_err = store
        .commit_automatic_submit_pass(
            &task_id,
            Some(&orig_cid),
            vec![stale_pass],
            actor.clone(),
            Timestamp::now(),
        )
        .expect_err("stale claim_id on Done pass must be rejected");
    assert!(matches!(
        pass_err,
        anvil_store::StoreError::ClaimPreparationChanged
    ));

    // R2-F02: `commit_automatic_submit_failure` with displaced `Some(&orig_cid)` MUST reject.
    let stale_fail = anvil_core::CheckCompletedData {
        result_id: "chkres-stale-fail".to_owned(),
        check_id: None,
        task_id: task_id.clone(),
        claim_id: Some(orig_cid.clone()),
        commit_sha: Some(head),
        reuse_inputs,
        reuse_key,
        outcome: CheckOutcomeKind::CheckFailed,
        exit_code: Some(1),
        attempt_count: 1,
        test_count: None,
        output_extract: "stale failure".to_owned(),
        next_step: Some("retry".to_owned()),
        reused_from_result_id: None,
        duration_ms: 1,
        host_id: None,
        os: None,
        arch: None,
    };
    let fail_err = store
        .commit_automatic_submit_failure(
            &task_id,
            Some(&orig_cid),
            vec![stale_fail],
            None,
            actor,
            Timestamp::now(),
        )
        .expect_err("displaced claim_id on failure must be rejected");
    assert!(matches!(
        fail_err,
        anvil_store::StoreError::ClaimPreparationChanged
    ));
}

#[test]
fn r2_f03_f04_subdirectory_submit_and_check_only_and_spawn_failure_cancels() {
    let (_tmp, store, task_id, wt) = setup_repo_and_claimed_task("grep -q pass marker.txt");
    let config = AnvilConfig::default();
    let actor = ActorId::new("builder-1").expect("actor");

    // Create a committed subdirectory inside the worktree.
    let subdir = wt.join("nested/sub");
    fs::create_dir_all(&subdir).expect("mkdir subdir");
    fs::write(subdir.join("note.txt"), "hello\n").expect("write note");
    git(&wt, &["add", "nested/sub/note.txt"]);
    git(&wt, &["commit", "-q", "-m", "add subdir"]);

    // R2-F03: `--check-only` from a subdirectory succeeds cleanly.
    fs::write(subdir.join("wip.txt"), "wip\n").expect("write wip");
    let co = submit_automatic_sync(
        &store,
        AutoSubmitRequest {
            task_id: &task_id,
            claim: None,
            actor: actor.clone(),
            session_id: None,
            add_checks: Vec::new(),
            replace_check: None,
            check_only: true,
            wait: true,
            fresh: false,
            timeout_secs: 30,
            wait_budget: Duration::from_secs(60),
            working_dir: &subdir,
            config: &config,
            program_version_override: Some("sh-test".to_owned()),
        },
        Timestamp::now(),
    )
    .expect("subdir check-only succeeds");
    assert!(matches!(
        co,
        AutoSubmitOutcome::CheckOnly { passed: true, .. }
    ));
    fs::remove_file(subdir.join("wip.txt")).expect("remove wip");

    // R2-F03: full `submit_automatic` from a subdirectory succeeds and marks task Done.
    let done = submit_automatic(
        &store,
        AutoSubmitRequest {
            task_id: &task_id,
            claim: None,
            actor: actor.clone(),
            session_id: None,
            add_checks: Vec::new(),
            replace_check: None,
            check_only: false,
            wait: true,
            fresh: false,
            timeout_secs: 30,
            wait_budget: Duration::from_secs(60),
            working_dir: &subdir,
            config: &config,
            program_version_override: Some("sh-test".to_owned()),
        },
        None,
        Timestamp::now(),
    )
    .expect("subdir submit succeeds");
    assert!(matches!(done, AutoSubmitOutcome::Done { .. }));

    // R2-F04: Failed worker spawn best-effort cancels the queued row.
    let err_spawn = submit_automatic(
        &store,
        AutoSubmitRequest {
            task_id: &task_id,
            claim: None,
            actor,
            session_id: None,
            add_checks: Vec::new(),
            replace_check: None,
            check_only: false,
            wait: true,
            fresh: true,
            timeout_secs: 30,
            wait_budget: Duration::from_secs(60),
            working_dir: &subdir,
            config: &config,
            program_version_override: Some("sh-test".to_owned()),
        },
        Some(Path::new("/nonexistent/anvil-rs-missing-worker")),
        Timestamp::now(),
    )
    .expect_err("missing worker binary must return error");
    assert_eq!(err_spawn.kind, RefusalKind::IoError);
    let pending = store.list_pending_checks(Some(&task_id)).expect("pending");
    assert!(
        pending
            .iter()
            .all(|p| p.status != anvil_core::PendingCheckStatus::Queued),
        "failed worker spawn must cancel queued row: {pending:?}"
    );
}
