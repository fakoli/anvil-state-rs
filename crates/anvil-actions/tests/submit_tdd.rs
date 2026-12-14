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

fn setup_repo_and_claimed_task(script_body: &str) -> (TempDir, Store, TaskId, std::path::PathBuf) {
    let tmp = TempDir::new().expect("tempdir");
    let repo_dir = tmp.path().join("repo");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(repo_dir.join("scripts")).expect("mkdir scripts");

    git(&repo_dir, &["init", "-q", "-b", "main"]);
    fs::write(repo_dir.join("marker.txt"), "pass\n").expect("write marker");
    let script_path = repo_dir.join("scripts/check");
    fs::write(&script_path, format!("#!/bin/sh\nset -e\n{script_body}\n")).expect("write script");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&script_path).expect("meta").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script_path, perms).expect("chmod +x");
    }
    git(&repo_dir, &["add", "marker.txt", "scripts/check"]);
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
            check: "./scripts/check".to_owned(),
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

    // Passing a bogus explicit claim_id? Wait: we want the check to run and then the atomic
    // write to fail. Simulate a write failure by making `events.jsonl` read-only on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let events_path = store.state_dir().join("events.jsonl");
        let orig_perms = fs::metadata(&events_path).expect("meta").permissions();
        let mut ro = orig_perms.clone();
        ro.set_mode(0o400);
        fs::set_permissions(&events_path, ro).expect("set read-only");

        let err = submit_automatic_sync(
            &store,
            AutoSubmitRequest {
                task_id: &task_id,
                claim: None,
                actor: ActorId::new("builder-1").expect("actor"),
                session_id: None,
                add_checks: Vec::new(),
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
    let extra = wt.join("scripts/extra_fail");
    fs::write(&extra, "#!/bin/sh\necho extra-failed >&2\nexit 1\n").expect("write extra");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&extra).expect("meta").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&extra, perms).expect("chmod +x");
    }
    git(&wt, &["add", "scripts/extra_fail"]);
    git(&wt, &["commit", "-q", "-m", "add extra failing check"]);

    let outcome = submit_automatic_sync(
        &store,
        AutoSubmitRequest {
            task_id: &task_id,
            claim: None,
            actor: ActorId::new("builder-1").expect("actor"),
            session_id: None,
            add_checks: vec!["./scripts/extra_fail".to_owned()],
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
            assert!(reason.contains("./scripts/extra_fail"));
        }
        other => panic!("expected Failed, got {other:?}"),
    }

    // Added check is persisted and visible in both list_added_checks and verification_contract.
    let added = store.list_added_checks(&task_id).expect("list added");
    assert_eq!(added, vec!["./scripts/extra_fail".to_owned()]);
    let task = store.get_task(&task_id).expect("get task");
    assert_eq!(task.status, TaskStatus::Claimed);
    assert!(
        task.verification_contract
            .required_commands
            .contains(&"./scripts/extra_fail".to_owned())
    );

    // Replay equivalence holds across all events including task_check_added and check_completed.
    let mut ro = anvil_store::ReadOnlyStore::open(store.state_dir()).expect("open ro");
    let report = ro
        .verify_replay_equivalence_readonly()
        .expect("replay equivalence");
    assert!(report.matches);
}
