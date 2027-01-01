#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
#[path = "support/repo.rs"]
mod repo;
use repo::git;

use anvil_actions::checks::{
    CheckRequest, CheckRunnerConfig, RecoveryAction, RunnerPaths, drain_queued_checks,
    enqueue_check, recover_interrupted_checks_with_liveness, run_check,
};
use anvil_core::{
    ActorId, CheckOutcomeKind, CheckQueuedData, ClaimId, EvidenceGatePolicy, PendingCheckStatus,
    ProjectId, TaskId, TaskStatus, Timestamp,
};
use anvil_git::snapshot_clean_checkout;
use anvil_store::{ClaimIdentity, ClaimTaskInput, Store};
use tempfile::TempDir;

fn commit_all(dir: &Path, msg: &str) -> (String, String) {
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "-m", msg]);
    let snap = snapshot_clean_checkout(dir).expect("clean snapshot");
    (snap.commit, snap.tree)
}

struct CheckFixture {
    root: TempDir,
    repo: std::path::PathBuf,
    store: Store,
    tasks: Vec<TaskId>,
    actor: ActorId,
    now: Timestamp,
}

impl CheckFixture {
    fn new(count: usize) -> Self {
        let root = TempDir::new().unwrap();
        let repo = root.path().join("repo");
        repo::init(&repo);
        let now = Timestamp::parse_rfc3339_z("2026-12-13T12:00:00Z").unwrap();
        let actor = ActorId::new("agent-ap-checks").unwrap();
        let store = Store::init(
            root.path().join("state"),
            ProjectId::new("proj-ap-checks").unwrap(),
            "ap-checks-test",
            actor.clone(),
            now,
            EvidenceGatePolicy::default(),
        )
        .expect("init store");
        let tasks = (1..=count)
            .map(|index| {
                store
                    .add_small_task(
                        &format!("Task {index}"),
                        "cargo test",
                        &[],
                        actor.clone(),
                        now,
                    )
                    .expect("add small task")
            })
            .collect();
        Self {
            root,
            repo,
            store,
            tasks,
            actor,
            now,
        }
    }

    fn request(
        &self,
        command: impl Into<String>,
        commit_sha: String,
        tree_sha: String,
    ) -> CheckRequest {
        CheckRequest {
            task_id: self.tasks[0].clone(),
            claim_id: None,
            command: command.into(),
            commit_sha,
            tree_sha,
            source_repo_dir: self.repo.clone(),
            actor: self.actor.clone(),
            now: self.now,
        }
    }
}

fn shell_runner() -> CheckRunnerConfig {
    CheckRunnerConfig {
        program_version_override: Some("sh-test-1.0".to_owned()),
        ..Default::default()
    }
}

#[test]
fn gap_trust_5_alternating_broken_and_working_checkouts_five_rounds_and_ignores_inherited_cargo_target_dir()
 {
    let fixture = CheckFixture::new(1);
    let store = &fixture.store;
    let repo = &fixture.repo;

    let paths = RunnerPaths::for_state_dir(store.state_dir());
    let expected_build_dir = paths.build_dir.to_string_lossy().into_owned();
    let cfg = shell_runner();

    // Build 5 distinct broken commits and 5 distinct working commits, checking each in turn.
    let mut results = Vec::new();
    for round in 1..=5 {
        // Broken commit
        fs::write(repo.join("status.txt"), format!("broken-{round}\n")).unwrap();
        let (broken_commit, broken_tree) = commit_all(repo, &format!("broken round {round}"));
        let broken_cmd = if cfg!(windows) {
            format!(
                "if \"%CARGO_TARGET_DIR%\"==\"{expected_build_dir}\" (findstr /c:\"ok-\" status.txt >nul) else (exit /b 1)"
            )
        } else {
            format!(
                "test \"$CARGO_TARGET_DIR\" = \"{expected_build_dir}\" && grep -q '^ok-' status.txt"
            )
        };
        let broken_req = fixture.request(broken_cmd, broken_commit, broken_tree);
        let broken_out = run_check(store, &broken_req, &cfg).expect("run broken check");
        assert_eq!(broken_out.result.outcome, CheckOutcomeKind::CheckFailed);
        assert!(!broken_out.reused);
        results.push(broken_out.result.outcome);

        // Working commit
        fs::write(repo.join("status.txt"), format!("ok-{round}\n")).unwrap();
        let (ok_commit, ok_tree) = commit_all(repo, &format!("ok round {round}"));
        let ok_cmd = if cfg!(windows) {
            format!(
                "if \"%CARGO_TARGET_DIR%\"==\"{expected_build_dir}\" (findstr /c:\"ok-{round}\" status.txt >nul) else (exit /b 1)"
            )
        } else {
            format!(
                "test \"$CARGO_TARGET_DIR\" = \"{expected_build_dir}\" && grep -q '^ok-{round}$' status.txt"
            )
        };
        let ok_req = fixture.request(ok_cmd, ok_commit, ok_tree);
        let ok_out = run_check(store, &ok_req, &cfg).expect("run ok check");
        assert_eq!(ok_out.result.outcome, CheckOutcomeKind::Passed);
        assert!(!ok_out.reused);
        results.push(ok_out.result.outcome);
    }

    assert_eq!(results.len(), 10);
    assert_eq!(
        results
            .iter()
            .filter(|o| **o == CheckOutcomeKind::CheckFailed)
            .count(),
        5
    );
    assert_eq!(
        results
            .iter()
            .filter(|o| **o == CheckOutcomeKind::Passed)
            .count(),
        5
    );
}

#[test]
fn t102_uncommitted_file_fails_in_clean_copy_and_setup_preserves_ignored_folder_and_reruns_on_lockfile_change()
 {
    let fixture = CheckFixture::new(1);
    let store = &fixture.store;
    let repo = &fixture.repo;

    fs::write(repo.join(".gitignore"), "vendor_cache/\n").unwrap();
    fs::write(repo.join("Cargo.lock"), "lock-v1\n").unwrap();
    fs::write(repo.join("app.txt"), "v1\n").unwrap();
    let (c1, t1) = commit_all(repo, "initial");

    // Uncommitted file exists ONLY in caller's repo.
    fs::write(repo.join("local_only.txt"), "secret-uncommitted\n").unwrap();

    let setup_cmd = if cfg!(windows) {
        "(if not exist vendor_cache mkdir vendor_cache) && echo setup-run >> vendor_cache\\runs.log"
    } else {
        "mkdir -p vendor_cache && echo setup-run >> vendor_cache/runs.log"
    };
    let check_uncommitted = if cfg!(windows) {
        "if exist local_only.txt (exit /b 0) else (exit /b 1)"
    } else {
        "test -f local_only.txt"
    };
    let check_runs_1 = if cfg!(windows) {
        "findstr /n \"setup-run\" vendor_cache\\runs.log | findstr /b \"1:\" >nul && (findstr /n \"setup-run\" vendor_cache\\runs.log | findstr /b \"2:\" >nul && exit /b 1 || exit /b 0)"
    } else {
        "test \"$(wc -l < vendor_cache/runs.log | tr -d ' ')\" = \"1\""
    };
    let check_runs_2 = if cfg!(windows) {
        "findstr /n \"setup-run\" vendor_cache\\runs.log | findstr /b \"2:\" >nul && (findstr /n \"setup-run\" vendor_cache\\runs.log | findstr /b \"3:\" >nul && exit /b 1 || exit /b 0)"
    } else {
        "test \"$(wc -l < vendor_cache/runs.log | tr -d ' ')\" = \"2\""
    };

    let cfg = CheckRunnerConfig {
        setup_commands: vec![setup_cmd.to_owned()],
        ..shell_runner()
    };

    // Check requiring uncommitted file MUST fail in clean copy, while setup still runs once.
    let fail_req = fixture.request(check_uncommitted, c1.clone(), t1.clone());
    let out1 = run_check(store, &fail_req, &cfg).expect("uncommitted check");
    assert_eq!(out1.result.outcome, CheckOutcomeKind::CheckFailed);
    assert!(out1.setup_ran, "setup must run on clean-copy creation");

    // Remove uncommitted file so we can commit a non-lockfile change cleanly.
    fs::remove_file(repo.join("local_only.txt")).unwrap();
    fs::write(repo.join("app.txt"), "v2\n").unwrap();
    let (c2, t2) = commit_all(repo, "non-lockfile change");

    // Next run does NOT re-run setup AND can still read the ignored folder installed by setup.
    let read_ignored_req = fixture.request(check_runs_1, c2, t2);
    let out2 = run_check(store, &read_ignored_req, &cfg).expect("read ignored setup product");
    assert_eq!(out2.result.outcome, CheckOutcomeKind::Passed);
    assert!(
        !out2.setup_ran,
        "setup must not re-run when lockfiles did not change"
    );

    // Changing Cargo.lock triggers setup re-run.
    fs::write(repo.join("Cargo.lock"), "lock-v2\n").unwrap();
    let (c3, t3) = commit_all(repo, "lockfile updated");
    let lock_change_req = fixture.request(check_runs_2, c3, t3);
    let out3 = run_check(store, &lock_change_req, &cfg).expect("lockfile change check");
    assert_eq!(out3.result.outcome, CheckOutcomeKind::Passed);
    assert!(out3.setup_ran, "setup must re-run when Cargo.lock changes");
}

#[test]
fn t102_build_dir_limit_exceeded_clears_build_dir_without_touching_caller_files() {
    let fixture = CheckFixture::new(1);
    let store = &fixture.store;
    let repo = &fixture.repo;

    fs::write(repo.join("caller.txt"), "untouched-caller-data\n").unwrap();
    let (c1, t1) = commit_all(repo, "initial");
    fs::write(repo.join("untracked_caller.txt"), "keep-me\n").unwrap();

    // Pre-populate build_dir beyond max_build_dir_bytes (1024 bytes).
    let paths = RunnerPaths::for_state_dir(store.state_dir());
    fs::create_dir_all(&paths.build_dir).unwrap();
    let bloat = paths.build_dir.join("stale.bin");
    fs::write(&bloat, vec![b'X'; 4096]).unwrap();

    let cfg = CheckRunnerConfig {
        max_build_dir_bytes: 1024,
        ..shell_runner()
    };

    let req = fixture.request(
        "test ! -f \"$CARGO_TARGET_DIR/stale.bin\" && test -f caller.txt",
        c1,
        t1,
    );
    let out = run_check(store, &req, &cfg).expect("run after oversized build dir");
    assert!(out.build_dir_cleared, "oversized build dir must be cleared");
    assert_eq!(out.result.outcome, CheckOutcomeKind::Passed);
    assert!(!bloat.exists());
    assert_eq!(
        fs::read_to_string(repo.join("caller.txt")).unwrap(),
        "untouched-caller-data\n"
    );
    assert_eq!(
        fs::read_to_string(repo.join("untracked_caller.txt")).unwrap(),
        "keep-me\n"
    );
}

#[test]
fn gap_mkt_b_1_r004_reuses_stored_pass_without_spawning_and_reruns_on_input_change_or_fresh() {
    let fixture = CheckFixture::new(1);
    let store = &fixture.store;
    let repo = &fixture.repo;
    let counter_file = fixture.root.path().join("invocations.log");

    fs::write(repo.join("lib.rs"), "pub fn ok() -> u32 { 42 }\n").unwrap();
    let (c1, t1) = commit_all(repo, "working");

    let cmd = format!("echo ran >> \"{}\"", counter_file.display());
    let req = fixture.request(cmd, c1, t1);

    let cfg = CheckRunnerConfig {
        program_version_override: Some("tool-1.0".to_owned()),
        ..Default::default()
    };

    // 1st run executes command.
    let r1 = run_check(store, &req, &cfg).expect("first run");
    assert_eq!(r1.result.outcome, CheckOutcomeKind::Passed);
    assert!(!r1.reused);
    assert_eq!(
        fs::read_to_string(&counter_file).unwrap().lines().count(),
        1
    );

    // 2nd identical run reuses stored pass without starting a process.
    let r2 = run_check(store, &req, &cfg).expect("second run");
    assert_eq!(r2.result.outcome, CheckOutcomeKind::Passed);
    assert!(
        r2.reused,
        "identical tree+command+R004 inputs must reuse pass"
    );
    assert_eq!(r2.result.result_id, r1.result.result_id);
    assert_eq!(
        fs::read_to_string(&counter_file).unwrap().lines().count(),
        1,
        "reused pass must not spawn a process"
    );

    // Changing an R004 input (check_env) forces a new attempt.
    let mut env_changed_cfg = cfg.clone();
    env_changed_cfg.check_env = BTreeMap::from([("FEATURE_FLAG".to_owned(), "1".to_owned())]);
    let r3 = run_check(store, &req, &env_changed_cfg).expect("env changed run");
    assert!(!r3.reused);
    assert_eq!(
        fs::read_to_string(&counter_file).unwrap().lines().count(),
        2
    );

    // Changing another R004 input (program_version) forces a new attempt.
    let mut ver_changed_cfg = cfg.clone();
    ver_changed_cfg.program_version_override = Some("tool-2.0".to_owned());
    let r4 = run_check(store, &req, &ver_changed_cfg).expect("version changed run");
    assert!(!r4.reused);
    assert_eq!(
        fs::read_to_string(&counter_file).unwrap().lines().count(),
        3
    );

    // `--fresh` bypasses stored pass AND starts from an empty clean copy.
    let sentinel = r1.clean_copy_dir.join("stale_sentinel.txt");
    fs::write(&sentinel, "should-be-wiped\n").unwrap();
    let mut fresh_cfg = cfg.clone();
    fresh_cfg.fresh = true;
    let r5 = run_check(store, &req, &fresh_cfg).expect("fresh run");
    assert!(!r5.reused, "--fresh must bypass stored pass");
    assert!(
        !sentinel.exists(),
        "--fresh must wipe clean copy and start from an empty copy"
    );
    assert_eq!(
        fs::read_to_string(&counter_file).unwrap().lines().count(),
        4
    );
}

#[test]
fn queued_reuse_returns_the_recorded_result_for_the_requesting_task() {
    let fixture = CheckFixture::new(2);
    let repo = &fixture.repo;
    let store = &fixture.store;
    let config = shell_runner();
    fs::write(repo.join("README.md"), "checked\n").unwrap();
    let (commit, tree) = commit_all(repo, "seed");
    let seed = fixture.request("git diff --check", commit, tree);
    let original = run_check(store, &seed, &config).unwrap();
    assert!(!original.reused);

    // Same tree and command, different owner and commit.
    git(repo, &["commit", "--allow-empty", "-m", "next"]);
    let queued = CheckRequest {
        task_id: fixture.tasks[1].clone(),
        commit_sha: git(repo, &["rev-parse", "HEAD"]),
        ..seed
    };
    let check_id = enqueue_check(store, &queued, false).unwrap();
    let drained = drain_queued_checks(store, repo, &config, &fixture.actor, fixture.now).unwrap();
    assert_eq!(drained.len(), 1);
    let outcome = &drained[0];
    assert!(outcome.reused);
    assert!(outcome.judgment.is_none());
    assert_eq!(outcome.result.task_id, queued.task_id);
    assert_eq!(outcome.result.check_id, Some(check_id));
    assert_eq!(outcome.result.commit_sha, Some(queued.commit_sha));
    assert_eq!(
        outcome.result.reused_from_result_id,
        Some(original.result.result_id)
    );
    assert_eq!(
        store.list_check_results(Some(&queued.task_id)).unwrap(),
        std::slice::from_ref(&outcome.result)
    );
}

#[test]
fn queued_and_restarted_checks_report_post_command_build_errors_without_caching_a_pass() {
    use PendingCheckStatus::{Completed, Queued, Running};

    for status in [Queued, Running] {
        let fixture = CheckFixture::new(1);
        let store = &fixture.store;
        let repo = &fixture.repo;
        let actor = &fixture.actor;
        let now = fixture.now;
        let config = shell_runner();
        fs::write(repo.join("input.txt"), "fixture").unwrap();
        let (commit_sha, tree_sha) = commit_all(repo, "build error");

        // Command two succeeds but leaves a file where the size check expects a directory.
        let build = RunnerPaths::for_state_dir(store.state_dir()).build_dir;
        let command = format!(r#"rmdir "{0}" && echo replaced > "{0}""#, build.display());
        let row = CheckQueuedData {
            check_id: "chk-build-error".to_owned(),
            task_id: fixture.tasks[0].clone(),
            claim_id: None,
            commands: vec!["echo first".to_owned(), command.clone()],
            commit_sha,
            tree_sha,
            status,
            worker_attempts: u32::from(status == Running),
            worker_pid: None,
            fresh: false,
        };
        store.record_check_queued(row, actor.clone(), now).unwrap();

        let reported = if status == Running {
            let mut recoveries =
                recover_interrupted_checks_with_liveness(store, repo, &config, actor, now, |_| {
                    false
                })
                .unwrap();
            assert_eq!(recoveries.len(), 1);
            let RecoveryAction::Restarted(outcome) = recoveries.remove(0).action else {
                panic!("worker should restart on the first interruption")
            };
            outcome.result
        } else {
            let mut drained = drain_queued_checks(store, repo, &config, actor, now).unwrap();
            assert_eq!(drained.len(), 1);
            drained.remove(0).result
        };
        assert!(build.is_file());
        assert_eq!(reported.command, command);
        assert_eq!(reported.outcome, CheckOutcomeKind::CouldNotRun);
        assert!(reported.output_extract.contains("read_dir"));
        assert!(
            store
                .find_reusable_pass(&reported.reuse_key)
                .unwrap()
                .is_none()
        );
        let results = store.list_check_results(None).unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].outcome, CheckOutcomeKind::Passed);
        assert_eq!(results[1], reported);
        let pending = &store.list_pending_checks(None).unwrap()[0];
        assert_eq!(pending.status, Completed);
        assert_eq!(pending.last_event_seq, reported.event_seq);
    }
}

#[test]
fn interrupted_check_stops_if_its_worker_is_replaced_or_cancelled_mid_command() {
    use PendingCheckStatus::{Cancelled, Running, Superseded};
    use std::time::{Duration, Instant};

    // A second Running event represents a different worker taking over the same queue ID.
    for status in [Cancelled, Superseded, Running] {
        let fixture = CheckFixture::new(1);
        let store = &fixture.store;
        let repo = &fixture.repo;
        let (first, script) = if cfg!(windows) {
            (
                "first.cmd",
                "@echo off\r\n\
                 echo ready > \"%ANVIL_MAIN_REPO_DIR%\\started\"\r\n\
                 :wait\r\n\
                 if not exist \"%ANVIL_MAIN_REPO_DIR%\\resume\" goto wait\r\n",
            )
        } else {
            (
                "sh first.cmd",
                "echo ready > \"$ANVIL_MAIN_REPO_DIR/started\"\n\
                 until test -f \"$ANVIL_MAIN_REPO_DIR/resume\"; do sleep 0.01; done\n",
            )
        };
        fs::write(repo.join("first.cmd"), script).unwrap();
        let (commit_sha, tree_sha) = commit_all(repo, "interrupted checks");
        let second = repo.join("second");
        let row = CheckQueuedData {
            check_id: "chk-interrupted".to_owned(),
            task_id: fixture.tasks[0].clone(),
            claim_id: None,
            commands: vec![
                first.to_owned(),
                format!("echo ran > \"{}\"", second.display()),
            ],
            commit_sha,
            tree_sha,
            status: Running,
            worker_attempts: 1,
            worker_pid: None,
            fresh: false,
        };
        let update = |data| store.record_check_queued(data, fixture.actor.clone(), fixture.now);
        update(row.clone()).unwrap();
        let config = CheckRunnerConfig {
            timeout_secs: 10,
            ..shell_runner()
        };
        let (_, key) =
            anvil_actions::checks::build_reuse_inputs(&row.tree_sha, first, &config).unwrap();

        let recovery = std::thread::scope(|scope| {
            let worker = scope.spawn(|| {
                recover_interrupted_checks_with_liveness(
                    store,
                    repo,
                    &config,
                    &fixture.actor,
                    fixture.now,
                    |_| false,
                )
            });
            // A handshake makes the queue change happen strictly inside command one.
            let started = repo.join("started");
            let deadline = Instant::now() + Duration::from_secs(5);
            while !started.exists() && !worker.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
            let in_progress = started.exists();
            let replaced = update(CheckQueuedData {
                status,
                worker_attempts: 2,
                ..row
            });
            fs::write(repo.join("resume"), "resume").unwrap();
            assert!(in_progress, "first command never started");
            replaced.unwrap();
            worker.join().unwrap()
        });
        assert!(
            store.find_reusable_pass(&key).unwrap().is_none(),
            "stale worker published a pass after {status:?}"
        );
        assert!(!second.exists(), "ran the second command after {status:?}");
        assert!(store.list_check_results(None).unwrap().is_empty());
        assert!(recovery.unwrap().is_empty());
        assert_eq!(store.list_pending_checks(None).unwrap()[0].status, status);
    }
}

#[test]
fn gap_mkt_b_2_broken_code_after_pass_never_reuses_stored_pass() {
    let fixture = CheckFixture::new(1);
    let store = &fixture.store;
    let repo = &fixture.repo;

    let cfg = shell_runner();

    fs::write(repo.join("check.txt"), "pass\n").unwrap();
    let (c_pass, t_pass) = commit_all(repo, "passing version");
    let pass_req = fixture.request("grep -q '^pass$' check.txt", c_pass, t_pass);
    let r1 = run_check(store, &pass_req, &cfg).expect("pass run");
    assert_eq!(r1.result.outcome, CheckOutcomeKind::Passed);

    // Broken code changes the tree -> must fail, never reuse old pass.
    fs::write(repo.join("check.txt"), "broken\n").unwrap();
    let (c_fail, t_fail) = commit_all(repo, "broken version");
    let fail_req = CheckRequest {
        commit_sha: c_fail,
        tree_sha: t_fail,
        ..pass_req
    };
    let r2 = run_check(store, &fail_req, &cfg).expect("fail run");
    assert_eq!(r2.result.outcome, CheckOutcomeKind::CheckFailed);
    assert!(!r2.reused);
}

#[test]
fn gap_chk_26_queue_coalesces_per_task_and_r014_interrupted_worker_restarts_once_then_could_not_run()
 {
    let fixture = CheckFixture::new(2);
    let store = &fixture.store;
    let repo = &fixture.repo;
    let t1_id = &fixture.tasks[0];
    let t2_id = fixture.tasks[1].clone();

    let cfg = shell_runner();

    // Claim T001 with a normal lease so we can verify it stays claimed after R014 exhaustion.
    let claim_id = ClaimId::new("CLM-ap-test-001").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: t1_id.clone(),
            claim_id: claim_id.clone(),
            holder: fixture.actor.clone(),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 7200,
            identity: ClaimIdentity::default(),
            now: fixture.now,
        })
        .expect("claim T001");

    // Part A: One task submits two waiting versions; another task submits one.
    fs::write(repo.join("ver.txt"), "t1-old\n").unwrap();
    let (c_old, t_old) = commit_all(repo, "T001 old");
    fs::write(repo.join("ver.txt"), "t1-new\n").unwrap();
    let (c_new, t_new) = commit_all(repo, "T001 new");
    fs::write(repo.join("other.txt"), "t2-ok\n").unwrap();
    let (c_other, t_other) = commit_all(repo, "T002 ok");

    let old_id = enqueue_check(
        store,
        &CheckRequest {
            claim_id: Some(claim_id.clone()),
            ..fixture.request("grep -q '^t1-old$' ver.txt", c_old, t_old)
        },
        false,
    )
    .expect("enqueue T001 old");

    let other_id = enqueue_check(
        store,
        &CheckRequest {
            task_id: t2_id.clone(),
            ..fixture.request("grep -q '^t2-ok$' other.txt", c_other, t_other)
        },
        false,
    )
    .expect("enqueue T002");

    let new_id = enqueue_check(
        store,
        &CheckRequest {
            claim_id: Some(claim_id.clone()),
            ..fixture.request("grep -q '^t1-new$' ver.txt", c_new.clone(), t_new.clone())
        },
        false,
    )
    .expect("enqueue T001 new");

    let drained =
        drain_queued_checks(store, repo, &cfg, &fixture.actor, fixture.now).expect("drain queue");
    assert_eq!(
        drained.len(),
        2,
        "only newest T001 commit and T002 commit should run"
    );

    let pending_after = store.list_pending_checks(None).unwrap();
    let old_row = pending_after.iter().find(|r| r.check_id == old_id).unwrap();
    let new_row = pending_after.iter().find(|r| r.check_id == new_id).unwrap();
    let other_row = pending_after
        .iter()
        .find(|r| r.check_id == other_id)
        .unwrap();
    assert_eq!(old_row.status, PendingCheckStatus::Superseded);
    assert_eq!(new_row.status, PendingCheckStatus::Completed);
    assert_eq!(other_row.status, PendingCheckStatus::Completed);

    // Part B: R014 interrupted worker dies once -> next poll restarts it and reports pass.
    fs::write(repo.join("retry.txt"), "restart-ok\n").unwrap();
    let (c_restart, t_restart) = commit_all(repo, "restartable commit");
    store
        .record_check_queued(
            CheckQueuedData {
                check_id: "chk-die-once".to_owned(),
                task_id: t1_id.clone(),
                claim_id: Some(claim_id.clone()),
                commands: vec!["grep -q '^restart-ok$' retry.txt".to_owned()],
                commit_sha: c_restart,
                tree_sha: t_restart,
                status: PendingCheckStatus::Running,
                worker_attempts: 1,
                worker_pid: Some(999_991),
                fresh: false,
            },
            fixture.actor.clone(),
            fixture.now,
        )
        .expect("record first crashed worker");

    let rec1 = recover_interrupted_checks_with_liveness(
        store,
        repo,
        &cfg,
        &fixture.actor,
        fixture.now,
        |_| false,
    )
    .expect("recover once");
    assert_eq!(rec1.len(), 1);
    match &rec1[0].action {
        RecoveryAction::Restarted(out) => {
            assert_eq!(out.result.outcome, CheckOutcomeKind::Passed);
        }
        other => panic!("expected Restarted, got {other:?}"),
    }

    // Part C: R014 worker dies a second time on a commit -> could_not_run + submit --wait + task still claimed.
    fs::write(repo.join("retry.txt"), "die-twice\n").unwrap();
    let (c_twice, t_twice) = commit_all(repo, "crash twice commit");
    store
        .record_check_queued(
            CheckQueuedData {
                check_id: "chk-die-twice".to_owned(),
                task_id: t1_id.clone(),
                claim_id: Some(claim_id),
                commands: vec!["grep -q '^die-twice$' retry.txt".to_owned()],
                commit_sha: c_twice,
                tree_sha: t_twice,
                status: PendingCheckStatus::Running,
                worker_attempts: 2,
                worker_pid: Some(999_992),
                fresh: false,
            },
            fixture.actor.clone(),
            fixture.now,
        )
        .expect("record second crashed worker");

    let rec2 = recover_interrupted_checks_with_liveness(
        store,
        repo,
        &cfg,
        &fixture.actor,
        fixture.now,
        |_| false,
    )
    .expect("recover exhausted");
    assert_eq!(rec2.len(), 1);
    match &rec2[0].action {
        RecoveryAction::ExhaustedCouldNotRun {
            result_id,
            next_step,
            task_still_claimed,
        } => {
            assert!(
                *task_still_claimed,
                "T001 must remain claimed with normal lease"
            );
            assert!(
                next_step.contains("submit --wait"),
                "expected submit --wait in next_step, got {next_step}"
            );
            let stored = store
                .list_check_results(Some(t1_id))
                .unwrap()
                .into_iter()
                .find(|r| r.result_id == *result_id)
                .expect("stored could_not_run result");
            assert_eq!(stored.outcome, CheckOutcomeKind::CouldNotRun);
        }
        other => panic!("expected ExhaustedCouldNotRun, got {other:?}"),
    }

    let task = store.get_task(t1_id).unwrap();
    assert_eq!(task.status, TaskStatus::Claimed);
}

#[test]
fn f003_f004_f008_f009_security_hardening_regressions() {
    let fixture = CheckFixture::new(1);
    let store = &fixture.store;
    let repo = &fixture.repo;
    let t1_id = &fixture.tasks[0];

    // Commit 1 (non-tip historical commit) + Commit 2 (tip) so we verify non-tip fetch (F004).
    fs::write(repo.join("v.txt"), "commit-one\n").unwrap();
    let (c1, t1) = commit_all(repo, "commit one");
    fs::write(repo.join("v.txt"), "commit-two\n").unwrap();
    let (c2, t2) = commit_all(repo, "commit two");

    // F003: `./scripts/check` must NOT be executed during `build_reuse_inputs` and gets "unknown".
    let probe_marker = fixture.root.path().join("must_not_run.marker");
    let script_path = repo.join("local_probe.sh");
    fs::write(
        &script_path,
        format!("#!/bin/sh\necho bad > \"{}\"\n", probe_marker.display()),
    )
    .unwrap();
    let cfg_default = CheckRunnerConfig::default();
    let (inputs, _key) =
        anvil_actions::checks::build_reuse_inputs(&t1, "./local_probe.sh", &cfg_default)
            .expect("build_reuse_inputs for project script");
    assert_eq!(inputs.program_version, "unknown");
    assert!(
        !probe_marker.exists(),
        "project script must never be probed"
    );

    // F004: Fetching non-tip commit `c1` succeeds under default Git config.
    let cfg = shell_runner();
    let non_tip_req = fixture.request("grep -q '^commit-one$' v.txt", c1, t1);
    let non_tip_out = run_check(store, &non_tip_req, &cfg).expect("non-tip commit fetch");
    assert_eq!(non_tip_out.result.outcome, CheckOutcomeKind::Passed);

    // F009 / @rev-security: Blocked env vars and reserved isolation vars in `check_env` fail closed.
    for forbidden in [
        "CARGO_TARGET_DIR",
        "ANVIL_MAIN_REPO_DIR",
        "LD_PRELOAD",
        "PYTEST_ADDOPTS",
    ] {
        let mut bad_cfg = cfg.clone();
        bad_cfg.check_env = BTreeMap::from([(forbidden.to_owned(), "/tmp/evil".to_owned())]);
        let bad_req = fixture.request("grep -q '^commit-two$' v.txt", c2.clone(), t2.clone());
        assert!(
            run_check(store, &bad_req, &bad_cfg).is_err(),
            "check_env with `{forbidden}` must fail closed"
        );
    }

    // @rev-security #2: Tracked symlink escaping `clean_copy_dir` in `working_dir_rel` is refused.
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink("/tmp", repo.join("escape_link")).unwrap();
        let (c_sym, t_sym) = commit_all(repo, "add escaping symlink");
        let sym_cfg = CheckRunnerConfig {
            working_dir_rel: "escape_link".to_owned(),
            ..shell_runner()
        };
        let sym_req = fixture.request("pwd", c_sym, t_sym);
        assert!(
            run_check(store, &sym_req, &sym_cfg).is_err(),
            "working_dir_rel symlink escaping clean copy must be refused"
        );
    }

    // F008: R014 exhaustion preserves `pending_checks.status == Cancelled` after recording CouldNotRun.
    store
        .record_check_queued(
            CheckQueuedData {
                check_id: "chk-cancel-preserved".to_owned(),
                task_id: t1_id.clone(),
                claim_id: None,
                commands: vec!["grep -q '^commit-two$' v.txt".to_owned()],
                commit_sha: c2,
                tree_sha: t2,
                status: PendingCheckStatus::Running,
                worker_attempts: 2,
                worker_pid: Some(999_993),
                fresh: false,
            },
            fixture.actor.clone(),
            fixture.now,
        )
        .expect("record exhausted running check");
    let rec = recover_interrupted_checks_with_liveness(
        store,
        repo,
        &cfg,
        &fixture.actor,
        fixture.now,
        |_| false,
    )
    .expect("recover exhausted");
    assert_eq!(rec.len(), 1);
    let row = store
        .list_pending_checks(Some(t1_id))
        .unwrap()
        .into_iter()
        .find(|r| r.check_id == "chk-cancel-preserved")
        .expect("pending row");
    assert_eq!(
        row.status,
        PendingCheckStatus::Cancelled,
        "R014 exhaustion must preserve Cancelled status in pending_checks"
    );
}

#[test]
fn r2_f001_f002_f003_f005_f006_regressions() {
    let fixture = CheckFixture::new(2);
    let store = &fixture.store;
    let repo = &fixture.repo;
    let t1_id = &fixture.tasks[0];
    let t2_id = fixture.tasks[1].clone();

    fs::write(repo.join("ok.txt"), "pass\n").unwrap();
    let (c1, t1) = commit_all(repo, "initial");

    // F001: Concurrent first-time `run_check` calls racing on `create_private_dir(&paths.root_dir)`
    // must both succeed cleanly without `AlreadyExists` failure.
    let cfg = shell_runner();
    let mut handles = Vec::new();
    for _ in 0..4 {
        let state_clone = store.state_dir().to_owned();
        let req = fixture.request("grep -q '^pass$' ok.txt", c1.clone(), t1.clone());
        let cfg_clone = cfg.clone();
        handles.push(std::thread::spawn(move || {
            let st = Store::open(&state_clone).unwrap();
            run_check(&st, &req, &cfg_clone).expect("concurrent run_check must succeed")
        }));
    }
    for h in handles {
        let out = h.join().unwrap();
        assert_eq!(out.result.outcome, CheckOutcomeKind::Passed);
    }

    // F002a: Multi-command pending check failing on command 1 of 2 records exactly ONE
    // `check_results` row for that failure and marks the pending row `Completed`.
    let before_count = store.list_check_results(Some(t1_id)).unwrap().len();
    store
        .record_check_queued(
            CheckQueuedData {
                check_id: "chk-multi-fail-early".to_owned(),
                task_id: t1_id.clone(),
                claim_id: None,
                commands: vec![
                    "grep -q '^nope$' ok.txt".to_owned(),
                    "grep -q '^pass$' ok.txt".to_owned(),
                ],
                commit_sha: c1.clone(),
                tree_sha: t1.clone(),
                status: PendingCheckStatus::Queued,
                worker_attempts: 0,
                worker_pid: None,
                fresh: false,
            },
            fixture.actor.clone(),
            fixture.now,
        )
        .unwrap();

    // F002b: Malformed queued row (invalid tree_sha) cannot form R004 reuse inputs -> transitions
    // to `Cancelled` without stranding in `Running` AND does not block T002 in the queue.
    store
        .record_check_queued(
            CheckQueuedData {
                check_id: "chk-malformed".to_owned(),
                task_id: t2_id.clone(),
                claim_id: None,
                commands: vec!["grep -q '^pass$' ok.txt".to_owned()],
                commit_sha: "not-a-valid-oid".to_owned(),
                tree_sha: "not-a-valid-tree".to_owned(),
                status: PendingCheckStatus::Queued,
                worker_attempts: 0,
                worker_pid: None,
                fresh: false,
            },
            fixture.actor.clone(),
            fixture.now,
        )
        .unwrap();

    let drained =
        drain_queued_checks(store, repo, &cfg, &fixture.actor, fixture.now).expect("drain queue");
    assert_eq!(drained.len(), 1);
    assert_eq!(drained[0].result.outcome, CheckOutcomeKind::CheckFailed);
    let after_count = store.list_check_results(Some(t1_id)).unwrap().len();
    assert_eq!(
        after_count,
        before_count + 1,
        "early multi-command failure must not record duplicate check_results rows"
    );
    let multi_row = store
        .list_pending_checks(Some(t1_id))
        .unwrap()
        .into_iter()
        .find(|r| r.check_id == "chk-multi-fail-early")
        .unwrap();
    assert_eq!(multi_row.status, PendingCheckStatus::Completed);
    assert_eq!(multi_row.last_event_seq, drained[0].result.event_seq);
    let malformed_row = store
        .list_pending_checks(Some(&t2_id))
        .unwrap()
        .into_iter()
        .find(|r| r.check_id == "chk-malformed")
        .unwrap();
    assert_eq!(
        malformed_row.status,
        PendingCheckStatus::Cancelled,
        "malformed row must be cancelled rather than stranded in Running"
    );

    // F003: Repeated `--fresh` runs on identical (task, commit) produce distinct `result_id`s.
    let fresh_cfg = CheckRunnerConfig {
        fresh: true,
        ..shell_runner()
    };
    let req_fresh = fixture.request("grep -q '^pass$' ok.txt", c1.clone(), t1.clone());
    let f1 = run_check(store, &req_fresh, &fresh_cfg).unwrap();
    let f2 = run_check(store, &req_fresh, &fresh_cfg).unwrap();
    assert_ne!(f1.result.result_id, f2.result.result_id);

    // F005: Symlinked lockfile in repo is skipped (not followed outside clean copy).
    #[cfg(unix)]
    {
        let external_secret = fixture.root.path().join("external.secret");
        fs::write(&external_secret, "do-not-read-me\n").unwrap();
        std::os::unix::fs::symlink(&external_secret, repo.join("Cargo.lock")).unwrap();
        let (c_sym, t_sym) = commit_all(repo, "symlinked Cargo.lock");
        let setup_cfg = CheckRunnerConfig {
            setup_commands: vec!["true".to_owned()],
            ..shell_runner()
        };
        let sym_req = fixture.request("grep -q '^pass$' ok.txt", c_sym, t_sym);
        let out = run_check(store, &sym_req, &setup_cfg)
            .expect("symlinked lockfile must be safely skipped");
        assert_eq!(out.result.outcome, CheckOutcomeKind::Passed);
    }

    // F006: Allowlisted tool returning non-zero exit (e.g. missing binary or failure) yields "unknown".
    let missing_ver = anvil_actions::checks::probe_program_version("poetry run pytest");
    // Either poetry is installed and exited 0 (valid version) or missing/non-zero -> "unknown",
    // never a shell error message like "not found".
    assert!(
        !missing_ver.to_ascii_lowercase().contains("not found"),
        "probe_program_version must never return shell error text: {missing_ver}"
    );
}

#[test]
fn r3_f001_invalid_check_env_fails_fast_without_cancelling_pending_rows() {
    let fixture = CheckFixture::new(2);
    let store = &fixture.store;
    let repo = &fixture.repo;
    let t1_id = &fixture.tasks[0];
    let t2_id = fixture.tasks[1].clone();

    fs::write(repo.join("ok.txt"), "pass\n").unwrap();
    let (c1, t1) = commit_all(repo, "initial");

    // Seed one valid Queued row (T1) and one dead Running row (T2).
    store
        .record_check_queued(
            CheckQueuedData {
                check_id: "chk-valid-queued".to_owned(),
                task_id: t1_id.clone(),
                claim_id: None,
                commands: vec!["grep -q '^pass$' ok.txt".to_owned()],
                commit_sha: c1.clone(),
                tree_sha: t1.clone(),
                status: PendingCheckStatus::Queued,
                worker_attempts: 0,
                worker_pid: None,
                fresh: false,
            },
            fixture.actor.clone(),
            fixture.now,
        )
        .unwrap();
    store
        .record_check_queued(
            CheckQueuedData {
                check_id: "chk-valid-running".to_owned(),
                task_id: t2_id.clone(),
                claim_id: None,
                commands: vec!["grep -q '^pass$' ok.txt".to_owned()],
                commit_sha: c1,
                tree_sha: t1,
                status: PendingCheckStatus::Running,
                worker_attempts: 1,
                worker_pid: Some(999_994),
                fresh: false,
            },
            fixture.actor.clone(),
            fixture.now,
        )
        .unwrap();

    for forbidden in ["CARGO_TARGET_DIR", "LD_PRELOAD"] {
        let bad_cfg = CheckRunnerConfig {
            check_env: BTreeMap::from([(forbidden.to_owned(), "/tmp/bad".to_owned())]),
            ..shell_runner()
        };

        let drain_err = drain_queued_checks(store, repo, &bad_cfg, &fixture.actor, fixture.now)
            .expect_err("drain_queued_checks must fail fast on blocked/reserved check_env");
        assert!(
            matches!(
                drain_err,
                anvil_actions::checks::CheckError::InvalidInput(_)
            ),
            "expected InvalidInput, got {drain_err:?}"
        );

        let rec_err = recover_interrupted_checks_with_liveness(
            store,
            repo,
            &bad_cfg,
            &fixture.actor,
            fixture.now,
            |_| false,
        )
        .expect_err("recover_interrupted_checks must fail fast on blocked/reserved check_env");
        assert!(
            matches!(rec_err, anvil_actions::checks::CheckError::InvalidInput(_)),
            "expected InvalidInput, got {rec_err:?}"
        );
    }

    // Both pending rows must remain completely untouched (NOT cancelled or mutated).
    let q_row = store
        .list_pending_checks(Some(t1_id))
        .unwrap()
        .into_iter()
        .find(|r| r.check_id == "chk-valid-queued")
        .unwrap();
    assert_eq!(q_row.status, PendingCheckStatus::Queued);

    let r_row = store
        .list_pending_checks(Some(&t2_id))
        .unwrap()
        .into_iter()
        .find(|r| r.check_id == "chk-valid-running")
        .unwrap();
    assert_eq!(r_row.status, PendingCheckStatus::Running);
}

#[test]
fn r4_f001_f003_fresh_multicommand_bypasses_reuse_for_cmd2_and_os_includes_arch() {
    let fixture = CheckFixture::new(1);
    let store = &fixture.store;
    let repo = &fixture.repo;
    let t1_id = &fixture.tasks[0];
    let cmd2_counter = fixture.root.path().join("cmd2_runs.log");

    fs::write(repo.join("ok.txt"), "pass\n").unwrap();
    let (c1, t1) = commit_all(repo, "initial");

    let cfg = shell_runner();

    // F003: `build_reuse_inputs` records `os` as `<os>-<arch>` (e.g. `linux-x86_64`).
    let (inputs, _) = anvil_actions::checks::build_reuse_inputs(&t1, "cargo test", &cfg).unwrap();
    assert_eq!(
        inputs.os,
        format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH)
    );

    // F001: Pre-seed a cached passing result for command 2.
    let cmd2 = format!("echo ran >> \"{}\"", cmd2_counter.display());
    let seed_req = fixture.request(cmd2.clone(), c1.clone(), t1.clone());
    let seeded = run_check(store, &seed_req, &cfg).expect("seed cmd2 pass");
    assert_eq!(seeded.result.outcome, CheckOutcomeKind::Passed);
    assert_eq!(
        fs::read_to_string(&cmd2_counter).unwrap().lines().count(),
        1
    );

    // Enqueue a 2-command `--fresh` pending check where command 2 matches the cached pass.
    store
        .record_check_queued(
            CheckQueuedData {
                check_id: "chk-fresh-multi".to_owned(),
                task_id: t1_id.clone(),
                claim_id: None,
                commands: vec!["grep -q '^pass$' ok.txt".to_owned(), cmd2],
                commit_sha: c1,
                tree_sha: t1,
                status: PendingCheckStatus::Queued,
                worker_attempts: 0,
                worker_pid: None,
                fresh: true,
            },
            fixture.actor.clone(),
            fixture.now,
        )
        .unwrap();

    let drained = drain_queued_checks(store, repo, &cfg, &fixture.actor, fixture.now)
        .expect("drain fresh multi");
    assert_eq!(drained.len(), 1);
    assert_eq!(drained[0].result.outcome, CheckOutcomeKind::Passed);
    let pending = &store.list_pending_checks(Some(t1_id)).unwrap()[0];
    assert_eq!(pending.status, PendingCheckStatus::Completed);
    assert_eq!(pending.last_event_seq, drained[0].result.event_seq);
    assert!(
        !drained[0].reused,
        "command 2 of a --fresh multi-command check must NOT reuse cached pass"
    );
    assert_eq!(
        fs::read_to_string(&cmd2_counter).unwrap().lines().count(),
        2,
        "command 2 must actually execute under --fresh"
    );
}

#[test]
fn approved_checks_respect_closing_read_only_mode() {
    use anvil_actions::CLOSING_GUARD_ENV_VAR;
    use anvil_actions::checks::{ApprovedChecksRequest, CheckError, run_approved_checks_for_task};
    use std::process::Command;

    // Exercise both modes without changing the environment of parallel tests.
    const CHILD: &str = "ANVIL_TEST_APPROVED_CHECKS_CHILD";
    let Ok(mode) = std::env::var(CHILD) else {
        for closing in ["0", "1"] {
            let output = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "approved_checks_respect_closing_read_only_mode"])
                .env(CHILD, closing)
                .env(CLOSING_GUARD_ENV_VAR, closing)
                .output()
                .unwrap();
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("1 passed;"),
                "closing={closing}: {output:?}"
            );
        }
        return;
    };

    let fixture = CheckFixture::new(0);
    let store = &fixture.store;
    let marker = fixture.repo.join("executed");
    let (command, script) = if cfg!(windows) {
        (
            "scripts\\check.cmd",
            "@echo off\r\necho ran > \"%ANVIL_MAIN_REPO_DIR%\\executed\"\r\n",
        )
    } else {
        (
            "./scripts/check",
            "#!/bin/sh\necho ran > \"$ANVIL_MAIN_REPO_DIR/executed\"\n",
        )
    };
    fs::create_dir(fixture.repo.join("scripts")).unwrap();
    let path = fixture.repo.join(command);
    fs::write(&path, script).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let task_id = store
        .add_small_task(
            "Check the closing guard",
            command,
            &[],
            fixture.actor.clone(),
            fixture.now,
        )
        .unwrap();
    let (commit_sha, tree_sha) = commit_all(&fixture.repo, "fixture");
    let request = ApprovedChecksRequest {
        task_id,
        claim_id: None,
        commit_sha,
        tree_sha,
        source_repo_dir: fixture.repo,
        actor: fixture.actor,
        now: fixture.now,
    };
    let events = fs::read(store.events_log_path()).unwrap();
    let result = run_approved_checks_for_task(store, &request, &shell_runner());
    if mode == "1" {
        assert!(!marker.exists(), "closing reviewer ran an approved command");
        assert!(matches!(result, Err(CheckError::ClosingReviewReadOnly(_))));
        assert!(
            !RunnerPaths::for_state_dir(store.state_dir())
                .root_dir
                .exists()
        );
        assert!(store.list_check_results(None).unwrap().is_empty());
        assert_eq!(fs::read(store.events_log_path()).unwrap(), events);
    } else {
        let outcomes = result.unwrap();
        assert_eq!(outcomes.len(), 1);
        assert_eq!(outcomes[0].result.outcome, CheckOutcomeKind::Passed);
        assert!(marker.is_file());
        assert_eq!(
            store.list_check_results(None).unwrap(),
            [outcomes[0].result.clone()]
        );
    }
}

#[test]
fn t104_approved_checks_execute_only_approved_commands_and_fail_closed_when_approved_snapshot_missing()
 {
    use anvil_actions::checks::{
        ApprovedChecksRequest, resolve_approved_check_commands, run_approved_checks_for_task,
    };
    use anvil_actions::plan::{approve, plan_approved};
    use anvil_core::{ApprovalAuthority, PrdId, VerificationContract, parse_prd};
    use anvil_store::{CreateTaskInput, ParsedPrdSyncMetadata};

    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let state_dir = tmp.path().join("state");
    repo::init(&repo);
    fs::write(repo.join("hello.txt"), "v1\n").unwrap();
    let (commit_sha, tree_sha) = commit_all(&repo, "initial");

    let actor = ActorId::new("check-tester").unwrap();
    let ts = Timestamp::now();
    let store = Store::init(
        &state_dir,
        ProjectId::new("t104-checks").unwrap(),
        "T104 Checks",
        actor.clone(),
        ts,
        EvidenceGatePolicy::default(),
    )
    .unwrap();

    let prd_id = PrdId::new("PRD-check-approved").unwrap();
    let approved_marker = tmp.path().join("approved_ran.txt");
    let unapproved_marker = tmp.path().join("unapproved_ran.txt");
    let approved_cmd = format!("echo approved >> {}", approved_marker.display());
    let unapproved_cmd = format!("echo unapproved >> {}", unapproved_marker.display());

    let v1_md = format!(
        "\
# Project: Approved Checks v1

## Summary

Run only approved verification commands.

## Goals

- Never run commands from unapproved drafts or edited files.

## Requirements

- R001: Execute only approved verification commands.

## Features

### F001: Checks

**Requirements:** R001

## Tasks

### T001: Run approved check

**Feature:** F001
**Priority:** high
**Acceptance criteria:**
- Only the approved command runs.
**Verification:**
- `test -f hello.txt`
- `{approved_cmd}`
"
    );
    let v2_unapproved_md = format!("{v1_md}- `{unapproved_cmd}`\n");

    let parsed_v1 = parse_prd(&v1_md).unwrap();
    store
        .sync_prd_bytes(
            prd_id.clone(),
            v1_md.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parsed_v1),
            actor.clone(),
            ts,
        )
        .unwrap();
    let authority = ApprovalAuthority::human_confirmed(actor.clone());
    let inspected_v1 = store.get_prd(&prd_id).unwrap();
    approve(
        &store,
        &inspected_v1,
        None,
        Some(&authority),
        actor.clone(),
        ts,
    )
    .unwrap();

    let planned = plan_approved(&store, &prd_id, false, actor.clone(), ts).unwrap();
    let task_id = planned.created_tasks[0].clone();

    // Sync an unapproved draft rev 2 that adds `unapproved_cmd`, AND delete the editable file.
    let parsed_v2 = parse_prd(&v2_unapproved_md).unwrap();
    store
        .sync_prd_bytes(
            prd_id.clone(),
            v2_unapproved_md.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parsed_v2),
            actor.clone(),
            ts.checked_add_secs(5).unwrap(),
        )
        .unwrap();
    let managed = store.managed_prd_path(&prd_id);
    fs::remove_file(&managed).unwrap();

    let resolved = resolve_approved_check_commands(&store, &task_id).unwrap();
    assert_eq!(
        resolved,
        vec!["test -f hello.txt".to_owned(), approved_cmd.clone()]
    );

    let cfg = CheckRunnerConfig {
        program_version_override: Some("test-1.0".to_owned()),
        ..CheckRunnerConfig::default()
    };
    let outcomes = run_approved_checks_for_task(
        &store,
        &ApprovedChecksRequest {
            task_id: task_id.clone(),
            claim_id: None,
            commit_sha: commit_sha.clone(),
            tree_sha: tree_sha.clone(),
            source_repo_dir: repo.clone(),
            actor: actor.clone(),
            now: ts.checked_add_secs(10).unwrap(),
        },
        &cfg,
    )
    .expect("approved check must run from stored snapshot");
    assert_eq!(outcomes.len(), 2);
    assert!(
        outcomes
            .iter()
            .all(|o| o.result.outcome == CheckOutcomeKind::Passed)
    );
    assert!(
        approved_marker.exists(),
        "approved check must have executed"
    );
    assert!(
        !unapproved_marker.exists(),
        "unapproved draft check must NEVER execute"
    );

    // Historical/legacy approved PRD missing `approved_markdown` while a valid decoy file exists
    // on disk: check resolution and execution must fail closed without loading the fallback file.
    let missing_prd = PrdId::new("PRD-missing-check-md").unwrap();
    store
        .create_prd(
            missing_prd.clone(),
            "Historical Check PRD",
            anvil_core::sha256_hex(v1_md.as_bytes()),
            actor.clone(),
            ts.checked_add_secs(12).unwrap(),
        )
        .unwrap();
    store
        .transition_prd(
            &missing_prd,
            anvil_core::PrdStatus::Reviewed,
            None,
            None,
            actor.clone(),
            ts.checked_add_secs(13).unwrap(),
        )
        .unwrap();
    store
        .transition_prd(
            &missing_prd,
            anvil_core::PrdStatus::Approved,
            None,
            Some(&authority),
            actor.clone(),
            ts.checked_add_secs(14).unwrap(),
        )
        .unwrap();
    let missing_task = TaskId::new("missing-check-md:T001").unwrap();
    store
        .create_task(
            CreateTaskInput {
                task_id: missing_task.clone(),
                prd_id: missing_prd.clone(),
                title: "Historical task".to_owned(),
                acceptance_criteria: vec!["Fails closed when approved text is missing".to_owned()],
                conflict_files: Vec::new(),
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: VerificationContract {
                    required_commands: vec![approved_cmd.clone()],
                    ..VerificationContract::default()
                },
            },
            actor.clone(),
            ts.checked_add_secs(15).unwrap(),
        )
        .unwrap();
    let decoy_managed = store.managed_prd_path(&missing_prd);
    fs::write(&decoy_managed, &v1_md).unwrap();

    assert!(
        resolve_approved_check_commands(&store, &missing_task).is_err(),
        "missing approved_markdown must fail closed without loading editable fallback"
    );
    assert!(
        run_approved_checks_for_task(
            &store,
            &ApprovedChecksRequest {
                task_id: missing_task,
                claim_id: None,
                commit_sha: commit_sha.clone(),
                tree_sha: tree_sha.clone(),
                source_repo_dir: repo.clone(),
                actor: actor.clone(),
                now: ts.checked_add_secs(16).unwrap()
            },
            &cfg,
        )
        .is_err()
    );

    // F001 & F005: Persisted `add_task_check` mutations are preserved in `resolve_approved_check_commands`,
    // and multi-command `--fresh` execution re-runs command 2 instead of reusing a cached pass.
    let cmd2_counter = tmp.path().join("cmd2_fresh_count.txt");
    let cmd2 = format!("echo run >> {}", cmd2_counter.display());
    store
        .add_task_check(
            &task_id,
            &cmd2,
            actor.clone(),
            ts.checked_add_secs(17).unwrap(),
        )
        .unwrap();
    let with_added = resolve_approved_check_commands(&store, &task_id).unwrap();
    assert_eq!(
        with_added,
        vec![
            "test -f hello.txt".to_owned(),
            approved_cmd.clone(),
            cmd2.clone(),
        ]
    );

    // Seed pass for both commands (command 2 executes once).
    let first_batch = run_approved_checks_for_task(
        &store,
        &ApprovedChecksRequest {
            task_id: task_id.clone(),
            claim_id: None,
            commit_sha: commit_sha.clone(),
            tree_sha: tree_sha.clone(),
            source_repo_dir: repo.clone(),
            actor: actor.clone(),
            now: ts.checked_add_secs(18).unwrap(),
        },
        &cfg,
    )
    .unwrap();
    assert_eq!(first_batch.len(), 3);
    assert_eq!(
        fs::read_to_string(&cmd2_counter).unwrap().lines().count(),
        1
    );

    // Re-run with `--fresh`: command 2 MUST bypass reuse and execute a second time.
    let fresh_cfg = CheckRunnerConfig { fresh: true, ..cfg };
    let fresh_batch = run_approved_checks_for_task(
        &store,
        &ApprovedChecksRequest {
            task_id,
            claim_id: None,
            commit_sha,
            tree_sha,
            source_repo_dir: repo,
            actor,
            now: ts.checked_add_secs(19).unwrap(),
        },
        &fresh_cfg,
    )
    .unwrap();
    assert_eq!(fresh_batch.len(), 3);
    assert!(
        !fresh_batch[2].reused,
        "command 2 under --fresh must NOT reuse cached pass"
    );
    assert_eq!(
        fs::read_to_string(&cmd2_counter).unwrap().lines().count(),
        2,
        "command 2 must execute again under --fresh"
    );
}
