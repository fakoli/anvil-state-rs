#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! TDD suite for `v0.6-delivery-closing:T001` ("Notice when a whole PRD has landed").
//!
//! Exercises landing detection, controlled-clock 10m polling against a real local bare Git remote,
//! 10-way concurrent idempotency, dead-waiter restart, rejection supersession + replacement,
//! unrelated commit / unplanned task immunity, 24h unlanded notice, 3-fetch-failure notice,
//! 7-day waiter expiry + recheck, withdrawn/blocked rules, and replay parity.

use std::cell::Cell;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use anvil_actions::closing::{
    CLOSING_MAX_WAIT_SECS, CLOSING_POLL_INTERVAL_SECS, CLOSING_UNLANDED_NOTICE_SECS, ClosingClock,
    ClosingWaiterConfig, ClosingWaiterEnsureOutcome, NOTICE_CLOSING_FETCH_FAILED,
    NOTICE_CLOSING_UNLANDED_24H, NOTICE_CLOSING_WAIT_EXPIRED, PrdClosingReadiness,
    PrdDeliveryState, assess_prd_closing, compute_prd_delivery_status_with_pid_check,
    ensure_closing_waiter_running, inspect_closing_waiter, poll_closing_once,
    record_due_reviews_if_landed, record_manual_closing_due, record_manual_closing_due_outcome,
    run_closing_waiter_loop,
};
use anvil_core::{
    ActorId, ApprovalAuthority, CheckCompletedData, CheckOutcomeKind, CheckReuseInputs, ClaimId,
    ClosingReviewStatus, EvidenceGatePolicy, PrdId, PrdStatus, ProjectId, TaskId, TaskStatus,
    Timestamp, VerificationContract, inspect_doctor_notices, parse_prd,
};
use anvil_store::{ClaimIdentity, ClaimTaskInput, CreateTaskInput, ParsedPrdSyncMetadata, Store};

fn claim_for_test(
    store: &Store,
    task_id: &TaskId,
    holder: ActorId,
    claim_name: &str,
    now: Timestamp,
) -> ClaimId {
    let claim_id = ClaimId::new(claim_name).unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: task_id.clone(),
            claim_id: claim_id.clone(),
            holder,
            lease_ttl_secs: 3600,
            max_claim_age_secs: 7200,
            identity: ClaimIdentity::default(),
            now,
        })
        .unwrap();
    claim_id
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Anvil Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.test")
        .env("GIT_COMMITTER_NAME", "Anvil Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.test")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} in {} failed:\nstdout: {}\nstderr: {}",
        args,
        dir.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

struct RemoteRepoFixture {
    _tmp: tempfile::TempDir,
    bare_remote: std::path::PathBuf,
    local_repo: std::path::PathBuf,
    pusher_repo: std::path::PathBuf,
    state_dir: std::path::PathBuf,
    store: Store,
    lead: ActorId,
    runner: ActorId,
    t0: Timestamp,
}

impl RemoteRepoFixture {
    fn new(project_name: &str) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let bare_remote = tmp.path().join("origin.git");
        let local_repo = tmp.path().join("local");
        let pusher_repo = tmp.path().join("pusher");
        let state_dir = tmp.path().join(".anvil-rs");

        fs::create_dir_all(&bare_remote).unwrap();
        git(&bare_remote, &["init", "--bare", "-b", "main"]);

        git(
            tmp.path(),
            &[
                "clone",
                bare_remote.to_str().unwrap(),
                local_repo.to_str().unwrap(),
            ],
        );
        git(&local_repo, &["checkout", "-b", "main"]);
        fs::write(local_repo.join("README.md"), "# test\n").unwrap();
        git(&local_repo, &["add", "README.md"]);
        git(&local_repo, &["commit", "-m", "initial commit"]);
        git(&local_repo, &["push", "-u", "origin", "main"]);

        git(
            tmp.path(),
            &[
                "clone",
                bare_remote.to_str().unwrap(),
                pusher_repo.to_str().unwrap(),
            ],
        );
        git(&pusher_repo, &["checkout", "main"]);

        let t0 = Timestamp::parse_rfc3339_z("2026-12-15T10:00:00Z").unwrap();
        let lead = ActorId::new("human:lead").unwrap();
        let runner = ActorId::new("anvil:closing-waiter").unwrap();
        let store = Store::init(
            &state_dir,
            ProjectId::new(project_name).unwrap(),
            project_name,
            lead.clone(),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();

        Self {
            _tmp: tmp,
            bare_remote,
            local_repo,
            pusher_repo,
            state_dir,
            store,
            lead,
            runner,
            t0,
        }
    }

    fn create_approved_prd(&self, prd_name: &str, secs: i64) -> PrdId {
        let prd_id = PrdId::new(prd_name).unwrap();
        let md = format!(
            "# {prd_name}\n\n## Summary\nTest PRD {prd_name}.\n\n## Goals\n- Ship reliably.\n\n## Requirements\n- **R001**: End-to-end delivery works.\n"
        );
        let parsed = parse_prd(&md).unwrap();
        self.store
            .sync_prd_bytes(
                prd_id.clone(),
                md.as_bytes(),
                ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
                self.lead.clone(),
                self.t0.checked_add_secs(secs).unwrap(),
            )
            .unwrap();
        self.store
            .transition_prd(
                &prd_id,
                PrdStatus::Reviewed,
                Some("reviewed".to_owned()),
                None,
                self.lead.clone(),
                self.t0.checked_add_secs(secs + 1).unwrap(),
            )
            .unwrap();
        let auth = ApprovalAuthority::human_confirmed(self.lead.clone());
        self.store
            .transition_prd(
                &prd_id,
                PrdStatus::Approved,
                Some("approved".to_owned()),
                Some(&auth),
                self.lead.clone(),
                self.t0.checked_add_secs(secs + 2).unwrap(),
            )
            .unwrap();
        prd_id
    }

    fn create_done_task_at_commit(
        &self,
        prd_id: &PrdId,
        task_name: &str,
        commit_sha: &str,
        tree_sha: &str,
        secs: i64,
    ) -> TaskId {
        let task_id = TaskId::new(task_name).unwrap();
        let mut contract = VerificationContract::default();
        contract.required_commands.push("cargo test".to_owned());
        self.store
            .create_task(
                CreateTaskInput {
                    task_id: task_id.clone(),
                    prd_id: prd_id.clone(),
                    title: format!("Task {task_name}"),
                    acceptance_criteria: vec!["Passes tests".to_owned()],
                    conflict_files: Vec::new(),
                    conflict_groups: Vec::new(),
                    depends_on: Vec::new(),
                    verification_contract: contract,
                },
                self.lead.clone(),
                self.t0.checked_add_secs(secs).unwrap(),
            )
            .unwrap();
        self.store
            .transition_task(
                &task_id,
                TaskStatus::Reviewed,
                None,
                self.lead.clone(),
                self.t0.checked_add_secs(secs + 1).unwrap(),
            )
            .unwrap();
        self.store
            .transition_task(
                &task_id,
                TaskStatus::Ready,
                None,
                self.lead.clone(),
                self.t0.checked_add_secs(secs + 2).unwrap(),
            )
            .unwrap();
        let claim_id = claim_for_test(
            &self.store,
            &task_id,
            self.lead.clone(),
            &format!("CLM-{task_name}-{secs}"),
            self.t0.checked_add_secs(secs + 3).unwrap(),
        );
        let reuse_inputs = CheckReuseInputs {
            tree: tree_sha.to_owned(),
            command: "cargo test".to_owned(),
            working_dir_rel: ".".to_owned(),
            os: "linux-x86_64".to_owned(),
            program_version: "rustc 1.85.0".to_owned(),
            setup_commands: Vec::new(),
            check_env: Default::default(),
        };
        let reuse_key = reuse_inputs.reuse_key().unwrap();
        self.store
            .commit_automatic_submit_pass(
                &task_id,
                Some(&claim_id),
                vec![CheckCompletedData {
                    result_id: format!("RES-{task_name}-{secs}"),
                    check_id: None,
                    task_id: task_id.clone(),
                    claim_id: Some(claim_id.clone()),
                    commit_sha: Some(commit_sha.to_owned()),
                    reuse_inputs,
                    reuse_key,
                    outcome: CheckOutcomeKind::Passed,
                    exit_code: Some(0),
                    attempt_count: 1,
                    test_count: Some(3),
                    output_extract: "ok".to_owned(),
                    next_step: None,
                    reused_from_result_id: None,
                    duration_ms: 50,
                    host_id: None,
                    os: None,
                    arch: None,
                }],
                self.lead.clone(),
                self.t0.checked_add_secs(secs + 4).unwrap(),
            )
            .unwrap();
        task_id
    }

    /// Create a commit on a feature branch in `pusher_repo` (NOT yet pushed to `origin/main`),
    /// returning `(commit_sha, tree_sha, branch_name)`.
    fn commit_on_branch(&self, branch: &str, file: &str, content: &str) -> (String, String) {
        git(&self.pusher_repo, &["checkout", "-B", branch, "main"]);
        fs::write(self.pusher_repo.join(file), content).unwrap();
        git(&self.pusher_repo, &["add", file]);
        git(&self.pusher_repo, &["commit", "-m", &format!("add {file}")]);
        let commit_sha = git(&self.pusher_repo, &["rev-parse", "HEAD"]);
        let tree_sha = git(&self.pusher_repo, &["rev-parse", "HEAD^{tree}"]);
        (commit_sha, tree_sha)
    }

    /// Fast-forward / merge `branch` into `main` in `pusher_repo` and push to `origin/main`.
    fn merge_branch_to_remote_main(&self, branch: &str) -> String {
        git(&self.pusher_repo, &["checkout", "main"]);
        git(&self.pusher_repo, &["merge", "--ff-only", branch]);
        git(&self.pusher_repo, &["push", "origin", "main"]);
        git(&self.pusher_repo, &["rev-parse", "HEAD"])
    }
}

struct ControlledClock<F> {
    current: Cell<Timestamp>,
    max_ticks: Cell<u32>,
    on_sleep: F,
}

impl<F: Fn(u32, Timestamp)> ClosingClock for ControlledClock<F> {
    fn now(&self) -> Timestamp {
        self.current.get()
    }

    fn sleep_interval(&self, secs: u64) -> bool {
        let remaining = self.max_ticks.get();
        if remaining == 0 {
            return false;
        }
        self.max_ticks.set(remaining - 1);
        let next = self
            .current
            .get()
            .checked_add_secs(i64::try_from(secs).unwrap())
            .unwrap();
        self.current.set(next);
        (self.on_sleep)(remaining, next);
        true
    }
}

#[test]
fn t001_delayed_merge_fetch_records_one_due_review_and_ten_concurrent_polls_produce_one() {
    let fx = RemoteRepoFixture::new("closing-t001-merge");
    let prd_id = fx.create_approved_prd("PRD-M1", 1);
    let (commit_sha, tree_sha) = fx.commit_on_branch("feat/t1", "feature.txt", "v1\n");
    let _task_id = fx.create_done_task_at_commit(&prd_id, "T001", &commit_sha, &tree_sha, 10);

    // Before merge arrives: controlled clock runs tick 1 (unlanded), then merges to remote main
    // during the 10-minute sleep (simulating the last client having exited before merge!),
    // then tick 2 fetches `origin/main` and records one `Due` closing review automatically.
    let cfg = ClosingWaiterConfig::default();
    let merged_sha = Cell::new(None);
    let clock = ControlledClock {
        current: Cell::new(fx.t0.checked_add_secs(60).unwrap()),
        max_ticks: Cell::new(3),
        on_sleep: |remaining, _ts| {
            if remaining == 3 {
                let sha = fx.merge_branch_to_remote_main("feat/t1");
                merged_sha.set(Some(sha));
            }
        },
    };

    let reports =
        run_closing_waiter_loop(&fx.store, &fx.local_repo, &cfg, &clock, &fx.runner).unwrap();
    assert_eq!(reports.len(), 2);
    assert!(reports[0].recorded_reviews.is_empty());
    assert_eq!(reports[0].waiting_prds.len(), 1);
    assert!(reports[0].should_continue);

    assert_eq!(reports[1].recorded_reviews.len(), 1);
    assert_eq!(
        reports[1].recorded_reviews[0].status,
        ClosingReviewStatus::Due
    );
    assert_eq!(
        reports[1].recorded_reviews[0].integrated_commit,
        merged_sha.into_inner().unwrap()
    );
    assert!(!reports[1].should_continue);
    assert_eq!(
        fx.store.list_closing_reviews(Some(&prd_id)).unwrap().len(),
        1
    );

    // Now test 10 concurrent commands racing at landing on a second PRD: strictly 1 review!
    let prd_race = fx.create_approved_prd("PRD-RACE", 100);
    let (c2, t2) = fx.commit_on_branch("feat/race", "race.txt", "race\n");
    let _ = fx.create_done_task_at_commit(&prd_race, "T002", &c2, &t2, 110);
    let _ = fx.merge_branch_to_remote_main("feat/race");

    let state_dir = Arc::new(fx.state_dir.clone());
    let local_repo = Arc::new(fx.local_repo.clone());
    let runner = Arc::new(fx.runner.clone());
    let ts = fx.t0.checked_add_secs(200).unwrap();
    let handles: Vec<_> = (0..10)
        .map(|_| {
            let sd = Arc::clone(&state_dir);
            let lr = Arc::clone(&local_repo);
            let act = Arc::clone(&runner);
            let c = cfg.clone();
            std::thread::spawn(move || {
                let s = Store::open(sd.as_path()).unwrap();
                poll_closing_once(&s, &lr, &c, &act, ts, false).unwrap()
            })
        })
        .collect();
    for h in handles {
        let _ = h.join().unwrap();
    }
    let race_reviews = fx.store.list_closing_reviews(Some(&prd_race)).unwrap();
    assert_eq!(
        race_reviews.len(),
        1,
        "10 concurrent polls at landing must produce strictly one review"
    );
    assert_eq!(race_reviews[0].status, ClosingReviewStatus::Due);
}

#[test]
fn t001_killed_waiter_restarts_on_next_status_and_reports_running_state() {
    let fx = RemoteRepoFixture::new("closing-t001-restart");
    let prd_id = fx.create_approved_prd("PRD-R1", 1);
    let (commit_sha, tree_sha) = fx.commit_on_branch("feat/r1", "r1.txt", "r1\n");
    let _ = fx.create_done_task_at_commit(&prd_id, "T001", &commit_sha, &tree_sha, 10);

    let cfg = ClosingWaiterConfig::default();
    let t1 = fx.t0.checked_add_secs(60).unwrap();
    let report = poll_closing_once(&fx.store, &fx.local_repo, &cfg, &fx.runner, t1, true).unwrap();
    assert!(report.should_continue);

    let old_pid = std::process::id();
    let alive_status = inspect_closing_waiter(&fx.state_dir, |pid| pid == old_pid).unwrap();
    assert!(alive_status.running);
    assert!(!alive_status.dead_pid_detected);

    // Simulate the waiter process being killed (old_pid is no longer alive).
    let dead_status = inspect_closing_waiter(&fx.state_dir, |_| false).unwrap();
    assert!(!dead_status.running);
    assert!(dead_status.dead_pid_detected);

    // Next `status` call ensures waiter is running and restarts it with a new PID.
    let new_pid = old_pid.saturating_add(42);
    let outcome = ensure_closing_waiter_running(
        &fx.store,
        &fx.local_repo,
        &cfg.main_ref,
        fx.t0.checked_add_secs(120).unwrap(),
        |_| false,
        || Ok(new_pid),
    )
    .unwrap();
    assert_eq!(
        outcome,
        ClosingWaiterEnsureOutcome::Restarted {
            previous_pid: Some(old_pid),
            pid: new_pid,
        }
    );

    let restarted_status = inspect_closing_waiter(&fx.state_dir, |pid| pid == new_pid).unwrap();
    assert!(restarted_status.running);
    assert_eq!(restarted_status.pid, Some(new_pid));
    assert!(!restarted_status.dead_pid_detected);
}

#[test]
fn t001_rejection_supersedes_and_replaces_while_unrelated_commits_and_unplanned_tasks_add_zero() {
    let fx = RemoteRepoFixture::new("closing-t001-reject");
    let prd_id = fx.create_approved_prd("PRD-J1", 1);
    let (c1, t1) = fx.commit_on_branch("feat/j1", "j1.txt", "v1\n");
    let task_id = fx.create_done_task_at_commit(&prd_id, "T001", &c1, &t1, 10);
    let _ = fx.merge_branch_to_remote_main("feat/j1");

    let cfg = ClosingWaiterConfig::default();
    let r1 = poll_closing_once(
        &fx.store,
        &fx.local_repo,
        &cfg,
        &fx.runner,
        fx.t0.checked_add_secs(30).unwrap(),
        false,
    )
    .unwrap();
    assert_eq!(r1.recorded_reviews.len(), 1);
    let first_review_id = r1.recorded_reviews[0].review_id.clone();

    // Unrelated commit on main + landed unplanned corrective task must create ZERO extra reviews.
    let _ = fx.commit_on_branch("feat/unrelated", "unrelated.txt", "other\n");
    let _ = fx.merge_branch_to_remote_main("feat/unrelated");

    let small_task = fx
        .store
        .add_small_task(
            "Corrective fix",
            "cargo test",
            &[],
            fx.lead.clone(),
            fx.t0.checked_add_secs(35).unwrap(),
        )
        .unwrap();
    assert!(fx.store.get_task(&small_task).unwrap().unplanned);

    let r_noop = poll_closing_once(
        &fx.store,
        &fx.local_repo,
        &cfg,
        &fx.runner,
        fx.t0.checked_add_secs(40).unwrap(),
        false,
    )
    .unwrap();
    assert!(r_noop.recorded_reviews.is_empty());
    assert_eq!(
        fx.store.list_closing_reviews(Some(&prd_id)).unwrap().len(),
        1
    );

    // Reject contributing task -> active review superseded, PRD returns to Building.
    fx.store
        .reject_done_task(
            &task_id,
            "Needs fix",
            fx.lead.clone(),
            fx.t0.checked_add_secs(50).unwrap(),
        )
        .unwrap();
    assert!(fx.store.current_closing_review(&prd_id).unwrap().is_none());
    assert_eq!(
        assess_prd_closing(&fx.store, &fx.local_repo, &cfg.main_ref, &prd_id).unwrap(),
        PrdClosingReadiness::Building
    );

    // Repair task at a new commit, re-check, mark Done, and land on remote main -> 1 replacement review.
    let (c2, t2) = fx.commit_on_branch("feat/j1-fix", "j1.txt", "v2\n");
    let _ = fx.merge_branch_to_remote_main("feat/j1-fix");
    let claim2_id = claim_for_test(
        &fx.store,
        &task_id,
        fx.lead.clone(),
        "CLM-T001-FIX",
        fx.t0.checked_add_secs(55).unwrap(),
    );
    let reuse_inputs = CheckReuseInputs {
        tree: t2,
        command: "cargo test".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux-x86_64".to_owned(),
        program_version: "rustc 1.85.0".to_owned(),
        setup_commands: Vec::new(),
        check_env: Default::default(),
    };
    let reuse_key = reuse_inputs.reuse_key().unwrap();
    fx.store
        .commit_automatic_submit_pass(
            &task_id,
            Some(&claim2_id),
            vec![CheckCompletedData {
                result_id: "RES-T001-FIX".to_owned(),
                check_id: None,
                task_id: task_id.clone(),
                claim_id: Some(claim2_id.clone()),
                commit_sha: Some(c2),
                reuse_inputs,
                reuse_key,
                outcome: CheckOutcomeKind::Passed,
                exit_code: Some(0),
                attempt_count: 1,
                test_count: Some(3),
                output_extract: "ok".to_owned(),
                next_step: None,
                reused_from_result_id: None,
                duration_ms: 50,
                host_id: None,
                os: None,
                arch: None,
            }],
            fx.lead.clone(),
            fx.t0.checked_add_secs(60).unwrap(),
        )
        .unwrap();

    let r2 = poll_closing_once(
        &fx.store,
        &fx.local_repo,
        &cfg,
        &fx.runner,
        fx.t0.checked_add_secs(70).unwrap(),
        false,
    )
    .unwrap();
    assert_eq!(r2.recorded_reviews.len(), 1);
    assert_ne!(r2.recorded_reviews[0].review_id, first_review_id);

    let all = fx.store.list_closing_reviews(Some(&prd_id)).unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].status, ClosingReviewStatus::Superseded);
    assert_eq!(all[1].status, ClosingReviewStatus::Due);
}

#[test]
fn t001_24h_unlanded_notice_three_fetch_failures_and_7d_expiry_recheck() {
    let fx = RemoteRepoFixture::new("closing-t001-timers");
    let prd_id = fx.create_approved_prd("PRD-T1", 1);
    let (c1, t1) = fx.commit_on_branch("feat/unlanded", "unlanded.txt", "never merged\n");
    let task_id = fx.create_done_task_at_commit(&prd_id, "T001", &c1, &t1, 10);

    let cfg = ClosingWaiterConfig::default();
    let start = fx.t0.checked_add_secs(100).unwrap();

    // Tick 0: enters waiting_to_land.
    let r0 = poll_closing_once(&fx.store, &fx.local_repo, &cfg, &fx.runner, start, true).unwrap();
    assert!(r0.should_continue);
    assert!(!r0.expired);

    // Tick at +24h: emits unlanded notice naming task ID and `apply --landed`.
    let at_24h = start
        .checked_add_secs(CLOSING_UNLANDED_NOTICE_SECS)
        .unwrap();
    let _ = poll_closing_once(&fx.store, &fx.local_repo, &cfg, &fx.runner, at_24h, true).unwrap();
    let notices_24h = inspect_doctor_notices(&fx.state_dir, at_24h).unwrap();
    let unlanded_notices: Vec<_> = notices_24h
        .iter()
        .filter(|n| n.code == NOTICE_CLOSING_UNLANDED_24H)
        .collect();
    assert_eq!(unlanded_notices.len(), 1);
    assert!(unlanded_notices[0].loss.contains(task_id.as_str()));
    assert!(unlanded_notices[0].next_command.contains("apply"));
    assert!(unlanded_notices[0].next_command.contains("--landed"));

    // Break origin remote -> 3 consecutive failed fetches emit a separate fetch-failure notice.
    let broken_remote = fx.bare_remote.with_file_name("does-not-exist.git");
    git(
        &fx.local_repo,
        &[
            "remote",
            "set-url",
            "origin",
            broken_remote.to_str().unwrap(),
        ],
    );
    for step in 1..=3 {
        let ts = at_24h
            .checked_add_secs(CLOSING_POLL_INTERVAL_SECS * step)
            .unwrap();
        let rep = poll_closing_once(&fx.store, &fx.local_repo, &cfg, &fx.runner, ts, true).unwrap();
        assert!(rep.fetch_attempted);
        assert_eq!(rep.fetch_succeeded, Some(false));
        let count = inspect_doctor_notices(&fx.state_dir, ts)
            .unwrap()
            .iter()
            .filter(|n| n.code == NOTICE_CLOSING_FETCH_FAILED)
            .count();
        let expected = usize::from(step >= 3);
        assert_eq!(
            count, expected,
            "fetch failure notice count after step {step}"
        );
    }

    // Advance to +7 days: waiter exits with expiry notice, and next command rechecks/restarts.
    let at_7d = start.checked_add_secs(CLOSING_MAX_WAIT_SECS).unwrap();
    let r_exp =
        poll_closing_once(&fx.store, &fx.local_repo, &cfg, &fx.runner, at_7d, true).unwrap();
    assert!(r_exp.expired);
    assert!(!r_exp.should_continue);
    let notices_7d = inspect_doctor_notices(&fx.state_dir, at_7d).unwrap();
    assert_eq!(
        notices_7d
            .iter()
            .filter(|n| n.code == NOTICE_CLOSING_WAIT_EXPIRED)
            .count(),
        1
    );
    let status_after_exp = inspect_closing_waiter(&fx.state_dir, |_| true).unwrap();
    assert!(!status_after_exp.running);
    assert!(status_after_exp.expired_at.is_some());

    // Next command restarts waiter cleanly to recheck.
    let next_pid = 99_999;
    let restarted = ensure_closing_waiter_running(
        &fx.store,
        &fx.local_repo,
        &cfg.main_ref,
        at_7d.checked_add_secs(60).unwrap(),
        |_| false,
        || Ok(next_pid),
    )
    .unwrap();
    assert_eq!(
        restarted,
        ClosingWaiterEnsureOutcome::Restarted {
            previous_pid: None,
            pid: next_pid,
        }
    );
    let status_restarted = inspect_closing_waiter(&fx.state_dir, |p| p == next_pid).unwrap();
    assert!(status_restarted.running);
    assert!(status_restarted.expired_at.is_none());
}

#[test]
fn t001_all_withdrawn_gets_zero_reviews_blocked_prevents_and_mixed_withdrawal_allows() {
    let fx = RemoteRepoFixture::new("closing-t001-status-rules");
    let cfg = ClosingWaiterConfig::default();

    // 1. All tasks withdrawn -> NoFinishedTasks, zero reviews.
    let prd_w = fx.create_approved_prd("PRD-WITHDRAWN", 1);
    let mut contract = VerificationContract::default();
    contract.required_commands.push("cargo test".to_owned());
    let tw1 = TaskId::new("T001").unwrap();
    fx.store
        .create_task(
            CreateTaskInput {
                task_id: tw1.clone(),
                prd_id: prd_w.clone(),
                title: "Withdrawn task".to_owned(),
                acceptance_criteria: vec!["ac".to_owned()],
                conflict_files: Vec::new(),
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: contract.clone(),
            },
            fx.lead.clone(),
            fx.t0.checked_add_secs(10).unwrap(),
        )
        .unwrap();
    fx.store
        .transition_task(
            &tw1,
            TaskStatus::Withdrawn,
            Some("no longer needed".to_owned()),
            fx.lead.clone(),
            fx.t0.checked_add_secs(11).unwrap(),
        )
        .unwrap();
    assert_eq!(
        assess_prd_closing(&fx.store, &fx.local_repo, &cfg.main_ref, &prd_w).unwrap(),
        PrdClosingReadiness::NoFinishedTasks
    );

    // 2. Blocked task prevents review even when another task is done & landed.
    let prd_b = fx.create_approved_prd("PRD-BLOCKED", 20);
    let (cb, tb) = fx.commit_on_branch("feat/blocked", "b.txt", "b\n");
    let _ = fx.create_done_task_at_commit(&prd_b, "T002", &cb, &tb, 30);
    let _ = fx.merge_branch_to_remote_main("feat/blocked");
    let tb_blocked = TaskId::new("T003").unwrap();
    fx.store
        .create_task(
            CreateTaskInput {
                task_id: tb_blocked.clone(),
                prd_id: prd_b.clone(),
                title: "Blocked task".to_owned(),
                acceptance_criteria: vec!["ac".to_owned()],
                conflict_files: Vec::new(),
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: contract.clone(),
            },
            fx.lead.clone(),
            fx.t0.checked_add_secs(40).unwrap(),
        )
        .unwrap();
    fx.store
        .transition_task(
            &tb_blocked,
            TaskStatus::Reviewed,
            None,
            fx.lead.clone(),
            fx.t0.checked_add_secs(41).unwrap(),
        )
        .unwrap();
    fx.store
        .transition_task(
            &tb_blocked,
            TaskStatus::Ready,
            None,
            fx.lead.clone(),
            fx.t0.checked_add_secs(42).unwrap(),
        )
        .unwrap();
    let blk_claim_id = claim_for_test(
        &fx.store,
        &tb_blocked,
        fx.lead.clone(),
        "CLM-T003-BLK",
        fx.t0.checked_add_secs(43).unwrap(),
    );
    fx.store
        .block_claimed_task(
            &tb_blocked,
            &blk_claim_id,
            "waiting on upstream",
            false,
            None,
            fx.lead.clone(),
            fx.t0.checked_add_secs(44).unwrap(),
        )
        .unwrap();
    assert_eq!(
        assess_prd_closing(&fx.store, &fx.local_repo, &cfg.main_ref, &prd_b).unwrap(),
        PrdClosingReadiness::Building
    );

    // 3. Withdrawal beside finished landed work does NOT hold up review -> 1 Due review!
    let prd_mix = fx.create_approved_prd("PRD-MIXED", 50);
    let (cm, tm) = fx.commit_on_branch("feat/mixed", "m.txt", "m\n");
    let _ = fx.create_done_task_at_commit(&prd_mix, "T004", &cm, &tm, 60);
    let _ = fx.merge_branch_to_remote_main("feat/mixed");
    let tm_w = TaskId::new("T005").unwrap();
    fx.store
        .create_task(
            CreateTaskInput {
                task_id: tm_w.clone(),
                prd_id: prd_mix.clone(),
                title: "Withdrawn sibling".to_owned(),
                acceptance_criteria: vec!["ac".to_owned()],
                conflict_files: Vec::new(),
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: contract,
            },
            fx.lead.clone(),
            fx.t0.checked_add_secs(70).unwrap(),
        )
        .unwrap();
    fx.store
        .transition_task(
            &tm_w,
            TaskStatus::Withdrawn,
            Some("no longer needed".to_owned()),
            fx.lead.clone(),
            fx.t0.checked_add_secs(71).unwrap(),
        )
        .unwrap();

    let rep = poll_closing_once(
        &fx.store,
        &fx.local_repo,
        &cfg,
        &fx.runner,
        fx.t0.checked_add_secs(80).unwrap(),
        false,
    )
    .unwrap();
    assert_eq!(rep.recorded_reviews.len(), 1);
    assert_eq!(rep.recorded_reviews[0].prd_id, prd_mix);
    assert_eq!(
        fx.store.list_closing_reviews(Some(&prd_w)).unwrap().len(),
        0
    );
    assert_eq!(
        fx.store.list_closing_reviews(Some(&prd_b)).unwrap().len(),
        0
    );
    assert_eq!(
        fx.store.list_closing_reviews(Some(&prd_mix)).unwrap().len(),
        1
    );
}

#[test]
fn closed_superseded_tasks_do_not_hold_up_prd_closing_review() {
    let fx = RemoteRepoFixture::new("closing-closed-tasks");
    let cfg = ClosingWaiterConfig::default();
    let contract = VerificationContract {
        required_commands: vec!["true".to_owned()],
        ..VerificationContract::default()
    };

    // 1. All planned tasks closed (zero Done) -> NoFinishedTasks.
    let prd_all_closed = fx.create_approved_prd("PRD-ALL-CLOSED", 1);
    let tc_only = TaskId::new("T001").unwrap();
    fx.store
        .create_task(
            CreateTaskInput {
                task_id: tc_only.clone(),
                prd_id: prd_all_closed.clone(),
                title: "Superseded only".to_owned(),
                acceptance_criteria: vec!["ac".to_owned()],
                conflict_files: Vec::new(),
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: contract.clone(),
            },
            fx.lead.clone(),
            fx.t0.checked_add_secs(10).unwrap(),
        )
        .unwrap();
    fx.store
        .transition_task(
            &tc_only,
            TaskStatus::Closed,
            Some("superseded by client-only decision".to_owned()),
            fx.lead.clone(),
            fx.t0.checked_add_secs(11).unwrap(),
        )
        .unwrap();
    assert_eq!(
        assess_prd_closing(&fx.store, &fx.local_repo, &cfg.main_ref, &prd_all_closed).unwrap(),
        PrdClosingReadiness::NoFinishedTasks
    );

    // 2. Landed Done task plus closed (superseded) sibling -> ReadyToRecordDue, manual close
    // records a Due review, and delivery status reports InReview instead of Building.
    let prd_mix = fx.create_approved_prd("PRD-DONE-PLUS-CLOSED", 20);
    let (cm, tm) = fx.commit_on_branch("feat/closed-sib", "c.txt", "c\n");
    let _ = fx.create_done_task_at_commit(&prd_mix, "T002", &cm, &tm, 30);
    let _ = fx.merge_branch_to_remote_main("feat/closed-sib");
    let tc_sib = TaskId::new("T003").unwrap();
    fx.store
        .create_task(
            CreateTaskInput {
                task_id: tc_sib.clone(),
                prd_id: prd_mix.clone(),
                title: "Superseded sibling".to_owned(),
                acceptance_criteria: vec!["ac".to_owned()],
                conflict_files: Vec::new(),
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: contract,
            },
            fx.lead.clone(),
            fx.t0.checked_add_secs(40).unwrap(),
        )
        .unwrap();
    fx.store
        .transition_task(
            &tc_sib,
            TaskStatus::Closed,
            Some("parked under ADR hold".to_owned()),
            fx.lead.clone(),
            fx.t0.checked_add_secs(41).unwrap(),
        )
        .unwrap();

    // Ensure local remote ref sees the merged commit before checking readiness.
    let _ = Command::new("git")
        .args([
            "-C",
            fx.local_repo.to_str().unwrap(),
            "fetch",
            "origin",
            "main",
        ])
        .status()
        .unwrap();

    assert!(matches!(
        assess_prd_closing(&fx.store, &fx.local_repo, &cfg.main_ref, &prd_mix).unwrap(),
        PrdClosingReadiness::ReadyToRecordDue { .. }
    ));
    let outcome = record_manual_closing_due_outcome(
        &fx.store,
        &fx.local_repo,
        &cfg.main_ref,
        &prd_mix,
        &fx.lead,
        fx.t0.checked_add_secs(50).unwrap(),
    )
    .unwrap();
    assert!(outcome.created);
    assert_eq!(outcome.review.status, ClosingReviewStatus::Due);

    let ro = anvil_store::ReadOnlyStore::open_consistent_read(fx.store.state_dir()).unwrap();
    let delivery = compute_prd_delivery_status_with_pid_check(
        &ro,
        &fx.local_repo,
        &cfg.main_ref,
        &prd_mix,
        fx.t0.checked_add_secs(55).unwrap(),
        |_| false,
    )
    .unwrap();
    assert_eq!(delivery.state, PrdDeliveryState::InReview);
}

#[test]
fn t001_database_replay_records_zero_new_reviews() {
    let fx = RemoteRepoFixture::new("closing-t001-replay");
    let prd_id = fx.create_approved_prd("PRD-RP1", 1);
    let (c1, t1) = fx.commit_on_branch("feat/rp1", "rp1.txt", "rp1\n");
    let _ = fx.create_done_task_at_commit(&prd_id, "T001", &c1, &t1, 10);
    let _ = fx.merge_branch_to_remote_main("feat/rp1");

    let cfg = ClosingWaiterConfig::default();
    let rep = poll_closing_once(
        &fx.store,
        &fx.local_repo,
        &cfg,
        &fx.runner,
        fx.t0.checked_add_secs(30).unwrap(),
        false,
    )
    .unwrap();
    assert_eq!(rep.recorded_reviews.len(), 1);
    let live_sha = fx.store.canonical_snapshot().unwrap().state_sha256;

    let (replayed, _) = Store::replay_from_empty(&fx.state_dir).unwrap();
    assert_eq!(
        replayed.canonical_snapshot().unwrap().state_sha256,
        live_sha
    );
    assert_eq!(
        replayed.list_closing_reviews(Some(&prd_id)).unwrap().len(),
        1
    );

    // Polling again after replay creates zero additional reviews.
    let rep2 = poll_closing_once(
        &replayed,
        &fx.local_repo,
        &cfg,
        &fx.runner,
        fx.t0.checked_add_secs(90).unwrap(),
        false,
    )
    .unwrap();
    assert!(rep2.recorded_reviews.is_empty());
    assert_eq!(
        replayed.list_closing_reviews(Some(&prd_id)).unwrap().len(),
        1
    );
}

#[test]
fn t001_manual_close_same_commit_recompletion_missing_remote_ref_and_live_waiter_isolation() {
    let fx = RemoteRepoFixture::new("closing-t001-edge-fixes");
    let prd_id = fx.create_approved_prd("PRD-E1", 1);
    let (c1, t1) = fx.commit_on_branch("feat/e1", "e1.txt", "e1\n");
    let task_id = fx.create_done_task_at_commit(&prd_id, "T001", &c1, &t1, 10);

    // F001: a live background waiter is running; `record_due_reviews_if_landed` must NOT clobber
    // its `running`/`pid` or set `expired_at` even when called 8 days later against local `"main"`.
    let cfg = ClosingWaiterConfig::default();
    let start = fx.t0.checked_add_secs(50).unwrap();
    let r_wait =
        poll_closing_once(&fx.store, &fx.local_repo, &cfg, &fx.runner, start, true).unwrap();
    assert!(r_wait.should_continue);
    let waiter_pid = std::process::id();

    let far_future = start
        .checked_add_secs(CLOSING_MAX_WAIT_SECS + 3600)
        .unwrap();
    let local_recorded =
        record_due_reviews_if_landed(&fx.store, &fx.local_repo, "main", &fx.runner, far_future)
            .unwrap();
    assert!(local_recorded.is_empty());
    let live_waiter = inspect_closing_waiter(&fx.state_dir, |p| p == waiter_pid).unwrap();
    assert!(live_waiter.running);
    assert_eq!(live_waiter.pid, Some(waiter_pid));
    assert!(live_waiter.expired_at.is_none());

    // F003: prune `refs/remotes/origin/main` locally after merging to remote; `assess_prd_closing`
    // must classify as `WaitingToLand` (not `GitError`), and `poll_closing_once` fetches & records.
    let _ = fx.merge_branch_to_remote_main("feat/e1");
    git(
        &fx.local_repo,
        &["update-ref", "-d", "refs/remotes/origin/main"],
    );
    assert!(matches!(
        assess_prd_closing(&fx.store, &fx.local_repo, &cfg.main_ref, &prd_id).unwrap(),
        PrdClosingReadiness::WaitingToLand { .. }
    ));
    let fetched = poll_closing_once(
        &fx.store,
        &fx.local_repo,
        &cfg,
        &fx.runner,
        start.checked_add_secs(60).unwrap(),
        true,
    )
    .unwrap();
    assert_eq!(fetched.fetch_succeeded, Some(true));
    assert_eq!(fetched.recorded_reviews.len(), 1);
    let first_id = fetched.recorded_reviews[0].review_id.clone();

    // F009: `record_manual_closing_due` is idempotent on an already-recorded result.
    let manual_repeat = record_manual_closing_due(
        &fx.store,
        &fx.local_repo,
        &cfg.main_ref,
        &prd_id,
        &fx.lead,
        start.checked_add_secs(70).unwrap(),
    )
    .unwrap();
    assert_eq!(manual_repeat.review_id, first_id);
    assert_eq!(
        fx.store.list_closing_reviews(Some(&prd_id)).unwrap().len(),
        1
    );

    // F004: reject task and re-complete at the EXACT SAME `checked_commit` -> replacement review
    // derives `-r2` and records cleanly via `record_manual_closing_due` without colliding with
    // the `Superseded` base review_id!
    fx.store
        .reject_done_task(
            &task_id,
            "Re-verify same commit",
            fx.lead.clone(),
            start.checked_add_secs(80).unwrap(),
        )
        .unwrap();
    let claim2 = claim_for_test(
        &fx.store,
        &task_id,
        fx.lead.clone(),
        "CLM-T001-SAME-COMMIT",
        start.checked_add_secs(85).unwrap(),
    );
    let reuse_inputs = CheckReuseInputs {
        tree: t1,
        command: "cargo test".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux-x86_64".to_owned(),
        program_version: "rustc 1.85.0".to_owned(),
        setup_commands: Vec::new(),
        check_env: Default::default(),
    };
    let reuse_key = reuse_inputs.reuse_key().unwrap();
    fx.store
        .commit_automatic_submit_pass(
            &task_id,
            Some(&claim2),
            vec![CheckCompletedData {
                result_id: "RES-T001-SAME-COMMIT".to_owned(),
                check_id: None,
                task_id: task_id.clone(),
                claim_id: Some(claim2.clone()),
                commit_sha: Some(c1),
                reuse_inputs,
                reuse_key,
                outcome: CheckOutcomeKind::Passed,
                exit_code: Some(0),
                attempt_count: 1,
                test_count: Some(3),
                output_extract: "ok".to_owned(),
                next_step: None,
                reused_from_result_id: None,
                duration_ms: 50,
                host_id: None,
                os: None,
                arch: None,
            }],
            fx.lead.clone(),
            start.checked_add_secs(90).unwrap(),
        )
        .unwrap();

    let replacement = record_manual_closing_due(
        &fx.store,
        &fx.local_repo,
        &cfg.main_ref,
        &prd_id,
        &fx.lead,
        start.checked_add_secs(95).unwrap(),
    )
    .unwrap();
    assert_eq!(replacement.review_id, format!("{first_id}-r2"));
    assert_eq!(replacement.status, ClosingReviewStatus::Due);
    assert!(replacement.manual);
    let all = fx.store.list_closing_reviews(Some(&prd_id)).unwrap();
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].status, ClosingReviewStatus::Superseded);
    assert_eq!(all[1].status, ClosingReviewStatus::Due);
}
