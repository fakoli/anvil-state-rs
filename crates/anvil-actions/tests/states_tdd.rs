#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::Path;
use std::process::Command;

use anvil_actions::apply::{
    apply_landed, apply_reject, apply_reopen, inspect_task_landing, refuse_accept_failed_checks,
};
use anvil_actions::checks::{CheckRequest, CheckRunnerConfig, run_check};
use anvil_actions::release::{
    consecutive_refusal_count, maybe_block_after_check_refusal, release_blocked,
};
use anvil_core::{
    ActorId, CheckCompletedData, CheckOutcomeKind, CheckReuseInputs, ClaimId, EvidenceGatePolicy,
    ProjectId, TaskId, TaskStatus, Timestamp,
};
use anvil_git::snapshot_clean_checkout;
use anvil_store::{ClaimIdentity, ClaimTaskInput, Store};
use tempfile::TempDir;

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env("GIT_AUTHOR_NAME", "Anvil Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.test")
        .env("GIT_COMMITTER_NAME", "Anvil Test")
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

fn setup(state_dir: &Path, count: usize) -> (Store, Vec<TaskId>, ActorId, Timestamp) {
    let ts = Timestamp::parse_rfc3339_z("2026-12-14T00:00:00Z").unwrap();
    let actor = ActorId::new("agent-states").unwrap();
    let store = Store::init(
        state_dir,
        ProjectId::new("proj-states").unwrap(),
        "States Test",
        actor.clone(),
        ts,
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    let mut ids = Vec::new();
    for idx in 1..=count {
        let tid = store
            .add_small_task(&format!("Task {idx}"), "cargo test", &[], actor.clone(), ts)
            .unwrap();
        ids.push(tid);
    }
    (store, ids, actor, ts)
}

fn claim_one(store: &Store, tid: &TaskId, cid: &str, actor: &ActorId, ts: Timestamp) -> ClaimId {
    let claim_id = ClaimId::new(cid).unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: tid.clone(),
            claim_id: claim_id.clone(),
            holder: actor.clone(),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 7200,
            identity: ClaimIdentity::default(),
            now: ts,
        })
        .unwrap();
    claim_id
}

#[test]
fn t112_walk_every_legal_and_illegal_row_in_shared_state_table() {
    let tmp = TempDir::new().unwrap();
    let (store, ids, actor, ts) = setup(tmp.path().join("state").as_path(), 1);
    let tid = &ids[0];

    // Row 1: Ready — illegal: release --blocked, apply --reopen, apply --reject, apply --landed.
    for err in [
        release_blocked(
            &store,
            tid,
            None,
            "cannot block ready",
            false,
            None,
            &actor,
            ts,
        )
        .unwrap_err(),
        apply_reopen(&store, tid, "cannot reopen ready", &actor, ts).unwrap_err(),
        apply_reject(&store, tid, "cannot reject ready", &actor, ts).unwrap_err(),
    ] {
        assert!(
            err.next().is_some(),
            "illegal transition from Ready must include corrective next command: {err:?}"
        );
    }
    assert!(apply_landed(&store, tid, None, None, &actor, ts).is_err());

    // Legal: Ready -> Claimed.
    let cid1 = claim_one(&store, tid, "CLM-st-001", &actor, ts);
    assert_eq!(store.get_task(tid).unwrap().status, TaskStatus::Claimed);

    // Row 2: Claimed — illegal: apply --reopen, apply --reject.
    for err in [
        apply_reopen(&store, tid, "cannot reopen claimed", &actor, ts).unwrap_err(),
        apply_reject(&store, tid, "cannot reject claimed", &actor, ts).unwrap_err(),
    ] {
        assert!(err.next().is_some());
    }

    // Legal: Claimed -> Blocked via voluntary `release --blocked`.
    let blocked = release_blocked(
        &store,
        tid,
        Some(&cid1),
        "spec needs input",
        false,
        None,
        &actor,
        ts,
    )
    .expect("release --blocked");
    assert_eq!(blocked.from, TaskStatus::Claimed);
    assert_eq!(blocked.to, TaskStatus::Blocked);
    assert_eq!(blocked.reason, "spec needs input");
    assert_eq!(blocked.released_claim_id, Some(cid1));
    assert_eq!(store.get_task(tid).unwrap().status, TaskStatus::Blocked);

    // Row 3: Blocked — illegal: release --blocked, apply --reject.
    for err in [
        release_blocked(
            &store,
            tid,
            None,
            "already blocked",
            false,
            None,
            &actor,
            ts,
        )
        .unwrap_err(),
        apply_reject(&store, tid, "cannot reject blocked", &actor, ts).unwrap_err(),
    ] {
        assert!(err.next().is_some());
    }

    // Legal: Blocked -> Ready via `apply --reopen`.
    let reopened = apply_reopen(&store, tid, "spec clarified", &actor, ts).expect("apply --reopen");
    assert_eq!(reopened.from, TaskStatus::Blocked);
    assert_eq!(reopened.to, TaskStatus::Ready);
    assert_eq!(store.get_task(tid).unwrap().status, TaskStatus::Ready);

    // Move Ready -> Claimed -> Done via automatic check pass.
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-b", "main"]);
    git(&repo, &["config", "user.name", "Anvil Test"]);
    git(&repo, &["config", "user.email", "test@example.test"]);
    fs::write(repo.join("ok.txt"), "ok\n").unwrap();
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-m", "ok"]);
    let snap = snapshot_clean_checkout(&repo).unwrap();

    let cid2 = claim_one(&store, tid, "CLM-st-002", &actor, ts);
    let reuse_inputs = CheckReuseInputs {
        tree: snap.tree.clone(),
        command: "cargo test".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux-x86_64".to_owned(),
        program_version: "cargo 1.98".to_owned(),
        setup_commands: Vec::new(),
        check_env: Default::default(),
    };
    let reuse_key = reuse_inputs.reuse_key().unwrap();
    let pass_data = CheckCompletedData {
        result_id: "chkres-done-1".to_owned(),
        check_id: None,
        task_id: tid.clone(),
        claim_id: Some(cid2.clone()),
        commit_sha: Some(snap.commit.clone()),
        reuse_inputs,
        reuse_key,
        outcome: CheckOutcomeKind::Passed,
        exit_code: Some(0),
        attempt_count: 1,
        test_count: Some(1),
        output_extract: "1 passed".to_owned(),
        next_step: None,
        reused_from_result_id: None,
        duration_ms: 10,
        host_id: None,
        os: None,
        arch: None,
    };
    store
        .commit_automatic_submit_pass(tid, Some(&cid2), vec![pass_data], actor.clone(), ts)
        .unwrap();
    assert_eq!(store.get_task(tid).unwrap().status, TaskStatus::Done);

    // Row 4: Done — illegal: release --blocked, apply --reopen.
    for err in [
        release_blocked(
            &store,
            tid,
            None,
            "cannot block done",
            false,
            None,
            &actor,
            ts,
        )
        .unwrap_err(),
        apply_reopen(&store, tid, "cannot reopen done", &actor, ts).unwrap_err(),
    ] {
        assert!(err.next().is_some());
    }

    // Legal: Done -> Ready via `apply --reject`.
    let rejected =
        apply_reject(&store, tid, "missed edge case", &actor, ts).expect("apply --reject");
    assert_eq!(rejected.from, TaskStatus::Done);
    assert_eq!(rejected.to, TaskStatus::Ready);
    assert_eq!(store.get_task(tid).unwrap().status, TaskStatus::Ready);
}

#[test]
fn gap_chk_25_three_refusal_rule_blocks_task_releases_lease_and_ignores_could_not_run() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-b", "main"]);
    git(&repo, &["config", "user.name", "Anvil Test"]);
    git(&repo, &["config", "user.email", "test@example.test"]);
    fs::write(repo.join("bad.txt"), "fail\n").unwrap();
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-m", "failing"]);
    let snap = snapshot_clean_checkout(&repo).unwrap();

    let (store, ids, actor, ts) = setup(tmp.path().join("state").as_path(), 2);
    let t1 = &ids[0];
    let t2 = &ids[1];
    let cid = claim_one(&store, t1, "CLM-r009-001", &actor, ts);

    let cfg = CheckRunnerConfig {
        program_version_override: Some("sh-1.0".to_owned()),
        ..Default::default()
    };
    let fail_cmd = "grep -q '^ok$' bad.txt";

    // Refusal 1 & 2 (real CheckFailed): still Claimed.
    for idx in 1..=2 {
        let req = CheckRequest {
            task_id: t1.clone(),
            claim_id: Some(cid.clone()),
            command: fail_cmd.to_owned(),
            commit_sha: snap.commit.clone(),
            tree_sha: snap.tree.clone(),
            source_repo_dir: repo.clone(),
            actor: actor.clone(),
            now: ts,
        };
        let out = run_check(&store, &req, &cfg).unwrap();
        assert_eq!(out.result.outcome, CheckOutcomeKind::CheckFailed);
        let maybe = maybe_block_after_check_refusal(
            &store,
            t1,
            &cid,
            fail_cmd,
            out.result.outcome,
            &actor,
            ts,
        )
        .unwrap();
        assert!(maybe.is_none(), "refusal {idx} must not block yet");
    }

    // Two `CouldNotRun` infrastructure failures must NOT count toward the 3-refusal rule.
    for infra_i in 1..=2 {
        let reuse_inputs = CheckReuseInputs {
            tree: snap.tree.clone(),
            command: fail_cmd.to_owned(),
            working_dir_rel: ".".to_owned(),
            os: "linux-x86_64".to_owned(),
            program_version: "sh-1.0".to_owned(),
            setup_commands: Vec::new(),
            check_env: Default::default(),
        };
        let reuse_key = reuse_inputs.reuse_key().unwrap();
        store
            .record_check_completed(
                CheckCompletedData {
                    result_id: format!("chkres-infra-{infra_i}"),
                    check_id: None,
                    task_id: t1.clone(),
                    claim_id: Some(cid.clone()),
                    commit_sha: Some(snap.commit.clone()),
                    reuse_inputs,
                    reuse_key,
                    outcome: CheckOutcomeKind::CouldNotRun,
                    exit_code: None,
                    attempt_count: 1,
                    test_count: None,
                    output_extract: "disk full".to_owned(),
                    next_step: Some("anvil-rs submit --wait".to_owned()),
                    reused_from_result_id: None,
                    duration_ms: 1,
                    host_id: None,
                    os: None,
                    arch: None,
                },
                actor.clone(),
                ts,
            )
            .unwrap();
        let maybe = maybe_block_after_check_refusal(
            &store,
            t1,
            &cid,
            fail_cmd,
            CheckOutcomeKind::CouldNotRun,
            &actor,
            ts,
        )
        .unwrap();
        assert!(maybe.is_none(), "could_not_run must never count or block");
    }
    assert_eq!(
        consecutive_refusal_count(&store, t1, Some(&cid), fail_cmd).unwrap(),
        2
    );
    assert_eq!(store.get_task(t1).unwrap().status, TaskStatus::Claimed);

    // 3rd real check refusal blocks T1, releases lease, and `next` offers T2.
    let req3 = CheckRequest {
        task_id: t1.clone(),
        claim_id: Some(cid.clone()),
        command: fail_cmd.to_owned(),
        commit_sha: snap.commit.clone(),
        tree_sha: snap.tree.clone(),
        source_repo_dir: repo.clone(),
        actor: actor.clone(),
        now: ts,
    };
    let out3 = run_check(&store, &req3, &cfg).unwrap();
    let blocked = maybe_block_after_check_refusal(
        &store,
        t1,
        &cid,
        fail_cmd,
        out3.result.outcome,
        &actor,
        ts,
    )
    .unwrap()
    .expect("3rd real refusal must auto-block");
    assert_eq!(blocked.to, TaskStatus::Blocked);
    assert!(blocked.reason.contains("3 consecutive check refusals"));
    assert_eq!(store.get_task(t1).unwrap().status, TaskStatus::Blocked);
    assert!(store.get_task(t1).unwrap().active_claim_id.is_none());

    // `next` now offers T2 (the other ready task).
    let offered = anvil_actions::claims::next_with_landing_policy(&store, &repo, "main", None)
        .unwrap()
        .expect("next should offer T2");
    assert_eq!(offered.task_id, *t2);
}

#[test]
fn gap_trust_4_refuse_accept_failed_checks_and_apply_landed_manual_fallback() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    git(&repo, &["init", "-b", "main"]);
    git(&repo, &["config", "user.name", "Anvil Test"]);
    git(&repo, &["config", "user.email", "test@example.test"]);
    fs::write(repo.join("a.txt"), "v1\n").unwrap();
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-m", "base"]);

    let (store, ids, actor, ts) = setup(tmp.path().join("state").as_path(), 1);
    let tid = &ids[0];

    // Accepting failed checks via CLI/MCP is refused without changing task state.
    let refusal = refuse_accept_failed_checks(tid);
    assert!(
        refusal
            .detail()
            .unwrap_or_default()
            .to_ascii_lowercase()
            .contains("web inbox")
    );
    assert_eq!(store.get_task(tid).unwrap().status, TaskStatus::Ready);

    // Create an unmerged commit on a feature branch, complete task on it, then record `apply --landed`.
    git(&repo, &["checkout", "-b", "feat/manual-land"]);
    fs::write(repo.join("b.txt"), "feature\n").unwrap();
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-m", "feature"]);
    let snap = snapshot_clean_checkout(&repo).unwrap();

    let cid = claim_one(&store, tid, "CLM-land-1", &actor, ts);
    let reuse_inputs = CheckReuseInputs {
        tree: snap.tree.clone(),
        command: "cargo test".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux-x86_64".to_owned(),
        program_version: "cargo 1.98".to_owned(),
        setup_commands: Vec::new(),
        check_env: Default::default(),
    };
    let reuse_key = reuse_inputs.reuse_key().unwrap();
    store
        .commit_automatic_submit_pass(
            tid,
            Some(&cid),
            vec![CheckCompletedData {
                result_id: "chkres-land-1".to_owned(),
                check_id: None,
                task_id: tid.clone(),
                claim_id: Some(cid.clone()),
                commit_sha: Some(snap.commit.clone()),
                reuse_inputs,
                reuse_key,
                outcome: CheckOutcomeKind::Passed,
                exit_code: Some(0),
                attempt_count: 1,
                test_count: Some(1),
                output_extract: "1 passed".to_owned(),
                next_step: None,
                reused_from_result_id: None,
                duration_ms: 5,
                host_id: None,
                os: None,
                arch: None,
            }],
            actor.clone(),
            ts,
        )
        .unwrap();

    let before = inspect_task_landing(&store, &repo, "main", tid).unwrap();
    assert!(!before.landed);

    let landed = apply_landed(
        &store,
        tid,
        Some(&snap.commit),
        Some("cherry-picked with conflict resolution"),
        &actor,
        ts,
    )
    .unwrap();
    assert!(landed.landed && landed.manual);

    let after = inspect_task_landing(&store, &repo, "main", tid).unwrap();
    assert!(after.landed && after.manual);
    assert_eq!(
        after.reason.as_deref(),
        Some("cherry-picked with conflict resolution")
    );

    // F01: rejecting a landed Done task deletes its `task_landings` row and clears landing state.
    apply_reject(&store, tid, "regression found post-landing", &actor, ts).unwrap();
    assert!(store.list_task_landings(Some(tid)).unwrap().is_empty());
    let post_reject = inspect_task_landing(&store, &repo, "main", tid).unwrap();
    assert!(
        !post_reject.landed,
        "stale pre-rejection landing must not persist after apply --reject"
    );

    // F13: explicit invalid commit OID in apply --landed is rejected.
    let cid2 = claim_one(&store, tid, "CLM-land-2", &actor, ts);
    let reuse_inputs2 = CheckReuseInputs {
        tree: snap.tree.clone(),
        command: "cargo test".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux-x86_64".to_owned(),
        program_version: "cargo 1.98".to_owned(),
        setup_commands: Vec::new(),
        check_env: Default::default(),
    };
    let reuse_key2 = reuse_inputs2.reuse_key().unwrap();
    store
        .commit_automatic_submit_pass(
            tid,
            Some(&cid2),
            vec![CheckCompletedData {
                result_id: "chkres-land-2".to_owned(),
                check_id: None,
                task_id: tid.clone(),
                claim_id: Some(cid2.clone()),
                commit_sha: Some(snap.commit.clone()),
                reuse_inputs: reuse_inputs2,
                reuse_key: reuse_key2,
                outcome: CheckOutcomeKind::Passed,
                exit_code: Some(0),
                attempt_count: 1,
                test_count: Some(1),
                output_extract: "1 passed".to_owned(),
                next_step: None,
                reused_from_result_id: None,
                duration_ms: 5,
                host_id: None,
                os: None,
                arch: None,
            }],
            actor.clone(),
            ts,
        )
        .unwrap();
    assert!(apply_landed(&store, tid, Some("not-a-valid-oid"), None, &actor, ts).is_err());
}

#[test]
fn f07_f08_f09_atomic_block_streak_reset_on_reopen_display_next_and_session_custody() {
    let tmp = TempDir::new().unwrap();
    let (store, ids, actor, ts) = setup(tmp.path().join("state").as_path(), 1);
    let tid = &ids[0];

    // F08: Refusal::with_next must render in Display::fmt.
    let err = release_blocked(
        &store,
        tid,
        None,
        "cannot block ready",
        false,
        None,
        &actor,
        ts,
    )
    .unwrap_err();
    let rendered = err.to_string();
    assert!(
        rendered.contains(&format!("anvil-rs claim {tid}")),
        "Display for Refusal must render custom next command, got: {rendered}"
    );

    // F09: release --blocked enforces session_id custody when !forced.
    let cid_sess = ClaimId::new("CLM-sess-01").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: tid.clone(),
            claim_id: cid_sess.clone(),
            holder: actor.clone(),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 7200,
            identity: ClaimIdentity {
                session_id: Some("sess-alpha".to_owned()),
                ..ClaimIdentity::default()
            },
            now: ts,
        })
        .unwrap();
    assert!(
        release_blocked(
            &store,
            tid,
            Some(&cid_sess),
            "wrong session",
            false,
            Some("sess-beta"),
            &actor,
            ts,
        )
        .is_err(),
        "mismatched session_id must be rejected on non-forced release --blocked"
    );
    release_blocked(
        &store,
        tid,
        Some(&cid_sess),
        "right session",
        false,
        Some("sess-alpha"),
        &actor,
        ts,
    )
    .expect("matching session_id must succeed");
    apply_reopen(&store, tid, "reopen for F07 test", &actor, ts).unwrap();

    // F07: 3rd real check failure atomically blocks inside `commit_automatic_submit_failure`,
    // and reopening resets the streak under the new claim (fresh 3-attempt budget!).
    let cid_a = claim_one(&store, tid, "CLM-f07-a", &actor, ts);
    let make_fail = |res_id: &str, cid: &ClaimId| -> CheckCompletedData {
        let ri = CheckReuseInputs {
            tree: "a".repeat(40),
            command: "cargo test".to_owned(),
            working_dir_rel: ".".to_owned(),
            os: "linux-x86_64".to_owned(),
            program_version: "cargo 1.98".to_owned(),
            setup_commands: Vec::new(),
            check_env: Default::default(),
        };
        let rk = ri.reuse_key().unwrap();
        CheckCompletedData {
            result_id: res_id.to_owned(),
            check_id: None,
            task_id: tid.clone(),
            claim_id: Some(cid.clone()),
            commit_sha: Some("b".repeat(40)),
            reuse_inputs: ri,
            reuse_key: rk,
            outcome: CheckOutcomeKind::CheckFailed,
            exit_code: Some(1),
            attempt_count: 1,
            test_count: Some(1),
            output_extract: "failed".to_owned(),
            next_step: None,
            reused_from_result_id: None,
            duration_ms: 10,
            host_id: None,
            os: None,
            arch: None,
        }
    };
    store
        .commit_automatic_submit_failure(
            tid,
            Some(&cid_a),
            vec![make_fail("r1", &cid_a)],
            None,
            actor.clone(),
            ts,
        )
        .unwrap();
    store
        .commit_automatic_submit_failure(
            tid,
            Some(&cid_a),
            vec![make_fail("r2", &cid_a)],
            None,
            actor.clone(),
            ts,
        )
        .unwrap();
    assert_eq!(store.get_task(tid).unwrap().status, TaskStatus::Claimed);
    // 3rd failure atomically transitions to Blocked inside commit_automatic_submit_failure!
    store
        .commit_automatic_submit_failure(
            tid,
            Some(&cid_a),
            vec![make_fail("r3", &cid_a)],
            None,
            actor.clone(),
            ts,
        )
        .unwrap();
    assert_eq!(store.get_task(tid).unwrap().status, TaskStatus::Blocked);
    assert!(store.get_task(tid).unwrap().active_claim_id.is_none());

    // Reopen and claim fresh -> streak MUST reset to 0, so 1st failure under cid_b does NOT block!
    apply_reopen(&store, tid, "fixed root cause", &actor, ts).unwrap();
    let cid_b = claim_one(&store, tid, "CLM-f07-b", &actor, ts);
    assert_eq!(
        consecutive_refusal_count(&store, tid, Some(&cid_b), "cargo test").unwrap(),
        0
    );
    store
        .commit_automatic_submit_failure(
            tid,
            Some(&cid_b),
            vec![make_fail("r4", &cid_b)],
            None,
            actor.clone(),
            ts,
        )
        .unwrap();
    assert_eq!(
        store.get_task(tid).unwrap().status,
        TaskStatus::Claimed,
        "1st failure after reopen must NOT immediately re-block"
    );

    // R2-05: sessionless claim (`cid_b`) accepts caller `session_id: Some(...)` on block & replace_check.
    // R2-09: `pytest -n auto` is allowed on `replace_task_check`, while `PYTEST_ADDOPTS=--collect-only pytest` is rejected!
    assert!(
        store
            .replace_task_check(
                tid,
                Some(&cid_b),
                Some("ambient-session"),
                None,
                "PYTEST_ADDOPTS=--collect-only pytest",
                actor.clone(),
                ts,
            )
            .is_err(),
        "PYTEST_ADDOPTS=--collect-only bypass must be rejected"
    );
    store
        .replace_task_check(
            tid,
            Some(&cid_b),
            Some("ambient-session"),
            None,
            "pytest -n auto",
            actor.clone(),
            ts,
        )
        .expect("pytest -n auto must be allowed on sessionless claim with ambient session");
    release_blocked(
        &store,
        tid,
        Some(&cid_b),
        "blocked with ambient session",
        false,
        Some("ambient-session"),
        &actor,
        ts,
    )
    .expect("sessionless claim must allow ambient session on release --blocked");

    // R2-08: reopen_blocked_task rejects secrets & bidi chars.
    assert!(
        store
            .reopen_blocked_task(tid, "token ghp_1234567890abcdefghij", actor.clone(), ts)
            .is_err(),
        "reopen_blocked_task must reject embedded secret literals"
    );
    assert!(
        store
            .reopen_blocked_task(tid, "bad \u{202E}bidi", actor.clone(), ts)
            .is_err(),
        "reopen_blocked_task must reject bidi control chars"
    );
}

#[test]
fn t102_withdrawn_state_replay_and_claim_rejection() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let (store, ids, actor, ts) = setup(&state_dir, 2);
    let ready_id = &ids[0];
    let claimed_id = &ids[1];

    // Claim the second task -> withdrawing an active task must be rejected.
    let _cid = claim_one(&store, claimed_id, "CLM-t102-active", &actor, ts);
    assert!(
        store
            .transition_task(
                claimed_id,
                TaskStatus::Withdrawn,
                Some("Attempted withdraw on claimed task".to_owned()),
                actor.clone(),
                ts.checked_add_secs(1).unwrap(),
            )
            .is_err(),
        "claimed task must not transition to withdrawn"
    );

    // Withdraw the Ready task -> succeeds and replays cleanly to Withdrawn.
    store
        .transition_task(
            ready_id,
            TaskStatus::Withdrawn,
            Some("Removed in revised PRD".to_owned()),
            actor.clone(),
            ts.checked_add_secs(2).unwrap(),
        )
        .unwrap();

    let (replayed, _) = Store::replay_from_empty(&state_dir).unwrap();
    let withdrawn_task = replayed.get_task(ready_id).unwrap();
    assert_eq!(withdrawn_task.status, TaskStatus::Withdrawn);

    // Claiming a withdrawn task is rejected, and `next` does not offer it.
    assert!(
        replayed
            .claim_task(ClaimTaskInput {
                task_id: ready_id.clone(),
                claim_id: ClaimId::new("CLM-t102-withdrawn").unwrap(),
                holder: actor.clone(),
                identity: ClaimIdentity::default(),
                lease_ttl_secs: 600,
                max_claim_age_secs: 2400,
                now: ts.checked_add_secs(3).unwrap(),
            })
            .is_err(),
        "claim on withdrawn task must be rejected"
    );
    assert!(
        anvil_actions::claims::next(
            &state_dir,
            None,
            &actor,
            None,
            ts.checked_add_secs(3).unwrap(),
            tmp.path(),
        )
        .unwrap()
        .is_none(),
        "next must not offer withdrawn tasks"
    );

    // All transitions OUT of Withdrawn are rejected.
    for target in TaskStatus::ALL {
        assert!(
            replayed
                .transition_task(
                    ready_id,
                    target,
                    Some("attempted escape from withdrawn".to_owned()),
                    actor.clone(),
                    ts.checked_add_secs(4).unwrap(),
                )
                .is_err(),
            "transition withdrawn -> {target} must be rejected"
        );
    }
}
