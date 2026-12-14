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
        release_blocked(&store, tid, None, "cannot block ready", false, &actor, ts).unwrap_err(),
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
        release_blocked(&store, tid, None, "already blocked", false, &actor, ts).unwrap_err(),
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
    };
    store
        .commit_automatic_submit_pass(tid, Some(&cid2), vec![pass_data], actor.clone(), ts)
        .unwrap();
    assert_eq!(store.get_task(tid).unwrap().status, TaskStatus::Done);

    // Row 4: Done — illegal: release --blocked, apply --reopen.
    for err in [
        release_blocked(&store, tid, None, "cannot block done", false, &actor, ts).unwrap_err(),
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
    assert_eq!(consecutive_refusal_count(&store, t1, fail_cmd).unwrap(), 2);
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
        tree: snap.tree,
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
}
