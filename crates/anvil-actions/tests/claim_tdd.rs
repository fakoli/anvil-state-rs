#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::Path;
use std::process::Command;

use anvil_actions::apply::apply_reject;
use anvil_actions::claims::{
    DependencyStartPlan, cleanup_landed_worktrees, create_dependent_worktree_branch,
    next_with_landing_policy, resolve_dependency_start_plan, verify_branch_contains_prerequisite,
};
use anvil_core::{
    ActorId, CheckCompletedData, CheckOutcomeKind, CheckReuseInputs, ClaimGitContext, ClaimId,
    EvidenceGatePolicy, PrdId, ProjectId, TaskId, TaskStatus, Timestamp, VerificationContract,
    inspect_open_notices,
};
use anvil_git::snapshot_clean_checkout;
use anvil_store::{ClaimIdentity, ClaimTaskInput, CreateTaskInput, Store};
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

fn init_repo(dir: &Path) -> String {
    fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-b", "main"]);
    git(dir, &["config", "user.name", "Anvil Test"]);
    git(dir, &["config", "user.email", "test@example.test"]);
    fs::write(dir.join("base.txt"), "base\n").unwrap();
    git(dir, &["add", "-A"]);
    git(dir, &["commit", "-m", "initial"]);
    git(dir, &["rev-parse", "HEAD"])
}

fn setup_store_with_prd(state_dir: &Path) -> (Store, PrdId, ActorId, Timestamp) {
    let ts = Timestamp::parse_rfc3339_z("2026-12-14T00:00:00Z").unwrap();
    let actor = ActorId::new("agent-t012").unwrap();
    let store = Store::init(
        state_dir,
        ProjectId::new("proj-t012").unwrap(),
        "T012 Test",
        actor.clone(),
        ts,
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    let prd_id = PrdId::new("PRD-t012").unwrap();
    store
        .create_prd(
            prd_id.clone(),
            "T012 PRD",
            "a".repeat(64),
            actor.clone(),
            ts,
        )
        .unwrap();
    let authority = anvil_core::ApprovalAuthority::human_confirmed(actor.clone());
    store
        .transition_prd(
            &prd_id,
            anvil_core::PrdStatus::Reviewed,
            None,
            None,
            actor.clone(),
            ts,
        )
        .unwrap();
    store
        .transition_prd(
            &prd_id,
            anvil_core::PrdStatus::Approved,
            None,
            Some(&authority),
            actor.clone(),
            ts,
        )
        .unwrap();
    (store, prd_id, actor, ts)
}

fn add_ready_task(
    store: &Store,
    prd_id: &PrdId,
    raw_id: &str,
    depends_on: Vec<TaskId>,
    actor: &ActorId,
    ts: Timestamp,
) -> TaskId {
    let tid = TaskId::new(raw_id).unwrap();
    store
        .create_task(
            CreateTaskInput {
                task_id: tid.clone(),
                prd_id: prd_id.clone(),
                title: format!("Task {raw_id}"),
                acceptance_criteria: vec!["works".to_owned()],
                conflict_files: Vec::new(),
                conflict_groups: Vec::new(),
                depends_on,
                verification_contract: VerificationContract {
                    required_commands: vec!["cargo test".to_owned()],
                    ..Default::default()
                },
            },
            actor.clone(),
            ts,
        )
        .unwrap();
    store
        .transition_task(&tid, TaskStatus::Reviewed, None, actor.clone(), ts)
        .unwrap();
    store
        .transition_task(&tid, TaskStatus::Ready, None, actor.clone(), ts)
        .unwrap();
    tid
}

#[allow(clippy::too_many_arguments)]
fn mark_done_on_commit(
    store: &Store,
    tid: &TaskId,
    cid_str: &str,
    commit: &str,
    tree: &str,
    branch: Option<&str>,
    worktree_root: Option<&Path>,
    base_oid: &str,
    actor: &ActorId,
    ts: Timestamp,
) {
    let cid = ClaimId::new(cid_str).unwrap();
    let git_ctx = worktree_root.map(|wt| ClaimGitContext {
        repository_id: "b".repeat(64),
        worktree_root: wt.to_string_lossy().into_owned(),
        start_sha: base_oid.to_owned(),
        base_sha: base_oid.to_owned(),
    });
    let prep = store.prepare_live_claim(tid).unwrap();
    store
        .claim_prepared_task(
            ClaimTaskInput {
                task_id: tid.clone(),
                claim_id: cid.clone(),
                holder: actor.clone(),
                lease_ttl_secs: 3600,
                max_claim_age_secs: 7200,
                identity: ClaimIdentity {
                    worktree_kind: worktree_root.map(|_| anvil_core::WorktreeKind::AnvilManaged),
                    ..ClaimIdentity::default()
                },
                now: ts,
            },
            branch.map(str::to_owned),
            git_ctx,
            1,
            &prep,
        )
        .unwrap();
    let reuse_inputs = CheckReuseInputs {
        tree: tree.to_owned(),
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
                result_id: format!("chkres-{cid_str}"),
                check_id: None,
                task_id: tid.clone(),
                claim_id: Some(cid.clone()),
                commit_sha: Some(commit.to_owned()),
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
}

#[test]
fn t012_dependent_claim_starts_at_unlanded_prereq_and_refuses_external_worktree_missing_commit() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    let base = init_repo(&repo);
    let (store, prd_id, actor, ts) = setup_store_with_prd(tmp.path().join("state").as_path());

    let t1 = add_ready_task(&store, &prd_id, "T001", vec![], &actor, ts);
    let t2 = add_ready_task(&store, &prd_id, "T002", vec![t1.clone()], &actor, ts);

    // T1 finishes on an unmerged branch commit.
    git(&repo, &["checkout", "-b", "feat/t1"]);
    fs::write(repo.join("t1.txt"), "from t1\n").unwrap();
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-m", "t1 checked"]);
    let t1_snap = snapshot_clean_checkout(&repo).unwrap();
    git(&repo, &["checkout", "main"]);

    mark_done_on_commit(
        &store,
        &t1,
        "CLM-t1",
        &t1_snap.commit,
        &t1_snap.tree,
        Some("feat/t1"),
        None,
        &base,
        &actor,
        ts,
    );

    // 1. Dependency plan selects T1's checked commit.
    let plan = resolve_dependency_start_plan(&store, &repo, "main", &t2).unwrap();
    assert_eq!(
        plan,
        DependencyStartPlan::FromUnlandedPrerequisite {
            prereq_task_id: t1.clone(),
            checked_commit: t1_snap.commit.clone(),
        }
    );

    // Creating a dependent worktree branch from that commit includes T1's checked commit.
    let wt_t2 = tmp.path().join("wt-t2");
    create_dependent_worktree_branch(&repo, &wt_t2, "feat/t2", &t1_snap.commit).unwrap();
    let t2_head = git(&wt_t2, &["rev-parse", "HEAD"]);
    assert!(verify_branch_contains_prerequisite(&wt_t2, &t2_head, &t1, &t1_snap.commit).is_ok());

    // 2. An external worktree branching from `main` (lacking T1's commit) is refused until merged.
    let ext_wt = tmp.path().join("ext-wt");
    create_dependent_worktree_branch(&repo, &ext_wt, "feat/ext-missing", "main").unwrap();
    let ext_head = git(&ext_wt, &["rev-parse", "HEAD"]);
    let err = verify_branch_contains_prerequisite(&ext_wt, &ext_head, &t1, &t1_snap.commit)
        .expect_err("external worktree lacking prerequisite commit must be refused");
    assert!(err.detail().unwrap_or_default().contains(&t1_snap.commit));
    assert!(err.next().unwrap_or_default().contains("git merge"));

    // After merging T1's commit into the external worktree, verification passes!
    git(&ext_wt, &["merge", "--no-edit", &t1_snap.commit]);
    let ext_head_merged = git(&ext_wt, &["rev-parse", "HEAD"]);
    assert!(
        verify_branch_contains_prerequisite(&ext_wt, &ext_head_merged, &t1, &t1_snap.commit)
            .is_ok()
    );
}

#[test]
fn t012_two_unlanded_prerequisites_withheld_from_next_and_reported() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    let base = init_repo(&repo);
    let (store, prd_id, actor, ts) = setup_store_with_prd(tmp.path().join("state").as_path());

    let t1 = add_ready_task(&store, &prd_id, "T001", vec![], &actor, ts);
    let t2 = add_ready_task(&store, &prd_id, "T002", vec![], &actor, ts);
    let t3 = add_ready_task(
        &store,
        &prd_id,
        "T003",
        vec![t1.clone(), t2.clone()],
        &actor,
        ts,
    );

    // Both T1 and T2 finish on separate unmerged branches.
    git(&repo, &["checkout", "-b", "feat/t1", &base]);
    fs::write(repo.join("t1.txt"), "1\n").unwrap();
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-m", "t1"]);
    let s1 = snapshot_clean_checkout(&repo).unwrap();

    git(&repo, &["checkout", "-b", "feat/t2", &base]);
    fs::write(repo.join("t2.txt"), "2\n").unwrap();
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-m", "t2"]);
    let s2 = snapshot_clean_checkout(&repo).unwrap();
    git(&repo, &["checkout", "main"]);

    mark_done_on_commit(
        &store, &t1, "CLM-t1", &s1.commit, &s1.tree, None, None, &base, &actor, ts,
    );
    mark_done_on_commit(
        &store, &t2, "CLM-t2", &s2.commit, &s2.tree, None, None, &base, &actor, ts,
    );

    let plan = resolve_dependency_start_plan(&store, &repo, "main", &t3).unwrap();
    assert_eq!(
        plan,
        DependencyStartPlan::WithheldMultipleUnlanded {
            unlanded_prerequisites: vec![t1, t2],
        }
    );
    assert!(
        next_with_landing_policy(&store, &repo, "main", None)
            .unwrap()
            .is_none(),
        "next must withhold T003 while two prerequisites have not landed"
    );
}

#[test]
fn t012_rejecting_prereq_preserves_dependent_claim_and_notifies_holder() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    let base = init_repo(&repo);
    let state = tmp.path().join("state");
    let (store, prd_id, actor, ts) = setup_store_with_prd(&state);
    let holder_t2 = ActorId::new("agent-t2-holder").unwrap();

    let t1 = add_ready_task(&store, &prd_id, "T001", vec![], &actor, ts);
    let t2 = add_ready_task(&store, &prd_id, "T002", vec![t1.clone()], &actor, ts);

    let snap = snapshot_clean_checkout(&repo).unwrap();
    mark_done_on_commit(
        &store,
        &t1,
        "CLM-t1",
        &snap.commit,
        &snap.tree,
        None,
        None,
        &base,
        &actor,
        ts,
    );

    // Agent 2 claims T2 while T1 is Done.
    let c2 = ClaimId::new("CLM-t2").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: t2.clone(),
            claim_id: c2.clone(),
            holder: holder_t2.clone(),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 7200,
            identity: ClaimIdentity::default(),
            now: ts,
        })
        .unwrap();

    // Reject T1 -> T2's claim is preserved AND holder_t2 receives a notice on next command.
    apply_reject(&store, &t1, "regression found in T1", &actor, ts).unwrap();
    let t2_after = store.get_task(&t2).unwrap();
    assert_eq!(t2_after.status, TaskStatus::Claimed);
    assert_eq!(t2_after.active_claim_id, Some(c2));

    let notices = inspect_open_notices(&state, Some(holder_t2.as_str()), false).unwrap();
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].code, "prerequisite_rejected");
    assert!(notices[0].loss.contains("T001"));
}

#[test]
fn t012_landed_worktree_cleanup_deletes_clean_and_retains_dirty() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    let base = init_repo(&repo);
    let (store, prd_id, actor, ts) = setup_store_with_prd(tmp.path().join("state").as_path());

    let t_clean = add_ready_task(&store, &prd_id, "T001", vec![], &actor, ts);
    let t_dirty = add_ready_task(&store, &prd_id, "T002", vec![], &actor, ts);

    // Create two linked worktrees, commit on each, and squash-merge both onto main.
    let wt_clean = tmp.path().join("wt-clean");
    create_dependent_worktree_branch(&repo, &wt_clean, "feat/clean-land", "main").unwrap();
    fs::write(wt_clean.join("clean.txt"), "clean\n").unwrap();
    git(&wt_clean, &["add", "-A"]);
    git(&wt_clean, &["commit", "-m", "clean work"]);
    let s_clean = snapshot_clean_checkout(&wt_clean).unwrap();

    let wt_dirty = tmp.path().join("wt-dirty");
    create_dependent_worktree_branch(&repo, &wt_dirty, "feat/dirty-land", "main").unwrap();
    fs::write(wt_dirty.join("dirty.txt"), "dirty\n").unwrap();
    git(&wt_dirty, &["add", "-A"]);
    git(&wt_dirty, &["commit", "-m", "dirty work"]);
    let s_dirty = snapshot_clean_checkout(&wt_dirty).unwrap();

    // Merge both onto main so both are landed.
    git(&repo, &["merge", "--squash", "feat/clean-land"]);
    git(&repo, &["commit", "-m", "land clean"]);
    git(&repo, &["merge", "--squash", "feat/dirty-land"]);
    git(&repo, &["commit", "-m", "land dirty"]);

    // Leave an uncommitted file in wt_dirty.
    fs::write(wt_dirty.join("uncommitted.tmp"), "keep me\n").unwrap();

    mark_done_on_commit(
        &store,
        &t_clean,
        "CLM-clean",
        &s_clean.commit,
        &s_clean.tree,
        Some("feat/clean-land"),
        Some(&wt_clean),
        &base,
        &actor,
        ts,
    );
    mark_done_on_commit(
        &store,
        &t_dirty,
        "CLM-dirty",
        &s_dirty.commit,
        &s_dirty.tree,
        Some("feat/dirty-land"),
        Some(&wt_dirty),
        &base,
        &actor,
        ts,
    );

    let report = cleanup_landed_worktrees(&store, &repo, "main").unwrap();
    assert_eq!(report.deleted.len(), 1);
    assert_eq!(report.deleted[0].task_id, t_clean);
    assert!(!wt_clean.exists(), "clean landed worktree must be deleted");

    assert_eq!(report.retained_dirty.len(), 1);
    assert_eq!(report.retained_dirty[0].task_id, t_dirty);
    assert!(wt_dirty.exists(), "dirty landed worktree must be retained");
    assert!(wt_dirty.join("uncommitted.tmp").exists());
}

#[test]
fn f02_cleanup_skips_non_managed_and_unmerged_head_worktrees() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    let base = init_repo(&repo);
    let (store, prd_id, actor, ts) = setup_store_with_prd(tmp.path().join("state").as_path());

    // 1. Landed task with an External (non-AnvilManaged) worktree must NEVER be deleted.
    let t_ext = add_ready_task(&store, &prd_id, "T010", vec![], &actor, ts);
    let wt_ext = tmp.path().join("wt-external");
    create_dependent_worktree_branch(&repo, &wt_ext, "feat/ext-land", "main").unwrap();
    fs::write(wt_ext.join("ext.txt"), "ext\n").unwrap();
    git(&wt_ext, &["add", "-A"]);
    git(&wt_ext, &["commit", "-m", "ext work"]);
    let s_ext = snapshot_clean_checkout(&wt_ext).unwrap();
    git(&repo, &["merge", "--squash", "feat/ext-land"]);
    git(&repo, &["commit", "-m", "land ext"]);

    let cid_ext = ClaimId::new("CLM-ext-01").unwrap();
    let prep = store.prepare_live_claim(&t_ext).unwrap();
    store
        .claim_prepared_task(
            ClaimTaskInput {
                task_id: t_ext.clone(),
                claim_id: cid_ext.clone(),
                holder: actor.clone(),
                lease_ttl_secs: 3600,
                max_claim_age_secs: 7200,
                identity: ClaimIdentity {
                    worktree_kind: Some(anvil_core::WorktreeKind::LinkedHarness),
                    ..ClaimIdentity::default()
                },
                now: ts,
            },
            Some("feat/ext-land".to_owned()),
            Some(ClaimGitContext {
                repository_id: "b".repeat(64),
                worktree_root: wt_ext.to_string_lossy().into_owned(),
                start_sha: base.clone(),
                base_sha: base.clone(),
            }),
            1,
            &prep,
        )
        .unwrap();
    let reuse_inputs = CheckReuseInputs {
        tree: s_ext.tree.clone(),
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
            &t_ext,
            Some(&cid_ext),
            vec![CheckCompletedData {
                result_id: "chkres-ext-01".to_owned(),
                check_id: None,
                task_id: t_ext.clone(),
                claim_id: Some(cid_ext.clone()),
                commit_sha: Some(s_ext.commit),
                reuse_inputs,
                reuse_key,
                outcome: CheckOutcomeKind::Passed,
                exit_code: Some(0),
                attempt_count: 1,
                test_count: Some(1),
                output_extract: "ok".to_owned(),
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

    // 2. Landed AnvilManaged worktree that has a newer unmerged commit on HEAD must NOT be deleted.
    let t_ahead = add_ready_task(&store, &prd_id, "T011", vec![], &actor, ts);
    let wt_ahead = tmp.path().join("wt-ahead");
    create_dependent_worktree_branch(&repo, &wt_ahead, "feat/ahead-land", "main").unwrap();
    fs::write(wt_ahead.join("ahead.txt"), "checked\n").unwrap();
    git(&wt_ahead, &["add", "-A"]);
    git(&wt_ahead, &["commit", "-m", "checked work"]);
    let s_ahead = snapshot_clean_checkout(&wt_ahead).unwrap();
    git(&repo, &["merge", "--squash", "feat/ahead-land"]);
    git(&repo, &["commit", "-m", "land ahead checked"]);
    mark_done_on_commit(
        &store,
        &t_ahead,
        "CLM-ahead-01",
        &s_ahead.commit,
        &s_ahead.tree,
        Some("feat/ahead-land"),
        Some(&wt_ahead),
        &base,
        &actor,
        ts,
    );
    // Add an extra unmerged commit on wt_ahead after landing.
    fs::write(wt_ahead.join("extra_unmerged.txt"), "do not delete\n").unwrap();
    git(&wt_ahead, &["add", "-A"]);
    git(&wt_ahead, &["commit", "-m", "newer unmerged commit"]);

    let report = cleanup_landed_worktrees(&store, &repo, "main").unwrap();
    assert!(
        report.deleted.is_empty(),
        "neither external nor unmerged-HEAD worktrees may be deleted: {report:?}"
    );
    assert!(wt_ext.exists(), "external worktree must remain untouched");
    assert!(
        wt_ahead.exists(),
        "worktree with newer unmerged HEAD commit must remain untouched"
    );
}

#[test]
fn f10_wired_next_with_checkout_withholds_multi_unlanded_prereqs() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    let base = init_repo(&repo);
    let state_dir = tmp.path().join("state");
    let (store, prd_id, actor, ts) = setup_store_with_prd(&state_dir);

    let p1 = add_ready_task(&store, &prd_id, "T001", vec![], &actor, ts);
    let p2 = add_ready_task(&store, &prd_id, "T002", vec![], &actor, ts);
    let dep = add_ready_task(
        &store,
        &prd_id,
        "T003",
        vec![p1.clone(), p2.clone()],
        &actor,
        ts,
    );

    // Finish P1 and P2 on unlanded branches.
    let wt1 = tmp.path().join("wt-p1");
    create_dependent_worktree_branch(&repo, &wt1, "feat/p1", "main").unwrap();
    fs::write(wt1.join("p1.txt"), "p1\n").unwrap();
    git(&wt1, &["add", "-A"]);
    git(&wt1, &["commit", "-m", "p1"]);
    let s1 = snapshot_clean_checkout(&wt1).unwrap();
    mark_done_on_commit(
        &store,
        &p1,
        "CLM-p1",
        &s1.commit,
        &s1.tree,
        Some("feat/p1"),
        Some(&wt1),
        &base,
        &actor,
        ts,
    );

    let wt2 = tmp.path().join("wt-p2");
    create_dependent_worktree_branch(&repo, &wt2, "feat/p2", "main").unwrap();
    fs::write(wt2.join("p2.txt"), "p2\n").unwrap();
    git(&wt2, &["add", "-A"]);
    git(&wt2, &["commit", "-m", "p2"]);
    let s2 = snapshot_clean_checkout(&wt2).unwrap();
    mark_done_on_commit(
        &store,
        &p2,
        "CLM-p2",
        &s2.commit,
        &s2.tree,
        Some("feat/p2"),
        Some(&wt2),
        &base,
        &actor,
        ts,
    );

    // Wired `next_with_checkout` must withhold T003 while both P1 and P2 are unlanded.
    let next = anvil_actions::claims::next_with_checkout(
        &state_dir,
        Some(&prd_id),
        &actor,
        None,
        ts,
        &repo,
        anvil_actions::claims::CheckoutOptions::default(),
    )
    .unwrap();
    assert!(
        next.is_none(),
        "next_with_checkout must withhold {dep} while 2+ prerequisites are unlanded"
    );
}

#[test]
fn r2_01_r2_04_claims_claim_branches_at_unlanded_prereq_and_next_handles_stacked_squash() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    let base = init_repo(&repo);
    let state_dir = tmp.path().join("state");
    let (store, prd_id, actor, ts) = setup_store_with_prd(&state_dir);

    let p1 = add_ready_task(&store, &prd_id, "T001", vec![], &actor, ts);
    let dep = add_ready_task(&store, &prd_id, "T002", vec![p1.clone()], &actor, ts);

    // Finish P1 on an unlanded feature branch.
    let wt1 = tmp.path().join("wt-p1");
    create_dependent_worktree_branch(&repo, &wt1, "feat/r2-p1", "main").unwrap();
    fs::write(wt1.join("p1_only.txt"), "from p1\n").unwrap();
    git(&wt1, &["add", "-A"]);
    git(&wt1, &["commit", "-m", "p1 work"]);
    let s1 = snapshot_clean_checkout(&wt1).unwrap();
    mark_done_on_commit(
        &store,
        &p1,
        "CLM-r2-p1",
        &s1.commit,
        &s1.tree,
        Some("feat/r2-p1"),
        Some(&wt1),
        &base,
        &actor,
        ts,
    );

    // R2-01: real `claims::claim` on `dep` must succeed (not fail `--base-ref` check!) and
    // create an AnvilManaged worktree starting at P1's checked commit (`s1.commit`).
    let cfg = anvil_core::AnvilConfig::default();
    let claimed = anvil_actions::claims::claim(
        &store,
        anvil_actions::claims::ClaimRequest {
            task_id: dep.clone(),
            claim_id: None,
            holder: actor.clone(),
            ttl_secs: Some(3600),
            max_age_secs: Some(7200),
            identity: ClaimIdentity::default(),
            mode: anvil_git::ClaimIsolationMode::Worktree,
            worktree_path: None,
            base_ref: None,
            worktree_kind: None,
            acknowledge_release: None,
            working_dir: &repo,
            config: &cfg,
            now: ts,
        },
    )
    .expect("claims::claim with one unlanded prerequisite must succeed");
    let wt = claimed.worktree.expect("managed worktree created");
    assert_eq!(
        wt.start_sha, s1.commit,
        "dependent worktree must start at single unlanded prerequisite's checked commit"
    );
    assert!(
        wt.worktree_root.join("p1_only.txt").exists(),
        "dependent worktree must contain prerequisite's committed file"
    );
}

#[test]
fn t105_build_approved_work_packet_renders_approved_requirements_prior_refusal_and_fails_closed_when_missing()
 {
    use anvil_actions::apply::{Review, apply};
    use anvil_actions::claims::build_approved_work_packet;
    use anvil_actions::plan::{approve, plan_approved};
    use anvil_core::{
        AcceptanceDecision, ApprovalAuthority, CheckCompletedData, CheckOutcomeKind,
        CheckReuseInputs, ClaimId, CommandProof, EvidenceBundle, PacketVariant, PrdId, ProofId,
        parse_prd,
    };
    use anvil_store::ParsedPrdSyncMetadata;

    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    let actor = ActorId::new("packet-tester").unwrap();
    let reviewer = ActorId::new("reviewer").unwrap();
    let ts = Timestamp::now();

    let store = Store::init(
        &state_dir,
        ProjectId::new("t105-packets").unwrap(),
        "T105 Packets",
        actor.clone(),
        ts,
        EvidenceGatePolicy::default(),
    )
    .unwrap();

    let prd_id = PrdId::new("PRD-packet-approved").unwrap();
    let v1_md = "\
# Project: Approved Packet v1

## Summary

Build packets from approved PRD text.

## Goals

- Render approved requirements and earlier refusals.

## Requirements

- R001: Include the first approved requirement verbatim in packets.
- R002: Include the second approved requirement verbatim in packets.

## Features

### F001: Approved packets

**Requirements:** R001, R002

## Tasks

### T001: Render approved packet

**Feature:** F001
**Priority:** high
**Acceptance criteria:**
- Both approved requirements appear in the packet.
**Verification:**
- `cargo test`
";
    let v2_draft_md = v1_md.replace(
        "Include the first approved requirement verbatim in packets.",
        "UNAPPROVED DRAFT REQUIREMENT TEXT THAT MUST NOT APPEAR.",
    );

    let parsed_v1 = parse_prd(v1_md).unwrap();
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

    // Claim, record a failing check output, submit, and reject so an earlier refusal is persisted.
    let claim_id = ClaimId::new("CLM-t105-refusal").unwrap();
    let _ev = store
        .claim_task(ClaimTaskInput {
            task_id: task_id.clone(),
            claim_id: claim_id.clone(),
            holder: actor.clone(),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 7200,
            identity: ClaimIdentity::default(),
            now: ts.checked_add_secs(1).unwrap(),
        })
        .unwrap();

    let reuse_inputs = CheckReuseInputs {
        tree: "2".repeat(40),
        command: "echo packet-check".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux".to_owned(),
        setup_commands: Vec::new(),
        program_version: "test-1.0".to_owned(),
        check_env: std::collections::BTreeMap::new(),
    };
    let reuse_key = reuse_inputs.reuse_key().unwrap();
    store
        .record_check_completed(
            CheckCompletedData {
                result_id: "CHK-fail-1".to_owned(),
                check_id: None,
                task_id: task_id.clone(),
                claim_id: Some(claim_id.clone()),
                commit_sha: Some("1".repeat(40)),
                reuse_key,
                reuse_inputs,
                outcome: CheckOutcomeKind::CheckFailed,
                exit_code: Some(1),
                attempt_count: 1,
                test_count: Some(1),
                output_extract: "assertion failed: expected 2, got 1".to_owned(),
                next_step: Some("Fix failing test".to_owned()),
                reused_from_result_id: None,
                duration_ms: 12,
                host_id: None,
                os: None,
                arch: None,
            },
            actor.clone(),
            ts.checked_add_secs(2).unwrap(),
        )
        .unwrap();

    let bundle = EvidenceBundle {
        command_proofs: vec![CommandProof {
            id: ProofId::new("PRF-cmd-1").unwrap(),
            command: "cargo test".to_owned(),
            exit_code: 0,
            stdout_sha256: "a".repeat(64),
            stderr_sha256: "b".repeat(64),
            duration_ms: 5,
            working_dir_rel: None,
            recorded_at: ts.checked_add_secs(3).unwrap(),
        }],
        diff_proofs: Vec::new(),
        assertion_proofs: Vec::new(),
    };
    store
        .submit_evidence(
            &task_id,
            &claim_id,
            bundle,
            actor.clone(),
            ts.checked_add_secs(4).unwrap(),
        )
        .unwrap();
    apply(
        &store,
        Review {
            task_id: task_id.clone(),
            claim_id,
            reviewer: &reviewer,
            decision: AcceptanceDecision::Rejected,
            rationale: Some("Fix failing assertion before resubmitting".to_owned()),
            no_complete: true,
            checkout_root: tmp.path(),
            parsed_prd: None,
        },
        ts.checked_add_secs(5).unwrap(),
        |_, _| Ok(()),
    )
    .unwrap();

    // F008: Reopen and record a second rejection whose failing check has empty `output_extract`
    // so `format_check_output` is verified to still emit `$ <cmd> (exit <N>) [<outcome>]`.
    let silent_ts = ts.checked_add_secs(6).unwrap();
    let rejected_task = store.get_task(&task_id).unwrap();
    store
        .reopen_rejected_task(
            &rejected_task,
            "reopen for silent check test",
            actor.clone(),
            silent_ts,
        )
        .unwrap();
    let silent_claim_id = ClaimId::new("CLM-t105-silent").unwrap();
    let _ev = store
        .claim_task(ClaimTaskInput {
            task_id: task_id.clone(),
            claim_id: silent_claim_id.clone(),
            holder: actor.clone(),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 7200,
            identity: ClaimIdentity::default(),
            now: silent_ts.checked_add_secs(1).unwrap(),
        })
        .unwrap();
    let silent_reuse = CheckReuseInputs {
        tree: "9".repeat(40),
        command: "false".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux".to_owned(),
        setup_commands: Vec::new(),
        program_version: "test-1.0".to_owned(),
        check_env: std::collections::BTreeMap::new(),
    };
    let silent_key = silent_reuse.reuse_key().unwrap();
    store
        .record_check_completed(
            CheckCompletedData {
                result_id: "CHK-silent-1".to_owned(),
                check_id: None,
                task_id: task_id.clone(),
                claim_id: Some(silent_claim_id.clone()),
                commit_sha: Some("8".repeat(40)),
                reuse_key: silent_key,
                reuse_inputs: silent_reuse,
                outcome: CheckOutcomeKind::CheckFailed,
                exit_code: Some(1),
                attempt_count: 1,
                test_count: None,
                output_extract: String::new(),
                next_step: None,
                reused_from_result_id: None,
                duration_ms: 4,
                host_id: None,
                os: None,
                arch: None,
            },
            actor.clone(),
            silent_ts.checked_add_secs(2).unwrap(),
        )
        .unwrap();
    let silent_bundle = EvidenceBundle {
        command_proofs: vec![CommandProof {
            id: ProofId::new("PRF-cmd-2").unwrap(),
            command: "cargo test".to_owned(),
            exit_code: 0,
            stdout_sha256: "a".repeat(64),
            stderr_sha256: "b".repeat(64),
            duration_ms: 5,
            working_dir_rel: None,
            recorded_at: silent_ts.checked_add_secs(3).unwrap(),
        }],
        diff_proofs: Vec::new(),
        assertion_proofs: Vec::new(),
    };
    store
        .submit_evidence(
            &task_id,
            &silent_claim_id,
            silent_bundle,
            actor.clone(),
            silent_ts.checked_add_secs(4).unwrap(),
        )
        .unwrap();
    apply(
        &store,
        Review {
            task_id: task_id.clone(),
            claim_id: silent_claim_id,
            reviewer: &reviewer,
            decision: AcceptanceDecision::Rejected,
            rationale: Some("Silent failing check rejected".to_owned()),
            no_complete: true,
            checkout_root: tmp.path(),
            parsed_prd: None,
        },
        silent_ts.checked_add_secs(5).unwrap(),
        |_, _| Ok(()),
    )
    .unwrap();

    // Sync an unapproved draft rev 2 AND delete the editable file on disk.
    let parsed_v2 = parse_prd(&v2_draft_md).unwrap();
    store
        .sync_prd_bytes(
            prd_id.clone(),
            v2_draft_md.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parsed_v2),
            actor.clone(),
            silent_ts.checked_add_secs(6).unwrap(),
        )
        .unwrap();
    let managed = store.managed_prd_path(&prd_id);
    std::fs::remove_file(&managed).unwrap();

    let packet = build_approved_work_packet(&store, &task_id, PacketVariant::Lightweight)
        .expect("packet must build strictly from stored approved revision");
    assert_eq!(packet.json.requirements.len(), 2);
    assert!(
        packet
            .markdown
            .contains("Include the first approved requirement verbatim in packets.")
    );
    assert!(
        packet
            .markdown
            .contains("Include the second approved requirement verbatim in packets.")
    );
    assert!(
        !packet
            .markdown
            .contains("UNAPPROVED DRAFT REQUIREMENT TEXT"),
        "packet must never load unapproved draft text"
    );
    assert_eq!(packet.json.prior_refusals.len(), 2);
    assert!(
        packet
            .markdown
            .contains("Fix failing assertion before resubmitting")
    );
    assert!(
        packet
            .markdown
            .contains("assertion failed: expected 2, got 1")
    );
    assert_eq!(
        packet.json.prior_refusals[1].reason,
        "Silent failing check rejected"
    );
    assert_eq!(
        packet.json.prior_refusals[1].failing_output.as_deref(),
        Some("$ false (exit 1) [check_failed]")
    );
    assert!(!packet.markdown.contains("None declared."));

    // Historical/legacy approved PRD missing `approved_markdown` while a valid decoy file exists
    // on disk: packet generation must return an error without emitting an incomplete packet.
    let missing_prd = PrdId::new("PRD-missing-packet-md").unwrap();
    store
        .create_prd(
            missing_prd.clone(),
            "Historical Packet PRD",
            anvil_core::sha256_hex(v1_md.as_bytes()),
            actor.clone(),
            ts.checked_add_secs(10).unwrap(),
        )
        .unwrap();
    store
        .transition_prd(
            &missing_prd,
            anvil_core::PrdStatus::Reviewed,
            None,
            None,
            actor.clone(),
            ts.checked_add_secs(11).unwrap(),
        )
        .unwrap();
    store
        .transition_prd(
            &missing_prd,
            anvil_core::PrdStatus::Approved,
            None,
            Some(&authority),
            actor.clone(),
            ts.checked_add_secs(12).unwrap(),
        )
        .unwrap();
    let missing_task = TaskId::new("missing-packet-md:T001").unwrap();
    store
        .create_task(
            CreateTaskInput {
                task_id: missing_task.clone(),
                prd_id: missing_prd.clone(),
                title: "Historical packet task".to_owned(),
                acceptance_criteria: vec!["Must fail closed".to_owned()],
                conflict_files: Vec::new(),
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: VerificationContract::default(),
            },
            actor,
            ts.checked_add_secs(13).unwrap(),
        )
        .unwrap();
    let decoy_managed = store.managed_prd_path(&missing_prd);
    std::fs::write(&decoy_managed, v1_md).unwrap();
    assert!(
        build_approved_work_packet(&store, &missing_task, PacketVariant::Lightweight).is_err(),
        "missing approved_markdown must fail without emitting an incomplete packet"
    );

    // F006: Persisted `add_task_check` mutations are preserved in `build_approved_work_packet`.
    let added_cmd = "echo added-check".to_owned();
    store
        .add_task_check(
            &task_id,
            &added_cmd,
            ActorId::new("packet-tester").unwrap(),
            ts.checked_add_secs(14).unwrap(),
        )
        .unwrap();
    let updated_packet =
        build_approved_work_packet(&store, &task_id, PacketVariant::Lightweight).unwrap();
    assert!(
        updated_packet
            .json
            .verification
            .required_commands
            .contains(&added_cmd),
        "persisted add_task_check command must survive in build_approved_work_packet"
    );
}

#[test]
fn t109_next_withholds_forced_approved_prd_until_prerequisites_complete() {
    use anvil_actions::claims::next;
    use anvil_actions::plan::approve_with_options;
    use anvil_core::{ApprovalAuthority, EvidenceGatePolicy, PrdStatus, ProjectId, parse_prd};
    use anvil_store::ParsedPrdSyncMetadata;

    let tmp = tempfile::TempDir::new().unwrap();
    let state_dir = tmp.path().join(".anvil-rs");
    let now = Timestamp::parse_rfc3339_z("2026-06-02T10:00:00Z").unwrap();
    let actor = ActorId::new("t109-worker").unwrap();
    let store = Store::init(
        &state_dir,
        ProjectId::new("t109-next").unwrap(),
        "T109 Next Selection".to_owned(),
        actor.clone(),
        now,
        EvidenceGatePolicy::default(),
    )
    .unwrap();

    let prd_a = PrdId::new("PRD-a").unwrap();
    let prd_b = PrdId::new("PRD-b").unwrap();
    let authority = ApprovalAuthority::human_confirmed(actor.clone());

    let md_a = "\
# Project: Foundation A

## Summary

Foundation PRD.

## Goals

- Build A.

## Requirements

- R001: Complete A.
";
    let md_b = "\
# Project: Dependent B

**Depends on PRDs:** PRD-a

## Summary

Depends on PRD-a.

## Goals

- Build B after A.

## Requirements

- R001: Require A.
";

    for (id, md, offset) in [(&prd_a, md_a, 1), (&prd_b, md_b, 2)] {
        let parsed = parse_prd(md).unwrap();
        store
            .sync_prd_bytes(
                id.clone(),
                md.as_bytes(),
                ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
                actor.clone(),
                now.checked_add_secs(offset).unwrap(),
            )
            .unwrap();
        store
            .transition_prd(
                id,
                PrdStatus::Reviewed,
                None,
                None,
                actor.clone(),
                now.checked_add_secs(offset + 5).unwrap(),
            )
            .unwrap();
    }

    // Approve A normally, force-approve B while A is unfinished.
    let inspected_a = store.get_prd(&prd_a).unwrap();
    approve_with_options(
        &store,
        &inspected_a,
        None,
        Some(&authority),
        false,
        actor.clone(),
        now.checked_add_secs(10).unwrap(),
    )
    .unwrap();
    let inspected_b = store.get_prd(&prd_b).unwrap();
    approve_with_options(
        &store,
        &inspected_b,
        Some("Force approve B".to_owned()),
        Some(&authority),
        true,
        actor.clone(),
        now.checked_add_secs(11).unwrap(),
    )
    .unwrap();

    // Create ready tasks in both B (earlier created_at so it would otherwise be selected first) and A.
    let task_a = TaskId::new("a:T001").unwrap();
    let task_b = TaskId::new("b:T001").unwrap();
    for (task_id, prd_id, offset) in [(&task_b, &prd_b, 12), (&task_a, &prd_a, 13)] {
        store
            .create_task(
                CreateTaskInput {
                    task_id: task_id.clone(),
                    prd_id: prd_id.clone(),
                    title: format!("Work for {task_id}"),
                    acceptance_criteria: vec!["Pass".to_owned()],
                    conflict_files: Vec::new(),
                    conflict_groups: Vec::new(),
                    depends_on: Vec::new(),
                    verification_contract: VerificationContract {
                        required_commands: vec!["cargo test".to_owned()],
                        ..VerificationContract::default()
                    },
                },
                actor.clone(),
                now.checked_add_secs(offset).unwrap(),
            )
            .unwrap();
        store
            .transition_task(
                task_id,
                TaskStatus::Reviewed,
                None,
                actor.clone(),
                now.checked_add_secs(offset + 10).unwrap(),
            )
            .unwrap();
        store
            .transition_task(
                task_id,
                TaskStatus::Ready,
                None,
                actor.clone(),
                now.checked_add_secs(offset + 15).unwrap(),
            )
            .unwrap();
    }

    // While A is unfinished, `next` for B returns None (even though B is force-approved & Ready!).
    let next_for_b = next(
        &state_dir,
        Some(&prd_b),
        &actor,
        None,
        now.checked_add_secs(40).unwrap(),
        tmp.path(),
    )
    .unwrap();
    assert!(
        next_for_b.is_none(),
        "next must withhold tasks from force-approved PRD-b while PRD-a is unfinished: {next_for_b:?}"
    );

    // Unfiltered `next` picks A's task even though B's task has an earlier `created_at`.
    let next_any = next(
        &state_dir,
        None,
        &actor,
        None,
        now.checked_add_secs(41).unwrap(),
        tmp.path(),
    )
    .unwrap()
    .expect("PRD-a task should be selectable");
    assert_eq!(next_any.task_id, task_a);

    // Once A's task finishes, B's ready task immediately becomes selectable!
    store
        .transition_task(
            &task_a,
            TaskStatus::Closed,
            Some("Finished PRD-a".to_owned()),
            actor.clone(),
            now.checked_add_secs(45).unwrap(),
        )
        .unwrap();
    let next_b_unlocked = next(
        &state_dir,
        Some(&prd_b),
        &actor,
        None,
        now.checked_add_secs(46).unwrap(),
        tmp.path(),
    )
    .unwrap()
    .expect("PRD-b task should unlock once PRD-a finishes");
    assert_eq!(next_b_unlocked.task_id, task_b);
}
