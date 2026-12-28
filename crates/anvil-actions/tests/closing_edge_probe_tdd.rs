//! Automatic enrollment after the last unfinished task leaves a plan.
#![allow(clippy::unwrap_used)]
#[path = "support/project.rs"]
mod project;

use anvil_actions::{
    apply::{apply_landed, close_tasks},
    plan::{approve, plan_approved},
};
use anvil_core::{
    ActorId, ApprovalAuthority, CheckCompletedData, CheckOutcomeKind, CheckReuseInputs, ClaimId,
    TaskId, Timestamp,
};
use anvil_store::{ClaimTaskInput, Store};
use project::{SOURCE, actor, fixture, reviewed};
use std::{collections::BTreeMap, fs, path::Path, process::Command};

const SIBLING: &str = "
### T002: Check documentation
**Feature:** F001
**Priority:** high
**Likely files:** docs/
**Acceptance criteria:**
- Keep the guide current.
**Verification:**
- `git diff --check`
";

fn prepare(store: &Store, repo: &Path, sibling: bool) -> Vec<TaskId> {
    fs::create_dir(repo).unwrap();
    git(repo, &["init", "-q", "-b", "main"]);
    git(repo, &["commit", "--allow-empty", "-qm", "initial"]);
    let mut source = SOURCE.replace("cargo test", "git diff --check");
    if sibling {
        source.push_str(SIBLING);
    }
    let draft = reviewed(store, &source);
    let now = Timestamp::now();
    let authority = ApprovalAuthority::human_confirmed(actor());
    approve(store, &draft, None, Some(&authority), actor(), now).unwrap();
    plan_approved(store, &draft.prd_id, true, actor(), now)
        .unwrap()
        .created_tasks
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_AUTHOR_NAME", "Test User")
        .env("GIT_AUTHOR_EMAIL", "test@example.test")
        .env("GIT_COMMITTER_NAME", "Test User")
        .env("GIT_COMMITTER_EMAIL", "test@example.test")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn complete_task(
    store: &Store,
    repo: &Path,
    task_id: &TaskId,
    actor: &ActorId,
    now: Timestamp,
) -> String {
    let sha = git(repo, &["rev-parse", "HEAD"]);
    let tree = git(repo, &["rev-parse", "HEAD^{tree}"]);
    let claim = ClaimId::new(format!("CLM-{}", task_id.as_str().replace(':', "-"))).unwrap();
    store
        .claim_task(ClaimTaskInput {
            claim_id: claim.clone(),
            task_id: task_id.clone(),
            holder: actor.clone(),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 7200,
            identity: Default::default(),
            now,
        })
        .unwrap();
    let task = store.get_task(task_id).unwrap();
    let cmd = task.verification_contract.required_commands[0].clone();
    let reuse_inputs = CheckReuseInputs {
        tree,
        command: cmd.clone(),
        working_dir_rel: ".".to_owned(),
        os: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        program_version: "git-test".to_owned(),
        setup_commands: Vec::new(),
        check_env: BTreeMap::new(),
    };
    let key = reuse_inputs.reuse_key().unwrap();
    let result = CheckCompletedData {
        result_id: format!("RES-{}", task_id.as_str().replace(':', "-")),
        check_id: None,
        task_id: task_id.clone(),
        claim_id: Some(claim.clone()),
        commit_sha: Some(sha.clone()),
        reuse_inputs,
        reuse_key: key,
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
    };
    store
        .commit_automatic_submit_pass(task_id, Some(&claim), vec![result], actor.clone(), now)
        .unwrap();
    sha
}

fn close(store: &Store, id: &TaskId) {
    let resolved = close_tasks(
        store,
        &[id.to_string()],
        "superseded sibling",
        actor(),
        Timestamp::now(),
        |raw| TaskId::new(raw),
    )
    .unwrap();
    assert_eq!(resolved.len(), 1);
}

fn selected(store: &Store) -> serde_json::Value {
    let selection = store.state_dir().join("check-runner/closing-selected.json");
    serde_json::from_slice(&fs::read(selection).unwrap()).unwrap()
}

#[test]
fn closing_pending_sibling_makes_finished_prd_enroll() {
    let (dir, store) = fixture();
    let repo = dir.path().join("repo");
    let tasks = prepare(&store, &repo, true);
    let first = complete_task(&store, &repo, &tasks[0], &actor(), Timestamp::now());
    apply_landed(
        &store,
        &tasks[0],
        Some(&first),
        None,
        &actor(),
        Timestamp::now(),
    )
    .unwrap();
    let path = store.state_dir().join("check-runner/closing-selected.json");
    assert!(!path.exists());
    close(&store, &tasks[1]);
    let queue = selected(&store);
    assert_eq!(queue.as_object().unwrap().len(), 1);
    let planned = queue["PRD-demo"]["tasks"].as_object().unwrap();
    assert_eq!(planned.len(), 1);
    assert!(planned.contains_key(tasks[0].as_str()));
}

#[test]
fn closing_an_unplanned_task_does_not_enroll_a_finished_plan() {
    let (dir, store) = fixture();
    let repo = dir.path().join("repo");
    let tasks = prepare(&store, &repo, false);
    complete_task(&store, &repo, &tasks[0], &actor(), Timestamp::now());
    let extra = store
        .add_small_task(
            "Independent check",
            "git diff --check",
            &["other.txt".to_owned()],
            actor(),
            Timestamp::now(),
        )
        .unwrap();
    close(&store, &extra);
    assert!(
        !store
            .state_dir()
            .join("check-runner/closing-selected.json")
            .exists()
    );
}

#[test]
fn withdrawing_the_last_pending_sibling_selects_the_revised_plan() {
    let (dir, store) = fixture();
    let repo = dir.path().join("repo");
    let tasks = prepare(&store, &repo, true);
    complete_task(&store, &repo, &tasks[0], &actor(), Timestamp::now());

    let revised = reviewed(&store, &SOURCE.replace("cargo test", "git diff --check"));
    let authority = ApprovalAuthority::human_confirmed(actor());
    approve(
        &store,
        &revised,
        None,
        Some(&authority),
        actor(),
        Timestamp::now(),
    )
    .unwrap();
    let result = plan_approved(&store, &revised.prd_id, true, actor(), Timestamp::now()).unwrap();
    assert_eq!(result.withdrawn_tasks, vec![tasks[1].clone()]);
    let selected = selected(&store);
    let remaining = selected["PRD-demo"]["tasks"].as_object().unwrap();
    assert_eq!(remaining.len(), 1);
    assert!(remaining.contains_key(tasks[0].as_str()));
}
