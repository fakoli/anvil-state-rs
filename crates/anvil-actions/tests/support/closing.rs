use super::project::{SOURCE, actor, reviewed};
use anvil_actions::plan::{approve, plan_approved};
use anvil_core::{
    ActorId, ApprovalAuthority, CheckCompletedData, CheckOutcomeKind, ClaimId, TaskId, Timestamp,
};
use anvil_store::{ClaimTaskInput, Store};
use std::path::Path;
#[path = "repo.rs"]
mod repo;
#[path = "task.rs"]
mod task;
pub use repo::git;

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

pub fn prepare(store: &Store, repo: &Path, sibling: bool) -> Vec<TaskId> {
    repo::init(repo);
    git(repo, &["commit", "--allow-empty", "-qm", "initial"]);
    let mut source = SOURCE.replace("cargo test", "git diff --check");
    if sibling {
        source.push_str(SIBLING);
    }
    plan_review(store, reviewed(store, &source))
}

pub fn plan_review(store: &Store, draft: anvil_store::PrdView) -> Vec<TaskId> {
    let now = Timestamp::now();
    let authority = ApprovalAuthority::human_confirmed(actor());
    approve(store, &draft, None, Some(&authority), actor(), now).unwrap();
    plan_approved(store, &draft.prd_id, true, actor(), now)
        .unwrap()
        .created_tasks
}

pub fn complete_task(
    store: &Store,
    repo: &Path,
    task_id: &TaskId,
    actor: &ActorId,
    now: Timestamp,
    include_checked_sha: bool,
) -> (String, CheckCompletedData) {
    submit_at_head(store, repo, task_id, actor, now, include_checked_sha, None)
}

pub fn submit_at_head(
    store: &Store,
    repo: &Path,
    task_id: &TaskId,
    actor: &ActorId,
    now: Timestamp,
    include_checked_sha: bool,
    start: Option<&str>,
) -> (String, CheckCompletedData) {
    let sha = git(repo, &["rev-parse", "HEAD"]);
    let tree = git(repo, &["rev-parse", "HEAD^{tree}"]);
    let generation = store
        .latest_claim_for_task(task_id)
        .unwrap()
        .map_or(1, |claim| claim.generation + 1);
    let claim = ClaimId::new(format!(
        "CLM-{}-{generation}",
        task_id.as_str().replace(':', "-")
    ))
    .unwrap();
    let input = ClaimTaskInput {
        claim_id: claim.clone(),
        task_id: task_id.clone(),
        holder: actor.clone(),
        lease_ttl_secs: 3600,
        max_claim_age_secs: 7200,
        identity: Default::default(),
        now,
    };
    if let Some(start) = start {
        let prep = store.lock_claim_preparation(task_id).unwrap();
        let context = anvil_core::ClaimGitContext {
            repository_id: "b".repeat(64),
            worktree_root: repo.display().to_string(),
            start_sha: start.into(),
            base_sha: start.into(),
        };
        store
            .claim_prepared_task(
                input,
                Some("claim/test".into()),
                Some(context),
                generation,
                &prep,
            )
            .unwrap();
    } else {
        store.claim_task(input).unwrap();
    }
    let task = store.get_task(task_id).unwrap();
    let mut checks = Vec::new();
    for (index, command) in task
        .verification_contract
        .required_commands
        .into_iter()
        .enumerate()
    {
        let mut inputs = task::inputs(&tree, &command, "git-test");
        inputs.os = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);
        let mut check = task::check_result(
            format!("RES-{claim}-{index}"),
            task_id,
            Some(&claim),
            &sha,
            inputs,
            CheckOutcomeKind::Passed,
        );
        check.commit_sha = include_checked_sha.then(|| sha.clone());
        check.output_extract = "1 passed".into();
        check.duration_ms = 5;
        checks.push(check);
    }
    let result = checks[0].clone();
    store
        .commit_automatic_submit_pass(task_id, Some(&claim), checks, actor.clone(), now)
        .unwrap();
    (sha, result)
}
