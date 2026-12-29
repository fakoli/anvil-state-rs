use super::project::{SOURCE, actor, reviewed};
use anvil_actions::plan::{approve, plan_approved};
use anvil_core::{
    ActorId, ApprovalAuthority, CheckCompletedData, CheckOutcomeKind, CheckReuseInputs, ClaimId,
    TaskId, Timestamp,
};
use anvil_store::{ClaimTaskInput, Store};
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

pub fn prepare(store: &Store, repo: &Path, sibling: bool) -> Vec<TaskId> {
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

pub fn git(dir: &Path, args: &[&str]) -> String {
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

pub fn complete_task(
    store: &Store,
    repo: &Path,
    task_id: &TaskId,
    actor: &ActorId,
    now: Timestamp,
    include_checked_sha: bool,
) -> (String, CheckCompletedData) {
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
    let mut checks = Vec::new();
    for (index, command) in task
        .verification_contract
        .required_commands
        .into_iter()
        .enumerate()
    {
        let reuse_inputs = CheckReuseInputs {
            tree: tree.clone(),
            command,
            working_dir_rel: ".".to_owned(),
            os: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
            program_version: "git-test".to_owned(),
            setup_commands: Vec::new(),
            check_env: BTreeMap::new(),
        };
        let key = reuse_inputs.reuse_key().unwrap();
        checks.push(CheckCompletedData {
            result_id: format!("RES-{}-{index}", task_id.as_str().replace(':', "-")),
            check_id: None,
            task_id: task_id.clone(),
            claim_id: Some(claim.clone()),
            commit_sha: include_checked_sha.then(|| sha.clone()),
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
        });
    }
    let result = checks[0].clone();
    store
        .commit_automatic_submit_pass(task_id, Some(&claim), checks, actor.clone(), now)
        .unwrap();
    (sha, result)
}
