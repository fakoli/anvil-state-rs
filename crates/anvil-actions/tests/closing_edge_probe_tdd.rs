//! Automatic enrollment after the last unfinished task leaves a plan.
#![allow(clippy::unwrap_used)]
#[path = "support/project.rs"]
mod project;

use anvil_actions::{
    apply::{apply_landed, close_tasks},
    closing::{PrdClosingReadiness, assess_prd_closing},
    plan::{approve, plan_approved},
    submit::{AutoSubmitRequest, submit_automatic_sync},
};
use anvil_core::{
    ActorId, AnvilConfig, ApprovalAuthority, CheckCompletedData, CheckOutcomeKind,
    CheckReuseInputs, ClaimId, ClosingResultIdentity, ClosingReviewRecordedData,
    ClosingReviewStatus, TaskId, TaskStatus, Timestamp,
};
use anvil_store::{ClaimTaskInput, Store};
use project::{SOURCE, actor, fixture, reviewed};
use std::time::Duration;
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
    };
    store
        .commit_automatic_submit_pass(
            task_id,
            Some(&claim),
            vec![result.clone()],
            actor.clone(),
            now,
        )
        .unwrap();
    (sha, result)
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
    let (first, _) = complete_task(&store, &repo, &tasks[0], &actor(), Timestamp::now(), true);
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
    complete_task(&store, &repo, &tasks[0], &actor(), Timestamp::now(), true);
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
    complete_task(&store, &repo, &tasks[0], &actor(), Timestamp::now(), true);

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

#[test]
fn done_task_new_commit_resubmission_enrolls_new_closing_result() {
    resubmit_finished_task(true, true);
}

#[test]
fn a_same_commit_recheck_does_not_trigger_another_review() {
    resubmit_finished_task(false, true);
}

#[test]
fn first_known_checked_head_of_a_done_task_needs_its_own_landing() {
    resubmit_finished_task(true, false);
}

fn resubmit_finished_task(change_head: bool, include_checked_sha: bool) {
    let (dir, store) = fixture();
    let repo = dir.path().join("repo");
    let tasks = prepare(&store, &repo, false);
    let task = tasks[0].clone();
    let prd_id = store.get_task(&task).unwrap().prd_id;
    let actor = actor();
    let now = Timestamp::now();
    let (first, mut check) = complete_task(&store, &repo, &task, &actor, now, include_checked_sha);

    let identity = ClosingResultIdentity {
        prd_id: prd_id.clone(),
        approved_revision: 1,
        task_commits: BTreeMap::from([(task.clone(), first.clone())]),
    };
    let old = store
        .record_closing_review(
            ClosingReviewRecordedData {
                review_id: identity.review_id().unwrap(),
                prd_id: prd_id.clone(),
                approved_revision: 1,
                result_key: identity.result_key().unwrap(),
                task_commits: identity.task_commits.clone(),
                integrated_commit: first.clone(),
                status: ClosingReviewStatus::Completed,
                manual: false,
                reason: None,
                requirement_results: Vec::new(),
            },
            actor.clone(),
            now,
        )
        .unwrap();
    assert!(old.is_some());
    // The integrated squash SHA need not equal the checked commit.
    git(&repo, &["commit", "--allow-empty", "-qm", "squash"]);
    let squash = git(&repo, &["rev-parse", "HEAD"]);
    apply_landed(
        &store,
        &task,
        include_checked_sha.then_some(squash.as_str()),
        None,
        &actor,
        now,
    )
    .unwrap();
    if !change_head {
        check.result_id.push_str("-legacy");
        check.commit_sha = None;
        check.claim_id = None;
        store
            .record_check_completed(check, actor.clone(), now)
            .unwrap();
    }
    git(&repo, &["checkout", "-q", "--detach", &first]);
    if change_head {
        git(&repo, &["checkout", "-qb", "updated"]);
        fs::write(repo.join("change.txt"), "changed").unwrap();
        git(&repo, &["add", "change.txt"]);
        git(&repo, &["commit", "-qm", "new checked commit"]);
    }
    let config = AnvilConfig::default();
    let outcome = submit_automatic_sync(
        &store,
        AutoSubmitRequest {
            task_id: &task,
            claim: None,
            actor: actor.clone(),
            session_id: None,
            add_checks: Vec::new(),
            replace_check: None,
            check_only: false,
            wait: true,
            fresh: true,
            timeout_secs: 30,
            wait_budget: Duration::from_secs(60),
            working_dir: &repo,
            config: &config,
            program_version_override: Some("git-test".to_owned()),
        },
        now.checked_add_secs(1).unwrap(),
    )
    .unwrap();
    assert!(
        matches!(
            outcome,
            anvil_actions::submit::AutoSubmitOutcome::Done { .. }
        ),
        "{outcome:?}"
    );
    assert_eq!(store.get_task(&task).unwrap().status, TaskStatus::Done);
    let selection = store.state_dir().join("check-runner/closing-selected.json");
    if change_head {
        assert!(store.current_closing_review(&prd_id).unwrap().is_none());
        assert!(selected(&store).get(prd_id.as_str()).is_some());
        let readiness = assess_prd_closing(&store, &repo, "main", &prd_id).unwrap();
        assert!(
            matches!(readiness, PrdClosingReadiness::WaitingToLand { .. }),
            "{readiness:?}"
        );
        assert!(store.list_task_landings(None).unwrap().is_empty());
        let head = git(&repo, &["rev-parse", "HEAD"]);
        git(&repo, &["checkout", "-q", "main"]);
        git(&repo, &["merge", "-q", "--no-edit", "updated"]);
        let merged = git(&repo, &["rev-parse", "HEAD"]);
        apply_landed(&store, &task, Some(&merged), None, &actor, Timestamp::now()).unwrap();
        let ready = assess_prd_closing(&store, &repo, "main", &prd_id).unwrap();
        assert!(
            matches!(ready, PrdClosingReadiness::ReadyToRecordDue {identity,integrated_commit,..} if identity.task_commits[&task]==head && integrated_commit==merged)
        );
    } else {
        assert!(!selection.exists());
        assert_eq!(store.list_task_landings(Some(&task)).unwrap().len(), 1);
    }
}

#[cfg(unix)]
#[test]
fn moving_main_never_reviews_the_parent() {
    use std::os::unix::fs::PermissionsExt;

    if std::env::var_os("CLOSING_EDGE_REAL_GIT_PATH").is_none() {
        let wrapper_dir = tempfile::TempDir::new().unwrap();
        let wrapper = wrapper_dir.path().join("git");
        fs::write(
            &wrapper,
            r#"#!/bin/sh
set -eu
PATH="$CLOSING_EDGE_REAL_GIT_PATH"
export PATH
if [ "$*" = "rev-parse --verify --end-of-options main" ] && [ -f .git/advance-main-once ]; then
  previous=$(git "$@")
  git update-ref refs/heads/main HEAD "$previous"
  rm -f .git/advance-main-once
  printf '%s\n' "$previous"
  exit 0
fi
exec git "$@"
"#,
        )
        .unwrap();
        fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();
        let real_path = std::env::var_os("PATH").unwrap_or_default();
        let mut paths = vec![wrapper_dir.path().to_path_buf()];
        paths.extend(std::env::split_paths(&real_path));
        let path = std::env::join_paths(paths).unwrap();
        let output = Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("moving_main_never_reviews_the_parent")
            .env("PATH", path)
            .env("CLOSING_EDGE_REAL_GIT_PATH", real_path)
            .output()
            .unwrap();
        assert!(
            output.status.success()
                && String::from_utf8_lossy(&output.stdout).contains("1 passed;"),
            "child failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    let (dir, store) = fixture();
    let repo = dir.path().join("repo");
    let tasks = prepare(&store, &repo, false);
    let task = tasks[0].clone();
    let prd_id = store.get_task(&task).unwrap().prd_id;
    let parent = git(&repo, &["rev-parse", "main"]);
    git(&repo, &["checkout", "-qb", "checked"]);
    fs::write(repo.join("checked.txt"), "checked\n").unwrap();
    git(&repo, &["add", "checked.txt"]);
    git(&repo, &["commit", "-qm", "checked work"]);
    let (checked, _) = complete_task(&store, &repo, &task, &actor(), Timestamp::now(), true);
    assert_ne!(checked, parent);
    for recorded in [false, true] {
        if recorded {
            git(&repo, &["update-ref", "refs/heads/main", &parent, &checked]);
            apply_landed(
                &store,
                &task,
                Some(&checked),
                None,
                &actor(),
                Timestamp::now(),
            )
            .unwrap();
        }
        fs::write(repo.join(".git/advance-main-once"), b"").unwrap();

        let first = assess_prd_closing(&store, &repo, "main", &prd_id).unwrap();
        assert!(
            matches!(first, PrdClosingReadiness::WaitingToLand { .. }),
            "{first:?}"
        );
        assert_eq!(git(&repo, &["rev-parse", "main"]), checked);
        let second = assess_prd_closing(&store, &repo, "main", &prd_id).unwrap();
        assert!(
            matches!(&second, PrdClosingReadiness::ReadyToRecordDue { integrated_commit, .. } if integrated_commit == &checked),
            "{second:?}"
        );
    }
}

#[test]
fn a_check_without_a_commit_does_not_discard_existing_landing_proof() {
    let (dir, store) = fixture();
    let repo = dir.path().join("repo");
    let tasks = prepare(&store, &repo, false);
    let task = &tasks[0];
    let (head, mut check) = complete_task(&store, &repo, task, &actor(), Timestamp::now(), true);
    apply_landed(&store, task, Some(&head), None, &actor(), Timestamp::now()).unwrap();
    let prior = store.list_task_landings(Some(task)).unwrap();
    assert_eq!(prior.len(), 1);
    check.result_id.push_str("-legacy");
    check.commit_sha = None;
    check.claim_id = None;
    store
        .record_check_completed(check, actor(), Timestamp::now())
        .unwrap();
    assert_eq!(store.list_task_landings(None).unwrap(), prior);
}
