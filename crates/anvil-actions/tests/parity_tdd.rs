#![allow(clippy::unwrap_used)]
#[path = "support/project.rs"]
mod project;
#[path = "support/situations.rs"]
mod situations;

#[test]
fn lifecycle_exercises_every_common_refusal_and_successful_submission() {
    let rows = situations::lifecycle();
    for kind in anvil_actions::COMMON_MISTAKES {
        assert!(
            rows.iter().any(|(_, expected)| *expected == Some(kind)),
            "{kind:?}"
        );
    }
    assert_eq!(rows.last(), Some(&(situations::Situation::Submit, None)));
}

use anvil_actions::{
    RefusalKind,
    plan::{approve, plan},
    submit::{Submission, submit},
};
use anvil_core::TaskId;
use anvil_core::{ApprovalAuthority, ClaimId, EvidenceCategory, TaskStatus, Timestamp};
use anvil_store::ClaimTaskInput;
use anvil_store::Store;
use project::{SOURCE, actor, fixture, reviewed};

fn claimed_task(now: Timestamp) -> (tempfile::TempDir, Store, TaskId, ClaimId) {
    let (dir, store) = fixture();
    let source = SOURCE.replace("cargo test", "printf ok");
    let prd = reviewed(&store, &source);
    let authority = ApprovalAuthority::human_confirmed(actor());
    approve(&store, &prd, None, Some(&authority), actor(), now).unwrap();
    let approved = store.get_prd(&prd.prd_id).unwrap();
    let outcome = plan(&store, &approved, &source, false, actor(), now).unwrap();
    let task_id = &outcome.created_tasks[0];
    for status in [TaskStatus::Reviewed, TaskStatus::Ready] {
        store
            .transition_task(task_id, status, None, actor(), now)
            .unwrap();
    }
    let claim_id = ClaimId::new("CLM-submit").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: task_id.clone(),
            claim_id: claim_id.clone(),
            holder: actor(),
            identity: Default::default(),
            lease_ttl_secs: 600,
            max_claim_age_secs: 2400,
            now,
        })
        .unwrap();
    (dir, store, task_id.clone(), claim_id)
}

#[test]
fn state_only_submission_keeps_the_lease_on_refusal_and_never_fabricates_a_commit() {
    let now = Timestamp::now();
    let (dir, store, task_id, claim_id) = claimed_task(now);
    let task_id = &task_id;
    let run = |commands| {
        submit(
            &store,
            Submission {
                task_id,
                actor: actor(),
                claim: None,
                session_id: None,
                commands,
                diff_files: vec![],
                category: EvidenceCategory::Completion,
                timeout_secs: 5,
                working_dir: dir.path(),
                checkout_root: dir.path(),
                parsed_prd: None,
            },
            now,
        )
    };
    for commands in [vec![], vec![" ".to_owned()]] {
        let issue = run(commands).unwrap_err();
        assert_eq!(issue.kind, RefusalKind::MissingEvidence);
        assert_eq!(issue.next_command(), None);
        assert_eq!(
            store.get_task(task_id).unwrap().active_claim_id.as_ref(),
            Some(&claim_id)
        );
    }
    let submitted = run(vec!["printf ok".to_owned()]).unwrap();
    assert_eq!(submitted.claim_id, claim_id);
    assert!(submitted.commit_sha.is_none());
    assert_eq!(
        store.get_task(task_id).unwrap().status,
        TaskStatus::NeedsReview
    );
}

#[test]
fn live_writer_rejects_a_lease_that_expired_after_the_supplied_check_time() {
    let captured_at = Timestamp::now().checked_add_secs(-720).unwrap();
    let (_dir, store, task_id, claim_id) = claimed_task(captured_at);
    let claim = store.get_claim(&claim_id).unwrap();
    assert!(claim.lease_expires_at > captured_at);
    let result = store.submit_captured_evidence(
        &claim,
        None,
        vec![],
        anvil_core::EvidenceBundle::default(),
        None,
        actor(),
        captured_at,
    );
    assert!(
        matches!(result, Err(anvil_store::StoreError::ClaimExpired { .. })),
        "{result:?}"
    );
    assert_eq!(
        store.get_task(&task_id).unwrap().status,
        TaskStatus::Claimed
    );
}

#[cfg(unix)]
#[test]
fn forced_release_while_checks_run_returns_the_audited_handoff() {
    use std::{
        fs, thread,
        time::{Duration, Instant},
    };
    let (dir, store, task_id, claim_id) = claimed_task(Timestamp::now());
    let path = dir.path().to_owned();
    let operator = anvil_core::ActorId::new("lead").unwrap();
    let writer = thread::spawn(move || {
        let db = Store::open(&path).unwrap();
        submit(
            &db,
            Submission {
                task_id: &task_id,
                actor: actor(),
                claim: None,
                session_id: None,
                commands: vec![
                    "touch started && while [ ! -f released ]; do sleep 0.02; done".into(),
                ],
                diff_files: vec![],
                category: EvidenceCategory::Completion,
                timeout_secs: 10,
                working_dir: &path,
                checkout_root: &path,
                parsed_prd: None,
            },
            Timestamp::now(),
        )
        .unwrap_err()
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    while !dir.path().join("started").exists() {
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(10));
    }
    store
        .force_release_claim(&claim_id, "reassigned", operator.clone(), Timestamp::now())
        .unwrap();
    fs::write(dir.path().join("released"), "").unwrap();
    let error = writer.join().unwrap();
    assert_eq!(error.kind, RefusalKind::StaleClaim);
    assert_eq!(error.holder(), Some(&operator));
    assert!(error.detail().unwrap().contains("reassigned"));
}
