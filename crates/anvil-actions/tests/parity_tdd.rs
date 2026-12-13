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

#[test]
fn state_only_submission_keeps_the_lease_on_refusal_and_never_fabricates_a_commit() {
    use anvil_actions::{
        RefusalKind,
        plan::{approve, plan},
        submit::{Submission, submit},
    };
    use anvil_core::{ApprovalAuthority, ClaimId, EvidenceCategory, TaskStatus, Timestamp};
    use anvil_store::ClaimTaskInput;
    use project::{SOURCE, actor, fixture, reviewed};
    let (dir, store) = fixture();
    let source = SOURCE.replace("cargo test", "printf ok");
    let prd = reviewed(&store, &source);
    let now = Timestamp::now();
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
