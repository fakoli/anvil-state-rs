#![allow(clippy::unwrap_used)]

use anvil_actions::plan::{approve, plan};
use anvil_actions::{Refusal, RefusalKind};
use anvil_core::{ActorId, ApprovalAuthority, Timestamp};
#[path = "support/project.rs"]
mod project;
use project::{SOURCE, actor, fixture, reviewed};
fn assert_refusal(refusal: Refusal, expected: RefusalKind) {
    assert_eq!(refusal.code(), expected.code(), "{refusal:?}");
    assert_eq!(refusal.next_command(), expected.next_command());
}

#[test]
fn approval_requires_the_same_actor_and_an_explicit_human_decision() {
    let (_dir, store) = fixture();
    let prd = reviewed(&store, SOURCE);
    let events = std::fs::read(store.events_log_path()).unwrap();
    for authority in [
        None,
        Some(ApprovalAuthority::human_unconfirmed(actor())),
        Some(ApprovalAuthority::human_confirmed(
            ActorId::new("other").unwrap(),
        )),
        Some(ApprovalAuthority::DelegatedReview {
            policy_id: "policy".to_owned(),
            receipts: Vec::new(),
        }),
    ] {
        let error = approve(
            &store,
            &prd,
            None,
            authority.as_ref(),
            actor(),
            Timestamp::now(),
        )
        .unwrap_err();
        assert_refusal(error, RefusalKind::ApprovalRequired);
    }
    assert_eq!(store.get_prd(&prd.prd_id).unwrap(), prd);
    assert_eq!(std::fs::read(store.events_log_path()).unwrap(), events);
}

#[test]
fn stale_approval_and_even_an_empty_replan_are_rejected() {
    let (_dir, store) = fixture();
    let original = reviewed(&store, SOURCE);
    let changed = SOURCE.replace("Example", "Changed");
    let current = reviewed(&store, &changed);
    let authority = ApprovalAuthority::human_confirmed(actor());
    let authorize = |prd| {
        approve(
            &store,
            prd,
            None,
            Some(&authority),
            actor(),
            Timestamp::now(),
        )
    };
    assert_refusal(
        authorize(&original).unwrap_err(),
        RefusalKind::StaleRevision,
    );
    assert_eq!(store.get_prd(&current.prd_id).unwrap(), current);
    let run = |prd, source| plan(&store, prd, source, false, actor(), Timestamp::now());
    assert_refusal(
        run(&current, &changed).unwrap_err(),
        RefusalKind::PrdNotApproved,
    );
    authorize(&current).unwrap();
    let approved = store.get_prd(&current.prd_id).unwrap();
    assert_refusal(
        run(&approved, SOURCE).unwrap_err(),
        RefusalKind::StaleRevision,
    );
    assert!(store.list_tasks().unwrap().is_empty());
    let outcome = run(&approved, &changed).unwrap();
    assert_eq!(outcome.created_tasks[0].as_str(), "demo:T001");
    assert_eq!(store.list_tasks().unwrap()[0].conflict_files, ["src"]);
    let repeated = run(&approved, &changed).unwrap();
    assert!(repeated.created_tasks.is_empty());
    assert_eq!(repeated.existing_tasks, outcome.created_tasks);

    // Even identical source bytes cannot restore authority from an older revision.
    reviewed(&store, SOURCE);
    let newer = reviewed(&store, &changed);
    authorize(&newer).unwrap();
    let events = std::fs::read(store.events_log_path()).unwrap();
    assert_refusal(
        run(&approved, &changed).unwrap_err(),
        RefusalKind::StaleRevision,
    );
    assert_eq!(std::fs::read(store.events_log_path()).unwrap(), events);
}

#[test]
fn changed_managed_markdown_cannot_be_approved_or_planned() {
    let (_dir, store) = fixture();
    let prd = reviewed(&store, SOURCE);
    let managed = store.managed_prd_path(&prd.prd_id);
    let changed = SOURCE.replace("Example", "Edited");
    let authority = ApprovalAuthority::human_confirmed(actor());
    let authorize = || {
        approve(
            &store,
            &prd,
            None,
            Some(&authority),
            actor(),
            Timestamp::now(),
        )
    };
    std::fs::write(&managed, &changed).unwrap();
    assert_refusal(authorize().unwrap_err(), RefusalKind::StaleRevision);
    std::fs::write(&managed, SOURCE).unwrap();
    authorize().unwrap();
    let approved = store.get_prd(&prd.prd_id).unwrap();
    std::fs::write(&managed, &changed).unwrap();
    let result = plan(&store, &approved, SOURCE, false, actor(), Timestamp::now());
    assert_refusal(result.unwrap_err(), RefusalKind::StaleRevision);
    assert!(store.list_tasks().unwrap().is_empty());
}
