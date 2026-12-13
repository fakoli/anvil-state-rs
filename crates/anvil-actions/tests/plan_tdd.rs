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

#[test]
fn approved_user_prd_small_keeps_its_own_ids_and_dependencies() {
    use anvil_actions::add::{AddRequest, add};
    use anvil_core::{PrdId, PrdStatus, TaskId, parse_prd};
    use anvil_store::{CreateTaskInput, ParsedPrdSyncMetadata};

    let source = format!(
        "{SOURCE}
### T002: Check dependency
**Feature:** F001
**Priority:** high
**Dependencies:** T001
**Acceptance criteria:**
- Depends on the planned task.
**Verification:**
- `cargo test`
"
    );
    for has_earlier_plan in [false, true] {
        let (_dir, store) = fixture();
        let prd_id = PrdId::new("PRD-small").unwrap();
        let now = Timestamp::now();
        store
            .sync_prd_bytes(
                prd_id.clone(),
                source.as_bytes(),
                ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&source).unwrap()),
                actor(),
                now,
            )
            .unwrap();
        if has_earlier_plan {
            store
                .create_task(
                    CreateTaskInput {
                        task_id: TaskId::new("small:T001").unwrap(),
                        prd_id: prd_id.clone(),
                        title: "Already planned".into(),
                        acceptance_criteria: vec!["Preserve identity".into()],
                        conflict_files: vec![],
                        conflict_groups: vec![],
                        depends_on: vec![],
                        verification_contract: Default::default(),
                    },
                    actor(),
                    now,
                )
                .unwrap();
        }
        let unplanned = add(
            &store,
            AddRequest {
                title: "Check".into(),
                check: "cargo test".into(),
                files: vec![],
                actor: actor(),
                now,
                claim: None,
            },
        )
        .unwrap()
        .task_id;
        assert!(store.get_task(&unplanned).unwrap().unplanned);
        let draft = store.get_prd(&prd_id).unwrap();
        assert_refusal(
            plan(&store, &draft, &source, false, actor(), now).unwrap_err(),
            RefusalKind::PrdNotApproved,
        );
        store
            .transition_prd(&prd_id, PrdStatus::Reviewed, None, None, actor(), now)
            .unwrap();
        approve(
            &store,
            &store.get_prd(&prd_id).unwrap(),
            None,
            Some(&ApprovalAuthority::human_confirmed(actor())),
            actor(),
            now,
        )
        .unwrap();
        let approved = store.get_prd(&prd_id).unwrap();
        let outcome = plan(&store, &approved, &source, false, actor(), now).unwrap();
        let dependency = TaskId::new(if has_earlier_plan {
            "small:T001"
        } else {
            "PRD-small:T001"
        })
        .unwrap();
        assert_ne!(dependency, unplanned);
        let canonical = TaskId::new("PRD-small:T001").unwrap();
        assert_eq!(
            anvil_actions::plan::planned_id(
                &prd_id,
                &canonical,
                false,
                &std::collections::BTreeSet::from([dependency.clone()])
            )
            .unwrap(),
            dependency
        );
        assert_eq!(outcome.existing_tasks.len(), usize::from(has_earlier_plan));
        let dependent = store
            .get_task(&TaskId::new("PRD-small:T002").unwrap())
            .unwrap();
        assert_eq!(dependent.depends_on, [dependency]);
        assert!(!dependent.unplanned);
        assert!(
            plan(&store, &approved, &source, false, actor(), now)
                .unwrap()
                .created_tasks
                .is_empty()
        );
    }
}

#[test]
fn assisted_plan_skips_foreign_ids_without_adopting_their_dependencies() {
    use anvil_actions::plan::{ExtraTask, plan_with_extras};
    use anvil_core::{PrdId, PrdStatus, TaskId, parse_prd};
    use anvil_store::{CreateTaskInput, ParsedPrdSyncMetadata};

    let (_dir, store) = fixture();
    let now = Timestamp::now();
    let other = reviewed(&store, SOURCE);
    let foreign_id = TaskId::new("T003").unwrap();
    store
        .create_task(
            CreateTaskInput {
                task_id: foreign_id.clone(),
                prd_id: other.prd_id.clone(),
                title: "Foreign task".into(),
                acceptance_criteria: vec!["Preserve identity".into()],
                conflict_files: vec![],
                conflict_groups: vec![],
                depends_on: vec![],
                verification_contract: Default::default(),
            },
            actor(),
            now,
        )
        .unwrap();
    let prd_id = PrdId::new("PRD-default").unwrap();
    store
        .sync_prd_bytes(
            prd_id.clone(),
            SOURCE.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(SOURCE).unwrap()),
            actor(),
            now,
        )
        .unwrap();
    store
        .transition_prd(&prd_id, PrdStatus::Reviewed, None, None, actor(), now)
        .unwrap();
    approve(
        &store,
        &store.get_prd(&prd_id).unwrap(),
        None,
        Some(&ApprovalAuthority::human_confirmed(actor())),
        actor(),
        now,
    )
    .unwrap();
    let suggested = |id: &str| ExtraTask {
        task_id: TaskId::new(id).unwrap(),
        title: "Proposal".into(),
        acceptance_criteria: vec!["Check the result".into()],
        conflict_files: vec![],
        depends_on: vec![foreign_id.clone()],
    };
    let result = plan_with_extras(
        &store,
        &store.get_prd(&prd_id).unwrap(),
        SOURCE,
        false,
        vec![suggested("T003"), suggested("T004")],
        actor(),
        now,
    )
    .unwrap();
    assert_eq!(result.added_extras, 1);
    assert_eq!(
        result.outcome.created_tasks,
        [TaskId::new("T001").unwrap(), TaskId::new("T004").unwrap()]
    );
    assert_eq!(store.get_task(&foreign_id).unwrap().prd_id, other.prd_id);
    assert!(
        store
            .get_task(&TaskId::new("T004").unwrap())
            .unwrap()
            .depends_on
            .is_empty()
    );
}
