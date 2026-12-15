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

#[test]
fn lean_draft_approval_binds_one_human_decision_to_the_current_source() {
    use anvil_core::PrdStatus;
    let (_dir, store) = fixture();
    let prd = reviewed(&store, SOURCE);
    let now = Timestamp::now();
    store
        .transition_prd(&prd.prd_id, PrdStatus::Draft, None, None, actor(), now)
        .unwrap();
    let draft = store.get_prd(&prd.prd_id).unwrap();
    let before = std::fs::read(store.events_log_path()).unwrap();
    let confirm = |authority| approve(&store, &draft, None, authority, actor(), now);
    assert_refusal(confirm(None).unwrap_err(), RefusalKind::ApprovalRequired);
    let authority = ApprovalAuthority::human_confirmed(actor());
    let managed = store.managed_prd_path(&prd.prd_id);
    std::fs::write(&managed, SOURCE.replace("Example", "Changed")).unwrap();
    assert_refusal(
        confirm(Some(&authority)).unwrap_err(),
        RefusalKind::StaleRevision,
    );
    assert_eq!(std::fs::read(store.events_log_path()).unwrap(), before);
    std::fs::write(&managed, SOURCE).unwrap();
    confirm(Some(&authority)).unwrap();
    store
        .get_prd(&prd.prd_id)
        .unwrap()
        .validate_approval()
        .unwrap();
}

#[test]
fn lean_plan_promotes_the_entire_approved_batch_with_priority_and_replays() {
    use anvil_core::{TaskPriority, TaskStatus};
    let (dir, store) = fixture();
    let now = Timestamp::now();
    let draft = reviewed(&store, SOURCE);
    let authority = ApprovalAuthority::human_confirmed(actor());
    approve(&store, &draft, None, Some(&authority), actor(), now).unwrap();
    let approved = store.get_prd(&draft.prd_id).unwrap();
    let outcome = plan(&store, &approved, SOURCE, false, actor(), now).unwrap();
    let task = store.get_task(&outcome.created_tasks[0]).unwrap();
    assert_eq!(task.status, TaskStatus::Ready);
    assert_eq!(task.priority, TaskPriority::High);
    let before = store.canonical_snapshot().unwrap();
    assert!(
        plan(&store, &approved, SOURCE, false, actor(), now)
            .unwrap()
            .created_tasks
            .is_empty()
    );
    let (replayed, _) = anvil_store::Store::replay_from_empty(dir.path()).unwrap();
    assert_eq!(replayed.canonical_snapshot().unwrap(), before);
}

#[test]
fn lean_plan_with_one_missing_check_leaves_no_partial_tasks() {
    let (_dir, store) = fixture();
    let now = Timestamp::now();
    let source = format!(
        "{SOURCE}\n### T002: No check\n**Feature:** F001\n**Priority:** low\n**Acceptance criteria:**\n- Check manually.\n"
    );
    let draft = reviewed(&store, &source);
    let authority = ApprovalAuthority::human_confirmed(actor());
    approve(&store, &draft, None, Some(&authority), actor(), now).unwrap();
    let approved = store.get_prd(&draft.prd_id).unwrap();
    let before = std::fs::read(store.events_log_path()).unwrap();
    assert!(plan(&store, &approved, &source, false, actor(), now).is_err());
    assert_eq!(std::fs::read(store.events_log_path()).unwrap(), before);
    assert!(store.list_tasks().unwrap().is_empty());
}

#[test]
fn historical_plans_are_drafted_until_their_recorded_status_changes() {
    use anvil_core::{
        Event, EventPayload, TaskCreatedData, TaskId, TaskOrigin, TaskPriority, TaskStatus,
        canonical_json_bytes,
    };
    use anvil_store::Store;
    let (dir, store) = fixture();
    let draft = reviewed(&store, SOURCE);
    let authority = ApprovalAuthority::human_confirmed(actor());
    let now = Timestamp::now();
    approve(&store, &draft, None, Some(&authority), actor(), now).unwrap();
    let status = store.status().unwrap();
    let id = TaskId::new("demo:T001").unwrap();
    let created = Event::new(
        status.last_event_seq + 1,
        status.last_event_id,
        now,
        actor(),
        EventPayload::TaskCreated(TaskCreatedData {
            origin: Some(TaskOrigin::Planned),
            task_id: id.clone(),
            prd_id: draft.prd_id,
            title: "Historical plan".into(),
            description: String::new(),
            priority: None,
            acceptance_criteria: vec!["Check source.".into()],
            conflict_files: vec![],
            conflict_groups: vec![],
            depends_on: vec![],
            verification_contract: anvil_core::VerificationContract {
                required_commands: vec!["cargo test".into()],
                ..Default::default()
            },
        }),
    )
    .unwrap();
    let mut log = std::fs::read(store.events_log_path()).unwrap();
    log.extend(canonical_json_bytes(&created).unwrap());
    log.push(b'\n');
    std::fs::write(store.events_log_path(), &log).unwrap();
    let (store, _) = Store::replay_from_empty(dir.path()).unwrap();
    let task = store.get_task(&id).unwrap();
    assert_eq!(task.status, TaskStatus::Drafted);
    assert_eq!(task.priority, TaskPriority::Medium);
    let approved = store.get_prd(&task.prd_id).unwrap();
    plan(&store, &approved, SOURCE, false, actor(), now).unwrap();
    assert_eq!(std::fs::read(store.events_log_path()).unwrap(), log);
    for status in [TaskStatus::Reviewed, TaskStatus::Ready] {
        store
            .transition_task(&id, status, None, actor(), now)
            .unwrap();
    }
    let before = store.canonical_snapshot().unwrap();
    let (store, _) = Store::replay_from_empty(dir.path()).unwrap();
    assert_eq!(store.canonical_snapshot().unwrap(), before);
}

#[test]
fn gap_new_16_plan_with_expected_revision_rejects_intervening_revision_and_identical_bytes() {
    use anvil_actions::plan::{ExpectedPrdRevision, plan_with_expected_revision};
    use anvil_store::Store;

    let (dir, store) = fixture();
    let now = Timestamp::now();
    let authority = ApprovalAuthority::human_confirmed(actor());

    // Revision 1: reviewed + approved.
    let v1_reviewed = reviewed(&store, SOURCE);
    approve(&store, &v1_reviewed, None, Some(&authority), actor(), now).unwrap();
    let v1_approved = store.get_prd(&v1_reviewed.prd_id).unwrap();
    let expected_v1 = ExpectedPrdRevision::from_prd(&v1_approved);

    // Intervening writer commits revision 2 (different bytes) and approves it.
    let changed = SOURCE.replace("Example", "Intervening");
    let v2_reviewed = reviewed(&store, &changed);
    approve(&store, &v2_reviewed, None, Some(&authority), actor(), now).unwrap();
    let v2_approved = store.get_prd(&v2_reviewed.prd_id).unwrap();
    let log_after_v2 = std::fs::read(store.events_log_path()).unwrap();

    // Confirming with v1's expected identity fails with StaleRevision and appends zero events.
    let err_v2 = plan_with_expected_revision(
        &store,
        &v2_approved,
        &expected_v1,
        &changed,
        false,
        Vec::new(),
        actor(),
        now,
    )
    .unwrap_err();
    assert_refusal(err_v2, RefusalKind::StaleRevision);
    assert_eq!(
        std::fs::read(store.events_log_path()).unwrap(),
        log_after_v2
    );
    assert!(
        store
            .list_tasks_for_prd(&v1_approved.prd_id)
            .unwrap()
            .is_empty()
    );

    // Intervening writer reverts to IDENTICAL v1 bytes at revision 3 and approves it.
    let v3_reviewed = reviewed(&store, SOURCE);
    approve(&store, &v3_reviewed, None, Some(&authority), actor(), now).unwrap();
    let v3_approved = store.get_prd(&v3_reviewed.prd_id).unwrap();
    assert_eq!(v3_approved.revision, v1_approved.revision + 2);
    assert_eq!(v3_approved.content_sha256, v1_approved.content_sha256);
    let log_after_v3 = std::fs::read(store.events_log_path()).unwrap();

    let err_v3 = plan_with_expected_revision(
        &store,
        &v3_approved,
        &expected_v1,
        SOURCE,
        false,
        Vec::new(),
        actor(),
        now,
    )
    .unwrap_err();
    assert_refusal(err_v3, RefusalKind::StaleRevision);
    assert_eq!(
        std::fs::read(store.events_log_path()).unwrap(),
        log_after_v3
    );
    assert!(
        store
            .list_tasks_for_prd(&v1_approved.prd_id)
            .unwrap()
            .is_empty()
    );

    // Matching expected revision and digest under lock commits tasks once and survives replay.
    let expected_v3 = ExpectedPrdRevision::from_prd(&v3_approved);
    let committed = plan_with_expected_revision(
        &store,
        &v3_approved,
        &expected_v3,
        SOURCE,
        false,
        Vec::new(),
        actor(),
        now,
    )
    .unwrap();
    assert_eq!(committed.outcome.created_tasks.len(), 1);
    let (replayed, _) = Store::replay_from_empty(dir.path()).unwrap();
    let tasks = replayed.list_tasks_for_prd(&v1_approved.prd_id).unwrap();
    assert_eq!(tasks.len(), 1);
    assert_eq!(tasks[0].task_id, committed.outcome.created_tasks[0]);
}

#[test]
fn t104_plan_approved_reads_only_stored_approved_revision_ignoring_unsubmitted_drafts_and_deleted_files()
 {
    use anvil_actions::plan::plan_approved;
    use anvil_core::{EvidenceGatePolicy, PrdId, PrdStatus, ProjectId, parse_prd, sha256_hex};
    use anvil_store::{ParsedPrdSyncMetadata, Store};

    let dir = tempfile::tempdir().unwrap();
    let store = Store::init(
        dir.path(),
        ProjectId::new("t104-plan-approved").unwrap(),
        "T104 Plan Approved",
        actor(),
        Timestamp::now(),
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    let now = Timestamp::now();
    let prd_id = PrdId::new("PRD-approved-only").unwrap();

    let v1_md = "\
# Project: Approved Planning v1

## Summary

Plan strictly from stored approved text.

## Goals

- Read only approved PRD snapshots.

## Requirements

- R001: Ignore unsubmitted disk edits and newer drafts.

## Features

### F001: Approved Plan

**Requirements:** R001

## Tasks

### T001: Approved task

**Feature:** F001
**Priority:** high
**Acceptance criteria:**
- Created from approved revision 1.
**Verification:**
- `cargo test`
";
    let v2_unapproved_md = format!(
        "{v1_md}\n### T002: Unapproved draft task\n\n**Feature:** F001\n**Priority:** high\n**Acceptance criteria:**\n- Must never be created from an unapproved draft.\n**Verification:**\n- `cargo check`\n"
    );

    let parsed_v1 = parse_prd(v1_md).unwrap();
    store
        .sync_prd_bytes(
            prd_id.clone(),
            v1_md.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parsed_v1),
            actor(),
            now,
        )
        .unwrap();
    let authority = ApprovalAuthority::human_confirmed(actor());
    let inspected_v1 = store.get_prd(&prd_id).unwrap();
    approve(&store, &inspected_v1, None, Some(&authority), actor(), now).unwrap();

    // Mutate AND delete the editable managed file on disk; `plan_approved` must ignore it completely.
    let managed = store.managed_prd_path(&prd_id);
    std::fs::write(&managed, &v2_unapproved_md).unwrap();
    std::fs::remove_file(&managed).unwrap();
    assert!(!managed.exists());

    let planned = plan_approved(&store, &prd_id, false, actor(), now).unwrap();
    assert_eq!(planned.created_tasks.len(), 1);
    assert_eq!(planned.created_tasks[0].as_str(), "approved-only:T001");
    assert!(
        !planned
            .created_tasks
            .iter()
            .any(|id| id.bare_part() == "T002"),
        "unsubmitted disk task T002 must never be planned"
    );

    // Syncing an unapproved rev 2 draft adds T002 to the draft; `plan_approved` must fail closed
    // and create zero tasks from the unapproved revision.
    let parsed_v2 = parse_prd(&v2_unapproved_md).unwrap();
    store
        .sync_prd_bytes(
            prd_id.clone(),
            v2_unapproved_md.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parsed_v2),
            actor(),
            now.checked_add_secs(10).unwrap(),
        )
        .unwrap();
    let err_draft = plan_approved(
        &store,
        &prd_id,
        false,
        actor(),
        now.checked_add_secs(11).unwrap(),
    )
    .unwrap_err();
    assert_eq!(err_draft.kind, RefusalKind::PrdNotApproved);
    assert_eq!(
        store.list_tasks_for_prd(&prd_id).unwrap().len(),
        1,
        "unapproved draft must create zero new tasks"
    );

    // Historical/legacy approved PRD missing `approved_markdown` while a valid decoy file exists
    // on disk: `plan_approved` must fail closed without loading the fallback file.
    let missing_id = PrdId::new("PRD-missing-approved-md").unwrap();
    store
        .create_prd(
            missing_id.clone(),
            "Historical Approved PRD",
            sha256_hex(v1_md.as_bytes()),
            actor(),
            now.checked_add_secs(12).unwrap(),
        )
        .unwrap();
    store
        .transition_prd(
            &missing_id,
            PrdStatus::Reviewed,
            None,
            None,
            actor(),
            now.checked_add_secs(13).unwrap(),
        )
        .unwrap();
    store
        .transition_prd(
            &missing_id,
            PrdStatus::Approved,
            None,
            Some(&authority),
            actor(),
            now.checked_add_secs(14).unwrap(),
        )
        .unwrap();
    let decoy_managed = store.managed_prd_path(&missing_id);
    std::fs::create_dir_all(decoy_managed.parent().unwrap()).unwrap();
    std::fs::write(&decoy_managed, v1_md).unwrap();
    let err_missing = plan_approved(
        &store,
        &missing_id,
        false,
        actor(),
        now.checked_add_secs(15).unwrap(),
    )
    .unwrap_err();
    assert_eq!(err_missing.kind, RefusalKind::StoreError);
    assert!(
        err_missing
            .to_string()
            .contains("approved Markdown is missing"),
        "unexpected error for unreadable approved snapshot: {err_missing:?}"
    );
    assert!(
        store.list_tasks_for_prd(&missing_id).unwrap().is_empty(),
        "missing approved_markdown must create zero tasks from decoy file"
    );

    // F007: `plan_approved_with_expected_revision` checks expected base BEFORE `require_approved`,
    // returning `StaleRevision` when a caller passes a stale rev-1 base against draft rev-2.
    let stale_v1_expected = anvil_actions::plan::ExpectedPrdRevision::from_prd(&inspected_v1);
    let err_stale = anvil_actions::plan::plan_approved_with_expected_revision(
        &store,
        &stale_v1_expected,
        &prd_id,
        false,
        Vec::new(),
        actor(),
        now.checked_add_secs(16).unwrap(),
    )
    .unwrap_err();
    assert_eq!(err_stale.kind, RefusalKind::StaleRevision);
}

#[test]
fn t109_approve_enforces_prerequisites_and_keeps_force_separate_from_authority() {
    use anvil_actions::plan::{approve, approve_with_options};
    use anvil_core::{
        ApprovalAuthority, EvidenceGatePolicy, PrdId, PrdStatus, ProjectId, TaskId, TaskStatus,
        Timestamp, VerificationContract, parse_prd,
    };
    use anvil_store::{CreateTaskInput, ParsedPrdSyncMetadata, Store};

    let tmp = tempfile::TempDir::new().unwrap();
    let state_dir = tmp.path().join(".anvil-rs");
    let now = Timestamp::parse_rfc3339_z("2026-06-02T10:00:00Z").unwrap();
    let store = Store::init(
        &state_dir,
        ProjectId::new("t109-approve").unwrap(),
        "T109 Approval Gate".to_owned(),
        actor(),
        now,
        EvidenceGatePolicy::default(),
    )
    .unwrap();

    let prd_a = PrdId::new("PRD-a").unwrap();
    let prd_b = PrdId::new("PRD-b").unwrap();
    let prd_c = PrdId::new("PRD-c").unwrap();
    let authority = ApprovalAuthority::human_confirmed(actor());

    let md_a = "\
# Project: Foundation A

## Summary

Foundation PRD.

## Goals

- Build foundation.

## Requirements

- R001: Complete A first.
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
    let md_c = "\
# Project: Dependent C

## Summary

Also depends on PRD-a.

## Prerequisites

- PRD-a

## Goals

- Build C after A.

## Requirements

- R001: Require A.
";

    for (id, md, offset) in [(&prd_a, md_a, 1), (&prd_b, md_b, 2), (&prd_c, md_c, 3)] {
        let parsed = parse_prd(md).unwrap();
        store
            .sync_prd_bytes(
                id.clone(),
                md.as_bytes(),
                ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
                actor(),
                now.checked_add_secs(offset).unwrap(),
            )
            .unwrap();
        store
            .transition_prd(
                id,
                PrdStatus::Reviewed,
                None,
                None,
                actor(),
                now.checked_add_secs(offset + 10).unwrap(),
            )
            .unwrap();
    }

    // Approve A and create 2 open tasks in A.
    let inspected_a = store.get_prd(&prd_a).unwrap();
    approve(
        &store,
        &inspected_a,
        None,
        Some(&authority),
        actor(),
        now.checked_add_secs(20).unwrap(),
    )
    .unwrap();
    for (idx, suffix) in ["T001", "T002"].iter().enumerate() {
        store
            .create_task(
                CreateTaskInput {
                    task_id: TaskId::new(format!("a:{suffix}")).unwrap(),
                    prd_id: prd_a.clone(),
                    title: format!("Task {suffix}"),
                    acceptance_criteria: vec!["Complete".to_owned()],
                    conflict_files: Vec::new(),
                    conflict_groups: Vec::new(),
                    depends_on: Vec::new(),
                    verification_contract: VerificationContract::default(),
                },
                actor(),
                now.checked_add_secs(21 + idx as i64).unwrap(),
            )
            .unwrap();
    }

    // Normal approve of B without authority MUST report ApprovalRequired (not UnmetPrdPrerequisites) (`F2`).
    let inspected_b = store.get_prd(&prd_b).unwrap();
    let unauth_non_forced = approve(
        &store,
        &inspected_b,
        None,
        None,
        actor(),
        now.checked_add_secs(24).unwrap(),
    )
    .unwrap_err();
    assert_eq!(
        unauth_non_forced.kind,
        RefusalKind::ApprovalRequired,
        "authority check must run before prerequisite check under state.lock"
    );

    // Normal approve of B with valid authority refuses, naming PRD-a and its 2 open tasks.
    let refused = approve(
        &store,
        &inspected_b,
        None,
        Some(&authority),
        actor(),
        now.checked_add_secs(25).unwrap(),
    )
    .unwrap_err();
    assert_eq!(refused.kind, RefusalKind::UnmetPrdPrerequisites);
    let msg = refused.to_string();
    assert!(msg.contains("PRD-a"), "refusal must name PRD-a: {msg}");
    assert!(
        msg.contains("2 open tasks"),
        "refusal must name open task count: {msg}"
    );

    // Passing force_prerequisites=true WITHOUT ApprovalAuthority MUST still refuse with ApprovalRequired!
    let no_auth = approve_with_options(
        &store,
        &inspected_b,
        None,
        None,
        true,
        actor(),
        now.checked_add_secs(26).unwrap(),
    )
    .unwrap_err();
    assert_eq!(
        no_auth.kind,
        RefusalKind::ApprovalRequired,
        "force_prerequisites must never bypass normal approval authority"
    );

    // Passing force_prerequisites=true WITH valid ApprovalAuthority approves B.
    approve_with_options(
        &store,
        &inspected_b,
        Some("Forced prerequisite override".to_owned()),
        Some(&authority),
        true,
        actor(),
        now.checked_add_secs(27).unwrap(),
    )
    .unwrap();
    assert_eq!(store.get_prd(&prd_b).unwrap().status, PrdStatus::Approved);

    // Once A's tasks finish, C approves normally without force.
    for (idx, suffix) in ["T001", "T002"].iter().enumerate() {
        let tid = TaskId::new(format!("a:{suffix}")).unwrap();
        store
            .transition_task(
                &tid,
                TaskStatus::Closed,
                Some("Finished".to_owned()),
                actor(),
                now.checked_add_secs(30 + idx as i64).unwrap(),
            )
            .unwrap();
    }
    let inspected_c = store.get_prd(&prd_c).unwrap();
    approve(
        &store,
        &inspected_c,
        None,
        Some(&authority),
        actor(),
        now.checked_add_secs(35).unwrap(),
    )
    .unwrap();
    assert_eq!(store.get_prd(&prd_c).unwrap().status, PrdStatus::Approved);
}

#[test]
fn t005_approve_refuses_trivial_only_checks_naming_task_and_accepts_mixed() {
    use anvil_actions::plan::approve;
    use anvil_core::{
        ApprovalAuthority, EvidenceGatePolicy, PrdId, PrdStatus, ProjectId, Timestamp, parse_prd,
    };
    use anvil_store::{ParsedPrdSyncMetadata, Store};

    let tmp = tempfile::TempDir::new().unwrap();
    let state_dir = tmp.path().join(".anvil-rs");
    let now = Timestamp::parse_rfc3339_z("2026-06-10T14:00:00Z").unwrap();
    let store = Store::init(
        &state_dir,
        ProjectId::new("t005-actions").unwrap(),
        "T005 Actions Gate".to_owned(),
        actor(),
        now,
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    let authority = ApprovalAuthority::human_confirmed(actor());

    let trivial_md = "\
# Project: Trivial Check

## Summary

Task only has echo ok.

## Goals

- Refuse trivial checks.

## Requirements

- R001: Require effective checks.

## Features

### F001: Gate

**Requirements:** R001

## Tasks

### T001: Trivial task

**Feature:** F001
**Priority:** high
**Acceptance criteria:**
- Must fail when broken.
**Verification:**
- `echo ok`
";
    let trivial_id = PrdId::new("PRD-trivial").unwrap();
    store
        .sync_prd_bytes(
            trivial_id.clone(),
            trivial_md.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(trivial_md).unwrap()),
            actor(),
            now.checked_add_secs(1).unwrap(),
        )
        .unwrap();
    let inspected_trivial = store.get_prd(&trivial_id).unwrap();
    let err = approve(
        &store,
        &inspected_trivial,
        None,
        Some(&authority),
        actor(),
        now.checked_add_secs(2).unwrap(),
    )
    .unwrap_err();
    assert_eq!(err.kind, RefusalKind::InvalidInput);
    assert!(err.to_string().contains("T001"), "must name T001: {err}");
    assert_eq!(store.get_prd(&trivial_id).unwrap().status, PrdStatus::Draft);

    let mixed_md = trivial_md.replace("- `echo ok`", "- `true`\n- `cargo test`");
    let mixed_id = PrdId::new("PRD-mixed").unwrap();
    store
        .sync_prd_bytes(
            mixed_id.clone(),
            mixed_md.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&mixed_md).unwrap()),
            actor(),
            now.checked_add_secs(3).unwrap(),
        )
        .unwrap();
    let inspected_mixed = store.get_prd(&mixed_id).unwrap();
    approve(
        &store,
        &inspected_mixed,
        None,
        Some(&authority),
        actor(),
        now.checked_add_secs(4).unwrap(),
    )
    .unwrap();
    assert_eq!(
        store.get_prd(&mixed_id).unwrap().status,
        PrdStatus::Approved
    );
}
