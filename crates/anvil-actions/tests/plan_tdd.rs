#![allow(clippy::unwrap_used)]

use anvil_actions::plan::{PlanOutcome, approve, approve_with_options, plan, plan_approved};
use anvil_actions::{Refusal, RefusalKind};
use anvil_core::{
    AcceptanceDecision, AcceptanceProof, ActorId, ApprovalAuthority, CheckCompletedData,
    CheckOutcomeKind, CheckQueuedData, ClaimId, EvidenceGatePolicy, PendingCheckStatus, PrdId,
    PrdStatus, ProjectId, ProofId, TaskId, TaskLabelRecordedData, TaskRevisedData, TaskStatus,
    Timestamp, VerificationContract, parse_prd, sha256_hex,
};
use anvil_store::{
    CreateTaskInput, ParsedPrdSyncMetadata, RecordProgressInput, ReopenClaimInput, Store,
};
#[path = "support/project.rs"]
mod project;
#[path = "support/repo.rs"]
mod repo;
#[path = "support/task.rs"]
mod task;
use project::{SOURCE, actor, fixture, reviewed};

fn claim_task(store: &Store, task: &TaskId, id: &str, holder: &ActorId, now: Timestamp) -> ClaimId {
    let claim = ClaimId::new(id).unwrap();
    store
        .claim_task(anvil_store::ClaimTaskInput {
            task_id: task.clone(),
            claim_id: claim.clone(),
            holder: holder.clone(),
            identity: Default::default(),
            lease_ttl_secs: 600,
            max_claim_age_secs: 2400,
            now,
        })
        .unwrap();
    claim
}

fn command_proofs(commands: &[(&str, &str)], now: Timestamp) -> anvil_core::EvidenceBundle {
    anvil_core::EvidenceBundle {
        command_proofs: commands
            .iter()
            .map(|&(id, command)| anvil_core::CommandProof {
                id: ProofId::new(id).unwrap(),
                command: command.to_owned(),
                exit_code: 0,
                stdout_sha256: "0".repeat(64),
                stderr_sha256: "0".repeat(64),
                duration_ms: 1,
                recorded_at: now,
                working_dir_rel: Some(".".to_owned()),
            })
            .collect(),
        diff_proofs: Vec::new(),
        assertion_proofs: Vec::new(),
    }
}

fn record_progress(
    store: &Store,
    task: &TaskId,
    claim: &ClaimId,
    holder: &ActorId,
    summary: &str,
    now: Timestamp,
) {
    store
        .record_progress(RecordProgressInput {
            claim_id: claim.clone(),
            task_id: task.clone(),
            phase: "implement".to_owned(),
            summary: summary.to_owned(),
            files_touched: vec!["README.md".to_owned()],
            actor: holder.clone(),
            expected_generation: Some(1),
            session_id: None,
            now,
        })
        .unwrap();
}

fn record_replacement(
    store: &Store,
    task: &TaskId,
    old: &str,
    new: &str,
    holder: &ActorId,
    now: Timestamp,
) {
    store
        .record_task_label(
            TaskLabelRecordedData {
                task_id: task.clone(),
                label: anvil_actions::changed_tests::CHECK_REPLACED_LABEL.to_owned(),
                commit_sha: None,
                detail: None,
                replaced_check_old: Some(old.to_owned()),
                replaced_check_new: Some(new.to_owned()),
                review_command: None,
            },
            holder.clone(),
            now,
        )
        .unwrap();
}

fn readme_check(
    id: &str,
    task: &TaskId,
    claim: Option<&ClaimId>,
    status: PendingCheckStatus,
) -> CheckQueuedData {
    CheckQueuedData {
        check_id: id.to_owned(),
        task_id: task.clone(),
        claim_id: claim.cloned(),
        commands: vec!["test -f README.md".to_owned()],
        commit_sha: "1".repeat(40),
        tree_sha: "2".repeat(40),
        status,
        worker_attempts: 0,
        worker_pid: None,
        fresh: false,
    }
}

fn readme_inputs() -> anvil_core::CheckReuseInputs {
    task::inputs("2".repeat(40), "test -f README.md", "test 1")
}

fn readme_repo(root: &std::path::Path) -> std::path::PathBuf {
    let dir = root.join("repo");
    repo::init(&dir);
    std::fs::write(dir.join("README.md"), "hello\n").unwrap();
    repo::git(&dir, &["add", "."]);
    repo::git(&dir, &["commit", "-m", "init"]);
    dir
}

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
        let packet = anvil_actions::claims::build_approved_work_packet(
            &store,
            &dependent.task_id,
            anvil_core::PacketVariant::Full,
        )
        .unwrap();
        assert_eq!(packet.json.dependencies_open.len(), 1);
        assert_eq!(packet.json.dependencies_open[0].id, dependency);
        assert_eq!(
            packet.json.dependencies_open[0].title,
            store.get_task(&dependency).unwrap().title
        );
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
            approved_prd_revision: None,
            task_type: None,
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

// These scenarios share a single requirement and feature. Keep each task's
// title, priority, acceptance criterion and checks visible at the call site.
fn revision_source(tasks: &[(&str, &str, &str, &[&str])]) -> String {
    use std::fmt::Write;
    let (header, _) = SOURCE.split_once("## Tasks").unwrap();
    let mut source = format!("{header}## Tasks\n");
    for (title, priority, criterion, commands) in tasks {
        writeln!(
            source,
            "
### {title}
**Feature:** F001
**Priority:** {priority}
**Acceptance criteria:**
- {criterion}
**Verification:**"
        )
        .unwrap();
        for command in *commands {
            writeln!(source, "- `{command}`").unwrap();
        }
    }
    source
}

fn revision_store(
    root: &std::path::Path,
    project: &str,
    title: &str,
    timestamp: &str,
) -> (Store, Timestamp) {
    let now = Timestamp::parse_rfc3339_z(timestamp).unwrap();
    let store = Store::init(
        root.join(".anvil-rs"),
        ProjectId::new(project).unwrap(),
        title,
        actor(),
        now,
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    (store, now)
}

fn sync_revision(store: &Store, id: &PrdId, source: &str, now: Timestamp) {
    store
        .sync_prd_bytes(
            id.clone(),
            source.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(source).unwrap()),
            actor(),
            now,
        )
        .unwrap();
}

#[track_caller]
fn plan_revision(
    store: &Store,
    id: &PrdId,
    source: &str,
    start: Timestamp,
    [synced, approved, planned]: [i64; 3],
) -> PlanOutcome {
    let at = |seconds| start.checked_add_secs(seconds).unwrap();
    sync_revision(store, id, source, at(synced));
    let draft = store.get_prd(id).unwrap();
    let authority = ApprovalAuthority::human_confirmed(actor());
    approve(store, &draft, None, Some(&authority), actor(), at(approved)).unwrap();
    plan_approved(store, id, false, actor(), at(planned)).unwrap()
}

#[test]
fn t104_plan_approved_reads_only_stored_approved_revision_ignoring_unsubmitted_drafts_and_deleted_files()
 {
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

    let v1_md = revision_source(&[(
        "T001: Approved task",
        "high",
        "Created from approved revision 1.",
        &["cargo test"],
    )]);
    let v2_unapproved_md = format!(
        "{v1_md}\n### T002: Unapproved draft task\n\n**Feature:** F001\n**Priority:** high\n**Acceptance criteria:**\n- Must never be created from an unapproved draft.\n**Verification:**\n- `cargo check`\n"
    );

    sync_revision(&store, &prd_id, &v1_md, now);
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
    sync_revision(
        &store,
        &prd_id,
        &v2_unapproved_md,
        now.checked_add_secs(10).unwrap(),
    );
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
    let tmp = tempfile::TempDir::new().unwrap();
    let (store, now) = revision_store(
        tmp.path(),
        "t109-approve",
        "T109 Approval Gate",
        "2026-06-02T10:00:00Z",
    );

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
        sync_revision(&store, id, md, now.checked_add_secs(offset).unwrap());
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
    let tmp = tempfile::TempDir::new().unwrap();
    let (store, now) = revision_store(
        tmp.path(),
        "t005-actions",
        "T005 Actions Gate",
        "2026-06-10T14:00:00Z",
    );
    let authority = ApprovalAuthority::human_confirmed(actor());

    let trivial_md = revision_source(&[(
        "T001: Trivial task",
        "high",
        "Must fail when broken.",
        &["echo ok"],
    )]);
    let trivial_id = PrdId::new("PRD-trivial").unwrap();
    sync_revision(
        &store,
        &trivial_id,
        &trivial_md,
        now.checked_add_secs(1).unwrap(),
    );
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
    sync_revision(
        &store,
        &mixed_id,
        &mixed_md,
        now.checked_add_secs(3).unwrap(),
    );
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

#[test]
fn t004_apply_approved_revision_three_task_example_withdrawal_and_unchanged_zero_events() {
    let (_dir, store) = fixture();
    let now = Timestamp::now();
    let prd_id = PrdId::new("PRD-rev-apply").unwrap();
    let holder_a = ActorId::new("worker-a").unwrap();
    let holder_b = ActorId::new("worker-b").unwrap();

    let v1_md = revision_source(&[
        (
            "T001: Ready task",
            "high",
            "Ready v1 criterion.",
            &["cargo test"],
        ),
        (
            "T002: Claimed task",
            "high",
            "Claimed v1 criterion.",
            &["cargo test"],
        ),
        (
            "T003: Done task",
            "high",
            "Done v1 criterion.",
            &["cargo test"],
        ),
        (
            "T004: Removed ready task",
            "low",
            "Will be removed while ready.",
            &["cargo test"],
        ),
        (
            "T005: Removed in-progress task",
            "low",
            "Will be removed while in progress.",
            &["cargo test"],
        ),
    ]);

    let out1 = plan_revision(&store, &prd_id, &v1_md, now, [0, 0, 0]);
    assert_eq!(out1.created_tasks.len(), 5);

    // Unchanged PRD planned again -> ZERO new events!
    let events_before_noop = std::fs::read(store.events_log_path()).unwrap();
    let out_noop = plan_approved(&store, &prd_id, false, actor(), now).unwrap();
    assert!(out_noop.created_tasks.is_empty());
    assert!(out_noop.updated_tasks.is_empty());
    assert!(out_noop.withdrawn_tasks.is_empty());
    assert_eq!(
        std::fs::read(store.events_log_path()).unwrap(),
        events_before_noop,
        "re-planning unchanged PRD must append zero events"
    );

    let t1 = TaskId::new("rev-apply:T001").unwrap();
    let t2 = TaskId::new("rev-apply:T002").unwrap();
    let t3 = TaskId::new("rev-apply:T003").unwrap();
    let t4 = TaskId::new("rev-apply:T004").unwrap();
    let t5 = TaskId::new("rev-apply:T005").unwrap();
    let t6 = TaskId::new("rev-apply:T006").unwrap();

    // Claim T002 (Claimed), complete T003 (Done), claim + progress T005 (InProgress).
    let clm2 = claim_task(&store, &t2, "CLM-t004-2", &holder_a, now);
    let clm3 = claim_task(&store, &t3, "CLM-t004-3", &holder_a, now);
    let reuse_inputs = task::inputs("1".repeat(40), "cargo test", "cargo 1.98");
    store
        .commit_automatic_submit_pass(
            &t3,
            Some(&clm3),
            vec![CheckCompletedData {
                output_extract: "1 passed".to_owned(),
                duration_ms: 5,
                ..task::check_result(
                    "chkres-t004-3",
                    &t3,
                    Some(&clm3),
                    "2".repeat(40),
                    reuse_inputs,
                    CheckOutcomeKind::Passed,
                )
            }],
            holder_a.clone(),
            now,
        )
        .unwrap();
    let clm5 = claim_task(&store, &t5, "CLM-t004-5", &holder_b, now);
    store
        .record_progress(anvil_store::RecordProgressInput {
            task_id: t5.clone(),
            claim_id: clm5.clone(),
            actor: holder_b.clone(),
            expected_generation: Some(1),
            session_id: None,
            phase: "implementing".to_owned(),
            summary: "halfway done".to_owned(),
            files_touched: Vec::new(),
            now,
        })
        .unwrap();
    assert_eq!(store.get_task(&t5).unwrap().status, TaskStatus::InProgress);

    // Revise PRD: change T001, T002, T003; remove T004 & T005; add T006.
    let v2_md = revision_source(&[
        (
            "T001: Ready task",
            "high",
            "Ready v2 updated criterion.",
            &["cargo test"],
        ),
        (
            "T002: Claimed task",
            "high",
            "Claimed v2 updated criterion.",
            &["cargo test"],
        ),
        (
            "T003: Done task",
            "high",
            "Done v2 criterion should not mutate completed rev 1 task.",
            &["cargo test"],
        ),
        (
            "T006: Newly added task",
            "medium",
            "New rev 2 task ready.",
            &["cargo test"],
        ),
    ]);

    let preview = anvil_actions::plan::preview_prd_revision(&store, &prd_id, &v2_md)
        .unwrap()
        .unwrap();
    assert_eq!(preview.added.len(), 1);
    assert_eq!(preview.changed.len(), 3);
    assert_eq!(preview.removed.len(), 2);

    let out2 = plan_revision(&store, &prd_id, &v2_md, now, [1, 2, 3]);
    assert_eq!(out2.created_tasks, vec![t6.clone()]);
    assert_eq!(out2.updated_tasks, vec![t1.clone()]);
    assert_eq!(out2.notified_claimed_tasks, vec![t2.clone()]);
    assert_eq!(out2.withdrawn_tasks, vec![t4.clone()]);
    assert_eq!(out2.completed_earlier_revision, vec![(t3.clone(), Some(1))]);

    // T001 updated in place with rev 2 criteria.
    let updated_t1 = store.get_task(&t1).unwrap();
    assert_eq!(updated_t1.status, TaskStatus::Ready);
    assert_eq!(
        updated_t1.acceptance_criteria,
        vec!["Ready v2 updated criterion.".to_owned()]
    );
    assert_eq!(updated_t1.approved_prd_revision, Some(2));

    // T002 preserved active claim, requires fresh resubmit, and notified holder_a.
    let updated_t2 = store.get_task(&t2).unwrap();
    assert_eq!(updated_t2.active_claim_id, Some(clm2));
    assert_eq!(updated_t2.resubmission_required_revision, Some(2));
    let notices =
        anvil_core::inspect_open_notices(store.state_dir(), Some(holder_a.as_str()), false)
            .unwrap();
    assert!(
        notices
            .iter()
            .any(|n| n.code == "task_revision_resubmit_required"),
        "claimed holder must receive resubmit notice: {notices:?}"
    );

    // T003 left intact against rev 1.
    let kept_t3 = store.get_task(&t3).unwrap();
    assert_eq!(kept_t3.status, TaskStatus::Done);
    assert_eq!(kept_t3.approved_prd_revision, Some(1));
    assert_eq!(
        kept_t3.acceptance_criteria,
        vec!["Done v1 criterion.".to_owned()]
    );

    // T004 withdrawn (`claim` rejected); T005 remains InProgress for holder_b.
    assert_eq!(store.get_task(&t4).unwrap().status, TaskStatus::Withdrawn);
    assert!(
        store
            .claim_task(anvil_store::ClaimTaskInput {
                task_id: t4.clone(),
                claim_id: anvil_core::ClaimId::new("CLM-withdrawn-fail").unwrap(),
                holder: holder_a.clone(),
                identity: Default::default(),
                lease_ttl_secs: 600,
                max_claim_age_secs: 2400,
                now: now.checked_add_secs(4).unwrap()
            })
            .is_err()
    );
    let kept_t5 = store.get_task(&t5).unwrap();
    assert_eq!(kept_t5.status, TaskStatus::InProgress);
    assert_eq!(kept_t5.active_claim_id, Some(clm5));

    // Re-planning rev 2 again records ZERO new events!
    let events_after_rev2 = std::fs::read(store.events_log_path()).unwrap();
    let out_repeat = plan_approved(
        &store,
        &prd_id,
        false,
        actor(),
        now.checked_add_secs(5).unwrap(),
    )
    .unwrap();
    assert!(out_repeat.created_tasks.is_empty());
    assert!(out_repeat.updated_tasks.is_empty());
    assert!(out_repeat.withdrawn_tasks.is_empty());
    assert_eq!(
        std::fs::read(store.events_log_path()).unwrap(),
        events_after_rev2,
        "re-planning already-applied rev 2 must append zero events"
    );
}

#[test]
fn r2_f001_f002_f004_f005_f008_f010_revision_apply_security_and_edge_cases() {
    let dir = tempfile::TempDir::new().unwrap();
    let repo_dir = readme_repo(dir.path());

    let (store, now) = revision_store(
        dir.path(),
        "proj-r2-edge",
        "Edge Revision Project",
        "2026-12-14T15:00:00Z",
    );
    let prd_id = PrdId::new("PRD-edge-rev").unwrap();
    let authority = ApprovalAuthority::human_confirmed(actor());
    let holder_a = ActorId::new("worker-a").unwrap();

    let v1_md = revision_source(&[
        (
            "T001: NeedsReview task",
            "high",
            "V1 review criterion.",
            &["test -f README.md"],
        ),
        (
            "T002: Second claimed task by same holder",
            "high",
            "V1 second claimed criterion.",
            &["test -f README.md"],
        ),
        (
            "T003: Unclaimed blocked task",
            "medium",
            "V1 blocked criterion.",
            &["test -f README.md"],
        ),
    ])
    .replacen(
        "**Priority:** high",
        "**Priority:** high\n**Likely files:** ./src/b.rs, src/a.rs, src/a.rs",
        1,
    );

    sync_revision(&store, &prd_id, &v1_md, now);

    // F-005: First-time draft PRD returns Ok(None) from preview_prd_revision.
    assert!(
        anvil_actions::plan::preview_prd_revision(&store, &prd_id, &v1_md)
            .unwrap()
            .is_none()
    );

    let rev1 = store.get_prd(&prd_id).unwrap();
    approve(&store, &rev1, None, Some(&authority), actor(), now).unwrap();
    plan_approved(&store, &prd_id, false, actor(), now).unwrap();

    let t1 = TaskId::new("edge-rev:T001").unwrap();
    let t2 = TaskId::new("edge-rev:T002").unwrap();
    let t3 = TaskId::new("edge-rev:T003").unwrap();

    // Claim T001 -> InProgress -> NeedsReview (simulating a submitted task awaiting approval).
    let clm1 = claim_task(&store, &t1, "CLM-edge-t1", &holder_a, now);
    record_progress(&store, &t1, &clm1, &holder_a, "done", now);
    // Seed a reusable passing check result for the exact current git tree (F-001 test).
    let tree_sha = repo::git(&repo_dir, &["rev-parse", "HEAD^{tree}"]);
    let commit_sha = repo::git(&repo_dir, &["rev-parse", "HEAD"]);
    let config = anvil_core::AnvilConfig::default();
    let runner_cfg = anvil_actions::checks::CheckRunnerConfig::from_anvil_config(&config);
    let (reuse_inputs, reuse_key) =
        anvil_actions::checks::build_reuse_inputs(&tree_sha, "test -f README.md", &runner_cfg)
            .unwrap();
    store
        .record_check_completed(
            CheckCompletedData {
                reuse_key,
                ..task::check_result(
                    "chkres-cached-v1",
                    &t1,
                    Some(&clm1),
                    commit_sha.clone(),
                    reuse_inputs,
                    CheckOutcomeKind::Passed,
                )
            },
            holder_a.clone(),
            now,
        )
        .unwrap();
    store
        .submit_evidence(
            &t1,
            &clm1,
            command_proofs(&[("PRF-edge-cmd1", "test -f README.md")], now),
            holder_a.clone(),
            now,
        )
        .unwrap();
    assert_eq!(store.get_task(&t1).unwrap().status, TaskStatus::NeedsReview);

    // Claim T002 by the SAME holder_a (for F-010 aggregated notice test).
    let clm2 = claim_task(&store, &t2, "CLM-edge-t2", &holder_a, now);

    // Move unclaimed T003 to Blocked (for F-008 unclaimed Blocked update test).
    store
        .transition_task(
            &t3,
            TaskStatus::Blocked,
            Some("waiting on upstream".to_owned()),
            actor(),
            now,
        )
        .unwrap();

    // Revise PRD: change T001, T002, T003; keep T001's Likely files in canonical order (F-004).
    let v2_md = v1_md
        .replace("./src/b.rs, src/a.rs, src/a.rs", "src/a.rs, src/b.rs")
        .replace("V1 review criterion.", "V2 review criterion.")
        .replace(
            "V1 second claimed criterion.",
            "V2 second claimed criterion.",
        )
        .replace("V1 blocked criterion.", "V2 blocked criterion.");
    let out2 = plan_revision(&store, &prd_id, &v2_md, now, [1, 2, 3]);
    // F-008: Unclaimed Blocked T003 is updated cleanly in `updated_tasks`, NOT `notified_claimed_tasks`.
    assert_eq!(out2.updated_tasks, vec![t3.clone()]);
    assert_eq!(out2.notified_claimed_tasks, vec![t1.clone(), t2.clone()]);

    // F-002: T001 moved atomically from NeedsReview -> InProgress with resubmission_required_revision == Some(2).
    let t1_after = store.get_task(&t1).unwrap();
    assert_eq!(t1_after.status, TaskStatus::InProgress);
    assert_eq!(t1_after.active_claim_id, Some(clm1.clone()));
    assert_eq!(t1_after.resubmission_required_revision, Some(2));

    // F-002 defensive guard: stale approval is refused while resubmission_required_revision is set.
    let stale_accept = store.apply_inspected_review(
        None,
        AcceptanceProof {
            id: ProofId::new("PRF-stale-approve").unwrap(),
            project_id: ProjectId::new("proj-r2-edge").unwrap(),
            prd_id: prd_id.clone(),
            task_id: t1.clone(),
            claim_id: clm1,
            evidence_digest: "0".repeat(64),
            decision: AcceptanceDecision::Approved,
            reviewer_id: actor(),
            accepted_at: now.checked_add_secs(4).unwrap(),
            verified_proof_id: None,
            rationale: None,
            algorithm: "ed25519".to_owned(),
            public_key: "0".repeat(64),
            signer_id: "0".repeat(16),
            signature: "0".repeat(128),
        },
        Some(&authority),
        actor(),
        now.checked_add_secs(4).unwrap(),
    );
    assert!(
        stale_accept.is_err(),
        "approval must be refused while resubmission_required_revision is set"
    );

    // F-010: Single aggregated notice for holder_a mentions BOTH T001 and T002.
    let notices =
        anvil_core::inspect_open_notices(store.state_dir(), Some(holder_a.as_str()), false)
            .unwrap();
    let resubmit_notices: Vec<_> = notices
        .iter()
        .filter(|n| n.code == "task_revision_resubmit_required")
        .collect();
    assert_eq!(resubmit_notices.len(), 1);
    assert!(resubmit_notices[0].loss.contains("edge-rev:T001"));
    assert!(resubmit_notices[0].loss.contains("edge-rev:T002"));

    // F-001: Submitting T001 WITHOUT `--fresh` must bypass the cached same-tree pass (`reused == false`)
    // and clear `resubmission_required_revision` on completion!
    let submit_out = anvil_actions::submit::submit_automatic_sync(
        &store,
        anvil_actions::submit::AutoSubmitRequest {
            task_id: &t1,
            claim: None,
            working_dir: &repo_dir,
            add_checks: Vec::new(),
            replace_check: None,
            check_only: false,
            wait: true,
            fresh: false,
            timeout_secs: 30,
            wait_budget: std::time::Duration::from_secs(30),
            actor: holder_a.clone(),
            session_id: None,
            config: &config,
            program_version_override: None,
        },
        now.checked_add_secs(5).unwrap(),
    )
    .unwrap();
    let checks = match submit_out {
        anvil_actions::submit::AutoSubmitOutcome::Done { checks, .. } => checks,
        other => {
            assert!(
                matches!(other, anvil_actions::submit::AutoSubmitOutcome::Done { .. }),
                "expected Done outcome, got {other:?}"
            );
            Vec::new()
        }
    };
    assert_eq!(checks.len(), 1);
    assert!(
        !checks[0].reused,
        "resubmission_required_revision must bypass cached same-tree pass without --fresh"
    );
    assert_eq!(
        store.get_task(&t1).unwrap().resubmission_required_revision,
        None
    );

    // F-008: Releasing T002 clears `resubmission_required_revision`.
    assert_eq!(
        store.get_task(&t2).unwrap().resubmission_required_revision,
        Some(2)
    );
    store
        .release_claim(
            &clm2,
            "handing off",
            holder_a,
            now.checked_add_secs(6).unwrap(),
        )
        .unwrap();
    assert_eq!(
        store.get_task(&t2).unwrap().resubmission_required_revision,
        None
    );

    // F-004: Re-planning rev 3 where T003 has unsorted/`./`-prefixed Likely files matching
    // already-normalized conflict_files produces ZERO revision events.
    let v3_md = v2_md.replace("src/a.rs, src/b.rs", "./src/b.rs, src/a.rs, src/a.rs");
    sync_revision(&store, &prd_id, &v3_md, now.checked_add_secs(7).unwrap());
    let rev3 = store.get_prd(&prd_id).unwrap();
    approve(
        &store,
        &rev3,
        None,
        Some(&authority),
        actor(),
        now.checked_add_secs(8).unwrap(),
    )
    .unwrap();
    let events_before = std::fs::read(store.events_log_path()).unwrap();
    let repeat = plan_approved(
        &store,
        &prd_id,
        false,
        actor(),
        now.checked_add_secs(9).unwrap(),
    )
    .unwrap();
    assert!(repeat.updated_tasks.is_empty());
    assert!(repeat.notified_claimed_tasks.is_empty());
    assert_eq!(
        std::fs::read(store.events_log_path()).unwrap(),
        events_before
    );
}

#[test]
fn r3_r2f001_r2f002_r2f003_queued_check_cancel_reused_reject_and_local_checks_preserved() {
    let dir = tempfile::TempDir::new().unwrap();
    let repo_dir = readme_repo(dir.path());

    let (store, now) = revision_store(
        dir.path(),
        "proj-r3-guards",
        "R3 Guards Project",
        "2026-12-14T16:00:00Z",
    );
    let prd_id = PrdId::new("PRD-r3-guards").unwrap();
    let holder_a = ActorId::new("worker-a").unwrap();

    let v1_md = revision_source(&[
        (
            "T001: Active claimed task to be revised",
            "high",
            "V1 active criterion.",
            &["test -f README.md"],
        ),
        (
            "T002: Untouched NeedsReview task with local checks",
            "high",
            "Untouched criterion.",
            &["test -f README.md"],
        ),
    ]);
    plan_revision(&store, &prd_id, &v1_md, now, [0, 0, 0]);

    let t1 = TaskId::new("r3-guards:T001").unwrap();
    let t2 = TaskId::new("r3-guards:T002").unwrap();

    // Claim T001 and enqueue a pre-revision pending check row (R2-F001).
    let clm1 = claim_task(&store, &t1, "CLM-r3-t1", &holder_a, now);
    store
        .record_check_queued(
            readme_check(
                "chk-pre-rev-1",
                &t1,
                Some(&clm1),
                PendingCheckStatus::Queued,
            ),
            holder_a.clone(),
            now,
        )
        .unwrap();

    // R2-F003: Give T002 a `--replace-check` override AND an `--add-check`, then submit it to NeedsReview.
    let clm2 = claim_task(&store, &t2, "CLM-r3-t2", &holder_a, now);
    record_progress(&store, &t2, &clm2, &holder_a, "ready for review", now);
    store
        .replace_task_check(
            &t2,
            Some(&clm2),
            None,
            Some("test -f README.md"),
            "test -s README.md",
            holder_a.clone(),
            now,
        )
        .unwrap();
    record_replacement(
        &store,
        &t2,
        "test -f README.md",
        "test -s README.md",
        &holder_a,
        now,
    );
    store
        .add_task_check(&t2, "git status --short", holder_a.clone(), now)
        .unwrap();
    store
        .submit_evidence(
            &t2,
            &clm2,
            command_proofs(
                &[
                    ("PRF-r3-c1", "test -s README.md"),
                    ("PRF-r3-c2", "git status --short"),
                ],
                now,
            ),
            holder_a.clone(),
            now,
        )
        .unwrap();
    assert_eq!(store.get_task(&t2).unwrap().status, TaskStatus::NeedsReview);

    // Revise ONLY T001 in PRD rev 2; leave T002 untouched.
    let v2_md = v1_md.replace("V1 active criterion.", "V2 active criterion.");
    let out2 = plan_revision(&store, &prd_id, &v2_md, now, [1, 2, 3]);

    // R2-F003: Untouched T002 was NOT revised, kept its NeedsReview status, and kept both local checks!
    assert_eq!(out2.notified_claimed_tasks, vec![t1.clone()]);
    assert!(out2.updated_tasks.is_empty());
    let t2_after = store.get_task(&t2).unwrap();
    assert_eq!(t2_after.status, TaskStatus::NeedsReview);
    assert_eq!(t2_after.resubmission_required_revision, None);
    assert_eq!(
        t2_after.verification_contract.required_commands,
        vec![
            "test -s README.md".to_owned(),
            "git status --short".to_owned()
        ]
    );

    // R2-F001 part 1: Pre-revision queued pending check on T001 was cancelled atomically!
    let pending_t1 = store.list_pending_checks(Some(&t1)).unwrap();
    let pre_rev_row = pending_t1
        .iter()
        .find(|r| r.check_id == "chk-pre-rev-1")
        .unwrap();
    assert_eq!(pre_rev_row.status, PendingCheckStatus::Cancelled);

    // R2-F001 part 2: Store::commit_automatic_submit_pass rejects reused check results while
    // `resubmission_required_revision` is set!
    let reuse_inputs = readme_inputs();
    let reused_err = store
        .commit_automatic_submit_pass(
            &t1,
            Some(&clm1),
            vec![CheckCompletedData {
                reused_from_result_id: Some("chkres-old".to_owned()),
                duration_ms: 0,
                ..task::check_result(
                    "chkres-reused-attempt",
                    &t1,
                    Some(&clm1),
                    "1".repeat(40),
                    reuse_inputs,
                    CheckOutcomeKind::Passed,
                )
            }],
            holder_a.clone(),
            now.checked_add_secs(4).unwrap(),
        )
        .unwrap_err();
    assert!(
        matches!(
            reused_err,
            anvil_store::StoreError::Transition(
                anvil_core::TransitionError::EvidenceGateFailed { .. }
            )
        ),
        "reused check result must be refused with EvidenceGateFailed, got {reused_err:?}"
    );

    // R2-F001 part 3: A stale non-fresh queued row on T001 is cancelled by run_queued_check_worker.
    store
        .record_check_queued(
            readme_check(
                "chk-stale-nonfresh",
                &t1,
                Some(&clm1),
                PendingCheckStatus::Queued,
            ),
            holder_a.clone(),
            now.checked_add_secs(5).unwrap(),
        )
        .unwrap();
    let config = anvil_core::AnvilConfig::default();
    let runner_cfg = anvil_actions::checks::CheckRunnerConfig::from_anvil_config(&config);
    anvil_actions::submit::run_queued_check_worker(
        &store,
        &repo_dir,
        Some("chk-stale-nonfresh"),
        &runner_cfg,
        &config,
        &holder_a,
        None,
        now.checked_add_secs(6).unwrap(),
    )
    .unwrap();
    let stale_row = store
        .list_pending_checks(Some(&t1))
        .unwrap()
        .into_iter()
        .find(|r| r.check_id == "chk-stale-nonfresh")
        .unwrap();
    assert_eq!(stale_row.status, PendingCheckStatus::Cancelled);

    // R2-F002: BatchMutation::ReviseTask rejects secret notes in apply_approved_revision_plan.
    let inspected_rev2 = store.get_prd(&prd_id).unwrap();
    let expected_rev2 = anvil_store::ExpectedPrdRevision {
        expected_revision: inspected_rev2.revision,
        expected_source_sha256: inspected_rev2.content_sha256.clone(),
    };
    let bad_note_err = store
        .apply_approved_revision_plan(
            &inspected_rev2,
            &expected_rev2,
            Vec::new(),
            vec![TaskRevisedData {
                task_id: t1.clone(),
                revision: store.get_task(&t1).unwrap().revision + 1,
                title: None,
                description: None,
                priority: None,
                task_type: None,
                acceptance_criteria: None,
                verification_commands: None,
                conflict_files: None,
                depends_on: None,
                approved_prd_revision: Some(inspected_rev2.revision),
                resubmission_required_revision: Some(inspected_rev2.revision),
                note: Some("ghp_123456789012345678901234567890123456".to_owned()),
            }],
            Vec::new(),
            Vec::new(),
            actor(),
            now.checked_add_secs(7).unwrap(),
            true,
        )
        .unwrap_err();
    assert!(
        matches!(
            bad_note_err,
            anvil_store::StoreError::InvalidTaskRevision { .. }
        ),
        "secret note must be rejected, got {bad_note_err:?}"
    );
}

#[test]
fn r4_r3f001_r3f002_cancelled_pending_stale_revision_and_chronological_local_checks() {
    let dir = tempfile::TempDir::new().unwrap();
    let (store, now) = revision_store(
        dir.path(),
        "proj-r4-guards",
        "R4 Guards Project",
        "2026-12-14T17:00:00Z",
    );
    let prd_id = PrdId::new("PRD-r4-guards").unwrap();
    let holder_a = ActorId::new("worker-a").unwrap();

    let v1_md = revision_source(&[
        (
            "T001: Running check cancelled on PRD revision",
            "high",
            "V1 active criterion.",
            &["test -f README.md"],
        ),
        (
            "T002: Replace-check on added-check task",
            "high",
            "Untouched T002 criterion.",
            &["test -f README.md"],
        ),
        (
            "T003: Superseded replace-check task",
            "medium",
            "T003 criterion.",
            &["test -f a.txt"],
        ),
    ]);
    plan_revision(&store, &prd_id, &v1_md, now, [0, 0, 0]);

    let t1 = TaskId::new("r4-guards:T001").unwrap();
    let t2 = TaskId::new("r4-guards:T002").unwrap();
    let t3 = TaskId::new("r4-guards:T003").unwrap();

    // T001: claim and mark a `Running` pending check BEFORE PRD rev 2.
    let clm1 = claim_task(&store, &t1, "CLM-r4-t1", &holder_a, now);
    let pre_rev_t1_revision = store.get_task(&t1).unwrap().revision;
    store
        .record_check_queued(
            CheckQueuedData {
                worker_attempts: 1,
                worker_pid: Some(4242),
                ..readme_check(
                    "chk-running-t1",
                    &t1,
                    Some(&clm1),
                    PendingCheckStatus::Running,
                )
            },
            holder_a.clone(),
            now,
        )
        .unwrap();

    // T002 (R3-F002): `--add-check` followed by `--replace-check` targeting the ADDED check, then NeedsReview.
    let clm2 = claim_task(&store, &t2, "CLM-r4-t2", &holder_a, now);
    record_progress(&store, &t2, &clm2, &holder_a, "ready", now);
    store
        .add_task_check(&t2, "git status --short", holder_a.clone(), now)
        .unwrap();
    store
        .replace_task_check(
            &t2,
            Some(&clm2),
            None,
            Some("git status --short"),
            "git diff --stat",
            holder_a.clone(),
            now,
        )
        .unwrap();
    record_replacement(
        &store,
        &t2,
        "git status --short",
        "git diff --stat",
        &holder_a,
        now,
    );
    store
        .submit_evidence(
            &t2,
            &clm2,
            command_proofs(
                &[
                    ("PRF-r4-c1", "test -f README.md"),
                    ("PRF-r4-c2", "git diff --stat"),
                ],
                now,
            ),
            holder_a.clone(),
            now,
        )
        .unwrap();
    assert_eq!(store.get_task(&t2).unwrap().status, TaskStatus::NeedsReview);

    // T003 (R3-F002): Record a `--replace-check` (`test -f a.txt` -> `test -f custom.txt`) before PRD rev 2.
    record_replacement(
        &store,
        &t3,
        "test -f a.txt",
        "test -f custom.txt",
        &holder_a,
        now,
    );

    // PRD rev 2: change T001 criterion and change T003's command to `test -f b.txt` (superseding T003's replace-check).
    // Leave T002 completely untouched.
    let v2_md = v1_md
        .replace("V1 active criterion.", "V2 active criterion.")
        .replace("test -f a.txt", "test -f b.txt");
    let out2 = plan_revision(&store, &prd_id, &v2_md, now, [1, 2, 3]);

    // R3-F002 part A: T002 kept its `--add-check` + `--replace-check` (`git diff --stat`), was NOT revised,
    // and stayed in `NeedsReview`!
    assert_eq!(out2.notified_claimed_tasks, vec![t1.clone()]);
    assert_eq!(out2.updated_tasks, vec![t3.clone()]);
    let t2_after = store.get_task(&t2).unwrap();
    assert_eq!(t2_after.status, TaskStatus::NeedsReview);
    assert_eq!(
        t2_after.verification_contract.required_commands,
        vec!["test -f README.md".to_owned(), "git diff --stat".to_owned()]
    );
    assert_eq!(
        store
            .get_task(&t3)
            .unwrap()
            .verification_contract
            .required_commands,
        vec!["test -f b.txt".to_owned()]
    );

    // R3-F001 part A: Cancelled `Running` pending check `chk-running-t1` cannot commit pass
    // (nor clear `resubmission_required_revision`) and cannot commit failure / overwrite `pending_checks.status`.
    let cancelled_pass_err = store
        .commit_automatic_submit_pass_with_labels(
            &t1,
            Some(&clm1),
            None,
            vec![CheckCompletedData {
                check_id: Some("chk-running-t1".to_owned()),
                ..task::check_result(
                    "chkres-cancelled-pass",
                    &t1,
                    Some(&clm1),
                    "1".repeat(40),
                    readme_inputs(),
                    CheckOutcomeKind::Passed,
                )
            }],
            Vec::new(),
            holder_a.clone(),
            now.checked_add_secs(4).unwrap(),
        )
        .unwrap_err();
    assert!(matches!(
        cancelled_pass_err,
        anvil_store::StoreError::Transition(anvil_core::TransitionError::EvidenceGateFailed { .. })
    ));
    assert_eq!(
        store.get_task(&t1).unwrap().resubmission_required_revision,
        Some(2)
    );

    let cancelled_fail_err = store
        .commit_automatic_submit_failure_with_labels(
            &t1,
            Some(&clm1),
            None,
            vec![CheckCompletedData {
                check_id: Some("chk-running-t1".to_owned()),
                ..task::check_result(
                    "chkres-cancelled-fail",
                    &t1,
                    Some(&clm1),
                    "1".repeat(40),
                    readme_inputs(),
                    CheckOutcomeKind::CheckFailed,
                )
            }],
            Vec::new(),
            Some(CheckQueuedData {
                worker_attempts: 1,
                worker_pid: Some(4242),
                ..readme_check(
                    "chk-running-t1",
                    &t1,
                    Some(&clm1),
                    PendingCheckStatus::Completed,
                )
            }),
            holder_a.clone(),
            now.checked_add_secs(5).unwrap(),
        )
        .unwrap_err();
    assert!(matches!(
        cancelled_fail_err,
        anvil_store::StoreError::Transition(anvil_core::TransitionError::EvidenceGateFailed { .. })
    ));
    let pending_row = store
        .list_pending_checks(Some(&t1))
        .unwrap()
        .into_iter()
        .find(|r| r.check_id == "chk-running-t1")
        .unwrap();
    assert_eq!(pending_row.status, PendingCheckStatus::Cancelled);

    // R3-F001 part B: Stale `expected_task_revision` (captured before PRD rev 2 bumped `t1.revision`)
    // is rejected with `TaskRevisionConflict`.
    let stale_rev_err = store
        .commit_automatic_submit_pass_with_labels(
            &t1,
            Some(&clm1),
            Some(pre_rev_t1_revision),
            vec![task::check_result(
                "chkres-stale-rev",
                &t1,
                Some(&clm1),
                "1".repeat(40),
                readme_inputs(),
                CheckOutcomeKind::Passed,
            )],
            Vec::new(),
            holder_a,
            now.checked_add_secs(6).unwrap(),
        )
        .unwrap_err();
    assert!(matches!(
        stale_rev_err,
        anvil_store::StoreError::TaskRevisionConflict { .. }
    ));

    // R3-F002 part B: PRD rev 3 restores T003's command back to `test -f a.txt`.
    // The superseded pre-rev-2 `--replace-check` (`a.txt` -> `custom.txt`) must NEVER be resurrected!
    let v3_md = v2_md.replace("test -f b.txt", "test -f a.txt");
    let out3 = plan_revision(&store, &prd_id, &v3_md, now, [7, 8, 9]);
    assert_eq!(out3.updated_tasks, vec![t3.clone()]);
    assert!(out3.notified_claimed_tasks.is_empty());
    assert_eq!(
        store
            .get_task(&t3)
            .unwrap()
            .verification_contract
            .required_commands,
        vec!["test -f a.txt".to_owned()]
    );
}

#[test]
fn r5_r4sec01_done_reopen_failure_rejects_cancelled_pending_check_and_stale_revision() {
    let dir = tempfile::TempDir::new().unwrap();
    let (store, now) = revision_store(
        dir.path(),
        "proj-r5-sec01",
        "R5 SEC01 Project",
        "2026-12-14T18:00:00Z",
    );
    let prd_id = PrdId::new("PRD-r5-sec01").unwrap();
    let holder_a = ActorId::new("worker-a").unwrap();

    let md = revision_source(&[(
        "T001: Done task",
        "high",
        "Task completes cleanly.",
        &["test -f README.md"],
    )]);
    plan_revision(&store, &prd_id, &md, now, [0, 0, 0]);

    let t1 = TaskId::new("r5-sec01:T001").unwrap();
    let clm1 = claim_task(&store, &t1, "CLM-r5-t1", &holder_a, now);
    store
        .commit_automatic_submit_pass(
            &t1,
            Some(&clm1),
            vec![task::check_result(
                "chkres-done-pass",
                &t1,
                Some(&clm1),
                "1".repeat(40),
                readme_inputs(),
                CheckOutcomeKind::Passed,
            )],
            holder_a.clone(),
            now,
        )
        .unwrap();
    let done_task = store.get_task(&t1).unwrap();
    assert_eq!(done_task.status, TaskStatus::Done);

    // Record a Cancelled pending check on the Done task.
    store
        .record_check_queued(
            CheckQueuedData {
                commit_sha: "3".repeat(40),
                tree_sha: "4".repeat(40),
                worker_attempts: 1,
                worker_pid: Some(5000),
                ..readme_check(
                    "chk-done-cancelled",
                    &t1,
                    None,
                    PendingCheckStatus::Cancelled,
                )
            },
            holder_a.clone(),
            now.checked_add_secs(1).unwrap(),
        )
        .unwrap();

    let cancelled_err = store
        .commit_automatic_submit_reopen_on_failure_with_labels(
            &t1,
            Some(done_task.revision),
            vec![CheckCompletedData {
                check_id: Some("chk-done-cancelled".to_owned()),
                ..task::check_result(
                    "chkres-done-cancelled-fail",
                    &t1,
                    None,
                    "3".repeat(40),
                    readme_inputs(),
                    CheckOutcomeKind::CheckFailed,
                )
            }],
            Vec::new(),
            Some(CheckQueuedData {
                commit_sha: "3".repeat(40),
                tree_sha: "4".repeat(40),
                worker_attempts: 1,
                worker_pid: Some(5000),
                ..readme_check(
                    "chk-done-cancelled",
                    &t1,
                    None,
                    PendingCheckStatus::Completed,
                )
            }),
            ReopenClaimInput {
                lease_ttl_secs: 600,
                max_age_secs: 2400,
                session_id: None,
                branch: None,
                git_context: None,
                host: None,
            },
            "stale failure".to_owned(),
            holder_a.clone(),
            now.checked_add_secs(2).unwrap(),
        )
        .unwrap_err();
    assert!(matches!(
        cancelled_err,
        anvil_store::StoreError::Transition(anvil_core::TransitionError::EvidenceGateFailed { .. })
    ));
    assert_eq!(store.get_task(&t1).unwrap().status, TaskStatus::Done);
    assert_eq!(store.get_task(&t1).unwrap().active_claim_id, None);
    let cancelled_row = store
        .list_pending_checks(Some(&t1))
        .unwrap()
        .into_iter()
        .find(|r| r.check_id == "chk-done-cancelled")
        .unwrap();
    assert_eq!(cancelled_row.status, PendingCheckStatus::Cancelled);

    // Stale `expected_task_revision` must also be rejected without reopening `Done`.
    let stale_rev_err = store
        .commit_automatic_submit_reopen_on_failure_with_labels(
            &t1,
            Some(done_task.revision + 99),
            vec![task::check_result(
                "chkres-done-stale-rev",
                &t1,
                None,
                "3".repeat(40),
                readme_inputs(),
                CheckOutcomeKind::CheckFailed,
            )],
            Vec::new(),
            None,
            ReopenClaimInput {
                lease_ttl_secs: 600,
                max_age_secs: 2400,
                session_id: None,
                branch: None,
                git_context: None,
                host: None,
            },
            "stale revision failure".to_owned(),
            holder_a,
            now.checked_add_secs(3).unwrap(),
        )
        .unwrap_err();
    assert!(matches!(
        stale_rev_err,
        anvil_store::StoreError::TaskRevisionConflict { .. }
    ));
    assert_eq!(store.get_task(&t1).unwrap().status, TaskStatus::Done);
    assert_eq!(store.get_task(&t1).unwrap().active_claim_id, None);
}

#[test]
fn r6_r4f001_r4f002_folded_local_check_mutations_and_pending_check_transitions() {
    let dir = tempfile::TempDir::new().unwrap();
    let repo_dir = readme_repo(dir.path());

    let (store, now) = revision_store(
        dir.path(),
        "proj-r6-f001",
        "R6 F001 Project",
        "2026-12-14T19:00:00Z",
    );
    let prd_id = PrdId::new("PRD-r6-f001").unwrap();
    let holder_a = ActorId::new("worker-a").unwrap();

    let v1_md = revision_source(&[
        (
            "T001: Add-check plus replace-check on added command",
            "high",
            "T001 criterion.",
            &["test -f README.md"],
        ),
        (
            "T002: Multi-command with replace-check on cmd1",
            "high",
            "T002 criterion.",
            &["test -f a.txt", "test -f b.txt"],
        ),
        (
            "T003: Unrelated task for rev 3",
            "medium",
            "T003 v1 criterion.",
            &["test -f README.md"],
        ),
    ]);
    plan_revision(&store, &prd_id, &v1_md, now, [0, 0, 0]);

    let t1 = TaskId::new("r6-f001:T001").unwrap();
    let t2 = TaskId::new("r6-f001:T002").unwrap();
    let t3 = TaskId::new("r6-f001:T003").unwrap();

    // T001: --add-check "git status --short" then --replace-check on that added command -> "git diff --stat"
    let clm1 = claim_task(&store, &t1, "CLM-r6-t1", &holder_a, now);
    store
        .add_task_check(&t1, "git status --short", holder_a.clone(), now)
        .unwrap();
    store
        .replace_task_check(
            &t1,
            Some(&clm1),
            None,
            Some("git status --short"),
            "git diff --stat",
            holder_a.clone(),
            now,
        )
        .unwrap();
    record_replacement(
        &store,
        &t1,
        "git status --short",
        "git diff --stat",
        &holder_a,
        now,
    );

    // T002: --replace-check on cmd1 ("test -f a.txt" -> "test -s a.txt")
    record_replacement(
        &store,
        &t2,
        "test -f a.txt",
        "test -s a.txt",
        &holder_a,
        now,
    );

    // PRD rev 2: change T001's PRD command ("test -f README.md" -> "test -s README.md")
    // AND change T002's cmd2 ("test -f b.txt" -> "test -s b.txt").
    let v2_md = v1_md
        .replacen("`test -f README.md`", "`test -s README.md`", 1)
        .replace("`test -f b.txt`", "`test -s b.txt`");
    plan_revision(&store, &prd_id, &v2_md, now, [1, 2, 3]);

    assert_eq!(
        store
            .get_task(&t1)
            .unwrap()
            .verification_contract
            .required_commands,
        vec!["test -s README.md".to_owned(), "git diff --stat".to_owned()]
    );
    assert_eq!(
        store
            .get_task(&t2)
            .unwrap()
            .verification_contract
            .required_commands,
        vec!["test -s a.txt".to_owned(), "test -s b.txt".to_owned()]
    );

    // Re-planning rev 2 must be a ZERO-EVENT no-op for both T001 and T002!
    let events_after_rev2 = std::fs::read(store.events_log_path()).unwrap();
    let repeat_rev2 = plan_approved(
        &store,
        &prd_id,
        false,
        actor(),
        now.checked_add_secs(4).unwrap(),
    )
    .unwrap();
    assert!(repeat_rev2.updated_tasks.is_empty());
    assert!(repeat_rev2.notified_claimed_tasks.is_empty());
    assert_eq!(
        std::fs::read(store.events_log_path()).unwrap(),
        events_after_rev2
    );

    // Move T001 to NeedsReview, then rev 3 touches ONLY T003 -> T001 must stay NeedsReview with local check intact!
    record_progress(
        &store,
        &t1,
        &clm1,
        &holder_a,
        "done",
        now.checked_add_secs(5).unwrap(),
    );
    store
        .submit_evidence(
            &t1,
            &clm1,
            command_proofs(
                &[
                    ("PRF-r6-c1", "test -s README.md"),
                    ("PRF-r6-c2", "git diff --stat"),
                ],
                now.checked_add_secs(5).unwrap(),
            ),
            holder_a.clone(),
            now.checked_add_secs(5).unwrap(),
        )
        .unwrap();
    assert_eq!(store.get_task(&t1).unwrap().status, TaskStatus::NeedsReview);

    let v3_md = v2_md.replace("T003 v1 criterion.", "T003 v3 criterion.");
    let out3 = plan_revision(&store, &prd_id, &v3_md, now, [6, 7, 8]);
    assert_eq!(out3.updated_tasks, vec![t3.clone()]);
    assert!(out3.notified_claimed_tasks.is_empty());
    assert_eq!(store.get_task(&t1).unwrap().status, TaskStatus::NeedsReview);

    // R4-F002: Verify pending_checks transition guards (`Cancelled -> Running/Queued`,
    // `Superseded -> Running`, `Completed -> Running`, `Running -> Queued`, stale rev).
    let make_row = |id: &str, status: PendingCheckStatus| CheckQueuedData {
        fresh: true,
        ..readme_check(id, &t3, None, status)
    };
    let t3_rev = store.get_task(&t3).unwrap().revision;
    let stale_err = store
        .record_check_queued_checked(
            make_row("chk-stale-rev", PendingCheckStatus::Queued),
            Some(t3_rev + 99),
            holder_a.clone(),
            now.checked_add_secs(9).unwrap(),
        )
        .unwrap_err();
    assert!(matches!(
        stale_err,
        anvil_store::StoreError::TaskRevisionConflict { .. }
    ));

    for (id, terminal_status) in [
        ("chk-term-cancelled", PendingCheckStatus::Cancelled),
        ("chk-term-superseded", PendingCheckStatus::Superseded),
        ("chk-term-completed", PendingCheckStatus::Completed),
    ] {
        store
            .record_check_queued(
                make_row(id, terminal_status),
                holder_a.clone(),
                now.checked_add_secs(10).unwrap(),
            )
            .unwrap();
        for next in [PendingCheckStatus::Running, PendingCheckStatus::Queued] {
            let err = store
                .record_check_queued(
                    make_row(id, next),
                    holder_a.clone(),
                    now.checked_add_secs(11).unwrap(),
                )
                .unwrap_err();
            assert!(matches!(
                err,
                anvil_store::StoreError::Transition(
                    anvil_core::TransitionError::EvidenceGateFailed { .. }
                )
            ));
        }
    }

    store
        .record_check_queued(
            make_row("chk-backwards", PendingCheckStatus::Running),
            holder_a.clone(),
            now.checked_add_secs(12).unwrap(),
        )
        .unwrap();
    let backwards_err = store
        .record_check_queued(
            make_row("chk-backwards", PendingCheckStatus::Queued),
            holder_a.clone(),
            now.checked_add_secs(13).unwrap(),
        )
        .unwrap_err();
    assert!(matches!(
        backwards_err,
        anvil_store::StoreError::Transition(anvil_core::TransitionError::EvidenceGateFailed { .. })
    ));

    // A queued `--fresh` check cancelled before `run_queued_check_worker` runs is skipped cleanly.
    let clm3 = claim_task(
        &store,
        &t3,
        "CLM-r6-t3",
        &holder_a,
        now.checked_add_secs(14).unwrap(),
    );
    store
        .record_check_queued(
            CheckQueuedData {
                fresh: true,
                ..readme_check(
                    "chk-fresh-cancelled",
                    &t3,
                    Some(&clm3),
                    PendingCheckStatus::Queued,
                )
            },
            holder_a.clone(),
            now.checked_add_secs(15).unwrap(),
        )
        .unwrap();
    store
        .record_check_queued(
            CheckQueuedData {
                fresh: true,
                ..readme_check(
                    "chk-fresh-cancelled",
                    &t3,
                    Some(&clm3),
                    PendingCheckStatus::Cancelled,
                )
            },
            holder_a.clone(),
            now.checked_add_secs(16).unwrap(),
        )
        .unwrap();
    let config = anvil_core::AnvilConfig::default();
    let runner_cfg = anvil_actions::checks::CheckRunnerConfig::from_anvil_config(&config);
    anvil_actions::submit::run_queued_check_worker(
        &store,
        &repo_dir,
        Some("chk-fresh-cancelled"),
        &runner_cfg,
        &config,
        &holder_a,
        None,
        now.checked_add_secs(17).unwrap(),
    )
    .unwrap();
    assert_eq!(store.get_task(&t3).unwrap().status, TaskStatus::Claimed);
}

#[test]
fn gap_plan_2_prd_revision_apply_surfaces_contract_changes_explicitly() {
    let (_dir, store) = fixture();
    let now = Timestamp::now();
    let prd_id = PrdId::new("PRD-gap-plan-2").unwrap();
    let holder = ActorId::new("worker-gap-plan-2").unwrap();

    let v1_md = revision_source(&[
        (
            "T001: Ready task",
            "high",
            "Ready v1 criterion.",
            &["cargo test"],
        ),
        (
            "T002: Claimed task",
            "high",
            "Claimed v1 criterion.",
            &["cargo test"],
        ),
    ]);
    let out1 = plan_revision(&store, &prd_id, &v1_md, now, [0, 0, 0]);
    assert_eq!(out1.created_tasks.len(), 2);

    let t1 = TaskId::new("gap-plan-2:T001").unwrap();
    let t2 = TaskId::new("gap-plan-2:T002").unwrap();
    claim_task(
        &store,
        &t2,
        "CLM-gap-plan-2",
        &holder,
        now.checked_add_secs(1).unwrap(),
    );
    assert_eq!(store.get_task(&t2).unwrap().status, TaskStatus::Claimed);

    let v2_md = v1_md
        .replace("Ready v1 criterion.", "Ready v2 updated criterion.")
        .replace("Claimed v1 criterion.", "Claimed v2 updated criterion.");
    let preview = anvil_actions::plan::preview_prd_revision(&store, &prd_id, &v2_md)
        .unwrap()
        .unwrap();
    assert_eq!(preview.changed.len(), 2);

    let out2 = plan_revision(&store, &prd_id, &v2_md, now, [2, 3, 4]);
    assert_eq!(out2.updated_tasks, vec![t1]);
    assert_eq!(out2.notified_claimed_tasks, vec![t2]);
}

#[test]
fn gap_plan_8_revision_withdraws_previously_claimed_and_preserves_active_or_blocked_without_blocking_replan()
 {
    let (_dir, store) = fixture();
    let now = Timestamp::now();
    let prd_id = PrdId::new("PRD-gap-plan-8").unwrap();
    let holder = ActorId::new("worker-gap-plan-8").unwrap();

    let v1_md = revision_source(&[
        ("T001: Kept task", "high", "Stays ready.", &["cargo test"]),
        (
            "T002: Removed previously claimed task",
            "medium",
            "Will be claimed, released, then removed.",
            &["cargo test"],
        ),
        (
            "T003: Removed blocked task",
            "low",
            "Will be blocked then removed.",
            &["cargo test"],
        ),
        (
            "T004: Removed actively claimed task",
            "medium",
            "Remains actively claimed during replan.",
            &["cargo test"],
        ),
    ]);
    plan_revision(&store, &prd_id, &v1_md, now, [0, 0, 0]);

    let t2 = TaskId::new("gap-plan-8:T002").unwrap();
    let t3 = TaskId::new("gap-plan-8:T003").unwrap();
    let t4 = TaskId::new("gap-plan-8:T004").unwrap();
    let clm2 = claim_task(
        &store,
        &t2,
        "CLM-gap-plan-8-2",
        &holder,
        now.checked_add_secs(1).unwrap(),
    );
    store
        .release_claim(
            &clm2,
            "handoff before replan",
            holder.clone(),
            now.checked_add_secs(2).unwrap(),
        )
        .unwrap();
    let clm3 = claim_task(
        &store,
        &t3,
        "CLM-gap-plan-8-3",
        &holder,
        now.checked_add_secs(2).unwrap(),
    );
    store
        .release_claim(
            &clm3,
            "waiting on upstream",
            holder.clone(),
            now.checked_add_secs(3).unwrap(),
        )
        .unwrap();
    store
        .transition_task(
            &t3,
            TaskStatus::Blocked,
            Some("waiting on upstream".to_owned()),
            holder.clone(),
            now.checked_add_secs(3).unwrap(),
        )
        .unwrap();
    claim_task(
        &store,
        &t4,
        "CLM-gap-plan-8-4",
        &holder,
        now.checked_add_secs(3).unwrap(),
    );
    assert_eq!(store.get_task(&t2).unwrap().status, TaskStatus::Ready);
    assert_eq!(store.get_task(&t3).unwrap().status, TaskStatus::Blocked);
    assert_eq!(store.get_task(&t4).unwrap().status, TaskStatus::Claimed);

    let v2_md = revision_source(&[
        ("T001: Kept task", "high", "Stays ready.", &["cargo test"]),
        (
            "T005: Replacement task",
            "high",
            "Created cleanly during replan.",
            &["cargo test"],
        ),
    ]);
    let out2 = plan_revision(&store, &prd_id, &v2_md, now, [4, 5, 6]);
    assert!(out2.created_tasks.iter().any(|id| id.bare_part() == "T005"));
    assert_eq!(out2.withdrawn_tasks, vec![t2.clone()]);
    assert_eq!(store.get_task(&t2).unwrap().status, TaskStatus::Withdrawn);
    assert_eq!(
        store.get_task(&t3).unwrap().status,
        TaskStatus::Blocked,
        "blocked task must not halt replan and remains visible as Blocked"
    );
    assert_eq!(
        store.get_task(&t4).unwrap().status,
        TaskStatus::Claimed,
        "actively claimed task must remain undisturbed for its holder without halting replan"
    );
}

#[test]
fn gap_plan_12_plan_and_claim_use_only_approved_prd_snapshot() {
    let (_dir, store) = fixture();
    let now = Timestamp::now();
    let prd_id = PrdId::new("PRD-gap-plan-12").unwrap();
    let authority = ApprovalAuthority::human_confirmed(actor());

    let approved_md = revision_source(&[(
        "T001: Approved task",
        "high",
        "Approved criterion text.",
        &["cargo test"],
    )]);
    sync_revision(&store, &prd_id, &approved_md, now);
    approve(
        &store,
        &store.get_prd(&prd_id).unwrap(),
        None,
        Some(&authority),
        actor(),
        now,
    )
    .unwrap();

    // Tamper with the editable managed PRD file on disk after approval.
    let tampered_md = format!(
        "{approved_md}\n### T002: Tampered disk task\n\n**Feature:** F001\n**Priority:** high\n**Acceptance criteria:**\n- Must never appear.\n**Verification:**\n- `cargo test`\n"
    );
    std::fs::write(store.managed_prd_path(&prd_id), tampered_md).unwrap();

    let planned = plan_approved(&store, &prd_id, false, actor(), now).unwrap();
    assert_eq!(planned.created_tasks.len(), 1);
    assert_eq!(planned.created_tasks[0].bare_part(), "T001");

    let packet = anvil_actions::claims::build_approved_work_packet(
        &store,
        &planned.created_tasks[0],
        anvil_core::PacketVariant::Full,
    )
    .unwrap();
    assert!(
        packet
            .json
            .acceptance_criteria
            .iter()
            .any(|c| c.contains("Approved criterion text")),
        "work packet must come from approved snapshot"
    );
}

#[test]
fn gap_new_5_missing_prd_snapshot_refuses_plan_and_verified_source_read() {
    let (_dir, store) = fixture();
    let now = Timestamp::now();
    let authority = ApprovalAuthority::human_confirmed(actor());

    // 1. Approved PRD missing `approved_markdown` fails closed on `plan_approved`.
    let missing_id = PrdId::new("PRD-gap-new-5-missing").unwrap();
    store
        .create_prd(
            missing_id.clone(),
            "Missing Approved Snapshot",
            sha256_hex(b"missing"),
            actor(),
            now,
        )
        .unwrap();
    store
        .transition_prd(&missing_id, PrdStatus::Reviewed, None, None, actor(), now)
        .unwrap();
    store
        .transition_prd(
            &missing_id,
            PrdStatus::Approved,
            None,
            Some(&authority),
            actor(),
            now,
        )
        .unwrap();
    let plan_err = plan_approved(&store, &missing_id, false, actor(), now).unwrap_err();
    assert_eq!(plan_err.kind, RefusalKind::StoreError);

    // 2. Removing both managed PRD file and `prd-sources/` causes `read_verified_prd_source`
    // (used by `doctor` and claim/plan provenance checks) to surface an explicit error.
    let prd_id = PrdId::new("PRD-gap-new-5-deleted").unwrap();
    let md = revision_source(&[(
        "T001: Task requiring intact source",
        "high",
        "Verified source present.",
        &["cargo test"],
    )]);
    sync_revision(&store, &prd_id, &md, now);
    let managed = store.managed_prd_path(&prd_id);
    if managed.exists() {
        std::fs::remove_file(&managed).unwrap();
    }
    let verified_dir = store.verified_prd_sources_dir();
    if verified_dir.exists() {
        std::fs::remove_dir_all(&verified_dir).unwrap();
    }
    assert!(
        store.read_verified_prd_source(&prd_id).is_err(),
        "deleting verified PRD source files must fail read_verified_prd_source"
    );
}

#[test]
fn gap_new_9_plan_refuses_unapproved_task_revision() {
    let (_dir, store) = fixture();
    let now = Timestamp::now();
    let prd_id = PrdId::new("PRD-gap-new-9").unwrap();

    let v1_md = revision_source(&[(
        "T001: Approved v1 task",
        "high",
        "Approved in v1.",
        &["cargo test"],
    )]);
    plan_revision(&store, &prd_id, &v1_md, now, [0, 0, 0]);

    // Sync v2 adding T002 WITHOUT approving it.
    let v2_md = format!(
        "{v1_md}\n### T002: Unapproved v2 task\n\n**Feature:** F001\n**Priority:** high\n**Acceptance criteria:**\n- Must not be planned without approval.\n**Verification:**\n- `cargo test`\n"
    );
    sync_revision(&store, &prd_id, &v2_md, now.checked_add_secs(1).unwrap());

    let err = plan_approved(
        &store,
        &prd_id,
        false,
        actor(),
        now.checked_add_secs(2).unwrap(),
    )
    .unwrap_err();
    assert_eq!(err.kind, RefusalKind::PrdNotApproved);
    assert_eq!(
        store.list_tasks_for_prd(&prd_id).unwrap().len(),
        1,
        "unapproved v2 task T002 must never be planned"
    );
}
