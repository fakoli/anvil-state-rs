//! TDD tests for `v0.6-delivery-closing:T104` — Create one correction or link per confirmed fault
//! (`R009`, `R010`, `R011`, `R014`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anvil_actions::add::{AddRequest, add};
use anvil_actions::claims::build_approved_work_packet;
use anvil_actions::findings::{
    ClosingFindingRouteAction, ClosingOwnerInboxKind, dispute_closing_finding_on_task_block,
    list_owner_closing_inbox, open_task_covers_finding, route_confirmed_findings,
};
use anvil_actions::plan::plan_approved;
use anvil_core::{
    ActorId, ApprovalAuthority, ClosingFindingRecordedData, ClosingFindingStatus,
    ClosingResultIdentity, ClosingReviewRecordedData, ClosingReviewStatus, EvidenceGatePolicy,
    PacketVariant, PrdId, PrdStatus, ProjectId, TaskId, TaskPriority, TaskStatus, Timestamp,
    format_closing_cherry_pick_instruction, parse_prd,
};
use anvil_store::{ParsedPrdSyncMetadata, Store};

const MULTI_FEATURE_PRD: &str = "\
# PRD-closing-t104 — Multi-Feature Auth & Billing

## Summary

Deliver authentication and billing cleanly.

## Goals

- Keep auth and billing reliable.

## Requirements

- R001: Auth login and session verification must reject tampered tokens.
- R002: Billing invoices must round currency cleanly.

## Features

### F001: Auth Core

Authentication and session handling.

**Requirements:** R001

### F002: Billing Core

Invoice calculation.

**Requirements:** R002

## Tasks

### T001: Implement login token verification

**Feature:** F001
**Likely files:** src/auth.rs

**Acceptance criteria:**
- Login rejects tampered tokens.

**Verification:**
- `cargo test --locked -p auth --test login_tdd`

### T002: Implement session timeout enforcement

**Feature:** F001
**Likely files:** src/session.rs

**Acceptance criteria:**
- Expired sessions are rejected.

**Verification:**
- `cargo test --locked -p auth --test session_tdd`

### T003: Implement invoice rounding

**Feature:** F002
**Likely files:** src/billing.rs

**Acceptance criteria:**
- Rounding is exact.

**Verification:**
- `cargo test --locked -p billing --test invoice_tdd`
";

fn setup_store_with_completed_review(root: &Path) -> (Store, PrdId, String, ActorId, Timestamp) {
    let state_dir = root.join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let actor = ActorId::new("human:owner").unwrap();
    let now = Timestamp::now();
    let store = Store::init(
        &state_dir,
        ProjectId::new("closing-work-test").unwrap(),
        "Closing Work Test",
        actor.clone(),
        now,
        EvidenceGatePolicy::default(),
    )
    .unwrap();

    let prd_id = PrdId::new("PRD-closing-t104").unwrap();
    let parsed = parse_prd(MULTI_FEATURE_PRD).unwrap();
    store
        .sync_prd_bytes(
            prd_id.clone(),
            MULTI_FEATURE_PRD.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
            actor.clone(),
            now.checked_add_secs(1).unwrap(),
        )
        .unwrap();
    let auth = ApprovalAuthority::human_confirmed(actor.clone());
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Reviewed,
            Some("reviewed".to_owned()),
            None,
            actor.clone(),
            now.checked_add_secs(2).unwrap(),
        )
        .unwrap();
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Approved,
            Some("approved".to_owned()),
            Some(&auth),
            actor.clone(),
            now.checked_add_secs(3).unwrap(),
        )
        .unwrap();
    plan_approved(
        &store,
        &prd_id,
        true,
        actor.clone(),
        now.checked_add_secs(4).unwrap(),
    )
    .unwrap();

    let commit = "1111111111111111111111111111111111111111".to_owned();
    let mut task_commits = BTreeMap::new();
    task_commits.insert(TaskId::new("closing-t104:T001").unwrap(), commit.clone());
    let ident = ClosingResultIdentity {
        prd_id: prd_id.clone(),
        approved_revision: 1,
        task_commits: task_commits.clone(),
    };
    let result_key = ident.result_key().unwrap();
    let review_id = ident.review_id().unwrap();
    let _ = store
        .record_closing_review(
            ClosingReviewRecordedData {
                review_id: review_id.clone(),
                prd_id: prd_id.clone(),
                approved_revision: 1,
                result_key,
                task_commits,
                integrated_commit: commit,
                status: ClosingReviewStatus::Completed,
                manual: false,
                reason: None,
                requirement_results: Vec::new(),
            },
            actor.clone(),
            now.checked_add_secs(5).unwrap(),
        )
        .unwrap();

    (
        store,
        prd_id,
        review_id,
        actor,
        now.checked_add_secs(6).unwrap(),
    )
}

#[test]
fn t104_broken_requirement_creates_high_priority_task_with_feature_checks_and_cherry_pick_ignoring_link()
 {
    let dir = tempfile::tempdir().unwrap();
    let (store, prd_id, review_id, actor, now) = setup_store_with_completed_review(dir.path());

    // Add an open task that the reviewer tries to link away a broken requirement to.
    let unrelated_open = add(
        &store,
        AddRequest {
            title: "Token verification cleanup for login sessions".to_owned(),
            check: "cargo test --locked -p auth --test cleanup_tdd".to_owned(),
            files: vec!["src/auth.rs".to_owned()],
            actor: actor.clone(),
            now,
            claim: None,
        },
    )
    .unwrap()
    .task_id;

    let test_ref = format!("refs/anvil/closing/{review_id}/{review_id}-F001");
    let _ = store
        .record_closing_finding(
            ClosingFindingRecordedData {
                finding_id: format!("{review_id}-F001"),
                review_id: review_id.clone(),
                prd_id: prd_id.clone(),
                title: "Tampered bearer token accepted on session refresh".to_owned(),
                user_impact: "Attacker can refresh a session with a forged signature".to_owned(),
                test_command: "cargo test --locked -p auth --test forged_refresh_tdd".to_owned(),
                requirement_id: Some("R001".to_owned()),
                high_impact: false,
                test_commit_ref: Some(test_ref.clone()),
                status: ClosingFindingStatus::Confirmed,
                status_reason: None,
                linked_task_id: Some(unrelated_open.clone()),
                disputed_reason: None,
            },
            actor.clone(),
            now.checked_add_secs(1).unwrap(),
        )
        .unwrap();

    let summary =
        route_confirmed_findings(&store, &review_id, &actor, now.checked_add_secs(2).unwrap())
            .unwrap();
    assert_eq!(summary.created_tasks.len(), 1);
    assert!(summary.linked_existing_tasks.is_empty());

    let created_id = summary.created_tasks[0].clone();
    assert_ne!(
        created_id, unrelated_open,
        "broken requirement must NEVER be linked away to an existing task"
    );

    match &summary.results[0].action {
        ClosingFindingRouteAction::CreatedRequirementTask {
            task_id,
            priority,
            checks,
        } => {
            assert_eq!(task_id, &created_id);
            assert_eq!(*priority, TaskPriority::High);
            assert_eq!(
                checks,
                &vec![
                    "cargo test --locked -p auth --test forged_refresh_tdd".to_owned(),
                    "cargo test --locked -p auth --test login_tdd".to_owned(),
                    "cargo test --locked -p auth --test session_tdd".to_owned(),
                ]
            );
            assert!(
                !checks.iter().any(|c| c.contains("invoice_tdd")),
                "unrelated F002 billing check must not be included"
            );
        }
        other => panic!("expected CreatedRequirementTask, got {other:?}"),
    }

    let task = store.get_task(&created_id).unwrap();
    assert_eq!(task.prd_id, prd_id);
    assert_eq!(task.priority, TaskPriority::High);
    assert_eq!(task.status, TaskStatus::Ready);
    assert!(!task.unplanned, "closing review task must not be unplanned");
    assert!(
        task.closing_review,
        "closing review flag must be projected (F03)"
    );

    // F01: ClosingReview tasks must pass `inspect_evidence_source` against the approved PRD
    // so `submit()` and `apply(--approve)` never fail with OwningPrdLineageMismatch.
    let parsed_prd = parse_prd(MULTI_FEATURE_PRD).unwrap();
    assert!(
        store
            .inspect_evidence_source(&task, Some(&parsed_prd))
            .is_ok(),
        "ClosingReview task must be accepted by inspect_evidence_source"
    );

    // Repair packet includes the exact `git cherry-pick <refs/anvil/closing/...>` instruction.
    let packet =
        build_approved_work_packet(&store, &created_id, PacketVariant::Lightweight).unwrap();
    let expected_cherry_pick = format_closing_cherry_pick_instruction(&test_ref);
    assert!(
        packet.markdown.contains(&expected_cherry_pick),
        "packet missing cherry-pick instruction: {}",
        packet.markdown
    );
}

#[test]
fn t104_low_impact_out_of_plan_links_covering_open_task_rejects_shared_file_only_and_creates_low_priority_task()
 {
    let dir = tempfile::tempdir().unwrap();
    let (store, prd_id, review_id, actor, now) = setup_store_with_completed_review(dir.path());

    // Open task 1: genuinely covers warm cache eviction of session entries.
    let covering_open = add(
        &store,
        AddRequest {
            title: "Fix cache eviction dropping warm session entries".to_owned(),
            check: "cargo test --locked -p cache --test eviction_tdd".to_owned(),
            files: vec!["src/cache.rs".to_owned()],
            actor: actor.clone(),
            now,
            claim: None,
        },
    )
    .unwrap()
    .task_id;

    // Open task 2: ONLY shares `src/retry.rs` with completely unrelated title/description.
    let shared_file_only = add(
        &store,
        AddRequest {
            title: "Update documentation badges in repository".to_owned(),
            check: "cargo test --locked -p docs --test badges_tdd".to_owned(),
            files: vec!["src/retry.rs".to_owned()],
            actor: actor.clone(),
            now: now.checked_add_secs(1).unwrap(),
            claim: None,
        },
    )
    .unwrap()
    .task_id;

    // Finding 1: covered by `covering_open` -> should link without creating a new task.
    let _ = store
        .record_closing_finding(
            ClosingFindingRecordedData {
                finding_id: format!("{review_id}-F001"),
                review_id: review_id.clone(),
                prd_id: prd_id.clone(),
                title: "Cache eviction drops warm session entries under load".to_owned(),
                user_impact: "Warm session entries disappear prematurely on eviction".to_owned(),
                test_command: "cargo test --locked -p cache --test warm_eviction_tdd".to_owned(),
                requirement_id: None,
                high_impact: false,
                test_commit_ref: None,
                status: ClosingFindingStatus::Confirmed,
                status_reason: None,
                linked_task_id: Some(covering_open.clone()),
                disputed_reason: None,
            },
            actor.clone(),
            now.checked_add_secs(2).unwrap(),
        )
        .unwrap();

    // Finding 2: points to `shared_file_only` (only shared file, no topic coverage) -> must create low-priority task!
    let _ = store
        .record_closing_finding(
            ClosingFindingRecordedData {
                finding_id: format!("{review_id}-F002"),
                review_id: review_id.clone(),
                prd_id: prd_id.clone(),
                title: "Retry jitter overflows unsigned duration on backoff".to_owned(),
                user_impact: "Exponential backoff panics when jitter saturates".to_owned(),
                // F02: Counted runner command rejected by `is_effective_small_check` must still route cleanly!
                test_command: "npx --no-install vitest run tests/jitter.test.ts".to_owned(),
                requirement_id: None,
                high_impact: false,
                test_commit_ref: None,
                status: ClosingFindingStatus::Confirmed,
                status_reason: None,
                linked_task_id: Some(shared_file_only.clone()),
                disputed_reason: None,
            },
            actor.clone(),
            now.checked_add_secs(3).unwrap(),
        )
        .unwrap();

    // Verify helper directly rejects shared-file-only coverage.
    let findings_before = store.list_closing_findings(Some(&review_id)).unwrap();
    let shared_task_view = store.get_task(&shared_file_only).unwrap();
    assert!(!open_task_covers_finding(
        &findings_before[1],
        &shared_task_view
    ));

    let summary =
        route_confirmed_findings(&store, &review_id, &actor, now.checked_add_secs(4).unwrap())
            .unwrap();
    assert_eq!(summary.linked_existing_tasks, vec![covering_open.clone()]);
    assert_eq!(summary.created_tasks.len(), 1);
    assert_eq!(summary.awaiting_owner_count, 0);

    match &summary.results[0].action {
        ClosingFindingRouteAction::LinkedExistingOpenTask { task_id } => {
            assert_eq!(task_id, &covering_open);
        }
        other => panic!("expected LinkedExistingOpenTask, got {other:?}"),
    }
    match &summary.results[1].action {
        ClosingFindingRouteAction::CreatedOutOfPlanTask {
            task_id,
            priority,
            checks,
        } => {
            assert_ne!(task_id, &shared_file_only);
            assert_eq!(*priority, TaskPriority::Low);
            assert_eq!(
                checks,
                &vec!["npx --no-install vitest run tests/jitter.test.ts".to_owned()]
            );
            let created = store.get_task(task_id).unwrap();
            assert_eq!(created.priority, TaskPriority::Low);
            assert_eq!(created.status, TaskStatus::Ready);
            assert!(!created.unplanned);
        }
        other => panic!("expected CreatedOutOfPlanTask, got {other:?}"),
    }
}

#[test]
fn t104_high_impact_out_of_plan_and_agent_dispute_show_single_inbox_entry_with_no_premature_task() {
    let dir = tempfile::tempdir().unwrap();
    let (store, prd_id, review_id, actor, now) = setup_store_with_completed_review(dir.path());
    let tasks_before = store.list_tasks().unwrap().len();

    // Finding 1: high-impact out-of-plan with an untrusted `linked_task_id` -> waits in owner
    // inbox, clears `linked_task_id`, NO task created, and cannot be hijacked by dispute (F04).
    let unrelated_task = TaskId::new("closing-t104:T001").unwrap();
    let _ = store
        .record_closing_finding(
            ClosingFindingRecordedData {
                finding_id: format!("{review_id}-F001"),
                review_id: review_id.clone(),
                prd_id: prd_id.clone(),
                title: "Compaction truncates audit log on power loss".to_owned(),
                user_impact: "Silent data loss if process crashes during compaction".to_owned(),
                test_command: "cargo test --locked -p store --test crash_compaction_tdd".to_owned(),
                requirement_id: None,
                high_impact: true,
                test_commit_ref: None,
                status: ClosingFindingStatus::Confirmed,
                status_reason: None,
                linked_task_id: Some(unrelated_task.clone()),
                disputed_reason: None,
            },
            actor.clone(),
            now,
        )
        .unwrap();

    // Finding 2: low-impact out-of-plan -> creates a task, which an agent then disputes by blocking.
    let _ = store
        .record_closing_finding(
            ClosingFindingRecordedData {
                finding_id: format!("{review_id}-F002"),
                review_id: review_id.clone(),
                prd_id: prd_id.clone(),
                title: "Verbose help text wraps awkwardly at 80 columns".to_owned(),
                user_impact: "Minor CLI formatting glitch".to_owned(),
                test_command: "cargo test --locked -p cli --test help_wrap_tdd".to_owned(),
                requirement_id: None,
                high_impact: false,
                test_commit_ref: None,
                status: ClosingFindingStatus::Confirmed,
                status_reason: None,
                linked_task_id: None,
                disputed_reason: None,
            },
            actor.clone(),
            now.checked_add_secs(1).unwrap(),
        )
        .unwrap();

    let summary =
        route_confirmed_findings(&store, &review_id, &actor, now.checked_add_secs(2).unwrap())
            .unwrap();
    assert_eq!(summary.awaiting_owner_count, 1);
    assert_eq!(summary.created_tasks.len(), 1);
    assert_eq!(
        store.list_tasks().unwrap().len(),
        tasks_before + 1,
        "no high-impact out-of-plan task may be created before owner decides"
    );

    let inbox_before_dispute = list_owner_closing_inbox(&store).unwrap();
    assert_eq!(inbox_before_dispute.len(), 1);
    assert_eq!(
        inbox_before_dispute[0].kind,
        ClosingOwnerInboxKind::HighImpactOutOfPlan
    );

    // F04: Blocking the unrelated task supplied by the reviewer must NOT hijack F001.
    let hijacked = dispute_closing_finding_on_task_block(
        &store,
        &unrelated_task,
        "unrelated block",
        &actor,
        now.checked_add_secs(3).unwrap(),
    )
    .unwrap();
    assert!(hijacked.is_empty());

    // Agent disputes Finding 2 by blocking its corrective task with a reason.
    let low_task_id = summary.created_tasks[0].clone();
    let disputed_ids = dispute_closing_finding_on_task_block(
        &store,
        &low_task_id,
        "Test assumes 80-column terminal but spec targets 100 columns",
        &actor,
        now.checked_add_secs(4).unwrap(),
    )
    .unwrap();
    assert_eq!(disputed_ids, vec![format!("{review_id}-F002")]);

    // Calling dispute again still produces a single inbox entry for that finding.
    let _ = dispute_closing_finding_on_task_block(
        &store,
        &low_task_id,
        "Test assumes 80-column terminal but spec targets 100 columns",
        &actor,
        now.checked_add_secs(5).unwrap(),
    )
    .unwrap();

    let inbox = list_owner_closing_inbox(&store).unwrap();
    assert_eq!(inbox.len(), 2);
    assert!(
        inbox
            .iter()
            .any(|e| matches!(e.kind, ClosingOwnerInboxKind::HighImpactOutOfPlan))
    );
    assert!(inbox.iter().any(|e| matches!(
        &e.kind,
        ClosingOwnerInboxKind::DisputedByAgent { task_id, disputed_reason }
            if task_id == &low_task_id && disputed_reason.contains("80-column")
    )));

    // F06: Superseding the review removes its AwaitingOwner findings from the owner inbox.
    let existing_rev = store
        .list_closing_reviews(Some(&prd_id))
        .unwrap()
        .into_iter()
        .find(|r| r.review_id == review_id)
        .unwrap();
    let _ = store
        .record_closing_review(
            ClosingReviewRecordedData {
                review_id: existing_rev.review_id,
                prd_id: existing_rev.prd_id,
                approved_revision: existing_rev.approved_revision,
                result_key: existing_rev.result_key,
                task_commits: existing_rev.task_commits,
                integrated_commit: existing_rev.integrated_commit,
                status: ClosingReviewStatus::Superseded,
                manual: existing_rev.manual,
                reason: Some("superseded".to_owned()),
                requirement_results: Vec::new(),
            },
            actor.clone(),
            now.checked_add_secs(6).unwrap(),
        )
        .unwrap();
    assert!(
        list_owner_closing_inbox(&store).unwrap().is_empty(),
        "superseded review findings must not remain in owner inbox"
    );
    // R2-F02: Blocking a task linked only from a superseded review is a no-op.
    let stale_disputed = dispute_closing_finding_on_task_block(
        &store,
        &low_task_id,
        "late block after supersession",
        &actor,
        now.checked_add_secs(7).unwrap(),
    )
    .unwrap();
    assert!(
        stale_disputed.is_empty(),
        "superseded review findings must not be mutated or returned on task block"
    );
}

#[test]
fn t104_restart_and_duplicate_routing_preserve_single_task_excluded_from_unplanned_count_across_replay()
 {
    let dir = tempfile::tempdir().unwrap();
    let (store, prd_id, review_id, actor, now) = setup_store_with_completed_review(dir.path());

    let _ = store
        .record_closing_finding(
            ClosingFindingRecordedData {
                finding_id: format!("{review_id}-F001"),
                review_id: review_id.clone(),
                prd_id: prd_id.clone(),
                title: "Session cookie missing HttpOnly flag".to_owned(),
                user_impact: "Client scripts can read session cookie".to_owned(),
                test_command: "cargo test --locked -p auth --test cookie_flag_tdd".to_owned(),
                requirement_id: Some("R001".to_owned()),
                high_impact: true,
                test_commit_ref: None,
                status: ClosingFindingStatus::Confirmed,
                status_reason: None,
                linked_task_id: None,
                disputed_reason: None,
            },
            actor.clone(),
            now,
        )
        .unwrap();

    let first =
        route_confirmed_findings(&store, &review_id, &actor, now.checked_add_secs(1).unwrap())
            .unwrap();
    assert_eq!(first.created_tasks.len(), 1);
    let task_id = first.created_tasks[0].clone();
    assert_eq!(
        task_id.bare_part(),
        "T9001",
        "closing-review corrective task must use disjoint T9001+ namespace"
    );

    // Duplicate routing / runner restart must NOT create a second task.
    let second =
        route_confirmed_findings(&store, &review_id, &actor, now.checked_add_secs(2).unwrap())
            .unwrap();
    assert!(second.created_tasks.is_empty());
    assert_eq!(second.reused_existing_count, 1);

    // Even if a duplicate report re-records the finding as `Confirmed`, crash-recovery marker
    // deduplication reuses the exact same single task!
    let _ = store
        .record_closing_finding(
            ClosingFindingRecordedData {
                finding_id: format!("{review_id}-F001"),
                review_id: review_id.clone(),
                prd_id: prd_id.clone(),
                title: "Session cookie missing HttpOnly flag".to_owned(),
                user_impact: "Client scripts can read session cookie".to_owned(),
                test_command: "cargo test --locked -p auth --test cookie_flag_tdd".to_owned(),
                requirement_id: Some("R001".to_owned()),
                high_impact: true,
                test_commit_ref: None,
                status: ClosingFindingStatus::Confirmed,
                status_reason: None,
                linked_task_id: None,
                disputed_reason: None,
            },
            actor.clone(),
            now.checked_add_secs(3).unwrap(),
        )
        .unwrap();
    let third =
        route_confirmed_findings(&store, &review_id, &actor, now.checked_add_secs(4).unwrap())
            .unwrap();
    assert!(third.created_tasks.is_empty());
    assert_eq!(third.reused_existing_count, 1);

    // Add one real unplanned small task so we can verify `unplanned` count excludes the closing task.
    let _unplanned_id = add(
        &store,
        AddRequest {
            title: "Ad-hoc README typo fix".to_owned(),
            check: "cargo test --locked -p docs --test readme_tdd".to_owned(),
            files: vec!["README.md".to_owned()],
            actor: actor.clone(),
            now: now.checked_add_secs(5).unwrap(),
            claim: None,
        },
    )
    .unwrap()
    .task_id;

    let tasks_before_replay = store.list_tasks().unwrap();
    let unplanned_before = tasks_before_replay.iter().filter(|t| t.unplanned).count();
    assert_eq!(
        unplanned_before, 1,
        "closing review corrective task must be excluded from unplanned count"
    );

    // Rebuild SQLite projection from events.jsonl (R014 replay parity).
    let (store, _) = Store::replay_from_empty(store.state_dir()).unwrap();
    let tasks_after_replay = store.list_tasks().unwrap();
    assert_eq!(tasks_after_replay.len(), tasks_before_replay.len());
    assert_eq!(tasks_after_replay.iter().filter(|t| t.unplanned).count(), 1);
    let replayed_task = store.get_task(&task_id).unwrap();
    assert_eq!(replayed_task.priority, TaskPriority::High);
    assert_eq!(replayed_task.status, TaskStatus::Ready);
    assert!(!replayed_task.unplanned);
    assert!(replayed_task.closing_review);
    let replayed_findings = store.list_closing_findings(Some(&review_id)).unwrap();
    assert_eq!(replayed_findings.len(), 1);
    assert_eq!(replayed_findings[0].linked_task_id, Some(task_id.clone()));

    // R2-F01: A PRD revision colliding directly with an existing closing-review task ID fails
    // closed with InvalidInput instead of overwriting or skipping the corrective task.
    let colliding_prd = format!(
        "{MULTI_FEATURE_PRD}\n### T9001: Colliding planned task ID\n\n**Feature:** F001\n**Likely files:** src/other.rs\n\n**Acceptance criteria:**\n- Collision fails closed.\n\n**Verification:**\n- `cargo test --locked -p auth --test other_tdd`\n"
    );
    let parsed_colliding = parse_prd(&colliding_prd).unwrap();
    store
        .sync_prd_bytes(
            prd_id.clone(),
            colliding_prd.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parsed_colliding),
            actor.clone(),
            now.checked_add_secs(6).unwrap(),
        )
        .unwrap();
    let auth = ApprovalAuthority::human_confirmed(actor.clone());
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Reviewed,
            None,
            None,
            actor.clone(),
            now.checked_add_secs(7).unwrap(),
        )
        .unwrap();
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Approved,
            None,
            Some(&auth),
            actor.clone(),
            now.checked_add_secs(8).unwrap(),
        )
        .unwrap();
    let plan_err = plan_approved(
        &store,
        &prd_id,
        true,
        actor.clone(),
        now.checked_add_secs(9).unwrap(),
    )
    .expect_err("PRD revision colliding with a closing-review task ID must fail closed");
    assert_eq!(plan_err.kind, anvil_actions::RefusalKind::InvalidInput);
    // Original closing-review task remains intact and unmodified.
    let intact = store.get_task(&task_id).unwrap();
    assert!(intact.closing_review);
    assert_eq!(intact.priority, TaskPriority::High);
}
