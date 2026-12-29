//! TDD tests for `v0.6-delivery-closing:T104` & `T004` — Create one correction or link per
//! confirmed fault and watch/verify linked work & corrective tasks (`R009`, `R010`, `R011`, `R014`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
#[cfg(unix)]
use std::ffi::OsString;
use std::fs;
use std::path::Path;
#[cfg(unix)]
use std::process::Command;

use anvil_actions::add::{AddRequest, add};
use anvil_actions::apply::close_tasks;
use anvil_actions::claims::build_approved_work_packet;
#[cfg(unix)]
use anvil_actions::closing::{ClosingWaiterConfig, has_pending_closing_work, poll_closing_once};
use anvil_actions::findings::{
    ClosingFindingRouteAction, ClosingOwnerInboxKind, dispute_closing_finding_on_task_block,
    list_owner_closing_inbox, open_task_covers_finding, route_confirmed_findings,
};
#[cfg(unix)]
use anvil_actions::findings::{
    ClosingFindingWatchAction, ClosingVerificationConfig, apply_closing_owner_decision,
    poll_closing_findings_once_with_config,
};
use anvil_actions::plan::plan_approved;
use anvil_core::{
    ActorId, ApprovalAuthority, ClosingFindingRecordedData, ClosingFindingStatus,
    ClosingResultIdentity, ClosingReviewRecordedData, ClosingReviewStatus, EvidenceGatePolicy,
    PacketVariant, PrdId, PrdStatus, ProjectId, TaskId, TaskPriority, TaskStatus, Timestamp,
    format_closing_cherry_pick_instruction, parse_prd,
};
#[cfg(unix)]
use anvil_core::{
    CheckCompletedData, CheckOutcomeKind, CheckReuseInputs, ClaimId, ClosingFindingTestPhase,
    ClosingFindingTestRecordedData, ClosingOwnerDecisionKind, closing_review_repair_description,
};
#[cfg(unix)]
use anvil_store::ClaimTaskInput;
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

    let close = |task: &TaskId, secs| {
        close_tasks(
            &store,
            &[task.to_string()],
            "superseded",
            actor.clone(),
            now.checked_add_secs(secs).unwrap(),
            |raw| TaskId::new(raw),
        )
        .unwrap();
    };
    let findings = || {
        let mut rows = store.list_closing_findings(Some(&review_id)).unwrap();
        rows.sort_by(|a, b| a.finding_id.cmp(&b.finding_id));
        rows
    };
    let before = findings();
    close(&covering_open, 5);
    let routed = findings();
    let corrective = routed[0].linked_task_id.as_ref().unwrap();
    assert_ne!(corrective, &covering_open);
    assert_eq!(
        store.get_task(corrective).unwrap().priority,
        TaskPriority::Low
    );
    assert_eq!(routed[1], before[1]);
    close(corrective, 6);
    assert_eq!(findings()[0].status, ClosingFindingStatus::AwaitingOwner);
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

#[cfg(unix)]
fn git_cmd(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

#[cfg(unix)]
fn init_t004_git_repo(repo: &Path) -> String {
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::create_dir_all(repo.join("tests")).unwrap();
    git_cmd(repo, &["init", "-b", "main"]);
    git_cmd(repo, &["config", "user.email", "test@example.test"]);
    git_cmd(repo, &["config", "user.name", "Test User"]);
    fs::write(repo.join("src/app.py"), "FIXED = False\n").unwrap();
    fs::write(repo.join("tests/test_base.py"), "def test_ok(): pass\n").unwrap();
    git_cmd(repo, &["add", "."]);
    git_cmd(repo, &["commit", "-m", "initial buggy integrated commit"]);
    git_cmd(repo, &["rev-parse", "HEAD"])
}

#[cfg(unix)]
fn retain_reviewer_test_commit(
    repo: &Path,
    integrated_commit: &str,
    review_id: &str,
    finding_id: &str,
    test_rel_path: &str,
    test_body: &str,
) -> String {
    let prev_branch = git_cmd(repo, &["rev-parse", "--abbrev-ref", "HEAD"]);
    git_cmd(repo, &["checkout", "--detach", integrated_commit]);
    let full = repo.join(test_rel_path);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&full, test_body).unwrap();
    git_cmd(repo, &["add", test_rel_path]);
    git_cmd(repo, &["commit", "-m", "reviewer repro test"]);
    let test_oid = git_cmd(repo, &["rev-parse", "HEAD"]);
    let ref_name = format!("refs/anvil/closing/{review_id}/{finding_id}");
    git_cmd(repo, &["update-ref", &ref_name, &test_oid]);
    git_cmd(repo, &["checkout", &prev_branch]);
    ref_name
}

#[cfg(unix)]
fn write_pytest_stub(bin_dir: &Path) -> ClosingVerificationConfig {
    use std::os::unix::fs::PermissionsExt;
    fs::create_dir_all(bin_dir).unwrap();
    let script = bin_dir.join("pytest");
    // Stub inspects actual files in cwd:
    // - If tests/test_bug.py contains STRICT_ASSERT and src/app.py does NOT contain "FIXED = True",
    //   it fails with 1 failed and prints ORIGINAL_REPRO_FAILED.
    // - Otherwise it passes with 1 passed.
    let body = r#"#!/bin/sh
set -eu
if [ -f tests/test_bug.py ] && grep -q "STRICT_ASSERT" tests/test_bug.py; then
  if [ -f src/app.py ] && grep -q "FIXED = True" src/app.py; then
    echo "1 passed in 0.02s"
    exit 0
  else
    echo "FAILED tests/test_bug.py::test_repro - ORIGINAL_REPRO_FAILED"
    echo "1 failed in 0.02s"
    exit 1
  fi
fi
echo "1 passed in 0.01s"
exit 0
"#;
    fs::write(&script, body).unwrap();
    let mut perms = fs::metadata(&script).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script, perms).unwrap();

    let mut path_val = OsString::from(bin_dir.as_os_str());
    if let Some(existing) = std::env::var_os("PATH") {
        path_val.push(":");
        path_val.push(existing);
    }
    ClosingVerificationConfig {
        timeout_secs: 30,
        low_priority: false,
        path_override: Some(path_val),
    }
}

#[cfg(unix)]
fn setup_t004_repo_and_store(
    root: &Path,
) -> (
    std::path::PathBuf,
    Store,
    PrdId,
    String,
    String,
    ActorId,
    Timestamp,
) {
    let repo = root.join("repo");
    fs::create_dir_all(&repo).unwrap();
    let integrated_commit = init_t004_git_repo(&repo);

    let state_dir = root.join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let actor = ActorId::new("human:owner").unwrap();
    let now = Timestamp::now();
    let store = Store::init(
        &state_dir,
        ProjectId::new("closing-t004-test").unwrap(),
        "Closing T004 Test",
        actor.clone(),
        now,
        EvidenceGatePolicy::default(),
    )
    .unwrap();

    let prd_id = PrdId::new("PRD-closing-t004").unwrap();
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
            None,
            None,
            actor.clone(),
            now.checked_add_secs(2).unwrap(),
        )
        .unwrap();
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Approved,
            None,
            Some(&auth),
            actor.clone(),
            now.checked_add_secs(3).unwrap(),
        )
        .unwrap();
    let _ = plan_approved(
        &store,
        &prd_id,
        true,
        actor.clone(),
        now.checked_add_secs(4).unwrap(),
    )
    .unwrap();

    let mut task_commits = BTreeMap::new();
    task_commits.insert(
        TaskId::new("closing-t004:T001").unwrap(),
        integrated_commit.clone(),
    );
    let identity = ClosingResultIdentity {
        prd_id: prd_id.clone(),
        approved_revision: 1,
        task_commits: task_commits.clone(),
    };
    let result_key = identity.result_key().unwrap();
    let review_id = identity.review_id().unwrap();

    let _ = store
        .record_closing_review(
            ClosingReviewRecordedData {
                review_id: review_id.clone(),
                prd_id: prd_id.clone(),
                approved_revision: 1,
                result_key,
                task_commits,
                integrated_commit: integrated_commit.clone(),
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
        repo,
        store,
        prd_id,
        review_id,
        integrated_commit,
        actor,
        now.checked_add_secs(10).unwrap(),
    )
}

#[cfg(unix)]
fn complete_task_at_commit(
    store: &Store,
    repo: &Path,
    task_id: &TaskId,
    commit_sha: &str,
    tag: &str,
    actor: &ActorId,
    now: Timestamp,
) {
    let claim_id = ClaimId::new(format!("CLM-t004-{tag}")).unwrap();
    let _ = store
        .claim_task(ClaimTaskInput {
            claim_id: claim_id.clone(),
            task_id: task_id.clone(),
            holder: actor.clone(),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 7200,
            identity: Default::default(),
            now,
        })
        .unwrap();
    let task = store.get_task(task_id).unwrap();
    let tree_sha = git_cmd(repo, &["rev-parse", &format!("{commit_sha}^{{tree}}")]);
    let results: Vec<CheckCompletedData> = task
        .verification_contract
        .required_commands
        .iter()
        .enumerate()
        .map(|(idx, cmd)| {
            let reuse_inputs = CheckReuseInputs {
                tree: tree_sha.clone(),
                command: cmd.clone(),
                working_dir_rel: ".".to_owned(),
                os: "linux-x86_64".to_owned(),
                program_version: "pytest 8.0.0".to_owned(),
                setup_commands: Vec::new(),
                check_env: Default::default(),
            };
            let reuse_key = reuse_inputs.reuse_key().unwrap();
            CheckCompletedData {
                result_id: format!("RES-t004-{tag}-{idx}"),
                check_id: None,
                task_id: task_id.clone(),
                claim_id: Some(claim_id.clone()),
                commit_sha: Some(commit_sha.to_owned()),
                reuse_inputs,
                reuse_key,
                outcome: CheckOutcomeKind::Passed,
                exit_code: Some(0),
                attempt_count: 1,
                test_count: Some(1),
                output_extract: "1 passed".to_owned(),
                next_step: None,
                reused_from_result_id: None,
                duration_ms: 10,
                host_id: None,
                os: None,
                arch: None,
            }
        })
        .collect();
    let _ = store
        .commit_automatic_submit_pass(
            task_id,
            Some(&claim_id),
            results,
            actor.clone(),
            now.checked_add_secs(1).unwrap(),
        )
        .unwrap();
}

#[cfg(unix)]
#[test]
fn interrupted_routing_resumes_after_evidence_is_committed() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, store, prd_id, _, commit, actor, now) = setup_t004_repo_and_store(tmp.path());
    let mut tasks = BTreeMap::new();
    for (i, task) in store
        .list_tasks_for_prd(&prd_id)
        .unwrap()
        .into_iter()
        .enumerate()
    {
        complete_task_at_commit(
            &store,
            &repo,
            &task.task_id,
            &commit,
            &i.to_string(),
            &actor,
            now,
        );
        tasks.insert(
            task.task_id.clone(),
            store.get_task(&task.task_id).unwrap().revision,
        );
    }
    let due = anvil_actions::closing::record_manual_closing_due(
        &store,
        &repo,
        "refs/heads/main",
        &prd_id,
        &actor,
        now,
    )
    .unwrap();
    let review_id = due.review_id.clone();
    let due_before = due.clone();
    let complete = ClosingReviewRecordedData {
        review_id: review_id.clone(),
        prd_id: prd_id.clone(),
        approved_revision: due.approved_revision,
        result_key: due.result_key,
        task_commits: due.task_commits,
        integrated_commit: commit,
        status: ClosingReviewStatus::Completed,
        manual: due.manual,
        reason: None,
        requirement_results: vec![],
    };
    let finding = ClosingFindingRecordedData {
        review_id: review_id.clone(),
        finding_id: format!("{review_id}-F001"),
        prd_id: prd_id.clone(),
        title: "Missing row".to_owned(),
        user_impact: "The last row is missing.".to_owned(),
        test_command: "pytest tests/test_bug.py".to_owned(),
        requirement_id: None,
        high_impact: false,
        test_commit_ref: None,
        status: ClosingFindingStatus::Confirmed,
        status_reason: None,
        linked_task_id: None,
        disputed_reason: None,
    };
    let publish =
        |findings| store.complete_closing_review(complete.clone(), findings, actor.clone(), now);
    let run = |run_number| ClosingFindingTestRecordedData {
        review_id: review_id.clone(),
        finding_id: finding.finding_id.clone(),
        prd_id: prd_id.clone(),
        phase: ClosingFindingTestPhase::Confirmation,
        run_number,
        commit_sha: complete.integrated_commit.clone(),
        command: finding.test_command.clone(),
        outcome: CheckOutcomeKind::CheckFailed,
        exit_code: Some(1),
        test_count: Some(1),
        output_extract: "1 failed".to_owned(),
        duration_ms: 12,
    };
    // Invalid evidence must leave the original due review intact.
    let valid = || (finding.clone(), vec![run(1), run(2)]);
    assert!(publish(vec![valid(), valid()]).is_err());
    assert!(publish(vec![(finding.clone(), vec![])]).is_err());
    assert!(publish(vec![(finding.clone(), vec![run(1)])]).is_err());
    for invalid in [
        run(1),
        ClosingFindingTestRecordedData {
            outcome: CheckOutcomeKind::Passed,
            ..run(2)
        },
        ClosingFindingTestRecordedData {
            exit_code: Some(0),
            ..run(2)
        },
        ClosingFindingTestRecordedData {
            exit_code: None,
            ..run(2)
        },
        ClosingFindingTestRecordedData {
            test_count: None,
            ..run(2)
        },
        ClosingFindingTestRecordedData {
            test_count: Some(0),
            ..run(2)
        },
        ClosingFindingTestRecordedData {
            command: "pytest other.py".into(),
            ..run(2)
        },
        ClosingFindingTestRecordedData {
            commit_sha: "a".repeat(40),
            ..run(2)
        },
    ] {
        assert!(publish(vec![(finding.clone(), vec![run(1), invalid])]).is_err());
    }
    assert_eq!(
        store.current_closing_review(&prd_id).unwrap().unwrap(),
        due_before
    );
    assert!(
        store
            .list_closing_findings(Some(&review_id))
            .unwrap()
            .is_empty()
    );
    let evidence = || {
        store
            .list_closing_finding_tests(Some(&review_id), None)
            .unwrap()
    };
    assert!(evidence().is_empty());
    assert!(publish(vec![valid()]).unwrap());
    assert!(!publish(vec![valid()]).unwrap());
    assert_eq!(evidence().len(), 2);

    // The supervisor stopped after verification, before it created the repair task.
    let queue = store.state_dir().join("check-runner");
    fs::create_dir_all(&queue).unwrap();
    let selected = serde_json::json!({(prd_id.as_str()): {
        "revision":1, "tasks":tasks, "review_id":review_id, "selected_at":now
    }});
    for _ in 0..2 {
        fs::write(queue.join("closing-selected.json"), selected.to_string()).unwrap();
        fs::write(
            queue.join("closing-waiter.state"),
            format!("version=1\nrunning=true\npid={}\n", std::process::id()),
        )
        .unwrap();
        anvil_actions::closing::run_selected_worker(store.state_dir(), &repo).unwrap();
        let findings = store.list_closing_findings(Some(&review_id)).unwrap();
        assert_eq!(findings[0].status, ClosingFindingStatus::Linked);
        assert_eq!(store.list_tasks().unwrap().len(), tasks.len() + 1);
        assert!(
            store
                .list_closing_review_attempts(Some(&review_id))
                .unwrap()
                .is_empty()
        );
    }
}

/// T004 AC1:
/// When linked work is withdrawn, blocked, or lands without fixing the issue, Anvil creates one
/// small task. When the linked fix lands and passes the original test, Anvil records resolution.
#[cfg(unix)]
#[test]
fn t004_ac1_linked_work_withdrawn_blocked_unfixed_creates_small_task_and_fixed_landing_resolves() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, store, prd_id, review_id, integrated_commit, actor, now) =
        setup_t004_repo_and_store(tmp.path());
    let cfg = write_pytest_stub(&tmp.path().join("bin"));

    // Create 4 distinct open small tasks to link against 4 findings.
    let mut open_tasks = Vec::new();
    for (idx, title) in [
        "Withdrawn open task",
        "Blocked open task",
        "Unfixed landing open task",
        "Fixed landing open task",
    ]
    .iter()
    .enumerate()
    {
        let added = add(
            &store,
            AddRequest {
                title: (*title).to_owned(),
                check: "pytest tests/test_bug.py".to_owned(),
                files: vec![format!("src/f{idx}.py")],
                actor: actor.clone(),
                now: now.checked_add_secs(idx as i64).unwrap(),
                claim: None,
            },
        )
        .unwrap();
        open_tasks.push(added.task_id);
    }

    // Retain reviewer's strict repro test for all 4 findings.
    for (idx, linked_tid) in open_tasks.iter().enumerate() {
        let fid = format!("{review_id}-F00{}", idx + 1);
        let test_ref = retain_reviewer_test_commit(
            &repo,
            &integrated_commit,
            &review_id,
            &fid,
            "tests/test_bug.py",
            "STRICT_ASSERT = True\ndef test_repro(): assert False\n",
        );
        let _ = store
            .record_closing_finding(
                ClosingFindingRecordedData {
                    finding_id: fid,
                    review_id: review_id.clone(),
                    prd_id: prd_id.clone(),
                    title: format!("Linked bug #{idx}"),
                    user_impact: "User sees incorrect output".to_owned(),
                    test_command: "pytest tests/test_bug.py".to_owned(),
                    requirement_id: None,
                    high_impact: false,
                    test_commit_ref: Some(test_ref),
                    status: ClosingFindingStatus::Linked,
                    status_reason: Some("linked to open task".to_owned()),
                    linked_task_id: Some(linked_tid.clone()),
                    disputed_reason: None,
                },
                actor.clone(),
                now.checked_add_secs(10 + idx as i64).unwrap(),
            )
            .unwrap();
    }

    // Branch 1: Withdraw open_tasks[0].
    let _ = store
        .transition_task(
            &open_tasks[0],
            TaskStatus::Withdrawn,
            Some("no longer planned".to_owned()),
            actor.clone(),
            now.checked_add_secs(20).unwrap(),
        )
        .unwrap();

    // Branch 2: Block open_tasks[1].
    let _ = store
        .transition_task(
            &open_tasks[1],
            TaskStatus::Blocked,
            Some("blocked upstream".to_owned()),
            actor.clone(),
            now.checked_add_secs(21).unwrap(),
        )
        .unwrap();

    // Branch 3: Land open_tasks[2] on main WITHOUT fixing src/app.py.
    fs::write(repo.join("src/f2.py"), "# unrelated edit\n").unwrap();
    git_cmd(&repo, &["add", "src/f2.py"]);
    git_cmd(&repo, &["commit", "-m", "land unfixed task"]);
    let unfixed_commit = git_cmd(&repo, &["rev-parse", "HEAD"]);
    complete_task_at_commit(
        &store,
        &repo,
        &open_tasks[2],
        &unfixed_commit,
        "ac1-unfixed",
        &actor,
        now.checked_add_secs(22).unwrap(),
    );

    // Branch 4: Land open_tasks[3] on main WITH the real fix (FIXED = True).
    fs::write(repo.join("src/app.py"), "FIXED = True\n").unwrap();
    git_cmd(&repo, &["add", "src/app.py"]);
    git_cmd(&repo, &["commit", "-m", "land real fix"]);
    let fixed_commit = git_cmd(&repo, &["rev-parse", "HEAD"]);
    complete_task_at_commit(
        &store,
        &repo,
        &open_tasks[3],
        &fixed_commit,
        "ac1-fixed",
        &actor,
        now.checked_add_secs(30).unwrap(),
    );

    let stale_replay_dir = store
        .state_dir()
        .join("closing-review/runs")
        .join(format!(".verify-{review_id}"));
    fs::create_dir_all(&stale_replay_dir).unwrap();
    fs::write(stale_replay_dir.join("stale.txt"), "stale replay\n").unwrap();

    let report = poll_closing_findings_once_with_config(
        &store,
        &repo,
        "main",
        &cfg,
        &actor,
        now.checked_add_secs(40).unwrap(),
    )
    .unwrap();

    assert!(!stale_replay_dir.exists());

    assert_eq!(report.created_tasks.len(), 3);
    assert_eq!(report.resolved_count, 1);
    assert_eq!(report.waiting_count, 3);

    // F001 & F002: withdrawn & blocked -> ReplacedUnavailableLinkedTask with new Low closing task.
    assert!(report.actions.iter().any(|a| matches!(
        a,
        ClosingFindingWatchAction::ReplacedUnavailableLinkedTask { finding_id, previous_task_id, reused_existing: false, .. }
            if finding_id == &format!("{review_id}-F001") && previous_task_id == &open_tasks[0]
    )));
    assert!(report.actions.iter().any(|a| matches!(
        a,
        ClosingFindingWatchAction::ReplacedUnavailableLinkedTask { finding_id, previous_task_id, reused_existing: false, .. }
            if finding_id == &format!("{review_id}-F002") && previous_task_id == &open_tasks[1]
    )));
    // F003: landed without fixing -> CreatedTaskAfterFailedLinkedFix + recorded failed Verification run.
    assert!(report.actions.iter().any(|a| matches!(
        a,
        ClosingFindingWatchAction::CreatedTaskAfterFailedLinkedFix { finding_id, landed_commit, reused_existing: false, .. }
            if finding_id == &format!("{review_id}-F003") && landed_commit == &unfixed_commit
    )));
    let f3_tests = store
        .list_closing_finding_tests(Some(&review_id), Some(&format!("{review_id}-F003")))
        .unwrap();
    assert_eq!(f3_tests.len(), 1);
    assert_eq!(f3_tests[0].phase, ClosingFindingTestPhase::Verification);
    assert_eq!(f3_tests[0].outcome, CheckOutcomeKind::CheckFailed);

    // F004: landed with real fix -> ResolvedOnLandedCommit + recorded passing Verification run.
    assert!(report.actions.iter().any(|a| matches!(
        a,
        ClosingFindingWatchAction::ResolvedOnLandedCommit { finding_id, landed_commit, .. }
            if finding_id == &format!("{review_id}-F004") && landed_commit == &fixed_commit
    )));
    let findings = store.list_closing_findings(Some(&review_id)).unwrap();
    let f4 = findings
        .iter()
        .find(|f| f.finding_id == format!("{review_id}-F004"))
        .unwrap();
    assert_eq!(f4.status, ClosingFindingStatus::Resolved);
    for tid in &report.created_tasks {
        let t = store.get_task(tid).unwrap();
        assert_eq!(t.priority, TaskPriority::Low);
        assert!(t.closing_review);
        assert!(!t.unplanned);
    }
}

/// T004 AC2:
/// When a corrective task weakens the test and lands, the finding remains open and the task
/// returns to `ready` with the original failing output; when fixed properly and landed later,
/// prior results are preserved and the finding resolves.
#[cfg(unix)]
#[test]
fn t004_ac2_corrective_task_weakening_test_reopens_to_ready_with_original_output_and_preserves_prior_results()
 {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, store, prd_id, review_id, integrated_commit, actor, now) =
        setup_t004_repo_and_store(tmp.path());
    let cfg = write_pytest_stub(&tmp.path().join("bin"));

    let fid = format!("{review_id}-F001");
    let test_ref = retain_reviewer_test_commit(
        &repo,
        &integrated_commit,
        &review_id,
        &fid,
        "tests/test_bug.py",
        "STRICT_ASSERT = True\ndef test_repro(): assert False\n",
    );
    let _ = store
        .record_closing_finding(
            ClosingFindingRecordedData {
                finding_id: fid.clone(),
                review_id: review_id.clone(),
                prd_id: prd_id.clone(),
                title: "Tampered token accepted".to_owned(),
                user_impact: "Broken R001 requirement".to_owned(),
                test_command: "pytest tests/test_bug.py".to_owned(),
                requirement_id: Some("R001".to_owned()),
                high_impact: true,
                test_commit_ref: Some(test_ref),
                status: ClosingFindingStatus::Confirmed,
                status_reason: Some("confirmed twice".to_owned()),
                linked_task_id: None,
                disputed_reason: None,
            },
            actor.clone(),
            now,
        )
        .unwrap();
    // Record an initial confirmation test run to prove all prior runs survive retries.
    let _ = store
        .record_closing_finding_test(
            ClosingFindingTestRecordedData {
                review_id: review_id.clone(),
                finding_id: fid.clone(),
                prd_id: prd_id.clone(),
                phase: ClosingFindingTestPhase::Confirmation,
                run_number: 1,
                commit_sha: integrated_commit.clone(),
                command: "pytest tests/test_bug.py".to_owned(),
                outcome: CheckOutcomeKind::CheckFailed,
                exit_code: Some(1),
                test_count: Some(1),
                output_extract: "initial confirmation fail".to_owned(),
                duration_ms: 12,
            },
            actor.clone(),
            now.checked_add_secs(1).unwrap(),
        )
        .unwrap();

    let routed =
        route_confirmed_findings(&store, &review_id, &actor, now.checked_add_secs(2).unwrap())
            .unwrap();
    assert_eq!(routed.created_tasks.len(), 1);
    let corrective_id = routed.created_tasks[0].clone();

    // Attempt 1: Corrective task weakens tests/test_bug.py (removes STRICT_ASSERT) without fixing
    // src/app.py, marks Done, and lands on main.
    fs::write(
        repo.join("tests/test_bug.py"),
        "def test_repro(): assert True\n",
    )
    .unwrap();
    git_cmd(&repo, &["add", "tests/test_bug.py"]);
    git_cmd(&repo, &["commit", "-m", "weakened test without fixing bug"]);
    let weakened_commit = git_cmd(&repo, &["rev-parse", "HEAD"]);
    complete_task_at_commit(
        &store,
        &repo,
        &corrective_id,
        &weakened_commit,
        "ac2-weakened",
        &actor,
        now.checked_add_secs(5).unwrap(),
    );

    let first_watch = poll_closing_findings_once_with_config(
        &store,
        &repo,
        "main",
        &cfg,
        &actor,
        now.checked_add_secs(10).unwrap(),
    )
    .unwrap();
    assert_eq!(first_watch.reopened_tasks, vec![corrective_id.clone()]);
    assert_eq!(first_watch.resolved_count, 0);
    assert!(matches!(
        first_watch.actions.as_slice(),
        [ClosingFindingWatchAction::ReopenedCorrectiveTask { task_id, landed_commit, .. }]
            if task_id == &corrective_id && landed_commit == &weakened_commit
    ));

    // Corrective task is back in Ready with the original failing output visible, and finding stays open.
    let reopened = store.get_task(&corrective_id).unwrap();
    assert_eq!(reopened.status, TaskStatus::Ready);
    let f_after_weak = store
        .list_closing_findings(Some(&review_id))
        .unwrap()
        .into_iter()
        .find(|f| f.finding_id == fid)
        .unwrap();
    assert_eq!(f_after_weak.status, ClosingFindingStatus::Linked);
    let tests_after_first = store
        .list_closing_finding_tests(Some(&review_id), Some(&fid))
        .unwrap();
    assert_eq!(tests_after_first.len(), 2);
    assert_eq!(
        tests_after_first[1].phase,
        ClosingFindingTestPhase::Verification
    );
    assert_eq!(tests_after_first[1].run_number, 1);
    assert_eq!(tests_after_first[1].outcome, CheckOutcomeKind::CheckFailed);
    assert!(
        tests_after_first[1]
            .output_extract
            .contains("ORIGINAL_REPRO_FAILED")
    );

    // Attempt 2: Agent fixes src/app.py for real, completes Done, and lands on main.
    fs::write(repo.join("src/app.py"), "FIXED = True\n").unwrap();
    git_cmd(&repo, &["add", "src/app.py"]);
    git_cmd(&repo, &["commit", "-m", "real fix for auth token bug"]);
    let real_fix_commit = git_cmd(&repo, &["rev-parse", "HEAD"]);
    complete_task_at_commit(
        &store,
        &repo,
        &corrective_id,
        &real_fix_commit,
        "ac2-fixed",
        &actor,
        now.checked_add_secs(20).unwrap(),
    );

    let second_watch = poll_closing_findings_once_with_config(
        &store,
        &repo,
        "main",
        &cfg,
        &actor,
        now.checked_add_secs(30).unwrap(),
    )
    .unwrap();
    assert_eq!(second_watch.resolved_count, 1);
    assert_eq!(second_watch.waiting_count, 0);

    let f_resolved = store
        .list_closing_findings(Some(&review_id))
        .unwrap()
        .into_iter()
        .find(|f| f.finding_id == fid)
        .unwrap();
    assert_eq!(f_resolved.status, ClosingFindingStatus::Resolved);

    // All 3 test runs (1 confirmation + 2 verification retries) are preserved!
    let all_tests = store
        .list_closing_finding_tests(Some(&review_id), Some(&fid))
        .unwrap();
    assert_eq!(all_tests.len(), 3);
    assert_eq!(all_tests[0].phase, ClosingFindingTestPhase::Confirmation);
    assert_eq!(all_tests[1].phase, ClosingFindingTestPhase::Verification);
    assert_eq!(all_tests[1].run_number, 1);
    assert_eq!(all_tests[1].outcome, CheckOutcomeKind::CheckFailed);
    assert_eq!(all_tests[2].phase, ClosingFindingTestPhase::Verification);
    assert_eq!(all_tests[2].run_number, 2);
    assert_eq!(all_tests[2].outcome, CheckOutcomeKind::Passed);
}

/// T004 AC3:
/// When a later test passes without a landed correction or owner decision, Anvil reports the
/// finding as open. Also verifies background waiter wiring (`has_pending_closing_work`,
/// `poll_closing_once`) and `apply_closing_owner_decision` (`R011`, `R014`).
#[cfg(unix)]
#[test]
fn t004_ac3_unlanded_pass_stays_open_and_owner_decision_resolves_or_refuses_stale() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, store, prd_id, review_id, integrated_commit, actor, now) =
        setup_t004_repo_and_store(tmp.path());
    let cfg = write_pytest_stub(&tmp.path().join("bin"));

    let fid_unlanded = format!("{review_id}-F001");
    let test_ref = retain_reviewer_test_commit(
        &repo,
        &integrated_commit,
        &review_id,
        &fid_unlanded,
        "tests/test_bug.py",
        "STRICT_ASSERT = True\ndef test_repro(): assert False\n",
    );
    let _ = store
        .record_closing_finding(
            ClosingFindingRecordedData {
                finding_id: fid_unlanded.clone(),
                review_id: review_id.clone(),
                prd_id: prd_id.clone(),
                title: "Unlanded fix finding".to_owned(),
                user_impact: "Broken R001".to_owned(),
                test_command: "pytest tests/test_bug.py".to_owned(),
                requirement_id: Some("R001".to_owned()),
                high_impact: true,
                test_commit_ref: Some(test_ref),
                status: ClosingFindingStatus::Confirmed,
                status_reason: None,
                linked_task_id: None,
                disputed_reason: None,
            },
            actor.clone(),
            now,
        )
        .unwrap();
    let routed =
        route_confirmed_findings(&store, &review_id, &actor, now.checked_add_secs(1).unwrap())
            .unwrap();
    let corrective_id = routed.created_tasks[0].clone();

    // Fix the bug ONLY on an unmerged branch (NOT landed on `main`) and mark task Done.
    git_cmd(&repo, &["checkout", "-b", "unmerged-fix"]);
    fs::write(repo.join("src/app.py"), "FIXED = True\n").unwrap();
    git_cmd(&repo, &["add", "src/app.py"]);
    git_cmd(&repo, &["commit", "-m", "unmerged fix"]);
    let unmerged_commit = git_cmd(&repo, &["rev-parse", "HEAD"]);
    git_cmd(&repo, &["checkout", "main"]);

    complete_task_at_commit(
        &store,
        &repo,
        &corrective_id,
        &unmerged_commit,
        "ac3-unmerged",
        &actor,
        now.checked_add_secs(2).unwrap(),
    );

    // Even if a passing Verification test run was recorded for the unmerged commit, the finding
    // MUST stay open because no fix has landed on `main` and no owner decision was made!
    let _ = store
        .record_closing_finding_test(
            ClosingFindingTestRecordedData {
                review_id: review_id.clone(),
                finding_id: fid_unlanded.clone(),
                prd_id: prd_id.clone(),
                phase: ClosingFindingTestPhase::Verification,
                run_number: 1,
                commit_sha: unmerged_commit,
                command: "pytest tests/test_bug.py".to_owned(),
                outcome: CheckOutcomeKind::Passed,
                exit_code: Some(0),
                test_count: Some(1),
                output_extract: "1 passed on unmerged branch".to_owned(),
                duration_ms: 10,
            },
            actor.clone(),
            now.checked_add_secs(6).unwrap(),
        )
        .unwrap();

    assert!(has_pending_closing_work(&store, &repo, "main").unwrap());
    let watch = poll_closing_findings_once_with_config(
        &store,
        &repo,
        "main",
        &cfg,
        &actor,
        now.checked_add_secs(7).unwrap(),
    )
    .unwrap();
    assert_eq!(watch.resolved_count, 0);
    assert_eq!(watch.waiting_count, 1);
    assert!(matches!(
        watch.actions.as_slice(),
        [ClosingFindingWatchAction::WaitingForTask { finding_id, .. }] if finding_id == &fid_unlanded
    ));

    // Existing background runner `poll_closing_once` also keeps `should_continue == true` while
    // watching the unlanded corrective task.
    let poll_report = poll_closing_once(
        &store,
        &repo,
        &ClosingWaiterConfig {
            remote: None,
            ..ClosingWaiterConfig::default()
        },
        &actor,
        now.checked_add_secs(8).unwrap(),
        false,
    )
    .unwrap();
    assert!(poll_report.should_continue);
    assert_eq!(poll_report.finding_watch.waiting_count, 1);

    let still_open = store
        .list_closing_findings(Some(&review_id))
        .unwrap()
        .into_iter()
        .find(|f| f.finding_id == fid_unlanded)
        .unwrap();
    assert_eq!(still_open.status, ClosingFindingStatus::Linked);

    // Owner decision (`LeaveIt` + refusal of stale second decision) (`R011`, `R014`).
    let fid_owner = format!("{review_id}-F002");
    let _ = store
        .record_closing_finding(
            ClosingFindingRecordedData {
                finding_id: fid_owner.clone(),
                review_id: review_id.clone(),
                prd_id: prd_id.clone(),
                title: "High-impact out-of-plan issue".to_owned(),
                user_impact: "Could drop cached preferences".to_owned(),
                test_command: "pytest tests/test_bug.py".to_owned(),
                requirement_id: None,
                high_impact: true,
                test_commit_ref: None,
                status: ClosingFindingStatus::AwaitingOwner,
                status_reason: Some("high-impact out-of-plan".to_owned()),
                linked_task_id: None,
                disputed_reason: None,
            },
            actor.clone(),
            now.checked_add_secs(9).unwrap(),
        )
        .unwrap();
    let decided = apply_closing_owner_decision(
        &store,
        &review_id,
        &fid_owner,
        ClosingOwnerDecisionKind::LeaveIt,
        "Accepted risk for v0.6; tracked separately",
        &actor,
        now.checked_add_secs(10).unwrap(),
    )
    .unwrap();
    assert_eq!(decided.status, ClosingFindingStatus::LeftByOwner);
    // Answering an already-decided finding is refused (`R011`).
    let stale_err = apply_closing_owner_decision(
        &store,
        &review_id,
        &fid_owner,
        ClosingOwnerDecisionKind::FixIt,
        "Too late",
        &actor,
        now.checked_add_secs(11).unwrap(),
    )
    .expect_err("answering an already-decided finding must be refused");
    assert_eq!(stale_err.kind, anvil_actions::RefusalKind::InvalidInput);
}

/// T004 AC4:
/// When the runner restarts between task creation and linking, replay displays one task with no
/// duplicate and retains all earlier evidence (test runs, decisions, and task links).
#[cfg(unix)]
#[test]
fn t004_ac4_restart_between_task_creation_and_linking_preserves_single_task_and_all_evidence_across_replay()
 {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, store, prd_id, review_id, integrated_commit, actor, now) =
        setup_t004_repo_and_store(tmp.path());
    let cfg = write_pytest_stub(&tmp.path().join("bin"));

    let linked_open = add(
        &store,
        AddRequest {
            title: "Open task that gets withdrawn".to_owned(),
            check: "pytest tests/test_bug.py".to_owned(),
            files: vec!["src/open.py".to_owned()],
            actor: actor.clone(),
            now,
            claim: None,
        },
    )
    .unwrap()
    .task_id;
    let _ = store
        .transition_task(
            &linked_open,
            TaskStatus::Withdrawn,
            Some("withdrawn".to_owned()),
            actor.clone(),
            now.checked_add_secs(1).unwrap(),
        )
        .unwrap();

    let fid = format!("{review_id}-F001");
    let _ = store
        .record_closing_finding(
            ClosingFindingRecordedData {
                finding_id: fid.clone(),
                review_id: review_id.clone(),
                prd_id: prd_id.clone(),
                title: "Crash-recovery finding".to_owned(),
                user_impact: "User sees stale count".to_owned(),
                test_command: "pytest tests/test_bug.py".to_owned(),
                requirement_id: None,
                high_impact: false,
                test_commit_ref: None,
                status: ClosingFindingStatus::Linked,
                status_reason: Some("linked to open task".to_owned()),
                linked_task_id: Some(linked_open),
                disputed_reason: None,
            },
            actor.clone(),
            now.checked_add_secs(2).unwrap(),
        )
        .unwrap();
    let _ = store
        .record_closing_finding_test(
            ClosingFindingTestRecordedData {
                review_id: review_id.clone(),
                finding_id: fid.clone(),
                prd_id: prd_id.clone(),
                phase: ClosingFindingTestPhase::Confirmation,
                run_number: 1,
                commit_sha: integrated_commit,
                command: "pytest tests/test_bug.py".to_owned(),
                outcome: CheckOutcomeKind::CheckFailed,
                exit_code: Some(1),
                test_count: Some(1),
                output_extract: "earlier evidence preserved".to_owned(),
                duration_ms: 15,
            },
            actor.clone(),
            now.checked_add_secs(3).unwrap(),
        )
        .unwrap();

    // Simulate a crash right after creating the corrective task, BEFORE re-linking the finding.
    let precreated_task_id = anvil_actions::add::add_closing_task(
        &store,
        anvil_actions::add::ClosingTaskRequest {
            prd_id: prd_id.clone(),
            title: "Crash-recovery finding".to_owned(),
            description: closing_review_repair_description(
                &review_id,
                &fid,
                "User sees stale count",
                None,
            ),
            priority: TaskPriority::Low,
            checks: vec!["pytest tests/test_bug.py".to_owned()],
            files: Vec::new(),
            actor: actor.clone(),
            now: now.checked_add_secs(4).unwrap(),
        },
    )
    .unwrap()
    .task_id;

    // Runner restarts and polls: must reuse `precreated_task_id` with ZERO duplicate task created.
    let report = poll_closing_findings_once_with_config(
        &store,
        &repo,
        "main",
        &cfg,
        &actor,
        now.checked_add_secs(5).unwrap(),
    )
    .unwrap();
    assert!(
        report.created_tasks.is_empty(),
        "restart between creation and linking must reuse the existing corrective task"
    );
    assert!(matches!(
        report.actions.as_slice(),
        [ClosingFindingWatchAction::ReplacedUnavailableLinkedTask { task_id, reused_existing: true, .. }]
            if task_id == &precreated_task_id
    ));

    // Replay from empty SQLite: exact single corrective task, exact link, and all earlier evidence.
    let (replayed, _) = Store::replay_from_empty(store.state_dir()).unwrap();
    let closing_tasks: Vec<_> = replayed
        .list_tasks()
        .unwrap()
        .into_iter()
        .filter(|t| t.closing_review)
        .collect();
    assert_eq!(closing_tasks.len(), 1);
    assert_eq!(closing_tasks[0].task_id, precreated_task_id);

    let replayed_finding = replayed
        .list_closing_findings(Some(&review_id))
        .unwrap()
        .into_iter()
        .find(|f| f.finding_id == fid)
        .unwrap();
    assert_eq!(replayed_finding.linked_task_id, Some(precreated_task_id));

    let replayed_tests = replayed
        .list_closing_finding_tests(Some(&review_id), Some(&fid))
        .unwrap();
    assert_eq!(replayed_tests.len(), 1);
    assert_eq!(
        replayed_tests[0].output_extract,
        "earlier evidence preserved"
    );
}

/// T004 R1 regressions (F001, F002, F003, F005, F006, F010):
/// - `FixIt` with a 2048-byte reason succeeds atomically (creating a `High` task and reopening a
///   blocked disputed task while clearing `disputed_reason`).
/// - Manual `apply_landed` on a squash-merged commit falls back to `main_oid` and resolves.
/// - `TaskStatus::Closed` linked task creates a `Low` corrective task.
/// - A pruned reviewer test ref on one finding yields `VerificationError` without blocking
///   verification of subsequent findings.
#[cfg(unix)]
#[test]
fn t004_r1_regressions_fix_it_2048_manual_squash_closed_and_error_isolation() {
    let tmp = tempfile::tempdir().unwrap();
    let (repo, store, prd_id, review_id, integrated_commit, actor, now) =
        setup_t004_repo_and_store(tmp.path());
    let cfg = write_pytest_stub(&tmp.path().join("bin"));

    // 1. F002 + F010: FixIt with a 2048-byte reason creates a High corrective task atomically.
    let fid_high = format!("{review_id}-F101");
    let _ = store
        .record_closing_finding(
            ClosingFindingRecordedData {
                finding_id: fid_high.clone(),
                review_id: review_id.clone(),
                prd_id: prd_id.clone(),
                title: "High-impact cache corruption".to_owned(),
                user_impact: "May lose uncommitted user edits".to_owned(),
                test_command: "pytest tests/test_bug.py".to_owned(),
                requirement_id: None,
                high_impact: true,
                test_commit_ref: None,
                status: ClosingFindingStatus::AwaitingOwner,
                status_reason: Some("high-impact out-of-plan".to_owned()),
                linked_task_id: None,
                disputed_reason: None,
            },
            actor.clone(),
            now,
        )
        .unwrap();
    let max_reason = "x".repeat(2048);
    let fix_high = apply_closing_owner_decision(
        &store,
        &review_id,
        &fid_high,
        ClosingOwnerDecisionKind::FixIt,
        &max_reason,
        &actor,
        now.checked_add_secs(1).unwrap(),
    )
    .unwrap();
    assert_eq!(fix_high.status, ClosingFindingStatus::Linked);
    let high_tid = fix_high.task_id.expect("FixIt must create corrective task");
    let high_task = store.get_task(&high_tid).unwrap();
    assert_eq!(high_task.priority, TaskPriority::High);
    assert!(high_task.closing_review);

    // 2. F002 + F010: Disputed blocked corrective task -> FixIt reopens it and clears disputed_reason.
    let _ = store
        .transition_task(
            &high_tid,
            TaskStatus::Blocked,
            Some("agent disputes requirement".to_owned()),
            actor.clone(),
            now.checked_add_secs(2).unwrap(),
        )
        .unwrap();
    let disputed = dispute_closing_finding_on_task_block(
        &store,
        &high_tid,
        "agent disputes test",
        &actor,
        now.checked_add_secs(3).unwrap(),
    )
    .unwrap();
    assert_eq!(disputed, vec![fid_high.clone()]);
    let fix_reopen = apply_closing_owner_decision(
        &store,
        &review_id,
        &fid_high,
        ClosingOwnerDecisionKind::FixIt,
        &max_reason,
        &actor,
        now.checked_add_secs(4).unwrap(),
    )
    .unwrap();
    assert_eq!(fix_reopen.task_id, Some(high_tid.clone()));
    assert_eq!(store.get_task(&high_tid).unwrap().status, TaskStatus::Ready);
    let f_after_reopen = store
        .list_closing_findings(Some(&review_id))
        .unwrap()
        .into_iter()
        .find(|f| f.finding_id == fid_high)
        .unwrap();
    assert_eq!(f_after_reopen.status, ClosingFindingStatus::Linked);
    assert_eq!(
        f_after_reopen.disputed_reason, None,
        "FixIt must clear disputed_reason atomically in projection"
    );

    // 3. F005: TaskStatus::Closed linked open task creates a Low corrective task.
    let closed_open = add(
        &store,
        AddRequest {
            title: "Closed linked open task".to_owned(),
            check: "pytest tests/test_bug.py".to_owned(),
            files: vec!["src/closed.py".to_owned()],
            actor: actor.clone(),
            now: now.checked_add_secs(5).unwrap(),
            claim: None,
        },
    )
    .unwrap()
    .task_id;
    let _ = store
        .transition_task(
            &closed_open,
            TaskStatus::Closed,
            Some("closed out".to_owned()),
            actor.clone(),
            now.checked_add_secs(6).unwrap(),
        )
        .unwrap();
    let fid_closed = format!("{review_id}-F102");
    let _ = store
        .record_closing_finding(
            ClosingFindingRecordedData {
                finding_id: fid_closed.clone(),
                review_id: review_id.clone(),
                prd_id: prd_id.clone(),
                title: "Closed-link finding".to_owned(),
                user_impact: "Still reproduces".to_owned(),
                test_command: "pytest tests/test_bug.py".to_owned(),
                requirement_id: None,
                high_impact: false,
                test_commit_ref: None,
                status: ClosingFindingStatus::Linked,
                status_reason: None,
                linked_task_id: Some(closed_open.clone()),
                disputed_reason: None,
            },
            actor.clone(),
            now.checked_add_secs(7).unwrap(),
        )
        .unwrap();

    // 4. F006: Pruned reviewer test ref on F103 must NOT block F104 (squash-merged manual landing).
    // Land real fix on main via a squashed commit distinct from the branch commit.
    git_cmd(&repo, &["checkout", "-b", "squash-branch"]);
    fs::write(repo.join("src/app.py"), "FIXED = True\n").unwrap();
    git_cmd(&repo, &["add", "src/app.py"]);
    git_cmd(&repo, &["commit", "-m", "branch commit before squash"]);
    let pre_squash_oid = git_cmd(&repo, &["rev-parse", "HEAD"]);
    git_cmd(&repo, &["checkout", "main"]);
    fs::write(repo.join("src/app.py"), "FIXED = True\n# squashed\n").unwrap();
    git_cmd(&repo, &["add", "src/app.py"]);
    git_cmd(&repo, &["commit", "-m", "squash-merged fix on main"]);

    let fid_pruned = format!("{review_id}-F103");
    let pruned_task = add(
        &store,
        AddRequest {
            title: "Task with pruned ref".to_owned(),
            check: "pytest tests/test_bug.py".to_owned(),
            files: vec!["src/pruned.py".to_owned()],
            actor: actor.clone(),
            now: now.checked_add_secs(8).unwrap(),
            claim: None,
        },
    )
    .unwrap()
    .task_id;
    let main_oid = git_cmd(&repo, &["rev-parse", "main"]);
    complete_task_at_commit(
        &store,
        &repo,
        &pruned_task,
        &main_oid,
        "r1-pruned",
        &actor,
        now.checked_add_secs(9).unwrap(),
    );
    let _ = store
        .record_closing_finding(
            ClosingFindingRecordedData {
                finding_id: fid_pruned.clone(),
                review_id: review_id.clone(),
                prd_id: prd_id.clone(),
                title: "Pruned ref finding".to_owned(),
                user_impact: "Missing ref".to_owned(),
                test_command: "pytest tests/test_bug.py".to_owned(),
                requirement_id: None,
                high_impact: false,
                test_commit_ref: Some(format!("refs/anvil/closing/{review_id}/{fid_pruned}")),
                status: ClosingFindingStatus::Linked,
                status_reason: None,
                linked_task_id: Some(pruned_task),
                disputed_reason: None,
            },
            actor.clone(),
            now.checked_add_secs(12).unwrap(),
        )
        .unwrap();

    // F001: Manual `apply --landed` with pre-squash branch OID resolves against `main_oid`.
    let fid_squash = format!("{review_id}-F104");
    let squash_ref = retain_reviewer_test_commit(
        &repo,
        &integrated_commit,
        &review_id,
        &fid_squash,
        "tests/test_bug.py",
        "STRICT_ASSERT = True\ndef test_repro(): assert False\n",
    );
    let squash_task = add(
        &store,
        AddRequest {
            title: "Squash-merged fix task".to_owned(),
            check: "pytest tests/test_bug.py".to_owned(),
            files: vec!["src/squash.py".to_owned()],
            actor: actor.clone(),
            now: now.checked_add_secs(13).unwrap(),
            claim: None,
        },
    )
    .unwrap()
    .task_id;
    complete_task_at_commit(
        &store,
        &repo,
        &squash_task,
        &pre_squash_oid,
        "r1-squash",
        &actor,
        now.checked_add_secs(14).unwrap(),
    );
    let _ = anvil_actions::apply::apply_landed(
        &store,
        &squash_task,
        None,
        Some("squash merged"),
        &actor,
        now.checked_add_secs(17).unwrap(),
    )
    .unwrap();
    let _ = store
        .record_closing_finding(
            ClosingFindingRecordedData {
                finding_id: fid_squash.clone(),
                review_id: review_id.clone(),
                prd_id: prd_id.clone(),
                title: "Squash-merged finding".to_owned(),
                user_impact: "Fixed via squash merge".to_owned(),
                test_command: "pytest tests/test_bug.py".to_owned(),
                requirement_id: None,
                high_impact: false,
                test_commit_ref: Some(squash_ref),
                status: ClosingFindingStatus::Linked,
                status_reason: None,
                linked_task_id: Some(squash_task),
                disputed_reason: None,
            },
            actor.clone(),
            now.checked_add_secs(18).unwrap(),
        )
        .unwrap();

    let watch = poll_closing_findings_once_with_config(
        &store,
        &repo,
        "main",
        &cfg,
        &actor,
        now.checked_add_secs(20).unwrap(),
    )
    .unwrap();
    assert!(watch.actions.iter().any(|a| matches!(
        a,
        ClosingFindingWatchAction::ReplacedUnavailableLinkedTask { finding_id, previous_task_id, .. }
            if finding_id == &fid_closed && previous_task_id == &closed_open
    )));
    assert!(watch.actions.iter().any(|a| matches!(
        a,
        ClosingFindingWatchAction::VerificationError { finding_id, .. } if finding_id == &fid_pruned
    )));
    assert!(watch.actions.iter().any(|a| matches!(
        a,
        ClosingFindingWatchAction::ResolvedOnLandedCommit { finding_id, landed_commit, .. }
            if finding_id == &fid_squash && landed_commit == &main_oid
    )));

    // R2-F002 + R3-F001: Pruned ref escalates to `AwaitingOwner` (`linked_task_id: None`) so a
    // second poll tick does NOT re-run, append a duplicate CouldNotRun event, or respawn a waiter.
    let pruned_finding = store
        .list_closing_findings(Some(&review_id))
        .unwrap()
        .into_iter()
        .find(|f| f.finding_id == fid_pruned)
        .unwrap();
    assert_eq!(pruned_finding.status, ClosingFindingStatus::AwaitingOwner);
    assert_eq!(pruned_finding.linked_task_id, None);
    let pruned_tests_before = store
        .list_closing_finding_tests(Some(&review_id), Some(&fid_pruned))
        .unwrap()
        .len();
    assert_eq!(pruned_tests_before, 1);
    let _second_watch = poll_closing_findings_once_with_config(
        &store,
        &repo,
        "main",
        &cfg,
        &actor,
        now.checked_add_secs(21).unwrap(),
    )
    .unwrap();
    let pruned_tests_after = store
        .list_closing_finding_tests(Some(&review_id), Some(&fid_pruned))
        .unwrap()
        .len();
    assert_eq!(
        pruned_tests_after, 1,
        "persistent VerificationError must not append unbounded CouldNotRun events"
    );

    // R2-F005: Manually closing a corrective task escalates the finding to AwaitingOwner instead
    // of spinning in WaitingForTask indefinitely.
    let _ = store
        .transition_task(
            &high_tid,
            TaskStatus::Closed,
            Some("operator closed corrective task".to_owned()),
            actor.clone(),
            now.checked_add_secs(22).unwrap(),
        )
        .unwrap();
    let _third_watch = poll_closing_findings_once_with_config(
        &store,
        &repo,
        "main",
        &cfg,
        &actor,
        now.checked_add_secs(23).unwrap(),
    )
    .unwrap();
    let escalated = store
        .list_closing_findings(Some(&review_id))
        .unwrap()
        .into_iter()
        .find(|f| f.finding_id == fid_high)
        .unwrap();
    assert_eq!(escalated.status, ClosingFindingStatus::AwaitingOwner);
    assert_eq!(escalated.linked_task_id, None);
}
