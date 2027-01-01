//! TDD tests for `v0.6-delivery-closing:T104` & `T004` — Create one correction or link per
//! confirmed fault and watch/verify linked work & corrective tasks (`R009`, `R010`, `R011`, `R014`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::fs;
#[cfg(unix)]
use std::path::Path;
use tempfile::TempDir;
#[cfg(unix)]
#[path = "support/repo.rs"]
mod repo;
#[cfg(unix)]
#[path = "support/task.rs"]
mod task;
#[cfg(unix)]
use repo::git;

use anvil_actions::add::{AddRequest, add};
use anvil_actions::apply::close_tasks;
use anvil_actions::claims::build_approved_work_packet;
#[cfg(unix)]
use anvil_actions::closing::{ClosingWaiterConfig, has_pending_closing_work, poll_closing_once};
use anvil_actions::findings::{
    ClosingFindingRouteAction, ClosingOwnerInboxKind, ClosingRoutingSummary,
    dispute_closing_finding_on_task_block, list_owner_closing_inbox, open_task_covers_finding,
    route_confirmed_findings,
};
#[cfg(unix)]
use anvil_actions::findings::{
    ClosingFindingWatchAction, ClosingFindingWatchReport, ClosingVerificationConfig,
    apply_closing_owner_decision, poll_closing_findings_once_with_config,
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
    CheckOutcomeKind, ClaimId, ClosingFindingTestPhase, ClosingFindingTestRecordedData,
    ClosingOwnerDecisionKind, closing_review_repair_description,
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

const REPRO: &str = "pytest tests/test_bug.py";

struct Review {
    store: Store,
    prd_id: PrdId,
    review_id: String,
    actor: ActorId,
    now: Timestamp,
    #[cfg(unix)]
    commit: String,
    _root: TempDir,
}

fn approve_revision(store: &Store, prd_id: &PrdId, source: &str, actor: &ActorId, now: Timestamp) {
    let parsed = parse_prd(source).unwrap();
    store
        .sync_prd_bytes(
            prd_id.clone(),
            source.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
            actor.clone(),
            now,
        )
        .unwrap();
    let authority = ApprovalAuthority::human_confirmed(actor.clone());
    for (offset, status, approval) in [
        (1, PrdStatus::Reviewed, None),
        (2, PrdStatus::Approved, Some(&authority)),
    ] {
        store
            .transition_prd(
                prd_id,
                status,
                None,
                approval,
                actor.clone(),
                now.checked_add_secs(offset).unwrap(),
            )
            .unwrap();
    }
}

impl Review {
    fn routing() -> Self {
        Self::completed(tempfile::tempdir().unwrap(), "closing-t104", "1".repeat(40))
    }

    fn completed(root: TempDir, slug: &str, commit: String) -> Self {
        let actor = ActorId::new("human:owner").unwrap();
        let now = Timestamp::now();
        let state = root.path().join("state");
        fs::create_dir_all(&state).unwrap();
        let store = Store::init(
            &state,
            ProjectId::new("closing-work-test").unwrap(),
            "Closing work test",
            actor.clone(),
            now,
            EvidenceGatePolicy::default(),
        )
        .unwrap();
        let prd_id = PrdId::new(format!("PRD-{slug}")).unwrap();
        approve_revision(
            &store,
            &prd_id,
            MULTI_FEATURE_PRD,
            &actor,
            now.checked_add_secs(1).unwrap(),
        );
        plan_approved(
            &store,
            &prd_id,
            true,
            actor.clone(),
            now.checked_add_secs(4).unwrap(),
        )
        .unwrap();
        let first_task = TaskId::new(format!("{slug}:T001")).unwrap();
        let identity = ClosingResultIdentity {
            prd_id: prd_id.clone(),
            approved_revision: 1,
            task_commits: BTreeMap::from([(first_task, commit.clone())]),
        };
        let review_id = identity.review_id().unwrap();
        store
            .record_closing_review(
                ClosingReviewRecordedData {
                    review_id: review_id.clone(),
                    prd_id: prd_id.clone(),
                    approved_revision: 1,
                    result_key: identity.result_key().unwrap(),
                    task_commits: identity.task_commits,
                    integrated_commit: commit.clone(),
                    status: ClosingReviewStatus::Completed,
                    manual: false,
                    reason: None,
                    requirement_results: vec![],
                },
                actor.clone(),
                now.checked_add_secs(5).unwrap(),
            )
            .unwrap();
        Self {
            store,
            prd_id,
            review_id,
            actor,
            now: now.checked_add_secs(10).unwrap(),
            #[cfg(unix)]
            commit,
            _root: root,
        }
    }

    fn at(&self, seconds: i64) -> Timestamp {
        self.now.checked_add_secs(seconds).unwrap()
    }

    fn add(&self, seconds: i64, title: &str, check: &str, file: &str) -> TaskId {
        add(
            &self.store,
            AddRequest {
                title: title.into(),
                check: check.into(),
                files: vec![file.into()],
                actor: self.actor.clone(),
                now: self.at(seconds),
                claim: None,
            },
        )
        .unwrap()
        .task_id
    }

    fn finding(&self, id: &str, title: &str, impact: &str) -> ClosingFindingRecordedData {
        ClosingFindingRecordedData {
            finding_id: id.into(),
            review_id: self.review_id.clone(),
            prd_id: self.prd_id.clone(),
            title: title.into(),
            user_impact: impact.into(),
            test_command: REPRO.into(),
            status: ClosingFindingStatus::Confirmed,
            high_impact: false,
            requirement_id: None,
            linked_task_id: None,
            test_commit_ref: None,
            status_reason: None,
            disputed_reason: None,
        }
    }

    fn record(&self, seconds: i64, finding: ClosingFindingRecordedData) {
        self.store
            .record_closing_finding(finding, self.actor.clone(), self.at(seconds))
            .unwrap();
    }

    fn route(&self, seconds: i64) -> ClosingRoutingSummary {
        route_confirmed_findings(&self.store, &self.review_id, &self.actor, self.at(seconds))
            .unwrap()
    }
}

#[test]
fn t104_broken_requirement_creates_high_priority_task_with_feature_checks_and_cherry_pick_ignoring_link()
 {
    let case = Review::routing();
    let store = &case.store;
    let review_id = case.review_id.as_str();

    // Add an open task that the reviewer tries to link away a broken requirement to.
    let unrelated_open = case.add(
        0,
        "Token verification cleanup for login sessions",
        "cargo test --locked -p auth --test cleanup_tdd",
        "src/auth.rs",
    );

    let test_ref = format!("refs/anvil/closing/{review_id}/{review_id}-F001");
    case.record(
        1,
        ClosingFindingRecordedData {
            test_command: "cargo test --locked -p auth --test forged_refresh_tdd".into(),
            requirement_id: Some("R001".into()),
            test_commit_ref: Some(test_ref.clone()),
            linked_task_id: Some(unrelated_open.clone()),
            ..case.finding(
                &format!("{review_id}-F001"),
                "Tampered bearer token accepted on session refresh",
                "Attacker can refresh a session with a forged signature",
            )
        },
    );

    let summary = case.route(2);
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
    assert_eq!(task.prd_id, case.prd_id);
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
        build_approved_work_packet(store, &created_id, PacketVariant::Lightweight).unwrap();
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
    let case = Review::routing();
    let store = &case.store;
    let review_id = case.review_id.as_str();

    // Open task 1: genuinely covers warm cache eviction of session entries.
    let covering_open = case.add(
        0,
        "Fix cache eviction dropping warm session entries",
        "cargo test --locked -p cache --test eviction_tdd",
        "src/cache.rs",
    );

    // Open task 2: ONLY shares `src/retry.rs` with completely unrelated title/description.
    let shared_file_only = case.add(
        1,
        "Update documentation badges in repository",
        "cargo test --locked -p docs --test badges_tdd",
        "src/retry.rs",
    );

    // Finding 1: covered by `covering_open` -> should link without creating a new task.
    case.record(
        2,
        ClosingFindingRecordedData {
            test_command: "cargo test --locked -p cache --test warm_eviction_tdd".into(),
            linked_task_id: Some(covering_open.clone()),
            ..case.finding(
                &format!("{review_id}-F001"),
                "Cache eviction drops warm session entries under load",
                "Warm session entries disappear prematurely on eviction",
            )
        },
    );

    // Finding 2: points to `shared_file_only` (only shared file, no topic coverage) -> must create low-priority task!
    case.record(
        3,
        ClosingFindingRecordedData {
            test_command: "npx --no-install vitest run tests/jitter.test.ts".into(),
            linked_task_id: Some(shared_file_only.clone()),
            ..case.finding(
                &format!("{review_id}-F002"),
                "Retry jitter overflows unsigned duration on backoff",
                "Exponential backoff panics when jitter saturates",
            )
        },
    );

    // Verify helper directly rejects shared-file-only coverage.
    let findings_before = store.list_closing_findings(Some(review_id)).unwrap();
    let shared_task_view = store.get_task(&shared_file_only).unwrap();
    assert!(!open_task_covers_finding(
        &findings_before[1],
        &shared_task_view
    ));

    let summary = case.route(4);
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
            store,
            &[task.to_string()],
            "superseded",
            case.actor.clone(),
            case.at(secs),
            |raw| TaskId::new(raw),
        )
        .unwrap();
    };
    let findings = || {
        let mut rows = store.list_closing_findings(Some(review_id)).unwrap();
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
    let case = Review::routing();
    let store = &case.store;
    let review_id = case.review_id.as_str();
    let tasks_before = store.list_tasks().unwrap().len();

    // Finding 1: high-impact out-of-plan with an untrusted `linked_task_id` -> waits in owner
    // inbox, clears `linked_task_id`, NO task created, and cannot be hijacked by dispute (F04).
    let unrelated_task = TaskId::new("closing-t104:T001").unwrap();
    case.record(
        0,
        ClosingFindingRecordedData {
            test_command: "cargo test --locked -p store --test crash_compaction_tdd".into(),
            high_impact: true,
            linked_task_id: Some(unrelated_task.clone()),
            ..case.finding(
                &format!("{review_id}-F001"),
                "Compaction truncates audit log on power loss",
                "Silent data loss if process crashes during compaction",
            )
        },
    );

    // Finding 2: low-impact out-of-plan -> creates a task, which an agent then disputes by blocking.
    case.record(
        1,
        ClosingFindingRecordedData {
            test_command: "cargo test --locked -p cli --test help_wrap_tdd".into(),
            ..case.finding(
                &format!("{review_id}-F002"),
                "Verbose help text wraps awkwardly at 80 columns",
                "Minor CLI formatting glitch",
            )
        },
    );

    let summary = case.route(2);
    assert_eq!(summary.awaiting_owner_count, 1);
    assert_eq!(summary.created_tasks.len(), 1);
    assert_eq!(
        store.list_tasks().unwrap().len(),
        tasks_before + 1,
        "no high-impact out-of-plan task may be created before owner decides"
    );

    let inbox_before_dispute = list_owner_closing_inbox(store).unwrap();
    assert_eq!(inbox_before_dispute.len(), 1);
    assert_eq!(
        inbox_before_dispute[0].kind,
        ClosingOwnerInboxKind::HighImpactOutOfPlan
    );

    // F04: Blocking the unrelated task supplied by the reviewer must NOT hijack F001.
    let hijacked = dispute_closing_finding_on_task_block(
        store,
        &unrelated_task,
        "unrelated block",
        &case.actor,
        case.at(3),
    )
    .unwrap();
    assert!(hijacked.is_empty());

    // Agent disputes Finding 2 by blocking its corrective task with a reason.
    let low_task_id = summary.created_tasks[0].clone();
    let dispute = |seconds| {
        dispute_closing_finding_on_task_block(
            store,
            &low_task_id,
            "Test assumes 80-column terminal but spec targets 100 columns",
            &case.actor,
            case.at(seconds),
        )
        .unwrap()
    };
    assert_eq!(dispute(4), vec![format!("{review_id}-F002")]);
    // Calling dispute again still produces a single inbox entry for that finding.
    dispute(5);

    let inbox = list_owner_closing_inbox(store).unwrap();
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
        .list_closing_reviews(Some(&case.prd_id))
        .unwrap()
        .into_iter()
        .find(|r| r.review_id == review_id)
        .unwrap();
    store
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
            case.actor.clone(),
            case.at(6),
        )
        .unwrap();
    assert!(
        list_owner_closing_inbox(store).unwrap().is_empty(),
        "superseded review findings must not remain in owner inbox"
    );
    // R2-F02: Blocking a task linked only from a superseded review is a no-op.
    let stale_disputed = dispute_closing_finding_on_task_block(
        store,
        &low_task_id,
        "late block after supersession",
        &case.actor,
        case.at(7),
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
    let case = Review::routing();
    let store = &case.store;
    let review_id = case.review_id.as_str();

    let finding = ClosingFindingRecordedData {
        test_command: "cargo test --locked -p auth --test cookie_flag_tdd".into(),
        requirement_id: Some("R001".into()),
        high_impact: true,
        ..case.finding(
            &format!("{review_id}-F001"),
            "Session cookie missing HttpOnly flag",
            "Client scripts can read session cookie",
        )
    };
    case.record(0, finding.clone());

    let first = case.route(1);
    assert_eq!(first.created_tasks.len(), 1);
    let task_id = first.created_tasks[0].clone();
    assert_eq!(
        task_id.bare_part(),
        "T9001",
        "closing-review corrective task must use disjoint T9001+ namespace"
    );

    // Duplicate routing / runner restart must NOT create a second task.
    let second = case.route(2);
    assert!(second.created_tasks.is_empty());
    assert_eq!(second.reused_existing_count, 1);

    // Even if a duplicate report re-records the finding as `Confirmed`, crash-recovery marker
    // deduplication reuses the exact same single task!
    case.record(3, finding);
    let third = case.route(4);
    assert!(third.created_tasks.is_empty());
    assert_eq!(third.reused_existing_count, 1);

    // Add one real unplanned small task so we can verify `unplanned` count excludes the closing task.
    case.add(
        5,
        "Ad-hoc README typo fix",
        "cargo test --locked -p docs --test readme_tdd",
        "README.md",
    );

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
    let replayed_findings = store.list_closing_findings(Some(review_id)).unwrap();
    assert_eq!(replayed_findings.len(), 1);
    assert_eq!(replayed_findings[0].linked_task_id, Some(task_id.clone()));

    // R2-F01: A PRD revision colliding directly with an existing closing-review task ID fails
    // closed with InvalidInput instead of overwriting or skipping the corrective task.
    let colliding_prd = format!(
        "{MULTI_FEATURE_PRD}\n### T9001: Colliding planned task ID\n\n**Feature:** F001\n**Likely files:** src/other.rs\n\n**Acceptance criteria:**\n- Collision fails closed.\n\n**Verification:**\n- `cargo test --locked -p auth --test other_tdd`\n"
    );
    approve_revision(
        &store,
        &case.prd_id,
        &colliding_prd,
        &case.actor,
        case.at(6),
    );
    let plan_err = plan_approved(&store, &case.prd_id, true, case.actor.clone(), case.at(9))
        .expect_err("PRD revision colliding with a closing-review task ID must fail closed");
    assert_eq!(plan_err.kind, anvil_actions::RefusalKind::InvalidInput);
    // Original closing-review task remains intact and unmodified.
    let intact = store.get_task(&task_id).unwrap();
    assert!(intact.closing_review);
    assert_eq!(intact.priority, TaskPriority::High);
}

#[cfg(unix)]
impl Review {
    fn watched() -> (Self, std::path::PathBuf, ClosingVerificationConfig) {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("repo");
        repo::init(&path);
        fs::create_dir_all(path.join("src")).unwrap();
        fs::create_dir_all(path.join("tests")).unwrap();
        fs::write(path.join("tests/test_base.py"), "def test_ok(): pass\n").unwrap();
        fs::write(path.join("src/app.py"), "FIXED = True\n").unwrap();
        git(&path, &["add", "."]);
        git(&path, &["commit", "-qm", "working application"]);
        let commit = commit_file(
            &path,
            "src/app.py",
            "FIXED = False\n",
            "introduce the regression",
        );
        let config = write_pytest_stub(&root.path().join("bin"));
        (Self::completed(root, "closing-t004", commit), path, config)
    }

    fn retain(&self, repo: &Path, finding_id: &str) -> String {
        // Older finding records do not contain an assertion digest. A repair
        // must reproduce this retained test twice before verifying the fix.
        let branch = git(repo, &["rev-parse", "--abbrev-ref", "HEAD"]);
        git(repo, &["checkout", "--detach", &self.commit]);
        let oid = commit_file(
            repo,
            "tests/test_bug.py",
            "def test_repro():\n    assert 'FIXED = True' in open('src/app.py').read()\n",
            "reviewer repro test",
        );
        let reference = format!("refs/anvil/closing/{}/{finding_id}", self.review_id);
        git(repo, &["update-ref", &reference, &oid]);
        git(repo, &["checkout", &branch]);
        reference
    }

    fn confirmation(&self, id: &str, output: &str) -> ClosingFindingTestRecordedData {
        ClosingFindingTestRecordedData {
            review_id: self.review_id.clone(),
            finding_id: id.to_owned(),
            prd_id: self.prd_id.clone(),
            phase: ClosingFindingTestPhase::Confirmation,
            run_number: 1,
            commit_sha: self.commit.clone(),
            command: REPRO.to_owned(),
            outcome: CheckOutcomeKind::CheckFailed,
            exit_code: Some(1),
            test_count: Some(1),
            output_extract: output.to_owned(),
            duration_ms: 12,
        }
    }

    fn record_test(&self, seconds: i64, test: ClosingFindingTestRecordedData) {
        self.store
            .record_closing_finding_test(test, self.actor.clone(), self.at(seconds))
            .unwrap();
    }

    fn get(&self, finding: &str) -> anvil_store::ClosingFindingView {
        self.store
            .list_closing_findings(Some(&self.review_id))
            .unwrap()
            .into_iter()
            .find(|f| f.finding_id == finding)
            .unwrap()
    }

    fn runs(&self, id: &str) -> Vec<anvil_store::ClosingFindingTestView> {
        self.store
            .list_closing_finding_tests(Some(&self.review_id), Some(id))
            .unwrap()
    }

    fn watch(
        &self,
        repo: &Path,
        config: &ClosingVerificationConfig,
        seconds: i64,
    ) -> ClosingFindingWatchReport {
        poll_closing_findings_once_with_config(
            &self.store,
            repo,
            "main",
            config,
            &self.actor,
            self.at(seconds),
        )
        .unwrap()
    }

    fn complete(&self, repo: &Path, id: &TaskId, sha: &str, tag: &str, seconds: i64) {
        let claim = ClaimId::new(format!("CLM-t004-{tag}")).unwrap();
        self.store
            .claim_task(ClaimTaskInput {
                claim_id: claim.clone(),
                task_id: id.clone(),
                holder: self.actor.clone(),
                lease_ttl_secs: 3600,
                max_claim_age_secs: 7200,
                identity: Default::default(),
                now: self.at(seconds),
            })
            .unwrap();
        let tree = git(repo, &["rev-parse", &format!("{sha}^{{tree}}")]);
        let task = self.store.get_task(id).unwrap();
        let checks = task
            .verification_contract
            .required_commands
            .iter()
            .enumerate()
            .map(|(idx, cmd)| {
                task::check_result(
                    format!("RES-t004-{tag}-{idx}"),
                    id,
                    Some(&claim),
                    sha,
                    task::inputs(&tree, cmd, "pytest 8.0.0"),
                    CheckOutcomeKind::Passed,
                )
            })
            .collect();
        self.store
            .commit_automatic_submit_pass(
                id,
                Some(&claim),
                checks,
                self.actor.clone(),
                self.at(seconds + 1),
            )
            .unwrap();
    }
}

#[cfg(unix)]
fn commit_file(repo: &Path, file: &str, content: &str, message: &str) -> String {
    fs::write(repo.join(file), content).unwrap();
    git(repo, &["add", file]);
    git(repo, &["commit", "-qm", message]);
    git(repo, &["rev-parse", "HEAD"])
}

#[cfg(unix)]
fn write_pytest_stub(bin_dir: &Path) -> ClosingVerificationConfig {
    use std::os::unix::fs::PermissionsExt;
    fs::create_dir_all(bin_dir).unwrap();
    let script = bin_dir.join("pytest");
    fs::write(
        &script,
        r#"#!/bin/sh
set -eu
test -f tests/test_bug.py || exit 2
if grep -q "FIXED = True" tests/test_bug.py && ! grep -q "FIXED = True" src/app.py; then
    echo "tests/test_bug.py:2: AssertionError"
    echo "FAILED tests/test_bug.py::test_repro - AssertionError: ORIGINAL_REPRO_FAILED"
    echo "1 failed in 0.02s"
    exit 1
fi
echo "PASSED tests/test_bug.py::test_repro"
echo "1 passed in 0.02s"
"#,
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    ClosingVerificationConfig {
        timeout_secs: 30,
        low_priority: false,
        path_override: Some(
            std::env::join_paths([bin_dir, Path::new("/usr/bin"), Path::new("/bin")]).unwrap(),
        ),
    }
}

#[cfg(unix)]
#[test]
fn interrupted_routing_resumes_after_evidence_is_committed() {
    let (case, repo, _) = Review::watched();
    let store = &case.store;
    let commit = case.commit.clone();
    let mut tasks = BTreeMap::new();
    for (i, task) in store
        .list_tasks_for_prd(&case.prd_id)
        .unwrap()
        .into_iter()
        .enumerate()
    {
        case.complete(&repo, &task.task_id, &commit, &i.to_string(), 0);
        tasks.insert(
            task.task_id.clone(),
            store.get_task(&task.task_id).unwrap().revision,
        );
    }
    let due = anvil_actions::closing::record_manual_closing_due(
        store,
        &repo,
        "refs/heads/main",
        &case.prd_id,
        &case.actor,
        case.now,
    )
    .unwrap();
    let review_id = due.review_id.clone();
    let due_before = due.clone();
    let complete = ClosingReviewRecordedData {
        review_id: review_id.clone(),
        prd_id: case.prd_id.clone(),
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
        ..case.finding(
            &format!("{review_id}-F001"),
            "Missing row",
            "The last row is missing.",
        )
    };
    let publish = |findings| {
        store.complete_closing_review(complete.clone(), findings, case.actor.clone(), case.now)
    };
    let run = |run_number| ClosingFindingTestRecordedData {
        review_id: review_id.clone(),
        run_number,
        ..case.confirmation(&finding.finding_id, "1 failed")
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
        store.current_closing_review(&case.prd_id).unwrap().unwrap(),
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
    let selected = serde_json::json!({(case.prd_id.as_str()): {
        "revision":1, "tasks":tasks, "review_id":review_id, "selected_at":case.now
    }});
    let record_selection = |pid: u32| {
        fs::write(queue.join("closing-selected.json"), selected.to_string()).unwrap();
        fs::write(
            queue.join("closing-waiter.state"),
            format!("version=1\nrunning=true\npid={pid}\n"),
        )
        .unwrap();
    };
    // A replaced worker must leave the repair for the current waiter.
    let worker = std::process::id();
    record_selection(worker.wrapping_add(1));
    anvil_actions::closing::run_selected_worker(store.state_dir(), &repo).unwrap();
    assert_eq!(store.list_tasks().unwrap().len(), tasks.len());
    assert_eq!(
        fs::read_to_string(queue.join("closing-selected.json")).unwrap(),
        selected.to_string()
    );

    for _ in 0..2 {
        record_selection(worker);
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
    let (case, repo, cfg) = Review::watched();
    let store = &case.store;
    let review_id = case.review_id.as_str();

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
        open_tasks.push(case.add(idx as i64, title, REPRO, &format!("src/f{idx}.py")));
    }

    // Retain reviewer's strict repro test for all 4 findings.
    for (idx, linked_tid) in open_tasks.iter().enumerate() {
        let fid = format!("{review_id}-F00{}", idx + 1);
        let test_ref = case.retain(&repo, &fid);
        case.record(
            10 + idx as i64,
            ClosingFindingRecordedData {
                test_commit_ref: Some(test_ref),
                status: ClosingFindingStatus::Linked,
                status_reason: Some("linked to open task".into()),
                linked_task_id: Some(linked_tid.clone()),
                ..case.finding(
                    &fid,
                    &format!("Linked bug #{idx}"),
                    "User sees incorrect output",
                )
            },
        );
    }

    for (index, status, reason) in [
        (0, TaskStatus::Withdrawn, "no longer planned"),
        (1, TaskStatus::Blocked, "blocked upstream"),
    ] {
        store
            .transition_task(
                &open_tasks[index],
                status,
                Some(reason.to_owned()),
                case.actor.clone(),
                case.at(20 + index as i64),
            )
            .unwrap();
    }

    // Branch 3: Land open_tasks[2] on main WITHOUT fixing src/app.py.
    let unfixed_commit = commit_file(
        &repo,
        "src/f2.py",
        "# unrelated edit\n",
        "land unfixed task",
    );
    case.complete(&repo, &open_tasks[2], &unfixed_commit, "ac1-unfixed", 22);

    // Branch 4: Land open_tasks[3] on main WITH the real fix (FIXED = True).
    let fixed_commit = commit_file(&repo, "src/app.py", "FIXED = True\n", "land real fix");
    case.complete(&repo, &open_tasks[3], &fixed_commit, "ac1-fixed", 30);

    let stale_replay_dir = store
        .state_dir()
        .join("closing-review/runs")
        .join(format!(".verify-{review_id}"));
    fs::create_dir_all(&stale_replay_dir).unwrap();
    fs::write(stale_replay_dir.join("stale.txt"), "stale replay\n").unwrap();

    let report = case.watch(&repo, &cfg, 40);

    assert!(!stale_replay_dir.exists());

    assert_eq!(report.created_tasks.len(), 3);
    assert_eq!(report.resolved_count, 1);
    assert_eq!(report.waiting_count, 3);

    for (index, previous) in open_tasks[..2].iter().enumerate() {
        let id = format!("{review_id}-F00{}", index + 1);
        assert!(report.actions.iter().any(|action| matches!(
            action,
            ClosingFindingWatchAction::ReplacedUnavailableLinkedTask { finding_id, previous_task_id, reused_existing: false, .. }
                if finding_id == &id && previous_task_id == previous
        )));
    }
    // F003: landed without fixing -> CreatedTaskAfterFailedLinkedFix + recorded failed Verification run.
    assert!(report.actions.iter().any(|a| matches!(
        a,
        ClosingFindingWatchAction::CreatedTaskAfterFailedLinkedFix { finding_id, landed_commit, reused_existing: false, .. }
            if finding_id == &format!("{review_id}-F003") && landed_commit == &unfixed_commit
    )));
    // F004: landed with real fix -> ResolvedOnLandedCommit + recorded passing Verification run.
    assert!(report.actions.iter().any(|a| matches!(
        a,
        ClosingFindingWatchAction::ResolvedOnLandedCommit { finding_id, landed_commit, .. }
            if finding_id == &format!("{review_id}-F004") && landed_commit == &fixed_commit
    )));
    assert_eq!(
        case.get(&format!("{review_id}-F004")).status,
        ClosingFindingStatus::Resolved
    );
    for (id, sha, outcome) in [
        ("F003", unfixed_commit, CheckOutcomeKind::CheckFailed),
        ("F004", fixed_commit, CheckOutcomeKind::Passed),
    ] {
        let runs = case.runs(&format!("{review_id}-{id}"));
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].phase, ClosingFindingTestPhase::Verification);
        assert_eq!(runs[0].commit_sha, sha);
        assert_eq!(runs[0].outcome, outcome);
        assert!(
            runs[0]
                .output_extract
                .contains("tests/test_bug.py::test_repro")
        );
    }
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
    let (case, repo, cfg) = Review::watched();
    let store = &case.store;
    let review_id = case.review_id.as_str();

    let fid = format!("{review_id}-F001");
    let test_ref = case.retain(&repo, &fid);
    case.record(
        0,
        ClosingFindingRecordedData {
            requirement_id: Some("R001".into()),
            high_impact: true,
            test_commit_ref: Some(test_ref),
            status_reason: Some("confirmed twice".into()),
            ..case.finding(&fid, "Tampered token accepted", "Broken R001 requirement")
        },
    );
    // Record an initial confirmation test run to prove all prior runs survive retries.
    case.record_test(1, case.confirmation(&fid, "initial confirmation fail"));

    let routed = case.route(2);
    assert_eq!(routed.created_tasks.len(), 1);
    let corrective_id = routed.created_tasks[0].clone();

    // Attempt 1: Corrective task weakens tests/test_bug.py (removes the file assertion) without fixing
    // src/app.py, marks Done, and lands on main.
    let weakened_commit = commit_file(
        &repo,
        "tests/test_bug.py",
        "def test_repro(): assert True\n",
        "weakened test without fixing bug",
    );
    case.complete(&repo, &corrective_id, &weakened_commit, "ac2-weakened", 5);

    let first_watch = case.watch(&repo, &cfg, 10);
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
    let f_after_weak = case.get(&fid);
    assert_eq!(f_after_weak.status, ClosingFindingStatus::Linked);
    let tests_after_first = case.runs(&fid);
    assert_eq!(tests_after_first.len(), 2);
    assert_eq!(
        tests_after_first[1].phase,
        ClosingFindingTestPhase::Verification
    );
    assert_eq!(
        tests_after_first[0].phase,
        ClosingFindingTestPhase::Confirmation
    );
    assert_eq!(
        tests_after_first[0].output_extract,
        "initial confirmation fail"
    );
    assert_eq!(tests_after_first[1].run_number, 1);
    assert_eq!(tests_after_first[1].commit_sha, weakened_commit);
    assert_eq!(tests_after_first[1].outcome, CheckOutcomeKind::CheckFailed);
    assert!(
        tests_after_first[1]
            .output_extract
            .contains("ORIGINAL_REPRO_FAILED")
    );

    // Attempt 2: Agent fixes src/app.py for real, completes Done, and lands on main.
    let real_fix_commit = commit_file(
        &repo,
        "src/app.py",
        "FIXED = True\n",
        "real fix for auth token bug",
    );
    case.complete(&repo, &corrective_id, &real_fix_commit, "ac2-fixed", 20);

    let second_watch = case.watch(&repo, &cfg, 30);
    assert_eq!(second_watch.resolved_count, 1);
    assert_eq!(second_watch.waiting_count, 0);

    let f_resolved = case.get(&fid);
    assert_eq!(f_resolved.status, ClosingFindingStatus::Resolved);

    // All 3 test runs (1 confirmation + 2 verification retries) are preserved!
    let all_tests = case.runs(&fid);
    assert_eq!(all_tests.len(), 3);
    assert_eq!(&all_tests[..2], tests_after_first.as_slice());
    assert_eq!(all_tests[2].commit_sha, real_fix_commit);
    assert!(
        all_tests[2]
            .output_extract
            .contains("PASSED tests/test_bug.py::test_repro")
    );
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
    let (case, repo, cfg) = Review::watched();
    let store = &case.store;
    let review_id = case.review_id.as_str();

    let fid_unlanded = format!("{review_id}-F001");
    let test_ref = case.retain(&repo, &fid_unlanded);
    case.record(
        0,
        ClosingFindingRecordedData {
            requirement_id: Some("R001".into()),
            high_impact: true,
            test_commit_ref: Some(test_ref),
            ..case.finding(&fid_unlanded, "Unlanded fix finding", "Broken R001")
        },
    );
    let routed = case.route(1);
    let corrective_id = routed.created_tasks[0].clone();

    // Fix the bug ONLY on an unmerged branch (NOT landed on `main`) and mark task Done.
    git(&repo, &["checkout", "-b", "unmerged-fix"]);
    let unmerged_commit = commit_file(&repo, "src/app.py", "FIXED = True\n", "unmerged fix");
    git(&repo, &["checkout", "main"]);

    case.complete(&repo, &corrective_id, &unmerged_commit, "ac3-unmerged", 2);

    // Even if a passing Verification test run was recorded for the unmerged commit, the finding
    // MUST stay open because no fix has landed on `main` and no owner decision was made!
    case.record_test(
        6,
        ClosingFindingTestRecordedData {
            phase: ClosingFindingTestPhase::Verification,
            commit_sha: unmerged_commit,
            outcome: CheckOutcomeKind::Passed,
            exit_code: Some(0),
            ..case.confirmation(&fid_unlanded, "1 passed on unmerged branch")
        },
    );

    assert!(has_pending_closing_work(store, &repo, "main").unwrap());
    let watch = case.watch(&repo, &cfg, 7);
    assert_eq!(watch.resolved_count, 0);
    assert_eq!(watch.waiting_count, 1);
    assert!(matches!(
        watch.actions.as_slice(),
        [ClosingFindingWatchAction::WaitingForTask { finding_id, .. }] if finding_id == &fid_unlanded
    ));

    // Existing background runner `poll_closing_once` also keeps `should_continue == true` while
    // watching the unlanded corrective task.
    let poll_report = poll_closing_once(
        store,
        &repo,
        &ClosingWaiterConfig {
            remote: None,
            ..ClosingWaiterConfig::default()
        },
        &case.actor,
        case.at(8),
        false,
    )
    .unwrap();
    assert!(poll_report.should_continue);
    assert_eq!(poll_report.finding_watch.waiting_count, 1);

    let still_open = case.get(&fid_unlanded);
    assert_eq!(still_open.status, ClosingFindingStatus::Linked);

    // Owner decision (`LeaveIt` + refusal of stale second decision) (`R011`, `R014`).
    let fid_owner = format!("{review_id}-F002");
    case.record(
        9,
        ClosingFindingRecordedData {
            high_impact: true,
            status: ClosingFindingStatus::AwaitingOwner,
            status_reason: Some("high-impact out-of-plan".into()),
            ..case.finding(
                &fid_owner,
                "High-impact out-of-plan issue",
                "Could drop cached preferences",
            )
        },
    );
    let decided = apply_closing_owner_decision(
        store,
        review_id,
        &fid_owner,
        ClosingOwnerDecisionKind::LeaveIt,
        "Accepted risk for v0.6; tracked separately",
        &case.actor,
        case.at(10),
    )
    .unwrap();
    assert_eq!(decided.status, ClosingFindingStatus::LeftByOwner);
    // Answering an already-decided finding is refused (`R011`).
    let stale_err = apply_closing_owner_decision(
        store,
        review_id,
        &fid_owner,
        ClosingOwnerDecisionKind::FixIt,
        "Too late",
        &case.actor,
        case.at(11),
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
    let (case, repo, cfg) = Review::watched();
    let store = &case.store;
    let review_id = case.review_id.as_str();

    let linked_open = case.add(0, "Open task that gets withdrawn", REPRO, "src/open.py");
    store
        .transition_task(
            &linked_open,
            TaskStatus::Withdrawn,
            Some("withdrawn".to_owned()),
            case.actor.clone(),
            case.at(1),
        )
        .unwrap();

    let fid = format!("{review_id}-F001");
    case.record(
        2,
        ClosingFindingRecordedData {
            status: ClosingFindingStatus::Linked,
            status_reason: Some("linked to open task".into()),
            linked_task_id: Some(linked_open),
            ..case.finding(&fid, "Crash-recovery finding", "User sees stale count")
        },
    );
    case.record_test(3, case.confirmation(&fid, "earlier evidence preserved"));

    // Simulate a crash right after creating the corrective task, BEFORE re-linking the finding.
    let precreated_task_id = anvil_actions::add::add_closing_task(
        store,
        anvil_actions::add::ClosingTaskRequest {
            prd_id: case.prd_id.clone(),
            title: "Crash-recovery finding".to_owned(),
            description: closing_review_repair_description(
                review_id,
                &fid,
                "User sees stale count",
                None,
            ),
            priority: TaskPriority::Low,
            checks: vec![REPRO.to_owned()],
            files: Vec::new(),
            actor: case.actor.clone(),
            now: case.at(4),
        },
    )
    .unwrap()
    .task_id;

    // Runner restarts and polls: must reuse `precreated_task_id` with ZERO duplicate task created.
    let report = case.watch(&repo, &cfg, 5);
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
        .list_closing_findings(Some(review_id))
        .unwrap()
        .into_iter()
        .find(|f| f.finding_id == fid)
        .unwrap();
    assert_eq!(replayed_finding.linked_task_id, Some(precreated_task_id));

    let replayed_tests = replayed
        .list_closing_finding_tests(Some(review_id), Some(&fid))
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
    let (case, repo, cfg) = Review::watched();
    let store = &case.store;
    let review_id = case.review_id.as_str();

    // 1. F002 + F010: FixIt with a 2048-byte reason creates a High corrective task atomically.
    let fid_high = format!("{review_id}-F101");
    case.record(
        0,
        ClosingFindingRecordedData {
            high_impact: true,
            status: ClosingFindingStatus::AwaitingOwner,
            status_reason: Some("high-impact out-of-plan".into()),
            ..case.finding(
                &fid_high,
                "High-impact cache corruption",
                "May lose uncommitted user edits",
            )
        },
    );
    let max_reason = "x".repeat(2048);
    let fix_high = apply_closing_owner_decision(
        store,
        review_id,
        &fid_high,
        ClosingOwnerDecisionKind::FixIt,
        &max_reason,
        &case.actor,
        case.at(1),
    )
    .unwrap();
    assert_eq!(fix_high.status, ClosingFindingStatus::Linked);
    let high_tid = fix_high.task_id.expect("FixIt must create corrective task");
    let high_task = store.get_task(&high_tid).unwrap();
    assert_eq!(high_task.priority, TaskPriority::High);
    assert!(high_task.closing_review);

    // 2. F002 + F010: Disputed blocked corrective task -> FixIt reopens it and clears disputed_reason.
    store
        .transition_task(
            &high_tid,
            TaskStatus::Blocked,
            Some("agent disputes requirement".to_owned()),
            case.actor.clone(),
            case.at(2),
        )
        .unwrap();
    let disputed = dispute_closing_finding_on_task_block(
        store,
        &high_tid,
        "agent disputes test",
        &case.actor,
        case.at(3),
    )
    .unwrap();
    assert_eq!(disputed, vec![fid_high.clone()]);
    let fix_reopen = apply_closing_owner_decision(
        store,
        review_id,
        &fid_high,
        ClosingOwnerDecisionKind::FixIt,
        &max_reason,
        &case.actor,
        case.at(4),
    )
    .unwrap();
    assert_eq!(fix_reopen.task_id, Some(high_tid.clone()));
    assert_eq!(store.get_task(&high_tid).unwrap().status, TaskStatus::Ready);
    let f_after_reopen = case.get(&fid_high);
    assert_eq!(f_after_reopen.status, ClosingFindingStatus::Linked);
    assert_eq!(
        f_after_reopen.disputed_reason, None,
        "FixIt must clear disputed_reason atomically in projection"
    );

    // 3. F005: TaskStatus::Closed linked open task creates a Low corrective task.
    let closed_open = case.add(5, "Closed linked open task", REPRO, "src/closed.py");
    store
        .transition_task(
            &closed_open,
            TaskStatus::Closed,
            Some("closed out".to_owned()),
            case.actor.clone(),
            case.at(6),
        )
        .unwrap();
    let fid_closed = format!("{review_id}-F102");
    case.record(
        7,
        ClosingFindingRecordedData {
            status: ClosingFindingStatus::Linked,
            linked_task_id: Some(closed_open.clone()),
            ..case.finding(&fid_closed, "Closed-link finding", "Still reproduces")
        },
    );

    // 4. F006: Pruned reviewer test ref on F103 must NOT block F104 (squash-merged manual landing).
    // Land real fix on main via a squashed commit distinct from the branch commit.
    git(&repo, &["checkout", "-b", "squash-branch"]);
    let pre_squash_oid = commit_file(
        &repo,
        "src/app.py",
        "FIXED = True\n",
        "branch commit before squash",
    );
    git(&repo, &["checkout", "main"]);
    let main_oid = commit_file(
        &repo,
        "src/app.py",
        "FIXED = True\n# squashed\n",
        "squash-merged fix on main",
    );
    assert_ne!(pre_squash_oid, main_oid);

    let fid_pruned = format!("{review_id}-F103");
    let pruned_task = case.add(8, "Task with pruned ref", REPRO, "src/pruned.py");
    case.complete(&repo, &pruned_task, &main_oid, "r1-pruned", 9);
    case.record(
        12,
        ClosingFindingRecordedData {
            test_commit_ref: Some(format!("refs/anvil/closing/{review_id}/{fid_pruned}")),
            status: ClosingFindingStatus::Linked,
            linked_task_id: Some(pruned_task),
            ..case.finding(&fid_pruned, "Pruned ref finding", "Missing ref")
        },
    );

    // F001: Manual `apply --landed` with pre-squash branch OID resolves against `main_oid`.
    let fid_squash = format!("{review_id}-F104");
    let squash_ref = case.retain(&repo, &fid_squash);
    let squash_task = case.add(13, "Squash-merged fix task", REPRO, "src/squash.py");
    case.complete(&repo, &squash_task, &pre_squash_oid, "r1-squash", 14);
    anvil_actions::apply::apply_landed(
        store,
        &squash_task,
        None,
        Some("squash merged"),
        &case.actor,
        case.at(17),
    )
    .unwrap();
    case.record(
        18,
        ClosingFindingRecordedData {
            test_commit_ref: Some(squash_ref),
            status: ClosingFindingStatus::Linked,
            linked_task_id: Some(squash_task),
            ..case.finding(
                &fid_squash,
                "Squash-merged finding",
                "Fixed via squash merge",
            )
        },
    );

    let watch = case.watch(&repo, &cfg, 20);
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
    let pruned_finding = case.get(&fid_pruned);
    assert_eq!(pruned_finding.status, ClosingFindingStatus::AwaitingOwner);
    assert_eq!(pruned_finding.linked_task_id, None);
    let pruned_tests_before = case.runs(&fid_pruned);
    assert_eq!(pruned_tests_before.len(), 1);
    case.watch(&repo, &cfg, 21);
    let pruned_tests_after = case.runs(&fid_pruned);
    assert_eq!(
        pruned_tests_after, pruned_tests_before,
        "persistent VerificationError must not append unbounded CouldNotRun events"
    );

    // R2-F005: Manually closing a corrective task escalates the finding to AwaitingOwner instead
    // of spinning in WaitingForTask indefinitely.
    store
        .transition_task(
            &high_tid,
            TaskStatus::Closed,
            Some("operator closed corrective task".to_owned()),
            case.actor.clone(),
            case.at(22),
        )
        .unwrap();
    case.watch(&repo, &cfg, 23);
    let escalated = case.get(&fid_high);
    assert_eq!(escalated.status, ClosingFindingStatus::AwaitingOwner);
    assert_eq!(escalated.linked_task_id, None);
}
