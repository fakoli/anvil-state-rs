#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! TDD suite for `v0.6-delivery-timeline:T003` — explain observed task transitions,
//! owning eligibility decisions, multi-attempt proof lineage, non-negative reconciliation
//! delays, and closed-PRD linked findings strictly read-only (`R001`, `R002`, `R003`, `R010`).

use std::collections::BTreeMap;
use std::fs;

use anvil_actions::timeline::{
    AttemptTimelineOutcome, ReconciliationOrder, TaskTimelineExplanation, TaskTimelineRequest,
    explain_task_timeline, explain_task_timeline_with_backend,
};
use anvil_core::{
    AcceptanceDecision, AcceptanceProof, ActorId, ApprovalAuthority, CheckCompletedData,
    CheckOutcomeKind, ClaimId, ClosingFindingRecordedData, ClosingFindingStatus,
    ClosingOwnerDecisionKind, ClosingOwnerDecisionRecordedData, ClosingResultIdentity,
    ClosingReviewRecordedData, ClosingReviewStatus, CommandProof, DiffProof,
    EligibilityObservationKind, EvidenceBundle, EvidenceGatePolicy, PrdId, PrdStatus, ProjectId,
    ProofId, TaskId, TaskLandedRecordedData, TaskStatus, TimelineBlockerKind, Timestamp,
    VerificationContract, sha256_hex,
};
use anvil_store::{
    AUDIT_LOG_FILENAME, ClaimIdentity, ClaimTaskInput, CreateTaskInput, EVENTS_LOG_FILENAME,
    STATE_DB_FILENAME, Store,
};
use tempfile::TempDir;

#[path = "support/task.rs"]
mod task;

fn ts(iso: &str) -> Timestamp {
    Timestamp::parse_rfc3339_z(iso).unwrap()
}

fn actor(s: &str) -> ActorId {
    ActorId::new(s).unwrap()
}

fn sha40(hex_pair: &str) -> String {
    hex_pair.repeat(20)
}

fn seed_approved_prd(store: &Store, prd_id: &PrdId, lead: &ActorId, t0: Timestamp) {
    let auth = ApprovalAuthority::human_confirmed(lead.clone());
    store
        .create_prd(
            prd_id.clone(),
            format!("PRD {prd_id}"),
            sha256_hex(prd_id.as_str().as_bytes()),
            lead.clone(),
            t0,
        )
        .unwrap();
    store
        .transition_prd(prd_id, PrdStatus::Reviewed, None, None, lead.clone(), t0)
        .unwrap();
    store
        .transition_prd(
            prd_id,
            PrdStatus::Approved,
            None,
            Some(&auth),
            lead.clone(),
            t0,
        )
        .unwrap();
}

struct TimelineProject {
    store: Store,
    tmp: TempDir,
    project_id: ProjectId,
    prd_id: PrdId,
    lead: ActorId,
    start: Timestamp,
}

impl TimelineProject {
    fn new(name: &str, prd: &str, start: &str) -> Self {
        let tmp = TempDir::new().unwrap();
        let start = ts(start);
        let lead = actor("human:lead");
        let project_id = ProjectId::new(format!("prj-timeline-t003-{name}")).unwrap();
        let store = Store::init(
            tmp.path(),
            project_id.clone(),
            format!("Timeline T003 {name}"),
            lead.clone(),
            start,
            EvidenceGatePolicy::default(),
        )
        .unwrap();
        let prd_id = PrdId::new(prd).unwrap();
        seed_approved_prd(&store, &prd_id, &lead, start.checked_add_secs(1).unwrap());
        Self {
            store,
            tmp,
            project_id,
            prd_id,
            lead,
            start,
        }
    }

    fn at(&self, seconds: i64) -> Timestamp {
        self.start.checked_add_secs(seconds).unwrap()
    }

    fn ready_task(
        &self,
        task: &TaskId,
        criterion: &str,
        depends_on: Vec<TaskId>,
        conflict_files: Vec<String>,
        created_at: i64,
    ) {
        self.store
            .create_task(
                CreateTaskInput {
                    task_id: task.clone(),
                    prd_id: self.prd_id.clone(),
                    title: format!("Task {task}"),
                    acceptance_criteria: vec![criterion.to_owned()],
                    verification_contract: VerificationContract {
                        required_commands: vec!["cargo test".to_owned()],
                        ..Default::default()
                    },
                    depends_on,
                    conflict_files,
                    conflict_groups: Vec::new(),
                },
                self.lead.clone(),
                self.at(created_at),
            )
            .unwrap();
        for (offset, status) in [(1, TaskStatus::Reviewed), (2, TaskStatus::Ready)] {
            self.store
                .transition_task(
                    task,
                    status,
                    None,
                    self.lead.clone(),
                    self.at(created_at + offset),
                )
                .unwrap();
        }
    }

    fn claim(&self, task: &TaskId, id: &str, holder: &ActorId, now: Timestamp) -> ClaimId {
        let claim_id = ClaimId::new(id).unwrap();
        self.store
            .claim_task(ClaimTaskInput {
                task_id: task.clone(),
                claim_id: claim_id.clone(),
                holder: holder.clone(),
                lease_ttl_secs: 600,
                max_claim_age_secs: 1800,
                identity: ClaimIdentity::default(),
                now,
            })
            .unwrap();
        claim_id
    }

    fn land(&self, task: &TaskId, commit: &str, reason: &str, at: Timestamp) {
        self.store
            .record_task_landed(
                TaskLandedRecordedData {
                    task_id: task.clone(),
                    commit_sha: Some(commit.to_owned()),
                    manual: false,
                    unchecked_commits: false,
                    reason: Some(reason.to_owned()),
                },
                self.lead.clone(),
                at,
            )
            .unwrap();
    }

    fn explain(&self, request: TaskTimelineRequest) -> TaskTimelineExplanation {
        let direct = explain_task_timeline(self.tmp.path(), &request).unwrap();
        let backend = explain_task_timeline_with_backend(&self.store, &request).unwrap();
        assert_eq!(direct, backend, "reader mismatch for {}", request.task_id);
        direct
    }

    /// Record the check at +5, submit at +10, approve at +15 and complete at +20 seconds.
    fn complete(
        &self,
        task_id: &TaskId,
        claim_id: &ClaimId,
        suffix: &str,
        commit_sha: &str,
        worker: &ActorId,
        t_start: Timestamp,
    ) {
        let store = &self.store;
        let lead = &self.lead;
        let auth = ApprovalAuthority::human_confirmed(lead.clone());
        let proof_id = format!("PRF-{suffix}");
        let result = task::check_result(
            format!("chkres-{suffix}"),
            task_id,
            Some(claim_id),
            commit_sha,
            task::inputs(sha40("de"), "cargo test", "rustc-1.98"),
            CheckOutcomeKind::Passed,
        );
        store
            .record_check_completed(
                CheckCompletedData {
                    test_count: Some(3),
                    output_extract: "3 passed".to_owned(),
                    duration_ms: 120,
                    ..result
                },
                worker.clone(),
                t_start.checked_add_secs(5).unwrap(),
            )
            .unwrap();

        let ev_time = t_start.checked_add_secs(10).unwrap();
        let bundle = EvidenceBundle {
            command_proofs: vec![CommandProof {
                id: ProofId::new(&proof_id).unwrap(),
                command: "cargo test".to_owned(),
                exit_code: 0,
                stdout_sha256: sha256_hex(b"ok"),
                stderr_sha256: sha256_hex(b""),
                duration_ms: 120,
                recorded_at: ev_time,
                working_dir_rel: None,
            }],
            diff_proofs: vec![DiffProof {
                id: ProofId::new(format!("{proof_id}-diff")).unwrap(),
                base_commit: Some(sha40("11")),
                head_commit: Some(commit_sha.to_owned()),
                files_changed: vec!["crates/anvil-actions/src/timeline.rs".to_owned()],
                diff_sha256: sha256_hex(commit_sha.as_bytes()),
                recorded_at: ev_time,
            }],
            assertion_proofs: Vec::new(),
        };
        let evidence_digest = bundle.digest().unwrap();
        store
            .submit_evidence(task_id, claim_id, bundle, worker.clone(), ev_time)
            .unwrap();

        let review_time = t_start.checked_add_secs(15).unwrap();
        let acceptance = AcceptanceProof {
            id: ProofId::new(format!("{proof_id}-acc")).unwrap(),
            project_id: self.project_id.clone(),
            prd_id: self.prd_id.clone(),
            task_id: task_id.clone(),
            claim_id: claim_id.clone(),
            decision: AcceptanceDecision::Approved,
            reviewer_id: lead.clone(),
            accepted_at: review_time,
            evidence_digest,
            verified_proof_id: None,
            rationale: Some("verified checks passed".to_owned()),
            algorithm: String::new(),
            public_key: String::new(),
            signer_id: String::new(),
            signature: String::new(),
        };
        store
            .apply_review(acceptance, Some(&auth), lead.clone(), review_time)
            .unwrap();
        store
            .complete_task(
                task_id,
                claim_id,
                lead.clone(),
                t_start.checked_add_secs(20).unwrap(),
            )
            .unwrap();
    }
}

#[test]
fn dependency_landing_while_file_conflict_persists_blocks_eligibility_until_conflict_clears() {
    let project = TimelineProject::new("ac1", "PRD-ac1", "2026-12-20T10:00:00Z");
    let store = &project.store;
    let worker_a = actor("agent:worker-a");
    let worker_b = actor("agent:worker-b");

    let dep_task = TaskId::new("ac1:T001").unwrap();
    let target_task = TaskId::new("ac1:T002").unwrap();
    let conflict_task = TaskId::new("ac1:T003").unwrap();

    for (tid, deps, files) in [
        (&dep_task, vec![], vec!["src/dep.rs".to_owned()]),
        (
            &target_task,
            vec![dep_task.clone()],
            vec!["src/shared.rs".to_owned()],
        ),
        (&conflict_task, vec![], vec!["src/shared.rs".to_owned()]),
    ] {
        project.ready_task(tid, "Works", deps, files, 5);
    }

    // Active claim on `ac1:T003` holds `src/shared.rs` (same conflict file as `ac1:T002`).
    let conflict_clm = project.claim(
        &conflict_task,
        "CLM-conflict-holder",
        &worker_b,
        project.at(10),
    );

    // Before dependency finishes: BOTH dependency wait and file conflict are visible, no eligible time.
    let before_dep = project.explain(TaskTimelineRequest::for_task(
        target_task.clone(),
        project.at(12),
    ));
    assert_eq!(
        before_dep.current_eligibility.observation.observation,
        EligibilityObservationKind::Blocked
    );
    assert!(!before_dep.current_eligibility.owning_rule_confirmed_ready);
    assert_eq!(before_dep.current_eligibility.observed_eligible_at, None);
    assert!(
        before_dep
            .current_eligibility
            .observation
            .blockers
            .iter()
            .any(|b| b.kind == TimelineBlockerKind::DependencyTask
                && b.blocking_task_id.as_ref() == Some(&dep_task))
    );
    assert!(
        before_dep
            .current_eligibility
            .observation
            .blockers
            .iter()
            .any(|b| b.kind == TimelineBlockerKind::FileConflict
                && b.blocking_task_id.as_ref() == Some(&conflict_task)
                && b.blocking_claim_id.as_ref() == Some(&conflict_clm))
    );

    // Complete & land the last dependency `ac1:T001` while `ac1:T003` STILL holds `src/shared.rs`!
    let dep_clm = project.claim(&dep_task, "CLM-dep-1", &worker_a, project.at(20));
    project.complete(
        &dep_task,
        &dep_clm,
        "dep-1",
        &sha40("aa"),
        &worker_a,
        project.at(25),
    );
    project.land(&dep_task, &sha40("aa"), "merged to main", project.at(50));

    // AC #1: Last dependency landed, BUT file conflict persists -> MUST display file conflict
    // and NO eligible time!
    let while_conflicted = project.explain(TaskTimelineRequest::for_task(
        target_task.clone(),
        project.at(60),
    ));
    assert_eq!(
        while_conflicted.current_eligibility.observation.observation,
        EligibilityObservationKind::Blocked
    );
    assert!(
        !while_conflicted
            .current_eligibility
            .owning_rule_confirmed_ready
    );
    assert_eq!(
        while_conflicted.current_eligibility.observed_eligible_at,
        None
    );
    assert!(
        while_conflicted
            .current_eligibility
            .observation
            .transition_at
            .is_unknown()
    );
    assert!(
        !while_conflicted
            .current_eligibility
            .observation
            .blockers
            .iter()
            .any(|b| b.kind == TimelineBlockerKind::DependencyTask),
        "completed dependency must no longer appear as a dependency blocker"
    );
    assert!(
        while_conflicted
            .current_eligibility
            .observation
            .blockers
            .iter()
            .any(|b| b.kind == TimelineBlockerKind::FileConflict
                && b.blocking_task_id.as_ref() == Some(&conflict_task)
                && b.blocking_claim_id.as_ref() == Some(&conflict_clm))
    );

    // Release the file conflict lock -> owning rule now confirms readiness (`FirstObserved`).
    store
        .release_claim(
            &conflict_clm,
            "done with shared file",
            worker_b,
            project.at(70),
        )
        .unwrap();
    let ready_at = project.at(75);
    let after_clear = project.explain(TaskTimelineRequest::for_task(target_task, ready_at));
    assert_eq!(
        after_clear.current_eligibility.observation.observation,
        EligibilityObservationKind::FirstObserved
    );
    assert!(after_clear.current_eligibility.owning_rule_confirmed_ready);
    assert_eq!(
        after_clear.current_eligibility.observed_eligible_at,
        Some(ready_at)
    );
    assert!(
        after_clear
            .current_eligibility
            .observation
            .blockers
            .is_empty()
    );
}

#[test]
fn refused_rechecked_and_completed_before_landing_shows_two_attempts_proofs_and_non_negative_delay()
{
    let project = TimelineProject::new("ac2", "PRD-ac2", "2026-12-20T11:00:00Z");
    let store = &project.store;
    let lead = &project.lead;
    let worker = actor("agent:worker-retry");

    let task_id = TaskId::new("ac2:T001").unwrap();
    project.ready_task(
        &task_id,
        "Preserves both attempts and proofs",
        vec![],
        vec!["crates/anvil-actions/src/timeline.rs".to_owned()],
        5,
    );

    // Attempt 1 (generation 1): submit proof -> refused by reviewer -> reopen back to ready.
    let clm1 = project.claim(&task_id, "CLM-attempt-1", &worker, project.at(10));
    let ev1_time = project.at(20);
    let bundle1 = EvidenceBundle {
        command_proofs: vec![CommandProof {
            id: ProofId::new("PRF-attempt-1").unwrap(),
            command: "cargo test".to_owned(),
            exit_code: 0,
            stdout_sha256: sha256_hex(b"attempt1"),
            stderr_sha256: sha256_hex(b""),
            duration_ms: 80,
            recorded_at: ev1_time,
            working_dir_rel: None,
        }],
        diff_proofs: vec![DiffProof {
            id: ProofId::new("PRF-attempt-1-diff").unwrap(),
            base_commit: Some(sha40("10")),
            head_commit: Some(sha40("a1")),
            files_changed: vec!["crates/anvil-actions/src/timeline.rs".to_owned()],
            diff_sha256: sha256_hex(b"diff1"),
            recorded_at: ev1_time,
        }],
        assertion_proofs: Vec::new(),
    };
    let digest1 = bundle1.digest().unwrap();
    store
        .submit_evidence(&task_id, &clm1, bundle1, worker.clone(), ev1_time)
        .unwrap();
    let rej_time = project.at(25);
    store
        .apply_review(
            AcceptanceProof {
                id: ProofId::new("PRF-reject-1").unwrap(),
                project_id: project.project_id.clone(),
                prd_id: project.prd_id.clone(),
                task_id: task_id.clone(),
                claim_id: clm1.clone(),
                decision: AcceptanceDecision::Rejected,
                reviewer_id: lead.clone(),
                accepted_at: rej_time,
                evidence_digest: digest1,
                verified_proof_id: None,
                rationale: Some("missing edge-case test".to_owned()),
                algorithm: String::new(),
                public_key: String::new(),
                signer_id: String::new(),
                signature: String::new(),
            },
            None,
            lead.clone(),
            rej_time,
        )
        .unwrap();
    for (offset, status, reason) in [
        (28, TaskStatus::Drafted, Some("reopened for attempt 2")),
        (29, TaskStatus::Reviewed, None),
        (30, TaskStatus::Ready, Some("ready for attempt 2")),
    ] {
        store
            .transition_task(
                &task_id,
                status,
                reason.map(str::to_owned),
                lead.clone(),
                project.at(offset),
            )
            .unwrap();
    }

    // Attempt 2 (generation 2): checked again, accepted, and completed BEFORE landing!
    let clm2 = project.claim(&task_id, "CLM-attempt-2", &worker, project.at(40));
    let commit2 = sha40("b2");
    project.complete(
        &task_id,
        &clm2,
        "attempt-2",
        &commit2,
        &worker,
        project.at(45),
    );

    // Land 120 seconds AFTER completion (`completed_at = t0 + 65s`, `landed_at = t0 + 185s`).
    project.land(
        &task_id,
        &commit2.clone(),
        "landed after completion",
        project.at(185),
    );

    let explained = project.explain(TaskTimelineRequest::for_task(
        task_id.clone(),
        project.at(200),
    ));

    assert_eq!(explained.telemetry.unrelated_task_payloads_decoded, 0);
    assert!(!explained.telemetry.project_snapshot_constructed);

    // AC #2: Two distinct attempts with their distinct proof IDs.
    let attempts = [
        (
            &clm1,
            1,
            AttemptTimelineOutcome::Refused,
            &["PRF-attempt-1", "PRF-reject-1"][..],
        ),
        (
            &clm2,
            2,
            AttemptTimelineOutcome::Completed,
            &["chkres-attempt-2", "PRF-attempt-2", "PRF-attempt-2-acc"][..],
        ),
    ];
    assert_eq!(explained.attempts.len(), attempts.len());
    for (attempt, (claim, generation, outcome, proofs)) in explained.attempts.iter().zip(attempts) {
        assert_eq!(&attempt.claim_id, claim);
        assert_eq!(attempt.generation, generation);
        assert_eq!(attempt.outcome, outcome);
        for proof in proofs {
            assert!(
                attempt.proof_ids.iter().any(|id| id == proof),
                "{claim}: missing {proof}"
            );
        }
    }

    // AC #2: Earlier completion produces zero (non-negative) reconciliation delay + explicit lag.
    assert_eq!(
        explained.reconciliation.order,
        ReconciliationOrder::CompletedBeforeLanding
    );
    assert_eq!(explained.reconciliation.reconciliation_delay_secs, Some(0));
    assert_eq!(
        explained.reconciliation.landing_lag_after_completion_secs,
        Some(120)
    );
    assert_eq!(
        explained.reconciliation.landed_commit.as_deref(),
        Some(commit2.as_str())
    );

    // F003: reconciliation stays task-wide when a page omits the generation-2 completion.
    let paginated = project
        .explain(TaskTimelineRequest::for_task(task_id.clone(), project.at(200)).with_limit(1));
    assert_eq!(paginated.page.items.len(), 1);
    assert!(paginated.page.has_more);
    assert_eq!(paginated.reconciliation, explained.reconciliation);

    let filtered_gen1 =
        project.explain(TaskTimelineRequest::for_task(task_id, project.at(200)).with_generation(1));
    assert_eq!(filtered_gen1.attempts.len(), 1);
    assert_eq!(filtered_gen1.attempts[0].generation, 1);
    assert_eq!(filtered_gen1.reconciliation, explained.reconciliation);
}

#[test]
fn closed_prd_with_linked_finding_returns_linked_task_id_and_both_outcomes_with_zero_writes() {
    let project = TimelineProject::new("ac3", "PRD-closed", "2026-12-20T12:00:00Z");
    let store = &project.store;
    let lead = project.lead.clone();
    let prd_id = project.prd_id.clone();
    let tmp = &project.tmp;
    let worker = actor("agent:worker-close");
    let reviewer = actor("agent:closing-reviewer");

    let orig_task = TaskId::new("closed:T001").unwrap();
    let linked_task = TaskId::new("closed:T002").unwrap();
    for tid in [&orig_task, &linked_task] {
        project.ready_task(tid, "Verified", vec![], vec![], 5);
    }

    // Complete `closed:T001` so it contributes to the closing review.
    let clm1 = project.claim(&orig_task, "CLM-closed-1", &worker, project.at(10));
    let commit1 = sha40("c1");
    project.complete(
        &orig_task,
        &clm1,
        "closed-1",
        &commit1,
        &worker,
        project.at(15),
    );

    // Record completed closing review with a linked finding pointing to `closed:T002` + owner decision.
    let mut task_commits = BTreeMap::new();
    task_commits.insert(orig_task.clone(), commit1.clone());
    let closing_identity = ClosingResultIdentity {
        prd_id: prd_id.clone(),
        approved_revision: 1,
        task_commits: task_commits.clone(),
    };
    let result_key = closing_identity.result_key().unwrap();
    store
        .record_closing_review(
            ClosingReviewRecordedData {
                review_id: "CRV-closed-1".to_owned(),
                prd_id: prd_id.clone(),
                approved_revision: 1,
                result_key,
                task_commits,
                integrated_commit: sha40("f1"),
                status: ClosingReviewStatus::Completed,
                manual: false,
                reason: Some("closing review completed".to_owned()),
                requirement_results: Vec::new(),
            },
            reviewer.clone(),
            project.at(50),
        )
        .unwrap();
    store
        .record_closing_finding(
            ClosingFindingRecordedData {
                review_id: "CRV-closed-1".to_owned(),
                finding_id: "FND-001".to_owned(),
                prd_id: prd_id.clone(),
                title: "Follow-up pagination edge case".to_owned(),
                user_impact: "Edge-case cursor hint unclear".to_owned(),
                test_command: "cargo test --locked -p anvil-actions --test timeline_tdd".to_owned(),
                requirement_id: Some("R003".to_owned()),
                high_impact: false,
                test_commit_ref: None,
                status: ClosingFindingStatus::AwaitingOwner,
                status_reason: Some("awaiting owner disposition".to_owned()),
                linked_task_id: None,
                disputed_reason: None,
            },
            reviewer,
            project.at(55),
        )
        .unwrap();
    store
        .record_closing_owner_decision(
            ClosingOwnerDecisionRecordedData {
                review_id: "CRV-closed-1".to_owned(),
                finding_id: "FND-001".to_owned(),
                prd_id,
                decision: ClosingOwnerDecisionKind::FixIt,
                reason: "fix in linked follow-up task".to_owned(),
                created_task_id: Some(linked_task.clone()),
            },
            lead,
            project.at(60),
        )
        .unwrap();

    // Snapshot bytes and review count before read-only timeline inspection.
    let events_before = fs::read(tmp.path().join(EVENTS_LOG_FILENAME)).unwrap();
    let db_before = fs::read(tmp.path().join(STATE_DB_FILENAME)).unwrap();
    let review_count_before = store.list_closing_reviews(None).unwrap().len();

    let explained = project.explain(TaskTimelineRequest::for_task(orig_task, project.at(80)));

    // AC #3: Returns linked task ID AND both outcomes (review/finding outcome + linked task outcome).
    assert_eq!(explained.closing_reviews.len(), 1);
    let rev = &explained.closing_reviews[0];
    assert_eq!(rev.review_id, "CRV-closed-1");
    assert_eq!(rev.status, ClosingReviewStatus::Completed);
    assert_eq!(rev.task_commit.as_deref(), Some(commit1.as_str()));
    assert_eq!(rev.findings.len(), 1);
    let fnd = &rev.findings[0];
    assert_eq!(fnd.finding_id, "FND-001");
    assert_eq!(fnd.status, ClosingFindingStatus::Linked);
    assert_eq!(fnd.owner_decision, Some(ClosingOwnerDecisionKind::FixIt));
    assert_eq!(fnd.linked_task_id.as_ref(), Some(&linked_task));
    assert_eq!(fnd.linked_task_status, Some(TaskStatus::Ready));

    // Zero new reviews, zero writes, zero audit logs.
    assert_eq!(
        store.list_closing_reviews(None).unwrap().len(),
        review_count_before
    );
    assert_eq!(
        fs::read(tmp.path().join(EVENTS_LOG_FILENAME)).unwrap(),
        events_before
    );
    assert_eq!(
        fs::read(tmp.path().join(STATE_DB_FILENAME)).unwrap(),
        db_before
    );
    assert!(!tmp.path().join(AUDIT_LOG_FILENAME).exists());
}

#[test]
fn subsecond_reconciliation_classifies_ordering_without_truncating_to_simultaneous() {
    let project = TimelineProject::new("subsec", "PRD-subsec", "2026-12-20T13:00:00Z");
    let worker = actor("agent:worker-subsec");

    let t_before = TaskId::new("subsec:T001").unwrap();
    let t_after = TaskId::new("subsec:T002").unwrap();
    let t_exact = TaskId::new("subsec:T003").unwrap();
    for tid in [&t_before, &t_after, &t_exact] {
        project.ready_task(tid, "Subsecond ordering preserved", vec![], vec![], 2);
    }

    let cases = [
        (
            &t_before,
            "before",
            "d1",
            250,
            750,
            ReconciliationOrder::CompletedBeforeLanding,
        ),
        (
            &t_after,
            "after",
            "d2",
            750,
            250,
            ReconciliationOrder::CompletedAfterLanding,
        ),
        (
            &t_exact,
            "exact",
            "d3",
            500,
            500,
            ReconciliationOrder::Simultaneous,
        ),
    ];
    for (minute, (task, name, pair, start_ms, landing_ms, expected)) in
        cases.into_iter().enumerate()
    {
        let instant = |second, millis| {
            ts(&format!(
                "2026-12-20T13:{minute:02}:{second:02}.{millis:03}Z"
            ))
        };
        let claim = project.claim(task, &format!("CLM-subsec-{name}"), &worker, instant(5, 0));
        let commit = sha40(pair);
        let land = || project.land(task, &commit, name, instant(25, landing_ms));
        if landing_ms < start_ms {
            land();
        }
        project.complete(
            task,
            &claim,
            &format!("subsec-{}", minute + 1),
            &commit,
            &worker,
            instant(5, start_ms),
        );
        if landing_ms >= start_ms {
            land();
        }

        let report = project.explain(TaskTimelineRequest::for_task(
            task.clone(),
            ts("2026-12-20T13:05:00Z"),
        ));
        let reconciliation = report.reconciliation;
        assert_eq!(reconciliation.order, expected, "{name}");
        assert_eq!(
            reconciliation.completed_at,
            Some(instant(25, start_ms)),
            "{name}"
        );
        assert_eq!(reconciliation.reconciliation_delay_secs, Some(0), "{name}");
        assert_eq!(
            reconciliation.landing_lag_after_completion_secs,
            Some(0),
            "{name}"
        );
    }
}
