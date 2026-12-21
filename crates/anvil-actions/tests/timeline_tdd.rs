#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! TDD suite for `v0.6-delivery-timeline:T003` — explain observed task transitions,
//! owning eligibility decisions, multi-attempt proof lineage, non-negative reconciliation
//! delays, and closed-PRD linked findings strictly read-only (`R001`, `R002`, `R003`, `R010`).

use std::collections::BTreeMap;
use std::fs;

use anvil_actions::timeline::{
    AttemptTimelineOutcome, ReconciliationOrder, TaskTimelineRequest, explain_task_timeline,
};
use anvil_core::{
    AcceptanceDecision, AcceptanceProof, ActorId, ApprovalAuthority, CheckCompletedData,
    CheckOutcomeKind, CheckReuseInputs, ClaimId, ClosingFindingRecordedData, ClosingFindingStatus,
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

#[allow(clippy::too_many_arguments)]
fn complete_task_with_proof(
    store: &Store,
    project_id: &ProjectId,
    prd_id: &PrdId,
    task_id: &TaskId,
    claim_id: &ClaimId,
    proof_id: &str,
    check_result_id: &str,
    commit_sha: &str,
    worker: &ActorId,
    lead: &ActorId,
    t_start: Timestamp,
) {
    let auth = ApprovalAuthority::human_confirmed(lead.clone());
    let reuse_inputs = CheckReuseInputs {
        tree: sha40("de"),
        command: "cargo test".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux-x86_64".to_owned(),
        program_version: "rustc-1.98".to_owned(),
        setup_commands: Vec::new(),
        check_env: BTreeMap::new(),
    };
    let reuse_key = reuse_inputs.reuse_key().unwrap();
    store
        .record_check_completed(
            CheckCompletedData {
                result_id: check_result_id.to_owned(),
                check_id: None,
                task_id: task_id.clone(),
                claim_id: Some(claim_id.clone()),
                commit_sha: Some(commit_sha.to_owned()),
                reuse_inputs,
                reuse_key,
                outcome: CheckOutcomeKind::Passed,
                exit_code: Some(0),
                attempt_count: 1,
                test_count: Some(3),
                output_extract: "3 passed".to_owned(),
                next_step: None,
                reused_from_result_id: None,
                duration_ms: 120,
                host_id: None,
                os: None,
                arch: None,
            },
            worker.clone(),
            t_start.checked_add_secs(5).unwrap(),
        )
        .unwrap();

    let ev_time = t_start.checked_add_secs(10).unwrap();
    let bundle = EvidenceBundle {
        command_proofs: vec![CommandProof {
            id: ProofId::new(proof_id).unwrap(),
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
        project_id: project_id.clone(),
        prd_id: prd_id.clone(),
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

#[test]
fn dependency_landing_while_file_conflict_persists_blocks_eligibility_until_conflict_clears() {
    let tmp = TempDir::new().unwrap();
    let t0 = ts("2026-12-20T10:00:00Z");
    let lead = actor("human:lead");
    let worker_a = actor("agent:worker-a");
    let worker_b = actor("agent:worker-b");
    let project_id = ProjectId::new("prj-timeline-t003-ac1").unwrap();
    let store = Store::init(
        tmp.path(),
        project_id.clone(),
        "Timeline T003 AC1",
        lead.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();

    let prd_id = PrdId::new("PRD-ac1").unwrap();
    seed_approved_prd(&store, &prd_id, &lead, t0.checked_add_secs(1).unwrap());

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
        store
            .create_task(
                CreateTaskInput {
                    task_id: tid.clone(),
                    prd_id: prd_id.clone(),
                    title: format!("Task {tid}"),
                    acceptance_criteria: vec!["Works".to_owned()],
                    verification_contract: VerificationContract {
                        required_commands: vec!["cargo test".to_owned()],
                        ..VerificationContract::default()
                    },
                    depends_on: deps,
                    conflict_files: files,
                    conflict_groups: Vec::new(),
                },
                lead.clone(),
                t0.checked_add_secs(5).unwrap(),
            )
            .unwrap();
        store
            .transition_task(
                tid,
                TaskStatus::Reviewed,
                None,
                lead.clone(),
                t0.checked_add_secs(6).unwrap(),
            )
            .unwrap();
        store
            .transition_task(
                tid,
                TaskStatus::Ready,
                None,
                lead.clone(),
                t0.checked_add_secs(7).unwrap(),
            )
            .unwrap();
    }

    // Active claim on `ac1:T003` holds `src/shared.rs` (same conflict file as `ac1:T002`).
    let conflict_clm = ClaimId::new("CLM-conflict-holder").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: conflict_task.clone(),
            claim_id: conflict_clm.clone(),
            holder: worker_b.clone(),
            lease_ttl_secs: 600,
            max_claim_age_secs: 1800,
            identity: ClaimIdentity::default(),
            now: t0.checked_add_secs(10).unwrap(),
        })
        .unwrap();

    // Before dependency finishes: BOTH dependency wait and file conflict are visible, no eligible time.
    let before_dep = explain_task_timeline(
        tmp.path(),
        &TaskTimelineRequest::for_task(target_task.clone(), t0.checked_add_secs(12).unwrap()),
    )
    .unwrap();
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
    let dep_clm = ClaimId::new("CLM-dep-1").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: dep_task.clone(),
            claim_id: dep_clm.clone(),
            holder: worker_a.clone(),
            lease_ttl_secs: 600,
            max_claim_age_secs: 1800,
            identity: ClaimIdentity::default(),
            now: t0.checked_add_secs(20).unwrap(),
        })
        .unwrap();
    complete_task_with_proof(
        &store,
        &project_id,
        &prd_id,
        &dep_task,
        &dep_clm,
        "PRF-dep-1",
        "chkres-dep-1",
        &sha40("aa"),
        &worker_a,
        &lead,
        t0.checked_add_secs(25).unwrap(),
    );
    store
        .record_task_landed(
            TaskLandedRecordedData {
                task_id: dep_task,
                commit_sha: Some(sha40("aa")),
                manual: false,
                unchecked_commits: false,
                reason: Some("merged to main".to_owned()),
            },
            lead,
            t0.checked_add_secs(50).unwrap(),
        )
        .unwrap();

    // AC #1: Last dependency landed, BUT file conflict persists -> MUST display file conflict
    // and NO eligible time!
    let while_conflicted = explain_task_timeline(
        tmp.path(),
        &TaskTimelineRequest::for_task(target_task.clone(), t0.checked_add_secs(60).unwrap()),
    )
    .unwrap();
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
            t0.checked_add_secs(70).unwrap(),
        )
        .unwrap();
    let ready_at = t0.checked_add_secs(75).unwrap();
    let after_clear = explain_task_timeline(
        tmp.path(),
        &TaskTimelineRequest::for_task(target_task, ready_at),
    )
    .unwrap();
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
    let tmp = TempDir::new().unwrap();
    let t0 = ts("2026-12-20T11:00:00Z");
    let lead = actor("human:lead");
    let worker = actor("agent:worker-retry");
    let project_id = ProjectId::new("prj-timeline-t003-ac2").unwrap();
    let store = Store::init(
        tmp.path(),
        project_id.clone(),
        "Timeline T003 AC2",
        lead.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();

    let prd_id = PrdId::new("PRD-ac2").unwrap();
    seed_approved_prd(&store, &prd_id, &lead, t0.checked_add_secs(1).unwrap());

    let task_id = TaskId::new("ac2:T001").unwrap();
    store
        .create_task(
            CreateTaskInput {
                task_id: task_id.clone(),
                prd_id: prd_id.clone(),
                title: "Retry and land task".to_owned(),
                acceptance_criteria: vec!["Preserves both attempts and proofs".to_owned()],
                verification_contract: VerificationContract {
                    required_commands: vec!["cargo test".to_owned()],
                    ..VerificationContract::default()
                },
                depends_on: Vec::new(),
                conflict_files: vec!["crates/anvil-actions/src/timeline.rs".to_owned()],
                conflict_groups: Vec::new(),
            },
            lead.clone(),
            t0.checked_add_secs(5).unwrap(),
        )
        .unwrap();
    store
        .transition_task(
            &task_id,
            TaskStatus::Reviewed,
            None,
            lead.clone(),
            t0.checked_add_secs(6).unwrap(),
        )
        .unwrap();
    store
        .transition_task(
            &task_id,
            TaskStatus::Ready,
            None,
            lead.clone(),
            t0.checked_add_secs(7).unwrap(),
        )
        .unwrap();

    // Attempt 1 (generation 1): submit proof -> refused by reviewer -> reopen back to ready.
    let clm1 = ClaimId::new("CLM-attempt-1").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: task_id.clone(),
            claim_id: clm1.clone(),
            holder: worker.clone(),
            lease_ttl_secs: 600,
            max_claim_age_secs: 1800,
            identity: ClaimIdentity::default(),
            now: t0.checked_add_secs(10).unwrap(),
        })
        .unwrap();
    let ev1_time = t0.checked_add_secs(20).unwrap();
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
    let rej_time = t0.checked_add_secs(25).unwrap();
    store
        .apply_review(
            AcceptanceProof {
                id: ProofId::new("PRF-reject-1").unwrap(),
                project_id: project_id.clone(),
                prd_id: prd_id.clone(),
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
    store
        .transition_task(
            &task_id,
            TaskStatus::Drafted,
            Some("reopened for attempt 2".to_owned()),
            lead.clone(),
            t0.checked_add_secs(28).unwrap(),
        )
        .unwrap();
    store
        .transition_task(
            &task_id,
            TaskStatus::Reviewed,
            None,
            lead.clone(),
            t0.checked_add_secs(29).unwrap(),
        )
        .unwrap();
    store
        .transition_task(
            &task_id,
            TaskStatus::Ready,
            Some("ready for attempt 2".to_owned()),
            lead.clone(),
            t0.checked_add_secs(30).unwrap(),
        )
        .unwrap();

    // Attempt 2 (generation 2): checked again, accepted, and completed BEFORE landing!
    let clm2 = ClaimId::new("CLM-attempt-2").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: task_id.clone(),
            claim_id: clm2.clone(),
            holder: worker.clone(),
            lease_ttl_secs: 600,
            max_claim_age_secs: 1800,
            identity: ClaimIdentity::default(),
            now: t0.checked_add_secs(40).unwrap(),
        })
        .unwrap();
    let commit2 = sha40("b2");
    complete_task_with_proof(
        &store,
        &project_id,
        &prd_id,
        &task_id,
        &clm2,
        "PRF-attempt-2",
        "chkres-attempt-2",
        &commit2,
        &worker,
        &lead,
        t0.checked_add_secs(45).unwrap(), // completes at t0 + 65s
    );

    // Land 120 seconds AFTER completion (`completed_at = t0 + 65s`, `landed_at = t0 + 185s`).
    store
        .record_task_landed(
            TaskLandedRecordedData {
                task_id: task_id.clone(),
                commit_sha: Some(commit2.clone()),
                manual: false,
                unchecked_commits: false,
                reason: Some("landed after completion".to_owned()),
            },
            lead,
            t0.checked_add_secs(185).unwrap(),
        )
        .unwrap();

    let explained = explain_task_timeline(
        tmp.path(),
        &TaskTimelineRequest::for_task(task_id.clone(), t0.checked_add_secs(200).unwrap()),
    )
    .unwrap();

    assert_eq!(explained.telemetry.unrelated_task_payloads_decoded, 0);
    assert!(!explained.telemetry.project_snapshot_constructed);

    // AC #2: Two distinct attempts with their distinct proof IDs.
    assert_eq!(explained.attempts.len(), 2);
    assert_eq!(explained.attempts[0].claim_id, clm1);
    assert_eq!(explained.attempts[0].generation, 1);
    assert_eq!(
        explained.attempts[0].outcome,
        AttemptTimelineOutcome::Refused
    );
    assert!(
        explained.attempts[0]
            .proof_ids
            .contains(&"PRF-attempt-1".to_owned())
    );
    assert!(
        explained.attempts[0]
            .proof_ids
            .contains(&"PRF-reject-1".to_owned())
    );

    assert_eq!(explained.attempts[1].claim_id, clm2);
    assert_eq!(explained.attempts[1].generation, 2);
    assert_eq!(
        explained.attempts[1].outcome,
        AttemptTimelineOutcome::Completed
    );
    assert!(
        explained.attempts[1]
            .proof_ids
            .contains(&"chkres-attempt-2".to_owned())
    );
    assert!(
        explained.attempts[1]
            .proof_ids
            .contains(&"PRF-attempt-2".to_owned())
    );
    assert!(
        explained.attempts[1]
            .proof_ids
            .contains(&"PRF-attempt-2-acc".to_owned())
    );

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

    // F003 regression: paginated (`limit = 1`) and filtered (`generation = 1`) slices that do NOT
    // contain the generation-2 `Completed` item on the returned page must still resolve
    // `completed_at` task-wide instead of misreporting `ReconciliationOrder::Pending`.
    let paginated = explain_task_timeline(
        tmp.path(),
        &TaskTimelineRequest::for_task(task_id.clone(), t0.checked_add_secs(200).unwrap())
            .with_limit(1),
    )
    .unwrap();
    assert_eq!(paginated.page.items.len(), 1);
    assert!(paginated.page.has_more);
    assert_eq!(
        paginated.reconciliation.order,
        ReconciliationOrder::CompletedBeforeLanding
    );
    assert_eq!(
        paginated.reconciliation.completed_at,
        explained.reconciliation.completed_at
    );
    assert_eq!(paginated.reconciliation.reconciliation_delay_secs, Some(0));
    assert_eq!(
        paginated.reconciliation.landing_lag_after_completion_secs,
        Some(120)
    );

    let filtered_gen1 = explain_task_timeline(
        tmp.path(),
        &TaskTimelineRequest::for_task(task_id, t0.checked_add_secs(200).unwrap())
            .with_generation(1),
    )
    .unwrap();
    assert_eq!(filtered_gen1.attempts.len(), 1);
    assert_eq!(filtered_gen1.attempts[0].generation, 1);
    assert_eq!(
        filtered_gen1.reconciliation.order,
        ReconciliationOrder::CompletedBeforeLanding
    );
    assert_eq!(
        filtered_gen1.reconciliation.completed_at,
        explained.reconciliation.completed_at
    );
    assert_eq!(
        filtered_gen1.reconciliation.reconciliation_delay_secs,
        Some(0)
    );
    assert_eq!(
        filtered_gen1
            .reconciliation
            .landing_lag_after_completion_secs,
        Some(120)
    );
}

#[test]
fn closed_prd_with_linked_finding_returns_linked_task_id_and_both_outcomes_with_zero_writes() {
    let tmp = TempDir::new().unwrap();
    let t0 = ts("2026-12-20T12:00:00Z");
    let lead = actor("human:lead");
    let worker = actor("agent:worker-close");
    let reviewer = actor("agent:closing-reviewer");
    let project_id = ProjectId::new("prj-timeline-t003-ac3").unwrap();
    let store = Store::init(
        tmp.path(),
        project_id.clone(),
        "Timeline T003 AC3",
        lead.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();

    let prd_id = PrdId::new("PRD-closed").unwrap();
    seed_approved_prd(&store, &prd_id, &lead, t0.checked_add_secs(1).unwrap());

    let orig_task = TaskId::new("closed:T001").unwrap();
    let linked_task = TaskId::new("closed:T002").unwrap();
    for tid in [&orig_task, &linked_task] {
        store
            .create_task(
                CreateTaskInput {
                    task_id: tid.clone(),
                    prd_id: prd_id.clone(),
                    title: format!("Task {tid}"),
                    acceptance_criteria: vec!["Verified".to_owned()],
                    verification_contract: VerificationContract {
                        required_commands: vec!["cargo test".to_owned()],
                        ..VerificationContract::default()
                    },
                    depends_on: Vec::new(),
                    conflict_files: Vec::new(),
                    conflict_groups: Vec::new(),
                },
                lead.clone(),
                t0.checked_add_secs(5).unwrap(),
            )
            .unwrap();
        store
            .transition_task(
                tid,
                TaskStatus::Reviewed,
                None,
                lead.clone(),
                t0.checked_add_secs(6).unwrap(),
            )
            .unwrap();
        store
            .transition_task(
                tid,
                TaskStatus::Ready,
                None,
                lead.clone(),
                t0.checked_add_secs(7).unwrap(),
            )
            .unwrap();
    }

    // Complete `closed:T001` so it contributes to the closing review.
    let clm1 = ClaimId::new("CLM-closed-1").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: orig_task.clone(),
            claim_id: clm1.clone(),
            holder: worker.clone(),
            lease_ttl_secs: 600,
            max_claim_age_secs: 1800,
            identity: ClaimIdentity::default(),
            now: t0.checked_add_secs(10).unwrap(),
        })
        .unwrap();
    let commit1 = sha40("c1");
    complete_task_with_proof(
        &store,
        &project_id,
        &prd_id,
        &orig_task,
        &clm1,
        "PRF-closed-1",
        "chkres-closed-1",
        &commit1,
        &worker,
        &lead,
        t0.checked_add_secs(15).unwrap(),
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
            t0.checked_add_secs(50).unwrap(),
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
            t0.checked_add_secs(55).unwrap(),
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
            t0.checked_add_secs(60).unwrap(),
        )
        .unwrap();

    // Snapshot bytes and review count before read-only timeline inspection.
    let events_before = fs::read(tmp.path().join(EVENTS_LOG_FILENAME)).unwrap();
    let db_before = fs::read(tmp.path().join(STATE_DB_FILENAME)).unwrap();
    let review_count_before = store.list_closing_reviews(None).unwrap().len();

    let explained = explain_task_timeline(
        tmp.path(),
        &TaskTimelineRequest::for_task(orig_task, t0.checked_add_secs(80).unwrap()),
    )
    .unwrap();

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
    let tmp = TempDir::new().unwrap();
    let t0 = ts("2026-12-20T13:00:00Z");
    let lead = actor("human:lead");
    let worker = actor("agent:worker-subsec");
    let project_id = ProjectId::new("prj-timeline-t003-subsec").unwrap();
    let store = Store::init(
        tmp.path(),
        project_id.clone(),
        "Timeline T003 Subsecond",
        lead.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();

    let prd_id = PrdId::new("PRD-subsec").unwrap();
    seed_approved_prd(&store, &prd_id, &lead, t0.checked_add_secs(1).unwrap());

    let t_before = TaskId::new("subsec:T001").unwrap();
    let t_after = TaskId::new("subsec:T002").unwrap();
    let t_exact = TaskId::new("subsec:T003").unwrap();
    for tid in [&t_before, &t_after, &t_exact] {
        store
            .create_task(
                CreateTaskInput {
                    task_id: tid.clone(),
                    prd_id: prd_id.clone(),
                    title: format!("Task {tid}"),
                    acceptance_criteria: vec!["Subsecond ordering preserved".to_owned()],
                    verification_contract: VerificationContract {
                        required_commands: vec!["cargo test".to_owned()],
                        ..VerificationContract::default()
                    },
                    depends_on: Vec::new(),
                    conflict_files: Vec::new(),
                    conflict_groups: Vec::new(),
                },
                lead.clone(),
                t0.checked_add_secs(2).unwrap(),
            )
            .unwrap();
        store
            .transition_task(
                tid,
                TaskStatus::Reviewed,
                None,
                lead.clone(),
                t0.checked_add_secs(3).unwrap(),
            )
            .unwrap();
        store
            .transition_task(
                tid,
                TaskStatus::Ready,
                None,
                lead.clone(),
                t0.checked_add_secs(4).unwrap(),
            )
            .unwrap();
    }

    // 1. Completed 500ms BEFORE landing -> CompletedBeforeLanding (not Simultaneous).
    let clm_before = ClaimId::new("CLM-subsec-before").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: t_before.clone(),
            claim_id: clm_before.clone(),
            holder: worker.clone(),
            lease_ttl_secs: 600,
            max_claim_age_secs: 1800,
            identity: ClaimIdentity::default(),
            now: ts("2026-12-20T13:00:05Z"),
        })
        .unwrap();
    complete_task_with_proof(
        &store,
        &project_id,
        &prd_id,
        &t_before,
        &clm_before,
        "PRF-subsec-1",
        "chkres-subsec-1",
        &sha40("d1"),
        &worker,
        &lead,
        ts("2026-12-20T13:00:05.250Z"), // completes at 13:00:25.250Z
    );
    store
        .record_task_landed(
            TaskLandedRecordedData {
                task_id: t_before.clone(),
                commit_sha: Some(sha40("d1")),
                manual: false,
                unchecked_commits: false,
                reason: Some("landed 500ms after completion".to_owned()),
            },
            lead.clone(),
            ts("2026-12-20T13:00:25.750Z"),
        )
        .unwrap();

    // 2. Completed 500ms AFTER landing -> CompletedAfterLanding (not Simultaneous).
    let clm_after = ClaimId::new("CLM-subsec-after").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: t_after.clone(),
            claim_id: clm_after.clone(),
            holder: worker.clone(),
            lease_ttl_secs: 600,
            max_claim_age_secs: 1800,
            identity: ClaimIdentity::default(),
            now: ts("2026-12-20T13:01:05Z"),
        })
        .unwrap();
    store
        .record_task_landed(
            TaskLandedRecordedData {
                task_id: t_after.clone(),
                commit_sha: Some(sha40("d2")),
                manual: false,
                unchecked_commits: false,
                reason: Some("landed 500ms before completion".to_owned()),
            },
            lead.clone(),
            ts("2026-12-20T13:01:25.250Z"),
        )
        .unwrap();
    complete_task_with_proof(
        &store,
        &project_id,
        &prd_id,
        &t_after,
        &clm_after,
        "PRF-subsec-2",
        "chkres-subsec-2",
        &sha40("d2"),
        &worker,
        &lead,
        ts("2026-12-20T13:01:05.750Z"), // completes at 13:01:25.750Z
    );

    // 3. Exact same UTC instant -> Simultaneous.
    let clm_exact = ClaimId::new("CLM-subsec-exact").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: t_exact.clone(),
            claim_id: clm_exact.clone(),
            holder: worker.clone(),
            lease_ttl_secs: 600,
            max_claim_age_secs: 1800,
            identity: ClaimIdentity::default(),
            now: ts("2026-12-20T13:02:05Z"),
        })
        .unwrap();
    complete_task_with_proof(
        &store,
        &project_id,
        &prd_id,
        &t_exact,
        &clm_exact,
        "PRF-subsec-3",
        "chkres-subsec-3",
        &sha40("d3"),
        &worker,
        &lead,
        ts("2026-12-20T13:02:05.500Z"), // completes at 13:02:25.500Z
    );
    store
        .record_task_landed(
            TaskLandedRecordedData {
                task_id: t_exact.clone(),
                commit_sha: Some(sha40("d3")),
                manual: false,
                unchecked_commits: false,
                reason: Some("same exact instant".to_owned()),
            },
            lead,
            ts("2026-12-20T13:02:25.500Z"),
        )
        .unwrap();

    let eval_now = ts("2026-12-20T13:05:00Z");
    let exp_before = explain_task_timeline(
        tmp.path(),
        &TaskTimelineRequest::for_task(t_before, eval_now),
    )
    .unwrap();
    assert_eq!(
        exp_before.reconciliation.order,
        ReconciliationOrder::CompletedBeforeLanding
    );
    assert_eq!(exp_before.reconciliation.reconciliation_delay_secs, Some(0));
    assert_eq!(
        exp_before.reconciliation.landing_lag_after_completion_secs,
        Some(0)
    );

    let exp_after = explain_task_timeline(
        tmp.path(),
        &TaskTimelineRequest::for_task(t_after, eval_now),
    )
    .unwrap();
    assert_eq!(
        exp_after.reconciliation.order,
        ReconciliationOrder::CompletedAfterLanding
    );
    assert_eq!(exp_after.reconciliation.reconciliation_delay_secs, Some(0));
    assert_eq!(
        exp_after.reconciliation.landing_lag_after_completion_secs,
        Some(0)
    );

    let exp_exact = explain_task_timeline(
        tmp.path(),
        &TaskTimelineRequest::for_task(t_exact, eval_now),
    )
    .unwrap();
    assert_eq!(
        exp_exact.reconciliation.order,
        ReconciliationOrder::Simultaneous
    );
    assert_eq!(exp_exact.reconciliation.reconciliation_delay_secs, Some(0));
    assert_eq!(
        exp_exact.reconciliation.landing_lag_after_completion_secs,
        Some(0)
    );
}
