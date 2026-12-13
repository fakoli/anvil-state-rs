#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};

use anvil_core::{
    ActiveClaimRef, ActorId, ArtifactAssertion, ArtifactFormat, AssertionValue,
    AttemptClaimSnapshot, AttemptEvidenceSnapshot, AttemptViewInput, CapturedCommandProof, ClaimId,
    ClaimStatus, CommandProof, DependencyEdit, DependencyError, DependencyGraph, DriftClaimRef,
    DriftInputs, DriftKind, DriftTaskRef, EventId, EvidencePreflightInput,
    EvidenceSubmissionRecord, GovernorConfig, OfferCandidate, OfferRequest, PacketClaimRef,
    PacketDecisionRef, PacketDependencyRef, PacketVariant, ParsedAssumption, ParsedFeature, PrdId,
    Predicate, PredicateOp, PreflightProblem, ProofId, ProofKind, RejectionCategory,
    RejectionDerivationInput, RejectionProcessPredicate, RejectionQualityFindingCode,
    RejectionReasonCode, RequiredProofSpec, ReviewDecisionRecord, ReviewOutcome, ReviewTier,
    ReviewTierThresholds, RiskCeiling, ScoringInput, TaskClaimKind, TaskClaimSpec, TaskId,
    TaskPriority, TaskScore, TaskStatus, TaskType, Timestamp, VerificationContract, WithholdReason,
    WorkPacketInput, apply_dependency_edits, canonical_json_bytes, derive_review_tier,
    derive_task_rejection_provenance, detect_cycle, diagnose_local_drift, diagnose_next_offer,
    is_lightweight, project_evidence_preflight, relevant_assumptions, render_attempt_view,
    render_work_packet, require_complete_score, score_task, within_risk_ceiling,
};
use proptest::prelude::*;

fn ts(s: &str) -> Timestamp {
    s.parse().unwrap()
}

fn tid(s: &str) -> TaskId {
    TaskId::new(s).unwrap()
}

fn aid(s: &str) -> ActorId {
    ActorId::new(s).unwrap()
}

fn cid(s: &str) -> ClaimId {
    ClaimId::new(format!("CLM-{s}")).unwrap()
}

fn eid(n: u32) -> EventId {
    EventId::new(format!("E-{n:012x}")).unwrap()
}

fn pid(s: &str) -> PrdId {
    PrdId::new(format!("PRD-{s}")).unwrap()
}

fn prfid(s: &str) -> ProofId {
    ProofId::new(format!("PRF-{s}")).unwrap()
}

fn hex64(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

#[test]
fn planning_scoring_computes_all_six_dims_clamped_and_unconfirmed_by_default() {
    let small = ScoringInput {
        title: "Add helper".to_owned(),
        description: "Add a small formatting helper.".to_owned(),
        likely_files: vec!["docs/notes.md".to_owned()],
        dependencies: vec![],
        conflict_groups: vec![],
        acceptance_criteria: vec!["Helper formats values deterministically.".to_owned()],
    };
    let small_score = score_task(&small);
    let complete = require_complete_score(&small_score).unwrap();
    assert_eq!(complete.complexity, 2);
    assert_eq!(complete.parallelizability, 4);
    assert_eq!(complete.context_load, 2);
    assert_eq!(complete.blast_radius, 2);
    assert_eq!(complete.review_risk, 2);
    assert_eq!(complete.agent_suitability, 4);
    assert!(!small_score.blast_radius_confirmed);
    assert!(!small_score.review_risk_confirmed);
    assert!(!small_score.explanation.is_empty());

    // Heuristic low scores MUST NOT pass a risk ceiling until confirmed (frontier-only default)
    let low_ceiling = RiskCeiling {
        max_blast: Some(2),
        max_review_risk: Some(2),
    };
    assert!(!within_risk_ceiling(&small_score, &low_ceiling));
    assert!(within_risk_ceiling(&small_score, &RiskCeiling::default()));

    // Review tier: unconfirmed fast-lane stays Standard (never Light)
    let thresholds = ReviewTierThresholds::default();
    assert!(is_lightweight(&small_score, &thresholds));
    assert_eq!(
        derive_review_tier(&small_score, &thresholds),
        ReviewTier::Standard
    );

    // Once explicitly confirmed, both risk ceiling and Light review tier unlock
    let mut confirmed_small = small_score.clone();
    confirmed_small.blast_radius_confirmed = true;
    confirmed_small.review_risk_confirmed = true;
    assert!(within_risk_ceiling(&confirmed_small, &low_ceiling));
    assert_eq!(
        derive_review_tier(&confirmed_small, &thresholds),
        ReviewTier::Light
    );

    // Unscored task fails safe to Max review tier and fails risk ceiling
    let unscored = TaskScore::default();
    assert!(require_complete_score(&unscored).is_err());
    assert_eq!(derive_review_tier(&unscored, &thresholds), ReviewTier::Max);
    assert!(!within_risk_ceiling(&unscored, &low_ceiling));

    // High-risk security/schema/public-API refactor task
    let high_risk = ScoringInput {
        title: "Migrate auth schema".to_owned(),
        description: format!(
            "Refactor and migrate core architecture. {}",
            "word ".repeat(205)
        ),
        likely_files: vec![
            "crates/anvil-store/src/schema.rs".to_owned(),
            "crates/anvil-cli/src/main.rs".to_owned(),
            "crates/anvil-core/src/lib.rs".to_owned(),
            "crates/anvil-core/src/config.rs".to_owned(),
            "crates/anvil-core/tests/t.rs".to_owned(),
        ],
        dependencies: vec![tid("T001"), tid("T002"), tid("T003")],
        conflict_groups: vec!["cg-1".to_owned(), "cg-2".to_owned()],
        acceptance_criteria: vec![
            "Authentication and permission checks reject invalid tokens.".to_owned(),
        ],
    };
    let hr_score = score_task(&high_risk);
    let hr_complete = require_complete_score(&hr_score).unwrap();
    assert_eq!(hr_complete.complexity, 5);
    assert_eq!(hr_complete.parallelizability, 1);
    assert_eq!(hr_complete.context_load, 4);
    assert_eq!(hr_complete.blast_radius, 5);
    assert_eq!(hr_complete.review_risk, 5);
    assert_eq!(hr_complete.agent_suitability, 1);
    assert_eq!(derive_review_tier(&hr_score, &thresholds), ReviewTier::Max);

    // Zero-file task gets context_load = 5 (agent must discover)
    let discovery = ScoringInput {
        title: "Investigate bug".to_owned(),
        description: "Find root cause.".to_owned(),
        ..ScoringInput::default()
    };
    assert_eq!(score_task(&discovery).context_load, Some(5));

    // Out-of-range score rejected by require_complete_score
    let mut bad = small_score.clone();
    bad.complexity = Some(6);
    assert!(require_complete_score(&bad).is_err());

    assert!(canonical_json_bytes(&confirmed_small).is_ok());
}

#[test]
fn planning_dependency_batch_edits_are_atomic_and_reject_any_cycle() {
    let mut edges = BTreeMap::new();
    edges.insert(tid("T001"), BTreeSet::new());
    edges.insert(tid("T002"), BTreeSet::from([tid("T001")]));
    edges.insert(tid("T003"), BTreeSet::from([tid("T002")]));
    edges.insert(tid("T004"), BTreeSet::new());
    let graph = DependencyGraph { edges };
    let original = graph.clone();

    // Valid batch adding T004 -> T001
    let updated = apply_dependency_edits(
        &graph,
        &[DependencyEdit::Add {
            task_id: tid("T004"),
            depends_on: tid("T001"),
        }],
    )
    .unwrap();
    assert!(updated.edges[&tid("T004")].contains(&tid("T001")));
    assert_eq!(graph, original);
    assert!(detect_cycle(&updated).is_none());

    // Batch with a valid edit PLUS a transitive 3-node cycle (T001 -> T003 -> T002 -> T001)
    // MUST reject the entire batch and leave original graph unchanged!
    let err = apply_dependency_edits(
        &graph,
        &[
            DependencyEdit::Add {
                task_id: tid("T004"),
                depends_on: tid("T001"),
            },
            DependencyEdit::Add {
                task_id: tid("T001"),
                depends_on: tid("T003"),
            },
        ],
    )
    .unwrap_err();
    match err {
        DependencyError::CycleDetected { cycle } => {
            assert!(
                cycle.len() >= 4,
                "expected 3-node cycle loop, got {cycle:?}"
            );
            assert_eq!(cycle.first(), cycle.last());
        }
        other => panic!("expected CycleDetected, got {other:?}"),
    }
    assert_eq!(graph, original);

    // Self-dependency MUST be rejected
    let self_err = apply_dependency_edits(
        &graph,
        &[DependencyEdit::Add {
            task_id: tid("T004"),
            depends_on: tid("T004"),
        }],
    )
    .unwrap_err();
    assert!(matches!(self_err, DependencyError::SelfDependency { .. }));

    // Unknown task MUST be rejected
    let unknown_err = apply_dependency_edits(
        &graph,
        &[DependencyEdit::Add {
            task_id: tid("T004"),
            depends_on: tid("T999"),
        }],
    )
    .unwrap_err();
    assert!(matches!(unknown_err, DependencyError::UnknownTask { .. }));

    // Atomic direction-reversal batch: remove T002 -> T001 AND add T001 -> T002 in ONE batch succeeds
    let reversed = apply_dependency_edits(
        &graph,
        &[
            DependencyEdit::Remove {
                task_id: tid("T002"),
                depends_on: tid("T001"),
            },
            DependencyEdit::Add {
                task_id: tid("T001"),
                depends_on: tid("T002"),
            },
        ],
    )
    .unwrap();
    assert!(reversed.edges[&tid("T001")].contains(&tid("T002")));
    assert!(!reversed.edges[&tid("T002")].contains(&tid("T001")));
    assert!(detect_cycle(&reversed).is_none());
}

#[test]
fn planning_rejection_provenance_derives_quality_evidence_resubmission_and_process() {
    // 1. Verified incomplete evidence with zero quality findings -> evidence_resubmission (excluded)
    let ev_resub = derive_task_rejection_provenance(&RejectionDerivationInput {
        claim_id: cid("C100"),
        review_attempt_id: "EV-001".to_owned(),
        supporting_evidence_digest: hex64('a'),
        reason_code: RejectionReasonCode::EvidenceIncomplete,
        quality_findings: vec![],
        evidence_gate_passed: false,
        claim_is_stale: false,
        claim_is_force_released: false,
    })
    .unwrap();
    assert_eq!(ev_resub.category, RejectionCategory::EvidenceResubmission);
    assert!(!ev_resub.counts_toward_accept_rate);
    assert!(ev_resub.matched_process_predicate.is_none());
    ev_resub.validate().unwrap();

    // 2. Quality findings ALWAYS win over evidence_incomplete / stale claim
    let findings_win = derive_task_rejection_provenance(&RejectionDerivationInput {
        claim_id: cid("C101"),
        review_attempt_id: "EV-002".to_owned(),
        supporting_evidence_digest: hex64('b'),
        reason_code: RejectionReasonCode::EvidenceIncomplete,
        quality_findings: vec![RejectionQualityFindingCode::Correctness],
        evidence_gate_passed: false,
        claim_is_stale: true,
        claim_is_force_released: false,
    })
    .unwrap();
    assert_eq!(findings_win.category, RejectionCategory::Quality);
    assert!(findings_win.counts_toward_accept_rate);
    assert!(findings_win.matched_process_predicate.is_none());
    findings_win.validate().unwrap();

    // 3. Unproven EvidenceIncomplete (when gate actually passed) fails safe to Quality
    let unproven_ev = derive_task_rejection_provenance(&RejectionDerivationInput {
        claim_id: cid("C102"),
        review_attempt_id: "EV-003".to_owned(),
        supporting_evidence_digest: hex64('c'),
        reason_code: RejectionReasonCode::EvidenceIncomplete,
        quality_findings: vec![],
        evidence_gate_passed: true,
        claim_is_stale: false,
        claim_is_force_released: false,
    })
    .unwrap();
    assert_eq!(unproven_ev.category, RejectionCategory::Quality);
    assert!(unproven_ev.counts_toward_accept_rate);

    // 4. Verified process rejection (claim stale / force-released / bundle review pending)
    let proc_stale = derive_task_rejection_provenance(&RejectionDerivationInput {
        claim_id: cid("C103"),
        review_attempt_id: "EV-004".to_owned(),
        supporting_evidence_digest: hex64('d'),
        reason_code: RejectionReasonCode::ClaimStale,
        quality_findings: vec![],
        evidence_gate_passed: true,
        claim_is_stale: true,
        claim_is_force_released: false,
    })
    .unwrap();
    assert_eq!(proc_stale.category, RejectionCategory::Process);
    assert_eq!(
        proc_stale.matched_process_predicate,
        Some(RejectionProcessPredicate::ClaimStatusStale)
    );
    assert!(!proc_stale.counts_toward_accept_rate);
    proc_stale.validate().unwrap();

    // Unproven ClaimStale (claim was NOT stale) fails safe to Quality
    let unproven_stale = derive_task_rejection_provenance(&RejectionDerivationInput {
        claim_id: cid("C104"),
        review_attempt_id: "EV-005".to_owned(),
        supporting_evidence_digest: hex64('e'),
        reason_code: RejectionReasonCode::ClaimStale,
        quality_findings: vec![],
        evidence_gate_passed: true,
        claim_is_stale: false,
        claim_is_force_released: false,
    })
    .unwrap();
    assert_eq!(unproven_stale.category, RejectionCategory::Quality);
    assert!(unproven_stale.counts_toward_accept_rate);

    // Tampered provenance fails validate()
    let mut tampered = findings_win.clone();
    tampered.counts_toward_accept_rate = false;
    assert!(tampered.validate().is_err());

    // Duplicate quality findings rejected
    assert!(
        derive_task_rejection_provenance(&RejectionDerivationInput {
            claim_id: cid("C105"),
            review_attempt_id: "EV-006".to_owned(),
            supporting_evidence_digest: hex64('f'),
            reason_code: RejectionReasonCode::QualityFindings,
            quality_findings: vec![
                RejectionQualityFindingCode::Security,
                RejectionQualityFindingCode::Security,
            ],
            evidence_gate_passed: true,
            claim_is_stale: false,
            claim_is_force_released: false,
        })
        .is_err()
    );

    assert!(canonical_json_bytes(&ev_resub).is_ok());
    assert!(canonical_json_bytes(&proc_stale).is_ok());
}

fn confirmed_score(complexity: u8, blast: u8, risk: u8) -> TaskScore {
    TaskScore {
        complexity: Some(complexity),
        parallelizability: Some(4),
        context_load: Some(2),
        blast_radius: Some(blast),
        review_risk: Some(risk),
        agent_suitability: Some(6 - complexity),
        explanation: "confirmed".to_owned(),
        blast_radius_confirmed: true,
        review_risk_confirmed: true,
    }
}

#[test]
fn planning_governor_and_risk_ceiling_gate_pull_offers_with_explicit_withhold_reasons() {
    let now = ts("2026-12-08T12:00:00Z");
    let t_done = OfferCandidate {
        id: tid("T001"),
        prd_id: pid("default"),
        status: TaskStatus::Done,
        priority: TaskPriority::High,
        task_type: TaskType::Feature,
        scores: confirmed_score(2, 2, 2),
        dependencies: vec![],
        conflict_groups: vec![],
        created_at: ts("2026-12-01T00:00:00Z"),
    };
    let t_shared_active = OfferCandidate {
        id: tid("T002"),
        prd_id: pid("v0-2"),
        status: TaskStatus::Claimed,
        priority: TaskPriority::High,
        task_type: TaskType::Feature,
        scores: confirmed_score(2, 2, 2),
        dependencies: vec![],
        conflict_groups: vec!["cg-shared".to_owned()],
        created_at: ts("2026-12-01T01:00:00Z"),
    };
    let t_conflict_blocked = OfferCandidate {
        id: tid("T003"),
        prd_id: pid("default"),
        status: TaskStatus::Ready,
        priority: TaskPriority::Critical,
        task_type: TaskType::Feature,
        scores: confirmed_score(1, 1, 1),
        dependencies: vec![tid("T001")],
        conflict_groups: vec!["cg-shared".to_owned()],
        created_at: ts("2026-12-01T02:00:00Z"),
    };
    let t_unconfirmed = OfferCandidate {
        id: tid("T004"),
        prd_id: pid("default"),
        status: TaskStatus::Ready,
        priority: TaskPriority::High,
        task_type: TaskType::Feature,
        scores: TaskScore {
            blast_radius_confirmed: false,
            review_risk_confirmed: false,
            ..confirmed_score(1, 1, 1)
        },
        dependencies: vec![tid("T001")],
        conflict_groups: vec![],
        created_at: ts("2026-12-01T03:00:00Z"),
    };
    let t_confirmed_ok = OfferCandidate {
        id: tid("T005"),
        prd_id: pid("default"),
        status: TaskStatus::Ready,
        priority: TaskPriority::Medium,
        task_type: TaskType::Feature,
        scores: confirmed_score(2, 2, 2),
        dependencies: vec![tid("T001")],
        conflict_groups: vec![],
        created_at: ts("2026-12-01T04:00:00Z"),
    };

    let active_claims = vec![ActiveClaimRef {
        claim_id: cid("C200"),
        task_id: tid("T002"),
        claimed_by: aid("peer-agent"),
        lease_expires_at: ts("2026-12-08T16:00:00Z"),
    }];
    let all_tasks = vec![
        t_done.clone(),
        t_shared_active.clone(),
        t_conflict_blocked.clone(),
        t_unconfirmed.clone(),
        t_confirmed_ok.clone(),
    ];

    // 1. Cross-PRD conflict skips T003; risk ceiling skips unconfirmed T004; selects confirmed T005!
    let req_ceiling = OfferRequest {
        actor: aid("local-runner"),
        as_of: now,
        prd_id: Some(pid("default")),
        task_type: None,
        risk_ceiling: RiskCeiling {
            max_blast: Some(2),
            max_review_risk: Some(2),
        },
        governor: Some(GovernorConfig::default()),
    };
    let diag = diagnose_next_offer(&req_ceiling, &all_tasks, &active_claims, &[], &[]).unwrap();
    assert_eq!(diag.task_id, Some(tid("T005")));
    assert_eq!(diag.withheld_reason, None);
    assert!(canonical_json_bytes(&diag).is_ok());

    for (reserved, candidate, expected) in [
        ("file:src", "file:src/lib.rs", None),
        ("file:src/lib.rs", "file:src", None),
        ("file:src", "file:src2/lib.rs", Some(tid("T003"))),
        ("file:src/lib.rs", "file:src/main.rs", Some(tid("T003"))),
        ("build", "build-assets", Some(tid("T003"))),
    ] {
        let mut active = t_shared_active.clone();
        active.conflict_groups = vec![reserved.to_owned()];
        let mut ready = t_conflict_blocked.clone();
        ready.conflict_groups = vec![candidate.to_owned()];
        let result = diagnose_next_offer(
            &req_ceiling,
            &[t_done.clone(), active, ready],
            &active_claims,
            &[],
            &[],
        )
        .unwrap();
        assert_eq!(result.task_id, expected, "{reserved} vs {candidate}");
    }

    // 2. If only unconfirmed T004 is structurally eligible under risk ceiling -> WithholdReason::RiskCeiling
    let only_unconfirmed = vec![t_done.clone(), t_unconfirmed.clone()];
    let diag_risk = diagnose_next_offer(&req_ceiling, &only_unconfirmed, &[], &[], &[]).unwrap();
    assert_eq!(diag_risk.task_id, None);
    assert_eq!(diag_risk.withheld_reason, Some(WithholdReason::RiskCeiling));

    // 3. ReviewQueueSaturated when needs_review depth >= cap
    let mut needs_review_task = t_confirmed_ok.clone();
    needs_review_task.id = tid("T090");
    needs_review_task.status = TaskStatus::NeedsReview;
    let sat_req = OfferRequest {
        governor: Some(GovernorConfig {
            needs_review_cap: 1,
            ..GovernorConfig::default()
        }),
        ..req_ceiling.clone()
    };
    let diag_sat = diagnose_next_offer(
        &sat_req,
        &[t_done.clone(), t_confirmed_ok.clone(), needs_review_task],
        &[],
        &[],
        &[],
    )
    .unwrap();
    assert_eq!(diag_sat.task_id, None);
    assert_eq!(
        diag_sat.withheld_reason,
        Some(WithholdReason::ReviewQueueSaturated)
    );
    assert!(diag_sat.governor.as_ref().unwrap().offer_throttled);

    // 4. ActorBelowFloor: 3 accepted + 1 quality reject = 75% (< 80% floor) -> ActorBelowFloor;
    //    evidence_resubmission & process rejections MUST NOT count against runner accept rate!
    let ev_resub_prov = derive_task_rejection_provenance(&RejectionDerivationInput {
        claim_id: cid("C300"),
        review_attempt_id: "EV-300".to_owned(),
        supporting_evidence_digest: hex64('1'),
        reason_code: RejectionReasonCode::EvidenceIncomplete,
        quality_findings: vec![],
        evidence_gate_passed: false,
        claim_is_stale: false,
        claim_is_force_released: false,
    })
    .unwrap();
    let proc_prov = derive_task_rejection_provenance(&RejectionDerivationInput {
        claim_id: cid("C301"),
        review_attempt_id: "EV-301".to_owned(),
        supporting_evidence_digest: hex64('2'),
        reason_code: RejectionReasonCode::ClaimStale,
        quality_findings: vec![],
        evidence_gate_passed: true,
        claim_is_stale: true,
        claim_is_force_released: false,
    })
    .unwrap();

    // Submissions for rework attribution: runner A submits at 09:00 (rejected at 09:30),
    // runner B submits at 10:00 (accepted at 10:30).
    let submissions = vec![
        EvidenceSubmissionRecord {
            task_id: tid("T010"),
            evidence_id: "E1".to_owned(),
            submitted_by: aid("runner-a"),
            submitted_at: ts("2026-12-08T09:00:00Z"),
        },
        EvidenceSubmissionRecord {
            task_id: tid("T010"),
            evidence_id: "E2".to_owned(),
            submitted_by: aid("runner-b"),
            submitted_at: ts("2026-12-08T10:00:00Z"),
        },
    ];
    let decisions = vec![
        ReviewDecisionRecord {
            task_id: tid("T010"),
            outcome: ReviewOutcome::Rejected,
            decided_at: ts("2026-12-08T09:30:00Z"),
            event_id: eid(1),
            work_actor: None,
            rejection: None, // legacy uncategorized rejection counts as quality
        },
        ReviewDecisionRecord {
            task_id: tid("T010"),
            outcome: ReviewOutcome::Accepted,
            decided_at: ts("2026-12-08T10:30:00Z"),
            event_id: eid(2),
            work_actor: None,
            rejection: None,
        },
        // Non-counting rejections on runner-b MUST NOT lower runner-b's 100% rate
        ReviewDecisionRecord {
            task_id: tid("T011"),
            outcome: ReviewOutcome::Rejected,
            decided_at: ts("2026-12-08T11:00:00Z"),
            event_id: eid(3),
            work_actor: Some(aid("runner-b")),
            rejection: Some(ev_resub_prov.clone()),
        },
        ReviewDecisionRecord {
            task_id: tid("T012"),
            outcome: ReviewOutcome::Rejected,
            decided_at: ts("2026-12-08T11:05:00Z"),
            event_id: eid(4),
            work_actor: Some(aid("runner-b")),
            rejection: Some(proc_prov),
        },
    ];

    let req_a = OfferRequest {
        actor: aid("runner-a"),
        ..req_ceiling.clone()
    };
    let diag_a = diagnose_next_offer(
        &req_a,
        &[t_done.clone(), t_confirmed_ok.clone()],
        &[],
        &decisions,
        &submissions,
    )
    .unwrap();
    assert_eq!(diag_a.task_id, None);
    assert_eq!(
        diag_a.withheld_reason,
        Some(WithholdReason::ActorBelowFloor)
    );
    assert_eq!(diag_a.governor.as_ref().unwrap().numerator, 0);
    assert_eq!(diag_a.governor.as_ref().unwrap().denominator, 1);

    let req_b = OfferRequest {
        actor: aid("runner-b"),
        ..req_ceiling.clone()
    };
    let diag_b = diagnose_next_offer(
        &req_b,
        &[t_done.clone(), t_confirmed_ok.clone()],
        &[],
        &decisions,
        &submissions,
    )
    .unwrap();
    assert_eq!(diag_b.task_id, Some(tid("T005")));
    assert_eq!(diag_b.governor.as_ref().unwrap().numerator, 1);
    assert_eq!(diag_b.governor.as_ref().unwrap().denominator, 1);
    assert_eq!(diag_b.governor.as_ref().unwrap().rate_bps, Some(10_000));

    // 5. Task escalation: 3 quality rejections on T005 escalates floor to 95% ->
    //    blocks new runner (0 history) with TaskAcceptRateFloor + governor_task_id = Some(T005),
    //    allows proven 100% runner-b!
    let escalated_decisions = vec![
        ReviewDecisionRecord {
            task_id: tid("T005"),
            outcome: ReviewOutcome::Rejected,
            decided_at: ts("2026-12-08T08:00:00Z"),
            event_id: eid(10),
            work_actor: Some(aid("other-runner")),
            rejection: None,
        },
        ReviewDecisionRecord {
            task_id: tid("T005"),
            outcome: ReviewOutcome::Rejected,
            decided_at: ts("2026-12-08T09:00:00Z"),
            event_id: eid(11),
            work_actor: Some(aid("other-runner")),
            rejection: None,
        },
        ReviewDecisionRecord {
            task_id: tid("T005"),
            outcome: ReviewOutcome::Rejected,
            decided_at: ts("2026-12-08T10:00:00Z"),
            event_id: eid(12),
            work_actor: Some(aid("other-runner")),
            rejection: None,
        },
        ReviewDecisionRecord {
            task_id: tid("T010"),
            outcome: ReviewOutcome::Accepted,
            decided_at: ts("2026-12-08T10:30:00Z"),
            event_id: eid(13),
            work_actor: Some(aid("runner-b")),
            rejection: None,
        },
    ];
    let req_new = OfferRequest {
        actor: aid("brand-new-runner"),
        ..req_ceiling.clone()
    };
    let diag_esc = diagnose_next_offer(
        &req_new,
        &[t_done.clone(), t_confirmed_ok.clone()],
        &[],
        &escalated_decisions,
        &[],
    )
    .unwrap();
    assert_eq!(diag_esc.task_id, None);
    assert_eq!(
        diag_esc.withheld_reason,
        Some(WithholdReason::TaskAcceptRateFloor)
    );
    assert_eq!(diag_esc.governor_task_id, Some(tid("T005")));
    assert_eq!(diag_esc.governor.as_ref().unwrap().floor_bps, 9_500);

    let diag_proven = diagnose_next_offer(
        &req_b,
        &[t_done, t_confirmed_ok],
        &[],
        &escalated_decisions,
        &[],
    )
    .unwrap();
    assert_eq!(diag_proven.task_id, Some(tid("T005")));
}

#[test]
fn planning_three_source_drift_detects_all_five_local_kinds_read_only() {
    let now = ts("2026-12-08T12:00:00Z");
    let inputs = DriftInputs {
        as_of: now,
        tasks: vec![
            DriftTaskRef {
                id: tid("T001"),
                status: TaskStatus::Done,
                likely_files: vec![
                    "crates/anvil-core/src/present.rs".to_owned(),
                    "crates/anvil-core/src/vanished.rs".to_owned(),
                ],
            },
            DriftTaskRef {
                id: tid("T002"),
                status: TaskStatus::Claimed,
                likely_files: vec!["crates/anvil-core/src/present.rs".to_owned()],
            },
        ],
        claims: vec![DriftClaimRef {
            claim_id: cid("C400"),
            task_id: tid("T002"),
            status: ClaimStatus::Active,
            lease_expires_at: ts("2026-12-08T11:00:00Z"), // expired -> StaleClaim
            branch: Some("agent/t002-active".to_owned()),
            worktree_path: Some("/workspace/wt-t002".to_owned()),
        }],
        agent_branches: vec![
            "agent/t002-active".to_owned(),
            "agent/t099-orphan".to_owned(),
        ],
        git_worktrees: vec![
            "/workspace/wt-t002".to_owned(),
            "/workspace/wt-t099".to_owned(),
        ],
        packet_task_ids: vec![tid("T002"), tid("T001"), tid("T099")],
        existing_files: BTreeSet::from(["crates/anvil-core/src/present.rs".to_owned()]),
    };

    let report = diagnose_local_drift(&inputs);
    assert!(report.read_only);
    let kinds: BTreeSet<DriftKind> = report.discrepancies.iter().map(|d| d.kind).collect();
    assert!(kinds.contains(&DriftKind::OrphanBranch));
    assert!(kinds.contains(&DriftKind::OrphanWorktree));
    assert!(kinds.contains(&DriftKind::OrphanPacket));
    assert!(kinds.contains(&DriftKind::StaleClaim));
    assert!(kinds.contains(&DriftKind::MissingExpectedFile));
    assert_eq!(report.summary.total, report.discrepancies.len());

    // Deterministic ordering by (kind, target_id)
    let keys: Vec<(DriftKind, &str)> = report
        .discrepancies
        .iter()
        .map(|d| (d.kind, d.target_id.as_str()))
        .collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(keys, sorted);
    assert!(canonical_json_bytes(&report).is_ok());

    // Clean aligned workspace yields zero drift
    let clean = DriftInputs {
        as_of: ts("2026-12-08T10:00:00Z"),
        tasks: vec![DriftTaskRef {
            id: tid("T002"),
            status: TaskStatus::Claimed,
            likely_files: vec!["crates/anvil-core/src/present.rs".to_owned()],
        }],
        claims: vec![DriftClaimRef {
            claim_id: cid("C400"),
            task_id: tid("T002"),
            status: ClaimStatus::Active,
            lease_expires_at: ts("2026-12-08T14:00:00Z"),
            branch: Some("agent/t002-active".to_owned()),
            worktree_path: Some("/workspace/wt-t002".to_owned()),
        }],
        agent_branches: vec!["agent/t002-active".to_owned()],
        git_worktrees: vec!["/workspace/wt-t002".to_owned()],
        packet_task_ids: vec![tid("T002")],
        existing_files: BTreeSet::from(["crates/anvil-core/src/present.rs".to_owned()]),
    };
    let clean_report = diagnose_local_drift(&clean);
    assert_eq!(clean_report.summary.total, 0);
}

#[test]
fn planning_compact_work_packet_preserves_verification_proofs_and_scoped_assumptions() {
    let feature = ParsedFeature {
        id: "F004".to_owned(),
        title: "Offline Planning & Packets".to_owned(),
        description: "Deterministic scoring and packets.".to_owned(),
        requirements: vec!["R010".to_owned(), "R011".to_owned()],
        line: 40,
    };
    let assumptions = vec![
        ParsedAssumption {
            id: "A001".to_owned(),
            statement: "Global zero-network invariant.".to_owned(),
            rationale: "Deterministic offline builds.".to_owned(),
            requirements: vec![],
            line: 20,
        },
        ParsedAssumption {
            id: "A002".to_owned(),
            statement: "Scoring matches R010 rules.".to_owned(),
            rationale: "Avoids heuristic drift.".to_owned(),
            requirements: vec!["R010".to_owned()],
            line: 24,
        },
        ParsedAssumption {
            id: "A003".to_owned(),
            statement: "Unrelated UI assumption.".to_owned(),
            rationale: "Applies only to R099.".to_owned(),
            requirements: vec!["R099".to_owned()],
            line: 28,
        },
    ];

    let scoped = relevant_assumptions(&assumptions, Some(&feature));
    let scoped_ids: Vec<&str> = scoped.iter().map(|a| a.id.as_str()).collect();
    assert_eq!(scoped_ids, vec!["A001", "A002"]);

    let input = WorkPacketInput {
        unplanned: false,
        task_id: tid("T010"),
        prd_id: pid("default"),
        title: "Render compact work packets".to_owned(),
        status: TaskStatus::Claimed,
        priority: TaskPriority::High,
        task_type: TaskType::Feature,
        description: "Render deterministic compact and full packets.".to_owned(),
        scores: confirmed_score(2, 2, 2), // lightweight + Light review tier!
        feature: Some(feature),
        acceptance_criteria: vec!["Compact packets preserve every constraint.".to_owned()],
        likely_files: vec!["crates/anvil-core/src/packets.rs".to_owned()],
        constraints: vec![
            "Never truncate verification commands or required proofs.".to_owned(),
            "Forbid unsafe code and network I/O.".to_owned(),
        ],
        dependencies: vec![
            PacketDependencyRef {
                id: tid("T002"),
                title: "Pure state machine".to_owned(),
                status: TaskStatus::Done,
            },
            PacketDependencyRef {
                id: tid("T008"),
                title: "Pending sibling".to_owned(),
                status: TaskStatus::Ready,
            },
        ],
        decisions: vec![PacketDecisionRef {
            id: "D001".to_owned(),
            title: "Float-free canonical JSON".to_owned(),
            decision: "Use integer basis points.".to_owned(),
        }],
        prd_assumptions: assumptions,
        verification: VerificationContract {
            required_commands: vec![
                "cargo test -p anvil-core planning".to_owned(),
                "cargo clippy -p anvil-core --all-targets -- -D warnings".to_owned(),
            ],
            ..VerificationContract::default()
        },
        required_proofs: vec![
            RequiredProofSpec {
                kind: ProofKind::Command,
                label: "`cargo test -p anvil-core planning` exits 0".to_owned(),
                command: Some("cargo test -p anvil-core planning".to_owned()),
                passing_exit_codes: vec![0],
            },
            RequiredProofSpec {
                kind: ProofKind::Assertion,
                label: "report.json satisfies packet_complete assertions".to_owned(),
                command: None,
                passing_exit_codes: vec![],
            },
        ],
        required_evidence: vec![
            "Command proofs for every verification command.".to_owned(),
            "Artifact assertion receipt for report.json.".to_owned(),
        ],
        claims: vec![TaskClaimSpec {
            id: "packet_complete".to_owned(),
            kind: TaskClaimKind::BehavioralValidation,
            subject: Some("compact packets".to_owned()),
        }],
        artifact_assertions: vec![ArtifactAssertion {
            artifact: "report.json".to_owned(),
            format: ArtifactFormat::Json,
            claim: Some("packet_complete".to_owned()),
            assertions: vec![Predicate {
                path: "ok".to_owned(),
                op: PredicateOp::Equals,
                value: Some(AssertionValue::Bool(true)),
            }],
            stage_order: vec![],
            stage_path: None,
            must_reach: None,
            must_not_fail_before: None,
        }],
        active_claim: Some(PacketClaimRef {
            claim_id: cid("C32260B7F"),
            claimed_by: aid("rust-builder"),
            generation: 1,
            lease_expires_at: ts("2026-12-08T17:33:25Z"),
            branch: Some("agent/t010-scoring".to_owned()),
            worktree_path: Some("/workspace/wt-t010".to_owned()),
        }),
        thresholds: ReviewTierThresholds::default(),
    };

    let compact = render_work_packet(&input);
    assert_eq!(compact.variant, PacketVariant::Lightweight);
    assert_eq!(compact.review_tier, ReviewTier::Light);
    // Compact packet MUST retain every critical constraint, command, proof, evidence item, claim, assertion, and scoped A###
    assert!(
        compact
            .markdown
            .contains("cargo test -p anvil-core planning")
    );
    assert!(
        compact
            .markdown
            .contains("cargo clippy -p anvil-core --all-targets -- -D warnings")
    );
    assert!(
        compact
            .markdown
            .contains("Never truncate verification commands")
    );
    assert!(
        compact
            .markdown
            .contains("Forbid unsafe code and network I/O.")
    );
    assert!(
        compact
            .markdown
            .contains("Command proofs for every verification command.")
    );
    assert!(
        compact
            .markdown
            .contains("Artifact assertion receipt for report.json.")
    );
    assert!(compact.markdown.contains("packet_complete"));
    assert!(compact.markdown.contains("report.json"));
    assert!(compact.markdown.contains("A001"));
    assert!(compact.markdown.contains("A002"));
    assert!(!compact.markdown.contains("A003"));
    // Ceremonial lifecycle walkthrough omitted in Lightweight variant
    assert!(
        !compact
            .markdown
            .contains("claimed → in_progress → needs_review")
    );
    assert!(canonical_json_bytes(&compact).is_ok());

    // High-blast task switches to Full variant with full update-protocol walkthrough
    let mut full_input = input;
    full_input.scores = confirmed_score(3, 5, 4);
    let full = render_work_packet(&full_input);
    assert_eq!(full.variant, PacketVariant::Full);
    assert_eq!(full.review_tier, ReviewTier::Max);
    assert!(
        full.markdown
            .contains("claimed → in_progress → needs_review")
    );
    assert!(canonical_json_bytes(&full).is_ok());
}

#[test]
fn planning_attempt_view_and_evidence_preflight_enforce_boundaries_and_canonical_digests() {
    let created = ts("2026-12-08T10:00:00Z");
    let now = ts("2026-12-08T11:00:00Z");
    let expires = ts("2026-12-08T14:00:00Z");

    let claim = AttemptClaimSnapshot {
        claim_id: cid("C500"),
        claimed_by: aid("rust-builder"),
        status: ClaimStatus::Active,
        generation: 1,
        created_at: created,
        lease_expires_at: expires,
        released_at: None,
        branch: Some("agent/t010".to_owned()),
        worktree_path: Some("/workspace/wt-t010".to_owned()),
    };

    let attempt = render_attempt_view(&AttemptViewInput {
        task_id: tid("T010"),
        prd_id: pid("default"),
        prd_revision: 5,
        task_status: TaskStatus::InProgress,
        as_of: now,
        current_claim: Some(claim.clone()),
        progress_count: 2,
        latest_evidence: Some(AttemptEvidenceSnapshot {
            evidence_id: "EV-1".to_owned(),
            claim_id: cid("C500"),
            submitted_by: aid("rust-builder"),
            submitted_at: ts("2026-12-08T10:45:00Z"),
            evidence_digest: hex64('9'),
            commands_run: vec!["cargo test -p anvil-core planning".to_owned()],
        }),
        rejections: vec![],
    })
    .unwrap();
    assert!(attempt.advisory_only);
    assert!(attempt.lease_active);
    assert_eq!(attempt.digest_sha256.len(), 64);
    assert!(canonical_json_bytes(&attempt).is_ok());

    let valid_proof_1 = CapturedCommandProof {
        proof: CommandProof {
            id: prfid("001"),
            command: "cargo test -p anvil-core planning".to_owned(),
            exit_code: 0,
            stdout_sha256: hex64('a'),
            stderr_sha256: hex64('b'),
            duration_ms: 120,
            recorded_at: ts("2026-12-08T10:31:00Z"),
            working_dir_rel: None,
        },
        claim_id: cid("C500"),
        task_id: tid("T010"),
        actor: aid("rust-builder"),
        generation: 1,
    };
    let valid_proof_2 = CapturedCommandProof {
        proof: CommandProof {
            id: prfid("002"),
            command: "cargo clippy -p anvil-core --all-targets -- -D warnings".to_owned(),
            exit_code: 0,
            stdout_sha256: hex64('c'),
            stderr_sha256: hex64('d'),
            duration_ms: 250,
            recorded_at: ts("2026-12-08T10:33:00Z"),
            working_dir_rel: None,
        },
        claim_id: cid("C500"),
        task_id: tid("T010"),
        actor: aid("rust-builder"),
        generation: 1,
    };

    let preflight_ok = project_evidence_preflight(&EvidencePreflightInput {
        task_id: tid("T010"),
        prd_id: pid("default"),
        prd_revision: 5,
        verification: VerificationContract {
            required_commands: vec![
                "cargo test -p anvil-core planning".to_owned(),
                "cargo clippy -p anvil-core --all-targets -- -D warnings".to_owned(),
            ],
            ..VerificationContract::default()
        },
        claim: Some(claim.clone()),
        claim_prd_id: Some(pid("default")),
        claim_prd_revision: Some(5),
        as_of: now,
        captured_proofs: vec![valid_proof_1.clone(), valid_proof_2.clone()],
    })
    .unwrap();
    assert!(preflight_ok.advisory_only);
    assert!(preflight_ok.ready_to_submit);
    assert!(preflight_ok.problems.is_empty());
    assert!(preflight_ok.coverage.iter().all(|c| c.satisfied));
    assert_eq!(preflight_ok.digest_sha256.len(), 64);
    assert!(canonical_json_bytes(&preflight_ok).is_ok());

    // Wrong actor attribution MUST fail closed (0 satisfied coverage)
    let mut wrong_actor_proof = valid_proof_1.clone();
    wrong_actor_proof.actor = aid("impostor");
    let preflight_bad_attr = project_evidence_preflight(&EvidencePreflightInput {
        task_id: tid("T010"),
        prd_id: pid("default"),
        prd_revision: 5,
        verification: VerificationContract {
            required_commands: vec!["cargo test -p anvil-core planning".to_owned()],
            ..VerificationContract::default()
        },
        claim: Some(claim.clone()),
        claim_prd_id: Some(pid("default")),
        claim_prd_revision: Some(5),
        as_of: now,
        captured_proofs: vec![wrong_actor_proof],
    })
    .unwrap();
    assert!(!preflight_bad_attr.ready_to_submit);
    assert!(
        preflight_bad_attr
            .problems
            .contains(&PreflightProblem::AttributionMismatch)
    );
    assert!(preflight_bad_attr.coverage.iter().all(|c| !c.satisfied));

    // Expired claim MUST fail closed with ClaimOutsideLease
    let preflight_expired = project_evidence_preflight(&EvidencePreflightInput {
        task_id: tid("T010"),
        prd_id: pid("default"),
        prd_revision: 5,
        verification: VerificationContract {
            required_commands: vec!["cargo test -p anvil-core planning".to_owned()],
            ..VerificationContract::default()
        },
        claim: Some(claim.clone()),
        claim_prd_id: Some(pid("default")),
        claim_prd_revision: Some(5),
        as_of: ts("2026-12-08T15:00:00Z"),
        captured_proofs: vec![valid_proof_1.clone()],
    })
    .unwrap();
    assert!(!preflight_expired.ready_to_submit);
    assert!(
        preflight_expired
            .problems
            .contains(&PreflightProblem::ClaimOutsideLease)
    );
    assert!(preflight_expired.coverage.iter().all(|c| !c.satisfied));

    // Duplicate proof ID, future timestamp, malformed SHA-256 hex, non-zero exit code, and PRD mismatch all fail closed
    let mut bad_hex = valid_proof_1.clone();
    bad_hex.proof.stdout_sha256 = "not-hex".to_owned();
    let mut future_proof = valid_proof_1.clone();
    future_proof.proof.id = prfid("003");
    future_proof.proof.recorded_at = ts("2026-12-08T11:30:00Z"); // > as_of (11:00)
    let mut failed_cmd = valid_proof_2.clone();
    failed_cmd.proof.id = prfid("004");
    failed_cmd.proof.exit_code = 1;

    let preflight_multi_fail = project_evidence_preflight(&EvidencePreflightInput {
        task_id: tid("T010"),
        prd_id: pid("default"),
        prd_revision: 5,
        verification: VerificationContract {
            required_commands: vec![
                "cargo test -p anvil-core planning".to_owned(),
                "cargo clippy -p anvil-core --all-targets -- -D warnings".to_owned(),
            ],
            ..VerificationContract::default()
        },
        claim: Some(claim),
        claim_prd_id: Some(pid("default")),
        claim_prd_revision: Some(4), // stale PRD revision
        as_of: ts("2026-12-08T11:00:00Z"),
        captured_proofs: vec![valid_proof_1.clone(), bad_hex, future_proof, failed_cmd],
    })
    .unwrap();
    assert!(!preflight_multi_fail.ready_to_submit);
    assert!(
        preflight_multi_fail
            .problems
            .contains(&PreflightProblem::ClaimPrdMismatch)
    );
    assert!(
        preflight_multi_fail
            .problems
            .contains(&PreflightProblem::DuplicateProof)
    );
    assert!(
        preflight_multi_fail
            .problems
            .contains(&PreflightProblem::MalformedProof)
    );
    assert!(
        preflight_multi_fail
            .problems
            .contains(&PreflightProblem::CaptureOutsideBoundary)
    );
    assert!(
        preflight_multi_fail
            .problems
            .contains(&PreflightProblem::RequiredCommandProofMissing)
    );
    assert!(preflight_multi_fail.coverage.iter().all(|c| !c.satisfied));
}

#[test]
fn planning_edge_cases_deep_dag_window_expiry_equal_escalation_floor_and_accepted_rejection() {
    // 1. Deep 400-node DAG cycle detection runs linearly without stack overflow
    let mut edges = BTreeMap::new();
    for i in 1..=400 {
        let mut deps = BTreeSet::new();
        if i > 1 {
            deps.insert(TaskId::new(format!("T{:03}", i - 1)).unwrap());
        }
        edges.insert(TaskId::new(format!("T{i:03}")).unwrap(), deps);
    }
    let deep = DependencyGraph { edges };
    assert!(detect_cycle(&deep).is_none());
    let cyc_err = apply_dependency_edits(
        &deep,
        &[DependencyEdit::Add {
            task_id: tid("T001"),
            depends_on: tid("T400"),
        }],
    )
    .unwrap_err();
    assert!(matches!(cyc_err, DependencyError::CycleDetected { .. }));

    // 2. Escalated task still blocks brand-new runner even when base floor_bps == escalation_floor_bps
    let now = ts("2026-12-08T12:00:00Z");
    let task = OfferCandidate {
        id: tid("T005"),
        prd_id: pid("default"),
        status: TaskStatus::Ready,
        priority: TaskPriority::High,
        task_type: TaskType::Feature,
        scores: confirmed_score(2, 2, 2),
        dependencies: vec![],
        conflict_groups: vec![],
        created_at: ts("2026-12-01T00:00:00Z"),
    };
    let three_recent_rejects = vec![
        ReviewDecisionRecord {
            task_id: tid("T005"),
            outcome: ReviewOutcome::Rejected,
            decided_at: ts("2026-12-08T08:00:00Z"),
            event_id: eid(100),
            work_actor: Some(aid("other")),
            rejection: None,
        },
        ReviewDecisionRecord {
            task_id: tid("T005"),
            outcome: ReviewOutcome::Rejected,
            decided_at: ts("2026-12-08T09:00:00Z"),
            event_id: eid(101),
            work_actor: Some(aid("other")),
            rejection: None,
        },
        ReviewDecisionRecord {
            task_id: tid("T005"),
            outcome: ReviewOutcome::Rejected,
            decided_at: ts("2026-12-08T10:00:00Z"),
            event_id: eid(102),
            work_actor: Some(aid("other")),
            rejection: None,
        },
    ];
    let equal_floor_req = OfferRequest {
        actor: aid("new-runner"),
        as_of: now,
        prd_id: None,
        task_type: None,
        risk_ceiling: RiskCeiling::default(),
        governor: Some(GovernorConfig {
            floor_bps: 9_500,
            escalation_floor_bps: 9_500,
            ..GovernorConfig::default()
        }),
    };
    let diag = diagnose_next_offer(
        &equal_floor_req,
        std::slice::from_ref(&task),
        &[],
        &three_recent_rejects,
        &[],
    )
    .unwrap();
    assert_eq!(diag.task_id, None);
    assert_eq!(
        diag.withheld_reason,
        Some(WithholdReason::TaskAcceptRateFloor)
    );

    // 3. Old rejections outside rolling window expire and no longer block or escalate
    let expired_rejects = vec![ReviewDecisionRecord {
        task_id: tid("T005"),
        outcome: ReviewOutcome::Rejected,
        decided_at: ts("2026-11-01T00:00:00Z"), // > 7 days before 2026-12-08
        event_id: eid(103),
        work_actor: Some(aid("new-runner")),
        rejection: None,
    }];
    let diag_expired = diagnose_next_offer(
        &equal_floor_req,
        std::slice::from_ref(&task),
        &[],
        &expired_rejects,
        &[],
    )
    .unwrap();
    assert_eq!(diag_expired.task_id, Some(tid("T005")));

    // 4. Contradictory Accepted decision with rejection provenance fails loudly
    let prov = derive_task_rejection_provenance(&RejectionDerivationInput {
        claim_id: cid("C900"),
        review_attempt_id: "EV-900".to_owned(),
        supporting_evidence_digest: hex64('7'),
        reason_code: RejectionReasonCode::UnspecifiedQuality,
        quality_findings: vec![],
        evidence_gate_passed: true,
        claim_is_stale: false,
        claim_is_force_released: false,
    })
    .unwrap();
    let bad_decision = vec![ReviewDecisionRecord {
        task_id: tid("T005"),
        outcome: ReviewOutcome::Accepted,
        decided_at: ts("2026-12-08T10:00:00Z"),
        event_id: eid(104),
        work_actor: Some(aid("new-runner")),
        rejection: Some(prov),
    }];
    assert!(diagnose_next_offer(&equal_floor_req, &[task], &[], &bad_decision, &[]).is_err());

    // 5. Directory likely_files (`crates/anvil-core/src/`) match files underneath in drift report
    let dir_drift = diagnose_local_drift(&DriftInputs {
        as_of: now,
        tasks: vec![DriftTaskRef {
            id: tid("T001"),
            status: TaskStatus::Done,
            likely_files: vec!["./crates/anvil-core/src/".to_owned()],
        }],
        claims: vec![],
        agent_branches: vec![],
        git_worktrees: vec![],
        packet_task_ids: vec![],
        existing_files: BTreeSet::from(["crates/anvil-core/src/scoring.rs".to_owned()]),
    });
    assert_eq!(dir_drift.summary.total, 0);
}

proptest! {
    #[test]
    fn planning_proptest_score_task_always_clamps_1_to_5_and_unconfirmed(
        file_count in 0usize..15,
        dep_count in 0usize..6,
        group_count in 0usize..4,
        word_count in 0usize..240,
    ) {
        let likely_files: Vec<String> = (0..file_count)
            .map(|i| format!("crates/mod_{}/src/file_{i}.rs", i % 3))
            .collect();
        let dependencies: Vec<TaskId> = (1..=dep_count)
            .map(|i| TaskId::new(format!("T{i:03}")).unwrap())
            .collect();
        let conflict_groups: Vec<String> = (0..group_count)
            .map(|i| format!("cg-{i}"))
            .collect();
        let input = ScoringInput {
            title: "Task".to_owned(),
            description: "tok ".repeat(word_count),
            likely_files,
            dependencies,
            conflict_groups,
            acceptance_criteria: vec!["Works.".to_owned()],
        };
        let scored = score_task(&input);
        let complete = require_complete_score(&scored).unwrap();
        prop_assert!((1..=5).contains(&complete.complexity));
        prop_assert!((1..=5).contains(&complete.parallelizability));
        prop_assert!((1..=5).contains(&complete.context_load));
        prop_assert!((1..=5).contains(&complete.blast_radius));
        prop_assert!((1..=5).contains(&complete.review_risk));
        prop_assert!((1..=5).contains(&complete.agent_suitability));
        prop_assert!(!scored.blast_radius_confirmed);
        prop_assert!(!scored.review_risk_confirmed);
    }

    #[test]
    fn planning_proptest_dependency_edits_never_leave_cyclic_graph_or_mutate_on_error(
        raw_edges in prop::collection::vec((1usize..=6, 1usize..=6), 0..12),
    ) {
        let mut edges = BTreeMap::new();
        for n in 1..=6 {
            edges.insert(TaskId::new(format!("T{n:03}")).unwrap(), BTreeSet::new());
        }
        let base = DependencyGraph { edges };
        let snapshot = base.clone();

        let edits: Vec<DependencyEdit> = raw_edges
            .into_iter()
            .map(|(from, to)| DependencyEdit::Add {
                task_id: TaskId::new(format!("T{from:03}")).unwrap(),
                depends_on: TaskId::new(format!("T{to:03}")).unwrap(),
            })
            .collect();

        match apply_dependency_edits(&base, &edits) {
            Ok(updated) => {
                prop_assert!(detect_cycle(&updated).is_none());
                prop_assert_eq!(base, snapshot);
            }
            Err(_) => {
                prop_assert_eq!(base, snapshot);
            }
        }
    }
}

const READINESS_PRD: &str = "# Project: Saved drafts

## Summary
Save drafts before publishing.

## Goals
- Save drafts.

## Non-Goals
- Sending notifications.

## Requirements
- R001: Editors save a draft.

## Acceptance Criteria
- The draft is visible after a save.

## Risks
- Long drafts may take more time to save.
";

const READINESS_CONTEXT: &str = "
## Target Users & User Journeys
- Editors revise a draft before publishing it.

## Edge Cases & Failure Modes
- When offline, keep the unsaved draft until connectivity returns.
";

#[test]
fn default_readiness_considers_journeys_and_failure_modes_without_repeating_them() {
    use anvil_core::{assess_behavioral_readiness, parse_prd};

    let without_context = assess_behavioral_readiness(&parse_prd(READINESS_PRD).unwrap());
    let ids: Vec<_> = without_context
        .findings
        .iter()
        .map(|finding| finding.id.as_str())
        .collect();
    assert_eq!(ids, ["BR-001", "BR-AC-BOUNDARY"]);

    let parsed = parse_prd(&format!("{READINESS_PRD}{READINESS_CONTEXT}")).unwrap();
    let report = assess_behavioral_readiness(&parsed);
    assert!(report.findings.is_empty(), "{:?}", report.findings);
}

#[test]
fn readiness_profiles_are_explicit_and_lean_keeps_the_original_rules() {
    use anvil_core::{
        ReadinessProfile, ReadinessProfileError, ReadinessReport, RichSectionKind,
        assess_behavioral_readiness, assess_behavioral_readiness_with_profile, parse_prd,
    };

    for profile in [
        ReadinessProfile::Lean,
        ReadinessProfile::Standard,
        ReadinessProfile::Rich,
    ] {
        assert_eq!(profile.to_string().parse(), Ok(profile));
        assert_eq!(serde_json::to_value(profile).unwrap(), profile.to_string());
    }
    assert_eq!(
        "release".parse::<ReadinessProfile>(),
        Err(ReadinessProfileError)
    );
    assert_eq!(ReadinessProfile::default(), ReadinessProfile::Standard);

    let source = format!("{READINESS_PRD}{READINESS_CONTEXT}");
    let parsed = parse_prd(&source).unwrap();
    let standard = assess_behavioral_readiness(&parsed);
    assert_eq!(
        standard,
        assess_behavioral_readiness_with_profile(&parsed, ReadinessProfile::Standard)
    );
    assert_eq!(standard.profile, ReadinessProfile::Standard);
    assert_eq!(
        standard.rich_sections_present,
        [RichSectionKind::TargetUsers, RichSectionKind::EdgeCases]
    );
    let versioned = parse_prd(&source.replace("Saved drafts", "v0.4 Saved drafts")).unwrap();
    assert_eq!(standard, assess_behavioral_readiness(&versioned));

    let lean = assess_behavioral_readiness_with_profile(&parsed, ReadinessProfile::Lean);
    assert_eq!(
        lean.findings,
        assess_behavioral_readiness(&parse_prd(READINESS_PRD).unwrap()).findings
    );
    let minimal = parse_prd("# Project: Save\n## Summary\nEditors save.\n## Goals\n- Save.\n## Requirements\n- R001: Editors save.\n").unwrap();
    let mut legacy = serde_json::to_value(assess_behavioral_readiness_with_profile(
        &minimal,
        ReadinessProfile::Lean,
    ))
    .unwrap();
    assert_eq!(legacy["profile"], "lean");
    assert_eq!(legacy["rich_sections_present"], serde_json::json!([]));
    legacy.as_object_mut().unwrap().remove("profile");
    legacy
        .as_object_mut()
        .unwrap()
        .remove("rich_sections_present");
    assert_eq!(
        serde_json::from_value::<ReadinessReport>(legacy).unwrap(),
        assess_behavioral_readiness(&minimal)
    );
}

#[test]
fn rich_advisories_require_product_decisions_instead_of_template_or_metadata_tokens() {
    use anvil_core::{ReadinessProfile, assess_behavioral_readiness_with_profile, parse_prd};

    let template = r#"
## Target Users & Journeys
TODO: Which operators need this?

## Success Metrics & KPIs
### p95
**Requirements:** R001
**Required:** true
- [Specify the target, e.g. 99%]
- TODO: p95 under 2 seconds
<!-- target 90% -->
```json
{"value": "30%"}
```

## Architecture & Technical Constraints
- Security: TBD
- Migration: TODO

## Edge Cases & Failure Modes
Describe how to handle errors.

## Rollout, Observability & Rollback
- Rollout: [fill in]
- Rollback: <describe when to revert>
"#;
    for body in ["", template] {
        let parsed = parse_prd(&format!("{READINESS_PRD}{body}")).unwrap();
        let report = assess_behavioral_readiness_with_profile(&parsed, ReadinessProfile::Rich);
        let ids: Vec<_> = report
            .findings
            .iter()
            .map(|finding| finding.id.as_str())
            .collect();
        for expected in [
            "BR-001",
            "BR-AC-BOUNDARY",
            "BR-RICH-KPI",
            "BR-RICH-CONSTRAINTS",
            "BR-RICH-EDGE",
            "BR-RICH-ROLLOUT",
        ] {
            assert!(ids.contains(&expected), "{expected} missing from {ids:?}");
        }
        assert!(report.advisory_only);
        assert_eq!(
            report.warning_count + report.info_count,
            report.findings.len()
        );
        assert!(
            report
                .findings
                .iter()
                .all(|finding| !finding.location.is_empty()
                    && !finding.message.is_empty()
                    && !finding.challenge_question.is_empty())
        );
    }
    let draft = parse_prd(&format!("{READINESS_PRD}{template}")).unwrap();
    let standard = anvil_core::assess_behavioral_readiness(&draft);
    assert!(
        standard
            .findings
            .iter()
            .any(|finding| finding.id == "BR-CONSTRAINTS")
    );
    assert!(
        standard
            .findings
            .iter()
            .all(|finding| !finding.id.starts_with("BR-RICH-"))
    );
}

#[test]
fn rich_readiness_checks_targets_constraints_and_both_sides_of_a_rollout() {
    use anvil_core::{ReadinessProfile, assess_behavioral_readiness_with_profile, parse_prd};

    let source = format!(
        "{READINESS_PRD}{READINESS_CONTEXT}
## Success Metrics & KPIs
- Draft saves complete in under 500 ms at p95.

## Architecture, Security & Migration Constraints
- Security: enforce owner-only access.
- Migration: preserve existing drafts during the upgrade.

## Rollout, Observability & Rollback
- Rollout: enable for the beta cohort and monitor save errors.
- Rollback: restore the previous reader if drafts disappear.
"
    );
    let assess = |source: &str| {
        assess_behavioral_readiness_with_profile(
            &parse_prd(source).unwrap(),
            ReadinessProfile::Rich,
        )
    };
    let complete = assess(&source);
    assert!(complete.findings.is_empty(), "{:?}", complete.findings);
    assert_eq!(complete, assess(&source));

    for (remove, expected) in [
        ("500 ms", "BR-RICH-KPI"),
        (
            "Security: enforce owner-only access.",
            "BR-RICH-CONSTRAINTS",
        ),
        (
            "Migration: preserve existing drafts during the upgrade.",
            "BR-RICH-CONSTRAINTS",
        ),
        (
            "Rollout: enable for the beta cohort and monitor save errors.",
            "BR-RICH-ROLLOUT",
        ),
        (
            "Rollback: restore the previous reader if drafts disappear.",
            "BR-RICH-ROLLOUT",
        ),
    ] {
        let report = assess(&source.replace(remove, "TODO"));
        assert!(
            report.findings.iter().any(|finding| finding.id == expected),
            "{remove}"
        );
    }
}

#[test]
fn rich_readiness_uses_subsection_labels_only_with_completed_content() {
    use anvil_core::{ReadinessProfile, assess_behavioral_readiness_with_profile, parse_prd};

    let completed = format!(
        "{READINESS_PRD}{READINESS_CONTEXT}
## Success Metrics & KPIs
### Completion rate
99%

## Architecture & Technical Constraints
### Security
Require a signed request.
### Migration
Backfill in batches.

## Rollout, Observability & Rollback
### Rollout
Start with two teams.
### Rollback
Return to the old writer if failures increase.
"
    );
    let assess = |body: &str| {
        assess_behavioral_readiness_with_profile(&parse_prd(body).unwrap(), ReadinessProfile::Rich)
    };
    assert!(assess(&completed).findings.is_empty());
    let incomplete = completed
        .replace("99%", "Measure p95 latency in v0.4.")
        .replace("Backfill in batches.", "Migration: [describe constraints]")
        .replace(
            "Return to the old writer if failures increase.",
            "Rollback: [add plan]",
        );
    let report = assess(&incomplete);
    let ids: Vec<_> = report
        .findings
        .iter()
        .map(|finding| finding.id.as_str())
        .collect();
    assert_eq!(
        ids,
        ["BR-RICH-KPI", "BR-RICH-CONSTRAINTS", "BR-RICH-ROLLOUT"]
    );
}

#[test]
fn readiness_uses_markdown_paragraphs_but_keeps_h3_metadata_separate() {
    use anvil_core::{ReadinessProfile, assess_behavioral_readiness_with_profile, parse_prd};

    let assess = |context: &str| {
        let parsed = parse_prd(&format!("{READINESS_PRD}{context}")).unwrap();
        assess_behavioral_readiness_with_profile(&parsed, ReadinessProfile::Rich)
    };
    let wrapped = "
## Success Metrics & KPIs
- TODO: specify a target of
  99%

## Architecture & Technical Constraints
### Storage
**Requirements:** R001
**Required:** true
Security:
Restrict writes to the owner.

Migration:
Copy old drafts on first read.

## Edge Cases & Failure Modes
TODO:
Report the missing draft.
";
    let joined = wrapped
        .replace("of\n  99%", "of 99%")
        .replace("Security:\n", "Security: ")
        .replace("Migration:\n", "Migration: ")
        .replace("TODO:\n", "TODO: ");
    let report = assess(wrapped);
    assert_eq!(report, assess(&joined));
    let ids: Vec<_> = report
        .findings
        .iter()
        .map(|finding| finding.id.as_str())
        .collect();
    assert_eq!(
        ids,
        [
            "BR-001",
            "BR-AC-BOUNDARY",
            "BR-RICH-KPI",
            "BR-RICH-EDGE",
            "BR-RICH-ROLLOUT"
        ]
    );
}

#[test]
fn separate_labels_in_one_paragraph_cannot_hide_unfinished_decisions() {
    use anvil_core::{ReadinessProfile, assess_behavioral_readiness_with_profile, parse_prd};

    for separator in ["\n", "  \n"] {
        let source = format!(
            "{READINESS_PRD}
## Success Metrics & KPIs
Metric: draft completion.{separator}Target: [Specify 99% or other target]
## Architecture & Technical Constraints
Security: restrict writes to owners.{separator}Migration: [describe the plan]
## Rollout, Observability & Rollback
Rollout: enable a pilot.{separator}Rollback: [add plan]
"
        );
        let report = assess_behavioral_readiness_with_profile(
            &parse_prd(&source).unwrap(),
            ReadinessProfile::Rich,
        );
        for id in ["BR-RICH-KPI", "BR-RICH-CONSTRAINTS", "BR-RICH-ROLLOUT"] {
            assert!(
                report.findings.iter().any(|finding| finding.id == id),
                "missing {id}"
            );
        }
    }
}

#[test]
fn rich_evidence_distinguishes_filled_labels_from_prompts_and_links() {
    use anvil_core::{ReadinessProfile, assess_behavioral_readiness_with_profile, parse_prd};
    let assess = |context: &str| {
        let parsed = parse_prd(&format!("{READINESS_PRD}{context}")).unwrap();
        assess_behavioral_readiness_with_profile(&parsed, ReadinessProfile::Rich)
            .findings
            .into_iter()
            .map(|finding| finding.id)
            .collect::<Vec<_>>()
    };
    let empty = assess("");
    for context in [
        "
## Success Metrics & KPIs
TODO:
Metric: completion
Target: 99%
",
        "
## Success Metrics & KPIs
KPI 1: Improve save performance.
## Architecture & Technical Constraints
Security:
Migration: backfill drafts.
## Rollout, Observability & Rollback
Rollout:
Rollback: restore the old reader.
",
        "
## Target Users & Journeys
The [role] should [describe journey].
## Success Metrics & KPIs
Target: <fill in 99%>.
## Architecture & Technical Constraints
Security: {{policy}}
Migration: {{plan}}
## Edge Cases & Failure Modes
If [condition], [response].
",
        "
## Target Users & Journeys
<https://example.test/users>
## Success Metrics & KPIs
<https://example.test/reports/2026>
## Architecture & Technical Constraints
<https://example.test/security/migration>
## Edge Cases & Failure Modes
<https://example.test/errors>
## Rollout, Observability & Rollback
<https://example.test/rollout/rollback>
",
    ] {
        let actual = assess(context);
        for id in &empty {
            assert!(actual.contains(id), "missing {id} for {context}");
        }
    }
    assert!(
        !assess(
            r#"
## Architecture & Technical Constraints
Security: require signed tokens with `{"roles": ["editor"]}`.
Migration: backfill drafts.
"#
        )
        .iter()
        .any(|id| id == "BR-RICH-CONSTRAINTS")
    );
}

#[test]
fn cross_block_reference_labels_and_inline_code_are_not_unfinished_prompts() {
    use anvil_core::{ReadinessProfile, assess_behavioral_readiness_with_profile, parse_prd};
    let source = format!(
        r#"{READINESS_PRD}
## Target Users & Journeys
Editors follow [the guide][help].
## Edge Cases & Failure Modes
On error show [the guide][help].
## Architecture & Technical Constraints
Security: enforce `{{"flags": [true]}}`.
Migration: backfill drafts.
### References
[help]: docs/help.md
"#
    );
    for reference_heading in ["### References", "## References"] {
        let source = source.replace("### References", reference_heading);
        for link in ["[the guide][help]", "[help][]", "[help]"] {
            let document = source.replace("[the guide][help]", link);
            let assess = |input: &str| {
                assess_behavioral_readiness_with_profile(
                    &parse_prd(input).unwrap(),
                    ReadinessProfile::Rich,
                )
                .findings
                .into_iter()
                .map(|finding| finding.id)
                .collect::<Vec<_>>()
            };
            assert_eq!(
                assess(&document),
                ["BR-RICH-KPI", "BR-RICH-ROLLOUT"],
                "{link}"
            );
            let mixed = document.replace("Editors", "[role]\n\nEditors");
            assert_eq!(assess(&mixed), assess(&document));
            let parsed = parse_prd(&mixed).unwrap();
            let restored = serde_json::from_value(serde_json::to_value(&parsed).unwrap()).unwrap();
            assert_eq!(parsed, restored);
            assert!(
                assess(&document.replace("Editors", "[role]"))
                    .iter()
                    .any(|id| id == "BR-001")
            );
        }
    }
}
