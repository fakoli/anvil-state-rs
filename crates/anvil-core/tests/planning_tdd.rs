#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};

use anvil_core::{
    ActorId, ArtifactAssertion, ArtifactFormat, AssertionValue, AttemptClaimSnapshot,
    AttemptEvidenceSnapshot, AttemptViewInput, CapturedCommandProof, ClaimId, ClaimStatus,
    CommandProof, DependencyEdit, DependencyError, DependencyGraph, DriftClaimRef, DriftInputs,
    DriftKind, DriftTaskRef, EvidencePreflightInput, PacketClaimRef, PacketDecisionRef,
    PacketDependencyRef, PacketVariant, ParsedAssumption, ParsedFeature, PrdId, Predicate,
    PredicateOp, PreflightProblem, ProofId, ProofKind, RejectionCategory, RejectionDerivationInput,
    RejectionProcessPredicate, RejectionQualityFindingCode, RejectionReasonCode, RequiredProofSpec,
    TaskClaimKind, TaskClaimSpec, TaskId, TaskPriority, TaskStatus, TaskType, Timestamp,
    VerificationContract, WorkPacketInput, apply_dependency_edits, canonical_json_bytes,
    derive_task_rejection_provenance, detect_cycle, diagnose_local_drift,
    project_evidence_preflight, relevant_assumptions, render_attempt_view, render_work_packet,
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
        description: "Deterministic packets.".to_owned(),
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
            statement: "Packet formatting follows R010.".to_owned(),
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
        variant: PacketVariant::Lightweight,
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
            branch: Some("agent/t010-packets".to_owned()),
            worktree_path: Some("/workspace/wt-t010".to_owned()),
        }),
    };

    let compact = render_work_packet(&input);
    assert_eq!(compact.variant, PacketVariant::Lightweight);
    let packet = serde_json::to_value(&compact).unwrap();
    for key in [
        "scores",
        "review_tier",
        "review_tier_guidance",
        "risk_ceiling",
        "governor",
    ] {
        assert!(packet.get(key).is_none(), "{key}");
        assert!(packet["json"].get(key).is_none(), "{key}");
    }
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
    assert!(compact.markdown.contains("anvil-rs submit"));
    assert!(compact.markdown.contains(
        "submit T010 --prd PRD-default --claim CLM-C32260B7F --actor rust-builder --cmd"
    ));
    assert!(canonical_json_bytes(&compact).is_ok());

    let mut full_input = input;
    full_input.variant = PacketVariant::Full;
    let full = render_work_packet(&full_input);
    assert_eq!(full.variant, PacketVariant::Full);
    assert!(full.markdown.contains("anvil-rs submit"));
    assert!(full.markdown.contains(
        "submit T010 --prd PRD-default --claim CLM-C32260B7F --actor rust-builder --cmd"
    ));
    assert_eq!(full.json.required_proofs, compact.json.required_proofs);
    assert_eq!(
        full.json.dependencies_completed,
        compact.json.dependencies_completed
    );
    assert_eq!(full.json.dependencies_open, compact.json.dependencies_open);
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
fn planning_deep_dag_cycle_detection_is_stack_safe() {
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
}

#[test]
fn planning_drift_matches_files_under_declared_directories() {
    let now = ts("2026-12-08T12:00:00Z");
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
        existing_files: BTreeSet::from(["crates/anvil-core/src/dependencies.rs".to_owned()]),
    });
    assert_eq!(dir_drift.summary.total, 0);
}

proptest! {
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
