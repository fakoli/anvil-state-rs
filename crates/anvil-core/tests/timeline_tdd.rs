//! TDD suite for `v0.6-delivery-timeline:T001` (`R001`, `R002`).
//!
//! Verifies:
//! - Qualified task identity when the same local task ID (`T001`) occurs under two PRDs
//!   and one task is reclaimed across multiple generations and PRD revisions.
//! - Explicit unknown values with typed reasons for legacy history missing a base SHA,
//!   approved revision, requirement links, or exact eligibility transition, never
//!   substituting current replacements.
//! - Deterministic ordering across equal timestamps and safe reference validation.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeMap;

use anvil_core::{
    ActorId, ClaimId, EligibilityObservation, EligibilityObservationKind, EventId, PrdId,
    ProjectId, QualifiedTaskRef, TIMELINE_SCHEMA_VERSION, TaskId, TimelineAttemptRef,
    TimelineBlockerKind, TimelineBlockerRef, TimelineCandidateRef, TimelineEvidenceKind,
    TimelineEvidenceRef, TimelineField, TimelineItem, TimelineItemKind, TimelineSourceId,
    Timestamp, UnknownReason, WorktreeKind, canonical_json_bytes, canonical_local_task_id,
    validate_safe_timeline_ref_id,
};

fn event_id(hex_byte: &str) -> EventId {
    EventId::new(format!("E-{}", hex_byte.repeat(8))).unwrap()
}

fn sha(hex_char: &str) -> String {
    hex_char.repeat(40)
}

#[test]
fn same_local_task_id_under_two_prds_and_reclaim_keeps_distinct_prd_revision_generation_and_reqs() {
    let project_id = ProjectId::new("anvil-state-rs").unwrap();
    let prd_alpha = PrdId::new("PRD-alpha").unwrap();
    let prd_beta = PrdId::new("PRD-beta").unwrap();
    let task_alpha = TaskId::new("alpha:T001").unwrap();
    let task_beta = TaskId::new("beta:T001").unwrap();

    assert_eq!(canonical_local_task_id(&task_alpha), "T001");
    assert_eq!(canonical_local_task_id(&task_beta), "T001");

    // Alpha PRD was approved at rev 1 with R001/R002, then revised and approved at rev 2 with R001/R003.
    let alpha_reqs = BTreeMap::from([
        (1u64, vec!["R002".to_owned(), "R001".to_owned()]),
        (2u64, vec!["R003".to_owned(), "R001".to_owned()]),
    ]);
    // Beta PRD was approved at rev 1 with R010.
    let beta_reqs = BTreeMap::from([(1u64, vec!["R010".to_owned()])]);

    let ts = Timestamp::parse_rfc3339_z("2026-12-20T12:00:00Z").unwrap();

    // Claim 1 (generation 1) on alpha:T001 under approved revision 1.
    let claim1_task = QualifiedTaskRef::from_historical_revision(
        prd_alpha.clone(),
        task_alpha.clone(),
        Some(1),
        &alpha_reqs,
    )
    .unwrap();
    let claim1 = TimelineItem {
        schema_version: TIMELINE_SCHEMA_VERSION,
        source: TimelineSourceId::new(10, event_id("1a")),
        kind: TimelineItemKind::Claimed,
        recorded_at: ts,
        project_id: project_id.clone(),
        task: claim1_task,
        attempt: Some(TimelineAttemptRef {
            claim_id: ClaimId::new("CLM-alpha001").unwrap(),
            generation: 1,
            holder: ActorId::new("agent:worker-a").unwrap(),
            harness_name: Some("codex".to_owned()),
            session_tag: None,
            worktree_kind: Some(WorktreeKind::AnvilManaged),
        }),
        actor: ActorId::new("agent:worker-a").unwrap(),
        candidate: TimelineCandidateRef::from_historical_shas(
            Some(sha("a")),
            UnknownReason::NotRecorded,
            Some(sha("b")),
            UnknownReason::NotRecorded,
            None,
            Some("agent/alpha-t001".to_owned()),
        )
        .unwrap(),
        evidence: Vec::new(),
        eligibility: Some(EligibilityObservation::proven(ts)),
        reason: None,
    };

    // Reclaim (generation 2) on alpha:T001 after PRD revision 2 — must preserve gen 1 separately
    // and bind gen 2 strictly to rev 2's requirement IDs [R001, R003].
    let claim2_task = QualifiedTaskRef::from_historical_revision(
        prd_alpha.clone(),
        task_alpha.clone(),
        Some(2),
        &alpha_reqs,
    )
    .unwrap();
    let claim2 = TimelineItem {
        schema_version: TIMELINE_SCHEMA_VERSION,
        source: TimelineSourceId::new(25, event_id("2b")),
        kind: TimelineItemKind::Claimed,
        recorded_at: Timestamp::parse_rfc3339_z("2026-12-20T12:05:00Z").unwrap(),
        project_id: project_id.clone(),
        task: claim2_task,
        attempt: Some(TimelineAttemptRef {
            claim_id: ClaimId::new("CLM-alpha002").unwrap(),
            generation: 2,
            holder: ActorId::new("agent:worker-b").unwrap(),
            harness_name: Some("claude-code".to_owned()),
            session_tag: Some("retry-1".to_owned()),
            worktree_kind: Some(WorktreeKind::AnvilManaged),
        }),
        actor: ActorId::new("agent:worker-b").unwrap(),
        candidate: TimelineCandidateRef::from_historical_shas(
            Some(sha("c")),
            UnknownReason::NotRecorded,
            Some(sha("d")),
            UnknownReason::NotRecorded,
            None,
            Some("agent/alpha-t001-g2".to_owned()),
        )
        .unwrap(),
        evidence: vec![
            TimelineEvidenceRef::new(
                TimelineEvidenceKind::CheckResult,
                "chkres-0001",
                Some("passed".to_owned()),
                None,
                None,
            )
            .unwrap(),
        ],
        eligibility: Some(EligibilityObservation::first_observed()),
        reason: Some("reclaimed after lease release".to_owned()),
    };

    // Unrelated PRD beta sharing local task ID T001.
    let beta_task = QualifiedTaskRef::from_historical_revision(
        prd_beta.clone(),
        task_beta.clone(),
        Some(1),
        &beta_reqs,
    )
    .unwrap();
    let beta_claim = TimelineItem {
        schema_version: TIMELINE_SCHEMA_VERSION,
        source: TimelineSourceId::new(12, event_id("3c")),
        kind: TimelineItemKind::Claimed,
        recorded_at: ts,
        project_id,
        task: beta_task,
        attempt: Some(TimelineAttemptRef {
            claim_id: ClaimId::new("CLM-beta001").unwrap(),
            generation: 1,
            holder: ActorId::new("agent:worker-c").unwrap(),
            harness_name: None,
            session_tag: None,
            worktree_kind: None,
        }),
        actor: ActorId::new("agent:worker-c").unwrap(),
        candidate: TimelineCandidateRef::not_applicable(),
        evidence: Vec::new(),
        eligibility: None,
        reason: None,
    };

    // Verify exact PRD, revision, generation, and sorted requirement IDs per claim.
    assert_eq!(claim1.task.prd_id, prd_alpha);
    assert_eq!(claim1.task.approved_prd_revision, TimelineField::known(1));
    assert_eq!(
        claim1.task.requirement_ids,
        TimelineField::known(vec!["R001".to_owned(), "R002".to_owned()])
    );
    assert_eq!(claim1.attempt.as_ref().unwrap().generation, 1);

    assert_eq!(claim2.task.prd_id, prd_alpha);
    assert_eq!(claim2.task.approved_prd_revision, TimelineField::known(2));
    assert_eq!(
        claim2.task.requirement_ids,
        TimelineField::known(vec!["R001".to_owned(), "R003".to_owned()])
    );
    assert_eq!(claim2.attempt.as_ref().unwrap().generation, 2);
    assert_ne!(claim1.attempt, claim2.attempt);

    assert_eq!(beta_claim.task.prd_id, prd_beta);
    assert_eq!(beta_claim.task.local_task_id, "T001");
    assert_eq!(
        beta_claim.task.approved_prd_revision,
        TimelineField::known(1)
    );
    assert_eq!(
        beta_claim.task.requirement_ids,
        TimelineField::known(vec!["R010".to_owned()])
    );

    // Verify strict canonical round-trip and deny_unknown_fields.
    let bytes = canonical_json_bytes(&claim2).unwrap();
    let decoded: TimelineItem = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(decoded, claim2);
}

#[test]
fn missing_legacy_base_revision_and_transition_return_typed_unknown_without_current_replacement() {
    let prd = PrdId::new("PRD-legacy").unwrap();
    let task_id = TaskId::new("legacy:T001").unwrap();
    // Even if revision 3 exists right now in current state, a legacy event with `None`
    // recorded_approved_revision MUST NOT substitute revision 3.
    let current_reqs = BTreeMap::from([(3u64, vec!["R099".to_owned()])]);

    let legacy_task = QualifiedTaskRef::from_historical_revision(
        prd.clone(),
        task_id.clone(),
        None,
        &current_reqs,
    )
    .unwrap();
    assert_eq!(
        legacy_task.approved_prd_revision,
        TimelineField::unknown(UnknownReason::MissingInLegacyHistory)
    );
    assert_eq!(
        legacy_task.requirement_ids,
        TimelineField::unknown(UnknownReason::MissingInLegacyHistory)
    );
    assert!(legacy_task.approved_prd_revision.value().is_none());

    // Missing base SHA and candidate SHA in legacy history remain explicit typed unknowns.
    let candidate = TimelineCandidateRef::from_historical_shas(
        None,
        UnknownReason::MissingInLegacyHistory,
        None,
        UnknownReason::NotRecorded,
        None,
        None,
    )
    .unwrap();
    assert_eq!(
        candidate.base_sha,
        TimelineField::unknown(UnknownReason::MissingInLegacyHistory)
    );
    assert_eq!(
        candidate.candidate_sha,
        TimelineField::unknown(UnknownReason::NotRecorded)
    );

    // First observed eligibility is explicitly distinct from a proven transition and never invents a timestamp.
    let first_obs = EligibilityObservation::first_observed();
    assert_eq!(
        first_obs.observation,
        EligibilityObservationKind::FirstObserved
    );
    assert_eq!(
        first_obs.transition_at,
        TimelineField::unknown(UnknownReason::TransitionNotRecorded)
    );

    let unknown_elig = EligibilityObservation::unknown(UnknownReason::MissingInLegacyHistory);
    assert_eq!(
        unknown_elig.observation,
        EligibilityObservationKind::Unknown {
            reason: UnknownReason::MissingInLegacyHistory
        }
    );
    assert!(unknown_elig.transition_at.is_unknown());

    // Blocked eligibility identifies blocking task and requirement explicitly.
    let blocker = TimelineBlockerRef::new(
        TimelineBlockerKind::DependencyTask,
        Some(TaskId::new("legacy:T000").unwrap()),
        Some(prd),
        Some("R001".to_owned()),
        None,
        "waiting on prerequisite task legacy:T000",
    )
    .unwrap();
    let blocked = EligibilityObservation::blocked(vec![blocker]);
    assert_eq!(blocked.observation, EligibilityObservationKind::Blocked);
    assert_eq!(blocked.blockers.len(), 1);
    assert_eq!(
        blocked.blockers[0].blocking_requirement_id.as_deref(),
        Some("R001")
    );
}

#[test]
fn deterministic_source_ordering_and_safe_reference_hygiene_guards() {
    // Equal timestamps still sort deterministically by (seq, sub_index, event_id).
    let a = TimelineSourceId::with_sub_index(42, 0, event_id("aa"));
    let b = TimelineSourceId::with_sub_index(42, 1, event_id("aa"));
    let c = TimelineSourceId::with_sub_index(43, 0, event_id("01"));
    assert!(a < b);
    assert!(b < c);

    // Safe reference IDs reject host paths, URLs, traversal, bidi controls, and whitespace.
    for valid in ["PRF-001", "chkres-abc123", "R001", "seq:42", "agent/t001"] {
        assert!(
            validate_safe_timeline_ref_id(valid, "TestRef").is_ok(),
            "expected valid ref {valid:?}"
        );
    }
    for invalid in [
        "",
        "/var/tmp/secret",
        "~/.ssh/id_rsa",
        "C:secret",
        r"dir\file",
        r"C:\Temp\repo",
        "https://example.test/raw",
        "../escape",
        "has space",
        "bidi\u{202E}id",
        &"x".repeat(129),
    ] {
        assert!(
            validate_safe_timeline_ref_id(invalid, "TestRef").is_err(),
            "expected unsafe ref to fail: {invalid:?}"
        );
    }

    // Blocker reason trims valid surrounding whitespace and rejects padded >256-byte bypasses.
    let padded_oversize = format!("{}x{}", " ".repeat(200), " ".repeat(200));
    assert!(
        TimelineBlockerRef::new(
            TimelineBlockerKind::DependencyTask,
            None,
            None,
            None,
            None,
            padded_oversize,
        )
        .is_err()
    );
    let trimmed_blocker = TimelineBlockerRef::new(
        TimelineBlockerKind::DependencyTask,
        None,
        None,
        None,
        None,
        "   waiting on prerequisite   ",
    )
    .unwrap();
    assert_eq!(trimmed_blocker.reason, "waiting on prerequisite");

    // Strict serde denies unknown fields on TimelineField and TimelineItem.
    let bad_field = serde_json::json!({
        "state": "unknown",
        "reason": "missing_in_legacy_history",
        "extra_injected": "nope"
    });
    assert!(serde_json::from_value::<TimelineField<u64>>(bad_field).is_err());

    // Deserialization enforces constructor invariants across all timeline wire structs (F002).
    assert!(
        serde_json::from_value::<TimelineAttemptRef>(serde_json::json!({
            "claim_id": "CLM-001",
            "generation": 0,
            "holder": "agent:worker"
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<TimelineAttemptRef>(serde_json::json!({
            "claim_id": "CLM-001",
            "generation": 1,
            "holder": "agent:worker",
            "harness_name": "~/.ssh/id_rsa"
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<TimelineCandidateRef>(serde_json::json!({
            "base_sha": {"state": "known", "value": "not-a-40-char-sha"},
            "candidate_sha": {"state": "unknown", "reason": "not_recorded"}
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<TimelineCandidateRef>(serde_json::json!({
            "base_sha": {"state": "unknown", "reason": "not_recorded"},
            "candidate_sha": {"state": "unknown", "reason": "not_recorded"},
            "branch": "C:secret"
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<TimelineEvidenceRef>(serde_json::json!({
            "kind": "proof",
            "id": "dir\\file"
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<TimelineBlockerRef>(serde_json::json!({
            "kind": "dependency_task",
            "reason": "bad\u{202E}bidi"
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<QualifiedTaskRef>(serde_json::json!({
            "prd_id": "PRD-alpha",
            "task_id": "alpha:T001",
            "local_task_id": "T001",
            "approved_prd_revision": {"state": "known", "value": 0},
            "requirement_ids": {"state": "known", "value": ["R001"]}
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<QualifiedTaskRef>(serde_json::json!({
            "prd_id": "PRD-alpha",
            "task_id": "alpha:T001",
            "local_task_id": "T999",
            "approved_prd_revision": {"state": "known", "value": 1},
            "requirement_ids": {"state": "known", "value": ["R001"]}
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<TimelineItem>(serde_json::json!({
            "schema_version": 99,
            "source": {"seq": 1, "sub_index": 0, "event_id": event_id("11")},
            "kind": "task_created",
            "recorded_at": "2026-12-20T00:00:00Z",
            "project_id": "proj-1",
            "task": {
                "prd_id": "PRD-alpha",
                "task_id": "alpha:T001",
                "local_task_id": "T001",
                "approved_prd_revision": {"state": "known", "value": 1},
                "requirement_ids": {"state": "known", "value": ["R001"]}
            },
            "actor": "human:lead",
            "candidate": {
                "base_sha": {"state": "unknown", "reason": "not_applicable"},
                "candidate_sha": {"state": "unknown", "reason": "not_applicable"}
            }
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<TimelineItem>(serde_json::json!({
            "schema_version": TIMELINE_SCHEMA_VERSION,
            "source": {"seq": 1, "sub_index": 0, "event_id": event_id("11")},
            "kind": "task_created",
            "recorded_at": "2026-12-20T00:00:00Z",
            "project_id": "proj-1",
            "task": {
                "prd_id": "PRD-alpha",
                "task_id": "alpha:T001",
                "local_task_id": "T001",
                "approved_prd_revision": {"state": "known", "value": 1},
                "requirement_ids": {"state": "known", "value": ["R001"]}
            },
            "actor": "human:lead",
            "candidate": {
                "base_sha": {"state": "unknown", "reason": "not_applicable"},
                "candidate_sha": {"state": "unknown", "reason": "not_applicable"}
            },
            "reason": "x".repeat(300)
        }))
        .is_err()
    );
}
