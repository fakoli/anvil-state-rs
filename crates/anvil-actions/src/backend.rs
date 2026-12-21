//! Typed helpers for executing read-only projection queries against `&dyn StoreBackend`
//! (`v0.7-central-hub:T002`, `R009`).

use anvil_core::{ActorId, ClaimId, EventId, PrdId, TaskId, Timestamp};
use anvil_store::{
    CanonicalStateSnapshot, ClaimAvailability, ClaimView, ClosingFindingView,
    ClosingOwnerDecisionView, ClosingReviewView, ForcedRelease, PrdEligibility, ProjectionQuery,
    ProjectionResult, StoreBackend, StoreError, TaskLandingView, TaskQuestionView, TaskView,
    TimelinePageOutput, TimelinePageQuery, TimelineReadError,
};

fn unexpected_variant(expected: &'static str) -> StoreError {
    StoreError::InvalidSchema(format!(
        "StoreBackend::query_projection returned unexpected variant (expected {expected})"
    ))
}

/// Fetch one task by identifier through `StoreBackend`.
pub fn query_task(backend: &dyn StoreBackend, task_id: &TaskId) -> Result<TaskView, StoreError> {
    match backend.query_projection(ProjectionQuery::GetTask {
        task_id: task_id.clone(),
    })? {
        ProjectionResult::Task(task) => Ok(*task),
        _ => Err(unexpected_variant("Task")),
    }
}

/// Fetch one claim by identifier through `StoreBackend`.
pub fn query_claim(
    backend: &dyn StoreBackend,
    claim_id: &ClaimId,
) -> Result<ClaimView, StoreError> {
    match backend.query_projection(ProjectionQuery::GetClaim {
        claim_id: claim_id.clone(),
    })? {
        ProjectionResult::Claim(claim) => Ok(*claim),
        _ => Err(unexpected_variant("Claim")),
    }
}

/// Fetch the latest claim recorded for one task through `StoreBackend`.
pub fn query_latest_claim_for_task(
    backend: &dyn StoreBackend,
    task_id: &TaskId,
) -> Result<Option<ClaimView>, StoreError> {
    match backend.query_projection(ProjectionQuery::LatestClaimForTask {
        task_id: task_id.clone(),
    })? {
        ProjectionResult::OptionalClaim(claim) => Ok(claim.map(|c| *c)),
        _ => Err(unexpected_variant("OptionalClaim")),
    }
}

/// Look up the latest forced-release handoff record for one holder on a task through `StoreBackend`.
pub fn query_forced_release_for_holder(
    backend: &dyn StoreBackend,
    task_id: &TaskId,
    actor: &ActorId,
    claim_id: Option<&ClaimId>,
    session_id: Option<&str>,
) -> Result<Option<ForcedRelease>, StoreError> {
    match backend.query_projection(ProjectionQuery::ForcedReleaseForHolder {
        task_id: task_id.clone(),
        actor: actor.clone(),
        claim_id: claim_id.cloned(),
        session_id: session_id.map(str::to_owned),
    })? {
        ProjectionResult::OptionalForcedRelease(handoff) => Ok(handoff),
        _ => Err(unexpected_variant("OptionalForcedRelease")),
    }
}

/// Verify authoritative log/projection head parity through `StoreBackend`.
pub fn query_head_parity(backend: &dyn StoreBackend) -> Result<(u64, Option<EventId>), StoreError> {
    match backend.query_projection(ProjectionQuery::HeadParity)? {
        ProjectionResult::HeadParity { seq, event_id } => Ok((seq, event_id)),
        _ => Err(unexpected_variant("HeadParity")),
    }
}

/// Evaluate PRD prerequisite eligibility through `StoreBackend`.
pub fn query_prd_eligibility(
    backend: &dyn StoreBackend,
    prd_id: &PrdId,
) -> Result<PrdEligibility, StoreError> {
    match backend.query_projection(ProjectionQuery::PrdEligibility {
        prd_id: prd_id.clone(),
    })? {
        ProjectionResult::PrdEligibility(eligibility) => Ok(eligibility),
        _ => Err(unexpected_variant("PrdEligibility")),
    }
}

/// List questions for one task through `StoreBackend`.
pub fn query_list_task_questions(
    backend: &dyn StoreBackend,
    task_id: &TaskId,
) -> Result<Vec<TaskQuestionView>, StoreError> {
    match backend.query_projection(ProjectionQuery::ListTaskQuestions {
        task_id: task_id.clone(),
    })? {
        ProjectionResult::TaskQuestions(questions) => Ok(questions),
        _ => Err(unexpected_variant("TaskQuestions")),
    }
}

/// List landings (optionally filtered to one task) through `StoreBackend`.
pub fn query_list_task_landings(
    backend: &dyn StoreBackend,
    task_id: Option<&TaskId>,
) -> Result<Vec<TaskLandingView>, StoreError> {
    match backend.query_projection(ProjectionQuery::ListTaskLandings {
        task_id: task_id.cloned(),
    })? {
        ProjectionResult::TaskLandings(landings) => Ok(landings),
        _ => Err(unexpected_variant("TaskLandings")),
    }
}

/// Evaluate claim availability and active blockers for one task through `StoreBackend`.
pub fn query_claim_availability(
    backend: &dyn StoreBackend,
    task: &TaskView,
    actor: &ActorId,
    session_id: Option<&str>,
    now: Timestamp,
) -> Result<ClaimAvailability, StoreError> {
    match backend.query_projection(ProjectionQuery::ClaimAvailability {
        task: Box::new(task.clone()),
        actor: actor.clone(),
        session_id: session_id.map(str::to_owned),
        now,
    })? {
        ProjectionResult::ClaimAvailability(availability) => Ok(*availability),
        _ => Err(unexpected_variant("ClaimAvailability")),
    }
}

/// Resolve the latest task completion timestamp at or below `max_seq` through `StoreBackend`.
pub fn query_latest_task_completed_at(
    backend: &dyn StoreBackend,
    prd_id: &PrdId,
    task_id: &TaskId,
    max_seq: u64,
) -> Result<Option<Timestamp>, StoreError> {
    match backend.query_projection(ProjectionQuery::LatestTaskCompletedAt {
        prd_id: prd_id.clone(),
        task_id: task_id.clone(),
        max_seq,
    })? {
        ProjectionResult::OptionalTimestamp(ts) => Ok(ts),
        _ => Err(unexpected_variant("OptionalTimestamp")),
    }
}

/// List closing reviews (optionally filtered to one PRD) through `StoreBackend`.
pub fn query_list_closing_reviews(
    backend: &dyn StoreBackend,
    prd_id: Option<&PrdId>,
) -> Result<Vec<ClosingReviewView>, StoreError> {
    match backend.query_projection(ProjectionQuery::ListClosingReviews {
        prd_id: prd_id.cloned(),
    })? {
        ProjectionResult::ClosingReviews(reviews) => Ok(reviews),
        _ => Err(unexpected_variant("ClosingReviews")),
    }
}

/// List closing-review findings (optionally filtered to one review) through `StoreBackend`.
pub fn query_list_closing_findings(
    backend: &dyn StoreBackend,
    review_id: Option<&str>,
) -> Result<Vec<ClosingFindingView>, StoreError> {
    match backend.query_projection(ProjectionQuery::ListClosingFindings {
        review_id: review_id.map(str::to_owned),
    })? {
        ProjectionResult::ClosingFindings(findings) => Ok(findings),
        _ => Err(unexpected_variant("ClosingFindings")),
    }
}

/// List owner decisions on closing-review findings through `StoreBackend`.
pub fn query_list_closing_owner_decisions(
    backend: &dyn StoreBackend,
    review_id: Option<&str>,
) -> Result<Vec<ClosingOwnerDecisionView>, StoreError> {
    match backend.query_projection(ProjectionQuery::ListClosingOwnerDecisions {
        review_id: review_id.map(str::to_owned),
    })? {
        ProjectionResult::ClosingOwnerDecisions(decisions) => Ok(decisions),
        _ => Err(unexpected_variant("ClosingOwnerDecisions")),
    }
}

/// Fetch a bounded timeline page through `StoreBackend`.
pub fn query_timeline_page(
    backend: &dyn StoreBackend,
    query: TimelinePageQuery,
) -> Result<Result<TimelinePageOutput, TimelineReadError>, StoreError> {
    match backend.query_projection(ProjectionQuery::TimelinePage(query))? {
        ProjectionResult::TimelinePage(inner) => Ok(inner.map(|boxed| *boxed)),
        _ => Err(unexpected_variant("TimelinePage")),
    }
}

/// Fetch a canonical deterministic projection snapshot through `StoreBackend`.
pub fn query_canonical_snapshot(
    backend: &dyn StoreBackend,
) -> Result<CanonicalStateSnapshot, StoreError> {
    match backend.query_projection(ProjectionQuery::CanonicalSnapshot)? {
        ProjectionResult::CanonicalSnapshot(snapshot) => Ok(*snapshot),
        _ => Err(unexpected_variant("CanonicalSnapshot")),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::sync::Arc;

    use anvil_core::{
        ActorId, ApprovalAuthority, ClaimId, EvidenceGatePolicy, PrdId, PrdStatus, ProjectId,
        TaskId, TaskStatus, Timestamp, VerificationContract, sha256_hex,
    };
    use anvil_store::{
        BatchMutation, ClaimIdentity, ClaimTaskInput, ClaimTx, CreateTaskInput, RenewClaimInput,
        SqliteStoreBackend, Store, StoreBackend, StoreError, TransitionTaskInput,
    };
    use tempfile::TempDir;

    use crate::{
        Refusal, RefusalKind, claims,
        stats::{StatsPeriod, compute_stats_from_backend, compute_stats_from_state_dir},
        timeline::{
            TaskTimelineRequest, explain_task_timeline, explain_task_timeline_with_backend,
        },
    };

    #[test]
    fn actions_route_timeline_stats_claims_and_sequence_conflict_cleanly_through_store_backend() {
        // 1. SequenceConflict maps to RefusalKind::StaleState.
        let refusal = Refusal::from(StoreError::SequenceConflict {
            expected_seq: 3,
            actual_seq: 4,
        });
        assert_eq!(refusal.kind, RefusalKind::StaleState);
        assert_eq!(refusal.code(), "stale_state");

        // 2. Seed a live store and wrap it in Arc<dyn StoreBackend>.
        let tmp = TempDir::new().unwrap();
        let t0 = Timestamp::now();
        let ts = |s: i64| t0.checked_add_secs(s).unwrap();
        let lead = ActorId::new("human:lead").unwrap();
        let worker = ActorId::new("agent:worker").unwrap();
        let store = Store::init(
            tmp.path(),
            ProjectId::new("actions-backend-t002").unwrap(),
            "Actions Backend Test",
            lead.clone(),
            ts(0),
            EvidenceGatePolicy::default(),
        )
        .unwrap();
        let backend: Arc<dyn StoreBackend> = SqliteStoreBackend::new(store.clone()).into_arc();

        let prd_id = PrdId::new("PRD-actions-backend").unwrap();
        let sha = sha256_hex(b"# Actions Backend PRD\n");
        backend
            .prd_store()
            .create_prd(
                prd_id.clone(),
                "Actions Backend".to_owned(),
                sha,
                lead.clone(),
                ts(1),
            )
            .unwrap();
        backend
            .prd_store()
            .transition_prd(
                &prd_id,
                PrdStatus::Reviewed,
                None,
                None,
                lead.clone(),
                ts(2),
            )
            .unwrap();
        backend
            .prd_store()
            .transition_prd(
                &prd_id,
                PrdStatus::Approved,
                None,
                Some(&ApprovalAuthority::human_confirmed(lead.clone())),
                lead.clone(),
                ts(3),
            )
            .unwrap();

        let tid = TaskId::new("T001").unwrap();
        let (head, _) = super::query_head_parity(backend.as_ref()).unwrap();
        backend
            .append_events_cas(
                head,
                vec![
                    BatchMutation::CreateTask(CreateTaskInput {
                        task_id: tid.clone(),
                        prd_id: prd_id.clone(),
                        title: "Backend-routed task".to_owned(),
                        acceptance_criteria: vec!["ok".to_owned()],
                        conflict_files: vec!["src/a.rs".to_owned()],
                        conflict_groups: Vec::new(),
                        depends_on: Vec::new(),
                        verification_contract: VerificationContract {
                            required_commands: vec!["cargo test".to_owned()],
                            ..VerificationContract::default()
                        },
                    }),
                    BatchMutation::TransitionTask(TransitionTaskInput {
                        task_id: tid.clone(),
                        to: TaskStatus::Reviewed,
                        reason: None,
                    }),
                    BatchMutation::TransitionTask(TransitionTaskInput {
                        task_id: tid.clone(),
                        to: TaskStatus::Ready,
                        reason: None,
                    }),
                ],
                lead,
                ts(10),
            )
            .unwrap();

        let cid = ClaimId::new("CLM-act-1").unwrap();
        backend
            .apply_claim_tx(ClaimTx::Claim(ClaimTaskInput {
                task_id: tid.clone(),
                holder: worker.clone(),
                claim_id: cid.clone(),
                now: ts(20),
                lease_ttl_secs: 600,
                max_claim_age_secs: 2400,
                identity: ClaimIdentity::default(),
            }))
            .unwrap();

        // Renew and release via StoreBackend action wrappers.
        let _ = claims::renew_with_backend(
            backend.as_ref(),
            RenewClaimInput {
                claim_id: cid.clone(),
                actor: worker.clone(),
                now: ts(25),
                lease_ttl_secs: 600,
                expected_generation: Some(1),
                session_id: None,
            },
        )
        .unwrap();
        let _ = claims::release_with_backend(
            backend.as_ref(),
            &cid,
            Some("done".to_owned()),
            worker,
            ts(30),
            false,
            None,
        )
        .unwrap();

        // Timeline explanation via StoreBackend matches pre-Hub ReadOnlyStore identically.
        let req = TaskTimelineRequest::for_task(tid, ts(40)).with_prd_id(prd_id);
        let direct_tl = explain_task_timeline(tmp.path(), &req).unwrap();
        let backend_tl = explain_task_timeline_with_backend(backend.as_ref(), &req).unwrap();
        assert_eq!(backend_tl.page, direct_tl.page);
        assert_eq!(backend_tl.attempts, direct_tl.attempts);
        assert_eq!(backend_tl.reconciliation, direct_tl.reconciliation);
        assert_eq!(
            backend_tl.current_eligibility,
            direct_tl.current_eligibility
        );
        assert_eq!(backend_tl.closing_reviews, direct_tl.closing_reviews);

        // Stats via StoreBackend matches state-dir reader identically.
        let period = StatsPeriod {
            since: Some(ts(-60)),
            until: Some(ts(120)),
            days: None,
        };
        let direct_stats = compute_stats_from_state_dir(tmp.path(), period).unwrap();
        let backend_stats = compute_stats_from_backend(backend.as_ref(), period).unwrap();
        assert_eq!(backend_stats, direct_stats);
    }

    #[test]
    fn claim_and_submit_propagate_configured_host_id_and_omit_when_unset() {
        use anvil_core::{AnvilConfig, EvidenceCategory, HostId};
        use anvil_git::ClaimIsolationMode;

        let tmp = TempDir::new().unwrap();
        let state_dir = tmp.path().join("state");
        let work_dir = tmp.path().join("work");
        std::fs::create_dir_all(&work_dir).unwrap();

        let t0 = Timestamp::now();
        let ts = |s: i64| t0.checked_add_secs(s).unwrap();
        let lead = ActorId::new("human:lead").unwrap();
        let worker = ActorId::new("agent:worker").unwrap();
        let store = Store::init(
            &state_dir,
            ProjectId::new("host-prop-t003").unwrap(),
            "Host Propagation Test",
            lead.clone(),
            ts(0),
            EvidenceGatePolicy::default(),
        )
        .unwrap();

        let prd_id = PrdId::new("PRD-host-prop").unwrap();
        let prd_md = "# PRD-host-prop\n\n## Summary\n\nHost propagation check.\n\n## Goals\n\n- Verify host_id.\n\n## Requirements\n\n- **R001:** Propagate host_id on claim and submit.\n\n## Acceptance Criteria\n\n- `echo ok` passes.\n";
        let parsed = anvil_core::parse_prd(prd_md).unwrap();
        let sha = sha256_hex(prd_md.as_bytes());
        let _ = store
            .sync_prd_bytes_if_base(
                prd_id.clone(),
                prd_md.as_bytes(),
                anvil_store::ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
                &anvil_store::PrdWriteBase::Absent,
                lead.clone(),
                ts(1),
            )
            .unwrap();
        store
            .transition_prd(
                &prd_id,
                PrdStatus::Reviewed,
                None,
                None,
                lead.clone(),
                ts(2),
            )
            .unwrap();
        store
            .transition_prd(
                &prd_id,
                PrdStatus::Approved,
                None,
                Some(&ApprovalAuthority::human_confirmed(lead.clone())),
                lead.clone(),
                ts(3),
            )
            .unwrap();

        let t1 = TaskId::new("T001").unwrap();
        let t2 = TaskId::new("T002").unwrap();
        let (head, _) = super::query_head_parity(&store).unwrap();
        store
            .append_events_cas(
                head,
                vec![
                    BatchMutation::CreateTask(CreateTaskInput {
                        task_id: t1.clone(),
                        prd_id: prd_id.clone(),
                        title: "With host_id".to_owned(),
                        acceptance_criteria: vec!["ok".to_owned()],
                        conflict_files: vec!["src/with_host.rs".to_owned()],
                        conflict_groups: Vec::new(),
                        depends_on: Vec::new(),
                        verification_contract: VerificationContract {
                            required_commands: vec!["echo ok".to_owned()],
                            ..VerificationContract::default()
                        },
                    }),
                    BatchMutation::TransitionTask(TransitionTaskInput {
                        task_id: t1.clone(),
                        to: TaskStatus::Reviewed,
                        reason: None,
                    }),
                    BatchMutation::TransitionTask(TransitionTaskInput {
                        task_id: t1.clone(),
                        to: TaskStatus::Ready,
                        reason: None,
                    }),
                    BatchMutation::CreateTask(CreateTaskInput {
                        task_id: t2.clone(),
                        prd_id: prd_id.clone(),
                        title: "Without host_id".to_owned(),
                        acceptance_criteria: vec!["ok".to_owned()],
                        conflict_files: vec!["src/no_host.rs".to_owned()],
                        conflict_groups: Vec::new(),
                        depends_on: Vec::new(),
                        verification_contract: VerificationContract {
                            required_commands: vec!["echo ok".to_owned()],
                            ..VerificationContract::default()
                        },
                    }),
                    BatchMutation::TransitionTask(TransitionTaskInput {
                        task_id: t2.clone(),
                        to: TaskStatus::Reviewed,
                        reason: None,
                    }),
                    BatchMutation::TransitionTask(TransitionTaskInput {
                        task_id: t2.clone(),
                        to: TaskStatus::Ready,
                        reason: None,
                    }),
                ],
                lead,
                ts(10),
            )
            .unwrap();

        // 1. Configured host_id propagates through claims::claim AND submit::submit_with_host.
        let expected_host = HostId::new("sat-build-01").unwrap();
        let cfg_with_host = AnvilConfig {
            host_id: Some(expected_host.clone()),
            ..AnvilConfig::default()
        };
        let claimed = claims::claim(
            &store,
            claims::ClaimRequest {
                task_id: t1.clone(),
                holder: worker.clone(),
                claim_id: Some(ClaimId::new("CLM-prop-host").unwrap()),
                acknowledge_release: None,
                identity: ClaimIdentity::default(),
                ttl_secs: Some(600),
                max_age_secs: Some(2400),
                config: &cfg_with_host,
                now: ts(20),
                working_dir: &work_dir,
                mode: ClaimIsolationMode::Auto,
                worktree_path: None,
                base_ref: None,
                worktree_kind: None,
            },
        )
        .unwrap();
        assert_eq!(claimed.claim.host_id.as_ref(), Some(&expected_host));
        assert_eq!(
            claimed.claim.os.as_deref(),
            Some(std::env::consts::OS.to_ascii_lowercase().as_str())
        );
        assert_eq!(
            claimed.claim.arch.as_deref(),
            Some(std::env::consts::ARCH.to_ascii_lowercase().as_str())
        );

        let host_attr = cfg_with_host.host_attribution().unwrap();
        let _submitted = crate::submit::submit_with_host(
            &store,
            crate::submit::Submission {
                task_id: &t1,
                claim: Some(claimed.claim.claim_id.as_str()),
                actor: worker.clone(),
                session_id: None,
                commands: vec!["echo ok".to_owned()],
                diff_files: Vec::new(),
                category: EvidenceCategory::Completion,
                timeout_secs: 30,
                working_dir: &work_dir,
                checkout_root: &work_dir,
                parsed_prd: Some(&parsed),
            },
            host_attr,
            ts(25),
        )
        .unwrap();

        let attempts = store
            .list_evidence_attempts(&t1, Some(&claimed.claim.claim_id))
            .unwrap();
        assert_eq!(attempts.len(), 1);
        assert_eq!(attempts[0].host_id.as_ref(), Some(&expected_host));

        let snap = store.canonical_snapshot().unwrap();
        let t1_evidence: Vec<_> = snap
            .document
            .evidence_records
            .iter()
            .filter(|row| row.task_id == t1)
            .collect();
        assert_eq!(t1_evidence.len(), 1);
        assert_eq!(t1_evidence[0].host_id.as_ref(), Some(&expected_host));
        assert_eq!(
            t1_evidence[0].os.as_deref(),
            Some(std::env::consts::OS.to_ascii_lowercase().as_str())
        );

        // 2. Unconfigured host_id leaves attribution empty and omitted from serialized events.
        let cfg_without_host = AnvilConfig::default();
        assert!(cfg_without_host.host_attribution().unwrap().is_empty());
        let claimed_plain = claims::claim(
            &store,
            claims::ClaimRequest {
                task_id: t2.clone(),
                holder: worker.clone(),
                claim_id: Some(ClaimId::new("CLM-prop-plain").unwrap()),
                acknowledge_release: None,
                identity: ClaimIdentity::default(),
                ttl_secs: Some(600),
                max_age_secs: Some(2400),
                config: &cfg_without_host,
                now: ts(30),
                working_dir: &work_dir,
                mode: ClaimIsolationMode::Auto,
                worktree_path: None,
                base_ref: None,
                worktree_kind: None,
            },
        )
        .unwrap();
        assert!(claimed_plain.claim.host_id.is_none());
        assert!(claimed_plain.claim.os.is_none());
        assert!(claimed_plain.claim.arch.is_none());
        let plain_json = serde_json::to_string(&claimed_plain.event).unwrap();
        assert!(!plain_json.contains("host_id"));
        let _ = sha;
    }
}
