#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! TDD suite for `v0.6-delivery-timeline:T007` — correlate review stages, CI attempts,
//! canceled/superseded runs, closing dispositions, and native shared check reuses
//! strictly read-only (`R005`, `R006`, `R007`, `R010`).

use std::collections::BTreeMap;
use std::fs;

use anvil_actions::delivery_runs::{DeliveryRunsRequest, RunProvenance, correlate_delivery_runs};
use anvil_actions::observations::{
    ObservationDiagnostic, ObservationOutcome, ObservationSourceStatus,
};
use anvil_core::{
    ActorId, ApprovalAuthority, CheckCompletedData, CheckOutcomeKind, CheckReuseInputs, ClaimId,
    ClosingFindingRecordedData, ClosingFindingStatus, ClosingOwnerDecisionKind,
    ClosingOwnerDecisionRecordedData, ClosingResultIdentity, ClosingReviewRecordedData,
    ClosingReviewStatus, CommandProof, DiffProof, EvidenceBundle, EvidenceGatePolicy, PrdId,
    PrdStatus, ProjectId, ProofId, TaskId, TaskStatus, Timestamp, VerificationContract, sha256_hex,
};
use anvil_store::{
    AUDIT_LOG_FILENAME, ClaimIdentity, ClaimTaskInput, CreateTaskInput, EVENTS_LOG_FILENAME,
    STATE_DB_FILENAME, Store,
};
use serde_json::json;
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

fn seed_prd_and_tasks(
    state_dir: &std::path::Path,
    project_name: &str,
    prd_name: &str,
    task_names: &[&str],
    t0: Timestamp,
) -> (Store, ProjectId, PrdId, Vec<TaskId>, ActorId) {
    let lead = actor("human:lead");
    let auth = ApprovalAuthority::human_confirmed(lead.clone());
    let project_id = ProjectId::new(project_name).unwrap();
    let store = Store::init(
        state_dir,
        project_id.clone(),
        "Delivery Runs TDD",
        lead.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    let prd_id = PrdId::new(prd_name).unwrap();
    store
        .create_prd(
            prd_id.clone(),
            format!("PRD {prd_id}"),
            sha256_hex(prd_id.as_str().as_bytes()),
            lead.clone(),
            t0.checked_add_secs(1).unwrap(),
        )
        .unwrap();
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Reviewed,
            None,
            None,
            lead.clone(),
            t0.checked_add_secs(2).unwrap(),
        )
        .unwrap();
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Approved,
            None,
            Some(&auth),
            lead.clone(),
            t0.checked_add_secs(3).unwrap(),
        )
        .unwrap();

    let mut tids = Vec::new();
    for name in task_names {
        let tid = TaskId::new(*name).unwrap();
        store
            .create_task(
                CreateTaskInput {
                    task_id: tid.clone(),
                    prd_id: prd_id.clone(),
                    title: format!("Task {tid}"),
                    acceptance_criteria: vec!["Correlated accurately".to_owned()],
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
                &tid,
                TaskStatus::Reviewed,
                None,
                lead.clone(),
                t0.checked_add_secs(6).unwrap(),
            )
            .unwrap();
        store
            .transition_task(
                &tid,
                TaskStatus::Ready,
                None,
                lead.clone(),
                t0.checked_add_secs(7).unwrap(),
            )
            .unwrap();
        tids.push(tid);
    }

    (store, project_id, prd_id, tids, lead)
}

#[test]
fn reviewer_timeout_retry_old_head_approval_and_changes_requested_stay_distinct_from_native_approval()
 {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let t0 = ts("2026-12-20T10:00:00Z");
    let worker = actor("agent:worker-1");
    let reviewer = actor("agent:closing-rev");

    let (store, project_id, prd_id, tids, lead) = seed_prd_and_tasks(
        &state_dir,
        "prj-delivery-runs-ac1",
        "PRD-runs-ac1",
        &["runs-ac1:T001", "runs-ac1:T002"],
        t0,
    );
    let t1 = tids[0].clone();
    let t_followup = tids[1].clone();

    let clm1 = ClaimId::new("CLM-runs-1").unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: t1.clone(),
            claim_id: clm1.clone(),
            holder: worker.clone(),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 7200,
            identity: ClaimIdentity::default(),
            now: t0.checked_add_secs(10).unwrap(),
        })
        .unwrap();

    let old_head = sha40("aa");
    let new_head = sha40("bb");
    let reuse_inputs = CheckReuseInputs {
        tree: sha40("11"),
        command: "cargo test".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux-x86_64".to_owned(),
        program_version: "rustc-1.98".to_owned(),
        setup_commands: Vec::new(),
        check_env: BTreeMap::new(),
    };
    let reuse_key = reuse_inputs.reuse_key().unwrap();

    // Native failed check on old_head MUST stay preserved even after a later pass on new_head!
    store
        .record_check_completed(
            CheckCompletedData {
                result_id: "chkres-fail-old".to_owned(),
                check_id: None,
                task_id: t1.clone(),
                claim_id: Some(clm1.clone()),
                commit_sha: Some(old_head.clone()),
                reuse_inputs: reuse_inputs.clone(),
                reuse_key: reuse_key.clone(),
                outcome: CheckOutcomeKind::CheckFailed,
                exit_code: Some(1),
                attempt_count: 1,
                test_count: Some(4),
                output_extract: "1 failed".to_owned(),
                next_step: None,
                reused_from_result_id: None,
                duration_ms: 90,
                host_id: None,
                os: None,
                arch: None,
            },
            worker.clone(),
            t0.checked_add_secs(20).unwrap(),
        )
        .unwrap();

    // Native passing check + evidence submitted on new_head (still NeedsReview, NOT natively approved).
    let new_reuse_inputs = CheckReuseInputs {
        tree: sha40("22"),
        ..reuse_inputs
    };
    let new_reuse_key = new_reuse_inputs.reuse_key().unwrap();
    store
        .record_check_completed(
            CheckCompletedData {
                result_id: "chkres-pass-new".to_owned(),
                check_id: None,
                task_id: t1.clone(),
                claim_id: Some(clm1.clone()),
                commit_sha: Some(new_head.clone()),
                reuse_inputs: new_reuse_inputs,
                reuse_key: new_reuse_key,
                outcome: CheckOutcomeKind::Passed,
                exit_code: Some(0),
                attempt_count: 1,
                test_count: Some(4),
                output_extract: "4 passed".to_owned(),
                next_step: None,
                reused_from_result_id: None,
                duration_ms: 110,
                host_id: None,
                os: None,
                arch: None,
            },
            worker.clone(),
            t0.checked_add_secs(60).unwrap(),
        )
        .unwrap();

    let ev_time = t0.checked_add_secs(65).unwrap();
    let bundle = EvidenceBundle {
        command_proofs: vec![CommandProof {
            id: ProofId::new("PRF-runs-new").unwrap(),
            command: "cargo test".to_owned(),
            exit_code: 0,
            stdout_sha256: sha256_hex(b"ok"),
            stderr_sha256: sha256_hex(b""),
            duration_ms: 110,
            recorded_at: ev_time,
            working_dir_rel: None,
        }],
        diff_proofs: vec![DiffProof {
            id: ProofId::new("PRF-runs-new-diff").unwrap(),
            base_commit: Some(sha40("01")),
            head_commit: Some(new_head.clone()),
            files_changed: vec!["crates/anvil-actions/src/delivery_runs.rs".to_owned()],
            diff_sha256: sha256_hex(b"diff-new"),
            recorded_at: ev_time,
        }],
        assertion_proofs: Vec::new(),
    };
    store
        .submit_evidence(&t1, &clm1, bundle, worker, ev_time)
        .unwrap();

    // Attach a closing review with a linked follow-up task (`runs-ac1:T002`) so R007 links it.
    let mut task_commits = BTreeMap::new();
    task_commits.insert(t1.clone(), new_head.clone());
    let closing_identity = ClosingResultIdentity {
        prd_id: prd_id.clone(),
        approved_revision: 1,
        task_commits: task_commits.clone(),
    };
    store
        .record_closing_review(
            ClosingReviewRecordedData {
                review_id: "CRV-runs-1".to_owned(),
                prd_id: prd_id.clone(),
                approved_revision: 1,
                result_key: closing_identity.result_key().unwrap(),
                task_commits,
                integrated_commit: sha40("ff"),
                status: ClosingReviewStatus::Completed,
                manual: false,
                reason: Some("closing review recorded".to_owned()),
                requirement_results: Vec::new(),
            },
            reviewer.clone(),
            t0.checked_add_secs(70).unwrap(),
        )
        .unwrap();
    store
        .record_closing_finding(
            ClosingFindingRecordedData {
                review_id: "CRV-runs-1".to_owned(),
                finding_id: "FND-runs-1".to_owned(),
                prd_id: prd_id.clone(),
                title: "Follow-up edge case".to_owned(),
                user_impact: "Edge case coverage".to_owned(),
                test_command: "cargo test".to_owned(),
                requirement_id: Some("R007".to_owned()),
                high_impact: false,
                test_commit_ref: None,
                status: ClosingFindingStatus::AwaitingOwner,
                status_reason: None,
                linked_task_id: None,
                disputed_reason: None,
            },
            reviewer,
            t0.checked_add_secs(72).unwrap(),
        )
        .unwrap();
    store
        .record_closing_owner_decision(
            ClosingOwnerDecisionRecordedData {
                review_id: "CRV-runs-1".to_owned(),
                finding_id: "FND-runs-1".to_owned(),
                prd_id,
                decision: ClosingOwnerDecisionKind::FixIt,
                reason: "track in follow-up".to_owned(),
                created_task_id: Some(t_followup.clone()),
            },
            lead,
            t0.checked_add_secs(75).unwrap(),
        )
        .unwrap();

    // Write local observations:
    // 1. Review attempt 1 on old_head: timed out (`execution_failed`) with recovery_ref
    // 2. Review attempt 2 on old_head: retried and reported `approved` (STALE for new_head!)
    // 3. Review attempt 3 on new_head: reported `changes_requested` (distinct from `execution_failed`)
    // 4. Review attempt 4 on old_head: `cancelled`
    // 5. CI attempt 1 on old_head: `superseded`
    let obs_path = tmp.path().join("observations.jsonl");
    let lines = [
        json!({
            "schema_version": 1,
            "observation_id": "obs-rev-timeout-1",
            "project_id": project_id.as_str(),
            "kind": "review_attempt",
            "source": "anvil-review",
            "run_id": "run-rev-old-1",
            "task_attempts": [{ "task_id": t1.as_str(), "claim_id": clm1.as_str(), "generation": 1 }],
            "head_sha": old_head,
            "queued_at": "2026-12-20T10:00:25Z",
            "started_at": "2026-12-20T10:00:26Z",
            "finished_at": "2026-12-20T10:00:40Z",
            "outcome": "execution_failed",
            "review_stage": "verifier_judge",
            "review_round": 1,
            "recovery_ref": "retry-rev-old-2",
            "case_id": "case-missing-never-opened-1"
        }),
        json!({
            "schema_version": 1,
            "observation_id": "obs-rev-retry-old-approved",
            "project_id": project_id.as_str(),
            "kind": "review_attempt",
            "source": "anvil-review",
            "run_id": "run-rev-old-2",
            "task_attempts": [{ "task_id": t1.as_str(), "claim_id": clm1.as_str(), "generation": 1 }],
            "head_sha": old_head,
            "queued_at": "2026-12-20T10:00:41Z",
            "started_at": "2026-12-20T10:00:42Z",
            "finished_at": "2026-12-20T10:00:55Z",
            "outcome": "approved",
            "review_stage": "verifier_judge",
            "review_round": 1,
            "recovery_ref": "retry-rev-old-2",
            "case_id": "case-missing-never-opened-1"
        }),
        json!({
            "schema_version": 1,
            "observation_id": "obs-rev-new-changes-req",
            "project_id": project_id.as_str(),
            "kind": "review_attempt",
            "source": "anvil-review",
            "run_id": "run-rev-new-1",
            "task_attempts": [{ "task_id": t1.as_str(), "claim_id": clm1.as_str(), "generation": 1 }],
            "head_sha": new_head,
            "queued_at": "2026-12-20T10:01:10Z",
            "started_at": "2026-12-20T10:01:12Z",
            "finished_at": "2026-12-20T10:01:30Z",
            "outcome": "changes_requested",
            "review_stage": "verifier_judge",
            "review_round": 2,
            "finding_ids": ["F001"],
            "closing_disposition_ref": "CRV-runs-1",
            "followup_ids": ["FUP-001"]
        }),
        json!({
            "schema_version": 1,
            "observation_id": "obs-rev-cancelled",
            "project_id": project_id.as_str(),
            "kind": "review_attempt",
            "source": "anvil-review",
            "run_id": "run-rev-cancel-1",
            "task_attempts": [{ "task_id": t1.as_str(), "claim_id": clm1.as_str(), "generation": 1 }],
            "head_sha": old_head,
            "queued_at": "2026-12-20T10:00:56Z",
            "started_at": "2026-12-20T10:00:57Z",
            "finished_at": "2026-12-20T10:00:59Z",
            "outcome": "cancelled",
            "review_stage": "security_specialist",
            "review_round": 1
        }),
        json!({
            "schema_version": 1,
            "observation_id": "obs-ci-superseded",
            "project_id": project_id.as_str(),
            "kind": "ci_attempt",
            "source": "github-actions",
            "run_id": "ci-run-101",
            "task_attempts": [{ "task_id": t1.as_str(), "claim_id": clm1.as_str(), "generation": 1 }],
            "head_sha": old_head,
            "queued_at": "2026-12-20T10:00:22Z",
            "started_at": "2026-12-20T10:00:24Z",
            "finished_at": "2026-12-20T10:00:58Z",
            "outcome": "superseded",
            "ci_attempt": 1
        }),
    ];
    let payload = lines
        .iter()
        .map(|v| serde_json::to_string(v).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&obs_path, format!("{payload}\n")).unwrap();

    let events_before = fs::read(state_dir.join(EVENTS_LOG_FILENAME)).unwrap();
    let db_before = fs::read(state_dir.join(STATE_DB_FILENAME)).unwrap();

    let corr = correlate_delivery_runs(
        &state_dir,
        &DeliveryRunsRequest::new(vec![t1], t0.checked_add_secs(120).unwrap())
            .with_observations_path(&obs_path),
    )
    .unwrap();

    assert_eq!(
        corr.observation_source_status,
        ObservationSourceStatus::Loaded
    );
    assert_eq!(corr.tasks.len(), 1);
    assert!(
        !corr.tasks[0].native_approved,
        "reported approval never approves natively"
    );
    assert_eq!(
        corr.tasks[0].current_candidate_head.as_deref(),
        Some(new_head.as_str())
    );

    // AC #1: Timeout attempt AND old-head retry approval BOTH stay visible, neither approves new_head.
    assert_eq!(corr.review_attempts.len(), 4);
    let timeout = corr
        .review_attempts
        .iter()
        .find(|r| r.run_id == "run-rev-old-1")
        .unwrap();
    assert_eq!(timeout.provenance, RunProvenance::Reported);
    assert_eq!(timeout.outcome, ObservationOutcome::ExecutionFailed);
    assert_eq!(timeout.recovery_ref.as_deref(), Some("retry-rev-old-2"));
    assert!(timeout.stale_for_current_head);
    assert!(!timeout.applies_to_current_candidate);
    assert!(!timeout.grants_native_approval);

    let old_approved = corr
        .review_attempts
        .iter()
        .find(|r| r.run_id == "run-rev-old-2")
        .unwrap();
    assert_eq!(old_approved.provenance, RunProvenance::Reported);
    assert_eq!(old_approved.outcome, ObservationOutcome::Approved);
    assert!(old_approved.stale_for_current_head);
    assert!(
        !old_approved.applies_to_current_candidate,
        "old-head approval must NOT apply to new candidate"
    );
    assert!(!old_approved.grants_native_approval);

    // Reported `changes_requested` stays distinct from `execution_failed` and links closing follow-up.
    let changes_req = corr
        .review_attempts
        .iter()
        .find(|r| r.run_id == "run-rev-new-1")
        .unwrap();
    assert_eq!(changes_req.outcome, ObservationOutcome::ChangesRequested);
    assert_ne!(changes_req.outcome, ObservationOutcome::ExecutionFailed);
    assert!(!changes_req.stale_for_current_head);
    assert!(changes_req.applies_to_current_candidate);
    assert!(!changes_req.grants_native_approval);
    assert_eq!(
        changes_req.closing_disposition_ref.as_deref(),
        Some("CRV-runs-1")
    );
    assert!(
        changes_req
            .linked_closing_review_ids
            .contains(&"CRV-runs-1".to_owned())
    );
    assert!(changes_req.followup_ids.contains(&"FUP-001".to_owned()));
    assert!(changes_req.followup_ids.contains(&t_followup.to_string()));

    // Canceled review attempt and superseded CI run are both retained!
    assert!(
        corr.review_attempts
            .iter()
            .any(|r| r.run_id == "run-rev-cancel-1" && r.outcome == ObservationOutcome::Cancelled)
    );
    assert_eq!(corr.ci_attempts.len(), 1);
    assert_eq!(corr.ci_attempts[0].outcome, ObservationOutcome::Superseded);
    assert!(corr.ci_attempts[0].stale_for_current_head);

    // Native failure before a later pass stays preserved!
    assert_eq!(corr.distinct_native_executions, 2);
    assert_eq!(corr.failed_native_executions, 1);
    assert!(
        corr.native_proofs
            .iter()
            .any(|p| p.result_id == "chkres-fail-old" && p.outcome == CheckOutcomeKind::CheckFailed)
    );
    assert!(
        corr.native_proofs
            .iter()
            .any(|p| p.result_id == "chkres-pass-new" && p.outcome == CheckOutcomeKind::Passed)
    );

    // Stale candidate head diagnostic recorded without dropping old-head observations.
    assert!(corr.observation_diagnostics.iter().any(|d| matches!(
        d,
        ObservationDiagnostic::StaleCandidateHead {
            observation_id,
            ..
        } if observation_id == "obs-rev-retry-old-approved"
    )));

    // Strictly read-only: zero state changes, zero audit logs, zero case-file reruns.
    assert_eq!(
        fs::read(state_dir.join(EVENTS_LOG_FILENAME)).unwrap(),
        events_before
    );
    assert_eq!(
        fs::read(state_dir.join(STATE_DB_FILENAME)).unwrap(),
        db_before
    );
    assert!(!state_dir.join(AUDIT_LOG_FILENAME).exists());
}

#[test]
fn shared_native_proof_with_verified_reuse_shows_both_task_links_one_execution_one_reuse_and_no_rerun()
 {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let t0 = ts("2026-12-20T11:00:00Z");
    let worker = actor("agent:worker-shared");

    let (store, project_id, _prd_id, tids, _lead) = seed_prd_and_tasks(
        &state_dir,
        "prj-delivery-runs-ac2",
        "PRD-runs-ac2",
        &["runs-ac2:T001", "runs-ac2:T002"],
        t0,
    );
    let t1 = tids[0].clone();
    let t2 = tids[1].clone();
    let clm1 = ClaimId::new("CLM-shared-1").unwrap();
    let clm2 = ClaimId::new("CLM-shared-2").unwrap();
    for (tid, cid, offset) in [(&t1, &clm1, 10i64), (&t2, &clm2, 12i64)] {
        store
            .claim_task(ClaimTaskInput {
                task_id: tid.clone(),
                claim_id: cid.clone(),
                holder: worker.clone(),
                lease_ttl_secs: 3600,
                max_claim_age_secs: 7200,
                identity: ClaimIdentity::default(),
                now: t0.checked_add_secs(offset).unwrap(),
            })
            .unwrap();
    }

    let shared_commit = sha40("cc");
    let reuse_inputs = CheckReuseInputs {
        tree: sha40("33"),
        command: "cargo test --locked --workspace".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux-x86_64".to_owned(),
        program_version: "rustc-1.98".to_owned(),
        setup_commands: Vec::new(),
        check_env: BTreeMap::new(),
    };
    let reuse_key = reuse_inputs.reuse_key().unwrap();

    // Task 1 executes the check once.
    store
        .record_check_completed(
            CheckCompletedData {
                result_id: "chkres-origin-1".to_owned(),
                check_id: None,
                task_id: t1.clone(),
                claim_id: Some(clm1.clone()),
                commit_sha: Some(shared_commit.clone()),
                reuse_inputs: reuse_inputs.clone(),
                reuse_key: reuse_key.clone(),
                outcome: CheckOutcomeKind::Passed,
                exit_code: Some(0),
                attempt_count: 1,
                test_count: Some(12),
                output_extract: "12 passed".to_owned(),
                next_step: None,
                reused_from_result_id: None,
                duration_ms: 450,
                host_id: None,
                os: None,
                arch: None,
            },
            worker.clone(),
            t0.checked_add_secs(30).unwrap(),
        )
        .unwrap();

    // Task 2 records a verified reuse pointing to `chkres-origin-1`.
    store
        .record_check_completed(
            CheckCompletedData {
                result_id: "chkres-reuse-2".to_owned(),
                check_id: None,
                task_id: t2.clone(),
                claim_id: Some(clm2.clone()),
                commit_sha: Some(shared_commit.clone()),
                reuse_inputs,
                reuse_key,
                outcome: CheckOutcomeKind::Passed,
                exit_code: Some(0),
                attempt_count: 1,
                test_count: Some(12),
                output_extract: "reused 12 passed".to_owned(),
                next_step: None,
                reused_from_result_id: Some("chkres-origin-1".to_owned()),
                duration_ms: 0,
                host_id: None,
                os: None,
                arch: None,
            },
            worker,
            t0.checked_add_secs(35).unwrap(),
        )
        .unwrap();

    // Observation references a non-existent case file ID (`case-missing-404`) and is emitted once
    // per task with the same `(source, run_id)` to verify shared-run deduplication + per-task links!
    let obs_path = tmp.path().join("shared_obs.jsonl");
    let obs_lines = [
        json!({
            "schema_version": 1,
            "observation_id": "obs-shared-rev-a",
            "project_id": project_id.as_str(),
            "kind": "review_attempt",
            "source": "anvil-review",
            "run_id": "run-shared-pr-1",
            "task_attempts": [{ "task_id": t1.as_str(), "claim_id": clm1.as_str(), "generation": 1 }],
            "head_sha": shared_commit,
            "queued_at": "2026-12-20T11:00:40Z",
            "started_at": "2026-12-20T11:00:42Z",
            "finished_at": "2026-12-20T11:01:00Z",
            "outcome": "approved",
            "review_stage": "verifier_judge",
            "review_round": 1,
            "case_id": "case-missing-404",
            "token_delta": { "input_tokens": 100, "cached_input_tokens": 75, "output_tokens": 10 }
        }),
        json!({
            "schema_version": 1,
            "observation_id": "obs-shared-rev-b",
            "project_id": project_id.as_str(),
            "kind": "review_attempt",
            "source": "anvil-review",
            "run_id": "run-shared-pr-1",
            "task_attempts": [{ "task_id": t2.as_str(), "claim_id": clm2.as_str(), "generation": 1 }],
            "head_sha": shared_commit,
            "queued_at": "2026-12-20T11:00:40Z",
            "started_at": "2026-12-20T11:00:42Z",
            "finished_at": "2026-12-20T11:01:00Z",
            "outcome": "approved",
            "review_stage": "verifier_judge",
            "review_round": 1,
            "case_id": "case-missing-404",
            "token_delta": { "input_tokens": 100, "cached_input_tokens": 75, "output_tokens": 10 }
        }),
    ];
    fs::write(
        &obs_path,
        format!(
            "{}\n{}\n",
            serde_json::to_string(&obs_lines[0]).unwrap(),
            serde_json::to_string(&obs_lines[1]).unwrap()
        ),
    )
    .unwrap();

    let events_before = fs::read(state_dir.join(EVENTS_LOG_FILENAME)).unwrap();
    let db_before = fs::read(state_dir.join(STATE_DB_FILENAME)).unwrap();

    let corr = correlate_delivery_runs(
        &state_dir,
        &DeliveryRunsRequest::new(
            vec![t1.clone(), t2.clone()],
            t0.checked_add_secs(90).unwrap(),
        )
        .with_observations_path(&obs_path),
    )
    .unwrap();

    // AC #2: One native execution, one verified reuse, both task links in one shared proof group.
    assert_eq!(corr.distinct_native_executions, 1);
    assert_eq!(corr.verified_native_reuses, 1);
    assert_eq!(corr.failed_native_executions, 0);
    assert_eq!(corr.shared_proof_groups.len(), 1);
    let grp = &corr.shared_proof_groups[0];
    assert_eq!(grp.origin_result_id, "chkres-origin-1");
    assert!(grp.origin_in_selection);
    assert_eq!(grp.execution_count, 1);
    assert_eq!(grp.reuse_count, 1);
    assert_eq!(grp.linked_tasks.len(), 2);
    assert!(
        grp.linked_tasks
            .iter()
            .any(|l| l.task_id == t1 && l.result_id == "chkres-origin-1" && !l.is_reuse)
    );
    assert!(
        grp.linked_tasks
            .iter()
            .any(|l| l.task_id == t2 && l.result_id == "chkres-reuse-2" && l.is_reuse)
    );

    // Shared reported review run collapsed into ONE review attempt preserving both task links,
    // without opening `case-missing-404` or triggering any rerun.
    assert_eq!(corr.review_attempts.len(), 1);
    assert_eq!(
        corr.review_attempts[0].case_id.as_deref(),
        Some("case-missing-404")
    );
    assert_eq!(corr.review_attempts[0].task_attempts.len(), 2);
    assert_eq!(corr.duplicate_observations_collapsed, 1);
    assert!(!corr.review_attempts[0].grants_native_approval);

    assert_eq!(
        fs::read(state_dir.join(EVENTS_LOG_FILENAME)).unwrap(),
        events_before
    );
    assert_eq!(
        fs::read(state_dir.join(STATE_DB_FILENAME)).unwrap(),
        db_before
    );
    assert!(!state_dir.join(AUDIT_LOG_FILENAME).exists());
}

#[test]
fn invalid_scoped_associations_keep_the_real_source_line_after_sorting() {
    use anvil_actions::delivery_runs::DeliveryRunError;
    use anvil_actions::observations::ObservationError;

    let tmp = TempDir::new().unwrap();
    let state = tmp.path().join("state");
    let observation_file = tmp.path().join("observations.jsonl");
    let start = ts("2026-12-20T10:00:00Z");
    let (_store, project, _, tasks, _) = seed_prd_and_tasks(
        &state,
        "prj-observations",
        "PRD-runs",
        &["runs:T001"],
        start,
    );
    let request = DeliveryRunsRequest::new(tasks, start.checked_add_secs(90).unwrap())
        .with_observations_path(&observation_file);
    let line = |id: &str, association| {
        json!({
            "schema_version": 1, "project_id": project, "observation_id": id,
            "kind": "dispatch", "source": "test", "run_id": "run-1",
            "task_attempts": [association], "outcome": "passed",
        })
    };
    let valid = line("later", json!({"task_id":"runs:T001"}));
    for (association, reason) in [
        (json!({"task_id":"runs:T002"}), "unknown task_id"),
        (
            json!({"task_id":"runs:T001", "prd_id": "PRD-other"}),
            "belongs to",
        ),
        (
            json!({"task_id":"runs:T001", "claim_id":"CLM-absent"}),
            "unknown claim_id",
        ),
    ] {
        let invalid = line("earlier", association);
        fs::write(&observation_file, format!("{valid}\n\n{invalid}\n")).unwrap();
        let error = correlate_delivery_runs(&state, &request).unwrap_err();
        assert!(
            matches!(&error, DeliveryRunError::Observations(ObservationError::ImpossibleAssociation {
            line: 3, observation_id, detail
        }) if observation_id == "earlier" && detail.contains(reason)),
            "{error}"
        );
    }
}
