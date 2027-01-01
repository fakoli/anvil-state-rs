#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! TDD suite for `v0.6-delivery-timeline:T008` — deterministic synthetic UTC interval occupancy,
//! elapsed time & throughput, token deduplication & coverage, wait separation, and no invented
//! durations on clock reversals, missing readiness, or open waits (`R008`, `R009`, `R010`).

use std::collections::BTreeMap;
use std::fs;

use anvil_actions::delivery_metrics::{
    CoverageRatio, ElapsedWindowStatus, TaskWindowEndpoint, TokenUsageSample, WorkerInterval,
    compute_delivery_metrics, compute_elapsed_window, compute_occupancy_metrics,
    summarize_deduplicated_tokens, summarize_timestamp_durations,
};
use anvil_actions::delivery_runs::DeliveryRunsRequest;
use anvil_actions::observations::TokenDelta;
use anvil_core::{
    AcceptanceDecision, AcceptanceProof, ActorId, ApprovalAuthority, CheckCompletedData,
    CheckOutcomeKind, CheckReuseInputs, ClaimId, CommandProof, DiffProof, EvidenceBundle,
    EvidenceGatePolicy, PrdId, PrdStatus, ProjectId, ProofId, TaskId, TaskLandedRecordedData,
    TaskStatus, Timestamp, VerificationContract, sha256_hex,
};
use anvil_store::{
    AskTaskQuestionInput, AskTaskQuestionOutcome, ClaimIdentity, ClaimTaskInput, CreateTaskInput,
    Store,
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

#[test]
fn half_open_occupancy_computes_peak_busy_wall_worker_seconds_and_adjacent_non_overlap() {
    let t0 = ts("2026-12-20T10:00:00Z");
    let t5 = ts("2026-12-20T10:00:05Z");
    let t10 = ts("2026-12-20T10:00:10Z");
    let t15 = ts("2026-12-20T10:00:15Z");
    let t20 = ts("2026-12-20T10:00:20Z");

    // AC #1: Two workers running [0, 10) and [5, 15) -> peak 2, 15s busy, 20 worker-seconds.
    let occ = compute_occupancy_metrics(&[
        WorkerInterval {
            identity: "w1".to_owned(),
            start: Some(t0),
            end: Some(t10),
        },
        WorkerInterval {
            identity: "w2".to_owned(),
            start: Some(t5),
            end: Some(t15),
        },
    ]);
    assert_eq!(occ.peak_concurrent_workers, 2);
    assert_eq!(occ.busy_wall_time_ms, 15_000);
    assert_eq!(occ.worker_time_ms, 20_000);
    assert!((occ.busy_wall_time_secs() - 15.0).abs() < 1e-9);
    assert!((occ.worker_seconds() - 20.0).abs() < 1e-9);
    assert_eq!(occ.overlapping_interval_count, 2);
    assert_eq!(occ.valid_interval_count, 2);

    // AC #1: Adjacent half-open intervals [0, 10) and [10, 20) NEVER overlap -> peak 1!
    let adj = compute_occupancy_metrics(&[
        WorkerInterval {
            identity: "w1".to_owned(),
            start: Some(t0),
            end: Some(t10),
        },
        WorkerInterval {
            identity: "w2".to_owned(),
            start: Some(t10),
            end: Some(t20),
        },
    ]);
    assert_eq!(adj.peak_concurrent_workers, 1);
    assert_eq!(adj.busy_wall_time_ms, 20_000);
    assert_eq!(adj.worker_time_ms, 20_000);
    assert_eq!(adj.overlapping_interval_count, 0);
}

#[test]
fn two_accepted_tasks_over_one_hour_and_deduplicated_token_delta_match_exact_counts() {
    let t0 = ts("2026-12-20T10:00:00Z");
    let t30m = ts("2026-12-20T10:30:00Z");
    let t60m = ts("2026-12-20T11:00:00Z");

    let t1 = TaskId::new("m:T001").unwrap();
    let t2 = TaskId::new("m:T002").unwrap();

    // AC #2: Two accepted tasks spanning one complete hour -> 2.0 accepted tasks per hour.
    // Repeating `(t1, rev=1)` still counts distinct accepted tasks once per selected revision!
    let window = compute_elapsed_window(&[
        TaskWindowEndpoint {
            task_id: t1.clone(),
            task_revision: 1,
            native_approved: true,
            first_claim_at: Some(t0),
            confirmed_reconciled_at: Some(t30m),
        },
        TaskWindowEndpoint {
            task_id: t2.clone(),
            task_revision: 1,
            native_approved: true,
            first_claim_at: Some(t30m),
            confirmed_reconciled_at: Some(t60m),
        },
    ]);
    assert_eq!(window.status, ElapsedWindowStatus::Complete);
    assert_eq!(window.total_elapsed_ms, Some(3_600_000));
    assert_eq!(window.distinct_accepted_tasks, 2);
    let rate = window.accepted_tasks_per_elapsed_hour.unwrap();
    assert!(
        (rate - 2.0).abs() < 1e-9,
        "expected 2.0 tasks/hr, got {rate}"
    );

    // Incomplete window (missing reconciliation endpoint) omits throughput!
    let incomplete = compute_elapsed_window(&[
        TaskWindowEndpoint {
            task_id: t1.clone(),
            task_revision: 1,
            native_approved: true,
            first_claim_at: Some(t0),
            confirmed_reconciled_at: Some(t30m),
        },
        TaskWindowEndpoint {
            task_id: t2.clone(),
            task_revision: 1,
            native_approved: false,
            first_claim_at: Some(t30m),
            confirmed_reconciled_at: None,
        },
    ]);
    assert_eq!(incomplete.status, ElapsedWindowStatus::Incomplete);
    assert_eq!(incomplete.total_elapsed_ms, None);
    assert_eq!(incomplete.accepted_tasks_per_elapsed_hour, None);
    assert_eq!(incomplete.unreconciled_task_count, 1);

    // AC #2: Repeated token delta (100 inclusive input, 75 cached, 10 output) counts 25 uncached
    // and 10 output ONCE while preserving both task links!
    let repeated_delta = TokenDelta {
        input_tokens: 100,
        cached_input_tokens: 75,
        output_tokens: 10,
    };
    let tokens = summarize_deduplicated_tokens(&[
        TokenUsageSample {
            source: "codex-harness".to_owned(),
            stable_identity: "run-shared-1".to_owned(),
            token_delta: Some(repeated_delta),
            task_ids: vec![t1.clone()],
        },
        TokenUsageSample {
            source: "codex-harness".to_owned(),
            stable_identity: "run-shared-1".to_owned(),
            token_delta: Some(repeated_delta),
            task_ids: vec![t2.clone()],
        },
    ]);
    assert_eq!(tokens.deduplicated_entries, 1);
    assert_eq!(
        tokens.coverage,
        CoverageRatio {
            covered: 1,
            total: 1
        }
    );
    assert_eq!(tokens.input_tokens, Some(100));
    assert_eq!(tokens.cached_input_tokens, Some(75));
    assert_eq!(tokens.uncached_input_tokens, Some(25));
    assert_eq!(tokens.output_tokens, Some(10));
    assert_eq!(tokens.task_links.get(&t1), Some(&1));
    assert_eq!(tokens.task_links.get(&t2), Some(&1));
}

#[test]
fn partial_worker_coverage_clock_reversal_missing_readiness_and_open_wait_invent_no_durations() {
    let t0 = ts("2026-12-20T12:00:00Z");
    let t10 = ts("2026-12-20T12:00:10Z");
    let t1 = TaskId::new("cov:T001").unwrap();
    let t2 = TaskId::new("cov:T002").unwrap();

    // AC #3: Only 1 of 2 workers reports usage -> coverage is 1 of 2 (never turns missing into 0).
    let partial_tokens = summarize_deduplicated_tokens(&[
        TokenUsageSample {
            source: "codex-harness".to_owned(),
            stable_identity: "worker-1".to_owned(),
            token_delta: Some(TokenDelta {
                input_tokens: 200,
                cached_input_tokens: 50,
                output_tokens: 40,
            }),
            task_ids: vec![t1.clone()],
        },
        TokenUsageSample {
            source: "codex-harness".to_owned(),
            stable_identity: "worker-2".to_owned(),
            token_delta: None,
            task_ids: vec![t2.clone()],
        },
    ]);
    assert_eq!(
        partial_tokens.coverage,
        CoverageRatio {
            covered: 1,
            total: 2
        }
    );
    assert_eq!(partial_tokens.uncached_input_tokens, Some(150));
    assert_eq!(partial_tokens.output_tokens, Some(40));

    // Zero of two workers reporting usage -> totals remain `None`, NEVER `Some(0)`!
    let zero_cov = summarize_deduplicated_tokens(&[
        TokenUsageSample {
            source: "codex-harness".to_owned(),
            stable_identity: "worker-a".to_owned(),
            token_delta: None,
            task_ids: vec![t1],
        },
        TokenUsageSample {
            source: "codex-harness".to_owned(),
            stable_identity: "worker-b".to_owned(),
            token_delta: None,
            task_ids: vec![t2],
        },
    ]);
    assert_eq!(
        zero_cov.coverage,
        CoverageRatio {
            covered: 0,
            total: 2
        }
    );
    assert_eq!(zero_cov.input_tokens, None);
    assert_eq!(zero_cov.output_tokens, None);

    // AC #3: Clock reversal (including sub-millisecond!), missing readiness, and open wait
    // yield NO invented durations!
    let durations = summarize_timestamp_durations(&[
        (
            Some(ts("2026-12-20T12:00:10.000500Z")),
            Some(ts("2026-12-20T12:00:10.000100Z")),
        ), // -400us reversal
        (None, Some(t10)), // missing readiness
        (Some(t0), None),  // open wait
    ]);
    assert_eq!(durations.sample_count, 0);
    assert_eq!(durations.total_ms, None);
    assert_eq!(durations.min_ms, None);
    assert_eq!(durations.max_ms, None);
    assert_eq!(durations.median_ms, None);
    assert_eq!(durations.clock_reversal_count, 1);
    assert_eq!(durations.missing_endpoint_count, 2);

    let occ = compute_occupancy_metrics(&[
        WorkerInterval {
            identity: "reversed".to_owned(),
            start: Some(t10),
            end: Some(t0),
        },
        WorkerInterval {
            identity: "open".to_owned(),
            start: Some(t0),
            end: None,
        },
    ]);
    assert_eq!(occ.valid_interval_count, 0);
    assert_eq!(occ.peak_concurrent_workers, 0);
    assert_eq!(occ.busy_wall_time_ms, 0);
    assert_eq!(occ.clock_reversal_count, 1);
    assert_eq!(occ.incomplete_interval_count, 1);
}

#[test]
fn end_to_end_delivery_metrics_from_store_computes_throughput_waits_findings_and_coverage() {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let t0 = ts("2026-12-20T14:00:00Z");
    let lead = actor("human:lead");
    let worker = actor("agent:worker-metrics");
    let auth = ApprovalAuthority::human_confirmed(lead.clone());
    let project_id = ProjectId::new("prj-delivery-metrics-e2e").unwrap();
    let store = Store::init(
        &state_dir,
        project_id.clone(),
        "Delivery Metrics E2E",
        lead.clone(),
        t0,
        EvidenceGatePolicy::default(),
    )
    .unwrap();

    let prd_id = PrdId::new("PRD-dm").unwrap();
    store
        .create_prd(
            prd_id.clone(),
            "Delivery Metrics PRD".to_owned(),
            sha256_hex(b"dm"),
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

    let t1 = TaskId::new("dm:T001").unwrap();
    let t2 = TaskId::new("dm:T002").unwrap();
    let clm1 = ClaimId::new("CLM-dm-1").unwrap();
    let clm2 = ClaimId::new("CLM-dm-2").unwrap();
    let commit1 = sha40("e1");
    let commit2 = sha40("e2");

    for (tid, cid, claim_off, done_off, sha, pid_tag) in [
        (&t1, &clm1, 10i64, 1810i64, &commit1, "dm1"),
        (&t2, &clm2, 1810i64, 3610i64, &commit2, "dm2"),
    ] {
        store
            .create_task(
                CreateTaskInput {
                    task_id: tid.clone(),
                    prd_id: prd_id.clone(),
                    title: format!("Task {tid}"),
                    acceptance_criteria: vec!["Measured".to_owned()],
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
        store
            .claim_task(ClaimTaskInput {
                task_id: tid.clone(),
                claim_id: cid.clone(),
                holder: worker.clone(),
                lease_ttl_secs: 3600,
                max_claim_age_secs: 7200,
                identity: ClaimIdentity::default(),
                now: t0.checked_add_secs(claim_off).unwrap(),
            })
            .unwrap();
        let question = store
            .ask_task_question(AskTaskQuestionInput {
                task_id: tid,
                actor: worker.clone(),
                session_id: None,
                question: "Keep the existing default?",
                assumption: Some("Keep it."),
                now: t0.checked_add_secs(claim_off + 5).unwrap(),
            })
            .unwrap();
        assert!(matches!(question, AskTaskQuestionOutcome::Asked(result) if !result.blocked_task));
        let reuse_inputs = CheckReuseInputs {
            tree: sha.clone(),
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
                    result_id: format!("chkres-{pid_tag}"),
                    check_id: None,
                    task_id: tid.clone(),
                    claim_id: Some(cid.clone()),
                    commit_sha: Some(sha.clone()),
                    reuse_inputs,
                    reuse_key,
                    outcome: CheckOutcomeKind::Passed,
                    exit_code: Some(0),
                    attempt_count: 1,
                    test_count: Some(2),
                    output_extract: "2 passed".to_owned(),
                    next_step: None,
                    reused_from_result_id: None,
                    duration_ms: 100,
                    host_id: None,
                    os: None,
                    arch: None,
                },
                worker.clone(),
                t0.checked_add_secs(done_off - 30).unwrap(),
            )
            .unwrap();
        let ev_time = t0.checked_add_secs(done_off - 20).unwrap();
        let bundle = EvidenceBundle {
            command_proofs: vec![CommandProof {
                id: ProofId::new(format!("PRF-{pid_tag}")).unwrap(),
                command: "cargo test".to_owned(),
                exit_code: 0,
                stdout_sha256: sha256_hex(b"ok"),
                stderr_sha256: sha256_hex(b""),
                duration_ms: 100,
                recorded_at: ev_time,
                working_dir_rel: None,
            }],
            diff_proofs: vec![DiffProof {
                id: ProofId::new(format!("PRF-{pid_tag}-diff")).unwrap(),
                base_commit: Some(sha40("01")),
                head_commit: Some(sha.clone()),
                files_changed: vec!["crates/anvil-actions/src/delivery_metrics.rs".to_owned()],
                diff_sha256: sha256_hex(sha.as_bytes()),
                recorded_at: ev_time,
            }],
            assertion_proofs: Vec::new(),
        };
        let digest = bundle.digest().unwrap();
        store
            .submit_evidence(tid, cid, bundle, worker.clone(), ev_time)
            .unwrap();
        store
            .apply_review(
                AcceptanceProof {
                    id: ProofId::new(format!("PRF-{pid_tag}-acc")).unwrap(),
                    project_id: project_id.clone(),
                    prd_id: prd_id.clone(),
                    task_id: tid.clone(),
                    claim_id: cid.clone(),
                    decision: AcceptanceDecision::Approved,
                    reviewer_id: lead.clone(),
                    accepted_at: t0.checked_add_secs(done_off - 10).unwrap(),
                    evidence_digest: digest,
                    verified_proof_id: None,
                    rationale: Some("ok".to_owned()),
                    algorithm: String::new(),
                    public_key: String::new(),
                    signer_id: String::new(),
                    signature: String::new(),
                },
                Some(&auth),
                lead.clone(),
                t0.checked_add_secs(done_off - 10).unwrap(),
            )
            .unwrap();
        store
            .complete_task(
                tid,
                cid,
                lead.clone(),
                t0.checked_add_secs(done_off).unwrap(),
            )
            .unwrap();
        store
            .record_task_landed(
                TaskLandedRecordedData {
                    task_id: tid.clone(),
                    commit_sha: Some(sha.clone()),
                    manual: false,
                    unchecked_commits: false,
                    reason: Some("merged".to_owned()),
                },
                lead.clone(),
                t0.checked_add_secs(done_off).unwrap(),
            )
            .unwrap();
    }

    // Two worker dispatches: [0, 10) (with token_delta) and [5, 15) (without token_delta), plus
    // a review finding and an open slot wait.
    let obs_path = tmp.path().join("metrics_obs.jsonl");
    let obs = [
        json!({
            "schema_version": 1,
            "observation_id": "obs-w1",
            "project_id": project_id.as_str(),
            "kind": "dispatch",
            "source": "codex-harness",
            "run_id": "run-w1",
            "task_attempts": [{ "task_id": t1.as_str(), "claim_id": clm1.as_str(), "generation": 1 }],
            "head_sha": commit1,
            "queued_at": "2026-12-20T14:00:10Z",
            "started_at": "2026-12-20T14:00:12Z",
            "finished_at": "2026-12-20T14:00:22Z",
            "outcome": "passed",
            "token_delta": { "input_tokens": 100, "cached_input_tokens": 75, "output_tokens": 10 }
        }),
        json!({
            "schema_version": 1,
            "observation_id": "obs-w2",
            "project_id": project_id.as_str(),
            "kind": "dispatch",
            "source": "codex-harness",
            "run_id": "run-w2",
            "task_attempts": [{ "task_id": t2.as_str(), "claim_id": clm2.as_str(), "generation": 1 }],
            "head_sha": commit2,
            "queued_at": "2026-12-20T14:00:15Z",
            "started_at": "2026-12-20T14:00:17Z",
            "finished_at": "2026-12-20T14:00:27Z",
            "outcome": "passed"
        }),
        json!({
            "schema_version": 1,
            "observation_id": "obs-open-slot-wait",
            "project_id": project_id.as_str(),
            "kind": "resource_wait",
            "source": "codex-harness",
            "run_id": "wait-slot-1",
            "task_attempts": [{ "task_id": t2.as_str() }],
            "started_at": "2026-12-20T14:00:15Z",
            "outcome": "blocked",
            "wait_reason": "slot_unavailable"
        }),
        json!({
            "schema_version": 1,
            "observation_id": "obs-rev-find",
            "project_id": project_id.as_str(),
            "kind": "review_attempt",
            "source": "anvil-review",
            "run_id": "rev-1",
            "task_attempts": [{ "task_id": t1.as_str() }],
            "head_sha": commit1,
            "queued_at": "2026-12-20T14:01:00Z",
            "started_at": "2026-12-20T14:01:05Z",
            "finished_at": "2026-12-20T14:01:25Z",
            "outcome": "changes_requested",
            "review_stage": "security_specialist",
            "review_round": 1,
            "finding_ids": ["F-SEC-01"]
        }),
    ];
    let text = obs
        .iter()
        .map(|v| serde_json::to_string(v).unwrap())
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&obs_path, format!("{text}\n")).unwrap();

    let request = DeliveryRunsRequest::new(vec![t1, t2], t0.checked_add_secs(4000).unwrap());
    // Without external executions, each worker submits at +1,780s relative to its claim.
    // The subsequent owner wait, approval and completion are outside that worker interval.
    let native = compute_delivery_metrics(&state_dir, &request).unwrap();
    assert_eq!(native.occupancy.worker_time_ms, 3_560_000);
    assert_eq!(native.waits.owner.total_wait_ms, Some(20_000));

    let report =
        compute_delivery_metrics(&state_dir, &request.with_observations_path(&obs_path)).unwrap();

    // First claim at +10s, last confirmed reconciliation at +3610s -> exact 1 hour, 2 accepted tasks -> 2.0/hr!
    assert_eq!(report.elapsed_window.status, ElapsedWindowStatus::Complete);
    assert_eq!(report.elapsed_window.total_elapsed_ms, Some(3_600_000));
    assert_eq!(report.elapsed_window.distinct_accepted_tasks, 2);
    assert!(
        (report
            .elapsed_window
            .accepted_tasks_per_elapsed_hour
            .unwrap()
            - 2.0)
            .abs()
            < 1e-9
    );

    // Peak 2 workers across [12, 22) and [17, 27), plus [65, 85) review -> busy = 15s + 20s = 35s, worker = 20s + 20s = 40s.
    assert_eq!(report.occupancy.peak_concurrent_workers, 2);
    assert_eq!(report.occupancy.busy_wall_time_ms, 35_000);
    assert_eq!(report.occupancy.worker_time_ms, 40_000);

    // Open slot wait yields NO invented duration (`total_wait_ms == None`, `open_waits == 1`).
    assert_eq!(report.waits.slot.open_waits, 1);
    assert_eq!(report.waits.slot.total_wait_ms, None);

    // First reported finding stage tracked by opaque finding ID.
    assert_eq!(report.first_reported_finding_stages.len(), 1);
    assert_eq!(
        report.first_reported_finding_stages[0].finding_id,
        "F-SEC-01"
    );
    assert_eq!(
        report.first_reported_finding_stages[0].first_stage,
        "security_specialist"
    );

    // Token coverage: 1 of 3 executions (2 dispatches + 1 review) reported tokens -> covered=1, total=3.
    assert_eq!(
        report.tokens.coverage,
        CoverageRatio {
            covered: 1,
            total: 3
        }
    );
    assert_eq!(report.tokens.uncached_input_tokens, Some(25));
    assert_eq!(report.tokens.output_tokens, Some(10));
}

#[test]
fn elapsed_window_requires_a_claim_for_every_selected_task() {
    let start = ts("2026-12-20T12:00:00Z");
    let end = ts("2026-12-20T12:30:00Z");
    let endpoints =
        [("m:T001", Some(start)), ("m:T002", None)].map(|(task, claim)| TaskWindowEndpoint {
            task_id: TaskId::new(task).unwrap(),
            task_revision: 1,
            native_approved: true,
            first_claim_at: claim,
            confirmed_reconciled_at: Some(end),
        });
    let window = compute_elapsed_window(&endpoints);
    assert_eq!(window.status, ElapsedWindowStatus::Incomplete, "{window:?}");
    assert_eq!(window.unreconciled_task_count, 0);
    assert_eq!(window.missing_endpoints, ["m:T002:missing_first_claim"]);
    assert_eq!(window.total_elapsed_ms, None);
    assert_eq!(window.accepted_tasks_per_elapsed_hour, None);
}
