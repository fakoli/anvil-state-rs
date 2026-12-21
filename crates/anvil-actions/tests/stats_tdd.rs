#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

use anvil_actions::stats::{
    StatsPeriod, compute_stats_from_events, compute_stats_from_state_dir, parse_period_bound,
};
use anvil_core::{
    ActorId, CheckCompletedData, CheckOutcomeKind, CheckReuseInputs, ClaimId, Event, EventPayload,
    EvidenceBundle, EvidenceSubmittedData, PrdId, ProjectId, ProjectInitializedData, ProofId,
    TaskClaimedData, TaskCompletedData, TaskCreatedData, TaskId, TaskLabelRecordedData,
    TaskLandedRecordedData, TaskOrigin, TaskQuestionAnsweredData, TaskQuestionAskedData,
    TaskStatus, TaskStatusChangedData, Timestamp, VerificationContract,
};
use anvil_store::{
    AnswerTaskQuestionInput, AskTaskQuestionInput, ClaimIdentity, ClaimTaskInput, Store,
};

fn ts(raw: &str) -> Timestamp {
    Timestamp::parse_rfc3339_z(raw).unwrap()
}

fn actor(name: &str) -> ActorId {
    ActorId::new(name).unwrap()
}

fn make_event(seq: u64, prev: Option<&Event>, at: &str, payload: EventPayload) -> Event {
    Event::new(
        seq,
        prev.map(|e| e.id.clone()),
        ts(at),
        actor("agent:test"),
        payload,
    )
    .unwrap()
}

fn push(events: &mut Vec<Event>, at: &str, payload: EventPayload) {
    let seq = events.len() as u64 + 1;
    let ev = make_event(seq, events.last(), at, payload);
    events.push(ev);
}

fn dummy_reuse(cmd: &str) -> CheckReuseInputs {
    CheckReuseInputs {
        tree: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
        command: cmd.to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux-x86_64".to_owned(),
        program_version: "unknown".to_owned(),
        setup_commands: Vec::new(),
        check_env: BTreeMap::new(),
    }
}

fn dummy_evidence() -> EvidenceBundle {
    EvidenceBundle::default()
}

fn task_created(id: &str, origin: Option<TaskOrigin>) -> EventPayload {
    EventPayload::TaskCreated(TaskCreatedData {
        origin,
        task_id: TaskId::new(id).unwrap(),
        prd_id: PrdId::new("PRD-stats").unwrap(),
        title: format!("Task {id}"),
        description: String::new(),
        priority: None,
        acceptance_criteria: vec!["works".to_owned()],
        conflict_files: Vec::new(),
        conflict_groups: Vec::new(),
        depends_on: Vec::new(),
        verification_contract: VerificationContract {
            required_commands: vec!["cargo test".to_owned()],
            require_independent_verification: true,
            require_diff_proof: false,
            max_command_timeout_secs: 60,
            max_output_bytes: 65_536,
        },
        approved_prd_revision: None,
        task_type: None,
    })
}

fn check_event(
    res_id: &str,
    task_id: &str,
    claim_id: &str,
    outcome: CheckOutcomeKind,
) -> EventPayload {
    let reuse_inputs = dummy_reuse("cargo test");
    let reuse_key = reuse_inputs.reuse_key().unwrap();
    EventPayload::CheckCompleted(CheckCompletedData {
        result_id: res_id.to_owned(),
        check_id: None,
        task_id: TaskId::new(task_id).unwrap(),
        claim_id: Some(ClaimId::new(claim_id).unwrap()),
        commit_sha: Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned()),
        reuse_inputs,
        reuse_key,
        outcome,
        exit_code: Some(if outcome.is_reusable_pass() { 0 } else { 1 }),
        attempt_count: 1,
        test_count: Some(1),
        output_extract: "out".to_owned(),
        next_step: None,
        reused_from_result_id: None,
        duration_ms: 10,
        host_id: None,
        os: None,
        arch: None,
    })
}

#[test]
fn stats_counts_period_metrics_and_medians_across_classic_and_auto_lifecycles() {
    let mut events = Vec::new();
    push(
        &mut events,
        "2026-11-20T00:00:00Z",
        EventPayload::ProjectInitialized(ProjectInitializedData {
            project_id: ProjectId::new("stats-demo").unwrap(),
            name: "Stats Demo".to_owned(),
            policy: anvil_core::EvidenceGatePolicy::default(),
        }),
    );

    // Out-of-period BEFORE events (must not affect counts or period-filtered medians).
    push(
        &mut events,
        "2026-11-25T10:00:00Z",
        task_created("T010", Some(TaskOrigin::Unplanned)),
    );
    push(
        &mut events,
        "2026-11-25T10:05:00Z",
        EventPayload::TaskQuestionAsked(TaskQuestionAskedData {
            question_id: "Q-old".to_owned(),
            task_id: TaskId::new("T010").unwrap(),
            claim_id: Some(ClaimId::new("CLM-old").unwrap()),
            question: "Old question?".to_owned(),
            assumption: Some("yes".to_owned()),
            blocked_task: false,
            branch: None,
        }),
    );
    push(
        &mut events,
        "2026-11-25T10:10:00Z",
        check_event("CHK-old", "T010", "CLM-old", CheckOutcomeKind::CheckFailed),
    );
    push(
        &mut events,
        "2026-11-25T10:15:00Z",
        EventPayload::TaskLabelRecorded(TaskLabelRecordedData {
            task_id: TaskId::new("T010").unwrap(),
            label: "tests changed".to_owned(),
            commit_sha: None,
            detail: None,
            replaced_check_old: None,
            replaced_check_new: None,
            review_command: None,
        }),
    );

    // Task T001: claimed BEFORE period (Nov 30 23:55), submitted inside (Dec 1 00:05 -> 600s),
    // completed inside (Dec 1 00:15 -> 600s), landed inside (Dec 1 01:15 -> 3600s).
    let t1 = TaskId::new("T001").unwrap();
    let c1 = ClaimId::new("CLM-1").unwrap();
    push(
        &mut events,
        "2026-11-30T23:50:00Z",
        task_created("T001", Some(TaskOrigin::Planned)),
    );
    push(
        &mut events,
        "2026-11-30T23:55:00Z",
        EventPayload::TaskClaimed(TaskClaimedData {
            task_id: t1.clone(),
            prd_id: PrdId::new("PRD-stats").unwrap(),
            claim_id: c1.clone(),
            holder: actor("agent:test"),
            generation: 1,
            lease_expires_at: ts("2026-12-01T04:00:00Z"),
            max_expires_at: ts("2026-12-01T12:00:00Z"),
            harness_name: None,
            session_id: None,
            session_tag: None,
            branch: None,
            conflict_files: Vec::new(),
            conflict_groups: Vec::new(),
            git_context: None,
            worktree_kind: None,
            host_id: None,
            os: None,
            arch: None,
        }),
    );
    push(
        &mut events,
        "2026-12-01T00:05:00Z",
        EventPayload::EvidenceSubmitted(EvidenceSubmittedData {
            task_id: t1.clone(),
            claim_id: c1.clone(),
            commit_sha: None,
            host_id: None,
            os: None,
            arch: None,
            evidence: dummy_evidence(),
        }),
    );
    push(
        &mut events,
        "2026-12-01T00:15:00Z",
        EventPayload::TaskCompleted(TaskCompletedData {
            task_id: t1.clone(),
            claim_id: c1.clone(),
            acceptance_proof_id: ProofId::new("PRF-ACC-1").unwrap(),
        }),
    );
    // Duplicate TaskStatusChanged(Done) at exact same timestamp must NOT double-count.
    push(
        &mut events,
        "2026-12-01T00:15:00Z",
        EventPayload::TaskStatusChanged(TaskStatusChangedData {
            task_id: t1.clone(),
            from: TaskStatus::Accepted,
            to: TaskStatus::Done,
            reason: None,
            closure_resolution: None,
        }),
    );
    push(
        &mut events,
        "2026-12-01T01:15:00Z",
        EventPayload::TaskLandedRecorded(TaskLandedRecordedData {
            task_id: t1.clone(),
            commit_sha: None,
            manual: true,
            unchecked_commits: false,
            reason: None,
        }),
    );

    // Task T002 (unplanned, classic lifecycle): claim->submit = 120s, submit->done = 180s, done->landed = 1800s.
    let t2 = TaskId::new("T002").unwrap();
    let c2 = ClaimId::new("CLM-2").unwrap();
    push(
        &mut events,
        "2026-12-02T10:00:00Z",
        task_created("T002", Some(TaskOrigin::Unplanned)),
    );
    push(
        &mut events,
        "2026-12-02T10:00:00Z",
        EventPayload::TaskClaimed(TaskClaimedData {
            task_id: t2.clone(),
            prd_id: PrdId::new("PRD-stats").unwrap(),
            claim_id: c2.clone(),
            holder: actor("agent:test"),
            generation: 1,
            lease_expires_at: ts("2026-12-02T14:00:00Z"),
            max_expires_at: ts("2026-12-02T22:00:00Z"),
            harness_name: None,
            session_id: None,
            session_tag: None,
            branch: None,
            conflict_files: Vec::new(),
            conflict_groups: Vec::new(),
            git_context: None,
            worktree_kind: None,
            host_id: None,
            os: None,
            arch: None,
        }),
    );
    push(
        &mut events,
        "2026-12-02T10:02:00Z",
        EventPayload::EvidenceSubmitted(EvidenceSubmittedData {
            task_id: t2.clone(),
            claim_id: c2.clone(),
            commit_sha: None,
            host_id: None,
            os: None,
            arch: None,
            evidence: dummy_evidence(),
        }),
    );
    push(
        &mut events,
        "2026-12-02T10:05:00Z",
        EventPayload::TaskCompleted(TaskCompletedData {
            task_id: t2.clone(),
            claim_id: c2.clone(),
            acceptance_proof_id: ProofId::new("PRF-ACC-2").unwrap(),
        }),
    );
    push(
        &mut events,
        "2026-12-02T10:35:00Z",
        EventPayload::TaskLandedRecorded(TaskLandedRecordedData {
            task_id: t2.clone(),
            commit_sha: None,
            manual: true,
            unchecked_commits: false,
            reason: None,
        }),
    );

    // Task T003 (automatic proof lifecycle): claim->check/submit = 300s, submit->done = 0s.
    let t3 = TaskId::new("T003").unwrap();
    let c3 = ClaimId::new("CLM-3").unwrap();
    push(
        &mut events,
        "2026-12-03T12:00:00Z",
        task_created("T003", Some(TaskOrigin::Unplanned)),
    );
    push(
        &mut events,
        "2026-12-03T12:00:00Z",
        EventPayload::TaskClaimed(TaskClaimedData {
            task_id: t3.clone(),
            prd_id: PrdId::new("PRD-stats").unwrap(),
            claim_id: c3.clone(),
            holder: actor("agent:test"),
            generation: 1,
            lease_expires_at: ts("2026-12-03T16:00:00Z"),
            max_expires_at: ts("2026-12-03T22:00:00Z"),
            harness_name: None,
            session_id: None,
            session_tag: None,
            branch: None,
            conflict_files: Vec::new(),
            conflict_groups: Vec::new(),
            git_context: None,
            worktree_kind: None,
            host_id: None,
            os: None,
            arch: None,
        }),
    );
    push(
        &mut events,
        "2026-12-03T12:05:00Z",
        check_event("CHK-pass-3", "T003", "CLM-3", CheckOutcomeKind::Passed),
    );
    push(
        &mut events,
        "2026-12-03T12:05:00Z",
        EventPayload::TaskStatusChanged(TaskStatusChangedData {
            task_id: t3.clone(),
            from: TaskStatus::Claimed,
            to: TaskStatus::Done,
            reason: None,
            closure_resolution: None,
        }),
    );

    // Refused submits: 4 real check refusals + 1 review rejected = 5; CouldNotRun excluded!
    for (idx, outcome) in [
        CheckOutcomeKind::CheckFailed,
        CheckOutcomeKind::NoTestsRan,
        CheckOutcomeKind::TimedOut,
        CheckOutcomeKind::UncommittedChanges,
        CheckOutcomeKind::CouldNotRun,
    ]
    .into_iter()
    .enumerate()
    {
        push(
            &mut events,
            "2026-12-04T09:00:00Z",
            check_event(&format!("CHK-ref-{idx}"), "T003", "CLM-3", outcome),
        );
    }
    push(
        &mut events,
        "2026-12-04T09:10:00Z",
        EventPayload::TaskLabelRecorded(TaskLabelRecordedData {
            task_id: t3.clone(),
            label: "review rejected".to_owned(),
            commit_sha: None,
            detail: None,
            replaced_check_old: None,
            replaced_check_new: None,
            review_command: None,
        }),
    );

    // Labels: both tests-changed variants counted; unrelated labels excluded.
    for label in [
        "tests changed",
        "tests changed, not reviewed",
        "check replaced",
        "reviewed",
    ] {
        push(
            &mut events,
            "2026-12-04T09:20:00Z",
            EventPayload::TaskLabelRecorded(TaskLabelRecordedData {
                task_id: t3.clone(),
                label: label.to_owned(),
                commit_sha: None,
                detail: None,
                replaced_check_old: None,
                replaced_check_new: None,
                review_command: None,
            }),
        );
    }

    // T103 questions: Q-1 asked once, Q-2 asked twice (same ID -> counted once), answers excluded!
    push(
        &mut events,
        "2026-12-04T10:00:00Z",
        EventPayload::TaskQuestionAsked(TaskQuestionAskedData {
            question_id: "Q-1".to_owned(),
            task_id: t2.clone(),
            claim_id: Some(c2.clone()),
            question: "First question?".to_owned(),
            assumption: Some("yes".to_owned()),
            blocked_task: false,
            branch: None,
        }),
    );
    push(
        &mut events,
        "2026-12-04T10:05:00Z",
        EventPayload::TaskQuestionAnswered(TaskQuestionAnsweredData {
            question_id: "Q-1".to_owned(),
            task_id: t2.clone(),
            answer: "Confirmed".to_owned(),
            disagrees: false,
            follow_up_task_id: None,
        }),
    );
    push(
        &mut events,
        "2026-12-04T10:10:00Z",
        EventPayload::TaskQuestionAsked(TaskQuestionAskedData {
            question_id: "Q-2".to_owned(),
            task_id: t3.clone(),
            claim_id: Some(c3.clone()),
            question: "Second question?".to_owned(),
            assumption: None,
            blocked_task: true,
            branch: None,
        }),
    );
    push(
        &mut events,
        "2026-12-04T10:11:00Z",
        EventPayload::TaskQuestionAsked(TaskQuestionAskedData {
            question_id: "Q-2".to_owned(),
            task_id: t3.clone(),
            claim_id: Some(c3.clone()),
            question: "Second question duplicate?".to_owned(),
            assumption: None,
            blocked_task: true,
            branch: None,
        }),
    );

    // Out-of-period AFTER events (must be excluded).
    push(
        &mut events,
        "2027-01-05T00:00:00Z",
        task_created("T999", Some(TaskOrigin::Unplanned)),
    );
    push(
        &mut events,
        "2027-01-05T00:05:00Z",
        EventPayload::TaskQuestionAsked(TaskQuestionAskedData {
            question_id: "Q-future".to_owned(),
            task_id: TaskId::new("T999").unwrap(),
            claim_id: None,
            question: "Future?".to_owned(),
            assumption: None,
            blocked_task: false,
            branch: None,
        }),
    );

    let period = StatsPeriod {
        since: Some(parse_period_bound("2026-12-01", false).unwrap()),
        until: Some(parse_period_bound("2026-12-31", true).unwrap()),
        days: None,
    };
    let report = compute_stats_from_events(&events, period);

    assert!(!report.empty_period);
    assert_eq!(report.completed_tasks, 3);
    // claim -> submit: [120, 300, 600] => median 300.0s
    assert_eq!(report.claim_to_submit_samples, 3);
    assert_eq!(report.claim_to_submit_median_secs, Some(300.0));
    // submit -> done: [0, 180, 600] => median 180.0s
    assert_eq!(report.submit_to_done_samples, 3);
    assert_eq!(report.submit_to_done_median_secs, Some(180.0));
    // done -> landed: [1800, 3600] => median 2700.0s
    assert_eq!(report.done_to_landed_samples, 2);
    assert_eq!(report.done_to_landed_median_secs, Some(2700.0));

    assert_eq!(report.refused_submits, 5);
    assert_eq!(report.tests_changed_labels, 2);
    assert_eq!(report.questions, 2);
    assert_eq!(report.unplanned_tasks, 2);
}

#[test]
fn stats_reports_empty_and_no_completed_periods_without_medians() {
    let mut events = Vec::new();
    push(
        &mut events,
        "2026-12-10T10:00:00Z",
        task_created("T050", Some(TaskOrigin::Unplanned)),
    );
    push(
        &mut events,
        "2026-12-10T10:05:00Z",
        EventPayload::TaskQuestionAsked(TaskQuestionAskedData {
            question_id: "Q-open".to_owned(),
            task_id: TaskId::new("T050").unwrap(),
            claim_id: Some(ClaimId::new("CLM-open").unwrap()),
            question: "Still open?".to_owned(),
            assumption: Some("yes".to_owned()),
            blocked_task: false,
            branch: None,
        }),
    );

    // Completely empty period
    let empty = compute_stats_from_events(
        &events,
        StatsPeriod {
            since: Some(parse_period_bound("2025-01-01", false).unwrap()),
            until: Some(parse_period_bound("2025-01-31", true).unwrap()),
            days: None,
        },
    );
    assert!(empty.empty_period);
    assert_eq!(empty.events_in_period, 0);
    assert_eq!(empty.completed_tasks, 0);
    assert_eq!(empty.claim_to_submit_median_secs, None);
    assert_eq!(empty.submit_to_done_median_secs, None);
    assert_eq!(empty.done_to_landed_median_secs, None);
    assert_eq!(empty.questions, 0);
    assert_eq!(empty.unplanned_tasks, 0);

    // Non-empty period with zero completed tasks -> NO medians!
    let incomplete = compute_stats_from_events(
        &events,
        StatsPeriod {
            since: Some(parse_period_bound("2026-12-01", false).unwrap()),
            until: Some(parse_period_bound("2026-12-31", true).unwrap()),
            days: None,
        },
    );
    assert!(!incomplete.empty_period);
    assert_eq!(incomplete.events_in_period, 2);
    assert_eq!(incomplete.completed_tasks, 0);
    assert_eq!(incomplete.claim_to_submit_median_secs, None);
    assert_eq!(incomplete.submit_to_done_median_secs, None);
    assert_eq!(incomplete.done_to_landed_median_secs, None);
    assert_eq!(incomplete.questions, 1);
    assert_eq!(incomplete.unplanned_tasks, 1);
}

#[test]
fn stats_reads_real_store_events_including_t103_questions_and_replies() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Store::init(
        tmp.path(),
        ProjectId::new("stats-store").unwrap(),
        "Stats Store",
        actor("agent:owner"),
        ts("2026-12-01T00:00:00Z"),
        anvil_core::EvidenceGatePolicy::default(),
    )
    .unwrap();
    let task_id = store
        .add_small_task(
            "Fix stats",
            "cargo test",
            &[],
            actor("agent:owner"),
            ts("2026-12-01T00:02:00Z"),
        )
        .unwrap();
    store
        .claim_task(ClaimTaskInput {
            task_id: task_id.clone(),
            claim_id: ClaimId::new("CLM-s1").unwrap(),
            holder: actor("agent:alice"),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 14400,
            identity: ClaimIdentity::default(),
            now: ts("2026-12-01T00:10:00Z"),
        })
        .unwrap();
    let asked = store
        .ask_task_question(AskTaskQuestionInput {
            task_id: &task_id,
            question: "Include replies?",
            assumption: Some("No"),
            session_id: None,
            actor: actor("agent:alice"),
            now: ts("2026-12-01T00:11:00Z"),
        })
        .unwrap();
    let qid = match asked {
        anvil_store::AskTaskQuestionOutcome::Asked(res) => res.question_id,
        other => panic!("expected Asked, got {other:?}"),
    };
    store
        .answer_task_question(AnswerTaskQuestionInput {
            question_id: &qid,
            answer: "Correct, exclude replies.",
            disagrees: false,
            actor: actor("agent:owner"),
            now: ts("2026-12-01T00:12:00Z"),
        })
        .unwrap();

    let report = compute_stats_from_state_dir(
        tmp.path(),
        StatsPeriod {
            since: Some(parse_period_bound("2026-12-01", false).unwrap()),
            until: Some(parse_period_bound("2026-12-01", true).unwrap()),
            days: None,
        },
    )
    .unwrap();
    assert_eq!(report.questions, 1);
    assert_eq!(report.unplanned_tasks, 1);
    assert_eq!(report.completed_tasks, 0);
    assert_eq!(report.claim_to_submit_median_secs, None);
    assert_eq!(report.submit_to_done_median_secs, None);
}

#[test]
fn stats_period_validation_rejects_invalid_inputs() {
    assert!(StatsPeriod::last_days(0, ts("2026-12-10T00:00:00Z")).is_err());
    assert!(parse_period_bound("", false).is_err());
    assert!(parse_period_bound("2026-02-30", false).is_err());
    let reversed = StatsPeriod {
        since: Some(ts("2026-12-10T00:00:00Z")),
        until: Some(ts("2026-12-01T00:00:00Z")),
        days: None,
    };
    assert!(reversed.validate().is_err());
}

#[test]
fn stats_owner_accepted_done_without_submission_omits_timing_samples() {
    let mut events = Vec::new();
    let tid = TaskId::new("T077").unwrap();
    let cid = ClaimId::new("CLM-accept-failed").unwrap();
    push(
        &mut events,
        "2026-12-05T10:00:00Z",
        task_created("T077", Some(TaskOrigin::Planned)),
    );
    push(
        &mut events,
        "2026-12-05T10:00:00Z",
        EventPayload::TaskClaimed(TaskClaimedData {
            task_id: tid.clone(),
            prd_id: PrdId::new("PRD-stats").unwrap(),
            claim_id: cid.clone(),
            holder: actor("agent:test"),
            generation: 1,
            lease_expires_at: ts("2026-12-05T14:00:00Z"),
            max_expires_at: ts("2026-12-05T22:00:00Z"),
            harness_name: None,
            session_id: None,
            session_tag: None,
            branch: None,
            conflict_files: Vec::new(),
            conflict_groups: Vec::new(),
            git_context: None,
            worktree_kind: None,
            host_id: None,
            os: None,
            arch: None,
        }),
    );
    // Check failed (no submission, no passing check).
    push(
        &mut events,
        "2026-12-05T10:05:00Z",
        check_event(
            "CHK-fail-77",
            "T077",
            "CLM-accept-failed",
            CheckOutcomeKind::CheckFailed,
        ),
    );
    // Owner accepts task directly into Done without a submission or passing check.
    push(
        &mut events,
        "2026-12-05T10:15:00Z",
        EventPayload::TaskStatusChanged(TaskStatusChangedData {
            task_id: tid,
            from: TaskStatus::Claimed,
            to: TaskStatus::Done,
            reason: Some("accepted by owner".to_owned()),
            closure_resolution: None,
        }),
    );

    let report = compute_stats_from_events(
        &events,
        StatsPeriod {
            since: Some(parse_period_bound("2026-12-05", false).unwrap()),
            until: Some(parse_period_bound("2026-12-05", true).unwrap()),
            days: None,
        },
    );
    assert_eq!(report.completed_tasks, 1);
    assert_eq!(report.refused_submits, 1);
    assert_eq!(report.claim_to_submit_samples, 0);
    assert_eq!(report.claim_to_submit_median_secs, None);
    assert_eq!(report.submit_to_done_samples, 0);
    assert_eq!(report.submit_to_done_median_secs, None);
}

#[test]
fn stats_deduplicates_completed_tasks_across_reopen_cycles_while_keeping_samples() {
    let mut events = Vec::new();
    let tid = TaskId::new("T088").unwrap();
    let c1 = ClaimId::new("CLM-r1").unwrap();
    let c2 = ClaimId::new("CLM-r2").unwrap();
    push(
        &mut events,
        "2026-12-06T09:00:00Z",
        task_created("T088", Some(TaskOrigin::Planned)),
    );

    // Cycle 1: claim -> submit (100s) -> done via TaskCompleted (200s)
    push(
        &mut events,
        "2026-12-06T09:00:00Z",
        EventPayload::TaskClaimed(TaskClaimedData {
            task_id: tid.clone(),
            prd_id: PrdId::new("PRD-stats").unwrap(),
            claim_id: c1.clone(),
            holder: actor("agent:test"),
            generation: 1,
            lease_expires_at: ts("2026-12-06T13:00:00Z"),
            max_expires_at: ts("2026-12-06T21:00:00Z"),
            harness_name: None,
            session_id: None,
            session_tag: None,
            branch: None,
            conflict_files: Vec::new(),
            conflict_groups: Vec::new(),
            git_context: None,
            worktree_kind: None,
            host_id: None,
            os: None,
            arch: None,
        }),
    );
    push(
        &mut events,
        "2026-12-06T09:01:40Z",
        EventPayload::EvidenceSubmitted(EvidenceSubmittedData {
            task_id: tid.clone(),
            claim_id: c1.clone(),
            commit_sha: None,
            host_id: None,
            os: None,
            arch: None,
            evidence: dummy_evidence(),
        }),
    );
    push(
        &mut events,
        "2026-12-06T09:05:00Z",
        EventPayload::TaskCompleted(TaskCompletedData {
            task_id: tid.clone(),
            claim_id: c1,
            acceptance_proof_id: ProofId::new("PRF-ACC-88").unwrap(),
        }),
    );

    // Reopen and Cycle 2: claim -> passing check (300s) -> done via TaskStatusChanged(Done) (0s)
    push(
        &mut events,
        "2026-12-06T10:00:00Z",
        EventPayload::TaskStatusChanged(TaskStatusChangedData {
            task_id: tid.clone(),
            from: TaskStatus::Done,
            to: TaskStatus::Ready,
            reason: Some("reopened".to_owned()),
            closure_resolution: None,
        }),
    );
    push(
        &mut events,
        "2026-12-06T10:00:00Z",
        EventPayload::TaskClaimed(TaskClaimedData {
            task_id: tid.clone(),
            prd_id: PrdId::new("PRD-stats").unwrap(),
            claim_id: c2,
            holder: actor("agent:test"),
            generation: 2,
            lease_expires_at: ts("2026-12-06T14:00:00Z"),
            max_expires_at: ts("2026-12-06T22:00:00Z"),
            harness_name: None,
            session_id: None,
            session_tag: None,
            branch: None,
            conflict_files: Vec::new(),
            conflict_groups: Vec::new(),
            git_context: None,
            worktree_kind: None,
            host_id: None,
            os: None,
            arch: None,
        }),
    );
    push(
        &mut events,
        "2026-12-06T10:05:00Z",
        check_event("CHK-pass-88", "T088", "CLM-r2", CheckOutcomeKind::Passed),
    );
    push(
        &mut events,
        "2026-12-06T10:05:00Z",
        EventPayload::TaskStatusChanged(TaskStatusChangedData {
            task_id: tid,
            from: TaskStatus::Claimed,
            to: TaskStatus::Done,
            reason: None,
            closure_resolution: None,
        }),
    );

    let report = compute_stats_from_events(
        &events,
        StatsPeriod {
            since: Some(parse_period_bound("2026-12-06", false).unwrap()),
            until: Some(parse_period_bound("2026-12-06", true).unwrap()),
            days: None,
        },
    );
    // Counted once as a distinct completed task in the period.
    assert_eq!(report.completed_tasks, 1);
    // Both real lifecycle timing samples are preserved:
    // claim -> submit: [100, 300] => median 200.0s
    assert_eq!(report.claim_to_submit_samples, 2);
    assert_eq!(report.claim_to_submit_median_secs, Some(200.0));
    // submit -> done: [0, 200] => median 100.0s
    assert_eq!(report.submit_to_done_samples, 2);
    assert_eq!(report.submit_to_done_median_secs, Some(100.0));
}

#[test]
fn stats_partial_pass_then_failure_and_owner_accept_failure_emits_no_timing_samples() {
    let mut events = Vec::new();
    let tid = TaskId::new("T091").unwrap();
    let cid = ClaimId::new("CLM-partial").unwrap();
    push(
        &mut events,
        "2026-12-07T08:00:00Z",
        task_created("T091", Some(TaskOrigin::Planned)),
    );
    push(
        &mut events,
        "2026-12-07T08:00:00Z",
        EventPayload::TaskClaimed(TaskClaimedData {
            task_id: tid.clone(),
            prd_id: PrdId::new("PRD-stats").unwrap(),
            claim_id: cid,
            holder: actor("agent:test"),
            generation: 1,
            lease_expires_at: ts("2026-12-07T12:00:00Z"),
            max_expires_at: ts("2026-12-07T20:00:00Z"),
            harness_name: None,
            session_id: None,
            session_tag: None,
            branch: None,
            conflict_files: Vec::new(),
            conflict_groups: Vec::new(),
            git_context: None,
            worktree_kind: None,
            host_id: None,
            os: None,
            arch: None,
        }),
    );
    // Partial pass followed by a failing check and owner:accept_failure -> Done.
    push(
        &mut events,
        "2026-12-07T08:03:00Z",
        check_event(
            "CHK-pass-91",
            "T091",
            "CLM-partial",
            CheckOutcomeKind::Passed,
        ),
    );
    push(
        &mut events,
        "2026-12-07T08:06:00Z",
        check_event(
            "CHK-fail-91",
            "T091",
            "CLM-partial",
            CheckOutcomeKind::CheckFailed,
        ),
    );
    push(
        &mut events,
        "2026-12-07T08:10:00Z",
        EventPayload::TaskLabelRecorded(TaskLabelRecordedData {
            task_id: tid.clone(),
            label: "owner:accept_failure".to_owned(),
            commit_sha: None,
            detail: Some("accepted despite failure".to_owned()),
            replaced_check_old: None,
            replaced_check_new: None,
            review_command: None,
        }),
    );
    push(
        &mut events,
        "2026-12-07T08:10:00Z",
        EventPayload::TaskStatusChanged(TaskStatusChangedData {
            task_id: tid,
            from: TaskStatus::Claimed,
            to: TaskStatus::Done,
            reason: Some("accepted despite failure".to_owned()),
            closure_resolution: None,
        }),
    );

    let report = compute_stats_from_events(
        &events,
        StatsPeriod {
            since: Some(parse_period_bound("2026-12-07", false).unwrap()),
            until: Some(parse_period_bound("2026-12-07", true).unwrap()),
            days: None,
        },
    );
    assert_eq!(report.completed_tasks, 1);
    assert_eq!(report.refused_submits, 1);
    assert_eq!(report.claim_to_submit_samples, 0);
    assert_eq!(report.claim_to_submit_median_secs, None);
    assert_eq!(report.submit_to_done_samples, 0);
    assert_eq!(report.submit_to_done_median_secs, None);
}
