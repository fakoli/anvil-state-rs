#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[path = "support/task.rs"]
pub mod task;

use anvil_actions::stats::{
    StatsPeriod, StatsReport, compute_stats_from_events, compute_stats_from_state_dir,
    parse_period_bound,
};
use anvil_core::{
    ActorId, CheckCompletedData, CheckOutcomeKind, ClaimId, ClaimReapedData, ClaimReleasedData,
    Event, EventPayload, EvidenceBundle, EvidenceSubmittedData, PrdId, ProjectId,
    ProjectInitializedData, ProofId, TaskClaimedData, TaskCompletedData, TaskCreatedData, TaskId,
    TaskLabelRecordedData, TaskLandedRecordedData, TaskOrigin, TaskQuestionAnsweredData,
    TaskQuestionAskedData, TaskStatus, TaskStatusChangedData, Timestamp, VerificationContract,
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

#[derive(Default)]
struct History(Vec<Event>);

impl History {
    fn record(&mut self, at: &str, payload: EventPayload) {
        let event = Event::new(
            self.0.len() as u64 + 1,
            self.0.last().map(|event| event.id.clone()),
            ts(at),
            actor("agent:test"),
            payload,
        )
        .unwrap();
        self.0.push(event);
    }

    fn stats(&self, period: StatsPeriod) -> StatsReport {
        compute_stats_from_events(&self.0, period)
    }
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
    let reuse_inputs = task::inputs("a".repeat(40), "cargo test", "unknown");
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

fn claimed(
    task: &TaskId,
    claim: &ClaimId,
    generation: u64,
    lease: &str,
    max: &str,
) -> EventPayload {
    EventPayload::TaskClaimed(TaskClaimedData {
        task_id: task.clone(),
        claim_id: claim.clone(),
        prd_id: PrdId::new("PRD-stats").unwrap(),
        holder: actor("agent:test"),
        generation,
        lease_expires_at: ts(lease),
        max_expires_at: ts(max),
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
    })
}

fn submitted(task: &TaskId, claim: &ClaimId) -> EventPayload {
    EventPayload::EvidenceSubmitted(EvidenceSubmittedData {
        task_id: task.clone(),
        claim_id: claim.clone(),
        commit_sha: None,
        evidence: EvidenceBundle::default(),
        host_id: None,
        os: None,
        arch: None,
    })
}

fn completed(task: &TaskId, claim: &ClaimId, proof: &str) -> EventPayload {
    EventPayload::TaskCompleted(TaskCompletedData {
        task_id: task.clone(),
        claim_id: claim.clone(),
        acceptance_proof_id: ProofId::new(proof).unwrap(),
    })
}

fn landed(task: &TaskId) -> EventPayload {
    EventPayload::TaskLandedRecorded(TaskLandedRecordedData {
        task_id: task.clone(),
        commit_sha: None,
        manual: true,
        unchecked_commits: false,
        reason: None,
    })
}

fn transition(
    task: &TaskId,
    from: TaskStatus,
    to: TaskStatus,
    reason: Option<&str>,
) -> EventPayload {
    EventPayload::TaskStatusChanged(TaskStatusChangedData {
        task_id: task.clone(),
        from,
        to,
        reason: reason.map(str::to_owned),
        closure_resolution: None,
    })
}

fn labelled(task: &TaskId, label: &str, detail: Option<&str>) -> EventPayload {
    EventPayload::TaskLabelRecorded(TaskLabelRecordedData {
        task_id: task.clone(),
        label: label.to_owned(),
        detail: detail.map(str::to_owned),
        commit_sha: None,
        replaced_check_old: None,
        replaced_check_new: None,
        review_command: None,
    })
}

fn question(
    task: &TaskId,
    claim: Option<&ClaimId>,
    id: &str,
    text: &str,
    assumption: Option<&str>,
) -> EventPayload {
    EventPayload::TaskQuestionAsked(TaskQuestionAskedData {
        question_id: id.to_owned(),
        task_id: task.clone(),
        claim_id: claim.cloned(),
        question: text.to_owned(),
        assumption: assumption.map(str::to_owned),
        blocked_task: claim.is_some() && assumption.is_none(),
        branch: None,
    })
}

#[test]
fn stats_counts_period_metrics_and_medians_across_classic_and_auto_lifecycles() {
    let mut events = History::default();
    events.record(
        "2026-11-20T00:00:00Z",
        EventPayload::ProjectInitialized(ProjectInitializedData {
            project_id: ProjectId::new("stats-demo").unwrap(),
            name: "Stats Demo".to_owned(),
            policy: anvil_core::EvidenceGatePolicy::default(),
        }),
    );

    // Out-of-period BEFORE events (must not affect counts or period-filtered medians).
    events.record(
        "2026-11-25T10:00:00Z",
        task_created("T010", Some(TaskOrigin::Unplanned)),
    );
    events.record(
        "2026-11-25T10:05:00Z",
        question(
            &TaskId::new("T010").unwrap(),
            Some(&ClaimId::new("CLM-old").unwrap()),
            "Q-old",
            "Old question?",
            Some("yes"),
        ),
    );
    events.record(
        "2026-11-25T10:10:00Z",
        check_event("CHK-old", "T010", "CLM-old", CheckOutcomeKind::CheckFailed),
    );
    events.record(
        "2026-11-25T10:15:00Z",
        labelled(&TaskId::new("T010").unwrap(), "tests changed", None),
    );

    // Task T001: claimed BEFORE period (Nov 30 23:55), submitted inside (Dec 1 00:05 -> 600s),
    // completed inside (Dec 1 00:15 -> 600s), landed inside (Dec 1 01:15 -> 3600s).
    let t1 = TaskId::new("T001").unwrap();
    let c1 = ClaimId::new("CLM-1").unwrap();
    events.record(
        "2026-11-30T23:50:00Z",
        task_created("T001", Some(TaskOrigin::Planned)),
    );
    events.record(
        "2026-11-30T23:55:00Z",
        claimed(&t1, &c1, 1, "2026-12-01T04:00:00Z", "2026-12-01T12:00:00Z"),
    );
    events.record("2026-12-01T00:05:00Z", submitted(&t1, &c1));
    events.record("2026-12-01T00:15:00Z", completed(&t1, &c1, "PRF-ACC-1"));
    // Duplicate TaskStatusChanged(Done) at exact same timestamp must NOT double-count.
    events.record(
        "2026-12-01T00:15:00Z",
        transition(&t1, TaskStatus::Accepted, TaskStatus::Done, None),
    );
    events.record("2026-12-01T01:15:00Z", landed(&t1));

    // Task T002 (unplanned, classic lifecycle): claim->submit = 120s, submit->done = 180s, done->landed = 1800s.
    let t2 = TaskId::new("T002").unwrap();
    let c2 = ClaimId::new("CLM-2").unwrap();
    events.record(
        "2026-12-02T10:00:00Z",
        task_created("T002", Some(TaskOrigin::Unplanned)),
    );
    events.record(
        "2026-12-02T10:00:00Z",
        claimed(&t2, &c2, 1, "2026-12-02T14:00:00Z", "2026-12-02T22:00:00Z"),
    );
    events.record("2026-12-02T10:02:00Z", submitted(&t2, &c2));
    events.record("2026-12-02T10:05:00Z", completed(&t2, &c2, "PRF-ACC-2"));
    events.record("2026-12-02T10:35:00Z", landed(&t2));

    // Task T003 (automatic proof lifecycle): claim->check/submit = 300s, submit->done = 0s.
    let t3 = TaskId::new("T003").unwrap();
    let c3 = ClaimId::new("CLM-3").unwrap();
    events.record(
        "2026-12-03T12:00:00Z",
        task_created("T003", Some(TaskOrigin::Unplanned)),
    );
    events.record(
        "2026-12-03T12:00:00Z",
        claimed(&t3, &c3, 1, "2026-12-03T16:00:00Z", "2026-12-03T22:00:00Z"),
    );
    events.record(
        "2026-12-03T12:05:00Z",
        check_event("CHK-pass-3", "T003", "CLM-3", CheckOutcomeKind::Passed),
    );
    events.record(
        "2026-12-03T12:05:00Z",
        transition(&t3, TaskStatus::Claimed, TaskStatus::Done, None),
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
        events.record(
            "2026-12-04T09:00:00Z",
            check_event(&format!("CHK-ref-{idx}"), "T003", "CLM-3", outcome),
        );
    }
    events.record(
        "2026-12-04T09:10:00Z",
        labelled(&t3, "review rejected", None),
    );

    // Labels: both tests-changed variants counted; unrelated labels excluded.
    for label in [
        "tests changed",
        "tests changed, not reviewed",
        "check replaced",
        "reviewed",
    ] {
        events.record("2026-12-04T09:20:00Z", labelled(&t3, label, None));
    }

    // T103 questions: Q-1 asked once, Q-2 asked twice (same ID -> counted once), answers excluded!
    events.record(
        "2026-12-04T10:00:00Z",
        question(&t2, Some(&c2), "Q-1", "First question?", Some("yes")),
    );
    events.record(
        "2026-12-04T10:05:00Z",
        EventPayload::TaskQuestionAnswered(TaskQuestionAnsweredData {
            question_id: "Q-1".to_owned(),
            task_id: t2.clone(),
            answer: "Confirmed".to_owned(),
            disagrees: false,
            follow_up_task_id: None,
        }),
    );
    events.record(
        "2026-12-04T10:10:00Z",
        question(&t3, Some(&c3), "Q-2", "Second question?", None),
    );
    events.record(
        "2026-12-04T10:11:00Z",
        question(&t3, Some(&c3), "Q-2", "Second question duplicate?", None),
    );

    // Out-of-period AFTER events (must be excluded).
    events.record(
        "2027-01-05T00:00:00Z",
        task_created("T999", Some(TaskOrigin::Unplanned)),
    );
    events.record(
        "2027-01-05T00:05:00Z",
        question(
            &TaskId::new("T999").unwrap(),
            None,
            "Q-future",
            "Future?",
            None,
        ),
    );

    let period = StatsPeriod {
        since: Some(parse_period_bound("2026-12-01", false).unwrap()),
        until: Some(parse_period_bound("2026-12-31", true).unwrap()),
        days: None,
    };
    let report = events.stats(period);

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
    let mut events = History::default();
    events.record(
        "2026-12-10T10:00:00Z",
        task_created("T050", Some(TaskOrigin::Unplanned)),
    );
    events.record(
        "2026-12-10T10:05:00Z",
        question(
            &TaskId::new("T050").unwrap(),
            Some(&ClaimId::new("CLM-open").unwrap()),
            "Q-open",
            "Still open?",
            Some("yes"),
        ),
    );

    // Completely empty period
    let empty = events.stats(StatsPeriod {
        since: Some(parse_period_bound("2025-01-01", false).unwrap()),
        until: Some(parse_period_bound("2025-01-31", true).unwrap()),
        days: None,
    });
    assert!(empty.empty_period);
    assert_eq!(empty.events_in_period, 0);
    assert_eq!(empty.completed_tasks, 0);
    assert_eq!(empty.claim_to_submit_median_secs, None);
    assert_eq!(empty.submit_to_done_median_secs, None);
    assert_eq!(empty.done_to_landed_median_secs, None);
    assert_eq!(empty.questions, 0);
    assert_eq!(empty.unplanned_tasks, 0);

    // Non-empty period with zero completed tasks -> NO medians!
    let incomplete = events.stats(StatsPeriod {
        since: Some(parse_period_bound("2026-12-01", false).unwrap()),
        until: Some(parse_period_bound("2026-12-31", true).unwrap()),
        days: None,
    });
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
    let mut events = History::default();
    let tid = TaskId::new("T077").unwrap();
    let cid = ClaimId::new("CLM-accept-failed").unwrap();
    events.record(
        "2026-12-05T10:00:00Z",
        task_created("T077", Some(TaskOrigin::Planned)),
    );
    events.record(
        "2026-12-05T10:00:00Z",
        claimed(
            &tid,
            &cid,
            1,
            "2026-12-05T14:00:00Z",
            "2026-12-05T22:00:00Z",
        ),
    );
    // Check failed (no submission, no passing check).
    events.record(
        "2026-12-05T10:05:00Z",
        check_event(
            "CHK-fail-77",
            "T077",
            "CLM-accept-failed",
            CheckOutcomeKind::CheckFailed,
        ),
    );
    // Owner accepts task directly into Done without a submission or passing check.
    events.record(
        "2026-12-05T10:15:00Z",
        transition(
            &tid,
            TaskStatus::Claimed,
            TaskStatus::Done,
            Some("accepted by owner"),
        ),
    );

    let report = events.stats(StatsPeriod {
        since: Some(parse_period_bound("2026-12-05", false).unwrap()),
        until: Some(parse_period_bound("2026-12-05", true).unwrap()),
        days: None,
    });
    assert_eq!(report.completed_tasks, 1);
    assert_eq!(report.refused_submits, 1);
    assert_eq!(report.claim_to_submit_samples, 0);
    assert_eq!(report.claim_to_submit_median_secs, None);
    assert_eq!(report.submit_to_done_samples, 0);
    assert_eq!(report.submit_to_done_median_secs, None);
}

#[test]
fn stats_deduplicates_completed_tasks_across_reopen_cycles_while_keeping_samples() {
    let mut events = History::default();
    let tid = TaskId::new("T088").unwrap();
    let c1 = ClaimId::new("CLM-r1").unwrap();
    let c2 = ClaimId::new("CLM-r2").unwrap();
    events.record(
        "2026-12-06T09:00:00Z",
        task_created("T088", Some(TaskOrigin::Planned)),
    );

    // Cycle 1: claim -> submit (100s) -> done via TaskCompleted (200s)
    events.record(
        "2026-12-06T09:00:00Z",
        claimed(&tid, &c1, 1, "2026-12-06T13:00:00Z", "2026-12-06T21:00:00Z"),
    );
    events.record("2026-12-06T09:01:40Z", submitted(&tid, &c1));
    events.record("2026-12-06T09:05:00Z", completed(&tid, &c1, "PRF-ACC-88"));

    // Reopen and Cycle 2: claim -> passing check (300s) -> done via TaskStatusChanged(Done) (0s)
    events.record(
        "2026-12-06T10:00:00Z",
        transition(&tid, TaskStatus::Done, TaskStatus::Ready, Some("reopened")),
    );
    events.record(
        "2026-12-06T10:00:00Z",
        claimed(&tid, &c2, 2, "2026-12-06T14:00:00Z", "2026-12-06T22:00:00Z"),
    );
    events.record(
        "2026-12-06T10:05:00Z",
        check_event("CHK-pass-88", "T088", "CLM-r2", CheckOutcomeKind::Passed),
    );
    events.record(
        "2026-12-06T10:05:00Z",
        transition(&tid, TaskStatus::Claimed, TaskStatus::Done, None),
    );

    let report = events.stats(StatsPeriod {
        since: Some(parse_period_bound("2026-12-06", false).unwrap()),
        until: Some(parse_period_bound("2026-12-06", true).unwrap()),
        days: None,
    });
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
    let mut events = History::default();
    let tid = TaskId::new("T091").unwrap();
    let cid = ClaimId::new("CLM-partial").unwrap();
    events.record(
        "2026-12-07T08:00:00Z",
        task_created("T091", Some(TaskOrigin::Planned)),
    );
    events.record(
        "2026-12-07T08:00:00Z",
        claimed(
            &tid,
            &cid,
            1,
            "2026-12-07T12:00:00Z",
            "2026-12-07T20:00:00Z",
        ),
    );
    // Partial pass followed by a failing check and owner:accept_failure -> Done.
    events.record(
        "2026-12-07T08:03:00Z",
        check_event(
            "CHK-pass-91",
            "T091",
            "CLM-partial",
            CheckOutcomeKind::Passed,
        ),
    );
    events.record(
        "2026-12-07T08:06:00Z",
        check_event(
            "CHK-fail-91",
            "T091",
            "CLM-partial",
            CheckOutcomeKind::CheckFailed,
        ),
    );
    events.record(
        "2026-12-07T08:10:00Z",
        labelled(
            &tid,
            "owner:accept_failure",
            Some("accepted despite failure"),
        ),
    );
    events.record(
        "2026-12-07T08:10:00Z",
        transition(
            &tid,
            TaskStatus::Claimed,
            TaskStatus::Done,
            Some("accepted despite failure"),
        ),
    );

    let report = events.stats(StatsPeriod {
        since: Some(parse_period_bound("2026-12-07", false).unwrap()),
        until: Some(parse_period_bound("2026-12-07", true).unwrap()),
        days: None,
    });
    assert_eq!(report.completed_tasks, 1);
    assert_eq!(report.refused_submits, 1);
    assert_eq!(report.claim_to_submit_samples, 0);
    assert_eq!(report.claim_to_submit_median_secs, None);
    assert_eq!(report.submit_to_done_samples, 0);
    assert_eq!(report.submit_to_done_median_secs, None);
}

#[test]
fn releasing_or_reaping_only_resets_the_matching_active_attempt() {
    let task = TaskId::new("T001").unwrap();
    let active = ClaimId::new("CLM-current").unwrap();
    for (id, expected_samples) in [("CLM-current", 0), ("CLM-old", 1)] {
        let claim = ClaimId::new(id).unwrap();
        for ending in [
            EventPayload::ClaimReleased(ClaimReleasedData {
                claim_id: claim.clone(),
                task_id: task.clone(),
                reason: "released".to_owned(),
                forced: false,
            }),
            EventPayload::ClaimReaped(ClaimReapedData {
                claim_id: claim,
                task_id: task.clone(),
                reason: "expired".to_owned(),
            }),
        ] {
            let mut history = History::default();
            history.record(
                "2026-12-01T00:00:00Z",
                claimed(
                    &task,
                    &active,
                    2,
                    "2026-12-01T00:02:00Z",
                    "2026-12-01T00:10:00Z",
                ),
            );
            history.record(
                "2026-12-01T00:01:00Z",
                check_event(
                    "CHK-1",
                    task.as_str(),
                    active.as_str(),
                    CheckOutcomeKind::PassedFlaky,
                ),
            );
            history.record("2026-12-01T00:02:00Z", ending);
            history.record(
                "2026-12-01T00:03:00Z",
                transition(&task, TaskStatus::Claimed, TaskStatus::Done, None),
            );
            let report = history.stats(StatsPeriod::default());
            assert_eq!(report.completed_tasks, 1);
            assert_eq!(report.claim_to_submit_samples, expected_samples, "{id}");
            assert_eq!(report.submit_to_done_samples, expected_samples, "{id}");
        }
    }
}
