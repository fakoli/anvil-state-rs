#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Regression tests for optional, untrusted local harness observations (`v0.6-delivery-timeline:T006`).

use std::collections::{BTreeMap, BTreeSet};

use anvil_actions::observations::{
    ChangeReason, HarnessObservation, MAX_OBSERVATION_FILE_BYTES, MAX_OBSERVATION_RECORD_BYTES,
    MAX_OBSERVATION_RECORDS, MAX_OBSERVATION_TASKS, OBSERVATION_SCHEMA_ID,
    OBSERVATION_SCHEMA_VERSION, ObservationDiagnostic, ObservationError, ObservationKind,
    ObservationOutcome, ObservationProvenance, ObservationSourceStatus,
    ObservationValidationContext, ResourceWaitReason, load_optional_observations_from_path,
    parse_observations_jsonl,
};
use anvil_core::{ClaimId, ProjectId, TaskId};

const HEAD_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HEAD_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn sample_context() -> ObservationValidationContext {
    let project_id = ProjectId::new("prj-demo-timeline").unwrap();
    let t1 = TaskId::new("T001").unwrap();
    let t2 = TaskId::new("T002").unwrap();
    let c1 = ClaimId::new("CLM-000000000001").unwrap();

    let mut known_tasks = BTreeSet::new();
    known_tasks.insert(t1.clone());
    known_tasks.insert(t2.clone());

    let mut known_claims = BTreeMap::new();
    known_claims.insert(c1, (t1.clone(), 1));

    let mut current_head_by_task = BTreeMap::new();
    current_head_by_task.insert(t1, HEAD_B.to_owned());

    ObservationValidationContext {
        project_id,
        known_tasks,
        known_claims,
        current_head_by_task,
    }
}

fn dispatch_line(obs_id: &str, task_id: &str, head_sha: &str) -> String {
    format!(
        r#"{{"schema_version":1,"observation_id":"{obs_id}","project_id":"prj-demo-timeline","kind":"dispatch","source":"codex-harness","run_id":"run-01","task_attempts":[{{"task_id":"{task_id}","claim_id":"CLM-000000000001","generation":1}}],"head_sha":"{head_sha}","queued_at":"2026-12-20T10:00:00Z","started_at":"2026-12-20T10:00:05Z","finished_at":"2026-12-20T10:01:05Z","outcome":"passed","agent_role":"implementer","harness":"codex","slot_capacity":{{"used_slots":2,"max_slots":4}},"token_delta":{{"input_tokens":1000,"cached_input_tokens":400,"output_tokens":250}}}}"#
    )
}

#[test]
fn t006_deduplicates_exact_duplicates_and_rejects_conflicting_duplicates_without_partial_totals() {
    let ctx = sample_context();
    let line = dispatch_line("obs-001", "T001", HEAD_B);

    // 1. Identical ID + identical payload -> returns one observation.
    let dup_jsonl = format!("{line}\n{line}\n");
    let report = parse_observations_jsonl(dup_jsonl.as_bytes(), &ctx).unwrap();
    assert_eq!(report.schema_id, OBSERVATION_SCHEMA_ID);
    assert_eq!(report.schema_version, OBSERVATION_SCHEMA_VERSION);
    assert_eq!(report.source_status, ObservationSourceStatus::Loaded);
    assert_eq!(report.provenance, ObservationProvenance::Reported);
    assert!(!report.creates_native_records);
    assert_eq!(report.observations.len(), 1);
    assert_eq!(report.duplicate_exact_skipped, 1);
    assert_eq!(report.distinct_task_count, 1);
    assert_eq!(report.observations[0].queue_wait_ms, Some(5_000));
    assert_eq!(report.observations[0].execution_ms, Some(60_000));
    assert_eq!(report.reported_token_totals.input_tokens, 1_000);
    assert_eq!(report.reported_token_totals.cached_input_tokens, 400);
    assert_eq!(report.reported_token_totals.uncached_input_tokens, 600);
    assert_eq!(report.reported_token_totals.output_tokens, 250);

    // 2. Conflicting duplicate ID -> fails closed with zero partial totals.
    let conflicting = line.replace(r#""output_tokens":250"#, r#""output_tokens":251"#);
    let conflict_jsonl = format!("{line}\n{conflicting}\n");
    let err = parse_observations_jsonl(conflict_jsonl.as_bytes(), &ctx).unwrap_err();
    assert!(
        matches!(err, ObservationError::ConflictingDuplicateId { line: 2, ref observation_id } if observation_id == "obs-001"),
        "expected ConflictingDuplicateId, got {err:?}"
    );
}

#[test]
fn t006_rejects_unknown_keys_raw_transcripts_paths_urls_emails_and_invalid_counters() {
    let ctx = sample_context();
    let base = dispatch_line("obs-002", "T001", HEAD_B);

    // Unknown key / raw transcript / command / URL / path fields rejected by deny_unknown_fields.
    for extra in [
        r#","transcript":"user: hello""#,
        r#","raw_message":"secret chat""#,
        r#","command":"rm -rf /tmp/x""#,
        r#","url":"https://example.test/pr/1""#,
        r#","unknown_field":true"#,
    ] {
        let injected = format!("{}{extra}}}", &base[..base.len() - 1]);
        let err = parse_observations_jsonl(injected.as_bytes(), &ctx).unwrap_err();
        assert!(
            matches!(err, ObservationError::InvalidRecord { line: 1, .. }),
            "expected InvalidRecord for {extra}, got {err:?}"
        );
    }

    // Safe ref IDs reject ~, \, Windows drives, paths, URLs, emails, and tailnet names.
    for bad_id in [
        "/etc/passwd",
        "~/private",
        "a\\b",
        "C:file",
        "https://example.test/case",
        "alice@example.test",
        "node.example.ts.net",
    ] {
        let bad = base.replace(r#""obs-002""#, &format!("{bad_id:?}"));
        let err = parse_observations_jsonl(bad.as_bytes(), &ctx).unwrap_err();
        assert!(
            matches!(err, ObservationError::InvalidRecord { line: 1, .. }),
            "expected InvalidRecord for bad id {bad_id:?}, got {err:?}"
        );
    }

    // Invalid token delta: cached_input_tokens > inclusive input_tokens.
    let bad_tokens = base.replace(
        r#""input_tokens":1000,"cached_input_tokens":400"#,
        r#""input_tokens":400,"cached_input_tokens":500"#,
    );
    let err = parse_observations_jsonl(bad_tokens.as_bytes(), &ctx).unwrap_err();
    assert!(
        matches!(err, ObservationError::InvalidRecord { line: 1, .. }),
        "expected InvalidRecord for cached > input, got {err:?}"
    );

    // Invalid slot capacity: used_slots > max_slots.
    let bad_slots = base.replace(
        r#""used_slots":2,"max_slots":4"#,
        r#""used_slots":5,"max_slots":4"#,
    );
    let err = parse_observations_jsonl(bad_slots.as_bytes(), &ctx).unwrap_err();
    assert!(
        matches!(err, ObservationError::InvalidRecord { line: 1, .. }),
        "expected InvalidRecord for used > max slots, got {err:?}"
    );
}

#[test]
fn t006_rejects_unrelated_projects_impossible_associations_and_size_count_limits() {
    let ctx = sample_context();

    // Unrelated project rejected.
    let other_proj =
        dispatch_line("obs-003", "T001", HEAD_B).replace("prj-demo-timeline", "prj-other-project");
    let err = parse_observations_jsonl(other_proj.as_bytes(), &ctx).unwrap_err();
    assert!(matches!(err, ObservationError::UnrelatedProject { .. }));

    // Unknown task rejected.
    let bad_task = dispatch_line("obs-004", "T999", HEAD_B);
    let err = parse_observations_jsonl(bad_task.as_bytes(), &ctx).unwrap_err();
    assert!(matches!(
        err,
        ObservationError::ImpossibleAssociation { .. }
    ));

    // Claim bound to T001 cannot associate with T002.
    let wrong_claim = dispatch_line("obs-005", "T002", HEAD_B);
    let err = parse_observations_jsonl(wrong_claim.as_bytes(), &ctx).unwrap_err();
    assert!(matches!(
        err,
        ObservationError::ImpossibleAssociation { .. }
    ));

    // Oversized single line (> 16 KiB) rejected.
    let oversized_line = format!("{} ", " ".repeat(MAX_OBSERVATION_RECORD_BYTES + 10));
    let mut padded = dispatch_line("obs-006", "T001", HEAD_B);
    padded.push_str(&oversized_line);
    let err = parse_observations_jsonl(padded.as_bytes(), &ctx).unwrap_err();
    assert!(matches!(err, ObservationError::RecordTooLarge { .. }));

    // Oversized file (> 8 MiB) rejected before parsing.
    let huge = vec![b' '; MAX_OBSERVATION_FILE_BYTES + 1];
    let err = parse_observations_jsonl(&huge, &ctx).unwrap_err();
    assert!(matches!(err, ObservationError::FileTooLarge { .. }));

    // > 32 distinct tasks rejected.
    let open_ctx = ObservationValidationContext::for_project(ctx.project_id.clone());
    let mut many_tasks = String::new();
    for idx in 1..=(MAX_OBSERVATION_TASKS + 1) {
        let tid = format!("T{idx:03}");
        many_tasks.push_str(&format!(
            r#"{{"schema_version":1,"observation_id":"obs-task-{idx}","project_id":"prj-demo-timeline","kind":"ci_attempt","source":"github-actions","run_id":"run-1","task_attempts":[{{"task_id":"{tid}"}}],"outcome":"passed"}}"#
        ));
        many_tasks.push('\n');
    }
    let err = parse_observations_jsonl(many_tasks.as_bytes(), &open_ctx).unwrap_err();
    assert!(matches!(err, ObservationError::TooManyTasks { limit: 32 }));

    // > 10,000 observations rejected.
    let mut too_many = String::with_capacity((MAX_OBSERVATION_RECORDS + 1) * 160);
    for idx in 0..=MAX_OBSERVATION_RECORDS {
        too_many.push_str(&format!(
            r#"{{"schema_version":1,"observation_id":"obs-n-{idx}","project_id":"prj-demo-timeline","kind":"ci_attempt","source":"github-actions","run_id":"run-1","task_attempts":[{{"task_id":"T001"}}],"outcome":"passed"}}"#
        ));
        too_many.push('\n');
    }
    let err = parse_observations_jsonl(too_many.as_bytes(), &open_ctx).unwrap_err();
    assert!(matches!(
        err,
        ObservationError::TooManyObservations { limit: 10_000 }
    ));
}

#[test]
fn t006_reported_approval_creates_zero_native_records_preserves_stale_and_clock_diagnostics_and_handles_missing_input()
 {
    let ctx = sample_context();

    // 1. Missing optional input leaves native data usable.
    let none_report = load_optional_observations_from_path(None, &ctx).unwrap();
    assert_eq!(
        none_report.source_status,
        ObservationSourceStatus::NotProvided
    );
    assert!(!none_report.creates_native_records);

    let tmp = tempfile::tempdir().unwrap();
    let missing_path = tmp.path().join("does-not-exist.jsonl");
    let missing_report = load_optional_observations_from_path(Some(&missing_path), &ctx).unwrap();
    assert_eq!(
        missing_report.source_status,
        ObservationSourceStatus::UnavailableNotFound
    );
    assert!(!missing_report.creates_native_records);
    assert!(matches!(
        missing_report.diagnostics.as_slice(),
        [ObservationDiagnostic::UnavailableSource { .. }]
    ));

    // 2. External approval stays strictly `Reported`, stale head is preserved with original candidate,
    //    distinct review outcomes (execution_failed -> approved) stay visible, and clock inconsistency is reported.
    let review_failed_stale = format!(
        r#"{{"schema_version":1,"observation_id":"rev-r1","project_id":"prj-demo-timeline","kind":"review_attempt","source":"anvil-review","run_id":"run-rev-1","task_attempts":[{{"task_id":"T001","claim_id":"CLM-000000000001","generation":1}}],"head_sha":"{HEAD_A}","queued_at":"2026-12-20T10:05:00Z","started_at":"2026-12-20T10:04:00Z","finished_at":"2026-12-20T10:06:00Z","outcome":"execution_failed","review_stage":"verifier_judge","review_round":1,"finding_ids":["F001"],"recovery_ref":"round-02-retry","case_id":"case-pr-221","change_reason":"initial"}}"#
    );
    let review_approved = format!(
        r#"{{"schema_version":1,"observation_id":"rev-r2","project_id":"prj-demo-timeline","kind":"review_attempt","source":"anvil-review","run_id":"run-rev-2","task_attempts":[{{"task_id":"T001","claim_id":"CLM-000000000001","generation":1}}],"head_sha":"{HEAD_B}","started_at":"2026-12-20T10:10:00Z","finished_at":"2026-12-20T10:11:00Z","outcome":"approved","review_stage":"verifier_judge","review_round":2,"change_reason":"review_fix","case_id":"case-pr-221","pr_number":221,"closing_disposition_ref":"disp-01","followup_ids":["FU-01"]}}"#
    );
    let wait_record = r#"{"schema_version":1,"observation_id":"wait-1","project_id":"prj-demo-timeline","kind":"resource_wait","source":"swarm-coord","run_id":"run-wait-1","task_attempts":[{"task_id":"T001"}],"queued_at":"2026-12-20T10:00:00Z","started_at":"2026-12-20T10:02:00Z","outcome":"blocked","wait_reason":"review_slot"}"#;

    let file_path = tmp.path().join("observations.jsonl");
    std::fs::write(
        &file_path,
        format!("{review_failed_stale}\n{review_approved}\n{wait_record}\n"),
    )
    .unwrap();

    let loaded = load_optional_observations_from_path(Some(&file_path), &ctx).unwrap();
    assert_eq!(loaded.source_status, ObservationSourceStatus::Loaded);
    assert_eq!(loaded.provenance, ObservationProvenance::Reported);
    assert!(!loaded.creates_native_records);
    assert_eq!(loaded.observations.len(), 3);

    let r1 = loaded
        .observations
        .iter()
        .find(|v| v.observation.observation_id == "rev-r1")
        .unwrap();
    assert_eq!(r1.observation.kind, ObservationKind::ReviewAttempt);
    assert_eq!(r1.observation.outcome, ObservationOutcome::ExecutionFailed);
    assert_eq!(r1.observation.head_sha.as_deref(), Some(HEAD_A));
    assert!(r1.stale_for_current_head);
    assert_eq!(r1.queue_wait_ms, None); // clock inconsistency -> no underflowed duration
    assert_eq!(r1.execution_ms, Some(120_000));
    assert_eq!(r1.observation.change_reason, Some(ChangeReason::Initial));

    let r2 = loaded
        .observations
        .iter()
        .find(|v| v.observation.observation_id == "rev-r2")
        .unwrap();
    assert_eq!(r2.observation.outcome, ObservationOutcome::Approved);
    assert_eq!(r2.observation.provenance, ObservationProvenance::Reported);
    assert!(!r2.stale_for_current_head);

    let w1 = loaded
        .observations
        .iter()
        .find(|v| v.observation.observation_id == "wait-1")
        .unwrap();
    assert_eq!(
        w1.observation.wait_reason,
        Some(ResourceWaitReason::ReviewSlot)
    );

    assert!(loaded.diagnostics.iter().any(|d| matches!(
        d,
        ObservationDiagnostic::ClockInconsistency { observation_id, .. } if observation_id == "rev-r1"
    )));
    assert!(loaded.diagnostics.iter().any(|d| matches!(
        d,
        ObservationDiagnostic::StaleCandidateHead { observation_id, .. } if observation_id == "rev-r1"
    )));
    assert!(loaded.diagnostics.iter().any(|d| matches!(
        d,
        ObservationDiagnostic::MissingTimestamps { observation_id, .. } if observation_id == "rev-r2"
    )));

    // Direct deserialization rejects `"provenance": "native"`.
    let forged_provenance = review_approved.replace(
        r#""kind":"review_attempt""#,
        r#""provenance":"native","kind":"review_attempt""#,
    );
    assert!(serde_json::from_str::<HarnessObservation>(&forged_provenance).is_err());
}

#[test]
fn t006_redacts_secrets_in_invalid_record_errors_and_detects_submillisecond_clock_inversion() {
    let ctx = sample_context();
    let secret = "ghp_0123456789abcdefghijklmnopqrstuvwxyz";

    // F1: Malformed JSONL containing a secret token must not echo the secret in InvalidRecord.reason,
    // including unknown fields, wrong-type string values, escaped quotes, and malformed typed fields.
    let bad_payloads = [
        format!(r#"{{"schema_version":1,"unknown_{secret}":true}}"#),
        format!(r#"{{"schema_version":"bad_{secret}"}}"#),
        format!(r#"{{"schema_version":"pre\"{secret}\"post"}}"#),
        dispatch_line("obs-bad-proj", "T001", HEAD_B)
            .replace("prj-demo-timeline", &format!("BAD_{secret}")),
        dispatch_line("obs-bad-task", "T001", HEAD_B).replace("T001", &format!("BAD_{secret}")),
        dispatch_line("obs-bad-ts", "T001", HEAD_B)
            .replace("2026-12-20T10:00:00Z", &format!("not-a-ts-{secret}")),
    ];
    for payload in bad_payloads {
        let err = parse_observations_jsonl(payload.as_bytes(), &ctx).unwrap_err();
        let err_msg = err.to_string();
        assert!(
            !err_msg.contains(secret),
            "InvalidRecord leaked secret token for payload: {err_msg}"
        );
    }

    // F2: Rejected untrusted ref values (PEM header / credentialed URL) must never be echoed verbatim.
    let base = dispatch_line("obs-sec", "T001", HEAD_B);
    for sensitive in [
        "https://user:supersecret@example.test/case",
        "-----BEGIN PRIVATE KEY-----",
    ] {
        let bad = base.replace(r#""obs-sec""#, &format!("{sensitive:?}"));
        let err = parse_observations_jsonl(bad.as_bytes(), &ctx).unwrap_err();
        let msg = err.to_string();
        assert!(
            !msg.contains("supersecret") && !msg.contains("BEGIN PRIVATE KEY"),
            "rejected ref leaked untrusted value: {msg}"
        );
    }

    // F3: Sub-millisecond clock inversion (-400us) must report ClockInconsistency, not Some(0).
    let sub_ms_inverted = r#"{"schema_version":1,"observation_id":"obs-subms","project_id":"prj-demo-timeline","kind":"dispatch","source":"codex-harness","run_id":"run-subms","task_attempts":[{"task_id":"T001"}],"queued_at":"2026-12-20T10:00:00.000500Z","started_at":"2026-12-20T10:00:00.000100Z","finished_at":"2026-12-20T10:00:00.000050Z","outcome":"passed"}"#;
    let report = parse_observations_jsonl(sub_ms_inverted.as_bytes(), &ctx).unwrap();
    assert_eq!(report.observations.len(), 1);
    assert_eq!(report.observations[0].queue_wait_ms, None);
    assert_eq!(report.observations[0].execution_ms, None);
    let clock_diags: Vec<_> = report
        .diagnostics
        .iter()
        .filter(|d| matches!(d, ObservationDiagnostic::ClockInconsistency { .. }))
        .collect();
    assert_eq!(
        clock_diags.len(),
        2,
        "expected both queue and execution sub-millisecond inversions reported, got {clock_diags:?}"
    );
}
