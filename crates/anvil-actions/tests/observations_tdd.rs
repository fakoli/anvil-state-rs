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
use serde_json::{Value, json};

const HEAD_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HEAD_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn sample_context() -> ObservationValidationContext {
    let project_id = ProjectId::new("prj-demo-timeline").unwrap();
    let t1 = TaskId::new("T001").unwrap();
    let t2 = TaskId::new("T002").unwrap();
    let c1 = ClaimId::new("CLM-000000000001").unwrap();

    ObservationValidationContext {
        project_id,
        known_tasks: BTreeSet::from([t1.clone(), t2]),
        known_claims: BTreeMap::from([(c1, (t1.clone(), 1))]),
        current_head_by_task: BTreeMap::from([(t1, HEAD_B.to_owned())]),
    }
}

fn dispatch(id: &str, task: &str) -> Value {
    json!({
        "schema_version":1, "observation_id":id, "project_id":"prj-demo-timeline",
        "kind":"dispatch", "source":"codex-harness", "run_id":"run-01",
        "task_attempts":[{"task_id":task,"claim_id":"CLM-000000000001","generation":1}],
        "head_sha":HEAD_B, "queued_at":"2026-12-20T10:00:00Z",
        "started_at":"2026-12-20T10:00:05Z", "finished_at":"2026-12-20T10:01:05Z",
        "outcome":"passed", "agent_role":"implementer", "harness":"codex",
        "slot_capacity":{"used_slots":2,"max_slots":4},
        "token_delta":{"input_tokens":1000,"cached_input_tokens":400,"output_tokens":250}
    })
}

fn assert_invalid(line: &str, ctx: &ObservationValidationContext) {
    let error = parse_observations_jsonl(line.as_bytes(), ctx).unwrap_err();
    assert!(
        matches!(error, ObservationError::InvalidRecord { line: 1, .. }),
        "{error:?}"
    );
}

#[test]
fn t006_deduplicates_exact_duplicates_and_rejects_conflicting_duplicates_without_partial_totals() {
    let ctx = sample_context();
    let line = dispatch("obs-001", "T001");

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
    let mut conflicting = line.clone();
    conflicting["token_delta"]["output_tokens"] = json!(251);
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
    for (field, bad_value) in [
        ("transcript", json!("user: hello")),
        ("raw_message", json!("secret chat")),
        ("command", json!("rm -rf /tmp/x")),
        ("url", json!("https://example.test/pr/1")),
        ("unknown_field", json!(true)),
        ("review_round", json!(0)),
        ("ci_attempt", json!(0)),
        ("pr_number", json!(0)),
        (
            "token_delta",
            json!({"input_tokens":400, "cached_input_tokens":500, "output_tokens":250}),
        ),
        ("slot_capacity", json!({"used_slots":5,"max_slots":4})),
    ] {
        let mut row = dispatch("obs-002", "T001");
        row[field] = bad_value;
        assert_invalid(&row.to_string(), &ctx);
    }

    for id in [
        "/etc/passwd",
        "~/private",
        "a\\b",
        "C:file",
        "https://example.test/case",
        "alice@example.test",
        "node.example.ts.net",
    ] {
        assert_invalid(&dispatch(id, "T001").to_string(), &ctx);
    }
}

#[test]
fn t006_rejects_unrelated_projects_impossible_associations_and_size_count_limits() {
    let ctx = sample_context();

    let mut other = dispatch("obs-003", "T001");
    other["project_id"] = json!("prj-other-project");
    let err = parse_observations_jsonl(other.to_string().as_bytes(), &ctx).unwrap_err();
    assert!(matches!(err, ObservationError::UnrelatedProject { .. }));

    for (task, generation, reason) in [
        ("T999", 1, "unknown task_id"),
        ("T002", 1, "belongs to"),
        ("T001", 2, "generation"),
    ] {
        let mut line = dispatch("obs-link", task);
        line["task_attempts"][0]["generation"] = json!(generation);
        let err = parse_observations_jsonl(line.to_string().as_bytes(), &ctx).unwrap_err();
        assert!(
            matches!(&err, ObservationError::ImpossibleAssociation {line:1, detail, ..} if detail.contains(reason)),
            "{err:?}"
        );
    }

    let line = dispatch("obs-006", "T001").to_string();
    let mut padded = format!("{line:<width$}", width = MAX_OBSERVATION_RECORD_BYTES);
    assert!(parse_observations_jsonl(padded.as_bytes(), &ctx).is_ok());
    padded.push(' ');
    let err = parse_observations_jsonl(padded.as_bytes(), &ctx).unwrap_err();
    assert!(matches!(err, ObservationError::RecordTooLarge { .. }));

    // Oversized file (> 8 MiB) rejected before parsing.
    let huge = vec![b' '; MAX_OBSERVATION_FILE_BYTES + 1];
    let err = parse_observations_jsonl(&huge, &ctx).unwrap_err();
    assert!(matches!(err, ObservationError::FileTooLarge { .. }));

    let open_ctx = ObservationValidationContext::for_project(ctx.project_id);
    let records = |count, task_count| {
        (0..count).map(|index| {
        let task = format!("T{:03}", index % task_count + 1);
        let row = json!({
            "schema_version":1, "observation_id":format!("obs-{index}"), "project_id":"prj-demo-timeline",
            "kind":"ci_attempt", "source":"github-actions", "run_id":"run-1",
            "task_attempts":[{"task_id":task}], "outcome":"passed"
        });
        format!("{row}\n")
    }).collect::<String>()
    };
    let many_tasks = records(MAX_OBSERVATION_TASKS + 1, MAX_OBSERVATION_TASKS + 1);
    let err = parse_observations_jsonl(many_tasks.as_bytes(), &open_ctx).unwrap_err();
    assert!(matches!(err, ObservationError::TooManyTasks { limit: 32 }));

    let too_many = records(MAX_OBSERVATION_RECORDS + 1, 1);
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
    let review = |round, head: &str, details: Value| {
        let mut row = json!({
            "schema_version":1, "observation_id":format!("rev-r{round}"), "project_id":"prj-demo-timeline",
            "kind":"review_attempt", "source":"anvil-review", "run_id":format!("run-rev-{round}"),
            "task_attempts":[{"task_id":"T001","claim_id":"CLM-000000000001","generation":1}],
            "head_sha":head, "review_stage":"verifier_judge", "review_round":round, "case_id":"case-pr-221"
        });
        row.as_object_mut()
            .unwrap()
            .extend(details.as_object().unwrap().clone());
        row
    };
    let review_failed_stale = review(
        1,
        HEAD_A,
        json!({
            "queued_at":"2026-12-20T10:05:00Z", "started_at":"2026-12-20T10:04:00Z",
            "finished_at":"2026-12-20T10:06:00Z", "outcome":"execution_failed", "finding_ids":["F001"],
            "recovery_ref":"round-02-retry", "change_reason":"initial"
        }),
    );
    let mut review_approved = review(
        2,
        HEAD_B,
        json!({
            "started_at":"2026-12-20T10:10:00Z", "finished_at":"2026-12-20T10:11:00Z",
            "outcome":"approved", "change_reason":"review_fix", "pr_number":221,
            "closing_disposition_ref":"disp-01", "followup_ids":["FU-01"]
        }),
    );
    let wait_record = json!({
        "schema_version":1, "observation_id":"wait-1", "project_id":"prj-demo-timeline",
        "kind":"resource_wait", "source":"swarm-coord", "run_id":"run-wait-1",
        "task_attempts":[{"task_id":"T001"}], "queued_at":"2026-12-20T10:00:00Z",
        "started_at":"2026-12-20T10:02:00Z", "outcome":"blocked", "wait_reason":"review_slot"
    });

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
    let [w1, r1, r2] = loaded.observations.as_slice() else {
        panic!("expected three sorted records")
    };
    assert_eq!(w1.observation.observation_id, "wait-1");
    assert_eq!(r1.observation.observation_id, "rev-r1");
    assert_eq!(r2.observation.observation_id, "rev-r2");
    assert_eq!(r1.observation.kind, ObservationKind::ReviewAttempt);
    assert_eq!(r1.observation.outcome, ObservationOutcome::ExecutionFailed);
    assert_eq!(r1.observation.head_sha.as_deref(), Some(HEAD_A));
    assert!(r1.stale_for_current_head);
    assert_eq!(r1.queue_wait_ms, None); // clock inconsistency -> no underflowed duration
    assert_eq!(r1.execution_ms, Some(120_000));
    assert_eq!(r1.observation.change_reason, Some(ChangeReason::Initial));

    assert_eq!(r2.observation.outcome, ObservationOutcome::Approved);
    assert_eq!(r2.observation.provenance, ObservationProvenance::Reported);
    assert!(!r2.stale_for_current_head);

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
    review_approved["provenance"] = json!("native");
    assert!(serde_json::from_value::<HarnessObservation>(review_approved).is_err());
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
        dispatch("obs-bad-proj", "T001")
            .to_string()
            .replace("prj-demo-timeline", &format!("BAD_{secret}")),
        dispatch("obs-bad-task", "T001")
            .to_string()
            .replace("T001", &format!("BAD_{secret}")),
        dispatch("obs-bad-ts", "T001")
            .to_string()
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
    for sensitive in [
        "https://user:supersecret@example.test/case",
        "-----BEGIN PRIVATE KEY-----",
    ] {
        let bad = dispatch(sensitive, "T001").to_string();
        let err = parse_observations_jsonl(bad.as_bytes(), &ctx).unwrap_err();
        let msg = err.to_string();
        assert!(
            !msg.contains("supersecret") && !msg.contains("BEGIN PRIVATE KEY"),
            "rejected ref leaked untrusted value: {msg}"
        );
    }

    // F3: Sub-millisecond clock inversion (-400us) must report ClockInconsistency, not Some(0).
    let sub_ms_inverted = json!({
        "schema_version":1, "observation_id":"obs-subms", "project_id":"prj-demo-timeline",
        "kind":"dispatch", "source":"codex-harness", "run_id":"run-subms", "task_attempts":[{"task_id":"T001"}],
        "queued_at":"2026-12-20T10:00:00.000500Z", "started_at":"2026-12-20T10:00:00.000100Z",
        "finished_at":"2026-12-20T10:00:00.000050Z", "outcome":"passed"
    }).to_string();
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

#[test]
fn observation_records_and_nested_structures_require_json_objects() {
    let context = sample_context();
    let valid = dispatch("obs-object", "T001");
    let array = json!([1, "obs-array", "prj-demo-timeline", "reported", "dispatch", "harness",
        "run-1", [{"task_id":"T001"}], null, null, null, null, "passed"]);
    assert_invalid(&array.to_string(), &context);
    for (field, positional) in [
        ("task_attempts", json!([["T001"]])),
        ("slot_capacity", json!([2, 4])),
        ("token_delta", json!([1000, 400, 250])),
    ] {
        let mut row = valid.clone();
        row[field] = positional;
        assert_invalid(&row.to_string(), &context);
    }
    // Construct duplicate keys on the wire. A Value map would collapse them.
    let duplicate = valid
        .to_string()
        .replacen('{', r#"{"schema_version":1,"#, 1);
    assert_invalid(&duplicate, &context);
}
