//! Untrusted closing-review report verification, test-only commit validation/retention,
//! and double-run finding confirmation (`v0.6-delivery-closing:T003`, `R007`, `R008`, `R014`).
//!
//! Security & correctness invariants:
//! - Treats `findings.json` as untrusted input: validates schema/bounds, redacts secrets in place
//!   without refusing credential-related findings, strips ANSI/control/bidi characters from stored
//!   extracts, enforces store-aligned UTF-8 byte caps, and NEVER invokes a shell.
//! - Executes ONLY the five counted test runners listed by `v0.5-automatic-proof` (`cargo test`,
//!   `cargo nextest run`, `pytest`, `vitest`, `go test`) via direct argv exec inside the isolated
//!   closing workspace (`copy/` + `build-dir/`, `ANVIL_RS_CLOSING=1`, scrubbed env), rejecting
//!   execution-hijacking and workspace-escaping runner flags.
//! - Validates any reviewer `test_commit` against `changed_tests::is_test_or_harness_path`
//!   (`v0.5-automatic-proof` T004) and retains it under `refs/anvil/closing/<review>/<finding>`
//!   only once confirmed.
//! - Resets `workspace.copy_dir` cleanly before each test run and confirms a finding ONLY when its
//!   counted test runs twice on the reviewed commit and fails with at least one counted failing
//!   test both times.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::Path;

use anvil_core::{
    ActorId, CheckOutcomeKind, ClosingFindingRecordedData, ClosingFindingStatus,
    ClosingFindingTestPhase, ClosingFindingTestRecordedData, ClosingRequirementResult,
    ClosingRequirementStatus, ClosingReviewRecordedData, ClosingReviewStatus, NoticeInput,
    NoticeKind, PrdId, RawClosingFinding, RawClosingReport, RawClosingRequirement,
    RawClosingRequirementStatus, TaskId, TaskPriority, TaskStatus, Timestamp,
    closing_finding_marker, closing_review_repair_description, contains_disallowed_secret_input,
    is_bidi_control, is_collect_only_test_command, parse_prd, parse_untrusted_closing_report,
    redact_text,
};
use anvil_store::{ClosingFindingView, ClosingReviewView, ReadOnlyStore, Store, TaskView};

use crate::add::{ClosingTaskRequest, add_closing_task};

use crate::changed_tests::is_test_or_harness_path;
use crate::closing::{
    CLOSING_REVIEW_TIMEOUT_SECS, ClosingReviewWorkspace, MAX_CLOSING_FINDINGS_BYTES,
    NOTICE_CLOSING_REVIEW_FAILED, git_command, is_full_hex_oid, is_git_ancestor,
    run_closing_review_check_with_env,
};
use crate::judge::{
    TestRunnerKind, bound_extract, parse_runner_failed_test_count, parse_runner_test_count,
};
use crate::refusal::{Refusal, RefusalKind};
use crate::sanitize_notice_fallback_field;

/// Maximum JSON nesting depth accepted in an untrusted closing report.
const MAX_REPORT_JSON_DEPTH: usize = 64;
/// Default timeout for a single finding or requirement confirmation test run (5 minutes).
pub const DEFAULT_FINDING_CHECK_TIMEOUT_SECS: u64 = 5 * 60;

/// Store-aligned UTF-8 byte caps matching `Store::record_closing_finding`.
const MAX_FINDING_TITLE_BYTES: usize = 512;
const MAX_FINDING_IMPACT_BYTES: usize = 2048;
const MAX_FINDING_REASON_BYTES: usize = 2048;
const MAX_FINDING_CMD_BYTES: usize = 1024;
const MAX_REQUIREMENT_CMD_BYTES: usize = 512;

/// Configuration for verifying a closing-review report (`T003`, `R007`, `R008`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosingVerificationConfig {
    /// Per-test-run wall-clock timeout in seconds (clamped to `1..=CLOSING_REVIEW_TIMEOUT_SECS`).
    pub timeout_secs: u64,
    /// Run verification checks at low OS priority (`nice -n 10` on Unix when available).
    pub low_priority: bool,
    /// Optional `PATH` override for deterministic testing of counted test runners.
    pub path_override: Option<OsString>,
}

impl Default for ClosingVerificationConfig {
    fn default() -> Self {
        Self {
            timeout_secs: DEFAULT_FINDING_CHECK_TIMEOUT_SECS,
            low_priority: true,
            path_override: None,
        }
    }
}

/// Strictly parsed, shell-free counted test command (`R008`, `T003`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCountedTestCommand {
    pub runner: TestRunnerKind,
    pub program: String,
    pub args: Vec<String>,
}

/// Result of one finding after command validation, test-commit validation, and 0..=2 test runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedClosingFinding {
    pub finding_id: String,
    pub title: String,
    pub user_impact: String,
    pub test_command: String,
    pub requirement_id: Option<String>,
    pub high_impact: bool,
    pub test_commit_ref: Option<String>,
    pub linked_task_id: Option<TaskId>,
    pub status: ClosingFindingStatus,
    pub status_reason: Option<String>,
    pub runs: Vec<ClosingFindingTestRecordedData>,
    /// Non-test file paths that caused a reviewer's `test_commit` to be rejected (`AC4`).
    pub rejected_non_test_paths: Vec<String>,
}

/// Full structured outcome of verifying an untrusted closing-review report (`T003`, `R007`, `R008`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosingReportVerification {
    pub review_id: String,
    pub prd_id: PrdId,
    /// True iff the report passed schema + completeness checks and completed verification.
    pub accepted: bool,
    /// Final persisted review status (`Completed` when accepted, `NotReviewed` when rejected).
    pub review_status: ClosingReviewStatus,
    /// Reason the report was rejected (e.g. omitted requirement IDs or schema error).
    pub rejection_reason: Option<String>,
    /// PRD requirement IDs omitted from the report (`AC5`).
    pub omitted_requirements: Vec<String>,
    /// Verified per-requirement results recorded on the closing review (`AC6`).
    pub requirement_results: Vec<ClosingRequirementResult>,
    /// Verified findings recorded on the closing review (`AC1`-`AC4`).
    pub findings: Vec<VerifiedClosingFinding>,
    pub confirmed_count: usize,
    pub unconfirmed_count: usize,
    pub shown_requirements_count: usize,
    pub not_shown_requirements_count: usize,
    pub reported_not_met_count: usize,
    pub broken_requirements_count: usize,
}

/// Parse and strictly allowlist a counted test command without ever invoking a shell (`R008`, `T003`).
///
/// Rejects empty commands, shell metacharacters, collect-only/list invocations, path-qualified
/// binaries, execution-hijacking / workspace-escaping flags, and any executable outside the five
/// counted test runners (`cargo test`, `cargo nextest run`, `pytest`, `vitest`, `go test`).
pub fn parse_counted_test_command(command: &str) -> Result<ParsedCountedTestCommand, String> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return Err("test command is empty".to_owned());
    }
    if trimmed
        .chars()
        .any(|c| matches!(c, '\0' | '\n' | '\r') || c.is_control() || is_bidi_control(c))
    {
        return Err("test command contains disallowed control or bidi characters".to_owned());
    }
    if is_collect_only_test_command(trimmed) {
        return Err("collect-only or list-only test commands cannot confirm findings".to_owned());
    }

    let tokens = tokenize_shell_free(trimmed)?;
    let (program, rest) = tokens
        .split_first()
        .ok_or_else(|| "test command is empty".to_owned())?;
    if program.contains('/') || program.contains('\\') {
        return Err(format!(
            "unsupported path-qualified test program `{}` (must name a supported counted test runner)",
            sanitize_untrusted_text(program, 64, "program")
        ));
    }

    let runner = classify_allowlisted_runner(program, rest)?;
    Ok(ParsedCountedTestCommand {
        runner,
        program: program.clone(),
        args: rest.to_vec(),
    })
}

/// Verify an untrusted closing-review `findings.json` report against `review`, execute counted
/// tests inside `workspace`, retain confirmed test-only commits under `refs/anvil/closing/`, and
/// persist findings, test runs, and requirement results to `store` (`T003`, `R007`, `R008`, `R014`).
#[allow(clippy::too_many_arguments)]
pub fn verify_closing_report(
    store: &Store,
    repo_dir: &Path,
    workspace: &ClosingReviewWorkspace,
    review: &ClosingReviewView,
    raw_report_json: &str,
    config: &ClosingVerificationConfig,
    actor: &ActorId,
    now: Timestamp,
) -> Result<ClosingReportVerification, Refusal> {
    crate::require_not_closing_process("closing:verify_report")?;

    // Re-read the persisted review so stale snapshots cannot attach findings to terminal reviews (`F007`).
    let live_review = store
        .list_closing_reviews(Some(&review.prd_id))?
        .into_iter()
        .find(|r| r.review_id == review.review_id)
        .ok_or_else(|| {
            Refusal::new(RefusalKind::NotFound)
                .with_detail(format!("closing review {} was not found", review.review_id))
        })?;
    if matches!(
        live_review.status,
        ClosingReviewStatus::Completed
            | ClosingReviewStatus::NotReviewed
            | ClosingReviewStatus::Superseded
    ) {
        return Err(Refusal::new(RefusalKind::InvalidInput).with_detail(format!(
            "closing review {} is already terminal ({:?})",
            live_review.review_id, live_review.status
        )));
    }

    let max_bytes = usize::try_from(MAX_CLOSING_FINDINGS_BYTES).unwrap_or(2 * 1024 * 1024);
    let report =
        match parse_untrusted_closing_report(raw_report_json, max_bytes, MAX_REPORT_JSON_DEPTH) {
            Ok(r) => r,
            Err(reason) => {
                return record_rejected_report(
                    store,
                    &live_review,
                    Vec::new(),
                    &format!("failed review: {reason}"),
                    actor,
                    now,
                );
            }
        };

    if let Some(reason) = validate_report_header(&report, &live_review) {
        return record_rejected_report(
            store,
            &live_review,
            Vec::new(),
            &format!("failed review: {reason}"),
            actor,
            now,
        );
    }

    // Load the exact approved PRD requirements to enforce zero omitted requirements (`R007`, `AC5`).
    let ro = ReadOnlyStore::open_consistent_read(store.state_dir())?;
    let approved_prd = ro.load_approved_prd(&live_review.prd_id)?;
    if approved_prd.revision != live_review.approved_revision {
        return Err(
            Refusal::new(RefusalKind::StaleRevision).with_detail(format!(
                "approved PRD {} moved to revision {} (expected {})",
                live_review.prd_id, approved_prd.revision, live_review.approved_revision
            )),
        );
    }
    let parsed_prd = parse_prd(&approved_prd.markdown).map_err(|err| {
        Refusal::new(RefusalKind::CoreError)
            .with_detail(format!("parse approved PRD {}: {err}", live_review.prd_id))
    })?;
    let expected_req_ids: Vec<String> = parsed_prd
        .requirements
        .iter()
        .map(|r| r.id.clone())
        .collect();

    let mut reported_reqs: BTreeMap<String, &RawClosingRequirement> = BTreeMap::new();
    for req in &report.requirements {
        let key = req.req_id.trim().to_owned();
        if key.is_empty() {
            return record_rejected_report(
                store,
                &live_review,
                Vec::new(),
                "failed review: report contained an empty requirement ID",
                actor,
                now,
            );
        }
        if reported_reqs.insert(key.clone(), req).is_some() {
            return record_rejected_report(
                store,
                &live_review,
                Vec::new(),
                &format!("failed review: report listed duplicate requirement `{key}`"),
                actor,
                now,
            );
        }
    }

    let mut omitted_requirements: Vec<String> = Vec::new();
    let mut ordered_reqs: Vec<(&str, &RawClosingRequirement)> =
        Vec::with_capacity(expected_req_ids.len());
    for req_id in &expected_req_ids {
        if let Some(raw_req) = reported_reqs.get(req_id).copied() {
            ordered_reqs.push((req_id.as_str(), raw_req));
        } else {
            omitted_requirements.push(req_id.clone());
        }
    }
    if !omitted_requirements.is_empty() {
        let reason = format!(
            "failed review: report omitted requirement(s): {}",
            omitted_requirements.join(", ")
        );
        return record_rejected_report(
            store,
            &live_review,
            omitted_requirements,
            &reason,
            actor,
            now,
        );
    }

    let expected_req_set: BTreeSet<&str> = expected_req_ids.iter().map(String::as_str).collect();
    let timeout_secs = config.timeout_secs.clamp(1, CLOSING_REVIEW_TIMEOUT_SECS);
    let mut verified_findings: Vec<(VerifiedClosingFinding, Option<String>)> =
        Vec::with_capacity(report.findings.len());
    let mut broken_req_ids: BTreeSet<String> = BTreeSet::new();

    // Evaluate all findings in memory first so mid-run errors never leave partial findings (`F007`).
    for (idx, raw_finding) in report.findings.iter().enumerate() {
        let finding_id = format!("{}-F{:03}", live_review.review_id, idx + 1);
        let (verified, confirmed_commit_oid) = evaluate_one_finding(
            store.state_dir(),
            workspace,
            &live_review,
            &finding_id,
            raw_finding,
            &expected_req_set,
            timeout_secs,
            config,
        )?;
        if verified.status == ClosingFindingStatus::Confirmed
            && let Some(ref req_id) = verified.requirement_id
        {
            broken_req_ids.insert(req_id.clone());
        }
        verified_findings.push((verified, confirmed_commit_oid));
    }

    let mut requirement_results = Vec::with_capacity(ordered_reqs.len());
    for (req_id, raw_req) in ordered_reqs {
        let result = if broken_req_ids.contains(req_id) {
            ClosingRequirementResult {
                requirement_id: req_id.to_owned(),
                status: ClosingRequirementStatus::Broken,
                test_command: sanitize_optional_req_cmd(raw_req.test_command.as_deref()),
                reason: Some("broken by confirmed failing test".to_owned()),
            }
        } else {
            match raw_req.status {
                RawClosingRequirementStatus::NotMet => ClosingRequirementResult {
                    requirement_id: req_id.to_owned(),
                    status: ClosingRequirementStatus::ReportedNotMet,
                    test_command: sanitize_optional_req_cmd(raw_req.test_command.as_deref()),
                    reason: Some(
                        "reported not met without a confirmed failing test (creates no work)"
                            .to_owned(),
                    ),
                },
                RawClosingRequirementStatus::CouldNotTell => ClosingRequirementResult {
                    requirement_id: req_id.to_owned(),
                    status: ClosingRequirementStatus::NotShown,
                    test_command: sanitize_optional_req_cmd(raw_req.test_command.as_deref()),
                    reason: Some("reviewer reported could not tell".to_owned()),
                },
                RawClosingRequirementStatus::Met => verify_requirement_met(
                    store.state_dir(),
                    workspace,
                    &live_review.integrated_commit,
                    req_id,
                    raw_req.test_command.as_deref(),
                    timeout_secs,
                    config,
                )?,
            }
        };
        requirement_results.push(result);
    }

    // Commit review completion first and verify `recorded.is_some()` before persisting findings (`F007`).
    let recorded = store.record_closing_review(
        ClosingReviewRecordedData {
            review_id: live_review.review_id.clone(),
            prd_id: live_review.prd_id.clone(),
            approved_revision: live_review.approved_revision,
            result_key: live_review.result_key.clone(),
            task_commits: live_review.task_commits.clone(),
            integrated_commit: live_review.integrated_commit.clone(),
            status: ClosingReviewStatus::Completed,
            manual: live_review.manual,
            reason: None,
            requirement_results: requirement_results.clone(),
        },
        actor.clone(),
        now,
    )?;
    if recorded.is_none() {
        return Err(Refusal::new(RefusalKind::InvalidInput).with_detail(format!(
            "closing review {} was already completed or superseded before verification could commit",
            live_review.review_id
        )));
    }

    let mut final_findings: Vec<VerifiedClosingFinding> =
        Vec::with_capacity(verified_findings.len());
    for (mut verified, confirmed_commit_oid) in verified_findings {
        if let Some(ref commit_oid) = confirmed_commit_oid {
            verified.test_commit_ref = Some(retain_confirmed_test_commit(
                repo_dir,
                &workspace.copy_dir,
                &live_review,
                &verified.finding_id,
                commit_oid,
            )?);
        }
        persist_verified_finding(store, &live_review, &verified, actor, now)?;
        final_findings.push(verified);
    }

    let confirmed_count = final_findings
        .iter()
        .filter(|f| f.status == ClosingFindingStatus::Confirmed)
        .count();
    let unconfirmed_count = final_findings.len().saturating_sub(confirmed_count);
    let shown_requirements_count = requirement_results
        .iter()
        .filter(|r| r.status == ClosingRequirementStatus::Shown)
        .count();
    let not_shown_requirements_count = requirement_results
        .iter()
        .filter(|r| r.status == ClosingRequirementStatus::NotShown)
        .count();
    let reported_not_met_count = requirement_results
        .iter()
        .filter(|r| r.status == ClosingRequirementStatus::ReportedNotMet)
        .count();
    let broken_requirements_count = requirement_results
        .iter()
        .filter(|r| r.status == ClosingRequirementStatus::Broken)
        .count();

    Ok(ClosingReportVerification {
        review_id: live_review.review_id,
        prd_id: live_review.prd_id,
        accepted: true,
        review_status: ClosingReviewStatus::Completed,
        rejection_reason: None,
        omitted_requirements: Vec::new(),
        requirement_results,
        findings: final_findings,
        confirmed_count,
        unconfirmed_count,
        shown_requirements_count,
        not_shown_requirements_count,
        reported_not_met_count,
        broken_requirements_count,
    })
}

fn sanitize_optional_req_cmd(raw: Option<&str>) -> Option<String> {
    raw.map(|c| sanitize_untrusted_text(c, MAX_REQUIREMENT_CMD_BYTES, ""))
        .filter(|c| !c.is_empty())
}

#[allow(clippy::too_many_arguments)]
fn evaluate_one_finding(
    state_dir: &Path,
    workspace: &ClosingReviewWorkspace,
    review: &ClosingReviewView,
    finding_id: &str,
    raw: &RawClosingFinding,
    expected_req_set: &BTreeSet<&str>,
    timeout_secs: u64,
    config: &ClosingVerificationConfig,
) -> Result<(VerifiedClosingFinding, Option<String>), Refusal> {
    let title = sanitize_untrusted_text(&raw.title, MAX_FINDING_TITLE_BYTES, "(untitled finding)");
    let user_impact = sanitize_untrusted_text(
        &raw.user_impact,
        MAX_FINDING_IMPACT_BYTES,
        "(user impact not provided)",
    );
    let raw_cmd_trimmed = raw.test_command.trim();
    let display_cmd = sanitize_untrusted_text(
        raw_cmd_trimmed,
        MAX_FINDING_CMD_BYTES,
        "(missing test command)",
    );

    let requirement_id = raw
        .requirement_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && expected_req_set.contains(s))
        .map(ToOwned::to_owned);
    // Discard any untrusted reviewer `linked_task_id` on requirement-breaking or high-impact
    // findings so it can never survive into `AwaitingOwner` (`R009`, `R011`, `F04`).
    let linked_task_id = if requirement_id.is_none() && !raw.high_impact {
        raw.linked_task_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .and_then(|s| TaskId::new(s).ok())
    } else {
        None
    };

    let mut runs: Vec<ClosingFindingTestRecordedData> = Vec::new();

    // 1. Validate the test command BEFORE running anything (`R008`, `AC3`).
    let parsed_cmd = match parse_counted_test_command(raw_cmd_trimmed) {
        Ok(parsed) => parsed,
        Err(reason) => {
            return Ok((
                VerifiedClosingFinding {
                    finding_id: finding_id.to_owned(),
                    title,
                    user_impact,
                    test_command: display_cmd,
                    requirement_id,
                    high_impact: raw.high_impact,
                    test_commit_ref: None,
                    linked_task_id,
                    status: ClosingFindingStatus::Unconfirmed,
                    status_reason: Some(sanitize_untrusted_text(
                        &reason,
                        MAX_FINDING_REASON_BYTES,
                        "unsupported command",
                    )),
                    runs: Vec::new(),
                    rejected_non_test_paths: Vec::new(),
                },
                None,
            ));
        }
    };

    // 2. If the reviewer supplied a `test_commit`, validate paths against Automatic Proof T004
    //    and checkout in `copy_dir`; retain under `refs/anvil/closing/` only if confirmed (`F005`).
    let mut target_commit = review.integrated_commit.clone();
    let mut validated_test_commit: Option<String> = None;
    if let Some(raw_commit) = raw
        .test_commit
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match validate_and_checkout_test_commit(&workspace.copy_dir, review, raw_commit) {
            Ok(commit_oid) => {
                target_commit = commit_oid.clone();
                validated_test_commit = Some(commit_oid);
            }
            Err(rej) => {
                return Ok((
                    VerifiedClosingFinding {
                        finding_id: finding_id.to_owned(),
                        title,
                        user_impact,
                        test_command: display_cmd,
                        requirement_id,
                        high_impact: raw.high_impact,
                        test_commit_ref: None,
                        linked_task_id,
                        status: ClosingFindingStatus::Unconfirmed,
                        status_reason: Some(sanitize_untrusted_text(
                            &rej.reason,
                            MAX_FINDING_REASON_BYTES,
                            "invalid reviewer test commit",
                        )),
                        runs: Vec::new(),
                        rejected_non_test_paths: rej.non_test_paths,
                    },
                    None,
                ));
            }
        }
    } else {
        reset_copy_dir_to_commit(&workspace.copy_dir, &review.integrated_commit)?;
    }

    // 3. Execute the counted test up to twice on `target_commit`, resetting `copy_dir` between
    //    run 1 and run 2 so side effects never leak across runs (`R008`, `AC1`, `AC2`, `F006`).
    let run1 = execute_counted_test_once(state_dir, workspace, &parsed_cmd, timeout_secs, config);
    runs.push(ClosingFindingTestRecordedData {
        review_id: review.review_id.clone(),
        finding_id: finding_id.to_owned(),
        prd_id: review.prd_id.clone(),
        phase: ClosingFindingTestPhase::Confirmation,
        run_number: 1,
        commit_sha: target_commit.clone(),
        command: display_cmd.clone(),
        outcome: run1.outcome,
        exit_code: run1.exit_code,
        test_count: run1.test_count,
        output_extract: run1.output_extract.clone(),
        duration_ms: run1.duration_ms,
    });

    let (status, status_reason) = if run1.counted_failure {
        reset_copy_dir_to_commit(&workspace.copy_dir, &target_commit)?;
        let run2 =
            execute_counted_test_once(state_dir, workspace, &parsed_cmd, timeout_secs, config);
        runs.push(ClosingFindingTestRecordedData {
            review_id: review.review_id.clone(),
            finding_id: finding_id.to_owned(),
            prd_id: review.prd_id.clone(),
            phase: ClosingFindingTestPhase::Confirmation,
            run_number: 2,
            commit_sha: target_commit.clone(),
            command: display_cmd.clone(),
            outcome: run2.outcome,
            exit_code: run2.exit_code,
            test_count: run2.test_count,
            output_extract: run2.output_extract.clone(),
            duration_ms: run2.duration_ms,
        });

        if run2.counted_failure {
            (ClosingFindingStatus::Confirmed, None)
        } else if run2.outcome == CheckOutcomeKind::Passed {
            (
                ClosingFindingStatus::Unconfirmed,
                Some("test failed only once (passed on second run)".to_owned()),
            )
        } else {
            (
                ClosingFindingStatus::Unconfirmed,
                Some(sanitize_untrusted_text(
                    &format!("second run did not confirm failure: {}", run2.reason),
                    MAX_FINDING_REASON_BYTES,
                    "second run did not confirm failure",
                )),
            )
        }
    } else {
        (
            ClosingFindingStatus::Unconfirmed,
            Some(sanitize_untrusted_text(
                &run1.reason,
                MAX_FINDING_REASON_BYTES,
                "unconfirmed",
            )),
        )
    };

    // Defer ref retention until after `record_closing_review(Completed)` commits (`R3-F003`).
    let confirmed_commit_oid = if status == ClosingFindingStatus::Confirmed {
        validated_test_commit.clone()
    } else {
        None
    };

    if validated_test_commit.is_some() {
        reset_copy_dir_to_commit(&workspace.copy_dir, &review.integrated_commit)?;
    }

    Ok((
        VerifiedClosingFinding {
            finding_id: finding_id.to_owned(),
            title,
            user_impact,
            test_command: display_cmd,
            requirement_id,
            high_impact: raw.high_impact,
            test_commit_ref: None,
            linked_task_id,
            status,
            status_reason,
            runs,
            rejected_non_test_paths: Vec::new(),
        },
        confirmed_commit_oid,
    ))
}

fn persist_verified_finding(
    store: &Store,
    review: &ClosingReviewView,
    verified: &VerifiedClosingFinding,
    actor: &ActorId,
    now: Timestamp,
) -> Result<(), Refusal> {
    let _ = store.record_closing_finding(
        ClosingFindingRecordedData {
            finding_id: verified.finding_id.clone(),
            review_id: review.review_id.clone(),
            prd_id: review.prd_id.clone(),
            title: verified.title.clone(),
            user_impact: verified.user_impact.clone(),
            test_command: verified.test_command.clone(),
            requirement_id: verified.requirement_id.clone(),
            high_impact: verified.high_impact,
            test_commit_ref: verified.test_commit_ref.clone(),
            status: verified.status,
            status_reason: verified.status_reason.clone(),
            linked_task_id: verified.linked_task_id.clone(),
            disputed_reason: None,
        },
        actor.clone(),
        now,
    )?;

    for run in &verified.runs {
        let run_ts = now
            .checked_add_secs(i64::from(run.run_number.saturating_sub(1)))
            .unwrap_or(now);
        let _ = store.record_closing_finding_test(run.clone(), actor.clone(), run_ts)?;
    }
    Ok(())
}

fn verify_requirement_met(
    state_dir: &Path,
    workspace: &ClosingReviewWorkspace,
    integrated_commit: &str,
    req_id: &str,
    raw_command: Option<&str>,
    timeout_secs: u64,
    config: &ClosingVerificationConfig,
) -> Result<ClosingRequirementResult, Refusal> {
    let Some(cmd_raw) = raw_command.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(ClosingRequirementResult {
            requirement_id: req_id.to_owned(),
            status: ClosingRequirementStatus::NotShown,
            test_command: None,
            reason: Some("marked met without a test command".to_owned()),
        });
    };
    let display_cmd = sanitize_untrusted_text(cmd_raw, MAX_REQUIREMENT_CMD_BYTES, "");
    let parsed = match parse_counted_test_command(cmd_raw) {
        Ok(p) => p,
        Err(reason) => {
            return Ok(ClosingRequirementResult {
                requirement_id: req_id.to_owned(),
                status: ClosingRequirementStatus::NotShown,
                test_command: Some(display_cmd),
                reason: Some(sanitize_untrusted_text(
                    &reason,
                    MAX_FINDING_REASON_BYTES,
                    "unsupported command",
                )),
            });
        }
    };

    // Reset copy_dir cleanly before every requirement check (`F006`).
    reset_copy_dir_to_commit(&workspace.copy_dir, integrated_commit)?;
    let run = execute_counted_test_once(state_dir, workspace, &parsed, timeout_secs, config);
    if run.outcome == CheckOutcomeKind::Passed && run.test_count.is_some_and(|n| n >= 1) {
        Ok(ClosingRequirementResult {
            requirement_id: req_id.to_owned(),
            status: ClosingRequirementStatus::Shown,
            test_command: Some(display_cmd),
            reason: None,
        })
    } else {
        Ok(ClosingRequirementResult {
            requirement_id: req_id.to_owned(),
            status: ClosingRequirementStatus::NotShown,
            test_command: Some(display_cmd),
            reason: Some(sanitize_untrusted_text(
                &run.reason,
                MAX_FINDING_REASON_BYTES,
                "test did not pass",
            )),
        })
    }
}

struct CountedTestRunResult {
    outcome: CheckOutcomeKind,
    exit_code: Option<i32>,
    test_count: Option<u64>,
    output_extract: String,
    duration_ms: u64,
    counted_failure: bool,
    reason: String,
}

fn execute_counted_test_once(
    state_dir: &Path,
    workspace: &ClosingReviewWorkspace,
    parsed: &ParsedCountedTestCommand,
    timeout_secs: u64,
    config: &ClosingVerificationConfig,
) -> CountedTestRunResult {
    let arg_refs: Vec<&str> = parsed.args.iter().map(String::as_str).collect();
    let check_out = match run_closing_review_check_with_env(
        state_dir,
        workspace,
        &parsed.program,
        &arg_refs,
        timeout_secs,
        config.low_priority,
        config.path_override.as_deref(),
    ) {
        Ok(out) => out,
        Err(refusal) => {
            let detail = sanitize_untrusted_text(
                refusal.detail().unwrap_or("spawn failed"),
                240,
                "spawn failed",
            );
            return CountedTestRunResult {
                outcome: CheckOutcomeKind::CouldNotRun,
                exit_code: None,
                test_count: None,
                output_extract: sanitize_multiline_output_extract(&detail),
                duration_ms: 0,
                counted_failure: false,
                reason: format!("test could not start: {detail}"),
            };
        }
    };

    let combined = match (
        check_out.stdout.trim().is_empty(),
        check_out.stderr.trim().is_empty(),
    ) {
        (true, true) => String::new(),
        (false, true) => check_out.stdout.clone(),
        (true, false) => check_out.stderr.clone(),
        (false, false) => format!("{}\n{}", check_out.stdout, check_out.stderr),
    };
    let plain_combined = strip_ansi_escapes(&combined);
    let extract = sanitize_multiline_output_extract(&plain_combined);
    let lower_stderr = strip_ansi_escapes(&check_out.stderr).to_ascii_lowercase();

    if check_out.timed_out {
        return CountedTestRunResult {
            outcome: CheckOutcomeKind::TimedOut,
            exit_code: check_out.exit_code,
            test_count: None,
            output_extract: extract,
            duration_ms: check_out.duration_ms,
            counted_failure: false,
            reason: format!("test timed out after {timeout_secs}s"),
        };
    }

    let total_count = parse_runner_test_count(parsed.runner, &plain_combined);
    let failed_count = parse_runner_failed_test_count(parsed.runner, &plain_combined);

    if check_out.exit_code == Some(0) {
        if total_count.is_some_and(|n| n >= 1) {
            return CountedTestRunResult {
                outcome: CheckOutcomeKind::Passed,
                exit_code: Some(0),
                test_count: total_count,
                output_extract: extract,
                duration_ms: check_out.duration_ms,
                counted_failure: false,
                reason: "test passed on reviewed commit".to_owned(),
            };
        }
        return CountedTestRunResult {
            outcome: CheckOutcomeKind::NoTestsRan,
            exit_code: Some(0),
            test_count: Some(0),
            output_extract: extract,
            duration_ms: check_out.duration_ms,
            counted_failure: false,
            reason: "test matched no tests".to_owned(),
        };
    }

    if matches!(check_out.exit_code, Some(126 | 127 | 9009))
        || lower_stderr.contains("command not found")
        || lower_stderr.contains("no such subcommand")
        || lower_stderr.contains("not recognized as an internal or external command")
    {
        return CountedTestRunResult {
            outcome: CheckOutcomeKind::CouldNotRun,
            exit_code: check_out.exit_code,
            test_count: None,
            output_extract: extract,
            duration_ms: check_out.duration_ms,
            counted_failure: false,
            reason: format!("test could not start (exit {:?})", check_out.exit_code),
        };
    }

    if (parsed.runner == TestRunnerKind::Pytest && check_out.exit_code == Some(5))
        || (total_count == Some(0) && failed_count.unwrap_or(0) == 0)
    {
        return CountedTestRunResult {
            outcome: CheckOutcomeKind::NoTestsRan,
            exit_code: check_out.exit_code,
            test_count: Some(0),
            output_extract: extract,
            duration_ms: check_out.duration_ms,
            counted_failure: false,
            reason: "test matched no tests".to_owned(),
        };
    }

    if let Some(failed) = failed_count
        && failed >= 1
    {
        return CountedTestRunResult {
            outcome: CheckOutcomeKind::CheckFailed,
            exit_code: check_out.exit_code,
            test_count: total_count.or(Some(failed)),
            output_extract: extract,
            duration_ms: check_out.duration_ms,
            counted_failure: true,
            reason: format!("{failed} test(s) failed"),
        };
    }

    CountedTestRunResult {
        outcome: CheckOutcomeKind::CheckFailed,
        exit_code: check_out.exit_code,
        test_count: Some(0),
        output_extract: extract,
        duration_ms: check_out.duration_ms,
        counted_failure: false,
        reason: "test failed to compile or exited without a counted failing test".to_owned(),
    }
}

struct TestCommitRejection {
    reason: String,
    non_test_paths: Vec<String>,
}

fn validate_and_checkout_test_commit(
    copy_dir: &Path,
    review: &ClosingReviewView,
    raw_commit: &str,
) -> Result<String, TestCommitRejection> {
    if !is_full_hex_oid(raw_commit) {
        return Err(TestCommitRejection {
            reason: format!(
                "reviewer test_commit `{}` is not a full 40- or 64-char hex OID",
                sanitize_untrusted_text(raw_commit, 64, "invalid")
            ),
            non_test_paths: Vec::new(),
        });
    }
    if raw_commit == review.integrated_commit {
        return Err(TestCommitRejection {
            reason: "reviewer test_commit is identical to integrated_commit".to_owned(),
            non_test_paths: Vec::new(),
        });
    }
    if !is_git_ancestor(copy_dir, &review.integrated_commit, raw_commit) {
        return Err(TestCommitRejection {
            reason: format!(
                "reviewer test_commit {raw_commit} is not a descendant of integrated_commit {}",
                review.integrated_commit
            ),
            non_test_paths: Vec::new(),
        });
    }

    let diff_out = git_command(copy_dir)
        .args([
            "-c",
            "core.quotePath=false",
            "diff",
            "--name-only",
            "--no-renames",
            &review.integrated_commit,
            raw_commit,
        ])
        .output()
        .map_err(|err| TestCommitRejection {
            reason: format!("inspect reviewer test_commit paths failed: {err}"),
            non_test_paths: Vec::new(),
        })?;
    if !diff_out.status.success() {
        return Err(TestCommitRejection {
            reason: format!(
                "git diff for reviewer test_commit failed: {}",
                sanitize_notice_fallback_field(&String::from_utf8_lossy(&diff_out.stderr), 160)
            ),
            non_test_paths: Vec::new(),
        });
    }

    let touched_paths: Vec<String> = String::from_utf8_lossy(&diff_out.stdout)
        .lines()
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    if touched_paths.is_empty() {
        return Err(TestCommitRejection {
            reason: "reviewer test_commit touches no files".to_owned(),
            non_test_paths: Vec::new(),
        });
    }

    let non_test_paths: Vec<String> = touched_paths
        .into_iter()
        .filter(|path| !is_test_or_harness_path(path))
        .collect();
    if !non_test_paths.is_empty() {
        return Err(TestCommitRejection {
            reason: format!(
                "reviewer test_commit touched non-test file(s): {}",
                non_test_paths.join(", ")
            ),
            non_test_paths,
        });
    }

    reset_copy_dir_to_commit(copy_dir, raw_commit).map_err(|refusal| TestCommitRejection {
        reason: refusal
            .detail()
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| "checkout reviewer test_commit failed".to_owned()),
        non_test_paths: Vec::new(),
    })?;

    Ok(raw_commit.to_owned())
}

fn retain_confirmed_test_commit(
    repo_dir: &Path,
    copy_dir: &Path,
    review: &ClosingReviewView,
    finding_id: &str,
    commit_oid: &str,
) -> Result<String, Refusal> {
    let ref_name = format!("refs/anvil/closing/{}/{}", review.review_id, finding_id);
    let refspec = format!("{commit_oid}:{ref_name}");
    let fetch_out = git_command(repo_dir)
        .env("GIT_CONFIG_COUNT", "1")
        .env("GIT_CONFIG_KEY_0", "uploadpack.allowAnySHA1InWant")
        .env("GIT_CONFIG_VALUE_0", "true")
        .arg("fetch")
        .arg("--force")
        .arg("--no-tags")
        .arg("--")
        .arg(copy_dir)
        .arg(&refspec)
        .output()
        .map_err(|err| {
            Refusal::new(RefusalKind::IoError).with_detail(format!(
                "retain reviewer test_commit under {ref_name} failed: {err}"
            ))
        })?;
    if !fetch_out.status.success() {
        return Err(
            Refusal::new(RefusalKind::GitCommandFailed).with_detail(format!(
                "retain reviewer test_commit under {ref_name} failed: {}",
                sanitize_notice_fallback_field(&String::from_utf8_lossy(&fetch_out.stderr), 160)
            )),
        );
    }
    Ok(ref_name)
}

fn reset_copy_dir_to_commit(copy_dir: &Path, commit_oid: &str) -> Result<(), Refusal> {
    let checkout = git_command(copy_dir)
        .args(["checkout", "--force", "--detach", commit_oid])
        .output()
        .map_err(|err| {
            Refusal::new(RefusalKind::IoError).with_detail(format!(
                "git checkout {commit_oid} in copy_dir failed: {err}"
            ))
        })?;
    if !checkout.status.success() {
        return Err(
            Refusal::new(RefusalKind::GitCommandFailed).with_detail(format!(
                "git checkout {commit_oid} in copy_dir failed: {}",
                sanitize_notice_fallback_field(&String::from_utf8_lossy(&checkout.stderr), 160)
            )),
        );
    }
    let clean = git_command(copy_dir)
        .args(["clean", "-fd"])
        .output()
        .map_err(|err| {
            Refusal::new(RefusalKind::IoError)
                .with_detail(format!("git clean in copy_dir failed: {err}"))
        })?;
    if !clean.status.success() {
        return Err(
            Refusal::new(RefusalKind::GitCommandFailed).with_detail(format!(
                "git clean in copy_dir failed: {}",
                sanitize_notice_fallback_field(&String::from_utf8_lossy(&clean.stderr), 160)
            )),
        );
    }
    Ok(())
}

fn validate_report_header(report: &RawClosingReport, review: &ClosingReviewView) -> Option<String> {
    if let Some(ref prd) = report.prd_id
        && prd.trim() != review.prd_id.as_str()
    {
        return Some(format!(
            "report prd_id `{}` does not match review prd_id `{}`",
            sanitize_untrusted_text(prd, 64, ""),
            review.prd_id
        ));
    }
    if let Some(ref rid) = report.review_id
        && rid.trim() != review.review_id
    {
        return Some(format!(
            "report review_id `{}` does not match `{}`",
            sanitize_untrusted_text(rid, 64, ""),
            review.review_id
        ));
    }
    if let Some(ref commit) = report.integrated_commit
        && commit.trim() != review.integrated_commit
    {
        return Some(format!(
            "report integrated_commit `{}` does not match `{}`",
            sanitize_untrusted_text(commit, 64, ""),
            review.integrated_commit
        ));
    }
    None
}

fn record_rejected_report(
    store: &Store,
    review: &ClosingReviewView,
    omitted_requirements: Vec<String>,
    reason: &str,
    actor: &ActorId,
    now: Timestamp,
) -> Result<ClosingReportVerification, Refusal> {
    let safe_reason = sanitize_notice_fallback_field(reason, 220);
    let recorded = store.record_closing_review(
        ClosingReviewRecordedData {
            review_id: review.review_id.clone(),
            prd_id: review.prd_id.clone(),
            approved_revision: review.approved_revision,
            result_key: review.result_key.clone(),
            task_commits: review.task_commits.clone(),
            integrated_commit: review.integrated_commit.clone(),
            status: ClosingReviewStatus::NotReviewed,
            manual: review.manual,
            reason: Some(safe_reason.clone()),
            requirement_results: Vec::new(),
        },
        actor.clone(),
        now,
    )?;
    if recorded.is_some() {
        crate::record_notice_or_warn(
            store.state_dir(),
            NoticeInput {
                kind: NoticeKind::OneTimeEvent,
                code: NOTICE_CLOSING_REVIEW_FAILED.to_owned(),
                loss: format!(
                    "Closing review {} for {} rejected: {}",
                    review.review_id, review.prd_id, safe_reason
                ),
                next_command: format!("anvil-rs prd show --id {}", review.prd_id),
                source: "closing:verifier".to_owned(),
                audience: None,
            },
            now,
        );
    }

    Ok(ClosingReportVerification {
        review_id: review.review_id.clone(),
        prd_id: review.prd_id.clone(),
        accepted: false,
        review_status: ClosingReviewStatus::NotReviewed,
        rejection_reason: Some(safe_reason),
        omitted_requirements,
        requirement_results: Vec::new(),
        findings: Vec::new(),
        confirmed_count: 0,
        unconfirmed_count: 0,
        shown_requirements_count: 0,
        not_shown_requirements_count: 0,
        reported_not_met_count: 0,
        broken_requirements_count: 0,
    })
}

fn tokenize_shell_free(input: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = input.chars().peekable();

    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                current.push(c);
            }
            continue;
        }
        if in_double {
            match c {
                '"' => in_double = false,
                '\\' => {
                    if let Some(next) = chars.next() {
                        current.push(next);
                    } else {
                        return Err("unterminated escape sequence in test command".to_owned());
                    }
                }
                '`' => {
                    return Err(
                        "shell command substitution is forbidden in test command".to_owned()
                    );
                }
                '$' if matches!(chars.peek(), Some('(' | '{')) => {
                    return Err("shell expansion is forbidden in test command".to_owned());
                }
                _ => current.push(c),
            }
            continue;
        }

        match c {
            '\'' => in_single = true,
            '"' => in_double = true,
            ';' | '|' | '&' | '>' | '<' | '`' => {
                return Err(format!(
                    "shell operator `{c}` is forbidden in closing review test command"
                ));
            }
            '$' if matches!(chars.peek(), Some('(' | '{')) => {
                return Err(
                    "shell expansion is forbidden in closing review test command".to_owned(),
                );
            }
            ch if ch.is_whitespace() => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            _ => current.push(c),
        }
    }

    if in_single || in_double {
        return Err("unterminated quote in test command".to_owned());
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    Ok(tokens)
}

fn find_forbidden_flag<'a>(
    args: &'a [String],
    forbidden_long: &[&str],
    forbidden_short_chars: &[char],
    allow_bundled_short: bool,
) -> Option<&'a str> {
    for arg in args {
        for &flag in forbidden_long {
            if arg == flag
                || arg
                    .strip_prefix(flag)
                    .is_some_and(|rest| rest.starts_with('='))
            {
                return Some(arg.as_str());
            }
        }
        if let Some(rest) = arg.strip_prefix('-')
            && !rest.starts_with('-')
            && !rest.is_empty()
        {
            if let Some(first) = rest.chars().next()
                && forbidden_short_chars.contains(&first)
            {
                return Some(arg.as_str());
            }
            if allow_bundled_short
                && rest
                    .chars()
                    .take_while(char::is_ascii_alphabetic)
                    .any(|c| forbidden_short_chars.contains(&c))
            {
                return Some(arg.as_str());
            }
        }
    }
    None
}

fn is_external_or_parent_path(value: &str) -> bool {
    if value.starts_with('/') || value.starts_with('\\') {
        return true;
    }
    let bytes = value.as_bytes();
    if bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && bytes.get(2) != Some(&b':')
    {
        return true;
    }
    value.split(['/', '\\']).any(|seg| seg == "..")
}

fn find_external_path_arg(args: &[String]) -> Option<&str> {
    for arg in args {
        let candidate = if let Some((_, rhs)) = arg.split_once('=') {
            rhs
        } else if arg.starts_with('-') {
            continue;
        } else {
            arg.as_str()
        };
        if is_external_or_parent_path(candidate) {
            return Some(arg.as_str());
        }
    }
    None
}

fn classify_allowlisted_runner(program: &str, args: &[String]) -> Result<TestRunnerKind, String> {
    const CARGO_FORBIDDEN: &[&str] = &[
        "--no-run",
        "--list",
        "--config",
        "--target-dir",
        "--manifest-path",
        "--config-file",
        "--archive-file",
        "--binaries-metadata",
        "--user-config-file",
        "--tool-config-file",
        "--workspace-remap",
    ];
    const CARGO_SHORT_FORBIDDEN: &[char] = &['Z'];
    const PYTEST_FORBIDDEN: &[&str] = &[
        "--collect-only",
        "--co",
        "--override-ini",
        "--rootdir",
        "--confcutdir",
        "--basetemp",
    ];
    const PYTEST_SHORT_FORBIDDEN: &[char] = &['c', 'o'];
    const VITEST_FORBIDDEN: &[&str] = &["list", "--list", "--config", "--root", "--dir"];
    const VITEST_SHORT_FORBIDDEN: &[char] = &['c', 'r'];
    const GO_FORBIDDEN: &[&str] = &[
        "-exec",
        "--exec",
        "-toolexec",
        "--toolexec",
        "-C",
        "--C",
        "-c",
        "--c",
        "-list",
        "--list",
        "-o",
        "--o",
        "-modfile",
        "--modfile",
        "-overlay",
        "--overlay",
    ];
    const GO_SHORT_FORBIDDEN: &[char] = &[];

    if let Some(ext) = find_external_path_arg(args) {
        return Err(format!(
            "disallowed external or parent-traversal path argument `{}`",
            sanitize_untrusted_text(ext, 64, "path")
        ));
    }

    let prog_lower = program.to_ascii_lowercase();
    match prog_lower.as_str() {
        "cargo" => match args.first().map(String::as_str) {
            Some("test") => {
                if let Some(bad) =
                    find_forbidden_flag(&args[1..], CARGO_FORBIDDEN, CARGO_SHORT_FORBIDDEN, false)
                {
                    return Err(format!("disallowed cargo test flag `{bad}`"));
                }
                Ok(TestRunnerKind::CargoTest)
            }
            Some("nextest") => match args.get(1).map(String::as_str) {
                Some("run") => {
                    if let Some(bad) = find_forbidden_flag(
                        &args[2..],
                        CARGO_FORBIDDEN,
                        CARGO_SHORT_FORBIDDEN,
                        false,
                    ) {
                        return Err(format!("disallowed cargo nextest flag `{bad}`"));
                    }
                    Ok(TestRunnerKind::CargoNextest)
                }
                _ => Err("cargo nextest must use the `run` subcommand".to_owned()),
            },
            _ => Err(
                "only `cargo test` and `cargo nextest run` are supported counted cargo test commands"
                    .to_owned(),
            ),
        },
        "pytest" | "py.test" => {
            if let Some(bad) =
                find_forbidden_flag(args, PYTEST_FORBIDDEN, PYTEST_SHORT_FORBIDDEN, true)
            {
                return Err(format!("disallowed pytest flag `{bad}`"));
            }
            Ok(TestRunnerKind::Pytest)
        }
        "python" | "python3" => {
            if args.first().map(String::as_str) == Some("-m")
                && matches!(args.get(1).map(String::as_str), Some("pytest" | "py.test"))
            {
                if let Some(bad) =
                    find_forbidden_flag(&args[2..], PYTEST_FORBIDDEN, PYTEST_SHORT_FORBIDDEN, true)
                {
                    return Err(format!("disallowed pytest flag `{bad}`"));
                }
                Ok(TestRunnerKind::Pytest)
            } else {
                Err(format!(
                    "unsupported program `{program}` (only `python -m pytest` is a supported counted test runner)"
                ))
            }
        }
        "vitest" => {
            if let Some(bad) =
                find_forbidden_flag(args, VITEST_FORBIDDEN, VITEST_SHORT_FORBIDDEN, true)
            {
                return Err(format!("disallowed vitest flag `{bad}`"));
            }
            Ok(TestRunnerKind::Vitest)
        }
        "npx" => {
            if matches!(
                args.first().map(String::as_str),
                Some("--no-install" | "--no")
            ) && args.get(1).map(String::as_str) == Some("vitest")
            {
                if let Some(bad) = find_forbidden_flag(
                    &args[2..],
                    VITEST_FORBIDDEN,
                    VITEST_SHORT_FORBIDDEN,
                    true,
                ) {
                    return Err(format!("disallowed vitest flag `{bad}`"));
                }
                Ok(TestRunnerKind::Vitest)
            } else {
                Err("npx must specify `--no-install vitest` (or `--no vitest`) to prevent package downloads".to_owned())
            }
        }
        "pnpm" => {
            if args.first().map(String::as_str) == Some("vitest") {
                if let Some(bad) = find_forbidden_flag(
                    &args[1..],
                    VITEST_FORBIDDEN,
                    VITEST_SHORT_FORBIDDEN,
                    true,
                ) {
                    return Err(format!("disallowed vitest flag `{bad}`"));
                }
                Ok(TestRunnerKind::Vitest)
            } else {
                Err("unsupported program `pnpm` (only `pnpm vitest` is a supported counted test runner)".to_owned())
            }
        }
        "go" => {
            if args.first().map(String::as_str) == Some("test") {
                if let Some(bad) =
                    find_forbidden_flag(&args[1..], GO_FORBIDDEN, GO_SHORT_FORBIDDEN, false)
                {
                    return Err(format!("disallowed go test flag `{bad}`"));
                }
                Ok(TestRunnerKind::GoTest)
            } else {
                Err("only `go test` is a supported counted Go test command".to_owned())
            }
        }
        _ => Err(format!(
            "unsupported test program `{}` (only cargo test, cargo nextest run, pytest, vitest, and go test are allowed)",
            sanitize_untrusted_text(program, 64, "program")
        )),
    }
}

/// Strip ANSI CSI/OSC escape sequences, non-whitespace control characters, and Unicode bidi
/// controls from runner output before redacting and bounding to `MAX_EXTRACT_BYTES` (`F001`).
fn sanitize_multiline_output_extract(raw: &str) -> String {
    let stripped = strip_ansi_escapes(raw);
    let cleaned: String = stripped
        .chars()
        .filter(|&c| !is_bidi_control(c) && (!c.is_control() || matches!(c, '\n' | '\r' | '\t')))
        .collect();
    bound_extract(&cleaned)
}

fn strip_ansi_escapes(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\x1b' {
            out.push(c);
            continue;
        }
        match chars.peek().copied() {
            // CSI sequence: ESC [ ... <0x40..=0x7E>
            Some('[') => {
                let _ = chars.next();
                for next in chars.by_ref() {
                    if ('@'..='~').contains(&next) {
                        break;
                    }
                }
            }
            // OSC sequence: ESC ] ... (BEL | ESC \)
            Some(']') => {
                let _ = chars.next();
                while let Some(next) = chars.next() {
                    if next == '\x07' {
                        break;
                    }
                    if next == '\x1b' && chars.peek() == Some(&'\\') {
                        let _ = chars.next();
                        break;
                    }
                }
            }
            // Two-byte escape sequence (e.g. ESC ( B)
            Some(_) => {
                let _ = chars.next();
            }
            None => {}
        }
    }
    out
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

/// Sanitize and redact an untrusted closing-report text field IN PLACE without refusing the report,
/// enforcing a strict UTF-8 byte ceiling matching `Store::record_closing_finding` (`R007`, `F002`).
fn sanitize_untrusted_text(raw: &str, max_bytes: usize, fallback: &str) -> String {
    let redacted = redact_text(raw);
    let collapsed: String = redacted
        .chars()
        .map(|c| {
            if c == '\n' || c == '\r' || c == '\t' {
                ' '
            } else {
                c
            }
        })
        .filter(|&c| !c.is_control() && !is_bidi_control(c))
        .collect();
    let trimmed = collapsed.trim();
    let safe = if trimmed.is_empty() {
        fallback.to_owned()
    } else if contains_disallowed_secret_input(trimmed) {
        anvil_core::REDACTED.to_owned()
    } else {
        trimmed.to_owned()
    };
    let mut bounded = truncate_utf8_bytes(&safe, max_bytes);
    // Re-check after truncation in case slicing split a `[REDACTED]` or `${ENV_VAR}` sentinel (`R2-F002`).
    while contains_disallowed_secret_input(&bounded) {
        if let Some(idx) = bounded.rfind(char::is_whitespace) {
            bounded.truncate(idx);
            let trimmed_end = bounded.trim_end().len();
            bounded.truncate(trimmed_end);
        } else {
            bounded = truncate_utf8_bytes(anvil_core::REDACTED, max_bytes);
            break;
        }
    }
    if bounded.trim().is_empty() {
        truncate_utf8_bytes(fallback, max_bytes)
    } else {
        bounded
    }
}

// ---------------------------------------------------------------------------
// T104: Route confirmed findings into corrective tasks, verified links, or owner inbox
// ---------------------------------------------------------------------------

/// Routing action taken for one closing-review finding (`R009`-`R011`, `T104`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClosingFindingRouteAction {
    /// Confirmed finding broke a PRD requirement -> created a high-priority corrective small task
    /// with the finding's test plus all checks of tasks in the carrying feature (`R009`).
    CreatedRequirementTask {
        task_id: TaskId,
        priority: TaskPriority,
        checks: Vec<String>,
    },
    /// Confirmed low-impact out-of-plan finding linked to an open covering task (`R010`).
    LinkedExistingOpenTask { task_id: TaskId },
    /// Confirmed low-impact out-of-plan finding -> created a low-priority corrective small task
    /// without waiting for owner approval (`R010`, `D006`).
    CreatedOutOfPlanTask {
        task_id: TaskId,
        priority: TaskPriority,
        checks: Vec<String>,
    },
    /// Confirmed high-impact out-of-plan finding queued in the owner inbox (`R011`).
    QueuedForOwnerInbox,
    /// Finding was already routed/linked/queued/resolved on an earlier run (idempotent restart).
    ReusedExisting {
        status: ClosingFindingStatus,
        linked_task_id: Option<TaskId>,
    },
    /// Finding was unconfirmed and creates no work (`R008`).
    SkippedUnconfirmed,
}

/// Per-finding routing outcome (`T104`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosingFindingRouteResult {
    pub finding_id: String,
    pub action: ClosingFindingRouteAction,
}

/// Summary of routing all findings for one closing review (`T104`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosingRoutingSummary {
    pub review_id: String,
    pub prd_id: PrdId,
    pub results: Vec<ClosingFindingRouteResult>,
    pub created_tasks: Vec<TaskId>,
    pub linked_existing_tasks: Vec<TaskId>,
    pub awaiting_owner_count: usize,
    pub reused_existing_count: usize,
}

/// Classification of one owner-inbox entry (`R011`, `T104`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClosingOwnerInboxKind {
    /// Confirmed high-impact finding outside the PRD's plan (`R011`).
    HighImpactOutOfPlan,
    /// Confirmed finding whose corrective small task was blocked by an agent with a reason (`R011`).
    DisputedByAgent {
        task_id: TaskId,
        disputed_reason: String,
    },
}

/// Single deduplicated owner-inbox entry for a closing finding awaiting an owner decision (`R011`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosingOwnerInboxEntry {
    pub review_id: String,
    pub finding_id: String,
    pub prd_id: PrdId,
    pub title: String,
    pub user_impact: String,
    pub test_command: String,
    pub test_commit_ref: Option<String>,
    pub kind: ClosingOwnerInboxKind,
}

/// Return `true` iff `candidate` is an open task whose title, description, or acceptance criteria
/// genuinely cover `finding` (`R010`, `T104`).
///
/// A shared file in `candidate.conflict_files` alone is NEVER sufficient to link a finding.
#[must_use]
pub fn open_task_covers_finding(finding: &ClosingFindingView, candidate: &TaskView) -> bool {
    let is_open = matches!(
        candidate.status,
        TaskStatus::Drafted
            | TaskStatus::Reviewed
            | TaskStatus::Ready
            | TaskStatus::Claimed
            | TaskStatus::InProgress
            | TaskStatus::NeedsReview
    );
    if !is_open {
        return false;
    }

    let finding_marker = closing_finding_marker(&finding.review_id, &finding.finding_id);
    if candidate.description.lines().next() == Some(finding_marker.as_str()) {
        return false;
    }

    let finding_tokens =
        extract_coverage_tokens(&format!("{} {}", finding.title, finding.user_impact));
    if finding_tokens.len() < 2 {
        return false;
    }

    let mut task_text = format!("{} {}", candidate.title, candidate.description);
    for ac in &candidate.acceptance_criteria {
        task_text.push(' ');
        task_text.push_str(ac);
    }
    let task_tokens = extract_coverage_tokens(&task_text);
    let shared = finding_tokens.intersection(&task_tokens).count();
    shared >= 2
}

fn extract_coverage_tokens(text: &str) -> BTreeSet<String> {
    const STOPWORDS: &[&str] = &[
        "about", "after", "again", "before", "being", "between", "check", "checks", "code",
        "could", "does", "error", "errors", "fail", "failed", "fails", "file", "files", "finding",
        "from", "have", "into", "issue", "more", "must", "need", "needs", "none", "only", "other",
        "path", "paths", "plan", "report", "review", "should", "small", "some", "still", "task",
        "tasks", "test", "tests", "that", "their", "them", "then", "there", "these", "this",
        "under", "user", "users", "when", "where", "which", "while", "with", "without", "work",
    ];
    let mut out = BTreeSet::new();
    for raw in text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
        let lower = raw.to_ascii_lowercase();
        if lower.len() < 4 || lower.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if STOPWORDS.contains(&lower.as_str()) {
            continue;
        }
        out.insert(lower);
    }
    out
}

/// Route all confirmed findings of `review_id` under `R009`-`R011` (`T104`).
///
/// Idempotent across runner restarts and duplicate calls: if a finding is already linked,
/// awaiting owner, resolved, or left by owner — or if a corrective task carrying its
/// `Closing finding: <review_id> / <finding_id>` marker already exists — reuses the existing
/// task/state and creates zero duplicates.
pub fn route_confirmed_findings(
    store: &Store,
    review_id: &str,
    actor: &ActorId,
    now: Timestamp,
) -> Result<ClosingRoutingSummary, Refusal> {
    crate::require_not_closing_process("closing:route_findings")?;

    let review = store
        .list_closing_reviews(None)?
        .into_iter()
        .find(|r| r.review_id == review_id)
        .ok_or_else(|| {
            Refusal::new(RefusalKind::NotFound)
                .with_detail(format!("closing review {review_id} was not found"))
        })?;
    if review.status != ClosingReviewStatus::Completed {
        return Err(Refusal::new(RefusalKind::InvalidInput).with_detail(format!(
            "closing review {review_id} must be Completed before routing (status: {:?})",
            review.status
        )));
    }

    let ro = ReadOnlyStore::open_consistent_read(store.state_dir())?;
    let approved_prd = ro.load_approved_prd(&review.prd_id)?;
    if approved_prd.revision != review.approved_revision {
        return Err(
            Refusal::new(RefusalKind::StaleRevision).with_detail(format!(
                "approved PRD {} moved to revision {} (expected {})",
                review.prd_id, approved_prd.revision, review.approved_revision
            )),
        );
    }
    let parsed_prd = parse_prd(&approved_prd.markdown).map_err(|err| {
        Refusal::new(RefusalKind::CoreError)
            .with_detail(format!("parse approved PRD {}: {err}", review.prd_id))
    })?;

    let all_tasks = store.list_tasks()?;
    let findings = store.list_closing_findings(Some(review_id))?;

    let mut results = Vec::with_capacity(findings.len());
    let mut created_tasks = Vec::new();
    let mut linked_existing_tasks = Vec::new();
    let mut awaiting_owner_count = 0usize;
    let mut reused_existing_count = 0usize;

    for finding in findings {
        match finding.status {
            ClosingFindingStatus::Unconfirmed => {
                results.push(ClosingFindingRouteResult {
                    finding_id: finding.finding_id,
                    action: ClosingFindingRouteAction::SkippedUnconfirmed,
                });
                continue;
            }
            ClosingFindingStatus::Linked
            | ClosingFindingStatus::AwaitingOwner
            | ClosingFindingStatus::Resolved
            | ClosingFindingStatus::LeftByOwner => {
                if finding.status == ClosingFindingStatus::AwaitingOwner {
                    awaiting_owner_count += 1;
                }
                reused_existing_count += 1;
                results.push(ClosingFindingRouteResult {
                    finding_id: finding.finding_id,
                    action: ClosingFindingRouteAction::ReusedExisting {
                        status: finding.status,
                        linked_task_id: finding.linked_task_id,
                    },
                });
                continue;
            }
            ClosingFindingStatus::Confirmed => {}
        }

        // Crash-recovery deduplication: if a corrective task for this `(review_id, finding_id)`
        // was already created before a crash, link to it instead of creating a duplicate (`AC4`, `F11`).
        let marker = closing_finding_marker(&review.review_id, &finding.finding_id);
        if let Some(existing) = all_tasks.iter().find(|t| {
            t.closing_review
                && t.prd_id == review.prd_id
                && t.description.lines().next() == Some(marker.as_str())
        }) {
            let existing_id = existing.task_id.clone();
            record_finding_status_update(
                store,
                &finding,
                ClosingFindingStatus::Linked,
                None,
                Some(existing_id.clone()),
                finding.disputed_reason.clone(),
                actor,
                now,
            )?;
            reused_existing_count += 1;
            results.push(ClosingFindingRouteResult {
                finding_id: finding.finding_id,
                action: ClosingFindingRouteAction::ReusedExisting {
                    status: ClosingFindingStatus::Linked,
                    linked_task_id: Some(existing_id),
                },
            });
            continue;
        }

        // R009: Confirmed finding breaking a PRD requirement -> high-priority small task with
        // reviewer's test + feature checks, even if reviewer supplied a linked_task_id.
        if let Some(ref req_id) = finding.requirement_id {
            let checks = collect_requirement_feature_checks(
                &finding.test_command,
                &parsed_prd,
                &all_tasks,
                &review.prd_id,
                req_id,
            );
            let description = closing_review_repair_description(
                &review.review_id,
                &finding.finding_id,
                &finding.user_impact,
                finding.test_commit_ref.as_deref(),
            );
            let added = add_closing_task(
                store,
                ClosingTaskRequest {
                    prd_id: review.prd_id.clone(),
                    title: finding.title.clone(),
                    description,
                    priority: TaskPriority::High,
                    checks: checks.clone(),
                    files: Vec::new(),
                    actor: actor.clone(),
                    now,
                },
            )?;
            record_finding_status_update(
                store,
                &finding,
                ClosingFindingStatus::Linked,
                None,
                Some(added.task_id.clone()),
                None,
                actor,
                now,
            )?;
            created_tasks.push(added.task_id.clone());
            results.push(ClosingFindingRouteResult {
                finding_id: finding.finding_id,
                action: ClosingFindingRouteAction::CreatedRequirementTask {
                    task_id: added.task_id,
                    priority: TaskPriority::High,
                    checks,
                },
            });
            continue;
        }

        // R011: High-impact out-of-plan finding waits in the owner inbox; create NO task yet.
        if finding.high_impact {
            record_finding_status_update(
                store,
                &finding,
                ClosingFindingStatus::AwaitingOwner,
                Some("high-impact finding outside PRD plan awaiting owner decision".to_owned()),
                None,
                None,
                actor,
                now,
            )?;
            awaiting_owner_count += 1;
            results.push(ClosingFindingRouteResult {
                finding_id: finding.finding_id,
                action: ClosingFindingRouteAction::QueuedForOwnerInbox,
            });
            continue;
        }

        // R010: Low-impact out-of-plan finding links to a covering open task if supplied & valid,
        // otherwise creates a low-priority small task automatically without owner approval (`D006`).
        if let Some(ref candidate_id) = finding.linked_task_id
            && let Some(candidate) = all_tasks.iter().find(|t| t.task_id == *candidate_id)
            && open_task_covers_finding(&finding, candidate)
        {
            let linked_id = candidate.task_id.clone();
            record_finding_status_update(
                store,
                &finding,
                ClosingFindingStatus::Linked,
                Some(format!("linked to covering open task {linked_id}")),
                Some(linked_id.clone()),
                None,
                actor,
                now,
            )?;
            linked_existing_tasks.push(linked_id.clone());
            results.push(ClosingFindingRouteResult {
                finding_id: finding.finding_id,
                action: ClosingFindingRouteAction::LinkedExistingOpenTask { task_id: linked_id },
            });
            continue;
        }

        let checks = vec![finding.test_command.clone()];
        let description = closing_review_repair_description(
            &review.review_id,
            &finding.finding_id,
            &finding.user_impact,
            finding.test_commit_ref.as_deref(),
        );
        let added = add_closing_task(
            store,
            ClosingTaskRequest {
                prd_id: review.prd_id.clone(),
                title: finding.title.clone(),
                description,
                priority: TaskPriority::Low,
                checks: checks.clone(),
                files: Vec::new(),
                actor: actor.clone(),
                now,
            },
        )?;
        record_finding_status_update(
            store,
            &finding,
            ClosingFindingStatus::Linked,
            None,
            Some(added.task_id.clone()),
            None,
            actor,
            now,
        )?;
        created_tasks.push(added.task_id.clone());
        results.push(ClosingFindingRouteResult {
            finding_id: finding.finding_id,
            action: ClosingFindingRouteAction::CreatedOutOfPlanTask {
                task_id: added.task_id,
                priority: TaskPriority::Low,
                checks,
            },
        });
    }

    Ok(ClosingRoutingSummary {
        review_id: review.review_id,
        prd_id: review.prd_id,
        results,
        created_tasks,
        linked_existing_tasks,
        awaiting_owner_count,
        reused_existing_count,
    })
}

/// Record an agent dispute when a corrective or linked task is blocked with a reason (`R011`, `T104`).
///
/// Moves EVERY finding linked to `task_id` (excluding high-impact unlinked inbox items) into
/// `ClosingFindingStatus::AwaitingOwner` with `disputed_reason` so the owner inbox displays one
/// entry per disputed finding (`F04`, `F05`).
pub fn dispute_closing_finding_on_task_block(
    store: &Store,
    task_id: &TaskId,
    reason: &str,
    actor: &ActorId,
    now: Timestamp,
) -> Result<Vec<String>, Refusal> {
    crate::require_not_closing_process("closing:dispute_finding")?;
    let trimmed = reason.trim();
    if trimmed.is_empty() {
        return Err(
            Refusal::new(RefusalKind::InvalidInput).with_detail("dispute block reason is required")
        );
    }
    let safe_reason = sanitize_untrusted_text(trimmed, MAX_FINDING_REASON_BYTES, "disputed");

    let active_reviews = active_closing_review_ids(store)?;
    let findings = store.list_closing_findings(None)?;
    let mut disputed_ids = Vec::new();
    for finding in findings {
        if !active_reviews.contains(&finding.review_id)
            || finding.linked_task_id.as_ref() != Some(task_id)
        {
            continue;
        }
        let is_disputable = finding.status == ClosingFindingStatus::Linked
            || (finding.status == ClosingFindingStatus::AwaitingOwner
                && finding.disputed_reason.is_some());
        if !is_disputable {
            continue;
        }
        record_finding_status_update(
            store,
            &finding,
            ClosingFindingStatus::AwaitingOwner,
            Some(format!("disputed by agent blocking {task_id}")),
            finding.linked_task_id.clone(),
            Some(safe_reason.clone()),
            actor,
            now,
        )?;
        disputed_ids.push(finding.finding_id);
    }
    Ok(disputed_ids)
}

fn active_closing_review_ids(store: &Store) -> Result<BTreeSet<String>, Refusal> {
    Ok(store
        .list_closing_reviews(None)?
        .into_iter()
        .filter(|r| r.status != ClosingReviewStatus::Superseded)
        .map(|r| r.review_id)
        .collect())
}

/// List all owner-inbox entries for active (non-superseded) closing findings awaiting an owner
/// decision (`R011`, `T104`, `F06`, `F10`).
pub fn list_owner_closing_inbox(store: &Store) -> Result<Vec<ClosingOwnerInboxEntry>, Refusal> {
    let active_reviews = active_closing_review_ids(store)?;
    let findings = store.list_closing_findings(None)?;
    let mut entries = Vec::new();
    for f in findings {
        if f.status != ClosingFindingStatus::AwaitingOwner || !active_reviews.contains(&f.review_id)
        {
            continue;
        }
        let kind = match (f.linked_task_id, f.disputed_reason) {
            (Some(task_id), Some(disputed_reason)) => ClosingOwnerInboxKind::DisputedByAgent {
                task_id,
                disputed_reason,
            },
            _ => ClosingOwnerInboxKind::HighImpactOutOfPlan,
        };
        entries.push(ClosingOwnerInboxEntry {
            review_id: f.review_id,
            finding_id: f.finding_id,
            prd_id: f.prd_id,
            title: f.title,
            user_impact: f.user_impact,
            test_command: f.test_command,
            test_commit_ref: f.test_commit_ref,
            kind,
        });
    }
    Ok(entries)
}

#[allow(clippy::too_many_arguments)]
fn record_finding_status_update(
    store: &Store,
    finding: &ClosingFindingView,
    status: ClosingFindingStatus,
    status_reason: Option<String>,
    linked_task_id: Option<TaskId>,
    disputed_reason: Option<String>,
    actor: &ActorId,
    now: Timestamp,
) -> Result<(), Refusal> {
    let _ = store.record_closing_finding(
        ClosingFindingRecordedData {
            finding_id: finding.finding_id.clone(),
            review_id: finding.review_id.clone(),
            prd_id: finding.prd_id.clone(),
            title: finding.title.clone(),
            user_impact: finding.user_impact.clone(),
            test_command: finding.test_command.clone(),
            requirement_id: finding.requirement_id.clone(),
            high_impact: finding.high_impact,
            test_commit_ref: finding.test_commit_ref.clone(),
            status,
            status_reason,
            linked_task_id,
            disputed_reason,
        },
        actor.clone(),
        now,
    )?;
    Ok(())
}

fn collect_requirement_feature_checks(
    finding_test_command: &str,
    parsed_prd: &anvil_core::ParsedPrd,
    all_tasks: &[TaskView],
    prd_id: &PrdId,
    req_id: &str,
) -> Vec<String> {
    let mut checks = vec![finding_test_command.to_owned()];
    let carrying_features: BTreeSet<&str> = parsed_prd
        .features
        .iter()
        .filter(|f| f.requirements.iter().any(|r| r == req_id))
        .map(|f| f.id.as_str())
        .collect();

    for parsed_task in &parsed_prd.tasks {
        if !carrying_features.contains(parsed_task.feature_id.as_str()) {
            continue;
        }
        let store_task = all_tasks.iter().find(|t| {
            t.prd_id == *prd_id
                && (t.task_id == parsed_task.id
                    || t.task_id.bare_part() == parsed_task.id.bare_part())
        });
        if let Some(task) = store_task {
            for cmd in &task.verification_contract.required_commands {
                if !checks.contains(cmd) {
                    checks.push(cmd.clone());
                }
            }
        } else {
            for chk in &parsed_task.verification_checks {
                if !checks.contains(&chk.command) {
                    checks.push(chk.command.clone());
                }
            }
        }
    }
    checks
}
