//! Untrusted closing-review report verification, test-only commit validation/retention,
//! and double-run finding confirmation (`v0.6-delivery-closing:T003`, `R007`, `R008`, `R014`).
//!
//! Security & correctness invariants:
//! - Treats `findings.json` as untrusted input: validates schema/bounds, redacts secrets in place
//!   without refusing credential-related findings, strips ANSI/control/bidi characters from stored
//!   extracts, enforces store-aligned UTF-8 byte caps, and NEVER invokes a shell.
//! - Runs `cargo test`, `cargo nextest run`, `pytest`, `vitest`, `go test` and `node --test`
//!   using direct arguments in an isolated checkout with a scrubbed environment. Rejects
//!   runner flags that redirect execution or escape the workspace.
//! - Validates any reviewer `test_commit` against `changed_tests::is_test_or_harness_path`
//!   (`v0.5-automatic-proof` T004) and retains it under `refs/anvil/closing/<review>/<finding>`
//!   only once confirmed.
//! - Resets `workspace.copy_dir` cleanly before each test run and confirms a finding ONLY when its
//!   counted test identifies the same failing test, assertion and source on both attempts
//!   and an independent comparison proves a regression or a violated approved check.

mod comparison;
mod identity;
pub(crate) use comparison::status_after_owner_decision;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

use anvil_core::{
    ActorId, CheckOutcomeKind, ClosingFindingRecordedData, ClosingFindingStatus,
    ClosingFindingTestPhase, ClosingFindingTestRecordedData, ClosingOwnerDecisionKind,
    ClosingRequirementResult, ClosingRequirementStatus, ClosingReviewRecordedData,
    ClosingReviewStatus, NoticeInput, NoticeKind, PrdId, RawClosingFinding, RawClosingReport,
    RawClosingRequirementStatus, TaskId, TaskPriority, TaskStatus, Timestamp,
    closing_finding_marker, closing_review_repair_description, contains_disallowed_secret_input,
    is_bidi_control, is_collect_only_test_command, parse_prd, parse_untrusted_closing_report,
    redact_text,
};
use anvil_store::{ClosingFindingView, ClosingReviewView, ReadOnlyStore, Store, TaskView};

use crate::add::{ClosingTaskRequest, add_closing_task};
use crate::apply::inspect_task_landing;

use crate::changed_tests::is_test_or_harness_path;
use crate::checks::DEFAULT_MAX_BUILD_DIR_BYTES;
use crate::closing::{
    CLOSING_REVIEW_TIMEOUT_SECS, ClosingReviewPaths, ClosingReviewWorkspace,
    MAX_CLOSING_FINDINGS_BYTES, NOTICE_CLOSING_REVIEW_FAILED, acquire_closing_file_lock,
    enforce_closing_build_dir_limit, ensure_private_dir, git_command, is_full_hex_oid,
    is_git_ancestor, materialize_isolated_commit_copy, resolve_ref_oid, run_counted_closing_check,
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
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ParsedCountedTestCommand {
    pub runner: TestRunnerKind,
    pub program: String,
    pub args: Vec<String>,
}

impl ParsedCountedTestCommand {
    // These files are test inputs for this command only. Reviewer commits
    // still have to satisfy the independent test-only path policy.
    fn node_test_files(&self) -> impl Iterator<Item = &str> {
        let files = match (self.runner, self.args.as_slice()) {
            (TestRunnerKind::NodeTest, [_, files @ ..]) => files,
            _ => &[],
        };
        files
            .iter()
            .map(|file| file.strip_prefix("./").unwrap_or(file))
    }
}

/// A finding and its zero to two delivered confirmations. The comparison is summarized in the reason.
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
/// binaries, execution-hijacking / workspace-escaping flags, and any executable outside the
/// counted test runners (`cargo test`, `cargo nextest run`, `pytest`, `vitest`, `go test`, `node --test`).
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
    if runner == TestRunnerKind::NodeTest && command.contains(['\'', '"', '\\', '\n', '\r']) {
        return Err("use unquoted relative paths with node --test".to_owned());
    }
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

    let reject = |omitted, reason: &str| {
        record_rejected_report(
            store,
            &live_review,
            omitted,
            &format!("failed review: {reason}"),
            actor,
            now,
        )
    };
    let max_bytes = usize::try_from(MAX_CLOSING_FINDINGS_BYTES).unwrap_or(2 * 1024 * 1024);
    let report =
        match parse_untrusted_closing_report(raw_report_json, max_bytes, MAX_REPORT_JSON_DEPTH) {
            Ok(report) => report,
            Err(reason) => return reject(Vec::new(), &reason),
        };
    if let Some(reason) = validate_report_header(&report, &live_review) {
        return reject(Vec::new(), &reason);
    }

    // Validate full coverage in approved PRD order before running any commands.
    let parsed_prd = approved_review_prd(store, &live_review)?;
    let mut reported_reqs = BTreeMap::new();
    for req in &report.requirements {
        let key = req.req_id.trim();
        if key.is_empty() {
            return reject(Vec::new(), "report contained an empty requirement ID");
        }
        if reported_reqs.insert(key, req).is_some() {
            return reject(
                Vec::new(),
                &format!("report listed duplicate requirement `{key}`"),
            );
        }
    }
    let mut omitted = Vec::new();
    let mut ordered_reqs = Vec::with_capacity(parsed_prd.requirements.len());
    for requirement in &parsed_prd.requirements {
        let id = requirement.id.as_str();
        if let Some(raw_req) = reported_reqs.get(id).copied() {
            ordered_reqs.push((id, raw_req));
        } else {
            omitted.push(id.to_owned());
        }
    }
    if !omitted.is_empty() {
        let reason = format!("report omitted requirement(s): {}", omitted.join(", "));
        return reject(omitted, &reason);
    }
    let timeout_secs = config.timeout_secs.clamp(1, CLOSING_REVIEW_TIMEOUT_SECS);
    let mut verified_findings: Vec<(VerifiedClosingFinding, Option<String>)> =
        Vec::with_capacity(report.findings.len());
    let mut broken_req_ids = BTreeSet::new();
    let mut integrated_checks = HashMap::new();

    let context = FindingVerification {
        store,
        repo_dir,
        workspace,
        review: &live_review,
        approved: &parsed_prd,
        config,
        timeout_secs,
        scope: std::cell::OnceCell::new(),
    };
    // Evaluate all findings in memory first so mid-run errors never leave partial findings (`F007`).
    for (idx, raw_finding) in report.findings.iter().enumerate() {
        let finding_id = format!("{}-F{:03}", live_review.review_id, idx + 1);
        let (verified, confirmed_commit_oid) =
            evaluate_one_finding(&context, &finding_id, raw_finding)?;
        if verified.status == ClosingFindingStatus::Confirmed
            && let Some(ref req_id) = verified.requirement_id
        {
            broken_req_ids.insert(req_id.clone());
        }
        // Never cherry-pick a later pass from the very command that already
        // failed on the integrated tree. Reviewer-only tests have different inputs.
        if raw_finding
            .test_commit
            .as_deref()
            .is_none_or(|s| s.trim().is_empty())
            && verified
                .runs
                .iter()
                .any(|run| run.outcome != CheckOutcomeKind::Passed)
            && let Ok(parsed) = parse_counted_test_command(raw_finding.test_command.trim())
        {
            integrated_checks.insert(
                identity::named_results(&parsed),
                (
                    ClosingRequirementStatus::NotShown,
                    Some("this command already failed on the same integrated commit".to_owned()),
                ),
            );
        }
        verified_findings.push((verified, confirmed_commit_oid));
    }

    let mut requirement_results = Vec::with_capacity(ordered_reqs.len());
    for (req_id, raw_req) in ordered_reqs {
        let command = raw_req.test_command.as_deref();
        let (status, reason) = match raw_req.status {
            _ if broken_req_ids.contains(req_id) => (
                ClosingRequirementStatus::Broken,
                Some("broken by confirmed failing test".to_owned()),
            ),
            RawClosingRequirementStatus::NotMet => (
                ClosingRequirementStatus::ReportedNotMet,
                Some(
                    "reported not met without a confirmed failing test (creates no work)"
                        .to_owned(),
                ),
            ),
            RawClosingRequirementStatus::CouldNotTell => (
                ClosingRequirementStatus::NotShown,
                Some("reviewer reported could not tell".to_owned()),
            ),
            RawClosingRequirementStatus::Met => {
                verify_requirement_met(&context, command, &mut integrated_checks)?
            }
        };
        requirement_results.push(ClosingRequirementResult {
            requirement_id: req_id.to_owned(),
            status,
            test_command: sanitize_optional_req_cmd(command),
            reason,
        });
    }

    // A PRD can change while the external commands are running.
    crate::closing::runner::ensure_current(store, &live_review)?;
    // Keep Git outside the state lock. A failed fetch cannot publish a completed review.
    let final_findings = retain_confirmed_tests(
        repo_dir,
        &workspace.copy_dir,
        &live_review,
        verified_findings,
    )?;
    let evidence = final_findings
        .iter()
        .map(|finding| (finding_record(&live_review, finding), finding.runs.clone()))
        .collect();
    let recorded = store.complete_closing_review(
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
        evidence,
        actor.clone(),
        now,
    )?;
    if !recorded {
        return Err(Refusal::new(RefusalKind::StaleRevision).with_detail(format!(
            "closing review {} was already completed or superseded before verification could commit",
            live_review.review_id
        )));
    }

    let confirmed_count = final_findings
        .iter()
        .filter(|f| f.status == ClosingFindingStatus::Confirmed)
        .count();
    let unconfirmed_count = final_findings.len().saturating_sub(confirmed_count);
    let count_requirements = |status| {
        requirement_results
            .iter()
            .filter(|r| r.status == status)
            .count()
    };
    let shown_requirements_count = count_requirements(ClosingRequirementStatus::Shown);
    let not_shown_requirements_count = count_requirements(ClosingRequirementStatus::NotShown);
    let reported_not_met_count = count_requirements(ClosingRequirementStatus::ReportedNotMet);
    let broken_requirements_count = count_requirements(ClosingRequirementStatus::Broken);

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

fn approved_review_prd(
    store: &Store,
    review: &ClosingReviewView,
) -> Result<anvil_core::ParsedPrd, Refusal> {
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
    parse_prd(&approved_prd.markdown).map_err(|err| {
        Refusal::new(RefusalKind::CoreError)
            .with_detail(format!("parse approved PRD {}: {err}", review.prd_id))
    })
}

fn sanitize_optional_req_cmd(raw: Option<&str>) -> Option<String> {
    raw.map(|c| sanitize_untrusted_text(c, MAX_REQUIREMENT_CMD_BYTES, ""))
        .filter(|c| !c.is_empty())
}

struct FindingVerification<'a> {
    store: &'a Store,
    repo_dir: &'a Path,
    workspace: &'a ClosingReviewWorkspace,
    review: &'a ClosingReviewView,
    approved: &'a anvil_core::ParsedPrd,
    config: &'a ClosingVerificationConfig,
    timeout_secs: u64,
    scope: std::cell::OnceCell<Option<crate::closing::attribution::ReviewScope>>,
}

fn evaluate_one_finding(
    context: &FindingVerification<'_>,
    finding_id: &str,
    raw: &RawClosingFinding,
) -> Result<(VerifiedClosingFinding, Option<String>), Refusal> {
    let workspace = context.workspace;
    let review = context.review;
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
        .filter(|id| {
            context
                .approved
                .requirements
                .iter()
                .any(|req| req.id == *id)
        })
        .map(ToOwned::to_owned);
    let mut finding = VerifiedClosingFinding {
        finding_id: finding_id.to_owned(),
        title,
        user_impact,
        test_command: display_cmd,
        requirement_id,
        high_impact: raw.high_impact,
        test_commit_ref: None,
        linked_task_id: None,
        status: ClosingFindingStatus::Unconfirmed,
        status_reason: None,
        runs: Vec::new(),
        rejected_non_test_paths: Vec::new(),
    };
    let parsed_cmd = match parse_counted_test_command(raw_cmd_trimmed) {
        Ok(parsed) => parsed,
        Err(reason) => {
            finding.status_reason = Some(sanitize_untrusted_text(
                &reason,
                MAX_FINDING_REASON_BYTES,
                "unsupported command",
            ));
            return Ok((finding, None));
        }
    };

    let validated_test_commit = match raw
        .test_commit
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(commit) => {
            match validate_and_checkout_test_commit(&workspace.copy_dir, review, commit) {
                Ok(oid) => Some(oid),
                Err(rejected) => {
                    finding.status_reason = Some(sanitize_untrusted_text(
                        &rejected.reason,
                        MAX_FINDING_REASON_BYTES,
                        "invalid reviewer test commit",
                    ));
                    finding.rejected_non_test_paths = rejected.non_test_paths;
                    return Ok((finding, None));
                }
            }
        }
        None => {
            reset_copy_dir_to_commit(&workspace.copy_dir, &review.integrated_commit)?;
            None
        }
    };
    let target_commit = validated_test_commit
        .as_deref()
        .unwrap_or(&review.integrated_commit);
    let mut confirm = |run_number| {
        let run = execute_counted_test_once(
            context.store.state_dir(),
            workspace,
            &parsed_cmd,
            context.timeout_secs,
            context.config,
            None,
        );
        finding.runs.push(ClosingFindingTestRecordedData {
            review_id: review.review_id.clone(),
            finding_id: finding.finding_id.clone(),
            prd_id: review.prd_id.clone(),
            phase: ClosingFindingTestPhase::Confirmation,
            run_number,
            commit_sha: target_commit.to_owned(),
            command: finding.test_command.clone(),
            outcome: run.outcome,
            exit_code: run.exit_code,
            test_count: run.test_count,
            output_extract: run.output_extract.clone(),
            duration_ms: run.duration_ms,
        });
        run
    };

    let run1 = confirm(1);
    if run1.outcome == CheckOutcomeKind::CheckFailed && matches!(run1.test_count, Some(1..)) {
        reset_copy_dir_to_commit(&workspace.copy_dir, target_commit)?;
        let run2 = confirm(2);
        if run1.same_failure(&run2) {
            context.compare(&mut finding, &parsed_cmd, target_commit, &run1);
            // Reviewer links are hints only for proven, low-impact, out-of-plan findings.
            if finding.status == ClosingFindingStatus::Confirmed
                && finding.requirement_id.is_none()
                && !finding.high_impact
            {
                finding.linked_task_id = raw
                    .linked_task_id
                    .as_deref()
                    .and_then(|s| TaskId::new(s.trim()).ok());
            }
        } else {
            let reason = if run2.outcome == CheckOutcomeKind::Passed {
                "test failed only once (passed on second run)".to_owned()
            } else if run1.counted_failure.is_some() && run2.counted_failure.is_some() {
                "the two runs had different tests, assertions or test counts".to_owned()
            } else {
                format!(
                    "failure could not be confirmed: {}; {}",
                    run1.reason, run2.reason
                )
            };
            let reason = if let Some(limit) = context.scope().and_then(|scope| scope.limits.first())
            {
                format!("{reason}. Change attribution is unproven: {limit}")
            } else {
                reason
            };
            finding.status_reason = Some(sanitize_untrusted_text(
                &reason,
                MAX_FINDING_REASON_BYTES,
                "unconfirmed",
            ));
        }
    } else {
        finding.status_reason = Some(sanitize_untrusted_text(
            &run1.reason,
            MAX_FINDING_REASON_BYTES,
            "unconfirmed",
        ));
    }

    if validated_test_commit.is_some() {
        reset_copy_dir_to_commit(&workspace.copy_dir, &review.integrated_commit)?;
    }
    let retained =
        validated_test_commit.filter(|_| finding.status == ClosingFindingStatus::Confirmed);
    Ok((finding, retained))
}

fn finding_record(
    review: &ClosingReviewView,
    verified: &VerifiedClosingFinding,
) -> ClosingFindingRecordedData {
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
    }
}

type RequirementEvidence = (ClosingRequirementStatus, Option<String>);

fn verify_requirement_met(
    context: &FindingVerification<'_>,
    raw_command: Option<&str>,
    checks: &mut HashMap<ParsedCountedTestCommand, RequirementEvidence>,
) -> Result<RequirementEvidence, Refusal> {
    let not_shown = |reason: &str, fallback| {
        (
            ClosingRequirementStatus::NotShown,
            Some(sanitize_untrusted_text(
                reason,
                MAX_FINDING_REASON_BYTES,
                fallback,
            )),
        )
    };
    let Some(cmd) = raw_command.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(not_shown("marked met without a test command", ""));
    };
    let parsed = match parse_counted_test_command(cmd) {
        Ok(parsed) => parsed,
        Err(reason) => return Ok(not_shown(&reason, "unsupported command")),
    };
    // Requirements sharing one invocation must see the same result, including
    // when the reviewer used different whitespace or implicit runner options.
    let command = identity::named_results(&parsed);
    if let Some(evidence) = checks.get(&command) {
        return Ok(evidence.clone());
    }
    reset_copy_dir_to_commit(
        &context.workspace.copy_dir,
        &context.review.integrated_commit,
    )?;
    let run = execute_counted_test_once(
        context.store.state_dir(),
        context.workspace,
        &parsed,
        context.timeout_secs,
        context.config,
        None,
    );
    let evidence = if run.outcome == CheckOutcomeKind::Passed && matches!(run.test_count, Some(1..))
    {
        (ClosingRequirementStatus::Shown, None)
    } else {
        not_shown(&run.reason, "test did not pass")
    };
    checks.insert(command, evidence.clone());
    Ok(evidence)
}

#[derive(PartialEq, Eq)]
struct CountedFailure {
    test: String,
    path: String,
    line: usize,
    column: usize,
    source_digest: String,
}

enum Replay<'a> {
    Cargo(CargoReplay<'a>),
    Identified(identity::Proof),
}

struct CountedTestRunResult {
    outcome: CheckOutcomeKind,
    exit_code: Option<i32>,
    test_count: Option<u64>,
    output_extract: String,
    duration_ms: u64,
    counted_failure: Option<CountedFailure>,
    reason: String,
}

impl CountedTestRunResult {
    fn same_failure(&self, other: &Self) -> bool {
        self.counted_failure.is_some()
            && self.counted_failure == other.counted_failure
            && matches!(self.test_count, Some(1..))
            && other.test_count == self.test_count
    }

    fn unavailable(reason: &str) -> Self {
        Self {
            outcome: CheckOutcomeKind::CouldNotRun,
            exit_code: None,
            test_count: None,
            output_extract: reason.to_owned(),
            duration_ms: 0,
            counted_failure: None,
            reason: reason.to_owned(),
        }
    }
}

// Keep the test identity for replay without retaining test names, paths or panic text.
const CARGO_TEST_PREFIX: &str = "Cargo assertion, test SHA-256 ";
const LEGACY_CARGO_TEST_PREFIX: &str = "Isolated Cargo assertion, test SHA-256 ";

fn parse_cargo_test_identity(value: &str) -> Option<&str> {
    value
        .strip_prefix(CARGO_TEST_PREFIX)
        .or_else(|| value.strip_prefix(LEGACY_CARGO_TEST_PREFIX))
        .filter(|hash| hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn confirmation_outputs<'a>(
    confirmations: &'a [anvil_store::ClosingFindingTestView],
    command: &str,
    original_commit: &str,
    expected_exit: i32,
) -> Result<[&'a str; 2], Refusal> {
    if let [first, second] = confirmations
        && first.run_number == 1
        && second.run_number == 2
        && first.test_count == second.test_count
        && matches!(first.test_count, Some(1..))
        && confirmations.iter().all(|row| {
            row.command == command
                && row.commit_sha.eq_ignore_ascii_case(original_commit)
                && row.outcome == CheckOutcomeKind::CheckFailed
                && row.exit_code == Some(expected_exit)
        })
    {
        if let Some((identity, _)) =
            comparison::evidence(&first.output_extract, &second.output_extract)
        {
            return Ok([identity; 2]);
        }
        return Ok([&first.output_extract, &second.output_extract]);
    }
    Err(Refusal::new(RefusalKind::InvalidInput)
        .with_detail("two consistent confirmation records are required for replay"))
}

fn historical_cargo_identity(
    confirmations: &[anvil_store::ClosingFindingTestView],
    command: &str,
    original_commit: &str,
) -> Result<Option<String>, Refusal> {
    let [first, second] = confirmation_outputs(confirmations, command, original_commit, 101)?;
    let invalid = || {
        Refusal::new(RefusalKind::InvalidInput).with_detail("inconsistent Cargo assertion identity")
    };
    let digest = |output: &str| {
        if let Some(identity) = parse_cargo_test_identity(output) {
            Ok(Some(identity.to_owned()))
        } else if output.starts_with(CARGO_TEST_PREFIX)
            || output.starts_with(LEGACY_CARGO_TEST_PREFIX)
        {
            Err(invalid())
        } else {
            Ok(None)
        }
    };
    let identity = digest(first)?;
    if identity != digest(second)? {
        return Err(invalid());
    }
    Ok(identity)
}

fn cargo_test_identity(target: &str, name: &str) -> String {
    #[cfg(windows)]
    let target = target.replace('\\', "/");
    anvil_core::sha256_hex(format!("{target}\0{name}").as_bytes())
}

fn discovered_test_source(checkout: &Path, path: &str) -> Option<Vec<u8>> {
    if !is_closing_test_path(path) {
        return None;
    }
    read_test_source(checkout, path)
}

fn read_test_source(checkout: &Path, path: &str) -> Option<Vec<u8>> {
    read_bounded_test_source(checkout, path).ok()
}

fn read_bounded_test_source(checkout: &Path, path: &str) -> io::Result<Vec<u8>> {
    validate_safe_relative_test_path(path).map_err(io::Error::other)?;
    ensure_no_symlink_components(checkout, Path::new(path)).map_err(io::Error::other)?;
    anvil_core::fs_safe::read_nofollow_regular_file_bounded(
        &checkout.join(path),
        MAX_CLOSING_FINDINGS_BYTES,
    )
}

fn cargo_source_digests(checkout: &Path) -> BTreeMap<String, String> {
    test_source_digests(checkout, &["*.rs"])
}

// Pin both tracked tests and retained reviewer files before the runner can change them.
fn test_source_digests(checkout: &Path, patterns: &[&str]) -> BTreeMap<String, String> {
    let Ok(output) = git_command(checkout)
        .args(["ls-files", "-z", "--cached", "--others", "--"])
        .args(patterns)
        .output()
    else {
        return BTreeMap::new();
    };
    if !output.status.success() {
        return BTreeMap::new();
    }
    output
        .stdout
        .split(|byte| *byte == 0)
        .filter_map(|entry| {
            let path = std::str::from_utf8(entry).ok()?;
            let source = discovered_test_source(checkout, path)?;
            Some((path.to_owned(), anvil_core::sha256_hex(&source)))
        })
        .collect()
}

fn cargo_counted_source_consistent(
    result: &CountedTestRunResult,
    source_digests: &BTreeMap<String, String>,
) -> bool {
    match result.counted_failure.as_ref() {
        Some(CountedFailure {
            path,
            source_digest,
            ..
        }) => source_digests.get(path) == Some(source_digest),
        _ => true,
    }
}

fn cargo_pass_source_consistent(
    proof: &CargoReplay<'_>,
    target: &str,
    original_sources: &BTreeMap<String, String>,
    after_sources: &BTreeMap<String, String>,
) -> bool {
    let Some(original_path) = proof.original_test_path(target) else {
        return false;
    };
    let before: Vec<_> = original_sources
        .iter()
        .filter(|(path, _)| Path::new(path.as_str()).ends_with(target))
        .collect();
    let after: Vec<_> = after_sources
        .iter()
        .filter(|(path, _)| Path::new(path.as_str()).ends_with(target))
        .collect();
    let [(path, digest)] = before.as_slice() else {
        return false;
    };
    if before != after || *path != &original_path {
        return false;
    }
    let Some(git_digest) = proof.original_digest(path) else {
        return false;
    };
    &git_digest == *digest || proof.materialized_original_digest(path).as_ref() == Some(*digest)
}

struct CargoReplay<'a> {
    repo_dir: &'a Path,
    original_commit: &'a str,
    identity: &'a str,
    run_dir: &'a Path,
}

impl CargoReplay<'_> {
    // Cargo can report the same relative path for different workspace members.
    // Deleting one of them on the repair must not make the original unique.
    fn original_test_path(&self, target: &str) -> Option<String> {
        if !is_full_hex_oid(self.original_commit) {
            return None;
        }
        let tree = git_command(self.repo_dir)
            .args(["ls-tree", "-rz", "--name-only", self.original_commit])
            .output()
            .ok()?;
        if !tree.status.success() {
            return None;
        }
        let mut found = None;
        for entry in tree.stdout.split(|byte| *byte == 0) {
            let path = std::str::from_utf8(entry).ok()?;
            if Path::new(path).ends_with(target) && found.replace(path).is_some() {
                return None;
            }
        }
        found.map(str::to_owned)
    }

    // Compare only the reported target to the test tree used at confirmation.
    // A passing repair must not get credit for replacing the checked-in test.
    fn original_digest(&self, path: &str) -> Option<String> {
        if !is_full_hex_oid(self.original_commit) {
            return None;
        }
        validate_safe_relative_test_path(path).ok()?;
        let tree = git_command(self.repo_dir)
            .args([
                "--literal-pathspecs",
                "ls-tree",
                "-lz",
                self.original_commit,
                "--",
                path,
            ])
            .output()
            .ok()?;
        let (entry, found) = std::str::from_utf8(&tree.stdout)
            .ok()?
            .strip_suffix('\0')?
            .split_once('\t')?;
        let mut fields = entry.split_whitespace();
        if !tree.status.success()
            || found != path
            || !matches!(fields.next()?, "100644" | "100755")
            || fields.next()? != "blob"
        {
            return None;
        }
        let oid = fields.next()?;
        let size = fields.next()?.parse::<u64>().ok()?;
        if size > MAX_CLOSING_FINDINGS_BYTES || !is_full_hex_oid(oid) {
            return None;
        }
        let blob = git_command(self.repo_dir)
            .args(["cat-file", "blob", oid])
            .output()
            .ok()?;
        (blob.status.success() && blob.stdout.len() as u64 == size)
            .then(|| anvil_core::sha256_hex(&blob.stdout))
    }

    // Git may materialize a tracked text file with CRLF from the same blob.
    // Compare only against an isolated checkout of that exact original commit.
    fn materialized_original_digest(&self, path: &str) -> Option<String> {
        let copy_dir = self.run_dir.join("original-source");
        anvil_core::fs_safe::create_private_dir(&copy_dir).ok()?;
        let _guard = TempDirGuard(copy_dir.clone());
        materialize_isolated_commit_copy(self.repo_dir, &copy_dir, self.original_commit).ok()?;
        let source = discovered_test_source(&copy_dir, path)?;
        Some(anvil_core::sha256_hex(&source))
    }
}

fn cargo_assertion(checkout: &Path, output: &str) -> Option<CountedFailure> {
    let (name, file, line, column) = crate::judge::parse_cargo_failure_location(output)?;
    let target = crate::judge::single_cargo_test_target(output)?;
    // Cargo reports native separators. Keep the shared repository path check strict.
    #[cfg(windows)]
    let normalized_file = file.replace('\\', "/");
    #[cfg(windows)]
    let file = normalized_file.as_str();
    if !Path::new(file).ends_with(target) {
        return None;
    }
    let source = discovered_test_source(checkout, file)?;
    let row = std::str::from_utf8(&source)
        .ok()?
        .lines()
        .nth(line.checked_sub(1)?)?;
    let (offset, _) = row.char_indices().nth(column.checked_sub(1)?)?;
    let expression = &row[offset..];
    if !["assert!", "assert_eq!", "assert_ne!"]
        .iter()
        .any(|prefix| expression.starts_with(prefix))
    {
        return None;
    }
    Some(CountedFailure {
        test: cargo_test_identity(target, name),
        path: file.to_owned(),
        line,
        column,
        source_digest: anvil_core::sha256_hex(&source),
    })
}

fn cargo_closing_guard_refusal(output: &str, failed: Option<u64>) -> bool {
    let kind = RefusalKind::ClosingReviewReadOnly;
    if output.contains("kind: ClosingReviewReadOnly")
        || output.contains(kind.message())
        || output.contains(&format!(
            "because {} is set; closing reviewers",
            crate::CLOSING_GUARD_ENV_VAR
        ))
    {
        return true;
    }
    // Full refusals remain diagnostic across tests. A bare word in a
    // multi-failure panic block could just be another test's name.
    if failed.is_some_and(|count| count > 1) {
        return false;
    }
    let Some((_, panic)) = output.split_once(" panicked at ") else {
        return false;
    };
    // The test name may itself be the guard code. Only discard a matching
    // libtest footer, since the panic message can also contain "failures:".
    let panic = panic
        .rsplit_once("\nfailures:")
        .filter(|(_, footer)| {
            let Some((name, ..)) = crate::judge::parse_cargo_failure_location(output) else {
                return false;
            };
            let mut lines = footer.lines().filter(|line| !line.trim().is_empty());
            lines.next().and_then(|line| line.strip_prefix("    ")) == Some(name)
                && lines
                    .next()
                    .is_some_and(|line| line.starts_with("test result: FAILED."))
        })
        .map_or(panic, |(message, _)| message);
    let mut lines = panic.lines();
    let inline = lines
        .next()
        .and_then(|line| line.strip_prefix('\''))
        .and_then(|text| text.rsplit_once("', ").map(|(message, _)| message));
    inline
        .into_iter()
        .chain(lines)
        .flat_map(|line| line.split(|c: char| !c.is_alphanumeric() && c != '_'))
        .any(|word| word == kind.code() || word == "ClosingReviewReadOnly")
}

fn judge_cargo_test(
    checkout: &Path,
    output: &str,
    check: &crate::closing::ClosingCheckOutput,
    expected_test: Option<&str>,
) -> CountedTestRunResult {
    // A setup panic also reports a failed test. Only credit a source-checked assertion.
    let count = parse_runner_test_count(TestRunnerKind::CargoTest, output);
    let failed = parse_runner_failed_test_count(TestRunnerKind::CargoTest, output);
    let result = |outcome, reason: &str| CountedTestRunResult {
        outcome,
        exit_code: check.exit_code,
        test_count: count,
        output_extract: reason.to_owned(),
        duration_ms: check.duration_ms,
        counted_failure: None,
        reason: reason.to_owned(),
    };
    let unavailable = |reason: &str| result(CheckOutcomeKind::CouldNotRun, reason);
    if check.timed_out {
        return unavailable("Cargo test timed out");
    }
    if cargo_closing_guard_refusal(output, failed) {
        return unavailable("Anvil refused fixture setup under the closing guard");
    }
    if matches!(check.exit_code, Some(126 | 127 | 9009)) {
        return unavailable("Cargo test could not start");
    }
    if check.exit_code == Some(0)
        && failed == Some(0)
        && !output
            .lines()
            .any(|line| line.trim_start().starts_with("test result: FAILED."))
    {
        if count == Some(0) {
            return result(CheckOutcomeKind::NoTestsRan, "Cargo test matched no tests");
        }
        if count.is_none() {
            return unavailable("Cargo test did not run any counted tests");
        }
        if let Some(expected) = expected_test {
            let Some(target) = crate::judge::single_cargo_test_target(output) else {
                return unavailable("the original test needs one identifiable Cargo test target");
            };
            if !output.lines().any(|line| {
                line.strip_prefix("test ")
                    .and_then(|test| test.strip_suffix(" ... ok"))
                    .is_some_and(|name| cargo_test_identity(target, name) == expected)
            }) {
                return unavailable("the original failing test did not report a pass");
            }
        }
        return result(CheckOutcomeKind::Passed, "Cargo test passed");
    }
    if check.exit_code == Some(101)
        && let Some(failure) = cargo_assertion(checkout, output)
    {
        let test = &failure.test;
        if let Some(expected) = expected_test
            && expected != test.as_str()
        {
            return unavailable("a different Cargo test failed during replay");
        }
        return CountedTestRunResult {
            output_extract: format!("{CARGO_TEST_PREFIX}{test}"),
            counted_failure: Some(failure),
            ..result(CheckOutcomeKind::CheckFailed, "Cargo assertion failed")
        };
    }
    if failed.unwrap_or(0) == 0 {
        return unavailable("Cargo test failed to compile or exited without a counted failure");
    }
    unavailable("Cargo failure could not be tied to one test assertion")
}

fn execute_identity_check(
    state_dir: &Path,
    workspace: &ClosingReviewWorkspace,
    parsed: &ParsedCountedTestCommand,
    timeout_secs: u64,
    config: &ClosingVerificationConfig,
    expected: &CountedFailure,
) -> CountedTestRunResult {
    execute_counted_test_once(
        state_dir,
        workspace,
        parsed,
        timeout_secs,
        config,
        Some(Replay::Identified(expected.proof())),
    )
}

fn execute_counted_test_once(
    state_dir: &Path,
    workspace: &ClosingReviewWorkspace,
    parsed: &ParsedCountedTestCommand,
    timeout_secs: u64,
    config: &ClosingVerificationConfig,
    replay: Option<Replay<'_>>,
) -> CountedTestRunResult {
    let root = &workspace.copy_dir;
    let runner = parsed.runner;
    let sources = match runner {
        TestRunnerKind::CargoTest | TestRunnerKind::CargoNextest => cargo_source_digests(root),
        TestRunnerKind::NodeTest => {
            let mut sources = BTreeMap::new();
            for file in parsed.node_test_files() {
                let source = match read_bounded_test_source(root, file) {
                    Ok(bytes) => bytes,
                    // The bounded reader opened a regular file but it exceeded the
                    // identity budget. It can pass, but cannot prove an assertion.
                    Err(error) if error.kind() == io::ErrorKind::InvalidData => continue,
                    Err(_) => {
                        return CountedTestRunResult::unavailable(
                            "Node test must be a readable regular file inside the review copy",
                        );
                    }
                };
                sources.insert(file.to_owned(), anvil_core::sha256_hex(&source));
            }
            sources
        }
        TestRunnerKind::Pytest => test_source_digests(root, &["*.py"]),
        TestRunnerKind::Vitest => {
            test_source_digests(root, &["*.js", "*.mjs", "*.cjs", "*.ts", "*.tsx", "*.jsx"])
        }
        TestRunnerKind::GoTest => test_source_digests(root, &["*_test.go"]),
    };
    let command = identity::named_results(parsed);
    let check =
        match run_counted_closing_check(state_dir, workspace, &command, timeout_secs, config) {
            Ok(out) => out,
            Err(refusal) => {
                let detail = sanitize_untrusted_text(
                    refusal.detail().unwrap_or("spawn failed"),
                    240,
                    "spawn failed",
                );
                return CountedTestRunResult::unavailable(&format!(
                    "test could not start: {detail}"
                ));
            }
        };
    let output = strip_ansi_escapes(&format!("{}\n{}", check.stdout, check.stderr));
    let mut run = if runner == TestRunnerKind::CargoTest {
        let expected = replay.as_ref().map(|proof| match proof {
            Replay::Cargo(legacy) => legacy.identity,
            Replay::Identified(proof) => proof.test.as_str(),
        });
        judge_cargo_test(root, &output, &check, expected)
    } else {
        judge_reported_test(root, runner, &output, &check, &sources)
    };

    let valid = match (&replay, run.outcome) {
        (Some(Replay::Cargo(proof)), CheckOutcomeKind::Passed) => {
            crate::judge::single_cargo_test_target(&output).is_some_and(|target| {
                cargo_pass_source_consistent(proof, target, &sources, &cargo_source_digests(root))
            })
        }
        (Some(Replay::Identified(proof)), CheckOutcomeKind::Passed) => {
            proof.source_unchanged(root, &sources)
                && (runner == TestRunnerKind::CargoTest
                    || identity::named_pass(parsed, &output, &proof.test))
        }
        (Some(Replay::Identified(proof)), CheckOutcomeKind::CheckFailed) => run
            .counted_failure
            .as_ref()
            .is_some_and(|failure| failure.proof() == *proof),
        _ => true,
    };
    if !valid || !cargo_counted_source_consistent(&run, &sources) {
        let reason = "original test, assertion or source could not be verified".to_owned();
        run = CountedTestRunResult {
            outcome: CheckOutcomeKind::CouldNotRun,
            output_extract: reason.clone(),
            counted_failure: None,
            reason,
            ..run
        };
    } else if replay.is_none()
        && runner != TestRunnerKind::CargoTest
        && let Some(failure) = &run.counted_failure
    {
        run.output_extract = failure.proof().encode();
    }
    run
}

fn judge_reported_test(
    root: &Path,
    runner: TestRunnerKind,
    output: &str,
    check: &crate::closing::ClosingCheckOutput,
    sources: &BTreeMap<String, String>,
) -> CountedTestRunResult {
    use CheckOutcomeKind::{CheckFailed, CouldNotRun, NoTestsRan, Passed, TimedOut};
    let total = parse_runner_test_count(runner, output);
    let failed = parse_runner_failed_test_count(runner, output);
    let result = |outcome, test_count, reason: &str| CountedTestRunResult {
        outcome,
        exit_code: check.exit_code,
        test_count,
        output_extract: sanitize_multiline_output_extract(output),
        duration_ms: check.duration_ms,
        counted_failure: None,
        reason: reason.to_owned(),
    };
    if check.timed_out {
        return result(TimedOut, None, "test timed out");
    }
    let stderr = check.stderr.to_ascii_lowercase();
    if matches!(check.exit_code, Some(126 | 127 | 9009))
        || stderr.contains("command not found")
        || stderr.contains("no such subcommand")
        || stderr.contains("not recognized as an internal or external command")
    {
        return result(CouldNotRun, None, "test could not start");
    }
    if runner == TestRunnerKind::Pytest && check.exit_code == Some(5) || total == Some(0) {
        return result(NoTestsRan, Some(0), "test matched no tests");
    }
    if check.exit_code == Some(0) {
        if matches!(total, Some(1..)) && failed.unwrap_or(0) == 0 {
            return result(Passed, total, "test passed on reviewed commit");
        }
        return result(NoTestsRan, Some(0), "test did not report a counted pass");
    }
    if check.exit_code != Some(identity::failure_exit(runner))
        || !matches!(total, Some(1..))
        || !matches!(failed, Some(1..))
    {
        return result(
            CheckFailed,
            Some(0),
            "test exited without a counted failing test",
        );
    }
    if failed == Some(1)
        && let Some(failure) = identity::assertion(root, runner, output, sources)
    {
        return CountedTestRunResult {
            counted_failure: Some(failure),
            ..result(CheckFailed, total, "test assertion failed")
        };
    }
    result(
        CheckFailed,
        total,
        "could not identify one failing test and assertion",
    )
}

struct TestCommitRejection {
    reason: String,
    non_test_paths: Vec<String>,
}

fn is_closing_test_path(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    let extension = Path::new(name).extension().and_then(|ext| ext.to_str());
    is_test_or_harness_path(path)
        && matches!(
            extension,
            Some("rs" | "py" | "js" | "mjs" | "cjs" | "ts" | "tsx" | "jsx" | "go")
        )
        && !name.to_ascii_lowercase().contains(".config.")
        && !name.eq_ignore_ascii_case("conftest.py")
}

// One raw diff provides paths and modes in both initial validation and replay.
// --no-renames gives one path per record. -z avoids quoting or trimming paths.
fn reviewer_test_changes(
    repo_dir: &Path,
    review: &ClosingReviewView,
    test_commit: &str,
) -> Result<Vec<(String, String)>, Refusal> {
    let invalid = || Refusal::new(RefusalKind::InvalidInput);
    if !is_full_hex_oid(test_commit) {
        return Err(invalid().with_detail(format!(
            "reviewer test_commit `{}` is not a full 40- or 64-char hex OID",
            sanitize_untrusted_text(test_commit, 64, "invalid")
        )));
    }
    let integrated = &review.integrated_commit;
    if test_commit.eq_ignore_ascii_case(integrated) {
        return Err(invalid().with_detail("reviewer test_commit is identical to integrated_commit"));
    }
    if !is_git_ancestor(repo_dir, integrated, test_commit) {
        return Err(invalid().with_detail(format!(
            "reviewer test_commit {test_commit} is not a descendant of integrated_commit {integrated}"
        )));
    }
    let diff = git_command(repo_dir)
        .args([
            "diff",
            "--raw",
            "-z",
            "--no-renames",
            "--no-ext-diff",
            integrated,
            test_commit,
            "--",
        ])
        .output()
        .map_err(|err| {
            Refusal::new(RefusalKind::IoError)
                .with_detail(format!("inspect reviewer test_commit paths failed: {err}"))
        })?;
    if !diff.status.success() {
        return Err(
            Refusal::new(RefusalKind::GitCommandFailed).with_detail(format!(
                "git diff for reviewer test_commit failed: {}",
                sanitize_notice_fallback_field(&String::from_utf8_lossy(&diff.stderr), 160)
            )),
        );
    }
    let malformed = || invalid().with_detail("malformed reviewer test diff");
    let raw = std::str::from_utf8(&diff.stdout).map_err(|err| {
        invalid().with_detail(format!("non-UTF-8 path in reviewer test diff: {err}"))
    })?;
    let mut fields = raw.split_terminator('\0');
    let mut changes = Vec::new();
    while let Some(header) = fields.next() {
        let mode = header
            .strip_prefix(':')
            .and_then(|m| m.split(' ').nth(1))
            .ok_or_else(malformed)?;
        let path = fields.next().ok_or_else(malformed)?;
        validate_safe_relative_test_path(path)?;
        changes.push((path.to_owned(), mode.to_owned()));
    }
    if changes.is_empty() {
        return Err(invalid().with_detail("reviewer test_commit touches no files"));
    }
    Ok(changes)
}

fn validate_and_checkout_test_commit(
    copy_dir: &Path,
    review: &ClosingReviewView,
    raw_commit: &str,
) -> Result<String, TestCommitRejection> {
    let reject = |err: Refusal| TestCommitRejection {
        reason: err.detail().unwrap_or_else(|| err.message()).to_owned(),
        non_test_paths: Vec::new(),
    };
    let non_test_paths: Vec<_> = reviewer_test_changes(copy_dir, review, raw_commit)
        .map_err(reject)?
        .into_iter()
        .filter(|(path, mode)| {
            !is_closing_test_path(path) || !matches!(mode.as_str(), "100644" | "100755")
        })
        .map(|(path, _)| path)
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

    reset_copy_dir_to_commit(copy_dir, raw_commit).map_err(reject)?;
    Ok(raw_commit.to_owned())
}

fn retain_confirmed_tests(
    repo_dir: &Path,
    copy_dir: &Path,
    review: &ClosingReviewView,
    findings: Vec<(VerifiedClosingFinding, Option<String>)>,
) -> Result<Vec<VerifiedClosingFinding>, Refusal> {
    let mut verified = Vec::with_capacity(findings.len());
    let mut refs = Vec::new();
    for (mut finding, commit) in findings {
        if let Some(oid) = commit {
            let name = format!(
                "refs/anvil/closing/{}/{}",
                review.review_id, finding.finding_id
            );
            // A retry can replace a test ref left by an interrupted attempt.
            refs.push(format!("+{oid}:{name}"));
            finding.test_commit_ref = Some(name);
        }
        verified.push(finding);
    }
    if refs.is_empty() {
        return Ok(verified);
    }
    let fetch = git_command(repo_dir)
        .args([
            "fetch",
            crate::closing::LOCAL_COMMIT_UPLOAD_PACK,
            "--atomic",
            "--no-write-fetch-head",
            "--no-tags",
            "--",
        ])
        .arg(copy_dir)
        .args(refs)
        .output()
        .map_err(|err| {
            Refusal::new(RefusalKind::IoError)
                .with_detail(format!("retain reviewer test commits failed: {err}"))
        })?;
    if !fetch.status.success() {
        return Err(
            Refusal::new(RefusalKind::GitCommandFailed).with_detail(format!(
                "retain reviewer test commits failed: {}",
                sanitize_notice_fallback_field(&String::from_utf8_lossy(&fetch.stderr), 160)
            )),
        );
    }
    Ok(verified)
}

fn reset_copy_dir_to_commit(copy_dir: &Path, commit_oid: &str) -> Result<(), Refusal> {
    crate::closing::run_closing_git(
        copy_dir,
        &["checkout", "--force", "--detach", commit_oid],
        &[],
    )?;
    // Nested disposable repositories must not leak from a prior test either.
    crate::closing::run_closing_git(copy_dir, &["clean", "-ffdx"], &[])?;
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

pub(crate) fn record_rejected_report(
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

fn is_node_test_path(file: &str) -> bool {
    let path = file.strip_prefix("./").unwrap_or(file);
    matches!(
        Path::new(path).extension().and_then(|ext| ext.to_str()),
        Some("js" | "mjs" | "cjs")
    ) && path.split('/').all(|part| {
        !part.is_empty()
            && !part.starts_with(['-', '.'])
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    })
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
    const PYTEST_FORBIDDEN: &[&str] = &[
        "--collect-only",
        "--co",
        "--override-ini",
        "--rootdir",
        "--confcutdir",
        "--basetemp",
    ];
    const VITEST_FORBIDDEN: &[&str] = &["list", "--list", "--config", "--root", "--dir"];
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

    if let Some(ext) = find_external_path_arg(args) {
        return Err(format!(
            "disallowed external or parent-traversal path argument `{}`",
            sanitize_untrusted_text(ext, 64, "path")
        ));
    }

    use TestRunnerKind::{CargoNextest, CargoTest, GoTest, NodeTest, Pytest, Vitest};
    let (runner, options) = match (program.to_ascii_lowercase().as_str(), args) {
        ("cargo", [test, options @ ..]) if test == "test" => (CargoTest, options),
        ("cargo", [nextest, run, options @ ..]) if nextest == "nextest" && run == "run" =>
            (CargoNextest, options),
        ("cargo", [nextest, ..]) if nextest == "nextest" =>
            return Err("cargo nextest must use the `run` subcommand".to_owned()),
        ("cargo", _) => return Err(
            "only `cargo test` and `cargo nextest run` are supported counted cargo test commands".to_owned(),
        ),
        ("pytest" | "py.test", options) => (Pytest, options),
        ("python" | "python3", [module, pytest, options @ ..])
            if module == "-m" && matches!(pytest.as_str(), "pytest" | "py.test") => (Pytest, options),
        ("python" | "python3", _) => return Err(format!(
            "unsupported program `{program}` (only `python -m pytest` is a supported counted test runner)"
        )),
        ("vitest", options) => (Vitest, options),
        ("npx", [flag, runner, options @ ..])
            if matches!(flag.as_str(), "--no-install" | "--no") && runner == "vitest" => (Vitest, options),
        ("npx", _) => return Err(
            "npx must specify `--no-install vitest` (or `--no vitest`) to prevent package downloads".to_owned()
        ),
        ("pnpm", [runner, options @ ..]) if runner == "vitest" => (Vitest, options),
        ("pnpm", _) => return Err(
            "unsupported program `pnpm` (only `pnpm vitest` is a supported counted test runner)".to_owned()
        ),
        ("go", [test, options @ ..]) if test == "test" => (GoTest, options),
        ("go", _) => return Err("only `go test` is a supported counted Go test command".to_owned()),
        // Match the executable itself exactly even though the dispatch key is lowercase.
        ("node", [flag, files @ ..]) if program == "node" && flag == "--test"
            && !files.is_empty() && files.iter().all(|file| is_node_test_path(file)) => (NodeTest, files),
        ("node", _) => return Err("node --test requires explicit relative .js, .cjs or .mjs files".to_owned()),
        _ => return Err(format!(
            "unsupported test program `{}` (only cargo test, cargo nextest run, pytest, vitest, go test and node --test are allowed)",
            sanitize_untrusted_text(program, 64, "program")
        )),
    };
    let (name, long, short, cluster): (_, _, &[char], _) = match runner {
        CargoTest => ("cargo test", CARGO_FORBIDDEN, &['Z'], false),
        CargoNextest => ("cargo nextest", CARGO_FORBIDDEN, &['Z'], false),
        Pytest => ("pytest", PYTEST_FORBIDDEN, &['c', 'o'], true),
        Vitest => ("vitest", VITEST_FORBIDDEN, &['c', 'r'], true),
        GoTest => ("go test", GO_FORBIDDEN, &[], false),
        NodeTest => return Ok(NodeTest),
    };
    if let Some(bad) = find_forbidden_flag(options, long, short, cluster) {
        return Err(format!("disallowed {name} flag `{bad}`"));
    }
    Ok(runner)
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

    let parsed_prd = approved_review_prd(store, &review)?;
    let all_tasks = store.list_tasks()?;
    let findings = store.list_closing_findings(Some(review_id))?;

    let mut results = Vec::with_capacity(findings.len());
    let mut created_tasks = Vec::new();
    let mut linked_existing_tasks = Vec::new();
    let mut awaiting_owner_count = 0usize;
    let mut reused_existing_count = 0usize;

    for finding in findings {
        use ClosingFindingRouteAction as Action;
        use ClosingFindingStatus as Status;

        let action = if finding.status == Status::Unconfirmed {
            Action::SkippedUnconfirmed
        } else if finding.status != Status::Confirmed {
            if finding.status == Status::AwaitingOwner {
                awaiting_owner_count += 1;
            }
            reused_existing_count += 1;
            Action::ReusedExisting {
                status: finding.status,
                linked_task_id: finding.linked_task_id,
            }
        } else if let Some(existing) = corrective_tasks(&review, &finding, &all_tasks).next() {
            // Recover a task created before a crash between creation and linking.
            let task_id = existing.task_id.clone();
            record_finding_status_update(
                store,
                &finding,
                Status::Linked,
                None,
                Some(task_id.clone()),
                finding.disputed_reason.clone(),
                actor,
                now,
            )?;
            reused_existing_count += 1;
            Action::ReusedExisting {
                status: Status::Linked,
                linked_task_id: Some(task_id),
            }
        } else if finding.requirement_id.is_none() && finding.high_impact {
            record_finding_status_update(
                store,
                &finding,
                Status::AwaitingOwner,
                Some("high-impact finding outside PRD plan awaiting owner decision".to_owned()),
                None,
                None,
                actor,
                now,
            )?;
            awaiting_owner_count += 1;
            Action::QueuedForOwnerInbox
        } else if finding.requirement_id.is_none()
            && let Some(ref task_id) = finding.linked_task_id
            && let Some(candidate) = all_tasks.iter().find(|task| task.task_id == *task_id)
            && open_task_covers_finding(&finding, candidate)
        {
            record_finding_status_update(
                store,
                &finding,
                Status::Linked,
                Some(format!("linked to covering open task {task_id}")),
                Some(task_id.clone()),
                None,
                actor,
                now,
            )?;
            linked_existing_tasks.push(task_id.clone());
            Action::LinkedExistingOpenTask {
                task_id: task_id.clone(),
            }
        } else {
            // Requirement failures always get their own high-priority task and feature checks.
            let (priority, checks) = match &finding.requirement_id {
                Some(req_id) => (
                    TaskPriority::High,
                    collect_requirement_feature_checks(
                        &finding.test_command,
                        &parsed_prd,
                        &all_tasks,
                        &review.prd_id,
                        req_id,
                    ),
                ),
                None => (TaskPriority::Low, vec![finding.test_command.clone()]),
            };
            let task_id = create_corrective_task(
                store,
                &review,
                &finding,
                priority,
                checks.clone(),
                actor,
                now,
            )?;
            record_finding_status_update(
                store,
                &finding,
                Status::Linked,
                None,
                Some(task_id.clone()),
                None,
                actor,
                now,
            )?;
            created_tasks.push(task_id.clone());
            if finding.requirement_id.is_some() {
                Action::CreatedRequirementTask {
                    task_id,
                    priority,
                    checks,
                }
            } else {
                Action::CreatedOutOfPlanTask {
                    task_id,
                    priority,
                    checks,
                }
            }
        };
        results.push(ClosingFindingRouteResult {
            finding_id: finding.finding_id,
            action,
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
    let status_reason =
        comparison::retain_decision(finding.status_reason.as_deref(), status_reason);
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

/// Action taken for one watched linked closing finding during [`poll_closing_findings_once`]
/// (`v0.6-delivery-closing:T004`, `R010`, `R014`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClosingFindingWatchAction {
    /// Linked non-corrective open task was withdrawn or blocked; created or reused a low-priority
    /// corrective small task (`R010`).
    ReplacedUnavailableLinkedTask {
        review_id: String,
        finding_id: String,
        previous_task_id: TaskId,
        task_id: TaskId,
        reused_existing: bool,
    },
    /// Linked or corrective task landed on `main_ref` and the reviewer's original test passed on
    /// the landed commit (`R014`).
    ResolvedOnLandedCommit {
        review_id: String,
        finding_id: String,
        task_id: TaskId,
        landed_commit: String,
    },
    /// Linked non-corrective task landed on `main_ref`, but the reviewer's original test still
    /// failed; created or reused a low-priority corrective small task (`R010`).
    CreatedTaskAfterFailedLinkedFix {
        review_id: String,
        finding_id: String,
        linked_task_id: TaskId,
        landed_commit: String,
        task_id: TaskId,
        reused_existing: bool,
    },
    /// Corrective task landed on `main_ref`, but the reviewer's original test still failed (for
    /// example a weakened test or incomplete fix); reopened the task to `ready` with the failing
    /// output (`R014`).
    ReopenedCorrectiveTask {
        review_id: String,
        finding_id: String,
        task_id: TaskId,
        landed_commit: String,
    },
    /// Linked or corrective task is still open or not yet landed on `main_ref`; finding stays open.
    WaitingForTask {
        review_id: String,
        finding_id: String,
        task_id: TaskId,
    },
    /// Verification setup or execution failed for this finding (e.g., pruned reviewer test ref);
    /// isolated so other findings continue cleanly (`F006`).
    VerificationError {
        review_id: String,
        finding_id: String,
        task_id: TaskId,
        landed_commit: String,
        detail: String,
    },
}

/// Aggregate result of [`poll_closing_findings_once`] (`T004`, `R010`, `R014`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClosingFindingWatchReport {
    /// Per-finding actions taken during this poll tick.
    pub actions: Vec<ClosingFindingWatchAction>,
    /// Number of findings resolved by a passing original test on a landed commit.
    pub resolved_count: usize,
    /// Newly created corrective task IDs.
    pub created_tasks: Vec<TaskId>,
    /// Corrective task IDs reopened from `done` to `ready` after failing original-test verification.
    pub reopened_tasks: Vec<TaskId>,
    /// Number of active linked findings still awaiting task completion or landing.
    pub waiting_count: usize,
}

/// Result of [`apply_closing_owner_decision`] (`R011`, `R014`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosingOwnerDecisionOutcome {
    pub review_id: String,
    pub finding_id: String,
    pub decision: ClosingOwnerDecisionKind,
    pub status: ClosingFindingStatus,
    pub task_id: Option<TaskId>,
}

/// Return `true` if any active (non-`Superseded`) closing review currently has a `Linked` finding
/// attached to a task (`T004`).
pub fn has_active_linked_closing_findings(store: &Store) -> Result<bool, Refusal> {
    let active_reviews = active_closing_review_ids(store)?;
    if active_reviews.is_empty() {
        return Ok(false);
    }
    let findings = store.list_closing_findings(None)?;
    Ok(findings.into_iter().any(|f| {
        f.status == ClosingFindingStatus::Linked
            && f.linked_task_id.is_some()
            && active_reviews.contains(&f.review_id)
    }))
}

/// Return `true` if any active `Linked` closing finding points to a `Done` task that has not yet
/// landed on `main_ref`, signalling the closing waiter to fetch `main_ref` (`T004`).
pub fn has_unlanded_done_linked_closing_findings(
    store: &Store,
    repo_dir: &Path,
    main_ref: &str,
) -> Result<bool, Refusal> {
    let active_reviews = active_closing_review_ids(store)?;
    if active_reviews.is_empty() {
        return Ok(false);
    }
    let tasks_by_id: BTreeMap<TaskId, TaskView> = store
        .list_tasks()?
        .into_iter()
        .map(|t| (t.task_id.clone(), t))
        .collect();
    for finding in store.list_closing_findings(None)? {
        if finding.status != ClosingFindingStatus::Linked
            || !active_reviews.contains(&finding.review_id)
        {
            continue;
        }
        let Some(ref task_id) = finding.linked_task_id else {
            continue;
        };
        if let Some(task) = tasks_by_id.get(task_id)
            && task.status == TaskStatus::Done
            && resolve_landed_commit_for_task(store, repo_dir, main_ref, task_id)?.is_none()
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Watch linked open tasks and corrective tasks for all active (non-`Superseded`) closing reviews
/// (`v0.6-delivery-closing:T004`, `R010`, `R014`).
///
/// - Linked non-corrective task withdrawn or blocked -> creates (or reuses) one `Low` corrective
///   small task.
/// - Linked or corrective task `Done` and landed on `main_ref` -> re-creates an isolated review
///   copy at the landed commit, restores the reviewer's original test files from
///   `refs/anvil/closing/...`, runs the finding's counted test, and records the new
///   `ClosingFindingTestPhase::Verification` run (preserving all prior results):
///   - Pass (`>= 1` test) -> transitions finding to `Resolved`.
///   - Fail on a linked non-corrective task -> creates (or reuses) one `Low` corrective small task.
///   - Fail on a corrective task (e.g., weakened test or incomplete fix) -> reopens the corrective
///     task from `Done` to `Ready` with the original failing output and keeps the finding open.
/// - Unlanded or open task -> keeps the finding open (`R014`: a later pass without a landed fix
///   never resolves a finding).
pub fn poll_closing_findings_once(
    store: &Store,
    repo_dir: &Path,
    main_ref: &str,
    actor: &ActorId,
    now: Timestamp,
) -> Result<ClosingFindingWatchReport, Refusal> {
    poll_closing_findings_once_with_config(
        store,
        repo_dir,
        main_ref,
        &ClosingVerificationConfig::default(),
        actor,
        now,
    )
}

/// Same as [`poll_closing_findings_once`] with an explicit [`ClosingVerificationConfig`]
/// (timeout and test-runner environment overrides).
pub fn poll_closing_findings_once_with_config(
    store: &Store,
    repo_dir: &Path,
    main_ref: &str,
    config: &ClosingVerificationConfig,
    actor: &ActorId,
    now: Timestamp,
) -> Result<ClosingFindingWatchReport, Refusal> {
    poll_selected_findings(store, repo_dir, main_ref, config, actor, now, None)
}

// The task transition has already committed. Do not run tests or start a model
// here. Only a completed repair needs to wait for its integration ref.
pub(crate) fn follow_unavailable_tasks(
    store: &Store,
    task_ids: &[TaskId],
    actor: &ActorId,
    now: Timestamp,
) {
    let notify = |error: Refusal, prd_id: Option<&PrdId>| {
        crate::closing::warn_background_failure(
            store.state_dir(),
            format!(
                "Task update saved but linked finding follow-up failed ({}).",
                error.code()
            ),
            match prd_id {
                Some(id) => format!("anvil-rs prd close {id}"),
                None => "Run anvil-rs prd close ID for the original PRD.".to_owned(),
            },
        );
    };
    let findings = match store.list_linked_closing_findings(task_ids) {
        Ok(findings) => findings,
        Err(error) => {
            notify(error.into(), None);
            return;
        }
    };
    for finding in findings {
        if let Err(error) = follow_unavailable_finding(store, &finding, actor, now) {
            notify(error, Some(&finding.prd_id));
        }
    }
}

pub(crate) fn follow_unavailable_finding(
    store: &Store,
    finding: &ClosingFindingView,
    actor: &ActorId,
    now: Timestamp,
) -> Result<(), Refusal> {
    if finding.status == ClosingFindingStatus::Linked
        && let Some(task_id) = &finding.linked_task_id
        && let Some(review) = store.current_closing_review(&finding.prd_id)?
        && review.review_id == finding.review_id
        && review.status == ClosingReviewStatus::Completed
    {
        reroute_unavailable_task(
            store,
            &review,
            finding,
            &store.get_task(task_id)?,
            actor,
            now,
            &mut ClosingFindingWatchReport::default(),
        )?;
    }
    Ok(())
}

fn reroute_unavailable_task(
    store: &Store,
    review: &ClosingReviewView,
    finding: &ClosingFindingView,
    task: &TaskView,
    actor: &ActorId,
    now: Timestamp,
    report: &mut ClosingFindingWatchReport,
) -> Result<bool, Refusal> {
    if !matches!(
        task.status,
        TaskStatus::Withdrawn | TaskStatus::Blocked | TaskStatus::Closed
    ) {
        return Ok(false);
    }
    let linked_task_id = &task.task_id;
    if task.closing_review {
        let dispute = task
            .block_reason
            .as_deref()
            .filter(|_| task.status == TaskStatus::Blocked)
            .map(|reason| sanitize_untrusted_text(reason, MAX_FINDING_REASON_BYTES, "disputed"));
        record_finding_status_update(
            store,
            finding,
            ClosingFindingStatus::AwaitingOwner,
            Some(format!(
                "corrective task {} was {}; awaiting owner decision",
                linked_task_id, task.status
            )),
            dispute.as_ref().map(|_| linked_task_id.clone()),
            dispute,
            actor,
            now,
        )?;
    } else {
        let (task_id, reused_existing) = ensure_corrective_task_for_finding(
            store,
            review,
            finding,
            TaskPriority::Low,
            &store.list_tasks_for_prd(&review.prd_id)?,
            actor,
            now,
        )?;
        let status_reason = format!(
            "linked task {} was {}; routed to corrective task {}",
            linked_task_id, task.status, task_id
        );
        record_finding_status_update(
            store,
            finding,
            ClosingFindingStatus::Linked,
            Some(status_reason),
            Some(task_id.clone()),
            None,
            actor,
            now,
        )?;
        if !reused_existing {
            report.created_tasks.push(task_id.clone());
        }
        report.waiting_count += 1;
        report
            .actions
            .push(ClosingFindingWatchAction::ReplacedUnavailableLinkedTask {
                review_id: finding.review_id.clone(),
                finding_id: finding.finding_id.clone(),
                previous_task_id: linked_task_id.clone(),
                task_id,
                reused_existing,
            });
    }
    Ok(true)
}

pub(crate) fn poll_selected_findings(
    store: &Store,
    repo_dir: &Path,
    main_ref: &str,
    config: &ClosingVerificationConfig,
    actor: &ActorId,
    now: Timestamp,
    selected: Option<&PrdId>,
) -> Result<ClosingFindingWatchReport, Refusal> {
    crate::require_not_closing_process("closing:watch_findings")?;
    let reviews = match selected {
        Some(prd_id) => store.current_closing_review(prd_id)?.into_iter().collect(),
        None => store.list_closing_reviews(None)?,
    };
    let active_reviews: BTreeMap<String, ClosingReviewView> = reviews
        .into_iter()
        .filter(|r| r.status != ClosingReviewStatus::Superseded)
        .map(|r| (r.review_id.clone(), r))
        .collect();
    if active_reviews.is_empty() {
        return Ok(ClosingFindingWatchReport::default());
    }

    let all_tasks = store.list_tasks()?;
    let tasks_by_id: BTreeMap<TaskId, &TaskView> =
        all_tasks.iter().map(|t| (t.task_id.clone(), t)).collect();

    let selected_review = selected.and_then(|_| active_reviews.keys().next().map(String::as_str));
    let mut linked_findings: Vec<ClosingFindingView> = store
        .list_closing_findings(selected_review)?
        .into_iter()
        .filter(|f| {
            f.status == ClosingFindingStatus::Linked
                && f.linked_task_id.is_some()
                && active_reviews.contains_key(&f.review_id)
        })
        .collect();
    linked_findings.sort_by(|a, b| {
        a.review_id
            .cmp(&b.review_id)
            .then_with(|| a.finding_id.cmp(&b.finding_id))
    });

    let mut report = ClosingFindingWatchReport::default();
    let verify_ctx = VerifyLandedContext {
        store,
        repo_dir,
        config,
        actor,
        now,
    };

    for finding in linked_findings {
        let Some(review) = active_reviews.get(&finding.review_id) else {
            continue;
        };
        let Some(ref linked_task_id) = finding.linked_task_id else {
            continue;
        };
        let task = tasks_by_id.get(linked_task_id).copied();
        if let Some(task) = task
            && reroute_unavailable_task(store, review, &finding, task, actor, now, &mut report)?
        {
            continue;
        }
        // Only verify a completed fix once that specific task has landed.
        let landed = match task {
            Some(task) if task.status == TaskStatus::Done => {
                resolve_landed_commit_for_task(store, repo_dir, main_ref, linked_task_id)?
            }
            _ => None,
        };
        let (Some(task), Some(landed_commit)) = (task, landed) else {
            report.waiting_count += 1;
            report
                .actions
                .push(ClosingFindingWatchAction::WaitingForTask {
                    review_id: finding.review_id,
                    finding_id: finding.finding_id,
                    task_id: linked_task_id.clone(),
                });
            continue;
        };

        // Escalate setup errors and inconclusive runs once, without reopening a completed task.
        let run =
            match verify_finding_on_landed_commit(&verify_ctx, review, &finding, &landed_commit) {
                Ok(run) => run,
                Err(err) => {
                    let detail = sanitize_untrusted_text(
                        err.detail().unwrap_or_else(|| err.message()),
                        MAX_FINDING_REASON_BYTES,
                        "closing verification error",
                    );
                    let mut failed = CountedTestRunResult {
                        test_count: Some(0),
                        ..CountedTestRunResult::unavailable(&detail)
                    };
                    // Even failure to record the check must not suppress the owner notification.
                    if record_verification_test_run(
                        store,
                        review,
                        &finding,
                        &landed_commit,
                        &failed,
                        actor,
                        now,
                    )
                    .is_err()
                    {
                        failed
                            .reason
                            .push_str(" (could not record verification evidence)");
                    }
                    failed
                }
            };
        if run.outcome == CheckOutcomeKind::CouldNotRun {
            let detail = sanitize_untrusted_text(
                &run.reason,
                MAX_FINDING_REASON_BYTES,
                "closing verification could not run",
            );
            let status_reason = sanitize_untrusted_text(
                &format!(
                    "closing verification could not run on landed commit {landed_commit}: {detail}"
                ),
                MAX_FINDING_REASON_BYTES,
                "closing verification could not run",
            );
            record_finding_status_update(
                store,
                &finding,
                ClosingFindingStatus::AwaitingOwner,
                Some(status_reason),
                None,
                None,
                actor,
                now,
            )?;
            report
                .actions
                .push(ClosingFindingWatchAction::VerificationError {
                    review_id: finding.review_id,
                    finding_id: finding.finding_id,
                    task_id: linked_task_id.clone(),
                    landed_commit,
                    detail,
                });
            continue;
        }

        if run.outcome == CheckOutcomeKind::Passed && run.test_count.unwrap_or(0) >= 1 {
            record_finding_status_update(
                store,
                &finding,
                ClosingFindingStatus::Resolved,
                Some(format!(
                    "original reviewer test passed on landed commit {landed_commit}"
                )),
                Some(linked_task_id.clone()),
                None,
                actor,
                now,
            )?;
            report.resolved_count += 1;
            report
                .actions
                .push(ClosingFindingWatchAction::ResolvedOnLandedCommit {
                    review_id: finding.review_id,
                    finding_id: finding.finding_id,
                    task_id: linked_task_id.clone(),
                    landed_commit,
                });
        } else if !task.closing_review {
            let (task_id, reused_existing) = ensure_corrective_task_for_finding(
                store,
                review,
                &finding,
                TaskPriority::Low,
                &all_tasks,
                actor,
                now,
            )?;
            let status_reason = sanitize_untrusted_text(
                &format!(
                    "linked task {} landed at {} without fixing finding ({}); routed to corrective task {}",
                    linked_task_id, landed_commit, run.reason, task_id
                ),
                MAX_FINDING_REASON_BYTES,
                "linked task landed without fixing finding",
            );
            record_finding_status_update(
                store,
                &finding,
                ClosingFindingStatus::Linked,
                Some(status_reason),
                Some(task_id.clone()),
                None,
                actor,
                now,
            )?;
            if !reused_existing {
                report.created_tasks.push(task_id.clone());
            }
            report.waiting_count += 1;
            report
                .actions
                .push(ClosingFindingWatchAction::CreatedTaskAfterFailedLinkedFix {
                    review_id: finding.review_id,
                    finding_id: finding.finding_id,
                    linked_task_id: linked_task_id.clone(),
                    landed_commit,
                    task_id,
                    reused_existing,
                });
        } else {
            let reopen_reason = sanitize_untrusted_text(
                &format!(
                    "closing verification failed on landed commit {landed_commit} ({}): {}",
                    run.reason, run.output_extract
                ),
                1800,
                "closing verification failed on landed commit",
            );
            let _ = store.reject_done_task(linked_task_id, &reopen_reason, actor.clone(), now)?;
            let status_reason = sanitize_untrusted_text(
                &format!(
                    "original reviewer test failed on landed commit {landed_commit} ({}); reopened {linked_task_id} to ready",
                    run.reason
                ),
                MAX_FINDING_REASON_BYTES,
                "original reviewer test failed on landed commit",
            );
            record_finding_status_update(
                store,
                &finding,
                ClosingFindingStatus::Linked,
                Some(status_reason),
                Some(linked_task_id.clone()),
                None,
                actor,
                now,
            )?;
            report.reopened_tasks.push(linked_task_id.clone());
            report.waiting_count += 1;
            report
                .actions
                .push(ClosingFindingWatchAction::ReopenedCorrectiveTask {
                    review_id: finding.review_id,
                    finding_id: finding.finding_id,
                    task_id: linked_task_id.clone(),
                    landed_commit,
                });
        }
    }

    Ok(report)
}

/// Apply an explicit owner decision (`FixIt` or `LeaveIt`) to an `AwaitingOwner` closing finding
/// (`R011`, `R014`).
///
/// Refuses decisions on findings that have already been resolved, left by the owner, linked,
/// unconfirmed, or whose parent closing review has been `Superseded`.
pub fn apply_closing_owner_decision(
    store: &Store,
    review_id: &str,
    finding_id: &str,
    decision: ClosingOwnerDecisionKind,
    reason: &str,
    actor: &ActorId,
    now: Timestamp,
) -> Result<ClosingOwnerDecisionOutcome, Refusal> {
    crate::require_not_closing_process("closing:owner_decision")?;
    let trimmed = reason.trim();
    if trimmed.is_empty() {
        return Err(Refusal::new(RefusalKind::InvalidInput)
            .with_detail("owner decision reason is required"));
    }
    let safe_reason = sanitize_untrusted_text(trimmed, MAX_FINDING_REASON_BYTES, "owner decision");
    let (status, task_id) = store
        .apply_closing_owner_decision_atomic(
            review_id,
            finding_id,
            decision,
            &safe_reason,
            actor.clone(),
            now,
        )
        .map_err(|err| match err {
            anvil_store::StoreError::InvalidCheckResult { reason }
            | anvil_store::StoreError::InvalidTaskRevision { reason, .. } => {
                Refusal::new(RefusalKind::InvalidInput).with_detail(reason)
            }
            anvil_store::StoreError::Core(core_err) => {
                Refusal::new(RefusalKind::InvalidInput).with_detail(core_err.to_string())
            }
            other => Refusal::from(other),
        })?;
    Ok(ClosingOwnerDecisionOutcome {
        review_id: review_id.to_owned(),
        finding_id: finding_id.to_owned(),
        decision,
        status,
        task_id,
    })
}

fn ensure_corrective_task_for_finding(
    store: &Store,
    review: &ClosingReviewView,
    finding: &ClosingFindingView,
    priority: TaskPriority,
    all_tasks: &[TaskView],
    actor: &ActorId,
    now: Timestamp,
) -> Result<(TaskId, bool), Refusal> {
    if let Some(existing) = corrective_tasks(review, finding, all_tasks)
        .find(|task| !matches!(task.status, TaskStatus::Closed | TaskStatus::Withdrawn))
    {
        return Ok((existing.task_id.clone(), true));
    }
    let task_id = create_corrective_task(
        store,
        review,
        finding,
        priority,
        vec![finding.test_command.clone()],
        actor,
        now,
    )?;
    Ok((task_id, false))
}

fn corrective_tasks<'a>(
    review: &'a ClosingReviewView,
    finding: &ClosingFindingView,
    tasks: &'a [TaskView],
) -> impl Iterator<Item = &'a TaskView> {
    let marker = closing_finding_marker(&review.review_id, &finding.finding_id);
    tasks.iter().filter(move |task| {
        task.closing_review
            && task.prd_id == review.prd_id
            && task.description.lines().next() == Some(marker.as_str())
    })
}

fn create_corrective_task(
    store: &Store,
    review: &ClosingReviewView,
    finding: &ClosingFindingView,
    priority: TaskPriority,
    checks: Vec<String>,
    actor: &ActorId,
    now: Timestamp,
) -> Result<TaskId, Refusal> {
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
            priority,
            checks,
            files: Vec::new(),
            actor: actor.clone(),
            now,
        },
    )?;
    Ok(added.task_id)
}

fn resolve_landed_commit_for_task(
    store: &Store,
    repo_dir: &Path,
    main_ref: &str,
    task_id: &TaskId,
) -> Result<Option<String>, Refusal> {
    let main_oid = resolve_ref_oid(repo_dir, main_ref);
    let Some(main_oid) = main_oid else {
        return Ok(None);
    };
    let landing = inspect_task_landing(store, repo_dir, main_ref, task_id)?;
    if !landing.landed {
        return Ok(None);
    }
    if let Some(commit) = landing.matched_commit
        && is_git_ancestor(repo_dir, &commit, &main_oid)
    {
        return Ok(Some(commit));
    }
    if landing.manual {
        return Ok(Some(main_oid));
    }
    Ok(None)
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if let Err(_err) = fs::remove_dir_all(&self.0) {}
    }
}

struct VerifyLandedContext<'a> {
    store: &'a Store,
    repo_dir: &'a Path,
    config: &'a ClosingVerificationConfig,
    actor: &'a ActorId,
    now: Timestamp,
}

fn verify_finding_on_landed_commit(
    ctx: &VerifyLandedContext<'_>,
    review: &ClosingReviewView,
    finding: &ClosingFindingView,
    landed_commit: &str,
) -> Result<CountedTestRunResult, Refusal> {
    let parsed_cmd = parse_counted_test_command(&finding.test_command)
        .map_err(|reason| Refusal::new(RefusalKind::InvalidInput).with_detail(reason))?;

    let paths = ClosingReviewPaths::for_state_dir(ctx.store.state_dir());
    ensure_private_dir(&paths.root_dir, "closing root")?;
    let _run_lock = acquire_closing_file_lock(&paths.run_lock_path, "closing-run.lock")?;
    ensure_private_dir(&paths.runs_dir, "closing runs dir")?;
    ensure_private_dir(&paths.build_dir, "closing build_dir")?;
    let _ = enforce_closing_build_dir_limit(&paths.build_dir, DEFAULT_MAX_BUILD_DIR_BYTES)?;

    let verify_root = paths.verification_dir(&review.review_id)?;
    if fs::symlink_metadata(&verify_root)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(Refusal::new(RefusalKind::IoError).with_detail(format!(
            "refusing symlinked closing verification directory {}",
            verify_root.display()
        )));
    }
    if verify_root.exists() {
        fs::remove_dir_all(&verify_root).map_err(|err| {
            Refusal::new(RefusalKind::IoError).with_detail(format!(
                "reset closing verification dir {}: {err}",
                verify_root.display()
            ))
        })?;
    }
    anvil_core::fs_safe::create_private_dir(&verify_root).map_err(|err| {
        Refusal::new(RefusalKind::IoError).with_detail(format!(
            "create closing verification dir {}: {err}",
            verify_root.display()
        ))
    })?;
    let _guard = TempDirGuard(verify_root.clone());

    let copy_dir = verify_root.join("copy");
    anvil_core::fs_safe::create_private_dir(&copy_dir).map_err(|err| {
        Refusal::new(RefusalKind::IoError).with_detail(format!(
            "create closing verification copy {}: {err}",
            copy_dir.display()
        ))
    })?;

    materialize_isolated_commit_copy(ctx.repo_dir, &copy_dir, landed_commit)?;

    let (original_commit, restored) =
        if let Some(test_commit_ref) = finding.test_commit_ref.as_deref() {
            restore_reviewer_test_files_onto_copy(ctx.repo_dir, &copy_dir, review, test_commit_ref)?
        } else {
            (review.integrated_commit.clone(), BTreeSet::new())
        };

    comparison::check_repair_inputs(
        ctx.repo_dir,
        &parsed_cmd,
        &review.integrated_commit,
        &restored,
        landed_commit,
    )?;
    let build_dir = verify_root.join("build");
    ensure_private_dir(&build_dir, "repair build directory")?;
    let workspace = ClosingReviewWorkspace {
        review_id: review.review_id.clone(),
        prd_id: review.prd_id.clone(),
        integrated_commit: landed_commit.to_owned(),
        base_commit: None,
        run_dir: verify_root.clone(),
        copy_dir,
        build_dir,
        instructions_path: verify_root.join("INSTRUCTIONS.md"),
        approved_prd_path: verify_root.join("APPROVED_PRD.md"),
        combined_diff_path: verify_root.join("COMBINED_DIFF.patch"),
        context_path: verify_root.join("CONTEXT.md"),
        findings_path: verify_root.join("findings.json"),
        build_dir_cleared: false,
    };

    let confirmations: Vec<_> = ctx
        .store
        .list_closing_finding_tests(Some(&review.review_id), Some(&finding.finding_id))?
        .into_iter()
        .filter(|test| test.phase == ClosingFindingTestPhase::Confirmation)
        .collect();
    let run_repair = |replay| {
        execute_counted_test_once(
            ctx.store.state_dir(),
            &workspace,
            &parsed_cmd,
            ctx.config.timeout_secs,
            ctx.config,
            Some(replay),
        )
    };
    let reproduce = || recover_historical_failure(ctx, &workspace, &parsed_cmd, &original_commit);
    let mut run = if parsed_cmd.runner == TestRunnerKind::CargoTest {
        let identity = match historical_cargo_identity(
            &confirmations,
            &finding.test_command,
            &original_commit,
        )? {
            Some(digest) => digest,
            None => reproduce()?.test,
        };
        run_repair(Replay::Cargo(CargoReplay {
            repo_dir: ctx.repo_dir,
            original_commit: &original_commit,
            identity: &identity,
            run_dir: &workspace.run_dir,
        }))
    } else if let Some(proof) = recorded_assertion(
        &confirmations,
        &finding.test_command,
        &original_commit,
        parsed_cmd.runner,
    )? {
        run_repair(Replay::Identified(proof))
    } else {
        let failure = reproduce()?;
        execute_identity_check(
            ctx.store.state_dir(),
            &workspace,
            &parsed_cmd,
            ctx.config.timeout_secs,
            ctx.config,
            &failure,
        )
    };
    if matches!(
        run.outcome,
        CheckOutcomeKind::Passed | CheckOutcomeKind::CheckFailed
    ) && confirmations
        .iter()
        .any(|c| c.test_count.is_some() && c.test_count != run.test_count)
    {
        run = CountedTestRunResult::unavailable("the original test count changed during replay");
    }
    if matches!(
        run.outcome,
        CheckOutcomeKind::NoTestsRan | CheckOutcomeKind::TimedOut
    ) {
        run.outcome = CheckOutcomeKind::CouldNotRun;
    }
    record_verification_test_run(
        ctx.store,
        review,
        finding,
        landed_commit,
        &run,
        ctx.actor,
        ctx.now,
    )?;
    Ok(run)
}

fn recorded_assertion(
    confirmations: &[anvil_store::ClosingFindingTestView],
    command: &str,
    original_commit: &str,
    runner: TestRunnerKind,
) -> Result<Option<identity::Proof>, Refusal> {
    // Older reports did not record a stable identity. They need a fresh double
    // reproduction on the retained commit before any repair can be credited.
    if !confirmations
        .iter()
        .any(|run| run.output_extract.starts_with(identity::PREFIX))
    {
        return Ok(None);
    }
    let [first, second] = confirmation_outputs(
        confirmations,
        command,
        original_commit,
        identity::failure_exit(runner),
    )?;
    if first == second
        && let Some(proof) = identity::Proof::decode(first)
    {
        return Ok(Some(proof));
    }
    Err(Refusal::new(RefusalKind::InvalidInput).with_detail("inconsistent test assertion identity"))
}

fn recover_historical_failure(
    ctx: &VerifyLandedContext<'_>,
    workspace: &ClosingReviewWorkspace,
    parsed_cmd: &ParsedCountedTestCommand,
    original_commit: &str,
) -> Result<CountedFailure, Refusal> {
    // Older records lack a digest. Keep both attempts separate from the repair checkout.
    let reproduce = |directory: &str| -> Result<CountedTestRunResult, Refusal> {
        let original = ClosingReviewWorkspace {
            copy_dir: workspace.run_dir.join(directory),
            build_dir: workspace.run_dir.join(format!("{directory}-build")),
            integrated_commit: original_commit.to_owned(),
            ..workspace.clone()
        };
        ensure_private_dir(&original.copy_dir, "original test copy")?;
        ensure_private_dir(&original.build_dir, "original test build directory")?;
        materialize_isolated_commit_copy(ctx.repo_dir, &original.copy_dir, original_commit)?;
        Ok(execute_counted_test_once(
            ctx.store.state_dir(),
            &original,
            parsed_cmd,
            ctx.config.timeout_secs,
            ctx.config,
            None,
        ))
    };
    let first = reproduce("original-1")?;
    if first.same_failure(&reproduce("original-2")?)
        && let Some(failure) = first.counted_failure
    {
        return Ok(failure);
    }
    Err(Refusal::new(RefusalKind::InvalidInput)
        .with_detail("the original runs did not reproduce the same assertion"))
}

fn record_verification_test_run(
    store: &Store,
    review: &ClosingReviewView,
    finding: &ClosingFindingView,
    landed_commit: &str,
    run: &CountedTestRunResult,
    actor: &ActorId,
    now: Timestamp,
) -> Result<(), Refusal> {
    let prior_tests =
        store.list_closing_finding_tests(Some(&review.review_id), Some(&finding.finding_id))?;
    let next_run_number = prior_tests
        .iter()
        .filter(|t| t.phase == ClosingFindingTestPhase::Verification)
        .map(|t| t.run_number)
        .max()
        .unwrap_or(0)
        .saturating_add(1);
    let _ = store.record_closing_finding_test(
        ClosingFindingTestRecordedData {
            review_id: review.review_id.clone(),
            finding_id: finding.finding_id.clone(),
            prd_id: finding.prd_id.clone(),
            phase: ClosingFindingTestPhase::Verification,
            run_number: next_run_number,
            commit_sha: landed_commit.to_owned(),
            command: finding.test_command.clone(),
            outcome: run.outcome,
            exit_code: run.exit_code,
            test_count: run.test_count,
            output_extract: run.output_extract.clone(),
            duration_ms: run.duration_ms,
        },
        actor.clone(),
        now,
    )?;
    Ok(())
}

fn restore_reviewer_test_files_onto_copy(
    repo_dir: &Path,
    copy_dir: &Path,
    review: &ClosingReviewView,
    test_commit_ref: &str,
) -> Result<(String, BTreeSet<String>), Refusal> {
    if !test_commit_ref.starts_with("refs/anvil/closing/")
        || test_commit_ref.contains("..")
        || test_commit_ref
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(Refusal::new(RefusalKind::InvalidInput).with_detail(format!(
            "invalid closing test commit ref `{}`",
            sanitize_untrusted_text(test_commit_ref, 128, "invalid")
        )));
    }
    let test_commit_oid = resolve_ref_oid(repo_dir, &format!("{test_commit_ref}^{{commit}}"))
        .ok_or_else(|| {
            Refusal::new(RefusalKind::NotFound).with_detail(format!(
                "retained reviewer test ref `{test_commit_ref}` could not be resolved"
            ))
        })?;
    let mut restored = BTreeSet::new();
    for (path, mode) in reviewer_test_changes(repo_dir, review, &test_commit_oid)? {
        let rel_path = path.as_str();
        if !is_closing_test_path(rel_path) {
            return Err(Refusal::new(RefusalKind::InvalidInput).with_detail(format!(
                "refusing to restore non-test file `{rel_path}` from reviewer test commit"
            )));
        }

        let target = copy_dir.join(rel_path);
        ensure_no_symlink_components(copy_dir, Path::new(rel_path))?;

        if mode == "000000" {
            if fs::symlink_metadata(&target).is_ok() {
                fs::remove_file(&target).map_err(|err| {
                    Refusal::new(RefusalKind::IoError).with_detail(format!(
                        "remove reviewer-deleted test file {}: {err}",
                        target.display()
                    ))
                })?;
            }
            continue;
        }

        if mode != "100644" && mode != "100755" {
            return Err(Refusal::new(RefusalKind::InvalidInput).with_detail(format!(
                "refusing non-regular file mode `{mode}` for reviewer test file `{rel_path}`"
            )));
        }

        let show_out = git_command(repo_dir)
            .args(["show", &format!("{test_commit_oid}:{rel_path}")])
            .output()
            .map_err(|err| {
                Refusal::new(RefusalKind::IoError).with_detail(format!(
                    "read reviewer test blob `{rel_path}` failed: {err}"
                ))
            })?;
        if !show_out.status.success() {
            return Err(
                Refusal::new(RefusalKind::GitCommandFailed).with_detail(format!(
                    "git show `{test_commit_oid}:{rel_path}` failed: {}",
                    sanitize_notice_fallback_field(&String::from_utf8_lossy(&show_out.stderr), 160)
                )),
            );
        }

        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|err| {
                Refusal::new(RefusalKind::IoError).with_detail(format!(
                    "create parent directory for reviewer test `{rel_path}` failed: {err}"
                ))
            })?;
        }
        fs::write(&target, &show_out.stdout).map_err(|err| {
            Refusal::new(RefusalKind::IoError).with_detail(format!(
                "write restored reviewer test `{rel_path}` failed: {err}"
            ))
        })?;
        #[cfg(unix)]
        if mode == "100755" {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).map_err(|err| {
                Refusal::new(RefusalKind::IoError).with_detail(format!(
                    "set executable mode on restored reviewer test `{rel_path}` failed: {err}"
                ))
            })?;
        }
        restored.insert(path);
    }

    Ok((test_commit_oid, restored))
}

fn validate_safe_relative_test_path(rel_path: &str) -> Result<(), Refusal> {
    if rel_path.is_empty()
        || rel_path.starts_with('/')
        || rel_path
            .chars()
            .any(|c| c.is_control() || is_bidi_control(c))
        || rel_path.contains('\\')
    {
        return Err(Refusal::new(RefusalKind::InvalidInput).with_detail(format!(
            "unsafe reviewer test path `{}`",
            sanitize_untrusted_text(rel_path, 128, "invalid")
        )));
    }
    for comp in Path::new(rel_path).components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(Refusal::new(RefusalKind::InvalidInput).with_detail(format!(
                "unsafe path component in reviewer test path `{}`",
                sanitize_untrusted_text(rel_path, 128, "invalid")
            )));
        }
    }
    Ok(())
}

fn ensure_no_symlink_components(root: &Path, rel: &Path) -> Result<(), Refusal> {
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            if let Ok(meta) = fs::symlink_metadata(&cur)
                && meta.file_type().is_symlink()
            {
                return Err(Refusal::new(RefusalKind::InvalidInput).with_detail(format!(
                    "refusing symlink in closing verification copy at {}",
                    cur.display()
                )));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod fixture_tests;
