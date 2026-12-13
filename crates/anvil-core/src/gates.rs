//! Shared preview/enforcing evidence gate (`evidence_complete` + `evaluate_claims`),
//! anti-gaming proof guards (`pytest --collect-only` / `--co`, double-submit conflict),
//! and structured `N >= 3` independent reviewer receipt validation (`R006`, `A005`, `OQ003`, `T005`).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::assertions::{AssertionResult, evaluate_assertions};
use crate::ids::{ActorId, ClaimId, ProofId, TaskId};
use crate::models::{
    AcceptanceDecision, DelegatedApprovalPolicy, EvidenceBundle, MIN_DELEGATED_REVIEW_RECEIPTS,
    ProofKind, VerificationContract, VerifiedProof,
};
use crate::packets::RequiredProofSpec;
use crate::prd_parser::{ArtifactAssertion, TaskClaimSpec};
use crate::transitions::ReviewerReceiptRef;

/// Shared test-runner command phrases recognized by both the evidence gate (`evidence_complete`,
/// `gate-check`) and coalesced `hook post-bash` capture (`R006`, `R017`).
pub const TEST_RUNNERS: &[&str] = &[
    "pytest",
    "cargo test",
    "npm test",
    "npx jest",
    "bun test",
    "vitest",
    "pnpm test",
    "yarn test",
    "python -m pytest",
    "python -m unittest",
    "go test",
    "mvn test",
    "gradle test",
    "make test",
    "uv run pytest",
];

/// Shared static-analysis / lint / typecheck verification runners recognized alongside
/// [`TEST_RUNNERS`] by [`is_verification_command`] (`R017`).
pub const VERIFICATION_LINT_RUNNERS: &[&str] = &[
    "cargo clippy",
    "ruff check",
    "mypy",
    "tsc --noemit",
    "eslint",
];

const INTENT_FAMILIES: &[(&str, &[&str])] = &[
    ("candidate", &["candidate"]),
    (
        "a/b comparison",
        &[
            "a/b",
            "a-b test",
            "ab test",
            "compare",
            "comparison",
            "versus",
        ],
    ),
    ("benchmark", &["benchmark"]),
    ("migration", &["migration", "migrate"]),
    ("deploy", &["deploy"]),
    ("live", &["live"]),
    ("security", &["security"]),
];

/// Role submitted evidence is allowed to play in satisfying completion claims.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceCategory {
    /// Standard completion evidence (eligible to satisfy completion claims).
    #[default]
    Completion,
    /// Diagnostic observation only; NEVER satisfies completion claims.
    Diagnostic,
    /// Environmental/external blocker record; NEVER satisfies completion claims.
    Blocked,
    /// Advisory context only; NEVER satisfies completion claims.
    Advisory,
    /// High-assurance promotion-grade evidence (eligible to satisfy completion claims).
    PromotionQuality,
}

/// Per-claim verdict severity (ordered worst -> best: Failed < Blocked < Incomplete < DiagnosticOnly < Passed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimVerdictStatus {
    /// Machine-derived contradiction (assertion failure, escape, or unknown stage).
    Failed,
    /// Evidence declared blocked; claim unproven.
    Blocked,
    /// Required proof unsatisfied, artifact missing, or unbacked named claim.
    Incomplete,
    /// Requirements passed structurally, but evidence category is diagnostic/advisory only.
    DiagnosticOnly,
    /// Every bound requirement satisfied on completion/promotion_quality evidence.
    Passed,
}

/// Gate execution mode — both preview and enforcing call the exact same underlying predicate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateMode {
    /// Advisory pre-approval preview (read-only).
    AdvisoryPreview,
    /// Enforcing `apply --approve` gate.
    EnforcingApply,
}

/// Typed errors for anti-gaming double-submit checks and gate policy validation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum GateError {
    /// Double-submit attempted with a conflicting `evidence_id` or different digest for the same ID.
    #[error("conflicting evidence submission on claim '{claim_id}': {reason}")]
    ConflictingEvidenceSubmission {
        /// Active claim ID.
        claim_id: ClaimId,
        /// Human-readable conflict reason.
        reason: String,
    },
}

/// Outcome of checking a new submission against an existing submission on the same attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DoubleSubmitOutcome {
    /// Fresh submission (no prior record on this attempt).
    Fresh,
    /// Exact idempotent replay (identical `evidence_id` AND identical `evidence_digest`).
    IdempotentReplay,
}

/// Prior evidence record on the same claim/attempt used for double-submit anti-gaming detection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PriorEvidenceSubmission {
    /// Claim ID of the attempt.
    pub claim_id: ClaimId,
    /// Recorded evidence submission ID.
    pub evidence_id: String,
    /// Canonical evidence bundle digest (64 lowercase hex).
    pub evidence_digest: String,
}

/// Complete evidence submission envelope evaluated by the shared gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceGateSubmission {
    /// Submission identifier (for double-submit conflict detection).
    pub evidence_id: String,
    /// Claim ID bound to this submission.
    pub claim_id: ClaimId,
    /// Submitting actor.
    pub submitted_by: ActorId,
    /// Evidence category taxonomy (`completion` default).
    pub category: EvidenceCategory,
    /// Submitted typed proof bundle.
    pub bundle: EvidenceBundle,
    /// Optional independent countersigned verification proof.
    pub verified_proof: Option<VerifiedProof>,
    /// Legacy command strings reported by caller.
    pub commands_run: Vec<String>,
    /// Reported changed files.
    pub files_changed: Vec<String>,
    /// Optional pull request URL.
    pub pr_url: Option<String>,
    /// Optional output excerpt / summary text.
    pub output_excerpt: Option<String>,
    /// Optional known limitations text.
    pub known_limitations: Option<String>,
}

/// Task evidence contract evaluated by [`evidence_complete`], [`evaluate_claims`],
/// and [`evaluate_evidence_gate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskEvidenceContract {
    /// Task ID.
    pub task_id: TaskId,
    /// Task title (used by advisory `lint_intent`).
    pub title: String,
    /// Task description (used by advisory `lint_intent`).
    pub description: String,
    /// Frozen verification contract.
    pub verification: VerificationContract,
    /// Explicit typed required proofs (optional claim binding via `claim`).
    pub required_proofs: Vec<ClaimBoundProofRequirement>,
    /// Legacy free-text required evidence checklist items.
    pub required_evidence: Vec<String>,
    /// Declared named task claims (`**Claims:**`).
    pub claims: Vec<TaskClaimSpec>,
    /// Declared JSON artifact assertions (`**Artifact assertions:**`).
    pub artifact_assertions: Vec<ArtifactAssertion>,
    /// Whether strict evidence gating is enabled (true by default).
    pub strict_evidence: bool,
}

/// Typed required proof bound optionally to a named task claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimBoundProofRequirement {
    /// Underlying proof specification.
    pub spec: RequiredProofSpec,
    /// Optional bound claim ID (`None` binds to the implicit task-level `""` claim).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<String>,
}

/// Detailed missing-evidence breakdown returned by [`evidence_complete`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceCompletenessReport {
    /// True iff zero legacy, typed-proof, or anti-gaming failures occurred.
    pub passed: bool,
    /// Missing legacy free-text evidence items.
    #[serde(default)]
    pub legacy_missing: Vec<String>,
    /// Missing typed proof labels / required commands.
    #[serde(default)]
    pub proof_missing: Vec<String>,
    /// Rejected anti-gaming proof commands (for example, `pytest --collect-only` / `--co`).
    #[serde(default)]
    pub rejected_gaming_commands: Vec<String>,
    /// Deduplicated combined missing items.
    #[serde(default)]
    pub missing: Vec<String>,
}

/// Gate verdict for a single claim (named claim ID or `""` for implicit task-level claim).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimVerdict {
    /// Claim ID (`""` represents the implicit task-level claim).
    pub claim: String,
    /// Computed verdict status.
    pub verdict: ClaimVerdictStatus,
    /// Structural/artifact missing descriptions.
    #[serde(default)]
    pub missing: Vec<String>,
    /// Unsatisfied typed proof labels.
    #[serde(default)]
    pub proof_missing: Vec<String>,
    /// Machine-derived contradiction failures.
    #[serde(default)]
    pub failures: Vec<String>,
}

/// Aggregate per-claim verdict across a task's evidence contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateVerdict {
    /// Worst per-claim verdict across `claims`.
    pub overall: ClaimVerdictStatus,
    /// Per-claim verdicts in deterministic declaration order.
    pub claims: Vec<ClaimVerdict>,
    /// Raw assertion results evaluated under `project_root`.
    #[serde(default)]
    pub assertion_results: Vec<AssertionResult>,
}

impl GateVerdict {
    /// Return all claims whose verdict is not [`ClaimVerdictStatus::Passed`].
    #[must_use]
    pub fn unproven(&self) -> Vec<&ClaimVerdict> {
        self.claims
            .iter()
            .filter(|c| c.verdict != ClaimVerdictStatus::Passed)
            .collect()
    }

    /// Return unproven claims that unconditionally block approval (all named claims, plus
    /// any implicit-claim contradiction, artifact/structural gap, blocked, or diagnostic_only verdict).
    #[must_use]
    pub fn enforceable_unproven(&self) -> Vec<&ClaimVerdict> {
        self.claims
            .iter()
            .filter(|c| {
                c.verdict != ClaimVerdictStatus::Passed
                    && (!c.claim.is_empty()
                        || !c.failures.is_empty()
                        || !c.missing.is_empty()
                        || matches!(
                            c.verdict,
                            ClaimVerdictStatus::Blocked | ClaimVerdictStatus::DiagnosticOnly
                        ))
            })
            .collect()
    }
}

/// Unified report returned identically by [`preview_evidence_gate`] and [`enforce_evidence_gate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceGateReport {
    /// Invocation mode (`advisory_preview` vs. `enforcing_apply`).
    pub mode: GateMode,
    /// Authoritative pass/fail decision (identical across preview and enforcing modes!).
    pub passed: bool,
    /// Completeness gate report (`evidence_complete`).
    pub completeness: EvidenceCompletenessReport,
    /// Per-claim contract evaluation (`evaluate_claims`).
    pub claim_verdict: GateVerdict,
    /// Deduplicated blocking reasons (empty iff `passed == true`).
    #[serde(default)]
    pub blocking_reasons: Vec<String>,
    /// Advisory intent-mismatch warnings (never block).
    #[serde(default)]
    pub advisory_warnings: Vec<String>,
}

/// Structured independent reviewer receipt wrapping [`ReviewerReceiptRef`] with optional notes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewerReceipt {
    /// Core target-bound reviewer receipt reference (`T002`).
    pub receipt: ReviewerReceiptRef,
    /// Optional concise reviewer summary or finding notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

/// Typed rejection code for an invalid or insufficient delegated review receipt set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptViolationCode {
    /// Delegated approval policy is disabled (`enabled = false`); explicit human confirmation required.
    PolicyDisabled,
    /// Campaign policy identifier is missing or blank.
    MissingPolicyId,
    /// Receipt targets a different task ID than the attempt under review.
    TargetTaskMismatch,
    /// Receipt targets a different claim ID than the attempt under review.
    TargetClaimMismatch,
    /// Receipt targets a different evidence bundle digest than the attempt under review.
    TargetDigestMismatch,
    /// Author attempted to review their own work (`reviewer_id == author`).
    SelfReviewForbidden,
    /// Duplicate `receipt_id` submitted in the receipt set.
    DuplicateReceiptId,
    /// Same reviewer submitted multiple receipts for the same attempt.
    DuplicateReviewer,
    /// Multiple receipts reused the same normalized review angle.
    DuplicateAngle,
    /// Review angle is empty or contains unsafe control characters.
    InvalidAngle,
    /// At least one independent reviewer returned a non-approving (`Rejected`) verdict.
    BlockingVerdict,
    /// Fewer than `N >= 3` valid independent distinct-angle approvals were supplied.
    InsufficientIndependentReceipts,
    /// A policy-required review angle was not covered by an approving receipt.
    MissingRequiredAngle,
}

/// One typed diagnostic explaining why delegated reviewer receipts failed validation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptViolation {
    /// Machine-readable violation code.
    pub code: ReceiptViolationCode,
    /// Optional offending receipt ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub receipt_id: Option<ProofId>,
    /// Human-readable explanation.
    pub message: String,
}

/// Inputs for validating delegated campaign approval receipts (`N >= 3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegatedReviewGateInput {
    /// Non-empty campaign / wave policy ID.
    pub policy_id: String,
    /// Target task ID.
    pub task_id: TaskId,
    /// Target active claim ID.
    pub claim_id: ClaimId,
    /// Author / claim-holder actor ID (forbidden as reviewer).
    pub author: ActorId,
    /// Exact canonical evidence bundle digest (64 lowercase hex).
    pub evidence_digest: String,
    /// Optional explicit set of required review angles (normalized lowercase).
    pub required_angles: Vec<String>,
    /// Candidate independent reviewer receipts.
    pub receipts: Vec<ReviewerReceipt>,
}

/// Deterministic verdict of [`evaluate_delegated_review_receipts`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegatedReviewGateReport {
    /// True iff policy is enabled, zero violations occurred, and `valid_approvals >= required_min_reviews`.
    pub passed: bool,
    /// Enforced minimum independent reviews (`>= 3`).
    pub required_min_reviews: u32,
    /// Count of valid distinct-reviewer, distinct-angle approving receipts.
    pub valid_approvals: usize,
    /// Distinct approved normalized angles.
    #[serde(default)]
    pub approved_angles: Vec<String>,
    /// Distinct independent approving reviewers.
    #[serde(default)]
    pub approved_reviewers: Vec<ActorId>,
    /// Structured violations (empty iff `passed == true`).
    #[serde(default)]
    pub violations: Vec<ReceiptViolation>,
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn push_unique(target: &mut Vec<String>, item: String) {
    if !target.contains(&item) {
        target.push(item);
    }
}

/// True iff `cmd` uses `--collect-only` or `--co` as a standalone CLI flag (anti-gaming guard).
///
/// Linear-time zero-regex tokenizer: matches bare `--co`, `--collect-only`, quoted variants
/// (`'--co'`, `"--collect-only"`), `--co=...`/`--collect-only=...`, and env assignments such as
/// `PYTEST_ADDOPTS=--collect-only` or `PYTEST_ADDOPTS="--co -q"` without false-positiving on
/// legitimate flags such as `--color`, `--config`, `--continue-on-collection-errors`, or `--cov`.
#[must_use]
pub fn is_collect_only_test_command(cmd: &str) -> bool {
    let lower = cmd.to_ascii_lowercase();
    for raw_tok in
        lower.split(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|' | '(' | ')'))
    {
        if raw_tok.is_empty() {
            continue;
        }
        let unquoted = raw_tok.trim_matches(|c| matches!(c, '\'' | '"'));
        if unquoted.starts_with('-') {
            let flag = unquoted.split('=').next().unwrap_or("");
            if flag == "--co" || flag == "--collect-only" {
                return true;
            }
        } else if let Some((_env_key, env_val)) = unquoted.split_once('=') {
            let rhs = env_val.trim_matches(|c| matches!(c, '\'' | '"'));
            let flag = rhs.split('=').next().unwrap_or("");
            if flag == "--co" || flag == "--collect-only" {
                return true;
            }
        }
    }
    false
}

fn is_cmd_left_boundary(byte: u8) -> bool {
    byte.is_ascii_whitespace()
        || matches!(
            byte,
            b'/' | b'\\' | b';' | b'&' | b'|' | b'(' | b'=' | b'\'' | b'"' | b'`'
        )
}

fn is_cmd_right_boundary(byte: u8) -> bool {
    byte.is_ascii_whitespace() || matches!(byte, b';' | b'&' | b'|' | b')' | b'\'' | b'"' | b'`')
}

/// Linear-time word/shell-boundary matcher for a lowercased command phrase (zero regex / ReDoS).
fn contains_runner_phrase(lower_cmd: &str, phrase: &str) -> bool {
    let bytes = lower_cmd.as_bytes();
    let plen = phrase.len();
    if plen == 0 || bytes.len() < plen {
        return false;
    }
    let mut offset = 0;
    while let Some(rel) = lower_cmd[offset..].find(phrase) {
        let start = offset + rel;
        let end = start + plen;
        let left_ok = start == 0 || is_cmd_left_boundary(bytes[start - 1]);
        let right_ok = end == bytes.len() || is_cmd_right_boundary(bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        offset = start + 1;
    }
    false
}

/// Only forward options with known check semantics. In particular Cargo
/// accepts global options after the operation, even without a manifest.
fn cargo_check<'a>(operation: &str, mut args: impl Iterator<Item = &'a str>) -> bool {
    match operation {
        "fmt" => {
            let mut check = false;
            for arg in args {
                match arg {
                    "--all" | "--" => {}
                    "--check" => check = true,
                    _ => return false,
                }
            }
            return check;
        }
        "nextest" if args.next() == Some("run") => {}
        "audit" => return args.next().is_none(),
        "deny" => return args.next() == Some("check") && args.next().is_none(),
        "test" | "check" | "build" | "clippy" | "bench" | "run" | "doc" => {}
        _ => return false,
    }
    while let Some(arg) = args.next() {
        match arg {
            "--workspace"
            | "--all"
            | "--all-targets"
            | "--all-features"
            | "--release"
            | "--no-default-features"
            | "--no-fail-fast"
            | "--lib"
            | "--bins"
            | "--tests"
            | "--locked"
            | "--frozen"
            | "--offline"
            | "--doc"
            | "--verbose"
            | "-v"
            | "-vv"
            | "-q"
            | "--quiet" => {}
            "-p" | "--package" | "--test" | "--bin" | "--features" | "--manifest-path"
            | "--target" | "--example" | "--profile" | "--exclude" | "-j" | "--jobs" => {
                if !args.next().is_some_and(check_input) {
                    return false;
                }
            }
            "--" if operation == "clippy" => return args.eq(["-D", "warnings"]),
            "--" if operation == "test" => {
                return args.all(|flag| {
                    matches!(
                        flag,
                        "--nocapture"
                            | "--no-capture"
                            | "--exact"
                            | "--ignored"
                            | "--include-ignored"
                            | "--test-threads=1"
                    ) || check_input(flag)
                });
            }
            name if operation == "test" && check_input(name) => {}
            _ => return false,
        }
    }
    true
}

/// Identify the operation after global options. Option values (e.g. the path
/// following `-C`) are never operations themselves.
fn has_check_subcommand<'a>(program: &str, mut args: impl Iterator<Item = &'a str>) -> bool {
    while let Some(arg) = args.next() {
        match (program, arg) {
            ("git", "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace")
            | ("cargo", "--color")
            | (
                "npm" | "pnpm" | "yarn",
                "--prefix" | "--dir" | "--cwd" | "-C" | "--workspace" | "-w" | "--filter",
            ) => {
                args.next();
            }
            ("cargo", toolchain) if toolchain.starts_with('+') => {}
            ("git", "--no-pager" | "-P" | "--no-optional-locks" | "--no-replace-objects") => {}
            ("git", flag) if flag.starts_with("--git-dir=") || flag.starts_with("--work-tree=") => {
            }
            (
                "cargo",
                "--locked" | "--offline" | "--frozen" | "--verbose" | "-v" | "-vv" | "--quiet"
                | "-q",
            ) => {}
            ("npm" | "pnpm" | "yarn", "--silent" | "-s" | "--workspaces" | "--offline") => {}
            ("npm" | "pnpm" | "yarn", flag)
                if flag.starts_with("--prefix=")
                    || flag.starts_with("--workspace=")
                    || flag.starts_with("--dir=") => {}
            ("npm" | "pnpm" | "yarn", op) => {
                if matches!(op, "run" | "run-script") {
                    if !args.next().is_some_and(check_input) {
                        return false;
                    }
                } else if !matches!(
                    op,
                    "test" | "t" | "tst" | "lint" | "build" | "check" | "typecheck"
                ) {
                    return false;
                }
                // Arguments after the separator reach the check itself.
                // For example, `npm test -- list` can turn Vitest into a listing.
                for arg in args.by_ref() {
                    if arg == "--" {
                        return args.all(|flag| matches!(flag, "--run" | "--runInBand"));
                    }
                    if !matches!(arg, "-s" | "--silent" | "--workspaces" | "--offline")
                        && !arg.starts_with("--workspace=")
                    {
                        return false;
                    }
                }
                return true;
            }
            ("go", "test" | "vet" | "build") => {
                return args.all(|arg| {
                    !arg.starts_with('-')
                        || matches!(arg, "-v" | "-race" | "-cover" | "-short" | "-count=1")
                });
            }
            // Git normally reports differences and missing paths with a zero
            // exit code. Flags after the path separator are file names.
            ("git", "diff" | "diff-index" | "diff-files" | "diff-tree") => {
                let mut checks = false;
                // Accept the working tree, one named revision, or the last
                // N commits. Arbitrary ranges, aliases and no-index paths
                // can silently compare an input to itself.
                let mut revisions = Vec::new();
                for flag in args.take_while(|arg| *arg != "--") {
                    match flag {
                        "--check" | "--exit-code" | "--quiet" => checks = true,
                        "--staged" | "--cached" | "--no-ext-diff" | "--no-color"
                        | "--name-only" | "--stat" => {}
                        operand if !operand.starts_with('-') && !operand.contains("..") => {
                            revisions.push(operand);
                        }
                        _ => return false,
                    }
                }
                let supported = match revisions.as_slice() {
                    [] | [_] => true,
                    [ancestor, "HEAD"] => ancestor
                        .strip_prefix("HEAD~")
                        .and_then(|n| n.parse::<u32>().ok())
                        .is_some_and(|n| n > 0),
                    _ => false,
                };
                return checks && supported;
            }
            ("git", "ls-files") => {
                let mut require_match = false;
                let mut has_path = false;
                while let Some(arg) = args.next() {
                    match arg {
                        "--" => return require_match && (has_path || args.any(check_input)),
                        "--error-unmatch" => require_match = true,
                        "--cached" | "--full-name" | "-z" => {}
                        option if option.starts_with('-') => return false,
                        _ => has_path |= check_input(arg),
                    }
                }
                return require_match && has_path;
            }
            ("git", op) => {
                return matches!(op, "fsck" | "check-ignore" | "verify-commit" | "verify-tag");
            }
            ("cargo", op) => return cargo_check(op, args),
            _ => return false,
        }
    }
    false
}

fn check_input(name: &str) -> bool {
    // The runner already requires an existing working directory. Normalize
    // repeated separators and dot components without touching the filesystem.
    let path = Path::new(name);
    !name.starts_with('-')
        && path
            .components()
            .any(|c| matches!(c, std::path::Component::Normal(_)))
        && !matches!(name.to_ascii_lowercase().as_str(), "nul" | "nul:")
        && !["/dev/null", "/dev/stdin", "/dev/fd/0"]
            .iter()
            .any(|special| path == Path::new(special))
}

/// The runner closes stdin. A filter needs a file operand, not just
/// options or the value of an option like `head -n 5`.
fn has_filter_input<'a>(program: &str, mut args: impl Iterator<Item = &'a str>) -> bool {
    // Some tools accept abbreviated information flags even after a path.
    let mut has_file = false;
    while let Some(arg) = args.next() {
        match (program, arg) {
            ("head" | "tail", "-n" | "--lines" | "-c" | "--bytes") => {
                if !args.next().is_some_and(|n| n.parse::<usize>().is_ok()) {
                    return false;
                }
            }
            ("wc", "-l" | "-w" | "-c" | "-m") => {}
            ("sha256sum" | "sha1sum" | "md5sum", "-c" | "--check") => {}
            (_, file) if check_input(file) => has_file = true,
            _ => return false,
        }
    }
    has_file
}

// Make accepts options and variable assignments even after a target.
// Keep direct invocations to targets, build location, concurrency and output
// controls. Other flags may skip recipes or mask their failure.
fn direct_make_check<'a>(mut args: impl Iterator<Item = &'a str>) -> bool {
    while let Some(arg) = args.next() {
        match arg {
            "-C" | "--directory" => {
                if !args
                    .next()
                    .is_some_and(|dir| !dir.is_empty() && !dir.starts_with('-'))
                {
                    return false;
                }
            }
            "-f" | "--file" | "--makefile" => {
                if !args.next().is_some_and(check_input) {
                    return false;
                }
            }
            "-j"
            | "--jobs"
            | "-s"
            | "--silent"
            | "--no-print-directory"
            | "-k"
            | "--keep-going" => {}
            jobs if jobs
                .strip_prefix("-j")
                .or_else(|| jobs.strip_prefix("--jobs="))
                .is_some_and(|count| count.parse::<u32>().is_ok()) => {}
            "test" | "tests" | "check" | "lint" | "verify" | "build" | "all" | "ci" => {}
            _ => return false,
        }
    }
    true
}

/// Common standalone runners support different ways to report success
/// without executing a check. Accept only direct test forms here. Other
/// tools and options can be wrapped in a reviewed project script.
/// Only unknown programs may use the project script fallback. A path
/// prefix on a known runner must not override a refusal.
fn runner_check<'a>(program: &str, mut args: impl Iterator<Item = &'a str>) -> Option<bool> {
    Some(match program {
        "pytest" | "py.test" => args.all(|arg| {
            !arg.starts_with('-')
                || matches!(
                    arg,
                    "-q" | "-qq"
                        | "-v"
                        | "-vv"
                        | "-x"
                        | "-s"
                        | "-p"
                        | "-k"
                        | "-m"
                        | "--quiet"
                        | "--verbose"
                        | "--disable-warnings"
                        | "--no-cov"
                )
        }),
        "unittest" => {
            args.all(|arg| !arg.starts_with('-') || matches!(arg, "-v" | "-q" | "-f" | "-s" | "-p"))
        }
        "ninja" => args.all(|arg| matches!(arg, "-v" | "test" | "check" | "all" | "build")),
        "ctest" => args.all(|arg| {
            !arg.starts_with('-')
                || matches!(
                    arg,
                    "--output-on-failure"
                        | "--test-dir"
                        | "--no-tests=error"
                        | "-V"
                        | "-R"
                        | "-C"
                        | "-j"
                )
        }),
        "mvn" | "mvnw" | "gradle" | "gradlew" => {
            matches!(args.next(), Some("test" | "check" | "verify" | "build"))
                && args.next().is_none()
        }
        "ruff" => {
            args.next() == Some("check")
                && args.all(|arg| !arg.starts_with('-') || arg == "--no-cache")
        }
        "vitest" => {
            matches!(args.next(), Some("run" | "--run")) && args.all(|arg| !arg.starts_with('-'))
        }
        "mypy" | "eslint" | "jest" | "tox" | "nox" => args.all(|arg| !arg.starts_with('-')),
        "tsc" => args.next() == Some("--noEmit") && args.next().is_none(),
        "playwright" => args.next() == Some("test") && args.next().is_none(),
        _ => return None,
    })
}

// Classify the underlying program even when a platform shim or interpreter
// launches it. Leave the original command untouched for evidence matching.
fn check_program(path: &str) -> &str {
    let name = path.rsplit(['/', '\\']).next().unwrap_or_default();
    let stem = match name.rsplit_once('.') {
        Some((stem, "exe" | "bat" | "cmd" | "ps1" | "sh" | "py" | "mjs" | "cjs" | "js")) => stem,
        _ => name,
    };
    stem.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.')
}

/// Accept direct checks and success chains. The runner sees only the shell's
/// final exit code, so pipelines, fallbacks and detached jobs cannot attest
/// the selected command. Arbitrary scripts still need independent review.
#[must_use]
pub fn is_effective_small_check(check: &str) -> bool {
    if is_collect_only_test_command(check) {
        return false;
    }
    check.split("&&").enumerate().all(|(index, command)| {
        if command.contains(['$', '%', '^', ';', '|', '&', '\n', '\r', '`', '#', '<', '>']) {
            return false;
        }
        let Some(words) = shlex::split(command) else {
            return false;
        };
        if words.iter().any(|arg| {
            is_collect_only_test_command(arg)
                || arg.starts_with('~')
                || arg.contains(['*', '?'])
                || (arg.contains('[') && arg != "[")
        }) {
            return false;
        }
        let mut tokens = words.iter().map(String::as_str);
        let Some(word) = tokens.next() else {
            return false;
        };
        if word.contains('=') || word.starts_with(['!', '(', '{', '-']) {
            return false;
        }
        let word = word.to_ascii_lowercase();
        let program = check_program(&word);
        if tokens.clone().any(|arg| {
            matches!(
                arg,
                "--help" | "--version" | "--versions" | "--list" | "--dry-run"
            ) || (arg == "-h" && !matches!(program, "test" | "["))
                || (arg == "-V" && program != "ctest")
        }) {
            return false;
        }
        match program {
            "cargo" | "git" | "npm" | "yarn" | "pnpm" | "go" => {
                has_check_subcommand(program, tokens)
            }
            "rustc" => {
                // Information requests such as -Whelp succeed even when a
                // source path is supplied and the file does not exist.
                let mut source = false;
                for arg in tokens {
                    match arg {
                        "--edition=2015" | "--edition=2018" | "--edition=2021"
                        | "--edition=2024" | "--emit=metadata" | "--test" | "--crate-type=lib"
                        | "-O" => {}
                        file if !source
                            && !file.starts_with('@')
                            && check_input(file)
                            && file.ends_with(".rs") =>
                        {
                            source = true
                        }
                        _ => return false,
                    }
                }
                source
            }
            "cat" | "wc" | "head" | "tail" | "sha256sum" | "sha1sum" | "md5sum" => {
                has_filter_input(program, tokens)
            }
            // Printing after a successful check preserves its failure status.
            "echo" | "printf" => index > 0,
            "sh" | "bash" | "dash" | "zsh" | "ksh" | "fish" | "cmd" | "powershell" | "pwsh"
            | "python" | "pypy" | "node" | "nodejs" | "ruby" | "perl" | "php" | "deno" | "bun"
            | "lua" | "rscript" => {
                let target = match tokens.next() {
                    Some("-m") if matches!(program, "python" | "pypy") => {
                        return tokens.next().is_some_and(|module| {
                            matches!(module, "pytest" | "unittest")
                                && runner_check(module, tokens) == Some(true)
                        });
                    }
                    first => first,
                };
                target.is_some_and(|name| {
                    let script = name.to_ascii_lowercase();
                    let target = check_program(&script);
                    check_input(name)
                        && !matches!(target, "true" | "echo" | "printf")
                        && runner_check(target, tokens.clone())
                            .unwrap_or_else(|| tokens.next().is_none())
                        && match program {
                            "cmd" => name.ends_with(".cmd") || name.ends_with(".bat"),
                            "powershell" | "pwsh" => name.ends_with(".ps1"),
                            _ => true,
                        }
                })
            }
            // A project executable named test (including test.sh and
            // test.py) is not the shell's test predicate.
            predicate @ ("test" | "[")
                if matches!(word.as_str(), "test" | "[" | "/bin/test" | "/usr/bin/test") =>
            {
                let end = (predicate == "[").then_some("]");
                let (Some(flag), Some(path)) = (tokens.next(), tokens.next()) else {
                    return false;
                };
                flag.strip_prefix('-')
                    .is_some_and(|f| f.len() == 1 && "bcdefghkLprsuwx".contains(f))
                    && check_input(path)
                    && tokens.next() == end
                    && tokens.next().is_none()
            }
            "make" | "gmake" => direct_make_check(tokens),
            "true" => false,
            "false" => true,
            "npx" => tokens
                .next()
                .is_some_and(|runner| runner_check(runner, tokens) == Some(true)),
            "uv" => {
                tokens.next() == Some("run")
                    && tokens
                        .next()
                        .is_some_and(|runner| runner_check(runner, tokens) == Some(true))
            }
            "dotnet" | "zig" | "swift" => {
                matches!(tokens.next(), Some("test" | "build" | "check")) && tokens.next().is_none()
            }
            "diff" | "cmp" | "grep" | "egrep" | "fgrep" | "rg" => {
                let mut first = None;
                let mut operands = 0;
                for arg in tokens {
                    if matches!(arg, "-q" | "-i" | "-F" | "-E" | "-r" | "-u" | "-s" | "--") {
                        continue;
                    }
                    if !check_input(arg) {
                        return false;
                    }
                    if matches!(program, "diff" | "cmp") && first == Some(Path::new(arg)) {
                        return false;
                    }
                    first.get_or_insert(Path::new(arg));
                    operands += 1;
                }
                operands >= 2
            }
            // A project may also supply a custom executable or script.
            _ => runner_check(program, tokens.clone()).unwrap_or_else(|| {
                tokens.next().is_none()
                    && check_input(&word)
                    && (word.starts_with("./")
                        || word.starts_with("scripts/")
                        || word.ends_with(".sh")
                        || word.ends_with(".py")
                        || word.ends_with(".bat")
                        || word.ends_with(".cmd"))
            }),
        }
    })
}

/// True iff `cmd` invokes a recognized test runner AND is NOT a collect-only invocation.
#[must_use]
pub fn is_valid_test_command(cmd: &str) -> bool {
    let lower = cmd.to_ascii_lowercase();
    let has_runner = TEST_RUNNERS
        .iter()
        .any(|r| contains_runner_phrase(&lower, r));
    has_runner && !is_collect_only_test_command(cmd)
}

/// Shared verification-command matcher used by BOTH the evidence gate (`gate-check`, `stop-gate`)
/// and coalesced `hook post-bash` capture (`R006`, `R017`).
///
/// Always rejects collect-only gaming invocations (`pytest --collect-only` / `--co`). Matches any
/// pinned `required_commands` entry (exact trimmed match), any recognized [`TEST_RUNNERS`] command,
/// or any [`VERIFICATION_LINT_RUNNERS`] static verification command.
#[must_use]
pub fn is_verification_command(cmd: &str, required_commands: &[String]) -> bool {
    let trimmed = cmd.trim();
    if trimmed.is_empty() || is_collect_only_test_command(trimmed) {
        return false;
    }
    if required_commands.iter().any(|req| req.trim() == trimmed) {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    TEST_RUNNERS
        .iter()
        .chain(VERIFICATION_LINT_RUNNERS.iter())
        .any(|r| contains_runner_phrase(&lower, r))
}

/// Detect double-submit conflicts on the same claim/attempt (`evidence_id` / `evidence_digest`).
pub fn check_double_submit_conflict(
    prior: Option<&PriorEvidenceSubmission>,
    claim_id: &ClaimId,
    incoming_evidence_id: &str,
    incoming_evidence_digest: &str,
) -> Result<DoubleSubmitOutcome, GateError> {
    if incoming_evidence_id.trim().is_empty() || incoming_evidence_id.chars().any(char::is_control)
    {
        return Err(GateError::ConflictingEvidenceSubmission {
            claim_id: claim_id.clone(),
            reason: "evidence_id must be a non-empty non-control identifier".to_owned(),
        });
    }
    if !is_lower_hex_64(incoming_evidence_digest) {
        return Err(GateError::ConflictingEvidenceSubmission {
            claim_id: claim_id.clone(),
            reason: "evidence_digest must be a 64-char lowercase hex SHA-256".to_owned(),
        });
    }

    let Some(existing) = prior else {
        return Ok(DoubleSubmitOutcome::Fresh);
    };

    if &existing.claim_id != claim_id {
        return Err(GateError::ConflictingEvidenceSubmission {
            claim_id: claim_id.clone(),
            reason: format!(
                "prior evidence '{}' belongs to claim '{}', not '{claim_id}'",
                existing.evidence_id, existing.claim_id
            ),
        });
    }

    if existing.evidence_id == incoming_evidence_id {
        if existing.evidence_digest == incoming_evidence_digest {
            return Ok(DoubleSubmitOutcome::IdempotentReplay);
        }
        return Err(GateError::ConflictingEvidenceSubmission {
            claim_id: claim_id.clone(),
            reason: format!(
                "evidence_id '{incoming_evidence_id}' already submitted with a different digest"
            ),
        });
    }

    Err(GateError::ConflictingEvidenceSubmission {
        claim_id: claim_id.clone(),
        reason: format!(
            "conflicting double-submit: claim '{claim_id}' already recorded evidence_id '{}', cannot overwrite with '{incoming_evidence_id}'",
            existing.evidence_id
        ),
    })
}

/// Structural, binding, and anti-self-verification check for an attached [`VerifiedProof`].
///
/// Note: cryptographic Ed25519 signature + `TrustList` verification is enforced by
/// `transitions::validate_task_review` / `verify::verify_verified_proof`.
fn verified_proof_satisfied(
    contract: &TaskEvidenceContract,
    submission: &EvidenceGateSubmission,
) -> bool {
    let Some(ref vp) = submission.verified_proof else {
        return false;
    };
    if vp.task_id != contract.task_id || vp.claim_id != submission.claim_id {
        return false;
    }
    if vp.verifier_id == submission.submitted_by {
        return false;
    }
    if !vp.all_passed || vp.results.is_empty() {
        return false;
    }
    if vp.results.iter().any(|r| {
        !r.passed
            || r.timed_out
            || r.actual_exit_code != r.expected_exit_code
            || is_collect_only_test_command(&r.command)
    }) {
        return false;
    }
    for req_cmd in &contract.verification.required_commands {
        if is_collect_only_test_command(req_cmd) {
            return false;
        }
        let covered = vp.results.iter().any(|r| {
            r.command == *req_cmd
                && r.passed
                && !r.timed_out
                && r.expected_exit_code == 0
                && r.actual_exit_code == 0
        });
        if !covered {
            return false;
        }
    }
    true
}

fn proof_spec_satisfied(
    spec: &RequiredProofSpec,
    contract: &TaskEvidenceContract,
    submission: &EvidenceGateSubmission,
) -> bool {
    match spec.kind {
        ProofKind::Command => {
            let Some(ref expected_cmd) = spec.command else {
                return false;
            };
            if is_collect_only_test_command(expected_cmd) {
                return false;
            }
            let passing: &[i32] = if spec.passing_exit_codes.is_empty() {
                &[0]
            } else {
                &spec.passing_exit_codes
            };
            submission.bundle.command_proofs.iter().any(|p| {
                p.command == *expected_cmd
                    && !is_collect_only_test_command(&p.command)
                    && passing.contains(&p.exit_code)
            })
        }
        ProofKind::Diff => !submission.bundle.diff_proofs.is_empty(),
        ProofKind::Assertion => {
            !submission.bundle.assertion_proofs.is_empty()
                && submission
                    .bundle
                    .assertion_proofs
                    .iter()
                    .all(|ap| ap.passed)
        }
        ProofKind::Verified => verified_proof_satisfied(contract, submission),
        ProofKind::Acceptance => false,
    }
}

fn contains_word_ci(text: &str, word: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if word.contains([' ', '-', '/']) {
        return lower.contains(word);
    }
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|tok| !tok.is_empty())
        .any(|tok| tok == word)
}

fn is_test_related(item_lower: &str) -> bool {
    item_lower.contains("test")
        || item_lower.contains("pytest")
        || item_lower.contains("cargo test")
}

fn is_pr_related(item_lower: &str) -> bool {
    item_lower.contains("pull request") || contains_word_ci(item_lower, "pr")
}

/// Evaluate task evidence completeness (`required_commands`, typed `required_proofs`, legacy
/// `required_evidence`, verification contract flags, and anti-gaming `--collect-only`/`--co` guards).
#[must_use]
pub fn evidence_complete(
    contract: &TaskEvidenceContract,
    submission: &EvidenceGateSubmission,
) -> EvidenceCompletenessReport {
    let mut legacy_missing = Vec::new();
    let mut proof_missing = Vec::new();
    let mut rejected_gaming = Vec::new();

    // Anti-gaming scan across all submitted command proofs and legacy command strings.
    for cp in &submission.bundle.command_proofs {
        if is_collect_only_test_command(&cp.command) {
            push_unique(
                &mut rejected_gaming,
                format!(
                    "rejected collect-only test command proof '{}' (use real test execution, not --collect-only/--co)",
                    cp.command
                ),
            );
        }
    }
    for cmd in &submission.commands_run {
        if is_collect_only_test_command(cmd) {
            push_unique(
                &mut rejected_gaming,
                format!(
                    "rejected collect-only test command '{}' (use real test execution, not --collect-only/--co)",
                    cmd
                ),
            );
        }
    }

    // 1. Frozen required_commands on VerificationContract
    for req_cmd in &contract.verification.required_commands {
        if is_collect_only_test_command(req_cmd) {
            push_unique(
                &mut rejected_gaming,
                format!(
                    "required command '{req_cmd}' uses collect-only flags and cannot prove tests passed"
                ),
            );
            push_unique(&mut proof_missing, format!("`{req_cmd}` exits 0"));
            continue;
        }
        let satisfied = submission.bundle.command_proofs.iter().any(|p| {
            p.command == *req_cmd && p.exit_code == 0 && !is_collect_only_test_command(&p.command)
        });
        if !satisfied {
            push_unique(&mut proof_missing, format!("`{req_cmd}` exits 0"));
        }
    }

    // 2. Contract-level diff proof and independent verification requirements
    if contract.verification.require_diff_proof && submission.bundle.diff_proofs.is_empty() {
        push_unique(&mut proof_missing, "required diff proof missing".to_owned());
    }
    if contract.verification.require_independent_verification
        && !verified_proof_satisfied(contract, submission)
    {
        push_unique(
            &mut proof_missing,
            "passing independent VerifiedProof required".to_owned(),
        );
    }

    // 3. Explicit typed required_proofs
    for req in &contract.required_proofs {
        if !proof_spec_satisfied(&req.spec, contract, submission) {
            push_unique(&mut proof_missing, req.spec.label.clone());
        }
    }

    // 4. Legacy free-text required_evidence checklist
    for item in &contract.required_evidence {
        let item_lower = item.to_ascii_lowercase();
        let satisfied = if is_test_related(&item_lower) {
            submission
                .commands_run
                .iter()
                .any(|cmd| is_valid_test_command(cmd))
                || submission
                    .bundle
                    .command_proofs
                    .iter()
                    .any(|p| p.exit_code == 0 && is_valid_test_command(&p.command))
        } else if is_pr_related(&item_lower) {
            submission
                .pr_url
                .as_deref()
                .is_some_and(|u| !u.trim().is_empty())
        } else if item_lower.contains("files changed") {
            !submission.files_changed.is_empty()
        } else {
            submission
                .output_excerpt
                .as_deref()
                .is_some_and(|t| t.to_ascii_lowercase().contains(&item_lower))
                || submission
                    .known_limitations
                    .as_deref()
                    .is_some_and(|t| t.to_ascii_lowercase().contains(&item_lower))
        };
        if !satisfied {
            push_unique(&mut legacy_missing, item.clone());
        }
    }

    let mut missing = Vec::new();
    for item in &rejected_gaming {
        push_unique(&mut missing, item.clone());
    }
    for item in &legacy_missing {
        push_unique(&mut missing, item.clone());
    }
    for item in &proof_missing {
        push_unique(&mut missing, item.clone());
    }

    EvidenceCompletenessReport {
        passed: missing.is_empty(),
        legacy_missing,
        proof_missing,
        rejected_gaming_commands: rejected_gaming,
        missing,
    }
}

/// Evaluate per-claim evidence contracts (typed proofs + confined JSON artifact assertions +
/// evidence taxonomy).
#[must_use]
pub fn evaluate_claims(
    contract: &TaskEvidenceContract,
    submission: Option<&EvidenceGateSubmission>,
    project_root: &Path,
) -> GateVerdict {
    let category = submission.map_or(EvidenceCategory::Completion, |s| s.category);

    // Preserve deterministic declaration order: named claims first, then any extra bound claims
    // or implicit "" claim referenced by proofs/assertions.
    let mut ordered_claim_ids: Vec<String> = Vec::new();
    let mut proofs_by_claim: BTreeMap<String, Vec<&RequiredProofSpec>> = BTreeMap::new();
    let mut assertions_by_claim: BTreeMap<String, Vec<&ArtifactAssertion>> = BTreeMap::new();

    for c in &contract.claims {
        push_unique(&mut ordered_claim_ids, c.id.clone());
    }
    for req in &contract.required_proofs {
        let key = req.claim.clone().unwrap_or_default();
        push_unique(&mut ordered_claim_ids, key.clone());
        proofs_by_claim.entry(key).or_default().push(&req.spec);
    }
    for aa in &contract.artifact_assertions {
        let key = aa.claim.clone().unwrap_or_default();
        push_unique(&mut ordered_claim_ids, key.clone());
        assertions_by_claim.entry(key).or_default().push(aa);
    }

    let assertion_results = if contract.artifact_assertions.is_empty() {
        Vec::new()
    } else {
        evaluate_assertions(&contract.artifact_assertions, project_root)
    };
    let mut results_by_claim: BTreeMap<String, Vec<&AssertionResult>> = BTreeMap::new();
    for res in &assertion_results {
        let key = res.claim.clone().unwrap_or_default();
        results_by_claim.entry(key).or_default().push(res);
    }

    let mut verdicts = Vec::new();
    for cid in &ordered_claim_ids {
        let bound_proofs = proofs_by_claim.get(cid).map(Vec::as_slice).unwrap_or(&[]);
        let bound_assertions = assertions_by_claim
            .get(cid)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let has_requirements = !bound_proofs.is_empty() || !bound_assertions.is_empty();

        let mut missing = Vec::new();
        let mut proof_missing = Vec::new();
        let mut failures = Vec::new();

        for spec in bound_proofs {
            let ok = submission.is_some_and(|sub| proof_spec_satisfied(spec, contract, sub));
            if !ok {
                push_unique(&mut proof_missing, spec.label.clone());
            }
        }

        for res in results_by_claim.get(cid).map(Vec::as_slice).unwrap_or(&[]) {
            if res.passed {
                continue;
            }
            if res.missing_artifact {
                for f in &res.failures {
                    push_unique(&mut missing, f.clone());
                }
            } else {
                for f in &res.failures {
                    push_unique(&mut failures, f.clone());
                }
            }
        }

        // Named claim binding zero requirements fails closed as incomplete (cannot pass vacuously).
        if !cid.is_empty() && !has_requirements {
            missing.push(format!(
                "claim '{cid}' binds no proof requirements or artifact assertions — declare a contract or remove the claim"
            ));
        } else if submission.is_none()
            && has_requirements
            && missing.is_empty()
            && proof_missing.is_empty()
            && failures.is_empty()
        {
            // On-disk artifact without submitted evidence cannot satisfy a contract-bearing claim.
            missing.push("no evidence submitted for this task".to_owned());
        }

        let verdict = if !failures.is_empty() {
            // Machine-derived contradiction always outranks self-declared blocked category.
            ClaimVerdictStatus::Failed
        } else if category == EvidenceCategory::Blocked {
            ClaimVerdictStatus::Blocked
        } else if !missing.is_empty() || !proof_missing.is_empty() {
            ClaimVerdictStatus::Incomplete
        } else if matches!(
            category,
            EvidenceCategory::Diagnostic | EvidenceCategory::Advisory
        ) {
            ClaimVerdictStatus::DiagnosticOnly
        } else {
            ClaimVerdictStatus::Passed
        };

        verdicts.push(ClaimVerdict {
            claim: cid.clone(),
            verdict,
            missing,
            proof_missing,
            failures,
        });
    }

    if verdicts.is_empty() {
        let implicit = match category {
            EvidenceCategory::Blocked => ClaimVerdictStatus::Blocked,
            EvidenceCategory::Diagnostic | EvidenceCategory::Advisory => {
                ClaimVerdictStatus::DiagnosticOnly
            }
            EvidenceCategory::Completion | EvidenceCategory::PromotionQuality => {
                ClaimVerdictStatus::Passed
            }
        };
        verdicts.push(ClaimVerdict {
            claim: String::new(),
            verdict: implicit,
            missing: Vec::new(),
            proof_missing: Vec::new(),
            failures: Vec::new(),
        });
    }

    let overall = verdicts
        .iter()
        .map(|v| v.verdict)
        .min()
        .unwrap_or(ClaimVerdictStatus::Passed);

    GateVerdict {
        overall,
        claims: verdicts,
        assertion_results,
    }
}

/// Advisory intent/evidence mismatch linter (never blocks).
#[must_use]
pub fn lint_intent(
    title: &str,
    description: &str,
    claims: &[TaskClaimSpec],
    assertions: &[ArtifactAssertion],
) -> Vec<String> {
    let intent_text = format!("{title} {description}");
    let mut contract_terms = Vec::new();
    for c in claims {
        contract_terms.push(c.id.as_str());
        if let Some(ref subj) = c.subject {
            contract_terms.push(subj.as_str());
        }
    }
    for aa in assertions {
        contract_terms.push(aa.artifact.as_str());
        if let Some(ref c) = aa.claim {
            contract_terms.push(c.as_str());
        }
        for p in &aa.assertions {
            contract_terms.push(p.path.as_str());
        }
    }
    let contract_blob = contract_terms.join(" ");

    let mut warnings = Vec::new();
    for &(family, synonyms) in INTENT_FAMILIES {
        if !synonyms.iter().any(|kw| contains_word_ci(&intent_text, kw)) {
            continue;
        }
        if synonyms
            .iter()
            .any(|kw| contains_word_ci(&contract_blob, kw))
        {
            continue;
        }
        warnings.push(format!(
            "task intent mentions '{family}' but no declared claim or artifact assertion covers it (advisory)"
        ));
    }
    warnings
}

/// Single shared gate predicate called by BOTH [`preview_evidence_gate`] and [`enforce_evidence_gate`].
///
/// Guarantees identical pass/fail outcomes, completeness checks, claim verdicts, and blocking
/// reasons across advisory preview and enforcing `apply --approve`.
pub fn evaluate_evidence_gate(
    mode: GateMode,
    contract: &TaskEvidenceContract,
    submission: Option<&EvidenceGateSubmission>,
    prior_submission: Option<&PriorEvidenceSubmission>,
    project_root: &Path,
) -> Result<EvidenceGateReport, GateError> {
    if let Some(sub) = submission {
        let digest = sub
            .bundle
            .digest()
            .map_err(|e| GateError::ConflictingEvidenceSubmission {
                claim_id: sub.claim_id.clone(),
                reason: format!("cannot compute canonical evidence digest: {e}"),
            })?;
        check_double_submit_conflict(prior_submission, &sub.claim_id, &sub.evidence_id, &digest)?;
    }

    let completeness = match submission {
        Some(sub) => evidence_complete(contract, sub),
        None => {
            let mut legacy_missing = Vec::new();
            let mut proof_missing = Vec::new();
            let mut rejected_gaming = Vec::new();

            for cmd in &contract.verification.required_commands {
                if is_collect_only_test_command(cmd) {
                    push_unique(
                        &mut rejected_gaming,
                        format!(
                            "required command '{cmd}' uses collect-only flags and cannot prove tests passed"
                        ),
                    );
                }
                push_unique(&mut proof_missing, format!("`{cmd}` exits 0"));
            }
            if contract.verification.require_diff_proof {
                push_unique(&mut proof_missing, "required diff proof missing".to_owned());
            }
            if contract.verification.require_independent_verification {
                push_unique(
                    &mut proof_missing,
                    "passing independent VerifiedProof required".to_owned(),
                );
            }
            for req in &contract.required_proofs {
                push_unique(&mut proof_missing, req.spec.label.clone());
            }
            for item in &contract.required_evidence {
                push_unique(&mut legacy_missing, item.clone());
            }

            let mut missing = Vec::new();
            for item in &rejected_gaming {
                push_unique(&mut missing, item.clone());
            }
            for item in &legacy_missing {
                push_unique(&mut missing, item.clone());
            }
            for item in &proof_missing {
                push_unique(&mut missing, item.clone());
            }

            EvidenceCompletenessReport {
                passed: missing.is_empty(),
                legacy_missing,
                proof_missing,
                rejected_gaming_commands: rejected_gaming,
                missing,
            }
        }
    };

    let claim_verdict = evaluate_claims(contract, submission, project_root);
    let advisory_warnings = lint_intent(
        &contract.title,
        &contract.description,
        &contract.claims,
        &contract.artifact_assertions,
    );

    let mut blocking_reasons = Vec::new();
    for gaming in &completeness.rejected_gaming_commands {
        push_unique(&mut blocking_reasons, gaming.clone());
    }
    if contract.strict_evidence {
        for m in &completeness.missing {
            push_unique(&mut blocking_reasons, m.clone());
        }
    } else {
        for m in &completeness.legacy_missing {
            push_unique(&mut blocking_reasons, m.clone());
        }
    }

    for cv in claim_verdict.enforceable_unproven() {
        let label = if cv.claim.is_empty() {
            "implicit task claim".to_owned()
        } else {
            format!("claim '{}'", cv.claim)
        };
        for f in &cv.failures {
            push_unique(&mut blocking_reasons, format!("{label}: {f}"));
        }
        for m in &cv.missing {
            push_unique(&mut blocking_reasons, format!("{label}: {m}"));
        }
        for p in &cv.proof_missing {
            push_unique(&mut blocking_reasons, format!("{label}: missing proof {p}"));
        }
        match cv.verdict {
            ClaimVerdictStatus::Blocked => push_unique(
                &mut blocking_reasons,
                format!("{label}: evidence category is blocked"),
            ),
            ClaimVerdictStatus::DiagnosticOnly => push_unique(
                &mut blocking_reasons,
                format!("{label}: diagnostic/advisory evidence cannot satisfy completion"),
            ),
            _ => {}
        }
    }

    let passed = blocking_reasons.is_empty();

    Ok(EvidenceGateReport {
        mode,
        passed,
        completeness,
        claim_verdict,
        blocking_reasons,
        advisory_warnings,
    })
}

/// Advisory preview wrapper delegating directly to [`evaluate_evidence_gate`].
pub fn preview_evidence_gate(
    contract: &TaskEvidenceContract,
    submission: Option<&EvidenceGateSubmission>,
    prior_submission: Option<&PriorEvidenceSubmission>,
    project_root: &Path,
) -> Result<EvidenceGateReport, GateError> {
    evaluate_evidence_gate(
        GateMode::AdvisoryPreview,
        contract,
        submission,
        prior_submission,
        project_root,
    )
}

/// Enforcing `apply --approve` wrapper delegating directly to [`evaluate_evidence_gate`].
pub fn enforce_evidence_gate(
    contract: &TaskEvidenceContract,
    submission: Option<&EvidenceGateSubmission>,
    prior_submission: Option<&PriorEvidenceSubmission>,
    project_root: &Path,
) -> Result<EvidenceGateReport, GateError> {
    evaluate_evidence_gate(
        GateMode::EnforcingApply,
        contract,
        submission,
        prior_submission,
        project_root,
    )
}

/// Validate delegated campaign approval reviewer receipts (`N >= 3` distinct-angle independent
/// reviewers bound to the exact `(task_id, claim_id, evidence_digest)` attempt).
#[must_use]
pub fn evaluate_delegated_review_receipts(
    policy: &DelegatedApprovalPolicy,
    input: &DelegatedReviewGateInput,
) -> DelegatedReviewGateReport {
    let required_min_reviews = policy
        .min_independent_reviews
        .max(MIN_DELEGATED_REVIEW_RECEIPTS);
    let mut violations = Vec::new();

    if !policy.enabled {
        violations.push(ReceiptViolation {
            code: ReceiptViolationCode::PolicyDisabled,
            receipt_id: None,
            message:
                "delegated approval policy is disabled; explicit human confirmation is required"
                    .to_owned(),
        });
    }
    if input.policy_id.trim().is_empty() || input.policy_id.chars().any(char::is_control) {
        violations.push(ReceiptViolation {
            code: ReceiptViolationCode::MissingPolicyId,
            receipt_id: None,
            message: "delegated approval requires a non-empty campaign policy_id".to_owned(),
        });
    }
    if !is_lower_hex_64(&input.evidence_digest) {
        violations.push(ReceiptViolation {
            code: ReceiptViolationCode::TargetDigestMismatch,
            receipt_id: None,
            message: "target evidence_digest must be a 64-char lowercase hex SHA-256".to_owned(),
        });
    }

    let mut seen_receipt_ids: BTreeSet<&ProofId> = BTreeSet::new();
    let mut seen_reviewers: BTreeSet<&ActorId> = BTreeSet::new();
    let mut seen_angles: BTreeSet<String> = BTreeSet::new();
    let mut approved_angles: BTreeSet<String> = BTreeSet::new();
    let mut approved_reviewers: BTreeSet<ActorId> = BTreeSet::new();
    let mut valid_approvals = 0usize;

    for wrapper in &input.receipts {
        let r = &wrapper.receipt;
        let mut receipt_ok = true;

        if !seen_receipt_ids.insert(&r.receipt_id) {
            violations.push(ReceiptViolation {
                code: ReceiptViolationCode::DuplicateReceiptId,
                receipt_id: Some(r.receipt_id.clone()),
                message: format!("duplicate receipt_id '{}'", r.receipt_id),
            });
            receipt_ok = false;
        }
        if r.task_id != input.task_id {
            violations.push(ReceiptViolation {
                code: ReceiptViolationCode::TargetTaskMismatch,
                receipt_id: Some(r.receipt_id.clone()),
                message: format!(
                    "receipt '{}' targets task '{}', expected '{}'",
                    r.receipt_id, r.task_id, input.task_id
                ),
            });
            receipt_ok = false;
        }
        if r.claim_id != input.claim_id {
            violations.push(ReceiptViolation {
                code: ReceiptViolationCode::TargetClaimMismatch,
                receipt_id: Some(r.receipt_id.clone()),
                message: format!(
                    "receipt '{}' targets claim '{}', expected '{}'",
                    r.receipt_id, r.claim_id, input.claim_id
                ),
            });
            receipt_ok = false;
        }
        if r.evidence_digest != input.evidence_digest {
            violations.push(ReceiptViolation {
                code: ReceiptViolationCode::TargetDigestMismatch,
                receipt_id: Some(r.receipt_id.clone()),
                message: format!(
                    "receipt '{}' evidence_digest does not match target attempt digest",
                    r.receipt_id
                ),
            });
            receipt_ok = false;
        }
        if r.reviewer_id == input.author {
            violations.push(ReceiptViolation {
                code: ReceiptViolationCode::SelfReviewForbidden,
                receipt_id: Some(r.receipt_id.clone()),
                message: format!(
                    "author '{}' cannot self-review via receipt '{}'",
                    input.author, r.receipt_id
                ),
            });
            receipt_ok = false;
        }

        let norm_angle = r.angle.trim().to_ascii_lowercase();
        let angle_valid = !norm_angle.is_empty()
            && norm_angle.len() <= 64
            && !norm_angle.chars().any(char::is_control);
        if !angle_valid {
            violations.push(ReceiptViolation {
                code: ReceiptViolationCode::InvalidAngle,
                receipt_id: Some(r.receipt_id.clone()),
                message: format!(
                    "receipt '{}' has empty or unsafe review angle",
                    r.receipt_id
                ),
            });
            receipt_ok = false;
        }

        if !seen_reviewers.insert(&r.reviewer_id) {
            violations.push(ReceiptViolation {
                code: ReceiptViolationCode::DuplicateReviewer,
                receipt_id: Some(r.receipt_id.clone()),
                message: format!("duplicate independent reviewer '{}'", r.reviewer_id),
            });
            receipt_ok = false;
        }
        if angle_valid && !seen_angles.insert(norm_angle.clone()) {
            violations.push(ReceiptViolation {
                code: ReceiptViolationCode::DuplicateAngle,
                receipt_id: Some(r.receipt_id.clone()),
                message: format!("duplicate review angle '{norm_angle}'"),
            });
            receipt_ok = false;
        }

        if r.decision != AcceptanceDecision::Approved {
            violations.push(ReceiptViolation {
                code: ReceiptViolationCode::BlockingVerdict,
                receipt_id: Some(r.receipt_id.clone()),
                message: format!(
                    "receipt '{}' from '{}' returned non-approving decision '{}'",
                    r.receipt_id, r.reviewer_id, r.decision
                ),
            });
            receipt_ok = false;
        }

        if receipt_ok {
            valid_approvals += 1;
            approved_angles.insert(norm_angle);
            approved_reviewers.insert(r.reviewer_id.clone());
        }
    }

    for req_angle in &input.required_angles {
        let norm = req_angle.trim().to_ascii_lowercase();
        if norm.is_empty() || norm.len() > 64 || norm.chars().any(char::is_control) {
            violations.push(ReceiptViolation {
                code: ReceiptViolationCode::InvalidAngle,
                receipt_id: None,
                message: "policy required_angles contains an empty or unsafe angle".to_owned(),
            });
        } else if !approved_angles.contains(&norm) {
            violations.push(ReceiptViolation {
                code: ReceiptViolationCode::MissingRequiredAngle,
                receipt_id: None,
                message: format!("required review angle '{norm}' was not approved"),
            });
        }
    }

    if valid_approvals < required_min_reviews as usize {
        violations.push(ReceiptViolation {
            code: ReceiptViolationCode::InsufficientIndependentReceipts,
            receipt_id: None,
            message: format!(
                "delegated approval requires at least {required_min_reviews} valid independent distinct-angle receipts, found {valid_approvals}"
            ),
        });
    }

    let passed = violations.is_empty() && valid_approvals >= required_min_reviews as usize;

    DelegatedReviewGateReport {
        passed,
        required_min_reviews,
        valid_approvals,
        approved_angles: approved_angles.into_iter().collect(),
        approved_reviewers: approved_reviewers.into_iter().collect(),
        violations,
    }
}
