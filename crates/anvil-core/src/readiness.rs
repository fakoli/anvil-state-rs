//! Pure, zero-I/O, advisory behavioural readiness assessment (`prd assess`).
//!
//! Findings are strictly informational (`advisory_only = true`), deterministic,
//! and source-anchored — they never mutate state or block lifecycle gates.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::prd_parser::ParsedPrd;

/// Severity of an advisory behavioural readiness finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadinessSeverity {
    /// Informational coaching suggestion.
    Info,
    /// Advisory warning highlighting an underspecified area.
    Warning,
}

/// One deterministic, source-anchored advisory readiness finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadinessFinding {
    /// Stable rule identifier (for example, `"BR-001"`).
    pub id: String,
    /// Machine-readable finding category.
    pub category: String,
    /// Advisory severity.
    pub severity: ReadinessSeverity,
    /// Source section anchor (for example, `"## Summary"`, `"## Requirements > R001"`).
    pub location: String,
    /// Optional 1-based line number anchor in the PRD markdown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// Concise explanation of the readiness gap.
    pub message: String,
    /// Constructive question prompting clarification.
    pub challenge_question: String,
}

/// Complete read-only advisory readiness report produced by [`assess_behavioral_readiness`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadinessReport {
    /// Findings in deterministic rule order.
    pub findings: Vec<ReadinessFinding>,
    /// Count of `Warning` findings.
    pub warning_count: usize,
    /// Count of `Info` findings.
    pub info_count: usize,
    /// Always `true` — readiness assessment never blocks lifecycle gates.
    pub advisory_only: bool,
}

const ACTOR_WORDS: &[&str] = &[
    "user",
    "users",
    "customer",
    "customers",
    "client",
    "clients",
    "operator",
    "operators",
    "administrator",
    "administrators",
    "admin",
    "admins",
    "developer",
    "developers",
    "engineer",
    "engineers",
    "maintainer",
    "maintainers",
    "team",
    "teams",
    "reader",
    "readers",
    "member",
    "members",
    "viewer",
    "viewers",
    "reviewer",
    "reviewers",
    "agent",
    "agents",
];

const OUTCOME_WORDS: &[&str] = &[
    "reduce",
    "reduces",
    "increase",
    "increases",
    "complete",
    "completes",
    "publish",
    "publishes",
    "measure",
    "measures",
    "report",
    "reports",
    "track",
    "tracks",
    "return",
    "returns",
    "display",
    "displays",
    "notify",
    "notifies",
    "allow",
    "allows",
    "prevent",
    "prevents",
    "export",
    "exports",
    "import",
    "imports",
    "create",
    "creates",
    "update",
    "updates",
    "delete",
    "deletes",
    "validate",
    "validates",
    "reject",
    "rejects",
    "accept",
    "accepts",
    "save",
    "saves",
    "retrieve",
    "retrieves",
    "search",
    "filter",
    "record",
    "records",
    "visible",
    "shown",
    "available",
    "exist",
    "exists",
    "exit",
    "exits",
    "parse",
    "parses",
    "preserve",
    "preserves",
    "verify",
    "verifies",
];

const VAGUE_WORDS: &[&str] = &[
    "better",
    "improve",
    "seamless",
    "easy",
    "fast",
    "robust",
    "reliable",
    "intuitive",
    "high-quality",
];

const IMPLEMENTATION_WORDS: &[&str] = &[
    "implement",
    "refactor",
    "class",
    "function",
    "method",
    "database",
    "schema",
    "table",
    "tables",
    "endpoint",
    "api",
    "postgres",
    "sqlite",
    "redis",
    "react",
    "typescript",
    "python",
    "library",
    "framework",
    "migration",
    "migrations",
];

const BOUNDARY_WORDS: &[&str] = &[
    "error",
    "errors",
    "invalid",
    "missing",
    "empty",
    "failure",
    "fail",
    "fails",
    "deny",
    "denied",
    "reject",
    "rejects",
    "rejected",
    "limit",
    "limits",
    "duplicate",
    "conflict",
    "unauthorized",
    "unauthorised",
    "timeout",
    "offline",
    "malformed",
    "refuse",
    "refuses",
];

/// Run pure, deterministic, read-only advisory behavioural readiness checks on a parsed PRD.
#[must_use]
pub fn assess_behavioral_readiness(prd: &ParsedPrd) -> ReadinessReport {
    let mut findings = Vec::new();

    if !contains_any_word(&prd.summary, ACTOR_WORDS) {
        findings.push(ReadinessFinding {
            id: "BR-001".to_owned(),
            category: "user_context".to_owned(),
            severity: ReadinessSeverity::Warning,
            location: "## Summary".to_owned(),
            line: None,
            message: "The summary does not name the person or role whose behaviour should change."
                .to_owned(),
            challenge_question:
                "Who is the primary user or operator, and what situation are they in?".to_owned(),
        });
    }

    let goals_joined = prd.goals.join(" ");
    if prd.goals.is_empty()
        || !contains_any_word(&goals_joined, OUTCOME_WORDS)
        || contains_any_word(&goals_joined, VAGUE_WORDS)
    {
        findings.push(ReadinessFinding {
            id: "BR-002".to_owned(),
            category: "outcome_clarity".to_owned(),
            severity: ReadinessSeverity::Warning,
            location: "## Goals".to_owned(),
            line: None,
            message: "Goals do not yet express a concrete, observable outcome.".to_owned(),
            challenge_question:
                "What would a user or operator be able to do or observe when this succeeds?"
                    .to_owned(),
        });
    }

    if prd.non_goals.is_empty() {
        findings.push(ReadinessFinding {
            id: "BR-003".to_owned(),
            category: "scope_boundary".to_owned(),
            severity: ReadinessSeverity::Warning,
            location: "## Non-Goals".to_owned(),
            line: None,
            message: "No non-goals are declared, so the delivery boundary is unclear.".to_owned(),
            challenge_question: "What adjacent work is explicitly out of scope for this release?"
                .to_owned(),
        });
    }

    if prd.risks.is_empty() {
        findings.push(ReadinessFinding {
            id: "BR-004".to_owned(),
            category: "risk_boundary".to_owned(),
            severity: ReadinessSeverity::Info,
            location: "## Risks".to_owned(),
            line: None,
            message: "No risks or operational boundaries are declared.".to_owned(),
            challenge_question:
                "Which failure, dependency, or rollout risk should shape the design?".to_owned(),
        });
    }

    let covered_reqs: BTreeSet<&str> = prd
        .features
        .iter()
        .flat_map(|f| f.requirements.iter().map(String::as_str))
        .collect();

    for req in &prd.requirements {
        let has_observable = contains_any_word(&req.text, ACTOR_WORDS)
            && contains_any_word(&req.text, OUTCOME_WORDS);
        if contains_any_word(&req.text, IMPLEMENTATION_WORDS) && !has_observable {
            findings.push(ReadinessFinding {
                id: format!("BR-REQ-{}-IMPLEMENTATION", req.id),
                category: "implementation_led_requirement".to_owned(),
                severity: ReadinessSeverity::Info,
                location: format!("## Requirements > {}", req.id),
                line: Some(req.line),
                message:
                    "This requirement describes a technical mechanism without a stated user-observable result."
                        .to_owned(),
                challenge_question:
                    "What behaviour must this mechanism enable, and for whom?".to_owned(),
            });
        }

        if !prd.features.is_empty() && !covered_reqs.contains(req.id.as_str()) {
            findings.push(ReadinessFinding {
                id: format!("BR-REQ-{}-UNCOVERED", req.id),
                category: "uncovered_requirement".to_owned(),
                severity: ReadinessSeverity::Warning,
                location: format!("## Requirements > {}", req.id),
                line: Some(req.line),
                message: format!(
                    "Requirement {} is not referenced by any feature in ## Features.",
                    req.id
                ),
                challenge_question:
                    "Which feature owns delivery and verification of this requirement?".to_owned(),
            });
        }
    }

    if !prd.acceptance_criteria.is_empty() {
        let joined = prd.acceptance_criteria.join(" ");
        if !contains_any_word(&joined, BOUNDARY_WORDS) {
            findings.push(ReadinessFinding {
                id: "BR-AC-BOUNDARY".to_owned(),
                category: "boundary_coverage".to_owned(),
                severity: ReadinessSeverity::Info,
                location: "## Acceptance Criteria".to_owned(),
                line: None,
                message: "Project acceptance criteria cover happy paths without naming an explicit failure or boundary condition.".to_owned(),
                challenge_question:
                    "What invalid input, limit, or failure mode should fail closed?".to_owned(),
            });
        }
    }

    for task in &prd.tasks {
        if task.acceptance_criteria.is_empty() {
            findings.push(ReadinessFinding {
                id: format!("BR-TASK-{}-CRITERIA", task.id),
                category: "missing_acceptance_criteria".to_owned(),
                severity: ReadinessSeverity::Warning,
                location: format!("## Tasks > {}", task.id),
                line: Some(task.line),
                message: format!("Task {} has no declared **Acceptance criteria:**.", task.id),
                challenge_question: "What observable checks prove this task is complete?"
                    .to_owned(),
            });
        } else {
            let joined = task.acceptance_criteria.join(" ");
            if !contains_any_word(&joined, BOUNDARY_WORDS) {
                findings.push(ReadinessFinding {
                    id: format!("BR-TASK-{}-BOUNDARY", task.id),
                    category: "boundary_coverage".to_owned(),
                    severity: ReadinessSeverity::Info,
                    location: format!("## Tasks > {} > Acceptance criteria", task.id),
                    line: Some(task.line),
                    message: format!(
                        "Task {} acceptance criteria do not yet mention an error or boundary case.",
                        task.id
                    ),
                    challenge_question:
                        "Which failure or edge condition should this task's tests prove?"
                            .to_owned(),
                });
            }
        }

        if task.verification_commands.is_empty() {
            findings.push(ReadinessFinding {
                id: format!("BR-TASK-{}-VERIFICATION", task.id),
                category: "missing_verification".to_owned(),
                severity: ReadinessSeverity::Warning,
                location: format!("## Tasks > {}", task.id),
                line: Some(task.line),
                message: format!(
                    "Task {} has no literal **Verification:** commands.",
                    task.id
                ),
                challenge_question:
                    "Which automated test or check command independently verifies this task?"
                        .to_owned(),
            });
        }
    }

    let warning_count = findings
        .iter()
        .filter(|f| f.severity == ReadinessSeverity::Warning)
        .count();
    let info_count = findings
        .iter()
        .filter(|f| f.severity == ReadinessSeverity::Info)
        .count();

    ReadinessReport {
        findings,
        warning_count,
        info_count,
        advisory_only: true,
    }
}

/// Linear-time ASCII word-boundary match (zero regex / ReDoS risk).
fn contains_any_word(text: &str, words: &[&str]) -> bool {
    let lower = text.to_ascii_lowercase();
    for token in lower.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-')) {
        if token.is_empty() {
            continue;
        }
        let cleaned = token.trim_matches('-');
        if words.contains(&cleaned) {
            return true;
        }
    }
    false
}
