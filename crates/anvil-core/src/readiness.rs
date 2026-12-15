//! Pure, zero-I/O, advisory behavioural readiness assessment (`prd assess`).
//!
//! Findings are strictly informational (`advisory_only = true`), deterministic,
//! and source-anchored — they never mutate state or block lifecycle gates.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

use pulldown_cmark::{Event, LinkType, Parser, Tag, TagEnd};
use serde::{Deserialize, Serialize};

use crate::ids::TaskId;
use crate::prd_parser::{ParsedPrd, ParsedTask, RichSectionKind};

/// Advisory checks are selected explicitly, never inferred from the PRD ID.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReadinessProfile {
    /// Preserve the original checks on lean fields only.
    Lean,
    /// Use supporting evidence from the optional sections when present.
    #[default]
    Standard,
    /// Also ask for measurable targets, controls and release guidance.
    Rich,
}

/// A profile flag must name one of the documented profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("expected a readiness profile of lean, standard or rich")]
pub struct ReadinessProfileError;

impl FromStr for ReadinessProfile {
    type Err = ReadinessProfileError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "lean" => Ok(Self::Lean),
            "standard" => Ok(Self::Standard),
            "rich" => Ok(Self::Rich),
            _ => Err(ReadinessProfileError),
        }
    }
}

impl fmt::Display for ReadinessProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Lean => "lean",
            Self::Standard => "standard",
            Self::Rich => "rich",
        })
    }
}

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
    /// Selected checks. Historical reports had no profile field.
    #[serde(default)]
    pub profile: ReadinessProfile,
    /// Recognized rich headings, in document order, whether completed or not.
    #[serde(default)]
    pub rich_sections_present: Vec<RichSectionKind>,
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
    assess_behavioral_readiness_with_profile(prd, ReadinessProfile::default())
}

/// Assess a PRD without accessing state, changing the source or enforcing a gate.
#[must_use]
pub fn assess_behavioral_readiness_with_profile(
    prd: &ParsedPrd,
    profile: ReadinessProfile,
) -> ReadinessReport {
    let mut findings = Vec::new();
    let rich_sections_present: Vec<_> = prd.rich_context.sections.iter().map(|s| s.kind).collect();
    let has_edge_cases = profile != ReadinessProfile::Lean
        && !decision_text(prd, RichSectionKind::EdgeCases).is_empty();

    if !contains_any_word(&prd.summary, ACTOR_WORDS)
        && (profile == ReadinessProfile::Lean
            || decision_text(prd, RichSectionKind::TargetUsers).is_empty())
    {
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

    if !has_edge_cases && !prd.acceptance_criteria.is_empty() {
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

    if profile != ReadinessProfile::Lean {
        let constraints = decision_text(prd, RichSectionKind::Architecture);
        if rich_sections_present.contains(&RichSectionKind::Architecture) && constraints.is_empty()
        {
            findings.push(advisory(
                "BR-CONSTRAINTS",
                "constraint_hygiene",
                "## Architecture & Technical Constraints",
                "The constraints section has no concrete guidance.",
                "What must the implementation preserve or prohibit?",
            ));
        }
        if profile == ReadinessProfile::Rich {
            assess_rich_sections(prd, &constraints, has_edge_cases, &mut findings);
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
        profile,
        rich_sections_present,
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

fn advisory(
    id: &str,
    category: &str,
    location: &str,
    message: &str,
    challenge: &str,
) -> ReadinessFinding {
    ReadinessFinding {
        id: id.to_owned(),
        category: category.to_owned(),
        severity: ReadinessSeverity::Warning,
        location: location.to_owned(),
        line: None,
        message: message.to_owned(),
        challenge_question: challenge.to_owned(),
    }
}

fn assess_rich_sections(
    prd: &ParsedPrd,
    constraints: &str,
    has_edge_cases: bool,
    findings: &mut Vec<ReadinessFinding>,
) {
    let metrics = decision_text(prd, RichSectionKind::SuccessMetrics);
    // A percentile name such as p95 is not by itself a target.
    if !metrics
        .lines()
        .map(|line| label_value(line).unwrap_or(line))
        .flat_map(|value| value.split(|c: char| !(c.is_alphanumeric() || c == '.')))
        .any(|word| word == "zero" || word.starts_with(|c: char| c.is_ascii_digit()))
    {
        findings.push(advisory(
            "BR-RICH-KPI",
            "measurable_outcome",
            "## Success Metrics & KPIs",
            "No measurable success target is stated.",
            "Which metric, target value and measurement window establish success?",
        ));
    }

    let security = [
        "security",
        "access",
        "authentication",
        "authorization",
        "permissions",
        "privacy",
        "encrypt",
        "encryption",
    ];
    let migration = [
        "migration",
        "migrations",
        "migrate",
        "upgrade",
        "backfill",
        "compatibility",
        "legacy",
    ];
    if !contains_any_word(constraints, &security) || !contains_any_word(constraints, &migration) {
        findings.push(advisory(
            "BR-RICH-CONSTRAINTS",
            "technical_constraints",
            "## Architecture & Technical Constraints",
            "Security or migration guidance is missing.",
            "What access rules apply and how will existing data be preserved during upgrade?",
        ));
    }

    if !has_edge_cases {
        findings.push(advisory(
            "BR-RICH-EDGE",
            "boundary_coverage",
            "## Edge Cases & Failure Modes",
            "No edge case or failure response is documented.",
            "How should the product respond to invalid input or a dependency failure?",
        ));
    }

    let rollout = decision_text(prd, RichSectionKind::Rollout);
    let deployment = [
        "rollout",
        "roll-out",
        "deploy",
        "deployment",
        "canary",
        "pilot",
        "enable",
    ];
    let recovery = ["rollback", "roll-back", "revert", "restore", "disable"];
    if !(contains_any_word(&rollout, &deployment) || rollout.contains("roll out"))
        || !(contains_any_word(&rollout, &recovery) || rollout.contains("roll back"))
    {
        findings.push(advisory(
            "BR-RICH-ROLLOUT",
            "rollout_and_rollback",
            "## Rollout, Observability & Rollback",
            "Rollout or rollback guidance is missing.",
            "How will this ship, what will you monitor and how will you revert it?",
        ));
    }
}

/// Collect authored prose without counting example code, link URLs, markup
/// or targeting metadata (such as R001) as evidence of a product decision.
fn decision_text(prd: &ParsedPrd, kind: RichSectionKind) -> String {
    let mut decisions = String::new();
    let Some(section) = prd
        .rich_context
        .sections
        .iter()
        .find(|section| section.kind == kind)
    else {
        return decisions;
    };
    for block in &section.blocks {
        let mut body = String::new();
        let mut skip_text = false;
        let mut has_heading = false;
        // A definition outside this block is invisible to the local Markdown
        // parser. Resolve only labels that the full document recognized.
        let external_label = |link: pulldown_cmark::BrokenLink<'_>| {
            prd.rich_reference_labels
                .contains(link.reference.as_ref())
                .then(|| ("".into(), "".into()))
        };
        for event in Parser::new_with_broken_link_callback(
            &block.markdown,
            pulldown_cmark::Options::empty(),
            Some(external_label),
        ) {
            match event {
                Event::Start(Tag::Heading { .. }) if body.is_empty() => has_heading = true,
                Event::Start(
                    Tag::CodeBlock(_)
                    | Tag::Link {
                        link_type: LinkType::Autolink | LinkType::Email,
                        ..
                    },
                ) => skip_text = true,
                Event::End(TagEnd::CodeBlock | TagEnd::Link) => skip_text = false,
                Event::Text(text) if !skip_text => body.push_str(&text),
                // Retain inline identifiers and targets, but do not interpret
                // code syntax (JSON arrays, generic types) as prompt delimiters.
                Event::Code(text) if !skip_text => {
                    body.push_str(&text.replace(['[', '<', '{', ':'], " "));
                }
                Event::SoftBreak | Event::HardBreak => body.push('\n'),
                Event::End(TagEnd::Paragraph | TagEnd::Item | TagEnd::Heading(_)) => {
                    body.push_str("\n\n");
                }
                _ => {}
            }
        }
        body.make_ascii_lowercase();
        let mut paragraphs = body.split("\n\n");
        let heading = if has_heading { paragraphs.next() } else { None };
        let start = decisions.len();
        for paragraph in paragraphs {
            // A label starts a new answer even without a blank line. Ordinary
            // line wrapping stays with its prompt (including "TODO:").
            let mut answer = String::new();
            for line in paragraph.lines().map(str::trim) {
                if is_scope_metadata(line) {
                    continue;
                }
                if UNFINISHED.contains(&line.trim_end_matches(':')) {
                    // A standalone marker introduces all following lines in
                    // this paragraph, even if several have their own labels.
                    append_decision(&mut decisions, &answer);
                    answer.clear();
                    break;
                }
                if label_value(line).is_some() {
                    append_decision(&mut decisions, &answer);
                    answer.clear();
                }
                if !answer.is_empty() {
                    answer.push(' ');
                }
                answer.push_str(line);
            }
            append_decision(&mut decisions, &answer);
        }
        // H3s such as "Migration" can label a decision, but never supply one.
        if let Some(title) = heading
            && decisions.len() > start
            && matches!(
                kind,
                RichSectionKind::Architecture | RichSectionKind::Rollout
            )
        {
            decisions.push_str(title);
            decisions.push('\n');
        }
    }
    decisions
}

fn is_scope_metadata(text: &str) -> bool {
    let Some((label, _)) = text.split_once(':') else {
        return false;
    };
    let label = label.trim_matches('*');
    label.eq_ignore_ascii_case("required") || label.eq_ignore_ascii_case("requirements")
}

fn label_value(line: &str) -> Option<&str> {
    let (label, value) = line.split_once(':')?;
    (!label.is_empty()
        && label
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '&')))
    .then(|| value.trim())
}

const UNFINISHED: &[&str] = &["todo", "tbd", "tbc", "fixme", "placeholder"];

const INLINE_EDITORIAL_NOTES: &[&str] = &[
    "rare",
    "optional",
    "default",
    "legacy",
    "beta",
    "experimental",
    "internal",
    "deprecated",
    "advisory",
    "note",
    "info",
    "strict",
    "read-only",
    "readonly",
];

fn contains_bracketed_placeholder(value: &str) -> bool {
    let trimmed = value.trim();

    let mut prev_char: Option<char> = None;
    for (idx, ch) in value.char_indices() {
        if ch == '<' {
            // Preserve identifier-preceded generic/type brackets (`Result<Draft, Error>`,
            // `Vec::<TaskId>`), while rejecting standalone bracketed prompts (`<name>`,
            // `<describe failure mode>`).
            let preceded_by_ident =
                prev_char.is_some_and(|p| p.is_alphanumeric() || matches!(p, '_' | ':'));
            if !preceded_by_ident
                && let Some(rest) = value.get(idx + 1..)
                && rest.starts_with(char::is_alphabetic)
            {
                return true;
            }
        } else if ch == '['
            && let Some(rest) = value.get(idx + 1..)
            && rest.starts_with(char::is_alphabetic)
        {
            // Preserve short inline editorial notes (for example `[rare]`, `[optional]`)
            // inside completed prose, while continuing to filter out template slots
            // (`[TBD]`, `[placeholder]`, `[role]`, `[condition]`, `[fill in]`, `[describe ...]`).
            let Some((inner_raw, _after)) = rest.split_once(']') else {
                return true;
            };
            let inner = inner_raw.trim();
            let lower = inner.to_ascii_lowercase();
            let is_entire_value = trimmed.starts_with('[')
                && trimmed.ends_with(']')
                && trimmed
                    .get(1..trimmed.len().saturating_sub(1))
                    .is_some_and(|body| body.trim() == inner);
            let is_editorial_note = !is_entire_value
                && (INLINE_EDITORIAL_NOTES.contains(&lower.as_str())
                    || (lower.starts_with('v')
                        && lower.len() >= 2
                        && lower[1..].bytes().all(|b| b.is_ascii_digit() || b == b'.')));
            if !is_editorial_note {
                return true;
            }
        }
        prev_char = Some(ch);
    }
    false
}

fn append_decision(decisions: &mut String, line: &str) {
    let value = label_value(line).unwrap_or(line);
    let prompt = ["describe ", "specify ", "enter ", "define ", "fill in "];
    if !value.chars().any(char::is_alphanumeric)
        || value.ends_with(['?', ':'])
        || contains_any_word(line, UNFINISHED)
        || prompt.iter().any(|prefix| value.starts_with(prefix))
        || value.contains("{{")
        || contains_bracketed_placeholder(value)
    {
        return;
    }
    decisions.push_str(line);
    decisions.push('\n');
}

/// One acceptance criterion that is not covered by any `(covers ...)` verification annotation (`R007`, `T181`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UncoveredCriterion {
    /// 1-based criterion index in `ParsedTask::acceptance_criteria`.
    pub index: usize,
    /// Criterion text as written in the PRD.
    pub text: String,
}

/// Deterministic criterion-to-check coverage report for one parsed task (`R007`, `T181`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskCoverageReport {
    /// Canonical task identifier.
    pub task_id: TaskId,
    /// Total acceptance criteria declared on this task.
    pub total_criteria: usize,
    /// Sorted, deduplicated 1-based criterion indices covered by at least one verification check.
    pub covered_indices: Vec<usize>,
    /// Uncovered acceptance criteria in document order.
    pub uncovered: Vec<UncoveredCriterion>,
    /// True when at least one verification check on this task declared a `(covers ...)` annotation.
    pub has_coverage_marks: bool,
}

/// Deterministic criterion-to-check coverage report for a whole parsed PRD (`R007`, `T181`).
///
/// Pure and advisory-only (`D001`): never blocks parsing or approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdCoverageReport {
    /// Total acceptance criteria across all parsed tasks.
    pub total_criteria: usize,
    /// Total acceptance criteria covered by at least one `(covers ...)` mark.
    pub covered_criteria: usize,
    /// Total acceptance criteria with no covering check.
    pub uncovered_criteria: usize,
    /// True when at least one task in the PRD carries a `(covers ...)` mark.
    pub has_any_coverage_marks: bool,
    /// Per-task coverage breakdown in PRD task order.
    pub tasks: Vec<TaskCoverageReport>,
    /// Grouped one-line summary when the PRD has uncovered criteria and zero coverage marks (`T181`, `T009`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary_line: Option<String>,
}

/// Advisory diagnostic for a PRD verification check referencing a missing test file or
/// unavailable executable (`R008`, `MKT-B-11`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationCheckWarning {
    pub line: usize,
    pub task_id: String,
    pub kind: String,
    pub command: String,
    pub cause: String,
}

/// Compute deterministic criterion-to-check coverage for a single [`ParsedTask`] (`R007`, `T181`).
#[must_use]
pub fn compute_task_coverage(task: &ParsedTask) -> TaskCoverageReport {
    let total_criteria = task.acceptance_criteria.len();
    let mut covered = BTreeSet::new();
    let mut has_coverage_marks = false;

    for check in &task.verification_checks {
        if !check.covers.is_empty() {
            has_coverage_marks = true;
            for &idx in &check.covers {
                if idx >= 1 && idx <= total_criteria {
                    covered.insert(idx);
                }
            }
        }
    }

    let mut uncovered = Vec::new();
    for (zero_idx, text) in task.acceptance_criteria.iter().enumerate() {
        let one_idx = zero_idx + 1;
        if !covered.contains(&one_idx) {
            uncovered.push(UncoveredCriterion {
                index: one_idx,
                text: text.clone(),
            });
        }
    }

    TaskCoverageReport {
        task_id: task.id.clone(),
        total_criteria,
        covered_indices: covered.into_iter().collect(),
        uncovered,
        has_coverage_marks,
    }
}

/// Compute deterministic criterion-to-check coverage across all tasks in a [`ParsedPrd`] (`R007`, `T181`).
///
/// When no task carries `(covers ...)` annotations and at least one acceptance criterion exists,
/// `summary_line` groups all uncovered criteria into a single summary string so callers avoid
/// emitting one warning per criterion.
#[must_use]
pub fn compute_prd_coverage(prd: &ParsedPrd) -> PrdCoverageReport {
    let mut tasks = Vec::with_capacity(prd.tasks.len());
    let mut total_criteria = 0usize;
    let mut covered_criteria = 0usize;
    let mut uncovered_criteria = 0usize;
    let mut tasks_with_criteria = 0usize;
    let mut has_any_coverage_marks = false;

    for task in &prd.tasks {
        let report = compute_task_coverage(task);
        if report.total_criteria > 0 {
            tasks_with_criteria += 1;
        }
        total_criteria += report.total_criteria;
        covered_criteria += report.covered_indices.len();
        uncovered_criteria += report.uncovered.len();
        if report.has_coverage_marks {
            has_any_coverage_marks = true;
        }
        tasks.push(report);
    }

    let summary_line = if !has_any_coverage_marks && uncovered_criteria > 0 {
        let criterion_word = if uncovered_criteria == 1 {
            "criterion"
        } else {
            "criteria"
        };
        let task_word = if tasks_with_criteria == 1 {
            "task"
        } else {
            "tasks"
        };
        let verb = if uncovered_criteria == 1 {
            "has"
        } else {
            "have"
        };
        Some(format!(
            "No coverage marks declared: {uncovered_criteria} acceptance {criterion_word} across {tasks_with_criteria} {task_word} {verb} no `(covers ...)` check mapping."
        ))
    } else {
        None
    };

    PrdCoverageReport {
        total_criteria,
        covered_criteria,
        uncovered_criteria,
        has_any_coverage_marks,
        tasks,
        summary_line,
    }
}
