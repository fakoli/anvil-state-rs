//! Pure offline CommonMark PRD parser, typed `A###` assumptions, YAML evidence contracts,
//! and title-invariant `material_sha256` computation.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use pulldown_cmark::{Event as MdEvent, HeadingLevel, Parser as MdParser, Tag, TagEnd};
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use serde_saphyr::granit_parser::{
    Event as YamlEvent, Options as YamlParserOptions, Parser as YamlEventParser,
};
use serde_saphyr::options::AliasLimits;
use serde_saphyr::{
    Budget, DuplicateKeyPolicy, MergeKeyPolicy, NonFiniteFloatPolicy, Options as YamlOptions,
};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::canonical::sha256_hex;
use crate::error::CoreError;
use crate::ids::{PrdId, TaskId, normalize_conflict_path};
use crate::redact::contains_secret_literal;

/// Maximum accepted PRD markdown size in bytes (`4 MiB`).
pub const MAX_PRD_BYTES: usize = 4 * 1024 * 1024;
/// Maximum canonical JSON-encoded byte length accepted for PRD markdown (`5 MiB - 64 KiB`),
/// guaranteeing `PrdStatusChanged` approval events always fit within `MAX_EVENT_LINE_BYTES`
/// (`5 MiB`) with `64 KiB` of envelope headroom.
pub const MAX_PRD_ENCODED_JSON_BYTES: usize = 5 * 1024 * 1024 - 64 * 1024;

/// Compute the exact canonical JSON-encoded byte length of `markdown` (matching
/// `crate::canonical::canonical_json_bytes`), in O(n) with zero allocations.
#[must_use]
pub fn prd_json_encoded_len(markdown: &str) -> usize {
    let mut len: usize = 2; // outer quotes
    for b in markdown.bytes() {
        let delta = match b {
            b'"' | b'\\' | b'\n' | b'\r' | b'\t' | 0x08 | 0x0C => 2,
            0x00..=0x1F => 6,
            _ => 1,
        };
        len = len.saturating_add(delta);
    }
    len
}
/// Maximum canonical H1 project title size in UTF-8 bytes.
pub const MAX_TITLE_BYTES: usize = 512;
/// Maximum decision identifier length in UTF-8 bytes.
pub const MAX_DECISION_ID_BYTES: usize = 128;
/// Maximum single-line decision resolution length in UTF-8 bytes.
pub const MAX_DECISION_RESOLUTION_BYTES: usize = 8_192;
/// Maximum number of typed `A###` assumptions per PRD.
pub const MAX_ASSUMPTIONS: usize = 100;
/// Maximum statement length in Unicode scalar characters for an assumption.
pub const MAX_ASSUMPTION_STATEMENT_CHARS: usize = 500;
/// Maximum rationale length in Unicode scalar characters for an assumption.
pub const MAX_ASSUMPTION_RATIONALE_CHARS: usize = 1_000;
/// Maximum requirement references per assumption.
pub const MAX_ASSUMPTION_REQUIREMENTS: usize = 100;
/// Maximum YAML byte size for a single `**Artifact assertions:**` block.
pub const MAX_ASSERTIONS_YAML_BYTES: usize = 65_536;
/// Maximum diagnostics returned in a single [`PrdParseError`].
pub const MAX_DIAGNOSTICS: usize = 64;
/// Maximum Unicode scalar characters in a single diagnostic message.
pub const MAX_DIAGNOSTIC_MESSAGE_CHARS: usize = 512;
/// Fixed sentinel substituted for the H1 title when computing `material_sha256`.
pub const PRD_MATERIAL_TITLE_SENTINEL: &str = "__ANVIL_PRD_TITLE__";
/// Domain prefix for PRD material SHA-256 hashing.
pub const DOMAIN_PRD_MATERIAL: &str = "anvil.v2.prd_material\0";

/// Typed error code for a PRD parse diagnostic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrdErrorCode {
    /// PRD exceeded size bounds.
    InputTooLarge,
    /// Input or title contained forbidden control or bidi override characters.
    UnsafeControlChar,
    /// A required top-level section (`# Project`, `## Summary`, `## Goals`, `## Requirements`) is absent.
    MissingRequiredSection,
    /// Heading syntax or section nesting is malformed.
    InvalidHeading,
    /// Entity ID failed strict format validation (for example, suffixed `R003a`).
    InvalidId,
    /// Duplicate entity ID in the same PRD.
    DuplicateId,
    /// Reference points to an undefined requirement, feature, or task.
    UnknownReference,
    /// Typed `A###` assumption block is malformed or exceeds bounds.
    MalformedAssumption,
    /// Task or feature structured field is malformed.
    MalformedField,
    /// Fenced YAML block under `**Artifact assertions:**` is missing, unclosed, or invalid.
    MalformedYamlBlock,
    /// Task lists itself as a dependency.
    SelfDependency,
}

/// One bounded, source-anchored PRD parse diagnostic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdParseDiagnostic {
    /// Logical section name (for example, `"# Project"`, `"requirements"`, `"assumptions"`, `"tasks"`).
    pub section: String,
    /// 1-based line number in the markdown source (`0` for whole-document errors).
    pub line: usize,
    /// Machine-readable error code.
    pub code: PrdErrorCode,
    /// Bounded human-readable diagnostic message (never echoes unsafe title bytes).
    pub message: String,
}

/// Structured, bounded failure returned by [`parse_prd`] and [`compute_material_sha256`].
#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdParseError {
    /// Bounded diagnostics collected during parsing.
    pub diagnostics: Vec<PrdParseDiagnostic>,
    /// True if additional diagnostics were omitted after hitting [`MAX_DIAGNOSTICS`].
    pub truncated: bool,
}

impl PrdParseError {
    /// Short explanation for error envelopes that already include the count
    /// and individual source locations.
    #[must_use]
    pub fn summary(&self) -> String {
        self.diagnostics
            .first()
            .map_or_else(|| self.to_string(), |diagnostic| diagnostic.message.clone())
    }
}

impl fmt::Display for PrdParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PRD parse failed with {} error(s)",
            self.diagnostics.len()
        )?;
        if let Some(first) = self.diagnostics.first() {
            write!(
                f,
                ": [{} line {}] {}",
                first.section, first.line, first.message
            )?;
        }
        if self.truncated {
            write!(f, " (additional diagnostics truncated)")?;
        }
        Ok(())
    }
}

/// Optional release target metadata parsed from `**Release:**` or `## Release`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParsedRelease {
    /// Human-facing version string.
    pub version: String,
    /// Optional git milestone/release tag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
}

/// One parsed requirement from `## Requirements`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParsedRequirement {
    /// Strict `R<digits>` identifier (for example, `"R001"`).
    pub id: String,
    /// Requirement statement text.
    pub text: String,
    /// 1-based source line number.
    pub line: usize,
}

/// One typed `A###` assumption block from `## Assumptions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParsedAssumption {
    /// Strict `A<digits>` identifier (for example, `"A001"`).
    pub id: String,
    /// Bounded assumption statement.
    pub statement: String,
    /// Bounded single-line rationale.
    pub rationale: String,
    /// Optional referenced requirement IDs (empty means global assumption).
    pub requirements: Vec<String>,
    /// 1-based heading line number.
    pub line: usize,
}

/// One feature grouping from `## Features`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParsedFeature {
    /// Strict `F<3+ digits>` identifier (for example, `"F001"`).
    pub id: String,
    /// Feature title.
    pub title: String,
    /// Optional prose description.
    pub description: String,
    /// Referenced requirement IDs.
    pub requirements: Vec<String>,
    /// 1-based heading line number.
    pub line: usize,
}

/// Priority of a parsed task, ordered by increasing urgency.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum TaskPriority {
    /// Low priority.
    Low,
    /// Medium priority (default).
    #[default]
    Medium,
    /// High priority.
    High,
    /// Critical priority.
    Critical,
}

impl TaskPriority {
    /// All valid task priority levels in ascending urgency order.
    pub const ALL: [Self; 4] = [Self::Low, Self::Medium, Self::High, Self::Critical];

    /// Canonical lowercase snake_case string representation matching SQLite Schema v2.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Parse a canonical lowercase task priority string.
    #[must_use]
    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw {
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }
}

impl std::fmt::Display for TaskPriority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Category of a parsed task.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskType {
    /// Net-new feature work (default).
    #[default]
    Feature,
    /// Defect fix.
    Bugfix,
    /// Internal restructuring without external behavior change.
    Refactor,
    /// Modification of existing behavior.
    Modify,
}

impl TaskType {
    /// Stable lowercase wire/SQLite representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Feature => "feature",
            Self::Bugfix => "bugfix",
            Self::Refactor => "refactor",
            Self::Modify => "modify",
        }
    }

    /// Parse from canonical lowercase representation.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "feature" => Some(Self::Feature),
            "bugfix" => Some(Self::Bugfix),
            "refactor" => Some(Self::Refactor),
            "modify" => Some(Self::Modify),
            _ => None,
        }
    }
}

/// Strict canonical claim kinds inside a task's `**Claims:**` contract
/// (matching `docs/prd-template.md` and `TaskClaim`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskClaimKind {
    /// Quantitative benchmark, timing, or metric measurement.
    Measurement,
    /// Schema, replay, migration, or data-integrity guarantee.
    DataIntegrity,
    /// Behavioral end-to-end or contract validation.
    BehavioralValidation,
    /// Independent review or audit verdict.
    ReviewVerdict,
    /// Default generic claim kind when omitted in `**Claims:**`.
    #[default]
    Generic,
}

/// One claim entry parsed from `**Claims:**`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskClaimSpec {
    /// Stable claim token ID.
    pub id: String,
    /// Canonical claim kind (defaults to [`TaskClaimKind::Generic`] when omitted).
    #[serde(default)]
    pub kind: TaskClaimKind,
    /// Optional subject descriptor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
}

/// Supported artifact serialization formats in `**Artifact assertions:**`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactFormat {
    /// JSON artifact format (default).
    #[default]
    Json,
}

/// All 12 canonical predicate operators for declarative JSON artifact assertions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PredicateOp {
    /// Path resolves to at least one value (even if `null`).
    Exists,
    /// Path resolves to a non-null value.
    NotNull,
    /// Value equals `value`.
    Equals,
    /// Value does not equal `value`.
    NotEquals,
    /// String/list value contains `value`.
    Contains,
    /// String/list value does not contain `value`.
    NotContains,
    /// Numeric value is strictly greater than `value`.
    Gt,
    /// Numeric value is greater than or equal to `value`.
    Gte,
    /// Numeric value is strictly less than `value`.
    Lt,
    /// Numeric value is less than or equal to `value`.
    Lte,
    /// Collection/string length equals non-negative integer `value`.
    LenEq,
    /// Collection/string length is at least non-negative integer `value`.
    LenGte,
}

/// Float-free canonical value stored in [`Predicate`] so [`ParsedPrd`] always
/// serializes cleanly via [`crate::canonical::canonical_json_bytes`] (`R003`).
///
/// Finite YAML decimals are encoded as canonical decimal strings (`Decimal(String)`)
/// rather than raw IEEE-754 `f64`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum AssertionValue {
    /// JSON `null`.
    Null,
    /// Boolean scalar.
    Bool(bool),
    /// Signed 64-bit integer scalar.
    Int(i64),
    /// Canonical finite decimal string (for example, `"0.95"`, `"-12.5"`).
    Decimal(String),
    /// UTF-8 string scalar.
    String(String),
    /// Ordered list of nested assertion values.
    List(Vec<AssertionValue>),
    /// Sorted map of nested assertion values.
    Object(BTreeMap<String, AssertionValue>),
}

/// One machine-checkable predicate inside [`ArtifactAssertion::assertions`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Predicate {
    /// Dotted JSON path with optional single-level `[*]` wildcard (for example, `errors[*].stage`).
    pub path: String,
    /// Canonical predicate operator.
    pub op: PredicateOp,
    /// Optional comparison value (omitted for `exists`/`not_null`; float-free canonical representation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<AssertionValue>,
}

/// One declarative artifact assertion entry parsed from a fenced YAML block
/// under `**Artifact assertions:**` (aligned with `docs/prd-template.md`, `R006`, and `T005`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactAssertion {
    /// Normalized repository-relative artifact path.
    pub artifact: String,
    /// Artifact format (defaults to [`ArtifactFormat::Json`]).
    #[serde(default)]
    pub format: ArtifactFormat,
    /// Optional bound claim ID declared in the task's `**Claims:**`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim: Option<String>,
    /// Content predicates evaluated over the artifact.
    #[serde(default)]
    pub assertions: Vec<Predicate>,
    /// Optional ordered pipeline stages for phase predicates.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stage_order: Vec<String>,
    /// Optional dotted path locating failure or reached stage values in the artifact.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage_path: Option<String>,
    /// Optional stage the artifact must reach (must appear in `stage_order`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub must_reach: Option<String>,
    /// Optional stage before which failure is forbidden (must appear in `stage_order`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub must_not_fail_before: Option<String>,
}

/// One parsed verification check bullet from a task's `**Verification:**` list (`R007`, `T181`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationCheckSpec {
    /// Executable verification command with any trailing `(covers ...)` suffix stripped.
    pub command: String,
    /// Sorted, deduplicated 1-based acceptance-criterion indices named by `(covers ...)`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub covers: Vec<usize>,
    /// 1-based line number of this verification bullet in the PRD Markdown.
    #[serde(default)]
    pub line: usize,
}

/// One task block parsed from `## Tasks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParsedTask {
    /// Strict validated task/subtask ID (`T001`, `T001.1`, ...).
    pub id: TaskId,
    /// Owning feature ID (`F001`, ...).
    pub feature_id: String,
    /// Task title.
    pub title: String,
    /// Task priority.
    pub priority: TaskPriority,
    /// Task type.
    pub task_type: TaskType,
    /// Optional free-form prose description.
    pub description: String,
    /// Normalized likely modified files.
    pub likely_files: Vec<String>,
    /// Upstream semantic dependencies.
    pub dependencies: Vec<TaskId>,
    /// Per-task acceptance criteria bullets.
    pub acceptance_criteria: Vec<String>,
    /// Literal shell verification commands (with any `(covers ...)` suffix stripped).
    pub verification_commands: Vec<String>,
    /// Structured verification checks with optional `(covers ...)` annotations and line numbers (`R007`, `T181`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verification_checks: Vec<VerificationCheckSpec>,
    /// Optional evidence claims.
    pub claims: Vec<TaskClaimSpec>,
    /// Optional declarative artifact assertions parsed from fenced YAML.
    pub artifact_assertions: Vec<ArtifactAssertion>,
    /// 1-based heading line number.
    pub line: usize,
}

/// Maximum raw body and, separately, expanded asset reference bytes per rich section.
pub const MAX_RICH_SECTION_BYTES: usize = 32 * 1024;

/// A rich H2 and its aliases share one identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RichSectionKind {
    /// Problem statement and motivation.
    ProblemStatement,
    /// Target users and journeys.
    TargetUsers,
    /// Success metrics and KPIs.
    SuccessMetrics,
    /// Mandatory architecture, security and migration constraints.
    Architecture,
    /// Edge cases and failure modes.
    EdgeCases,
    /// Rollout, observability and rollback.
    Rollout,
}

impl RichSectionKind {
    fn from_heading(name: &str) -> Option<Self> {
        match name {
            "problem statement" | "problem statement & why now" => Some(Self::ProblemStatement),
            "target users & journeys" | "target users & user journeys" => Some(Self::TargetUsers),
            "success metrics & kpis" => Some(Self::SuccessMetrics),
            "architecture & technical constraints"
            | "architecture, security & migration constraints" => Some(Self::Architecture),
            "edge cases & failure modes" => Some(Self::EdgeCases),
            "rollout, observability & rollback" => Some(Self::Rollout),
            _ => None,
        }
    }
}

/// Global section preamble or one H3 subsection, including its original Markdown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RichBlock {
    /// Exact Markdown, including any H3 heading, metadata and line endings.
    pub markdown: String,
    /// An empty list means the block applies to all requirements.
    pub requirement_ids: Vec<String>,
    /// True for all architecture blocks and other explicitly required blocks.
    pub required: bool,
    /// Resolved Markdown destinations only. No asset is loaded.
    pub asset_references: Vec<String>,
}

/// One optional rich H2 section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RichSection {
    /// Canonical section identity.
    pub kind: RichSectionKind,
    /// Original H2 title, preserving any alias.
    pub heading: String,
    /// Global preamble, if present, followed by H3 subsections.
    pub blocks: Vec<RichBlock>,
}

/// Sections and their blocks retain document order for deterministic packet selection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdRichContext {
    /// At most one occurrence of each section kind.
    pub sections: Vec<RichSection>,
}

impl PrdRichContext {
    /// Whether this PRD has no rich sections.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.sections.is_empty()
    }

    /// Return the complete context only when raw Markdown and resolved targets
    /// can both be displayed verbatim. Markdown entities can hide a sensitive
    /// key, and a reference definition can live outside the rich sections.
    #[must_use]
    pub fn for_display(&self) -> Option<&Self> {
        self.sections
            .iter()
            .flat_map(|section| &section.blocks)
            .all(|block| {
                !contains_secret_literal(&block.markdown)
                    && !block
                        .asset_references
                        .iter()
                        .any(|target| contains_secret_literal(target))
            })
            .then_some(self)
    }

    /// Validate a self-contained rich document without an external source.
    pub fn validate_for_storage<'a>(
        &self,
        requirement_ids: impl Iterator<Item = &'a str>,
    ) -> Result<(), &'static str> {
        self.validate_for_replay(requirement_ids, &BTreeMap::new())
    }

    /// Capture only references whose effective target would be missing or
    /// different when parsing the stored fragments without the rest of the PRD.
    pub fn validate_for_sync<'a>(
        &self,
        requirement_ids: impl Iterator<Item = &'a str>,
        source: &str,
    ) -> Result<BTreeMap<String, String>, &'static str> {
        // A matching source digest alone cannot bind separately supplied
        // annotations to that source. Check only its rich sections.
        if source.len() > MAX_PRD_BYTES {
            return Err("Oversized PRD source");
        }
        let known = requirement_ids.map(str::to_owned).collect();
        self.check_markdown(source, &known, |_| None)?;
        let document = std::cell::OnceCell::new();
        self.check_fragments(&known, |label| {
            let parser = document.get_or_init(|| MdParser::new(source));
            let destination = &parser.reference_definitions().get(label)?.dest;
            (destination.len() <= MAX_RICH_SECTION_BYTES).then(|| destination.to_string())
        })
    }

    /// Re-derive annotations with the effective bindings from the source event.
    pub fn validate_for_replay<'a>(
        &self,
        requirement_ids: impl Iterator<Item = &'a str>,
        external: &BTreeMap<String, String>,
    ) -> Result<(), &'static str> {
        let known = requirement_ids.map(str::to_owned).collect();
        let used = self.check_fragments(&known, |label| {
            external
                .get(label)
                .filter(|value| value.len() <= MAX_RICH_SECTION_BYTES)
                .cloned()
        })?;
        if &used != external {
            return Err("Unused rich PRD reference binding");
        }
        Ok(())
    }

    fn check_fragments(
        &self,
        known: &BTreeSet<String>,
        resolve: impl Fn(&str) -> Option<String>,
    ) -> Result<BTreeMap<String, String>, &'static str> {
        if self.is_empty() {
            return Ok(BTreeMap::new());
        }
        // Preserve the document order. Parsing blocks in isolation can change
        // which target wins, e.g. [Design [v1]](doc.md) with [v1] defined later.
        let mut markdown = String::new();
        for (index, section) in self.sections.iter().enumerate() {
            if self.sections[..index]
                .iter()
                .any(|prior| prior.kind == section.kind)
                || markdown.len() + section.heading.len() + 4 > MAX_PRD_BYTES
                || has_unsafe_heading_controls(&section.heading)
                || RichSectionKind::from_heading(&normalize_section_name(&section.heading))
                    != Some(section.kind)
            {
                return Err("Invalid or duplicate rich PRD heading");
            }
            markdown.push_str("## ");
            markdown.push_str(&section.heading);
            markdown.push('\n');
            let start = markdown.len();
            for block in &section.blocks {
                if markdown.len() - start + block.markdown.len() > MAX_RICH_SECTION_BYTES
                    || markdown.len() + block.markdown.len() > MAX_PRD_BYTES
                    || block.markdown.trim().is_empty()
                {
                    return Err("Invalid or oversized rich PRD content");
                }
                markdown.push_str(&block.markdown);
            }
        }
        self.check_markdown(&markdown, known, resolve)
    }

    fn check_markdown(
        &self,
        markdown: &str,
        known: &BTreeSet<String>,
        resolve: impl Fn(&str) -> Option<String>,
    ) -> Result<BTreeMap<String, String>, &'static str> {
        let line_starts = compute_line_starts(markdown);
        let headings = extract_root_atx_headings(markdown, &line_starts);
        let sections: Vec<_> = h2_section_ranges(&headings, markdown.len())
            .into_iter()
            .filter_map(|(group, end)| {
                let kind = RichSectionKind::from_heading(&normalize_section_name(&group[0].text))?;
                Some((kind, group, end))
            })
            .collect();
        let mut diags = DiagCollector::default();
        let (parsed, used) = parse_rich_context(
            markdown,
            &sections,
            &line_starts,
            known,
            &mut diags,
            resolve,
        );
        if !diags.is_empty() || &parsed != self {
            return Err("Rich PRD annotations do not match Markdown");
        }
        Ok(used)
    }
}

/// Maximum number of non-fatal unused-text parse notices retained per PRD (`F01`).
pub const MAX_PARSE_NOTICES: usize = 64;

/// Non-fatal notice for non-empty PRD text that no section or field claimed (`R002`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdParseNotice {
    /// Section name (e.g., `"preamble"`, `"goals"`, `"requirements"`, `"features"`, `"tasks"`, or an unknown H2 heading).
    pub section: String,
    /// Original 1-based line number of the first line of the unused block.
    pub line: usize,
    /// Human-readable description of the unused text.
    pub message: String,
}

/// Complete deterministic parse output of a CommonMark PRD document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParsedPrd {
    /// Canonical H1 display title.
    pub title: String,
    /// Prose summary.
    pub summary: String,
    /// Optional release marker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<ParsedRelease>,
    /// Optional prerequisite PRD IDs declared via `**Depends on PRDs:**` or `## Prerequisites` (`R011`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub prerequisites: Vec<PrdId>,
    /// Project goals.
    pub goals: Vec<String>,
    /// Declared non-goals.
    pub non_goals: Vec<String>,
    /// Parsed requirements.
    pub requirements: Vec<ParsedRequirement>,
    /// Project-level acceptance criteria.
    pub acceptance_criteria: Vec<String>,
    /// Declared risks.
    pub risks: Vec<String>,
    /// Open questions.
    pub open_questions: Vec<String>,
    /// Resolved decisions.
    pub decisions: Vec<String>,
    /// Typed `A###` assumptions.
    pub assumptions: Vec<ParsedAssumption>,
    /// Parsed feature blocks.
    pub features: Vec<ParsedFeature>,
    /// Parsed task blocks.
    pub tasks: Vec<ParsedTask>,
    /// Omitted for lean PRDs to retain their existing wire format.
    #[serde(default, skip_serializing_if = "PrdRichContext::is_empty")]
    pub rich_context: PrdRichContext,
    /// Reference labels used in rich prose and resolved by the whole document.
    /// Preserves the distinction between a shortcut link and a bracketed prompt.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub rich_reference_labels: BTreeSet<String>,
    /// Non-fatal notices for non-empty text that no section or field claimed (`R002`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notices: Vec<PrdParseNotice>,
    /// Exact SHA-256 of raw UTF-8 source markdown.
    pub source_sha256: String,
    /// Title-invariant SHA-256 replacing only the first root-level ATX H1 title with a fixed sentinel.
    pub material_sha256: String,
}

#[derive(Default)]
struct NoticeCollector {
    notices: Vec<PrdParseNotice>,
    omitted: usize,
}

impl NoticeCollector {
    fn push(&mut self, section: impl Into<String>, line: usize, message: impl Into<String>) {
        if self.notices.len() < MAX_PARSE_NOTICES {
            let safe_section = sanitize_diagnostic_text(&section.into(), 128);
            let safe_message =
                sanitize_diagnostic_text(&message.into(), MAX_DIAGNOSTIC_MESSAGE_CHARS);
            self.notices.push(PrdParseNotice {
                section: safe_section,
                line,
                message: safe_message,
            });
        } else {
            self.omitted += 1;
        }
    }

    fn into_sorted_vec(mut self) -> Vec<PrdParseNotice> {
        self.notices.sort_by(|a, b| {
            a.line
                .cmp(&b.line)
                .then_with(|| a.section.cmp(&b.section))
                .then_with(|| a.message.cmp(&b.message))
        });
        if self.omitted > 0 {
            self.notices.push(PrdParseNotice {
                section: "parser".to_owned(),
                line: 0,
                message: format!(
                    "Additional unused-text notices omitted ({} omitted; limit is {MAX_PARSE_NOTICES}).",
                    self.omitted
                ),
            });
        }
        self.notices
    }
}

fn is_known_structured_section(norm_name: &str) -> bool {
    matches!(
        norm_name,
        "summary"
            | "release"
            | "prerequisites"
            | "goals"
            | "non-goals"
            | "requirements"
            | "acceptance criteria"
            | "risks"
            | "open questions"
            | "decisions"
            | "assumptions"
            | "features"
            | "tasks"
    )
}

/// Group non-empty, non-comment lines in `body` into blank-line-separated blocks,
/// returning `(0-based relative line index, block text)` for each block.
fn collect_non_empty_blocks(body: &str) -> Vec<(usize, String)> {
    let mut blocks = Vec::new();
    let mut current_start: Option<usize> = None;
    let mut current_lines: Vec<&str> = Vec::new();
    let mut fence: Option<(char, usize)> = None;

    for (idx, line) in body.lines().enumerate() {
        if let Some((ch, min_len)) = fence {
            current_lines.push(line.trim_end());
            if is_fence_close(line, ch, min_len) {
                fence = None;
            }
            continue;
        }
        if line.trim().is_empty() {
            if let Some(start) = current_start.take() {
                blocks.push((start, current_lines.join("\n")));
                current_lines.clear();
            }
            continue;
        }
        if let Some((ch, len, _info)) = parse_fence_open(line) {
            fence = Some((ch, len));
        }
        if current_start.is_none() {
            current_start = Some(idx);
        }
        current_lines.push(line.trim_end());
    }
    if let Some(start) = current_start {
        blocks.push((start, current_lines.join("\n")));
    }
    blocks
}

fn notice_preview(block: &str) -> String {
    let first_line = block.lines().next().unwrap_or("").trim();
    let truncated: String = first_line.chars().take(80).collect();
    if first_line.chars().count() > 80 {
        format!("{truncated}...")
    } else {
        truncated
    }
}

#[derive(Default)]
struct DiagCollector {
    diagnostics: Vec<PrdParseDiagnostic>,
    truncated: bool,
}

impl DiagCollector {
    fn push(
        &mut self,
        section: impl Into<String>,
        line: usize,
        code: PrdErrorCode,
        message: impl Into<String>,
    ) {
        if self.diagnostics.len() < MAX_DIAGNOSTICS {
            let safe_section = sanitize_diagnostic_text(&section.into(), 128);
            let safe_message =
                sanitize_diagnostic_text(&message.into(), MAX_DIAGNOSTIC_MESSAGE_CHARS);
            self.diagnostics.push(PrdParseDiagnostic {
                section: safe_section,
                line,
                code,
                message: safe_message,
            });
        } else {
            self.truncated = true;
        }
    }

    fn is_empty(&self) -> bool {
        self.diagnostics.is_empty()
    }

    fn into_error(self) -> PrdParseError {
        PrdParseError {
            diagnostics: self.diagnostics,
            truncated: self.truncated,
        }
    }
}

#[derive(Debug, Clone)]
struct RootHeading {
    level: u8,
    start: usize,
    end: usize,
    line: usize,
    text: String,
    title_span: Option<(usize, usize)>,
}

/// Compute the pure title-invariant `material_sha256` of a PRD document.
pub fn compute_material_sha256(markdown: &str) -> Result<String, PrdParseError> {
    let mut diags = DiagCollector::default();
    validate_raw_input(markdown, &mut diags);
    if !diags.is_empty() {
        return Err(diags.into_error());
    }

    let line_starts = compute_line_starts(markdown);
    let headings = extract_root_atx_headings(markdown, &line_starts);
    let Some(h1) = headings.iter().find(|h| h.level == 1) else {
        diags.push(
            "# Project",
            1,
            PrdErrorCode::MissingRequiredSection,
            "Missing required root-level ATX '# Project: <Name>' H1 heading.",
        );
        return Err(diags.into_error());
    };

    let (_title, (title_start, title_end)) = parse_h1_title(markdown, h1, &mut diags)?;
    Ok(hash_material_bytes(markdown, title_start, title_end))
}

/// Parse and normalize one prerequisite PRD ID token (`R009`, `R011`).
///
/// Accepts either canonical `PRD-<slug>` or bare `<slug>` (with optional surrounding backticks)
/// and validates it strictly via [`PrdId::new`].
pub fn parse_prd_prerequisite_id(raw: &str) -> Result<PrdId, CoreError> {
    let token = unwrap_backticks(raw);
    if token.is_empty() {
        return Err(CoreError::InvalidId {
            kind: "PrdId",
            value: raw.to_owned(),
            reason: "empty prerequisite PRD ID",
        });
    }
    if token.starts_with("PRD-") {
        PrdId::new(token)
    } else {
        PrdId::new(format!("PRD-{token}"))
    }
}

/// Reject self-dependencies for an owning PRD ID offline (`R011`).
pub fn validate_prd_prerequisites(
    owning_prd_id: &PrdId,
    prerequisites: &[PrdId],
) -> Result<(), PrdParseError> {
    if prerequisites.iter().any(|prereq| prereq == owning_prd_id) {
        let mut diags = DiagCollector::default();
        diags.push(
            "prerequisites",
            0,
            PrdErrorCode::SelfDependency,
            format!("PRD '{owning_prd_id}' cannot list itself as a prerequisite."),
        );
        return Err(diags.into_error());
    }
    Ok(())
}

/// Parse a PRD offline and validate its prerequisites against `owning_prd_id` (`R011`).
pub fn parse_prd_for_id(owning_prd_id: &PrdId, markdown: &str) -> Result<ParsedPrd, PrdParseError> {
    let parsed = parse_prd(markdown)?;
    validate_prd_prerequisites(owning_prd_id, &parsed.prerequisites)?;
    Ok(parsed)
}

/// Parse and strictly validate a CommonMark PRD document offline with zero I/O.
pub fn parse_prd(markdown: &str) -> Result<ParsedPrd, PrdParseError> {
    let mut diags = DiagCollector::default();
    validate_raw_input(markdown, &mut diags);
    if !diags.is_empty() {
        return Err(diags.into_error());
    }

    let source_sha256 = sha256_hex(markdown.as_bytes());
    let line_starts = compute_line_starts(markdown);
    let headings = extract_root_atx_headings(markdown, &line_starts);

    // 1. Parse and validate the first root-level ATX H1 title
    let h1_opt = headings.iter().find(|h| h.level == 1);
    let (title, material_sha256) = match h1_opt {
        Some(h1) => match parse_h1_title(markdown, h1, &mut diags) {
            Ok((t, (ts, te))) => (t, hash_material_bytes(markdown, ts, te)),
            Err(_) => (String::new(), String::new()),
        },
        None => {
            diags.push(
                "# Project",
                1,
                PrdErrorCode::MissingRequiredSection,
                "Missing required root-level ATX '# Project: <Name>' H1 heading.",
            );
            (String::new(), String::new())
        }
    };

    // 2. Partition document into root-level H2 sections
    let mut notices = NoticeCollector::default();
    let mut prerequisites: Vec<PrdId> = Vec::new();
    let mut seen_prerequisites: BTreeSet<PrdId> = BTreeSet::new();
    let first_h2_start = headings
        .iter()
        .find(|h| h.level == 2)
        .map_or(markdown.len(), |h| h.start);
    if let Some(h1) = h1_opt {
        if h1.start > 0 {
            let before_h1 = strip_html_comments_preserving_lines(&markdown[..h1.start]);
            for (rel_idx, block) in collect_non_empty_blocks(&before_h1) {
                let preview = notice_preview(&block);
                notices.push(
                    "preamble",
                    1 + rel_idx,
                    format!("Unused text before '# Project:' heading: \"{preview}\""),
                );
            }
        }
        if h1.end < first_h2_start {
            let start_line = byte_offset_to_line(&line_starts, h1.end);
            let after_h1 = strip_html_comments_preserving_lines(&markdown[h1.end..first_h2_start]);
            let remaining_after_h1 = extract_header_prerequisites(
                &after_h1,
                start_line,
                &mut prerequisites,
                &mut seen_prerequisites,
                &mut diags,
            );
            for (rel_idx, block) in collect_non_empty_blocks(&remaining_after_h1) {
                let preview = notice_preview(&block);
                notices.push(
                    "preamble",
                    start_line + rel_idx,
                    format!("Unused text before first '##' section: \"{preview}\""),
                );
            }
        }
    }

    let mut sections: BTreeMap<String, (usize, usize, usize)> = BTreeMap::new();
    let mut rich_headings = Vec::new();
    for (group, body_end) in h2_section_ranges(&headings, markdown.len()) {
        let h2 = &group[0];
        // Reject controls before normalization. An invisible character must
        // not turn a required section into an unrecognized heading.
        if has_unsafe_heading_controls(&h2.text) {
            diags.push(
                "heading",
                h2.line,
                PrdErrorCode::UnsafeControlChar,
                "Section heading contains forbidden control or format characters.",
            );
            continue;
        }
        let norm_name = normalize_section_name(&h2.text);
        let body_start = h2.end;
        if sections.contains_key(&norm_name) {
            diags.push(
                &h2.text,
                h2.line,
                PrdErrorCode::DuplicateId,
                format!("Duplicate H2 section '## {}'", h2.text),
            );
            continue;
        }
        if let Some(kind) = RichSectionKind::from_heading(&norm_name) {
            if rich_headings.iter().any(|&(seen, _, _)| seen == kind) {
                diags.push(
                    &h2.text,
                    h2.line,
                    PrdErrorCode::DuplicateId,
                    "Duplicate rich section under another heading alias.",
                );
                continue;
            }
            rich_headings.push((kind, group, body_end));
        } else if !is_known_structured_section(&norm_name) {
            let body = strip_html_comments_preserving_lines(&markdown[body_start..body_end]);
            let body_start_line = byte_offset_to_line(&line_starts, body_start);
            let blocks = collect_non_empty_blocks(&body);
            if blocks.is_empty() {
                notices.push(
                    &h2.text,
                    h2.line,
                    format!(
                        "Unrecognized section '## {}' is not used by the parser.",
                        h2.text
                    ),
                );
            } else {
                for (rel_idx, block) in blocks {
                    let preview = notice_preview(&block);
                    notices.push(
                        &h2.text,
                        body_start_line + rel_idx,
                        format!(
                            "Unused text in unrecognized section '## {}': \"{preview}\"",
                            h2.text
                        ),
                    );
                }
            }
        }
        sections.insert(norm_name, (h2.line, body_start, body_end));
    }

    // 3. Check required H2 sections
    for (key, display) in [
        ("summary", "## Summary"),
        ("goals", "## Goals"),
        ("requirements", "## Requirements"),
    ] {
        if !sections.contains_key(key) {
            diags.push(
                display,
                0,
                PrdErrorCode::MissingRequiredSection,
                format!("Missing required '{display}' section."),
            );
        }
    }

    // 4. Parse Summary & optional Release / Prerequisites
    let mut release: Option<ParsedRelease> = None;
    let summary = if let Some(&(_line, start, end)) = sections.get("summary") {
        let start_line = byte_offset_to_line(&line_starts, start);
        let body = strip_html_comments_preserving_lines(&markdown[start..end]);
        parse_summary_section(
            &body,
            start_line,
            &mut release,
            &mut prerequisites,
            &mut seen_prerequisites,
            &mut diags,
        )
    } else {
        String::new()
    };

    if let Some(&(_line, start, end)) = sections.get("release") {
        let start_line = byte_offset_to_line(&line_starts, start);
        let body = strip_html_comments_preserving_lines(&markdown[start..end]);
        parse_release_section(&body, start_line, &mut release, &mut diags);
    }

    if let Some(&(_line, start, end)) = sections.get("prerequisites") {
        let start_line = byte_offset_to_line(&line_starts, start);
        let body = strip_html_comments_preserving_lines(&markdown[start..end]);
        parse_prerequisites_section(
            &body,
            start_line,
            &mut prerequisites,
            &mut seen_prerequisites,
            &mut diags,
            &mut notices,
        );
    }

    // 5. Parse bullet sections
    let goals =
        parse_optional_bullet_section(markdown, &sections, &line_starts, "goals", &mut notices);
    let non_goals =
        parse_optional_bullet_section(markdown, &sections, &line_starts, "non-goals", &mut notices);
    let acceptance_criteria = parse_optional_bullet_section(
        markdown,
        &sections,
        &line_starts,
        "acceptance criteria",
        &mut notices,
    );
    let risks =
        parse_optional_bullet_section(markdown, &sections, &line_starts, "risks", &mut notices);
    let open_questions = parse_optional_bullet_section(
        markdown,
        &sections,
        &line_starts,
        "open questions",
        &mut notices,
    );
    let decisions =
        parse_optional_bullet_section(markdown, &sections, &line_starts, "decisions", &mut notices);

    // 6. Parse Requirements (strict RNNN, no suffixes, no duplicates)
    let requirements = if let Some(&(_line, start, end)) = sections.get("requirements") {
        let start_line = byte_offset_to_line(&line_starts, start);
        let body = strip_html_comments_preserving_lines(&markdown[start..end]);
        parse_requirements_section(&body, start_line, &mut diags, &mut notices)
    } else {
        Vec::new()
    };
    let known_req_ids: BTreeSet<String> = requirements.iter().map(|r| r.id.clone()).collect();

    let (rich_context, _) = parse_rich_context(
        markdown,
        &rich_headings,
        &line_starts,
        &known_req_ids,
        &mut diags,
        |_| None,
    );

    // 7. Parse Typed A### Assumptions (single-line fields, bounds, unknown req refs)
    let assumptions = if let Some(&(_line, start, end)) = sections.get("assumptions") {
        let section_h3s: Vec<&RootHeading> = headings
            .iter()
            .filter(|h| h.level == 3 && h.start >= start && h.start < end)
            .collect();
        parse_assumptions_section(
            markdown,
            start,
            end,
            &section_h3s,
            &line_starts,
            &known_req_ids,
            &mut diags,
        )
    } else {
        Vec::new()
    };

    // 8. Parse Features (strict FNNN, known req refs)
    let features = if let Some(&(_line, start, end)) = sections.get("features") {
        let section_h3s: Vec<&RootHeading> = headings
            .iter()
            .filter(|h| h.level == 3 && h.start >= start && h.start < end)
            .collect();
        parse_features_section(
            markdown,
            start..end,
            &section_h3s,
            &line_starts,
            &known_req_ids,
            &mut diags,
            &mut notices,
        )
    } else {
        Vec::new()
    };
    let known_feature_ids: BTreeSet<String> = features.iter().map(|f| f.id.clone()).collect();

    // 9. Parse Tasks (strict TaskId, known feature, claims, bounded YAML artifact assertions)
    let tasks = if let Some(&(_line, start, end)) = sections.get("tasks") {
        let section_h3s: Vec<&RootHeading> = headings
            .iter()
            .filter(|h| h.level == 3 && h.start >= start && h.start < end)
            .collect();
        parse_tasks_section(
            markdown,
            start..end,
            &section_h3s,
            &line_starts,
            &known_feature_ids,
            &mut diags,
            &mut notices,
        )
    } else {
        Vec::new()
    };

    if !diags.is_empty() {
        return Err(diags.into_error());
    }

    let notices = notices.into_sorted_vec();

    // Definitions may be outside the rich sections. Keep only labels actually
    // used in those sections, never unrelated definitions or their targets.
    let mut rich_reference_labels = BTreeSet::new();
    if rich_context
        .sections
        .iter()
        .flat_map(|section| &section.blocks)
        .any(|block| !block.asset_references.is_empty())
    {
        for (event, range) in MdParser::new(markdown).into_offset_iter() {
            if let MdEvent::Start(Tag::Link { id, .. } | Tag::Image { id, .. }) = event
                && !id.is_empty()
                && rich_headings.iter().any(|(_, headings, end)| {
                    headings
                        .first()
                        .is_some_and(|h| h.end <= range.start && range.start < *end)
                })
            {
                rich_reference_labels.insert(id.into_string());
            }
        }
    }

    Ok(ParsedPrd {
        title,
        summary,
        release,
        prerequisites,
        goals,
        non_goals,
        requirements,
        acceptance_criteria,
        risks,
        open_questions,
        decisions,
        assumptions,
        features,
        tasks,
        rich_context,
        rich_reference_labels,
        notices,
        source_sha256,
        material_sha256,
    })
}

/// Group each root H2 with its subordinate headings and exclusive body end.
fn h2_section_ranges(
    headings: &[RootHeading],
    document_end: usize,
) -> Vec<(&[RootHeading], usize)> {
    let mut starts = headings
        .iter()
        .enumerate()
        .filter_map(|(index, heading)| (heading.level == 2).then_some(index))
        .peekable();
    let mut ranges = Vec::new();
    while let Some(start) = starts.next() {
        let next = starts.peek().copied().unwrap_or(headings.len());
        let end = headings
            .get(next)
            .map_or(document_end, |heading| heading.start);
        ranges.push((&headings[start..next], end));
    }
    ranges
}

fn has_unsafe_heading_controls(heading: &str) -> bool {
    heading
        .chars()
        .any(|c| c != '\t' && is_unsafe_control_or_format_char(c))
}

fn has_unsafe_rich_controls(body: &str) -> bool {
    body.chars()
        .any(|c| !matches!(c, '\r' | '\n' | '\t') && is_unsafe_control_or_format_char(c))
}

fn parse_rich_context(
    markdown: &str,
    sections: &[(RichSectionKind, &[RootHeading], usize)],
    line_starts: &[usize],
    known_req_ids: &BTreeSet<String>,
    diags: &mut DiagCollector,
    resolve: impl Fn(&str) -> Option<String>,
) -> (PrdRichContext, BTreeMap<String, String>) {
    let mut rich = PrdRichContext::default();
    let mut bindings = BTreeMap::new();
    if sections.is_empty() {
        return (rich, bindings);
    }
    // Resolve references in the full document, even when a definition occurs in
    // another block. CommonMark excludes code, comments and escaped markers.
    let mut in_code = false;
    // Surface unresolved explicit references as empty destinations, without
    // interpreting ordinary bracketed prose as a broken shortcut link.
    let missing_reference = |link: pulldown_cmark::BrokenLink<'_>| {
        use pulldown_cmark::LinkType;
        (matches!(link.link_type, LinkType::Reference | LinkType::Collapsed)
            || resolve(&link.reference).is_some())
        .then(|| ("".into(), "".into()))
    };
    let mut annotations = MdParser::new_with_broken_link_callback(
        markdown,
        pulldown_cmark::Options::empty(),
        Some(missing_reference),
    )
    .into_offset_iter()
    .filter(|(event, _)| {
        match event {
            MdEvent::Start(Tag::CodeBlock(_)) => in_code = true,
            MdEvent::End(TagEnd::CodeBlock) => in_code = false,
            _ => {}
        }
        !in_code
    })
    .peekable();
    // CommonMark offsets omit up to three leading spaces on an ATX heading.
    // Preserve them even in Markdown with bare CR line endings.
    let heading_start = |offset: usize| {
        markdown[..offset]
            .rfind(['\r', '\n'])
            .map_or(0, |pos| pos + 1)
    };
    for &(kind, headings, end) in sections {
        let h2 = &headings[0];
        let end = if end < markdown.len() {
            heading_start(end)
        } else {
            end
        };
        let body = &markdown[h2.end..end];
        if body.len() > MAX_RICH_SECTION_BYTES {
            diags.push(
                &h2.text,
                h2.line,
                PrdErrorCode::InputTooLarge,
                "Rich section exceeds 32 KiB.",
            );
            continue;
        }
        if has_unsafe_rich_controls(body) {
            diags.push(
                &h2.text,
                h2.line,
                PrdErrorCode::UnsafeControlChar,
                "Rich section contains forbidden control or format characters.",
            );
            continue;
        }
        let mut asset_bytes = 0;
        let mut blocks = Vec::new();
        let mut boundaries = headings
            .iter()
            .filter(|h| matches!(h.level, 2 | 3))
            .peekable();
        while let Some(heading) = boundaries.next() {
            let start = if heading.level == 2 {
                heading.end
            } else {
                heading_start(heading.start)
            };
            let stop = boundaries
                .peek()
                .map_or(end, |next| heading_start(next.start));
            let raw = &markdown[start..stop];
            if raw.trim().is_empty() {
                continue;
            }
            let mut asset_references = Vec::new();
            let mut metadata = RichMetadata {
                next: (heading.level == 3).then_some(heading.end),
                ..Default::default()
            };
            while let Some((event, range)) = annotations.next_if(|(_, range)| range.start < stop) {
                let offset = range.start;
                if offset < start {
                    continue;
                }
                let line = byte_offset_to_line(line_starts, offset);
                let prefix = markdown[line_starts[line - 1]..offset].trim_end_matches([' ', '\t']);
                match event {
                    MdEvent::Start(
                        Tag::Link {
                            id, mut dest_url, ..
                        }
                        | Tag::Image {
                            id, mut dest_url, ..
                        },
                    ) => {
                        // The first definition in the PRD wins. An earlier external
                        // definition can shadow a local one, so the broken-link
                        // callback alone cannot restore full-document precedence.
                        // Inline links have no reference ID and cannot be overridden.
                        if !id.is_empty()
                            && let Some(target) = resolve(&id)
                            && target != dest_url.as_ref()
                        {
                            bindings.insert(id.into_string(), target.clone());
                            dest_url = target.into();
                        }
                        asset_bytes += dest_url.len();
                        if asset_bytes > MAX_RICH_SECTION_BYTES {
                            diags.push(
                                &h2.text,
                                line,
                                PrdErrorCode::InputTooLarge,
                                "Expanded asset references exceed 32 KiB.",
                            );
                            break;
                        }
                        if is_safe_rich_asset(&dest_url) {
                            asset_references.push(dest_url.into_string());
                        } else {
                            diags.push(
                                &h2.text,
                                line,
                                PrdErrorCode::MalformedField,
                                "Expected a repository-relative asset path or HTTPS link.",
                            );
                        }
                    }
                    // Missing closing markers are plain text in CommonMark.
                    MdEvent::Start(Tag::Strong) | MdEvent::Text(_)
                        if (prefix.is_empty() || prefix.ends_with('\r'))
                            && markdown[offset..].starts_with("**") =>
                    {
                        metadata.parse_field(markdown, offset, line, known_req_ids, diags);
                    }
                    // CommonMark emits a literal closing bracket instead of a link
                    // event for e.g. [design](docs/unescaped space.png).
                    MdEvent::Text(text)
                        if text.as_ref() == "]"
                            && markdown[offset..].starts_with("](")
                            && prefix.rsplit_once('[').is_some_and(|(before, label)| {
                                !before.ends_with('\\') && !label.contains(']')
                            }) =>
                    {
                        diags.push(
                            &h2.text,
                            line,
                            PrdErrorCode::MalformedField,
                            "Malformed inline asset reference.",
                        );
                    }
                    _ => {}
                }
            }
            blocks.push(RichBlock {
                markdown: raw.to_owned(),
                requirement_ids: metadata.requirement_ids,
                required: kind == RichSectionKind::Architecture || metadata.required == Some(true),
                asset_references,
            });
        }
        rich.sections.push(RichSection {
            kind,
            heading: h2.text.clone(),
            blocks,
        });
    }
    (rich, bindings)
}

#[derive(Default)]
struct RichMetadata {
    next: Option<usize>,
    requirement_ids: Vec<String>,
    required: Option<bool>,
}

impl RichMetadata {
    fn parse_field(
        &mut self,
        markdown: &str,
        offset: usize,
        line: usize,
        known_req_ids: &BTreeSet<String>,
        diags: &mut DiagCollector,
    ) {
        let field = markdown[offset..]
            .split(['\n', '\r'])
            .next()
            .unwrap_or_default();
        let requirements = strip_bold_field(field, "Requirements");
        let required = strip_bold_field(field, "Required");
        if requirements.is_none() && required.is_none() {
            let label = field[2..]
                .split(['*', ':'])
                .next()
                .unwrap_or_default()
                .trim();
            if label.eq_ignore_ascii_case("requirements") || label.eq_ignore_ascii_case("required")
            {
                diags.push(
                    "rich context",
                    line,
                    PrdErrorCode::MalformedField,
                    "Expected **Requirements:** or **Required:** metadata.",
                );
            }
            return;
        }
        let gap = self.next.and_then(|start| markdown.get(start..offset));
        if !gap.is_some_and(|text| text.trim().is_empty()) {
            diags.push(
                "rich context",
                line,
                PrdErrorCode::MalformedField,
                "Expected scope metadata immediately after an H3 heading.",
            );
            return;
        }
        self.next = Some(offset + field.len());
        if let Some(value) = requirements {
            if !self.requirement_ids.is_empty() || value.split(',').any(|id| id.trim().is_empty()) {
                diags.push(
                    "rich context",
                    line,
                    PrdErrorCode::MalformedField,
                    "Expected one non-empty list of requirement IDs.",
                );
            } else {
                self.requirement_ids =
                    parse_req_ref_list(value, "rich context", line, known_req_ids, diags);
            }
        } else if let Some(value) = required {
            if self.required.is_some() || !matches!(value, "true" | "false") {
                diags.push(
                    "rich context",
                    line,
                    PrdErrorCode::MalformedField,
                    "Expected one **Required:** true or false marker.",
                );
            } else {
                self.required = Some(value == "true");
            }
        }
    }
}

/// Validate a CommonMark destination without resolving or fetching it.
/// Keep the original spelling in the block. Only inspect the decoded path for
/// traversal, so an escaped space in a file name stays intact in the source.
fn is_safe_rich_asset(destination: &str) -> bool {
    if destination
        .chars()
        .any(|ch| ch.is_whitespace() || is_unsafe_control_or_format_char(ch))
        || destination.contains('\\')
    {
        return false;
    }
    if let Some(fragment) = destination.strip_prefix('#') {
        return !fragment.is_empty();
    }
    let location = destination.split(['?', '#']).next().unwrap_or_default();
    let (path, remote) = if let Some((scheme, rest)) = location.split_once("://") {
        let (authority, path) = rest.split_once('/').unwrap_or((rest, ""));
        if !scheme.eq_ignore_ascii_case("https") || !valid_asset_authority(authority) {
            return false;
        }
        (path, true)
    } else {
        if location.is_empty() || location.starts_with('/') || location.contains(':') {
            return false;
        }
        (location, false)
    };

    for segment in path.split('/') {
        let mut decoded = Vec::with_capacity(segment.len());
        let mut bytes = segment.bytes();
        while let Some(byte) = bytes.next() {
            if byte != b'%' {
                decoded.push(byte);
                continue;
            }
            let mut digit = || bytes.next().and_then(|b| char::from(b).to_digit(16));
            let (Some(high), Some(low)) = (digit(), digit()) else {
                return false;
            };
            decoded.push((high * 16 + low) as u8);
        }
        let Ok(name) = std::str::from_utf8(&decoded) else {
            return false;
        };
        if name == ".."
            || name.contains(['/', '\\', '%'])
            || (!remote && name.contains(':'))
            || name.chars().any(is_unsafe_control_or_format_char)
        {
            return false;
        }
    }
    true
}

fn valid_asset_authority(authority: &str) -> bool {
    if authority.starts_with('[') {
        return authority.parse::<std::net::SocketAddrV6>().is_ok()
            || authority
                .strip_prefix('[')
                .and_then(|host| host.strip_suffix(']'))
                .is_some_and(|host| host.parse::<std::net::Ipv6Addr>().is_ok());
    }
    let host = if let Some((host, port)) = authority.split_once(':') {
        if port.is_empty()
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().is_err()
        {
            return false;
        }
        host
    } else {
        authority
    };
    host.split('.').all(|label| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|ch| ch.is_alphanumeric() || ch == '-')
    })
}

fn validate_raw_input(markdown: &str, diags: &mut DiagCollector) {
    if markdown.len() > MAX_PRD_BYTES {
        diags.push(
            "document",
            0,
            PrdErrorCode::InputTooLarge,
            format!(
                "PRD size {} bytes exceeds maximum ceiling of {MAX_PRD_BYTES} bytes.",
                markdown.len()
            ),
        );
    } else {
        let encoded_len = prd_json_encoded_len(markdown);
        if encoded_len > MAX_PRD_ENCODED_JSON_BYTES {
            diags.push(
                "document",
                0,
                PrdErrorCode::InputTooLarge,
                format!(
                    "PRD JSON-encoded size {encoded_len} bytes exceeds maximum ceiling of {MAX_PRD_ENCODED_JSON_BYTES} bytes."
                ),
            );
        }
    }
    if markdown.contains('\0') {
        diags.push(
            "document",
            0,
            PrdErrorCode::UnsafeControlChar,
            "PRD source contains forbidden NUL byte.",
        );
    }
}

fn compute_line_starts(markdown: &str) -> Vec<usize> {
    let mut starts = vec![0usize];
    for (idx, b) in markdown.bytes().enumerate() {
        if b == b'\n' {
            starts.push(idx + 1);
        }
    }
    starts
}

fn byte_offset_to_line(line_starts: &[usize], offset: usize) -> usize {
    line_starts.partition_point(|&start| start <= offset).max(1)
}

fn extract_root_atx_headings(markdown: &str, line_starts: &[usize]) -> Vec<RootHeading> {
    let mut out = Vec::new();
    let mut container_depth = 0usize;

    for (event, range) in MdParser::new(markdown).into_offset_iter() {
        match event {
            MdEvent::Start(
                Tag::BlockQuote(_) | Tag::List(_) | Tag::Item | Tag::CodeBlock(_) | Tag::HtmlBlock,
            ) => {
                container_depth = container_depth.saturating_add(1);
            }
            MdEvent::End(
                TagEnd::BlockQuote(_)
                | TagEnd::List(_)
                | TagEnd::Item
                | TagEnd::CodeBlock
                | TagEnd::HtmlBlock,
            ) => {
                container_depth = container_depth.saturating_sub(1);
            }
            MdEvent::Start(Tag::Heading { level, .. }) if container_depth == 0 => {
                let level_num = heading_level_u8(level);
                if let Some((text, title_span)) =
                    parse_atx_heading_slice(markdown, range.start, range.end, level_num)
                {
                    let line = byte_offset_to_line(line_starts, range.start);
                    out.push(RootHeading {
                        level: level_num,
                        start: range.start,
                        end: range.end,
                        line,
                        text,
                        title_span,
                    });
                }
            }
            _ => {}
        }
    }

    out
}

const fn heading_level_u8(level: HeadingLevel) -> u8 {
    match level {
        HeadingLevel::H1 => 1,
        HeadingLevel::H2 => 2,
        HeadingLevel::H3 => 3,
        HeadingLevel::H4 => 4,
        HeadingLevel::H5 => 5,
        HeadingLevel::H6 => 6,
    }
}

/// Verify `markdown[start..end]` is a CommonMark ATX heading of `level` (not Setext),
/// returning `(cleaned_text, Option<(abs_content_start, abs_content_end)>)`.
fn parse_atx_heading_slice(
    markdown: &str,
    start: usize,
    end: usize,
    level: u8,
) -> Option<(String, Option<(usize, usize)>)> {
    let slice = markdown.get(start..end)?;
    let raw_line = slice.trim_end_matches(['\r', '\n']);
    // Reject multi-line Setext headings (`Title\n=====`)
    if raw_line.contains('\n') || raw_line.contains('\r') {
        return None;
    }

    let leading_spaces = raw_line.bytes().take_while(|&b| b == b' ').count();
    if leading_spaces > 3 {
        return None;
    }
    let after_indent = raw_line.get(leading_spaces..)?;
    let hashes = after_indent.bytes().take_while(|&b| b == b'#').count();
    if hashes != usize::from(level) {
        return None;
    }
    let after_hashes = after_indent.get(hashes..)?;
    if !after_hashes.is_empty() && !after_hashes.starts_with([' ', '\t']) {
        return None;
    }

    let content_base = start + leading_spaces + hashes;
    let lead_ws = after_hashes
        .bytes()
        .take_while(|&b| b == b' ' || b == b'\t')
        .count();
    let trimmed_left = after_hashes.get(lead_ws..)?;
    let trimmed_both = trimmed_left.trim_end_matches([' ', '\t']);

    // Strip optional CommonMark ATX closing `#` sequence preceded by space/tab
    let core = strip_atx_closing_hashes(trimmed_both);
    let core_start = content_base + lead_ws;
    let core_end = core_start + core.len();

    Some((core.to_owned(), Some((core_start, core_end))))
}

fn strip_atx_closing_hashes(s: &str) -> &str {
    let without_hashes = s.trim_end_matches('#');
    if without_hashes.len() == s.len() {
        return s;
    }
    if without_hashes.is_empty() {
        return "";
    }
    if without_hashes.ends_with([' ', '\t']) {
        without_hashes.trim_end_matches([' ', '\t'])
    } else {
        s
    }
}

fn parse_h1_title(
    markdown: &str,
    h1: &RootHeading,
    diags: &mut DiagCollector,
) -> Result<(String, (usize, usize)), PrdParseError> {
    let Some((core_start, core_end)) = h1.title_span else {
        diags.push(
            "# Project",
            h1.line,
            PrdErrorCode::InvalidHeading,
            "Malformed H1 heading span.",
        );
        return Err(diags.diagnostics_clone_error());
    };
    let core = markdown.get(core_start..core_end).unwrap_or("");

    // Strip optional case-insensitive `Project:` prefix + spaces/tabs
    // Check bytes so multi-byte UTF-8 near byte 8 can never panic on a char boundary.
    let prefix_len = if core
        .as_bytes()
        .get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"project:"))
    {
        let rest = &core[8..];
        let ws = rest
            .bytes()
            .take_while(|&b| b == b' ' || b == b'\t')
            .count();
        8 + ws
    } else {
        0
    };

    let title_start = core_start + prefix_len;
    let title_raw = markdown.get(title_start..core_end).unwrap_or("");
    let title = title_raw.trim_end_matches([' ', '\t']);
    let title_end = title_start + title.len();

    if title.is_empty() {
        diags.push(
            "# Project",
            h1.line,
            PrdErrorCode::InvalidHeading,
            "H1 project title cannot be empty.",
        );
        return Err(diags.diagnostics_clone_error());
    }
    if title.len() > MAX_TITLE_BYTES {
        diags.push(
            "# Project",
            h1.line,
            PrdErrorCode::InvalidHeading,
            format!("H1 project title exceeds maximum length of {MAX_TITLE_BYTES} UTF-8 bytes."),
        );
        return Err(diags.diagnostics_clone_error());
    }
    if contains_unsafe_title_control(title) {
        diags.push(
            "# Project",
            h1.line,
            PrdErrorCode::UnsafeControlChar,
            "H1 project title contains forbidden control, separator, or bidi override characters.",
        );
        return Err(diags.diagnostics_clone_error());
    }

    Ok((title.to_owned(), (title_start, title_end)))
}

impl DiagCollector {
    fn diagnostics_clone_error(&self) -> PrdParseError {
        PrdParseError {
            diagnostics: self.diagnostics.clone(),
            truncated: self.truncated,
        }
    }
}

fn contains_unsafe_title_control(s: &str) -> bool {
    s.chars().any(is_unsafe_control_or_format_char)
}

/// Reject Unicode control (`Cc`), line/paragraph separators (`Zl`/`Zp`), and invisible
/// format controls (`Cf`) except ZWNJ (`\u{200C}`) and ZWJ (`\u{200D}`), which are
/// required by legitimate scripts and emoji sequences.
fn is_unsafe_control_or_format_char(c: char) -> bool {
    if c.is_control() {
        return true;
    }
    matches!(
        c,
        '\u{00AD}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{180E}'
            | '\u{200B}'
            | '\u{200E}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}

fn sanitize_diagnostic_text(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (count, ch) in raw.chars().enumerate() {
        if count >= max_chars {
            break;
        }
        if is_unsafe_control_or_format_char(ch) {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Parse a CommonMark fenced code block opening delimiter (0..=3 leading spaces,
/// 3+ `` ` `` or `~`; backtick info strings cannot contain `` ` ``).
fn parse_fence_open(line: &str) -> Option<(char, usize, &str)> {
    let raw = line.trim_end_matches(['\r', '\n']);
    let leading_spaces = raw.bytes().take_while(|&b| b == b' ').count();
    if leading_spaces > 3 {
        return None;
    }
    let rest = raw.get(leading_spaces..)?;
    let first = rest.as_bytes().first().copied()?;
    if first != b'`' && first != b'~' {
        return None;
    }
    let len = rest.bytes().take_while(|&b| b == first).count();
    if len < 3 {
        return None;
    }
    let info = rest.get(len..)?.trim();
    if first == b'`' && info.contains('`') {
        return None;
    }
    Some((char::from(first), len, info))
}

/// Check whether `line` closes an open CommonMark fenced code block.
fn is_fence_close(line: &str, fence_ch: char, min_len: usize) -> bool {
    let raw = line.trim_end_matches(['\r', '\n']);
    let leading_spaces = raw.bytes().take_while(|&b| b == b' ').count();
    if leading_spaces > 3 {
        return false;
    }
    let Some(rest) = raw.get(leading_spaces..) else {
        return false;
    };
    let fence_byte = fence_ch as u8;
    let count = rest.bytes().take_while(|&b| b == fence_byte).count();
    if count < min_len {
        return false;
    }
    rest.get(count..)
        .is_some_and(|after| after.bytes().all(|b| b == b' ' || b == b'\t'))
}

fn hash_material_bytes(markdown: &str, title_start: usize, title_end: usize) -> String {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN_PRD_MATERIAL.as_bytes());
    hasher.update(&markdown.as_bytes()[..title_start]);
    hasher.update(PRD_MATERIAL_TITLE_SENTINEL.as_bytes());
    hasher.update(&markdown.as_bytes()[title_end..]);
    hex::encode(hasher.finalize())
}

fn normalize_section_name(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    match lower.as_str() {
        "non goals" | "non-goals" => "non-goals".to_owned(),
        other => other.to_owned(),
    }
}

/// Strip HTML comments (`<!-- ... -->`) outside fenced code blocks while preserving newline count.
fn strip_html_comments_preserving_lines(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut fence: Option<(char, usize)> = None;
    let mut in_comment = false;

    for raw_line in input.split_inclusive('\n') {
        if !in_comment {
            if let Some((ch, min_len)) = fence {
                if is_fence_close(raw_line, ch, min_len) {
                    fence = None;
                }
                out.push_str(raw_line);
                continue;
            }
            if let Some((ch, len, _info)) = parse_fence_open(raw_line) {
                fence = Some((ch, len));
                out.push_str(raw_line);
                continue;
            }
        }

        let mut rest = raw_line;
        while !rest.is_empty() {
            if in_comment {
                if let Some(pos) = rest.find("-->") {
                    for b in rest[..pos + 3].bytes() {
                        if b == b'\n' {
                            out.push('\n');
                        }
                    }
                    rest = &rest[pos + 3..];
                    in_comment = false;
                } else {
                    for b in rest.bytes() {
                        if b == b'\n' {
                            out.push('\n');
                        }
                    }
                    rest = "";
                }
            } else if let Some(pos) = rest.find("<!--") {
                out.push_str(&rest[..pos]);
                rest = &rest[pos + 4..];
                in_comment = true;
            } else {
                out.push_str(rest);
                rest = "";
            }
        }
    }

    out
}

fn is_none_prerequisite_token(token: &str) -> bool {
    let trimmed = unwrap_backticks(token.trim().trim_end_matches('.')).trim_end_matches('.');
    trimmed.eq_ignore_ascii_case("none") || trimmed.eq_ignore_ascii_case("n/a") || trimmed == "-"
}

fn strip_depends_on_prds_field(trimmed: &str) -> Option<&str> {
    strip_bold_field(trimmed, "Depends on PRDs")
        .or_else(|| strip_bold_field(trimmed, "Depends on PRD"))
}

fn parse_inline_prerequisites(
    val: &str,
    section: &str,
    line_no: usize,
    prerequisites: &mut Vec<PrdId>,
    seen: &mut BTreeSet<PrdId>,
    diags: &mut DiagCollector,
) {
    let trimmed = val.trim();
    if trimmed.is_empty() || is_none_prerequisite_token(trimmed) {
        return;
    }
    for raw_part in trimmed.split(',') {
        let part = raw_part.trim();
        if part.is_empty() {
            diags.push(
                section,
                line_no,
                PrdErrorCode::InvalidId,
                format!("Empty prerequisite PRD ID entry in '{trimmed}'."),
            );
            continue;
        }
        match parse_prd_prerequisite_id(part) {
            Ok(id) => {
                if seen.insert(id.clone()) {
                    prerequisites.push(id);
                }
            }
            Err(err) => {
                diags.push(
                    section,
                    line_no,
                    PrdErrorCode::InvalidId,
                    format!("Invalid prerequisite PRD ID '{part}': {err}"),
                );
            }
        }
    }
}

fn extract_header_prerequisites(
    body: &str,
    section_start_line: usize,
    prerequisites: &mut Vec<PrdId>,
    seen: &mut BTreeSet<PrdId>,
    diags: &mut DiagCollector,
) -> String {
    let mut kept = Vec::new();
    let mut fence: Option<(char, usize)> = None;
    for (idx, line) in body.lines().enumerate() {
        if let Some((ch, min_len)) = fence {
            if is_fence_close(line, ch, min_len) {
                fence = None;
            }
            kept.push(line);
            continue;
        }
        if let Some((ch, len, _info)) = parse_fence_open(line) {
            fence = Some((ch, len));
            kept.push(line);
            continue;
        }
        let trimmed = line.trim();
        if let Some(val) = strip_depends_on_prds_field(trimmed) {
            parse_inline_prerequisites(
                val,
                "preamble",
                section_start_line + idx,
                prerequisites,
                seen,
                diags,
            );
            kept.push("");
            continue;
        }
        kept.push(line);
    }
    kept.join("\n")
}

fn parse_prerequisites_section(
    body: &str,
    section_start_line: usize,
    prerequisites: &mut Vec<PrdId>,
    seen: &mut BTreeSet<PrdId>,
    diags: &mut DiagCollector,
    notices: &mut NoticeCollector,
) {
    let ExtractedBullets { bullets, unclaimed } = extract_bullets_with_unclaimed(body);
    for (rel_idx, block) in unclaimed {
        let preview = notice_preview(&block);
        notices.push(
            "prerequisites",
            section_start_line + rel_idx,
            format!("Unused text in '## prerequisites': \"{preview}\""),
        );
    }
    if bullets.len() == 1 && is_none_prerequisite_token(&bullets[0].text) {
        return;
    }
    for bullet in bullets {
        let raw = bullet.text.trim();
        let line_no = section_start_line + bullet.start_idx;
        match parse_prd_prerequisite_id(raw) {
            Ok(id) => {
                if seen.insert(id.clone()) {
                    prerequisites.push(id);
                }
            }
            Err(err) => {
                diags.push(
                    "prerequisites",
                    line_no,
                    PrdErrorCode::InvalidId,
                    format!("Invalid prerequisite PRD ID '{raw}': {err}"),
                );
            }
        }
    }
}

fn parse_summary_section(
    body: &str,
    section_start_line: usize,
    release: &mut Option<ParsedRelease>,
    prerequisites: &mut Vec<PrdId>,
    seen_prerequisites: &mut BTreeSet<PrdId>,
    diags: &mut DiagCollector,
) -> String {
    let mut kept = Vec::new();
    let mut fence: Option<(char, usize)> = None;
    for (idx, line) in body.lines().enumerate() {
        if let Some((ch, min_len)) = fence {
            if is_fence_close(line, ch, min_len) {
                fence = None;
            }
            kept.push(line);
            continue;
        }
        if let Some((ch, len, _info)) = parse_fence_open(line) {
            fence = Some((ch, len));
            kept.push(line);
            continue;
        }
        let trimmed = line.trim();
        if let Some(val) = strip_bold_field(trimmed, "Release") {
            match parse_inline_release(val) {
                Some(parsed) => *release = Some(parsed),
                None => diags.push(
                    "summary",
                    section_start_line + idx,
                    PrdErrorCode::MalformedField,
                    "Malformed **Release:** line; expected '<version>' or '<version> (tag: <tag>)'.",
                ),
            }
            continue;
        }
        if let Some(val) = strip_depends_on_prds_field(trimmed) {
            parse_inline_prerequisites(
                val,
                "summary",
                section_start_line + idx,
                prerequisites,
                seen_prerequisites,
                diags,
            );
            continue;
        }
        kept.push(line);
    }
    kept.join("\n").trim().to_owned()
}

fn parse_inline_release(val: &str) -> Option<ParsedRelease> {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((ver_part, rest)) = trimmed.split_once('(') {
        let version = ver_part.trim();
        let inner = rest.trim().strip_suffix(')')?.trim();
        let tag_str = inner
            .strip_prefix("tag:")
            .or_else(|| inner.strip_prefix("Tag:"))
            .unwrap_or(inner)
            .trim();
        if version.is_empty() || tag_str.is_empty() {
            return None;
        }
        Some(ParsedRelease {
            version: version.to_owned(),
            tag: Some(tag_str.to_owned()),
        })
    } else {
        Some(ParsedRelease {
            version: trimmed.to_owned(),
            tag: None,
        })
    }
}

fn parse_release_section(
    body: &str,
    section_start_line: usize,
    release: &mut Option<ParsedRelease>,
    diags: &mut DiagCollector,
) {
    let mut version: Option<String> = None;
    let mut tag: Option<String> = None;
    let mut saw_version = false;
    let mut saw_tag = false;
    let mut saw_any = false;
    for (idx, line) in body.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        saw_any = true;
        let line_no = section_start_line + idx;
        if let Some(v) = strip_bold_field(trimmed, "Version") {
            if saw_version {
                diags.push(
                    "release",
                    line_no,
                    PrdErrorCode::MalformedField,
                    "Duplicate **Version:** field in ## Release section.",
                );
            } else {
                saw_version = true;
                if v.is_empty() {
                    diags.push(
                        "release",
                        line_no,
                        PrdErrorCode::MalformedField,
                        "**Version:** in ## Release section cannot be empty.",
                    );
                } else {
                    version = Some(v.to_owned());
                }
            }
        } else if let Some(t) = strip_bold_field(trimmed, "Tag") {
            if saw_tag {
                diags.push(
                    "release",
                    line_no,
                    PrdErrorCode::MalformedField,
                    "Duplicate **Tag:** field in ## Release section.",
                );
            } else {
                saw_tag = true;
                if t.is_empty() {
                    diags.push(
                        "release",
                        line_no,
                        PrdErrorCode::MalformedField,
                        "**Tag:** in ## Release section cannot be empty.",
                    );
                } else {
                    tag = Some(t.to_owned());
                }
            }
        } else {
            diags.push(
                "release",
                line_no,
                PrdErrorCode::MalformedField,
                "Unexpected line in ## Release section; expected **Version:** or **Tag:**.",
            );
        }
    }
    if let Some(ver) = version {
        if release.is_some() {
            diags.push(
                "release",
                section_start_line,
                PrdErrorCode::MalformedField,
                "Duplicate release metadata: defined in both ## Summary (**Release:**) and ## Release.",
            );
        } else {
            *release = Some(ParsedRelease { version: ver, tag });
        }
    } else if saw_tag || (saw_any && !saw_version) {
        diags.push(
            "release",
            section_start_line,
            PrdErrorCode::MalformedField,
            "## Release section requires a non-empty **Version:** field.",
        );
    }
}

fn parse_optional_bullet_section(
    markdown: &str,
    sections: &BTreeMap<String, (usize, usize, usize)>,
    line_starts: &[usize],
    key: &str,
    notices: &mut NoticeCollector,
) -> Vec<String> {
    let Some(&(_line, start, end)) = sections.get(key) else {
        return Vec::new();
    };
    if matches!(key, "decisions" | "non-goals") {
        return packet_controls(&markdown[start..end]);
    }
    let start_line = byte_offset_to_line(line_starts, start);
    let body = strip_html_comments_preserving_lines(&markdown[start..end]);
    let ExtractedBullets { bullets, unclaimed } = extract_bullets_with_unclaimed(&body);
    for (rel_idx, block) in unclaimed {
        let preview = notice_preview(&block);
        notices.push(
            key,
            start_line + rel_idx,
            format!("Unused text in '## {key}': \"{preview}\""),
        );
    }
    bullets.into_iter().map(|b| b.text).collect()
}

// Strip only comments recognized by CommonMark. A literal `<!--` in inline
// code or an indented fence must never swallow a later instruction.
fn control_markdown(body: &str) -> std::borrow::Cow<'_, str> {
    if !body.contains("<!--") {
        return body.into();
    }
    let mut text = String::with_capacity(body.len());
    let mut start = 0;
    for (event, range) in MdParser::new(body).into_offset_iter() {
        if !matches!(
            event,
            MdEvent::InlineHtml(_) | MdEvent::Start(Tag::HtmlBlock)
        ) {
            continue;
        }
        // A block event can include more comments and visible text on
        // the closing line. Keep the line break outside the final comment.
        let mut rest = body[range.clone()].trim_start();
        if !rest.starts_with("<!--") {
            continue;
        }
        text.push_str(&body[start..range.end - rest.len()]);
        while rest.starts_with("<!--") {
            rest = rest.split_once("-->").map_or("", |(_, tail)| tail);
            start = range.end - rest.len();
            rest = rest.trim_start_matches([' ', '\t']);
        }
    }
    text.push_str(&body[start..]);
    text.into()
}

// A mandatory control is one complete Markdown item or standalone paragraph.
// Slice the source so wrapping, nested lists and fenced layouts survive verbatim.
fn packet_controls(body: &str) -> Vec<String> {
    let body = control_markdown(body);
    let mut controls = Vec::new();
    let mut covered_until = 0;
    for (event, range) in MdParser::new(&body).into_offset_iter() {
        if range.start < covered_until {
            continue;
        }
        let content = match event {
            MdEvent::Start(Tag::Item) => {
                covered_until = range.end;
                list_item_content(&body[range])
            }
            MdEvent::Start(Tag::Paragraph) => &body[range],
            MdEvent::Start(Tag::BlockQuote(_)) => {
                covered_until = range.end;
                continue;
            }
            _ => continue,
        }
        .trim();
        if !content.is_empty() && !is_none_placeholder(content) {
            controls.push(content.to_owned());
        }
    }
    controls
}

fn list_item_content(item: &str) -> &str {
    item.trim_start()
        .split_once(char::is_whitespace)
        .map_or("", |(_, content)| content)
}

fn leading_indent(line: &str) -> usize {
    let mut cols = 0usize;
    for b in line.bytes() {
        match b {
            b' ' => cols += 1,
            b'\t' => cols += 4,
            _ => break,
        }
    }
    cols
}

fn is_ordered_list_marker(trimmed: &str) -> bool {
    let bytes = trimmed.as_bytes();
    let mut idx = 0usize;
    while idx < bytes.len() && bytes[idx].is_ascii_digit() {
        idx += 1;
    }
    idx > 0 && idx + 1 < bytes.len() && matches!(bytes[idx], b'.' | b')') && bytes[idx + 1] == b' '
}

fn strip_bullet_prefix(trimmed: &str) -> Option<&str> {
    trimmed
        .strip_prefix("- ")
        .or_else(|| trimmed.strip_prefix("* "))
}

struct ExtractedBullet {
    start_idx: usize,
    end_idx: usize,
    text: String,
}

struct ExtractedBullets {
    bullets: Vec<ExtractedBullet>,
    unclaimed: Vec<(usize, String)>,
}

struct ActiveBullet {
    start_idx: usize,
    last_idx: usize,
    base_indent: usize,
    text: String,
    blanks: usize,
    fence: Option<(char, usize)>,
}

struct ActiveUnclaimed {
    start_idx: usize,
    lines: Vec<String>,
    fence: Option<(char, usize)>,
}

/// Extract top-level bullet items while preserving wrapped continuation lines,
/// nested bullets, and fenced code blocks under each bullet (`R001`), and return
/// any unclaimed non-empty blocks with their 0-based relative start lines (`R002`).
fn extract_bullets_with_unclaimed(body: &str) -> ExtractedBullets {
    let mut bullets: Vec<ExtractedBullet> = Vec::new();
    let mut unclaimed: Vec<(usize, String)> = Vec::new();

    let mut cur_bullet: Option<ActiveBullet> = None;
    let mut cur_unclaimed: Option<ActiveUnclaimed> = None;

    let flush_bullet = |slot: &mut Option<ActiveBullet>, out: &mut Vec<ExtractedBullet>| {
        if let Some(active) = slot.take() {
            let trimmed = active.text.trim();
            if !trimmed.is_empty() {
                out.push(ExtractedBullet {
                    start_idx: active.start_idx,
                    end_idx: active.last_idx.saturating_add(1),
                    text: trimmed.to_owned(),
                });
            }
        }
    };

    let flush_unclaimed = |slot: &mut Option<ActiveUnclaimed>, out: &mut Vec<(usize, String)>| {
        if let Some(active) = slot.take() {
            let joined = active.lines.join("\n");
            if !joined.trim().is_empty() {
                out.push((active.start_idx, joined));
            }
        }
    };

    for (idx, line) in body.lines().enumerate() {
        let trimmed = line.trim();
        let indent = leading_indent(line);

        // 1. Inside an active bullet's fenced code block
        if let Some(ref mut active) = cur_bullet
            && let Some((ch, min_len)) = active.fence
        {
            active.text.push('\n');
            active.text.push_str(line.trim_end());
            active.last_idx = idx;
            active.blanks = 0;
            if is_fence_close(line.trim_start(), ch, min_len) {
                active.fence = None;
            }
            continue;
        }

        // 2. Inside an unclaimed top-level fenced code block (CommonMark 0..=3 spaces)
        if let Some(ref mut active) = cur_unclaimed
            && let Some((ch, min_len)) = active.fence
        {
            active.lines.push(line.trim_end().to_owned());
            if is_fence_close(line, ch, min_len) {
                active.fence = None;
            }
            continue;
        }

        // 3. Blank line
        if trimmed.is_empty() {
            if let Some(ref mut active) = cur_bullet {
                active.blanks += 1;
            } else {
                flush_unclaimed(&mut cur_unclaimed, &mut unclaimed);
            }
            continue;
        }

        // 4. Non-blank line while inside an active bullet
        if let Some(ref mut active) = cur_bullet {
            let is_indented = indent >= active.base_indent + 2;

            // Fence opener belonging to the active bullet (strip bullet/nested indent before CommonMark check)
            if let Some((ch, len, _info)) = parse_fence_open(line.trim_start())
                && (active.blanks == 0 || is_indented)
            {
                if active.blanks > 0 {
                    active.text.push_str("\n\n");
                } else {
                    active.text.push('\n');
                }
                active.text.push_str(line.trim_end());
                active.last_idx = idx;
                active.blanks = 0;
                active.fence = Some((ch, len));
                continue;
            }

            // Nested bullet (indented `- `, `* `, or ordered list `1. `)
            if is_indented
                && (strip_bullet_prefix(trimmed).is_some() || is_ordered_list_marker(trimmed))
            {
                if active.blanks > 0 {
                    active.text.push_str("\n\n");
                } else {
                    active.text.push('\n');
                }
                active.text.push_str(line.trim_end());
                active.last_idx = idx;
                active.blanks = 0;
                continue;
            }

            // New top-level bullet
            if !is_indented && let Some(rest) = strip_bullet_prefix(trimmed) {
                flush_bullet(&mut cur_bullet, &mut bullets);
                let first = rest.trim();
                if !first.is_empty() {
                    cur_bullet = Some(ActiveBullet {
                        start_idx: idx,
                        last_idx: idx,
                        base_indent: indent,
                        text: first.to_owned(),
                        blanks: 0,
                        fence: None,
                    });
                }
                continue;
            }

            // Soft-wrapped continuation line (no blank line before it)
            if active.blanks == 0 {
                active.text.push(' ');
                active.text.push_str(trimmed);
                active.last_idx = idx;
                continue;
            }

            // Indented continuation paragraph after a blank line
            if is_indented {
                active.text.push_str("\n\n");
                active.text.push_str(trimmed);
                active.last_idx = idx;
                active.blanks = 0;
                continue;
            }

            // Unindented non-bullet line after a blank line ends the bullet and starts unclaimed text
            flush_bullet(&mut cur_bullet, &mut bullets);
        }

        // 5. Outside any active bullet (CommonMark allows 0..=3 spaces before a top-level list marker)
        if indent <= 3
            && let Some(rest) = strip_bullet_prefix(trimmed)
        {
            flush_unclaimed(&mut cur_unclaimed, &mut unclaimed);
            let first = rest.trim();
            if !first.is_empty() {
                cur_bullet = Some(ActiveBullet {
                    start_idx: idx,
                    last_idx: idx,
                    base_indent: indent,
                    text: first.to_owned(),
                    blanks: 0,
                    fence: None,
                });
            }
            continue;
        }

        let opened_fence = parse_fence_open(line).map(|(ch, len, _)| (ch, len));
        if let Some(ref mut active) = cur_unclaimed {
            active.lines.push(line.trim_end().to_owned());
            if let Some(f) = opened_fence {
                active.fence = Some(f);
            }
        } else {
            cur_unclaimed = Some(ActiveUnclaimed {
                start_idx: idx,
                lines: vec![line.trim_end().to_owned()],
                fence: opened_fence,
            });
        }
    }

    flush_bullet(&mut cur_bullet, &mut bullets);
    flush_unclaimed(&mut cur_unclaimed, &mut unclaimed);

    ExtractedBullets { bullets, unclaimed }
}

fn extract_bullets_with_spans(body: &str) -> Vec<ExtractedBullet> {
    extract_bullets_with_unclaimed(body).bullets
}

fn parse_requirements_section(
    body: &str,
    section_start_line: usize,
    diags: &mut DiagCollector,
    notices: &mut NoticeCollector,
) -> Vec<ParsedRequirement> {
    let mut reqs = Vec::new();
    let mut seen = BTreeSet::new();
    let mut auto_num = 1usize;

    let ExtractedBullets { bullets, unclaimed } = extract_bullets_with_unclaimed(body);
    for (rel_idx, block) in unclaimed {
        let mut had_malformed_label = false;
        let mut fence: Option<(char, usize)> = None;
        for (offset, line) in block.lines().enumerate() {
            let trimmed = line.trim();
            if let Some((ch, min_len)) = fence {
                if is_fence_close(line, ch, min_len) {
                    fence = None;
                }
                continue;
            }
            if let Some((ch, len, _info)) = parse_fence_open(line) {
                fence = Some((ch, len));
                continue;
            }
            if let Some((prefix, _rest)) = trimmed.split_once(':') {
                let trimmed_prefix = prefix.trim();
                if is_attempted_req_id(trimmed_prefix) {
                    had_malformed_label = true;
                    diags.push(
                        "requirements",
                        section_start_line + rel_idx + offset,
                        PrdErrorCode::InvalidId,
                        format!(
                            "Invalid requirement label '{trimmed_prefix}'; expected bullet '- R<digits>: <text>' (for example '- R001: ...')."
                        ),
                    );
                }
            }
        }
        if !had_malformed_label {
            let preview = notice_preview(&block);
            notices.push(
                "requirements",
                section_start_line + rel_idx,
                format!("Unused text in '## Requirements': \"{preview}\""),
            );
        }
    }

    for ExtractedBullet {
        start_idx: rel_idx,
        text: item,
        ..
    } in bullets
    {
        let line_no = section_start_line + rel_idx;
        if let Some((prefix, rest)) = item.split_once(':') {
            let trimmed_prefix = prefix.trim();
            // Treat explicit ID-like prefixes (R + digits/punctuation, e.g. R001, RX2, R003a, r001, R-001, Req 2)
            // as requirement IDs while allowing prose prefixes like `Retry: ...` or `Runtime: ...`.
            if is_attempted_req_id(trimmed_prefix) {
                if !is_strict_req_id(trimmed_prefix) {
                    diags.push(
                        "requirements",
                        line_no,
                        PrdErrorCode::InvalidId,
                        format!(
                            "Invalid requirement ID '{trimmed_prefix}'; expected strict 'R<digits>' (no suffixes, for example 'R001')."
                        ),
                    );
                    continue;
                }
                if !seen.insert(trimmed_prefix.to_owned()) {
                    diags.push(
                        "requirements",
                        line_no,
                        PrdErrorCode::DuplicateId,
                        format!("Duplicate requirement ID '{trimmed_prefix}'."),
                    );
                    continue;
                }
                let text = rest.trim();
                if text.is_empty() {
                    diags.push(
                        "requirements",
                        line_no,
                        PrdErrorCode::MalformedField,
                        format!("Requirement '{trimmed_prefix}' cannot have an empty description."),
                    );
                    continue;
                }
                reqs.push(ParsedRequirement {
                    id: trimmed_prefix.to_owned(),
                    text: text.to_owned(),
                    line: line_no,
                });
                continue;
            }
        }

        // Auto-assign next free R### ID
        let mut candidate = format!("R{auto_num:03}");
        while seen.contains(&candidate) {
            auto_num += 1;
            candidate = format!("R{auto_num:03}");
        }
        auto_num += 1;
        seen.insert(candidate.clone());
        reqs.push(ParsedRequirement {
            id: candidate,
            text: item,
            line: line_no,
        });
    }

    reqs
}

/// Shared zero-allocation detector for attempted section ID labels (`F04`).
///
/// Rejects malformed IDs (`RX2`, `R-2`, `R_2`, `R003a`, `REQ2`, `Req 2`, `Task 2`, `TX2`, `FX2`,
/// or a bare single letter) while allowing legitimate prose prefixes containing digits
/// (`Rust2024`, `React19`, `RFC9110`, `RS256`, `TLS1.3`).
fn is_attempted_id_token(s: &str, single_letter: char, words: &[&str]) -> bool {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return false;
    }
    if !trimmed.contains(char::is_whitespace) {
        let bytes = trimmed.as_bytes();
        let letter_byte = single_letter as u8;
        if !bytes[0].eq_ignore_ascii_case(&letter_byte) {
            return false;
        }
        if bytes.len() == 1 {
            return true;
        }
        // `R001`, `R003a`, `r001`, `T2`, `F2`
        if bytes[1].is_ascii_digit() {
            return true;
        }
        // `R-2`, `R_2`, `T-001`, `F_01`
        if matches!(bytes[1], b'-' | b'_') && bytes[2..].iter().any(u8::is_ascii_digit) {
            return true;
        }
        // `RX2`, `TX2`, `FX2`, `RX001` (explicit typo marker `X` + digits)
        if matches!(bytes[1], b'X' | b'x')
            && bytes.len() >= 3
            && bytes[2..].iter().any(u8::is_ascii_digit)
        {
            return true;
        }
        // Explicit section words with numeric suffix (`REQ2`, `REQ-01`, `TASK2`, `FEAT-1`)
        for &word in words {
            if trimmed.len() > word.len()
                && trimmed
                    .get(..word.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(word))
            {
                let tail = &trimmed.as_bytes()[word.len()..];
                if tail[0].is_ascii_digit()
                    || (matches!(tail[0], b'-' | b'_') && tail[1..].iter().any(u8::is_ascii_digit))
                {
                    return true;
                }
            }
        }
        return false;
    }

    let mut parts = trimmed.split_whitespace();
    let Some(first) = parts.next() else {
        return false;
    };
    let Some(second) = parts.next() else {
        return false;
    };
    let third = parts.next();
    if parts.next().is_some() {
        return false;
    }
    let matches_word = (first.len() == 1
        && first
            .as_bytes()
            .first()
            .is_some_and(|b| b.eq_ignore_ascii_case(&(single_letter as u8))))
        || words.iter().any(|w| first.eq_ignore_ascii_case(w));
    if !matches_word {
        return false;
    }
    second.bytes().any(|b| b.is_ascii_digit())
        || third.is_some_and(|t| t.bytes().any(|b| b.is_ascii_digit()))
}

fn is_attempted_req_id(s: &str) -> bool {
    is_attempted_id_token(s, 'R', &["req", "requirement"])
}

fn attempted_section_label<'a>(
    line: &'a str,
    single_letter: char,
    words: &[&str],
) -> Option<&'a str> {
    let mut s = line.trim();
    if let Some(rest) = strip_bullet_prefix(s) {
        s = rest.trim_start();
    }
    s = s.trim_start_matches('#').trim_start();
    let (prefix, _rest) = s.split_once(':')?;
    let trimmed = prefix.trim();
    is_attempted_id_token(trimmed, single_letter, words).then_some(trimmed)
}

fn is_strict_req_id(s: &str) -> bool {
    let Some(digits) = s.strip_prefix('R') else {
        return false;
    };
    (1..=9).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
}

fn is_strict_assumption_id(s: &str) -> bool {
    if s.len() > 32 {
        return false;
    }
    let Some(digits) = s.strip_prefix('A') else {
        return false;
    };
    (3..=31).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
}

fn is_strict_feature_id(s: &str) -> bool {
    let Some(digits) = s.strip_prefix('F') else {
        return false;
    };
    (3..=9).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
}

fn parse_assumptions_section(
    markdown: &str,
    section_start: usize,
    section_end: usize,
    h3s: &[&RootHeading],
    line_starts: &[usize],
    known_req_ids: &BTreeSet<String>,
    diags: &mut DiagCollector,
) -> Vec<ParsedAssumption> {
    let preamble_end = h3s.first().map_or(section_end, |h| h.start);
    let preamble = strip_html_comments_preserving_lines(&markdown[section_start..preamble_end]);
    if !preamble.trim().is_empty() {
        diags.push(
            "assumptions",
            byte_offset_to_line(line_starts, section_start),
            PrdErrorCode::MalformedAssumption,
            "Unexpected unlabelled content in ## Assumptions before first '### A###:' block.",
        );
    }

    if h3s.len() > MAX_ASSUMPTIONS {
        diags.push(
            "assumptions",
            h3s[MAX_ASSUMPTIONS].line,
            PrdErrorCode::MalformedAssumption,
            format!(
                "PRD defines {} assumptions; maximum allowed is {MAX_ASSUMPTIONS}.",
                h3s.len()
            ),
        );
    }

    let mut out = Vec::new();
    let mut seen_ids = BTreeSet::new();

    for (idx, h3) in h3s.iter().enumerate() {
        let block_end = h3s.get(idx + 1).map_or(section_end, |next| next.start);
        let Some((raw_id, raw_stmt)) = h3.text.split_once(':') else {
            diags.push(
                "assumptions",
                h3.line,
                PrdErrorCode::MalformedAssumption,
                "Assumption heading must use format '### A###: <statement>'.",
            );
            continue;
        };
        let id = raw_id.trim();
        let statement = raw_stmt.trim();

        if !is_strict_assumption_id(id) {
            diags.push(
                "assumptions",
                h3.line,
                PrdErrorCode::InvalidId,
                format!("Invalid assumption ID '{id}'; expected strict 'A<digits>' (<=32 chars)."),
            );
            continue;
        }
        if !seen_ids.insert(id.to_owned()) {
            diags.push(
                "assumptions",
                h3.line,
                PrdErrorCode::DuplicateId,
                format!("Duplicate assumption ID '{id}'."),
            );
            continue;
        }
        if statement.is_empty() || statement.chars().count() > MAX_ASSUMPTION_STATEMENT_CHARS {
            diags.push(
                "assumptions",
                h3.line,
                PrdErrorCode::MalformedAssumption,
                format!(
                    "Assumption '{id}' statement must be 1..={MAX_ASSUMPTION_STATEMENT_CHARS} characters."
                ),
            );
        }

        let block_start_line = byte_offset_to_line(line_starts, h3.end);
        let body = strip_html_comments_preserving_lines(&markdown[h3.end..block_end]);
        let mut rationale: Option<String> = None;
        let mut req_refs: Vec<String> = Vec::new();
        let mut saw_reqs_field = false;

        for (rel_idx, line) in body.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let line_no = block_start_line + rel_idx;
            if let Some(val) = strip_bold_field(trimmed, "Rationale") {
                if rationale.is_some() {
                    diags.push(
                        "assumptions",
                        line_no,
                        PrdErrorCode::MalformedAssumption,
                        format!("Assumption '{id}' defines duplicate **Rationale:** field."),
                    );
                } else if val.is_empty() || val.chars().count() > MAX_ASSUMPTION_RATIONALE_CHARS {
                    diags.push(
                        "assumptions",
                        line_no,
                        PrdErrorCode::MalformedAssumption,
                        format!(
                            "Assumption '{id}' rationale must be 1..={MAX_ASSUMPTION_RATIONALE_CHARS} characters."
                        ),
                    );
                } else {
                    rationale = Some(val.to_owned());
                }
            } else if let Some(val) = strip_bold_field(trimmed, "Requirements") {
                if saw_reqs_field {
                    diags.push(
                        "assumptions",
                        line_no,
                        PrdErrorCode::MalformedAssumption,
                        format!("Assumption '{id}' defines duplicate **Requirements:** field."),
                    );
                    continue;
                }
                saw_reqs_field = true;
                req_refs = parse_req_ref_list(val, "assumptions", line_no, known_req_ids, diags);
                if req_refs.len() > MAX_ASSUMPTION_REQUIREMENTS {
                    diags.push(
                        "assumptions",
                        line_no,
                        PrdErrorCode::MalformedAssumption,
                        format!(
                            "Assumption '{id}' references {} requirements; maximum is {MAX_ASSUMPTION_REQUIREMENTS}.",
                            req_refs.len()
                        ),
                    );
                }
            } else {
                // Single-line rule: wrapped continuations or unlabelled lines fail closed
                diags.push(
                    "assumptions",
                    line_no,
                    PrdErrorCode::MalformedAssumption,
                    format!(
                        "Assumption '{id}' contains unlabelled or multi-line content; each typed field must fit on one line."
                    ),
                );
            }
        }

        let Some(rationale_val) = rationale else {
            diags.push(
                "assumptions",
                h3.line,
                PrdErrorCode::MalformedAssumption,
                format!("Assumption '{id}' is missing required **Rationale:** field."),
            );
            continue;
        };

        out.push(ParsedAssumption {
            id: id.to_owned(),
            statement: statement.to_owned(),
            rationale: rationale_val,
            requirements: req_refs,
            line: h3.line,
        });
    }

    out
}

struct H3PreambleSpec<'a> {
    section: &'static str,
    section_title: &'static str,
    item_kind: &'static str,
    single_letter: char,
    words: &'a [&'a str],
    expected_heading: &'static str,
    unlabelled_error: &'static str,
}

fn inspect_h3_section_preamble(
    spec: &H3PreambleSpec<'_>,
    markdown: &str,
    preamble_range: std::ops::Range<usize>,
    has_h3s: bool,
    line_starts: &[usize],
    diags: &mut DiagCollector,
    notices: &mut NoticeCollector,
) {
    let preamble_start_line = byte_offset_to_line(line_starts, preamble_range.start);
    let preamble = strip_html_comments_preserving_lines(&markdown[preamble_range]);
    for (rel_idx, block) in collect_non_empty_blocks(&preamble) {
        let mut had_error = false;
        let mut has_bullet = false;
        let mut fence: Option<(char, usize)> = None;
        for (offset, line) in block.lines().enumerate() {
            let trimmed = line.trim();
            if let Some((ch, min_len)) = fence {
                if is_fence_close(line, ch, min_len) {
                    fence = None;
                }
                continue;
            }
            if let Some((ch, len, _info)) = parse_fence_open(line) {
                fence = Some((ch, len));
                continue;
            }
            if strip_bullet_prefix(trimmed).is_some() {
                has_bullet = true;
            }
            if let Some(label) = attempted_section_label(line, spec.single_letter, spec.words) {
                had_error = true;
                diags.push(
                    spec.section,
                    preamble_start_line + rel_idx + offset,
                    PrdErrorCode::InvalidId,
                    format!(
                        "Invalid {} label '{label}'; expected heading '{}'.",
                        spec.item_kind, spec.expected_heading
                    ),
                );
            }
        }
        if !had_error {
            if !has_h3s && has_bullet {
                diags.push(
                    spec.section,
                    preamble_start_line + rel_idx,
                    PrdErrorCode::MalformedField,
                    spec.unlabelled_error,
                );
            } else {
                let preview = notice_preview(&block);
                notices.push(
                    spec.section,
                    preamble_start_line + rel_idx,
                    format!(
                        "Unused introductory text in '{}': \"{preview}\"",
                        spec.section_title
                    ),
                );
            }
        }
    }
}

fn append_criterion_line(criteria: &mut [String], blanks: &mut usize, line: &str) {
    if let Some(last) = criteria.last_mut() {
        if *blanks > 0 {
            last.push_str("\n\n");
        } else {
            last.push('\n');
        }
        last.push_str(line);
    }
    *blanks = 0;
}

fn parse_features_section(
    markdown: &str,
    section_range: std::ops::Range<usize>,
    h3s: &[&RootHeading],
    line_starts: &[usize],
    known_req_ids: &BTreeSet<String>,
    diags: &mut DiagCollector,
    notices: &mut NoticeCollector,
) -> Vec<ParsedFeature> {
    let section_start = section_range.start;
    let section_end = section_range.end;
    let preamble_end = h3s.first().map_or(section_end, |h| h.start);
    inspect_h3_section_preamble(
        &H3PreambleSpec {
            section: "features",
            section_title: "## Features",
            item_kind: "feature",
            single_letter: 'F',
            words: &["feature", "feat"],
            expected_heading: "### F<3+ digits>: <Title>",
            unlabelled_error: "Unexpected unlabelled content in ## Features outside '### F###:' headings.",
        },
        markdown,
        section_start..preamble_end,
        !h3s.is_empty(),
        line_starts,
        diags,
        notices,
    );

    let mut out = Vec::new();
    let mut seen_ids = BTreeSet::new();

    for (idx, h3) in h3s.iter().enumerate() {
        let block_end = h3s.get(idx + 1).map_or(section_end, |next| next.start);
        let Some((raw_id, raw_title)) = h3.text.split_once(':') else {
            diags.push(
                "features",
                h3.line,
                PrdErrorCode::InvalidHeading,
                "Feature heading must use format '### F###: <Title>'.",
            );
            continue;
        };
        let id = raw_id.trim();
        let title = raw_title.trim();

        if !is_strict_feature_id(id) {
            diags.push(
                "features",
                h3.line,
                PrdErrorCode::InvalidId,
                format!("Invalid feature ID '{id}'; expected strict 'F<3+ digits>'."),
            );
            continue;
        }
        if !seen_ids.insert(id.to_owned()) {
            diags.push(
                "features",
                h3.line,
                PrdErrorCode::DuplicateId,
                format!("Duplicate feature ID '{id}'."),
            );
            continue;
        }
        if title.is_empty() {
            diags.push(
                "features",
                h3.line,
                PrdErrorCode::InvalidHeading,
                format!("Feature '{id}' title cannot be empty."),
            );
            continue;
        }

        let block_start_line = byte_offset_to_line(line_starts, h3.end);
        let body = strip_html_comments_preserving_lines(&markdown[h3.end..block_end]);
        let mut req_refs = Vec::new();
        let mut saw_requirements = false;
        let mut desc_lines = Vec::new();
        let mut fence: Option<(char, usize)> = None;

        for (rel_idx, line) in body.lines().enumerate() {
            if let Some((ch, min_len)) = fence {
                if is_fence_close(line, ch, min_len) {
                    fence = None;
                }
                desc_lines.push(line);
                continue;
            }
            if let Some((ch, len, _info)) = parse_fence_open(line) {
                fence = Some((ch, len));
                desc_lines.push(line);
                continue;
            }
            let trimmed = line.trim();
            if let Some(val) = strip_bold_field(trimmed, "Requirements") {
                let line_no = block_start_line + rel_idx;
                if saw_requirements {
                    diags.push(
                        "features",
                        line_no,
                        PrdErrorCode::MalformedField,
                        format!("Feature '{id}' defines duplicate **Requirements:** field."),
                    );
                } else {
                    saw_requirements = true;
                    req_refs = parse_req_ref_list(val, "features", line_no, known_req_ids, diags);
                }
            } else {
                desc_lines.push(line);
            }
        }

        out.push(ParsedFeature {
            id: id.to_owned(),
            title: title.to_owned(),
            description: desc_lines.join("\n").trim().to_owned(),
            requirements: req_refs,
            line: h3.line,
        });
    }

    out
}

fn parse_tasks_section(
    markdown: &str,
    section_range: std::ops::Range<usize>,
    h3s: &[&RootHeading],
    line_starts: &[usize],
    known_feature_ids: &BTreeSet<String>,
    diags: &mut DiagCollector,
    notices: &mut NoticeCollector,
) -> Vec<ParsedTask> {
    let section_start = section_range.start;
    let section_end = section_range.end;
    let preamble_end = h3s.first().map_or(section_end, |h| h.start);
    inspect_h3_section_preamble(
        &H3PreambleSpec {
            section: "tasks",
            section_title: "## Tasks",
            item_kind: "task",
            single_letter: 'T',
            words: &["task"],
            expected_heading: "### T<3-9 digits>(.<1-4 digits>)*: <Title>",
            unlabelled_error: "Unexpected unlabelled content in ## Tasks outside '### T###:' headings.",
        },
        markdown,
        section_start..preamble_end,
        !h3s.is_empty(),
        line_starts,
        diags,
        notices,
    );

    let mut tasks = Vec::new();
    let mut seen_task_ids: BTreeSet<TaskId> = BTreeSet::new();

    for (idx, h3) in h3s.iter().enumerate() {
        let block_end = h3s.get(idx + 1).map_or(section_end, |next| next.start);
        let Some((raw_id, raw_title)) = h3.text.split_once(':') else {
            diags.push(
                "tasks",
                h3.line,
                PrdErrorCode::InvalidHeading,
                "Task heading must use format '### T###: <Title>' or '### T###.N: <Title>'.",
            );
            continue;
        };
        let id_str = raw_id.trim();
        let title = raw_title.trim();
        let Ok(task_id) = TaskId::new(id_str) else {
            diags.push(
                "tasks",
                h3.line,
                PrdErrorCode::InvalidId,
                format!(
                    "Invalid task ID '{id_str}'; expected strict 'T<3-9 digits>(.<1-4 digits>)*'."
                ),
            );
            continue;
        };
        if !seen_task_ids.insert(task_id.clone()) {
            diags.push(
                "tasks",
                h3.line,
                PrdErrorCode::DuplicateId,
                format!("Duplicate task ID '{task_id}'."),
            );
            continue;
        }
        if title.is_empty() {
            diags.push(
                "tasks",
                h3.line,
                PrdErrorCode::InvalidHeading,
                format!("Task '{task_id}' title cannot be empty."),
            );
            continue;
        }

        let block_start_line = byte_offset_to_line(line_starts, h3.end);
        let body = strip_html_comments_preserving_lines(&markdown[h3.end..block_end]);
        let lines: Vec<&str> = body.lines().collect();

        let mut feature_id: Option<String> = None;
        let mut saw_feature = false;
        let mut saw_priority = false;
        let mut saw_type = false;
        let mut priority = TaskPriority::default();
        let mut task_type = TaskType::default();
        let mut likely_files = Vec::new();
        let mut dependencies = Vec::new();
        let mut acceptance_criteria: Vec<String> = Vec::new();
        let mut verification_entries: Vec<(String, usize)> = Vec::new();
        let mut claims = Vec::new();
        let mut seen_claim_ids: BTreeSet<String> = BTreeSet::new();
        let mut artifact_assertions = Vec::new();
        let mut desc_lines = Vec::new();

        #[derive(Clone, Copy, PartialEq, Eq)]
        enum ListMode {
            None,
            AcceptanceCriteria,
            Verification,
        }
        let mut list_mode = ListMode::None;
        let mut list_base_indent = 0usize;
        let mut list_blank_lines = 0usize;
        let mut list_fence: Option<(char, usize)> = None;
        let mut desc_fence: Option<(char, usize)> = None;

        let mut i = 0usize;
        while i < lines.len() {
            let line = lines[i];
            let trimmed = line.trim();
            let indent = leading_indent(line);
            let line_no = block_start_line + i;

            if let Some((ch, min_len)) = list_fence {
                if let Some(last) = acceptance_criteria.last_mut() {
                    last.push('\n');
                    last.push_str(line.trim_end());
                }
                if is_fence_close(line.trim_start(), ch, min_len) {
                    list_fence = None;
                }
                list_blank_lines = 0;
                i += 1;
                continue;
            }

            if let Some((ch, min_len)) = desc_fence {
                if is_fence_close(line, ch, min_len) {
                    desc_fence = None;
                }
                desc_lines.push(line);
                i += 1;
                continue;
            }
            if list_mode == ListMode::AcceptanceCriteria
                && !acceptance_criteria.is_empty()
                && (list_blank_lines == 0 || indent >= list_base_indent + 2)
                && let Some((ch, len, _info)) = parse_fence_open(line.trim_start())
            {
                append_criterion_line(
                    &mut acceptance_criteria,
                    &mut list_blank_lines,
                    line.trim_end(),
                );
                list_fence = Some((ch, len));
                i += 1;
                continue;
            }
            if let Some((ch, len, _info)) = parse_fence_open(line) {
                list_mode = ListMode::None;
                list_blank_lines = 0;
                desc_fence = Some((ch, len));
                desc_lines.push(line);
                i += 1;
                continue;
            }

            if let Some(val) = strip_bold_field(trimmed, "Feature") {
                list_mode = ListMode::None;
                if saw_feature {
                    diags.push(
                        "tasks",
                        line_no,
                        PrdErrorCode::MalformedField,
                        format!("Task '{task_id}' defines duplicate **Feature:** field."),
                    );
                } else {
                    saw_feature = true;
                    let fid = val.trim();
                    if !known_feature_ids.contains(fid) {
                        diags.push(
                            "tasks",
                            line_no,
                            PrdErrorCode::UnknownReference,
                            format!("Task '{task_id}' references unknown feature '{fid}'."),
                        );
                    } else {
                        feature_id = Some(fid.to_owned());
                    }
                }
                i += 1;
                continue;
            }
            if let Some(val) = strip_bold_field(trimmed, "Priority") {
                list_mode = ListMode::None;
                if saw_priority {
                    diags.push(
                        "tasks",
                        line_no,
                        PrdErrorCode::MalformedField,
                        format!("Task '{task_id}' defines duplicate **Priority:** field."),
                    );
                } else {
                    saw_priority = true;
                    match val.trim().to_ascii_lowercase().as_str() {
                        "low" => priority = TaskPriority::Low,
                        "medium" => priority = TaskPriority::Medium,
                        "high" => priority = TaskPriority::High,
                        "critical" => priority = TaskPriority::Critical,
                        other => diags.push(
                            "tasks",
                            line_no,
                            PrdErrorCode::MalformedField,
                            format!("Task '{task_id}' has unknown priority '{other}'."),
                        ),
                    }
                }
                i += 1;
                continue;
            }
            if let Some(val) = strip_bold_field(trimmed, "Type") {
                list_mode = ListMode::None;
                if saw_type {
                    diags.push(
                        "tasks",
                        line_no,
                        PrdErrorCode::MalformedField,
                        format!("Task '{task_id}' defines duplicate **Type:** field."),
                    );
                } else {
                    saw_type = true;
                    match val.trim().to_ascii_lowercase().as_str() {
                        "feature" => task_type = TaskType::Feature,
                        "bugfix" => task_type = TaskType::Bugfix,
                        "refactor" => task_type = TaskType::Refactor,
                        "modify" => task_type = TaskType::Modify,
                        other => diags.push(
                            "tasks",
                            line_no,
                            PrdErrorCode::MalformedField,
                            format!("Task '{task_id}' has unknown task type '{other}'."),
                        ),
                    }
                }
                i += 1;
                continue;
            }
            if let Some(val) = strip_bold_field(trimmed, "Likely files") {
                list_mode = ListMode::None;
                for raw_path in val.split(',') {
                    let p = raw_path.trim().trim_matches('`');
                    if p.is_empty() {
                        continue;
                    }
                    match normalize_likely_file_path(p) {
                        Ok(norm) => likely_files.push(norm),
                        Err(e) => diags.push(
                            "tasks",
                            line_no,
                            PrdErrorCode::MalformedField,
                            format!("Task '{task_id}' has invalid likely file: {e}"),
                        ),
                    }
                }
                i += 1;
                continue;
            }
            if let Some(val) = strip_bold_field(trimmed, "Dependencies") {
                list_mode = ListMode::None;
                for raw_dep in val.split(',') {
                    let dep = raw_dep.trim().trim_matches('`');
                    if dep.is_empty() || dep.eq_ignore_ascii_case("none") {
                        continue;
                    }
                    match TaskId::new(dep) {
                        Ok(dep_id) => dependencies.push(dep_id),
                        Err(_) => diags.push(
                            "tasks",
                            line_no,
                            PrdErrorCode::InvalidId,
                            format!("Task '{task_id}' has invalid dependency ID '{dep}'."),
                        ),
                    }
                }
                i += 1;
                continue;
            }
            if let Some(val) = strip_bold_field(trimmed, "Claims") {
                list_mode = ListMode::None;
                parse_claims_field(
                    val,
                    &task_id,
                    line_no,
                    &mut seen_claim_ids,
                    &mut claims,
                    diags,
                );
                i += 1;
                continue;
            }
            if strip_bold_field(trimmed, "Acceptance criteria").is_some() {
                list_mode = ListMode::AcceptanceCriteria;
                list_base_indent = 0;
                list_blank_lines = 0;
                i += 1;
                continue;
            }
            if strip_bold_field(trimmed, "Verification").is_some() {
                list_mode = ListMode::Verification;
                list_base_indent = 0;
                list_blank_lines = 0;
                i += 1;
                continue;
            }
            if strip_bold_field(trimmed, "Artifact assertions").is_some() {
                list_mode = ListMode::None;
                list_blank_lines = 0;
                let consumed = parse_artifact_assertions_block(
                    &lines,
                    i + 1,
                    &task_id,
                    line_no,
                    &mut artifact_assertions,
                    diags,
                );
                i += 1 + consumed;
                continue;
            }

            if trimmed.is_empty() {
                if list_mode == ListMode::None {
                    if !desc_lines.is_empty() {
                        desc_lines.push("");
                    }
                } else {
                    list_blank_lines += 1;
                }
                i += 1;
                continue;
            }

            if let Some(bullet) = strip_bullet_prefix(trimmed) {
                let item = bullet.trim();
                match list_mode {
                    ListMode::AcceptanceCriteria => {
                        if !acceptance_criteria.is_empty() && indent >= list_base_indent + 2 {
                            append_criterion_line(
                                &mut acceptance_criteria,
                                &mut list_blank_lines,
                                line.trim_end(),
                            );
                        } else if !item.is_empty() {
                            acceptance_criteria.push(item.to_owned());
                            list_base_indent = indent;
                            list_blank_lines = 0;
                        }
                    }
                    ListMode::Verification => {
                        if !item.is_empty() {
                            verification_entries.push((item.to_owned(), line_no));
                            list_base_indent = indent;
                            list_blank_lines = 0;
                        }
                    }
                    ListMode::None => desc_lines.push(line),
                }
                i += 1;
                continue;
            }

            if list_mode == ListMode::AcceptanceCriteria && !acceptance_criteria.is_empty() {
                let is_indented = indent >= list_base_indent + 2;
                if is_indented && is_ordered_list_marker(trimmed) {
                    append_criterion_line(
                        &mut acceptance_criteria,
                        &mut list_blank_lines,
                        line.trim_end(),
                    );
                    i += 1;
                    continue;
                }
                if list_blank_lines == 0 {
                    if let Some(last) = acceptance_criteria.last_mut() {
                        last.push(' ');
                        last.push_str(trimmed);
                    }
                    i += 1;
                    continue;
                }
                if is_indented {
                    if let Some(last) = acceptance_criteria.last_mut() {
                        last.push_str("\n\n");
                        last.push_str(trimmed);
                    }
                    list_blank_lines = 0;
                    i += 1;
                    continue;
                }
            } else if list_mode == ListMode::Verification
                && !verification_entries.is_empty()
                && list_blank_lines == 0
            {
                if let Some((last, _)) = verification_entries.last_mut() {
                    last.push(' ');
                    last.push_str(trimmed);
                }
                i += 1;
                continue;
            }

            list_mode = ListMode::None;
            list_blank_lines = 0;
            desc_lines.push(line);
            i += 1;
        }

        let criteria_len = acceptance_criteria.len();
        let mut verification_commands: Vec<String> = Vec::new();
        let mut verification_checks: Vec<VerificationCheckSpec> = Vec::new();
        for (raw, check_line) in verification_entries {
            let (cmd, raw_covers) = split_verification_coverage_suffix(&raw);
            if cmd.is_empty() {
                continue;
            }
            let mut valid_covers: Vec<usize> = Vec::new();
            let mut invalid_covers: Vec<usize> = Vec::new();
            for idx in raw_covers {
                if idx >= 1 && idx <= criteria_len {
                    valid_covers.push(idx);
                } else {
                    invalid_covers.push(idx);
                }
            }
            valid_covers.sort_unstable();
            valid_covers.dedup();
            if !invalid_covers.is_empty() {
                invalid_covers.sort_unstable();
                invalid_covers.dedup();
                const MAX_REPORTED_INVALID_COVERS: usize = 16;
                let overflow = invalid_covers
                    .len()
                    .saturating_sub(MAX_REPORTED_INVALID_COVERS);
                let mut bad_list = invalid_covers
                    .iter()
                    .take(MAX_REPORTED_INVALID_COVERS)
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                if overflow > 0 {
                    bad_list.push_str(&format!(", ... (+{overflow} more)"));
                }
                notices.push(
                    "tasks",
                    check_line,
                    format!(
                        "Task '{task_id}': coverage annotation references out-of-range criterion index ({bad_list}); task defines {criteria_len} acceptance criteria."
                    ),
                );
            }
            verification_commands.push(cmd.clone());
            verification_checks.push(VerificationCheckSpec {
                command: cmd,
                covers: valid_covers,
                line: check_line,
            });
        }

        // Cross-validate bound claim references on artifact assertions after all
        // task fields have been parsed (field order within a task block is flexible).
        for (idx, assertion) in artifact_assertions.iter().enumerate() {
            if let Some(ref claim_id) = assertion.claim
                && !seen_claim_ids.contains(claim_id)
            {
                diags.push(
                    "tasks",
                    h3.line,
                    PrdErrorCode::UnknownReference,
                    format!(
                        "Task '{task_id}': artifact assertion #{} references undeclared claim '{claim_id}'.",
                        idx + 1
                    ),
                );
            }
        }

        let Some(fid) = feature_id else {
            if !saw_feature {
                diags.push(
                    "tasks",
                    h3.line,
                    PrdErrorCode::MalformedField,
                    format!("Task '{task_id}' is missing required **Feature:** field."),
                );
            }
            continue;
        };

        tasks.push(ParsedTask {
            id: task_id,
            feature_id: fid,
            title: title.to_owned(),
            priority,
            task_type,
            description: desc_lines.join("\n").trim().to_owned(),
            likely_files,
            dependencies,
            acceptance_criteria,
            verification_commands,
            verification_checks,
            claims,
            artifact_assertions,
            line: h3.line,
        });
    }

    // Cross-validate task dependencies now that all task IDs are known
    for task in &tasks {
        for dep in &task.dependencies {
            if dep == &task.id {
                diags.push(
                    "tasks",
                    task.line,
                    PrdErrorCode::SelfDependency,
                    format!("Task '{}' cannot depend on itself.", task.id),
                );
            } else if !seen_task_ids.contains(dep) {
                diags.push(
                    "tasks",
                    task.line,
                    PrdErrorCode::UnknownReference,
                    format!("Task '{}' depends on unknown task '{}'.", task.id, dep),
                );
            }
        }
    }

    tasks
}

fn parse_req_ref_list(
    val: &str,
    section: &str,
    line_no: usize,
    known_req_ids: &BTreeSet<String>,
    diags: &mut DiagCollector,
) -> Vec<String> {
    let mut refs = Vec::new();
    for raw in val.split(',') {
        let token = raw.trim();
        if token.is_empty() {
            continue;
        }
        if !is_strict_req_id(token) {
            diags.push(
                section,
                line_no,
                PrdErrorCode::InvalidId,
                "Invalid requirement reference. Expected R followed by digits.",
            );
            continue;
        }
        if !known_req_ids.contains(token) {
            diags.push(
                section,
                line_no,
                PrdErrorCode::UnknownReference,
                "Unknown requirement reference. Use an ID declared in Requirements.",
            );
            continue;
        }
        refs.push(token.to_owned());
    }
    refs
}

fn parse_claims_field(
    val: &str,
    task_id: &TaskId,
    line_no: usize,
    seen_claim_ids: &mut BTreeSet<String>,
    out: &mut Vec<TaskClaimSpec>,
    diags: &mut DiagCollector,
) {
    for raw_token in val.split(',') {
        let token = raw_token.trim();
        if token.is_empty() {
            continue;
        }
        let (id_part, detail_opt) = if let Some((left, right)) = token.split_once('(') {
            let Some(inner) = right.strip_suffix(')') else {
                diags.push(
                    "tasks",
                    line_no,
                    PrdErrorCode::MalformedField,
                    format!("Task '{task_id}' has unclosed parenthesis in **Claims:** token."),
                );
                continue;
            };
            (left.trim(), Some(inner.trim()))
        } else {
            (token, None)
        };

        if id_part.is_empty()
            || !id_part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
        {
            diags.push(
                "tasks",
                line_no,
                PrdErrorCode::MalformedField,
                format!("Task '{task_id}' has malformed **Claims:** token ID '{id_part}'."),
            );
            continue;
        }

        let (kind, subject) = match detail_opt {
            None | Some("") => (TaskClaimKind::Generic, None),
            Some(detail) => {
                let (kind_raw, subj_opt) = match detail.split_once(':') {
                    Some((k, s)) => (k.trim(), Some(s.trim())),
                    None => (detail.trim(), None),
                };
                let parsed_kind = match kind_raw.to_ascii_lowercase().as_str() {
                    "measurement" => TaskClaimKind::Measurement,
                    "data_integrity" => TaskClaimKind::DataIntegrity,
                    "behavioral_validation" => TaskClaimKind::BehavioralValidation,
                    "review_verdict" => TaskClaimKind::ReviewVerdict,
                    "generic" => TaskClaimKind::Generic,
                    other => {
                        diags.push(
                            "tasks",
                            line_no,
                            PrdErrorCode::MalformedField,
                            format!(
                                "Task '{task_id}' claim '{id_part}' has unknown claim kind '{other}'; expected measurement, data_integrity, behavioral_validation, review_verdict, or generic."
                            ),
                        );
                        continue;
                    }
                };
                let subj = subj_opt.filter(|s| !s.is_empty()).map(str::to_owned);
                (parsed_kind, subj)
            }
        };

        if !seen_claim_ids.insert(id_part.to_owned()) {
            diags.push(
                "tasks",
                line_no,
                PrdErrorCode::DuplicateId,
                format!("Task '{task_id}' defines duplicate **Claims:** ID '{id_part}'."),
            );
            continue;
        }

        out.push(TaskClaimSpec {
            id: id_part.to_owned(),
            kind,
            subject,
        });
    }
}

fn parse_artifact_assertions_block(
    lines: &[&str],
    start: usize,
    task_id: &TaskId,
    field_line: usize,
    out: &mut Vec<ArtifactAssertion>,
    diags: &mut DiagCollector,
) -> usize {
    let mut j = start;
    while j < lines.len() && lines[j].trim().is_empty() {
        j += 1;
    }
    if j >= lines.len() {
        diags.push(
            "tasks",
            field_line,
            PrdErrorCode::MalformedYamlBlock,
            format!("Task '{task_id}': **Artifact assertions:** must be followed by a fenced ```yaml block."),
        );
        return j - start;
    }
    let Some((fence_ch, fence_len, info)) = parse_fence_open(lines[j]) else {
        diags.push(
            "tasks",
            field_line,
            PrdErrorCode::MalformedYamlBlock,
            format!("Task '{task_id}': **Artifact assertions:** must be followed by a fenced ```yaml block."),
        );
        return j - start;
    };
    let bad_info =
        !info.is_empty() && !info.eq_ignore_ascii_case("yaml") && !info.eq_ignore_ascii_case("yml");
    if bad_info {
        diags.push(
            "tasks",
            field_line,
            PrdErrorCode::MalformedYamlBlock,
            format!(
                "Task '{task_id}': **Artifact assertions:** fence must use yaml/yml info string."
            ),
        );
    }

    j += 1;
    let mut yaml_body = String::new();
    let mut exceeded_bytes = false;
    let mut closed = false;
    while j < lines.len() {
        if is_fence_close(lines[j], fence_ch, fence_len) {
            closed = true;
            j += 1;
            break;
        }
        if !exceeded_bytes {
            let next_len = yaml_body
                .len()
                .saturating_add(lines[j].len())
                .saturating_add(1);
            if next_len > MAX_ASSERTIONS_YAML_BYTES {
                exceeded_bytes = true;
            } else {
                yaml_body.push_str(lines[j]);
                yaml_body.push('\n');
            }
        }
        j += 1;
    }
    let consumed = j - start;

    if !closed {
        diags.push(
            "tasks",
            field_line,
            PrdErrorCode::MalformedYamlBlock,
            format!("Task '{task_id}': unclosed ```yaml block under **Artifact assertions:**."),
        );
        return consumed;
    }

    if bad_info {
        return consumed;
    }

    if exceeded_bytes {
        diags.push(
            "tasks",
            field_line,
            PrdErrorCode::MalformedYamlBlock,
            format!(
                "Task '{task_id}': **Artifact assertions:** YAML exceeds {MAX_ASSERTIONS_YAML_BYTES} bytes."
            ),
        );
        return consumed;
    }

    if let Err(reason) = prevalidate_assertion_yaml_events(&yaml_body) {
        diags.push(
            "tasks",
            field_line,
            PrdErrorCode::MalformedYamlBlock,
            format!("Task '{task_id}': invalid YAML in **Artifact assertions:** block: {reason}"),
        );
        return consumed;
    }

    let mut budget = Budget::default();
    budget.max_reader_input_bytes = Some(MAX_ASSERTIONS_YAML_BYTES);
    budget.max_events = 8_192;
    budget.max_aliases = 0;
    budget.max_anchors = 0;
    budget.max_merge_keys = 0;
    budget.max_depth = 16;
    budget.flow_nesting_limit = 17;
    budget.max_documents = 1;
    budget.max_nodes = 2_000;
    budget.max_total_scalar_bytes = MAX_ASSERTIONS_YAML_BYTES;
    budget.max_recorded_anchor_events = 0;
    budget.max_recorded_anchor_bytes = 0;
    budget.max_inclusion_depth = 0;

    let mut alias_limits = AliasLimits::default();
    alias_limits.max_total_replayed_events = 0;
    alias_limits.max_replay_stack_depth = 0;
    alias_limits.max_alias_expansions_per_anchor = 0;

    let mut options = YamlOptions::default();
    options.budget = Some(budget);
    options.alias_limits = alias_limits;
    options.duplicate_keys = DuplicateKeyPolicy::Error;
    options.merge_keys = MergeKeyPolicy::Error;
    options.non_finite_float_policy = NonFiniteFloatPolicy::Reject;
    options.reject_unsupported_tags = true;
    options.reject_tagged_field_names = true;
    options.strict_booleans = true;
    options.with_snippet = false;

    let parsed: Result<Option<Vec<RawArtifactAssertion>>, _> =
        serde_saphyr::from_str_with_options(&yaml_body, options);

    match parsed {
        Ok(Some(items)) => {
            for (idx, raw) in items.into_iter().enumerate() {
                if let Some(validated) =
                    validate_raw_artifact_assertion(raw, idx + 1, task_id, field_line, diags)
                {
                    out.push(validated);
                }
            }
        }
        Ok(None) => {
            diags.push(
                "tasks",
                field_line,
                PrdErrorCode::MalformedYamlBlock,
                format!(
                    "Task '{task_id}': **Artifact assertions:** YAML block must contain a YAML list."
                ),
            );
        }
        Err(e) => {
            diags.push(
                "tasks",
                field_line,
                PrdErrorCode::MalformedYamlBlock,
                format!("Task '{task_id}': invalid YAML in **Artifact assertions:** block: {e}"),
            );
        }
    }

    consumed
}

const MAX_ASSERTION_YAML_EVENTS: usize = 8_192;
const MAX_ASSERTION_YAML_DEPTH: usize = 16;

/// Event-layer YAML pre-validation rejecting directives, anchors, aliases,
/// non-Core-Schema tags (`!custom`, `!include`, `!!omap`, `!!pairs`, `!!set`,
/// `!!binary`, `!!timestamp`, `!!merge`), multi-doc streams, and depth/event bombs
/// before Serde deserialization runs.
fn prevalidate_assertion_yaml_events(yaml: &str) -> Result<(), String> {
    let mut parser_opts = YamlParserOptions::default();
    parser_opts.disallow_directives = true;
    parser_opts.flow_nesting_limit = MAX_ASSERTION_YAML_DEPTH + 1;
    parser_opts.block_nesting_limit = MAX_ASSERTION_YAML_DEPTH + 1;

    let mut events = 0usize;
    let mut depth = 0usize;
    let mut documents = 0usize;

    for item in YamlEventParser::new_from_str_with_options(yaml, parser_opts) {
        let (event, _span) =
            item.map_err(|err| format!("YAML scan error or disallowed directive: {err}"))?;
        events += 1;
        if events > MAX_ASSERTION_YAML_EVENTS {
            return Err("YAML event limit exceeded".to_owned());
        }
        match event {
            YamlEvent::DocumentStart { .. } => {
                documents += 1;
                if documents > 1 {
                    return Err("multiple YAML documents are forbidden".to_owned());
                }
            }
            YamlEvent::Alias { .. } | YamlEvent::UnresolvedAlias { .. } => {
                return Err("YAML aliases are forbidden".to_owned());
            }
            YamlEvent::Scalar { anchor_id, tag, .. } => {
                if anchor_id != 0 {
                    return Err("YAML anchors are forbidden".to_owned());
                }
                if let Some(t) = tag
                    && !t.is_yaml_core_schema()
                {
                    return Err("non-Core-Schema YAML tag is forbidden".to_owned());
                }
            }
            YamlEvent::SequenceStart { anchor_id, tag, .. }
            | YamlEvent::MappingStart { anchor_id, tag, .. } => {
                if anchor_id != 0 {
                    return Err("YAML anchors are forbidden".to_owned());
                }
                if let Some(t) = tag
                    && !t.is_yaml_core_schema()
                {
                    return Err("non-Core-Schema YAML tag is forbidden".to_owned());
                }
                depth += 1;
                if depth > MAX_ASSERTION_YAML_DEPTH {
                    return Err("YAML nesting depth limit exceeded".to_owned());
                }
            }
            YamlEvent::SequenceEnd { .. } | YamlEvent::MappingEnd { .. } => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
    }

    Ok(())
}

#[derive(Debug, Default)]
enum RawOptionalValue {
    #[default]
    Absent,
    Present(AssertionValue),
}

impl<'de> Deserialize<'de> for RawOptionalValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = deserialize_yaml_assertion_value(deserializer)?;
        Ok(Self::Present(value))
    }
}

struct RawYamlAssertionValue(AssertionValue);

impl<'de> Deserialize<'de> for RawYamlAssertionValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserialize_yaml_assertion_value(deserializer).map(Self)
    }
}

fn deserialize_yaml_assertion_value<'de, D>(deserializer: D) -> Result<AssertionValue, D::Error>
where
    D: Deserializer<'de>,
{
    struct AssertionValueVisitor;

    impl<'de> Visitor<'de> for AssertionValueVisitor {
        type Value = AssertionValue;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a YAML null, boolean, integer, finite decimal, string, list, or map")
        }

        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(AssertionValue::Null)
        }

        fn visit_none<E>(self) -> Result<Self::Value, E> {
            Ok(AssertionValue::Null)
        }

        fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
        where
            D: Deserializer<'de>,
        {
            deserializer.deserialize_any(self)
        }

        fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
            Ok(AssertionValue::Bool(v))
        }

        fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
            Ok(AssertionValue::Int(v))
        }

        fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            i64::try_from(v).map(AssertionValue::Int).map_err(|err| {
                de::Error::custom(format!(
                    "integer value exceeds signed i64 canonical range: {err}"
                ))
            })
        }

        fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            if !v.is_finite() {
                return Err(de::Error::custom("non-finite float is forbidden"));
            }
            let canonical = if v == 0.0 {
                "0".to_owned()
            } else {
                v.to_string()
            };
            Ok(AssertionValue::Decimal(canonical))
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
            Ok(AssertionValue::String(v.to_owned()))
        }

        fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
            Ok(AssertionValue::String(v))
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            let mut items = Vec::new();
            while let Some(elem) = seq.next_element::<RawYamlAssertionValue>()? {
                items.push(elem.0);
            }
            Ok(AssertionValue::List(items))
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let mut out = BTreeMap::new();
            while let Some((k, v)) = map.next_entry::<String, RawYamlAssertionValue>()? {
                out.insert(k, v.0);
            }
            Ok(AssertionValue::Object(out))
        }
    }

    deserializer.deserialize_any(AssertionValueVisitor)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPredicate {
    path: String,
    op: PredicateOp,
    #[serde(default)]
    value: RawOptionalValue,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawArtifactAssertion {
    artifact: String,
    #[serde(default)]
    format: ArtifactFormat,
    #[serde(default)]
    claim: Option<String>,
    #[serde(default)]
    assertions: Vec<RawPredicate>,
    #[serde(default)]
    stage_order: Vec<String>,
    #[serde(default)]
    stage_path: Option<String>,
    #[serde(default)]
    must_reach: Option<String>,
    #[serde(default)]
    must_not_fail_before: Option<String>,
}

fn validate_raw_artifact_assertion(
    raw: RawArtifactAssertion,
    entry_num: usize,
    task_id: &TaskId,
    field_line: usize,
    diags: &mut DiagCollector,
) -> Option<ArtifactAssertion> {
    let mut ok = true;

    let artifact = match normalize_conflict_path(&raw.artifact) {
        Ok(norm) => norm,
        Err(e) => {
            diags.push(
                "tasks",
                field_line,
                PrdErrorCode::MalformedYamlBlock,
                format!(
                    "Task '{task_id}': artifact assertion #{entry_num} has invalid artifact path: {e}"
                ),
            );
            ok = false;
            String::new()
        }
    };

    let claim = match raw.claim {
        Some(c) => {
            let trimmed = c.trim();
            if trimmed.is_empty() {
                diags.push(
                    "tasks",
                    field_line,
                    PrdErrorCode::MalformedYamlBlock,
                    format!(
                        "Task '{task_id}': artifact assertion #{entry_num} has empty 'claim' ID."
                    ),
                );
                ok = false;
                None
            } else {
                Some(trimmed.to_owned())
            }
        }
        None => None,
    };

    let mut assertions = Vec::with_capacity(raw.assertions.len());
    for (p_idx, pred) in raw.assertions.into_iter().enumerate() {
        let p_num = p_idx + 1;
        if !is_valid_predicate_path(&pred.path) {
            diags.push(
                "tasks",
                field_line,
                PrdErrorCode::MalformedYamlBlock,
                format!(
                    "Task '{task_id}': artifact assertion #{entry_num} predicate #{p_num} has invalid dotted path '{}'.",
                    pred.path
                ),
            );
            ok = false;
            continue;
        }

        let validated_val = match (pred.op, pred.value) {
            (PredicateOp::Exists | PredicateOp::NotNull, RawOptionalValue::Absent) => None,
            (PredicateOp::Exists | PredicateOp::NotNull, RawOptionalValue::Present(_)) => {
                diags.push(
                    "tasks",
                    field_line,
                    PrdErrorCode::MalformedYamlBlock,
                    format!(
                        "Task '{task_id}': artifact assertion #{entry_num} predicate #{p_num} does not accept 'value' for exists/not_null."
                    ),
                );
                ok = false;
                continue;
            }
            (PredicateOp::Equals | PredicateOp::NotEquals, RawOptionalValue::Present(v)) => Some(v),
            (PredicateOp::Contains | PredicateOp::NotContains, RawOptionalValue::Present(v))
                if !matches!(v, AssertionValue::Null) =>
            {
                Some(v)
            }
            (
                PredicateOp::Gt | PredicateOp::Gte | PredicateOp::Lt | PredicateOp::Lte,
                RawOptionalValue::Present(
                    v @ (AssertionValue::Int(_) | AssertionValue::Decimal(_)),
                ),
            ) => Some(v),
            (
                PredicateOp::LenEq | PredicateOp::LenGte,
                RawOptionalValue::Present(AssertionValue::Int(n)),
            ) if n >= 0 => Some(AssertionValue::Int(n)),
            (op, _) => {
                diags.push(
                    "tasks",
                    field_line,
                    PrdErrorCode::MalformedYamlBlock,
                    format!(
                        "Task '{task_id}': artifact assertion #{entry_num} predicate #{p_num} has missing or incompatible 'value' for operator '{op:?}'."
                    ),
                );
                ok = false;
                continue;
            }
        };

        assertions.push(Predicate {
            path: pred.path,
            op: pred.op,
            value: validated_val,
        });
    }

    let mut stage_set = BTreeSet::new();
    let mut stage_order = Vec::with_capacity(raw.stage_order.len());
    for stage in raw.stage_order {
        let s = stage.trim();
        if s.is_empty() || contains_unsafe_title_control(s) {
            diags.push(
                "tasks",
                field_line,
                PrdErrorCode::MalformedYamlBlock,
                format!(
                    "Task '{task_id}': artifact assertion #{entry_num} contains empty or unsafe stage name in 'stage_order'."
                ),
            );
            ok = false;
            continue;
        }
        if !stage_set.insert(s.to_owned()) {
            diags.push(
                "tasks",
                field_line,
                PrdErrorCode::MalformedYamlBlock,
                format!(
                    "Task '{task_id}': artifact assertion #{entry_num} has duplicate stage '{s}' in 'stage_order'."
                ),
            );
            ok = false;
            continue;
        }
        stage_order.push(s.to_owned());
    }

    if let Some(ref sp) = raw.stage_path
        && !is_valid_predicate_path(sp)
    {
        diags.push(
            "tasks",
            field_line,
            PrdErrorCode::MalformedYamlBlock,
            format!(
                "Task '{task_id}': artifact assertion #{entry_num} has invalid 'stage_path' '{sp}'."
            ),
        );
        ok = false;
    }

    if let Some(ref target) = raw.must_reach
        && !stage_set.contains(target)
    {
        diags.push(
            "tasks",
            field_line,
            PrdErrorCode::MalformedYamlBlock,
            format!(
                "Task '{task_id}': artifact assertion #{entry_num} 'must_reach' stage '{target}' is not declared in 'stage_order'."
            ),
        );
        ok = false;
    }

    if let Some(ref target) = raw.must_not_fail_before
        && !stage_set.contains(target)
    {
        diags.push(
            "tasks",
            field_line,
            PrdErrorCode::MalformedYamlBlock,
            format!(
                "Task '{task_id}': artifact assertion #{entry_num} 'must_not_fail_before' stage '{target}' is not declared in 'stage_order'."
            ),
        );
        ok = false;
    }

    if (raw.must_reach.is_some() || raw.must_not_fail_before.is_some()) && raw.stage_path.is_none()
    {
        diags.push(
            "tasks",
            field_line,
            PrdErrorCode::MalformedYamlBlock,
            format!(
                "Task '{task_id}': artifact assertion #{entry_num} uses phase predicates without 'stage_path'."
            ),
        );
        ok = false;
    }

    ok.then_some(ArtifactAssertion {
        artifact,
        format: raw.format,
        claim,
        assertions,
        stage_order,
        stage_path: raw.stage_path,
        must_reach: raw.must_reach,
        must_not_fail_before: raw.must_not_fail_before,
    })
}

fn is_valid_predicate_path(path: &str) -> bool {
    if path.is_empty()
        || path.len() > 256
        || path.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    let mut wildcards = 0usize;
    for segment in path.split('.') {
        if segment.is_empty() {
            return false;
        }
        if let Some(base) = segment.strip_suffix("[*]") {
            wildcards += 1;
            if wildcards > 1 || base.contains('[') || base.contains(']') {
                return false;
            }
        } else if segment.contains('[') || segment.contains(']') {
            return false;
        }
    }
    true
}

/// Normalize a `**Likely files:**` entry, permitting a single trailing `/` on directory
/// scopes (for example, `crates/anvil-cli/src/commands/` or `benchmarks/`) while still
/// rejecting bare `/`, `//`, `./`, `../`, multi-trailing slashes, drives, backslashes,
/// and unsafe control characters.
fn normalize_likely_file_path(raw: &str) -> Result<String, crate::error::CoreError> {
    if raw.ends_with("//") {
        return Err(crate::error::CoreError::InvalidConflictPath {
            path: raw.to_owned(),
            reason: "trailing double slash is forbidden",
        });
    }
    if let Some(stripped) = raw.strip_suffix('/') {
        if stripped.is_empty() || stripped == "." || stripped == ".." {
            return Err(crate::error::CoreError::InvalidConflictPath {
                path: raw.to_owned(),
                reason: "directory path must name a concrete relative directory",
            });
        }
        normalize_conflict_path(stripped)
    } else {
        normalize_conflict_path(raw)
    }
}

fn strip_bold_field<'a>(line: &'a str, label: &str) -> Option<&'a str> {
    let rest = line.strip_prefix("**")?;
    let label_len = label.len();
    if rest.len() <= label_len || !rest.is_char_boundary(label_len) {
        return None;
    }
    if !rest[..label_len].eq_ignore_ascii_case(label) {
        return None;
    }
    let after_label = &rest[label_len..];
    if let Some(val) = after_label.strip_prefix(":**") {
        Some(val.trim())
    } else if let Some(val) = after_label.strip_prefix("**:") {
        Some(val.trim())
    } else {
        None
    }
}

fn unwrap_backticks(s: &str) -> &str {
    let trimmed = s.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('`') && trimmed.ends_with('`') {
        trimmed[1..trimmed.len() - 1].trim()
    } else {
        trimmed
    }
}

/// Maximum number of indices expanded from a single `(covers ...)` range to bound work.
const MAX_COVERAGE_RANGE_SPAN: usize = 1024;

/// Parse an optional trailing `(covers 1, 3)` suffix separately from a verification command (`R007`, `T181`).
///
/// Leaves shell commands that merely end with `)` (for example, `sh -c "(echo ok)"`) untouched.
/// Returns `(command_without_suffix, parsed_1_based_indices)` where `command_without_suffix` has
/// outer backticks unwrapped and whitespace trimmed.
#[must_use]
pub fn split_verification_coverage_suffix(raw: &str) -> (String, Vec<usize>) {
    let trimmed = raw.trim();
    if let Some(without_close) = trimmed.strip_suffix(')')
        && let Some(open_idx) = without_close.rfind('(')
    {
        let inside = without_close[open_idx + 1..].trim();
        let rest_opt = inside
            .get(..6)
            .filter(|prefix| prefix.eq_ignore_ascii_case("covers"))
            .and_then(|_| inside.get(6..))
            .and_then(|tail| {
                let first = tail.chars().next()?;
                if first == ':' || first.is_ascii_whitespace() {
                    Some(tail.trim_start_matches(|c: char| c == ':' || c.is_ascii_whitespace()))
                } else {
                    None
                }
            });

        if let Some(rest) = rest_opt
            && let Some(indices) = parse_coverage_index_list(rest)
        {
            let before = without_close[..open_idx].trim();
            let cmd = unwrap_backticks(before).trim().to_owned();
            return (cmd, indices);
        }
    }

    let cmd = unwrap_backticks(trimmed).trim().to_owned();
    (cmd, Vec::new())
}

fn parse_coverage_index_list(spec: &str) -> Option<Vec<usize>> {
    if spec.is_empty() {
        return None;
    }
    let mut indices = Vec::new();
    for part in spec.split(',') {
        let token = part.trim();
        if token.is_empty() {
            return None;
        }
        if let Some((start_s, end_s)) = token.split_once('-') {
            let start = start_s.trim().parse::<usize>().ok()?;
            let end = end_s.trim().parse::<usize>().ok()?;
            if start > end {
                return None;
            }
            let span = end.saturating_sub(start).saturating_add(1);
            if indices.len().saturating_add(span) > MAX_COVERAGE_RANGE_SPAN {
                return None;
            }
            for idx in start..=end {
                indices.push(idx);
            }
        } else {
            if indices.len() >= MAX_COVERAGE_RANGE_SPAN {
                return None;
            }
            let idx = token.parse::<usize>().ok()?;
            indices.push(idx);
        }
    }
    (!indices.is_empty()).then_some(indices)
}

/// Category of an unresolved decision discovered in a PRD document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrdDecisionKind {
    /// Inline `[NEEDS DECISION]` or `[NEEDS DECISION: <question>]` marker in PRD prose.
    NeedsDecision,
    /// Open bullet under `## Open Questions` not yet recorded under `## Decisions`.
    OpenQuestion,
}

impl PrdDecisionKind {
    /// Canonical snake_case identifier (`"needs_decision"` or `"open_question"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NeedsDecision => "needs_decision",
            Self::OpenQuestion => "open_question",
        }
    }
}

impl fmt::Display for PrdDecisionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One unresolved decision item extracted from a CommonMark PRD document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdDecisionItem {
    /// Stable decision identifier (`ND-001`, `OQ001`, or explicit leading ID such as `OQ007`).
    pub id: String,
    /// Decision category (`needs_decision` or `open_question`).
    pub kind: PrdDecisionKind,
    /// Human-readable location in the PRD (`"Open Questions"` or `"<Section> (line N)"`).
    pub location: String,
    /// Question or marker text.
    pub text: String,
    /// Surrounding paragraph or bullet context.
    pub context_paragraph: String,
    /// Suggested target for resolution (`"Decisions"` or `"inline rewrite"`).
    pub suggested_resolution_field: String,
    /// Canonical back-reference (`"{prd_id}#{id}"`).
    pub prd_ref: String,
    /// 1-based source line number when anchored to a specific line in the Markdown source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
}

/// Complete result of scanning a PRD document for unresolved decisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdDecisionsReport {
    /// Open decisions in deterministic order (`needs_decision` in source order, then `open_question`).
    pub decisions: Vec<PrdDecisionItem>,
    /// Counts grouped by [`PrdDecisionKind::as_str`].
    pub counts_by_kind: BTreeMap<String, u64>,
    /// Bounded parse warnings if strict parsing failed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parse_warnings: Vec<String>,
}

/// Result of cleanly applying one PRD decision resolution to CommonMark source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdDecisionResolution {
    /// Complete updated PRD Markdown (re-validated via [`parse_prd`]).
    pub updated_markdown: String,
    /// Canonical resolved decision ID.
    pub decision_id: String,
    /// Category of the resolved decision.
    pub decision_kind: PrdDecisionKind,
    /// Canonical decision anchor (`"{prd_id}#{decision_id}"`).
    pub prd_ref: String,
    /// Human-readable description of the PRD section(s) modified.
    pub section: String,
    /// Original line or bullet text prior to applying the resolution.
    pub before: String,
    /// Resulting rewritten line or `## Decisions` bullet after applying the resolution.
    pub after: String,
}

/// Typed fail-closed error returned by [`apply_prd_decision_resolution`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum PrdDecisionError {
    /// Input contained forbidden control, separator, or bidi format characters.
    #[error("{field} cannot contain control characters.")]
    UnsafeControlChar {
        /// Offending field name (`"decision_id"` or `"resolution"`).
        field: &'static str,
    },
    /// Input contained a literal secret, token, PEM key, or cloud access key ID.
    #[error("{field} cannot contain a secret or credential value.")]
    SecretLiteralForbidden {
        /// Offending field name (`"decision_id"` or `"resolution"`).
        field: &'static str,
    },
    /// Input was empty, exceeded byte limits, or violated resolution syntax constraints.
    #[error("{0}")]
    InvalidInput(String),
    /// Requested `decision_id` does not exist among open decisions in the PRD.
    #[error("Open decision {decision_id} was not found in this PRD.")]
    DecisionNotFound {
        /// Requested decision identifier.
        decision_id: String,
    },
    /// Input or resulting PRD markdown failed strict CommonMark parsing.
    #[error(transparent)]
    ParseFailed(#[from] PrdParseError),
}

#[derive(Debug, Clone)]
struct MarkerSpan {
    start: usize,
    end: usize,
    question: String,
}

#[derive(Debug, Clone)]
struct AnchoredNeedsDecision {
    item: PrdDecisionItem,
    line_idx: usize,
    byte_start: usize,
    byte_end: usize,
    section_name: String,
}

#[derive(Debug, Clone)]
struct AnchoredOpenQuestion {
    item: PrdDecisionItem,
    line_idx: usize,
    end_line_idx: usize,
}

// Packets group nested decisions with their parent. Parse the original list
// for resolution: removing the parent marker changes indented items into code.
fn resolved_decision_ids(markdown: &str, decisions: &[String]) -> BTreeSet<String> {
    let mut ids = decisions
        .iter()
        .filter_map(|text| extract_leading_decision_id(text))
        .collect::<BTreeSet<_>>();
    if !decisions.iter().any(|text| text.contains('\n')) {
        return ids;
    }
    let headings = extract_root_atx_headings(markdown, &compute_line_starts(markdown));
    for (group, end) in h2_section_ranges(&headings, markdown.len()) {
        let Some(section) = group
            .first()
            .filter(|h| normalize_section_name(&h.text) == "decisions")
        else {
            continue;
        };
        // Identify list structure before removing comments. A marker with
        // its comment erased can otherwise turn into a Setext underline.
        let body = &markdown[section.end..end];
        let mut quote_end = 0;
        let mut at_item_start = false;
        for (event, range) in MdParser::new(body).into_offset_iter() {
            if range.start < quote_end {
                continue;
            }
            match event {
                MdEvent::Start(Tag::BlockQuote(_)) => quote_end = range.end,
                MdEvent::Start(Tag::Item) | MdEvent::End(TagEnd::Heading(_)) => {
                    at_item_start = true;
                    continue;
                }
                MdEvent::Start(Tag::HtmlBlock) if at_item_start => {
                    let visible = control_markdown(&body[range]);
                    ids.extend(extract_leading_decision_id(&visible));
                    at_item_start = visible.trim().is_empty();
                    continue;
                }
                MdEvent::Html(_) | MdEvent::End(TagEnd::HtmlBlock) => continue,
                // Loose lists emit paragraphs. Tight lists go straight to
                // inline events after the marker (or after comment blocks).
                MdEvent::Start(Tag::Paragraph) => {
                    ids.extend(extract_leading_decision_id(&control_markdown(&body[range])));
                }
                MdEvent::Start(Tag::Strong) | MdEvent::Text(_) | MdEvent::Code(_)
                    if at_item_start =>
                {
                    if let Some(line) = body[range.start..].lines().next() {
                        ids.extend(extract_leading_decision_id(line));
                    }
                }
                _ => {}
            }
            at_item_start = false;
        }
    }
    ids
}

/// Extract an explicit leading decision ID token (such as `"OQ001"` in `"OQ001: ..."`,
/// `"**OQ001:** ..."`, `"**OQ001**: ..."`, or `` "`ND-001`: ..." ``).
///
/// Requires at least one ASCII digit so ordinary prose prefixes (`"Auth: ..."`,
/// `"Note: ..."`, `"https://..."`) are never misclassified as explicit decision IDs.
fn extract_leading_decision_id(text: &str) -> Option<String> {
    let trimmed = text.trim_start();
    let (raw_prefix, raw_rest) = trimmed.split_once(':')?;
    let mut id = raw_prefix.trim();
    if let Some(inner) = id.strip_prefix("**").and_then(|s| s.strip_suffix("**")) {
        id = inner.trim();
    } else if let Some(inner) = id.strip_prefix("**")
        && raw_rest.starts_with("**")
    {
        id = inner.trim();
    } else if let Some(inner) = id.strip_prefix('`').and_then(|s| s.strip_suffix('`')) {
        id = inner.trim();
    }

    if id.len() >= 2
        && id.len() <= 64
        && id.as_bytes()[0].is_ascii_alphabetic()
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && id.bytes().any(|b| b.is_ascii_digit())
    {
        Some(id.to_ascii_uppercase())
    } else {
        None
    }
}

fn is_none_placeholder(text: &str) -> bool {
    let cleaned = text
        .trim()
        .trim_end_matches('.')
        .trim()
        .to_ascii_lowercase();
    matches!(
        cleaned.as_str(),
        "none" | "none identified" | "none declared" | "n/a" | "na"
    )
}

fn contains_aws_key_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 20 {
        return false;
    }
    for i in 0..=bytes.len() - 20 {
        let prefix = &bytes[i..i + 4];
        if (prefix == b"AKIA" || prefix == b"ASIA" || prefix == b"AROA" || prefix == b"AIDA")
            && bytes[i + 4..i + 20]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            return true;
        }
    }
    false
}

fn validate_decision_input(value: &str, field: &'static str) -> Result<(), PrdDecisionError> {
    if value.chars().any(is_unsafe_control_or_format_char) {
        return Err(PrdDecisionError::UnsafeControlChar { field });
    }
    if contains_secret_literal(value)
        || value.contains("PRIVATE KEY-----")
        || contains_aws_key_id(value)
    {
        return Err(PrdDecisionError::SecretLiteralForbidden { field });
    }
    Ok(())
}

fn find_matching_backtick_close(bytes: &[u8], start: usize, run_len: usize) -> Option<usize> {
    let mut j = start;
    while j < bytes.len() {
        if bytes[j] == b'`' {
            let mut k = j;
            while k < bytes.len() && bytes[k] == b'`' {
                k += 1;
            }
            if k - j == run_len {
                return Some(k);
            }
            j = k;
        } else {
            j += 1;
        }
    }
    None
}

/// Strictly linear-time, UTF-8-safe single-pass scanner for inline `[NEEDS DECISION]` and
/// `[NEEDS DECISION: <question>]` markers on a single source line, returning both the
/// anchored marker spans and the comment-stripped visible text for paragraph context.
///
/// Skips HTML comments (`<!-- ... -->`, tracking multi-line comment state across lines)
/// and CommonMark inline backtick code spans (`` `[NEEDS DECISION]` ``, `` `<!--` ``) in
/// one pass so comment tracking can never diverge between detection and context capture.
fn scan_line_needs_decision_markers(
    line: &str,
    in_comment: &mut bool,
) -> (Vec<MarkerSpan>, String) {
    const PREFIX: &str = "[NEEDS DECISION";
    let bytes = line.as_bytes();
    let mut out = Vec::new();
    let mut visible = String::with_capacity(line.len());
    let mut i = 0usize;

    while i < bytes.len() {
        if *in_comment {
            if let Some(rest) = line.get(i..)
                && let Some(pos) = rest.find("-->")
            {
                i += pos + 3;
                *in_comment = false;
                continue;
            }
            break;
        }

        match bytes[i] {
            b'<' => {
                if line.get(i..).is_some_and(|rest| rest.starts_with("<!--")) {
                    *in_comment = true;
                    i += 4;
                } else {
                    visible.push('<');
                    i += 1;
                }
            }
            b'`' => {
                let mut run = 0usize;
                while i + run < bytes.len() && bytes[i + run] == b'`' {
                    run += 1;
                }
                let next_i = find_matching_backtick_close(bytes, i + run, run).unwrap_or(i + run);
                if let Some(span_text) = line.get(i..next_i) {
                    visible.push_str(span_text);
                }
                i = next_i;
            }
            b'[' => {
                if line.get(i..).is_some_and(|rest| rest.starts_with(PREFIX)) {
                    let after_kw = i + PREFIX.len();
                    match bytes.get(after_kw).copied() {
                        Some(b']') => {
                            let end = after_kw + 1;
                            if let Some(span_text) = line.get(i..end) {
                                visible.push_str(span_text);
                            }
                            out.push(MarkerSpan {
                                start: i,
                                end,
                                question: String::new(),
                            });
                            i = end;
                            continue;
                        }
                        Some(b':') => {
                            if let Some(after_colon) = line.get(after_kw + 1..)
                                && let Some(rel_close) = after_colon.find(']')
                            {
                                let question = after_colon[..rel_close].trim().to_owned();
                                let end = after_kw + 1 + rel_close + 1;
                                if let Some(span_text) = line.get(i..end) {
                                    visible.push_str(span_text);
                                }
                                out.push(MarkerSpan {
                                    start: i,
                                    end,
                                    question,
                                });
                                i = end;
                                continue;
                            }
                        }
                        _ => {}
                    }
                }
                visible.push('[');
                i += 1;
            }
            _ => {
                if let Some(ch) = line.get(i..).and_then(|s| s.chars().next()) {
                    visible.push(ch);
                    i += ch.len_utf8();
                } else {
                    break;
                }
            }
        }
    }

    (out, visible)
}

fn extract_needs_decisions_anchored(
    prd_id: &str,
    markdown: &str,
    resolved_ids: &BTreeSet<String>,
) -> Vec<AnchoredNeedsDecision> {
    let mut out = Vec::new();
    let mut next_nd: usize = 1;
    let mut fence: Option<(char, usize)> = None;
    let mut in_comment = false;
    let mut current_h2 = "Top-Level".to_owned();
    let mut current_h3: Option<String> = None;

    let mut paragraph_lines: Vec<String> = Vec::new();
    let mut pending: Vec<(usize, MarkerSpan, String)> = Vec::new();

    let flush = |paragraph_lines: &mut Vec<String>,
                 pending: &mut Vec<(usize, MarkerSpan, String)>,
                 next_nd: &mut usize,
                 out: &mut Vec<AnchoredNeedsDecision>| {
        if pending.is_empty() {
            paragraph_lines.clear();
            return;
        }
        let context_paragraph = paragraph_lines
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        for (line_idx, span, section_name) in pending.drain(..) {
            let id = loop {
                let candidate = format!("ND-{:03}", *next_nd);
                *next_nd += 1;
                if !resolved_ids.contains(&candidate) {
                    break candidate;
                }
            };
            let line_no = line_idx + 1;
            let text = if span.question.is_empty() {
                "(no question provided)".to_owned()
            } else {
                span.question
            };
            let prd_ref = format!("{prd_id}#{id}");
            out.push(AnchoredNeedsDecision {
                item: PrdDecisionItem {
                    id,
                    kind: PrdDecisionKind::NeedsDecision,
                    location: format!("{section_name} (line {line_no})"),
                    text,
                    context_paragraph: context_paragraph.clone(),
                    suggested_resolution_field: "inline rewrite".to_owned(),
                    prd_ref,
                    line: Some(line_no),
                },
                line_idx,
                byte_start: span.start,
                byte_end: span.end,
                section_name,
            });
        }
        paragraph_lines.clear();
    };

    for (line_idx, line) in markdown.lines().enumerate() {
        if !in_comment {
            if let Some((ch, min_len)) = fence {
                if is_fence_close(line, ch, min_len) {
                    fence = None;
                }
                continue;
            }
            if let Some((ch, len, _info)) = parse_fence_open(line) {
                flush(&mut paragraph_lines, &mut pending, &mut next_nd, &mut out);
                fence = Some((ch, len));
                continue;
            }
            if let Some((h2_text, _)) = parse_atx_heading_slice(line, 0, line.len(), 2) {
                flush(&mut paragraph_lines, &mut pending, &mut next_nd, &mut out);
                current_h2 = h2_text;
                current_h3 = None;
                continue;
            }
            if let Some((h3_text, _)) = parse_atx_heading_slice(line, 0, line.len(), 3) {
                flush(&mut paragraph_lines, &mut pending, &mut next_nd, &mut out);
                current_h3 = Some(h3_text);
                continue;
            }
            if line.trim().is_empty() {
                flush(&mut paragraph_lines, &mut pending, &mut next_nd, &mut out);
                continue;
            }
        }

        let section_name = match &current_h3 {
            Some(h3) => format!("{current_h2} -> {h3}"),
            None => current_h2.clone(),
        };
        let (markers, visible) = scan_line_needs_decision_markers(line, &mut in_comment);
        if !visible.trim().is_empty() {
            paragraph_lines.push(visible);
        }
        for span in markers {
            pending.push((line_idx, span, section_name.clone()));
        }
    }

    flush(&mut paragraph_lines, &mut pending, &mut next_nd, &mut out);
    out
}

fn extract_open_questions_anchored(
    prd_id: &str,
    markdown: &str,
    resolved_ids: &BTreeSet<String>,
) -> Vec<AnchoredOpenQuestion> {
    let line_starts = compute_line_starts(markdown);
    let headings = extract_root_atx_headings(markdown, &line_starts);
    let h2_indices: Vec<usize> = headings
        .iter()
        .enumerate()
        .filter_map(|(idx, h)| (h.level == 2).then_some(idx))
        .collect();

    let mut oq_span: Option<(usize, usize)> = None;
    for (pos, &heading_idx) in h2_indices.iter().enumerate() {
        let h2 = &headings[heading_idx];
        if normalize_section_name(&h2.text) == "open questions" {
            let body_start = h2.end;
            let body_end = h2_indices
                .get(pos + 1)
                .map_or(markdown.len(), |&next_idx| headings[next_idx].start);
            oq_span = Some((body_start, body_end));
            break;
        }
    }

    let Some((body_start, body_end)) = oq_span else {
        return Vec::new();
    };
    let start_line = byte_offset_to_line(&line_starts, body_start);
    let body = strip_html_comments_preserving_lines(&markdown[body_start..body_end]);
    let raw_bullets: Vec<ExtractedBullet> = extract_bullets_with_spans(&body)
        .into_iter()
        .filter(|b| !is_none_placeholder(&b.text))
        .collect();

    let mut reserved_ids = resolved_ids.clone();
    for bullet in &raw_bullets {
        if let Some(explicit) = extract_leading_decision_id(&bullet.text) {
            reserved_ids.insert(explicit);
        }
    }

    let mut out = Vec::new();
    let mut next_auto: usize = 1;
    for ExtractedBullet {
        start_idx: rel_idx,
        end_idx: rel_end_idx,
        text: question,
    } in raw_bullets
    {
        let id = if let Some(explicit) = extract_leading_decision_id(&question) {
            if resolved_ids.contains(&explicit) {
                continue;
            }
            explicit
        } else {
            loop {
                let candidate = format!("OQ{next_auto:03}");
                next_auto += 1;
                if !reserved_ids.contains(&candidate) {
                    reserved_ids.insert(candidate.clone());
                    break candidate;
                }
            }
        };
        let base_line_idx = start_line.saturating_sub(1);
        let line_idx = base_line_idx.saturating_add(rel_idx);
        let end_line_idx = base_line_idx.saturating_add(rel_end_idx);
        let line_no = line_idx + 1;
        out.push(AnchoredOpenQuestion {
            item: PrdDecisionItem {
                id: id.clone(),
                kind: PrdDecisionKind::OpenQuestion,
                location: "Open Questions".to_owned(),
                text: question.clone(),
                context_paragraph: question,
                suggested_resolution_field: "Decisions".to_owned(),
                prd_ref: format!("{prd_id}#{id}"),
                line: Some(line_no),
            },
            line_idx,
            end_line_idx,
        });
    }

    out
}

/// Extract unresolved inline `[NEEDS DECISION]` markers and `## Open Questions` items
/// from an already-parsed PRD document, excluding decision IDs recorded under `## Decisions`.
#[must_use]
pub fn extract_prd_decisions_from_parsed(
    prd_id: &str,
    markdown: &str,
    parsed: &ParsedPrd,
) -> PrdDecisionsReport {
    let resolved_ids = resolved_decision_ids(markdown, &parsed.decisions);

    let needs_decisions = extract_needs_decisions_anchored(prd_id, markdown, &resolved_ids);
    let open_questions = extract_open_questions_anchored(prd_id, markdown, &resolved_ids);

    let mut decisions = Vec::with_capacity(needs_decisions.len() + open_questions.len());
    let mut counts_by_kind: BTreeMap<String, u64> = BTreeMap::new();

    for nd in needs_decisions {
        *counts_by_kind
            .entry(nd.item.kind.as_str().to_owned())
            .or_insert(0) += 1;
        decisions.push(nd.item);
    }
    for oq in open_questions {
        *counts_by_kind
            .entry(oq.item.kind.as_str().to_owned())
            .or_insert(0) += 1;
        decisions.push(oq.item);
    }

    PrdDecisionsReport {
        decisions,
        counts_by_kind,
        parse_warnings: Vec::new(),
    }
}

/// Extract open inline `[NEEDS DECISION]` markers and `## Open Questions` items from
/// raw PRD Markdown. When strict CommonMark parsing fails, returns bounded
/// `parse_warnings` without panicking.
#[must_use]
pub fn extract_prd_decisions(prd_id: &str, markdown: &str) -> PrdDecisionsReport {
    match parse_prd(markdown) {
        Ok(parsed) => extract_prd_decisions_from_parsed(prd_id, markdown, &parsed),
        Err(err) => {
            let parse_warnings = err
                .diagnostics
                .into_iter()
                .take(10)
                .map(|diag| format!("line {}: {}", diag.line, diag.message))
                .collect();
            PrdDecisionsReport {
                decisions: Vec::new(),
                counts_by_kind: BTreeMap::new(),
                parse_warnings,
            }
        }
    }
}

fn locate_root_h2_line_ranges(lines: &[String]) -> Vec<(String, usize, usize)> {
    let joined = lines.join("\n");
    let line_starts = compute_line_starts(&joined);
    let headings = extract_root_atx_headings(&joined, &line_starts);
    let h2s: Vec<(String, usize)> = headings
        .into_iter()
        .filter(|h| h.level == 2)
        .map(|h| (normalize_section_name(&h.text), h.line.saturating_sub(1)))
        .collect();

    let mut ranges = Vec::with_capacity(h2s.len());
    for (idx, (title, start)) in h2s.iter().enumerate() {
        let end = h2s.get(idx + 1).map_or(lines.len(), |(_, next_s)| *next_s);
        ranges.push((title.clone(), *start, end));
    }
    ranges
}

fn append_decision_bullet(lines: &mut Vec<String>, decision_bullet: String) {
    let sections = locate_root_h2_line_ranges(lines);
    if let Some((_, dec_start, dec_end)) = sections.iter().find(|(t, _, _)| t == "decisions") {
        let mut insert_at = *dec_end;
        while insert_at > dec_start + 1 && lines[insert_at - 1].trim().is_empty() {
            insert_at -= 1;
        }
        if insert_at == dec_start + 1 {
            lines.insert(insert_at, String::new());
            insert_at += 1;
        }
        lines.insert(insert_at, decision_bullet);
        if insert_at + 1 < lines.len() && !lines[insert_at + 1].trim().is_empty() {
            lines.insert(insert_at + 1, String::new());
        }
    } else {
        let insert_at = sections
            .iter()
            .find(|(t, _, _)| t == "open questions")
            .map(|(_, _, end)| *end)
            .or_else(|| {
                sections
                    .iter()
                    .find(|(t, _, _)| t == "features" || t == "tasks")
                    .map(|(_, start, _)| *start)
            })
            .unwrap_or(lines.len());
        let mut block = Vec::with_capacity(5);
        if insert_at > 0 && !lines[insert_at - 1].trim().is_empty() {
            block.push(String::new());
        }
        block.push("## Decisions".to_owned());
        block.push(String::new());
        block.push(decision_bullet);
        if insert_at < lines.len() && !lines[insert_at].trim().is_empty() {
            block.push(String::new());
        }
        lines.splice(insert_at..insert_at, block);
    }
}

/// Fence-aware, CommonMark-validated PRD decision resolver:
///
/// - Rejects control/bidi characters, literal secrets/credentials, empty/oversized inputs,
///   re-injected `[NEEDS DECISION` markers, and unknown `decision_id` values fail-closed.
/// - For `open_question` items (`OQ###` or explicit ID): removes the matched bullet (and any
///   indented continuation lines) from the top-level `## Open Questions` section and appends
///   `- {decision_id}: {resolution}` inside the top-level `## Decisions` section (never
///   matching fenced/quoted/commented headings and never corrupting `## Tasks`).
/// - For inline `needs_decision` markers (`ND-###`): replaces the exact `[NEEDS DECISION...]`
///   span inline on its source line AND appends `- {decision_id}: {resolution}` inside
///   `## Decisions` so remaining marker IDs stay stable across passes.
/// - Re-parses the resulting Markdown with [`parse_prd`] before returning.
pub fn apply_prd_decision_resolution(
    prd_id: &str,
    markdown: &str,
    decision_id: &str,
    resolution: &str,
) -> Result<PrdDecisionResolution, PrdDecisionError> {
    validate_decision_input(decision_id, "decision_id")?;
    validate_decision_input(resolution, "resolution")?;

    let dec_id = decision_id.trim();
    let res_text = resolution.trim();
    if dec_id.is_empty() || dec_id.len() > MAX_DECISION_ID_BYTES {
        return Err(PrdDecisionError::InvalidInput(format!(
            "decision_id must be between 1 and {MAX_DECISION_ID_BYTES} characters."
        )));
    }
    if res_text.is_empty() || res_text.len() > MAX_DECISION_RESOLUTION_BYTES {
        return Err(PrdDecisionError::InvalidInput(format!(
            "resolution must be between 1 and {MAX_DECISION_RESOLUTION_BYTES} characters."
        )));
    }
    if res_text.contains("[NEEDS DECISION") {
        return Err(PrdDecisionError::InvalidInput(
            "resolution cannot contain an inline '[NEEDS DECISION' marker.".to_owned(),
        ));
    }

    let parsed = parse_prd(markdown)?;
    let resolved_ids = resolved_decision_ids(markdown, &parsed.decisions);

    let needs_decisions = extract_needs_decisions_anchored(prd_id, markdown, &resolved_ids);
    let open_questions = extract_open_questions_anchored(prd_id, markdown, &resolved_ids);

    let mut lines: Vec<String> = markdown.lines().map(ToOwned::to_owned).collect();

    if let Some(matched_nd) = needs_decisions.into_iter().find(|d| d.item.id == dec_id) {
        let Some(orig_line) = lines.get(matched_nd.line_idx).cloned() else {
            return Err(PrdDecisionError::InvalidInput(format!(
                "anchored line {} is out of range for decision {}",
                matched_nd.line_idx + 1,
                matched_nd.item.id
            )));
        };
        if matched_nd.byte_end > orig_line.len()
            || !orig_line.is_char_boundary(matched_nd.byte_start)
            || !orig_line.is_char_boundary(matched_nd.byte_end)
        {
            return Err(PrdDecisionError::InvalidInput(format!(
                "anchored marker span is invalid for decision {}",
                matched_nd.item.id
            )));
        }

        let mut rewritten = String::with_capacity(orig_line.len() + res_text.len());
        rewritten.push_str(&orig_line[..matched_nd.byte_start]);
        rewritten.push_str(res_text);
        rewritten.push_str(&orig_line[matched_nd.byte_end..]);
        lines[matched_nd.line_idx] = rewritten.clone();

        let decision_bullet = format!("- {}: {res_text}", matched_nd.item.id);
        append_decision_bullet(&mut lines, decision_bullet);

        let mut updated = lines.join("\n");
        updated.push('\n');
        let _ = parse_prd(&updated)?;

        return Ok(PrdDecisionResolution {
            updated_markdown: updated,
            decision_id: matched_nd.item.id,
            decision_kind: PrdDecisionKind::NeedsDecision,
            prd_ref: matched_nd.item.prd_ref,
            section: format!("{} -> ## Decisions", matched_nd.section_name),
            before: orig_line,
            after: rewritten,
        });
    }

    if let Some(matched_oq) = open_questions.into_iter().find(|d| d.item.id == dec_id) {
        let sections = locate_root_h2_line_ranges(&lines);
        let Some((_, oq_start, oq_end)) = sections.iter().find(|(t, _, _)| t == "open questions")
        else {
            return Err(PrdDecisionError::DecisionNotFound {
                decision_id: dec_id.to_owned(),
            });
        };
        let rm_start = matched_oq.line_idx;
        if rm_start <= *oq_start || rm_start >= *oq_end || rm_start >= lines.len() {
            return Err(PrdDecisionError::DecisionNotFound {
                decision_id: dec_id.to_owned(),
            });
        }
        let rm_end = matched_oq
            .end_line_idx
            .max(rm_start.saturating_add(1))
            .min(*oq_end)
            .min(lines.len());
        let before = lines[rm_start..rm_end].join("\n");
        lines.drain(rm_start..rm_end);
        if rm_start > 0
            && rm_start < lines.len()
            && lines[rm_start - 1].trim().is_empty()
            && lines[rm_start].trim().is_empty()
        {
            lines.remove(rm_start);
        }

        let decision_bullet = format!("- {}: {res_text}", matched_oq.item.id);
        append_decision_bullet(&mut lines, decision_bullet.clone());

        let mut updated = lines.join("\n");
        updated.push('\n');
        let _ = parse_prd(&updated)?;

        return Ok(PrdDecisionResolution {
            updated_markdown: updated,
            decision_id: matched_oq.item.id,
            decision_kind: PrdDecisionKind::OpenQuestion,
            prd_ref: matched_oq.item.prd_ref,
            section: "## Open Questions -> ## Decisions".to_owned(),
            before,
            after: decision_bullet,
        });
    }

    Err(PrdDecisionError::DecisionNotFound {
        decision_id: dec_id.to_owned(),
    })
}
