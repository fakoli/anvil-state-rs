//! Rule-based six-dimension task scoring, safe risk ceilings, review-tier projection,
//! and atomic batch dependency graph validation (pure, zero-I/O, float-free).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::{
    DEFAULT_FAST_LANE_BLAST_RADIUS_MAX, DEFAULT_FAST_LANE_COMPLEXITY_MAX,
    DEFAULT_REVIEW_TIER_LIGHT_RISK_MAX, DEFAULT_REVIEW_TIER_MAX_MIN,
};
use crate::ids::TaskId;
use crate::prd_parser::ParsedTask;

/// Minimum allowed score value on any of the six scoring dimensions.
pub const MIN_SCORE_DIM: u8 = 1;
/// Maximum allowed score value on any of the six scoring dimensions.
pub const MAX_SCORE_DIM: u8 = 5;

const COMPLEXITY_KEYWORDS: &[&str] = &[
    "refactor",
    "redesign",
    "migrate",
    "migration",
    "architecture",
];

const SECURITY_EXACT_KEYWORDS: &[&str] = &["security", "auth", "authentication", "permission"];

const PUBLIC_API_BASENAMES: &[&str] = &[
    "cli.py",
    "mcp_server.py",
    "__init__.py",
    "main.rs",
    "lib.rs",
    "cli.rs",
    "mcp.rs",
    "mcp_server.rs",
];

/// Typed errors for scoring validation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ScoringError {
    /// One or more of the six scoring dimensions was missing or outside `1..=5`.
    #[error("incomplete or out-of-range score dimension '{dimension}'")]
    InvalidDimension {
        /// Dimension name.
        dimension: &'static str,
    },
}

/// Typed errors for atomic batch dependency editing.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DependencyError {
    /// Referenced task does not exist in the dependency graph.
    #[error("unknown task '{task_id}' in dependency edit")]
    UnknownTask {
        /// Unknown task ID.
        task_id: TaskId,
    },
    /// Task cannot depend on itself.
    #[error("task '{task_id}' cannot depend on itself")]
    SelfDependency {
        /// Offending task ID.
        task_id: TaskId,
    },
    /// Applying the edit batch would introduce a cycle; prior edges remain untouched.
    #[error("dependency edit batch rejected due to cycle: {cycle:?}")]
    CycleDetected {
        /// Deterministic node sequence witnessing the cycle (first == last).
        cycle: Vec<TaskId>,
    },
}

/// Six-dimension task score with explicit human/LLM confirmation flags.
///
/// Rule-based heuristic scores ALWAYS set `blast_radius_confirmed = false` and
/// `review_risk_confirmed = false`, causing ceilinged runners to treat them as
/// frontier-only until explicitly confirmed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskScore {
    /// Implementation difficulty (`1..=5`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub complexity: Option<u8>,
    /// Ability to execute in parallel (`1..=5`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parallelizability: Option<u8>,
    /// Breadth of context required (`1..=5`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_load: Option<u8>,
    /// Potential impact radius of a mistake (`1..=5`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blast_radius: Option<u8>,
    /// Required depth of review scrutiny (`1..=5`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_risk: Option<u8>,
    /// Suitability for smaller/cheaper executor models (`1..=5`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_suitability: Option<u8>,
    /// Deterministic multi-line breakdown of how each score was computed.
    #[serde(default)]
    pub explanation: String,
    /// True only when a human/confirmed reviewer has verified `blast_radius`.
    #[serde(default)]
    pub blast_radius_confirmed: bool,
    /// True only when a human/confirmed reviewer has verified `review_risk`.
    #[serde(default)]
    pub review_risk_confirmed: bool,
}

/// Validated total score where every dimension is guaranteed within `1..=5`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompleteScore {
    /// Implementation difficulty (`1..=5`).
    pub complexity: u8,
    /// Parallelizability (`1..=5`).
    pub parallelizability: u8,
    /// Context load (`1..=5`).
    pub context_load: u8,
    /// Blast radius (`1..=5`).
    pub blast_radius: u8,
    /// Review risk (`1..=5`).
    pub review_risk: u8,
    /// Agent suitability (`1..=5`).
    pub agent_suitability: u8,
    /// Multi-line deterministic rule explanation.
    pub explanation: String,
    /// Confirmation flag for `blast_radius`.
    pub blast_radius_confirmed: bool,
    /// Confirmation flag for `review_risk`.
    pub review_risk_confirmed: bool,
}

/// Pure task attributes consumed by [`score_task`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScoringInput {
    /// Task title.
    pub title: String,
    /// Task prose description.
    pub description: String,
    /// Declared likely modified files.
    #[serde(default)]
    pub likely_files: Vec<String>,
    /// Declared prerequisite dependencies.
    #[serde(default)]
    pub dependencies: Vec<TaskId>,
    /// Conflict-group identifiers the task belongs to.
    #[serde(default)]
    pub conflict_groups: Vec<String>,
    /// Acceptance criteria bullets.
    #[serde(default)]
    pub acceptance_criteria: Vec<String>,
}

impl ScoringInput {
    /// Build a [`ScoringInput`] from a parsed PRD task and computed conflict groups.
    #[must_use]
    pub fn from_parsed_task(task: &ParsedTask, conflict_groups: Vec<String>) -> Self {
        Self {
            title: task.title.clone(),
            description: task.description.clone(),
            likely_files: task.likely_files.clone(),
            dependencies: task.dependencies.clone(),
            conflict_groups,
            acceptance_criteria: task.acceptance_criteria.clone(),
        }
    }
}

/// Derived review depth projected dynamically from six-dim scores + confirmation flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewTier {
    /// Confirmed low-risk fast-lane change; reviewer checks the evidence gate only.
    Light,
    /// Standard review; reviewer checks the evidence gate and reads the diff.
    Standard,
    /// High or unconfirmed risk; full verification plus adversarial review pass.
    Max,
}

impl ReviewTier {
    /// Canonical one-line reviewer guidance rendered into work packets.
    #[must_use]
    pub const fn guidance(self) -> &'static str {
        match self {
            Self::Light => {
                "confirmed low-risk fast-lane change; reviewer checks the evidence gate only."
            }
            Self::Standard => "reviewer checks the evidence gate and reads the diff.",
            Self::Max => {
                "high or unconfirmed risk; reviewer runs full verification plus an adversarial review pass."
            }
        }
    }

    /// Canonical snake_case label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Light => "light",
            Self::Standard => "standard",
            Self::Max => "max",
        }
    }
}

/// Thresholds controlling fast-lane lightweight eligibility and review-tier projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewTierThresholds {
    /// Fast-lane complexity ceiling (default `2`).
    pub fast_lane_complexity_max: u8,
    /// Fast-lane blast-radius ceiling (default `2`).
    pub fast_lane_blast_radius_max: u8,
    /// Score floor forcing [`ReviewTier::Max`] (default `4`).
    pub review_tier_max_min: u8,
    /// Confirmed review-risk ceiling eligible for [`ReviewTier::Light`] (default `2`).
    pub review_tier_light_risk_max: u8,
}

impl Default for ReviewTierThresholds {
    fn default() -> Self {
        Self {
            fast_lane_complexity_max: DEFAULT_FAST_LANE_COMPLEXITY_MAX,
            fast_lane_blast_radius_max: DEFAULT_FAST_LANE_BLAST_RADIUS_MAX,
            review_tier_max_min: DEFAULT_REVIEW_TIER_MAX_MIN,
            review_tier_light_risk_max: DEFAULT_REVIEW_TIER_LIGHT_RISK_MAX,
        }
    }
}

/// Safe-by-construction risk-axis ceiling for low-risk / non-frontier runners.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RiskCeiling {
    /// Optional maximum confirmed `blast_radius` (`1..=5`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_blast: Option<u8>,
    /// Optional maximum confirmed `review_risk` (`1..=5`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_review_risk: Option<u8>,
}

/// One atomic dependency graph mutation in a batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum DependencyEdit {
    /// Add directed dependency: `task_id` depends on `depends_on`.
    Add {
        /// Dependent task ID.
        task_id: TaskId,
        /// Prerequisite task ID.
        depends_on: TaskId,
    },
    /// Remove directed dependency: `task_id` no longer depends on `depends_on`.
    Remove {
        /// Dependent task ID.
        task_id: TaskId,
        /// Prerequisite task ID to remove.
        depends_on: TaskId,
    },
}

/// Pure directed dependency graph (`task_id -> prerequisite task IDs`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DependencyGraph {
    /// Sorted map of every task node to its sorted prerequisite set.
    pub edges: BTreeMap<TaskId, BTreeSet<TaskId>>,
}

const fn clamp_score(value: u8) -> u8 {
    if value < MIN_SCORE_DIM {
        MIN_SCORE_DIM
    } else if value > MAX_SCORE_DIM {
        MAX_SCORE_DIM
    } else {
        value
    }
}

fn validate_dim(value: Option<u8>, dimension: &'static str) -> Result<u8, ScoringError> {
    match value {
        Some(v) if (MIN_SCORE_DIM..=MAX_SCORE_DIM).contains(&v) => Ok(v),
        _ => Err(ScoringError::InvalidDimension { dimension }),
    }
}

fn contains_word_ci(text: &str, words: &[&str]) -> bool {
    let lower = text.to_ascii_lowercase();
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|tok| !tok.is_empty())
        .any(|tok| words.contains(&tok))
}

fn contains_security_keyword(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|tok| !tok.is_empty())
        .any(|tok| {
            SECURITY_EXACT_KEYWORDS.contains(&tok)
                || tok.starts_with("authoriz")
                || tok.starts_with("authoris")
        })
}

fn is_sensitive_file(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains("schema")
        || lower.contains("migration")
        || lower.contains("config.")
        || lower.contains("settings")
}

fn is_shared_infra_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.starts_with("src/")
        || lower.starts_with("src\\")
        || lower.contains("/src/")
        || lower.contains("\\src\\")
}

fn is_public_api_file(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    let basename = lower.rsplit(['/', '\\']).next().unwrap_or("");
    PUBLIC_API_BASENAMES.contains(&basename)
}

fn parent_dir(path: &str) -> &str {
    let trimmed = path.trim_end_matches(['/', '\\']);
    match trimmed.rfind(['/', '\\']) {
        Some(idx) if idx > 0 => &trimmed[..idx],
        _ => ".",
    }
}

fn score_complexity(input: &ScoringInput) -> (u8, String) {
    let nfiles = input.likely_files.len();
    let (mut base, mut reasons) = if nfiles >= 10 {
        (4u8, vec!["base 4 (>=10 files)".to_owned()])
    } else if nfiles >= 5 {
        (4u8, vec!["base 4 (>=5 files)".to_owned()])
    } else {
        (2u8, vec!["base 2".to_owned()])
    };

    if input.description.split_whitespace().count() >= 200 {
        base = base.saturating_add(1);
        reasons.push("+1 (description >=200 words)".to_owned());
    }
    if contains_word_ci(&input.description, COMPLEXITY_KEYWORDS) {
        base = base.saturating_add(1);
        reasons.push("+1 (refactor/redesign/migrate/architecture keyword)".to_owned());
    }

    let val = clamp_score(base);
    (val, format!("complexity: {val} ({})", reasons.join(", ")))
}

fn score_parallelizability(input: &ScoringInput) -> (u8, String) {
    let ndeps = input.dependencies.len();
    let ngroups = input.conflict_groups.len();
    if ngroups >= 2 {
        (
            1,
            "parallelizability: 1 (in >=2 conflict groups)".to_owned(),
        )
    } else if ndeps == 0 {
        (4, "parallelizability: 4 (no dependencies)".to_owned())
    } else if ndeps <= 2 {
        (3, format!("parallelizability: 3 ({ndeps} dependencies)"))
    } else {
        (
            2,
            format!("parallelizability: 2 (>=3 dependencies: {ndeps})"),
        )
    }
}

fn score_context_load(input: &ScoringInput) -> (u8, String) {
    let nfiles = input.likely_files.len();
    if nfiles == 0 {
        (
            5,
            "context_load: 5 (0 known files — agent must discover)".to_owned(),
        )
    } else if nfiles == 1 {
        (2, "context_load: 2 (1 file)".to_owned())
    } else {
        let unique_dirs: BTreeSet<&str> = input
            .likely_files
            .iter()
            .map(|f| parent_dir(f.as_str()))
            .collect();
        let ndirs = unique_dirs.len();
        if ndirs > 1 {
            (
                4,
                format!("context_load: 4 (files span {ndirs} directories)"),
            )
        } else {
            (
                3,
                format!("context_load: 3 ({nfiles} files in 1 directory)"),
            )
        }
    }
}

fn score_blast_radius(input: &ScoringInput) -> (u8, String) {
    let mut base = 2u8;
    let mut reasons = vec!["base 2".to_owned()];

    if input.likely_files.iter().any(|f| is_sensitive_file(f)) {
        base = 5;
        reasons = vec!["base 5 (schema/migration/config/settings file)".to_owned()];
    }
    if base < 5 && input.likely_files.iter().any(|f| is_shared_infra_path(f)) {
        base = base.saturating_add(1);
        reasons.push("+1 (src/ shared infra path)".to_owned());
    }
    if input.likely_files.iter().any(|f| is_public_api_file(f)) {
        base = base.saturating_add(1);
        reasons.push("+1 (public API surface)".to_owned());
    }

    let val = clamp_score(base);
    (val, format!("blast_radius: {val} ({})", reasons.join(", ")))
}

fn score_review_risk(input: &ScoringInput) -> (u8, String) {
    let mut base = 2u8;
    let mut reasons = vec!["base 2".to_owned()];

    if input
        .acceptance_criteria
        .iter()
        .any(|c| contains_security_keyword(c))
    {
        base = 5;
        reasons = vec!["base 5 (security/auth/permission in acceptance criteria)".to_owned()];
    }
    if input.likely_files.iter().any(|f| is_sensitive_file(f)) {
        base = base.saturating_add(1);
        reasons.push("+1 (schema or migration file)".to_owned());
    }
    if input.likely_files.iter().any(|f| is_public_api_file(f)) {
        base = base.saturating_add(1);
        reasons.push("+1 (CLI/MCP public surface)".to_owned());
    }

    let val = clamp_score(base);
    (val, format!("review_risk: {val} ({})", reasons.join(", ")))
}

fn score_agent_suitability(complexity: u8, blast_radius: u8) -> (u8, String) {
    let mut raw = 6u8.saturating_sub(complexity);
    let mut reasons = vec![format!("6 - complexity({complexity}) = {raw}")];
    if blast_radius >= 4 {
        raw = raw.min(2);
        reasons.push(format!("capped at 2 (blast_radius={blast_radius} >= 4)"));
    }
    let val = clamp_score(raw);
    (
        val,
        format!("agent_suitability: {val} ({})", reasons.join(", ")),
    )
}

/// Compute deterministic rule-based six-dimension scores.
///
/// Always leaves `blast_radius_confirmed = false` and `review_risk_confirmed = false`
/// so unconfirmed heuristic scores default to frontier-only eligibility under risk ceilings.
#[must_use]
pub fn score_task(input: &ScoringInput) -> TaskScore {
    let (complexity, c_exp) = score_complexity(input);
    let (parallelizability, p_exp) = score_parallelizability(input);
    let (context_load, ctx_exp) = score_context_load(input);
    let (blast_radius, b_exp) = score_blast_radius(input);
    let (review_risk, r_exp) = score_review_risk(input);
    let (agent_suitability, a_exp) = score_agent_suitability(complexity, blast_radius);

    let explanation = [c_exp, p_exp, ctx_exp, b_exp, r_exp, a_exp].join("\n");

    TaskScore {
        complexity: Some(complexity),
        parallelizability: Some(parallelizability),
        context_load: Some(context_load),
        blast_radius: Some(blast_radius),
        review_risk: Some(review_risk),
        agent_suitability: Some(agent_suitability),
        explanation,
        blast_radius_confirmed: false,
        review_risk_confirmed: false,
    }
}

/// Validate that all six score dimensions are present and within `1..=5`.
pub fn require_complete_score(score: &TaskScore) -> Result<CompleteScore, ScoringError> {
    Ok(CompleteScore {
        complexity: validate_dim(score.complexity, "complexity")?,
        parallelizability: validate_dim(score.parallelizability, "parallelizability")?,
        context_load: validate_dim(score.context_load, "context_load")?,
        blast_radius: validate_dim(score.blast_radius, "blast_radius")?,
        review_risk: validate_dim(score.review_risk, "review_risk")?,
        agent_suitability: validate_dim(score.agent_suitability, "agent_suitability")?,
        explanation: score.explanation.clone(),
        blast_radius_confirmed: score.blast_radius_confirmed,
        review_risk_confirmed: score.review_risk_confirmed,
    })
}

/// True when both `complexity` and `blast_radius` are valid (`1..=5`) and within fast-lane ceilings.
#[must_use]
pub fn is_lightweight(score: &TaskScore, thresholds: &ReviewTierThresholds) -> bool {
    let (Some(complexity), Some(blast_radius)) = (score.complexity, score.blast_radius) else {
        return false;
    };
    (MIN_SCORE_DIM..=MAX_SCORE_DIM).contains(&complexity)
        && (MIN_SCORE_DIM..=MAX_SCORE_DIM).contains(&blast_radius)
        && complexity <= thresholds.fast_lane_complexity_max
        && blast_radius <= thresholds.fast_lane_blast_radius_max
}

/// Project review tier (`light`, `standard`, `max`) dynamically from scores and confirmation flags.
///
/// Unscored or partially scored tasks fail safe to [`ReviewTier::Max`]. Heuristic-only low
/// scores never earn [`ReviewTier::Light`] until both `blast_radius_confirmed` and
/// `review_risk_confirmed` are true.
#[must_use]
pub fn derive_review_tier(score: &TaskScore, thresholds: &ReviewTierThresholds) -> ReviewTier {
    let Ok(complete) = require_complete_score(score) else {
        return ReviewTier::Max;
    };

    if complete.review_risk >= thresholds.review_tier_max_min
        || complete.blast_radius >= thresholds.review_tier_max_min
    {
        return ReviewTier::Max;
    }

    if is_lightweight(score, thresholds)
        && complete.review_risk <= thresholds.review_tier_light_risk_max
        && complete.blast_radius_confirmed
        && complete.review_risk_confirmed
    {
        return ReviewTier::Light;
    }

    ReviewTier::Standard
}

/// Shared safe-by-construction risk-ceiling predicate (frontier-only default for unconfirmed scores).
///
/// When a ceiling is set on an axis (`max_blast` or `max_review_risk`), the task is eligible
/// ONLY if that dimension is scored within `1..=5`, confirmed (`*_confirmed == true`), and
/// at or below the ceiling. An omitted (`None`) ceiling imposes no limit on that axis.
#[must_use]
pub fn within_risk_ceiling(score: &TaskScore, ceiling: &RiskCeiling) -> bool {
    if let Some(cap) = ceiling.max_blast {
        let ok = score.blast_radius_confirmed
            && score
                .blast_radius
                .is_some_and(|b| (MIN_SCORE_DIM..=MAX_SCORE_DIM).contains(&b) && b <= cap);
        if !ok {
            return false;
        }
    }
    if let Some(cap) = ceiling.max_review_risk {
        let ok = score.review_risk_confirmed
            && score
                .review_risk
                .is_some_and(|r| (MIN_SCORE_DIM..=MAX_SCORE_DIM).contains(&r) && r <= cap);
        if !ok {
            return false;
        }
    }
    true
}

/// Atomically validate and apply a batch of dependency edits; rejects the entire batch on any
/// unknown task, self-dependency, or cycle while leaving the caller's original graph unchanged.
pub fn apply_dependency_edits(
    graph: &DependencyGraph,
    edits: &[DependencyEdit],
) -> Result<DependencyGraph, DependencyError> {
    let mut working = graph.clone();

    for edit in edits {
        match edit {
            DependencyEdit::Add {
                task_id,
                depends_on,
            } => {
                if !working.edges.contains_key(task_id) {
                    return Err(DependencyError::UnknownTask {
                        task_id: task_id.clone(),
                    });
                }
                if !working.edges.contains_key(depends_on) {
                    return Err(DependencyError::UnknownTask {
                        task_id: depends_on.clone(),
                    });
                }
                if task_id == depends_on {
                    return Err(DependencyError::SelfDependency {
                        task_id: task_id.clone(),
                    });
                }
                if let Some(deps) = working.edges.get_mut(task_id) {
                    deps.insert(depends_on.clone());
                }
            }
            DependencyEdit::Remove {
                task_id,
                depends_on,
            } => {
                if !working.edges.contains_key(task_id) {
                    return Err(DependencyError::UnknownTask {
                        task_id: task_id.clone(),
                    });
                }
                if !working.edges.contains_key(depends_on) {
                    return Err(DependencyError::UnknownTask {
                        task_id: depends_on.clone(),
                    });
                }
                if let Some(deps) = working.edges.get_mut(task_id) {
                    deps.remove(depends_on);
                }
            }
        }
    }

    if let Some(cycle) = detect_cycle(&working) {
        return Err(DependencyError::CycleDetected { cycle });
    }

    Ok(working)
}

/// Deterministically detect a directed dependency cycle using iterative `O(V + E)` 3-color DFS
/// (stack-safe on deep DAGs, zero per-edge heap allocations), returning the witnessing loop
/// `[v, ..., v]` if any.
#[must_use]
pub fn detect_cycle(graph: &DependencyGraph) -> Option<Vec<TaskId>> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Color {
        White,
        Gray,
        Black,
    }

    let mut colors: BTreeMap<&TaskId, Color> =
        graph.edges.keys().map(|k| (k, Color::White)).collect();

    for start in graph.edges.keys() {
        if colors.get(start).copied().unwrap_or(Color::White) != Color::White {
            continue;
        }

        let mut path: Vec<&TaskId> = Vec::new();
        let mut stack: Vec<(
            &TaskId,
            Option<std::collections::btree_set::Iter<'_, TaskId>>,
        )> = vec![(start, graph.edges.get(start).map(BTreeSet::iter))];
        colors.insert(start, Color::Gray);
        path.push(start);

        while let Some((node, iter_opt)) = stack.last_mut() {
            let next_target = iter_opt.as_mut().and_then(Iterator::next);
            if let Some(target) = next_target {
                match colors.get(target).copied().unwrap_or(Color::White) {
                    Color::Gray => {
                        if let Some(pos) = path.iter().position(|&n| n == target) {
                            let mut cycle: Vec<TaskId> =
                                path[pos..].iter().map(|&n| n.clone()).collect();
                            cycle.push(target.clone());
                            return Some(cycle);
                        }
                    }
                    Color::White => {
                        colors.insert(target, Color::Gray);
                        path.push(target);
                        stack.push((target, graph.edges.get(target).map(BTreeSet::iter)));
                    }
                    Color::Black => {}
                }
            } else {
                let finished = *node;
                stack.pop();
                path.pop();
                colors.insert(finished, Color::Black);
            }
        }
    }

    None
}
