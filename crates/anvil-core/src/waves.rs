//! Deterministic, zero-LLM execution wave and stacked PR-slice planner.
//!
//! Computes conflict-free parallel execution waves and bounded stacked PR slices
//! from a project's task dependency DAG and declared `target_files`.

use crate::ids::{TaskId, claim_paths_overlap, normalize_conflict_path};
use crate::models::TaskStatus;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Default maximum number of tasks grouped into one stacked PR slice.
pub const DEFAULT_MAX_SLICE_TASKS: usize = 4;
/// Default maximum distinct target files grouped into one stacked PR slice.
pub const DEFAULT_MAX_SLICE_FILES: usize = 12;
/// Default threshold above which a single task emits an advisory split warning.
pub const DEFAULT_MAX_TASK_FILES_WARNING: usize = 8;

/// Tuning limits for deterministic wave and PR-slice planning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WaveConfig {
    /// Maximum tasks per stacked PR slice (clamped to at least 1).
    pub max_slice_tasks: usize,
    /// Maximum distinct normalized files per stacked PR slice (clamped to at least 1).
    pub max_slice_files: usize,
    /// Advisory warning threshold for a single task's file count.
    pub max_task_files_warning: usize,
}

impl Default for WaveConfig {
    fn default() -> Self {
        Self {
            max_slice_tasks: DEFAULT_MAX_SLICE_TASKS,
            max_slice_files: DEFAULT_MAX_SLICE_FILES,
            max_task_files_warning: DEFAULT_MAX_TASK_FILES_WARNING,
        }
    }
}

/// Coarse repository layer inferred deterministically from declared target files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TaskLayer {
    /// Rust workspace crates (`crates/`, `Cargo.toml`, `Cargo.lock`).
    Rust,
    /// Web UI or API contract (`apps/web/`, `contracts/`).
    Web,
    /// Documentation, scripts, or CI workflows (`docs/`, `scripts/`, `.github/`, `README.md`, `tests/`).
    DocsCi,
    /// Touches multiple layers (for example, Rust protocol + web contract/types).
    Mixed,
    /// No declared target files or unrecognized paths.
    Unknown,
}

impl std::fmt::Display for TaskLayer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Rust => "rust",
            Self::Web => "web",
            Self::DocsCi => "docs-ci",
            Self::Mixed => "mixed",
            Self::Unknown => "unknown",
        })
    }
}

/// Minimal task projection required by [`compute_waves`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WaveInputTask {
    /// Task identifier.
    pub task_id: TaskId,
    /// Human-readable task title.
    pub title: String,
    /// Current lifecycle status.
    pub status: TaskStatus,
    /// Prerequisite task IDs.
    pub depends_on: Vec<TaskId>,
    /// Declared target files for conflict detection and layer grouping.
    pub target_files: Vec<String>,
    /// Normalized cross-PRD conflict-group identifiers.
    #[serde(default)]
    pub conflict_groups: Vec<String>,
}

/// Summary of one task scheduled in an [`ExecutionWave`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WaveTaskSummary {
    /// Task identifier.
    pub task_id: TaskId,
    /// Human-readable task title.
    pub title: String,
    /// Current lifecycle status.
    pub status: TaskStatus,
    /// Inferred layer from `target_files`.
    pub layer: TaskLayer,
    /// Declared target files.
    pub target_files: Vec<String>,
    /// Open (non-terminal) prerequisite task IDs remaining for this task.
    pub open_depends_on: Vec<TaskId>,
}

/// One conflict-free parallel execution wave.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionWave {
    /// 1-based wave index.
    pub wave: usize,
    /// Tasks that can execute in parallel with zero declared file overlap.
    pub tasks: Vec<WaveTaskSummary>,
}

/// One recommended PR slice (either a single task or a linear stacked chain).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrSlice {
    /// Stable 1-based slice label (`S1`, `S2`, ...).
    pub slice_id: String,
    /// Coarse layer of the slice.
    pub layer: TaskLayer,
    /// Ordered task IDs from base to tip.
    pub tasks: Vec<TaskId>,
    /// Distinct normalized target files covered by the slice.
    pub file_count: usize,
    /// True when the slice stacks 2 or more serial tasks onto one PR.
    pub stacked: bool,
    /// Ready-to-run command to mark the entire slice landed once its PR merges.
    pub land_command: String,
}

/// Advisory warning when a single task appears oversized or spans too many scopes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskSizeWarning {
    /// Task identifier.
    pub task_id: TaskId,
    /// Distinct normalized target file count.
    pub file_count: usize,
    /// Distinct crate/top-level scope count.
    pub scope_count: usize,
    /// Human-readable advisory message.
    pub message: String,
}

/// Complete deterministic wave and PR-slice plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WavePlan {
    /// Number of open (non-terminal) tasks analyzed.
    pub open_task_count: usize,
    /// Conflict-free parallel execution waves in execution order.
    pub waves: Vec<ExecutionWave>,
    /// Recommended stacked PR slices covering all open tasks.
    pub slices: Vec<PrSlice>,
    /// Advisory size/scope warnings for potentially oversized tasks.
    pub size_warnings: Vec<TaskSizeWarning>,
    /// Open tasks that could not be scheduled due to missing or cyclic prerequisites.
    pub unschedulable: Vec<TaskId>,
}

fn norm_path(raw: &str) -> String {
    normalize_conflict_path(raw).unwrap_or_else(|_| raw.trim().replace('\\', "/"))
}

/// Deterministically classify a task's layer from its declared `target_files`.
#[must_use]
pub fn classify_task_layer(target_files: &[String]) -> TaskLayer {
    let mut rust = false;
    let mut web = false;
    let mut docs_ci = false;

    for raw in target_files {
        let p = norm_path(raw);
        let p_ref = p.as_str();
        if p_ref.starts_with("crates/")
            || p_ref == "Cargo.toml"
            || p_ref == "Cargo.lock"
            || p_ref.ends_with(".rs")
        {
            rust = true;
        } else if p_ref.starts_with("apps/web/")
            || p_ref == "apps/web"
            || p_ref.starts_with("contracts/")
            || p_ref.ends_with(".ts")
            || p_ref.ends_with(".tsx")
        {
            web = true;
        } else if p_ref.starts_with("docs/")
            || p_ref.starts_with("scripts/")
            || p_ref.starts_with(".github/")
            || p_ref.starts_with("tests/")
            || p_ref == "README.md"
            || p_ref.ends_with(".md")
        {
            docs_ci = true;
        }
    }

    match (rust, web, docs_ci) {
        (true, false, false) => TaskLayer::Rust,
        (false, true, false) => TaskLayer::Web,
        (false, false, true) => TaskLayer::DocsCi,
        (false, false, false) => TaskLayer::Unknown,
        _ => TaskLayer::Mixed,
    }
}

fn extract_scopes(target_files: &[String]) -> BTreeSet<String> {
    let mut scopes = BTreeSet::new();
    for raw in target_files {
        let p = norm_path(raw);
        let mut parts = p.split('/');
        if let Some(first) = parts.next() {
            if (first == "crates" || first == "apps")
                && let Some(second) = parts.next()
            {
                scopes.insert(format!("{first}/{second}"));
            } else if !first.is_empty() {
                scopes.insert(first.to_owned());
            }
        }
    }
    scopes
}

fn normalized_file_set(target_files: &[String]) -> BTreeSet<String> {
    target_files
        .iter()
        .map(|f| norm_path(f))
        .filter(|f| !f.is_empty())
        .collect()
}

fn tasks_overlap(a: &[String], b: &[String]) -> bool {
    for left in a {
        let l = norm_path(left);
        for right in b {
            let r = norm_path(right);
            if claim_paths_overlap(&l, &r) {
                return true;
            }
        }
    }
    false
}

fn groups_overlap(reserved: &BTreeSet<String>, candidate: &[String]) -> bool {
    candidate
        .iter()
        .map(|g| g.trim())
        .filter(|g| !g.is_empty())
        .any(|g| reserved.contains(g))
}

fn layers_compatible_for_slice(slice_layer: TaskLayer, next_layer: TaskLayer) -> bool {
    match (slice_layer, next_layer) {
        (a, b) if a == b => true,
        // A mixed/web slice (e.g., protocol + OpenAPI + web UI) may include adjacent Rust server or Web tasks.
        (TaskLayer::Mixed, TaskLayer::Rust | TaskLayer::Web)
        | (TaskLayer::Web, TaskLayer::Mixed) => true,
        // Pure Rust or pure DocsCi stays separated from Web/Mixed so frontend/contract builds stay isolated.
        _ => false,
    }
}

fn combined_layer(current: TaskLayer, added: TaskLayer) -> TaskLayer {
    if current == added {
        current
    } else if current == TaskLayer::Unknown {
        added
    } else if added == TaskLayer::Unknown {
        current
    } else {
        TaskLayer::Mixed
    }
}

fn compute_longest_downstream_depth(
    id: &TaskId,
    dependents: &BTreeMap<TaskId, Vec<TaskId>>,
    memo: &mut BTreeMap<TaskId, usize>,
    visiting: &mut BTreeSet<TaskId>,
) -> usize {
    if let Some(&cached) = memo.get(id) {
        return cached;
    }
    if !visiting.insert(id.clone()) {
        return 0;
    }
    let best_child = dependents
        .get(id)
        .map(|children| {
            children
                .iter()
                .map(|c| compute_longest_downstream_depth(c, dependents, memo, visiting))
                .max()
                .unwrap_or(0)
        })
        .unwrap_or(0);
    visiting.remove(id);
    let depth = 1 + best_child;
    memo.insert(id.clone(), depth);
    depth
}

/// Compute deterministic conflict-free parallel waves, bounded stacked PR slices, and size warnings.
#[must_use]
pub fn compute_waves(tasks: &[WaveInputTask], config: WaveConfig) -> WavePlan {
    let max_slice_tasks = config.max_slice_tasks.max(1);
    let max_slice_files = config.max_slice_files.max(1);

    let mut satisfied: BTreeSet<TaskId> = BTreeSet::new();
    let mut open_map: BTreeMap<TaskId, &WaveInputTask> = BTreeMap::new();

    for task in tasks {
        if task.status.is_terminal() {
            if task.status == TaskStatus::Done {
                satisfied.insert(task.task_id.clone());
            }
        } else {
            open_map.insert(task.task_id.clone(), task);
        }
    }

    let open_task_count = open_map.len();

    // Size warnings for single tasks that risk high token burn / low pass rate.
    let mut size_warnings = Vec::new();
    for task in open_map.values() {
        let files = normalized_file_set(&task.target_files);
        let scopes = extract_scopes(&task.target_files);
        if files.len() > config.max_task_files_warning || scopes.len() >= 3 {
            size_warnings.push(TaskSizeWarning {
                task_id: task.task_id.clone(),
                file_count: files.len(),
                scope_count: scopes.len(),
                message: format!(
                    "Task {} declares {} file(s) across {} scope(s); consider splitting before claiming.",
                    task.task_id,
                    files.len(),
                    scopes.len()
                ),
            });
        }
    }

    // Build open dependency / reverse-dependency maps.
    let mut open_deps: BTreeMap<TaskId, BTreeSet<TaskId>> = BTreeMap::new();
    let mut dependents: BTreeMap<TaskId, Vec<TaskId>> = BTreeMap::new();
    for (id, task) in &open_map {
        let mut deps = BTreeSet::new();
        for dep in &task.depends_on {
            if !satisfied.contains(dep) {
                deps.insert(dep.clone());
                if open_map.contains_key(dep) {
                    dependents.entry(dep.clone()).or_default().push(id.clone());
                }
            }
        }
        open_deps.insert(id.clone(), deps);
    }
    for children in dependents.values_mut() {
        children.sort();
    }

    // 1. Compute conflict-free parallel execution waves.
    let mut scheduled: BTreeSet<TaskId> = satisfied.clone();
    let mut remaining: BTreeSet<TaskId> = open_map.keys().cloned().collect();
    let mut waves = Vec::new();
    let mut wave_num = 0usize;

    while !remaining.is_empty() {
        let mut ready: Vec<TaskId> = remaining
            .iter()
            .filter(|id| {
                open_deps
                    .get(*id)
                    .is_none_or(|deps| deps.iter().all(|d| scheduled.contains(d)))
            })
            .cloned()
            .collect();

        if ready.is_empty() {
            break;
        }
        ready.sort();

        // Greedily pick a conflict-free parallel set for this wave.
        let mut wave_tasks = Vec::new();
        let mut wave_files: Vec<String> = Vec::new();
        let mut wave_groups: BTreeSet<String> = BTreeSet::new();
        for id in ready {
            if let Some(task) = open_map.get(&id)
                && !tasks_overlap(&wave_files, &task.target_files)
                && !groups_overlap(&wave_groups, &task.conflict_groups)
            {
                wave_files.extend(task.target_files.iter().cloned());
                for g in &task.conflict_groups {
                    let trimmed = g.trim();
                    if !trimmed.is_empty() {
                        wave_groups.insert(trimmed.to_owned());
                    }
                }
                wave_tasks.push(WaveTaskSummary {
                    task_id: task.task_id.clone(),
                    title: task.title.clone(),
                    status: task.status,
                    layer: classify_task_layer(&task.target_files),
                    target_files: task.target_files.clone(),
                    open_depends_on: open_deps
                        .get(&id)
                        .map(|s| s.iter().cloned().collect())
                        .unwrap_or_default(),
                });
                remaining.remove(&id);
            }
        }

        if wave_tasks.is_empty() {
            break;
        }
        for summary in &wave_tasks {
            scheduled.insert(summary.task_id.clone());
        }
        wave_num += 1;
        waves.push(ExecutionWave {
            wave: wave_num,
            tasks: wave_tasks,
        });
    }

    let unschedulable: Vec<TaskId> = remaining.into_iter().collect();

    // 2. Compute recommended stacked PR slices along linear single-prereq continuations.
    let mut depth_memo = BTreeMap::new();
    let mut visiting = BTreeSet::new();
    for id in open_map.keys() {
        let _ = compute_longest_downstream_depth(id, &dependents, &mut depth_memo, &mut visiting);
    }

    // Visit tasks in wave order (falling back to sorted order for any unschedulable).
    let mut ordered_open: Vec<TaskId> = waves
        .iter()
        .flat_map(|w| w.tasks.iter().map(|t| t.task_id.clone()))
        .collect();
    for id in &unschedulable {
        ordered_open.push(id.clone());
    }

    let mut assigned: BTreeSet<TaskId> = BTreeSet::new();
    let mut slices = Vec::new();

    for start_id in ordered_open {
        if assigned.contains(&start_id) {
            continue;
        }
        let Some(start_task) = open_map.get(&start_id) else {
            continue;
        };

        let mut chain = vec![start_id.clone()];
        let mut slice_layer = classify_task_layer(&start_task.target_files);
        let mut slice_files = normalized_file_set(&start_task.target_files);
        assigned.insert(start_id.clone());

        let mut cursor = start_id;
        while chain.len() < max_slice_tasks {
            let Some(children) = dependents.get(&cursor) else {
                break;
            };
            // Eligible follower: unassigned, depends ONLY on `cursor` among open tasks
            // (matching `DependencyStartPlan::FromUnlandedPrerequisite`), layer-compatible,
            // and within `max_slice_files`.
            let mut candidates: Vec<(usize, TaskId)> = Vec::new();
            for child_id in children {
                if assigned.contains(child_id) {
                    continue;
                }
                let Some(child_deps) = open_deps.get(child_id) else {
                    continue;
                };
                if child_deps.len() != 1 || !child_deps.contains(&cursor) {
                    continue;
                }
                let Some(child_task) = open_map.get(child_id) else {
                    continue;
                };
                let child_layer = classify_task_layer(&child_task.target_files);
                if !layers_compatible_for_slice(slice_layer, child_layer) {
                    continue;
                }
                let mut union_files = slice_files.clone();
                union_files.extend(normalized_file_set(&child_task.target_files));
                if union_files.len() > max_slice_files {
                    continue;
                }
                let depth = depth_memo.get(child_id).copied().unwrap_or(1);
                candidates.push((depth, child_id.clone()));
            }

            // Prefer the deepest downstream chain (tie-break deterministically by TaskId).
            candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
            let Some((_, next_id)) = candidates.into_iter().next() else {
                break;
            };
            if let Some(next_task) = open_map.get(&next_id) {
                slice_layer =
                    combined_layer(slice_layer, classify_task_layer(&next_task.target_files));
                slice_files.extend(normalized_file_set(&next_task.target_files));
                assigned.insert(next_id.clone());
                chain.push(next_id.clone());
                cursor = next_id;
            } else {
                break;
            }
        }

        let slice_idx = slices.len() + 1;
        let ids_joined = chain
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" ");
        let stacked = chain.len() > 1;
        slices.push(PrSlice {
            slice_id: format!("S{slice_idx}"),
            layer: slice_layer,
            file_count: slice_files.len(),
            stacked,
            land_command: format!("anvil-rs apply --landed --commit <COMMIT> {ids_joined}"),
            tasks: chain,
        });
    }

    WavePlan {
        open_task_count,
        waves,
        slices,
        size_warnings,
        unschedulable,
    }
}
