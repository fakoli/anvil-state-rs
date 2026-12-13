//! Atomic dependency graph edits and cycle detection.

use crate::ids::TaskId;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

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
