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
    use DependencyEdit::*;
    use DependencyError::*;
    let mut updated = graph.clone();
    for operation in edits {
        let (task, other, add) = match operation {
            Add {
                task_id,
                depends_on,
            } => (task_id, depends_on, true),
            Remove {
                task_id,
                depends_on,
            } => (task_id, depends_on, false),
        };
        let links = updated.edges.get_mut(task).ok_or_else(|| UnknownTask {
            task_id: task.clone(),
        })?;
        if !graph.edges.contains_key(other) {
            return Err(UnknownTask {
                task_id: other.clone(),
            });
        }
        if !add {
            links.remove(other);
        } else if task == other {
            return Err(SelfDependency {
                task_id: task.clone(),
            });
        } else {
            links.insert(other.clone());
        }
    }
    match detect_cycle(&updated) {
        None => Ok(updated),
        Some(cycle) => Err(CycleDetected { cycle }),
    }
}

/// Deterministically detect a directed dependency cycle using iterative `O(V + E)` 3-color DFS
/// (stack-safe on deep DAGs, zero per-edge heap allocations), returning the witnessing loop
/// `[v, ..., v]` if any.
#[must_use]
pub fn detect_cycle(graph: &DependencyGraph) -> Option<Vec<TaskId>> {
    // An absent node is unvisited, Some(index) is on the DFS stack, and None is complete.
    let mut positions = BTreeMap::<&TaskId, Option<usize>>::new();
    let mut frames = Vec::new();
    for root in graph.edges.keys() {
        let mut next = Some(root);
        while let Some(task) = next {
            match positions.get(task) {
                Some(Some(start)) => {
                    let cycle = frames[*start..].iter().map(|(id, _)| *id).chain([task]);
                    return Some(cycle.cloned().collect());
                }
                Some(None) => {}
                None => {
                    if let Some(edges) = graph.edges.get(task) {
                        positions.insert(task, Some(frames.len()));
                        frames.push((task, edges.iter()));
                    }
                }
            }
            next = loop {
                let Some((id, edges)) = frames.last_mut() else {
                    break None;
                };
                if let Some(child) = edges.next() {
                    break Some(child);
                }
                positions.insert(*id, None);
                frames.pop();
            };
        }
    }
    None
}
