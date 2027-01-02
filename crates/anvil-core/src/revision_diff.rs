//! Pure, deterministic task-level diff between two parsed PRD revisions (`R005`, `T003`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::ids::TaskId;
use crate::models::TaskStatus;
use crate::prd_parser::{ParsedPrd, ParsedTask};

/// Single field-level change within an existing task (`T003`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskFieldChange {
    /// Logical field name (`title`, `description`, `acceptance_criteria`, `verification`, `dependencies`, `likely_files`, `priority`).
    pub field: String,
    /// Previous text representation.
    pub old: String,
    /// Updated text representation.
    pub new: String,
}

/// Task added in the newer PRD revision (`T003`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddedTaskDiff {
    /// Task identifier (bare ID as declared in the PRD).
    pub task_id: TaskId,
    /// New task title.
    pub title: String,
    /// New acceptance criteria.
    pub acceptance_criteria: Vec<String>,
}

/// Task removed in the newer PRD revision (`T003`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemovedTaskDiff {
    /// Task identifier (bare ID as declared in the PRD).
    pub task_id: TaskId,
    /// Previous task title.
    pub title: String,
    /// Current lifecycle status of the task in the store, if already planned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<TaskStatus>,
}

/// Task whose specification changed in the newer PRD revision (`T003`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangedTaskDiff {
    /// Task identifier (bare ID as declared in the PRD).
    pub task_id: TaskId,
    /// Updated task title.
    pub title: String,
    /// Current lifecycle status of the task in the store, if already planned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<TaskStatus>,
    /// Ordered list of field-level differences with old and new text.
    pub changes: Vec<TaskFieldChange>,
}

/// Structured preview of how approving a new PRD revision affects tasks (`R005`, `T003`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrdRevisionDiff {
    /// Tasks newly added (including reused IDs whose title AND criteria both changed).
    pub added: Vec<AddedTaskDiff>,
    /// Existing tasks whose specification changed without replacing both title and criteria.
    pub changed: Vec<ChangedTaskDiff>,
    /// Tasks removed (including old entries of reused IDs whose title AND criteria both changed).
    pub removed: Vec<RemovedTaskDiff>,
}

impl PrdRevisionDiff {
    /// Returns `true` when no tasks were added, changed, or removed (e.g. prose-only edits).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.changed.is_empty() && self.removed.is_empty()
    }

    /// Render a concise human-readable summary of the revision effect (`R005`).
    #[must_use]
    pub fn format_summary(&self) -> String {
        if self.is_empty() {
            return "Revision effect: no task changes.".to_owned();
        }
        let mut lines = Vec::new();
        lines.push(format!(
            "Revision effect: +{} added, ~{} changed, -{} removed",
            self.added.len(),
            self.changed.len(),
            self.removed.len()
        ));
        for item in &self.added {
            lines.push(format!("  + {}: {}", item.task_id, item.title));
        }
        for item in &self.changed {
            let state = item
                .status
                .map_or_else(|| "unplanned".to_owned(), |s| s.to_string());
            lines.push(format!("  ~ {} [{}]: {}", item.task_id, state, item.title));
            for change in &item.changes {
                lines.push(format!(
                    "      {}: {:?} -> {:?}",
                    change.field, change.old, change.new
                ));
            }
        }
        for item in &self.removed {
            let state = item
                .status
                .map_or_else(|| "unplanned".to_owned(), |s| s.to_string());
            lines.push(format!("  - {} [{}]: {}", item.task_id, state, item.title));
        }
        lines.join("\n")
    }
}

fn format_list(items: &[String]) -> String {
    items.join("; ")
}

fn format_deps(deps: &[TaskId]) -> String {
    deps.iter()
        .map(TaskId::as_str)
        .collect::<Vec<_>>()
        .join(", ")
}

fn task_field_changes(before: &ParsedTask, after: &ParsedTask) -> Vec<TaskFieldChange> {
    let mut entries = Vec::new();
    macro_rules! field {
        ($key:ident,$label:literal,$render:expr) => {
            if before.$key != after.$key {
                entries.push(TaskFieldChange {
                    field: $label.into(),
                    old: $render(&before.$key),
                    new: $render(&after.$key),
                });
            }
        };
    }
    field!(title, "title", String::clone);
    field!(description, "description", String::clone);
    field!(acceptance_criteria, "acceptance_criteria", format_list);
    field!(verification_commands, "verification", format_list);
    field!(dependencies, "dependencies", format_deps);
    field!(likely_files, "likely_files", format_list);
    field!(priority, "priority", ToString::to_string);
    entries
}

/// Compare two parsed PRD revisions task-by-task and annotate each affected task
/// with its current store status (`R005`, `T003`).
///
/// - When a task ID is reused with BOTH a different title AND different acceptance
///   criteria, it is reported as both a removal (of the old task) and an addition
///   (of the new task).
/// - When only non-task prose (such as an introduction or summary) changes, the
///   returned diff is empty (`diff.is_empty() == true`).
#[must_use]
pub fn diff_prd_revisions(
    old: &ParsedPrd,
    new: &ParsedPrd,
    statuses: &BTreeMap<TaskId, TaskStatus>,
) -> PrdRevisionDiff {
    let mut by_id = BTreeMap::new();
    for task in &old.tasks {
        by_id.insert(task.id.bare_part(), task);
    }
    // Preserve the first qualified match in ID order when no exact ID exists.
    let mut fallback = BTreeMap::new();
    for (id, status) in statuses {
        fallback.entry(id.bare_part()).or_insert(*status);
    }
    let status_of = |id: &TaskId| {
        statuses
            .get(id)
            .or_else(|| fallback.get(id.bare_part()))
            .copied()
    };
    let removed = |task: &ParsedTask, status| RemovedTaskDiff {
        task_id: task.id.clone(),
        title: task.title.clone(),
        status,
    };
    let mut seen = BTreeSet::new();
    let mut result = PrdRevisionDiff::default();
    for task in &new.tasks {
        let bare = task.id.bare_part();
        seen.insert(bare);
        if let Some(&prior) = by_id.get(bare) {
            let status = status_of(&task.id);
            if task.title == prior.title || task.acceptance_criteria == prior.acceptance_criteria {
                let changes = task_field_changes(prior, task);
                if !changes.is_empty() {
                    result.changed.push(ChangedTaskDiff {
                        task_id: task.id.clone(),
                        title: task.title.clone(),
                        status,
                        changes,
                    });
                }
                continue;
            }
            result.removed.push(removed(prior, status));
        }
        result.added.push(AddedTaskDiff {
            task_id: task.id.clone(),
            title: task.title.clone(),
            acceptance_criteria: task.acceptance_criteria.clone(),
        });
    }
    result.removed.extend(
        old.tasks
            .iter()
            .filter(|task| !seen.contains(task.id.bare_part()))
            .map(|task| removed(task, status_of(&task.id))),
    );
    result
}
