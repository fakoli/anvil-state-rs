//! Pure, deterministic task-level diff between two parsed PRD revisions (`R005`, `T003`).

use std::collections::BTreeMap;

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

fn lookup_status(statuses: &BTreeMap<TaskId, TaskStatus>, bare_id: &TaskId) -> Option<TaskStatus> {
    if let Some(&status) = statuses.get(bare_id) {
        return Some(status);
    }
    let bare = bare_id.bare_part();
    statuses
        .iter()
        .find(|(id, _)| id.bare_part() == bare)
        .map(|(_, &status)| status)
}

fn format_list(items: &[String]) -> String {
    items.join("; ")
}

fn format_deps(deps: &[TaskId]) -> String {
    deps.iter()
        .map(|d| d.bare_part())
        .collect::<Vec<_>>()
        .join(", ")
}

fn task_field_changes(old: &ParsedTask, new: &ParsedTask) -> Vec<TaskFieldChange> {
    let mut changes = Vec::new();
    if old.title != new.title {
        changes.push(TaskFieldChange {
            field: "title".to_owned(),
            old: old.title.clone(),
            new: new.title.clone(),
        });
    }
    if old.description != new.description {
        changes.push(TaskFieldChange {
            field: "description".to_owned(),
            old: old.description.clone(),
            new: new.description.clone(),
        });
    }
    if old.acceptance_criteria != new.acceptance_criteria {
        changes.push(TaskFieldChange {
            field: "acceptance_criteria".to_owned(),
            old: format_list(&old.acceptance_criteria),
            new: format_list(&new.acceptance_criteria),
        });
    }
    if old.verification_commands != new.verification_commands {
        changes.push(TaskFieldChange {
            field: "verification".to_owned(),
            old: format_list(&old.verification_commands),
            new: format_list(&new.verification_commands),
        });
    }
    let old_deps: Vec<&str> = old.dependencies.iter().map(|d| d.bare_part()).collect();
    let new_deps: Vec<&str> = new.dependencies.iter().map(|d| d.bare_part()).collect();
    if old_deps != new_deps {
        changes.push(TaskFieldChange {
            field: "dependencies".to_owned(),
            old: format_deps(&old.dependencies),
            new: format_deps(&new.dependencies),
        });
    }
    if old.likely_files != new.likely_files {
        changes.push(TaskFieldChange {
            field: "likely_files".to_owned(),
            old: format_list(&old.likely_files),
            new: format_list(&new.likely_files),
        });
    }
    if old.priority != new.priority {
        changes.push(TaskFieldChange {
            field: "priority".to_owned(),
            old: old.priority.to_string(),
            new: new.priority.to_string(),
        });
    }
    changes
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
    let old_by_bare: BTreeMap<&str, &ParsedTask> = old
        .tasks
        .iter()
        .map(|task| (task.id.bare_part(), task))
        .collect();
    let new_by_bare: BTreeMap<&str, &ParsedTask> = new
        .tasks
        .iter()
        .map(|task| (task.id.bare_part(), task))
        .collect();

    let mut diff = PrdRevisionDiff::default();

    for new_task in &new.tasks {
        let bare = new_task.id.bare_part();
        match old_by_bare.get(bare) {
            None => {
                diff.added.push(AddedTaskDiff {
                    task_id: new_task.id.clone(),
                    title: new_task.title.clone(),
                    acceptance_criteria: new_task.acceptance_criteria.clone(),
                });
            }
            Some(old_task) => {
                let status = lookup_status(statuses, &new_task.id);
                if old_task.title != new_task.title
                    && old_task.acceptance_criteria != new_task.acceptance_criteria
                {
                    // Reused task ID with both a different title and different criteria
                    // represents a removal of the old task and addition of the new task.
                    diff.removed.push(RemovedTaskDiff {
                        task_id: old_task.id.clone(),
                        title: old_task.title.clone(),
                        status,
                    });
                    diff.added.push(AddedTaskDiff {
                        task_id: new_task.id.clone(),
                        title: new_task.title.clone(),
                        acceptance_criteria: new_task.acceptance_criteria.clone(),
                    });
                } else {
                    let changes = task_field_changes(old_task, new_task);
                    if !changes.is_empty() {
                        diff.changed.push(ChangedTaskDiff {
                            task_id: new_task.id.clone(),
                            title: new_task.title.clone(),
                            status,
                            changes,
                        });
                    }
                }
            }
        }
    }

    for old_task in &old.tasks {
        let bare = old_task.id.bare_part();
        if !new_by_bare.contains_key(bare) {
            diff.removed.push(RemovedTaskDiff {
                task_id: old_task.id.clone(),
                title: old_task.title.clone(),
                status: lookup_status(statuses, &old_task.id),
            });
        }
    }

    diff
}
