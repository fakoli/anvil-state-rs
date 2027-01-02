//! Read-only local drift diagnostics across task intent, state and filesystem observations.

use crate::ids::{ClaimId, TaskId};
use crate::models::{ClaimStatus, TaskStatus};
use crate::time::Timestamp;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// All five canonical local three-source drift categories (intent / state / filesystem+git).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftKind {
    /// Local agent git branch exists with no active matching claim in state.
    OrphanBranch,
    /// Rendered work packet file exists for a non-existent or terminal task.
    OrphanPacket,
    /// Isolated git worktree exists with no active claim referencing it.
    OrphanWorktree,
    /// Active claim's lease has expired as of `as_of`.
    StaleClaim,
    /// Plan-declared `likely_files` entry for an active/completed task is missing from disk.
    MissingExpectedFile,
}

/// Advisory severity for a drift item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftSeverity {
    /// Informational finding.
    Info,
    /// Actionable warning.
    Warning,
    /// High-priority discrepancy.
    Error,
}

/// Entity kind referenced by a [`DriftDiscrepancy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DriftTargetKind {
    /// Task entity.
    Task,
    /// Claim entity.
    Claim,
    /// Local git branch.
    Branch,
    /// Rendered packet file.
    Packet,
    /// Git worktree path.
    Worktree,
}

/// One deterministic discrepancy detected across intent, state, and filesystem/git.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriftDiscrepancy {
    /// Canonical drift kind.
    pub kind: DriftKind,
    /// Advisory severity.
    pub severity: DriftSeverity,
    /// Target identifier (task ID, claim ID, branch name, path, etc.).
    pub target_id: String,
    /// Target entity kind.
    pub target_kind: DriftTargetKind,
    /// Human-readable explanation of the divergence.
    pub description: String,
    /// Actionable remediation hint (read-only; drift never mutates).
    pub suggested_fix: String,
}

/// Task intent/state snapshot supplied to [`diagnose_local_drift`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriftTaskRef {
    /// Task ID.
    pub id: TaskId,
    /// Persisted task status.
    pub status: TaskStatus,
    /// Plan-declared likely files (intent).
    pub likely_files: Vec<String>,
}

/// Claim state snapshot supplied to [`diagnose_local_drift`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriftClaimRef {
    /// Claim ID.
    pub claim_id: ClaimId,
    /// Claimed task ID.
    pub task_id: TaskId,
    /// Persisted claim status.
    pub status: ClaimStatus,
    /// Lease expiry timestamp.
    pub lease_expires_at: Timestamp,
    /// Associated git branch if any.
    pub branch: Option<String>,
    /// Associated git worktree path if any.
    pub worktree_path: Option<String>,
}

/// Pure three-source snapshot consumed by [`diagnose_local_drift`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriftInputs {
    /// Observation timestamp for stale-lease detection.
    pub as_of: Timestamp,
    /// Tasks from state + plan intent.
    pub tasks: Vec<DriftTaskRef>,
    /// Persisted claims from state.
    pub claims: Vec<DriftClaimRef>,
    /// Local `agent/` git branches observed on disk.
    pub agent_branches: Vec<String>,
    /// Local isolated git worktree paths observed on disk.
    pub git_worktrees: Vec<String>,
    /// Rendered packet task IDs observed in the workspace packets directory.
    pub packet_task_ids: Vec<TaskId>,
    /// Normalized relative files observed on disk in the repository checkout.
    pub existing_files: BTreeSet<String>,
}

/// Summary counts for a read-only [`DriftReport`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriftSummary {
    /// Total discrepancies detected.
    pub total: usize,
    /// Counts keyed by canonical `DriftKind`.
    pub by_kind: BTreeMap<DriftKind, usize>,
    /// Counts keyed by `DriftSeverity`.
    pub by_severity: BTreeMap<DriftSeverity, usize>,
}

/// Complete read-only three-source local drift report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriftReport {
    /// Deterministically sorted discrepancies (`(kind, target_id)`).
    pub discrepancies: Vec<DriftDiscrepancy>,
    /// Aggregated counts.
    pub summary: DriftSummary,
    /// Always `true` — drift reporting never mutates state, git, or disk.
    pub read_only: bool,
}

/// Produce a deterministic, read-only three-source drift report across intent, state, and filesystem/git.
#[must_use]
pub fn diagnose_local_drift(inputs: &DriftInputs) -> DriftReport {
    use DriftKind::*;
    use DriftSeverity::*;
    use DriftTargetKind::*;
    use TaskStatus::*;
    let mut summary = DriftSummary::default();
    let mut discrepancies = vec![];
    let mut report = |kind, severity, target_id, target_kind, description, suggested_fix| {
        summary.total += 1;
        *summary.by_kind.entry(kind).or_default() += 1;
        *summary.by_severity.entry(severity).or_default() += 1;
        discrepancies.push(DriftDiscrepancy {
            kind,
            severity,
            target_id,
            target_kind,
            description,
            suggested_fix,
        });
    };
    let mut branches: BTreeSet<_> = inputs.agent_branches.iter().collect();
    let mut trees: BTreeSet<_> = inputs.git_worktrees.iter().collect();
    let mut held = BTreeSet::new();
    for current in inputs
        .claims
        .iter()
        .filter(|c| c.status == ClaimStatus::Active)
    {
        held.insert(&current.task_id);
        if let Some(branch) = &current.branch {
            branches.remove(branch);
        }
        if let Some(tree) = &current.worktree_path {
            trees.remove(tree);
        }
        if current.lease_expires_at <= inputs.as_of {
            let id = &current.claim_id;
            report(
                StaleClaim,
                Warning,
                id.to_string(),
                Claim,
                format!(
                    "Active claim '{id}' on task '{}' expired at {}.",
                    current.task_id, current.lease_expires_at
                ),
                format!("anvil-rs release {id}"),
            );
        }
    }
    for (unused, kind, severity, target, label, command) in [
        (
            branches,
            OrphanBranch,
            Info,
            Branch,
            "Local agent branch",
            "git branch -d",
        ),
        (
            trees,
            OrphanWorktree,
            Warning,
            Worktree,
            "Git worktree",
            "git worktree remove",
        ),
    ] {
        for name in unused {
            report(
                kind,
                severity,
                name.clone(),
                target,
                format!("{label} '{name}' has no matching active claim in state."),
                format!("{command} {name}"),
            );
        }
    }
    let known: BTreeMap<_, _> = inputs
        .tasks
        .iter()
        .map(|task| (&task.id, &task.status))
        .collect();
    for id in inputs.packet_task_ids.iter().collect::<BTreeSet<_>>() {
        if known
            .get(id)
            .is_none_or(|status| matches!(status, Done | Accepted | Closed) && !held.contains(id))
        {
            report(
                OrphanPacket,
                Info,
                id.to_string(),
                Packet,
                format!("Rendered packet for '{id}' belongs to a missing or terminal task."),
                format!(
                    "Review and remove the stale packet for {id} in the workspace packets directory."
                ),
            );
        }
    }
    for task in &inputs.tasks {
        if !matches!(
            task.status,
            Claimed | InProgress | NeedsReview | Accepted | Done
        ) {
            continue;
        }
        for file in task.likely_files.iter().collect::<BTreeSet<_>>() {
            let name = file.trim().trim_start_matches("./").trim_end_matches('/');
            if name.is_empty() || inputs.existing_files.contains(name) {
                continue;
            }
            let folder = format!("{name}/");
            if inputs
                .existing_files
                .range(folder.clone()..)
                .next()
                .is_some_and(|entry| entry.starts_with(&folder))
            {
                continue;
            }
            let safe = name.replace(
                |ch: char| {
                    ch.is_control()
                        || crate::is_bidi_control(ch)
                        || matches!(ch, '\u{2028}' | '\u{2029}' | '\u{feff}')
                },
                " ",
            );
            let id = &task.id;
            report(
                MissingExpectedFile,
                Warning,
                format!("{id}:{name}"),
                Task,
                format!("Task '{id}' declares likely file '{safe}' which is missing from disk."),
                format!("Restore '{safe}' or update PRD likely_files for {id}"),
            );
        }
    }
    discrepancies.sort_by(|a, b| (a.kind, &a.target_id).cmp(&(b.kind, &b.target_id)));
    DriftReport {
        discrepancies,
        summary,
        read_only: true,
    }
}
