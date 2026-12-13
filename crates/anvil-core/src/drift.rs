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
    let mut discrepancies = Vec::new();

    let task_map: BTreeMap<&TaskId, &DriftTaskRef> =
        inputs.tasks.iter().map(|t| (&t.id, t)).collect();

    let mut active_branches: BTreeSet<&str> = BTreeSet::new();
    let mut active_worktrees: BTreeSet<&str> = BTreeSet::new();
    let mut active_claim_tasks: BTreeSet<&TaskId> = BTreeSet::new();

    for claim in &inputs.claims {
        if claim.status == ClaimStatus::Active {
            active_claim_tasks.insert(&claim.task_id);
            if let Some(ref br) = claim.branch {
                active_branches.insert(br.as_str());
            }
            if let Some(ref wt) = claim.worktree_path {
                active_worktrees.insert(wt.as_str());
            }
            if claim.lease_expires_at <= inputs.as_of {
                discrepancies.push(DriftDiscrepancy {
                    kind: DriftKind::StaleClaim,
                    severity: DriftSeverity::Warning,
                    target_id: claim.claim_id.as_str().to_owned(),
                    target_kind: DriftTargetKind::Claim,
                    description: format!(
                        "Active claim '{}' on task '{}' expired at {}.",
                        claim.claim_id, claim.task_id, claim.lease_expires_at
                    ),
                    suggested_fix: format!("anvil-rs release {}", claim.claim_id),
                });
            }
        }
    }

    let unique_branches: BTreeSet<&str> =
        inputs.agent_branches.iter().map(String::as_str).collect();
    for branch in unique_branches {
        if !active_branches.contains(branch) {
            discrepancies.push(DriftDiscrepancy {
                kind: DriftKind::OrphanBranch,
                severity: DriftSeverity::Info,
                target_id: branch.to_owned(),
                target_kind: DriftTargetKind::Branch,
                description: format!(
                    "Local agent branch '{branch}' has no matching active claim in state."
                ),
                suggested_fix: format!("git branch -d {branch}"),
            });
        }
    }

    let unique_worktrees: BTreeSet<&str> =
        inputs.git_worktrees.iter().map(String::as_str).collect();
    for wt in unique_worktrees {
        if !active_worktrees.contains(wt) {
            discrepancies.push(DriftDiscrepancy {
                kind: DriftKind::OrphanWorktree,
                severity: DriftSeverity::Warning,
                target_id: wt.to_owned(),
                target_kind: DriftTargetKind::Worktree,
                description: format!("Git worktree '{wt}' has no matching active claim in state."),
                suggested_fix: format!("git worktree remove {wt}"),
            });
        }
    }

    let unique_packets: BTreeSet<&TaskId> = inputs.packet_task_ids.iter().collect();
    for packet_tid in unique_packets {
        let orphan = match task_map.get(packet_tid) {
            None => true,
            Some(task) => {
                matches!(
                    task.status,
                    TaskStatus::Done | TaskStatus::Closed | TaskStatus::Accepted
                ) && !active_claim_tasks.contains(packet_tid)
            }
        };
        if orphan {
            discrepancies.push(DriftDiscrepancy {
                kind: DriftKind::OrphanPacket,
                severity: DriftSeverity::Info,
                target_id: packet_tid.as_str().to_owned(),
                target_kind: DriftTargetKind::Packet,
                description: format!(
                    "Rendered packet for '{packet_tid}' belongs to a missing or terminal task."
                ),
                suggested_fix: format!("Review and remove the stale packet for {packet_tid} in the workspace packets directory."),
            });
        }
    }

    for task in &inputs.tasks {
        let should_exist = matches!(
            task.status,
            TaskStatus::Claimed
                | TaskStatus::InProgress
                | TaskStatus::NeedsReview
                | TaskStatus::Accepted
                | TaskStatus::Done
        );
        if !should_exist {
            continue;
        }
        let unique_files: BTreeSet<&str> = task.likely_files.iter().map(String::as_str).collect();
        for raw_file in unique_files {
            let file = raw_file
                .trim()
                .trim_start_matches("./")
                .trim_end_matches('/');
            if file.is_empty() {
                continue;
            }
            let dir_prefix = format!("{file}/");
            let present = inputs.existing_files.contains(file)
                || inputs
                    .existing_files
                    .iter()
                    .any(|f| f.starts_with(&dir_prefix));
            if !present {
                let safe_file = sanitize_drift_text(file);
                discrepancies.push(DriftDiscrepancy {
                    kind: DriftKind::MissingExpectedFile,
                    severity: DriftSeverity::Warning,
                    target_id: format!("{}:{file}", task.id),
                    target_kind: DriftTargetKind::Task,
                    description: format!(
                        "Task '{}' declares likely file '{safe_file}' which is missing from disk.",
                        task.id
                    ),
                    suggested_fix: format!(
                        "Restore '{safe_file}' or update PRD likely_files for {}",
                        task.id
                    ),
                });
            }
        }
    }

    discrepancies.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then_with(|| a.target_id.cmp(&b.target_id))
    });

    let mut by_kind: BTreeMap<DriftKind, usize> = BTreeMap::new();
    let mut by_severity: BTreeMap<DriftSeverity, usize> = BTreeMap::new();
    for item in &discrepancies {
        *by_kind.entry(item.kind).or_insert(0) += 1;
        *by_severity.entry(item.severity).or_insert(0) += 1;
    }

    let summary = DriftSummary {
        total: discrepancies.len(),
        by_kind,
        by_severity,
    };

    DriftReport {
        discrepancies,
        summary,
        read_only: true,
    }
}

fn sanitize_drift_text(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control()
                || matches!(
                    c,
                    '\u{061C}'
                        | '\u{200E}'..='\u{200F}'
                        | '\u{2028}'..='\u{202E}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{FEFF}'
                )
            {
                ' '
            } else {
                c
            }
        })
        .collect()
}
