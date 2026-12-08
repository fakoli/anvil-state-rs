//! Truthful bidirectional sync projection engine preserving local SQLite + `events.jsonl`
//! as sole state and proof authority (`F008`, `R024`).
//!
//! Core guarantees:
//! - Never writes to `events.jsonl` or mutates `state.db` tables (`tasks`, `claims`, `proofs`).
//! - Verifies `Store::verify_head_parity()` before every push or pull.
//! - No-op pulls emit **zero** `sync.pull.completed` audit events.
//! - Deferred conflicts and `local_ahead` pulls emit `sync.pull.deferred` while preserving
//!   `local_ahead`, `remote_ahead`, or `conflict` state (never collapsing `local_ahead` -> `in_sync`).
//! - Blocks automatic `push_task` overwrites whenever a mapping is in `conflict` or `remote_ahead`.
//! - Protects local proof authority: remote trackers can never forge `accepted`/`done` or
//!   downgrade/reopen immutable local `accepted`/`done`/`closed` tasks.

use std::path::PathBuf;

use anvil_core::{ActorId, TaskId, TaskStatus, Timestamp, redact_text};
use anvil_store::{Store, TaskView};
use serde::{Deserialize, Serialize};

use crate::error::SyncError;
use crate::mapping_store::SyncMappingStore;
use crate::provider::{
    ConflictResolutionStrategy, ExternalTask, SyncAuditAction, SyncAuditEntry, SyncMapping,
    SyncProvider, SyncState, compute_local_task_digest, compute_remote_task_digest,
    redact_observed_body, redact_provider_metadata, sanitize_sync_text, validate_provider_id,
};

/// Result of [`SyncEngine::push_task`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum PushOutcome {
    /// Created a new external record and persisted its initial [`SyncMapping`].
    Created {
        /// Newly persisted mapping.
        mapping: SyncMapping,
        /// Truthful audit entries recorded during this operation.
        emitted: Vec<SyncAuditEntry>,
    },
    /// Updated an existing external record with authoritative local task state.
    Updated {
        /// Updated mapping in `in_sync` state.
        mapping: SyncMapping,
        /// Truthful audit entries recorded during this operation.
        emitted: Vec<SyncAuditEntry>,
    },
    /// Local state had not changed since `last_synced_at`; zero external call and zero
    /// `sync.push.completed` emitted.
    NoOp {
        /// Unchanged mapping.
        mapping: SyncMapping,
        /// Always empty on pure no-op pushes.
        emitted: Vec<SyncAuditEntry>,
    },
}

impl PushOutcome {
    /// Borrow the resulting [`SyncMapping`].
    #[must_use]
    pub const fn mapping(&self) -> &SyncMapping {
        match self {
            Self::Created { mapping, .. }
            | Self::Updated { mapping, .. }
            | Self::NoOp { mapping, .. } => mapping,
        }
    }

    /// Borrow audit entries emitted by this push.
    #[must_use]
    pub fn emitted(&self) -> &[SyncAuditEntry] {
        match self {
            Self::Created { emitted, .. }
            | Self::Updated { emitted, .. }
            | Self::NoOp { emitted, .. } => emitted,
        }
    }
}

/// Result of [`SyncEngine::pull_task`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case", deny_unknown_fields)]
pub enum PullOutcome {
    /// Neither side moved while `in_sync` (or already tombstoned `external_deleted`); zero
    /// `sync.pull.completed` events emitted.
    NoOp {
        /// Preserved mapping.
        mapping: SyncMapping,
        /// Emitted audit entries (never contains `sync.pull.completed`).
        emitted: Vec<SyncAuditEntry>,
    },
    /// Genuine non-diverged remote metadata projection or newly detected `external_deleted`
    /// tombstone recorded; emits `sync.pull.completed`.
    Completed {
        /// Updated mapping.
        mapping: SyncMapping,
        /// Emitted audit entries (contains `sync.pull.completed`).
        emitted: Vec<SyncAuditEntry>,
    },
    /// Divergence, conflict, `local_ahead`, or local-proof-authority violation detected and
    /// deferred cleanly; emits `sync.pull.deferred` and zero `sync.pull.completed`.
    Deferred {
        /// Updated mapping preserving `local_ahead`, `remote_ahead`, or `conflict`.
        mapping: SyncMapping,
        /// Machine-readable deferral reason.
        resolution: String,
        /// `true` when the local proof authority guard rejected an unauthorized remote status.
        authority_protected: bool,
        /// Optional on-disk conflict artifact path written under `<state_dir>/sync/conflicts/`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conflict_artifact_path: Option<PathBuf>,
        /// Emitted audit entries (contains `sync.pull.deferred`, zero `sync.pull.completed`).
        emitted: Vec<SyncAuditEntry>,
    },
}

impl PullOutcome {
    /// Borrow the resulting [`SyncMapping`].
    #[must_use]
    pub const fn mapping(&self) -> &SyncMapping {
        match self {
            Self::NoOp { mapping, .. }
            | Self::Completed { mapping, .. }
            | Self::Deferred { mapping, .. } => mapping,
        }
    }

    /// Borrow audit entries emitted by this pull.
    #[must_use]
    pub fn emitted(&self) -> &[SyncAuditEntry] {
        match self {
            Self::NoOp { emitted, .. }
            | Self::Completed { emitted, .. }
            | Self::Deferred { emitted, .. } => emitted,
        }
    }
}

/// Summary report returned by batch sync helpers (`push_all`, `pull_all`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchSyncReport {
    /// Provider identifier.
    pub provider_id: String,
    /// Number of tasks processed without transport/store error.
    pub processed: usize,
    /// Number of tasks that completed a real push or pull update.
    pub completed: usize,
    /// Number of tasks deferred (conflicts, `local_ahead`, `remote_ahead`, proof guards).
    pub deferred: usize,
    /// Number of pure no-op tasks (zero `completed` events emitted).
    pub no_ops: usize,
    /// Number of tasks blocked or failed (recorded with redacted error reason).
    pub errors: Vec<BatchTaskError>,
}

/// Per-task error entry inside [`BatchSyncReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BatchTaskError {
    /// Task identifier.
    pub task_id: TaskId,
    /// Redacted failure summary.
    pub reason: String,
}

/// Authoritative-local bidirectional projection engine binding a [`Store`] to [`SyncMappingStore`].
#[derive(Debug)]
pub struct SyncEngine<'a> {
    store: &'a Store,
    mappings: SyncMappingStore,
}

impl<'a> SyncEngine<'a> {
    /// Construct a sync engine attached to an initialized [`Store`].
    pub fn new(store: &'a Store) -> Result<Self, SyncError> {
        let mappings = SyncMappingStore::new(store.state_dir())?;
        Ok(Self { store, mappings })
    }

    /// Borrow the underlying sidecar [`SyncMappingStore`].
    #[must_use]
    pub const fn mapping_store(&self) -> &SyncMappingStore {
        &self.mappings
    }

    /// Push one local task to `provider`, creating or updating its external projection.
    ///
    /// Blocks fail-closed with [`SyncError::PushBlocked`] if the mapping is in
    /// [`SyncState::Conflict`] or [`SyncState::RemoteAhead`] unless `force_overwrite` is `true`.
    pub fn push_task(
        &self,
        task_id: &TaskId,
        provider: &dyn SyncProvider,
        force_overwrite: bool,
        actor: &ActorId,
        now: Timestamp,
    ) -> Result<PushOutcome, SyncError> {
        let _ = self.store.verify_head_parity()?;
        let provider_id = provider.provider_id();
        validate_provider_id(provider_id)?;
        let task = self.store.get_task(task_id)?;

        let (existing, revision) = self
            .mappings
            .get_mapping_with_revision(task_id, provider_id)?;
        let current_local_digest = compute_local_task_digest(&task)?;

        if let Some(ref mapping) = existing {
            if mapping.sync_state.blocks_push() && !force_overwrite {
                let reason = format!(
                    "mapping is in '{}' state; resolve divergence before pushing local state",
                    mapping.sync_state
                );
                let _ = self.record_audit(
                    actor,
                    SyncAuditEntry {
                        timestamp: now,
                        action: SyncAuditAction::SyncPushDeferred,
                        provider_id: provider_id.to_owned(),
                        task_id: task_id.clone(),
                        external_id: Some(mapping.external_id.clone()),
                        sync_state: mapping.sync_state,
                        resolution: "push_blocked_by_remote_or_conflict".to_owned(),
                        detail: reason.clone(),
                    },
                )?;
                return Err(SyncError::PushBlocked {
                    task_id: task_id.as_str().to_owned(),
                    provider_id: provider_id.to_owned(),
                    state: mapping.sync_state,
                    reason,
                });
            }

            let local_moved = task.updated_at > mapping.last_synced_at
                || current_local_digest != mapping.local_digest;
            if mapping.sync_state == SyncState::InSync && !local_moved && !force_overwrite {
                return Ok(PushOutcome::NoOp {
                    mapping: mapping.clone(),
                    emitted: Vec::new(),
                });
            }
        }

        let existing_ref = existing
            .as_ref()
            .filter(|m| m.sync_state != SyncState::ExternalDeleted)
            .map(SyncMapping::external_ref);

        let pushed_ref = match provider.push_task(&task, existing_ref.as_ref()) {
            Ok(ext_ref) => {
                ext_ref.validate()?;
                if ext_ref.provider_id != provider_id {
                    return Err(SyncError::ProviderProtocol {
                        provider_id: provider_id.to_owned(),
                        detail: format!(
                            "provider returned mismatched provider_id '{}'",
                            ext_ref.provider_id
                        ),
                    });
                }
                ext_ref
            }
            Err(err) => {
                let _ = self.record_audit(
                    actor,
                    SyncAuditEntry {
                        timestamp: now,
                        action: SyncAuditAction::SyncPushFailed,
                        provider_id: provider_id.to_owned(),
                        task_id: task_id.clone(),
                        external_id: existing.as_ref().map(|m| m.external_id.clone()),
                        sync_state: existing
                            .as_ref()
                            .map_or(SyncState::LocalAhead, |m| m.sync_state),
                        resolution: "provider_error".to_owned(),
                        detail: sanitize_sync_text(&err.to_string(), 256),
                    },
                );
                return Err(err);
            }
        };

        let is_create = existing_ref.is_none();
        let last_synced_at = now.max(task.updated_at);
        let new_mapping = SyncMapping {
            task_id: task_id.clone(),
            provider_id: provider_id.to_owned(),
            external_id: pushed_ref.external_id.clone(),
            external_url: pushed_ref.url.clone(),
            sync_state: SyncState::InSync,
            last_synced_at,
            last_checked_at: Some(now),
            local_digest: current_local_digest,
            remote_digest: None,
            remote_observed_status: Some(task.status),
            remote_observed_title: Some(task.title.clone()),
            remote_observed_body: None,
            conflict_artifact: None,
            provider_metadata: existing
                .as_ref()
                .map(|m| m.provider_metadata.clone())
                .unwrap_or_default(),
        };

        self.mappings
            .upsert_mapping(new_mapping.clone(), Some(revision))?;

        let resolution = if is_create { "created" } else { "updated" };
        let entry = self.record_audit(
            actor,
            SyncAuditEntry {
                timestamp: now,
                action: SyncAuditAction::SyncPushCompleted,
                provider_id: provider_id.to_owned(),
                task_id: task_id.clone(),
                external_id: Some(new_mapping.external_id.clone()),
                sync_state: SyncState::InSync,
                resolution: resolution.to_owned(),
                detail: format!(
                    "pushed local status '{}' to {}#{}",
                    task.status, provider_id, new_mapping.external_id
                ),
            },
        )?;

        if is_create {
            Ok(PushOutcome::Created {
                mapping: new_mapping,
                emitted: vec![entry],
            })
        } else {
            Ok(PushOutcome::Updated {
                mapping: new_mapping,
                emitted: vec![entry],
            })
        }
    }

    /// Pull one mapped task from `provider` with truthful audit events and strict local proof
    /// authority protection.
    ///
    /// Never modifies `events.jsonl` or `state.db`, emits zero `sync.pull.completed` on no-ops,
    /// and emits `sync.pull.deferred` while preserving `local_ahead`, `remote_ahead`, or `conflict`.
    pub fn pull_task(
        &self,
        task_id: &TaskId,
        provider: &dyn SyncProvider,
        strategy: ConflictResolutionStrategy,
        actor: &ActorId,
        now: Timestamp,
    ) -> Result<PullOutcome, SyncError> {
        let _ = self.store.verify_head_parity()?;
        let provider_id = provider.provider_id();
        validate_provider_id(provider_id)?;
        let task = self.store.get_task(task_id)?;

        let (maybe_existing, revision) = self
            .mappings
            .get_mapping_with_revision(task_id, provider_id)?;
        let existing = maybe_existing.ok_or_else(|| SyncError::InvalidInput {
            field: "mapping",
            reason: format!(
                "no sync mapping found for task '{task_id}' on provider '{provider_id}'"
            ),
        })?;

        let current_local_digest = compute_local_task_digest(&task)?;
        let local_moved = task.updated_at > existing.last_synced_at
            || current_local_digest != existing.local_digest;

        let fetched = match provider.fetch_task(&existing.external_ref()) {
            Ok(remote_opt) => remote_opt,
            Err(err) => {
                let _ = self.record_audit(
                    actor,
                    SyncAuditEntry {
                        timestamp: now,
                        action: SyncAuditAction::SyncPullFailed,
                        provider_id: provider_id.to_owned(),
                        task_id: task_id.clone(),
                        external_id: Some(existing.external_id.clone()),
                        sync_state: existing.sync_state,
                        resolution: "provider_error".to_owned(),
                        detail: sanitize_sync_text(&err.to_string(), 256),
                    },
                );
                return Err(err);
            }
        };

        let Some(remote) = fetched else {
            return self.handle_external_deleted(existing, revision, actor, now);
        };

        remote.validate()?;
        let current_remote_digest = compute_remote_task_digest(&remote)?;
        let remote_status = provider.map_external_status(&remote);
        let timestamp_moved = remote.last_modified > existing.last_synced_at;
        let digest_moved = match existing.remote_digest.as_deref() {
            Some(prev) => prev != current_remote_digest,
            None => {
                // Compare against the last pushed/observed remote snapshot (never current local
                // task fields) so local-only transitions immediately after `push_task` are never
                // misclassified as remote movement.
                let title_changed = existing
                    .remote_observed_title
                    .as_deref()
                    .is_some_and(|pushed_title| remote.title != pushed_title);
                let status_changed = existing
                    .remote_observed_status
                    .zip(remote_status)
                    .is_some_and(|(pushed_status, observed)| observed != pushed_status);
                title_changed || status_changed
            }
        };
        let remote_moved =
            timestamp_moved || digest_moved || existing.sync_state == SyncState::ExternalDeleted;

        // Branch 1: Neither local nor remote moved.
        if !local_moved && !remote_moved {
            return self.handle_neither_moved(
                existing,
                revision,
                current_remote_digest,
                actor,
                now,
            );
        }

        // Branch 2: Only local moved — NEVER downgrade existing `Conflict` or `RemoteAhead`
        // (which must keep `blocks_push() == true`); otherwise preserve `LocalAhead`.
        if local_moved && !remote_moved {
            if existing.sync_state == SyncState::Conflict {
                let mut updated = existing;
                updated.last_checked_at = Some(now);
                if updated.remote_digest.is_none() {
                    updated.remote_digest = Some(current_remote_digest);
                }
                self.mappings
                    .upsert_mapping(updated.clone(), Some(revision))?;

                let resolution = "conflict_pending".to_owned();
                let entry = self.record_audit(
                    actor,
                    SyncAuditEntry {
                        timestamp: now,
                        action: SyncAuditAction::SyncPullDeferred,
                        provider_id: provider_id.to_owned(),
                        task_id: task_id.clone(),
                        external_id: Some(updated.external_id.clone()),
                        sync_state: SyncState::Conflict,
                        resolution: resolution.clone(),
                        detail: format!(
                            "local task '{}' moved while existing sync conflict remains unresolved; preserving conflict",
                            task.task_id
                        ),
                    },
                )?;
                return Ok(PullOutcome::Deferred {
                    mapping: updated,
                    resolution,
                    authority_protected: false,
                    conflict_artifact_path: None,
                    emitted: vec![entry],
                });
            }

            if existing.sync_state == SyncState::RemoteAhead {
                // Local changed on top of unapplied remote changes -> escalate to Conflict
                // so `blocks_push()` stays enforced until explicitly resolved.
                let mut updated = existing;
                updated.sync_state = SyncState::Conflict;
                updated.last_checked_at = Some(now);
                if updated.remote_digest.is_none() {
                    updated.remote_digest = Some(current_remote_digest);
                }
                let conflict_detail = format!(
                    "local task '{}' moved while remote_ahead update remained pending; escalated to conflict",
                    task.task_id
                );
                let planned_artifact = if strategy == ConflictResolutionStrategy::ManualMerge {
                    let (name, markdown) = self.build_conflict_file(
                        &task,
                        provider_id,
                        &remote,
                        remote_status,
                        &conflict_detail,
                        now,
                    );
                    updated.conflict_artifact = Some(name.clone());
                    Some((name, markdown))
                } else {
                    None
                };

                self.mappings
                    .upsert_mapping(updated.clone(), Some(revision))?;

                let artifact_path = if let Some((name, markdown)) = planned_artifact {
                    Some(self.mappings.write_conflict_artifact(&name, &markdown)?)
                } else {
                    None
                };

                let resolution = if strategy == ConflictResolutionStrategy::ManualMerge {
                    "manual_merge_pending".to_owned()
                } else {
                    "remote_ahead_local_conflict".to_owned()
                };
                let emitted = vec![
                    self.record_audit(
                        actor,
                        SyncAuditEntry {
                            timestamp: now,
                            action: SyncAuditAction::SyncConflictDetected,
                            provider_id: provider_id.to_owned(),
                            task_id: task_id.clone(),
                            external_id: Some(updated.external_id.clone()),
                            sync_state: SyncState::Conflict,
                            resolution: resolution.clone(),
                            detail: conflict_detail.clone(),
                        },
                    )?,
                    self.record_audit(
                        actor,
                        SyncAuditEntry {
                            timestamp: now,
                            action: SyncAuditAction::SyncPullDeferred,
                            provider_id: provider_id.to_owned(),
                            task_id: task_id.clone(),
                            external_id: Some(updated.external_id.clone()),
                            sync_state: SyncState::Conflict,
                            resolution: resolution.clone(),
                            detail: conflict_detail,
                        },
                    )?,
                ];
                return Ok(PullOutcome::Deferred {
                    mapping: updated,
                    resolution,
                    authority_protected: false,
                    conflict_artifact_path: artifact_path,
                    emitted,
                });
            }

            let mut updated = existing;
            updated.sync_state = SyncState::LocalAhead;
            updated.last_checked_at = Some(now);
            if updated.remote_digest.is_none() {
                updated.remote_digest = Some(current_remote_digest);
            }
            self.mappings
                .upsert_mapping(updated.clone(), Some(revision))?;

            let resolution = "local_ahead_preserved".to_owned();
            let entry = self.record_audit(
                actor,
                SyncAuditEntry {
                    timestamp: now,
                    action: SyncAuditAction::SyncPullDeferred,
                    provider_id: provider_id.to_owned(),
                    task_id: task_id.clone(),
                    external_id: Some(updated.external_id.clone()),
                    sync_state: SyncState::LocalAhead,
                    resolution: resolution.clone(),
                    detail: format!(
                        "local task '{}' moved ahead with no remote change; preserving local_ahead",
                        task.task_id
                    ),
                },
            )?;
            return Ok(PullOutcome::Deferred {
                mapping: updated,
                resolution,
                authority_protected: false,
                conflict_artifact_path: None,
                emitted: vec![entry],
            });
        }

        // Branch 3: Remote moved — first enforce the Local Proof Authority Guard!
        if let Some(reason) = check_local_proof_authority(task.status, remote_status) {
            return self.handle_proof_authority_violation(
                &task,
                existing,
                revision,
                remote,
                current_remote_digest,
                remote_status,
                strategy,
                reason,
                actor,
                now,
            );
        }

        // Branch 4: Divergence / conflict (both sides moved, existing unresolved state, remote
        // status disagrees with local SQLite status, or remote title diverges from local title).
        let status_diverges = remote_status.is_some_and(|rs| rs != task.status);
        let title_diverges = remote.title != task.title;
        let prior_unresolved = matches!(
            existing.sync_state,
            SyncState::LocalAhead | SyncState::RemoteAhead | SyncState::Conflict
        );
        if local_moved || prior_unresolved || status_diverges || title_diverges {
            return self.handle_conflict_or_divergence(
                &task,
                existing,
                revision,
                remote,
                current_remote_digest,
                remote_status,
                strategy,
                actor,
                now,
            );
        }

        // Branch 5: Remote moved ONLY in non-authoritative metadata/body/URL while agreeing
        // with local authoritative status -> genuine completed metadata projection.
        let mut updated = existing;
        updated.sync_state = SyncState::InSync;
        updated.last_synced_at = now.max(remote.last_modified);
        updated.last_checked_at = Some(now);
        if remote.url.is_some() {
            updated.external_url = remote.url.clone();
        }
        updated.remote_digest = Some(current_remote_digest);
        updated.remote_observed_status = remote_status;
        updated.remote_observed_title = Some(redact_text(&remote.title));
        updated.remote_observed_body = Some(redact_observed_body(&remote.body));
        updated.conflict_artifact = None;
        updated.provider_metadata = redact_provider_metadata(&remote.provider_metadata);

        self.mappings
            .upsert_mapping(updated.clone(), Some(revision))?;

        let entry = self.record_audit(
            actor,
            SyncAuditEntry {
                timestamp: now,
                action: SyncAuditAction::SyncPullCompleted,
                provider_id: provider_id.to_owned(),
                task_id: task_id.clone(),
                external_id: Some(updated.external_id.clone()),
                sync_state: SyncState::InSync,
                resolution: "remote_metadata_projected".to_owned(),
                detail: format!(
                    "projected non-authoritative metadata update from {}#{} (local status '{}' unchanged)",
                    provider_id, updated.external_id, task.status
                ),
            },
        )?;

        Ok(PullOutcome::Completed {
            mapping: updated,
            emitted: vec![entry],
        })
    }

    /// Explicitly mark a `conflict` or `remote_ahead` mapping as `local_ahead` after an operator
    /// confirms local authoritative state should win on the next push.
    pub fn resolve_conflict_local_wins(
        &self,
        task_id: &TaskId,
        provider_id: &str,
        actor: &ActorId,
        now: Timestamp,
    ) -> Result<SyncMapping, SyncError> {
        let _ = self.store.verify_head_parity()?;
        validate_provider_id(provider_id)?;
        let _task = self.store.get_task(task_id)?;
        let (Some(mut mapping), revision) = self
            .mappings
            .get_mapping_with_revision(task_id, provider_id)?
        else {
            return Err(SyncError::InvalidInput {
                field: "mapping",
                reason: format!(
                    "no sync mapping found for task '{task_id}' on provider '{provider_id}'"
                ),
            });
        };

        mapping.sync_state = SyncState::LocalAhead;
        mapping.conflict_artifact = None;
        mapping.last_checked_at = Some(now);
        self.mappings
            .upsert_mapping(mapping.clone(), Some(revision))?;

        let _ = self.record_audit(
            actor,
            SyncAuditEntry {
                timestamp: now,
                action: SyncAuditAction::SyncPullDeferred,
                provider_id: provider_id.to_owned(),
                task_id: task_id.clone(),
                external_id: Some(mapping.external_id.clone()),
                sync_state: SyncState::LocalAhead,
                resolution: "operator_resolved_local_ahead".to_owned(),
                detail: "operator cleared conflict in favor of local authority; ready for push"
                    .to_owned(),
            },
        )?;
        Ok(mapping)
    }

    /// Push all tasks in the local store to `provider`, collecting a deterministic summary.
    pub fn push_all(
        &self,
        provider: &dyn SyncProvider,
        force_overwrite: bool,
        actor: &ActorId,
        now: Timestamp,
    ) -> Result<BatchSyncReport, SyncError> {
        let _ = self.store.verify_head_parity()?;
        let provider_id = provider.provider_id().to_owned();
        validate_provider_id(&provider_id)?;
        let tasks = self.store.list_tasks()?;

        let mut report = BatchSyncReport {
            provider_id,
            processed: 0,
            completed: 0,
            deferred: 0,
            no_ops: 0,
            errors: Vec::new(),
        };

        for task in &tasks {
            match self.push_task(&task.task_id, provider, force_overwrite, actor, now) {
                Ok(PushOutcome::Created { .. } | PushOutcome::Updated { .. }) => {
                    report.processed += 1;
                    report.completed += 1;
                }
                Ok(PushOutcome::NoOp { .. }) => {
                    report.processed += 1;
                    report.no_ops += 1;
                }
                Err(SyncError::PushBlocked { reason, .. }) => {
                    report.deferred += 1;
                    report.errors.push(BatchTaskError {
                        task_id: task.task_id.clone(),
                        reason,
                    });
                }
                Err(err) => {
                    report.errors.push(BatchTaskError {
                        task_id: task.task_id.clone(),
                        reason: sanitize_sync_text(&err.to_string(), 256),
                    });
                }
            }
        }

        Ok(report)
    }

    /// Pull all mapped tasks for `provider`, collecting a deterministic summary.
    pub fn pull_all(
        &self,
        provider: &dyn SyncProvider,
        strategy: ConflictResolutionStrategy,
        actor: &ActorId,
        now: Timestamp,
    ) -> Result<BatchSyncReport, SyncError> {
        let _ = self.store.verify_head_parity()?;
        let provider_id = provider.provider_id().to_owned();
        validate_provider_id(&provider_id)?;
        let mappings: Vec<SyncMapping> = self
            .mappings
            .list_mappings()?
            .into_iter()
            .filter(|m| m.provider_id == provider_id)
            .collect();

        let mut report = BatchSyncReport {
            provider_id,
            processed: 0,
            completed: 0,
            deferred: 0,
            no_ops: 0,
            errors: Vec::new(),
        };

        for mapping in &mappings {
            match self.pull_task(&mapping.task_id, provider, strategy, actor, now) {
                Ok(PullOutcome::Completed { .. }) => {
                    report.processed += 1;
                    report.completed += 1;
                }
                Ok(PullOutcome::Deferred { .. }) => {
                    report.processed += 1;
                    report.deferred += 1;
                }
                Ok(PullOutcome::NoOp { .. }) => {
                    report.processed += 1;
                    report.no_ops += 1;
                }
                Err(err) => {
                    report.errors.push(BatchTaskError {
                        task_id: mapping.task_id.clone(),
                        reason: sanitize_sync_text(&err.to_string(), 256),
                    });
                }
            }
        }

        Ok(report)
    }

    fn handle_external_deleted(
        &self,
        mut mapping: SyncMapping,
        revision: u64,
        actor: &ActorId,
        now: Timestamp,
    ) -> Result<PullOutcome, SyncError> {
        if mapping.sync_state == SyncState::ExternalDeleted {
            mapping.last_checked_at = Some(now);
            self.mappings
                .upsert_mapping(mapping.clone(), Some(revision))?;
            return Ok(PullOutcome::NoOp {
                mapping,
                emitted: Vec::new(),
            });
        }

        mapping.sync_state = SyncState::ExternalDeleted;
        mapping.last_checked_at = Some(now);
        self.mappings
            .upsert_mapping(mapping.clone(), Some(revision))?;

        let entry = self.record_audit(
            actor,
            SyncAuditEntry {
                timestamp: now,
                action: SyncAuditAction::SyncPullCompleted,
                provider_id: mapping.provider_id.clone(),
                task_id: mapping.task_id.clone(),
                external_id: Some(mapping.external_id.clone()),
                sync_state: SyncState::ExternalDeleted,
                resolution: "external_deleted_recorded".to_owned(),
                detail: format!(
                    "remote record {}#{} no longer exists; tombstoned mapping while preserving local task",
                    mapping.provider_id, mapping.external_id
                ),
            },
        )?;
        Ok(PullOutcome::Completed {
            mapping,
            emitted: vec![entry],
        })
    }

    fn handle_neither_moved(
        &self,
        mut mapping: SyncMapping,
        revision: u64,
        current_remote_digest: String,
        actor: &ActorId,
        now: Timestamp,
    ) -> Result<PullOutcome, SyncError> {
        let should_cache_digest = mapping.remote_digest.is_none();
        if should_cache_digest {
            mapping.remote_digest = Some(current_remote_digest);
        }
        mapping.last_checked_at = Some(now);
        self.mappings
            .upsert_mapping(mapping.clone(), Some(revision))?;

        match mapping.sync_state {
            SyncState::InSync => Ok(PullOutcome::NoOp {
                mapping,
                emitted: Vec::new(),
            }),
            SyncState::LocalAhead => {
                let resolution = "local_ahead_preserved".to_owned();
                let entry = self.record_audit(
                    actor,
                    SyncAuditEntry {
                        timestamp: now,
                        action: SyncAuditAction::SyncPullDeferred,
                        provider_id: mapping.provider_id.clone(),
                        task_id: mapping.task_id.clone(),
                        external_id: Some(mapping.external_id.clone()),
                        sync_state: SyncState::LocalAhead,
                        resolution: resolution.clone(),
                        detail: "pull no-op preserved existing local_ahead state (never collapsed to in_sync)"
                            .to_owned(),
                    },
                )?;
                Ok(PullOutcome::Deferred {
                    mapping,
                    resolution,
                    authority_protected: false,
                    conflict_artifact_path: None,
                    emitted: vec![entry],
                })
            }
            SyncState::RemoteAhead => {
                let resolution = "remote_wins_pending".to_owned();
                let entry = self.record_audit(
                    actor,
                    SyncAuditEntry {
                        timestamp: now,
                        action: SyncAuditAction::SyncPullDeferred,
                        provider_id: mapping.provider_id.clone(),
                        task_id: mapping.task_id.clone(),
                        external_id: Some(mapping.external_id.clone()),
                        sync_state: SyncState::RemoteAhead,
                        resolution: resolution.clone(),
                        detail: "existing remote_ahead proposal still pending local reconciliation"
                            .to_owned(),
                    },
                )?;
                Ok(PullOutcome::Deferred {
                    mapping,
                    resolution,
                    authority_protected: false,
                    conflict_artifact_path: None,
                    emitted: vec![entry],
                })
            }
            SyncState::Conflict => {
                let resolution = "conflict_pending".to_owned();
                let entry = self.record_audit(
                    actor,
                    SyncAuditEntry {
                        timestamp: now,
                        action: SyncAuditAction::SyncPullDeferred,
                        provider_id: mapping.provider_id.clone(),
                        task_id: mapping.task_id.clone(),
                        external_id: Some(mapping.external_id.clone()),
                        sync_state: SyncState::Conflict,
                        resolution: resolution.clone(),
                        detail: "unresolved sync conflict remains parked".to_owned(),
                    },
                )?;
                Ok(PullOutcome::Deferred {
                    mapping,
                    resolution,
                    authority_protected: false,
                    conflict_artifact_path: None,
                    emitted: vec![entry],
                })
            }
            SyncState::ExternalDeleted => Ok(PullOutcome::NoOp {
                mapping,
                emitted: Vec::new(),
            }),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_proof_authority_violation(
        &self,
        task: &TaskView,
        mut mapping: SyncMapping,
        revision: u64,
        remote: ExternalTask,
        current_remote_digest: String,
        remote_status: Option<TaskStatus>,
        strategy: ConflictResolutionStrategy,
        reason: String,
        actor: &ActorId,
        now: Timestamp,
    ) -> Result<PullOutcome, SyncError> {
        let (next_state, planned_artifact) = match strategy {
            ConflictResolutionStrategy::LocalWins => (SyncState::LocalAhead, None),
            ConflictResolutionStrategy::RemoteWins => {
                // Even under RemoteWins, local proof authority CANNOT be weakened: park in Conflict.
                (SyncState::Conflict, None)
            }
            ConflictResolutionStrategy::ManualMerge => {
                let (name, markdown) = self.build_conflict_file(
                    task,
                    &mapping.provider_id,
                    &remote,
                    remote_status,
                    &reason,
                    now,
                );
                mapping.conflict_artifact = Some(name.clone());
                (SyncState::Conflict, Some((name, markdown)))
            }
        };

        mapping.sync_state = next_state;
        mapping.last_checked_at = Some(now);
        mapping.remote_digest = Some(current_remote_digest);
        mapping.remote_observed_status = remote_status;
        mapping.remote_observed_title = Some(redact_text(&remote.title));
        mapping.remote_observed_body = Some(redact_observed_body(&remote.body));
        mapping.provider_metadata = redact_provider_metadata(&remote.provider_metadata);

        // Commit mapping with optimistic revision check BEFORE writing conflict files or audit rows.
        self.mappings
            .upsert_mapping(mapping.clone(), Some(revision))?;

        let artifact_path = if let Some((name, markdown)) = planned_artifact {
            Some(self.mappings.write_conflict_artifact(&name, &markdown)?)
        } else {
            None
        };

        let resolution = "local_proof_authority_protected".to_owned();
        let emitted = vec![
            self.record_audit(
                actor,
                SyncAuditEntry {
                    timestamp: now,
                    action: SyncAuditAction::SyncConflictDetected,
                    provider_id: mapping.provider_id.clone(),
                    task_id: task.task_id.clone(),
                    external_id: Some(mapping.external_id.clone()),
                    sync_state: SyncState::Conflict,
                    resolution: resolution.clone(),
                    detail: reason.clone(),
                },
            )?,
            self.record_audit(
                actor,
                SyncAuditEntry {
                    timestamp: now,
                    action: SyncAuditAction::SyncPullDeferred,
                    provider_id: mapping.provider_id.clone(),
                    task_id: task.task_id.clone(),
                    external_id: Some(mapping.external_id.clone()),
                    sync_state: next_state,
                    resolution: resolution.clone(),
                    detail: reason,
                },
            )?,
        ];

        Ok(PullOutcome::Deferred {
            mapping,
            resolution,
            authority_protected: true,
            conflict_artifact_path: artifact_path,
            emitted,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_conflict_or_divergence(
        &self,
        task: &TaskView,
        mut mapping: SyncMapping,
        revision: u64,
        remote: ExternalTask,
        current_remote_digest: String,
        remote_status: Option<TaskStatus>,
        strategy: ConflictResolutionStrategy,
        actor: &ActorId,
        now: Timestamp,
    ) -> Result<PullOutcome, SyncError> {
        let conflict_detail = format!(
            "divergence detected between local '{}' ({}) and remote {}#{} ({})",
            task.task_id,
            task.status,
            mapping.provider_id,
            remote.external_id,
            remote_status
                .map(|s| s.to_string())
                .unwrap_or_else(|| "unknown".to_owned())
        );

        let (next_state, resolution, planned_artifact) = match strategy {
            ConflictResolutionStrategy::LocalWins => {
                mapping.conflict_artifact = None;
                (
                    SyncState::LocalAhead,
                    "local_wins_deferred".to_owned(),
                    None,
                )
            }
            ConflictResolutionStrategy::RemoteWins => {
                mapping.conflict_artifact = None;
                (
                    SyncState::RemoteAhead,
                    "remote_wins_pending".to_owned(),
                    None,
                )
            }
            ConflictResolutionStrategy::ManualMerge => {
                let (name, markdown) = self.build_conflict_file(
                    task,
                    &mapping.provider_id,
                    &remote,
                    remote_status,
                    &conflict_detail,
                    now,
                );
                mapping.conflict_artifact = Some(name.clone());
                (
                    SyncState::Conflict,
                    "manual_merge_pending".to_owned(),
                    Some((name, markdown)),
                )
            }
        };

        mapping.sync_state = next_state;
        mapping.last_checked_at = Some(now);
        mapping.remote_digest = Some(current_remote_digest);
        mapping.remote_observed_status = remote_status;
        mapping.remote_observed_title = Some(redact_text(&remote.title));
        mapping.remote_observed_body = Some(redact_observed_body(&remote.body));
        mapping.provider_metadata = redact_provider_metadata(&remote.provider_metadata);

        // Commit mapping with optimistic revision check BEFORE writing conflict files or audit rows.
        self.mappings
            .upsert_mapping(mapping.clone(), Some(revision))?;

        let artifact_path = if let Some((name, markdown)) = planned_artifact {
            Some(self.mappings.write_conflict_artifact(&name, &markdown)?)
        } else {
            None
        };

        let emitted = vec![
            self.record_audit(
                actor,
                SyncAuditEntry {
                    timestamp: now,
                    action: SyncAuditAction::SyncConflictDetected,
                    provider_id: mapping.provider_id.clone(),
                    task_id: task.task_id.clone(),
                    external_id: Some(mapping.external_id.clone()),
                    sync_state: SyncState::Conflict,
                    resolution: strategy.as_str().to_owned(),
                    detail: conflict_detail,
                },
            )?,
            self.record_audit(
                actor,
                SyncAuditEntry {
                    timestamp: now,
                    action: SyncAuditAction::SyncPullDeferred,
                    provider_id: mapping.provider_id.clone(),
                    task_id: task.task_id.clone(),
                    external_id: Some(mapping.external_id.clone()),
                    sync_state: next_state,
                    resolution: resolution.clone(),
                    detail: format!(
                        "deferred divergence under strategy '{}' -> state '{}'",
                        strategy, next_state
                    ),
                },
            )?,
        ];

        Ok(PullOutcome::Deferred {
            mapping,
            resolution,
            authority_protected: false,
            conflict_artifact_path: artifact_path,
            emitted,
        })
    }

    fn build_conflict_file(
        &self,
        task: &TaskView,
        provider_id: &str,
        remote: &ExternalTask,
        remote_status: Option<TaskStatus>,
        reason: &str,
        now: Timestamp,
    ) -> (String, String) {
        let safe_task = sanitize_filename_part(task.task_id.as_str());
        let safe_provider = sanitize_filename_part(provider_id);
        let filename = format!("{safe_task}-{safe_provider}.conflict.md");

        let markdown = format!(
            "# Sync Conflict: {task_id} ({provider_id}#{ext_id})\n\n\
             - Detected at: `{now}`\n\
             - Reason: {reason}\n\
             - Authoritative Local Status (`state.db`): `{local_status}`\n\
             - Authoritative Local Title: {local_title}\n\
             - Remote Observed Status: `{remote_status_str}`\n\
             - Remote Observed Title: {remote_title}\n\
             - Remote Last Modified: `{remote_mod}`\n\n\
             ## Remote Body Snapshot\n\n\
             {remote_body}\n",
            task_id = task.task_id,
            ext_id = remote.external_id,
            reason = redact_text(reason),
            local_status = task.status,
            local_title = redact_text(&task.title),
            remote_status_str = remote_status
                .map(|s| s.to_string())
                .unwrap_or_else(|| "unknown".to_owned()),
            remote_title = redact_text(&remote.title),
            remote_mod = remote.last_modified,
            remote_body = redact_text(&remote.body),
        );
        (filename, markdown)
    }

    fn record_audit(
        &self,
        actor: &ActorId,
        mut entry: SyncAuditEntry,
    ) -> Result<SyncAuditEntry, SyncError> {
        entry.detail = sanitize_sync_text(&entry.detail, 512);
        entry.resolution = sanitize_sync_text(&entry.resolution, 96);
        self.mappings.append_audit_entry(&entry)?;
        let reason = format!(
            "provider={} state={} resolution={} detail={}",
            entry.provider_id, entry.sync_state, entry.resolution, entry.detail
        );
        let _ = self.store.record_audit_noop(
            actor.clone(),
            entry.action.as_str(),
            entry.task_id.as_str(),
            reason,
            entry.timestamp,
        )?;
        Ok(entry)
    }
}

/// Return `true` iff transitioning into `status` requires cryptographic local verification and
/// acceptance proofs (`VerifiedProof` + `AcceptanceProof`).
#[must_use]
pub const fn is_proof_gated_status(status: TaskStatus) -> bool {
    matches!(status, TaskStatus::Accepted | TaskStatus::Done)
}

/// Return `true` iff `status` is immutable from the perspective of external tracker sync.
#[must_use]
pub const fn is_immutable_local_status(status: TaskStatus) -> bool {
    matches!(
        status,
        TaskStatus::Accepted | TaskStatus::Done | TaskStatus::Closed
    )
}

/// Enforce that external trackers can never forge proof-gated statuses or downgrade immutable
/// local statuses.
#[must_use]
pub fn check_local_proof_authority(
    local_status: TaskStatus,
    remote_status: Option<TaskStatus>,
) -> Option<String> {
    let rs = remote_status?;
    if is_proof_gated_status(rs) && local_status != rs {
        return Some(format!(
            "external tracker cannot promote local '{local_status}' task to proof-gated '{rs}' without local VerifiedProof/AcceptanceProof"
        ));
    }
    if is_immutable_local_status(local_status) && rs != local_status {
        return Some(format!(
            "external tracker cannot downgrade or reopen immutable local '{local_status}' task to '{rs}'"
        ));
    }
    None
}

fn sanitize_filename_part(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('.');
    if trimmed.is_empty() {
        "item".to_owned()
    } else {
        trimmed.to_owned()
    }
}
