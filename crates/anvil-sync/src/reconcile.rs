//! Three-source reconciliation engine cross-checking local SQLite + `events.jsonl` authority,
//! local filesystem artifacts (`packets/`, expected `conflict_files`), and external sync mappings
//! / providers (`F008`, `R024`).
//!
//! Strictly read-only: scanning never mutates `state.db`, `events.jsonl`, filesystem artifacts,
//! or external trackers.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use anvil_core::{ClaimStatus, TaskId, TaskStatus, Timestamp};
use anvil_store::{Store, TaskView};
use chrono::TimeDelta;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::engine::{check_local_proof_authority, is_proof_gated_status};
use crate::error::SyncError;
use crate::mapping_store::SyncMappingStore;
use crate::provider::{
    SyncMapping, SyncProvider, SyncState, compute_local_task_digest, compute_remote_task_digest,
    sanitize_sync_text, validate_provider_id,
};

/// Default staleness threshold in days before an `in_sync` mapping surfaces `drift_sync_state`.
pub const DEFAULT_DRIFT_THRESHOLD_DAYS: i64 = 7;

/// Categorical discrepancy kind detected by [`ReconciliationEngine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscrepancyKind {
    /// Local `events.jsonl` and `state.db` heads diverged.
    StoreHeadDiverged,
    /// Active claim lease has expired relative to `now`.
    StaleClaim,
    /// Rendered packet file under `<state_dir>/packets/` belongs to a missing or terminal task.
    OrphanPacket,
    /// Active/submitted/done task declares a relative `conflict_files` entry missing from disk.
    MissingExpectedFile,
    /// Completed/active task has no [`SyncMapping`] for a configured external provider.
    MissingSyncMapping,
    /// Persisted [`SyncMapping`] is diverged (`local_ahead`, `remote_ahead`, `conflict`,
    /// `external_deleted`) or stale beyond `drift_threshold_days`.
    DriftSyncState,
    /// Persisted [`SyncMapping`] references a local task ID absent from `state.db`.
    OrphanSyncMapping,
    /// Live/recorded external tracker claims a status violating local proof authority.
    RemoteAuthorityViolation,
}

impl DiscrepancyKind {
    /// Stable canonical snake_case key used in [`ReconciliationReport::summary`].
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StoreHeadDiverged => "store_head_diverged",
            Self::StaleClaim => "stale_claim",
            Self::OrphanPacket => "orphan_packet",
            Self::MissingExpectedFile => "missing_expected_file",
            Self::MissingSyncMapping => "missing_sync_mapping",
            Self::DriftSyncState => "drift_sync_state",
            Self::OrphanSyncMapping => "orphan_sync_mapping",
            Self::RemoteAuthorityViolation => "remote_authority_violation",
        }
    }
}

/// Discrepancy severity ladder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscrepancySeverity {
    /// Informational observation.
    Info,
    /// Actionable drift requiring operator attention.
    Warning,
    /// High-severity integrity, conflict, or authority violation.
    Error,
}

/// Entity category targeted by a [`Discrepancy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscrepancyTargetKind {
    /// Authoritative local store (`events.jsonl` / `state.db`).
    Store,
    /// Local task.
    Task,
    /// Active claim lease.
    Claim,
    /// Rendered packet file.
    Packet,
    /// External sync mapping.
    SyncMapping,
}

/// Single detected inconsistency across SQLite, filesystem, and external sync state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Discrepancy {
    /// Categorical discrepancy kind.
    pub kind: DiscrepancyKind,
    /// Severity level.
    pub severity: DiscrepancySeverity,
    /// Target identifier (task ID, claim ID, packet filename, `task_id:provider_id`, etc.).
    pub target_id: String,
    /// Target entity kind.
    pub target_kind: DiscrepancyTargetKind,
    /// Redacted human-readable explanation.
    pub description: String,
    /// Suggested safe operator remediation command or action.
    pub suggested_fix: String,
    /// Structured extra detail for callers and JSON surfaces.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub payload: BTreeMap<String, Value>,
}

/// Deterministic output of [`ReconciliationEngine::scan`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconciliationReport {
    /// UTC timestamp captured at the start of the scan.
    pub scanned_at: Timestamp,
    /// Every detected discrepancy sorted canonically by `(kind ASC, target_id ASC)`.
    pub discrepancies: Vec<Discrepancy>,
    /// Histogram `{kind_str: count}` matching `discrepancies`.
    pub summary: BTreeMap<String, usize>,
    /// Always `true` — scanning never mutates local or external state.
    pub read_only: bool,
}

impl ReconciliationReport {
    /// Verify that `self.summary` exactly matches the histogram of `self.discrepancies`.
    pub fn validate_summary(&self) -> Result<(), SyncError> {
        let mut expected: BTreeMap<String, usize> = BTreeMap::new();
        for d in &self.discrepancies {
            *expected.entry(d.kind.as_str().to_owned()).or_insert(0) += 1;
        }
        if self.summary != expected {
            return Err(SyncError::MappingStore {
                reason: format!(
                    "ReconciliationReport.summary ({:?}) does not match discrepancy histogram ({:?})",
                    self.summary, expected
                ),
            });
        }
        Ok(())
    }
}

/// Options controlling three-source [`ReconciliationEngine`] scans.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconciliationConfig {
    /// Project checkout root used to verify expected `conflict_files` on disk.
    pub checkout_root: PathBuf,
    /// Configured external provider IDs expected to hold mappings for completed tasks.
    pub configured_providers: Vec<String>,
    /// Days after which an `in_sync` mapping triggers a `drift_sync_state` warning.
    pub drift_threshold_days: i64,
}

impl ReconciliationConfig {
    /// Construct a config rooted at `checkout_root` with the default 7-day drift threshold.
    #[must_use]
    pub fn new(checkout_root: impl Into<PathBuf>, configured_providers: Vec<String>) -> Self {
        Self {
            checkout_root: checkout_root.into(),
            configured_providers,
            drift_threshold_days: DEFAULT_DRIFT_THRESHOLD_DAYS,
        }
    }
}

/// Read-only three-source reconciliation scanner across SQLite, filesystem, and external trackers.
#[derive(Debug)]
pub struct ReconciliationEngine<'a> {
    store: &'a Store,
    mappings: SyncMappingStore,
    config: ReconciliationConfig,
}

impl<'a> ReconciliationEngine<'a> {
    /// Construct a new reconciliation engine bound to `store` and `config`.
    pub fn new(store: &'a Store, config: ReconciliationConfig) -> Result<Self, SyncError> {
        for provider_id in &config.configured_providers {
            validate_provider_id(provider_id)?;
        }
        if config.drift_threshold_days < 0 {
            return Err(SyncError::InvalidInput {
                field: "drift_threshold_days",
                reason: "drift_threshold_days cannot be negative".to_owned(),
            });
        }
        let mappings = SyncMappingStore::new(store.state_dir())?;
        Ok(Self {
            store,
            mappings,
            config,
        })
    }

    /// Run a three-source scan using persisted local store, filesystem, and sync mappings.
    pub fn scan(&self, now: Timestamp) -> Result<ReconciliationReport, SyncError> {
        self.scan_with_providers(now, &[])
    }

    /// Run a three-source scan plus live/recorded provider probes for authority and drift checks.
    pub fn scan_with_providers(
        &self,
        now: Timestamp,
        providers: &[&dyn SyncProvider],
    ) -> Result<ReconciliationReport, SyncError> {
        let mut discrepancies = Vec::new();

        // Source 1: Authoritative local Store (events.jsonl <-> state.db head parity + snapshot).
        if let Err(err) = self.store.verify_head_parity() {
            discrepancies.push(Discrepancy {
                kind: DiscrepancyKind::StoreHeadDiverged,
                severity: DiscrepancySeverity::Error,
                target_id: "state.db".to_owned(),
                target_kind: DiscrepancyTargetKind::Store,
                description: format!(
                    "events.jsonl and state.db head parity failed: {}",
                    sanitize_sync_text(&err.to_string(), 256)
                ),
                suggested_fix: "anvil-rs replay --verify".to_owned(),
                payload: BTreeMap::new(),
            });
        }

        let snapshot = self.store.canonical_snapshot()?;
        let tasks = &snapshot.document.tasks;
        let claims = &snapshot.document.claims;

        let mut task_map: BTreeMap<&TaskId, &TaskView> = BTreeMap::new();
        for task in tasks {
            task_map.insert(&task.task_id, task);
        }

        let mut active_claim_tasks: BTreeSet<&TaskId> = BTreeSet::new();
        for claim in claims {
            if claim.status == ClaimStatus::Active {
                active_claim_tasks.insert(&claim.task_id);
                if claim.lease_expires_at <= now {
                    let mut payload = BTreeMap::new();
                    payload.insert("task_id".to_owned(), json!(claim.task_id.as_str()));
                    payload.insert("holder".to_owned(), json!(claim.holder.as_str()));
                    payload.insert(
                        "lease_expires_at".to_owned(),
                        json!(claim.lease_expires_at.to_rfc3339_z()),
                    );
                    discrepancies.push(Discrepancy {
                        kind: DiscrepancyKind::StaleClaim,
                        severity: DiscrepancySeverity::Warning,
                        target_id: claim.claim_id.as_str().to_owned(),
                        target_kind: DiscrepancyTargetKind::Claim,
                        description: format!(
                            "Active claim '{}' on task '{}' expired at {}.",
                            claim.claim_id, claim.task_id, claim.lease_expires_at
                        ),
                        suggested_fix: format!("anvil-rs release {}", claim.claim_id),
                        payload,
                    });
                }
            }
        }

        // Source 2: Local filesystem (`<state_dir>/packets/` and expected `conflict_files`).
        self.scan_orphan_packets(&task_map, &active_claim_tasks, &mut discrepancies)?;
        self.scan_missing_expected_files(tasks, &mut discrepancies);

        // Source 3: Persisted external sync mappings + optional live/recorded provider probes.
        let persisted_mappings = self.mappings.list_mappings()?;
        self.scan_sync_mappings(
            tasks,
            &task_map,
            &persisted_mappings,
            now,
            &mut discrepancies,
        );
        self.scan_provider_probes(
            &task_map,
            &persisted_mappings,
            providers,
            &mut discrepancies,
        );

        // Deterministic sort: (kind ASC, target_id ASC).
        discrepancies.sort_by(|a, b| {
            a.kind
                .cmp(&b.kind)
                .then_with(|| a.target_id.cmp(&b.target_id))
        });

        let mut summary: BTreeMap<String, usize> = BTreeMap::new();
        for d in &discrepancies {
            *summary.entry(d.kind.as_str().to_owned()).or_insert(0) += 1;
        }

        let report = ReconciliationReport {
            scanned_at: now,
            discrepancies,
            summary,
            read_only: true,
        };
        report.validate_summary()?;
        Ok(report)
    }

    fn scan_orphan_packets(
        &self,
        task_map: &BTreeMap<&TaskId, &TaskView>,
        active_claim_tasks: &BTreeSet<&TaskId>,
        discrepancies: &mut Vec<Discrepancy>,
    ) -> Result<(), SyncError> {
        let packets_dir = self.store.state_dir().join("packets");
        let meta = match fs::symlink_metadata(&packets_dir) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(SyncError::Io(err)),
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Ok(());
        }

        let mut filenames = Vec::new();
        for entry_res in fs::read_dir(&packets_dir)? {
            let entry = entry_res?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(".md") {
                filenames.push(name);
            }
        }
        filenames.sort();

        // Build reverse lookup for NTFS-safe non-default PRD packet filenames emitted by both
        // `anvil-cli` (`auth-v2:T001` -> `auth-v2-T001.md`) and `anvil-mcp` (`auth-v2_T001.md`).
        let mut safe_stem_to_task: BTreeMap<String, &TaskId> = BTreeMap::new();
        for tid in task_map.keys() {
            safe_stem_to_task.insert(tid.as_str().replace(':', "-"), *tid);
            safe_stem_to_task.insert(tid.as_str().replace(':', "_"), *tid);
        }

        for filename in filenames {
            let stem = filename.trim_end_matches(".md");
            let resolved_tid = TaskId::new(stem)
                .ok()
                .or_else(|| safe_stem_to_task.get(stem).map(|tid| (*tid).clone()))
                .or_else(|| {
                    stem.rsplit_once('-')
                        .and_then(|(prefix, bare)| TaskId::qualify(prefix, bare).ok())
                })
                .or_else(|| {
                    stem.rsplit_once('_')
                        .and_then(|(prefix, bare)| TaskId::qualify(prefix, bare).ok())
                });
            let orphan = match resolved_tid {
                None => true,
                Some(tid) => match task_map.get(&tid) {
                    None => true,
                    Some(task) => {
                        matches!(
                            task.status,
                            TaskStatus::Done | TaskStatus::Closed | TaskStatus::Accepted
                        ) && !active_claim_tasks.contains(&tid)
                    }
                },
            };
            if orphan {
                let safe_name = sanitize_sync_text(&filename, 128);
                discrepancies.push(Discrepancy {
                    kind: DiscrepancyKind::OrphanPacket,
                    severity: DiscrepancySeverity::Info,
                    target_id: safe_name.clone(),
                    target_kind: DiscrepancyTargetKind::Packet,
                    description: format!(
                        "Packet '{safe_name}' belongs to a missing or terminal task."
                    ),
                    suggested_fix: format!("rm .anvil/packets/{safe_name}"),
                    payload: BTreeMap::new(),
                });
            }
        }

        Ok(())
    }

    fn scan_missing_expected_files(
        &self,
        tasks: &[TaskView],
        discrepancies: &mut Vec<Discrepancy>,
    ) {
        let Ok(canonical_root) = fs::canonicalize(&self.config.checkout_root) else {
            return;
        };

        for task in tasks {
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
            let unique_files: BTreeSet<&str> =
                task.conflict_files.iter().map(String::as_str).collect();
            for raw_rel in unique_files {
                let Some(resolved) = resolve_clamped_expected_file(raw_rel, &canonical_root) else {
                    continue;
                };
                if !path_exists_inside_root(&resolved, &canonical_root) {
                    let safe_rel = sanitize_sync_text(raw_rel, 256);
                    let mut payload = BTreeMap::new();
                    payload.insert("task_id".to_owned(), json!(task.task_id.as_str()));
                    payload.insert("file".to_owned(), json!(safe_rel.clone()));
                    discrepancies.push(Discrepancy {
                        kind: DiscrepancyKind::MissingExpectedFile,
                        severity: DiscrepancySeverity::Warning,
                        target_id: format!("{}:{safe_rel}", task.task_id),
                        target_kind: DiscrepancyTargetKind::Task,
                        description: format!(
                            "Task '{}' declares expected file '{}' which is missing on disk.",
                            task.task_id, safe_rel
                        ),
                        suggested_fix: format!(
                            "Restore '{safe_rel}' or update task plan for {}",
                            task.task_id
                        ),
                        payload,
                    });
                }
            }
        }
    }

    fn scan_sync_mappings(
        &self,
        tasks: &[TaskView],
        task_map: &BTreeMap<&TaskId, &TaskView>,
        mappings: &[SyncMapping],
        now: Timestamp,
        discrepancies: &mut Vec<Discrepancy>,
    ) {
        let mut mapped_keys: BTreeSet<(&str, &str)> = BTreeSet::new();
        let drift_delta = TimeDelta::try_days(self.config.drift_threshold_days);

        for mapping in mappings {
            mapped_keys.insert((mapping.task_id.as_str(), mapping.provider_id.as_str()));
            let target_id = format!("{}:{}", mapping.task_id, mapping.provider_id);

            let Some(local_task) = task_map.get(&mapping.task_id) else {
                discrepancies.push(Discrepancy {
                    kind: DiscrepancyKind::OrphanSyncMapping,
                    severity: DiscrepancySeverity::Warning,
                    target_id,
                    target_kind: DiscrepancyTargetKind::SyncMapping,
                    description: format!(
                        "Sync mapping {}#{} references local task '{}' which does not exist in state.db.",
                        mapping.provider_id, mapping.external_id, mapping.task_id
                    ),
                    suggested_fix: format!(
                        "Remove stale sync mapping for {}:{}",
                        mapping.task_id, mapping.provider_id
                    ),
                    payload: BTreeMap::new(),
                });
                continue;
            };

            let mut payload = BTreeMap::new();
            payload.insert("task_id".to_owned(), json!(mapping.task_id.as_str()));
            payload.insert(
                "provider_id".to_owned(),
                json!(mapping.provider_id.as_str()),
            );
            payload.insert(
                "external_id".to_owned(),
                json!(mapping.external_id.as_str()),
            );
            payload.insert("sync_state".to_owned(), json!(mapping.sync_state.as_str()));

            match mapping.sync_state {
                SyncState::Conflict => {
                    discrepancies.push(Discrepancy {
                        kind: DiscrepancyKind::DriftSyncState,
                        severity: DiscrepancySeverity::Error,
                        target_id,
                        target_kind: DiscrepancyTargetKind::SyncMapping,
                        description: format!(
                            "Task '{}' has an unresolved sync conflict with {}#{}.",
                            mapping.task_id, mapping.provider_id, mapping.external_id
                        ),
                        suggested_fix: format!(
                            "Resolve conflict for {} on {} before pushing",
                            mapping.task_id, mapping.provider_id
                        ),
                        payload,
                    });
                }
                SyncState::LocalAhead | SyncState::RemoteAhead | SyncState::ExternalDeleted => {
                    discrepancies.push(Discrepancy {
                        kind: DiscrepancyKind::DriftSyncState,
                        severity: DiscrepancySeverity::Warning,
                        target_id,
                        target_kind: DiscrepancyTargetKind::SyncMapping,
                        description: format!(
                            "Task '{}' sync mapping on {}#{} is in '{}' state (local status '{}').",
                            mapping.task_id,
                            mapping.provider_id,
                            mapping.external_id,
                            mapping.sync_state,
                            local_task.status
                        ),
                        suggested_fix: format!(
                            "Reconcile {} with provider {}",
                            mapping.task_id, mapping.provider_id
                        ),
                        payload,
                    });
                }
                SyncState::InSync => {
                    let is_stale = drift_delta.is_some_and(|delta| {
                        now.as_datetime()
                            .signed_duration_since(mapping.last_synced_at.as_datetime())
                            > delta
                    });
                    let timestamp_moved = local_task.updated_at > mapping.last_synced_at;
                    let digest_moved = compute_local_task_digest(local_task)
                        .map_or(true, |digest| digest != mapping.local_digest);
                    if is_stale || timestamp_moved || digest_moved {
                        let reason = if digest_moved && !timestamp_moved {
                            "local task content/status digest changed since last_synced_at"
                        } else if timestamp_moved {
                            "local task updated after last_synced_at"
                        } else {
                            "last_synced_at exceeded drift_threshold_days"
                        };
                        payload.insert("reason".to_owned(), json!(reason));
                        discrepancies.push(Discrepancy {
                            kind: DiscrepancyKind::DriftSyncState,
                            severity: DiscrepancySeverity::Warning,
                            target_id,
                            target_kind: DiscrepancyTargetKind::SyncMapping,
                            description: format!(
                                "Task '{}' sync mapping on {}#{} has drifted ({reason}).",
                                mapping.task_id, mapping.provider_id, mapping.external_id
                            ),
                            suggested_fix: format!(
                                "Sync task {} with provider {}",
                                mapping.task_id, mapping.provider_id
                            ),
                            payload,
                        });
                    }
                }
            }
        }

        if !self.config.configured_providers.is_empty() {
            for task in tasks {
                if task.status != TaskStatus::Done {
                    continue;
                }
                for provider_id in &self.config.configured_providers {
                    if !mapped_keys.contains(&(task.task_id.as_str(), provider_id.as_str())) {
                        let mut payload = BTreeMap::new();
                        payload.insert("task_id".to_owned(), json!(task.task_id.as_str()));
                        payload.insert("provider_id".to_owned(), json!(provider_id.as_str()));
                        discrepancies.push(Discrepancy {
                            kind: DiscrepancyKind::MissingSyncMapping,
                            severity: DiscrepancySeverity::Info,
                            target_id: format!("{}:{provider_id}", task.task_id),
                            target_kind: DiscrepancyTargetKind::Task,
                            description: format!(
                                "Completed task '{}' has no sync mapping for configured provider '{provider_id}'.",
                                task.task_id
                            ),
                            suggested_fix: format!(
                                "Push task {} to provider {provider_id}",
                                task.task_id
                            ),
                            payload,
                        });
                    }
                }
            }
        }
    }

    fn scan_provider_probes(
        &self,
        task_map: &BTreeMap<&TaskId, &TaskView>,
        mappings: &[SyncMapping],
        providers: &[&dyn SyncProvider],
        discrepancies: &mut Vec<Discrepancy>,
    ) {
        if providers.is_empty() {
            return;
        }
        let mut by_id: BTreeMap<&str, &dyn SyncProvider> = BTreeMap::new();
        for p in providers {
            by_id.insert(p.provider_id(), *p);
        }

        for mapping in mappings {
            let Some(provider) = by_id.get(mapping.provider_id.as_str()) else {
                continue;
            };
            let Some(local_task) = task_map.get(&mapping.task_id) else {
                continue;
            };
            let Ok(Some(remote)) = provider.fetch_task(&mapping.external_ref()) else {
                continue;
            };
            let remote_status = provider.map_external_status(&remote);
            if let Some(reason) = check_local_proof_authority(local_task.status, remote_status) {
                // Always flag unauthorized remote promotion to proof-gated `Accepted`/`Done`.
                // For immutable local `Accepted`/`Done`/`Closed` tasks, distinguish an actual
                // remote reopen/regression from a stale unpushed local completion (`DriftSyncState`
                // only when the remote stayed untouched since `last_synced_at`).
                let is_remote_proof_forge = remote_status
                    .is_some_and(|rs| is_proof_gated_status(rs) && rs != local_task.status);
                let remote_moved_or_reopened = remote.last_modified > mapping.last_synced_at
                    || match mapping.remote_digest.as_deref() {
                        Some(prev) => {
                            compute_remote_task_digest(&remote).map_or(true, |d| d != prev)
                        }
                        None => mapping
                            .remote_observed_status
                            .zip(remote_status)
                            .is_some_and(|(pushed, observed)| pushed != observed),
                    };
                if !is_remote_proof_forge && !remote_moved_or_reopened {
                    continue;
                }
                let mut payload = BTreeMap::new();
                payload.insert("task_id".to_owned(), json!(mapping.task_id.as_str()));
                payload.insert(
                    "provider_id".to_owned(),
                    json!(mapping.provider_id.as_str()),
                );
                payload.insert(
                    "external_id".to_owned(),
                    json!(mapping.external_id.as_str()),
                );
                payload.insert(
                    "local_status".to_owned(),
                    json!(local_task.status.to_string()),
                );
                if let Some(rs) = remote_status {
                    payload.insert("remote_status".to_owned(), json!(rs.to_string()));
                }
                discrepancies.push(Discrepancy {
                    kind: DiscrepancyKind::RemoteAuthorityViolation,
                    severity: DiscrepancySeverity::Error,
                    target_id: format!("{}:{}", mapping.task_id, mapping.provider_id),
                    target_kind: DiscrepancyTargetKind::SyncMapping,
                    description: reason,
                    suggested_fix: format!(
                        "Restore authoritative local projection for {} on {}",
                        mapping.task_id, mapping.provider_id
                    ),
                    payload,
                });
            }
        }
    }
}

/// Resolve a plan-declared relative `conflict_files` entry against `canonical_root`, preserving
/// leading dotfile segments (`.github/...`) while clamping `..` traversal strictly inside root.
pub(crate) fn resolve_clamped_expected_file(
    raw_rel: &str,
    canonical_root: &Path,
) -> Option<PathBuf> {
    let trimmed = raw_rel.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Strip only an exact leading "./" prefix — never `.trim_start_matches('.')` which corrupts
    // dotfiles like `.github/workflows/ci.yml`!
    let without_dot_slash = trimmed.strip_prefix("./").unwrap_or(trimmed);
    let candidate = Path::new(without_dot_slash);

    let mut normalized = PathBuf::new();
    for comp in candidate.components() {
        match comp {
            Component::Normal(part) => normalized.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                // Clamp traversal/absolute escapes back inside `canonical_root`.
            }
        }
    }
    if normalized.as_os_str().is_empty() {
        return None;
    }
    Some(canonical_root.join(normalized))
}

fn path_exists_inside_root(candidate: &Path, canonical_root: &Path) -> bool {
    let Ok(resolved) = fs::canonicalize(candidate) else {
        return false;
    };
    resolved == canonical_root || resolved.starts_with(canonical_root)
}
