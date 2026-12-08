//! Event-sourced JSONL log + bundled SQLite WAL projection store.

use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use anvil_core::{
    AcceptanceProof, ActorId, ApprovalAuthority, ClaimId, ClaimProgressRecordedData,
    ClaimReapedData, ClaimReleasedData, ClaimRenewedData, ClaimStatus, CommandProof, Event,
    EventId, EventPayload, EvidenceBundle, EvidenceGatePolicy, EvidenceSubmittedData,
    PrdCreatedData, PrdId, PrdStatus, PrdStatusChangedData, ProjectId, ProjectInitializedData,
    TaskClaimedData, TaskCompletedData, TaskCompletionInput, TaskCreatedData, TaskId,
    TaskReviewInput, TaskReviewedData, TaskStatus, TaskStatusChangedData, Timestamp,
    TransitionError, TrustList, VerificationContract, VerificationRecordedData, VerifiedProof,
    canonical_json_bytes, validate_evidence_submission, validate_prd_transition,
    validate_task_claim, validate_task_completion, validate_task_progress, validate_task_review,
    validate_task_status_transition, verify_verified_proof,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::error::StoreError;
use crate::projection;
use crate::snapshot::{
    CanonicalStateSnapshot, ClaimView, ConflictLockView, PrdView, ProjectStatus, ReplayReport,
    TaskView,
};

/// Event log filename inside a state directory.
pub const EVENTS_LOG_FILENAME: &str = "events.jsonl";
/// SQLite projection database filename inside a state directory.
pub const STATE_DB_FILENAME: &str = "state.db";
/// Dedicated sidecar file locked with `std::fs::File::lock()` (never `events.jsonl`).
pub const STATE_LOCK_FILENAME: &str = "state.lock";

/// Input parameters for creating a task.
#[derive(Debug, Clone)]
pub struct CreateTaskInput {
    /// Unique task ID.
    pub task_id: TaskId,
    /// Owning PRD ID.
    pub prd_id: PrdId,
    /// Task title.
    pub title: String,
    /// Explicit acceptance criteria required before `drafted -> reviewed`.
    pub acceptance_criteria: Vec<String>,
    /// Repository-relative conflict-group file paths (normalized on write).
    pub conflict_files: Vec<String>,
    /// Upstream dependencies that must be `done` before claiming.
    pub depends_on: Vec<TaskId>,
    /// Declarative verification contract.
    pub verification_contract: VerificationContract,
}

/// Input parameters for claiming a task lease.
#[derive(Debug, Clone)]
pub struct ClaimTaskInput {
    /// Target task ID.
    pub task_id: TaskId,
    /// Explicit claim ID (`CLM-...`).
    pub claim_id: ClaimId,
    /// Claim holder actor ID.
    pub holder: ActorId,
    /// Initial lease TTL in seconds.
    pub lease_ttl_secs: i64,
    /// Hard maximum claim age cutoff in seconds from acquisition.
    pub max_claim_age_secs: i64,
    /// Claim timestamp.
    pub now: Timestamp,
}

/// Input parameters for recording progress on an active claim.
#[derive(Debug, Clone)]
pub struct RecordProgressInput {
    /// Active claim ID.
    pub claim_id: ClaimId,
    /// Claimed task ID.
    pub task_id: TaskId,
    /// Claim holder actor ID.
    pub actor: ActorId,
    /// Short phase label.
    pub phase: String,
    /// Progress summary text.
    pub summary: String,
    /// Repository-relative files touched.
    pub files_touched: Vec<String>,
    /// Timestamp.
    pub now: Timestamp,
}

/// Input parameters for progress-gated claim renewal.
#[derive(Debug, Clone)]
pub struct RenewClaimInput {
    /// Active claim ID.
    pub claim_id: ClaimId,
    /// Claim holder actor ID.
    pub actor: ActorId,
    /// Requested lease extension in seconds from `now`.
    pub lease_ttl_secs: i64,
    /// Renewal timestamp.
    pub now: Timestamp,
}

struct SidecarLockGuard {
    _file: File,
}

fn acquire_sidecar_lock(state_dir: &Path) -> Result<SidecarLockGuard, StoreError> {
    let lock_path = state_dir.join(STATE_LOCK_FILENAME);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_path)?;
    file.lock()?;
    Ok(SidecarLockGuard { _file: file })
}

/// Event-sourced storage handle owning a state directory (`events.jsonl`, `state.db`, `state.lock`).
#[derive(Debug, Clone)]
pub struct Store {
    state_dir: PathBuf,
}

impl Store {
    /// Initialize a brand-new v2 state directory (`events.jsonl`, `state.db`, `state.lock`).
    pub fn init(
        state_dir: impl AsRef<Path>,
        project_id: ProjectId,
        name: impl Into<String>,
        actor: ActorId,
        now: Timestamp,
        policy: EvidenceGatePolicy,
    ) -> Result<Self, StoreError> {
        let dir = state_dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        let _lock = acquire_sidecar_lock(&dir)?;

        let events_path = dir.join(EVENTS_LOG_FILENAME);
        let db_path = dir.join(STATE_DB_FILENAME);
        if events_path.exists() || db_path.exists() {
            return Err(StoreError::AlreadyInitialized(dir.display().to_string()));
        }

        let mut conn = projection::open_connection(&db_path, true)?;
        let store = Self { state_dir: dir };
        let payload = EventPayload::ProjectInitialized(ProjectInitializedData {
            project_id,
            name: name.into(),
            policy,
        });
        let _ = store.append_and_project_locked(&mut conn, actor, now, payload)?;
        Ok(store)
    }

    /// Open an existing initialized v2 state directory.
    pub fn open(state_dir: impl AsRef<Path>) -> Result<Self, StoreError> {
        let dir = state_dir.as_ref().to_path_buf();
        let events_path = dir.join(EVENTS_LOG_FILENAME);
        let db_path = dir.join(STATE_DB_FILENAME);
        if !events_path.exists() || !db_path.exists() {
            return Err(StoreError::NotInitialized(dir.display().to_string()));
        }
        let _conn = projection::open_connection(&db_path, false)?;
        Ok(Self { state_dir: dir })
    }

    /// Return the root state directory path.
    #[must_use]
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// Return the path to `events.jsonl`.
    #[must_use]
    pub fn events_log_path(&self) -> PathBuf {
        self.state_dir.join(EVENTS_LOG_FILENAME)
    }

    /// Return the path to `state.db`.
    #[must_use]
    pub fn db_path(&self) -> PathBuf {
        self.state_dir.join(STATE_DB_FILENAME)
    }

    /// Return the path to the sidecar `state.lock`.
    #[must_use]
    pub fn lock_path(&self) -> PathBuf {
        self.state_dir.join(STATE_LOCK_FILENAME)
    }

    /// Create a new PRD in `draft` state.
    pub fn create_prd(
        &self,
        prd_id: PrdId,
        title: impl Into<String>,
        content_sha256: impl Into<String>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        let _lock = acquire_sidecar_lock(&self.state_dir)?;
        let mut conn = projection::open_connection(&self.db_path(), false)?;

        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM prds WHERE prd_id = ?1",
                params![prd_id.as_str()],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_some() {
            return Err(StoreError::AlreadyExists {
                kind: "PRD",
                id: prd_id.to_string(),
            });
        }

        let payload = EventPayload::PrdCreated(PrdCreatedData {
            prd_id,
            title: title.into(),
            content_sha256: content_sha256.into(),
        });
        self.append_and_project_locked(&mut conn, actor, now, payload)
    }

    /// Transition an existing PRD status, enforcing explicit human approval authority
    /// for [`PrdStatus::Approved`].
    pub fn transition_prd(
        &self,
        prd_id: &PrdId,
        to: PrdStatus,
        note: Option<String>,
        authority: Option<&ApprovalAuthority>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        let _lock = acquire_sidecar_lock(&self.state_dir)?;
        let mut conn = projection::open_connection(&self.db_path(), false)?;
        let prd = projection::load_prd(&conn, prd_id)?;
        validate_prd_transition(prd.status, to, Some(&actor), authority)?;

        let payload = EventPayload::PrdStatusChanged(PrdStatusChangedData {
            prd_id: prd_id.clone(),
            from: prd.status,
            to,
            note,
        });
        self.append_and_project_locked(&mut conn, actor, now, payload)
    }

    /// Create a new task in `drafted` state under an owning PRD.
    pub fn create_task(
        &self,
        input: CreateTaskInput,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        let _lock = acquire_sidecar_lock(&self.state_dir)?;
        let mut conn = projection::open_connection(&self.db_path(), false)?;

        let _ = projection::load_prd(&conn, &input.prd_id)?;
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM tasks WHERE task_id = ?1",
                params![input.task_id.as_str()],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_some() {
            return Err(StoreError::AlreadyExists {
                kind: "Task",
                id: input.task_id.to_string(),
            });
        }

        let conflict_files = projection::normalize_unique_paths(&input.conflict_files)?;
        let payload = EventPayload::TaskCreated(TaskCreatedData {
            task_id: input.task_id,
            prd_id: input.prd_id,
            title: input.title,
            acceptance_criteria: input.acceptance_criteria,
            conflict_files,
            depends_on: input.depends_on,
            verification_contract: input.verification_contract,
        });
        self.append_and_project_locked(&mut conn, actor, now, payload)
    }

    /// Transition a task's status (enforcing readiness gate & owning-PRD approval binding).
    pub fn transition_task(
        &self,
        task_id: &TaskId,
        to: TaskStatus,
        reason: Option<String>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        let _lock = acquire_sidecar_lock(&self.state_dir)?;
        let mut conn = projection::open_connection(&self.db_path(), false)?;
        let policy = projection::load_policy(&conn)?;
        let ctx = projection::load_task_transition_context(&conn, task_id)?;
        validate_task_status_transition(&ctx, to, reason.as_deref(), policy)?;

        let payload = EventPayload::TaskStatusChanged(TaskStatusChangedData {
            task_id: task_id.clone(),
            from: ctx.status,
            to,
            reason,
        });
        self.append_and_project_locked(&mut conn, actor, now, payload)
    }

    /// Atomically claim a ready task and acquire cross-PRD file conflict locks.
    pub fn claim_task(&self, input: ClaimTaskInput) -> Result<Event, StoreError> {
        if input.lease_ttl_secs <= 0 {
            return Err(StoreError::InvalidLease(
                "lease_ttl_secs must be positive".to_owned(),
            ));
        }
        if input.max_claim_age_secs < input.lease_ttl_secs {
            return Err(StoreError::InvalidLease(
                "max_claim_age_secs must be >= lease_ttl_secs".to_owned(),
            ));
        }

        let _lock = acquire_sidecar_lock(&self.state_dir)?;
        let mut conn = projection::open_connection(&self.db_path(), false)?;

        let existing_claim: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM claims WHERE claim_id = ?1",
                params![input.claim_id.as_str()],
                |r| r.get(0),
            )
            .optional()?;
        if existing_claim.is_some() {
            return Err(StoreError::AlreadyExists {
                kind: "Claim",
                id: input.claim_id.to_string(),
            });
        }

        let task = projection::load_task(&conn, &input.task_id)?;
        let ctx = projection::load_task_transition_context(&conn, &input.task_id)?;
        validate_task_claim(&ctx)?;

        let conflict_files = projection::normalize_unique_paths(&task.conflict_files)?;
        projection::check_conflict_locks(&conn, &conflict_files)?;

        let lease_expires_at = input
            .now
            .checked_add_secs(input.lease_ttl_secs)
            .ok_or_else(|| StoreError::InvalidLease("lease_expires_at overflow".to_owned()))?;
        let max_expires_at = input
            .now
            .checked_add_secs(input.max_claim_age_secs)
            .ok_or_else(|| StoreError::InvalidLease("max_expires_at overflow".to_owned()))?;

        let holder = input.holder.clone();
        let payload = EventPayload::TaskClaimed(TaskClaimedData {
            claim_id: input.claim_id,
            task_id: input.task_id,
            prd_id: task.prd_id,
            holder: input.holder,
            lease_expires_at,
            max_expires_at,
            conflict_files,
        });
        self.append_and_project_locked(&mut conn, holder, input.now, payload)
    }

    /// Record progress on an active claim (`claimed -> in_progress` or stays `in_progress`).
    pub fn record_progress(&self, input: RecordProgressInput) -> Result<Event, StoreError> {
        let _lock = acquire_sidecar_lock(&self.state_dir)?;
        let mut conn = projection::open_connection(&self.db_path(), false)?;

        let claim = projection::load_claim(&conn, &input.claim_id)?;
        if claim.status != ClaimStatus::Active {
            return Err(StoreError::Transition(
                TransitionError::ClaimInvariantFailed {
                    reason: format!("claim {} is {}, not active", claim.claim_id, claim.status),
                },
            ));
        }
        if input.now >= claim.lease_expires_at || input.now >= claim.max_expires_at {
            return Err(StoreError::ClaimExpired {
                claim_id: claim.claim_id.to_string(),
                expired_at: claim.lease_expires_at.to_rfc3339_z(),
            });
        }

        let ctx = projection::load_task_transition_context(&conn, &input.task_id)?;
        let _ = validate_task_progress(&ctx, &input.claim_id, &input.actor)?;
        let files_touched = projection::normalize_unique_paths(&input.files_touched)?;

        let payload = EventPayload::ClaimProgressRecorded(ClaimProgressRecordedData {
            claim_id: input.claim_id,
            task_id: input.task_id,
            phase: input.phase,
            summary: input.summary,
            files_touched,
        });
        self.append_and_project_locked(&mut conn, input.actor, input.now, payload)
    }

    /// Renew an active claim lease, gated by new progress and hard max-claim-age cutoff.
    pub fn renew_claim(&self, input: RenewClaimInput) -> Result<Event, StoreError> {
        if input.lease_ttl_secs <= 0 {
            return Err(StoreError::InvalidLease(
                "lease_ttl_secs must be positive".to_owned(),
            ));
        }

        let _lock = acquire_sidecar_lock(&self.state_dir)?;
        let mut conn = projection::open_connection(&self.db_path(), false)?;

        let claim = projection::load_claim(&conn, &input.claim_id)?;
        if claim.status != ClaimStatus::Active {
            return Err(StoreError::Transition(
                TransitionError::ClaimInvariantFailed {
                    reason: format!("claim {} is {}, not active", claim.claim_id, claim.status),
                },
            ));
        }
        if claim.holder != input.actor {
            return Err(StoreError::Transition(
                TransitionError::ClaimInvariantFailed {
                    reason: format!(
                        "actor {} cannot renew claim {} held by {}",
                        input.actor, claim.claim_id, claim.holder
                    ),
                },
            ));
        }
        if input.now >= claim.lease_expires_at {
            return Err(StoreError::ClaimExpired {
                claim_id: claim.claim_id.to_string(),
                expired_at: claim.lease_expires_at.to_rfc3339_z(),
            });
        }
        if input.now >= claim.max_expires_at || claim.lease_expires_at >= claim.max_expires_at {
            return Err(StoreError::MaxClaimAgeExceeded {
                claim_id: claim.claim_id.to_string(),
                max_expires_at: claim.max_expires_at.to_rfc3339_z(),
            });
        }
        if claim.last_progress_seq <= claim.last_renewed_progress_seq {
            return Err(StoreError::RenewalRequiresProgress {
                claim_id: claim.claim_id.to_string(),
                last_renewed_progress_seq: claim.last_renewed_progress_seq,
            });
        }

        let requested = input
            .now
            .checked_add_secs(input.lease_ttl_secs)
            .ok_or_else(|| StoreError::InvalidLease("new_lease_expires_at overflow".to_owned()))?;
        let new_lease_expires_at = requested.min(claim.max_expires_at);

        let payload = EventPayload::ClaimRenewed(ClaimRenewedData {
            claim_id: claim.claim_id,
            task_id: claim.task_id,
            new_lease_expires_at,
            progress_seq: claim.last_progress_seq,
        });
        self.append_and_project_locked(&mut conn, input.actor, input.now, payload)
    }

    /// Voluntarily release an active claim and free its conflict locks.
    pub fn release_claim(
        &self,
        claim_id: &ClaimId,
        reason: impl Into<String>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        let _lock = acquire_sidecar_lock(&self.state_dir)?;
        let mut conn = projection::open_connection(&self.db_path(), false)?;
        let claim = projection::load_claim(&conn, claim_id)?;
        if claim.status != ClaimStatus::Active {
            return Err(StoreError::Transition(
                TransitionError::ClaimInvariantFailed {
                    reason: format!("claim {} is {}, not active", claim.claim_id, claim.status),
                },
            ));
        }
        let task = projection::load_task(&conn, &claim.task_id)?;
        if task.status == TaskStatus::Accepted {
            return Err(StoreError::Transition(
                TransitionError::ClaimInvariantFailed {
                    reason: format!(
                        "cannot release claim {} while task {} is accepted; complete the task instead",
                        claim.claim_id, task.task_id
                    ),
                },
            ));
        }

        let payload = EventPayload::ClaimReleased(ClaimReleasedData {
            claim_id: claim.claim_id,
            task_id: claim.task_id,
            reason: reason.into(),
        });
        self.append_and_project_locked(&mut conn, actor, now, payload)
    }

    /// Reap all active claims whose lease or hard max-age cutoff has elapsed at `now`.
    pub fn reap_stale_claims(
        &self,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>, StoreError> {
        let _lock = acquire_sidecar_lock(&self.state_dir)?;
        let mut conn = projection::open_connection(&self.db_path(), false)?;
        let stale = projection::find_stale_active_claims(&conn, now)?;
        let mut events = Vec::with_capacity(stale.len());

        for claim in stale {
            let reason = if now >= claim.max_expires_at {
                format!(
                    "hard max-claim-age cutoff reached ({})",
                    claim.max_expires_at.to_rfc3339_z()
                )
            } else {
                format!("lease expired ({})", claim.lease_expires_at.to_rfc3339_z())
            };
            let payload = EventPayload::ClaimReaped(ClaimReapedData {
                claim_id: claim.claim_id,
                task_id: claim.task_id,
                reason,
            });
            let ev = self.append_and_project_locked(&mut conn, actor.clone(), now, payload)?;
            events.push(ev);
        }

        Ok(events)
    }

    /// Submit completion evidence (`in_progress -> needs_review`) under the strict evidence gate.
    pub fn submit_evidence(
        &self,
        task_id: &TaskId,
        claim_id: &ClaimId,
        evidence: EvidenceBundle,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        let _lock = acquire_sidecar_lock(&self.state_dir)?;
        let mut conn = projection::open_connection(&self.db_path(), false)?;
        let policy = projection::load_policy(&conn)?;
        let claim = projection::load_claim(&conn, claim_id)?;
        if claim.status != ClaimStatus::Active {
            return Err(StoreError::Transition(
                TransitionError::ClaimInvariantFailed {
                    reason: format!("claim {} is {}, not active", claim.claim_id, claim.status),
                },
            ));
        }
        if now >= claim.lease_expires_at || now >= claim.max_expires_at {
            return Err(StoreError::ClaimExpired {
                claim_id: claim.claim_id.to_string(),
                expired_at: claim.lease_expires_at.to_rfc3339_z(),
            });
        }
        let ctx = projection::load_task_transition_context(&conn, task_id)?;
        validate_evidence_submission(&ctx, claim_id, &actor, &evidence, policy)?;

        let payload = EventPayload::EvidenceSubmitted(EvidenceSubmittedData {
            task_id: task_id.clone(),
            claim_id: claim_id.clone(),
            evidence,
        });
        self.append_and_project_locked(&mut conn, actor, now, payload)
    }

    /// Persist a countersigned `VerifiedProof` from independent command re-execution.
    pub fn record_verification(
        &self,
        verified_proof: VerifiedProof,
        verifier_trust: &TrustList,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        let _lock = acquire_sidecar_lock(&self.state_dir)?;
        let mut conn = projection::open_connection(&self.db_path(), false)?;
        let policy = projection::load_policy(&conn)?;
        let ctx = projection::load_task_transition_context(&conn, &verified_proof.task_id)?;
        if ctx.status != TaskStatus::NeedsReview {
            return Err(StoreError::Transition(
                TransitionError::InvalidTaskTransition {
                    from: ctx.status.to_string(),
                    to: "verification_recorded".to_owned(),
                },
            ));
        }
        if ctx.active_claim_id.as_ref() != Some(&verified_proof.claim_id) {
            return Err(StoreError::Transition(
                TransitionError::ClaimInvariantFailed {
                    reason: format!(
                        "VerifiedProof claim {} does not match active claim for {}",
                        verified_proof.claim_id, verified_proof.task_id
                    ),
                },
            ));
        }
        if policy.forbid_self_review
            && ctx.active_claim_holder.as_ref() == Some(&verified_proof.verifier_id)
        {
            return Err(StoreError::Transition(
                TransitionError::SelfReviewForbidden {
                    reviewer: verified_proof.verifier_id.to_string(),
                    holder: verified_proof.verifier_id.to_string(),
                },
            ));
        }
        verify_verified_proof(&verified_proof, verifier_trust).map_err(|problems| {
            StoreError::Transition(TransitionError::ProofVerificationFailed { problems })
        })?;

        let payload = EventPayload::VerificationRecorded(VerificationRecordedData {
            task_id: verified_proof.task_id.clone(),
            claim_id: verified_proof.claim_id.clone(),
            verified_proof,
        });
        self.append_and_project_locked(&mut conn, actor, now, payload)
    }

    /// Apply a signed `AcceptanceProof` (`needs_review -> accepted | rejected`).
    #[allow(clippy::too_many_arguments)]
    pub fn apply_review(
        &self,
        acceptance: AcceptanceProof,
        reviewer_trust: &TrustList,
        verifier_trust: &TrustList,
        authority: Option<&ApprovalAuthority>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        let _lock = acquire_sidecar_lock(&self.state_dir)?;
        let mut conn = projection::open_connection(&self.db_path(), false)?;
        let policy = projection::load_policy(&conn)?;
        let ctx = projection::load_task_transition_context(&conn, &acceptance.task_id)?;
        let submitted_evidence =
            projection::load_evidence_bundle(&conn, &acceptance.task_id, &acceptance.claim_id)?;
        let verified_proof = projection::load_latest_verified_proof(
            &conn,
            &acceptance.task_id,
            &acceptance.claim_id,
        )?;

        let review_input = TaskReviewInput {
            claim_id: &acceptance.claim_id,
            evidence: &submitted_evidence,
            acceptance: &acceptance,
            reviewer_trust,
            verified_proof: verified_proof.as_ref(),
            verifier_trust,
            authority,
        };
        let target_status = validate_task_review(&ctx, &review_input, policy)?;

        let payload = EventPayload::TaskReviewed(TaskReviewedData {
            task_id: acceptance.task_id.clone(),
            claim_id: acceptance.claim_id.clone(),
            acceptance_proof: acceptance,
            target_status,
        });
        self.append_and_project_locked(&mut conn, actor, now, payload)
    }

    /// Finalize an accepted task (`accepted -> done`) and release its conflict locks,
    /// re-verifying the full evidence, `AcceptanceProof`, and `VerifiedProof` chain.
    pub fn complete_task(
        &self,
        task_id: &TaskId,
        claim_id: &ClaimId,
        reviewer_trust: &TrustList,
        verifier_trust: &TrustList,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event, StoreError> {
        let _lock = acquire_sidecar_lock(&self.state_dir)?;
        let mut conn = projection::open_connection(&self.db_path(), false)?;
        let policy = projection::load_policy(&conn)?;
        let ctx = projection::load_task_transition_context(&conn, task_id)?;
        let submitted_evidence = projection::load_evidence_bundle(&conn, task_id, claim_id)?;
        let acceptance = projection::load_latest_acceptance_proof(&conn, task_id, claim_id)?
            .ok_or_else(|| {
                StoreError::Transition(TransitionError::EvidenceGateFailed {
                    reason: format!("no AcceptanceProof recorded for {task_id}/{claim_id}"),
                })
            })?;
        let verified_proof = projection::load_latest_verified_proof(&conn, task_id, claim_id)?;

        let completion_input = TaskCompletionInput {
            claim_id,
            evidence: &submitted_evidence,
            acceptance: &acceptance,
            reviewer_trust,
            verified_proof: verified_proof.as_ref(),
            verifier_trust,
        };
        validate_task_completion(&ctx, &completion_input, policy)?;

        let payload = EventPayload::TaskCompleted(TaskCompletedData {
            task_id: task_id.clone(),
            claim_id: claim_id.clone(),
            acceptance_proof_id: acceptance.id,
        });
        self.append_and_project_locked(&mut conn, actor, now, payload)
    }

    /// Rebuild `state.db` completely from `events.jsonl` while verifying event hash-chain integrity.
    pub fn replay_from_empty(
        state_dir: impl AsRef<Path>,
    ) -> Result<(Self, ReplayReport), StoreError> {
        let dir = state_dir.as_ref().to_path_buf();
        let events_path = dir.join(EVENTS_LOG_FILENAME);
        if !events_path.exists() {
            return Err(StoreError::NotInitialized(dir.display().to_string()));
        }

        let _lock = acquire_sidecar_lock(&dir)?;
        let events = read_and_verify_event_log(&events_path)?;

        let tmp_db = dir.join("state.db.rebuilding");
        cleanup_sqlite_files(&tmp_db)?;

        {
            let mut conn = projection::open_connection(&tmp_db, true)?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            for event in &events {
                projection::apply_event_to_tx(&tx, event)?;
            }
            tx.commit()?;
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        }

        // Remove sidecar WAL/SHM files for temp and destination before atomic rename.
        remove_wal_sidecars(&tmp_db)?;
        let final_db = dir.join(STATE_DB_FILENAME);
        remove_wal_sidecars(&final_db)?;
        fs::rename(&tmp_db, &final_db)?;

        let conn = projection::open_connection(&final_db, false)?;
        let snapshot = projection::build_canonical_snapshot(&conn)?;
        let report = ReplayReport {
            events_replayed: u64::try_from(events.len()).unwrap_or(0),
            last_event_id: snapshot.document.status.last_event_id.clone(),
            state_sha256: snapshot.state_sha256,
        };

        Ok((Self { state_dir: dir }, report))
    }

    /// Read project status summary.
    pub fn status(&self) -> Result<ProjectStatus, StoreError> {
        let conn = projection::open_connection(&self.db_path(), false)?;
        projection::load_status(&conn)
    }

    /// List all PRDs ordered by `prd_id`.
    pub fn list_prds(&self) -> Result<Vec<PrdView>, StoreError> {
        let conn = projection::open_connection(&self.db_path(), false)?;
        projection::list_prds(&conn)
    }

    /// List all tasks ordered by `task_id`.
    pub fn list_tasks(&self) -> Result<Vec<TaskView>, StoreError> {
        let conn = projection::open_connection(&self.db_path(), false)?;
        projection::list_tasks(&conn)
    }

    /// Fetch a single task by ID.
    pub fn get_task(&self, task_id: &TaskId) -> Result<TaskView, StoreError> {
        let conn = projection::open_connection(&self.db_path(), false)?;
        projection::load_task(&conn, task_id)
    }

    /// Fetch a single claim by ID.
    pub fn get_claim(&self, claim_id: &ClaimId) -> Result<ClaimView, StoreError> {
        let conn = projection::open_connection(&self.db_path(), false)?;
        projection::load_claim(&conn, claim_id)
    }

    /// Load author-submitted command proofs for a task/claim (used by `verify`).
    pub fn get_submitted_command_proofs(
        &self,
        task_id: &TaskId,
        claim_id: &ClaimId,
    ) -> Result<Vec<CommandProof>, StoreError> {
        let conn = projection::open_connection(&self.db_path(), false)?;
        projection::load_submitted_command_proofs(&conn, task_id, claim_id)
    }

    /// Load the submitted evidence bundle for a task/claim (used to compute `evidence_digest`).
    pub fn get_evidence_bundle(
        &self,
        task_id: &TaskId,
        claim_id: &ClaimId,
    ) -> Result<EvidenceBundle, StoreError> {
        let conn = projection::open_connection(&self.db_path(), false)?;
        projection::load_evidence_bundle(&conn, task_id, claim_id)
    }

    /// Load the latest `VerifiedProof` recorded for a task/claim, if any.
    pub fn get_latest_verified_proof(
        &self,
        task_id: &TaskId,
        claim_id: &ClaimId,
    ) -> Result<Option<VerifiedProof>, StoreError> {
        let conn = projection::open_connection(&self.db_path(), false)?;
        projection::load_latest_verified_proof(&conn, task_id, claim_id)
    }

    /// List all active cross-PRD file conflict locks ordered by `file_path`.
    pub fn list_conflict_locks(&self) -> Result<Vec<ConflictLockView>, StoreError> {
        let conn = projection::open_connection(&self.db_path(), false)?;
        projection::list_conflict_locks(&conn)
    }

    /// Produce a deterministic canonical snapshot + SHA-256 digest of the entire SQLite projection.
    pub fn canonical_snapshot(&self) -> Result<CanonicalStateSnapshot, StoreError> {
        let conn = projection::open_connection(&self.db_path(), false)?;
        projection::build_canonical_snapshot(&conn)
    }

    /// Append a hash-chained event to `events.jsonl` first (`fsync`), then commit SQLite via `BEGIN IMMEDIATE`.
    fn append_and_project_locked(
        &self,
        conn: &mut Connection,
        actor: ActorId,
        now: Timestamp,
        payload: EventPayload,
    ) -> Result<Event, StoreError> {
        let (last_seq, last_event_id) = projection::load_head(conn)?;
        verify_log_head_matches_db(&self.events_log_path(), last_seq, last_event_id.as_ref())?;
        let next_seq = last_seq
            .checked_add(1)
            .ok_or_else(|| StoreError::CorruptEventLog {
                line: 0,
                reason: "event sequence overflow".to_owned(),
            })?;

        let event = Event::new(next_seq, last_event_id, now, actor, payload)?;
        let mut line = canonical_json_bytes(&event)?;
        line.push(b'\n');

        // Step 1 (Log-First): append to `events.jsonl` and sync before touching SQLite.
        let mut log_file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.events_log_path())?;
        log_file.write_all(&line)?;
        log_file.sync_data()?;

        // Step 2: atomically project into SQLite inside `BEGIN IMMEDIATE`.
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        projection::apply_event_to_tx(&tx, &event)?;
        tx.commit()?;

        Ok(event)
    }
}

fn verify_log_head_matches_db(
    events_path: &Path,
    db_last_seq: u64,
    db_last_event_id: Option<&EventId>,
) -> Result<(), StoreError> {
    if !events_path.exists() {
        if db_last_seq == 0 && db_last_event_id.is_none() {
            return Ok(());
        }
        return Err(StoreError::CorruptEventLog {
            line: 0,
            reason: format!(
                "events.jsonl missing while state.db is at seq {db_last_seq}; run replay"
            ),
        });
    }

    let file = File::open(events_path)?;
    let reader = BufReader::new(file);
    let mut last_line: Option<(usize, String)> = None;
    for (idx, line_res) in reader.lines().enumerate() {
        let line = line_res?;
        if !line.trim().is_empty() {
            last_line = Some((idx + 1, line));
        }
    }

    match last_line {
        None => {
            if db_last_seq == 0 && db_last_event_id.is_none() {
                Ok(())
            } else {
                Err(StoreError::CorruptEventLog {
                    line: 0,
                    reason: format!(
                        "events.jsonl is empty while state.db is at seq {db_last_seq}; run replay"
                    ),
                })
            }
        }
        Some((line_no, line)) => {
            let tail: Event =
                serde_json::from_str(&line).map_err(|e| StoreError::CorruptEventLog {
                    line: line_no,
                    reason: format!("corrupt tail event in events.jsonl: {e}"),
                })?;
            if tail.seq != db_last_seq || Some(&tail.id) != db_last_event_id {
                return Err(StoreError::CorruptEventLog {
                    line: line_no,
                    reason: format!(
                        "events.jsonl head (seq={}, id={}) diverges from state.db (seq={db_last_seq}, id={db_last_event_id:?}); run replay_from_empty()",
                        tail.seq, tail.id
                    ),
                });
            }
            Ok(())
        }
    }
}

fn read_and_verify_event_log(events_path: &Path) -> Result<Vec<Event>, StoreError> {
    let file = File::open(events_path)?;
    let reader = BufReader::new(file);
    let mut events = Vec::new();
    let mut expected_seq = 1u64;
    let mut prev_id: Option<EventId> = None;

    for (idx, line_res) in reader.lines().enumerate() {
        let line_no = idx + 1;
        let line = line_res?;
        if line.trim().is_empty() {
            continue;
        }
        let event: Event =
            serde_json::from_str(&line).map_err(|e| StoreError::CorruptEventLog {
                line: line_no,
                reason: format!("invalid event JSON: {e}"),
            })?;

        if event.seq != expected_seq {
            return Err(StoreError::CorruptEventLog {
                line: line_no,
                reason: format!(
                    "non-monotonic sequence: expected {expected_seq}, got {}",
                    event.seq
                ),
            });
        }
        if event.parent_id != prev_id {
            return Err(StoreError::CorruptEventLog {
                line: line_no,
                reason: format!(
                    "broken parent_id chain: expected {:?}, got {:?}",
                    prev_id, event.parent_id
                ),
            });
        }
        let recomputed_id = Event::compute_id(
            event.seq,
            event.parent_id.as_ref(),
            event.timestamp,
            &event.actor,
            &event.payload,
        )
        .map_err(|e| StoreError::CorruptEventLog {
            line: line_no,
            reason: format!("failed to recompute EventId: {e}"),
        })?;
        if recomputed_id != event.id {
            return Err(StoreError::CorruptEventLog {
                line: line_no,
                reason: format!(
                    "EventId digest mismatch: expected {}, got {}",
                    recomputed_id, event.id
                ),
            });
        }

        prev_id = Some(event.id.clone());
        expected_seq = expected_seq.saturating_add(1);
        events.push(event);
    }

    Ok(events)
}

fn cleanup_sqlite_files(db_path: &Path) -> Result<(), StoreError> {
    if db_path.exists() {
        fs::remove_file(db_path)?;
    }
    remove_wal_sidecars(db_path)
}

fn remove_wal_sidecars(db_path: &Path) -> Result<(), StoreError> {
    let base = db_path.as_os_str().to_string_lossy();
    for suffix in ["-wal", "-shm"] {
        let sidecar = PathBuf::from(format!("{base}{suffix}"));
        if sidecar.exists() {
            fs::remove_file(sidecar)?;
        }
    }
    Ok(())
}
