use super::*;
use TaskStatus::*;

#[derive(Clone, Debug)]
pub struct ClaimTaskInput {
    pub task_id: TaskId,
    pub claim_id: ClaimId,
    pub holder: ActorId,
    pub lease_ttl_secs: i64,
    pub max_claim_age_secs: i64,
    pub identity: ClaimIdentity,
    pub now: Timestamp,
}
#[derive(Clone, Debug)]
pub struct RecordProgressInput {
    pub claim_id: ClaimId,
    pub task_id: TaskId,
    pub actor: ActorId,
    pub expected_generation: Option<u64>,
    pub session_id: Option<String>,
    pub phase: String,
    pub summary: String,
    pub files_touched: Vec<String>,
    pub now: Timestamp,
}
#[derive(Clone, Debug)]
pub struct RenewClaimInput {
    pub claim_id: ClaimId,
    pub actor: ActorId,
    pub expected_generation: Option<u64>,
    pub session_id: Option<String>,
    pub lease_ttl_secs: i64,
    pub now: Timestamp,
}
#[derive(Clone, Debug)]
pub struct ReopenClaimInput {
    pub lease_ttl_secs: i64,
    pub max_age_secs: i64,
    pub session_id: Option<String>,
    pub branch: Option<String>,
    pub git_context: Option<ClaimGitContext>,
    pub host: Option<HostAttribution>,
}
#[derive(Debug)]
pub struct ClaimPrecondition {
    pub task: TaskView,
    pub board_head: Option<Head>,
}
#[derive(Debug)]
pub struct ClaimPreparation {
    file: File,
    root: PathBuf,
    id: TaskId,
    release: Option<ClaimId>,
    expected: Option<ClaimPrecondition>,
    live: bool,
}
impl ClaimPreparation {
    pub fn require_unchanged(&mut self, expected: ClaimPrecondition) {
        self.expected = Some(expected)
    }
    pub fn acknowledge_release(&mut self, id: ClaimId) {
        self.release = Some(id)
    }
}
impl Drop for ClaimPreparation {
    fn drop(&mut self) {
        drop(self.file.unlock())
    }
}

fn timestamp(now: Timestamp, live: bool) -> Timestamp {
    if live { now.max(Timestamp::now()) } else { now }
}
pub(super) fn expires(now: Timestamp, duration: i64, field: &str) -> Result<Timestamp> {
    now.checked_add_secs(duration)
        .ok_or_else(|| Error::InvalidLease(format!("{field} overflow")))
}
pub(super) fn illegal(from: TaskStatus, to: TaskStatus) -> Error {
    TransitionError::InvalidTaskTransition {
        from: from.to_string(),
        to: to.to_string(),
    }
    .into()
}
pub(super) fn require_reason<'a>(
    label: &str,
    value: &'a str,
    target: TaskStatus,
) -> Result<&'a str> {
    let reason = value.trim();
    if reason.is_empty() {
        return Err(TransitionError::ReasonRequired {
            target: target.to_string(),
        }
        .into());
    }
    safe(label, reason, 1, 2048)?;
    Ok(reason)
}
impl ClaimView {
    pub(super) fn active(&self) -> Result<()> {
        if self.status != ClaimStatus::Active {
            return Err(invariant(format!(
                "claim {} is {}, not active",
                self.claim_id, self.status
            )));
        }
        Ok(())
    }
    pub(super) fn belongs(&self, task: &TaskId) -> Result<()> {
        if task != &self.task_id {
            return Err(invariant(format!(
                "claim {} belongs to task {}, not {task}",
                self.claim_id, self.task_id
            )));
        }
        Ok(())
    }
    pub(super) fn current(&self, now: Timestamp) -> Result<()> {
        if now >= self.lease_expires_at || now >= self.max_expires_at {
            return Err(Error::ClaimExpired {
                claim_id: self.claim_id.to_string(),
                expired_at: self.lease_expires_at.to_rfc3339_z(),
            });
        }
        Ok(())
    }
    pub(super) fn owned(&self, actor: &ActorId, verb: &str) -> Result<()> {
        if actor != &self.holder {
            return Err(invariant(format!(
                "actor {actor} cannot {verb} claim {} held by {}",
                self.claim_id, self.holder
            )));
        }
        Ok(())
    }
    pub(super) fn session(&self, id: Option<&str>) -> Result<()> {
        verify_claim_discriminator(self, None, self.session_id.as_ref().and(id))
    }
    fn reaped(self, now: Timestamp) -> Change {
        let (why, time) = if now < self.max_expires_at {
            ("lease expired", self.lease_expires_at)
        } else {
            ("hard max-claim-age cutoff reached", self.max_expires_at)
        };
        Change::ClaimReaped(ClaimReapedData {
            task_id: self.task_id,
            claim_id: self.claim_id,
            reason: format!("{why} ({})", time.to_rfc3339_z()),
        })
    }
    pub(super) fn released(&self, reason: impl Into<String>, forced: bool) -> Change {
        Change::ClaimReleased(ClaimReleasedData {
            task_id: self.task_id.clone(),
            claim_id: self.claim_id.clone(),
            reason: reason.into(),
            forced,
        })
    }
    fn resume(
        &self,
        db: &mut Connection,
        task: &TaskView,
        actor: &ActorId,
        now: Timestamp,
    ) -> Result<Vec<Change>> {
        check_resume_eligibility(db, self, task)?;
        let mut blockers = BTreeSet::new();
        visit_claim_conflicts(
            db,
            task,
            &self.conflict_files,
            &self.conflict_groups,
            now,
            |hit| {
                if hit.stale_reapable {
                    blockers.insert(hit.claim_id);
                }
                Ok(())
            },
        )?;
        if blockers.is_empty() && self.git_context.is_none() {
            check_resume_reservations(db, self, task, now)?;
            return Ok(vec![]);
        }
        let stale = view::find_stale_active_claims(db, now)?;
        let changes: Vec<_> = stale
            .into_iter()
            .filter(|other| {
                blockers.contains(&other.claim_id)
                    || self
                        .git_context
                        .as_ref()
                        .zip(other.git_context.as_ref())
                        .is_some_and(|(own, theirs)| {
                            view::checkout_overlaps(
                                &own.repository_id,
                                own.worktree_root.as_ref(),
                                self.branch.as_deref(),
                                theirs,
                                other.branch.as_deref(),
                            )
                        })
            })
            .map(|row| row.reaped(now))
            .collect();
        let trial = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let (mut seq, mut parent) = view::load_head(&trial)?;
        for change in &changes {
            seq = seq.checked_add(1).ok_or(Error::ClaimPreparationChanged)?;
            let record = Event::new(seq, parent, now, actor.clone(), change.clone())?;
            view::apply_event_to_tx(&trial, &record)?;
            parent = Some(record.id)
        }
        check_resume_reservations(&trial, self, task, now)?;
        trial.rollback()?;
        Ok(changes)
    }
}
fn unused_claim(db: &Connection, id: &ClaimId) -> Result<()> {
    if db
        .prepare_cached("select 1 from claims where claim_id=?")?
        .exists([id.as_str()])?
    {
        return Err(Error::AlreadyExists {
            kind: "Claim",
            id: id.to_string(),
        });
    }
    Ok(())
}
enum Renewal {
    Active,
    Resume,
    Work,
    Hook,
}
enum Isolation {
    Local,
    Checkout(u64, Option<ClaimGitContext>),
    Reject,
}
fn may_reap(status: TaskStatus) -> bool {
    matches!(status, Ready | Claimed | InProgress | NeedsReview)
}
impl Store {
    fn preparation(&self, task: &TaskId, wait: bool, live: bool) -> Result<ClaimPreparation> {
        validate_native_state_path(&self.root)?;
        let hash = sha256_hex(task.as_str().as_bytes());
        let path = self.root.join(format!("claim-{hash:.3}.lock"));
        let (file, _) = open_regular_file(&path, RegularOpenMode::ReadWriteOrCreate)?;
        if wait {
            file.lock()?
        } else {
            file.try_lock().map_err(|e| match e {
                fs::TryLockError::Error(err) => Error::Io(err),
                fs::TryLockError::WouldBlock => Error::ClaimPreparationChanged,
            })?
        }
        Ok(ClaimPreparation {
            file,
            root: self.root.clone(),
            id: task.clone(),
            release: None,
            expected: None,
            live,
        })
    }
    pub fn lock_claim_preparation(&self, task: &TaskId) -> Result<ClaimPreparation> {
        self.preparation(task, true, false)
    }
    pub fn prepare_live_claim(&self, task: &TaskId) -> Result<ClaimPreparation> {
        self.preparation(task, true, true)
    }
    pub fn claim_task(&self, input: ClaimTaskInput) -> Result<Event> {
        self.claim_task_with_branch(input, None)
    }
    pub fn claim_task_with_branch(
        &self,
        input: ClaimTaskInput,
        branch: Option<String>,
    ) -> Result<Event> {
        self.claim_task_with_host(input, branch, HostAttribution::default())
    }
    pub fn claim_task_with_host(
        &self,
        input: ClaimTaskInput,
        branch: Option<String>,
        host: HostAttribution,
    ) -> Result<Event> {
        host.validate()?;
        let prepared = self.lock_claim_preparation(&input.task_id)?;
        self.reserve(input, branch, Isolation::Local, &prepared, host)
    }
    pub fn claim_prepared_task(
        &self,
        input: ClaimTaskInput,
        branch: Option<String>,
        context: Option<ClaimGitContext>,
        expected: u64,
        prepared: &ClaimPreparation,
    ) -> Result<Event> {
        self.claim_prepared_task_with_host(
            input,
            branch,
            context,
            expected,
            prepared,
            HostAttribution::default(),
        )
    }
    pub fn claim_prepared_task_with_host(
        &self,
        input: ClaimTaskInput,
        branch: Option<String>,
        context: Option<ClaimGitContext>,
        expected: u64,
        prepared: &ClaimPreparation,
        host: HostAttribution,
    ) -> Result<Event> {
        self.reserve(
            input,
            branch,
            Isolation::Checkout(expected, context),
            prepared,
            host,
        )
    }
    pub fn reject_unprepared_claim(
        &self,
        input: ClaimTaskInput,
        prepared: &ClaimPreparation,
    ) -> Result<Event> {
        self.reserve(
            input,
            None,
            Isolation::Reject,
            prepared,
            HostAttribution::default(),
        )
    }
    fn reserve(
        &self,
        input: ClaimTaskInput,
        branch: Option<String>,
        isolation: Isolation,
        prepared: &ClaimPreparation,
        host: HostAttribution,
    ) -> Result<Event> {
        host.validate()?;
        if prepared.id != input.task_id || prepared.root != self.root {
            return Err(Error::InvalidLease(
                "claim preparation belongs to a different task or project".into(),
            ));
        }
        let task = &input.task_id;
        self.run_locked_mutation(
            &input.holder,
            "task_claimed",
            task.as_str(),
            input.now,
            |guard, db| {
                let now = timestamp(input.now, prepared.live);
                validate_lease_window(input.lease_ttl_secs, input.max_claim_age_secs)?;
                let identity = input.identity.validate_and_normalize()?;
                let branch = normalize_optional_branch(branch.as_deref())?;
                unused_claim(db, &input.claim_id)?;
                let original = view::load_task(db, task)?;
                if let Some(seen) = &prepared.expected {
                    if seen.task != original {
                        return Err(Error::ClaimPreparationChanged);
                    }
                    if let Some(head) = &seen.board_head
                        && head != &view::load_events_index_head(db)?
                    {
                        return Err(Error::ClaimPreparationChanged);
                    }
                }
                if may_reap(original.status) {
                    self.reap(guard, db, &input.holder, now, false)?;
                }
                let trial = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                unused_claim(&trial, &input.claim_id)?;
                let row = view::load_task(&trial, task)?;
                if !may_reap(row.status) && row.status != Accepted {
                    validate_task_claim(&view::load_task_transition_context(&trial, task)?)?
                }
                let conflict_files = view::normalize_unique_paths(&row.conflict_files)?;
                let conflict_groups = normalize_unique_conflict_groups(&row.conflict_groups)?;
                check_claim_contention(&trial, &row, &conflict_files, &conflict_groups, now)?;
                validate_task_claim(&view::load_task_transition_context(&trial, task)?)?;
                let generation = next_task_generation(&trial, task)?;
                if generation > 1 || prepared.release.is_some() {
                    verify_handoff(
                        &trial,
                        &row,
                        &input.holder,
                        identity.session_id.as_deref(),
                        prepared.release.as_ref(),
                    )?
                }
                let git_context = match isolation {
                    Isolation::Reject => return Err(Error::ClaimPreparationChanged),
                    Isolation::Local => None,
                    Isolation::Checkout(expected_generation, context) => {
                        if expected_generation != generation {
                            return Err(Error::ClaimGenerationMismatch {
                                task_id: task.to_string(),
                                claim_id: input.claim_id.to_string(),
                                expected_generation,
                                actual_generation: generation,
                            });
                        }
                        if let Some(git) = &context {
                            view::check_checkout_available(&trial, git, branch.as_deref())?
                        }
                        context
                    }
                };
                trial.finish()?;
                let lease = TaskClaimedData {
                    task_id: task.clone(),
                    prd_id: row.prd_id,
                    claim_id: input.claim_id,
                    holder: input.holder.clone(),
                    generation,
                    conflict_files,
                    conflict_groups,
                    harness_name: identity.harness_name,
                    session_id: identity.session_id,
                    session_tag: identity.session_tag,
                    worktree_kind: identity.worktree_kind,
                    branch,
                    git_context,
                    host_id: host.host_id,
                    os: host.os,
                    arch: host.arch,
                    lease_expires_at: expires(now, input.lease_ttl_secs, "lease_expires_at")?,
                    max_expires_at: expires(now, input.max_claim_age_secs, "max_expires_at")?,
                };
                self.append_and_project_locked(
                    guard,
                    db,
                    input.holder.clone(),
                    now,
                    Change::TaskClaimed(lease),
                )
            },
        )
    }
    pub fn reap_stale_claims(&self, actor: ActorId, now: Timestamp) -> Result<Vec<Event>> {
        self.run_locked_mutation(&actor, "claim_reaped", "*", now, |guard, db| {
            self.reap(guard, db, &actor, now, true)
        })
    }
    pub(super) fn reap(
        &self,
        guard: &SidecarLockGuard,
        db: &mut Connection,
        actor: &ActorId,
        now: Timestamp,
        explicit: bool,
    ) -> Result<Vec<Event>> {
        let expired = view::find_stale_active_claims(db, now)?;
        if explicit && expired.is_empty() {
            self.append_audit_locked(
                guard,
                &AuditRecord::new(
                    actor,
                    now,
                    AuditKind::IdempotentNoOp,
                    "claim_reaped",
                    "*",
                    "no stale active claims to reap",
                ),
            )?
        }
        expired
            .into_iter()
            .map(|entry| {
                self.append_and_project_locked(guard, db, actor.clone(), now, entry.reaped(now))
            })
            .collect()
    }
    pub fn release_claim(
        &self,
        id: &ClaimId,
        reason: impl Into<String>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        self.release(id, reason.into(), actor, now, false)
    }
    pub fn force_release_claim(
        &self,
        id: &ClaimId,
        reason: impl Into<String>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        self.release(id, reason.into(), actor, now, true)
    }
    fn release(
        &self,
        id: &ClaimId,
        reason: String,
        actor: ActorId,
        now: Timestamp,
        force: bool,
    ) -> Result<Event> {
        self.single(&actor, now, "claim_released", id.as_str(), |db| {
            let row = view::load_claim(db, id)?;
            row.active()?;
            if view::load_task(db, &row.task_id)?.status == Accepted {
                return Err(invariant(format!(
                    "cannot release claim {id} while task {} is accepted; complete the task instead",
                    row.task_id
                )));
            }
            if force {
                validate_forced_release_reason(&reason)?
            } else {
                row.owned(&actor, "release")?
            }
            Ok(row.released(reason, force))
        })
    }
    pub fn resume_claimed_task(
        &self,
        task: &TaskId,
        id: &ClaimId,
        actor: ActorId,
        session: Option<&str>,
        now: Timestamp,
    ) -> Result<Event> {
        self.run_locked_mutation(
            &actor,
            "task_status_changed",
            task.as_str(),
            now,
            |guard, db| {
                let ctx = view::load_task_transition_context(db, task)?;
                if ctx.active_claim_id.as_ref() != Some(id)
                    || ctx.active_claim_holder.as_ref() != Some(&actor)
                {
                    return Err(Error::ClaimPreparationChanged);
                }
                let row = view::load_claim(db, id)?;
                row.session(session)?;
                let time = timestamp(now, true);
                row.current(time)?;
                validate_task_status_transition(&ctx, InProgress, None, view::load_policy(db)?)?;
                self.append_and_project_locked(
                    guard,
                    db,
                    actor.clone(),
                    time,
                    moved(task, ctx.status, InProgress, None),
                )
            },
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn block_claimed_task(
        &self,
        task: &TaskId,
        id: &ClaimId,
        reason: &str,
        forced: bool,
        session: Option<&str>,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Vec<Event>> {
        let text = require_reason("block reason", reason, Blocked)?;
        self.batch(&actor, now, "block_claimed_task", task.as_str(), |db| {
            let row = view::load_task(db, task)?;
            if !matches!(row.status, Claimed | InProgress) {
                return Err(illegal(row.status, Blocked));
            }
            if row.active_claim_id.as_ref() != Some(id) {
                return Err(Error::ClaimPreparationChanged);
            }
            let claim = view::load_claim(db, id)?;
            if !forced {
                claim.owned(&actor, "block")?;
                claim.session(session)?
            }
            let mut changes = cancel_checks(db, task, &BTreeSet::new())?;
            changes.extend([
                claim.released(text, forced),
                moved(task, Ready, Blocked, Some(text.into())),
            ]);
            Ok(changes)
        })
    }
    pub fn reopen_blocked_task(
        &self,
        task: &TaskId,
        reason: &str,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        self.return_to_ready(task, reason, actor, now, Blocked, "reopen_blocked_task")
    }
    pub fn reject_done_task(
        &self,
        task: &TaskId,
        reason: &str,
        actor: ActorId,
        now: Timestamp,
    ) -> Result<Event> {
        self.return_to_ready(task, reason, actor, now, Done, "reject_done_task")
    }
    fn return_to_ready(
        &self,
        task: &TaskId,
        reason: &str,
        actor: ActorId,
        now: Timestamp,
        from: TaskStatus,
        action: &'static str,
    ) -> Result<Event> {
        let label = if from == Blocked {
            "reopen reason"
        } else {
            "reject reason"
        };
        let text = require_reason(label, reason, Ready)?;
        self.single(&actor, now, action, task.as_str(), |db| {
            let status = view::load_task(db, task)?.status;
            if status != from {
                return Err(illegal(status, Ready));
            }
            Ok(moved(task, from, Ready, Some(text.into())))
        })
    }
}

impl Store {
    pub fn record_progress(&self, input: RecordProgressInput) -> Result<Event> {
        self.progress(input, false)
    }
    pub fn record_live_progress(&self, input: RecordProgressInput) -> Result<Event> {
        self.progress(input, true)
    }
    fn progress(&self, input: RecordProgressInput, live: bool) -> Result<Event> {
        self.run_locked_mutation(
            &input.actor,
            "claim_progress_recorded",
            input.claim_id.as_str(),
            input.now,
            |guard, db| {
                let now = timestamp(input.now, live);
                working(
                    db,
                    &input.task_id,
                    &input.claim_id,
                    &input.actor,
                    now,
                    input.expected_generation,
                    input.session_id.as_deref(),
                )?;
                let data = ClaimProgressRecordedData {
                    task_id: input.task_id,
                    claim_id: input.claim_id.clone(),
                    phase: input.phase,
                    summary: input.summary,
                    files_touched: view::normalize_unique_paths(&input.files_touched)?,
                };
                self.append_and_project_locked(
                    guard,
                    db,
                    input.actor.clone(),
                    now,
                    Change::ClaimProgressRecorded(data),
                )
            },
        )
    }
    pub fn attest_progress(&self, input: AttestProgressInput) -> Result<Event> {
        self.attest(input, false)
    }
    pub fn attest_live_progress(&self, input: AttestProgressInput) -> Result<Event> {
        self.attest(input, true)
    }
    fn attest(&self, input: AttestProgressInput, live: bool) -> Result<Event> {
        self.run_locked_mutation(
            &input.actor,
            "progress_attested",
            input.claim_id.as_str(),
            input.now,
            |guard, db| {
                let now = timestamp(input.now, live);
                let (context_sha256, summary) = validate_attestation_fields(
                    input.generation,
                    &input.context_sha256,
                    &input.summary,
                )?;
                working(
                    db,
                    &input.task_id,
                    &input.claim_id,
                    &input.actor,
                    now,
                    Some(input.generation),
                    input.session_id.as_deref(),
                )?;
                let data = ProgressAttestedData {
                    task_id: input.task_id,
                    claim_id: input.claim_id.clone(),
                    context_sha256,
                    summary,
                    generation: input.generation,
                };
                self.append_and_project_locked(
                    guard,
                    db,
                    input.actor.clone(),
                    now,
                    Change::ProgressAttested(data),
                )
            },
        )
    }
    pub fn renew_claim(&self, input: RenewClaimInput) -> Result<RenewalOutcome> {
        self.renew(input, Renewal::Active)
    }
    pub fn renew_or_resume_live_claim(&self, input: RenewClaimInput) -> Result<RenewalOutcome> {
        self.renew(input, Renewal::Resume)
    }
    pub fn resume_for_work(&self, input: RenewClaimInput) -> Result<RenewalOutcome> {
        self.renew(input, Renewal::Work)
    }
    pub fn try_renew_from_hook(&self, input: RenewClaimInput) -> Result<RenewalOutcome> {
        self.renew(input, Renewal::Hook)
    }
    fn renew(&self, input: RenewClaimInput, mode: Renewal) -> Result<RenewalOutcome> {
        let live = !matches!(mode, Renewal::Active);
        let work = matches!(mode, Renewal::Work | Renewal::Hook);
        let wait = !matches!(mode, Renewal::Hook);
        let id = &input.claim_id;
        let _preparation = if live {
            Some(self.preparation(&self.get_claim(id)?.task_id, wait, false)?)
        } else {
            None
        };
        let actor = &input.actor;
        self.run_locked_mutation(actor, "claim_renewed", id.as_str(), input.now, |guard, db| {
            let now = timestamp(input.now, live);
            if input.lease_ttl_secs <= 0 {
                return Err(Error::InvalidLease("lease_ttl_secs must be positive".into()));
            }
            let claim = view::load_claim(db, id)?;
            let expired = claim.status == ClaimStatus::Expired;
            let resuming = live && now >= claim.lease_expires_at;
            if !expired || !resuming {
                claim.active()?
            }
            let task = view::load_task(db, &claim.task_id)?;
            if !expired && task.active_claim_id.as_ref() != Some(id) {
                return Err(Error::ClaimPreparationChanged);
            }
            if matches!(task.status, Accepted | Done | Closed) {
                return Err(invariant(format!(
                    "cannot renew claim {id} while task {} is {}",
                    task.task_id, task.status
                )));
            }
            claim.owned(actor, "renew")?;
            verify_claim_discriminator(&claim, input.expected_generation, input.session_id.as_deref())?;
            if !live && now >= claim.lease_expires_at {
                claim.current(now)?
            }
            if now.max(claim.lease_expires_at) >= claim.max_expires_at {
                return Err(Error::MaxClaimAgeExceeded {
                    claim_id: id.to_string(),
                    max_expires_at: claim.max_expires_at.to_rfc3339_z(),
                });
            }
            if work {
                let status = if expired { view::resumed_task_status(db, &claim)? } else { task.status };
                if !matches!(status, Claimed | InProgress) {
                    return Err(illegal(status, InProgress));
                }
            }
            let progress_seq = claim.last_progress_seq;
            let last_renewed_progress_seq = claim.last_renewed_progress_seq;
            if !resuming && progress_seq <= last_renewed_progress_seq {
                let reason = format!(
                    "no observed file progress or pending generation-bound attestation since sequence {}",
                    last_renewed_progress_seq
                );
                let audit = AuditRecord::new(
                    actor,
                    now,
                    AuditKind::IdempotentNoOp,
                    "claim_renewed",
                    id.as_str(),
                    &reason,
                );
                self.append_audit_locked(guard, &audit)?;
                return Ok(RenewalOutcome::NoOp {
                    claim_id: id.clone(),
                    lease_expires_at: claim.lease_expires_at,
                    last_renewed_progress_seq,
                    reason,
                });
            }
            let new_lease_expires_at = expires(now, input.lease_ttl_secs, "new_lease_expires_at")?
                .clamp(claim.lease_expires_at, claim.max_expires_at);
            let mut changes = if expired { claim.resume(db, &task, actor, now)? } else { vec![] };
            changes.push(Change::ClaimRenewed(ClaimRenewedData {
                claim_id: id.clone(),
                task_id: task.task_id,
                progress_seq,
                new_lease_expires_at,
            }));
            let mut events = self.append_and_project_batch_locked(guard, db, actor.clone(), now, changes)?;
            Ok(RenewalOutcome::Renewed {
                event: Box::new(events.pop().ok_or(Error::ClaimPreparationChanged)?),
                progress_seq,
                new_lease_expires_at,
                renewed_count: claim.renewed_count.saturating_add(1),
            })
        })
    }
}
fn working(
    db: &Connection,
    task: &TaskId,
    id: &ClaimId,
    actor: &ActorId,
    now: Timestamp,
    generation: Option<u64>,
    session: Option<&str>,
) -> Result<()> {
    let row = view::load_claim(db, id)?;
    row.active()?;
    row.belongs(task)?;
    verify_claim_discriminator(&row, generation, session)?;
    row.current(now)?;
    validate_task_progress(&view::load_task_transition_context(db, task)?, id, actor)?;
    Ok(())
}
