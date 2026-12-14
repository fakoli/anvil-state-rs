//! Shared Git isolation and lease actions. The store rechecks authority under
//! the writer lock. Preflight here supplies diagnostics and avoids Git side effects.
use std::path::{Path, PathBuf};

use anvil_core::{
    ActorId, AnvilConfig, ClaimGitContext, ClaimId, ClaimStatus, Event, PrdId, TaskId, TaskStatus,
    Timestamp, WorktreeKind, sha256_hex,
};
use anvil_git::{
    ClaimIsolationInput, ClaimIsolationMode, ClaimWorktreeRequest, GitCommandConfig, GitError,
    GitRepo, PreparedClaimWorktree, PriorClaimWorktree, prepare_claim_worktree,
    rollback_created_claim_worktree, worktree::available_claim_checkout,
};
use anvil_store::{
    ClaimIdentity, ClaimTaskInput, ClaimView, ReadOnlyStore, RenewClaimInput, RenewalOutcome,
    Store, StoreError, TaskView, claims::ForcedRelease, validate_lease_window,
    verify_claim_discriminator,
};

use crate::{Refusal, RefusalKind};

#[derive(Debug)]
pub struct ClaimRequest<'a> {
    pub task_id: TaskId,
    pub holder: ActorId,
    pub claim_id: Option<ClaimId>,
    pub acknowledge_release: Option<ClaimId>,
    pub identity: ClaimIdentity,
    pub ttl_secs: Option<i64>,
    pub max_age_secs: Option<i64>,
    pub config: &'a AnvilConfig,
    pub now: Timestamp,
    pub working_dir: &'a Path,
    pub mode: ClaimIsolationMode,
    pub worktree_path: Option<PathBuf>,
    pub base_ref: Option<String>,
    pub worktree_kind: Option<WorktreeKind>,
}

#[derive(Debug)]
pub struct ClaimResult {
    pub unplanned: bool,
    pub event: Event,
    pub claim: ClaimView,
    pub worktree: Option<PreparedClaimWorktree>,
}

fn invalid_input(detail: impl Into<String>) -> Refusal {
    Refusal::new(RefusalKind::InvalidInput).with_detail(detail)
}

#[derive(Debug, Default)]
pub struct CheckoutOptions<'a> {
    pub mode: ClaimIsolationMode,
    pub worktree_path: Option<&'a Path>,
    pub worktree_kind: Option<WorktreeKind>,
    pub base_ref: Option<&'a str>,
}

/// Select from one consistent read. No lease is consumed or reaped here.
/// A claim must repeat preflight and recheck under the writer lock.
pub fn next(
    state_dir: &Path,
    prd: Option<&PrdId>,
    actor: &ActorId,
    session_id: Option<&str>,
    now: Timestamp,
    working_dir: &Path,
) -> Result<Option<TaskView>, Refusal> {
    next_with_checkout(
        state_dir,
        prd,
        actor,
        session_id,
        now,
        working_dir,
        CheckoutOptions::default(),
    )
}

pub fn next_with_checkout(
    state_dir: &Path,
    prd: Option<&PrdId>,
    actor: &ActorId,
    session_id: Option<&str>,
    now: Timestamp,
    working_dir: &Path,
    checkout: CheckoutOptions<'_>,
) -> Result<Option<TaskView>, Refusal> {
    let reader = ReadOnlyStore::open_consistent_read(state_dir)?;
    let mut tasks = reader.list_tasks()?;
    tasks.retain(|task| {
        prd.is_none_or(|id| id == &task.prd_id)
            && matches!(
                task.status,
                TaskStatus::Ready
                    | TaskStatus::Claimed
                    | TaskStatus::InProgress
                    | TaskStatus::NeedsReview
            )
    });
    // The projection already orders ties by task ID. Keep that order stable.
    tasks.sort_by_key(|task| (std::cmp::Reverse(task.priority), task.created_at));
    let reservations = reader
        .list_blocking_claims(now)?
        .into_iter()
        .filter_map(|claim| Some((claim.git_context?, claim.branch)))
        .collect::<Vec<_>>();
    let repo = match GitRepo::discover(working_dir) {
        Ok(repo) => Some(repo),
        Err(GitError::NotARepository { .. }) => None,
        Err(error) => return Err(error.into()),
    };
    // An override can reject a single checkout (for example, HEAD on a
    // resumed branch) or all of them. Keep a useful diagnostic on exhaustion.
    let mut checkout_error = None;
    for task in tasks {
        let availability = reader.claim_availability(&task, actor, session_id, now)?;
        if !availability.transition_allowed || availability.handoff.is_some() {
            continue;
        }
        let previous = previous_worktree(&reader, availability.latest, now)?;
        match checkout_available(repo.as_ref(), &task, previous, &reservations, &checkout) {
            Ok(true) => return Ok(Some(task)),
            Ok(false) => continue,
            Err(error)
                if matches!(
                    error.kind,
                    RefusalKind::InvalidInput
                        | RefusalKind::InvalidGitRevision
                        | RefusalKind::WorktreeAlreadyExists
                ) =>
            {
                checkout_error.get_or_insert(error);
            }
            Err(error) => return Err(error),
        }
    }
    checkout_error.map_or(Ok(None), Err)
}

// A claim resumes a managed worktree before considering the
// caller's checkout. Plan the target without fetching or changing Git state.
fn checkout_available(
    repo: Option<&GitRepo>,
    task: &TaskView,
    previous: Option<PriorClaimWorktree>,
    reservations: &[(ClaimGitContext, Option<String>)],
    checkout: &CheckoutOptions<'_>,
) -> Result<bool, Refusal> {
    let Some(repo) = repo else {
        if checkout.mode != ClaimIsolationMode::Auto
            || checkout.base_ref.is_some()
            || checkout
                .worktree_kind
                .is_some_and(|kind| kind != WorktreeKind::Primary)
        {
            return Err(invalid_input(
                "These checkout options require a Git repository.",
            ));
        }
        return Ok(previous.is_none());
    };
    let mut request = ClaimWorktreeRequest::new(ClaimIsolationInput {
        task_id: task.task_id.clone(),
        task_title: task.title.clone(),
        mode: checkout.mode,
        custom_worktree_path: checkout.worktree_path.map(Path::to_path_buf),
    });
    request.previous = previous;
    request.base_ref = checkout.base_ref.map(str::to_owned);
    let Some(plan) = available_claim_checkout(repo, &request)? else {
        return Ok(false);
    };
    if checkout
        .worktree_kind
        .is_some_and(|kind| kind != plan.target_worktree_kind)
    {
        return Err(kind_mismatch(plan.target_worktree_kind));
    }
    if let Some(branch) = &plan.branch
        && anvil_store::normalize_branch_name(branch).is_err()
    {
        return Ok(false);
    }
    Ok(!reservations.iter().any(|(other, other_branch)| {
        anvil_store::checkout_overlaps(
            repo.repository_id(),
            plan.target_path.as_os_str(),
            plan.branch.as_deref(),
            other,
            other_branch.as_deref(),
        )
    }))
}

fn previous_worktree(
    reader: &ReadOnlyStore,
    latest: Option<ClaimView>,
    now: Timestamp,
) -> Result<Option<PriorClaimWorktree>, Refusal> {
    // State-only leases count for generation checks but cannot erase custody.
    let checkout = match latest {
        Some(lease) if lease.git_context.is_none() => {
            reader.latest_git_claim_for_task(&lease.task_id)?
        }
        other => other,
    };
    let Some(claim) = checkout.as_ref() else {
        return Ok(None);
    };
    let resumable = match claim.status {
        ClaimStatus::Released | ClaimStatus::Expired | ClaimStatus::Superseded => true,
        ClaimStatus::Active => now >= claim.lease_expires_at || now >= claim.max_expires_at,
        ClaimStatus::Completed => false,
    };
    if !resumable || claim.worktree_kind != Some(WorktreeKind::AnvilManaged) {
        return Ok(None);
    }
    checkout_record(claim).map(Some)
}

pub fn checkout_record(claim: &ClaimView) -> Result<PriorClaimWorktree, Refusal> {
    let (Some(context), Some(branch)) = (&claim.git_context, &claim.branch) else {
        return Err(invalid_input(format!(
            "Cannot verify ownership of the worktree for {}. Inspect the earlier branch and worktree before continuing.",
            claim.task_id
        )));
    };
    Ok(PriorClaimWorktree {
        branch: branch.clone(),
        worktree_root: PathBuf::from(&context.worktree_root),
        repository_id: context.repository_id.clone(),
    })
}

fn kind_mismatch(target_kind: WorktreeKind) -> Refusal {
    invalid_input(format!(
        "This claim requires a {target_kind} worktree. Retry without --worktree-kind."
    ))
}

fn prepare_claim_git_isolation(
    task: &TaskView,
    args: &ClaimRequest<'_>,
    mode: ClaimIsolationMode,
    previous: Option<PriorClaimWorktree>,
    git_config: &GitCommandConfig,
) -> Result<Option<(GitRepo, PreparedClaimWorktree)>, Refusal> {
    let repo = match GitRepo::discover(args.working_dir.canonicalize()?) {
        Ok(repo) => repo,
        Err(GitError::NotARepository { .. })
            if mode == ClaimIsolationMode::Auto
                && args.base_ref.is_none()
                && previous.is_none() =>
        {
            if args
                .worktree_kind
                .is_some_and(|kind| kind != WorktreeKind::Primary)
            {
                return Err(invalid_input(
                    "A linked worktree requires Git. Retry without --worktree-kind.".to_owned(),
                ));
            }
            return Ok(None);
        }
        Err(err) => return Err(err.into()),
    };
    let target_kind = if previous.is_none() && repo.worktree_kind() == WorktreeKind::LinkedHarness {
        WorktreeKind::LinkedHarness
    } else {
        WorktreeKind::AnvilManaged
    };
    if let Some(explicit_kind) = args.worktree_kind
        && explicit_kind != target_kind
    {
        return Err(kind_mismatch(target_kind));
    }

    let mut request = ClaimWorktreeRequest::new(ClaimIsolationInput {
        task_id: task.task_id.clone(),
        task_title: task.title.clone(),
        mode,
        custom_worktree_path: args.worktree_path.clone(),
    });
    request.base_ref = args.base_ref.clone();
    request.previous = previous;
    request.git_config = git_config.clone();
    let prepared = prepare_claim_worktree(&repo, &request)?;
    Ok(Some((repo, prepared)))
}

fn claim_git_context(prepared: &PreparedClaimWorktree) -> Result<ClaimGitContext, Refusal> {
    let worktree_root = prepared
        .worktree_root
        .to_str()
        .ok_or_else(|| invalid_input("The worktree path must be valid UTF-8.".to_owned()))?;
    Ok(ClaimGitContext {
        worktree_root: worktree_root.to_owned(),
        repository_id: prepared.repository_id.clone(),
        start_sha: prepared.start_sha.clone(),
        base_sha: prepared.base_sha.clone(),
    })
}

pub fn claim(store: &Store, args: ClaimRequest<'_>) -> Result<ClaimResult, Refusal> {
    claim_with_precondition(store, args, None)
}

/// A caller confirming a preview must pass the same task used to verify it.
pub fn claim_with_precondition(
    store: &Store,
    args: ClaimRequest<'_>,
    precondition: Option<anvil_store::store::ClaimPrecondition>,
) -> Result<ClaimResult, Refusal> {
    let task_id = args.task_id.clone();
    let holder = args.holder.clone();
    let mode = args.mode;
    let mut preparation = store.prepare_live_claim(&task_id)?;
    let now = args.now.max(Timestamp::now());
    let reader = ReadOnlyStore::open_consistent_read(store.state_dir())?;
    let task = reader.get_task(&task_id)?;
    if let Some(expected) = precondition {
        if expected.task != task {
            return Err(StoreError::ClaimPreparationChanged.into());
        }
        preparation.require_unchanged(expected);
    }
    let claim_id = match &args.claim_id {
        Some(id) => id.clone(),
        None => {
            let seed = format!("{task_id}:{holder}:{}", now.to_rfc3339_z());
            let digest = sha256_hex(seed.as_bytes());
            let short = &digest[..12];
            ClaimId::new(format!("CLM-{short}"))?
        }
    };

    let lease_ttl_secs = args.ttl_secs.unwrap_or(
        i64::try_from(args.config.default_lease_secs)
            .map_err(|_| invalid_input("The configured lease duration is too large."))?,
    );
    let default_max_age = anvil_core::DEFAULT_MAX_CLAIM_AGE_SECS
        .max(lease_ttl_secs)
        .min(lease_ttl_secs.saturating_mul(4));
    let max_claim_age_secs = args.max_age_secs.unwrap_or(default_max_age);
    validate_lease_window(lease_ttl_secs, max_claim_age_secs)?;

    let identity = args.identity.validate_and_normalize()?;
    let mut input = ClaimTaskInput {
        task_id: task_id.clone(),
        claim_id: claim_id.clone(),
        holder,
        lease_ttl_secs,
        max_claim_age_secs,
        identity,
        now,
    };

    let availability = reader.claim_availability(
        &task,
        &args.holder,
        input.identity.session_id.as_deref(),
        now,
    )?;
    let latest = availability.latest;
    let blocker = availability.blocker.as_ref();
    // The displaced holder needs the handoff even when another refusal
    // (a duplicate ID or an overlapping reservation) precludes Git work.
    if let Some(handoff) = availability.handoff {
        if args.acknowledge_release.as_ref() != Some(&handoff.claim_id) || blocker.is_some() {
            let current = blocker
                .filter(|conflict| conflict.task_id == task_id)
                .map(|conflict| conflict.actor.clone());
            let mut refusal = stale_handoff(&args.holder, handoff, current, blocker.is_none());
            if let Some(other) = blocker.filter(|conflict| conflict.task_id != task_id) {
                let detail = format!(
                    "{} {} is blocked by {} on {} ({}).",
                    refusal.detail().unwrap_or_default(),
                    other.resource,
                    other.actor,
                    other.task_id,
                    other.blocking_path.as_deref().unwrap_or(&other.resource)
                );
                refusal = refusal.with_detail(detail).with_holder(other.actor.clone());
            }
            return Err(refusal);
        }
        preparation.acknowledge_release(handoff.claim_id);
    } else if args.acknowledge_release.is_some() {
        return Err(invalid_input(
            "No matching forced release. Retry without --acknowledge-release.",
        ));
    }
    let skip_git = !availability.transition_allowed
        || match reader.get_claim(&claim_id) {
            Ok(_) => true,
            Err(StoreError::NotFound { .. }) => false,
            Err(error) => return Err(error.into()),
        };
    let generation = latest
        .as_ref()
        .map_or(0, |claim| claim.generation)
        .checked_add(1)
        .ok_or_else(|| invalid_input("Claim generation overflow".to_owned()))?;
    let git_config = GitCommandConfig::default();
    let previous = if skip_git {
        None
    } else {
        previous_worktree(&reader, latest, now)?
    };
    drop(reader);
    let git = if skip_git {
        None
    } else {
        prepare_claim_git_isolation(&task, &args, mode, previous, &git_config)?
    };
    let prepared = git.as_ref().map(|(_, prepared)| prepared);
    if let Some(worktree) = prepared {
        input.identity.worktree_kind = Some(worktree.worktree_kind);
    }
    let acquired = if skip_git {
        // If contention cleared after preflight, require a retry with Git preparation.
        store
            .reject_unprepared_claim(input, &preparation)
            .map_err(Refusal::from)
    } else {
        prepared
            .map(claim_git_context)
            .transpose()
            .and_then(|context| {
                let branch = prepared.and_then(|worktree| worktree.branch.clone());
                store
                    .claim_prepared_task(input, branch, context, generation, &preparation)
                    .map_err(Refusal::from)
            })
    };
    let ev = match acquired {
        Ok(ev) => ev,
        Err(primary) => {
            if let Some((repo, prepared)) = &git
                && prepared.created
            {
                // The log is authoritative. A failed projection or interrupted
                // append can leave a durable claim even if SQLite cannot see it.
                let rollback_error = if matches!(
                    std::error::Error::source(&primary)
                        .and_then(|cause| cause.downcast_ref::<StoreError>()),
                    Some(StoreError::Io(_) | StoreError::ProjectionFailedAfterLog { .. })
                ) {
                    Some(format!(
                        "Claim persistence is uncertain. Inspect the event log and claim {claim_id} before removing {}.",
                        prepared.worktree_root.display()
                    ))
                } else {
                    rollback_created_claim_worktree(repo, prepared, &git_config)
                        .err()
                        .map(|err| err.to_string())
                };
                if let Some(rollback_error) = rollback_error {
                    return Err(Refusal::new(RefusalKind::ClaimRollbackFailed)
                        .with_detail(format!("{} ({primary}). {rollback_error}", primary.code())));
                }
            }
            return Err(primary);
        }
    };

    let claim = store.get_claim(&claim_id)?;
    Ok(ClaimResult {
        unplanned: task.unplanned,
        event: ev,
        claim,
        worktree: git.map(|(_, prepared)| prepared),
    })
}

pub(crate) fn handoff_refusal(
    store: &Store,
    task_id: &TaskId,
    actor: &ActorId,
    claim_id: Option<&ClaimId>,
) -> Result<Option<Refusal>, Refusal> {
    let Some(handoff) = store.forced_release_for_holder(task_id, actor, claim_id, None)? else {
        return Ok(None);
    };
    let replacement = store
        .latest_claim_for_task(task_id)?
        .filter(|claim| claim.status == ClaimStatus::Active);
    Ok(Some(stale_handoff(
        actor,
        handoff,
        replacement.map(|claim| claim.holder),
        false,
    )))
}

fn stale_handoff(
    actor: &ActorId,
    handoff: ForcedRelease,
    owner: Option<ActorId>,
    can_reclaim: bool,
) -> Refusal {
    let current = owner.as_ref().map_or_else(
        || "No current holder.".to_owned(),
        |holder| format!("Current holder: {holder}."),
    );
    let mut detail = format!(
        "{} released the claim held by {actor} at {}. Reason: {}. {current}",
        handoff.operator, handoff.released_at, handoff.reason
    );
    if can_reclaim {
        detail.push_str(&format!(
            " To claim again, include --acknowledge-release {}.",
            handoff.claim_id
        ));
    }
    Refusal::new(RefusalKind::StaleClaim)
        .with_holder(owner.unwrap_or(handoff.operator))
        .with_detail(detail)
}

/// A forced release can win the writer lock after a successful preflight.
/// Consult the exact observed lease so an older handoff never masks an error.
pub fn claim_write_error(store: &Store, claim: &ClaimView, error: StoreError) -> Refusal {
    match handoff_refusal(store, &claim.task_id, &claim.holder, Some(&claim.claim_id)) {
        Ok(Some(handoff)) => handoff,
        Ok(None) => Refusal::from(error),
        Err(lookup) => lookup,
    }
}

fn verify_holder(
    store: &Store,
    claim: &ClaimView,
    actor: &ActorId,
    explicit: bool,
) -> Result<(), Refusal> {
    if claim.holder != *actor || !matches!(claim.status, ClaimStatus::Active | ClaimStatus::Expired)
    {
        if let Some(refusal) = handoff_refusal(
            store,
            &claim.task_id,
            actor,
            explicit.then_some(&claim.claim_id),
        )? {
            return Err(refusal);
        }
        if claim.status != ClaimStatus::Active {
            return Err(Refusal::new(RefusalKind::ClaimNotActive));
        }
        return Err(Refusal::new(RefusalKind::ClaimNotHolder)
            .with_holder(claim.holder.clone())
            .with_detail(format!(
                "Claim {} belongs to {}.",
                claim.claim_id, claim.holder
            )));
    }
    Ok(())
}

/// A session detected later by a harness must not bind an originally
/// sessionless lease. Keep the caller's identity intact for bound leases.
pub fn effective_session<T>(claim: &ClaimView, session_id: Option<T>) -> Option<T> {
    session_id.filter(|_| claim.session_id.is_some())
}

/// Check implicit task authority before expensive command execution. An expired
/// session-bound lease can only resume with its original identity and generation.
pub fn check_holder_with_identity(
    store: &Store,
    task: &TaskView,
    actor: &ActorId,
    explicit_claim: Option<&str>,
    now: Timestamp,
    expected_generation: Option<u64>,
    session_id: Option<&str>,
) -> Result<ClaimId, Refusal> {
    let claim = resolve_holder(
        store,
        task,
        actor,
        explicit_claim,
        expected_generation,
        session_id,
    )?;
    resume_if_elapsed(store, &claim, now, session_id)?;
    Ok(claim.claim_id)
}

pub(crate) fn resolve_holder(
    store: &Store,
    task: &TaskView,
    actor: &ActorId,
    explicit_claim: Option<&str>,
    expected_generation: Option<u64>,
    session_id: Option<&str>,
) -> Result<ClaimView, Refusal> {
    let explicit = explicit_claim
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(ClaimId::new)
        .transpose()?;
    let claim = match explicit.as_ref().or(task.active_claim_id.as_ref()) {
        Some(id) => store.get_claim(id)?,
        None => store
            .latest_claim_for_task(&task.task_id)?
            .ok_or_else(|| Refusal::new(RefusalKind::ClaimNotActive))?,
    };
    if claim.task_id != task.task_id {
        return Err(invalid_input("The claim belongs to a different task."));
    }
    // A displaced session must not inherit a newer implicit lease just because
    // the holder matches, even if the replacement has no session binding.
    if explicit.is_none()
        && claim.generation > 1
        && session_id.is_some()
        && session_id != claim.session_id.as_deref()
        && let Some(handoff) =
            store.forced_release_for_holder(&task.task_id, actor, None, session_id)?
    {
        let owner = (claim.status == ClaimStatus::Active).then_some(claim.holder);
        return Err(stale_handoff(actor, handoff, owner, false));
    }
    verify_holder(store, &claim, actor, explicit.is_some())?;
    let session_id = effective_session(&claim, session_id);
    verify_claim_discriminator(&claim, expected_generation, session_id)?;
    Ok(claim)
}

pub(crate) fn resume_if_elapsed(
    store: &Store,
    claim: &ClaimView,
    now: Timestamp,
    session_id: Option<&str>,
) -> Result<(), Refusal> {
    let session_id = effective_session(claim, session_id);
    if claim.status == ClaimStatus::Expired || now >= claim.lease_expires_at {
        let ttl = store.previous_lease_seconds(claim)?;
        store
            .resume_for_work(RenewClaimInput {
                claim_id: claim.claim_id.clone(),
                actor: claim.holder.clone(),
                expected_generation: Some(claim.generation),
                session_id: session_id.map(str::to_owned),
                lease_ttl_secs: ttl,
                now,
            })
            .map_err(|error| claim_write_error(store, claim, error))?;
    }
    Ok(())
}

pub fn renew(store: &Store, input: RenewClaimInput) -> Result<RenewalOutcome, Refusal> {
    renew_with(store, input, Store::renew_or_resume_live_claim)
}

/// A hook may run inside checkout preparation. Never wait on its own caller.
pub fn try_renew_from_hook(
    store: &Store,
    input: RenewClaimInput,
) -> Result<RenewalOutcome, Refusal> {
    renew_with(store, input, Store::try_renew_from_hook)
}

fn renew_with(
    store: &Store,
    mut input: RenewClaimInput,
    write: fn(&Store, RenewClaimInput) -> Result<RenewalOutcome, StoreError>,
) -> Result<RenewalOutcome, Refusal> {
    let claim = store.get_claim(&input.claim_id)?;
    verify_holder(store, &claim, &input.actor, true)?;
    input.session_id = effective_session(&claim, input.session_id);
    write(store, input).map_err(|error| claim_write_error(store, &claim, error))
}

pub fn release(
    store: &Store,
    claim_id: &ClaimId,
    reason: Option<String>,
    actor: ActorId,
    now: Timestamp,
    force: bool,
    session_id: Option<&str>,
) -> Result<Event, Refusal> {
    let claim = store.get_claim(claim_id)?;
    if !force || claim.status != ClaimStatus::Active {
        verify_holder(store, &claim, &actor, true)?;
    }
    if force {
        let reason = reason
            .filter(|text| !text.trim().is_empty())
            .ok_or_else(|| {
                Refusal::new(RefusalKind::ForceReasonRequired).with_holder(claim.holder)
            })?;
        Ok(store.force_release_claim(claim_id, reason, actor, now)?)
    } else {
        if claim.session_id.is_some() {
            verify_claim_discriminator(&claim, None, session_id)?;
        }
        store
            .release_claim(
                claim_id,
                reason.unwrap_or_else(|| "released by holder".into()),
                actor,
                now,
            )
            .map_err(|error| claim_write_error(store, &claim, error))
    }
}

/// Start-commit plan for a dependent task based on whether its `done` prerequisites have landed (`R020`, `T012`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DependencyStartPlan {
    /// All prerequisites have landed (or there are no prerequisites): start from `main`.
    FromMain,
    /// Exactly one prerequisite is `done` and has not landed yet: start from its checked commit.
    FromUnlandedPrerequisite {
        prereq_task_id: TaskId,
        checked_commit: String,
    },
    /// Two or more prerequisites are `done` and have not landed yet: withhold from `next`.
    WithheldMultipleUnlanded { unlanded_prerequisites: Vec<TaskId> },
}

/// Cleaned-up worktree and local branch of a landed task (`R021`, `T012`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanedWorktree {
    pub task_id: TaskId,
    pub worktree_path: std::path::PathBuf,
    pub branch: Option<String>,
}

/// Dirty worktree of a landed task retained without deletion (`R021`, `T012`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetainedDirtyWorktree {
    pub task_id: TaskId,
    pub worktree_path: std::path::PathBuf,
    pub branch: Option<String>,
    pub dirty_paths: Vec<String>,
}

/// Result of cleaning up worktrees left behind by landed tasks (`R021`, `T012`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LandedCleanupReport {
    pub deleted: Vec<CleanedWorktree>,
    pub retained_dirty: Vec<RetainedDirtyWorktree>,
}

/// Determine the start-commit policy for `task_id` per `R020` (`T012`).
pub fn resolve_dependency_start_plan(
    store: &Store,
    repo_dir: &Path,
    main_ref: &str,
    task_id: &TaskId,
) -> Result<DependencyStartPlan, Refusal> {
    let task = store.get_task(task_id)?;
    if task.depends_on.is_empty() {
        return Ok(DependencyStartPlan::FromMain);
    }

    let mut unlanded: Vec<(TaskId, Option<String>)> = Vec::new();
    for dep_id in &task.depends_on {
        let dep_task = store.get_task(dep_id)?;
        if dep_task.status != TaskStatus::Done {
            continue;
        }
        let landing = crate::apply::inspect_task_landing(store, repo_dir, main_ref, dep_id)?;
        if !landing.landed {
            let checked_commit = store
                .list_check_results(Some(dep_id))?
                .into_iter()
                .rev()
                .find(|r| r.outcome.is_reusable_pass())
                .and_then(|r| r.commit_sha);
            unlanded.push((dep_id.clone(), checked_commit));
        }
    }

    match unlanded.len() {
        0 => Ok(DependencyStartPlan::FromMain),
        1 => {
            if let Some((prereq_task_id, Some(checked_commit))) = unlanded.into_iter().next() {
                Ok(DependencyStartPlan::FromUnlandedPrerequisite {
                    prereq_task_id,
                    checked_commit,
                })
            } else {
                Ok(DependencyStartPlan::FromMain)
            }
        }
        _ => Ok(DependencyStartPlan::WithheldMultipleUnlanded {
            unlanded_prerequisites: unlanded.into_iter().map(|(id, _)| id).collect(),
        }),
    }
}

/// Verify that `head_commit` in an externally created worktree contains `prereq_checked_commit` (`R020`, `T012`).
pub fn verify_branch_contains_prerequisite(
    repo_dir: &Path,
    head_commit: &str,
    prereq_task_id: &TaskId,
    prereq_checked_commit: &str,
) -> Result<(), Refusal> {
    let out = std::process::Command::new("git")
        .args([
            "merge-base",
            "--is-ancestor",
            prereq_checked_commit.trim(),
            head_commit.trim(),
        ])
        .current_dir(repo_dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|err| Refusal::new(RefusalKind::GitError).with_detail(err.to_string()))?;

    if out.status.code() == Some(0) {
        return Ok(());
    }
    Err(Refusal::new(RefusalKind::GateRejected)
        .with_detail(format!(
            "Current branch does not contain prerequisite {prereq_task_id}'s checked commit {prereq_checked_commit}."
        ))
        .with_next(format!("git merge {prereq_checked_commit}")))
}

/// Select the next ready task while withholding any task with 2+ unlanded prerequisites (`R020`, `T012`).
pub fn next_with_landing_policy(
    store: &Store,
    repo_dir: &Path,
    main_ref: &str,
    prd_id: Option<&PrdId>,
) -> Result<Option<TaskView>, Refusal> {
    let tasks = match prd_id {
        Some(pid) => store.list_tasks_for_prd(pid)?,
        None => store.list_tasks()?,
    };
    let all_tasks = store.list_tasks()?;
    let done_ids: std::collections::BTreeSet<TaskId> = all_tasks
        .iter()
        .filter(|t| t.status == TaskStatus::Done)
        .map(|t| t.task_id.clone())
        .collect();

    for task in tasks {
        if task.status != TaskStatus::Ready {
            continue;
        }
        if !task.depends_on.iter().all(|dep| done_ids.contains(dep)) {
            continue;
        }
        let plan = resolve_dependency_start_plan(store, repo_dir, main_ref, &task.task_id)?;
        if matches!(plan, DependencyStartPlan::WithheldMultipleUnlanded { .. }) {
            continue;
        }
        return Ok(Some(task));
    }
    Ok(None)
}

/// Create a linked worktree branch starting at `prereq_checked_commit` (when 1 prerequisite is
/// unlanded) or `main_ref` (when all prerequisites have landed) (`R020`, `T012`).
pub fn create_dependent_worktree_branch(
    repo_dir: &Path,
    worktree_dir: &Path,
    branch_name: &str,
    start_commit_or_ref: &str,
) -> Result<(), Refusal> {
    if branch_name.trim().is_empty()
        || branch_name.starts_with('-')
        || start_commit_or_ref.trim().is_empty()
        || start_commit_or_ref.starts_with('-')
    {
        return Err(Refusal::new(RefusalKind::InvalidInput)
            .with_detail("branch_name and start_commit_or_ref must be safe non-empty git refs"));
    }
    let out = std::process::Command::new("git")
        .args([
            "worktree",
            "add",
            "-b",
            branch_name.trim(),
            &worktree_dir.to_string_lossy(),
            start_commit_or_ref.trim(),
        ])
        .current_dir(repo_dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|err| Refusal::new(RefusalKind::GitError).with_detail(err.to_string()))?;
    if !out.status.success() {
        return Err(
            Refusal::new(RefusalKind::GitError).with_detail(anvil_core::redact_text(
                &String::from_utf8_lossy(&out.stderr),
            )),
        );
    }
    Ok(())
}

/// Remove clean worktrees and local branches left behind by landed tasks, while reporting and
/// retaining any dirty worktree (`R021`, `T012`).
pub fn cleanup_landed_worktrees(
    store: &Store,
    repo_dir: &Path,
    main_ref: &str,
) -> Result<LandedCleanupReport, Refusal> {
    let mut report = LandedCleanupReport::default();
    let canonical_primary =
        std::fs::canonicalize(repo_dir).unwrap_or_else(|_| repo_dir.to_path_buf());

    for task in store.list_tasks()? {
        if task.status != TaskStatus::Done {
            continue;
        }
        let landing = crate::apply::inspect_task_landing(store, repo_dir, main_ref, &task.task_id)?;
        if !landing.landed {
            continue;
        }
        let Some(claim) = store.latest_git_claim_for_task(&task.task_id)? else {
            continue;
        };
        let Some(ref git_ctx) = claim.git_context else {
            continue;
        };
        let wt_path = std::path::PathBuf::from(&git_ctx.worktree_root);
        if !wt_path.exists() {
            continue;
        }
        let canonical_wt = std::fs::canonicalize(&wt_path).unwrap_or_else(|_| wt_path.clone());
        if canonical_wt == canonical_primary {
            // Never delete the primary repository checkout.
            continue;
        }

        // Check whether the linked worktree has uncommitted changes.
        let status_out = std::process::Command::new("git")
            .args(["status", "--porcelain=v1", "--untracked-files=all"])
            .current_dir(&wt_path)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|err| Refusal::new(RefusalKind::GitError).with_detail(err.to_string()))?;
        let status_str = String::from_utf8_lossy(&status_out.stdout);
        let dirty_paths: Vec<String> = status_str
            .lines()
            .filter(|line| line.len() >= 4)
            .map(|line| line[3..].trim().to_owned())
            .collect();

        if !dirty_paths.is_empty() {
            report.retained_dirty.push(RetainedDirtyWorktree {
                task_id: task.task_id,
                worktree_path: wt_path,
                branch: claim.branch.clone(),
                dirty_paths,
            });
            continue;
        }

        // Clean worktree: delete worktree and local branch.
        let rm_wt = std::process::Command::new("git")
            .args(["worktree", "remove", &wt_path.to_string_lossy()])
            .current_dir(repo_dir)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|err| Refusal::new(RefusalKind::GitError).with_detail(err.to_string()))?;
        if rm_wt.status.success() {
            if let Some(ref branch) = claim.branch
                && !branch.trim().is_empty()
                && !branch.starts_with('-')
                && branch != "main"
                && branch != "master"
            {
                let _ = std::process::Command::new("git")
                    .args(["branch", "-D", branch.trim()])
                    .current_dir(repo_dir)
                    .env("GIT_TERMINAL_PROMPT", "0")
                    .env_remove("GIT_DIR")
                    .env_remove("GIT_WORK_TREE")
                    .env_remove("GIT_INDEX_FILE")
                    .stdin(std::process::Stdio::null())
                    .output();
            }
            report.deleted.push(CleanedWorktree {
                task_id: task.task_id,
                worktree_path: wt_path,
                branch: claim.branch,
            });
        }
    }

    Ok(report)
}
