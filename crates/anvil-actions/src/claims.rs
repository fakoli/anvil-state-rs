//! Shared Git isolation and lease actions. The store rechecks authority under
//! the writer lock. Preflight here supplies diagnostics and avoids Git side effects.
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anvil_core::packets::render_work_packet_with_prd;
use anvil_core::{
    ActorId, AnvilConfig, ClaimGitContext, ClaimId, ClaimStatus, Event, PacketClaimRef,
    PacketDependencyRef, PacketQuestionRef, PacketRefusalRef, PacketVariant, PrdId, ProofKind,
    RequiredProofSpec, TaskId, TaskStatus, TaskType, Timestamp, WorkPacket, WorkPacketInput,
    WorktreeKind, render_work_packet, sha256_hex,
};
use anvil_git::{
    ClaimIsolationInput, ClaimIsolationMode, ClaimWorktreeRequest, GitCommandConfig, GitError,
    GitRepo, PreparedClaimWorktree, PriorClaimWorktree, prepare_claim_worktree,
    rollback_created_claim_worktree, worktree::available_claim_checkout,
};
use anvil_store::{
    ClaimIdentity, ClaimTaskInput, ClaimTx, ClaimTxOutcome, ClaimView, ReadOnlyStore,
    RenewClaimInput, RenewalOutcome, Store, StoreBackend, StoreError, TaskView,
    claims::ForcedRelease, validate_lease_window, verify_claim_discriminator,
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
    let prd_graph = reader.prd_prerequisite_graph()?;
    let mut tasks = reader.list_tasks()?;
    tasks.retain(|task| {
        prd.is_none_or(|id| id == &task.prd_id)
            && (task.unplanned || prd_graph.is_prd_eligible(&task.prd_id))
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
        if let Some(ref discovered_repo) = repo
            && !task.depends_on.is_empty()
            && let Some(main_ref) = detect_local_main_ref(discovered_repo.worktree_root())
            && matches!(
                resolve_dependency_start_plan_readonly(
                    &reader,
                    discovered_repo.worktree_root(),
                    main_ref,
                    &task.task_id,
                )?,
                DependencyStartPlan::WithheldMultipleUnlanded { .. }
            )
        {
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
    unlanded_prereq: Option<&(TaskId, String)>,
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
    if target_kind == WorktreeKind::AnvilManaged
        && let Some((_, checked_commit)) = unlanded_prereq
    {
        request.start_commit = Some(checked_commit.clone());
    }
    request.previous = previous;
    request.git_config = git_config.clone();
    let prepared = prepare_claim_worktree(&repo, &request)?;
    if prepared.worktree_kind == WorktreeKind::LinkedHarness
        && let Some((prereq_task_id, checked_commit)) = unlanded_prereq
    {
        verify_branch_contains_prerequisite(
            repo.worktree_root(),
            &prepared.start_sha,
            prereq_task_id,
            checked_commit,
        )?;
    }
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
    crate::require_not_closing_process("claim")?;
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
        i64::try_from(args.config.default_lease_secs).map_err(|err| {
            invalid_input(format!(
                "The configured lease duration is too large ({err})."
            ))
        })?,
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
    let has_done_tasks = !skip_git && reader.has_done_tasks().unwrap_or(false);
    drop(reader);
    let mut unlanded_prereq: Option<(TaskId, String)> = None;
    if !skip_git
        && !task.depends_on.is_empty()
        && let Ok(repo) = GitRepo::discover(args.working_dir)
        && let Some(main_ref) = detect_local_main_ref(repo.worktree_root())
    {
        match resolve_dependency_start_plan(store, repo.worktree_root(), main_ref, &task.task_id)? {
            DependencyStartPlan::FromMain => {}
            DependencyStartPlan::FromUnlandedPrerequisite {
                prereq_task_id,
                checked_commit,
            } => {
                unlanded_prereq = Some((prereq_task_id, checked_commit));
            }
            DependencyStartPlan::WithheldMultipleUnlanded {
                unlanded_prerequisites,
            } => {
                let ids: Vec<String> = unlanded_prerequisites
                    .iter()
                    .map(ToString::to_string)
                    .collect();
                return Err(Refusal::new(RefusalKind::GateRejected)
                    .with_detail(format!(
                        "Task {task_id} depends on multiple unlanded prerequisites ({}); wait for them to land on `{main_ref}` first.",
                        ids.join(", ")
                    ))
                    .with_next(format!("anvil-rs show {task_id}")));
            }
        }
    }
    let git = if skip_git {
        None
    } else {
        prepare_claim_git_isolation(
            &task,
            &args,
            mode,
            previous,
            unlanded_prereq.as_ref(),
            &git_config,
        )?
    };
    let prepared = git.as_ref().map(|(_, prepared)| prepared);
    if let Some(worktree) = prepared {
        input.identity.worktree_kind = Some(worktree.worktree_kind);
    }
    let host = args.config.host_attribution()?;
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
                    .claim_prepared_task_with_host(
                        input,
                        branch,
                        context,
                        generation,
                        &preparation,
                        host,
                    )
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
    // Best-effort cleanup of clean Anvil-managed worktrees left behind by already-landed tasks (`T012`, `R021`).
    // Short-circuit with zero extra SQLite/git calls when no `Done` tasks exist so `claim` hot-path latency stays fast.
    if has_done_tasks
        && let Some((ref repo, _)) = git
        && let Some(main_ref) = detect_local_main_ref(repo.worktree_root())
    {
        #[allow(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup of already-landed worktrees must not fail an already-committed claim"
        )]
        let _ = cleanup_landed_worktrees(store, repo.worktree_root(), main_ref);
    }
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
    handoff_refusal_backend(store, task_id, actor, claim_id)
}

fn handoff_refusal_backend(
    backend: &dyn StoreBackend,
    task_id: &TaskId,
    actor: &ActorId,
    claim_id: Option<&ClaimId>,
) -> Result<Option<Refusal>, Refusal> {
    let Some(handoff) =
        crate::backend::query_forced_release_for_holder(backend, task_id, actor, claim_id, None)?
    else {
        return Ok(None);
    };
    let replacement = crate::backend::query_latest_claim_for_task(backend, task_id)?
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
    claim_write_error_backend(store, claim, error)
}

/// Trait-backed equivalent of [`claim_write_error`] operating over `&dyn StoreBackend`.
pub fn claim_write_error_backend(
    backend: &dyn StoreBackend,
    claim: &ClaimView,
    error: StoreError,
) -> Refusal {
    match handoff_refusal_backend(
        backend,
        &claim.task_id,
        &claim.holder,
        Some(&claim.claim_id),
    ) {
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
    verify_holder_backend(store, claim, actor, explicit)
}

fn verify_holder_backend(
    backend: &dyn StoreBackend,
    claim: &ClaimView,
    actor: &ActorId,
    explicit: bool,
) -> Result<(), Refusal> {
    if claim.holder != *actor || !matches!(claim.status, ClaimStatus::Active | ClaimStatus::Expired)
    {
        if let Some(refusal) = handoff_refusal_backend(
            backend,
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
    renew_with_backend(store, input)
}

/// Renew or resume a live/expired claim lease through `&dyn StoreBackend` (`v0.7-central-hub:T002`).
pub fn renew_with_backend(
    backend: &dyn StoreBackend,
    mut input: RenewClaimInput,
) -> Result<RenewalOutcome, Refusal> {
    crate::require_not_closing_process("renew")?;
    let claim = crate::backend::query_claim(backend, &input.claim_id)?;
    verify_holder_backend(backend, &claim, &input.actor, true)?;
    input.session_id = effective_session(&claim, input.session_id);
    match backend
        .apply_claim_tx(ClaimTx::RenewOrResume(input))
        .map_err(|error| claim_write_error_backend(backend, &claim, error))?
    {
        ClaimTxOutcome::Renewed(outcome) => Ok(*outcome),
        _ => Err(Refusal::from(StoreError::InvalidSchema(
            "StoreBackend::apply_claim_tx(RenewOrResume) returned unexpected outcome".to_owned(),
        ))),
    }
}

/// Reap expired or max-age-exceeded claims through `&dyn StoreBackend` (`v0.7-central-hub:T002`).
pub fn reap_stale_with_backend(
    backend: &dyn StoreBackend,
    actor: ActorId,
    now: Timestamp,
) -> Result<Vec<Event>, Refusal> {
    crate::require_not_closing_process("reap-stale")?;
    match backend.apply_claim_tx(ClaimTx::ReapStale { actor, now })? {
        ClaimTxOutcome::Reaped(events) => Ok(events),
        _ => Err(Refusal::from(StoreError::InvalidSchema(
            "StoreBackend::apply_claim_tx(ReapStale) returned unexpected outcome".to_owned(),
        ))),
    }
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
    crate::require_not_closing_process("renew")?;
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
    release_with_backend(store, claim_id, reason, actor, now, force, session_id)
}

/// Release or force-release a claim through `&dyn StoreBackend` (`v0.7-central-hub:T002`).
pub fn release_with_backend(
    backend: &dyn StoreBackend,
    claim_id: &ClaimId,
    reason: Option<String>,
    actor: ActorId,
    now: Timestamp,
    force: bool,
    session_id: Option<&str>,
) -> Result<Event, Refusal> {
    crate::require_not_closing_process("release")?;
    let claim = crate::backend::query_claim(backend, claim_id)?;
    if !force || claim.status != ClaimStatus::Active {
        verify_holder_backend(backend, &claim, &actor, true)?;
    }
    if force {
        let reason = reason
            .filter(|text| !text.trim().is_empty())
            .ok_or_else(|| {
                Refusal::new(RefusalKind::ForceReasonRequired).with_holder(claim.holder)
            })?;
        match backend.apply_claim_tx(ClaimTx::ForceRelease {
            claim_id: claim_id.clone(),
            actor,
            reason,
            now,
        })? {
            ClaimTxOutcome::Released(event) => Ok(*event),
            _ => Err(Refusal::from(StoreError::InvalidSchema(
                "StoreBackend::apply_claim_tx(ForceRelease) returned unexpected outcome".to_owned(),
            ))),
        }
    } else {
        if claim.session_id.is_some() {
            verify_claim_discriminator(&claim, None, session_id)?;
        }
        match backend
            .apply_claim_tx(ClaimTx::Release {
                claim_id: claim_id.clone(),
                actor,
                reason: reason.unwrap_or_else(|| "released by holder".into()),
                now,
            })
            .map_err(|error| claim_write_error_backend(backend, &claim, error))?
        {
            ClaimTxOutcome::Released(event) => Ok(*event),
            _ => Err(Refusal::from(StoreError::InvalidSchema(
                "StoreBackend::apply_claim_tx(Release) returned unexpected outcome".to_owned(),
            ))),
        }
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
    let prereq_oid = validate_git_oid(prereq_checked_commit, "prereq_checked_commit")?;
    let head_oid = validate_git_oid(head_commit, "head_commit")?;
    let out = clean_git_command(repo_dir)
        .args([
            "merge-base",
            "--is-ancestor",
            "--end-of-options",
            &prereq_oid,
            &head_oid,
        ])
        .output()
        .map_err(|err| Refusal::new(RefusalKind::GitError).with_detail(err.to_string()))?;

    if out.status.code() == Some(0) {
        return Ok(());
    }
    Err(Refusal::new(RefusalKind::GateRejected)
        .with_detail(format!(
            "Current branch does not contain prerequisite {prereq_task_id}'s checked commit {prereq_oid}."
        ))
        .with_next(format!("git merge {prereq_oid}")))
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
    let wt_str = worktree_dir.to_string_lossy();
    if branch_name.trim().is_empty()
        || branch_name.starts_with('-')
        || start_commit_or_ref.trim().is_empty()
        || start_commit_or_ref.starts_with('-')
        || wt_str.trim().is_empty()
        || wt_str.starts_with('-')
    {
        return Err(Refusal::new(RefusalKind::InvalidInput)
            .with_detail("branch_name, worktree_dir, and start_commit_or_ref must be safe non-empty git operands"));
    }
    let out = clean_git_command(repo_dir)
        .args([
            "worktree",
            "add",
            "-b",
            branch_name.trim(),
            "--",
            wt_str.as_ref(),
            start_commit_or_ref.trim(),
        ])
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

/// Remove clean Anvil-managed worktrees and local branches left behind by landed tasks, while
/// reporting and retaining any dirty, active, non-managed, or unmerged worktree (`R021`, `T012`, `F02`).
pub fn cleanup_landed_worktrees(
    store: &Store,
    repo_dir: &Path,
    main_ref: &str,
) -> Result<LandedCleanupReport, Refusal> {
    crate::require_not_closing_process("cleanup_landed_worktrees")?;
    let mut report = LandedCleanupReport::default();
    let all_tasks = store.list_tasks()?;
    if !all_tasks.iter().any(|t| t.status == TaskStatus::Done) {
        return Ok(report);
    }
    let Ok(canonical_primary) = std::fs::canonicalize(repo_dir) else {
        return Ok(report);
    };
    let registered_worktrees = list_registered_linked_worktrees(repo_dir, &canonical_primary)?;
    let mut active_paths: std::collections::BTreeSet<std::path::PathBuf> =
        std::collections::BTreeSet::new();
    let mut active_branches: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for t in &all_tasks {
        if let Some(ref cid) = t.active_claim_id
            && let Ok(active_claim) = store.get_claim(cid)
        {
            if let Some(ref g) = active_claim.git_context
                && let Ok(p) = std::fs::canonicalize(&g.worktree_root)
            {
                active_paths.insert(p);
            }
            if let Some(ref b) = active_claim.branch {
                active_branches.insert(b.clone());
            }
        }
    }

    for task in all_tasks {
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
        // Restrict cleanup strictly to Anvil-managed linked worktrees (`F02`).
        if claim.worktree_kind != Some(WorktreeKind::AnvilManaged) {
            continue;
        }
        let Some(ref git_ctx) = claim.git_context else {
            continue;
        };
        let wt_path = std::path::PathBuf::from(&git_ctx.worktree_root);
        let wt_str = wt_path.to_string_lossy();
        if wt_str.starts_with('-') {
            continue;
        }
        // Reject missing paths, symlinks, and non-directories (`@rev-security` #3).
        let Ok(meta) = std::fs::symlink_metadata(&wt_path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            continue;
        }
        let Ok(canonical_wt) = std::fs::canonicalize(&wt_path) else {
            continue;
        };
        if canonical_wt == canonical_primary || !registered_worktrees.contains(&canonical_wt) {
            continue;
        }
        if active_paths.contains(&canonical_wt) {
            continue;
        }
        if let Some(ref b) = claim.branch
            && active_branches.contains(b)
        {
            continue;
        }

        // Verify the worktree's current HEAD has itself landed on `main_ref` (no newer unmerged
        // commits beyond the checked commit) before deleting (`F02`). Also never auto-delete a
        // zero-ahead worktree whose HEAD is still the original `start_sha` unless manually marked landed.
        let Some(wt_head) = resolve_worktree_head_oid(&wt_path) else {
            continue;
        };
        if !landing.manual && wt_head == git_ctx.start_sha {
            continue;
        }
        let head_landed = anvil_git::detect_task_landing(
            repo_dir,
            &anvil_git::LandingCheckRequest {
                main_ref,
                checked_commit: &wt_head,
                claim_start_commit: Some(git_ctx.start_sha.as_str()),
                branch_head_commit: None,
                max_main_commits: anvil_git::DEFAULT_MAX_LANDING_SCAN_COMMITS,
            },
        );
        if !matches!(
            head_landed,
            Ok(anvil_git::LandingStatus::Landed { .. }
                | anvil_git::LandingStatus::LandedWithUncheckedCommits { .. })
        ) {
            continue;
        }

        // Check whether the linked worktree has uncommitted changes. Fail closed on git status error!
        let status_out = clean_git_command(&wt_path)
            .args(["status", "--porcelain=v1", "--untracked-files=all"])
            .output()
            .map_err(|err| Refusal::new(RefusalKind::GitError).with_detail(err.to_string()))?;
        if !status_out.status.success() {
            report.retained_dirty.push(RetainedDirtyWorktree {
                task_id: task.task_id,
                worktree_path: wt_path,
                branch: claim.branch.clone(),
                dirty_paths: vec!["<git status failed; retained fail-closed>".to_owned()],
            });
            continue;
        }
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
        let rm_wt = clean_git_command(repo_dir)
            .args(["worktree", "remove", "--", wt_str.as_ref()])
            .output()
            .map_err(|err| Refusal::new(RefusalKind::GitError).with_detail(err.to_string()))?;
        if rm_wt.status.success() {
            if let Some(ref branch) = claim.branch
                && !branch.trim().is_empty()
                && !branch.starts_with('-')
                && branch != "main"
                && branch != "master"
                && !active_branches.contains(branch)
            {
                // Verify `refs/heads/<branch>` still points to `wt_head` (or is itself landed)
                // before deleting the local branch (`R2-12`).
                let branch_ref = format!("refs/heads/{}", branch.trim());
                let safe_to_delete =
                    resolve_local_ref_oid(repo_dir, &branch_ref).is_some_and(|branch_oid| {
                        branch_oid == wt_head
                            || anvil_git::detect_task_landing(
                                repo_dir,
                                &anvil_git::LandingCheckRequest {
                                    main_ref,
                                    checked_commit: &branch_oid,
                                    claim_start_commit: Some(git_ctx.start_sha.as_str()),
                                    branch_head_commit: None,
                                    max_main_commits: anvil_git::DEFAULT_MAX_LANDING_SCAN_COMMITS,
                                },
                            )
                            .is_ok_and(|s| s.is_landed())
                    });
                if safe_to_delete {
                    #[allow(
                        clippy::let_underscore_must_use,
                        reason = "best-effort branch deletion after worktree removal; branch may already be absent or checked out elsewhere"
                    )]
                    let _ = clean_git_command(repo_dir)
                        .args(["branch", "-D", "--", branch.trim()])
                        .output();
                }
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

fn clean_git_command(dir: &Path) -> std::process::Command {
    let mut cmd = std::process::Command::new("git");
    cmd.current_dir(dir)
        .stdin(std::process::Stdio::null())
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES");
    cmd
}

fn validate_git_oid(raw: &str, label: &str) -> Result<String, Refusal> {
    let s = raw.trim();
    if (s.len() == 40 || s.len() == 64)
        && s.bytes().all(|b| b.is_ascii_hexdigit())
        && s.bytes().any(|b| b != b'0')
    {
        Ok(s.to_owned())
    } else {
        Err(Refusal::new(RefusalKind::InvalidInput).with_detail(format!(
            "{label} must be a valid non-zero 40- or 64-hex Git OID"
        )))
    }
}

fn detect_local_main_ref(repo_dir: &Path) -> Option<&'static str> {
    for candidate in ["main", "master"] {
        let ok = clean_git_command(repo_dir)
            .args(["rev-parse", "--verify", "--quiet", candidate])
            .output()
            .is_ok_and(|o| o.status.success());
        if ok {
            return Some(candidate);
        }
    }
    None
}

fn resolve_local_ref_oid(repo_dir: &Path, ref_name: &str) -> Option<String> {
    let trimmed = ref_name.trim();
    if trimmed.is_empty() || trimmed.starts_with('-') {
        return None;
    }
    let out = clean_git_command(repo_dir)
        .args(["rev-parse", "--verify", "--end-of-options", trimmed])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    ((s.len() == 40 || s.len() == 64)
        && s.bytes().all(|b| b.is_ascii_hexdigit())
        && s.bytes().any(|b| b != b'0'))
    .then_some(s)
}

fn resolve_worktree_head_oid(wt_path: &Path) -> Option<String> {
    let out = clean_git_command(wt_path)
        .args(["rev-parse", "--verify", "HEAD"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    ((s.len() == 40 || s.len() == 64)
        && s.bytes().all(|b| b.is_ascii_hexdigit())
        && s.bytes().any(|b| b != b'0'))
    .then_some(s)
}

fn list_registered_linked_worktrees(
    repo_dir: &Path,
    canonical_primary: &Path,
) -> Result<std::collections::BTreeSet<std::path::PathBuf>, Refusal> {
    let out = clean_git_command(repo_dir)
        .args(["worktree", "list", "--porcelain"])
        .output()
        .map_err(|err| Refusal::new(RefusalKind::GitError).with_detail(err.to_string()))?;
    if !out.status.success() {
        return Ok(std::collections::BTreeSet::new());
    }
    let mut set = std::collections::BTreeSet::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some(raw_path) = line.strip_prefix("worktree ") {
            let p = std::path::PathBuf::from(raw_path.trim());
            if let Ok(canon) = std::fs::canonicalize(&p)
                && canon != canonical_primary
            {
                set.insert(canon);
            }
        }
    }
    Ok(set)
}

fn resolve_dependency_start_plan_readonly(
    reader: &ReadOnlyStore,
    repo_dir: &Path,
    main_ref: &str,
    task_id: &TaskId,
) -> Result<DependencyStartPlan, Refusal> {
    let task = reader.get_task(task_id)?;
    if task.depends_on.is_empty() {
        return Ok(DependencyStartPlan::FromMain);
    }
    let mut unlanded: Vec<(TaskId, Option<String>)> = Vec::new();
    for dep_id in &task.depends_on {
        let dep_task = reader.get_task(dep_id)?;
        if dep_task.status != TaskStatus::Done {
            continue;
        }
        // Check explicit persisted landing first (zero git subprocesses).
        if !reader.list_task_landings(Some(dep_id))?.is_empty() {
            continue;
        }
        let checked_commit = reader
            .list_check_results(Some(dep_id))?
            .into_iter()
            .rev()
            .find(|r| r.outcome.is_reusable_pass())
            .and_then(|r| r.commit_sha);
        let Some(ref commit_sha) = checked_commit else {
            unlanded.push((dep_id.clone(), None));
            continue;
        };
        // Pass `claim_start_commit` and `branch_head_commit` matching `inspect_task_landing` (`R2-04`).
        let latest_claim = reader.latest_git_claim_for_task(dep_id)?;
        let claim_start = latest_claim
            .as_ref()
            .and_then(|c| c.git_context.as_ref())
            .map(|g| g.start_sha.as_str());
        let branch_head = latest_claim
            .as_ref()
            .and_then(|c| c.branch.as_deref())
            .and_then(|branch| resolve_local_ref_oid(repo_dir, branch));
        let landed = anvil_git::detect_task_landing(
            repo_dir,
            &anvil_git::LandingCheckRequest {
                main_ref,
                checked_commit: commit_sha,
                claim_start_commit: claim_start,
                branch_head_commit: branch_head.as_deref(),
                max_main_commits: anvil_git::DEFAULT_MAX_LANDING_SCAN_COMMITS,
            },
        )
        .is_ok_and(|s| s.is_landed());
        if !landed {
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

/// Collect earlier refusals (review rejections + failing automatic check outputs) for `task_id`
/// in chronological order (`R003`, `T105`).
pub fn collect_task_prior_refusals(
    evidence_records: &[anvil_store::EvidenceRecordView],
    check_results: &[anvil_store::CheckResultView],
    task_id: &TaskId,
) -> Vec<PacketRefusalRef> {
    let mut failing_by_claim: BTreeMap<ClaimId, Vec<&anvil_store::CheckResultView>> =
        BTreeMap::new();
    let mut standalone_failures: Vec<&anvil_store::CheckResultView> = Vec::new();
    for check in check_results {
        if &check.task_id != task_id || check.outcome.is_reusable_pass() {
            continue;
        }
        if let Some(ref cid) = check.claim_id {
            failing_by_claim.entry(cid.clone()).or_default().push(check);
        } else {
            standalone_failures.push(check);
        }
    }

    let format_check_output = |checks: &[&anvil_store::CheckResultView]| -> Option<String> {
        let mut parts = Vec::new();
        for check in checks {
            let trimmed = check.output_extract.trim();
            let exit_label = check
                .exit_code
                .map(|c| format!(" (exit {c})"))
                .unwrap_or_default();
            let header = format!(
                "$ {}{exit_label} [{}]",
                check.command,
                check.outcome.as_str()
            );
            if trimmed.is_empty() {
                parts.push(header);
            } else {
                parts.push(format!("{header}\n{trimmed}"));
            }
        }
        (!parts.is_empty()).then(|| parts.join("\n\n"))
    };

    let mut paired_claims: BTreeSet<ClaimId> = BTreeSet::new();
    let mut refusals: Vec<PacketRefusalRef> = Vec::new();

    for rec in evidence_records {
        if &rec.task_id != task_id || rec.kind != "acceptance" {
            continue;
        }
        if rec.payload.get("decision").and_then(|v| v.as_str()) != Some("rejected") {
            continue;
        }
        let raw_rationale = rec
            .payload
            .get("rationale")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        let reason = if raw_rationale.is_empty() {
            "Review rejected".to_owned()
        } else {
            raw_rationale.to_owned()
        };
        let failing_output = failing_by_claim.get(&rec.claim_id).and_then(|checks| {
            paired_claims.insert(rec.claim_id.clone());
            format_check_output(checks)
        });
        refusals.push(PacketRefusalRef {
            reason,
            failing_output,
            recorded_at: Some(rec.recorded_at),
        });
    }

    for (cid, checks) in failing_by_claim {
        if paired_claims.contains(&cid) {
            continue;
        }
        for check in checks {
            let exit_label = check
                .exit_code
                .map(|c| format!(" (exit {c})"))
                .unwrap_or_default();
            let reason = format!(
                "Check `{}` {}{exit_label}",
                check.command,
                check.outcome.as_str()
            );
            let failing_output = (!check.output_extract.trim().is_empty())
                .then(|| check.output_extract.trim().to_owned());
            refusals.push(PacketRefusalRef {
                reason,
                failing_output,
                recorded_at: Some(check.recorded_at),
            });
        }
    }

    for check in standalone_failures {
        let exit_label = check
            .exit_code
            .map(|c| format!(" (exit {c})"))
            .unwrap_or_default();
        let reason = format!(
            "Check `{}` {}{exit_label}",
            check.command,
            check.outcome.as_str()
        );
        let failing_output = (!check.output_extract.trim().is_empty())
            .then(|| check.output_extract.trim().to_owned());
        refusals.push(PacketRefusalRef {
            reason,
            failing_output,
            recorded_at: Some(check.recorded_at),
        });
    }

    refusals.sort_by_key(|r| r.recorded_at);
    refusals
}

fn collect_task_questions(
    questions: &[anvil_store::TaskQuestionView],
    task_id: &TaskId,
) -> Vec<PacketQuestionRef> {
    questions
        .iter()
        .filter(|q| q.task_id == *task_id)
        .map(|q| PacketQuestionRef {
            question_id: q.question_id.clone(),
            question: q.question.clone(),
            assumption: q.assumption.clone(),
            blocked_task: q.blocked_task,
            branch: q.branch.clone(),
            answer: q.answer.clone(),
            disagrees: q.disagrees,
            follow_up_task_id: q.follow_up_task_id.clone(),
        })
        .collect()
}

fn build_work_packet_from_loaded(
    task: &TaskView,
    approved: Option<&anvil_store::ApprovedPrdRevision>,
    all_tasks: &[TaskView],
    active_claim: Option<&ClaimView>,
    prior_refusals: Vec<PacketRefusalRef>,
    questions: Vec<PacketQuestionRef>,
    variant: PacketVariant,
) -> Result<WorkPacket, Refusal> {
    let parsed_prd = approved.map(|a| &a.parsed);
    let parsed_task = parsed_prd.and_then(|p| {
        p.tasks
            .iter()
            .find(|t| t.id.as_str() == task.task_id.bare_part())
    });
    let feature = parsed_prd.and_then(|p| {
        let fid = parsed_task.map(|t| t.feature_id.as_str())?;
        p.features.iter().find(|f| f.id == fid).cloned()
    });

    let task_map: BTreeMap<&TaskId, &TaskView> =
        all_tasks.iter().map(|t| (&t.task_id, t)).collect();
    let dependencies: Vec<PacketDependencyRef> = task
        .depends_on
        .iter()
        .map(|dep_id| {
            let (title, status) = task_map.get(dep_id).map_or_else(
                || ("(unknown)".to_owned(), TaskStatus::Drafted),
                |t| (t.title.clone(), t.status),
            );
            PacketDependencyRef {
                id: dep_id.clone(),
                title,
                status,
            }
        })
        .collect();

    let active_claim_ref = active_claim.map(|c| PacketClaimRef {
        claim_id: c.claim_id.clone(),
        claimed_by: c.holder.clone(),
        generation: u32::try_from(c.generation).unwrap_or(u32::MAX),
        lease_expires_at: c.lease_expires_at,
        branch: c.branch.clone(),
        worktree_path: c.git_context.as_ref().map(|ctx| ctx.worktree_root.clone()),
    });

    // Prefer non-empty persisted `verification_contract.required_commands` and
    // `acceptance_criteria` so `add_task_check`, `replace_task_check`, and `revise_task`
    // mutations are never silently overwritten (`F006`).
    let required_commands = if !task.verification_contract.required_commands.is_empty() {
        task.verification_contract.required_commands.clone()
    } else {
        parsed_task
            .map(|t| t.verification_commands.clone())
            .unwrap_or_default()
    };
    let mut verification = task.verification_contract.clone();
    verification.required_commands = required_commands.clone();

    let required_proofs: Vec<RequiredProofSpec> = required_commands
        .iter()
        .map(|cmd| RequiredProofSpec {
            kind: ProofKind::Command,
            label: format!("`{cmd}` exits 0"),
            command: Some(cmd.clone()),
            passing_exit_codes: vec![0],
        })
        .collect();

    let acceptance_criteria = if !task.acceptance_criteria.is_empty() {
        task.acceptance_criteria.clone()
    } else {
        parsed_task
            .map(|t| t.acceptance_criteria.clone())
            .unwrap_or_default()
    };

    let input = WorkPacketInput {
        variant,
        unplanned: task.unplanned,
        task_id: task.task_id.clone(),
        prd_id: task.prd_id.clone(),
        title: task.title.clone(),
        status: task.status,
        priority: task.priority,
        task_type: parsed_task.map_or(TaskType::Feature, |t| t.task_type),
        description: parsed_task
            .map(|t| t.description.clone())
            .unwrap_or_else(|| task.description.clone()),
        feature,
        requirements: Vec::new(),
        acceptance_criteria,
        prior_refusals,
        questions,
        likely_files: task.conflict_files.clone(),
        constraints: Vec::new(),
        dependencies,
        decisions: Vec::new(),
        prd_assumptions: parsed_prd
            .map(|p| p.assumptions.clone())
            .unwrap_or_default(),
        verification,
        required_proofs,
        required_evidence: Vec::new(),
        claims: parsed_task.map(|t| t.claims.clone()).unwrap_or_default(),
        artifact_assertions: parsed_task
            .map(|t| t.artifact_assertions.clone())
            .unwrap_or_default(),
        active_claim: active_claim_ref,
    };

    match parsed_prd {
        Some(prd) => render_work_packet_with_prd(&input, prd)
            .map_err(|err| Refusal::new(RefusalKind::InvalidInput).with_detail(err.to_string())),
        None => Ok(render_work_packet(&input)),
    }
}

/// Build a work packet strictly from the stored approved PRD revision (`prds.approved_markdown`),
/// including full requirements served by the task and bounded earlier refusals (`R003`, `R004`, `T105`).
///
/// Fails closed if the approved PRD snapshot is missing or unreadable without emitting an incomplete packet.
pub fn build_approved_work_packet(
    store: &Store,
    task_id: &TaskId,
    variant: PacketVariant,
) -> Result<WorkPacket, Refusal> {
    let task = store.get_task(task_id)?;
    let approved = if task.unplanned {
        None
    } else {
        Some(store.load_approved_prd(&task.prd_id)?)
    };
    let snap = store.canonical_snapshot()?;
    let active_claim = task
        .active_claim_id
        .as_ref()
        .map(|cid| store.get_claim(cid))
        .transpose()?;
    let prior_refusals = collect_task_prior_refusals(
        &snap.document.evidence_records,
        &snap.document.check_results,
        task_id,
    );
    let questions = collect_task_questions(&snap.document.task_questions, task_id);
    build_work_packet_from_loaded(
        &task,
        approved.as_ref(),
        &snap.document.tasks,
        active_claim.as_ref(),
        prior_refusals,
        questions,
        variant,
    )
}

/// Build a work packet for CLI and MCP surfaces, serving planned PRDs strictly from
/// `prds.approved_markdown` (`R003`, `R004`) while permitting metadata-only (`create_prd`)
/// PRDs with `material_sha256 == None` and unplanned tasks to render without a PRD file.
pub fn build_work_packet(
    store: &Store,
    task_id: &TaskId,
    variant: PacketVariant,
) -> Result<WorkPacket, Refusal> {
    let task = store.get_task(task_id)?;
    let approved = if task.unplanned || store.get_prd(&task.prd_id)?.material_sha256.is_none() {
        None
    } else {
        Some(store.load_approved_prd(&task.prd_id)?)
    };
    let snap = store.canonical_snapshot()?;
    let active_claim = task
        .active_claim_id
        .as_ref()
        .map(|cid| store.get_claim(cid))
        .transpose()?;
    let prior_refusals = collect_task_prior_refusals(
        &snap.document.evidence_records,
        &snap.document.check_results,
        task_id,
    );
    let questions = collect_task_questions(&snap.document.task_questions, task_id);
    build_work_packet_from_loaded(
        &task,
        approved.as_ref(),
        &snap.document.tasks,
        active_claim.as_ref(),
        prior_refusals,
        questions,
        variant,
    )
}

/// Read-only equivalent of [`build_approved_work_packet`] (`R003`, `R004`, `T105`).
pub fn build_approved_work_packet_readonly(
    store: &mut ReadOnlyStore,
    task_id: &TaskId,
    variant: PacketVariant,
) -> Result<WorkPacket, Refusal> {
    let task = store.get_task(task_id)?;
    let approved = if task.unplanned {
        None
    } else {
        Some(store.load_approved_prd(&task.prd_id)?)
    };
    let snap = store.canonical_snapshot()?;
    let active_claim = task
        .active_claim_id
        .as_ref()
        .map(|cid| store.get_claim(cid))
        .transpose()?;
    let prior_refusals = collect_task_prior_refusals(
        &snap.document.evidence_records,
        &snap.document.check_results,
        task_id,
    );
    let questions = collect_task_questions(&snap.document.task_questions, task_id);
    build_work_packet_from_loaded(
        &task,
        approved.as_ref(),
        &snap.document.tasks,
        active_claim.as_ref(),
        prior_refusals,
        questions,
        variant,
    )
}
