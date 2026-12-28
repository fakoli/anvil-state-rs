//! Run a single selected closing review. The caller owns scheduling, never a task claim.
use super::*;
use crate::agents::qualify_closing_reviewer_in_dir;
use crate::findings::{
    ClosingVerificationConfig, record_rejected_report, route_confirmed_findings,
    verify_closing_report,
};

/// Read only the owner's Rust home. The merged workspace config may contain project overrides.
pub fn owner_reviewer() -> Result<Option<String>, Refusal> {
    let path = crate::workspace::resolve_rust_home_dir()?.join("config.yaml");
    match anvil_core::config::load_workspace_config_layer(&path, anvil_core::YamlLimits::default())
    {
        Ok(layer) => Ok(layer.closing_reviewer),
        Err(anvil_core::ConfigError::FileNotFound { .. }) => Ok(None),
        Err(_) => {
            Err(Refusal::new(RefusalKind::ConfigError).with_detail("invalid owner configuration"))
        }
    }
}

/// Qualify the selected reviewer, capture its report and independently verify the evidence.
/// A failed qualification or exhausted attempt budget is recorded as not reviewed.
pub fn run_due_closing_review(
    store: &Store,
    repo_dir: &Path,
    review: &ClosingReviewView,
    owner_setting: Option<&str>,
    parent_env: &[(OsString, OsString)],
    config: &ClosingRunConfig,
    actor: &ActorId,
) -> Result<(), Refusal> {
    crate::require_not_closing_process("closing:run")?;
    let paths = ClosingReviewPaths::for_state_dir(store.state_dir());
    ensure_private_dir(&paths.root_dir, "closing root")?;
    let _lock = acquire_closing_file_lock(&paths.run_lock_path, "closing-run.lock")?;
    ensure_current(store, review)?;
    ensure_private_dir(&paths.runs_dir, "closing runs")?;
    let probe = paths.run_dir(&review.review_id)?;
    ensure_not_symlink(&probe).map_err(|_error| {
        Refusal::new(RefusalKind::IoError).with_detail("invalid previous review directory")
    })?;
    let cleanup = || {
        cleanup_closing_review_workspace(
            store.state_dir(),
            &review.review_id,
            config.folder.max_build_dir_bytes,
        )
    };
    // A supervisor can die while its model is still writing. Let that process finish,
    // then discard its late reply, never signalling a possibly reused PID.
    let previous_pid = match read_nofollow_regular_file_bounded(&probe.join("reviewer.pid"), 16) {
        Ok(bytes) => Some(
            serde_json::from_slice::<u32>(&bytes)
                .ok()
                .filter(|&pid| pid > 0 && (!cfg!(unix) || i32::try_from(pid).is_ok()))
                .ok_or_else(|| {
                    Refusal::new(RefusalKind::IoError).with_detail("invalid previous reviewer PID")
                })?,
        ),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(_) => {
            return Err(Refusal::new(RefusalKind::IoError)
                .with_detail("could not read previous reviewer PID"));
        }
    };
    if let Some(pid) = previous_pid {
        let started = Instant::now();
        let timeout =
            Duration::from_secs(config.timeout_secs.clamp(1, CLOSING_REVIEW_TIMEOUT_SECS));
        while crate::checks::default_is_pid_alive(pid) {
            if started.elapsed() >= timeout {
                return Err(Refusal::new(RefusalKind::InvalidInput)
                    .with_detail("previous reviewer is still active"));
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        ensure_current(store, review)?;
    }
    cleanup()?;
    let Some(setting) = owner_setting.map(str::trim).filter(|s| !s.is_empty()) else {
        record_missing_closing_reviewer(store, review, actor.clone(), Timestamp::now())?;
        return Ok(());
    };
    let path = parent_env
        .iter()
        .rev()
        .find(|(key, _)| key.eq_ignore_ascii_case("PATH"))
        .map(|(_, value)| value.as_os_str());
    let attempts = store
        .list_closing_review_attempts(Some(&review.review_id))?
        .into_iter()
        .map(|attempt| attempt.attempt_number)
        .max()
        .unwrap_or(0);
    let reject = |reason: &str| {
        record_rejected_report(store, review, Vec::new(), reason, actor, Timestamp::now())
            .map(|_| ())
    };
    if attempts >= config.max_attempts.clamp(1, CLOSING_REVIEW_MAX_ATTEMPTS) {
        return reject("closing review interrupted and attempt limit reached");
    }
    let Ok(plan) = validate_closing_reviewer_setting(setting, &AllowlistedAgentCli::ALL) else {
        return reject("invalid closing_reviewer setting");
    };
    if plan.cli == AllowlistedAgentCli::Pi
        && plan.model.to_ascii_lowercase().starts_with("openrouter/")
    {
        return reject("a metered Pi provider is not enabled for automatic review");
    }

    ensure_private_dir(&probe, "closing qualification")?;
    let qualification = qualify_closing_reviewer_in_dir(
        plan.cli,
        &plan.model,
        &plan.effort,
        &probe,
        parent_env,
        path,
        config.timeout_secs,
    );
    cleanup()?;
    ensure_current(store, review)?;
    if !qualification.qualified {
        let reason = if qualification.binary_found {
            qualification
                .failure_reason
                .as_deref()
                .unwrap_or("missing probe evidence")
        } else {
            "configured program unavailable"
        };
        return reject(&format!("closing reviewer qualification failed: {reason}"));
    }
    let result = run_locked(
        store,
        repo_dir,
        review,
        Some(setting),
        &[plan.cli],
        parent_env,
        path,
        config,
        actor,
        Timestamp::now(),
        Some(attempts),
    );
    if let Err(error) = result {
        cleanup()?;
        if ensure_current(store, review).is_ok() {
            reject("unable to prepare or verify the isolated review")?;
        }
        return Err(error);
    }
    Ok(())
}

pub(crate) fn ensure_current(store: &Store, review: &ClosingReviewView) -> Result<(), Refusal> {
    let current = store.current_closing_review(&review.prd_id)?;
    if current.is_some_and(|r| {
        r.review_id == review.review_id
            && r.result_key == review.result_key
            && r.integrated_commit == review.integrated_commit
            && r.approved_revision == review.approved_revision
            && matches!(
                r.status,
                ClosingReviewStatus::Due | ClosingReviewStatus::Running
            )
    }) && ReadOnlyStore::open_consistent_read(store.state_dir())?
        .load_approved_prd(&review.prd_id)?
        .revision
        == review.approved_revision
    {
        Ok(())
    } else {
        Err(Refusal::new(RefusalKind::StaleRevision)
            .with_detail("closing result is no longer current"))
    }
}

pub(super) fn verify_captured(
    store: &Store,
    repo_dir: &Path,
    workspace: &ClosingReviewWorkspace,
    review: &ClosingReviewView,
    report: &str,
    config: &ClosingVerificationConfig,
    actor: &ActorId,
) -> Result<(), Refusal> {
    let now = Timestamp::now();
    // Import callers allow optional headers. Unattended runs must echo this exact identity.
    let parsed = anvil_core::parse_untrusted_closing_report(
        report,
        MAX_CLOSING_FINDINGS_BYTES as usize,
        MAX_FINDINGS_JSON_DEPTH,
    );
    let Ok(parsed) = parsed else {
        record_rejected_report(
            store,
            review,
            Vec::new(),
            "invalid closing report schema",
            actor,
            now,
        )?;
        return Ok(());
    };
    if parsed.prd_id.as_deref() != Some(review.prd_id.as_str())
        || parsed.review_id.as_ref() != Some(&review.review_id)
        || parsed.integrated_commit.as_ref() != Some(&review.integrated_commit)
    {
        record_rejected_report(
            store,
            review,
            Vec::new(),
            "closing report identity missing or mismatched",
            actor,
            now,
        )?;
        return Ok(());
    }
    // Never run checks using the reviewer's worktree, git configuration or build cache.
    let mut clean = workspace.clone();
    let paths = ClosingReviewPaths::for_state_dir(store.state_dir());
    clean.run_dir = paths.verification_dir(&review.review_id)?;
    clean.copy_dir = clean.run_dir.join("copy");
    clean.build_dir = clean.run_dir.join("build");
    for dir in [&clean.run_dir, &clean.copy_dir, &clean.build_dir] {
        create_private_dir(dir).map_err(|_error| {
            Refusal::new(RefusalKind::IoError)
                .with_detail("could not create clean closing verification directory")
        })?;
    }
    materialize_isolated_commit_copy(repo_dir, &clean.copy_dir, &review.integrated_commit)?;
    for commit in parsed
        .findings
        .iter()
        .filter_map(|finding| finding.test_commit.as_deref())
        .filter(|oid| is_full_hex_oid(oid))
        .collect::<BTreeSet<_>>()
    {
        // Missing commits stay unconfirmed. Only the verifier decides which test refs to retain.
        if commit_exists_in_repo(&workspace.copy_dir, commit) {
            run_closing_git_os(
                &clean.copy_dir,
                &[
                    OsStr::new("fetch"),
                    OsStr::new(LOCAL_COMMIT_UPLOAD_PACK),
                    OsStr::new("--quiet"),
                    OsStr::new("--no-tags"),
                    OsStr::new("--"),
                    workspace.copy_dir.as_os_str(),
                    OsStr::new(commit),
                ],
                &[],
            )?;
        }
    }
    let result =
        verify_closing_report(store, repo_dir, &clean, review, report, config, actor, now)?;
    if result.accepted {
        route_confirmed_findings(store, &review.review_id, actor, Timestamp::now())?;
    }
    Ok(())
}
