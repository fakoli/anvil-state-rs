//! Authenticated Central Hub API v2 endpoints, single-writer arbitration,
//! `(actor, host_id, claim_id)` custody enforcement, and optional
//! `require_pushed_commit` verification (`v0.7-central-hub:T005`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use anvil_actions::{Refusal, RefusalKind, apply, claims::compare_next_tasks, plan, questions};
use anvil_core::{
    AcceptanceDecision, ActorId, AnvilConfig, ApprovalAuthority, CheckCompletedData,
    CheckOutcomeKind, CheckReuseInputs, ClaimId, ClaimStatus, CommandProof, ConfigError,
    ConfigLayer, DiffProof, EventPayload, EvidenceBundle, HostAttribution, HostId, MAX_PRD_BYTES,
    PrdStatus, ProofId, TaskId, TaskPriority, TaskStatus, Timestamp, VerificationContract,
    YamlLimits, parse_prd, sha256_hex,
};
use anvil_git::GitRepo;
use anvil_protocol::v2::{
    API_V2_VERSION, HubAddTaskRequestV2, HubAddTaskResponseV2, HubAnswerQuestionRequestV2,
    HubAnswerQuestionResponseV2, HubApplyDecisionV2, HubApplyRequestV2, HubApplyResponseV2,
    HubAskQuestionRequestV2, HubAskQuestionResponseV2, HubClaimRequestV2, HubClaimResponseV2,
    HubClaimSummaryV2, HubErrorCodeV2, HubHostAttributionV2, HubNextResponseV2,
    HubPacketResponseV2, HubPlanRequestV2, HubPlanResponseV2, HubPrdApproveActionV2,
    HubPrdApproveRequestV2, HubPrdApproveResponseV2, HubPrdCloseRequestV2, HubPrdCloseResolutionV2,
    HubPrdCloseResponseV2, HubPrdListResponseV2, HubPrdParseRequestV2, HubPrdParseResponseV2,
    HubPrdShowResponseV2, HubPrdSummaryV2, HubQuestionSummaryV2, HubReleaseRequestV2,
    HubReleaseResponseV2, HubStatusResponseV2, HubSubmitRequestV2, HubSubmitResponseV2,
    HubTaskListResponseV2, HubTaskShowResponseV2, HubTaskSummaryV2, QuestionAnswerDecisionV2,
};
use anvil_store::{
    AskTaskQuestionInput, AskTaskQuestionOutcome, ClaimIdentity, ClaimTaskInput, ClaimView,
    CreateTaskInput, ExpectedPrdRevision, ParsedPrdSyncMetadata, PrdView, PrdWriteBase,
    SCHEMA_VERSION, Store, StoreError, TaskQuestionView, TaskView, open_readonly_connection,
    read_projection,
};
use axum::Json;
use axum::extract::{FromRequest, Path as AxumPath, Request, State};
use axum::http::{StatusCode, Uri};
use rusqlite::Connection;
use serde::de::DeserializeOwned;

use crate::EnrolledRepository;
use crate::backend::BackendRegistry;
use crate::error::{HubApiError, map_hub_store_error, sanitize_message};
use crate::routes::{AppState, StrictJson, parse_allowed_query_hub, reject_any_query_hub};
use crate::settings::{
    ensure_no_symlink_under, reject_secret_or_control, reject_secret_or_control_multiline,
};
use crate::snapshot::{extract_prd_decisions, normalize_prd_id, read_managed_prd_markdown};

const DEFAULT_HUB_LEASE_TTL_SECS: i64 = 4 * 3600;
const MAX_HUB_LEASE_TTL_SECS: i64 = 24 * 3600;

/// Strict JSON body extractor for Hub routes emitting [`HubApiError`] on failure.
#[derive(Debug)]
pub struct StrictHubJson<T>(pub T);

impl<S, T> FromRequest<S> for StrictHubJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = HubApiError;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        StrictJson::<T>::from_request(req, state)
            .await
            .map(|StrictJson(value)| Self(value))
            .map_err(HubApiError::from_api_error)
    }
}

/// Resolved enrolled repository and effective project policy for a Hub route.
#[derive(Debug, Clone)]
pub struct ResolvedHubProject {
    pub repo: EnrolledRepository,
    pub project_key: String,
    pub config: AnvilConfig,
}

/// Serialized Central Hub write operations executed on the single-writer actor thread.
#[derive(Debug)]
pub enum HubWriteOp {
    AddTask {
        request: HubAddTaskRequestV2,
    },
    Claim {
        task_id: String,
        request: HubClaimRequestV2,
    },
    Submit {
        task_id: String,
        request: HubSubmitRequestV2,
    },
    Apply {
        task_id: String,
        request: HubApplyRequestV2,
    },
    Release {
        task_id: String,
        request: HubReleaseRequestV2,
    },
    AskQuestion {
        task_id: String,
        request: HubAskQuestionRequestV2,
    },
    AnswerQuestion {
        question_id: String,
        request: HubAnswerQuestionRequestV2,
    },
    PrdParse {
        prd_id: String,
        request: HubPrdParseRequestV2,
    },
    PrdApprove {
        prd_id: String,
        request: HubPrdApproveRequestV2,
    },
    PrdClose {
        prd_id: String,
        request: HubPrdCloseRequestV2,
    },
    Plan {
        prd_id: String,
        request: HubPlanRequestV2,
    },
}

impl HubWriteOp {
    /// Short audit action label for host logs and frontier broadcasts.
    #[must_use]
    pub const fn action_label(&self) -> &'static str {
        match self {
            Self::AddTask { .. } => "hub.task.add",
            Self::Claim { .. } => "hub.task.claim",
            Self::Submit { .. } => "hub.task.submit",
            Self::Apply { .. } => "hub.task.apply",
            Self::Release { .. } => "hub.task.release",
            Self::AskQuestion { .. } => "hub.question.ask",
            Self::AnswerQuestion { .. } => "hub.question.answer",
            Self::PrdParse { .. } => "hub.prd.parse",
            Self::PrdApprove { .. } => "hub.prd.approve",
            Self::PrdClose { .. } => "hub.prd.close",
            Self::Plan { .. } => "hub.prd.plan",
        }
    }

    /// Actor string for audit logging.
    #[must_use]
    pub fn actor_label(&self) -> &str {
        match self {
            Self::AddTask { request } => &request.actor,
            Self::Claim { request, .. } => &request.actor,
            Self::Submit { request, .. } => &request.actor,
            Self::Apply { request, .. } => &request.actor,
            Self::Release { request, .. } => &request.actor,
            Self::AskQuestion { request, .. } => &request.actor,
            Self::AnswerQuestion { request, .. } => &request.actor,
            Self::PrdParse { request, .. } => &request.actor,
            Self::PrdApprove { request, .. } => &request.actor,
            Self::PrdClose { request, .. } => &request.actor,
            Self::Plan { request, .. } => &request.actor,
        }
    }

    /// Target entity identifier for audit logging.
    #[must_use]
    pub fn target_label(&self) -> Option<String> {
        match self {
            Self::AddTask { .. } => None,
            Self::Claim { task_id, .. }
            | Self::Submit { task_id, .. }
            | Self::Apply { task_id, .. }
            | Self::Release { task_id, .. }
            | Self::AskQuestion { task_id, .. } => Some(task_id.clone()),
            Self::AnswerQuestion { question_id, .. } => Some(question_id.clone()),
            Self::PrdParse { prd_id, .. }
            | Self::PrdApprove { prd_id, .. }
            | Self::PrdClose { prd_id, .. }
            | Self::Plan { prd_id, .. } => Some(prd_id.clone()),
        }
    }
}

/// Typed outcome returned by the single-writer actor for [`HubWriteOp`].
#[derive(Debug)]
pub enum HubWriteOutcome {
    AddTask(HubAddTaskResponseV2),
    Claim(HubClaimResponseV2),
    Submit(HubSubmitResponseV2),
    Apply(HubApplyResponseV2),
    Release(HubReleaseResponseV2),
    AskQuestion(HubAskQuestionResponseV2),
    AnswerQuestion(HubAnswerQuestionResponseV2),
    PrdParse(HubPrdParseResponseV2),
    PrdApprove(HubPrdApproveResponseV2),
    PrdClose(HubPrdCloseResponseV2),
    Plan(HubPlanResponseV2),
}

// ---------------------------------------------------------------------------
// Project resolution & effective config loading
// ---------------------------------------------------------------------------

fn load_effective_repo_config(
    repo: &EnrolledRepository,
    forbidden: &[&Path],
) -> Result<AnvilConfig, HubApiError> {
    let mut layer = ConfigLayer::default();
    if ensure_no_symlink_under(&repo.state_dir, Path::new("config.yaml")).is_ok() {
        let state_cfg = repo.state_dir.join("config.yaml");
        match anvil_core::config::load_workspace_config_layer(&state_cfg, YamlLimits::default()) {
            Ok(loaded) => {
                layer = layer.merge_over(&loaded);
            }
            Err(ConfigError::FileNotFound { .. }) => {}
            Err(err) => {
                return Err(HubApiError::with_forbidden_paths(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    HubErrorCodeV2::StoreError,
                    err.to_string(),
                    forbidden,
                ));
            }
        }
    }
    let repo_cfg = repo.repo_root.join(".anvil-rs").join("config.yaml");
    if repo_cfg.is_file()
        && ensure_no_symlink_under(&repo.repo_root, Path::new(".anvil-rs/config.yaml")).is_ok()
    {
        match anvil_core::config::load_workspace_config_layer(&repo_cfg, YamlLimits::default()) {
            Ok(loaded) => {
                layer = layer.merge_over(&loaded);
            }
            Err(ConfigError::FileNotFound { .. }) => {}
            Err(err) => {
                return Err(HubApiError::with_forbidden_paths(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    HubErrorCodeV2::StoreError,
                    err.to_string(),
                    forbidden,
                ));
            }
        }
    }
    anvil_core::config::merge_config_layers(
        &ConfigLayer::default(),
        &layer,
        &ConfigLayer::default(),
    )
    .map_err(|err| {
        HubApiError::with_forbidden_paths(
            StatusCode::INTERNAL_SERVER_ERROR,
            HubErrorCodeV2::StoreError,
            err.to_string(),
            forbidden,
        )
    })
}

fn canonical_project_key_for_repo(repo: &EnrolledRepository, config: &AnvilConfig) -> String {
    if let Some(explicit) = config.hub_project.as_ref() {
        return explicit.as_str().to_owned();
    }
    if let Ok(git_repo) = GitRepo::discover(&repo.repo_root)
        && let Ok(identity) = git_repo.hub_project_identity(None)
    {
        return identity.project_key.as_str().to_owned();
    }
    repo.project_id.clone()
}

impl ResolvedHubProject {
    fn load(repo: EnrolledRepository) -> Result<Self, HubApiError> {
        let config = load_effective_repo_config(&repo, &repo.forbidden_paths())?;
        let project_key = canonical_project_key_for_repo(&repo, &config);
        Ok(Self {
            repo,
            project_key,
            config,
        })
    }

    fn open_store(&self, backends: &BackendRegistry) -> Result<Store, HubApiError> {
        backends
            .open_local_store(&self.repo.id, &self.repo.state_dir)
            .map_err(|err| map_hub_store_error(&err, &self.repo.forbidden_paths()))
    }
}

async fn resolve_hub_project(
    state: &AppState,
    raw_project_key: &str,
) -> Result<ResolvedHubProject, HubApiError> {
    let trimmed = raw_project_key.trim();
    if trimmed.is_empty() {
        return Err(HubApiError::invalid_request(
            "Project key must not be empty.",
        ));
    }
    reject_secret_or_control(trimmed, "project_key").map_err(HubApiError::from_api_error)?;

    let workspaces = Arc::clone(&state.workspaces);
    let trimmed = trimmed.to_owned();
    tokio::task::spawn_blocking(move || {
        // Catalog refresh, configuration loading and Git discovery all perform blocking I/O.
        let repos = workspaces.enrolled_repositories();
        // Exact repository and project IDs take precedence over normalized Hub keys.
        if let Some(repo) = repos
            .iter()
            .find(|repo| repo.id == trimmed || repo.project_id == trimmed)
        {
            return ResolvedHubProject::load(repo.clone());
        }
        for repo in repos {
            let resolved = ResolvedHubProject::load(repo)?;
            if resolved.project_key.eq_ignore_ascii_case(&trimmed) {
                return Ok(resolved);
            }
        }

        Err(HubApiError::new(
            StatusCode::NOT_FOUND,
            HubErrorCodeV2::NotFound,
            format!("Project `{trimmed}` is not enrolled on this Hub."),
        ))
    })
    .await
    .map_err(|err| HubApiError::store_error(format!("Hub project resolution failed: {err}")))?
}

fn require_hub_writable(state: &AppState, project: &ResolvedHubProject) -> Result<(), HubApiError> {
    if !state.security.allow_writes() {
        return Err(HubApiError::new(
            StatusCode::FORBIDDEN,
            HubErrorCodeV2::ReadOnlySession,
            "Hub server is running in read-only mode.",
        ));
    }
    if !project.repo.native_writer {
        return Err(HubApiError::new(
            StatusCode::FORBIDDEN,
            HubErrorCodeV2::ReadOnlySession,
            "This repository is configured as read-only on this Hub.",
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Conversion & state helpers
// ---------------------------------------------------------------------------

fn state_version(conn: &Connection) -> Result<u64, StoreError> {
    let seq: i64 = conn.query_row("SELECT COALESCE(MAX(seq), 0) FROM events_index", [], |r| {
        r.get(0)
    })?;
    Ok(u64::try_from(seq).unwrap_or(0))
}

fn current_state_version(store: &Store) -> u64 {
    open_readonly_connection(&store.db_path())
        .and_then(|conn| state_version(&conn))
        .unwrap_or(0)
}

fn task_evidence_meta(
    store: &Store,
    task_id: &TaskId,
    claim_id: Option<&ClaimId>,
) -> (Option<String>, Option<String>) {
    open_readonly_connection(&store.db_path())
        .map(|conn| task_evidence_on_conn(&conn, task_id, claim_id))
        .unwrap_or_default()
}

fn task_evidence_on_conn(
    conn: &Connection,
    task_id: &TaskId,
    claim_id: Option<&ClaimId>,
) -> (Option<String>, Option<String>) {
    let latest = conn
        .prepare(
            "SELECT payload_json FROM events_index
             WHERE action = 'evidence_submitted'
             ORDER BY seq DESC",
        )
        .ok()
        .and_then(|mut stmt| {
            let mut rows = stmt.query([]).ok()?;
            while let Ok(Some(row)) = rows.next() {
                if let Ok(json) = row.get::<_, String>(0)
                    && let Ok(EventPayload::EvidenceSubmitted(data)) = serde_json::from_str(&json)
                    && data.task_id == *task_id
                    && claim_id.is_none_or(|id| data.claim_id == *id)
                {
                    let commit = data
                        .commit_sha
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned);
                    return Some((data.claim_id, commit));
                }
            }
            None
        });
    let Some((claim_id, event_commit)) = latest.or_else(|| claim_id.cloned().map(|id| (id, None)))
    else {
        return (None, None);
    };
    let bundle = read_projection::load_evidence_bundle(conn, task_id, &claim_id).ok();
    let commit_sha = event_commit.or_else(|| {
        bundle.as_ref().and_then(|b| {
            b.diff_proofs
                .iter()
                .rev()
                .find_map(|d| {
                    d.head_commit
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                })
                .map(str::to_owned)
        })
    });
    let digest = bundle.and_then(|b| b.digest().ok());
    (commit_sha, digest)
}

fn parse_actor(raw: &str) -> Result<ActorId, HubApiError> {
    reject_secret_or_control(raw, "actor").map_err(HubApiError::from_api_error)?;
    ActorId::new(raw.trim().to_owned())
        .map_err(|err| HubApiError::invalid_request(format!("Invalid actor: {err}")))
}

fn parse_identity(
    actor: &str,
    host: &HubHostAttributionV2,
) -> Result<(ActorId, HostId, HostAttribution), HubApiError> {
    let actor = parse_actor(actor)?;
    reject_secret_or_control(&host.host_id, "host.host_id").map_err(HubApiError::from_api_error)?;
    if let Some(os) = host.os.as_deref() {
        reject_secret_or_control(os, "host.os").map_err(HubApiError::from_api_error)?;
    }
    if let Some(arch) = host.arch.as_deref() {
        reject_secret_or_control(arch, "host.arch").map_err(HubApiError::from_api_error)?;
    }
    let host_id = HostId::new(host.host_id.trim().to_owned())
        .map_err(|err| HubApiError::invalid_request(format!("Invalid host_id: {err}")))?;
    let attr = HostAttribution {
        host_id: Some(host_id.clone()),
        os: host.os.clone(),
        arch: host.arch.clone(),
    };
    attr.validate()
        .map_err(|err| HubApiError::invalid_request(format!("Invalid host attribution: {err}")))?;
    Ok((actor, host_id, attr))
}

fn resolve_task(
    store: &Store,
    raw_task_id: &str,
    forbidden: &[&Path],
) -> Result<TaskView, HubApiError> {
    let conn = open_readonly_connection(&store.db_path())
        .map_err(|err| map_hub_store_error(&err, forbidden))?;
    resolve_task_on_conn(&conn, raw_task_id, forbidden)
}

fn resolve_task_on_conn(
    conn: &Connection,
    raw_task_id: &str,
    forbidden: &[&Path],
) -> Result<TaskView, HubApiError> {
    let trimmed = raw_task_id.trim();
    if trimmed.is_empty() {
        return Err(HubApiError::invalid_request("task_id must not be empty."));
    }
    reject_secret_or_control(trimmed, "task_id").map_err(HubApiError::from_api_error)?;
    if let Ok(exact) = TaskId::new(trimmed.to_owned())
        && let Ok(task) = read_projection::load_task(conn, &exact)
    {
        return Ok(task);
    }
    let tasks =
        read_projection::list_tasks(conn).map_err(|err| map_hub_store_error(&err, forbidden))?;
    let suffix = format!(":{trimmed}");
    let mut matches = tasks.into_iter().filter(|task| {
        task.task_id.as_str().ends_with(&suffix) || task.task_id.as_str() == trimmed
    });
    match (matches.next(), matches.next()) {
        (Some(task), None) => Ok(task),
        (None, _) => Err(HubApiError::new(
            StatusCode::NOT_FOUND,
            HubErrorCodeV2::NotFound,
            format!("Task `{trimmed}` was not found."),
        )),
        _ => Err(HubApiError::invalid_request(format!(
            "Task identifier `{trimmed}` is ambiguous across PRDs; pass a qualified `prd:TNNN` ID."
        ))),
    }
}

fn claimed_task(
    store: &Store,
    task_id: &str,
    forbidden: &[&Path],
    missing: impl FnOnce(&TaskId) -> String,
) -> Result<(TaskView, ClaimView), HubApiError> {
    let task = resolve_task(store, task_id, forbidden)?;
    let claim_id = task.active_claim_id.as_ref().ok_or_else(|| {
        HubApiError::with_forbidden_paths(
            StatusCode::CONFLICT,
            HubErrorCodeV2::StateConflict,
            missing(&task.task_id),
            forbidden,
        )
    })?;
    let claim = store
        .get_claim(claim_id)
        .map_err(|err| map_hub_store_error(&err, forbidden))?;
    Ok((task, claim))
}

fn task_to_summary(
    task: &TaskView,
    active_claims: &HashMap<String, ClaimView>,
) -> HubTaskSummaryV2 {
    let claim = task
        .active_claim_id
        .as_ref()
        .and_then(|cid| active_claims.get(cid.as_str()));
    HubTaskSummaryV2 {
        id: task.task_id.as_str().to_owned(),
        prd_id: if task.unplanned {
            None
        } else {
            Some(task.prd_id.as_str().to_owned())
        },
        feature_id: None,
        title: task.title.clone(),
        description: task.description.clone(),
        status: task.status,
        priority: task.priority,
        task_type: task.task_type,
        dependencies: task
            .depends_on
            .iter()
            .map(|d| d.as_str().to_owned())
            .collect(),
        conflict_files: task.conflict_files.clone(),
        verification_commands: task.verification_contract.required_commands.clone(),
        active_claim_id: task.active_claim_id.as_ref().map(|c| c.as_str().to_owned()),
        active_claim_actor: claim.map(|c| c.holder.as_str().to_owned()),
        active_claim_host_id: claim.and_then(|c| c.host_id.as_ref().map(|h| h.as_str().to_owned())),
        active_claim_lease_expires_at: claim.map(|c| c.lease_expires_at.to_rfc3339_z()),
        updated_at: task.updated_at.to_rfc3339_z(),
    }
}

fn claim_to_summary(claim: &ClaimView) -> HubClaimSummaryV2 {
    HubClaimSummaryV2 {
        claim_id: claim.claim_id.as_str().to_owned(),
        task_id: claim.task_id.as_str().to_owned(),
        actor: claim.holder.as_str().to_owned(),
        host_id: claim.host_id.as_ref().map(|h| h.as_str().to_owned()),
        session_id: claim.session_id.clone().unwrap_or_default(),
        status: claim.status,
        branch: claim.branch.clone(),
        lease_expires_at: claim.lease_expires_at.to_rfc3339_z(),
        created_at: claim.claimed_at.to_rfc3339_z(),
    }
}

fn question_to_summary(q: &TaskQuestionView) -> HubQuestionSummaryV2 {
    HubQuestionSummaryV2 {
        question_id: q.question_id.clone(),
        task_id: q.task_id.as_str().to_owned(),
        asked_by: q.asked_by.as_str().to_owned(),
        asked_at: q.asked_at.to_rfc3339_z(),
        question: q.question.clone(),
        assumption: q.assumption.clone(),
        blocked_task: q.blocked_task,
        answered: q.answered_at.is_some(),
        answer: q.answer.clone(),
        answered_by: q.answered_by.as_ref().map(|a| a.as_str().to_owned()),
        answered_at: q.answered_at.map(|ts| ts.to_rfc3339_z()),
    }
}

fn prd_to_summary(prd: &PrdView, task_count: u64) -> HubPrdSummaryV2 {
    HubPrdSummaryV2 {
        prd_id: prd.prd_id.as_str().to_owned(),
        title: prd.title.clone(),
        status: prd.status,
        revision: prd.revision,
        source_digest: prd.content_sha256.clone(),
        task_count,
        updated_at: prd.updated_at.to_rfc3339_z(),
    }
}

fn holds_reservation(claim: &ClaimView, task: &TaskView) -> bool {
    claim.task_id == task.task_id
        || claim
            .conflict_groups
            .iter()
            .any(|group| task.conflict_groups.contains(group))
        || claim.conflict_files.iter().any(|file| {
            task.conflict_files
                .iter()
                .any(|path| anvil_core::claim_paths_overlap(file, path))
        })
}

fn active_claims_map(claims: impl IntoIterator<Item = ClaimView>) -> HashMap<String, ClaimView> {
    claims
        .into_iter()
        .filter(|claim| claim.status == ClaimStatus::Active)
        .map(|claim| (claim.claim_id.to_string(), claim))
        .collect()
}

fn is_valid_commit_sha(raw: &str) -> bool {
    (raw.len() == 40 || raw.len() == 64)
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn verify_pushed_commit_policy(
    repo_root: &Path,
    commit_sha: Option<&str>,
    client_pushed_verified: bool,
    forbidden: &[&Path],
) -> Result<bool, HubApiError> {
    let Some(sha) = commit_sha.map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(HubApiError::with_forbidden_paths(
            StatusCode::CONFLICT,
            HubErrorCodeV2::CommitNotPushed,
            "Project policy requires a pushed commit SHA before approval, but no commit_sha was supplied.",
            forbidden,
        ));
    };
    if !is_valid_commit_sha(sha) {
        return Err(HubApiError::with_forbidden_paths(
            StatusCode::CONFLICT,
            HubErrorCodeV2::CommitNotPushed,
            "Project policy requires a full lowercase hex commit SHA before approval.",
            forbidden,
        )
        .with_expected_commit_sha(Some(sha.to_owned())));
    }

    // Inspect local Git remotes without network access.
    let remotes_out = Command::new("git")
        .arg("-C")
        .arg(repo_root)
        .arg("remote")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output();
    let has_remote = remotes_out
        .ok()
        .filter(|o| o.status.success())
        .is_some_and(|o| !String::from_utf8_lossy(&o.stdout).trim().is_empty());

    if has_remote {
        let contains = Command::new("git")
            .arg("-C")
            .arg(repo_root)
            .args(["branch", "-r", "--contains", sha])
            .env("GIT_TERMINAL_PROMPT", "0")
            .output();
        if let Ok(out) = contains
            && out.status.success()
            && !String::from_utf8_lossy(&out.stdout).trim().is_empty()
        {
            return Ok(true);
        }
        // If the commit exists locally in the Hub mirror yet is NOT reachable from any
        // remote-tracking branch, fail closed even if the caller claimed pushed_commit_verified.
        let exists_locally = Command::new("git")
            .arg("-C")
            .arg(repo_root)
            .args(["cat-file", "-e", &format!("{sha}^{{commit}}")])
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
            .ok()
            .is_some_and(|o| o.status.success());
        if exists_locally || !client_pushed_verified {
            return Err(HubApiError::with_forbidden_paths(
                StatusCode::CONFLICT,
                HubErrorCodeV2::CommitNotPushed,
                format!(
                    "Commit {sha} is not present on any remote-tracking branch; push the commit before approving."
                ),
                forbidden,
            )
            .with_expected_commit_sha(Some(sha.to_owned())));
        }
        return Ok(true);
    }

    // Remote-less Hub store: require explicit verified flag from the caller.
    if !client_pushed_verified {
        return Err(HubApiError::with_forbidden_paths(
            StatusCode::CONFLICT,
            HubErrorCodeV2::CommitNotPushed,
            format!(
                "Project policy requires a pushed commit before approval; commit {sha} has not been verified as pushed."
            ),
            forbidden,
        )
        .with_expected_commit_sha(Some(sha.to_owned())));
    }
    Ok(true)
}

fn generate_claim_id(
    task_id: &TaskId,
    actor: &ActorId,
    host_id: &HostId,
    now: Timestamp,
) -> Result<ClaimId, HubApiError> {
    let seed = format!(
        "{}:{}:{}:{}:{}",
        task_id.as_str(),
        actor.as_str(),
        host_id.as_str(),
        now.to_rfc3339_z(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let digest = sha256_hex(seed.as_bytes());
    ClaimId::new(format!("CLM-{}", &digest[..12]))
        .map_err(|err| HubApiError::store_error(format!("Failed to generate claim ID: {err}")))
}

fn generate_proof_id(prefix: &str, seed: &str) -> Result<ProofId, HubApiError> {
    let digest = sha256_hex(seed.as_bytes());
    ProofId::new(format!("{prefix}-{}", &digest[..12]))
        .map_err(|err| HubApiError::store_error(format!("Failed to generate proof ID: {err}")))
}

fn map_refusal_to_hub_error(refusal: Refusal, forbidden: &[&Path]) -> HubApiError {
    let (status, code) = match refusal.kind {
        RefusalKind::NotFound => (StatusCode::NOT_FOUND, HubErrorCodeV2::NotFound),
        RefusalKind::InvalidInput => (StatusCode::BAD_REQUEST, HubErrorCodeV2::InvalidRequest),
        RefusalKind::StaleRevision | RefusalKind::StaleClaim | RefusalKind::StaleState => {
            (StatusCode::CONFLICT, HubErrorCodeV2::StaleState)
        }
        RefusalKind::ClaimConflict | RefusalKind::FileConflict => {
            (StatusCode::CONFLICT, HubErrorCodeV2::ConflictLocked)
        }
        RefusalKind::ClaimExpired | RefusalKind::MaxClaimAgeExceeded => {
            (StatusCode::CONFLICT, HubErrorCodeV2::LeaseExpired)
        }
        RefusalKind::ClaimNotHolder => (StatusCode::CONFLICT, HubErrorCodeV2::HostCustodyMismatch),
        _ => (StatusCode::CONFLICT, HubErrorCodeV2::StateConflict),
    };
    let msg = refusal
        .detail()
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| refusal.to_string());
    HubApiError::with_forbidden_paths(status, code, msg, forbidden)
}

impl HubApiError {
    fn invalid_request(message: impl AsRef<str>) -> Self {
        Self::new(
            StatusCode::BAD_REQUEST,
            HubErrorCodeV2::InvalidRequest,
            message,
        )
    }

    fn store_error(message: impl AsRef<str>) -> Self {
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            HubErrorCodeV2::StoreError,
            message,
        )
    }

    fn unexpected_outcome(action: &str) -> Self {
        Self::store_error(format!("Unexpected writer outcome for hub {action}."))
    }

    fn with_holder(self, claim: &ClaimView) -> Self {
        self.with_claim_context(
            Some(claim.claim_id.to_string()),
            Some(claim.holder.to_string()),
            claim.host_id.as_ref().map(ToString::to_string),
            Some(claim.lease_expires_at.to_rfc3339_z()),
        )
    }
}

fn verify_active_claim_custody(
    claim: &ClaimView,
    actor: &ActorId,
    host_id: &HostId,
    expected_claim_id: Option<&str>,
    now: Timestamp,
    forbidden: &[&Path],
) -> Result<(), HubApiError> {
    if let Some(exp_cid) = expected_claim_id
        && claim.claim_id.as_str() != exp_cid
    {
        return Err(HubApiError::with_forbidden_paths(
            StatusCode::CONFLICT,
            HubErrorCodeV2::HostCustodyMismatch,
            format!(
                "Claim `{exp_cid}` does not match active claim `{}`.",
                claim.claim_id
            ),
            forbidden,
        )
        .with_holder(claim));
    }

    if now >= claim.lease_expires_at || now >= claim.max_expires_at {
        return Err(HubApiError::with_forbidden_paths(
            StatusCode::CONFLICT,
            HubErrorCodeV2::LeaseExpired,
            format!(
                "Claim `{}` expired at {}. Re-claim before retrying.",
                claim.claim_id,
                claim.lease_expires_at.to_rfc3339_z()
            ),
            forbidden,
        )
        .with_holder(claim));
    }

    if claim.holder != *actor {
        return Err(HubApiError::with_forbidden_paths(
            StatusCode::CONFLICT,
            HubErrorCodeV2::HostCustodyMismatch,
            format!(
                "Actor `{actor}` does not hold claim `{}` (held by `{}`).",
                claim.claim_id, claim.holder
            ),
            forbidden,
        )
        .with_holder(claim));
    }

    if let Some(bound_host) = claim.host_id.as_ref()
        && bound_host != host_id
    {
        return Err(HubApiError::with_forbidden_paths(
            StatusCode::CONFLICT,
            HubErrorCodeV2::HostCustodyMismatch,
            format!(
                "Host `{host_id}` cannot act on claim `{}` bound to host `{bound_host}`.",
                claim.claim_id
            ),
            forbidden,
        )
        .with_holder(claim));
    }

    Ok(())
}

fn parse_task_status_filter(raw: &str) -> Result<TaskStatus, HubApiError> {
    serde_json::from_value::<TaskStatus>(serde_json::Value::String(raw.to_owned())).map_err(|err| {
        HubApiError::invalid_request(format!("Invalid task status filter `{raw}`: {err}."))
    })
}

// ---------------------------------------------------------------------------
// Read Handlers (7 GET endpoints)
// ---------------------------------------------------------------------------

async fn read_hub_project<T: Send + 'static>(
    state: &AppState,
    project_key: &str,
    read: impl FnOnce(ResolvedHubProject, &Connection) -> Result<T, HubApiError> + Send + 'static,
) -> Result<Json<T>, HubApiError> {
    let resolved = resolve_hub_project(state, project_key).await?;
    let repo = resolved.repo.clone();
    state
        .backends
        .require_local_backend(&repo.id, &repo.state_dir)
        .map_err(|err| map_hub_store_error(&err, &repo.forbidden_paths()))?;
    state
        .read_pool
        .with_read_tx(&repo.id, &repo.repo_root, &repo.state_dir, move |conn| {
            // A detached projection without its event log is not an initialized repository.
            let events = resolved
                .repo
                .state_dir
                .join(anvil_store::EVENTS_LOG_FILENAME);
            if !std::fs::symlink_metadata(events).is_ok_and(|meta| meta.is_file()) {
                return Ok(Err(HubApiError::store_error(
                    "Hub repository event log is unavailable.",
                )));
            }
            Ok(read(resolved, conn))
        })
        .await
        .map_err(HubApiError::from_api_error)?
        .map(Json)
}

/// `GET /api/v2/hub/projects/{project_key}/status`
pub async fn hub_get_status(
    State(state): State<Arc<AppState>>,
    AxumPath(project_key): AxumPath<String>,
    uri: Uri,
) -> Result<Json<HubStatusResponseV2>, HubApiError> {
    reject_any_query_hub(&uri)?;
    read_hub_project(&state, &project_key, move |resolved, conn| {
        let forbidden = resolved.repo.forbidden_paths();
        let store_error = |err| map_hub_store_error(&err, &forbidden);
        let status = read_projection::load_status(conn).map_err(store_error)?;
        let prds = read_projection::list_prds(conn).map_err(store_error)?;
        let tasks = read_projection::list_tasks(conn).map_err(store_error)?;
        let open_questions =
            read_projection::list_unanswered_questions(conn).map_err(store_error)?;
        let mut task_counts: BTreeMap<String, u64> = BTreeMap::new();
        for t in &tasks {
            *task_counts.entry(t.status.to_string()).or_insert(0) += 1;
        }
        let default_prd_id = prds
            .iter()
            .find(|p| p.status == PrdStatus::Approved)
            .or_else(|| prds.first())
            .map(|p| p.prd_id.as_str().to_owned());
        Ok(HubStatusResponseV2 {
            api_version: API_V2_VERSION.to_owned(),
            project_key: resolved.project_key,
            repository_id: resolved.repo.id,
            project_id: status.project_id.as_str().to_owned(),
            project_name: status.name,
            default_prd_id,
            state_version: status.last_event_seq,
            schema_version: u64::from(SCHEMA_VERSION),
            require_pushed_commit: resolved.config.require_pushed_commit,
            prd_count: u64::try_from(prds.len()).unwrap_or(u64::MAX),
            task_counts,
            active_claims: u64::try_from(status.active_claim_count).unwrap_or(u64::MAX),
            open_questions: u64::try_from(open_questions.len()).unwrap_or(u64::MAX),
            observed_at: Timestamp::now().to_rfc3339_z(),
        })
    })
    .await
}

/// `GET /api/v2/hub/projects/{project_key}/next`
pub async fn hub_get_next(
    State(state): State<Arc<AppState>>,
    AxumPath(project_key): AxumPath<String>,
    uri: Uri,
) -> Result<Json<HubNextResponseV2>, HubApiError> {
    let query = parse_allowed_query_hub(&uri, &["prd_id"])?;
    let prd_filter = query.get("prd_id").cloned();
    read_hub_project(&state, &project_key, move |resolved, conn| {
        let forbidden = resolved.repo.forbidden_paths();
        let store_error = |err| map_hub_store_error(&err, &forbidden);
        // Keep the recommendation and version on one snapshot. The writer
        // reaps stale leases, but an accepted task retains its reservations.
        let all_tasks = read_projection::list_tasks(conn).map_err(store_error)?;
        let reservations = active_claims_map(
            read_projection::list_blocking_claims(conn, Timestamp::now()).map_err(store_error)?,
        );
        let done_ids: HashSet<_> = all_tasks
            .iter()
            .filter(|task| task.status == TaskStatus::Done)
            .map(|task| &task.task_id)
            .collect();
        // A revision can leave tasks Ready while revoking their owner's approval.
        // Only the built-in small list is unplanned. Closing repairs still have an owner.
        let approved_prds: HashSet<_> = read_projection::list_prds(conn)
            .map_err(store_error)?
            .into_iter()
            .filter(|prd| prd.validate_approval().is_ok())
            .map(|prd| prd.prd_id)
            .collect();

        let prd_norm = prd_filter
            .as_deref()
            .map(|p| normalize_prd_id(p).map_err(HubApiError::from_api_error))
            .transpose()?;

        let mut ready_count = 0u64;
        let mut blocked_by_conflicts = 0u64;
        let mut selected: Option<&TaskView> = None;

        for task in all_tasks.iter().filter(|task| {
            task.status == TaskStatus::Ready
                && prd_norm.as_ref().is_none_or(|id| *id == task.prd_id)
                && (task.unplanned || approved_prds.contains(&task.prd_id))
                && task.depends_on.iter().all(|dep| done_ids.contains(dep))
        }) {
            ready_count += 1;
            if reservations
                .values()
                .any(|claim| holds_reservation(claim, task))
            {
                blocked_by_conflicts += 1;
            } else if selected.is_none_or(|best| compare_next_tasks(task, best).is_lt()) {
                selected = Some(task);
            }
        }

        Ok(HubNextResponseV2 {
            api_version: API_V2_VERSION.to_owned(),
            project_key: resolved.project_key,
            state_version: read_projection::load_status(conn)
                .map_err(store_error)?
                .last_event_seq,
            task: selected.map(|task| task_to_summary(task, &reservations)),
            ready_count,
            blocked_by_conflicts,
        })
    })
    .await
}

/// `GET /api/v2/hub/projects/{project_key}/tasks`
pub async fn hub_list_tasks(
    State(state): State<Arc<AppState>>,
    AxumPath(project_key): AxumPath<String>,
    uri: Uri,
) -> Result<Json<HubTaskListResponseV2>, HubApiError> {
    let query = parse_allowed_query_hub(&uri, &["prd_id", "status"])?;
    let prd_filter = query.get("prd_id").cloned();
    let status_filter = query
        .get("status")
        .map(|s| parse_task_status_filter(s))
        .transpose()?;
    read_hub_project(&state, &project_key, move |resolved, conn| {
        let forbidden = resolved.repo.forbidden_paths();
        let store_error = |err| map_hub_store_error(&err, &forbidden);
        let prd_norm = prd_filter
            .as_deref()
            .map(|p| normalize_prd_id(p).map_err(HubApiError::from_api_error))
            .transpose()?;
        let active_claims =
            active_claims_map(read_projection::list_claims(conn).map_err(store_error)?);
        let tasks: Vec<HubTaskSummaryV2> = read_projection::list_tasks(conn)
            .map_err(store_error)?
            .into_iter()
            .filter(|t| prd_norm.as_ref().is_none_or(|pf| t.prd_id == *pf))
            .filter(|t| status_filter.is_none_or(|sf| t.status == sf))
            .map(|t| task_to_summary(&t, &active_claims))
            .collect();
        let total = u64::try_from(tasks.len()).unwrap_or(u64::MAX);
        Ok(HubTaskListResponseV2 {
            api_version: API_V2_VERSION.to_owned(),
            project_key: resolved.project_key,
            state_version: state_version(conn).map_err(store_error)?,
            tasks,
            total,
        })
    })
    .await
}

/// `GET /api/v2/hub/projects/{project_key}/tasks/{task_id}`
pub async fn hub_show_task(
    State(state): State<Arc<AppState>>,
    AxumPath((project_key, task_id)): AxumPath<(String, String)>,
    uri: Uri,
) -> Result<Json<HubTaskShowResponseV2>, HubApiError> {
    reject_any_query_hub(&uri)?;
    read_hub_project(&state, &project_key, move |resolved, conn| {
        let forbidden = resolved.repo.forbidden_paths();
        let store_error = |err| map_hub_store_error(&err, &forbidden);
        let task = resolve_task_on_conn(conn, &task_id, &forbidden)?;
        let tid = task.task_id.clone();
        let task_claims: Vec<_> = read_projection::list_claims(conn)
            .map_err(store_error)?
            .into_iter()
            .filter(|claim| claim.task_id == tid)
            .collect();
        let claims = task_claims.iter().map(claim_to_summary).collect();
        let active_claims = active_claims_map(task_claims);
        let questions: Vec<HubQuestionSummaryV2> =
            read_projection::list_task_questions(conn, Some(&tid))
                .map_err(store_error)?
                .iter()
                .map(question_to_summary)
                .collect();
        let (latest_commit_sha, latest_evidence_digest) = task_evidence_on_conn(conn, &tid, None);
        Ok(HubTaskShowResponseV2 {
            api_version: API_V2_VERSION.to_owned(),
            project_key: resolved.project_key,
            state_version: state_version(conn).map_err(store_error)?,
            task: task_to_summary(&task, &active_claims),
            claims,
            questions,
            latest_commit_sha,
            latest_evidence_digest,
        })
    })
    .await
}

/// `GET /api/v2/hub/projects/{project_key}/tasks/{task_id}/packet`
pub async fn hub_get_packet(
    State(state): State<Arc<AppState>>,
    AxumPath((project_key, task_id)): AxumPath<(String, String)>,
    uri: Uri,
) -> Result<Json<HubPacketResponseV2>, HubApiError> {
    reject_any_query_hub(&uri)?;
    read_hub_project(&state, &project_key, move |resolved, conn| {
        let forbidden = resolved.repo.forbidden_paths();
        let store_error = |err| map_hub_store_error(&err, &forbidden);
        let task = resolve_task_on_conn(conn, &task_id, &forbidden)?;
        let tid = task.task_id.clone();
        let active_claims =
            active_claims_map(read_projection::list_claims(conn).map_err(store_error)?);
        let active_claim = task
            .active_claim_id
            .as_ref()
            .and_then(|cid| active_claims.get(cid.as_str()))
            .map(claim_to_summary);
        let open_questions: Vec<HubQuestionSummaryV2> =
            read_projection::list_task_questions(conn, Some(&tid))
                .map_err(store_error)?
                .iter()
                .filter(|q| q.answered_at.is_none())
                .map(question_to_summary)
                .collect();
        let mut md = format!("# Work Packet: {} — {}\n\n", task.task_id, task.title);
        if !task.description.trim().is_empty() {
            md.push_str(&task.description);
            md.push_str("\n\n");
        }
        md.push_str("## Acceptance Criteria\n");
        for ac in &task.acceptance_criteria {
            md.push_str(&format!("- {ac}\n"));
        }
        md.push_str("\n## Verification Commands\n");
        for cmd in &task.verification_contract.required_commands {
            md.push_str(&format!("- `{cmd}`\n"));
        }
        if resolved.config.require_pushed_commit {
            md.push_str(
                "\n> Policy: `require_pushed_commit = true` — push commits before approval.\n",
            );
        }
        let summary = task_to_summary(&task, &active_claims);
        Ok(HubPacketResponseV2 {
            api_version: API_V2_VERSION.to_owned(),
            project_key: resolved.project_key,
            state_version: state_version(conn).map_err(store_error)?,
            acceptance_criteria: task.acceptance_criteria,
            verification_commands: task.verification_contract.required_commands,
            dependencies: summary.dependencies.clone(),
            conflict_files: task.conflict_files,
            task: summary,
            active_claim,
            open_questions,
            require_pushed_commit: resolved.config.require_pushed_commit,
            markdown: sanitize_message(&md, &forbidden),
        })
    })
    .await
}

/// `GET /api/v2/hub/projects/{project_key}/prds`
pub async fn hub_list_prds(
    State(state): State<Arc<AppState>>,
    AxumPath(project_key): AxumPath<String>,
    uri: Uri,
) -> Result<Json<HubPrdListResponseV2>, HubApiError> {
    reject_any_query_hub(&uri)?;
    read_hub_project(&state, &project_key, move |resolved, conn| {
        let forbidden = resolved.repo.forbidden_paths();
        let store_error = |err| map_hub_store_error(&err, &forbidden);
        let tasks = read_projection::list_tasks(conn).map_err(store_error)?;
        let mut counts: HashMap<String, u64> = HashMap::new();
        for t in &tasks {
            *counts.entry(t.prd_id.as_str().to_owned()).or_insert(0) += 1;
        }
        let prds: Vec<HubPrdSummaryV2> = read_projection::list_prds(conn)
            .map_err(store_error)?
            .into_iter()
            .map(|p| {
                let tc = counts.get(p.prd_id.as_str()).copied().unwrap_or(0);
                prd_to_summary(&p, tc)
            })
            .collect();
        let total = u64::try_from(prds.len()).unwrap_or(u64::MAX);
        Ok(HubPrdListResponseV2 {
            api_version: API_V2_VERSION.to_owned(),
            project_key: resolved.project_key,
            state_version: state_version(conn).map_err(store_error)?,
            prds,
            total,
        })
    })
    .await
}

/// `GET /api/v2/hub/projects/{project_key}/prds/{prd_id}`
pub async fn hub_show_prd(
    State(state): State<Arc<AppState>>,
    AxumPath((project_key, prd_id)): AxumPath<(String, String)>,
    uri: Uri,
) -> Result<Json<HubPrdShowResponseV2>, HubApiError> {
    reject_any_query_hub(&uri)?;
    read_hub_project(&state, &project_key, move |resolved, conn| {
        let forbidden = resolved.repo.forbidden_paths();
        let store_error = |err| map_hub_store_error(&err, &forbidden);
        let pid = normalize_prd_id(&prd_id).map_err(HubApiError::from_api_error)?;
        let prd = read_projection::load_prd(conn, &pid).map_err(store_error)?;
        let tasks = read_projection::list_tasks_for_prd(conn, &pid).map_err(store_error)?;
        let markdown = read_managed_prd_markdown(&resolved.repo.state_dir, pid.as_str())
            .map_err(HubApiError::from_api_error)?
            .unwrap_or_default();
        let open_decisions = u64::try_from(extract_prd_decisions(pid.as_str(), &markdown).0.len())
            .unwrap_or(u64::MAX);
        Ok(HubPrdShowResponseV2 {
            api_version: API_V2_VERSION.to_owned(),
            project_key: resolved.project_key,
            state_version: state_version(conn).map_err(store_error)?,
            prd: prd_to_summary(&prd, u64::try_from(tasks.len()).unwrap_or(u64::MAX)),
            markdown,
            open_decisions,
        })
    })
    .await
}

// ---------------------------------------------------------------------------
// Write Handlers (11 POST endpoints -> serialized single-writer actor)
// ---------------------------------------------------------------------------

async fn dispatch_hub_write(
    state: &AppState,
    project_key: &str,
    uri: &Uri,
    op: HubWriteOp,
) -> Result<HubWriteOutcome, HubApiError> {
    reject_any_query_hub(uri)?;
    let resolved = resolve_hub_project(state, project_key).await?;
    require_hub_writable(state, &resolved)?;
    state.writer.execute_hub(resolved, op).await
}

/// `POST /api/v2/hub/projects/{project_key}/tasks/add`
pub async fn hub_add_task(
    State(state): State<Arc<AppState>>,
    AxumPath(project_key): AxumPath<String>,
    uri: Uri,
    StrictHubJson(request): StrictHubJson<HubAddTaskRequestV2>,
) -> Result<Json<HubAddTaskResponseV2>, HubApiError> {
    let op = HubWriteOp::AddTask { request };
    match dispatch_hub_write(&state, &project_key, &uri, op).await? {
        HubWriteOutcome::AddTask(resp) => Ok(Json(resp)),
        _ => Err(HubApiError::unexpected_outcome("add task")),
    }
}

/// `POST /api/v2/hub/projects/{project_key}/tasks/{task_id}/claim`
pub async fn hub_claim_task(
    State(state): State<Arc<AppState>>,
    AxumPath((project_key, task_id)): AxumPath<(String, String)>,
    uri: Uri,
    StrictHubJson(request): StrictHubJson<HubClaimRequestV2>,
) -> Result<Json<HubClaimResponseV2>, HubApiError> {
    let op = HubWriteOp::Claim { task_id, request };
    match dispatch_hub_write(&state, &project_key, &uri, op).await? {
        HubWriteOutcome::Claim(resp) => Ok(Json(resp)),
        _ => Err(HubApiError::unexpected_outcome("claim")),
    }
}

/// `POST /api/v2/hub/projects/{project_key}/tasks/{task_id}/submit`
pub async fn hub_submit_task(
    State(state): State<Arc<AppState>>,
    AxumPath((project_key, task_id)): AxumPath<(String, String)>,
    uri: Uri,
    StrictHubJson(request): StrictHubJson<HubSubmitRequestV2>,
) -> Result<Json<HubSubmitResponseV2>, HubApiError> {
    let op = HubWriteOp::Submit { task_id, request };
    match dispatch_hub_write(&state, &project_key, &uri, op).await? {
        HubWriteOutcome::Submit(resp) => Ok(Json(resp)),
        _ => Err(HubApiError::unexpected_outcome("submit")),
    }
}

/// `POST /api/v2/hub/projects/{project_key}/tasks/{task_id}/apply`
pub async fn hub_apply_task(
    State(state): State<Arc<AppState>>,
    AxumPath((project_key, task_id)): AxumPath<(String, String)>,
    uri: Uri,
    StrictHubJson(request): StrictHubJson<HubApplyRequestV2>,
) -> Result<Json<HubApplyResponseV2>, HubApiError> {
    let op = HubWriteOp::Apply { task_id, request };
    match dispatch_hub_write(&state, &project_key, &uri, op).await? {
        HubWriteOutcome::Apply(resp) => Ok(Json(resp)),
        _ => Err(HubApiError::unexpected_outcome("apply")),
    }
}

/// `POST /api/v2/hub/projects/{project_key}/tasks/{task_id}/release`
pub async fn hub_release_task(
    State(state): State<Arc<AppState>>,
    AxumPath((project_key, task_id)): AxumPath<(String, String)>,
    uri: Uri,
    StrictHubJson(request): StrictHubJson<HubReleaseRequestV2>,
) -> Result<Json<HubReleaseResponseV2>, HubApiError> {
    let op = HubWriteOp::Release { task_id, request };
    match dispatch_hub_write(&state, &project_key, &uri, op).await? {
        HubWriteOutcome::Release(resp) => Ok(Json(resp)),
        _ => Err(HubApiError::unexpected_outcome("release")),
    }
}

/// `POST /api/v2/hub/projects/{project_key}/tasks/{task_id}/ask`
pub async fn hub_ask_question(
    State(state): State<Arc<AppState>>,
    AxumPath((project_key, task_id)): AxumPath<(String, String)>,
    uri: Uri,
    StrictHubJson(request): StrictHubJson<HubAskQuestionRequestV2>,
) -> Result<Json<HubAskQuestionResponseV2>, HubApiError> {
    let op = HubWriteOp::AskQuestion { task_id, request };
    match dispatch_hub_write(&state, &project_key, &uri, op).await? {
        HubWriteOutcome::AskQuestion(resp) => Ok(Json(resp)),
        _ => Err(HubApiError::unexpected_outcome("ask question")),
    }
}

/// `POST /api/v2/hub/projects/{project_key}/questions/{question_id}/answer`
pub async fn hub_answer_question(
    State(state): State<Arc<AppState>>,
    AxumPath((project_key, question_id)): AxumPath<(String, String)>,
    uri: Uri,
    StrictHubJson(request): StrictHubJson<HubAnswerQuestionRequestV2>,
) -> Result<Json<HubAnswerQuestionResponseV2>, HubApiError> {
    let op = HubWriteOp::AnswerQuestion {
        question_id,
        request,
    };
    match dispatch_hub_write(&state, &project_key, &uri, op).await? {
        HubWriteOutcome::AnswerQuestion(resp) => Ok(Json(resp)),
        _ => Err(HubApiError::unexpected_outcome("answer question")),
    }
}

/// `POST /api/v2/hub/projects/{project_key}/prds/{prd_id}/parse`
pub async fn hub_parse_prd(
    State(state): State<Arc<AppState>>,
    AxumPath((project_key, prd_id)): AxumPath<(String, String)>,
    uri: Uri,
    StrictHubJson(request): StrictHubJson<HubPrdParseRequestV2>,
) -> Result<Json<HubPrdParseResponseV2>, HubApiError> {
    let op = HubWriteOp::PrdParse { prd_id, request };
    match dispatch_hub_write(&state, &project_key, &uri, op).await? {
        HubWriteOutcome::PrdParse(resp) => Ok(Json(resp)),
        _ => Err(HubApiError::unexpected_outcome("PRD parse")),
    }
}

/// `POST /api/v2/hub/projects/{project_key}/prds/{prd_id}/approve`
pub async fn hub_approve_prd(
    State(state): State<Arc<AppState>>,
    AxumPath((project_key, prd_id)): AxumPath<(String, String)>,
    uri: Uri,
    StrictHubJson(request): StrictHubJson<HubPrdApproveRequestV2>,
) -> Result<Json<HubPrdApproveResponseV2>, HubApiError> {
    let op = HubWriteOp::PrdApprove { prd_id, request };
    match dispatch_hub_write(&state, &project_key, &uri, op).await? {
        HubWriteOutcome::PrdApprove(resp) => Ok(Json(resp)),
        _ => Err(HubApiError::unexpected_outcome("PRD approve")),
    }
}

/// `POST /api/v2/hub/projects/{project_key}/prds/{prd_id}/close`
pub async fn hub_close_prd(
    State(state): State<Arc<AppState>>,
    AxumPath((project_key, prd_id)): AxumPath<(String, String)>,
    uri: Uri,
    StrictHubJson(request): StrictHubJson<HubPrdCloseRequestV2>,
) -> Result<Json<HubPrdCloseResponseV2>, HubApiError> {
    let op = HubWriteOp::PrdClose { prd_id, request };
    match dispatch_hub_write(&state, &project_key, &uri, op).await? {
        HubWriteOutcome::PrdClose(resp) => Ok(Json(resp)),
        _ => Err(HubApiError::unexpected_outcome("PRD close")),
    }
}

/// `POST /api/v2/hub/projects/{project_key}/prds/{prd_id}/plan`
pub async fn hub_plan_prd(
    State(state): State<Arc<AppState>>,
    AxumPath((project_key, prd_id)): AxumPath<(String, String)>,
    uri: Uri,
    StrictHubJson(request): StrictHubJson<HubPlanRequestV2>,
) -> Result<Json<HubPlanResponseV2>, HubApiError> {
    let op = HubWriteOp::Plan { prd_id, request };
    match dispatch_hub_write(&state, &project_key, &uri, op).await? {
        HubWriteOutcome::Plan(resp) => Ok(Json(resp)),
        _ => Err(HubApiError::unexpected_outcome("plan")),
    }
}

// ---------------------------------------------------------------------------
// Single-writer actor executor (called strictly sequentially from `writer.rs`)
// ---------------------------------------------------------------------------

/// Execute a single Central Hub write operation inside the single-writer OS thread.
pub fn execute_hub_write(
    backends: &BackendRegistry,
    resolved: &ResolvedHubProject,
    op: HubWriteOp,
) -> Result<HubWriteOutcome, HubApiError> {
    let repo = &resolved.repo;
    let project_key = &resolved.project_key;
    let forbidden = repo.forbidden_paths();
    let store = resolved.open_store(backends)?;
    let store_error = |err| map_hub_store_error(&err, &forbidden);
    let now = Timestamp::now();

    match op {
        HubWriteOp::AddTask { request } => {
            let (actor, _, _) = parse_identity(&request.actor, &request.host)?;
            reject_secret_or_control(&request.title, "title")
                .map_err(HubApiError::from_api_error)?;
            reject_secret_or_control_multiline(&request.description, "description")
                .map_err(HubApiError::from_api_error)?;

            let (task_id, event_id) = if let Some(raw_prd_id) = request.prd_id.as_deref() {
                let pid = normalize_prd_id(raw_prd_id).map_err(HubApiError::from_api_error)?;
                let prd = store.get_prd(&pid).map_err(store_error)?;
                let existing = store.list_tasks_for_prd(&pid).map_err(store_error)?;
                let mut next_num: u64 = 1;
                for t in &existing {
                    if let Some(num_str) = t
                        .task_id
                        .as_str()
                        .rsplit_once(':')
                        .map(|(_, r)| r)
                        .unwrap_or(t.task_id.as_str())
                        .strip_prefix('T')
                        && let Ok(n) = num_str.parse::<u64>()
                    {
                        next_num = next_num.max(n.saturating_add(1));
                    }
                }
                let tid = TaskId::new(format!("{}:T{next_num:03}", pid.as_str()))
                    .map_err(|err| HubApiError::invalid_request(err.to_string()))?;
                let mut depends_on = Vec::with_capacity(request.dependencies.len());
                for dep in &request.dependencies {
                    depends_on.push(resolve_task(&store, dep, &forbidden)?.task_id);
                }
                let criteria = if request.acceptance_criteria.is_empty() {
                    vec![format!("Complete task: {}", request.title.trim())]
                } else {
                    request.acceptance_criteria.clone()
                };
                let ev = store
                    .create_task_with_metadata_and_type(
                        CreateTaskInput {
                            task_id: tid.clone(),
                            prd_id: pid,
                            title: request.title.trim().to_owned(),
                            acceptance_criteria: criteria,
                            conflict_files: request.conflict_files.clone(),
                            conflict_groups: Vec::new(),
                            depends_on,
                            verification_contract: VerificationContract {
                                required_commands: request.verification_commands.clone(),
                                ..VerificationContract::default()
                            },
                        },
                        request.description.clone(),
                        request.priority,
                        request.task_type,
                        actor.clone(),
                        now,
                    )
                    .map_err(store_error)?;
                if prd.status == PrdStatus::Approved {
                    store
                        .transition_task(&tid, TaskStatus::Reviewed, None, actor.clone(), now)
                        .map_err(store_error)?;
                    store
                        .transition_task(&tid, TaskStatus::Ready, None, actor, now)
                        .map_err(store_error)?;
                }
                (tid, ev.id.as_str().to_owned())
            } else {
                // Unplanned small tasks only store title, task_type, conflict_files, and one
                // verification command. Fail closed instead of silently dropping other fields.
                if !request.description.trim().is_empty() {
                    return Err(HubApiError::invalid_request(
                        "Standalone unplanned tasks do not support `description`; pass `prd_id` for full task metadata.",
                    ));
                }
                if request.priority != TaskPriority::Medium {
                    return Err(HubApiError::invalid_request(
                        "Standalone unplanned tasks only support default `medium` priority; pass `prd_id` for custom priority.",
                    ));
                }
                if !request.dependencies.is_empty() {
                    return Err(HubApiError::invalid_request(
                        "Standalone unplanned tasks do not support `dependencies`; pass `prd_id` to declare dependencies.",
                    ));
                }
                if !request.acceptance_criteria.is_empty() {
                    return Err(HubApiError::invalid_request(
                        "Standalone unplanned tasks do not support custom `acceptance_criteria`; pass `prd_id` for full task metadata.",
                    ));
                }
                if request.verification_commands.len() != 1 {
                    return Err(HubApiError::invalid_request(
                        "Standalone unplanned tasks require exactly one verification command in `verification_commands`; pass `prd_id` for multi-command contracts.",
                    ));
                }
                let check = request.verification_commands[0].as_str();
                let tid = store
                    .add_small_task_with_type(
                        &request.title,
                        check,
                        &request.conflict_files,
                        request.task_type,
                        actor,
                        now,
                    )
                    .map_err(store_error)?;
                (tid, format!("EVT-{}", current_state_version(&store)))
            };

            let task = store.get_task(&task_id).map_err(store_error)?;
            let active_claims = active_claims_map(
                task.active_claim_id
                    .as_ref()
                    .and_then(|id| store.get_claim(id).ok()),
            );
            Ok(HubWriteOutcome::AddTask(HubAddTaskResponseV2 {
                api_version: API_V2_VERSION.to_owned(),
                ok: true,
                project_key: project_key.clone(),
                state_version: current_state_version(&store),
                task: task_to_summary(&task, &active_claims),
                event_id,
            }))
        }

        HubWriteOp::Claim { task_id, request } => {
            let (actor, host_id, host_attr) = parse_identity(&request.actor, &request.host)?;
            if let Some(ref branch) = request.branch {
                reject_secret_or_control(branch, "branch").map_err(HubApiError::from_api_error)?;
            }
            if let Some(ref session_id) = request.session_id {
                reject_secret_or_control(session_id, "session_id")
                    .map_err(HubApiError::from_api_error)?;
            }
            let task = resolve_task(&store, &task_id, &forbidden)?;
            let tid = task.task_id.clone();
            let live_ver = current_state_version(&store);
            if let Some(expected_ver) = request.expected_state_version
                && expected_ver != live_ver
            {
                return Err(HubApiError::with_forbidden_paths(
                    StatusCode::CONFLICT,
                    HubErrorCodeV2::StaleState,
                    format!(
                        "Expected state_version {expected_ver}, but current state_version is {live_ver}."
                    ),
                    &forbidden,
                ));
            }
            if let Some(ref existing_cid) = task.active_claim_id
                && let Ok(existing_claim) = store.get_claim(existing_cid)
                && existing_claim.status == anvil_core::ClaimStatus::Active
                && now < existing_claim.lease_expires_at
                && now < existing_claim.max_expires_at
            {
                return Err(HubApiError::with_forbidden_paths(
                    StatusCode::CONFLICT,
                    HubErrorCodeV2::ConflictLocked,
                    format!(
                        "Task `{tid}` is already claimed by `{}`.",
                        existing_claim.holder
                    ),
                    &forbidden,
                )
                .with_holder(&existing_claim));
            }

            let lease_ttl_secs = request
                .lease_minutes
                .map(|m| ((m * 60.0).round() as i64).clamp(60, MAX_HUB_LEASE_TTL_SECS))
                .unwrap_or(DEFAULT_HUB_LEASE_TTL_SECS);
            let max_claim_age_secs = lease_ttl_secs.saturating_mul(4);
            let claim_id = generate_claim_id(&tid, &actor, &host_id, now)?;
            let ev = store
                .claim_task_with_host(
                    ClaimTaskInput {
                        task_id: tid.clone(),
                        claim_id: claim_id.clone(),
                        holder: actor,
                        lease_ttl_secs,
                        max_claim_age_secs,
                        identity: ClaimIdentity {
                            harness_name: Some("anvil-hub".to_owned()),
                            session_id: request.session_id.clone(),
                            ..ClaimIdentity::default()
                        },
                        now,
                    },
                    request.branch.clone(),
                    host_attr,
                )
                .map_err(|err| {
                    let error = map_hub_store_error(&err, &forbidden);
                    if let Some(blocker) = err.conflict_holder()
                        && let Ok(claim) = store.get_claim(&blocker.claim_id)
                    {
                        return error.with_holder(&claim);
                    }
                    error
                })?;

            let claim = store.get_claim(&claim_id).map_err(store_error)?;
            Ok(HubWriteOutcome::Claim(HubClaimResponseV2 {
                api_version: API_V2_VERSION.to_owned(),
                ok: true,
                project_key: project_key.clone(),
                state_version: current_state_version(&store),
                claim: claim_to_summary(&claim),
                event_id: ev.id.as_str().to_owned(),
            }))
        }

        HubWriteOp::Submit { task_id, request } => {
            let (actor, host_id, host_attr) = parse_identity(&request.actor, &request.host)?;
            reject_secret_or_control(&request.claim_id, "claim_id")
                .map_err(HubApiError::from_api_error)?;
            reject_secret_or_control_multiline(&request.summary, "summary")
                .map_err(HubApiError::from_api_error)?;
            if let Some(ref sha) = request.commit_sha {
                reject_secret_or_control(sha, "commit_sha").map_err(HubApiError::from_api_error)?;
                if !is_valid_commit_sha(sha) {
                    return Err(HubApiError::invalid_request(
                        "commit_sha must be a 40- or 64-character lowercase hex SHA.",
                    ));
                }
            }

            let (task, claim) = claimed_task(&store, &task_id, &forbidden, |tid| {
                format!("Task `{tid}` has no active claim.")
            })?;
            let tid = task.task_id;

            verify_active_claim_custody(
                &claim,
                &actor,
                &host_id,
                Some(request.claim_id.trim()),
                now,
                &forbidden,
            )?;

            for cmd in &request.commands_run {
                if cmd.exit_code != 0 {
                    return Err(HubApiError::with_forbidden_paths(
                        StatusCode::CONFLICT,
                        HubErrorCodeV2::StateConflict,
                        format!(
                            "Submitted verification command `{}` exited with status {}; all checks must pass before submission.",
                            cmd.command, cmd.exit_code
                        ),
                        &forbidden,
                    ));
                }
            }

            // Record passing check_results rows attributed to the satellite host so downstream
            // `apply --approve` satisfies T108 local/remote check-result verification gates.
            let tree_sha = request.commit_sha.clone().unwrap_or_else(|| {
                sha256_hex(format!("{tid}:{}", claim.claim_id).as_bytes())[..40].to_owned()
            });
            let os_label = format!(
                "{}-{}",
                host_attr.os.as_deref().unwrap_or("unknown"),
                host_attr.arch.as_deref().unwrap_or("unknown")
            );

            let mut command_proofs = Vec::with_capacity(request.commands_run.len());
            for (idx, cmd) in request.commands_run.iter().enumerate() {
                let proof_id = generate_proof_id(
                    "PRF",
                    &format!("cmd:{tid}:{}:{idx}:{}", claim.claim_id, cmd.command),
                )?;
                let stdout_sha = if cmd.stdout_digest.len() == 64
                    && cmd.stdout_digest.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    cmd.stdout_digest.to_ascii_lowercase()
                } else {
                    sha256_hex(cmd.stdout_digest.as_bytes())
                };
                let stderr_sha = if cmd.stderr_digest.len() == 64
                    && cmd.stderr_digest.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    cmd.stderr_digest.to_ascii_lowercase()
                } else {
                    sha256_hex(cmd.stderr_digest.as_bytes())
                };
                command_proofs.push(CommandProof {
                    id: proof_id,
                    command: cmd.command.clone(),
                    exit_code: cmd.exit_code,
                    stdout_sha256: stdout_sha,
                    stderr_sha256: stderr_sha,
                    duration_ms: cmd.duration_ms,
                    recorded_at: now,
                    working_dir_rel: Some(".".to_owned()),
                });

                let reuse_inputs = CheckReuseInputs {
                    tree: tree_sha.clone(),
                    command: cmd.command.clone(),
                    working_dir_rel: ".".to_owned(),
                    os: os_label.clone(),
                    program_version: "hub-satellite".to_owned(),
                    setup_commands: Vec::new(),
                    check_env: BTreeMap::new(),
                };
                let reuse_key = reuse_inputs.reuse_key().map_err(|err| {
                    HubApiError::with_forbidden_paths(
                        StatusCode::BAD_REQUEST,
                        HubErrorCodeV2::InvalidRequest,
                        err.to_string(),
                        &forbidden,
                    )
                })?;
                let result_id = format!(
                    "CHKRES-{}",
                    &sha256_hex(
                        format!(
                            "{tid}:{}:{idx}:{reuse_key}:{}",
                            claim.claim_id,
                            now.to_rfc3339_z()
                        )
                        .as_bytes()
                    )[..12]
                );
                store
                    .record_check_completed(
                        CheckCompletedData {
                            result_id,
                            check_id: None,
                            task_id: tid.clone(),
                            claim_id: Some(claim.claim_id.clone()),
                            commit_sha: request.commit_sha.clone(),
                            reuse_inputs,
                            reuse_key,
                            outcome: CheckOutcomeKind::Passed,
                            exit_code: Some(cmd.exit_code),
                            attempt_count: 1,
                            test_count: None,
                            output_extract: sanitize_message(&request.summary, &forbidden),
                            next_step: None,
                            reused_from_result_id: None,
                            duration_ms: cmd.duration_ms,
                            host_id: host_attr.host_id.clone(),
                            os: host_attr.os.clone(),
                            arch: host_attr.arch.clone(),
                        },
                        actor.clone(),
                        now,
                    )
                    .map_err(store_error)?;
            }

            let diff_proof_id = generate_proof_id(
                "PRF",
                &format!("diff:{tid}:{}:{}", claim.claim_id, now.to_rfc3339_z()),
            )?;
            let diff_sha = sha256_hex(
                format!(
                    "{}:{}:{}",
                    request.commit_sha.as_deref().unwrap_or(""),
                    request.files_changed.join(","),
                    request.summary
                )
                .as_bytes(),
            );
            let evidence = EvidenceBundle {
                command_proofs,
                diff_proofs: vec![DiffProof {
                    id: diff_proof_id,
                    base_commit: None,
                    head_commit: request.commit_sha.clone(),
                    files_changed: request.files_changed.clone(),
                    diff_sha256: diff_sha,
                    recorded_at: now,
                }],
                assertion_proofs: Vec::new(),
            };
            let evidence_digest = evidence
                .digest()
                .map_err(|err| HubApiError::store_error(err.to_string()))?;

            let ev = if !task.unplanned {
                let prd = store.get_prd(&task.prd_id).map_err(store_error)?;
                store
                    .submit_captured_evidence_with_host(
                        &prd,
                        &claim,
                        claim.session_id.as_deref(),
                        Vec::new(),
                        evidence,
                        request.commit_sha.clone(),
                        host_attr,
                        actor,
                        now,
                    )
                    .map_err(store_error)?
            } else {
                store
                    .submit_evidence_with_host(
                        &tid,
                        &claim.claim_id,
                        Vec::new(),
                        evidence,
                        host_attr,
                        actor,
                        now,
                    )
                    .map_err(store_error)?
            };

            let updated_task = store.get_task(&tid).map_err(store_error)?;
            Ok(HubWriteOutcome::Submit(HubSubmitResponseV2 {
                api_version: API_V2_VERSION.to_owned(),
                ok: true,
                project_key: project_key.clone(),
                state_version: current_state_version(&store),
                task_id: tid.as_str().to_owned(),
                claim_id: claim.claim_id.as_str().to_owned(),
                host_id: host_id.as_str().to_owned(),
                status: updated_task.status,
                evidence_digest,
                event_id: ev.id.as_str().to_owned(),
            }))
        }

        HubWriteOp::Apply { task_id, request } => {
            let (actor, _, _) = parse_identity(&request.actor, &request.host)?;
            if let Some(ref notes) = request.notes {
                reject_secret_or_control_multiline(notes, "notes")
                    .map_err(HubApiError::from_api_error)?;
            }
            if let Some(ref sha) = request.commit_sha {
                reject_secret_or_control(sha, "commit_sha").map_err(HubApiError::from_api_error)?;
            }
            let task = resolve_task(&store, &task_id, &forbidden)?;
            let tid = task.task_id.clone();
            let (effective_commit, pushed_verified, event_id) = match request.decision {
                HubApplyDecisionV2::Approved => {
                    let active_cid = apply::resolve_review_claim(&task, None)
                        .map_err(|r| map_refusal_to_hub_error(r, &forbidden))?;
                    let (evidence_commit, _) = task_evidence_meta(&store, &tid, Some(&active_cid));
                    if let Some(req_sha) = request
                        .commit_sha
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        && evidence_commit.as_deref() != Some(req_sha)
                    {
                        return Err(HubApiError::with_forbidden_paths(
                            StatusCode::CONFLICT,
                            HubErrorCodeV2::StateConflict,
                            "Requested commit_sha does not match the reviewed evidence commit SHA.",
                            &forbidden,
                        )
                        .with_expected_commit_sha(evidence_commit));
                    }
                    let verified = if resolved.config.require_pushed_commit {
                        verify_pushed_commit_policy(
                            &repo.repo_root,
                            evidence_commit.as_deref(),
                            request.pushed_commit_verified,
                            &forbidden,
                        )?
                    } else {
                        request.pushed_commit_verified
                    };
                    let parsed = if !task.unplanned {
                        read_managed_prd_markdown(&repo.state_dir, task.prd_id.as_str())
                            .map_err(HubApiError::from_api_error)?
                            .map(|md| parse_prd(&md))
                            .transpose()
                            .map_err(|err| {
                                HubApiError::with_forbidden_paths(
                                    StatusCode::CONFLICT,
                                    HubErrorCodeV2::StaleState,
                                    format!("Managed PRD failed to parse: {err}"),
                                    &forbidden,
                                )
                            })?
                    } else {
                        None
                    };
                    let review = apply::Review {
                        task_id: tid.clone(),
                        claim_id: active_cid,
                        reviewer: &actor,
                        decision: AcceptanceDecision::Approved,
                        rationale: Some(
                            request
                                .notes
                                .clone()
                                .unwrap_or_else(|| "Approved via Central Hub API v2".to_owned()),
                        ),
                        no_complete: false,
                        checkout_root: &repo.repo_root,
                        parsed_prd: parsed.as_ref(),
                    };
                    apply::apply(&store, review, now, |_, _| Ok(()))
                        .map_err(|r| map_refusal_to_hub_error(r, &forbidden))?;
                    (
                        evidence_commit,
                        verified,
                        format!("EVT-{}", current_state_version(&store)),
                    )
                }
                HubApplyDecisionV2::Rejected => {
                    let active_cid = apply::resolve_review_claim(&task, None)
                        .map_err(|r| map_refusal_to_hub_error(r, &forbidden))?;
                    let (evidence_commit, _) = task_evidence_meta(&store, &tid, Some(&active_cid));
                    let rationale = request
                        .notes
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            HubApiError::invalid_request(
                                "Rejecting a task requires non-empty notes.",
                            )
                        })?
                        .to_owned();
                    let review = apply::Review {
                        task_id: tid.clone(),
                        claim_id: active_cid,
                        reviewer: &actor,
                        decision: AcceptanceDecision::Rejected,
                        rationale: Some(rationale),
                        no_complete: true,
                        checkout_root: &repo.repo_root,
                        parsed_prd: None,
                    };
                    apply::apply(&store, review, now, |_, _| Ok(()))
                        .map_err(|r| map_refusal_to_hub_error(r, &forbidden))?;
                    (
                        evidence_commit,
                        false,
                        format!("EVT-{}", current_state_version(&store)),
                    )
                }
                HubApplyDecisionV2::Reopened => {
                    let (latest_sha, _) = task_evidence_meta(&store, &tid, None);
                    let reason = request
                        .notes
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("Reopened via Central Hub API v2");
                    if task.status == TaskStatus::Blocked {
                        store
                            .reopen_blocked_task(&tid, reason, actor, now)
                            .map_err(store_error)?;
                    } else if task.status == TaskStatus::Rejected {
                        store
                            .transition_task(
                                &tid,
                                TaskStatus::Drafted,
                                Some(reason.to_owned()),
                                actor.clone(),
                                now,
                            )
                            .map_err(store_error)?;
                        store
                            .transition_task(&tid, TaskStatus::Reviewed, None, actor.clone(), now)
                            .map_err(store_error)?;
                        store
                            .transition_task(&tid, TaskStatus::Ready, None, actor, now)
                            .map_err(store_error)?;
                    } else {
                        return Err(HubApiError::with_forbidden_paths(
                            StatusCode::CONFLICT,
                            HubErrorCodeV2::StateConflict,
                            format!(
                                "Task `{tid}` in status `{}` cannot be reopened.",
                                task.status
                            ),
                            &forbidden,
                        ));
                    }
                    (
                        latest_sha,
                        false,
                        format!("EVT-{}", current_state_version(&store)),
                    )
                }
            };

            let updated = store.get_task(&tid).map_err(store_error)?;
            Ok(HubWriteOutcome::Apply(HubApplyResponseV2 {
                api_version: API_V2_VERSION.to_owned(),
                ok: true,
                project_key: project_key.clone(),
                state_version: current_state_version(&store),
                task_id: tid.as_str().to_owned(),
                decision: request.decision,
                status: updated.status,
                commit_sha: effective_commit,
                pushed_commit_verified: pushed_verified,
                event_id,
            }))
        }

        HubWriteOp::Release { task_id, request } => {
            let (actor, host_id, _) = parse_identity(&request.actor, &request.host)?;
            if let Some(ref reason) = request.reason {
                reject_secret_or_control_multiline(reason, "reason")
                    .map_err(HubApiError::from_api_error)?;
            }
            let (task, claim) = claimed_task(&store, &task_id, &forbidden, |tid| {
                format!("Task `{tid}` has no active claim to release.")
            })?;
            let tid = task.task_id;

            if !request.force {
                verify_active_claim_custody(
                    &claim,
                    &actor,
                    &host_id,
                    request.claim_id.as_deref().map(str::trim),
                    now,
                    &forbidden,
                )?;
            } else if let Some(exp_cid) = request.claim_id.as_deref().map(str::trim)
                && claim.claim_id.as_str() != exp_cid
            {
                return Err(HubApiError::with_forbidden_paths(
                    StatusCode::CONFLICT,
                    HubErrorCodeV2::HostCustodyMismatch,
                    format!(
                        "Claim `{exp_cid}` does not match active claim `{}`.",
                        claim.claim_id
                    ),
                    &forbidden,
                ));
            }

            let reason = request
                .reason
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Released via Central Hub API v2")
                .to_owned();
            let ev = if request.force {
                store
                    .force_release_claim(&claim.claim_id, reason, actor, now)
                    .map_err(store_error)?
            } else {
                store
                    .release_claim(&claim.claim_id, reason, actor, now)
                    .map_err(store_error)?
            };
            let updated = store.get_task(&tid).map_err(store_error)?;
            Ok(HubWriteOutcome::Release(HubReleaseResponseV2 {
                api_version: API_V2_VERSION.to_owned(),
                ok: true,
                project_key: project_key.clone(),
                state_version: current_state_version(&store),
                task_id: tid.as_str().to_owned(),
                claim_id: claim.claim_id.to_string(),
                status: updated.status,
                event_id: ev.id.as_str().to_owned(),
            }))
        }

        HubWriteOp::AskQuestion { task_id, request } => {
            let (actor, host_id, _) = parse_identity(&request.actor, &request.host)?;
            reject_secret_or_control_multiline(&request.question, "question")
                .map_err(HubApiError::from_api_error)?;
            if let Some(ref assumption) = request.assumption {
                reject_secret_or_control_multiline(assumption, "assumption")
                    .map_err(HubApiError::from_api_error)?;
            }
            let (task, claim) = claimed_task(&store, &task_id, &forbidden, |tid| {
                format!("Task `{tid}` has no active claim.")
            })?;
            let tid = task.task_id;
            verify_active_claim_custody(
                &claim,
                &actor,
                &host_id,
                request.claim_id.as_deref().map(str::trim),
                now,
                &forbidden,
            )?;

            let assumption = if request.block_task {
                None
            } else {
                request.assumption.as_deref()
            };
            let outcome = store
                .ask_task_question(AskTaskQuestionInput {
                    task_id: &tid,
                    question: &request.question,
                    assumption,
                    session_id: claim.session_id.as_deref(),
                    actor,
                    now,
                })
                .map_err(store_error)?;
            let asked = match outcome {
                AskTaskQuestionOutcome::Asked(res) => res,
                AskTaskQuestionOutcome::NoActiveClaim => {
                    return Err(HubApiError::with_forbidden_paths(
                        StatusCode::CONFLICT,
                        HubErrorCodeV2::StateConflict,
                        format!("Task `{tid}` has no active claim."),
                        &forbidden,
                    ));
                }
                AskTaskQuestionOutcome::NotHolder { holder } => {
                    return Err(HubApiError::with_forbidden_paths(
                        StatusCode::CONFLICT,
                        HubErrorCodeV2::HostCustodyMismatch,
                        format!("Task `{tid}` is held by `{holder}`."),
                        &forbidden,
                    ));
                }
            };
            let questions = store.list_task_questions(Some(&tid)).map_err(store_error)?;
            let qview = questions
                .into_iter()
                .find(|q| q.question_id == asked.question_id)
                .ok_or_else(|| {
                    HubApiError::store_error("Recorded question missing from projection.")
                })?;
            Ok(HubWriteOutcome::AskQuestion(HubAskQuestionResponseV2 {
                api_version: API_V2_VERSION.to_owned(),
                ok: true,
                project_key: project_key.clone(),
                state_version: current_state_version(&store),
                question: question_to_summary(&qview),
                event_id: format!("EVT-{}", current_state_version(&store)),
            }))
        }

        HubWriteOp::AnswerQuestion {
            question_id,
            request,
        } => {
            let (actor, _, _) = parse_identity(&request.actor, &request.host)?;
            reject_secret_or_control(&question_id, "question_id")
                .map_err(HubApiError::from_api_error)?;
            reject_secret_or_control_multiline(&request.answer, "answer")
                .map_err(HubApiError::from_api_error)?;
            let disagrees = request.decision == QuestionAnswerDecisionV2::Disagree;
            let outcome = questions::answer(
                &store,
                questions::AnswerRequest {
                    question_id: question_id.clone(),
                    answer: request.answer.clone(),
                    disagrees,
                    actor,
                    now,
                },
            )
            .map_err(|r| map_refusal_to_hub_error(r, &forbidden))?;
            Ok(HubWriteOutcome::AnswerQuestion(
                HubAnswerQuestionResponseV2 {
                    api_version: API_V2_VERSION.to_owned(),
                    ok: true,
                    project_key: project_key.clone(),
                    state_version: current_state_version(&store),
                    task_id: outcome.task_id.as_str().to_owned(),
                    question_id: outcome.question_id,
                    decision: request.decision,
                    disagrees: outcome.disagrees,
                    reopened_to_ready: outcome.reopened_to_ready,
                    notified_holder: outcome.notified_holder,
                    follow_up_task_id: outcome.follow_up_task_id.map(|tid| tid.as_str().to_owned()),
                    answered_at: now.to_rfc3339_z(),
                },
            ))
        }

        HubWriteOp::PrdParse { prd_id, request } => {
            let (actor, _, _) = parse_identity(&request.actor, &request.host)?;
            if request.markdown.len() > MAX_PRD_BYTES {
                return Err(HubApiError::invalid_request(
                    "PRD markdown exceeds maximum allowed byte size.",
                ));
            }
            reject_secret_or_control_multiline(&request.markdown, "markdown")
                .map_err(HubApiError::from_api_error)?;
            let pid = normalize_prd_id(&prd_id).map_err(HubApiError::from_api_error)?;
            let parsed = parse_prd(&request.markdown)
                .map_err(|err| HubApiError::invalid_request(format!("PRD parse error: {err}")))?;
            let existing = store.get_prd(&pid).ok();
            let write_base = match (existing, request.expected_revision) {
                (Some(prd), Some(exp)) if prd.revision != exp => {
                    return Err(HubApiError::with_forbidden_paths(
                        StatusCode::CONFLICT,
                        HubErrorCodeV2::StaleState,
                        format!(
                            "PRD `{pid}` is at revision {}, expected {exp}.",
                            prd.revision
                        ),
                        &forbidden,
                    ));
                }
                (Some(prd), _) => PrdWriteBase::Revision(ExpectedPrdRevision {
                    expected_revision: prd.revision,
                    expected_source_sha256: prd.content_sha256,
                }),
                (None, Some(exp)) if exp > 0 => {
                    return Err(HubApiError::with_forbidden_paths(
                        StatusCode::CONFLICT,
                        HubErrorCodeV2::StaleState,
                        format!("PRD `{pid}` does not exist yet (expected revision {exp})."),
                        &forbidden,
                    ));
                }
                (None, _) => PrdWriteBase::Absent,
            };
            let synced = store
                .sync_prd_bytes_if_base(
                    pid.clone(),
                    request.markdown.as_bytes(),
                    ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
                    &write_base,
                    actor,
                    now,
                )
                .map_err(store_error)?;
            let task_count = store
                .list_tasks_for_prd(&pid)
                .map(|t| u64::try_from(t.len()).unwrap_or(u64::MAX))
                .unwrap_or(0);
            Ok(HubWriteOutcome::PrdParse(HubPrdParseResponseV2 {
                api_version: API_V2_VERSION.to_owned(),
                ok: true,
                project_key: project_key.clone(),
                state_version: current_state_version(&store),
                prd: prd_to_summary(synced.prd(), task_count),
                event_id: format!("EVT-{}", current_state_version(&store)),
            }))
        }

        HubWriteOp::PrdApprove { prd_id, request } => {
            let (actor, _, _) = parse_identity(&request.actor, &request.host)?;
            if let Some(ref notes) = request.notes {
                reject_secret_or_control_multiline(notes, "notes")
                    .map_err(HubApiError::from_api_error)?;
            }
            let pid = normalize_prd_id(&prd_id).map_err(HubApiError::from_api_error)?;
            let prd = store.get_prd(&pid).map_err(store_error)?;
            if let Some(exp) = request.expected_revision
                && prd.revision != exp
            {
                return Err(HubApiError::with_forbidden_paths(
                    StatusCode::CONFLICT,
                    HubErrorCodeV2::StaleState,
                    format!(
                        "PRD `{pid}` is at revision {}, expected {exp}.",
                        prd.revision
                    ),
                    &forbidden,
                ));
            }
            let expected = ExpectedPrdRevision {
                expected_revision: prd.revision,
                expected_source_sha256: prd.content_sha256.clone(),
            };
            let (target_status, authority) = match request.action {
                HubPrdApproveActionV2::Approve => (
                    PrdStatus::Approved,
                    Some(ApprovalAuthority::human_confirmed(actor.clone())),
                ),
                HubPrdApproveActionV2::RequestChanges => (PrdStatus::Reviewed, None),
                HubPrdApproveActionV2::Reject => {
                    if prd.status == PrdStatus::Reviewed {
                        (PrdStatus::Draft, None)
                    } else {
                        (PrdStatus::Archived, None)
                    }
                }
            };
            let ev = store
                .transition_prd_if_base(
                    &pid,
                    target_status,
                    &expected,
                    request.notes.clone(),
                    authority.as_ref(),
                    actor,
                    now,
                )
                .map_err(store_error)?;
            let updated = store.get_prd(&pid).map_err(store_error)?;
            let task_count = store
                .list_tasks_for_prd(&pid)
                .map(|t| u64::try_from(t.len()).unwrap_or(u64::MAX))
                .unwrap_or(0);
            Ok(HubWriteOutcome::PrdApprove(HubPrdApproveResponseV2 {
                api_version: API_V2_VERSION.to_owned(),
                ok: true,
                project_key: project_key.clone(),
                state_version: current_state_version(&store),
                prd: prd_to_summary(&updated, task_count),
                action: request.action,
                event_id: ev.id.as_str().to_owned(),
            }))
        }

        HubWriteOp::PrdClose { prd_id, request } => {
            let (actor, _, _) = parse_identity(&request.actor, &request.host)?;
            reject_secret_or_control_multiline(&request.reason, "reason")
                .map_err(HubApiError::from_api_error)?;
            let pid = normalize_prd_id(&prd_id).map_err(HubApiError::from_api_error)?;
            let target_status = match request.resolution {
                HubPrdCloseResolutionV2::Archived => PrdStatus::Archived,
                HubPrdCloseResolutionV2::Superseded => PrdStatus::Superseded,
            };
            let notes = match request.superseded_by.as_deref() {
                Some(sup) if !sup.trim().is_empty() => {
                    format!("{} (superseded_by: {})", request.reason.trim(), sup.trim())
                }
                _ => request.reason.trim().to_owned(),
            };
            let ev = store
                .transition_prd(&pid, target_status, Some(notes), None, actor, now)
                .map_err(store_error)?;
            let updated = store.get_prd(&pid).map_err(store_error)?;
            let task_count = store
                .list_tasks_for_prd(&pid)
                .map(|t| u64::try_from(t.len()).unwrap_or(u64::MAX))
                .unwrap_or(0);
            Ok(HubWriteOutcome::PrdClose(HubPrdCloseResponseV2 {
                api_version: API_V2_VERSION.to_owned(),
                ok: true,
                project_key: project_key.clone(),
                state_version: current_state_version(&store),
                prd: prd_to_summary(&updated, task_count),
                resolution: request.resolution,
                event_id: ev.id.as_str().to_owned(),
            }))
        }

        HubWriteOp::Plan { prd_id, request } => {
            let (actor, _, _) = parse_identity(&request.actor, &request.host)?;
            if request.prune_force {
                return Err(HubApiError::invalid_request(
                    "prune_force is not supported by the Hub planner; omit prune_force or set it to false.",
                ));
            }
            let pid = normalize_prd_id(&prd_id).map_err(HubApiError::from_api_error)?;
            let prd = store.get_prd(&pid).map_err(store_error)?;
            if let Some(exp) = request.expected_prd_revision
                && prd.revision != exp
            {
                return Err(HubApiError::with_forbidden_paths(
                    StatusCode::CONFLICT,
                    HubErrorCodeV2::StaleState,
                    format!(
                        "PRD `{pid}` is at revision {}, expected {exp}.",
                        prd.revision
                    ),
                    &forbidden,
                ));
            }
            let Some(markdown) = read_managed_prd_markdown(&repo.state_dir, pid.as_str())
                .map_err(HubApiError::from_api_error)?
            else {
                return Err(HubApiError::with_forbidden_paths(
                    StatusCode::CONFLICT,
                    HubErrorCodeV2::StateConflict,
                    "Managed PRD markdown is unavailable for planning.",
                    &forbidden,
                ));
            };
            let expected = plan::ExpectedPrdRevision {
                expected_revision: prd.revision,
                expected_source_sha256: prd.content_sha256.clone(),
            };
            let result = plan::plan_with_expected_revision(
                &store,
                &prd,
                &expected,
                &markdown,
                false,
                Vec::new(),
                actor,
                now,
            )
            .map_err(|r| map_refusal_to_hub_error(r, &forbidden))?;
            let plan::PlanOutcome {
                created_tasks,
                existing_tasks,
                updated_tasks,
                notified_claimed_tasks,
                withdrawn_tasks,
                ..
            } = result.outcome;
            let total_tasks = created_tasks.len()
                + existing_tasks.len()
                + updated_tasks.len()
                + notified_claimed_tasks.len();
            Ok(HubWriteOutcome::Plan(HubPlanResponseV2 {
                api_version: API_V2_VERSION.to_owned(),
                ok: true,
                project_key: project_key.clone(),
                state_version: current_state_version(&store),
                prd_id: pid.as_str().to_owned(),
                features: u64::try_from(result.feature_count).unwrap_or(u64::MAX),
                tasks: u64::try_from(total_tasks).unwrap_or(u64::MAX),
                created_tasks: created_tasks.into_iter().map(|id| id.to_string()).collect(),
                conflict_groups: 0,
                pruned_task_ids: withdrawn_tasks
                    .into_iter()
                    .map(|id| id.to_string())
                    .collect(),
                pruned_feature_ids: Vec::new(),
                warnings: Vec::new(),
            }))
        }
    }
}
