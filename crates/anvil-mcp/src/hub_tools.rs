//! Transparent Central Hub API v2 forwarding for all 12 registered stdio MCP tools
//! (`v0.7-central-hub:T008`, `R004`-`R007`).
//!
//! Security & fail-closed invariants:
//! - Operator-only Hub configuration (`server`, `api_key_file`, `api_key_env`, `host_id`)
//!   is resolved strictly from `McpServerConfig` CLI overrides, environment snapshot, or
//!   operator global configuration (`~/.anvil-rs/config.yaml` / `global_config_path()`).
//! - Any repository-local or git-tracked `.anvil-rs/config.yaml` attempting to set `server`,
//!   `api_key_file`, or `api_key_env` is refused fail-closed (`config_error`).
//! - Unreachable Hubs, bad API keys, expired leases, and custody mismatches return typed
//!   structured MCP error payloads with `recovery_hint` and ZERO local `.anvil-rs` side effects.

use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anvil_actions::workspace::normalize_prd_input;
use anvil_core::verify::{CommandRunner, CommandSpec, LocalCommandRunner};
use anvil_core::{
    ActorId, ConfigError, ConfigLayer, DEFAULT_LEASE_SECS, DEFAULT_MAX_COMMAND_TIMEOUT_SECS,
    DEFAULT_MAX_OUTPUT_BYTES, GitProvenanceChecker, HostId, MAX_CONFIG_BYTES, MAX_PRD_BYTES,
    ProjectId, RepoProvenanceChecker, TaskId, TaskPriority, TaskStatus, TaskType, YamlLimits,
    load_config_layer_from_str, parse_prd, redact_text, sha256_hex,
};
use anvil_git::{
    ClaimIsolationInput, ClaimIsolationMode, ClaimWorktreeRequest, GitCommandConfig, GitRepo,
    PreparedClaimWorktree, format_agent_branch_name, plan_claim_isolation, prepare_claim_worktree,
};
use anvil_protocol::v2::{
    HubAddTaskRequestV2, HubApplyDecisionV2, HubApplyRequestV2, HubAskQuestionRequestV2,
    HubClaimRequestV2, HubCommandProofV2, HubErrorCodeV2, HubErrorDetailV2, HubHostAttributionV2,
    HubPrdParseRequestV2, HubReleaseRequestV2, HubSubmitRequestV2, HubTaskSummaryV2,
};
use anvil_remote::{
    HUB_API_KEY_ENV, HUB_API_KEY_FILE_ENV, HUB_SERVER_ENV, HubApiKey, HubClient, HubClientConfig,
    HubOrigin, RemoteError,
};
use serde_json::{Value, json};

use crate::tools::{
    AddTaskParams, ApplyReviewDecisionParams, AskTaskParams, ClaimTaskParams, DecisionParam,
    EvidenceCategoryParam, GenerateWorkPacketParams, GetTaskParams, ListTasksParams, PrdFileParams,
    ProjectScopeParams, ReleaseTaskParams, SubmitCompletionEvidenceParams, ToolError,
};
use crate::{AnvilMcpServer, EnvLookup};

const DEFAULT_COMPACT_TASK_LIMIT: usize = 50;

/// Resolved Central Hub context for a single MCP tool invocation.
#[derive(Debug, Clone)]
pub struct McpHubContext {
    pub client: HubClient,
    pub origin: String,
    pub project_key: String,
    pub host: HubHostAttributionV2,
    pub working_dir: PathBuf,
    pub max_command_timeout_secs: u64,
    pub default_lease_secs: u64,
}

/// Resolve operator-only Central Hub configuration from `AnvilMcpServer` config, captured
/// environment snapshot, and operator global YAML files (`~/.anvil-rs/config.yaml` /
/// `global_config_path()`), refusing any repo-local or tracked `.anvil-rs/config.yaml`
/// setting `server`, `api_key_file`, or `api_key_env` fail-closed.
///
/// Returns `Ok(None)` when Hub mode is not configured (local MCP path runs unchanged).
pub fn resolve_mcp_hub_context(
    server: &AnvilMcpServer,
    param_cwd: Option<&str>,
) -> Result<Option<McpHubContext>, ToolError> {
    let env = server.env_lookup();
    let rust_home_cfg_path = env_rust_home_config_path(env);

    // 1. Load operator-only Rust home configuration (`$ANVIL_RS_HOME/config.yaml` or
    //    `$HOME/.anvil-rs/config.yaml`; never reads legacy Python `~/.config/anvil/config.yaml`)
    //    FIRST via symlink-safe `symlink_metadata` + `O_NOFOLLOW` so local-mode warm stdio calls
    //    incur zero `GitRepo::discover` overhead and symlinks are refused before reading.
    let operator_layer = match rust_home_cfg_path.as_deref() {
        Some(path) => load_operator_global_layer(path)?,
        None => ConfigLayer::default(),
    };

    // 2. Determine whether Hub mode is configured (`config.server` > `ANVIL_RS_SERVER` > global config).
    let env_server = env.get(HUB_SERVER_ENV);
    let raw_server = server
        .config()
        .server
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            env_server
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            operator_layer
                .server
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });
    let Some(raw_server) = raw_server else {
        return Ok(None);
    };

    // 3. Hub mode is active: discover repository context and refuse any repository-local or
    //    tracked `.anvil-rs/config.yaml` setting `server`, `api_key_file`, or `api_key_env`.
    let working_dir = resolve_working_dir(server, param_cwd)?;
    let git_repo = GitRepo::discover(&working_dir).ok();
    let repo_root = git_repo
        .as_ref()
        .map(|repo| repo.canonical_repo_root().to_path_buf());
    let checkout_root = git_repo
        .as_ref()
        .map(|repo| repo.worktree_root().to_path_buf());

    let project_layer = inspect_repo_config_for_hub_overrides(
        &working_dir,
        repo_root.as_deref(),
        checkout_root.as_deref(),
        rust_home_cfg_path.as_deref(),
    )?;

    // 4. Validate Hub server origin (HTTPS required for non-loopback; 127.0.0.1 only for HTTP).
    let origin = HubOrigin::parse(raw_server)?;
    let origin_display = origin.origin.clone();

    // 5. Load operator-controlled API key (never from repo config).
    let api_key = resolve_operator_api_key(server, env, &operator_layer)?;

    // 6. Resolve stable `host_id`.
    let env_host_id = env.get("ANVIL_RS_HOST_ID");
    let host_id = resolve_host_id(
        server
            .config()
            .host_id
            .as_deref()
            .or(env_host_id.as_deref()),
        operator_layer.host_id.as_ref(),
        env,
    )?;
    let host = HubHostAttributionV2 {
        host_id: host_id.as_str().to_owned(),
        os: Some(std::env::consts::OS.to_owned()),
        arch: Some(std::env::consts::ARCH.to_owned()),
    };

    // 7. Resolve canonical project key (`hub_project` > normalized Git remote > repo slug).
    let explicit_hub_project = project_layer
        .hub_project
        .as_ref()
        .or(operator_layer.hub_project.as_ref());
    let project_key = resolve_hub_project_key(
        git_repo.as_ref(),
        &working_dir,
        explicit_hub_project,
        project_layer.project_id.as_ref(),
    )?;

    let max_command_timeout_secs = project_layer
        .max_command_timeout_secs
        .or(operator_layer.max_command_timeout_secs)
        .unwrap_or(DEFAULT_MAX_COMMAND_TIMEOUT_SECS);
    let default_lease_secs = project_layer
        .default_lease_secs
        .or(operator_layer.default_lease_secs)
        .unwrap_or(DEFAULT_LEASE_SECS);

    let client = HubClient::new(HubClientConfig::new(origin, api_key))?;

    Ok(Some(McpHubContext {
        client,
        origin: origin_display,
        project_key,
        host,
        working_dir,
        max_command_timeout_secs,
        default_lease_secs,
    }))
}

fn resolve_working_dir(
    server: &AnvilMcpServer,
    param_cwd: Option<&str>,
) -> Result<PathBuf, ToolError> {
    if let Some(raw) = param_cwd.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(PathBuf::from(raw));
    }
    if let Some(ref root) = server.config().project_root {
        return Ok(root.clone());
    }
    Ok(std::env::current_dir()?)
}

fn env_home_dir(env: &EnvLookup) -> Option<PathBuf> {
    env.get_os("HOME")
        .or_else(|| env.get_os("USERPROFILE"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn env_rust_home_config_path(env: &EnvLookup) -> Option<PathBuf> {
    if let Some(explicit) = env.get_os(anvil_store::ANVIL_RS_HOME_ENV)
        && !explicit.is_empty()
    {
        return Some(PathBuf::from(explicit).join("config.yaml"));
    }
    env_home_dir(env).map(|h| h.join(".anvil-rs").join("config.yaml"))
}

fn inspect_repo_config_for_hub_overrides(
    working_dir: &Path,
    repo_root: Option<&Path>,
    checkout_root: Option<&Path>,
    rust_home_cfg_path: Option<&Path>,
) -> Result<ConfigLayer, ToolError> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    for root in [repo_root, checkout_root, Some(working_dir)]
        .into_iter()
        .flatten()
    {
        let candidate = root.join(".anvil-rs").join("config.yaml");
        if rust_home_cfg_path.is_some_and(|h| same_path_or_canonical(h, &candidate)) {
            continue;
        }
        if !candidates.iter().any(|existing| existing == &candidate) {
            candidates.push(candidate);
        }
    }

    let checker = GitProvenanceChecker;
    let mut merged = ConfigLayer::default();
    for path in candidates {
        if let Some(dot_dir) = path.parent() {
            match std::fs::symlink_metadata(dot_dir) {
                Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                    return Err(ToolError::InvalidStateRoot(format!(
                        "refusing symlinked or non-directory state root: {}",
                        dot_dir.display()
                    )));
                }
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                Err(err) => return Err(err.into()),
            }
        }
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
                return Err(ConfigError::InvalidValue {
                    field: "config_path",
                    reason: format!(
                        "refusing symlinked or non-regular config file: {}",
                        path.display()
                    ),
                }
                .into());
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        }
        let layer = match read_and_parse_config_layer_no_follow(&path) {
            Ok(layer) => layer,
            // Defer non-hub local YAML errors to local workspace resolution when Hub mode is off.
            Err(_) => continue,
        };
        let mut hub_keys = Vec::new();
        if layer.server.is_some() {
            hub_keys.push("server".to_owned());
        }
        if layer.api_key_file.is_some() {
            hub_keys.push("api_key_file".to_owned());
        }
        if layer.api_key_env.is_some() {
            hub_keys.push("api_key_env".to_owned());
        }
        if !hub_keys.is_empty() {
            return Err(ConfigError::TrackedConfigForbiddenKeys {
                path: path.display().to_string(),
                keys: hub_keys,
            }
            .into());
        }
        let tracked_forbidden = layer.forbidden_tracked_keys();
        if !tracked_forbidden.is_empty() && checker.is_repository_controlled(&path) {
            return Err(ConfigError::TrackedConfigForbiddenKeys {
                path: path.display().to_string(),
                keys: tracked_forbidden,
            }
            .into());
        }
        merged = merged.merge_over(&layer);
    }
    Ok(merged)
}

fn load_operator_global_layer(path: &Path) -> Result<ConfigLayer, ToolError> {
    if let Some(parent) = path.parent() {
        match std::fs::symlink_metadata(parent) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                return Err(ToolError::InvalidStateRoot(format!(
                    "refusing symlinked or non-directory Rust home directory: {}",
                    parent.display()
                )));
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(ConfigLayer::default());
            }
            Err(err) => return Err(err.into()),
        }
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return Err(ConfigError::InvalidValue {
                field: "config_path",
                reason: format!(
                    "refusing symlinked or non-regular config file: {}",
                    path.display()
                ),
            }
            .into());
        }
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ConfigLayer::default());
        }
        Err(err) => return Err(err.into()),
    }
    let layer = read_and_parse_config_layer_no_follow(path)?;
    let forbidden = layer.forbidden_tracked_keys();
    if !forbidden.is_empty() && GitProvenanceChecker.is_repository_controlled(path) {
        return Err(ConfigError::TrackedConfigForbiddenKeys {
            path: path.display().to_string(),
            keys: forbidden,
        }
        .into());
    }
    Ok(layer)
}

fn read_and_parse_config_layer_no_follow(path: &Path) -> Result<ConfigLayer, ToolError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts.open(path).map_err(|err| ConfigError::InvalidValue {
        field: "config_path",
        reason: format!("failed to open config file safely: {err}"),
    })?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(ConfigError::InvalidValue {
            field: "config_path",
            reason: format!("config path is not a regular file: {}", path.display()),
        }
        .into());
    }
    let limit = u64::try_from(MAX_CONFIG_BYTES).unwrap_or(u64::MAX);
    if meta.len() > limit {
        return Err(ConfigError::InvalidValue {
            field: "config_path",
            reason: format!("config file exceeds {MAX_CONFIG_BYTES} bytes"),
        }
        .into());
    }
    let mut buf = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::InvalidValue {
            field: "config_path",
            reason: format!("config file exceeds {MAX_CONFIG_BYTES} bytes"),
        }
        .into());
    }
    let raw = String::from_utf8(buf).map_err(|err| ConfigError::InvalidValue {
        field: "config_path",
        reason: format!("config file is not valid UTF-8: {err}"),
    })?;
    Ok(load_config_layer_from_str(&raw, YamlLimits::default())?)
}

fn same_path_or_canonical(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

fn resolve_operator_api_key(
    server: &AnvilMcpServer,
    env: &EnvLookup,
    operator_layer: &ConfigLayer,
) -> Result<HubApiKey, ToolError> {
    if let Some(ref key_file) = server.config().api_key_file {
        return Ok(HubApiKey::from_file(key_file)?);
    }
    if let Some(env_file) = env.get_os(HUB_API_KEY_FILE_ENV)
        && !env_file.is_empty()
    {
        return Ok(HubApiKey::from_file(&PathBuf::from(env_file))?);
    }
    if let Some(raw_env) = env.get(HUB_API_KEY_ENV) {
        let trimmed = raw_env.trim();
        if !trimmed.is_empty() {
            return Ok(HubApiKey::new(trimmed)?);
        }
    }
    if let Some(ref cfg_file) = operator_layer.api_key_file {
        let expanded = expand_tilde_path(cfg_file.trim(), env);
        return Ok(HubApiKey::from_file(&expanded)?);
    }
    if let Some(ref cfg_env) = operator_layer.api_key_env {
        let env_name = cfg_env.trim();
        if !env_name.is_empty()
            && let Some(val) = env.get(env_name).or_else(|| std::env::var(env_name).ok())
        {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Ok(HubApiKey::new(trimmed)?);
            }
        }
        return Err(RemoteError::HubAuthFailed {
            status: 401,
            message: format!(
                "Central Hub API key environment variable '{env_name}' is not set or empty."
            ),
        }
        .into());
    }
    Err(RemoteError::HubAuthFailed {
        status: 401,
        message: "No Central Hub API key configured; set --api-key-file, ANVIL_RS_API_KEY_FILE, ANVIL_RS_API_KEY, or api_key_file in ~/.anvil-rs/config.yaml.".to_owned(),
    }
    .into())
}

fn expand_tilde_path(raw: &str, env: &EnvLookup) -> PathBuf {
    let home = env_home_dir(env);
    if raw == "~"
        && let Some(ref h) = home
    {
        return h.clone();
    }
    if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\"))
        && let Some(ref h) = home
    {
        return h.join(rest);
    }
    PathBuf::from(raw)
}

fn resolve_host_id(
    explicit_host_id: Option<&str>,
    global_host_id: Option<&HostId>,
    env: &EnvLookup,
) -> Result<HostId, ToolError> {
    if let Some(raw) = explicit_host_id.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(HostId::new(raw)?);
    }
    if let Some(id) = global_host_id {
        return Ok(id.clone());
    }
    let raw_hostname = env
        .get("HOSTNAME")
        .or_else(|| env.get("COMPUTERNAME"))
        .filter(|s| !s.trim().is_empty())
        .or_else(read_system_hostname)
        .unwrap_or_else(|| "host".to_owned());
    Ok(HostId::new(sanitize_host_id_component(&raw_hostname))?)
}

fn read_system_hostname() -> Option<String> {
    #[cfg(unix)]
    {
        std::fs::read_to_string("/etc/hostname")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    }
    #[cfg(not(unix))]
    {
        None
    }
}

fn sanitize_host_id_component(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if out.len() >= 64 {
            break;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches(|c| matches!(c, '-' | '.' | '_'));
    if trimmed.is_empty() || !trimmed.as_bytes()[0].is_ascii_alphanumeric() {
        "host".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn resolve_hub_project_key(
    git_repo: Option<&GitRepo>,
    working_dir: &Path,
    explicit_hub_project: Option<&ProjectId>,
    project_id_hint: Option<&ProjectId>,
) -> Result<String, ToolError> {
    if let Some(explicit) = explicit_hub_project {
        return Ok(explicit.as_str().to_owned());
    }
    if let Some(repo) = git_repo
        && let Ok(identity) = repo.hub_project_identity(None)
    {
        return Ok(identity.project_key.as_str().to_owned());
    }
    if let Some(pid) = project_id_hint {
        return Ok(pid.as_str().to_owned());
    }
    let root = git_repo.map_or(working_dir, GitRepo::canonical_repo_root);
    let raw_name = root
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("anvil-project");
    Ok(ProjectId::new(slugify_project_key(raw_name))?
        .as_str()
        .to_owned())
}

fn slugify_project_key(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "anvil-project".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn resolve_mcp_actor(
    server: &AnvilMcpServer,
    param_actor: Option<&str>,
    fallback: &str,
) -> Result<ActorId, ToolError> {
    if let Some(raw) = param_actor.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(ActorId::new(raw)?);
    }
    if let Some(ref cfg_actor) = server.config().actor {
        let trimmed = cfg_actor.trim();
        if !trimmed.is_empty() {
            return Ok(ActorId::new(trimmed)?);
        }
    }
    let env = server.env_lookup();
    for key in ["ANVIL_ACTOR", "ANVIL_GATE_ACTOR"] {
        if let Some(val) = env.get(key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Ok(ActorId::new(trimmed)?);
            }
        }
    }
    if let Some(user) = env.get("USER") {
        let trimmed = user.trim();
        if !trimmed.is_empty()
            && let Ok(actor) = ActorId::new(trimmed)
        {
            return Ok(actor);
        }
    }
    Ok(ActorId::new(fallback)?)
}

fn resolve_mcp_prd_scope(
    server: &AnvilMcpServer,
    param_prd: Option<&str>,
) -> Result<Option<String>, ToolError> {
    let env_prd = server.env_lookup().get("ANVIL_PRD");
    let raw = param_prd
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| env_prd.as_deref().map(str::trim).filter(|s| !s.is_empty()));
    match raw {
        Some(val) => Ok(Some(normalize_prd_input(val)?.to_string())),
        None => Ok(None),
    }
}

async fn resolve_hub_task_id(
    hub: &McpHubContext,
    raw_task_id: &str,
    prd_scope: Option<&str>,
) -> Result<String, ToolError> {
    let parsed = TaskId::new(raw_task_id.trim())?;
    if parsed.prd_prefix().is_some() {
        return Ok(parsed.to_string());
    }
    if let Some(prd) = prd_scope {
        let list = hub
            .client
            .list_tasks(&hub.project_key, Some(prd), None)
            .await?;
        if let Some(exact) = list.tasks.iter().find(|t| t.id == parsed.as_str()) {
            return Ok(exact.id.clone());
        }
        let found = list
            .tasks
            .into_iter()
            .find(|t| t.id.ends_with(&format!(":{}", parsed.as_str())));
        return found.map(|t| t.id).ok_or_else(|| {
            ToolError::NotFound(format!("task '{parsed}' not found in PRD '{prd}'"))
        });
    }
    let list = hub.client.list_tasks(&hub.project_key, None, None).await?;
    if let Some(exact) = list.tasks.iter().find(|t| t.id == parsed.as_str()) {
        return Ok(exact.id.clone());
    }
    let matches: Vec<HubTaskSummaryV2> = list
        .tasks
        .into_iter()
        .filter(|t| {
            t.id.rsplit_once(':')
                .is_some_and(|(_, bare)| bare == parsed.as_str())
        })
        .collect();
    match matches.as_slice() {
        [] => Err(ToolError::NotFound(format!(
            "task '{parsed}' not found on Central Hub"
        ))),
        [only] => Ok(only.id.clone()),
        many => Err(ToolError::AmbiguousTaskId {
            bare_id: parsed.to_string(),
            candidates: many
                .iter()
                .map(|t| {
                    format!(
                        "{} (prd={})",
                        t.id,
                        t.prd_id.as_deref().unwrap_or("default")
                    )
                })
                .collect(),
        }),
    }
}

// ---------------------------------------------------------------------------
// 12 Transparent Async Hub Tool Handlers (`R007`)
// ---------------------------------------------------------------------------

/// 1. `status` -> `GET /api/v2/hub/projects/{project_key}/status`
pub async fn hub_status(hub: &McpHubContext) -> Result<Value, ToolError> {
    let status = hub.client.status(&hub.project_key).await?;
    Ok(json!({
        "mode": "hub",
        "server": hub.origin,
        "host_id": hub.host.host_id,
        "project_key": status.project_key,
        "repository_id": status.repository_id,
        "project_id": status.project_id,
        "project_name": status.project_name,
        "default_prd_id": status.default_prd_id,
        "state_version": status.state_version,
        "schema_version": status.schema_version,
        "require_pushed_commit": status.require_pushed_commit,
        "prd_count": status.prd_count,
        "task_counts": status.task_counts,
        "active_claims": status.active_claims,
        "open_questions": status.open_questions,
        "observed_at": status.observed_at,
    }))
}

/// 2. `list_tasks` -> `GET /api/v2/hub/projects/{project_key}/tasks`
pub async fn hub_list_tasks(
    server: &AnvilMcpServer,
    hub: &McpHubContext,
    params: ListTasksParams,
) -> Result<Value, ToolError> {
    let prd_scope = resolve_mcp_prd_scope(server, params.prd.as_deref())?;
    let status_filter = match params.status.as_deref() {
        Some(raw) => Some(parse_task_status(raw)?),
        None => None,
    };
    let resp = hub
        .client
        .list_tasks(&hub.project_key, prd_scope.as_deref(), status_filter)
        .await?;
    let mut tasks: Vec<HubTaskSummaryV2> = resp
        .tasks
        .into_iter()
        .filter(|t| {
            if params.open {
                !matches!(t.status, TaskStatus::Done | TaskStatus::Closed)
            } else {
                true
            }
        })
        .collect();
    let total = tasks.len();
    let limit = params
        .limit
        .or_else(|| (!params.full).then_some(DEFAULT_COMPACT_TASK_LIMIT));
    if let Some(max) = limit {
        tasks.truncate(max);
    }
    Ok(json!({
        "mode": "hub",
        "project_key": resp.project_key,
        "state_version": resp.state_version,
        "total": total,
        "tasks": tasks,
    }))
}

/// 3. `get_task` -> `GET /api/v2/hub/projects/{project_key}/tasks/{task_id}`
pub async fn hub_get_task(
    server: &AnvilMcpServer,
    hub: &McpHubContext,
    params: GetTaskParams,
) -> Result<Value, ToolError> {
    if params.timeline
        || params.generation.is_some()
        || params.claim_id.is_some()
        || params.limit.is_some()
        || params.cursor.is_some()
    {
        return Err(ToolError::InvalidInput(
            "get_task timeline views and timeline filters are not yet supported in Central Hub mode."
                .to_owned(),
        ));
    }
    let prd_scope = resolve_mcp_prd_scope(server, params.prd.as_deref())?;
    let task_id = resolve_hub_task_id(hub, &params.task_id, prd_scope.as_deref()).await?;
    let resp = hub.client.show_task(&hub.project_key, &task_id).await?;
    Ok(json!({
        "mode": "hub",
        "project_key": resp.project_key,
        "state_version": resp.state_version,
        "task_id": resp.task.id,
        "task": resp.task,
        "claims": resp.claims,
        "questions": resp.questions,
        "latest_commit_sha": resp.latest_commit_sha,
        "latest_evidence_digest": resp.latest_evidence_digest,
    }))
}

/// 4. `add_task` -> `POST /api/v2/hub/projects/{project_key}/tasks/add` (+ optional claim)
pub async fn hub_add_task(
    server: &AnvilMcpServer,
    hub: &McpHubContext,
    params: AddTaskParams,
) -> Result<Value, ToolError> {
    let actor = resolve_mcp_actor(server, params.actor.as_deref(), "agent")?;
    let req = HubAddTaskRequestV2 {
        actor: actor.as_str().to_owned(),
        host: hub.host.clone(),
        prd_id: None,
        title: params.title,
        description: String::new(),
        priority: TaskPriority::Medium,
        task_type: TaskType::default(),
        dependencies: Vec::new(),
        conflict_files: params.files,
        verification_commands: vec![params.check],
        acceptance_criteria: Vec::new(),
    };
    let added = hub.client.add_task(&hub.project_key, &req).await?;
    let mut data = json!({
        "mode": "hub",
        "project_key": added.project_key,
        "state_version": added.state_version,
        "task_id": added.task.id,
        "unplanned": true,
        "status": added.task.status,
        "task": added.task,
        "event_id": added.event_id,
    });
    if params.claim {
        let claim_data = hub_claim(
            server,
            hub,
            ClaimTaskParams {
                acknowledge_release: None,
                task_id: added.task.id.clone(),
                claim_id: None,
                ttl_secs: None,
                max_age_secs: None,
                harness: None,
                session_id: None,
                session_tag: params.session_tag,
                worktree_kind: None,
                cwd: params.cwd,
                state_dir: params.state_dir,
                prd: None,
                actor: Some(actor.as_str().to_owned()),
            },
        )
        .await?;
        data["claim"] = claim_data;
    }
    Ok(data)
}

/// 5. `claim` -> Central Hub lease arbitration + local isolated Git worktree (`R004`, `R007`)
pub async fn hub_claim(
    server: &AnvilMcpServer,
    hub: &McpHubContext,
    params: ClaimTaskParams,
) -> Result<Value, ToolError> {
    // F003: Reject unsupported claim controls fail-closed before acquiring a Hub lease.
    if params.claim_id.is_some() {
        return Err(ToolError::InvalidInput(
            "claim_id override is not supported in Central Hub mode; the Hub assigns claim IDs centrally."
                .to_owned(),
        ));
    }
    if params.acknowledge_release.is_some() {
        return Err(ToolError::InvalidInput(
            "acknowledge_release is not yet supported in Central Hub mode.".to_owned(),
        ));
    }
    if params.max_age_secs.is_some() {
        return Err(ToolError::InvalidInput(
            "max_age_secs is not yet supported in Central Hub mode; use ttl_secs instead."
                .to_owned(),
        ));
    }
    if params.harness.is_some() {
        return Err(ToolError::InvalidInput(
            "harness override is not yet supported in Central Hub mode.".to_owned(),
        ));
    }
    if params.worktree_kind.is_some() {
        return Err(ToolError::InvalidInput(
            "worktree_kind is not yet supported in Central Hub mode.".to_owned(),
        ));
    }

    let actor = resolve_mcp_actor(server, params.actor.as_deref(), "agent")?;
    let prd_scope = resolve_mcp_prd_scope(server, params.prd.as_deref())?;
    let task_id = resolve_hub_task_id(hub, &params.task_id, prd_scope.as_deref()).await?;
    let shown = hub.client.show_task(&hub.project_key, &task_id).await?;
    let parsed_task_id = TaskId::new(shown.task.id.clone())?;

    let session_id = params
        .session_id
        .clone()
        .or_else(|| server.env_lookup().get("ANVIL_SESSION_ID"))
        .or(params.session_tag.clone())
        .or_else(|| server.env_lookup().get("ANVIL_SESSION_TAG"));

    // Plan local Git isolation read-only before acquiring a central Hub lease.
    let working_dir = hub.working_dir.clone();
    let title_for_git = shown.task.title.clone();
    let tid_for_git = parsed_task_id.clone();
    let planned_branch_and_req = tokio::task::spawn_blocking(move || {
        let Ok(repo) = GitRepo::discover(&working_dir) else {
            return Ok::<_, anvil_git::GitError>(None);
        };
        let isolation = ClaimIsolationInput {
            task_id: tid_for_git.clone(),
            task_title: title_for_git.clone(),
            mode: ClaimIsolationMode::Auto,
            custom_worktree_path: None,
        };
        let plan = plan_claim_isolation(&repo, &isolation)?;
        let branch = plan
            .branch
            .unwrap_or_else(|| format_agent_branch_name(&tid_for_git, &title_for_git));
        let mut req = ClaimWorktreeRequest::new(isolation);
        req.git_config = GitCommandConfig::default();
        Ok(Some((branch, req)))
    })
    .await
    .map_err(|err| ToolError::InvalidInput(format!("git plan task failed: {err}")))??;

    let branch = planned_branch_and_req
        .as_ref()
        .map(|(b, _)| b.clone())
        .or_else(|| Some(format_agent_branch_name(&parsed_task_id, &shown.task.title)));

    let lease_minutes = params
        .ttl_secs
        .or(Some(i64::try_from(hub.default_lease_secs).unwrap_or(3600)))
        .map(|secs| (secs as f64) / 60.0);

    let claim_req = HubClaimRequestV2 {
        actor: actor.as_str().to_owned(),
        host: hub.host.clone(),
        session_id,
        branch: branch.clone(),
        lease_minutes,
        expected_state_version: None,
    };
    let claimed = hub
        .client
        .claim_task(&hub.project_key, &shown.task.id, &claim_req)
        .await?;

    // Prepare local isolated Git worktree after Hub lease arbitration succeeds.
    let prepared: Option<PreparedClaimWorktree> = if let Some((_, wt_req)) = planned_branch_and_req
    {
        let wd = hub.working_dir.clone();
        let wt_res = tokio::task::spawn_blocking(move || {
            let repo = GitRepo::discover(&wd)?;
            prepare_claim_worktree(&repo, &wt_req)
        })
        .await
        .map_err(|err| ToolError::InvalidInput(format!("git worktree task failed: {err}")))?;
        match wt_res {
            Ok(wt) => Some(wt),
            Err(git_err) => {
                // Compensating release so no orphaned central lease remains.
                let rollback_req = HubReleaseRequestV2 {
                    actor: actor.as_str().to_owned(),
                    host: hub.host.clone(),
                    claim_id: Some(claimed.claim.claim_id.clone()),
                    reason: Some("local worktree preparation failed".to_owned()),
                    force: false,
                };
                drop(
                    hub.client
                        .release_task(&hub.project_key, &shown.task.id, &rollback_req)
                        .await,
                );
                return Err(git_err.into());
            }
        }
    } else {
        None
    };

    Ok(json!({
        "mode": "hub",
        "project_key": claimed.project_key,
        "state_version": claimed.state_version,
        "claim_id": claimed.claim.claim_id,
        "task_id": claimed.claim.task_id,
        "actor": claimed.claim.actor,
        "host_id": claimed.claim.host_id,
        "session_id": claimed.claim.session_id,
        "branch": prepared.as_ref().and_then(|w| w.branch.clone()).or(claimed.claim.branch),
        "lease_expires_at": claimed.claim.lease_expires_at,
        "worktree_root": prepared.as_ref().map(|w| w.worktree_root.display().to_string()),
        "worktree_created": prepared.as_ref().map(|w| w.created),
        "worktree_kind": prepared.as_ref().map(|w| w.worktree_kind),
        "event_id": claimed.event_id,
    }))
}

/// 6. `get_packet` -> `GET /api/v2/hub/projects/{project_key}/tasks/{task_id}/packet`
pub async fn hub_get_packet(
    server: &AnvilMcpServer,
    hub: &McpHubContext,
    params: GenerateWorkPacketParams,
) -> Result<Value, ToolError> {
    if params.renew.is_some() {
        return Err(ToolError::InvalidInput(
            "get_packet renew is not yet supported in Central Hub mode.".to_owned(),
        ));
    }
    if params.write_to_packets_dir {
        return Err(ToolError::InvalidInput(
            "write_to_packets_dir is disabled in Central Hub mode so no local .anvil-rs directory is created.".to_owned(),
        ));
    }
    let prd_scope = resolve_mcp_prd_scope(server, params.prd.as_deref())?;
    let task_id = resolve_hub_task_id(hub, &params.task_id, prd_scope.as_deref()).await?;
    let resp = hub.client.get_packet(&hub.project_key, &task_id).await?;
    Ok(json!({
        "mode": "hub",
        "project_key": resp.project_key,
        "state_version": resp.state_version,
        "task_id": resp.task.id,
        "task": resp.task,
        "active_claim": resp.active_claim,
        "acceptance_criteria": resp.acceptance_criteria,
        "verification_commands": resp.verification_commands,
        "dependencies": resp.dependencies,
        "conflict_files": resp.conflict_files,
        "open_questions": resp.open_questions,
        "require_pushed_commit": resp.require_pushed_commit,
        "markdown": resp.markdown,
    }))
}

/// 7. `submit` -> Local bounded check execution + central proof receipt submission (`R004`, `R007`)
pub async fn hub_submit(
    server: &AnvilMcpServer,
    hub: &McpHubContext,
    params: SubmitCompletionEvidenceParams,
) -> Result<Value, ToolError> {
    // F002: Reject unsupported evidence categories and check-contract modifiers fail-closed
    // before executing any commands or submitting evidence.
    if params.category != EvidenceCategoryParam::Completion {
        return Err(ToolError::InvalidInput(
            "non-completion category values are not yet supported in Central Hub mode.".to_owned(),
        ));
    }
    if !params.add_check.is_empty() {
        return Err(ToolError::InvalidInput(
            "add_check is not yet supported in Central Hub mode.".to_owned(),
        ));
    }
    if params.replace_check.is_some() {
        return Err(ToolError::InvalidInput(
            "replace_check is not yet supported in Central Hub mode.".to_owned(),
        ));
    }

    let actor = resolve_mcp_actor(server, params.actor.as_deref(), "agent")?;
    let prd_scope = resolve_mcp_prd_scope(server, params.prd.as_deref())?;
    let task_id = resolve_hub_task_id(hub, &params.task_id, prd_scope.as_deref()).await?;
    let packet = hub.client.get_packet(&hub.project_key, &task_id).await?;

    // F004: Only require active claim and custody validation for actual submissions;
    // `check_only: true` runs local verification cleanly on unclaimed Hub tasks too.
    let active_claim = packet.active_claim.as_ref();
    let explicit_claim = params
        .claim
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let claim_id: Option<String> = if params.check_only {
        explicit_claim.or_else(|| active_claim.map(|c| c.claim_id.clone()))
    } else {
        let resolved = explicit_claim
            .or_else(|| active_claim.map(|c| c.claim_id.clone()))
            .ok_or_else(|| {
                ToolError::InvalidInput(format!(
                    "task '{task_id}' has no active claim on Central Hub; claim it first or pass claim"
                ))
            })?;
        if let Some(active) = active_claim {
            let actor_mismatch = active.actor != actor.as_str();
            let host_mismatch = active
                .host_id
                .as_deref()
                .is_some_and(|h| h != hub.host.host_id);
            let claim_mismatch = active.claim_id != resolved;
            if actor_mismatch || host_mismatch || claim_mismatch {
                return Err(RemoteError::HubApi {
                    status: 409,
                    detail: Box::new(HubErrorDetailV2 {
                        code: HubErrorCodeV2::HostCustodyMismatch,
                        message: format!(
                            "Active claim {} on {} is held by {}@{}; cannot submit as {}@{} with claim {}.",
                            active.claim_id,
                            task_id,
                            active.actor,
                            active.host_id.as_deref().unwrap_or("unknown"),
                            actor,
                            hub.host.host_id,
                            resolved,
                        ),
                        retryable: false,
                        claim_id: Some(active.claim_id.clone()),
                        holder_actor: Some(active.actor.clone()),
                        holder_host_id: active.host_id.clone(),
                        lease_expires_at: Some(active.lease_expires_at.clone()),
                        expected_commit_sha: None,
                    }),
                }
                .into());
            }
        }
        Some(resolved)
    };

    let commands_to_run: Vec<String> = if !params.commands.is_empty() {
        params.commands.clone()
    } else {
        packet.verification_commands.clone()
    };

    let timeout_secs = params
        .timeout_secs
        .unwrap_or(hub.max_command_timeout_secs)
        .max(1);
    let working_dir = hub.working_dir.clone();
    let explicit_files = params.files_changed.clone();
    let require_pushed = packet.require_pushed_commit;

    let (proofs, failures, git_meta) = tokio::task::spawn_blocking(move || {
        let runner = LocalCommandRunner;
        let mut proofs: Vec<HubCommandProofV2> = Vec::with_capacity(commands_to_run.len());
        let mut failures: Vec<Value> = Vec::new();
        for cmd in &commands_to_run {
            let spec = CommandSpec {
                command: cmd.clone(),
                cwd: working_dir.clone(),
                timeout: Duration::from_secs(timeout_secs),
                max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            };
            let exec = runner.run(&spec)?;
            proofs.push(HubCommandProofV2 {
                command: cmd.clone(),
                exit_code: exec.exit_code,
                stdout_digest: sha256_hex(&exec.stdout),
                stderr_digest: sha256_hex(&exec.stderr),
                duration_ms: exec.duration_ms,
            });
            if exec.timed_out || exec.exit_code != 0 {
                failures.push(json!({
                    "command": redact_text(cmd),
                    "exit_code": exec.exit_code,
                    "timed_out": exec.timed_out,
                    "duration_ms": exec.duration_ms,
                    "stdout_tail": bounded_tail_text(&exec.stdout, 512),
                    "stderr_tail": bounded_tail_text(&exec.stderr, 512),
                }));
            }
        }
        let git_meta = collect_local_git_proof(&working_dir, &explicit_files, require_pushed);
        Ok::<_, ToolError>((proofs, failures, git_meta))
    })
    .await
    .map_err(|err| ToolError::InvalidInput(format!("local check worker failed: {err}")))??;

    if !failures.is_empty() {
        return Err(ToolError::CheckFailed {
            message: format!(
                "{} local verification command(s) failed for {task_id}; evidence was not submitted to Central Hub",
                failures.len()
            ),
            details: json!({
                "mode": "hub",
                "task_id": task_id,
                "claim_id": claim_id,
                "host_id": hub.host.host_id,
                "failed_commands": failures,
                "commands_run": proofs,
            }),
        });
    }

    if params.check_only {
        return Ok(json!({
            "mode": "hub",
            "check_only": true,
            "task_id": task_id,
            "host_id": hub.host.host_id,
            "commit_sha": git_meta.commit_sha,
            "files_changed": git_meta.files_changed,
            "changed_tests": git_meta.changed_tests,
            "commands_run": proofs,
        }));
    }

    let summary = format!(
        "Verified locally via MCP on {} ({} check(s) passed, {} file(s) changed)",
        hub.host.host_id,
        proofs.len(),
        git_meta.files_changed.len(),
    );
    let resolved_claim_id = claim_id.ok_or_else(|| {
        ToolError::InvalidInput(format!(
            "task '{task_id}' has no active claim on Central Hub; claim it first or pass claim"
        ))
    })?;
    let req = HubSubmitRequestV2 {
        actor: actor.as_str().to_owned(),
        host: hub.host.clone(),
        claim_id: resolved_claim_id,
        summary,
        files_changed: git_meta.files_changed.clone(),
        commit_sha: git_meta.commit_sha.clone(),
        commands_run: proofs.clone(),
        pushed_commit_verified: git_meta.pushed_commit_verified,
    };
    let submitted = hub
        .client
        .submit_task(&hub.project_key, &task_id, &req)
        .await?;
    Ok(json!({
        "mode": "hub",
        "project_key": submitted.project_key,
        "state_version": submitted.state_version,
        "task_id": submitted.task_id,
        "claim_id": submitted.claim_id,
        "host_id": submitted.host_id,
        "status": submitted.status,
        "evidence_digest": submitted.evidence_digest,
        "commit_sha": git_meta.commit_sha,
        "files_changed": git_meta.files_changed,
        "changed_tests": git_meta.changed_tests,
        "pushed_commit_verified": git_meta.pushed_commit_verified,
        "commands_run": proofs,
        "event_id": submitted.event_id,
    }))
}

/// 8. `apply` -> `POST /api/v2/hub/projects/{project_key}/tasks/{task_id}/apply`
pub async fn hub_apply(
    server: &AnvilMcpServer,
    hub: &McpHubContext,
    params: ApplyReviewDecisionParams,
) -> Result<Value, ToolError> {
    if params.supersede {
        return Err(ToolError::InvalidInput(
            "supersede is not yet supported via Central Hub API v2.".to_owned(),
        ));
    }
    if params.no_complete {
        return Err(ToolError::InvalidInput(
            "no_complete is not yet supported via Central Hub API v2 (Hub approvals finalize directly to done)."
                .to_owned(),
        ));
    }
    if params.landed || params.commit.is_some() {
        return Err(ToolError::InvalidInput(
            "landed / commit is not yet supported via Central Hub API v2.".to_owned(),
        ));
    }
    if params.claim.is_some() {
        return Err(ToolError::InvalidInput(
            "claim is not yet supported on Hub `apply` via Central Hub API v2.".to_owned(),
        ));
    }
    let mut raw_ids = params.task_ids.clone();
    if let Some(single) = params.task_id
        && !single.trim().is_empty()
    {
        raw_ids.push(single);
    }
    if raw_ids.is_empty() {
        return Err(ToolError::InvalidInput(
            "provide task_id or task_ids for apply".to_owned(),
        ));
    }
    let decision = if params.reopen {
        HubApplyDecisionV2::Reopened
    } else if params.reject {
        HubApplyDecisionV2::Rejected
    } else {
        match params.decision {
            Some(DecisionParam::Approved) => HubApplyDecisionV2::Approved,
            Some(DecisionParam::Rejected) => HubApplyDecisionV2::Rejected,
            None => {
                return Err(ToolError::InvalidInput(
                    "provide decision ('approved' or 'rejected'), reopen=true, or reject=true"
                        .to_owned(),
                ));
            }
        }
    };
    let reviewer = resolve_mcp_actor(
        server,
        params.reviewer.as_deref().or(params.actor.as_deref()),
        "reviewer",
    )?;
    let prd_scope = resolve_mcp_prd_scope(server, params.prd.as_deref())?;
    let mut results = Vec::new();
    for raw_id in &raw_ids {
        let task_id = resolve_hub_task_id(hub, raw_id, prd_scope.as_deref()).await?;
        let shown = hub.client.show_task(&hub.project_key, &task_id).await?;
        let pushed_verified = shown
            .latest_commit_sha
            .as_deref()
            .is_some_and(|sha| is_commit_on_remote(&hub.working_dir, sha));
        let req = HubApplyRequestV2 {
            actor: reviewer.as_str().to_owned(),
            host: hub.host.clone(),
            decision,
            notes: params.rationale.clone(),
            commit_sha: shown.latest_commit_sha,
            pushed_commit_verified: pushed_verified,
        };
        let applied = hub
            .client
            .apply_task(&hub.project_key, &task_id, &req)
            .await?;
        results.push(applied);
    }
    if results.len() == 1 {
        let one = &results[0];
        Ok(json!({
            "mode": "hub",
            "project_key": one.project_key,
            "state_version": one.state_version,
            "task_id": one.task_id,
            "decision": one.decision,
            "status": one.status,
            "commit_sha": one.commit_sha,
            "pushed_commit_verified": one.pushed_commit_verified,
            "event_id": one.event_id,
        }))
    } else {
        Ok(json!({
            "mode": "hub",
            "results": results,
        }))
    }
}

/// 9. `ask` -> `POST /api/v2/hub/projects/{project_key}/tasks/{task_id}/ask`
pub async fn hub_ask(
    server: &AnvilMcpServer,
    hub: &McpHubContext,
    params: AskTaskParams,
) -> Result<Value, ToolError> {
    let actor = resolve_mcp_actor(server, params.actor.as_deref(), "agent")?;
    let prd_scope = resolve_mcp_prd_scope(server, params.prd.as_deref())?;
    let task_id = resolve_hub_task_id(hub, &params.task_id, prd_scope.as_deref()).await?;
    let shown = hub.client.show_task(&hub.project_key, &task_id).await?;
    let block_task = params.assume.is_none();
    let req = HubAskQuestionRequestV2 {
        actor: actor.as_str().to_owned(),
        host: hub.host.clone(),
        claim_id: shown.task.active_claim_id,
        question: params.question,
        assumption: params.assume,
        block_task,
    };
    let resp = hub
        .client
        .ask_question(&hub.project_key, &task_id, &req)
        .await?;
    Ok(json!({
        "mode": "hub",
        "project_key": resp.project_key,
        "state_version": resp.state_version,
        "question_id": resp.question.question_id,
        "task_id": resp.question.task_id,
        "blocked_task": resp.question.blocked_task,
        "assumption": resp.question.assumption,
        "question": resp.question,
        "event_id": resp.event_id,
    }))
}

/// 10. `release` -> `POST /api/v2/hub/projects/{project_key}/tasks/{task_id}/release`
pub async fn hub_release(
    server: &AnvilMcpServer,
    hub: &McpHubContext,
    params: ReleaseTaskParams,
) -> Result<Value, ToolError> {
    let actor = resolve_mcp_actor(server, params.actor.as_deref(), "agent")?;
    let list = hub.client.list_tasks(&hub.project_key, None, None).await?;
    let target = list
        .tasks
        .iter()
        .find(|t| t.active_claim_id.as_deref() == Some(params.claim_id.as_str()))
        .or_else(|| list.tasks.iter().find(|t| t.id == params.claim_id))
        .ok_or_else(|| {
            ToolError::NotFound(format!(
                "no active claim or task '{}' found on Central Hub",
                params.claim_id
            ))
        })?;
    let claim_id = target
        .active_claim_id
        .clone()
        .unwrap_or_else(|| params.claim_id.clone());
    let req = HubReleaseRequestV2 {
        actor: actor.as_str().to_owned(),
        host: hub.host.clone(),
        claim_id: Some(claim_id),
        reason: params.reason.or(params.blocked),
        force: params.force,
    };
    let resp = hub
        .client
        .release_task(&hub.project_key, &target.id, &req)
        .await?;
    Ok(json!({
        "mode": "hub",
        "project_key": resp.project_key,
        "state_version": resp.state_version,
        "task_id": resp.task_id,
        "claim_id": resp.claim_id,
        "status": resp.status,
        "event_id": resp.event_id,
    }))
}

/// 11. `parse_prd` -> `POST /api/v2/hub/projects/{project_key}/prds/{prd_id}/parse`
pub async fn hub_parse_prd(
    server: &AnvilMcpServer,
    hub: &McpHubContext,
    params: PrdFileParams,
) -> Result<Value, ToolError> {
    let actor = resolve_mcp_actor(server, params.actor.as_deref(), "agent")?;
    let prd_id = match params.id.as_deref().or(params.prd.as_deref()) {
        Some(raw) => normalize_prd_input(raw)?.to_string(),
        None => resolve_mcp_prd_scope(server, None)?.unwrap_or_else(|| "PRD-default".to_owned()),
    };
    let source_path = match params
        .file
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            let p = PathBuf::from(raw);
            if p.is_absolute() {
                p
            } else {
                hub.working_dir.join(p)
            }
        }
        None => hub.working_dir.join("prd.md"),
    };
    let markdown = read_bounded_prd_utf8(&source_path, MAX_PRD_BYTES)?;
    let parsed = parse_prd(&markdown).map_err(|err| ToolError::PrdParseFailed {
        count: err.diagnostics.len(),
        summary: err.summary(),
        diagnostics: serde_json::to_value(&err.diagnostics).unwrap_or(Value::Null),
    })?;
    let req = HubPrdParseRequestV2 {
        actor: actor.as_str().to_owned(),
        host: hub.host.clone(),
        markdown,
        title: Some(parsed.title),
        expected_revision: params.expected_revision,
    };
    let resp = hub
        .client
        .parse_prd(&hub.project_key, &prd_id, &req)
        .await?;
    Ok(json!({
        "mode": "hub",
        "project_key": resp.project_key,
        "state_version": resp.state_version,
        "prd_id": resp.prd.prd_id,
        "revision": resp.prd.revision,
        "source_sha256": resp.prd.source_digest,
        "prd": resp.prd,
        "event_id": resp.event_id,
    }))
}

/// 12. `show_prd` -> `GET /api/v2/hub/projects/{project_key}/prds/{prd_id}`
pub async fn hub_show_prd(
    server: &AnvilMcpServer,
    hub: &McpHubContext,
    params: ProjectScopeParams,
) -> Result<Value, ToolError> {
    let prd_id = match resolve_mcp_prd_scope(server, params.prd.as_deref())? {
        Some(explicit) => explicit,
        None => {
            let list = hub.client.list_prds(&hub.project_key).await?;
            if list.prds.len() == 1 {
                list.prds[0].prd_id.clone()
            } else if let Some(def) = list.prds.iter().find(|p| p.prd_id == "PRD-default") {
                def.prd_id.clone()
            } else if list.prds.is_empty() {
                return Err(ToolError::NotFound(
                    "no PRD exists yet on Central Hub".to_owned(),
                ));
            } else {
                return Err(ToolError::AmbiguousPrd {
                    available: list.prds.into_iter().map(|p| p.prd_id).collect(),
                });
            }
        }
    };
    let resp = hub.client.show_prd(&hub.project_key, &prd_id).await?;
    Ok(json!({
        "mode": "hub",
        "project_key": resp.project_key,
        "state_version": resp.state_version,
        "prd_id": resp.prd.prd_id,
        "revision": resp.prd.revision,
        "source_sha256": resp.prd.source_digest,
        "prd": resp.prd,
        "markdown": resp.markdown,
        "open_decisions": resp.open_decisions,
    }))
}

fn parse_task_status(raw: &str) -> Result<TaskStatus, ToolError> {
    let normalized = raw.trim().to_ascii_lowercase().replace('-', "_");
    match normalized.as_str() {
        "drafted" => Ok(TaskStatus::Drafted),
        "reviewed" => Ok(TaskStatus::Reviewed),
        "ready" => Ok(TaskStatus::Ready),
        "in_progress" => Ok(TaskStatus::InProgress),
        "blocked" => Ok(TaskStatus::Blocked),
        "needs_review" => Ok(TaskStatus::NeedsReview),
        "accepted" => Ok(TaskStatus::Accepted),
        "rejected" => Ok(TaskStatus::Rejected),
        "done" => Ok(TaskStatus::Done),
        "closed" => Ok(TaskStatus::Closed),
        _ => Err(ToolError::InvalidInput(format!(
            "unknown task status '{raw}'"
        ))),
    }
}

#[derive(Debug)]
struct LocalGitProof {
    commit_sha: Option<String>,
    files_changed: Vec<String>,
    changed_tests: Vec<String>,
    pushed_commit_verified: bool,
}

fn collect_local_git_proof(
    working_dir: &Path,
    explicit_diff_files: &[String],
    check_pushed: bool,
) -> LocalGitProof {
    let git_repo = GitRepo::discover(working_dir).ok();
    let commit_sha = git_repo
        .as_ref()
        .and_then(|repo| repo.rev_parse_commit("HEAD").ok());

    let mut files: BTreeSet<String> = BTreeSet::new();
    if !explicit_diff_files.is_empty() {
        for f in explicit_diff_files {
            let trimmed = f.trim();
            if !trimmed.is_empty() {
                files.insert(trimmed.to_owned());
            }
        }
    } else if commit_sha.is_some()
        && let Ok(out) = Command::new("git")
            .current_dir(working_dir)
            .args(["diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD"])
            .output()
        && out.status.success()
    {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                files.insert(trimmed.to_owned());
            }
        }
    }

    let files_changed: Vec<String> = files.into_iter().collect();
    let changed_tests: Vec<String> = files_changed
        .iter()
        .filter(|path| is_probable_test_path(path))
        .cloned()
        .collect();
    let pushed_commit_verified = if check_pushed {
        commit_sha
            .as_deref()
            .is_some_and(|sha| is_commit_on_remote(working_dir, sha))
    } else {
        false
    };

    LocalGitProof {
        commit_sha,
        files_changed,
        changed_tests,
        pushed_commit_verified,
    }
}

fn is_probable_test_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains("/tests/")
        || lower.starts_with("tests/")
        || lower.contains("_test.")
        || lower.contains(".test.")
        || lower.contains(".spec.")
        || lower.ends_with("_tdd.rs")
}

fn is_commit_on_remote(working_dir: &Path, commit_sha: &str) -> bool {
    Command::new("git")
        .current_dir(working_dir)
        .args(["branch", "-r", "--contains", commit_sha])
        .output()
        .is_ok_and(|out| {
            out.status.success() && !String::from_utf8_lossy(&out.stdout).trim().is_empty()
        })
}

fn bounded_tail_text(bytes: &[u8], max_bytes: usize) -> String {
    let slice = if bytes.len() > max_bytes {
        &bytes[bytes.len() - max_bytes..]
    } else {
        bytes
    };
    redact_text(String::from_utf8_lossy(slice).trim())
}

fn read_bounded_prd_utf8(path: &Path, max_bytes: usize) -> Result<String, ToolError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(ToolError::InvalidInput(format!(
            "PRD path is not a regular file: {}",
            path.display()
        )));
    }
    let limit = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if meta.len() > limit {
        return Err(ToolError::InvalidInput(format!(
            "PRD file exceeds maximum allowed size ({max_bytes} bytes): {}",
            path.display()
        )));
    }
    let mut buf = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(ToolError::InvalidInput(format!(
            "PRD file exceeds maximum allowed size ({max_bytes} bytes): {}",
            path.display()
        )));
    }
    String::from_utf8(buf)
        .map_err(|err| ToolError::InvalidInput(format!("PRD file is not valid UTF-8: {err}")))
}
