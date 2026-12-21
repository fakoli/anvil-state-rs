//! Operator-only Central Hub configuration resolution, CLI Hub routing, and
//! local-worktree / central-arbitration split (`v0.7-central-hub:T007`, `R004`-`R006`).
//!
//! Security & fail-closed invariants:
//! - Hub URLs (`server`) and API-key references (`api_key_file`, `api_key_env`) may ONLY
//!   come from CLI flags, environment variables, or operator global configuration
//!   (`~/.anvil-rs/config.yaml` / `$ANVIL_RS_HOME/config.yaml` / `global_config_path()`).
//!   Any repository-local or git-tracked `.anvil-rs/config.yaml` setting `server`,
//!   `api_key_file`, or `api_key_env` is refused fail-closed.
//! - Non-loopback plaintext `http://` and `localhost` are refused fail-closed by `HubOrigin`.
//! - Unreachable Hub servers, bad API keys, expired leases, and custody mismatches fail
//!   closed with typed error codes and recovery hints and NEVER create or modify a local
//!   `.anvil-rs` directory.

use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anvil_core::verify::{CommandRunner, CommandSpec, LocalCommandRunner};
use anvil_core::{
    ConfigError, ConfigLayer, DEFAULT_MAX_COMMAND_TIMEOUT_SECS, DEFAULT_MAX_OUTPUT_BYTES,
    GitProvenanceChecker, HostId, MAX_CONFIG_BYTES, MAX_PRD_BYTES, ProjectId,
    RepoProvenanceChecker, TaskId, TaskPriority, TaskStatus, TaskType, YamlLimits,
    load_config_layer_from_str, parse_prd, redact_text, rust_home_config_path, sha256_hex,
};
use anvil_git::{
    ClaimIsolationInput, ClaimIsolationMode, ClaimWorktreeRequest, GitCommandConfig, GitRepo,
    IsolationAction, PreparedClaimWorktree, format_agent_branch_name, plan_claim_isolation,
    prepare_claim_worktree,
};
use anvil_protocol::v2::{
    HubAddTaskRequestV2, HubAnswerQuestionRequestV2, HubApplyDecisionV2, HubApplyRequestV2,
    HubAskQuestionRequestV2, HubClaimRequestV2, HubCommandProofV2, HubErrorCodeV2,
    HubErrorDetailV2, HubHostAttributionV2, HubPlanRequestV2, HubPrdApproveActionV2,
    HubPrdApproveRequestV2, HubPrdCloseRequestV2, HubPrdCloseResolutionV2, HubPrdParseRequestV2,
    HubReleaseRequestV2, HubSubmitRequestV2, HubTaskSummaryV2, QuestionAnswerDecisionV2,
};
use anvil_remote::{
    BlockingHubClient, HUB_API_KEY_ENV, HubApiKey, HubClientConfig, HubOrigin, RemoteError,
};
use serde_json::{Value, json};

use crate::commands::prd::{PlanArgs, PrdAction, PrdArgs, PrdCommand};
use crate::commands::questions::{AnswerArgs, AskArgs};
use crate::commands::tasks::{
    AddArgs, ApplyArgs, ClaimArgs, DecisionArg, EvidenceCategoryArg, ListArgs, PacketArgs,
    ReleaseArgs, ShowArgs, SubmitArgs,
};
use crate::commands::{CommandOutput, Commands};
use crate::workspace::{
    CliError, GlobalOpts, normalize_prd_input, read_bounded_utf8_with_limit, resolve_actor,
};

const DEFAULT_LIST_LIMIT: usize = 50;

/// Resolved operator-only Central Hub client context for a CLI invocation.
#[derive(Debug)]
pub struct HubCliContext {
    pub client: BlockingHubClient,
    pub origin: String,
    pub project_key: String,
    pub host: HubHostAttributionV2,
    pub working_dir: PathBuf,
    pub max_command_timeout_secs: u64,
    pub default_lease_secs: u64,
}

/// Inspect operator-only Hub configuration (`--server` / `ANVIL_RS_SERVER` /
/// `~/.anvil-rs/config.yaml` / `global_config_path()`) and refuse any repo-local or
/// repo-tracked `.anvil-rs/config.yaml` attempting to set `server`, `api_key_file`, or
/// `api_key_env`.
///
/// Returns `Ok(None)` when Hub mode is not configured (local mode proceeds unchanged).
pub fn resolve_hub_context(global: &GlobalOpts) -> Result<Option<HubCliContext>, CliError> {
    let working_dir = match global.cwd {
        Some(ref dir) => dir.clone(),
        None => std::env::current_dir()?,
    };

    let git_repo = GitRepo::discover(&working_dir).ok();
    let repo_root = git_repo
        .as_ref()
        .map(|repo| repo.canonical_repo_root().to_path_buf());
    let checkout_root = git_repo
        .as_ref()
        .map(|repo| repo.worktree_root().to_path_buf());

    let rust_home_cfg_path = rust_home_config_path();

    // 1. Refuse repository-local or git-tracked `.anvil-rs/config.yaml` setting operator-only
    //    Hub connection/auth settings (`server`, `api_key_file`, `api_key_env`), even before
    //    checking whether CLI flags or global config enabled Hub mode (`R005`).
    let project_layer = inspect_repo_config_for_hub_overrides(
        &working_dir,
        repo_root.as_deref(),
        checkout_root.as_deref(),
        rust_home_cfg_path.as_deref(),
    )?;

    // 2. Load operator-only Rust home configuration (`$ANVIL_RS_HOME/config.yaml` or
    //    `$HOME/.anvil-rs/config.yaml`; never reads legacy Python `~/.config/anvil/config.yaml`).
    //    Uses `symlink_metadata` + `O_NOFOLLOW` so symlinks are refused before reading.
    let operator_layer = match rust_home_cfg_path.as_deref() {
        Some(path) => load_operator_global_layer(path)?,
        None => ConfigLayer::default(),
    };

    // 3. Determine whether Hub mode is active (`--server` / `ANVIL_RS_SERVER` > operator global config).
    let raw_server = global
        .server
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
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

    // 4. Validate Hub server origin (strict TLS for non-loopback; loopback 127.0.0.1 only).
    let origin = HubOrigin::parse(raw_server)?;
    let origin_display = origin.origin.clone();

    // 5. Resolve API key strictly from operator-controlled sources (never from repo config).
    let api_key = resolve_operator_api_key(global, &operator_layer)?;

    // 6. Resolve stable `host_id` attribution (`--host-id` / `ANVIL_RS_HOST_ID` > operator global > hostname).
    let host_id = resolve_host_id(global.host_id.as_deref(), operator_layer.host_id.as_ref())?;
    let host = HubHostAttributionV2 {
        host_id: host_id.as_str().to_owned(),
        os: Some(std::env::consts::OS.to_owned()),
        arch: Some(std::env::consts::ARCH.to_owned()),
    };

    // 7. Resolve canonical Hub project key (`hub_project` > normalized Git remote > repo slug).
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
        .unwrap_or(anvil_core::DEFAULT_LEASE_SECS);

    let client = BlockingHubClient::new(HubClientConfig::new(origin, api_key))?;

    Ok(Some(HubCliContext {
        client,
        origin: origin_display,
        project_key,
        host,
        working_dir,
        max_command_timeout_secs,
        default_lease_secs,
    }))
}

fn inspect_repo_config_for_hub_overrides(
    working_dir: &Path,
    repo_root: Option<&Path>,
    checkout_root: Option<&Path>,
    rust_home_cfg_path: Option<&Path>,
) -> Result<ConfigLayer, CliError> {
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
                    return Err(CliError::InvalidStateRoot(format!(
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

fn load_operator_global_layer(path: &Path) -> Result<ConfigLayer, CliError> {
    if let Some(parent) = path.parent() {
        match std::fs::symlink_metadata(parent) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                return Err(CliError::InvalidStateRoot(format!(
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

fn read_and_parse_config_layer_no_follow(path: &Path) -> Result<ConfigLayer, CliError> {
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
    global: &GlobalOpts,
    operator_layer: &ConfigLayer,
) -> Result<HubApiKey, CliError> {
    if let Some(ref key_file) = global.api_key_file {
        return Ok(HubApiKey::from_file(key_file)?);
    }
    if let Ok(raw_env) = std::env::var(HUB_API_KEY_ENV) {
        let trimmed = raw_env.trim();
        if !trimmed.is_empty() {
            return Ok(HubApiKey::new(trimmed)?);
        }
    }
    if let Some(ref cfg_file) = operator_layer.api_key_file {
        let expanded = expand_tilde_path(cfg_file.trim());
        return Ok(HubApiKey::from_file(&expanded)?);
    }
    if let Some(ref cfg_env) = operator_layer.api_key_env {
        let env_name = cfg_env.trim();
        if !env_name.is_empty()
            && let Ok(val) = std::env::var(env_name)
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
        message: "No Central Hub API key configured; pass --api-key-file, set ANVIL_RS_API_KEY_FILE or ANVIL_RS_API_KEY, or configure api_key_file in ~/.anvil-rs/config.yaml.".to_owned(),
    }
    .into())
}

fn expand_tilde_path(raw: &str) -> PathBuf {
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty());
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
    cli_host_id: Option<&str>,
    global_host_id: Option<&HostId>,
) -> Result<HostId, CliError> {
    if let Some(raw) = cli_host_id.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(HostId::new(raw)?);
    }
    if let Some(id) = global_host_id {
        return Ok(id.clone());
    }
    let raw_hostname = std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(read_system_hostname)
        .unwrap_or_else(|| "host".to_owned());
    let sanitized = sanitize_host_id_component(&raw_hostname);
    Ok(HostId::new(sanitized)?)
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
) -> Result<String, CliError> {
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
    let slug = slugify_project_key(raw_name);
    Ok(ProjectId::new(slug)?.as_str().to_owned())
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

/// Dispatch an everyday CLI command in Central Hub mode without creating or modifying local `.anvil-rs`.
pub fn dispatch_hub_command(
    command: Commands,
    global: &GlobalOpts,
    ctx: &HubCliContext,
) -> Result<CommandOutput, CliError> {
    match command {
        Commands::Status => handle_hub_status(ctx),
        Commands::Next => handle_hub_next(global, ctx),
        Commands::List(args) => handle_hub_list(args, global, ctx),
        Commands::Show(args) => handle_hub_show(args, global, ctx),
        Commands::Packet(args) => handle_hub_packet(args, global, ctx),
        Commands::Add(args) => handle_hub_add(args, global, ctx),
        Commands::Plan(args) => handle_hub_plan(args, global, ctx),
        Commands::Prd(args) => handle_hub_prd(args, global, ctx),
        Commands::Claim(args) => handle_hub_claim(args, global, ctx),
        Commands::Submit(args) => handle_hub_submit(args, global, ctx),
        Commands::Apply(args) => handle_hub_apply(*args, global, ctx),
        Commands::Release(args) => handle_hub_release(args, global, ctx),
        Commands::Ask(args) => handle_hub_ask(args, global, ctx),
        Commands::Answer(args) => handle_hub_answer(args, global, ctx),
        Commands::Init(_) => Err(CliError::InvalidInput(
            "Central Hub mode is active (--server / ~/.anvil-rs/config.yaml); projects are enrolled on the Hub server rather than initializing a local .anvil-rs workspace.".to_owned(),
        )),
        Commands::Stats(_) | Commands::Snapshot(_) => Err(CliError::InvalidInput(
            "This local administrative command runs on the Hub server host rather than over the satellite Hub API.".to_owned(),
        )),
        Commands::Doctor(_)
        | Commands::Install(_)
        | Commands::Mcp(_)
        | Commands::Hook(_)
        | Commands::Serve(_) => Err(CliError::InvalidInput(
            "unexpected command in Hub dispatcher".to_owned(),
        )),
    }
}

fn handle_hub_status(ctx: &HubCliContext) -> Result<CommandOutput, CliError> {
    let status = ctx.client.status(&ctx.project_key)?;
    let counts_summary: Vec<String> = status
        .task_counts
        .iter()
        .filter(|(_, c)| **c > 0)
        .map(|(k, c)| format!("{k}={c}"))
        .collect();
    let counts_str = if counts_summary.is_empty() {
        "none".to_owned()
    } else {
        counts_summary.join(", ")
    };
    let text = format!(
        "{} ({}) | hub={} | project_key={} | host={} | state_v={} | prds={} | active_claims={} | open_questions={} | tasks: {counts_str}",
        status.project_name,
        status.project_id,
        ctx.origin,
        status.project_key,
        ctx.host.host_id,
        status.state_version,
        status.prd_count,
        status.active_claims,
        status.open_questions,
    );
    Ok(CommandOutput::ok(
        text,
        json!({
            "mode": "hub",
            "server": ctx.origin,
            "host_id": ctx.host.host_id,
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
        }),
    ))
}

fn handle_hub_next(global: &GlobalOpts, ctx: &HubCliContext) -> Result<CommandOutput, CliError> {
    let prd_scope = global
        .prd
        .as_deref()
        .map(normalize_prd_input)
        .transpose()?
        .map(|p| p.to_string());
    let resp = ctx.client.next(&ctx.project_key, prd_scope.as_deref())?;
    let text = match resp.task {
        Some(ref task) => format!("Next eligible task: {} — {}", task.id, task.title),
        None => "No available work".to_owned(),
    };
    Ok(CommandOutput::ok(
        text,
        json!({
            "mode": "hub",
            "project_key": resp.project_key,
            "state_version": resp.state_version,
            "offered_task_id": resp.task.as_ref().map(|t| &t.id),
            "ready_count": resp.ready_count,
            "blocked_by_conflicts": resp.blocked_by_conflicts,
            "task": resp.task,
        }),
    ))
}

fn handle_hub_list(
    args: ListArgs,
    global: &GlobalOpts,
    ctx: &HubCliContext,
) -> Result<CommandOutput, CliError> {
    if args.waves {
        return Err(CliError::InvalidInput(
            "list --waves is not yet supported in Central Hub mode.".to_owned(),
        ));
    }
    let prd_scope = global
        .prd
        .as_deref()
        .map(normalize_prd_input)
        .transpose()?
        .map(|p| p.to_string());
    let status_filter = match args.status.as_deref() {
        Some(raw) => Some(parse_task_status_arg(raw)?),
        None => None,
    };
    let resp = ctx
        .client
        .list_tasks(&ctx.project_key, prd_scope.as_deref(), status_filter)?;
    let mut tasks: Vec<HubTaskSummaryV2> = resp
        .tasks
        .into_iter()
        .filter(|t| {
            if args.open {
                !matches!(t.status, TaskStatus::Done | TaskStatus::Closed)
            } else {
                true
            }
        })
        .collect();
    let total = tasks.len();
    let limit = args
        .limit
        .or_else(|| (global.json && !global.full).then_some(DEFAULT_LIST_LIMIT));
    if let Some(max) = limit {
        tasks.truncate(max);
    }
    let lines: Vec<String> = tasks.iter().map(format_hub_task_row).collect();
    let text = lines.join("\n");
    if text.is_empty() && !global.json {
        return Ok(CommandOutput::silent(0));
    }
    Ok(CommandOutput::ok(
        text,
        json!({
            "mode": "hub",
            "project_key": resp.project_key,
            "state_version": resp.state_version,
            "total": total,
            "tasks": tasks,
        }),
    ))
}

fn handle_hub_show(
    args: ShowArgs,
    global: &GlobalOpts,
    ctx: &HubCliContext,
) -> Result<CommandOutput, CliError> {
    if args.timeline
        || args.generation.is_some()
        || args.claim_id.is_some()
        || args.limit.is_some()
        || args.cursor.is_some()
    {
        return Err(CliError::InvalidInput(
            "show --timeline (and timeline filters) are not yet supported in Central Hub mode."
                .to_owned(),
        ));
    }
    let task_id = resolve_hub_task_id(ctx, &args.task_id, global.prd.as_deref())?;
    let resp = ctx.client.show_task(&ctx.project_key, &task_id)?;
    let mut lines = vec![format_hub_task_row(&resp.task)];
    let deps = if resp.task.dependencies.is_empty() {
        "none".to_owned()
    } else {
        resp.task.dependencies.join(", ")
    };
    lines.push(format!("Dependencies: {deps}"));
    if !resp.task.verification_commands.is_empty() {
        lines.push("Checks:".to_owned());
        for cmd in &resp.task.verification_commands {
            lines.push(format!("  - {cmd}"));
        }
    }
    if let Some(ref sha) = resp.latest_commit_sha {
        lines.push(format!("Latest commit: {sha}"));
    }
    Ok(CommandOutput::ok(
        lines.join("\n"),
        json!({
            "mode": "hub",
            "project_key": resp.project_key,
            "state_version": resp.state_version,
            "task": resp.task,
            "claims": resp.claims,
            "questions": resp.questions,
            "latest_commit_sha": resp.latest_commit_sha,
            "latest_evidence_digest": resp.latest_evidence_digest,
        }),
    ))
}

fn handle_hub_packet(
    args: PacketArgs,
    global: &GlobalOpts,
    ctx: &HubCliContext,
) -> Result<CommandOutput, CliError> {
    if args.attempt {
        return Err(CliError::InvalidInput(
            "packet --attempt is not yet supported in Central Hub mode.".to_owned(),
        ));
    }
    if args.write_to_packets_dir {
        return Err(CliError::InvalidInput(
            "--write-to-packets-dir is disabled in Central Hub mode so no local .anvil-rs directory is created.".to_owned(),
        ));
    }
    let task_id = resolve_hub_task_id(ctx, &args.task_id, global.prd.as_deref())?;
    let resp = ctx.client.get_packet(&ctx.project_key, &task_id)?;
    Ok(CommandOutput::ok(
        resp.markdown.clone(),
        json!({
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
        }),
    ))
}

fn handle_hub_add(
    args: AddArgs,
    global: &GlobalOpts,
    ctx: &HubCliContext,
) -> Result<CommandOutput, CliError> {
    if global.prd.is_some() {
        return Err(CliError::InvalidInput(
            "add creates unplanned work. Omit --prd to use the small list.".to_owned(),
        ));
    }
    let actor = resolve_actor(global.actor.as_deref(), "agent")?;
    let req = HubAddTaskRequestV2 {
        actor: actor.as_str().to_owned(),
        host: ctx.host.clone(),
        prd_id: None,
        title: args.title,
        description: String::new(),
        priority: TaskPriority::Medium,
        task_type: TaskType::default(),
        dependencies: Vec::new(),
        conflict_files: args.files,
        verification_commands: vec![args.check],
        acceptance_criteria: Vec::new(),
    };
    let added = ctx.client.add_task(&ctx.project_key, &req)?;
    let mut text = format!("Added {} [unplanned]", added.task.id);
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
    if args.claim {
        let claim_out = execute_hub_claim(
            ClaimArgs {
                task_id: Some(added.task.id.clone()),
                claim_id: None,
                acknowledge_release: None,
                ttl_secs: None,
                max_age_secs: None,
                worktree: false,
                shared_tree: false,
                worktree_path: None,
                base_ref: None,
                harness: None,
                session_id: None,
                worktree_kind: None,
            },
            global,
            ctx,
        )?;
        text.push('\n');
        text.push_str(&claim_out.text);
        data["claim"] = claim_out.data;
    }
    Ok(CommandOutput::ok(text, data))
}

fn handle_hub_plan(
    args: PlanArgs,
    global: &GlobalOpts,
    ctx: &HubCliContext,
) -> Result<CommandOutput, CliError> {
    let _ = args.qualify;
    let actor = resolve_actor(global.actor.as_deref(), "agent")?;
    let prd_id = resolve_hub_target_prd(ctx, None, global.prd.as_deref())?;
    let req = HubPlanRequestV2 {
        actor: actor.as_str().to_owned(),
        host: ctx.host.clone(),
        expected_prd_revision: None,
        prune_force: false,
    };
    let resp = ctx.client.plan_prd(&ctx.project_key, &prd_id, &req)?;
    let text = format!(
        "Planned {} on hub ({}): {} feature(s), {} task(s), {} created",
        resp.prd_id,
        resp.project_key,
        resp.features,
        resp.tasks,
        resp.created_tasks.len(),
    );
    Ok(CommandOutput::ok(
        text,
        json!({
            "mode": "hub",
            "project_key": resp.project_key,
            "state_version": resp.state_version,
            "prd_id": resp.prd_id,
            "features": resp.features,
            "tasks": resp.tasks,
            "created_tasks": resp.created_tasks,
            "conflict_groups": resp.conflict_groups,
            "pruned_task_ids": resp.pruned_task_ids,
            "pruned_feature_ids": resp.pruned_feature_ids,
            "warnings": resp.warnings,
        }),
    ))
}

fn handle_hub_prd(
    args: PrdArgs,
    global: &GlobalOpts,
    ctx: &HubCliContext,
) -> Result<CommandOutput, CliError> {
    let PrdAction::Managed(action) = args.action else {
        return Err(CliError::InvalidInput(
            "unexpected offline prd template in Hub dispatcher".to_owned(),
        ));
    };
    let actor = resolve_actor(global.actor.as_deref(), "agent")?;
    match action {
        PrdCommand::List => {
            let resp = ctx.client.list_prds(&ctx.project_key)?;
            let lines: Vec<String> = resp
                .prds
                .iter()
                .map(|p| {
                    format!(
                        "{} [{}] rev={} tasks={} {}",
                        p.prd_id, p.status, p.revision, p.task_count, p.title
                    )
                })
                .collect();
            let text = lines.join("\n");
            if text.is_empty() && !global.json {
                return Ok(CommandOutput::silent(0));
            }
            Ok(CommandOutput::ok(
                text,
                json!({
                    "mode": "hub",
                    "project_key": resp.project_key,
                    "state_version": resp.state_version,
                    "total": resp.total,
                    "prds": resp.prds,
                }),
            ))
        }
        PrdCommand::Show { id, out, force, .. } => {
            let prd_id = resolve_hub_target_prd(ctx, id.as_deref(), global.prd.as_deref())?;
            let resp = ctx.client.show_prd(&ctx.project_key, &prd_id)?;
            if let Some(out_path) = out {
                let target = if out_path.is_absolute() {
                    out_path
                } else {
                    ctx.working_dir.join(out_path)
                };
                if target.exists() && !force {
                    return Err(CliError::InvalidInput(format!(
                        "{} already exists. Use --force to replace it.",
                        target.display()
                    )));
                }
                crate::workspace::write_symlink_safe_file(&target, &resp.markdown)?;
            }
            let text = format!(
                "{} [{}] rev={} tasks={} open_decisions={} {}",
                resp.prd.prd_id,
                resp.prd.status,
                resp.prd.revision,
                resp.prd.task_count,
                resp.open_decisions,
                resp.prd.title
            );
            Ok(CommandOutput::ok(
                text,
                json!({
                    "mode": "hub",
                    "project_key": resp.project_key,
                    "state_version": resp.state_version,
                    "prd": resp.prd,
                    "markdown": resp.markdown,
                    "open_decisions": resp.open_decisions,
                }),
            ))
        }
        PrdCommand::Parse {
            id,
            file,
            base_revision,
            compare,
            reconcile,
            ..
        } => {
            if compare || reconcile {
                return Err(CliError::InvalidInput(
                    "--compare and --reconcile require local sidecar state and are unsupported in Hub mode.".to_owned(),
                ));
            }
            let prd_id = match id.as_deref().or(global.prd.as_deref()) {
                Some(raw) => normalize_prd_input(raw)?.to_string(),
                None => "PRD-default".to_owned(),
            };
            let source_path = match file {
                Some(path) if path.is_absolute() => path,
                Some(path) => ctx.working_dir.join(path),
                None => ctx.working_dir.join("prd.md"),
            };
            let markdown = read_bounded_utf8_with_limit(&source_path, MAX_PRD_BYTES)?;
            let parsed = parse_prd(&markdown).map_err(|err| {
                let count = err.diagnostics.len();
                let summary = err.summary();
                let diagnostics = serde_json::to_value(&err.diagnostics).unwrap_or(Value::Null);
                CliError::PrdParseFailed {
                    count,
                    summary,
                    diagnostics,
                }
            })?;
            let req = HubPrdParseRequestV2 {
                actor: actor.as_str().to_owned(),
                host: ctx.host.clone(),
                markdown,
                title: Some(parsed.title),
                expected_revision: base_revision,
            };
            let resp = ctx.client.parse_prd(&ctx.project_key, &prd_id, &req)?;
            let text = format!(
                "Synced {} rev={} on hub ({})",
                resp.prd.prd_id, resp.prd.revision, resp.project_key
            );
            Ok(CommandOutput::ok(
                text,
                json!({
                    "mode": "hub",
                    "project_key": resp.project_key,
                    "state_version": resp.state_version,
                    "prd": resp.prd,
                    "event_id": resp.event_id,
                }),
            ))
        }
        PrdCommand::Approve { id, note, .. } => {
            let prd_id = resolve_hub_target_prd(ctx, id.as_deref(), global.prd.as_deref())?;
            let req = HubPrdApproveRequestV2 {
                actor: actor.as_str().to_owned(),
                host: ctx.host.clone(),
                action: HubPrdApproveActionV2::Approve,
                notes: note,
                expected_revision: None,
            };
            let resp = ctx.client.approve_prd(&ctx.project_key, &prd_id, &req)?;
            let text = format!(
                "Approved {} rev={} on hub ({})",
                resp.prd.prd_id, resp.prd.revision, resp.project_key
            );
            Ok(CommandOutput::ok(
                text,
                json!({
                    "mode": "hub",
                    "project_key": resp.project_key,
                    "state_version": resp.state_version,
                    "prd": resp.prd,
                    "action": resp.action,
                    "event_id": resp.event_id,
                }),
            ))
        }
        PrdCommand::Close { id, id_flag, .. } => {
            let prd_id = resolve_hub_target_prd(
                ctx,
                id.as_deref().or(id_flag.as_deref()),
                global.prd.as_deref(),
            )?;
            let req = HubPrdCloseRequestV2 {
                actor: actor.as_str().to_owned(),
                host: ctx.host.clone(),
                resolution: HubPrdCloseResolutionV2::Archived,
                reason: "Closed via CLI in Central Hub mode".to_owned(),
                superseded_by: None,
            };
            let resp = ctx.client.close_prd(&ctx.project_key, &prd_id, &req)?;
            let text = format!("Closed {} on hub ({})", resp.prd.prd_id, resp.project_key);
            Ok(CommandOutput::ok(
                text,
                json!({
                    "mode": "hub",
                    "project_key": resp.project_key,
                    "state_version": resp.state_version,
                    "prd": resp.prd,
                    "resolution": resp.resolution,
                    "event_id": resp.event_id,
                }),
            ))
        }
    }
}

fn handle_hub_claim(
    args: ClaimArgs,
    global: &GlobalOpts,
    ctx: &HubCliContext,
) -> Result<CommandOutput, CliError> {
    execute_hub_claim(args, global, ctx)
}

/// Central Hub lease arbitration + local isolated Git worktree creation (`R004`).
///
/// Never creates or modifies any local `.anvil-rs` directory. If local worktree
/// creation fails after the Hub grants the lease, issues a compensating release so
/// no orphaned central claim remains.
fn execute_hub_claim(
    args: ClaimArgs,
    global: &GlobalOpts,
    ctx: &HubCliContext,
) -> Result<CommandOutput, CliError> {
    // F003: Reject unsupported claim controls fail-closed before acquiring a Hub lease.
    if args.claim_id.is_some() {
        return Err(CliError::InvalidInput(
            "--claim-id is not supported in Central Hub mode; the Hub assigns claim IDs centrally."
                .to_owned(),
        ));
    }
    if args.acknowledge_release.is_some() {
        return Err(CliError::InvalidInput(
            "--acknowledge-release is not yet supported in Central Hub mode.".to_owned(),
        ));
    }
    if args.max_age_secs.is_some() {
        return Err(CliError::InvalidInput(
            "--max-age-secs is not yet supported in Central Hub mode; use --ttl-secs instead."
                .to_owned(),
        ));
    }
    if args.harness.is_some() {
        return Err(CliError::InvalidInput(
            "--harness override is not yet supported in Central Hub mode.".to_owned(),
        ));
    }
    if args.worktree_kind.is_some() {
        return Err(CliError::InvalidInput(
            "--worktree-kind is not yet supported in Central Hub mode.".to_owned(),
        ));
    }

    let actor = resolve_actor(global.actor.as_deref(), "agent")?;
    let session_id = args
        .session_id
        .clone()
        .or_else(crate::workspace::detect_session_id)
        .or_else(|| global.session_tag.clone());

    // 1. Resolve target task centrally from the Hub.
    let task_summary = match args.task_id.as_deref() {
        Some(raw) => {
            let resolved_id = resolve_hub_task_id(ctx, raw, global.prd.as_deref())?;
            ctx.client.show_task(&ctx.project_key, &resolved_id)?.task
        }
        None => {
            let prd_scope = global
                .prd
                .as_deref()
                .map(normalize_prd_input)
                .transpose()?
                .map(|p| p.to_string());
            let next = ctx.client.next(&ctx.project_key, prd_scope.as_deref())?;
            next.task
                .ok_or_else(|| CliError::NotFound("no available work on Central Hub".to_owned()))?
        }
    };

    let parsed_task_id = TaskId::new(task_summary.id.clone())?;
    let mode = if args.shared_tree {
        ClaimIsolationMode::SharedTree
    } else if args.worktree || args.worktree_path.is_some() {
        ClaimIsolationMode::Worktree
    } else {
        ClaimIsolationMode::Auto
    };

    // 2. Plan local Git worktree isolation read-only BEFORE taking a central lease,
    //    so invalid local worktree options fail cleanly without acquiring a lease.
    let git_repo = GitRepo::discover(&ctx.working_dir).ok();
    if git_repo.is_none()
        && (args.worktree
            || args.shared_tree
            || args.worktree_path.is_some()
            || args.base_ref.is_some())
    {
        return Err(CliError::InvalidInput(
            "local Git worktree isolation flags (--worktree, --shared-tree, --worktree-path, --base-ref) require a Git checkout."
                .to_owned(),
        ));
    }
    let worktree_req = if let Some(ref repo) = git_repo {
        if let Some(ref base_ref) = args.base_ref {
            repo.rev_parse_commit(base_ref)?;
        }
        let isolation = ClaimIsolationInput {
            task_id: parsed_task_id.clone(),
            task_title: task_summary.title.clone(),
            mode,
            custom_worktree_path: args.worktree_path.clone(),
        };
        let plan = plan_claim_isolation(repo, &isolation)?;
        let planned_branch = plan
            .branch
            .unwrap_or_else(|| format_agent_branch_name(&parsed_task_id, &task_summary.title));
        let mut req = ClaimWorktreeRequest::new(isolation);
        req.base_ref = args.base_ref.clone();
        req.git_config = GitCommandConfig::default();
        Some((planned_branch, req))
    } else {
        None
    };

    let branch = worktree_req.as_ref().map(|(b, _)| b.clone()).or_else(|| {
        Some(format_agent_branch_name(
            &parsed_task_id,
            &task_summary.title,
        ))
    });

    let lease_minutes = args
        .ttl_secs
        .or(Some(i64::try_from(ctx.default_lease_secs).unwrap_or(3600)))
        .map(|secs| (secs as f64) / 60.0);

    // 3. Arbitrate the claim centrally on the Hub.
    let claim_req = HubClaimRequestV2 {
        actor: actor.as_str().to_owned(),
        host: ctx.host.clone(),
        session_id,
        branch: branch.clone(),
        lease_minutes,
        expected_state_version: None,
    };
    let claimed = ctx
        .client
        .claim_task(&ctx.project_key, &task_summary.id, &claim_req)?;

    // 4. Create/prepare the local isolated Git worktree after central arbitration succeeds.
    let prepared: Option<PreparedClaimWorktree> = if let (Some(repo), Some((_, req))) =
        (git_repo.as_ref(), worktree_req.as_ref())
    {
        match prepare_claim_worktree(repo, req) {
            Ok(wt) => Some(wt),
            Err(git_err) => {
                // Compensating release so we never leave an orphaned lease on the Hub.
                let rollback_req = HubReleaseRequestV2 {
                    actor: actor.as_str().to_owned(),
                    host: ctx.host.clone(),
                    claim_id: Some(claimed.claim.claim_id.clone()),
                    reason: Some("local worktree preparation failed".to_owned()),
                    force: false,
                };
                drop(
                    ctx.client
                        .release_task(&ctx.project_key, &task_summary.id, &rollback_req),
                );
                return Err(git_err.into());
            }
        }
    } else {
        None
    };

    let worktree_path_str = prepared
        .as_ref()
        .map(|w| w.worktree_root.display().to_string());
    let text = match prepared.as_ref() {
        Some(wt) => {
            let action = match wt.action {
                IsolationAction::CreateAnvilWorktree => "created worktree",
                IsolationAction::ReuseLinkedHarness => "reused linked checkout",
                IsolationAction::ReuseAnvilWorktree => "resumed worktree",
            };
            format!(
                "Claimed {} ({}) on hub as {}@{} | {action}: {} | branch: {}",
                claimed.claim.task_id,
                claimed.claim.claim_id,
                claimed.claim.actor,
                ctx.host.host_id,
                wt.worktree_root.display(),
                wt.branch.as_deref().unwrap_or("-"),
            )
        }
        None => format!(
            "Claimed {} ({}) on hub as {}@{}",
            claimed.claim.task_id, claimed.claim.claim_id, claimed.claim.actor, ctx.host.host_id,
        ),
    };

    Ok(CommandOutput::ok(
        text,
        json!({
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
            "worktree_root": worktree_path_str,
            "worktree_created": prepared.as_ref().map(|w| w.created),
            "worktree_kind": prepared.as_ref().map(|w| w.worktree_kind),
            "event_id": claimed.event_id,
        }),
    ))
}

/// Local verification execution + central proof receipt submission (`R004`).
///
/// Validates active `(actor, host_id, claim_id)` custody against the Hub BEFORE running
/// local checks, executes required checks locally with scrubbed environment & bounded
/// capture, collects local Git commit SHA & changed paths/tests, and posts proof receipts
/// centrally without creating any local `.anvil-rs` directory.
fn handle_hub_submit(
    args: SubmitArgs,
    global: &GlobalOpts,
    ctx: &HubCliContext,
) -> Result<CommandOutput, CliError> {
    // F002: Reject unsupported evidence categories and check-contract modifiers fail-closed
    // before executing any commands or submitting evidence.
    if args.category != EvidenceCategoryArg::Completion {
        return Err(CliError::InvalidInput(
            "non-completion --category values are not yet supported in Central Hub mode."
                .to_owned(),
        ));
    }
    if !args.add_checks.is_empty() {
        return Err(CliError::InvalidInput(
            "--add-check is not yet supported in Central Hub mode.".to_owned(),
        ));
    }
    if args.replace_check.is_some() {
        return Err(CliError::InvalidInput(
            "--replace-check is not yet supported in Central Hub mode.".to_owned(),
        ));
    }

    let actor = resolve_actor(global.actor.as_deref(), "agent")?;
    let task_id = resolve_hub_task_id(ctx, &args.task_id, global.prd.as_deref())?;
    let packet = ctx.client.get_packet(&ctx.project_key, &task_id)?;

    // 1. F004: Only require an active claim and custody validation for actual submissions;
    //    `--check-only` runs local verification cleanly on unclaimed Hub tasks too.
    let active_claim = packet.active_claim.as_ref();
    let explicit_claim = args
        .claim
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let claim_id: Option<String> = if args.check_only {
        explicit_claim.or_else(|| active_claim.map(|c| c.claim_id.clone()))
    } else {
        let resolved = explicit_claim
            .or_else(|| active_claim.map(|c| c.claim_id.clone()))
            .ok_or_else(|| {
                CliError::InvalidInput(format!(
                    "task '{task_id}' has no active claim on Central Hub; claim it first or pass --claim <CLM-...>"
                ))
            })?;
        if let Some(active) = active_claim {
            let actor_mismatch = active.actor != actor.as_str();
            let host_mismatch = active
                .host_id
                .as_deref()
                .is_some_and(|holder_host| holder_host != ctx.host.host_id);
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
                            ctx.host.host_id,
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

    // 2. Run verification commands locally with scrubbed env & bounded capture.
    let commands_to_run: Vec<String> = if !args.cmds.is_empty() {
        args.cmds.clone()
    } else {
        packet.verification_commands.clone()
    };

    let timeout_secs = args
        .timeout_secs
        .unwrap_or(ctx.max_command_timeout_secs)
        .max(1);
    let runner = LocalCommandRunner;
    let mut proofs: Vec<HubCommandProofV2> = Vec::with_capacity(commands_to_run.len());
    let mut failures: Vec<Value> = Vec::new();

    for cmd in &commands_to_run {
        let spec = CommandSpec {
            command: cmd.clone(),
            cwd: ctx.working_dir.clone(),
            timeout: Duration::from_secs(timeout_secs),
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
        };
        let exec = runner.run(&spec)?;
        let stdout_digest = sha256_hex(&exec.stdout);
        let stderr_digest = sha256_hex(&exec.stderr);
        proofs.push(HubCommandProofV2 {
            command: cmd.clone(),
            exit_code: exec.exit_code,
            stdout_digest,
            stderr_digest,
            duration_ms: exec.duration_ms,
        });
        if exec.timed_out || exec.exit_code != 0 {
            let stdout_tail = bounded_tail_text(&exec.stdout, 512);
            let stderr_tail = bounded_tail_text(&exec.stderr, 512);
            failures.push(json!({
                "command": redact_text(cmd),
                "exit_code": exec.exit_code,
                "timed_out": exec.timed_out,
                "duration_ms": exec.duration_ms,
                "stdout_tail": stdout_tail,
                "stderr_tail": stderr_tail,
            }));
        }
    }

    if !failures.is_empty() {
        return Err(CliError::GateRejected {
            message: format!(
                "{} local verification command(s) failed for {task_id}; evidence was not submitted to Central Hub",
                failures.len()
            ),
            details: json!({
                "mode": "hub",
                "task_id": task_id,
                "claim_id": claim_id,
                "host_id": ctx.host.host_id,
                "failed_commands": failures,
                "commands_run": proofs,
            }),
        });
    }

    // 3. Collect local Git commit SHA, changed files, changed-test detection, and push status.
    let git_meta = collect_local_git_proof(
        &ctx.working_dir,
        &args.diff_files,
        packet.require_pushed_commit,
    );

    if args.check_only {
        let text = format!(
            "Local check-only passed for {} ({} check(s), commit={})",
            task_id,
            proofs.len(),
            git_meta.commit_sha.as_deref().unwrap_or("-"),
        );
        return Ok(CommandOutput::ok(
            text,
            json!({
                "mode": "hub",
                "check_only": true,
                "task_id": task_id,
                "host_id": ctx.host.host_id,
                "commit_sha": git_meta.commit_sha,
                "files_changed": git_meta.files_changed,
                "changed_tests": git_meta.changed_tests,
                "commands_run": proofs,
            }),
        ));
    }

    // 4. Commit proof receipts centrally to the Hub.
    let summary = if git_meta.changed_tests.is_empty() {
        format!(
            "Verified locally on {} ({} check(s) passed, {} file(s) changed)",
            ctx.host.host_id,
            proofs.len(),
            git_meta.files_changed.len(),
        )
    } else {
        format!(
            "Verified locally on {} ({} check(s) passed, {} file(s) changed, tests changed: {})",
            ctx.host.host_id,
            proofs.len(),
            git_meta.files_changed.len(),
            git_meta.changed_tests.join(", "),
        )
    };

    let resolved_claim_id = claim_id.ok_or_else(|| {
        CliError::InvalidInput(format!(
            "task '{task_id}' has no active claim on Central Hub; claim it first or pass --claim <CLM-...>"
        ))
    })?;

    let submit_req = HubSubmitRequestV2 {
        actor: actor.as_str().to_owned(),
        host: ctx.host.clone(),
        claim_id: resolved_claim_id,
        summary,
        files_changed: git_meta.files_changed.clone(),
        commit_sha: git_meta.commit_sha.clone(),
        commands_run: proofs.clone(),
        pushed_commit_verified: git_meta.pushed_commit_verified,
    };
    let submitted = ctx
        .client
        .submit_task(&ctx.project_key, &task_id, &submit_req)?;

    let text = format!(
        "Submitted {} ({}) from {} -> {} | digest={}",
        submitted.task_id,
        submitted.claim_id,
        submitted.host_id,
        submitted.status,
        submitted.evidence_digest,
    );
    Ok(CommandOutput::ok(
        text,
        json!({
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
        }),
    ))
}

fn handle_hub_apply(
    args: ApplyArgs,
    global: &GlobalOpts,
    ctx: &HubCliContext,
) -> Result<CommandOutput, CliError> {
    if args.supersede {
        return Err(CliError::InvalidInput(
            "--supersede is not yet supported via Central Hub API v2.".to_owned(),
        ));
    }
    if args.no_complete {
        return Err(CliError::InvalidInput(
            "--no-complete is not yet supported via Central Hub API v2 (Hub approvals finalize directly to done)."
                .to_owned(),
        ));
    }
    if args.landed || args.commit.is_some() {
        return Err(CliError::InvalidInput(
            "--landed / --commit is not yet supported via Central Hub API v2.".to_owned(),
        ));
    }
    if args.claim.is_some() {
        return Err(CliError::InvalidInput(
            "--claim is not yet supported on Hub `apply` via Central Hub API v2.".to_owned(),
        ));
    }
    let decision = if args.reopen {
        HubApplyDecisionV2::Reopened
    } else if args.reject {
        HubApplyDecisionV2::Rejected
    } else {
        match args.decision {
            Some(DecisionArg::Approved) => HubApplyDecisionV2::Approved,
            Some(DecisionArg::Rejected) => HubApplyDecisionV2::Rejected,
            None => {
                return Err(CliError::InvalidInput(
                    "pass --decision approved|rejected, --reopen, or --reject".to_owned(),
                ));
            }
        }
    };

    let reviewer = resolve_actor(
        args.reviewer.as_deref().or(global.actor.as_deref()),
        "reviewer",
    )?;
    let mut results = Vec::new();
    let mut lines = Vec::new();

    for raw_task in &args.task_ids {
        let task_id = resolve_hub_task_id(ctx, raw_task, global.prd.as_deref())?;
        let shown = ctx.client.show_task(&ctx.project_key, &task_id)?;
        let pushed_verified = shown
            .latest_commit_sha
            .as_deref()
            .is_some_and(|sha| is_commit_on_remote(&ctx.working_dir, sha));
        let req = HubApplyRequestV2 {
            actor: reviewer.as_str().to_owned(),
            host: ctx.host.clone(),
            decision,
            notes: args.rationale.clone(),
            commit_sha: shown.latest_commit_sha,
            pushed_commit_verified: pushed_verified,
        };
        let applied = ctx.client.apply_task(&ctx.project_key, &task_id, &req)?;
        lines.push(format!(
            "Applied {:?} to {} on hub -> {}",
            applied.decision, applied.task_id, applied.status
        ));
        results.push(applied);
    }

    let data = if results.len() == 1 {
        let one = &results[0];
        json!({
            "mode": "hub",
            "project_key": one.project_key,
            "state_version": one.state_version,
            "task_id": one.task_id,
            "decision": one.decision,
            "status": one.status,
            "commit_sha": one.commit_sha,
            "pushed_commit_verified": one.pushed_commit_verified,
            "event_id": one.event_id,
        })
    } else {
        json!({
            "mode": "hub",
            "results": results,
        })
    };
    Ok(CommandOutput::ok(lines.join("\n"), data))
}

fn handle_hub_release(
    args: ReleaseArgs,
    global: &GlobalOpts,
    ctx: &HubCliContext,
) -> Result<CommandOutput, CliError> {
    let actor = resolve_actor(global.actor.as_deref(), "agent")?;
    let all = ctx.client.list_tasks(&ctx.project_key, None, None)?;
    let target_task = all
        .tasks
        .iter()
        .find(|t| t.active_claim_id.as_deref() == Some(args.claim_id.as_str()))
        .or_else(|| all.tasks.iter().find(|t| t.id == args.claim_id))
        .ok_or_else(|| {
            CliError::NotFound(format!(
                "no active claim or task '{}' found on Central Hub",
                args.claim_id
            ))
        })?;
    let claim_id = target_task
        .active_claim_id
        .clone()
        .unwrap_or_else(|| args.claim_id.clone());
    let reason = args.reason.or(args.blocked);
    let req = HubReleaseRequestV2 {
        actor: actor.as_str().to_owned(),
        host: ctx.host.clone(),
        claim_id: Some(claim_id),
        reason,
        force: args.force,
    };
    let resp = ctx
        .client
        .release_task(&ctx.project_key, &target_task.id, &req)?;
    let text = format!(
        "Released {} on {} -> {}",
        resp.claim_id, resp.task_id, resp.status
    );
    Ok(CommandOutput::ok(
        text,
        json!({
            "mode": "hub",
            "project_key": resp.project_key,
            "state_version": resp.state_version,
            "task_id": resp.task_id,
            "claim_id": resp.claim_id,
            "status": resp.status,
            "event_id": resp.event_id,
        }),
    ))
}

fn handle_hub_ask(
    args: AskArgs,
    global: &GlobalOpts,
    ctx: &HubCliContext,
) -> Result<CommandOutput, CliError> {
    let actor = resolve_actor(global.actor.as_deref(), "agent")?;
    let task_id = resolve_hub_task_id(ctx, &args.task_id, global.prd.as_deref())?;
    let shown = ctx.client.show_task(&ctx.project_key, &task_id)?;
    let block_task = args.assume.is_none();
    let req = HubAskQuestionRequestV2 {
        actor: actor.as_str().to_owned(),
        host: ctx.host.clone(),
        claim_id: shown.task.active_claim_id,
        question: args.question,
        assumption: args.assume,
        block_task,
    };
    let resp = ctx.client.ask_question(&ctx.project_key, &task_id, &req)?;
    let text = format!(
        "Asked {} on {} (blocked={})",
        resp.question.question_id, resp.question.task_id, resp.question.blocked_task
    );
    Ok(CommandOutput::ok(
        text,
        json!({
            "mode": "hub",
            "project_key": resp.project_key,
            "state_version": resp.state_version,
            "question_id": resp.question.question_id,
            "task_id": resp.question.task_id,
            "blocked_task": resp.question.blocked_task,
            "assumption": resp.question.assumption,
            "question": resp.question,
            "event_id": resp.event_id,
        }),
    ))
}

fn handle_hub_answer(
    args: AnswerArgs,
    global: &GlobalOpts,
    ctx: &HubCliContext,
) -> Result<CommandOutput, CliError> {
    let actor = resolve_actor(global.actor.as_deref(), "agent")?;
    let decision = if args.different {
        QuestionAnswerDecisionV2::Disagree
    } else {
        QuestionAnswerDecisionV2::Agree
    };
    let req = HubAnswerQuestionRequestV2 {
        actor: actor.as_str().to_owned(),
        host: ctx.host.clone(),
        decision,
        answer: args.answer,
    };
    let resp = ctx
        .client
        .answer_question(&ctx.project_key, &args.question_id, &req)?;
    let text = format!(
        "Answered {} on {} (reopened_to_ready={})",
        resp.question_id, resp.task_id, resp.reopened_to_ready
    );
    Ok(CommandOutput::ok(
        text,
        json!({
            "mode": "hub",
            "project_key": resp.project_key,
            "state_version": resp.state_version,
            "question_id": resp.question_id,
            "task_id": resp.task_id,
            "decision": resp.decision,
            "disagrees": resp.disagrees,
            "reopened_to_ready": resp.reopened_to_ready,
            "notified_holder": resp.notified_holder,
            "follow_up_task_id": resp.follow_up_task_id,
            "answered_at": resp.answered_at,
        }),
    ))
}

fn resolve_hub_target_prd(
    ctx: &HubCliContext,
    explicit_id: Option<&str>,
    global_prd: Option<&str>,
) -> Result<String, CliError> {
    if let Some(raw) = explicit_id.or(global_prd) {
        return Ok(normalize_prd_input(raw)?.to_string());
    }
    let prds = ctx.client.list_prds(&ctx.project_key)?.prds;
    if prds.len() == 1 {
        return Ok(prds[0].prd_id.clone());
    }
    if let Some(def) = prds.iter().find(|p| p.prd_id == "PRD-default") {
        return Ok(def.prd_id.clone());
    }
    if prds.is_empty() {
        return Err(CliError::NotFound(
            "no PRD exists yet on Central Hub; run `anvil-rs prd parse` first".to_owned(),
        ));
    }
    Err(CliError::AmbiguousPrd {
        available: prds.into_iter().map(|p| p.prd_id).collect(),
    })
}

fn resolve_hub_task_id(
    ctx: &HubCliContext,
    raw_task_id: &str,
    explicit_prd: Option<&str>,
) -> Result<String, CliError> {
    let trimmed = raw_task_id.trim();
    let parsed = TaskId::new(trimmed)?;
    if parsed.prd_prefix().is_some() {
        return Ok(parsed.to_string());
    }
    if let Some(raw_prd) = explicit_prd.map(str::trim).filter(|s| !s.is_empty()) {
        let prd = normalize_prd_input(raw_prd)?;
        let list = ctx
            .client
            .list_tasks(&ctx.project_key, Some(prd.as_str()), None)?;
        let found = list
            .tasks
            .into_iter()
            .find(|t| t.id == parsed.as_str() || t.id.ends_with(&format!(":{}", parsed.as_str())));
        return found.map(|t| t.id).ok_or_else(|| {
            CliError::NotFound(format!("task '{parsed}' not found in PRD '{prd}'"))
        });
    }
    let list = ctx.client.list_tasks(&ctx.project_key, None, None)?;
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
        [] => Err(CliError::NotFound(format!(
            "task '{parsed}' not found on Central Hub"
        ))),
        [only] => Ok(only.id.clone()),
        many => Err(CliError::AmbiguousTaskId {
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

fn parse_task_status_arg(raw: &str) -> Result<TaskStatus, CliError> {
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
        _ => Err(CliError::InvalidInput(format!(
            "unknown task status '{raw}'"
        ))),
    }
}

fn format_hub_task_row(task: &HubTaskSummaryV2) -> String {
    let holder = match (
        task.active_claim_actor.as_deref(),
        task.active_claim_host_id.as_deref(),
    ) {
        (Some(actor), Some(host)) => format!("{actor}@{host}"),
        (Some(actor), None) => actor.to_owned(),
        _ => "-".to_owned(),
    };
    let clean_title = task.title.replace(
        |c: char| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'),
        " ",
    );
    format!(
        "{} [{}] holder={} {}",
        task.id, task.status, holder, clean_title
    )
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
