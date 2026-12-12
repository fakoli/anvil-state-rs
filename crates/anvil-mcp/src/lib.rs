//! Built-in `rmcp 3.12` stdio MCP server, dynamic `39`-vs-`27` [`ToolRouter`]
//! surface gating (`R018`, `OQ002`), and 1:1 CLI-parity handlers (`T014.2`).
//!
//! # Tool Surface Gating (`OQ002`)
//!
//! - **Execution surface (`27` tools):** always registered (steady-state
//!   claim/packet/progress/submit/status/conflicts/deps + coordinator-bundle
//!   operations).
//! - **Planning surface (`12` tools):** dynamically merged into the server's
//!   [`ToolRouter`] (yielding all `39` tools) when any of the following apply
//!   in strict precedence order:
//!   1. Explicit CLI flag `--planning` (`planning_override = Some(true)`) enables
//!      all `39` tools; explicit `--no-planning` (`planning_override = Some(false)`)
//!      forces the lean `27`-tool execution surface.
//!   2. Environment variable `ANVIL_MCP_PLANNING`: truthy (`1`/`true`/`yes`/`on`)
//!      enables all `39` tools; falsy (`0`/`false`/`no`/`off`) or unrecognized
//!      non-empty values fail closed to `27` tools.
//!   3. Explicit `deferred_loading_override` (`Some(true)` -> `39`, `Some(false)` -> `27`).
//!   4. Detected harness supports native deferred tool loading (`claude-code`,
//!      `antigravity`) -> `39` tools; non-deferred or unknown harnesses (`codex`,
//!      `pi`, unset) default to the lean `27`-tool execution surface.

pub mod serve_catalog;
pub mod tools;

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anvil_core::{
    ParsedPrd, PrdParseError, Timestamp, contains_secret_literal, parse_prd, redact_json_value,
    redact_text, sha256_hex,
};
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, Implementation, ServerCapabilities, ServerConfig, Tool};
use rmcp::service::{RequestContext, RoleServer};
use rmcp::transport::IntoTransport;
use rmcp::{ServerHandler, ServiceExt, tool, tool_handler, tool_router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;

use crate::tools::{
    ApplyReviewDecisionParams, AssessPrdParams, BundleIdParams, BundleReasonParams,
    CheckConflictsParams, CheckpointBundleParams, ClaimBundleParams, ClaimTaskParams,
    CreateBundleParams, DescribeSurfaceParams, EditDependenciesParams, FinalizeBundleReviewParams,
    GenerateWorkPacketParams, GetNextTaskParams, GetTaskParams, InitProjectParams, ListTasksParams,
    PlanTasksParams, PrdFileParams, ProjectScopeParams, RecordBundleReviewParams,
    ReleaseTaskParams, RenewClaimParams, ReviewPrdParams, ReviewTasksParams, ScoreTasksParams,
    SubmitBundleProgressParams, SubmitCompletionEvidenceParams, SubmitProgressParams,
    SupersedeBundleParams, TaskReadParams, ToolError, UpdateTaskStatusParams, err_result,
    finish_result,
};

/// Number of always-on execution MCP tools.
pub const EXECUTION_TOOL_COUNT: usize = 27;

/// Number of planning MCP tools gated behind deferred-loading or `--planning`.
pub const PLANNING_TOOL_COUNT: usize = 12;

/// Total number of MCP tools across execution and planning surfaces (`27 + 12 = 39`).
pub const TOTAL_TOOL_COUNT: usize = EXECUTION_TOOL_COUNT + PLANNING_TOOL_COUNT;

/// Environment variable that explicitly enables (`1`/`true`/`yes`/`on`) or disables
/// (`0`/`false`/`no`/`off`) the `12`-tool planning surface.
pub const PLANNING_ENV_VAR: &str = "ANVIL_MCP_PLANNING";

/// Environment variable that explicitly names the active agent harness (`OQ001`).
pub const HARNESS_ENV_VAR: &str = "ANVIL_HARNESS";

/// Maximum byte length permitted for a custom harness identifier.
pub const MAX_HARNESS_NAME_BYTES: usize = 64;
const MAX_PARSED_PRD_CACHE_ENTRIES: usize = 16;

const SNAPSHOT_ENV_KEYS: &[&str] = &[
    PLANNING_ENV_VAR,
    HARNESS_ENV_VAR,
    "ANVIL_ACTOR",
    "ANVIL_GATE_ACTOR",
    "ANVIL_PRD",
    anvil_store::ANVIL_RS_HOME_ENV,
    "ANVIL_RS_STATE_DIR",
    "ANVIL_STATE_LAYOUT",
    "ANVIL_SESSION_ID",
    "ANVIL_SESSION_TAG",
    "ANVIL_WEB_AUTO_ENROLL",
    "CLAUDE_CODE",
    "CLAUDECODE",
    "CLAUDE_CODE_SESSION_ID",
    "ANTIGRAVITY",
    "ANTIGRAVITY_SESSION_ID",
    "AGY",
    "AGY_SESSION_ID",
    "CODEX_CLI",
    "CODEX_SESSION_ID",
    "PI_CODING_AGENT",
    "PI_SESSION_ID",
    "HOME",
    "USERPROFILE",
    "USER",
    "TMPDIR",
    "TEMP",
    "TMP",
];

/// Sorted manifest of the `27` steady-state execution MCP tools.
pub const EXECUTION_TOOL_NAMES: [&str; EXECUTION_TOOL_COUNT] = [
    "check_conflicts",
    "checkpoint_bundle",
    "claim_bundle",
    "claim_task",
    "finalize_bundle_review",
    "generate_bundle_packet",
    "generate_work_packet",
    "get_attempt_view",
    "get_bundle",
    "get_dependency_graph",
    "get_next_task",
    "get_project_status",
    "get_project_summary",
    "get_task",
    "list_bundles",
    "list_tasks",
    "read_evidence_preflight",
    "reconcile_bundle",
    "record_bundle_review",
    "release_task",
    "renew_claim",
    "submit_bundle_progress",
    "submit_completion_evidence",
    "submit_progress",
    "supersede_bundle",
    "update_task_status",
    "withdraw_bundle",
];

/// Sorted manifest of the `12` one-shot planning MCP tools.
pub const PLANNING_TOOL_NAMES: [&str; PLANNING_TOOL_COUNT] = [
    "apply_review_decision",
    "assess_prd",
    "create_bundle",
    "describe_surface",
    "edit_dependencies",
    "find_decisions",
    "init_project",
    "parse_prd",
    "plan_tasks",
    "review_prd",
    "review_tasks",
    "score_tasks",
];

/// Errors returned while serving the MCP transport.
#[derive(Debug, Error)]
pub enum McpServerError {
    /// Failed to initialize or bind the MCP transport service.
    #[error("failed to initialize MCP server transport: {0}")]
    Initialize(String),

    /// Active MCP service terminated with a join error.
    #[error("MCP server task failed: {0}")]
    Join(String),
}

/// Logical tool-surface partition for an MCP tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolSurface {
    /// Always-on execution loop tool (`27` tools).
    Execution,
    /// Planning/bootstrap tool (`12` tools).
    Planning,
}

/// Active MCP tool surface exposed on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolSurfaceMode {
    /// Lean `27`-tool execution surface only.
    ExecutionOnly,
    /// Full `39`-tool surface (execution + planning).
    FullWithPlanning,
}

impl ToolSurfaceMode {
    /// Returns `true` when the `12` planning tools are exposed.
    #[must_use]
    pub const fn planning_enabled(self) -> bool {
        matches!(self, Self::FullWithPlanning)
    }

    /// Expected count of visible tools for this mode (`27` or `39`).
    #[must_use]
    pub const fn expected_tool_count(self) -> usize {
        match self {
            Self::ExecutionOnly => EXECUTION_TOOL_COUNT,
            Self::FullWithPlanning => TOTAL_TOOL_COUNT,
        }
    }
}

/// Recognized coding-agent harness identities for deferred-loading detection (`OQ002`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HarnessKind {
    /// Claude Code (supports native deferred tool loading).
    ClaudeCode,
    /// Google Antigravity / `agy` (supports native deferred tool loading).
    Antigravity,
    /// OpenAI Codex CLI (non-deferred; defaults to lean `27`-tool surface).
    Codex,
    /// Pi coding agent (non-deferred; defaults to lean `27`-tool surface).
    Pi,
    /// Any other harness identity (fail-closed non-deferred default).
    Other(String),
}

impl HarnessKind {
    /// Parse a harness identifier (case-insensitive, trimmed).
    ///
    /// Fails closed (returns `None`) for empty/whitespace-only inputs, strings
    /// exceeding [`MAX_HARNESS_NAME_BYTES`], values containing control characters
    /// or interior whitespace, or strings containing secret literals.
    #[must_use]
    pub fn from_name(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.len() > MAX_HARNESS_NAME_BYTES
            || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
            || contains_secret_literal(trimmed)
        {
            return None;
        }
        let normalized = trimmed.to_ascii_lowercase();
        match normalized.as_str() {
            "claude-code" | "claude_code" | "claude" => Some(Self::ClaudeCode),
            "antigravity" | "agy" => Some(Self::Antigravity),
            "codex" => Some(Self::Codex),
            "pi" | "pi-coding-agent" => Some(Self::Pi),
            _ => Some(Self::Other(normalized)),
        }
    }

    /// Canonical lowercase harness slug.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::Antigravity => "antigravity",
            Self::Codex => "codex",
            Self::Pi => "pi",
            Self::Other(name) => name.as_str(),
        }
    }

    /// Returns `true` when this harness supports native deferred tool loading (`OQ002`).
    #[must_use]
    pub const fn supports_deferred_tool_loading(&self) -> bool {
        matches!(self, Self::ClaudeCode | Self::Antigravity)
    }
}

impl fmt::Display for HarnessKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Reason the active [`ToolSurfaceMode`] was selected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SurfaceActivationReason {
    /// Enabled explicitly via `--planning` CLI flag.
    CliPlanningFlag,
    /// Disabled explicitly via `--no-planning` CLI flag.
    CliExecutionOnlyFlag,
    /// Enabled via truthy `ANVIL_MCP_PLANNING` environment variable.
    PlanningEnvEnabled,
    /// Disabled (or failed closed) via falsy/invalid `ANVIL_MCP_PLANNING` value.
    PlanningEnvDisabled,
    /// Enabled explicitly via `--deferred-loading` capability flag.
    DeferredLoadingFlag,
    /// Enabled automatically because the detected harness supports native deferred loading.
    DeferredLoadingHarness,
    /// Default lean `27`-tool execution surface on non-deferred or unknown harnesses.
    LeanDefault,
}

/// Resolved MCP tool-surface decision produced during server initialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurfaceResolution {
    /// Active surface mode (`ExecutionOnly` = 27 tools, `FullWithPlanning` = 39 tools).
    pub mode: ToolSurfaceMode,
    /// Audit reason explaining why `mode` was chosen.
    pub reason: SurfaceActivationReason,
    /// Detected or explicitly configured harness identity, if any.
    pub detected_harness: Option<HarnessKind>,
    /// Whether deferred tool loading was treated as supported.
    pub deferred_loading_supported: bool,
}

impl SurfaceResolution {
    /// Returns `true` when all `39` tools (including `12` planning tools) are enabled.
    #[must_use]
    pub const fn planning_enabled(&self) -> bool {
        self.mode.planning_enabled()
    }

    /// Expected number of visible tools in the router (`27` or `39`).
    #[must_use]
    pub const fn expected_tool_count(&self) -> usize {
        self.mode.expected_tool_count()
    }
}

/// Configuration for [`AnvilMcpServer`] initialization and surface gating.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct McpServerConfig {
    /// Explicit CLI flag override (`Some(true)` = `--planning`, `Some(false)` = `--no-planning`).
    pub planning_override: Option<bool>,
    /// Explicit harness identifier override (e.g., `--harness claude-code`).
    pub harness_override: Option<String>,
    /// Explicit deferred-loading capability override (`--deferred-loading` / `--no-deferred-loading`).
    pub deferred_loading_override: Option<bool>,
    /// Optional repository/project root override.
    pub project_root: Option<PathBuf>,
    /// Optional default actor override.
    pub actor: Option<String>,
}

#[derive(Clone)]
pub(crate) enum EnvLookup {
    Process,
    Snapshot(BTreeMap<String, String>),
}

impl EnvLookup {
    fn from_fn<F>(env_get: &F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut map = BTreeMap::new();
        for key in SNAPSHOT_ENV_KEYS {
            if let Some(val) = env_get(key) {
                map.insert((*key).to_owned(), val);
            }
        }
        Self::Snapshot(map)
    }

    pub(crate) fn get(&self, key: &str) -> Option<String> {
        match self {
            Self::Process => std::env::var(key).ok(),
            Self::Snapshot(map) => map.get(key).cloned(),
        }
    }
}

impl fmt::Debug for EnvLookup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Process => f.write_str("EnvLookup::Process"),
            Self::Snapshot(map) => f
                .debug_struct("EnvLookup::Snapshot")
                .field("keys", &map.keys().collect::<Vec<_>>())
                .finish(),
        }
    }
}

/// Parse an optional environment value as a truthy/falsy boolean toggle.
///
/// - `None` / empty / whitespace-only -> `None` (unset)
/// - `"1" | "true" | "yes" | "on"` (ASCII case-insensitive) -> `Some(true)`
/// - `"0" | "false" | "no" | "off"` or any other non-empty value -> `Some(false)` (fail-closed)
#[must_use]
pub fn parse_planning_env(raw: Option<&str>) -> Option<bool> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    Some(matches!(lower.as_str(), "1" | "true" | "yes" | "on"))
}

fn env_truthy<F>(env_get: &F, key: &str) -> bool
where
    F: Fn(&str) -> Option<String>,
{
    env_get(key).is_some_and(|v| {
        let lower = v.trim().to_ascii_lowercase();
        matches!(lower.as_str(), "1" | "true" | "yes" | "on")
    })
}

fn env_nonempty<F>(env_get: &F, key: &str) -> bool
where
    F: Fn(&str) -> Option<String>,
{
    env_get(key).is_some_and(|v| !v.trim().is_empty())
}

/// Detect the active harness from an environment lookup function (`OQ001` / `OQ002`).
///
/// Taking a lookup closure avoids mutating process-global environment variables
/// in tests (preserving `unsafe_code = "forbid"` under Rust 2024).
#[must_use]
pub fn detect_harness_from_env<F>(env_get: &F) -> Option<HarnessKind>
where
    F: Fn(&str) -> Option<String>,
{
    if let Some(explicit) = env_get(HARNESS_ENV_VAR) {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            return HarnessKind::from_name(trimmed);
        }
    }

    if env_truthy(env_get, "CLAUDE_CODE")
        || env_truthy(env_get, "CLAUDECODE")
        || env_nonempty(env_get, "CLAUDE_CODE_SESSION_ID")
    {
        return Some(HarnessKind::ClaudeCode);
    }

    if env_nonempty(env_get, "ANTIGRAVITY_SESSION_ID")
        || env_nonempty(env_get, "AGY_SESSION_ID")
        || env_truthy(env_get, "ANTIGRAVITY")
        || env_truthy(env_get, "AGY")
    {
        return Some(HarnessKind::Antigravity);
    }

    if env_nonempty(env_get, "CODEX_SESSION_ID") || env_truthy(env_get, "CODEX_CLI") {
        return Some(HarnessKind::Codex);
    }

    if env_nonempty(env_get, "PI_SESSION_ID") || env_truthy(env_get, "PI_CODING_AGENT") {
        return Some(HarnessKind::Pi);
    }

    None
}

/// Resolve the active [`SurfaceResolution`] from explicit [`McpServerConfig`]
/// overrides and an environment lookup function (`OQ002`).
#[must_use]
pub fn resolve_surface_with_env<F>(config: &McpServerConfig, env_get: F) -> SurfaceResolution
where
    F: Fn(&str) -> Option<String>,
{
    let detected_harness = match config
        .harness_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(explicit) => HarnessKind::from_name(explicit),
        None => detect_harness_from_env(&env_get),
    };

    let harness_deferred = detected_harness
        .as_ref()
        .is_some_and(HarnessKind::supports_deferred_tool_loading);
    let deferred_loading_supported = config.deferred_loading_override.unwrap_or(harness_deferred);

    if let Some(planning) = config.planning_override {
        return SurfaceResolution {
            mode: if planning {
                ToolSurfaceMode::FullWithPlanning
            } else {
                ToolSurfaceMode::ExecutionOnly
            },
            reason: if planning {
                SurfaceActivationReason::CliPlanningFlag
            } else {
                SurfaceActivationReason::CliExecutionOnlyFlag
            },
            detected_harness,
            deferred_loading_supported,
        };
    }

    let env_raw = env_get(PLANNING_ENV_VAR);
    if let Some(env_planning) = parse_planning_env(env_raw.as_deref()) {
        return SurfaceResolution {
            mode: if env_planning {
                ToolSurfaceMode::FullWithPlanning
            } else {
                ToolSurfaceMode::ExecutionOnly
            },
            reason: if env_planning {
                SurfaceActivationReason::PlanningEnvEnabled
            } else {
                SurfaceActivationReason::PlanningEnvDisabled
            },
            detected_harness,
            deferred_loading_supported,
        };
    }

    if let Some(explicit_deferred) = config.deferred_loading_override {
        return SurfaceResolution {
            mode: if explicit_deferred {
                ToolSurfaceMode::FullWithPlanning
            } else {
                ToolSurfaceMode::ExecutionOnly
            },
            reason: if explicit_deferred {
                SurfaceActivationReason::DeferredLoadingFlag
            } else {
                SurfaceActivationReason::LeanDefault
            },
            detected_harness,
            deferred_loading_supported,
        };
    }

    if harness_deferred {
        return SurfaceResolution {
            mode: ToolSurfaceMode::FullWithPlanning,
            reason: SurfaceActivationReason::DeferredLoadingHarness,
            detected_harness,
            deferred_loading_supported: true,
        };
    }

    SurfaceResolution {
        mode: ToolSurfaceMode::ExecutionOnly,
        reason: SurfaceActivationReason::LeanDefault,
        detected_harness,
        deferred_loading_supported: false,
    }
}

/// Resolve the active [`SurfaceResolution`] using the current process environment.
#[must_use]
pub fn resolve_surface(config: &McpServerConfig) -> SurfaceResolution {
    resolve_surface_with_env(config, |key| std::env::var(key).ok())
}

/// Classify a known Anvil MCP tool name into [`ToolSurface::Execution`] or
/// [`ToolSurface::Planning`].
#[must_use]
pub fn classify_tool(name: &str) -> Option<ToolSurface> {
    if EXECUTION_TOOL_NAMES.binary_search(&name).is_ok() {
        Some(ToolSurface::Execution)
    } else if PLANNING_TOOL_NAMES.binary_search(&name).is_ok() {
        Some(ToolSurface::Planning)
    } else {
        None
    }
}

/// Built-in Anvil State-RS MCP server backed by `rmcp 3.12` [`ToolRouter`].
#[derive(Debug, Clone)]
pub struct AnvilMcpServer {
    tool_router: ToolRouter<Self>,
    config: McpServerConfig,
    resolution: SurfaceResolution,
    env: EnvLookup,
    prd_parse_cache: Arc<Mutex<BTreeMap<String, ParsedPrd>>>,
}

impl AnvilMcpServer {
    /// Construct a new MCP server using the current process environment to
    /// resolve deferred-loading vs. lean `27`-tool `ToolRouter` gating.
    #[must_use]
    pub fn new(config: McpServerConfig) -> Self {
        let resolution = resolve_surface(&config);
        let tool_router = Self::build_tool_router(resolution.mode);
        Self {
            tool_router,
            config,
            resolution,
            env: EnvLookup::Process,
            prd_parse_cache: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    /// Construct a new MCP server with an injected environment lookup closure
    /// for deterministic, race-free testing.
    #[must_use]
    pub fn new_with_env<F>(config: McpServerConfig, env_get: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let env = EnvLookup::from_fn(&env_get);
        let resolution = resolve_surface_with_env(&config, &env_get);
        let tool_router = Self::build_tool_router(resolution.mode);
        Self {
            tool_router,
            config,
            resolution,
            env,
            prd_parse_cache: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    /// Build the dynamic [`ToolRouter`] for a resolved [`ToolSurfaceMode`].
    ///
    /// - [`ToolSurfaceMode::ExecutionOnly`] registers the `27` execution tools.
    /// - [`ToolSurfaceMode::FullWithPlanning`] merges the `12` planning tools
    ///   onto the execution router (`39` tools total).
    #[must_use]
    pub fn build_tool_router(mode: ToolSurfaceMode) -> ToolRouter<Self> {
        let mut router = Self::execution_tool_router();
        if mode.planning_enabled() {
            router.merge(Self::planning_tool_router());
        }
        router
    }

    /// Return the server configuration.
    #[must_use]
    pub fn config(&self) -> &McpServerConfig {
        &self.config
    }

    /// Return the resolved tool-surface gating decision.
    #[must_use]
    pub fn surface_resolution(&self) -> &SurfaceResolution {
        &self.resolution
    }

    pub(crate) fn env_lookup(&self) -> &EnvLookup {
        &self.env
    }

    /// Parse Markdown PRD bytes through a bounded SHA-256 content-addressed cache.
    ///
    /// Callers MUST always read fresh bytes via `O_NOFOLLOW` symlink-safe I/O before
    /// calling this pure parser helper; parse failures are never cached.
    pub(crate) fn cached_parse_prd(&self, raw: &str) -> Result<ParsedPrd, PrdParseError> {
        let digest = sha256_hex(raw.as_bytes());
        if let Ok(guard) = self.prd_parse_cache.lock()
            && let Some(hit) = guard.get(&digest)
        {
            return Ok(hit.clone());
        }
        let parsed = parse_prd(raw)?;
        if let Ok(mut guard) = self.prd_parse_cache.lock() {
            if guard.len() >= MAX_PARSED_PRD_CACHE_ENTRIES
                && let Some(oldest) = guard.keys().next().cloned()
            {
                guard.remove(&oldest);
            }
            guard.insert(digest, parsed.clone());
        }
        Ok(parsed)
    }

    /// Return a reference to the underlying `rmcp` [`ToolRouter`].
    #[must_use]
    pub fn tool_router(&self) -> &ToolRouter<Self> {
        &self.tool_router
    }

    /// Return the sorted list of MCP [`Tool`] descriptors currently exposed on the wire.
    #[must_use]
    pub fn visible_tools(&self) -> Vec<Tool> {
        self.tool_router.list_all()
    }

    /// Return the sorted list of MCP tool names currently exposed on the wire.
    #[must_use]
    pub fn visible_tool_names(&self) -> Vec<String> {
        self.tool_router
            .list_all()
            .into_iter()
            .map(|t| t.name.into_owned())
            .collect()
    }

    /// Returns `true` if `name` is registered and enabled on the active router.
    #[must_use]
    pub fn has_tool(&self, name: &str) -> bool {
        self.tool_router.has_route(name)
    }

    /// Serve this MCP server over standard input/output (`rmcp::transport::stdio()`).
    pub async fn serve_stdio(self) -> Result<(), McpServerError> {
        self.serve_transport(rmcp::transport::stdio()).await
    }

    /// Serve this MCP server over any `rmcp` server transport (stdio, duplex pipes, etc.).
    pub async fn serve_transport<T, E, A>(self, transport: T) -> Result<(), McpServerError>
    where
        T: IntoTransport<RoleServer, E, A>,
        E: std::error::Error + Send + Sync + 'static,
    {
        let running = self
            .serve(transport)
            .await
            .map_err(|err| McpServerError::Initialize(redact_text(&err.to_string())))?;
        running
            .waiting()
            .await
            .map_err(|err| McpServerError::Join(redact_text(&err.to_string())))?;
        Ok(())
    }

    async fn run_blocking<F>(&self, command: &'static str, f: F) -> CallToolResult
    where
        F: FnOnce(Self, Timestamp) -> Result<Value, ToolError> + Send + 'static,
    {
        finish_result(command, self.run_handler(f).await)
    }

    async fn run_handler<F, T>(&self, f: F) -> Result<T, ToolError>
    where
        F: FnOnce(Self, Timestamp) -> Result<T, ToolError> + Send + 'static,
        T: Send + 'static,
    {
        let server = self.clone();
        let now = Timestamp::now();
        tokio::task::spawn_blocking(move || f(server, now))
            .await
            .map_err(|join_err| {
                ToolError::InvalidInput(format!(
                    "MCP blocking worker failed: {}",
                    redact_text(&join_err.to_string())
                ))
            })?
    }

    fn describe_surface_payload(&self) -> Value {
        redact_json_value(&json!({
            "ok": true,
            "command": "describe_surface",
            "data": {
                "server": "anvil-mcp",
                "version": env!("CARGO_PKG_VERSION"),
                "mode": self.resolution.mode,
                "reason": self.resolution.reason,
                "detected_harness": self.resolution.detected_harness.as_ref().map(HarnessKind::as_str),
                "deferred_loading_supported": self.resolution.deferred_loading_supported,
                "planning_enabled": self.resolution.planning_enabled(),
                "execution_tool_count": EXECUTION_TOOL_COUNT,
                "planning_tool_count": PLANNING_TOOL_COUNT,
                "total_tool_count": TOTAL_TOOL_COUNT,
                "visible_tool_count": self.visible_tools().len(),
                "execution_tools": EXECUTION_TOOL_NAMES,
                "planning_tools": PLANNING_TOOL_NAMES,
            }
        }))
    }
}

#[tool_router(router = execution_tool_router)]
impl AnvilMcpServer {
    #[tool(
        name = "get_project_status",
        description = "Read high-level Anvil project status, task counts, and active claims.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn get_project_status(
        &self,
        Parameters(params): Parameters<ProjectScopeParams>,
    ) -> CallToolResult {
        self.run_blocking("get_project_status", move |server, _| {
            tools::handle_get_project_status(&server, params)
        })
        .await
    }

    #[tool(
        name = "get_project_summary",
        description = "Read a per-PRD project status rollup and readiness summary.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn get_project_summary(
        &self,
        Parameters(params): Parameters<ProjectScopeParams>,
    ) -> CallToolResult {
        self.run_blocking("get_project_summary", move |server, _| {
            tools::handle_get_project_summary(&server, params)
        })
        .await
    }

    #[tool(
        name = "list_tasks",
        description = "List tasks filtered by status, PRD partition, open flag, or compact limit.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn list_tasks(&self, Parameters(params): Parameters<ListTasksParams>) -> CallToolResult {
        self.run_blocking("list_tasks", move |server, _| {
            tools::handle_list_tasks(&server, params)
        })
        .await
    }

    #[tool(
        name = "get_task",
        description = "Inspect full details, scores, dependencies, and active claim for one task.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn get_task(&self, Parameters(params): Parameters<GetTaskParams>) -> CallToolResult {
        self.run_blocking("get_task", move |server, _| {
            tools::handle_get_task(&server, params)
        })
        .await
    }

    #[tool(
        name = "get_next_task",
        description = "Select the next ready task respecting dependencies, risk ceiling, and conflict groups.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn get_next_task(
        &self,
        Parameters(params): Parameters<GetNextTaskParams>,
    ) -> CallToolResult {
        self.run_blocking("get_next_task", move |server, now| {
            tools::handle_get_next_task(&server, params, now)
        })
        .await
    }

    #[tool(
        name = "claim_task",
        description = "Acquire an exclusive lease for a ready task while capturing harness/session/worktree metadata.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn claim_task(&self, Parameters(params): Parameters<ClaimTaskParams>) -> CallToolResult {
        self.run_blocking("claim_task", move |server, now| {
            tools::handle_claim_task(&server, params, now)
        })
        .await
    }

    #[tool(
        name = "release_task",
        description = "Release an active task claim lease and free its conflict locks.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn release_task(
        &self,
        Parameters(params): Parameters<ReleaseTaskParams>,
    ) -> CallToolResult {
        self.run_blocking("release_task", move |server, now| {
            tools::handle_release_task(&server, params, now)
        })
        .await
    }

    #[tool(
        name = "renew_claim",
        description = "Renew an active task claim lease when file progress or attestation is present.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn renew_claim(
        &self,
        Parameters(params): Parameters<RenewClaimParams>,
    ) -> CallToolResult {
        self.run_blocking("renew_claim", move |server, now| {
            tools::handle_renew_claim(&server, params, now)
        })
        .await
    }

    #[tool(
        name = "generate_work_packet",
        description = "Render the self-contained work packet for a claimed or ready task.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn generate_work_packet(
        &self,
        Parameters(params): Parameters<GenerateWorkPacketParams>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        self.run_handler(move |server, _| {
            tools::handle_generate_work_packet(&server, params, context.id)
        })
        .await
        .unwrap_or_else(|error| err_result("generate_work_packet", error))
    }

    #[tool(
        name = "get_attempt_view",
        description = "Read lossless claim and evidence attempt history for a task.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn get_attempt_view(
        &self,
        Parameters(params): Parameters<TaskReadParams>,
    ) -> CallToolResult {
        self.run_blocking("get_attempt_view", move |server, now| {
            tools::handle_get_attempt_view(&server, params, now)
        })
        .await
    }

    #[tool(
        name = "read_evidence_preflight",
        description = "Run read-only advisory evidence-gate preflight checks for a task.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn read_evidence_preflight(
        &self,
        Parameters(params): Parameters<TaskReadParams>,
    ) -> CallToolResult {
        self.run_blocking("read_evidence_preflight", move |server, now| {
            tools::handle_read_evidence_preflight(&server, params, now)
        })
        .await
    }

    #[tool(
        name = "submit_progress",
        description = "Record a structured progress checkpoint or generation-bound attestation against an active claim.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn submit_progress(
        &self,
        Parameters(params): Parameters<SubmitProgressParams>,
    ) -> CallToolResult {
        self.run_blocking("submit_progress", move |server, now| {
            tools::handle_submit_progress(&server, params, now)
        })
        .await
    }

    #[tool(
        name = "submit_completion_evidence",
        description = "Execute verification commands, persist lossless attempts, and submit completion evidence with structured advisory gate diagnostics.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn submit_completion_evidence(
        &self,
        Parameters(params): Parameters<SubmitCompletionEvidenceParams>,
    ) -> CallToolResult {
        self.run_blocking("submit_completion_evidence", move |server, now| {
            tools::handle_submit_completion_evidence(&server, params, now)
        })
        .await
    }

    #[tool(
        name = "update_task_status",
        description = "Transition a task's status through validated state-machine rules.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn update_task_status(
        &self,
        Parameters(params): Parameters<UpdateTaskStatusParams>,
    ) -> CallToolResult {
        self.run_blocking("update_task_status", move |server, now| {
            tools::handle_update_task_status(&server, params, now)
        })
        .await
    }

    #[tool(
        name = "check_conflicts",
        description = "Inspect active file locks, conflict groups, and sibling claim overlap.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn check_conflicts(
        &self,
        Parameters(params): Parameters<CheckConflictsParams>,
    ) -> CallToolResult {
        self.run_blocking("check_conflicts", move |server, now| {
            tools::handle_check_conflicts(&server, params, now)
        })
        .await
    }

    #[tool(
        name = "get_dependency_graph",
        description = "Inspect the task dependency DAG and blocked/ready frontier.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn get_dependency_graph(
        &self,
        Parameters(params): Parameters<ProjectScopeParams>,
    ) -> CallToolResult {
        self.run_blocking("get_dependency_graph", move |server, _| {
            tools::handle_get_dependency_graph(&server, params)
        })
        .await
    }

    #[tool(
        name = "list_bundles",
        description = "List execution bundles and their current coordination states.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn list_bundles(
        &self,
        Parameters(params): Parameters<ProjectScopeParams>,
    ) -> CallToolResult {
        self.run_blocking("list_bundles", move |server, _| {
            tools::handle_list_bundles(&server, params)
        })
        .await
    }

    #[tool(
        name = "get_bundle",
        description = "Inspect a single execution bundle, its member tasks, and stage plan.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn get_bundle(&self, Parameters(params): Parameters<BundleIdParams>) -> CallToolResult {
        self.run_blocking("get_bundle", move |server, _| {
            tools::handle_get_bundle(&server, params)
        })
        .await
    }

    #[tool(
        name = "claim_bundle",
        description = "Acquire an exclusive coordinator lease on a planned execution bundle.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn claim_bundle(
        &self,
        Parameters(_params): Parameters<ClaimBundleParams>,
    ) -> CallToolResult {
        finish_result(
            "claim_bundle",
            tools::handle_bundle_mutation_unwired("claim_bundle"),
        )
    }

    #[tool(
        name = "generate_bundle_packet",
        description = "Render the coordinator work packet for an execution bundle.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn generate_bundle_packet(
        &self,
        Parameters(params): Parameters<BundleIdParams>,
    ) -> CallToolResult {
        self.run_blocking("generate_bundle_packet", move |server, _| {
            tools::handle_generate_bundle_packet(&server, params)
        })
        .await
    }

    #[tool(
        name = "submit_bundle_progress",
        description = "Record coordinator progress or stage completion for an active bundle.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn submit_bundle_progress(
        &self,
        Parameters(_params): Parameters<SubmitBundleProgressParams>,
    ) -> CallToolResult {
        finish_result(
            "submit_bundle_progress",
            tools::handle_bundle_mutation_unwired("submit_bundle_progress"),
        )
    }

    #[tool(
        name = "record_bundle_review",
        description = "Record an independent multi-angle adversarial review receipt for a bundle.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn record_bundle_review(
        &self,
        Parameters(_params): Parameters<RecordBundleReviewParams>,
    ) -> CallToolResult {
        finish_result(
            "record_bundle_review",
            tools::handle_bundle_mutation_unwired("record_bundle_review"),
        )
    }

    #[tool(
        name = "finalize_bundle_review",
        description = "Finalize an execution bundle's review gate once required angles pass.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn finalize_bundle_review(
        &self,
        Parameters(_params): Parameters<FinalizeBundleReviewParams>,
    ) -> CallToolResult {
        finish_result(
            "finalize_bundle_review",
            tools::handle_bundle_mutation_unwired("finalize_bundle_review"),
        )
    }

    #[tool(
        name = "checkpoint_bundle",
        description = "Record a commit SHA and PR checkpoint against an execution bundle.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn checkpoint_bundle(
        &self,
        Parameters(_params): Parameters<CheckpointBundleParams>,
    ) -> CallToolResult {
        finish_result(
            "checkpoint_bundle",
            tools::handle_bundle_mutation_unwired("checkpoint_bundle"),
        )
    }

    #[tool(
        name = "reconcile_bundle",
        description = "Reconcile bundle delivery state after partial completion or interruption.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn reconcile_bundle(
        &self,
        Parameters(_params): Parameters<BundleReasonParams>,
    ) -> CallToolResult {
        finish_result(
            "reconcile_bundle",
            tools::handle_bundle_mutation_unwired("reconcile_bundle"),
        )
    }

    #[tool(
        name = "supersede_bundle",
        description = "Supersede a stale or released bundle with a replacement bundle ID.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn supersede_bundle(
        &self,
        Parameters(_params): Parameters<SupersedeBundleParams>,
    ) -> CallToolResult {
        finish_result(
            "supersede_bundle",
            tools::handle_bundle_mutation_unwired("supersede_bundle"),
        )
    }

    #[tool(
        name = "withdraw_bundle",
        description = "Withdraw a pristine planned bundle with an explicit audit reason.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn withdraw_bundle(
        &self,
        Parameters(_params): Parameters<BundleReasonParams>,
    ) -> CallToolResult {
        finish_result(
            "withdraw_bundle",
            tools::handle_bundle_mutation_unwired("withdraw_bundle"),
        )
    }
}

#[tool_router(router = planning_tool_router)]
impl AnvilMcpServer {
    #[tool(
        name = "init_project",
        description = "Initialize Anvil State project storage and resolve canonical managed PRD path.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn init_project(
        &self,
        Parameters(params): Parameters<InitProjectParams>,
    ) -> CallToolResult {
        self.run_blocking("init_project", move |server, now| {
            tools::handle_init_project(&server, params, now)
        })
        .await
    }

    #[tool(
        name = "parse_prd",
        description = "Parse a Markdown PRD document offline and atomically sync it into managed state.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn parse_prd(&self, Parameters(params): Parameters<PrdFileParams>) -> CallToolResult {
        self.run_blocking("parse_prd", move |server, now| {
            tools::handle_parse_prd(&server, params, now)
        })
        .await
    }

    #[tool(
        name = "assess_prd",
        description = "Assess PRD readiness offline (lean, standard or rich). Return advisory findings, the source digest and displayable rich context.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn assess_prd(&self, Parameters(params): Parameters<AssessPrdParams>) -> CallToolResult {
        self.run_blocking("assess_prd", move |server, _| {
            tools::handle_assess_prd(&server, params)
        })
        .await
    }

    #[tool(
        name = "review_prd",
        description = "Advance a PRD through draft -> reviewed -> approved with explicit authority.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn review_prd(&self, Parameters(params): Parameters<ReviewPrdParams>) -> CallToolResult {
        self.run_blocking("review_prd", move |server, now| {
            tools::handle_review_prd(&server, params, now)
        })
        .await
    }

    #[tool(
        name = "plan_tasks",
        description = "Generate or update structured tasks and conflict files from a parsed PRD.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn plan_tasks(&self, Parameters(params): Parameters<PlanTasksParams>) -> CallToolResult {
        self.run_blocking("plan_tasks", move |server, now| {
            tools::handle_plan_tasks(&server, params, now)
        })
        .await
    }

    #[tool(
        name = "score_tasks",
        description = "Compute deterministic six-dimension risk and complexity scores for tasks.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn score_tasks(
        &self,
        Parameters(params): Parameters<ScoreTasksParams>,
    ) -> CallToolResult {
        self.run_blocking("score_tasks", move |server, _| {
            tools::handle_score_tasks(&server, params)
        })
        .await
    }

    #[tool(
        name = "review_tasks",
        description = "Review drafted tasks and promote qualified tasks to ready status.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn review_tasks(
        &self,
        Parameters(params): Parameters<ReviewTasksParams>,
    ) -> CallToolResult {
        self.run_blocking("review_tasks", move |server, now| {
            tools::handle_review_tasks(&server, params, now)
        })
        .await
    }

    #[tool(
        name = "apply_review_decision",
        description = "Apply an acceptance or rejection verdict with strict evidence-gate enforcement.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn apply_review_decision(
        &self,
        Parameters(params): Parameters<ApplyReviewDecisionParams>,
    ) -> CallToolResult {
        self.run_blocking("apply_review_decision", move |server, now| {
            tools::handle_apply_review_decision(&server, params, now)
        })
        .await
    }

    #[tool(
        name = "edit_dependencies",
        description = "Validate and apply acyclic task dependency edge edits against the live graph.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn edit_dependencies(
        &self,
        Parameters(params): Parameters<EditDependenciesParams>,
    ) -> CallToolResult {
        self.run_blocking("edit_dependencies", move |server, _| {
            tools::handle_edit_dependencies(&server, params)
        })
        .await
    }

    #[tool(
        name = "find_decisions",
        description = "Extract unresolved open questions, decision markers, and assumptions from a PRD.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn find_decisions(
        &self,
        Parameters(params): Parameters<PrdFileParams>,
    ) -> CallToolResult {
        self.run_blocking("find_decisions", move |server, _| {
            tools::handle_find_decisions(&server, params)
        })
        .await
    }

    #[tool(
        name = "describe_surface",
        description = "Describe the active Anvil MCP tool surface, gating mode, and tool manifests.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn describe_surface(
        &self,
        Parameters(_params): Parameters<DescribeSurfaceParams>,
    ) -> CallToolResult {
        CallToolResult::structured(self.describe_surface_payload())
    }

    #[tool(
        name = "create_bundle",
        description = "Create a planned execution bundle grouping coordinated tasks and stages.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn create_bundle(
        &self,
        Parameters(_params): Parameters<CreateBundleParams>,
    ) -> CallToolResult {
        finish_result(
            "create_bundle",
            tools::handle_bundle_mutation_unwired("create_bundle"),
        )
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for AnvilMcpServer {
    fn get_info(&self) -> ServerConfig {
        let instructions = match self.resolution.mode {
            ToolSurfaceMode::ExecutionOnly => {
                "Anvil State-RS MCP server running in lean execution mode (27 tools). Pass --planning or set ANVIL_MCP_PLANNING=1 to expose all 39 tools."
            }
            ToolSurfaceMode::FullWithPlanning => {
                "Anvil State-RS MCP server running with full execution + planning surface (39 tools)."
            }
        };
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("anvil-mcp", env!("CARGO_PKG_VERSION")))
            .with_instructions(instructions.to_string())
    }
}
