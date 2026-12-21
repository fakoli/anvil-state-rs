//! Built-in stdio MCP server. All clients use one tool router.

pub mod hub_tools;
pub mod serve_catalog;
pub mod tools;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anvil_core::{ParsedPrd, Timestamp, contains_secret_literal, redact_text};
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, Implementation, ServerCapabilities, ServerConfig, Tool};
use rmcp::service::{RequestContext, RoleServer};
use rmcp::transport::IntoTransport;
use rmcp::{ServerHandler, ServiceExt, tool, tool_handler, tool_router};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::tools::{
    AddTaskParams, ApplyReviewDecisionParams, AskTaskParams, ClaimTaskParams,
    GenerateWorkPacketParams, GetTaskParams, ListTasksParams, PrdFileParams, ProjectScopeParams,
    ReleaseTaskParams, SubmitCompletionEvidenceParams, ToolError, err_result, finish_result,
};

/// Number of tools advertised to every client.
pub const TOTAL_TOOL_COUNT: usize = 12;

/// Environment variable that explicitly names the active agent harness (`OQ001`).
pub const HARNESS_ENV_VAR: &str = "ANVIL_HARNESS";

/// Maximum byte length permitted for a custom harness identifier.
pub const MAX_HARNESS_NAME_BYTES: usize = 64;

const SNAPSHOT_ENV_KEYS: &[&str] = &[
    HARNESS_ENV_VAR,
    "ANVIL_ACTOR",
    "ANVIL_GATE_ACTOR",
    "ANVIL_PRD",
    anvil_store::ANVIL_RS_HOME_ENV,
    "ANVIL_RS_STATE_DIR",
    anvil_remote::HUB_SERVER_ENV,
    anvil_remote::HUB_API_KEY_ENV,
    anvil_remote::HUB_API_KEY_FILE_ENV,
    "ANVIL_RS_HOST_ID",
    "ANVIL_GLOBAL_CONFIG",
    "XDG_CONFIG_HOME",
    "HOSTNAME",
    "COMPUTERNAME",
    anvil_actions::submit::SUBMIT_WAIT_SECS_ENV,
    "ANVIL_STATE_LAYOUT",
    "ANVIL_SESSION_ID",
    "ANVIL_SESSION_TAG",
    "ANVIL_WEB_AUTO_ENROLL",
    "ANVIL_MCP_READ_ONLY",
    anvil_actions::CLOSING_GUARD_ENV_VAR,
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

/// Coding-agent identities recorded with claims.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HarnessKind {
    /// Claude Code.
    ClaudeCode,
    /// Google Antigravity / `agy`.
    Antigravity,
    /// OpenAI Codex CLI.
    Codex,
    /// Pi coding agent.
    Pi,
    /// Any other harness identity.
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
}

impl fmt::Display for HarnessKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Defaults for MCP requests.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct McpServerConfig {
    /// Explicit harness identifier override (e.g., `--harness claude-code`).
    pub harness_override: Option<String>,
    /// Optional repository/project root override.
    pub project_root: Option<PathBuf>,
    /// Optional default actor override.
    pub actor: Option<String>,
    /// When true, mutating operations such as `parse_prd` are refused (`T009`).
    pub read_only: bool,
    /// Optional Central Hub server origin override (`--server` / `ANVIL_RS_SERVER`).
    pub server: Option<String>,
    /// Optional Central Hub API key file path override (`--api-key-file` / `ANVIL_RS_API_KEY_FILE`).
    pub api_key_file: Option<PathBuf>,
    /// Optional operator host identifier override (`--host-id` / `ANVIL_RS_HOST_ID`).
    pub host_id: Option<String>,
}

/// Capture only workspace and identity inputs. Preserve native path bytes
/// and keep environment values out of debug output.
#[derive(Clone)]
pub(crate) struct EnvLookup(Arc<BTreeMap<&'static str, OsString>>);

impl EnvLookup {
    pub(crate) fn get_os(&self, key: &str) -> Option<OsString> {
        self.0.get(key).cloned()
    }

    pub(crate) fn get(&self, key: &str) -> Option<String> {
        self.get_os(key)?.into_string().ok()
    }
}

impl fmt::Debug for EnvLookup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.0.keys()).finish()
    }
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

/// Detect the active harness from an environment lookup function.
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

/// Built-in Anvil State-RS MCP server backed by `rmcp 3.12` [`ToolRouter`].
#[derive(Debug, Clone)]
pub struct AnvilMcpServer {
    tool_router: ToolRouter<Self>,
    config: McpServerConfig,
    env: EnvLookup,
    approved_prd_cache: Arc<Mutex<BTreeMap<String, ParsedPrd>>>,
}

const MAX_APPROVED_PRD_CACHE_ENTRIES: usize = 16;

impl AnvilMcpServer {
    /// Construct a server using the current process environment.
    #[must_use]
    pub fn new(config: McpServerConfig) -> Self {
        Self::new_with_os_env(config, |key| std::env::var_os(key))
    }

    /// Construct a server with an isolated UTF-8 environment.
    #[must_use]
    pub fn new_with_env(config: McpServerConfig, env_get: impl Fn(&str) -> Option<String>) -> Self {
        Self::new_with_os_env(config, |key| env_get(key).map(OsString::from))
    }

    /// Capture process paths without converting non-UTF-8 values to lossy strings.
    #[must_use]
    pub fn new_with_os_env(
        config: McpServerConfig,
        env_get: impl Fn(&str) -> Option<OsString>,
    ) -> Self {
        let snapshot = SNAPSHOT_ENV_KEYS
            .iter()
            .filter_map(|&key| env_get(key).map(|value| (key, value)))
            .collect();
        Self {
            tool_router: Self::build_tool_router(),
            config,
            env: EnvLookup(Arc::new(snapshot)),
            approved_prd_cache: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    /// Return the server configuration.
    #[must_use]
    pub fn config(&self) -> &McpServerConfig {
        &self.config
    }

    /// True when this MCP client is restricted to read-only operations.
    #[must_use]
    pub fn is_read_only(&self) -> bool {
        self.config.read_only
            || env_truthy(&|key| self.env.get(key), "ANVIL_MCP_READ_ONLY")
            || anvil_actions::is_closing_process_env_os(|key| self.env.get_os(key))
    }

    pub(crate) fn env_lookup(&self) -> &EnvLookup {
        &self.env
    }

    pub(crate) fn cached_approved_prd(&self, digest: &str) -> Option<ParsedPrd> {
        let guard = self
            .approved_prd_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.get(digest).cloned()
    }

    pub(crate) fn store_cached_approved_prd(&self, digest: String, parsed: ParsedPrd) {
        let mut guard = self
            .approved_prd_cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.len() >= MAX_APPROVED_PRD_CACHE_ENTRIES && !guard.contains_key(&digest) {
            guard.clear();
        }
        guard.insert(digest, parsed);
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

    async fn run_mutating<F>(&self, tool_name: &'static str, f: F) -> CallToolResult
    where
        F: FnOnce(Self, Timestamp) -> Result<Value, ToolError> + Send + 'static,
    {
        if self.is_read_only() {
            return err_result(
                tool_name,
                ToolError::ReadOnlyClient(format!(
                    "{tool_name} is disabled for read-only MCP clients."
                )),
            );
        }
        self.run_blocking(tool_name, f).await
    }
}

#[tool_router(router = build_tool_router)]
impl AnvilMcpServer {
    #[tool(
        name = "status",
        description = "Read high-level Anvil project status, task counts, and active claims.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn status(&self, Parameters(params): Parameters<ProjectScopeParams>) -> CallToolResult {
        match hub_tools::resolve_mcp_hub_context(self, params.cwd.as_deref()) {
            Ok(Some(hub)) => finish_result("status", hub_tools::hub_status(&hub).await),
            Ok(None) => {
                self.run_blocking("status", move |server, _| {
                    tools::handle_get_project_status(&server, params)
                })
                .await
            }
            Err(err) => err_result("status", err),
        }
    }

    #[tool(
        name = "list_tasks",
        description = "List tasks filtered by status, PRD partition, open flag, or compact limit.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn list_tasks(&self, Parameters(params): Parameters<ListTasksParams>) -> CallToolResult {
        match hub_tools::resolve_mcp_hub_context(self, params.cwd.as_deref()) {
            Ok(Some(hub)) => finish_result(
                "list_tasks",
                hub_tools::hub_list_tasks(self, &hub, params).await,
            ),
            Ok(None) => {
                self.run_blocking("list_tasks", move |server, _| {
                    tools::handle_list_tasks(&server, params)
                })
                .await
            }
            Err(err) => err_result("list_tasks", err),
        }
    }

    #[tool(
        name = "get_task",
        description = "Inspect checks, dependencies, active claim, or optional scoped delivery timeline for one task.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn get_task(&self, Parameters(params): Parameters<GetTaskParams>) -> CallToolResult {
        match hub_tools::resolve_mcp_hub_context(self, params.cwd.as_deref()) {
            Ok(Some(hub)) => finish_result(
                "get_task",
                hub_tools::hub_get_task(self, &hub, params).await,
            ),
            Ok(None) => {
                self.run_blocking("get_task", move |server, _| {
                    tools::handle_get_task(&server, params)
                })
                .await
            }
            Err(err) => err_result("get_task", err),
        }
    }

    #[tool(
        name = "add_task",
        description = "Add an unplanned small task with a check that can fail. Optionally claim it. A refused claim leaves the task ready.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = true
        )
    )]
    async fn add_task(&self, Parameters(params): Parameters<AddTaskParams>) -> CallToolResult {
        if self.is_read_only() {
            return err_result(
                "add_task",
                ToolError::ReadOnlyClient(
                    "add_task is disabled for read-only MCP clients.".to_owned(),
                ),
            );
        }
        match hub_tools::resolve_mcp_hub_context(self, params.cwd.as_deref()) {
            Ok(Some(hub)) => finish_result(
                "add_task",
                hub_tools::hub_add_task(self, &hub, params).await,
            ),
            Ok(None) => {
                self.run_mutating("add_task", move |server, now| {
                    tools::handle_add_task(&server, params, now)
                })
                .await
            }
            Err(err) => err_result("add_task", err),
        }
    }

    #[tool(
        name = "claim",
        description = "Claim a ready task and record the harness, session and worktree.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = true
        )
    )]
    async fn claim(&self, Parameters(params): Parameters<ClaimTaskParams>) -> CallToolResult {
        if self.is_read_only() {
            return err_result(
                "claim",
                ToolError::ReadOnlyClient(
                    "claim is disabled for read-only MCP clients.".to_owned(),
                ),
            );
        }
        match hub_tools::resolve_mcp_hub_context(self, params.cwd.as_deref()) {
            Ok(Some(hub)) => finish_result("claim", hub_tools::hub_claim(self, &hub, params).await),
            Ok(None) => {
                self.run_mutating("claim", move |server, now| {
                    tools::handle_claim_task(&server, params, now)
                })
                .await
            }
            Err(err) => err_result("claim", err),
        }
    }

    #[tool(
        name = "get_packet",
        description = "Return a work packet. Use the renew parameter to extend the named claim.",
        annotations(read_only_hint = false, open_world_hint = false)
    )]
    async fn get_packet(
        &self,
        Parameters(params): Parameters<GenerateWorkPacketParams>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        if self.is_read_only() && (params.renew.is_some() || params.write_to_packets_dir) {
            return err_result(
                "get_packet",
                ToolError::ReadOnlyClient(
                    "get_packet with `renew` or `write_to_packets_dir` is disabled for read-only MCP clients."
                        .to_owned(),
                ),
            );
        }
        match hub_tools::resolve_mcp_hub_context(self, params.cwd.as_deref()) {
            Ok(Some(hub)) => finish_result(
                "get_packet",
                hub_tools::hub_get_packet(self, &hub, params).await,
            ),
            Ok(None) => self
                .run_handler(move |server, _| {
                    tools::handle_generate_work_packet(&server, params, context.id)
                })
                .await
                .unwrap_or_else(|error| err_result("get_packet", error)),
            Err(err) => err_result("get_packet", err),
        }
    }

    #[tool(
        name = "submit",
        description = "Run verification commands and submit evidence for the claimed task at the current commit.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = true
        )
    )]
    async fn submit(
        &self,
        Parameters(params): Parameters<SubmitCompletionEvidenceParams>,
    ) -> CallToolResult {
        if self.is_read_only() {
            return err_result(
                "submit",
                ToolError::ReadOnlyClient(
                    "submit is disabled for read-only MCP clients.".to_owned(),
                ),
            );
        }
        match hub_tools::resolve_mcp_hub_context(self, params.cwd.as_deref()) {
            Ok(Some(hub)) => {
                finish_result("submit", hub_tools::hub_submit(self, &hub, params).await)
            }
            Ok(None) => {
                self.run_mutating("submit", move |server, now| {
                    tools::handle_submit_completion_evidence(&server, params, now)
                })
                .await
            }
            Err(err) => err_result("submit", err),
        }
    }

    #[tool(
        name = "apply",
        description = "Apply an acceptance or rejection verdict with strict evidence-gate enforcement.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = false
        )
    )]
    async fn apply(
        &self,
        Parameters(params): Parameters<ApplyReviewDecisionParams>,
    ) -> CallToolResult {
        if self.is_read_only() {
            return err_result(
                "apply",
                ToolError::ReadOnlyClient(
                    "apply is disabled for read-only MCP clients.".to_owned(),
                ),
            );
        }
        match hub_tools::resolve_mcp_hub_context(self, params.cwd.as_deref()) {
            Ok(Some(hub)) => finish_result("apply", hub_tools::hub_apply(self, &hub, params).await),
            Ok(None) => {
                self.run_mutating("apply", move |server, now| {
                    tools::handle_apply_review_decision(&server, params, now)
                })
                .await
            }
            Err(err) => err_result("apply", err),
        }
    }

    #[tool(
        name = "ask",
        description = "Ask a question about a held task. With `assume`, records the assumption and keeps the claim; without `assume`, blocks the task, releases the claim, and preserves the branch.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = false
        )
    )]
    async fn ask(&self, Parameters(params): Parameters<AskTaskParams>) -> CallToolResult {
        if self.is_read_only() {
            return err_result(
                "ask",
                ToolError::ReadOnlyClient("ask is disabled for read-only MCP clients.".to_owned()),
            );
        }
        match hub_tools::resolve_mcp_hub_context(self, params.cwd.as_deref()) {
            Ok(Some(hub)) => finish_result("ask", hub_tools::hub_ask(self, &hub, params).await),
            Ok(None) => {
                self.run_mutating("ask", move |server, now| {
                    tools::handle_ask_task(&server, params, now)
                })
                .await
            }
            Err(err) => err_result("ask", err),
        }
    }

    #[tool(
        name = "release",
        description = "Release a claim and its locks. Forced release requires a reason.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = false
        )
    )]
    async fn release(&self, Parameters(params): Parameters<ReleaseTaskParams>) -> CallToolResult {
        if self.is_read_only() {
            return err_result(
                "release",
                ToolError::ReadOnlyClient(
                    "release is disabled for read-only MCP clients.".to_owned(),
                ),
            );
        }
        match hub_tools::resolve_mcp_hub_context(self, params.cwd.as_deref()) {
            Ok(Some(hub)) => {
                finish_result("release", hub_tools::hub_release(self, &hub, params).await)
            }
            Ok(None) => {
                self.run_mutating("release", move |server, now| {
                    tools::handle_release_task(&server, params, now)
                })
                .await
            }
            Err(err) => err_result("release", err),
        }
    }

    #[tool(
        name = "parse_prd",
        description = "Parse a Markdown PRD offline and atomically sync it into managed state. Pass expected_revision and expected_digest (from show_prd) when updating an existing PRD, or expect_absent=true for creation. On conflict, call show_prd to compare, reconcile locally, then resubmit.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            open_world_hint = false
        )
    )]
    async fn parse_prd(&self, Parameters(params): Parameters<PrdFileParams>) -> CallToolResult {
        if self.is_read_only() {
            return err_result(
                "parse_prd",
                ToolError::ReadOnlyClient(
                    "parse_prd is disabled for read-only MCP clients.".to_owned(),
                ),
            );
        }
        match hub_tools::resolve_mcp_hub_context(self, params.cwd.as_deref()) {
            Ok(Some(hub)) => finish_result(
                "parse_prd",
                hub_tools::hub_parse_prd(self, &hub, params).await,
            ),
            Ok(None) => {
                self.run_mutating("parse_prd", move |server, now| {
                    tools::handle_parse_prd(&server, params, now)
                })
                .await
            }
            Err(err) => err_result("parse_prd", err),
        }
    }

    #[tool(
        name = "show_prd",
        description = "Show the selected managed PRD with its verified submitted Markdown and original base identity (workspace_key, prd_id, revision, source_sha256) for safe editing, comparison, and resubmission via parse_prd.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn show_prd(&self, Parameters(params): Parameters<ProjectScopeParams>) -> CallToolResult {
        match hub_tools::resolve_mcp_hub_context(self, params.cwd.as_deref()) {
            Ok(Some(hub)) => finish_result(
                "show_prd",
                hub_tools::hub_show_prd(self, &hub, params).await,
            ),
            Ok(None) => {
                self.run_blocking("show_prd", move |server, _| {
                    tools::handle_show_prd(&server, params)
                })
                .await
            }
            Err(err) => err_result("show_prd", err),
        }
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for AnvilMcpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("anvil-mcp", env!("CARGO_PKG_VERSION")))
            .with_instructions(
                "Use status to inspect the workspace and list_tasks to find available work.",
            )
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::{AnvilMcpServer, McpServerConfig};
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    #[test]
    fn environment_snapshot_keeps_native_path_bytes_without_logging_values() {
        let path = OsString::from_vec(b"/tmp/fixture-\xff".to_vec());
        let server = AnvilMcpServer::new_with_os_env(McpServerConfig::default(), |key| {
            (key == "ANVIL_RS_STATE_DIR").then(|| path.clone())
        });
        let env = server.env_lookup();
        assert_eq!(env.get_os("ANVIL_RS_STATE_DIR"), Some(path));
        assert!(env.get_os("HOME").is_none());
        assert!(!format!("{env:?}").contains("fixture"));
    }

    #[test]
    fn closing_env_forces_mcp_server_read_only() -> Result<(), Box<dyn std::error::Error>> {
        let ro = AnvilMcpServer::new_with_env(McpServerConfig::default(), |k| {
            (k == anvil_actions::CLOSING_GUARD_ENV_VAR).then(|| "1".to_owned())
        });
        assert!(ro.is_read_only());

        let rw = AnvilMcpServer::new_with_env(McpServerConfig::default(), |_| None);
        assert!(!rw.is_read_only());

        // F004: Read-only MCP status under ANVIL_RS_CLOSING must not mutate notices.jsonl.
        let dir = tempfile::tempdir()?;
        let state_dir = dir.path().join(".anvil-rs");
        let now = anvil_core::Timestamp::now();
        let _store = anvil_store::Store::init(
            &state_dir,
            anvil_core::ProjectId::new("mcp-ro")?,
            "MCP ReadOnly".to_owned(),
            anvil_core::ActorId::new("owner")?,
            now,
            anvil_core::EvidenceGatePolicy::default(),
        )?;
        anvil_core::record_notice(
            &state_dir,
            anvil_core::NoticeInput {
                kind: anvil_core::NoticeKind::OneTimeEvent,
                code: "closing_ro_probe".to_owned(),
                loss: "one-time notice should not be consumed by closing reviewer".to_owned(),
                next_command: "anvil-rs status".to_owned(),
                source: "test".to_owned(),
                audience: None,
            },
            now,
        )?;
        let notices_path = state_dir.join("notices.jsonl");
        let before_notices = std::fs::read_to_string(&notices_path)?;

        let status = crate::tools::handle_get_project_status(
            &ro,
            crate::tools::ProjectScopeParams {
                cwd: Some(dir.path().display().to_string()),
                state_dir: Some(state_dir.display().to_string()),
                prd: None,
                full: false,
            },
        )
        .map_err(|e| std::io::Error::other(e.to_string()))?;
        assert_eq!(status["project_id"], "mcp-ro");
        assert_eq!(
            std::fs::read_to_string(&notices_path)?,
            before_notices,
            "MCP read-only status under ANVIL_RS_CLOSING must not mutate notices.jsonl"
        );
        Ok(())
    }
}
