//! Native built-in MCP stdio subcommand (`anvil-rs mcp`, `R018`, `OQ002`, `T014.3`).
//!
//! Lazily builds a single-threaded Tokio runtime only when `anvil-rs mcp` is
//! invoked so CLI and hook subcommands incur zero async runtime startup cost,
//! while keeping stdout strictly reserved for JSON-RPC 2.0 frames.

use std::path::{Path, PathBuf};

use anvil_core::redact_text;
use anvil_mcp::{AnvilMcpServer, HarnessKind, McpServerConfig};
use anvil_store::validate_direct_rust_state_dir;
use clap::Args;
use serde_json::Value;

use crate::commands::CommandOutput;
use crate::workspace::GlobalOpts;

/// CLI flags for `anvil-rs mcp` (`OQ002` dynamic 16-vs-27 tool surface gating).
#[derive(Debug, Clone, Default, Args)]
pub struct McpArgs {
    /// Expose all 27 tools (16 execution + 11 planning tools) regardless of harness or env.
    #[arg(long, conflicts_with = "no_planning")]
    pub planning: bool,

    /// Force the lean 16-tool execution-only surface regardless of harness or `ANVIL_MCP_PLANNING`.
    #[arg(long, conflicts_with = "planning")]
    pub no_planning: bool,

    /// Explicit harness identity override (`claude-code`, `antigravity`, `codex`, `pi`, etc.).
    #[arg(long)]
    pub harness: Option<String>,

    /// Explicitly declare that the connected MCP client supports native deferred tool loading (`OQ002`).
    #[arg(long, conflicts_with = "no_deferred_loading")]
    pub deferred_loading: bool,

    /// Explicitly declare that the connected MCP client does not support deferred tool loading (`OQ002`).
    #[arg(long, conflicts_with = "deferred_loading")]
    pub no_deferred_loading: bool,
}

fn mcp_stderr_error(message: &str) -> CommandOutput {
    const MAX_LEN: usize = 512;
    let redacted = redact_text(message);
    let bounded = if redacted.len() <= MAX_LEN {
        redacted
    } else {
        let mut end = MAX_LEN;
        while end > 0 && !redacted.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &redacted[..end])
    };
    CommandOutput {
        text: String::new(),
        data: Value::Null,
        exit_code: 1,
        silent: true,
        raw_stdout: false,
        raw_stderr: Some(format!("error: {bounded}")),
    }
}

fn resolve_abs_dir(raw: &Path) -> Result<PathBuf, String> {
    if raw.as_os_str().to_string_lossy().trim().is_empty() {
        return Err("cwd/root path cannot be empty".to_owned());
    }
    let resolved = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|err| format!("failed to resolve current directory: {err}"))?
            .join(raw)
    };
    if !resolved.exists() || !resolved.is_dir() {
        return Err(format!(
            "cwd/root path does not exist or is not a directory: {}",
            resolved.display()
        ));
    }
    Ok(resolved)
}

/// Build an [`AnvilMcpServer`] from CLI flags, global options, and process environment,
/// then serve MCP JSON-RPC 2.0 over stdin/stdout until client EOF.
#[must_use]
pub fn handle_mcp(args: McpArgs, global: &GlobalOpts) -> CommandOutput {
    let planning_override = if args.planning {
        Some(true)
    } else if args.no_planning {
        Some(false)
    } else {
        None
    };

    let deferred_loading_override = if args.deferred_loading {
        Some(true)
    } else if args.no_deferred_loading {
        Some(false)
    } else {
        None
    };

    let harness_override = match args.harness.as_deref().map(str::trim) {
        Some(raw) => match HarnessKind::from_name(raw) {
            Some(kind) => Some(kind.as_str().to_owned()),
            None => {
                return mcp_stderr_error(
                    "invalid `--harness` identifier (must be a short non-secret slug without whitespace or control characters)",
                );
            }
        },
        None => None,
    };

    let project_root = match global.cwd.as_deref() {
        Some(dir) => match resolve_abs_dir(dir) {
            Ok(resolved) => Some(resolved),
            Err(msg) => return mcp_stderr_error(&msg),
        },
        None => None,
    };

    let state_dir_override = match global
        .state_dir
        .as_deref()
        .filter(|p| !p.as_os_str().is_empty())
    {
        Some(raw) => {
            if raw.as_os_str().to_string_lossy().trim().is_empty() {
                return mcp_stderr_error("state_dir cannot be empty or whitespace-only");
            }
            let candidate = if raw.is_absolute() {
                raw.to_path_buf()
            } else if let Some(ref base) = project_root {
                base.join(raw)
            } else if let Ok(cwd) = std::env::current_dir() {
                cwd.join(raw)
            } else {
                raw.to_path_buf()
            };
            match validate_direct_rust_state_dir(&candidate) {
                Ok(validated) => Some(validated.display().to_string()),
                Err(err) => return mcp_stderr_error(&err.to_string()),
            }
        }
        None => None,
    };
    let prd_override = global
        .prd
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let session_tag_override = global
        .session_tag
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let config = McpServerConfig {
        planning_override,
        harness_override,
        deferred_loading_override,
        project_root,
        actor: global
            .actor
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned),
    };

    let server = AnvilMcpServer::new_with_env(config, |key| match key {
        "ANVIL_RS_STATE_DIR" if state_dir_override.is_some() => state_dir_override.clone(),
        "ANVIL_PRD" if prd_override.is_some() => prd_override.clone(),
        "ANVIL_SESSION_TAG" if session_tag_override.is_some() => session_tag_override.clone(),
        _ => std::env::var(key).ok(),
    });

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            return mcp_stderr_error(&format!("failed to initialize MCP async runtime: {err}"));
        }
    };

    match rt.block_on(server.serve_stdio()) {
        Ok(()) => CommandOutput::silent(0),
        Err(err) => mcp_stderr_error(&err.to_string()),
    }
}
