//! Native MCP stdio subcommand.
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

/// Options for the stdio MCP server.
#[derive(Debug, Clone, Default, Args)]
pub struct McpArgs {
    /// Explicit harness identity override (`claude-code`, `antigravity`, `codex`, `pi`, etc.).
    #[arg(long)]
    pub harness: Option<String>,
}

pub(crate) fn mcp_stderr_error(message: &str) -> CommandOutput {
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
                Ok(validated) => Some(validated.into_os_string()),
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
        harness_override,
        project_root,
        actor: global
            .actor
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned),
        server: global
            .server
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned),
        api_key_file: global.api_key_file.clone(),
        host_id: global
            .host_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned),
        ..McpServerConfig::default()
    };

    let server = AnvilMcpServer::new_with_os_env(config, |key| match key {
        "ANVIL_RS_STATE_DIR" if state_dir_override.is_some() => state_dir_override.clone(),
        "ANVIL_PRD" if prd_override.is_some() => prd_override.clone().map(Into::into),
        "ANVIL_SESSION_TAG" if session_tag_override.is_some() => {
            session_tag_override.clone().map(Into::into)
        }
        _ => std::env::var_os(key),
    });

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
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
