//! Native MCP stdio subcommand.
//!
//! Lazily builds a single-threaded Tokio runtime only when `anvil-rs mcp` is
//! invoked so CLI and hook subcommands incur zero async runtime startup cost,
//! while keeping stdout strictly reserved for JSON-RPC 2.0 frames.

use std::path::{Path, PathBuf};

use anvil_mcp::{AnvilMcpServer, HarnessKind, McpServerConfig};
use anvil_store::validate_direct_rust_state_dir;
use clap::Args;

use crate::commands::CommandOutput;
use crate::workspace::{GlobalOpts, bound_error_message};

/// Options for the stdio MCP server.
#[derive(Debug, Clone, Default, Args)]
pub struct McpArgs {
    /// Explicit harness identity override (`claude-code`, `antigravity`, `codex`, `pi`, etc.).
    #[arg(long)]
    pub harness: Option<String>,
}

pub(crate) fn mcp_stderr_error(message: &str) -> CommandOutput {
    CommandOutput {
        raw_stderr: Some(format!("error: {}", bound_error_message(message))),
        ..CommandOutput::silent(1)
    }
}

fn trimmed(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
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
    if !resolved.is_dir() {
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
    match serve(args, global) {
        Ok(()) => CommandOutput::silent(0),
        Err(message) => mcp_stderr_error(&message),
    }
}

fn serve(args: McpArgs, global: &GlobalOpts) -> Result<(), String> {
    let harness_override = args.harness.as_deref().map(|name| {
        HarnessKind::from_name(name.trim())
            .map(|kind| kind.as_str().to_owned())
            .ok_or("invalid `--harness` identifier (must be a short non-secret slug without whitespace or control characters)")
    }).transpose()?;
    let project_root = global.cwd.as_deref().map(resolve_abs_dir).transpose()?;
    let state_dir_override = global
        .state_dir
        .as_deref()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|raw| {
            if raw.to_string_lossy().trim().is_empty() {
                return Err("state_dir cannot be empty or whitespace-only".to_owned());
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
            validate_direct_rust_state_dir(&candidate)
                .map(PathBuf::into_os_string)
                .map_err(|err| err.to_string())
        })
        .transpose()?;

    let config = McpServerConfig {
        harness_override,
        project_root,
        actor: trimmed(global.actor.as_deref()),
        server: trimmed(global.server.as_deref()),
        api_key_file: global.api_key_file.clone(),
        host_id: trimmed(global.host_id.as_deref()),
        ..McpServerConfig::default()
    };
    let server = AnvilMcpServer::new_with_os_env(config, |key| {
        match key {
            "ANVIL_RS_STATE_DIR" => state_dir_override.clone(),
            "ANVIL_PRD" => trimmed(global.prd.as_deref()).map(Into::into),
            "ANVIL_SESSION_TAG" => trimmed(global.session_tag.as_deref()).map(Into::into),
            _ => None,
        }
        .or_else(|| std::env::var_os(key))
    });

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| format!("failed to initialize MCP async runtime: {err}"))?
        .block_on(server.serve_stdio())
        .map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_validates_relative_root_before_accepting_state_override() {
        assert!(resolve_abs_dir(Path::new(" ")).is_err());
        let options = GlobalOpts {
            cwd: Some(PathBuf::from(".")),
            state_dir: Some(PathBuf::from("  ")),
            ..GlobalOpts::default()
        };
        assert_eq!(
            serve(McpArgs::default(), &options)
                .as_ref()
                .map_err(String::as_str),
            Err("state_dir cannot be empty or whitespace-only")
        );
    }
}
