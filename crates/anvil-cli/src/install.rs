//! Crash-safe multi-harness installer for Pi, Claude Code, Codex, and Antigravity
//! (`R021`, `F006`, `T015.3`).
//!
//! Safety & contract invariants:
//! - Every generated MCP config and native delegation command emits the canonical **absolute**
//!   path to `anvil-rs` (resolved from `std::env::current_exe()` or validated `--binary`),
//!   preventing non-login daemon `ENOENT` failures.
//! - Every target receives the same tools and identifies its harness when launching MCP.
//! - Delegates natively to externally owned configs (`codex mcp add/remove`, `pi install/remove -l`,
//!   `agy plugin install/uninstall`, opt-in `claude mcp add/remove`) without hand-editing
//!   externally owned files such as `~/.codex/config.toml` or `.pi/settings.json`.
//! - Dry-run by default unless `--write` is passed. All writes use step-by-step ancestor
//!   symlink verification, `O_NOFOLLOW | O_NONBLOCK` bounded reads, duplicate-key-rejecting JSON
//!   parsing, exclusive sidecar locking (`~/.anvil-rs/install-log.lock`), pre-write manifest &
//!   backup persistence, and atomic `create_new` + `sync_all` + `rename` + dir `fsync`.
//! - Marker-based instruction splice and rollback parse Markdown code fences linearly and reject
//!   stray, duplicate, nested, inline, indented, or code-fenced Anvil markers fail-closed while
//!   preserving surrounding user prose and LF/CRLF line endings faithfully.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use anvil_core::{Timestamp, contains_secret_literal, redact_json_value, redact_text};
use anvil_mcp::{HarnessKind, TOTAL_TOOL_COUNT};
use clap::Args;
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value, json};

use crate::commands::CommandOutput;
use crate::workspace::{CliError, GlobalOpts};

/// Shared MCP server key registered in every harness config.
pub const ANVIL_MCP_SERVER_ID: &str = "anvil-rs";

/// Canonical opening marker wrapping Anvil's managed block in user instruction files.
pub const INSTRUCTION_BLOCK_BEGIN: &str =
    "<!-- BEGIN ANVIL-RS (managed by `anvil-rs install` — safe to delete this block) -->";

/// Canonical closing marker wrapping Anvil's managed block in user instruction files.
pub const INSTRUCTION_BLOCK_END: &str = "<!-- END ANVIL-RS -->";

const BEGIN_MARKER_TOKEN: &str = "<!-- BEGIN ANVIL-RS";
const END_MARKER_TOKEN: &str = "<!-- END ANVIL-RS";
const BACKUP_SUFFIX: &str = ".anvil-rs-bak";
const INSTALL_LOG_FILENAME: &str = "install-log.json";
const INSTALL_LOCK_FILENAME: &str = "install-log.lock";
const INSTALL_MANIFEST_SCHEMA_VERSION: u32 = 1;
const MAX_INSTALL_FILE_BYTES: u64 = 2 * 1024 * 1024;
const NATIVE_CLI_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_NATIVE_OUTPUT_BYTES: usize = 64 * 1024;
const POLL_INTERVAL: Duration = Duration::from_millis(10);
const PIPE_DRAIN_GRACE: Duration = Duration::from_millis(250);
#[cfg(unix)]
const PGID_REAP_GRACE: Duration = Duration::from_millis(250);
const ANVIL_RS_PI_PACKAGE_ENV: &str = "ANVIL_RS_PI_PACKAGE";
const ANVIL_RS_ANTIGRAVITY_PLUGIN_ENV: &str = "ANVIL_RS_ANTIGRAVITY_PLUGIN";

static ATOMIC_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

const ANVIL_INSTRUCTION_BODY: &str = include_str!("../../../skills/anvil/SKILL.md");

/// CLI arguments for `anvil-rs install <target>`.
#[derive(Debug, Clone, Args)]
pub struct InstallArgs {
    /// First-class target harness (`pi`, `claude-code`, `codex`, `antigravity`; aliases: `claude`, `agy`, `pi-coding-agent`).
    pub target: String,

    /// Apply planned writes and native harness registrations (omit for a safe dry-run).
    #[arg(long, conflicts_with = "rollback")]
    pub write: bool,

    /// Surgically undo a prior `--write` for this target and project without discarding later user edits.
    #[arg(long, conflicts_with = "write")]
    pub rollback: bool,

    /// Explicit absolute path to the `anvil-rs` executable (defaults to canonicalized current binary).
    #[arg(long)]
    pub binary: Option<PathBuf>,

    /// Pass the resolved project root to the MCP server as `--cwd`.
    #[arg(long)]
    pub pin_root: bool,

    /// Skip splicing Anvil's marked instruction block into the project instruction file.
    #[arg(long)]
    pub no_instructions: bool,

    /// Delegate natively to the harness's own CLI (`codex`, `claude`, `pi`, `agy`) instead of writing JSON files directly.
    #[arg(long)]
    pub native: bool,

    /// Pi only: delegate via `pi install -l <spec>` (overrides `ANVIL_RS_PI_PACKAGE`).
    #[arg(long)]
    pub package: Option<String>,

    /// Antigravity only: delegate via `agy plugin install <dir>` (overrides `ANVIL_RS_ANTIGRAVITY_PLUGIN`).
    #[arg(long)]
    pub plugin_dir: Option<PathBuf>,
}

/// First-class supported harness targets (`R021`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum InstallTarget {
    Pi,
    ClaudeCode,
    Codex,
    Antigravity,
}

impl InstallTarget {
    /// Parse a target harness name or accepted alias, failing closed on unknown values.
    pub fn parse(raw: &str) -> Result<Self, CliError> {
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || trimmed.len() > 64
            || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
            || contains_secret_literal(trimmed)
        {
            return Err(CliError::InvalidInput(
                "invalid target harness identifier; choose one of: pi, claude-code, codex, antigravity"
                    .to_owned(),
            ));
        }
        match HarnessKind::from_name(trimmed) {
            Some(HarnessKind::Pi) => Ok(Self::Pi),
            Some(HarnessKind::ClaudeCode) => Ok(Self::ClaudeCode),
            Some(HarnessKind::Codex) => Ok(Self::Codex),
            Some(HarnessKind::Antigravity) => Ok(Self::Antigravity),
            _ => Err(CliError::InvalidInput(format!(
                "unknown target harness '{}'; choose one of: pi, claude-code, codex, antigravity",
                redact_text(trimmed)
            ))),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pi => "pi",
            Self::ClaudeCode => "claude-code",
            Self::Codex => "codex",
            Self::Antigravity => "antigravity",
        }
    }

    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Pi => "Pi",
            Self::ClaudeCode => "Claude Code",
            Self::Codex => "Codex",
            Self::Antigravity => "Antigravity",
        }
    }

    #[must_use]
    pub const fn mcp_top_key(self) -> &'static str {
        match self {
            Self::Codex => "mcp_servers",
            Self::Pi | Self::ClaudeCode | Self::Antigravity => "mcpServers",
        }
    }

    #[must_use]
    pub const fn mcp_target_hint(self) -> &'static str {
        match self {
            Self::Pi => ".pi/mcp.json",
            Self::ClaudeCode => ".mcp.json",
            Self::Codex => "~/.codex/config.toml",
            Self::Antigravity => "~/.gemini/config/mcp_config.json",
        }
    }

    #[must_use]
    pub const fn instruction_filename(self) -> &'static str {
        match self {
            Self::ClaudeCode => "CLAUDE.md",
            Self::Pi | Self::Codex | Self::Antigravity => "AGENTS.md",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetScope {
    Project,
    Home,
}

impl TargetScope {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Project => "project",
            Self::Home => "home",
        }
    }
}

#[derive(Debug, Clone)]
struct McpServerSpec {
    target: InstallTarget,
    binary_path: PathBuf,
    args: Vec<String>,
}

impl McpServerSpec {
    fn to_json_entry(&self) -> Value {
        let mut obj = Map::new();
        if self.target == InstallTarget::ClaudeCode {
            obj.insert("type".to_owned(), Value::String("stdio".to_owned()));
        }
        obj.insert(
            "command".to_owned(),
            Value::String(self.binary_path.display().to_string()),
        );
        obj.insert(
            "args".to_owned(),
            Value::Array(self.args.iter().cloned().map(Value::String).collect()),
        );
        Value::Object(obj)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallManifest {
    schema_version: u32,
    installs: BTreeMap<String, InstallRecord>,
    paths: BTreeMap<String, PathRecord>,
}

impl Default for InstallManifest {
    fn default() -> Self {
        Self {
            schema_version: INSTALL_MANIFEST_SCHEMA_VERSION,
            installs: BTreeMap::new(),
            paths: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallRecord {
    target: String,
    project_root: String,
    installed_at: String,
    paths: Vec<String>,
    #[serde(default)]
    native_mode: Option<String>,
    #[serde(default)]
    native_package: Option<String>,
    #[serde(default)]
    native_cwd: Option<String>,
    /// Only set after the native installer completed successfully.
    #[serde(default)]
    registered_command_digest: Option<String>,
    /// Only a successful native registration grants removal rights.
    #[serde(default)]
    native_owned: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PathRecord {
    created: bool,
    /// A failed exclusive write confers no rights over a concurrent creator.
    #[serde(default)]
    creation_pending: bool,
    backup: Option<String>,
    kind: String,
    scope: String,
    #[serde(default)]
    target_client: Option<String>,
    #[serde(default)]
    entry: Option<Value>,
    /// The confirmed entry remains valid for rollback until replacement commits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_entry: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    backup_digest: Option<String>,
    /// Once restored, retry only deletion of the original backup.
    #[serde(default)]
    cleanup_pending: bool,
    refs: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
struct NativeCommandOutcome {
    argv: Vec<String>,
    cmd: String,
    ran: bool,
    ok: Option<bool>,
    detail: String,
}

#[derive(Debug, Clone)]
struct PlannedFileWrite {
    scope: TargetScope,
    scope_root: PathBuf,
    rel_subdirs: Vec<String>,
    filename: String,
    full_path: PathBuf,
    kind: &'static str,
    action: &'static str,
    original: Option<String>,
    content: String,
    target_client: Option<String>,
    entry: Option<Value>,
    private_mode: bool,
}

#[derive(Debug, Clone)]
enum NativePlan {
    None,
    Codex {
        argv: Vec<String>,
    },
    ClaudeCodeProject {
        argv: Vec<String>,
        cwd: PathBuf,
    },
    PiPackage {
        argv: Vec<String>,
        spec: String,
        cwd: PathBuf,
    },
    AntigravityPlugin {
        argv: Vec<String>,
    },
}

impl NativePlan {
    fn mode_label(&self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Codex { .. } => Some("codex"),
            Self::ClaudeCodeProject { .. } => Some("claude-code"),
            Self::PiPackage { .. } => Some("pi"),
            Self::AntigravityPlugin { .. } => Some("antigravity"),
        }
    }

    fn command(&self) -> Option<(Vec<String>, Option<PathBuf>)> {
        match self {
            Self::None => None,
            Self::Codex { argv } | Self::AntigravityPlugin { argv } => Some((argv.clone(), None)),
            Self::ClaudeCodeProject { argv, cwd } | Self::PiPackage { argv, cwd, .. } => {
                Some((argv.clone(), Some(cwd.clone())))
            }
        }
    }

    fn native_package(&self) -> Option<String> {
        match self {
            Self::PiPackage { spec, .. } => Some(spec.clone()),
            _ => None,
        }
    }

    fn native_cwd(&self) -> Option<String> {
        match self {
            Self::ClaudeCodeProject { cwd, .. } | Self::PiPackage { cwd, .. } => {
                Some(cwd.display().to_string())
            }
            _ => None,
        }
    }
}

/// Crash-safe multi-harness `anvil-rs install <target> [--write|--rollback]` handler (`R021`).
pub fn handle_install(
    args: InstallArgs,
    global: &GlobalOpts,
    now: Timestamp,
) -> Result<CommandOutput, CliError> {
    let target = InstallTarget::parse(&args.target)?;
    validate_target_specific_flags(target, &args)?;

    let project_root = match global.cwd.as_deref() {
        Some(cwd) => resolve_project_root(cwd)?,
        None => resolve_project_root(&std::env::current_dir()?)?,
    };
    let home_dir = resolve_home_dir()?;
    let rust_home = anvil_actions::workspace::resolve_rust_home_dir()?;

    if args.rollback {
        return handle_install_rollback(target, &project_root, &home_dir, &rust_home);
    }

    let binary_path = resolve_anvil_binary_path(args.binary.as_deref())?;
    reject_python_state(&binary_path)?;
    let pinned_root = if args.pin_root {
        Some(project_root.as_path())
    } else {
        None
    };
    let spec = build_mcp_server_spec(target, binary_path, pinned_root)?;
    let native_plan = build_native_plan(target, &args, &spec, &project_root)?;

    let (mcp_write, instr_write, hooks_plan, native_results) = if args.write {
        // Serialize planning, backups, manifest persistence, and atomic writes under
        // `~/.anvil-rs/install-log.lock` so concurrent `--write` runs sharing a file never
        // overwrite each other with stale pre-lock snapshots.
        let lock = acquire_install_lock(&rust_home)?;
        let mcp_write = plan_mcp_write(target, &spec, &native_plan, &project_root, &home_dir)?;
        let instr_write = plan_instruction_write(target, &args, &project_root)?;
        let hooks_plan = plan_hooks_write(target, &spec, &project_root, &home_dir)?;
        let mut planned_writes = Vec::new();
        if let Some(ref w) = mcp_write {
            planned_writes.push(w);
        }
        if let Some(ref w) = instr_write {
            planned_writes.push(w);
        }
        if let Some(ref w) = hooks_plan.write {
            planned_writes.push(w);
        }
        let native_results = apply_install_writes_locked(
            &lock,
            target,
            &project_root,
            &rust_home,
            &planned_writes,
            &native_plan,
            now,
        )?;
        (mcp_write, instr_write, hooks_plan, native_results)
    } else {
        let mcp_write = plan_mcp_write(target, &spec, &native_plan, &project_root, &home_dir)?;
        let instr_write = plan_instruction_write(target, &args, &project_root)?;
        let hooks_plan = plan_hooks_write(target, &spec, &project_root, &home_dir)?;
        let native_results = native_plan
            .command()
            .into_iter()
            .map(|(argv, _)| NativeCommandOutcome {
                cmd: format_argv_display(&argv),
                argv,
                ran: false,
                ok: None,
                detail: String::new(),
            })
            .collect();
        (mcp_write, instr_write, hooks_plan, native_results)
    };

    let changes = [&mcp_write, &instr_write, &hooks_plan.write]
        .into_iter()
        .flatten()
        .filter(|write| write.action != "unchanged")
        .count()
        + native_results
            .iter()
            .filter(|outcome| outcome.ok == Some(true))
            .count();
    let mcp_summary = match &mcp_write {
        Some(w) => json!({
            "path": w.full_path.display().to_string(),
            "action": display_action(w.action, args.write),
            "mode": "direct_json_merge",
        }),
        None => json!({
            "path": Value::Null,
            "action": if native_results.is_empty() { "unchanged" } else { "delegated" },
            "mode": native_plan.mode_label().unwrap_or("skipped"),
            "target_file": target.mcp_target_hint(),
        }),
    };
    let instr_summary = match &instr_write {
        Some(w) => json!({
            "path": w.full_path.display().to_string(),
            "action": display_action(w.action, args.write),
        }),
        None => json!({
            "path": project_root.join(target.instruction_filename()).display().to_string(),
            "action": "skipped",
        }),
    };
    let hooks_summary = match &hooks_plan.write {
        Some(w) => json!({
            "status": "supported",
            "path": w.full_path.display().to_string(),
            "action": display_action(w.action, args.write),
            "installed_lines": hooks_plan.installed_lines,
            "limitations": hooks_plan.limitations,
        }),
        None => json!({
            "status": "unsupported",
            "path": Value::Null,
            "action": "unsupported",
            "installed_lines": hooks_plan.installed_lines,
            "limitations": hooks_plan.limitations,
        }),
    };

    let mut lines = Vec::new();
    let mode_tag = if args.write { "applied" } else { "dry-run" };
    lines.push(format!(
        "anvil-rs install {} ({mode_tag}): binary={} ({TOTAL_TOOL_COUNT} tools)",
        target.as_str(),
        spec.binary_path.display(),
    ));
    if let Some(ref w) = mcp_write {
        lines.push(format!(
            "  mcp-config: {} -> {}",
            display_action(w.action, args.write),
            w.full_path.display()
        ));
    } else if native_results.is_empty() {
        lines.push("  mcp-config: unchanged (previous native registration recorded)".to_owned());
    } else {
        lines.push(format!(
            "  mcp-config: delegated natively to {} (externally owned: {})",
            target.display_name(),
            target.mcp_target_hint()
        ));
    }
    if let Some(ref w) = instr_write {
        lines.push(format!(
            "  instructions: {} -> {}",
            display_action(w.action, args.write),
            w.full_path.display()
        ));
    } else {
        lines.push("  instructions: skipped".to_owned());
    }
    if let Some(ref w) = hooks_plan.write {
        lines.push(format!(
            "  hooks: {} -> {}",
            display_action(w.action, args.write),
            w.full_path.display()
        ));
        for hook_line in &hooks_plan.installed_lines {
            lines.push(format!("    hook-line: {hook_line}"));
        }
    } else {
        for limitation in &hooks_plan.limitations {
            lines.push(format!("  hooks: unsupported ({limitation})"));
        }
    }
    for outcome in &native_results {
        let status = match (outcome.ran, outcome.ok) {
            (false, _) => "would run (or run manually)",
            (true, Some(true)) => "ran ok",
            (true, Some(false)) => "ran failed",
            (true, None) => "ran",
        };
        if outcome.detail.is_empty() {
            lines.push(format!("  native [{status}]: {}", outcome.cmd));
        } else {
            lines.push(format!(
                "  native [{status}]: {} ({})",
                outcome.cmd, outcome.detail
            ));
        }
    }
    if !args.write {
        lines.push("Dry-run only — nothing was written. Re-run with --write to apply.".to_owned());
    } else {
        lines.push(format!("  {changes} changes"));
        lines.push(format!(
            "Undo with: anvil-rs install {} --rollback",
            target.as_str()
        ));
    }

    let data = redact_json_value(&json!({
        "target": target.as_str(),
        "display_name": target.display_name(),
        "write": args.write,
        "changes": if args.write { changes } else { 0 },
        "rollback": false,
        "project_root": project_root.display().to_string(),
        "binary_path": spec.binary_path.display().to_string(),
        "tool_count": TOTAL_TOOL_COUNT,
        "server_spec": spec.to_json_entry(),
        "mcp": mcp_summary,
        "instruction": instr_summary,
        "hooks": hooks_summary,
        "native": native_results,
    }));

    Ok(CommandOutput::ok(redact_text(&lines.join("\n")), data))
}

fn validate_target_specific_flags(
    target: InstallTarget,
    args: &InstallArgs,
) -> Result<(), CliError> {
    if args.package.is_some() && target != InstallTarget::Pi {
        return Err(CliError::InvalidInput(format!(
            "--package is only valid for target 'pi', not '{}'",
            target.as_str()
        )));
    }
    if args.plugin_dir.is_some() && target != InstallTarget::Antigravity {
        return Err(CliError::InvalidInput(format!(
            "--plugin-dir is only valid for target 'antigravity', not '{}'",
            target.as_str()
        )));
    }
    Ok(())
}

fn build_mcp_server_spec(
    target: InstallTarget,
    binary_path: PathBuf,
    pinned_root: Option<&Path>,
) -> Result<McpServerSpec, CliError> {
    let mut args = vec![
        "mcp".to_owned(),
        "--harness".to_owned(),
        target.as_str().to_owned(),
    ];
    if let Some(root) = pinned_root {
        let path = root.to_str().ok_or_else(|| {
            CliError::InvalidInput("MCP config requires a UTF-8 project root".to_owned())
        })?;
        args.extend(["--cwd".to_owned(), path.to_owned()]);
    }

    Ok(McpServerSpec {
        target,
        binary_path,
        args,
    })
}

fn build_native_plan(
    target: InstallTarget,
    args: &InstallArgs,
    spec: &McpServerSpec,
    project_root: &Path,
) -> Result<NativePlan, CliError> {
    match target {
        InstallTarget::Codex => {
            // Codex owns `~/.codex/config.toml`; ALWAYS delegate natively via `codex mcp add`.
            let mut argv = vec![
                "codex".to_owned(),
                "mcp".to_owned(),
                "add".to_owned(),
                ANVIL_MCP_SERVER_ID.to_owned(),
            ];
            argv.push("--".to_owned());
            argv.push(spec.binary_path.display().to_string());
            argv.extend(spec.args.iter().cloned());
            Ok(NativePlan::Codex { argv })
        }
        InstallTarget::ClaudeCode => {
            if !args.native {
                return Ok(NativePlan::None);
            }
            let mut argv = vec![
                "claude".to_owned(),
                "mcp".to_owned(),
                "add".to_owned(),
                "--scope".to_owned(),
                "project".to_owned(),
                "--transport".to_owned(),
                "stdio".to_owned(),
            ];
            argv.push(ANVIL_MCP_SERVER_ID.to_owned());
            argv.push("--".to_owned());
            argv.push(spec.binary_path.display().to_string());
            argv.extend(spec.args.iter().cloned());
            Ok(NativePlan::ClaudeCodeProject {
                argv,
                cwd: project_root.to_path_buf(),
            })
        }
        InstallTarget::Pi => {
            let env_pkg = std::env::var(ANVIL_RS_PI_PACKAGE_ENV)
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty());
            let selected = args
                .package
                .as_deref()
                .map(str::trim)
                .map(ToOwned::to_owned)
                .or(env_pkg);
            match selected {
                Some(raw_spec) => {
                    let valid = validate_package_spec(&raw_spec)?;
                    Ok(NativePlan::PiPackage {
                        argv: vec![
                            "pi".to_owned(),
                            "install".to_owned(),
                            "-l".to_owned(),
                            valid.clone(),
                        ],
                        spec: valid,
                        cwd: project_root.to_path_buf(),
                    })
                }
                None if args.native => Err(CliError::InvalidInput(format!(
                    "pi native package delegation requires --package <spec> or {ANVIL_RS_PI_PACKAGE_ENV}"
                ))),
                None => Ok(NativePlan::None),
            }
        }
        InstallTarget::Antigravity => {
            let env_dir = std::env::var(ANVIL_RS_ANTIGRAVITY_PLUGIN_ENV)
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from);
            let selected = args.plugin_dir.clone().or(env_dir);
            match selected {
                Some(raw_dir) => {
                    let resolved_dir = resolve_plugin_dir(&raw_dir, project_root)?;
                    Ok(NativePlan::AntigravityPlugin {
                        argv: vec![
                            "agy".to_owned(),
                            "plugin".to_owned(),
                            "install".to_owned(),
                            resolved_dir.display().to_string(),
                        ],
                    })
                }
                None if args.native => Err(CliError::InvalidInput(format!(
                    "antigravity native plugin delegation requires --plugin-dir <dir> or {ANVIL_RS_ANTIGRAVITY_PLUGIN_ENV}"
                ))),
                None => Ok(NativePlan::None),
            }
        }
    }
}

fn plan_mcp_write(
    target: InstallTarget,
    spec: &McpServerSpec,
    native_plan: &NativePlan,
    project_root: &Path,
    home_dir: &Path,
) -> Result<Option<PlannedFileWrite>, CliError> {
    if !matches!(native_plan, NativePlan::None) {
        return Ok(None);
    }

    let (scope, scope_root, rel_subdirs, filename, private_mode): (
        TargetScope,
        PathBuf,
        Vec<String>,
        String,
        bool,
    ) = match target {
        InstallTarget::ClaudeCode => (
            TargetScope::Project,
            project_root.to_path_buf(),
            Vec::new(),
            ".mcp.json".to_owned(),
            false,
        ),
        InstallTarget::Pi => (
            TargetScope::Project,
            project_root.to_path_buf(),
            vec![".pi".to_owned()],
            "mcp.json".to_owned(),
            false,
        ),
        InstallTarget::Antigravity => (
            TargetScope::Home,
            home_dir.to_path_buf(),
            vec![".gemini".to_owned(), "config".to_owned()],
            "mcp_config.json".to_owned(),
            true,
        ),
        InstallTarget::Codex => return Ok(None),
    };

    let full_path = validate_scoped_target_path(&scope_root, &rel_subdirs, &filename, scope)?;
    let existing = read_optional_regular_utf8(&full_path)?;
    let merged = merge_json_mcp_config(&full_path, existing.as_deref(), target, spec)?;
    check_install_size(&full_path, merged.len())?;

    Ok(Some(PlannedFileWrite {
        scope,
        scope_root,
        rel_subdirs,
        filename,
        full_path,
        kind: "config",
        action: planned_action(existing.as_deref(), &merged),
        original: existing,
        content: merged,
        target_client: Some(target.as_str().to_owned()),
        entry: Some(spec.to_json_entry()),
        private_mode,
    }))
}

fn planned_action(previous: Option<&str>, next: &str) -> &'static str {
    match previous {
        Some(contents) if contents == next => "unchanged",
        Some(_) => "merged",
        None => "wrote",
    }
}

fn plan_instruction_write(
    target: InstallTarget,
    args: &InstallArgs,
    project_root: &Path,
) -> Result<Option<PlannedFileWrite>, CliError> {
    if args.no_instructions {
        return Ok(None);
    }
    let filename = target.instruction_filename().to_owned();
    let full_path =
        validate_scoped_target_path(project_root, &[], &filename, TargetScope::Project)?;
    let existing = read_optional_regular_utf8(&full_path)?;
    let spliced = splice_instruction_block(existing.as_deref(), ANVIL_INSTRUCTION_BODY)?;
    check_install_size(&full_path, spliced.len())?;

    Ok(Some(PlannedFileWrite {
        scope: TargetScope::Project,
        scope_root: project_root.to_path_buf(),
        rel_subdirs: Vec::new(),
        filename,
        full_path,
        kind: "instruction",
        action: planned_action(existing.as_deref(), &spliced),
        original: existing,
        content: spliced,
        target_client: None,
        entry: None,
        private_mode: false,
    }))
}

struct HooksPlan {
    write: Option<PlannedFileWrite>,
    installed_lines: Vec<String>,
    limitations: Vec<String>,
}

const CLAUDE_HOOK_EDIT_MATCHER: &str = "Edit|Write|MultiEdit";
const ANTIGRAVITY_HOOK_NAME: &str = "anvil-rs";
const ANTIGRAVITY_HOOK_EDIT_MATCHER: &str =
    "edit_file|write_file|replace_file_content|multi_replace_file_content|write_to_file";

fn shell_quote_binary(path: &Path) -> String {
    let raw = path.display().to_string();
    if !raw.is_empty()
        && raw.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'/' | b'.' | b'_' | b'-' | b':')
                || (cfg!(windows) && b == b'\\')
        })
    {
        raw
    } else {
        format!("'{}'", raw.replace('\'', "'\\''"))
    }
}

fn plan_hooks_write(
    target: InstallTarget,
    spec: &McpServerSpec,
    project_root: &Path,
    home_dir: &Path,
) -> Result<HooksPlan, CliError> {
    let bin = shell_quote_binary(&spec.binary_path);
    let pre_cmd = format!("{bin} hook pre-edit");
    let post_cmd = format!("{bin} hook post-edit");
    let stop_cmd = format!("{bin} hook stop-gate");

    let (scope, scope_root, rel_subdirs, filename, private_mode): (
        TargetScope,
        PathBuf,
        Vec<String>,
        String,
        bool,
    ) = match target {
        InstallTarget::ClaudeCode => (
            TargetScope::Project,
            project_root.to_path_buf(),
            vec![".claude".to_owned()],
            "settings.json".to_owned(),
            false,
        ),
        InstallTarget::Antigravity => (
            TargetScope::Home,
            home_dir.to_path_buf(),
            vec![".gemini".to_owned(), "config".to_owned()],
            "hooks.json".to_owned(),
            true,
        ),
        InstallTarget::Codex => {
            return Ok(HooksPlan {
                write: None,
                installed_lines: Vec::new(),
                limitations: vec![
                    "Codex CLI does not support pre-edit conflict-warning, post-edit lease-renewal, or Stop reminder hooks in ~/.codex/config.toml; MCP and instructions were configured normally.".to_owned(),
                ],
            });
        }
        InstallTarget::Pi => {
            return Ok(HooksPlan {
                write: None,
                installed_lines: Vec::new(),
                limitations: vec![
                    "Pi does not support pre-edit conflict-warning, post-edit lease-renewal, or Stop reminder JSON settings hooks; MCP and instructions were configured normally.".to_owned(),
                ],
            });
        }
    };

    let full_path = validate_scoped_target_path(&scope_root, &rel_subdirs, &filename, scope)?;
    let existing = read_optional_regular_utf8(&full_path)?;
    let merged = merge_json_hooks_config(
        &full_path,
        existing.as_deref(),
        target,
        &pre_cmd,
        &post_cmd,
        &stop_cmd,
    )?;
    check_install_size(&full_path, merged.len())?;

    let installed_lines = vec![pre_cmd.clone(), post_cmd.clone(), stop_cmd.clone()];
    let entry = json!({
        "pre_edit": pre_cmd,
        "post_edit": post_cmd,
        "stop_gate": stop_cmd,
    });

    Ok(HooksPlan {
        write: Some(PlannedFileWrite {
            scope,
            scope_root,
            rel_subdirs,
            filename,
            full_path,
            kind: "hooks",
            action: planned_action(existing.as_deref(), &merged),
            original: existing,
            content: merged,
            target_client: Some(target.as_str().to_owned()),
            entry: Some(entry),
            private_mode,
        }),
        installed_lines,
        limitations: Vec::new(),
    })
}

fn is_anvil_hook_command(cmd: &str, subcommand: &str) -> bool {
    let trimmed = cmd.trim();
    let suffix = format!(" hook {subcommand}");
    let Some(raw_exe) = trimmed.strip_suffix(&suffix) else {
        return false;
    };
    let raw_exe = raw_exe.trim();
    if raw_exe.is_empty() {
        return false;
    }
    let unquoted = if raw_exe.starts_with('\'') && raw_exe.ends_with('\'') && raw_exe.len() >= 2 {
        raw_exe[1..raw_exe.len() - 1].replace("'\\''", "'")
    } else if raw_exe.starts_with('"') && raw_exe.ends_with('"') && raw_exe.len() >= 2 {
        raw_exe[1..raw_exe.len() - 1].to_owned()
    } else {
        raw_exe.to_owned()
    };
    let basename = unquoted.rsplit(['/', '\\']).next().unwrap_or("");
    matches!(basename, "anvil-rs" | "anvil-rs.exe")
}

fn upsert_grouped_hook_event(
    container_obj: &mut Map<String, Value>,
    container_label: &str,
    event_name: &str,
    matcher: Option<&str>,
    subcommand: &str,
    command: &str,
    path: &Path,
) -> Result<(), CliError> {
    let inner_hook = json!({
        "type": "command",
        "command": command,
    });
    let list = container_obj
        .entry(event_name.to_owned())
        .or_insert_with(|| Value::Array(Vec::new()));
    let arr = list.as_array_mut().ok_or_else(|| {
        CliError::InvalidInput(format!(
            "cannot merge hooks into {}: key {container_label}.{event_name} is not a JSON array",
            path.display()
        ))
    })?;
    for item in arr.iter_mut() {
        if let Some(inner) = item.get_mut("hooks").and_then(Value::as_array_mut)
            && let Some(existing) = inner.iter_mut().find(|h| {
                h.get("command")
                    .and_then(Value::as_str)
                    .is_some_and(|c| c == command || is_anvil_hook_command(c, subcommand))
            })
        {
            *existing = inner_hook;
            return Ok(());
        }
    }
    let mut group = Map::new();
    if let Some(matcher) = matcher {
        group.insert("matcher".to_owned(), Value::String(matcher.to_owned()));
    }
    group.insert("hooks".to_owned(), Value::Array(vec![inner_hook]));
    arr.push(Value::Object(group));
    Ok(())
}

fn upsert_flat_hook_event(
    container_obj: &mut Map<String, Value>,
    container_label: &str,
    event_name: &str,
    subcommand: &str,
    command: &str,
    path: &Path,
) -> Result<(), CliError> {
    let inner_hook = json!({
        "type": "command",
        "command": command,
    });
    let list = container_obj
        .entry(event_name.to_owned())
        .or_insert_with(|| Value::Array(Vec::new()));
    let arr = list.as_array_mut().ok_or_else(|| {
        CliError::InvalidInput(format!(
            "cannot merge hooks into {}: key {container_label}.{event_name} is not a JSON array",
            path.display()
        ))
    })?;
    if let Some(existing) = arr.iter_mut().find(|h| {
        h.get("command")
            .and_then(Value::as_str)
            .is_some_and(|c| c == command || is_anvil_hook_command(c, subcommand))
    }) {
        *existing = inner_hook;
        return Ok(());
    }
    arr.push(inner_hook);
    Ok(())
}

fn strip_grouped_hook_events(
    container_obj: &mut Map<String, Value>,
    events: &[(&str, &str, Option<&str>)],
) -> bool {
    let mut removed_any = false;
    for &(event_name, subcmd, exact) in events {
        if let Some(arr) = container_obj
            .get_mut(event_name)
            .and_then(Value::as_array_mut)
        {
            let mut removed_in_event = false;
            arr.retain_mut(|item| {
                let Some(inner) = item.get_mut("hooks").and_then(Value::as_array_mut) else {
                    return true;
                };
                let before = inner.len();
                inner.retain(|h| {
                    !h.get("command").and_then(Value::as_str).is_some_and(|c| {
                        exact.is_some_and(|e| c == e) || is_anvil_hook_command(c, subcmd)
                    })
                });
                let removed_here = inner.len() < before;
                if removed_here {
                    removed_in_event = true;
                }
                !(removed_here && inner.is_empty())
            });
            if removed_in_event {
                removed_any = true;
                if arr.is_empty() {
                    container_obj.remove(event_name);
                }
            }
        }
    }
    removed_any
}

fn strip_flat_hook_event(
    container_obj: &mut Map<String, Value>,
    event_name: &str,
    subcmd: &str,
    exact: Option<&str>,
) -> bool {
    let Some(arr) = container_obj
        .get_mut(event_name)
        .and_then(Value::as_array_mut)
    else {
        return false;
    };
    let before = arr.len();
    arr.retain(|h| {
        !h.get("command")
            .and_then(Value::as_str)
            .is_some_and(|c| exact.is_some_and(|e| c == e) || is_anvil_hook_command(c, subcmd))
    });
    if arr.len() < before {
        if arr.is_empty() {
            container_obj.remove(event_name);
        }
        return true;
    }
    false
}

fn strip_legacy_antigravity_hooks(
    root: &mut Map<String, Value>,
    pre_exact: Option<&str>,
    post_exact: Option<&str>,
) {
    let Some(hooks_obj) = root.get_mut("hooks").and_then(Value::as_object_mut) else {
        return;
    };
    let mut removed_any = false;
    for (event_name, subcmd, exact) in [
        ("pre_write_code", "pre-edit", pre_exact),
        ("post_write_code", "post-edit", post_exact),
    ] {
        if let Some(arr) = hooks_obj.get_mut(event_name).and_then(Value::as_array_mut) {
            let before = arr.len();
            arr.retain(|item| {
                !item
                    .get("command")
                    .and_then(Value::as_str)
                    .is_some_and(|c| {
                        exact.is_some_and(|e| c == e) || is_anvil_hook_command(c, subcmd)
                    })
            });
            if arr.len() < before {
                removed_any = true;
                if arr.is_empty() {
                    hooks_obj.remove(event_name);
                }
            }
        }
    }
    if removed_any && hooks_obj.is_empty() {
        root.remove("hooks");
    }
}

fn merge_json_hooks_config(
    path: &Path,
    existing: Option<&str>,
    target: InstallTarget,
    pre_cmd: &str,
    post_cmd: &str,
    stop_cmd: &str,
) -> Result<String, CliError> {
    let mut root = match existing {
        None => Map::new(),
        Some(raw) => parse_strict_json_object(raw, path, target)?,
    };

    match target {
        InstallTarget::ClaudeCode => {
            let hooks_val = root
                .entry("hooks".to_owned())
                .or_insert_with(|| Value::Object(Map::new()));
            let hooks_obj = hooks_val.as_object_mut().ok_or_else(|| {
                CliError::InvalidInput(format!(
                    "cannot merge hooks into {}: key \"hooks\" is not a JSON object",
                    path.display()
                ))
            })?;
            upsert_grouped_hook_event(
                hooks_obj,
                "hooks",
                "PreToolUse",
                Some(CLAUDE_HOOK_EDIT_MATCHER),
                "pre-edit",
                pre_cmd,
                path,
            )?;
            upsert_grouped_hook_event(
                hooks_obj,
                "hooks",
                "PostToolUse",
                Some(CLAUDE_HOOK_EDIT_MATCHER),
                "post-edit",
                post_cmd,
                path,
            )?;
            upsert_grouped_hook_event(
                hooks_obj,
                "hooks",
                "Stop",
                None,
                "stop-gate",
                stop_cmd,
                path,
            )?;
        }
        InstallTarget::Antigravity => {
            let anvil_val = root
                .entry(ANTIGRAVITY_HOOK_NAME.to_owned())
                .or_insert_with(|| Value::Object(Map::new()));
            let anvil_obj = anvil_val.as_object_mut().ok_or_else(|| {
                CliError::InvalidInput(format!(
                    "cannot merge hooks into {}: key \"{ANTIGRAVITY_HOOK_NAME}\" is not a JSON object",
                    path.display()
                ))
            })?;
            upsert_grouped_hook_event(
                anvil_obj,
                ANTIGRAVITY_HOOK_NAME,
                "PreToolUse",
                Some(ANTIGRAVITY_HOOK_EDIT_MATCHER),
                "pre-edit",
                pre_cmd,
                path,
            )?;
            upsert_grouped_hook_event(
                anvil_obj,
                ANTIGRAVITY_HOOK_NAME,
                "PostToolUse",
                Some(ANTIGRAVITY_HOOK_EDIT_MATCHER),
                "post-edit",
                post_cmd,
                path,
            )?;
            // Antigravity Stop hooks are a flat array of handler objects (no matcher/hooks wrapper).
            upsert_flat_hook_event(
                anvil_obj,
                ANTIGRAVITY_HOOK_NAME,
                "Stop",
                "stop-gate",
                stop_cmd,
                path,
            )?;
            // Cleanly migrate any legacy `anvil-rs` commands out of `hooks.{pre,post}_write_code`
            // while preserving sibling user entries untouched.
            strip_legacy_antigravity_hooks(&mut root, Some(pre_cmd), Some(post_cmd));
        }
        InstallTarget::Codex | InstallTarget::Pi => {}
    }

    let mut out = serde_json::to_string_pretty(&Value::Object(root))?;
    out.push('\n');
    Ok(out)
}

fn strip_anvil_hooks_from_doc(
    text: &str,
    target: InstallTarget,
    installed_entry: Option<&Value>,
) -> Option<(Map<String, Value>, bool)> {
    if text.trim().is_empty() {
        return Some((Map::new(), true));
    }
    let parsed: StrictUniqueJson = serde_json::from_str(text).ok()?;
    let Value::Object(mut root) = parsed.0 else {
        return None;
    };
    let pre_exact = installed_entry
        .and_then(|e| e.get("pre_edit"))
        .and_then(Value::as_str);
    let post_exact = installed_entry
        .and_then(|e| e.get("post_edit"))
        .and_then(Value::as_str);
    let stop_exact = installed_entry
        .and_then(|e| e.get("stop_gate"))
        .and_then(Value::as_str);

    match target {
        InstallTarget::ClaudeCode => {
            let Some(hooks_val) = root.get_mut("hooks") else {
                return Some((root, true));
            };
            let Some(hooks_obj) = hooks_val.as_object_mut() else {
                return Some((root, false));
            };
            let removed_any = strip_grouped_hook_events(
                hooks_obj,
                &[
                    ("PreToolUse", "pre-edit", pre_exact),
                    ("PostToolUse", "post-edit", post_exact),
                    ("Stop", "stop-gate", stop_exact),
                ],
            );
            if removed_any && hooks_obj.is_empty() {
                root.remove("hooks");
            }
            Some((root, true))
        }
        InstallTarget::Antigravity => {
            if let Some(anvil_val) = root.get_mut(ANTIGRAVITY_HOOK_NAME) {
                let Some(anvil_obj) = anvil_val.as_object_mut() else {
                    return Some((root, false));
                };
                let removed_grouped = strip_grouped_hook_events(
                    anvil_obj,
                    &[
                        ("PreToolUse", "pre-edit", pre_exact),
                        ("PostToolUse", "post-edit", post_exact),
                    ],
                );
                let removed_stop =
                    strip_flat_hook_event(anvil_obj, "Stop", "stop-gate", stop_exact);
                if (removed_grouped || removed_stop) && anvil_obj.is_empty() {
                    root.remove(ANTIGRAVITY_HOOK_NAME);
                }
            }
            strip_legacy_antigravity_hooks(&mut root, pre_exact, post_exact);
            Some((root, true))
        }
        InstallTarget::Codex | InstallTarget::Pi => Some((root, true)),
    }
}

fn normalize_empty_hook_container(
    doc: &mut Map<String, Value>,
    container_key: &str,
    managed_events: &[&str],
) {
    if let Some(obj) = doc.get_mut(container_key).and_then(Value::as_object_mut) {
        for event_name in managed_events {
            if obj
                .get(*event_name)
                .and_then(Value::as_array)
                .is_some_and(Vec::is_empty)
            {
                obj.remove(*event_name);
            }
        }
        if obj.is_empty() {
            doc.remove(container_key);
        }
    }
}

fn normalize_empty_managed_hooks_for_compare(
    doc: &Map<String, Value>,
    target: InstallTarget,
) -> Map<String, Value> {
    let mut normalized = doc.clone();
    match target {
        InstallTarget::ClaudeCode => {
            normalize_empty_hook_container(
                &mut normalized,
                "hooks",
                &["PreToolUse", "PostToolUse", "Stop"],
            );
        }
        InstallTarget::Antigravity => {
            normalize_empty_hook_container(
                &mut normalized,
                ANTIGRAVITY_HOOK_NAME,
                &["PreToolUse", "PostToolUse", "Stop"],
            );
            normalize_empty_hook_container(
                &mut normalized,
                "hooks",
                &["pre_write_code", "post_write_code"],
            );
        }
        InstallTarget::Codex | InstallTarget::Pi => {}
    }
    normalized
}

#[allow(clippy::too_many_arguments)]
fn rollback_hooks_config_file(
    scope_root: &Path,
    rel_subdirs: &[String],
    filename: &str,
    path: &Path,
    original: Option<&str>,
    record: &PathRecord,
    client: InstallTarget,
    private_mode: bool,
) -> Result<Value, CliError> {
    let Some(live_text) = read_optional_regular_utf8(path)? else {
        return Ok(json!({"path": path.display().to_string(), "action": "absent"}));
    };

    let Some((doc_without_anvil, live_mergeable)) =
        strip_anvil_hooks_from_doc(&live_text, client, record.entry.as_ref())
    else {
        return Ok(json!({
            "path": path.display().to_string(),
            "action": "skipped",
            "note": "hooks file is no longer valid JSON; left untouched",
        }));
    };
    if !live_mergeable {
        let managed_key = match client {
            InstallTarget::Antigravity => ANTIGRAVITY_HOOK_NAME,
            _ => "hooks",
        };
        return Ok(json!({
            "path": path.display().to_string(),
            "action": "skipped",
            "note": format!("key \"{managed_key}\" is no longer a JSON object; left untouched"),
        }));
    }

    // If Anvil created this file and nothing else remains -> delete cleanly.
    if record.created && original.is_none() && doc_without_anvil.is_empty() {
        verify_live_file(path, Some(&live_text))?;
        remove_regular_file_if_present(path)?;
        return Ok(json!({"path": path.display().to_string(), "action": "deleted"}));
    }

    // If pre-existing backup exists and non-Anvil contents are unchanged -> restore byte-identically.
    // Normalize empty managed event arrays and empty `"hooks"` symmetrically on both sides so
    // pre-existing `{"hooks": {}}` or `{"hooks": {"PreToolUse": []}}` take the byte-identical
    // restore path without altering the surgical `"stripped"` rewrite when user edits exist.
    if let Some(raw_bak) = original
        && let Some((bak_doc, true)) =
            strip_anvil_hooks_from_doc(raw_bak, client, record.entry.as_ref())
        && normalize_empty_managed_hooks_for_compare(&doc_without_anvil, client)
            == normalize_empty_managed_hooks_for_compare(&bak_doc, client)
    {
        write_atomic_file_under(
            scope_root,
            rel_subdirs,
            filename,
            raw_bak.as_bytes(),
            private_mode,
            FilePrecondition::AgentFile(Some(&live_text)),
        )?;
        return Ok(json!({"path": path.display().to_string(), "action": "restored"}));
    }

    let mut rewritten = serde_json::to_string_pretty(&Value::Object(doc_without_anvil))?;
    rewritten.push('\n');
    write_atomic_file_under(
        scope_root,
        rel_subdirs,
        filename,
        rewritten.as_bytes(),
        private_mode,
        FilePrecondition::AgentFile(Some(&live_text)),
    )?;
    Ok(json!({"path": path.display().to_string(), "action": "stripped"}))
}

fn apply_install_writes_locked(
    _lock: &InstallLockGuard,
    target: InstallTarget,
    project_root: &Path,
    rust_home: &Path,
    planned_writes: &[&PlannedFileWrite],
    native_plan: &NativePlan,
    now: Timestamp,
) -> Result<Vec<NativeCommandOutcome>, CliError> {
    let mut manifest = load_install_manifest(rust_home)?;
    let key = install_key(project_root, target);
    let new_native_mode = native_plan.mode_label();
    let new_native_pkg = native_plan.native_package();

    // Fail closed on conflicting mode switches or Pi package changes so an existing
    // installation's rollback identity is never silently clobbered.
    let mut merged_path_keys: Vec<String> = Vec::new();
    let existing = manifest.installs.get(&key);
    if let Some(existing_rec) = existing {
        if existing_rec.native_mode.as_deref() != new_native_mode {
            let old_label = existing_rec.native_mode.as_deref().unwrap_or("direct_json");
            let new_label = new_native_mode.unwrap_or("direct_json");
            return Err(CliError::InvalidInput(format!(
                "project already has {} installed in '{}' mode; run `anvil-rs install {} --rollback` before switching to '{}' mode",
                target.as_str(),
                old_label,
                target.as_str(),
                new_label
            )));
        }
        if existing_rec.native_package != new_native_pkg {
            return Err(CliError::InvalidInput(format!(
                "project already has pi package {:?} recorded; refusing to overwrite rollback identity — run `anvil-rs install pi --rollback` first",
                existing_rec.native_package.as_deref().unwrap_or("")
            )));
        }
        for existing_path in &existing_rec.paths {
            if !merged_path_keys.contains(existing_path) {
                merged_path_keys.push(existing_path.clone());
            }
        }
    }

    if planned_writes.iter().any(|write| {
        manifest
            .paths
            .get(write.full_path.to_string_lossy().as_ref())
            .is_some_and(|path| path.cleanup_pending || path.creation_pending)
    }) || merged_path_keys.iter().any(|path| {
        manifest
            .paths
            .get(path)
            .is_some_and(|record| record.cleanup_pending || record.creation_pending)
    }) {
        return Err(CliError::InvalidInput(
            "unfinished file operation. Run the original rollback before installing".to_owned(),
        ));
    }
    // A repeat with --no-instructions still needs its original instructions
    // for rollback. They are the only previously managed file omitted by a plan.
    for path in &merged_path_keys {
        if !planned_writes
            .iter()
            .any(|write| write.full_path == Path::new(path))
            && let Some(record) = manifest.paths.get(path)
            && let Some(backup) = record.backup.as_deref()
        {
            let instruction = project_root.join(target.instruction_filename());
            if Path::new(path) != instruction || record.kind != "instruction" {
                return Err(CliError::InvalidInput(
                    "unexpected omitted install path".to_owned(),
                ));
            }
            validate_backup_path_for_target(
                project_root,
                &instruction,
                Path::new(backup),
                TargetScope::Project,
            )?;
            read_verified_backup(record, Path::new(backup))?;
        }
    }
    let previously_owned = existing.is_some_and(|record| record.native_owned);
    if let Some(spec) = &new_native_pkg
        && !previously_owned
        && pi_package_absent_in_settings(project_root, spec) != Some(true)
    {
        return Err(CliError::InvalidInput(
            "cannot verify that the Pi package is absent. Refusing to claim an existing package for rollback".to_owned(),
        ));
    }
    let native_command = native_plan.command();
    let requested_digest = native_command
        .as_ref()
        .map(|command| serde_json::to_vec(command).map(|bytes| anvil_core::sha256_hex(&bytes)))
        .transpose()?;
    let registered = existing.and_then(|record| record.registered_command_digest.clone());
    let already_registered = requested_digest.is_some() && registered == requested_digest;
    // A Python client or editor does not share the Rust home lock.
    for write in planned_writes {
        verify_live_file(&write.full_path, write.original.as_deref())?;
        if let Some(record) = manifest
            .paths
            .get(write.full_path.to_string_lossy().as_ref())
            && let Some(backup) = record.backup.as_deref()
        {
            validate_backup_path_for_target(
                &write.scope_root,
                &write.full_path,
                Path::new(backup),
                write.scope,
            )?;
            read_verified_backup(record, Path::new(backup))?;
        }
    }
    let files_unchanged = planned_writes.iter().all(|write| {
        let path = write.full_path.to_string_lossy();
        write.action == "unchanged"
            && existing.is_some_and(|record| record.paths.iter().any(|p| p == &path))
            && manifest
                .paths
                .get(path.as_ref())
                .is_some_and(|record| record.refs.contains(&key))
    });
    if files_unchanged && (native_command.is_none() || already_registered) {
        return Ok(Vec::new());
    }
    // A different pinned binary or project root cannot silently replace a shared registration.
    for write in planned_writes {
        if write.scope == TargetScope::Home
            && let Some(record) = manifest
                .paths
                .get(write.full_path.to_string_lossy().as_ref())
            && record.entry != write.entry
            && record.refs.iter().any(|other| other != &key)
        {
            return Err(CliError::InvalidInput(
                "another project uses a different shared MCP entry. Roll it back before replacing it".to_owned(),
            ));
        }
    }
    if matches!(
        native_plan,
        NativePlan::Codex { .. } | NativePlan::AntigravityPlugin { .. }
    ) && manifest.installs.iter().any(|(other, record)| {
        *other != key
            && record.native_mode.as_deref() == new_native_mode
            && record.native_owned
            && record.registered_command_digest != requested_digest
    }) {
        return Err(CliError::InvalidInput("another project uses a different global registration; roll it back before replacing it".to_owned()));
    }

    // Preflight every destination before creating the first backup.
    let mut backups = Vec::new();
    for write in planned_writes {
        let _ = validate_scoped_target_path(
            &write.scope_root,
            &write.rel_subdirs,
            &write.filename,
            write.scope,
        )?;
        let path_str = write.full_path.display().to_string();
        let existed = write.original.is_some();
        if !existed && manifest.paths.contains_key(&path_str) {
            return Err(CliError::InvalidInput(format!(
                "managed file is missing at {path_str}. Roll back the previous installation before recreating it"
            )));
        }
        if write.kind == "instruction"
            && !manifest.paths.contains_key(&path_str)
            && let Some(text) = write.original.as_deref()
            && scan_instruction_markers(text)?.is_some()
        {
            return Err(CliError::InvalidInput(
                "untracked Anvil RS instruction block. Use the original Rust home to roll back first".to_owned(),
            ));
        }

        let rec = manifest
            .paths
            .entry(path_str.clone())
            .or_insert_with(|| PathRecord {
                created: false,
                creation_pending: !existed,
                backup: None,
                kind: write.kind.to_owned(),
                scope: write.scope.as_str().to_owned(),
                target_client: write.target_client.clone(),
                entry: write.entry.clone(),
                previous_entry: None,
                backup_digest: None,
                cleanup_pending: false,
                refs: Vec::new(),
            });

        // First-touch-wins backup for pre-existing files (never clobber the user's pristine copy).
        if !rec.created && rec.backup.is_none() && existed {
            let bak_path = first_touch_backup_path(write)?;
            backups.push((write, bak_path.clone(), path_str.clone()));
            rec.backup = Some(bak_path.display().to_string());
        }
        if !rec.refs.contains(&key) {
            rec.refs.push(key.clone());
        }
        if let Some(ref entry) = write.entry {
            if rec.entry.as_ref() != Some(entry) && write.action == "merged" {
                let live_entry = write
                    .original
                    .as_deref()
                    .and_then(|text| split_anvil_from_json_doc(text, target.mcp_top_key()))
                    .and_then(|(_, value, _)| value);
                rec.previous_entry = live_entry.filter(|live| {
                    Some(live) == rec.entry.as_ref() || Some(live) == rec.previous_entry.as_ref()
                });
            }
            rec.entry = Some(entry.clone());
        }
        if let Some(ref client) = write.target_client {
            rec.target_client = Some(client.clone());
        }
        if !merged_path_keys.contains(&path_str) {
            merged_path_keys.push(path_str);
        }
    }

    // Until the manifest owns the backups, remove only the ones we created on error.
    let mut pending_backups = Vec::new();
    for (write, backup, path) in backups {
        let (guard, digest) = create_first_touch_backup(write, backup)?;
        pending_backups.push(guard);
        let record = manifest
            .paths
            .get_mut(&path)
            .ok_or_else(|| CliError::InvalidInput("missing first-touch path record".to_owned()))?;
        record.backup_digest = Some(digest);
    }
    // Persist the recovery plan before writes. Confirm new files one at a time.
    if !merged_path_keys.is_empty() || native_command.is_some() {
        manifest.installs.insert(
            key.clone(),
            InstallRecord {
                target: target.as_str().to_owned(),
                project_root: project_root.display().to_string(),
                installed_at: now.to_rfc3339_z(),
                paths: merged_path_keys,
                native_mode: new_native_mode.map(ToOwned::to_owned),
                native_package: new_native_pkg,
                native_cwd: native_plan.native_cwd(),
                registered_command_digest: registered.clone(),
                native_owned: previously_owned,
            },
        );
        if let Some(digest) = &requested_digest {
            // Reserve enough space to persist successful registration before launching.
            let mut completed = manifest.clone();
            if let Some(record) = completed.installs.get_mut(&key) {
                record.registered_command_digest = Some(digest.clone());
            }
            check_install_size(
                &rust_home.join(INSTALL_LOG_FILENAME),
                serde_json::to_vec_pretty(&completed)?.len() + 1,
            )?;
        }
        save_install_manifest(rust_home, &manifest)?;
    }

    for guard in &mut pending_backups {
        guard.disarm();
    }
    for write in planned_writes
        .iter()
        .filter(|write| write.action != "unchanged")
    {
        write_atomic_file_under(
            &write.scope_root,
            &write.rel_subdirs,
            &write.filename,
            write.content.as_bytes(),
            write.private_mode,
            FilePrecondition::AgentFile(write.original.as_deref()),
        )?;
        if write.original.is_none() {
            let record = manifest
                .paths
                .get_mut(write.full_path.to_string_lossy().as_ref())
                .ok_or_else(|| CliError::InvalidInput("missing new file record".to_owned()))?;
            record.creation_pending = false;
            record.created = true;
            save_install_manifest(rust_home, &manifest)?;
        }
    }

    // There is at most one direct MCP file per target.
    if let Some(config) = planned_writes.iter().find(|write| write.entry.is_some())
        && let Some(record) = manifest
            .paths
            .get_mut(config.full_path.to_string_lossy().as_ref())
        && record.previous_entry.take().is_some()
    {
        save_install_manifest(rust_home, &manifest)?;
    }

    if already_registered {
        return Ok(Vec::new());
    }
    let Some((argv, cwd)) = native_command else {
        return Ok(Vec::new());
    };
    let executable = argv
        .first()
        .and_then(|program| find_executable_on_path(program));
    if executable.is_some() && registered.is_some() {
        // A partially applied replacement invalidates the repeat shortcut.
        let record = manifest
            .installs
            .get_mut(&key)
            .ok_or_else(|| CliError::InvalidInput("missing install record".to_owned()))?;
        record.registered_command_digest = None;
        save_install_manifest(rust_home, &manifest)?;
    }
    let outcome = run_resolved_native_command(&argv, cwd.as_deref(), executable.as_deref());
    if outcome.ok == Some(true) || (!outcome.ran && executable.is_some() && registered.is_some()) {
        let record = manifest
            .installs
            .get_mut(&key)
            .ok_or_else(|| CliError::InvalidInput("missing install record".to_owned()))?;
        if outcome.ran {
            record.native_owned = true;
            record.registered_command_digest = requested_digest;
        } else {
            record.registered_command_digest = registered;
        }
        save_install_manifest(rust_home, &manifest)?;
    }
    if outcome.ok == Some(false) {
        return Err(CliError::InvalidInput(format!(
            "native {} installer command failed (`{}`): {} — run `anvil-rs install {} --rollback` for managed files. Check the agent for partial changes before retrying",
            target.display_name(),
            outcome.cmd,
            outcome.detail,
            target.as_str()
        )));
    }
    Ok(vec![outcome])
}

fn handle_install_rollback(
    target: InstallTarget,
    project_root: &Path,
    home_dir: &Path,
    rust_home: &Path,
) -> Result<CommandOutput, CliError> {
    let _lock = acquire_install_lock(rust_home)?;
    let mut manifest = load_install_manifest(rust_home)?;
    let key = install_key(project_root, target);

    let Some(entry) = manifest.installs.get(&key).cloned() else {
        let note = format!(
            "nothing recorded to roll back for {} in {}",
            target.as_str(),
            project_root.display()
        );
        let data = redact_json_value(&json!({
            "target": target.as_str(),
            "write": false,
            "rollback": true,
            "project_root": project_root.display().to_string(),
            "restored": [],
            "native": [],
            "note": note,
        }));
        return Ok(CommandOutput::ok(redact_text(&note), data));
    };

    // Pre-validate the entire manifest entry (native mode/args/cwd + every recorded path,
    // allowlisted target, exact sibling `.anvil-rs-bak`, target_client, and instruction markers)
    // BEFORE mutating any file on disk or invoking any native CLI.
    if let Some(ref native_mode) = entry.native_mode {
        match native_mode.as_str() {
            "codex" | "antigravity" => {}
            "claude-code" => {
                if let Some(ref raw_cwd) = entry.native_cwd {
                    validate_recorded_native_cwd(raw_cwd, project_root)?;
                }
            }
            "pi" => {
                if let Some(ref raw_cwd) = entry.native_cwd {
                    validate_recorded_native_cwd(raw_cwd, project_root)?;
                }
                if let Some(ref spec) = entry.native_package
                    && !spec.is_empty()
                {
                    let _ = validate_package_spec(spec)?;
                }
            }
            other => {
                return Err(CliError::InvalidInput(format!(
                    "invalid recorded native_mode {:?} in install manifest",
                    redact_text(other)
                )));
            }
        }
    }

    let mut verified_backups = BTreeMap::new();
    for path_str in &entry.paths {
        let Some(rec) = manifest.paths.get(path_str) else {
            continue;
        };
        let scope = parse_target_scope(&rec.scope)?;
        if !matches!(rec.kind.as_str(), "config" | "instruction" | "hooks") {
            return Err(CliError::InvalidInput(format!(
                "invalid recorded path kind {:?} in install manifest",
                redact_text(&rec.kind)
            )));
        }
        if let Some(ref client_str) = rec.target_client {
            let _ = InstallTarget::parse(client_str)?;
        }
        let scope_root = match scope {
            TargetScope::Home => home_dir,
            TargetScope::Project => project_root,
        };
        let target_path = PathBuf::from(path_str);
        let (rel_subdirs, filename) =
            decompose_and_validate_existing_scoped_path(scope_root, &target_path, scope)?;
        if !is_allowed_anvil_install_target(scope, &rec.kind, &rel_subdirs, &filename) {
            return Err(CliError::InvalidInput(format!(
                "refusing rollback of non-Anvil recorded target path: {}",
                target_path.display()
            )));
        }
        if let Some(ref bp) = rec.backup {
            validate_backup_path_for_target(scope_root, &target_path, Path::new(bp), scope)?;
            if let Some(contents) = read_verified_backup(rec, Path::new(bp))? {
                verified_backups.insert(path_str, contents);
            }
        }
        if rec.cleanup_pending || rec.creation_pending {
            continue;
        }
        let has_other_refs = rec.refs.iter().any(|r| r.as_str() != key.as_str());
        if !has_other_refs
            && rec.kind == "instruction"
            && let Some(existing) = read_optional_regular_utf8(&target_path)?
        {
            let _ = strip_instruction_block(&existing)?;
        }
    }

    // Undo file-side footprint now that all fail-closed validations succeeded.
    let mut restored_items = Vec::new();
    let mut paths_to_drop = Vec::new();
    let mut backups_to_remove = Vec::new();
    let mut pending_paths = Vec::new();

    for path_str in &entry.paths {
        let Some(rec) = manifest.paths.get_mut(path_str) else {
            restored_items.push(json!({"path": path_str, "action": "absent"}));
            continue;
        };

        let remaining_refs: Vec<String> = rec
            .refs
            .iter()
            .filter(|r| r.as_str() != key.as_str())
            .cloned()
            .collect();
        if !remaining_refs.is_empty() {
            rec.refs = remaining_refs;
            restored_items.push(json!({"path": path_str, "action": "kept (shared)"}));
            continue;
        }

        let scope = parse_target_scope(&rec.scope)?;
        let scope_root = match scope {
            TargetScope::Home => home_dir,
            TargetScope::Project => project_root,
        };
        let target_path = PathBuf::from(path_str);
        let (rel_subdirs, filename) =
            decompose_and_validate_existing_scoped_path(scope_root, &target_path, scope)?;

        let bak_path = rec.backup.as_deref().map(PathBuf::from);
        if let Some(ref bp) = bak_path {
            validate_backup_path_for_target(scope_root, &target_path, bp, scope)?;
        }

        if rec.cleanup_pending
            && let Some(backup) = &bak_path
        {
            backups_to_remove.push((path_str.clone(), backup.clone()));
            continue;
        }
        if rec.creation_pending {
            // A concurrent creator may have won the exclusive publication race.
            // Leave its file alone, including a byte-identical registration.
            restored_items.push(json!({"path": path_str, "action": "skipped",
                "note":"File creation was never confirmed. Inspect any live file and backup before reinstalling"}));
            paths_to_drop.push(path_str.clone());
            continue;
        }
        // Only use the exact contents verified during preflight.
        let original = verified_backups.remove(path_str);
        if bak_path.is_some() && original.is_none() {
            return Err(CliError::InvalidInput(
                "missing verified rollback contents".to_owned(),
            ));
        }
        let outcome = if rec.kind == "instruction" {
            rollback_instruction_file(scope_root, &rel_subdirs, &filename, &target_path, original)?
        } else if rec.kind == "hooks" {
            let client = rec
                .target_client
                .as_deref()
                .map(InstallTarget::parse)
                .transpose()?
                .unwrap_or(target);
            rollback_hooks_config_file(
                scope_root,
                &rel_subdirs,
                &filename,
                &target_path,
                original.as_deref(),
                rec,
                client,
                scope == TargetScope::Home,
            )?
        } else {
            let client = rec
                .target_client
                .as_deref()
                .map(InstallTarget::parse)
                .transpose()?
                .unwrap_or(target);
            rollback_json_config_file(
                scope_root,
                &rel_subdirs,
                &filename,
                &target_path,
                original.as_deref(),
                rec,
                client,
                scope == TargetScope::Home,
            )?
        };

        if matches!(rec.kind.as_str(), "config" | "hooks") && outcome["action"] == "skipped" {
            pending_paths.push(path_str.clone());
        } else if let Some(backup) = bak_path {
            rec.cleanup_pending = true;
            rec.entry = None;
            rec.previous_entry = None;
            backups_to_remove.push((path_str.clone(), backup));
        } else {
            paths_to_drop.push(path_str.clone());
        }
        restored_items.push(outcome);
    }

    for p in paths_to_drop {
        manifest.paths.remove(&p);
    }

    // Native harness rollback with cross-project refcounting for global harnesses.
    let mut native_results = Vec::new();
    let mut note: Option<String> = None;
    let mut keep_install_record = false;

    if entry.native_mode.is_some() && !entry.native_owned {
        note = Some("No successful registration recorded. Check the agent for partial changes. No native removal attempted".to_owned());
    }
    if let Some(ref native_mode) = entry.native_mode
        && entry.native_owned
    {
        let other_projects_use_mode = manifest.installs.iter().any(|(k, r)| {
            k != &key && r.native_owned && r.native_mode.as_deref() == Some(native_mode.as_str())
        });

        match native_mode.as_str() {
            "codex" => {
                if other_projects_use_mode {
                    note = Some(
                        "kept global Codex MCP registration — another project still uses it"
                            .to_owned(),
                    );
                } else {
                    let argv = vec![
                        "codex".to_owned(),
                        "mcp".to_owned(),
                        "remove".to_owned(),
                        ANVIL_MCP_SERVER_ID.to_owned(),
                    ];
                    let outcome = run_native_cli_command(&argv, None);
                    if !outcome.ran || outcome.ok != Some(true) {
                        keep_install_record = true;
                        note = Some(format!(
                            "codex MCP removal did not complete ({}); install record preserved — re-run `anvil-rs install codex --rollback` once resolved",
                            if outcome.detail.is_empty() {
                                "command failed"
                            } else {
                                outcome.detail.as_str()
                            }
                        ));
                    }
                    native_results.push(outcome);
                }
            }
            "antigravity" => {
                if other_projects_use_mode {
                    note = Some(
                        "kept global Antigravity plugin registration — another project still uses it"
                            .to_owned(),
                    );
                } else {
                    let argv = vec![
                        "agy".to_owned(),
                        "plugin".to_owned(),
                        "uninstall".to_owned(),
                        ANVIL_MCP_SERVER_ID.to_owned(),
                    ];
                    let outcome = run_native_cli_command(&argv, None);
                    if !outcome.ran || outcome.ok != Some(true) {
                        keep_install_record = true;
                        note = Some(format!(
                            "antigravity plugin removal did not complete ({}); install record preserved — re-run `anvil-rs install antigravity --rollback` once resolved",
                            if outcome.detail.is_empty() {
                                "command failed"
                            } else {
                                outcome.detail.as_str()
                            }
                        ));
                    }
                    native_results.push(outcome);
                }
            }
            "claude-code" => {
                let argv = vec![
                    "claude".to_owned(),
                    "mcp".to_owned(),
                    "remove".to_owned(),
                    "--scope".to_owned(),
                    "project".to_owned(),
                    ANVIL_MCP_SERVER_ID.to_owned(),
                ];
                let outcome = run_native_cli_command(&argv, Some(project_root));
                if !outcome.ran || outcome.ok != Some(true) {
                    keep_install_record = true;
                    note = Some(format!(
                        "claude-code MCP removal did not complete ({}); install record preserved — re-run `anvil-rs install claude-code --rollback` once resolved",
                        if outcome.detail.is_empty() {
                            "command failed"
                        } else {
                            outcome.detail.as_str()
                        }
                    ));
                }
                native_results.push(outcome);
            }
            "pi" => match entry.native_package.as_deref() {
                None | Some("") => {
                    keep_install_record = true;
                    note = Some(
                            "no recorded pi package identity — resolve manually and run `pi remove -l <spec>`; install record preserved"
                                .to_owned(),
                        );
                }
                Some(spec) => {
                    let valid_spec = validate_package_spec(spec)?;
                    let argv = vec![
                        "pi".to_owned(),
                        "remove".to_owned(),
                        "-l".to_owned(),
                        valid_spec.clone(),
                    ];
                    let outcome = run_native_cli_command(&argv, Some(project_root));
                    let attempted = outcome.ran;
                    let cli_ok = outcome.ok == Some(true);
                    native_results.push(outcome);

                    if !attempted {
                        keep_install_record = true;
                        note = Some(
                                "pi CLI not on PATH — install record preserved; re-run rollback once `pi` is available"
                                    .to_owned(),
                            );
                    } else {
                        match pi_package_absent_in_settings(project_root, &valid_spec) {
                            Some(true) => {
                                if !cli_ok {
                                    note = Some(
                                            "pi remove exited non-zero, but persisted .pi/settings.json no longer lists the package — record cleared"
                                                .to_owned(),
                                        );
                                }
                            }
                            Some(false) => {
                                keep_install_record = true;
                                note = Some(format!(
                                    "persisted {} still lists pi package {valid_spec:?} — install record preserved",
                                    project_root.join(".pi/settings.json").display()
                                ));
                            }
                            None => {
                                keep_install_record = true;
                                note = Some(format!(
                                    "could not verify persisted removal in {} — install record preserved",
                                    project_root.join(".pi/settings.json").display()
                                ));
                            }
                        }
                    }
                }
            },
            _ => {}
        }
    }

    // Commit completed operations before unlinking their backups. A retry can
    // finish cleanup even if the process stopped after removing just one file.
    let mut kept = entry;
    kept.paths = pending_paths;
    kept.native_owned = keep_install_record;
    kept.registered_command_digest = None;
    if !backups_to_remove.is_empty() {
        let mut cleanup = kept.clone();
        cleanup
            .paths
            .extend(backups_to_remove.iter().map(|(path, _)| path.clone()));
        manifest.installs.insert(key.clone(), cleanup);
        save_install_manifest(rust_home, &manifest)?;
        for (path, backup) in backups_to_remove {
            let record = manifest.paths.get(&path).ok_or_else(|| {
                CliError::InvalidInput("missing backup cleanup record".to_owned())
            })?;
            if read_verified_backup(record, &backup)?.is_some() {
                remove_regular_file_if_present(&backup)?;
            }
            manifest.paths.remove(&path);
        }
    }
    keep_install_record |= !kept.paths.is_empty();
    if keep_install_record {
        manifest.installs.insert(key, kept);
    } else {
        manifest.installs.remove(&key);
    }
    save_install_manifest(rust_home, &manifest)?;

    let mut lines = Vec::new();
    lines.push(format!(
        "anvil-rs install {} --rollback ({}):",
        target.as_str(),
        project_root.display()
    ));
    for item in &restored_items {
        let action = item["action"].as_str().unwrap_or("unknown");
        let path = item["path"].as_str().unwrap_or("");
        lines.push(format!("  {action}: {path}"));
        if let Some(item_note) = item["note"].as_str() {
            lines.push(format!("    {item_note}"));
        }
    }
    for outcome in &native_results {
        let status = match (outcome.ran, outcome.ok) {
            (false, _) => "run manually",
            (true, Some(true)) => "ran ok",
            (true, Some(false)) => "ran failed",
            (true, None) => "ran",
        };
        lines.push(format!("  native [{status}]: {}", outcome.cmd));
    }
    if let Some(ref n) = note {
        lines.push(format!("  note: {n}"));
    }

    let data = redact_json_value(&json!({
        "target": target.as_str(),
        "write": false,
        "rollback": true,
        "project_root": project_root.display().to_string(),
        "record_preserved": keep_install_record,
        "restored": restored_items,
        "native": native_results,
        "note": note,
    }));

    Ok(CommandOutput::ok(redact_text(&lines.join("\n")), data))
}

fn display_action(action: &str, write: bool) -> String {
    if write {
        action.to_owned()
    } else {
        match action {
            "wrote" => "would write".to_owned(),
            "merged" => "would merge".to_owned(),
            other => other.to_owned(),
        }
    }
}

// ---------------------------------------------------------------------------
// Marker-based instruction splice & rollback (fence-aware, fail-closed)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MarkerSpan {
    /// Byte offset of the start of the `BEGIN` marker line.
    start: usize,
    /// Byte offset of the end of the `END` marker line (excluding trailing `\r\n`/`\n`).
    end_no_eol: usize,
    /// Byte offset immediately after the `END` marker line's trailing newline (or EOF).
    end_with_eol: usize,
}

/// Detect whether a trimmed-up-to-3-spaces Markdown line opens a fenced code block (CommonMark).
fn parse_opening_fence(line: &str) -> Option<(char, usize)> {
    let trimmed = strip_up_to_three_leading_spaces(line);
    let mut chars = trimmed.chars();
    let first = chars.next()?;
    if first != '`' && first != '~' {
        return None;
    }
    let count = trimmed.chars().take_while(|&c| c == first).count();
    if count < 3 {
        return None;
    }
    let info = &trimmed[count..];
    // Per CommonMark, backtick fence info strings cannot contain backticks.
    if first == '`' && info.contains('`') {
        return None;
    }
    Some((first, count))
}

/// Detect whether a Markdown line closes an active fenced code block `(fence_ch, fence_len)`.
fn is_closing_fence(line: &str, fence_ch: char, fence_len: usize) -> bool {
    let trimmed = strip_up_to_three_leading_spaces(line);
    let count = trimmed.chars().take_while(|&c| c == fence_ch).count();
    if count < fence_len {
        return false;
    }
    trimmed[count..].chars().all(|c| c == ' ' || c == '\t')
}

fn strip_up_to_three_leading_spaces(line: &str) -> &str {
    let mut idx = 0;
    for b in line.bytes().take(3) {
        if b == b' ' {
            idx += 1;
        } else {
            break;
        }
    }
    &line[idx..]
}

/// Scan an instruction file linearly for Anvil's managed block while tracking Markdown code fences.
///
/// Fails closed on:
/// - Any Anvil marker inside a backtick or tilde fenced code block.
/// - Any indented (`>= 4` spaces or tab), inline, partial, malformed, or legacy marker line.
/// - Any stray `BEGIN` without `END`, stray `END` without `BEGIN`, or nested `BEGIN`.
/// - Multiple (`> 1`) managed blocks in the same file.
fn scan_instruction_markers(text: &str) -> Result<Option<MarkerSpan>, CliError> {
    let mut active_fence: Option<(char, usize)> = None;
    let mut active_begin: Option<(usize, usize)> = None;
    let mut spans: Vec<MarkerSpan> = Vec::new();

    let mut offset = 0usize;
    let mut line_no = 0usize;
    for raw_line in text.split_inclusive('\n') {
        line_no += 1;
        let line_start = offset;
        let line_end_with_eol = offset + raw_line.len();
        offset = line_end_with_eol;

        let line_no_eol = raw_line
            .strip_suffix("\r\n")
            .or_else(|| raw_line.strip_suffix('\n'))
            .unwrap_or(raw_line);
        let line_end_no_eol = line_start + line_no_eol.len();

        let has_marker_token =
            line_no_eol.contains(BEGIN_MARKER_TOKEN) || line_no_eol.contains(END_MARKER_TOKEN);

        if let Some((fence_ch, fence_len)) = active_fence {
            if is_closing_fence(line_no_eol, fence_ch, fence_len) {
                active_fence = None;
                continue;
            }
            if has_marker_token {
                return Err(CliError::InvalidInput(format!(
                    "instruction file contains a code-fenced Anvil marker on line {line_no}; remove or relocate it before running install/rollback"
                )));
            }
            continue;
        }

        if let Some(fence) = parse_opening_fence(line_no_eol) {
            active_fence = Some(fence);
            if has_marker_token {
                return Err(CliError::InvalidInput(format!(
                    "instruction file contains a code-fenced Anvil marker on line {line_no}; remove or relocate it before running install/rollback"
                )));
            }
            continue;
        }

        if !has_marker_token {
            continue;
        }

        // Only unindented standalone canonical marker lines qualify as managed block boundaries.
        let trimmed_end = line_no_eol.trim_end_matches([' ', '\t']);
        if trimmed_end == INSTRUCTION_BLOCK_BEGIN {
            if let Some((_, prev_line)) = active_begin {
                return Err(CliError::InvalidInput(format!(
                    "instruction file contains duplicate/nested Anvil BEGIN markers on lines {prev_line} and {line_no}; clean up markers before re-running"
                )));
            }
            active_begin = Some((line_start, line_no));
        } else if trimmed_end == INSTRUCTION_BLOCK_END {
            let Some((begin_start, _)) = active_begin.take() else {
                return Err(CliError::InvalidInput(format!(
                    "instruction file contains a stray unmatched Anvil END marker on line {line_no}; clean up markers before re-running"
                )));
            };
            spans.push(MarkerSpan {
                start: begin_start,
                end_no_eol: line_end_no_eol,
                end_with_eol: line_end_with_eol,
            });
        } else {
            return Err(CliError::InvalidInput(format!(
                "instruction file contains a stray, indented, or malformed Anvil marker on line {line_no}; clean up markers before re-running"
            )));
        }
    }

    if active_fence.is_some() {
        return Err(CliError::InvalidInput(
            "instruction file ends inside an unclosed Markdown code fence; close the fence before running install/rollback"
                .to_owned(),
        ));
    }

    // Handle the case where `text` is non-empty and ends without a trailing `\n` — already covered
    // by `split_inclusive('\n')` which yields the final non-`\n`-terminated slice too.
    if let Some((_, open_line)) = active_begin {
        return Err(CliError::InvalidInput(format!(
            "instruction file contains an unclosed stray Anvil BEGIN marker on line {open_line}; clean up markers before re-running"
        )));
    }

    if spans.len() > 1 {
        return Err(CliError::InvalidInput(format!(
            "instruction file contains {} duplicate Anvil managed blocks; keep at most one before re-running",
            spans.len()
        )));
    }

    Ok(spans.into_iter().next())
}

/// Splice Anvil's managed instruction block into an optional existing instruction file,
/// preserving surrounding user prose and LF/CRLF line endings while rejecting stray,
/// duplicate, or code-fenced markers.
pub fn splice_instruction_block(existing: Option<&str>, body: &str) -> Result<String, CliError> {
    if body.contains(BEGIN_MARKER_TOKEN) || body.contains(END_MARKER_TOKEN) {
        return Err(CliError::InvalidInput(
            "instruction payload cannot contain Anvil block markers".to_owned(),
        ));
    }

    let Some(existing_text) = existing else {
        let normalized_body = body.trim().replace("\r\n", "\n");
        return Ok(format!(
            "{INSTRUCTION_BLOCK_BEGIN}\n{normalized_body}\n{INSTRUCTION_BLOCK_END}\n"
        ));
    };

    let eol = if existing_text.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let normalized_body = body.trim().replace("\r\n", "\n").replace('\n', eol);
    let block_no_eol =
        format!("{INSTRUCTION_BLOCK_BEGIN}{eol}{normalized_body}{eol}{INSTRUCTION_BLOCK_END}");

    match scan_instruction_markers(existing_text)? {
        Some(span) => {
            let mut out = String::with_capacity(existing_text.len() + block_no_eol.len());
            out.push_str(&existing_text[..span.start]);
            out.push_str(&block_no_eol);
            out.push_str(&existing_text[span.end_no_eol..]);
            Ok(out)
        }
        None => {
            let trimmed_prefix = existing_text.trim_end_matches(['\r', '\n']);
            if trimmed_prefix.is_empty() {
                Ok(format!("{block_no_eol}{eol}"))
            } else {
                Ok(format!("{trimmed_prefix}{eol}{eol}{block_no_eol}{eol}"))
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstructionStripOutcome {
    /// File held only Anvil's managed block -> delete file cleanly.
    DeleteFile,
    /// Managed block removed; write remaining preserved user prose.
    Updated(String),
    /// No managed block found; leave file untouched.
    Unchanged,
}

/// Surgically strip Anvil's managed block from an instruction file while preserving surrounding
/// user prose (before and after the block) and LF/CRLF line endings, rejecting stray,
/// duplicate, or code-fenced markers fail-closed.
pub fn strip_instruction_block(existing_text: &str) -> Result<InstructionStripOutcome, CliError> {
    let Some(span) = scan_instruction_markers(existing_text)? else {
        return Ok(InstructionStripOutcome::Unchanged);
    };

    let eol = if existing_text.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let before = &existing_text[..span.start];
    let after = &existing_text[span.end_with_eol..];

    if after.trim().is_empty() {
        let cleaned_before = before.trim_end_matches(['\r', '\n']);
        if cleaned_before.is_empty() {
            return Ok(InstructionStripOutcome::DeleteFile);
        }
        return Ok(InstructionStripOutcome::Updated(format!(
            "{cleaned_before}{eol}"
        )));
    }

    if before.trim().is_empty() {
        let cleaned_after = after.trim_start_matches(['\r', '\n']);
        if cleaned_after.is_empty() {
            return Ok(InstructionStripOutcome::DeleteFile);
        }
        return Ok(InstructionStripOutcome::Updated(cleaned_after.to_owned()));
    }

    // Block was mid-file: rejoin before and after cleanly without losing user prose,
    // collapsing only a redundant blank separator line left by the splice seam.
    let double_eol = format!("{eol}{eol}");
    let adjusted_after = if before.ends_with(&double_eol) {
        after
            .strip_prefix("\r\n")
            .or_else(|| after.strip_prefix('\n'))
            .unwrap_or(after)
    } else {
        after
    };
    let combined = format!("{before}{adjusted_after}");
    if combined.trim().is_empty() {
        Ok(InstructionStripOutcome::DeleteFile)
    } else {
        Ok(InstructionStripOutcome::Updated(combined))
    }
}

fn rollback_instruction_file(
    scope_root: &Path,
    rel_subdirs: &[String],
    filename: &str,
    path: &Path,
    original: Option<String>,
) -> Result<Value, CliError> {
    let Some(existing) = read_optional_regular_utf8(path)? else {
        return Ok(json!({"path": path.display().to_string(), "action": "absent"}));
    };

    // Preserve empty files, missing final newlines and extra spacing byte for byte.
    // Only restore the original when no edits outside our block would be lost.
    let mut outcome = strip_instruction_block(&existing)?;
    if let Some(original) = original
        && scan_instruction_markers(&original)?.is_none()
        && splice_instruction_block(Some(&original), ANVIL_INSTRUCTION_BODY)? == existing
    {
        outcome = InstructionStripOutcome::Updated(original);
    }
    let (action, note) = match outcome {
        InstructionStripOutcome::DeleteFile => {
            verify_live_file(path, Some(&existing))?;
            remove_regular_file_if_present(path)?;
            ("deleted", None)
        }
        InstructionStripOutcome::Updated(remaining) => {
            write_atomic_file_under(
                scope_root,
                rel_subdirs,
                filename,
                remaining.as_bytes(),
                false,
                FilePrecondition::AgentFile(Some(&existing)),
            )?;
            ("stripped", None)
        }
        InstructionStripOutcome::Unchanged => (
            "skipped",
            Some("no managed Anvil block found; left user file untouched"),
        ),
    };

    let mut obj = Map::new();
    obj.insert("path".to_owned(), Value::String(path.display().to_string()));
    obj.insert("action".to_owned(), Value::String(action.to_owned()));
    if let Some(n) = note {
        obj.insert("note".to_owned(), Value::String(n.to_owned()));
    }
    Ok(Value::Object(obj))
}

// ---------------------------------------------------------------------------
// Strict unique-key JSON parser, merge, and surgical rollback
// ---------------------------------------------------------------------------

struct StrictUniqueJson(Value);

impl<'de> Deserialize<'de> for StrictUniqueJson {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StrictVisitor;

        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = Value;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a valid JSON value with unique object keys")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(Value::Bool(v))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(Value::Number(Number::from(v)))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(Value::Number(Number::from(v)))
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Number::from_f64(v)
                    .map(Value::Number)
                    .ok_or_else(|| E::custom("non-finite JSON number"))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(Value::String(v.to_owned()))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(Value::String(v))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(Value::Null)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(Value::Null)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut out = Vec::new();
                while let Some(elem) = seq.next_element::<StrictUniqueJson>()? {
                    out.push(elem.0);
                }
                Ok(Value::Array(out))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut out = Map::new();
                let mut seen = BTreeSet::new();
                while let Some((k, v)) = map.next_entry::<String, StrictUniqueJson>()? {
                    if !seen.insert(k.clone()) {
                        return Err(de::Error::custom(format!("duplicate JSON key {k:?}")));
                    }
                    out.insert(k, v.0);
                }
                Ok(Value::Object(out))
            }
        }

        deserializer.deserialize_any(StrictVisitor).map(Self)
    }
}

fn parse_strict_json_object(
    text: &str,
    path: &Path,
    target: InstallTarget,
) -> Result<Map<String, Value>, CliError> {
    if text.trim().is_empty() {
        return Ok(Map::new());
    }
    let parsed: StrictUniqueJson = serde_json::from_str(text).map_err(|err| {
        CliError::InvalidInput(format!(
            "{} is not mergeable plain JSON ({err}); fix the {} configuration before retrying",
            path.display(),
            target.as_str()
        ))
    })?;
    match parsed.0 {
        Value::Object(map) => Ok(map),
        _ => Err(CliError::InvalidInput(format!(
            "{} does not hold a top-level JSON object; fix the {} configuration before retrying",
            path.display(),
            target.as_str()
        ))),
    }
}

fn merge_json_mcp_config(
    path: &Path,
    existing_text: Option<&str>,
    target: InstallTarget,
    spec: &McpServerSpec,
) -> Result<String, CliError> {
    let top_key = target.mcp_top_key();
    let mut doc = match existing_text {
        None => Map::new(),
        Some(text) => parse_strict_json_object(text, path, target)?,
    };

    let mut servers = match doc.remove(top_key) {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(map)) => map,
        Some(_) => {
            return Err(CliError::InvalidInput(format!(
                "key {top_key:?} in {} is not a JSON object; refusing to overwrite — fix the {} configuration before retrying",
                path.display(),
                target.as_str()
            )));
        }
    };

    servers.insert(ANVIL_MCP_SERVER_ID.to_owned(), spec.to_json_entry());
    doc.insert(top_key.to_owned(), Value::Object(servers));

    let mut out = serde_json::to_string_pretty(&Value::Object(doc))?;
    out.push('\n');
    Ok(out)
}

fn split_anvil_from_json_doc(
    text: &str,
    top_key: &str,
) -> Option<(Map<String, Value>, Option<Value>, bool)> {
    let val = if text.trim().is_empty() {
        Value::Object(Map::new())
    } else {
        serde_json::from_str::<StrictUniqueJson>(text).ok()?.0
    };
    let mut doc = match val {
        Value::Object(map) => map,
        _ => return None,
    };
    let (entry, mergeable) = match doc.get_mut(top_key) {
        None => (None, true),
        Some(Value::Null) => {
            doc.remove(top_key);
            (None, true)
        }
        Some(Value::Object(servers)) => {
            let removed = servers.remove(ANVIL_MCP_SERVER_ID);
            if servers.is_empty() {
                doc.remove(top_key);
            }
            (removed, true)
        }
        Some(_) => (None, false),
    };
    Some((doc, entry, mergeable))
}

#[allow(clippy::too_many_arguments)]
fn rollback_json_config_file(
    scope_root: &Path,
    rel_subdirs: &[String],
    filename: &str,
    path: &Path,
    original: Option<&str>,
    record: &PathRecord,
    client: InstallTarget,
    private_mode: bool,
) -> Result<Value, CliError> {
    let top_key = client.mcp_top_key();
    let Some(live_text) = read_optional_regular_utf8(path)? else {
        return Ok(json!({"path": path.display().to_string(), "action": "absent"}));
    };

    let bak_path = record.backup.as_deref().map(Path::new);
    let created_by_anvil = record.created;
    let installed_entry = record.entry.as_ref();
    let previous_entry = record.previous_entry.as_ref();

    // If the live file is empty/blank and we have a backup, restore the backup byte-for-byte.
    if live_text.trim().is_empty()
        && let Some(raw_bak) = original
    {
        write_atomic_file_under(
            scope_root,
            rel_subdirs,
            filename,
            raw_bak.as_bytes(),
            private_mode,
            FilePrecondition::AgentFile(Some(&live_text)),
        )?;
        return Ok(json!({"path": path.display().to_string(), "action": "restored"}));
    }

    let Some((mut doc_without_anvil, live_entry, live_mergeable)) =
        split_anvil_from_json_doc(&live_text, top_key)
    else {
        let note = match bak_path {
            Some(bp) => format!(
                "file is no longer valid JSON; left untouched and kept backup at {}",
                bp.display()
            ),
            None => "file is no longer valid JSON; left untouched".to_owned(),
        };
        return Ok(json!({
            "path": path.display().to_string(),
            "action": "skipped",
            "note": note,
        }));
    };

    if !live_mergeable {
        let note = match bak_path {
            Some(bp) => format!(
                "key {top_key:?} is no longer a JSON object; left file untouched and kept backup at {}",
                bp.display()
            ),
            None => format!("key {top_key:?} is no longer a JSON object; left file untouched"),
        };
        return Ok(json!({
            "path": path.display().to_string(),
            "action": "skipped",
            "note": note,
        }));
    }

    if created_by_anvil && original.is_none() && live_entry.is_none() {
        // The first attempt may already have removed our entry while retaining siblings.
        return Ok(json!({"path": path.display().to_string(), "action":"absent"}));
    }
    if live_entry.as_ref() != installed_entry
        && !(previous_entry.is_some() && live_entry.as_ref() == previous_entry)
    {
        // A previous rollback may have restored the entry and preserved sibling edits
        // before a later file operation failed.
        if original
            .and_then(|text| split_anvil_from_json_doc(text, top_key))
            .is_some_and(|(_, original, mergeable)| mergeable && original == live_entry)
        {
            return Ok(json!({"path":path.display().to_string(), "action":"restored"}));
        }
        return Ok(
            json!({"path": path.display().to_string(), "action": "skipped",
            "note": "MCP entry edited after installation. Preserved the file and any backup"}),
        );
    }

    // Case 1: Anvil created this file and nothing else remains -> delete cleanly.
    if created_by_anvil && original.is_none() && doc_without_anvil.is_empty() {
        verify_live_file(path, Some(&live_text))?;
        remove_regular_file_if_present(path)?;
        return Ok(json!({"path": path.display().to_string(), "action": "deleted"}));
    }

    // Case 2: Pre-existing backup exists; check whether user made post-install edits.
    let mut note: Option<String> = None;
    if let Some(raw_bak) = original {
        let bak_split = split_anvil_from_json_doc(raw_bak, top_key);
        if let Some((bak_doc, bak_entry, bak_mergeable)) = bak_split {
            let unchanged = bak_mergeable && doc_without_anvil == bak_doc;
            if unchanged {
                write_atomic_file_under(
                    scope_root,
                    rel_subdirs,
                    filename,
                    raw_bak.as_bytes(),
                    private_mode,
                    FilePrecondition::AgentFile(Some(&live_text)),
                )?;
                return Ok(json!({"path": path.display().to_string(), "action": "restored"}));
            }
            if !bak_mergeable {
                return Err(CliError::InvalidInput(
                    "cannot merge recorded MCP backup".to_owned(),
                ));
            }
            if let Some(user_prev_entry) = bak_entry {
                let servers = doc_without_anvil
                    .entry(top_key.to_owned())
                    .or_insert_with(|| Value::Object(Map::new()));
                if let Some(obj) = servers.as_object_mut() {
                    obj.insert(ANVIL_MCP_SERVER_ID.to_owned(), user_prev_entry);
                }
                note = Some(format!(
                    "restored user's pre-install `{ANVIL_MCP_SERVER_ID}` entry while preserving later edits"
                ));
            }
        } else {
            return Err(CliError::InvalidInput(
                "invalid recorded MCP backup".to_owned(),
            ));
        }
    }

    let mut rewritten = serde_json::to_string_pretty(&Value::Object(doc_without_anvil))?;
    rewritten.push('\n');
    write_atomic_file_under(
        scope_root,
        rel_subdirs,
        filename,
        rewritten.as_bytes(),
        private_mode,
        FilePrecondition::AgentFile(Some(&live_text)),
    )?;

    let mut out = Map::new();
    out.insert("path".to_owned(), Value::String(path.display().to_string()));
    out.insert("action".to_owned(), Value::String("stripped".to_owned()));
    if let Some(n) = note {
        out.insert("note".to_owned(), Value::String(n));
    }
    Ok(Value::Object(out))
}

// ---------------------------------------------------------------------------
// Path, binary, package, and symlink-safe atomic filesystem helpers
// ---------------------------------------------------------------------------

fn reject_python_state(path: &Path) -> Result<(), CliError> {
    if anvil_store::path_has_legacy_dot_anvil_component(path) {
        return Err(CliError::InvalidInput(
            "install paths must be outside Python Anvil state".to_owned(),
        ));
    }
    Ok(())
}

fn resolve_anvil_binary_path(override_bin: Option<&Path>) -> Result<PathBuf, CliError> {
    if let Some(raw) = override_bin {
        reject_python_state(raw)?;
        let raw_str = raw.to_string_lossy();
        if raw_str.trim().is_empty()
            || raw_str.chars().any(|c| c.is_control())
            || contains_secret_literal(&raw_str)
        {
            return Err(CliError::InvalidInput(
                "invalid --binary path (cannot be empty, contain control characters, or embed secrets)"
                    .to_owned(),
            ));
        }
        if raw.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(CliError::InvalidInput(
                "binary path cannot contain '..' traversal segments".to_owned(),
            ));
        }
        if !raw.is_absolute() {
            return Err(CliError::InvalidInput(format!(
                "binary path must be absolute to prevent non-login daemon ENOENT: {}",
                raw.display()
            )));
        }
        return match fs::symlink_metadata(raw) {
            Ok(_) => match fs::metadata(raw) {
                Ok(meta) => {
                    if !meta.is_file() {
                        return Err(CliError::InvalidInput(format!(
                            "binary path does not point to a regular executable file: {}",
                            raw.display()
                        )));
                    }
                    Ok(anvil_core::canonicalize_local_path(raw)?)
                }
                Err(err) if err.kind() == ErrorKind::NotFound => Err(CliError::InvalidInput(
                    format!("binary path is a dangling symlink: {}", raw.display()),
                )),
                Err(err) => Err(CliError::Io(err)),
            },
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(raw.to_path_buf()),
            Err(err) => Err(CliError::Io(err)),
        };
    }

    let current = std::env::current_exe().map_err(|err| {
        CliError::InvalidInput(format!(
            "unable to resolve current anvil-rs executable path: {err}"
        ))
    })?;
    let resolved = anvil_core::canonicalize_local_path(&current).unwrap_or(current);
    if !resolved.is_absolute() {
        return Err(CliError::InvalidInput(format!(
            "resolved anvil-rs executable path is not absolute: {}",
            resolved.display()
        )));
    }
    Ok(resolved)
}

fn resolve_project_root(raw: &Path) -> Result<PathBuf, CliError> {
    reject_python_state(raw)?;
    let raw_str = raw.to_string_lossy();
    if raw_str.trim().is_empty()
        || raw_str.chars().any(|c| c.is_control())
        || contains_secret_literal(&raw_str)
    {
        return Err(CliError::InvalidInput(
            "invalid project root path".to_owned(),
        ));
    }
    let canon = anvil_core::canonicalize_local_path(raw).map_err(|err| {
        CliError::InvalidInput(format!(
            "project root {} does not exist or cannot be resolved: {err}",
            raw.display()
        ))
    })?;
    if !canon.is_dir() {
        return Err(CliError::InvalidInput(format!(
            "project root is not a directory: {}",
            canon.display()
        )));
    }
    reject_python_state(&canon)?;
    Ok(canon)
}

fn resolve_home_dir() -> Result<PathBuf, CliError> {
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
        .ok_or_else(|| {
            CliError::InvalidInput(
                "HOME (or USERPROFILE) is not set; cannot locate user config directory".to_owned(),
            )
        })?;
    let home_path = PathBuf::from(home);
    reject_python_state(&home_path)?;
    let canon = anvil_core::canonicalize_local_path(&home_path).map_err(|err| {
        CliError::InvalidInput(format!(
            "HOME directory {} does not exist or cannot be resolved: {err}",
            home_path.display()
        ))
    })?;
    if !canon.is_dir() {
        return Err(CliError::InvalidInput(format!(
            "HOME path is not a directory: {}",
            canon.display()
        )));
    }
    reject_python_state(&canon)?;
    Ok(canon)
}

fn validate_package_spec(raw: &str) -> Result<String, CliError> {
    let trimmed = raw.trim();
    reject_python_state(Path::new(trimmed))?;
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed.starts_with('-')
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
        || contains_secret_literal(trimmed)
    {
        return Err(CliError::InvalidInput(
            "invalid pi package spec (must be non-empty, <=256 bytes, no leading '-', no whitespace/control chars, no secrets)"
                .to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

fn resolve_plugin_dir(raw: &Path, project_root: &Path) -> Result<PathBuf, CliError> {
    reject_python_state(raw)?;
    let raw_str = raw.to_string_lossy();
    if raw_str.trim().is_empty()
        || raw_str.starts_with('-')
        || raw_str.chars().any(|c| c.is_control())
        || contains_secret_literal(&raw_str)
        || raw.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(CliError::InvalidInput(
            "invalid Antigravity plugin directory path".to_owned(),
        ));
    }
    let abs = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        project_root.join(raw)
    };
    let meta = fs::symlink_metadata(&abs).map_err(|err| {
        CliError::InvalidInput(format!(
            "Antigravity plugin directory {} is not accessible: {err}",
            abs.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(CliError::InvalidInput(format!(
            "refusing symlink or non-directory Antigravity plugin path: {}",
            abs.display()
        )));
    }
    let canon = anvil_core::canonicalize_local_path(&abs)?;
    if canon.to_string_lossy().starts_with('-') {
        return Err(CliError::InvalidInput(
            "Antigravity plugin path cannot start with '-'".to_owned(),
        ));
    }
    reject_python_state(&canon)?;
    let manifest = canon.join("plugin.json");
    let text = read_optional_regular_utf8(&manifest)?.ok_or_else(|| {
        CliError::InvalidInput("Antigravity plugin requires plugin.json".to_owned())
    })?;
    let plugin = parse_strict_json_object(&text, &manifest, InstallTarget::Antigravity)?;
    if plugin.get("name").and_then(Value::as_str) != Some(ANVIL_MCP_SERVER_ID) {
        return Err(CliError::InvalidInput(
            "Antigravity plugin name must be anvil-rs to match rollback".to_owned(),
        ));
    }
    Ok(canon)
}

fn validate_path_component(seg: &str) -> Result<(), CliError> {
    if seg.is_empty()
        || seg == "."
        || seg == ".."
        || seg.contains('/')
        || seg.contains('\\')
        || seg.chars().any(|c| c.is_control())
    {
        return Err(CliError::InvalidInput(format!(
            "invalid path segment {seg:?}"
        )));
    }
    Ok(())
}

/// Verify that `scope_root` is a non-symlink directory, that NO existing intermediate component
/// under `scope_root` is a symlink or non-directory, and that the target leaf (if present) is
/// a regular non-symlink file strictly within `scope_root`.
fn validate_scoped_target_path(
    scope_root: &Path,
    rel_subdirs: &[String],
    filename: &str,
    scope: TargetScope,
) -> Result<PathBuf, CliError> {
    let root_meta = fs::symlink_metadata(scope_root)?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(CliError::InvalidInput(format!(
            "refusing symlink or non-directory {} root: {}",
            scope.as_str(),
            scope_root.display()
        )));
    }
    let mut cursor = scope_root.to_path_buf();
    for seg in rel_subdirs {
        validate_path_component(seg)?;
        cursor.push(seg);
        match fs::symlink_metadata(&cursor) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(CliError::InvalidInput(format!(
                        "refusing symlink or non-directory {} ancestor: {}",
                        scope.as_str(),
                        cursor.display()
                    )));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(CliError::Io(err)),
        }
    }
    validate_path_component(filename)?;
    let full_path = cursor.join(filename);
    match fs::symlink_metadata(&full_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(CliError::InvalidInput(format!(
                    "refusing symlink or non-regular {} target file: {}",
                    scope.as_str(),
                    full_path.display()
                )));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(CliError::Io(err)),
    }
    Ok(full_path)
}

fn decompose_and_validate_existing_scoped_path(
    scope_root: &Path,
    target_path: &Path,
    scope: TargetScope,
) -> Result<(Vec<String>, String), CliError> {
    let rel = target_path.strip_prefix(scope_root).map_err(|err| {
        CliError::InvalidInput(format!(
            "recorded path {} escapes {} root {} ({err})",
            target_path.display(),
            scope.as_str(),
            scope_root.display()
        ))
    })?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(os) => {
                let s = os.to_str().ok_or_else(|| {
                    CliError::InvalidInput(format!(
                        "non-UTF-8 path component in {}",
                        target_path.display()
                    ))
                })?;
                validate_path_component(s)?;
                parts.push(s.to_owned());
            }
            _ => {
                return Err(CliError::InvalidInput(format!(
                    "invalid path component in recorded path {}",
                    target_path.display()
                )));
            }
        }
    }
    let Some(filename) = parts.pop() else {
        return Err(CliError::InvalidInput(format!(
            "recorded path {} has no filename",
            target_path.display()
        )));
    };
    let _ = validate_scoped_target_path(scope_root, &parts, &filename, scope)?;
    Ok((parts, filename))
}

fn parse_target_scope(raw: &str) -> Result<TargetScope, CliError> {
    match raw {
        "home" => Ok(TargetScope::Home),
        "project" => Ok(TargetScope::Project),
        other => Err(CliError::InvalidInput(format!(
            "invalid recorded scope {:?} in install manifest",
            redact_text(other)
        ))),
    }
}

fn is_allowed_anvil_install_target(
    scope: TargetScope,
    kind: &str,
    rel_subdirs: &[String],
    filename: &str,
) -> bool {
    let subdirs: Vec<&str> = rel_subdirs.iter().map(String::as_str).collect();
    matches!(
        (scope, kind, subdirs.as_slice(), filename),
        (TargetScope::Project, "config", [], ".mcp.json")
            | (TargetScope::Project, "config", [".pi"], "mcp.json")
            | (
                TargetScope::Home,
                "config",
                [".gemini", "config"],
                "mcp_config.json"
            )
            | (TargetScope::Project, "instruction", [], "AGENTS.md")
            | (TargetScope::Project, "instruction", [], "CLAUDE.md")
            | (TargetScope::Project, "hooks", [".claude"], "settings.json")
            | (
                TargetScope::Home,
                "hooks",
                [".gemini", "config"],
                "hooks.json"
            )
    )
}

fn validate_recorded_native_cwd(raw_cwd: &str, project_root: &Path) -> Result<(), CliError> {
    let canon = anvil_core::canonicalize_local_path(raw_cwd).map_err(|err| {
        CliError::InvalidInput(format!(
            "recorded native_cwd {} cannot be resolved: {err}",
            redact_text(raw_cwd)
        ))
    })?;
    if canon != project_root {
        return Err(CliError::InvalidInput(format!(
            "refusing tampered recorded native_cwd {} (expected project root {})",
            canon.display(),
            project_root.display()
        )));
    }
    Ok(())
}

fn validate_backup_path_for_target(
    scope_root: &Path,
    target_path: &Path,
    backup_path: &Path,
    scope: TargetScope,
) -> Result<(), CliError> {
    let expected_parent = target_path.parent().ok_or_else(|| {
        CliError::InvalidInput(format!(
            "recorded target path {} has no parent directory",
            target_path.display()
        ))
    })?;
    let target_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            CliError::InvalidInput(format!(
                "recorded target path {} has invalid filename",
                target_path.display()
            ))
        })?;
    let expected_backup = expected_parent.join(format!("{target_name}{BACKUP_SUFFIX}"));
    if backup_path != expected_backup {
        return Err(CliError::InvalidInput(format!(
            "refusing tampered backup path {} (expected exact sibling {})",
            backup_path.display(),
            expected_backup.display()
        )));
    }
    let _ = decompose_and_validate_existing_scoped_path(scope_root, backup_path, scope)?;
    Ok(())
}

fn open_regular_readonly(path: &Path) -> Result<Option<File>, CliError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(CliError::Io(err)),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(CliError::InvalidInput(format!(
            "refusing to read symlink or non-regular file: {}",
            path.display()
        )));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(CliError::Io(err)),
    };
    let opened_meta = file.metadata()?;
    if !opened_meta.is_file() {
        return Err(CliError::InvalidInput(format!(
            "refusing to read non-regular file: {}",
            path.display()
        )));
    }
    Ok(Some(file))
}

fn read_optional_regular_bytes(path: &Path) -> Result<Option<Vec<u8>>, CliError> {
    let Some(file) = open_regular_readonly(path)? else {
        return Ok(None);
    };
    let mut buf = Vec::new();
    file.take(MAX_INSTALL_FILE_BYTES + 1)
        .read_to_end(&mut buf)?;
    check_install_size(path, buf.len())?;
    Ok(Some(buf))
}

fn check_install_size(path: &Path, size: usize) -> Result<(), CliError> {
    if size as u64 > MAX_INSTALL_FILE_BYTES {
        return Err(CliError::InvalidInput(format!(
            "file {} exceeds maximum supported size ({MAX_INSTALL_FILE_BYTES} bytes)",
            path.display()
        )));
    }
    Ok(())
}

fn read_optional_regular_utf8(path: &Path) -> Result<Option<String>, CliError> {
    let Some(bytes) = read_optional_regular_bytes(path)? else {
        return Ok(None);
    };
    let text = String::from_utf8(bytes).map_err(|err| {
        CliError::InvalidInput(format!(
            "{} is not valid UTF-8 text ({}); refusing to rewrite",
            path.display(),
            err.utf8_error()
        ))
    })?;
    Ok(Some(text))
}

struct AtomicTempGuard {
    path: Option<PathBuf>,
}

impl AtomicTempGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for AtomicTempGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            #[allow(
                clippy::let_underscore_must_use,
                reason = "Drop cannot propagate cleanup IO errors for uncommitted atomic temp file"
            )]
            let _ = fs::remove_file(p);
        }
    }
}

enum FilePrecondition<'a> {
    LockedManifest,
    AgentFile(Option<&'a str>),
}

fn verify_live_file(path: &Path, expected: Option<&str>) -> Result<(), CliError> {
    if read_optional_regular_utf8(path)?.as_deref() != expected {
        return Err(CliError::InvalidInput(format!(
            "{} changed during installation or rollback. Inspect the file and retry",
            path.display()
        )));
    }
    Ok(())
}

/// Create missing intermediate subdirectories step-by-step under `scope_root` (rejecting any
/// symlink or non-directory ancestor), then write `bytes` atomically via `create_new` +
/// `O_NOFOLLOW` + `sync_all`, publishing via a new link or replacement rename.
/// The last content check detects stale plans. External writers cannot participate
/// in the Rust home lock, so a check and rename cannot be one atomic operation.
fn write_atomic_file_under(
    scope_root: &Path,
    rel_subdirs: &[String],
    filename: &str,
    bytes: &[u8],
    private_mode: bool,
    precondition: FilePrecondition<'_>,
) -> Result<PathBuf, CliError> {
    check_install_size(&scope_root.join(filename), bytes.len())?;
    let root_meta = fs::symlink_metadata(scope_root)?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(CliError::InvalidInput(format!(
            "refusing to write under symlink or non-directory root {}",
            scope_root.display()
        )));
    }

    let mut parent = scope_root.to_path_buf();
    for seg in rel_subdirs {
        validate_path_component(seg)?;
        parent.push(seg);
        match fs::symlink_metadata(&parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(CliError::InvalidInput(format!(
                        "refusing symlink or non-directory ancestor at {}",
                        parent.display()
                    )));
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                create_dir_if_missing(&parent)?;
                let created_meta = fs::symlink_metadata(&parent)?;
                if created_meta.file_type().is_symlink() || !created_meta.is_dir() {
                    return Err(CliError::InvalidInput(format!(
                        "refusing symlink or non-directory ancestor at {}",
                        parent.display()
                    )));
                }
            }
            Err(err) => return Err(CliError::Io(err)),
        }
    }

    let canon_parent = anvil_core::canonicalize_local_path(&parent)?;
    if !canon_parent.starts_with(anvil_core::canonicalize_local_path(scope_root)?) {
        return Err(CliError::InvalidInput(format!(
            "parent directory {} escapes allowed scope {}",
            canon_parent.display(),
            scope_root.display()
        )));
    }

    validate_path_component(filename)?;
    let target_path = parent.join(filename);
    #[cfg(unix)]
    let existing_mode: Option<u32> = match fs::symlink_metadata(&target_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(CliError::InvalidInput(format!(
                    "refusing to overwrite symlink or non-regular file at {}",
                    target_path.display()
                )));
            }
            Some(meta.permissions().mode() & 0o777)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => None,
        Err(err) => return Err(CliError::Io(err)),
    };
    #[cfg(not(unix))]
    if let Ok(meta) = fs::symlink_metadata(&target_path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(CliError::InvalidInput(format!(
            "refusing to overwrite symlink or non-regular file at {}",
            target_path.display()
        )));
    }

    let seq = ATOMIC_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{filename}.{}.{seq}.tmp", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        let mode = if private_mode {
            0o600
        } else {
            existing_mode.unwrap_or(0o644)
        };
        opts.mode(mode).custom_flags(libc::O_NOFOLLOW);
    }
    let _ = private_mode;

    let mut tmp = opts.open(&tmp_path)?;
    let mut guard = AtomicTempGuard::new(tmp_path.clone());
    tmp.write_all(bytes)?;
    tmp.sync_all()?;
    drop(tmp);

    match precondition {
        FilePrecondition::AgentFile(None) => {
            // Publish a complete file without replacing a concurrent creator.
            fs::hard_link(&tmp_path, &target_path)?;
        }
        FilePrecondition::AgentFile(Some(original)) => {
            verify_live_file(&target_path, Some(original))?;
            fs::rename(&tmp_path, &target_path)?;
            guard.disarm();
        }
        FilePrecondition::LockedManifest => {
            fs::rename(&tmp_path, &target_path)?;
            guard.disarm();
        }
    }

    #[cfg(unix)]
    if let Ok(dir) = File::open(&parent) {
        #[allow(
            clippy::let_underscore_must_use,
            reason = "best-effort parent directory fsync after atomic rename; some filesystems return EINVAL"
        )]
        let _ = dir.sync_all();
    }

    Ok(target_path)
}

fn remove_regular_file_if_present(path: &Path) -> Result<(), CliError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(CliError::InvalidInput(format!(
                    "refusing to remove symlink or non-regular file: {}",
                    path.display()
                )));
            }
            fs::remove_file(path)?;
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(CliError::Io(err)),
    }
}

fn read_verified_backup(record: &PathRecord, backup: &Path) -> Result<Option<String>, CliError> {
    let Some(contents) = read_optional_regular_utf8(backup)? else {
        if record.cleanup_pending {
            return Ok(None);
        }
        return Err(CliError::InvalidInput(format!(
            "missing recorded backup {}. Restore it before retrying",
            backup.display()
        )));
    };
    if record.backup_digest.as_deref() != Some(anvil_core::sha256_hex(contents.as_bytes()).as_str())
    {
        return Err(CliError::InvalidInput(format!(
            "recorded backup changed at {}. Restore the original backup or move aside a replacement pending cleanup",
            backup.display()
        )));
    }
    Ok(Some(contents))
}

fn first_touch_backup_path(write: &PlannedFileWrite) -> Result<PathBuf, CliError> {
    let bak_filename = format!("{}{BACKUP_SUFFIX}", write.filename);
    let bak_path = validate_scoped_target_path(
        &write.scope_root,
        &write.rel_subdirs,
        &bak_filename,
        write.scope,
    )?;
    if fs::symlink_metadata(&bak_path).is_ok() {
        return Err(CliError::InvalidInput(format!(
            "untracked backup already exists at {}. Inspect it before installing",
            bak_path.display()
        )));
    }
    Ok(bak_path)
}

fn create_first_touch_backup(
    write: &PlannedFileWrite,
    backup: PathBuf,
) -> Result<(AtomicTempGuard, String), CliError> {
    let Some(orig_bytes) = write.original.as_deref().map(str::as_bytes) else {
        return Err(CliError::InvalidInput(format!(
            "cannot back up missing source file {}",
            write.full_path.display()
        )));
    };
    // A different Rust home can hold a different manifest lock. Never overwrite
    // a sibling backup that appeared between preflight and this write.
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    let mut file = options.open(&backup)?;
    let guard = AtomicTempGuard::new(backup);
    file.write_all(orig_bytes)?;
    file.sync_all()?;
    Ok((guard, anvil_core::sha256_hex(orig_bytes)))
}

// ---------------------------------------------------------------------------
// Cross-project install manifest & sidecar lock (`~/.anvil-rs/install-log.json`)
// ---------------------------------------------------------------------------

struct InstallLockGuard {
    _file: File,
}

/// Create `path`, accepting a directory that a concurrent process created first.
/// Callers must still reject symlinks and non-directories afterwards.
fn create_dir_if_missing(path: &Path) -> std::io::Result<()> {
    match fs::create_dir(path) {
        Err(err) if err.kind() == ErrorKind::AlreadyExists => Ok(()),
        result => result,
    }
}

fn acquire_install_lock(rust_home: &Path) -> Result<InstallLockGuard, CliError> {
    // Home resolution checks ancestors before creation. Recheck the leaf after concurrent creates.
    fs::create_dir_all(rust_home)?;
    let lock_path =
        validate_scoped_target_path(rust_home, &[], INSTALL_LOCK_FILENAME, TargetScope::Home)?;
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    let file = opts.open(&lock_path)?;
    if !file.metadata()?.is_file() {
        return Err(CliError::InvalidInput(format!(
            "refusing non-regular install lock file: {}",
            lock_path.display()
        )));
    }
    file.lock()?;
    Ok(InstallLockGuard { _file: file })
}

fn install_key(project_root: &Path, target: InstallTarget) -> String {
    format!("{}::{}", project_root.display(), target.as_str())
}

fn load_install_manifest(rust_home: &Path) -> Result<InstallManifest, CliError> {
    let log_path =
        validate_scoped_target_path(rust_home, &[], INSTALL_LOG_FILENAME, TargetScope::Home)?;
    let Some(text) = read_optional_regular_utf8(&log_path)? else {
        return Ok(InstallManifest::default());
    };
    let unique: StrictUniqueJson = serde_json::from_str(&text).map_err(|err| {
        CliError::InvalidInput(format!(
            "corrupt install manifest at {} ({err}); repair or inspect before retrying",
            log_path.display()
        ))
    })?;
    let manifest: InstallManifest = serde_json::from_value(unique.0).map_err(|err| {
        CliError::InvalidInput(format!(
            "corrupt install manifest at {} ({err}); repair or inspect before retrying",
            log_path.display()
        ))
    })?;
    if manifest.schema_version != INSTALL_MANIFEST_SCHEMA_VERSION {
        return Err(CliError::InvalidInput(format!(
            "unsupported install manifest schema_version {} at {}",
            manifest.schema_version,
            log_path.display()
        )));
    }
    Ok(manifest)
}

fn save_install_manifest(rust_home: &Path, manifest: &InstallManifest) -> Result<(), CliError> {
    let mut text = serde_json::to_string_pretty(manifest)?;
    text.push('\n');
    let _ = write_atomic_file_under(
        rust_home,
        &[],
        INSTALL_LOG_FILENAME,
        text.as_bytes(),
        true,
        FilePrecondition::LockedManifest,
    )?;
    Ok(())
}

fn pi_package_absent_in_settings(project_dir: &Path, spec: &str) -> Option<bool> {
    let settings_path = validate_scoped_target_path(
        project_dir,
        &[".pi".to_owned()],
        "settings.json",
        TargetScope::Project,
    )
    .ok()?;
    let text = match read_optional_regular_utf8(&settings_path) {
        Ok(Some(t)) => t,
        Ok(None) => return Some(true),
        Err(_) => return None,
    };
    let doc: Value = serde_json::from_str::<StrictUniqueJson>(&text).ok()?.0;
    let obj = doc.as_object()?;
    let Some(packages) = obj.get("packages") else {
        return Some(true);
    };
    match packages {
        Value::Null => Some(true),
        Value::Array(items) => {
            let listed = items.iter().any(|item| match item {
                Value::String(s) => s == spec,
                Value::Object(m) => m
                    .get("source")
                    .or_else(|| m.get("spec"))
                    .and_then(Value::as_str)
                    .is_some_and(|s| s == spec),
                _ => false,
            });
            Some(!listed)
        }
        Value::Object(map) => {
            let listed = map.contains_key(spec)
                || map.values().any(|v| v.as_str().is_some_and(|s| s == spec));
            Some(!listed)
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Timeout-wrapped native harness CLI runner (process-group safe)
// ---------------------------------------------------------------------------

fn find_executable_on_path(program: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        if !dir.is_absolute() {
            continue;
        }
        let candidate = dir.join(program);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            for ext in ["exe", "cmd", "bat"] {
                let with_ext = dir.join(format!("{program}.{ext}"));
                if is_executable_file(&with_ext) {
                    return Some(with_ext);
                }
            }
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    if anvil_store::path_has_legacy_dot_anvil_component(path)
        || !anvil_core::canonicalize_local_path(path)
            .is_ok_and(|p| !anvil_store::path_has_legacy_dot_anvil_component(&p))
    {
        return false;
    }
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        meta.is_file() && meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

fn format_argv_display(argv: &[String]) -> String {
    argv.iter()
        .map(|arg| {
            if arg.is_empty()
                || arg
                    .chars()
                    .any(|c| c.is_whitespace() || matches!(c, '\'' | '"' | '\\' | '$' | '`' | ';'))
            {
                format!("'{}'", arg.replace('\'', "'\\''"))
            } else {
                arg.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn run_native_cli_command(argv: &[String], cwd: Option<&Path>) -> NativeCommandOutcome {
    let executable = argv
        .first()
        .and_then(|program| find_executable_on_path(program));
    run_resolved_native_command(argv, cwd, executable.as_deref())
}

fn run_resolved_native_command(
    argv: &[String],
    cwd: Option<&Path>,
    executable: Option<&Path>,
) -> NativeCommandOutcome {
    let cmd_display = format_argv_display(argv);
    let Some(program) = argv.first() else {
        return NativeCommandOutcome {
            argv: argv.to_vec(),
            cmd: cmd_display,
            ran: false,
            ok: None,
            detail: String::new(),
        };
    };

    let Some(exe) = executable else {
        return NativeCommandOutcome {
            argv: argv.to_vec(),
            cmd: cmd_display,
            ran: false,
            ok: None,
            detail: format!("{program} not found on PATH"),
        };
    };

    let mut cmd = Command::new(exe);
    cmd.args(&argv[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = cwd {
        if !dir.is_dir() {
            return NativeCommandOutcome {
                argv: argv.to_vec(),
                cmd: cmd_display,
                ran: false,
                ok: Some(false),
                detail: redact_text(&format!(
                    "working directory does not exist: {}",
                    dir.display()
                )),
            };
        }
        cmd.current_dir(dir);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            return NativeCommandOutcome {
                argv: argv.to_vec(),
                cmd: cmd_display,
                ran: false,
                ok: Some(false),
                detail: redact_text(&format!("failed to spawn {program}: {err}")),
            };
        }
    };
    let pgid = child.id();
    let stdout_rx = spawn_bounded_reader(child.stdout.take(), MAX_NATIVE_OUTPUT_BYTES);
    let stderr_rx = spawn_bounded_reader(child.stderr.take(), MAX_NATIVE_OUTPUT_BYTES);

    let deadline = Instant::now().checked_add(NATIVE_CLI_TIMEOUT);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Ok(st),
            Ok(None) => {
                if deadline.is_none_or(|d| Instant::now() >= d) {
                    terminate_process_tree(&mut child, pgid);
                    #[allow(
                        clippy::let_underscore_must_use,
                        reason = "best-effort reap of timed-out native CLI child before returning timeout error"
                    )]
                    let _ = child.wait();
                    wait_for_process_group_exit(pgid);
                    #[allow(
                        clippy::let_underscore_must_use,
                        reason = "best-effort stdout drain on timed-out native CLI child"
                    )]
                    let _ = stdout_rx.recv_timeout(PIPE_DRAIN_GRACE);
                    #[allow(
                        clippy::let_underscore_must_use,
                        reason = "best-effort stderr drain on timed-out native CLI child"
                    )]
                    let _ = stderr_rx.recv_timeout(PIPE_DRAIN_GRACE);
                    break Err(format!(
                        "{program} timed out after {}s",
                        NATIVE_CLI_TIMEOUT.as_secs()
                    ));
                }
                let remaining = deadline
                    .map(|d| d.saturating_duration_since(Instant::now()))
                    .unwrap_or(Duration::ZERO);
                thread::sleep(remaining.min(POLL_INTERVAL));
            }
            Err(err) => {
                terminate_process_tree(&mut child, pgid);
                #[allow(
                    clippy::let_underscore_must_use,
                    reason = "best-effort reap after kill while returning original try_wait IO error"
                )]
                let _ = child.wait();
                wait_for_process_group_exit(pgid);
                break Err(format!("failed waiting for {program}: {err}"));
            }
        }
    };

    match status {
        Err(timeout_msg) => NativeCommandOutcome {
            argv: argv.to_vec(),
            cmd: cmd_display,
            ran: true,
            ok: Some(false),
            detail: redact_text(&timeout_msg),
        },
        Ok(st) => {
            let stdout = stdout_rx.recv_timeout(PIPE_DRAIN_GRACE).unwrap_or_default();
            let stderr = stderr_rx.recv_timeout(PIPE_DRAIN_GRACE).unwrap_or_default();
            let raw_detail = if !stderr.is_empty() {
                String::from_utf8_lossy(&stderr).trim().to_owned()
            } else {
                String::from_utf8_lossy(&stdout).trim().to_owned()
            };
            let truncated: String = raw_detail.chars().take(240).collect();
            NativeCommandOutcome {
                argv: argv.to_vec(),
                cmd: cmd_display,
                ran: true,
                ok: Some(st.success()),
                detail: redact_text(&truncated),
            }
        }
    }
}

fn spawn_bounded_reader<R: Read + Send + 'static>(
    stream: Option<R>,
    max_bytes: usize,
) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut out = Vec::new();
        if let Some(mut reader) = stream {
            let mut buf = [0u8; 4096];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let remaining = max_bytes.saturating_sub(out.len());
                        if remaining > 0 {
                            out.extend_from_slice(&buf[..n.min(remaining)]);
                        }
                    }
                }
            }
        }
        #[allow(
            clippy::let_underscore_must_use,
            reason = "receiver may already be dropped after timeout pipe drain grace window"
        )]
        let _ = tx.send(out);
    });
    rx
}

fn terminate_process_tree(child: &mut Child, pgid: u32) {
    terminate_process_group(pgid);
    #[allow(
        clippy::let_underscore_must_use,
        reason = "native CLI child may already have exited after process-group SIGKILL"
    )]
    let _ = child.kill();
}

#[cfg(unix)]
fn resolve_kill_binary() -> &'static str {
    if Path::new("/bin/kill").is_file() {
        "/bin/kill"
    } else if Path::new("/usr/bin/kill").is_file() {
        "/usr/bin/kill"
    } else {
        "kill"
    }
}

#[cfg(unix)]
fn signal_process_group(pgid: u32, signal: &str) -> Option<bool> {
    if pgid <= 1 || i32::try_from(pgid).is_err() {
        return None;
    }
    let target = format!("-{pgid}");
    let status = Command::new(resolve_kill_binary())
        .args(["-s", signal, "--", &target])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .ok()?;
    Some(status.success())
}

fn terminate_process_group(pgid: u32) {
    #[cfg(unix)]
    {
        let _ = signal_process_group(pgid, "KILL");
    }
    #[cfg(windows)]
    {
        if pgid != 0 {
            let pid_str = pgid.to_string();
            #[allow(
                clippy::let_underscore_must_use,
                reason = "best-effort Windows process-tree kill; native CLI child may already have exited"
            )]
            let _ = Command::new("taskkill")
                .args(["/PID", &pid_str, "/T", "/F"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pgid;
    }
}

fn wait_for_process_group_exit(pgid: u32) {
    #[cfg(unix)]
    {
        let Some(reap_deadline) = Instant::now().checked_add(PGID_REAP_GRACE) else {
            return;
        };
        loop {
            match signal_process_group(pgid, "0") {
                Some(false) | None => break,
                Some(true) => {
                    if Instant::now() >= reap_deadline {
                        break;
                    }
                    let remaining = reap_deadline.saturating_duration_since(Instant::now());
                    thread::sleep(remaining.min(POLL_INTERVAL));
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pgid;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_embedded_instruction_body_has_no_markers() {
        assert!(!ANVIL_INSTRUCTION_BODY.contains(BEGIN_MARKER_TOKEN));
        assert!(!ANVIL_INSTRUCTION_BODY.contains(END_MARKER_TOKEN));
    }

    #[test]
    fn install_marker_splice_and_strip_preserve_prose_and_crlf() -> Result<(), CliError> {
        let orig = "# Project Rules\r\n\r\nKeep this line.\r\n";
        let spliced = splice_instruction_block(Some(orig), "Anvil body line 1\nLine 2")?;
        assert!(spliced.contains("\r\n"));
        assert!(!spliced.replace("\r\n", "").contains('\n'));
        assert!(spliced.starts_with("# Project Rules\r\n\r\nKeep this line.\r\n\r\n"));

        // Idempotent re-splice produces identical bytes.
        let respliced = splice_instruction_block(Some(&spliced), "Anvil body line 1\nLine 2")?;
        assert_eq!(respliced, spliced);

        // Surgical strip restores the exact original bytes!
        let stripped = strip_instruction_block(&spliced)?;
        assert_eq!(stripped, InstructionStripOutcome::Updated(orig.to_owned()));
        Ok(())
    }

    #[test]
    fn install_marker_scanner_rejects_stray_duplicate_indented_and_code_fenced_markers() {
        let stray_begin = format!("# Notes\n{INSTRUCTION_BLOCK_BEGIN}\nbody\n");
        assert!(splice_instruction_block(Some(&stray_begin), "x").is_err());
        assert!(strip_instruction_block(&stray_begin).is_err());

        let stray_end = format!("# Notes\n{INSTRUCTION_BLOCK_END}\n");
        assert!(splice_instruction_block(Some(&stray_end), "x").is_err());
        assert!(strip_instruction_block(&stray_end).is_err());

        let reversed = format!("{INSTRUCTION_BLOCK_END}\n{INSTRUCTION_BLOCK_BEGIN}\n");
        assert!(splice_instruction_block(Some(&reversed), "x").is_err());
        assert!(strip_instruction_block(&reversed).is_err());

        let duplicate = format!(
            "{INSTRUCTION_BLOCK_BEGIN}\na\n{INSTRUCTION_BLOCK_END}\n\n{INSTRUCTION_BLOCK_BEGIN}\nb\n{INSTRUCTION_BLOCK_END}\n"
        );
        assert!(splice_instruction_block(Some(&duplicate), "x").is_err());
        assert!(strip_instruction_block(&duplicate).is_err());

        let backtick_fenced = format!(
            "# Docs\n```markdown\n{INSTRUCTION_BLOCK_BEGIN}\nexample\n{INSTRUCTION_BLOCK_END}\n```\n"
        );
        assert!(splice_instruction_block(Some(&backtick_fenced), "x").is_err());
        assert!(strip_instruction_block(&backtick_fenced).is_err());

        let tilde_fenced = format!("# Docs\n~~~html\n{INSTRUCTION_BLOCK_BEGIN}\n~~~\n");
        assert!(splice_instruction_block(Some(&tilde_fenced), "x").is_err());
        assert!(strip_instruction_block(&tilde_fenced).is_err());

        let inline_code = format!("See `{INSTRUCTION_BLOCK_BEGIN}` for details.\n");
        assert!(splice_instruction_block(Some(&inline_code), "x").is_err());
        assert!(strip_instruction_block(&inline_code).is_err());

        let indented =
            format!("    {INSTRUCTION_BLOCK_BEGIN}\n    body\n    {INSTRUCTION_BLOCK_END}\n");
        assert!(splice_instruction_block(Some(&indented), "x").is_err());
        assert!(strip_instruction_block(&indented).is_err());
    }

    #[test]
    fn publication_preserves_files_that_appear_or_change_after_preflight() -> Result<(), CliError> {
        let dir = tempfile::tempdir()?;
        let config = dir.path().join(".mcp.json");
        let python = r#"{"mcpServers":{"anvil":{"command":"anvil"}}}"#;
        fs::write(&config, python)?;
        for expected in [None, Some("{}")] {
            assert!(
                write_atomic_file_under(
                    dir.path(),
                    &[],
                    ".mcp.json",
                    b"{}",
                    false,
                    FilePrecondition::AgentFile(expected)
                )
                .is_err()
            );
            assert_eq!(fs::read_to_string(&config)?, python);
            assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        }
        Ok(())
    }

    #[test]
    fn refuse_a_stale_install_plan_if_python_wrote_the_config() -> Result<(), CliError> {
        for existed in [false, true] {
            let dir = tempfile::tempdir()?;
            let project = anvil_core::canonicalize_local_path(dir.path())?;
            let home = project.join("rust");
            let lock = acquire_install_lock(&home)?;
            let config = project.join(".mcp.json");
            if existed {
                fs::write(&config, "{}")?;
            }
            let target = InstallTarget::ClaudeCode;
            let spec = build_mcp_server_spec(target, project.join("anvil-rs"), None)?;
            let plan = plan_mcp_write(target, &spec, &NativePlan::None, &project, &project)?
                .ok_or_else(|| CliError::InvalidInput("expected a direct plan".to_owned()))?;
            let python = r#"{"mcpServers":{"anvil":{"command":"anvil"}}}"#;
            fs::write(&config, python)?;
            assert!(
                apply_install_writes_locked(
                    &lock,
                    target,
                    &project,
                    &home,
                    &[&plan],
                    &NativePlan::None,
                    Timestamp::now()
                )
                .is_err()
            );
            assert_eq!(fs::read_to_string(&config)?, python);
            assert!(!home.join(INSTALL_LOG_FILENAME).exists());
            assert!(!project.join(".mcp.json.anvil-rs-bak").exists());
        }
        Ok(())
    }

    #[test]
    fn install_lock_survives_concurrent_first_time_installs() -> Result<(), CliError> {
        for _ in 0..200 {
            let home = tempfile::tempdir()?;
            let start = std::sync::Barrier::new(8);
            thread::scope(|scope| {
                let installs: Vec<_> = (0..8)
                    .map(|_| {
                        scope.spawn(|| {
                            start.wait();
                            acquire_install_lock(&home.path().join(".anvil-rs")).map(drop)
                        })
                    })
                    .collect();
                installs.into_iter().try_for_each(|install| {
                    install
                        .join()
                        .unwrap_or_else(|p| std::panic::resume_unwind(p))
                })
            })?;
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn install_lock_refuses_symlinked_or_non_directory_anvil_home() -> Result<(), CliError> {
        let tmp = tempfile::tempdir()?;
        let outside = tmp.path().join("outside");
        fs::create_dir(&outside)?;

        let linked_home = tmp.path().join("linked");
        fs::create_dir(&linked_home)?;
        std::os::unix::fs::symlink(&outside, linked_home.join(".anvil-rs"))?;
        assert!(acquire_install_lock(&linked_home.join(".anvil-rs")).is_err());
        assert_eq!(fs::read_dir(&outside)?.count(), 0);

        let file_home = tmp.path().join("file");
        fs::create_dir(&file_home)?;
        fs::write(file_home.join(".anvil-rs"), "not a directory")?;
        assert!(acquire_install_lock(&file_home.join(".anvil-rs")).is_err());
        Ok(())
    }
}
