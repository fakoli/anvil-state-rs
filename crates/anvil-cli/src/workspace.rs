//! Smart workspace resolution, uniform global CLI flags, automatic harness/session/worktree
//! identity capture (`OQ001`), PRD partition & task ID qualification/disambiguation (`R015`),
//! and redacted structured error envelopes.

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub(crate) use anvil_actions::workspace::{
    ResolvedWorkspace, bound_error_message, is_bidi_control,
    resolve_rust_home_dir as resolve_cli_rust_home_dir,
};
use anvil_core::{
    ActorId, EventId, PrdId, StateLayout, TaskId, WorktreeKind, canonical_json_bytes,
    redact_json_value, redact_text,
};
use anvil_git::GitError;
use anvil_server::ServerError;
pub(crate) use anvil_store::is_initialized_state_dir;
use anvil_store::{ClaimIdentity, ConflictHolderDiagnostics, Store, StoreError, TaskView};
use clap::Args;
use serde::Serialize;
use serde_json::{Value, json};
use thiserror::Error;

const MAX_GITDIR_POINTER_BYTES: usize = 4 * 1024;
const MAX_LOCAL_JSON_FILE_BYTES: usize = 4 * 1024 * 1024;
/// Subdirectory under `<state_dir>` storing auto-exported `0600` portable Ed25519 proof files (`R004`).
pub const PROOFS_DIRNAME: &str = "proofs";
static TEMP_WRITE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Uniform global options accepted by EVERY read and mutation subcommand (`R015`).
#[derive(Debug, Clone, Default, Args)]
pub struct GlobalOpts {
    /// Working directory or repository root (alias: `--root`).
    #[arg(long, visible_alias = "root", global = true)]
    pub cwd: Option<PathBuf>,

    /// Explicit direct `.anvil-rs` state directory override.
    #[arg(long, global = true, env = "ANVIL_RS_STATE_DIR")]
    pub state_dir: Option<PathBuf>,

    /// Emit a single canonical JSON envelope `{"ok", "command", "data"|"error"}`.
    #[arg(long, global = true)]
    pub json: bool,

    /// Opt into verbose/unbounded JSON payloads instead of compact bounded defaults.
    #[arg(long, global = true)]
    pub full: bool,

    /// Target PRD partition (`feature-x`, `PRD-feature-x`, or `default`).
    #[arg(long, global = true, env = "ANVIL_PRD")]
    pub prd: Option<String>,

    /// Explicit actor identifier (`--actor > ANVIL_ACTOR > ANVIL_GATE_ACTOR > derived`).
    #[arg(long, global = true, env = "ANVIL_ACTOR")]
    pub actor: Option<String>,

    /// Optional session tag distinguishing concurrent loops sharing a checkout (`OQ001`).
    #[arg(long, global = true, env = "ANVIL_SESSION_TAG")]
    pub session_tag: Option<String>,
}

/// Typed CLI error mapped cleanly onto structured, redacted JSON error envelopes.
#[derive(Debug, Error)]
pub enum CliError {
    #[error(transparent)]
    Action(#[from] anvil_actions::Refusal),

    #[error(transparent)]
    Core(#[from] anvil_core::CoreError),

    #[error(transparent)]
    Canonical(#[from] anvil_core::CanonicalJsonError),

    #[error(transparent)]
    Signing(#[from] anvil_core::SigningError),

    #[error(transparent)]
    Verify(#[from] anvil_core::VerifyError),

    #[error(transparent)]
    Config(#[from] anvil_core::ConfigError),

    #[error(transparent)]
    Gate(#[from] anvil_core::GateError),

    #[error(transparent)]
    Scoring(#[from] anvil_core::ScoringError),

    #[error(transparent)]
    Dependency(#[from] anvil_core::DependencyError),

    #[error(transparent)]
    Packet(#[from] anvil_core::PacketError),

    #[error(transparent)]
    Governor(#[from] anvil_core::GovernorError),

    #[error(transparent)]
    Store(#[from] StoreError),

    #[error(transparent)]
    Git(#[from] GitError),

    #[error(transparent)]
    Server(#[from] ServerError),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid state root: {0}")]
    InvalidStateRoot(String),

    #[error("PRD parse failed with {count} error(s): {summary}")]
    PrdParseFailed {
        count: usize,
        summary: String,
        diagnostics: Value,
    },

    #[error("ambiguous bare task ID '{bare_id}'; pass --prd <id> or a qualified task ID: {}", candidates.join(", "))]
    AmbiguousTaskId {
        bare_id: String,
        candidates: Vec<String>,
    },

    #[error("ambiguous PRD partition; pass --prd <id> or set ANVIL_PRD. Available: {}", available.join(", "))]
    AmbiguousPrd { available: Vec<String> },

    #[error("{0}")]
    NotFound(String),

    #[error("{0}")]
    InvalidInput(String),

    #[error("{0}")]
    SecretLiteralForbidden(String),

    #[error("{message}")]
    GateRejected { message: String, details: Value },

    #[error("{message}")]
    BatchPartialFailure { message: String, details: Value },
}

impl CliError {
    /// Machine-readable error code for JSON error envelopes.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Action(refusal) => refusal.code(),
            Self::InvalidStateRoot(_) => "invalid_state_root",
            Self::AmbiguousTaskId { .. } => "ambiguous_task_id",
            Self::AmbiguousPrd { .. } => "ambiguous_prd",
            Self::NotFound(_) => "not_found",
            Self::InvalidInput(_) => "invalid_input",
            Self::SecretLiteralForbidden(_) => "secret_literal_forbidden",
            Self::PrdParseFailed { .. } => "prd_parse_failed",
            Self::GateRejected { .. } => "evidence_gate_failed",
            Self::BatchPartialFailure { .. } => "batch_partial_failure",
            Self::Store(StoreError::FileConflict { .. }) => "file_conflict",
            Self::Store(StoreError::ClaimPreparationChanged) => "claim_preparation_changed",
            Self::Store(StoreError::ClaimConflict { .. }) => "claim_conflict",
            Self::Store(StoreError::NotFound { .. }) => "not_found",
            Self::Store(StoreError::NotInitialized(_)) => "not_initialized",
            Self::Store(StoreError::AlreadyInitialized(_)) => "already_initialized",
            Self::Store(StoreError::AlreadyExists { .. }) => "already_exists",
            Self::Store(StoreError::ClaimExpired { .. }) => "claim_expired",
            Self::Store(StoreError::MaxClaimAgeExceeded { .. }) => "max_claim_age_exceeded",
            Self::Store(_) => "store_error",
            Self::Git(GitError::DirtySharedTree { .. }) => "dirty_shared_tree",
            Self::Git(GitError::NotARepository { .. }) => "not_a_git_repository",
            Self::Git(GitError::BareRepositoryUnsupported { .. }) => "bare_repository_unsupported",
            Self::Git(GitError::UnbornHead { .. }) => "unborn_head",
            Self::Git(GitError::InvalidRevision { .. }) => "invalid_git_revision",
            Self::Git(GitError::NoMergeBase { .. }) => "no_merge_base",
            Self::Git(GitError::WorktreeAlreadyExists { .. }) => "worktree_already_exists",
            Self::Git(GitError::BranchAlreadyExists { .. }) => "branch_already_exists",
            Self::Git(GitError::DestructiveRemovalRefused { .. }) => "destructive_removal_refused",
            Self::Git(GitError::GitCommandTimedOut { .. }) => "git_command_timed_out",
            Self::Git(GitError::GitCommandFailed { .. }) => "git_command_failed",
            Self::Git(GitError::InvalidInput(_)) => "invalid_input",
            Self::Git(_) => "git_error",
            Self::Server(ServerError::NonLoopbackBind(_) | ServerError::NonLoopbackHost(_)) => {
                "non_loopback_bind"
            }
            Self::Server(ServerError::InvalidConfig(_)) => "invalid_server_config",
            Self::Server(ServerError::Io(_)) => "server_io_error",
            Self::Server(ServerError::Runtime(_)) => "server_runtime_error",
            Self::Core(_) => "core_error",
            Self::Canonical(_) => "canonical_json_error",
            Self::Signing(_) => "signing_error",
            Self::Verify(_) => "verify_error",
            Self::Config(_) => "config_error",
            Self::Gate(_) => "gate_error",
            Self::Scoring(_) => "scoring_error",
            Self::Dependency(_) => "dependency_error",
            Self::Packet(_) => "packet_error",
            Self::Governor(_) => "governor_error",
            Self::Json(_) => "json_error",
            Self::Io(_) => "io_error",
        }
    }

    /// Build a deeply redacted structured JSON error payload.
    #[must_use]
    pub fn to_error_json(&self) -> Value {
        let message = redact_text(&self.to_string());
        let code = self.code();

        let mut raw = match self {
            Self::AmbiguousTaskId {
                bare_id,
                candidates,
            } => json!({
                "code": code,
                "message": message,
                "bare_id": bare_id,
                "candidates": candidates,
            }),
            Self::AmbiguousPrd { available } => json!({
                "code": code,
                "message": message,
                "available": available,
            }),
            Self::PrdParseFailed { diagnostics, .. } => json!({
                "code": code,
                "message": message,
                "diagnostics": diagnostics,
            }),
            Self::GateRejected { details, .. } => json!({
                "code": code,
                "message": message,
                "details": details,
            }),
            Self::BatchPartialFailure { details, .. } => json!({
                "code": code,
                "message": message,
                "details": details,
            }),
            Self::Action(refusal) => {
                let source = std::error::Error::source(refusal);
                let mut error = match source {
                    Some(cause) if cause.is::<StoreError>() => store_details(cause.downcast_ref()),
                    Some(cause) if cause.is::<GitError>() => git_details(cause.downcast_ref()),
                    _ => json!({}),
                };
                if let Some(command) = refusal.next_command() {
                    error["next_command"] = json!(command);
                }
                if let Some(detail) = refusal.detail() {
                    error["detail"] = json!(detail);
                }
                if let Some(holder) = refusal.holder() {
                    error["holder"] = json!(holder);
                }
                error
            }
            Self::Store(error) => store_details(Some(error)),
            Self::Git(error) => git_details(Some(error)),
            _ => json!({
                "code": code,
                "message": message,
            }),
        };
        raw["code"] = json!(code);
        raw["message"] = json!(message);
        redact_json_value(&raw)
    }
}

fn store_details(error: Option<&StoreError>) -> Value {
    match error {
        Some(StoreError::FileConflict {
            file_path,
            blocking_claim_id,
            blocking_task_id,
            blocking_prd_id,
            holder,
        }) => json!({
            "file_path": file_path,
            "blocking_claim_id": blocking_claim_id,
            "blocking_task_id": blocking_task_id,
            "blocking_prd_id": blocking_prd_id,
            "conflicts": serialize_conflicts(std::slice::from_ref(holder.as_ref())),
        }),
        Some(StoreError::ClaimConflict { holder }) => json!({
            "task_id": holder.task_id,
            "conflicts": serialize_conflicts(std::slice::from_ref(holder.as_ref())),
        }),
        _ => json!({}),
    }
}

fn git_details(error: Option<&GitError>) -> Value {
    match error {
        Some(GitError::DirtySharedTree {
            repo_root,
            dirty_paths,
            truncated,
        }) => json!({
            "repo_root": repo_root.display().to_string(),
            "dirty_paths": dirty_paths,
            "truncated": truncated,
        }),
        Some(GitError::WorktreeAlreadyExists { path }) => json!({
            "path": path.display().to_string(),
        }),
        Some(GitError::BranchAlreadyExists { branch }) => json!({
            "branch": branch,
        }),
        Some(GitError::DestructiveRemovalRefused {
            name,
            worktree_root,
            reasons,
        }) => json!({
            "name": name,
            "worktree_root": worktree_root.display().to_string(),
            "reasons": reasons,
        }),
        _ => json!({}),
    }
}

fn serialize_conflicts(conflicts: &[ConflictHolderDiagnostics]) -> Value {
    serde_json::to_value(conflicts).unwrap_or_else(|_| Value::Array(Vec::new()))
}

pub(crate) fn env_home_dir() -> Result<PathBuf, CliError> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            CliError::InvalidStateRoot(
                "HOME / USERPROFILE environment variable is not set".to_owned(),
            )
        })
}

pub fn resolve_workspace(
    opts: &GlobalOpts,
    layout_override: Option<StateLayout>,
) -> Result<ResolvedWorkspace, CliError> {
    Ok(anvil_actions::workspace::resolve_workspace(
        opts.cwd.as_deref(),
        opts.state_dir.as_deref(),
        layout_override,
    )?)
}

/// Resolve workspace strictly from an active tool target directory (used by coalesced hooks so
/// they scope to the edited/executed target path rather than a hardcoded root or stale `ANVIL_ROOT`).
pub fn resolve_workspace_for_target(
    opts: &GlobalOpts,
    target_dir: &Path,
) -> Result<ResolvedWorkspace, CliError> {
    if opts.state_dir.is_some() || opts.cwd.is_some() {
        return resolve_workspace(opts, None);
    }
    let existing = nearest_existing_dir(target_dir).ok_or_else(|| {
        CliError::InvalidStateRoot(format!(
            "target path has no existing directory ancestor: {}",
            target_dir.display()
        ))
    })?;
    Ok(anvil_actions::workspace::resolve_workspace(
        Some(&existing),
        None,
        None,
    )?)
}

/// Resolve workspace while tolerating malformed `config.yaml` (used by read-only `doctor` so
/// a broken config is surfaced as a structured finding instead of aborting all other probes).
pub fn resolve_workspace_lenient_config(
    opts: &GlobalOpts,
) -> Result<(ResolvedWorkspace, Option<anvil_core::ConfigError>), CliError> {
    Ok(anvil_actions::workspace::resolve_workspace_lenient_config(
        opts.cwd.as_deref(),
        opts.state_dir.as_deref(),
    )?)
}

fn nearest_existing_dir(start: &Path) -> Option<PathBuf> {
    let mut cur = Some(start);
    while let Some(p) = cur {
        if p.is_dir() {
            return Some(p.to_path_buf());
        }
        cur = p.parent();
    }
    None
}

/// Resolve actor identity with consistent precedence:
/// `--actor` > `$ANVIL_ACTOR` > `$ANVIL_GATE_ACTOR` > derived (`$USER` + optional session suffix | `"agent"`).
pub fn resolve_actor(explicit: Option<&str>, fallback: &str) -> Result<ActorId, CliError> {
    if let Some(raw) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(ActorId::new(raw)?);
    }
    for env_key in ["ANVIL_ACTOR", "ANVIL_GATE_ACTOR"] {
        if let Ok(val) = std::env::var(env_key) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Ok(ActorId::new(trimmed)?);
            }
        }
    }
    let base_raw = std::env::var("USER")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| fallback.to_owned());
    let base = sanitize_actor_component(&base_raw);
    let derived = match detect_session_id() {
        Some(sess) => {
            let short = sanitize_actor_component(sess.get(..12).unwrap_or(&sess));
            if short.is_empty() {
                base
            } else {
                format!("{base}-{short}")
            }
        }
        None => base,
    };
    let final_actor = if derived.is_empty() {
        "agent".to_owned()
    } else {
        derived
    };
    Ok(ActorId::new(final_actor)?)
}

fn sanitize_actor_component(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if out.len() >= 48 {
            break;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | ':' | '.') {
            out.push(ch);
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches(|c| matches!(c, '-' | '.' | ':'));
    if trimmed.is_empty() || !trimmed.as_bytes()[0].is_ascii_alphanumeric() {
        "agent".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Detect the active harness name from standard harness environment variables (`OQ001`).
#[must_use]
pub fn detect_harness_name() -> Option<String> {
    if let Ok(explicit) = std::env::var("ANVIL_HARNESS") {
        let t = explicit.trim();
        if !t.is_empty() {
            return Some(t.to_ascii_lowercase());
        }
    }
    if env_truthy("CLAUDE_CODE")
        || env_truthy("CLAUDECODE")
        || env_nonempty("CLAUDE_CODE_SESSION_ID")
    {
        return Some("claude-code".to_owned());
    }
    if env_nonempty("CODEX_SESSION_ID") || env_truthy("CODEX_CLI") {
        return Some("codex".to_owned());
    }
    if env_nonempty("ANTIGRAVITY_SESSION_ID") || env_nonempty("AGY_SESSION_ID") {
        return Some("antigravity".to_owned());
    }
    if env_nonempty("PI_SESSION_ID") || env_truthy("PI_CODING_AGENT") {
        return Some("pi".to_owned());
    }
    None
}

/// Detect the full untruncated per-loop session ID from harness/Anvil environment variables (`OQ001`).
#[must_use]
pub fn detect_session_id() -> Option<String> {
    for var in [
        "ANVIL_SESSION_ID",
        "CLAUDE_CODE_SESSION_ID",
        "CODEX_SESSION_ID",
        "ANTIGRAVITY_SESSION_ID",
        "AGY_SESSION_ID",
        "PI_SESSION_ID",
    ] {
        if let Ok(v) = std::env::var(var) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

/// Detect `WorktreeKind` (`primary | linked_harness | anvil_managed`) for `working_dir` (`OQ001`).
#[must_use]
pub fn detect_worktree_kind(working_dir: &Path) -> WorktreeKind {
    let mut cur = Some(working_dir);
    while let Some(dir) = cur {
        let dot_git = dir.join(".git");
        if let Ok(meta) = fs::symlink_metadata(&dot_git) {
            if meta.is_dir() {
                return WorktreeKind::Primary;
            }
            if meta.is_file() && !meta.file_type().is_symlink() {
                // Linked git worktree (`gitdir: ...`). Distinguish Anvil-managed worktrees
                // (`wt-<task>` or under `.worktrees/`) from harness-created linked worktrees.
                let dir_str = dir.to_string_lossy();
                let basename = dir.file_name().and_then(|n| n.to_str()).unwrap_or_default();
                let is_anvil_named = basename.starts_with("wt-")
                    || dir_str.contains("/.worktrees/")
                    || dir_str.contains("\\.worktrees\\");
                if is_anvil_named {
                    return WorktreeKind::AnvilManaged;
                }
                if let Some(gitdir) = read_small_text(&dot_git, MAX_GITDIR_POINTER_BYTES)
                    && (gitdir.contains("wt-") || gitdir.contains(".worktrees"))
                {
                    return WorktreeKind::AnvilManaged;
                }
                return WorktreeKind::LinkedHarness;
            }
        }
        cur = dir.parent();
    }
    WorktreeKind::Primary
}

/// Build validated [`ClaimIdentity`] combining explicit CLI flags with automatic environment/worktree detection.
pub fn build_claim_identity(
    working_dir: &Path,
    explicit_harness: Option<&str>,
    explicit_session_id: Option<&str>,
    explicit_session_tag: Option<&str>,
    explicit_worktree_kind: Option<WorktreeKind>,
) -> Result<ClaimIdentity, CliError> {
    let harness_name = explicit_harness
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(detect_harness_name);
    let session_id = explicit_session_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(detect_session_id);
    let session_tag = explicit_session_tag
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let worktree_kind = explicit_worktree_kind.unwrap_or_else(|| detect_worktree_kind(working_dir));

    let identity = ClaimIdentity {
        harness_name,
        session_id,
        session_tag,
        worktree_kind: Some(worktree_kind),
    };
    Ok(identity.validate_and_normalize()?)
}

fn env_nonempty(key: &str) -> bool {
    std::env::var(key).is_ok_and(|v| !v.trim().is_empty())
}

fn env_truthy(key: &str) -> bool {
    std::env::var(key).is_ok_and(|v| {
        let t = v.trim();
        !t.is_empty() && t != "0" && !t.eq_ignore_ascii_case("false")
    })
}

fn read_small_text(path: &Path, max_bytes: usize) -> Option<String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts.open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut buf = Vec::new();
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    file.take(limit).read_to_end(&mut buf).ok()?;
    if buf.len() > max_bytes {
        return None;
    }
    String::from_utf8(buf).ok()
}

/// Read a bounded regular UTF-8 file (`O_NOFOLLOW | O_NONBLOCK`) with an explicit byte limit.
pub fn read_bounded_utf8_with_limit(path: &Path, max_bytes: usize) -> Result<String, CliError> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(CliError::InvalidInput(format!(
            "path is not a regular file: {}",
            path.display()
        )));
    }
    let limit = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if meta.len() > limit {
        return Err(CliError::InvalidInput(format!(
            "file exceeds maximum allowed size ({max_bytes} bytes): {}",
            path.display()
        )));
    }
    let mut buf = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(CliError::InvalidInput(format!(
            "file exceeds maximum allowed size ({max_bytes} bytes): {}",
            path.display()
        )));
    }
    String::from_utf8(buf)
        .map_err(|e| CliError::InvalidInput(format!("file is not valid UTF-8: {e}")))
}

/// Read a bounded regular UTF-8 JSON file (used for `--receipts-file` and `proof` files).
pub fn read_bounded_json_file(path: &Path) -> Result<String, CliError> {
    read_bounded_utf8_with_limit(path, MAX_LOCAL_JSON_FILE_BYTES)
}

/// Normalize a user-supplied `--prd` argument into a validated [`PrdId`].
///
/// Accepts `PRD-feature-x`, `feature-x` (`-> PRD-feature-x`), or `default`/`prd` (`-> PRD-default`).
pub fn normalize_prd_input(raw: &str) -> Result<PrdId, CliError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CliError::InvalidInput("PRD id cannot be empty".to_owned()));
    }
    if trimmed.eq_ignore_ascii_case("default") || trimmed.eq_ignore_ascii_case("prd") {
        return Ok(PrdId::new("PRD-default")?);
    }
    if trimmed.starts_with("PRD-") {
        return Ok(PrdId::new(trimmed)?);
    }
    Ok(PrdId::new(format!("PRD-{trimmed}"))?)
}

/// Extract the lowercase/clean partition slug from a [`PrdId`] (`PRD-feature-x` -> `feature-x`).
#[must_use]
pub fn prd_slug(prd_id: &PrdId) -> &str {
    prd_id
        .as_str()
        .strip_prefix("PRD-")
        .unwrap_or(prd_id.as_str())
}

/// True iff `prd_id` represents the canonical default PRD partition (`PRD-default`).
#[must_use]
pub fn is_default_prd(prd_id: &PrdId) -> bool {
    prd_id.as_str() == "PRD-default"
}

/// Resolve the target [`PrdId`] for commands that operate on a PRD partition.
pub fn resolve_target_prd(store: &Store, explicit_prd: Option<&str>) -> Result<PrdId, CliError> {
    if let Some(raw) = explicit_prd.map(str::trim).filter(|s| !s.is_empty()) {
        return normalize_prd_input(raw);
    }
    let prds = store.list_prds()?;
    if prds.len() == 1 {
        return Ok(prds[0].prd_id.clone());
    }
    if let Some(def) = prds.iter().find(|p| is_default_prd(&p.prd_id)) {
        return Ok(def.prd_id.clone());
    }
    if prds.is_empty() {
        return Err(CliError::NotFound(
            "no PRD exists yet; run `anvil-rs prd parse` or `anvil-rs prd create` first".to_owned(),
        ));
    }
    Err(CliError::AmbiguousPrd {
        available: prds.into_iter().map(|p| p.prd_id.to_string()).collect(),
    })
}

/// Resolve a user-supplied task ID (bare `T001` or qualified `feature-x:T001`) with strict
/// `--prd` qualification and ambiguous bare-ID disambiguation (`R015`, AC #3).
///
/// Rules:
/// - When `--prd <p>` is provided and `raw_task_id` is bare (`T001`), resolves strictly within
///   `<p>` (`<slug>:T001`, `PRD-<slug>:T001`, or bare `T001` ONLY if owned by `<p>`). NEVER
///   silently falls back to `default:T001` or another PRD!
/// - When `--prd` is NOT provided and `raw_task_id` is bare (`T001`), resolves uniquely if
///   exactly one task matches across PRDs, or fails with [`CliError::AmbiguousTaskId`] listing
///   all matching qualified candidates.
pub fn resolve_task_id(
    store: &Store,
    raw_task_id: &str,
    explicit_prd: Option<&str>,
) -> Result<TaskId, CliError> {
    let trimmed = raw_task_id.trim();
    let parsed = TaskId::new(trimmed)?;
    let prd_filter = match explicit_prd.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw_prd) => Some(normalize_prd_input(raw_prd)?),
        None => None,
    };

    // Case 1: Caller supplied an explicit PRD-qualified task ID (`feature-x:T001` / `PRD-feature-x:T001`).
    if let Some(prefix) = parsed.prd_prefix() {
        let bare = parsed.bare_part();
        let target_prd_from_prefix = normalize_prd_input(prefix)?;
        if let Some(ref explicit) = prd_filter
            && *explicit != target_prd_from_prefix
        {
            return Err(CliError::InvalidInput(format!(
                "task ID '{parsed}' targets PRD '{target_prd_from_prefix}', conflicting with --prd '{explicit}'"
            )));
        }

        if let Ok(task) = store.get_task(&parsed) {
            if let Some(ref explicit) = prd_filter
                && task.prd_id != *explicit
            {
                return Err(CliError::NotFound(format!(
                    "task '{parsed}' belongs to PRD '{}', not '{explicit}'",
                    task.prd_id
                )));
            }
            return Ok(task.task_id);
        }

        // Also check alternate canonical qualification spelling within the exact same PRD.
        let slug = prd_slug(&target_prd_from_prefix);
        let alt_slug = TaskId::qualify(slug, bare)?;
        if alt_slug != parsed
            && let Ok(task) = store.get_task(&alt_slug)
            && task.prd_id == target_prd_from_prefix
        {
            return Ok(task.task_id);
        }
        let alt_full = TaskId::qualify(target_prd_from_prefix.as_str(), bare)?;
        if alt_full != parsed
            && let Ok(task) = store.get_task(&alt_full)
            && task.prd_id == target_prd_from_prefix
        {
            return Ok(task.task_id);
        }
        // Check bare `T###` ONLY when owned by `target_prd_from_prefix` (for example,
        // `default:T001` or `PRD-default:T001` addressing a task planned bare under `PRD-default`).
        let bare_tid = TaskId::new(bare)?;
        if let Ok(task) = store.get_task(&bare_tid)
            && task.prd_id == target_prd_from_prefix
        {
            return Ok(task.task_id);
        }

        return Err(CliError::NotFound(format!(
            "task '{parsed}' not found in PRD '{target_prd_from_prefix}'"
        )));
    }

    // Case 2: Bare task ID (`T001`) WITH explicit `--prd` / `$ANVIL_PRD`.
    // NEVER silently fall back to `default:T001` or any other PRD!
    if let Some(target_prd) = prd_filter {
        let slug = prd_slug(&target_prd);
        let slug_qualified = TaskId::qualify(slug, parsed.as_str())?;
        if let Ok(task) = store.get_task(&slug_qualified)
            && task.prd_id == target_prd
        {
            return Ok(task.task_id);
        }
        let full_qualified = TaskId::qualify(target_prd.as_str(), parsed.as_str())?;
        if let Ok(task) = store.get_task(&full_qualified)
            && task.prd_id == target_prd
        {
            return Ok(task.task_id);
        }
        if let Ok(task) = store.get_task(&parsed)
            && task.prd_id == target_prd
        {
            return Ok(task.task_id);
        }

        return Err(CliError::NotFound(format!(
            "task '{}' (qualified '{slug_qualified}') not found in PRD '{target_prd}'",
            parsed
        )));
    }

    // Case 3: Bare task ID (`T001`) WITHOUT `--prd`.
    // Scan all tasks to support unique bare resolution and helpful multi-PRD disambiguation.
    let all_tasks = store.list_tasks()?;
    let matches: Vec<_> = all_tasks
        .into_iter()
        .filter(|t| t.task_id == parsed || t.task_id.bare_part() == parsed.as_str())
        .collect();

    match matches.as_slice() {
        [] => Err(CliError::NotFound(format!("task '{parsed}' not found"))),
        [only] => Ok(only.task_id.clone()),
        many => {
            let candidates = many
                .iter()
                .map(|t| format!("{} (prd={})", t.task_id, t.prd_id))
                .collect();
            Err(CliError::AmbiguousTaskId {
                bare_id: parsed.to_string(),
                candidates,
            })
        }
    }
}

/// Resolve a user-supplied task ID against an already-loaded read-only [`TaskView`] slice
/// using the exact same `--prd` qualification and ambiguity rules as [`resolve_task_id`].
pub fn resolve_task_id_from_views(
    tasks: &[TaskView],
    raw_task_id: &str,
    explicit_prd: Option<&str>,
) -> Result<TaskId, CliError> {
    let trimmed = raw_task_id.trim();
    let parsed = TaskId::new(trimmed)?;
    let prd_filter = match explicit_prd.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw_prd) => Some(normalize_prd_input(raw_prd)?),
        None => None,
    };
    let find_exact = |tid: &TaskId| tasks.iter().find(|t| t.task_id == *tid);

    if let Some(prefix) = parsed.prd_prefix() {
        let bare = parsed.bare_part();
        let target_prd_from_prefix = normalize_prd_input(prefix)?;
        if let Some(ref explicit) = prd_filter
            && *explicit != target_prd_from_prefix
        {
            return Err(CliError::InvalidInput(format!(
                "task ID '{parsed}' targets PRD '{target_prd_from_prefix}', conflicting with --prd '{explicit}'"
            )));
        }

        if let Some(task) = find_exact(&parsed) {
            if let Some(ref explicit) = prd_filter
                && task.prd_id != *explicit
            {
                return Err(CliError::NotFound(format!(
                    "task '{parsed}' belongs to PRD '{}', not '{explicit}'",
                    task.prd_id
                )));
            }
            return Ok(task.task_id.clone());
        }

        let slug = prd_slug(&target_prd_from_prefix);
        let alt_slug = TaskId::qualify(slug, bare)?;
        if alt_slug != parsed
            && let Some(task) = find_exact(&alt_slug)
            && task.prd_id == target_prd_from_prefix
        {
            return Ok(task.task_id.clone());
        }
        let alt_full = TaskId::qualify(target_prd_from_prefix.as_str(), bare)?;
        if alt_full != parsed
            && let Some(task) = find_exact(&alt_full)
            && task.prd_id == target_prd_from_prefix
        {
            return Ok(task.task_id.clone());
        }
        let bare_tid = TaskId::new(bare)?;
        if let Some(task) = find_exact(&bare_tid)
            && task.prd_id == target_prd_from_prefix
        {
            return Ok(task.task_id.clone());
        }

        return Err(CliError::NotFound(format!(
            "task '{parsed}' not found in PRD '{target_prd_from_prefix}'"
        )));
    }

    if let Some(target_prd) = prd_filter {
        let slug = prd_slug(&target_prd);
        let slug_qualified = TaskId::qualify(slug, parsed.as_str())?;
        if let Some(task) = find_exact(&slug_qualified)
            && task.prd_id == target_prd
        {
            return Ok(task.task_id.clone());
        }
        let full_qualified = TaskId::qualify(target_prd.as_str(), parsed.as_str())?;
        if let Some(task) = find_exact(&full_qualified)
            && task.prd_id == target_prd
        {
            return Ok(task.task_id.clone());
        }
        if let Some(task) = find_exact(&parsed)
            && task.prd_id == target_prd
        {
            return Ok(task.task_id.clone());
        }
        return Err(CliError::NotFound(format!(
            "task '{parsed}' not found in PRD '{target_prd}'"
        )));
    }

    let matches: Vec<&TaskView> = tasks
        .iter()
        .filter(|t| t.task_id == parsed || t.task_id.bare_part() == parsed.as_str())
        .collect();
    match matches.len() {
        0 => Err(CliError::NotFound(format!("task '{parsed}' not found"))),
        1 => Ok(matches[0].task_id.clone()),
        _ => {
            let candidates = matches.into_iter().map(|t| t.task_id.to_string()).collect();
            Err(CliError::AmbiguousTaskId {
                bare_id: parsed.to_string(),
                candidates,
            })
        }
    }
}

/// Map a [`TaskId`] to a filesystem/git-safe component (`:` -> `-`) to avoid NTFS ADS issues.
#[must_use]
pub fn safe_task_filename(task_id: &TaskId) -> String {
    task_id.as_str().replace(':', "-")
}

/// Deterministic portable proof filename (`<safe_task_id>-<event_id>.json`, `R004`).
#[must_use]
pub fn proof_export_filename(task_id: &TaskId, event_id: &EventId) -> String {
    format!("{}-{}.json", safe_task_filename(task_id), event_id.as_str())
}

/// Encode a signed proof (`AcceptanceProof` or `VerifiedProof`) into deterministic canonical
/// UTF-8 JSON ending with a newline (`R004`, `A004`).
pub fn encode_canonical_proof_json<T: Serialize>(proof: &T) -> Result<String, CliError> {
    let mut bytes = canonical_json_bytes(proof)?;
    bytes.push(b'\n');
    String::from_utf8(bytes)
        .map_err(|e| CliError::InvalidInput(format!("canonical proof JSON is not UTF-8: {e}")))
}

/// Verify `<state_dir>` and (if present) `<state_dir>/proofs` are real directories (never symlinks)
/// before mutating or exporting proof artifacts (`R004`).
pub fn validate_proofs_dir_under(state_dir: &Path) -> Result<PathBuf, CliError> {
    let base_meta = fs::symlink_metadata(state_dir)?;
    if base_meta.file_type().is_symlink() || !base_meta.is_dir() {
        return Err(CliError::InvalidInput(format!(
            "refusing to export proofs under symlink or non-directory state root {}",
            state_dir.display()
        )));
    }
    let proofs_dir = state_dir.join(PROOFS_DIRNAME);
    match fs::symlink_metadata(&proofs_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(CliError::InvalidInput(format!(
                    "refusing to traverse symlink or non-directory proofs path at {}",
                    proofs_dir.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(CliError::Io(err)),
    }
    Ok(proofs_dir)
}

/// Validate an explicit export `--out-dir` path component-by-component, refusing control chars,
/// parent traversal (`..`), and any symlink or non-directory ancestor/target (`R004`).
///
/// Returns `(nearest_existing_dir, missing_subdirs_to_create, resolved_out_dir)`.
pub fn validate_symlink_safe_out_dir(
    out_dir: &Path,
    working_dir: &Path,
) -> Result<(PathBuf, Vec<String>, PathBuf), CliError> {
    let raw = out_dir.to_string_lossy();
    if raw.trim().is_empty() {
        return Err(CliError::InvalidInput(
            "--out-dir cannot be empty".to_owned(),
        ));
    }
    if raw.chars().any(char::is_control) {
        return Err(CliError::InvalidInput(
            "--out-dir cannot contain control characters".to_owned(),
        ));
    }
    for comp in out_dir.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(CliError::InvalidInput(format!(
                "refusing parent-directory traversal ('..') in --out-dir: {}",
                out_dir.display()
            )));
        }
    }

    let abs_raw = if out_dir.is_absolute() {
        out_dir.to_path_buf()
    } else {
        working_dir.join(out_dir)
    };

    #[cfg(target_os = "macos")]
    let abs_dir = {
        let mut normalized = abs_raw.clone();
        for sys_alias in ["/var", "/tmp", "/etc"] {
            let alias_path = Path::new(sys_alias);
            if let Ok(rest) = abs_raw.strip_prefix(alias_path) {
                normalized = Path::new("/private")
                    .join(sys_alias.trim_start_matches('/'))
                    .join(rest);
                break;
            }
        }
        normalized
    };
    #[cfg(not(target_os = "macos"))]
    let abs_dir = abs_raw;

    let mut cur = PathBuf::new();
    let mut nearest_existing: Option<PathBuf> = None;
    let mut missing_subdirs: Vec<String> = Vec::new();
    let mut saw_missing = false;

    for comp in abs_dir.components() {
        match comp {
            Component::Prefix(prefix) => {
                cur.push(prefix.as_os_str());
            }
            Component::RootDir => {
                cur.push(Component::RootDir.as_os_str());
                if !saw_missing {
                    nearest_existing = Some(cur.clone());
                }
            }
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(CliError::InvalidInput(format!(
                    "refusing parent-directory traversal ('..') in --out-dir: {}",
                    abs_dir.display()
                )));
            }
            Component::Normal(seg) => {
                let seg_str = seg.to_str().ok_or_else(|| {
                    CliError::InvalidInput(format!(
                        "non-UTF-8 path component in --out-dir: {}",
                        abs_dir.display()
                    ))
                })?;
                cur.push(seg);
                if !saw_missing {
                    match fs::symlink_metadata(&cur) {
                        Ok(meta) => {
                            if meta.file_type().is_symlink() || !meta.is_dir() {
                                return Err(CliError::InvalidInput(format!(
                                    "refusing symlink or non-directory component in --out-dir at {}",
                                    cur.display()
                                )));
                            }
                            nearest_existing = Some(cur.clone());
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                            saw_missing = true;
                            missing_subdirs.push(seg_str.to_owned());
                        }
                        Err(err) => return Err(CliError::Io(err)),
                    }
                } else {
                    missing_subdirs.push(seg_str.to_owned());
                }
            }
        }
    }

    let base_dir = nearest_existing.ok_or_else(|| {
        CliError::InvalidInput(format!(
            "--out-dir has no existing ancestor directory: {}",
            abs_dir.display()
        ))
    })?;
    Ok((base_dir, missing_subdirs, cur))
}

/// Atomically export a canonical signed proof JSON artifact (`0600`) to
/// `<state_dir>/proofs/<safe_task_id>-<event_id>.json` with symlink-safe directory traversal (`R004`).
pub fn export_proof_to_state_dir<T: Serialize>(
    state_dir: &Path,
    task_id: &TaskId,
    event_id: &EventId,
    proof: &T,
) -> Result<PathBuf, CliError> {
    let _ = validate_proofs_dir_under(state_dir)?;
    let content = encode_canonical_proof_json(proof)?;
    let filename = proof_export_filename(task_id, event_id);
    write_symlink_safe_file_under(state_dir, &[PROOFS_DIRNAME], &filename, &content)
}

struct TempFileCleanupGuard {
    path: Option<PathBuf>,
}

impl TempFileCleanupGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileCleanupGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            let _ = fs::remove_file(p);
        }
    }
}

/// Create nested subdirectories one level at a time under `base_dir`, failing closed if `base_dir`
/// or any intermediate component is a symlink or non-directory, then atomically write `filename`
/// (`0600` + `O_NOFOLLOW` + unique temp + rename).
pub fn write_symlink_safe_file_under(
    base_dir: &Path,
    subdirs: &[&str],
    filename: &str,
    content: &str,
) -> Result<PathBuf, CliError> {
    let base_meta = fs::symlink_metadata(base_dir)?;
    if base_meta.file_type().is_symlink() || !base_meta.is_dir() {
        return Err(CliError::InvalidInput(format!(
            "refusing to write under symlink or non-directory root {}",
            base_dir.display()
        )));
    }
    let mut cur = base_dir.to_path_buf();
    for segment in subdirs {
        if segment.is_empty()
            || *segment == "."
            || *segment == ".."
            || segment.contains('/')
            || segment.contains('\\')
        {
            return Err(CliError::InvalidInput(format!(
                "invalid subdirectory component {segment:?}"
            )));
        }
        cur.push(segment);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(CliError::InvalidInput(format!(
                        "refusing to traverse symlink or non-directory component at {}",
                        cur.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let mut builder = DirBuilder::new();
                #[cfg(unix)]
                builder.mode(0o700);
                builder.create(&cur)?;
                let created_meta = fs::symlink_metadata(&cur)?;
                if created_meta.file_type().is_symlink() || !created_meta.is_dir() {
                    return Err(CliError::InvalidInput(format!(
                        "refusing to traverse symlink or non-directory component at {}",
                        cur.display()
                    )));
                }
            }
            Err(err) => return Err(CliError::Io(err)),
        }
    }
    if filename.is_empty()
        || filename == "."
        || filename == ".."
        || filename.contains('/')
        || filename.contains('\\')
    {
        return Err(CliError::InvalidInput(format!(
            "invalid output filename {filename:?}"
        )));
    }
    let out_path = cur.join(filename);
    write_symlink_safe_file(&out_path, content)?;
    Ok(out_path)
}

/// Write UTF-8 text atomically and symlink-safely (`0600` + `O_NOFOLLOW` + unique temp + rename).
pub fn write_symlink_safe_file(path: &Path, content: &str) -> Result<(), CliError> {
    use std::io::Write;
    let parent = path.parent().ok_or_else(|| {
        CliError::InvalidInput(format!("invalid output path: {}", path.display()))
    })?;
    match fs::symlink_metadata(parent) {
        Ok(pmeta) => {
            if pmeta.file_type().is_symlink() || !pmeta.is_dir() {
                return Err(CliError::InvalidInput(format!(
                    "refusing to write through symlink or non-directory parent at {}",
                    parent.display()
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(parent)?;
            let pmeta = fs::symlink_metadata(parent)?;
            if pmeta.file_type().is_symlink() || !pmeta.is_dir() {
                return Err(CliError::InvalidInput(format!(
                    "refusing to write through symlink or non-directory parent at {}",
                    parent.display()
                )));
            }
        }
        Err(err) => return Err(CliError::Io(err)),
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(CliError::InvalidInput(format!(
            "refusing to overwrite symlink or non-regular file at {}",
            path.display()
        )));
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("output");
    let seq = TEMP_WRITE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    let mut tmp = opts.open(&tmp_path)?;
    let mut cleanup_guard = TempFileCleanupGuard::new(tmp_path.clone());
    #[cfg(unix)]
    tmp.set_permissions(fs::Permissions::from_mode(0o600))?;
    tmp.write_all(content.as_bytes())?;
    tmp.sync_all()?;
    drop(tmp);
    fs::rename(&tmp_path, path)?;
    cleanup_guard.disarm();
    sync_parent_dir_best_effort(parent);
    Ok(())
}

fn sync_parent_dir_best_effort(dir: &Path) {
    #[cfg(unix)]
    {
        let mut opts = OpenOptions::new();
        opts.read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW);
        if let Ok(handle) = opts.open(dir) {
            let _ = handle.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
}

/// Canonical JSON success envelope (`{"ok": true, "command": "...", "data": ...}`).
#[derive(Serialize)]
pub struct JsonOkEnvelope<T: Serialize> {
    pub ok: bool,
    pub command: &'static str,
    pub data: T,
}

/// Canonical JSON failure envelope (`{"ok": false, "command": "...", "error": {...}}`).
#[derive(Serialize)]
pub struct JsonErrEnvelope {
    pub ok: bool,
    pub command: &'static str,
    pub error: Value,
}

/// Count tasks per lifecycle status in deterministic sorted key order.
#[must_use]
pub fn count_tasks_by_status(tasks: &[anvil_store::TaskView]) -> BTreeMap<String, usize> {
    let mut counts = BTreeMap::new();
    for task in tasks {
        *counts.entry(task.status.to_string()).or_insert(0) += 1;
    }
    counts
}
