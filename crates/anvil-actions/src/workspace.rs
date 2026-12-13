//! Rust state discovery shared by clients and hook targets. No workspace
//! is initialized during resolution.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use anvil_core::{
    AnvilConfig, ConfigError, ConfigLayer, ConfigLoadOptions, PrdId, StateLayout, TaskId,
    YamlLimits, redact_text,
};
use anvil_store::{
    ANVIL_RS_HOME_ENV, ANVIL_STATE_DIRNAME, MANAGED_PRDS_DIRNAME, StoreError,
    canonicalize_repo_root, is_initialized_state_dir, resolve_rust_home_dir_from_env,
    resolve_workspace_paths_in_rust_home, validate_direct_rust_state_dir, workspace_key_for_root,
};

use crate::{Refusal, RefusalKind};

fn invalid_state(reason: String) -> Refusal {
    Refusal::new(RefusalKind::InvalidStateRoot).with_detail(bound_error_message(&reason))
}

/// Resolved repository, checkout, working directory, state directory, and loaded config for one invocation.
#[derive(Debug, Clone)]
pub struct ResolvedWorkspace {
    /// Working directory where verification commands run (`--cwd` or current directory).
    pub working_dir: PathBuf,
    /// Active checkout root (preserves linked git worktrees instead of collapsing to the main checkout).
    /// Used for artifact assertions, `drift` file checks, and checkout-local reads.
    pub checkout_root: PathBuf,
    /// Canonical main repository root (resolving linked worktree `.git` pointers for shared HOME workspace keys).
    pub repo_root: PathBuf,
    /// Deterministic workspace key (`<slug>-<hash8>`).
    pub workspace_key: String,
    /// Parent workspace directory (`$ANVIL_RS_HOME/workspaces/<key>` or repo root for local).
    pub workspace_dir: PathBuf,
    /// Authoritative `.anvil-rs` state directory (`events.jsonl`, `state.db`, `state.lock`, `prds/`).
    pub state_dir: PathBuf,
    /// Managed PRD Markdown directory (`<state_dir>/prds`).
    pub managed_prds_dir: PathBuf,
    /// Why the state directory was selected.
    pub state_reason: &'static str,
    /// Effective state layout.
    pub layout: StateLayout,
    /// Loaded bounded YAML configuration (`CLI > project > global > default`).
    pub config: AnvilConfig,
}

impl ResolvedWorkspace {
    /// Canonical managed PRD file path for `prd_id` (`<state_dir>/prds/<prd_id>.md`).
    #[must_use]
    pub fn managed_prd_path(&self, prd_id: &PrdId) -> PathBuf {
        self.managed_prds_dir
            .join(format!("{}.md", prd_id.as_str()))
    }

    /// Canonical default PRD file path (`<state_dir>/prds/PRD-default.md`).
    #[must_use]
    pub fn default_prd_path(&self) -> PathBuf {
        self.managed_prds_dir.join("PRD-default.md")
    }
}

/// Reject Unicode BiDi formatting/override characters that can disguise paths or filenames.
pub fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

fn contains_unsafe_control_or_bidi(path: &Path) -> bool {
    path.to_string_lossy()
        .chars()
        .any(|c| c.is_control() || is_bidi_control(c))
}

fn validate_path_chars(path: &Path, label: &str) -> Result<(), Refusal> {
    if contains_unsafe_control_or_bidi(path) {
        return Err(invalid_state(format!(
            "rejected control_characters in {label}: path cannot contain control or bidi characters"
        )));
    }
    Ok(())
}

/// Resolve and validate the isolated Rust home root (`ANVIL_RS_HOME` > `$HOME/.anvil-rs`).
///
/// Never reads legacy `ANVIL_HOME` or `ANVIL_ROOT`, and maps validation failures to bounded
/// `invalid_state`.
pub fn resolve_rust_home_dir() -> Result<PathBuf, Refusal> {
    let dir = resolve_rust_home_dir_from_env().map_err(|err| invalid_state(err.to_string()))?;
    validate_path_chars(&dir, ANVIL_RS_HOME_ENV)?;
    Ok(dir)
}

/// Optional Rust home resolution for config loading:
/// - If `ANVIL_RS_HOME` is explicitly set in the environment and invalid, fails closed!
/// - If `ANVIL_RS_HOME` is unset and `HOME`/`USERPROFILE` is absent (offline `--state-dir`
///   or `--layout local`), returns `Ok(None)`.
fn optional_home(env: &dyn Fn(&str) -> Option<OsString>) -> Result<Option<PathBuf>, Refusal> {
    let explicit = env(ANVIL_RS_HOME_ENV)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let user = env("HOME")
        .or_else(|| env("USERPROFILE"))
        .map(PathBuf::from);
    match anvil_store::resolve_rust_home_dir(explicit.as_deref(), user.as_deref()) {
        Ok(dir) => {
            validate_path_chars(&dir, ANVIL_RS_HOME_ENV)?;
            Ok(Some(dir))
        }
        Err(StoreError::Io(err))
            if explicit.is_none() && err.kind() == std::io::ErrorKind::NotFound =>
        {
            Ok(None)
        }
        Err(err) => Err(invalid_state(err.to_string())),
    }
}

pub fn bound_error_message(raw: &str) -> String {
    const MAX_LEN: usize = 512;
    let redacted = redact_text(raw);
    if redacted.len() <= MAX_LEN {
        return redacted;
    }
    let mut end = MAX_LEN;
    while end > 0 && !redacted.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &redacted[..end])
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

/// Normalize a user-supplied `--prd` argument into a validated [`PrdId`].
///
/// Accepts `PRD-feature-x`, `feature-x` (`-> PRD-feature-x`), or `default`/`prd` (`-> PRD-default`).
pub fn normalize_prd_input(raw: &str) -> Result<PrdId, Refusal> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Refusal::new(RefusalKind::InvalidInput).with_detail("PRD id cannot be empty"));
    }
    if trimmed.eq_ignore_ascii_case("default") || trimmed.eq_ignore_ascii_case("prd") {
        return Ok(PrdId::new("PRD-default")?);
    }
    if trimmed.starts_with("PRD-") {
        return Ok(PrdId::new(trimmed)?);
    }
    Ok(PrdId::new(format!("PRD-{trimmed}"))?)
}

/// Use the same lookup order for live commands and read-only views. An exact
/// stored ID and owning PRD take priority over aliases for the whole lifecycle.
/// Return None only for an unscoped bare ID, which needs an ambiguity scan.
pub fn resolve_scoped_task(
    parsed: &TaskId,
    explicit_prd: Option<&str>,
    owner: impl Fn(&TaskId) -> Result<Option<PrdId>, StoreError>,
) -> Result<Option<TaskId>, Refusal> {
    let scope = explicit_prd.map(str::trim).filter(|s| !s.is_empty());
    let prefix = parsed.prd_prefix();
    let Some(raw_target) = scope.or(prefix) else {
        return Ok(None);
    };
    let exact = owner(parsed)?;
    if scope.is_none() && exact.is_some() {
        return Ok(Some(parsed.clone()));
    }
    // A future add may allocate this exact ID. Resolving it as an alias
    // now would silently change the target of the same command later.
    if prefix == Some(TaskId::SMALL_LIST) && exact.is_none() {
        return Err(
            Refusal::new(RefusalKind::NotFound).with_detail(format!("Task '{parsed}' not found."))
        );
    }
    let target = normalize_prd_input(raw_target)?;
    if exact.as_ref() == Some(&target) {
        return Ok(Some(parsed.clone()));
    }
    if let Some(raw) = prefix {
        if raw != raw_target && normalize_prd_input(raw)? != target {
            return Err(Refusal::new(RefusalKind::InvalidInput)
                .with_detail(format!("Task '{parsed}' conflicts with PRD '{target}'.")));
        }
        if let Some(actual) = exact {
            return Err(Refusal::new(RefusalKind::NotFound)
                .with_detail(format!("Task '{parsed}' belongs to PRD '{actual}'.")));
        }
    }
    let bare = parsed.bare_part();
    for candidate in [
        TaskId::qualify(prd_slug(&target), bare)?,
        TaskId::qualify(target.as_str(), bare)?,
        TaskId::new(bare)?,
    ] {
        if candidate != *parsed && owner(&candidate)?.as_ref() == Some(&target) {
            return Ok(Some(candidate));
        }
    }
    Err(Refusal::new(RefusalKind::NotFound)
        .with_detail(format!("Task '{parsed}' not found in PRD '{target}'.")))
}

fn env_layout_override(value: Option<OsString>) -> Result<Option<StateLayout>, Refusal> {
    let Some(raw) = value else {
        return Ok(None);
    };
    match raw.to_string_lossy().trim().to_ascii_lowercase().as_str() {
        "" => Ok(None),
        "local" => Ok(Some(StateLayout::Local)),
        "home" | "workspace" => Ok(Some(StateLayout::Home)),
        _ => Err(Refusal::new(RefusalKind::ConfigError)
            .with_detail("Set ANVIL_STATE_LAYOUT to home or local.")),
    }
}

/// Walk upward from `start` to locate the nearest enclosing git root (`.git` dir or file),
/// initialized in-repo `.anvil-rs/` directory, or ancestor directory owning an initialized Rust
/// HOME workspace (`$ANVIL_RS_HOME/workspaces/<slug>-<hash8>/.anvil-rs/`); falls back to `start`.
///
/// Legacy `.anvil/` directories are intentionally ignored during discovery.
pub fn discover_project_anchor(start: &Path) -> PathBuf {
    let home = resolve_rust_home_dir_from_env().ok();
    project_anchor(start, home.as_deref())
}

fn project_anchor(start: &Path, rust_home: Option<&Path>) -> PathBuf {
    // Never walk up through the Python home or use its files as project markers.
    if anvil_store::path_has_legacy_dot_anvil_component(start)
        || fs::canonicalize(start)
            .is_ok_and(|path| anvil_store::path_has_legacy_dot_anvil_component(&path))
    {
        return start.to_path_buf();
    }
    let mut cur = Some(start);
    while let Some(dir) = cur {
        if dir.join(".git").exists() || is_initialized_state_dir(&dir.join(ANVIL_STATE_DIRNAME)) {
            return dir.to_path_buf();
        }
        if let Some(rh) = rust_home
            && let Ok(canon) = fs::canonicalize(dir)
            && let Ok(paths) = resolve_workspace_paths_in_rust_home(&canon, rh, StateLayout::Home)
            && is_initialized_state_dir(&paths.state_dir)
        {
            return dir.to_path_buf();
        }
        cur = dir.parent();
    }
    start.to_path_buf()
}

/// Resolve isolated Rust workspace and state directory paths (`v0.4 R002`, `T001`):
///
/// 1. Explicit `--state-dir` / `ANVIL_RS_STATE_DIR` -> validated direct Rust state directory
///    (fails closed before mutation on legacy `.anvil`, incompatible DB/log, symlinks, or unsafe paths).
/// 2. Explicit `--cwd` / `--root` -> inspect local `.anvil-rs` or resolve via `layout` (`Home` default
///    under `$ANVIL_RS_HOME` or `$HOME/.anvil-rs`).
/// 3. Current working directory walk-up -> local `.anvil-rs` if initialized or `StateLayout::Local`,
///    otherwise canonical Rust HOME workspace (`$ANVIL_RS_HOME/workspaces/<slug>-<hash8>/.anvil-rs`).
///
/// Inherited legacy `ANVIL_ROOT`, `ANVIL_HOME`, and `.anvil/` directories never redirect Rust
/// workspace resolution or become writable targets.
pub fn resolve_workspace(
    cwd: Option<&Path>,
    state_dir: Option<&Path>,
    layout_override: Option<StateLayout>,
) -> Result<ResolvedWorkspace, Refusal> {
    resolve(cwd, state_dir, layout_override, None, &|key| {
        std::env::var_os(key)
    })
}

/// Resolve an MCP request using the server's environment, including when it
/// has been isolated from the host process environment.
pub fn resolve_workspace_with_env(
    cwd: Option<&Path>,
    state_dir: Option<&Path>,
    env: impl Fn(&str) -> Option<OsString>,
) -> Result<ResolvedWorkspace, Refusal> {
    resolve(cwd, state_dir, None, None, &env)
}

/// Read-only diagnostics can report a malformed config while continuing
/// other probes. Path validation remains mandatory in this mode.
pub fn resolve_workspace_lenient_config(
    cwd: Option<&Path>,
    state_dir: Option<&Path>,
) -> Result<(ResolvedWorkspace, Option<ConfigError>), Refusal> {
    let mut error = None;
    let workspace = resolve(cwd, state_dir, None, Some(&mut error), &|key| {
        std::env::var_os(key)
    })?;
    Ok((workspace, error))
}

fn resolve(
    cwd: Option<&Path>,
    state_dir: Option<&Path>,
    layout_override: Option<StateLayout>,
    mut diagnostic: Option<&mut Option<ConfigError>>,
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Result<ResolvedWorkspace, Refusal> {
    let process_cwd = std::env::current_dir()?;
    let working_dir = cwd.map_or_else(|| process_cwd.clone(), |dir| process_cwd.join(dir));

    validate_path_chars(&working_dir, "cwd")?;
    let home = optional_home(env)?;
    let rust_home = home.as_deref();
    // Priority 1: Explicit `--state-dir` / `ANVIL_RS_STATE_DIR` (validated direct Rust state dir).
    if let Some(explicit_state) = state_dir {
        let candidate = if explicit_state.is_absolute() {
            explicit_state.to_path_buf()
        } else {
            working_dir.join(explicit_state)
        };
        validate_path_chars(&candidate, "state_dir")?;
        let state_dir = validate_direct_rust_state_dir(&candidate)
            .map_err(|err| invalid_state(err.to_string()))?;
        let checkout_root = fs::canonicalize(&working_dir)?;
        let repo_root =
            canonicalize_repo_root(&checkout_root).map_err(|err| invalid_state(err.to_string()))?;
        let workspace_key = workspace_key_for_root(&repo_root);
        let workspace_dir = state_dir
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| state_dir.clone());
        let managed_prds_dir = state_dir.join(MANAGED_PRDS_DIRNAME);
        let local_state_dir = anvil_store::local_rust_state_dir(&repo_root)
            .map_err(|err| invalid_state(err.to_string()))?;
        let config = load_config(rust_home, &local_state_dir, &state_dir, diagnostic)?;
        return Ok(ResolvedWorkspace {
            working_dir,
            checkout_root,
            repo_root,
            workspace_key,
            workspace_dir,
            state_dir,
            managed_prds_dir,
            state_reason: "An explicit state directory was provided.",
            layout: layout_override.unwrap_or(StateLayout::Local),
            config,
        });
    }

    if cwd.is_some() && !working_dir.is_dir() {
        return Err(invalid_state(format!(
            "--cwd/--root path does not exist or is not a directory: {}",
            working_dir.display()
        )));
    }
    let anchor = project_anchor(&working_dir, rust_home);
    let checkout_root = fs::canonicalize(&anchor)?;
    let canonical_repo_root =
        canonicalize_repo_root(&anchor).map_err(|err| invalid_state(err.to_string()))?;
    let local_state_dir = anvil_store::local_rust_state_dir(&canonical_repo_root)
        .map_err(|err| invalid_state(err.to_string()))?;
    let mut cached_local_config = None;
    let (effective_layout, state_reason) = if let Some(explicit) = layout_override {
        (explicit, "An explicit layout was provided.")
    } else if let Some(env_layout) = env_layout_override(env("ANVIL_STATE_LAYOUT"))? {
        (env_layout, "ANVIL_STATE_LAYOUT selected the layout.")
    } else if is_initialized_state_dir(&local_state_dir) {
        (
            StateLayout::Local,
            "The project already has initialized local state.",
        )
    } else {
        let config = load_config(
            rust_home,
            &local_state_dir,
            &local_state_dir,
            diagnostic.as_deref_mut(),
        )?;
        let layout = config.state_layout;
        cached_local_config = Some(config);
        let reason = match layout {
            StateLayout::Local => "Configuration selected local state.",
            StateLayout::Home => "Using the Rust home workspace.",
        };
        (layout, reason)
    };

    let paths = match effective_layout {
        StateLayout::Home => {
            let rust_home = rust_home.ok_or_else(|| {
                invalid_state("HOME / USERPROFILE environment variable is not set".to_owned())
            })?;
            resolve_workspace_paths_in_rust_home(&canonical_repo_root, rust_home, StateLayout::Home)
                .map_err(|err| invalid_state(err.to_string()))?
        }
        StateLayout::Local => resolve_workspace_paths_in_rust_home(
            &canonical_repo_root,
            Path::new(""),
            StateLayout::Local,
        )
        .map_err(|err| invalid_state(err.to_string()))?,
    };

    let config = if paths.state_dir == local_state_dir
        && let Some(config) = cached_local_config
    {
        config
    } else {
        load_config(rust_home, &local_state_dir, &paths.state_dir, diagnostic)?
    };
    Ok(ResolvedWorkspace {
        working_dir,
        state_reason,
        checkout_root,
        repo_root: paths.canonical_repo_root,
        workspace_key: paths.workspace_key,
        workspace_dir: paths.workspace_dir,
        state_dir: paths.state_dir,
        managed_prds_dir: paths.managed_prds_dir,
        layout: effective_layout,
        config,
    })
}

fn load_config(
    rust_home: Option<&Path>,
    local_state_dir: &Path,
    state_dir: &Path,
    diagnostic: Option<&mut Option<ConfigError>>,
) -> Result<AnvilConfig, Refusal> {
    let state_cfg = state_dir.join("config.yaml");
    let repo_cfg = local_state_dir.join("config.yaml");
    // Include non-regular entries so the native loader can reject them.
    let project_path = if fs::symlink_metadata(&state_cfg).is_ok() {
        Some(state_cfg)
    } else if fs::symlink_metadata(&repo_cfg).is_ok() {
        Some(repo_cfg)
    } else {
        None
    };
    let global_path = rust_home
        .map(|rh| rh.join("config.yaml"))
        .filter(|p| fs::symlink_metadata(p).is_ok());

    match anvil_core::config::load_workspace_config(&ConfigLoadOptions {
        global_path: global_path.as_deref(),
        project_path: project_path.as_deref(),
        cli_overrides: ConfigLayer::default(),
        limits: YamlLimits::default(),
        require_project_file: false,
    }) {
        Ok(config) => Ok(config),
        Err(error) => {
            let Some(diagnostic) = diagnostic else {
                return Err(Refusal::new(RefusalKind::ConfigError).with_detail(error.to_string()));
            };
            if diagnostic.is_none() {
                *diagnostic = Some(error);
            }
            Ok(AnvilConfig::default())
        }
    }
}
