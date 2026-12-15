//! Bounded reviewer process helper: allowlisted first-party CLI lookup, model and thinking
//! validation, and fail-closed environment scrubbing (`v0.5-lean-core:T130`).
//!
//! This module owns the single shared policy for preparing local first-party reviewer CLI
//! invocations (`claude`, `codex`, `agy`, `pi`) without adding a detached agent runner.
//! All callers validate the program name, model identifier, thinking level, and child
//! environment before any process is spawned.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Command;

use anvil_core::{contains_secret_literal, redact_text};

/// Strict base environment variable allowlist inherited by spawned first-party harness CLIs.
///
/// Preserves only locale, terminal, temp directory, `PATH`, and user home/XDG config directories
/// required by local first-party CLI subscription authentication stores.
pub const ALLOWED_INHERITED_ENV_VARS: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_RUNTIME_DIR",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TZ",
    "NO_COLOR",
    "TMPDIR",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "SYSTEMROOT",
    "PATHEXT",
    "WINDIR",
];

/// Explicit provider API credentials, gateway overrides, test-runner overrides, dynamic-linker
/// injection variables, and nested-session variables scrubbed fail-closed.
pub const SCRUBBED_EXECUTION_ENV_VARS: &[&str] = &[
    // OpenAI / Codex
    "OPENAI_API_KEY",
    "CODEX_API_KEY",
    "OPENAI_BASE_URL",
    "OPENAI_API_BASE",
    "OPENAI_ORG_ID",
    "OPENAI_ORGANIZATION",
    "OPENAI_PROJECT",
    // Anthropic / Claude
    "ANTHROPIC_API_KEY",
    "CLAUDE_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_CUSTOM_HEADERS",
    "CLAUDE_CODE_USE_BEDROCK",
    "CLAUDE_CODE_USE_VERTEX",
    "CLAUDE_CODE_USE_FOUNDRY",
    "CLAUDE_CODE_API_KEY_HELPER_TTL_MS",
    "CLAUDECODE",
    "CLAUDE_CODE_ENTRYPOINT",
    // Custom / OpenRouter / Azure / AWS Bedrock
    "CUSTOM_LLM_API_KEY",
    "CUSTOM_LLM_BASE_URL",
    "OPENROUTER_API_KEY",
    "AZURE_OPENAI_API_KEY",
    "AZURE_OPENAI_ENDPOINT",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_BEARER_TOKEN_BEDROCK",
    // Gemini / Google / Antigravity
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "GOOGLE_GENAI_USE_VERTEXAI",
    "GOOGLE_GENAI_USE_ENTERPRISE",
    "ANTIGRAVITY_API_KEY",
    "AGY_ADC_AUTH",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "GOOGLE_CLOUD_PROJECT",
    "GOOGLE_CLOUD_LOCATION",
    "GOOGLE_CLOUD_QUOTA_PROJECT",
    "GOOGLE_CLOUD_REGION",
    "GOOGLE_GEMINI_BASE_URL",
    "GEMINI_BASE_URL",
    "GOOGLE_VERTEX_BASE_URL",
    "VERTEX_BASE_URL",
    "AGY_LLM_GATEWAY_URL",
    "AGY_LLM_GATEWAY_PROXY_URL",
    // Dynamic linker, shell startup, test-runner & credential overrides
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "NODE_OPTIONS",
    "NODE_EXTRA_CA_CERTS",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "PYTHONHOME",
    "PIP_INDEX_URL",
    "UV_INDEX_URL",
    "PERL5OPT",
    "RUBYOPT",
    "BASH_ENV",
    "ENV",
    "CDPATH",
    "IFS",
    "PROMPT_COMMAND",
    "ZDOTDIR",
    "SHELL",
    "COMSPEC",
    "SHELLOPTS",
    "BASHOPTS",
    "PS4",
    "GLIBC_TUNABLES",
    "GCONV_PATH",
    "HOSTALIASES",
    "LOCALDOMAIN",
    "RES_OPTIONS",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "CURL_CA_BUNDLE",
    "REQUESTS_CA_BUNDLE",
    "CARGO_TARGET_DIR",
    "RUSTFLAGS",
    "RUSTC_WRAPPER",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "GIT_SSH_COMMAND",
    "GIT_ASKPASS",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_EXTERNAL_DIFF",
    "ANVIL_ROOT",
    "ANVIL_CLAIM_ID",
    "ANVIL_ACTOR",
    "ANVIL_SERVING_HOME",
];

/// Case-insensitive environment variable prefixes scrubbed fail-closed.
pub const SCRUBBED_EXECUTION_ENV_PREFIXES: &[&str] = &[
    "ANTHROPIC_",
    "OPENAI_",
    "GEMINI_",
    "CLAUDE_",
    "CODEX_",
    "AGY_",
    "PI_",
    "CUSTOM_LLM_",
    "OPENROUTER_",
    "AZURE_",
    "AWS_",
    "GOOGLE_",
    "VERTEX_",
    "PYTEST_",
    "NEXTEST_",
    "LD_",
    "DYLD_",
    "OPENSSL_",
    "SSL_",
    "CURL_",
    "REQUESTS_",
    "PERL",
    "RUBY",
    "JAVA_",
    "_JAVA_",
    "BASH_",
    "ZSH_",
    "GIT_",
    "SSH_",
    "CARGO_",
    "RUSTC_",
    "PYTHON",
    "NODE_",
    "ANVIL_",
];

/// Case-insensitive environment variable suffixes scrubbed for defense-in-depth.
pub const SCRUBBED_EXECUTION_ENV_SUFFIXES: &[&str] = &[
    "_API_KEY",
    "_AUTH_TOKEN",
    "_API_BASE",
    "_SECRET_KEY",
    "_ACCESS_TOKEN",
];

/// Host-owned path, home, and runtime variables that may be inherited from the trusted parent
/// process but must never be overridden by caller-supplied `extra_env`.
const FORBIDDEN_EXTRA_ENV_OVERRIDES: &[&str] = &[
    "PATH",
    "PATHEXT",
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "SYSTEMROOT",
    "WINDIR",
    "TMPDIR",
    "TEMP",
    "TMP",
    "USER",
    "LOGNAME",
];

const FORBIDDEN_MODEL_PREFIXES: &[&str] = &[
    "gemini-api:",
    "blade:",
    "evergreen:",
    "beyond-api:",
    "http:",
    "https:",
];

/// Allowed reasoning/thinking effort levels.
pub const ALLOWED_THINKING_LEVELS: &[&str] = &["off", "minimal", "low", "medium", "high", "xhigh"];

/// Typed validation and lookup errors returned before any process is launched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentHelperError {
    /// Program or harness identifier is not in the allowlist.
    DisallowedProgram { requested: String },
    /// Model identifier failed validation (empty, too long, flag injection, bad charset, or
    /// forbidden API/gateway prefix).
    InvalidModel { reason: String },
    /// Thinking/reasoning effort level is not in [`ALLOWED_THINKING_LEVELS`].
    InvalidThinking { reason: String },
    /// Allowlisted program binary could not be found as an executable on `PATH`.
    BinaryNotFound { program: &'static str },
}

impl fmt::Display for AgentHelperError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DisallowedProgram { requested } => {
                write!(
                    f,
                    "harness '{requested}' is not allowlisted (supported: claude, codex, agy, pi)"
                )
            }
            Self::InvalidModel { reason } | Self::InvalidThinking { reason } => {
                write!(f, "{reason}")
            }
            Self::BinaryNotFound { program } => {
                write!(
                    f,
                    "allowlisted CLI executable '{program}' was not found on PATH"
                )
            }
        }
    }
}

impl std::error::Error for AgentHelperError {}

fn sanitize_token_for_error(raw: &str) -> String {
    let redacted = redact_text(raw);
    let cleaned: String = redacted
        .chars()
        .filter(|c| !c.is_control())
        .take(128)
        .collect();
    cleaned
}

/// Strictly closed allowlist of supported local first-party coding-agent CLI harnesses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AllowlistedAgentCli {
    /// First-party Claude Code CLI (`claude`).
    Claude,
    /// First-party Codex CLI (`codex`).
    Codex,
    /// First-party Antigravity CLI (`agy`).
    Agy,
    /// First-party Pi coding agent CLI (`pi`).
    Pi,
}

impl AllowlistedAgentCli {
    /// All allowlisted first-party local harness CLIs in canonical display order.
    pub const ALL: [Self; 4] = [Self::Claude, Self::Codex, Self::Agy, Self::Pi];

    /// Parse a caller-provided harness or program identifier strictly against the allowlist.
    ///
    /// Rejects non-allowlisted binaries, path separators, whitespace, control characters, and
    /// shell metacharacters fail-closed.
    pub fn parse(raw: &str) -> Result<Self, AgentHelperError> {
        let trimmed = raw.trim();
        let valid_token = !trimmed.is_empty()
            && trimmed.len() <= 64
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
        if !valid_token {
            return Err(AgentHelperError::DisallowedProgram {
                requested: sanitize_token_for_error(raw),
            });
        }
        match trimmed.to_ascii_lowercase().as_str() {
            "claude" | "agent-sdk" | "claude-code" => Ok(Self::Claude),
            "codex" => Ok(Self::Codex),
            "agy" | "antigravity" => Ok(Self::Agy),
            "pi" => Ok(Self::Pi),
            _ => Err(AgentHelperError::DisallowedProgram {
                requested: sanitize_token_for_error(trimmed),
            }),
        }
    }

    /// Exact executable name resolved on `PATH`.
    #[must_use]
    pub const fn binary_name(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Agy => "agy",
            Self::Pi => "pi",
        }
    }

    /// Stable provider identifier matching settings/harness taxonomy.
    #[must_use]
    pub const fn provider_id(self) -> &'static str {
        match self {
            Self::Claude => "agent-sdk",
            Self::Codex => "codex",
            Self::Agy => "agy",
            Self::Pi => "pi",
        }
    }

    /// Resolve this allowlisted executable on `path_var` without executing it.
    pub fn resolve_binary(self, path_var: Option<&OsStr>) -> Result<PathBuf, AgentHelperError> {
        let binary = self.binary_name();
        find_executable_in_path(binary, path_var)
            .ok_or(AgentHelperError::BinaryNotFound { program: binary })
    }

    /// Build the fixed headless argv vector (prompt is always delivered via `stdin`, never argv).
    pub fn build_headless_args(
        self,
        model: Option<&str>,
        thinking: Option<&str>,
    ) -> Result<Vec<String>, AgentHelperError> {
        let validated_model = match model {
            Some(m) => Some(validate_model_arg(m)?),
            None => None,
        };
        let validated_thinking = match thinking {
            Some(t) => Some(validate_thinking_arg(t)?),
            None => None,
        };

        let mut args = Vec::new();
        match self {
            Self::Claude => {
                args.push("-p".to_owned());
                args.push("--output-format".to_owned());
                args.push("text".to_owned());
                args.push("--setting-sources".to_owned());
                args.push(String::new());
                args.push("--no-session-persistence".to_owned());
                args.push("--permission-mode".to_owned());
                args.push("plan".to_owned());
                args.push("--disable-slash-commands".to_owned());
                if let Some(m) = validated_model {
                    args.push("--model".to_owned());
                    args.push(m);
                }
            }
            Self::Codex => {
                args.push("exec".to_owned());
                args.push("--sandbox".to_owned());
                args.push("read-only".to_owned());
                if let Some(m) = validated_model {
                    args.push("-m".to_owned());
                    args.push(m);
                }
                if let Some(effort) = validated_thinking {
                    args.push("-c".to_owned());
                    args.push(format!("model_reasoning_effort=\"{effort}\""));
                }
                args.push("-".to_owned());
            }
            Self::Agy => {
                args.push("--print".to_owned());
                args.push("--output-format".to_owned());
                args.push("text".to_owned());
                args.push("--mode".to_owned());
                args.push("plan".to_owned());
                args.push("--sandbox".to_owned());
                args.push("--disable-slash-commands".to_owned());
                if let Some(m) = validated_model {
                    args.push("--model".to_owned());
                    args.push(m);
                }
                if let Some(effort) = validated_thinking
                    && matches!(effort.as_str(), "low" | "medium" | "high" | "xhigh")
                {
                    args.push("--effort".to_owned());
                    args.push(effort);
                }
            }
            Self::Pi => {
                args.push("--print".to_owned());
                args.push("--no-session".to_owned());
                args.push("--no-tools".to_owned());
                args.push("--no-extensions".to_owned());
                args.push("--no-skills".to_owned());
                if let Some(m) = validated_model {
                    args.push("--model".to_owned());
                    args.push(m);
                }
                if let Some(effort) = validated_thinking {
                    args.push("--thinking".to_owned());
                    args.push(effort);
                }
            }
        }
        Ok(args)
    }
}

/// Validate a caller-supplied model identifier against length, flag injection, disallowed
/// characters, and forbidden API/gateway prefixes.
pub fn validate_model_arg(raw: &str) -> Result<String, AgentHelperError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err(AgentHelperError::InvalidModel {
            reason: "model identifier must be 1..=256 characters".to_owned(),
        });
    }
    if trimmed.starts_with('-') {
        return Err(AgentHelperError::InvalidModel {
            reason: "model identifier must not start with '-' (CLI flag injection guard)"
                .to_owned(),
        });
    }
    let valid_chars = trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'/' | b'@'));
    if !valid_chars {
        return Err(AgentHelperError::InvalidModel {
            reason: "model identifier contains disallowed characters".to_owned(),
        });
    }
    let lower = trimmed.to_ascii_lowercase();
    if FORBIDDEN_MODEL_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        return Err(AgentHelperError::InvalidModel {
            reason: format!(
                "model identifier '{}' uses a forbidden API/gateway prefix",
                sanitize_token_for_error(trimmed)
            ),
        });
    }
    Ok(trimmed.to_owned())
}

/// Validate a caller-supplied reasoning/thinking effort level against [`ALLOWED_THINKING_LEVELS`].
pub fn validate_thinking_arg(raw: &str) -> Result<String, AgentHelperError> {
    let lower = raw.trim().to_ascii_lowercase();
    if ALLOWED_THINKING_LEVELS.contains(&lower.as_str()) {
        Ok(lower)
    } else {
        Err(AgentHelperError::InvalidThinking {
            reason: format!(
                "unsupported thinking effort '{}': allowed values are off, minimal, low, medium, high, xhigh",
                sanitize_token_for_error(raw)
            ),
        })
    }
}

/// Return `true` iff `name` is a scrubbed credential, override, test-runner, or linker variable.
#[must_use]
pub fn is_scrubbed_execution_env_var(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    if SCRUBBED_EXECUTION_ENV_VARS.contains(&upper.as_str()) {
        return true;
    }
    if SCRUBBED_EXECUTION_ENV_PREFIXES
        .iter()
        .any(|prefix| upper.starts_with(prefix))
    {
        return true;
    }
    SCRUBBED_EXECUTION_ENV_SUFFIXES
        .iter()
        .any(|suffix| upper.ends_with(suffix))
}

fn is_allowed_inherited_env_var(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    ALLOWED_INHERITED_ENV_VARS.contains(&upper.as_str())
}

/// Return `true` iff `key` is a valid POSIX environment variable identifier (`[A-Za-z_][A-Za-z0-9_]*`, 1..=128 bytes).
#[must_use]
pub fn is_valid_posix_env_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    let first_ok = bytes[0].is_ascii_alphabetic() || bytes[0] == b'_';
    first_ok
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Return `true` iff `key` must never be overridden by caller-supplied `extra_env`.
#[must_use]
pub fn is_forbidden_extra_env_var(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    is_scrubbed_execution_env_var(&upper)
        || FORBIDDEN_EXTRA_ENV_OVERRIDES.contains(&upper.as_str())
        || upper.starts_with("XDG_")
}

fn is_valid_extra_env_entry(key: &str, val: &str) -> bool {
    is_valid_posix_env_key(key)
        && !is_forbidden_extra_env_var(key)
        && !val.chars().any(char::is_control)
        && !contains_secret_literal(val)
}

/// Build a strict allowlisted & scrubbed child environment without mutating the parent process.
///
/// Only variables in [`ALLOWED_INHERITED_ENV_VARS`] (and never matching
/// [`is_scrubbed_execution_env_var`]) are inherited from `parent_env`. Caller-supplied
/// `extra_env` entries are filtered to strict POSIX keys (`[A-Za-z_][A-Za-z0-9_]*`) excluding all
/// scrubbed and host-override keys, control characters, and secret literals. When `path_override`
/// is supplied, `PATH` is explicitly pinned to that value.
#[must_use]
pub fn build_scrubbed_execution_env(
    parent_env: &[(OsString, OsString)],
    extra_env: &BTreeMap<String, String>,
    path_override: Option<&OsStr>,
) -> Vec<(OsString, OsString)> {
    let mut filtered: BTreeMap<OsString, OsString> = BTreeMap::new();

    for (key, val) in parent_env {
        let Some(k) = key.to_str() else {
            continue;
        };
        if !is_allowed_inherited_env_var(k) || is_scrubbed_execution_env_var(k) {
            continue;
        }
        #[cfg(windows)]
        let map_key = OsString::from(k.to_ascii_uppercase());
        #[cfg(not(windows))]
        let map_key = key.clone();
        filtered.insert(map_key, val.clone());
    }

    for (key, val) in extra_env {
        if !is_valid_extra_env_entry(key, val) {
            continue;
        }
        #[cfg(windows)]
        let map_key = OsString::from(key.to_ascii_uppercase());
        #[cfg(not(windows))]
        let map_key = OsString::from(key);
        filtered.insert(map_key, OsString::from(val));
    }

    if let Some(path_val) = path_override {
        filtered.insert(OsString::from("PATH"), path_val.to_os_string());
    }

    filtered.into_iter().collect()
}

fn is_safe_binary_name(binary: &str) -> bool {
    !binary.is_empty()
        && binary.len() <= 128
        && binary != "."
        && binary != ".."
        && !binary.contains('/')
        && !binary.contains('\\')
        && !binary.contains('\0')
        && !binary.chars().any(char::is_control)
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Locate an executable binary on a provided `PATH` value without executing it.
#[must_use]
pub fn find_executable_in_path(binary: &str, path_var: Option<&OsStr>) -> Option<PathBuf> {
    if !is_safe_binary_name(binary) {
        return None;
    }
    let path_os = path_var?;
    if path_os.is_empty() {
        return None;
    }
    #[cfg(windows)]
    let pathext: Vec<String> = {
        let raw = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_owned());
        raw.split(';')
            .filter_map(|ext| {
                let trimmed = ext.trim();
                if trimmed.is_empty() {
                    None
                } else if trimmed.starts_with('.') {
                    Some(trimmed.to_owned())
                } else {
                    Some(format!(".{trimmed}"))
                }
            })
            .collect()
    };

    for dir in std::env::split_paths(path_os) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        #[cfg(windows)]
        {
            for ext in &pathext {
                let candidate = dir.join(format!("{binary}{ext}"));
                if is_executable_file(&candidate) {
                    return Some(candidate);
                }
            }
            let lower_bin = binary.to_ascii_lowercase();
            if pathext
                .iter()
                .any(|ext| lower_bin.ends_with(&ext.to_ascii_lowercase()))
            {
                let direct = dir.join(binary);
                if is_executable_file(&direct) {
                    return Some(direct);
                }
            }
        }
        #[cfg(not(windows))]
        {
            let direct = dir.join(binary);
            if is_executable_file(&direct) {
                return Some(direct);
            }
        }
    }
    None
}

/// Validate a program name against the allowlist and resolve its executable path on `PATH`.
pub fn resolve_allowlisted_binary(
    raw_program: &str,
    path_var: Option<&OsStr>,
) -> Result<(AllowlistedAgentCli, PathBuf), AgentHelperError> {
    let cli = AllowlistedAgentCli::parse(raw_program)?;
    let path = cli.resolve_binary(path_var)?;
    Ok((cli, path))
}

/// Validated, pre-launch command specification for a bounded reviewer CLI invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedAgentCommand {
    /// Allowlisted harness selected.
    pub cli: AllowlistedAgentCli,
    /// Resolved executable path on `PATH`.
    pub binary_path: PathBuf,
    /// Validated headless argv vector (prompt delivered on `stdin`, never argv).
    pub args: Vec<String>,
    /// Scrubbed allowlisted child environment.
    pub env: Vec<(OsString, OsString)>,
}

impl PreparedAgentCommand {
    /// Construct a `std::process::Command` pinned to `binary_path`, `args`, and scrubbed `env`
    /// (always clearing inherited parent environment first).
    #[must_use]
    pub fn to_command(&self) -> Command {
        let mut cmd = Command::new(&self.binary_path);
        cmd.args(&self.args);
        cmd.env_clear();
        for (k, v) in &self.env {
            cmd.env(k, v);
        }
        cmd
    }
}

/// Validate program, model, and thinking level, resolve the executable on `PATH`, and build the
/// scrubbed child environment before launch.
pub fn prepare_bounded_command(
    raw_program: &str,
    model: Option<&str>,
    thinking: Option<&str>,
    parent_env: &[(OsString, OsString)],
    extra_env: &BTreeMap<String, String>,
    path_override: Option<&OsStr>,
) -> Result<PreparedAgentCommand, AgentHelperError> {
    let cli = AllowlistedAgentCli::parse(raw_program)?;
    let args = cli.build_headless_args(model, thinking)?;
    let env = build_scrubbed_execution_env(parent_env, extra_env, path_override);
    let lookup_path = env.iter().rev().find_map(|(k, v)| {
        #[cfg(windows)]
        let is_path = k.to_str().is_some_and(|s| s.eq_ignore_ascii_case("PATH"));
        #[cfg(not(windows))]
        let is_path = k.to_str() == Some("PATH");
        is_path.then(|| v.clone())
    });
    let binary_path = cli.resolve_binary(lookup_path.as_deref())?;
    Ok(PreparedAgentCommand {
        cli,
        binary_path,
        args,
        env,
    })
}
