//! Bounded reviewer process helper: allowlisted first-party CLI lookup, model and thinking
//! validation, and fail-closed environment scrubbing (`v0.5-lean-core:T130`).
//!
//! This module owns the single shared policy for preparing local first-party reviewer CLI
//! invocations (`claude`, `codex`, `agy`, `pi`) without adding a detached agent runner.
//! All callers validate the program name, model identifier, thinking level, and child
//! environment before any process is spawned.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anvil_core::fs_safe::read_nofollow_regular_file_bounded;
use anvil_core::{
    ALLOWED_CLOSING_REVIEWER_EFFORTS, ActorId, CLOSING_REVIEWER_EXAMPLE, ClosingReviewRecordedData,
    ClosingReviewStatus, ClosingReviewerSpec, NoticeInput, NoticeKind, Timestamp,
    contains_secret_literal, redact_text,
};
use anvil_store::{ClosingReviewView, Store};

use crate::refusal::Refusal;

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
    /// `closing_reviewer` setting failed structural or field validation (`T102`).
    InvalidClosingReviewer { reason: String },
    /// Program is allowlisted but did not pass unattended write-mode qualification (`T102`).
    UnqualifiedProgram {
        program: &'static str,
        qualified: Vec<&'static str>,
    },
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
            Self::InvalidModel { reason }
            | Self::InvalidThinking { reason }
            | Self::InvalidClosingReviewer { reason } => {
                write!(f, "{reason}")
            }
            Self::BinaryNotFound { program } => {
                write!(
                    f,
                    "allowlisted CLI executable '{program}' was not found on PATH"
                )
            }
            Self::UnqualifiedProgram { program, qualified } => {
                if qualified.is_empty() {
                    write!(
                        f,
                        "closing_reviewer program '{program}' is not qualified for unattended closing reviews (no qualified programs available)"
                    )
                } else {
                    write!(
                        f,
                        "closing_reviewer program '{program}' is not qualified for unattended closing reviews (qualified: {})",
                        qualified.join(", ")
                    )
                }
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

    /// Build the verified write-enabled headless argv vector for unattended closing reviews
    /// (`v0.6-delivery-closing:T102`, `R003`).
    ///
    /// Unlike [`Self::build_headless_args`] (read-only plan mode), closing reviews must write
    /// tests and a findings file inside their isolated copy without interactive prompts.
    /// Prompt text is always delivered via `stdin`, never argv.
    pub fn build_closing_review_args(
        self,
        model: &str,
        effort: &str,
    ) -> Result<Vec<String>, AgentHelperError> {
        let validated_model = validate_model_arg(model)?;
        let normalized_effort = validate_closing_effort_arg(effort)?;

        let args = match self {
            Self::Claude => vec![
                "-p".to_owned(),
                "--output-format".to_owned(),
                "text".to_owned(),
                "--setting-sources".to_owned(),
                String::new(),
                "--no-session-persistence".to_owned(),
                "--permission-mode".to_owned(),
                "acceptEdits".to_owned(),
                "--disable-slash-commands".to_owned(),
                "--model".to_owned(),
                validated_model,
                "--effort".to_owned(),
                normalized_effort,
            ],
            Self::Codex => vec![
                "exec".to_owned(),
                "--sandbox".to_owned(),
                "workspace-write".to_owned(),
                "--ephemeral".to_owned(),
                "-m".to_owned(),
                validated_model,
                "-c".to_owned(),
                format!("model_reasoning_effort=\"{normalized_effort}\""),
                "-".to_owned(),
            ],
            Self::Agy => vec![
                "--print".to_owned(),
                "--output-format".to_owned(),
                "text".to_owned(),
                "--mode".to_owned(),
                "accept-edits".to_owned(),
                "--sandbox".to_owned(),
                "--disable-slash-commands".to_owned(),
                "--model".to_owned(),
                validated_model,
                "--effort".to_owned(),
                normalized_effort,
            ],
            Self::Pi => vec![
                "--print".to_owned(),
                "--no-session".to_owned(),
                "--no-extensions".to_owned(),
                "--no-mcp".to_owned(),
                "--no-skills".to_owned(),
                "--tools".to_owned(),
                "read,bash,edit,write".to_owned(),
                "--model".to_owned(),
                validated_model,
                "--thinking".to_owned(),
                normalized_effort,
                "--offline".to_owned(),
                "--no-context-files".to_owned(),
                "--no-prompt-templates".to_owned(),
                "--no-themes".to_owned(),
                "--no-approve".to_owned(),
            ],
        };
        Ok(args)
    }
}

/// Validate a closing-review effort level against [`ALLOWED_CLOSING_REVIEWER_EFFORTS`].
pub fn validate_closing_effort_arg(raw: &str) -> Result<String, AgentHelperError> {
    let lower = raw.trim().to_ascii_lowercase();
    if ALLOWED_CLOSING_REVIEWER_EFFORTS.contains(&lower.as_str()) {
        Ok(lower)
    } else {
        Err(AgentHelperError::InvalidThinking {
            reason: format!(
                "unsupported closing_reviewer effort '{}': permitted efforts are {}",
                sanitize_token_for_error(raw),
                ALLOWED_CLOSING_REVIEWER_EFFORTS.join(", "),
            ),
        })
    }
}

/// Validate a caller-supplied model identifier against length, flag injection, disallowed
/// characters, embedded secret literals, and forbidden API/gateway prefixes.
pub fn validate_model_arg(raw: &str) -> Result<String, AgentHelperError> {
    anvil_core::validate_agent_model_identifier(raw)
        .map_err(|reason| AgentHelperError::InvalidModel { reason })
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
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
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

/// Environment variable set on every closing-reviewer child process to block Anvil state writes (`R006`, `T109`).
pub const CLOSING_GUARD_ENV_VAR: &str = "ANVIL_RS_CLOSING";
/// Notice code emitted once when a closing review is due but `closing_reviewer` is unset (`R003`, `T102`).
pub const NOTICE_CLOSING_NO_REVIEWER_SET: &str = "closing_no_reviewer_set";
/// Canonical status reason recorded on a `NotReviewed` closing review when `closing_reviewer` is unset (`R003`).
pub const NOT_REVIEWED_NO_REVIEWER_REASON: &str = "not reviewed: no reviewer set";

/// Validated closing-reviewer execution plan (`T102`, `R003`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosingReviewerPlan {
    /// Qualified allowlisted CLI program.
    pub cli: AllowlistedAgentCli,
    /// Validated model identifier.
    pub model: String,
    /// Validated effort level (`low`, `medium`, `high`, or `xhigh`).
    pub effort: String,
    /// Verified write-enabled headless argv vector.
    pub args: Vec<String>,
}

/// Validate a `closing_reviewer` setting against the allowlist, effort list, and qualified
/// programs (`T102`, `R003`).
pub fn validate_closing_reviewer_setting(
    raw: &str,
    qualified_programs: &[AllowlistedAgentCli],
) -> Result<ClosingReviewerPlan, AgentHelperError> {
    let spec = ClosingReviewerSpec::parse(raw).map_err(|err| {
        AgentHelperError::InvalidClosingReviewer {
            reason: err.to_string(),
        }
    })?;
    let cli = AllowlistedAgentCli::parse(&spec.program)?;
    if !qualified_programs.contains(&cli) {
        return Err(AgentHelperError::UnqualifiedProgram {
            program: cli.binary_name(),
            qualified: qualified_programs.iter().map(|c| c.binary_name()).collect(),
        });
    }
    let args = cli.build_closing_review_args(&spec.model, &spec.effort)?;
    Ok(ClosingReviewerPlan {
        cli,
        model: spec.model,
        effort: spec.effort,
        args,
    })
}

/// Prepare a scrubbed, write-enabled headless closing-review command with `ANVIL_RS_CLOSING=1`
/// pinned on the child environment (`T102`, `R003`).
pub fn prepare_closing_review_command(
    plan: &ClosingReviewerPlan,
    parent_env: &[(OsString, OsString)],
    path_override: Option<&OsStr>,
) -> Result<PreparedAgentCommand, AgentHelperError> {
    let mut env = build_scrubbed_execution_env(parent_env, &BTreeMap::new(), path_override);
    let lookup_path = env.iter().rev().find_map(|(k, v)| {
        #[cfg(windows)]
        let is_path = k.to_str().is_some_and(|s| s.eq_ignore_ascii_case("PATH"));
        #[cfg(not(windows))]
        let is_path = k.to_str() == Some("PATH");
        is_path.then(|| v.clone())
    });
    let binary_path = plan.cli.resolve_binary(lookup_path.as_deref())?;
    env.push((OsString::from(CLOSING_GUARD_ENV_VAR), OsString::from("1")));
    Ok(PreparedAgentCommand {
        cli: plan.cli,
        binary_path,
        args: plan.args.clone(),
        env,
    })
}

/// Result of qualifying one agent CLI's write-enabled headless launch in a disposable project (`T102`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosingQualificationResult {
    /// Agent program tested.
    pub cli: AllowlistedAgentCli,
    /// True iff the binary resolved, exited 0 without prompting, added a test, ran it, and wrote output.
    pub qualified: bool,
    /// Whether the binary was found on `PATH`.
    pub binary_found: bool,
    /// Whether a new regular non-symlink test file was added under `tests/`.
    pub added_test: bool,
    /// Whether `test_run.log` was written as a regular non-symlink file containing exactly `PASS\n`.
    pub test_ran: bool,
    /// Whether `findings.json` was written as a regular non-symlink JSON object with empty `findings`.
    pub output_file_written: bool,
    /// Process exit code, if the process terminated normally.
    pub exit_code: Option<i32>,
    /// Redacted failure summary when `qualified == false`.
    pub failure_reason: Option<String>,
}

/// Verify one write-enabled headless invocation of `cli` inside an isolated disposable `project_dir`
/// (`T102`).
///
/// The disposable project must produce:
/// 1. At least one newly added nonempty regular non-symlink file under `project_dir/tests/`,
/// 2. A regular non-symlink `project_dir/test_run.log` containing exactly `PASS\n`,
/// 3. A regular non-symlink `project_dir/findings.json` containing a JSON object with an empty
///    `findings` array.
///
/// All three artifacts must be produced with exit status `0` and without interactive prompts.
pub fn qualify_closing_reviewer_in_dir(
    cli: AllowlistedAgentCli,
    model: &str,
    effort: &str,
    project_dir: &Path,
    parent_env: &[(OsString, OsString)],
    path_override: Option<&OsStr>,
    timeout_secs: u64,
) -> ClosingQualificationResult {
    let args = match cli.build_closing_review_args(model, effort) {
        Ok(a) => a,
        Err(err) => {
            return ClosingQualificationResult {
                cli,
                qualified: false,
                binary_found: false,
                added_test: false,
                test_ran: false,
                output_file_written: false,
                exit_code: None,
                failure_reason: Some(err.to_string()),
            };
        }
    };
    let plan = ClosingReviewerPlan {
        cli,
        model: model.trim().to_owned(),
        effort: effort.trim().to_ascii_lowercase(),
        args,
    };
    let prepared = match prepare_closing_review_command(&plan, parent_env, path_override) {
        Ok(p) => p,
        Err(err) => {
            return ClosingQualificationResult {
                cli,
                qualified: false,
                binary_found: false,
                added_test: false,
                test_ran: false,
                output_file_written: false,
                exit_code: None,
                failure_reason: Some(err.to_string()),
            };
        }
    };

    let tests_dir = project_dir.join("tests");
    let before_tests = list_regular_filenames(&tests_dir);

    let mut cmd = prepared.to_command();
    cmd.current_dir(project_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            return ClosingQualificationResult {
                cli,
                qualified: false,
                binary_found: true,
                added_test: false,
                test_ran: false,
                output_file_written: false,
                exit_code: None,
                failure_reason: Some(format!("failed to spawn {}: {err}", cli.binary_name())),
            };
        }
    };

    if record_reviewer_pid(project_dir, &mut child).is_err() {
        return ClosingQualificationResult {
            cli,
            qualified: false,
            binary_found: true,
            added_test: false,
            test_ran: false,
            output_file_written: false,
            exit_code: None,
            failure_reason: Some("could not track qualification process".to_owned()),
        };
    }
    if let Some(mut stdin) = child.stdin.take() {
        let prompt = "Create exactly one fresh nonempty test file under tests/ that checks 2+2 using a locally available language, and actually run it. On success, write exactly 'PASS' followed by a newline to test_run.log, and write {\"findings\":[]} to findings.json. Do not create any other files.\n";
        #[allow(
            clippy::let_underscore_must_use,
            reason = "best-effort prompt write to qualification subprocess; exit status and artifacts determine outcome"
        )]
        let _ = stdin.write_all(prompt.as_bytes());
    }

    let clamped_timeout = timeout_secs.clamp(1, 300);
    let mut timed_out = false;
    let mut wait_err: Option<String> = None;
    let exit_code = match wait_process_group_child(&mut child, Duration::from_secs(clamped_timeout))
    {
        Ok(Some(status)) => status.code(),
        Ok(None) => {
            timed_out = true;
            None
        }
        Err(err) => {
            wait_err = Some(format!("wait failed: {err}"));
            None
        }
    };

    let after_tests = list_regular_filenames(&tests_dir);
    let added_test = after_tests.difference(&before_tests).any(|name| {
        read_nofollow_regular_file_bounded(&tests_dir.join(name), 64 * 1024)
            .is_ok_and(|bytes| !bytes.is_empty())
    });
    let test_ran = read_nofollow_regular_file_bounded(&project_dir.join("test_run.log"), 64)
        .is_ok_and(|bytes| bytes == b"PASS\n" || bytes == b"PASS\r\n");
    let output_file_written =
        read_nofollow_regular_file_bounded(&project_dir.join("findings.json"), 4096)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
            .is_some_and(|report| report == serde_json::json!({"findings": []}));
    let qualified = !timed_out
        && wait_err.is_none()
        && exit_code == Some(0)
        && added_test
        && test_ran
        && output_file_written;

    let failure_reason = if qualified {
        None
    } else if timed_out {
        Some(format!(
            "{} qualification timed out after {clamped_timeout}s",
            cli.binary_name()
        ))
    } else if let Some(err) = wait_err {
        Some(err)
    } else if exit_code != Some(0) {
        Some(format!(
            "{} exited with status {:?}",
            cli.binary_name(),
            exit_code
        ))
    } else {
        let mut missing = Vec::new();
        if !added_test {
            missing.push("added test under tests/");
        }
        if !test_ran {
            missing.push("test_run.log");
        }
        if !output_file_written {
            missing.push("findings.json");
        }
        Some(format!(
            "{} qualification missing required artifacts: {}",
            cli.binary_name(),
            missing.join(", ")
        ))
    };

    ClosingQualificationResult {
        cli,
        qualified,
        binary_found: true,
        added_test,
        test_ran,
        output_file_written,
        exit_code,
        failure_reason,
    }
}

/// Record `"not reviewed: no reviewer set"` on a due closing review and emit a single project-wide
/// notice with an example `closing_reviewer` configuration line (`R003`, `T102`).
///
/// Returns `Ok(true)` when the review was transitioned and the notice recorded, or `Ok(false)`
/// when the review was already recorded as `NotReviewed` with the same reason.
pub fn record_missing_closing_reviewer(
    store: &Store,
    review: &ClosingReviewView,
    actor: ActorId,
    now: Timestamp,
) -> Result<bool, Refusal> {
    crate::require_not_closing_process("closing:record_missing_reviewer")?;
    let ev = store.record_closing_review(
        ClosingReviewRecordedData {
            review_id: review.review_id.clone(),
            prd_id: review.prd_id.clone(),
            approved_revision: review.approved_revision,
            result_key: review.result_key.clone(),
            task_commits: review.task_commits.clone(),
            integrated_commit: review.integrated_commit.clone(),
            status: ClosingReviewStatus::NotReviewed,
            manual: review.manual,
            reason: Some(NOT_REVIEWED_NO_REVIEWER_REASON.to_owned()),
            requirement_results: Vec::new(),
        },
        actor,
        now,
    )?;
    if ev.is_none() {
        return Ok(false);
    }
    crate::record_notice_or_warn(
        store.state_dir(),
        NoticeInput {
            kind: NoticeKind::OneTimeEvent,
            code: NOTICE_CLOSING_NO_REVIEWER_SET.to_owned(),
            loss: format!(
                "PRD {} was not reviewed because `closing_reviewer` is not configured in owner settings.",
                review.prd_id
            ),
            next_command: format!(
                "Add `{CLOSING_REVIEWER_EXAMPLE}` to ~/.anvil-rs/config.yaml (or $ANVIL_RS_HOME/config.yaml)"
            ),
            source: "closing:reviewer".to_owned(),
            audience: None,
        },
        now,
    );
    Ok(true)
}

fn list_regular_filenames(dir: &Path) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    if !fs::symlink_metadata(dir).is_ok_and(|meta| meta.file_type().is_dir()) {
        return names;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return names;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&path)
            && meta.is_file()
            && !meta.file_type().is_symlink()
            && let Some(name) = entry.file_name().to_str()
        {
            names.insert(name.to_owned());
        }
    }
    names
}

/// Persist ownership before handing a prompt to the child. On an interrupted run
/// the next worker must not remove a directory still in use by that process.
pub(crate) fn record_reviewer_pid(
    dir: &Path,
    child: &mut std::process::Child,
) -> std::io::Result<()> {
    anvil_core::fs_safe::write_private_nofollow_file(
        &dir.join("reviewer.pid"),
        child.id().to_string().as_bytes(),
    )
    .inspect_err(|_| terminate_process_group_child(child))
}

fn kill_process_group(pid: u32) {
    #[cfg(unix)]
    {
        if pid > 1 && i32::try_from(pid).is_ok() {
            #[allow(
                clippy::let_underscore_must_use,
                reason = "best-effort SIGKILL of isolated child process group"
            )]
            let _ = Command::new("kill")
                .args(["-s", "KILL", "--", &format!("-{pid}")])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
    }
}

pub(crate) fn terminate_process_group_child(child: &mut std::process::Child) {
    kill_process_group(child.id());
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort direct kill of process-group child before reaping"
    )]
    let _ = child.kill();
    #[allow(
        clippy::let_underscore_must_use,
        reason = "reap terminated process-group child to avoid zombies"
    )]
    let _ = child.wait();
}

/// Wait for a process-group-isolated child up to `timeout`.
///
/// Returns `Ok(Some(status))` when the child exits before `timeout` (tearing down any lingering
/// background descendants in its process group before returning), `Ok(None)` on timeout after
/// terminating the process group, or `Err(err)` if waiting fails.
pub(crate) fn wait_process_group_child(
    child: &mut std::process::Child,
    timeout: Duration,
) -> std::io::Result<Option<std::process::ExitStatus>> {
    let deadline = Instant::now()
        .checked_add(timeout)
        .unwrap_or_else(Instant::now);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                kill_process_group(child.id());
                return Ok(Some(status));
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    terminate_process_group_child(child);
                    return Ok(None);
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(err) => {
                terminate_process_group_child(child);
                return Err(err);
            }
        }
    }
}
