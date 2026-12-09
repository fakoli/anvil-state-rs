//! Bounded, zero-shell local first-party harness CLI execution engine (`R009`, `OQ005` A5, `T011.1`).
//!
//! Invokes strictly allowlisted local first-party coding-agent CLIs (`claude`, `codex`, `agy`, `pi`)
//! directly via `std::process::Command::new` (never a shell), delivers prompts exclusively over
//! `stdin`, constructs a scrubbed allowlisted child environment (removing provider API key/base-URL
//! overrides, test-runner overrides, dynamic-linker injection variables, and nested-session tokens),
//! enforces bounded concurrency, wall-clock timeouts, and stdout/stderr byte caps with cancel-safe
//! process-group (`PGID`) termination, and records bounded redacted audit entries (`<= 128`)
//! surfaced through [`HostLogRing`] / `GET /api/v2/host`.

use std::collections::{BTreeMap, VecDeque};
use std::ffi::{OsStr, OsString};
use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anvil_core::{Timestamp, contains_secret_literal, redact_text};
use anvil_protocol::v2::{HostLogLevelV2, HostLogSourceV2};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::{Semaphore, watch};

use crate::error::{ApiError, sanitize_message};
use crate::security::{HostLogRing, find_executable_in_path, generate_hex_token};
use crate::settings::ensure_no_symlink_target;

/// Maximum concurrently running local harness CLI subprocesses.
pub const MAX_CONCURRENT_EXECUTIONS: usize = 2;
/// Maximum total active (waiting + running) local harness execution requests.
pub const MAX_ACTIVE_EXECUTIONS: usize = 4;
/// Maximum bounded redacted execution run records retained in memory.
pub const MAX_EXECUTION_HISTORY: usize = 128;
/// Default wall-clock timeout for a local harness CLI execution (`120` seconds).
pub const DEFAULT_EXECUTION_TIMEOUT_SECS: u64 = 120;
/// Maximum permitted wall-clock timeout for a local harness CLI execution (`600` seconds).
pub const MAX_EXECUTION_TIMEOUT_SECS: u64 = 600;
/// Default maximum stdout bytes retained per execution (`256 KiB`).
pub const DEFAULT_MAX_STDOUT_BYTES: usize = 256 * 1024;
/// Hard upper bound for captured stdout bytes (`512 KiB`).
pub const MAX_EXECUTION_STDOUT_BYTES: usize = 512 * 1024;
/// Default maximum stderr bytes retained per execution (`64 KiB`).
pub const DEFAULT_MAX_STDERR_BYTES: usize = 64 * 1024;
/// Hard upper bound for captured stderr bytes (`128 KiB`).
pub const MAX_EXECUTION_STDERR_BYTES: usize = 128 * 1024;
/// Minimum configurable stdout/stderr capture ceiling (`256` bytes).
pub const MIN_EXECUTION_OUTPUT_BYTES: usize = 256;
/// Maximum stdin prompt payload size (`256 KiB`).
pub const MAX_EXECUTION_PROMPT_BYTES: usize = 256 * 1024;

const REDACT_LOOKAHEAD_BYTES: usize = 4_096;
const HISTORY_EXCERPT_MAX_BYTES: usize = 512;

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

/// Host-owned path, home, and runtime variables that may be inherited from the trusted parent process
/// but must NEVER be overridden by caller-supplied `extra_env`.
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

const ALLOWED_THINKING_LEVELS: &[&str] = &["off", "minimal", "low", "medium", "high", "xhigh"];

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

fn is_valid_posix_env_key(key: &str) -> bool {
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

fn is_forbidden_extra_env_var(key: &str) -> bool {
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

/// Strictly closed allowlist of supported local first-party coding-agent CLI harnesses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LocalHarnessCli {
    /// First-party Claude Code CLI (`claude`).
    Claude,
    /// First-party Codex CLI (`codex`).
    Codex,
    /// First-party Antigravity CLI (`agy`).
    Agy,
    /// First-party Pi coding agent CLI (`pi`).
    Pi,
}

impl LocalHarnessCli {
    /// All allowlisted first-party local harness CLIs in canonical display order.
    pub const ALL: [Self; 4] = [Self::Claude, Self::Codex, Self::Agy, Self::Pi];

    /// Parse a caller-provided harness or provider identifier strictly against the allowlist.
    ///
    /// Rejects non-allowlisted binaries, path separators, whitespace, control characters, and
    /// shell metacharacters fail-closed.
    pub fn parse(raw: &str) -> Result<Self, ExecutionError> {
        let trimmed = raw.trim();
        let valid_token = !trimmed.is_empty()
            && trimmed.len() <= 64
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
        if !valid_token {
            return Err(ExecutionError::DisallowedHarness {
                requested: sanitize_message(raw, &[]),
            });
        }
        match trimmed.to_ascii_lowercase().as_str() {
            "claude" | "agent-sdk" | "claude-code" => Ok(Self::Claude),
            "codex" => Ok(Self::Codex),
            "agy" | "antigravity" => Ok(Self::Agy),
            "pi" => Ok(Self::Pi),
            _ => Err(ExecutionError::DisallowedHarness {
                requested: sanitize_message(trimmed, &[]),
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

    /// Stable provider identifier matching API v2 settings/harness taxonomy.
    #[must_use]
    pub const fn provider_id(self) -> &'static str {
        match self {
            Self::Claude => "agent-sdk",
            Self::Codex => "codex",
            Self::Agy => "agy",
            Self::Pi => "pi",
        }
    }

    /// Build the fixed headless argv vector (prompt is ALWAYS delivered via `stdin`, never argv).
    pub fn build_args(
        self,
        model: Option<&str>,
        thinking: Option<&str>,
    ) -> Result<Vec<String>, ExecutionError> {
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

/// Capability probe record for one allowlisted first-party CLI on `PATH`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalHarnessCapability {
    pub harness: LocalHarnessCli,
    pub provider_id: String,
    pub binary_name: String,
    pub available: bool,
    pub status_detail: String,
}

/// Probe executable availability on `PATH` for all 4 allowlisted harnesses (`claude`, `codex`, `agy`, `pi`).
#[must_use]
pub fn probe_harness_capabilities(path_var: Option<&OsStr>) -> Vec<LocalHarnessCapability> {
    LocalHarnessCli::ALL
        .into_iter()
        .map(|harness| {
            let binary = harness.binary_name();
            let available = find_executable_in_path(binary, path_var).is_some();
            LocalHarnessCapability {
                harness,
                provider_id: harness.provider_id().to_owned(),
                binary_name: binary.to_owned(),
                available,
                status_detail: if available {
                    format!("{binary} CLI executable found on PATH")
                } else {
                    format!("{binary} CLI executable not found on PATH")
                },
            }
        })
        .collect()
}

/// Typed request for one bounded local harness CLI execution.
#[derive(Debug, Clone)]
pub struct ExecutionRequest {
    /// Allowlisted first-party local CLI harness.
    pub harness: LocalHarnessCli,
    /// Prompt payload delivered strictly over `stdin` (never argv).
    pub prompt: String,
    /// Optional model identifier validated against flag injection & forbidden prefixes.
    pub model: Option<String>,
    /// Optional reasoning/thinking effort (`off|minimal|low|medium|high|xhigh`).
    pub thinking: Option<String>,
    /// Optional non-symlink working directory for the child process.
    pub cwd: Option<PathBuf>,
    /// Optional repository ID for audit attribution.
    pub repository_id: Option<String>,
    /// Optional repository display label for audit attribution.
    pub repository_label: Option<String>,
    /// Optional operator actor for audit attribution.
    pub actor: Option<String>,
    /// Optional target identifier (for example task ID) for audit attribution.
    pub task_id: Option<String>,
    /// Hard wall-clock timeout (`1ms..=MAX_EXECUTION_TIMEOUT_SECS`).
    pub timeout: Duration,
    /// Maximum stdout bytes retained (`MIN_EXECUTION_OUTPUT_BYTES..=MAX_EXECUTION_STDOUT_BYTES`).
    pub max_stdout_bytes: usize,
    /// Maximum stderr bytes retained (`MIN_EXECUTION_OUTPUT_BYTES..=MAX_EXECUTION_STDERR_BYTES`).
    pub max_stderr_bytes: usize,
    /// Optional non-secret extra environment variables (scrubbed keys are rejected fail-closed).
    pub extra_env: BTreeMap<String, String>,
    /// Optional explicit `PATH` override used for binary lookup and child `PATH` (for deterministic tests).
    pub path_override: Option<OsString>,
    /// Additional local filesystem paths to scrub from captured output and audit records.
    pub forbidden_paths: Vec<PathBuf>,
}

impl ExecutionRequest {
    /// Construct an [`ExecutionRequest`] with safe bounded defaults.
    #[must_use]
    pub fn new(harness: LocalHarnessCli, prompt: impl Into<String>) -> Self {
        Self {
            harness,
            prompt: prompt.into(),
            model: None,
            thinking: None,
            cwd: None,
            repository_id: None,
            repository_label: None,
            actor: None,
            task_id: None,
            timeout: Duration::from_secs(DEFAULT_EXECUTION_TIMEOUT_SECS),
            max_stdout_bytes: DEFAULT_MAX_STDOUT_BYTES,
            max_stderr_bytes: DEFAULT_MAX_STDERR_BYTES,
            extra_env: BTreeMap::new(),
            path_override: None,
            forbidden_paths: Vec::new(),
        }
    }

    /// Validate all request bounds, arguments, environment overrides, and working directory fail-closed.
    pub fn validate(&self) -> Result<Vec<String>, ExecutionError> {
        if self.prompt.trim().is_empty() {
            return Err(ExecutionError::InvalidRequest {
                reason: "execution prompt cannot be empty".to_owned(),
            });
        }
        if self.prompt.len() > MAX_EXECUTION_PROMPT_BYTES {
            return Err(ExecutionError::InvalidRequest {
                reason: format!(
                    "execution prompt exceeds maximum size of {MAX_EXECUTION_PROMPT_BYTES} bytes"
                ),
            });
        }
        if self.prompt.as_bytes().contains(&0) {
            return Err(ExecutionError::InvalidRequest {
                reason: "execution prompt must not contain NUL bytes".to_owned(),
            });
        }
        if self.timeout.is_zero() || self.timeout > Duration::from_secs(MAX_EXECUTION_TIMEOUT_SECS)
        {
            return Err(ExecutionError::InvalidRequest {
                reason: format!(
                    "execution timeout must be between 1ms and {MAX_EXECUTION_TIMEOUT_SECS}s"
                ),
            });
        }
        if !(MIN_EXECUTION_OUTPUT_BYTES..=MAX_EXECUTION_STDOUT_BYTES)
            .contains(&self.max_stdout_bytes)
        {
            return Err(ExecutionError::InvalidRequest {
                reason: format!(
                    "max_stdout_bytes must be in {MIN_EXECUTION_OUTPUT_BYTES}..={MAX_EXECUTION_STDOUT_BYTES}"
                ),
            });
        }
        if !(MIN_EXECUTION_OUTPUT_BYTES..=MAX_EXECUTION_STDERR_BYTES)
            .contains(&self.max_stderr_bytes)
        {
            return Err(ExecutionError::InvalidRequest {
                reason: format!(
                    "max_stderr_bytes must be in {MIN_EXECUTION_OUTPUT_BYTES}..={MAX_EXECUTION_STDERR_BYTES}"
                ),
            });
        }
        for (key, val) in &self.extra_env {
            if !is_valid_posix_env_key(key) {
                return Err(ExecutionError::InvalidRequest {
                    reason: format!(
                        "extra_env key '{}' must match [A-Za-z_][A-Za-z0-9_]* (<= 128 chars)",
                        sanitize_message(key, &[])
                    ),
                });
            }
            if is_forbidden_extra_env_var(key) {
                return Err(ExecutionError::InvalidRequest {
                    reason: format!(
                        "extra_env must not supply scrubbed or host-override variable '{}'",
                        sanitize_message(key, &[])
                    ),
                });
            }
            if val.chars().any(char::is_control) {
                return Err(ExecutionError::InvalidRequest {
                    reason: format!(
                        "extra_env value for '{}' must not contain control characters",
                        sanitize_message(key, &[])
                    ),
                });
            }
            if contains_secret_literal(val) {
                return Err(ExecutionError::InvalidRequest {
                    reason: format!(
                        "extra_env value for '{}' must not contain secret literals",
                        sanitize_message(key, &[])
                    ),
                });
            }
        }
        if let Some(ref dir) = self.cwd {
            validate_working_directory(dir)?;
        }

        self.harness
            .build_args(self.model.as_deref(), self.thinking.as_deref())
    }
}

/// Terminal state recorded for a bounded local harness execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionOutcomeState {
    Succeeded,
    Failed,
    TimedOut,
    Cancelled,
}

/// Bounded redacted audit record retained in [`LocalExecutionRunner`] history (`<= 128`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionRunRecord {
    pub run_id: String,
    pub repository_id: Option<String>,
    pub task_id: Option<String>,
    pub harness: LocalHarnessCli,
    pub model: Option<String>,
    pub state: ExecutionOutcomeState,
    pub exit_code: Option<i32>,
    pub timed_out: bool,
    pub cancelled: bool,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub local_children_stopped: bool,
    pub started_at: String,
    pub finished_at: String,
    pub duration_ms: u64,
    pub stdout_excerpt: String,
    pub stderr_excerpt: String,
    pub error_code: Option<String>,
    pub error_message: Option<String>,
}

/// Successful bounded execution result containing redacted stdout/stderr and audit metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutionRunResult {
    pub record: ExecutionRunRecord,
    pub stdout: String,
    pub stderr: String,
}

/// Typed fail-closed errors returned by [`LocalExecutionRunner`].
#[derive(Debug, Error)]
pub enum ExecutionError {
    /// Requested harness/binary is not in the closed allowlist or contains illegal characters.
    #[error(
        "disallowed execution harness {requested:?}: only claude, codex, agy, and pi are allowed"
    )]
    DisallowedHarness { requested: String },
    /// Execution request arguments, limits, prompt, or env overrides failed validation.
    #[error("invalid execution request: {reason}")]
    InvalidRequest { reason: String },
    /// Requested working directory is missing, non-directory, or a symlink.
    #[error("invalid execution working directory: {reason}")]
    InvalidWorkingDirectory { reason: String },
    /// Requested allowlisted harness binary was not found on `PATH`.
    #[error("harness CLI '{binary}' is not available on PATH: {detail}")]
    BinaryMissing {
        harness: LocalHarnessCli,
        binary: &'static str,
        detail: String,
    },
    /// Active execution queue is saturated (`MAX_ACTIVE_EXECUTIONS`).
    #[error("too many active local executions ({limit} max); retry shortly")]
    Busy { limit: usize },
    /// Server shutdown was already requested before execution started.
    #[error("server is shutting down; local execution refused")]
    ShuttingDown,
    /// Subprocess failed to spawn directly.
    #[error("failed to spawn local harness '{binary}': {detail}")]
    SpawnFailed {
        binary: &'static str,
        detail: String,
    },
    /// Subprocess exceeded wall-clock timeout and its process group was terminated.
    #[error("local harness '{binary}' timed out after {timeout_ms}ms")]
    TimedOut {
        run_id: String,
        binary: &'static str,
        timeout_ms: u64,
        local_children_stopped: bool,
    },
    /// Subprocess was cancelled via server shutdown or caller cancellation.
    #[error("local harness '{binary}' was cancelled")]
    Cancelled {
        run_id: String,
        binary: &'static str,
        local_children_stopped: bool,
    },
    /// Subprocess exited with a non-zero exit code.
    #[error("local harness '{binary}' exited with status {exit_code:?}: {stderr_excerpt}")]
    NonZeroExit {
        run_id: String,
        binary: &'static str,
        exit_code: Option<i32>,
        stderr_excerpt: String,
    },
}

impl ExecutionError {
    /// Map this execution error to a redacted HTTP API v2 [`ApiError`].
    #[must_use]
    pub fn to_api_error(&self) -> ApiError {
        match self {
            Self::DisallowedHarness { .. } => {
                ApiError::bad_request("disallowed_harness", self.to_string())
            }
            Self::InvalidRequest { .. } => {
                ApiError::bad_request("invalid_execution_request", self.to_string())
            }
            Self::InvalidWorkingDirectory { .. } => {
                ApiError::bad_request("invalid_working_directory", self.to_string())
            }
            Self::BinaryMissing { .. } => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "harness_unavailable",
                self.to_string(),
            ),
            Self::Busy { .. } => ApiError::busy("execution_busy", self.to_string()),
            Self::ShuttingDown => ApiError::busy("server_shutdown", self.to_string()),
            Self::TimedOut { .. } => {
                ApiError::bad_gateway("execution_timed_out", self.to_string(), &[])
            }
            Self::Cancelled { .. } => ApiError::busy("execution_cancelled", self.to_string()),
            Self::SpawnFailed { .. } => {
                ApiError::bad_gateway("execution_spawn_failed", self.to_string(), &[])
            }
            Self::NonZeroExit { .. } => {
                ApiError::bad_gateway("execution_failed", self.to_string(), &[])
            }
        }
    }
}

/// Bounded local first-party harness CLI runner with concurrency limits, PGID teardown,
/// and redacted execution history (`<= 128`) surfaced through [`HostLogRing`].
#[derive(Debug)]
pub struct LocalExecutionRunner {
    host_logs: Arc<HostLogRing>,
    slots: Arc<Semaphore>,
    active_count: Arc<AtomicUsize>,
    history: Arc<Mutex<VecDeque<ExecutionRunRecord>>>,
}

impl LocalExecutionRunner {
    /// Construct a new bounded execution runner wired to `host_logs`.
    #[must_use]
    pub fn new(host_logs: Arc<HostLogRing>) -> Self {
        Self {
            host_logs,
            slots: Arc::new(Semaphore::new(MAX_CONCURRENT_EXECUTIONS)),
            active_count: Arc::new(AtomicUsize::new(0)),
            history: Arc::new(Mutex::new(VecDeque::with_capacity(MAX_EXECUTION_HISTORY))),
        }
    }

    /// Return the current number of active (queued + running) executions.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active_count.load(Ordering::Acquire)
    }

    /// Snapshot bounded redacted execution run history (newest first, `<= 128`).
    #[must_use]
    pub fn history(&self) -> Vec<ExecutionRunRecord> {
        let guard = self
            .history
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.iter().cloned().collect()
    }

    /// Look up one retained execution run record by `run_id`.
    #[must_use]
    pub fn get_run(&self, run_id: &str) -> Option<ExecutionRunRecord> {
        let guard = self
            .history
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.iter().find(|r| r.run_id == run_id).cloned()
    }

    /// Execute one validated allowlisted local CLI request asynchronously.
    ///
    /// Fails closed before spawning if arguments/env/cwd are invalid, the executable is missing on
    /// `PATH`, the server is shutting down, or active capacity is saturated.
    pub async fn run(
        &self,
        request: ExecutionRequest,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<ExecutionRunResult, ExecutionError> {
        // 1. Validate request and resolve binary BEFORE consuming active capacity or spawning.
        let args = request.validate()?;
        if *shutdown_rx.borrow() {
            return Err(ExecutionError::ShuttingDown);
        }

        let effective_path = request
            .path_override
            .clone()
            .or_else(|| std::env::var_os("PATH"));
        let binary_name = request.harness.binary_name();
        let Some(resolved_binary) = find_executable_in_path(binary_name, effective_path.as_deref())
        else {
            let err = ExecutionError::BinaryMissing {
                harness: request.harness,
                binary: binary_name,
                detail: format!(
                    "Install '{binary_name}' on PATH before dispatching local execution."
                ),
            };
            let mut forbidden_owned: Vec<PathBuf> = request
                .forbidden_paths
                .iter()
                .filter(|p| p.parent().is_some())
                .cloned()
                .collect();
            if let Some(ref cwd) = request.cwd
                && cwd.parent().is_some()
            {
                forbidden_owned.push(cwd.clone());
            }
            let forbidden_refs: Vec<&Path> = forbidden_owned.iter().map(PathBuf::as_path).collect();
            self.host_logs.record_with_forbidden_paths(
                HostLogSourceV2::Controller,
                HostLogLevelV2::Warn,
                "execution.unavailable",
                request.repository_id.clone(),
                request.repository_label.clone(),
                request.actor.clone(),
                request.task_id.clone(),
                &err.to_string(),
                &forbidden_refs,
            );
            return Err(err);
        };

        // 2. Atomically reserve one active execution slot (`MAX_ACTIVE_EXECUTIONS`).
        let active_guard = ActiveSlotGuard::try_acquire(Arc::clone(&self.active_count))?;

        // 3. Acquire bounded concurrency permit (`MAX_CONCURRENT_EXECUTIONS`), honoring shutdown.
        let permit = loop {
            if *shutdown_rx.borrow() {
                return Err(ExecutionError::ShuttingDown);
            }
            tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        return Err(ExecutionError::ShuttingDown);
                    }
                }
                res = Arc::clone(&self.slots).acquire_owned() => match res {
                    Ok(p) => break p,
                    Err(_) => return Err(ExecutionError::ShuttingDown),
                }
            }
        };

        if *shutdown_rx.borrow() {
            drop(permit);
            return Err(ExecutionError::ShuttingDown);
        }

        let run_id = generate_hex_token(16).map_err(|e| ExecutionError::SpawnFailed {
            binary: binary_name,
            detail: sanitize_message(&e.to_string(), &[]),
        })?;

        let parent_env: Vec<(OsString, OsString)> = std::env::vars_os().collect();
        let child_env = build_scrubbed_execution_env(
            &parent_env,
            &request.extra_env,
            effective_path.as_deref(),
        );

        let cancel_flag = Arc::new(AtomicBool::new(false));
        let mut cancel_on_drop = CancelOnDropGuard::new(Arc::clone(&cancel_flag));
        let blocking_cancel = Arc::clone(&cancel_flag);
        let history_ref = Arc::clone(&self.history);
        let host_logs_ref = Arc::clone(&self.host_logs);

        let mut blocking_handle = tokio::task::spawn_blocking(move || {
            // Own `active_guard` and `permit` inside the blocking supervisor so capacity is NEVER
            // released until after `-pgid` kill + `child.wait()` teardown has finished!
            let _active_guard = active_guard;
            let _permit = permit;
            execute_cli_blocking(
                run_id,
                resolved_binary,
                args,
                child_env,
                request,
                blocking_cancel,
                history_ref,
                host_logs_ref,
            )
        });

        // Race blocking completion against server shutdown while keeping the supervisor alive until
        // it finishes `-pgid` kill and reaping.
        let join_res = loop {
            if *shutdown_rx.borrow() {
                cancel_flag.store(true, Ordering::Release);
                break blocking_handle.await;
            }
            tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        cancel_flag.store(true, Ordering::Release);
                        break blocking_handle.await;
                    }
                }
                res = &mut blocking_handle => {
                    break res;
                }
            }
        };
        cancel_on_drop.disarm();

        match join_res {
            Ok(inner) => inner,
            Err(join_err) => Err(ExecutionError::SpawnFailed {
                binary: binary_name,
                detail: sanitize_message(&format!("execution worker failed: {join_err}"), &[]),
            }),
        }
    }
}

struct ActiveSlotGuard {
    counter: Arc<AtomicUsize>,
}

impl ActiveSlotGuard {
    fn try_acquire(counter: Arc<AtomicUsize>) -> Result<Self, ExecutionError> {
        let mut cur = counter.load(Ordering::Acquire);
        loop {
            if cur >= MAX_ACTIVE_EXECUTIONS {
                return Err(ExecutionError::Busy {
                    limit: MAX_ACTIVE_EXECUTIONS,
                });
            }
            match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Ok(Self { counter }),
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for ActiveSlotGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

struct CancelOnDropGuard {
    flag: Arc<AtomicBool>,
    armed: bool,
}

impl CancelOnDropGuard {
    fn new(flag: Arc<AtomicBool>) -> Self {
        Self { flag, armed: true }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for CancelOnDropGuard {
    fn drop(&mut self) {
        if self.armed {
            self.flag.store(true, Ordering::Release);
        }
    }
}

/// Zero-`unsafe` RAII process-group teardown guard ensuring spawned subprocess trees are killed
/// even on early return before reaping.
struct ProcessGroupGuard {
    pgid: Option<u32>,
}

impl ProcessGroupGuard {
    const fn new(pgid: u32) -> Self {
        Self { pgid: Some(pgid) }
    }

    const fn pgid(&self) -> Option<u32> {
        self.pgid
    }

    fn terminate_now(&self) {
        if let Some(pgid) = self.pgid {
            terminate_process_group(pgid);
        }
    }

    fn disarm(&mut self) {
        self.pgid = None;
    }
}

impl Drop for ProcessGroupGuard {
    fn drop(&mut self) {
        if let Some(pgid) = self.pgid.take() {
            terminate_process_group(pgid);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_cli_blocking(
    run_id: String,
    resolved_binary: PathBuf,
    args: Vec<String>,
    child_env: Vec<(OsString, OsString)>,
    request: ExecutionRequest,
    cancel_flag: Arc<AtomicBool>,
    history: Arc<Mutex<VecDeque<ExecutionRunRecord>>>,
    host_logs: Arc<HostLogRing>,
) -> Result<ExecutionRunResult, ExecutionError> {
    let binary_name = request.harness.binary_name();
    let mut forbidden_owned: Vec<PathBuf> = request
        .forbidden_paths
        .iter()
        .filter(|p| p.parent().is_some())
        .cloned()
        .collect();
    if resolved_binary.parent().is_some() {
        forbidden_owned.push(resolved_binary.clone());
    }
    if let Some(ref cwd) = request.cwd {
        if cwd.parent().is_some() {
            forbidden_owned.push(cwd.clone());
        }
        if let Ok(canon) = std::fs::canonicalize(cwd)
            && canon != *cwd
            && canon.parent().is_some()
        {
            forbidden_owned.push(canon);
        }
    }
    let forbidden_refs: Vec<&Path> = forbidden_owned.iter().map(PathBuf::as_path).collect();

    if cancel_flag.load(Ordering::Acquire) {
        return Err(ExecutionError::Cancelled {
            run_id,
            binary: binary_name,
            local_children_stopped: true,
        });
    }

    let started_at = Timestamp::now().to_rfc3339_z();
    let start_inst = Instant::now();

    let mut cmd = Command::new(&resolved_binary);
    cmd.args(&args)
        .env_clear()
        .envs(child_env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(ref cwd) = request.cwd {
        cmd.current_dir(cwd);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd.spawn().map_err(|e| ExecutionError::SpawnFailed {
        binary: binary_name,
        detail: sanitize_message(&e.to_string(), &forbidden_refs),
    })?;
    let mut pg_guard = ProcessGroupGuard::new(child.id());

    let Some(mut stdin_pipe) = child.stdin.take() else {
        pg_guard.terminate_now();
        let _ = child.kill();
        let _ = child.wait();
        pg_guard.disarm();
        return Err(ExecutionError::SpawnFailed {
            binary: binary_name,
            detail: "child stdin pipe unavailable".to_owned(),
        });
    };
    let Some(stdout_pipe) = child.stdout.take() else {
        drop(stdin_pipe);
        pg_guard.terminate_now();
        let _ = child.kill();
        let _ = child.wait();
        pg_guard.disarm();
        return Err(ExecutionError::SpawnFailed {
            binary: binary_name,
            detail: "child stdout pipe unavailable".to_owned(),
        });
    };
    let Some(stderr_pipe) = child.stderr.take() else {
        drop(stdin_pipe);
        drop(stdout_pipe);
        pg_guard.terminate_now();
        let _ = child.kill();
        let _ = child.wait();
        pg_guard.disarm();
        return Err(ExecutionError::SpawnFailed {
            binary: binary_name,
            detail: "child stderr pipe unavailable".to_owned(),
        });
    };

    let prompt_bytes = request.prompt.into_bytes();
    let stdin_done = Arc::new(AtomicBool::new(false));
    let stdin_done_flag = Arc::clone(&stdin_done);
    let stdin_thread = std::thread::spawn(move || {
        let _ = stdin_pipe.write_all(&prompt_bytes);
        let _ = stdin_pipe.flush();
        drop(stdin_pipe);
        stdin_done_flag.store(true, Ordering::Release);
    });

    let stdout_cap = request.max_stdout_bytes;
    let stderr_cap = request.max_stderr_bytes;
    let stdout_done = Arc::new(AtomicBool::new(false));
    let stderr_done = Arc::new(AtomicBool::new(false));
    let out_cancel = Arc::clone(&cancel_flag);
    let err_cancel = Arc::clone(&cancel_flag);
    let out_done_flag = Arc::clone(&stdout_done);
    let err_done_flag = Arc::clone(&stderr_done);
    let stdout_thread = std::thread::spawn(move || {
        let res = read_bounded_pipe(stdout_pipe, stdout_cap, &out_cancel);
        out_done_flag.store(true, Ordering::Release);
        res
    });
    let stderr_thread = std::thread::spawn(move || {
        let res = read_bounded_pipe(stderr_pipe, stderr_cap, &err_cancel);
        err_done_flag.store(true, Ordering::Release);
        res
    });

    let deadline = start_inst
        .checked_add(request.timeout)
        .unwrap_or(start_inst);
    let mut timed_out = false;
    let mut cancelled = false;
    let mut local_children_stopped = true;

    // Wait for BOTH stdout/stderr EOF and child exit BEFORE reaping `child` on timeout/cancel so
    // the leader PID/PGID remains reserved in the kernel process table until `-pgid` is signaled
    // (eliminating PID-reuse hazards and pipe-inheriting grandchild hangs).
    let exit_code: Option<i32> = loop {
        let is_cancelled = cancel_flag.load(Ordering::Acquire);
        let is_timed_out = !is_cancelled && Instant::now() >= deadline;
        if is_cancelled || is_timed_out {
            timed_out = is_timed_out;
            cancelled = is_cancelled;
            let pgid = pg_guard.pgid();
            pg_guard.terminate_now();
            let _ = child.kill();
            let _ = child.wait();
            if let Some(id) = pgid {
                local_children_stopped = wait_for_process_group_exit_blocking(id);
            }
            pg_guard.disarm();
            break None;
        }
        let pipes_closed =
            stdout_done.load(Ordering::Acquire) && stderr_done.load(Ordering::Acquire);
        if pipes_closed {
            match child.try_wait() {
                Ok(Some(status)) => {
                    // Disarm immediately upon reaping so we never signal a recycled PID/PGID.
                    pg_guard.disarm();
                    break status.code();
                }
                Ok(None) => {}
                Err(_) => {
                    let pgid = pg_guard.pgid();
                    pg_guard.terminate_now();
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(id) = pgid {
                        local_children_stopped = wait_for_process_group_exit_blocking(id);
                    }
                    pg_guard.disarm();
                    break None;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    };

    // Signal reader threads to stop and wait up to a bounded grace window so a rogue `setsid()`
    // descendant holding a pipe FD open can never deadlock the server or leak concurrency slots.
    cancel_flag.store(true, Ordering::Release);
    let pipe_grace_deadline = Instant::now() + Duration::from_millis(250);
    while !(stdin_done.load(Ordering::Acquire)
        && stdout_done.load(Ordering::Acquire)
        && stderr_done.load(Ordering::Acquire))
        && Instant::now() < pipe_grace_deadline
    {
        std::thread::sleep(Duration::from_millis(5));
    }
    if stdin_done.load(Ordering::Acquire) {
        let _ = stdin_thread.join();
    } else {
        local_children_stopped = false;
    }
    let (raw_stdout, raw_out_trunc) = if stdout_done.load(Ordering::Acquire) {
        stdout_thread.join().unwrap_or_default()
    } else {
        local_children_stopped = false;
        (Vec::new(), true)
    };
    let (raw_stderr, raw_err_trunc) = if stderr_done.load(Ordering::Acquire) {
        stderr_thread.join().unwrap_or_default()
    } else {
        local_children_stopped = false;
        (Vec::new(), true)
    };

    let (stdout, out_post_trunc) =
        redact_and_cap_output(&raw_stdout, request.max_stdout_bytes, &forbidden_refs);
    let (stderr, err_post_trunc) =
        redact_and_cap_output(&raw_stderr, request.max_stderr_bytes, &forbidden_refs);
    let stdout_truncated = raw_out_trunc || out_post_trunc;
    let stderr_truncated = raw_err_trunc || err_post_trunc;

    let finished_at = Timestamp::now().to_rfc3339_z();
    let duration_ms = u64::try_from(start_inst.elapsed().as_millis()).unwrap_or(u64::MAX);

    let (stdout_excerpt, _) = truncate_utf8_clean(&stdout, HISTORY_EXCERPT_MAX_BYTES);
    let (stderr_excerpt, _) = truncate_utf8_clean(&stderr, HISTORY_EXCERPT_MAX_BYTES);

    let (state, error_code, error_message, log_level, log_action) = if cancelled {
        (
            ExecutionOutcomeState::Cancelled,
            Some("execution_cancelled".to_owned()),
            Some(format!("Local harness '{binary_name}' was cancelled.")),
            HostLogLevelV2::Warn,
            "execution.cancelled",
        )
    } else if timed_out {
        (
            ExecutionOutcomeState::TimedOut,
            Some("execution_timed_out".to_owned()),
            Some(format!(
                "Local harness '{binary_name}' timed out after {}ms.",
                request.timeout.as_millis()
            )),
            HostLogLevelV2::Warn,
            "execution.timed_out",
        )
    } else if exit_code == Some(0) {
        (
            ExecutionOutcomeState::Succeeded,
            None,
            None,
            HostLogLevelV2::Info,
            "execution.succeeded",
        )
    } else {
        (
            ExecutionOutcomeState::Failed,
            Some("execution_failed".to_owned()),
            Some(sanitize_message(
                &format!("Local harness '{binary_name}' exited with status {exit_code:?}."),
                &forbidden_refs,
            )),
            HostLogLevelV2::Error,
            "execution.failed",
        )
    };

    let record = ExecutionRunRecord {
        run_id: run_id.clone(),
        repository_id: request.repository_id.clone(),
        task_id: request
            .task_id
            .as_deref()
            .map(|t| sanitize_message(t, &forbidden_refs)),
        harness: request.harness,
        model: request
            .model
            .as_deref()
            .map(|m| sanitize_message(m, &forbidden_refs)),
        state,
        exit_code,
        timed_out,
        cancelled,
        stdout_truncated,
        stderr_truncated,
        local_children_stopped,
        started_at,
        finished_at,
        duration_ms,
        stdout_excerpt,
        stderr_excerpt: stderr_excerpt.clone(),
        error_code,
        error_message,
    };

    push_history_record(&history, record.clone());
    let summary_msg = format!(
        "Local harness '{}' run {} finished with state {:?} in {}ms (exit={:?}, children_stopped={}).",
        binary_name, run_id, state, duration_ms, exit_code, local_children_stopped
    );
    host_logs.record_with_forbidden_paths(
        HostLogSourceV2::Controller,
        log_level,
        log_action,
        request.repository_id,
        request.repository_label,
        request.actor,
        request.task_id,
        &summary_msg,
        &forbidden_refs,
    );

    if cancelled {
        return Err(ExecutionError::Cancelled {
            run_id,
            binary: binary_name,
            local_children_stopped,
        });
    }
    if timed_out {
        return Err(ExecutionError::TimedOut {
            run_id,
            binary: binary_name,
            timeout_ms: u64::try_from(request.timeout.as_millis()).unwrap_or(u64::MAX),
            local_children_stopped,
        });
    }
    if exit_code != Some(0) {
        return Err(ExecutionError::NonZeroExit {
            run_id,
            binary: binary_name,
            exit_code,
            stderr_excerpt,
        });
    }

    Ok(ExecutionRunResult {
        record,
        stdout,
        stderr,
    })
}

fn push_history_record(history: &Mutex<VecDeque<ExecutionRunRecord>>, record: ExecutionRunRecord) {
    let mut guard = history
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.len() >= MAX_EXECUTION_HISTORY {
        guard.pop_back();
    }
    guard.push_front(record);
}

fn read_bounded_pipe<R: Read>(
    mut reader: R,
    max_bytes: usize,
    cancel_flag: &AtomicBool,
) -> (Vec<u8>, bool) {
    let retain_cap = max_bytes.saturating_add(REDACT_LOOKAHEAD_BYTES);
    let mut buf = Vec::with_capacity(max_bytes.min(16_384));
    let mut chunk = [0u8; 4_096];
    let mut total_seen: usize = 0;
    let mut truncated = false;

    loop {
        if cancel_flag.load(Ordering::Acquire) {
            break;
        }
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                total_seen = total_seen.saturating_add(n);
                if total_seen > max_bytes {
                    truncated = true;
                }
                if buf.len() < retain_cap {
                    let take = (retain_cap - buf.len()).min(n);
                    buf.extend_from_slice(&chunk[..take]);
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    (buf, truncated)
}

fn validate_working_directory(dir: &Path) -> Result<(), ExecutionError> {
    if !dir.is_absolute() {
        return Err(ExecutionError::InvalidWorkingDirectory {
            reason: "working directory must be an absolute path".to_owned(),
        });
    }
    if dir.to_string_lossy().chars().any(char::is_control) {
        return Err(ExecutionError::InvalidWorkingDirectory {
            reason: "working directory must not contain control characters".to_owned(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        if dir
            .as_os_str()
            .as_bytes()
            .iter()
            .any(|&b| b < 0x20 || b == 0x7f)
        {
            return Err(ExecutionError::InvalidWorkingDirectory {
                reason: "working directory must not contain control characters".to_owned(),
            });
        }
    }
    if dir.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(ExecutionError::InvalidWorkingDirectory {
            reason: "working directory must not contain '..' parent traversal".to_owned(),
        });
    }
    ensure_no_symlink_target(dir).map_err(|_| ExecutionError::InvalidWorkingDirectory {
        reason: "working directory or an ancestor directory must not be a symlink".to_owned(),
    })?;
    let Ok(meta) = std::fs::symlink_metadata(dir) else {
        return Err(ExecutionError::InvalidWorkingDirectory {
            reason: "working directory does not exist or is unreadable".to_owned(),
        });
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(ExecutionError::InvalidWorkingDirectory {
            reason: "working directory must be a non-symlink directory".to_owned(),
        });
    }
    Ok(())
}

fn redact_and_cap_output(
    raw: &[u8],
    max_bytes: usize,
    forbidden_paths: &[&Path],
) -> (String, bool) {
    let lossy = String::from_utf8_lossy(raw);
    let mut cleaned = redact_text(&lossy);
    let mut sorted_paths: Vec<String> = forbidden_paths
        .iter()
        .filter(|p| p.parent().is_some())
        .map(|p| p.to_string_lossy().into_owned())
        .filter(|s| s.len() > 1)
        .collect();
    sorted_paths.sort_by_key(|s| std::cmp::Reverse(s.len()));
    for path_text in &sorted_paths {
        cleaned = cleaned.replace(path_text.as_str(), "[path]");
    }
    if let Ok(home) = std::env::var("HOME")
        && home.len() > 1
    {
        cleaned = cleaned.replace(&home, "[home]");
    }
    if let Ok(userprofile) = std::env::var("USERPROFILE")
        && userprofile.len() > 1
    {
        cleaned = cleaned.replace(&userprofile, "[home]");
    }
    truncate_utf8_clean(&cleaned, max_bytes)
}

fn truncate_utf8_clean(input: &str, max_bytes: usize) -> (String, bool) {
    if input.len() <= max_bytes {
        return (input.to_owned(), false);
    }
    let mut cut = max_bytes;
    while cut > 0 && !input.is_char_boundary(cut) {
        cut -= 1;
    }
    const MARKER: &str = "[REDACTED]";
    for prefix_len in (1..MARKER.len()).rev() {
        if input[..cut].ends_with(&MARKER[..prefix_len]) {
            cut -= prefix_len;
            break;
        }
    }
    (input[..cut].to_owned(), true)
}

fn validate_model_arg(raw: &str) -> Result<String, ExecutionError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err(ExecutionError::InvalidRequest {
            reason: "model identifier must be 1..=256 characters".to_owned(),
        });
    }
    if trimmed.starts_with('-') {
        return Err(ExecutionError::InvalidRequest {
            reason: "model identifier must not start with '-' (CLI flag injection guard)"
                .to_owned(),
        });
    }
    let valid_chars = trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'/' | b'@'));
    if !valid_chars {
        return Err(ExecutionError::InvalidRequest {
            reason: "model identifier contains disallowed characters".to_owned(),
        });
    }
    let lower = trimmed.to_ascii_lowercase();
    if FORBIDDEN_MODEL_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        return Err(ExecutionError::InvalidRequest {
            reason: format!(
                "model identifier '{}' uses a forbidden API/gateway prefix",
                sanitize_message(trimmed, &[])
            ),
        });
    }
    Ok(trimmed.to_owned())
}

fn validate_thinking_arg(raw: &str) -> Result<String, ExecutionError> {
    let lower = raw.trim().to_ascii_lowercase();
    if ALLOWED_THINKING_LEVELS.contains(&lower.as_str()) {
        Ok(lower)
    } else {
        Err(ExecutionError::InvalidRequest {
            reason: format!(
                "unsupported thinking effort '{}': allowed values are off, minimal, low, medium, high, xhigh",
                sanitize_message(raw, &[])
            ),
        })
    }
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

fn wait_for_process_group_exit_blocking(pgid: u32) -> bool {
    #[cfg(unix)]
    {
        const PGID_REAP_GRACE: Duration = Duration::from_millis(250);
        const POLL_INTERVAL: Duration = Duration::from_millis(5);
        let Some(deadline) = Instant::now().checked_add(PGID_REAP_GRACE) else {
            return matches!(signal_process_group(pgid, "0"), Some(false));
        };
        loop {
            match signal_process_group(pgid, "0") {
                Some(false) => return true,
                None => return false,
                Some(true) => {
                    if Instant::now() >= deadline {
                        return false;
                    }
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    std::thread::sleep(remaining.min(POLL_INTERVAL));
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pgid;
        true
    }
}
