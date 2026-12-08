//! Headless subscription CLI runner (`R024`, `T018.3`).
//!
//! Invokes installed first-party subscription CLIs (`claude`, `codex`, `agy`, or
//! a test/custom binary) directly without a shell, delivering prompts strictly
//! over `stdin` and scrubbing ALL provider API environment variables before
//! spawning child processes so ambient API credentials never silently switch
//! subscription billing paths or redirect requests to unauthorized endpoints.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command as StdCommand, Stdio};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

use crate::error::{LlmError, MAX_ERROR_EXCERPT_BYTES, sanitize_excerpt};
use crate::provider::{LlmProvider, LlmRequest, LlmResponse, TokenUsage};

/// Explicit provider API credentials, transport overrides, and cloud gateway env
/// variables scrubbed before spawning any subscription CLI child process.
pub const SCRUBBED_API_ENV_VARS: &[&str] = &[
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
    // Custom / OpenRouter / Azure / AWS Bedrock
    "CUSTOM_LLM_API_KEY",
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
];

/// Case-insensitive env variable prefixes scrubbed in addition to [`SCRUBBED_API_ENV_VARS`].
pub const SCRUBBED_API_ENV_PREFIXES: &[&str] = &[
    "ANTHROPIC_",
    "OPENAI_",
    "GEMINI_",
    "CODEX_API_",
    "CLAUDE_API_",
    "CLAUDE_CODE_USE_",
    "CUSTOM_LLM_",
    "OPENROUTER_",
    "AZURE_OPENAI_",
    "AGY_LLM_GATEWAY_",
    "GOOGLE_GENAI_",
    "GOOGLE_GEMINI_",
    "GOOGLE_VERTEX_",
    "VERTEX_",
];

/// Case-insensitive env variable suffixes scrubbed for defense-in-depth against
/// newly introduced provider keys.
pub const SCRUBBED_API_ENV_SUFFIXES: &[&str] = &["_API_KEY", "_AUTH_TOKEN", "_API_BASE"];

/// Forbidden model identifier prefixes that attempt to force API/gateway routing
/// on a subscription-only CLI.
pub const FORBIDDEN_MODEL_PREFIXES: &[&str] = &[
    "gemini-api:",
    "blade:",
    "evergreen:",
    "beyond-api:",
    "http:",
    "https:",
];

/// Default wall-clock timeout for headless subscription CLI calls (seconds).
pub const DEFAULT_SUBSCRIPTION_TIMEOUT_SECS: u64 = 120;
/// Maximum allowed wall-clock timeout for headless subscription CLI calls (seconds).
pub const MAX_SUBSCRIPTION_TIMEOUT_SECS: u64 = 600;
/// Default and hard cap for stdout captured from a subscription CLI (`512 KiB`).
pub const MAX_SUBSCRIPTION_STDOUT_BYTES: usize = 512 * 1024;
/// Default and hard cap for stderr captured from a subscription CLI (`64 KiB`).
pub const MAX_SUBSCRIPTION_STDERR_BYTES: usize = 64 * 1024;
/// Minimum allowed output cap in bytes.
pub const MIN_SUBSCRIPTION_OUTPUT_BYTES: usize = 1024;

/// Return `true` iff `name` is a provider API credential, base URL, or transport
/// override that MUST be scrubbed before invoking a subscription CLI.
#[must_use]
pub fn is_scrubbed_api_env_var(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    if SCRUBBED_API_ENV_VARS.contains(&upper.as_str()) {
        return true;
    }
    if SCRUBBED_API_ENV_PREFIXES
        .iter()
        .any(|prefix| upper.starts_with(prefix))
    {
        return true;
    }
    SCRUBBED_API_ENV_SUFFIXES
        .iter()
        .any(|suffix| upper.ends_with(suffix))
}

/// Build a scrubbed child environment from `parent_env` plus safe `extra_env` overrides
/// without mutating the parent process environment.
///
/// Any variable matching [`is_scrubbed_api_env_var`] (case-insensitively) is dropped
/// from BOTH `parent_env` and `extra_env`.
#[must_use]
pub fn scrubbed_subscription_env(
    parent_env: &[(OsString, OsString)],
    extra_env: &BTreeMap<String, String>,
) -> Vec<(OsString, OsString)> {
    // Keep scrubbing strictly case-insensitive while preserving case-distinct
    // non-scrubbed parent variables on Unix (e.g., `http_proxy` + `HTTP_PROXY`).
    let mut filtered: BTreeMap<OsString, OsString> = BTreeMap::new();

    for (key, val) in parent_env {
        match key.to_str() {
            Some(k) => {
                if !is_scrubbed_api_env_var(k) {
                    #[cfg(windows)]
                    let map_key = OsString::from(k.to_ascii_uppercase());
                    #[cfg(not(windows))]
                    let map_key = key.clone();
                    filtered.insert(map_key, val.clone());
                }
            }
            None => {
                filtered.insert(key.clone(), val.clone());
            }
        }
    }

    for (key, val) in extra_env {
        if !is_scrubbed_api_env_var(key) {
            #[cfg(windows)]
            let map_key = OsString::from(key.to_ascii_uppercase());
            #[cfg(not(windows))]
            let map_key = OsString::from(key);
            filtered.insert(map_key, OsString::from(val));
        }
    }

    filtered.into_iter().collect()
}

/// Supported subscription CLI targets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubscriptionCliKind {
    /// First-party Claude Code CLI (`claude -p --output-format text --setting-sources ""`).
    Claude,
    /// First-party Codex CLI (`codex exec --sandbox read-only -`).
    Codex,
    /// First-party Antigravity CLI (`agy chat --no-tools`).
    Antigravity,
    /// Explicit custom binary and fixed argument vector (useful for test doubles and wrappers).
    Custom {
        /// Executable path or name.
        binary: PathBuf,
        /// Fixed arguments passed before delivering prompt via stdin.
        args: Vec<String>,
    },
}

impl SubscriptionCliKind {
    /// Stable provider label for telemetry and diagnostics.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Claude => "subscription:claude",
            Self::Codex => "subscription:codex",
            Self::Antigravity => "subscription:agy",
            Self::Custom { .. } => "subscription:custom",
        }
    }
}

/// Configuration for [`SubscriptionCliProvider`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionCliConfig {
    /// Subscription CLI family or custom executable.
    pub kind: SubscriptionCliKind,
    /// Optional explicit binary path overriding the default executable name.
    pub binary_override: Option<PathBuf>,
    /// Optional subscription model identifier.
    pub model: Option<String>,
    /// Optional working directory for the child process.
    pub cwd: Option<PathBuf>,
    /// Wall-clock timeout in seconds (`1..=MAX_SUBSCRIPTION_TIMEOUT_SECS`).
    pub timeout_secs: u64,
    /// Maximum stdout bytes captured (`MIN_SUBSCRIPTION_OUTPUT_BYTES..=MAX_SUBSCRIPTION_STDOUT_BYTES`).
    pub max_stdout_bytes: usize,
    /// Maximum stderr bytes captured (`MIN_SUBSCRIPTION_OUTPUT_BYTES..=MAX_SUBSCRIPTION_STDERR_BYTES`).
    pub max_stderr_bytes: usize,
    /// Optional non-secret extra environment variables (scrubbed API keys are rejected fail-closed).
    pub extra_env: BTreeMap<String, String>,
}

impl SubscriptionCliConfig {
    /// Construct a default configuration for `kind`.
    #[must_use]
    pub fn new(kind: SubscriptionCliKind) -> Self {
        Self {
            kind,
            binary_override: None,
            model: None,
            cwd: None,
            timeout_secs: DEFAULT_SUBSCRIPTION_TIMEOUT_SECS,
            max_stdout_bytes: MAX_SUBSCRIPTION_STDOUT_BYTES,
            max_stderr_bytes: MAX_SUBSCRIPTION_STDERR_BYTES,
            extra_env: BTreeMap::new(),
        }
    }

    /// Validate all configuration invariants fail-closed.
    pub fn validate(&self) -> Result<(), LlmError> {
        if self.timeout_secs == 0 || self.timeout_secs > MAX_SUBSCRIPTION_TIMEOUT_SECS {
            return Err(LlmError::InvalidConfig {
                reason: format!(
                    "subscription timeout_secs must be in 1..={MAX_SUBSCRIPTION_TIMEOUT_SECS}, got {}",
                    self.timeout_secs
                ),
            });
        }
        if !(MIN_SUBSCRIPTION_OUTPUT_BYTES..=MAX_SUBSCRIPTION_STDOUT_BYTES)
            .contains(&self.max_stdout_bytes)
        {
            return Err(LlmError::InvalidConfig {
                reason: format!(
                    "max_stdout_bytes must be in {MIN_SUBSCRIPTION_OUTPUT_BYTES}..={MAX_SUBSCRIPTION_STDOUT_BYTES}, got {}",
                    self.max_stdout_bytes
                ),
            });
        }
        if !(MIN_SUBSCRIPTION_OUTPUT_BYTES..=MAX_SUBSCRIPTION_STDERR_BYTES)
            .contains(&self.max_stderr_bytes)
        {
            return Err(LlmError::InvalidConfig {
                reason: format!(
                    "max_stderr_bytes must be in {MIN_SUBSCRIPTION_OUTPUT_BYTES}..={MAX_SUBSCRIPTION_STDERR_BYTES}, got {}",
                    self.max_stderr_bytes
                ),
            });
        }

        if let Some(ref bin) = self.binary_override {
            validate_binary_path(bin)?;
        }
        if let SubscriptionCliKind::Custom { binary, args } = &self.kind {
            validate_binary_path(binary)?;
            for arg in args {
                if arg.contains('\0') {
                    return Err(LlmError::InvalidConfig {
                        reason: "custom subscription CLI arguments must not contain NUL bytes"
                            .to_owned(),
                    });
                }
            }
        }

        if let Some(ref model) = self.model {
            validate_subscription_model(model)?;
        }

        for (key, val) in &self.extra_env {
            if key.is_empty() || key.contains('\0') || key.contains('=') || val.contains('\0') {
                return Err(LlmError::InvalidConfig {
                    reason: format!("invalid extra_env entry '{}'", sanitize_excerpt(key, 64)),
                });
            }
            if is_scrubbed_api_env_var(key) {
                return Err(LlmError::InvalidConfig {
                    reason: format!(
                        "extra_env must not supply scrubbed provider API variable '{}'",
                        sanitize_excerpt(key, 64)
                    ),
                });
            }
        }

        Ok(())
    }
}

/// Headless subscription CLI runner enforcing complete API-env scrubbing,
/// stdin-only prompt delivery, strict timeouts, and bounded output capture.
#[derive(Debug, Clone)]
pub struct SubscriptionCliProvider {
    config: SubscriptionCliConfig,
}

impl SubscriptionCliProvider {
    /// Construct a validated subscription CLI provider.
    pub fn new(config: SubscriptionCliConfig) -> Result<Self, LlmError> {
        config.validate()?;
        Ok(Self { config })
    }

    /// Borrow the validated configuration.
    #[must_use]
    pub const fn config(&self) -> &SubscriptionCliConfig {
        &self.config
    }

    /// Resolve executable and argv without invoking a shell.
    #[must_use]
    pub fn build_argv(&self) -> (OsString, Vec<String>) {
        let mut args = Vec::new();
        let default_bin = match &self.config.kind {
            SubscriptionCliKind::Claude => {
                args.push("-p".to_owned());
                args.push("--output-format".to_owned());
                args.push("text".to_owned());
                args.push("--setting-sources".to_owned());
                args.push(String::new());
                if let Some(ref model) = self.config.model {
                    args.push("--model".to_owned());
                    args.push(model.clone());
                }
                OsString::from("claude")
            }
            SubscriptionCliKind::Codex => {
                args.push("exec".to_owned());
                args.push("--sandbox".to_owned());
                args.push("read-only".to_owned());
                if let Some(ref model) = self.config.model {
                    args.push("-m".to_owned());
                    args.push(model.clone());
                }
                args.push("-".to_owned());
                OsString::from("codex")
            }
            SubscriptionCliKind::Antigravity => {
                args.push("chat".to_owned());
                args.push("--no-tools".to_owned());
                if let Some(ref model) = self.config.model {
                    args.push("--model".to_owned());
                    args.push(model.clone());
                }
                OsString::from("agy")
            }
            SubscriptionCliKind::Custom {
                binary,
                args: custom_args,
            } => {
                args.extend(custom_args.iter().cloned());
                binary.as_os_str().to_os_string()
            }
        };

        let bin = self
            .config
            .binary_override
            .as_ref()
            .map_or(default_bin, |p| p.as_os_str().to_os_string());
        (bin, args)
    }

    /// Compute the exact scrubbed child environment snapshot against the current process environment.
    #[must_use]
    pub fn build_child_env(&self) -> Vec<(OsString, OsString)> {
        let parent: Vec<(OsString, OsString)> = std::env::vars_os().collect();
        scrubbed_subscription_env(&parent, &self.config.extra_env)
    }

    /// Format the combined prompt payload delivered strictly over `stdin`.
    #[must_use]
    pub fn format_stdin_prompt(request: &LlmRequest) -> String {
        if request.system.trim().is_empty() {
            request.user.clone()
        } else {
            format!(
                "<system>\n{}\n</system>\n\n<user>\n{}\n</user>\n",
                request.system, request.user
            )
        }
    }
}

impl LlmProvider for SubscriptionCliProvider {
    fn provider_name(&self) -> &str {
        self.config.kind.label()
    }

    async fn generate(&self, request: &LlmRequest) -> Result<LlmResponse, LlmError> {
        request.validate()?;

        let (binary, args) = self.build_argv();
        let child_env = self.build_child_env();
        let stdin_payload = Self::format_stdin_prompt(request);
        let cli_label = self.config.kind.label().to_owned();

        let mut cmd = Command::new(&binary);
        cmd.args(&args)
            .env_clear()
            .envs(child_env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if let Some(ref cwd) = self.config.cwd {
            cmd.current_dir(cwd);
        }
        #[cfg(unix)]
        {
            cmd.process_group(0);
        }

        let mut child = cmd.spawn().map_err(|err| LlmError::SubscriptionSpawn {
            cli: cli_label.clone(),
            detail: sanitize_excerpt(&err.to_string(), MAX_ERROR_EXCERPT_BYTES),
        })?;
        // Arm a zero-unsafe process-group cleanup guard immediately after spawn so
        // BOTH wall-clock timeouts AND future-drop cancellations kill the entire
        // descendant process group (never leaving orphaned grandchildren).
        let mut pg_guard = ProcessGroupGuard::new(child.id());

        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| LlmError::SubscriptionSpawn {
                cli: cli_label.clone(),
                detail: "child stdin pipe unavailable".to_owned(),
            })?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| LlmError::SubscriptionSpawn {
                cli: cli_label.clone(),
                detail: "child stdout pipe unavailable".to_owned(),
            })?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| LlmError::SubscriptionSpawn {
                cli: cli_label.clone(),
                detail: "child stderr pipe unavailable".to_owned(),
            })?;

        let timeout = Duration::from_secs(self.config.timeout_secs);
        let max_stdout = self.config.max_stdout_bytes;
        let max_stderr = self.config.max_stderr_bytes;

        let io_future = async {
            let write_fut = async {
                // Ignore BrokenPipe if child exited early; we still inspect exit status and stderr.
                if let Err(err) = stdin.write_all(stdin_payload.as_bytes()).await
                    && err.kind() != std::io::ErrorKind::BrokenPipe
                {
                    return Err(err);
                }
                if let Err(err) = stdin.shutdown().await
                    && err.kind() != std::io::ErrorKind::BrokenPipe
                {
                    return Err(err);
                }
                drop(stdin);
                Ok::<(), std::io::Error>(())
            };
            let out_fut = read_bounded_stream(stdout, max_stdout, false);
            let err_fut = read_bounded_stream(stderr, max_stderr, true);

            let (write_res, out_res, err_res) = tokio::join!(write_fut, out_fut, err_fut);
            let status = child.wait().await?;
            write_res?;
            let (out_bytes, out_truncated) = out_res?;
            let (err_bytes, _err_truncated) = err_res?;
            Ok::<_, std::io::Error>((status, out_bytes, out_truncated, err_bytes))
        };

        let result = match tokio::time::timeout(timeout, io_future).await {
            Ok(inner) => {
                // Terminate any lingering detached process-group members, then disarm.
                pg_guard.terminate_now();
                pg_guard.disarm();
                inner.map_err(|err| LlmError::Io {
                    detail: sanitize_excerpt(&err.to_string(), MAX_ERROR_EXCERPT_BYTES),
                })?
            }
            Err(_) => {
                // Signal `-pgid` BEFORE `child.wait()` while `pgid` is guaranteed unrecycled.
                let pgid = pg_guard.pgid();
                pg_guard.terminate_now();
                let _ = child.kill().await;
                let _ = child.wait().await;
                if let Some(id) = pgid {
                    wait_for_process_group_exit(id).await;
                }
                pg_guard.disarm();
                return Err(LlmError::SubscriptionTimeout {
                    cli: cli_label,
                    timeout_secs: self.config.timeout_secs,
                });
            }
        };

        let (status, out_bytes, out_truncated, err_bytes) = result;
        if out_truncated {
            return Err(LlmError::ResponseTooLarge {
                limit_bytes: max_stdout,
            });
        }
        if !status.success() {
            let stderr_text = String::from_utf8_lossy(&err_bytes);
            return Err(LlmError::SubscriptionFailed {
                cli: cli_label,
                exit_code: status.code(),
                stderr_excerpt: sanitize_excerpt(&stderr_text, MAX_ERROR_EXCERPT_BYTES),
            });
        }

        let text = String::from_utf8(out_bytes).map_err(|_| LlmError::MalformedResponse {
            reason: "subscription CLI stdout was not valid UTF-8".to_owned(),
        })?;
        let model = self
            .config
            .model
            .clone()
            .unwrap_or_else(|| self.config.kind.label().to_owned());

        Ok(LlmResponse {
            text,
            model,
            stop_reason: Some("end_turn".to_owned()),
            usage: TokenUsage::default(),
        })
    }
}

async fn read_bounded_stream<R: AsyncRead + Unpin>(
    mut reader: R,
    max_bytes: usize,
    drain_to_eof: bool,
) -> Result<(Vec<u8>, bool), std::io::Error> {
    let mut buf = Vec::new();
    let mut truncated = false;
    let mut scratch = [0u8; 4096];

    loop {
        let n = reader.read(&mut scratch).await?;
        if n == 0 {
            break;
        }
        let chunk = &scratch[..n];
        if buf.len() < max_bytes {
            let remaining = max_bytes - buf.len();
            let take = chunk.len().min(remaining);
            buf.extend_from_slice(&chunk[..take]);
            if chunk.len() > take {
                truncated = true;
                if !drain_to_eof {
                    break;
                }
            }
        } else {
            truncated = true;
            if !drain_to_eof {
                break;
            }
        }
    }
    Ok((buf, truncated))
}

fn validate_binary_path(path: &Path) -> Result<(), LlmError> {
    if path.as_os_str().is_empty() {
        return Err(LlmError::InvalidConfig {
            reason: "subscription CLI binary path cannot be empty".to_owned(),
        });
    }
    if let Some(s) = path.to_str()
        && s.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n')
    {
        return Err(LlmError::InvalidConfig {
            reason: "subscription CLI binary path contains control characters".to_owned(),
        });
    }
    Ok(())
}

fn validate_subscription_model(model: &str) -> Result<(), LlmError> {
    let trimmed = model.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err(LlmError::InvalidConfig {
            reason: "subscription model must be 1..=256 characters".to_owned(),
        });
    }
    if trimmed.starts_with('-') {
        return Err(LlmError::InvalidConfig {
            reason: "subscription model must not start with '-' (CLI flag injection guard)"
                .to_owned(),
        });
    }
    if trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(LlmError::InvalidConfig {
            reason: "subscription model must not contain control characters".to_owned(),
        });
    }
    let lower = trimmed.to_ascii_lowercase();
    if FORBIDDEN_MODEL_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        return Err(LlmError::InvalidConfig {
            reason: format!(
                "subscription model '{}' uses a forbidden API/gateway prefix",
                sanitize_excerpt(trimmed, 64)
            ),
        });
    }
    Ok(())
}

/// Zero-`unsafe` RAII guard ensuring spawned subscription CLI process groups are
/// killed on timeout OR async future cancellation (`Drop`) before being disarmed.
struct ProcessGroupGuard {
    pgid: Option<u32>,
}

impl ProcessGroupGuard {
    const fn new(pgid: Option<u32>) -> Self {
        Self { pgid }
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
    // Never signal PGID 0 (caller's own group) or PGID 1 (`-1` signals all user processes).
    if pgid <= 1 || i32::try_from(pgid).is_err() {
        return None;
    }
    let target = format!("-{pgid}");
    let status = StdCommand::new(resolve_kill_binary())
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
            let _ = StdCommand::new("taskkill")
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

async fn wait_for_process_group_exit(pgid: u32) {
    #[cfg(unix)]
    {
        const PGID_REAP_GRACE: Duration = Duration::from_millis(250);
        const POLL_INTERVAL: Duration = Duration::from_millis(5);
        let Some(deadline) = Instant::now().checked_add(PGID_REAP_GRACE) else {
            return;
        };
        loop {
            match signal_process_group(pgid, "0") {
                Some(false) | None => break,
                Some(true) => {
                    if Instant::now() >= deadline {
                        break;
                    }
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    tokio::time::sleep(remaining.min(POLL_INTERVAL)).await;
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = pgid;
    }
}
