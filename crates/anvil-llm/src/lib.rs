//! Opt-in LLM providers for Anvil State-RS.
//!
//! **Isolation boundary (`A006`):** This crate is intentionally kept completely
//! out of `anvil-core`, `anvil-store`, `anvil-git`, `anvil-protocol`, `anvil-mcp`,
//! `anvil-server`, and `anvil-cli` so the core CLI/hook execution hot path remains
//! strictly offline, zero-network, and sub-10ms cold start.
//!
//! ## Capabilities
//! - [`RecordedLlmProvider`]: Offline deterministic fixture provider keyed by
//!   collision-free length-prefixed SHA-256 over `(system, user, max_tokens, temperature)`.
//! - [`SubscriptionCliProvider`]: Headless subscription CLI runner (`claude`, `codex`, `agy`,
//!   or custom test binary) that delivers prompts strictly over `stdin` and scrubs ALL
//!   provider API environment variables before spawning child processes.
//! - [`HttpLlmProvider`]: Opt-in `reqwest` (`rustls`) HTTP provider with fail-closed HTTPS /
//!   loopback-IP URL enforcement, `Policy::none()` redirect refusal, zeroized redacted API
//!   keys, and bounded streaming response capture.

pub mod error;
pub mod http;
pub mod provider;
pub mod recorded;
pub mod subscription;

pub use error::{LlmError, MAX_ERROR_EXCERPT_BYTES, sanitize_excerpt};
pub use http::{
    DEFAULT_HTTP_CONNECT_TIMEOUT_SECS, DEFAULT_HTTP_TIMEOUT_SECS, HttpDialect, HttpLlmConfig,
    HttpLlmProvider, MAX_HTTP_ERROR_BODY_BYTES, MAX_HTTP_RESPONSE_BYTES, MAX_HTTP_TIMEOUT_SECS,
    MIN_HTTP_RESPONSE_BYTES,
};
pub use provider::{
    DEFAULT_MAX_TOKENS, DEFAULT_TEMPERATURE, LlmProvider, LlmRequest, LlmResponse,
    MAX_OUTPUT_TOKENS, MAX_PROMPT_BYTES, MAX_TEMPERATURE, TokenUsage,
};
pub use recorded::{
    MAX_FIXTURE_FILE_BYTES, RECORDED_FIXTURE_SCHEMA_VERSION, RecordedFixtureFile,
    RecordedLlmProvider, format_canonical_temperature, record_key, record_key_for_request,
};
pub use subscription::{
    DEFAULT_SUBSCRIPTION_TIMEOUT_SECS, FORBIDDEN_MODEL_PREFIXES, MAX_SUBSCRIPTION_STDERR_BYTES,
    MAX_SUBSCRIPTION_STDOUT_BYTES, MAX_SUBSCRIPTION_TIMEOUT_SECS, MIN_SUBSCRIPTION_OUTPUT_BYTES,
    SCRUBBED_API_ENV_PREFIXES, SCRUBBED_API_ENV_SUFFIXES, SCRUBBED_API_ENV_VARS,
    SubscriptionCliConfig, SubscriptionCliKind, SubscriptionCliProvider, is_scrubbed_api_env_var,
    scrubbed_subscription_env,
};
