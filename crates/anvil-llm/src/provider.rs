//! Provider-agnostic LLM request/response models and async trait contract.

use std::future::Future;

use serde::{Deserialize, Serialize};

use crate::error::LlmError;

/// Default output token ceiling mirroring Anvil's `LLMProvider.generate` contract.
pub const DEFAULT_MAX_TOKENS: u32 = 4096;
/// Hard upper bound for `max_tokens` to prevent runaway provider allocations.
pub const MAX_OUTPUT_TOKENS: u32 = 128_000;
/// Default deterministic sampling temperature (`0.0`).
pub const DEFAULT_TEMPERATURE: f64 = 0.0;
/// Hard upper bound for sampling temperature (`2.0`).
pub const MAX_TEMPERATURE: f64 = 2.0;
/// Maximum combined `(system + user)` UTF-8 prompt size (`2 MiB`).
pub const MAX_PROMPT_BYTES: usize = 2 * 1024 * 1024;

/// Structured LLM generation request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmRequest {
    /// System prompt defining task role and output contract.
    pub system: String,
    /// User prompt containing bounded task payload.
    pub user: String,
    /// Output token ceiling (`1..=MAX_OUTPUT_TOKENS`).
    pub max_tokens: u32,
    /// Sampling temperature (`0.0..=MAX_TEMPERATURE`, finite).
    pub temperature: f64,
}

impl LlmRequest {
    /// Construct a new deterministic request with default `max_tokens` (`4096`) and `temperature` (`0.0`).
    #[must_use]
    pub fn new(system: impl Into<String>, user: impl Into<String>) -> Self {
        Self {
            system: system.into(),
            user: user.into(),
            max_tokens: DEFAULT_MAX_TOKENS,
            temperature: DEFAULT_TEMPERATURE,
        }
    }

    /// Override `max_tokens` on this request.
    #[must_use]
    pub const fn with_max_tokens(mut self, max_tokens: u32) -> Self {
        self.max_tokens = max_tokens;
        self
    }

    /// Override `temperature` on this request.
    #[must_use]
    pub const fn with_temperature(mut self, temperature: f64) -> Self {
        self.temperature = temperature;
        self
    }

    /// Fail-closed validation of request bounds and control characters.
    pub fn validate(&self) -> Result<(), LlmError> {
        if self.max_tokens == 0 || self.max_tokens > MAX_OUTPUT_TOKENS {
            return Err(LlmError::InvalidRequest {
                reason: format!(
                    "max_tokens must be in 1..={MAX_OUTPUT_TOKENS}, got {}",
                    self.max_tokens
                ),
            });
        }
        if !self.temperature.is_finite() || !(0.0..=MAX_TEMPERATURE).contains(&self.temperature) {
            return Err(LlmError::InvalidRequest {
                reason: format!(
                    "temperature must be finite and in 0.0..={MAX_TEMPERATURE}, got {}",
                    self.temperature
                ),
            });
        }
        if self.system.contains('\0') || self.user.contains('\0') {
            return Err(LlmError::InvalidRequest {
                reason: "system and user prompts must not contain NUL bytes".to_owned(),
            });
        }
        let total_bytes = self.system.len().saturating_add(self.user.len());
        if total_bytes > MAX_PROMPT_BYTES {
            return Err(LlmError::InvalidRequest {
                reason: format!(
                    "combined prompt size ({total_bytes} bytes) exceeds limit ({MAX_PROMPT_BYTES} bytes)"
                ),
            });
        }
        Ok(())
    }
}

/// Token accounting metadata returned by an LLM provider.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenUsage {
    /// Prompt/input token count.
    #[serde(default)]
    pub input_tokens: u64,
    /// Completion/output token count.
    #[serde(default)]
    pub output_tokens: u64,
}

/// Structured LLM generation response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmResponse {
    /// Assistant output text.
    pub text: String,
    /// Provider-reported or configured model identifier.
    pub model: String,
    /// Optional provider stop reason (e.g., `"end_turn"`, `"stop"`, `"max_tokens"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<String>,
    /// Token accounting, if reported by the provider.
    #[serde(default)]
    pub usage: TokenUsage,
}

/// Strictly opt-in LLM generation backend.
///
/// Implemented by [`crate::RecordedLlmProvider`], [`crate::SubscriptionCliProvider`],
/// and [`crate::HttpLlmProvider`]. Never imported by core offline crates (`A006`).
pub trait LlmProvider: Send + Sync {
    /// Stable provider identifier (e.g., `"recorded"`, `"subscription:claude"`, `"http:anthropic"`).
    fn provider_name(&self) -> &str;

    /// Generate a completion for `request`.
    fn generate(
        &self,
        request: &LlmRequest,
    ) -> impl Future<Output = Result<LlmResponse, LlmError>> + Send;
}
