//! Opt-in `reqwest` HTTP LLM provider (`R024`, `T018.3`).
//!
//! Kept strictly inside `crates/anvil-llm` (`A006` — never imported by core offline
//! CLI/MCP/store crates). Enforces:
//! - `https://` for remote endpoints (`http://` restricted strictly to IP loopback `127.0.0.1` / `[::1]`)
//! - Rejection of URL userinfo (`user:pass@host`), query strings, and fragments on `base_url`
//! - `reqwest::redirect::Policy::none()` (fail-closed on 3xx redirects to prevent credential leak / SSRF)
//! - Zeroized API keys (`Zeroizing<String>`) redacted in `Debug`
//! - Explicit connect + request timeouts and bounded streaming response body reads
//! - Secret-redacted error diagnostics

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Url, redirect};
use serde::Deserialize;
use serde_json::json;
use zeroize::Zeroizing;

use crate::error::{LlmError, MAX_ERROR_EXCERPT_BYTES, sanitize_excerpt};
use crate::provider::{LlmProvider, LlmRequest, LlmResponse, TokenUsage};

/// Default HTTP total request timeout in seconds.
pub const DEFAULT_HTTP_TIMEOUT_SECS: u64 = 60;
/// Default HTTP connect timeout in seconds.
pub const DEFAULT_HTTP_CONNECT_TIMEOUT_SECS: u64 = 10;
/// Maximum allowed HTTP timeout in seconds.
pub const MAX_HTTP_TIMEOUT_SECS: u64 = 600;
/// Default and hard upper cap for HTTP JSON response body size (`1 MiB`).
pub const MAX_HTTP_RESPONSE_BYTES: usize = 1024 * 1024;
/// Minimum configurable HTTP response body cap (`1 KiB`).
pub const MIN_HTTP_RESPONSE_BYTES: usize = 1024;
/// Maximum error response body bytes read before redaction (`4 KiB`).
pub const MAX_HTTP_ERROR_BODY_BYTES: usize = 4096;

/// Supported HTTP API wire dialects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpDialect {
    /// Anthropic Messages API (`POST /v1/messages`, `x-api-key`, `anthropic-version`).
    AnthropicMessages,
    /// OpenAI-compatible Chat Completions API (`POST /v1/chat/completions`, `Authorization: Bearer`).
    OpenAiCompatible,
}

impl HttpDialect {
    /// Stable provider label for diagnostics.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::AnthropicMessages => "http:anthropic",
            Self::OpenAiCompatible => "http:openai-compatible",
        }
    }
}

/// Configuration for [`HttpLlmProvider`].
///
/// Redacts `api_key` in [`fmt::Debug`] and zeroizes key bytes on drop.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpLlmConfig {
    /// Wire protocol dialect.
    pub dialect: HttpDialect,
    /// Base URL (e.g., `https://api.example.test` or `http://127.0.0.1:30000`).
    pub base_url: String,
    /// Model identifier sent to the remote endpoint.
    pub model: String,
    /// Secret API key zeroized on drop and redacted from `Debug`.
    api_key: Zeroizing<String>,
    /// Total request timeout in seconds (`1..=MAX_HTTP_TIMEOUT_SECS`).
    pub timeout_secs: u64,
    /// TCP/TLS connect timeout in seconds (`1..=timeout_secs`).
    pub connect_timeout_secs: u64,
    /// Hard response body byte ceiling (`MIN_HTTP_RESPONSE_BYTES..=MAX_HTTP_RESPONSE_BYTES`).
    pub max_response_bytes: usize,
}

impl fmt::Debug for HttpLlmConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpLlmConfig")
            .field("dialect", &self.dialect)
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .field("api_key", &"[REDACTED]")
            .field("timeout_secs", &self.timeout_secs)
            .field("connect_timeout_secs", &self.connect_timeout_secs)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

impl HttpLlmConfig {
    /// Construct a new HTTP provider configuration with safe defaults.
    #[must_use]
    pub fn new(
        dialect: HttpDialect,
        base_url: impl Into<String>,
        model: impl Into<String>,
        api_key: impl Into<String>,
    ) -> Self {
        Self {
            dialect,
            base_url: base_url.into(),
            model: model.into(),
            api_key: Zeroizing::new(api_key.into()),
            timeout_secs: DEFAULT_HTTP_TIMEOUT_SECS,
            connect_timeout_secs: DEFAULT_HTTP_CONNECT_TIMEOUT_SECS,
            max_response_bytes: MAX_HTTP_RESPONSE_BYTES,
        }
    }

    /// Borrow the raw API key for authenticated HTTP header construction.
    #[must_use]
    pub fn api_key(&self) -> &str {
        self.api_key.as_str()
    }

    /// Validate URL security, header hygiene, model name, and timeout/size bounds.
    pub fn validate(&self) -> Result<Url, LlmError> {
        let parsed = Url::parse(self.base_url.trim()).map_err(|err| LlmError::InvalidConfig {
            reason: format!(
                "invalid base_url: {}",
                sanitize_excerpt(&err.to_string(), MAX_ERROR_EXCERPT_BYTES)
            ),
        })?;
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(LlmError::InvalidConfig {
                reason: "base_url must not contain embedded userinfo credentials".to_owned(),
            });
        }
        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(LlmError::InvalidConfig {
                reason: "base_url must not contain query parameters or fragments".to_owned(),
            });
        }
        let host = parsed.host_str().ok_or_else(|| LlmError::InvalidConfig {
            reason: "base_url must include a host".to_owned(),
        })?;
        match parsed.scheme() {
            "https" => {}
            "http" if is_loopback_ip_host(host) => {}
            "http" => {
                return Err(LlmError::InvalidConfig {
                    reason: "plaintext http:// base_url is restricted strictly to IP loopback (127.0.0.1 or [::1]); use https:// for remote endpoints".to_owned(),
                });
            }
            other => {
                return Err(LlmError::InvalidConfig {
                    reason: format!(
                        "unsupported base_url scheme '{other}'; expected https or loopback http"
                    ),
                });
            }
        }

        if self.api_key.trim().is_empty() {
            return Err(LlmError::InvalidConfig {
                reason: "api_key must not be empty".to_owned(),
            });
        }
        if self.api_key.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(LlmError::InvalidConfig {
                reason: "api_key must not contain control characters".to_owned(),
            });
        }
        let model = self.model.trim();
        if model.is_empty() || model.len() > 256 || model.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(LlmError::InvalidConfig {
                reason: "model must be 1..=256 printable characters".to_owned(),
            });
        }
        if self.timeout_secs == 0 || self.timeout_secs > MAX_HTTP_TIMEOUT_SECS {
            return Err(LlmError::InvalidConfig {
                reason: format!(
                    "timeout_secs must be in 1..={MAX_HTTP_TIMEOUT_SECS}, got {}",
                    self.timeout_secs
                ),
            });
        }
        if self.connect_timeout_secs == 0 || self.connect_timeout_secs > self.timeout_secs {
            return Err(LlmError::InvalidConfig {
                reason: format!(
                    "connect_timeout_secs must be in 1..={}, got {}",
                    self.timeout_secs, self.connect_timeout_secs
                ),
            });
        }
        if !(MIN_HTTP_RESPONSE_BYTES..=MAX_HTTP_RESPONSE_BYTES).contains(&self.max_response_bytes) {
            return Err(LlmError::InvalidConfig {
                reason: format!(
                    "max_response_bytes must be in {MIN_HTTP_RESPONSE_BYTES}..={MAX_HTTP_RESPONSE_BYTES}, got {}",
                    self.max_response_bytes
                ),
            });
        }
        Ok(parsed)
    }

    /// Resolve the concrete POST endpoint URL for this dialect without duplicating `/v1`.
    pub fn endpoint_url(&self) -> Result<Url, LlmError> {
        let mut url = self.validate()?;
        let suffix = match self.dialect {
            HttpDialect::AnthropicMessages => "messages",
            HttpDialect::OpenAiCompatible => "chat/completions",
        };
        let current = url.path().trim_end_matches('/');
        let new_path = if current.ends_with("/v1") {
            format!("{current}/{suffix}")
        } else if current.is_empty() {
            format!("/v1/{suffix}")
        } else {
            format!("{current}/v1/{suffix}")
        };
        url.set_path(&new_path);
        Ok(url)
    }
}

/// Strictly opt-in `reqwest` HTTP LLM provider.
pub struct HttpLlmProvider {
    config: HttpLlmConfig,
    endpoint: Url,
    client: Client,
}

impl fmt::Debug for HttpLlmProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpLlmProvider")
            .field("config", &self.config)
            .field("endpoint", &self.endpoint.as_str())
            .finish()
    }
}

impl HttpLlmProvider {
    /// Validate configuration and build a non-redirecting `reqwest::Client`.
    pub fn new(config: HttpLlmConfig) -> Result<Self, LlmError> {
        let endpoint = config.endpoint_url()?;
        let mut builder = Client::builder()
            .redirect(redirect::Policy::none())
            .connect_timeout(Duration::from_secs(config.connect_timeout_secs))
            .timeout(Duration::from_secs(config.timeout_secs));
        if endpoint.host_str().is_some_and(is_loopback_ip_host) {
            builder = builder.no_proxy();
        }
        let client = builder.build().map_err(|err| LlmError::InvalidConfig {
            reason: format!(
                "failed to initialize HTTP client: {}",
                sanitize_excerpt(&err.to_string(), MAX_ERROR_EXCERPT_BYTES)
            ),
        })?;
        Ok(Self {
            config,
            endpoint,
            client,
        })
    }

    /// Borrow the validated configuration.
    #[must_use]
    pub const fn config(&self) -> &HttpLlmConfig {
        &self.config
    }

    /// Borrow the resolved endpoint URL string.
    #[must_use]
    pub fn endpoint_str(&self) -> &str {
        self.endpoint.as_str()
    }

    fn build_headers(&self) -> Result<HeaderMap, LlmError> {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        match self.config.dialect {
            HttpDialect::AnthropicMessages => {
                let key_val = HeaderValue::from_str(self.config.api_key()).map_err(|_| {
                    LlmError::InvalidConfig {
                        reason: "api_key is not a valid HTTP header value".to_owned(),
                    }
                })?;
                headers.insert(HeaderName::from_static("x-api-key"), key_val);
                headers.insert(
                    HeaderName::from_static("anthropic-version"),
                    HeaderValue::from_static("2023-06-01"),
                );
            }
            HttpDialect::OpenAiCompatible => {
                let bearer = Zeroizing::new(format!("Bearer {}", self.config.api_key()));
                let auth_val = HeaderValue::from_str(bearer.as_str()).map_err(|_| {
                    LlmError::InvalidConfig {
                        reason: "api_key is not a valid Authorization header value".to_owned(),
                    }
                })?;
                headers.insert(AUTHORIZATION, auth_val);
            }
        }
        Ok(headers)
    }

    fn build_body(&self, request: &LlmRequest) -> serde_json::Value {
        match self.config.dialect {
            HttpDialect::AnthropicMessages => {
                let mut payload = json!({
                    "model": self.config.model,
                    "max_tokens": request.max_tokens,
                    "temperature": request.temperature,
                    "messages": [
                        { "role": "user", "content": request.user }
                    ]
                });
                if !request.system.is_empty()
                    && let Some(obj) = payload.as_object_mut()
                {
                    obj.insert("system".to_owned(), json!(request.system));
                }
                payload
            }
            HttpDialect::OpenAiCompatible => {
                let mut messages = Vec::new();
                if !request.system.is_empty() {
                    messages.push(json!({ "role": "system", "content": request.system }));
                }
                messages.push(json!({ "role": "user", "content": request.user }));
                json!({
                    "model": self.config.model,
                    "max_tokens": request.max_tokens,
                    "temperature": request.temperature,
                    "messages": messages
                })
            }
        }
    }
}

impl LlmProvider for HttpLlmProvider {
    fn provider_name(&self) -> &str {
        self.config.dialect.label()
    }

    async fn generate(&self, request: &LlmRequest) -> Result<LlmResponse, LlmError> {
        request.validate()?;

        let headers = self.build_headers()?;
        let body = self.build_body(request);
        let mut resp = self
            .client
            .post(self.endpoint.clone())
            .headers(headers)
            .json(&body)
            .send()
            .await
            .map_err(|err| LlmError::HttpTransport {
                detail: sanitize_excerpt(&err.to_string(), MAX_ERROR_EXCERPT_BYTES),
            })?;

        let status = resp.status();
        if status.is_redirection() {
            return Err(LlmError::RedirectRefused {
                status: status.as_u16(),
            });
        }
        if !status.is_success() {
            let err_bytes = read_bounded_error_body(&mut resp, MAX_HTTP_ERROR_BODY_BYTES).await;
            let err_text = String::from_utf8_lossy(&err_bytes);
            return Err(LlmError::HttpStatus {
                status: status.as_u16(),
                body_excerpt: sanitize_excerpt(&err_text, MAX_ERROR_EXCERPT_BYTES),
            });
        }

        if let Some(content_len) = resp.content_length()
            && content_len > u64::try_from(self.config.max_response_bytes).unwrap_or(u64::MAX)
        {
            return Err(LlmError::ResponseTooLarge {
                limit_bytes: self.config.max_response_bytes,
            });
        }

        let mut raw = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|err| LlmError::HttpTransport {
            detail: sanitize_excerpt(&err.to_string(), MAX_ERROR_EXCERPT_BYTES),
        })? {
            if raw.len().saturating_add(chunk.len()) > self.config.max_response_bytes {
                return Err(LlmError::ResponseTooLarge {
                    limit_bytes: self.config.max_response_bytes,
                });
            }
            raw.extend_from_slice(&chunk);
        }

        parse_dialect_response(self.config.dialect, &self.config.model, &raw)
    }
}

async fn read_bounded_error_body(resp: &mut reqwest::Response, cap: usize) -> Vec<u8> {
    let mut out = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        let remaining = cap.saturating_sub(out.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        out.extend_from_slice(&chunk[..take]);
        if out.len() >= cap {
            break;
        }
    }
    out
}

fn is_loopback_ip_host(host: &str) -> bool {
    let stripped = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    matches!(
        stripped.parse::<IpAddr>(),
        Ok(IpAddr::V4(Ipv4Addr::LOCALHOST) | IpAddr::V6(Ipv6Addr::LOCALHOST))
    )
}

#[derive(Debug, Deserialize)]
struct AnthropicMessageResponse {
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    stop_reason: Option<String>,
    #[serde(default)]
    content: Vec<AnthropicContentBlock>,
    #[serde(default)]
    usage: Option<AnthropicUsage>,
}

#[derive(Debug, Deserialize)]
struct AnthropicContentBlock {
    #[serde(rename = "type")]
    block_type: String,
    #[serde(default)]
    text: Option<String>,
}

#[derive(Debug, Deserialize)]
struct AnthropicUsage {
    #[serde(default)]
    input_tokens: u64,
    #[serde(default)]
    output_tokens: u64,
}

#[derive(Debug, Deserialize)]
struct OpenAiChatResponse {
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    choices: Vec<OpenAiChoice>,
    #[serde(default)]
    usage: Option<OpenAiUsage>,
}

#[derive(Debug, Deserialize)]
struct OpenAiChoice {
    message: OpenAiMessage,
    #[serde(default)]
    finish_reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OpenAiMessage {
    #[serde(default)]
    content: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OpenAiUsage {
    #[serde(default)]
    prompt_tokens: u64,
    #[serde(default)]
    completion_tokens: u64,
}

fn parse_dialect_response(
    dialect: HttpDialect,
    fallback_model: &str,
    raw: &[u8],
) -> Result<LlmResponse, LlmError> {
    match dialect {
        HttpDialect::AnthropicMessages => {
            let parsed: AnthropicMessageResponse =
                serde_json::from_slice(raw).map_err(|err| LlmError::MalformedResponse {
                    reason: format!(
                        "invalid Anthropic response JSON: {}",
                        sanitize_excerpt(&err.to_string(), MAX_ERROR_EXCERPT_BYTES)
                    ),
                })?;
            let text: String = parsed
                .content
                .into_iter()
                .filter(|block| block.block_type == "text")
                .filter_map(|block| block.text)
                .collect();
            if text.is_empty() {
                return Err(LlmError::MalformedResponse {
                    reason: "Anthropic response contained no text content blocks".to_owned(),
                });
            }
            let usage = parsed
                .usage
                .map_or_else(TokenUsage::default, |u| TokenUsage {
                    input_tokens: u.input_tokens,
                    output_tokens: u.output_tokens,
                });
            Ok(LlmResponse {
                text,
                model: parsed
                    .model
                    .filter(|m| !m.trim().is_empty())
                    .unwrap_or_else(|| fallback_model.to_owned()),
                stop_reason: parsed.stop_reason,
                usage,
            })
        }
        HttpDialect::OpenAiCompatible => {
            let parsed: OpenAiChatResponse =
                serde_json::from_slice(raw).map_err(|err| LlmError::MalformedResponse {
                    reason: format!(
                        "invalid OpenAI-compatible response JSON: {}",
                        sanitize_excerpt(&err.to_string(), MAX_ERROR_EXCERPT_BYTES)
                    ),
                })?;
            let first =
                parsed
                    .choices
                    .into_iter()
                    .next()
                    .ok_or_else(|| LlmError::MalformedResponse {
                        reason: "OpenAI-compatible response contained zero choices".to_owned(),
                    })?;
            let text = first
                .message
                .content
                .filter(|t| !t.is_empty())
                .ok_or_else(|| LlmError::MalformedResponse {
                    reason: "OpenAI-compatible choice contained empty message content".to_owned(),
                })?;
            let usage = parsed
                .usage
                .map_or_else(TokenUsage::default, |u| TokenUsage {
                    input_tokens: u.prompt_tokens,
                    output_tokens: u.completion_tokens,
                });
            Ok(LlmResponse {
                text,
                model: parsed
                    .model
                    .filter(|m| !m.trim().is_empty())
                    .unwrap_or_else(|| fallback_model.to_owned()),
                stop_reason: first.finish_reason,
                usage,
            })
        }
    }
}
