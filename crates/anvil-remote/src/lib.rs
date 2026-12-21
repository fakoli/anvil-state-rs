#![forbid(unsafe_code)]

//! Hardened HTTPS/loopback Central Hub API v2 client for Anvil State-RS (`v0.7-central-hub:T006`).
//!
//! Architectural & security invariants:
//! - **Zero `reqwest` / `oauth2`:** Built directly on audited workspace `hyper`, `hyper-util`,
//!   `tokio-rustls`, and `rustls-platform-verifier` (`aws-lc-rs`).
//! - **Strict transport enforcement:** Non-loopback Hub URLs MUST use `https://` with platform
//!   TLS certificate verification; plaintext `http://` is permitted strictly for `127.0.0.1`
//!   loopback integration testing (`localhost` and `*.localhost` are always refused).
//! - **Fail-closed semantics:** Never follows HTTP `3xx` redirects, enforces bounded connect/TLS/
//!   request timeouts and response byte limits, redacts API keys from all diagnostics, and never
//!   touches or creates local `.anvil-rs` state on failure.

pub mod auth;
pub mod client;
pub mod error;
pub mod url;

pub use auth::{
    DEFAULT_MAX_API_KEY_FILE_BYTES, HUB_API_KEY_ENV, HUB_API_KEY_FILE_ENV, HUB_SERVER_ENV,
    HubApiKey,
};
pub use client::{
    BlockingHubClient, DEFAULT_CONNECT_TIMEOUT, DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_REQUEST_TIMEOUT, DEFAULT_TLS_TIMEOUT, HubClient, HubClientConfig,
};
pub use error::RemoteError;
pub use url::{HubOrigin, HubScheme};
