//! Sync provider trait, strict external payload models, mapping state, and deterministic
//! recorded fixture provider (`F008`, `R024`).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex};

use anvil_core::{
    TaskId, TaskStatus, Timestamp, canonical_json_bytes, contains_secret_literal,
    redact_json_value, redact_text, sha256_hex,
};
use anvil_store::TaskView;
use serde::{Deserialize, Serialize};

use crate::error::SyncError;

/// Maximum UTF-8 byte length for a provider identifier (`github_issues`, `beads`, ...).
pub const MAX_PROVIDER_ID_BYTES: usize = 64;
/// Maximum UTF-8 byte length for a provider-native external record identifier.
pub const MAX_EXTERNAL_ID_BYTES: usize = 128;
/// Maximum UTF-8 byte length for an external URL stored in a mapping.
pub const MAX_EXTERNAL_URL_BYTES: usize = 1024;
/// Maximum UTF-8 byte length for a projected external task title.
pub const MAX_EXTERNAL_TITLE_BYTES: usize = 1024;
/// Maximum UTF-8 byte length for a projected external task body.
pub const MAX_EXTERNAL_BODY_BYTES: usize = 256 * 1024;
/// Maximum UTF-8 byte length persisted in `SyncMapping::remote_observed_body` (`8 KiB`).
pub const MAX_OBSERVED_BODY_BYTES: usize = 8 * 1024;
/// Maximum dependency identifiers carried on a single external task record.
pub const MAX_EXTERNAL_DEPENDENCIES: usize = 256;

/// Minimal pointer to a record on a remote sync target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalRef {
    /// Registry key of the provider owning this ref (for example, `"beads"` or `"github_issues"`).
    pub provider_id: String,
    /// Provider-native identifier (for example, `"42"` for GitHub Issues or `"bd-a1b2"` for Beads).
    pub external_id: String,
    /// Optional human-facing URL for diagnostics and reconciliation reports.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

impl ExternalRef {
    /// Construct and validate a new [`ExternalRef`].
    pub fn new(
        provider_id: impl Into<String>,
        external_id: impl Into<String>,
        url: Option<String>,
    ) -> Result<Self, SyncError> {
        let provider_id = provider_id.into();
        let external_id = external_id.into();
        validate_provider_id(&provider_id)?;
        validate_external_id(&external_id)?;
        if let Some(ref raw_url) = url {
            validate_external_url(raw_url)?;
        }
        Ok(Self {
            provider_id,
            external_id,
            url,
        })
    }

    /// Re-validate every field of an [`ExternalRef`].
    pub fn validate(&self) -> Result<(), SyncError> {
        validate_provider_id(&self.provider_id)?;
        validate_external_id(&self.external_id)?;
        if let Some(ref raw_url) = self.url {
            validate_external_url(raw_url)?;
        }
        Ok(())
    }
}

/// Full remote snapshot returned by [`SyncProvider::fetch_task`] and [`SyncProvider::list_tasks`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalTask {
    /// Provider-native record identifier.
    pub external_id: String,
    /// Remote task title.
    pub title: String,
    /// Remote task body/description (with Anvil sync footers stripped for round-trip fidelity).
    #[serde(default)]
    pub body: String,
    /// Provider-native status string (for example, `"open"`, `"closed"`, `"in_progress"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_label: Option<String>,
    /// Optional human-facing URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// UTC timestamp when the remote record was last modified per the provider's clock.
    pub last_modified: Timestamp,
    /// Provider-native upstream dependency identifiers (if exposed by the tracker, e.g. Beads).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depends_on: Vec<String>,
    /// Opaque provider-specific metadata preserved across fetch/persist round trips.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub provider_metadata: BTreeMap<String, serde_json::Value>,
}

impl ExternalTask {
    /// Validate size, identifier, and URL invariants on an external snapshot.
    pub fn validate(&self) -> Result<(), SyncError> {
        validate_external_id(&self.external_id)?;
        if self.title.len() > MAX_EXTERNAL_TITLE_BYTES {
            return Err(SyncError::InvalidInput {
                field: "title",
                reason: format!(
                    "external title exceeds maximum length ({MAX_EXTERNAL_TITLE_BYTES} bytes)"
                ),
            });
        }
        if self.body.len() > MAX_EXTERNAL_BODY_BYTES {
            return Err(SyncError::InvalidInput {
                field: "body",
                reason: format!(
                    "external body exceeds maximum length ({MAX_EXTERNAL_BODY_BYTES} bytes)"
                ),
            });
        }
        if let Some(ref raw_url) = self.url {
            validate_external_url(raw_url)?;
        }
        if self.depends_on.len() > MAX_EXTERNAL_DEPENDENCIES {
            return Err(SyncError::InvalidInput {
                field: "depends_on",
                reason: format!(
                    "external depends_on count exceeds limit ({MAX_EXTERNAL_DEPENDENCIES})"
                ),
            });
        }
        for dep in &self.depends_on {
            validate_external_id(dep)?;
        }
        Ok(())
    }
}

/// Non-throwing provider reachability and credential diagnostic snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderHealth {
    /// `true` iff the provider transport/binary is reachable.
    pub available: bool,
    /// `true` iff authentication or local workspace access is configured and valid.
    pub auth_configured: bool,
    /// Concise, redacted status summary.
    pub detail: String,
    /// Optional round-trip probe duration in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<u64>,
}

/// Synchronization convergence state for one `(task_id, provider_id)` mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncState {
    /// Local task and remote projection agree as of `last_synced_at`.
    InSync,
    /// Local authoritative state moved ahead of remote; next push propagates local truth.
    LocalAhead,
    /// Remote projection moved ahead of local; pushes are blocked until reconciled.
    RemoteAhead,
    /// Both sides diverged or remote attempted an unauthorized proof transition; pushes blocked.
    Conflict,
    /// Remote record was deleted/404'd; local authoritative task remains preserved.
    ExternalDeleted,
}

impl SyncState {
    /// Stable canonical snake_case string form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InSync => "in_sync",
            Self::LocalAhead => "local_ahead",
            Self::RemoteAhead => "remote_ahead",
            Self::Conflict => "conflict",
            Self::ExternalDeleted => "external_deleted",
        }
    }

    /// Whether this sync state MUST block automatic `push_task` overwrites.
    #[must_use]
    pub const fn blocks_push(self) -> bool {
        matches!(self, Self::Conflict | Self::RemoteAhead)
    }
}

impl fmt::Display for SyncState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Strategy applied when both local and remote changed since `last_synced_at` (or remote proposes
/// a status that differs from local authoritative SQLite state).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictResolutionStrategy {
    /// Preserve local Anvil state as `local_ahead` (deferred until explicit push).
    #[default]
    LocalWins,
    /// Preserve remote proposal as `remote_ahead` without weakening local proof authority
    /// (blocks pushes until reconciled).
    RemoteWins,
    /// Write a deterministic conflict artifact and park the mapping in `conflict` state.
    ManualMerge,
}

impl ConflictResolutionStrategy {
    /// Stable snake_case identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalWins => "local_wins",
            Self::RemoteWins => "remote_wins",
            Self::ManualMerge => "manual_merge",
        }
    }
}

impl fmt::Display for ConflictResolutionStrategy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Persisted mapping binding a local Anvil task to one external tracker record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncMapping {
    /// Authoritative local task identifier.
    pub task_id: TaskId,
    /// Owning provider key (`"beads"`, `"github_issues"`, ...).
    pub provider_id: String,
    /// Provider-native external record identifier.
    pub external_id: String,
    /// Optional human-facing URL for the remote record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_url: Option<String>,
    /// Current synchronization convergence state.
    pub sync_state: SyncState,
    /// UTC timestamp of the last completed synchronization handshake.
    pub last_synced_at: Timestamp,
    /// Optional UTC timestamp of the most recent pull/reconcile check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checked_at: Option<Timestamp>,
    /// Canonical SHA-256 hex digest of the local task snapshot as of `last_synced_at`.
    pub local_digest: String,
    /// Canonical SHA-256 hex digest of the remote projection as last observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_digest: Option<String>,
    /// Last status proposed or observed on the remote tracker (never overrides local `state.db`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_observed_status: Option<TaskStatus>,
    /// Last title observed on the remote tracker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_observed_title: Option<String>,
    /// Last sanitized body observed on the remote tracker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_observed_body: Option<String>,
    /// Relative conflict artifact filename under `<state_dir>/sync/conflicts/` when in `conflict`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict_artifact: Option<String>,
    /// Provider-specific metadata snapshot preserved across round trips.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub provider_metadata: BTreeMap<String, serde_json::Value>,
}

impl SyncMapping {
    /// Extract the compact [`ExternalRef`] pointer from this mapping.
    #[must_use]
    pub fn external_ref(&self) -> ExternalRef {
        ExternalRef {
            provider_id: self.provider_id.clone(),
            external_id: self.external_id.clone(),
            url: self.external_url.clone(),
        }
    }

    /// Validate structural invariants before persistence or after load.
    pub fn validate(&self) -> Result<(), SyncError> {
        validate_provider_id(&self.provider_id)?;
        validate_external_id(&self.external_id)?;
        if let Some(ref url) = self.external_url {
            validate_external_url(url)?;
        }
        if !is_sha256_hex(&self.local_digest) {
            return Err(SyncError::InvalidInput {
                field: "local_digest",
                reason: "local_digest must be a 64-char lowercase hex SHA-256 string".to_owned(),
            });
        }
        if let Some(ref rd) = self.remote_digest
            && !is_sha256_hex(rd)
        {
            return Err(SyncError::InvalidInput {
                field: "remote_digest",
                reason: "remote_digest must be a 64-char lowercase hex SHA-256 string".to_owned(),
            });
        }
        if let Some(ref artifact) = self.conflict_artifact {
            validate_conflict_artifact_name(artifact)?;
        }
        if let Some(ref title) = self.remote_observed_title
            && contains_secret_literal(title)
        {
            return Err(SyncError::SecretRejected {
                field: "remote_observed_title",
            });
        }
        if let Some(ref body) = self.remote_observed_body {
            if body.len() > MAX_OBSERVED_BODY_BYTES {
                return Err(SyncError::InvalidInput {
                    field: "remote_observed_body",
                    reason: format!(
                        "remote_observed_body exceeds limit ({MAX_OBSERVED_BODY_BYTES} bytes)"
                    ),
                });
            }
            if contains_secret_literal(body) {
                return Err(SyncError::SecretRejected {
                    field: "remote_observed_body",
                });
            }
        }
        Ok(())
    }
}

/// Truthful sync audit event action taxonomy (`R024`).
///
/// No-op pulls MUST emit zero [`SyncAuditAction::SyncPullCompleted`] events;
/// deferred conflicts and preserved `local_ahead` states emit [`SyncAuditAction::SyncPullDeferred`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SyncAuditAction {
    /// Pull cycle began.
    #[serde(rename = "sync.pull.started")]
    SyncPullStarted,
    /// Pull completed a genuine remote metadata projection or tombstone update with zero divergence.
    #[serde(rename = "sync.pull.completed")]
    SyncPullCompleted,
    /// Pull deferred divergence (preserving `local_ahead`, `remote_ahead`, or `conflict`).
    #[serde(rename = "sync.pull.deferred")]
    SyncPullDeferred,
    /// Pull failed due to transport, protocol, or store error.
    #[serde(rename = "sync.pull.failed")]
    SyncPullFailed,
    /// Push cycle began.
    #[serde(rename = "sync.push.started")]
    SyncPushStarted,
    /// Push propagated authoritative local task state to the external tracker.
    #[serde(rename = "sync.push.completed")]
    SyncPushCompleted,
    /// Push was deferred or blocked fail-closed (for example, `conflict` or `remote_ahead`).
    #[serde(rename = "sync.push.deferred")]
    SyncPushDeferred,
    /// Push failed due to transport, protocol, or store error.
    #[serde(rename = "sync.push.failed")]
    SyncPushFailed,
    /// Divergence or local-proof-authority conflict detected between local and external state.
    #[serde(rename = "sync.conflict_detected")]
    SyncConflictDetected,
}

impl SyncAuditAction {
    /// Stable dotted wire action string matching sibling `audit.jsonl`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SyncPullStarted => "sync.pull.started",
            Self::SyncPullCompleted => "sync.pull.completed",
            Self::SyncPullDeferred => "sync.pull.deferred",
            Self::SyncPullFailed => "sync.pull.failed",
            Self::SyncPushStarted => "sync.push.started",
            Self::SyncPushCompleted => "sync.push.completed",
            Self::SyncPushDeferred => "sync.push.deferred",
            Self::SyncPushFailed => "sync.push.failed",
            Self::SyncConflictDetected => "sync.conflict_detected",
        }
    }
}

impl fmt::Display for SyncAuditAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Structured sync audit record persisted alongside sync mappings and mirrored into `audit.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncAuditEntry {
    /// Event UTC timestamp.
    pub timestamp: Timestamp,
    /// Truthful dotted sync action (`sync.pull.deferred`, `sync.pull.completed`, ...).
    pub action: SyncAuditAction,
    /// Owning sync provider ID.
    pub provider_id: String,
    /// Local Anvil task ID.
    pub task_id: TaskId,
    /// External tracker record ID, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    /// Sync state observed/persisted as a result of this step.
    pub sync_state: SyncState,
    /// Machine-readable resolution code (for example, `"local_ahead_preserved"`,
    /// `"local_wins_deferred"`, `"remote_wins_pending"`, `"manual_merge_pending"`,
    /// `"local_proof_authority_protected"`).
    pub resolution: String,
    /// Concise redacted human-readable detail.
    pub detail: String,
}

/// Pluggable projection contract implemented by every external tracker adapter (`beads`,
/// `github_issues`, and deterministic recorded test providers).
pub trait SyncProvider: Send + Sync + fmt::Debug {
    /// Canonical snake_case provider identifier (for example, `"beads"` or `"github_issues"`).
    fn provider_id(&self) -> &str;

    /// Human-readable display label (for example, `"Beads (bd)"` or `"GitHub Issues"`).
    fn display_name(&self) -> &str;

    /// Create or update the external projection for `task`.
    fn push_task(
        &self,
        task: &TaskView,
        existing: Option<&ExternalRef>,
    ) -> Result<ExternalRef, SyncError>;

    /// Fetch the current remote record, returning `Ok(None)` if externally deleted (404).
    fn fetch_task(&self, external_ref: &ExternalRef) -> Result<Option<ExternalTask>, SyncError>;

    /// List all records visible on the configured external target.
    fn list_tasks(&self) -> Result<Vec<ExternalTask>, SyncError>;

    /// Close or archive the remote projection for `external_ref`.
    fn delete_task(&self, external_ref: &ExternalRef) -> Result<(), SyncError>;

    /// Non-throwing transport and auth availability probe.
    fn health_check(&self) -> ProviderHealth;

    /// Map a remote record back to its projected Anvil [`TaskStatus`], if representable.
    ///
    /// Note: this mapping is advisory only; [`crate::SyncEngine`] never lets remote status
    /// weaken local SQLite + `events.jsonl` proof authority.
    fn map_external_status(&self, remote: &ExternalTask) -> Option<TaskStatus>;
}

/// Deterministic canonical digest of the projected local [`TaskView`] fields.
pub fn compute_local_task_digest(task: &TaskView) -> Result<String, SyncError> {
    let projected = serde_json::json!({
        "task_id": task.task_id.as_str(),
        "prd_id": task.prd_id.as_str(),
        "title": task.title,
        "status": task.status,
        "acceptance_criteria": task.acceptance_criteria,
        "depends_on": task.depends_on,
        "conflict_files": task.conflict_files,
        "conflict_groups": task.conflict_groups,
        "block_reason": task.block_reason,
    });
    let bytes = canonical_json_bytes(&projected)?;
    Ok(sha256_hex(&bytes))
}

/// Deterministic canonical digest of an [`ExternalTask`] snapshot for change detection.
pub fn compute_remote_task_digest(remote: &ExternalTask) -> Result<String, SyncError> {
    let projected = serde_json::json!({
        "external_id": remote.external_id,
        "title": remote.title,
        "body": remote.body,
        "status_label": remote.status_label,
        "url": remote.url,
        "depends_on": remote.depends_on,
        "provider_metadata": remote.provider_metadata,
    });
    let bytes = canonical_json_bytes(&projected)?;
    Ok(sha256_hex(&bytes))
}

/// Validate a snake_case provider identifier (`[a-z][a-z0-9_-]{0,63}`).
pub fn validate_provider_id(raw: &str) -> Result<(), SyncError> {
    if raw.is_empty() || raw.len() > MAX_PROVIDER_ID_BYTES {
        return Err(SyncError::InvalidInput {
            field: "provider_id",
            reason: format!("provider_id must be 1..={MAX_PROVIDER_ID_BYTES} ASCII bytes"),
        });
    }
    let bytes = raw.as_bytes();
    if !bytes[0].is_ascii_lowercase() {
        return Err(SyncError::InvalidInput {
            field: "provider_id",
            reason: "provider_id must start with a lowercase ASCII letter".to_owned(),
        });
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
    {
        return Err(SyncError::InvalidInput {
            field: "provider_id",
            reason: "provider_id may contain only lowercase ASCII letters, digits, '_' or '-'"
                .to_owned(),
        });
    }
    Ok(())
}

/// Validate an external record identifier (blocks leading `-` flag injection, control chars,
/// path separators, and secret literals).
pub fn validate_external_id(raw: &str) -> Result<(), SyncError> {
    if raw.is_empty() || raw.len() > MAX_EXTERNAL_ID_BYTES {
        return Err(SyncError::InvalidInput {
            field: "external_id",
            reason: format!("external_id must be 1..={MAX_EXTERNAL_ID_BYTES} ASCII bytes"),
        });
    }
    if raw.starts_with('-') || raw.contains("..") {
        return Err(SyncError::InvalidInput {
            field: "external_id",
            reason: "external_id cannot start with '-' or contain '..'".to_owned(),
        });
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return Err(SyncError::InvalidInput {
            field: "external_id",
            reason: "external_id may contain only ASCII alphanumerics, '-', '_', '.', or ':'"
                .to_owned(),
        });
    }
    if contains_secret_literal(raw) {
        return Err(SyncError::SecretRejected {
            field: "external_id",
        });
    }
    Ok(())
}

/// Validate an optional external URL (allows `https://`, `http://127.0.0.1`, or `beads://`;
/// rejects embedded userinfo credentials, control characters, and secret literals).
pub fn validate_external_url(raw: &str) -> Result<(), SyncError> {
    if raw.is_empty() || raw.len() > MAX_EXTERNAL_URL_BYTES {
        return Err(SyncError::InvalidInput {
            field: "url",
            reason: format!("url must be 1..={MAX_EXTERNAL_URL_BYTES} bytes"),
        });
    }
    if raw.chars().any(is_disallowed_control_or_bidi) {
        return Err(SyncError::InvalidInput {
            field: "url",
            reason: "url contains disallowed control or bidi characters".to_owned(),
        });
    }
    let is_loopback_http = raw
        .strip_prefix("http://127.0.0.1")
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/') || rest.starts_with(':'));
    let allowed_scheme =
        raw.starts_with("https://") || is_loopback_http || raw.starts_with("beads://");
    if !allowed_scheme {
        return Err(SyncError::InvalidInput {
            field: "url",
            reason: "url must use https://, http://127.0.0.1, or beads:// scheme".to_owned(),
        });
    }
    if let Some((_, rest)) = raw.split_once("://") {
        let authority = rest.split('/').next().unwrap_or(rest);
        if authority.contains('@') {
            return Err(SyncError::SecretRejected { field: "url" });
        }
    }
    if contains_secret_literal(raw) {
        return Err(SyncError::SecretRejected { field: "url" });
    }
    Ok(())
}

/// Validate a conflict artifact filename (single flat filename, no directory traversal).
pub(crate) fn validate_conflict_artifact_name(name: &str) -> Result<(), SyncError> {
    if name.is_empty() || name.len() > 200 {
        return Err(SyncError::InvalidInput {
            field: "conflict_artifact",
            reason: "conflict artifact filename must be 1..=200 ASCII bytes".to_owned(),
        });
    }
    if name.starts_with('-')
        || name.starts_with('.')
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
    {
        return Err(SyncError::InvalidInput {
            field: "conflict_artifact",
            reason: "conflict artifact must be a flat safe filename".to_owned(),
        });
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(SyncError::InvalidInput {
            field: "conflict_artifact",
            reason: "conflict artifact contains invalid characters".to_owned(),
        });
    }
    Ok(())
}

/// Reject outbound text containing recognizable secret literals.
pub fn validate_no_secrets(field: &'static str, text: &str) -> Result<(), SyncError> {
    if contains_secret_literal(text) {
        return Err(SyncError::SecretRejected { field });
    }
    Ok(())
}

/// Redact a provider metadata map recursively before persisting it to `mappings.json`.
#[must_use]
pub fn redact_provider_metadata(
    meta: &BTreeMap<String, serde_json::Value>,
) -> BTreeMap<String, serde_json::Value> {
    let mut obj = serde_json::Map::new();
    for (k, v) in meta {
        obj.insert(k.clone(), v.clone());
    }
    let redacted = redact_json_value(&serde_json::Value::Object(obj));
    match redacted {
        serde_json::Value::Object(map) => map.into_iter().collect(),
        _ => BTreeMap::new(),
    }
}

/// Redact and bound a remote body excerpt before storing in [`SyncMapping`].
#[must_use]
pub fn redact_observed_body(raw: &str) -> String {
    let redacted = redact_text(raw);
    if redacted.len() <= MAX_OBSERVED_BODY_BYTES {
        return redacted;
    }
    let mut end = MAX_OBSERVED_BODY_BYTES;
    while end > 0 && !redacted.is_char_boundary(end) {
        end -= 1;
    }
    redacted[..end].to_owned()
}

/// Sanitize and redact a single-line diagnostic or audit text string.
#[must_use]
pub fn sanitize_sync_text(raw: &str, max_bytes: usize) -> String {
    let redacted = redact_text(raw);
    let cleaned: String = redacted
        .chars()
        .map(|c| {
            if is_disallowed_control_or_bidi(c) || c == '\n' || c == '\r' || c == '\t' {
                ' '
            } else {
                c
            }
        })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.len() <= max_bytes {
        return trimmed.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    trimmed[..end].to_owned()
}

pub(crate) fn is_disallowed_control_or_bidi(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200E}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

fn is_sha256_hex(raw: &str) -> bool {
    raw.len() == 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Parse a canonical snake_case [`TaskStatus`] string.
#[must_use]
pub fn parse_task_status_str(raw: &str) -> Option<TaskStatus> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "proposed" => Some(TaskStatus::Proposed),
        "drafted" => Some(TaskStatus::Drafted),
        "reviewed" => Some(TaskStatus::Reviewed),
        "ready" => Some(TaskStatus::Ready),
        "claimed" => Some(TaskStatus::Claimed),
        "in_progress" | "in-progress" => Some(TaskStatus::InProgress),
        "blocked" => Some(TaskStatus::Blocked),
        "needs_review" | "needs-review" => Some(TaskStatus::NeedsReview),
        "accepted" => Some(TaskStatus::Accepted),
        "done" => Some(TaskStatus::Done),
        "rejected" => Some(TaskStatus::Rejected),
        "closed" => Some(TaskStatus::Closed),
        _ => None,
    }
}

/// Recorded operation log entry emitted by [`RecordedSyncProvider`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordedProviderOp {
    /// Operation name (`"push"`, `"fetch"`, `"list"`, `"delete"`).
    pub op: String,
    /// Target external ID (or `"*"` for `list`).
    pub external_id: String,
    /// Optional local task ID for `push`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<String>,
}

#[derive(Debug)]
struct RecordedProviderState {
    next_seq: u64,
    clock: Timestamp,
    tasks: BTreeMap<String, ExternalTask>,
    ops: Vec<RecordedProviderOp>,
    health: ProviderHealth,
}

/// Deterministic in-memory recorded-fixture [`SyncProvider`] for offline tests and replay.
#[derive(Debug, Clone)]
pub struct RecordedSyncProvider {
    provider_id: String,
    display_name: String,
    state: Arc<Mutex<RecordedProviderState>>,
}

impl RecordedSyncProvider {
    /// Create a new empty recorded provider pinned to `initial_clock`.
    pub fn new(
        provider_id: impl Into<String>,
        display_name: impl Into<String>,
        initial_clock: Timestamp,
    ) -> Result<Self, SyncError> {
        let provider_id = provider_id.into();
        validate_provider_id(&provider_id)?;
        let display_name = display_name.into();
        Ok(Self {
            provider_id,
            display_name,
            state: Arc::new(Mutex::new(RecordedProviderState {
                next_seq: 1,
                clock: initial_clock,
                tasks: BTreeMap::new(),
                ops: Vec::new(),
                health: ProviderHealth {
                    available: true,
                    auth_configured: true,
                    detail: "recorded fixture provider ready".to_owned(),
                    latency_ms: Some(0),
                },
            })),
        })
    }

    /// Seed or overwrite a remote fixture record directly (simulating remote edits).
    pub fn seed_remote_task(&self, task: ExternalTask) -> Result<(), SyncError> {
        task.validate()?;
        let mut guard = self.state.lock().map_err(|_| SyncError::ProviderProtocol {
            provider_id: self.provider_id.clone(),
            detail: "recorded provider mutex poisoned".to_owned(),
        })?;
        guard.tasks.insert(task.external_id.clone(), task);
        Ok(())
    }

    /// Remove a remote fixture record directly (simulating external 404/deletion).
    pub fn remove_remote_task(&self, external_id: &str) -> Result<Option<ExternalTask>, SyncError> {
        let mut guard = self.state.lock().map_err(|_| SyncError::ProviderProtocol {
            provider_id: self.provider_id.clone(),
            detail: "recorded provider mutex poisoned".to_owned(),
        })?;
        Ok(guard.tasks.remove(external_id))
    }

    /// Advance the recorded provider's clock.
    pub fn set_clock(&self, now: Timestamp) -> Result<(), SyncError> {
        let mut guard = self.state.lock().map_err(|_| SyncError::ProviderProtocol {
            provider_id: self.provider_id.clone(),
            detail: "recorded provider mutex poisoned".to_owned(),
        })?;
        guard.clock = now;
        Ok(())
    }

    /// Return all recorded provider operations in chronological order.
    pub fn operations(&self) -> Result<Vec<RecordedProviderOp>, SyncError> {
        let guard = self.state.lock().map_err(|_| SyncError::ProviderProtocol {
            provider_id: self.provider_id.clone(),
            detail: "recorded provider mutex poisoned".to_owned(),
        })?;
        Ok(guard.ops.clone())
    }
}

impl SyncProvider for RecordedSyncProvider {
    fn provider_id(&self) -> &str {
        &self.provider_id
    }

    fn display_name(&self) -> &str {
        &self.display_name
    }

    fn push_task(
        &self,
        task: &TaskView,
        existing: Option<&ExternalRef>,
    ) -> Result<ExternalRef, SyncError> {
        validate_no_secrets("title", &task.title)?;
        let mut guard = self.state.lock().map_err(|_| SyncError::ProviderProtocol {
            provider_id: self.provider_id.clone(),
            detail: "recorded provider mutex poisoned".to_owned(),
        })?;
        let external_id = match existing {
            Some(ext) => {
                ext.validate()?;
                ext.external_id.clone()
            }
            None => {
                let id = format!("rec-{}", guard.next_seq);
                guard.next_seq = guard.next_seq.saturating_add(1);
                id
            }
        };
        let url = Some(format!(
            "https://example.test/{}/items/{external_id}",
            self.provider_id
        ));
        let now = guard.clock;
        let record = ExternalTask {
            external_id: external_id.clone(),
            title: task.title.clone(),
            body: task.block_reason.clone().unwrap_or_default(),
            status_label: Some(task.status.to_string()),
            url: url.clone(),
            last_modified: now,
            depends_on: task
                .depends_on
                .iter()
                .map(|id| id.as_str().to_owned())
                .collect(),
            provider_metadata: BTreeMap::new(),
        };
        guard.tasks.insert(external_id.clone(), record);
        guard.ops.push(RecordedProviderOp {
            op: "push".to_owned(),
            external_id: external_id.clone(),
            task_id: Some(task.task_id.as_str().to_owned()),
        });
        ExternalRef::new(&self.provider_id, external_id, url)
    }

    fn fetch_task(&self, external_ref: &ExternalRef) -> Result<Option<ExternalTask>, SyncError> {
        external_ref.validate()?;
        let mut guard = self.state.lock().map_err(|_| SyncError::ProviderProtocol {
            provider_id: self.provider_id.clone(),
            detail: "recorded provider mutex poisoned".to_owned(),
        })?;
        guard.ops.push(RecordedProviderOp {
            op: "fetch".to_owned(),
            external_id: external_ref.external_id.clone(),
            task_id: None,
        });
        Ok(guard.tasks.get(&external_ref.external_id).cloned())
    }

    fn list_tasks(&self) -> Result<Vec<ExternalTask>, SyncError> {
        let mut guard = self.state.lock().map_err(|_| SyncError::ProviderProtocol {
            provider_id: self.provider_id.clone(),
            detail: "recorded provider mutex poisoned".to_owned(),
        })?;
        guard.ops.push(RecordedProviderOp {
            op: "list".to_owned(),
            external_id: "*".to_owned(),
            task_id: None,
        });
        Ok(guard.tasks.values().cloned().collect())
    }

    fn delete_task(&self, external_ref: &ExternalRef) -> Result<(), SyncError> {
        external_ref.validate()?;
        let mut guard = self.state.lock().map_err(|_| SyncError::ProviderProtocol {
            provider_id: self.provider_id.clone(),
            detail: "recorded provider mutex poisoned".to_owned(),
        })?;
        guard.tasks.remove(&external_ref.external_id);
        guard.ops.push(RecordedProviderOp {
            op: "delete".to_owned(),
            external_id: external_ref.external_id.clone(),
            task_id: None,
        });
        Ok(())
    }

    fn health_check(&self) -> ProviderHealth {
        match self.state.lock() {
            Ok(guard) => guard.health.clone(),
            Err(_) => ProviderHealth {
                available: false,
                auth_configured: false,
                detail: "recorded provider mutex poisoned".to_owned(),
                latency_ms: None,
            },
        }
    }

    fn map_external_status(&self, remote: &ExternalTask) -> Option<TaskStatus> {
        remote
            .status_label
            .as_deref()
            .and_then(parse_task_status_str)
    }
}
