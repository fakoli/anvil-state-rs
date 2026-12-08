//! Beads (`bd`) interop [`SyncProvider`] (`beads`) with `bd --json` CLI and deterministic
//! recorded fixture transports (`F008`, `R024`, `A006`).
//!
//! Preserves Anvil's local SQLite + `events.jsonl` as sole proof/state authority while
//! projecting tasks, lossless `status:*` labels, native Beads statuses (`open`, `in_progress`,
//! `blocked`, `closed`), and dependency links across `bd` workspaces.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anvil_core::{TaskStatus, Timestamp};
use anvil_store::TaskView;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::error::SyncError;
use crate::github::{
    compose_anvil_body, extract_anvil_task_id, is_managed_status_label, label_to_status,
    parse_external_timestamp, status_to_label, strip_anvil_footer,
};
use crate::mapping_store::parse_strict_unique_json;
use crate::process::{
    CliExecSpec, DEFAULT_CLI_TIMEOUT_SECS, format_cli_failure_detail, run_cli_command,
};
use crate::provider::{
    ExternalRef, ExternalTask, ProviderHealth, SyncProvider, sanitize_sync_text,
    validate_external_id, validate_no_secrets,
};

/// Canonical provider identifier for Beads (`bd`) interop projections.
pub const BEADS_PROVIDER_ID: &str = "beads";
/// Human-readable display name for Beads (`bd`) interop projections.
pub const BEADS_DISPLAY_NAME: &str = "Beads (bd)";

/// Maximum issues decoded from a single `bd list` response.
pub const MAX_LISTED_BEADS_ISSUES: usize = 1_000;

/// Allowlisted extra environment variables forwarded to the `bd` CLI subprocess.
///
/// Deliberately excludes GitHub/cloud tokens (`GITHUB_TOKEN`, `GH_TOKEN`, etc.).
const BD_EXTRA_ENV: &[&str] = &["BEADS_DIR", "BEADS_DB"];

/// Map Anvil's 12 [`TaskStatus`] variants to Beads (`bd`) native status strings.
#[must_use]
pub const fn status_to_beads_status(status: TaskStatus) -> &'static str {
    match status {
        TaskStatus::Proposed
        | TaskStatus::Drafted
        | TaskStatus::Reviewed
        | TaskStatus::Ready
        | TaskStatus::Rejected => "open",
        TaskStatus::Claimed
        | TaskStatus::InProgress
        | TaskStatus::NeedsReview
        | TaskStatus::Accepted => "in_progress",
        TaskStatus::Blocked => "blocked",
        TaskStatus::Done | TaskStatus::Closed => "closed",
    }
}

/// Map a Beads issue back to Anvil [`TaskStatus`], honoring lossless `status:*` labels only
/// when consistent with Beads' native status (`open`, `in_progress`, `blocked`, `closed`),
/// so native `bd close` / `bd update --status=...` transitions can never be masked by stale labels.
#[must_use]
pub fn map_beads_status(native_status: Option<&str>, labels: &[String]) -> Option<TaskStatus> {
    let normalized_native = match native_status
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("open") => Some("open"),
        Some("in_progress" | "in-progress") => Some("in_progress"),
        Some("blocked") => Some("blocked"),
        Some("closed") => Some("closed"),
        _ => None,
    };

    let native_fallback = match normalized_native {
        Some("open") => Some(TaskStatus::Ready),
        Some("in_progress") => Some(TaskStatus::InProgress),
        Some("blocked") => Some(TaskStatus::Blocked),
        Some("closed") => Some(TaskStatus::Done),
        _ => None,
    };

    let mut consistent_labels: Vec<TaskStatus> = Vec::new();
    for label in labels {
        let Some(status) = label_to_status(label) else {
            continue;
        };
        if let Some(ns) = normalized_native
            && status_to_beads_status(status) != ns
        {
            // Stale `status:*` label contradicts Beads' native status; ignore it so native
            // closes, reopens, and status transitions trigger authority/divergence checks.
            continue;
        }
        if !consistent_labels.contains(&status) {
            consistent_labels.push(status);
        }
    }

    match consistent_labels.as_slice() {
        [only] => Some(*only),
        [] => native_fallback,
        many => {
            if many.contains(&TaskStatus::Done) {
                Some(TaskStatus::Done)
            } else if many.contains(&TaskStatus::Accepted) {
                Some(TaskStatus::Accepted)
            } else {
                native_fallback.or_else(|| many.first().copied())
            }
        }
    }
}

/// Request payload sent to [`BeadsTransport::create_issue`] and `update_issue`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BeadsIssueUpsert {
    /// Issue title.
    pub title: String,
    /// Markdown description (including reversible Anvil sync footer).
    pub description: String,
    /// Native Beads status (`"open"`, `"in_progress"`, `"blocked"`, `"closed"`).
    pub status: String,
    /// Beads priority (`0..=4`, default `2`).
    pub priority: u8,
    /// Complete sorted label set (includes lossless `status:*` label + preserved user labels).
    pub labels: Vec<String>,
    /// Upstream dependency identifiers (Beads IDs or Anvil task IDs when recorded in metadata).
    #[serde(default)]
    pub depends_on: Vec<String>,
}

/// Normalized Beads (`bd --json`) issue payload returned by [`BeadsTransport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BeadsIssuePayload {
    /// Beads issue identifier (for example, `"bd-a1b2"`).
    pub id: String,
    /// Issue title.
    pub title: String,
    /// Raw description (may include Anvil sync footer).
    #[serde(default)]
    pub description: String,
    /// Native Beads status (`"open"`, `"in_progress"`, `"blocked"`, `"closed"`).
    pub status: String,
    /// Beads issue type (`"task"`, `"bug"`, `"feature"`, `"epic"`).
    #[serde(default = "default_beads_issue_type")]
    pub issue_type: String,
    /// Beads priority (`0..=4`).
    #[serde(default = "default_beads_priority")]
    pub priority: u8,
    /// Attached labels (including lossless `status:*` label).
    #[serde(default)]
    pub labels: Vec<String>,
    /// Upstream Beads dependency IDs.
    #[serde(default)]
    pub dependencies: Vec<String>,
    /// Last modification UTC timestamp.
    pub updated_at: Timestamp,
}

fn default_beads_issue_type() -> String {
    "task".to_owned()
}

const fn default_beads_priority() -> u8 {
    2
}

fn validate_beads_labels(labels: &[String]) -> Result<(), SyncError> {
    for label in labels {
        if label.is_empty() || label.len() > 128 {
            return Err(SyncError::InvalidInput {
                field: "labels",
                reason: "Beads label must be 1..=128 bytes".to_owned(),
            });
        }
        if label.contains(',') || label.chars().any(char::is_control) {
            return Err(SyncError::InvalidInput {
                field: "labels",
                reason: "Beads label cannot contain commas or control characters".to_owned(),
            });
        }
        validate_no_secrets("labels", label)?;
    }
    Ok(())
}

/// Transport abstraction isolating [`BeadsProvider`] from `bd` CLI execution.
pub trait BeadsTransport: Send + Sync + std::fmt::Debug {
    /// Create a new Beads issue.
    fn create_issue(&self, req: &BeadsIssueUpsert) -> Result<BeadsIssuePayload, SyncError>;
    /// Update an existing Beads issue by ID.
    fn update_issue(
        &self,
        issue_id: &str,
        req: &BeadsIssueUpsert,
    ) -> Result<BeadsIssuePayload, SyncError>;
    /// Fetch a single Beads issue (`Ok(None)` if absent).
    fn show_issue(&self, issue_id: &str) -> Result<Option<BeadsIssuePayload>, SyncError>;
    /// List all Beads issues in the workspace.
    fn list_issues(&self) -> Result<Vec<BeadsIssuePayload>, SyncError>;
    /// Close a Beads issue with a reason.
    fn close_issue(&self, issue_id: &str, reason: &str) -> Result<(), SyncError>;
    /// Link a dependency edge (`issue_id` depends on `depends_on_id`).
    fn add_dependency(&self, issue_id: &str, depends_on_id: &str) -> Result<(), SyncError>;
    /// Non-throwing `bd` binary and workspace health probe.
    fn health_check(&self) -> ProviderHealth;
}

/// Production Beads transport shelling out to `bd --json` with strict flag-injection guards.
#[derive(Debug, Clone)]
pub struct BdCliTransport {
    workspace_dir: PathBuf,
    bd_bin: PathBuf,
    timeout_secs: u64,
}

impl BdCliTransport {
    /// Construct a `bd` CLI transport rooted at `workspace_dir` using `"bd"` on absolute `PATH`.
    pub fn new(workspace_dir: impl AsRef<Path>) -> Result<Self, SyncError> {
        Self::with_binary(workspace_dir, PathBuf::from("bd"), DEFAULT_CLI_TIMEOUT_SECS)
    }

    /// Construct a `bd` CLI transport with an explicit binary path and wall-clock timeout.
    pub fn with_binary(
        workspace_dir: impl AsRef<Path>,
        bd_bin: PathBuf,
        timeout_secs: u64,
    ) -> Result<Self, SyncError> {
        let workspace_dir = workspace_dir.as_ref().to_path_buf();
        if workspace_dir.as_os_str().is_empty() {
            return Err(SyncError::InvalidInput {
                field: "workspace_dir",
                reason: "Beads workspace directory cannot be empty".to_owned(),
            });
        }
        if bd_bin.as_os_str().is_empty() {
            return Err(SyncError::InvalidInput {
                field: "bd_bin",
                reason: "bd binary path cannot be empty".to_owned(),
            });
        }
        Ok(Self {
            workspace_dir,
            bd_bin,
            timeout_secs,
        })
    }

    fn run_bd(
        &self,
        command_label: &str,
        args: &[String],
    ) -> Result<crate::process::CliCommandOutput, SyncError> {
        run_cli_command(&CliExecSpec {
            provider_id: BEADS_PROVIDER_ID,
            command_label,
            program: &self.bd_bin,
            args,
            stdin_bytes: None,
            working_dir: Some(&self.workspace_dir),
            extra_env_allowlist: BD_EXTRA_ENV,
            timeout_secs: self.timeout_secs,
        })
    }

    fn parse_issue_value(&self, val: &Value) -> Result<BeadsIssuePayload, SyncError> {
        let target = match val {
            Value::Array(items) => items.first().ok_or_else(|| SyncError::ProviderProtocol {
                provider_id: BEADS_PROVIDER_ID.to_owned(),
                detail: "bd returned an empty JSON array for single issue".to_owned(),
            })?,
            Value::Object(_) => val,
            _ => {
                return Err(SyncError::ProviderProtocol {
                    provider_id: BEADS_PROVIDER_ID.to_owned(),
                    detail: "bd issue payload must be a JSON object or 1-element array".to_owned(),
                });
            }
        };
        let obj = target
            .as_object()
            .ok_or_else(|| SyncError::ProviderProtocol {
                provider_id: BEADS_PROVIDER_ID.to_owned(),
                detail: "bd issue element must be a JSON object".to_owned(),
            })?;
        let id = obj
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| SyncError::ProviderProtocol {
                provider_id: BEADS_PROVIDER_ID.to_owned(),
                detail: "bd issue payload missing string 'id'".to_owned(),
            })?
            .to_owned();
        validate_external_id(&id)?;
        let title = obj
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let description = obj
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let status = obj
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("open")
            .to_ascii_lowercase();
        let issue_type = obj
            .get("issue_type")
            .or_else(|| obj.get("type"))
            .and_then(Value::as_str)
            .unwrap_or("task")
            .to_owned();
        let priority = obj
            .get("priority")
            .and_then(Value::as_u64)
            .and_then(|v| u8::try_from(v).ok())
            .unwrap_or(2)
            .min(4);
        let labels = obj
            .get("labels")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let dependencies = obj
            .get("dependencies")
            .or_else(|| obj.get("depends_on"))
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| {
                        item.as_str().or_else(|| {
                            item.get("depends_on_id")
                                .or_else(|| item.get("id"))
                                .and_then(Value::as_str)
                        })
                    })
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect::<Vec<String>>()
            })
            .unwrap_or_default();
        for dep in &dependencies {
            validate_external_id(dep)?;
        }
        let updated_raw = obj
            .get("updated_at")
            .or_else(|| obj.get("created_at"))
            .and_then(Value::as_str)
            .ok_or_else(|| SyncError::ProviderProtocol {
                provider_id: BEADS_PROVIDER_ID.to_owned(),
                detail: "bd issue payload missing 'updated_at' / 'created_at'".to_owned(),
            })?;
        let updated_at = parse_external_timestamp(updated_raw, BEADS_PROVIDER_ID)?;

        Ok(BeadsIssuePayload {
            id,
            title,
            description,
            status,
            issue_type,
            priority,
            labels,
            dependencies,
            updated_at,
        })
    }
}

impl BeadsTransport for BdCliTransport {
    fn create_issue(&self, req: &BeadsIssueUpsert) -> Result<BeadsIssuePayload, SyncError> {
        let mut args = vec![
            "create".to_owned(),
            format!("--title={}", req.title),
            "--type=task".to_owned(),
            format!("--priority={}", req.priority.min(4)),
            format!("--description={}", req.description),
        ];
        if !req.labels.is_empty() {
            validate_beads_labels(&req.labels)?;
            args.push(format!("--labels={}", req.labels.join(",")));
        }
        args.push("--json".to_owned());

        let out = self.run_bd("bd create", &args)?;
        if out.exit_code != 0 {
            return Err(SyncError::ProviderCommandFailed {
                provider_id: BEADS_PROVIDER_ID.to_owned(),
                command: "bd create".to_owned(),
                exit_code: out.exit_code,
                detail: format_cli_failure_detail(&out),
            });
        }
        if out.stdout_truncated {
            return Err(SyncError::ProviderProtocol {
                provider_id: BEADS_PROVIDER_ID.to_owned(),
                detail: "bd create output exceeded maximum capture size".to_owned(),
            });
        }
        let parsed =
            parse_strict_unique_json(&out.stdout, Path::new("bd:create")).map_err(|err| {
                SyncError::ProviderProtocol {
                    provider_id: BEADS_PROVIDER_ID.to_owned(),
                    detail: format!("invalid JSON from bd create: {err}"),
                }
            })?;
        let created = self.parse_issue_value(&parsed)?;
        if req.status != "open" && created.status != req.status {
            return self.update_issue(&created.id, req);
        }
        Ok(created)
    }

    fn update_issue(
        &self,
        issue_id: &str,
        req: &BeadsIssueUpsert,
    ) -> Result<BeadsIssuePayload, SyncError> {
        validate_external_id(issue_id)?;
        let mut args = vec![
            "update".to_owned(),
            format!("--title={}", req.title),
            format!("--description={}", req.description),
            format!("--status={}", req.status),
            format!("--priority={}", req.priority.min(4)),
        ];
        if !req.labels.is_empty() {
            validate_beads_labels(&req.labels)?;
            args.push(format!("--labels={}", req.labels.join(",")));
        }
        args.push("--json".to_owned());
        args.push("--".to_owned());
        args.push(issue_id.to_owned());

        let out = self.run_bd("bd update", &args)?;
        if out.exit_code != 0 {
            return Err(SyncError::ProviderCommandFailed {
                provider_id: BEADS_PROVIDER_ID.to_owned(),
                command: "bd update".to_owned(),
                exit_code: out.exit_code,
                detail: format_cli_failure_detail(&out),
            });
        }
        if out.stdout_truncated {
            return Err(SyncError::ProviderProtocol {
                provider_id: BEADS_PROVIDER_ID.to_owned(),
                detail: "bd update output exceeded maximum capture size".to_owned(),
            });
        }
        let parsed =
            parse_strict_unique_json(&out.stdout, Path::new("bd:update")).map_err(|err| {
                SyncError::ProviderProtocol {
                    provider_id: BEADS_PROVIDER_ID.to_owned(),
                    detail: format!("invalid JSON from bd update: {err}"),
                }
            })?;
        self.parse_issue_value(&parsed)
    }

    fn show_issue(&self, issue_id: &str) -> Result<Option<BeadsIssuePayload>, SyncError> {
        validate_external_id(issue_id)?;
        let args = vec![
            "show".to_owned(),
            "--json".to_owned(),
            "--".to_owned(),
            issue_id.to_owned(),
        ];
        let out = self.run_bd("bd show", &args)?;
        if out.exit_code != 0 {
            let lowered = format!("{} {}", out.stderr, out.stdout).to_ascii_lowercase();
            if lowered.contains("issue not found")
                || lowered.contains("no issue found")
                || lowered.contains("no such issue")
                || lowered.contains("not found:")
            {
                return Ok(None);
            }
            return Err(SyncError::ProviderCommandFailed {
                provider_id: BEADS_PROVIDER_ID.to_owned(),
                command: "bd show".to_owned(),
                exit_code: out.exit_code,
                detail: format_cli_failure_detail(&out),
            });
        }
        if out.stdout.trim().is_empty() || out.stdout.trim() == "null" || out.stdout.trim() == "[]"
        {
            return Ok(None);
        }
        if out.stdout_truncated {
            return Err(SyncError::ProviderProtocol {
                provider_id: BEADS_PROVIDER_ID.to_owned(),
                detail: "bd show output exceeded maximum capture size".to_owned(),
            });
        }
        let parsed =
            parse_strict_unique_json(&out.stdout, Path::new("bd:show")).map_err(|err| {
                SyncError::ProviderProtocol {
                    provider_id: BEADS_PROVIDER_ID.to_owned(),
                    detail: format!("invalid JSON from bd show: {err}"),
                }
            })?;
        self.parse_issue_value(&parsed).map(Some)
    }

    fn list_issues(&self) -> Result<Vec<BeadsIssuePayload>, SyncError> {
        let args = vec!["list".to_owned(), "--all".to_owned(), "--json".to_owned()];
        let out = self.run_bd("bd list", &args)?;
        if out.exit_code != 0 {
            return Err(SyncError::ProviderCommandFailed {
                provider_id: BEADS_PROVIDER_ID.to_owned(),
                command: "bd list".to_owned(),
                exit_code: out.exit_code,
                detail: format_cli_failure_detail(&out),
            });
        }
        if out.stdout.trim().is_empty() || out.stdout.trim() == "null" {
            return Ok(Vec::new());
        }
        if out.stdout_truncated {
            return Err(SyncError::ProviderProtocol {
                provider_id: BEADS_PROVIDER_ID.to_owned(),
                detail: "bd list output exceeded maximum capture size".to_owned(),
            });
        }
        let parsed =
            parse_strict_unique_json(&out.stdout, Path::new("bd:list")).map_err(|err| {
                SyncError::ProviderProtocol {
                    provider_id: BEADS_PROVIDER_ID.to_owned(),
                    detail: format!("invalid JSON from bd list: {err}"),
                }
            })?;
        let items = parsed
            .as_array()
            .ok_or_else(|| SyncError::ProviderProtocol {
                provider_id: BEADS_PROVIDER_ID.to_owned(),
                detail: "bd list response must be a JSON array".to_owned(),
            })?;
        if items.len() > MAX_LISTED_BEADS_ISSUES {
            return Err(SyncError::ProviderProtocol {
                provider_id: BEADS_PROVIDER_ID.to_owned(),
                detail: format!(
                    "bd list returned {} items exceeding cap ({MAX_LISTED_BEADS_ISSUES})",
                    items.len()
                ),
            });
        }
        let mut results = Vec::with_capacity(items.len());
        for item in items {
            results.push(self.parse_issue_value(item)?);
        }
        Ok(results)
    }

    fn close_issue(&self, issue_id: &str, reason: &str) -> Result<(), SyncError> {
        validate_external_id(issue_id)?;
        validate_no_secrets("reason", reason)?;
        let args = vec![
            "close".to_owned(),
            format!("--reason={reason}"),
            "--json".to_owned(),
            "--".to_owned(),
            issue_id.to_owned(),
        ];
        let out = self.run_bd("bd close", &args)?;
        if out.exit_code != 0 {
            return Err(SyncError::ProviderCommandFailed {
                provider_id: BEADS_PROVIDER_ID.to_owned(),
                command: "bd close".to_owned(),
                exit_code: out.exit_code,
                detail: format_cli_failure_detail(&out),
            });
        }
        Ok(())
    }

    fn add_dependency(&self, issue_id: &str, depends_on_id: &str) -> Result<(), SyncError> {
        validate_external_id(issue_id)?;
        validate_external_id(depends_on_id)?;
        let args = vec![
            "dep".to_owned(),
            "add".to_owned(),
            "--json".to_owned(),
            "--".to_owned(),
            issue_id.to_owned(),
            depends_on_id.to_owned(),
        ];
        let out = self.run_bd("bd dep add", &args)?;
        if out.exit_code != 0 {
            return Err(SyncError::ProviderCommandFailed {
                provider_id: BEADS_PROVIDER_ID.to_owned(),
                command: "bd dep add".to_owned(),
                exit_code: out.exit_code,
                detail: format_cli_failure_detail(&out),
            });
        }
        Ok(())
    }

    fn health_check(&self) -> ProviderHealth {
        let ver_args = vec!["--version".to_owned()];
        let ver = match self.run_bd("bd --version", &ver_args) {
            Ok(out) if out.exit_code == 0 => out,
            Ok(out) => {
                return ProviderHealth {
                    available: false,
                    auth_configured: false,
                    detail: format!("bd --version failed: {}", format_cli_failure_detail(&out)),
                    latency_ms: Some(out.duration_ms),
                };
            }
            Err(err) => {
                return ProviderHealth {
                    available: false,
                    auth_configured: false,
                    detail: sanitize_sync_text(&err.to_string(), 256),
                    latency_ms: None,
                };
            }
        };

        let info_args = vec!["info".to_owned(), "--json".to_owned()];
        match self.run_bd("bd info", &info_args) {
            Ok(out) if out.exit_code == 0 => ProviderHealth {
                available: true,
                auth_configured: true,
                detail: "bd CLI and workspace ready".to_owned(),
                latency_ms: Some(ver.duration_ms.saturating_add(out.duration_ms)),
            },
            Ok(out) => ProviderHealth {
                available: true,
                auth_configured: false,
                detail: format!(
                    "bd workspace not initialized: {}",
                    format_cli_failure_detail(&out)
                ),
                latency_ms: Some(ver.duration_ms.saturating_add(out.duration_ms)),
            },
            Err(err) => ProviderHealth {
                available: true,
                auth_configured: false,
                detail: sanitize_sync_text(&err.to_string(), 256),
                latency_ms: Some(ver.duration_ms),
            },
        }
    }
}

/// Deterministic recorded fixture transport for offline [`BeadsProvider`] TDD tests.
#[derive(Debug, Clone)]
pub struct RecordedBeadsTransport {
    prefix: String,
    state: Arc<Mutex<RecordedBeadsState>>,
}

#[derive(Debug)]
struct RecordedBeadsState {
    next_seq: u64,
    clock: Timestamp,
    issues: BTreeMap<String, BeadsIssuePayload>,
    calls: Vec<String>,
    health: ProviderHealth,
}

impl RecordedBeadsTransport {
    /// Create a deterministic recorded Beads fixture transport with issue ID prefix (e.g. `"bd"`).
    pub fn new(prefix: &str, initial_clock: Timestamp) -> Result<Self, SyncError> {
        validate_external_id(prefix)?;
        Ok(Self {
            prefix: prefix.to_owned(),
            state: Arc::new(Mutex::new(RecordedBeadsState {
                next_seq: 1,
                clock: initial_clock,
                issues: BTreeMap::new(),
                calls: Vec::new(),
                health: ProviderHealth {
                    available: true,
                    auth_configured: true,
                    detail: format!("recorded Beads fixture ready (prefix '{prefix}')"),
                    latency_ms: Some(0),
                },
            })),
        })
    }

    /// Seed or overwrite a Beads fixture issue directly (simulating remote `bd` updates).
    pub fn seed_issue(&self, issue: BeadsIssuePayload) -> Result<(), SyncError> {
        validate_external_id(&issue.id)?;
        let mut guard = self.state.lock().map_err(|_| SyncError::ProviderProtocol {
            provider_id: BEADS_PROVIDER_ID.to_owned(),
            detail: "recorded Beads transport mutex poisoned".to_owned(),
        })?;
        guard.issues.insert(issue.id.clone(), issue);
        Ok(())
    }

    /// Remove a Beads fixture issue directly (simulating external deletion).
    pub fn remove_issue(&self, issue_id: &str) -> Result<Option<BeadsIssuePayload>, SyncError> {
        let mut guard = self.state.lock().map_err(|_| SyncError::ProviderProtocol {
            provider_id: BEADS_PROVIDER_ID.to_owned(),
            detail: "recorded Beads transport mutex poisoned".to_owned(),
        })?;
        Ok(guard.issues.remove(issue_id))
    }

    /// Advance the recorded transport's clock.
    pub fn set_clock(&self, now: Timestamp) -> Result<(), SyncError> {
        let mut guard = self.state.lock().map_err(|_| SyncError::ProviderProtocol {
            provider_id: BEADS_PROVIDER_ID.to_owned(),
            detail: "recorded Beads transport mutex poisoned".to_owned(),
        })?;
        guard.clock = now;
        Ok(())
    }

    /// Snapshot all stored Beads fixture issues sorted by ID.
    pub fn snapshot_issues(&self) -> Result<Vec<BeadsIssuePayload>, SyncError> {
        let guard = self.state.lock().map_err(|_| SyncError::ProviderProtocol {
            provider_id: BEADS_PROVIDER_ID.to_owned(),
            detail: "recorded Beads transport mutex poisoned".to_owned(),
        })?;
        Ok(guard.issues.values().cloned().collect())
    }

    /// Inspect recorded transport call trace.
    pub fn calls(&self) -> Result<Vec<String>, SyncError> {
        let guard = self.state.lock().map_err(|_| SyncError::ProviderProtocol {
            provider_id: BEADS_PROVIDER_ID.to_owned(),
            detail: "recorded Beads transport mutex poisoned".to_owned(),
        })?;
        Ok(guard.calls.clone())
    }
}

impl BeadsTransport for RecordedBeadsTransport {
    fn create_issue(&self, req: &BeadsIssueUpsert) -> Result<BeadsIssuePayload, SyncError> {
        let mut guard = self.state.lock().map_err(|_| SyncError::ProviderProtocol {
            provider_id: BEADS_PROVIDER_ID.to_owned(),
            detail: "recorded Beads transport mutex poisoned".to_owned(),
        })?;
        let seq = guard.next_seq;
        guard.next_seq = guard.next_seq.saturating_add(1);
        let id = format!("{}-{seq}", self.prefix);
        let payload = BeadsIssuePayload {
            id: id.clone(),
            title: req.title.clone(),
            description: req.description.clone(),
            status: req.status.clone(),
            issue_type: "task".to_owned(),
            priority: req.priority.min(4),
            labels: req.labels.clone(),
            dependencies: req.depends_on.clone(),
            updated_at: guard.clock,
        };
        guard.issues.insert(id.clone(), payload.clone());
        guard.calls.push(format!("create_issue:{id}"));
        Ok(payload)
    }

    fn update_issue(
        &self,
        issue_id: &str,
        req: &BeadsIssueUpsert,
    ) -> Result<BeadsIssuePayload, SyncError> {
        validate_external_id(issue_id)?;
        let mut guard = self.state.lock().map_err(|_| SyncError::ProviderProtocol {
            provider_id: BEADS_PROVIDER_ID.to_owned(),
            detail: "recorded Beads transport mutex poisoned".to_owned(),
        })?;
        let clock = guard.clock;
        let existing =
            guard
                .issues
                .get(issue_id)
                .cloned()
                .ok_or_else(|| SyncError::ProviderProtocol {
                    provider_id: BEADS_PROVIDER_ID.to_owned(),
                    detail: format!("recorded Beads issue '{issue_id}' not found"),
                })?;
        let deps = if req.depends_on.is_empty() {
            existing.dependencies
        } else {
            req.depends_on.clone()
        };
        let updated = BeadsIssuePayload {
            id: issue_id.to_owned(),
            title: req.title.clone(),
            description: req.description.clone(),
            status: req.status.clone(),
            issue_type: existing.issue_type,
            priority: req.priority.min(4),
            labels: req.labels.clone(),
            dependencies: deps,
            updated_at: clock,
        };
        guard.issues.insert(issue_id.to_owned(), updated.clone());
        guard.calls.push(format!("update_issue:{issue_id}"));
        Ok(updated)
    }

    fn show_issue(&self, issue_id: &str) -> Result<Option<BeadsIssuePayload>, SyncError> {
        validate_external_id(issue_id)?;
        let mut guard = self.state.lock().map_err(|_| SyncError::ProviderProtocol {
            provider_id: BEADS_PROVIDER_ID.to_owned(),
            detail: "recorded Beads transport mutex poisoned".to_owned(),
        })?;
        guard.calls.push(format!("show_issue:{issue_id}"));
        Ok(guard.issues.get(issue_id).cloned())
    }

    fn list_issues(&self) -> Result<Vec<BeadsIssuePayload>, SyncError> {
        let mut guard = self.state.lock().map_err(|_| SyncError::ProviderProtocol {
            provider_id: BEADS_PROVIDER_ID.to_owned(),
            detail: "recorded Beads transport mutex poisoned".to_owned(),
        })?;
        guard.calls.push("list_issues".to_owned());
        Ok(guard.issues.values().cloned().collect())
    }

    fn close_issue(&self, issue_id: &str, _reason: &str) -> Result<(), SyncError> {
        validate_external_id(issue_id)?;
        let mut guard = self.state.lock().map_err(|_| SyncError::ProviderProtocol {
            provider_id: BEADS_PROVIDER_ID.to_owned(),
            detail: "recorded Beads transport mutex poisoned".to_owned(),
        })?;
        let clock = guard.clock;
        if let Some(issue) = guard.issues.get_mut(issue_id) {
            issue.status = "closed".to_owned();
            issue.updated_at = clock;
        }
        guard.calls.push(format!("close_issue:{issue_id}"));
        Ok(())
    }

    fn add_dependency(&self, issue_id: &str, depends_on_id: &str) -> Result<(), SyncError> {
        validate_external_id(issue_id)?;
        validate_external_id(depends_on_id)?;
        let mut guard = self.state.lock().map_err(|_| SyncError::ProviderProtocol {
            provider_id: BEADS_PROVIDER_ID.to_owned(),
            detail: "recorded Beads transport mutex poisoned".to_owned(),
        })?;
        let clock = guard.clock;
        let issue = guard
            .issues
            .get_mut(issue_id)
            .ok_or_else(|| SyncError::ProviderProtocol {
                provider_id: BEADS_PROVIDER_ID.to_owned(),
                detail: format!("recorded Beads issue '{issue_id}' not found"),
            })?;
        if !issue.dependencies.iter().any(|d| d == depends_on_id) {
            issue.dependencies.push(depends_on_id.to_owned());
            issue.dependencies.sort();
            issue.updated_at = clock;
        }
        guard
            .calls
            .push(format!("add_dependency:{issue_id}->{depends_on_id}"));
        Ok(())
    }

    fn health_check(&self) -> ProviderHealth {
        match self.state.lock() {
            Ok(guard) => guard.health.clone(),
            Err(_) => ProviderHealth {
                available: false,
                auth_configured: false,
                detail: "recorded Beads transport mutex poisoned".to_owned(),
                latency_ms: None,
            },
        }
    }
}

/// Concrete [`SyncProvider`] projecting Anvil tasks onto Beads (`bd`) issues.
#[derive(Debug)]
pub struct BeadsProvider {
    transport: Box<dyn BeadsTransport>,
}

impl BeadsProvider {
    /// Construct a Beads provider backed by any [`BeadsTransport`].
    #[must_use]
    pub fn new(transport: impl BeadsTransport + 'static) -> Self {
        Self {
            transport: Box::new(transport),
        }
    }

    /// Construct a Beads provider backed by the production `bd` CLI transport.
    pub fn from_bd_cli(workspace_dir: impl AsRef<Path>) -> Result<Self, SyncError> {
        Ok(Self::new(BdCliTransport::new(workspace_dir)?))
    }

    /// Project explicit dependency edges (`issue_id` depends on each `depends_on_id`) into Beads.
    pub fn sync_dependency_edges(
        &self,
        issue_id: &str,
        depends_on_external_ids: &[String],
    ) -> Result<(), SyncError> {
        validate_external_id(issue_id)?;
        for dep in depends_on_external_ids {
            validate_external_id(dep)?;
            self.transport.add_dependency(issue_id, dep)?;
        }
        Ok(())
    }

    fn payload_to_external_ref(
        &self,
        payload: &BeadsIssuePayload,
    ) -> Result<ExternalRef, SyncError> {
        let url = Some(format!("beads://issues/{}", payload.id));
        ExternalRef::new(BEADS_PROVIDER_ID, payload.id.clone(), url)
    }

    fn payload_to_external_task(
        &self,
        payload: &BeadsIssuePayload,
    ) -> Result<ExternalTask, SyncError> {
        let mut metadata = BTreeMap::new();
        let mut sorted_labels = payload.labels.clone();
        sorted_labels.sort();
        sorted_labels.dedup();
        metadata.insert(
            "labels".to_owned(),
            Value::Array(sorted_labels.into_iter().map(Value::String).collect()),
        );
        metadata.insert(
            "issue_type".to_owned(),
            Value::String(payload.issue_type.clone()),
        );
        metadata.insert("priority".to_owned(), json!(payload.priority));
        if let Some(anvil_id) = extract_anvil_task_id(&payload.description) {
            metadata.insert("anvil_task_id".to_owned(), Value::String(anvil_id));
        }

        let mut deps = payload.dependencies.clone();
        deps.sort();
        deps.dedup();

        let task = ExternalTask {
            external_id: payload.id.clone(),
            title: payload.title.clone(),
            body: strip_anvil_footer(&payload.description),
            status_label: Some(payload.status.clone()),
            url: Some(format!("beads://issues/{}", payload.id)),
            last_modified: payload.updated_at,
            depends_on: deps,
            provider_metadata: metadata,
        };
        task.validate()?;
        Ok(task)
    }

    fn merge_labels(existing_labels: &[String], desired_status_label: &str) -> Vec<String> {
        let mut merged: BTreeSet<String> = existing_labels
            .iter()
            .filter(|lbl| !is_managed_status_label(lbl))
            .cloned()
            .collect();
        merged.insert(desired_status_label.to_owned());
        merged.into_iter().collect()
    }
}

impl SyncProvider for BeadsProvider {
    fn provider_id(&self) -> &str {
        BEADS_PROVIDER_ID
    }

    fn display_name(&self) -> &str {
        BEADS_DISPLAY_NAME
    }

    fn push_task(
        &self,
        task: &TaskView,
        existing: Option<&ExternalRef>,
    ) -> Result<ExternalRef, SyncError> {
        let description = compose_anvil_body(task)?;
        let status_label = status_to_label(task.status);
        let native_status = status_to_beads_status(task.status).to_owned();

        let payload = match existing {
            None => {
                let req = BeadsIssueUpsert {
                    title: task.title.clone(),
                    description,
                    status: native_status,
                    priority: 2,
                    labels: vec![status_label.to_owned()],
                    depends_on: Vec::new(),
                };
                self.transport.create_issue(&req)?
            }
            Some(ext_ref) => {
                ext_ref.validate()?;
                let existing_labels = self
                    .transport
                    .show_issue(&ext_ref.external_id)?
                    .map(|issue| issue.labels)
                    .unwrap_or_default();
                let req = BeadsIssueUpsert {
                    title: task.title.clone(),
                    description,
                    status: native_status,
                    priority: 2,
                    labels: Self::merge_labels(&existing_labels, status_label),
                    depends_on: Vec::new(),
                };
                self.transport.update_issue(&ext_ref.external_id, &req)?
            }
        };

        self.payload_to_external_ref(&payload)
    }

    fn fetch_task(&self, external_ref: &ExternalRef) -> Result<Option<ExternalTask>, SyncError> {
        external_ref.validate()?;
        let Some(payload) = self.transport.show_issue(&external_ref.external_id)? else {
            return Ok(None);
        };
        self.payload_to_external_task(&payload).map(Some)
    }

    fn list_tasks(&self) -> Result<Vec<ExternalTask>, SyncError> {
        let payloads = self.transport.list_issues()?;
        let mut out = Vec::with_capacity(payloads.len());
        for payload in &payloads {
            out.push(self.payload_to_external_task(payload)?);
        }
        Ok(out)
    }

    fn delete_task(&self, external_ref: &ExternalRef) -> Result<(), SyncError> {
        external_ref.validate()?;
        self.transport
            .close_issue(&external_ref.external_id, "closed by anvil sync")
    }

    fn health_check(&self) -> ProviderHealth {
        self.transport.health_check()
    }

    fn map_external_status(&self, remote: &ExternalTask) -> Option<TaskStatus> {
        let labels: Vec<String> = remote
            .provider_metadata
            .get("labels")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        map_beads_status(remote.status_label.as_deref(), &labels)
    }
}
