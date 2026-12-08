//! GitHub Issues projection [`SyncProvider`] (`github_issues`) with `gh` CLI and deterministic
//! recorded fixture transports (`F008`, `R024`, `A006`).
//!
//! Zero HTTP client (`reqwest`/`oauth2`) dependencies are required: production execution shells
//! out to the user's authenticated `gh` CLI via [`crate::process::run_cli_command`] with JSON
//! payloads passed over stdin (`gh api --input -`), while offline tests use
//! [`RecordedGitHubTransport`].

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anvil_core::{TaskStatus, Timestamp};
use anvil_store::TaskView;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::error::SyncError;
use crate::mapping_store::parse_strict_unique_json;
use crate::process::{
    CliExecSpec, DEFAULT_CLI_TIMEOUT_SECS, format_cli_failure_detail, run_cli_command,
};
use crate::provider::{
    ExternalRef, ExternalTask, ProviderHealth, SyncProvider, is_disallowed_control_or_bidi,
    sanitize_sync_text, validate_no_secrets,
};

/// Canonical provider identifier for GitHub Issues projections.
pub const GITHUB_ISSUES_PROVIDER_ID: &str = "github_issues";
/// Human-readable display name for GitHub Issues projections.
pub const GITHUB_ISSUES_DISPLAY_NAME: &str = "GitHub Issues";

const ANVIL_FOOTER_MARKER: &str = "\n\n---\n_synced from anvil task ";
const ANVIL_FOOTER_MARKER_NO_LEAD: &str = "---\n_synced from anvil task ";

/// Maximum issues decoded from a single `list_issues` response.
pub const MAX_LISTED_GITHUB_ISSUES: usize = 1_000;

/// Allowlisted extra environment variables forwarded to the `gh` CLI subprocess.
const GH_EXTRA_ENV: &[&str] = &["GH_CONFIG_DIR", "GH_HOST", "GH_TOKEN", "GITHUB_TOKEN"];

/// Map any of Anvil's 12 [`TaskStatus`] variants to its lossless `status:*` label.
#[must_use]
pub const fn status_to_label(status: TaskStatus) -> &'static str {
    match status {
        TaskStatus::Proposed => "status:proposed",
        TaskStatus::Drafted => "status:drafted",
        TaskStatus::Reviewed => "status:reviewed",
        TaskStatus::Ready => "status:ready",
        TaskStatus::Claimed => "status:claimed",
        TaskStatus::InProgress => "status:in-progress",
        TaskStatus::Blocked => "status:blocked",
        TaskStatus::NeedsReview => "status:needs-review",
        TaskStatus::Accepted => "status:accepted",
        TaskStatus::Done => "status:done",
        TaskStatus::Rejected => "status:rejected",
        TaskStatus::Closed => "status:closed",
    }
}

/// Lossless reverse mapping from a `status:*` label back to [`TaskStatus`].
#[must_use]
pub fn label_to_status(label: &str) -> Option<TaskStatus> {
    match label.trim().to_ascii_lowercase().as_str() {
        "status:proposed" => Some(TaskStatus::Proposed),
        "status:drafted" => Some(TaskStatus::Drafted),
        "status:reviewed" => Some(TaskStatus::Reviewed),
        "status:ready" => Some(TaskStatus::Ready),
        "status:claimed" => Some(TaskStatus::Claimed),
        "status:in-progress" | "status:in_progress" => Some(TaskStatus::InProgress),
        "status:blocked" => Some(TaskStatus::Blocked),
        "status:needs-review" | "status:needs_review" => Some(TaskStatus::NeedsReview),
        "status:accepted" => Some(TaskStatus::Accepted),
        "status:done" => Some(TaskStatus::Done),
        "status:rejected" => Some(TaskStatus::Rejected),
        "status:closed" => Some(TaskStatus::Closed),
        _ => None,
    }
}

/// Check whether `label` is in the managed `status:*` namespace.
#[must_use]
pub fn is_managed_status_label(label: &str) -> bool {
    label_to_status(label).is_some()
}

/// Map Anvil [`TaskStatus`] to GitHub's coarse `"open"` / `"closed"` issue state.
///
/// Only `Done` and `Closed` close the GitHub issue; `Rejected` and `Accepted` remain `"open"`.
#[must_use]
pub const fn status_to_issue_state(status: TaskStatus) -> &'static str {
    match status {
        TaskStatus::Done | TaskStatus::Closed => "closed",
        _ => "open",
    }
}

/// Map Anvil [`TaskStatus`] to GitHub's `state_reason` (`"completed"` vs `"not_planned"`).
#[must_use]
pub const fn status_to_state_reason(status: TaskStatus) -> Option<&'static str> {
    match status {
        TaskStatus::Done => Some("completed"),
        TaskStatus::Closed => Some("not_planned"),
        _ => None,
    }
}

/// Validate a GitHub `<owner>/<repo>` slug strictly (prevents path/query/flag injection).
pub fn validate_github_repo(repo: &str) -> Result<String, SyncError> {
    let trimmed = repo.trim();
    let Some((owner, name)) = trimmed.split_once('/') else {
        return Err(SyncError::InvalidInput {
            field: "repo",
            reason: "GitHub repository must be '<owner>/<repo>'".to_owned(),
        });
    };
    if name.contains('/') {
        return Err(SyncError::InvalidInput {
            field: "repo",
            reason: "GitHub repository must contain exactly one '/'".to_owned(),
        });
    }
    validate_repo_segment(owner, "owner")?;
    validate_repo_segment(name, "repo")?;
    Ok(format!("{owner}/{name}"))
}

fn validate_repo_segment(seg: &str, field: &'static str) -> Result<(), SyncError> {
    if seg.is_empty() || seg.len() > 100 {
        return Err(SyncError::InvalidInput {
            field,
            reason: "GitHub repository segment must be 1..=100 ASCII characters".to_owned(),
        });
    }
    if seg.starts_with('-') || seg.starts_with('.') || seg.contains("..") {
        return Err(SyncError::InvalidInput {
            field,
            reason: "GitHub repository segment cannot start with '-' or '.' or contain '..'"
                .to_owned(),
        });
    }
    if !seg
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(SyncError::InvalidInput {
            field,
            reason: "GitHub repository segment contains invalid characters".to_owned(),
        });
    }
    Ok(())
}

/// Parse and validate a strictly positive GitHub issue number (`1..=u64::MAX`).
pub fn parse_issue_number(raw: &str) -> Result<u64, SyncError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SyncError::InvalidInput {
            field: "external_id",
            reason: "GitHub issue number must contain only ASCII digits".to_owned(),
        });
    }
    let num: u64 = raw.parse().map_err(|_| SyncError::InvalidInput {
        field: "external_id",
        reason: "GitHub issue number out of u64 range".to_owned(),
    })?;
    if num == 0 {
        return Err(SyncError::InvalidInput {
            field: "external_id",
            reason: "GitHub issue number must be >= 1".to_owned(),
        });
    }
    Ok(num)
}

/// Compose the projected issue body for `task` with the reversible Anvil footer.
///
/// Rejects recognizable secret literals before the payload crosses the external boundary.
pub fn compose_anvil_body(task: &TaskView) -> Result<String, SyncError> {
    validate_no_secrets("title", &task.title)?;
    for criterion in &task.acceptance_criteria {
        validate_no_secrets("acceptance_criteria", criterion)?;
    }
    if let Some(ref reason) = task.block_reason {
        validate_no_secrets("block_reason", reason)?;
    }

    let mut sections = Vec::new();
    sections.push(format!("PRD: `{}`", task.prd_id));
    if !task.depends_on.is_empty() {
        let deps: Vec<&str> = task.depends_on.iter().map(|id| id.as_str()).collect();
        sections.push(format!("Depends on: {}", deps.join(", ")));
    }
    if !task.acceptance_criteria.is_empty() {
        let mut list = String::from("Acceptance Criteria:");
        for criterion in &task.acceptance_criteria {
            list.push_str("\n- ");
            list.push_str(criterion.trim());
        }
        sections.push(list);
    }

    let base_body = sections.join("\n\n");
    let mut full = format!("{base_body}{ANVIL_FOOTER_MARKER}{}_", task.task_id.as_str());
    if let Some(ref reason) = task.block_reason
        && !reason.trim().is_empty()
    {
        full.push_str("\n\n**Closure:** ");
        full.push_str(reason.trim());
    }
    Ok(full)
}

/// Strip the trailing Anvil sync footer from a remote issue/task body in linear `O(N)` time.
#[must_use]
pub fn strip_anvil_footer(body: &str) -> String {
    if let Some((idx, _)) = find_anvil_footer(body) {
        body[..idx].to_owned()
    } else {
        body.to_owned()
    }
}

/// Extract the `<task_id>` recorded in the trailing Anvil sync footer, if present.
#[must_use]
pub fn extract_anvil_task_id(body: &str) -> Option<String> {
    find_anvil_footer(body).map(|(_, task_id)| task_id)
}

fn find_anvil_footer(body: &str) -> Option<(usize, String)> {
    let (start_idx, marker_len) = if let Some(pos) = body.rfind(ANVIL_FOOTER_MARKER) {
        (pos, ANVIL_FOOTER_MARKER.len())
    } else if body.starts_with(ANVIL_FOOTER_MARKER_NO_LEAD) {
        (0, ANVIL_FOOTER_MARKER_NO_LEAD.len())
    } else {
        return None;
    };

    let after_marker = &body[start_idx + marker_len..];
    let end_underscore = after_marker.find('_')?;
    let task_id = &after_marker[..end_underscore];
    if task_id.is_empty()
        || !task_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
    {
        return None;
    }

    let tail = &after_marker[end_underscore + 1..];
    let valid_tail = tail.trim().is_empty()
        || tail.starts_with("\n\n**Closure:**")
        || tail.starts_with("\r\n\r\n**Closure:**");
    if !valid_tail {
        return None;
    }

    Some((start_idx, task_id.to_owned()))
}

/// Request payload sent to [`GitHubIssuesTransport::create_issue`] and `update_issue`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitHubIssueUpsert {
    /// Issue title.
    pub title: String,
    /// Issue Markdown body (including Anvil sync footer).
    pub body: String,
    /// Desired GitHub state (`"open"` or `"closed"`).
    pub state: String,
    /// Optional GitHub `state_reason` (`"completed"` or `"not_planned"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_reason: Option<String>,
    /// Complete sorted label set to assign (preserves user labels while updating `status:*`).
    pub labels: Vec<String>,
}

/// Normalized GitHub REST / `gh api` issue payload returned by [`GitHubIssuesTransport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitHubIssuePayload {
    /// Positive GitHub issue number.
    pub number: u64,
    /// Issue title.
    pub title: String,
    /// Raw Markdown body (may include Anvil footer).
    #[serde(default)]
    pub body: String,
    /// Issue state (`"open"` or `"closed"`).
    pub state: String,
    /// Optional GitHub `state_reason` (`"completed"`, `"not_planned"`, `"reopened"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_reason: Option<String>,
    /// Label names attached to the issue.
    #[serde(default)]
    pub labels: Vec<String>,
    /// Assignee GitHub logins.
    #[serde(default)]
    pub assignees: Vec<String>,
    /// Canonical HTML URL for the issue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub html_url: Option<String>,
    /// Last modification timestamp per GitHub.
    pub updated_at: Timestamp,
    /// Optional GraphQL node ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
}

/// Transport abstraction isolating [`GitHubIssuesProvider`] from network/CLI execution.
pub trait GitHubIssuesTransport: Send + Sync + std::fmt::Debug {
    /// Target `<owner>/<repo>` slug owned by this transport.
    fn repo(&self) -> &str;
    /// Create a new GitHub issue.
    fn create_issue(&self, req: &GitHubIssueUpsert) -> Result<GitHubIssuePayload, SyncError>;
    /// Update an existing GitHub issue by number.
    fn update_issue(
        &self,
        issue_number: u64,
        req: &GitHubIssueUpsert,
    ) -> Result<GitHubIssuePayload, SyncError>;
    /// Fetch a single GitHub issue (`Ok(None)` on 404).
    fn get_issue(&self, issue_number: u64) -> Result<Option<GitHubIssuePayload>, SyncError>;
    /// List repository issues (excluding pull requests).
    fn list_issues(&self) -> Result<Vec<GitHubIssuePayload>, SyncError>;
    /// Close a GitHub issue with the given `state_reason` (`"completed"` or `"not_planned"`).
    fn close_issue(&self, issue_number: u64, state_reason: &str) -> Result<(), SyncError>;
    /// Non-throwing transport reachability + authentication probe.
    fn health_check(&self) -> ProviderHealth;
}

/// Production GitHub Issues transport shelling out to the installed `gh` CLI (`gh api --input -`).
#[derive(Debug, Clone)]
pub struct GhCliTransport {
    repo: String,
    gh_bin: PathBuf,
    timeout_secs: u64,
}

impl GhCliTransport {
    /// Construct a `gh` CLI transport targeting `<owner>/<repo>` using `"gh"` on absolute `PATH`.
    pub fn new(repo: &str) -> Result<Self, SyncError> {
        Self::with_binary(repo, PathBuf::from("gh"), DEFAULT_CLI_TIMEOUT_SECS)
    }

    /// Construct a `gh` CLI transport with an explicit binary path (or bare name) and timeout.
    pub fn with_binary(repo: &str, gh_bin: PathBuf, timeout_secs: u64) -> Result<Self, SyncError> {
        let validated_repo = validate_github_repo(repo)?;
        if gh_bin.as_os_str().is_empty() {
            return Err(SyncError::InvalidInput {
                field: "gh_bin",
                reason: "gh binary path cannot be empty".to_owned(),
            });
        }
        Ok(Self {
            repo: validated_repo,
            gh_bin,
            timeout_secs,
        })
    }

    fn run_gh(
        &self,
        command_label: &str,
        args: &[String],
        stdin_bytes: Option<&[u8]>,
    ) -> Result<crate::process::CliCommandOutput, SyncError> {
        run_cli_command(&CliExecSpec {
            provider_id: GITHUB_ISSUES_PROVIDER_ID,
            command_label,
            program: &self.gh_bin,
            args,
            stdin_bytes,
            working_dir: None,
            extra_env_allowlist: GH_EXTRA_ENV,
            timeout_secs: self.timeout_secs,
        })
    }

    fn parse_issue_value(&self, val: &Value) -> Result<GitHubIssuePayload, SyncError> {
        let obj = val.as_object().ok_or_else(|| SyncError::ProviderProtocol {
            provider_id: GITHUB_ISSUES_PROVIDER_ID.to_owned(),
            detail: "GitHub issue payload must be a JSON object".to_owned(),
        })?;
        let number = obj
            .get("number")
            .and_then(Value::as_u64)
            .filter(|&n| n > 0)
            .ok_or_else(|| SyncError::ProviderProtocol {
                provider_id: GITHUB_ISSUES_PROVIDER_ID.to_owned(),
                detail: "GitHub issue payload missing valid positive 'number'".to_owned(),
            })?;
        let title = obj
            .get("title")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let body = obj
            .get("body")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let state = obj
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or("open")
            .to_ascii_lowercase();
        let state_reason = obj
            .get("state_reason")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let labels = obj
            .get("labels")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| {
                        item.as_str()
                            .or_else(|| item.get("name").and_then(Value::as_str))
                            .map(str::to_owned)
                    })
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let assignees = obj
            .get("assignees")
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| {
                        item.as_str()
                            .or_else(|| item.get("login").and_then(Value::as_str))
                            .map(str::to_owned)
                    })
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let html_url = obj
            .get("html_url")
            .or_else(|| obj.get("url"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let updated_raw = obj
            .get("updated_at")
            .or_else(|| obj.get("updatedAt"))
            .and_then(Value::as_str)
            .ok_or_else(|| SyncError::ProviderProtocol {
                provider_id: GITHUB_ISSUES_PROVIDER_ID.to_owned(),
                detail: "GitHub issue payload missing 'updated_at'".to_owned(),
            })?;
        let updated_at = parse_external_timestamp(updated_raw, GITHUB_ISSUES_PROVIDER_ID)?;
        let node_id = obj
            .get("node_id")
            .or_else(|| obj.get("id"))
            .and_then(Value::as_str)
            .map(str::to_owned);

        Ok(GitHubIssuePayload {
            number,
            title,
            body,
            state,
            state_reason,
            labels,
            assignees,
            html_url,
            updated_at,
            node_id,
        })
    }
}

impl GitHubIssuesTransport for GhCliTransport {
    fn repo(&self) -> &str {
        &self.repo
    }

    fn create_issue(&self, req: &GitHubIssueUpsert) -> Result<GitHubIssuePayload, SyncError> {
        let mut body_obj = Map::new();
        body_obj.insert("title".to_owned(), Value::String(req.title.clone()));
        body_obj.insert("body".to_owned(), Value::String(req.body.clone()));
        body_obj.insert(
            "labels".to_owned(),
            Value::Array(req.labels.iter().cloned().map(Value::String).collect()),
        );
        let payload = serde_json::to_vec(&Value::Object(body_obj))?;
        let endpoint = format!("repos/{}/issues", self.repo);
        let args = vec![
            "api".to_owned(),
            endpoint,
            "--method".to_owned(),
            "POST".to_owned(),
            "--input".to_owned(),
            "-".to_owned(),
        ];
        let out = self.run_gh("gh api create_issue", &args, Some(&payload))?;
        if out.exit_code != 0 {
            return Err(SyncError::ProviderCommandFailed {
                provider_id: GITHUB_ISSUES_PROVIDER_ID.to_owned(),
                command: "gh api create_issue".to_owned(),
                exit_code: out.exit_code,
                detail: format_cli_failure_detail(&out),
            });
        }
        if out.stdout_truncated {
            return Err(SyncError::ProviderProtocol {
                provider_id: GITHUB_ISSUES_PROVIDER_ID.to_owned(),
                detail: "gh create_issue output exceeded maximum capture size".to_owned(),
            });
        }
        let parsed = parse_strict_unique_json(&out.stdout, std::path::Path::new("gh:create_issue"))
            .map_err(|err| SyncError::ProviderProtocol {
                provider_id: GITHUB_ISSUES_PROVIDER_ID.to_owned(),
                detail: format!("invalid JSON from gh create_issue: {err}"),
            })?;
        let created = self.parse_issue_value(&parsed)?;
        // GitHub POST /issues always creates issues open; apply closed state/reason when requested.
        if req.state == "closed" && created.state != "closed" {
            return self.update_issue(created.number, req);
        }
        Ok(created)
    }

    fn update_issue(
        &self,
        issue_number: u64,
        req: &GitHubIssueUpsert,
    ) -> Result<GitHubIssuePayload, SyncError> {
        let mut body_obj = Map::new();
        body_obj.insert("title".to_owned(), Value::String(req.title.clone()));
        body_obj.insert("body".to_owned(), Value::String(req.body.clone()));
        body_obj.insert("state".to_owned(), Value::String(req.state.clone()));
        if let Some(ref reason) = req.state_reason {
            body_obj.insert("state_reason".to_owned(), Value::String(reason.clone()));
        }
        body_obj.insert(
            "labels".to_owned(),
            Value::Array(req.labels.iter().cloned().map(Value::String).collect()),
        );
        let payload = serde_json::to_vec(&Value::Object(body_obj))?;
        let endpoint = format!("repos/{}/issues/{issue_number}", self.repo);
        let args = vec![
            "api".to_owned(),
            endpoint,
            "--method".to_owned(),
            "PATCH".to_owned(),
            "--input".to_owned(),
            "-".to_owned(),
        ];
        let out = self.run_gh("gh api update_issue", &args, Some(&payload))?;
        if out.exit_code != 0 {
            return Err(SyncError::ProviderCommandFailed {
                provider_id: GITHUB_ISSUES_PROVIDER_ID.to_owned(),
                command: "gh api update_issue".to_owned(),
                exit_code: out.exit_code,
                detail: format_cli_failure_detail(&out),
            });
        }
        if out.stdout_truncated {
            return Err(SyncError::ProviderProtocol {
                provider_id: GITHUB_ISSUES_PROVIDER_ID.to_owned(),
                detail: "gh update_issue output exceeded maximum capture size".to_owned(),
            });
        }
        let parsed = parse_strict_unique_json(&out.stdout, std::path::Path::new("gh:update_issue"))
            .map_err(|err| SyncError::ProviderProtocol {
                provider_id: GITHUB_ISSUES_PROVIDER_ID.to_owned(),
                detail: format!("invalid JSON from gh update_issue: {err}"),
            })?;
        self.parse_issue_value(&parsed)
    }

    fn get_issue(&self, issue_number: u64) -> Result<Option<GitHubIssuePayload>, SyncError> {
        let endpoint = format!("repos/{}/issues/{issue_number}", self.repo);
        let args = vec!["api".to_owned(), endpoint];
        let out = self.run_gh("gh api get_issue", &args, None)?;
        if out.exit_code != 0 {
            let lowered = format!("{} {}", out.stderr, out.stdout).to_ascii_lowercase();
            if lowered.contains("http 404")
                || lowered.contains("404 not found")
                || lowered.contains("status 404")
                || lowered.contains("(404)")
            {
                return Ok(None);
            }
            return Err(SyncError::ProviderCommandFailed {
                provider_id: GITHUB_ISSUES_PROVIDER_ID.to_owned(),
                command: "gh api get_issue".to_owned(),
                exit_code: out.exit_code,
                detail: format_cli_failure_detail(&out),
            });
        }
        if out.stdout_truncated {
            return Err(SyncError::ProviderProtocol {
                provider_id: GITHUB_ISSUES_PROVIDER_ID.to_owned(),
                detail: "gh get_issue output exceeded maximum capture size".to_owned(),
            });
        }
        let parsed = parse_strict_unique_json(&out.stdout, std::path::Path::new("gh:get_issue"))
            .map_err(|err| SyncError::ProviderProtocol {
                provider_id: GITHUB_ISSUES_PROVIDER_ID.to_owned(),
                detail: format!("invalid JSON from gh get_issue: {err}"),
            })?;
        self.parse_issue_value(&parsed).map(Some)
    }

    fn list_issues(&self) -> Result<Vec<GitHubIssuePayload>, SyncError> {
        let endpoint = format!("repos/{}/issues?state=all&per_page=100", self.repo);
        let args = vec!["api".to_owned(), endpoint];
        let out = self.run_gh("gh api list_issues", &args, None)?;
        if out.exit_code != 0 {
            return Err(SyncError::ProviderCommandFailed {
                provider_id: GITHUB_ISSUES_PROVIDER_ID.to_owned(),
                command: "gh api list_issues".to_owned(),
                exit_code: out.exit_code,
                detail: format_cli_failure_detail(&out),
            });
        }
        if out.stdout_truncated {
            return Err(SyncError::ProviderProtocol {
                provider_id: GITHUB_ISSUES_PROVIDER_ID.to_owned(),
                detail: "gh list_issues output exceeded maximum capture size".to_owned(),
            });
        }
        let parsed = parse_strict_unique_json(&out.stdout, std::path::Path::new("gh:list_issues"))
            .map_err(|err| SyncError::ProviderProtocol {
                provider_id: GITHUB_ISSUES_PROVIDER_ID.to_owned(),
                detail: format!("invalid JSON from gh list_issues: {err}"),
            })?;
        let items = parsed
            .as_array()
            .ok_or_else(|| SyncError::ProviderProtocol {
                provider_id: GITHUB_ISSUES_PROVIDER_ID.to_owned(),
                detail: "gh list_issues response must be a JSON array".to_owned(),
            })?;
        if items.len() > MAX_LISTED_GITHUB_ISSUES {
            return Err(SyncError::ProviderProtocol {
                provider_id: GITHUB_ISSUES_PROVIDER_ID.to_owned(),
                detail: format!(
                    "gh list_issues returned {} items exceeding cap ({MAX_LISTED_GITHUB_ISSUES})",
                    items.len()
                ),
            });
        }
        let mut results = Vec::new();
        for item in items {
            // GitHub's /issues endpoint includes pull requests carrying a `pull_request` key.
            if item.get("pull_request").is_some() {
                continue;
            }
            results.push(self.parse_issue_value(item)?);
        }
        Ok(results)
    }

    fn close_issue(&self, issue_number: u64, state_reason: &str) -> Result<(), SyncError> {
        let payload = serde_json::to_vec(&json!({
            "state": "closed",
            "state_reason": state_reason,
        }))?;
        let endpoint = format!("repos/{}/issues/{issue_number}", self.repo);
        let args = vec![
            "api".to_owned(),
            endpoint,
            "--method".to_owned(),
            "PATCH".to_owned(),
            "--input".to_owned(),
            "-".to_owned(),
        ];
        let out = self.run_gh("gh api close_issue", &args, Some(&payload))?;
        if out.exit_code != 0 {
            return Err(SyncError::ProviderCommandFailed {
                provider_id: GITHUB_ISSUES_PROVIDER_ID.to_owned(),
                command: "gh api close_issue".to_owned(),
                exit_code: out.exit_code,
                detail: format_cli_failure_detail(&out),
            });
        }
        Ok(())
    }

    fn health_check(&self) -> ProviderHealth {
        let ver_args = vec!["--version".to_owned()];
        let ver = match self.run_gh("gh --version", &ver_args, None) {
            Ok(out) if out.exit_code == 0 => out,
            Ok(out) => {
                return ProviderHealth {
                    available: false,
                    auth_configured: false,
                    detail: format!("gh --version failed: {}", format_cli_failure_detail(&out)),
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

        let auth_args = vec!["auth".to_owned(), "status".to_owned()];
        match self.run_gh("gh auth status", &auth_args, None) {
            Ok(out) if out.exit_code == 0 => ProviderHealth {
                available: true,
                auth_configured: true,
                detail: format!("gh CLI authenticated for {}", self.repo),
                latency_ms: Some(ver.duration_ms.saturating_add(out.duration_ms)),
            },
            Ok(out) => ProviderHealth {
                available: true,
                auth_configured: false,
                detail: format!("gh auth status failed: {}", format_cli_failure_detail(&out)),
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

/// Deterministic recorded fixture transport for offline [`GitHubIssuesProvider`] TDD tests.
#[derive(Debug, Clone)]
pub struct RecordedGitHubTransport {
    repo: String,
    state: Arc<Mutex<RecordedGitHubState>>,
}

#[derive(Debug)]
struct RecordedGitHubState {
    next_number: u64,
    clock: Timestamp,
    issues: BTreeMap<u64, GitHubIssuePayload>,
    calls: Vec<String>,
    health: ProviderHealth,
}

impl RecordedGitHubTransport {
    /// Construct a deterministic fixture transport for `<owner>/<repo>`.
    pub fn new(repo: &str, initial_clock: Timestamp) -> Result<Self, SyncError> {
        let validated = validate_github_repo(repo)?;
        Ok(Self {
            repo: validated.clone(),
            state: Arc::new(Mutex::new(RecordedGitHubState {
                next_number: 1,
                clock: initial_clock,
                issues: BTreeMap::new(),
                calls: Vec::new(),
                health: ProviderHealth {
                    available: true,
                    auth_configured: true,
                    detail: format!("recorded GitHub Issues fixture ready for {validated}"),
                    latency_ms: Some(0),
                },
            })),
        })
    }

    /// Seed or overwrite a recorded issue directly (simulates remote GitHub edits).
    pub fn seed_issue(&self, issue: GitHubIssuePayload) -> Result<(), SyncError> {
        let mut guard = self.state.lock().map_err(|_| SyncError::ProviderProtocol {
            provider_id: GITHUB_ISSUES_PROVIDER_ID.to_owned(),
            detail: "recorded GitHub transport mutex poisoned".to_owned(),
        })?;
        guard.next_number = guard.next_number.max(issue.number.saturating_add(1));
        guard.issues.insert(issue.number, issue);
        Ok(())
    }

    /// Remove a recorded issue (simulates HTTP 404 / deleted issue).
    pub fn remove_issue(&self, issue_number: u64) -> Result<Option<GitHubIssuePayload>, SyncError> {
        let mut guard = self.state.lock().map_err(|_| SyncError::ProviderProtocol {
            provider_id: GITHUB_ISSUES_PROVIDER_ID.to_owned(),
            detail: "recorded GitHub transport mutex poisoned".to_owned(),
        })?;
        Ok(guard.issues.remove(&issue_number))
    }

    /// Advance the recorded transport's clock.
    pub fn set_clock(&self, now: Timestamp) -> Result<(), SyncError> {
        let mut guard = self.state.lock().map_err(|_| SyncError::ProviderProtocol {
            provider_id: GITHUB_ISSUES_PROVIDER_ID.to_owned(),
            detail: "recorded GitHub transport mutex poisoned".to_owned(),
        })?;
        guard.clock = now;
        Ok(())
    }

    /// Snapshot all recorded issue payloads sorted by issue number.
    pub fn snapshot_issues(&self) -> Result<Vec<GitHubIssuePayload>, SyncError> {
        let guard = self.state.lock().map_err(|_| SyncError::ProviderProtocol {
            provider_id: GITHUB_ISSUES_PROVIDER_ID.to_owned(),
            detail: "recorded GitHub transport mutex poisoned".to_owned(),
        })?;
        Ok(guard.issues.values().cloned().collect())
    }

    /// Inspect recorded transport call trace.
    pub fn calls(&self) -> Result<Vec<String>, SyncError> {
        let guard = self.state.lock().map_err(|_| SyncError::ProviderProtocol {
            provider_id: GITHUB_ISSUES_PROVIDER_ID.to_owned(),
            detail: "recorded GitHub transport mutex poisoned".to_owned(),
        })?;
        Ok(guard.calls.clone())
    }
}

impl GitHubIssuesTransport for RecordedGitHubTransport {
    fn repo(&self) -> &str {
        &self.repo
    }

    fn create_issue(&self, req: &GitHubIssueUpsert) -> Result<GitHubIssuePayload, SyncError> {
        let mut guard = self.state.lock().map_err(|_| SyncError::ProviderProtocol {
            provider_id: GITHUB_ISSUES_PROVIDER_ID.to_owned(),
            detail: "recorded GitHub transport mutex poisoned".to_owned(),
        })?;
        let number = guard.next_number;
        guard.next_number = guard.next_number.saturating_add(1);
        let payload = GitHubIssuePayload {
            number,
            title: req.title.clone(),
            body: req.body.clone(),
            state: req.state.clone(),
            state_reason: req.state_reason.clone(),
            labels: req.labels.clone(),
            assignees: Vec::new(),
            html_url: Some(format!(
                "https://example.test/{}/issues/{number}",
                self.repo
            )),
            updated_at: guard.clock,
            node_id: Some(format!("I_fixture_{number}")),
        };
        guard.issues.insert(number, payload.clone());
        guard.calls.push(format!("create_issue:{number}"));
        Ok(payload)
    }

    fn update_issue(
        &self,
        issue_number: u64,
        req: &GitHubIssueUpsert,
    ) -> Result<GitHubIssuePayload, SyncError> {
        let mut guard = self.state.lock().map_err(|_| SyncError::ProviderProtocol {
            provider_id: GITHUB_ISSUES_PROVIDER_ID.to_owned(),
            detail: "recorded GitHub transport mutex poisoned".to_owned(),
        })?;
        let clock = guard.clock;
        let existing = guard.issues.get(&issue_number).cloned().ok_or_else(|| {
            SyncError::ProviderProtocol {
                provider_id: GITHUB_ISSUES_PROVIDER_ID.to_owned(),
                detail: format!("recorded GitHub issue #{issue_number} not found"),
            }
        })?;
        let updated = GitHubIssuePayload {
            number: issue_number,
            title: req.title.clone(),
            body: req.body.clone(),
            state: req.state.clone(),
            state_reason: req.state_reason.clone(),
            labels: req.labels.clone(),
            assignees: existing.assignees,
            html_url: existing.html_url,
            updated_at: clock,
            node_id: existing.node_id,
        };
        guard.issues.insert(issue_number, updated.clone());
        guard.calls.push(format!("update_issue:{issue_number}"));
        Ok(updated)
    }

    fn get_issue(&self, issue_number: u64) -> Result<Option<GitHubIssuePayload>, SyncError> {
        let mut guard = self.state.lock().map_err(|_| SyncError::ProviderProtocol {
            provider_id: GITHUB_ISSUES_PROVIDER_ID.to_owned(),
            detail: "recorded GitHub transport mutex poisoned".to_owned(),
        })?;
        guard.calls.push(format!("get_issue:{issue_number}"));
        Ok(guard.issues.get(&issue_number).cloned())
    }

    fn list_issues(&self) -> Result<Vec<GitHubIssuePayload>, SyncError> {
        let mut guard = self.state.lock().map_err(|_| SyncError::ProviderProtocol {
            provider_id: GITHUB_ISSUES_PROVIDER_ID.to_owned(),
            detail: "recorded GitHub transport mutex poisoned".to_owned(),
        })?;
        guard.calls.push("list_issues".to_owned());
        Ok(guard.issues.values().cloned().collect())
    }

    fn close_issue(&self, issue_number: u64, state_reason: &str) -> Result<(), SyncError> {
        let mut guard = self.state.lock().map_err(|_| SyncError::ProviderProtocol {
            provider_id: GITHUB_ISSUES_PROVIDER_ID.to_owned(),
            detail: "recorded GitHub transport mutex poisoned".to_owned(),
        })?;
        let clock = guard.clock;
        if let Some(issue) = guard.issues.get_mut(&issue_number) {
            issue.state = "closed".to_owned();
            issue.state_reason = Some(state_reason.to_owned());
            issue.updated_at = clock;
        }
        guard.calls.push(format!("close_issue:{issue_number}"));
        Ok(())
    }

    fn health_check(&self) -> ProviderHealth {
        match self.state.lock() {
            Ok(guard) => guard.health.clone(),
            Err(_) => ProviderHealth {
                available: false,
                auth_configured: false,
                detail: "recorded GitHub transport mutex poisoned".to_owned(),
                latency_ms: None,
            },
        }
    }
}

/// Concrete [`SyncProvider`] projecting Anvil tasks onto GitHub Issues.
#[derive(Debug)]
pub struct GitHubIssuesProvider {
    transport: Box<dyn GitHubIssuesTransport>,
}

impl GitHubIssuesProvider {
    /// Construct a provider backed by any [`GitHubIssuesTransport`].
    #[must_use]
    pub fn new(transport: impl GitHubIssuesTransport + 'static) -> Self {
        Self {
            transport: Box::new(transport),
        }
    }

    /// Construct a provider backed by the production `gh` CLI transport.
    pub fn from_gh_cli(repo: &str) -> Result<Self, SyncError> {
        Ok(Self::new(GhCliTransport::new(repo)?))
    }

    /// Borrow the target `<owner>/<repo>` slug.
    #[must_use]
    pub fn repo(&self) -> &str {
        self.transport.repo()
    }

    fn payload_to_external_ref(
        &self,
        payload: &GitHubIssuePayload,
    ) -> Result<ExternalRef, SyncError> {
        ExternalRef::new(
            GITHUB_ISSUES_PROVIDER_ID,
            payload.number.to_string(),
            payload.html_url.clone(),
        )
    }

    fn payload_to_external_task(
        &self,
        payload: &GitHubIssuePayload,
    ) -> Result<ExternalTask, SyncError> {
        let mut metadata = BTreeMap::new();
        let mut sorted_labels = payload.labels.clone();
        sorted_labels.sort();
        sorted_labels.dedup();
        metadata.insert(
            "labels".to_owned(),
            Value::Array(sorted_labels.into_iter().map(Value::String).collect()),
        );
        let mut sorted_assignees = payload.assignees.clone();
        sorted_assignees.sort();
        sorted_assignees.dedup();
        metadata.insert(
            "assignees".to_owned(),
            Value::Array(sorted_assignees.into_iter().map(Value::String).collect()),
        );
        metadata.insert("issue_number".to_owned(), json!(payload.number));
        if let Some(ref reason) = payload.state_reason {
            metadata.insert("state_reason".to_owned(), Value::String(reason.clone()));
        }
        if let Some(ref node_id) = payload.node_id {
            metadata.insert("issue_node_id".to_owned(), Value::String(node_id.clone()));
        }
        if let Some(anvil_id) = extract_anvil_task_id(&payload.body) {
            metadata.insert("anvil_task_id".to_owned(), Value::String(anvil_id));
        }

        let task = ExternalTask {
            external_id: payload.number.to_string(),
            title: payload.title.clone(),
            body: strip_anvil_footer(&payload.body),
            status_label: Some(payload.state.clone()),
            url: payload.html_url.clone(),
            last_modified: payload.updated_at,
            depends_on: Vec::new(),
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

impl SyncProvider for GitHubIssuesProvider {
    fn provider_id(&self) -> &str {
        GITHUB_ISSUES_PROVIDER_ID
    }

    fn display_name(&self) -> &str {
        GITHUB_ISSUES_DISPLAY_NAME
    }

    fn push_task(
        &self,
        task: &TaskView,
        existing: Option<&ExternalRef>,
    ) -> Result<ExternalRef, SyncError> {
        let body = compose_anvil_body(task)?;
        let status_label = status_to_label(task.status);
        let state = status_to_issue_state(task.status).to_owned();
        let state_reason = status_to_state_reason(task.status).map(str::to_owned);

        let payload = match existing {
            None => {
                let req = GitHubIssueUpsert {
                    title: task.title.clone(),
                    body,
                    state,
                    state_reason,
                    labels: vec![status_label.to_owned()],
                };
                self.transport.create_issue(&req)?
            }
            Some(ext_ref) => {
                ext_ref.validate()?;
                let number = parse_issue_number(&ext_ref.external_id)?;
                let existing_labels = self
                    .transport
                    .get_issue(number)?
                    .map(|issue| issue.labels)
                    .unwrap_or_default();
                let req = GitHubIssueUpsert {
                    title: task.title.clone(),
                    body,
                    state,
                    state_reason,
                    labels: Self::merge_labels(&existing_labels, status_label),
                };
                self.transport.update_issue(number, &req)?
            }
        };

        self.payload_to_external_ref(&payload)
    }

    fn fetch_task(&self, external_ref: &ExternalRef) -> Result<Option<ExternalTask>, SyncError> {
        external_ref.validate()?;
        let number = parse_issue_number(&external_ref.external_id)?;
        let Some(payload) = self.transport.get_issue(number)? else {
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
        let number = parse_issue_number(&external_ref.external_id)?;
        self.transport.close_issue(number, "not_planned")
    }

    fn health_check(&self) -> ProviderHealth {
        self.transport.health_check()
    }

    fn map_external_status(&self, remote: &ExternalTask) -> Option<TaskStatus> {
        let native_state = remote
            .status_label
            .as_deref()
            .map(str::trim)
            .map(str::to_ascii_lowercase);
        let state_reason = remote
            .provider_metadata
            .get("state_reason")
            .and_then(Value::as_str)
            .map(str::trim)
            .map(str::to_ascii_lowercase);

        let native_fallback = match native_state.as_deref() {
            Some("closed") => {
                if state_reason.as_deref() == Some("not_planned") {
                    Some(TaskStatus::Closed)
                } else {
                    Some(TaskStatus::Done)
                }
            }
            Some("open") => Some(TaskStatus::Ready),
            _ => None,
        };

        let mut consistent_labels: Vec<TaskStatus> = Vec::new();
        if let Some(labels) = remote
            .provider_metadata
            .get("labels")
            .and_then(Value::as_array)
        {
            for label in labels {
                let Some(name) = label.as_str() else {
                    continue;
                };
                let Some(status) = label_to_status(name) else {
                    continue;
                };
                if let Some(ref ns) = native_state
                    && status_to_issue_state(status) != ns.as_str()
                {
                    // Stale `status:*` label contradicts GitHub's actual open/closed state
                    // (e.g. issue was closed or reopened without updating labels).
                    continue;
                }
                if !consistent_labels.contains(&status) {
                    consistent_labels.push(status);
                }
            }
        }

        match consistent_labels.as_slice() {
            [only] => {
                // On closed issues, an explicit contradicting `state_reason` (`not_planned` vs
                // `completed`) overrides a stale closed-family label (`status:done` vs `status:closed`).
                if native_state.as_deref() == Some("closed")
                    && let Some(expected_reason) = status_to_state_reason(*only)
                    && let Some(ref actual_reason) = state_reason
                    && actual_reason.as_str() != expected_reason
                {
                    return native_fallback;
                }
                Some(*only)
            }
            [] => native_fallback,
            many => {
                // Multiple conflicting labels matching coarse native state: fail closed toward
                // proof-gated statuses if present so the Local Proof Authority Guard fires,
                // otherwise fall back deterministically to native state.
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
}

/// Parse an RFC 3339 timestamp returned by an external tracker into canonical UTC [`Timestamp`].
pub(crate) fn parse_external_timestamp(
    raw: &str,
    provider_id: &str,
) -> Result<Timestamp, SyncError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(is_disallowed_control_or_bidi) {
        return Err(SyncError::ProviderProtocol {
            provider_id: provider_id.to_owned(),
            detail: "external timestamp is empty or contains disallowed characters".to_owned(),
        });
    }
    if let Ok(ts) = Timestamp::parse_rfc3339_z(trimmed) {
        return Ok(ts);
    }
    let dt = chrono::DateTime::parse_from_rfc3339(trimmed).map_err(|err| {
        SyncError::ProviderProtocol {
            provider_id: provider_id.to_owned(),
            detail: format!("invalid RFC 3339 external timestamp: {err}"),
        }
    })?;
    Timestamp::from_utc(dt.with_timezone(&chrono::Utc)).map_err(|err| SyncError::ProviderProtocol {
        provider_id: provider_id.to_owned(),
        detail: format!("external timestamp out of canonical bounds: {err}"),
    })
}
