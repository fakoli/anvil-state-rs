//! Local landing detection via Git ancestry and `git patch-id --stable` (`R019`, `T008`).
//!
//! Strictly local and read-only: operates only on the repository's local refs (never performs
//! network fetches) and checks both the claim start commit and the latest merge-base with `main`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use anvil_core::redact_text;
use serde::{Deserialize, Serialize};

use crate::{GitError, GitRepo};

/// Default upper bound on first-parent commits scanned on `main`.
pub const DEFAULT_MAX_LANDING_SCAN_COMMITS: usize = 500;

/// Label applied when a branch was merged onto `main` including newer unchecked commits (`R019`).
pub const MERGED_WITH_UNCHECKED_COMMITS_LABEL: &str = "merged with unchecked commits";

/// Result of checking whether a finished task's checked commit has landed on `main` (`R019`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum LandingStatus {
    /// Checked commit (or an equivalent combined squash patch) is on `main`.
    Landed {
        /// Commit OID on `main` that contains or matches the checked change.
        matched_main_commit: String,
    },
    /// Branch landed on `main`, but included newer commits that were never checked.
    LandedWithUncheckedCommits {
        /// Commit OID on `main` matching the newer branch head.
        matched_main_commit: String,
        /// Visible label (`"merged with unchecked commits"`).
        label: String,
    },
    /// Neither direct ancestry nor `git patch-id --stable` matched any commit on `main`.
    NotLanded,
}

impl LandingStatus {
    /// True when the task has landed (with or without unchecked commits).
    #[must_use]
    pub const fn is_landed(&self) -> bool {
        matches!(
            self,
            Self::Landed { .. } | Self::LandedWithUncheckedCommits { .. }
        )
    }

    /// Optional visible warning label if newer unchecked commits were merged.
    #[must_use]
    pub fn label(&self) -> Option<&str> {
        match self {
            Self::LandedWithUncheckedCommits { label, .. } => Some(label.as_str()),
            Self::Landed { .. } | Self::NotLanded => None,
        }
    }
}

/// Parameters for [`detect_task_landing`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandingCheckRequest<'a> {
    /// Target main reference (for example `"main"` or `"origin/main"`).
    pub main_ref: &'a str,
    /// Exact checked commit OID that passed verification.
    pub checked_commit: &'a str,
    /// Optional start commit OID captured when the task was claimed.
    pub claim_start_commit: Option<&'a str>,
    /// Optional current branch head OID to detect newer unchecked commits that landed.
    pub branch_head_commit: Option<&'a str>,
    /// Maximum number of first-parent commits to scan on `main_ref`.
    pub max_main_commits: usize,
}

/// Detect whether `req.checked_commit` has landed on `req.main_ref` using strictly local Git
/// ancestry and `git patch-id --stable` (`R019`, `T008`).
pub fn detect_task_landing(
    repo_dir: &Path,
    req: &LandingCheckRequest<'_>,
) -> Result<LandingStatus, GitError> {
    let repo = GitRepo::discover(repo_dir)?;
    let root = repo.worktree_root();

    let checked = validate_oid(req.checked_commit, "checked_commit")?;
    let main_ref = req.main_ref.trim();
    if main_ref.is_empty() || main_ref.starts_with('-') || main_ref.contains('\0') {
        return Err(GitError::InvalidRevision {
            spec: main_ref.to_owned(),
            reason: "main_ref must be a non-empty safe git reference".to_owned(),
        });
    }
    let main_oid = parse_oid_stdout(&run_git_stdout(
        root,
        &["rev-parse", "--verify", "--end-of-options", main_ref],
    )?)
    .ok_or_else(|| GitError::InvalidRevision {
        spec: main_ref.to_owned(),
        reason: "could not resolve main_ref commit OID".to_owned(),
    })?;

    let branch_head = match req
        .branch_head_commit
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(validate_oid(raw, "branch_head_commit")?),
        None => None,
    };
    let claim_start = match req
        .claim_start_commit
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(validate_oid(raw, "claim_start_commit")?),
        None => None,
    };

    // 1. Direct ancestry check: if `checked_commit` is an ancestor of `main_oid`, it has landed.
    if is_ancestor(root, &checked, &main_oid)? {
        if let Some(ref head) = branch_head
            && head != &checked
            && is_ancestor(root, &checked, head)?
            && is_ancestor(root, head, &main_oid)?
        {
            return Ok(LandingStatus::LandedWithUncheckedCommits {
                matched_main_commit: head.clone(),
                label: MERGED_WITH_UNCHECKED_COMMITS_LABEL.to_owned(),
            });
        }
        return Ok(LandingStatus::Landed {
            matched_main_commit: checked,
        });
    }

    // 2. Collect candidate stable patch-ids for `checked` (from claim_start AND from merge-base
    //    with `main_oid`), and optionally for `branch_head` when newer commits exist.
    let checked_patch_ids = candidate_patch_ids(root, &main_oid, claim_start.as_deref(), &checked)?;
    let head_patch_ids = match branch_head.as_deref() {
        Some(head) if head != checked => {
            candidate_patch_ids(root, &main_oid, claim_start.as_deref(), head)?
        }
        _ => BTreeSet::new(),
    };

    if checked_patch_ids.is_empty() && head_patch_ids.is_empty() {
        return Ok(LandingStatus::NotLanded);
    }

    // 3. Scan first-parent commits on `main_oid` in a single `git log -p | git patch-id --stable` pass.
    let limit = req.max_main_commits.max(1);
    let main_patch_map = scan_main_patch_ids(root, &main_oid, limit)?;

    for pid in &checked_patch_ids {
        if let Some(matched) = main_patch_map.get(pid) {
            return Ok(LandingStatus::Landed {
                matched_main_commit: matched.clone(),
            });
        }
    }
    for pid in &head_patch_ids {
        if let Some(matched) = main_patch_map.get(pid) {
            return Ok(LandingStatus::LandedWithUncheckedCommits {
                matched_main_commit: matched.clone(),
                label: MERGED_WITH_UNCHECKED_COMMITS_LABEL.to_owned(),
            });
        }
    }

    Ok(LandingStatus::NotLanded)
}

fn candidate_patch_ids(
    root: &Path,
    main_oid: &str,
    claim_start: Option<&str>,
    target_commit: &str,
) -> Result<BTreeSet<String>, GitError> {
    let mut ids = BTreeSet::new();
    let mut bases = BTreeSet::new();
    if let Some(start) = claim_start {
        bases.insert(start.to_owned());
    }
    if let Ok(mb_raw) = run_git_stdout(root, &["merge-base", main_oid, target_commit])
        && let Some(mb) = parse_oid_stdout(&mb_raw)
    {
        bases.insert(mb);
    }

    for base in bases {
        if base == target_commit {
            continue;
        }
        let diff_bytes = run_git_stdout_bytes(
            root,
            &["diff", "--no-ext-diff", "--binary", &base, target_commit],
        )?;
        if diff_bytes.is_empty() {
            continue;
        }
        if let Some(pid) = compute_single_patch_id(root, &diff_bytes)? {
            ids.insert(pid);
        }
    }
    Ok(ids)
}

fn scan_main_patch_ids(
    root: &Path,
    main_oid: &str,
    limit: usize,
) -> Result<BTreeMap<String, String>, GitError> {
    let limit_arg = format!("-n{limit}");
    let log_bytes = run_git_stdout_bytes(
        root,
        &[
            "log",
            "--first-parent",
            "--no-ext-diff",
            "-p",
            "--format=commit %H",
            &limit_arg,
            main_oid,
        ],
    )?;
    if log_bytes.is_empty() {
        return Ok(BTreeMap::new());
    }
    let patch_id_out = run_git_patch_id(root, &log_bytes)?;
    let mut map = BTreeMap::new();
    for line in patch_id_out.lines() {
        let mut parts = line.split_whitespace();
        if let (Some(pid), Some(commit)) = (parts.next(), parts.next())
            && is_nonzero_oid(pid)
            && is_nonzero_oid(commit)
        {
            map.entry(pid.to_owned())
                .or_insert_with(|| commit.to_owned());
        }
    }
    Ok(map)
}

fn compute_single_patch_id(root: &Path, diff_bytes: &[u8]) -> Result<Option<String>, GitError> {
    let out = run_git_patch_id(root, diff_bytes)?;
    for line in out.lines() {
        if let Some(pid) = line.split_whitespace().next()
            && is_nonzero_oid(pid)
        {
            return Ok(Some(pid.to_owned()));
        }
    }
    Ok(None)
}

fn run_git_patch_id(root: &Path, input: &[u8]) -> Result<String, GitError> {
    let mut child = Command::new("git")
        .args(["patch-id", "--stable"])
        .current_dir(root)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| GitError::GitCommandFailed {
            args: vec!["patch-id".to_owned(), "--stable".to_owned()],
            exit_code: -1,
            stderr: redact_text(&err.to_string()),
        })?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(input)
            .map_err(|err| GitError::GitCommandFailed {
                args: vec!["patch-id".to_owned(), "--stable".to_owned()],
                exit_code: -1,
                stderr: redact_text(&err.to_string()),
            })?;
    }
    let output = child
        .wait_with_output()
        .map_err(|err| GitError::GitCommandFailed {
            args: vec!["patch-id".to_owned(), "--stable".to_owned()],
            exit_code: -1,
            stderr: redact_text(&err.to_string()),
        })?;
    if !output.status.success() {
        return Err(GitError::GitCommandFailed {
            args: vec!["patch-id".to_owned(), "--stable".to_owned()],
            exit_code: output.status.code().unwrap_or(-1),
            stderr: redact_text(&String::from_utf8_lossy(&output.stderr)),
        });
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn is_ancestor(root: &Path, ancestor: &str, descendant: &str) -> Result<bool, GitError> {
    let output = Command::new("git")
        .args(["merge-base", "--is-ancestor", ancestor, descendant])
        .current_dir(root)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .stdin(Stdio::null())
        .output()
        .map_err(|err| GitError::GitCommandFailed {
            args: vec!["merge-base".to_owned(), "--is-ancestor".to_owned()],
            exit_code: -1,
            stderr: redact_text(&err.to_string()),
        })?;
    match output.status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        other => Err(GitError::GitCommandFailed {
            args: vec!["merge-base".to_owned(), "--is-ancestor".to_owned()],
            exit_code: other.unwrap_or(-1),
            stderr: redact_text(&String::from_utf8_lossy(&output.stderr)),
        }),
    }
}

fn run_git_stdout(root: &Path, args: &[&str]) -> Result<String, GitError> {
    let bytes = run_git_stdout_bytes(root, args)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn run_git_stdout_bytes(root: &Path, args: &[&str]) -> Result<Vec<u8>, GitError> {
    let output = Command::new("git")
        .args(args)
        .current_dir(root)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .stdin(Stdio::null())
        .output()
        .map_err(|err| GitError::GitCommandFailed {
            args: args.iter().map(|s| (*s).to_owned()).collect(),
            exit_code: -1,
            stderr: redact_text(&err.to_string()),
        })?;
    if !output.status.success() {
        return Err(GitError::GitCommandFailed {
            args: args.iter().map(|s| (*s).to_owned()).collect(),
            exit_code: output.status.code().unwrap_or(-1),
            stderr: redact_text(&String::from_utf8_lossy(&output.stderr)),
        });
    }
    Ok(output.stdout)
}

fn validate_oid(raw: &str, label: &str) -> Result<String, GitError> {
    let trimmed = raw.trim();
    if is_nonzero_oid(trimmed) {
        Ok(trimmed.to_owned())
    } else {
        Err(GitError::InvalidRevision {
            spec: label.to_owned(),
            reason: format!("{label} must be a valid 40- or 64-hex Git OID"),
        })
    }
}

fn parse_oid_stdout(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    is_nonzero_oid(trimmed).then(|| trimmed.to_owned())
}

fn is_nonzero_oid(raw: &str) -> bool {
    (raw.len() == 40 || raw.len() == 64)
        && raw.bytes().all(|b| b.is_ascii_hexdigit())
        && raw.bytes().any(|b| b != b'0')
}
