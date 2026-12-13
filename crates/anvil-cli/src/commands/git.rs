//! Non-mutating Git base-freshness and merge-tree conflict diagnostics (`anvil-rs merge-check`, `R006`).
//!
//! Backs `anvil-rs merge-check <TASK_ID> [--base <ref>] [--branch <ref>] [--json]` with native
//! read-only [`anvil_git::merge_check`] (`gix`) plus a strictly non-mutating, timeout-bounded,
//! env-scrubbed `git --no-optional-locks merge-tree --write-tree --name-only -z <base_sha> <head_sha>`
//! conflict probe whenever the branch has diverged from base.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::Read;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use anvil_core::{TaskId, redact_text};
use anvil_git::{
    DEFAULT_GIT_TIMEOUT_SECS, GitError, GitRepo, MAX_GIT_OUTPUT_BYTES, MergeCheckReport,
    MergeCheckStatus, format_agent_branch_name, has_legacy_task_branch, matches_task_branch,
    merge_check, merge_check_base, verified_claim_checkout,
};
use anvil_store::{Store, TaskView};
use clap::Args;
use serde_json::{Value, json};

use crate::workspace::{CliError, GlobalOpts, ResolvedWorkspace, resolve_task_id};

const MERGE_TREE_POLL_INTERVAL: Duration = Duration::from_millis(10);
const MERGE_TREE_PIPE_DRAIN_GRACE: Duration = Duration::from_millis(250);
const MAX_CONFLICT_FILES: usize = 1_024;
const MAX_HUMAN_CONFLICT_FILES: usize = 8;

/// Ambient Git override environment variables scrubbed before spawning read-only `git merge-tree`.
const GIT_SCRUBBED_ENV: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_NOSYSTEM",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "GIT_PROXY_COMMAND",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
    "GIT_HOOKS_PATH",
    "GIT_EDITOR",
    "GIT_SEQUENCE_EDITOR",
    "GIT_PAGER",
    "GIT_EXTERNAL_DIFF",
    "GIT_DIFF_OPTS",
    "GIT_TEXTCONV",
    "GIT_MERGE_AUTOEDIT",
    "GIT_REPLACE_REF_BASE",
    "GIT_NAMESPACE",
    "GIT_LITERAL_PATHSPECS",
    "GIT_GLOB_PATHSPECS",
    "GIT_NOGLOB_PATHSPECS",
    "GIT_ICASE_PATHSPECS",
    "GIT_NO_REPLACE_OBJECTS",
];

#[derive(Debug, Args)]
pub struct MergeCheckArgs {
    /// Task ID (bare or PRD-qualified) whose branch is probed against the integration base.
    pub task_id: String,

    /// Integration revision (defaults to the local project default, then origin/main or origin/master).
    /// Short names prefer local branches. Use refs/tags/<name> for a tag.
    #[arg(long)]
    pub base: Option<String>,

    /// Branch or commit to check. Short names prefer local branches. Use refs/tags/<name> for a tag.
    #[arg(long)]
    pub branch: Option<String>,
}

struct ResolvedBranchTarget {
    head_ref: String,
    branch_source: &'static str,
    probe_repo: GitRepo,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ConflictProbeResult {
    has_conflicts: Option<bool>,
    probe_label: String,
    conflict_files: Vec<String>,
    truncated: bool,
}

pub fn handle_merge_check(
    args: MergeCheckArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
) -> Result<(String, Value), CliError> {
    let store = Store::open(&ws.state_dir)?;
    let task_id = resolve_task_id(&store, &args.task_id, global.prd.as_deref())?;
    let task = store.get_task(&task_id)?;

    let current_repo = GitRepo::discover(&ws.checkout_root)?;
    // Ensure repository has at least one commit before inspecting branches.
    let current_head = current_repo.head_info()?;
    if current_head.is_unborn {
        return Err(CliError::Git(GitError::UnbornHead {
            repo_root: current_repo.worktree_root().to_path_buf(),
        }));
    }

    let target = resolve_branch_target(&current_repo, &store, &task, args.branch.as_deref())?;
    let base_ref = match args.base.as_deref() {
        Some(base) => base.to_owned(),
        None => merge_check_base(&target.probe_repo)?,
    };

    let mut report = merge_check(&target.probe_repo, &base_ref, Some(&target.head_ref))?;
    // Short names are for display only. A local branch can itself be named
    // "refs/heads/main", so shorten exactly once, after resolving both tips.
    for (provided, name) in [
        (&args.branch, &mut report.head_ref),
        (&args.base, &mut report.base_ref),
    ] {
        if provided.is_none()
            && let Some(short) = name.strip_prefix("refs/heads/")
        {
            *name = short.to_owned();
        }
    }
    let conflict = probe_merge_tree_conflicts(target.probe_repo.canonical_repo_root(), &report);

    let clean_to_merge = report.fresh && conflict.has_conflicts == Some(false);
    let human_text = format_human_summary(&task.task_id, &report, &conflict);

    let data = json!({
        "task_id": task.task_id,
        "prd_id": task.prd_id,
        "branch": report.head_ref,
        "branch_source": target.branch_source,
        "head_ref": report.head_ref,
        "head_sha": report.head_sha,
        "base_ref": report.base_ref,
        "base_sha": report.base_sha,
        "merge_base_sha": report.merge_base_sha,
        "ahead_commits": report.ahead_of_base,
        "behind_commits": report.behind_base,
        "ahead_of_base": report.ahead_of_base,
        "behind_base": report.behind_base,
        "base_is_ancestor_of_head": report.base_is_ancestor_of_head,
        "head_is_ancestor_of_base": report.head_is_ancestor_of_base,
        "status": report.status,
        "fresh": report.fresh,
        "has_conflicts": conflict.has_conflicts,
        "conflict_probe": conflict.probe_label,
        "conflict_files": conflict.conflict_files,
        "conflict_files_truncated": conflict.truncated,
        "worktree_is_dirty": report.worktree_is_dirty,
        "dirty_paths": report.dirty_paths,
        "worktree_root": target.probe_repo.worktree_root().display().to_string(),
        "worktree_kind": target.probe_repo.worktree_kind(),
        "remote_checked": false,
        "clean_to_merge": clean_to_merge,
    });

    Ok((human_text, data))
}

fn find_worktree_for_branch(
    repo: &GitRepo,
    matches: impl Fn(&str) -> bool,
) -> Result<Option<(String, GitRepo)>, CliError> {
    for linked in repo.list_linked_worktrees()? {
        if linked.exists_on_disk
            && let Ok(checkout) = GitRepo::discover(&linked.worktree_root)
            && checkout.git_common_dir() == repo.git_common_dir()
            && checkout.git_dir() == linked.git_dir
            && checkout.worktree_root() == linked.worktree_root
            && let Ok(head) = checkout.head_info()
            && let Some(branch) = head.branch
            && matches(&branch)
        {
            return Ok(Some((branch, checkout)));
        }
    }
    Ok(None)
}

fn resolve_branch_target(
    current_repo: &GitRepo,
    store: &Store,
    task: &TaskView,
    explicit_branch: Option<&str>,
) -> Result<ResolvedBranchTarget, CliError> {
    // 1. Explicit `--branch <ref>` always wins and fails closed if unresolvable.
    if let Some(raw_branch) = explicit_branch {
        let trimmed = raw_branch.trim();
        let short_branch = if trimmed.starts_with("refs/") {
            trimmed.strip_prefix("refs/heads/")
        } else {
            Some(trimmed)
        };
        let probe_repo =
            match find_worktree_for_branch(current_repo, |branch| Some(branch) == short_branch)? {
                Some((_, wt_repo)) => wt_repo,
                None => reopen_repo(current_repo)?,
            };
        return Ok(ResolvedBranchTarget {
            head_ref: trimmed.to_owned(),
            branch_source: "explicit",
            probe_repo,
        });
    }

    // 2. A recorded checkout takes precedence over every naming convention.
    // A tool can use any branch name, including one without an agent prefix.
    if let Some(claim) = store.latest_git_claim_for_task(&task.task_id)? {
        let record = super::tasks::checkout_record(&claim)?;
        let kind = claim.worktree_kind.ok_or_else(|| {
            CliError::InvalidInput(
                "Missing checkout kind. Specify the branch with --branch.".to_owned(),
            )
        })?;
        let probe_repo = verified_claim_checkout(current_repo, &record, &task.task_id, kind)
            .map_err(|error| CliError::InvalidInput(format!(
                "Cannot verify the recorded checkout for {}. Restore it or specify the branch with --branch. {error}",
                task.task_id
            )))?;
        return Ok(ResolvedBranchTarget {
            head_ref: format!("refs/heads/{}", record.branch),
            branch_source: "task_worktree",
            probe_repo,
        });
    }

    // 3. Without a record, check manual task branches in the current and linked checkouts.
    let current_head = current_repo.head_info()?;
    if let Some(ref cur_branch) = current_head.branch
        && matches_task_branch(&task.task_id, cur_branch)
    {
        return Ok(ResolvedBranchTarget {
            head_ref: format!("refs/heads/{cur_branch}"),
            branch_source: "current_task_branch",
            probe_repo: reopen_repo(current_repo)?,
        });
    }

    if let Some((head_ref, probe_repo)) = find_worktree_for_branch(current_repo, |branch| {
        matches_task_branch(&task.task_id, branch)
    })? {
        return Ok(ResolvedBranchTarget {
            head_ref: format!("refs/heads/{head_ref}"),
            branch_source: "task_worktree",
            probe_repo,
        });
    }

    // 4. If a local branch `refs/heads/agent/<task>-<slug>` exists without a checked-out worktree,
    //    probe it directly.
    let expected_branch = format_agent_branch_name(&task.task_id, &task.title);
    let full_expected_ref = format!("refs/heads/{expected_branch}");
    if current_repo.rev_parse_commit(&full_expected_ref).is_ok() {
        return Ok(ResolvedBranchTarget {
            head_ref: full_expected_ref,
            branch_source: "task_branch",
            probe_repo: reopen_repo(current_repo)?,
        });
    }

    if has_legacy_task_branch(current_repo, &task.task_id)? {
        return Err(CliError::InvalidInput(format!(
            "An earlier branch name for {} is ambiguous. Choose the task branch with --branch.",
            task.task_id
        )));
    }

    // 5. Fallback: probe the active checkout's current branch (or `HEAD` when detached).
    let fallback_ref = current_head.full_ref.unwrap_or_else(|| "HEAD".to_owned());
    Ok(ResolvedBranchTarget {
        head_ref: fallback_ref,
        branch_source: "current_head",
        probe_repo: reopen_repo(current_repo)?,
    })
}

fn reopen_repo(repo: &GitRepo) -> Result<GitRepo, CliError> {
    Ok(GitRepo::discover(repo.worktree_root())?)
}

fn probe_merge_tree_conflicts(repo_root: &Path, report: &MergeCheckReport) -> ConflictProbeResult {
    // Fast-forward / already-merged branches mathematically cannot have textual conflicts,
    // avoiding both subprocess latency and loose tree-object writes on clean branches.
    if report.base_is_ancestor_of_head || report.head_is_ancestor_of_base {
        return ConflictProbeResult {
            has_conflicts: Some(false),
            probe_label: "fast_forward".to_owned(),
            conflict_files: Vec::new(),
            truncated: false,
        };
    }

    if report.merge_base_sha.is_none() || report.status == MergeCheckStatus::NoCommonHistory {
        return ConflictProbeResult {
            has_conflicts: None,
            probe_label: "skipped: no common history".to_owned(),
            conflict_files: Vec::new(),
            truncated: false,
        };
    }

    if !is_hex_commit_sha(&report.base_sha) || !is_hex_commit_sha(&report.head_sha) {
        return ConflictProbeResult {
            has_conflicts: None,
            probe_label: "skipped: invalid commit SHA".to_owned(),
            conflict_files: Vec::new(),
            truncated: false,
        };
    }

    run_git_merge_tree_probe(repo_root, &report.base_sha, &report.head_sha)
}

fn is_hex_commit_sha(sha: &str) -> bool {
    (sha.len() == 40 || sha.len() == 64)
        && sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn run_git_merge_tree_probe(
    repo_root: &Path,
    base_sha: &str,
    head_sha: &str,
) -> ConflictProbeResult {
    let env_keys: Vec<OsString> = std::env::vars_os().map(|(k, _)| k).collect();
    let mut cmd = Command::new("git");
    cmd.arg("--no-optional-locks")
        .arg("-C")
        .arg(repo_root)
        .arg("merge-tree")
        .arg("--write-tree")
        .arg("--name-only")
        .arg("-z")
        .arg(base_sha)
        .arg(head_sha)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // Scrub ambient `GIT_*` redirect/config overrides BEFORE pinning safe non-interactive defaults.
    for var in GIT_SCRUBBED_ENV {
        cmd.env_remove(var);
    }
    for key in env_keys {
        if let Some(name) = key.to_str() {
            let upper = name.to_ascii_uppercase();
            if upper.starts_with("GIT_CONFIG_KEY_")
                || upper.starts_with("GIT_CONFIG_VALUE_")
                || GIT_SCRUBBED_ENV.iter().any(|scrub| upper == *scrub)
            {
                cmd.env_remove(&key);
            }
        }
    }
    cmd.env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1");
    #[cfg(unix)]
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null");
    #[cfg(windows)]
    cmd.env("GIT_CONFIG_GLOBAL", "NUL");

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) => {
            return ConflictProbeResult {
                has_conflicts: None,
                probe_label: format!(
                    "skipped: git unavailable ({})",
                    redact_text(&err.to_string())
                ),
                conflict_files: Vec::new(),
                truncated: false,
            };
        }
    };
    let pgid = child.id();

    let stdout_rx = spawn_bounded_reader(child.stdout.take(), MAX_GIT_OUTPUT_BYTES);
    let stderr_rx = spawn_bounded_reader(child.stderr.take(), MAX_GIT_OUTPUT_BYTES);

    let deadline = Instant::now() + Duration::from_secs(DEFAULT_GIT_TIMEOUT_SECS);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    terminate_process_tree(&mut child, pgid);
                    let _ = child.wait();
                    let _ = stdout_rx.recv_timeout(MERGE_TREE_PIPE_DRAIN_GRACE);
                    let _ = stderr_rx.recv_timeout(MERGE_TREE_PIPE_DRAIN_GRACE);
                    return ConflictProbeResult {
                        has_conflicts: None,
                        probe_label: format!(
                            "skipped: merge-tree timed out after {DEFAULT_GIT_TIMEOUT_SECS}s"
                        ),
                        conflict_files: Vec::new(),
                        truncated: false,
                    };
                }
                let remaining = deadline.saturating_duration_since(Instant::now());
                thread::sleep(remaining.min(MERGE_TREE_POLL_INTERVAL));
            }
            Err(err) => {
                terminate_process_tree(&mut child, pgid);
                let _ = child.wait();
                return ConflictProbeResult {
                    has_conflicts: None,
                    probe_label: format!(
                        "skipped: merge-tree wait failed ({})",
                        redact_text(&err.to_string())
                    ),
                    conflict_files: Vec::new(),
                    truncated: false,
                };
            }
        }
    };

    let stdout = stdout_rx
        .recv_timeout(MERGE_TREE_PIPE_DRAIN_GRACE)
        .unwrap_or_default();
    let stderr = stderr_rx
        .recv_timeout(MERGE_TREE_PIPE_DRAIN_GRACE)
        .unwrap_or_default();

    match status.code() {
        Some(0) => ConflictProbeResult {
            has_conflicts: Some(false),
            probe_label: "merge-tree".to_owned(),
            conflict_files: Vec::new(),
            truncated: false,
        },
        Some(1) => parse_merge_tree_conflict_stdout(&stdout, &stderr),
        code => {
            let stderr_text = redact_text(String::from_utf8_lossy(&stderr).trim());
            let detail = stderr_text
                .lines()
                .next()
                .filter(|l| !l.trim().is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| format!("exit {}", code.unwrap_or(-1)));
            ConflictProbeResult {
                has_conflicts: None,
                probe_label: format!("skipped: {detail}"),
                conflict_files: Vec::new(),
                truncated: false,
            }
        }
    }
}

fn parse_merge_tree_conflict_stdout(stdout: &[u8], stderr: &[u8]) -> ConflictProbeResult {
    // `git merge-tree --write-tree --name-only -z` format on exit 1:
    //   <tree-oid>\0<path1>\0<path2>\0\0<informational messages...>
    let header_end = stdout
        .windows(2)
        .position(|w| w == b"\0\0")
        .unwrap_or(stdout.len());
    let header = &stdout[..header_end];

    let mut fields = header.split(|&b| b == 0);
    let first_oid = fields
        .next()
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default();

    let mut set = BTreeSet::new();
    let mut truncated = false;
    for raw_path in fields {
        if raw_path.is_empty() {
            continue;
        }
        if set.len() >= MAX_CONFLICT_FILES {
            truncated = true;
            break;
        }
        let path_str = String::from_utf8_lossy(raw_path).into_owned();
        set.insert(path_str);
    }

    let valid_oid = is_hex_commit_sha(first_oid.trim());
    let has_conflict_marker = stdout.windows(8).any(|w| w == b"CONFLICT");

    if valid_oid && (!set.is_empty() || has_conflict_marker) {
        return ConflictProbeResult {
            has_conflicts: Some(true),
            probe_label: "merge-tree".to_owned(),
            conflict_files: set.into_iter().collect(),
            truncated,
        };
    }

    let stderr_text = redact_text(String::from_utf8_lossy(stderr).trim());
    let detail = stderr_text
        .lines()
        .next()
        .filter(|l| !l.trim().is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| "merge-tree exited 1 without reporting a conflicted tree".to_owned());
    ConflictProbeResult {
        has_conflicts: None,
        probe_label: format!("skipped: {detail}"),
        conflict_files: Vec::new(),
        truncated: false,
    }
}

fn spawn_bounded_reader<R: Read + Send + 'static>(
    pipe: Option<R>,
    max_bytes: usize,
) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut out = Vec::new();
        if let Some(mut reader) = pipe {
            let mut buf = [0u8; 4096];
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if out.len() < max_bytes {
                            let take = n.min(max_bytes - out.len());
                            out.extend_from_slice(&buf[..take]);
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        let _ = tx.send(out);
    });
    rx
}

fn terminate_process_tree(child: &mut Child, pgid: u32) {
    #[cfg(unix)]
    if pgid > 1 {
        let _ = Command::new("/bin/kill")
            .args(["-s", "KILL", "--", &format!("-{pgid}")])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(windows)]
    if pgid > 0 {
        let _ = Command::new("taskkill")
            .args(["/PID", &pgid.to_string(), "/T", "/F"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
}

fn sanitize_terminal_text(raw: &str) -> String {
    let redacted = redact_text(raw);
    redacted
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn format_human_summary(
    task_id: &TaskId,
    report: &MergeCheckReport,
    conflict: &ConflictProbeResult,
) -> String {
    let branch_disp = sanitize_terminal_text(&report.head_ref);
    let base_disp = sanitize_terminal_text(&report.base_ref);
    let status_disp = match report.status {
        MergeCheckStatus::UpToDate => "up_to_date",
        MergeCheckStatus::AlreadyMerged => "already_merged",
        MergeCheckStatus::BehindBase => "behind_base",
        MergeCheckStatus::NoCommonHistory => "no_common_history",
    };
    let conflict_disp = match conflict.has_conflicts {
        Some(false) => "none".to_owned(),
        Some(true) => {
            let shown: Vec<String> = conflict
                .conflict_files
                .iter()
                .take(MAX_HUMAN_CONFLICT_FILES)
                .map(|p| sanitize_terminal_text(p))
                .collect();
            let extra = conflict
                .conflict_files
                .len()
                .saturating_sub(MAX_HUMAN_CONFLICT_FILES);
            if shown.is_empty() {
                "yes".to_owned()
            } else if extra > 0 {
                format!("yes ({}, +{extra} more)", shown.join(", "))
            } else {
                format!("yes ({})", shown.join(", "))
            }
        }
        None => format!(
            "unknown ({})",
            sanitize_terminal_text(&conflict.probe_label)
        ),
    };
    format!(
        "merge-check {task_id} (branch={branch_disp}, base={base_disp}): status={status_disp} ahead={} behind={} conflicts={conflict_disp} dirty={}",
        report.ahead_of_base, report.behind_base, report.worktree_is_dirty
    )
}
