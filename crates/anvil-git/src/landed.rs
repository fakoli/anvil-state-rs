use super::*;
use crate::command::{checked_stdout, clear_repository_overrides, failure, success};
use std::{
    collections::BTreeMap,
    io::{self, Read},
    process::{Command, Stdio},
    thread,
};

pub const MERGED_WITH_UNCHECKED_COMMITS_LABEL: &str = "merged with unchecked commits";
pub const DEFAULT_MAX_LANDING_SCAN_COMMITS: usize = 500;
#[derive(Clone, Eq, PartialEq, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case", tag = "status")]
pub enum LandingStatus {
    Landed {
        matched_main_commit: String,
    },
    LandedWithUncheckedCommits {
        matched_main_commit: String,
        label: String,
    },
    NotLanded,
}
impl LandingStatus {
    #[must_use]
    pub const fn is_landed(&self) -> bool {
        !matches!(self, Self::NotLanded)
    }
    #[must_use]
    pub fn label(&self) -> Option<&str> {
        if let Self::LandedWithUncheckedCommits { label, .. } = self {
            Some(label)
        } else {
            None
        }
    }
    fn matched(matched_main_commit: String, unchecked: bool) -> Self {
        if unchecked {
            Self::LandedWithUncheckedCommits {
                matched_main_commit,
                label: MERGED_WITH_UNCHECKED_COMMITS_LABEL.into(),
            }
        } else {
            Self::Landed {
                matched_main_commit,
            }
        }
    }
}
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct LandingCheckRequest<'a> {
    pub main_ref: &'a str,
    pub checked_commit: &'a str,
    pub claim_start_commit: Option<&'a str>,
    pub branch_head_commit: Option<&'a str>,
    pub max_main_commits: usize,
}

fn valid(text: &str) -> bool {
    hex_id(text) && !text.trim_matches('0').is_empty()
}
fn oid<'a>(text: &'a str, name: &str) -> Checked<&'a str> {
    let id = text.trim();
    if valid(id) {
        Ok(id)
    } else {
        Err(GitError::InvalidRevision {
            spec: name.into(),
            reason: format!("{name} must be a valid 40- or 64-hex Git OID"),
        })
    }
}
fn optional<'a>(text: Option<&'a str>, name: &str) -> Checked<Option<&'a str>> {
    text.filter(|s| !s.trim().is_empty())
        .map(|s| oid(s, name))
        .transpose()
}
fn git(root: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new("git");
    clear_repository_overrides(&mut cmd);
    cmd.current_dir(root).args(args).stdin(Stdio::null());
    cmd.envs([
        ("GIT_CONFIG_GLOBAL", "/dev/null"),
        ("GIT_CONFIG_NOSYSTEM", "1"),
    ]);
    cmd
}
fn revision(root: &Path, args: &[&str]) -> Checked<Option<String>> {
    let bytes = checked_stdout(args, git(root, args).output())?;
    let text = String::from_utf8_lossy(&bytes);
    Ok(valid(text.trim()).then(|| text.trim().into()))
}
fn ancestor(root: &Path, from: &str, to: &str) -> Checked<bool> {
    let args = ["merge-base", "--is-ancestor"];
    let result = git(root, &args).args([from, to]).output();
    match checked_stdout(&args, result) {
        Ok(_) => Ok(true),
        Err(GitError::GitCommandFailed { exit_code: 1, .. }) => Ok(false),
        Err(e) => Err(e),
    }
}

fn drain(pipe: Option<impl Read>, cap: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    if let Some(mut stream) = pipe {
        drop(stream.by_ref().take(cap).read_to_end(&mut bytes));
        drop(io::copy(&mut stream, &mut io::sink()));
    }
    bytes
}
fn patch_ids(root: &Path, args: &[&str]) -> Checked<String> {
    let start = |args: &[&str], source: Stdio| {
        git(root, args)
            .stdin(source)
            .stderr(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| failure(args, -1, e))
    };
    let filter = ["patch-id", "--stable"];
    let mut diff = start(args, Stdio::null())?;
    let reader = diff
        .stdout
        .take()
        .ok_or_else(|| failure(args, -1, "failed to capture git producer stdout pipe"));
    let mut patch = match reader.and_then(|pipe| start(&filter, pipe.into())) {
        Ok(child) => child,
        Err(e) => {
            drop(diff.kill());
            drop(diff.wait());
            return Err(e);
        }
    };
    let (data, first, second) = thread::scope(|scope| {
        let left = scope.spawn(|| drain(diff.stderr.take(), 65536));
        let right = scope.spawn(|| drain(patch.stderr.take(), 65536));
        let text = drain(patch.stdout.take(), 4 << 20);
        (
            text,
            left.join().unwrap_or_default(),
            right.join().unwrap_or_default(),
        )
    });
    let right = patch.wait().map_err(|e| failure(&filter, -1, e));
    let left = diff.wait().map_err(|e| failure(args, -1, e));
    let right = right?;
    success(args, left?, &first)?;
    success(&filter, right, &second)?;
    Ok(String::from_utf8_lossy(&data).into_owned())
}
fn changesets(
    root: &Path,
    main: &str,
    start: Option<&str>,
    target: &str,
) -> Checked<BTreeSet<String>> {
    let common = revision(root, &["merge-base", main, target]).ok().flatten();
    let bases: BTreeSet<_> = start.into_iter().chain(common.as_deref()).collect();
    let mut changes = BTreeSet::new();
    for base in bases {
        if base == target {
            continue;
        }
        let data = patch_ids(root, &["diff", "--no-ext-diff", "--binary", base, target])?;
        if let Some(hash) = data
            .lines()
            .filter_map(|line| line.split_whitespace().next())
            .find(|s| valid(s))
        {
            changes.insert(hash.to_owned());
        }
    }
    Ok(changes)
}
pub fn detect_task_landing(
    repo_dir: &Path,
    req: &LandingCheckRequest<'_>,
) -> Checked<LandingStatus> {
    let repo = GitRepo::discover(repo_dir)?;
    let root = repo.worktree_root();
    let checked = oid(req.checked_commit, "checked_commit")?;
    let name = req.main_ref.trim();
    let bad = |reason: &str| GitError::InvalidRevision {
        reason: reason.into(),
        spec: name.into(),
    };
    if name.is_empty() || name.starts_with('-') || name.contains('\0') {
        return Err(bad("main_ref must be a non-empty safe git reference"));
    }
    let main = revision(root, &["rev-parse", "--verify", "--end-of-options", name])?
        .ok_or_else(|| bad("could not resolve main_ref commit OID"))?;
    let extra = optional(req.branch_head_commit, "branch_head_commit")?.filter(|s| *s != checked);
    let start = optional(req.claim_start_commit, "claim_start_commit")?;
    if ancestor(root, checked, &main)? {
        if let Some(head) = extra
            && ancestor(root, checked, head)?
            && ancestor(root, head, &main)?
        {
            return Ok(LandingStatus::matched(head.into(), true));
        }
        return Ok(LandingStatus::matched(checked.into(), false));
    }
    let verified = changesets(root, &main, start, checked)?;
    let later = extra
        .map(|tip| changesets(root, &main, start, tip))
        .transpose()?
        .unwrap_or_default();
    if verified.is_empty() && later.is_empty() {
        return Ok(LandingStatus::NotLanded);
    }
    let count = format!("-n{}", req.max_main_commits.max(1));
    let output = patch_ids(
        root,
        &[
            "log",
            "--first-parent",
            "--no-ext-diff",
            "--binary",
            "-p",
            "--format=commit %H",
            &count,
            &main,
        ],
    )?;
    let mut history = BTreeMap::new();
    for row in output.lines() {
        let mut columns = row.split_whitespace();
        if let (Some(hash), Some(id)) = (columns.next(), columns.next())
            && valid(hash)
            && valid(id)
        {
            history.entry(hash).or_insert(id);
        }
    }
    for (unchecked, set) in [(false, verified), (true, later)] {
        if let Some(id) = set.iter().find_map(|hash| history.get(hash.as_str())) {
            return Ok(LandingStatus::matched((*id).into(), unchecked));
        }
    }
    Ok(LandingStatus::NotLanded)
}
