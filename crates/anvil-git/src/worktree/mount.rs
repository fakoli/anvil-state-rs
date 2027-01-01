use super::*;
choices! {
    #[derive(Hash)] enum GitMountDiagnosticKind{OwnershipMismatch,UnreachableHostWorktreePointer,InvalidGitPointer}
}
records! {struct GitMountDiagnostic{kind:GitMountDiagnosticKind,code:String,summary:String,guidance:String}}
impl GitMountDiagnosticKind {
    #[must_use]
    pub const fn code(self) -> &'static str {
        use GitMountDiagnosticKind::*;
        match self {
            OwnershipMismatch => "git_ownership_error",
            InvalidGitPointer => "git_pointer_invalid",
            UnreachableHostWorktreePointer => "git_worktree_pointer_unreachable",
        }
    }
    fn describe(self, summary: impl Into<String>, guidance: &str) -> GitMountDiagnostic {
        GitMountDiagnostic {
            kind: self,
            summary: summary.into(),
            guidance: guidance.into(),
            code: self.code().into(),
        }
    }
}
impl GitMountDiagnostic {
    #[must_use]
    pub fn ownership_mismatch() -> Self {
        GitMountDiagnosticKind::OwnershipMismatch.describe(
            "Git refused repository access due to a directory ownership mismatch (dubious ownership).",
            "Run the container with a UID/GID matching the mounted repository owner or configure an explicit scoped safe.directory entry inside container runtime config; do not alter host Git trust globally.")
    }
    #[must_use]
    pub fn unreachable_host_worktree_pointer() -> Self {
        GitMountDiagnosticKind::UnreachableHostWorktreePointer.describe(
            "Linked Git worktree pointer references an unreachable host-absolute path.",
            "Mount the primary repository (including its `.git` directory) at a matching path or mount a primary checkout / relative worktree path; do not rewrite host `.git` pointers blindly.")
    }
    #[must_use]
    pub fn invalid_git_pointer(detail: &str) -> Self {
        GitMountDiagnosticKind::InvalidGitPointer.describe(redact_git_diagnostic_text(detail,&[]),
            "Ensure the mounted repository has a valid non-symlink `.git` directory or readable `gitdir:` file.")
    }
    #[must_use]
    pub fn format_reason(&self) -> String {
        format!("[{}] {} {}", self.code, self.summary, self.guidance)
    }
}

pub(super) fn read_pointer(path: &Path, limit: usize) -> Result<String, String> {
    let diagnostic = |step: &str, error: std::io::Error| {
        format!("Git metadata pointer {step} ({}).", error.kind())
    };
    let before = path
        .symlink_metadata()
        .map_err(|e| diagnostic("is unreadable", e))?;
    if !before.is_file() {
        return Err("Git metadata pointer is a symlink or non-regular file.".into());
    }
    let file = fs::File::open(path).map_err(|e| diagnostic("could not be opened safely", e))?;
    let after = file
        .metadata()
        .map_err(|e| diagnostic("metadata could not be read", e))?;
    if !after.is_file() {
        return Err("Git metadata pointer is not a regular file.".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if before.ino() != after.ino() || before.dev() != after.dev() {
            return Err("Git metadata pointer changed while opening.".into());
        }
    }
    let mut buffer = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut buffer)
        .map_err(|e| diagnostic("could not be read", e))?;
    if buffer.len() > limit {
        return Err("Git metadata pointer exceeds safe size limit.".into());
    }
    String::from_utf8(buffer).map_err(|e| {
        format!(
            "Git metadata pointer is not valid UTF-8 ({}).",
            e.utf8_error()
        )
    })
}
pub(super) fn absolute(text: &str) -> bool {
    text.starts_with('/') || drive(text) || text.starts_with("\\\\")
}
fn foreign(text: &str) -> bool {
    #[cfg(windows)]
    {
        text.starts_with('/') && !text.starts_with("//")
    }
    #[cfg(unix)]
    {
        drive(text) || text.starts_with("\\\\")
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = text;
        false
    }
}
fn examine(root: &Path) -> Result<(), GitMountDiagnostic> {
    let broken = GitMountDiagnostic::invalid_git_pointer;
    let unreachable = GitMountDiagnostic::unreachable_host_worktree_pointer;
    let pointer = root.join(".git");
    match pointer.symlink_metadata() {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(broken("Repository `.git` entry could not be inspected.")),
        Ok(meta) if meta.is_dir() => return Ok(()),
        Ok(meta) if meta.is_symlink() => {
            return Err(broken(
                "Repository `.git` entry is a symlink rather than a directory or regular pointer file.",
            ));
        }
        Ok(meta) if !meta.is_file() => {
            return Err(broken(
                "Repository `.git` entry is neither a directory nor a regular pointer file.",
            ));
        }
        _ => (),
    }
    let content = read_pointer(&pointer, 4096).map_err(|message| broken(&message))?;
    let header = content
        .lines()
        .next()
        .ok_or_else(|| broken("Repository `.git` pointer file is empty."))?;
    let raw = header
        .trim()
        .strip_prefix("gitdir:")
        .ok_or_else(|| {
            broken("Repository `.git` pointer file is missing a valid `gitdir:` header.")
        })?
        .trim();
    if raw.is_empty() || raw.chars().any(char::is_control) {
        return Err(broken(
            "Repository `.git` pointer file contains an empty or invalid `gitdir:` target.",
        ));
    }
    if foreign(raw) {
        return Err(unreachable());
    }
    let target = if absolute(raw) {
        PathBuf::from(raw)
    } else {
        root.join(raw)
    };
    match target.symlink_metadata() {
        Err(_) if absolute(raw) => return Err(unreachable()),
        Err(_) => {
            return Err(broken(
                "Repository `.git` relative `gitdir:` target does not exist.",
            ));
        }
        Ok(meta) if !meta.is_dir() => {
            return Err(broken(
                "Repository `.git` `gitdir:` target is a symlink or not a directory.",
            ));
        }
        _ => (),
    }
    if let Ok(data) = read_pointer(&target.join("commondir"), 4096)
        && let Some(common) = data.lines().next().map(str::trim)
        && (foreign(common)
            || absolute(common) && !fs::symlink_metadata(common).is_ok_and(|m| m.is_dir()))
    {
        return Err(unreachable());
    }
    Ok(())
}
#[must_use]
pub fn inspect_git_mount_health(repo_root: &Path) -> Option<GitMountDiagnostic> {
    examine(repo_root).err()
}
#[must_use]
pub fn classify_git_stderr_diagnostic(stderr: &str) -> Option<GitMountDiagnostic> {
    let message = stderr.to_ascii_lowercase();
    let has = |part: &str| message.contains(part);
    if has("dubious ownership") || has("owned by") && has("safe.directory") {
        Some(GitMountDiagnostic::ownership_mismatch())
    } else if has("not a git repository:")
        && [".git/worktrees/", ".git\\worktrees\\", "gitdir:"]
            .into_iter()
            .any(has)
    {
        Some(GitMountDiagnostic::unreachable_host_worktree_pointer())
    } else {
        None
    }
}
pub fn try_diagnose_git_mount(
    repo_root: &Path,
    git_config: &GitCommandConfig,
) -> Checked<Option<GitMountDiagnostic>> {
    let hint = inspect_git_mount_health(repo_root);
    if hint.is_some() || repo_root.join(".git").symlink_metadata().is_err() {
        return Ok(hint);
    }
    match git_config.run(repo_root, &["rev-parse", "--git-dir"]) {
        Err(GitError::MountDiagnostic(hint)) => Ok(Some(*hint)),
        Ok(_) | Err(GitError::GitCommandFailed { exit_code: 0.., .. }) => Ok(None),
        Err(e) => Err(e),
    }
}
#[must_use]
pub fn diagnose_git_mount(
    repo_root: &Path,
    git_config: &GitCommandConfig,
) -> Option<GitMountDiagnostic> {
    try_diagnose_git_mount(repo_root, git_config).unwrap_or_default()
}
#[must_use]
pub fn redact_git_diagnostic_text(raw: &str, forbidden_paths: &[&Path]) -> String {
    const MASK: &str = "[REDACTED_PATH]";
    let mut paths = vec![];
    for path in forbidden_paths {
        paths.push(path.to_string_lossy().into_owned());
        if let Ok(full) = path.canonicalize() {
            paths.push(full.to_string_lossy().into_owned());
            paths.push(
                strip_windows_verbatim_drive_prefix(&full)
                    .to_string_lossy()
                    .into_owned(),
            );
        }
    }
    paths.sort_by_key(|s| std::cmp::Reverse(s.len()));
    paths.dedup();
    let cleaned = paths
        .into_iter()
        .filter(|s| !s.is_empty())
        .fold(redact_text(raw), |s, path| s.replace(&path, MASK));
    let boundary = |c: char| c.is_ascii_whitespace() || "'\"`)]>,;".contains(c);
    let mut result = String::with_capacity(cleaned.len());
    let mut rest = cleaned.as_str();
    while let Some(ch) = rest.chars().next() {
        let unc = rest
            .strip_prefix("\\\\")
            .and_then(|s| s.chars().next())
            .is_some_and(|c| !boundary(c));
        let local = rest
            .strip_prefix('/')
            .and_then(|s| s.split_once('/'))
            .is_some_and(|(part, _)| {
                matches!(
                    part,
                    "home"
                        | "Users"
                        | "private"
                        | "var"
                        | "tmp"
                        | "mnt"
                        | "Volumes"
                        | "workspaces"
                        | "data"
                        | "opt"
                        | "srv"
                        | "root"
                )
            });
        if unc || local || drive(rest) {
            result.push_str(MASK);
            rest = rest.trim_start_matches(|c| !boundary(c));
        } else {
            result.push(ch);
            rest = &rest[ch.len_utf8()..]
        }
        if result.len() > 512 {
            result.truncate(result.floor_char_boundary(512));
            result.push_str("...");
            break;
        }
    }
    result
}
