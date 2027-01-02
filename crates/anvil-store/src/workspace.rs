use crate::{
    StorageResult as Result, invalid_input,
    schema::SCHEMA_VERSION,
    store::{EVENTS_LOG_FILENAME, STATE_DB_FILENAME, STATE_LOCK_FILENAME},
};
use anvil_core::{Event, PrdId, StateLayout, canonicalize_local_path as canonical, sha256_hex};
use rusqlite::{Connection, OpenFlags};
use std::{
    fs::{self, File},
    io::{self, ErrorKind, Read},
    path::{Component, Path, PathBuf},
};

pub const MANAGED_PRDS_DIRNAME: &str = "prds";
pub const VERIFIED_PRD_SOURCES_DIRNAME: &str = "prd-sources";
pub const ANVIL_STATE_DIRNAME: &str = ".anvil-rs";
pub const LEGACY_ANVIL_STATE_DIRNAME: &str = ".anvil";
pub const ANVIL_RS_HOME_ENV: &str = "ANVIL_RS_HOME";
pub const MAX_WORKSPACE_SLUG_BYTES: usize = 48;
const HINT: &str =
    "To start fresh, choose a separate empty `.anvil-rs` directory outside `.anvil`.";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkspacePaths {
    pub canonical_repo_root: PathBuf,
    pub workspace_key: String,
    pub workspace_dir: PathBuf,
    pub state_dir: PathBuf,
    pub managed_prds_dir: PathBuf,
}
impl WorkspacePaths {
    #[must_use]
    pub fn managed_prd_path(&self, id: &PrdId) -> PathBuf {
        self.managed_prds_dir.join(format!("{id}.md"))
    }
}

#[must_use]
pub fn path_has_legacy_dot_anvil_component(path: &Path) -> bool {
    path.components().any(|part|matches!(part,Component::Normal(name) if name.eq_ignore_ascii_case(std::ffi::OsStr::new(LEGACY_ANVIL_STATE_DIRNAME))))
}
fn git_component(path: &Path) -> bool {
    path.components().any(|c| c.as_os_str() == ".git")
}
fn native(path: &Path) -> Result<()> {
    if path_has_legacy_dot_anvil_component(path) {
        return Err(invalid_input(format!(
            "refusing legacy `.anvil` path. {HINT}"
        )));
    }
    Ok(())
}
#[must_use]
pub fn is_system_directory_alias(path: &Path) -> bool {
    if !cfg!(target_os = "macos")
        || !matches!(path.to_str(), Some("/tmp" | "/var" | "/etc"))
        || !path.is_dir()
    {
        return false;
    }
    fs::canonicalize(path).is_ok_and(|dest| {
        path.file_name()
            .is_some_and(|name| Path::new("/private").join(name) == dest)
    })
}
#[must_use]
pub fn is_directory_ancestor(path: &Path, meta: &fs::Metadata) -> bool {
    meta.is_dir() || meta.is_symlink() && is_system_directory_alias(path)
}
#[must_use]
pub fn is_initialized_state_dir(dir: &Path) -> bool {
    !path_has_legacy_dot_anvil_component(dir)
        && dir.symlink_metadata().is_ok_and(|m| m.is_dir())
        && [EVENTS_LOG_FILENAME, STATE_DB_FILENAME]
            .iter()
            .any(|name| dir.join(name).symlink_metadata().is_ok_and(|m| m.is_file()))
}
fn syntax(path: &Path, label: &str) -> Result<()> {
    let text = path.to_string_lossy();
    if text.trim().is_empty() {
        return Err(invalid_input(format!("{label} cannot be empty")));
    }
    if text.contains(char::is_control) {
        return Err(invalid_input(format!(
            "{label} cannot contain control characters"
        )));
    }
    if path.components().any(|part| part == Component::ParentDir) {
        return Err(invalid_input(format!(
            "{label} cannot contain '..' traversal segments: {text}"
        )));
    }
    Ok(())
}
fn directory(path: &Path, label: &str) -> Result<()> {
    let mut closest = None;
    for ancestor in path.ancestors() {
        if closest.is_some() && ancestor.parent().is_none() {
            continue;
        }
        let meta = match ancestor.symlink_metadata() {
            Err(e) if closest.is_none() && e.kind() == ErrorKind::NotFound => continue,
            other => other?,
        };
        if path == ancestor && !meta.is_dir() {
            return Err(invalid_input(format!(
                "refusing symlink or non-directory {label}: {}",
                path.display()
            )));
        }
        if !is_directory_ancestor(ancestor, &meta) {
            return Err(invalid_input(format!(
                "refusing symlink or non-directory ancestor for {label}: {}",
                ancestor.display()
            )));
        }
        closest.get_or_insert(ancestor);
    }
    let Some(existing) = closest else {
        return Ok(());
    };
    let resolved = canonical(existing)?;
    let dest = path.display();
    if path_has_legacy_dot_anvil_component(&resolved) {
        return Err(invalid_input(format!(
            "refusing canonical legacy `.anvil` destination as {label}: {dest}. {HINT}"
        )));
    }
    if git_component(&resolved) {
        return Err(invalid_input(format!(
            "refusing `.git` directory destination as {label}: {dest}"
        )));
    }
    if existing == path && resolved.parent().is_none() {
        return Err(invalid_input(format!(
            "refusing filesystem root as {label}: {dest}"
        )));
    }
    Ok(())
}
pub(crate) fn validate_native_state_path(path: &Path) -> Result<()> {
    let label = "state directory";
    syntax(path, label)?;
    native(path)?;
    let absolute = std::path::absolute(path)?;
    native(&absolute)?;
    directory(&absolute, label)
}
pub fn local_rust_state_dir(root: &Path) -> Result<PathBuf> {
    native(root)?;
    let path = root.join(ANVIL_STATE_DIRNAME);
    directory(&path, "local state directory")?;
    Ok(path)
}
fn probe(path: &Path, label: &str, count: u64) -> Result<Vec<u8>> {
    let mut options = File::options();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    }
    let input = options.read(true).open(path)?;
    if !input.metadata()?.is_file() {
        return Err(invalid_input(format!(
            "refusing non-regular {label} file: {}",
            path.display()
        )));
    }
    let mut data = Vec::new();
    input.take(count).read_to_end(&mut data)?;
    Ok(data)
}
fn pointer(path: &Path) -> Option<String> {
    let data = probe(path, "git", 4097).ok()?;
    if data.len() > 4096 {
        return None;
    }
    String::from_utf8(data).ok()
}
fn linked_root(checkout: &Path) -> Option<PathBuf> {
    let pointer_file = checkout.join(".git");
    if !pointer_file.symlink_metadata().ok()?.is_file() {
        return None;
    }
    let text = pointer(&pointer_file)?;
    let target = text.lines().next()?.trim().strip_prefix("gitdir:")?.trim();
    if target.is_empty() {
        return None;
    }
    let resolve = |path: PathBuf| {
        native(&path).ok()?;
        canonical(&path).ok()
    };
    let git = resolve(checkout.join(target))?;
    native(&git).ok()?;
    if !git.is_dir() {
        return None;
    }
    let common = match pointer(&git.join("commondir")) {
        Some(name) if !name.trim().is_empty() => resolve(git.join(name.trim()))?,
        _ => {
            let worktrees = git.parent()?;
            if worktrees.file_name()? != "worktrees" {
                return None;
            }
            worktrees.parent()?.into()
        }
    };
    if common.file_name()? != ".git" {
        return None;
    }
    let main = canonical(common.parent()?).ok()?;
    main.is_dir().then_some(main)
}
pub fn canonicalize_repo_root(input: impl AsRef<Path>) -> Result<PathBuf> {
    let path = input.as_ref();
    if path.as_os_str().is_empty() {
        return Err(invalid_input("repository path cannot be empty"));
    }
    native(path)?;
    let root = canonical(path)?;
    native(&root)?;
    if !root.is_dir() {
        return Err(invalid_input(format!(
            "repository path is not a directory: {}",
            path.display()
        )));
    }
    let main = linked_root(&root).unwrap_or(root);
    native(&main)?;
    Ok(main)
}
#[must_use]
pub fn workspace_key_for_root(root: &Path) -> String {
    let name = root.file_name().unwrap_or_default().to_string_lossy();
    let mut slug = name
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .filter(|piece| !piece.is_empty())
        .collect::<Vec<_>>()
        .join("-")
        .to_ascii_lowercase();
    slug.truncate(MAX_WORKSPACE_SLUG_BYTES);
    let label = if slug.is_empty() {
        "workspace"
    } else {
        slug.trim_end_matches('-')
    };
    let digest = sha256_hex(root.to_string_lossy().replace('\\', "/").as_bytes());
    format!("{label}-{:.8}", digest)
}

fn state_db_version(dir: &Path) -> Result<u32> {
    // SQLite must own the descriptor so closing it cannot drop another
    // connection's POSIX locks. A live WAL may contain a newer user_version.
    let db = canonical(dir)?.join(STATE_DB_FILENAME);
    if crate::store::sqlite_sidecar_path(&db, "-wal").try_exists()? {
        return crate::schema::inspect_readonly_schema_version(&db);
    }

    // Without a WAL, immutable mode prevents SQLite creating sidecars when
    // inspecting a closed database, including an incompatible legacy one.
    let mut uri = String::from("file:");
    for &byte in db.as_os_str().as_encoded_bytes() {
        if byte.is_ascii() && !matches!(byte, b'%' | b'?' | b'#') {
            uri.push(char::from(byte));
        } else {
            uri.push_str(&format!("%{byte:02X}"));
        }
    }
    uri.push_str("?immutable=1");
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_URI
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let reader = Connection::open_with_flags(uri, flags)?;
    Ok(reader.query_row("PRAGMA user_version", [], |r| r.get(0))?)
}

fn check_entries(dir: &Path) -> Result<()> {
    if !dir.exists() {
        return Ok(());
    }
    let location = dir.display();
    if dir.join(".git").symlink_metadata().is_ok() {
        return Err(invalid_input(format!(
            "refusing direct state directory that contains a .git repository: {location}"
        )));
    }
    for (name, folder) in [
        (EVENTS_LOG_FILENAME, None),
        (STATE_DB_FILENAME, None),
        (STATE_LOCK_FILENAME, None),
        ("config.yaml", None),
        (MANAGED_PRDS_DIRNAME, Some("managed prds")),
        (VERIFIED_PRD_SOURCES_DIRNAME, Some("verified prd-sources")),
    ] {
        let entry = dir.join(name);
        let info = match entry.symlink_metadata() {
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            other => other?,
        };
        let reason = match folder {
            Some(tag) if !info.is_dir() => format!("non-directory {tag} path"),
            None if !info.is_file() => "non-regular state entry".into(),
            _ => continue,
        };
        return Err(invalid_input(format!(
            "refusing symlink or {reason}: {}",
            entry.display()
        )));
    }
    let db = dir.join(STATE_DB_FILENAME);
    let log = dir.join(EVENTS_LOG_FILENAME);
    let has_events = log.symlink_metadata().is_ok();
    if crate::store::inspect_sqlite_files(&db)? {
        let version = state_db_version(dir)?;
        // Store::open verifies the full log under its lock before replacing
        // an older Rust projection. A database alone is not recoverable.
        let recoverable = has_events && (1..SCHEMA_VERSION).contains(&version);
        if version != SCHEMA_VERSION && !recoverable {
            return Err(invalid_input(format!(
                "refusing legacy or incompatible state database at {location} (SQLite user_version={version}, expected Rust v{SCHEMA_VERSION}). {HINT}"
            )));
        }
    }
    for old in ["anvil.db", "tasks.db"] {
        if dir.join(old).symlink_metadata().is_ok() {
            return Err(invalid_input(format!(
                "refusing legacy database ({old}) in direct state directory {location}. {HINT}"
            )));
        }
    }
    if !has_events {
        return Ok(());
    }
    let bytes = probe(&log, "event log", 65537)?;
    let name = log.display();
    if bytes.len() > 65536 && !bytes.contains(&b'\n') {
        return Err(invalid_input(format!(
            "refusing oversized first line in event log at {name}. {HINT}"
        )));
    }
    let first = bytes
        .split(|b| *b == b'\n')
        .find_map(|line| {
            let content = |byte: &u8| !b" \t\r".contains(byte);
            let start = line.iter().position(content)?;
            Some(&line[start..=line.iter().rposition(content)?])
        })
        .ok_or_else(|| invalid_input(format!("refusing empty event log at {name}")))?;
    let line = std::str::from_utf8(first)
        .map_err(|e| invalid_input(format!("refusing non-UTF-8 event log at {name} ({e})")))?;
    if serde_json::from_str::<Event>(line).is_err() {
        return Err(invalid_input(format!(
            "refusing legacy or invalid Rust event log at {name}. {HINT}"
        )));
    }
    Ok(())
}
pub fn validate_direct_rust_state_dir(input: impl AsRef<Path>) -> Result<PathBuf> {
    let path = input.as_ref();
    syntax(path, "state_dir")?;
    let absolute = std::path::absolute(path)?;
    let name = path.display();
    if absolute.parent().is_none() {
        return Err(invalid_input(format!(
            "refusing filesystem root as state_dir: {name}"
        )));
    }
    if path_has_legacy_dot_anvil_component(&absolute) {
        return Err(invalid_input(format!(
            "refusing legacy `.anvil` destination as direct Rust state_dir: {name}. {HINT}"
        )));
    }
    if git_component(&absolute) {
        return Err(invalid_input(format!(
            "refusing `.git` destination as direct Rust state_dir: {name}"
        )));
    }
    directory(&absolute, "state_dir")?;
    check_entries(&absolute)?;
    Ok(path.into())
}
pub fn resolve_rust_home_dir(explicit: Option<&Path>, user: Option<&Path>) -> Result<PathBuf> {
    let label = if explicit.is_some() {
        ANVIL_RS_HOME_ENV
    } else {
        "HOME"
    };
    let path = explicit
        .or_else(|| user.filter(|p| !p.as_os_str().is_empty()))
        .ok_or_else(|| {
            io::Error::new(
                ErrorKind::NotFound,
                "HOME / USERPROFILE environment variable is not set",
            )
        })?;
    syntax(path, label)?;
    let name = path.display();
    if !path.is_absolute() {
        return Err(invalid_input(format!(
            "{label} must be an absolute directory path: {name}"
        )));
    }
    if explicit.is_some() && path.parent().is_none() {
        return Err(invalid_input(format!(
            "{label} cannot be the filesystem root: {name}"
        )));
    }
    if path_has_legacy_dot_anvil_component(path) {
        let hint = if explicit.is_some() {
            "; use `~/.anvil-rs` or a dedicated Rust home directory"
        } else {
            ""
        };
        return Err(invalid_input(format!(
            "refusing legacy `.anvil` path as {label}: {name}{hint}"
        )));
    }
    if explicit.is_none() {
        let default = path.join(ANVIL_STATE_DIRNAME);
        directory(&default, "Rust home directory")?;
        return Ok(default);
    }
    if git_component(path) {
        return Err(invalid_input(format!(
            "refusing `.git` path as {label}: {name}"
        )));
    }
    directory(path, label)?;
    check_entries(path)?;
    Ok(path.into())
}
pub fn resolve_rust_home_dir_from_env() -> Result<PathBuf> {
    let env_path = |key: &str| {
        std::env::var_os(key)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    let home = env_path("HOME").or_else(|| env_path("USERPROFILE"));
    resolve_rust_home_dir(env_path(ANVIL_RS_HOME_ENV).as_deref(), home.as_deref())
}
pub fn resolve_workspace_paths_in_rust_home(
    repo: impl AsRef<Path>,
    home: impl AsRef<Path>,
    layout: StateLayout,
) -> Result<WorkspacePaths> {
    let canonical_repo_root = canonicalize_repo_root(repo)?;
    let workspace_key = workspace_key_for_root(&canonical_repo_root);
    let (workspace_dir, state_dir) = match layout {
        StateLayout::Local => (
            canonical_repo_root.clone(),
            local_rust_state_dir(&canonical_repo_root)?,
        ),
        StateLayout::Home => {
            let root = home.as_ref();
            syntax(root, "rust_home")?;
            if path_has_legacy_dot_anvil_component(root) {
                return Err(invalid_input(format!(
                    "refusing legacy `.anvil` path as rust_home: {}",
                    root.display()
                )));
            }
            directory(root, "rust_home")?;
            let workspace = root.join("workspaces").join(&workspace_key);
            let state = workspace.join(ANVIL_STATE_DIRNAME);
            directory(&state, "home state directory")?;
            (workspace, state)
        }
    };
    Ok(WorkspacePaths {
        canonical_repo_root,
        workspace_key,
        workspace_dir,
        managed_prds_dir: state_dir.join(MANAGED_PRDS_DIRNAME),
        state_dir,
    })
}
pub fn resolve_workspace_paths(
    repo: impl AsRef<Path>,
    home: impl AsRef<Path>,
    layout: StateLayout,
) -> Result<WorkspacePaths> {
    if home.as_ref().as_os_str().is_empty() {
        return Err(invalid_input("home_dir cannot be empty"));
    }
    resolve_workspace_paths_in_rust_home(repo, home.as_ref().join(ANVIL_STATE_DIRNAME), layout)
}
pub fn resolve_workspace_paths_from_env(
    repo: impl AsRef<Path>,
    layout: StateLayout,
) -> Result<WorkspacePaths> {
    let home = match layout {
        StateLayout::Home => resolve_rust_home_dir_from_env()?,
        StateLayout::Local => PathBuf::new(),
    };
    resolve_workspace_paths_in_rust_home(repo, home, layout)
}
