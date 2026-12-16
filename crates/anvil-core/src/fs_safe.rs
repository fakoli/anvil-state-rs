//! Symlink-safe, owner-private filesystem helpers shared across workspace crates.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Create a brand-new owner-private directory (`0o700` on Unix), failing if it already exists.
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        let mut builder = DirBuilder::new();
        builder.mode(0o700);
        builder.create(path)
    }
    #[cfg(not(unix))]
    {
        DirBuilder::new().create(path)
    }
}

/// Fail closed if `path` exists and is a symbolic link (does not follow `path`).
pub fn ensure_not_symlink(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("refusing symbolic link at {}", path.display()),
                ))
            } else {
                Ok(())
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// Open or create a regular owner-private lock file (`0o600`, `O_NOFOLLOW | O_NONBLOCK`,
/// verified regular via post-open `fstat`).
pub fn open_private_nofollow_lock(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true).truncate(false);
    #[cfg(unix)]
    opts.mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("lock path {} is not a regular file", path.display()),
        ));
    }
    Ok(file)
}

/// Exclusively create a new regular owner-private file (`create_new`, `0o600`, `O_NOFOLLOW`).
pub fn create_private_nofollow_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    opts.open(path)
}

/// Write `data` to an owner-private regular file (`0o600`, `O_NOFOLLOW | O_NONBLOCK`),
/// refusing symlinks and non-regular files via post-open `fstat`.
pub fn write_private_nofollow_file(path: &Path, data: &[u8]) -> io::Result<()> {
    ensure_not_symlink(path)?;
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("target path {} is not a regular file", path.display()),
        ));
    }
    file.write_all(data)?;
    file.sync_all()?;
    Ok(())
}

/// Read a regular non-symlink file up to `max_bytes`, opening with `O_NOFOLLOW | O_NONBLOCK`
/// on Unix and verifying `is_file()` via post-open `fstat` to prevent symlink/FIFO TOCTOU races.
pub fn read_nofollow_regular_file_bounded(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    ensure_not_symlink(path)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("path {} is not a regular file", path.display()),
        ));
    }
    if meta.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file {} exceeded {max_bytes} byte limit", path.display()),
        ));
    }
    let mut raw = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut raw)?;
    if u64::try_from(raw.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("file {} exceeded {max_bytes} byte limit", path.display()),
        ));
    }
    Ok(raw)
}

/// Strip a Windows verbatim local-drive prefix (`\\?\X:\...` or `\\?\X:/...`) from a string.
///
/// Network UNC paths (`\\?\UNC\...`, `\\server\share`), volume-GUID paths (`\\?\Volume{...}\`),
/// and POSIX paths are returned unchanged.
#[must_use]
pub fn strip_windows_verbatim_drive_str(raw: &str) -> &str {
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/')
        {
            return rest;
        }
    }
    raw
}

/// Return `true` when `raw` represents a Windows network UNC path (`\\?\UNC\...`,
/// `\\.\UNC\...`, `\\server\...`, or slash-variant equivalents such as `//?/UNC/...`,
/// `//./UNC/...`, `\/server\...`, and `/\server\...`).
///
/// Local drive paths (`\\?\X:\...`, `X:\...`), volume-GUID paths (`\\?\Volume{...}\`),
/// non-UNC device paths (`\\.\pipe\...`), and POSIX paths return `false`.
#[must_use]
pub fn is_windows_unc_str(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    if bytes.len() < 3 {
        return false;
    }
    let is_sep = |b: u8| b == b'\\' || b == b'/';
    if !is_sep(bytes[0]) || !is_sep(bytes[1]) {
        return false;
    }
    let rest = &raw[2..];
    if let Some(after_ns) = rest
        .strip_prefix("?\\")
        .or_else(|| rest.strip_prefix("?/"))
        .or_else(|| rest.strip_prefix(".\\"))
        .or_else(|| rest.strip_prefix("./"))
    {
        return after_ns
            .as_bytes()
            .get(..4)
            .is_some_and(|prefix| prefix[..3].eq_ignore_ascii_case(b"UNC") && is_sep(prefix[3]));
    }
    let has_backslash_prefix = bytes[0] == b'\\' || bytes[1] == b'\\';
    if has_backslash_prefix || cfg!(windows) {
        return !rest.starts_with('?')
            && !rest.starts_with('.')
            && !rest.starts_with('/')
            && !rest.starts_with('\\');
    }
    false
}

/// Normalize a Windows verbatim local-drive path (`\\?\X:\...` -> `X:\...`) on Windows.
///
/// Leaves `\\?\UNC\...`, `\\?\Volume{...}\`, and non-Windows paths untouched.
#[must_use]
pub fn strip_windows_verbatim_drive_prefix(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(raw) = path.to_str() {
            let stripped = strip_windows_verbatim_drive_str(raw);
            if stripped.len() != raw.len() {
                return PathBuf::from(stripped);
            }
        }
    }
    path.to_path_buf()
}

/// Return `true` when `path` is a Windows network UNC path (`\\?\UNC\...` or `\\server\...`).
#[must_use]
pub fn is_windows_unc_path(path: &Path) -> bool {
    is_windows_unc_str(&path.to_string_lossy())
}

/// Canonicalize `path` via [`fs::canonicalize`] and normalize local Windows drive verbatim
/// prefixes (`\\?\X:\...` -> `X:\...`) so downstream tools such as `git worktree add` accept
/// local drive paths while network UNC (`\\?\UNC\...`) and volume-GUID paths stay untouched.
pub fn canonicalize_local_path(path: impl AsRef<Path>) -> io::Result<PathBuf> {
    let canon = fs::canonicalize(path)?;
    Ok(strip_windows_verbatim_drive_prefix(&canon))
}
