//! Symlink-safe, owner-private filesystem helpers shared across workspace crates.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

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
