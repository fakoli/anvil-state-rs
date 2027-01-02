use super::*;
use std::fs::Metadata;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

pub(crate) struct SidecarLockGuard {
    pub(super) _file: File,
}
impl Drop for SidecarLockGuard {
    fn drop(&mut self) {
        drop(self._file.unlock())
    }
}
pub(crate) fn acquire_sidecar_lock(root: &Path) -> Result<SidecarLockGuard> {
    validate_native_state_path(root)?;
    let (handle, new) = open_regular_file(
        &root.join(STATE_LOCK_FILENAME),
        RegularOpenMode::ReadWriteOrCreate,
    )?;
    if new {
        sync_dir(root)?
    }
    handle.lock()?;
    Ok(SidecarLockGuard { _file: handle })
}
fn symlink(path: &Path) -> Error {
    invalid_input(format!("refusing to follow symlink at {}", path.display()))
}
fn regular(path: &Path, meta: &Metadata) -> Result<()> {
    if meta.is_symlink() {
        Err(symlink(path))
    } else if meta.is_file() {
        Ok(())
    } else {
        Err(invalid_input(format!(
            "expected regular file at {}",
            path.display()
        )))
    }
}
fn metadata(path: &Path) -> io::Result<Option<Metadata>> {
    match path.symlink_metadata() {
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        other => other.map(Some),
    }
}
pub(crate) fn inspect_regular_file(path: &Path) -> Result<bool> {
    let current = metadata(path)?;
    if let Some(m) = &current {
        regular(path, m)?
    }
    Ok(current.is_some())
}
pub(crate) fn inspect_sqlite_sidecar_metadata(path: &Path) -> io::Result<Option<Metadata>> {
    #[cfg(windows)]
    for _ in 0..19 {
        match metadata(path) {
            Err(e) if matches!(e.raw_os_error(), Some(5 | 32)) => {
                std::thread::sleep(std::time::Duration::from_millis(10))
            }
            other => return other,
        }
    }
    metadata(path)
}
pub(crate) fn sqlite_sidecar_path(path: &Path, extension: &str) -> PathBuf {
    let mut file = path.as_os_str().to_owned();
    file.push(extension);
    file.into()
}
fn sidecars(path: &Path) -> [PathBuf; 2] {
    ["-wal", "-shm"].map(|name| sqlite_sidecar_path(path, name))
}
pub(crate) fn inspect_sqlite_files(path: &Path) -> Result<bool> {
    let present = inspect_regular_file(path)?;
    for extra in sidecars(path) {
        if let Some(meta) = inspect_sqlite_sidecar_metadata(&extra)? {
            regular(&extra, &meta)?
        }
    }
    Ok(present)
}
fn unlink(path: &Path) -> Result<()> {
    if inspect_regular_file(path)? {
        fs::remove_file(path)?
    }
    Ok(())
}
pub(crate) fn remove_wal_sidecars(path: &Path) -> Result<()> {
    sidecars(path).iter().try_for_each(|p| unlink(p))
}
pub(crate) fn cleanup_sqlite_files(path: &Path) -> Result<()> {
    unlink(path)?;
    remove_wal_sidecars(path)
}
pub(crate) fn open_store_db(path: &Path, create: bool) -> Result<Connection> {
    inspect_sqlite_files(path)?;
    view::open_connection(path, create)
}
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub(crate) enum RegularOpenMode {
    ReadOnly,
    ReadWriteOrCreate,
    AppendOrCreate,
}
#[cfg(unix)]
fn checked_error(path: &Path, err: io::Error) -> Error {
    if err.raw_os_error() == Some(libc::ELOOP) {
        symlink(path)
    } else {
        err.into()
    }
}
pub(crate) fn open_regular_file(path: &Path, mode: RegularOpenMode) -> Result<(File, bool)> {
    use RegularOpenMode::*;
    check_raw_file_path(path)?;
    let writable = mode != ReadOnly;
    let mut options = File::options();
    options.write(writable);
    #[cfg(not(windows))]
    options
        .read(mode != AppendOrCreate)
        .append(mode == AppendOrCreate);
    #[cfg(windows)]
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    for _ in 0..4 {
        let before = match path.symlink_metadata() {
            Ok(info) => {
                regular(path, &info)?;
                Some(info)
            }
            Err(e) if writable && e.kind() == ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        let new = before.is_none();
        let file = match options.create_new(new).open(path) {
            Ok(f) => f,
            Err(e)
                if (new && e.kind() == ErrorKind::AlreadyExists)
                    || (!new && writable && e.kind() == ErrorKind::NotFound) =>
            {
                continue;
            }
            #[cfg(unix)]
            Err(e) => return Err(checked_error(path, e)),
            #[cfg(not(unix))]
            Err(e) => return Err(e.into()),
        };
        let after = file.metadata()?;
        regular(path, &after)?;
        #[cfg(unix)]
        if before.is_some_and(|m| (m.dev(), m.ino()) != (after.dev(), after.ino())) {
            return Err(invalid_input(format!(
                "file identity changed while opening {} (possible symlink swap)",
                path.display()
            )));
        }
        #[cfg(windows)]
        if !new && mode == AppendOrCreate {
            (&file).seek(SeekFrom::End(0))?;
        }
        return Ok((file, new));
    }
    Err(io::Error::new(
        ErrorKind::WouldBlock,
        format!(
            "concurrent file contention while opening {}",
            path.display()
        ),
    )
    .into())
}
#[cfg(unix)]
fn directory(path: &Path) -> Result<File> {
    File::options()
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .read(true)
        .open(path)
        .map_err(|e| checked_error(path, e))
}
pub(crate) fn ensure_real_directory(path: &Path) -> Result<()> {
    #[cfg(unix)]
    drop(directory(path)?);
    #[cfg(not(unix))]
    if !path.symlink_metadata()?.is_dir() {
        return Err(invalid_input(format!(
            "expected non-symlink directory at {}",
            path.display()
        )));
    }
    Ok(())
}
pub(crate) fn sync_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    directory(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
