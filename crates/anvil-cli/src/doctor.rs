//! Strictly read-only one-shot health diagnostics (`anvil-rs doctor`, `R017`, `T013`).
//!
//! Probes `state_db` (`SQLITE_OPEN_READ_ONLY`), bounded `config.yaml`, active/stale claims,
//! `events.jsonl` head parity, full in-memory `replay` equivalence, and local `reconciliation`
//! drift without ever mutating `state.db`, `events.jsonl`, or acquiring `state.lock`.
//! Exits `0` when healthy (`worst_severity != "error"`), or `1` when any ERROR finding exists.

use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, Write};
use std::path::{Component, Path, PathBuf};

use anvil_core::{
    ConfigError, DriftClaimRef, DriftInputs, DriftKind, DriftTaskRef, NoticeRecord, PrdId,
    PrdStatus, TaskId, Timestamp, assess_behavioral_readiness, diagnose_local_drift,
    inspect_doctor_notices, redact_json_value, redact_text, sha256_hex,
};
use anvil_store::{
    EVENTS_LOG_FILENAME, ReadOnlyStore, SCHEMA_VERSION, STATE_DB_FILENAME, Store, StoreError,
    StoreHealthInspection, inspect_store_health_readonly,
};
use clap::Args;
use serde::Serialize;
use serde_json::{Value, json};

use crate::commands::CommandOutput;
use crate::commands::prd::{read_and_parse_prd_file, resolve_prd_source_file};
use crate::workspace::{
    CliError, GlobalOpts, ResolvedWorkspace, is_bidi_control, is_initialized_state_dir,
    normalize_prd_input, read_bounded_utf8_with_limit, resolve_workspace_lenient_config,
    safe_task_filename,
};

#[cfg(not(any(target_os = "macos", windows)))]
const PROC_MOUNTINFO_PATH: &str = "/proc/self/mountinfo";
pub(crate) const MOUNTINFO_PATH_ENV: &str = "ANVIL_RS_MOUNTINFO_PATH";
const MAX_MOUNTINFO_BYTES: usize = 1024 * 1024;
#[cfg(windows)]
const UNSAFE_WAL_MOUNT_REMEDIATION: &str = "Move Anvil state to a local fixed drive (such as NTFS on C:\\). To override for a single writable web invocation only without persisting the exemption, pass --allow-unsafe-wal-mount.";
#[cfg(not(windows))]
const UNSAFE_WAL_MOUNT_REMEDIATION: &str = "Move Anvil state to a local POSIX filesystem or container-owned named volume (for example ANVIL_RS_HOME=/var/lib/anvil on a Docker named volume). To override for a single writable web invocation only without persisting the exemption, pass --allow-unsafe-wal-mount.";
#[cfg(target_os = "macos")]
const UNKNOWN_WAL_MOUNT_REMEDIATION: &str = "Ensure macOS /sbin/mount inspection is available and host Anvil state on a local POSIX filesystem (such as APFS), or pass --allow-unsafe-wal-mount for this single writable web invocation only.";
#[cfg(windows)]
const UNKNOWN_WAL_MOUNT_REMEDIATION: &str = "Ensure Windows drive inspection (fsutil.exe) is available and host Anvil state on a local fixed drive (such as NTFS on C:\\), or pass --allow-unsafe-wal-mount for this single writable web invocation only.";
#[cfg(not(any(target_os = "macos", windows)))]
const UNKNOWN_WAL_MOUNT_REMEDIATION: &str = "Ensure Linux /proc/self/mountinfo inspection is available and host Anvil state on a local POSIX filesystem or container-owned named volume, or pass --allow-unsafe-wal-mount for this single writable web invocation only.";

/// Classification of the filesystem mount backing a SQLite WAL state directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum WalMountSafety {
    /// Confirmed single-kernel local POSIX filesystem compatible with SQLite WAL `-shm` and `flock`.
    Local,
    /// Detected network, distributed, FUSE, or unqualified VM shared-folder filesystem unsafe for WAL.
    Unsafe,
    /// Mount inspection unavailable, invalid, or filesystem type unrecognized (fails closed on `--allow-writes`).
    Unknown,
}

impl WalMountSafety {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Unsafe => "unsafe",
            Self::Unknown => "unknown",
        }
    }
}

/// Structured result of inspecting the actual filesystem mount hosting a state directory.
#[derive(Debug, Clone)]
pub(crate) struct WalMountReport {
    pub(crate) state_dir: PathBuf,
    pub(crate) canonical_target: Option<PathBuf>,
    pub(crate) mount_point: Option<String>,
    pub(crate) fs_type: Option<String>,
    pub(crate) status: WalMountSafety,
    pub(crate) reason: String,
    pub(crate) remediation: Option<String>,
}

impl WalMountReport {
    pub(crate) fn to_diagnostic_json(
        &self,
        scope: Option<&str>,
        repository_id: Option<&str>,
    ) -> Value {
        let mut map = serde_json::Map::new();
        if let Some(s) = scope {
            map.insert("scope".to_owned(), json!(s));
        }
        if let Some(repo_id) = repository_id {
            map.insert("repository_id".to_owned(), json!(repo_id));
        }
        map.insert("status".to_owned(), json!(self.status.as_str()));
        map.insert(
            "state_dir".to_owned(),
            json!(self.state_dir.display().to_string()),
        );
        map.insert(
            "canonical_target".to_owned(),
            json!(
                self.canonical_target
                    .as_ref()
                    .map(|p| p.display().to_string())
            ),
        );
        map.insert("mount_point".to_owned(), json!(self.mount_point));
        map.insert("fs_type".to_owned(), json!(self.fs_type));
        map.insert("reason".to_owned(), json!(self.reason));
        map.insert("remediation".to_owned(), json!(self.remediation));
        redact_json_value(&Value::Object(map))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MountInfoEntry {
    mount_point: PathBuf,
    fs_type: String,
}

/// Inspect the actual resolved filesystem mount hosting `state_dir` strictly read-only.
///
/// Uses Linux `/proc/self/mountinfo`, macOS `/sbin/mount`, or a validated regular non-symlink
/// `ANVIL_RS_MOUNTINFO_PATH` override for deterministic testing. Missing, unreadable, or malformed
/// mount inspection returns [`WalMountSafety::Unknown`] so writable startup fails closed without
/// an explicit override.
pub(crate) fn inspect_state_wal_mount(state_dir: &Path) -> WalMountReport {
    let mountinfo_override = std::env::var_os(MOUNTINFO_PATH_ENV)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    #[cfg(windows)]
    let Some(override_path) = mountinfo_override else {
        return inspect_windows_state_wal_mount(state_dir);
    };

    let canonical_target = match resolve_canonical_mount_target(state_dir) {
        Ok(path) => path,
        Err(reason) => {
            return WalMountReport {
                state_dir: state_dir.to_path_buf(),
                canonical_target: None,
                mount_point: None,
                fs_type: None,
                status: WalMountSafety::Unknown,
                reason,
                remediation: Some(UNKNOWN_WAL_MOUNT_REMEDIATION.to_owned()),
            };
        }
    };

    #[cfg(windows)]
    let entries_result = read_mountinfo_override(&override_path);
    #[cfg(not(windows))]
    let entries_result = match mountinfo_override.as_deref() {
        Some(path) => read_mountinfo_override(path),
        None => read_native_mount_entries(),
    };

    let entries = match entries_result {
        Ok(entries) => entries,
        Err(reason) => {
            return WalMountReport {
                state_dir: state_dir.to_path_buf(),
                canonical_target: Some(canonical_target),
                mount_point: None,
                fs_type: None,
                status: WalMountSafety::Unknown,
                reason,
                remediation: Some(UNKNOWN_WAL_MOUNT_REMEDIATION.to_owned()),
            };
        }
    };
    let Some(matched) = find_longest_mount_match(&canonical_target, &entries) else {
        return WalMountReport {
            state_dir: state_dir.to_path_buf(),
            canonical_target: Some(canonical_target),
            mount_point: None,
            fs_type: None,
            status: WalMountSafety::Unknown,
            reason: "no matching mount entry found in mount table".to_owned(),
            remediation: Some(UNKNOWN_WAL_MOUNT_REMEDIATION.to_owned()),
        };
    };

    let mount_point_str = matched.mount_point.display().to_string();
    let status = classify_wal_fs_type(&matched.fs_type);
    let (reason, remediation) = match status {
        WalMountSafety::Local => (
            format!(
                "local POSIX filesystem '{}' at '{}'",
                matched.fs_type, mount_point_str
            ),
            None,
        ),
        WalMountSafety::Unsafe => (
            format!(
                "unsafe network/VM/FUSE filesystem '{}' at '{}' does not guarantee single-kernel SQLite WAL -shm/flock coherence",
                matched.fs_type, mount_point_str
            ),
            Some(UNSAFE_WAL_MOUNT_REMEDIATION.to_owned()),
        ),
        WalMountSafety::Unknown => (
            format!(
                "unrecognized filesystem '{}' at '{}' cannot be verified as a local single-kernel WAL mount",
                matched.fs_type, mount_point_str
            ),
            Some(UNKNOWN_WAL_MOUNT_REMEDIATION.to_owned()),
        ),
    };

    WalMountReport {
        state_dir: state_dir.to_path_buf(),
        canonical_target: Some(canonical_target),
        mount_point: Some(mount_point_str),
        fs_type: Some(matched.fs_type.clone()),
        status,
        reason,
        remediation,
    }
}

fn resolve_canonical_mount_target(state_dir: &Path) -> Result<PathBuf, String> {
    let abs = if state_dir.is_absolute() {
        state_dir.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("unable to resolve current working directory: {}", e.kind()))?
            .join(state_dir)
    };
    if let Ok(canonical) = anvil_core::canonicalize_local_path(&abs) {
        return Ok(canonical);
    }

    // State directory may not exist yet (e.g., first startup under a fresh ANVIL_RS_HOME):
    // walk up to the nearest existing ancestor without mutating disk, canonicalize it, and
    // re-attach the remaining relative segments so mount-prefix matching sees the real target.
    let mut missing_segments: Vec<std::ffi::OsString> = Vec::new();
    let mut cursor = abs.as_path();
    loop {
        if let Some(name) = cursor.file_name() {
            missing_segments.push(name.to_os_string());
        } else {
            return Err(format!(
                "cannot canonicalize state directory or any existing ancestor: {}",
                state_dir.display()
            ));
        }
        let Some(parent) = cursor.parent() else {
            return Err(format!(
                "cannot canonicalize state directory or any existing ancestor: {}",
                state_dir.display()
            ));
        };
        if let Ok(mut canonical_parent) = anvil_core::canonicalize_local_path(parent) {
            for seg in missing_segments.into_iter().rev() {
                canonical_parent.push(seg);
            }
            return Ok(canonical_parent);
        }
        cursor = parent;
    }
}

#[cfg(any(windows, test))]
fn resolve_windows_system32_binary_in<F>(rel_parts: &[&str], env_lookup: F) -> Option<PathBuf>
where
    F: Fn(&str) -> Option<std::ffi::OsString>,
{
    for var in ["SystemRoot", "WINDIR"] {
        let Some(root_os) = env_lookup(var).filter(|v| !v.is_empty()) else {
            continue;
        };
        let root = PathBuf::from(&root_os);
        if !root.is_absolute() {
            continue;
        }
        let mut candidate = root.join("System32");
        for part in rel_parts {
            candidate.push(part);
        }
        if let Ok(meta) = fs::symlink_metadata(&candidate)
            && !meta.file_type().is_symlink()
            && meta.is_file()
        {
            return Some(candidate);
        }
    }
    None
}

#[cfg(windows)]
fn resolve_fsutil_binary() -> Option<PathBuf> {
    resolve_windows_system32_binary_in(&["fsutil.exe"], |k| std::env::var_os(k))
}

#[cfg(windows)]
fn resolve_powershell_binary() -> Option<PathBuf> {
    resolve_windows_system32_binary_in(&["WindowsPowerShell", "v1.0", "powershell.exe"], |k| {
        std::env::var_os(k)
    })
}

#[cfg(any(windows, test))]
fn parse_windows_dotnet_drive_type(
    drive_root: &str,
    raw: &str,
) -> Result<(WalMountSafety, String), String> {
    let code = raw
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .ok_or_else(|| format!("empty PowerShell DriveType output for '{drive_root}'"))?;
    match code {
        "3" => Ok((WalMountSafety::Local, "windows-fixed".to_owned())),
        "4" => Ok((WalMountSafety::Unsafe, "windows-network".to_owned())),
        "0" => Ok((WalMountSafety::Unknown, "windows-unknown".to_owned())),
        "1" => Ok((
            WalMountSafety::Unknown,
            "windows-no-root-directory".to_owned(),
        )),
        "2" => Ok((WalMountSafety::Unknown, "windows-removable".to_owned())),
        "5" => Ok((WalMountSafety::Unknown, "windows-cdrom".to_owned())),
        "6" => Ok((WalMountSafety::Unknown, "windows-ram".to_owned())),
        _ => Err(format!(
            "unparseable PowerShell DriveType output for '{drive_root}'"
        )),
    }
}

#[cfg(windows)]
fn query_windows_drive_type_via_powershell(
    drive_root: &str,
) -> Result<(WalMountSafety, String), String> {
    let ps_bin = resolve_powershell_binary().ok_or_else(|| {
        "Windows PowerShell binary unavailable under verified SystemRoot\\System32".to_owned()
    })?;
    let mut cmd = std::process::Command::new(ps_bin);
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        &format!("[int][System.IO.DriveInfo]::new('{drive_root}').DriveType"),
    ])
    .env_clear()
    .stdin(std::process::Stdio::null());
    for var in ["SystemRoot", "WINDIR"] {
        if let Some(val) = std::env::var_os(var).filter(|v| !v.is_empty()) {
            cmd.env(var, val);
        }
    }
    let output = cmd.output().map_err(|err| {
        format!(
            "Windows drive inspection unavailable (powershell.exe): {}",
            err.kind()
        )
    })?;
    if !output.status.success() {
        return Err(format!(
            "Windows drive inspection failed (powershell.exe exited with {})",
            output.status
        ));
    }
    if output.stdout.len() > MAX_MOUNTINFO_BYTES {
        return Err(format!(
            "Windows drive inspection output exceeded {MAX_MOUNTINFO_BYTES} bytes"
        ));
    }
    let raw = String::from_utf8_lossy(&output.stdout);
    parse_windows_dotnet_drive_type(drive_root, &raw)
}

#[cfg(any(windows, test))]
fn extract_windows_drive_root(path: &Path) -> Option<String> {
    let raw = path.to_string_lossy();
    let normalized = anvil_core::strip_windows_verbatim_drive_str(&raw);
    let bytes = normalized.as_bytes();
    if bytes.len() >= 2
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes.len() == 2 || bytes[2] == b'\\' || bytes[2] == b'/')
    {
        let drive = (bytes[0] as char).to_ascii_uppercase();
        return Some(format!("{drive}:"));
    }
    None
}

#[cfg(any(windows, test))]
fn parse_windows_drive_type_output(
    drive_root: &str,
    raw: &str,
) -> Result<(WalMountSafety, String), String> {
    let line = raw
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .ok_or_else(|| format!("empty fsutil drivetype output for '{drive_root}'"))?;
    let Some((_, kind_raw)) = line.split_once(" - ") else {
        return Err(format!(
            "unparseable fsutil drivetype output for '{drive_root}'"
        ));
    };
    let kind = kind_raw.trim().to_ascii_lowercase();
    match kind.as_str() {
        "fixed drive" => Ok((WalMountSafety::Local, "windows-fixed".to_owned())),
        "remote/network drive" => Ok((WalMountSafety::Unsafe, "windows-network".to_owned())),
        "ram disk"
        | "removable drive"
        | "cd-rom drive"
        | "no such root directory"
        | "unknown drive" => Ok((WalMountSafety::Unknown, format!("windows-{kind}"))),
        _ => Ok((WalMountSafety::Unknown, format!("windows-unknown({kind})"))),
    }
}

#[cfg(windows)]
fn inspect_windows_state_wal_mount(state_dir: &Path) -> WalMountReport {
    if anvil_core::is_windows_unc_path(state_dir) {
        return WalMountReport {
            state_dir: state_dir.to_path_buf(),
            canonical_target: None,
            mount_point: None,
            fs_type: Some("windows-unc".to_owned()),
            status: WalMountSafety::Unsafe,
            reason: "unsafe Windows UNC network share does not guarantee single-kernel SQLite WAL -shm/lock coherence".to_owned(),
            remediation: Some(UNSAFE_WAL_MOUNT_REMEDIATION.to_owned()),
        };
    }

    let canonical_target = match resolve_canonical_mount_target(state_dir) {
        Ok(path) => path,
        Err(reason) => {
            return WalMountReport {
                state_dir: state_dir.to_path_buf(),
                canonical_target: None,
                mount_point: None,
                fs_type: None,
                status: WalMountSafety::Unknown,
                reason,
                remediation: Some(UNKNOWN_WAL_MOUNT_REMEDIATION.to_owned()),
            };
        }
    };

    if anvil_core::is_windows_unc_path(&canonical_target) {
        return WalMountReport {
            state_dir: state_dir.to_path_buf(),
            canonical_target: Some(canonical_target),
            mount_point: None,
            fs_type: Some("windows-unc".to_owned()),
            status: WalMountSafety::Unsafe,
            reason: "resolved state path targets an unsafe Windows UNC network share".to_owned(),
            remediation: Some(UNSAFE_WAL_MOUNT_REMEDIATION.to_owned()),
        };
    }

    let Some(drive_root) = extract_windows_drive_root(&canonical_target) else {
        return WalMountReport {
            state_dir: state_dir.to_path_buf(),
            canonical_target: Some(canonical_target),
            mount_point: None,
            fs_type: None,
            status: WalMountSafety::Unknown,
            reason: "state path does not resolve to a local Windows drive letter".to_owned(),
            remediation: Some(UNKNOWN_WAL_MOUNT_REMEDIATION.to_owned()),
        };
    };

    let mount_point = format!("{drive_root}\\");
    let fsutil_result = match resolve_fsutil_binary() {
        Some(fsutil_bin) => match std::process::Command::new(fsutil_bin)
            .args(["fsinfo", "drivetype", &drive_root])
            .env_clear()
            .stdin(std::process::Stdio::null())
            .output()
        {
            Ok(out) if out.status.success() && out.stdout.len() <= MAX_MOUNTINFO_BYTES => {
                let raw = String::from_utf8_lossy(&out.stdout);
                parse_windows_drive_type_output(&drive_root, &raw)
            }
            Ok(out) if out.stdout.len() > MAX_MOUNTINFO_BYTES => Err(format!(
                "Windows drive inspection output exceeded {MAX_MOUNTINFO_BYTES} bytes"
            )),
            Ok(out) => Err(format!(
                "Windows drive inspection failed (fsutil.exe exited with {})",
                out.status
            )),
            Err(err) => Err(format!(
                "Windows drive inspection unavailable (fsutil.exe): {}",
                err.kind()
            )),
        },
        None => Err(
            "Windows drive inspection unavailable (fsutil.exe not found under verified SystemRoot\\System32)"
                .to_owned(),
        ),
    };

    // fsutil.exe localizes drive-type prose on non-English Windows hosts; fall back to
    // locale-independent .NET DriveType integer inspection via verified System32 PowerShell
    // whenever fsutil is unavailable or returns an unrecognized localized string.
    let (status, fs_type) = match fsutil_result {
        Ok((WalMountSafety::Unknown, ref label)) if label.starts_with("windows-unknown(") => {
            match query_windows_drive_type_via_powershell(&drive_root) {
                Ok(parsed) => parsed,
                Err(_) => (WalMountSafety::Unknown, label.clone()),
            }
        }
        Ok(parsed) => parsed,
        Err(fsutil_err) => match query_windows_drive_type_via_powershell(&drive_root) {
            Ok(parsed) => parsed,
            Err(_) => {
                return WalMountReport {
                    state_dir: state_dir.to_path_buf(),
                    canonical_target: Some(canonical_target),
                    mount_point: Some(mount_point),
                    fs_type: None,
                    status: WalMountSafety::Unknown,
                    reason: fsutil_err,
                    remediation: Some(UNKNOWN_WAL_MOUNT_REMEDIATION.to_owned()),
                };
            }
        },
    };

    let (reason, remediation) = match status {
        WalMountSafety::Local => (
            format!("local Windows fixed drive '{mount_point}' ({fs_type})"),
            None,
        ),
        WalMountSafety::Unsafe => (
            format!(
                "unsafe Windows network drive '{mount_point}' ({fs_type}) does not guarantee single-kernel SQLite WAL -shm/lock coherence"
            ),
            Some(UNSAFE_WAL_MOUNT_REMEDIATION.to_owned()),
        ),
        WalMountSafety::Unknown => (
            format!(
                "unverified Windows drive '{mount_point}' ({fs_type}) cannot be confirmed as a local fixed WAL mount"
            ),
            Some(UNKNOWN_WAL_MOUNT_REMEDIATION.to_owned()),
        ),
    };

    WalMountReport {
        state_dir: state_dir.to_path_buf(),
        canonical_target: Some(canonical_target),
        mount_point: Some(mount_point),
        fs_type: Some(fs_type),
        status,
        reason,
        remediation,
    }
}

fn read_mountinfo_override(path: &Path) -> Result<Vec<MountInfoEntry>, String> {
    validate_mountinfo_override_path(path)?;
    let raw = read_bounded_utf8_with_limit(path, MAX_MOUNTINFO_BYTES)
        .map_err(|err| format!("mountinfo override could not be read safely: {err}"))?;
    Ok(parse_mountinfo(&raw))
}

#[cfg(not(windows))]
fn read_native_mount_entries() -> Result<Vec<MountInfoEntry>, String> {
    #[cfg(target_os = "macos")]
    {
        read_macos_mount_entries()
    }
    #[cfg(not(target_os = "macos"))]
    {
        let raw = read_bounded_utf8_with_limit(Path::new(PROC_MOUNTINFO_PATH), MAX_MOUNTINFO_BYTES)
            .map_err(|err| {
                format!("mount inspection unavailable ({PROC_MOUNTINFO_PATH}): {err}")
            })?;
        Ok(parse_mountinfo(&raw))
    }
}

#[cfg(target_os = "macos")]
fn read_macos_mount_entries() -> Result<Vec<MountInfoEntry>, String> {
    let output = std::process::Command::new("/sbin/mount")
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|err| format!("mount inspection unavailable (/sbin/mount): {}", err.kind()))?;
    if !output.status.success() {
        return Err(format!(
            "mount inspection failed (/sbin/mount exited with {})",
            output.status
        ));
    }
    if output.stdout.len() > MAX_MOUNTINFO_BYTES {
        return Err(format!(
            "mount inspection output exceeded {MAX_MOUNTINFO_BYTES} bytes"
        ));
    }
    let raw = String::from_utf8(output.stdout)
        .map_err(|err| format!("mount inspection output was not valid UTF-8: {err}"))?;
    parse_macos_mount_output(&raw)
}

#[cfg(any(target_os = "macos", test))]
fn parse_macos_mount_output(raw: &str) -> Result<Vec<MountInfoEntry>, String> {
    let mut entries = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some(without_close) = trimmed.strip_suffix(')') else {
            return Err("malformed /sbin/mount output line (missing closing paren)".to_owned());
        };
        let Some((lhs, opts)) = without_close.rsplit_once(" (") else {
            return Err("malformed /sbin/mount output line (missing mount options)".to_owned());
        };
        // Split from the right on `" on /"` so mount sources containing `" on "`
        // (e.g., `//user@nas/Work on NAS on /Volumes/Shared`) never fail open to `/`.
        let Some((source, mount_suffix)) = lhs.rsplit_once(" on /") else {
            return Err(
                "malformed /sbin/mount output line (missing absolute mount point)".to_owned(),
            );
        };
        if source.trim().is_empty() {
            return Err("malformed /sbin/mount output line (empty mount source)".to_owned());
        }
        let mount_point = PathBuf::from(format!("/{mount_suffix}"));
        let fs_type = opts
            .split(',')
            .next()
            .map(str::trim)
            .unwrap_or_default()
            .to_owned();
        if fs_type.is_empty() {
            return Err("malformed /sbin/mount output line (empty filesystem type)".to_owned());
        }
        entries.push(MountInfoEntry {
            mount_point,
            fs_type,
        });
    }
    Ok(entries)
}

fn validate_mountinfo_override_path(path: &Path) -> Result<(), String> {
    let text = path.to_string_lossy();
    if text.trim().is_empty()
        || text.chars().any(|c| c.is_control() || is_bidi_control(c))
        || !path.is_absolute()
        || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(
            "ANVIL_RS_MOUNTINFO_PATH must be an absolute path without '..' or control characters"
                .to_owned(),
        );
    }

    let meta = fs::symlink_metadata(path).map_err(|err| {
        format!(
            "mountinfo override path is missing or inaccessible: {}",
            err.kind()
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("mountinfo override path must be a regular non-symlink file".to_owned());
    }

    let mut ancestor_cursor = path.parent();
    while let Some(ancestor) = ancestor_cursor {
        let is_root = ancestor.parent().is_none();
        let is_top_level_os_dir = ancestor.parent().is_some_and(|p| p.parent().is_none());
        if !is_root && !is_top_level_os_dir {
            let ameta = fs::symlink_metadata(ancestor).map_err(|err| {
                format!(
                    "mountinfo override ancestor is inaccessible: {}",
                    err.kind()
                )
            })?;
            if ameta.file_type().is_symlink() || !ameta.is_dir() {
                return Err(
                    "mountinfo override path cannot traverse symlinked or non-directory ancestors"
                        .to_owned(),
                );
            }
        }
        ancestor_cursor = ancestor.parent();
    }
    Ok(())
}

fn parse_mountinfo(raw: &str) -> Vec<MountInfoEntry> {
    let mut entries = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_ascii_whitespace().collect();
        let Some(sep_idx) = tokens.iter().position(|t| *t == "-") else {
            continue;
        };
        if sep_idx < 6 || sep_idx + 1 >= tokens.len() {
            continue;
        }
        let mount_point_str = unescape_mountinfo_field(tokens[4]);
        let mount_point = PathBuf::from(&mount_point_str);
        if !mount_point_str.starts_with('/') && !mount_point.is_absolute() {
            continue;
        }
        let fs_type = unescape_mountinfo_field(tokens[sep_idx + 1]);
        if fs_type.trim().is_empty() {
            continue;
        }
        entries.push(MountInfoEntry {
            mount_point,
            fs_type,
        });
    }
    entries
}

fn unescape_mountinfo_field(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && (b'0'..=b'7').contains(&bytes[i + 1])
            && (b'0'..=b'7').contains(&bytes[i + 2])
            && (b'0'..=b'7').contains(&bytes[i + 3])
        {
            let val = u16::from(bytes[i + 1] - b'0') * 64
                + u16::from(bytes[i + 2] - b'0') * 8
                + u16::from(bytes[i + 3] - b'0');
            if let Ok(byte) = u8::try_from(val) {
                out.push(byte);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out)
        .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned())
}

fn find_longest_mount_match<'a>(
    canonical_target: &Path,
    entries: &'a [MountInfoEntry],
) -> Option<&'a MountInfoEntry> {
    let mut best: Option<(usize, &'a MountInfoEntry)> = None;
    for entry in entries {
        if !canonical_target.starts_with(&entry.mount_point) {
            continue;
        }
        let depth = entry.mount_point.components().count();
        // Prefer the deepest matching mount point; on identical depth, prefer the later
        // mountinfo entry because Linux stacked overmounts hide earlier mounts at that path.
        if best.is_none_or(|(best_depth, _)| depth >= best_depth) {
            best = Some((depth, entry));
        }
    }
    best.map(|(_, entry)| entry)
}

pub(crate) fn classify_wal_fs_type(fs_type: &str) -> WalMountSafety {
    let lower = fs_type.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return WalMountSafety::Unknown;
    }
    if lower.starts_with("fuse.")
        || matches!(
            lower.as_str(),
            "nfs"
                | "nfs2"
                | "nfs3"
                | "nfs4"
                | "cifs"
                | "smb"
                | "smb2"
                | "smb3"
                | "smbfs"
                | "virtiofs"
                | "9p"
                | "plan9"
                | "fuse"
                | "fuseblk"
                | "fusectl"
                | "afs"
                | "coda"
                | "ceph"
                | "glusterfs"
                | "lustre"
                | "gpfs"
                | "ocfs2"
                | "gfs2"
                | "beegfs"
                | "orangefs"
                | "pvfs2"
                | "panfs"
                | "davfs"
                | "davfs2"
                | "ncpfs"
                | "vboxsf"
                | "vmhgfs"
                | "prl_fs"
                | "drvfs"
                | "wslfs"
                | "afpfs"
                | "webdav"
                | "osxfuse"
                | "macfuse"
        )
    {
        return WalMountSafety::Unsafe;
    }

    if matches!(
        lower.as_str(),
        "ext2"
            | "ext3"
            | "ext4"
            | "xfs"
            | "btrfs"
            | "zfs"
            | "tmpfs"
            | "ramfs"
            | "overlay"
            | "overlayfs"
            | "apfs"
            | "hfs"
            | "hfsplus"
            | "f2fs"
            | "jfs"
            | "reiserfs"
            | "ufs"
            | "hammer"
            | "hammer2"
            | "bcachefs"
            | "ntfs"
            | "ntfs3"
            | "vfat"
            | "exfat"
    ) {
        return WalMountSafety::Local;
    }

    WalMountSafety::Unknown
}

fn wal_mount_doctor_finding(report: &WalMountReport) -> DoctorFinding {
    match report.status {
        WalMountSafety::Local => DoctorFinding::new(
            "wal_mount",
            Severity::Ok,
            format!(
                "SQLite WAL state mount is local ({} at {})",
                report.fs_type.as_deref().unwrap_or("local"),
                report.mount_point.as_deref().unwrap_or("/")
            ),
            report.to_diagnostic_json(None, None),
        ),
        WalMountSafety::Unsafe => DoctorFinding::new(
            "wal_mount",
            Severity::Warning,
            format!(
                "SQLite WAL state directory sits on unsafe network/VM mount '{}' at '{}': {}",
                report.fs_type.as_deref().unwrap_or("unknown"),
                report.mount_point.as_deref().unwrap_or("unknown"),
                report
                    .remediation
                    .as_deref()
                    .unwrap_or(UNSAFE_WAL_MOUNT_REMEDIATION)
            ),
            report.to_diagnostic_json(None, None),
        ),
        WalMountSafety::Unknown => DoctorFinding::new(
            "wal_mount",
            Severity::Warning,
            format!(
                "SQLite WAL state mount status is unknown ({}): {}",
                report.reason,
                report
                    .remediation
                    .as_deref()
                    .unwrap_or(UNKNOWN_WAL_MOUNT_REMEDIATION)
            ),
            report.to_diagnostic_json(None, None),
        ),
    }
}

#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Additive GO/NO-GO preflight checks (PRD parsing, readiness advisories, key/trust probes).
    #[arg(long)]
    pub preflight: bool,

    /// Repair recoverable store faults after backing up original state files and obtaining consent.
    #[arg(long)]
    pub repair: bool,

    /// Confirm destructive repair non-interactively (used with `--repair`).
    #[arg(long)]
    pub yes: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
enum Severity {
    Ok,
    Info,
    Warning,
    Error,
}

impl Severity {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }
}

#[derive(Debug, Serialize)]
struct DoctorFinding {
    check: &'static str,
    severity: Severity,
    message: String,
    detail: Value,
}

impl DoctorFinding {
    fn new(
        check: &'static str,
        severity: Severity,
        message: impl Into<String>,
        detail: Value,
    ) -> Self {
        Self {
            check,
            severity,
            message: redact_text(&message.into()),
            detail: redact_json_value(&detail),
        }
    }
}

/// Run read-only health diagnosis across state, config, claims, parity, replay, hooks, PRDs, and drift,
/// or perform a consent- and backup-gated repair when `--repair` is passed (`T109`, `T110`).
pub fn handle_doctor(
    args: DoctorArgs,
    global: &GlobalOpts,
    now: Timestamp,
) -> Result<CommandOutput, CliError> {
    if args.repair {
        return handle_doctor_repair(args, global, now);
    }
    let (ws, config_error) = resolve_workspace_lenient_config(global)?;
    if !is_initialized_state_dir(&ws.state_dir) {
        return Err(CliError::Store(StoreError::NotInitialized(
            ws.state_dir.display().to_string(),
        )));
    }

    let mut findings = Vec::new();
    let db_path = ws.state_dir.join(STATE_DB_FILENAME);
    let events_path = ws.state_dir.join(EVENTS_LOG_FILENAME);

    // 1. Config probe (always runs even if DB has issues).
    match config_error {
        None => findings.push(DoctorFinding::new(
            "config",
            Severity::Ok,
            format!(
                "config valid (lease={}s, timeout={}s)",
                ws.config.default_lease_secs, ws.config.max_command_timeout_secs,
            ),
            json!({
                "default_lease_secs": ws.config.default_lease_secs,
                "max_command_timeout_secs": ws.config.max_command_timeout_secs,
                "capture_evidence": ws.config.capture_evidence,
            }),
        )),
        Some(cfg_err) => {
            let is_security_violation = matches!(
                cfg_err,
                ConfigError::NotRegularFile { .. }
                    | ConfigError::TrackedConfigForbiddenKeys { .. }
                    | ConfigError::YamlAliasOrAnchorForbidden { .. }
                    | ConfigError::NestingDepthExceeded { .. }
                    | ConfigError::UnsupportedYamlTag { .. }
                    | ConfigError::MergeKeyForbidden { .. }
                    | ConfigError::DuplicateKey { .. }
                    | ConfigError::MultipleDocumentsForbidden
                    | ConfigError::BudgetExceeded { .. }
                    | ConfigError::InputTooLarge { .. }
            );
            let err_msg = redact_text(&cfg_err.to_string());
            findings.push(DoctorFinding::new(
                "config",
                Severity::Error,
                format!(
                    "config.yaml failed to load; defaults used for diagnosis: {err_msg}. Next: fix config.yaml and run `anvil-rs doctor`."
                ),
                json!({
                    "error": err_msg,
                    "security_violation": is_security_violation,
                    "next_command": "anvil-rs doctor",
                }),
            ));
        }
    }

    // 1b. SQLite WAL state mount probe (strictly read-only; runs even if state.db fails to open).
    let wal_mount = inspect_state_wal_mount(&ws.state_dir);
    findings.push(wal_mount_doctor_finding(&wal_mount));

    // 1c. Global serve-catalog.json quarantine & readability probe (strictly read-only).
    probe_serve_catalog(&mut findings);

    // 1d. Store-independent notices probe (strictly read-only, never consumes or mutates notices.jsonl).
    let doctor_notices = match inspect_doctor_notices(&ws.state_dir, now) {
        Ok(notices) => {
            let open_count = notices.iter().filter(|n| n.is_open()).count();
            let retained_count = notices.len().saturating_sub(open_count);
            let severity = if open_count > 0 {
                Severity::Warning
            } else {
                Severity::Ok
            };
            findings.push(DoctorFinding::new(
                "notices",
                severity,
                format!(
                    "{open_count} open notice(s), {retained_count} retained delivered notice(s)"
                ),
                json!({
                    "open_count": open_count,
                    "retained_count": retained_count,
                    "notices": notices,
                }),
            ));
            notices
        }
        Err(err) => {
            let msg = redact_text(&err.to_string());
            findings.push(DoctorFinding::new(
                "notices",
                Severity::Error,
                format!(
                    "notices.jsonl could not be inspected: {msg}. Next: inspect permissions on notices.jsonl and run `anvil-rs doctor`."
                ),
                json!({
                    "error": msg,
                    "next_command": "anvil-rs doctor",
                }),
            ));
            Vec::new()
        }
    };

    // 1e. Read-only store health inspection across state.db and events.jsonl (zero locks, zero writes).
    let health_opt = inspect_store_health_readonly(&ws.state_dir).ok();

    // 2. State DB reachability + schema version strictly read-only (`SQLITE_OPEN_READ_ONLY`).
    let mut ro_opt: Option<ReadOnlyStore> = None;
    match ReadOnlyStore::open(&ws.state_dir) {
        Ok(ro) => {
            let status_detail = match ro.status() {
                Ok(st) => json!({
                    "project_id": st.project_id,
                    "schema_version": st.schema_version,
                    "last_event_seq": st.last_event_seq,
                    "prd_count": st.prd_count,
                    "task_count": st.task_count,
                    "events_exists": fs::symlink_metadata(&events_path)
                        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file()),
                }),
                Err(err) => json!({ "status_error": redact_text(&err.to_string()) }),
            };
            findings.push(DoctorFinding::new(
                "state_db",
                Severity::Ok,
                format!(
                    "state.db reachable read-only (schema v{SCHEMA_VERSION}) at {}",
                    db_path.display()
                ),
                status_detail,
            ));
            ro_opt = Some(ro);
        }
        Err(err) => {
            let found_schema = match &err {
                StoreError::UnsupportedSchemaVersion { found, .. } => Some(*found),
                _ => health_opt.as_ref().and_then(|h| h.db_schema_version),
            };
            let (msg, next_cmd) = match found_schema {
                Some(found) if found > SCHEMA_VERSION => (
                    format!(
                        "state.db uses newer schema v{found} (this binary supports v{SCHEMA_VERSION}); refusing to open. Next: upgrade anvil-rs to support schema v{found}."
                    ),
                    format!("upgrade anvil-rs (requires schema v{found})"),
                ),
                Some(found) if found > 0 && found < SCHEMA_VERSION => (
                    format!(
                        "state.db uses older schema v{found} (expected v{SCHEMA_VERSION}); run `anvil-rs doctor --repair` to rebuild from verified events.jsonl."
                    ),
                    "anvil-rs doctor --repair".to_owned(),
                ),
                _ if health_opt.as_ref().is_some_and(|h| !h.db_exists) => (
                    format!(
                        "state.db is missing at {}; run `anvil-rs doctor --repair` to rebuild from verified events.jsonl.",
                        db_path.display()
                    ),
                    "anvil-rs doctor --repair".to_owned(),
                ),
                _ => (
                    format!(
                        "state.db read-only check failed: {err}. Next: run `anvil-rs doctor --repair`."
                    ),
                    "anvil-rs doctor --repair".to_owned(),
                ),
            };
            findings.push(DoctorFinding::new(
                "state_db",
                Severity::Error,
                msg,
                json!({
                    "expected_schema_version": SCHEMA_VERSION,
                    "found_schema_version": found_schema,
                    "db_exists": health_opt.as_ref().map(|h| h.db_exists),
                    "error": redact_text(&err.to_string()),
                    "next_command": next_cmd,
                }),
            ));
        }
    }

    // 2b. Connected hooks & last invocation probe (strictly read-only, R005).
    probe_hooks(&ws, &doctor_notices, &mut findings);

    if let Some(mut ro) = ro_opt {
        // 3. Active & stale claim probe (strictly read-only: NEVER reaps).
        probe_claims(&ro, now, &mut findings);

        // 4. Head parity & event-log integrity probe (`events.jsonl` vs `state.db`).
        probe_head_parity(Some(&ro), health_opt.as_ref(), &mut findings);

        // 5. Replay integrity probe (in-memory SQLite v2 replay vs live read-only canonical snapshot).
        match ro.verify_replay_equivalence_readonly() {
            Ok(report) if report.matches => findings.push(DoctorFinding::new(
                "replay",
                Severity::Ok,
                format!(
                    "replay equivalence verified ({} event(s), state_sha256={})",
                    report.events_replayed, report.live_state_sha256
                ),
                serde_json::to_value(report)?,
            )),
            Ok(report) => findings.push(DoctorFinding::new(
                "replay",
                Severity::Error,
                format!(
                    "replay canonical snapshot mismatch (live={} vs replayed={}). Next: run `anvil-rs doctor --repair`.",
                    report.live_state_sha256, report.replayed_state_sha256
                ),
                json!({
                    "report": report,
                    "next_command": "anvil-rs doctor --repair",
                }),
            )),
            Err(err) => {
                let next_cmd = if health_opt
                    .as_ref()
                    .is_some_and(|h| h.log_tail_truncated && h.log_interior_error.is_none())
                {
                    "anvil-rs doctor --repair"
                } else {
                    "anvil-rs snapshot restore <backup-dir>"
                };
                findings.push(DoctorFinding::new(
                    "replay",
                    Severity::Error,
                    format!("replay verification failed: {err}. Next: run `{next_cmd}`."),
                    json!({
                        "error": redact_text(&err.to_string()),
                        "next_command": next_cmd,
                    }),
                ));
            }
        }

        // 5b. Approved PRD file readability on disk (warning-only per R011; never mutates notices.jsonl).
        probe_prd_readability(&ro, &ws, &mut findings);

        // 6. Local reconciliation drift summary (read-only).
        probe_reconciliation(&mut ro, &ws, now, &mut findings);

        // 7. Additive `--preflight` probes.
        if args.preflight {
            probe_preflight(&ro, &ws, global.prd.as_deref(), &mut findings);
        }
    } else {
        // Still report event-log health when state.db is missing/older/newer without mutating anything.
        probe_head_parity(None, health_opt.as_ref(), &mut findings);
        for skipped in ["claims", "replay", "reconciliation"] {
            findings.push(DoctorFinding::new(
                skipped,
                Severity::Info,
                format!("skipped '{skipped}' probe because state.db could not be opened read-only"),
                json!({ "skipped": true }),
            ));
        }
        if args.preflight {
            findings.push(DoctorFinding::new(
                "prd_parse",
                Severity::Info,
                "skipped preflight PRD probe because state.db could not be opened read-only",
                json!({ "skipped": true }),
            ));
        }
    }

    let worst = findings
        .iter()
        .map(|f| f.severity)
        .max()
        .unwrap_or(Severity::Ok);
    let healthy = worst != Severity::Error;

    let mut data = json!({
        "healthy": healthy,
        "worst_severity": worst.as_str(),
        "state_dir": ws.state_dir.display().to_string(),
        "checkout_root": ws.checkout_root.display().to_string(),
        "schema_version": SCHEMA_VERSION,
        "findings": findings,
        "notices": doctor_notices,
    });
    if args.preflight
        && let Some(obj) = data.as_object_mut()
    {
        obj.insert("preflight".to_owned(), Value::Bool(true));
        obj.insert("go".to_owned(), Value::Bool(healthy));
    }

    let mut lines = Vec::new();
    for f in &findings {
        lines.push(format!(
            "[{}] {}: {}",
            f.severity.as_str().to_uppercase(),
            f.check,
            f.message
        ));
    }
    if args.preflight {
        lines.push(if healthy {
            "PREFLIGHT: GO".to_owned()
        } else {
            "PREFLIGHT: NO-GO — fix the ERROR finding(s) above.".to_owned()
        });
    } else {
        lines.push(format!(
            "Doctor summary: healthy={healthy} worst_severity={}",
            worst.as_str()
        ));
    }

    Ok(CommandOutput {
        text: lines.join("\n"),
        data,
        exit_code: if healthy { 0 } else { 1 },
        silent: false,
        raw_stdout: false,
        raw_stderr: None,
    })
}

fn handle_doctor_repair(
    args: DoctorArgs,
    global: &GlobalOpts,
    now: Timestamp,
) -> Result<CommandOutput, CliError> {
    let (ws, config_error) = resolve_workspace_lenient_config(global)?;
    if !is_initialized_state_dir(&ws.state_dir) {
        return Err(CliError::Store(StoreError::NotInitialized(
            ws.state_dir.display().to_string(),
        )));
    }
    if let Some(cfg_err) = config_error {
        return Err(CliError::InvalidInput(format!(
            "cannot run `doctor --repair` while config.yaml is invalid: {}. Fix config.yaml and re-run `anvil-rs doctor`.",
            redact_text(&cfg_err.to_string())
        )));
    }

    let health = inspect_store_health_readonly(&ws.state_dir)?;
    if let Some(found) = health.db_schema_version
        && found > SCHEMA_VERSION
    {
        return Err(CliError::Store(StoreError::UnsupportedSchemaVersion {
            found,
            expected: SCHEMA_VERSION,
        }));
    }
    if let Some(ref interior_err) = health.log_interior_error {
        return Err(CliError::InvalidInput(format!(
            "cannot automatically repair non-tail event log corruption: {}. Restore from a verified backup with `anvil-rs snapshot restore <backup-dir>`.",
            redact_text(interior_err)
        )));
    }

    let replay_mismatch = if health.db_exists
        && health.db_schema_version == Some(SCHEMA_VERSION)
        && !health.log_tail_truncated
        && health.missing_events_count.is_none()
        && health.lagging_db_events_count.is_none()
    {
        match ReadOnlyStore::open(&ws.state_dir)
            .and_then(|mut ro| ro.verify_replay_equivalence_readonly())
        {
            Ok(report) => !report.matches,
            Err(_) => true,
        }
    } else {
        false
    };

    let mut planned_actions: Vec<String> = Vec::new();
    let mut planned_losses: Vec<String> = Vec::new();

    if health.log_tail_truncated {
        planned_actions.push(format!(
            "Quarantine truncated final line ({} byte(s) after seq={}) from events.jsonl into a 0600 side file.",
            health.log_tail_truncated_bytes, health.log_last_valid_seq
        ));
        planned_losses.push(format!(
            "Unfinished final log line ({} byte(s)) will be moved out of events.jsonl into a quarantine file.",
            health.log_tail_truncated_bytes
        ));
    }
    if !health.db_exists {
        planned_actions.push(format!(
            "Rebuild missing state.db from {} verified event(s) in events.jsonl.",
            health.log_valid_events
        ));
    } else if let Some(found) = health.db_schema_version
        && found > 0
        && found < SCHEMA_VERSION
    {
        planned_actions.push(format!(
            "Rebuild older state.db schema v{found} to v{SCHEMA_VERSION} from {} verified event(s) in events.jsonl.",
            health.log_valid_events
        ));
    } else if health.db_schema_version != Some(SCHEMA_VERSION) || health.db_head_seq.is_none() {
        planned_actions.push(format!(
            "Rebuild corrupted or uninitialized state.db projection from {} verified event(s) in events.jsonl.",
            health.log_valid_events
        ));
    } else if let Some(lagging) = health.lagging_db_events_count {
        planned_actions.push(format!(
            "Catch up lagging state.db by {lagging} event(s) from verified events.jsonl (up to seq={}).",
            health.log_last_valid_seq
        ));
    } else if let Some(missing) = health.missing_events_count {
        let start_seq = health
            .missing_events_start_seq
            .unwrap_or_else(|| health.log_last_valid_seq.saturating_add(1));
        let ts_note = health
            .missing_events_start_timestamp
            .as_deref()
            .map(|t| format!(" starting at {t}"))
            .unwrap_or_default();
        planned_actions.push(format!(
            "Reset and rebuild state.db from the {} verified event(s) in events.jsonl (head seq={}).",
            health.log_valid_events, health.log_last_valid_seq
        ));
        planned_losses.push(format!(
            "{missing} event(s) present in state.db starting at seq={start_seq}{ts_note} are missing from events.jsonl and will be dropped from state.db after backing up the originals."
        ));
    } else if replay_mismatch {
        planned_actions.push(format!(
            "Rebuild state.db from {} verified event(s) in events.jsonl to resolve projection mismatch.",
            health.log_valid_events
        ));
    }

    if planned_actions.is_empty() {
        let msg = "Workspace state is already healthy; no repair needed.".to_owned();
        return Ok(CommandOutput::ok(
            msg,
            json!({
                "repaired": false,
                "cancelled": false,
                "state_dir": ws.state_dir.display().to_string(),
                "actions": [],
                "losses": [],
            }),
        ));
    }

    let mut summary_lines = Vec::new();
    summary_lines.push("Planned repair actions:".to_owned());
    for action in &planned_actions {
        summary_lines.push(format!("  - {action}"));
    }
    if !planned_losses.is_empty() {
        summary_lines.push("Expected data losses (originals will be backed up first):".to_owned());
        for loss in &planned_losses {
            summary_lines.push(format!("  ! {loss}"));
        }
    }

    if !args.yes {
        let mut stderr = std::io::stderr();
        #[allow(
            clippy::let_underscore_must_use,
            reason = "best-effort interactive prompt write to stderr; confirmation still requires explicit stdin yes"
        )]
        let _ = writeln!(stderr, "{}", summary_lines.join("\n"));
        #[allow(
            clippy::let_underscore_must_use,
            reason = "best-effort interactive prompt write to stderr; confirmation still requires explicit stdin yes"
        )]
        let _ = write!(stderr, "Proceed with repair? [y/N]: ");
        #[allow(
            clippy::let_underscore_must_use,
            reason = "best-effort stderr flush before reading interactive repair confirmation"
        )]
        let _ = stderr.flush();

        let mut line = String::new();
        let stdin = std::io::stdin();
        let confirmed = stdin.lock().read_line(&mut line).ok().is_some_and(|n| {
            n > 0 && matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
        });
        if !confirmed {
            let cancel_text = format!(
                "{}\nRepair cancelled; zero files were modified.",
                summary_lines.join("\n")
            );
            return Ok(CommandOutput {
                text: cancel_text,
                data: json!({
                    "repaired": false,
                    "cancelled": true,
                    "state_dir": ws.state_dir.display().to_string(),
                    "actions": planned_actions,
                    "losses": planned_losses,
                }),
                exit_code: 1,
                silent: false,
                raw_stdout: false,
                raw_stderr: None,
            });
        }
    }

    // Backup + repair run atomically under `state.lock` inside `Store::repair_from_verified_log`.
    let report = Store::repair_from_verified_log(&ws.state_dir, now)?;
    let mut out_lines = Vec::new();
    out_lines.push(format!(
        "Backup created at: {}",
        report.backup_dir.display()
    ));
    out_lines.push(format!(
        "Repaired state.db from {} verified event(s) (head seq={}, state_sha256={}).",
        report.events_replayed, report.last_event_seq, report.state_sha256
    ));
    if let Some(ref qpath) = report.quarantined_path {
        out_lines.push(format!("Quarantined truncated tail: {}", qpath.display()));
    }

    Ok(CommandOutput::ok(
        out_lines.join("\n"),
        json!({
            "repaired": true,
            "cancelled": false,
            "state_dir": ws.state_dir.display().to_string(),
            "backup_dir": report.backup_dir.display().to_string(),
            "backed_up_files": report.backed_up_files,
            "events_replayed": report.events_replayed,
            "last_event_seq": report.last_event_seq,
            "last_event_id": report.last_event_id,
            "state_sha256": report.state_sha256,
            "quarantined_path": report.quarantined_path.map(|p| p.display().to_string()),
            "actions": planned_actions,
            "losses": planned_losses,
        }),
    ))
}

fn probe_head_parity(
    ro: Option<&ReadOnlyStore>,
    health: Option<&StoreHealthInspection>,
    findings: &mut Vec<DoctorFinding>,
) {
    if let Some(h) = health {
        if let Some(ref interior_err) = h.log_interior_error {
            findings.push(DoctorFinding::new(
                "head_parity",
                Severity::Error,
                format!(
                    "events.jsonl integrity error: {interior_err}. Next: run `anvil-rs snapshot restore <backup-dir>`."
                ),
                json!({
                    "error": redact_text(interior_err),
                    "next_command": "anvil-rs snapshot restore <backup-dir>",
                }),
            ));
            return;
        }
        if h.log_tail_truncated {
            findings.push(DoctorFinding::new(
                "head_parity",
                Severity::Error,
                format!(
                    "events.jsonl ends with an incomplete final line ({} byte(s) after seq={}). Next: run `anvil-rs doctor --repair`.",
                    h.log_tail_truncated_bytes, h.log_last_valid_seq
                ),
                json!({
                    "log_tail_truncated": true,
                    "truncated_tail_bytes": h.log_tail_truncated_bytes,
                    "log_last_valid_seq": h.log_last_valid_seq,
                    "db_head_seq": h.db_head_seq,
                    "next_command": "anvil-rs doctor --repair",
                }),
            ));
            return;
        }
        if let Some(missing) = h.missing_events_count {
            let start_seq = h
                .missing_events_start_seq
                .unwrap_or_else(|| h.log_last_valid_seq.saturating_add(1));
            let ts_note = h
                .missing_events_start_timestamp
                .as_deref()
                .map(|t| format!(" ({t})"))
                .unwrap_or_default();
            findings.push(DoctorFinding::new(
                "head_parity",
                Severity::Error,
                format!(
                    "events.jsonl is shorter than state.db: {missing} event(s) missing starting at seq={start_seq}{ts_note} (log seq={}, db seq={}). Next: run `anvil-rs doctor --repair` (will back up originals before resetting state.db to seq={}).",
                    h.log_last_valid_seq,
                    h.db_head_seq.unwrap_or(0),
                    h.log_last_valid_seq
                ),
                json!({
                    "missing_events_count": missing,
                    "missing_events_start_seq": start_seq,
                    "missing_events_start_timestamp": h.missing_events_start_timestamp,
                    "log_last_valid_seq": h.log_last_valid_seq,
                    "db_head_seq": h.db_head_seq,
                    "next_command": "anvil-rs doctor --repair",
                }),
            ));
            return;
        }
        if let Some(lagging) = h.lagging_db_events_count {
            findings.push(DoctorFinding::new(
                "head_parity",
                Severity::Error,
                format!(
                    "state.db lags behind verified events.jsonl by {lagging} event(s) (db seq={}, log seq={}). Next: run `anvil-rs doctor --repair`.",
                    h.db_head_seq.unwrap_or(0),
                    h.log_last_valid_seq
                ),
                json!({
                    "lagging_db_events_count": lagging,
                    "log_last_valid_seq": h.log_last_valid_seq,
                    "db_head_seq": h.db_head_seq,
                    "next_command": "anvil-rs doctor --repair",
                }),
            ));
            return;
        }
    }

    let Some(ro) = ro else {
        let (msg, detail) = match health {
            Some(h) => (
                format!(
                    "events.jsonl verified ({} event(s), head seq={}); skipped DB parity because state.db could not be opened read-only",
                    h.log_valid_events, h.log_last_valid_seq
                ),
                json!({
                    "skipped": true,
                    "log_valid_events": h.log_valid_events,
                    "log_last_valid_seq": h.log_last_valid_seq,
                }),
            ),
            None => (
                "skipped 'head_parity' probe because state.db could not be opened read-only"
                    .to_owned(),
                json!({ "skipped": true }),
            ),
        };
        findings.push(DoctorFinding::new(
            "head_parity",
            Severity::Info,
            msg,
            detail,
        ));
        return;
    };

    match ro.verify_head_parity_readonly() {
        Ok((seq, event_id)) => findings.push(DoctorFinding::new(
            "head_parity",
            Severity::Ok,
            format!("events.jsonl and state.db head match at seq={seq}"),
            json!({
                "last_event_seq": seq,
                "last_event_id": event_id,
            }),
        )),
        Err(err) => findings.push(DoctorFinding::new(
            "head_parity",
            Severity::Error,
            format!(
                "event log and SQLite projection head diverged: {err}. Next: run `anvil-rs doctor --repair`."
            ),
            json!({
                "error": redact_text(&err.to_string()),
                "next_command": "anvil-rs doctor --repair",
            }),
        )),
    }
}

fn probe_hooks(
    ws: &ResolvedWorkspace,
    doctor_notices: &[NoticeRecord],
    findings: &mut Vec<DoctorFinding>,
) {
    let claude_path = ws.repo_root.join(".claude").join("settings.json");
    let claude_connected = file_contains_anvil_hook(&claude_path);

    let home_dir = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .or_else(|| std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()))
        .map(PathBuf::from);
    let agy_connected = home_dir.as_ref().is_some_and(|h| {
        file_contains_anvil_hook(&h.join(".gemini").join("config").join("hooks.json"))
    });

    let last_hook_run_at = doctor_notices
        .iter()
        .filter(|n| n.source.starts_with("hook:"))
        .map(|n| n.last_seen_at.to_string())
        .max();

    let mut connected_names: Vec<&str> = Vec::new();
    if claude_connected {
        connected_names.push("claude");
    }
    if agy_connected {
        connected_names.push("antigravity");
    }

    let summary = if connected_names.is_empty() {
        "0 connected hook harness(es) (supported: claude, antigravity; unsupported: codex, pi)"
            .to_owned()
    } else {
        let last_note = last_hook_run_at
            .as_deref()
            .map(|t| format!("; last hook activity at {t}"))
            .unwrap_or_else(|| "; no hook activity recorded yet".to_owned());
        format!("connected hooks: {}{last_note}", connected_names.join(", "))
    };

    findings.push(DoctorFinding::new(
        "hooks",
        Severity::Ok,
        summary,
        json!({
            "connected": connected_names,
            "harnesses": {
                "claude": { "supported": true, "connected": claude_connected },
                "antigravity": { "supported": true, "connected": agy_connected },
                "codex": { "supported": false, "connected": false },
                "pi": { "supported": false, "connected": false },
            },
            "last_run_at": last_hook_run_at,
        }),
    ));
}

fn file_contains_anvil_hook(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    let Ok(raw) = read_bounded_utf8_with_limit(path, 512 * 1024) else {
        return false;
    };
    raw.contains("anvil-rs") && (raw.contains("hook pre-edit") || raw.contains("hook post-edit"))
}

fn probe_prd_readability(
    ro: &ReadOnlyStore,
    ws: &ResolvedWorkspace,
    findings: &mut Vec<DoctorFinding>,
) {
    let Ok(prds) = ro.list_prds() else {
        return;
    };
    let mut issues: Vec<Value> = Vec::new();
    let mut summaries: Vec<String> = Vec::new();

    for prd in &prds {
        if prd.status != PrdStatus::Approved || prd.material_sha256.is_none() {
            continue;
        }
        let managed_path = ws.managed_prd_path(&prd.prd_id);
        match fs::symlink_metadata(&managed_path) {
            Ok(meta) if meta.is_file() => {
                match read_bounded_utf8_with_limit(&managed_path, 4 * 1024 * 1024) {
                    Ok(raw) => {
                        let current_sha = sha256_hex(raw.as_bytes());
                        if current_sha != prd.content_sha256 {
                            summaries.push(format!("{} edited on disk", prd.prd_id));
                            issues.push(json!({
                                "prd_id": prd.prd_id,
                                "kind": "edited",
                                "path": managed_path.display().to_string(),
                            }));
                        }
                    }
                    Err(err) => {
                        summaries.push(format!("{} unreadable ({err})", prd.prd_id));
                        issues.push(json!({
                            "prd_id": prd.prd_id,
                            "kind": "unreadable",
                            "error": redact_text(&err.to_string()),
                        }));
                    }
                }
            }
            Ok(_) => {
                summaries.push(format!("{} is not a regular file", prd.prd_id));
                issues.push(json!({
                    "prd_id": prd.prd_id,
                    "kind": "unreadable",
                }));
            }
            Err(_) => {
                summaries.push(format!("{} missing on disk", prd.prd_id));
                issues.push(json!({
                    "prd_id": prd.prd_id,
                    "kind": "missing",
                    "path": managed_path.display().to_string(),
                }));
            }
        }
    }

    if issues.is_empty() {
        findings.push(DoctorFinding::new(
            "prd_readability",
            Severity::Ok,
            format!(
                "all approved PRD file(s) readable on disk ({} PRD(s) checked)",
                prds.len()
            ),
            json!({
                "checked_count": prds.len(),
                "issues": [],
            }),
        ));
    } else {
        findings.push(DoctorFinding::new(
            "prd_readability",
            Severity::Warning,
            format!(
                "approved PRD file issue(s): {}. Note: `anvil-rs packet` still requires the PRD file on disk. Next: restore the file and run `anvil-rs prd parse`.",
                summaries.join("; ")
            ),
            json!({
                "checked_count": prds.len(),
                "issues": issues,
                "packet_requires_disk_file": true,
                "next_command": "anvil-rs prd parse",
            }),
        ));
    }
}

fn probe_claims(ro: &ReadOnlyStore, now: Timestamp, findings: &mut Vec<DoctorFinding>) {
    match ro.list_active_claims() {
        Ok(active) => {
            let stale: Vec<Value> = active
                .iter()
                .filter(|c| now >= c.lease_expires_at || now >= c.max_expires_at)
                .map(|c| {
                    json!({
                        "claim_id": c.claim_id,
                        "task_id": c.task_id,
                        "holder": c.holder,
                        "lease_expires_at": c.lease_expires_at,
                        "max_expires_at": c.max_expires_at,
                    })
                })
                .collect();
            if stale.is_empty() {
                findings.push(DoctorFinding::new(
                    "claims",
                    Severity::Ok,
                    format!("{} active claim(s), 0 stale/expired", active.len()),
                    json!({
                        "active_count": active.len(),
                        "stale_count": 0,
                    }),
                ));
            } else {
                findings.push(DoctorFinding::new(
                    "claims",
                    Severity::Error,
                    format!(
                        "{} stale/expired active claim(s) detected out of {} active. A successful `anvil-rs claim <task>` automatically reaps eligible expired leases.",
                        stale.len(),
                        active.len()
                    ),
                    json!({
                        "active_count": active.len(),
                        "stale_count": stale.len(),
                        "stale_claims": stale,
                    }),
                ));
            }
        }
        Err(err) => findings.push(DoctorFinding::new(
            "claims",
            Severity::Error,
            format!("failed to read active claims: {err}"),
            json!({ "error": redact_text(&err.to_string()) }),
        )),
    }
}

fn probe_serve_catalog(findings: &mut Vec<DoctorFinding>) {
    let Ok(rust_home) = anvil_store::resolve_rust_home_dir_from_env() else {
        return;
    };
    let catalog_path = rust_home.join(anvil_mcp::serve_catalog::SERVE_CATALOG_FILENAME);
    if fs::symlink_metadata(&catalog_path).is_err() {
        return;
    }
    match anvil_server::workspaces::load_serve_catalog_with_quarantine(&catalog_path) {
        Ok(loaded) if loaded.quarantined.is_empty() => {
            findings.push(DoctorFinding::new(
                "serve_catalog",
                Severity::Ok,
                format!(
                    "serve-catalog.json valid ({} workspace(s), 0 quarantined)",
                    loaded.catalog.repositories.len()
                ),
                json!({
                    "healthy_repositories": loaded.catalog.repositories.len(),
                    "quarantined_count": 0,
                    "quarantined": [],
                }),
            ));
        }
        Ok(loaded) => {
            let summary = loaded
                .quarantined
                .iter()
                .map(|q| format!("{} '{}' ({})", q.kind, q.entry_id, q.reason))
                .collect::<Vec<_>>()
                .join("; ");
            let entries: Vec<Value> = loaded
                .quarantined
                .iter()
                .map(|q| {
                    json!({
                        "kind": q.kind,
                        "entry_id": q.entry_id,
                        "reason": q.reason,
                    })
                })
                .collect();
            findings.push(DoctorFinding::new(
                "serve_catalog",
                Severity::Warning,
                format!(
                    "quarantined {} malformed serve-catalog entry(ies) while keeping {} healthy workspace(s): {summary}",
                    loaded.quarantined.len(),
                    loaded.catalog.repositories.len(),
                ),
                json!({
                    "healthy_repositories": loaded.catalog.repositories.len(),
                    "quarantined_count": loaded.quarantined.len(),
                    "quarantined": entries,
                }),
            ));
        }
        Err(err) => {
            let safe_err = redact_text(&err.message);
            findings.push(DoctorFinding::new(
                "serve_catalog",
                Severity::Warning,
                format!("serve-catalog.json could not be loaded: {safe_err}"),
                json!({
                    "error": safe_err,
                }),
            ));
        }
    }
}

fn probe_reconciliation(
    ro: &mut ReadOnlyStore,
    ws: &ResolvedWorkspace,
    now: Timestamp,
    findings: &mut Vec<DoctorFinding>,
) {
    let snap = match ro.canonical_snapshot() {
        Ok(s) => s,
        Err(err) => {
            findings.push(DoctorFinding::new(
                "reconciliation",
                Severity::Error,
                format!("failed to snapshot state for drift probe: {err}"),
                json!({ "error": redact_text(&err.to_string()) }),
            ));
            return;
        }
    };

    let tasks: Vec<DriftTaskRef> = snap
        .document
        .tasks
        .iter()
        .map(|t| DriftTaskRef {
            id: t.task_id.clone(),
            status: t.status,
            likely_files: t.conflict_files.clone(),
        })
        .collect();
    let claims: Vec<DriftClaimRef> = snap
        .document
        .claims
        .iter()
        .map(|c| DriftClaimRef {
            claim_id: c.claim_id.clone(),
            task_id: c.task_id.clone(),
            status: c.status,
            lease_expires_at: c.lease_expires_at,
            branch: None,
            worktree_path: None,
        })
        .collect();

    let mut packet_task_ids = Vec::new();
    let packets_dir = ws.state_dir.join("packets");
    if let Ok(entries) = fs::read_dir(&packets_dir) {
        for entry in entries.flatten() {
            if !entry.file_type().is_ok_and(|ft| ft.is_file()) {
                continue;
            }
            if let Some(stem) = entry
                .path()
                .file_stem()
                .and_then(|s| s.to_str())
                .map(ToOwned::to_owned)
            {
                if let Ok(tid) = TaskId::new(&stem) {
                    packet_task_ids.push(tid);
                } else if let Some(existing) =
                    tasks.iter().find(|t| safe_task_filename(&t.id) == stem)
                {
                    packet_task_ids.push(existing.id.clone());
                } else if let Some((prefix, bare)) = stem.rsplit_once('-')
                    && let Ok(qualified) = TaskId::qualify(prefix, bare)
                {
                    packet_task_ids.push(qualified);
                }
            }
        }
    }

    let mut existing_files = BTreeSet::new();
    for task in &tasks {
        for rel in &task.likely_files {
            if ws.checkout_root.join(rel).exists() {
                existing_files.insert(rel.clone());
            }
        }
    }

    let report = diagnose_local_drift(&DriftInputs {
        as_of: now,
        tasks,
        claims,
        agent_branches: Vec::new(),
        git_worktrees: Vec::new(),
        packet_task_ids,
        existing_files,
    });

    let non_stale = report
        .discrepancies
        .iter()
        .filter(|d| d.kind != DriftKind::StaleClaim)
        .count();
    let severity = if non_stale > 0 {
        Severity::Warning
    } else {
        Severity::Ok
    };
    findings.push(DoctorFinding::new(
        "reconciliation",
        severity,
        format!(
            "local drift summary: {} total discrepancy(ies) ({} non-stale)",
            report.summary.total, non_stale
        ),
        json!({
            "total": report.summary.total,
            "non_stale": non_stale,
            "summary": report.summary,
        }),
    ));
}

fn probe_preflight(
    ro: &ReadOnlyStore,
    ws: &ResolvedWorkspace,
    explicit_prd: Option<&str>,
    findings: &mut Vec<DoctorFinding>,
) {
    let target_prd = resolve_preflight_prd_id(ro, explicit_prd);
    match target_prd {
        Ok(prd_id) => match resolve_prd_source_file(ws, &prd_id, None) {
            Ok(source_path) => match read_and_parse_prd_file(&source_path) {
                Ok((_raw, parsed)) => {
                    let readiness = assess_behavioral_readiness(&parsed);
                    findings.push(DoctorFinding::new(
                        "prd_parse",
                        Severity::Ok,
                        format!(
                            "PRD {prd_id} parsed cleanly ({} reqs, {} tasks, {} advisory readiness finding(s))",
                            parsed.requirements.len(),
                            parsed.tasks.len(),
                            readiness.findings.len(),
                        ),
                        json!({
                            "prd_id": prd_id,
                            "source_path": source_path.display().to_string(),
                            "requirement_count": parsed.requirements.len(),
                            "task_count": parsed.tasks.len(),
                            "advisory_readiness_findings": readiness.findings.len(),
                        }),
                    ));
                }
                Err(err) => findings.push(DoctorFinding::new(
                    "prd_parse",
                    Severity::Error,
                    format!("PRD {prd_id} parse failed: {err}"),
                    err.to_error_json(),
                )),
            },
            Err(err) => findings.push(DoctorFinding::new(
                "prd_parse",
                Severity::Info,
                format!("no managed/checkout PRD markdown source found for {prd_id}: {err}"),
                json!({ "prd_id": prd_id }),
            )),
        },
        Err(msg) => findings.push(DoctorFinding::new(
            "prd_parse",
            Severity::Info,
            msg,
            json!({ "skipped": true }),
        )),
    }
}

fn resolve_preflight_prd_id(
    ro: &ReadOnlyStore,
    explicit_prd: Option<&str>,
) -> Result<PrdId, String> {
    if let Some(raw) = explicit_prd.map(str::trim).filter(|s| !s.is_empty()) {
        return normalize_prd_input(raw).map_err(|e| e.to_string());
    }
    let prds = ro.list_prds().map_err(|e| e.to_string())?;
    if prds.len() == 1 {
        return Ok(prds[0].prd_id.clone());
    }
    if let Some(def) = prds.iter().find(|p| p.prd_id.as_str() == "PRD-default") {
        return Ok(def.prd_id.clone());
    }
    if prds.is_empty() {
        return PrdId::new("PRD-default").map_err(|e| e.to_string());
    }
    Err(format!(
        "multiple PRDs present; pass --prd <id> to check a specific PRD ({})",
        prds.iter()
            .map(|p| p.prd_id.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod wal_mount_tests {
    use super::*;

    #[test]
    fn classifies_local_unsafe_and_unknown_filesystems() {
        for local_fs in [
            "ext4",
            "EXT4",
            "xfs",
            "btrfs",
            "zfs",
            "tmpfs",
            "overlay",
            "overlayfs",
            "apfs",
        ] {
            assert_eq!(
                classify_wal_fs_type(local_fs),
                WalMountSafety::Local,
                "expected {local_fs} to classify as local"
            );
        }

        for unsafe_fs in [
            "nfs",
            "nfs4",
            "cifs",
            "smb",
            "smb3",
            "smbfs",
            "virtiofs",
            "VIRTIOFS",
            "9p",
            "fuse",
            "fuse.sshfs",
            "fuse.osxfs",
            "fuse.rclone",
            "fuseblk",
            "ceph",
            "glusterfs",
            "vboxsf",
            "drvfs",
        ] {
            assert_eq!(
                classify_wal_fs_type(unsafe_fs),
                WalMountSafety::Unsafe,
                "expected {unsafe_fs} to classify as unsafe"
            );
        }

        for unknown_fs in ["", "   ", "custom_mystery_fs", "squashfs", "erofs", "proc"] {
            assert_eq!(
                classify_wal_fs_type(unknown_fs),
                WalMountSafety::Unknown,
                "expected {unknown_fs:?} to classify as unknown"
            );
        }
    }

    #[test]
    fn parses_mountinfo_with_octal_escapes_component_boundaries_and_overmounts() {
        let raw = "\
22 1 252:0 / / rw,relatime shared:1 - ext4 /dev/root rw
30 22 0:40 / /mnt/store rw,relatime - ext4 /dev/vdb rw
31 22 0:41 / /mnt/store\\040space rw,relatime - virtiofs hostshare rw
32 22 0:42 / /mnt/store rw,relatime - nfs4 server:/export rw
33 22 0:43 / /mnt/store2 rw,relatime - xfs /dev/vdc rw
malformed line without separator
34 22 0:44 / relative/path rw - ext4 /dev/bad rw
";
        let entries = parse_mountinfo(raw);
        assert_eq!(entries.len(), 5);

        // Stacked overmount at `/mnt/store`: later `nfs4` overrides earlier `ext4`.
        let m_store =
            find_longest_mount_match(Path::new("/mnt/store/workspaces/p/.anvil-rs"), &entries)
                .expect("match /mnt/store");
        assert_eq!(m_store.fs_type, "nfs4");
        assert_eq!(m_store.mount_point, Path::new("/mnt/store"));

        // Component boundary: `/mnt/store2` must NOT match `/mnt/store`!
        let m_store2 = find_longest_mount_match(Path::new("/mnt/store2/state"), &entries)
            .expect("match /mnt/store2");
        assert_eq!(m_store2.fs_type, "xfs");
        assert_eq!(m_store2.mount_point, Path::new("/mnt/store2"));

        // Octal-escaped space `\040` decodes to `" "` and matches cleanly.
        let m_space =
            find_longest_mount_match(Path::new("/mnt/store space/repo/.anvil-rs"), &entries)
                .expect("match /mnt/store space");
        assert_eq!(m_space.fs_type, "virtiofs");
        assert_eq!(m_space.mount_point, Path::new("/mnt/store space"));
    }

    #[test]
    fn unescape_preserves_invalid_or_out_of_range_octal_sequences() {
        assert_eq!(
            unescape_mountinfo_field("/a\\040b\\134c\\011d"),
            "/a b\\c\td"
        );
        assert_eq!(unescape_mountinfo_field("/a\\777b\\99z"), "/a\\777b\\99z");
    }

    #[test]
    fn parse_macos_mount_output_handles_apfs_spaces_source_with_on_and_fails_closed() {
        let raw = "\
/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
/dev/disk3s5 on /System/Volumes/Data (apfs, local, journaled, nobrowse)
//user@host/Work on NAS on /Volumes/Shared Drive (smbfs, nodev, nosuid)
map auto_home on /System/Volumes/Data/home (autofs, automounted, nobrowse)
";
        let entries = parse_macos_mount_output(raw).expect("valid macOS mount table");
        assert_eq!(entries.len(), 4);

        let data = find_longest_mount_match(
            Path::new("/System/Volumes/Data/Users/dev/project/.anvil-rs"),
            &entries,
        )
        .expect("match /System/Volumes/Data");
        assert_eq!(data.fs_type, "apfs");
        assert_eq!(classify_wal_fs_type(&data.fs_type), WalMountSafety::Local);

        let smb = find_longest_mount_match(Path::new("/Volumes/Shared Drive/repo"), &entries)
            .expect("match /Volumes/Shared Drive");
        assert_eq!(smb.fs_type, "smbfs");
        assert_eq!(classify_wal_fs_type(&smb.fs_type), WalMountSafety::Unsafe);

        let root = find_longest_mount_match(Path::new("/private/var/folders/tmp"), &entries)
            .expect("match /");
        assert_eq!(root.fs_type, "apfs");
        assert_eq!(classify_wal_fs_type(&root.fs_type), WalMountSafety::Local);

        // Unparseable or relative lines must fail closed instead of silently falling back to `/`.
        assert!(parse_macos_mount_output("malformed line without parens\n").is_err());
        assert!(parse_macos_mount_output("/dev/bad on relative/path (apfs, local)\n").is_err());
        assert!(parse_macos_mount_output("/dev/bad on /mnt/x (, local)\n").is_err());
    }

    #[test]
    fn windows_wal_mount_drive_extraction_and_fsutil_parsing_fail_closed() {
        assert_eq!(
            extract_windows_drive_root(Path::new(r"C:\Users\dev\.anvil-rs")),
            Some("C:".to_owned())
        );
        assert_eq!(
            extract_windows_drive_root(Path::new(r"\\?\d:\work\state")),
            Some("D:".to_owned())
        );
        assert_eq!(
            extract_windows_drive_root(Path::new(r"\\fileserver\share\state")),
            None
        );
        assert_eq!(
            extract_windows_drive_root(Path::new(r"\\?\UNC\fileserver\share\state")),
            None
        );
        assert_eq!(
            extract_windows_drive_root(Path::new(r"\\?\Volume{01234567}\state")),
            None
        );
        assert_eq!(extract_windows_drive_root(Path::new("/tmp/state")), None);

        assert_eq!(
            parse_windows_drive_type_output("C:", "C: - Fixed Drive\r\n")
                .expect("fixed drive output must parse"),
            (WalMountSafety::Local, "windows-fixed".to_owned())
        );
        assert_eq!(
            parse_windows_drive_type_output("Z:", "Z: - Remote/Network Drive\r\n")
                .expect("network drive output must parse"),
            (WalMountSafety::Unsafe, "windows-network".to_owned())
        );
        for unverified in [
            "E: - Removable Drive\r\n",
            "R: - Ram Disk\r\n",
            "D: - CD-ROM Drive\r\n",
            "Q: - No such Root Directory\r\n",
            "X: - Unknown Drive\r\n",
        ] {
            let (safety, _) = parse_windows_drive_type_output("X:", unverified)
                .expect("unverified drive output must parse");
            assert_eq!(safety, WalMountSafety::Unknown, "input={unverified:?}");
        }
        assert!(parse_windows_drive_type_output("C:", "").is_err());
        assert!(parse_windows_drive_type_output("C:", "malformed output").is_err());

        // Locale-independent .NET DriveType integer parser (F2 fallback for non-English Windows).
        assert_eq!(
            parse_windows_dotnet_drive_type("C:", "3\r\n").expect("Fixed=3"),
            (WalMountSafety::Local, "windows-fixed".to_owned())
        );
        assert_eq!(
            parse_windows_dotnet_drive_type("Z:", "4\r\n").expect("Network=4"),
            (WalMountSafety::Unsafe, "windows-network".to_owned())
        );
        for (code, expected_label) in [
            ("0", "windows-unknown"),
            ("1", "windows-no-root-directory"),
            ("2", "windows-removable"),
            ("5", "windows-cdrom"),
            ("6", "windows-ram"),
        ] {
            assert_eq!(
                parse_windows_dotnet_drive_type("X:", code).expect("known DriveType code"),
                (WalMountSafety::Unknown, expected_label.to_owned())
            );
        }
        assert!(parse_windows_dotnet_drive_type("C:", "").is_err());
        assert!(parse_windows_dotnet_drive_type("C:", "not-an-int").is_err());

        // Verified System32 binary resolution rejects empty/relative roots and missing binaries (F1).
        let fake_win = tempfile::tempdir().expect("create fake windows root");
        let fake_sys32 = fake_win.path().join("System32");
        fs::create_dir_all(&fake_sys32).expect("mkdir System32");
        let fake_fsutil = fake_sys32.join("fsutil.exe");
        fs::write(&fake_fsutil, b"stub").expect("write fake fsutil");
        assert_eq!(
            resolve_windows_system32_binary_in(&["fsutil.exe"], |_| None),
            None
        );
        assert_eq!(
            resolve_windows_system32_binary_in(&["fsutil.exe"], |k| (k == "SystemRoot")
                .then(|| std::ffi::OsString::from(""))),
            None
        );
        assert_eq!(
            resolve_windows_system32_binary_in(&["fsutil.exe"], |k| (k == "SystemRoot")
                .then(|| std::ffi::OsString::from("relative/windows"))),
            None
        );
        assert_eq!(
            resolve_windows_system32_binary_in(&["fsutil.exe"], |k| match k {
                "SystemRoot" => Some(std::ffi::OsString::from("")),
                "WINDIR" => Some(fake_win.path().as_os_str().to_os_string()),
                _ => None,
            }),
            Some(fake_fsutil)
        );

        #[cfg(windows)]
        {
            for unc in [
                r"\\fileserver\share\anvil-state",
                r"\\?\UNC\fileserver\share\anvil-state",
            ] {
                let report = inspect_windows_state_wal_mount(Path::new(unc));
                assert_eq!(
                    report.status,
                    WalMountSafety::Unsafe,
                    "UNC path `{unc}` must classify as Unsafe"
                );
            }
            let tmp = tempfile::tempdir().expect("create windows tempdir");
            let local_report = inspect_windows_state_wal_mount(tmp.path());
            assert_eq!(
                local_report.status,
                WalMountSafety::Local,
                "local Windows tempdir must classify as Local: {local_report:?}"
            );
        }
    }
}
