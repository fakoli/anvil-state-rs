//! Strictly read-only one-shot health diagnostics (`anvil-rs doctor`, `R017`, `T013`).
//!
//! Probes `state_db` (`SQLITE_OPEN_READ_ONLY`), bounded `config.yaml`, active/stale claims,
//! `events.jsonl` head parity, full in-memory `replay` equivalence, and local `reconciliation`
//! drift without ever mutating `state.db`, `events.jsonl`, or acquiring `state.lock`.
//! Exits `0` when healthy (`worst_severity != "error"`), or `1` when any ERROR finding exists.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use anvil_core::{
    ConfigError, DriftClaimRef, DriftInputs, DriftKind, DriftTaskRef, PrdId, TaskId, Timestamp,
    assess_behavioral_readiness, diagnose_local_drift, inspect_doctor_notices, redact_json_value,
    redact_text,
};
use anvil_store::{
    EVENTS_LOG_FILENAME, ReadOnlyStore, SCHEMA_VERSION, STATE_DB_FILENAME, StoreError,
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

const PROC_MOUNTINFO_PATH: &str = "/proc/self/mountinfo";
pub(crate) const MOUNTINFO_PATH_ENV: &str = "ANVIL_RS_MOUNTINFO_PATH";
const MAX_MOUNTINFO_BYTES: usize = 1024 * 1024;
const UNSAFE_WAL_MOUNT_REMEDIATION: &str = "Move Anvil state to a local POSIX filesystem or container-owned named volume (for example ANVIL_RS_HOME=/var/lib/anvil on a Docker named volume). To override for a single writable web invocation only without persisting the exemption, pass --allow-unsafe-wal-mount.";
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
/// Uses Linux `/proc/self/mountinfo` (or a validated regular non-symlink `ANVIL_RS_MOUNTINFO_PATH`
/// override for deterministic testing). Missing, unreadable, or malformed mount inspection
/// returns [`WalMountSafety::Unknown`] so writable startup fails closed without an explicit override.
pub(crate) fn inspect_state_wal_mount(state_dir: &Path) -> WalMountReport {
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

    let mountinfo_raw = match read_mountinfo_text() {
        Ok(text) => text,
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

    let entries = parse_mountinfo(&mountinfo_raw);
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
    if let Ok(canonical) = fs::canonicalize(&abs) {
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
        if let Ok(mut canonical_parent) = fs::canonicalize(parent) {
            for seg in missing_segments.into_iter().rev() {
                canonical_parent.push(seg);
            }
            return Ok(canonical_parent);
        }
        cursor = parent;
    }
}

fn read_mountinfo_text() -> Result<String, String> {
    if let Some(raw_override) = std::env::var_os(MOUNTINFO_PATH_ENV).filter(|v| !v.is_empty()) {
        let path = PathBuf::from(raw_override);
        validate_mountinfo_override_path(&path)?;
        return read_bounded_utf8_with_limit(&path, MAX_MOUNTINFO_BYTES)
            .map_err(|err| format!("mountinfo override could not be read safely: {err}"));
    }
    read_bounded_utf8_with_limit(Path::new(PROC_MOUNTINFO_PATH), MAX_MOUNTINFO_BYTES)
        .map_err(|err| format!("mount inspection unavailable ({PROC_MOUNTINFO_PATH}): {err}"))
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
        if !mount_point.is_absolute() {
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

/// Run read-only health diagnosis across state, config, claims, parity, replay, and drift.
pub fn handle_doctor(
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

    let mut findings = Vec::new();
    let db_path = ws.state_dir.join(STATE_DB_FILENAME);
    let events_path = ws.state_dir.join(EVENTS_LOG_FILENAME);

    // 1. Config probe (always runs even if DB has issues).
    match config_error {
        None => findings.push(DoctorFinding::new(
            "config",
            Severity::Ok,
            format!(
                "config valid (lease={}s, timeout={}s, strict_gate={})",
                ws.config.default_lease_secs,
                ws.config.max_command_timeout_secs,
                ws.config.evidence_gate.strict_evidence_gate,
            ),
            json!({
                "default_lease_secs": ws.config.default_lease_secs,
                "max_command_timeout_secs": ws.config.max_command_timeout_secs,
                "strict_evidence_gate": ws.config.evidence_gate.strict_evidence_gate,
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
                format!("config.yaml failed to load; defaults used for diagnosis: {err_msg}"),
                json!({
                    "error": err_msg,
                    "security_violation": is_security_violation,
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
                format!("notices.jsonl could not be inspected: {msg}"),
                json!({ "error": msg }),
            ));
            Vec::new()
        }
    };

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
                _ => None,
            };
            findings.push(DoctorFinding::new(
                "state_db",
                Severity::Error,
                format!("state.db read-only check failed: {err}"),
                json!({
                    "expected_schema_version": SCHEMA_VERSION,
                    "found_schema_version": found_schema,
                    "error": redact_text(&err.to_string()),
                }),
            ));
        }
    }

    if let Some(mut ro) = ro_opt {
        // 3. Active & stale claim probe (strictly read-only: NEVER reaps).
        probe_claims(&ro, now, &mut findings);

        // 4. Head parity probe (`events.jsonl` vs `state.db`).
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
                format!("event log and SQLite projection head diverged: {err}"),
                json!({ "error": redact_text(&err.to_string()) }),
            )),
        }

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
                    "replay canonical snapshot mismatch (live={} vs replayed={})",
                    report.live_state_sha256, report.replayed_state_sha256
                ),
                serde_json::to_value(report)?,
            )),
            Err(err) => findings.push(DoctorFinding::new(
                "replay",
                Severity::Error,
                format!("replay verification failed: {err}"),
                json!({ "error": redact_text(&err.to_string()) }),
            )),
        }

        // 6. Local reconciliation drift summary (read-only).
        probe_reconciliation(&mut ro, &ws, now, &mut findings);

        // 7. Additive `--preflight` probes.
        if args.preflight {
            probe_preflight(&ro, &ws, global.prd.as_deref(), &mut findings);
        }
    } else {
        for skipped in ["claims", "head_parity", "replay", "reconciliation"] {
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

    let keys_dir = ws
        .config
        .keys_dir
        .clone()
        .unwrap_or_else(|| ws.state_dir.join("keys"));
    let trust_path = ws
        .config
        .trust_list_path
        .clone()
        .unwrap_or_else(|| ws.state_dir.join("trusted_reviewers.txt"));
    let has_key = Path::new(&keys_dir).join("ed25519.pem").is_file();
    let has_trust = trust_path.is_file();
    findings.push(DoctorFinding::new(
        "keys_and_trust",
        Severity::Info,
        format!("signing key present={has_key}, trust list present={has_trust}"),
        json!({
            "keys_dir": keys_dir.display().to_string(),
            "signing_key_present": has_key,
            "trust_list_path": trust_path.display().to_string(),
            "trust_list_present": has_trust,
        }),
    ));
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
}
