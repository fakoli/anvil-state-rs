//! Zero-cost validated domain identifiers and safe conflict-path normalization.

use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize};

use crate::error::CoreError;

macro_rules! define_validated_id {
    (
        $(#[$meta:meta])*
        pub struct $name:ident;
        kind = $kind:literal;
        validator = $validator:ident;
    ) => {
        $(#[$meta])*
        #[repr(transparent)]
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            /// Validate and construct a new identifier.
            pub fn new(value: impl Into<String>) -> Result<Self, CoreError> {
                let s = value.into();
                $validator(&s).map_err(|reason| CoreError::InvalidId {
                    kind: $kind,
                    value: s.clone(),
                    reason,
                })?;
                Ok(Self(s))
            }

            /// Borrow the underlying validated string slice.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl Borrow<str> for $name {
            fn borrow(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl FromStr for $name {
            type Err = CoreError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::new(s)
            }
        }

        impl TryFrom<&str> for $name {
            type Error = CoreError;

            fn try_from(value: &str) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }

        impl TryFrom<String> for $name {
            type Error = CoreError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: Deserializer<'de>,
            {
                let raw = String::deserialize(deserializer)?;
                Self::new(raw).map_err(serde::de::Error::custom)
            }
        }
    };
}

define_validated_id! {
    /// Validated lowercase project identifier (`^[a-z0-9][a-z0-9_-]{0,63}$`).
    pub struct ProjectId;
    kind = "ProjectId";
    validator = validate_project_id;
}

define_validated_id! {
    /// Validated PRD identifier (`^PRD-[A-Za-z0-9][A-Za-z0-9._-]{0,59}$`, no trailing `.`, no `..`).
    ///
    /// Supports dotted slugs such as `PRD-v0.5-cutover` while keeping dot and dash distinct
    /// (`PRD-v0.5-cutover` != `PRD-v0-5-cutover`) and rejecting leading/trailing dots or `..`.
    pub struct PrdId;
    kind = "PrdId";
    validator = validate_prd_id;
}

define_validated_id! {
    /// Validated Task identifier (`^([A-Za-z0-9][A-Za-z0-9._-]{0,63}:)?T[0-9]{3,9}(\.[0-9]{1,4}){0,4}$`,
    /// with no trailing `.` or `..` in the PRD prefix).
    ///
    /// Supports both bare task IDs (`T001`, `T014.3`) and PRD-qualified task IDs
    /// (`v0.5-cutover:T001`, `feature-x:T001`, `default:T001`, `PRD-v0.5-cutover:T001`).
    pub struct TaskId;
    kind = "TaskId";
    validator = validate_task_id;
}

impl TaskId {
    /// Public task ID prefix for the built-in unplanned list.
    pub const SMALL_LIST: &'static str = "small";

    /// Return the optional PRD partition prefix before `':'` (for example, `"feature-x"` for
    /// `"feature-x:T001"`), or `None` for bare task IDs like `"T001"`.
    #[must_use]
    pub fn prd_prefix(&self) -> Option<&str> {
        self.0.split_once(':').map(|(prefix, _)| prefix)
    }

    /// Return the bare task ID suffix (`"T001"` for both `"T001"` and `"feature-x:T001"`).
    #[must_use]
    pub fn bare_part(&self) -> &str {
        self.0
            .split_once(':')
            .map_or(self.0.as_str(), |(_, bare)| bare)
    }

    /// Construct a PRD-qualified `TaskId` from a validated prefix slug and bare task ID.
    pub fn qualify(prd_prefix: &str, bare_task_id: &str) -> Result<Self, CoreError> {
        Self::new(format!("{prd_prefix}:{bare_task_id}"))
    }
}

define_validated_id! {
    /// Validated Claim identifier (`^CLM-[A-Za-z0-9][A-Za-z0-9_-]{0,59}$`).
    pub struct ClaimId;
    kind = "ClaimId";
    validator = validate_claim_id;
}

define_validated_id! {
    /// Validated content-addressed Event identifier (`^E-[a-f0-9]{12,64}$`).
    pub struct EventId;
    kind = "EventId";
    validator = validate_event_id;
}

define_validated_id! {
    /// Validated Proof identifier (`^PRF-[A-Za-z0-9][A-Za-z0-9_-]{0,59}$`).
    pub struct ProofId;
    kind = "ProofId";
    validator = validate_proof_id;
}

define_validated_id! {
    /// Validated Actor identifier (`1..=128` safe printable ASCII, no path traversal or whitespace).
    pub struct ActorId;
    kind = "ActorId";
    validator = validate_actor_id;
}

define_validated_id! {
    /// Validated canonical satellite host identifier (`^[a-z0-9][a-z0-9._-]{0,63}$`, no `..`,
    /// no trailing `.`, no path separators, no `localhost`, and no embedded secrets; `R002`).
    pub struct HostId;
    kind = "HostId";
    validator = validate_host_id;
}

impl HostId {
    /// Normalize a raw machine hostname/label into a validated lowercase [`HostId`].
    ///
    /// Trims surrounding whitespace and lowercases ASCII letters before applying strict
    /// [`HostId::new`] validation (still rejecting path separators, `..`, `localhost`,
    /// control characters, or embedded secrets fail-closed).
    pub fn normalize(raw: &str) -> Result<Self, CoreError> {
        Self::new(raw.trim().to_ascii_lowercase())
    }
}

/// Validate an optional host platform label (`os` or `arch`, `1..=32` lowercase `[a-z0-9_-]`).
pub fn validate_host_platform_label(kind: &'static str, raw: &str) -> Result<String, CoreError> {
    if raw.is_empty() || raw.len() > 32 {
        return Err(CoreError::InvalidId {
            kind,
            value: raw.to_owned(),
            reason: "must be 1..=32 characters",
        });
    }
    let mut bytes = raw.bytes();
    let Some(first) = bytes.next() else {
        return Err(CoreError::InvalidId {
            kind,
            value: raw.to_owned(),
            reason: "cannot be empty",
        });
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err(CoreError::InvalidId {
            kind,
            value: raw.to_owned(),
            reason: "must start with lowercase ASCII alphanumeric",
        });
    }
    if !bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-') {
        return Err(CoreError::InvalidId {
            kind,
            value: raw.to_owned(),
            reason: "may only contain lowercase ASCII alphanumeric, '_', or '-'",
        });
    }
    Ok(raw.to_owned())
}

/// Optional additive satellite-host attribution recorded on claims, attempts, and proof
/// submissions (`v0.7-central-hub:T003`, `R002`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostAttribution {
    /// Canonical satellite host identifier, when recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<HostId>,
    /// Optional operating system label (for example, `"linux"`, `"macos"`, `"windows"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    /// Optional CPU architecture label (for example, `"x86_64"`, `"aarch64"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
}

impl HostAttribution {
    /// Construct a validated [`HostAttribution`] from optional host, OS, and architecture fields.
    pub fn new(
        host_id: Option<HostId>,
        os: Option<String>,
        arch: Option<String>,
    ) -> Result<Self, CoreError> {
        let attribution = Self { host_id, os, arch };
        attribution.validate()?;
        Ok(attribution)
    }

    /// Construct a [`HostAttribution`] for `host_id` tagged with the current binary's `os`/`arch`.
    pub fn for_current_platform(host_id: HostId) -> Result<Self, CoreError> {
        Self::new(
            Some(host_id),
            Some(std::env::consts::OS.to_ascii_lowercase()),
            Some(std::env::consts::ARCH.to_ascii_lowercase()),
        )
    }

    /// Returns `true` when no attribution fields are populated.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.host_id.is_none() && self.os.is_none() && self.arch.is_none()
    }

    /// Validate all populated fields fail-closed.
    pub fn validate(&self) -> Result<(), CoreError> {
        if let Some(ref os) = self.os {
            let _ = validate_host_platform_label("HostOs", os)?;
        }
        if let Some(ref arch) = self.arch {
            let _ = validate_host_platform_label("HostArch", arch)?;
        }
        Ok(())
    }
}

fn validate_prefixed_slug(s: &str, prefix: &str, max_suffix: usize) -> Result<(), &'static str> {
    let Some(suffix) = s.strip_prefix(prefix) else {
        return Err("missing required prefix");
    };
    if suffix.is_empty() || suffix.len() > max_suffix {
        return Err("suffix length out of bounds");
    }
    let mut bytes = suffix.bytes();
    let Some(first) = bytes.next() else {
        return Err("suffix cannot be empty");
    };
    if !first.is_ascii_alphanumeric() {
        return Err("suffix must start with ASCII alphanumeric");
    }
    if !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err("suffix may only contain ASCII alphanumeric, '-', or '_'");
    }
    Ok(())
}

fn validate_project_id(s: &str) -> Result<(), &'static str> {
    if s.is_empty() || s.len() > 64 {
        return Err("length must be 1..=64");
    }
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return Err("cannot be empty");
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err("must start with lowercase ASCII alphanumeric");
    }
    if !bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_') {
        return Err("may only contain lowercase ASCII alphanumeric, '-', or '_'");
    }
    Ok(())
}

fn validate_host_id(s: &str) -> Result<(), &'static str> {
    if s.is_empty() || s.len() > 64 {
        return Err("length must be 1..=64");
    }
    if s.contains('/') || s.contains('\\') || s.contains(':') || s.contains('@') {
        return Err("must not contain filesystem path, URI, or userinfo separators");
    }
    if s.contains("..") || s.ends_with('.') {
        return Err("must not contain '..' or end with '.'");
    }
    if s == "localhost" || s.ends_with(".localhost") {
        return Err("must not use forbidden 'localhost' identifier");
    }
    if s.chars().any(|c| c.is_control() || is_bidi_control(c)) {
        return Err("must not contain control or bidi characters");
    }
    if crate::redact::contains_secret_literal(s) {
        return Err("must not contain embedded secret literals");
    }
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return Err("cannot be empty");
    };
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err("must start with lowercase ASCII alphanumeric");
    }
    if !bytes
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err("may only contain lowercase ASCII alphanumeric, '-', '_', or '.'");
    }
    Ok(())
}

fn validate_prd_slug(slug: &str, max_len: usize) -> Result<(), &'static str> {
    if slug.is_empty() || slug.len() > max_len {
        return Err("PRD slug length out of bounds");
    }
    let bytes = slug.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err("PRD slug must start with ASCII alphanumeric");
    }
    if bytes[bytes.len() - 1] == b'.' {
        return Err("PRD slug cannot end with '.'");
    }
    if slug.contains("..") {
        return Err("PRD slug cannot contain adjacent dots '..'");
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err("PRD slug may only contain ASCII alphanumeric, '-', '_', or '.'");
    }
    Ok(())
}

fn validate_prd_id(s: &str) -> Result<(), &'static str> {
    let Some(rest) = s.strip_prefix("PRD-") else {
        return Err("missing required 'PRD-' prefix");
    };
    validate_prd_slug(rest, 60)
}

fn validate_bare_task_id(s: &str) -> Result<(), &'static str> {
    let Some(rest) = s.strip_prefix('T') else {
        return Err("must start with 'T'");
    };
    let mut parts = rest.split('.');
    let Some(root) = parts.next() else {
        return Err("missing numeric root after 'T'");
    };
    if !(3..=9).contains(&root.len()) || !root.bytes().all(|b| b.is_ascii_digit()) {
        return Err("must have 3..=9 ASCII digits after 'T'");
    }

    let mut depth = 0usize;
    for seg in parts {
        depth += 1;
        if depth > 4 {
            return Err("subtask nesting depth exceeds 4");
        }
        if !(1..=4).contains(&seg.len()) || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return Err("each subtask segment must contain 1..=4 ASCII digits");
        }
    }
    Ok(())
}

fn validate_task_id(s: &str) -> Result<(), &'static str> {
    if let Some((prefix, bare)) = s.split_once(':') {
        if let Some(rest) = prefix.strip_prefix("PRD-") {
            validate_prd_slug(rest, 60)?;
        } else {
            validate_prd_slug(prefix, 64)?;
        }
        validate_bare_task_id(bare)
    } else {
        validate_bare_task_id(s)
    }
}

fn validate_claim_id(s: &str) -> Result<(), &'static str> {
    validate_prefixed_slug(s, "CLM-", 60)
}

fn validate_event_id(s: &str) -> Result<(), &'static str> {
    let Some(hex_part) = s.strip_prefix("E-") else {
        return Err("must start with 'E-'");
    };
    if !(12..=64).contains(&hex_part.len()) {
        return Err("must contain 12..=64 lowercase hex chars after 'E-'");
    }
    if !hex_part
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("must contain only lowercase hex chars after 'E-'");
    }
    Ok(())
}

fn validate_proof_id(s: &str) -> Result<(), &'static str> {
    validate_prefixed_slug(s, "PRF-", 60)
}

fn validate_actor_id(s: &str) -> Result<(), &'static str> {
    if s.is_empty() || s.len() > 128 {
        return Err("length must be 1..=128");
    }
    if s.contains("..") {
        return Err("path traversal is forbidden");
    }
    for seg in s.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err("empty or dot path segments are forbidden");
        }
    }
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return Err("cannot be empty");
    };
    if !first.is_ascii_alphanumeric() {
        return Err("must start with ASCII alphanumeric");
    }
    if !bytes
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'@' | b'/' | b'-'))
    {
        return Err("contains forbidden character or whitespace");
    }
    Ok(())
}

fn has_drive_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Maximum byte length of a validated workspace or remote-host display label.
pub const MAX_WORKSPACE_LABEL_BYTES: usize = 256;

/// Returns `true` for Unicode bidirectional formatting/override control characters
/// (`U+061C`, `U+200E`..=`U+200F`, `U+202A`..=`U+202E`, `U+2066`..=`U+2069`).
#[must_use]
pub const fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Validate a workspace or remote-host display label (`1..=256` bytes after trimming,
/// no control characters, no Unicode bidi controls including `U+061C`, and no disallowed
/// secret literals including AWS key-ID shapes).
///
/// Errors never echo the rejected raw input.
pub fn validate_workspace_label(raw: &str) -> Result<String, CoreError> {
    if raw.chars().any(char::is_control) {
        return Err(CoreError::InvalidWorkspaceLabel {
            kind: crate::error::WorkspaceLabelViolation::ControlChars,
            reason: "cannot contain control characters",
        });
    }
    if raw.chars().any(is_bidi_control) {
        return Err(CoreError::InvalidWorkspaceLabel {
            kind: crate::error::WorkspaceLabelViolation::BidiControl,
            reason: "cannot contain bidirectional control characters",
        });
    }
    if crate::redact::contains_disallowed_secret_input(raw) {
        return Err(CoreError::InvalidWorkspaceLabel {
            kind: crate::error::WorkspaceLabelViolation::SecretLiteral,
            reason: "cannot contain secret literals",
        });
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_WORKSPACE_LABEL_BYTES {
        return Err(CoreError::InvalidWorkspaceLabel {
            kind: crate::error::WorkspaceLabelViolation::InvalidLength,
            reason: "length must be 1..=256 bytes",
        });
    }
    Ok(trimmed.to_owned())
}

/// Normalize and validate a repository-relative conflict-group file path without filesystem I/O.
pub fn normalize_conflict_path(raw: &str) -> Result<String, CoreError> {
    let fail = |reason: &'static str| CoreError::InvalidConflictPath {
        path: raw.to_owned(),
        reason,
    };

    if raw.is_empty() || raw.trim().is_empty() {
        return Err(fail("path cannot be empty or whitespace-only"));
    }
    if raw.len() > 512 {
        return Err(fail("path exceeds 512 bytes"));
    }
    if raw
        .chars()
        .any(|c| c == '\0' || c.is_control() || is_bidi_control(c))
    {
        return Err(fail(
            "path contains NUL, control, or bidi override character",
        ));
    }
    if raw.contains('\\') {
        return Err(fail("backslashes are forbidden; use forward slashes"));
    }
    if raw.starts_with('/') {
        return Err(fail("absolute paths are forbidden"));
    }
    if raw.ends_with('/') {
        return Err(fail("trailing slash is forbidden for file paths"));
    }
    if has_drive_prefix(raw) {
        return Err(fail("drive-prefixed paths are forbidden"));
    }

    let mut segments = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg.trim().is_empty() {
            return Err(fail("path segment cannot be whitespace-only"));
        }
        if seg == ".." {
            return Err(fail("parent directory traversal ('..') is forbidden"));
        }
        segments.push(seg);
    }

    let Some(first) = segments.first() else {
        return Err(fail("path resolves to empty repository root"));
    };
    if has_drive_prefix(first) {
        return Err(fail("drive-prefixed paths are forbidden"));
    }

    Ok(segments.join("/"))
}

/// Whether two normalized repository paths are identical or one contains the other.
/// Match whole components, so `src` covers `src/lib.rs` but never `src2/lib.rs`.
#[must_use]
pub fn claim_paths_overlap(left: &str, right: &str) -> bool {
    let (shorter, longer) = if left.len() <= right.len() {
        (left, right)
    } else {
        (right, left)
    };
    longer
        .strip_prefix(shorter)
        .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with('/'))
}

/// Group direct reservations with their enclosing folders, excluding unrelated
/// siblings. Keys are normalized repository paths, values are task identifiers.
pub fn overlapping_path_owners<Id: Clone + Ord>(
    reservations: &BTreeMap<String, BTreeSet<Id>>,
) -> impl Iterator<Item = (&str, BTreeSet<Id>)> {
    reservations.iter().filter_map(|(file, direct)| {
        let mut owners = direct.clone();
        let mut ancestor = file.as_str();
        while let Some((parent, _)) = ancestor.rsplit_once('/') {
            if let Some(tasks) = reservations.get(parent) {
                owners.extend(tasks.iter().cloned());
            }
            ancestor = parent;
        }
        (owners.len() > 1).then_some((file.as_str(), owners))
    })
}
