//! Symlink-safe global YAML settings reader and validation helpers.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path};

use anvil_core::{
    AnvilConfig, DEFAULT_LEASE_SECS, DEFAULT_MAX_COMMAND_TIMEOUT_SECS, MAX_CONFIG_BYTES,
    canonical_json_bytes, contains_secret_literal, parse_bounded_yaml_default, redact_text,
    sha256_hex,
};
use anvil_protocol::v2::{API_V2_VERSION, GlobalSettingsResponseV2};
use serde::{Deserialize, Serialize};

use crate::error::ApiError;

/// Default filename for Web UI settings under the isolated Rust home (`$ANVIL_RS_HOME/web-settings.yaml`).
pub const WEB_SETTINGS_FILENAME: &str = "web-settings.yaml";

/// Read-only web defaults. Project configuration is managed separately.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StoredGlobalSettings {
    pub default_lease_secs: u64,
    pub max_command_timeout_secs: u64,
}

impl Default for StoredGlobalSettings {
    fn default() -> Self {
        Self {
            default_lease_secs: DEFAULT_LEASE_SECS,
            max_command_timeout_secs: DEFAULT_MAX_COMMAND_TIMEOUT_SECS,
        }
    }
}

impl StoredGlobalSettings {
    /// Compute deterministic 64-hex SHA-256 digest of the canonical settings state.
    pub fn config_digest(&self, exists: bool) -> Result<String, ApiError> {
        #[derive(Serialize)]
        struct DigestEnvelope<'a> {
            exists: bool,
            settings: &'a StoredGlobalSettings,
        }
        let bytes = canonical_json_bytes(&DigestEnvelope {
            exists,
            settings: self,
        })
        .map_err(|e| ApiError::bad_gateway("settings_digest_failed", e.to_string(), &[]))?;
        Ok(sha256_hex(&bytes))
    }

    /// Convert to frozen API v2 response DTO.
    pub fn to_response(&self, exists: bool) -> Result<GlobalSettingsResponseV2, ApiError> {
        let config_digest = self.config_digest(exists)?;
        Ok(GlobalSettingsResponseV2 {
            api_version: API_V2_VERSION.to_owned(),
            exists,
            writable: false,
            default_lease_secs: self.default_lease_secs,
            max_command_timeout_secs: self.max_command_timeout_secs,
            config_digest,
        })
    }
}

/// Refuse empty/control-char paths, `..` traversal, and symlink traversal on the target path
/// and all existing ancestor directories (allowing only standard depth-1 Unix OS root symlinks
/// such as `/var -> /private/var`, `/tmp -> /private/tmp`, and `/etc -> /private/etc`).
pub fn ensure_no_symlink_target(target: &Path) -> Result<(), ApiError> {
    if anvil_store::path_has_legacy_dot_anvil_component(target) {
        return Err(ApiError::bad_request(
            "invalid_path",
            "Refusing a legacy `.anvil` configuration or state path.",
        ));
    }
    let raw_text = target.to_string_lossy();
    if raw_text.trim().is_empty() {
        return Err(ApiError::bad_request(
            "invalid_path",
            "Configuration or state path cannot be empty.",
        ));
    }
    if raw_text
        .chars()
        .any(|c| c.is_control() || is_bidi_control(c))
    {
        return Err(ApiError::bad_request(
            "invalid_path",
            "Configuration or state path cannot contain control characters.",
        ));
    }
    if target
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(ApiError::bad_request(
            "invalid_path",
            "Parent directory traversal is forbidden.",
        ));
    }

    let mut prefix = std::path::PathBuf::new();
    let mut normal_depth: usize = 0;
    let total_normals = target
        .components()
        .filter(|c| matches!(c, Component::Normal(_)))
        .count();

    for comp in target.components() {
        prefix.push(comp);
        if !matches!(comp, Component::Normal(_)) {
            continue;
        }
        normal_depth += 1;
        let is_final = normal_depth == total_normals;
        // On Unix (notably macOS), depth-1 OS directories like `/var`, `/tmp`, `/etc`
        // may be system symlinks to `/private/*`. Every deeper ancestor and the final
        // target itself MUST never be a symlink.
        if !is_final && normal_depth == 1 && anvil_store::is_system_directory_alias(&prefix) {
            continue;
        }
        match fs::symlink_metadata(&prefix) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(ApiError::bad_request(
                    "symlink_refused",
                    if is_final {
                        "Refusing to access symlinked configuration or state path."
                    } else {
                        "Refusing to traverse symlinked ancestor configuration directory."
                    },
                ));
            }
            Ok(meta) if !is_final && !meta.is_dir() => {
                return Err(ApiError::bad_request(
                    "invalid_path",
                    "Refusing to traverse non-directory ancestor configuration path.",
                ));
            }
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => break,
            Err(err) => {
                return Err(ApiError::bad_gateway(
                    "io_error",
                    err.to_string(),
                    &[target],
                ));
            }
        }
    }
    Ok(())
}

/// Refuse symlinks on every component of `relative` under `base_dir` (including `base_dir` itself).
pub fn ensure_no_symlink_under(base_dir: &Path, relative: &Path) -> Result<(), ApiError> {
    if relative
        .components()
        .any(|comp| !matches!(comp, Component::Normal(_) | Component::CurDir))
    {
        return Err(ApiError::bad_request(
            "invalid_path",
            "Unsafe relative path component.",
        ));
    }
    ensure_no_symlink_target(&base_dir.join(relative))
}

/// Load global settings YAML strictly symlink-safely (`O_NOFOLLOW`, bounded bytes).
pub fn load_global_settings(path: &Path) -> Result<(StoredGlobalSettings, bool), ApiError> {
    ensure_no_symlink_target(path)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);

    let mut file = match opts.open(path) {
        Ok(f) => f,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Ok((StoredGlobalSettings::default(), false));
        }
        Err(err) => {
            #[cfg(unix)]
            if err.raw_os_error() == Some(libc::ELOOP) {
                return Err(ApiError::bad_request(
                    "symlink_refused",
                    "Refusing to read symlinked settings file.",
                ));
            }
            return Err(ApiError::bad_gateway(
                "settings_read_failed",
                err.to_string(),
                &[path],
            ));
        }
    };

    let meta = file
        .metadata()
        .map_err(|e| ApiError::bad_gateway("settings_read_failed", e.to_string(), &[path]))?;
    if !meta.is_file() {
        return Err(ApiError::bad_request(
            "invalid_settings_path",
            "Settings path must be a regular file.",
        ));
    }
    if meta.len() > MAX_CONFIG_BYTES as u64 {
        return Err(ApiError::bad_gateway(
            "settings_too_large",
            "Settings file exceeds configured size limit.",
            &[path],
        ));
    }

    let mut buf = Vec::with_capacity(
        usize::try_from(meta.len())
            .unwrap_or(0)
            .min(MAX_CONFIG_BYTES),
    );
    std::io::Read::by_ref(&mut file)
        .take((MAX_CONFIG_BYTES as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| ApiError::bad_gateway("settings_read_failed", e.to_string(), &[path]))?;
    if buf.len() > MAX_CONFIG_BYTES {
        return Err(ApiError::bad_gateway(
            "settings_too_large",
            "Settings file exceeds configured size limit.",
            &[path],
        ));
    }
    let text = String::from_utf8(buf).map_err(|_| {
        ApiError::bad_gateway(
            "settings_parse_failed",
            "Settings file is not valid UTF-8.",
            &[path],
        )
    })?;
    if text.trim().is_empty() {
        return Ok((StoredGlobalSettings::default(), true));
    }
    let parsed: StoredGlobalSettings = parse_bounded_yaml_default(&text)
        .map_err(|e| ApiError::bad_gateway("settings_parse_failed", e.to_string(), &[path]))?;
    AnvilConfig {
        default_lease_secs: parsed.default_lease_secs,
        max_command_timeout_secs: parsed.max_command_timeout_secs,
        ..AnvilConfig::default()
    }
    .validate()
    .map_err(|error| ApiError::bad_gateway("settings_invalid", error.to_string(), &[path]))?;
    Ok((parsed, true))
}

fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Reject secret literals, AWS key IDs, PEM markers, and any control/bidi characters on single-line fields.
pub fn reject_secret_or_control(value: &str, field: &str) -> Result<(), ApiError> {
    if value.chars().any(|c| c.is_control() || is_bidi_control(c)) {
        return Err(ApiError::bad_request(
            "invalid_request",
            format!("{field} cannot contain control characters."),
        ));
    }
    if contains_secret_literal(value)
        || redact_text(value) != value
        || value.contains("PRIVATE KEY-----")
        || contains_aws_key_id(value)
    {
        return Err(ApiError::bad_request(
            "secret_literal_forbidden",
            format!("{field} cannot contain a secret or credential value."),
        ));
    }
    Ok(())
}

/// Reject secret literals, AWS key IDs, PEM markers, bidi overrides, and non-whitespace control
/// characters on multi-line fields (`description`, `note`), permitting `\n`, `\r`, and `\t`.
pub fn reject_secret_or_control_multiline(value: &str, field: &str) -> Result<(), ApiError> {
    if value
        .chars()
        .any(|c| is_bidi_control(c) || (c.is_control() && !matches!(c, '\n' | '\r' | '\t')))
    {
        return Err(ApiError::bad_request(
            "invalid_request",
            format!("{field} cannot contain control characters."),
        ));
    }
    if contains_secret_literal(value)
        || redact_text(value) != value
        || value.contains("PRIVATE KEY-----")
        || contains_aws_key_id(value)
    {
        return Err(ApiError::bad_request(
            "secret_literal_forbidden",
            format!("{field} cannot contain a secret or credential value."),
        ));
    }
    Ok(())
}

fn contains_aws_key_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() < 20 {
        return false;
    }
    for i in 0..=bytes.len() - 20 {
        let prefix = &bytes[i..i + 4];
        if (prefix == b"AKIA" || prefix == b"ASIA" || prefix == b"AROA" || prefix == b"AIDA")
            && bytes[i + 4..i + 20]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn web_settings_reject_retired_keys_at_their_source_line() -> Result<(), std::io::Error> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join(WEB_SETTINGS_FILENAME);
        for setting in [
            "llm_provider",
            "score_ceiling",
            "auto_expand",
            "default_actor",
        ] {
            let text =
                format!("# {setting}: ignored\ndefault_lease_secs: 900\n'{setting}': null\n");
            fs::write(&path, &text)?;
            assert!(matches!(load_global_settings(&path), Err(error)
                if error.code == "settings_parse_failed"
                && error.message.contains(setting)
                && error.message.contains("line 3")
            ));
            assert_eq!(fs::read_to_string(&path)?, text);
        }
        Ok(())
    }

    #[test]
    fn web_settings_enforce_project_lease_and_timeout_bounds() -> Result<(), std::io::Error> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join(WEB_SETTINGS_FILENAME);
        for text in ["default_lease_secs: 59", "max_command_timeout_secs: 3601"] {
            fs::write(&path, text)?;
            assert!(matches!(load_global_settings(&path), Err(error)
                if error.code == "settings_invalid"
            ));
        }
        fs::write(&path, "default_lease_secs: 60")?;
        assert!(matches!(
            load_global_settings(&path),
            Ok((
                StoredGlobalSettings {
                    default_lease_secs: 60,
                    max_command_timeout_secs: DEFAULT_MAX_COMMAND_TIMEOUT_SECS,
                },
                true
            ))
        ));
        Ok(())
    }
}
