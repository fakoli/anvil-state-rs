//! Symlink-safe global YAML settings reader/writer with secret-literal refusal and CAS digests.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path};

use anvil_core::{
    ActorId, MAX_CONFIG_BYTES, canonical_json_bytes, contains_secret_literal,
    parse_bounded_yaml_default, redact_text, sha256_hex,
};
use anvil_protocol::v2::{
    API_V2_VERSION, ClearableSettingFieldV2, GlobalSettingsResponseV2, LlmProviderNameV2,
    LlmReasoningEffortV2, LlmTierNameV2, SettingsUpdatePreviewRequestV2,
};
use serde::{Deserialize, Serialize};

use crate::error::ApiError;

/// Default filename for Web UI settings under the isolated Rust home (`$ANVIL_RS_HOME/web-settings.yaml`).
pub const WEB_SETTINGS_FILENAME: &str = "web-settings.yaml";

const FORBIDDEN_MODEL_PREFIXES: &[&str] = &[
    "gemini-api:",
    "blade:",
    "evergreen:",
    "beyond-api:",
    "http:",
    "https:",
];

/// Persisted global YAML settings document (strictly secret-free).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredGlobalSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm_provider: Option<LlmProviderNameV2>,
    #[serde(default)]
    pub llm_allow_api: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm_tier: Option<LlmTierNameV2>,
    #[serde(default = "default_reasoning_effort")]
    pub llm_reasoning_effort: LlmReasoningEffortV2,
    #[serde(default = "default_true")]
    pub auto_expand: bool,
    #[serde(default = "default_expand_threshold")]
    pub auto_expand_threshold: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score_ceiling: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_actor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bedrock_region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bedrock_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_api_key_env: Option<String>,
}

const fn default_reasoning_effort() -> LlmReasoningEffortV2 {
    LlmReasoningEffortV2::Medium
}

const fn default_true() -> bool {
    true
}

const fn default_expand_threshold() -> u64 {
    4
}

impl Default for StoredGlobalSettings {
    fn default() -> Self {
        Self {
            llm_provider: None,
            llm_allow_api: false,
            llm_model: None,
            llm_tier: None,
            llm_reasoning_effort: LlmReasoningEffortV2::Medium,
            auto_expand: true,
            auto_expand_threshold: 4,
            score_ceiling: None,
            default_actor: None,
            bedrock_region: None,
            bedrock_profile: None,
            custom_base_url: None,
            custom_api_key_env: None,
        }
    }
}

impl StoredGlobalSettings {
    /// Compute deterministic 64-hex SHA-256 CAS digest of the canonical settings state.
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
    pub fn to_response(
        &self,
        exists: bool,
        writable: bool,
    ) -> Result<GlobalSettingsResponseV2, ApiError> {
        let config_digest = self.config_digest(exists)?;
        Ok(GlobalSettingsResponseV2 {
            api_version: API_V2_VERSION.to_owned(),
            exists,
            writable,
            llm_provider: self.llm_provider,
            llm_allow_api: self.llm_allow_api,
            llm_model: self.llm_model.clone(),
            llm_tier: self.llm_tier,
            llm_reasoning_effort: self.llm_reasoning_effort,
            auto_expand: self.auto_expand,
            auto_expand_threshold: self.auto_expand_threshold,
            score_ceiling: self.score_ceiling,
            default_actor: self.default_actor.clone(),
            bedrock_region: self.bedrock_region.clone(),
            bedrock_profile: self.bedrock_profile.clone(),
            custom_base_url: self.custom_base_url.clone(),
            custom_api_key_env: self.custom_api_key_env.clone(),
            config_digest,
        })
    }
}

/// Refuse empty/control-char paths, `..` traversal, and symlink traversal on the target path
/// and all existing ancestor directories (allowing only standard depth-1 Unix OS root symlinks
/// such as `/var -> /private/var`, `/tmp -> /private/tmp`, and `/etc -> /private/etc`).
pub fn ensure_no_symlink_target(target: &Path) -> Result<(), ApiError> {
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
    let is_abs = target.is_absolute();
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
        if is_abs && !is_final && normal_depth == 1 {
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
    if let Ok(meta) = fs::symlink_metadata(base_dir)
        && meta.file_type().is_symlink()
    {
        return Err(ApiError::bad_request(
            "symlink_refused",
            "Refusing to access symlinked state directory.",
        ));
    }
    let mut cur = base_dir.to_path_buf();
    for comp in relative.components() {
        match comp {
            Component::Normal(part) => {
                cur.push(part);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        return Err(ApiError::bad_request(
                            "symlink_refused",
                            "Refusing to access symlinked state path.",
                        ));
                    }
                    Ok(_) => {}
                    Err(err) if err.kind() == ErrorKind::NotFound => break,
                    Err(err) => {
                        return Err(ApiError::bad_gateway(
                            "io_error",
                            err.to_string(),
                            &[base_dir],
                        ));
                    }
                }
            }
            Component::CurDir => {}
            _ => {
                return Err(ApiError::bad_request(
                    "invalid_path",
                    "Unsafe relative path component.",
                ));
            }
        }
    }
    Ok(())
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
    if let Err(err) = validate_stored_settings_invariants(&parsed) {
        if err.code == "secret_literal_forbidden" {
            return Err(ApiError::bad_gateway(
                "settings_secret_rejected",
                "Global settings file contains a disallowed secret or credential literal.",
                &[path],
            ));
        }
        return Err(ApiError::bad_gateway(
            "settings_invalid",
            err.message,
            &[path],
        ));
    }
    Ok((parsed, true))
}

/// Atomically persist global settings YAML via `serde-saphyr` + `O_NOFOLLOW` temp file + `rename`.
pub fn save_global_settings(path: &Path, settings: &StoredGlobalSettings) -> Result<(), ApiError> {
    ensure_no_symlink_target(path)?;
    // Defense-in-depth: re-verify zero secrets exist in serialized settings.
    validate_stored_settings_invariants(settings)?;

    let parent = path.parent().ok_or_else(|| {
        ApiError::bad_request(
            "invalid_settings_path",
            "Settings path has no parent directory.",
        )
    })?;
    fs::create_dir_all(parent)
        .map_err(|e| ApiError::bad_gateway("settings_write_failed", e.to_string(), &[path]))?;
    ensure_no_symlink_target(path)?;

    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(ApiError::bad_request(
            "symlink_refused",
            "Refusing to overwrite symlink or non-regular settings path.",
        ));
    }

    let yaml = serde_saphyr::to_string(settings)
        .map_err(|e| ApiError::bad_gateway("settings_serialize_failed", e.to_string(), &[path]))?;
    if yaml.len() > MAX_CONFIG_BYTES {
        return Err(ApiError::bad_request(
            "settings_too_large",
            "Serialized settings exceed maximum size limit.",
        ));
    }

    let mut rand_bytes = [0u8; 12];
    getrandom::fill(&mut rand_bytes).map_err(|e| {
        ApiError::bad_gateway("csprng_failed", format!("CSPRNG error: {e}"), &[path])
    })?;
    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(WEB_SETTINGS_FILENAME),
        hex::encode(rand_bytes)
    );
    let tmp_path = parent.join(tmp_name);

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);

    let mut tmp_file = opts
        .open(&tmp_path)
        .map_err(|e| ApiError::bad_gateway("settings_write_failed", e.to_string(), &[path]))?;
    let write_res = (|| -> std::io::Result<()> {
        tmp_file.write_all(yaml.as_bytes())?;
        tmp_file.sync_all()?;
        Ok(())
    })();
    drop(tmp_file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(ApiError::bad_gateway(
            "settings_write_failed",
            err.to_string(),
            &[path],
        ));
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(ApiError::bad_gateway(
            "settings_write_failed",
            err.to_string(),
            &[path],
        ));
    }
    #[cfg(unix)]
    if let Ok(dir) = fs::File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Reject any string value carrying control chars, PEM blocks, AWS key IDs, or secret literals.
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

fn validate_env_var_name(value: &str) -> Result<(), ApiError> {
    reject_secret_or_control(value, "custom_api_key_env")?;
    let bytes = value.as_bytes();
    let valid = !bytes.is_empty()
        && bytes.len() <= 128
        && (bytes[0].is_ascii_uppercase() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_');
    if !valid {
        return Err(ApiError::bad_request(
            "invalid_request",
            "custom_api_key_env must be an uppercase environment variable name (^[A-Z_][A-Z0-9_]{0,127}$), never a literal API key.",
        ));
    }
    Ok(())
}

fn validate_custom_base_url(raw: &str) -> Result<(), ApiError> {
    reject_secret_or_control(raw, "custom_base_url")?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 || trimmed.chars().any(char::is_whitespace) {
        return Err(ApiError::bad_request(
            "invalid_request",
            "custom_base_url must be a compact URL (1..=512 chars) without whitespace.",
        ));
    }
    let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(ApiError::bad_request(
            "invalid_request",
            "custom_base_url must use https:// or loopback http://127.0.0.1.",
        ));
    };
    if rest.contains('?') || rest.contains('#') {
        return Err(ApiError::bad_request(
            "invalid_request",
            "custom_base_url cannot include query parameters or fragments.",
        ));
    }
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return Err(ApiError::bad_request(
            "secret_literal_forbidden",
            "custom_base_url must include a valid host and cannot contain embedded credentials.",
        ));
    }
    let (host, port_opt) = match authority.rsplit_once(':') {
        Some((h, p)) => {
            if h.is_empty() || h.contains(':') {
                return Err(ApiError::bad_request(
                    "invalid_request",
                    "custom_base_url contains a malformed host.",
                ));
            }
            let port = p.parse::<u16>().map_err(|_| {
                ApiError::bad_request(
                    "invalid_request",
                    "custom_base_url contains an invalid port.",
                )
            })?;
            if port == 0 {
                return Err(ApiError::bad_request(
                    "invalid_request",
                    "custom_base_url port cannot be 0.",
                ));
            }
            (h, Some(port))
        }
        None => (authority, None),
    };
    let _ = port_opt;
    let valid_host = !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.contains("..")
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    if !valid_host {
        return Err(ApiError::bad_request(
            "invalid_request",
            "custom_base_url contains an invalid hostname.",
        ));
    }
    if !is_https && host != "127.0.0.1" {
        return Err(ApiError::bad_request(
            "invalid_request",
            "Non-HTTPS custom_base_url is permitted only for 127.0.0.1.",
        ));
    }
    Ok(())
}

fn validate_model_id(raw: &str) -> Result<(), ApiError> {
    reject_secret_or_control(raw, "llm_model")?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return Err(ApiError::bad_request(
            "invalid_request",
            "llm_model must be between 1 and 256 characters.",
        ));
    }
    let lower = trimmed.to_ascii_lowercase();
    if FORBIDDEN_MODEL_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        return Err(ApiError::bad_request(
            "invalid_request",
            "llm_model uses a disallowed URI or provider prefix.",
        ));
    }
    Ok(())
}

fn validate_short_field(raw: &str, field: &str, max_len: usize) -> Result<(), ApiError> {
    reject_secret_or_control(raw, field)?;
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > max_len {
        return Err(ApiError::bad_request(
            "invalid_request",
            format!("{field} must be between 1 and {max_len} characters."),
        ));
    }
    Ok(())
}

fn validate_stored_settings_invariants(settings: &StoredGlobalSettings) -> Result<(), ApiError> {
    if let Some(ref model) = settings.llm_model {
        validate_model_id(model)?;
    }
    if !(1..=5).contains(&settings.auto_expand_threshold) {
        return Err(ApiError::bad_request(
            "invalid_request",
            "auto_expand_threshold must be between 1 and 5.",
        ));
    }
    if let Some(ceiling) = settings.score_ceiling
        && !(1..=5).contains(&ceiling)
    {
        return Err(ApiError::bad_request(
            "invalid_request",
            "score_ceiling must be between 1 and 5.",
        ));
    }
    if let Some(ref actor) = settings.default_actor {
        reject_secret_or_control(actor, "default_actor")?;
        ActorId::new(actor.clone())
            .map_err(|e| ApiError::bad_request("invalid_request", e.to_string()))?;
    }
    if let Some(ref region) = settings.bedrock_region {
        validate_short_field(region, "bedrock_region", 128)?;
    }
    if let Some(ref profile) = settings.bedrock_profile {
        validate_short_field(profile, "bedrock_profile", 128)?;
    }
    if let Some(ref url) = settings.custom_base_url {
        validate_custom_base_url(url)?;
    }
    if let Some(ref env_var) = settings.custom_api_key_env {
        validate_env_var_name(env_var)?;
    }
    Ok(())
}

/// Validate an incoming [`SettingsUpdatePreviewRequestV2`] and compute the resulting
/// [`StoredGlobalSettings`] plus sorted changed key names.
pub fn validate_and_apply_settings_patch(
    current: &StoredGlobalSettings,
    req: &SettingsUpdatePreviewRequestV2,
) -> Result<(StoredGlobalSettings, Vec<String>), ApiError> {
    if req.clear_fields.len() > 16 {
        return Err(ApiError::bad_request(
            "invalid_request",
            "clear_fields cannot exceed 16 items.",
        ));
    }
    if let Some(ref model) = req.llm_model {
        validate_model_id(model)?;
    }
    if let Some(threshold) = req.auto_expand_threshold
        && !(1..=5).contains(&threshold)
    {
        return Err(ApiError::bad_request(
            "invalid_request",
            "auto_expand_threshold must be between 1 and 5.",
        ));
    }
    if let Some(ceiling) = req.score_ceiling
        && !(1..=5).contains(&ceiling)
    {
        return Err(ApiError::bad_request(
            "invalid_request",
            "score_ceiling must be between 1 and 5.",
        ));
    }
    if let Some(ref actor) = req.default_actor {
        reject_secret_or_control(actor, "default_actor")?;
        ActorId::new(actor.clone())
            .map_err(|e| ApiError::bad_request("invalid_request", e.to_string()))?;
    }
    if let Some(ref region) = req.bedrock_region {
        validate_short_field(region, "bedrock_region", 128)?;
    }
    if let Some(ref profile) = req.bedrock_profile {
        validate_short_field(profile, "bedrock_profile", 128)?;
    }
    if let Some(ref url) = req.custom_base_url {
        validate_custom_base_url(url)?;
    }
    if let Some(ref env_var) = req.custom_api_key_env {
        validate_env_var_name(env_var)?;
    }

    let mut next = current.clone();
    let mut touched = BTreeSet::new();

    if let Some(v) = req.llm_provider {
        next.llm_provider = Some(v);
        touched.insert("llm_provider".to_owned());
    }
    if let Some(v) = req.llm_allow_api {
        next.llm_allow_api = v;
        touched.insert("llm_allow_api".to_owned());
    }
    if let Some(ref v) = req.llm_model {
        next.llm_model = Some(v.trim().to_owned());
        touched.insert("llm_model".to_owned());
    }
    if let Some(v) = req.llm_tier {
        next.llm_tier = Some(v);
        touched.insert("llm_tier".to_owned());
    }
    if let Some(v) = req.llm_reasoning_effort {
        next.llm_reasoning_effort = v;
        touched.insert("llm_reasoning_effort".to_owned());
    }
    if let Some(v) = req.auto_expand {
        next.auto_expand = v;
        touched.insert("auto_expand".to_owned());
    }
    if let Some(v) = req.auto_expand_threshold {
        next.auto_expand_threshold = v;
        touched.insert("auto_expand_threshold".to_owned());
    }
    if let Some(v) = req.score_ceiling {
        next.score_ceiling = Some(v);
        touched.insert("score_ceiling".to_owned());
    }
    if let Some(ref v) = req.default_actor {
        next.default_actor = Some(v.trim().to_owned());
        touched.insert("default_actor".to_owned());
    }
    if let Some(ref v) = req.bedrock_region {
        next.bedrock_region = Some(v.trim().to_owned());
        touched.insert("bedrock_region".to_owned());
    }
    if let Some(ref v) = req.bedrock_profile {
        next.bedrock_profile = Some(v.trim().to_owned());
        touched.insert("bedrock_profile".to_owned());
    }
    if let Some(ref v) = req.custom_base_url {
        next.custom_base_url = Some(v.trim().to_owned());
        touched.insert("custom_base_url".to_owned());
    }
    if let Some(ref v) = req.custom_api_key_env {
        next.custom_api_key_env = Some(v.trim().to_owned());
        touched.insert("custom_api_key_env".to_owned());
    }

    for clear in &req.clear_fields {
        match clear {
            ClearableSettingFieldV2::LlmProvider => {
                next.llm_provider = None;
                touched.insert("llm_provider".to_owned());
            }
            ClearableSettingFieldV2::LlmModel => {
                next.llm_model = None;
                touched.insert("llm_model".to_owned());
            }
            ClearableSettingFieldV2::LlmTier => {
                next.llm_tier = None;
                touched.insert("llm_tier".to_owned());
            }
            ClearableSettingFieldV2::ScoreCeiling => {
                next.score_ceiling = None;
                touched.insert("score_ceiling".to_owned());
            }
            ClearableSettingFieldV2::DefaultActor => {
                next.default_actor = None;
                touched.insert("default_actor".to_owned());
            }
            ClearableSettingFieldV2::BedrockRegion => {
                next.bedrock_region = None;
                touched.insert("bedrock_region".to_owned());
            }
            ClearableSettingFieldV2::BedrockProfile => {
                next.bedrock_profile = None;
                touched.insert("bedrock_profile".to_owned());
            }
            ClearableSettingFieldV2::CustomBaseUrl => {
                next.custom_base_url = None;
                touched.insert("custom_base_url".to_owned());
            }
            ClearableSettingFieldV2::CustomApiKeyEnv => {
                next.custom_api_key_env = None;
                touched.insert("custom_api_key_env".to_owned());
            }
        }
    }

    if touched.is_empty() {
        return Err(ApiError::bad_request(
            "invalid_request",
            "Settings update must change or clear at least one setting field.",
        ));
    }

    validate_stored_settings_invariants(&next)?;
    Ok((next, touched.into_iter().collect()))
}
