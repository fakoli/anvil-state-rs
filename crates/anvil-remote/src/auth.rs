//! Redacted Bearer API-key secret wrapper and restricted-permission key-file loader (`R005`, `R011`).

use std::ffi::OsString;
use std::fmt;
use std::fs::OpenOptions;
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::error::RemoteError;
use anvil_core::ConfigLayer;

/// Environment variable for operator-configured Hub server origin URL.
pub const HUB_SERVER_ENV: &str = "ANVIL_RS_SERVER";
/// Environment variable for operator-configured Hub Bearer API key.
pub const HUB_API_KEY_ENV: &str = "ANVIL_RS_API_KEY";
/// Environment variable for operator-configured Hub Bearer API key file path.
pub const HUB_API_KEY_FILE_ENV: &str = "ANVIL_RS_API_KEY_FILE";

/// Maximum permitted API key file size (`4 KiB`).
pub const DEFAULT_MAX_API_KEY_FILE_BYTES: usize = 4096;

/// Redacted Hub Bearer API-key secret wrapper.
///
/// `Debug` always prints `HubApiKey("[REDACTED]")` and `Display` is intentionally omitted so
/// literal credentials never leak into logs, error envelopes, or panic output.
#[derive(Clone, PartialEq, Eq)]
pub struct HubApiKey {
    // Only operator resolution can select a keyless client. The transport limits it to loopback.
    secret: Option<String>,
}

impl fmt::Debug for HubApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HubApiKey(\"[REDACTED]\")")
    }
}

impl HubApiKey {
    /// Construct a validated [`HubApiKey`] from an in-memory string (e.g., env or keyring handle).
    ///
    /// Rejects empty tokens, whitespace/control characters, non-ASCII bytes, and tokens longer
    /// than [`DEFAULT_MAX_API_KEY_FILE_BYTES`].
    pub fn new(raw: impl Into<String>) -> Result<Self, RemoteError> {
        let raw = raw.into();
        if raw.is_empty() || raw.len() > DEFAULT_MAX_API_KEY_FILE_BYTES {
            return Err(RemoteError::InvalidApiKey {
                reason: format!(
                    "Hub API key must be 1..={DEFAULT_MAX_API_KEY_FILE_BYTES} printable ASCII characters."
                ),
            });
        }
        if !raw.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
            return Err(RemoteError::InvalidApiKey {
                reason: "Hub API key must contain only visible ASCII characters without whitespace or control characters.".to_owned(),
            });
        }
        Ok(Self { secret: Some(raw) })
    }

    /// Resolve CLI and stdio credentials in the same order, using operator settings only.
    /// A configured but unreadable credential is always an error.
    pub fn from_operator(
        key_file: Option<&Path>,
        config: &ConfigLayer,
        lookup: impl Fn(&str) -> Option<OsString>,
    ) -> Result<Self, RemoteError> {
        if let Some(path) = key_file {
            return Self::from_file(path);
        }
        if let Some(path) = lookup(HUB_API_KEY_FILE_ENV).filter(|value| !value.is_empty()) {
            return Self::from_file(Path::new(&path));
        }
        let default_key = lookup(HUB_API_KEY_ENV);
        if let Some(value) = default_key.as_deref()
            && !value.to_string_lossy().trim().is_empty()
        {
            return Self::new(value.to_string_lossy().trim());
        }
        if let Some(configured) = &config.api_key_file {
            let path = configured.trim();
            if let Some(rest) = path.strip_prefix("~/").or_else(|| path.strip_prefix("~\\"))
                && let Some(home) = lookup("HOME")
                    .or_else(|| lookup("USERPROFILE"))
                    .filter(|v| !v.is_empty())
            {
                return Self::from_file(&PathBuf::from(home).join(rest));
            }
            return Self::from_file(Path::new(path));
        }
        if let Some(name) = config.api_key_env.as_deref().map(str::trim) {
            let value = lookup(name).filter(|v| !v.is_empty()).ok_or_else(|| {
                RemoteError::HubAuthFailed {
                    status: 401,
                    message: format!(
                        "Central Hub API key environment variable '{name}' is not set or empty."
                    ),
                }
            })?;
            return Self::new(value.to_string_lossy().trim());
        }
        if default_key.is_some() {
            return Err(RemoteError::InvalidApiKey {
                reason: "The configured Hub credential is empty.".to_owned(),
            });
        }
        Ok(Self { secret: None })
    }

    /// Read and validate a Hub Bearer API key from a restricted regular file.
    ///
    /// Security checks (enforced directly on the opened file descriptor/handle to prevent TOCTOU races):
    /// - On Unix, opens with `O_NOFOLLOW | O_NONBLOCK` so symlinks fail atomically at `open(2)`
    ///   and FIFOs cannot block, then validates regular-file type, owner-only permissions
    ///   (`mode & 0o077 == 0`, i.e., `0600` or stricter), and size cap via `fstat` (`file.metadata()`).
    /// - On Windows, opens with `FILE_FLAG_OPEN_REPARSE_POINT` (`0x0020_0000`), then verifies
    ///   `(meta.file_attributes() & 0x0400) == 0` (`FILE_ATTRIBUTE_REPARSE_POINT`), regular-file
    ///   type, and size cap directly on the opened handle before reading.
    /// - On unsupported platforms without atomic no-follow support, fails closed.
    /// - Enforces a strict [`DEFAULT_MAX_API_KEY_FILE_BYTES`] upper read bound.
    /// - Strips trailing LF / CRLF newline characters before token validation.
    pub fn from_file(path: &Path) -> Result<Self, RemoteError> {
        let max_bytes = u64::try_from(DEFAULT_MAX_API_KEY_FILE_BYTES).unwrap_or(4096);

        #[cfg(unix)]
        let file = {
            use std::os::unix::fs::OpenOptionsExt;
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)
                .map_err(|err| {
                    if err.raw_os_error() == Some(libc::ELOOP) {
                        RemoteError::InvalidApiKey {
                            reason:
                                "Hub API key file must be a regular file (symlinks are refused)."
                                    .to_owned(),
                        }
                    } else {
                        RemoteError::InvalidApiKey {
                            reason: format!("Failed to open Hub API key file: {err}."),
                        }
                    }
                })?
        };

        #[cfg(windows)]
        let file = {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path)
                .map_err(|err| RemoteError::InvalidApiKey {
                    reason: format!("Failed to open Hub API key file: {err}."),
                })?
        };

        #[cfg(not(any(unix, windows)))]
        {
            let _ = (path, max_bytes);
            return Err(RemoteError::InvalidApiKey {
                reason: "Hub API key file loading requires atomic no-follow OS support (Unix or Windows).".to_owned(),
            });
        }

        // Validate regular-file type, reparse/symlink absence, permissions, and size cap directly
        // on the opened handle.
        #[cfg(any(unix, windows))]
        let meta = file.metadata().map_err(|err| RemoteError::InvalidApiKey {
            reason: format!("Failed to inspect opened Hub API key file: {err}."),
        })?;
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(RemoteError::InvalidApiKey {
                    reason:
                        "Hub API key file must be a regular file (symlinks and reparse points are refused)."
                            .to_owned(),
                });
            }
        }
        #[cfg(any(unix, windows))]
        if !meta.is_file() {
            return Err(RemoteError::InvalidApiKey {
                reason: "Hub API key file must be a regular file (symlinks, directories, and special files are refused).".to_owned(),
            });
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(RemoteError::InvalidApiKey {
                    reason: format!(
                        "Hub API key file permissions ({mode:04o}) are too permissive; run `chmod 600` on the key file."
                    ),
                });
            }
        }
        #[cfg(any(unix, windows))]
        {
            if meta.len() > max_bytes {
                return Err(RemoteError::InvalidApiKey {
                    reason: format!(
                        "Hub API key file exceeds maximum size ({DEFAULT_MAX_API_KEY_FILE_BYTES} bytes)."
                    ),
                });
            }

            let mut buf = Vec::new();
            let mut limited = file.take(max_bytes.saturating_add(1));
            limited
                .read_to_end(&mut buf)
                .map_err(|err| RemoteError::InvalidApiKey {
                    reason: format!("Failed to read Hub API key file: {err}."),
                })?;
            if buf.len() > DEFAULT_MAX_API_KEY_FILE_BYTES {
                return Err(RemoteError::InvalidApiKey {
                    reason: format!(
                        "Hub API key file exceeds maximum size ({DEFAULT_MAX_API_KEY_FILE_BYTES} bytes)."
                    ),
                });
            }
            let text = String::from_utf8(buf).map_err(|err| RemoteError::InvalidApiKey {
                reason: format!("Hub API key file is not valid UTF-8: {err}."),
            })?;
            let trimmed = text.trim_end_matches(['\r', '\n']);
            Self::new(trimmed)
        }
    }

    /// Borrow the raw secret token strictly for constructing an `Authorization: Bearer` header
    /// or scrubbing leaked tokens from diagnostic messages.
    pub(crate) fn as_secret(&self) -> Option<&str> {
        self.secret.as_deref()
    }
}
