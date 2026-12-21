//! Strict Hub origin URL validation (`https://` or loopback `http://127.0.0.1[:port]`).

use std::net::{IpAddr, Ipv4Addr};

use anvil_core::contains_secret_literal;

use crate::error::RemoteError;

/// Permitted transport scheme for a Central Hub endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HubScheme {
    /// Plaintext HTTP strictly limited to IPv4 loopback `127.0.0.1`.
    HttpLoopback,
    /// TLS-verified HTTPS targeting an explicit DNS hostname or permitted IPv4 address.
    Https,
}

impl HubScheme {
    /// Canonical lowercase URL scheme (`"http"` or `"https"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HttpLoopback => "http",
            Self::Https => "https",
        }
    }
}

/// Validated canonical origin URL for a Central Hub server.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HubOrigin {
    /// Permitted transport scheme (`http` for `127.0.0.1` only, or `https`).
    pub scheme: HubScheme,
    /// Lowercase ASCII hostname or IPv4 address.
    pub host: String,
    /// Explicit port from the configured URL, if present.
    pub explicit_port: Option<u16>,
    /// Effective TCP port (`80` / `443` default when omitted).
    pub connect_port: u16,
    /// Canonical `Host` header authority (`host` or `host:port`).
    pub authority: String,
    /// Canonical origin string (`scheme://authority`).
    pub origin: String,
}

impl HubOrigin {
    /// Parse and strictly validate a Central Hub server URL.
    ///
    /// Permits ONLY:
    /// - `https://<dns-or-ipv4>[:port]` (excluding `localhost`, `*.localhost`, `0.0.0.0`,
    ///   link-local, broadcast, and multicast IPv4 addresses)
    /// - `http://127.0.0.1[:port]` (loopback-only for local development and testing)
    ///
    /// Rejects non-loopback `http://` with [`RemoteError::InsecureUrl`], and rejects paths,
    /// queries, fragments, embedded credentials, IPv6 brackets, whitespace, control characters,
    /// `localhost`, and embedded secrets with [`RemoteError::InvalidUrl`].
    pub fn parse(raw: &str) -> Result<Self, RemoteError> {
        if raw.is_empty()
            || raw.len() > 512
            || raw.chars().any(|c| c.is_whitespace() || c.is_control())
            || raw.contains('\\')
        {
            return Err(RemoteError::InvalidUrl {
                reason: "Hub server URL must be a compact origin (1..=512 chars) without whitespace, control characters, or backslashes.".to_owned(),
            });
        }
        if contains_secret_literal(raw) {
            return Err(RemoteError::InvalidUrl {
                reason: "Hub server URL must not contain embedded secrets or credentials."
                    .to_owned(),
            });
        }

        let (scheme, rest) = if let Some(r) = raw.strip_prefix("https://") {
            (HubScheme::Https, r)
        } else if let Some(r) = raw.strip_prefix("http://") {
            (HubScheme::HttpLoopback, r)
        } else {
            return Err(RemoteError::InvalidUrl {
                reason: "Hub server URL must use https:// (or loopback http://127.0.0.1:<port>)."
                    .to_owned(),
            });
        };

        if rest.is_empty()
            || rest.contains('/')
            || rest.contains('?')
            || rest.contains('#')
            || rest.contains('@')
            || rest.contains('[')
            || rest.contains(']')
        {
            return Err(RemoteError::InvalidUrl {
                reason: "Hub server URL must be an exact origin without paths, queries, fragments, credentials, or IPv6 literals.".to_owned(),
            });
        }

        let (raw_host, explicit_port) = match rest.rsplit_once(':') {
            Some((h, port_str)) => {
                if h.is_empty() || h.contains(':') || port_str.is_empty() {
                    return Err(RemoteError::InvalidUrl {
                        reason: "Hub server URL contains a malformed host or port.".to_owned(),
                    });
                }
                if !port_str.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(RemoteError::InvalidUrl {
                        reason: "Hub server URL contains a non-numeric port.".to_owned(),
                    });
                }
                let port = port_str
                    .parse::<u16>()
                    .map_err(|err| RemoteError::InvalidUrl {
                        reason: format!("Hub server URL contains an out-of-range port: {err}."),
                    })?;
                if port == 0 || port.to_string() != port_str {
                    return Err(RemoteError::InvalidUrl {
                        reason: "Hub server URL port must be a canonical integer in 1..=65535."
                            .to_owned(),
                    });
                }
                (h, Some(port))
            }
            None => (rest, None),
        };

        if !is_valid_ascii_hostname(raw_host) {
            return Err(RemoteError::InvalidUrl {
                reason: "Hub server URL contains an invalid ASCII hostname or IPv4 address."
                    .to_owned(),
            });
        }
        let host = raw_host.to_ascii_lowercase();

        if host == "localhost" || host.ends_with(".localhost") {
            return Err(RemoteError::InvalidUrl {
                reason:
                    "Host 'localhost' is refused; use http://127.0.0.1:<port> or an explicit https:// origin."
                        .to_owned(),
            });
        }

        match scheme {
            HubScheme::HttpLoopback => {
                if host != "127.0.0.1" {
                    return Err(RemoteError::InsecureUrl {
                        reason: format!(
                            "Plaintext http:// is forbidden for non-loopback host '{host}'; use https://{host} instead."
                        ),
                    });
                }
            }
            HubScheme::Https => {
                if let Ok(ipv4) = host.parse::<Ipv4Addr>()
                    && is_disallowed_https_ip(IpAddr::V4(ipv4))
                {
                    return Err(RemoteError::InvalidUrl {
                        reason: "HTTPS Hub URL cannot target unspecified, link-local, broadcast, or multicast addresses.".to_owned(),
                    });
                }
            }
        }

        let connect_port = explicit_port.unwrap_or(match scheme {
            HubScheme::HttpLoopback => 80,
            HubScheme::Https => 443,
        });
        let authority = match explicit_port {
            Some(port) => format!("{host}:{port}"),
            None => host.clone(),
        };
        let origin = format!("{}://{authority}", scheme.as_str());

        Ok(Self {
            scheme,
            host,
            explicit_port,
            connect_port,
            authority,
            origin,
        })
    }
}

pub(crate) fn is_disallowed_https_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_unspecified() || v4.is_link_local() || v4.is_broadcast() || v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_disallowed_https_ip(IpAddr::V4(mapped));
            }
            v6.is_unspecified() || v6.is_multicast() || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn is_valid_ascii_hostname(host: &str) -> bool {
    if host.is_empty()
        || host.len() > 253
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
    {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    true
}

/// Validate and percent-encode a single Hub URL path segment (`project_key`, `task_id`, `prd_id`,
/// `question_id`), rejecting empty, traversal, slash, or control-character inputs fail-closed.
pub(crate) fn encode_path_segment(field: &str, raw: &str) -> Result<String, RemoteError> {
    if raw.is_empty()
        || raw.len() > 256
        || raw == "."
        || raw == ".."
        || raw.chars().any(|c| c.is_control() || c.is_whitespace())
        || raw.contains('/')
        || raw.contains('\\')
        || raw.contains('?')
        || raw.contains('#')
    {
        return Err(RemoteError::InvalidInput {
            reason: format!(
                "{field} must be a non-empty identifier (1..=256 chars) without whitespace, control characters, slashes, or traversal."
            ),
        });
    }
    Ok(percent_encode_rfc3986(raw))
}

/// Validate and percent-encode a single query parameter value.
pub(crate) fn encode_query_value(field: &str, raw: &str) -> Result<String, RemoteError> {
    if raw.is_empty() || raw.len() > 256 || raw.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(RemoteError::InvalidInput {
            reason: format!(
                "{field} query parameter must be 1..=256 non-whitespace, non-control characters."
            ),
        });
    }
    Ok(percent_encode_rfc3986(raw))
}

fn percent_encode_rfc3986(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~');
        if unreserved {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0F)]));
        }
    }
    out
}
