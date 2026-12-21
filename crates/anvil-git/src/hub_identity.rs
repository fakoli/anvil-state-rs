//! Canonical cross-host hub project identity (`v0.7-central-hub:T003`, `R001`, `D001`).
//!
//! Normalizes equivalent SSH, SCP-like, HTTPS, HTTP, and `git://` remote URLs across
//! Linux, macOS, and Windows checkouts into one canonical project key (`ProjectId`) without
//! ever storing local filesystem paths or embedded remote credentials.

use anvil_core::{ProjectId, domain_separated_sha256, is_bidi_control, redact_text};
use gix::remote::Direction;
use serde::{Deserialize, Serialize};

use crate::{GitError, GitRepo};

/// Domain prefix for deterministic cross-host hub project identifiers (`R001`, `D001`).
pub const DOMAIN_HUB_PROJECT_ID: &str = "anvil.v2.hub_project_id\0";

/// Hard upper bound on remote URL input length accepted by [`normalize_git_remote_url`].
pub const MAX_REMOTE_URL_BYTES: usize = 2048;

/// Provenance explaining how a [`HubProjectIdentity`] was derived.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HubProjectIdentitySource {
    /// Explicit operator `hub_project` configuration override (`D001`).
    ExplicitOverride,
    /// Derived from a normalized Git remote URL (`R001`).
    NormalizedGitRemote {
        /// Configured Git remote name (typically `"origin"`).
        remote_name: String,
        /// Credential-free canonical `<host>/<path>` remote representation.
        normalized_remote: String,
    },
}

/// Canonical cross-host hub project identity derived without local filesystem paths (`R001`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubProjectIdentity {
    /// Canonical validated hub project key (`^[a-z0-9][a-z0-9_-]{0,63}$`).
    pub project_key: ProjectId,
    /// How `project_key` was resolved.
    pub source: HubProjectIdentitySource,
}

/// Normalize a Git remote URL into a credential-free, lowercase canonical `<host[:port]>/<path>`
/// identifier so equivalent SSH and HTTPS remotes map identically across hosts (`R001`).
///
/// Refuses local filesystem paths (`/data/...`, `C:\...`, `./...`, `file://...`), traversal
/// segments (`..`), `localhost`, query/fragment strings, and control/bidi characters fail-closed.
pub fn normalize_git_remote_url(raw: &str) -> Result<String, GitError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_REMOTE_URL_BYTES {
        return Err(GitError::InvalidInput(
            "git remote URL must be 1..=2048 bytes".to_owned(),
        ));
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || is_bidi_control(c) || c.is_ascii_whitespace())
    {
        return Err(GitError::InvalidInput(
            "git remote URL must not contain whitespace, control, or bidi characters".to_owned(),
        ));
    }
    if trimmed.contains('?') || trimmed.contains('#') {
        return Err(GitError::InvalidInput(
            "git remote URL must not contain query or fragment components".to_owned(),
        ));
    }
    if is_local_filesystem_remote(trimmed) {
        return Err(GitError::InvalidInput(
            "local filesystem paths and file:// remotes cannot derive a cross-host hub project identity; set `hub_project` explicitly".to_owned(),
        ));
    }

    let (host_port, raw_path) = if let Some((scheme, rest)) = trimmed.split_once("://") {
        parse_scheme_remote(scheme, rest)?
    } else if let Some((left, right)) = trimmed.split_once(':') {
        parse_scp_remote(left, right)?
    } else {
        return Err(GitError::InvalidInput(format!(
            "unsupported git remote URL format '{}'",
            redact_text(trimmed)
        )));
    };

    let normalized_path = normalize_remote_path(raw_path, &host_port)?;
    Ok(format!("{host_port}/{normalized_path}"))
}

/// Derive a deterministic canonical [`ProjectId`] from a normalized remote string produced by
/// [`normalize_git_remote_url`].
pub fn derive_hub_project_key(normalized_remote: &str) -> Result<ProjectId, GitError> {
    if normalized_remote.is_empty() || !normalized_remote.contains('/') {
        return Err(GitError::InvalidInput(
            "normalized git remote must have '<host>/<path>' form".to_owned(),
        ));
    }
    let digest =
        domain_separated_sha256(DOMAIN_HUB_PROJECT_ID, &normalized_remote).map_err(|err| {
            GitError::InvalidInput(format!("failed to hash normalized remote: {err}"))
        })?;
    let hash12 = &digest[..12];

    let raw_slug = normalized_remote
        .rsplit('/')
        .next()
        .unwrap_or("repo")
        .to_ascii_lowercase();
    let mut slug = String::new();
    let mut last_dash = false;
    for b in raw_slug.bytes() {
        if b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' {
            slug.push(char::from(b));
            last_dash = false;
        } else if !slug.is_empty() && !last_dash {
            slug.push('-');
            last_dash = true;
        }
        if slug.len() >= 48 {
            break;
        }
    }
    let slug = slug.trim_matches(['-', '_']);
    let prefix = if slug.is_empty()
        || !slug
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        "repo"
    } else {
        slug
    };
    let candidate = format!("{prefix}-{hash12}");
    ProjectId::new(candidate).map_err(|err| {
        GitError::InvalidInput(format!("failed to derive valid hub project key: {err}"))
    })
}

/// Resolve canonical cross-host hub project identity from an optional `hub_project` override
/// or a configured remote `(remote_name, remote_url)` without inspecting local filesystem paths.
pub fn resolve_hub_project_identity_from_remote(
    remote_name: Option<&str>,
    remote_url: Option<&str>,
    hub_project_override: Option<&ProjectId>,
) -> Result<HubProjectIdentity, GitError> {
    if let Some(override_id) = hub_project_override {
        return Ok(HubProjectIdentity {
            project_key: override_id.clone(),
            source: HubProjectIdentitySource::ExplicitOverride,
        });
    }
    let Some(url) = remote_url else {
        return Err(GitError::InvalidInput(
            "cannot derive cross-host hub project identity: repository has no unambiguous Git remote URL; configure `origin` or set `hub_project`".to_owned(),
        ));
    };
    let normalized_remote = normalize_git_remote_url(url)?;
    let project_key = derive_hub_project_key(&normalized_remote)?;
    Ok(HubProjectIdentity {
        project_key,
        source: HubProjectIdentitySource::NormalizedGitRemote {
            remote_name: remote_name.unwrap_or("origin").to_owned(),
            normalized_remote,
        },
    })
}

/// Resolve canonical cross-host hub project identity for a local [`GitRepo`] checkout (`R001`).
pub fn resolve_hub_project_identity(
    repo: &GitRepo,
    hub_project_override: Option<&ProjectId>,
) -> Result<HubProjectIdentity, GitError> {
    if let Some(override_id) = hub_project_override {
        return Ok(HubProjectIdentity {
            project_key: override_id.clone(),
            source: HubProjectIdentitySource::ExplicitOverride,
        });
    }
    let remote = repo.preferred_remote_url()?;
    let (name, url) = match remote {
        Some((name, url)) => (Some(name), Some(url)),
        None => (None, None),
    };
    resolve_hub_project_identity_from_remote(name.as_deref(), url.as_deref(), None)
}

impl GitRepo {
    /// Return the preferred Git fetch remote `(remote_name, raw_url)` using pure read-only `gix`
    /// config inspection: prefers `"origin"`, falling back to the sole configured remote when
    /// exactly one valid remote exists.
    pub fn preferred_remote_url(&self) -> Result<Option<(String, String)>, GitError> {
        if let Some(Ok(remote)) = self.repo.try_find_remote("origin")
            && let Some(url) = remote.url(Direction::Fetch)
        {
            return Ok(Some(("origin".to_owned(), url.to_bstring().to_string())));
        }

        let names = self.repo.remote_names();
        let mut candidates = Vec::new();
        for raw_name in names {
            let Ok(name) = std::str::from_utf8(&raw_name) else {
                continue;
            };
            if gix::remote::name::validated(name).is_err() {
                continue;
            }
            if let Some(Ok(remote)) = self.repo.try_find_remote(name)
                && let Some(url) = remote.url(Direction::Fetch)
            {
                candidates.push((name.to_owned(), url.to_bstring().to_string()));
            }
        }
        candidates.sort_by(|a, b| a.0.cmp(&b.0));
        if candidates.len() == 1 {
            return Ok(candidates.into_iter().next());
        }
        Ok(None)
    }

    /// Resolve canonical cross-host hub project identity for this checkout (`R001`, `D001`).
    pub fn hub_project_identity(
        &self,
        hub_project_override: Option<&ProjectId>,
    ) -> Result<HubProjectIdentity, GitError> {
        resolve_hub_project_identity(self, hub_project_override)
    }
}

fn is_local_filesystem_remote(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("file:") {
        return true;
    }
    if s.starts_with('/') || s.starts_with('\\') || s.starts_with("./") || s.starts_with("../") {
        return true;
    }
    let bytes = s.as_bytes();
    bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

fn parse_scheme_remote<'a>(scheme: &str, rest: &'a str) -> Result<(String, &'a str), GitError> {
    let scheme_lower = scheme.to_ascii_lowercase();
    let default_port = match scheme_lower.as_str() {
        "https" => 443u16,
        "http" => 80u16,
        "ssh" => 22u16,
        "git" => 9418u16,
        _ => {
            return Err(GitError::InvalidInput(format!(
                "unsupported git remote scheme '{scheme_lower}'"
            )));
        }
    };

    let Some((authority, path)) = rest.split_once('/') else {
        return Err(GitError::InvalidInput(
            "git remote URL is missing a repository path".to_owned(),
        ));
    };
    if authority.is_empty() {
        return Err(GitError::InvalidInput(
            "git remote URL is missing a host authority".to_owned(),
        ));
    }

    // Strip any embedded credentials (`user@` or `user:token@`) so secrets never enter identity.
    let host_port_raw = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    let host_port = normalize_host_port(host_port_raw, default_port)?;
    Ok((host_port, path))
}

fn parse_scp_remote<'a>(left: &str, right: &'a str) -> Result<(String, &'a str), GitError> {
    if left.contains('/') || left.contains('\\') {
        return Err(GitError::InvalidInput(
            "invalid SCP-style git remote authority".to_owned(),
        ));
    }
    let host_raw = left.rsplit_once('@').map_or(left, |(_, host)| host);
    let host_port = normalize_host_port(host_raw, 22)?;
    Ok((host_port, right))
}

fn normalize_host_port(raw: &str, default_port: u16) -> Result<String, GitError> {
    if raw.is_empty() {
        return Err(GitError::InvalidInput(
            "git remote host cannot be empty".to_owned(),
        ));
    }
    let (host_raw, port_opt) = if let Some(bracket_rest) = raw.strip_prefix('[') {
        let Some((ipv6, after)) = bracket_rest.split_once(']') else {
            return Err(GitError::InvalidInput(
                "unterminated IPv6 host literal in git remote URL".to_owned(),
            ));
        };
        let port = if after.is_empty() {
            None
        } else if let Some(port_str) = after.strip_prefix(':') {
            Some(parse_port(port_str)?)
        } else {
            return Err(GitError::InvalidInput(
                "invalid suffix after IPv6 host literal in git remote URL".to_owned(),
            ));
        };
        (format!("[{}]", ipv6.to_ascii_lowercase()), port)
    } else if let Some((host, port_str)) = raw.rsplit_once(':') {
        (host.to_ascii_lowercase(), Some(parse_port(port_str)?))
    } else {
        (raw.to_ascii_lowercase(), None)
    };

    let host_clean = host_raw.trim_end_matches('.');
    if host_clean.is_empty() {
        return Err(GitError::InvalidInput(
            "git remote host cannot be empty".to_owned(),
        ));
    }
    if host_clean == "localhost" || host_clean.ends_with(".localhost") {
        return Err(GitError::InvalidInput(
            "git remote host must not use forbidden 'localhost'".to_owned(),
        ));
    }
    if !host_clean.starts_with('[')
        && !host_clean
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return Err(GitError::InvalidInput(
            "git remote host contains disallowed characters".to_owned(),
        ));
    }

    match port_opt {
        Some(port) if port != default_port => Ok(format!("{host_clean}:{port}")),
        _ => Ok(host_clean.to_owned()),
    }
}

fn parse_port(raw: &str) -> Result<u16, GitError> {
    let port: u16 = raw.parse().map_err(|err| {
        GitError::InvalidInput(format!("invalid port number in git remote URL: {err}"))
    })?;
    if port == 0 {
        return Err(GitError::InvalidInput(
            "git remote port must be non-zero".to_owned(),
        ));
    }
    Ok(port)
}

fn host_folds_path_case(host_port: &str) -> bool {
    // Only fold repository path case on well-known case-insensitive Git hosting providers.
    // Generic/self-hosted Git servers can distinguish `Team/App.git` from `team/app.git`.
    let host = host_port.split_once(':').map_or(host_port, |(h, _)| h);
    matches!(
        host,
        "github.com" | "bitbucket.org" | "dev.azure.com" | "ssh.dev.azure.com"
    )
}

fn strip_git_suffix_case_insensitive(segment: &str) -> &str {
    let bytes = segment.as_bytes();
    if bytes.len() >= 4 && bytes[bytes.len() - 4..].eq_ignore_ascii_case(b".git") {
        // Safe UTF-8 boundary: `.git` (case-insensitive) is pure ASCII (4 single-byte code points).
        &segment[..segment.len() - 4]
    } else {
        segment
    }
}

fn normalize_remote_path(raw: &str, host_port: &str) -> Result<String, GitError> {
    if raw.contains('\\') {
        return Err(GitError::InvalidInput(
            "git remote path must not contain backslashes".to_owned(),
        ));
    }
    let trimmed = raw.trim_start_matches('/').trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(GitError::InvalidInput(
            "git remote repository path cannot be empty".to_owned(),
        ));
    }
    let fold_case = host_folds_path_case(host_port);
    let mut segments: Vec<String> = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(GitError::InvalidInput(
                "git remote path contains empty or traversal segments".to_owned(),
            ));
        }
        if fold_case {
            segments.push(seg.to_ascii_lowercase());
        } else {
            segments.push(seg.to_owned());
        }
    }
    if let Some(last) = segments.last_mut() {
        let stripped = strip_git_suffix_case_insensitive(last);
        if stripped.len() != last.len() {
            if stripped.is_empty() {
                return Err(GitError::InvalidInput(
                    "git remote repository name cannot be empty after stripping .git".to_owned(),
                ));
            }
            *last = stripped.to_owned();
        }
    }
    Ok(segments.join("/"))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::process::Command;

    use tempfile::TempDir;

    use super::*;

    #[test]
    fn ssh_and_https_remotes_normalize_and_derive_identical_project_key() {
        let variants = [
            "git@github.com:ExampleOrg/AnvilApp.git",
            "ssh://git@github.com/exampleorg/anvilapp.git",
            "ssh://git@github.com:22/exampleorg/anvilapp",
            "https://github.com/ExampleOrg/AnvilApp.git",
            "https://github.com:443/exampleorg/anvilapp/",
            "https://user:secret_token_value@github.com/exampleorg/anvilapp.git",
            "git://github.com/exampleorg/anvilapp.git",
        ];
        let expected_norm = "github.com/exampleorg/anvilapp";
        let expected_key = derive_hub_project_key(expected_norm).unwrap();
        assert!(expected_key.as_str().starts_with("anvilapp-"));

        for raw in variants {
            let norm = normalize_git_remote_url(raw).unwrap();
            assert_eq!(norm, expected_norm, "failed on variant {raw}");
            let key = derive_hub_project_key(&norm).unwrap();
            assert_eq!(key, expected_key);
        }

        // Non-default port stays distinct from default port.
        let custom_port =
            normalize_git_remote_url("ssh://git@git.example.test:2222/team/app.git").unwrap();
        assert_eq!(custom_port, "git.example.test:2222/team/app");
        assert_ne!(
            derive_hub_project_key(&custom_port).unwrap(),
            derive_hub_project_key("git.example.test/team/app").unwrap()
        );
    }

    #[test]
    fn local_filesystem_paths_and_malformed_remotes_are_rejected_fail_closed() {
        for bad in [
            "",
            "/data/workspaces/app",
            "C:\\src\\app",
            "C:/src/app",
            "file:///data/workspaces/app",
            "./relative/repo",
            "../parent/repo",
            "https://localhost/org/app.git",
            "https://github.com/org/../secret.git",
            "https://github.com/org/app.git?token=abc",
            "https://github.com/.git",
        ] {
            assert!(
                normalize_git_remote_url(bad).is_err(),
                "expected failure for remote {bad:?}"
            );
        }
    }

    #[test]
    fn two_unrelated_checkout_paths_with_equivalent_ssh_and_https_remotes_match() {
        let linux_style = TempDir::new().unwrap();
        let win_style = TempDir::new().unwrap();
        let dir_a = linux_style.path().join("workspaces").join("app");
        let dir_b = win_style.path().join("src").join("app-clone");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();

        for (dir, remote) in [
            (&dir_a, "git@git.example.test:Team/App.git"),
            (&dir_b, "https://git.example.test/Team/App.git"),
        ] {
            assert!(
                Command::new("git")
                    .args(["init", "-q"])
                    .current_dir(dir)
                    .status()
                    .unwrap()
                    .success()
            );
            assert!(
                Command::new("git")
                    .args(["remote", "add", "origin", remote])
                    .current_dir(dir)
                    .status()
                    .unwrap()
                    .success()
            );
        }

        let repo_a = GitRepo::discover(&dir_a).unwrap();
        let repo_b = GitRepo::discover(&dir_b).unwrap();
        let id_a = repo_a.hub_project_identity(None).unwrap();
        let id_b = repo_b.hub_project_identity(None).unwrap();
        assert_eq!(id_a.project_key, id_b.project_key);
        assert_eq!(id_a.source, id_b.source);

        // Explicit hub_project override wins cleanly even over differing remotes.
        let override_id = ProjectId::new("shared-hub-app").unwrap();
        let ov_a = repo_a.hub_project_identity(Some(&override_id)).unwrap();
        let ov_b = repo_b.hub_project_identity(Some(&override_id)).unwrap();
        assert_eq!(ov_a.project_key, override_id);
        assert_eq!(ov_b.project_key, override_id);
        assert_eq!(ov_a.source, HubProjectIdentitySource::ExplicitOverride);
    }

    #[test]
    fn generic_case_sensitive_hosts_preserve_path_case_distinct_from_github() {
        let upper = normalize_git_remote_url("git@git.example.test:Team/App.git").unwrap();
        let lower = normalize_git_remote_url("https://git.example.test/team/app.git").unwrap();
        assert_eq!(upper, "git.example.test/Team/App");
        assert_eq!(lower, "git.example.test/team/app");
        assert_ne!(
            derive_hub_project_key(&upper).unwrap(),
            derive_hub_project_key(&lower).unwrap(),
            "distinct case paths on generic case-sensitive hosts must not collide"
        );

        // Same-case SSH and HTTPS on generic hosts still normalize identically (including `.GIT`).
        let upper_https =
            normalize_git_remote_url("https://GIT.EXAMPLE.TEST/Team/App.GIT").unwrap();
        assert_eq!(upper_https, upper);
        assert_eq!(
            derive_hub_project_key(&upper_https).unwrap(),
            derive_hub_project_key(&upper).unwrap()
        );
    }

    #[test]
    fn unicode_repository_names_strip_git_suffix_without_panicking() {
        // Two 3-byte UTF-8 characters (6 bytes total): `len - 4 == 2` lands mid-character.
        assert_eq!(
            normalize_git_remote_url("https://git.example.test/team/日本").unwrap(),
            "git.example.test/team/日本"
        );
        assert_eq!(
            normalize_git_remote_url("https://git.example.test/team/日本.git").unwrap(),
            "git.example.test/team/日本"
        );
        assert_eq!(
            normalize_git_remote_url("git@git.example.test:team/日本.GIT").unwrap(),
            "git.example.test/team/日本"
        );
        // Other multi-byte UTF-8 lengths (`café` = 5 bytes, `日本語` = 9 bytes).
        assert_eq!(
            normalize_git_remote_url("https://git.example.test/team/café").unwrap(),
            "git.example.test/team/café"
        );
        assert_eq!(
            normalize_git_remote_url("https://git.example.test/team/日本語").unwrap(),
            "git.example.test/team/日本語"
        );
        assert_eq!(
            normalize_git_remote_url("https://git.example.test/team/日本語.git").unwrap(),
            "git.example.test/team/日本語"
        );
    }
}
