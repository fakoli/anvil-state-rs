use super::*;
use anvil_core::{ProjectId, is_bidi_control};
use gix::remote::Direction;

pub const DOMAIN_HUB_PROJECT_ID: &str = "anvil.v2.hub_project_id\0";
pub const MAX_REMOTE_URL_BYTES: usize = 2048;

#[derive(Clone, Eq, PartialEq, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum HubProjectIdentitySource {
    ExplicitOverride,
    NormalizedGitRemote {
        remote_name: String,
        normalized_remote: String,
    },
}
records! { struct HubProjectIdentity{project_key:ProjectId,source:HubProjectIdentitySource} }

impl GitRepo {
    pub(crate) fn fetch_url(&self, name: &str) -> Option<String> {
        let remote = self.inner.try_find_remote(name)?.ok()?;
        Some(remote.url(Direction::Fetch)?.to_bstring().to_string())
    }
    pub fn preferred_remote_url(&self) -> Checked<Option<(String, String)>> {
        if let Some(url) = self.fetch_url("origin") {
            return Ok(Some(("origin".into(), url)));
        }
        let mut only = None;
        let names = self.inner.remote_names();
        for bytes in &names {
            if let Ok(name) = std::str::from_utf8(bytes)
                && gix::remote::name::validated(name).is_ok()
                && let Some(url) = self.fetch_url(name)
            {
                if only.is_some() {
                    return Ok(None);
                }
                only = Some((name.into(), url));
            }
        }
        Ok(only)
    }
    pub fn hub_project_identity(
        &self,
        hub_project_override: Option<&ProjectId>,
    ) -> Checked<HubProjectIdentity> {
        resolve_hub_project_identity(self, hub_project_override)
    }
}
pub fn resolve_hub_project_identity(
    repo: &GitRepo,
    hub_project_override: Option<&ProjectId>,
) -> Checked<HubProjectIdentity> {
    let remote = if hub_project_override.is_none() {
        repo.preferred_remote_url()?
    } else {
        None
    };
    let (name, url) = remote.unzip();
    resolve_hub_project_identity_from_remote(name.as_deref(), url.as_deref(), hub_project_override)
}
pub fn resolve_hub_project_identity_from_remote(
    remote_name: Option<&str>,
    remote_url: Option<&str>,
    hub_project_override: Option<&ProjectId>,
) -> Checked<HubProjectIdentity> {
    use HubProjectIdentitySource::*;
    match hub_project_override {
        Some(key) => Ok(HubProjectIdentity {
            source: ExplicitOverride,
            project_key: key.clone(),
        }),
        None => {
            let url=remote_url.ok_or_else(||invalid("cannot derive cross-host hub project identity: repository has no unambiguous Git remote URL; configure `origin` or set `hub_project`"))?;
            let normalized_remote = normalize_git_remote_url(url)?;
            Ok(HubProjectIdentity {
                project_key: derive_hub_project_key(&normalized_remote)?,
                source: NormalizedGitRemote {
                    remote_name: remote_name.unwrap_or("origin").into(),
                    normalized_remote,
                },
            })
        }
    }
}
pub(crate) fn slug(text: &str, limit: usize, underscore: bool, fallback: &str) -> String {
    let mut result = String::new();
    for word in text
        .split(|c: char| !(c.is_ascii_alphanumeric() || underscore && c == '_'))
        .filter(|s| !s.is_empty())
    {
        if !result.is_empty() {
            result.push('-')
        }
        result.extend(
            word.bytes()
                .take(limit - result.len())
                .map(|b| b.to_ascii_lowercase() as char),
        );
        if result.len() == limit {
            break;
        }
    }
    match result.trim_matches(['_', '-']) {
        "" => fallback.into(),
        s => s.into(),
    }
}
pub fn derive_hub_project_key(normalized_remote: &str) -> Checked<ProjectId> {
    let (_, tail) = normalized_remote
        .rsplit_once('/')
        .ok_or_else(|| invalid("normalized git remote must have '<host>/<path>' form"))?;
    let digest = domain_separated_sha256(DOMAIN_HUB_PROJECT_ID, &normalized_remote)
        .map_err(|e| invalid(format!("failed to hash normalized remote: {e}")))?;
    ProjectId::new(format!(
        "{}-{}",
        slug(tail, 48, true, "repo"),
        &digest[..12]
    ))
    .map_err(|e| invalid(format!("failed to derive valid hub project key: {e}")))
}

fn server(authority: &str, standard: u16) -> Checked<String> {
    let lower = authority
        .rsplit('@')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let (host, port) = if lower.starts_with('[') {
        let split = lower
            .find(']')
            .ok_or_else(|| invalid("unterminated IPv6 host literal in git remote URL"))?
            + 1;
        let (literal, suffix) = lower.split_at(split);
        literal[1..literal.len() - 1]
            .parse::<std::net::Ipv6Addr>()
            .map_err(|err| {
                invalid(format!(
                    "invalid IPv6 host literal in git remote URL: {err}"
                ))
            })?;
        let number = match suffix {
            "" => None,
            other => Some(other.strip_prefix(':').ok_or_else(|| {
                invalid("invalid suffix after IPv6 host literal in git remote URL")
            })?),
        };
        (literal, number)
    } else {
        lower
            .rsplit_once(':')
            .map_or((lower.as_str(), None), |(domain, number)| {
                (domain, Some(number))
            })
    };
    let port = port
        .map(str::parse::<u16>)
        .transpose()
        .map_err(|e| invalid(format!("invalid port number in git remote URL: {e}")))?
        .unwrap_or(standard);
    if port == 0 {
        return Err(invalid("git remote port must be non-zero"));
    }
    let host = host.trim_end_matches('.');
    if host.is_empty() {
        return Err(invalid("git remote host cannot be empty"));
    }
    if host.rsplit('.').next() == Some("localhost") {
        return Err(invalid(
            "git remote host must not use forbidden 'localhost'",
        ));
    }
    if !host.starts_with('[')
        && host
            .bytes()
            .any(|x| !matches!(x,b'a'..=b'z'|b'0'..=b'9'|b'.'|b'-'))
    {
        return Err(invalid("git remote host contains disallowed characters"));
    }
    Ok(if port == standard {
        host.into()
    } else {
        format!("{host}:{port}")
    })
}

pub fn normalize_git_remote_url(raw: &str) -> Checked<String> {
    let url = raw.trim();
    if !(1..=MAX_REMOTE_URL_BYTES).contains(&url.len()) {
        return Err(invalid("git remote URL must be 1..=2048 bytes"));
    }
    if url
        .chars()
        .any(|c| c.is_ascii_whitespace() || is_bidi_control(c) || c.is_control())
    {
        return Err(invalid(
            "git remote URL must not contain whitespace, control, or bidi characters",
        ));
    }
    if url.contains(['?', '#']) {
        return Err(invalid(
            "git remote URL must not contain query or fragment components",
        ));
    }
    if drive(url)
        || ["/", "\\", "./", "../"]
            .iter()
            .any(|prefix| url.starts_with(prefix))
        || url
            .get(..5)
            .is_some_and(|s| s.eq_ignore_ascii_case("file:"))
    {
        return Err(invalid(
            "local filesystem paths and file:// remotes cannot derive a cross-host hub project identity; set `hub_project` explicitly",
        ));
    }
    let (host, path) = match url.split_once("://") {
        Some((scheme, address)) => {
            let default = match scheme.to_ascii_lowercase().as_str() {
                "ssh" => 22,
                "git" => 9418,
                "http" => 80,
                "https" => 443,
                unknown => {
                    return Err(invalid(format!(
                        "unsupported git remote scheme '{unknown}'"
                    )));
                }
            };
            let (authority, path) = address
                .split_once('/')
                .ok_or_else(|| invalid("git remote URL is missing a repository path"))?;
            if authority.is_empty() {
                return Err(invalid("git remote URL is missing a host authority"));
            }
            (server(authority, default)?, path)
        }
        None => {
            let (authority, path) = url.split_once(':').ok_or_else(|| {
                invalid(format!(
                    "unsupported git remote URL format '{}'",
                    redact_text(url)
                ))
            })?;
            if authority.contains(['/', '\\']) {
                return Err(invalid("invalid SCP-style git remote authority"));
            }
            (server(authority, 22)?, path)
        }
    };
    if path.contains('\\') {
        return Err(invalid("git remote path must not contain backslashes"));
    }
    let mut path = path.trim_matches('/');
    if path.is_empty() {
        return Err(invalid("git remote repository path cannot be empty"));
    }
    if path.split('/').any(|part| matches!(part, "" | "." | "..")) {
        return Err(invalid(
            "git remote path contains empty or traversal segments",
        ));
    }
    if path.to_ascii_lowercase().ends_with(".git") {
        path = &path[..path.len() - 4];
        if path.is_empty() || path.ends_with('/') {
            return Err(invalid(
                "git remote repository name cannot be empty after stripping .git",
            ));
        }
    }
    let mut result = format!("{host}/{path}");
    if matches!(
        host.split(':').next(),
        Some("github.com" | "bitbucket.org" | "dev.azure.com" | "ssh.dev.azure.com")
    ) {
        result.make_ascii_lowercase()
    }
    Ok(result)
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
    fn ipv6_remotes_preserve_literal_spelling_path_case_and_nondefault_ports() {
        for (url, expected) in [
            (
                "https://[2001:0DB8::1]:443/Org/Repo.git",
                "[2001:0db8::1]/Org/Repo",
            ),
            (
                "ssh://git@[2001:db8::1]:2222/Org/Repo",
                "[2001:db8::1]:2222/Org/Repo",
            ),
            (
                "git://[::ffff:192.0.2.1]/Org/Repo",
                "[::ffff:192.0.2.1]/Org/Repo",
            ),
        ] {
            assert_eq!(normalize_git_remote_url(url).unwrap(), expected);
        }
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
            "https://[]/org/app.git",
            "https://[localhost]/org/app.git",
            "https://[bad!chars]/org/app.git",
            "https://[192.0.2.1]/org/app.git",
            "ssh://git@[2001:::1]:22/org/app.git",
            "https://[2001:db8::1]foo/org/app.git",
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
