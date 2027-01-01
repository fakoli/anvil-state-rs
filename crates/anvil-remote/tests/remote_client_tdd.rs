#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Integration & security tests for `crates/anvil-remote` (`v0.7-central-hub:T006`).
//!
//! Covers:
//! - Strict HTTPS enforcement on non-loopback hosts, loopback `http://127.0.0.1[:port]` support,
//!   and fail-closed refusal of `localhost`, malformed origins, redirects, and oversized bodies.
//! - Redacted `HubApiKey` secret wrapper & restricted `0600` regular-file loader.
//! - Full 18-endpoint live loopback `AnvilServer` round-trip over both async `HubClient` and
//!   synchronous `BlockingHubClient`.
//! - Typed fail-closed errors (`hub_unreachable`, `hub_auth_failed`, `lease_expired`,
//!   `host_custody_mismatch`) with recovery hints and zero local `.anvil-rs` side effects.
//! - TLS connector initialization (`aws-lc-rs` + `rustls-platform-verifier`) and fail-closed
//!   HTTPS handshake rejection against non-TLS peers.

use std::fs;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anvil_core::{
    ActorId, ClaimId, EvidenceGatePolicy, HostAttribution, HostId, ProjectId, TaskPriority,
    TaskStatus, TaskType, Timestamp, sha256_hex,
};
use anvil_protocol::v2::{
    HubAddTaskRequestV2, HubAnswerQuestionRequestV2, HubApplyDecisionV2, HubApplyRequestV2,
    HubAskQuestionRequestV2, HubClaimRequestV2, HubCommandProofV2, HubErrorCodeV2,
    HubHostAttributionV2, HubPlanRequestV2, HubPrdApproveActionV2, HubPrdApproveRequestV2,
    HubPrdCloseRequestV2, HubPrdCloseResolutionV2, HubPrdParseRequestV2, HubReleaseRequestV2,
    HubSubmitRequestV2, QuestionAnswerDecisionV2,
};
use anvil_remote::{
    BlockingHubClient, HubApiKey, HubClient, HubClientConfig, HubOrigin, HubScheme, RemoteError,
};
use anvil_server::{AnvilServer, ApiKeySecret, EnrolledRepository, ServerConfig, WebAuthMode};
use anvil_store::{ClaimIdentity, ClaimTaskInput, Store};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

const PROJECT_KEY: &str = "hub-remote-proj";
const TEST_API_KEY: &str = "anvil-remote-tdd-token-0123456789abcdef";

const SAMPLE_PRD_MD: &str = r#"# Project: Remote Client Integration PRD

## Summary

Exercise every Central Hub API v2 endpoint cleanly through `crates/anvil-remote`.

## Goals

- Verify end-to-end Hub parity over HTTP loopback and TLS-verified HTTPS.

## Requirements

- R001: Every Hub endpoint succeeds with valid Bearer auth and fails closed otherwise.

## Features

### F001: Core Remote Flow

Primary and secondary remote integration tasks.

**Requirements:** R001

## Tasks

### T001: Primary remote task

**Feature:** F001
**Priority:** high
**Type:** feature
**Likely files:** src/remote_alpha.rs

Exercise primary remote flow.

**Acceptance criteria:**

- Passes primary check.

**Verification:**

- `cargo test --locked -p anvil-remote`

### T002: Secondary remote task

**Feature:** F001
**Priority:** medium
**Type:** bugfix
**Likely files:** src/remote_beta.rs

Exercise secondary remote flow.

**Acceptance criteria:**

- Passes secondary check.

**Verification:**

- `cargo test --locked -p anvil-remote`
"#;

struct LiveHubFixture {
    _tmp: TempDir,
    state_dir: PathBuf,
    origin: HubOrigin,
    shutdown_tx: oneshot::Sender<()>,
    server_task: tokio::task::JoinHandle<()>,
}

impl LiveHubFixture {
    async fn start() -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let repo_root = tmp.path().join("repo");
        let state_dir = tmp.path().join("state").join(".anvil-rs");
        let settings_path = tmp.path().join("web-settings.yaml");
        fs::create_dir_all(&repo_root).expect("create repo_root");
        fs::create_dir_all(&state_dir).expect("create state_dir");

        // Initialize minimal Git repository so Hub server & commit checks have a valid repo.
        run_git(&repo_root, &["init", "-q", "-b", "main"]);
        run_git(&repo_root, &["config", "user.email", "test@example.test"]);
        run_git(&repo_root, &["config", "user.name", "Anvil Remote Test"]);
        fs::write(repo_root.join("README.md"), "# remote fixture\n").expect("write README");
        run_git(&repo_root, &["add", "README.md"]);
        run_git(&repo_root, &["commit", "-q", "-m", "initial commit"]);

        let owner = ActorId::new("human:owner").expect("owner actor");
        let _store = Store::init(
            &state_dir,
            ProjectId::new(PROJECT_KEY).expect("project id"),
            "Hub Remote Project",
            owner.clone(),
            Timestamp::now(),
            EvidenceGatePolicy::default(),
        )
        .expect("init store");

        let mut cfg = ServerConfig::loopback(settings_path);
        cfg.bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        cfg.allow_writes = true;
        cfg.actor = Some(owner);
        cfg.auth_mode = WebAuthMode::ApiKey;
        cfg.api_key = Some(ApiKeySecret::new(TEST_API_KEY).expect("api key secret"));
        cfg.allowed_https_origins = vec!["https://hub.example.test".to_owned()];
        cfg.repositories = vec![EnrolledRepository::new(
            "remote-repo",
            repo_root,
            state_dir.clone(),
            PROJECT_KEY,
        )];

        let bound = AnvilServer::new(cfg)
            .expect("build server")
            .bind_loopback()
            .await
            .expect("bind loopback");
        let addr = bound.local_addr();
        let origin = HubOrigin::parse(&format!("http://127.0.0.1:{}", addr.port()))
            .expect("loopback origin");

        let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            bound
                .serve_with_graceful_shutdown(async move {
                    drop(shutdown_rx.await);
                })
                .await
                .expect("serve loopback hub cleanly");
        });

        Self {
            _tmp: tmp,
            state_dir,
            origin,
            shutdown_tx,
            server_task,
        }
    }

    async fn stop(self) {
        self.shutdown_tx.send(()).expect("signal Hub shutdown");
        self.server_task.await.expect("join hub server task");
    }
}

fn run_git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn test_config(origin: HubOrigin) -> HubClientConfig {
    HubClientConfig::new(origin, HubApiKey::new(TEST_API_KEY).unwrap())
}

fn host_attr(id: &str) -> HubHostAttributionV2 {
    HubHostAttributionV2 {
        host_id: id.to_owned(),
        os: Some("linux".to_owned()),
        arch: Some("x86_64".to_owned()),
    }
}

#[test]
fn hub_origin_enforces_https_on_non_loopback_and_rejects_localhost_and_malformed_urls() {
    // Valid HTTPS and loopback HTTP origins.
    let https_default = HubOrigin::parse("https://Hub.Example.Test").expect("https origin");
    assert_eq!(https_default.scheme, HubScheme::Https);
    assert_eq!(https_default.host, "hub.example.test");
    assert_eq!(https_default.connect_port, 443);
    assert_eq!(https_default.authority, "hub.example.test");
    assert_eq!(https_default.origin, "https://hub.example.test");

    let https_port = HubOrigin::parse("https://100.64.0.10:8443").expect("https ip:port");
    assert_eq!(https_port.scheme, HubScheme::Https);
    assert_eq!(https_port.connect_port, 8443);
    assert_eq!(https_port.authority, "100.64.0.10:8443");

    let loopback = HubOrigin::parse("http://127.0.0.1:8780").expect("loopback http");
    assert_eq!(loopback.scheme, HubScheme::HttpLoopback);
    assert_eq!(loopback.host, "127.0.0.1");
    assert_eq!(loopback.connect_port, 8780);

    let https_loopback = HubOrigin::parse("https://127.0.0.1:8443").expect("loopback https");
    assert_eq!(https_loopback.scheme, HubScheme::Https);

    // Non-loopback plaintext HTTP is rejected fail-closed as InsecureUrl.
    for insecure in [
        "http://hub.example.test",
        "http://hub.example.test:8780",
        "http://100.64.0.10:8780",
    ] {
        let err = HubOrigin::parse(insecure).expect_err("non-loopback http must fail");
        assert!(
            matches!(err, RemoteError::InsecureUrl { .. }),
            "expected InsecureUrl for {insecure}, got {err:?}"
        );
        assert_eq!(err.code(), "insecure_hub_url");
    }

    // Forbidden hosts (`localhost`), paths, queries, fragments, credentials, IPv6, bad ports.
    for invalid in [
        "",
        "ftp://hub.example.test",
        "http://localhost:8780",
        "https://localhost:8443",
        "https://sub.localhost:8443",
        "https://hub.example.test/api/v2",
        "https://hub.example.test/",
        "https://hub.example.test?token=abc",
        "https://hub.example.test#frag",
        "https://user:pass@hub.example.test",
        "https://[::1]:8443",
        "https://0.0.0.0:8443",
        "https://169.254.169.254:8443",
        "https://hub.example.test:0",
        "https://hub.example.test:08443",
        "https://hub.example.test:99999",
        "https://hub.example.test\\evil",
        " https://hub.example.test",
    ] {
        let err = HubOrigin::parse(invalid).expect_err("invalid origin must fail");
        assert!(
            matches!(err, RemoteError::InvalidUrl { .. }),
            "expected InvalidUrl for {invalid:?}, got {err:?}"
        );
        assert_eq!(err.code(), "invalid_hub_url");
    }
}

#[test]
fn api_key_loader_enforces_permissions_regular_files_size_cap_and_redaction() {
    let key = HubApiKey::new(TEST_API_KEY).expect("valid key");
    let dbg = format!("{key:?}");
    assert!(!dbg.contains(TEST_API_KEY), "Debug must redact key: {dbg}");
    assert!(dbg.contains("[REDACTED]"));

    let cfg = HubClientConfig::new(
        HubOrigin::parse("https://hub.example.test").unwrap(),
        key.clone(),
    );
    let cfg_dbg = format!("{cfg:?}");
    assert!(
        !cfg_dbg.contains(TEST_API_KEY),
        "HubClientConfig Debug must redact key: {cfg_dbg}"
    );

    // Invalid in-memory keys fail closed.
    for bad in ["", "   ", "has space", "line\nbreak", "tab\there"] {
        let err = HubApiKey::new(bad).expect_err("invalid key must fail");
        assert_eq!(err.code(), "hub_auth_failed");
    }

    let tmp = TempDir::new().expect("tempdir");

    // Valid mode-0600 key file with trailing CRLF loads cleanly.
    let good_file = tmp.path().join("hub.key");
    fs::write(&good_file, format!("{TEST_API_KEY}\r\n")).expect("write key file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&good_file, fs::Permissions::from_mode(0o600)).expect("chmod 600");
    }
    let loaded = HubApiKey::from_file(&good_file).expect("load 0600 key file");
    assert_eq!(loaded, key);

    let config = anvil_core::ConfigLayer {
        api_key_file: Some("~/hub.key".to_owned()),
        ..Default::default()
    };
    let resolve = |file, value: &str| {
        HubApiKey::from_operator(file, &config, |name| match name {
            "HOME" => Some(tmp.path().as_os_str().to_owned()),
            anvil_remote::HUB_API_KEY_ENV => Some(value.into()),
            _ => None,
        })
    };
    assert_eq!(resolve(Some(&good_file), "other").unwrap(), key);
    assert_eq!(
        resolve(None, "other").unwrap(),
        HubApiKey::new("other").unwrap()
    );
    assert_eq!(resolve(None, "").unwrap(), key);
    assert!(resolve(Some(tmp.path()), TEST_API_KEY).is_err());

    // Directory is refused.
    assert!(HubApiKey::from_file(tmp.path()).is_err());

    // Oversized file is refused.
    let big_file = tmp.path().join("big.key");
    fs::write(&big_file, "a".repeat(5000)).expect("write oversized key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&big_file, fs::Permissions::from_mode(0o600)).expect("chmod 600");
    }
    assert!(HubApiKey::from_file(&big_file).is_err());

    // Unix-specific permission and symlink guards.
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let loose_file = tmp.path().join("loose.key");
        fs::write(&loose_file, TEST_API_KEY).expect("write loose key");
        fs::set_permissions(&loose_file, fs::Permissions::from_mode(0o644)).expect("chmod 644");
        let perm_err = HubApiKey::from_file(&loose_file).expect_err("0644 key file must fail");
        assert_eq!(perm_err.code(), "hub_auth_failed");
        assert!(
            perm_err.to_string().contains("chmod 600"),
            "unexpected error: {perm_err}"
        );

        let link_path = tmp.path().join("link.key");
        symlink(&good_file, &link_path).expect("create symlink");
        let link_err = HubApiKey::from_file(&link_path).expect_err("symlink key file must fail");
        assert_eq!(link_err.code(), "hub_auth_failed");
    }
}

async fn plan_sample_prd(
    client: &HubClient,
    prd_id: &str,
    host_id: &str,
    title: Option<&str>,
    notes: Option<&str>,
) -> (String, String) {
    let parsed = client
        .parse_prd(
            PROJECT_KEY,
            prd_id,
            &HubPrdParseRequestV2 {
                actor: "human:owner".to_owned(),
                host: host_attr(host_id),
                markdown: SAMPLE_PRD_MD.to_owned(),
                title: title.map(str::to_owned),
                expected_revision: None,
            },
        )
        .await
        .expect("parse_prd");
    assert_eq!(parsed.prd.prd_id, format!("PRD-{prd_id}"));

    let prds = client.list_prds(PROJECT_KEY).await.expect("list_prds");
    assert!(prds.prds.iter().any(|p| p.prd_id == parsed.prd.prd_id));
    let shown_prd = client
        .show_prd(PROJECT_KEY, prd_id)
        .await
        .expect("show_prd");
    assert!(shown_prd.markdown.contains("Remote Client Integration PRD"));

    let approved = client
        .approve_prd(
            PROJECT_KEY,
            prd_id,
            &HubPrdApproveRequestV2 {
                actor: "human:owner".to_owned(),
                host: host_attr(host_id),
                action: HubPrdApproveActionV2::Approve,
                notes: notes.map(str::to_owned),
                expected_revision: Some(parsed.prd.revision),
            },
        )
        .await
        .expect("approve_prd");
    assert_eq!(approved.action, HubPrdApproveActionV2::Approve);

    let planned = client
        .plan_prd(
            PROJECT_KEY,
            prd_id,
            &HubPlanRequestV2 {
                actor: "human:owner".to_owned(),
                host: host_attr(host_id),
                expected_prd_revision: Some(approved.prd.revision),
                prune_force: false,
            },
        )
        .await
        .expect("plan_prd");
    assert!(planned.tasks >= 2);
    assert!(planned.created_tasks.len() >= 2);
    (
        planned.created_tasks[0].clone(),
        planned.created_tasks[1].clone(),
    )
}

fn claim_request(host_id: &str) -> HubClaimRequestV2 {
    HubClaimRequestV2 {
        actor: "agent:sat".to_owned(),
        host: host_attr(host_id),
        session_id: None,
        branch: None,
        lease_minutes: Some(30.0),
        expected_state_version: None,
    }
}

fn submit_request(host_id: &str, claim_id: String, duration_ms: u64) -> HubSubmitRequestV2 {
    HubSubmitRequestV2 {
        actor: "agent:sat".to_owned(),
        host: host_attr(host_id),
        claim_id,
        summary: "Completed remote task".to_owned(),
        files_changed: vec!["src/remote_alpha.rs".to_owned()],
        commit_sha: Some("1".repeat(40)),
        commands_run: vec![HubCommandProofV2 {
            command: "cargo test --locked -p anvil-remote".to_owned(),
            exit_code: 0,
            stdout_digest: sha256_hex(b"ok"),
            stderr_digest: sha256_hex(b""),
            duration_ms,
        }],
        pushed_commit_verified: false,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_loopback_hub_server_exercises_all_18_endpoints_async_and_blocking() {
    let fixture = LiveHubFixture::start().await;
    let client = HubClient::new(test_config(fixture.origin.clone())).expect("build HubClient");

    // GET /status
    let status = client.status(PROJECT_KEY).await.expect("status");
    assert_eq!(status.project_key, PROJECT_KEY);
    assert_eq!(status.project_id, PROJECT_KEY);

    let (first_task_id, second_task_id) = plan_sample_prd(
        &client,
        "remote-demo",
        "sat-linux-01",
        Some("Remote Client Integration PRD"),
        Some("Approved for remote client TDD"),
    )
    .await;

    // POST /tasks/add (PRD-scoped)
    let added = client
        .add_task(
            PROJECT_KEY,
            &HubAddTaskRequestV2 {
                actor: "agent:sat".to_owned(),
                host: host_attr("sat-linux-01"),
                prd_id: Some("PRD-remote-demo".to_owned()),
                title: "Extra remote task".to_owned(),
                description: "Added via anvil-remote".to_owned(),
                priority: TaskPriority::Medium,
                task_type: TaskType::Refactor,
                dependencies: Vec::new(),
                conflict_files: vec!["src/remote_extra.rs".to_owned()],
                verification_commands: vec!["cargo test --locked -p anvil-remote".to_owned()],
                acceptance_criteria: vec!["Compiles cleanly".to_owned()],
            },
        )
        .await
        .expect("add_task");
    assert_eq!(added.task.task_type, TaskType::Refactor);

    // GET /tasks (filtered) and GET /next (filtered)
    let ready_list = client
        .list_tasks(
            PROJECT_KEY,
            Some("PRD-remote-demo"),
            Some(TaskStatus::Ready),
        )
        .await
        .expect("list_tasks");
    assert!(ready_list.total >= 2);
    let next_resp = client
        .next(PROJECT_KEY, Some("PRD-remote-demo"))
        .await
        .expect("next");
    assert!(next_resp.task.is_some());

    // GET /tasks/{task_id} and GET /tasks/{task_id}/packet (including qualified IDs with `:`)
    let shown_task = client
        .show_task(PROJECT_KEY, &first_task_id)
        .await
        .expect("show_task");
    assert_eq!(shown_task.task.id, first_task_id);
    let packet = client
        .get_packet(PROJECT_KEY, &first_task_id)
        .await
        .expect("get_packet");
    assert!(packet.markdown.contains("Work Packet"));

    // POST /tasks/{task_id}/claim
    let claimed = client
        .claim_task(
            PROJECT_KEY,
            &first_task_id,
            &HubClaimRequestV2 {
                session_id: Some("sess-remote-1".to_owned()),
                branch: Some("feat/remote-t001".to_owned()),
                ..claim_request("sat-linux-01")
            },
        )
        .await
        .expect("claim_task");
    assert_eq!(claimed.claim.host_id.as_deref(), Some("sat-linux-01"));

    // POST /tasks/{task_id}/ask and POST /questions/{question_id}/answer
    let asked = client
        .ask_question(
            PROJECT_KEY,
            &first_task_id,
            &HubAskQuestionRequestV2 {
                actor: "agent:sat".to_owned(),
                host: host_attr("sat-linux-01"),
                claim_id: Some(claimed.claim.claim_id.clone()),
                question: "Confirm TLS ALPN header?".to_owned(),
                assumption: Some("http/1.1".to_owned()),
                block_task: false,
            },
        )
        .await
        .expect("ask_question");
    let answered = client
        .answer_question(
            PROJECT_KEY,
            &asked.question.question_id,
            &HubAnswerQuestionRequestV2 {
                actor: "human:owner".to_owned(),
                host: host_attr("sat-linux-01"),
                decision: QuestionAnswerDecisionV2::Agree,
                answer: "Confirmed http/1.1".to_owned(),
            },
        )
        .await
        .expect("answer_question");
    assert_eq!(answered.question_id, asked.question.question_id);

    // POST /tasks/{task_id}/submit
    let submitted = client
        .submit_task(
            PROJECT_KEY,
            &first_task_id,
            &submit_request("sat-linux-01", claimed.claim.claim_id.clone(), 15),
        )
        .await
        .expect("submit_task");
    assert_eq!(submitted.host_id, "sat-linux-01");

    // POST /tasks/{task_id}/apply
    let applied = client
        .apply_task(
            PROJECT_KEY,
            &first_task_id,
            &HubApplyRequestV2 {
                actor: "human:reviewer".to_owned(),
                host: host_attr("sat-linux-01"),
                decision: HubApplyDecisionV2::Approved,
                notes: Some("Looks good".to_owned()),
                commit_sha: Some("1".repeat(40)),
                pushed_commit_verified: false,
            },
        )
        .await
        .expect("apply_task");
    assert_eq!(applied.decision, HubApplyDecisionV2::Approved);

    // Claim & POST /tasks/{task_id}/release on second task
    let claimed2 = client
        .claim_task(
            PROJECT_KEY,
            &second_task_id,
            &HubClaimRequestV2 {
                session_id: Some("sess-remote-2".to_owned()),

                ..claim_request("sat-linux-01")
            },
        )
        .await
        .expect("claim second task");
    let released = client
        .release_task(
            PROJECT_KEY,
            &second_task_id,
            &HubReleaseRequestV2 {
                actor: "agent:sat".to_owned(),
                host: host_attr("sat-linux-01"),
                claim_id: Some(claimed2.claim.claim_id.clone()),
                reason: Some("Switching focus".to_owned()),
                force: false,
            },
        )
        .await
        .expect("release_task");
    assert_eq!(released.status, TaskStatus::Ready);

    // Verify BlockingHubClient nested-runtime refusal (both construct and moved-in drop)
    //     plus real synchronous round-trips on a dedicated non-Tokio thread.
    let nested_construct_err = BlockingHubClient::new(test_config(fixture.origin.clone()))
        .expect_err(
            "constructing BlockingHubClient inside Tokio runtime must fail cleanly, not panic",
        );
    assert_eq!(nested_construct_err.code(), "hub_runtime_error");

    let origin_for_move = fixture.origin.clone();
    let moved_client = std::thread::spawn(move || {
        BlockingHubClient::new(test_config(origin_for_move))
            .expect("construct BlockingHubClient outside Tokio")
    })
    .join()
    .expect("thread join");
    let nested_call_err = moved_client
        .status(PROJECT_KEY)
        .expect_err("invoking moved BlockingHubClient inside Tokio must fail cleanly, not panic");
    assert_eq!(nested_call_err.code(), "hub_runtime_error");
    // Dropping `moved_client` inside the async test must shut down cleanly without panicking.
    drop(moved_client);

    let blocking_origin = fixture.origin.clone();
    let blocking_status = std::thread::spawn(move || {
        let blocking =
            BlockingHubClient::new(test_config(blocking_origin)).expect("build BlockingHubClient");
        let st = blocking.status(PROJECT_KEY).expect("blocking status");
        let closed = blocking
            .close_prd(
                PROJECT_KEY,
                "remote-demo",
                &HubPrdCloseRequestV2 {
                    actor: "human:owner".to_owned(),
                    host: host_attr("sat-linux-01"),
                    resolution: HubPrdCloseResolutionV2::Archived,
                    reason: "Completed remote client TDD".to_owned(),
                    superseded_by: None,
                },
            )
            .expect("blocking close_prd");
        (st, closed)
    })
    .join()
    .expect("blocking thread must not panic");
    assert_eq!(blocking_status.0.project_key, PROJECT_KEY);
    assert_eq!(
        blocking_status.1.resolution,
        HubPrdCloseResolutionV2::Archived
    );

    fixture.stop().await;
}

#[tokio::test]
async fn hub_client_fails_closed_on_auth_unreachable_custody_lease_expired_and_zero_local_side_effects()
 {
    // Give the client an actual isolated working directory and Rust home without
    // changing cwd or the environment of other tests running in this process.
    if std::env::var_os("ANVIL_REMOTE_TEST_ISOLATED").is_none() {
        let scratch = TempDir::new().unwrap();
        let home = scratch.path().join("rust-home");
        let output = Command::new(std::env::current_exe().unwrap())
            .current_dir(scratch.path())
            .env("ANVIL_REMOTE_TEST_ISOLATED", "1")
            .env("ANVIL_RS_HOME", &home)
            .env_remove("ANVIL_RS_STATE_DIR")
            .args(["--exact", "hub_client_fails_closed_on_auth_unreachable_custody_lease_expired_and_zero_local_side_effects"])
            .output().unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "isolated remote test failed: {stdout} {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!scratch.path().join(".anvil-rs").exists());
        assert!(!home.exists());
        return;
    }
    let fixture = LiveHubFixture::start().await;

    // Unauthorized token returns HubAuthFailed (`hub_auth_failed`) and never echoes the token.
    let bad_token = "wrong-secret-token-999999999999";
    let bad_client = HubClient::new(HubClientConfig::new(
        fixture.origin.clone(),
        HubApiKey::new(bad_token).unwrap(),
    ))
    .unwrap();
    let auth_err = bad_client
        .status(PROJECT_KEY)
        .await
        .expect_err("wrong bearer token must fail");
    assert!(
        matches!(auth_err, RemoteError::HubAuthFailed { status: 401, .. }),
        "expected HubAuthFailed(401), got {auth_err:?}"
    );
    assert_eq!(auth_err.code(), "hub_auth_failed");
    assert!(!auth_err.to_string().contains(bad_token));
    assert!(!format!("{auth_err:?}").contains(bad_token));
    assert!(!auth_err.recovery_hint().is_empty());

    // Path injection / traversal arguments are rejected before any network I/O.
    let ok_client = HubClient::new(test_config(fixture.origin.clone())).unwrap();
    for bad_seg in ["", "..", "a/b", "task?api_key=leak", "bad\nline"] {
        let err = ok_client
            .show_task(PROJECT_KEY, bad_seg)
            .await
            .expect_err("invalid path segment must fail");
        assert!(matches!(err, RemoteError::InvalidInput { .. }));
        assert_eq!(err.code(), "invalid_request");
    }

    let (t1, t2) = plan_sample_prd(&ok_client, "err-demo", "sat-alpha", None, None).await;

    // Host custody mismatch on submit -> HubApi { code: HostCustodyMismatch }.
    let claim1 = ok_client
        .claim_task(PROJECT_KEY, &t1, &claim_request("sat-alpha"))
        .await
        .expect("claim t1");
    let custody_err = ok_client
        .submit_task(
            PROJECT_KEY,
            &t1,
            &HubSubmitRequestV2 {
                summary: "wrong host".to_owned(),

                commit_sha: Some("2".repeat(40)),
                ..submit_request("sat-beta", claim1.claim.claim_id.clone(), 5)
            },
        )
        .await
        .expect_err("mismatched host must fail");
    assert!(
        matches!(
            custody_err,
            RemoteError::HubApi { ref detail, .. } if detail.code == HubErrorCodeV2::HostCustodyMismatch
        ),
        "expected HostCustodyMismatch, got {custody_err:?}"
    );
    assert_eq!(custody_err.code(), "host_custody_mismatch");

    // Expired lease -> RemoteError::LeaseExpired (`lease_expired`).
    let store = Store::open(&fixture.state_dir).expect("open fixture store");
    let past = Timestamp::parse_rfc3339_z("2025-01-01T00:00:00Z").expect("past ts");
    let expired_cid = ClaimId::new("CLM-expired-remote").expect("claim id");
    store
        .claim_task_with_host(
            ClaimTaskInput {
                task_id: anvil_core::TaskId::new(&t2).expect("task id"),
                claim_id: expired_cid.clone(),
                holder: ActorId::new("agent:sat").expect("actor"),
                lease_ttl_secs: 60,
                max_claim_age_secs: 240,
                identity: ClaimIdentity::default(),
                now: past,
            },
            None,
            HostAttribution::new(
                Some(HostId::new("sat-alpha").unwrap()),
                Some("linux".to_owned()),
                Some("x86_64".to_owned()),
            )
            .unwrap(),
        )
        .expect("seed expired claim");
    let lease_err = ok_client
        .submit_task(
            PROJECT_KEY,
            &t2,
            &HubSubmitRequestV2 {
                summary: "late submit".to_owned(),
                files_changed: vec!["src/remote_beta.rs".to_owned()],
                commit_sha: Some("3".repeat(40)),
                ..submit_request("sat-alpha", expired_cid.to_string(), 5)
            },
        )
        .await
        .expect_err("expired claim submit must fail");
    assert!(
        matches!(lease_err, RemoteError::LeaseExpired { .. }),
        "expected LeaseExpired, got {lease_err:?}"
    );
    assert_eq!(lease_err.code(), "lease_expired");
    assert!(!lease_err.recovery_hint().is_empty());

    // Stopped Hub endpoint -> HubUnreachable (`hub_unreachable`, retryable) and zero local `.anvil-rs`.
    let stopped_origin = fixture.origin.clone();
    fixture.stop().await;

    let unreachable_client = HubClient::new(test_config(stopped_origin).with_timeouts(
        Duration::from_millis(500),
        Duration::from_millis(500),
        Duration::from_secs(2),
    ))
    .unwrap();
    let down_err = unreachable_client
        .status(PROJECT_KEY)
        .await
        .expect_err("stopped hub must return hub_unreachable");
    assert!(
        matches!(down_err, RemoteError::HubUnreachable { .. }),
        "expected HubUnreachable, got {down_err:?}"
    );
    assert_eq!(down_err.code(), "hub_unreachable");
    assert!(down_err.is_retryable());
    assert!(!down_err.recovery_hint().is_empty());
}

// Run the peer and client together. A stalled peer stays connected until the
// client times out, and never leaves a listener or detached server task behind.
async fn status_error_from_peer(
    scheme: &str,
    response: Option<&str>,
    configure: impl FnOnce(HubClientConfig) -> HubClientConfig,
) -> RemoteError {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let origin =
        HubOrigin::parse(&format!("{scheme}://{}", listener.local_addr().unwrap())).unwrap();
    let client = HubClient::new(configure(test_config(origin))).unwrap();
    let peer = async {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0u8; 4096];
        assert_ne!(stream.read(&mut request).await.unwrap(), 0);
        match response {
            Some(bytes) => stream.write_all(bytes.as_bytes()).await.unwrap(),
            None => std::future::pending().await,
        }
    };
    let request = client.status("demo");
    tokio::pin!(request);
    tokio::select! {
        () = peer => request.await,
        result = &mut request => result,
    }
    .expect_err("mock Hub must fail")
}

#[tokio::test]
async fn hub_client_refuses_redirects_enforces_timeouts_response_size_cap_and_tls_verification() {
    let redirect = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9999/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let error = status_error_from_peer("http", Some(redirect), std::convert::identity).await;
    assert_eq!(error, RemoteError::RedirectRefused { status: 302 });
    assert_eq!(error.code(), "hub_redirect_refused");

    let error = status_error_from_peer("http", None, |config| {
        config.with_timeouts(
            Duration::from_millis(200),
            Duration::from_millis(200),
            Duration::from_millis(150),
        )
    })
    .await;
    assert!(
        matches!(&error, RemoteError::HubUnreachable { reason, .. } if reason.contains("timed out")),
        "{error:?}"
    );
    assert_eq!(error.code(), "hub_unreachable");

    // Refuse an oversized Content-Length even without a body. For a chunked
    // response the limit must also apply to the sum of individually small chunks.
    let chunk = "x".repeat(32);
    for body in [
        "Content-Length: 256\r\n\r\n".to_owned(),
        format!(
            "Transfer-Encoding: chunked\r\n\r\n20\r\n{chunk}\r\n20\r\n{chunk}\r\n1\r\nx\r\n0\r\n\r\n"
        ),
        format!(
            "Transfer-Encoding: chunked\r\n\r\n100\r\n{}\r\n0\r\n\r\n",
            "x".repeat(256)
        ),
    ] {
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n{body}"
        );
        let error = status_error_from_peer("http", Some(&response), |config| {
            config.with_max_response_bytes(64)
        })
        .await;
        assert_eq!(error, RemoteError::ResponseTooLarge { limit_bytes: 64 });
        assert_eq!(error.code(), "hub_response_too_large");
    }

    let origin = HubOrigin::parse("https://hub.example.test").unwrap();
    HubClient::new(test_config(origin))
        .unwrap()
        .tls_connector()
        .expect("platform TLS connector must initialize");

    let plaintext = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}";
    let timeout = Duration::from_secs(2);
    let error = status_error_from_peer("https", Some(plaintext), |config| {
        config.with_timeouts(timeout, timeout, timeout)
    })
    .await;
    assert!(
        matches!(&error, RemoteError::HubUnreachable { reason, .. } if reason.contains("TLS handshake")),
        "{error:?}"
    );
    assert_eq!(error.code(), "hub_unreachable");
}

#[tokio::test]
async fn f002_and_f003_redact_api_key_in_all_error_detail_fields_and_reject_overflowing_timeouts() {
    let second = Duration::from_secs(1);
    for (connect, request) in [
        (second, Duration::MAX),
        (Duration::MAX, Duration::from_secs(5)),
    ] {
        let origin = HubOrigin::parse("http://127.0.0.1:1").unwrap();
        let client =
            HubClient::new(test_config(origin).with_timeouts(connect, second, request)).unwrap();
        let error = client.status("demo").await.expect_err("oversized timeout");
        assert!(matches!(error, RemoteError::InvalidInput { .. }));
        assert_eq!(error.code(), "invalid_request");
    }

    for code in ["lease_expired", "conflict_locked"] {
        let body = serde_json::json!({
            "ok": false,
            "api_version": "2.0",
            "error": {
                "code": code,
                "message": format!("{code} {TEST_API_KEY}"),
                "retryable": false,
                "claim_id": format!("CLM-{TEST_API_KEY}"),
                "holder_actor": format!("actor-{TEST_API_KEY}"),
                "holder_host_id": format!("host-{TEST_API_KEY}"),
                "lease_expires_at": format!("2026-{TEST_API_KEY}"),
                "expected_commit_sha": format!("sha-{TEST_API_KEY}")
            }
        })
        .to_string();
        let response = format!(
            "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let error = status_error_from_peer("http", Some(&response), std::convert::identity).await;
        assert!(matches!(
            (code, &error),
            ("lease_expired", RemoteError::LeaseExpired { .. })
                | ("conflict_locked", RemoteError::HubApi { .. })
        ));
        assert_eq!(error.code(), code);
        assert!(
            !error.to_string().contains(TEST_API_KEY),
            "{code} Display leaked key"
        );
        assert!(
            !format!("{error:?}").contains(TEST_API_KEY),
            "{code} Debug leaked key"
        );
    }
}
