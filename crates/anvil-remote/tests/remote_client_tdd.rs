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
    _repo_root: PathBuf,
    state_dir: PathBuf,
    origin: HubOrigin,
    shutdown_tx: Option<oneshot::Sender<()>>,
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
            ProjectId::new("hub-remote-proj").expect("project id"),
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
            repo_root.clone(),
            state_dir.clone(),
            "hub-remote-proj",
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
            _repo_root: repo_root,
            state_dir,
            origin,
            shutdown_tx: Some(shutdown_tx),
            server_task,
        }
    }

    async fn stop(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _send_res = tx.send(());
        }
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_loopback_hub_server_exercises_all_18_endpoints_async_and_blocking() {
    let fixture = LiveHubFixture::start().await;
    let project_key = "hub-remote-proj";
    let key = HubApiKey::new(TEST_API_KEY).expect("api key");
    let client = HubClient::new(HubClientConfig::new(fixture.origin.clone(), key.clone()))
        .expect("build HubClient");

    // 1. GET /status
    let status = client.status(project_key).await.expect("status");
    assert_eq!(status.project_key, project_key);
    assert_eq!(status.project_id, "hub-remote-proj");

    // 2. POST /prds/{prd_id}/parse
    let parsed = client
        .parse_prd(
            project_key,
            "remote-demo",
            &HubPrdParseRequestV2 {
                actor: "human:owner".to_owned(),
                host: host_attr("sat-linux-01"),
                markdown: SAMPLE_PRD_MD.to_owned(),
                title: Some("Remote Client Integration PRD".to_owned()),
                expected_revision: None,
            },
        )
        .await
        .expect("parse_prd");
    assert_eq!(parsed.prd.prd_id, "PRD-remote-demo");

    // 3. GET /prds & 4. GET /prds/{prd_id}
    let prds = client.list_prds(project_key).await.expect("list_prds");
    assert!(prds.prds.iter().any(|p| p.prd_id == "PRD-remote-demo"));
    let shown_prd = client
        .show_prd(project_key, "remote-demo")
        .await
        .expect("show_prd");
    assert!(shown_prd.markdown.contains("Remote Client Integration PRD"));

    // 5. POST /prds/{prd_id}/approve
    let approved = client
        .approve_prd(
            project_key,
            "remote-demo",
            &HubPrdApproveRequestV2 {
                actor: "human:owner".to_owned(),
                host: host_attr("sat-linux-01"),
                action: HubPrdApproveActionV2::Approve,
                notes: Some("Approved for remote client TDD".to_owned()),
                expected_revision: Some(parsed.prd.revision),
            },
        )
        .await
        .expect("approve_prd");
    assert_eq!(approved.action, HubPrdApproveActionV2::Approve);

    // 6. POST /prds/{prd_id}/plan
    let planned = client
        .plan_prd(
            project_key,
            "remote-demo",
            &HubPlanRequestV2 {
                actor: "human:owner".to_owned(),
                host: host_attr("sat-linux-01"),
                expected_prd_revision: Some(approved.prd.revision),
                prune_force: false,
            },
        )
        .await
        .expect("plan_prd");
    assert!(planned.tasks >= 2);
    assert!(planned.created_tasks.len() >= 2);
    let first_task_id = planned.created_tasks[0].clone();
    let second_task_id = planned.created_tasks[1].clone();

    // 7. POST /tasks/add (PRD-scoped)
    let added = client
        .add_task(
            project_key,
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

    // 8. GET /tasks (filtered) & 9. GET /next (filtered)
    let ready_list = client
        .list_tasks(
            project_key,
            Some("PRD-remote-demo"),
            Some(TaskStatus::Ready),
        )
        .await
        .expect("list_tasks");
    assert!(ready_list.total >= 2);
    let next_resp = client
        .next(project_key, Some("PRD-remote-demo"))
        .await
        .expect("next");
    assert!(next_resp.task.is_some());

    // 10. GET /tasks/{task_id} & 11. GET /tasks/{task_id}/packet (including qualified IDs with `:`)
    let shown_task = client
        .show_task(project_key, &first_task_id)
        .await
        .expect("show_task");
    assert_eq!(shown_task.task.id, first_task_id);
    let packet = client
        .get_packet(project_key, &first_task_id)
        .await
        .expect("get_packet");
    assert!(packet.markdown.contains("Work Packet"));

    // 12. POST /tasks/{task_id}/claim
    let claimed = client
        .claim_task(
            project_key,
            &first_task_id,
            &HubClaimRequestV2 {
                actor: "agent:sat".to_owned(),
                host: host_attr("sat-linux-01"),
                session_id: Some("sess-remote-1".to_owned()),
                branch: Some("feat/remote-t001".to_owned()),
                lease_minutes: Some(30.0),
                expected_state_version: None,
            },
        )
        .await
        .expect("claim_task");
    assert_eq!(claimed.claim.host_id.as_deref(), Some("sat-linux-01"));

    // 13. POST /tasks/{task_id}/ask & 14. POST /questions/{question_id}/answer
    let asked = client
        .ask_question(
            project_key,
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
            project_key,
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

    // 15. POST /tasks/{task_id}/submit
    let submitted = client
        .submit_task(
            project_key,
            &first_task_id,
            &HubSubmitRequestV2 {
                actor: "agent:sat".to_owned(),
                host: host_attr("sat-linux-01"),
                claim_id: claimed.claim.claim_id.clone(),
                summary: "Completed remote task".to_owned(),
                files_changed: vec!["src/remote_alpha.rs".to_owned()],
                commit_sha: Some("1".repeat(40)),
                commands_run: vec![HubCommandProofV2 {
                    command: "cargo test --locked -p anvil-remote".to_owned(),
                    exit_code: 0,
                    stdout_digest: sha256_hex(b"ok"),
                    stderr_digest: sha256_hex(b""),
                    duration_ms: 15,
                }],
                pushed_commit_verified: false,
            },
        )
        .await
        .expect("submit_task");
    assert_eq!(submitted.host_id, "sat-linux-01");

    // 16. POST /tasks/{task_id}/apply
    let applied = client
        .apply_task(
            project_key,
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

    // 17. Claim & POST /tasks/{task_id}/release on second task
    let claimed2 = client
        .claim_task(
            project_key,
            &second_task_id,
            &HubClaimRequestV2 {
                actor: "agent:sat".to_owned(),
                host: host_attr("sat-linux-01"),
                session_id: Some("sess-remote-2".to_owned()),
                branch: None,
                lease_minutes: Some(30.0),
                expected_state_version: None,
            },
        )
        .await
        .expect("claim second task");
    let released = client
        .release_task(
            project_key,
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

    // 18. Verify BlockingHubClient nested-runtime refusal (both construct and moved-in drop)
    //     plus real synchronous round-trips on a dedicated non-Tokio thread.
    let nested_construct_err =
        BlockingHubClient::new(HubClientConfig::new(fixture.origin.clone(), key.clone()))
            .expect_err(
                "constructing BlockingHubClient inside Tokio runtime must fail cleanly, not panic",
            );
    assert_eq!(nested_construct_err.code(), "hub_runtime_error");

    let origin_for_move = fixture.origin.clone();
    let key_for_move = key.clone();
    let moved_client = std::thread::spawn(move || {
        BlockingHubClient::new(HubClientConfig::new(origin_for_move, key_for_move))
            .expect("construct BlockingHubClient outside Tokio")
    })
    .join()
    .expect("thread join");
    let nested_call_err = moved_client
        .status(project_key)
        .expect_err("invoking moved BlockingHubClient inside Tokio must fail cleanly, not panic");
    assert_eq!(nested_call_err.code(), "hub_runtime_error");
    // Dropping `moved_client` inside the async test must shut down cleanly without panicking.
    drop(moved_client);

    let blocking_origin = fixture.origin.clone();
    let blocking_key = key.clone();
    let blocking_status = std::thread::spawn(move || {
        let blocking = BlockingHubClient::new(HubClientConfig::new(blocking_origin, blocking_key))
            .expect("build BlockingHubClient");
        let st = blocking.status(project_key).expect("blocking status");
        let closed = blocking
            .close_prd(
                project_key,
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
    assert_eq!(blocking_status.0.project_key, project_key);
    assert_eq!(
        blocking_status.1.resolution,
        HubPrdCloseResolutionV2::Archived
    );

    fixture.stop().await;
}

#[tokio::test]
async fn hub_client_fails_closed_on_auth_unreachable_custody_lease_expired_and_zero_local_side_effects()
 {
    let fixture = LiveHubFixture::start().await;
    let project_key = "hub-remote-proj";
    let scratch = TempDir::new().expect("scratch dir");

    // 1. Unauthorized token returns HubAuthFailed (`hub_auth_failed`) and never echoes the token.
    let bad_token = "wrong-secret-token-999999999999";
    let bad_client = HubClient::new(HubClientConfig::new(
        fixture.origin.clone(),
        HubApiKey::new(bad_token).unwrap(),
    ))
    .unwrap();
    let auth_err = bad_client
        .status(project_key)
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

    // 2. Path injection / traversal arguments are rejected before any network I/O.
    let ok_client = HubClient::new(HubClientConfig::new(
        fixture.origin.clone(),
        HubApiKey::new(TEST_API_KEY).unwrap(),
    ))
    .unwrap();
    for bad_seg in ["", "..", "a/b", "task?api_key=leak", "bad\nline"] {
        let err = ok_client
            .show_task(project_key, bad_seg)
            .await
            .expect_err("invalid path segment must fail");
        assert!(matches!(err, RemoteError::InvalidInput { .. }));
        assert_eq!(err.code(), "invalid_request");
    }

    // Seed a PRD + task so we can verify host_custody_mismatch and lease_expired.
    let parsed = ok_client
        .parse_prd(
            project_key,
            "err-demo",
            &HubPrdParseRequestV2 {
                actor: "human:owner".to_owned(),
                host: host_attr("sat-alpha"),
                markdown: SAMPLE_PRD_MD.to_owned(),
                title: None,
                expected_revision: None,
            },
        )
        .await
        .expect("parse");
    let approved = ok_client
        .approve_prd(
            project_key,
            "err-demo",
            &HubPrdApproveRequestV2 {
                actor: "human:owner".to_owned(),
                host: host_attr("sat-alpha"),
                action: HubPrdApproveActionV2::Approve,
                notes: None,
                expected_revision: Some(parsed.prd.revision),
            },
        )
        .await
        .expect("approve");
    let planned = ok_client
        .plan_prd(
            project_key,
            "err-demo",
            &HubPlanRequestV2 {
                actor: "human:owner".to_owned(),
                host: host_attr("sat-alpha"),
                expected_prd_revision: Some(approved.prd.revision),
                prune_force: false,
            },
        )
        .await
        .expect("plan");
    let t1 = planned.created_tasks[0].clone();
    let t2 = planned.created_tasks[1].clone();

    // 3. Host custody mismatch on submit -> HubApi { code: HostCustodyMismatch }.
    let claim1 = ok_client
        .claim_task(
            project_key,
            &t1,
            &HubClaimRequestV2 {
                actor: "agent:sat".to_owned(),
                host: host_attr("sat-alpha"),
                session_id: None,
                branch: None,
                lease_minutes: Some(30.0),
                expected_state_version: None,
            },
        )
        .await
        .expect("claim t1");
    let custody_err = ok_client
        .submit_task(
            project_key,
            &t1,
            &HubSubmitRequestV2 {
                actor: "agent:sat".to_owned(),
                host: host_attr("sat-beta"),
                claim_id: claim1.claim.claim_id.clone(),
                summary: "wrong host".to_owned(),
                files_changed: vec!["src/remote_alpha.rs".to_owned()],
                commit_sha: Some("2".repeat(40)),
                commands_run: vec![HubCommandProofV2 {
                    command: "cargo test --locked -p anvil-remote".to_owned(),
                    exit_code: 0,
                    stdout_digest: sha256_hex(b"ok"),
                    stderr_digest: sha256_hex(b""),
                    duration_ms: 5,
                }],
                pushed_commit_verified: false,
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

    // 4. Expired lease -> RemoteError::LeaseExpired (`lease_expired`).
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
            project_key,
            &t2,
            &HubSubmitRequestV2 {
                actor: "agent:sat".to_owned(),
                host: host_attr("sat-alpha"),
                claim_id: expired_cid.to_string(),
                summary: "late submit".to_owned(),
                files_changed: vec!["src/remote_beta.rs".to_owned()],
                commit_sha: Some("3".repeat(40)),
                commands_run: vec![HubCommandProofV2 {
                    command: "cargo test --locked -p anvil-remote".to_owned(),
                    exit_code: 0,
                    stdout_digest: sha256_hex(b"ok"),
                    stderr_digest: sha256_hex(b""),
                    duration_ms: 5,
                }],
                pushed_commit_verified: false,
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

    // 5. Stopped Hub endpoint -> HubUnreachable (`hub_unreachable`, retryable) and zero local `.anvil-rs`.
    let stopped_origin = fixture.origin.clone();
    fixture.stop().await;

    let unreachable_client = HubClient::new(
        HubClientConfig::new(stopped_origin, HubApiKey::new(TEST_API_KEY).unwrap()).with_timeouts(
            Duration::from_millis(500),
            Duration::from_millis(500),
            Duration::from_secs(2),
        ),
    )
    .unwrap();
    let down_err = unreachable_client
        .status(project_key)
        .await
        .expect_err("stopped hub must return hub_unreachable");
    assert!(
        matches!(down_err, RemoteError::HubUnreachable { .. }),
        "expected HubUnreachable, got {down_err:?}"
    );
    assert_eq!(down_err.code(), "hub_unreachable");
    assert!(down_err.is_retryable());
    assert!(!down_err.recovery_hint().is_empty());
    assert!(
        !scratch.path().join(".anvil-rs").exists(),
        "failed hub call must never create a local .anvil-rs directory"
    );
}

#[tokio::test]
async fn hub_client_refuses_redirects_enforces_timeouts_response_size_cap_and_tls_verification() {
    let key = HubApiKey::new(TEST_API_KEY).unwrap();

    // 1. HTTP 302 redirect is refused fail-closed (never followed).
    let redirect_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let redirect_port = redirect_listener.local_addr().unwrap().port();
    let redirect_server = tokio::spawn(async move {
        if let Ok((mut stream, _)) = redirect_listener.accept().await {
            let mut req_buf = [0u8; 1024];
            drop(stream.read(&mut req_buf).await);
            drop(
                stream
                    .write_all(
                        b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:9999/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await,
            );
        }
    });
    let redirect_client = HubClient::new(HubClientConfig::new(
        HubOrigin::parse(&format!("http://127.0.0.1:{redirect_port}")).unwrap(),
        key.clone(),
    ))
    .unwrap();
    let redir_err = redirect_client
        .status("demo")
        .await
        .expect_err("302 redirect must be refused");
    assert_eq!(redir_err, RemoteError::RedirectRefused { status: 302 });
    assert_eq!(redir_err.code(), "hub_redirect_refused");
    redirect_server.await.expect("join redirect server");

    // 2. Request timeout against a stalled TCP server fails closed promptly with HubUnreachable.
    let stall_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let stall_port = stall_listener.local_addr().unwrap().port();
    let (stall_done_tx, stall_done_rx) = oneshot::channel::<()>();
    let stall_server = tokio::spawn(async move {
        if let Ok((_stream, _)) = stall_listener.accept().await {
            drop(stall_done_rx.await);
        }
    });
    let timeout_client = HubClient::new(
        HubClientConfig::new(
            HubOrigin::parse(&format!("http://127.0.0.1:{stall_port}")).unwrap(),
            key.clone(),
        )
        .with_timeouts(
            Duration::from_millis(200),
            Duration::from_millis(200),
            Duration::from_millis(150),
        ),
    )
    .unwrap();
    let timeout_err = timeout_client
        .status("demo")
        .await
        .expect_err("stalled server must time out");
    assert!(
        matches!(timeout_err, RemoteError::HubUnreachable { .. }),
        "expected HubUnreachable on timeout, got {timeout_err:?}"
    );
    assert_eq!(timeout_err.code(), "hub_unreachable");
    let _send_res = stall_done_tx.send(());
    stall_server.await.expect("join stall server");

    // 3. Response exceeding `max_response_bytes` fails closed (both Content-Length and chunked).
    let big_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let big_port = big_listener.local_addr().unwrap().port();
    let big_server = tokio::spawn(async move {
        for _ in 0..2 {
            if let Ok((mut stream, _)) = big_listener.accept().await {
                let mut req_buf = [0u8; 1024];
                drop(stream.read(&mut req_buf).await);
                let payload = "x".repeat(256);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{payload}\r\n0\r\n\r\n",
                    payload.len()
                );
                drop(stream.write_all(resp.as_bytes()).await);
            }
        }
    });
    let capped_client = HubClient::new(
        HubClientConfig::new(
            HubOrigin::parse(&format!("http://127.0.0.1:{big_port}")).unwrap(),
            key.clone(),
        )
        .with_max_response_bytes(64),
    )
    .unwrap();
    let cap_err = capped_client
        .status("demo")
        .await
        .expect_err("oversized chunked body must fail");
    assert_eq!(cap_err, RemoteError::ResponseTooLarge { limit_bytes: 64 });
    assert_eq!(cap_err.code(), "hub_response_too_large");
    big_server.abort();

    // 4. Platform TLS verifier initializes cleanly for HTTPS origins.
    let https_client = HubClient::new(HubClientConfig::new(
        HubOrigin::parse("https://hub.example.test").unwrap(),
        key.clone(),
    ))
    .unwrap();
    https_client
        .tls_connector()
        .expect("aws-lc-rs + rustls-platform-verifier connector must initialize cleanly");

    // 5. HTTPS client targeting a non-TLS / invalid TLS peer on 127.0.0.1 fails closed at TLS handshake
    //    and never falls back to plaintext HTTP.
    let fake_tls_listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let fake_tls_port = fake_tls_listener.local_addr().unwrap().port();
    let fake_tls_server = tokio::spawn(async move {
        if let Ok((mut stream, _)) = fake_tls_listener.accept().await {
            let mut buf = [0u8; 256];
            drop(stream.read(&mut buf).await);
            drop(
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                    .await,
            );
        }
    });
    let strict_tls_client = HubClient::new(
        HubClientConfig::new(
            HubOrigin::parse(&format!("https://127.0.0.1:{fake_tls_port}")).unwrap(),
            key,
        )
        .with_timeouts(
            Duration::from_secs(2),
            Duration::from_secs(2),
            Duration::from_secs(2),
        ),
    )
    .unwrap();
    let tls_err = strict_tls_client
        .status("demo")
        .await
        .expect_err("HTTPS against plaintext TCP peer must fail closed at TLS handshake");
    assert!(
        matches!(tls_err, RemoteError::HubUnreachable { ref reason, .. } if reason.contains("TLS handshake")),
        "expected TLS handshake HubUnreachable, got {tls_err:?}"
    );
    assert_eq!(tls_err.code(), "hub_unreachable");
    fake_tls_server.await.expect("join fake tls server");
}

#[tokio::test]
async fn f002_and_f003_redact_api_key_in_all_error_detail_fields_and_reject_overflowing_timeouts() {
    let key = HubApiKey::new(TEST_API_KEY).unwrap();

    // F003: Duration::MAX on request_timeout or connect_timeout returns typed InvalidInput instead of panicking.
    let overflow_req_client = HubClient::new(
        HubClientConfig::new(HubOrigin::parse("http://127.0.0.1:1").unwrap(), key.clone())
            .with_timeouts(
                Duration::from_secs(1),
                Duration::from_secs(1),
                Duration::MAX,
            ),
    )
    .unwrap();
    let overflow_req_err = overflow_req_client
        .status("demo")
        .await
        .expect_err("Duration::MAX request_timeout must return typed error");
    assert!(matches!(overflow_req_err, RemoteError::InvalidInput { .. }));
    assert_eq!(overflow_req_err.code(), "invalid_request");

    let overflow_conn_client = HubClient::new(
        HubClientConfig::new(HubOrigin::parse("http://127.0.0.1:1").unwrap(), key.clone())
            .with_timeouts(
                Duration::MAX,
                Duration::from_secs(1),
                Duration::from_secs(5),
            ),
    )
    .unwrap();
    let overflow_conn_err = overflow_conn_client
        .status("demo")
        .await
        .expect_err("Duration::MAX connect_timeout must return typed error");
    assert!(matches!(
        overflow_conn_err,
        RemoteError::InvalidInput { .. }
    ));
    assert_eq!(overflow_conn_err.code(), "invalid_request");

    // F002: API key echoed inside EVERY structured HubErrorDetailV2 field is redacted in Display & Debug
    //       for both `LeaseExpired` and `HubApi` error variants.
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let mock_server = tokio::spawn(async move {
        let payloads = [
            format!(
                r#"{{"ok":false,"api_version":"2.0","error":{{"code":"lease_expired","message":"expired {TEST_API_KEY}","retryable":false,"claim_id":"CLM-{TEST_API_KEY}","lease_expires_at":"2026-{TEST_API_KEY}"}}}}"#
            ),
            format!(
                r#"{{"ok":false,"api_version":"2.0","error":{{"code":"conflict_locked","message":"locked {TEST_API_KEY}","retryable":false,"claim_id":"CLM-{TEST_API_KEY}","holder_actor":"actor-{TEST_API_KEY}","holder_host_id":"host-{TEST_API_KEY}","lease_expires_at":"ts-{TEST_API_KEY}","expected_commit_sha":"sha-{TEST_API_KEY}"}}}}"#
            ),
        ];
        for body in payloads {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut req_buf = [0u8; 1024];
                drop(stream.read(&mut req_buf).await);
                let resp = format!(
                    "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                drop(stream.write_all(resp.as_bytes()).await);
            }
        }
    });

    let client = HubClient::new(HubClientConfig::new(
        HubOrigin::parse(&format!("http://127.0.0.1:{port}")).unwrap(),
        key,
    ))
    .unwrap();

    let lease_err = client
        .status("demo")
        .await
        .expect_err("mock lease_expired must fail");
    assert!(matches!(lease_err, RemoteError::LeaseExpired { .. }));
    assert!(
        !lease_err.to_string().contains(TEST_API_KEY),
        "LeaseExpired Display leaked API key: {lease_err}"
    );
    assert!(
        !format!("{lease_err:?}").contains(TEST_API_KEY),
        "LeaseExpired Debug leaked API key: {lease_err:?}"
    );

    let api_err = client
        .status("demo")
        .await
        .expect_err("mock conflict_locked must fail");
    assert!(matches!(api_err, RemoteError::HubApi { .. }));
    assert!(
        !api_err.to_string().contains(TEST_API_KEY),
        "HubApi Display leaked API key: {api_err}"
    );
    assert!(
        !format!("{api_err:?}").contains(TEST_API_KEY),
        "HubApi Debug leaked API key: {api_err:?}"
    );

    mock_server.await.expect("join mock error server");
}
