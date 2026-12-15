//! Refusal and git-mount diagnostic TDD checks for retired web execution/launcher routes (`T132`, `T138`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use anvil_core::{
    ActorId, ApprovalAuthority, EvidenceGatePolicy, PrdId, PrdStatus, ProjectId, TaskId, Timestamp,
    VerificationContract, parse_prd,
};
use anvil_protocol::v2::{
    ApiV2ErrorEnvelope, ExecutionConfirmation, ExecutionPreviewOperation, ExecutionPreviewRequest,
    HostDiagnosticsResponseV2, LlmProviderNameV2, LlmReasoningEffortV2, MetadataPreviewRequest,
    PlanConfirmRequestV2, PlanOutcomeV2, PlanPreviewRequestV2, PreviewResponseV2,
};
use anvil_server::{AnvilServer, EnrolledRepository, ServerConfig};
use anvil_store::{CreateTaskInput, ParsedPrdSyncMetadata, Store};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use serde::de::DeserializeOwned;
use tempfile::TempDir;
use tower::ServiceExt;

#[cfg(unix)]
fn write_mock_script(dir: &Path, name: &str, script_body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{script_body}\n")).expect("write mock script");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod 755");
    path
}

const EXEC_PRD_MD: &str = r#"# Project: Execution Wiring PRD

## Summary

Verify bounded local CLI execution across /execution/* and /plan/*.

## Goals

- Dispatch allowlisted local first-party CLIs strictly through LocalExecutionRunner.

## Requirements

- R001: Enforce single-use preview confirmation and fail closed when missing.

## Features

### F001: Bounded Execution

Wire local CLI execution cleanly.

**Requirements:** R001

## Tasks

### T001: Wire execution endpoints

**Feature:** F001
**Priority:** high
**Type:** feature
**Likely files:** crates/anvil-server/src/routes.rs

Wire bounded local execution endpoints.

**Acceptance criteria:**

- Single-use preview tokens are enforced.

**Verification:**

- `cargo test --locked -p anvil-server --test execution_tdd`
"#;

struct ExecHttpHarness {
    _tmp: TempDir,
    repo_root: PathBuf,
    state_dir: PathBuf,
    settings_path: PathBuf,
    repo_id: String,
    actor: ActorId,
}

impl ExecHttpHarness {
    fn new(create_initial_task: bool) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let repo_root = tmp.path().join("repo");
        let state_dir = repo_root.join(anvil_store::ANVIL_STATE_DIRNAME);
        let settings_path = tmp.path().join("settings.yaml");
        std::fs::create_dir_all(&repo_root).expect("mkdir repo");

        let actor = ActorId::new("exec-operator").expect("actor");
        let now = Timestamp::now();
        let store = Store::init(
            &state_dir,
            ProjectId::new("exec-demo").expect("pid"),
            "Execution Demo",
            actor.clone(),
            now,
            EvidenceGatePolicy::default(),
        )
        .expect("init store");

        let prd_id = PrdId::new("PRD-default").expect("prd");
        let parsed = parse_prd(EXEC_PRD_MD).expect("parse prd");
        store
            .sync_prd_bytes(
                prd_id.clone(),
                EXEC_PRD_MD.as_bytes(),
                ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
                actor.clone(),
                now,
            )
            .expect("sync prd");
        std::fs::create_dir_all(state_dir.join("prds")).expect("mkdir prds");
        std::fs::write(state_dir.join("prds/default.md"), EXEC_PRD_MD).expect("write prd");
        store
            .transition_prd(&prd_id, PrdStatus::Reviewed, None, None, actor.clone(), now)
            .expect("review prd");
        let auth = ApprovalAuthority::human_confirmed(actor.clone());
        store
            .transition_prd(
                &prd_id,
                PrdStatus::Approved,
                None,
                Some(&auth),
                actor.clone(),
                now,
            )
            .expect("approve prd");

        if create_initial_task {
            store
                .create_task(
                    CreateTaskInput {
                        task_id: TaskId::new("T001").expect("T001"),
                        prd_id,
                        title: "Wire execution endpoints".to_owned(),
                        acceptance_criteria: vec!["Single-use preview tokens enforced.".to_owned()],
                        conflict_files: vec!["crates/anvil-server/src/routes.rs".to_owned()],
                        conflict_groups: Vec::new(),
                        depends_on: Vec::new(),
                        verification_contract: VerificationContract {
                            required_commands: vec![
                                "cargo test --locked -p anvil-server --test execution_tdd"
                                    .to_owned(),
                            ],
                            ..VerificationContract::default()
                        },
                    },
                    actor.clone(),
                    now,
                )
                .expect("create T001");
        }

        let repo_id = EnrolledRepository::repository_id_for_root(&repo_root);
        Self {
            _tmp: tmp,
            repo_root,
            state_dir,
            settings_path,
            repo_id,
            actor,
        }
    }

    fn build_server(&self, allow_writes: bool) -> AnvilServer {
        let mut cfg = ServerConfig::loopback(self.settings_path.clone());
        cfg.bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 8780));
        cfg.allow_writes = allow_writes;
        cfg.actor = if allow_writes {
            Some(self.actor.clone())
        } else {
            None
        };
        cfg.repositories = vec![EnrolledRepository::new(
            "exec-repo",
            self.repo_root.clone(),
            self.state_dir.clone(),
            "exec-demo",
        )];
        AnvilServer::new(cfg).expect("build server")
    }
}

fn http_get(uri: &str) -> Request<Body> {
    Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(header::HOST, "127.0.0.1:8780")
        .body(Body::empty())
        .expect("build get")
}

fn http_post_json(uri: &str, csrf: Option<&str>, body: &impl serde::Serialize) -> Request<Body> {
    let bytes = serde_json::to_vec(body).expect("serialize body");
    let mut b = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::HOST, "127.0.0.1:8780")
        .header(header::ORIGIN, "http://127.0.0.1:8780")
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(tok) = csrf {
        b = b.header("X-Anvil-CSRF", tok);
    }
    b.body(Body::from(bytes)).expect("build post")
}

async fn decode_resp<T: DeserializeOwned>(resp: axum::response::Response) -> (StatusCode, T) {
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let parsed = serde_json::from_slice::<T>(&bytes).unwrap_or_else(|err| {
        panic!(
            "failed to decode response (status={status}): {err}\nbody={}",
            String::from_utf8_lossy(&bytes)
        )
    });
    (status, parsed)
}

#[cfg(unix)]
#[tokio::test]
async fn t132_retired_launch_model_plan_and_score_requests_are_rejected_with_zero_agents_started() {
    if std::env::var_os("ANVIL_T132_MOCK_BIN_CHILD").is_none() {
        let tmp = TempDir::new().expect("tempdir");
        let bin_dir = tmp.path().join("retired-mock-bin");
        std::fs::create_dir_all(&bin_dir).expect("mkdir mock bin");
        let spawn_marker = tmp.path().join("agent-started.marker");
        let script = format!(
            "printf \"started\\n\" >> \"{marker}\"\nexit 0\n",
            marker = spawn_marker.display()
        );
        for cli in ["claude", "codex", "agy", "pi"] {
            write_mock_script(&bin_dir, cli, &script);
        }
        let mut path_entries = vec![bin_dir];
        if let Some(existing) = std::env::var_os("PATH") {
            path_entries.extend(std::env::split_paths(&existing));
        }
        let mock_path = std::env::join_paths(path_entries).expect("join mock PATH");
        let exe = std::env::current_exe().expect("current test binary");
        let output = std::process::Command::new(exe)
            .arg("--exact")
            .arg("t132_retired_launch_model_plan_and_score_requests_are_rejected_with_zero_agents_started")
            .arg("--nocapture")
            .env("PATH", mock_path)
            .env("ANVIL_T132_MOCK_BIN_CHILD", "1")
            .output()
            .expect("spawn mock-PATH child test");
        assert!(
            output.status.success(),
            "mock-PATH child test failed: stdout={}\nstderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            !spawn_marker.exists(),
            "retired routes and model-planning refusals must start zero agent processes"
        );
        return;
    }

    let h = ExecHttpHarness::new(true);
    let server = h.build_server(true);
    let csrf = server.csrf_token().expect("csrf").to_owned();
    let router = server.router();

    // 1. Former harness probe route is retired (404 Not Found).
    let (st, err): (_, ApiV2ErrorEnvelope) = decode_resp(
        router
            .clone()
            .oneshot(http_get("/api/v2/harnesses"))
            .await
            .expect("harnesses"),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert!(!err.ok);

    // 2. Former execution & metadata launch routes are retired (404 Not Found).
    let retired_posts = [
        (
            format!("/api/v2/repositories/{}/execution/preview", h.repo_id),
            serde_json::to_value(ExecutionPreviewRequest {
                operation: ExecutionPreviewOperation::Run,
                prd_id: "default".to_owned(),
                task_id: "T001".to_owned(),
                task_version: "0".repeat(64),
                prior_inspection_id: None,
                options: None,
                wall_seconds: Some(30),
            })
            .expect("exec preview json"),
        ),
        (
            format!("/api/v2/repositories/{}/execution/confirm", h.repo_id),
            serde_json::to_value(ExecutionConfirmation {
                preview_id: "p".repeat(43),
                confirmed: true,
            })
            .expect("exec confirm json"),
        ),
        (
            format!(
                "/api/v2/repositories/{}/execution/metadata/preview",
                h.repo_id
            ),
            serde_json::to_value(MetadataPreviewRequest::default()).expect("meta preview json"),
        ),
        (
            format!(
                "/api/v2/repositories/{}/execution/metadata/confirm",
                h.repo_id
            ),
            serde_json::to_value(ExecutionConfirmation {
                preview_id: "m".repeat(43),
                confirmed: true,
            })
            .expect("meta confirm json"),
        ),
        (
            format!("/api/v2/repositories/{}/score/preview", h.repo_id),
            serde_json::json!({"prd_id": "default"}),
        ),
        (
            format!("/api/v2/repositories/{}/score/confirm", h.repo_id),
            serde_json::json!({"preview_id": "s".repeat(43), "confirmed": true}),
        ),
    ];
    for (path, payload) in retired_posts {
        let (st, err): (_, ApiV2ErrorEnvelope) = decode_resp(
            router
                .clone()
                .oneshot(http_post_json(&path, Some(&csrf), &payload))
                .await
                .expect("retired post"),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::NOT_FOUND,
            "expected 404 for retired route {path}"
        );
        assert!(!err.ok);
    }

    // 3. Former model-assisted plan requests (use_llm / provider / model / reasoning_effort) are rejected (400).
    let retired_plan_requests = [
        PlanPreviewRequestV2 {
            prd_id: Some("default".to_owned()),
            use_llm: true,
            ..Default::default()
        },
        PlanPreviewRequestV2 {
            prd_id: Some("default".to_owned()),
            provider: Some(LlmProviderNameV2::AgentSdk),
            ..Default::default()
        },
        PlanPreviewRequestV2 {
            prd_id: Some("default".to_owned()),
            model: Some("claude-sonnet-4-5".to_owned()),
            ..Default::default()
        },
        PlanPreviewRequestV2 {
            prd_id: Some("default".to_owned()),
            reasoning_effort: Some(LlmReasoningEffortV2::High),
            ..Default::default()
        },
    ];
    for req in retired_plan_requests {
        let (st, err): (_, ApiV2ErrorEnvelope) = decode_resp(
            router
                .clone()
                .oneshot(http_post_json(
                    &format!("/api/v2/repositories/{}/plan/preview", h.repo_id),
                    Some(&csrf),
                    &req,
                ))
                .await
                .expect("retired model plan preview"),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "expected 400 for model plan req {req:?}"
        );
        assert_eq!(err.error.code, "model_planning_retired");
    }

    // 4. Deterministic PRD planning without model-planning options still succeeds with zero agents started.
    let (st, plan_prev): (_, PreviewResponseV2) = decode_resp(
        router
            .clone()
            .oneshot(http_post_json(
                &format!("/api/v2/repositories/{}/plan/preview", h.repo_id),
                Some(&csrf),
                &PlanPreviewRequestV2 {
                    prd_id: Some("default".to_owned()),
                    ..Default::default()
                },
            ))
            .await
            .expect("deterministic plan preview"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, plan_out): (_, PlanOutcomeV2) = decode_resp(
        router
            .clone()
            .oneshot(http_post_json(
                &format!("/api/v2/repositories/{}/plan/confirm", h.repo_id),
                Some(&csrf),
                &PlanConfirmRequestV2 {
                    preview_id: plan_prev.preview_id,
                    confirmed: true,
                },
            ))
            .await
            .expect("deterministic plan confirm"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(plan_out.ok);
    assert_eq!(plan_out.llm_generated, 0);
    assert!(plan_out.llm_provider_used.is_none());
}

#[tokio::test]
async fn t013_snapshot_git_mount_diagnostics_report_ownership_and_unreachable_worktree_pointers_without_leaking_host_paths()
 {
    use anvil_protocol::v2::{MergeCheckResponseV2, TaskInspectionResponseV2};
    use anvil_server::read_pool::ReadOnlyPool;
    use anvil_server::snapshot::{
        build_bounded_git_diff_with_git_bin, build_merge_check_with_git_bin,
        diagnose_snapshot_git_mount_with_bin,
    };

    // 1. Mounted repo with an unreachable host-absolute `.git` worktree pointer.
    let h = ExecHttpHarness::new(true);
    let host_only_gitdir = "/Users/private-host-dev/work/secret-origin/.git/worktrees/container-wt";
    std::fs::write(
        h.repo_root.join(".git"),
        format!("gitdir: {host_only_gitdir}\n"),
    )
    .expect("write host-absolute .git pointer");

    let srv = h.build_server(false);
    let router = srv.router();

    // Task inspection git_diff returns structured redacted diagnostic without panicking or leaking host paths.
    let (insp_status, insp): (_, TaskInspectionResponseV2) = decode_resp(
        router
            .clone()
            .oneshot(http_get(&format!(
                "/api/v2/repositories/{}/tasks/default/T001/inspection",
                h.repo_id
            )))
            .await
            .expect("task inspect"),
    )
    .await;
    assert_eq!(insp_status, StatusCode::OK);
    assert!(!insp.git_diff.available);
    let diff_reason = insp.git_diff.reason.as_deref().expect("git_diff reason");
    assert!(
        diff_reason.contains("git_worktree_pointer_unreachable"),
        "expected git_worktree_pointer_unreachable diagnostic, got: {diff_reason}"
    );
    let insp_json = serde_json::to_string(&insp).expect("serialize inspection");
    assert!(
        !insp_json.contains("private-host-dev"),
        "leaked host path: {insp_json}"
    );
    assert!(
        !insp_json.contains("secret-origin"),
        "leaked host repo: {insp_json}"
    );

    // Merge-check returns structured redacted diagnostic without panicking or leaking host paths.
    let (mc_status, mc): (_, MergeCheckResponseV2) = decode_resp(
        router
            .clone()
            .oneshot(http_get(&format!(
                "/api/v2/repositories/{}/tasks/default/T001/merge-check",
                h.repo_id
            )))
            .await
            .expect("merge check"),
    )
    .await;
    assert_eq!(mc_status, StatusCode::OK);
    assert!(!mc.available);
    assert_eq!(
        mc.base_reason.as_deref(),
        Some("git_worktree_pointer_unreachable")
    );
    let mc_reason = mc.reason.as_deref().expect("merge check reason");
    assert!(
        mc_reason.contains("git_worktree_pointer_unreachable"),
        "expected git_worktree_pointer_unreachable, got: {mc_reason}"
    );
    let mc_json = serde_json::to_string(&mc).expect("serialize merge check");
    assert!(
        !mc_json.contains("private-host-dev"),
        "leaked host path: {mc_json}"
    );
    assert!(
        !mc_json.contains("secret-origin"),
        "leaked host repo: {mc_json}"
    );

    // Host diagnostics surfaces the redacted mount warning without leaking host paths.
    let (host_status, host_diag): (_, HostDiagnosticsResponseV2) = decode_resp(
        router
            .oneshot(http_get("/api/v2/host"))
            .await
            .expect("host diag"),
    )
    .await;
    assert_eq!(host_status, StatusCode::OK);
    assert!(
        host_diag
            .logs
            .iter()
            .any(|l| l.action == "git.mount.git_worktree_pointer_unreachable"),
        "GET /api/v2/host must surface git.mount.git_worktree_pointer_unreachable warning"
    );
    let host_json = serde_json::to_string(&host_diag).expect("serialize host diag");
    assert!(
        !host_json.contains("private-host-dev"),
        "leaked host path: {host_json}"
    );
    assert!(
        !host_json.contains("secret-origin"),
        "leaked host repo: {host_json}"
    );

    // 2. Simulated Git ownership error (`dubious ownership`) via stub git binary (no global PATH/Git mutation).
    #[cfg(unix)]
    {
        let h_own = ExecHttpHarness::new(true);
        std::fs::create_dir_all(h_own.repo_root.join(".git")).expect("create .git dir");
        let secret = "ghp_0123456789abcdefghijklmnopqrstuvwxyz";
        let stub_dir = TempDir::new().expect("stub dir");
        let fake_git = write_mock_script(
            stub_dir.path(),
            "fake-ownership-git",
            &format!(
                "echo \"fatal: detected dubious ownership in repository at '/home/host-owner/private-repo'\" >&2\n\
                 echo \"To add an exception for this directory, call:\" >&2\n\
                 echo \"\\tgit config --global --add safe.directory /home/host-owner/private-repo\" >&2\n\
                 echo \"secret={secret}\" >&2\n\
                 exit 128"
            ),
        );

        let diag = diagnose_snapshot_git_mount_with_bin(&h_own.repo_root, &fake_git)
            .expect("must classify simulated dubious ownership");
        assert_eq!(diag.code, "git_ownership_error");
        assert!(!diag.format_reason().contains("host-owner"));
        assert!(!diag.format_reason().contains("private-repo"));
        assert!(!diag.format_reason().contains(secret));

        let diff = build_bounded_git_diff_with_git_bin(
            &h_own.repo_root,
            &h_own.state_dir,
            None,
            None,
            None,
            true,
            &fake_git,
        );
        assert!(!diff.available);
        let reason = diff.reason.as_deref().expect("diff ownership reason");
        assert!(
            reason.contains("git_ownership_error"),
            "expected git_ownership_error in diff reason, got: {reason}"
        );
        assert!(!reason.contains("host-owner"), "leaked host path: {reason}");
        assert!(
            !reason.contains("private-repo"),
            "leaked host repo: {reason}"
        );
        assert!(!reason.contains(secret), "leaked secret: {reason}");

        let pool = ReadOnlyPool::new(4);
        let enrolled = EnrolledRepository::new(
            "Ownership Fixture",
            h_own.repo_root.clone(),
            h_own.state_dir.clone(),
            "ownership-fixture",
        );
        let mc_own = build_merge_check_with_git_bin(&pool, &enrolled, "default", "T001", &fake_git)
            .await
            .expect("merge check ownership diagnostic");
        assert!(!mc_own.available);
        assert_eq!(mc_own.base_reason.as_deref(), Some("git_ownership_error"));
        let mc_own_reason = mc_own
            .reason
            .as_deref()
            .expect("merge check ownership reason");
        assert!(mc_own_reason.contains("git_ownership_error"));
        assert!(!mc_own_reason.contains("host-owner"));
        assert!(!mc_own_reason.contains("private-repo"));
        assert!(!mc_own_reason.contains(secret));
    }
}
