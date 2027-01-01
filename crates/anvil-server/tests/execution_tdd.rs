//! Refusal and git-mount diagnostic TDD checks for retired web execution/launcher routes (`T132`, `T138`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;

use anvil_core::{
    ActorId, EvidenceGatePolicy, PrdId, ProjectId, TaskId, Timestamp, VerificationContract,
};
use anvil_protocol::v2::HostDiagnosticsResponseV2;
#[cfg(unix)]
use anvil_protocol::v2::{
    ApiV2ErrorEnvelope, PlanConfirmRequestV2, PlanOutcomeV2, PlanPreviewRequestV2,
    PreviewResponseV2,
};
use anvil_server::{AnvilServer, EnrolledRepository, ServerConfig};
use anvil_store::{CreateTaskInput, Store};
#[cfg(unix)]
use axum::http::StatusCode;
use tempfile::TempDir;

#[path = "support/prd.rs"]
mod prd;
use prd::{approve_prd, sync_prd};

#[path = "support/http.rs"]
pub mod http;
use http::get_json;
#[cfg(unix)]
use http::{expect_json, get_req, post_json, post_json_req};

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
    fn new() -> Self {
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
        sync_prd(&store, &prd_id, EXEC_PRD_MD, &actor, now);
        std::fs::create_dir_all(state_dir.join("prds")).expect("mkdir prds");
        std::fs::write(state_dir.join("prds/default.md"), EXEC_PRD_MD).expect("write prd");
        approve_prd(&store, &prd_id, &actor, now);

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
                            "cargo test --locked -p anvil-server --test execution_tdd".to_owned(),
                        ],
                        ..VerificationContract::default()
                    },
                },
                actor.clone(),
                now,
            )
            .expect("create T001");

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
        cfg.bind_addr.set_port(8780);
        cfg.allow_writes = allow_writes;
        cfg.actor = allow_writes.then(|| self.actor.clone());
        cfg.repositories = vec![EnrolledRepository::new(
            "exec-repo",
            self.repo_root.clone(),
            self.state_dir.clone(),
            "exec-demo",
        )];
        AnvilServer::new(cfg).expect("build server")
    }
}

fn assert_mount_paths_redacted(value: &impl serde::Serialize) {
    let raw = serde_json::to_string(value).expect("serialize diagnostics");
    for private_segment in ["private-host-dev", "secret-origin"] {
        assert!(!raw.contains(private_segment), "leaked host path: {raw}");
    }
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

    let h = ExecHttpHarness::new();
    let server = h.build_server(true);
    let csrf = server.csrf_token().expect("csrf");
    let router = server.router();
    let path = |suffix: &str| format!("/api/v2/repositories/{}/{suffix}", h.repo_id);
    let err: ApiV2ErrorEnvelope =
        expect_json(&router, get_req("/api/v2/harnesses"), StatusCode::NOT_FOUND).await;
    assert!(!err.ok);

    use serde_json::json;
    let confirmation = |symbol: &str| json!({"preview_id": symbol.repeat(43), "confirmed": true});
    for (route, payload) in [
        (
            "execution/preview",
            json!({
                "operation": "run", "prd_id": "default", "task_id": "T001",
                "task_version": "0".repeat(64), "wall_seconds": 30
            }),
        ),
        ("execution/confirm", confirmation("p")),
        ("execution/metadata/preview", json!({})),
        ("execution/metadata/confirm", confirmation("m")),
        ("score/preview", json!({"prd_id": "default"})),
        ("score/confirm", confirmation("s")),
    ] {
        let req = post_json_req(&path(route), csrf, &payload);
        let err: ApiV2ErrorEnvelope = expect_json(&router, req, StatusCode::NOT_FOUND).await;
        assert!(!err.ok, "{route}");
    }

    let preview = path("plan/preview");
    for request in [
        json!({"prd_id": "default", "use_llm": true}),
        json!({"prd_id": "default", "provider": "agent-sdk"}),
        json!({"prd_id": "default", "model": "claude-sonnet-4-5"}),
        json!({"prd_id": "default", "reasoning_effort": "high"}),
    ] {
        let req = post_json_req(&preview, csrf, &request);
        let err: ApiV2ErrorEnvelope = expect_json(&router, req, StatusCode::BAD_REQUEST).await;
        assert!(!err.ok, "{request}");
        assert_eq!(err.error.code, "invalid_request", "{request}");
    }

    // A deterministic plan must still work with the process probes installed.
    let plan_prev: PreviewResponseV2 = post_json(
        &router,
        &preview,
        csrf,
        &PlanPreviewRequestV2 {
            prd_id: Some("default".to_owned()),
            ..Default::default()
        },
    )
    .await;
    let plan_out: PlanOutcomeV2 = post_json(
        &router,
        &path("plan/confirm"),
        csrf,
        &PlanConfirmRequestV2 {
            preview_id: plan_prev.preview_id,
            confirmed: true,
        },
    )
    .await;
    assert!(plan_out.ok);
}

#[tokio::test]
async fn t013_snapshot_git_mount_diagnostics_report_ownership_and_unreachable_worktree_pointers_without_leaking_host_paths()
 {
    use anvil_protocol::v2::{MergeCheckResponseV2, TaskInspectionResponseV2};
    #[cfg(unix)]
    use anvil_server::read_pool::ReadOnlyPool;
    #[cfg(unix)]
    use anvil_server::snapshot::{
        build_bounded_git_diff_with_git_bin, build_merge_check_with_git_bin,
        diagnose_snapshot_git_mount_with_bin,
    };

    // 1. Mounted repo with an unreachable host-absolute `.git` worktree pointer.
    let h = ExecHttpHarness::new();
    let host_only_gitdir = "/Users/private-host-dev/work/secret-origin/.git/worktrees/container-wt";
    std::fs::write(
        h.repo_root.join(".git"),
        format!("gitdir: {host_only_gitdir}\n"),
    )
    .expect("write host-absolute .git pointer");

    let srv = h.build_server(false);
    let router = srv.router();

    // Task inspection git_diff returns structured redacted diagnostic without panicking or leaking host paths.
    let task = format!("/api/v2/repositories/{}/tasks/default/T001", h.repo_id);
    let insp: TaskInspectionResponseV2 = get_json(&router, &format!("{task}/inspection")).await;
    assert!(!insp.git_diff.available);
    let diff_reason = insp.git_diff.reason.as_deref().expect("git_diff reason");
    assert!(
        diff_reason.contains("git_worktree_pointer_unreachable"),
        "expected git_worktree_pointer_unreachable diagnostic, got: {diff_reason}"
    );
    assert_mount_paths_redacted(&insp);

    let mc: MergeCheckResponseV2 = get_json(&router, &format!("{task}/merge-check")).await;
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
    assert_mount_paths_redacted(&mc);

    let host_diag: HostDiagnosticsResponseV2 = get_json(&router, "/api/v2/host").await;
    assert!(
        host_diag
            .logs
            .iter()
            .any(|l| l.action == "git.mount.git_worktree_pointer_unreachable"),
        "GET /api/v2/host must surface git.mount.git_worktree_pointer_unreachable warning"
    );
    assert_mount_paths_redacted(&host_diag);

    // 2. Simulated Git ownership error (`dubious ownership`) via stub git binary (no global PATH/Git mutation).
    #[cfg(unix)]
    {
        let h_own = ExecHttpHarness::new();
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
