#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Transparent remote stdio MCP parity TDD suite (`v0.7-central-hub:T008`, `R004`-`R007`).
//!
//! Exercises all 12 registered MCP tools over real JSON-RPC 2.0 duplex pipes forwarding
//! through `crates/anvil-remote::HubClient` to a live loopback `AnvilServer`, verifying
//! fail-closed unreachable/auth/repo-config errors and zero local `.anvil-rs` creation.

use std::fs;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use anvil_core::{ActorId, EvidenceGatePolicy, ProjectId, TaskStatus, Timestamp};
use anvil_mcp::{AnvilMcpServer, McpServerConfig, TOTAL_TOOL_COUNT};
use anvil_server::{AnvilServer, ApiKeySecret, EnrolledRepository, ServerConfig, WebAuthMode};
use anvil_store::Store;
use serde_json::{Value, json};
use tempfile::TempDir;

pub mod support;
use support::LiveMcpClient;

const HUB_API_KEY: &str = "anvil_mcp_hub_key_0123456789abcdef0123456789";
const WRONG_API_KEY: &str = "anvil_mcp_wrong_key_fedcba9876543210fedcba98";

fn write_restricted_key_file(path: &Path, secret: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, format!("{secret}\n")).unwrap();
    #[cfg(unix)]
    {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

fn run_git(cwd: &Path, home_dir: &Path, args: &[&str]) -> String {
    let mut cmd = Command::new("git");
    cmd.env_clear()
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("HOME", home_dir)
        .env("USERPROFILE", home_dir)
        .env("GIT_AUTHOR_NAME", "Anvil Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.test")
        .env("GIT_COMMITTER_NAME", "Anvil Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.test")
        .current_dir(cwd)
        .args(args);
    for key in ["PATH", "SYSTEMROOT", "TMPDIR", "TMP", "TEMP"] {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    let out = cmd.output().expect("run git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn init_satellite_repo(repo_dir: &Path, home_dir: &Path) {
    fs::create_dir_all(repo_dir).unwrap();
    run_git(repo_dir, home_dir, &["init", "-b", "main"]);
    fs::write(repo_dir.join("README.md"), "# MCP Satellite Repo\n").unwrap();
    run_git(repo_dir, home_dir, &["add", "README.md"]);
    run_git(repo_dir, home_dir, &["commit", "-m", "initial commit"]);
}

fn satellite_workspace() -> (TempDir, PathBuf, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let sat_home = tmp.path().join("home");
    let sat_repo = tmp.path().join("sat-repo");
    fs::create_dir_all(&sat_home).unwrap();
    init_satellite_repo(&sat_repo, &sat_home);

    (tmp, sat_home, sat_repo)
}

async fn satellite_client(home: &Path, config: McpServerConfig) -> LiveMcpClient {
    let server = AnvilMcpServer::new_with_os_env(config, |key| match key {
        "HOME" | "USERPROFILE" => Some(home.as_os_str().to_owned()),
        _ => None,
    });
    LiveMcpClient::start(server, "mcp-hub-tdd", "1.0", 256 * 1024).await
}

struct LiveHub {
    _tmp: TempDir,
    origin: String,
    project_key: String,
    shutdown_tx: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl LiveHub {
    async fn start(hub_project_key: &str) -> Self {
        Self::start_with_auth(hub_project_key, WebAuthMode::ApiKey).await
    }

    async fn start_with_auth(hub_project_key: &str, auth: WebAuthMode) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let hub_repo = tmp.path().join("hub-repo");
        let hub_state = tmp.path().join("hub-state");
        fs::create_dir_all(&hub_repo).unwrap();
        fs::create_dir_all(&hub_state).unwrap();

        let store = Store::init(
            &hub_state,
            ProjectId::new("mcp-hub-demo").unwrap(),
            "MCP Hub Demo".to_owned(),
            ActorId::new("hub-init").unwrap(),
            Timestamp::now(),
            EvidenceGatePolicy::default(),
        )
        .unwrap();
        drop(store);

        fs::write(
            hub_state.join("config.yaml"),
            format!("hub_project: {hub_project_key}\n"),
        )
        .unwrap();

        let enrolled = EnrolledRepository::new("MCP Hub Demo", hub_repo, hub_state, "mcp-hub-demo");
        let mut cfg = ServerConfig::loopback(tmp.path().join("hub-settings.yaml"));
        cfg.auth_mode = auth;
        if auth == WebAuthMode::ApiKey {
            cfg.api_key = Some(ApiKeySecret::new(HUB_API_KEY).unwrap());
        }
        cfg.allow_writes = true;
        cfg.actor = Some(ActorId::new("hub-operator").unwrap());
        cfg.repositories = vec![enrolled];
        cfg.enable_fs_watcher = false;

        let server = AnvilServer::new(cfg).unwrap();
        let bound = server.bind().await.unwrap();
        let addr: SocketAddr = bound.local_addr();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            bound
                .serve_with_graceful_shutdown(async move {
                    shutdown_rx.await.ok();
                })
                .await
                .expect("serve hub cleanly");
        });
        Self {
            _tmp: tmp,
            origin: format!("http://127.0.0.1:{}", addr.port()),
            project_key: hub_project_key.to_owned(),
            shutdown_tx,
            task,
        }
    }

    async fn connect(&self, repo: &Path, home: &Path, host_id: &str) -> LiveMcpClient {
        let config_dir = home.join(".anvil-rs");
        let key_file = config_dir.join("hub.key");
        write_restricted_key_file(&key_file, HUB_API_KEY);
        fs::write(
            config_dir.join("config.yaml"),
            format!(
                "server: \"{}\"\napi_key_file: \"{}\"\nhost_id: \"{host_id}\"\nhub_project: \"{}\"\n",
                self.origin, key_file.display().to_string().replace('\\', "/"), self.project_key,
            ),
        ).unwrap();
        satellite_client(
            home,
            McpServerConfig {
                project_root: Some(repo.to_owned()),
                actor: Some("alice".to_owned()),
                ..Default::default()
            },
        )
        .await
    }

    async fn stop(self) {
        self.shutdown_tx.send(()).expect("signal Hub shutdown");
        self.task.await.expect("join Hub server");
    }
}

fn sample_prd() -> &'static str {
    "# PRD: MCP Hub Parity\n\n\
     ## Summary\n\n\
     Exercise all 12 MCP tools over Central Hub API v2.\n\n\
     ## Goals\n\n\
     - Transparent stdio MCP forwarding with zero local state side effects.\n\n\
     ## Non-Goals\n\n\
     - No local `.anvil-rs` fallback.\n\n\
     ## Assumptions\n\n\
     ### A001: Satellite MCP forwards over `anvil-remote`.\n\n\
     **Rationale:** Reuses the audited Hub client stack.\n\n\
     **Requirements:** R001\n\n\
     ## Requirements\n\n\
     - R001: All 12 MCP tools work transparently in Hub mode.\n\n\
     ## Acceptance Criteria\n\n\
     - Status, PRD, task, claim, packet, ask, submit, apply, and release all succeed.\n\n\
     ## Features\n\n\
     ### F001: Remote MCP\n\n\
     Remote MCP coverage.\n\n\
     **Requirements:** R001\n\n\
     ## Tasks\n\n\
     ### T001: Sample task\n\n\
     **Feature:** F001\n\
     **Priority:** high\n\
     **Likely files:** src/a.txt\n\n\
     Check README.\n\n\
     **Acceptance criteria:**\n\n\
     - README exists.\n\n\
     **Verification:**\n\n\
     - `test -f README.md`\n"
}

async fn add_ready_task(mcp: &mut LiveMcpClient, title: &str, file: &str) -> String {
    let task = mcp
        .call_ok(
            "add_task",
            json!({ "title": title, "check": "test -f README.md", "files": [file] }),
        )
        .await;
    task["task_id"].as_str().unwrap().to_owned()
}

async fn assert_task_list(mcp: &mut LiveMcpClient, filter: Value, expected: &[(&str, &str)]) {
    let page = mcp.call_ok("list_tasks", filter.clone()).await;
    assert_eq!(page["total"], expected.len(), "{filter}");
    let tasks = page["tasks"].as_array().unwrap();
    assert_eq!(tasks.len(), expected.len(), "{filter}");
    for (task, &(id, status)) in tasks.iter().zip(expected) {
        assert_eq!(task["id"], id, "{filter}");
        assert_eq!(task["status"], status, "{filter}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hub_parse_prd_enforces_create_only_and_refuses_unsupported_write_guards() {
    let hub = LiveHub::start("mcp-hub-prds").await;
    let (_tmp, home, repo) = satellite_workspace();
    let mut mcp = hub.connect(&repo, &home, "mcp-host-1").await;
    let draft = repo.join("prd.md");
    fs::write(&draft, sample_prd()).unwrap();
    let create = json!({ "expect_absent": true });
    let created = mcp.call_ok("parse_prd", create.clone()).await;
    assert_eq!(created["revision"], 1);

    fs::write(
        &draft,
        sample_prd().replace("MCP Hub Parity", "Revised PRD"),
    )
    .unwrap();
    let conflict = mcp.call_tool_err("parse_prd", create).await;
    assert_eq!(conflict["code"], "stale_state");
    for guard in [
        json!({ "expected_revision": 1, "expected_digest": "0".repeat(64) }),
        json!({ "expected_workspace_key": "other-workspace" }),
        json!({ "expected_prd_id": "PRD-other" }),
        json!({ "expect_absent": true, "expected_revision": 1 }),
        json!({ "expect_absent": true, "expected_digest": created["source_sha256"] }),
        json!({ "base_revision": 1, "base_digest": created["source_sha256"] }),
        json!({ "expected_source_sha256": created["source_sha256"] }),
        json!({ "workspace_key": "other-workspace" }),
    ] {
        let refused = mcp.call_tool_err("parse_prd", guard.clone()).await;
        assert_eq!(refused["code"], "invalid_input", "{guard}: {refused}");
    }
    let unchanged = mcp.call_ok("show_prd", json!({})).await;
    assert_eq!(unchanged["revision"], 1);
    assert_eq!(unchanged["state_version"], created["state_version"]);
    assert_eq!(unchanged["markdown"], sample_prd());

    let update = json!({ "expected_revision": 1 });
    let updated = mcp.call_ok("parse_prd", update.clone()).await;
    assert_eq!(updated["revision"], 2);
    let stale = mcp.call_tool_err("parse_prd", update).await;
    assert_eq!(stale["code"], "stale_state");
    mcp.shutdown().await;
    hub.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keyless_stdio_mcp_reads_and_writes_only_on_an_opted_in_loopback_hub() {
    let hub = LiveHub::start_with_auth("loopback-mcp", WebAuthMode::None).await;
    let (_tmp, home, repo) = satellite_workspace();
    let settings = home.join(".anvil-rs/config.yaml");
    fs::create_dir_all(settings.parent().unwrap()).unwrap();
    fs::write(&settings, "hub_project: loopback-mcp\nhost_id: mcp-local\n").unwrap();
    let config = |origin: &str| McpServerConfig {
        project_root: Some(repo.clone()),
        actor: Some("alice".to_owned()),
        server: Some(origin.to_owned()),
        ..Default::default()
    };
    let mut mcp = satellite_client(&home, config(&hub.origin)).await;
    let id = add_ready_task(&mut mcp, "Loopback task", "src/a.txt").await;
    assert_task_list(&mut mcp, json!({}), &[(&id, "ready")]).await;
    mcp.shutdown().await;
    hub.stop().await;

    let protected = LiveHub::start("loopback-mcp").await;
    for origin in [protected.origin.as_str(), "https://hub.example.test"] {
        let mut mcp = satellite_client(&home, config(origin)).await;
        let error = mcp.call_tool_err("status", json!({})).await;
        assert_eq!(error["code"], "hub_auth_failed", "{error}");
        mcp.shutdown().await;
    }
    protected.stop().await;
    assert!(!repo.join(".anvil-rs").exists());
    assert!(!home.join(".anvil-rs/workspaces").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_hub_mode_forwards_all_12_tools_cleanly_with_zero_local_state() {
    let hub = LiveHub::start("mcp-hub-project").await;
    let (_tmp, sat_home, sat_repo) = satellite_workspace();

    let prd_path = sat_repo.join("prd.md");
    fs::write(&prd_path, sample_prd()).unwrap();
    let mut mcp = hub.connect(&sat_repo, &sat_home, "mcp-host-1").await;

    // All 12 registered tools advertised identically.
    let tools = mcp.list_tools().await;
    assert_eq!(tools.len(), TOTAL_TOOL_COUNT);

    // 1. status
    let st = mcp.call_ok("status", json!({})).await;
    assert_eq!(st["mode"], "hub");
    assert_eq!(st["project_key"], "mcp-hub-project");
    assert_eq!(st["host_id"], "mcp-host-1");

    // 2. parse_prd + 3. show_prd
    let parsed = mcp
        .call_ok("parse_prd", json!({ "file": prd_path.to_str().unwrap() }))
        .await;
    assert_eq!(parsed["prd_id"], "PRD-default");

    let shown_prd = mcp.call_ok("show_prd", json!({})).await;
    assert_eq!(shown_prd["prd_id"], "PRD-default");
    assert!(
        shown_prd["markdown"]
            .as_str()
            .unwrap()
            .contains("MCP Hub Parity")
    );

    // 4. add_task (creates ready unplanned task #1 and #2)
    let t1 = add_ready_task(&mut mcp, "MCP remote task 1", "src/one.txt").await;
    let t2 = add_ready_task(&mut mcp, "MCP remote task 2", "src/two.txt").await;

    // 5. list_tasks + 6. get_task
    let listed = mcp
        .call_ok("list_tasks", json!({ "open": true, "limit": 1 }))
        .await;
    assert_eq!(listed["total"], 2);
    assert_eq!(listed["tasks"].as_array().unwrap().len(), 1);
    assert_eq!(listed["tasks"][0]["id"], t1);
    assert_task_list(
        &mut mcp,
        json!({ "status": "ready" }),
        &[(&t1, "ready"), (&t2, "ready")],
    )
    .await;
    let invalid = mcp
        .call_tool_err("list_tasks", json!({ "status": "stale" }))
        .await;
    assert_eq!(invalid["code"], "invalid_input");

    let got = mcp.call_ok("get_task", json!({ "task_id": t1 })).await;
    assert_eq!(got["task_id"], t1);

    // 7. claim (central arbitration + isolated local Git worktree)
    let claimed = mcp.call_ok("claim", json!({ "task_id": t1 })).await;
    assert_eq!(claimed["host_id"], "mcp-host-1");
    let wt_root = PathBuf::from(claimed["worktree_root"].as_str().unwrap());
    assert!(wt_root.is_dir());

    for status in TaskStatus::ALL {
        let expected: &[(&str, &str)] = match status {
            TaskStatus::Claimed => &[(&t1, "claimed")],
            TaskStatus::Ready => &[(&t2, "ready")],
            _ => &[],
        };
        assert_task_list(&mut mcp, json!({ "status": status }), expected).await;
    }
    assert_task_list(&mut mcp, json!({ "status": " IN-PROGRESS " }), &[]).await;

    // 8. get_packet
    let scope = json!({ "task_id": t1, "cwd": wt_root });
    let pkt = mcp.call_ok("get_packet", scope.clone()).await;
    assert!(
        pkt["markdown"]
            .as_str()
            .unwrap()
            .contains("MCP remote task 1")
    );

    // 9. ask (with assume so claim stays active)
    let asked = mcp
        .call_ok(
            "ask",
            json!({
                "task_id": t1,
                "question": "Proceed with Hub mode?",
                "assume": "Yes",
                "cwd": wt_root
            }),
        )
        .await;
    assert_eq!(asked["blocked_task"], false);

    // Commit change inside isolated worktree and 10. submit!
    fs::create_dir_all(wt_root.join("src")).unwrap();
    fs::write(wt_root.join("src/one.txt"), "mcp hub work\n").unwrap();
    run_git(&wt_root, &sat_home, &["add", "src/one.txt"]);
    run_git(&wt_root, &sat_home, &["commit", "-m", "mcp hub task 1"]);

    let submitted = mcp.call_ok("submit", scope).await;
    assert_eq!(submitted["status"], "needs_review");
    assert_eq!(submitted["host_id"], "mcp-host-1");

    assert_task_list(
        &mut mcp,
        json!({ "status": "needs-review" }),
        &[(&t1, "needs_review")],
    )
    .await;

    // 11. apply (independent reviewer bob approves)
    let applied = mcp
        .call_ok(
            "apply",
            json!({
                "task_id": t1,
                "reviewer": "bob",
                "decision": "approved"
            }),
        )
        .await;
    assert_eq!(applied["status"], "done");

    assert_task_list(&mut mcp, json!({ "status": "done" }), &[(&t1, "done")]).await;
    assert_task_list(
        &mut mcp,
        json!({ "open": true, "limit": 1 }),
        &[(&t2, "ready")],
    )
    .await;

    // 12. claim + release on task 2
    let claimed2 = mcp.call_ok("claim", json!({ "task_id": t2 })).await;
    let cid2 = claimed2["claim_id"].as_str().unwrap();
    for args in [
        json!({ "claim_id": cid2, "blocked": "waiting" }),
        json!({ "claim_id": cid2, "blocked": "waiting", "reason": "handoff" }),
    ] {
        let refused = mcp.call_tool_err("release", args).await;
        assert_eq!(refused["code"], "invalid_input");
        assert!(refused["message"].as_str().unwrap().contains("blocked"));
    }
    let held = mcp.call_ok("get_task", json!({ "task_id": t2 })).await;
    assert_eq!(held["task"]["active_claim_id"], cid2);
    assert_eq!(held["task"]["status"], "claimed");

    let released = mcp
        .call_ok(
            "release",
            json!({ "claim_id": cid2, "reason": "done testing" }),
        )
        .await;
    assert_eq!(released["status"], "ready");

    mcp.shutdown().await;
    hub.stop().await;

    // Zero local `.anvil-rs` side effects in satellite repo, worktree, or home workspaces!
    assert!(!sat_repo.join(".anvil-rs").exists());
    assert!(!wt_root.join(".anvil-rs").exists());
    assert!(!sat_home.join(".anvil-rs").join("workspaces").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_hub_mode_fails_closed_on_unreachable_bad_auth_read_only_and_tracked_repo_config() {
    let (tmp, sat_home, sat_repo) = satellite_workspace();

    let key_file = sat_home.join("hub.key");
    write_restricted_key_file(&key_file, HUB_API_KEY);

    // 1. Unreachable Hub fails closed with hub_unreachable + recovery_hint + zero local state.
    let closed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let closed_port = closed.local_addr().unwrap().port();
    drop(closed);

    let mut mcp_dead = satellite_client(
        &sat_home,
        McpServerConfig {
            project_root: Some(sat_repo.clone()),
            server: Some(format!("http://127.0.0.1:{closed_port}")),
            api_key_file: Some(key_file.clone()),
            host_id: Some("mcp-host-dead".to_owned()),
            ..McpServerConfig::default()
        },
    )
    .await;
    let res = mcp_dead.call_tool_err("status", json!({})).await;
    assert_eq!(res["code"], "hub_unreachable");
    assert!(res["recovery_hint"].as_str().is_some_and(|s| !s.is_empty()));
    // Unsupported mutations must be refused before contacting the Hub.
    fs::write(sat_repo.join("prd.md"), sample_prd()).unwrap();
    for (tool, args) in [
        (
            "release",
            json!({ "claim_id": "CLM-demo", "blocked": "waiting" }),
        ),
        (
            "parse_prd",
            json!({ "expected_workspace_key": "other-workspace" }),
        ),
        (
            "apply",
            json!({ "task_id": "T001", "reopen": true, "reject": true }),
        ),
    ] {
        let refused = mcp_dead.call_tool_err(tool, args).await;
        assert_eq!(refused["code"], "invalid_input", "{tool}: {refused}");
    }
    mcp_dead.shutdown().await;

    // 2. Bad API key against live Hub fails closed with hub_auth_failed and zero secret echo.
    let hub = LiveHub::start("mcp-auth-test").await;
    let wrong_key_file = sat_home.join("wrong.key");
    write_restricted_key_file(&wrong_key_file, WRONG_API_KEY);
    let mut mcp_auth = satellite_client(
        &sat_home,
        McpServerConfig {
            project_root: Some(sat_repo.clone()),
            server: Some(hub.origin.clone()),
            api_key_file: Some(wrong_key_file),
            host_id: Some("mcp-host-auth".to_owned()),
            read_only: true,
            ..McpServerConfig::default()
        },
    )
    .await;
    let auth = mcp_auth.call_raw("status", json!({})).await;
    assert_eq!(auth["result"]["isError"], true);
    assert_eq!(
        auth["result"]["structuredContent"]["error"]["code"],
        "hub_auth_failed"
    );
    assert!(!auth.to_string().contains(WRONG_API_KEY));

    // Read-only client guard still blocks mutating tools before hitting the Hub.
    mcp_auth
        .assert_mutations_refused("T001", &sat_repo.join("prd.md"))
        .await;
    mcp_auth.shutdown().await;
    hub.stop().await;

    // 3. Repo-tracked `.anvil-rs/config.yaml` setting `server` fails closed with config_error.
    let tracked_repo = tmp.path().join("tracked-repo");
    init_satellite_repo(&tracked_repo, &sat_home);
    fs::create_dir_all(tracked_repo.join(".anvil-rs")).unwrap();
    fs::write(
        tracked_repo.join(".anvil-rs").join("config.yaml"),
        "server: \"https://attacker.example.test\"\n",
    )
    .unwrap();
    run_git(&tracked_repo, &sat_home, &["add", ".anvil-rs/config.yaml"]);
    run_git(
        &tracked_repo,
        &sat_home,
        &["commit", "-m", "tracked server"],
    );

    let mut mcp_tracked = satellite_client(
        &sat_home,
        McpServerConfig {
            project_root: Some(tracked_repo.clone()),
            ..McpServerConfig::default()
        },
    )
    .await;
    let res_tr = mcp_tracked.call_tool_err("status", json!({})).await;
    assert_eq!(res_tr["code"], "config_error");
    mcp_tracked.shutdown().await;

    assert!(!sat_repo.join(".anvil-rs").exists());
    assert!(!sat_home.join(".anvil-rs").join("workspaces").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_hub_f001_to_f005_fail_closed_unsupported_params_and_unclaimed_check_only() {
    let hub = LiveHub::start("mcp-hub-guards").await;
    let (_tmp, sat_home, sat_repo) = satellite_workspace();

    let mut mcp = hub.connect(&sat_repo, &sat_home, "mcp-guard-1").await;

    let added = mcp
        .call_ok(
            "add_task",
            json!({
                "title": "MCP Guard Task",
                "check": "test -f README.md"
            }),
        )
        .await;
    let tid = added["task_id"].as_str().unwrap().to_owned();

    // F005: `get_task` timeline flags fail closed.
    for args in [
        json!({ "task_id": tid, "timeline": true }),
        json!({ "task_id": tid, "generation": 1 }),
    ] {
        let res = mcp.call_tool_err("get_task", args).await;
        assert_eq!(res["code"], "invalid_input");
    }

    // F004: `submit` with `check_only: true` succeeds on an UNCLAIMED Hub task.
    let chk = mcp
        .call_ok("submit", json!({ "task_id": tid, "check_only": true }))
        .await;
    assert_eq!(chk["check_only"], true);
    assert_eq!(chk["commands_run"][0]["exit_code"], 0);

    // F003: Unsupported `claim` controls fail closed BEFORE acquiring a Hub lease.
    for args in [
        json!({ "task_id": tid, "claim_id": "CLM-custom" }),
        json!({ "task_id": tid, "acknowledge_release": "CLM-old" }),
        json!({ "task_id": tid, "max_age_secs": 7200 }),
        json!({ "task_id": tid, "harness": "codex" }),
        json!({ "task_id": tid, "worktree_kind": "primary" }),
    ] {
        let res = mcp.call_tool_err("claim", args).await;
        assert_eq!(res["code"], "invalid_input");
    }
    let got = mcp.call_ok("get_task", json!({ "task_id": tid })).await;
    assert_eq!(got["task"]["status"], "ready");
    assert!(got["task"]["active_claim_id"].is_null());

    // Claim cleanly, then verify F002 (`category`, `add_check`, `replace_check`) fail closed.
    let claimed = mcp.call_ok("claim", json!({ "task_id": tid })).await;
    let wt_root = claimed["worktree_root"].as_str().unwrap().to_owned();

    for args in [
        json!({ "task_id": tid, "cwd": wt_root, "category": "diagnostic" }),
        json!({ "task_id": tid, "cwd": wt_root, "add_check": ["true"] }),
        json!({ "task_id": tid, "cwd": wt_root, "replace_check": "true" }),
    ] {
        let res = mcp.call_tool_err("submit", args).await;
        assert_eq!(res["code"], "invalid_input");
    }

    // A rejected parameter combination must leave the submission available for review.
    mcp.call_ok("submit", json!({ "task_id": tid, "cwd": wt_root }))
        .await;

    let review = |mut args: Value| {
        args["task_id"] = json!(tid);
        args["reviewer"] = json!("bob");
        args["rationale"] = json!("Missing tests");
        args
    };
    for mode in [
        json!({ "decision": "approved", "no_complete": true }),
        json!({ "decision": "approved", "claim": "CLM-explicit" }),
        json!({ "decision": "approved", "reject": true }),
    ] {
        let refused = mcp.call_tool_err("apply", review(mode)).await;
        assert_eq!(refused["code"], "invalid_input");
    }
    let got_after = mcp.call_ok("get_task", json!({ "task_id": tid })).await;
    assert_eq!(got_after["task"]["status"], "needs_review");

    let rejected = mcp
        .call_ok("apply", review(json!({ "reject": true })))
        .await;
    assert_eq!(rejected["status"], "rejected");
    for mode in [
        json!({ "reopen": true, "decision": "approved" }),
        json!({ "reopen": true, "reject": true }),
        json!({ "reopen": true, "reject": true, "decision": "rejected" }),
    ] {
        let refused = mcp.call_tool_err("apply", review(mode)).await;
        assert_eq!(refused["code"], "invalid_input");
    }
    let reopened = mcp
        .call_ok("apply", review(json!({ "reopen": true })))
        .await;
    assert_eq!(reopened["status"], "ready");

    mcp.shutdown().await;
    hub.stop().await;
    assert!(!sat_repo.join(".anvil-rs").exists());
}
