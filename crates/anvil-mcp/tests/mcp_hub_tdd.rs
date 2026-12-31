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
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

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

struct LiveHub {
    _tmp: TempDir,
    origin: String,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl LiveHub {
    async fn start(hub_project_key: &str) -> Self {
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
        cfg.auth_mode = WebAuthMode::ApiKey;
        cfg.api_key = Some(ApiKeySecret::new(HUB_API_KEY).unwrap());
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
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        }
    }

    async fn stop(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            tx.send(()).ok();
        }
        if let Some(task) = self.task.take() {
            task.await.ok();
        }
    }
}

struct DuplexMcpClient {
    writer: tokio::io::WriteHalf<tokio::io::DuplexStream>,
    reader: BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>,
    server_task: tokio::task::JoinHandle<()>,
    next_id: u64,
}

impl DuplexMcpClient {
    async fn start(server: AnvilMcpServer) -> Self {
        let (client_stream, server_stream) = tokio::io::duplex(256 * 1024);
        let server_task = tokio::spawn(async move {
            server.serve_transport(server_stream).await.ok();
        });
        let (read_half, write_half) = tokio::io::split(client_stream);
        let mut client = Self {
            writer: write_half,
            reader: BufReader::new(read_half),
            server_task,
            next_id: 1,
        };
        client.initialize().await;
        client
    }

    async fn send(&mut self, msg: &Value) {
        let mut line = serde_json::to_string(msg).unwrap();
        line.push('\n');
        self.writer.write_all(line.as_bytes()).await.unwrap();
        self.writer.flush().await.unwrap();
    }

    async fn read_response_for(&mut self, id: u64) -> Value {
        loop {
            let mut line = String::new();
            let n = self.reader.read_line(&mut line).await.unwrap();
            assert!(n > 0, "MCP server closed stdout unexpectedly");
            let parsed: Value = serde_json::from_str(line.trim()).unwrap();
            if parsed.get("id").and_then(Value::as_u64) == Some(id) {
                return parsed;
            }
        }
    }

    async fn initialize(&mut self) {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "mcp-hub-tdd", "version": "1.0" }
            }
        }))
        .await;
        let init = self.read_response_for(id).await;
        assert!(init.get("result").is_some(), "initialize failed: {init}");
        self.send(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }))
        .await;
    }

    async fn list_tools(&mut self) -> Vec<String> {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/list",
            "params": {}
        }))
        .await;
        let resp = self.read_response_for(id).await;
        let tools = resp["result"]["tools"].as_array().unwrap();
        tools
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_owned())
            .collect()
    }

    async fn call_tool(&mut self, name: &str, arguments: Value) -> (bool, Value) {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": arguments
            }
        }))
        .await;
        let resp = self.read_response_for(id).await;
        let result = resp.get("result").expect("tools/call result");
        let is_err = result
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let structured = result.get("structuredContent").cloned().unwrap_or_else(|| {
            let text = result["content"][0]["text"].as_str().unwrap_or("{}");
            serde_json::from_str(text).unwrap_or(Value::Null)
        });
        (is_err, structured)
    }

    async fn shutdown(mut self) {
        self.writer.shutdown().await.ok();
        drop(self.writer);
        drop(self.reader);
        self.server_task.await.ok();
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_hub_mode_forwards_all_12_tools_cleanly_with_zero_local_state() {
    let hub = LiveHub::start("mcp-hub-project").await;
    let tmp = tempfile::tempdir().unwrap();
    let sat_home = tmp.path().join("home");
    let sat_repo = tmp.path().join("sat-repo");
    fs::create_dir_all(&sat_home).unwrap();
    init_satellite_repo(&sat_repo, &sat_home);

    let key_file = sat_home.join(".anvil-rs").join("hub.key");
    write_restricted_key_file(&key_file, HUB_API_KEY);
    fs::write(
        sat_home.join(".anvil-rs").join("config.yaml"),
        format!(
            "server: \"{}\"\napi_key_file: \"{}\"\nhost_id: \"mcp-host-1\"\nhub_project: \"mcp-hub-project\"\n",
            hub.origin,
            key_file.display().to_string().replace('\\', "/"),
        ),
    )
    .unwrap();

    let prd_path = sat_repo.join("prd.md");
    fs::write(&prd_path, sample_prd()).unwrap();

    let home_str = sat_home.to_string_lossy().into_owned();
    let server = AnvilMcpServer::new_with_env(
        McpServerConfig {
            project_root: Some(sat_repo.clone()),
            actor: Some("alice".to_owned()),
            ..McpServerConfig::default()
        },
        move |key| match key {
            "HOME" | "USERPROFILE" => Some(home_str.clone()),
            _ => None,
        },
    );

    let mut mcp = DuplexMcpClient::start(server).await;

    // All 12 registered tools advertised identically.
    let tools = mcp.list_tools().await;
    assert_eq!(tools.len(), TOTAL_TOOL_COUNT);

    // 1. status
    let (err, st) = mcp.call_tool("status", json!({})).await;
    assert!(!err, "status failed: {st}");
    assert_eq!(st["data"]["mode"], "hub");
    assert_eq!(st["data"]["project_key"], "mcp-hub-project");
    assert_eq!(st["data"]["host_id"], "mcp-host-1");

    // 2. parse_prd + 3. show_prd
    let (err, parsed) = mcp
        .call_tool("parse_prd", json!({ "file": prd_path.to_str().unwrap() }))
        .await;
    assert!(!err, "parse_prd failed: {parsed}");
    assert_eq!(parsed["data"]["prd_id"], "PRD-default");

    let (err, shown_prd) = mcp.call_tool("show_prd", json!({})).await;
    assert!(!err, "show_prd failed: {shown_prd}");
    assert_eq!(shown_prd["data"]["prd_id"], "PRD-default");
    assert!(
        shown_prd["data"]["markdown"]
            .as_str()
            .unwrap()
            .contains("MCP Hub Parity")
    );

    // 4. add_task (creates ready unplanned task #1 and #2)
    let (err, added1) = mcp
        .call_tool(
            "add_task",
            json!({
                "title": "MCP remote task 1",
                "check": "test -f README.md",
                "files": ["src/one.txt"]
            }),
        )
        .await;
    assert!(!err, "add_task 1 failed: {added1}");
    let t1 = added1["data"]["task_id"].as_str().unwrap().to_owned();

    let (err, added2) = mcp
        .call_tool(
            "add_task",
            json!({
                "title": "MCP remote task 2",
                "check": "test -f README.md",
                "files": ["src/two.txt"]
            }),
        )
        .await;
    assert!(!err, "add_task 2 failed: {added2}");
    let t2 = added2["data"]["task_id"].as_str().unwrap().to_owned();

    // 5. list_tasks + 6. get_task
    let (err, listed) = mcp.call_tool("list_tasks", json!({ "open": true })).await;
    assert!(!err, "list_tasks failed: {listed}");
    assert!(listed["data"]["total"].as_u64().unwrap() >= 2);

    for status in TaskStatus::ALL {
        let (err, filtered) = mcp
            .call_tool("list_tasks", json!({ "status": status }))
            .await;
        assert!(!err, "Hub rejected valid status {status}: {filtered}");
        let tasks = filtered["data"]["tasks"].as_array().unwrap();
        assert!(
            tasks
                .iter()
                .all(|task| task["status"] == status.to_string())
        );
        if status == TaskStatus::Ready {
            assert!(tasks.len() >= 2);
        }
    }
    for alias in [" IN-PROGRESS ", "needs-review"] {
        let (err, response) = mcp
            .call_tool("list_tasks", json!({ "status": alias }))
            .await;
        assert!(!err, "Hub rejected status alias {alias}: {response}");
    }
    let (err, invalid) = mcp
        .call_tool("list_tasks", json!({ "status": "stale" }))
        .await;
    assert!(err, "retired status accepted: {invalid}");

    let (err, got) = mcp.call_tool("get_task", json!({ "task_id": t1 })).await;
    assert!(!err, "get_task failed: {got}");
    assert_eq!(got["data"]["task_id"], t1);

    // 7. claim (central arbitration + isolated local Git worktree)
    let (err, claimed) = mcp.call_tool("claim", json!({ "task_id": t1 })).await;
    assert!(!err, "claim failed: {claimed}");
    assert_eq!(claimed["data"]["host_id"], "mcp-host-1");
    let wt_root = PathBuf::from(claimed["data"]["worktree_root"].as_str().unwrap());
    assert!(wt_root.is_dir());

    // 8. get_packet
    let (err, pkt) = mcp
        .call_tool(
            "get_packet",
            json!({ "task_id": t1, "cwd": wt_root.to_str().unwrap() }),
        )
        .await;
    assert!(!err, "get_packet failed: {pkt}");
    assert!(
        pkt["data"]["markdown"]
            .as_str()
            .unwrap()
            .contains("MCP remote task 1")
    );

    // 9. ask (with assume so claim stays active)
    let (err, asked) = mcp
        .call_tool(
            "ask",
            json!({
                "task_id": t1,
                "question": "Proceed with Hub mode?",
                "assume": "Yes",
                "cwd": wt_root.to_str().unwrap()
            }),
        )
        .await;
    assert!(!err, "ask failed: {asked}");
    assert_eq!(asked["data"]["blocked_task"], false);

    // Commit change inside isolated worktree and 10. submit!
    fs::create_dir_all(wt_root.join("src")).unwrap();
    fs::write(wt_root.join("src/one.txt"), "mcp hub work\n").unwrap();
    run_git(&wt_root, &sat_home, &["add", "src/one.txt"]);
    run_git(&wt_root, &sat_home, &["commit", "-m", "mcp hub task 1"]);

    let (err, submitted) = mcp
        .call_tool(
            "submit",
            json!({
                "task_id": t1,
                "cwd": wt_root.to_str().unwrap()
            }),
        )
        .await;
    assert!(!err, "submit failed: {submitted}");
    assert_eq!(submitted["data"]["status"], "needs_review");
    assert_eq!(submitted["data"]["host_id"], "mcp-host-1");

    // 11. apply (independent reviewer bob approves)
    let (err, applied) = mcp
        .call_tool(
            "apply",
            json!({
                "task_id": t1,
                "reviewer": "bob",
                "decision": "approved"
            }),
        )
        .await;
    assert!(!err, "apply failed: {applied}");
    assert_eq!(applied["data"]["status"], "done");

    // 12. claim + release on task 2
    let (err, claimed2) = mcp.call_tool("claim", json!({ "task_id": t2 })).await;
    assert!(!err, "claim 2 failed: {claimed2}");
    let cid2 = claimed2["data"]["claim_id"].as_str().unwrap().to_owned();

    let (err, released) = mcp
        .call_tool(
            "release",
            json!({ "claim_id": cid2, "reason": "done testing" }),
        )
        .await;
    assert!(!err, "release failed: {released}");
    assert_eq!(released["data"]["status"], "ready");

    mcp.shutdown().await;
    hub.stop().await;

    // Zero local `.anvil-rs` side effects in satellite repo, worktree, or home workspaces!
    assert!(!sat_repo.join(".anvil-rs").exists());
    assert!(!wt_root.join(".anvil-rs").exists());
    assert!(!sat_home.join(".anvil-rs").join("workspaces").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_hub_mode_fails_closed_on_unreachable_bad_auth_read_only_and_tracked_repo_config() {
    let tmp = tempfile::tempdir().unwrap();
    let sat_home = tmp.path().join("home");
    let sat_repo = tmp.path().join("sat-repo");
    fs::create_dir_all(&sat_home).unwrap();
    init_satellite_repo(&sat_repo, &sat_home);

    let key_file = sat_home.join("hub.key");
    write_restricted_key_file(&key_file, HUB_API_KEY);

    // 1. Unreachable Hub fails closed with hub_unreachable + recovery_hint + zero local state.
    let closed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let closed_port = closed.local_addr().unwrap().port();
    drop(closed);

    let home_str = sat_home.to_string_lossy().into_owned();
    let server_dead = AnvilMcpServer::new_with_env(
        McpServerConfig {
            project_root: Some(sat_repo.clone()),
            server: Some(format!("http://127.0.0.1:{closed_port}")),
            api_key_file: Some(key_file.clone()),
            host_id: Some("mcp-host-dead".to_owned()),
            ..McpServerConfig::default()
        },
        move |key| match key {
            "HOME" | "USERPROFILE" => Some(home_str.clone()),
            _ => None,
        },
    );
    let mut mcp_dead = DuplexMcpClient::start(server_dead).await;
    let (is_err, res) = mcp_dead.call_tool("status", json!({})).await;
    assert!(is_err, "unreachable hub must fail closed: {res}");
    assert_eq!(res["error"]["code"], "hub_unreachable");
    assert!(
        res["error"]["recovery_hint"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    mcp_dead.shutdown().await;

    // 2. Bad API key against live Hub fails closed with hub_auth_failed and zero secret echo.
    let hub = LiveHub::start("mcp-auth-test").await;
    let wrong_key_file = sat_home.join("wrong.key");
    write_restricted_key_file(&wrong_key_file, WRONG_API_KEY);
    let home_str2 = sat_home.to_string_lossy().into_owned();
    let server_bad_auth = AnvilMcpServer::new_with_env(
        McpServerConfig {
            project_root: Some(sat_repo.clone()),
            server: Some(hub.origin.clone()),
            api_key_file: Some(wrong_key_file),
            host_id: Some("mcp-host-auth".to_owned()),
            read_only: true,
            ..McpServerConfig::default()
        },
        move |key| match key {
            "HOME" | "USERPROFILE" => Some(home_str2.clone()),
            _ => None,
        },
    );
    let mut mcp_auth = DuplexMcpClient::start(server_bad_auth).await;
    let (is_err, res_auth) = mcp_auth.call_tool("status", json!({})).await;
    assert!(is_err);
    assert_eq!(res_auth["error"]["code"], "hub_auth_failed");
    assert!(!res_auth.to_string().contains(WRONG_API_KEY));

    // Read-only client guard still blocks mutating tools before hitting the Hub.
    let (is_err_ro, res_ro) = mcp_auth
        .call_tool("add_task", json!({ "title": "blocked", "check": "true" }))
        .await;
    assert!(is_err_ro);
    assert_eq!(res_ro["error"]["code"], "read_only_client");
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

    let home_str3 = sat_home.to_string_lossy().into_owned();
    let server_tracked = AnvilMcpServer::new_with_env(
        McpServerConfig {
            project_root: Some(tracked_repo.clone()),
            ..McpServerConfig::default()
        },
        move |key| match key {
            "HOME" | "USERPROFILE" => Some(home_str3.clone()),
            _ => None,
        },
    );
    let mut mcp_tracked = DuplexMcpClient::start(server_tracked).await;
    let (is_err_tr, res_tr) = mcp_tracked.call_tool("status", json!({})).await;
    assert!(is_err_tr);
    assert_eq!(res_tr["error"]["code"], "config_error");
    mcp_tracked.shutdown().await;

    assert!(!sat_repo.join(".anvil-rs").exists());
    assert!(!sat_home.join(".anvil-rs").join("workspaces").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mcp_hub_f001_to_f005_fail_closed_unsupported_params_and_unclaimed_check_only() {
    let hub = LiveHub::start("mcp-hub-guards").await;
    let tmp = tempfile::tempdir().unwrap();
    let sat_home = tmp.path().join("home");
    let sat_repo = tmp.path().join("sat-repo");
    fs::create_dir_all(&sat_home).unwrap();
    init_satellite_repo(&sat_repo, &sat_home);

    let key_file = sat_home.join(".anvil-rs").join("hub.key");
    write_restricted_key_file(&key_file, HUB_API_KEY);
    fs::write(
        sat_home.join(".anvil-rs").join("config.yaml"),
        format!(
            "server: \"{}\"\napi_key_file: \"{}\"\nhost_id: \"mcp-guard-1\"\nhub_project: \"mcp-hub-guards\"\n",
            hub.origin,
            key_file.display().to_string().replace('\\', "/"),
        ),
    )
    .unwrap();

    let home_str = sat_home.to_string_lossy().into_owned();
    let server = AnvilMcpServer::new_with_env(
        McpServerConfig {
            project_root: Some(sat_repo.clone()),
            actor: Some("alice".to_owned()),
            ..McpServerConfig::default()
        },
        move |key| match key {
            "HOME" | "USERPROFILE" => Some(home_str.clone()),
            _ => None,
        },
    );
    let mut mcp = DuplexMcpClient::start(server).await;

    let (err, added) = mcp
        .call_tool(
            "add_task",
            json!({
                "title": "MCP Guard Task",
                "check": "test -f README.md"
            }),
        )
        .await;
    assert!(!err, "add_task failed: {added}");
    let tid = added["data"]["task_id"].as_str().unwrap().to_owned();

    // F005: `get_task` timeline flags fail closed.
    for args in [
        json!({ "task_id": tid, "timeline": true }),
        json!({ "task_id": tid, "generation": 1 }),
    ] {
        let (is_err, res) = mcp.call_tool("get_task", args).await;
        assert!(is_err, "expected timeline refusal: {res}");
        assert_eq!(res["error"]["code"], "invalid_input");
    }

    // F004: `submit` with `check_only: true` succeeds on an UNCLAIMED Hub task.
    let (is_err, chk) = mcp
        .call_tool("submit", json!({ "task_id": tid, "check_only": true }))
        .await;
    assert!(!is_err, "unclaimed check_only must succeed: {chk}");
    assert_eq!(chk["data"]["check_only"], true);
    assert_eq!(chk["data"]["commands_run"][0]["exit_code"], 0);

    // F003: Unsupported `claim` controls fail closed BEFORE acquiring a Hub lease.
    for args in [
        json!({ "task_id": tid, "claim_id": "CLM-custom" }),
        json!({ "task_id": tid, "acknowledge_release": "CLM-old" }),
        json!({ "task_id": tid, "max_age_secs": 7200 }),
        json!({ "task_id": tid, "harness": "codex" }),
        json!({ "task_id": tid, "worktree_kind": "primary" }),
    ] {
        let (is_err, res) = mcp.call_tool("claim", args).await;
        assert!(is_err, "expected claim refusal: {res}");
        assert_eq!(res["error"]["code"], "invalid_input");
    }
    let (err, got) = mcp.call_tool("get_task", json!({ "task_id": tid })).await;
    assert!(!err);
    assert_eq!(got["data"]["task"]["status"], "ready");
    assert!(got["data"]["task"]["active_claim_id"].is_null());

    // Claim cleanly, then verify F002 (`category`, `add_check`, `replace_check`) fail closed.
    let (err, claimed) = mcp.call_tool("claim", json!({ "task_id": tid })).await;
    assert!(!err, "claim failed: {claimed}");
    let wt_root = claimed["data"]["worktree_root"]
        .as_str()
        .unwrap()
        .to_owned();

    for args in [
        json!({ "task_id": tid, "cwd": wt_root, "category": "diagnostic" }),
        json!({ "task_id": tid, "cwd": wt_root, "add_check": ["true"] }),
        json!({ "task_id": tid, "cwd": wt_root, "replace_check": "true" }),
    ] {
        let (is_err, res) = mcp.call_tool("submit", args).await;
        assert!(is_err, "expected submit refusal: {res}");
        assert_eq!(res["error"]["code"], "invalid_input");
    }

    // Submit legitimately, then verify F001 (`apply` with `no_complete: true`) fails closed!
    let (err, sub) = mcp
        .call_tool("submit", json!({ "task_id": tid, "cwd": wt_root }))
        .await;
    assert!(!err, "submit failed: {sub}");

    let (is_err, app_nc) = mcp
        .call_tool(
            "apply",
            json!({
                "task_id": tid,
                "reviewer": "bob",
                "decision": "approved",
                "no_complete": true
            }),
        )
        .await;
    assert!(is_err, "no_complete must fail closed: {app_nc}");
    assert_eq!(app_nc["error"]["code"], "invalid_input");

    // R2-F001: `apply` with `claim` fails closed without finalizing.
    let (is_err_clm, app_clm) = mcp
        .call_tool(
            "apply",
            json!({
                "task_id": tid,
                "reviewer": "bob",
                "decision": "approved",
                "claim": "CLM-explicit"
            }),
        )
        .await;
    assert!(is_err_clm, "apply with claim must fail closed: {app_clm}");
    assert_eq!(app_clm["error"]["code"], "invalid_input");

    let (err, got_after) = mcp.call_tool("get_task", json!({ "task_id": tid })).await;
    assert!(!err);
    assert_eq!(got_after["data"]["task"]["status"], "needs_review");

    mcp.shutdown().await;
    hub.stop().await;
    assert!(!sat_repo.join(".anvil-rs").exists());
}
