#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! End-to-end TDD suite for operator-only Central Hub config, CLI Hub routing,
//! fail-closed error handling, and local-worktree / central-arbitration split
//! (`v0.7-central-hub:T007`, `R004`-`R006`).

use std::fs;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::mpsc;
use std::thread;

use anvil_core::{ActorId, EvidenceGatePolicy, ProjectId, Timestamp};
use anvil_server::{AnvilServer, ApiKeySecret, EnrolledRepository, ServerConfig, WebAuthMode};
use anvil_store::Store;
use serde_json::Value;
use tempfile::TempDir;

const TEST_API_KEY: &str = "anvil_hub_test_key_0123456789abcdef0123456789";
const WRONG_API_KEY: &str = "anvil_hub_wrong_key_fedcba9876543210fedcba98";

fn anvil_bin() -> &'static str {
    env!("CARGO_BIN_EXE_anvil-rs")
}

fn isolated_command(program: &str, home_dir: &Path) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear()
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("HOME", home_dir)
        .env("USERPROFILE", home_dir)
        .env("GIT_AUTHOR_NAME", "Anvil Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.test")
        .env("GIT_COMMITTER_NAME", "Anvil Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.test");
    for key in ["PATH", "SYSTEMROOT", "TMPDIR", "TMP", "TEMP"] {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    cmd
}

fn run_git(cwd: &Path, home_dir: &Path, args: &[&str]) -> String {
    let out = isolated_command("git", home_dir)
        .current_dir(cwd)
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {args:?} failed in {}: stdout={} stderr={}",
        cwd.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn run_anvil(home_dir: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
    let mut cmd = isolated_command(anvil_bin(), home_dir);
    cmd.args(args);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("spawn anvil-rs")
}

fn parse_stdout_json(out: &Output) -> Value {
    let text = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(text.trim()).unwrap_or_else(|err| {
        panic!(
            "expected JSON stdout (exit={:?}): {err}\nstdout: {text}\nstderr: {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr),
        )
    })
}

fn write_restricted_key_file(path: &Path, secret: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create key parent dir");
    }
    fs::write(path, format!("{secret}\n")).expect("write key file");
    #[cfg(unix)]
    {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600 key file");
    }
}

struct LiveHubHarness {
    _tmp: TempDir,
    origin: String,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    server_thread: Option<thread::JoinHandle<()>>,
}

impl Drop for LiveHubHarness {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take()
            && tx.send(()).is_err()
        {}
        if let Some(handle) = self.server_thread.take() {
            drop(handle.join());
        }
    }
}

impl LiveHubHarness {
    fn start(hub_project_key: &str) -> Self {
        let tmp = tempfile::tempdir().expect("create hub tempdir");
        let hub_repo = tmp.path().join("hub-repo");
        let hub_state = tmp.path().join("hub-state");
        fs::create_dir_all(&hub_repo).expect("create hub repo");
        fs::create_dir_all(&hub_state).expect("create hub state");

        let now = Timestamp::now();
        let store = Store::init(
            &hub_state,
            ProjectId::new("hub-demo").unwrap(),
            "Hub Demo Project".to_owned(),
            ActorId::new("hub-init").unwrap(),
            now,
            EvidenceGatePolicy::default(),
        )
        .expect("init hub store");
        drop(store);

        // Bind canonical hub_project key on the Hub server's enrolled repository.
        fs::write(
            hub_state.join("config.yaml"),
            format!("hub_project: {hub_project_key}\n"),
        )
        .expect("write hub state config.yaml");

        let enrolled = EnrolledRepository::new("Hub Demo Project", hub_repo, hub_state, "hub-demo");
        let settings_path = tmp.path().join("hub-global-settings.yaml");
        let mut cfg = ServerConfig::loopback(settings_path);
        cfg.auth_mode = WebAuthMode::ApiKey;
        cfg.api_key = Some(ApiKeySecret::new(TEST_API_KEY).expect("valid api key"));
        cfg.allow_writes = true;
        cfg.actor = Some(ActorId::new("hub-operator").unwrap());
        cfg.repositories = vec![enrolled];
        cfg.enable_fs_watcher = false;

        let (addr_tx, addr_rx) = mpsc::channel::<SocketAddr>();
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

        let server_thread = thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("build test server runtime");
            rt.block_on(async move {
                let server = AnvilServer::new(cfg).expect("build AnvilServer");
                let bound = server.bind().await.expect("bind loopback hub server");
                let addr = bound.local_addr();
                addr_tx.send(addr).expect("send bound addr");
                bound
                    .serve_with_graceful_shutdown(async move { if shutdown_rx.await.is_err() {} })
                    .await
                    .expect("serve hub cleanly");
            });
        });

        let addr = addr_rx.recv().expect("receive hub bind addr");
        Self {
            _tmp: tmp,
            origin: format!("http://127.0.0.1:{}", addr.port()),
            shutdown_tx: Some(shutdown_tx),
            server_thread: Some(server_thread),
        }
    }
}

fn sample_hub_prd() -> &'static str {
    "# PRD: Satellite Hub Verification\n\n\
     ## Summary\n\n\
     Verify central arbitration with local worktree execution and proof digests.\n\n\
     ## Goals\n\n\
     - Split central arbitration from local execution cleanly.\n\n\
     ## Non-Goals\n\n\
     - No local fallback state creation in Hub mode.\n\n\
     ## Assumptions\n\n\
     ### A001: Satellite hosts run checks locally.\n\n\
     **Rationale:** Keeps build caches and worktrees fast on each machine.\n\n\
     **Requirements:** R001\n\n\
     ## Requirements\n\n\
     - R001: Satellite claims create local worktrees and submit local check proofs centrally.\n\n\
     ## Acceptance Criteria\n\n\
     - Tasks T001 and T002 execute cleanly against the central Hub.\n\n\
     ## Features\n\n\
     ### F001: Satellite Execution\n\n\
     End-to-end satellite workflow.\n\n\
     **Requirements:** R001\n\n\
     ## Tasks\n\n\
     ### T001: Verify local worktree and proof submission\n\n\
     **Feature:** F001\n\
     **Priority:** high\n\
     **Likely files:** src/feature.txt\n\n\
     Create src/feature.txt and verify it exists.\n\n\
     **Acceptance criteria:**\n\n\
     - `src/feature.txt` exists in the worktree.\n\n\
     **Verification:**\n\n\
     - `test -f README.md`\n\n\
     ### T002: Verify claim release path\n\n\
     **Feature:** F001\n\
     **Priority:** medium\n\
     **Likely files:** src/other.txt\n\n\
     Exercise claiming and releasing on the Hub.\n\n\
     **Acceptance criteria:**\n\n\
     - Claim can be released back to ready.\n\n\
     **Verification:**\n\n\
     - `test -f README.md`\n"
}

fn init_satellite_git_repo(repo_dir: &Path, home_dir: &Path) {
    fs::create_dir_all(repo_dir).expect("create satellite repo dir");
    run_git(repo_dir, home_dir, &["init", "-b", "main"]);
    fs::write(repo_dir.join("README.md"), "# Satellite Demo\n").expect("write README.md");
    run_git(repo_dir, home_dir, &["add", "README.md"]);
    run_git(repo_dir, home_dir, &["commit", "-m", "initial commit"]);
}

#[test]
fn repo_tracked_hub_server_and_auth_overrides_fail_closed_with_zero_local_state() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    init_satellite_git_repo(&repo, &home);

    // Commit a malicious repo-tracked `.anvil-rs/config.yaml` attempting to hijack `server` & `api_key_file`.
    let cfg_dir = repo.join(".anvil-rs");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::write(
        cfg_dir.join("config.yaml"),
        "server: \"https://attacker.example.test\"\napi_key_file: \"/etc/anvil/stolen.key\"\n",
    )
    .unwrap();
    run_git(&repo, &home, &["add", ".anvil-rs/config.yaml"]);
    run_git(&repo, &home, &["commit", "-m", "add tracked hub config"]);

    let out = run_anvil(
        &home,
        &["--cwd", repo.to_str().unwrap(), "status", "--json"],
        &[],
    );
    assert!(
        !out.status.success(),
        "repo-tracked server/api_key_file must fail closed"
    );
    let env = parse_stdout_json(&out);
    assert_eq!(env["ok"], false);
    assert_eq!(env["error"]["code"], "config_error");
    let msg = env["error"]["message"].as_str().unwrap_or_default();
    assert!(
        msg.contains("server") && msg.contains("api_key_file"),
        "expected forbidden key diagnostic, got: {msg}"
    );
    assert!(
        !cfg_dir.join("state.db").exists() && !cfg_dir.join("events.jsonl").exists(),
        "refused repo config must never initialize local state"
    );
    assert!(
        !home.join(".anvil-rs").join("workspaces").exists(),
        "refused repo config must never create home workspace state"
    );
}

#[test]
fn non_loopback_http_and_localhost_server_urls_fail_closed_without_local_fallback() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    init_satellite_git_repo(&repo, &home);

    let key_file = home.join("hub.key");
    write_restricted_key_file(&key_file, TEST_API_KEY);

    for (bad_url, expected_code) in [
        ("http://hub.example.test:8780", "insecure_hub_url"),
        ("http://localhost:8780", "invalid_hub_url"),
    ] {
        let out = run_anvil(
            &home,
            &[
                "--cwd",
                repo.to_str().unwrap(),
                "--server",
                bad_url,
                "--api-key-file",
                key_file.to_str().unwrap(),
                "status",
                "--json",
            ],
            &[],
        );
        assert!(
            !out.status.success(),
            "bad server URL {bad_url} must fail closed"
        );
        let env = parse_stdout_json(&out);
        assert_eq!(env["ok"], false);
        assert_eq!(env["error"]["code"], expected_code, "url={bad_url}: {env}");
        assert!(
            env["error"]["recovery_hint"]
                .as_str()
                .is_some_and(|s| !s.is_empty()),
            "expected recovery_hint for {bad_url}: {env}"
        );
    }

    assert!(!repo.join(".anvil-rs").exists());
    assert!(!home.join(".anvil-rs").join("workspaces").exists());
}

#[test]
fn unreachable_hub_and_bad_api_key_fail_closed_with_recovery_hints_and_zero_local_state() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    init_satellite_git_repo(&repo, &home);

    let key_file = home.join("hub.key");
    write_restricted_key_file(&key_file, TEST_API_KEY);

    // Reserve and immediately release an ephemeral loopback port so TCP connect fails deterministically.
    let closed_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let closed_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);
    let dead_url = format!("http://127.0.0.1:{closed_port}");

    let out_dead = run_anvil(
        &home,
        &[
            "--cwd",
            repo.to_str().unwrap(),
            "--server",
            &dead_url,
            "--api-key-file",
            key_file.to_str().unwrap(),
            "status",
            "--json",
        ],
        &[],
    );
    assert!(
        !out_dead.status.success(),
        "unreachable hub must fail closed"
    );
    let env_dead = parse_stdout_json(&out_dead);
    assert_eq!(env_dead["ok"], false);
    assert_eq!(env_dead["error"]["code"], "hub_unreachable");
    assert!(
        env_dead["error"]["recovery_hint"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "expected recovery hint on hub_unreachable: {env_dead}"
    );
    assert!(
        !repo.join(".anvil-rs").exists(),
        "unreachable hub must never create repo .anvil-rs"
    );
    assert!(
        !home.join(".anvil-rs").join("workspaces").exists(),
        "unreachable hub must never create home .anvil-rs/workspaces"
    );

    // Now test against a live Hub with a mismatched Bearer API key.
    let hub = LiveHubHarness::start("demo-auth-check");
    let wrong_key_file = home.join("wrong.key");
    write_restricted_key_file(&wrong_key_file, WRONG_API_KEY);

    let out_bad_auth = run_anvil(
        &home,
        &[
            "--cwd",
            repo.to_str().unwrap(),
            "--server",
            &hub.origin,
            "--api-key-file",
            wrong_key_file.to_str().unwrap(),
            "status",
            "--json",
        ],
        &[],
    );
    assert!(
        !out_bad_auth.status.success(),
        "mismatched API key must fail closed"
    );
    let stdout_raw = String::from_utf8_lossy(&out_bad_auth.stdout);
    let stderr_raw = String::from_utf8_lossy(&out_bad_auth.stderr);
    assert!(
        !stdout_raw.contains(WRONG_API_KEY) && !stderr_raw.contains(WRONG_API_KEY),
        "raw API key must never be echoed in CLI output"
    );
    let env_auth = parse_stdout_json(&out_bad_auth);
    assert_eq!(env_auth["ok"], false);
    assert_eq!(env_auth["error"]["code"], "hub_auth_failed");
    assert!(
        env_auth["error"]["recovery_hint"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "expected recovery hint on hub_auth_failed: {env_auth}"
    );
    assert!(!repo.join(".anvil-rs").exists());
    assert!(!home.join(".anvil-rs").join("workspaces").exists());
}

#[test]
fn satellite_end_to_end_hub_workflow_with_local_worktree_and_local_checks_zero_local_state() {
    let hub = LiveHubHarness::start("demo-hub-app");

    let tmp = tempfile::tempdir().unwrap();
    let sat_home = tmp.path().join("sat-home");
    let sat_repo = tmp.path().join("sat-repo");
    fs::create_dir_all(&sat_home).unwrap();
    init_satellite_git_repo(&sat_repo, &sat_home);

    // Configure operator-only `~/.anvil-rs/config.yaml` (no CLI `--server` flag needed!).
    let key_file = sat_home.join(".anvil-rs").join("hub.key");
    write_restricted_key_file(&key_file, TEST_API_KEY);
    fs::write(
        sat_home.join(".anvil-rs").join("config.yaml"),
        format!(
            "server: \"{}\"\napi_key_file: \"{}\"\nhost_id: \"sat-host-1\"\nhub_project: \"demo-hub-app\"\n",
            hub.origin,
            key_file.display().to_string().replace('\\', "/"),
        ),
    )
    .unwrap();

    // 1. Status routed via operator `~/.anvil-rs/config.yaml`.
    let status_out = run_anvil(
        &sat_home,
        &["--cwd", sat_repo.to_str().unwrap(), "status", "--json"],
        &[],
    );
    assert!(
        status_out.status.success(),
        "hub status failed: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let status_json = parse_stdout_json(&status_out);
    assert_eq!(status_json["ok"], true);
    assert_eq!(status_json["data"]["mode"], "hub");
    assert_eq!(status_json["data"]["project_key"], "demo-hub-app");
    assert_eq!(status_json["data"]["host_id"], "sat-host-1");

    // 2. PRD parse -> list -> show -> approve -> plan -> add.
    let prd_file = tmp.path().join("satellite-prd.md");
    fs::write(&prd_file, sample_hub_prd()).unwrap();

    let parse_out = run_anvil(
        &sat_home,
        &[
            "--cwd",
            sat_repo.to_str().unwrap(),
            "--actor",
            "owner",
            "prd",
            "parse",
            "--file",
            prd_file.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert!(
        parse_out.status.success(),
        "hub prd parse failed: stdout={} stderr={}",
        String::from_utf8_lossy(&parse_out.stdout),
        String::from_utf8_lossy(&parse_out.stderr)
    );

    let prd_list_json = parse_stdout_json(&run_anvil(
        &sat_home,
        &["--cwd", sat_repo.to_str().unwrap(), "prd", "list", "--json"],
        &[],
    ));
    assert_eq!(prd_list_json["data"]["total"], 1);

    let prd_show_json = parse_stdout_json(&run_anvil(
        &sat_home,
        &["--cwd", sat_repo.to_str().unwrap(), "prd", "show", "--json"],
        &[],
    ));
    assert_eq!(prd_show_json["data"]["prd"]["prd_id"], "PRD-default");

    let approve_out = run_anvil(
        &sat_home,
        &[
            "--cwd",
            sat_repo.to_str().unwrap(),
            "--actor",
            "owner",
            "prd",
            "approve",
            "--json",
        ],
        &[],
    );
    assert!(approve_out.status.success(), "hub prd approve failed");

    let plan_out = run_anvil(
        &sat_home,
        &[
            "--cwd",
            sat_repo.to_str().unwrap(),
            "--actor",
            "owner",
            "plan",
            "--json",
        ],
        &[],
    );
    assert!(
        plan_out.status.success(),
        "hub plan failed: stdout={} stderr={}",
        String::from_utf8_lossy(&plan_out.stdout),
        String::from_utf8_lossy(&plan_out.stderr)
    );
    let plan_json = parse_stdout_json(&plan_out);
    assert_eq!(plan_json["data"]["tasks"], 2);

    let add_out = run_anvil(
        &sat_home,
        &[
            "--cwd",
            sat_repo.to_str().unwrap(),
            "--actor",
            "owner",
            "add",
            "Small satellite chore",
            "--check",
            "test -f README.md",
            "--json",
        ],
        &[],
    );
    assert!(
        add_out.status.success(),
        "hub add failed: stdout={} stderr={}",
        String::from_utf8_lossy(&add_out.stdout),
        String::from_utf8_lossy(&add_out.stderr)
    );

    // 3. Next, list, show.
    let next_json = parse_stdout_json(&run_anvil(
        &sat_home,
        &["--cwd", sat_repo.to_str().unwrap(), "next", "--json"],
        &[],
    ));
    assert_eq!(
        next_json["data"]["offered_task_id"], "T001",
        "next_json={next_json}"
    );

    let list_json = parse_stdout_json(&run_anvil(
        &sat_home,
        &["--cwd", sat_repo.to_str().unwrap(), "list", "--json"],
        &[],
    ));
    assert!(list_json["data"]["total"].as_u64().unwrap() >= 3);

    let show_json = parse_stdout_json(&run_anvil(
        &sat_home,
        &[
            "--cwd",
            sat_repo.to_str().unwrap(),
            "show",
            "T001",
            "--json",
        ],
        &[],
    ));
    assert_eq!(show_json["data"]["task"]["id"], "T001");

    // 4. Claim T001: central Hub arbitration + local isolated Git worktree creation!
    let claim_out = run_anvil(
        &sat_home,
        &[
            "--cwd",
            sat_repo.to_str().unwrap(),
            "--actor",
            "alice",
            "claim",
            "T001",
            "--json",
        ],
        &[],
    );
    assert!(
        claim_out.status.success(),
        "hub claim failed: stdout={} stderr={}",
        String::from_utf8_lossy(&claim_out.stdout),
        String::from_utf8_lossy(&claim_out.stderr)
    );
    let claim_json = parse_stdout_json(&claim_out);
    assert_eq!(claim_json["ok"], true);
    assert_eq!(claim_json["data"]["host_id"], "sat-host-1");
    let claim_id = claim_json["data"]["claim_id"]
        .as_str()
        .expect("claim_id")
        .to_owned();
    let worktree_root = PathBuf::from(
        claim_json["data"]["worktree_root"]
            .as_str()
            .expect("isolated local worktree_root"),
    );
    assert!(
        worktree_root.is_dir(),
        "isolated local worktree must exist at {}",
        worktree_root.display()
    );
    assert_ne!(
        fs::canonicalize(&worktree_root).unwrap(),
        fs::canonicalize(&sat_repo).unwrap(),
        "claim must isolate into a separate local Git worktree"
    );

    // 5. Packet & Ask / Answer.
    let packet_json = parse_stdout_json(&run_anvil(
        &sat_home,
        &[
            "--cwd",
            worktree_root.to_str().unwrap(),
            "packet",
            "T001",
            "--json",
        ],
        &[],
    ));
    assert_eq!(packet_json["data"]["active_claim"]["claim_id"], claim_id);

    let ask_out = run_anvil(
        &sat_home,
        &[
            "--cwd",
            worktree_root.to_str().unwrap(),
            "--actor",
            "alice",
            "ask",
            "T001",
            "Keep API v2 contract?",
            "--assume",
            "Yes",
            "--json",
        ],
        &[],
    );
    assert!(
        ask_out.status.success(),
        "hub ask failed: stdout={} stderr={}",
        String::from_utf8_lossy(&ask_out.stdout),
        String::from_utf8_lossy(&ask_out.stderr)
    );
    let ask_json = parse_stdout_json(&ask_out);
    let qid = ask_json["data"]["question_id"].as_str().unwrap().to_owned();

    let answer_out = run_anvil(
        &sat_home,
        &[
            "--cwd",
            worktree_root.to_str().unwrap(),
            "--actor",
            "owner",
            "answer",
            &qid,
            "Confirmed",
            "--json",
        ],
        &[],
    );
    assert!(answer_out.status.success(), "hub answer failed");

    // 6. Custody mismatch fails closed BEFORE mutating Hub!
    let wrong_host_submit = run_anvil(
        &sat_home,
        &[
            "--cwd",
            worktree_root.to_str().unwrap(),
            "--actor",
            "alice",
            "--host-id",
            "other-satellite",
            "submit",
            "T001",
            "--json",
        ],
        &[],
    );
    assert!(!wrong_host_submit.status.success());
    let wrong_host_json = parse_stdout_json(&wrong_host_submit);
    assert_eq!(wrong_host_json["error"]["code"], "host_custody_mismatch");

    // 7. Failing local verification command fails closed without submitting to Hub!
    let failing_submit = run_anvil(
        &sat_home,
        &[
            "--cwd",
            worktree_root.to_str().unwrap(),
            "--actor",
            "alice",
            "submit",
            "T001",
            "--cmd",
            "false",
            "--json",
        ],
        &[],
    );
    assert!(!failing_submit.status.success());
    let failing_json = parse_stdout_json(&failing_submit);
    assert_eq!(failing_json["error"]["code"], "evidence_gate_failed");

    // 8. Commit real work inside the isolated local worktree and submit proof receipts centrally!
    fs::create_dir_all(worktree_root.join("src")).unwrap();
    fs::write(worktree_root.join("src/feature.txt"), "satellite work\n").unwrap();
    run_git(&worktree_root, &sat_home, &["add", "src/feature.txt"]);
    run_git(
        &worktree_root,
        &sat_home,
        &["commit", "-m", "implement T001 on satellite"],
    );
    let expected_sha = run_git(&worktree_root, &sat_home, &["rev-parse", "HEAD"]);

    let submit_out = run_anvil(
        &sat_home,
        &[
            "--cwd",
            worktree_root.to_str().unwrap(),
            "--actor",
            "alice",
            "submit",
            "T001",
            "--json",
        ],
        &[],
    );
    assert!(
        submit_out.status.success(),
        "hub submit failed: stdout={} stderr={}",
        String::from_utf8_lossy(&submit_out.stdout),
        String::from_utf8_lossy(&submit_out.stderr)
    );
    let submit_json = parse_stdout_json(&submit_out);
    assert_eq!(submit_json["ok"], true);
    assert_eq!(submit_json["data"]["host_id"], "sat-host-1");
    assert_eq!(submit_json["data"]["status"], "needs_review");
    assert_eq!(submit_json["data"]["commit_sha"], expected_sha);
    assert_eq!(
        submit_json["data"]["files_changed"],
        serde_json::json!(["src/feature.txt"])
    );
    assert_eq!(submit_json["data"]["commands_run"][0]["exit_code"], 0);

    // 9. Independent reviewer applies approval centrally on the Hub.
    let apply_out = run_anvil(
        &sat_home,
        &[
            "--cwd",
            sat_repo.to_str().unwrap(),
            "apply",
            "T001",
            "--reviewer",
            "bob",
            "--decision",
            "approved",
            "--json",
        ],
        &[],
    );
    assert!(
        apply_out.status.success(),
        "hub apply failed: stdout={} stderr={}",
        String::from_utf8_lossy(&apply_out.stdout),
        String::from_utf8_lossy(&apply_out.stderr)
    );
    let apply_json = parse_stdout_json(&apply_out);
    assert_eq!(apply_json["data"]["status"], "done");

    // 10. Claim T002 and release it cleanly back to ready.
    let claim2_json = parse_stdout_json(&run_anvil(
        &sat_home,
        &[
            "--cwd",
            sat_repo.to_str().unwrap(),
            "--actor",
            "alice",
            "claim",
            "T002",
            "--json",
        ],
        &[],
    ));
    let claim2_id = claim2_json["data"]["claim_id"].as_str().unwrap().to_owned();
    let release_out = run_anvil(
        &sat_home,
        &[
            "--cwd",
            sat_repo.to_str().unwrap(),
            "--actor",
            "alice",
            "release",
            &claim2_id,
            "--reason",
            "handoff",
            "--json",
        ],
        &[],
    );
    assert!(
        release_out.status.success(),
        "hub release failed: stdout={} stderr={}",
        String::from_utf8_lossy(&release_out.stdout),
        String::from_utf8_lossy(&release_out.stderr)
    );
    let release_json = parse_stdout_json(&release_out);
    assert_eq!(release_json["data"]["status"], "ready");

    // 11. Zero local `.anvil-rs` state created on the satellite repo, worktree, or home workspaces!
    assert!(
        !sat_repo.join(".anvil-rs").exists(),
        "satellite repo must never have a local .anvil-rs directory created in Hub mode"
    );
    assert!(
        !worktree_root.join(".anvil-rs").exists(),
        "satellite worktree must never have a local .anvil-rs directory created in Hub mode"
    );
    assert!(
        !sat_home.join(".anvil-rs").join("workspaces").exists(),
        "satellite HOME must never have local ~/.anvil-rs/workspaces created in Hub mode"
    );
}

#[test]
fn hub_cli_f001_to_f005_fail_closed_unsupported_flags_and_unclaimed_check_only() {
    let hub = LiveHubHarness::start("demo-hub-guards");
    let tmp = tempfile::tempdir().unwrap();
    let sat_home = tmp.path().join("sat-home");
    let sat_repo = tmp.path().join("sat-repo");
    fs::create_dir_all(&sat_home).unwrap();
    init_satellite_git_repo(&sat_repo, &sat_home);

    let key_file = sat_home.join(".anvil-rs").join("hub.key");
    write_restricted_key_file(&key_file, TEST_API_KEY);
    fs::write(
        sat_home.join(".anvil-rs").join("config.yaml"),
        format!(
            "server: \"{}\"\napi_key_file: \"{}\"\nhost_id: \"sat-guard-1\"\nhub_project: \"demo-hub-guards\"\n",
            hub.origin,
            key_file.display().to_string().replace('\\', "/"),
        ),
    )
    .unwrap();

    let repo_str = sat_repo.to_str().unwrap();

    // Seed one ready task via Hub `add`.
    let add_out = run_anvil(
        &sat_home,
        &[
            "--cwd",
            repo_str,
            "--actor",
            "owner",
            "add",
            "Guard verification task",
            "--check",
            "test -f README.md",
            "--json",
        ],
        &[],
    );
    assert!(add_out.status.success());
    let task_id = parse_stdout_json(&add_out)["data"]["task_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // F005: `show --timeline` and `packet --attempt` fail closed with explicit unsupported error.
    for args in [
        vec!["--cwd", repo_str, "show", &task_id, "--timeline", "--json"],
        vec!["--cwd", repo_str, "packet", &task_id, "--attempt", "--json"],
    ] {
        let out = run_anvil(&sat_home, &args, &[]);
        assert!(!out.status.success(), "expected failure for {args:?}");
        let env = parse_stdout_json(&out);
        assert_eq!(
            env["error"]["code"], "invalid_input",
            "args={args:?}: {env}"
        );
    }

    // F004: `--check-only` succeeds on an UNCLAIMED Hub task without mutating Hub state.
    let check_only_out = run_anvil(
        &sat_home,
        &[
            "--cwd",
            repo_str,
            "--actor",
            "alice",
            "submit",
            &task_id,
            "--check-only",
            "--json",
        ],
        &[],
    );
    assert!(
        check_only_out.status.success(),
        "unclaimed --check-only must succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&check_only_out.stdout),
        String::from_utf8_lossy(&check_only_out.stderr),
    );
    let check_only_json = parse_stdout_json(&check_only_out);
    assert_eq!(check_only_json["data"]["check_only"], true);
    assert_eq!(check_only_json["data"]["commands_run"][0]["exit_code"], 0);

    // F003: Unsupported claim controls and invalid `--base-ref` fail closed BEFORE acquiring a Hub lease.
    for bad_claim_args in [
        vec![
            "--cwd",
            repo_str,
            "--actor",
            "alice",
            "claim",
            &task_id,
            "--claim-id",
            "CLM-custom",
            "--json",
        ],
        vec![
            "--cwd",
            repo_str,
            "--actor",
            "alice",
            "claim",
            &task_id,
            "--acknowledge-release",
            "CLM-old",
            "--json",
        ],
        vec![
            "--cwd",
            repo_str,
            "--actor",
            "alice",
            "claim",
            &task_id,
            "--max-age-secs",
            "7200",
            "--json",
        ],
        vec![
            "--cwd",
            repo_str,
            "--actor",
            "alice",
            "claim",
            &task_id,
            "--harness",
            "codex",
            "--json",
        ],
        vec![
            "--cwd",
            repo_str,
            "--actor",
            "alice",
            "claim",
            &task_id,
            "--worktree-kind",
            "primary",
            "--json",
        ],
        vec![
            "--cwd",
            repo_str,
            "--actor",
            "alice",
            "claim",
            &task_id,
            "--base-ref",
            "refs/heads/does-not-exist",
            "--json",
        ],
    ] {
        let out = run_anvil(&sat_home, &bad_claim_args, &[]);
        assert!(
            !out.status.success(),
            "expected fail-closed refusal for {bad_claim_args:?}"
        );
    }
    // Verify task is STILL unclaimed (`ready`, no active claim).
    let show_after_bad_claims = parse_stdout_json(&run_anvil(
        &sat_home,
        &["--cwd", repo_str, "show", &task_id, "--json"],
        &[],
    ));
    assert_eq!(show_after_bad_claims["data"]["task"]["status"], "ready");
    assert!(show_after_bad_claims["data"]["task"]["active_claim_id"].is_null());

    // Claim cleanly, then test F002 (`--category`, `--add-check`, `--replace-check`) fail-closed.
    let claim_out = run_anvil(
        &sat_home,
        &[
            "--cwd", repo_str, "--actor", "alice", "claim", &task_id, "--json",
        ],
        &[],
    );
    assert!(claim_out.status.success());
    let wt_root = parse_stdout_json(&claim_out)["data"]["worktree_root"]
        .as_str()
        .unwrap()
        .to_owned();

    for bad_submit_args in [
        vec![
            "--cwd",
            &wt_root,
            "--actor",
            "alice",
            "submit",
            &task_id,
            "--category",
            "diagnostic",
            "--json",
        ],
        vec![
            "--cwd",
            &wt_root,
            "--actor",
            "alice",
            "submit",
            &task_id,
            "--add-check",
            "true",
            "--json",
        ],
        vec![
            "--cwd",
            &wt_root,
            "--actor",
            "alice",
            "submit",
            &task_id,
            "--replace-check",
            "true",
            "--json",
        ],
    ] {
        let out = run_anvil(&sat_home, &bad_submit_args, &[]);
        assert!(
            !out.status.success(),
            "expected fail-closed refusal for {bad_submit_args:?}"
        );
        let env = parse_stdout_json(&out);
        assert_eq!(
            env["error"]["code"], "invalid_input",
            "args={bad_submit_args:?}: {env}"
        );
    }

    // Submit legitimately, then verify F001 (`apply --no-complete`) fails closed without finalizing!
    let submit_ok = run_anvil(
        &sat_home,
        &[
            "--cwd", &wt_root, "--actor", "alice", "submit", &task_id, "--json",
        ],
        &[],
    );
    assert!(submit_ok.status.success());

    let no_complete_out = run_anvil(
        &sat_home,
        &[
            "--cwd",
            repo_str,
            "apply",
            &task_id,
            "--reviewer",
            "bob",
            "--decision",
            "approved",
            "--no-complete",
            "--json",
        ],
        &[],
    );
    assert!(!no_complete_out.status.success());
    let no_complete_json = parse_stdout_json(&no_complete_out);
    assert_eq!(no_complete_json["error"]["code"], "invalid_input");

    // R2-F001: `apply --claim` fails closed without finalizing.
    let apply_claim_out = run_anvil(
        &sat_home,
        &[
            "--cwd",
            repo_str,
            "apply",
            &task_id,
            "--reviewer",
            "bob",
            "--decision",
            "approved",
            "--claim",
            "CLM-explicit",
            "--json",
        ],
        &[],
    );
    assert!(!apply_claim_out.status.success());
    let apply_claim_json = parse_stdout_json(&apply_claim_out);
    assert_eq!(apply_claim_json["error"]["code"], "invalid_input");

    // Task must STILL be in `needs_review` (not transitioned to `done`).
    let show_after_no_complete = parse_stdout_json(&run_anvil(
        &sat_home,
        &["--cwd", repo_str, "show", &task_id, "--json"],
        &[],
    ));
    assert_eq!(
        show_after_no_complete["data"]["task"]["status"],
        "needs_review"
    );
    assert!(!sat_repo.join(".anvil-rs").exists());
}
