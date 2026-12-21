#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! End-to-end multi-host Central Hub contention, pushed-commit enforcement,
//! outage fail-closed behavior, canonical remote identity, and public-safe docs
//! parity suite (`v0.7-central-hub:T010`, `R008`, `R011`).

use std::fs;
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Arc, Barrier, mpsc};
use std::thread;

use anvil_core::{ActorId, EvidenceGatePolicy, ProjectId, Timestamp};
use anvil_git::hub_identity::{derive_hub_project_key, normalize_git_remote_url};
use anvil_server::{AnvilServer, ApiKeySecret, EnrolledRepository, ServerConfig, WebAuthMode};
use anvil_store::Store;
use serde_json::Value;
use tempfile::TempDir;

const HUB_API_KEY: &str = "anvil_multi_host_hub_key_0123456789abcdef012345";

fn anvil_bin() -> &'static str {
    env!("CARGO_BIN_EXE_anvil-rs")
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root two levels above crates/anvil-cli")
        .to_path_buf()
}

fn isolated_command(program: &str, home_dir: &Path) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear()
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("HOME", home_dir)
        .env("USERPROFILE", home_dir)
        .env("GIT_AUTHOR_NAME", "Anvil MultiHost Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.test")
        .env("GIT_COMMITTER_NAME", "Anvil MultiHost Test")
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

fn configure_satellite_home(home_dir: &Path, origin: &str, host_id: &str) {
    let cfg_dir = home_dir.join(".anvil-rs");
    fs::create_dir_all(&cfg_dir).expect("create satellite ~/.anvil-rs");
    let key_path = cfg_dir.join("hub.key");
    write_restricted_key_file(&key_path, HUB_API_KEY);
    let key_path_yaml = key_path.to_string_lossy().replace('\\', "/");
    let cfg_path = cfg_dir.join("config.yaml");
    fs::write(
        &cfg_path,
        format!(
            "server: \"{origin}\"\napi_key_file: \"{key_path_yaml}\"\nhost_id: \"{host_id}\"\n"
        ),
    )
    .expect("write satellite config.yaml");
    #[cfg(unix)]
    {
        fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o600))
            .expect("chmod 0600 config.yaml");
    }
}

fn multi_host_prd() -> &'static str {
    "# PRD: Multi-Host Contention Verification\n\n\
     ## Summary\n\n\
     Verify concurrent satellite claims, file-conflict refusals, independent parallel work, and pushed-commit checks.\n\n\
     ## Goals\n\n\
     - Guarantee single-winner arbitration across independent satellite hosts.\n\n\
     ## Requirements\n\n\
     - R001: Central Hub grants at most one active claim per task and conflict file.\n\n\
     ## Features\n\n\
     ### F001: Multi-Host Coordination\n\n\
     Contention and parallel execution tasks.\n\n\
     **Requirements:** R001\n\n\
     ## Tasks\n\n\
     ### T001: Shared file primary task\n\n\
     **Feature:** F001\n\
     **Priority:** high\n\
     **Likely files:** src/shared.txt\n\n\
     Modify src/shared.txt cleanly.\n\n\
     **Acceptance criteria:**\n\n\
     - `README.md` exists in the worktree.\n\n\
     **Verification:**\n\n\
     - `test -f README.md`\n\n\
     ### T002: Shared file conflicting task\n\n\
     **Feature:** F001\n\
     **Priority:** medium\n\
     **Likely files:** src/shared.txt\n\n\
     Also targets src/shared.txt so conflict locks refuse concurrent claims.\n\n\
     **Acceptance criteria:**\n\n\
     - Waits while T001 holds src/shared.txt.\n\n\
     **Verification:**\n\n\
     - `test -f README.md`\n\n\
     ### T003: Independent parallel task\n\n\
     **Feature:** F001\n\
     **Priority:** medium\n\
     **Likely files:** src/independent.txt\n\n\
     Targets an unrelated file so a second satellite can execute in parallel.\n\n\
     **Acceptance criteria:**\n\n\
     - Executes in parallel while T001 is claimed.\n\n\
     **Verification:**\n\n\
     - `test -f README.md`\n"
}

struct MultiHostHubServer {
    _tmp: TempDir,
    hub_repo: PathBuf,
    origin: String,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    server_thread: Option<thread::JoinHandle<()>>,
}

impl Drop for MultiHostHubServer {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

impl MultiHostHubServer {
    fn start(
        hub_project_key: &str,
        require_pushed_commit: bool,
        bare_remote: Option<&Path>,
    ) -> Self {
        let tmp = tempfile::tempdir().expect("create hub tempdir");
        let hub_repo = tmp.path().join("hub-repo");
        let hub_state = tmp.path().join("hub-state");
        let hub_home = tmp.path().join("hub-home");
        fs::create_dir_all(&hub_repo).expect("create hub repo");
        fs::create_dir_all(&hub_state).expect("create hub state");
        fs::create_dir_all(&hub_home).expect("create hub home");

        if let Some(remote) = bare_remote {
            run_git(
                &hub_repo,
                &hub_home,
                &["clone", "-q", remote.to_str().unwrap(), "."],
            );
        } else {
            run_git(&hub_repo, &hub_home, &["init", "-q", "-b", "main"]);
            fs::write(hub_repo.join("README.md"), "# Hub Repo\n").expect("write README.md");
            run_git(&hub_repo, &hub_home, &["add", "README.md"]);
            run_git(&hub_repo, &hub_home, &["commit", "-q", "-m", "init"]);
        }

        let store = Store::init(
            &hub_state,
            ProjectId::new("multi-host-proj").unwrap(),
            "Multi-Host Hub Project".to_owned(),
            ActorId::new("hub-init").unwrap(),
            Timestamp::now(),
            EvidenceGatePolicy::default(),
        )
        .expect("init hub store");
        drop(store);

        let mut cfg_yaml = format!("hub_project: {hub_project_key}\n");
        if require_pushed_commit {
            cfg_yaml.push_str("require_pushed_commit: true\n");
        }
        fs::write(hub_state.join("config.yaml"), cfg_yaml).expect("write hub state config.yaml");

        let enrolled = EnrolledRepository::new(
            "Multi-Host Hub Project",
            hub_repo.clone(),
            hub_state,
            "multi-host-proj",
        );
        let settings_path = tmp.path().join("hub-global-settings.yaml");
        let mut cfg = ServerConfig::loopback(settings_path);
        cfg.auth_mode = WebAuthMode::ApiKey;
        cfg.api_key = Some(ApiKeySecret::new(HUB_API_KEY).expect("valid api key"));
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
                .expect("build server runtime");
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

        let addr = addr_rx.recv().expect("receive bound addr");
        Self {
            _tmp: tmp,
            hub_repo,
            origin: format!("http://127.0.0.1:{}", addr.port()),
            shutdown_tx: Some(shutdown_tx),
            server_thread: Some(server_thread),
        }
    }

    fn stop_inner(&mut self) {
        if let Some(tx) = self.shutdown_tx.take()
            && tx.send(()).is_err()
        {}
        if let Some(handle) = self.server_thread.take() {
            drop(handle.join());
        }
    }

    fn stop(mut self) {
        self.stop_inner();
    }
}

fn init_satellite_clone(
    parent_dir: &Path,
    name: &str,
    home_dir: &Path,
    remote_url_or_path: &str,
    hub_project_override: Option<&str>,
) -> PathBuf {
    let repo_dir = parent_dir.join(name);
    fs::create_dir_all(&repo_dir).expect("create satellite repo dir");
    if Path::new(remote_url_or_path).exists() {
        run_git(
            &repo_dir,
            home_dir,
            &["clone", "-q", remote_url_or_path, "."],
        );
    } else {
        run_git(&repo_dir, home_dir, &["init", "-q", "-b", "main"]);
        run_git(
            &repo_dir,
            home_dir,
            &["remote", "add", "origin", remote_url_or_path],
        );
        fs::write(repo_dir.join("README.md"), "# Satellite Clone\n").expect("write README.md");
        run_git(&repo_dir, home_dir, &["add", "README.md"]);
        run_git(&repo_dir, home_dir, &["commit", "-q", "-m", "initial"]);
    }
    if let Some(proj) = hub_project_override {
        let cfg_dir = repo_dir.join(".anvil-rs");
        fs::create_dir_all(&cfg_dir).expect("create repo .anvil-rs");
        fs::write(
            cfg_dir.join("config.yaml"),
            format!("hub_project: {proj}\n"),
        )
        .expect("write repo hub_project");
        run_git(&repo_dir, home_dir, &["add", ".anvil-rs/config.yaml"]);
        run_git(
            &repo_dir,
            home_dir,
            &["commit", "-q", "-m", "pin hub_project"],
        );
    }
    repo_dir
}

fn seed_prd_via_cli(home: &Path, repo: &Path, prd_name: &str) {
    let prd_file = home.join(format!("{prd_name}.md"));
    fs::write(&prd_file, multi_host_prd()).expect("write prd markdown");

    let parse_out = run_anvil(
        home,
        &[
            "--cwd",
            repo.to_str().unwrap(),
            "--actor",
            "human:owner",
            "prd",
            "parse",
            "--id",
            prd_name,
            "--file",
            prd_file.to_str().unwrap(),
            "--json",
        ],
        &[],
    );
    assert!(
        parse_out.status.success(),
        "prd parse failed: {}",
        String::from_utf8_lossy(&parse_out.stdout)
    );

    let approve_out = run_anvil(
        home,
        &[
            "--cwd",
            repo.to_str().unwrap(),
            "--actor",
            "human:owner",
            "prd",
            "approve",
            "--prd",
            prd_name,
            "--json",
        ],
        &[],
    );
    assert!(
        approve_out.status.success(),
        "prd approve failed: {}",
        String::from_utf8_lossy(&approve_out.stdout)
    );

    let plan_out = run_anvil(
        home,
        &[
            "--cwd",
            repo.to_str().unwrap(),
            "--actor",
            "human:owner",
            "plan",
            "--prd",
            prd_name,
            "--json",
        ],
        &[],
    );
    assert!(
        plan_out.status.success(),
        "plan failed: {}",
        String::from_utf8_lossy(&plan_out.stdout)
    );
}

#[test]
fn multi_host_concurrent_claim_race_conflict_refusal_parallel_work_and_custody_guard() {
    let project_key = "contend-proj";
    let hub = MultiHostHubServer::start(project_key, false, None);

    let sat_tmp = tempfile::tempdir().expect("satellites tempdir");
    let home_a = sat_tmp.path().join("home-a");
    let home_b = sat_tmp.path().join("home-b");
    fs::create_dir_all(&home_a).unwrap();
    fs::create_dir_all(&home_b).unwrap();
    configure_satellite_home(&home_a, &hub.origin, "host-a");
    configure_satellite_home(&home_b, &hub.origin, "host-b");

    let repo_a = init_satellite_clone(
        sat_tmp.path(),
        "repo-a",
        &home_a,
        "git@git.example.test:Team/Contend.git",
        Some(project_key),
    );
    let repo_b = init_satellite_clone(
        sat_tmp.path(),
        "repo-b",
        &home_b,
        "https://git.example.test/Team/Contend.git",
        Some(project_key),
    );

    seed_prd_via_cli(&home_a, &repo_a, "contention");

    // 1. Barrier-synchronized simultaneous claim race on `contention:T001` from host-a & host-b.
    let barrier = Arc::new(Barrier::new(2));
    let b_a = Arc::clone(&barrier);
    let b_b = Arc::clone(&barrier);
    let ha = home_a.clone();
    let hb = home_b.clone();
    let ra = repo_a.clone();
    let rb = repo_b.clone();

    let handle_a = thread::spawn(move || {
        b_a.wait();
        run_anvil(
            &ha,
            &[
                "--cwd",
                ra.to_str().unwrap(),
                "--actor",
                "agent-a",
                "claim",
                "contention:T001",
                "--json",
            ],
            &[],
        )
    });
    let handle_b = thread::spawn(move || {
        b_b.wait();
        run_anvil(
            &hb,
            &[
                "--cwd",
                rb.to_str().unwrap(),
                "--actor",
                "agent-b",
                "claim",
                "contention:T001",
                "--json",
            ],
            &[],
        )
    });

    let out_a = handle_a.join().expect("join host-a race");
    let out_b = handle_b.join().expect("join host-b race");
    let json_a = parse_stdout_json(&out_a);
    let json_b = parse_stdout_json(&out_b);

    let a_won = out_a.status.success() && json_a["ok"] == true;
    let b_won = out_b.status.success() && json_b["ok"] == true;
    assert_ne!(
        a_won, b_won,
        "exactly ONE satellite host must win the concurrent claim race (a={json_a}, b={json_b})"
    );

    let (
        winner_host,
        winner_actor,
        winner_home,
        winner_repo,
        winner_json,
        loser_actor,
        loser_home,
        loser_repo,
        loser_json,
    ) = if a_won {
        (
            "host-a", "agent-a", &home_a, &repo_a, json_a, "agent-b", &home_b, &repo_b, json_b,
        )
    } else {
        (
            "host-b", "agent-b", &home_b, &repo_b, json_b, "agent-a", &home_a, &repo_a, json_a,
        )
    };

    assert_eq!(winner_json["data"]["host_id"], winner_host);
    let winner_wt = PathBuf::from(
        winner_json["data"]["worktree_root"]
            .as_str()
            .expect("winner worktree_root"),
    );
    assert!(winner_wt.is_dir(), "winner must have a real local worktree");

    assert_eq!(loser_json["ok"], false);
    let loser_code = loser_json["error"]["code"].as_str().unwrap_or_default();
    assert!(
        matches!(loser_code, "conflict_locked" | "state_conflict"),
        "expected conflict_locked or state_conflict for race loser, got {loser_json}"
    );

    // 2. Conflicting task `contention:T002` (overlapping `src/shared.txt`) is refused fail-closed.
    let conflict_out = run_anvil(
        loser_home,
        &[
            "--cwd",
            loser_repo.to_str().unwrap(),
            "--actor",
            loser_actor,
            "claim",
            "contention:T002",
            "--json",
        ],
        &[],
    );
    assert!(
        !conflict_out.status.success(),
        "overlapping file claim must be refused"
    );
    let conflict_json = parse_stdout_json(&conflict_out);
    assert_eq!(conflict_json["ok"], false);
    assert_eq!(conflict_json["error"]["code"], "conflict_locked");

    // 3. Independent task `contention:T003` (`src/independent.txt`) claims & runs in parallel on loser host!
    let parallel_out = run_anvil(
        loser_home,
        &[
            "--cwd",
            loser_repo.to_str().unwrap(),
            "--actor",
            loser_actor,
            "claim",
            "contention:T003",
            "--json",
        ],
        &[],
    );
    assert!(
        parallel_out.status.success(),
        "independent task must claim cleanly in parallel: {}",
        String::from_utf8_lossy(&parallel_out.stdout)
    );
    let parallel_json = parse_stdout_json(&parallel_out);
    let parallel_wt = PathBuf::from(
        parallel_json["data"]["worktree_root"]
            .as_str()
            .expect("parallel worktree_root"),
    );
    assert!(parallel_wt.is_dir());

    // 4. Cross-host custody enforcement: loser host attempting to submit winner's `T001` fails closed!
    let spoof_out = run_anvil(
        loser_home,
        &[
            "--cwd",
            loser_repo.to_str().unwrap(),
            "--actor",
            winner_actor,
            "submit",
            "contention:T001",
            "--cmd",
            "test -f README.md",
            "--json",
        ],
        &[],
    );
    assert!(
        !spoof_out.status.success(),
        "cross-host submission with mismatched host_id must fail closed"
    );
    let spoof_json = parse_stdout_json(&spoof_out);
    assert_eq!(spoof_json["ok"], false);
    assert_eq!(spoof_json["error"]["code"], "host_custody_mismatch");

    // 5. Both hosts commit locally in their isolated worktrees, submit proofs, and approve cleanly.
    fs::create_dir_all(winner_wt.join("src")).unwrap();
    fs::write(winner_wt.join("src/shared.txt"), "winner change\n").unwrap();
    run_git(&winner_wt, winner_home, &["add", "src/shared.txt"]);
    run_git(
        &winner_wt,
        winner_home,
        &["commit", "-q", "-m", "complete T001"],
    );

    let sub1 = run_anvil(
        winner_home,
        &[
            "--cwd",
            winner_wt.to_str().unwrap(),
            "--actor",
            winner_actor,
            "submit",
            "contention:T001",
            "--json",
        ],
        &[],
    );
    assert!(
        sub1.status.success(),
        "winner submit failed: {}",
        String::from_utf8_lossy(&sub1.stdout)
    );
    let sub1_json = parse_stdout_json(&sub1);
    assert_eq!(sub1_json["data"]["host_id"], winner_host);

    fs::create_dir_all(parallel_wt.join("src")).unwrap();
    fs::write(parallel_wt.join("src/independent.txt"), "parallel change\n").unwrap();
    run_git(&parallel_wt, loser_home, &["add", "src/independent.txt"]);
    run_git(
        &parallel_wt,
        loser_home,
        &["commit", "-q", "-m", "complete T003"],
    );

    let sub3 = run_anvil(
        loser_home,
        &[
            "--cwd",
            parallel_wt.to_str().unwrap(),
            "--actor",
            loser_actor,
            "submit",
            "contention:T003",
            "--json",
        ],
        &[],
    );
    assert!(
        sub3.status.success(),
        "parallel submit failed: {}",
        String::from_utf8_lossy(&sub3.stdout)
    );

    // Zero local `.anvil-rs/state.db` or `events.jsonl` created on either satellite host.
    for dir in [winner_repo, loser_repo, &winner_wt, &parallel_wt] {
        assert!(!dir.join(".anvil-rs/state.db").exists());
        assert!(!dir.join(".anvil-rs/events.jsonl").exists());
    }
    assert!(!home_a.join(".anvil-rs/workspaces").exists());
    assert!(!home_b.join(".anvil-rs/workspaces").exists());

    hub.stop();
}

#[test]
fn multi_host_require_pushed_commit_blocks_unpushed_approval_and_allows_after_push() {
    let git_tmp = tempfile::tempdir().expect("git tempdir");
    let bare_remote = git_tmp.path().join("origin.git");
    let seed_home = git_tmp.path().join("seed-home");
    let seed_repo = git_tmp.path().join("seed-repo");
    fs::create_dir_all(&bare_remote).unwrap();
    fs::create_dir_all(&seed_home).unwrap();
    fs::create_dir_all(&seed_repo).unwrap();

    run_git(
        &bare_remote,
        &seed_home,
        &["init", "-q", "--bare", "-b", "main"],
    );
    run_git(&seed_repo, &seed_home, &["init", "-q", "-b", "main"]);
    run_git(
        &seed_repo,
        &seed_home,
        &["remote", "add", "origin", bare_remote.to_str().unwrap()],
    );
    fs::write(seed_repo.join("README.md"), "# Pushed Policy Fixture\n").unwrap();
    let cfg_dir = seed_repo.join(".anvil-rs");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::write(
        cfg_dir.join("config.yaml"),
        "hub_project: pushed-policy-proj\n",
    )
    .unwrap();
    run_git(&seed_repo, &seed_home, &["add", "-A"]);
    run_git(&seed_repo, &seed_home, &["commit", "-q", "-m", "initial"]);
    run_git(
        &seed_repo,
        &seed_home,
        &["push", "-q", "-u", "origin", "main"],
    );

    let hub = MultiHostHubServer::start("pushed-policy-proj", true, Some(&bare_remote));

    let home_a = git_tmp.path().join("home-a");
    let home_b = git_tmp.path().join("home-b");
    fs::create_dir_all(&home_a).unwrap();
    fs::create_dir_all(&home_b).unwrap();
    configure_satellite_home(&home_a, &hub.origin, "host-a");
    configure_satellite_home(&home_b, &hub.origin, "host-b");

    let repo_a = init_satellite_clone(
        git_tmp.path(),
        "sat-a",
        &home_a,
        bare_remote.to_str().unwrap(),
        None,
    );
    let repo_b = init_satellite_clone(
        git_tmp.path(),
        "sat-b",
        &home_b,
        bare_remote.to_str().unwrap(),
        None,
    );

    seed_prd_via_cli(&home_a, &repo_a, "pushgate");

    // Verify status advertises `require_pushed_commit: true`.
    let st_out = run_anvil(
        &home_a,
        &["--cwd", repo_a.to_str().unwrap(), "status", "--json"],
        &[],
    );
    assert!(st_out.status.success());
    let st_json = parse_stdout_json(&st_out);
    assert_eq!(st_json["data"]["require_pushed_commit"], true);

    // host-a claims T001, commits locally WITHOUT pushing, and submits.
    let claim_out = run_anvil(
        &home_a,
        &[
            "--cwd",
            repo_a.to_str().unwrap(),
            "--actor",
            "agent-a",
            "claim",
            "pushgate:T001",
            "--json",
        ],
        &[],
    );
    assert!(claim_out.status.success());
    let claim_json = parse_stdout_json(&claim_out);
    let wt_a = PathBuf::from(claim_json["data"]["worktree_root"].as_str().unwrap());

    fs::create_dir_all(wt_a.join("src")).unwrap();
    fs::write(wt_a.join("src/shared.txt"), "needs push before approve\n").unwrap();
    run_git(&wt_a, &home_a, &["add", "src/shared.txt"]);
    run_git(&wt_a, &home_a, &["commit", "-q", "-m", "unpushed commit"]);

    let submit_out = run_anvil(
        &home_a,
        &[
            "--cwd",
            wt_a.to_str().unwrap(),
            "--actor",
            "agent-a",
            "submit",
            "pushgate:T001",
            "--json",
        ],
        &[],
    );
    assert!(
        submit_out.status.success(),
        "submit failed: {}",
        String::from_utf8_lossy(&submit_out.stdout)
    );

    // host-b tries to approve BEFORE host-a pushes -> MUST FAIL CLOSED with `commit_not_pushed`!
    let reject_approve = run_anvil(
        &home_b,
        &[
            "--cwd",
            repo_b.to_str().unwrap(),
            "--actor",
            "human:reviewer",
            "apply",
            "pushgate:T001",
            "--decision",
            "approved",
            "--rationale",
            "checking push gate",
            "--json",
        ],
        &[],
    );
    assert!(
        !reject_approve.status.success(),
        "unpushed commit approval must fail closed"
    );
    let reject_json = parse_stdout_json(&reject_approve);
    assert_eq!(reject_json["ok"], false);
    assert_eq!(reject_json["error"]["code"], "commit_not_pushed");

    // host-a pushes the branch to origin; reviewer (host-b) and Hub mirror fetch origin so
    // the pushed commit is reachable from remote-tracking refs before approval.
    run_git(&wt_a, &home_a, &["push", "-q", "origin", "HEAD"]);
    run_git(&repo_b, &home_b, &["fetch", "-q", "origin"]);
    run_git(&hub.hub_repo, &seed_home, &["fetch", "-q", "origin"]);

    let ok_approve = run_anvil(
        &home_b,
        &[
            "--cwd",
            repo_b.to_str().unwrap(),
            "--actor",
            "human:reviewer",
            "apply",
            "pushgate:T001",
            "--decision",
            "approved",
            "--rationale",
            "commit verified on remote",
            "--json",
        ],
        &[],
    );
    assert!(
        ok_approve.status.success(),
        "approval after git push must succeed: {}",
        String::from_utf8_lossy(&ok_approve.stdout)
    );
    let ok_json = parse_stdout_json(&ok_approve);
    assert_eq!(ok_json["ok"], true);
    assert_eq!(ok_json["data"]["pushed_commit_verified"], true);

    hub.stop();
}

#[test]
fn multi_host_canonical_remote_identity_outage_fail_closed_and_timeline_mode_guards() {
    // 1. Canonical remote URL normalization: SSH on host-a and HTTPS on host-b map to ONE project_key!
    let norm_ssh =
        normalize_git_remote_url("git@github.com:ExampleOrg/SharedFleetApp.git").unwrap();
    let norm_https =
        normalize_git_remote_url("https://github.com/exampleorg/sharedfleetapp.git").unwrap();
    assert_eq!(norm_ssh, norm_https);
    let canonical_key = derive_hub_project_key(&norm_ssh).unwrap();

    let hub = MultiHostHubServer::start(canonical_key.as_str(), false, None);
    let sat_tmp = tempfile::tempdir().expect("satellites tempdir");
    let home_a = sat_tmp.path().join("home-a");
    let home_b = sat_tmp.path().join("home-b");
    fs::create_dir_all(&home_a).unwrap();
    fs::create_dir_all(&home_b).unwrap();
    configure_satellite_home(&home_a, &hub.origin, "host-a");
    configure_satellite_home(&home_b, &hub.origin, "host-b");

    // Two checkouts at unrelated paths with different remote URL styles and NO `hub_project` override.
    let repo_a = init_satellite_clone(
        sat_tmp.path(),
        "linux-checkout",
        &home_a,
        "git@github.com:ExampleOrg/SharedFleetApp.git",
        None,
    );
    let repo_b = init_satellite_clone(
        sat_tmp.path(),
        "macos-checkout",
        &home_b,
        "https://github.com/exampleorg/sharedfleetapp.git",
        None,
    );

    let st_a = parse_stdout_json(&run_anvil(
        &home_a,
        &["--cwd", repo_a.to_str().unwrap(), "status", "--json"],
        &[],
    ));
    let st_b = parse_stdout_json(&run_anvil(
        &home_b,
        &["--cwd", repo_b.to_str().unwrap(), "status", "--json"],
        &[],
    ));
    assert_eq!(st_a["ok"], true);
    assert_eq!(st_b["ok"], true);
    assert_eq!(st_a["data"]["project_key"], canonical_key.as_str());
    assert_eq!(st_b["data"]["project_key"], canonical_key.as_str());

    // 2. Timeline selection guard in Hub mode: `show --timeline` and `stats --timeline` fail closed
    //    cleanly instead of reading local disk.
    let tl_show = run_anvil(
        &home_a,
        &[
            "--cwd",
            repo_a.to_str().unwrap(),
            "show",
            "T001",
            "--timeline",
            "--json",
        ],
        &[],
    );
    assert!(!tl_show.status.success());
    let tl_show_json = parse_stdout_json(&tl_show);
    assert_eq!(tl_show_json["ok"], false);

    let tl_stats = run_anvil(
        &home_a,
        &[
            "--cwd",
            repo_a.to_str().unwrap(),
            "stats",
            "--timeline",
            "T001",
            "--json",
        ],
        &[],
    );
    assert!(!tl_stats.status.success());
    let tl_stats_json = parse_stdout_json(&tl_stats);
    assert_eq!(tl_stats_json["ok"], false);

    // 3. Hub outage: stop the Central Hub server; both satellites fail closed with `hub_unreachable`
    //    and ZERO local `.anvil-rs` state creation!
    hub.stop();

    for (home, repo) in [(&home_a, &repo_a), (&home_b, &repo_b)] {
        for subcmd in [vec!["status", "--json"], vec!["next", "--json"]] {
            let mut args = vec!["--cwd", repo.to_str().unwrap()];
            args.extend(subcmd);
            let out = run_anvil(home, &args, &[]);
            assert!(!out.status.success(), "outage must fail closed");
            let env = parse_stdout_json(&out);
            assert_eq!(env["ok"], false);
            assert_eq!(env["error"]["code"], "hub_unreachable");
            let msg = env["error"]["message"].as_str().unwrap_or_default();
            assert!(!msg.contains(HUB_API_KEY), "error must never leak API key");
        }
        assert!(!repo.join(".anvil-rs").exists());
        assert!(!home.join(".anvil-rs/workspaces").exists());
    }
}

#[test]
fn multi_host_hub_docs_enforce_public_hygiene_and_interface_parity() {
    let root = repo_root();
    let hub_doc_path = root.join("docs/hub-mode.md");
    let readme_path = root.join("README.md");
    let cli_ref_path = root.join("docs/reference/cli.md");
    let cfg_ref_path = root.join("docs/reference/configuration.md");
    let mcp_ref_path = root.join("docs/reference/mcp.md");

    let hub_doc = fs::read_to_string(&hub_doc_path).expect("docs/hub-mode.md must exist");
    let readme = fs::read_to_string(&readme_path).expect("README.md must exist");
    let cli_ref = fs::read_to_string(&cli_ref_path).expect("docs/reference/cli.md must exist");
    let cfg_ref =
        fs::read_to_string(&cfg_ref_path).expect("docs/reference/configuration.md must exist");
    let mcp_ref = fs::read_to_string(&mcp_ref_path).expect("docs/reference/mcp.md must exist");

    // 1. Strict public-safe hygiene across all Hub docs and refreshed reference pages.
    let forbidden_tokens = [
        "/home/",
        "/Users/",
        "100.64.",
        ".ts.net",
        "localhost",
        "Koli-0",
        "anvil-rs import",
        "anvil import",
    ];
    for (label, text) in [
        ("docs/hub-mode.md", &hub_doc),
        ("README.md", &readme),
        ("docs/reference/cli.md", &cli_ref),
        ("docs/reference/configuration.md", &cfg_ref),
        ("docs/reference/mcp.md", &mcp_ref),
    ] {
        for forbidden in forbidden_tokens {
            assert!(
                !text.contains(forbidden),
                "{label} must not contain forbidden private/obsolete token {forbidden:?}"
            );
        }
    }

    // 2. `docs/hub-mode.md` must not escape `docs/` with `../` links.
    assert!(
        !hub_doc.contains("](../"),
        "docs/hub-mode.md must not contain relative links escaping docs/"
    );

    // 3. `README.md` links `docs/hub-mode.md`.
    assert!(
        readme.contains("docs/hub-mode.md"),
        "README.md must link docs/hub-mode.md"
    );

    // 4. `docs/hub-mode.md` documents synthetic hosts, operator config, policy, MCP, and error codes.
    for required in [
        "https://hub.example.test",
        "127.0.0.1",
        "~/.anvil-rs/config.yaml",
        "ANVIL_RS_SERVER",
        "ANVIL_RS_API_KEY_FILE",
        "ANVIL_RS_HOST_ID",
        "--server",
        "--api-key-file",
        "--host-id",
        "require_pushed_commit",
        "hub_project",
        "hub_unreachable",
        "hub_auth_failed",
        "lease_expired",
        "host_custody_mismatch",
        "commit_not_pushed",
        "anvil-rs mcp",
    ] {
        assert!(
            hub_doc.contains(required),
            "docs/hub-mode.md missing required documented item {required:?}"
        );
    }

    // 5. Reference docs reflect shipped Hub flags, operator keys, and MCP forwarding.
    for flag in ["--server", "--api-key-file", "--host-id"] {
        assert!(
            cli_ref.contains(flag),
            "docs/reference/cli.md missing Hub global flag {flag}"
        );
    }
    for key in [
        "`server`",
        "`api_key_file`",
        "`api_key_env`",
        "`hub_project`",
        "`host_id`",
        "`require_pushed_commit`",
        "`ANVIL_RS_SERVER`",
        "`ANVIL_RS_API_KEY`",
        "`ANVIL_RS_API_KEY_FILE`",
        "`ANVIL_RS_HOST_ID`",
    ] {
        assert!(
            cfg_ref.contains(key),
            "docs/reference/configuration.md missing Hub setting {key}"
        );
    }
    for mcp_item in ["ANVIL_RS_SERVER", "hub_unreachable", "hub-mode.md"] {
        assert!(
            mcp_ref.contains(mcp_item),
            "docs/reference/mcp.md missing Hub forwarding detail {mcp_item}"
        );
    }
}
