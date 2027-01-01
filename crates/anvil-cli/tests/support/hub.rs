use std::fs;
use std::net::SocketAddr;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc;
use std::thread;

use anvil_core::{ActorId, EvidenceGatePolicy, ProjectId, Timestamp};
use anvil_server::{AnvilServer, ApiKeySecret, EnrolledRepository, ServerConfig, WebAuthMode};
use anvil_store::Store;
use tempfile::TempDir;

pub const HUB_API_KEY: &str = "anvil_multi_host_hub_key_0123456789abcdef012345";

fn isolated_command(program: &str, home_dir: &Path) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear()
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("HOME", home_dir)
        .env("USERPROFILE", home_dir)
        .env("GIT_AUTHOR_NAME", "Anvil Hub Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.test")
        .env("GIT_COMMITTER_NAME", "Anvil Hub Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.test");
    for key in ["PATH", "SYSTEMROOT", "TMPDIR", "TMP", "TEMP"] {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    cmd
}

#[track_caller]
pub fn run_git(cwd: &Path, home_dir: &Path, args: &[&str]) -> String {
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

pub fn satellite(home: &Path, repo: &Path) -> Command {
    let mut cmd = isolated_command(env!("CARGO_BIN_EXE_anvil-rs"), home);
    cmd.arg("--cwd").arg(repo);
    cmd
}

pub fn write_restricted_file(path: &Path, secret: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create restricted file parent");
    }
    fs::write(path, format!("{secret}\n")).expect("write restricted file");
    #[cfg(unix)]
    {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    }
}

pub fn configure_satellite_home(home: &Path, origin: &str, host_id: &str, project: Option<&str>) {
    let config_dir = home.join(".anvil-rs");
    let key_path = config_dir.join("hub.key");
    write_restricted_file(&key_path, HUB_API_KEY);
    let key = key_path.to_string_lossy().replace('\\', "/");
    let mut config =
        format!("server: \"{origin}\"\napi_key_file: \"{key}\"\nhost_id: \"{host_id}\"");
    if let Some(project) = project {
        config.push_str(&format!("\nhub_project: \"{project}\""));
    }
    write_restricted_file(&config_dir.join("config.yaml"), &config);
}

#[derive(Debug)]
pub enum HubRepo<'a> {
    Empty,
    Git,
    RequirePushedCommit(&'a Path),
}

#[derive(Debug)]
pub struct LiveHub {
    _tmp: TempDir,
    pub hub_repo: PathBuf,
    pub origin: String,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    server_thread: Option<thread::JoinHandle<()>>,
}

impl LiveHub {
    pub fn start(hub_project_key: &str, repo: HubRepo<'_>) -> Self {
        Self::start_with_auth(hub_project_key, repo, WebAuthMode::ApiKey, true)
    }

    pub fn start_with_auth(
        hub_project_key: &str,
        repo: HubRepo<'_>,
        auth: WebAuthMode,
        allow_writes: bool,
    ) -> Self {
        let tmp = tempfile::tempdir().expect("create hub tempdir");
        let hub_repo = tmp.path().join("hub-repo");
        let hub_state = tmp.path().join("hub-state");
        let hub_home = tmp.path().join("hub-home");
        fs::create_dir_all(&hub_repo).expect("create hub repo");
        fs::create_dir_all(&hub_state).expect("create hub state");
        fs::create_dir_all(&hub_home).expect("create hub home");

        match repo {
            HubRepo::Empty => {}
            HubRepo::Git => {
                run_git(&hub_repo, &hub_home, &["init", "-q", "-b", "main"]);
                fs::write(hub_repo.join("README.md"), "# Hub Repo\n").expect("write README.md");
                run_git(&hub_repo, &hub_home, &["add", "README.md"]);
                run_git(&hub_repo, &hub_home, &["commit", "-q", "-m", "init"]);
            }
            HubRepo::RequirePushedCommit(remote) => {
                run_git(
                    &hub_repo,
                    &hub_home,
                    &["clone", "-q", remote.to_str().unwrap(), "."],
                );
            }
        }

        let store = Store::init(
            &hub_state,
            ProjectId::new("hub-demo").unwrap(),
            "Hub Demo Project".to_owned(),
            ActorId::new("hub-init").unwrap(),
            Timestamp::now(),
            EvidenceGatePolicy::default(),
        )
        .expect("init hub store");
        drop(store);

        let mut cfg_yaml = format!("hub_project: {hub_project_key}\n");
        if matches!(repo, HubRepo::RequirePushedCommit(_)) {
            cfg_yaml.push_str("require_pushed_commit: true\n");
        }
        fs::write(hub_state.join("config.yaml"), cfg_yaml).expect("write hub state config.yaml");

        let enrolled =
            EnrolledRepository::new("Hub Demo Project", hub_repo.clone(), hub_state, "hub-demo");
        let settings_path = tmp.path().join("hub-global-settings.yaml");
        let mut cfg = ServerConfig::loopback(settings_path);
        cfg.auth_mode = auth;
        if auth == WebAuthMode::ApiKey {
            cfg.api_key = Some(ApiKeySecret::new(HUB_API_KEY).expect("valid api key"));
        }
        cfg.allow_writes = allow_writes;
        cfg.actor = allow_writes.then(|| ActorId::new("hub-operator").unwrap());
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
                    .serve_with_graceful_shutdown(async move { shutdown_rx.await.unwrap_or(()) })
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
}

impl Drop for LiveHub {
    fn drop(&mut self) {
        // Wait for the listener to close so outage checks cannot race shutdown.
        drop(self.shutdown_tx.take());
        if let Some(handle) = self.server_thread.take()
            && let Err(failure) = handle.join()
            && !thread::panicking()
        {
            std::panic::resume_unwind(failure);
        }
    }
}
