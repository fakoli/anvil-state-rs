#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! End-to-end TDD suite for `anvil-rs serve` / `anvil-rs web` single-binary loopback
//! HTTP API v2 server, SSE `/api/v2/events`, embedded Web UI, repository catalog
//! (`enroll`/`list`/`unenroll`), strict `127.0.0.1` enforcement, graceful `SIGINT`/`SIGTERM`
//! shutdown, and 1,000-task snapshot performance (`v0.2-parity-hardening:T008`, `R002`).

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use anvil_core::{
    ActorId, EvidenceGatePolicy, PrdId, ProjectId, TaskId, Timestamp, VerificationContract,
};
use anvil_store::{CreateTaskInput, Store};
use serde_json::Value;

const HARNESS_ENV_KEYS: &[&str] = &[
    "ANVIL_ROOT",
    "ANVIL_HOME",
    "ANVIL_RS_HOME",
    "ANVIL_RS_STATE_DIR",
    "ANVIL_RS_MOUNTINFO_PATH",
    "ANVIL_STATE_LAYOUT",
    "ANVIL_PRD",
    "ANVIL_ACTOR",
    "ANVIL_GATE_ACTOR",
    "ANVIL_HARNESS",
    "ANVIL_SESSION_ID",
    "ANVIL_SESSION_TAG",
    "ANVIL_WEB_AUTO_ENROLL",
    "ANVIL_WEB_ALLOW_NON_LOOPBACK",
    "ANVIL_WEB_PUBLIC_PORT",
    "ANVIL_WEB_BROWSE_ROOT",
    "ANVIL_WEB_AUTH_MODE",
    "ANVIL_WEB_API_KEY",
    "ANVIL_WEB_API_KEY_FILE",
    "ANVIL_WEB_API_KEY_ENV",
    "ANVIL_WEB_TAILSCALE_ALLOWED_USERS",
    "ANVIL_WEB_TRUSTED_PROXY_IPS",
    "ANVIL_WEB_PORT",
    "TMPDIR",
    "TEMP",
    "TMP",
];

fn anvil_bin() -> &'static str {
    env!("CARGO_BIN_EXE_anvil-rs")
}

fn run_cli(
    cwd: &Path,
    home: &Path,
    extra_env: &[(&str, &str)],
    args: &[&str],
) -> (bool, Value, String, String) {
    let mut cmd = Command::new(anvil_bin());
    cmd.current_dir(cwd);
    for key in HARNESS_ENV_KEYS {
        cmd.env_remove(key);
    }
    cmd.env("HOME", home);
    cmd.env("USERPROFILE", home);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.args(args);
    let out = cmd.output().expect("spawn anvil-rs");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let parsed = serde_json::from_str::<Value>(stdout.trim()).unwrap_or(Value::Null);
    (out.status.success(), parsed, stdout, stderr)
}

struct ServerGuard {
    child: Child,
}

impl ServerGuard {
    fn spawn(
        cwd: &Path,
        home: &Path,
        args: &[&str],
    ) -> (Self, Value, BufReader<std::process::ChildStdout>) {
        Self::spawn_with_env(cwd, home, &[], args)
    }

    fn spawn_with_env(
        cwd: &Path,
        home: &Path,
        extra_env: &[(&str, &str)],
        args: &[&str],
    ) -> (Self, Value, BufReader<std::process::ChildStdout>) {
        let mut cmd = Command::new(anvil_bin());
        cmd.current_dir(cwd);
        for key in HARNESS_ENV_KEYS {
            cmd.env_remove(key);
        }
        cmd.env("HOME", home);
        cmd.env("USERPROFILE", home);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.args(args);
        cmd.stdin(Stdio::null());
        cmd.stdout(Stdio::piped());
        cmd.stderr(Stdio::piped());

        let mut child = cmd.spawn().expect("spawn anvil-rs serve");
        let stdout = child.stdout.take().expect("piped stdout");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .expect("read startup readiness line");
        assert!(
            n > 0,
            "server exited before printing readiness JSON (status={:?})",
            child.try_wait()
        );
        let ready: Value = serde_json::from_str(line.trim())
            .unwrap_or_else(|e| panic!("invalid readiness JSON {line:?}: {e}"));
        (Self { child }, ready, reader)
    }

    #[cfg(unix)]
    fn terminate_gracefully(mut self) -> std::process::ExitStatus {
        let pid = self.child.id();
        let status = Command::new("kill")
            .args(["-TERM", &pid.to_string()])
            .status()
            .expect("send SIGTERM");
        assert!(status.success(), "kill -TERM failed");
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(exit) = self.child.try_wait().expect("try_wait") {
                return exit;
            }
            if Instant::now() >= deadline {
                #[allow(
                    clippy::let_underscore_must_use,
                    reason = "best-effort kill before panicking on shutdown timeout"
                )]
                let _ = self.child.kill();
                #[allow(
                    clippy::let_underscore_must_use,
                    reason = "best-effort reap before panicking on shutdown timeout"
                )]
                let _ = self.child.wait();
                panic!("anvil-rs serve did not exit cleanly within 5s after SIGTERM");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[cfg(not(unix))]
    fn terminate_gracefully(mut self) -> std::process::ExitStatus {
        #[allow(
            clippy::let_underscore_must_use,
            reason = "best-effort kill on non-Unix before waiting on child"
        )]
        let _ = self.child.kill();
        self.child.wait().expect("wait child")
    }
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            #[allow(
                clippy::let_underscore_must_use,
                reason = "Drop cannot propagate kill errors during test server cleanup"
            )]
            let _ = self.child.kill();
            #[allow(
                clippy::let_underscore_must_use,
                reason = "Drop cannot propagate wait errors during test server cleanup"
            )]
            let _ = self.child.wait();
        }
    }
}

struct HttpResp {
    status: u16,
    headers: String,
    body: Vec<u8>,
}

fn http_get(port: u16, path: &str) -> HttpResp {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect 127.0.0.1");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header separator");
    let header_text = String::from_utf8_lossy(&raw[..sep]).into_owned();
    let status = header_text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .expect("HTTP status code");
    let body = decode_http_body(&header_text, &raw[sep + 4..]);
    HttpResp {
        status,
        headers: header_text,
        body,
    }
}

fn decode_http_body(headers: &str, raw_body: &[u8]) -> Vec<u8> {
    let is_chunked = headers.lines().any(|l| {
        l.to_ascii_lowercase().starts_with("transfer-encoding:")
            && l.to_ascii_lowercase().contains("chunked")
    });
    if !is_chunked {
        return raw_body.to_vec();
    }
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw_body.len() {
        let Some(rel) = raw_body[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = String::from_utf8_lossy(&raw_body[pos..pos + rel]);
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let Ok(len) = usize::from_str_radix(hex_part, 16) else {
            break;
        };
        pos += rel + 2;
        if len == 0 {
            break;
        }
        let end = (pos + len).min(raw_body.len());
        out.extend_from_slice(&raw_body[pos..end]);
        pos = (end + 2).min(raw_body.len());
    }
    out
}

fn read_sse_event(reader: &mut BufReader<TcpStream>) -> (String, String) {
    let mut event_name = String::new();
    let mut data_lines = Vec::new();
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).expect("read SSE line");
        assert!(n > 0, "SSE stream closed before complete event");
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            if !event_name.is_empty() || !data_lines.is_empty() {
                return (event_name, data_lines.join("\n"));
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("event:") {
            event_name = rest.trim().to_owned();
        } else if let Some(rest) = trimmed.strip_prefix("data:") {
            data_lines.push(rest.trim().to_owned());
        }
    }
}

fn bootstrap_demo_repo(repo: &Path, home: &Path) {
    fs::create_dir_all(repo).unwrap();
    let (ok, init_j, _, err) =
        run_cli(repo, home, &[], &["--json", "init", "--name", "Serve Demo"]);
    assert!(ok, "init failed: {init_j} / {err}");
    let prd_path = init_j["data"]["prd_path"].as_str().expect("prd_path");
    fs::write(
        prd_path,
        "# PRD: Serve Demo\n\n## Summary\nServe demo project.\n\n## Goals\n- Serve API v2.\n\n## Requirements\n- R001: Loopback HTTP/SSE server.\n\n## Features\n\n### F001: Web\n\nServe requests.\n\n**Requirements:** R001\n\n## Tasks\n\n### T001: Initial Server Task\n\n**Feature:** F001\n\nImplement the server.\n\n**Acceptance criteria:**\n\n- Serves snapshot\n\n**Verification:**\n\n- `cargo test`\n",
    )
    .unwrap();
    for args in [
        &["--json", "prd", "parse"][..],
        &["--json", "prd", "approve"][..],
        &["--json", "plan"][..],
    ] {
        let (ok, j, _, err) = run_cli(repo, home, &[], args);
        assert!(ok, "bootstrap {:?} failed: {j} / {err}", args);
    }
}

#[test]
fn serve_cli_tdd_loopback_server_catalog_snapshot_embedded_ui_sse_and_graceful_sigterm() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("demo-repo");
    fs::create_dir_all(&home).unwrap();
    bootstrap_demo_repo(&repo, &home);

    let (server, ready, mut stdout_reader) = ServerGuard::spawn(
        &repo,
        &home,
        &[
            "--json",
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--frontier-rescan-ms",
            "100",
        ],
    );

    assert_eq!(ready["ok"], true);
    assert_eq!(ready["command"], "serve");
    assert_eq!(ready["event"], "ready");
    assert_eq!(ready["data"]["host"], "127.0.0.1");
    assert_eq!(ready["data"]["allow_writes"], false);
    let port = u16::try_from(ready["data"]["port"].as_u64().expect("port")).unwrap();
    assert!(port > 0, "ephemeral port must be non-zero");
    assert_eq!(
        ready["data"]["url"].as_str(),
        Some(format!("http://127.0.0.1:{port}/").as_str())
    );

    // 1. GET /api/v2/catalog lists the auto-discovered current workspace repository.
    let cat = http_get(port, "/api/v2/catalog");
    assert_eq!(cat.status, 200, "catalog status: {}", cat.headers);
    let cat_json: Value = serde_json::from_slice(&cat.body).unwrap();
    let repos = cat_json["repositories"].as_array().expect("repositories");
    assert_eq!(
        repos.len(),
        1,
        "expected 1 repository in catalog: {cat_json}"
    );
    let repo_id = repos[0]["id"].as_str().expect("repo id").to_owned();
    assert_eq!(repo_id.len(), 24);

    // 2. GET /api/v2/repositories/{id}/snapshot returns HTTP 200 with T001.
    let snap = http_get(port, &format!("/api/v2/repositories/{repo_id}/snapshot"));
    assert_eq!(snap.status, 200, "snapshot failed: {}", snap.headers);
    let snap_json: Value = serde_json::from_slice(&snap.body).unwrap();
    let tasks = snap_json["snapshot"]["payload"]["tasks"]
        .as_array()
        .expect("snapshot payload tasks");
    assert_eq!(tasks.len(), 1);
    assert_eq!(tasks[0]["id"], "T001");

    // 3. GET / serves embedded Web UI HTML with strict defensive CSP headers.
    let ui = http_get(port, "/");
    assert_eq!(ui.status, 200, "root UI failed: {}", ui.headers);
    assert!(
        ui.headers.to_ascii_lowercase().contains("text/html"),
        "expected text/html content-type: {}",
        ui.headers
    );
    assert!(
        ui.headers.contains("frame-ancestors 'none'"),
        "expected strict CSP header: {}",
        ui.headers
    );
    assert!(!ui.body.is_empty(), "embedded index.html must not be empty");

    // 4. Live SSE GET /api/v2/events receives initial `hello` and pushes `frontier` after CLI mutation!
    let mut sse_stream = TcpStream::connect(("127.0.0.1", port)).expect("connect SSE");
    sse_stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let sse_req = format!(
        "GET /api/v2/events?repository_id={repo_id} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAccept: text/event-stream\r\n\r\n"
    );
    sse_stream.write_all(sse_req.as_bytes()).unwrap();
    let mut sse_reader = BufReader::new(sse_stream);
    let mut status_line = String::new();
    sse_reader.read_line(&mut status_line).unwrap();
    assert!(
        status_line.contains("200"),
        "SSE endpoint must return 200, got: {status_line}"
    );
    // Drain HTTP response headers up to blank line
    let mut hdr = String::new();
    loop {
        hdr.clear();
        sse_reader.read_line(&mut hdr).unwrap();
        if hdr == "\r\n" || hdr == "\n" || hdr.is_empty() {
            break;
        }
    }
    let (hello_ev, _hello_data) = read_sse_event(&mut sse_reader);
    assert_eq!(hello_ev, "hello", "first SSE event must be hello");

    // Perform an out-of-process CLI mutation on the repository!
    let (ok_mut, mut_j, _, err_mut) = run_cli(
        &repo,
        &home,
        &[],
        &[
            "--json",
            "--actor",
            "sse-tester",
            "add",
            "Trigger live SSE",
            "--check",
            "cargo test",
        ],
    );
    assert!(ok_mut, "CLI mutation failed: {mut_j} / {err_mut}");

    let (frontier_ev, frontier_data) = read_sse_event(&mut sse_reader);
    assert_eq!(
        frontier_ev, "frontier",
        "SSE stream must push live frontier event after CLI mutation"
    );
    assert!(
        frontier_data.contains(&repo_id),
        "frontier event should reference {repo_id}: {frontier_data}"
    );

    // 5. Graceful shutdown on SIGTERM even while SSE connection is still open!
    let exit = server.terminate_gracefully();
    #[cfg(unix)]
    assert!(
        exit.success(),
        "anvil-rs serve must exit 0 cleanly on SIGTERM, got: {exit:?}"
    );
    #[cfg(not(unix))]
    let _ = exit;
    // Confirm stdout emitted no stray duplicate JSON lines on shutdown.
    let mut trailing = String::new();
    let trailing_bytes = stdout_reader.read_to_string(&mut trailing).unwrap();
    assert_eq!(
        trailing_bytes, 0,
        "serve --json must not emit duplicate trailing output on shutdown: {trailing:?}"
    );
}

#[test]
fn serve_cli_tdd_web_alias_and_catalog_enroll_list_unenroll_lifecycle() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("catalog-repo");
    let neutral_cwd = tmp.path().join("neutral-dir");
    let uninit_dir = tmp.path().join("uninit-dir");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(neutral_cwd.join(".git")).unwrap();
    fs::create_dir_all(&uninit_dir).unwrap();
    bootstrap_demo_repo(&repo, &home);

    let catalog_path = tmp.path().join("custom-catalog.json");
    let cfg_s = catalog_path.to_str().unwrap();
    let repo_s = repo.to_str().unwrap();

    // The alias and canonical command expose the same catalog operations.
    let (ok_s, _, serve_help, err_s) = run_cli(&neutral_cwd, &home, &[], &["serve", "--help"]);
    assert!(ok_s, "serve --help failed: {err_s}");
    let (ok_w, _, web_help, err_w) = run_cli(&neutral_cwd, &home, &[], &["web", "--help"]);
    assert!(ok_w, "web --help failed: {err_w}");

    for help in [serve_help, web_help] {
        for sub in ["enroll", "list", "unenroll"] {
            assert!(
                help.lines()
                    .any(|line| line.split_whitespace().next() == Some(sub)),
                "{help}"
            );
        }
    }

    // 2. Enrolling an uninitialized directory or secret-bearing label fails closed!
    let (ok_uninit, uninit_j, _, _) = run_cli(
        &neutral_cwd,
        &home,
        &[],
        &[
            "--json",
            "web",
            "--config",
            cfg_s,
            "enroll",
            uninit_dir.to_str().unwrap(),
        ],
    );
    assert!(
        !ok_uninit,
        "enrolling uninitialized dir must fail: {uninit_j}"
    );

    let (ok_sec, sec_j, _, _) = run_cli(
        &neutral_cwd,
        &home,
        &[],
        &[
            "--json",
            "web",
            "--config",
            cfg_s,
            "enroll",
            repo_s,
            "--label",
            "ghp_0123456789abcdefghijklmnopqrstuvwxyz",
        ],
    );
    assert!(!ok_sec, "enrolling secret-bearing label must fail: {sec_j}");

    // 3. Enroll initialized repository cleanly via `anvil-rs web --config <cfg> enroll`.
    let (ok_enr, enr_j, _, err_enr) = run_cli(
        &neutral_cwd,
        &home,
        &[],
        &[
            "--json",
            "web",
            "--config",
            cfg_s,
            "enroll",
            repo_s,
            "--label",
            "Enrolled Workbench",
        ],
    );
    assert!(ok_enr, "enroll failed: {enr_j} / {err_enr}");
    let repo_id = enr_j["data"]["repository"]["id"]
        .as_str()
        .expect("repo id")
        .to_owned();
    assert_eq!(enr_j["data"]["repository"]["label"], "Enrolled Workbench");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&catalog_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "catalog file must be owner-private 0600");
    }

    // 4. `list` reports the enrolled repository.
    let (ok_list, list_j, _, err_list) = run_cli(
        &neutral_cwd,
        &home,
        &[],
        &["--json", "web", "--config", cfg_s, "list"],
    );
    assert!(ok_list, "list failed: {list_j} / {err_list}");
    assert_eq!(list_j["data"]["count"], 1);
    assert_eq!(list_j["data"]["repositories"][0]["id"], repo_id);

    // 5. Launch `anvil-rs web` from neutral uninitialized dir -> serves enrolled repo!
    let (server, ready, _) = ServerGuard::spawn(
        &neutral_cwd,
        &home,
        &[
            "--json",
            "web",
            "--config",
            cfg_s,
            "--host",
            "127.0.0.1",
            "--port",
            "0",
        ],
    );
    let port = u16::try_from(ready["data"]["port"].as_u64().unwrap()).unwrap();
    let cat = http_get(port, "/api/v2/catalog");
    assert_eq!(cat.status, 200);
    let cat_j: Value = serde_json::from_slice(&cat.body).unwrap();
    assert_eq!(cat_j["repositories"][0]["id"], repo_id);
    assert_eq!(cat_j["repositories"][0]["label"], "Enrolled Workbench");
    let _ = server.terminate_gracefully();

    // 6. `unenroll` removes catalog entry while leaving canonical task state untouched!
    let (ok_un, un_j, _, err_un) = run_cli(
        &neutral_cwd,
        &home,
        &[],
        &["--json", "serve", "--config", cfg_s, "unenroll", &repo_id],
    );
    assert!(ok_un, "unenroll failed: {un_j} / {err_un}");
    assert_eq!(un_j["data"]["removed"], true);
    assert_eq!(un_j["data"]["remaining_count"], 0);

    let (ok_status, st_j, _, _) = run_cli(&repo, &home, &[], &["--json", "status"]);
    assert!(ok_status, "canonical task state must remain intact: {st_j}");
    assert_eq!(st_j["data"]["task_count"], 1);
}

#[test]
fn serve_cli_tdd_refuses_non_loopback_hosts_and_missing_actor_with_allow_writes() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("host-check-repo");
    fs::create_dir_all(&home).unwrap();
    bootstrap_demo_repo(&repo, &home);

    for bad_host in [
        "0.0.0.0",
        "localhost",
        "::1",
        "::",
        "192.168.1.10",
        "127.0.0.2",
        "example.test",
    ] {
        let (ok, resp, _, _) = run_cli(
            &repo,
            &home,
            &[],
            &["--json", "serve", "--host", bad_host, "--port", "0"],
        );
        assert!(
            !ok,
            "non-loopback host {bad_host:?} must be refused fail-closed: {resp}"
        );
        assert_eq!(resp["ok"], false);
        assert_eq!(
            resp["error"]["code"], "non_loopback_bind",
            "host {bad_host:?} returned wrong error code: {resp}"
        );
    }

    // `--allow-writes` without `--actor` / `$ANVIL_ACTOR` must fail closed.
    let (ok_aw, aw_j, _, _) = run_cli(
        &repo,
        &home,
        &[],
        &[
            "--json",
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--allow-writes",
        ],
    );
    assert!(
        !ok_aw,
        "--allow-writes without actor must fail closed: {aw_j}"
    );
    assert_eq!(aw_j["ok"], false);
}

#[test]
fn serve_cli_tdd_1000_task_snapshot_and_non_server_cli_hook_fast_path() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("scale-1000-repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();

    // Seed a 1,000-task local `.anvil-rs` workspace cleanly via `anvil_store::Store`.
    let state_dir = repo.join(".anvil-rs");
    let now = Timestamp::now();
    let actor = ActorId::new("scale-seed").unwrap();
    let store = Store::init(
        &state_dir,
        ProjectId::new("scale-1000").unwrap(),
        "Scale 1000 Project",
        actor.clone(),
        now,
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    let prd_id = PrdId::new("PRD-default").unwrap();
    store
        .create_prd(
            prd_id.clone(),
            "Scale 1000 PRD",
            "0000000000000000000000000000000000000000000000000000000000000001",
            actor.clone(),
            now,
        )
        .unwrap();
    for i in 1..=1_000usize {
        let tid = if i <= 999 {
            TaskId::new(format!("T{i:03}")).unwrap()
        } else {
            TaskId::new("T999.1").unwrap()
        };
        store
            .create_task(
                CreateTaskInput {
                    task_id: tid,
                    prd_id: prd_id.clone(),
                    title: format!("Scale task {i}"),
                    acceptance_criteria: vec![format!("Task {i} passes")],
                    verification_contract: VerificationContract::default(),
                    conflict_files: vec![format!("src/t{i}.rs")],
                    conflict_groups: Vec::new(),
                    depends_on: Vec::new(),
                },
                actor.clone(),
                now,
            )
            .unwrap();
    }

    let (server, ready, _) = ServerGuard::spawn(
        &repo,
        &home,
        &["--json", "serve", "--host", "127.0.0.1", "--port", "0"],
    );
    let port = u16::try_from(ready["data"]["port"].as_u64().unwrap()).unwrap();
    let repo_id = ready["data"]["repositories"][0]["id"]
        .as_str()
        .expect("repo id")
        .to_owned();

    // Warm snapshot probe across 1,000 tasks
    let snap_path = format!("/api/v2/repositories/{repo_id}/snapshot");
    let first = http_get(port, &snap_path);
    assert_eq!(first.status, 200);
    let snap_json: Value = serde_json::from_slice(&first.body).unwrap();
    assert_eq!(
        snap_json["snapshot"]["payload"]["tasks"]
            .as_array()
            .unwrap()
            .len(),
        1_000
    );

    // Judge the median of five reads so one stall on a shared runner cannot fail the budget.
    let mut samples = Vec::with_capacity(5);
    for _ in 0..5 {
        let t0 = Instant::now();
        let warm = http_get(port, &snap_path);
        samples.push(t0.elapsed());
        assert_eq!(warm.status, 200);
    }
    samples.sort();
    let median = samples[samples.len() / 2];
    eprintln!("1,000-task served snapshot latency: median {median:?} of {samples:?}");
    let snapshot_budget = if cfg!(debug_assertions) {
        Duration::from_millis(500)
    } else {
        Duration::from_millis(50)
    };
    assert!(
        median < snapshot_budget,
        "1,000-task snapshot median {median:?} (budget: <{snapshot_budget:?}), all reads: {samples:?}"
    );
    let _ = server.terminate_gracefully();

    // Verify non-server CLI (`--version`) and silent hook (`hook post-edit` in uninit dir)
    // remain fast and zero-async-runtime!
    let uninit = tmp.path().join("uninit-fast");
    fs::create_dir_all(&uninit).unwrap();
    let (ok_ver, _, out_ver, _) = run_cli(&uninit, &home, &[], &["--version"]);
    assert!(ok_ver && out_ver.contains("anvil-rs"));

    let (ok_hook, _, out_hook, err_hook) = run_cli(&uninit, &home, &[], &["hook", "post-edit"]);
    assert!(ok_hook, "hook post-edit failed: {err_hook}");
    assert!(out_hook.is_empty() && err_hook.is_empty());
}

#[test]
fn serve_cli_tdd_security_guards_symlink_rejection_origin_validation_and_write_readiness() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("sec-repo");
    fs::create_dir_all(&home).unwrap();
    bootstrap_demo_repo(&repo, &home);

    // 1. Invalid `--allowed-origin` (non-HTTPS) and out-of-range `--frontier-rescan-ms` fail closed.
    let (ok_orig, orig_j, _, _) = run_cli(
        &repo,
        &home,
        &[],
        &[
            "--json",
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--allowed-origin",
            "http://evil.example.test",
        ],
    );
    assert!(!ok_orig, "non-https origin must fail closed: {orig_j}");
    assert_eq!(orig_j["error"]["code"], "invalid_server_config");

    let (ok_ms, ms_j, _, _) = run_cli(
        &repo,
        &home,
        &[],
        &[
            "--json",
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--frontier-rescan-ms",
            "1",
        ],
    );
    assert!(
        !ok_ms,
        "too-small frontier-rescan-ms must fail closed: {ms_j}"
    );
    assert_eq!(ms_j["error"]["code"], "invalid_server_config");

    // 2. Unix symlink guards on `--config` target, `--config` ancestor dir, and `--settings-path`.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let decoy_file = tmp.path().join("decoy.json");
        fs::write(&decoy_file, "{}\n").unwrap();
        let sym_cfg = tmp.path().join("sym-catalog.json");
        symlink(&decoy_file, &sym_cfg).unwrap();

        let (ok_sym, sym_j, _, _) = run_cli(
            &repo,
            &home,
            &[],
            &[
                "--json",
                "serve",
                "--config",
                sym_cfg.to_str().unwrap(),
                "enroll",
                repo.to_str().unwrap(),
            ],
        );
        assert!(!ok_sym, "symlinked --config file must fail closed: {sym_j}");
        assert_eq!(sym_j["error"]["code"], "invalid_input");

        let real_dir = tmp.path().join("real-target-dir");
        fs::create_dir_all(&real_dir).unwrap();
        let sym_dir = tmp.path().join("sym-ancestor");
        symlink(&real_dir, &sym_dir).unwrap();
        let nested_under_sym = sym_dir.join("nested").join("catalog.json");
        let (ok_anc, anc_j, _, _) = run_cli(
            &repo,
            &home,
            &[],
            &[
                "--json",
                "serve",
                "--config",
                nested_under_sym.to_str().unwrap(),
                "enroll",
                repo.to_str().unwrap(),
            ],
        );
        assert!(
            !ok_anc,
            "symlinked --config ancestor directory must fail closed: {anc_j}"
        );
        assert_eq!(anc_j["error"]["code"], "invalid_input");
        assert!(
            !real_dir.join("nested").exists(),
            "must not create nested dirs through symlinked ancestor"
        );

        let sym_settings = tmp.path().join("sym-settings.yaml");
        symlink(&decoy_file, &sym_settings).unwrap();
        let (ok_set, set_j, _, _) = run_cli(
            &repo,
            &home,
            &[],
            &[
                "--json",
                "serve",
                "--host",
                "127.0.0.1",
                "--port",
                "0",
                "--settings-path",
                sym_settings.to_str().unwrap(),
            ],
        );
        assert!(
            !ok_set,
            "symlinked --settings-path must fail closed: {set_j}"
        );
        assert_eq!(set_j["error"]["code"], "invalid_input");
    }

    // 3. `--allow-writes --actor operator` starts cleanly and NEVER leaks CSRF token on stdout!
    let (server, ready, _) = ServerGuard::spawn(
        &repo,
        &home,
        &[
            "--json",
            "--actor",
            "operator",
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--allow-writes",
        ],
    );
    assert_eq!(ready["data"]["allow_writes"], true);
    let ready_str = serde_json::to_string(&ready).unwrap();
    assert!(
        !ready_str.to_ascii_lowercase().contains("csrf"),
        "readiness JSON must never leak CSRF token: {ready_str}"
    );
    let _ = server.terminate_gracefully();
}

fn non_temp_test_scratch() -> tempfile::TempDir {
    let base = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("target")
        .join("anvil-t004-2-cli-scratch");
    fs::create_dir_all(&base).unwrap();
    let canonical_base = anvil_core::canonicalize_local_path(&base).unwrap();
    tempfile::Builder::new()
        .prefix("t004-2-")
        .tempdir_in(&canonical_base)
        .unwrap()
}

fn http_post_json(port: u16, path: &str, csrf: &str, body: &str) -> HttpResp {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect 127.0.0.1");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nContent-Type: application/json\r\nX-Anvil-CSRF: {csrf}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header separator");
    let header_text = String::from_utf8_lossy(&raw[..sep]).into_owned();
    let status = header_text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .expect("HTTP status code");
    let decoded = decode_http_body(&header_text, &raw[sep + 4..]);
    HttpResp {
        status,
        headers: header_text,
        body: decoded,
    }
}

#[test]
fn serve_cli_tdd_v2_catalog_compat_preserves_additive_fields_and_live_workspace_sources() {
    let scratch = non_temp_test_scratch();
    let home = scratch.path().join("home");
    let neutral_cwd = scratch.path().join("neutral");
    let repo_cfg = scratch.path().join("repo-config");
    let repo_web = scratch.path().join("repo-web");
    let repo_auto = scratch.path().join("repo-auto");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(neutral_cwd.join(".git")).unwrap();
    // Create independent `.git` boundary directories so workspace discovery stays inside each fixture repo.
    fs::create_dir_all(repo_cfg.join(".git")).unwrap();
    fs::create_dir_all(repo_web.join(".git")).unwrap();
    fs::create_dir_all(repo_auto.join(".git")).unwrap();
    bootstrap_demo_repo(&repo_cfg, &home);
    bootstrap_demo_repo(&repo_web, &home);
    bootstrap_demo_repo(&repo_auto, &home);

    let cfg_path = scratch.path().join("custom-v2-catalog.json");
    let cfg_s = cfg_path.to_str().unwrap();

    // 1. Seed a schema v1 catalog (no `source` / `opened_at`) -> `serve list` reads it as `config`, `removable: false`.
    let canon_web = anvil_core::canonicalize_local_path(&repo_web).unwrap();
    let state_web = anvil_core::canonicalize_local_path(
        home.join(".anvil-rs")
            .join("workspaces")
            .join(anvil_store::workspace_key_for_root(&canon_web))
            .join(".anvil-rs"),
    )
    .unwrap();
    let web_id = anvil_server::EnrolledRepository::repository_id_for_root(&canon_web);

    let v1_json = serde_json::json!({
        "schema_version": 1,
        "repositories": [
            {
                "id": web_id,
                "label": "Legacy V1 Repo",
                "project_id": "serve-demo",
                "repo_root": canon_web,
                "state_dir": state_web,
                "native_writer": true
            }
        ]
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&v1_json).unwrap()).unwrap();

    let (ok_v1_list, v1_list, _, err_v1) = run_cli(
        &neutral_cwd,
        &home,
        &[],
        &["--json", "serve", "--config", cfg_s, "list"],
    );
    assert!(ok_v1_list, "v1 catalog list failed: {v1_list} / {err_v1}");
    assert_eq!(v1_list["data"]["schema_version"], 1);
    assert_eq!(v1_list["data"]["count"], 1);
    assert_eq!(v1_list["data"]["repositories"][0]["source"], "config");
    assert_eq!(v1_list["data"]["repositories"][0]["removable"], false);

    // 2. Write a v2 catalog with `web_ui`, `auto_prd`, and additive `port`/`allowed_https_origins`/`remote_hosts`.
    let canon_auto = anvil_core::canonicalize_local_path(&repo_auto).unwrap();
    let state_auto = anvil_core::canonicalize_local_path(
        home.join(".anvil-rs")
            .join("workspaces")
            .join(anvil_store::workspace_key_for_root(&canon_auto))
            .join(".anvil-rs"),
    )
    .unwrap();
    let auto_id = anvil_server::EnrolledRepository::repository_id_for_root(&canon_auto);

    let v2_seed = serde_json::json!({
        "schema_version": 2,
        "repositories": [
            {
                "id": web_id,
                "label": "Web Opened Repo",
                "project_id": "serve-demo",
                "repo_root": canon_web,
                "state_dir": state_web,
                "native_writer": true,
                "source": "web_ui",
                "opened_at": "2026-12-08T10:00:00Z"
            },
            {
                "id": auto_id,
                "label": "Auto PRD Repo",
                "project_id": "serve-demo",
                "repo_root": canon_auto,
                "state_dir": state_auto,
                "native_writer": true,
                "source": "auto_prd",
                "opened_at": "2026-12-08T10:05:00Z"
            }
        ],
        "port": 9442,
        "allowed_https_origins": ["https://anvil.example.test"],
        "remote_hosts": [
            {
                "id": "peer-node",
                "label": "Peer Node",
                "url": "https://peer.example.test"
            }
        ]
    });
    fs::write(&cfg_path, serde_json::to_string_pretty(&v2_seed).unwrap()).unwrap();

    // 3. `serve enroll` writes schema v2 `source: "config"` (`removable: false`) and preserves additive fields & dynamic entries!
    let (ok_enr, enr_j, _, err_enr) = run_cli(
        &neutral_cwd,
        &home,
        &[],
        &[
            "--json",
            "serve",
            "--config",
            cfg_s,
            "enroll",
            repo_cfg.to_str().unwrap(),
            "--label",
            "Config Enrolled Repo",
        ],
    );
    assert!(ok_enr, "v2 enroll failed: {enr_j} / {err_enr}");
    assert_eq!(enr_j["data"]["schema_version"], 2);
    assert_eq!(enr_j["data"]["enrolled_count"], 3);
    assert_eq!(enr_j["data"]["repository"]["source"], "config");
    assert_eq!(enr_j["data"]["repository"]["removable"], false);
    let cfg_id = enr_j["data"]["repository"]["id"]
        .as_str()
        .expect("cfg_id")
        .to_owned();

    // Verify exact wire-schema round-trip through `anvil_server::workspaces::load_serve_catalog`!
    let server_loaded = anvil_server::workspaces::load_serve_catalog(&cfg_path)
        .expect("anvil-server must parse CLI-written v2 serve-catalog.json cleanly");
    assert_eq!(server_loaded.schema_version, 2);
    assert_eq!(server_loaded.port, Some(9442));
    assert_eq!(
        server_loaded.allowed_https_origins,
        vec!["https://anvil.example.test"]
    );
    assert_eq!(server_loaded.remote_hosts.len(), 1);
    assert_eq!(server_loaded.remote_hosts[0].id, "peer-node");
    assert_eq!(server_loaded.repositories.len(), 3);

    // 4. `serve list` reports true `source` & `removable` for all three origins.
    let (ok_ls, ls_j, _, err_ls) = run_cli(
        &neutral_cwd,
        &home,
        &[],
        &["--json", "serve", "--config", cfg_s, "list"],
    );
    assert!(ok_ls, "v2 list failed: {ls_j} / {err_ls}");
    let listed = ls_j["data"]["repositories"].as_array().unwrap();
    assert_eq!(listed.len(), 3);
    let by_id = |target: &str| {
        listed
            .iter()
            .find(|r| r["id"].as_str() == Some(target))
            .unwrap_or_else(|| panic!("missing repo {target} in {ls_j}"))
    };
    assert_eq!(by_id(&cfg_id)["source"], "config");
    assert_eq!(by_id(&cfg_id)["removable"], false);
    assert_eq!(by_id(&web_id)["source"], "web_ui");
    assert_eq!(by_id(&web_id)["removable"], true);
    assert_eq!(by_id(&auto_id)["source"], "auto_prd");
    assert_eq!(by_id(&auto_id)["removable"], true);

    // 5. Launch live `anvil-rs serve --config <cfg> --allow-writes` -> WorkspaceRegistry preserves
    //    true persisted `source`/`removable`, allows closing `auto_prd`, and blocks closing `config` (409)!
    let (server, ready, _) = ServerGuard::spawn(
        &neutral_cwd,
        &home,
        &[
            "--json",
            "--actor",
            "operator",
            "serve",
            "--config",
            cfg_s,
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--allow-writes",
        ],
    );
    let port = u16::try_from(ready["data"]["port"].as_u64().unwrap()).unwrap();
    let cat = http_get(port, "/api/v2/catalog");
    assert_eq!(cat.status, 200);
    let cat_j: Value = serde_json::from_slice(&cat.body).unwrap();
    let live_repos = cat_j["repositories"].as_array().unwrap();
    assert_eq!(live_repos.len(), 3);
    let live_by_id = |target: &str| {
        live_repos
            .iter()
            .find(|r| r["id"].as_str() == Some(target))
            .unwrap()
    };
    assert_eq!(live_by_id(&cfg_id)["source"], "config");
    assert_eq!(live_by_id(&cfg_id)["removable"], false);
    assert_eq!(live_by_id(&web_id)["source"], "web_ui");
    assert_eq!(live_by_id(&web_id)["removable"], true);
    assert_eq!(live_by_id(&auto_id)["source"], "auto_prd");
    assert_eq!(live_by_id(&auto_id)["removable"], true);

    let csrf = cat_j["csrf_token"].as_str().expect("csrf token");

    let close_cfg = http_post_json(
        port,
        &format!("/api/v2/repositories/{cfg_id}/close"),
        csrf,
        "{}",
    );
    assert_eq!(
        close_cfg.status,
        409,
        "closing config-managed repo must return 409: {}",
        String::from_utf8_lossy(&close_cfg.body)
    );

    let close_auto = http_post_json(
        port,
        &format!("/api/v2/repositories/{auto_id}/close"),
        csrf,
        "{}",
    );
    assert_eq!(
        close_auto.status,
        200,
        "closing auto_prd repo must succeed: {}",
        String::from_utf8_lossy(&close_auto.body)
    );
    let _ = server.terminate_gracefully();

    // 6. `serve unenroll` removes `web_ui` while preserving additive v2 fields cleanly.
    let (ok_un, un_j, _, err_un) = run_cli(
        &neutral_cwd,
        &home,
        &[],
        &["--json", "serve", "--config", cfg_s, "unenroll", &web_id],
    );
    assert!(ok_un, "unenroll failed: {un_j} / {err_un}");
    assert_eq!(un_j["data"]["removed"], true);
    assert_eq!(un_j["data"]["source"], "web_ui");
    assert_eq!(un_j["data"]["remaining_count"], 1);

    let after_un = anvil_server::workspaces::load_serve_catalog(&cfg_path).unwrap();
    assert_eq!(after_un.schema_version, 2);
    assert_eq!(after_un.port, Some(9442));
    assert_eq!(
        after_un.allowed_https_origins,
        vec!["https://anvil.example.test"]
    );
    assert_eq!(after_un.remote_hosts.len(), 1);
    assert_eq!(after_un.repositories.len(), 1);
    assert_eq!(after_un.repositories[0].id, cfg_id);
    assert!(!home.join(".anvil").join("web").exists());

    // 7. Enforce the 64-workspace cap on `serve enroll` fail-closed.
    let full_cfg_path = scratch.path().join("full-64-catalog.json");
    let mut full_repos = Vec::with_capacity(64);
    for idx in 0..64usize {
        let fake_root = scratch.path().join(format!("slot-{idx:02}"));
        let fake_state = fake_root.join(".anvil-rs");
        full_repos.push(serde_json::json!({
            "id": format!("{idx:024x}"),
            "label": format!("Slot {idx}"),
            "project_id": format!("slot-{idx}"),
            "repo_root": fake_root,
            "state_dir": fake_state,
            "native_writer": true,
            "source": "config"
        }));
    }
    fs::write(
        &full_cfg_path,
        serde_json::to_string_pretty(&serde_json::json!({
            "schema_version": 2,
            "repositories": full_repos
        }))
        .unwrap(),
    )
    .unwrap();
    let (ok_cap, cap_j, _, _) = run_cli(
        &neutral_cwd,
        &home,
        &[],
        &[
            "--json",
            "serve",
            "--config",
            full_cfg_path.to_str().unwrap(),
            "enroll",
            repo_cfg.to_str().unwrap(),
        ],
    );
    assert!(
        !ok_cap,
        "enrolling 65th repository must fail closed: {cap_j}"
    );
    assert_eq!(cap_j["error"]["code"], "invalid_input");
}

#[test]
fn serve_cli_tdd_prd_parse_auto_enroll_non_temp_opt_out_temp_skip_and_config_precedence() {
    let scratch = non_temp_test_scratch();

    // --- AC1: Non-temporary repo auto-enrolls as `source: "auto_prd"` (`removable: true`) ---
    let home_ac1 = scratch.path().join("home-ac1");
    let repo_real = scratch.path().join("real-workspace");
    let repo_hot = scratch.path().join("hot-reload-workspace");
    let neutral_cwd = scratch.path().join("neutral-ac1");
    fs::create_dir_all(&home_ac1).unwrap();
    fs::create_dir_all(repo_real.join(".git")).unwrap();
    fs::create_dir_all(repo_hot.join(".git")).unwrap();
    fs::create_dir_all(neutral_cwd.join(".git")).unwrap();

    let (ok_init, init_j, _, err_init) = run_cli(
        &repo_real,
        &home_ac1,
        &[],
        &["--json", "init", "--name", "Auto Enroll Demo"],
    );
    assert!(ok_init, "init failed: {init_j} / {err_init}");
    let prd_path = init_j["data"]["prd_path"].as_str().expect("prd_path");
    fs::write(
        prd_path,
        "# PRD: Auto Enroll Demo\n\n## Summary\nAuto enroll test.\n\n## Goals\n- Auto enroll non-temp repo.\n\n## Requirements\n- R001: Auto-enroll on prd parse.\n",
    )
    .unwrap();

    let catalog_path = home_ac1.join(".anvil-rs").join("serve-catalog.json");
    assert!(
        !catalog_path.exists(),
        "init alone must not create serve-catalog.json"
    );

    let (ok_parse, parse_j, _, err_parse) =
        run_cli(&repo_real, &home_ac1, &[], &["--json", "prd", "parse"]);
    assert!(ok_parse, "prd parse failed: {parse_j} / {err_parse}");
    assert!(
        catalog_path.is_file(),
        "prd parse in real non-temp repo must create ~/.anvil-rs/serve-catalog.json"
    );
    assert!(
        !home_ac1.join(".anvil").join("web").exists(),
        "must never create or couple to legacy Python ~/.anvil/web/"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&catalog_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "auto-enrolled serve-catalog.json must be 0600");
    }

    let disk_cat = anvil_server::workspaces::load_serve_catalog(&catalog_path)
        .expect("anvil-server must parse auto-enrolled serve-catalog.json cleanly");
    assert_eq!(disk_cat.schema_version, 2);
    assert_eq!(disk_cat.repositories.len(), 1);
    let expected_id = anvil_server::EnrolledRepository::repository_id_for_root(&repo_real);
    assert_eq!(disk_cat.repositories[0].id, expected_id);
    assert_eq!(disk_cat.repositories[0].label, "Auto Enroll Demo");
    assert!(disk_cat.repositories[0].opened_at.is_some());

    let (ok_list, list_j, _, _) =
        run_cli(&neutral_cwd, &home_ac1, &[], &["--json", "serve", "list"]);
    assert!(ok_list);
    assert_eq!(list_j["data"]["count"], 1);
    assert_eq!(list_j["data"]["repositories"][0]["id"], expected_id);
    assert_eq!(list_j["data"]["repositories"][0]["source"], "auto_prd");
    assert_eq!(list_j["data"]["repositories"][0]["removable"], true);

    // Promote to `source: "config"` via explicit `serve enroll`, then re-run `prd parse`:
    // `prd parse` MUST NOT overwrite the existing `source: "config"` entry or its custom label!
    let (ok_pin, pin_j, _, err_pin) = run_cli(
        &neutral_cwd,
        &home_ac1,
        &[],
        &[
            "--json",
            "serve",
            "enroll",
            repo_real.to_str().unwrap(),
            "--label",
            "Pinned Config Label",
            "--read-only",
        ],
    );
    assert!(ok_pin, "serve enroll failed: {pin_j} / {err_pin}");
    assert_eq!(pin_j["data"]["repository"]["source"], "config");
    assert_eq!(pin_j["data"]["repository"]["removable"], false);

    let (ok_reparse, reparse_j, _, err_reparse) =
        run_cli(&repo_real, &home_ac1, &[], &["--json", "prd", "parse"]);
    assert!(ok_reparse, "reparse failed: {reparse_j} / {err_reparse}");

    let (ok_list2, list_j2, _, _) =
        run_cli(&neutral_cwd, &home_ac1, &[], &["--json", "serve", "list"]);
    assert!(ok_list2);
    assert_eq!(list_j2["data"]["count"], 1);
    assert_eq!(list_j2["data"]["repositories"][0]["source"], "config");
    assert_eq!(list_j2["data"]["repositories"][0]["removable"], false);
    assert_eq!(
        list_j2["data"]["repositories"][0]["label"],
        "Pinned Config Label"
    );
    assert_eq!(list_j2["data"]["repositories"][0]["native_writer"], false);

    // Live hot-reload verification: launch `anvil-rs serve` from neutral dir, then run `prd parse`
    // in a brand-new non-temp repo (`repo_hot`) and confirm `GET /api/v2/catalog` picks it up
    // live as `source: "auto_prd"`, `removable: true` with zero server restart!
    let (server, ready, _) = ServerGuard::spawn(
        &neutral_cwd,
        &home_ac1,
        &[
            "--json",
            "serve",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--frontier-rescan-ms",
            "100",
        ],
    );
    let port = u16::try_from(ready["data"]["port"].as_u64().unwrap()).unwrap();
    let (ok_init_hot, init_hot, _, err_init_hot) = run_cli(
        &repo_hot,
        &home_ac1,
        &[],
        &["--json", "init", "--name", "Hot Reload Demo"],
    );
    assert!(ok_init_hot, "init hot failed: {init_hot} / {err_init_hot}");
    fs::write(
        init_hot["data"]["prd_path"].as_str().unwrap(),
        "# PRD: Hot Reload Demo\n\n## Summary\nHot reload test.\n\n## Goals\n- Live catalog reload.\n\n## Requirements\n- R001: Live reload on prd parse.\n",
    )
    .unwrap();
    let (ok_parse_hot, parse_hot, _, err_parse_hot) =
        run_cli(&repo_hot, &home_ac1, &[], &["--json", "prd", "parse"]);
    assert!(
        ok_parse_hot,
        "prd parse hot failed: {parse_hot} / {err_parse_hot}"
    );

    let hot_id = anvil_server::EnrolledRepository::repository_id_for_root(&repo_hot);
    let live_cat = http_get(port, "/api/v2/catalog");
    assert_eq!(live_cat.status, 200);
    let live_cat_j: Value = serde_json::from_slice(&live_cat.body).unwrap();
    let live_repos = live_cat_j["repositories"].as_array().unwrap();
    let hot_entry = live_repos
        .iter()
        .find(|r| r["id"].as_str() == Some(hot_id.as_str()))
        .unwrap_or_else(|| {
            panic!(
                "expected live server catalog to hot-reload auto_prd repo {hot_id}: {live_cat_j}"
            )
        });
    assert_eq!(hot_entry["source"], "auto_prd");
    assert_eq!(hot_entry["removable"], true);
    let _ = server.terminate_gracefully();

    // --- AC2a: `ANVIL_WEB_AUTO_ENROLL=0` skips enrollment and exits 0 ---
    let home_opt_out = scratch.path().join("home-opt-out");
    let repo_opt_out = scratch.path().join("repo-opt-out");
    fs::create_dir_all(&home_opt_out).unwrap();
    fs::create_dir_all(repo_opt_out.join(".git")).unwrap();
    let (ok_init2, init_j2, _, _) = run_cli(
        &repo_opt_out,
        &home_opt_out,
        &[],
        &["--json", "init", "--name", "Opt Out Demo"],
    );
    assert!(ok_init2);
    fs::write(
        init_j2["data"]["prd_path"].as_str().unwrap(),
        "# PRD: Opt Out Demo\n\n## Summary\nOpt out test.\n\n## Goals\n- Skip auto enroll.\n\n## Requirements\n- R001: Respect ANVIL_WEB_AUTO_ENROLL=0.\n",
    )
    .unwrap();

    let (ok_off, off_j, _, err_off) = run_cli(
        &repo_opt_out,
        &home_opt_out,
        &[("ANVIL_WEB_AUTO_ENROLL", "0")],
        &["--json", "prd", "parse"],
    );
    assert!(
        ok_off,
        "prd parse with ANVIL_WEB_AUTO_ENROLL=0 must exit 0: {off_j} / {err_off}"
    );
    assert!(
        !home_opt_out
            .join(".anvil-rs")
            .join("serve-catalog.json")
            .exists(),
        "ANVIL_WEB_AUTO_ENROLL=0 must write zero entries to ~/.anvil-rs/serve-catalog.json"
    );
    assert!(!home_opt_out.join(".anvil").join("web").exists());

    // --- AC2b: System temp path skips enrollment and exits 0 ---
    let sys_tmp = tempfile::tempdir().unwrap();
    let home_tmp = scratch.path().join("home-tmp-skip");
    let repo_tmp = sys_tmp.path().join("temp-repo");
    fs::create_dir_all(&home_tmp).unwrap();
    fs::create_dir_all(&repo_tmp).unwrap();
    let (ok_init3, init_j3, _, _) = run_cli(
        &repo_tmp,
        &home_tmp,
        &[],
        &["--json", "init", "--name", "Temp Repo Demo"],
    );
    assert!(ok_init3);
    fs::write(
        init_j3["data"]["prd_path"].as_str().unwrap(),
        "# PRD: Temp Repo Demo\n\n## Summary\nTemp repo test.\n\n## Goals\n- Skip temp dirs.\n\n## Requirements\n- R001: Do not enroll temp directories.\n",
    )
    .unwrap();

    let sys_tmp_root = std::env::temp_dir();
    let sys_tmp_env = sys_tmp_root.to_string_lossy().into_owned();
    let (ok_tmp_parse, tmp_j, _, err_tmp) = run_cli(
        &repo_tmp,
        &home_tmp,
        &[("TEMP", &sys_tmp_env), ("TMP", &sys_tmp_env)],
        &["--json", "prd", "parse"],
    );
    assert!(
        ok_tmp_parse,
        "prd parse in temp dir must exit 0: {tmp_j} / {err_tmp}"
    );
    assert!(
        !home_tmp
            .join(".anvil-rs")
            .join("serve-catalog.json")
            .exists(),
        "system temp directory must write zero entries to ~/.anvil-rs/serve-catalog.json"
    );
    assert!(!home_tmp.join(".anvil").join("web").exists());

    // --- Security resilience: symlinked ~/.anvil/serve-catalog.json never breaks `prd parse` or writes decoy ---
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let home_sym = scratch.path().join("home-symlink");
        let repo_sym = scratch.path().join("repo-symlink-test");
        let decoy = scratch.path().join("decoy-target.json");
        fs::create_dir_all(home_sym.join(".anvil-rs")).unwrap();
        fs::create_dir_all(repo_sym.join(".git")).unwrap();
        fs::write(&decoy, "{\"sentinel\":true}\n").unwrap();
        symlink(
            &decoy,
            home_sym.join(".anvil-rs").join("serve-catalog.json"),
        )
        .unwrap();

        let (ok_init4, init_j4, _, _) = run_cli(
            &repo_sym,
            &home_sym,
            &[],
            &["--json", "init", "--name", "Symlink Guard Demo"],
        );
        assert!(ok_init4);
        fs::write(
            init_j4["data"]["prd_path"].as_str().unwrap(),
            "# PRD: Symlink Guard Demo\n\n## Summary\nSymlink guard.\n\n## Goals\n- Never follow symlink.\n\n## Requirements\n- R001: Fail closed on symlink catalog without breaking prd parse.\n",
        )
        .unwrap();

        let (ok_sym_parse, sym_j, _, err_sym) =
            run_cli(&repo_sym, &home_sym, &[], &["--json", "prd", "parse"]);
        assert!(
            ok_sym_parse,
            "prd parse must still exit 0 when ~/.anvil/serve-catalog.json is a symlink: {sym_j} / {err_sym}"
        );
        assert_eq!(
            fs::read_to_string(&decoy).unwrap(),
            "{\"sentinel\":true}\n",
            "auto-enroll must never follow symlink or overwrite target"
        );
    }
}

fn http_get_with_headers(port: u16, path: &str, extra_headers: &[(&str, &str)]) -> HttpResp {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect 127.0.0.1");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let has_host = extra_headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("host"));
    let mut req = format!("GET {path} HTTP/1.1\r\n");
    if !has_host {
        req.push_str(&format!("Host: 127.0.0.1:{port}\r\n"));
    }
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("Connection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header separator");
    let header_text = String::from_utf8_lossy(&raw[..sep]).into_owned();
    let status = header_text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .expect("HTTP status code");
    let body = decode_http_body(&header_text, &raw[sep + 4..]);
    HttpResp {
        status,
        headers: header_text,
        body,
    }
}

#[test]
fn serve_cli_tdd_web_host_add_list_remove_strict_validation_and_caps() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let neutral_cwd = tmp.path().join("neutral");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&neutral_cwd).unwrap();

    // Check the actual web help for host commands and the default port.
    let (ok_help, _, help_out, err_help) = run_cli(&neutral_cwd, &home, &[], &["web", "--help"]);
    assert!(ok_help, "web --help failed: {err_help}");
    assert!(
        help_out.contains("8780"),
        "web --help must document default port 8780: {help_out}"
    );
    assert!(
        !help_out.contains("8741"),
        "web --help must not carry stale port 8741: {help_out}"
    );

    for sub in ["host-add", "host-list", "host-remove", "config"] {
        assert!(
            help_out
                .lines()
                .any(|line| line.split_whitespace().next() == Some(sub)),
            "{help_out}"
        );
    }

    // 2. AC2: Disallowed URLs (`http://example.test`, `http://localhost:8780`, paths, credentials,
    //    unspecified IPs, reserved/invalid IDs, secret labels) MUST exit non-zero WITHOUT creating
    //    or mutating `~/.anvil/serve-catalog.json`!
    let default_catalog = home.join(".anvil-rs").join("serve-catalog.json");
    for (bad_id, bad_url) in [
        ("peer-http", "http://example.test"),
        ("peer-localhost", "http://localhost:8780"),
        ("peer-https-localhost", "https://localhost:8780"),
        ("peer-path", "https://peer.example.test/api"),
        ("peer-creds", "https://user:pass@peer.example.test"),
        ("peer-unspec", "https://0.0.0.0:8780"),
        ("peer-loop2", "http://127.0.0.2:8780"),
        ("local", "https://peer.example.test"),
        ("local-controller", "https://peer.example.test"),
        ("BadUpper", "https://peer.example.test"),
    ] {
        let (ok_bad, bad_j, _, _) = run_cli(
            &neutral_cwd,
            &home,
            &[],
            &["--json", "web", "host-add", bad_id, bad_url],
        );
        assert!(
            !ok_bad,
            "host-add({bad_id:?}, {bad_url:?}) must fail closed: {bad_j}"
        );
        assert_eq!(bad_j["ok"], false);
        assert_eq!(bad_j["error"]["code"], "invalid_input");
        assert!(
            !default_catalog.exists(),
            "rejected host-add({bad_id:?}, {bad_url:?}) must not create serve-catalog.json"
        );
    }

    let (ok_sec, sec_j, _, _) = run_cli(
        &neutral_cwd,
        &home,
        &[],
        &[
            "--json",
            "web",
            "host-add",
            "peer-sec",
            "https://peer.example.test",
            "--label",
            "ghp_0123456789abcdefghijklmnopqrstuvwxyz",
        ],
    );
    assert!(!ok_sec, "secret-bearing label must fail closed: {sec_j}");
    assert!(!default_catalog.exists());

    // 3. AC1: `host-add`, `host-list`, and `host-remove` with `--json` persist `0600` symlink-safe
    //    `~/.anvil/serve-catalog.json` v2 with canonical origin normalization and zero `~/.anvil/web/`.
    let (ok_add, add_j, _, err_add) = run_cli(
        &neutral_cwd,
        &home,
        &[],
        &[
            "--json",
            "web",
            "host-add",
            "peer-east",
            "https://Peer.Example.Test:8443",
            "--label",
            "East Build Node",
        ],
    );
    assert!(ok_add, "host-add failed: {add_j} / {err_add}");
    assert_eq!(add_j["data"]["schema_version"], 2);
    assert_eq!(add_j["data"]["host_count"], 1);
    assert_eq!(add_j["data"]["host"]["id"], "peer-east");
    assert_eq!(add_j["data"]["host"]["label"], "East Build Node");
    assert_eq!(
        add_j["data"]["host"]["url"],
        "https://peer.example.test:8443"
    );
    assert_eq!(add_j["data"]["host"]["proxy_path"], "/hosts/peer-east");
    assert!(default_catalog.is_file());
    assert!(!home.join(".anvil").join("web").exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&default_catalog).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "serve-catalog.json must be owner-private 0600");
    }

    // Confirm invalid host-add after catalog exists leaves existing file byte-for-byte unchanged!
    let bytes_before = fs::read(&default_catalog).unwrap();
    let (ok_bad2, _, _, _) = run_cli(
        &neutral_cwd,
        &home,
        &[],
        &["--json", "web", "host-add", "bad", "http://example.test"],
    );
    assert!(!ok_bad2);
    assert_eq!(
        fs::read(&default_catalog).unwrap(),
        bytes_before,
        "failed host-add must not mutate existing serve-catalog.json"
    );

    // Wire round-trip verification via `anvil_server::workspaces::load_serve_catalog`.
    let server_cat = anvil_server::workspaces::load_serve_catalog(&default_catalog)
        .expect("anvil-server must load host-add serve-catalog.json cleanly");
    assert_eq!(server_cat.schema_version, 2);
    assert_eq!(server_cat.remote_hosts.len(), 1);
    assert_eq!(server_cat.remote_hosts[0].id, "peer-east");
    assert_eq!(
        server_cat.remote_hosts[0].url,
        "https://peer.example.test:8443"
    );

    // Upsert same ID updates label & URL cleanly without duplicating.
    let (ok_upd, upd_j, _, err_upd) = run_cli(
        &neutral_cwd,
        &home,
        &[],
        &[
            "--json",
            "web",
            "host-add",
            "peer-east",
            "http://127.0.0.1:8781",
            "--label",
            "East Loopback",
        ],
    );
    assert!(ok_upd, "host-add upsert failed: {upd_j} / {err_upd}");
    assert_eq!(upd_j["data"]["host_count"], 1);
    assert_eq!(upd_j["data"]["host"]["url"], "http://127.0.0.1:8781");

    let (ok_list, list_j, _, err_list) =
        run_cli(&neutral_cwd, &home, &[], &["--json", "web", "host-list"]);
    assert!(ok_list, "host-list failed: {list_j} / {err_list}");
    assert_eq!(list_j["data"]["count"], 1);
    assert_eq!(list_j["data"]["hosts"][0]["id"], "peer-east");
    assert_eq!(list_j["data"]["hosts"][0]["label"], "East Loopback");
    assert_eq!(list_j["data"]["hosts"][0]["url"], "http://127.0.0.1:8781");
    assert_eq!(list_j["data"]["hosts"][0]["proxy_path"], "/hosts/peer-east");

    // `host-remove` removes configured host and returns `not_found` for unknown ID.
    let (ok_rm, rm_j, _, err_rm) = run_cli(
        &neutral_cwd,
        &home,
        &[],
        &["--json", "web", "host-remove", "peer-east"],
    );
    assert!(ok_rm, "host-remove failed: {rm_j} / {err_rm}");
    assert_eq!(rm_j["data"]["removed"], true);
    assert_eq!(rm_j["data"]["host_id"], "peer-east");
    assert_eq!(rm_j["data"]["remaining_count"], 0);

    let (ok_rm_missing, rm_miss_j, _, _) = run_cli(
        &neutral_cwd,
        &home,
        &[],
        &["--json", "web", "host-remove", "peer-east"],
    );
    assert!(!ok_rm_missing);
    assert_eq!(rm_miss_j["error"]["code"], "not_found");

    // 4. Enforce `<= 16` remote hosts cap fail-closed.
    let cap_cfg = tmp.path().join("cap-hosts.json");
    let cap_s = cap_cfg.to_str().unwrap();
    for idx in 0..16usize {
        let id = format!("node-{idx:02}");
        let url = format!("https://node-{idx:02}.example.test");
        let (ok_i, j_i, _, e_i) = run_cli(
            &neutral_cwd,
            &home,
            &[],
            &["--json", "web", "--config", cap_s, "host-add", &id, &url],
        );
        assert!(ok_i, "host {idx} failed: {j_i} / {e_i}");
    }
    let (ok_17, j_17, _, _) = run_cli(
        &neutral_cwd,
        &home,
        &[],
        &[
            "--json",
            "web",
            "--config",
            cap_s,
            "host-add",
            "node-16",
            "https://node-16.example.test",
        ],
    );
    assert!(!ok_17, "17th remote host must fail closed: {j_17}");
    assert_eq!(j_17["error"]["code"], "invalid_input");

    // 5. Symlinked `--config` fails closed on `host-add`, `host-list`, `host-remove`, and `config`.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let decoy = tmp.path().join("host-decoy.json");
        fs::write(&decoy, "{}\n").unwrap();
        let sym = tmp.path().join("sym-hosts.json");
        symlink(&decoy, &sym).unwrap();
        let sym_s = sym.to_str().unwrap();

        for sub_args in [
            &[
                "--json",
                "web",
                "--config",
                sym_s,
                "host-add",
                "peer-1",
                "https://peer.example.test",
            ][..],
            &["--json", "web", "--config", sym_s, "host-list"][..],
            &["--json", "web", "--config", sym_s, "host-remove", "peer-1"][..],
            &[
                "--json", "web", "--config", sym_s, "config", "--port", "8785",
            ][..],
        ] {
            let (ok_s, j_s, _, _) = run_cli(&neutral_cwd, &home, &[], sub_args);
            assert!(
                !ok_s,
                "symlinked --config must fail for {sub_args:?}: {j_s}"
            );
            assert_eq!(j_s["error"]["code"], "invalid_input");
        }
        assert_eq!(fs::read_to_string(&decoy).unwrap(), "{}\n");
    }
}

#[test]
fn serve_cli_tdd_web_config_persists_port_origins_default_8780_and_live_binding() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("cfg-repo");
    fs::create_dir_all(&home).unwrap();
    bootstrap_demo_repo(&repo, &home);

    let cfg_path = tmp.path().join("web-config-catalog.json");
    let cfg_s = cfg_path.to_str().unwrap();

    // 1. Default effective port is `8780` with zero persisted overrides.
    let (ok_def, def_j, _, err_def) = run_cli(
        &repo,
        &home,
        &[],
        &["--json", "web", "--config", cfg_s, "config"],
    );
    assert!(ok_def, "web config failed: {def_j} / {err_def}");
    assert_eq!(def_j["data"]["port"], Value::Null);
    assert_eq!(def_j["data"]["effective_port"], 8780);
    assert_eq!(
        def_j["data"]["allowed_https_origins"],
        serde_json::json!([])
    );
    assert!(
        !cfg_path.exists(),
        "read-only web config must not create catalog"
    );

    // When `127.0.0.1:8780` is free, verify `anvil-rs web` binds `127.0.0.1:8780` by default!
    if let Ok(probe_listener) = std::net::TcpListener::bind(("127.0.0.1", 8780)) {
        drop(probe_listener);
        let (server_8780, ready_8780, _) =
            ServerGuard::spawn(&repo, &home, &["--json", "web", "--config", cfg_s]);
        assert_eq!(ready_8780["data"]["host"], "127.0.0.1");
        assert_eq!(ready_8780["data"]["port"], 8780);
        assert_eq!(ready_8780["data"]["url"], "http://127.0.0.1:8780/");
        let _ = server_8780.terminate_gracefully();
    }

    // 2. Reserve a free loopback port, persist `port` and `allowed_https_origins` (`<=4`).
    let free_port = {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.local_addr().unwrap().port()
    };
    let free_port_s = free_port.to_string();

    // Reject `--port 0` and non-HTTPS origin fail-closed before writing disk.
    let (ok_p0, p0_j, _, _) = run_cli(
        &repo,
        &home,
        &[],
        &["--json", "web", "--config", cfg_s, "config", "--port", "0"],
    );
    assert!(!ok_p0);
    assert_eq!(p0_j["error"]["code"], "invalid_input");

    let (ok_http_o, http_o_j, _, _) = run_cli(
        &repo,
        &home,
        &[],
        &[
            "--json",
            "web",
            "--config",
            cfg_s,
            "config",
            "--add-origin",
            "http://insecure.example.test",
        ],
    );
    assert!(!ok_http_o);
    assert_eq!(http_o_j["error"]["code"], "invalid_input");
    assert!(!cfg_path.exists());

    // Persist `port` and 1 valid HTTPS origin.
    let (ok_set, set_j, _, err_set) = run_cli(
        &repo,
        &home,
        &[],
        &[
            "--json",
            "web",
            "--config",
            cfg_s,
            "config",
            "--port",
            &free_port_s,
            "--add-origin",
            "https://workbench.example.test",
        ],
    );
    assert!(ok_set, "web config persist failed: {set_j} / {err_set}");
    assert_eq!(set_j["data"]["port"], free_port);
    assert_eq!(set_j["data"]["effective_port"], free_port);
    assert_eq!(
        set_j["data"]["allowed_https_origins"],
        serde_json::json!(["https://workbench.example.test"])
    );

    // Launch `anvil-rs web --config <cfg>` with NO `--port` and NO `--allowed-origin`:
    // MUST bind the persisted `port` AND authorize the persisted HTTPS origin!
    let (server, ready, _) =
        ServerGuard::spawn(&repo, &home, &["--json", "web", "--config", cfg_s]);
    assert_eq!(ready["data"]["port"], free_port);
    assert_eq!(
        ready["data"]["allowed_https_origins"],
        serde_json::json!(["https://workbench.example.test"])
    );

    let allowed_resp = http_get_with_headers(
        free_port,
        "/api/v2/catalog",
        &[
            ("Host", "workbench.example.test"),
            ("Origin", "https://workbench.example.test"),
        ],
    );
    assert_eq!(
        allowed_resp.status, 200,
        "persisted allowed_https_origins must authorize matching Host/Origin: {}",
        allowed_resp.headers
    );

    let denied_resp = http_get_with_headers(
        free_port,
        "/api/v2/catalog",
        &[
            ("Host", "evil.example.test"),
            ("Origin", "https://evil.example.test"),
        ],
    );
    assert_eq!(
        denied_resp.status, 403,
        "untrusted Host/Origin must be rejected with 403"
    );
    let _ = server.terminate_gracefully();

    // 3. Enforce `<= 4` origins cap both in `web config` AND when merging catalog + CLI `--allowed-origin`.
    let (ok_add3, add3_j, _, err_add3) = run_cli(
        &repo,
        &home,
        &[],
        &[
            "--json",
            "web",
            "--config",
            cfg_s,
            "config",
            "--add-origin",
            "https://two.example.test",
            "--add-origin",
            "https://three.example.test",
            "--add-origin",
            "https://four.example.test",
        ],
    );
    assert!(
        ok_add3,
        "adding up to 4 origins failed: {add3_j} / {err_add3}"
    );

    let (ok_5th_cfg, j_5th_cfg, _, _) = run_cli(
        &repo,
        &home,
        &[],
        &[
            "--json",
            "web",
            "--config",
            cfg_s,
            "config",
            "--add-origin",
            "https://five.example.test",
        ],
    );
    assert!(
        !ok_5th_cfg,
        "5th persisted origin must fail closed: {j_5th_cfg}"
    );
    assert_eq!(j_5th_cfg["error"]["code"], "invalid_input");

    let (ok_5th_cli, j_5th_cli, _, _) = run_cli(
        &repo,
        &home,
        &[],
        &[
            "--json",
            "web",
            "--config",
            cfg_s,
            "--port",
            "0",
            "--allowed-origin",
            "https://five.example.test",
        ],
    );
    assert!(
        !ok_5th_cli,
        "merged catalog + CLI origins > 4 must fail closed: {j_5th_cli}"
    );
    assert_eq!(j_5th_cli["error"]["code"], "invalid_server_config");

    // 4. Explicit CLI `--port 0` overrides persisted `catalog.port`.
    let (server_override, ready_override, _) = ServerGuard::spawn(
        &repo,
        &home,
        &["--json", "web", "--config", cfg_s, "--port", "0"],
    );
    let override_port = u16::try_from(ready_override["data"]["port"].as_u64().unwrap()).unwrap();
    assert!(override_port > 0);
    let _ = server_override.terminate_gracefully();
}

#[test]
fn serve_cli_tdd_live_two_instance_gateway_proxy_json_csrf_write_and_sse() {
    let tmp = tempfile::tempdir().unwrap();
    let home_gw = tmp.path().join("home-gateway");
    let home_remote = tmp.path().join("home-remote");
    let neutral_gw = tmp.path().join("neutral-gw");
    let repo_remote = tmp.path().join("remote-repo");
    fs::create_dir_all(&home_gw).unwrap();
    fs::create_dir_all(&home_remote).unwrap();
    fs::create_dir_all(&neutral_gw).unwrap();
    bootstrap_demo_repo(&repo_remote, &home_remote);

    // 1. Launch live Remote Instance B on an ephemeral loopback port (`--allow-writes`).
    let (remote_server, remote_ready, _) = ServerGuard::spawn(
        &repo_remote,
        &home_remote,
        &[
            "--json",
            "--actor",
            "remote-op",
            "web",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--allow-writes",
            "--frontier-rescan-ms",
            "100",
        ],
    );
    let port_b = u16::try_from(remote_ready["data"]["port"].as_u64().unwrap()).unwrap();
    let remote_repo_id = remote_ready["data"]["repositories"][0]["id"]
        .as_str()
        .expect("remote repo id")
        .to_owned();
    let remote_url = format!("http://127.0.0.1:{port_b}");

    // 2. Register Remote Instance B in Gateway A's `~/.anvil/serve-catalog.json` via `anvil-rs web host-add`.
    let (ok_add, add_j, _, err_add) = run_cli(
        &neutral_gw,
        &home_gw,
        &[],
        &[
            "--json",
            "web",
            "host-add",
            "peer-b",
            &remote_url,
            "--label",
            "Remote Peer B",
        ],
    );
    assert!(ok_add, "gateway host-add failed: {add_j} / {err_add}");
    assert_eq!(add_j["data"]["host"]["id"], "peer-b");
    assert_eq!(add_j["data"]["host"]["proxy_path"], "/hosts/peer-b");

    // 3. Launch live Gateway Instance A reading `~/.anvil/serve-catalog.json`.
    let (gw_server, gw_ready, _) = ServerGuard::spawn(
        &neutral_gw,
        &home_gw,
        &[
            "--json",
            "--actor",
            "gateway-op",
            "web",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--allow-writes",
        ],
    );
    let port_a = u16::try_from(gw_ready["data"]["port"].as_u64().unwrap()).unwrap();
    assert_eq!(gw_ready["data"]["remote_hosts"][0]["id"], "peer-b");
    assert_eq!(
        gw_ready["data"]["remote_hosts"][0]["proxy_path"],
        "/hosts/peer-b"
    );

    // 4. `GET /api/v2/hosts` on Gateway A advertises `peer-b` without leaking raw upstream URL.
    let hosts_resp = http_get(port_a, "/api/v2/hosts");
    assert_eq!(hosts_resp.status, 200);
    let hosts_j: Value = serde_json::from_slice(&hosts_resp.body).unwrap();
    let remote_hosts = hosts_j["remote_hosts"].as_array().expect("remote_hosts");
    assert_eq!(remote_hosts.len(), 1);
    assert_eq!(remote_hosts[0]["id"], "peer-b");
    assert_eq!(remote_hosts[0]["label"], "Remote Peer B");
    assert_eq!(remote_hosts[0]["proxy_path"], "/hosts/peer-b");
    assert!(
        !serde_json::to_string(&hosts_j)
            .unwrap()
            .contains(&remote_url),
        "GET /api/v2/hosts must not leak raw upstream URL"
    );

    // 5. Proxied `GET /hosts/peer-b/api/v2/catalog` returns Instance B's repo & remote CSRF token.
    let proxied_cat = http_get(port_a, "/hosts/peer-b/api/v2/catalog");
    assert_eq!(
        proxied_cat.status,
        200,
        "proxied catalog failed: {} / {}",
        proxied_cat.headers,
        String::from_utf8_lossy(&proxied_cat.body)
    );
    let proxied_cat_j: Value = serde_json::from_slice(&proxied_cat.body).unwrap();
    assert_eq!(proxied_cat_j["repositories"][0]["id"], remote_repo_id);
    let remote_csrf = proxied_cat_j["csrf_token"]
        .as_str()
        .expect("remote csrf token")
        .to_owned();

    // 6. Proxied task inspection + CSRF-authenticated write `POST /hosts/peer-b/api/v2/repositories/{id}/tasks/default/T001/revise`
    //    forwards Instance B's `X-Anvil-CSRF` and persists the mutation on Instance B!
    let proxied_insp = http_get(
        port_a,
        &format!(
            "/hosts/peer-b/api/v2/repositories/{remote_repo_id}/tasks/default/T001/inspection"
        ),
    );
    assert_eq!(proxied_insp.status, 200);
    let proxied_insp_j: Value = serde_json::from_slice(&proxied_insp.body).unwrap();
    let expected_revision = proxied_insp_j["revision"]
        .as_u64()
        .expect("task inspection revision");
    let expected_status = proxied_insp_j["task"]["status"]
        .as_str()
        .expect("task status");
    let expected_updated_at = proxied_insp_j["task"]["updated_at"]
        .as_str()
        .expect("task updated_at");

    let revise_body = serde_json::json!({
        "title": "Revised Through Gateway Proxy",
        "expected_status": expected_status,
        "expected_revision": expected_revision,
        "expected_updated_at": expected_updated_at
    })
    .to_string();
    let proxied_revise = http_post_json(
        port_a,
        &format!("/hosts/peer-b/api/v2/repositories/{remote_repo_id}/tasks/default/T001/revise"),
        &remote_csrf,
        &revise_body,
    );
    assert_eq!(
        proxied_revise.status,
        200,
        "proxied task revise failed: {} / {}",
        proxied_revise.headers,
        String::from_utf8_lossy(&proxied_revise.body)
    );
    let revise_j: Value = serde_json::from_slice(&proxied_revise.body).unwrap();
    assert_eq!(revise_j["task"]["title"], "Revised Through Gateway Proxy");
    assert_eq!(revise_j["revision"], expected_revision + 1);

    // 7. Proxied SSE `GET /hosts/peer-b/api/v2/events?repository_id={id}` streams `hello` and live `frontier`!
    let mut sse_stream = TcpStream::connect(("127.0.0.1", port_a)).expect("connect gateway SSE");
    sse_stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let sse_req = format!(
        "GET /hosts/peer-b/api/v2/events?repository_id={remote_repo_id} HTTP/1.1\r\nHost: 127.0.0.1:{port_a}\r\nAccept: text/event-stream\r\n\r\n"
    );
    sse_stream.write_all(sse_req.as_bytes()).unwrap();
    let mut sse_reader = BufReader::new(sse_stream);
    let mut status_line = String::new();
    sse_reader.read_line(&mut status_line).unwrap();
    assert!(
        status_line.contains("200"),
        "proxied SSE must return 200, got: {status_line}"
    );
    let mut hdr = String::new();
    loop {
        hdr.clear();
        sse_reader.read_line(&mut hdr).unwrap();
        if hdr == "\r\n" || hdr == "\n" || hdr.is_empty() {
            break;
        }
    }
    let (hello_ev, _) = read_sse_event(&mut sse_reader);
    assert_eq!(hello_ev, "hello", "first proxied SSE event must be hello");

    let (ok_mut, mut_j, _, err_mut) = run_cli(
        &repo_remote,
        &home_remote,
        &[],
        &[
            "--json",
            "--actor",
            "remote-sse-tester",
            "add",
            "Trigger live SSE",
            "--check",
            "cargo test",
        ],
    );
    assert!(ok_mut, "remote CLI mutation failed: {mut_j} / {err_mut}");

    let (frontier_ev, frontier_data) = read_sse_event(&mut sse_reader);
    assert_eq!(
        frontier_ev, "frontier",
        "proxied SSE must emit live frontier event from remote instance"
    );
    assert!(
        frontier_data.contains(&remote_repo_id),
        "proxied frontier event should reference {remote_repo_id}: {frontier_data}"
    );

    // 8. Graceful SIGTERM shutdown on Gateway A (even with proxied SSE open), then `host-remove`, then shutdown B.
    let gw_exit = gw_server.terminate_gracefully();
    #[cfg(unix)]
    assert!(
        gw_exit.success(),
        "gateway server must exit 0 cleanly on SIGTERM: {gw_exit:?}"
    );
    #[cfg(not(unix))]
    let _ = gw_exit;

    let (ok_rm, rm_j, _, err_rm) = run_cli(
        &neutral_gw,
        &home_gw,
        &[],
        &["--json", "web", "host-remove", "peer-b"],
    );
    assert!(ok_rm, "gateway host-remove failed: {rm_j} / {err_rm}");
    assert_eq!(rm_j["data"]["remaining_count"], 0);

    let remote_exit = remote_server.terminate_gracefully();
    #[cfg(unix)]
    assert!(
        remote_exit.success(),
        "remote server must exit 0 cleanly on SIGTERM: {remote_exit:?}"
    );
    #[cfg(not(unix))]
    let _ = remote_exit;
    assert!(!home_gw.join(".anvil").join("web").exists());
    assert!(!home_remote.join(".anvil").join("web").exists());
}

#[test]
fn serve_cli_tdd_t009_deploy_templates_and_web_setup_docs_hygiene_and_cli_parity() {
    use std::collections::BTreeSet;

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");

    let systemd_path = repo_root.join("deploy/systemd/anvil-web.service");
    let launchd_path = repo_root.join("deploy/launchd/dev.anvil.web.plist");
    let windows_path = repo_root.join("deploy/windows/anvil-web-task.xml");
    let doc_path = repo_root.join("docs/web-setup.md");

    let systemd = fs::read_to_string(&systemd_path).expect("read systemd template");
    let launchd = fs::read_to_string(&launchd_path).expect("read launchd plist template");
    let windows = fs::read_to_string(&windows_path).expect("read windows task XML template");
    let doc = fs::read_to_string(&doc_path).expect("read docs/web-setup.md");

    // 1. Strict public-safe hygiene across all four T009 artifacts.
    let forbidden_markers = [
        "/home/",
        "/Users/",
        "C:\\Users\\",
        "localhost",
        "0.0.0.0",
        "ts.net",
        "100.64.",
        "ghp_",
        "pypi-Ag",
        "-----BEGIN ",
        "sk-ant-",
        "AKIA",
        ".anvil/web",
        "anvil-web ",
        "/tmp/",
    ];
    for (name, content) in [
        ("deploy/systemd/anvil-web.service", systemd.as_str()),
        ("deploy/launchd/dev.anvil.web.plist", launchd.as_str()),
        ("deploy/windows/anvil-web-task.xml", windows.as_str()),
        ("docs/web-setup.md", doc.as_str()),
    ] {
        for bad in forbidden_markers {
            assert!(
                !content.contains(bad),
                "{name} must not contain forbidden marker {bad:?}"
            );
        }
    }

    // 2. Service template hardening & direct `anvil-rs web` invocation checks.
    for required in [
        "WorkingDirectory=/",
        "UMask=0077",
        "NoNewPrivileges=yes",
        "MemoryMax=512M",
        "TasksMax=64",
        "KillSignal=SIGTERM",
        "anvil-rs web --host 127.0.0.1 --port 8780",
    ] {
        assert!(
            systemd.contains(required),
            "systemd template missing required directive {required:?}"
        );
    }

    for required in [
        "<string>dev.anvil.web</string>",
        "<string>web</string>",
        "<string>--host</string>",
        "<string>127.0.0.1</string>",
        "<string>--port</string>",
        "<string>8780</string>",
        "<key>WorkingDirectory</key>",
        "<string>/</string>",
        "<key>Umask</key>",
        "<integer>63</integer>",
    ] {
        assert!(
            launchd.contains(required),
            "launchd plist missing required element {required:?}"
        );
    }

    for required in [
        "xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"",
        "anvil-rs.exe",
        "<Arguments>web --host 127.0.0.1 --port 8780</Arguments>",
        "<WorkingDirectory>%SystemDrive%\\</WorkingDirectory>",
        "<RunLevel>LeastPrivilege</RunLevel>",
        "<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>",
    ] {
        assert!(
            windows.contains(required),
            "windows task XML missing required element {required:?}"
        );
    }

    // 3. Verify every documented `anvil-rs web` / `serve` CLI flag in `docs/web-setup.md`
    //    exists in the live help output.
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let work = tmp.path().join("work");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&work).unwrap();

    let mut known_flags = BTreeSet::new();
    for command in [
        "web",
        "web healthcheck",
        "web enroll",
        "web list",
        "web unenroll",
        "web host-add",
        "web host-list",
        "web host-remove",
        "web config",
        "init",
        "doctor",
        "status",
    ] {
        let mut args: Vec<_> = command.split_whitespace().collect();
        args.push("--help");
        let (ok, _, help, err) = run_cli(&work, &home, &[], &args);
        assert!(ok, "{command}: {err}");
        for option in help
            .lines()
            .map(str::trim_start)
            .filter(|line| line.starts_with('-'))
        {
            for flag in option
                .split_whitespace()
                .take(2)
                .filter(|word| word.starts_with("--"))
            {
                known_flags.insert(flag.trim_end_matches(',').to_owned());
            }
        }
    }
    known_flags.insert("--help".to_owned());
    known_flags.insert("--version".to_owned());

    // Extract every `--flag` token from `anvil-rs` command lines and backticked `anvil-rs ...` spans.
    let mut in_bash_fence = false;
    for (lineno, line) in doc.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") {
            in_bash_fence = !in_bash_fence && trimmed.starts_with("```bash");
            continue;
        }
        let mut fragments: Vec<&str> = Vec::new();
        if in_bash_fence {
            if !trimmed.starts_with('#')
                && (trimmed.starts_with("anvil-rs ")
                    || trimmed.starts_with("./target/release/anvil-rs ")
                    || trimmed.contains(" anvil-rs "))
            {
                fragments.push(trimmed);
            }
        } else if trimmed.starts_with("| `anvil-rs ") {
            fragments.push(trimmed);
        } else {
            let mut rest = trimmed;
            while let Some(start) = rest.find('`') {
                rest = &rest[start + 1..];
                let Some(end) = rest.find('`') else {
                    break;
                };
                let span = &rest[..end];
                if span.starts_with("anvil-rs ") {
                    fragments.push(span);
                }
                rest = &rest[end + 1..];
            }
        }
        for frag in fragments {
            for raw_tok in frag.split(|c: char| {
                c.is_whitespace() || matches!(c, '`' | ',' | ')' | '(' | ';' | '"' | '\'')
            }) {
                if raw_tok.starts_with("--")
                    && raw_tok.len() > 2
                    && raw_tok[2..]
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b == b'-')
                {
                    assert!(
                        known_flags.contains(raw_tok),
                        "docs/web-setup.md line {} references undocumented CLI flag {raw_tok:?} not present in `anvil-rs --help` (known: {known_flags:?})",
                        lineno + 1
                    );
                }
            }
        }
    }

    // 4. Execute documented configuration commands end-to-end against `anvil-rs` and assert exit 0.
    for cmd_args in [
        &["--json", "web", "config"][..],
        &[
            "--json",
            "web",
            "config",
            "--port",
            "8785",
            "--add-origin",
            "https://anvil.example.test",
        ][..],
        &[
            "--json",
            "web",
            "host-add",
            "peer-east",
            "https://peer.example.test:8443",
            "--label",
            "East Build Node",
        ][..],
        &["--json", "web", "host-list"][..],
        &["--json", "web", "host-remove", "peer-east"][..],
        &[
            "--json",
            "web",
            "config",
            "--remove-origin",
            "https://anvil.example.test",
            "--clear-port",
        ][..],
    ] {
        let (ok, j, _, err) = run_cli(&work, &home, &[], cmd_args);
        assert!(ok, "documented command {cmd_args:?} failed: {j} / {err}");
    }
    assert!(home.join(".anvil-rs").join("serve-catalog.json").is_file());
    assert!(!home.join(".anvil").join("web").exists());
}

#[cfg(unix)]
#[test]
fn serve_cli_tdd_working_directory_root_startup_embedded_ui_and_clean_sigterm_sse_drain() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("root-cwd-repo");
    fs::create_dir_all(&home).unwrap();
    bootstrap_demo_repo(&repo, &home);

    let cfg_path = home.join(".anvil-rs").join("serve-catalog.json");
    let (ok_enr, enr_j, _, err_enr) = run_cli(
        Path::new("/"),
        &home,
        &[],
        &[
            "--json",
            "web",
            "--config",
            cfg_path.to_str().unwrap(),
            "enroll",
            repo.to_str().unwrap(),
            "--label",
            "Root CWD Demo",
        ],
    );
    assert!(ok_enr, "web enroll from / failed: {enr_j} / {err_enr}");
    let enrolled_id = enr_j["data"]["repository"]["id"]
        .as_str()
        .expect("enrolled id")
        .to_owned();

    // Launch `anvil-rs web` with `WorkingDirectory=/`, matching systemd and launchd templates.
    let (server, ready, _stdout_reader) = ServerGuard::spawn(
        Path::new("/"),
        &home,
        &[
            "--json",
            "web",
            "--config",
            cfg_path.to_str().unwrap(),
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--frontier-rescan-ms",
            "200",
        ],
    );
    assert_eq!(ready["ok"], true);
    assert_eq!(ready["event"], "ready");
    assert_eq!(ready["data"]["host"], "127.0.0.1");
    assert_eq!(ready["data"]["allow_writes"], false);
    let port = u16::try_from(ready["data"]["port"].as_u64().expect("port")).unwrap();

    // 1. Embedded React UI serves from `/` with strict CSP and zero external CDN links.
    let index = http_get(port, "/");
    assert_eq!(index.status, 200, "GET / failed: {}", index.headers);
    let index_html = String::from_utf8_lossy(&index.body);
    assert!(
        index_html.contains("<!doctype html>") || index_html.contains("<!DOCTYPE html>"),
        "GET / must serve embedded HTML shell"
    );
    assert!(
        index_html.contains("id=\"root\""),
        "GET / must serve embedded React root mount"
    );
    assert!(
        index
            .headers
            .to_ascii_lowercase()
            .contains("content-security-policy:"),
        "GET / must emit strict Content-Security-Policy header: {}",
        index.headers
    );
    for forbidden_cdn in [
        "https://fonts.googleapis.com",
        "https://cdn.",
        "https://unpkg.com",
    ] {
        assert!(
            !index_html.contains(forbidden_cdn),
            "embedded UI must remain offline with zero external CDN URLs ({forbidden_cdn})"
        );
    }

    // 2. Catalog endpoint exposes the enrolled repo even when started from `/`.
    let cat = http_get(port, "/api/v2/catalog");
    assert_eq!(
        cat.status, 200,
        "GET /api/v2/catalog failed: {}",
        cat.headers
    );
    let cat_j: Value = serde_json::from_slice(&cat.body).unwrap();
    let repos = cat_j["repositories"].as_array().expect("repositories");
    assert!(
        repos.iter().any(|r| r["id"].as_str() == Some(&enrolled_id)),
        "enrolled repo {enrolled_id} must appear in /api/v2/catalog when started from /: {cat_j}"
    );

    // 3. Keep an active SSE `/api/v2/events` client open and prove SIGTERM drains cleanly with exit 0.
    let mut sse_stream = TcpStream::connect(("127.0.0.1", port)).expect("connect SSE");
    sse_stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    sse_stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let sse_req = format!(
        "GET /api/v2/events HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAccept: text/event-stream\r\nConnection: keep-alive\r\n\r\n"
    );
    sse_stream.write_all(sse_req.as_bytes()).unwrap();
    let mut sse_reader = BufReader::new(sse_stream);
    let mut status_line = String::new();
    sse_reader.read_line(&mut status_line).unwrap();
    assert!(
        status_line.contains("200"),
        "SSE handshake must return 200, got: {status_line:?}"
    );
    loop {
        let mut hdr = String::new();
        sse_reader.read_line(&mut hdr).unwrap();
        if hdr == "\r\n" || hdr == "\n" || hdr.is_empty() {
            break;
        }
    }
    let (ev_name, _ev_data) = read_sse_event(&mut sse_reader);
    assert!(
        !ev_name.is_empty(),
        "expected initial SSE event while streaming from WorkingDirectory=/"
    );

    // Send SIGTERM while the SSE stream is still open; server must drain cleanly and exit 0.
    let exit_status = server.terminate_gracefully();
    #[cfg(unix)]
    assert!(
        exit_status.success(),
        "anvil-rs web started from / must exit 0 cleanly on SIGTERM with active SSE client, got: {exit_status:?}"
    );
    #[cfg(not(unix))]
    let _ = exit_status;
    drop(sse_reader);
}

#[test]
fn web_ignores_python_settings_and_enrolls_with_a_missing_rust_home() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let rust_home = home.join(".anvil-rs");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(home.join(".anvil")).unwrap();
    let python_config = home.join(".anvil/config.yaml");
    let settings = "default_actor: python-only\n";
    fs::write(&python_config, settings).unwrap();

    let (server, ready, _) = ServerGuard::spawn(&repo, &home, &["--json", "web", "--port", "0"]);
    let data = &ready["data"];
    assert!(data.get("legacy_settings_import_hint").is_none(), "{ready}");
    assert_eq!(data["allow_writes"], false);
    assert_eq!(data["repositories"], serde_json::json!([]));
    let catalog = rust_home.join("serve-catalog.json");
    assert_eq!(data["catalog_path"], catalog.to_str().unwrap());
    assert_eq!(
        data["settings_path"],
        rust_home.join("web-settings.yaml").to_str().unwrap()
    );
    drop(server);
    assert!(!rust_home.exists());

    let (initialized, result, _, error) = run_cli(
        &repo,
        &home,
        &[],
        &["--json", "init", "--layout", "local", "--name", "Local"],
    );
    assert!(initialized, "{result} / {error}");
    assert!(!rust_home.exists());
    let (enrolled, result, _, error) = run_cli(&repo, &home, &[], &["--json", "web", "enroll"]);
    assert!(enrolled, "{result} / {error}");
    assert_eq!(result["data"]["catalog_path"], catalog.to_str().unwrap());
    assert!(catalog.is_file());
    assert_eq!(fs::read_to_string(python_config).unwrap(), settings);
}

#[test]
fn serve_cli_tdd_v04_t008_rust_home_web_settings_separation_and_fail_closed_targets() {
    use anvil_core::sha256_hex;

    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let rust_home = tmp.path().join("custom-rust-home");
    let repo_home = tmp.path().join("repo-home-layout");
    let repo_local = tmp.path().join("repo-local-layout");
    let direct_state_parent = tmp.path().join("direct-state-parent");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&rust_home).unwrap();
    fs::create_dir_all(&repo_home).unwrap();
    fs::create_dir_all(&repo_local).unwrap();
    fs::create_dir_all(&direct_state_parent).unwrap();
    let init_git = |dir: &Path| {
        let st = Command::new("git")
            .args(["init", "-q"])
            .current_dir(dir)
            .status()
            .expect("git init");
        assert!(st.success(), "git init failed in {}", dir.display());
    };
    init_git(&repo_home);
    init_git(&repo_local);

    let rust_home_s = rust_home.to_str().unwrap();

    // Plant legacy `~/.anvil/config.yaml` with valid Web settings + valid CLI `$ANVIL_RS_HOME/config.yaml`
    // and poison `ANVIL_HOME` / `ANVIL_ROOT` to prove zero legacy fallback or schema collision.
    let legacy_dir = home.join(".anvil");
    fs::create_dir_all(&legacy_dir).unwrap();
    let legacy_cfg_path = legacy_dir.join("config.yaml");
    let legacy_cfg_bytes =
        b"llm_provider: codex\ndefault_actor: legacy-web-actor\nauto_expand: false\n";
    fs::write(&legacy_cfg_path, legacy_cfg_bytes).unwrap();
    let legacy_cfg_hash_before = sha256_hex(legacy_cfg_bytes);

    let cli_cfg_path = rust_home.join("config.yaml");
    let cli_cfg_bytes = b"state_layout: home\n";
    fs::write(&cli_cfg_path, cli_cfg_bytes).unwrap();
    let cli_cfg_hash_before = sha256_hex(cli_cfg_bytes);

    let poisoned_env = [
        ("ANVIL_RS_HOME", rust_home_s),
        ("ANVIL_HOME", legacy_dir.to_str().unwrap()),
        ("ANVIL_ROOT", legacy_dir.to_str().unwrap()),
    ];

    // --- AC1: Custom `ANVIL_RS_HOME` governs home-layout `init`, `status`, `web enroll`, and `web` ---
    let (ok_init, init_j, _, err_init) = run_cli(
        &repo_home,
        &home,
        &poisoned_env,
        &["--json", "init", "--name", "Rust Home Repo"],
    );
    assert!(
        ok_init,
        "init under ANVIL_RS_HOME failed: {init_j} / {err_init}"
    );
    let state_dir_str = init_j["data"]["state_dir"].as_str().expect("state_dir");
    assert!(
        Path::new(state_dir_str).starts_with(rust_home.join("workspaces"))
            && state_dir_str.ends_with(".anvil-rs"),
        "home-layout state must resolve under $ANVIL_RS_HOME/workspaces/.../.anvil-rs, got: {state_dir_str}"
    );

    let (ok_status, status_j, _, err_status) =
        run_cli(&repo_home, &home, &poisoned_env, &["--json", "status"]);
    assert!(
        ok_status,
        "status under ANVIL_RS_HOME failed: {status_j} / {err_status}"
    );
    assert_eq!(status_j["data"]["name"], "Rust Home Repo");

    let (ok_enroll, enroll_j, _, err_enroll) = run_cli(
        &repo_home,
        &home,
        &poisoned_env,
        &["--json", "web", "enroll", "--label", "Rust Home Enrolled"],
    );
    assert!(
        ok_enroll,
        "web enroll under ANVIL_RS_HOME failed: {enroll_j} / {err_enroll}"
    );
    let expected_catalog = rust_home.join("serve-catalog.json");
    let expected_web_settings = rust_home.join("web-settings.yaml");
    assert_eq!(
        enroll_j["data"]["catalog_path"].as_str(),
        Some(expected_catalog.to_str().unwrap()),
        "web enroll must persist catalog at $ANVIL_RS_HOME/serve-catalog.json"
    );
    assert!(
        expected_catalog.is_file(),
        "catalog must exist under ANVIL_RS_HOME"
    );
    assert!(
        !home.join(".anvil-rs").join("serve-catalog.json").exists(),
        "default ~/.anvil-rs catalog must remain untouched when ANVIL_RS_HOME is set"
    );

    // Explicit local layout (`.anvil-rs`) and validated direct `--state-dir` remain documented exceptions.
    let (ok_local_init, local_j, _, err_local) = run_cli(
        &repo_local,
        &home,
        &poisoned_env,
        &[
            "--json",
            "init",
            "--layout",
            "local",
            "--name",
            "Local Repo",
        ],
    );
    assert!(
        ok_local_init,
        "explicit local init failed: {local_j} / {err_local}"
    );
    let local_state_str = local_j["data"]["state_dir"]
        .as_str()
        .expect("local state_dir");
    assert_eq!(
        anvil_core::canonicalize_local_path(local_state_str).unwrap(),
        anvil_core::canonicalize_local_path(repo_local.join(".anvil-rs")).unwrap(),
        "explicit --layout local must resolve to <repo>/.anvil-rs"
    );

    let direct_state_dir = direct_state_parent.join(".anvil-rs");
    let (ok_direct_init, direct_j, _, err_direct) = run_cli(
        &repo_local,
        &home,
        &poisoned_env,
        &[
            "--json",
            "--state-dir",
            direct_state_dir.to_str().unwrap(),
            "init",
            "--name",
            "Direct State Repo",
        ],
    );
    assert!(
        ok_direct_init,
        "explicit --state-dir init failed: {direct_j} / {err_direct}"
    );
    let (ok_direct_st, direct_st_j, _, err_direct_st) = run_cli(
        &repo_local,
        &home,
        &poisoned_env,
        &[
            "--json",
            "--state-dir",
            direct_state_dir.to_str().unwrap(),
            "status",
        ],
    );
    assert!(
        ok_direct_st,
        "explicit --state-dir status failed: {direct_st_j} / {err_direct_st}"
    );
    assert_eq!(direct_st_j["data"]["name"], "Direct State Repo");

    // --- AC2: Web settings live in `web-settings.yaml` (`0600`), never collide with CLI `config.yaml`,
    //          and ignore legacy `~/.anvil/config.yaml` ---
    let (server, ready, _reader) = ServerGuard::spawn_with_env(
        &repo_home,
        &home,
        &poisoned_env,
        &[
            "--json",
            "web",
            "--allow-writes",
            "--actor",
            "web-tester",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
        ],
    );
    assert_eq!(ready["ok"], true);
    assert_eq!(
        ready["data"]["catalog_path"].as_str(),
        Some(expected_catalog.to_str().unwrap()),
        "readiness catalog_path must point to $ANVIL_RS_HOME/serve-catalog.json"
    );
    assert_eq!(
        ready["data"]["settings_path"].as_str(),
        Some(expected_web_settings.to_str().unwrap()),
        "readiness settings_path must point to $ANVIL_RS_HOME/web-settings.yaml"
    );
    assert!(ready["data"].get("legacy_settings_import_hint").is_none());
    let port = u16::try_from(ready["data"]["port"].as_u64().expect("port")).unwrap();

    // GET /api/v2/settings must NOT read legacy `~/.anvil/config.yaml` as a fallback.
    let get_before = http_get(port, "/api/v2/settings");
    assert_eq!(
        get_before.status, 200,
        "GET /api/v2/settings failed: {}",
        get_before.headers
    );
    let before_j: Value = serde_json::from_slice(&get_before.body).unwrap();
    assert_eq!(
        before_j["exists"], false,
        "web-settings.yaml must not exist yet: {before_j}"
    );
    assert!(
        before_j["llm_provider"].is_null(),
        "must not fall back to legacy llm_provider=codex: {before_j}"
    );
    assert!(
        before_j["default_actor"].is_null(),
        "must not fall back to legacy default_actor: {before_j}"
    );
    assert!(before_j.get("auto_expand").is_none());
    assert_eq!(before_j["writable"], false);
    assert_eq!(
        before_j["default_lease_secs"],
        anvil_core::DEFAULT_LEASE_SECS
    );
    let cat_resp = http_get(port, "/api/v2/catalog");
    let cat_j: Value = serde_json::from_slice(&cat_resp.body).unwrap();
    let csrf = cat_j["csrf_token"].as_str().expect("csrf_token");
    for path in ["/api/v2/settings/preview", "/api/v2/settings/confirm"] {
        assert_eq!(http_post_json(port, path, csrf, "{}").status, 404);
    }
    assert!(!expected_web_settings.exists());
    fs::write(
        &expected_web_settings,
        b"default_lease_secs: 9000\nmax_command_timeout_secs: 30\n",
    )
    .unwrap();
    let _ = server.terminate_gracefully();
    assert_eq!(
        sha256_hex(&fs::read(&cli_cfg_path).unwrap()),
        cli_cfg_hash_before,
        "Reading Web settings must not modify CLI $ANVIL_RS_HOME/config.yaml"
    );
    assert_eq!(
        sha256_hex(&fs::read(&legacy_cfg_path).unwrap()),
        legacy_cfg_hash_before,
        "Reading Web settings must not modify legacy ~/.anvil/config.yaml"
    );

    // CLI `status` and `doctor` continue working cleanly with separate `config.yaml`.
    let (ok_st2, st2_j, _, err_st2) =
        run_cli(&repo_home, &home, &poisoned_env, &["--json", "status"]);
    assert!(
        ok_st2,
        "status after web settings save failed: {st2_j} / {err_st2}"
    );
    let (ok_doc, doc_j, _, err_doc) =
        run_cli(&repo_home, &home, &poisoned_env, &["--json", "doctor"]);
    assert!(
        ok_doc,
        "doctor after web settings save failed: {doc_j} / {err_doc}"
    );
    assert_eq!(doc_j["ok"], true);
    let doc_warnings = doc_j["data"]["warnings"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        !doc_warnings.iter().any(|w| w
            .as_str()
            .unwrap_or("")
            .contains("config.yaml failed to load")),
        "doctor must parse CLI config.yaml cleanly without Web schema collision: {doc_j}"
    );

    // Restarting `web` serves the persisted Web settings.
    let (server2, ready2, _reader2) = ServerGuard::spawn_with_env(
        &repo_home,
        &home,
        &poisoned_env,
        &["--json", "web", "--host", "127.0.0.1", "--port", "0"],
    );
    assert!(
        ready2["data"].get("legacy_settings_import_hint").is_none(),
        "legacy_settings_import_hint must not appear once web-settings.yaml exists: {ready2}"
    );
    let port2 = u16::try_from(ready2["data"]["port"].as_u64().expect("port2")).unwrap();
    let get_after = http_get(port2, "/api/v2/settings");
    assert_eq!(get_after.status, 200);
    let after_j: Value = serde_json::from_slice(&get_after.body).unwrap();
    assert_eq!(after_j["exists"], true);
    assert_eq!(after_j["default_lease_secs"], 9000);
    assert_eq!(after_j["max_command_timeout_secs"], 30);
    assert_eq!(after_j["writable"], false);
    let _ = server2.terminate_gracefully();

    // --- AC3: Fail closed BEFORE mutation with bounded JSON error naming rejected target class ---
    // 3a. Legacy state override via `--state-dir` and `ANVIL_RS_STATE_DIR` on `web` and `web enroll`.
    let legacy_state_dir = tmp.path().join("legacy-target").join(".anvil");
    fs::create_dir_all(&legacy_state_dir).unwrap();
    let renamed_legacy_db_dir = tmp.path().join("renamed-legacy-state");
    fs::create_dir_all(&renamed_legacy_db_dir).unwrap();
    {
        let mut sqlite_hdr = [0u8; 100];
        sqlite_hdr[..16].copy_from_slice(b"SQLite format 3\0");
        sqlite_hdr[60..64].copy_from_slice(&28u32.to_be_bytes());
        fs::write(renamed_legacy_db_dir.join("anvil.db"), sqlite_hdr).unwrap();
    }
    let catalog_bytes_before_ac3 = fs::read(&expected_catalog).unwrap();
    let settings_bytes_before_ac3 = fs::read(&expected_web_settings).unwrap();

    for (label, bad_state) in [
        ("legacy .anvil dir", legacy_state_dir.to_str().unwrap()),
        (
            "legacy v28 sqlite dir",
            renamed_legacy_db_dir.to_str().unwrap(),
        ),
    ] {
        let (ok_w, w_j, _, _) = run_cli(
            &repo_home,
            &home,
            &[
                ("ANVIL_RS_HOME", rust_home_s),
                ("ANVIL_RS_STATE_DIR", bad_state),
            ],
            &["--json", "web", "--host", "127.0.0.1", "--port", "0"],
        );
        assert!(!ok_w, "{label} on web must fail closed: {w_j}");
        assert_eq!(w_j["ok"], false);
        assert_eq!(w_j["error"]["code"], "invalid_state_root");
        let msg = w_j["error"]["message"].as_str().unwrap_or("");
        assert!(msg.len() <= 512, "error message must be bounded: {msg}");
        assert!(
            msg.to_ascii_lowercase().contains("legacy"),
            "{label} error must name rejected legacy target class: {w_j}"
        );

        let (ok_e, e_j, _, _) = run_cli(
            &repo_home,
            &home,
            &[("ANVIL_RS_HOME", rust_home_s)],
            &["--json", "--state-dir", bad_state, "web", "enroll"],
        );
        assert!(!ok_e, "{label} on web enroll must fail closed: {e_j}");
        assert_eq!(e_j["ok"], false);
        assert_eq!(e_j["error"]["code"], "invalid_state_root");
    }

    // 3b. Control and bidi characters in `--config`, `--settings-path`, `ANVIL_RS_HOME`, and `ANVIL_RS_STATE_DIR`.
    let bad_control_cfg = format!("{}/bad\ncatalog.json", tmp.path().display());
    let bad_bidi_settings = format!("{}/bad\u{202E}settings.yaml", tmp.path().display());
    let bad_bidi_home = format!("{}/bad\u{202E}home", tmp.path().display());
    let bad_ctrl_state = format!("{}/bad\x07state", tmp.path().display());

    let (ok_cc, cc_j, _, _) = run_cli(
        &repo_home,
        &home,
        &[("ANVIL_RS_HOME", rust_home_s)],
        &["--json", "web", "--config", &bad_control_cfg, "list"],
    );
    assert!(!ok_cc, "control char --config must fail closed: {cc_j}");
    assert_eq!(cc_j["ok"], false);
    assert!(
        cc_j["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("control_characters"),
        "--config control char error must name rejected target class: {cc_j}"
    );

    let (ok_bs, bs_j, _, _) = run_cli(
        &repo_home,
        &home,
        &[("ANVIL_RS_HOME", rust_home_s)],
        &[
            "--json",
            "web",
            "--settings-path",
            &bad_bidi_settings,
            "--host",
            "127.0.0.1",
            "--port",
            "0",
        ],
    );
    assert!(!ok_bs, "bidi char --settings-path must fail closed: {bs_j}");
    assert_eq!(bs_j["ok"], false);
    assert!(
        bs_j["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("control_characters"),
        "--settings-path bidi error must name rejected target class: {bs_j}"
    );

    let (ok_bh, bh_j, _, _) = run_cli(
        &repo_home,
        &home,
        &[("ANVIL_RS_HOME", &bad_bidi_home)],
        &["--json", "web", "list"],
    );
    assert!(!ok_bh, "bidi char ANVIL_RS_HOME must fail closed: {bh_j}");
    assert_eq!(bh_j["ok"], false);
    assert!(
        bh_j["error"]["message"]
            .as_str()
            .unwrap_or("")
            .to_ascii_lowercase()
            .contains("control"),
        "ANVIL_RS_HOME bidi error must name rejected control char class: {bh_j}"
    );

    let (ok_cs, cs_j, _, _) = run_cli(
        &repo_home,
        &home,
        &[
            ("ANVIL_RS_HOME", rust_home_s),
            ("ANVIL_RS_STATE_DIR", &bad_ctrl_state),
        ],
        &["--json", "web", "--host", "127.0.0.1", "--port", "0"],
    );
    assert!(
        !ok_cs,
        "control char ANVIL_RS_STATE_DIR must fail closed: {cs_j}"
    );
    assert_eq!(cs_j["ok"], false);

    // 3c. Non-directory ancestor for `--config` and `--settings-path` fails closed naming `non_directory`.
    let regular_blocker = tmp.path().join("regular-file-blocker");
    fs::write(&regular_blocker, b"not-a-dir").unwrap();
    let blocked_cfg = regular_blocker.join("sub").join("serve-catalog.json");
    let blocked_settings = regular_blocker.join("sub").join("web-settings.yaml");
    let (ok_nd_cfg, nd_cfg_j, _, _) = run_cli(
        &repo_home,
        &home,
        &[("ANVIL_RS_HOME", rust_home_s)],
        &[
            "--json",
            "web",
            "--config",
            blocked_cfg.to_str().unwrap(),
            "enroll",
        ],
    );
    assert!(
        !ok_nd_cfg,
        "non-directory ancestor --config must fail closed: {nd_cfg_j}"
    );
    assert!(
        nd_cfg_j["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("non_directory"),
        "non-directory ancestor error must name target class: {nd_cfg_j}"
    );
    let (ok_nd_set, nd_set_j, _, _) = run_cli(
        &repo_home,
        &home,
        &[("ANVIL_RS_HOME", rust_home_s)],
        &[
            "--json",
            "web",
            "--settings-path",
            blocked_settings.to_str().unwrap(),
            "--host",
            "127.0.0.1",
            "--port",
            "0",
        ],
    );
    assert!(
        !ok_nd_set,
        "non-directory ancestor --settings-path must fail closed: {nd_set_j}"
    );
    assert!(
        nd_set_j["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("non_directory"),
        "non-directory ancestor settings error must name target class: {nd_set_j}"
    );

    // 3d. Unix symlink target, parent, AND symlinked intermediate ancestor (with existing child subdir)
    //     for `--config`, `--settings-path`, and default `$ANVIL_RS_HOME` targets fail closed BEFORE mutation.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let decoy_dir = tmp.path().join("decoy-real");
        let decoy_sub = decoy_dir.join("existing-sub");
        fs::create_dir_all(&decoy_sub).unwrap();
        let decoy_file = decoy_dir.join("decoy.txt");
        fs::write(&decoy_file, b"untouched-decoy").unwrap();

        let sym_ancestor = tmp.path().join("sym-ancestor");
        symlink(&decoy_dir, &sym_ancestor).unwrap();
        let nested_cfg_via_sym_ancestor =
            sym_ancestor.join("existing-sub").join("serve-catalog.json");
        let nested_set_via_sym_ancestor =
            sym_ancestor.join("existing-sub").join("web-settings.yaml");

        let (ok_sa_cfg, sa_cfg_j, _, _) = run_cli(
            &repo_home,
            &home,
            &[("ANVIL_RS_HOME", rust_home_s)],
            &[
                "--json",
                "web",
                "--config",
                nested_cfg_via_sym_ancestor.to_str().unwrap(),
                "enroll",
            ],
        );
        assert!(
            !ok_sa_cfg,
            "symlinked intermediate ancestor --config must fail closed: {sa_cfg_j}"
        );
        assert!(
            sa_cfg_j["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("symlink"),
            "symlinked intermediate ancestor --config error must name symlink class: {sa_cfg_j}"
        );
        assert!(
            !decoy_sub.join("serve-catalog.json").exists(),
            "failed symlinked-ancestor enroll must not mutate decoy directory"
        );

        let (ok_sa_set, sa_set_j, _, _) = run_cli(
            &repo_home,
            &home,
            &[("ANVIL_RS_HOME", rust_home_s)],
            &[
                "--json",
                "web",
                "--settings-path",
                nested_set_via_sym_ancestor.to_str().unwrap(),
                "--host",
                "127.0.0.1",
                "--port",
                "0",
            ],
        );
        assert!(
            !ok_sa_set,
            "symlinked intermediate ancestor --settings-path must fail closed: {sa_set_j}"
        );
        assert!(
            sa_set_j["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("symlink"),
            "symlinked intermediate ancestor --settings-path error must name symlink class: {sa_set_j}"
        );

        // Symlinked default `$ANVIL_RS_HOME/web-settings.yaml` and `$ANVIL_RS_HOME/serve-catalog.json`.
        let sym_rust_home = tmp.path().join("sym-default-targets-home");
        fs::create_dir_all(&sym_rust_home).unwrap();
        symlink(&decoy_file, sym_rust_home.join("web-settings.yaml")).unwrap();
        let (ok_def_set, def_set_j, _, _) = run_cli(
            &repo_home,
            &home,
            &[("ANVIL_RS_HOME", sym_rust_home.to_str().unwrap())],
            &["--json", "web", "--host", "127.0.0.1", "--port", "0"],
        );
        assert!(
            !ok_def_set,
            "symlinked default web-settings.yaml must fail closed: {def_set_j}"
        );
        assert!(
            def_set_j["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("symlink"),
            "symlinked default web-settings.yaml error must name symlink class: {def_set_j}"
        );

        let sym_cat_home = tmp.path().join("sym-default-catalog-home");
        fs::create_dir_all(&sym_cat_home).unwrap();
        symlink(&decoy_file, sym_cat_home.join("serve-catalog.json")).unwrap();
        let (ok_def_cat, def_cat_j, _, _) = run_cli(
            &repo_home,
            &home,
            &[("ANVIL_RS_HOME", sym_cat_home.to_str().unwrap())],
            &["--json", "web", "enroll"],
        );
        assert!(
            !ok_def_cat,
            "symlinked default serve-catalog.json must fail closed: {def_cat_j}"
        );
        assert!(
            def_cat_j["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("symlink"),
            "symlinked default serve-catalog.json error must name symlink class: {def_cat_j}"
        );

        assert_eq!(
            fs::read(&decoy_file).unwrap(),
            b"untouched-decoy",
            "decoy symlink target must remain untouched across all rejected operations"
        );
    }

    // Confirm legitimate files remained completely unmutated by all AC3 negative tests.
    assert_eq!(
        fs::read(&expected_catalog).unwrap(),
        catalog_bytes_before_ac3
    );
    assert_eq!(
        fs::read(&expected_web_settings).unwrap(),
        settings_bytes_before_ac3
    );
}

fn http_get_custom_host(
    connect_port: u16,
    path: &str,
    host_header: &str,
    origin_header: Option<&str>,
) -> HttpResp {
    let mut stream = TcpStream::connect(("127.0.0.1", connect_port)).expect("connect 127.0.0.1");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: {host_header}\r\n");
    if let Some(origin) = origin_header {
        req.push_str(&format!("Origin: {origin}\r\n"));
    }
    req.push_str("Connection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header separator");
    let header_text = String::from_utf8_lossy(&raw[..sep]).into_owned();
    let status = header_text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .expect("HTTP status code");
    let body = decode_http_body(&header_text, &raw[sep + 4..]);
    HttpResp {
        status,
        headers: header_text,
        body,
    }
}

#[test]
fn serve_cli_tdd_v04_t002_opt_in_container_binding_public_port_origins_and_auth_fail_closed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let rust_home = tmp.path().join("rust-home");
    let browse_root = tmp.path().join("workspaces");
    let repo = browse_root.join("container-repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&rust_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let st = Command::new("git")
        .args(["init", "-q"])
        .current_dir(&repo)
        .status()
        .expect("git init");
    assert!(st.success());

    let rust_home_s = rust_home.to_str().unwrap();
    let browse_root_s = browse_root.to_str().unwrap();
    let base_env = [("ANVIL_RS_HOME", rust_home_s)];

    let (ok_init, init_j, _, err_init) = run_cli(
        &repo,
        &home,
        &base_env,
        &["--json", "init", "--name", "Container Repo"],
    );
    assert!(ok_init, "init failed: {init_j} / {err_init}");

    // --- AC1a: `anvil-rs web --host 0.0.0.0 --port 8780` WITHOUT `--allow-non-loopback` fails closed ---
    let (ok_no_opt, no_opt_j, _, _) = run_cli(
        &repo,
        &home,
        &base_env,
        &["--json", "web", "--host", "0.0.0.0", "--port", "8780"],
    );
    assert!(
        !ok_no_opt,
        "0.0.0.0 without --allow-non-loopback must fail closed: {no_opt_j}"
    );
    assert_eq!(no_opt_j["ok"], false);
    assert_eq!(no_opt_j["error"]["code"], "non_loopback_bind");

    // --- AC2b: Non-loopback startup WITHOUT explicit `--browse-root` fails closed before binding ---
    let (ok_no_browse, no_browse_j, _, _) = run_cli(
        &repo,
        &home,
        &base_env,
        &[
            "--json",
            "web",
            "--host",
            "0.0.0.0",
            "--port",
            "0",
            "--allow-non-loopback",
        ],
    );
    assert!(
        !ok_no_browse,
        "non-loopback without --browse-root must fail closed: {no_browse_j}"
    );
    assert_eq!(no_browse_j["ok"], false);
    assert_eq!(no_browse_j["error"]["code"], "invalid_server_config");
    assert!(
        no_browse_j["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("browse-root"),
        "missing browse-root error should explain requirement: {no_browse_j}"
    );

    // Non-existent / symlink `--browse-root` also fails closed before binding.
    let missing_browse = tmp.path().join("does-not-exist");
    let (ok_miss_br, miss_br_j, _, _) = run_cli(
        &repo,
        &home,
        &base_env,
        &[
            "--json",
            "web",
            "--host",
            "0.0.0.0",
            "--port",
            "0",
            "--allow-non-loopback",
            "--browse-root",
            missing_browse.to_str().unwrap(),
        ],
    );
    assert!(
        !ok_miss_br,
        "missing browse-root must fail closed: {miss_br_j}"
    );
    assert_eq!(miss_br_j["error"]["code"], "invalid_server_config");

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_browse = tmp.path().join("sym-workspaces");
        symlink(&browse_root, &sym_browse).unwrap();
        let (ok_sym_br, sym_br_j, _, _) = run_cli(
            &repo,
            &home,
            &base_env,
            &[
                "--json",
                "web",
                "--host",
                "0.0.0.0",
                "--port",
                "0",
                "--allow-non-loopback",
                "--browse-root",
                sym_browse.to_str().unwrap(),
            ],
        );
        assert!(
            !ok_sym_br,
            "symlink browse-root must fail closed: {sym_br_j}"
        );
        assert_eq!(sym_br_j["error"]["code"], "invalid_server_config");
    }

    // --- AC1b: `--allow-non-loopback --allow-writes` without configured auth (and unavailable
    //           `api-key` / `tailscale` modes until T009/T010) fail closed before binding ---
    let (ok_unauth_rw, unauth_rw_j, _, _) = run_cli(
        &repo,
        &home,
        &base_env,
        &[
            "--json",
            "web",
            "--host",
            "0.0.0.0",
            "--port",
            "0",
            "--allow-non-loopback",
            "--browse-root",
            browse_root_s,
            "--allow-writes",
            "--actor",
            "container-op",
        ],
    );
    assert!(
        !ok_unauth_rw,
        "writable non-loopback without auth mode must fail closed: {unauth_rw_j}"
    );
    assert_eq!(unauth_rw_j["error"]["code"], "invalid_server_config");

    for unavailable_mode in ["api-key", "tailscale"] {
        let (ok_unavail, unavail_j, _, _) = run_cli(
            &repo,
            &home,
            &base_env,
            &[
                "--json",
                "web",
                "--host",
                "0.0.0.0",
                "--port",
                "0",
                "--allow-non-loopback",
                "--browse-root",
                browse_root_s,
                "--allow-writes",
                "--actor",
                "container-op",
                "--auth-mode",
                unavailable_mode,
            ],
        );
        assert!(
            !ok_unavail,
            "unavailable auth mode {unavailable_mode} must refuse startup fail-closed: {unavail_j}"
        );
        assert_eq!(unavail_j["error"]["code"], "invalid_server_config");
    }

    // Invalid `--public-port 0`, wildcard `--allowed-origin`, and hostname `--host localhost`
    // fail closed even when `--allow-non-loopback` is set.
    let (ok_p0, p0_j, _, _) = run_cli(
        &repo,
        &home,
        &base_env,
        &[
            "--json",
            "web",
            "--host",
            "0.0.0.0",
            "--port",
            "0",
            "--allow-non-loopback",
            "--browse-root",
            browse_root_s,
            "--public-port",
            "0",
        ],
    );
    assert!(!ok_p0, "--public-port 0 must fail closed: {p0_j}");
    assert_eq!(p0_j["error"]["code"], "invalid_server_config");

    for bad_origin in [
        "*",
        "https://*.example.test",
        "http://anvil.example.test",
        "https://localhost:8443",
        "https://0.0.0.0:8443",
    ] {
        let (ok_bo, bo_j, _, _) = run_cli(
            &repo,
            &home,
            &base_env,
            &[
                "--json",
                "web",
                "--host",
                "0.0.0.0",
                "--port",
                "0",
                "--allow-non-loopback",
                "--browse-root",
                browse_root_s,
                "--allowed-origin",
                bad_origin,
            ],
        );
        assert!(
            !ok_bo,
            "disallowed --allowed-origin {bad_origin:?} must fail closed: {bo_j}"
        );
        assert_eq!(bo_j["error"]["code"], "invalid_server_config");
    }

    let (ok_lh, lh_j, _, _) = run_cli(
        &repo,
        &home,
        &base_env,
        &[
            "--json",
            "web",
            "--host",
            "localhost",
            "--port",
            "0",
            "--allow-non-loopback",
            "--browse-root",
            browse_root_s,
        ],
    );
    assert!(
        !ok_lh,
        "--host localhost must fail closed even with --allow-non-loopback: {lh_j}"
    );
    assert_eq!(lh_j["error"]["code"], "non_loopback_bind");

    // --- AC2a: Live opt-in non-loopback `0.0.0.0` server via env/flags with `--public-port` &
    //           `--allowed-origin`: configured origins succeed (200), wildcard/forged return 403 ---
    let (server, ready, _reader) = ServerGuard::spawn_with_env(
        &repo,
        &home,
        &[
            ("ANVIL_RS_HOME", rust_home_s),
            ("ANVIL_WEB_ALLOW_NON_LOOPBACK", "1"),
            ("ANVIL_WEB_PUBLIC_PORT", "18780"),
            ("ANVIL_WEB_BROWSE_ROOT", browse_root_s),
        ],
        &[
            "--json",
            "web",
            "--host",
            "0.0.0.0",
            "--port",
            "0",
            "--allowed-origin",
            "https://anvil.example.test",
            "--allowed-origin",
            "https://proxy.example.test:8443",
        ],
    );
    assert_eq!(ready["ok"], true);
    assert_eq!(ready["data"]["host"], "0.0.0.0");
    assert_eq!(ready["data"]["allow_non_loopback"], true);
    assert_eq!(ready["data"]["public_port"], 18780);
    assert_eq!(ready["data"]["auth_mode"], "none");
    assert_eq!(ready["data"]["browse_root"], browse_root_s);
    let bound_port = u16::try_from(ready["data"]["port"].as_u64().expect("port")).unwrap();
    assert_ne!(bound_port, 18780);

    // Valid remapped public loopback Host + Origin -> 200.
    let ok_pub = http_get_custom_host(
        bound_port,
        "/api/v2/catalog",
        "127.0.0.1:18780",
        Some("http://127.0.0.1:18780"),
    );
    assert_eq!(
        ok_pub.status, 200,
        "remapped public port Host/Origin must succeed: {}",
        ok_pub.headers
    );

    // Valid actual bound container port Host + Origin -> 200.
    let bound_host = format!("127.0.0.1:{bound_port}");
    let bound_origin = format!("http://127.0.0.1:{bound_port}");
    let ok_bound = http_get_custom_host(
        bound_port,
        "/api/v2/catalog",
        &bound_host,
        Some(&bound_origin),
    );
    assert_eq!(
        ok_bound.status, 200,
        "actual bound loopback Host/Origin must succeed: {}",
        ok_bound.headers
    );

    // Valid configured HTTPS reverse-proxy Host + Origin -> 200.
    let ok_https = http_get_custom_host(
        bound_port,
        "/api/v2/catalog",
        "anvil.example.test",
        Some("https://anvil.example.test"),
    );
    assert_eq!(
        ok_https.status, 200,
        "configured HTTPS origin must succeed: {}",
        ok_https.headers
    );

    let ok_https_port = http_get_custom_host(
        bound_port,
        "/api/v2/catalog",
        "proxy.example.test:8443",
        Some("https://proxy.example.test:8443"),
    );
    assert_eq!(
        ok_https_port.status, 200,
        "configured HTTPS origin with port must succeed: {}",
        ok_https_port.headers
    );

    // Wildcard, forged, wrong-port, wrong-scheme, and mismatched Host/Origin -> 403.
    let forbidden_cases: Vec<(&str, &str, Option<&str>)> = vec![
        ("wildcard Host", "*", None),
        ("wildcard Origin", "anvil.example.test", Some("*")),
        (
            "wildcard subdomain Origin",
            "anvil.example.test",
            Some("https://*.example.test"),
        ),
        (
            "forged Host",
            "evil.example.test",
            Some("https://evil.example.test"),
        ),
        (
            "forged subdomain",
            "sub.anvil.example.test",
            Some("https://sub.anvil.example.test"),
        ),
        ("unspecified 0.0.0.0 Host", "0.0.0.0:18780", None),
        (
            "localhost Host",
            "localhost:18780",
            Some("http://localhost:18780"),
        ),
        (
            "unconfigured loopback port",
            "127.0.0.1:19999",
            Some("http://127.0.0.1:19999"),
        ),
        (
            "cross-port Origin/Host mismatch",
            "127.0.0.1:18780",
            Some(bound_origin.as_str()),
        ),
        (
            "wrong scheme https on loopback",
            "127.0.0.1:18780",
            Some("https://127.0.0.1:18780"),
        ),
        (
            "wrong scheme http on https origin",
            "anvil.example.test",
            Some("http://anvil.example.test"),
        ),
        ("null Origin", "anvil.example.test", Some("null")),
    ];
    for (case_label, host_hdr, origin_hdr) in forbidden_cases {
        let resp = http_get_custom_host(bound_port, "/api/v2/catalog", host_hdr, origin_hdr);
        assert_eq!(
            resp.status,
            403,
            "case {case_label:?} (Host={host_hdr:?}, Origin={origin_hdr:?}) must return 403, got {} ({})",
            resp.status,
            String::from_utf8_lossy(&resp.body)
        );
    }

    let exit_status = server.terminate_gracefully();
    #[cfg(unix)]
    assert!(
        exit_status.success(),
        "container-bound server must drain cleanly on SIGTERM: {exit_status:?}"
    );
    #[cfg(not(unix))]
    let _ = exit_status;
}

fn http_request_custom(
    connect_port: u16,
    method: &str,
    path: &str,
    host_header: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&str>,
) -> HttpResp {
    let mut stream = TcpStream::connect(("127.0.0.1", connect_port)).expect("connect 127.0.0.1");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host_header}\r\n");
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = body {
        req.push_str("Content-Type: application/json\r\n");
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("Connection: close\r\n\r\n");
    if let Some(b) = body {
        req.push_str(b);
    }
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header separator");
    let header_text = String::from_utf8_lossy(&raw[..sep]).into_owned();
    let status = header_text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .expect("HTTP status code");
    let resp_body = decode_http_body(&header_text, &raw[sep + 4..]);
    HttpResp {
        status,
        headers: header_text,
        body: resp_body,
    }
}

#[test]
fn serve_cli_tdd_v04_t009_container_bearer_auth_file_env_zero_leak_and_writes() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let rust_home = tmp.path().join("rust-home");
    let browse_root = tmp.path().join("workspaces");
    let repo = browse_root.join("authed-repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&rust_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let st = Command::new("git")
        .args(["init", "-q"])
        .current_dir(&repo)
        .status()
        .expect("git init");
    assert!(st.success());

    let rust_home_s = rust_home.to_str().unwrap();
    let browse_root_s = browse_root.to_str().unwrap();
    let base_env = [("ANVIL_RS_HOME", rust_home_s)];

    let (ok_init, init_j, _, err_init) = run_cli(
        &repo,
        &home,
        &base_env,
        &["--json", "init", "--name", "Authed Repo"],
    );
    assert!(ok_init, "init failed: {init_j} / {err_init}");

    let bearer_key = "anvil-cli-t009-bearer-secret-a1b2c3d4e5f6";
    let key_file = tmp.path().join("anvil-web.key");
    fs::write(&key_file, format!("{bearer_key}\n")).unwrap();
    let key_file_s = key_file.to_str().unwrap();

    // 1. Fail-closed startup checks: wide permissions, conflicting flags, mode mismatch, missing env.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o644)).unwrap();
        let (ok_wide, wide_j, _, wide_err) = run_cli(
            &repo,
            &home,
            &base_env,
            &[
                "--json",
                "web",
                "--host",
                "0.0.0.0",
                "--port",
                "0",
                "--allow-non-loopback",
                "--browse-root",
                browse_root_s,
                "--allow-writes",
                "--actor",
                "container-op",
                "--api-key-file",
                key_file_s,
            ],
        );
        assert!(!ok_wide, "0644 api-key-file must fail closed: {wide_j}");
        assert_eq!(wide_j["error"]["code"], "invalid_server_config");
        assert!(!wide_j.to_string().contains(bearer_key));
        assert!(!wide_err.contains(bearer_key));
        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let (ok_both, both_j, _, _) = run_cli(
        &repo,
        &home,
        &base_env,
        &[
            "--json",
            "web",
            "--host",
            "0.0.0.0",
            "--port",
            "0",
            "--allow-non-loopback",
            "--browse-root",
            browse_root_s,
            "--api-key-file",
            key_file_s,
            "--api-key-env",
            "ANVIL_WEB_API_KEY",
        ],
    );
    assert!(
        !ok_both,
        "both --api-key-file and --api-key-env must fail closed: {both_j}"
    );
    assert_eq!(both_j["error"]["code"], "invalid_server_config");

    let (ok_none_mix, none_mix_j, _, _) = run_cli(
        &repo,
        &home,
        &base_env,
        &[
            "--json",
            "web",
            "--host",
            "0.0.0.0",
            "--port",
            "0",
            "--allow-non-loopback",
            "--browse-root",
            browse_root_s,
            "--auth-mode",
            "none",
            "--api-key-file",
            key_file_s,
        ],
    );
    assert!(
        !ok_none_mix,
        "--auth-mode none + --api-key-file must fail closed: {none_mix_j}"
    );
    assert_eq!(none_mix_j["error"]["code"], "invalid_server_config");

    // 2. Live writable container server using `--api-key-file` + `--public-port 18780`.
    let (mut server, ready, _reader) = ServerGuard::spawn_with_env(
        &repo,
        &home,
        &[
            ("ANVIL_RS_HOME", rust_home_s),
            ("ANVIL_WEB_ALLOW_NON_LOOPBACK", "1"),
            ("ANVIL_WEB_PUBLIC_PORT", "18780"),
            ("ANVIL_WEB_BROWSE_ROOT", browse_root_s),
            ("ANVIL_WEB_API_KEY_FILE", key_file_s),
        ],
        &[
            "--json",
            "web",
            "--host",
            "0.0.0.0",
            "--port",
            "0",
            "--allow-writes",
            "--actor",
            "container-op",
        ],
    );
    assert_eq!(ready["ok"], true);
    assert_eq!(ready["data"]["host"], "0.0.0.0");
    assert_eq!(ready["data"]["public_port"], 18780);
    assert_eq!(ready["data"]["auth_mode"], "api-key");
    assert_eq!(ready["data"]["allow_writes"], true);
    assert!(
        !ready.to_string().contains(bearer_key),
        "AC2: readiness stdout JSON must contain 0 literal bearer tokens"
    );
    let bound_port = u16::try_from(ready["data"]["port"].as_u64().expect("port")).unwrap();
    let valid_auth = format!("Bearer {bearer_key}");

    // AC1: Missing/wrong token -> 401; forged Host -> 403; valid remapped Host + Bearer -> 200.
    let miss_cat = http_request_custom(
        bound_port,
        "GET",
        "/api/v2/catalog",
        "127.0.0.1:18780",
        &[],
        None,
    );
    assert_eq!(miss_cat.status, 401);
    let bad_cat = http_request_custom(
        bound_port,
        "GET",
        "/api/v2/catalog",
        "127.0.0.1:18780",
        &[("Authorization", "Bearer wrong-token-1111111111111111")],
        None,
    );
    assert_eq!(bad_cat.status, 401);
    let forged_cat = http_request_custom(
        bound_port,
        "GET",
        "/api/v2/catalog",
        "evil.example.test",
        &[("Authorization", &valid_auth)],
        None,
    );
    assert_eq!(forged_cat.status, 403);
    let ok_cat = http_request_custom(
        bound_port,
        "GET",
        "/api/v2/catalog",
        "127.0.0.1:18780",
        &[("Authorization", &valid_auth)],
        None,
    );
    assert_eq!(ok_cat.status, 200);
    let cat_j: Value = serde_json::from_slice(&ok_cat.body).unwrap();
    let csrf = cat_j["csrf_token"].as_str().expect("csrf_token");

    // AC2: `GET /api/v2/host` succeeds with valid Bearer and leaks 0 literal bearer token strings.
    let ok_host = http_request_custom(
        bound_port,
        "GET",
        "/api/v2/host",
        "127.0.0.1:18780",
        &[("Authorization", &valid_auth)],
        None,
    );
    assert_eq!(ok_host.status, 200);
    assert!(
        !String::from_utf8_lossy(&ok_host.body).contains(bearer_key),
        "AC2: GET /api/v2/host must contain 0 literal bearer token strings"
    );

    // AC3: Unauthenticated write -> 401 + zero mutation; authenticated preview+confirm -> 200.
    let repo_id = ready["data"]["repositories"][0]["id"]
        .as_str()
        .expect("enrolled repository");
    let create_path = format!("/api/v2/repositories/{repo_id}/prds/create");
    let preview_body = r#"{"prd_id":"auth-v2","title":"Authenticated write","summary":"Save the approved change."}"#;
    let unauth_prev = http_request_custom(
        bound_port,
        "POST",
        &format!("{create_path}/preview"),
        "127.0.0.1:18780",
        &[("Origin", "http://127.0.0.1:18780"), ("X-Anvil-CSRF", csrf)],
        Some(preview_body),
    );
    assert_eq!(unauth_prev.status, 401);
    assert!(!rust_home.join("web-settings.yaml").exists());

    let ok_prev = http_request_custom(
        bound_port,
        "POST",
        &format!("{create_path}/preview"),
        "127.0.0.1:18780",
        &[
            ("Origin", "http://127.0.0.1:18780"),
            ("Authorization", &valid_auth),
            ("X-Anvil-CSRF", csrf),
        ],
        Some(preview_body),
    );
    assert_eq!(ok_prev.status, 200);
    let prev_j: Value = serde_json::from_slice(&ok_prev.body).unwrap();
    let preview_id = prev_j["preview_id"].as_str().expect("preview_id");
    let confirm_body = serde_json::json!({
        "preview_id": preview_id,
        "confirmed": true
    })
    .to_string();
    let ok_conf = http_request_custom(
        bound_port,
        "POST",
        &format!("{create_path}/confirm"),
        "127.0.0.1:18780",
        &[
            ("Origin", "http://127.0.0.1:18780"),
            ("Authorization", &valid_auth),
            ("X-Anvil-CSRF", csrf),
        ],
        Some(&confirm_body),
    );
    assert_eq!(ok_conf.status, 200);
    let created: Value = serde_json::from_slice(&ok_conf.body).unwrap();
    assert_eq!(created["prd_id"], "PRD-auth-v2");

    // Capture stderr after graceful shutdown and assert 0 literal bearer token strings.
    let stderr_handle = server.child.stderr.take().expect("stderr");
    let exit_status = server.terminate_gracefully();
    #[cfg(unix)]
    assert!(exit_status.success());
    #[cfg(not(unix))]
    let _ = exit_status;
    let mut stderr_text = String::new();
    BufReader::new(stderr_handle)
        .read_to_string(&mut stderr_text)
        .unwrap();
    assert!(
        !stderr_text.contains(bearer_key),
        "AC2: stderr must contain 0 literal bearer token strings"
    );

    // 3. Also verify environment-variable key loading (`--auth-mode api-key` + `ANVIL_WEB_API_KEY`).
    let env_key = "anvil-env-t009-bearer-secret-998877665544";
    let (env_server, env_ready, _env_reader) = ServerGuard::spawn_with_env(
        &repo,
        &home,
        &[
            ("ANVIL_RS_HOME", rust_home_s),
            ("ANVIL_WEB_ALLOW_NON_LOOPBACK", "1"),
            ("ANVIL_WEB_BROWSE_ROOT", browse_root_s),
            ("ANVIL_WEB_AUTH_MODE", "api-key"),
            ("ANVIL_WEB_API_KEY", env_key),
        ],
        &[
            "--json",
            "web",
            "--host",
            "0.0.0.0",
            "--port",
            "0",
            "--public-port",
            "18780",
        ],
    );
    assert_eq!(env_ready["data"]["auth_mode"], "api-key");
    assert!(!env_ready.to_string().contains(env_key));
    let env_port = u16::try_from(env_ready["data"]["port"].as_u64().expect("port")).unwrap();
    let ok_env_host = http_request_custom(
        env_port,
        "GET",
        "/api/v2/host",
        "127.0.0.1:18780",
        &[("Authorization", &format!("Bearer {env_key}"))],
        None,
    );
    assert_eq!(ok_env_host.status, 200);
    assert!(!String::from_utf8_lossy(&ok_env_host.body).contains(env_key));
    let env_exit = env_server.terminate_gracefully();
    #[cfg(unix)]
    assert!(env_exit.success());
    #[cfg(not(unix))]
    let _ = env_exit;
}

#[test]
fn serve_cli_tdd_v04_t010_tailscale_serve_cli_startup_guards_trusted_ingress_and_tagged_clients() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let rust_home = tmp.path().join("rust-home");
    let browse_root = tmp.path().join("workspaces");
    let repo = browse_root.join("ts-repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&rust_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let st = Command::new("git")
        .args(["init", "-q"])
        .current_dir(&repo)
        .status()
        .expect("git init");
    assert!(st.success());

    let rust_home_s = rust_home.to_str().unwrap();
    let browse_root_s = browse_root.to_str().unwrap();
    let base_env = [("ANVIL_RS_HOME", rust_home_s)];

    let (ok_init, init_j, _, err_init) = run_cli(
        &repo,
        &home,
        &base_env,
        &["--json", "init", "--name", "Tailscale Repo"],
    );
    assert!(ok_init, "init failed: {init_j} / {err_init}");

    // 1. Fail-closed CLI startup checks for incomplete/unsafe Tailscale configs.
    let bad_cli_cases: Vec<(&str, Vec<&str>)> = vec![
        (
            "missing trusted-proxy-ip",
            vec![
                "--json",
                "web",
                "--host",
                "0.0.0.0",
                "--port",
                "0",
                "--allow-non-loopback",
                "--browse-root",
                browse_root_s,
                "--auth-mode",
                "tailscale",
                "--allowed-origin",
                "https://anvil.example.ts.net",
                "--tailscale-allowed-user",
                "alice@example.test",
            ],
        ),
        (
            "missing allowed-origin",
            vec![
                "--json",
                "web",
                "--host",
                "0.0.0.0",
                "--port",
                "0",
                "--allow-non-loopback",
                "--browse-root",
                browse_root_s,
                "--auth-mode",
                "tailscale",
                "--trusted-proxy-ip",
                "127.0.0.1",
                "--tailscale-allowed-user",
                "alice@example.test",
            ],
        ),
        (
            "wildcard tailscale-allowed-user",
            vec![
                "--json",
                "web",
                "--host",
                "0.0.0.0",
                "--port",
                "0",
                "--allow-non-loopback",
                "--browse-root",
                browse_root_s,
                "--auth-mode",
                "tailscale",
                "--allowed-origin",
                "https://anvil.example.ts.net",
                "--trusted-proxy-ip",
                "127.0.0.1",
                "--tailscale-allowed-user",
                "*",
            ],
        ),
        (
            "tag:ci in tailscale-allowed-user",
            vec![
                "--json",
                "web",
                "--host",
                "0.0.0.0",
                "--port",
                "0",
                "--allow-non-loopback",
                "--browse-root",
                browse_root_s,
                "--auth-mode",
                "tailscale",
                "--allowed-origin",
                "https://anvil.example.ts.net",
                "--trusted-proxy-ip",
                "127.0.0.1",
                "--tailscale-allowed-user",
                "tag:ci",
            ],
        ),
        (
            "unspecified 0.0.0.0 trusted-proxy-ip",
            vec![
                "--json",
                "web",
                "--host",
                "0.0.0.0",
                "--port",
                "0",
                "--allow-non-loopback",
                "--browse-root",
                browse_root_s,
                "--auth-mode",
                "tailscale",
                "--allowed-origin",
                "https://anvil.example.ts.net",
                "--trusted-proxy-ip",
                "0.0.0.0",
                "--tailscale-allowed-user",
                "alice@example.test",
            ],
        ),
    ];
    for (label, argv) in bad_cli_cases {
        let (ok, j, _, _) = run_cli(&repo, &home, &base_env, &argv);
        assert!(!ok, "Tailscale CLI guard {label:?} must fail closed: {j}");
        assert_eq!(j["error"]["code"], "invalid_server_config");
    }

    // 2. Live writable Tailscale Serve server trusting `127.0.0.1` ingress for `alice@example.test`.
    let (server, ready, _reader) = ServerGuard::spawn_with_env(
        &repo,
        &home,
        &[
            ("ANVIL_RS_HOME", rust_home_s),
            ("ANVIL_WEB_ALLOW_NON_LOOPBACK", "1"),
            ("ANVIL_WEB_BROWSE_ROOT", browse_root_s),
            ("ANVIL_WEB_AUTH_MODE", "tailscale"),
            (
                "ANVIL_WEB_TAILSCALE_ALLOWED_USERS",
                "alice@example.test,carol@example.test",
            ),
            ("ANVIL_WEB_TRUSTED_PROXY_IPS", "127.0.0.1"),
        ],
        &[
            "--json",
            "web",
            "--host",
            "0.0.0.0",
            "--port",
            "0",
            "--allow-writes",
            "--actor",
            "ts-operator",
            "--allowed-origin",
            "https://anvil.example.ts.net",
        ],
    );
    assert_eq!(ready["ok"], true);
    assert_eq!(ready["data"]["auth_mode"], "tailscale");
    assert_eq!(ready["data"]["allow_writes"], true);
    let port = u16::try_from(ready["data"]["port"].as_u64().expect("port")).unwrap();

    // Absent identity (tagged device) -> 401; denied user -> 403; direct loopback Host bypass -> 403.
    let miss = http_request_custom(
        port,
        "GET",
        "/api/v2/catalog",
        "anvil.example.ts.net",
        &[],
        None,
    );
    assert_eq!(miss.status, 401);
    let denied = http_request_custom(
        port,
        "GET",
        "/api/v2/catalog",
        "anvil.example.ts.net",
        &[("Tailscale-User-Login", "bob@example.test")],
        None,
    );
    assert_eq!(denied.status, 403);
    let direct_host = format!("127.0.0.1:{port}");
    let bypass = http_request_custom(
        port,
        "GET",
        "/api/v2/catalog",
        &direct_host,
        &[("Tailscale-User-Login", "alice@example.test")],
        None,
    );
    assert_eq!(bypass.status, 403);

    // Allowed identity via trusted ingress succeeds on read + confirmed write.
    let ok_cat = http_request_custom(
        port,
        "GET",
        "/api/v2/catalog",
        "anvil.example.ts.net",
        &[("Tailscale-User-Login", "carol@example.test")],
        None,
    );
    assert_eq!(ok_cat.status, 200);
    let cat_j: Value = serde_json::from_slice(&ok_cat.body).unwrap();
    let csrf = cat_j["csrf_token"].as_str().expect("csrf");

    let repo_id = ready["data"]["repositories"][0]["id"]
        .as_str()
        .expect("enrolled repository");
    let create_path = format!("/api/v2/repositories/{repo_id}/prds/create");
    let preview_body = r#"{"prd_id":"auth-v2","title":"Authenticated write","summary":"Save the approved change."}"#;
    let prev = http_request_custom(
        port,
        "POST",
        &format!("{create_path}/preview"),
        "anvil.example.ts.net",
        &[
            ("Origin", "https://anvil.example.ts.net"),
            ("Tailscale-User-Login", "alice@example.test"),
            ("X-Anvil-CSRF", csrf),
        ],
        Some(preview_body),
    );
    assert_eq!(prev.status, 200);
    let prev_j: Value = serde_json::from_slice(&prev.body).unwrap();
    let preview_id = prev_j["preview_id"].as_str().expect("preview_id");
    let conf_body = serde_json::json!({
        "preview_id": preview_id,
        "confirmed": true
    })
    .to_string();
    let conf = http_request_custom(
        port,
        "POST",
        &format!("{create_path}/confirm"),
        "anvil.example.ts.net",
        &[
            ("Origin", "https://anvil.example.ts.net"),
            ("Tailscale-User-Login", "alice@example.test"),
            ("X-Anvil-CSRF", csrf),
        ],
        Some(&conf_body),
    );
    assert_eq!(conf.status, 200);
    let created: Value = serde_json::from_slice(&conf.body).unwrap();
    assert_eq!(created["prd_id"], "PRD-auth-v2");
    let server_exit = server.terminate_gracefully();
    #[cfg(unix)]
    assert!(server_exit.success());
    #[cfg(not(unix))]
    let _ = server_exit;

    // 3. Live TCP peer exclusion: configure trusted proxy IP as `192.0.2.10` so connections from
    //    `127.0.0.1` are untrusted direct ingress and MUST return 403 even with a forged identity header!
    let (server2, ready2, _reader2) = ServerGuard::spawn_with_env(
        &repo,
        &home,
        &[
            ("ANVIL_RS_HOME", rust_home_s),
            ("ANVIL_WEB_ALLOW_NON_LOOPBACK", "1"),
            ("ANVIL_WEB_BROWSE_ROOT", browse_root_s),
            ("ANVIL_WEB_AUTH_MODE", "tailscale"),
            ("ANVIL_WEB_TAILSCALE_ALLOWED_USERS", "alice@example.test"),
            ("ANVIL_WEB_TRUSTED_PROXY_IPS", "192.0.2.10"),
        ],
        &[
            "--json",
            "web",
            "--host",
            "0.0.0.0",
            "--port",
            "0",
            "--allowed-origin",
            "https://anvil.example.ts.net",
        ],
    );
    let port2 = u16::try_from(ready2["data"]["port"].as_u64().expect("port2")).unwrap();
    let untrusted_resp = http_request_custom(
        port2,
        "GET",
        "/api/v2/catalog",
        "anvil.example.ts.net",
        &[("Tailscale-User-Login", "alice@example.test")],
        None,
    );
    assert_eq!(
        untrusted_resp.status, 403,
        "untrusted TCP peer must receive 403 even with valid Host and forged Tailscale-User-Login"
    );
    let server2_exit = server2.terminate_gracefully();
    #[cfg(unix)]
    assert!(server2_exit.success());
    #[cfg(not(unix))]
    let _ = server2_exit;
}

#[test]
fn serve_cli_tdd_v04_t012_healthz_endpoint_and_builtin_healthcheck_probe_without_credentials() {
    use std::net::TcpListener;

    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let rust_home = tmp.path().join("rust-home");
    let browse_root = tmp.path().join("workspaces");
    let repo = browse_root.join("health-repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&rust_home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let st = Command::new("git")
        .args(["init", "-q"])
        .current_dir(&repo)
        .status()
        .expect("git init");
    assert!(st.success());

    let rust_home_s = rust_home.to_str().unwrap();
    let browse_root_s = browse_root.to_str().unwrap();
    let base_env = [("ANVIL_RS_HOME", rust_home_s)];

    let (ok_init, init_j, _, err_init) = run_cli(
        &repo,
        &home,
        &base_env,
        &["--json", "init", "--name", "Health Repo"],
    );
    assert!(ok_init, "init failed: {init_j} / {err_init}");

    // 1. Launch an authenticated (`api-key`) writable container server and prove `anvil-rs web healthcheck`
    //    succeeds with exit 0 + bounded path-free JSON while carrying ZERO application credentials.
    let api_key = "anvil-t012-healthcheck-secret-0123456789";
    let (server, ready, _reader) = ServerGuard::spawn_with_env(
        &repo,
        &home,
        &[
            ("ANVIL_RS_HOME", rust_home_s),
            ("ANVIL_WEB_ALLOW_NON_LOOPBACK", "1"),
            ("ANVIL_WEB_BROWSE_ROOT", browse_root_s),
            ("ANVIL_WEB_AUTH_MODE", "api-key"),
            ("ANVIL_WEB_API_KEY", api_key),
        ],
        &[
            "--json",
            "web",
            "--host",
            "0.0.0.0",
            "--port",
            "0",
            "--allow-writes",
            "--actor",
            "health-op",
        ],
    );
    assert_eq!(ready["data"]["endpoints"]["healthz"], "/api/v2/healthz");
    let port = u16::try_from(ready["data"]["port"].as_u64().expect("port")).unwrap();
    let port_s = port.to_string();

    // Direct GET /api/v2/healthz returns minimal path-free, secret-free JSON without credentials.
    let raw_hz = http_get(port, "/api/v2/healthz");
    assert_eq!(raw_hz.status, 200);
    let raw_hz_text = String::from_utf8_lossy(&raw_hz.body);
    assert!(!raw_hz_text.contains(api_key));
    assert!(!raw_hz_text.contains(rust_home_s));
    assert!(!raw_hz_text.contains(browse_root_s));
    let hz_j: Value = serde_json::from_slice(&raw_hz.body).unwrap();
    assert_eq!(hz_j["status"], "ok");
    assert!(hz_j["version"].as_str().is_some_and(|v| !v.is_empty()));
    assert!(hz_j["uptime_ms"].as_u64().is_some());
    assert_eq!(hz_j["writable"], true);
    assert_eq!(hz_j["enrolled_repos"], 1);

    // Built-in `anvil-rs --json web healthcheck --port <port>` exits 0 without ANVIL_WEB_API_KEY in env.
    let (ok_hc, hc_j, hc_out, hc_err) = run_cli(
        &repo,
        &home,
        &[],
        &[
            "--json",
            "web",
            "healthcheck",
            "--port",
            &port_s,
            "--timeout-ms",
            "2000",
        ],
    );
    assert!(
        ok_hc,
        "healthcheck must exit 0 against live server: {hc_j} / {hc_err}"
    );
    assert_eq!(hc_j["ok"], true);
    assert_eq!(hc_j["data"]["healthy"], true);
    assert_eq!(hc_j["data"]["status"], "ok");
    assert_eq!(hc_j["data"]["http_status"], 200);
    assert_eq!(hc_j["data"]["port"], port);
    assert_eq!(hc_j["data"]["writable"], true);
    assert_eq!(hc_j["data"]["enrolled_repos"], 1);
    assert!(!hc_out.contains(api_key));
    assert!(!hc_out.contains(rust_home_s));

    // Also works via `ANVIL_WEB_PORT` env var without passing `--port`.
    let (ok_env_hc, env_hc_j, _, env_hc_err) = run_cli(
        &repo,
        &home,
        &[("ANVIL_WEB_PORT", &port_s)],
        &["--json", "web", "healthcheck"],
    );
    assert!(
        ok_env_hc,
        "ANVIL_WEB_PORT healthcheck failed: {env_hc_j} / {env_hc_err}"
    );
    assert_eq!(env_hc_j["data"]["healthy"], true);

    // Stop server and verify `healthcheck` exits non-zero promptly against stopped server.
    let server_exit = server.terminate_gracefully();
    #[cfg(unix)]
    assert!(server_exit.success());
    #[cfg(not(unix))]
    let _ = server_exit;
    let stop_start = Instant::now();
    let (ok_down, down_j, _, _) = run_cli(
        &repo,
        &home,
        &[],
        &[
            "--json",
            "web",
            "healthcheck",
            "--port",
            &port_s,
            "--timeout-ms",
            "1000",
        ],
    );
    assert!(
        !ok_down,
        "healthcheck against stopped server must exit non-zero: {down_j}"
    );
    assert_eq!(down_j["ok"], false);
    assert!(stop_start.elapsed() < Duration::from_secs(2));

    // 2. Tailscale Serve mode also exposes `/api/v2/healthz` locally so `healthcheck` exits 0 without identity headers.
    let (ts_server, ts_ready, _ts_reader) = ServerGuard::spawn_with_env(
        &repo,
        &home,
        &[
            ("ANVIL_RS_HOME", rust_home_s),
            ("ANVIL_WEB_ALLOW_NON_LOOPBACK", "1"),
            ("ANVIL_WEB_BROWSE_ROOT", browse_root_s),
            ("ANVIL_WEB_AUTH_MODE", "tailscale"),
            ("ANVIL_WEB_TAILSCALE_ALLOWED_USERS", "alice@example.test"),
            ("ANVIL_WEB_TRUSTED_PROXY_IPS", "192.0.2.10"),
        ],
        &[
            "--json",
            "web",
            "--host",
            "0.0.0.0",
            "--port",
            "0",
            "--allowed-origin",
            "https://anvil.example.ts.net",
        ],
    );
    let ts_port = u16::try_from(ts_ready["data"]["port"].as_u64().expect("ts port")).unwrap();
    let ts_port_s = ts_port.to_string();
    let (ok_ts_hc, ts_hc_j, _, ts_hc_err) = run_cli(
        &repo,
        &home,
        &[],
        &["--json", "web", "healthcheck", "--port", &ts_port_s],
    );
    assert!(
        ok_ts_hc,
        "healthcheck must succeed in Tailscale mode too: {ts_hc_j} / {ts_hc_err}"
    );
    assert_eq!(ts_hc_j["data"]["healthy"], true);
    let ts_exit = ts_server.terminate_gracefully();
    #[cfg(unix)]
    assert!(ts_exit.success());
    #[cfg(not(unix))]
    let _ = ts_exit;

    // 3. Non-200 HTTP response (503) fails closed with non-zero exit.
    let err_listener = TcpListener::bind("127.0.0.1:0").expect("bind 503 mock");
    let err_port = err_listener.local_addr().unwrap().port();
    let err_handle = std::thread::spawn(move || {
        if let Ok((mut s, _)) = err_listener.accept() {
            let mut req_buf = [0u8; 512];
            #[allow(
                clippy::let_underscore_must_use,
                reason = "mock 503 server ignores client request bytes before sending fixed response"
            )]
            let _ = s.read(&mut req_buf);
            #[allow(
                clippy::let_underscore_must_use,
                reason = "mock 503 server write may fail if client closes early; client asserts exit status"
            )]
            let _ = s.write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{\"status\":\"unhealthy\"}",
            );
        }
    });
    let (ok_503, j_503, _, _) = run_cli(
        &repo,
        &home,
        &[],
        &[
            "--json",
            "web",
            "healthcheck",
            "--port",
            &err_port.to_string(),
            "--timeout-ms",
            "1000",
        ],
    );
    #[allow(
        clippy::let_underscore_must_use,
        reason = "reap mock 503 listener thread after healthcheck finishes"
    )]
    let _ = err_handle.join();
    assert!(!ok_503, "non-200 healthz must exit non-zero: {j_503}");
    assert_eq!(j_503["ok"], false);

    // 4. Stalling tarpit server times out strictly within configured `--timeout-ms`.
    let slow_listener = TcpListener::bind("127.0.0.1:0").expect("bind tarpit mock");
    let slow_port = slow_listener.local_addr().unwrap().port();
    let slow_handle = std::thread::spawn(move || {
        if let Ok((_s, _)) = slow_listener.accept() {
            std::thread::sleep(Duration::from_millis(800));
        }
    });
    let t0 = Instant::now();
    let (ok_slow, j_slow, _, _) = run_cli(
        &repo,
        &home,
        &[],
        &[
            "--json",
            "web",
            "healthcheck",
            "--port",
            &slow_port.to_string(),
            "--timeout-ms",
            "200",
        ],
    );
    let elapsed = t0.elapsed();
    #[allow(
        clippy::let_underscore_must_use,
        reason = "reap mock tarpit listener thread after healthcheck timeout"
    )]
    let _ = slow_handle.join();
    assert!(!ok_slow, "stalling server must time out non-zero: {j_slow}");
    assert_eq!(j_slow["ok"], false);
    assert!(
        elapsed < Duration::from_millis(1200),
        "healthcheck must abort promptly within timeout budget, took {elapsed:?}"
    );

    // 5. Crafted near-usize::MAX chunked transfer-encoding size fails closed cleanly without overflow/panic.
    let overflow_listener = TcpListener::bind("127.0.0.1:0").expect("bind chunk overflow mock");
    let overflow_port = overflow_listener.local_addr().unwrap().port();
    let overflow_handle = std::thread::spawn(move || {
        if let Ok((mut s, _)) = overflow_listener.accept() {
            let mut req_buf = [0u8; 512];
            #[allow(
                clippy::let_underscore_must_use,
                reason = "mock overflow server ignores client request bytes before sending crafted chunk"
            )]
            let _ = s.read(&mut req_buf);
            // Send a valid first chunk (`1\r\na\r\n`, advancing `pos` to 6) followed by
            // `usize::MAX - 6 - 1` so `pos + len == usize::MAX - 1` and unchecked `end + 2` would overflow.
            let near_max = usize::MAX - 7;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n1\r\na\r\n{near_max:x}\r\n"
            );
            #[allow(
                clippy::let_underscore_must_use,
                reason = "mock overflow server write may fail if client aborts early; client asserts exit status"
            )]
            let _ = s.write_all(resp.as_bytes());
        }
    });
    let (ok_ovf, j_ovf, _, ovf_err) = run_cli(
        &repo,
        &home,
        &[],
        &[
            "--json",
            "web",
            "healthcheck",
            "--port",
            &overflow_port.to_string(),
            "--timeout-ms",
            "1000",
        ],
    );
    #[allow(
        clippy::let_underscore_must_use,
        reason = "reap mock overflow listener thread after healthcheck finishes"
    )]
    let _ = overflow_handle.join();
    assert!(
        !ok_ovf,
        "near-usize::MAX chunk size must fail closed cleanly: {j_ovf} / {ovf_err}"
    );
    assert_eq!(j_ovf["ok"], false);
    assert!(
        !ovf_err.contains("panicked"),
        "healthcheck must not panic on near-usize::MAX chunk header: {ovf_err}"
    );

    // 6. Non-loopback `--host` and out-of-range `--timeout-ms` fail closed before connecting.
    let (ok_bad_host, bad_host_j, _, _) = run_cli(
        &repo,
        &home,
        &[],
        &[
            "--json",
            "web",
            "healthcheck",
            "--host",
            "evil.example.test",
            "--port",
            "8780",
        ],
    );
    assert!(
        !ok_bad_host,
        "non-loopback healthcheck host must fail closed: {bad_host_j}"
    );
    assert_eq!(bad_host_j["error"]["code"], "non_loopback_bind");

    let (ok_bad_to, bad_to_j, _, _) = run_cli(
        &repo,
        &home,
        &[],
        &[
            "--json",
            "web",
            "healthcheck",
            "--port",
            "8780",
            "--timeout-ms",
            "50",
        ],
    );
    assert!(!ok_bad_to, "timeout < 100ms must fail closed: {bad_to_j}");
    assert_eq!(bad_to_j["error"]["code"], "invalid_input");
}

fn escape_mountinfo_path(path: &Path) -> String {
    let mut out = String::new();
    for ch in path.to_string_lossy().chars() {
        match ch {
            ' ' => out.push_str("\\040"),
            '\t' => out.push_str("\\011"),
            '\n' => out.push_str("\\012"),
            '\\' => out.push_str("\\134"),
            other => out.push(other),
        }
    }
    out
}

#[test]
fn v04_t004_web_checks_actual_state_mounts_including_outside_home_and_enforces_ephemeral_override()
{
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let rust_home = tmp.path().join("rust-home");
    let home_repo = tmp.path().join("repo-in-home");
    let outside_mount = tmp.path().join("outside-mount");
    let outside_repo = outside_mount.join("repo-outside-home");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&rust_home).unwrap();
    fs::create_dir_all(&home_repo).unwrap();
    fs::create_dir_all(&outside_repo).unwrap();

    let rust_home_s = rust_home.to_str().unwrap();

    // Initialize repo 1 in home layout (`$ANVIL_RS_HOME/workspaces/<key>/.anvil-rs`) and enroll it.
    let (ok_i1, j_i1, _, e_i1) = run_cli(
        &home_repo,
        &home,
        &[("ANVIL_RS_HOME", rust_home_s)],
        &["--json", "init", "--name", "Home Layout Repo"],
    );
    assert!(ok_i1, "home repo init failed: {j_i1} / {e_i1}");
    let home_state_dir = std::path::PathBuf::from(j_i1["data"]["state_dir"].as_str().unwrap());
    let (ok_e1, j_e1, _, e_e1) = run_cli(
        &home_repo,
        &home,
        &[("ANVIL_RS_HOME", rust_home_s)],
        &["--json", "web", "enroll", home_repo.to_str().unwrap()],
    );
    assert!(ok_e1, "home repo enroll failed: {j_e1} / {e_e1}");

    // Initialize repo 2 OUTSIDE `$ANVIL_RS_HOME` (local `<repo>/.anvil-rs`) and enroll it.
    let (ok_i2, j_i2, _, e_i2) = run_cli(
        &outside_repo,
        &home,
        &[
            ("ANVIL_RS_HOME", rust_home_s),
            ("ANVIL_STATE_LAYOUT", "local"),
        ],
        &["--json", "init", "--name", "Outside Mount Repo"],
    );
    assert!(ok_i2, "outside repo init failed: {j_i2} / {e_i2}");
    let outside_state_dir = std::path::PathBuf::from(j_i2["data"]["state_dir"].as_str().unwrap());
    assert!(
        !outside_state_dir.starts_with(&rust_home),
        "outside repo state_dir must resolve outside ANVIL_RS_HOME: {}",
        outside_state_dir.display()
    );
    let (ok_e2, j_e2, _, e_e2) = run_cli(
        &outside_repo,
        &home,
        &[("ANVIL_RS_HOME", rust_home_s)],
        &["--json", "web", "enroll", outside_repo.to_str().unwrap()],
    );
    assert!(ok_e2, "outside repo enroll failed: {j_e2} / {e_e2}");
    let outside_repo_id = j_e2["data"]["repository"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let canonical_rust_home = anvil_core::canonicalize_local_path(&rust_home).unwrap();
    let canonical_outside_mount = anvil_core::canonicalize_local_path(&outside_mount).unwrap();
    let esc_rust_home = escape_mountinfo_path(&canonical_rust_home);
    let esc_outside = escape_mountinfo_path(&canonical_outside_mount);

    let catalog_path = rust_home.join("serve-catalog.json");
    let catalog_bytes_before = fs::read(&catalog_path).unwrap();

    // Case 1: Both `$ANVIL_RS_HOME` and outside enrolled repo on local `ext4` -> writable startup succeeds.
    let mi_all_local = tmp.path().join("mi-all-local");
    fs::write(
        &mi_all_local,
        format!(
            "20 1 252:0 / / rw,relatime - ext4 /dev/root rw\n\
             21 20 252:1 / {esc_rust_home} rw,relatime - ext4 /dev/vdb rw\n\
             22 20 252:2 / {esc_outside} rw,relatime - ext4 /dev/vdc rw\n"
        ),
    )
    .unwrap();
    {
        let (guard, ready, _reader) = ServerGuard::spawn_with_env(
            &home_repo,
            &home,
            &[
                ("ANVIL_RS_HOME", rust_home_s),
                ("ANVIL_RS_MOUNTINFO_PATH", mi_all_local.to_str().unwrap()),
            ],
            &[
                "--json",
                "--actor",
                "mount-tester",
                "web",
                "--host",
                "127.0.0.1",
                "--port",
                "0",
                "--allow-writes",
            ],
        );
        assert_eq!(ready["ok"], true);
        assert_eq!(ready["data"]["unsafe_wal_mount_override"], false);
        let checks = ready["data"]["wal_mount_checks"].as_array().unwrap();
        assert!(
            checks.len() >= 3,
            "expected checks for rust_home + both enrolled repos: {checks:?}"
        );
        assert!(
            checks.iter().all(|c| c["status"] == "local"),
            "all mounts must classify as local: {checks:?}"
        );
        assert!(
            checks
                .iter()
                .any(|c| c["repository_id"].as_str() == Some(outside_repo_id.as_str())),
            "outside enrolled repo must be included in wal_mount_checks: {checks:?}"
        );
        drop(guard);
    }

    // Case 2: `$ANVIL_RS_HOME` on simulated `virtiofs` -> `--allow-writes` refuses startup; read-only succeeds with warning.
    let mi_home_virtiofs = tmp.path().join("mi-home-virtiofs");
    fs::write(
        &mi_home_virtiofs,
        format!(
            "20 1 252:0 / / rw,relatime - ext4 /dev/root rw\n\
             21 20 0:50 / {esc_rust_home} rw,relatime - virtiofs hostshare rw\n\
             22 20 252:2 / {esc_outside} rw,relatime - ext4 /dev/vdc rw\n"
        ),
    )
    .unwrap();
    let (ok_refuse_home, j_refuse_home, _, err_refuse_home) = run_cli(
        &home_repo,
        &home,
        &[
            ("ANVIL_RS_HOME", rust_home_s),
            (
                "ANVIL_RS_MOUNTINFO_PATH",
                mi_home_virtiofs.to_str().unwrap(),
            ),
        ],
        &[
            "--json",
            "--actor",
            "mount-tester",
            "web",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--allow-writes",
        ],
    );
    assert!(
        !ok_refuse_home,
        "virtiofs ANVIL_RS_HOME must refuse writable startup: {j_refuse_home}"
    );
    assert_eq!(j_refuse_home["error"]["code"], "invalid_server_config");
    let refuse_home_msg = j_refuse_home["error"]["message"].as_str().unwrap();
    assert!(
        refuse_home_msg.contains("virtiofs")
            && refuse_home_msg.contains("--allow-unsafe-wal-mount"),
        "refusal message must name fs_type and override flag: {refuse_home_msg}"
    );
    let diag_home: Value = serde_json::from_str(err_refuse_home.trim()).unwrap_or_else(|e| {
        panic!("expected structured stderr refusal JSON ({e}): {err_refuse_home}")
    });
    assert_eq!(diag_home["event"], "wal_mount_refused");
    assert_eq!(diag_home["unsafe_wal_mount_override"], false);

    // Read-only startup on the same `virtiofs` mount succeeds and emits diagnostic status.
    {
        let (guard, ready_ro, _reader) = ServerGuard::spawn_with_env(
            &home_repo,
            &home,
            &[
                ("ANVIL_RS_HOME", rust_home_s),
                (
                    "ANVIL_RS_MOUNTINFO_PATH",
                    mi_home_virtiofs.to_str().unwrap(),
                ),
            ],
            &["--json", "web", "--host", "127.0.0.1", "--port", "0"],
        );
        assert_eq!(ready_ro["ok"], true);
        assert_eq!(ready_ro["data"]["allow_writes"], false);
        assert_eq!(ready_ro["data"]["unsafe_wal_mount_override"], false);
        assert!(
            ready_ro["data"]["wal_mount_checks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["status"] == "unsafe" && c["fs_type"] == "virtiofs"),
            "read-only readiness must still report unsafe mount diagnostics: {ready_ro}"
        );
        drop(guard);
    }

    // Case 3: `$ANVIL_RS_HOME` is local `ext4`, BUT enrolled repo outside `$ANVIL_RS_HOME` sits on `nfs4`!
    // Writable startup MUST inspect that actual state mount and fail closed.
    let mi_outside_nfs = tmp.path().join("mi-outside-nfs");
    fs::write(
        &mi_outside_nfs,
        format!(
            "20 1 252:0 / / rw,relatime - ext4 /dev/root rw\n\
             21 20 252:1 / {esc_rust_home} rw,relatime - ext4 /dev/vdb rw\n\
             22 20 0:51 / {esc_outside} rw,relatime - nfs4 filer.example.test:/export rw\n"
        ),
    )
    .unwrap();
    let (ok_refuse_out, j_refuse_out, _, err_refuse_out) = run_cli(
        &home_repo,
        &home,
        &[
            ("ANVIL_RS_HOME", rust_home_s),
            ("ANVIL_RS_MOUNTINFO_PATH", mi_outside_nfs.to_str().unwrap()),
        ],
        &[
            "--json",
            "--actor",
            "mount-tester",
            "web",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--allow-writes",
        ],
    );
    assert!(
        !ok_refuse_out,
        "unsafe enrolled repo outside ANVIL_RS_HOME must refuse writable startup: {j_refuse_out}"
    );
    assert_eq!(j_refuse_out["error"]["code"], "invalid_server_config");
    let refuse_out_msg = j_refuse_out["error"]["message"].as_str().unwrap();
    assert!(
        refuse_out_msg.contains("enrolled_repository") && refuse_out_msg.contains("nfs4"),
        "refusal must pinpoint enrolled_repository on nfs4: {refuse_out_msg}"
    );
    let diag_out: Value = serde_json::from_str(err_refuse_out.trim()).unwrap();
    assert_eq!(diag_out["event"], "wal_mount_refused");
    assert!(
        diag_out["checks"].as_array().unwrap().iter().any(|c| {
            c["repository_id"].as_str() == Some(outside_repo_id.as_str())
                && c["status"] == "unsafe"
                && c["fs_type"] == "nfs4"
        }),
        "stderr diagnostics must include the outside enrolled repo nfs4 check: {diag_out}"
    );

    // Case 4: Missing mount inspection returns `unknown` and refuses writable startup without override.
    let mi_missing = tmp.path().join("missing-mountinfo");
    let (ok_refuse_unk, j_refuse_unk, _, err_refuse_unk) = run_cli(
        &home_repo,
        &home,
        &[
            ("ANVIL_RS_HOME", rust_home_s),
            ("ANVIL_RS_MOUNTINFO_PATH", mi_missing.to_str().unwrap()),
        ],
        &[
            "--json",
            "--actor",
            "mount-tester",
            "web",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--allow-writes",
        ],
    );
    assert!(
        !ok_refuse_unk,
        "unknown mount status must refuse writable startup without override: {j_refuse_unk}"
    );
    assert_eq!(j_refuse_unk["error"]["code"], "invalid_server_config");
    assert!(
        j_refuse_unk["error"]["message"]
            .as_str()
            .unwrap()
            .contains("status=unknown"),
        "refusal must report status=unknown: {j_refuse_unk}"
    );
    let diag_unk: Value = serde_json::from_str(err_refuse_unk.trim()).unwrap();
    assert!(
        diag_unk["checks"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["status"] == "unknown"),
        "missing mountinfo must classify all checks as unknown: {diag_unk}"
    );

    // Case 5: Explicit `--allow-unsafe-wal-mount` permits writable startup for BOTH unsafe & unknown,
    // records structured override diagnostics, preserves WAL journal/lock semantics, and NEVER persists!
    for (label, mi_path, expected_status) in [
        ("outside-nfs4", mi_outside_nfs.as_path(), "unsafe"),
        ("missing-unknown", mi_missing.as_path(), "unknown"),
    ] {
        let (mut guard, ready_ov, _reader) = ServerGuard::spawn_with_env(
            &home_repo,
            &home,
            &[
                ("ANVIL_RS_HOME", rust_home_s),
                ("ANVIL_RS_MOUNTINFO_PATH", mi_path.to_str().unwrap()),
            ],
            &[
                "--json",
                "--actor",
                "mount-tester",
                "web",
                "--host",
                "127.0.0.1",
                "--port",
                "0",
                "--allow-writes",
                "--allow-unsafe-wal-mount",
            ],
        );
        assert_eq!(
            ready_ov["ok"], true,
            "override startup failed for {label}: {ready_ov}"
        );
        assert_eq!(ready_ov["data"]["allow_writes"], true);
        assert_eq!(ready_ov["data"]["unsafe_wal_mount_override"], true);
        assert!(
            ready_ov["data"]["wal_mount_checks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["status"] == expected_status),
            "override readiness must retain {expected_status} mount check for {label}: {ready_ov}"
        );

        let port = ready_ov["data"]["port"].as_u64().unwrap() as u16;
        let resp = http_get(port, "/api/v2/healthz");
        assert_eq!(resp.status, 200, "overridden server must serve healthz");

        // Capture stderr after shutting down the overridden server cleanly.
        let mut stderr_pipe = guard.child.stderr.take().expect("piped stderr");
        #[allow(
            clippy::let_underscore_must_use,
            reason = "best-effort kill of test server before reading captured stderr JSON"
        )]
        let _ = guard.child.kill();
        #[allow(
            clippy::let_underscore_must_use,
            reason = "best-effort reap of test server before reading captured stderr JSON"
        )]
        let _ = guard.child.wait();
        let mut stderr_buf = String::new();
        #[allow(
            clippy::let_underscore_must_use,
            reason = "best-effort stderr read; subsequent JSON parse asserts expected payload"
        )]
        let _ = stderr_pipe.read_to_string(&mut stderr_buf);
        let override_diag: Value = serde_json::from_str(stderr_buf.trim()).unwrap_or_else(|e| {
            panic!("expected structured stderr override JSON for {label} ({e}): {stderr_buf}")
        });
        assert_eq!(override_diag["event"], "wal_mount_override");
        assert_eq!(override_diag["unsafe_wal_mount_override"], true);
        assert_eq!(override_diag["persisted"], false);
        assert_eq!(override_diag["journal_and_lock_semantics_unchanged"], true);
    }

    // Verify zero persistence of the override in `serve-catalog.json` or `web-settings.yaml`!
    assert_eq!(
        fs::read(&catalog_path).unwrap(),
        catalog_bytes_before,
        "--allow-unsafe-wal-mount MUST NEVER mutate or persist exemption into serve-catalog.json"
    );
    assert!(
        !rust_home.join("web-settings.yaml").exists(),
        "--allow-unsafe-wal-mount MUST NEVER create or persist exemption into web-settings.yaml"
    );

    // Verify SQLite WAL journal & locking semantics remain unchanged on both state dirs!
    for state_dir in [&home_state_dir, &outside_state_dir] {
        let store = Store::open(state_dir).expect("Store::open still succeeds cleanly");
        assert!(store.status().is_ok());
        // SQLite file header bytes 18 and 19 record write/read file format version (2 = WAL).
        let db_header = fs::read(state_dir.join("state.db")).unwrap();
        assert_eq!(
            db_header.get(18..20),
            Some(&[2u8, 2u8][..]),
            "SQLite WAL journal format must remain unchanged at {}",
            state_dir.display()
        );
        assert!(
            state_dir.join("state.lock").is_file(),
            "sidecar state.lock locking contract must remain intact at {}",
            state_dir.display()
        );
    }

    // Subsequent startup WITHOUT `--allow-unsafe-wal-mount` MUST STILL refuse writable startup!
    let (ok_again, j_again, _, _) = run_cli(
        &home_repo,
        &home,
        &[
            ("ANVIL_RS_HOME", rust_home_s),
            ("ANVIL_RS_MOUNTINFO_PATH", mi_outside_nfs.to_str().unwrap()),
        ],
        &[
            "--json",
            "--actor",
            "mount-tester",
            "web",
            "--host",
            "127.0.0.1",
            "--port",
            "0",
            "--allow-writes",
        ],
    );
    assert!(
        !ok_again,
        "subsequent invocation without --allow-unsafe-wal-mount must still refuse: {j_again}"
    );
    assert_eq!(j_again["error"]["code"], "invalid_server_config");
}

#[test]
fn web_rejects_legacy_catalog_paths_before_reading_or_creating_state() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let legacy = home.join(".anvil");
    fs::create_dir_all(&legacy).unwrap();
    let config = legacy.join("serve-catalog.json");
    let file = config.to_str().unwrap();
    for command in [&["list"][..], &["config", "--port", "8790"]] {
        let mut args = vec!["--json", "web", "--config", file];
        args.extend_from_slice(command);
        let (ok, json, _, stderr) = run_cli(tmp.path(), &home, &[], &args);
        assert!(!ok, "{json}");
        assert!(json.to_string().contains("legacy"), "{json} {stderr}");
        assert!(legacy.read_dir().unwrap().next().is_none());
    }
    assert!(
        anvil_server::settings::ensure_no_symlink_target(&legacy.join("web-settings.yaml"))
            .is_err()
    );
    assert!(anvil_mcp::serve_catalog::ensure_no_symlink_target(&config).is_err());
}

#[cfg(unix)]
#[test]
fn state_access_checks_ancestors_again_after_registration() {
    use anvil_server::settings::ensure_no_symlink_under;
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("project");
    let state = repo.join(".anvil-rs");
    fs::create_dir_all(&state).unwrap();
    assert!(ensure_no_symlink_under(&state, Path::new("events.jsonl")).is_ok());
    let legacy = tmp.path().join(".anvil");
    fs::rename(&repo, &legacy).unwrap();
    std::os::unix::fs::symlink(&legacy, &repo).unwrap();
    assert!(ensure_no_symlink_under(&state, Path::new("events.jsonl")).is_err());
}

#[cfg(unix)]
#[test]
fn native_state_and_catalog_accept_system_alias_ancestors_only() {
    use anvil_mcp::serve_catalog;
    use anvil_server::workspaces;

    // Keep /tmp literal. On macOS its canonical path is /private/tmp.
    let temp = tempfile::tempdir().unwrap();
    let catalog = tempfile::NamedTempFile::new_in("/tmp").unwrap();
    let path = catalog.path();
    let state = path.with_extension("state");
    assert!(!state.exists());
    assert_eq!(
        anvil_store::resolve_rust_home_dir(Some(&state), None).unwrap(),
        state
    );
    let repo =
        anvil_server::EnrolledRepository::new("sample", temp.path().to_path_buf(), state, "sample");
    workspaces::WorkspaceRegistry::new(vec![repo], None, None).unwrap();
    serve_catalog::save_serve_catalog(path, &Default::default()).unwrap();
    workspaces::save_serve_catalog(path, &Default::default()).unwrap();
    let (ok, _, stdout, stderr) = run_cli(
        temp.path(),
        temp.path(),
        &[],
        &["--json", "web", "--config", path.to_str().unwrap(), "list"],
    );
    assert!(ok, "{stdout} {stderr}");

    let link = temp.path().join("tmp");
    std::os::unix::fs::symlink("/tmp", &link).unwrap();
    let redirected = link.join(path.file_name().unwrap());
    assert!(anvil_store::resolve_rust_home_dir(Some(&link.join("state")), None).is_err());
    assert!(serve_catalog::save_serve_catalog(&redirected, &Default::default()).is_err());
    assert!(workspaces::save_serve_catalog(&redirected, &Default::default()).is_err());
    if fs::symlink_metadata("/tmp").unwrap().is_symlink() {
        assert!(anvil_store::resolve_rust_home_dir(Some(Path::new("/tmp")), None).is_err());
    }
}

#[test]
fn implicit_web_workspace_reports_retired_settings_before_binding() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path();
    let (ok, init, _, _) = run_cli(repo, repo, &[], &["--json", "init"]);
    assert!(ok, "{init}");
    let state = Path::new(init["data"]["state_dir"].as_str().unwrap());
    fs::write(
        state.join("config.yaml"),
        "# fixture\ndefault_lease_secs: 900\nreview_tier_max_min: 3\n",
    )
    .unwrap();
    let mut cmd = Command::new(anvil_bin());
    for key in HARNESS_ENV_KEYS {
        cmd.env_remove(key);
    }
    let mut server = ServerGuard {
        child: cmd
            .current_dir(repo)
            .env("HOME", repo)
            .env("USERPROFILE", repo)
            .args(["--json", "web", "--port", "0"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    };
    let until = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = server.child.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < until,
            "web ignored invalid project configuration"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(!status.success());
    let response: Value = serde_json::from_reader(server.child.stdout.take().unwrap()).unwrap();
    assert_eq!(response["error"]["code"], "config_error", "{response}");
    let message = response["error"]["message"].as_str().unwrap();
    assert!(
        message.contains("review_tier_max_min") && message.contains("line 3"),
        "{response}"
    );
}

#[test]
fn gap_new_15_cli_doctor_reports_quarantined_catalog_entry_and_serve_add_rejects_u061c() {
    use anvil_mcp::serve_catalog::{
        CatalogWorkspaceEntry, CatalogWorkspaceSource, SERVE_CATALOG_FILENAME,
        SERVE_CATALOG_SCHEMA_V2, ServeCatalogFile,
    };

    let tmp = tempfile::tempdir().unwrap();
    let rust_home = tmp.path().join("rust-home");
    fs::create_dir_all(&rust_home).unwrap();
    let repo_a = tmp.path().join("repo-a");
    let repo_b = tmp.path().join("repo-b");
    let repo_c = tmp.path().join("repo-c");
    for repo in [&repo_a, &repo_b, &repo_c] {
        fs::create_dir_all(repo).unwrap();
        let (ok, init, _, err) = run_cli(
            repo,
            tmp.path(),
            &[("ANVIL_RS_HOME", rust_home.to_str().unwrap())],
            &["--json", "init"],
        );
        assert!(ok, "init failed: {init} / {err}");
    }

    // 1. CLI `web add --label` rejects U+061C and AWS key-ID without partial catalog writes.
    let catalog_path = rust_home.join(SERVE_CATALOG_FILENAME);
    for bad_label in ["bad\u{061C}label", "AKIAIOSFODNN7EXAMPLE"] {
        let (ok, out, _, err) = run_cli(
            &repo_a,
            tmp.path(),
            &[("ANVIL_RS_HOME", rust_home.to_str().unwrap())],
            &["--json", "web", "add", "--label", bad_label],
        );
        assert!(
            !ok,
            "expected web add to reject {bad_label:?}: {out} / {err}"
        );
        assert!(
            !catalog_path.exists(),
            "rejected label must not create partial catalog"
        );
    }

    // 2. Seed a 3-entry serve-catalog.json with 1 malformed entry (U+061C label) and 2 healthy ones.
    let state_of = |repo: &Path| {
        let (ok, st, _, _) = run_cli(
            repo,
            tmp.path(),
            &[("ANVIL_RS_HOME", rust_home.to_str().unwrap())],
            &["--json", "status"],
        );
        assert!(ok);
        let project_id = st["data"]["project_id"].as_str().unwrap().to_owned();
        let ws = anvil_store::resolve_workspace_paths_in_rust_home(
            repo,
            &rust_home,
            anvil_core::StateLayout::Home,
        )
        .unwrap();
        (project_id, ws.canonical_repo_root, ws.state_dir)
    };
    let (pid_a, root_a, state_a) = state_of(&repo_a);
    let (pid_b, root_b, state_b) = state_of(&repo_b);
    let (pid_c, root_c, state_c) = state_of(&repo_c);

    let catalog = ServeCatalogFile {
        schema_version: SERVE_CATALOG_SCHEMA_V2,
        port: None,
        allowed_https_origins: Vec::new(),
        repositories: vec![
            CatalogWorkspaceEntry {
                id: "111111111111111111111111".to_owned(),
                label: "Healthy A".to_owned(),
                project_id: pid_a,
                repo_root: root_a,
                state_dir: state_a,
                native_writer: true,
                source: CatalogWorkspaceSource::Config,
                opened_at: None,
            },
            CatalogWorkspaceEntry {
                id: "222222222222222222222222".to_owned(),
                label: "Poisoned\u{061C}Label".to_owned(),
                project_id: pid_b,
                repo_root: root_b,
                state_dir: state_b,
                native_writer: true,
                source: CatalogWorkspaceSource::Config,
                opened_at: None,
            },
            CatalogWorkspaceEntry {
                id: "333333333333333333333333".to_owned(),
                label: "Healthy C".to_owned(),
                project_id: pid_c,
                repo_root: root_c,
                state_dir: state_c,
                native_writer: true,
                source: CatalogWorkspaceSource::Config,
                opened_at: None,
            },
        ],
        remote_hosts: Vec::new(),
    };
    fs::write(
        &catalog_path,
        serde_json::to_string_pretty(&catalog).unwrap(),
    )
    .unwrap();

    let (ok, doc, _, err) = run_cli(
        &repo_a,
        tmp.path(),
        &[("ANVIL_RS_HOME", rust_home.to_str().unwrap())],
        &["--json", "doctor"],
    );
    assert!(ok, "doctor failed: {doc} / {err}");
    let findings = doc["data"]["findings"].as_array().unwrap();
    let cat_finding = findings
        .iter()
        .find(|f| f["check"] == "serve_catalog")
        .expect("serve_catalog doctor finding");
    assert_eq!(cat_finding["severity"], "warning");
    assert_eq!(cat_finding["detail"]["healthy_repositories"], 2);
    assert_eq!(cat_finding["detail"]["quarantined_count"], 1);
    assert_eq!(
        cat_finding["detail"]["quarantined"][0]["entry_id"],
        "222222222222222222222222"
    );
    assert!(
        cat_finding["message"]
            .as_str()
            .unwrap()
            .contains("222222222222222222222222")
    );

    // 3. Live `anvil-rs web` startup against the same mixed catalog succeeds, serves only the
    // 2 healthy repos via `/api/v2/catalog`, and prints the structured quarantine warning to stderr.
    let (mut guard, ready, _reader) = ServerGuard::spawn_with_env(
        tmp.path(),
        tmp.path(),
        &[("ANVIL_RS_HOME", rust_home.to_str().unwrap())],
        &["--json", "web", "--port", "0", "--no-fs-watcher"],
    );
    assert_eq!(ready["ok"], true, "{ready}");
    let port = u16::try_from(ready["data"]["port"].as_u64().unwrap()).unwrap();
    let cat_resp = http_get(port, "/api/v2/catalog");
    assert_eq!(cat_resp.status, 200, "catalog resp: {:?}", cat_resp.body);
    let cat_json: Value = serde_json::from_slice(&cat_resp.body).unwrap();
    let repo_ids: Vec<&str> = cat_json["repositories"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        repo_ids,
        vec!["111111111111111111111111", "333333333333333333333333"]
    );
    let mut stderr_pipe = guard.child.stderr.take().expect("piped stderr");
    let _ = guard.terminate_gracefully();
    let mut stderr_text = String::new();
    #[allow(
        clippy::let_underscore_must_use,
        reason = "best-effort stderr read; subsequent assertions verify quarantine warning text"
    )]
    let _ = std::io::Read::read_to_string(&mut stderr_pipe, &mut stderr_text);
    assert!(
        stderr_text.contains("quarantined malformed serve-catalog")
            && stderr_text.contains("222222222222222222222222"),
        "expected quarantine warning on stderr, got: {stderr_text:?}"
    );
    assert!(
        !stderr_text.contains('\u{061C}'),
        "stderr warning must not echo raw U+061C control char: {stderr_text:?}"
    );
}
