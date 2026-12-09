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
    "ANVIL_RS_STATE_DIR",
    "ANVIL_STATE_LAYOUT",
    "ANVIL_PRD",
    "ANVIL_ACTOR",
    "ANVIL_GATE_ACTOR",
    "ANVIL_HARNESS",
    "ANVIL_SESSION_ID",
    "ANVIL_SESSION_TAG",
    "ANVIL_WEB_AUTO_ENROLL",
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
        let mut cmd = Command::new(anvil_bin());
        cmd.current_dir(cwd);
        for key in HARNESS_ENV_KEYS {
            cmd.env_remove(key);
        }
        cmd.env("HOME", home);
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
                let _ = self.child.kill();
                let _ = self.child.wait();
                panic!("anvil-rs serve did not exit cleanly within 5s after SIGTERM");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[cfg(not(unix))]
    fn terminate_gracefully(mut self) -> std::process::ExitStatus {
        let _ = self.child.kill();
        self.child.wait().expect("wait child")
    }
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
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
        "# PRD: Serve Demo\n\n## Summary\nServe demo project.\n\n## Goals\n- Serve API v2.\n\n## Requirements\n- R001: Loopback HTTP/SSE server.\n",
    )
    .unwrap();
    for args in [
        &["--json", "prd", "parse"][..],
        &["--json", "prd", "review"][..],
        &["--json", "prd", "review", "--approve"][..],
        &[
            "--json",
            "task",
            "create",
            "--id",
            "T001",
            "--title",
            "Initial Server Task",
            "--acceptance-criterion",
            "Serves snapshot",
            "--verify-cmd",
            "echo ok",
        ][..],
        &["--json", "task", "review", "--id", "T001"][..],
        &["--json", "task", "ready", "--id", "T001"][..],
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
            "task",
            "create",
            "--id",
            "T002",
            "--title",
            "Trigger Live Frontier SSE",
            "--acceptance-criterion",
            "Emits SSE frontier update",
            "--verify-cmd",
            "echo ok",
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

    // 1. Both `serve --help` and `web --help` succeed, and `describe --json` exposes them.
    let (ok_s, _, _, err_s) = run_cli(&neutral_cwd, &home, &[], &["serve", "--help"]);
    assert!(ok_s, "serve --help failed: {err_s}");
    let (ok_w, _, _, err_w) = run_cli(&neutral_cwd, &home, &[], &["web", "--help"]);
    assert!(ok_w, "web --help failed: {err_w}");

    let (ok_d, desc_j, _, _) = run_cli(&neutral_cwd, &home, &[], &["describe", "--json"]);
    assert!(ok_d);
    let cmds = desc_j["data"]["commands"].as_array().unwrap();
    let serve_entry = cmds
        .iter()
        .find(|c| c["path"].as_str() == Some("serve"))
        .expect("describe must expose `serve`");
    assert!(
        serve_entry["aliases"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a.as_str() == Some("web")),
        "serve must advertise visible alias `web`: {serve_entry}"
    );
    for sub in ["serve enroll", "serve list", "serve unenroll"] {
        assert!(
            cmds.iter().any(|c| c["path"].as_str() == Some(sub)),
            "describe must expose `{sub}`"
        );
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

    // Seed a 1,000-task local `.anvil` workspace cleanly via `anvil_store::Store`.
    let state_dir = repo.join(".anvil");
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

    let t0 = Instant::now();
    let warm = http_get(port, &snap_path);
    let elapsed = t0.elapsed();
    assert_eq!(warm.status, 200);
    assert!(
        elapsed < Duration::from_millis(500),
        "1,000-task snapshot took unexpectedly long even in debug mode: {elapsed:?}"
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
    let canonical_base = fs::canonicalize(&base).unwrap();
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
    let canon_web = fs::canonicalize(&repo_web).unwrap();
    let state_web = fs::canonicalize(
        home.join(".anvil")
            .join("workspaces")
            .join(anvil_store::workspace_key_for_root(&canon_web))
            .join(".anvil"),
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
    let canon_auto = fs::canonicalize(&repo_auto).unwrap();
    let state_auto = fs::canonicalize(
        home.join(".anvil")
            .join("workspaces")
            .join(anvil_store::workspace_key_for_root(&canon_auto))
            .join(".anvil"),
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
        let fake_state = fake_root.join(".anvil");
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

    let catalog_path = home_ac1.join(".anvil").join("serve-catalog.json");
    assert!(
        !catalog_path.exists(),
        "init alone must not create serve-catalog.json"
    );

    let (ok_parse, parse_j, _, err_parse) =
        run_cli(&repo_real, &home_ac1, &[], &["--json", "prd", "parse"]);
    assert!(ok_parse, "prd parse failed: {parse_j} / {err_parse}");
    assert!(
        catalog_path.is_file(),
        "prd parse in real non-temp repo must create ~/.anvil/serve-catalog.json"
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
            .join(".anvil")
            .join("serve-catalog.json")
            .exists(),
        "ANVIL_WEB_AUTO_ENROLL=0 must write zero entries to ~/.anvil/serve-catalog.json"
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

    let (ok_tmp_parse, tmp_j, _, err_tmp) =
        run_cli(&repo_tmp, &home_tmp, &[], &["--json", "prd", "parse"]);
    assert!(
        ok_tmp_parse,
        "prd parse in temp dir must exit 0: {tmp_j} / {err_tmp}"
    );
    assert!(
        !home_tmp.join(".anvil").join("serve-catalog.json").exists(),
        "system temp directory must write zero entries to ~/.anvil/serve-catalog.json"
    );
    assert!(!home_tmp.join(".anvil").join("web").exists());

    // --- Security resilience: symlinked ~/.anvil/serve-catalog.json never breaks `prd parse` or writes decoy ---
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let home_sym = scratch.path().join("home-symlink");
        let repo_sym = scratch.path().join("repo-symlink-test");
        let decoy = scratch.path().join("decoy-target.json");
        fs::create_dir_all(home_sym.join(".anvil")).unwrap();
        fs::create_dir_all(repo_sym.join(".git")).unwrap();
        fs::write(&decoy, "{\"sentinel\":true}\n").unwrap();
        symlink(&decoy, home_sym.join(".anvil").join("serve-catalog.json")).unwrap();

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
