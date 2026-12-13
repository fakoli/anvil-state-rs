#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! End-to-end stdio integration & latency TDD suite for `anvil-rs mcp` (`T014.3`, `R018`, `OQ002`).
//!
//! Spawns the real native `anvil-rs` single binary over stdin/stdout pipes to verify:
//! - Zero Python dependency (works with empty/python-free `PATH`),
//! - `OQ002` dynamic 16-vs-27 tool surface gating (`--planning`, `--no-planning`,
//!   `ANVIL_MCP_PLANNING`, `--harness`, `--deferred-loading`, `--no-deferred-loading`),
//! - Global CLI flag propagation (`--cwd`, `--state-dir`, `--prd`, `--actor`, `--session-tag`),
//! - Strict stdout purity (zero non-JSON-RPC bytes on stdout, fail-closed redacted stderr),
//! - Warm stdio round-trip latency `<20 ms` p95 across `status`, `claim`, `progress`, and `submit`.

use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tempfile::TempDir;

/// Serialize stdio subprocess tests inside this integration binary so the latency
/// benchmark never competes with concurrent multi-process spawns on 2-core CI VMs.
static STDIO_TEST_LOCK: Mutex<()> = Mutex::new(());

const SCRUBBED_HARNESS_ENV: &[&str] = &[
    "ANVIL_MCP_PLANNING",
    "ANVIL_HARNESS",
    "ANVIL_ACTOR",
    "ANVIL_GATE_ACTOR",
    "ANVIL_PRD",
    "ANVIL_ROOT",
    "ANVIL_HOME",
    "ANVIL_RS_HOME",
    "ANVIL_RS_STATE_DIR",
    "ANVIL_STATE_LAYOUT",
    "ANVIL_SESSION_ID",
    "ANVIL_SESSION_TAG",
    "CLAUDE_CODE",
    "CLAUDECODE",
    "CLAUDE_CODE_SESSION_ID",
    "ANTIGRAVITY",
    "ANTIGRAVITY_SESSION_ID",
    "AGY",
    "AGY_SESSION_ID",
    "CODEX_CLI",
    "CODEX_SESSION_ID",
    "PI_CODING_AGENT",
    "PI_SESSION_ID",
    "PYTHONHOME",
    "PYTHONPATH",
];

fn anvil_bin() -> &'static str {
    env!("CARGO_BIN_EXE_anvil-rs")
}

fn build_batch_prd(task_count: usize) -> String {
    let mut prd = String::from(
        "# PRD: Stdio Latency Benchmark\n\n\
         ## Summary\n\n\
         Verify warm stdio round-trip latency across status, claim, progress, and submit.\n\n\
         ## Goals\n\n\
         - Maintain sub-20ms p95 warm MCP stdio round-trips.\n\n\
         ## Non-Goals\n\n\
         - No external network or Python dependencies.\n\n\
         ## Assumptions\n\n\
         ### A001: Single native binary serves CLI, hooks, and MCP.\n\n\
         **Rationale:** Zero version skew and low process overhead.\n\n\
         **Requirements:** R001\n\n\
         ## Requirements\n\n\
         - R001: Warm stdio handlers stay under 20ms p95.\n\n\
         ## Acceptance Criteria\n\n\
         - All benchmark tasks transition cleanly through claim, progress, and submit.\n\n\
         ## Features\n\n\
         ### F001: Native Stdio MCP\n\n\
         Core execution handlers over stdio.\n\n\
         **Requirements:** R001\n\n\
         ## Tasks\n\n",
    );

    for idx in 1..=task_count {
        let _ = write!(
            prd,
            "### T{idx:03}: Benchmark task {idx}\n\n\
             **Feature:** F001\n\
             **Priority:** high\n\
             **Likely files:** src/bench_{idx:03}.rs\n\n\
             Run warm stdio benchmark task {idx}.\n\n\
             **Acceptance criteria:**\n\n\
             - Task {idx} passes verification.\n\n\
             **Verification:**\n\n\
             - `:`\n\n"
        );
    }
    prd
}

struct StdioMcpProcess {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl StdioMcpProcess {
    fn spawn(args: &[&str], env_overrides: &[(&str, &str)], clear_path: bool) -> Self {
        let mut cmd = Command::new(anvil_bin());
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for var in SCRUBBED_HARNESS_ENV {
            cmd.env_remove(var);
        }
        if clear_path {
            cmd.env("PATH", "");
        }
        for (k, v) in env_overrides {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().expect("spawn anvil-rs mcp");
        let stdin = child.stdin.take().expect("piped stdin");
        let stdout = BufReader::new(child.stdout.take().expect("piped stdout"));
        let mut proc = Self {
            child,
            stdin: Some(stdin),
            stdout,
            next_id: 1,
        };
        proc.initialize();
        proc
    }

    fn send_json(&mut self, msg: &Value) {
        let stdin = self.stdin.as_mut().expect("stdin open");
        let mut line = serde_json::to_string(msg).expect("serialize JSON-RPC");
        line.push('\n');
        stdin.write_all(line.as_bytes()).expect("write JSON-RPC");
        stdin.flush().expect("flush JSON-RPC");
    }

    fn recv_json(&mut self) -> Value {
        let mut line = String::new();
        let n = self.stdout.read_line(&mut line).expect("read JSON-RPC");
        assert!(n > 0, "unexpected EOF reading JSON-RPC from anvil-rs mcp");
        serde_json::from_str(&line).unwrap_or_else(|e| {
            panic!("invalid JSON-RPC frame on stdout ({e}): {line:?}");
        })
    }

    fn initialize(&mut self) {
        let id = self.next_id;
        self.next_id += 1;
        self.send_json(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "mcp-cli-tdd", "version": "0.1.0" }
            }
        }));
        let resp = self.recv_json();
        assert_eq!(resp["id"], id);
        assert!(resp["result"]["capabilities"]["tools"].is_object());
        assert_eq!(resp["result"]["serverInfo"]["name"], "anvil-mcp");
        self.send_json(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }));
    }

    fn list_tools(&mut self) -> Vec<Value> {
        let id = self.next_id;
        self.next_id += 1;
        self.send_json(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/list",
            "params": {}
        }));
        let resp = self.recv_json();
        assert_eq!(resp["id"], id);
        resp["result"]["tools"]
            .as_array()
            .expect("tools array")
            .clone()
    }

    fn call_raw_timed(&mut self, name: &str, arguments: Value) -> (Value, Duration) {
        let id = self.next_id;
        self.next_id += 1;
        let payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": arguments
            }
        });
        let start = Instant::now();
        self.send_json(&payload);
        let resp = self.recv_json();
        let elapsed = start.elapsed();
        assert_eq!(resp["id"], id);
        (resp, elapsed)
    }

    fn call_ok_timed(&mut self, name: &str, arguments: Value) -> (Value, Duration) {
        let (resp, elapsed) = self.call_raw_timed(name, arguments);
        assert!(
            resp.get("error").is_none(),
            "unexpected JSON-RPC error calling {name}: {resp}"
        );
        assert_eq!(
            resp["result"]["isError"], false,
            "expected {name} to succeed, got: {resp}"
        );
        let structured = &resp["result"]["structuredContent"];
        assert_eq!(structured["ok"], true, "not ok for {name}: {resp}");
        assert_eq!(structured["command"], name);
        (structured["data"].clone(), elapsed)
    }

    fn shutdown_cleanly(mut self) -> (String, String) {
        drop(self.stdin.take());
        let mut trailing_stdout = String::new();
        let _ = std::io::Read::read_to_string(&mut self.stdout, &mut trailing_stdout);
        let output = self.child.wait_with_output().expect("wait anvil-rs mcp");
        assert!(
            output.status.success(),
            "anvil-rs mcp exited non-zero ({}): stderr={}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        (trailing_stdout, stderr)
    }
}

/// Measured rounds per operation in the latency test. Nearest-rank p95 equals the slowest
/// sample below 20 rounds, so one stall on a shared CI runner would fail the gate.
/// 60 rounds tolerate 3 stalls per operation.
const MEASURED_ROUNDS: usize = 60;

fn percentile_ms(samples: &[Duration], pct: f64) -> f64 {
    assert!(!samples.is_empty());
    let mut sorted: Vec<f64> = samples.iter().map(|d| d.as_secs_f64() * 1000.0).collect();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let idx = (((sorted.len() as f64) * pct).ceil() as usize)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    sorted[idx]
}

fn make_temp_workspace() -> (TempDir, PathBuf, PathBuf) {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).expect("create fake home");
    fs::create_dir_all(repo.join(".git")).expect("create .git dir");
    (tmp, home, repo)
}

fn run_cli(args: &[&str], home: &Path) -> std::process::Output {
    let mut cmd = Command::new(anvil_bin());
    cmd.args(args);
    for var in SCRUBBED_HARNESS_ENV {
        cmd.env_remove(var);
    }
    cmd.env("HOME", home);
    cmd.output().expect("run anvil-rs cli")
}

fn run_cli_ok(args: &[&str], home: &Path) -> Value {
    let out = run_cli(args, home);
    assert!(
        out.status.success(),
        "cli failed ({:?}): stdout={} stderr={}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("parse cli json")
}

#[test]
fn mcp_stdio_launches_without_python_and_enforces_surface_gating() {
    let _serial = STDIO_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_tmp, home, _repo) = make_temp_workspace();
    let home_str = home.display().to_string();

    // 1. Default lean surface with empty `PATH` (zero Python dependency).
    let mut lean = StdioMcpProcess::spawn(&["mcp"], &[("HOME", &home_str)], true);
    let lean_tools = lean.list_tools();
    assert_eq!(
        lean_tools.len(),
        16,
        "default lean mode must expose 16 tools"
    );
    assert!(lean_tools.iter().any(|t| t["name"] == "get_project_status"));
    assert!(!lean_tools.iter().any(|t| t["name"] == "init_project"));
    assert!(!lean_tools.iter().any(|t| t["name"] == "describe_surface"));

    let (blocked_resp, _) = lean.call_raw_timed("describe_surface", json!({}));
    assert!(
        blocked_resp.get("error").is_some() || blocked_resp["result"]["isError"] == true,
        "planning tool must be blocked in lean mode: {blocked_resp}"
    );
    let (trailing, stderr) = lean.shutdown_cleanly();
    assert!(
        trailing.is_empty(),
        "unexpected trailing stdout: {trailing:?}"
    );
    assert!(
        stderr.is_empty(),
        "unexpected stderr on clean EOF: {stderr:?}"
    );

    // 2. Explicit `--planning` flag -> 27 tools.
    let mut full = StdioMcpProcess::spawn(&["mcp", "--planning"], &[("HOME", &home_str)], true);
    assert_eq!(full.list_tools().len(), 27);
    let (desc, _) = full.call_ok_timed("describe_surface", json!({}));
    assert_eq!(desc["mode"], "full_with_planning");
    assert_eq!(desc["reason"], "cli_planning_flag");
    assert_eq!(desc["visible_tool_count"], 27);
    let (trailing, stderr) = full.shutdown_cleanly();
    assert!(trailing.is_empty());
    assert!(stderr.is_empty());

    // 3. `ANVIL_MCP_PLANNING=1` env var -> 27 tools.
    let mut env_full = StdioMcpProcess::spawn(
        &["mcp"],
        &[("HOME", &home_str), ("ANVIL_MCP_PLANNING", "1")],
        true,
    );
    assert_eq!(env_full.list_tools().len(), 27);
    let (desc, _) = env_full.call_ok_timed("describe_surface", json!({}));
    assert_eq!(desc["reason"], "planning_env_enabled");
    let _ = env_full.shutdown_cleanly();

    // 4. `--harness claude-code` (deferred-loading harness) -> 27 tools automatically.
    let mut claude = StdioMcpProcess::spawn(
        &["mcp", "--harness", "claude-code"],
        &[("HOME", &home_str)],
        true,
    );
    assert_eq!(claude.list_tools().len(), 27);
    let (desc, _) = claude.call_ok_timed("describe_surface", json!({}));
    assert_eq!(desc["reason"], "deferred_loading_harness");
    assert_eq!(desc["detected_harness"], "claude-code");
    assert_eq!(desc["deferred_loading_supported"], true);
    let _ = claude.shutdown_cleanly();

    // 5. `--harness claude-code --no-deferred-loading` -> 16 tools.
    let mut no_defer = StdioMcpProcess::spawn(
        &["mcp", "--harness", "claude-code", "--no-deferred-loading"],
        &[("HOME", &home_str)],
        true,
    );
    assert_eq!(no_defer.list_tools().len(), 16);
    let _ = no_defer.shutdown_cleanly();

    // 6. `--harness codex --deferred-loading` -> 27 tools.
    let mut force_defer = StdioMcpProcess::spawn(
        &["mcp", "--harness", "codex", "--deferred-loading"],
        &[("HOME", &home_str)],
        true,
    );
    assert_eq!(force_defer.list_tools().len(), 27);
    let (desc, _) = force_defer.call_ok_timed("describe_surface", json!({}));
    assert_eq!(desc["reason"], "deferred_loading_flag");
    let _ = force_defer.shutdown_cleanly();

    // 7. `--harness claude-code --no-planning` -> 16 tools (`--no-planning` overrides everything).
    let mut no_plan = StdioMcpProcess::spawn(
        &["mcp", "--harness", "claude-code", "--no-planning"],
        &[("HOME", &home_str), ("ANVIL_MCP_PLANNING", "1")],
        true,
    );
    assert_eq!(no_plan.list_tools().len(), 16);
    let _ = no_plan.shutdown_cleanly();

    // 8. `anvil-rs describe` auto-publishes the `mcp` command and its `OQ002` flags.
    let describe_out = run_cli_ok(&["describe"], &home);
    let cmds = describe_out["data"]["commands"]
        .as_array()
        .expect("describe commands");
    let mcp_cmd = cmds
        .iter()
        .find(|c| c["path"] == "mcp")
        .expect("describe must expose `mcp` subcommand");
    let flags: Vec<&str> = mcp_cmd["flags"]
        .as_array()
        .expect("mcp flags")
        .iter()
        .filter_map(|f| f["long"].as_str())
        .collect();
    for expected in [
        "planning",
        "no-planning",
        "harness",
        "deferred-loading",
        "no-deferred-loading",
    ] {
        assert!(
            flags.contains(&expected),
            "`describe` missing `mcp --{expected}`; flags={flags:?}"
        );
    }
}

#[test]
fn mcp_stdio_assessment_matches_cli_profiles_sources_and_errors() {
    let _serial = STDIO_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_tmp, home, repo) = make_temp_workspace();
    let cwd = repo.to_str().unwrap();
    let mut server = StdioMcpProcess::spawn(
        &["--cwd", cwd, "mcp", "--planning"],
        &[("HOME", home.to_str().unwrap())],
        false,
    );
    let cli = |args: &[&str]| {
        run_cli_ok(&[&["--cwd", cwd, "--json"][..], args].concat(), &home)["data"].clone()
    };
    let manifest = cli(&["describe"]);
    let tools = server.list_tools();
    let assess = tools
        .iter()
        .find(|tool| tool["name"] == "assess_prd")
        .unwrap();
    let profile = &assess["inputSchema"]["properties"]["profile"];
    for path in ["prd assess", "prd template"] {
        let command = manifest["commands"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["path"] == path)
            .unwrap();
        let flag = command["flags"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["long"] == "profile")
            .unwrap();
        assert_eq!(flag["possible_values"], profile["enum"]);
    }

    let lean = "# Project: Draft\n## Summary\nSave work.\n## Goals\n- Keep changes.\n## Requirements\n- R001: Preserve drafts.\n";
    let rich = format!(
        "{lean}\n## Target Users & Journeys\nOperators review saved drafts.\n\n## Architecture & Technical Constraints\n### Layout\n**Requirements:** R001\n\n```text\nsrc/\n    editor.rs\n```\n[Map](docs/map.svg)\n"
    );
    fs::write(repo.join("prd.md"), lean).unwrap();
    fs::write(repo.join("release.md"), &rich).unwrap();
    let draft = cli(&["prd", "assess", "--file", "prd.md"]);
    let (mcp_draft, _) = server.call_ok_timed("assess_prd", json!({"file":"prd.md"}));
    assert_eq!(draft["report"], mcp_draft["report"]);
    assert_eq!(draft["source_sha256"], mcp_draft["source_sha256"]);
    assert!(!home.join(".anvil-rs").exists());
    assert!(!repo.join(".anvil-rs").exists());

    let (init, _) = server.call_ok_timed("init_project", json!({"name":"Readiness"}));
    let state = Path::new(init["state_dir"].as_str().unwrap());
    let (parsed, _) = server.call_ok_timed("parse_prd", json!({"id":"v4", "file":"release.md"}));
    let shown = cli(&["prd", "show", "--id", "v4"]);
    assert_eq!(
        shown["rich_context"],
        json!(anvil_core::parse_prd(&rich).unwrap().rich_context)
    );
    let managed = Path::new(parsed["managed_prd_path"].as_str().unwrap());
    let snapshot = || ["events.jsonl", "state.db"].map(|name| fs::read(state.join(name)).unwrap());
    let before = snapshot();

    for (file, source) in [(None, rich.as_str()), (Some("prd.md"), lean)] {
        for selected in [None, Some("lean"), Some("standard"), Some("rich")] {
            let mut args = vec!["prd", "assess"];
            let mut params = json!({});
            if let Some(path) = file {
                args.extend(["--id", "default", "--file", path]);
                params = json!({"id":"default", "file":path});
            }
            if let Some(name) = selected {
                args.extend(["--profile", name]);
                params["profile"] = json!(name);
            }
            let expected = cli(&args);
            let (actual, _) = server.call_ok_timed("assess_prd", params);
            for key in [
                "report",
                "prd_id",
                "source_path",
                "source_sha256",
                "advisory_only",
            ] {
                assert_eq!(actual[key], expected[key], "{key} {args:?}");
            }
            assert_eq!(actual["report"]["profile"], selected.unwrap_or("standard"));
            assert_eq!(
                actual["source_sha256"],
                anvil_core::sha256_hex(source.as_bytes())
            );
            if file.is_none() {
                assert_eq!(actual["prd_id"], "PRD-v4");
                assert_eq!(actual["rich_context"], shown["rich_context"]);
            } else {
                assert_eq!(actual["rich_context"], json!({"sections":[]}));
            }
        }
    }

    assert_eq!(fs::read_to_string(managed).unwrap(), rich);
    fs::remove_file(managed).unwrap();
    fs::write(
        repo.join("invalid.md"),
        format!("{rich}\n## Target Users & Journeys\nDuplicate.\n"),
    )
    .unwrap();
    for (flag, value, code) in [
        ("profile", "release", "invalid_input"),
        ("prd", "", "invalid_input"),
        ("prd", "  ", "invalid_input"),
        ("id", "", "invalid_input"),
        ("id", "  ", "invalid_input"),
        ("id", "v4", "not_found"),
        ("prd", "v4", "not_found"),
        ("file", "absent.md", "io_error"),
        ("file", "invalid.md", "prd_parse_failed"),
    ] {
        let out = run_cli(
            &[
                "--cwd",
                cwd,
                "--json",
                "prd",
                "assess",
                &format!("--{flag}"),
                value,
            ],
            &home,
        );
        assert!(!out.status.success());
        let expected: Value = serde_json::from_slice(&out.stdout).unwrap();
        let (response, _) = server.call_raw_timed("assess_prd", json!({(flag):value}));
        let error = &response["result"]["structuredContent"]["error"];
        assert_eq!(error["code"], code, "{response}");
        assert_eq!(*error, expected["error"]);
    }
    let (fallback, _) = server.call_ok_timed("assess_prd", json!({}));
    assert_eq!(fallback["prd_id"], "PRD-default");
    assert_eq!(
        fallback["source_sha256"],
        anvil_core::sha256_hex(lean.as_bytes())
    );
    let (explicit, _) = server.call_ok_timed("assess_prd", json!({"id":"v4", "file":"release.md"}));
    assert_eq!(explicit["source_sha256"], shown["source_sha256"]);
    assert_eq!(explicit["rich_context"], shown["rich_context"]);
    assert_eq!(server.shutdown_cleanly(), (String::new(), String::new()));
    assert_eq!(snapshot(), before);
    assert!(!managed.exists());
}

#[test]
fn mcp_stdio_honors_global_cli_flags_and_fails_closed_without_polluting_stdout() {
    let _serial = STDIO_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (tmp, home, repo) = make_temp_workspace();
    let home_str = home.display().to_string();
    let repo_str = repo.display().to_string();
    let custom_state = tmp.path().join("explicit-state/.anvil-rs");
    let custom_state_str = custom_state.display().to_string();

    let prd_path = repo.join("prd.md");
    fs::write(&prd_path, build_batch_prd(1)).expect("write prd");

    // 1. Propagate `--cwd`, `--state-dir`, `--prd`, `--actor`, `--session-tag`, `--harness` into MCP calls.
    let mut proc = StdioMcpProcess::spawn(
        &[
            "--cwd",
            &repo_str,
            "--state-dir",
            &custom_state_str,
            "--prd",
            "feature-x",
            "--actor",
            "cli-mcp-actor",
            "--session-tag",
            "loop-cli",
            "mcp",
            "--planning",
            "--harness",
            "agy",
        ],
        &[("HOME", &home_str)],
        false,
    );

    let (init_data, _) = proc.call_ok_timed("init_project", json!({ "name": "Global Flags Demo" }));
    assert_eq!(init_data["state_dir"], custom_state_str);

    let (parsed, _) = proc.call_ok_timed(
        "parse_prd",
        json!({ "file": prd_path.display().to_string() }),
    );
    assert_eq!(parsed["prd_id"], "PRD-feature-x");

    proc.call_ok_timed("review_prd", json!({}));
    proc.call_ok_timed(
        "review_prd",
        json!({ "approve": true, "actor": "human:lead" }),
    );
    proc.call_ok_timed("plan_tasks", json!({}));
    proc.call_ok_timed("review_tasks", json!({ "ready": true }));

    let (claimed, _) = proc.call_ok_timed("claim_task", json!({ "task_id": "T001" }));
    assert_eq!(claimed["claim"]["task_id"], "feature-x:T001");
    assert_eq!(claimed["claim"]["holder"], "cli-mcp-actor");
    assert_eq!(claimed["claim"]["harness_name"], "antigravity");
    assert_eq!(claimed["claim"]["session_tag"], "loop-cli");

    let (status, _) = proc.call_ok_timed("get_project_status", json!({}));
    assert_eq!(status["state_dir"], custom_state_str);
    assert_eq!(status["active_claims_count"], 1);
    let (trailing, stderr) = proc.shutdown_cleanly();
    assert!(trailing.is_empty());
    assert!(stderr.is_empty());

    // 2. Invalid `--cwd` with `--json` MUST emit ZERO bytes on stdout and redacted error on stderr.
    let secret = "ghp_0123456789abcdefghijklmnopqrstuvwxyz";
    let bad_cwd = format!("/nonexistent/{secret}/repo");
    let out_bad_cwd = Command::new(anvil_bin())
        .args(["--json", "--cwd", &bad_cwd, "mcp"])
        .output()
        .expect("run bad cwd mcp");
    assert!(!out_bad_cwd.status.success());
    assert!(
        out_bad_cwd.stdout.is_empty(),
        "mcp error must never pollute stdout: {}",
        String::from_utf8_lossy(&out_bad_cwd.stdout)
    );
    let stderr_cwd = String::from_utf8_lossy(&out_bad_cwd.stderr);
    assert!(!stderr_cwd.contains(secret), "secret leaked: {stderr_cwd}");
    assert!(
        stderr_cwd.contains("[REDACTED]"),
        "missing redaction: {stderr_cwd}"
    );

    // 3. Invalid secret-like `--harness` fails closed on stderr with zero stdout bytes.
    let out_bad_harness = Command::new(anvil_bin())
        .args(["--json", "mcp", "--harness", secret])
        .output()
        .expect("run bad harness mcp");
    assert!(!out_bad_harness.status.success());
    assert!(out_bad_harness.stdout.is_empty());
    let stderr_harness = String::from_utf8_lossy(&out_bad_harness.stderr);
    assert!(
        !stderr_harness.contains(secret),
        "secret leaked in --harness error: {stderr_harness}"
    );

    // 4. Conflicting flags `--planning --no-planning` rejected by clap cleanly.
    let out_conflict = Command::new(anvil_bin())
        .args(["mcp", "--planning", "--no-planning"])
        .output()
        .expect("run conflicting flags");
    assert!(!out_conflict.status.success());
    assert!(out_conflict.stdout.is_empty());
}

#[test]
fn mcp_submits_the_exact_task_recovered_by_the_cli() {
    let _serial = STDIO_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_tmp, home, repo) = make_temp_workspace();
    fs::remove_dir(repo.join(".git")).unwrap();
    fs::write(repo.join("prd.md"), build_batch_prd(1)).unwrap();
    let cwd = repo.to_str().unwrap();
    let cli = |actor, args: &[&str]| {
        let mut command = vec!["--cwd", cwd, "--actor", actor, "--json"];
        command.extend_from_slice(args);
        run_cli_ok(&command, &home)
    };
    for args in [
        &["init"][..],
        &["prd", "parse"],
        &["prd", "review"],
        &["prd", "review", "--approve"],
        &["plan"],
        &["review", "tasks", "--ready"],
    ] {
        cli("human:lead", args);
    }
    cli("worker", &["claim", "T001", "--claim-id", "CLM-FIRST"]);
    cli(
        "human:lead",
        &["release", "CLM-FIRST", "--force", "--reason", "handoff"],
    );
    cli("human:lead", &["plan", "--qualify"]);
    let before = cli("worker", &["show", "default:T001"]);
    let recovered = cli(
        "worker",
        &[
            "claim",
            "T001",
            "--prd",
            "PRD-default",
            "--acknowledge-release",
            "CLM-FIRST",
        ],
    );
    let claim = &recovered["data"]["claim"]["claim_id"];
    let mut client = StdioMcpProcess::spawn(
        &["--cwd", cwd, "--actor", "worker", "mcp"],
        &[("HOME", home.to_str().unwrap())],
        false,
    );
    let (task, _) = client.call_ok_timed("get_task", json!({"task_id":"T001","prd":"PRD-default"}));
    assert_eq!(task["active_claim"]["claim_id"], *claim);
    client.call_ok_timed(
        "submit_progress",
        json!({"task_id":"T001","prd":"PRD-default","claim":claim,
        "phase":"build","summary":"checked identity","files":["src/bench_001.rs"]}),
    );
    let (submitted, _) = client.call_ok_timed(
        "submit_completion_evidence",
        json!({"task_id":"T001","prd":"PRD-default","claim":claim,"commands":[":"]}),
    );
    assert_eq!(submitted["status"], "needs_review");
    client.shutdown_cleanly();
    let sibling = cli("worker", &["show", "default:T001"]);
    assert_eq!(sibling["data"], before["data"]);
}

#[test]
fn latency_p95_ignores_one_stall_but_catches_sustained_slowness() {
    let p95_with_stalls = |stalls: usize| {
        let mut samples = vec![Duration::from_millis(5); MEASURED_ROUNDS];
        samples[..stalls].fill(Duration::from_millis(200));
        percentile_ms(&samples, 0.95)
    };
    assert!(p95_with_stalls(1) < 20.0);
    assert!(p95_with_stalls(MEASURED_ROUNDS / 10) > 20.0);
}

#[test]
fn mcp_stdio_warm_round_trip_latency_stays_under_20ms_p95() {
    let _serial = STDIO_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    const WARMUP_ROUNDS: usize = 1;
    const TOTAL_TASKS: usize = WARMUP_ROUNDS + MEASURED_ROUNDS;
    let (_tmp, home, repo) = make_temp_workspace();
    let home_str = home.display().to_string();
    let repo_str = repo.display().to_string();

    let prd_path = repo.join("prd.md");
    fs::write(&prd_path, build_batch_prd(TOTAL_TASKS)).expect("write batch prd");

    // Prepare project using the same single native `anvil-rs` CLI binary (zero version skew).
    run_cli_ok(
        &[
            "--cwd",
            &repo_str,
            "--json",
            "init",
            "--name",
            "Latency Demo",
        ],
        &home,
    );
    run_cli_ok(
        &[
            "--cwd",
            &repo_str,
            "--json",
            "prd",
            "parse",
            "--file",
            &prd_path.display().to_string(),
        ],
        &home,
    );
    run_cli_ok(&["--cwd", &repo_str, "--json", "prd", "review"], &home);
    run_cli_ok(
        &[
            "--cwd",
            &repo_str,
            "--actor",
            "human:lead",
            "--json",
            "prd",
            "review",
            "--approve",
        ],
        &home,
    );
    run_cli_ok(&["--cwd", &repo_str, "--json", "plan"], &home);
    run_cli_ok(
        &["--cwd", &repo_str, "--json", "review", "tasks", "--ready"],
        &home,
    );

    // Launch a single persistent lean-mode `anvil-rs mcp` stdio server.
    let mut proc = StdioMcpProcess::spawn(
        &["--cwd", &repo_str, "--actor", "bench-agent", "mcp"],
        &[("HOME", &home_str)],
        false,
    );

    // Warm up one complete round across all 4 handlers (status, claim, progress, submit)
    // so SQLite WAL pages, tokio blocking worker pool, PRD cache, and `/bin/sh` are hot.
    let (warm_status, _) = proc.call_ok_timed("get_project_status", json!({}));
    assert_eq!(warm_status["task_total"], TOTAL_TASKS);
    proc.call_ok_timed("claim_task", json!({ "task_id": "T001" }));
    proc.call_ok_timed(
        "submit_progress",
        json!({
            "task_id": "T001",
            "phase": "implement",
            "summary": "warm-up checkpoint",
            "files": ["src/bench_001.rs"]
        }),
    );
    proc.call_ok_timed(
        "submit_completion_evidence",
        json!({
            "task_id": "T001",
            "commands": [":"],
            "files_changed": ["src/bench_001.rs"]
        }),
    );

    let mut status_samples = Vec::with_capacity(MEASURED_ROUNDS);
    let mut claim_samples = Vec::with_capacity(MEASURED_ROUNDS);
    let mut progress_samples = Vec::with_capacity(MEASURED_ROUNDS);
    let mut submit_samples = Vec::with_capacity(MEASURED_ROUNDS);
    let mut all_samples = Vec::with_capacity(MEASURED_ROUNDS * 4);

    for idx in (WARMUP_ROUNDS + 1)..=TOTAL_TASKS {
        let task_id = format!("T{idx:03}");
        let file_path = format!("src/bench_{idx:03}.rs");

        let (st, dt_status) = proc.call_ok_timed("get_project_status", json!({}));
        assert_eq!(st["task_total"], TOTAL_TASKS);
        status_samples.push(dt_status);
        all_samples.push(dt_status);

        let (cl, dt_claim) = proc.call_ok_timed("claim_task", json!({ "task_id": task_id }));
        let claim_id = cl["claim"]["claim_id"].as_str().expect("claim_id");
        assert!(!claim_id.is_empty());
        claim_samples.push(dt_claim);
        all_samples.push(dt_claim);

        let (pr, dt_progress) = proc.call_ok_timed(
            "submit_progress",
            json!({
                "task_id": task_id,
                "phase": "implement",
                "summary": "warm latency checkpoint",
                "files": [file_path]
            }),
        );
        assert_eq!(pr["attested"], false);
        progress_samples.push(dt_progress);
        all_samples.push(dt_progress);

        let (sub, dt_submit) = proc.call_ok_timed(
            "submit_completion_evidence",
            json!({
                "task_id": task_id,
                "commands": [":"],
                "files_changed": [file_path]
            }),
        );
        assert_eq!(sub["status"], "needs_review");
        assert_eq!(sub["advisory_only"], true);
        assert!(sub["evidence_gate"].is_object());
        submit_samples.push(dt_submit);
        all_samples.push(dt_submit);
    }

    let (trailing, stderr) = proc.shutdown_cleanly();
    assert!(trailing.is_empty());
    assert!(stderr.is_empty());

    let p50_status = percentile_ms(&status_samples, 0.50);
    let p95_status = percentile_ms(&status_samples, 0.95);
    let p50_claim = percentile_ms(&claim_samples, 0.50);
    let p95_claim = percentile_ms(&claim_samples, 0.95);
    let p50_progress = percentile_ms(&progress_samples, 0.50);
    let p95_progress = percentile_ms(&progress_samples, 0.95);
    let p50_submit = percentile_ms(&submit_samples, 0.50);
    let p95_submit = percentile_ms(&submit_samples, 0.95);
    let p95_all = percentile_ms(&all_samples, 0.95);

    eprintln!(
        "warm stdio (ms): all_p95={p95_all:.2} status={p50_status:.2}/{p95_status:.2} claim={p50_claim:.2}/{p95_claim:.2} progress={p50_progress:.2}/{p95_progress:.2} submit={p50_submit:.2}/{p95_submit:.2}"
    );

    // Combined p95 across all warm calls (`status`, `claim`, `progress`, `submit`)
    // MUST stay strictly `<20 ms` in BOTH debug and release builds.
    assert!(
        p95_all < 20.0,
        "combined warm stdio round-trip p95 ({p95_all:.2} ms) exceeded 20 ms budget \
         (status={p50_status:.2}/{p95_status:.2}, claim={p50_claim:.2}/{p95_claim:.2}, \
          progress={p50_progress:.2}/{p95_progress:.2}, submit={p50_submit:.2}/{p95_submit:.2})"
    );
    assert!(
        p50_status < 20.0,
        "status median ({p50_status:.2} ms) >= 20 ms"
    );
    assert!(
        p50_claim < 20.0,
        "claim median ({p50_claim:.2} ms) >= 20 ms"
    );
    assert!(
        p50_progress < 20.0,
        "progress median ({p50_progress:.2} ms) >= 20 ms"
    );
    assert!(
        p50_submit < 20.0,
        "submit median ({p50_submit:.2} ms) >= 20 ms"
    );
    #[cfg(not(debug_assertions))]
    {
        assert!(
            p95_status < 20.0,
            "status release p95 ({p95_status:.2} ms) >= 20 ms"
        );
        assert!(
            p95_claim < 20.0,
            "claim release p95 ({p95_claim:.2} ms) >= 20 ms"
        );
        assert!(
            p95_progress < 20.0,
            "progress release p95 ({p95_progress:.2} ms) >= 20 ms"
        );
        assert!(
            p95_submit < 20.0,
            "submit release p95 ({p95_submit:.2} ms) >= 20 ms"
        );
    }

    // Cross-check state via regular CLI subcommand on the exact same binary (zero version skew).
    let cli_status = run_cli_ok(&["--cwd", &repo_str, "--json", "status"], &home);
    assert_eq!(
        cli_status["data"]["task_counts_by_status"]["needs_review"],
        TOTAL_TASKS
    );
}

fn synthetic_legacy_sqlite_v1_bytes() -> Vec<u8> {
    let mut header = vec![0u8; 100];
    header[..16].copy_from_slice(b"SQLite format 3\0");
    header[16..18].copy_from_slice(&4096u16.to_be_bytes());
    header[18] = 1;
    header[19] = 1;
    header[60..64].copy_from_slice(&1u32.to_be_bytes());
    header
}

fn hash_tree(root: &Path) -> std::collections::BTreeMap<PathBuf, String> {
    fn walk(base: &Path, cur: &Path, out: &mut std::collections::BTreeMap<PathBuf, String>) {
        if !cur.exists() {
            return;
        }
        let mut entries: Vec<PathBuf> = fs::read_dir(cur)
            .expect("read_dir")
            .map(|e| e.expect("dir entry").path())
            .collect();
        entries.sort();
        for path in entries {
            let meta = fs::symlink_metadata(&path).expect("symlink_metadata");
            if meta.file_type().is_symlink() {
                let target = fs::read_link(&path).expect("read_link");
                let rel = path.strip_prefix(base).expect("strip").to_path_buf();
                out.insert(
                    rel,
                    format!(
                        "symlink:{}",
                        anvil_core::sha256_hex(target.to_string_lossy().as_bytes())
                    ),
                );
            } else if meta.is_dir() {
                walk(base, &path, out);
            } else if meta.is_file() {
                let bytes = fs::read(&path).expect("read file");
                let rel = path.strip_prefix(base).expect("strip").to_path_buf();
                out.insert(rel, anvil_core::sha256_hex(&bytes));
            }
        }
    }
    let mut out = std::collections::BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn seed_legacy_dot_anvil(dir: &Path, tag: &str) {
    fs::create_dir_all(dir.join("prds")).expect("create legacy prds");
    fs::write(
        dir.join("config.yaml"),
        format!("state_layout: local\n# {tag}\n"),
    )
    .expect("write legacy config");
    fs::write(
        dir.join("events.jsonl"),
        format!("{{\"legacy\":true,\"tag\":\"{tag}\"}}\n"),
    )
    .expect("write legacy events");
    fs::write(dir.join("state.db"), synthetic_legacy_sqlite_v1_bytes())
        .expect("write legacy state.db");
    fs::write(
        dir.join("prds").join("PRD-default.md"),
        format!("# Legacy {tag}\n"),
    )
    .expect("write legacy prd");
}

fn run_cli_with_env_ok(args: &[&str], extra_env: &[(&str, &str)]) -> Value {
    let mut cmd = Command::new(anvil_bin());
    cmd.args(args);
    for key in SCRUBBED_HARNESS_ENV {
        cmd.env_remove(key);
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("run anvil-rs cli");
    assert!(
        out.status.success(),
        "cli {:?} failed ({}): stdout={}, stderr={}",
        args,
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("parse cli json")
}

fn init_git_repo_and_worktree(repo: &Path, wt: &Path) {
    fs::create_dir_all(repo).expect("create repo");
    let run = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(repo)
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run(&["init", "-q"]);
    run(&["config", "user.name", "Anvil Parity Test"]);
    run(&["config", "user.email", "anvil-parity@example.test"]);
    fs::write(repo.join("README.md"), "parity\n").expect("write README");
    run(&["add", "README.md"]);
    run(&["commit", "-q", "-m", "init"]);
    run(&[
        "worktree",
        "add",
        "-q",
        "-b",
        "feat/parity-wt",
        &wt.display().to_string(),
    ]);
}

#[test]
fn mcp_and_cli_resolve_identical_rust_workspaces_and_reject_legacy_overrides() {
    let _serial = STDIO_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let custom_rs_home = tmp.path().join("custom-rs-home");
    let repo_home = tmp.path().join("repo-home");
    let wt_home = tmp.path().join("wt-home");
    let repo_local = tmp.path().join("repo-local");
    let wt_local = tmp.path().join("wt-local");
    fs::create_dir_all(&home).expect("create home");
    init_git_repo_and_worktree(&repo_home, &wt_home);
    init_git_repo_and_worktree(&repo_local, &wt_local);

    // Pre-populate legacy `.anvil` in home & both repos (including `state_layout: local` trap).
    let legacy_home_dir = home.join(".anvil");
    let legacy_repo_home_dir = repo_home.join(".anvil");
    let legacy_repo_local_dir = repo_local.join(".anvil");
    seed_legacy_dot_anvil(&legacy_home_dir, "cli-mcp-home");
    seed_legacy_dot_anvil(&legacy_repo_home_dir, "cli-mcp-repo-home");
    seed_legacy_dot_anvil(&legacy_repo_local_dir, "cli-mcp-repo-local");

    let legacy_home_before = hash_tree(&legacy_home_dir);
    let legacy_repo_home_before = hash_tree(&legacy_repo_home_dir);
    let legacy_repo_local_before = hash_tree(&legacy_repo_local_dir);

    let home_str = home.display().to_string();
    let custom_rs_home_str = custom_rs_home.display().to_string();
    let legacy_home_str = legacy_home_dir.display().to_string();
    let legacy_repo_home_str = legacy_repo_home_dir.display().to_string();
    let repo_home_str = repo_home.display().to_string();
    let wt_home_str = wt_home.display().to_string();
    let repo_local_str = repo_local.display().to_string();
    let wt_local_str = wt_local.display().to_string();

    // 1. Default Home layout with inherited `ANVIL_ROOT` & `ANVIL_HOME` -> MCP init, CLI status,
    //    MCP status (primary + linked worktree) all return identical Rust identity & paths.
    let home_env = [
        ("HOME", home_str.as_str()),
        ("ANVIL_ROOT", legacy_repo_home_str.as_str()),
        ("ANVIL_HOME", legacy_home_str.as_str()),
    ];
    let mut mcp_home = StdioMcpProcess::spawn(
        &["--cwd", &repo_home_str, "mcp", "--planning"],
        &home_env,
        false,
    );
    let (mcp_init_home, _) =
        mcp_home.call_ok_timed("init_project", json!({ "name": "Parity Home" }));
    let (mcp_status_home, _) = mcp_home.call_ok_timed("get_project_status", json!({}));
    let (mcp_status_wt, _) =
        mcp_home.call_ok_timed("get_project_status", json!({ "cwd": wt_home_str }));
    let (trailing, stderr) = mcp_home.shutdown_cleanly();
    assert!(trailing.is_empty());
    assert!(stderr.is_empty());

    let cli_status_home =
        run_cli_with_env_ok(&["--cwd", &repo_home_str, "--json", "status"], &home_env);
    let cli_status_wt =
        run_cli_with_env_ok(&["--cwd", &wt_home_str, "--json", "status"], &home_env);

    for field in [
        "project_id",
        "workspace_key",
        "workspace_dir",
        "state_dir",
        "managed_prds_dir",
        "prd_path",
    ] {
        assert_eq!(
            mcp_init_home[field], cli_status_home["data"][field],
            "default home init_project vs CLI status mismatch on `{field}`"
        );
        assert_eq!(
            mcp_status_home[field], cli_status_home["data"][field],
            "default home MCP status vs CLI status mismatch on `{field}`"
        );
        assert_eq!(
            mcp_status_wt[field], cli_status_wt["data"][field],
            "default home worktree MCP status vs CLI status mismatch on `{field}`"
        );
        assert_eq!(
            cli_status_wt["data"][field], cli_status_home["data"][field],
            "default home worktree vs primary mismatch on `{field}`"
        );
    }
    assert!(
        Path::new(mcp_init_home["state_dir"].as_str().expect("state_dir"))
            .starts_with(home.join(".anvil-rs").join("workspaces"))
    );

    // 2. Custom `ANVIL_RS_HOME` layout: CLI init, MCP status (primary + worktree), CLI status parity.
    let rs_home_env = [
        ("HOME", home_str.as_str()),
        ("ANVIL_RS_HOME", custom_rs_home_str.as_str()),
        ("ANVIL_ROOT", legacy_repo_home_str.as_str()),
        ("ANVIL_HOME", legacy_home_str.as_str()),
    ];
    let cli_init_rs = run_cli_with_env_ok(
        &[
            "--cwd",
            &repo_home_str,
            "--json",
            "init",
            "--name",
            "Parity RS Home",
        ],
        &rs_home_env,
    );
    let mut mcp_rs = StdioMcpProcess::spawn(
        &["--cwd", &repo_home_str, "mcp", "--planning"],
        &rs_home_env,
        false,
    );
    let (mcp_status_rs, _) = mcp_rs.call_ok_timed("get_project_status", json!({}));
    let (mcp_status_rs_wt, _) =
        mcp_rs.call_ok_timed("get_project_status", json!({ "cwd": wt_home_str }));
    let (trailing_rs, stderr_rs) = mcp_rs.shutdown_cleanly();
    assert!(trailing_rs.is_empty());
    assert!(stderr_rs.is_empty());

    for field in [
        "project_id",
        "workspace_key",
        "workspace_dir",
        "state_dir",
        "managed_prds_dir",
        "prd_path",
    ] {
        assert_eq!(
            mcp_status_rs[field], cli_init_rs["data"][field],
            "ANVIL_RS_HOME MCP status vs CLI init mismatch on `{field}`"
        );
        assert_eq!(
            mcp_status_rs_wt[field], cli_init_rs["data"][field],
            "ANVIL_RS_HOME worktree MCP status vs CLI init mismatch on `{field}`"
        );
    }
    assert!(
        Path::new(mcp_status_rs["state_dir"].as_str().expect("state_dir"))
            .starts_with(custom_rs_home.join("workspaces"))
    );

    // 3. Explicit local `<repo>/.anvil-rs` layout: MCP init, CLI status, worktree parity.
    let mut mcp_local = StdioMcpProcess::spawn(
        &["--cwd", &repo_local_str, "mcp", "--planning"],
        &home_env,
        false,
    );
    let (mcp_init_local, _) = mcp_local.call_ok_timed(
        "init_project",
        json!({ "name": "Parity Local", "layout": "local" }),
    );
    let (mcp_status_local_wt, _) =
        mcp_local.call_ok_timed("get_project_status", json!({ "cwd": wt_local_str }));
    let (trailing_l, stderr_l) = mcp_local.shutdown_cleanly();
    assert!(trailing_l.is_empty());
    assert!(stderr_l.is_empty());

    let cli_status_local =
        run_cli_with_env_ok(&["--cwd", &repo_local_str, "--json", "status"], &home_env);
    let cli_status_local_wt =
        run_cli_with_env_ok(&["--cwd", &wt_local_str, "--json", "status"], &home_env);

    for field in [
        "project_id",
        "workspace_key",
        "workspace_dir",
        "state_dir",
        "managed_prds_dir",
        "prd_path",
    ] {
        assert_eq!(mcp_init_local[field], cli_status_local["data"][field]);
        assert_eq!(
            mcp_status_local_wt[field],
            cli_status_local_wt["data"][field]
        );
        assert_eq!(
            cli_status_local_wt["data"][field],
            cli_status_local["data"][field]
        );
    }
    assert!(
        Path::new(mcp_init_local["state_dir"].as_str().expect("state_dir")).ends_with(".anvil-rs")
    );

    // 4. Unsupported legacy overrides fail closed (startup CLI flags/env AND per-call MCP `state_dir`).
    for (label, extra_args, extra_env) in [
        (
            "--state-dir legacy .anvil",
            vec!["--state-dir", legacy_repo_home_str.as_str(), "mcp"],
            vec![("HOME", home_str.as_str())],
        ),
        (
            "ANVIL_RS_STATE_DIR legacy .anvil",
            vec!["mcp"],
            vec![
                ("HOME", home_str.as_str()),
                ("ANVIL_RS_STATE_DIR", legacy_repo_home_str.as_str()),
            ],
        ),
    ] {
        let mut cmd = Command::new(anvil_bin());
        cmd.args(&extra_args);
        for key in SCRUBBED_HARNESS_ENV {
            cmd.env_remove(key);
        }
        for (k, v) in &extra_env {
            cmd.env(k, v);
        }
        let out = cmd.output().expect("run invalid mcp override");
        assert!(!out.status.success(), "expected non-zero exit for {label}");
        assert!(
            out.stdout.is_empty(),
            "stdout must stay empty on failed mcp startup ({label}): {}",
            String::from_utf8_lossy(&out.stdout)
        );
        let stderr_text = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr_text.contains(".anvil"),
            "stderr should explain legacy rejection ({label}): {stderr_text}"
        );
    }

    // Live stdio MCP per-call `state_dir` rejection across legacy/unsafe targets.
    let legacy_sqlite_dir = tmp.path().join("legacy-v1-db");
    fs::create_dir_all(&legacy_sqlite_dir).expect("create legacy_sqlite_dir");
    fs::write(
        legacy_sqlite_dir.join("state.db"),
        synthetic_legacy_sqlite_v1_bytes(),
    )
    .expect("write v1 state.db");
    let legacy_sqlite_before = hash_tree(&legacy_sqlite_dir);

    let mut bad_targets = vec![
        legacy_repo_home_str.clone(),
        legacy_sqlite_dir.display().to_string(),
        "/".to_owned(),
        repo_home.join(".git").display().to_string(),
    ];
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_ancestor = tmp.path().join("sym-legacy-ancestor");
        symlink(&legacy_repo_home_dir, &sym_ancestor).expect("symlink legacy ancestor");
        bad_targets.push(sym_ancestor.join("child").display().to_string());
    }

    let mut mcp_err = StdioMcpProcess::spawn(
        &["--cwd", &repo_home_str, "mcp", "--planning"],
        &home_env,
        false,
    );
    for bad_target in &bad_targets {
        let (resp, _) = mcp_err.call_raw_timed(
            "init_project",
            json!({ "name": "Should Fail", "state_dir": bad_target }),
        );
        assert_eq!(
            resp["result"]["isError"], true,
            "expected MCP tool error for state_dir={bad_target:?}, got {resp}"
        );
        assert_eq!(
            resp["result"]["structuredContent"]["ok"], false,
            "expected ok=false for state_dir={bad_target:?}, got {resp}"
        );
        assert_eq!(
            resp["result"]["structuredContent"]["error"]["code"], "invalid_state_root",
            "expected invalid_state_root for state_dir={bad_target:?}, got {resp}"
        );
    }
    let (trailing_e, stderr_e) = mcp_err.shutdown_cleanly();
    assert!(trailing_e.is_empty());
    assert!(stderr_e.is_empty());

    // 5. All legacy source file hashes remain 100% unchanged!
    assert_eq!(hash_tree(&legacy_home_dir), legacy_home_before);
    assert_eq!(hash_tree(&legacy_repo_home_dir), legacy_repo_home_before);
    assert_eq!(hash_tree(&legacy_repo_local_dir), legacy_repo_local_before);
    assert_eq!(hash_tree(&legacy_sqlite_dir), legacy_sqlite_before);
}
