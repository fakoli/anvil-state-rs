#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! End-to-end stdio integration & latency TDD suite for `anvil-rs mcp` (`T014.3`, `R018`, `OQ002`).
//!
//! Spawns the real native `anvil-rs` single binary over stdin/stdout pipes to verify:
//! - Zero Python dependency (works with empty/python-free `PATH`),
//! - `OQ002` dynamic 27-vs-39 tool surface gating (`--planning`, `--no-planning`,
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

fn run_cli_ok(args: &[&str], home: &Path) -> Value {
    let mut cmd = Command::new(anvil_bin());
    cmd.args(args);
    for var in SCRUBBED_HARNESS_ENV {
        cmd.env_remove(var);
    }
    cmd.env("HOME", home);
    let out = cmd.output().expect("run anvil-rs cli");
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
fn mcp_stdio_launches_without_python_and_enforces_27_vs_39_surface_gating() {
    let _serial = STDIO_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_tmp, home, _repo) = make_temp_workspace();
    let home_str = home.display().to_string();

    // 1. Default lean surface with empty `PATH` (zero Python dependency).
    let mut lean = StdioMcpProcess::spawn(&["mcp"], &[("HOME", &home_str)], true);
    let lean_tools = lean.list_tools();
    assert_eq!(
        lean_tools.len(),
        27,
        "default lean mode must expose 27 tools"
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

    // 2. Explicit `--planning` flag -> 39 tools.
    let mut full = StdioMcpProcess::spawn(&["mcp", "--planning"], &[("HOME", &home_str)], true);
    assert_eq!(full.list_tools().len(), 39);
    let (desc, _) = full.call_ok_timed("describe_surface", json!({}));
    assert_eq!(desc["mode"], "full_with_planning");
    assert_eq!(desc["reason"], "cli_planning_flag");
    assert_eq!(desc["visible_tool_count"], 39);
    let (trailing, stderr) = full.shutdown_cleanly();
    assert!(trailing.is_empty());
    assert!(stderr.is_empty());

    // 3. `ANVIL_MCP_PLANNING=1` env var -> 39 tools.
    let mut env_full = StdioMcpProcess::spawn(
        &["mcp"],
        &[("HOME", &home_str), ("ANVIL_MCP_PLANNING", "1")],
        true,
    );
    assert_eq!(env_full.list_tools().len(), 39);
    let (desc, _) = env_full.call_ok_timed("describe_surface", json!({}));
    assert_eq!(desc["reason"], "planning_env_enabled");
    let _ = env_full.shutdown_cleanly();

    // 4. `--harness claude-code` (deferred-loading harness) -> 39 tools automatically.
    let mut claude = StdioMcpProcess::spawn(
        &["mcp", "--harness", "claude-code"],
        &[("HOME", &home_str)],
        true,
    );
    assert_eq!(claude.list_tools().len(), 39);
    let (desc, _) = claude.call_ok_timed("describe_surface", json!({}));
    assert_eq!(desc["reason"], "deferred_loading_harness");
    assert_eq!(desc["detected_harness"], "claude-code");
    assert_eq!(desc["deferred_loading_supported"], true);
    let _ = claude.shutdown_cleanly();

    // 5. `--harness claude-code --no-deferred-loading` -> 27 tools.
    let mut no_defer = StdioMcpProcess::spawn(
        &["mcp", "--harness", "claude-code", "--no-deferred-loading"],
        &[("HOME", &home_str)],
        true,
    );
    assert_eq!(no_defer.list_tools().len(), 27);
    let _ = no_defer.shutdown_cleanly();

    // 6. `--harness codex --deferred-loading` -> 39 tools.
    let mut force_defer = StdioMcpProcess::spawn(
        &["mcp", "--harness", "codex", "--deferred-loading"],
        &[("HOME", &home_str)],
        true,
    );
    assert_eq!(force_defer.list_tools().len(), 39);
    let (desc, _) = force_defer.call_ok_timed("describe_surface", json!({}));
    assert_eq!(desc["reason"], "deferred_loading_flag");
    let _ = force_defer.shutdown_cleanly();

    // 7. `--harness claude-code --no-planning` -> 27 tools (`--no-planning` overrides everything).
    let mut no_plan = StdioMcpProcess::spawn(
        &["mcp", "--harness", "claude-code", "--no-planning"],
        &[("HOME", &home_str), ("ANVIL_MCP_PLANNING", "1")],
        true,
    );
    assert_eq!(no_plan.list_tools().len(), 27);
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
fn mcp_stdio_honors_global_cli_flags_and_fails_closed_without_polluting_stdout() {
    let _serial = STDIO_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (tmp, home, repo) = make_temp_workspace();
    let home_str = home.display().to_string();
    let repo_str = repo.display().to_string();
    let custom_state = tmp.path().join("explicit-state/.anvil");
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
fn mcp_stdio_warm_round_trip_latency_stays_under_20ms_p95() {
    let _serial = STDIO_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    const WARMUP_ROUNDS: usize = 1;
    const MEASURED_ROUNDS: usize = 12;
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

    // Combined p95 across all 48 warm calls (`status`, `claim`, `progress`, `submit`)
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
