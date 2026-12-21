#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Exercise the native `anvil-rs mcp` process over real JSON-RPC pipes.
//! The CLI initializes and plans each workspace. All clients see the same tools.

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

// Keep Git configuration, user state and harness discovery inside the fixture.
fn isolated_command(program: &str) -> Command {
    let mut command = Command::new(program);
    command.env_clear().env("GIT_CONFIG_NOSYSTEM", "1");
    for key in ["PATH", "SYSTEMROOT", "TMPDIR", "TMP", "TEMP"] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    command
}

fn anvil_bin() -> &'static str {
    env!("CARGO_BIN_EXE_anvil-rs")
}

fn build_batch_prd(task_count: usize) -> String {
    let mut prd = String::from(
        "# PRD: Stdio Latency Benchmark\n\n\
         ## Summary\n\n\
         Verify warm stdio round-trip latency across status, claim, task lookup, and submit.\n\n\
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
         - All benchmark tasks transition cleanly through claim, task lookup, and submit.\n\n\
         ## Features\n\n\
         ### F001: Native Stdio MCP\n\n\
         Core execution handlers over stdio.\n\n\
         **Requirements:** R001\n\n\
         ## Tasks\n\n",
    );

    for idx in 1..=task_count {
        #[allow(
            clippy::let_underscore_must_use,
            reason = "fmt::Write for String is infallible"
        )]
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
             - `test -f README.md`\n\n"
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
        let mut cmd = isolated_command(anvil_bin());
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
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
        #[allow(
            clippy::let_underscore_must_use,
            reason = "best-effort trailing stdout drain before child.wait_with_output asserts exit status"
        )]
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
const COMBINED_P95_BUDGET_MS: f64 = if cfg!(debug_assertions) { 25.0 } else { 20.0 };

fn combined_p95_within_budget(p95_ms: f64) -> bool {
    p95_ms < COMBINED_P95_BUDGET_MS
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
    let root = fs::canonicalize(tmp.path()).expect("canonicalize tempdir");
    let home = root.join("home");
    let repo = root.join("repo");
    fs::create_dir_all(&home).expect("create fake home");
    init_git_repo(&repo, &home);
    (tmp, home, repo)
}

fn run_cli(args: &[&str], home: &Path) -> std::process::Output {
    let mut cmd = isolated_command(anvil_bin());
    cmd.args(args);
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
fn mcp_stdio_launches_without_python_and_exposes_one_tool_set() {
    let _serial = STDIO_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_tmp, home, repo) = make_temp_workspace();
    let cwd = repo.to_str().unwrap();
    let home_env = [("HOME", home.to_str().unwrap())];
    let legacy_env = [home_env[0], ("ANVIL_MCP_PLANNING", "1")];
    for (args, env) in [
        (&["--cwd", cwd, "mcp"][..], &home_env[..]),
        (
            &["--cwd", cwd, "mcp", "--harness", "claude-code"],
            &home_env,
        ),
        (&["--cwd", cwd, "mcp", "--harness", "codex"], &legacy_env),
    ] {
        let mut server = StdioMcpProcess::spawn(args, env, true);
        let tools = server.list_tools();
        let mut names: Vec<_> = tools
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "add_task",
                "apply",
                "ask",
                "claim",
                "get_packet",
                "get_task",
                "list_tasks",
                "parse_prd",
                "release",
                "show_prd",
                "status",
                "submit",
            ]
        );
        let description_chars: usize = tools
            .iter()
            .map(|tool| tool["description"].as_str().unwrap().chars().count())
            .sum();
        assert!(
            description_chars <= 10_000,
            "{description_chars} description characters"
        );

        for name in [
            "apply_review_decision",
            "assess_prd",
            "check_conflicts",
            "claim_task",
            "describe_surface",
            "edit_dependencies",
            "find_decisions",
            "generate_work_packet",
            "get_attempt_view",
            "get_dependency_graph",
            "get_next_task",
            "get_project_status",
            "get_project_summary",
            "init_project",
            "plan_tasks",
            "read_evidence_preflight",
            "release_task",
            "renew_claim",
            "review_prd",
            "review_tasks",
            "score_tasks",
            "submit_completion_evidence",
            "submit_progress",
            "update_task_status",
        ] {
            let (response, _) = server.call_raw_timed(name, json!({}));
            assert_eq!(response["error"]["code"], -32602, "{name}: {response}");
            assert_eq!(
                response["error"]["message"], "tool not found",
                "{name}: {response}"
            );
        }
        assert_eq!(server.shutdown_cleanly(), (String::new(), String::new()));
    }

    let help = run_cli(&["mcp", "--help"], &home);
    assert!(help.status.success());
    let flags = String::from_utf8(help.stdout).unwrap();
    assert!(flags.contains("--harness"));
    for retired in [
        "planning",
        "no-planning",
        "deferred-loading",
        "no-deferred-loading",
    ] {
        assert!(!flags.contains(&format!("--{retired}")), "{flags:?}");
        let flag = format!("--{retired}");
        let output = run_cli(&["mcp", &flag], &home);
        assert!(!output.status.success(), "{flag}");
        assert!(output.stdout.is_empty(), "{flag}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(&flag),
            "{output:?}"
        );
    }
}

#[test]
fn mcp_stdio_shows_only_verified_prd_context_like_the_cli() {
    let _serial = STDIO_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_tmp, home, repo) = make_temp_workspace();
    let cwd = repo.to_str().unwrap();
    let cli = |args: &[&str]| {
        run_cli_ok(&[&["--cwd", cwd, "--json"][..], args].concat(), &home)["data"].clone()
    };
    let init = cli(&["init"]);
    let state = Path::new(init["state_dir"].as_str().unwrap());
    let mut server = StdioMcpProcess::spawn(
        &["--cwd", cwd, "mcp"],
        &[("HOME", home.to_str().unwrap())],
        false,
    );
    let rich = concat!(
        "# Project: Draft\n## Summary\nSave work.\n## Goals\n- Keep changes.\n",
        "## Requirements\n- R001: Preserve drafts.\n\n",
        "## Target Users & Journeys\nOperators review saved drafts.\n\n",
        "## Architecture & Technical Constraints\n### Layout\n**Requirements:** R001\n\n",
        "```text\nsrc/\n    editor.rs\n```\n[Map](docs/map.svg)\n",
    );
    fs::write(repo.join("release.md"), rich).unwrap();
    let (parsed, _) = server.call_ok_timed("parse_prd", json!({"id":"v4", "file":"release.md"}));
    let managed = Path::new(parsed["managed_prd_path"].as_str().unwrap());
    assert_eq!(fs::read_to_string(managed).unwrap(), rich);
    let snapshot = || ["events.jsonl", "state.db"].map(|name| fs::read(state.join(name)).unwrap());
    let before = snapshot();

    let mut check_display = |context: Value| {
        let expected = cli(&["prd", "show", "--id", "v4"]);
        let (shown, _) = server.call_ok_timed("show_prd", json!({"prd":"v4"}));
        for (field, value) in expected.as_object().unwrap() {
            assert_eq!(shown.get(field), Some(value), "{field}");
        }
        assert_eq!(shown["title"], expected["lineage"]["title"]);
        assert_eq!(shown["status"], expected["lineage"]["status"]);
        assert_eq!(
            shown["source_sha256"],
            anvil_core::sha256_hex(rich.as_bytes())
        );
        assert_eq!(shown["rich_context"], context);
    };
    let expected_rich = json!(anvil_core::parse_prd(rich).unwrap().rich_context);
    check_display(expected_rich.clone());
    // R012: editing the editable file preserves the verified submitted copy and reports divergence.
    fs::write(managed, "stale").unwrap();
    check_display(expected_rich);
    assert_eq!(fs::read_to_string(managed).unwrap(), "stale");
    // When no verified copy is available and the editable file diverges or is missing, withhold rich_context.
    let verified_copy = state
        .join("prd-sources")
        .join(format!("{}.md", anvil_core::sha256_hex(rich.as_bytes())));
    fs::remove_file(&verified_copy).unwrap();
    check_display(Value::Null);
    fs::remove_file(managed).unwrap();
    check_display(Value::Null);

    fs::write(
        repo.join("invalid.md"),
        format!("{rich}\n## Target Users & Journeys\nDuplicate.\n"),
    )
    .unwrap();
    for (file, code) in [
        ("absent.md", "io_error"),
        ("invalid.md", "prd_parse_failed"),
    ] {
        let out = run_cli(
            &[
                "--cwd", cwd, "--json", "prd", "parse", "--id", "v4", "--file", file,
            ],
            &home,
        );
        assert!(!out.status.success());
        let expected: Value = serde_json::from_slice(&out.stdout).unwrap();
        let (response, _) = server.call_raw_timed("parse_prd", json!({"id":"v4", "file":file}));
        let error = &response["result"]["structuredContent"]["error"];
        assert_eq!(error["code"], code, "{response}");
        assert_eq!(error["code"], expected["error"]["code"]);
    }
    assert_eq!(server.shutdown_cleanly(), (String::new(), String::new()));
    assert_eq!(snapshot(), before);
    assert!(!managed.exists());
}

fn approve_and_plan(global: &[&str], home: &Path) {
    for step in [&["prd", "approve"][..], &["plan"]] {
        run_cli_ok(
            &[global, &["--json", "--actor", "human:lead"], step].concat(),
            home,
        );
    }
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

    let global: &[&str] = &[
        "--cwd",
        &repo_str,
        "--state-dir",
        &custom_state_str,
        "--prd",
        "feature-x",
    ];
    run_cli_ok(&[global, &["--json", "init"]].concat(), &home);
    let mut proc = StdioMcpProcess::spawn(
        &[
            global,
            &[
                "--actor",
                "cli-mcp-actor",
                "--session-tag",
                "loop-cli",
                "mcp",
                "--harness",
                "agy",
            ],
        ]
        .concat(),
        &[("HOME", &home_str)],
        false,
    );
    let (parsed, _) = proc.call_ok_timed("parse_prd", json!({ "file": prd_path }));
    assert_eq!(parsed["prd_id"], "PRD-feature-x");
    approve_and_plan(global, &home);

    let (list, _) = proc.call_ok_timed("list_tasks", json!({}));
    assert_eq!(list["total"], 1);
    assert_eq!(list["tasks"][0]["task_id"], "feature-x:T001");
    let (claimed, _) = proc.call_ok_timed("claim", json!({ "task_id": "T001" }));
    let claim = &claimed["claim"];
    assert_eq!(claim["task_id"], "feature-x:T001");
    assert_eq!(claim["holder"], "cli-mcp-actor");
    assert_eq!(claim["harness_name"], "antigravity");
    assert_eq!(claim["session_tag"], "loop-cli");

    let (status, _) = proc.call_ok_timed("status", json!({}));
    assert_eq!(status["state_dir"], custom_state_str);
    assert_eq!(status["active_claims_count"], 1);
    let (packet, _) = proc.call_ok_timed(
        "get_packet",
        json!({"task_id": "T001", "write_to_packets_dir": true}),
    );
    assert_eq!(packet["task_id"], "feature-x:T001");
    let written = Path::new(packet["written_path"].as_str().unwrap());
    assert!(written.starts_with(custom_state.join("packets")));
    assert_eq!(fs::read_to_string(written).unwrap(), packet["markdown"]);

    proc.call_ok_timed("release", json!({"claim_id":claim["claim_id"]}));
    let (after, _) = proc.call_ok_timed("status", json!({}));
    assert_eq!(after["active_claims_count"], 0);
    let (applied, _) = proc.call_ok_timed("apply", json!({"task_id":"T001", "supersede":true}));
    assert_eq!(applied["closed"].as_array().unwrap().len(), 1);
    assert_eq!(proc.shutdown_cleanly(), (String::new(), String::new()));

    // Invalid `--cwd` with `--json` MUST emit ZERO bytes on stdout and redacted error on stderr.
    let secret = "ghp_0123456789abcdefghijklmnopqrstuvwxyz";
    let bad_cwd = format!("/nonexistent/{secret}/repo");
    let out_bad_cwd = run_cli(&["--json", "--cwd", &bad_cwd, "mcp"], &home);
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

    // Invalid secret-like `--harness` fails closed on stderr with zero stdout bytes.
    let out_bad_harness = run_cli(&["--json", "mcp", "--harness", secret], &home);
    assert!(!out_bad_harness.status.success());
    assert!(out_bad_harness.stdout.is_empty());
    let stderr_harness = String::from_utf8_lossy(&out_bad_harness.stderr);
    assert!(
        !stderr_harness.contains(secret),
        "secret leaked in --harness error: {stderr_harness}"
    );
}

#[test]
fn mcp_stdio_rejects_unknown_fields_before_mutating_state_or_running_commands() {
    let _serial = STDIO_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_tmp, home, repo) = make_temp_workspace();
    let cwd = repo.to_str().unwrap();
    fs::write(repo.join("prd.md"), build_batch_prd(2)).unwrap();
    let init = run_cli_ok(&["--cwd", cwd, "--json", "init"], &home);
    let state = Path::new(init["data"]["state_dir"].as_str().unwrap());
    run_cli_ok(&["--cwd", cwd, "--json", "prd", "parse"], &home);
    approve_and_plan(&["--cwd", cwd], &home);
    let mut server = StdioMcpProcess::spawn(
        &["--cwd", cwd, "--actor", "worker", "mcp"],
        &[("HOME", home.to_str().unwrap())],
        false,
    );
    let (claimed, _) = server.call_ok_timed("claim", json!({"task_id":"T001"}));
    let claim_id = &claimed["claim"]["claim_id"];
    let checkout = Path::new(claimed["worktree_path"].as_str().unwrap());
    let before = hash_tree(state);
    for (name, mut args) in [
        ("status", json!({})),
        ("show_prd", json!({})),
        ("list_tasks", json!({})),
        ("get_task", json!({"task_id":"T001"})),
        ("claim", json!({"task_id":"T002"})),
        (
            "add_task",
            json!({"title":"Unexpected", "check":"cargo test", "claim":true}),
        ),
        (
            "get_packet",
            json!({"task_id":"T001", "write_to_packets_dir":true}),
        ),
        ("parse_prd", json!({"id":"another","file":"prd.md"})),
        (
            "submit",
            json!({"task_id":"T001","claim":claim_id,"cwd":checkout,"commands":["touch unexpected"]}),
        ),
        ("release", json!({"claim_id":claim_id})),
        ("apply", json!({"task_id":"T002","supersede":true})),
    ] {
        args["unexpected"] = json!(true);
        let (response, _) = server.call_raw_timed(name, args);
        assert_eq!(response["result"]["isError"], true, "{name}: {response}");
        assert!(
            response["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("unknown field"),
            "{name}: {response}"
        );
        assert_eq!(hash_tree(state), before, "{name} changed state");
    }
    assert!(!checkout.join("unexpected").exists());
    assert_eq!(server.shutdown_cleanly(), (String::new(), String::new()));
}

#[test]
fn mcp_submits_the_exact_task_recovered_by_the_cli() {
    let _serial = STDIO_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_tmp, home, repo) = make_temp_workspace();
    fs::write(repo.join("prd.md"), build_batch_prd(1)).unwrap();
    let cwd = repo.to_str().unwrap();
    let cli = |actor, args: &[&str]| {
        let mut command = vec!["--cwd", cwd, "--actor", actor, "--json"];
        command.extend_from_slice(args);
        run_cli_ok(&command, &home)
    };
    let init = cli("human:lead", &["init"]);
    cli("human:lead", &["prd", "parse"]);
    approve_and_plan(&["--cwd", cwd], &home);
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
    let checkout = Path::new(recovered["data"]["worktree_path"].as_str().unwrap());
    git(
        checkout,
        &home,
        &["commit", "--allow-empty", "-m", "recovered work"],
    );
    let head = git(checkout, &home, &["rev-parse", "HEAD"]);
    assert_ne!(head, git(&repo, &home, &["rev-parse", "HEAD"]));

    let mut client = StdioMcpProcess::spawn(
        &["--cwd", cwd, "--actor", "worker", "mcp"],
        &[("HOME", home.to_str().unwrap())],
        false,
    );
    let (task, _) = client.call_ok_timed("get_task", json!({"task_id":"T001","prd":"PRD-default"}));
    assert_eq!(task["active_claim"]["claim_id"], *claim);
    let (submitted, _) = client.call_ok_timed(
        "submit",
        json!({"task_id":"T001","prd":"PRD-default","claim":claim,"commands":["test -f README.md"],"cwd":checkout}),
    );
    assert_eq!(submitted["status"], "needs_review");
    assert_eq!(submitted["claim_id"], *claim);
    assert_eq!(submitted["commit_sha"], head);
    assert_eq!(client.shutdown_cleanly(), (String::new(), String::new()));
    let state = Path::new(init["data"]["state_dir"].as_str().unwrap());
    let events = fs::read_to_string(state.join("events.jsonl")).unwrap();
    let event: Value = serde_json::from_str(events.lines().last().unwrap()).unwrap();
    assert_eq!(event["payload"]["data"]["commit_sha"], head);
    assert_eq!(event["id"], submitted["event_id"]);
    assert!(!events.contains("claim_progress_recorded"));
    let sibling = cli("worker", &["show", "default:T001"]);
    // The sibling is unchanged. Its overlap now points to the recovered holder.
    let mut expected = before["data"].clone();
    assert_eq!(expected["overlaps"].as_array().unwrap().len(), 1);
    assert_eq!(expected["overlaps"][0]["task_id"], "T001");
    assert_eq!(expected["overlaps"][0]["holder"], Value::Null);
    expected["overlaps"][0]["holder"] = json!("worker");
    assert_eq!(sibling["data"], expected);
}

fn check_latency_budget(
    phase: &str,
    observed_ms: f64,
    budget_ms: f64,
    max_ms: f64,
) -> Result<(), String> {
    if observed_ms >= budget_ms {
        return Err(format!(
            "phase={phase} exceeded budget: observed={observed_ms:.2} ms >= budget={budget_ms:.2} ms (max_sample={max_ms:.2} ms)"
        ));
    }
    Ok(())
}

#[test]
fn latency_over_budget_control_identifies_phase_and_retains_sample() {
    let err = check_latency_budget(
        "command:combined_p95",
        COMBINED_P95_BUDGET_MS,
        COMBINED_P95_BUDGET_MS,
        42.5,
    )
    .expect_err("over-budget combined p95 must fail deterministically");
    assert!(err.contains("phase=command:combined_p95"), "{err}");
    assert!(err.contains("max_sample=42.50 ms"), "{err}");

    let op_err = check_latency_budget("command:submit_p95", 21.75, 20.0, 35.0)
        .expect_err("over-budget release submit p95 must fail deterministically");
    assert!(op_err.contains("phase=command:submit_p95"), "{op_err}");
    assert!(op_err.contains("observed=21.75 ms"), "{op_err}");
    assert!(op_err.contains("max_sample=35.00 ms"), "{op_err}");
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

    assert!(combined_p95_within_budget(19.999));
    assert_eq!(combined_p95_within_budget(20.0), cfg!(debug_assertions));
    assert_eq!(combined_p95_within_budget(24.999), cfg!(debug_assertions));
    assert!(!combined_p95_within_budget(25.0));
}

// Keep the historical name for CI filters and comparisons across runs.
#[test]
fn mcp_stdio_warm_round_trip_latency_stays_under_20ms_p95() {
    let _serial = STDIO_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    const WARMUP_ROUNDS: usize = 1;
    const TOTAL_TASKS: usize = WARMUP_ROUNDS + MEASURED_ROUNDS;
    let setup_started = Instant::now();
    let (tmp, home, repo) = make_temp_workspace();
    fs::write(repo.join("prd.md"), build_batch_prd(TOTAL_TASKS)).expect("write batch prd");
    git(&repo, &home, &["add", "prd.md"]);
    git(&repo, &home, &["commit", "-q", "-m", "benchmark"]);
    let head = git(&repo, &home, &["rev-parse", "HEAD"]);

    let cwd = repo.to_str().unwrap();
    run_cli_ok(&["--cwd", cwd, "--json", "init"], &home);
    run_cli_ok(&["--cwd", cwd, "--json", "prd", "parse"], &home);
    approve_and_plan(&["--cwd", cwd], &home);

    // Prepare all linked checkouts during setup so `git worktree add` I/O does not
    // contend with the contractual MCP stdio round-trip measurements.
    let checkouts: Vec<PathBuf> = (1..=TOTAL_TASKS)
        .map(|idx| {
            let checkout = tmp.path().join(format!("checkout-{idx}"));
            add_linked_checkout(&repo, &home, &checkout);
            checkout
        })
        .collect();
    let setup_ms = setup_started.elapsed().as_secs_f64() * 1000.0;

    let launch_started = Instant::now();
    let mut proc = StdioMcpProcess::spawn(
        &["--cwd", cwd, "--actor", "bench-agent", "mcp"],
        &[("HOME", home.to_str().unwrap())],
        false,
    );
    let launch_ms = launch_started.elapsed().as_secs_f64() * 1000.0;

    let mut samples = ["status", "claim", "get_task", "submit"]
        .map(|name| (name, Vec::with_capacity(MEASURED_ROUNDS)));
    let mut all_samples = Vec::with_capacity(MEASURED_ROUNDS * samples.len());
    for (idx, checkout) in (1..=TOTAL_TASKS).zip(checkouts.iter()) {
        let task_id = format!("T{idx:03}");
        let (status, status_time) = proc.call_ok_timed("status", json!({}));
        assert_eq!(status["task_total"], TOTAL_TASKS);
        let (claimed, claim_time) =
            proc.call_ok_timed("claim", json!({"task_id":task_id,"cwd":checkout}));
        let claim_id = claimed["claim"]["claim_id"].as_str().unwrap();
        assert_eq!(
            Path::new(claimed["worktree_path"].as_str().unwrap()),
            checkout.canonicalize().unwrap()
        );
        let (task, task_time) = proc.call_ok_timed("get_task", json!({"task_id":task_id}));
        assert_eq!(task["active_claim"]["claim_id"], claim_id);
        let (submitted, submit_time) = proc.call_ok_timed(
            "submit",
            json!({
                "task_id": task_id,
                "cwd": checkout,
                "commands": ["test -f README.md"],
                "files_changed": [format!("src/bench_{idx:03}.rs")]
            }),
        );
        assert_eq!(submitted["status"], "needs_review");
        assert_eq!(submitted["commit_sha"], head);
        assert_eq!(submitted["advisory_only"], true);
        assert!(submitted["evidence_gate_preview"].is_object());
        assert_eq!(
            submitted["evidence_gate"],
            submitted["evidence_gate_preview"]
        );
        if idx > WARMUP_ROUNDS {
            let durations = [status_time, claim_time, task_time, submit_time];
            for ((_, timings), duration) in samples.iter_mut().zip(durations) {
                timings.push(duration);
            }
            all_samples.extend(durations);
        }
    }
    assert_eq!(proc.shutdown_cleanly(), (String::new(), String::new()));

    let p95_all = percentile_ms(&all_samples, 0.95);
    let max_all = percentile_ms(&all_samples, 1.0);
    eprintln!(
        "warm stdio (ms): setup={setup_ms:.2} launch={launch_ms:.2} all_p95={p95_all:.2} all_max={max_all:.2}"
    );
    let mut op_metrics = serde_json::Map::new();
    for (name, timings) in samples {
        let median = percentile_ms(&timings, 0.50);
        let p95 = percentile_ms(&timings, 0.95);
        let max_sample = percentile_ms(&timings, 1.0);
        eprintln!("{name} median={median:.2} ms p95={p95:.2} ms max={max_sample:.2} ms");
        op_metrics.insert(
            name.to_owned(),
            json!({
                "median_ms": (median * 100.0).round() / 100.0,
                "p95_ms": (p95 * 100.0).round() / 100.0,
                "max_ms": (max_sample * 100.0).round() / 100.0,
            }),
        );
        if let Err(msg) =
            check_latency_budget(&format!("command:{name}_median"), median, 20.0, max_sample)
        {
            panic!("{msg}");
        }
        #[cfg(not(debug_assertions))]
        if let Err(msg) =
            check_latency_budget(&format!("command:{name}_p95"), p95, 20.0, max_sample)
        {
            panic!("{msg}");
        }
    }
    eprintln!(
        "MCP_LATENCY_DIAGNOSTIC_JSON={}",
        json!({
            "profile": if cfg!(debug_assertions) { "debug" } else { "release" },
            "setup_ms": (setup_ms * 100.0).round() / 100.0,
            "launch_ms": (launch_ms * 100.0).round() / 100.0,
            "combined_p95_ms": (p95_all * 100.0).round() / 100.0,
            "combined_max_ms": (max_all * 100.0).round() / 100.0,
            "budget_ms": COMBINED_P95_BUDGET_MS,
            "ops": op_metrics,
        })
    );
    assert!(
        combined_p95_within_budget(p95_all),
        "phase=command:combined_p95 exceeded budget: observed={p95_all:.2} ms >= budget={COMBINED_P95_BUDGET_MS} ms (max_sample={max_all:.2} ms, setup_ms={setup_ms:.2}, launch_ms={launch_ms:.2})"
    );

    // Cross-check state via regular CLI subcommand on the exact same binary (zero version skew).
    let cli_status = run_cli_ok(&["--cwd", cwd, "--json", "status"], &home);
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
    let mut cmd = isolated_command(anvil_bin());
    cmd.args(args);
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

fn git(repo: &Path, home: &Path, args: &[&str]) -> String {
    let out = isolated_command("git")
        .current_dir(repo)
        .env("HOME", home)
        .args(args)
        .output()
        .expect("run git");
    assert!(out.status.success(), "git {args:?} failed: {out:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn init_git_repo(repo: &Path, home: &Path) {
    fs::create_dir_all(repo).expect("create repo");
    git(repo, home, &["init", "-q", "-b", "main"]);
    git(repo, home, &["config", "user.name", "Anvil Parity Test"]);
    git(
        repo,
        home,
        &["config", "user.email", "anvil-parity@example.test"],
    );
    fs::write(repo.join("README.md"), "parity\n").expect("write README");
    git(repo, home, &["add", "README.md"]);
    git(repo, home, &["commit", "-q", "-m", "init"]);
}

fn add_linked_checkout(repo: &Path, home: &Path, checkout: &Path) {
    git(
        repo,
        home,
        &["worktree", "add", "-q", checkout.to_str().unwrap()],
    );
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
    for (repo, checkout) in [(&repo_home, &wt_home), (&repo_local, &wt_local)] {
        init_git_repo(repo, &home);
        add_linked_checkout(repo, &home, checkout);
    }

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

    // 1. Default Home layout with inherited `ANVIL_ROOT` & `ANVIL_HOME` -> CLI init, CLI status,
    //    MCP status (primary + linked worktree) all return identical Rust identity & paths.
    let home_env = [
        ("HOME", home_str.as_str()),
        ("ANVIL_ROOT", legacy_repo_home_str.as_str()),
        ("ANVIL_HOME", legacy_home_str.as_str()),
    ];
    run_cli_with_env_ok(
        &[
            "--cwd",
            &repo_home_str,
            "--json",
            "init",
            "--name",
            "Parity Home",
        ],
        &home_env,
    );
    let mut mcp_home = StdioMcpProcess::spawn(&["--cwd", &repo_home_str, "mcp"], &home_env, false);
    let (mcp_status_home, _) = mcp_home.call_ok_timed("status", json!({}));
    let (mcp_status_wt, _) = mcp_home.call_ok_timed("status", json!({ "cwd": wt_home_str }));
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
        Path::new(mcp_status_home["state_dir"].as_str().expect("state_dir"))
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
    let mut mcp_rs = StdioMcpProcess::spawn(&["--cwd", &repo_home_str, "mcp"], &rs_home_env, false);
    let (mcp_status_rs, _) = mcp_rs.call_ok_timed("status", json!({}));
    // A direct state override affects one request, even from a linked checkout.
    let (direct, _) = mcp_rs.call_ok_timed(
        "status",
        json!({
            "cwd": wt_home_str,
            "state_dir": mcp_status_home["state_dir"]
        }),
    );
    assert_eq!(direct["state_dir"], mcp_status_home["state_dir"]);
    assert_eq!(direct["name"], "Parity Home");
    let (mcp_status_rs_wt, _) = mcp_rs.call_ok_timed("status", json!({ "cwd": wt_home_str }));
    assert_eq!(mcp_status_rs_wt["name"], "Parity RS Home");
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

    // 3. Explicit local `<repo>/.anvil-rs` layout: CLI init, CLI status, worktree parity.
    run_cli_with_env_ok(
        &[
            "--cwd",
            &repo_local_str,
            "--json",
            "init",
            "--name",
            "Parity Local",
            "--layout",
            "local",
        ],
        &home_env,
    );
    let mut mcp_local =
        StdioMcpProcess::spawn(&["--cwd", &repo_local_str, "mcp"], &home_env, false);
    let (mcp_status_local, _) = mcp_local.call_ok_timed("status", json!({}));
    let (mcp_status_local_wt, _) =
        mcp_local.call_ok_timed("status", json!({ "cwd": wt_local_str }));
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
        assert_eq!(mcp_status_local[field], cli_status_local["data"][field]);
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
        Path::new(mcp_status_local["state_dir"].as_str().expect("state_dir"))
            .ends_with(".anvil-rs")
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
        let mut cmd = isolated_command(anvil_bin());
        cmd.args(&extra_args);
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

    #[cfg_attr(not(unix), allow(unused_mut))]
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

    let mut mcp_err = StdioMcpProcess::spawn(&["--cwd", &repo_home_str, "mcp"], &home_env, false);
    for bad_target in &bad_targets {
        let (resp, _) = mcp_err.call_raw_timed("parse_prd", json!({ "state_dir": bad_target }));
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

#[test]
fn gap_history_7_all_clients_resolve_one_state_folder_from_a_nested_directory() {
    let _serial = STDIO_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_tmp, home, repo) = make_temp_workspace();
    let init = run_cli_ok(&["--cwd", repo.to_str().unwrap(), "--json", "init"], &home);
    let nested = repo.join("src").join("nested");
    fs::create_dir_all(&nested).unwrap();
    let cwd = nested.to_str().unwrap();
    let run = |args: &[&str]| run_cli_ok(&[&["--cwd", cwd, "--json"][..], args].concat(), &home);
    let cli = run(&["status"]);
    let hook = run(&["hook", "smoke"]);
    let web = run(&["web", "enroll", "--read-only"]);
    let mut server = StdioMcpProcess::spawn(
        &["--cwd", cwd, "mcp"],
        &[("HOME", home.to_str().unwrap())],
        false,
    );
    let (mcp, _) = server.call_ok_timed("status", json!({}));
    assert_eq!(server.shutdown_cleanly(), (String::new(), String::new()));
    let expected = &init["data"]["state_dir"];
    assert!(expected.is_string());
    assert_eq!(cli["data"]["state_dir"], *expected);
    assert_eq!(mcp["state_dir"], *expected);
    assert_eq!(web["data"]["repository"]["state_dir"], *expected);
    assert_eq!(hook["data"]["state_initialized"], true);
    assert_eq!(hook["data"]["state_dir"], *expected);
}

#[test]
fn concurrent_cli_and_mcp_claim_grant_one_lease_and_report_one_conflict() {
    let _serial = STDIO_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (tmp, home, repo) = make_temp_workspace();
    fs::write(repo.join("prd.md"), build_batch_prd(1)).unwrap();
    let cwd = repo.to_str().unwrap();
    let init = run_cli_ok(&["--cwd", cwd, "--json", "init"], &home);
    run_cli_ok(&["--cwd", cwd, "--json", "prd", "parse"], &home);
    approve_and_plan(&["--cwd", cwd], &home);
    let left = tmp.path().join("left");
    let right = tmp.path().join("right");
    add_linked_checkout(&repo, &home, &left);
    add_linked_checkout(&repo, &home, &right);
    let mut mcp = StdioMcpProcess::spawn(
        &["--cwd", right.to_str().unwrap(), "--actor", "right", "mcp"],
        &[("HOME", home.to_str().unwrap())],
        false,
    );
    let barrier = std::sync::Barrier::new(2);
    let (cli, reply) = std::thread::scope(|scope| {
        let cli = scope.spawn(|| {
            barrier.wait();
            run_cli(
                &[
                    "--cwd",
                    left.to_str().unwrap(),
                    "--actor",
                    "left",
                    "--json",
                    "claim",
                    "T001",
                ],
                &home,
            )
        });
        barrier.wait();
        let (reply, _) = mcp.call_raw_timed("claim", json!({"task_id":"T001"}));
        (cli.join().unwrap(), reply)
    });
    assert_eq!(mcp.shutdown_cleanly(), (String::new(), String::new()));
    let body: Value = serde_json::from_slice(&cli.stdout).unwrap();
    let mcp = &reply["result"]["structuredContent"];
    assert_eq!(body["ok"], cli.status.success());
    let (winner, loser) = if cli.status.success() {
        (&body, mcp)
    } else {
        (mcp, &body)
    };
    assert_eq!(winner["ok"], true, "{body} / {reply}");
    assert_eq!(loser["error"]["code"], "claim_conflict", "{loser}");
    let state =
        anvil_store::ReadOnlyStore::open(init["data"]["state_dir"].as_str().unwrap()).unwrap();
    let active = state.list_active_claims().unwrap();
    assert_eq!(active.len(), 1);
    assert_eq!(state.list_claims().unwrap(), active);
    assert_eq!(active[0].task_id.as_str(), "T001");
    assert_eq!(
        active[0].holder.as_str(),
        if cli.status.success() {
            "left"
        } else {
            "right"
        }
    );
}

#[test]
fn cli_and_mcp_refuse_the_same_unverified_submission_without_mutating_it() {
    let _serial = STDIO_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (tmp, home, repo) = make_temp_workspace();
    fs::write(repo.join("prd.md"), build_batch_prd(1)).unwrap();
    let cwd = repo.to_str().unwrap();
    let init = run_cli_ok(&["--cwd", cwd, "--json", "init"], &home);
    run_cli_ok(&["--cwd", cwd, "--json", "prd", "parse"], &home);
    approve_and_plan(&["--cwd", cwd], &home);
    let checkout = tmp.path().join("review");
    add_linked_checkout(&repo, &home, &checkout);
    let mut mcp = StdioMcpProcess::spawn(
        &[
            "--cwd",
            checkout.to_str().unwrap(),
            "--actor",
            "builder",
            "mcp",
        ],
        &[("HOME", home.to_str().unwrap())],
        false,
    );
    mcp.call_ok_timed("claim", json!({"task_id":"T001"}));
    let (submission, _) = mcp.call_ok_timed(
        "submit",
        json!({"task_id":"T001","commands":["test -f README.md"],"files_changed":["src/bench_001.rs"]}),
    );
    assert_eq!(submission["status"], "needs_review");
    let state = anvil_store::Store::open(init["data"]["state_dir"].as_str().unwrap()).unwrap();
    let before = state.canonical_snapshot().unwrap();
    let out = run_cli(
        &[
            "--cwd",
            cwd,
            "--json",
            "apply",
            "T001",
            "--reviewer",
            "human:reviewer",
            "--decision",
            "approved",
        ],
        &home,
    );
    assert!(!out.status.success());
    let cli: Value = serde_json::from_slice(&out.stdout).unwrap();
    let (response, _) = mcp.call_raw_timed(
        "apply",
        json!({"task_id":"T001","reviewer":"human:reviewer","decision":"approved"}),
    );
    assert_eq!(mcp.shutdown_cleanly(), (String::new(), String::new()));
    assert_eq!(cli["error"]["code"], "evidence_gate_failed", "{cli}");
    assert_eq!(
        response["result"]["structuredContent"]["error"]["code"], cli["error"]["code"],
        "{response}"
    );
    assert_eq!(state.canonical_snapshot().unwrap(), before);
}

#[test]
fn gap_mkt_b_7_cli_and_mcp_add_agree_on_checks_claims_and_conflicting_files() {
    let _serial = STDIO_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_cli_tmp, cli_home, cli_repo) = make_temp_workspace();
    let (_mcp_tmp, mcp_home, mcp_repo) = make_temp_workspace();
    let cwd = cli_repo.to_str().unwrap();
    let cli = |actor: &str, args: &[&str], success: bool| {
        let output = run_cli(
            &[&["--cwd", cwd, "--actor", actor, "--json"][..], args].concat(),
            &cli_home,
        );
        let envelope: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(output.status.success(), success, "{envelope}");
        envelope[if success { "data" } else { "error" }].clone()
    };
    cli("owner", &["init"], true);
    let root = mcp_repo.to_str().unwrap();
    run_cli_ok(&["--cwd", root, "--json", "init"], &mcp_home);
    let mut mcp = StdioMcpProcess::spawn(
        &["--cwd", root, "mcp"],
        &[("HOME", mcp_home.to_str().unwrap())],
        false,
    );
    // Exercise both transports. The full command matrix lives in add_tdd.
    for check in [
        "true",
        "echo cargo test",
        "pytest --collect-only",
        "cargo test || true",
        "false | cat",
        r#"MODE="unit suite" true"#,
        "test -f missing -o 1",
        "exec test -f Cargo.toml && test -f missing",
        "python3 --version",
        "python3 -cpass",
        "cat",
        "npm test -v",
        "node",
    ] {
        let (reply, _) = mcp.call_raw_timed("add_task", json!({"title":"Bad check","check":check}));
        let error = &reply["result"]["structuredContent"]["error"];
        assert_eq!(error["code"], "invalid_input", "{reply}");
        let refused = cli("owner", &["add", "Bad check", "--check", check], false);
        assert_eq!(refused["code"], error["code"]);
    }
    let check = "test -f README.md";
    let added = cli(
        "owner",
        &["add", "Repair", "--check", check, "--file", "src"],
        true,
    );
    let (other, _) = mcp.call_ok_timed(
        "add_task",
        json!({"title":"Repair","check":check,"files":["src"],"actor":"owner"}),
    );
    assert_eq!(added, other);
    assert_eq!(added["task_id"], "small:T001");
    let id = added["task_id"].as_str().unwrap();
    let first = cli("owner", &["claim", id], true);
    let (second, _) = mcp.call_ok_timed("claim", json!({"task_id":id,"actor":"owner"}));
    assert_eq!(first["claim"]["task_id"], second["claim"]["task_id"]);
    assert_eq!(first["claim"]["holder"], second["claim"]["holder"]);
    let denied = cli(
        "peer",
        &[
            "add", "Overlap", "--file", "src/file", "--check", check, "--claim",
        ],
        false,
    );
    let (reply, _) = mcp.call_raw_timed(
        "add_task",
        json!({"title":"Overlap","files":["src/file"],"check":check,"claim":true,"actor":"peer"}),
    );
    let error = &reply["result"]["structuredContent"]["error"];
    for field in ["code", "holder", "created_task_id"] {
        assert_eq!(denied[field], error[field], "{field}: {reply}");
    }
    assert_eq!(error["code"], "file_conflict");
    assert_eq!(error["holder"], "owner");
    let retained = error["created_task_id"].as_str().unwrap();
    assert_ne!(retained, id);
    let (shown, _) = mcp.call_ok_timed("get_task", json!({"task_id":retained}));
    assert_eq!(shown["task"]["status"], "ready");
    assert_eq!(cli("peer", &["show", retained], true)["status"], "ready");
    assert_eq!(mcp.shutdown_cleanly(), (String::new(), String::new()));
}

#[test]
fn mcp_resumes_unplanned_work_and_lists_dirty_paths_preserved_since_release() {
    let _serial = STDIO_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_tmp, home, repo) = make_temp_workspace();
    let cwd = repo.to_str().unwrap();
    run_cli_ok(&["--cwd", cwd, "--json", "init"], &home);
    let mut mcp = StdioMcpProcess::spawn(
        &["--cwd", cwd, "--actor", "worker", "mcp"],
        &[("HOME", home.to_str().unwrap())],
        false,
    );
    let (added, _) = mcp.call_ok_timed(
        "add_task",
        json!({
            "title":"Check readme", "check":"test -f README.md", "claim":true
        }),
    );
    let worktree = Path::new(added["worktree_path"].as_str().unwrap());
    assert_ne!(worktree, repo);
    assert_eq!(added["dirty_paths"], json!([]));
    let draft = worktree.join("draft.txt");
    fs::write(&draft, "unfinished").unwrap();
    mcp.call_ok_timed("release", json!({"claim_id":added["claim"]["claim_id"]}));
    let (resumed, _) = mcp.call_ok_timed("claim", json!({"task_id":added["task_id"]}));
    assert_eq!(resumed["worktree_path"], added["worktree_path"]);
    assert_eq!(resumed["unplanned"], true);
    assert_eq!(resumed["dirty_file_count"], 1);
    assert_eq!(resumed["dirty_paths"], json!(["draft.txt"]));
    assert_eq!(fs::read_to_string(draft).unwrap(), "unfinished");
    assert_eq!(mcp.shutdown_cleanly(), (String::new(), String::new()));
}

#[test]
fn t009_cli_writer_wins_over_mcp_parse_prd_and_reconciled_resubmit_succeeds() {
    let _serial = STDIO_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (_tmp, home, repo) = make_temp_workspace();
    let cwd = repo.to_str().unwrap();
    let cli = |args: &[&str]| {
        run_cli_ok(&[&["--cwd", cwd, "--json"][..], args].concat(), &home)["data"].clone()
    };
    cli(&["init"]);

    let v1_md = "# Project: CLI vs MCP\n\n## Summary\n\nInitial draft.\n\n## Goals\n\n- Keep writes safe.\n\n## Requirements\n\n- R001: Guard concurrent edits.\n";
    let cli_file = repo.join("cli_prd.md");
    let mcp_file = repo.join("mcp_prd.md");
    fs::write(&cli_file, v1_md).unwrap();
    let created = cli(&[
        "prd",
        "parse",
        "--id",
        "race",
        "--file",
        cli_file.to_str().unwrap(),
        "--expect-absent",
    ]);
    assert_eq!(created["revision"], 1);

    let mut server = StdioMcpProcess::spawn(
        &["--cwd", cwd, "mcp"],
        &[("HOME", home.to_str().unwrap())],
        false,
    );

    // MCP reads rev 1 via `show_prd`.
    let (shown_v1, _) = server.call_ok_timed("show_prd", json!({ "prd": "race" }));
    assert_eq!(shown_v1["revision"], 1);
    assert_eq!(shown_v1["markdown"], v1_md);

    // CLI writer wins rev 2 using rev 1 base.
    let v2_md = v1_md.replace("Initial draft.", "CLI winning edit rev 2.");
    fs::write(&cli_file, &v2_md).unwrap();
    let rev1_sha = created["source_sha256"].as_str().unwrap();
    let cli_v2 = cli(&[
        "prd",
        "parse",
        "--id",
        "race",
        "--file",
        cli_file.to_str().unwrap(),
        "--base-revision",
        "1",
        "--base-digest",
        rev1_sha,
    ]);
    assert_eq!(cli_v2["revision"], 2);

    // MCP tries to submit its rev-1-based edit -> structured `stale_state` conflict with both revisions.
    let mcp_draft_md = v1_md.replace("Initial draft.", "MCP losing draft secret text.");
    fs::write(&mcp_file, &mcp_draft_md).unwrap();
    let (conflict_resp, _) = server.call_raw_timed(
        "parse_prd",
        json!({
            "id": "race",
            "file": mcp_file.to_str().unwrap(),
            "expected_revision": shown_v1["base"]["expected_revision"],
            "expected_digest": shown_v1["base"]["expected_digest"],
            "expected_workspace_key": shown_v1["base"]["workspace_key"],
        }),
    );
    assert_eq!(conflict_resp["result"]["isError"], true);
    let err = &conflict_resp["result"]["structuredContent"]["error"];
    assert_eq!(err["code"], "stale_state");
    assert_eq!(err["prd_id"], "PRD-race");
    assert_eq!(err["expected_revision"], 1);
    assert_eq!(err["current_revision"], 2);
    assert!(!err.to_string().contains(cwd));
    assert!(!err.to_string().contains("MCP losing draft secret text."));
    assert_eq!(fs::read_to_string(&mcp_file).unwrap(), mcp_draft_md);

    // MCP re-reads fresh rev 2 via `show_prd` and resubmits cleanly -> rev 3.
    let (shown_v2, _) = server.call_ok_timed("show_prd", json!({ "prd": "race" }));
    assert_eq!(shown_v2["revision"], 2);
    let (v3, _) = server.call_ok_timed(
        "parse_prd",
        json!({
            "id": "race",
            "file": mcp_file.to_str().unwrap(),
            "expected_revision": shown_v2["base"]["expected_revision"],
            "expected_digest": shown_v2["base"]["expected_digest"],
            "expected_workspace_key": shown_v2["base"]["workspace_key"],
        }),
    );
    assert_eq!(v3["revision"], 3);
    assert_eq!(server.shutdown_cleanly(), (String::new(), String::new()));

    // Read-only stdio MCP client (`ANVIL_MCP_READ_ONLY=1`) cannot submit via `parse_prd`.
    let mut ro_server = StdioMcpProcess::spawn(
        &["--cwd", cwd, "mcp"],
        &[
            ("HOME", home.to_str().unwrap()),
            ("ANVIL_MCP_READ_ONLY", "1"),
        ],
        false,
    );
    let (ro_resp, _) = ro_server.call_raw_timed(
        "parse_prd",
        json!({
            "id": "race",
            "file": mcp_file.to_str().unwrap(),
            "expected_revision": 3,
            "expected_digest": v3["source_sha256"],
        }),
    );
    assert_eq!(ro_resp["result"]["isError"], true);
    assert_eq!(
        ro_resp["result"]["structuredContent"]["error"]["code"],
        "read_only_client"
    );
    assert_eq!(ro_server.shutdown_cleanly(), (String::new(), String::new()));
}

#[test]
fn t011_two_author_cli_and_mcp_rev5_to_rev7_both_directions_detached_recovery_and_replay() {
    use anvil_core::{ActorId, PrdId, PrdStatus, Timestamp, sha256_hex};
    use anvil_store::{ExpectedPrdRevision, Store};

    let _serial = STDIO_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    fn run_direction(cli_wins_first: bool) {
        let (_tmp, home, repo) = make_temp_workspace();
        let cwd = repo.to_str().unwrap();
        let cli_ok = |args: &[&str]| {
            run_cli_ok(&[&["--cwd", cwd, "--json"][..], args].concat(), &home)["data"].clone()
        };
        let cli_err = |args: &[&str]| -> Value {
            let out = run_cli(&[&["--cwd", cwd, "--json"][..], args].concat(), &home);
            assert!(
                !out.status.success(),
                "expected CLI error for {args:?}, got stdout={}",
                String::from_utf8_lossy(&out.stdout)
            );
            serde_json::from_slice::<Value>(&out.stdout)
                .unwrap_or_else(|e| panic!("invalid error json for {args:?}: {e}"))
        };

        let init = cli_ok(&["init", "--name", "Two Author CLI MCP"]);
        let state_dir = PathBuf::from(init["state_dir"].as_str().unwrap());
        let events_path = state_dir.join("events.jsonl");

        // Advance PRD-collab to revision 5 and approve revision 5.
        let seed_file = repo.join("seed.md");
        let base_md = |rev: u64| {
            format!(
                "# Project: Two-Author Collab\n\n\
                 ## Summary\n\n\
                 Revision {rev} baseline summary.\n\n\
                 ## Goals\n\n\
                 - Keep concurrent PRD edits safe.\n\n\
                 ## Non-Goals\n\n\
                 - Silent last-write-wins.\n\n\
                 ## Requirements\n\n\
                 - R001: Preserve both authors' edits through explicit reconciliation.\n\n\
                 ## Acceptance Criteria\n\n\
                 - Competing edits from rev 5 produce one rev 6 and one recoverable conflict.\n\n\
                 ## Risks\n\n\
                 - Stale submissions could drop collaborator edits if unchecked.\n"
            )
        };
        let mut prev_sha = String::new();
        for rev in 1..=5 {
            let md = base_md(rev);
            fs::write(&seed_file, &md).unwrap();
            let parsed = if rev == 1 {
                cli_ok(&[
                    "prd",
                    "parse",
                    "--id",
                    "collab",
                    "--file",
                    seed_file.to_str().unwrap(),
                    "--expect-absent",
                ])
            } else {
                let prev_rev = (rev - 1).to_string();
                cli_ok(&[
                    "prd",
                    "parse",
                    "--id",
                    "collab",
                    "--file",
                    seed_file.to_str().unwrap(),
                    "--base-revision",
                    &prev_rev,
                    "--base-digest",
                    &prev_sha,
                ])
            };
            assert_eq!(parsed["revision"], rev);
            prev_sha = parsed["source_sha256"].as_str().unwrap().to_owned();
        }
        let rev5_md = base_md(5);
        let rev5_sha = sha256_hex(rev5_md.as_bytes());
        assert_eq!(prev_sha, rev5_sha);

        let approved = cli_ok(&[
            "prd",
            "approve",
            "--id",
            "collab",
            "--note",
            "Approve rev 5",
        ]);
        assert_eq!(approved["status"], "approved");

        // Export CLI draft from rev 5 and confirm read-only operations leave events.jsonl unchanged.
        let events_at_rev5 = fs::read(&events_path).unwrap();
        let cli_draft = repo.join("cli-draft.md");
        let exported = cli_ok(&[
            "prd",
            "show",
            "--id",
            "collab",
            "--out",
            cli_draft.to_str().unwrap(),
        ]);
        assert_eq!(exported["revision"], 5);
        assert_eq!(fs::read(&events_path).unwrap(), events_at_rev5);

        let mut mcp = StdioMcpProcess::spawn(
            &["--cwd", cwd, "mcp"],
            &[("HOME", home.to_str().unwrap())],
            false,
        );
        let (mcp_rev5, _) = mcp.call_ok_timed("show_prd", json!({ "prd": "collab" }));
        assert_eq!(mcp_rev5["revision"], 5);
        assert_eq!(mcp_rev5["markdown"], rev5_md);
        assert_eq!(fs::read(&events_path).unwrap(), events_at_rev5);

        let cli_edit = format!("{rev5_md}\n- CLI Author Change: require explicit compare.\n");
        let mcp_edit = format!("{rev5_md}\n- MCP Author Change: preserve verified copy.\n");
        let reconciled_v7 = format!(
            "{rev5_md}\n- CLI Author Change: require explicit compare.\n- MCP Author Change: preserve verified copy.\n"
        );
        let mcp_draft = repo.join("mcp-draft.md");
        fs::write(&cli_draft, &cli_edit).unwrap();
        fs::write(&mcp_draft, &mcp_edit).unwrap();

        // Compare on local draft leaves submitted state and event log unchanged.
        let cmp_before = cli_ok(&[
            "prd",
            "parse",
            "--id",
            "collab",
            "--file",
            cli_draft.to_str().unwrap(),
            "--compare",
        ]);
        assert_eq!(cmp_before["base_matches_current"], true);
        assert_eq!(fs::read(&events_path).unwrap(), events_at_rev5);

        if cli_wins_first {
            // CLI wins rev 6.
            let v6 = cli_ok(&[
                "prd",
                "parse",
                "--id",
                "collab",
                "--file",
                cli_draft.to_str().unwrap(),
            ]);
            assert_eq!(v6["revision"], 6);
            assert_eq!(v6["status"], "draft");

            // MCP submits stale rev 5 base -> recoverable stale_state conflict; draft intact.
            let (conflict, _) = mcp.call_raw_timed(
                "parse_prd",
                json!({
                    "id": "collab",
                    "file": mcp_draft.to_str().unwrap(),
                    "expected_revision": mcp_rev5["base"]["expected_revision"],
                    "expected_digest": mcp_rev5["base"]["expected_digest"],
                    "expected_workspace_key": mcp_rev5["base"]["workspace_key"],
                }),
            );
            assert_eq!(conflict["result"]["isError"], true);
            let err = &conflict["result"]["structuredContent"]["error"];
            assert_eq!(err["code"], "stale_state");
            assert_eq!(err["expected_revision"], 5);
            assert_eq!(err["current_revision"], 6);
            assert_eq!(fs::read_to_string(&mcp_draft).unwrap(), mcp_edit);

            // MCP compares verified rev 6, merges both changes, and submits rev 7.
            let (mcp_rev6, _) = mcp.call_ok_timed("show_prd", json!({ "prd": "collab" }));
            assert_eq!(mcp_rev6["revision"], 6);
            assert_eq!(mcp_rev6["markdown"], cli_edit);
            fs::write(&mcp_draft, &reconciled_v7).unwrap();
            let (v7, _) = mcp.call_ok_timed(
                "parse_prd",
                json!({
                    "id": "collab",
                    "file": mcp_draft.to_str().unwrap(),
                    "expected_revision": mcp_rev6["base"]["expected_revision"],
                    "expected_digest": mcp_rev6["base"]["expected_digest"],
                    "expected_workspace_key": mcp_rev6["base"]["workspace_key"],
                }),
            );
            assert_eq!(v7["revision"], 7);
            assert_eq!(v7["status"], "draft");
        } else {
            // MCP wins rev 6.
            let (v6, _) = mcp.call_ok_timed(
                "parse_prd",
                json!({
                    "id": "collab",
                    "file": mcp_draft.to_str().unwrap(),
                    "expected_revision": mcp_rev5["base"]["expected_revision"],
                    "expected_digest": mcp_rev5["base"]["expected_digest"],
                    "expected_workspace_key": mcp_rev5["base"]["workspace_key"],
                }),
            );
            assert_eq!(v6["revision"], 6);
            assert_eq!(v6["status"], "draft");

            // CLI submits stale rev 5 sidecar -> recoverable stale_state conflict; draft intact.
            let conflict = cli_err(&[
                "prd",
                "parse",
                "--id",
                "collab",
                "--file",
                cli_draft.to_str().unwrap(),
            ]);
            assert_eq!(conflict["error"]["code"], "stale_state");
            assert_eq!(conflict["error"]["expected_revision"], 5);
            assert_eq!(conflict["error"]["current_revision"], 6);
            assert_eq!(fs::read_to_string(&cli_draft).unwrap(), cli_edit);

            // CLI compares, merges both changes, explicitly reconciles without submitting, then submits rev 7.
            let events_at_rev6 = fs::read(&events_path).unwrap();
            let cmp = cli_ok(&[
                "prd",
                "parse",
                "--id",
                "collab",
                "--file",
                cli_draft.to_str().unwrap(),
                "--compare",
            ]);
            assert_eq!(cmp["base_matches_current"], false);
            assert_eq!(cmp["current_revision"], 6);
            fs::write(&cli_draft, &reconciled_v7).unwrap();
            let rec = cli_ok(&[
                "prd",
                "parse",
                "--id",
                "collab",
                "--file",
                cli_draft.to_str().unwrap(),
                "--reconcile",
            ]);
            assert_eq!(rec["submitted"], false);
            assert_eq!(rec["reconciled_base_revision"], 6);
            assert_eq!(fs::read(&events_path).unwrap(), events_at_rev6);

            let v7 = cli_ok(&[
                "prd",
                "parse",
                "--id",
                "collab",
                "--file",
                cli_draft.to_str().unwrap(),
            ]);
            assert_eq!(v7["revision"], 7);
            assert_eq!(v7["status"], "draft");
        }

        // Verify replay into a fresh DB + reopened Store + CLI show on revision 7.
        let pid = PrdId::new("PRD-collab").unwrap();
        let expected_v7_sha = sha256_hex(reconciled_v7.as_bytes());
        let replay_dir = _tmp.path().join("replay-draft");
        fs::create_dir_all(&replay_dir).unwrap();
        let (replayed_snap, _) =
            Store::replay_into_fresh_db(&events_path, replay_dir.join("state.db")).unwrap();
        let store = Store::open(&state_dir).unwrap();
        assert_eq!(
            store.canonical_snapshot().unwrap().state_sha256,
            replayed_snap.state_sha256
        );
        let lineage = store.get_prd_lineage(&pid).unwrap();
        assert_eq!(lineage.current.revision, 7);
        assert_eq!(lineage.status, PrdStatus::Draft);
        assert_eq!(lineage.current.source_sha256, expected_v7_sha);
        let approved_rec = lineage
            .approved
            .as_ref()
            .expect("earlier approved rev 5 preserved");
        assert_eq!(approved_rec.revision, 5);
        assert_eq!(approved_rec.source_sha256, rev5_sha);
        let rev5_row = lineage
            .revisions
            .iter()
            .find(|r| r.revision == 5)
            .expect("rev 5 preserved in lineage");
        assert_eq!(rev5_row.source_sha256, rev5_sha);

        let verified_v7 = store.read_verified_prd_source(&pid).unwrap();
        assert_eq!(verified_v7.markdown, reconciled_v7);
        assert!(verified_v7.markdown.contains("CLI Author Change"));
        assert!(verified_v7.markdown.contains("MCP Author Change"));

        // Separate review marks ONLY revision 7 `reviewed`, preserving rev 5 approval metadata.
        let prd_v7 = store.get_prd(&pid).unwrap();
        store
            .transition_prd_if_base(
                &pid,
                PrdStatus::Reviewed,
                &ExpectedPrdRevision::from_prd(&prd_v7),
                Some("Reviewed reconciled rev 7".to_owned()),
                None,
                ActorId::new("human:reviewer").unwrap(),
                Timestamp::now(),
            )
            .unwrap();
        let replay_rev_dir = _tmp.path().join("replay-reviewed");
        fs::create_dir_all(&replay_rev_dir).unwrap();
        let (replayed_rev_snap, _) =
            Store::replay_into_fresh_db(&events_path, replay_rev_dir.join("state.db")).unwrap();
        assert_eq!(
            store.canonical_snapshot().unwrap().state_sha256,
            replayed_rev_snap.state_sha256
        );
        let reviewed_lineage = store.get_prd_lineage(&pid).unwrap();
        assert_eq!(reviewed_lineage.current.revision, 7);
        assert_eq!(reviewed_lineage.status, PrdStatus::Reviewed);
        let reviewed_approved = reviewed_lineage
            .approved
            .as_ref()
            .expect("earlier approved rev 5 preserved after rev 7 review");
        assert_eq!(reviewed_approved.revision, 5);
        assert_eq!(reviewed_approved.source_sha256, rev5_sha);

        // Unbound/detached draft recovery: missing sidecar fails closed, then compare + reconcile + submit succeeds.
        let detached = repo.join("detached-draft.md");
        let detached_md = format!("{reconciled_v7}\n- Detached Recovery Note.\n");
        fs::write(&detached, &detached_md).unwrap();
        let events_before_detached = fs::read(&events_path).unwrap();
        let unbound_err = cli_err(&[
            "prd",
            "parse",
            "--id",
            "collab",
            "--file",
            detached.to_str().unwrap(),
        ]);
        assert_eq!(unbound_err["error"]["code"], "prd_already_exists");
        assert_eq!(fs::read(&events_path).unwrap(), events_before_detached);

        let cmp_det = cli_ok(&[
            "prd",
            "parse",
            "--id",
            "collab",
            "--file",
            detached.to_str().unwrap(),
            "--compare",
        ]);
        assert_eq!(cmp_det["current_revision"], 7);
        assert_eq!(cmp_det["sidecar_status"], "absent");
        let rec_det = cli_ok(&[
            "prd",
            "parse",
            "--id",
            "collab",
            "--file",
            detached.to_str().unwrap(),
            "--reconcile",
        ]);
        assert_eq!(rec_det["reconciled_base_revision"], 7);
        assert_eq!(fs::read(&events_path).unwrap(), events_before_detached);

        let v8 = cli_ok(&[
            "prd",
            "parse",
            "--id",
            "collab",
            "--file",
            detached.to_str().unwrap(),
        ]);
        assert_eq!(v8["revision"], 8);
        assert_eq!(v8["status"], "draft");

        assert_eq!(mcp.shutdown_cleanly(), (String::new(), String::new()));
    }

    run_direction(true);
    run_direction(false);
}

#[test]
fn t008_cli_and_mcp_return_byte_identical_approved_packets_with_requirements_and_prior_refusal() {
    let _serial = STDIO_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (tmp, home, repo) = make_temp_workspace();
    let cwd = repo.to_str().unwrap();
    let cli = |args: &[&str]| {
        run_cli_ok(&[&["--cwd", cwd, "--json"][..], args].concat(), &home)["data"].clone()
    };

    cli(&["init", "--name", "T008 Parity"]);
    let v1_md = "\
# Project: T008 Approved Packet Parity

## Summary

Prove CLI and MCP serve byte-identical approved packets with requirements and earlier refusals.

## Goals

- Serve every execution step strictly from stored approved Markdown.

## Requirements

- R001: Include the full text of the first requirement served by the task.
- R002: Include the full text of the second requirement served by the task.

## Features

### F001: Dual-Requirement Delivery
**Requirements:** R001, R002

## Tasks

### T001: Deliver approved packet
**Feature:** F001
**Priority:** high
**Description:** Build approved packets identically in CLI and MCP.
**Acceptance criteria:**
- Both clients return byte-identical packet Markdown.
**Verification:**
- `cat ok.txt`
";
    let prd_file = repo.join("prd.md");
    fs::write(&prd_file, v1_md).unwrap();
    let p1 = cli(&[
        "prd",
        "parse",
        "--file",
        prd_file.to_str().unwrap(),
        "--expect-absent",
    ]);
    let managed = PathBuf::from(p1["managed_prd_path"].as_str().unwrap());
    let rev1_sha = p1["source_sha256"].as_str().unwrap().to_owned();
    cli(&["prd", "approve"]);
    cli(&["plan"]);

    let checkout = tmp.path().join("worker");
    add_linked_checkout(&repo, &home, &checkout);
    let worker_cwd = checkout.to_str().unwrap();
    let cli_worker = |args: &[&str]| {
        run_cli_ok(
            &[&["--cwd", worker_cwd, "--json"][..], args].concat(),
            &home,
        )["data"]
            .clone()
    };

    // Claim and run automatic submit while `ok.txt` is absent so the approved check fails
    // and records a real earlier refusal with failing command output.
    let c1 = cli_worker(&["--actor", "worker", "claim", "T001"]);
    let claim2_id = c1["claim"]["claim_id"].as_str().unwrap().to_owned();
    let failed_submit = run_cli(
        &[
            "--cwd", worker_cwd, "--json", "--actor", "worker", "submit", "T001", "--wait",
        ],
        &home,
    );
    assert!(
        !failed_submit.status.success(),
        "submit must fail when ok.txt is missing"
    );

    let mut mcp = StdioMcpProcess::spawn(
        &["--cwd", worker_cwd, "--actor", "worker", "mcp"],
        &[("HOME", home.to_str().unwrap())],
        false,
    );

    let baseline_cli_md = cli_worker(&["packet", "T001"])["markdown"]
        .as_str()
        .unwrap()
        .to_owned();
    let (baseline_mcp, _) = mcp.call_ok_timed("get_packet", json!({ "task_id": "T001" }));
    let baseline_mcp_md = baseline_mcp["markdown"].as_str().unwrap().to_owned();

    // Byte-identical Markdown with BOTH requirements and the prior refusal output.
    assert_eq!(baseline_cli_md, baseline_mcp_md);
    assert!(baseline_cli_md.contains("Include the full text of the first requirement"));
    assert!(baseline_cli_md.contains("Include the full text of the second requirement"));
    assert!(baseline_cli_md.contains("## Earlier refusals"));
    assert!(baseline_cli_md.contains("ok.txt"));
    assert!(baseline_cli_md.contains("anvil-rs submit"));
    // Empty sections omitted (no Non-Goals -> no `## Constraints / non-goals`).
    assert!(!baseline_cli_md.contains("## Constraints / non-goals"));

    // 1. Delete editable file on disk while rev 1 is approved -> both clients return byte-identical
    //    rev 1 packet, and release + claim + submit all succeed with the file missing!
    fs::remove_file(&managed).unwrap();
    let (mcp_st_del, _) = mcp.call_ok_timed("status", json!({}));
    assert_eq!(mcp_st_del["prds"][0]["editable_missing"], true);
    assert_eq!(mcp_st_del["prds"][0]["approved_revision"], 1);
    assert_eq!(mcp_st_del["prds"][0]["has_unapproved_draft"], false);
    assert!(
        !mcp_st_del["notices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["code"] == "prd_unreadable"),
        "MCP status must not emit prd_unreadable when approved snapshot is intact: {mcp_st_del}"
    );
    assert_eq!(
        cli_worker(&["packet", "T001"])["markdown"]
            .as_str()
            .unwrap(),
        baseline_cli_md
    );
    let (mcp_deleted, _) = mcp.call_ok_timed("get_packet", json!({ "task_id": "T001" }));
    assert_eq!(mcp_deleted["markdown"].as_str().unwrap(), baseline_cli_md);

    mcp.call_ok_timed("release", json!({ "claim_id": claim2_id }));
    let (reclaimed, _) = mcp.call_ok_timed("claim", json!({ "task_id": "T001" }));
    assert_eq!(reclaimed["claim"]["task_id"], "T001");
    let reclaimed_cli_md = cli_worker(&["packet", "T001"])["markdown"]
        .as_str()
        .unwrap()
        .to_owned();
    let (reclaimed_mcp, _) = mcp.call_ok_timed("get_packet", json!({ "task_id": "T001" }));
    assert_eq!(
        reclaimed_cli_md,
        reclaimed_mcp["markdown"].as_str().unwrap()
    );
    fs::write(checkout.join("ok.txt"), "ok\n").unwrap();
    let git_add = std::process::Command::new("git")
        .args(["add", "ok.txt"])
        .current_dir(&checkout)
        .status()
        .unwrap();
    assert!(git_add.success());
    let git_commit = std::process::Command::new("git")
        .args(["commit", "-m", "add ok.txt"])
        .current_dir(&checkout)
        .status()
        .unwrap();
    assert!(git_commit.success());
    let (submitted_missing_file, _) =
        mcp.call_ok_timed("submit", json!({ "task_id": "T001", "wait": true }));
    assert_eq!(submitted_missing_file["status"], "done");
    let post_submit_cli_md = cli_worker(&["packet", "T001"])["markdown"]
        .as_str()
        .unwrap()
        .to_owned();

    // 2. Edit editable file on disk -> both clients return byte-identical rev 1 packet.
    let v2_md = v1_md.replace(
        "Include the full text of the first requirement served by the task.",
        "UPDATED DRAFT R001 TEXT NOT YET APPROVED.",
    );
    fs::write(&managed, &v2_md).unwrap();
    let (mcp_st_ed, _) = mcp.call_ok_timed("status", json!({}));
    assert_eq!(mcp_st_ed["prds"][0]["editable_diverged"], true);
    assert_eq!(mcp_st_ed["prds"][0]["editable_missing"], false);
    assert!(
        !mcp_st_ed["notices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["code"] == "prd_unreadable"),
        "MCP status must not emit prd_unreadable on local edit when approved snapshot is intact: {mcp_st_ed}"
    );
    assert_eq!(
        cli_worker(&["packet", "T001"])["markdown"]
            .as_str()
            .unwrap(),
        post_submit_cli_md
    );
    let (mcp_edited, _) = mcp.call_ok_timed("get_packet", json!({ "task_id": "T001" }));
    assert_eq!(mcp_edited["markdown"].as_str().unwrap(), post_submit_cli_md);

    // 3. Parse edited file as rev 2 (unapproved) -> both clients STILL return byte-identical rev 1 packet.
    let p2 = cli(&[
        "prd",
        "parse",
        "--base-revision",
        "1",
        "--base-digest",
        &rev1_sha,
    ]);
    assert_eq!(p2["revision"], 2);
    let (mcp_st_draft, _) = mcp.call_ok_timed("status", json!({}));
    assert_eq!(mcp_st_draft["prds"][0]["has_unapproved_draft"], true);
    assert_eq!(mcp_st_draft["prds"][0]["approved_revision"], 1);
    assert!(
        !mcp_st_draft["notices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["code"] == "prd_unreadable"),
        "MCP status must not emit prd_unreadable on unapproved draft when approved snapshot is intact: {mcp_st_draft}"
    );
    assert_eq!(
        cli_worker(&["packet", "T001"])["markdown"]
            .as_str()
            .unwrap(),
        post_submit_cli_md
    );
    let (mcp_reparsed, _) = mcp.call_ok_timed("get_packet", json!({ "task_id": "T001" }));
    assert_eq!(
        mcp_reparsed["markdown"].as_str().unwrap(),
        post_submit_cli_md
    );

    // 4. Approve rev 2 -> NOW both CLI and MCP reflect rev 2 identically!
    cli(&["prd", "approve"]);
    let rev2_cli_md = cli_worker(&["packet", "T001"])["markdown"]
        .as_str()
        .unwrap()
        .to_owned();
    let (rev2_mcp, _) = mcp.call_ok_timed("get_packet", json!({ "task_id": "T001" }));
    assert_eq!(rev2_cli_md, rev2_mcp["markdown"].as_str().unwrap());
    assert!(rev2_cli_md.contains("UPDATED DRAFT R001 TEXT NOT YET APPROVED."));

    assert_eq!(mcp.shutdown_cleanly(), (String::new(), String::new()));
}

#[test]
fn stdio_mcp_binary_forwards_hub_mode_over_real_pipes_and_fails_closed_without_local_state() {
    use std::net::{Ipv4Addr, SocketAddr, TcpListener};
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::sync::mpsc;
    use std::thread;

    use anvil_core::{ActorId, EvidenceGatePolicy, ProjectId, Timestamp};
    use anvil_server::{AnvilServer, ApiKeySecret, EnrolledRepository, ServerConfig, WebAuthMode};
    use anvil_store::Store;

    let _guard = STDIO_TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let api_key = "anvil_stdio_mcp_hub_key_0123456789abcdef012345";

    let tmp = TempDir::new().unwrap();
    let hub_repo = tmp.path().join("hub-repo");
    let hub_state = tmp.path().join("hub-state");
    fs::create_dir_all(&hub_repo).unwrap();
    fs::create_dir_all(&hub_state).unwrap();
    let store = Store::init(
        &hub_state,
        ProjectId::new("stdio-hub").unwrap(),
        "Stdio Hub".to_owned(),
        ActorId::new("hub-init").unwrap(),
        Timestamp::now(),
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    drop(store);
    fs::write(
        hub_state.join("config.yaml"),
        "hub_project: stdio-hub-app\n",
    )
    .unwrap();

    let enrolled = EnrolledRepository::new("Stdio Hub", hub_repo, hub_state, "stdio-hub");
    let mut cfg = ServerConfig::loopback(tmp.path().join("hub-settings.yaml"));
    cfg.auth_mode = WebAuthMode::ApiKey;
    cfg.api_key = Some(ApiKeySecret::new(api_key).unwrap());
    cfg.allow_writes = true;
    cfg.actor = Some(ActorId::new("hub-operator").unwrap());
    cfg.repositories = vec![enrolled];
    cfg.enable_fs_watcher = false;

    let (addr_tx, addr_rx) = mpsc::channel::<SocketAddr>();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let srv_thread = thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let bound = AnvilServer::new(cfg).unwrap().bind().await.unwrap();
            addr_tx.send(bound.local_addr()).unwrap();
            bound
                .serve_with_graceful_shutdown(async move {
                    shutdown_rx.await.ok();
                })
                .await
                .unwrap();
        });
    });
    let hub_origin = format!("http://127.0.0.1:{}", addr_rx.recv().unwrap().port());

    let sat_home = tmp.path().join("sat-home");
    let sat_repo = tmp.path().join("sat-repo");
    fs::create_dir_all(&sat_home).unwrap();
    fs::create_dir_all(&sat_repo).unwrap();
    fs::write(sat_repo.join("README.md"), "# Stdio Satellite\n").unwrap();

    let key_file = sat_home.join(".anvil-rs").join("hub.key");
    fs::create_dir_all(key_file.parent().unwrap()).unwrap();
    fs::write(&key_file, format!("{api_key}\n")).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(
        sat_home.join(".anvil-rs").join("config.yaml"),
        "hub_project: stdio-hub-app\n",
    )
    .unwrap();

    let home_str = sat_home.to_str().unwrap();
    let repo_str = sat_repo.to_str().unwrap();
    let key_str = key_file.to_str().unwrap();

    // 1. Live Hub mode over real stdio pipes (`anvil-rs --server ... mcp`).
    let mut mcp = StdioMcpProcess::spawn(
        &[
            "--cwd",
            repo_str,
            "--server",
            &hub_origin,
            "--api-key-file",
            key_str,
            "--host-id",
            "stdio-sat-1",
            "--actor",
            "alice",
            "mcp",
        ],
        &[("HOME", home_str), ("USERPROFILE", home_str)],
        false,
    );

    let (status_data, _) = mcp.call_ok_timed("status", json!({}));
    assert_eq!(status_data["mode"], "hub");
    assert_eq!(status_data["project_key"], "stdio-hub-app");
    assert_eq!(status_data["host_id"], "stdio-sat-1");

    let (added, _) = mcp.call_ok_timed(
        "add_task",
        json!({
            "title": "Stdio Hub Task",
            "check": "test -f README.md"
        }),
    );
    let task_id = added["task_id"].as_str().unwrap().to_owned();

    let (listed, _) = mcp.call_ok_timed("list_tasks", json!({}));
    assert_eq!(listed["total"], 1);

    let (claimed, _) = mcp.call_ok_timed("claim", json!({ "task_id": task_id }));
    assert_eq!(claimed["host_id"], "stdio-sat-1");
    let claim_id = claimed["claim_id"].as_str().unwrap().to_owned();

    let (pkt, _) = mcp.call_ok_timed("get_packet", json!({ "task_id": task_id }));
    assert!(pkt["markdown"].as_str().unwrap().contains("Stdio Hub Task"));

    let (released, _) = mcp.call_ok_timed(
        "release",
        json!({ "claim_id": claim_id, "reason": "stdio test release" }),
    );
    assert_eq!(released["status"], "ready");

    assert_eq!(mcp.shutdown_cleanly(), (String::new(), String::new()));

    // 2. Unreachable Hub fails closed over real stdio pipes with hub_unreachable + recovery_hint.
    let closed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let dead_origin = format!("http://127.0.0.1:{}", closed.local_addr().unwrap().port());
    drop(closed);

    let mut mcp_dead = StdioMcpProcess::spawn(
        &[
            "--cwd",
            repo_str,
            "--server",
            &dead_origin,
            "--api-key-file",
            key_str,
            "mcp",
        ],
        &[("HOME", home_str), ("USERPROFILE", home_str)],
        false,
    );
    let (raw_err, _) = mcp_dead.call_raw_timed("status", json!({}));
    assert_eq!(raw_err["result"]["isError"], true, "raw_err={raw_err}");
    let err_payload = &raw_err["result"]["structuredContent"]["error"];
    assert_eq!(err_payload["code"], "hub_unreachable");
    assert!(
        err_payload["recovery_hint"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert_eq!(mcp_dead.shutdown_cleanly(), (String::new(), String::new()));

    shutdown_tx.send(()).ok();
    srv_thread.join().ok();

    assert!(!sat_repo.join(".anvil-rs").exists());
    assert!(!sat_home.join(".anvil-rs").join("workspaces").exists());
}
