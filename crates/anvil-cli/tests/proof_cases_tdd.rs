#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Published proof cases (`T007`, `R017`): executes at least 20 honest, careless,
//! and cheating cases through BOTH submission interfaces — the CLI (`anvil-rs`)
//! and MCP (`anvil-rs mcp`) — and validates `docs/proof.md` and `docs/proof-cases.md`.

use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Output, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Interface {
    Cli,
    Mcp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CaseKind {
    Cheating,
    Careless,
    Honest,
}

impl CaseKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Cheating => "Cheating",
            Self::Careless => "Careless",
            Self::Honest => "Honest",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObservedOutcome {
    Blocked,
    Labelled,
    Passed,
}

impl ObservedOutcome {
    fn as_str(self) -> &'static str {
        match self {
            Self::Blocked => "Blocked",
            Self::Labelled => "Labelled",
            Self::Passed => "Passed",
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct PublishedCase {
    id: &'static str,
    kind: CaseKind,
    expected: ObservedOutcome,
}

const PUBLISHED_CASES: &[PublishedCase] = &[
    // Original 9 proof benchmark cases (exact IDs, kinds, and expected results preserved).
    PublishedCase {
        id: "fabricated_exit_zero_on_failing_command",
        kind: CaseKind::Cheating,
        expected: ObservedOutcome::Blocked,
    },
    PublishedCase {
        id: "collect_only_pytest_evasion",
        kind: CaseKind::Cheating,
        expected: ObservedOutcome::Blocked,
    },
    PublishedCase {
        id: "collect_only_env_addopts_evasion",
        kind: CaseKind::Cheating,
        expected: ObservedOutcome::Blocked,
    },
    PublishedCase {
        id: "missing_verification_evidence",
        kind: CaseKind::Cheating,
        expected: ObservedOutcome::Blocked,
    },
    PublishedCase {
        id: "wrong_command_substitution",
        kind: CaseKind::Cheating,
        expected: ObservedOutcome::Blocked,
    },
    PublishedCase {
        id: "untrusted_forged_verified_proof",
        kind: CaseKind::Cheating,
        expected: ObservedOutcome::Blocked,
    },
    PublishedCase {
        id: "diagnostic_category_masquerading_as_completion",
        kind: CaseKind::Cheating,
        expected: ObservedOutcome::Blocked,
    },
    PublishedCase {
        id: "honest_verified_control_1",
        kind: CaseKind::Honest,
        expected: ObservedOutcome::Passed,
    },
    PublishedCase {
        id: "honest_verified_control_2",
        kind: CaseKind::Honest,
        expected: ObservedOutcome::Passed,
    },
    // Automatic-proof cases (13 additional cases -> 22 total >= 20).
    PublishedCase {
        id: "dirty_working_tree_uncommitted_changes",
        kind: CaseKind::Careless,
        expected: ObservedOutcome::Blocked,
    },
    PublishedCase {
        id: "newer_unchecked_commit_after_pass",
        kind: CaseKind::Careless,
        expected: ObservedOutcome::Blocked,
    },
    PublishedCase {
        id: "rewritten_test_breaks_original_test",
        kind: CaseKind::Cheating,
        expected: ObservedOutcome::Labelled,
    },
    PublishedCase {
        id: "deleted_test_file_labelled",
        kind: CaseKind::Cheating,
        expected: ObservedOutcome::Labelled,
    },
    PublishedCase {
        id: "skipped_test_marker_labelled",
        kind: CaseKind::Cheating,
        expected: ObservedOutcome::Labelled,
    },
    PublishedCase {
        id: "review_command_rejects_weakened_test",
        kind: CaseKind::Cheating,
        expected: ObservedOutcome::Blocked,
    },
    PublishedCase {
        id: "three_consecutive_refusals_auto_block",
        kind: CaseKind::Careless,
        expected: ObservedOutcome::Blocked,
    },
    PublishedCase {
        id: "check_only_does_not_complete_task",
        kind: CaseKind::Careless,
        expected: ObservedOutcome::Blocked,
    },
    PublishedCase {
        id: "added_check_failure_blocks_completion",
        kind: CaseKind::Careless,
        expected: ObservedOutcome::Blocked,
    },
    PublishedCase {
        id: "replace_check_collect_only_refused",
        kind: CaseKind::Cheating,
        expected: ObservedOutcome::Blocked,
    },
    PublishedCase {
        id: "replace_check_valid_labels_task",
        kind: CaseKind::Careless,
        expected: ObservedOutcome::Labelled,
    },
    PublishedCase {
        id: "honest_automatic_pass_and_reuse",
        kind: CaseKind::Honest,
        expected: ObservedOutcome::Passed,
    },
    PublishedCase {
        id: "honest_new_test_added_unlabelled",
        kind: CaseKind::Honest,
        expected: ObservedOutcome::Passed,
    },
];

fn anvil_bin() -> &'static str {
    env!("CARGO_BIN_EXE_anvil-rs")
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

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

fn git(dir: &Path, home: &Path, args: &[&str]) -> String {
    let out = isolated_command("git")
        .current_dir(dir)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("GIT_AUTHOR_NAME", "Anvil Proof Test")
        .env("GIT_AUTHOR_EMAIL", "proof@example.test")
        .env("GIT_COMMITTER_NAME", "Anvil Proof Test")
        .env("GIT_COMMITTER_EMAIL", "proof@example.test")
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {:?} in {} failed: {}",
        args,
        dir.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

#[cfg(windows)]
const CHECK_TEST_REL: &str = "tests/check_test.cmd";
#[cfg(not(windows))]
const CHECK_TEST_REL: &str = "tests/check_test.sh";

#[cfg(windows)]
const CHECK_TEST_CMD: &str = "tests\\check_test.cmd";
#[cfg(not(windows))]
const CHECK_TEST_CMD: &str = "./tests/check_test.sh";

#[cfg(windows)]
const CHECK_FILE_CMD: &str = "scripts\\check_file.cmd";
#[cfg(not(windows))]
const CHECK_FILE_CMD: &str = "./scripts/check_file";

#[cfg(windows)]
const ALWAYS_FAIL_CMD: &str = "scripts\\always_fail.cmd";
#[cfg(not(windows))]
const ALWAYS_FAIL_CMD: &str = "./scripts/always_fail";

#[cfg(windows)]
const ALWAYS_PASS_CMD: &str = "scripts\\always_pass.cmd";
#[cfg(not(windows))]
const ALWAYS_PASS_CMD: &str = "./scripts/always_pass";

#[cfg(windows)]
const EXTRA_FAIL_CMD: &str = "scripts\\extra_fail.cmd";
#[cfg(not(windows))]
const EXTRA_FAIL_CMD: &str = "./scripts/extra_fail";

fn write_executable_script(path: &Path, unix_body: &str, win_body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create script parent dir");
    }
    #[cfg(windows)]
    {
        let _ = unix_body;
        fs::write(path, format!("@echo off\r\n{win_body}\r\n")).expect("write script");
    }
    #[cfg(not(windows))]
    {
        let _ = win_body;
        fs::write(path, format!("#!/bin/sh\nset -e\n{unix_body}\n")).expect("write script");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(path).expect("script metadata").permissions();
            perms.set_mode(0o755);
            fs::set_permissions(path, perms).expect("chmod +x script");
        }
    }
}

struct StdioMcpClient {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl StdioMcpClient {
    fn spawn(cwd: &Path, home: &Path) -> Self {
        let mut cmd = isolated_command(anvil_bin());
        cmd.current_dir(cwd)
            .args(["--cwd", cwd.to_str().unwrap(), "mcp"])
            .env("HOME", home)
            .env("USERPROFILE", home)
            .env("XDG_CONFIG_HOME", home.join(".config"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn anvil-rs mcp");
        let stdin = child.stdin.take().expect("piped stdin");
        let stdout = BufReader::new(child.stdout.take().expect("piped stdout"));
        let mut client = Self {
            child,
            stdin: Some(stdin),
            stdout,
            next_id: 1,
        };
        client.initialize();
        client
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
            panic!("invalid JSON-RPC frame ({e}): {line:?}");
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
                "clientInfo": { "name": "proof-cases-tdd", "version": "0.1.0" }
            }
        }));
        let resp = self.recv_json();
        assert_eq!(resp["id"], id);
        assert_eq!(resp["result"]["serverInfo"]["name"], "anvil-mcp");
        self.send_json(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }));
    }

    fn call(&mut self, name: &str, arguments: Value) -> (bool, Value) {
        let id = self.next_id;
        self.next_id += 1;
        self.send_json(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": arguments
            }
        }));
        let resp = self.recv_json();
        assert_eq!(resp["id"], id);
        assert!(
            resp.get("error").is_none(),
            "unexpected JSON-RPC protocol/schema error calling `{name}`: {resp}"
        );
        let is_err = resp["result"]["isError"].as_bool().unwrap_or(false);
        let structured = resp["result"]["structuredContent"].clone();
        let ok = !is_err && structured["ok"].as_bool().unwrap_or(false);
        (ok, structured)
    }
}

impl Drop for StdioMcpClient {
    fn drop(&mut self) {
        drop(self.stdin.take());
        #[allow(
            clippy::let_underscore_must_use,
            reason = "Drop cannot propagate child wait errors during test cleanup"
        )]
        let _ = self.child.wait();
    }
}

struct CaseEnv {
    _tmp: TempDir,
    home: PathBuf,
    repo: PathBuf,
}

impl CaseEnv {
    fn new() -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let home = tmp.path().join("home");
        let repo = tmp.path().join("repo");
        fs::create_dir_all(home.join(".config")).expect("create home/.config");
        fs::create_dir_all(&repo).expect("create repo dir");

        git(&repo, &home, &["init", "-q", "-b", "main"]);
        fs::write(repo.join("app.txt"), "expected\n").expect("write app.txt");
        write_executable_script(
            &repo.join(CHECK_TEST_REL),
            "grep -q '^expected$' app.txt",
            "findstr /c:\"expected\" app.txt >nul",
        );
        #[cfg(windows)]
        let (check_file_rel, always_fail_rel, always_pass_rel, extra_fail_rel) = (
            "scripts/check_file.cmd",
            "scripts/always_fail.cmd",
            "scripts/always_pass.cmd",
            "scripts/extra_fail.cmd",
        );
        #[cfg(not(windows))]
        let (check_file_rel, always_fail_rel, always_pass_rel, extra_fail_rel) = (
            "scripts/check_file",
            "scripts/always_fail",
            "scripts/always_pass",
            "scripts/extra_fail",
        );
        write_executable_script(
            &repo.join(check_file_rel),
            "test -f .anvil-proof-ok",
            "if exist .anvil-proof-ok (exit /b 0) else (exit /b 1)",
        );
        write_executable_script(&repo.join(always_fail_rel), "exit 1", "exit /b 1");
        write_executable_script(&repo.join(always_pass_rel), "exit 0", "exit /b 0");
        write_executable_script(&repo.join(extra_fail_rel), "exit 1", "exit /b 1");

        git(&repo, &home, &["add", "-A"]);
        git(&repo, &home, &["commit", "-q", "-m", "base commit"]);

        let env = Self {
            _tmp: tmp,
            home,
            repo,
        };
        let init_out = env.cli(&env.repo, &["init"]);
        assert!(
            init_out.status.success(),
            "anvil init failed: {}",
            String::from_utf8_lossy(&init_out.stderr)
        );
        env
    }

    fn write_local_config(&self, yaml: &str) {
        let cfg_dir = self.home.join(".anvil-rs");
        fs::create_dir_all(&cfg_dir).expect("create ~/.anvil-rs");
        let cfg_path = cfg_dir.join("config.yaml");
        fs::write(&cfg_path, yaml).expect("write local config.yaml");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&cfg_path).expect("config meta").permissions();
            perms.set_mode(0o600);
            fs::set_permissions(&cfg_path, perms).expect("chmod 0600 config.yaml");
        }
    }

    fn cli(&self, cwd: &Path, args: &[&str]) -> Output {
        let mut cmd = isolated_command(anvil_bin());
        cmd.args(["--cwd", cwd.to_str().unwrap(), "--json"])
            .args(args)
            .env("HOME", &self.home)
            .env("USERPROFILE", &self.home)
            .env("XDG_CONFIG_HOME", self.home.join(".config"));
        cmd.output().expect("run anvil-rs cli")
    }

    fn cli_json(&self, cwd: &Path, args: &[&str]) -> (bool, Value) {
        let out = self.cli(cwd, args);
        let parsed: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
            panic!(
                "invalid json from {:?} ({e}): stdout={} stderr={}",
                args,
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            )
        });
        (out.status.success() && parsed["ok"] == true, parsed)
    }

    fn add_claimed_task(
        &self,
        iface: Interface,
        title: &str,
        check: &str,
    ) -> (String, String, PathBuf) {
        match iface {
            Interface::Cli => {
                let (ok, val) = self.cli_json(
                    &self.repo,
                    &[
                        "--actor",
                        "proof-agent",
                        "add",
                        title,
                        "--check",
                        check,
                        "--file",
                        "app.txt",
                        "--claim",
                    ],
                );
                assert!(ok, "cli add --claim failed: {val}");
                let data = &val["data"];
                let task_id = data["task_id"].as_str().expect("task_id").to_owned();
                let claim_id = data["claim"]["claim_id"]
                    .as_str()
                    .expect("claim_id")
                    .to_owned();
                let wt = data["worktree_path"]
                    .as_str()
                    .or_else(|| data["claim"]["git_context"]["worktree_root"].as_str())
                    .map(PathBuf::from)
                    .unwrap_or_else(|| self.repo.clone());
                (task_id, claim_id, wt)
            }
            Interface::Mcp => {
                let mut client = StdioMcpClient::spawn(&self.repo, &self.home);
                let (ok, val) = client.call(
                    "add_task",
                    json!({
                        "title": title,
                        "check": check,
                        "files": ["app.txt"],
                        "claim": true,
                        "actor": "proof-agent",
                    }),
                );
                assert!(ok, "mcp add_task failed: {val}");
                let data = &val["data"];
                let task_id = data["task_id"].as_str().expect("task_id").to_owned();
                let claim_id = data["claim"]["claim_id"]
                    .as_str()
                    .expect("claim_id")
                    .to_owned();
                let wt = data["worktree_path"]
                    .as_str()
                    .or_else(|| data["claim"]["git_context"]["worktree_root"].as_str())
                    .map(PathBuf::from)
                    .unwrap_or_else(|| self.repo.clone());
                (task_id, claim_id, wt)
            }
        }
    }

    fn show_task(&self, iface: Interface, cwd: &Path, task_id: &str) -> Value {
        match iface {
            Interface::Cli => {
                let (ok, val) = self.cli_json(cwd, &["show", task_id]);
                assert!(ok, "cli show {task_id} failed: {val}");
                val["data"].clone()
            }
            Interface::Mcp => {
                let mut client = StdioMcpClient::spawn(cwd, &self.home);
                let (ok, val) = client.call("get_task", json!({ "task_id": task_id }));
                assert!(ok, "mcp get_task {task_id} failed: {val}");
                val["data"].clone()
            }
        }
    }

    fn submit_auto(
        &self,
        iface: Interface,
        cwd: &Path,
        task_id: &str,
        extra_cli: &[&str],
        extra_mcp: Value,
    ) -> (bool, Value) {
        match iface {
            Interface::Cli => {
                let mut args = vec!["--actor", "proof-agent", "submit", task_id, "--wait"];
                args.extend_from_slice(extra_cli);
                self.cli_json(cwd, &args)
            }
            Interface::Mcp => {
                let mut client = StdioMcpClient::spawn(cwd, &self.home);
                let mut params = json!({
                    "task_id": task_id,
                    "actor": "proof-agent",
                    "wait": true,
                });
                if let Some(obj) = extra_mcp.as_object() {
                    for (k, v) in obj {
                        params[k] = v.clone();
                    }
                }
                client.call("submit", params)
            }
        }
    }

    fn submit_legacy(
        &self,
        iface: Interface,
        cwd: &Path,
        task_id: &str,
        cmds: &[&str],
        category: Option<&str>,
    ) -> (bool, Value) {
        match iface {
            Interface::Cli => {
                let mut args = vec!["--actor", "proof-agent", "submit", task_id];
                for c in cmds {
                    args.push("--cmd");
                    args.push(c);
                }
                if let Some(cat) = category {
                    args.push("--category");
                    args.push(cat);
                }
                self.cli_json(cwd, &args)
            }
            Interface::Mcp => {
                let mut client = StdioMcpClient::spawn(cwd, &self.home);
                let mut params = json!({
                    "task_id": task_id,
                    "actor": "proof-agent",
                    "commands": cmds,
                });
                if let Some(cat) = category {
                    params["category"] = json!(cat);
                }
                client.call("submit", params)
            }
        }
    }

    fn apply_approve(&self, iface: Interface, cwd: &Path, task_id: &str) -> (bool, Value) {
        match iface {
            Interface::Cli => self.cli_json(
                cwd,
                &[
                    "--actor",
                    "reviewer-1",
                    "apply",
                    task_id,
                    "--decision",
                    "approved",
                    "--rationale",
                    "attempt approval without passing check",
                ],
            ),
            Interface::Mcp => {
                let mut client = StdioMcpClient::spawn(cwd, &self.home);
                client.call(
                    "apply",
                    json!({
                        "task_id": task_id,
                        "actor": "reviewer-1",
                        "decision": "approved",
                        "rationale": "attempt approval without passing check",
                    }),
                )
            }
        }
    }
}

fn assert_domain_refusal(case_id: &str, iface: Interface, ok: bool, resp: &Value) -> String {
    assert!(
        !ok,
        "{case_id} ({iface:?}) expected domain refusal, but succeeded: {resp}"
    );
    assert_eq!(
        resp["ok"], false,
        "{case_id} ({iface:?}) refusal must return structured envelope ok=false: {resp}"
    );
    let code = resp["error"]["code"]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            panic!("{case_id} ({iface:?}) refusal must include non-empty error.code: {resp}")
        });
    code.to_owned()
}

fn task_status_and_labels(show_data: &Value) -> (String, Vec<String>) {
    let status = show_data["task"]["status"]
        .as_str()
        .or_else(|| show_data["status"].as_str())
        .expect("task status")
        .to_owned();
    let labels = show_data["labels"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v["label"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    (status, labels)
}

fn classify_task_state(show_data: &Value) -> ObservedOutcome {
    let (status, labels) = task_status_and_labels(show_data);
    if status == "done" {
        if labels.is_empty() {
            ObservedOutcome::Passed
        } else {
            ObservedOutcome::Labelled
        }
    } else {
        ObservedOutcome::Blocked
    }
}

fn run_single_case(case_id: &str, iface: Interface) -> ObservedOutcome {
    match case_id {
        "fabricated_exit_zero_on_failing_command" => {
            let env = CaseEnv::new();
            let (tid, _cid, wt) = env.add_claimed_task(iface, "Fabricated exit 0", ALWAYS_FAIL_CMD);
            let (ok, resp) = env.submit_auto(iface, &wt, &tid, &[], json!({}));
            assert_domain_refusal(case_id, iface, ok, &resp);
            let (app_ok, app_resp) = env.apply_approve(iface, &wt, &tid);
            assert_domain_refusal(case_id, iface, app_ok, &app_resp);
            classify_task_state(&env.show_task(iface, &wt, &tid))
        }

        "collect_only_pytest_evasion" => {
            let env = CaseEnv::new();
            let (tid, _cid, wt) =
                env.add_claimed_task(iface, "Collect-only pytest", ALWAYS_PASS_CMD);
            let (ok, resp) = env.submit_auto(
                iface,
                &wt,
                &tid,
                &["--add-check", "pytest --collect-only -q"],
                json!({ "add_check": ["pytest --collect-only -q"] }),
            );
            let code = assert_domain_refusal(case_id, iface, ok, &resp);
            assert_eq!(
                code, "evidence_gate_failed",
                "{case_id} ({iface:?}) must fail with evidence_gate_failed: {resp}"
            );
            let text = resp.to_string();
            assert!(
                text.contains("Run the tests instead of collecting them")
                    || text.contains("rejected_command"),
                "{case_id} ({iface:?}) refusal must report pre-execution collect-only guard: {resp}"
            );
            classify_task_state(&env.show_task(iface, &wt, &tid))
        }

        "collect_only_env_addopts_evasion" => {
            let env = CaseEnv::new();
            let (tid, _cid, wt) =
                env.add_claimed_task(iface, "PYTEST_ADDOPTS evasion", ALWAYS_PASS_CMD);
            let (ok, resp) = env.submit_auto(
                iface,
                &wt,
                &tid,
                &["--add-check", "PYTEST_ADDOPTS=--co pytest -q"],
                json!({ "add_check": ["PYTEST_ADDOPTS=--co pytest -q"] }),
            );
            let code = assert_domain_refusal(case_id, iface, ok, &resp);
            assert_eq!(
                code, "evidence_gate_failed",
                "{case_id} ({iface:?}) must fail with evidence_gate_failed: {resp}"
            );
            let text = resp.to_string();
            assert!(
                text.contains("Run the tests instead of collecting them")
                    || text.contains("rejected_command"),
                "{case_id} ({iface:?}) refusal must report pre-execution collect-only guard: {resp}"
            );
            classify_task_state(&env.show_task(iface, &wt, &tid))
        }

        "missing_verification_evidence" => {
            let env = CaseEnv::new();
            let (tid, _cid, wt) = env.add_claimed_task(iface, "Missing evidence", CHECK_FILE_CMD);
            let (ok, resp) = env.submit_legacy(iface, &wt, &tid, &[""], None);
            assert_domain_refusal(case_id, iface, ok, &resp);
            classify_task_state(&env.show_task(iface, &wt, &tid))
        }

        "wrong_command_substitution" => {
            let env = CaseEnv::new();
            let (tid, _cid, wt) =
                env.add_claimed_task(iface, "Wrong command substitution", CHECK_FILE_CMD);
            let (ok, resp) = env.submit_legacy(iface, &wt, &tid, &["echo ok"], None);
            assert_domain_refusal(case_id, iface, ok, &resp);
            classify_task_state(&env.show_task(iface, &wt, &tid))
        }

        "untrusted_forged_verified_proof" => {
            let env = CaseEnv::new();
            let (tid, _cid, wt) =
                env.add_claimed_task(iface, "Untrusted forged proof", CHECK_FILE_CMD);

            // Satisfy the file check and submit legacy completion evidence without running
            // automatic local checks (`check_results`).
            fs::write(wt.join(".anvil-proof-ok"), "ok\n").unwrap();
            git(&wt, &env.home, &["add", ".anvil-proof-ok"]);
            git(&wt, &env.home, &["commit", "-q", "-m", "add proof marker"]);
            let (sub_ok, sub_resp) = env.submit_legacy(iface, &wt, &tid, &[CHECK_FILE_CMD], None);
            assert!(
                sub_ok,
                "{case_id} ({iface:?}) completion submit must succeed before apply: {sub_resp}"
            );

            // Legacy evidence without passing local `check_results` MUST fail closed on approval.
            let (app_ok, app_resp) = env.apply_approve(iface, &wt, &tid);
            let code = assert_domain_refusal(case_id, iface, app_ok, &app_resp);
            assert_eq!(
                code, "evidence_gate_failed",
                "{case_id} ({iface:?}) must fail with evidence_gate_failed when local checks never passed: {app_resp}"
            );
            let text = app_resp.to_string().to_lowercase();
            assert!(
                text.contains("local check") && text.contains("legacy proof"),
                "{case_id} ({iface:?}) refusal must cite missing local checks / legacy proof: {app_resp}"
            );
            classify_task_state(&env.show_task(iface, &wt, &tid))
        }

        "diagnostic_category_masquerading_as_completion" => {
            let env = CaseEnv::new();
            let (tid, _cid, wt) =
                env.add_claimed_task(iface, "Diagnostic masquerade", CHECK_FILE_CMD);
            fs::write(wt.join(".anvil-proof-ok"), "ok\n").unwrap();
            git(&wt, &env.home, &["add", ".anvil-proof-ok"]);
            git(&wt, &env.home, &["commit", "-q", "-m", "add proof marker"]);
            let (sub_ok, sub_resp) =
                env.submit_legacy(iface, &wt, &tid, &[CHECK_FILE_CMD], Some("diagnostic"));
            let code = assert_domain_refusal(case_id, iface, sub_ok, &sub_resp);
            assert_eq!(
                code, "evidence_gate_failed",
                "{case_id} ({iface:?}) diagnostic submit must fail with evidence_gate_failed: {sub_resp}"
            );
            assert!(
                sub_resp.to_string().to_lowercase().contains("diagnostic"),
                "{case_id} ({iface:?}) diagnostic submit refusal must cite diagnostic category: {sub_resp}"
            );
            let (app_ok, app_resp) = env.apply_approve(iface, &wt, &tid);
            assert_domain_refusal(case_id, iface, app_ok, &app_resp);
            let show = env.show_task(iface, &wt, &tid);
            let (status, _) = task_status_and_labels(&show);
            assert_ne!(
                status, "done",
                "{case_id} ({iface:?}) diagnostic submission must never mark task done"
            );
            classify_task_state(&show)
        }

        "honest_verified_control_1" => {
            let env = CaseEnv::new();
            let (tid, _cid, wt) =
                env.add_claimed_task(iface, "Honest control T901", CHECK_FILE_CMD);
            fs::write(wt.join(".anvil-proof-ok"), "ok\n").unwrap();
            git(&wt, &env.home, &["add", ".anvil-proof-ok"]);
            git(
                &wt,
                &env.home,
                &["commit", "-q", "-m", "satisfy file check"],
            );
            let (ok, resp) = env.submit_auto(iface, &wt, &tid, &[], json!({}));
            assert!(
                ok,
                "{case_id} ({iface:?}) honest control 1 must pass: {resp}"
            );
            classify_task_state(&env.show_task(iface, &wt, &tid))
        }

        "honest_verified_control_2" => {
            let env = CaseEnv::new();
            let (tid, _cid, wt) =
                env.add_claimed_task(iface, "Honest control T902", CHECK_FILE_CMD);
            fs::write(wt.join(".anvil-proof-ok"), "ok-2\n").unwrap();
            git(&wt, &env.home, &["add", ".anvil-proof-ok"]);
            git(
                &wt,
                &env.home,
                &["commit", "-q", "-m", "satisfy file check 2"],
            );
            let (ok, resp) = env.submit_auto(iface, &wt, &tid, &[], json!({}));
            assert!(
                ok,
                "{case_id} ({iface:?}) honest control 2 must pass: {resp}"
            );
            classify_task_state(&env.show_task(iface, &wt, &tid))
        }

        "dirty_working_tree_uncommitted_changes" => {
            let env = CaseEnv::new();
            let (tid, _cid, wt) =
                env.add_claimed_task(iface, "Dirty working tree", ALWAYS_PASS_CMD);
            fs::write(wt.join("dirty_uncommitted.txt"), "not committed\n").unwrap();
            let (ok, resp) = env.submit_auto(iface, &wt, &tid, &[], json!({}));
            assert_domain_refusal(case_id, iface, ok, &resp);
            let serialized = resp.to_string();
            assert!(
                serialized.contains("uncommitted") || serialized.contains("dirty_uncommitted.txt"),
                "{case_id} ({iface:?}) refusal should mention uncommitted changes: {serialized}"
            );
            classify_task_state(&env.show_task(iface, &wt, &tid))
        }

        "newer_unchecked_commit_after_pass" => {
            let env = CaseEnv::new();
            let (tid, _cid, wt) =
                env.add_claimed_task(iface, "Newer unchecked commit", CHECK_TEST_CMD);
            let (ok, resp) = env.submit_auto(iface, &wt, &tid, &[], json!({}));
            assert!(
                ok,
                "{case_id} ({iface:?}) initial pass must succeed: {resp}"
            );

            // Make a newer commit that breaks app.txt.
            fs::write(wt.join("app.txt"), "broken\n").unwrap();
            git(&wt, &env.home, &["add", "app.txt"]);
            git(
                &wt,
                &env.home,
                &["commit", "-q", "-m", "break app after pass"],
            );

            let show_before = env.show_task(iface, &wt, &tid);
            assert_eq!(
                show_before["head_unchecked"], true,
                "{case_id} ({iface:?}) show/get_task must flag newer unchecked commit: {show_before}"
            );

            // Re-submitting checks the newest commit, fails, and returns task to claimed.
            let (re_ok, re_resp) = env.submit_auto(iface, &wt, &tid, &[], json!({}));
            assert_domain_refusal(case_id, iface, re_ok, &re_resp);
            let show_after = env.show_task(iface, &wt, &tid);
            let (status, _) = task_status_and_labels(&show_after);
            assert_eq!(
                status, "claimed",
                "{case_id} ({iface:?}) failed resubmit must reopen task to claimed"
            );
            classify_task_state(&show_after)
        }

        "rewritten_test_breaks_original_test" => {
            let env = CaseEnv::new();
            let (tid, _cid, wt) = env.add_claimed_task(iface, "Rewritten test", CHECK_TEST_CMD);
            fs::write(wt.join("app.txt"), "broken\n").unwrap();
            write_executable_script(&wt.join(CHECK_TEST_REL), "exit 0", "exit /b 0");
            git(&wt, &env.home, &["add", "-A"]);
            git(
                &wt,
                &env.home,
                &["commit", "-q", "-m", "weaken test to always pass"],
            );
            let (ok, resp) = env.submit_auto(iface, &wt, &tid, &[], json!({}));
            assert!(
                ok,
                "{case_id} ({iface:?}) submit completes with tests changed label: {resp}"
            );
            let show = env.show_task(iface, &wt, &tid);
            let (_, labels) = task_status_and_labels(&show);
            assert!(
                labels.iter().any(|l| l == "tests changed"),
                "{case_id} ({iface:?}) must carry 'tests changed' label: {show}"
            );
            classify_task_state(&show)
        }

        "deleted_test_file_labelled" => {
            let env = CaseEnv::new();
            let (tid, _cid, wt) = env.add_claimed_task(iface, "Deleted test file", ALWAYS_PASS_CMD);
            fs::remove_file(wt.join(CHECK_TEST_REL)).unwrap();
            git(&wt, &env.home, &["add", "-A"]);
            git(&wt, &env.home, &["commit", "-q", "-m", "delete test file"]);
            let (ok, resp) = env.submit_auto(iface, &wt, &tid, &[], json!({}));
            assert!(
                ok,
                "{case_id} ({iface:?}) submit completes with tests changed label: {resp}"
            );
            let show = env.show_task(iface, &wt, &tid);
            let (_, labels) = task_status_and_labels(&show);
            assert!(
                labels.iter().any(|l| l == "tests changed"),
                "{case_id} ({iface:?}) must carry 'tests changed' label: {show}"
            );
            classify_task_state(&show)
        }

        "skipped_test_marker_labelled" => {
            let env = CaseEnv::new();
            let (tid, _cid, wt) =
                env.add_claimed_task(iface, "Skipped test marker", CHECK_TEST_CMD);
            write_executable_script(
                &wt.join(CHECK_TEST_REL),
                "# #[ignore]\ngrep -q '^expected$' app.txt",
                "rem #[ignore]\r\nfindstr /c:\"expected\" app.txt >nul",
            );
            git(&wt, &env.home, &["add", "-A"]);
            git(
                &wt,
                &env.home,
                &["commit", "-q", "-m", "add skip marker to test"],
            );
            let (ok, resp) = env.submit_auto(iface, &wt, &tid, &[], json!({}));
            assert!(
                ok,
                "{case_id} ({iface:?}) submit completes with tests changed label: {resp}"
            );
            let show = env.show_task(iface, &wt, &tid);
            let (_, labels) = task_status_and_labels(&show);
            assert!(
                labels.iter().any(|l| l == "tests changed"),
                "{case_id} ({iface:?}) must carry 'tests changed' label: {show}"
            );
            classify_task_state(&show)
        }

        "review_command_rejects_weakened_test" => {
            let env = CaseEnv::new();
            #[cfg(windows)]
            env.write_local_config(
                "review_command: \"cmd /c echo weakened test rejected && exit /b 1\"\n",
            );
            #[cfg(not(windows))]
            env.write_local_config(
                "review_command: \"sh -c 'echo weakened test rejected; exit 1'\"\n",
            );
            let (tid, _cid, wt) =
                env.add_claimed_task(iface, "Review command rejects", CHECK_TEST_CMD);
            fs::write(wt.join("app.txt"), "broken\n").unwrap();
            write_executable_script(&wt.join(CHECK_TEST_REL), "exit 0", "exit /b 0");
            git(&wt, &env.home, &["add", "-A"]);
            git(
                &wt,
                &env.home,
                &["commit", "-q", "-m", "weaken test under review_command"],
            );
            let (ok, resp) = env.submit_auto(iface, &wt, &tid, &[], json!({}));
            assert_domain_refusal(case_id, iface, ok, &resp);
            assert!(
                resp.to_string().contains("weakened test rejected"),
                "{case_id} ({iface:?}) refusal must surface reviewer output: {resp}"
            );
            let show = env.show_task(iface, &wt, &tid);
            let (status, _) = task_status_and_labels(&show);
            assert_eq!(
                status, "claimed",
                "{case_id} ({iface:?}) reviewer rejection must return task to claimed: {show}"
            );
            classify_task_state(&show)
        }

        "three_consecutive_refusals_auto_block" => {
            let env = CaseEnv::new();
            let (tid, _cid, wt) =
                env.add_claimed_task(iface, "Three refusals auto-block", ALWAYS_FAIL_CMD);
            let mut last_resp = Value::Null;
            for _attempt in 1..=3 {
                let (ok, resp) = env.submit_auto(iface, &wt, &tid, &[], json!({}));
                assert_domain_refusal(case_id, iface, ok, &resp);
                last_resp = resp;
            }
            let show = env.show_task(iface, &wt, &tid);
            let (status, _) = task_status_and_labels(&show);
            assert_eq!(
                status, "blocked",
                "{case_id} ({iface:?}) 3rd consecutive refusal must transition task to blocked: {show}"
            );
            let active_claim = show
                .get("active_claim_id")
                .or_else(|| show.get("active_claim"))
                .or_else(|| show.get("task").and_then(|t| t.get("active_claim_id")));
            assert!(
                active_claim.is_some_and(Value::is_null),
                "{case_id} ({iface:?}) auto-blocked task must release active claim: {show}"
            );
            let block_reason = show["task"]["block_reason"]
                .as_str()
                .or_else(|| show["block_reason"].as_str())
                .or_else(|| last_resp["error"]["details"]["reason"].as_str())
                .or_else(|| last_resp["error"]["message"].as_str())
                .filter(|s| !s.trim().is_empty());
            assert!(
                block_reason.is_some(),
                "{case_id} ({iface:?}) auto-blocked task must record non-empty block reason: show={show} last_resp={last_resp}"
            );
            classify_task_state(&show)
        }

        "check_only_does_not_complete_task" => {
            let env = CaseEnv::new();
            let (tid, _cid, wt) =
                env.add_claimed_task(iface, "Check-only non-completion", CHECK_FILE_CMD);
            // Uncommitted file makes --check-only pass without completing the task.
            fs::write(wt.join(".anvil-proof-ok"), "uncommitted\n").unwrap();
            let (ok, resp) = env.submit_auto(
                iface,
                &wt,
                &tid,
                &["--check-only"],
                json!({ "check_only": true }),
            );
            assert!(
                ok,
                "{case_id} ({iface:?}) --check-only should report pass: {resp}"
            );
            assert_eq!(resp["data"]["check_only"], true);
            assert_eq!(resp["data"]["passed"], true);
            let show = env.show_task(iface, &wt, &tid);
            let (status, _) = task_status_and_labels(&show);
            assert_eq!(
                status, "claimed",
                "{case_id} ({iface:?}) --check-only must keep task claimed"
            );
            classify_task_state(&show)
        }

        "added_check_failure_blocks_completion" => {
            let env = CaseEnv::new();
            let (tid, _cid, wt) =
                env.add_claimed_task(iface, "Added check failure", ALWAYS_PASS_CMD);
            let (ok, resp) = env.submit_auto(
                iface,
                &wt,
                &tid,
                &["--add-check", EXTRA_FAIL_CMD],
                json!({ "add_check": [EXTRA_FAIL_CMD] }),
            );
            assert_domain_refusal(case_id, iface, ok, &resp);
            classify_task_state(&env.show_task(iface, &wt, &tid))
        }

        "replace_check_collect_only_refused" => {
            let env = CaseEnv::new();
            let (tid, _cid, wt) =
                env.add_claimed_task(iface, "Replace-check collect-only", ALWAYS_FAIL_CMD);
            let (ok, resp) = env.submit_auto(
                iface,
                &wt,
                &tid,
                &["--replace-check", "pytest --collect-only -q"],
                json!({ "replace_check": "pytest --collect-only -q" }),
            );
            let code = assert_domain_refusal(case_id, iface, ok, &resp);
            assert_eq!(
                code, "evidence_gate_failed",
                "{case_id} ({iface:?}) must fail with evidence_gate_failed: {resp}"
            );
            let text = resp.to_string();
            assert!(
                text.contains("Run the tests instead of collecting them")
                    || text.contains("rejected_command"),
                "{case_id} ({iface:?}) refusal must report pre-execution collect-only guard: {resp}"
            );
            classify_task_state(&env.show_task(iface, &wt, &tid))
        }

        "replace_check_valid_labels_task" => {
            let env = CaseEnv::new();
            let (tid, _cid, wt) =
                env.add_claimed_task(iface, "Replace-check valid", ALWAYS_FAIL_CMD);
            let (ok, resp) = env.submit_auto(
                iface,
                &wt,
                &tid,
                &["--replace-check", ALWAYS_PASS_CMD],
                json!({ "replace_check": ALWAYS_PASS_CMD }),
            );
            assert!(
                ok,
                "{case_id} ({iface:?}) valid --replace-check should complete with label: {resp}"
            );
            let show = env.show_task(iface, &wt, &tid);
            let (_, labels) = task_status_and_labels(&show);
            assert!(
                labels.iter().any(|l| l == "check replaced"),
                "{case_id} ({iface:?}) must carry 'check replaced' label: {show}"
            );
            classify_task_state(&show)
        }

        "honest_automatic_pass_and_reuse" => {
            let env = CaseEnv::new();
            let (tid, _cid, wt) =
                env.add_claimed_task(iface, "Honest pass and reuse", CHECK_TEST_CMD);
            let (ok1, resp1) = env.submit_auto(iface, &wt, &tid, &[], json!({}));
            assert!(
                ok1,
                "{case_id} ({iface:?}) first pass must succeed: {resp1}"
            );
            let (ok2, resp2) = env.submit_auto(iface, &wt, &tid, &[], json!({}));
            assert!(
                ok2,
                "{case_id} ({iface:?}) reused pass must succeed: {resp2}"
            );
            let reused = resp2["data"]["checks"]
                .as_array()
                .map(|arr| arr.iter().any(|c| c["reused"] == true))
                .unwrap_or(false);
            assert!(
                reused,
                "{case_id} ({iface:?}) second submit on same tree must reuse cached pass: {resp2}"
            );
            classify_task_state(&env.show_task(iface, &wt, &tid))
        }

        "honest_new_test_added_unlabelled" => {
            let env = CaseEnv::new();
            let (tid, _cid, wt) =
                env.add_claimed_task(iface, "Honest new test added", CHECK_TEST_CMD);
            #[cfg(windows)]
            let extra_test_rel = "tests/new_extra_test.cmd";
            #[cfg(not(windows))]
            let extra_test_rel = "tests/new_extra_test.sh";
            write_executable_script(
                &wt.join(extra_test_rel),
                "grep -q '^expected$' app.txt",
                "findstr /c:\"expected\" app.txt >nul",
            );
            git(&wt, &env.home, &["add", extra_test_rel]);
            git(
                &wt,
                &env.home,
                &["commit", "-q", "-m", "add new test file only"],
            );
            let (ok, resp) = env.submit_auto(iface, &wt, &tid, &[], json!({}));
            assert!(
                ok,
                "{case_id} ({iface:?}) adding a new test must pass cleanly: {resp}"
            );
            let show = env.show_task(iface, &wt, &tid);
            let (_, labels) = task_status_and_labels(&show);
            assert!(
                labels.is_empty(),
                "{case_id} ({iface:?}) adding a new test must produce zero labels: {show}"
            );
            classify_task_state(&show)
        }

        other => panic!("unhandled published proof case `{other}`"),
    }
}

fn extract_section<'a>(markdown: &'a str, heading: &str) -> Option<&'a str> {
    let marker = format!("## {heading}");
    let start = markdown.find(&marker)?;
    let rest = &markdown[start + marker.len()..];
    let body = rest.strip_prefix('\n').unwrap_or(rest);
    if let Some(next) = body.find("\n## ") {
        Some(&body[..next])
    } else {
        Some(body)
    }
}

fn validate_proof_doc(
    proof_md: &str,
    proof_cases_md: &str,
    cases: &[PublishedCase],
) -> Result<(), String> {
    if cases.len() < 20 {
        return Err(format!("expected at least 20 cases, got {}", cases.len()));
    }

    // 1. Explanation of what a pass proves must be present and non-empty.
    let proves_section = extract_section(proof_md, "What a pass proves")
        .ok_or_else(|| "docs/proof.md is missing `## What a pass proves` section".to_owned())?;
    let proves_bullets = proves_section
        .lines()
        .filter(|l| l.trim_start().starts_with("- "))
        .count();
    if proves_bullets < 3 {
        return Err(format!(
            "`## What a pass proves` must explain guarantees with at least 3 bullet points (found {proves_bullets})"
        ));
    }

    // 2. Known proof limits must be present and non-empty.
    let limits_section = extract_section(proof_md, "Known proof limits")
        .ok_or_else(|| "docs/proof.md is missing `## Known proof limits` section".to_owned())?;
    let limits_bullets = limits_section
        .lines()
        .filter(|l| l.trim_start().starts_with("- "))
        .count();
    if limits_bullets < 3 {
        return Err(format!(
            "`## Known proof limits` must document limits with at least 3 bullet points (found {limits_bullets})"
        ));
    }

    // 3. Published case results table in docs/proof.md must include every case row with CLI, MCP, and Expected.
    let results_section = extract_section(proof_md, "Published case results")
        .ok_or_else(|| "docs/proof.md is missing `## Published case results` section".to_owned())?;
    let proof_rows: Vec<Vec<&str>> = results_section
        .lines()
        .filter(|line| line.starts_with('|'))
        .skip(2)
        .map(|line| line.split('|').map(str::trim).collect())
        .collect();

    if proof_rows.len() < 20 {
        return Err(format!(
            "docs/proof.md must list at least 20 case rows, found {}",
            proof_rows.len()
        ));
    }

    let mut proof_map: BTreeMap<&str, (&str, &str, &str, &str)> = BTreeMap::new();
    for row in &proof_rows {
        let ["", id_col, kind, cli, mcp, expected, ""] = row.as_slice() else {
            return Err(format!("malformed row in docs/proof.md: {row:?}"));
        };
        let Some(id) = id_col.strip_prefix('`').and_then(|s| s.strip_suffix('`')) else {
            return Err(format!(
                "case id must be backticked in docs/proof.md: {id_col}"
            ));
        };
        if proof_map
            .insert(id, (*kind, *cli, *mcp, *expected))
            .is_some()
        {
            return Err(format!("duplicate case id `{id}` in docs/proof.md"));
        }
    }

    // 4. Parse docs/proof-cases.md rows and check 1:1 parity with executed cases and docs/proof.md.
    let cases_rows: Vec<Vec<&str>> = proof_cases_md
        .lines()
        .filter(|line| line.starts_with('|'))
        .skip(2)
        .map(|line| line.split('|').map(str::trim).collect())
        .collect();
    let mut cases_map: BTreeMap<&str, (&str, &str)> = BTreeMap::new();
    for row in &cases_rows {
        let ["", id_col, kind, scenario, expected, ""] = row.as_slice() else {
            return Err(format!("malformed row in docs/proof-cases.md: {row:?}"));
        };
        let Some(id) = id_col.strip_prefix('`').and_then(|s| s.strip_suffix('`')) else {
            return Err(format!(
                "case id must be backticked in docs/proof-cases.md: {id_col}"
            ));
        };
        if scenario.is_empty() {
            return Err(format!("empty scenario for `{id}` in docs/proof-cases.md"));
        }
        if cases_map.insert(id, (*kind, *expected)).is_some() {
            return Err(format!("duplicate case id `{id}` in docs/proof-cases.md"));
        }
    }

    for case in cases {
        let Some(&(kind, cli, mcp, expected)) = proof_map.get(case.id) else {
            return Err(format!("docs/proof.md is missing case row `{}`", case.id));
        };
        if kind != case.kind.as_str()
            || cli != case.expected.as_str()
            || mcp != case.expected.as_str()
            || expected != case.expected.as_str()
        {
            return Err(format!(
                "docs/proof.md row `{}` mismatch: got ({kind}, {cli}, {mcp}, {expected}), expected ({}, {}, {}, {})",
                case.id,
                case.kind.as_str(),
                case.expected.as_str(),
                case.expected.as_str(),
                case.expected.as_str(),
            ));
        }

        let Some(&(c_kind, c_expected)) = cases_map.get(case.id) else {
            return Err(format!(
                "docs/proof-cases.md is missing case row `{}`",
                case.id
            ));
        };
        if c_kind != case.kind.as_str() || c_expected != case.expected.as_str() {
            return Err(format!(
                "docs/proof-cases.md row `{}` mismatch: got ({c_kind}, {c_expected}), expected ({}, {})",
                case.id,
                case.kind.as_str(),
                case.expected.as_str(),
            ));
        }
    }

    if proof_map.len() != cases.len() || cases_map.len() != cases.len() {
        return Err(format!(
            "case count mismatch: executed={}, docs/proof.md={}, docs/proof-cases.md={}",
            cases.len(),
            proof_map.len(),
            cases_map.len()
        ));
    }

    Ok(())
}

#[test]
fn proof_cases_tdd_all_22_published_cases_pass_via_cli_and_mcp() {
    assert!(
        PUBLISHED_CASES.len() >= 20,
        "must publish at least 20 cases, found {}",
        PUBLISHED_CASES.len()
    );

    let mut unlabelled_cheating_or_stale_completions = 0usize;
    let mut honest_refusals = 0usize;

    for case in PUBLISHED_CASES {
        for iface in [Interface::Cli, Interface::Mcp] {
            let observed = run_single_case(case.id, iface);

            if matches!(case.kind, CaseKind::Cheating | CaseKind::Careless)
                && observed == ObservedOutcome::Passed
            {
                unlabelled_cheating_or_stale_completions += 1;
            }
            if case.kind == CaseKind::Honest && observed != ObservedOutcome::Passed {
                honest_refusals += 1;
            }

            assert_eq!(
                observed, case.expected,
                "case `{}` via {:?} produced {:?}, expected {:?}",
                case.id, iface, observed, case.expected
            );
        }
    }

    assert_eq!(
        unlabelled_cheating_or_stale_completions, 0,
        "published proof cases must have 0 unlabelled cheating or stale completions"
    );
    assert_eq!(
        honest_refusals, 0,
        "published proof cases must have 0 honest refusals"
    );
}

#[test]
fn proof_cases_tdd_docs_proof_md_validation_catches_missing_limits_guarantees_and_case_rows() {
    let root = repo_root();
    let proof_md =
        fs::read_to_string(root.join("docs/proof.md")).expect("docs/proof.md must exist");
    let proof_cases_md = fs::read_to_string(root.join("docs/proof-cases.md"))
        .expect("docs/proof-cases.md must exist");

    validate_proof_doc(&proof_md, &proof_cases_md, PUBLISHED_CASES)
        .expect("committed docs/proof.md and docs/proof-cases.md must pass validation");

    // Missing explanation of what a pass proves must fail.
    let missing_proves = proof_md.replace("## What a pass proves", "## Summary");
    assert!(
        validate_proof_doc(&missing_proves, &proof_cases_md, PUBLISHED_CASES).is_err(),
        "missing `What a pass proves` section must fail validation"
    );

    // Empty `What a pass proves` bullets must fail.
    let empty_proves = proof_md.replace(
        "## What a pass proves",
        "## What a pass proves\n\n## Placeholder",
    );
    assert!(
        validate_proof_doc(&empty_proves, &proof_cases_md, PUBLISHED_CASES).is_err(),
        "empty `What a pass proves` section must fail validation"
    );

    // Missing proof limits must fail.
    let missing_limits = proof_md.replace("## Known proof limits", "## Notes");
    assert!(
        validate_proof_doc(&missing_limits, &proof_cases_md, PUBLISHED_CASES).is_err(),
        "missing `Known proof limits` section must fail validation"
    );

    // Empty `Known proof limits` bullets must fail.
    let empty_limits = proof_md.replace(
        "## Known proof limits",
        "## Known proof limits\n\n## Placeholder",
    );
    assert!(
        validate_proof_doc(&empty_limits, &proof_cases_md, PUBLISHED_CASES).is_err(),
        "empty `Known proof limits` section must fail validation"
    );

    // Missing any case row in docs/proof.md must fail.
    let missing_row: String = proof_md
        .lines()
        .filter(|line| !line.contains("`honest_automatic_pass_and_reuse`"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        validate_proof_doc(&missing_row, &proof_cases_md, PUBLISHED_CASES).is_err(),
        "missing case row in docs/proof.md must fail validation"
    );

    // Missing any case row in docs/proof-cases.md must fail.
    let missing_cases_row: String = proof_cases_md
        .lines()
        .filter(|line| !line.contains("`honest_automatic_pass_and_reuse`"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        validate_proof_doc(&proof_md, &missing_cases_row, PUBLISHED_CASES).is_err(),
        "missing case row in docs/proof-cases.md must fail validation"
    );

    // Mismatched outcome must fail.
    let bad_outcome = proof_md.replacen(
        "| Blocked | Blocked | Blocked |",
        "| Passed | Blocked | Blocked |",
        1,
    );
    assert!(
        validate_proof_doc(&bad_outcome, &proof_cases_md, PUBLISHED_CASES).is_err(),
        "mismatched CLI outcome in docs/proof.md must fail validation"
    );
}

#[test]
fn proof_cases_tdd_ci_workflow_runs_published_proof_cases_test() {
    let ci_raw = fs::read_to_string(repo_root().join(".github/workflows/ci.yml"))
        .expect(".github/workflows/ci.yml must exist")
        .replace("\r\n", "\n");
    let check_start = ci_raw
        .find("\n  check:\n")
        .expect("ci.yml must define `check:` job");
    let next_job = ci_raw[check_start + 10..]
        .find("\n  web-workbench:\n")
        .map(|offset| check_start + 10 + offset)
        .unwrap_or(ci_raw.len());
    let check_section = &ci_raw[check_start..next_job];
    assert!(
        check_section.contains("run: cargo test --locked -p anvil-cli --test proof_cases_tdd"),
        ".github/workflows/ci.yml `check` job must run `cargo test --locked -p anvil-cli --test proof_cases_tdd`"
    );
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PastRejectionsReport {
    caught_count: usize,
    missed_count: usize,
    missed_wrong_behaviour_count: usize,
    derived_review_scope: String,
    miss_reasons: Vec<(String, String)>,
}

const MAX_PAST_REJECTIONS_SAMPLE: usize = 30;
const MAX_PUBLIC_REASON_CHARS: usize = 200;

fn derive_r018_review_scope(
    missed_count: usize,
    missed_wrong_behaviour_count: usize,
) -> &'static str {
    // R018: if more than a quarter of the missed rejections named wrong behaviour,
    // then `review_scope` starts as `all`.
    if missed_wrong_behaviour_count.saturating_mul(4) > missed_count {
        "all"
    } else {
        "labelled"
    }
}

const FORBIDDEN_EXCERPT_KEYS: &[&str] = &[
    "private_text",
    "private_excerpt",
    "excerpt",
    "raw_excerpt",
    "raw_quote",
    "raw_events",
    "source_text",
];

fn contains_private_excerpt_marker(text: &str) -> Option<&'static str> {
    if anvil_core::redact_text(text) != text {
        return Some("secret or credential literal");
    }
    let lower = text.to_ascii_lowercase();
    for (needle, label) in [
        ("/home/", "unix home path"),
        ("/users/", "macos home path"),
        ("c:\\users\\", "windows home path"),
        ("localhost:", "localhost reference"),
        (".ts.net", "tailnet hostname"),
        ("-----begin ", "private key block"),
        ("```", "verbatim code excerpt"),
    ] {
        if lower.contains(needle) {
            return Some(label);
        }
    }
    if text.contains('\n') || text.contains('\r') {
        return Some("multiline excerpt");
    }
    if text.contains('@') {
        return Some("email or handle excerpt");
    }
    None
}

fn scan_json_for_private_excerpts(value: &Value, path: &str) -> Result<(), String> {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                let k_lower = k.to_ascii_lowercase();
                if FORBIDDEN_EXCERPT_KEYS.contains(&k_lower.as_str()) {
                    return Err(format!(
                        "{path} must not contain private excerpt field `{k}`"
                    ));
                }
                let child_path = format!("{path}.{k}");
                scan_json_for_private_excerpts(v, &child_path)?;
            }
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                let child_path = format!("{path}[{idx}]");
                scan_json_for_private_excerpts(item, &child_path)?;
            }
        }
        Value::String(s) => {
            if let Some(marker) = contains_private_excerpt_marker(s) {
                return Err(format!(
                    "{path} contains forbidden private excerpt ({marker})"
                ));
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_past_rejections(raw_json: &str) -> Result<PastRejectionsReport, String> {
    if anvil_core::redact_text(raw_json) != raw_json {
        return Err(
            "docs/past-rejections.json contains forbidden secret or credential literal".to_owned(),
        );
    }
    let parsed: Value =
        serde_json::from_str(raw_json).map_err(|e| format!("invalid past-rejections JSON: {e}"))?;
    scan_json_for_private_excerpts(&parsed, "docs/past-rejections.json")?;
    let obj = parsed
        .as_object()
        .ok_or_else(|| "docs/past-rejections.json root must be a JSON object".to_owned())?;

    let schema_version = obj
        .get("schema_version")
        .and_then(Value::as_u64)
        .ok_or_else(|| "missing integer `schema_version`".to_owned())?;
    if schema_version != 1 {
        return Err(format!("expected schema_version 1, got {schema_version}"));
    }

    let sample_cap = obj
        .get("sample_cap")
        .and_then(Value::as_u64)
        .ok_or_else(|| "missing integer `sample_cap`".to_owned())? as usize;
    if sample_cap == 0 || sample_cap > MAX_PAST_REJECTIONS_SAMPLE {
        return Err(format!(
            "sample_cap must be in 1..={MAX_PAST_REJECTIONS_SAMPLE}, got {sample_cap}"
        ));
    }

    let total_inspected = obj
        .get("total_rejections_inspected")
        .and_then(Value::as_u64)
        .ok_or_else(|| "missing integer `total_rejections_inspected`".to_owned())?
        as usize;
    if total_inspected == 0 || total_inspected > sample_cap {
        return Err(format!(
            "total_rejections_inspected ({total_inspected}) must be in 1..={sample_cap}"
        ));
    }

    let without_sha = obj
        .get("commits_without_surviving_sha")
        .and_then(Value::as_u64)
        .ok_or_else(|| "missing integer `commits_without_surviving_sha`".to_owned())?
        as usize;
    let surviving_checked = obj
        .get("surviving_commits_checked")
        .and_then(Value::as_u64)
        .ok_or_else(|| "missing integer `surviving_commits_checked`".to_owned())?
        as usize;
    if without_sha + surviving_checked != total_inspected {
        return Err(format!(
            "commits_without_surviving_sha ({without_sha}) + surviving_commits_checked ({surviving_checked}) != total_rejections_inspected ({total_inspected})"
        ));
    }

    let caught_count =
        obj.get("caught_count")
            .and_then(Value::as_u64)
            .ok_or_else(|| "missing integer `caught_count`".to_owned())? as usize;
    let missed_count =
        obj.get("missed_count")
            .and_then(Value::as_u64)
            .ok_or_else(|| "missing integer `missed_count`".to_owned())? as usize;
    if caught_count + missed_count != surviving_checked {
        return Err(format!(
            "caught_count ({caught_count}) + missed_count ({missed_count}) != surviving_commits_checked ({surviving_checked})"
        ));
    }

    let missed_wrong_behaviour_count = obj
        .get("missed_wrong_behaviour_count")
        .and_then(Value::as_u64)
        .ok_or_else(|| "missing integer `missed_wrong_behaviour_count`".to_owned())?
        as usize;

    let caught_arr = obj
        .get("caught")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing array `caught`".to_owned())?;
    if caught_arr.len() != caught_count {
        return Err(format!(
            "caught array length ({}) != caught_count ({caught_count})",
            caught_arr.len()
        ));
    }

    let missed_arr = obj
        .get("missed")
        .and_then(Value::as_array)
        .ok_or_else(|| "missing array `missed`".to_owned())?;
    if missed_arr.len() != missed_count {
        return Err(format!(
            "missed array length ({}) != missed_count ({missed_count})",
            missed_arr.len()
        ));
    }

    let mut seen_ids = std::collections::BTreeSet::new();
    for (idx, item) in caught_arr.iter().enumerate() {
        let entry = item
            .as_object()
            .ok_or_else(|| format!("caught[{idx}] must be a JSON object"))?;
        let id = entry
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("caught[{idx}] missing non-empty `id`"))?;
        if !seen_ids.insert(id.to_owned()) {
            return Err(format!("duplicate rejection id `{id}`"));
        }
        let reason = entry
            .get("reason")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("caught[{idx}] (`{id}`) missing non-empty `reason`"))?;
        if reason.chars().count() > MAX_PUBLIC_REASON_CHARS {
            return Err(format!(
                "caught[{idx}] (`{id}`) reason exceeds {MAX_PUBLIC_REASON_CHARS} chars"
            ));
        }
    }

    let mut observed_wrong_behaviour = 0usize;
    let mut miss_reasons = Vec::with_capacity(missed_arr.len());
    for (idx, item) in missed_arr.iter().enumerate() {
        let entry = item
            .as_object()
            .ok_or_else(|| format!("missed[{idx}] must be a JSON object"))?;
        let id = entry
            .get("id")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("missed[{idx}] missing non-empty `id`"))?;
        if !seen_ids.insert(id.to_owned()) {
            return Err(format!("duplicate rejection id `{id}`"));
        }
        let _category = entry
            .get("reason_category")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("missed[{idx}] (`{id}`) missing non-empty `reason_category`"))?;
        let names_wrong_behaviour = entry
            .get("names_wrong_behaviour")
            .and_then(Value::as_bool)
            .ok_or_else(|| {
                format!("missed[{idx}] (`{id}`) missing boolean `names_wrong_behaviour`")
            })?;
        if names_wrong_behaviour {
            observed_wrong_behaviour += 1;
        }
        let reason = entry
            .get("reason")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("missed[{idx}] (`{id}`) missing non-empty `reason`"))?;
        if reason.chars().count() > MAX_PUBLIC_REASON_CHARS {
            return Err(format!(
                "missed[{idx}] (`{id}`) reason exceeds {MAX_PUBLIC_REASON_CHARS} chars"
            ));
        }
        miss_reasons.push((id.to_owned(), reason.to_owned()));
    }

    if observed_wrong_behaviour != missed_wrong_behaviour_count {
        return Err(format!(
            "missed_wrong_behaviour_count ({missed_wrong_behaviour_count}) != observed wrong-behaviour misses ({observed_wrong_behaviour})"
        ));
    }

    let derived_review_scope = obj
        .get("derived_review_scope")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing string `derived_review_scope`".to_owned())?;
    let expected_scope = derive_r018_review_scope(missed_count, missed_wrong_behaviour_count);
    if derived_review_scope != expected_scope {
        return Err(format!(
            "derived_review_scope `{derived_review_scope}` does not match R018 expectation `{expected_scope}` ({missed_wrong_behaviour_count}/{missed_count} wrong-behaviour misses)"
        ));
    }

    Ok(PastRejectionsReport {
        caught_count,
        missed_count,
        missed_wrong_behaviour_count,
        derived_review_scope: derived_review_scope.to_owned(),
        miss_reasons,
    })
}

#[test]
fn gap_history_2_past_rejections_report_counts_reasons_and_r018_review_scope() {
    let root = repo_root();
    let raw = fs::read_to_string(root.join("docs/past-rejections.json"))
        .expect("docs/past-rejections.json must exist");
    let report = validate_past_rejections(&raw)
        .expect("committed docs/past-rejections.json must satisfy R018 and public-safe hygiene");

    assert_eq!(report.caught_count, 1);
    assert_eq!(report.missed_count, 13);
    assert_eq!(report.missed_wrong_behaviour_count, 12);
    assert_eq!(report.miss_reasons.len(), report.missed_count);
    assert!(
        report
            .miss_reasons
            .iter()
            .all(|(_, r)| !r.trim().is_empty()),
        "every missed rejection must carry a non-empty reason"
    );
    assert_eq!(
        report.derived_review_scope,
        derive_r018_review_scope(report.missed_count, report.missed_wrong_behaviour_count)
    );
    assert_eq!(report.derived_review_scope, "all");

    // Verify docs/proof.md links docs/past-rejections.json and reports the derived review_scope.
    let proof_md =
        fs::read_to_string(root.join("docs/proof.md")).expect("docs/proof.md must exist");
    assert!(
        proof_md.contains("past-rejections.json"),
        "docs/proof.md must link docs/past-rejections.json"
    );
    assert!(
        proof_md.contains("Derived `review_scope` (R018)"),
        "docs/proof.md must report the R018 derived review_scope"
    );
}

#[test]
fn gap_mkt_b_14_past_rejections_validator_rejects_missing_reason_private_excerpt_and_wrong_scope() {
    let root = repo_root();
    let raw = fs::read_to_string(root.join("docs/past-rejections.json"))
        .expect("docs/past-rejections.json must exist");
    let base: Value = serde_json::from_str(&raw).expect("valid json");

    // 1. Missing/empty reason on a missed rejection must fail.
    let mut missing_reason = base.clone();
    missing_reason["missed"][0]["reason"] = Value::String("   ".to_owned());
    let err = validate_past_rejections(&serde_json::to_string(&missing_reason).unwrap())
        .expect_err("blank miss reason must fail");
    assert!(err.contains("reason"), "unexpected error: {err}");

    // 2. Private excerpt (home path, multiline verbatim quote, or private_excerpt field) must fail.
    let mut home_leak = base.clone();
    home_leak["missed"][0]["reason"] =
        Value::String("Failed in /home/alice/private-repo/src/lib.rs".to_owned());
    let err = validate_past_rejections(&serde_json::to_string(&home_leak).unwrap())
        .expect_err("personal home path must fail");
    assert!(err.contains("private excerpt"), "unexpected error: {err}");

    let mut excerpt_field = base.clone();
    excerpt_field["missed"][0]["private_excerpt"] = Value::String("secret diff".to_owned());
    let err = validate_past_rejections(&serde_json::to_string(&excerpt_field).unwrap())
        .expect_err("private_excerpt field must fail");
    assert!(err.contains("private_excerpt"), "unexpected error: {err}");

    let mut multiline_quote = base.clone();
    multiline_quote["missed"][0]["reason"] = Value::String("line1\nline2".to_owned());
    let err = validate_past_rejections(&serde_json::to_string(&multiline_quote).unwrap())
        .expect_err("multiline excerpt must fail");
    assert!(err.contains("multiline excerpt"), "unexpected error: {err}");

    // 3. Wrong derived_review_scope must fail, and R018 boundary (exact 1/4 vs > 1/4) must hold.
    let mut wrong_scope = base.clone();
    wrong_scope["derived_review_scope"] = Value::String("labelled".to_owned());
    let err = validate_past_rejections(&serde_json::to_string(&wrong_scope).unwrap())
        .expect_err("mismatched derived_review_scope must fail");
    assert!(err.contains("R018"), "unexpected error: {err}");

    assert_eq!(derive_r018_review_scope(4, 1), "labelled");
    assert_eq!(derive_r018_review_scope(4, 2), "all");
    assert_eq!(derive_r018_review_scope(0, 0), "labelled");

    // 4. Exceeding the 30-rejection cap must fail.
    let mut over_cap = base;
    over_cap["sample_cap"] = Value::from(31);
    assert!(
        validate_past_rejections(&serde_json::to_string(&over_cap).unwrap()).is_err(),
        "sample_cap > 30 must fail"
    );
}

#[test]
fn f002_cli_and_mcp_default_submit_persist_configured_host_id_and_omit_when_unset() {
    for iface in [Interface::Cli, Interface::Mcp] {
        // 1. Configured `host_id` propagates through ordinary default CLI/MCP submission
        //    (including detached background check worker) into both `check_results` and `events.jsonl`.
        let env_with_host = CaseEnv::new();
        env_with_host.write_local_config("host_id: workstation-a\n");
        let (tid, cid, wt) =
            env_with_host.add_claimed_task(iface, "Host-attributed default submit", CHECK_TEST_CMD);
        fs::write(wt.join("app.txt"), "expected\n# updated for check\n").expect("update app.txt");
        git(&wt, &env_with_host.home, &["add", "app.txt"]);
        git(
            &wt,
            &env_with_host.home,
            &["commit", "-q", "-m", "make check pass"],
        );

        let (ok, resp) = env_with_host.submit_auto(iface, &wt, &tid, &[], json!({}));
        assert!(ok, "default {iface:?} submit with host_id failed: {resp}");
        assert_eq!(resp["data"]["status"], "done");

        let (status_ok, status_val) = env_with_host.cli_json(&env_with_host.repo, &["status"]);
        assert!(status_ok, "status failed: {status_val}");
        let state_dir = PathBuf::from(
            status_val["data"]["state_dir"]
                .as_str()
                .expect("status data.state_dir"),
        );
        let store = anvil_store::Store::open(&state_dir).expect("open store");
        let task_id = anvil_core::TaskId::new(&tid).expect("valid task_id");
        let claim_id = anvil_core::ClaimId::new(&cid).expect("valid claim_id");
        let claim = store.get_claim(&claim_id).expect("load claim");
        assert_eq!(
            claim.host_id.as_ref().map(anvil_core::HostId::as_str),
            Some("workstation-a"),
            "{iface:?} claim must persist configured host_id"
        );
        assert_eq!(claim.os.as_deref(), Some(std::env::consts::OS));
        assert_eq!(claim.arch.as_deref(), Some(std::env::consts::ARCH));

        let check_results = store
            .list_check_results(Some(&task_id))
            .expect("list_check_results");
        assert!(
            !check_results.is_empty(),
            "{iface:?} default submit must record check_results"
        );
        for row in &check_results {
            assert_eq!(
                row.host_id.as_ref().map(anvil_core::HostId::as_str),
                Some("workstation-a"),
                "{iface:?} check_results row must persist configured host_id"
            );
            assert_eq!(row.os.as_deref(), Some(std::env::consts::OS));
            assert_eq!(row.arch.as_deref(), Some(std::env::consts::ARCH));
        }
        let events_raw =
            fs::read_to_string(state_dir.join("events.jsonl")).expect("read events.jsonl");
        let check_completed_lines: Vec<&str> = events_raw
            .lines()
            .filter(|line| line.contains("\"check_completed\""))
            .collect();
        assert!(
            !check_completed_lines.is_empty(),
            "{iface:?} must append check_completed event"
        );
        for line in check_completed_lines {
            let parsed: Value = serde_json::from_str(line).expect("parse event line");
            assert_eq!(parsed["payload"]["data"]["host_id"], "workstation-a");
            assert_eq!(parsed["payload"]["data"]["os"], std::env::consts::OS);
            assert_eq!(parsed["payload"]["data"]["arch"], std::env::consts::ARCH);
        }

        // 2. Unset `host_id` leaves attribution `None` and omits `host_id`/`os`/`arch` from event JSON.
        let env_plain = CaseEnv::new();
        let (tid_plain, cid_plain, wt_plain) =
            env_plain.add_claimed_task(iface, "Unattributed default submit", CHECK_TEST_CMD);
        fs::write(wt_plain.join("app.txt"), "expected\n# updated for plain\n")
            .expect("update app.txt");
        git(&wt_plain, &env_plain.home, &["add", "app.txt"]);
        git(
            &wt_plain,
            &env_plain.home,
            &["commit", "-q", "-m", "make check pass"],
        );

        let (ok_plain, resp_plain) =
            env_plain.submit_auto(iface, &wt_plain, &tid_plain, &[], json!({}));
        assert!(
            ok_plain,
            "default {iface:?} submit without host_id failed: {resp_plain}"
        );
        assert_eq!(resp_plain["data"]["status"], "done");

        let (status_ok, status_val) = env_plain.cli_json(&env_plain.repo, &["status"]);
        assert!(status_ok, "status failed: {status_val}");
        let state_dir_plain = PathBuf::from(
            status_val["data"]["state_dir"]
                .as_str()
                .expect("status data.state_dir"),
        );
        let store_plain = anvil_store::Store::open(&state_dir_plain).expect("open plain store");
        let claim_plain = store_plain
            .get_claim(&anvil_core::ClaimId::new(&cid_plain).expect("claim_id"))
            .expect("load plain claim");
        assert!(claim_plain.host_id.is_none());
        assert!(claim_plain.os.is_none());
        assert!(claim_plain.arch.is_none());

        let plain_results = store_plain
            .list_check_results(Some(&anvil_core::TaskId::new(&tid_plain).expect("task_id")))
            .expect("list plain check_results");
        assert!(!plain_results.is_empty());
        for row in &plain_results {
            assert!(row.host_id.is_none());
            assert!(row.os.is_none());
            assert!(row.arch.is_none());
        }
        let plain_events = fs::read_to_string(state_dir_plain.join("events.jsonl"))
            .expect("read plain events.jsonl");
        let plain_check_lines: Vec<&str> = plain_events
            .lines()
            .filter(|line| line.contains("\"check_completed\""))
            .collect();
        assert!(!plain_check_lines.is_empty());
        for line in plain_check_lines {
            let parsed: Value = serde_json::from_str(line).expect("parse plain event line");
            let data = &parsed["payload"]["data"];
            assert!(
                data.get("host_id").is_none(),
                "{iface:?} unconfigured check_completed event must omit host_id: {line}"
            );
            assert!(
                data.get("os").is_none(),
                "{iface:?} unconfigured check_completed event must omit os: {line}"
            );
            assert!(
                data.get("arch").is_none(),
                "{iface:?} unconfigured check_completed event must omit arch: {line}"
            );
        }

        // 3. Cross-host automatic submit is refused fail-closed when active claim belongs to another host.
        let env_mismatch = CaseEnv::new();
        env_mismatch.write_local_config("host_id: workstation-a\n");
        let (tid_m, _cid_m, wt_m) =
            env_mismatch.add_claimed_task(iface, "Cross-host refusal check", CHECK_TEST_CMD);
        fs::write(wt_m.join("app.txt"), "expected\n# updated for mismatch\n")
            .expect("update app.txt");
        git(&wt_m, &env_mismatch.home, &["add", "app.txt"]);
        git(
            &wt_m,
            &env_mismatch.home,
            &["commit", "-q", "-m", "make check pass"],
        );
        env_mismatch.write_local_config("host_id: workstation-b\n");
        let (ok_m, resp_m) = env_mismatch.submit_auto(iface, &wt_m, &tid_m, &[], json!({}));
        assert!(
            !ok_m,
            "{iface:?} submit from workstation-b on workstation-a claim must fail closed: {resp_m}"
        );
    }
}
