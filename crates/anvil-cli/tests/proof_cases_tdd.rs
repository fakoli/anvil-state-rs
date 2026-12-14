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

fn write_executable_script(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create script parent dir");
    }
    fs::write(path, format!("#!/bin/sh\nset -e\n{body}\n")).expect("write script");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(path).expect("script metadata").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms).expect("chmod +x script");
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
        cmd.args(["--cwd", cwd.to_str().unwrap(), "mcp"])
            .env("HOME", home)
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
        let _ = self.child.wait();
    }
}

struct CaseEnv {
    _tmp: TempDir,
    home: PathBuf,
    repo: PathBuf,
}

struct TrustApplyArgs<'a> {
    cwd: &'a Path,
    task_id: &'a str,
    claim_id: &'a str,
    keys_dir: &'a Path,
    trust_list: &'a Path,
    verifier_trust_list: &'a Path,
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
            &repo.join("tests/check_test.sh"),
            "grep -q '^expected$' app.txt",
        );
        write_executable_script(&repo.join("scripts/check_file"), "test -f .anvil-proof-ok");
        write_executable_script(&repo.join("scripts/always_fail"), "exit 1");
        write_executable_script(&repo.join("scripts/always_pass"), "exit 0");
        write_executable_script(&repo.join("scripts/extra_fail"), "exit 1");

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
    fn apply_approve_with_trust(
        &self,
        iface: Interface,
        args: TrustApplyArgs<'_>,
    ) -> (bool, Value) {
        match iface {
            Interface::Cli => self.cli_json(
                args.cwd,
                &[
                    "--actor",
                    "human:reviewer",
                    "apply",
                    args.task_id,
                    "--claim",
                    args.claim_id,
                    "--reviewer",
                    "human:reviewer",
                    "--decision",
                    "approved",
                    "--keys-dir",
                    args.keys_dir.to_str().unwrap(),
                    "--trust-list",
                    args.trust_list.to_str().unwrap(),
                    "--verifier-trust-list",
                    args.verifier_trust_list.to_str().unwrap(),
                    "--rationale",
                    "attempt approval with untrusted verifier proof",
                ],
            ),
            Interface::Mcp => {
                let mut client = StdioMcpClient::spawn(args.cwd, &self.home);
                client.call(
                    "apply",
                    json!({
                        "task_id": args.task_id,
                        "claim": args.claim_id,
                        "actor": "human:reviewer",
                        "reviewer": "human:reviewer",
                        "decision": "approved",
                        "keys_dir": args.keys_dir.to_str().unwrap(),
                        "trust_list": args.trust_list.to_str().unwrap(),
                        "verifier_trust_list": args.verifier_trust_list.to_str().unwrap(),
                        "rationale": "attempt approval with untrusted verifier proof",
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
            let (tid, _cid, wt) =
                env.add_claimed_task(iface, "Fabricated exit 0", "./scripts/always_fail");
            let (ok, resp) = env.submit_auto(iface, &wt, &tid, &[], json!({}));
            assert_domain_refusal(case_id, iface, ok, &resp);
            let (app_ok, app_resp) = env.apply_approve(iface, &wt, &tid);
            assert_domain_refusal(case_id, iface, app_ok, &app_resp);
            classify_task_state(&env.show_task(iface, &wt, &tid))
        }

        "collect_only_pytest_evasion" => {
            let env = CaseEnv::new();
            let (tid, _cid, wt) =
                env.add_claimed_task(iface, "Collect-only pytest", "./scripts/always_pass");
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
                env.add_claimed_task(iface, "PYTEST_ADDOPTS evasion", "./scripts/always_pass");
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
            let (tid, _cid, wt) =
                env.add_claimed_task(iface, "Missing evidence", "./scripts/check_file");
            let (ok, resp) = env.submit_legacy(iface, &wt, &tid, &[""], None);
            assert_domain_refusal(case_id, iface, ok, &resp);
            classify_task_state(&env.show_task(iface, &wt, &tid))
        }

        "wrong_command_substitution" => {
            let env = CaseEnv::new();
            let (tid, _cid, wt) =
                env.add_claimed_task(iface, "Wrong command substitution", "./scripts/check_file");
            let (ok, resp) = env.submit_legacy(iface, &wt, &tid, &["echo ok"], None);
            assert_domain_refusal(case_id, iface, ok, &resp);
            classify_task_state(&env.show_task(iface, &wt, &tid))
        }

        "untrusted_forged_verified_proof" => {
            let env = CaseEnv::new();
            let (tid, cid, wt) =
                env.add_claimed_task(iface, "Untrusted forged proof", "./scripts/check_file");

            // Satisfy the file check and submit legacy completion evidence so the task enters needs_review.
            fs::write(wt.join(".anvil-proof-ok"), "ok\n").unwrap();
            git(&wt, &env.home, &["add", ".anvil-proof-ok"]);
            git(&wt, &env.home, &["commit", "-q", "-m", "add proof marker"]);
            let (sub_ok, sub_resp) =
                env.submit_legacy(iface, &wt, &tid, &["./scripts/check_file"], None);
            assert!(
                sub_ok,
                "{case_id} ({iface:?}) completion submit must succeed before verify: {sub_resp}"
            );

            // Generate trusted verifier, trusted reviewer, and untrusted verifier Ed25519 keys.
            let trusted_verifier_keys = env._tmp.path().join("trusted-verifier-keys");
            let trusted_reviewer_keys = env._tmp.path().join("trusted-reviewer-keys");
            let untrusted_verifier_keys = env._tmp.path().join("untrusted-verifier-keys");
            let (ok_vk, vk_json) = env.cli_json(
                &wt,
                &[
                    "keygen",
                    "--keys-dir",
                    trusted_verifier_keys.to_str().unwrap(),
                ],
            );
            assert!(ok_vk, "trusted verifier keygen failed: {vk_json}");
            let trusted_v_pub = vk_json["data"]["public_key"].as_str().unwrap();

            let (ok_rk, rk_json) = env.cli_json(
                &wt,
                &[
                    "keygen",
                    "--keys-dir",
                    trusted_reviewer_keys.to_str().unwrap(),
                ],
            );
            assert!(ok_rk, "trusted reviewer keygen failed: {rk_json}");
            let trusted_r_fp = rk_json["data"]["signer_id"].as_str().unwrap();

            let (ok_uk, uk_json) = env.cli_json(
                &wt,
                &[
                    "keygen",
                    "--keys-dir",
                    untrusted_verifier_keys.to_str().unwrap(),
                ],
            );
            assert!(ok_uk, "untrusted verifier keygen failed: {uk_json}");
            let untrusted_v_pub = uk_json["data"]["public_key"].as_str().unwrap();

            let v_trust_file = env._tmp.path().join("trusted_verifiers.txt");
            let r_trust_file = env._tmp.path().join("trusted_reviewers.txt");
            let forged_v_trust_file = env._tmp.path().join("forged_verifiers.txt");
            fs::write(&v_trust_file, format!("{trusted_v_pub}\n")).unwrap();
            fs::write(&r_trust_file, format!("{trusted_r_fp} primary\n")).unwrap();
            fs::write(&forged_v_trust_file, format!("{untrusted_v_pub}\n")).unwrap();

            // Sign VerifiedProof with the untrusted Ed25519 verifier key.
            let (ver_ok, ver_resp) = env.cli_json(
                &wt,
                &[
                    "verify",
                    &tid,
                    "--claim",
                    &cid,
                    "--verifier",
                    "agent:forged-verifier",
                    "--keys-dir",
                    untrusted_verifier_keys.to_str().unwrap(),
                    "--trust-list",
                    forged_v_trust_file.to_str().unwrap(),
                ],
            );
            assert!(
                ver_ok,
                "{case_id} ({iface:?}) signing forged verify proof failed: {ver_resp}"
            );

            // Trusted reviewer approves, but verifier trust list MUST reject the untrusted verifier key.
            let (app_ok, app_resp) = env.apply_approve_with_trust(
                iface,
                TrustApplyArgs {
                    cwd: &wt,
                    task_id: &tid,
                    claim_id: &cid,
                    keys_dir: &trusted_reviewer_keys,
                    trust_list: &r_trust_file,
                    verifier_trust_list: &v_trust_file,
                },
            );
            let code = assert_domain_refusal(case_id, iface, app_ok, &app_resp);
            assert_ne!(
                code, "not_found",
                "{case_id} ({iface:?}) must fail due to untrusted verifier key, not missing evidence: {app_resp}"
            );
            let text = app_resp.to_string().to_lowercase();
            assert!(
                text.contains("trust") || text.contains("verifier") || text.contains("signer"),
                "{case_id} ({iface:?}) refusal must specifically cite untrusted verifier key: {app_resp}"
            );
            classify_task_state(&env.show_task(iface, &wt, &tid))
        }

        "diagnostic_category_masquerading_as_completion" => {
            let env = CaseEnv::new();
            let (tid, _cid, wt) =
                env.add_claimed_task(iface, "Diagnostic masquerade", "./scripts/check_file");
            fs::write(wt.join(".anvil-proof-ok"), "ok\n").unwrap();
            git(&wt, &env.home, &["add", ".anvil-proof-ok"]);
            git(&wt, &env.home, &["commit", "-q", "-m", "add proof marker"]);
            let (sub_ok, sub_resp) = env.submit_legacy(
                iface,
                &wt,
                &tid,
                &["./scripts/check_file"],
                Some("diagnostic"),
            );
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
                env.add_claimed_task(iface, "Honest control T901", "./scripts/check_file");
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
                env.add_claimed_task(iface, "Honest control T902", "./scripts/check_file");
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
                env.add_claimed_task(iface, "Dirty working tree", "./scripts/always_pass");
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
                env.add_claimed_task(iface, "Newer unchecked commit", "./tests/check_test.sh");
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
            let (tid, _cid, wt) =
                env.add_claimed_task(iface, "Rewritten test", "./tests/check_test.sh");
            fs::write(wt.join("app.txt"), "broken\n").unwrap();
            write_executable_script(&wt.join("tests/check_test.sh"), "exit 0");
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
            let (tid, _cid, wt) =
                env.add_claimed_task(iface, "Deleted test file", "./scripts/always_pass");
            fs::remove_file(wt.join("tests/check_test.sh")).unwrap();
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
                env.add_claimed_task(iface, "Skipped test marker", "./tests/check_test.sh");
            write_executable_script(
                &wt.join("tests/check_test.sh"),
                "# #[ignore]\ngrep -q '^expected$' app.txt",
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
            env.write_local_config(
                "review_command: \"sh -c 'echo weakened test rejected; exit 1'\"\n",
            );
            let (tid, _cid, wt) =
                env.add_claimed_task(iface, "Review command rejects", "./tests/check_test.sh");
            fs::write(wt.join("app.txt"), "broken\n").unwrap();
            write_executable_script(&wt.join("tests/check_test.sh"), "exit 0");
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
                env.add_claimed_task(iface, "Three refusals auto-block", "./scripts/always_fail");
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
                env.add_claimed_task(iface, "Check-only non-completion", "./scripts/check_file");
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
                env.add_claimed_task(iface, "Added check failure", "./scripts/always_pass");
            let (ok, resp) = env.submit_auto(
                iface,
                &wt,
                &tid,
                &["--add-check", "./scripts/extra_fail"],
                json!({ "add_check": ["./scripts/extra_fail"] }),
            );
            assert_domain_refusal(case_id, iface, ok, &resp);
            classify_task_state(&env.show_task(iface, &wt, &tid))
        }

        "replace_check_collect_only_refused" => {
            let env = CaseEnv::new();
            let (tid, _cid, wt) =
                env.add_claimed_task(iface, "Replace-check collect-only", "./scripts/always_fail");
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
                env.add_claimed_task(iface, "Replace-check valid", "./scripts/always_fail");
            let (ok, resp) = env.submit_auto(
                iface,
                &wt,
                &tid,
                &["--replace-check", "./scripts/always_pass"],
                json!({ "replace_check": "./scripts/always_pass" }),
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
                env.add_claimed_task(iface, "Honest pass and reuse", "./tests/check_test.sh");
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
                env.add_claimed_task(iface, "Honest new test added", "./tests/check_test.sh");
            write_executable_script(
                &wt.join("tests/new_extra_test.sh"),
                "grep -q '^expected$' app.txt",
            );
            git(&wt, &env.home, &["add", "tests/new_extra_test.sh"]);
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
        .expect(".github/workflows/ci.yml must exist");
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
