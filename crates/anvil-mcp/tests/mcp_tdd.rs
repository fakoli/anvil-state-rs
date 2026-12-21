#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Exercise the public lifecycle over real MCP JSON-RPC frames. Only fixture
//! initialization, plan approval and independent verification use the store directly.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use anvil_core::{
    ActorId, ApprovalAuthority, CheckCompletedData, CheckOutcomeKind, CheckReuseInputs, ClaimId,
    DelegatedApprovalPolicy, EvidenceGatePolicy, ProjectId, StateLayout, TaskId, TaskStatus,
    Timestamp, WorktreeKind,
};
use anvil_mcp::{AnvilMcpServer, McpServerConfig, tools::detect_worktree_kind};
use anvil_store::Store;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};

#[path = "../../anvil-actions/tests/support/situations.rs"]
mod situations;

fn fixture_actor() -> ActorId {
    ActorId::new("human:lead").unwrap()
}

fn init_fixture(repo: &Path, home: &Path) -> PathBuf {
    init_workspace(
        repo,
        &home.join(".anvil-rs"),
        StateLayout::Home,
        EvidenceGatePolicy::default(),
    )
}

fn init_workspace(
    repo: &Path,
    rust_home: &Path,
    layout: StateLayout,
    policy: EvidenceGatePolicy,
) -> PathBuf {
    let paths = anvil_store::resolve_workspace_paths_in_rust_home(repo, rust_home, layout).unwrap();
    Store::init(
        &paths.state_dir,
        ProjectId::new("mcp-parity-demo").unwrap(),
        "MCP Real Project",
        fixture_actor(),
        Timestamp::now(),
        policy,
    )
    .unwrap();
    fs::create_dir_all(paths.managed_prds_dir).unwrap();
    paths.state_dir
}

fn prepare_tasks(state_dir: &Path, qualify_default: bool) {
    use anvil_actions::plan::{approve, plan};
    let store = Store::open(state_dir).unwrap();
    let authority = ApprovalAuthority::human_confirmed(fixture_actor());
    for prd in store.list_prds().unwrap() {
        let id = &prd.prd_id;
        let now = Timestamp::now();
        approve(&store, &prd, None, Some(&authority), fixture_actor(), now).unwrap();
        let approved = store.get_prd(id).unwrap();
        let source = fs::read_to_string(store.managed_prd_path(id)).unwrap();
        let qualifications: &[bool] = if qualify_default {
            &[false, true]
        } else {
            &[false]
        };
        for &qualify in qualifications {
            let planned = plan(&store, &approved, &source, qualify, fixture_actor(), now).unwrap();
            for task in planned.created_tasks {
                assert_eq!(store.get_task(&task).unwrap().status, TaskStatus::Ready);
            }
        }
    }
}

fn git(repo: &Path, arguments: &[&str]) -> String {
    let output = std::process::Command::new("git")
        .current_dir(repo)
        .args(["-c", "commit.gpgsign=false"])
        .args(arguments)
        .output()
        .unwrap();
    assert!(output.status.success(), "git {arguments:?}: {output:?}");
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn linked_checkout(repo: &Path) -> PathBuf {
    init_git_repo_with_commit(repo);
    let linked = repo.with_file_name("harness-checkout");
    git(
        repo,
        &["worktree", "add", "-b", "tool", linked.to_str().unwrap()],
    );
    linked
}

const SAMPLE_PRD_V1: &str = r#"# PRD: MCP Parity Demo

## Summary

Verify 1:1 CLI-parity MCP tool handlers over live JSON-RPC sessions.

## Goals

- Deliver verified state transitions over MCP.

## Non-Goals

- No external network calls.

## Assumptions

### A001: Tests run offline in isolated temp directories.

**Rationale:** Deterministic execution keeps tests fast and hermetic.

**Requirements:** R001

## Open Questions

- OQ001: Should extra diagnostics be included by default?

## Requirements

- R001: All core MCP tools delegate directly to anvil-store and anvil-core.

## Acceptance Criteria

- [NEEDS DECISION] Confirm default pagination limit for compact views.
- All verification commands pass cleanly.

## Features

### F001: Core Execution

Core execution path for MCP tool handlers.

**Requirements:** R001

## Tasks

### T001: Implement primary handler

**Feature:** F001
**Priority:** high
**Likely files:** src/lib.rs, src/handler.rs

Implement primary MCP handler.

**Acceptance criteria:**

- Handler delegates directly to anvil-store.

**Verification:**

- `test -f README.md && echo ok-t001`

**Claims:** t001_ready

**Artifact assertions:**

```yaml
- artifact: artifacts/t001.json
  claim: t001_ready
  assertions:
    - path: status
      op: equals
      value: ready
```

### T002: Implement follow-up handler

**Feature:** F001
**Priority:** medium
**Likely files:** src/followup.rs
**Dependencies:** T001

Follow-up runs after T001 completes.

**Acceptance criteria:**

- Follow-up runs after T001 completes.

**Verification:**

- `test -f README.md && echo ok-t002`
"#;

const SAMPLE_PRD_FEATURE_X: &str = r#"# PRD: Feature X Partition

## Summary

Secondary PRD to verify multi-PRD task qualification and ambiguity guards.

## Goals

- Support isolated PRD partitions with cross-PRD file locks.

## Non-Goals

- None.

## Assumptions

### A001: Partitions share file locks.

**Rationale:** Cross-PRD file lock safety prevents concurrent edits.

**Requirements:** R001

## Requirements

- R001: Support isolated PRD partitions.

## Acceptance Criteria

- Cross-PRD file locks reject concurrent claims cleanly.

## Features

### F001: Partitioned Work

Feature X work.

**Requirements:** R001

## Tasks

### T001: Shared file work

**Feature:** F001
**Priority:** high
**Likely files:** src/lib.rs

Shared file task for conflict testing.

**Acceptance criteria:**

- Respects cross-PRD file locks.

**Verification:**

- `test -f README.md && echo ok-fx-t001`
"#;

const SAMPLE_PRD_SIMPLE: &str = r#"# PRD: Simple Evidence Gate

## Summary

Exercise evidence gate pass/fail diagnostics.

## Goals

- Verify structured advisory gate verdicts on completion submission.

## Non-Goals

- None.

## Assumptions

### A001: Verification runs offline.

**Rationale:** Offline tests keep evidence gate behavior deterministic.

**Requirements:** R001

## Requirements

- R001: Return structured evidence gate verdicts on submit.

## Acceptance Criteria

- Structured advisory gate diagnostics report exact pass/fail reasons.

## Features

### F001: Evidence Gate

Evidence verification.

**Requirements:** R001

## Tasks

### T001: Failing and passing evidence

**Feature:** F001
**Priority:** high
**Likely files:** src/main.rs

Exercise failing and missing-artifact evidence submissions.

**Acceptance criteria:**

- Verification command passes and artifact assertion passes.

**Verification:**

- `test -f README.md && echo verified-t001`

**Claims:** result_ok

**Artifact assertions:**

```yaml
- artifact: artifacts/result.json
  claim: result_ok
  assertions:
    - path: status
      op: equals
      value: ok
```

### T002: Clean passing evidence

**Feature:** F001
**Priority:** medium
**Likely files:** src/other.rs

Exercise passing evidence with valid artifact assertion.

**Acceptance criteria:**

- Verification command passes and artifact assertion passes.

**Verification:**

- `test -f README.md && echo verified-t002`

**Claims:** result_ok

**Artifact assertions:**

```yaml
- artifact: artifacts/result.json
  claim: result_ok
  assertions:
    - path: status
      op: equals
      value: ok
```
"#;

struct LiveMcpClient {
    reader: BufReader<DuplexStream>,
    writer: DuplexStream,
    next_id: u64,
    server_task: tokio::task::JoinHandle<Result<(), anvil_mcp::McpServerError>>,
}

impl LiveMcpClient {
    async fn spawn(config: McpServerConfig, env: BTreeMap<String, String>) -> Self {
        let server = AnvilMcpServer::new_with_env(config, move |k| env.get(k).cloned());
        Self::connect(server).await
    }

    async fn connect(server: AnvilMcpServer) -> Self {
        let (client_to_server_w, client_to_server_r) = tokio::io::duplex(256 * 1024);
        let (server_to_client_w, server_to_client_r) = tokio::io::duplex(256 * 1024);
        let server_task = tokio::spawn(async move {
            server
                .serve_transport((client_to_server_r, server_to_client_w))
                .await
        });
        let mut client = Self {
            reader: BufReader::new(server_to_client_r),
            writer: client_to_server_w,
            next_id: 1,
            server_task,
        };
        client.initialize().await;
        client
    }

    async fn send_line(&mut self, msg: &Value) {
        let mut line = serde_json::to_string(msg).expect("serialize JSON-RPC message");
        line.push('\n');
        self.writer
            .write_all(line.as_bytes())
            .await
            .expect("write JSON-RPC frame");
        self.writer.flush().await.expect("flush JSON-RPC frame");
    }

    async fn recv_line(&mut self) -> Value {
        let mut buf = String::new();
        let n = self
            .reader
            .read_line(&mut buf)
            .await
            .expect("read JSON-RPC response");
        assert!(n > 0, "unexpected EOF reading JSON-RPC response");
        serde_json::from_str(&buf).expect("parse JSON-RPC response")
    }

    async fn initialize(&mut self) {
        let id = self.next_id;
        self.next_id += 1;
        self.send_line(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "mcp-tdd", "version": "0.1.0" }
            }
        }))
        .await;
        let resp = self.recv_line().await;
        assert_eq!(resp["id"], id);
        assert!(resp["result"]["capabilities"]["tools"].is_object());
        self.send_line(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }))
        .await;
    }

    async fn list_tools(&mut self) -> Vec<Value> {
        let id = self.next_id;
        self.next_id += 1;
        self.send_line(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/list",
            "params": {}
        }))
        .await;
        let resp = self.recv_line().await;
        assert_eq!(resp["id"], id);
        resp["result"]["tools"]
            .as_array()
            .expect("tools array")
            .clone()
    }

    async fn call_raw(&mut self, name: &str, arguments: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send_line(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": name,
                "arguments": arguments
            }
        }))
        .await;
        let resp = self.recv_line().await;
        assert_eq!(resp["id"], id);
        resp
    }

    async fn call_ok(&mut self, name: &str, arguments: Value) -> Value {
        let resp = self.call_raw(name, arguments).await;
        assert!(
            resp.get("error").is_none(),
            "unexpected JSON-RPC protocol error calling {name}: {resp}"
        );
        assert_eq!(
            resp["result"]["isError"], false,
            "expected tool {name} to succeed, got: {resp}"
        );
        let structured = &resp["result"]["structuredContent"];
        assert_eq!(structured["ok"], true, "envelope not ok for {name}: {resp}");
        assert_eq!(structured["command"], name);
        structured["data"].clone()
    }

    async fn call_tool_err(&mut self, name: &str, arguments: Value) -> Value {
        let resp = self.call_raw(name, arguments).await;
        assert!(
            resp.get("error").is_none(),
            "expected structured tool error rather than JSON-RPC error for {name}: {resp}"
        );
        assert_eq!(
            resp["result"]["isError"], true,
            "expected tool {name} to return isError=true, got: {resp}"
        );
        let structured = &resp["result"]["structuredContent"];
        assert_eq!(
            structured["ok"], false,
            "envelope should be ok=false for {name}: {resp}"
        );
        assert_eq!(structured["command"], name);
        structured["error"].clone()
    }

    async fn shutdown(self) {
        drop(self.writer);
        drop(self.reader);
        self.server_task
            .await
            .expect("join MCP server task")
            .expect("clean MCP server shutdown");
    }
}

fn make_repo_and_home() -> (TempDir, PathBuf, PathBuf, BTreeMap<String, String>) {
    let tmp = TempDir::new().expect("tempdir");
    let root = anvil_core::canonicalize_local_path(tmp.path()).expect("canonicalize tempdir");
    let home = root.join("home");
    let repo = root.join("repo");
    fs::create_dir_all(&home).expect("create fake home");
    fs::create_dir_all(&repo).expect("create fixture root");
    fs::write(repo.join("README.md"), "# fixture\n").expect("create fixture readme");

    let mut env = BTreeMap::new();
    env.insert("HOME".to_owned(), home.display().to_string());
    (tmp, home, repo, env)
}

fn record_passing_local_checks(
    state_dir: &Path,
    task_id: &str,
    claim_id: &str,
    checker_actor: &str,
) {
    let store = Store::open(state_dir).expect("open store for check recording");
    let tid = TaskId::new(task_id).expect("valid task id");
    let cid = ClaimId::new(claim_id).expect("valid claim id");
    let task = store.get_task(&tid).expect("load task");
    let checker_id = ActorId::new(checker_actor).expect("valid checker actor");
    let now = Timestamp::now();

    for (idx, cmd) in task
        .verification_contract
        .required_commands
        .iter()
        .enumerate()
    {
        let reuse_inputs = CheckReuseInputs {
            tree: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
            command: cmd.clone(),
            working_dir_rel: ".".to_owned(),
            os: "linux-x86_64".to_owned(),
            program_version: "unknown".to_owned(),
            setup_commands: Vec::new(),
            check_env: BTreeMap::new(),
        };
        let reuse_key = reuse_inputs.reuse_key().expect("reuse key");
        store
            .record_check_completed(
                CheckCompletedData {
                    result_id: format!("CHK-MCP-{task_id}-{idx}"),
                    check_id: None,
                    task_id: tid.clone(),
                    claim_id: Some(cid.clone()),
                    commit_sha: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned()),
                    reuse_inputs,
                    reuse_key,
                    outcome: CheckOutcomeKind::Passed,
                    exit_code: Some(0),
                    attempt_count: 1,
                    test_count: None,
                    output_extract: "ok".to_owned(),
                    next_step: None,
                    reused_from_result_id: None,
                    duration_ms: 5,
                    host_id: None,
                    os: None,
                    arch: None,
                },
                checker_id.clone(),
                now,
            )
            .expect("persist passing CheckCompleted");
    }
}

#[tokio::test]
async fn schema_parameters_match_cli_flags_and_reject_unknown_fields() {
    let (tmp, _home, repo, env) = make_repo_and_home();
    let cfg = McpServerConfig {
        project_root: Some(repo.clone()),
        ..McpServerConfig::default()
    };
    let mut client = LiveMcpClient::spawn(cfg, env).await;

    let tools = client.list_tools().await;
    assert_eq!(tools.len(), 12);

    let schemas_by_name: BTreeMap<String, Value> = tools
        .into_iter()
        .map(|t| {
            let name = t["name"].as_str().expect("tool name").to_owned();
            (name, t["inputSchema"].clone())
        })
        .collect();

    let expected_params: &[(&str, &[&str])] = &[
        ("status", &["cwd", "state_dir", "prd", "full"]),
        (
            "list_tasks",
            &["status", "open", "limit", "cwd", "state_dir", "prd", "full"],
        ),
        ("get_task", &["task_id", "cwd", "state_dir", "prd", "full"]),
        (
            "add_task",
            &[
                "title",
                "check",
                "files",
                "claim",
                "cwd",
                "state_dir",
                "actor",
                "session_tag",
            ],
        ),
        (
            "claim",
            &[
                "task_id",
                "claim_id",
                "ttl_secs",
                "max_age_secs",
                "harness",
                "session_id",
                "session_tag",
                "worktree_kind",
                "cwd",
                "state_dir",
                "prd",
                "actor",
                "acknowledge_release",
            ],
        ),
        (
            "ask",
            &[
                "task_id",
                "question",
                "assume",
                "session_id",
                "cwd",
                "state_dir",
                "prd",
                "actor",
            ],
        ),
        (
            "release",
            &[
                "claim_id",
                "reason",
                "force",
                "session_id",
                "cwd",
                "state_dir",
                "actor",
            ],
        ),
        (
            "get_packet",
            &[
                "task_id",
                "renew",
                "write_to_packets_dir",
                "cwd",
                "state_dir",
                "prd",
            ],
        ),
        (
            "submit",
            &[
                "task_id",
                "claim",
                "commands",
                "files_changed",
                "category",
                "timeout_secs",
                "cwd",
                "state_dir",
                "prd",
                "actor",
                "session_id",
            ],
        ),
        (
            "parse_prd",
            &["id", "file", "cwd", "state_dir", "prd", "actor"],
        ),
        ("show_prd", &["cwd", "state_dir", "prd"]),
        (
            "apply",
            &[
                "task_ids",
                "task_id",
                "claim",
                "reviewer",
                "decision",
                "rationale",
                "no_complete",
                "supersede",
                "cwd",
                "state_dir",
                "prd",
                "actor",
            ],
        ),
    ];

    for (tool_name, required_keys) in expected_params {
        let schema = schemas_by_name
            .get(*tool_name)
            .unwrap_or_else(|| panic!("missing schema for {tool_name}"));
        let props = schema["properties"]
            .as_object()
            .unwrap_or_else(|| panic!("tool {tool_name} schema missing properties object"));
        let actual_keys: BTreeSet<&str> = props.keys().map(String::as_str).collect();
        for key in *required_keys {
            assert!(
                actual_keys.contains(key),
                "tool `{tool_name}` missing CLI-parity schema parameter `{key}`; actual={actual_keys:?}"
            );
        }
        assert_eq!(
            schema["additionalProperties"], false,
            "tool `{tool_name}` must forbid unknown fields in JSON Schema"
        );
    }

    let before = collect_tree_hashes(tmp.path());
    for name in schemas_by_name.keys() {
        let response = client
            .call_raw(name, json!({"bogus_unknown_flag":true}))
            .await;
        assert!(
            response.to_string().contains("unknown field"),
            "{name}: {response}"
        );
    }
    assert_eq!(before, collect_tree_hashes(tmp.path()));
    client.shutdown().await;
}

#[tokio::test]
async fn show_prd_withholds_sensitive_or_outdated_context_across_revisions() {
    let (_tmp, home, repo, env) = make_repo_and_home();
    init_fixture(&repo, &home);
    let mut client = LiveMcpClient::spawn(
        McpServerConfig {
            project_root: Some(repo.clone()),
            ..Default::default()
        },
        env,
    )
    .await;
    let source = repo.join("draft.md");
    let safe = format!("{SAMPLE_PRD_V1}\n## Problem Statement\n\nVisible narrative.\n");
    fs::write(&source, &safe).unwrap();
    let parsed = client.call_ok("parse_prd", json!({"file":source})).await;
    let shown = client.call_ok("show_prd", json!({})).await;
    assert!(
        shown["rich_context"]
            .to_string()
            .contains("Visible narrative.")
    );
    let managed = Path::new(parsed["managed_prd_path"].as_str().unwrap());
    let state_dir_root = managed.parent().unwrap().parent().unwrap();
    let verified_copy = state_dir_root
        .join("prd-sources")
        .join(format!("{}.md", parsed["source_sha256"].as_str().unwrap()));
    fs::write(managed, "Outdated source").unwrap();
    // R012: verified copy stays available and flags divergence when editable file changes.
    let diverged = client.call_ok("show_prd", json!({})).await;
    assert_eq!(diverged["editable_diverged"], true);
    assert!(
        diverged["rich_context"]
            .to_string()
            .contains("Visible narrative.")
    );
    // When no verified copy is available and the editable file diverges, rich_context is withheld.
    fs::remove_file(&verified_copy).unwrap();
    let stale = client.call_ok("show_prd", json!({})).await;
    assert_eq!(stale["source_available"], false);
    assert_eq!(stale.get("rich_context"), Some(&Value::Null));
    assert!(!stale.to_string().contains("Visible narrative."));
    fs::write(managed, &safe).unwrap();

    let mut cur_rev = parsed["revision"].as_u64().unwrap();
    let mut cur_sha = parsed["source_sha256"].as_str().unwrap().to_owned();
    for markdown in [
        "token=synthetic_test_value",
        "[view](https://example.test/map?tok&#101;n=synthetic_test_value)",
        "[view][design]\n\n## Notes\n\n[design]: https://example.test/map?tok&#101;n=synthetic_test_value",
    ] {
        let draft = format!("{safe}\n## Target Users & Journeys\n\n{markdown}\n");
        fs::write(&source, &draft).unwrap();
        let next = client
            .call_ok(
                "parse_prd",
                json!({
                    "file": source,
                    "expected_revision": cur_rev,
                    "expected_digest": cur_sha,
                }),
            )
            .await;
        cur_rev = next["revision"].as_u64().unwrap();
        cur_sha = next["source_sha256"].as_str().unwrap().to_owned();
        let data = client.call_ok("show_prd", json!({})).await;
        assert_eq!(
            data["source_sha256"],
            anvil_core::sha256_hex(draft.as_bytes())
        );
        assert_eq!(data.get("rich_context"), Some(&Value::Null));
        assert!(!data.to_string().contains("synthetic_test_value"));
        assert!(!data.to_string().contains("Visible narrative."));
    }
    client.shutdown().await;
}

#[tokio::test]
async fn explicit_state_and_local_lookup_work_without_a_user_home() {
    let (_tmp, home, repo, _) = make_repo_and_home();
    let direct = init_fixture(&repo, &home);
    let local = init_workspace(
        &repo,
        &home,
        StateLayout::Local,
        EvidenceGatePolicy::default(),
    );
    let config = McpServerConfig {
        project_root: Some(repo.clone()),
        ..Default::default()
    };
    let mut client = LiveMcpClient::spawn(config.clone(), BTreeMap::new()).await;
    let status = client.call_ok("status", json!({})).await;
    assert_eq!(status["state_dir"], json!(local));
    assert_eq!(
        status["state_reason"],
        "The project already has initialized local state."
    );
    client.shutdown().await;
    let env = BTreeMap::from([("ANVIL_RS_STATE_DIR".into(), direct.display().to_string())]);
    let mut client = LiveMcpClient::spawn(config.clone(), env).await;
    let status = client.call_ok("status", json!({})).await;
    assert_eq!(status["state_dir"], json!(direct));
    assert_eq!(
        status["state_reason"],
        "An explicit state directory was provided."
    );
    let request = client
        .call_ok("status", json!({"cwd":repo,"state_dir":".anvil-rs"}))
        .await;
    assert_eq!(request["state_dir"], json!(local));
    assert_eq!(request["state_reason"], status["state_reason"]);
    client.shutdown().await;
    let env = BTreeMap::from([("ANVIL_STATE_LAYOUT".into(), "typo".into())]);
    let mut client = LiveMcpClient::spawn(config, env).await;
    let invalid = client.call_tool_err("status", json!({})).await;
    assert_eq!(
        invalid["code"],
        anvil_actions::RefusalKind::ConfigError.code()
    );
    client.shutdown().await;
}

#[tokio::test]
async fn shared_lifecycle_matches_cli_refusals_and_records_the_submitted_head() {
    use situations::Situation::*;
    let (_tmp, home, repo, env) = make_repo_and_home();
    let checkout = linked_checkout(&repo);
    let state_dir = init_fixture(&repo, &home);
    let mut client = LiveMcpClient::spawn(
        McpServerConfig {
            project_root: Some(checkout.clone()),
            ..Default::default()
        },
        env,
    )
    .await;
    let source = SAMPLE_PRD_SIMPLE.replace("src/other.rs", "src/main.rs");
    fs::write(repo.join("prd.md"), source).unwrap();
    client
        .call_ok("parse_prd", json!({"file":repo.join("prd.md")}))
        .await;
    // Planning and approval are CLI-only. Start the MCP rows with the same approved tasks.
    prepare_tasks(&state_dir, false);

    let renewal = |actor: &str| {
        json!({"task_id":"T001","renew":{
            "claim_id":"CLM-A","expected_generation":1,"actor":actor,
            "session_id":"author-session","ttl_secs":2400
        }})
    };

    for (situation, expected) in situations::for_client(situations::Client::Mcp) {
        let (name, args) = match situation {
            PlanDraft
            | ApproveWithoutConfirmation
            | Approve
            | PlanOtherRevision
            | Plan
            | PlanAgain => unreachable!(),
            ClaimDirtyCheckout => {
                fs::write(checkout.join("other.md"), "draft").unwrap();
                ("claim", json!({"task_id":"T001","actor":"author"}))
            }
            Claim => {
                fs::remove_file(checkout.join("other.md")).unwrap();
                (
                    "claim",
                    json!({"task_id":"T001","actor":"author","claim_id":"CLM-A","session_id":"author-session"}),
                )
            }
            CompetingClaim => ("claim", json!({"task_id":"T001","actor":"other"})),
            OverlappingClaim => ("claim", json!({"task_id":"T002","actor":"other"})),
            Renew | StaleRenew => ("get_packet", renewal("author")),
            RenewByOther => ("get_packet", renewal("other")),
            ReleaseByOther => ("release", json!({"claim_id":"CLM-A","actor":"other"})),
            ForceWithoutReason => (
                "release",
                json!({"claim_id":"CLM-A","actor":"other","force":true}),
            ),
            ForceRelease => (
                "release",
                json!({"claim_id":"CLM-A","actor":"other","force":true,"reason":"handoff"}),
            ),
            ReplacementClaim => (
                "claim",
                json!({"task_id":"T001","actor":"other","claim_id":"CLM-B"}),
            ),
            Release => ("release", json!({"claim_id":"CLM-B","actor":"other"})),
            FreshClaim => {
                let mut args =
                    json!({"task_id":"T001","actor":"author","session_id":"author-session"});
                let displaced = client.call_tool_err("claim", args.clone()).await;
                assert_eq!(displaced["code"], "stale_claim");
                assert!(displaced.to_string().contains("handoff"), "{displaced}");
                args["acknowledge_release"] = json!("CLM-A");
                ("claim", args)
            }
            SubmitWithoutChecks => (
                "submit",
                json!({"task_id":"T001","actor":"author","session_id":"author-session","commands":[""]}),
            ),
            Submit => {
                git(&checkout, &["commit", "--allow-empty", "-m", "work"]);
                let submission_head = git(&checkout, &["rev-parse", "HEAD"]);
                assert_ne!(submission_head, git(&repo, &["rev-parse", "HEAD"]));
                (
                    "submit",
                    json!({"task_id":"T001","actor":"author","session_id":"author-session","commands":["test -f README.md && echo verified-t001"]}),
                )
            }
        };
        if let Some(kind) = expected {
            let error = client.call_tool_err(name, args).await;
            if situation == ClaimDirtyCheckout {
                assert_eq!(error["dirty_paths"], json!(["other.md"]));
                assert_eq!(error["truncated"], false);
            }
            assert_eq!(error["code"], kind.code(), "{situation:?} {error}");
            assert!(
                error["message"]
                    .as_str()
                    .unwrap()
                    .starts_with(kind.message()),
                "{situation:?} {error}"
            );
            assert_eq!(
                error["next_command"].as_str(),
                kind.next_command(),
                "{situation:?} {error}"
            );
            continue;
        }
        let result = client.call_ok(name, args).await;
        match situation {
            Claim => {
                assert_eq!(result["claim"]["holder"], "author");
                assert_eq!(result["claim"]["generation"], 1);
                assert_eq!(result["worktree_path"], json!(checkout));
                assert_eq!(result["start_sha"], git(&checkout, &["rev-parse", "HEAD"]));
                let log = state_dir.join("events.jsonl");
                let before = fs::read(&log).unwrap();
                for (key, value) in [
                    ("session_id", json!("wrong-session")),
                    ("expected_generation", json!(2)),
                ] {
                    let mut args = renewal("author");
                    args["renew"][key] = value;
                    let refusal = client.call_tool_err("get_packet", args).await;
                    assert_eq!(refusal["code"], "stale_claim", "{refusal}");
                    assert!(!refusal.to_string().contains("wrong-session"));
                }
                let bad_release = client
                    .call_tool_err(
                        "release",
                        json!({"claim_id":"CLM-A","actor":"author","session_id":"wrong-session"}),
                    )
                    .await;
                assert_eq!(bad_release["code"], "stale_claim");
                let bad_submit = client
                    .call_tool_err(
                        "submit",
                        json!({
                            "task_id":"T001","actor":"author","session_id":"wrong-session",
                            "commands":["echo should-not-run > probe"]
                        }),
                    )
                    .await;
                assert_eq!(bad_submit["code"], "stale_claim");
                assert!(!checkout.join("probe").exists());
                let mut wrong_task = renewal("author");
                wrong_task["task_id"] = json!("T002");
                assert_eq!(
                    client.call_tool_err("get_packet", wrong_task).await["code"],
                    "invalid_input"
                );
                let wrong_checkout = client
                    .call_tool_err(
                        "submit",
                        json!({
                            "cwd":repo, "actor":"author", "session_id":"author-session",
                            "task_id":"T001","commands":["echo unexpected > probe"]
                        }),
                    )
                    .await;
                assert_eq!(wrong_checkout["code"], "stale_claim");
                assert!(!repo.join("probe").exists());
                let mut unknown = renewal("author");
                unknown["renew"]["unexpected"] = json!(true);
                let rejected = client.call_raw("get_packet", unknown).await;
                assert!(rejected.to_string().contains("unknown field"), "{rejected}");
                let rejected = client.call_raw("release",json!({
                    "claim_id":"CLM-A","actor":"author","session_id":"author-session","extra":true
                })).await;
                assert!(rejected.to_string().contains("unknown field"), "{rejected}");
                assert_eq!(before, fs::read(log).unwrap());
            }
            Renew => {
                assert_eq!(result["task_id"], "T001");
                assert_eq!(result["renewal"]["claim"]["claim_id"], "CLM-A");
                assert_eq!(result["renewal"]["noop"], true);
                assert_eq!(result["renewal"]["renewed"], false);
                assert!(result["renewal"]["claim"].get("git_context").is_none());

                let store = Store::open(&state_dir).unwrap();
                let claim_id = ClaimId::new("CLM-A").unwrap();
                let task_id = TaskId::new("T001").unwrap();
                let task = store.get_task(&task_id).unwrap();
                store
                    .attest_progress(anvil_store::AttestProgressInput {
                        task_id,
                        claim_id: claim_id.clone(),
                        actor: ActorId::new("author").unwrap(),
                        generation: 1,
                        session_id: Some("author-session".into()),
                        context_sha256: "a".repeat(64),
                        summary: "Prepared implementation".into(),
                        now: Timestamp::now(),
                    })
                    .unwrap();
                let path = store.managed_prd_path(&task.prd_id);
                let original = fs::read(&path).unwrap();
                // R004: deleting the editable file on disk does not break approved-snapshot get_packet.
                fs::remove_file(&path).unwrap();
                let ok_without_file = client
                    .call_ok("get_packet", json!({"task_id": "T001"}))
                    .await;
                assert_eq!(ok_without_file["task_id"], "T001");
                fs::write(&path, original).unwrap();
                // Pre-renewal failure check: an invalid packet request must fail before consuming renewal.
                let log = state_dir.join("events.jsonl");
                let before = fs::read(&log).unwrap();
                let mut invalid_req = renewal("author");
                invalid_req["task_id"] = json!("T999");
                let invalid_err = client.call_tool_err("get_packet", invalid_req).await;
                assert_eq!(invalid_err["code"], "not_found", "{invalid_err}");
                assert_eq!(
                    before,
                    fs::read(&log).unwrap(),
                    "invalid packet consumed renewal"
                );
                let mut request = renewal("author");
                request["write_to_packets_dir"] = json!(true);
                let blocked = state_dir.join("packets").join("T001.md");
                fs::create_dir_all(&blocked).unwrap();
                let refused = client.call_tool_err("get_packet", request).await;
                assert_eq!(refused["renewal"]["renewed"], true, "{refused}");
                assert!(refused["renewal"]["event_id"].is_string());
                assert_eq!(store.get_claim(&claim_id).unwrap().renewed_count, 1);
            }
            FreshClaim => assert_eq!(result["claim"]["generation"], 3),
            Submit => {
                assert_eq!(result["status"], "needs_review");
                let submission_head = git(&checkout, &["rev-parse", "HEAD"]);
                assert_eq!(result["commit_sha"], submission_head);
                let log = fs::read_to_string(state_dir.join("events.jsonl")).unwrap();
                let event: Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
                assert_eq!(event["payload"]["data"]["commit_sha"], submission_head);
                assert!(!log.contains("claim_progress_recorded"));
            }
            _ => {}
        }
    }
    client.shutdown().await;
}

#[tokio::test]
async fn gitless_submission_requires_independent_verification_before_approval() {
    let (_tmp, home, repo, mut env) = make_repo_and_home();
    env.insert("ANVIL_ACTOR".to_owned(), "builder-mcp".to_owned());
    let cfg = McpServerConfig {
        project_root: Some(repo.clone()),
        ..McpServerConfig::default()
    };
    let mut client = LiveMcpClient::spawn(cfg, env).await;

    let state_dir = init_fixture(&repo, &home);
    // Write PRD into repo root and parse via MCP.
    let prd_file = repo.join("prd.md");
    fs::write(&prd_file, SAMPLE_PRD_V1).expect("write prd.md");

    let parse_data = client
        .call_ok(
            "parse_prd",
            json!({ "file": prd_file.display().to_string() }),
        )
        .await;
    assert_eq!(parse_data["action"], "parsed");
    assert_eq!(parse_data["prd_id"], "PRD-default");
    assert_eq!(parse_data["revision"], 1);
    assert_eq!(parse_data["tasks_count"], 2);
    let managed_prd = PathBuf::from(
        parse_data["managed_prd_path"]
            .as_str()
            .expect("managed_prd_path"),
    );
    assert!(managed_prd.is_file());

    let shown = client.call_ok("show_prd", json!({"prd":"default"})).await;
    assert_eq!(shown["prd_id"], parse_data["prd_id"]);
    assert_eq!(shown["title"], parse_data["title"]);
    assert_eq!(shown["revision"], 1);
    assert_eq!(shown["is_approval_current"], false);
    prepare_tasks(&state_dir, false);
    let status = client.call_ok("status", json!({})).await;
    assert_eq!(status["state_dir"], json!(state_dir));
    assert_eq!(status["state_reason"], "Using the Rust home workspace.");
    assert_eq!(status["task_total"], 2);
    assert_eq!(status["task_counts"]["ready"], 2);

    let list = client
        .call_ok("list_tasks", json!({ "open": true, "status": "ready" }))
        .await;
    assert_eq!(list["total"], 2);
    assert_eq!(list["truncated"], false);

    let claimed = client
        .call_ok(
            "claim",
            json!({
                "task_id": "T001",
                "ttl_secs": 1800,
                "max_age_secs": 7200
            }),
        )
        .await;
    let claim_id = claimed["claim"]["claim_id"]
        .as_str()
        .expect("claim_id")
        .to_owned();
    assert_eq!(claimed["claim"]["generation"], 1);
    assert_eq!(claimed.get("worktree_path"), Some(&Value::Null));

    let packet = client
        .call_ok(
            "get_packet",
            json!({ "task_id": "T001", "write_to_packets_dir": true }),
        )
        .await;
    assert_eq!(packet["task_id"], "T001");
    assert!(packet["renewal"].is_null());
    assert_eq!(
        packet["packet"]["constraints"],
        json!(["Non-goal: No external network calls."])
    );
    let packet_path = PathBuf::from(packet["written_path"].as_str().expect("written_path"));
    assert!(packet_path.is_file());
    assert!(
        packet["markdown"]
            .as_str()
            .expect("markdown")
            .contains("T001")
    );

    fs::create_dir_all(repo.join("artifacts")).expect("create artifacts dir");
    fs::write(repo.join("artifacts/t001.json"), r#"{"status":"ready"}"#).expect("write artifact");

    let submitted = client
        .call_ok(
            "submit",
            json!({
                "task_id": "T001",
                "commands": ["test -f README.md && echo ok-t001"],
                "files_changed": ["src/lib.rs"]
            }),
        )
        .await;
    assert_eq!(submitted["status"], "needs_review");
    assert_eq!(submitted["advisory_only"], true);
    assert_eq!(submitted["command_results"][0]["exit_code"], 0);
    assert_eq!(
        submitted["evidence_gate_preview"],
        submitted["evidence_gate"]
    );
    assert_eq!(submitted["evidence_gate"]["mode"], "advisory_preview");
    // Required command and artifact assertion both passed.
    assert_eq!(
        submitted["evidence_gate"]["completeness"]["proof_missing"],
        json!([])
    );
    assert_eq!(
        submitted["evidence_gate"]["claim_verdict"]["assertion_results"][0]["passed"],
        true
    );

    assert_eq!(submitted.get("commit_sha"), Some(&Value::Null));
    assert_eq!(
        client.call_ok("get_task", json!({"task_id":"T001"})).await["evidence_attempt_count"],
        1
    );
    // Approval MUST fail closed before passing local check_results exist.
    let apply_before_verify = client
        .call_tool_err(
            "apply",
            json!({
                "task_id": "T001",
                "reviewer": "human:reviewer",
                "decision": "approved"
            }),
        )
        .await;
    assert_eq!(apply_before_verify["code"], "evidence_gate_failed");

    record_passing_local_checks(&state_dir, "T001", &claim_id, "checker-bot");

    let applied = client
        .call_ok(
            "apply",
            json!({
                "task_id": "T001",
                "reviewer": "human:reviewer",
                "decision": "approved",
                "rationale": "All checks verified"
            }),
        )
        .await;
    assert_eq!(applied["decision"], "approved");
    assert_eq!(applied["task_status"], "done");
    assert!(applied["completed_event_id"].is_string());

    // Direct Store verification confirms persistence parity.
    let store = Store::open(&state_dir).expect("open store");
    let t1 = store
        .get_task(&TaskId::new("T001").expect("T001"))
        .expect("get T001");
    assert_eq!(t1.status.to_string(), "done");

    client.shutdown().await;
}

#[tokio::test]
async fn claim_metadata_captures_harness_session_tag_and_worktree_kind_and_surfaces_in_conflicts() {
    let (tmp, home, repo, _) = make_repo_and_home();
    // Create three worktree layouts sharing the same primary repo:
    // 1. Primary repo (`repo/.git/` directory)
    // 2. Linked harness worktree (`linked/.git` file pointing to gitdir without marker)
    // 3. Anvil-managed worktree (`wt-t001/.git` file AND custom dir with `anvil-managed` marker)
    let linked_wt = linked_checkout(&repo);

    let anvil_named_wt = tmp.path().join("wt-t001");
    let anvil_named_gitdir = repo.join(".git/worktrees/wt-t001");
    fs::create_dir_all(&anvil_named_wt).expect("create wt-t001");
    fs::create_dir_all(&anvil_named_gitdir).expect("create wt-t001 gitdir");
    fs::write(
        anvil_named_wt.join(".git"),
        format!("gitdir: {}\n", anvil_named_gitdir.display()),
    )
    .expect("write wt-t001 .git pointer");

    let marker_wt = tmp.path().join("custom-isolated");
    let marker_gitdir = repo.join(".git/worktrees/custom-isolated");
    fs::create_dir_all(&marker_wt).expect("create marker wt");
    fs::create_dir_all(&marker_gitdir).expect("create marker gitdir");
    fs::write(marker_gitdir.join("anvil-managed"), "1\n").expect("write anvil-managed marker");
    fs::write(
        marker_wt.join(".git"),
        format!("gitdir: {}\n", marker_gitdir.display()),
    )
    .expect("write marker .git pointer");

    assert_eq!(detect_worktree_kind(&repo), WorktreeKind::Primary);
    assert_eq!(
        detect_worktree_kind(&linked_wt),
        WorktreeKind::LinkedHarness
    );
    assert_eq!(
        detect_worktree_kind(&anvil_named_wt),
        WorktreeKind::AnvilManaged
    );
    assert_eq!(detect_worktree_kind(&marker_wt), WorktreeKind::AnvilManaged);

    // Initialize workspace with two PRDs sharing `src/lib.rs` to test cross-PRD file conflict holder metadata.
    let mut env_claude = BTreeMap::new();
    env_claude.insert("HOME".to_owned(), home.display().to_string());
    env_claude.insert(
        "CLAUDE_CODE_SESSION_ID".to_owned(),
        "claude-sess-42".to_owned(),
    );
    env_claude.insert("ANVIL_SESSION_TAG".to_owned(), "loop-primary".to_owned());
    env_claude.insert("ANVIL_ACTOR".to_owned(), "agent-claude".to_owned());

    let mut client = LiveMcpClient::spawn(
        McpServerConfig {
            project_root: Some(linked_wt.clone()),
            ..McpServerConfig::default()
        },
        env_claude,
    )
    .await;

    let state_dir = init_fixture(&repo, &home);

    let prd1 = repo.join("prd-default.md");
    let prd2 = repo.join("prd-feature-x.md");
    fs::write(&prd1, SAMPLE_PRD_V1).expect("write prd1");
    fs::write(&prd2, SAMPLE_PRD_FEATURE_X).expect("write prd2");

    client
        .call_ok("parse_prd", json!({ "file": prd1.display().to_string() }))
        .await;
    client
        .call_ok(
            "parse_prd",
            json!({ "id": "feature-x", "file": prd2.display().to_string() }),
        )
        .await;
    prepare_tasks(&state_dir, false);
    // Claim `default:T001` from `linked_wt` with auto-detected Claude Code + session metadata.
    let claim_auto = client
        .call_ok(
            "claim",
            json!({
                "task_id": "T001",
                "prd": "default"
            }),
        )
        .await;
    assert!(claim_auto["overlap_warning"].is_null());
    let claim_obj = &claim_auto["claim"];
    assert_eq!(claim_obj["harness_name"], "claude-code");
    assert_eq!(claim_obj["session_id"], "claude-sess-42");
    assert_eq!(claim_obj["session_tag"], "loop-primary");
    assert_eq!(claim_obj["worktree_kind"], "linked_harness");
    let auto_claim_id = claim_obj["claim_id"].as_str().expect("claim_id").to_owned();

    // Verify metadata persisted in Store and exposed via `get_task`.
    let task_view = client
        .call_ok("get_task", json!({ "task_id": "T001", "prd": "default" }))
        .await;
    assert_eq!(task_view["active_claim"]["harness_name"], "claude-code");
    assert_eq!(task_view["active_claim"]["session_id"], "claude-sess-42");
    assert_eq!(task_view["active_claim"]["session_tag"], "loop-primary");
    assert_eq!(task_view["active_claim"]["worktree_kind"], "linked_harness");

    // Competing claim on `feature-x:T001` (same `src/lib.rs`) fails closed with holder metadata.
    let conflict_err = client
        .call_tool_err(
            "claim",
            json!({
                "task_id": "feature-x:T001",
                "actor": "agent-codex",
                "harness": "codex",
                "session_id": "codex-sess-99",
                "session_tag": "loop-secondary",
                "worktree_kind": "anvil_managed"
            }),
        )
        .await;
    assert_eq!(conflict_err["code"], "file_conflict");
    assert_eq!(conflict_err["file_path"], "src/lib.rs");
    assert_eq!(conflict_err["conflicts"][0]["harness_name"], "claude-code");
    assert_eq!(conflict_err["conflicts"][0]["session_id"], "claude-sess-42");
    assert_eq!(conflict_err["conflicts"][0]["session_tag"], "loop-primary");
    assert_eq!(
        conflict_err["conflicts"][0]["worktree_kind"],
        "linked_harness"
    );

    // Release T001, then claim `feature-x:T001` with explicit metadata overrides and verify persistence.
    client
        .call_ok(
            "release",
            json!({ "claim_id": auto_claim_id, "reason": "handoff to codex" }),
        )
        .await;

    // Invalid/secret-like explicit harness override fails closed without leaking the secret.
    let bad_harness_err = client
        .call_tool_err(
            "claim",
            json!({
                "task_id": "feature-x:T001",
                "actor": "agent-codex",
                "harness": "ghp_0123456789abcdefghijklmnopqrstuvwxyz"
            }),
        )
        .await;
    assert_eq!(bad_harness_err["code"], "invalid_input");
    assert!(
        !serde_json::to_string(&bad_harness_err)
            .expect("serialize")
            .contains("ghp_0123456789abcdefghijklmnopqrstuvwxyz")
    );

    let claim_override = client
        .call_ok(
            "claim",
            json!({
                "task_id": "feature-x:T001",
                "actor": "agent-codex",
                "harness": "agy",
                "session_id": "agy-sess-99",
                "session_tag": "loop-secondary",
                "worktree_kind":"anvil-managed","cwd":repo
            }),
        )
        .await;
    assert_eq!(claim_override["claim"]["harness_name"], "antigravity");
    assert_eq!(claim_override["claim"]["session_id"], "agy-sess-99");
    assert_eq!(claim_override["claim"]["session_tag"], "loop-secondary");
    assert_eq!(claim_override["claim"]["worktree_kind"], "anvil_managed");

    let cid2 = ClaimId::new(
        claim_override["claim"]["claim_id"]
            .as_str()
            .expect("override claim_id"),
    )
    .expect("valid claim_id");
    let store = Store::open(&state_dir).expect("open store");
    let persisted = store.get_claim(&cid2).expect("load claim");
    assert_eq!(persisted.harness_name.as_deref(), Some("antigravity"));
    assert_eq!(persisted.session_id.as_deref(), Some("agy-sess-99"));
    assert_eq!(persisted.session_tag.as_deref(), Some("loop-secondary"));
    assert_eq!(persisted.worktree_kind, Some(WorktreeKind::AnvilManaged));

    // A CLI-prepared lease has private local coordinates that must stay out of MCP.
    let task = TaskId::new("T003").unwrap();
    let now = Timestamp::now();
    let actor = ActorId::new("agent-claude").unwrap();
    store
        .create_task(
            anvil_store::CreateTaskInput {
                task_id: task.clone(),
                prd_id: anvil_core::PrdId::new("PRD-default").unwrap(),
                title: "Unscoped review".to_owned(),
                acceptance_criteria: vec!["Review complete".to_owned()],
                conflict_files: Vec::new(),
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: anvil_core::VerificationContract {
                    required_commands: vec!["cargo test -p anvil-mcp".to_owned()],
                    ..Default::default()
                },
            },
            actor.clone(),
            now,
        )
        .unwrap();
    for status in [
        anvil_core::TaskStatus::Reviewed,
        anvil_core::TaskStatus::Ready,
    ] {
        store
            .transition_task(&task, status, None, actor.clone(), now)
            .unwrap();
    }
    let coordinates = anvil_core::ClaimGitContext {
        repository_id: "c".repeat(64),
        worktree_root: tmp
            .path()
            .join("local-checkout-marker")
            .display()
            .to_string(),
        start_sha: "a".repeat(40),
        base_sha: "b".repeat(40),
    };
    let claim_id = ClaimId::new("CLM-LOCAL").unwrap();
    let preparation = store.lock_claim_preparation(&task).unwrap();
    store
        .claim_prepared_task(
            anvil_store::ClaimTaskInput {
                task_id: task,
                claim_id: claim_id.clone(),
                holder: actor,
                identity: anvil_store::ClaimIdentity {
                    worktree_kind: Some(WorktreeKind::AnvilManaged),
                    session_id: Some("claude-sess-42".to_owned()),
                    ..Default::default()
                },
                lease_ttl_secs: 1800,
                max_claim_age_secs: 7200,
                now,
            },
            Some("agent/local".to_owned()),
            Some(coordinates.clone()),
            1,
            &preparation,
        )
        .unwrap();
    drop(preparation);
    for (tool, args) in [
        ("get_task", json!({"task_id":"T003"})),
        ("status", json!({"full":true})),
        ("release", json!({"claim_id":claim_id})),
    ] {
        let response = client.call_ok(tool, args).await.to_string();
        assert!(response.contains("CLM-LOCAL"), "{tool} omitted claim");
        assert!(
            !response.contains("local-checkout-marker"),
            "{tool} leaked worktree root"
        );
        assert!(
            !response.contains("git_context"),
            "{tool} leaked git context"
        );
    }
    assert_eq!(
        store.get_claim(&claim_id).unwrap().git_context,
        Some(coordinates)
    );
    client.shutdown().await;
}

#[tokio::test]
async fn scoped_mcp_work_uses_the_exact_stored_task_before_qualified_aliases() {
    let (_tmp, home, repo, mut env) = make_repo_and_home();
    env.insert("ANVIL_ACTOR".to_owned(), "builder-gate".to_owned());

    let mut client = LiveMcpClient::spawn(
        McpServerConfig {
            project_root: Some(repo.clone()),
            ..McpServerConfig::default()
        },
        env,
    )
    .await;

    let state_dir = init_fixture(&repo, &home);
    let store = Store::open(&state_dir).unwrap();
    let prd_file = repo.join("prd.md");
    fs::write(&prd_file, SAMPLE_PRD_SIMPLE).expect("write simple prd");

    client.call_ok("parse_prd", json!({})).await;
    prepare_tasks(&state_dir, true);
    let scoped = json!({"task_id": "T001", "prd": "PRD-default"});
    let claimed = client.call_ok("claim", scoped.clone()).await;
    assert_eq!(claimed["claim"]["task_id"], "T001");
    let claim = &claimed["claim"]["claim_id"];
    let task = client.call_ok("get_task", scoped).await;
    assert_eq!(task["active_claim"]["claim_id"], *claim);
    let submitted = client.call_ok("submit",
        json!({"task_id":"T001","prd":"PRD-default","claim":claim,"commands":["test -f README.md && echo verified-t001"]})).await;
    assert_eq!(submitted["status"], "needs_review");
    let sibling = anvil_core::TaskId::new("default:T001").unwrap();
    assert_eq!(
        store.get_task(&sibling).unwrap().status,
        anvil_core::TaskStatus::Ready
    );
    client.shutdown().await;
}

#[tokio::test]
async fn submit_returns_structured_advisory_gate_verdicts_and_enforces_guards() {
    let (_tmp, home, repo, mut env) = make_repo_and_home();
    env.insert("ANVIL_ACTOR".to_owned(), "builder-gate".to_owned());

    let mut client = LiveMcpClient::spawn(
        McpServerConfig {
            project_root: Some(repo.clone()),
            ..McpServerConfig::default()
        },
        env,
    )
    .await;

    let state_dir = init_fixture(&repo, &home);
    let prd_file = repo.join("prd.md");
    fs::write(&prd_file, SAMPLE_PRD_SIMPLE).expect("write simple prd");

    client.call_ok("parse_prd", json!({})).await;
    prepare_tasks(&state_dir, false);

    let claimed = client.call_ok("claim", json!({ "task_id": "T001" })).await;
    let claim_id = claimed["claim"]["claim_id"]
        .as_str()
        .expect("claim_id")
        .to_owned();

    // A non-holder must be rejected before executing any checks.
    let probe_path = repo.join("should-not-exist.txt");
    let side_effect_cmd = format!("echo hacked > {}", probe_path.display());

    for timeout in [0, u64::MAX] {
        let err = client
            .call_tool_err(
                "submit",
                json!({
                    "task_id": "T001", "commands": [side_effect_cmd], "timeout_secs": timeout,
                }),
            )
            .await;
        assert_eq!(err["code"], "invalid_input");
        assert!(!probe_path.exists());
    }

    let wrong_actor_err = client
        .call_tool_err(
            "submit",
            json!({
                "task_id": "T001",
                "actor": "impostor-agent",
                "commands": [side_effect_cmd]
            }),
        )
        .await;
    assert_eq!(wrong_actor_err["code"], "claim_not_holder");
    assert!(
        !probe_path.exists(),
        "impostor actor must never trigger command execution"
    );

    // Guard 2: Collect-only anti-gaming rejects before running anything.
    let gaming_err = client
        .call_tool_err(
            "submit",
            json!({
                "task_id": "T001",
                "commands": ["pytest --collect-only"]
            }),
        )
        .await;
    assert_eq!(gaming_err["code"], "evidence_gate_failed");
    assert_eq!(gaming_err["details"]["advisory_only"], true);
    assert_eq!(
        gaming_err["details"]["rejected_command"],
        "pytest --collect-only"
    );

    // Case A: Non-completion `category: "diagnostic"` records lossless attempt, refuses transition,
    // and returns structured advisory evidence_gate diagnostics.
    let diag_err = client
        .call_tool_err(
            "submit",
            json!({
                "task_id": "T001",
                "commands": ["test -f README.md && echo verified-t001"],
                "category": "diagnostic"
            }),
        )
        .await;
    assert_eq!(diag_err["code"], "evidence_gate_failed");
    assert_eq!(diag_err["details"]["advisory_only"], true);
    assert_eq!(diag_err["details"]["evidence_gate"]["passed"], false);
    assert!(
        !diag_err["details"]["evidence_gate"]["blocking_reasons"]
            .as_array()
            .expect("blocking_reasons")
            .is_empty()
    );
    let t1_after_diag = client
        .call_ok("get_task", json!({ "task_id": "T001" }))
        .await;
    assert_eq!(t1_after_diag["task"]["status"], "claimed");
    assert_eq!(t1_after_diag["evidence_attempt_count"], 1);

    // Case B: Missing/failing required command fails completion gate with structured advisory diagnostics
    // and still persists the failing command attempt losslessly.
    let fail_cmd_err = client
        .call_tool_err(
            "submit",
            json!({
                "task_id": "T001",
                "commands": ["false"]
            }),
        )
        .await;
    assert_eq!(fail_cmd_err["code"], "evidence_gate_failed");
    assert_eq!(fail_cmd_err["details"]["advisory_only"], true);
    assert_eq!(
        fail_cmd_err["details"]["command_results"][0]["passed"],
        false
    );
    assert_eq!(fail_cmd_err["details"]["evidence_gate"]["passed"], false);
    assert!(
        !fail_cmd_err["details"]["evidence_gate"]["blocking_reasons"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let store = Store::open(&state_dir).expect("open store");
    let attempts = store
        .list_evidence_attempts(
            &TaskId::new("T001").expect("T001"),
            Some(&ClaimId::new(&claim_id).expect("claim_id")),
        )
        .expect("list attempts");
    assert_eq!(
        attempts.len(),
        2,
        "both diagnostic and failed attempts must persist"
    );
    assert!(!attempts[1].passed);

    // Case C: Required command passes, but PRD artifact assertion `artifacts/result.json` is missing ->
    // submits to `needs_review` and returns structured failing assertion diagnostics in response envelope!
    let submit_missing_artifact = client
        .call_ok(
            "submit",
            json!({
                "task_id": "T001",
                "commands": ["test -f README.md && echo verified-t001"],
                "files_changed": ["src/main.rs"]
            }),
        )
        .await;
    assert_eq!(submit_missing_artifact["status"], "needs_review");
    assert_eq!(submit_missing_artifact["advisory_only"], true);
    assert_eq!(
        submit_missing_artifact["evidence_gate"]["mode"],
        "advisory_preview"
    );
    assert_eq!(submit_missing_artifact["evidence_gate"]["passed"], false);
    assert_eq!(
        submit_missing_artifact["evidence_gate"]["claim_verdict"]["assertion_results"][0]["passed"],
        false
    );
    assert!(
        !submit_missing_artifact["evidence_gate"]["blocking_reasons"]
            .as_array()
            .expect("blocking_reasons")
            .is_empty()
    );

    // Passing artifact assertions are reported on the submission.
    fs::create_dir_all(repo.join("artifacts")).expect("create artifacts dir");
    fs::write(repo.join("artifacts/result.json"), r#"{"status":"ok"}"#).expect("write result.json");

    client.call_ok("claim", json!({ "task_id": "T002" })).await;
    let submit_ok = client
        .call_ok(
            "submit",
            json!({
                "task_id": "T002",
                "commands": ["test -f README.md && echo verified-t002"],
                "files_changed": ["src/other.rs"]
            }),
        )
        .await;
    assert_eq!(submit_ok["status"], "needs_review");
    assert_eq!(submit_ok["advisory_only"], true);
    assert_eq!(submit_ok["evidence_gate"]["mode"], "advisory_preview");
    assert_eq!(
        submit_ok["evidence_gate"]["completeness"]["proof_missing"],
        json!([])
    );
    assert_eq!(
        submit_ok["evidence_gate"]["claim_verdict"]["assertion_results"][0]["passed"],
        true
    );

    // Case E: Task without independent-verification requirement -> `submit`
    // directly returns `evidence_gate.passed == true` with zero blocking reasons!
    {
        let store = Store::open(&state_dir).expect("open store");
        let t3 = TaskId::new("T003").expect("T003");
        let prd_id = anvil_core::PrdId::new("PRD-default").expect("PRD-default");
        let actor = ActorId::new("builder-gate").expect("actor");
        let now = Timestamp::now();
        store
            .create_task(
                anvil_store::CreateTaskInput {
                    task_id: t3.clone(),
                    prd_id,
                    title: "Self-contained check".to_owned(),
                    acceptance_criteria: vec!["passes command".to_owned()],
                    conflict_files: vec!["src/t003.rs".to_owned()],
                    conflict_groups: Vec::new(),
                    depends_on: Vec::new(),
                    verification_contract: anvil_core::VerificationContract {
                        required_commands: vec!["echo verified-t003".to_owned()],
                        require_independent_verification: false,
                        require_diff_proof: false,
                        ..anvil_core::VerificationContract::default()
                    },
                },
                actor.clone(),
                now,
            )
            .expect("create T003");
        store
            .transition_task(
                &t3,
                anvil_core::TaskStatus::Reviewed,
                None,
                actor.clone(),
                now,
            )
            .expect("review T003");
        store
            .transition_task(&t3, anvil_core::TaskStatus::Ready, None, actor, now)
            .expect("ready T003");
    }
    client.call_ok("claim", json!({ "task_id": "T003" })).await;
    let submit_passed = client
        .call_ok(
            "submit",
            json!({
                "task_id": "T003",
                "commands": ["echo verified-t003"],
                "files_changed": ["src/t003.rs"]
            }),
        )
        .await;
    assert_eq!(submit_passed["status"], "needs_review");
    assert_eq!(submit_passed["advisory_only"], true);
    assert_eq!(submit_passed["evidence_gate"]["mode"], "advisory_preview");
    assert_eq!(submit_passed["evidence_gate"]["passed"], true);
    assert_eq!(
        submit_passed["evidence_gate"]["completeness"]["passed"],
        true
    );
    assert_eq!(
        submit_passed["evidence_gate"]["blocking_reasons"],
        json!([])
    );

    client.shutdown().await;
}

#[tokio::test]
async fn security_fail_closed_invariants_multi_prd_delegation_redaction_and_symlinks() {
    #[cfg_attr(not(unix), allow(unused_variables))]
    let (tmp, home, repo, mut env) = make_repo_and_home();
    env.insert("ANVIL_ACTOR".to_owned(), "builder-sec".to_owned());

    let mut client = LiveMcpClient::spawn(
        McpServerConfig {
            project_root: Some(repo.clone()),
            ..McpServerConfig::default()
        },
        env,
    )
    .await;

    let state_dir = init_workspace(
        &repo,
        &home.join(".anvil-rs"),
        StateLayout::Home,
        EvidenceGatePolicy {
            delegated_approval: DelegatedApprovalPolicy::enabled_with_min_reviews(3).unwrap(),
            ..Default::default()
        },
    );

    let prd_default = repo.join("prd-default.md");
    let prd_fx = repo.join("prd-fx.md");
    fs::write(&prd_default, SAMPLE_PRD_V1).expect("write default prd");
    fs::write(&prd_fx, SAMPLE_PRD_FEATURE_X).expect("write fx prd");

    client
        .call_ok(
            "parse_prd",
            json!({ "file": prd_default.display().to_string() }),
        )
        .await;
    client
        .call_ok(
            "parse_prd",
            json!({ "id": "feature-x", "file": prd_fx.display().to_string() }),
        )
        .await;
    prepare_tasks(&state_dir, false);
    // 2. Multi-PRD ambiguity & prefix-vs-prd conflict fail closed.
    let ambig = client
        .call_tool_err("get_task", json!({ "task_id": "T001" }))
        .await;
    assert_eq!(ambig["code"], "ambiguous_task_id");
    assert_eq!(ambig["candidates"], json!(["T001", "feature-x:T001"]));

    let conflict_prd = client
        .call_tool_err(
            "get_task",
            json!({ "task_id": "feature-x:T001", "prd": "default" }),
        )
        .await;
    assert_eq!(conflict_prd["code"], "invalid_input");

    // 5. `apply` rejects missing `decision` when `supersede: false`,
    //    and supports delegated 3-angle independent reviewer receipts (`N >= 3`).
    let missing_decision = client
        .call_tool_err("apply", json!({ "task_id": "T002" }))
        .await;
    assert_eq!(missing_decision["code"], "invalid_input");

    // Run T001 to `needs_review` + independent verification, then approve via 3-angle delegated receipts!
    fs::create_dir_all(repo.join("artifacts")).expect("artifacts dir");
    fs::write(repo.join("artifacts/t001.json"), r#"{"status":"ready"}"#).expect("t001 artifact");

    let claimed = client
        .call_ok("claim", json!({ "task_id": "T001", "prd": "default" }))
        .await;
    let claim_id = claimed["claim"]["claim_id"]
        .as_str()
        .expect("claim_id")
        .to_owned();
    let submitted = client
        .call_ok(
            "submit",
            json!({
                "task_id": "T001",
                "prd": "default",
                "commands": ["test -f README.md && echo ok-t001"],
                "files_changed": ["src/lib.rs"]
            }),
        )
        .await;
    let _evidence_digest = submitted["evidence_digest"]
        .as_str()
        .expect("evidence_digest")
        .to_owned();

    record_passing_local_checks(&state_dir, "T001", &claim_id, "checker-indep");

    let applied_ok = client
        .call_ok(
            "apply",
            json!({
                "task_id": "T001",
                "prd": "default",
                "reviewer": "campaign-lead",
                "decision": "approved"
            }),
        )
        .await;
    assert_eq!(applied_ok["task_status"], "done");

    let log = state_dir.join("events.jsonl");
    let before = fs::read(&log).unwrap();
    let missing = client
        .call_tool_err(
            "apply",
            json!({"task_ids":["T002","T999"],"supersede":true}),
        )
        .await;
    assert_eq!(missing["code"], "batch_partial_failure");
    assert_eq!(missing["details"]["closed"], json!([]));
    let blank = client
        .call_tool_err(
            "apply",
            json!({"task_id":"T002","supersede":true,"rationale":"  "}),
        )
        .await;
    assert_eq!(blank["code"], "invalid_input");
    assert_eq!(fs::read(&log).unwrap(), before);
    // Batch supersede closes T002 cleanly.
    let superseded = client
        .call_ok(
            "apply",
            json!({
                "task_ids": ["T002"],
                "supersede": true,
                "rationale": "Superseded in test"
            }),
        )
        .await;
    assert_eq!(superseded["closed"].as_array().expect("closed").len(), 1);

    // 6. Secret redaction in error envelopes (synthetic token scrubbed to `[REDACTED]`).
    let secret_token = "ghp_0123456789abcdefghijklmnopqrstuvwxyz";
    let secret_err = client
        .call_tool_err(
            "status",
            json!({ "cwd": format!("/nonexistent/{secret_token}/repo") }),
        )
        .await;
    assert_eq!(secret_err["code"], "invalid_state_root");
    let serialized_err = serde_json::to_string(&secret_err).expect("serialize err");
    assert!(
        !serialized_err.contains(secret_token),
        "secret token leaked in MCP error envelope: {serialized_err}"
    );
    assert!(
        serialized_err.contains("[REDACTED]"),
        "expected [REDACTED] placeholder in MCP error envelope: {serialized_err}"
    );

    // 7. Symlink fail-closed defenses on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        // Symlinked packet target refused by `get_packet(write_to_packets_dir: true)`.
        let packets_dir = state_dir.join("packets");
        fs::create_dir_all(&packets_dir).expect("create packets dir");
        let victim = tmp.path().join("victim.txt");
        fs::write(&victim, "untouched").expect("write victim");
        symlink(&victim, packets_dir.join("T001.md")).expect("symlink packet target");

        let pkt_err = client
            .call_tool_err(
                "get_packet",
                json!({
                    "task_id": "T001",
                    "prd": "default",
                    "write_to_packets_dir": true
                }),
            )
            .await;
        assert_eq!(pkt_err["code"], "invalid_input");
        assert_eq!(
            fs::read_to_string(&victim).expect("read victim"),
            "untouched"
        );

        // Symlinked PRD source file rejected fail-closed by `parse_prd`.
        let symlink_prd = tmp.path().join("symlink-prd.md");
        symlink(&prd_default, &symlink_prd).expect("symlink prd");
        let prd_err = client
            .call_tool_err(
                "parse_prd",
                json!({ "file": symlink_prd.display().to_string() }),
            )
            .await;
        assert_eq!(prd_err["code"], "io_error");

        // Symlinked `config.yaml` rejected fail-closed during workspace resolution.
        let fake_cfg_target = tmp.path().join("external-cfg.yaml");
        fs::write(&fake_cfg_target, "default_lease_secs: 600\n").expect("write external cfg");
        symlink(&fake_cfg_target, state_dir.join("config.yaml")).expect("symlink config.yaml");

        let cfg_err = client.call_tool_err("status", json!({})).await;
        assert_eq!(cfg_err["code"], "config_error");
    }

    client.shutdown().await;
}

#[tokio::test]
async fn review_regressions_worktree_precedence_anchor_scoping_and_preexec_guards() {
    let (tmp, home, repo, mut env) = make_repo_and_home();
    env.insert("ANVIL_ACTOR".to_owned(), "builder-reg".to_owned());

    // -----------------------------------------------------------------------
    // 1. OQ001 `detect_worktree_kind` precedence regression tests
    // -----------------------------------------------------------------------
    let make_linked = |wt_dir: &Path, gd_name: &str| -> PathBuf {
        let gd = repo.join(".git/worktrees").join(gd_name);
        fs::create_dir_all(wt_dir).expect("create wt dir");
        fs::create_dir_all(&gd).expect("create gitdir");
        fs::write(wt_dir.join(".git"), format!("gitdir: {}\n", gd.display()))
            .expect("write .git pointer");
        gd
    };

    // Harness worktree under `.claude/worktrees/wt-t001` MUST classify as `LinkedHarness`,
    // NOT `AnvilManaged`, even though its basename starts with `wt-t001`.
    let claude_wt_t001 = tmp.path().join(".claude/worktrees/wt-t001");
    make_linked(&claude_wt_t001, "claude-session-1");
    assert_eq!(
        detect_worktree_kind(&claude_wt_t001),
        WorktreeKind::LinkedHarness
    );

    // Harness worktree under `.codex/worktrees/anvil-wt-001` -> `LinkedHarness`.
    let codex_wt = tmp.path().join(".codex/worktrees/anvil-wt-001");
    make_linked(&codex_wt, "codex-session-1");
    assert_eq!(detect_worktree_kind(&codex_wt), WorktreeKind::LinkedHarness);

    // Non-task `wt-harness` basename -> `LinkedHarness` (not `wt-[tTbB]<digit>`).
    let wt_harness = tmp.path().join("wt-harness");
    make_linked(&wt_harness, "wt-harness");
    assert_eq!(
        detect_worktree_kind(&wt_harness),
        WorktreeKind::LinkedHarness
    );

    // Unrelated parent dir containing `wt-` in path -> `LinkedHarness`.
    let wt_parent_child = tmp.path().join("wt-container/my-linked-checkout");
    let wt_parent_gd = tmp
        .path()
        .join("wt-container-repo/.git/worktrees/my-linked");
    fs::create_dir_all(&wt_parent_child).expect("create child");
    fs::create_dir_all(&wt_parent_gd).expect("create gd");
    fs::write(
        wt_parent_child.join(".git"),
        format!("gitdir: {}\n", wt_parent_gd.display()),
    )
    .expect("write .git");
    assert_eq!(
        detect_worktree_kind(&wt_parent_child),
        WorktreeKind::LinkedHarness
    );

    // `<repo>/.worktrees/<name>` -> `AnvilManaged`.
    let repo_dot_worktrees = repo.join(".worktrees/feature-a");
    make_linked(&repo_dot_worktrees, "feature-a");
    assert_eq!(
        detect_worktree_kind(&repo_dot_worktrees),
        WorktreeKind::AnvilManaged
    );

    // Strict `wt-b002` and `anvil-wt-alpha` -> `AnvilManaged`.
    let wt_b002 = tmp.path().join("wt-b002");
    make_linked(&wt_b002, "wt-b002");
    assert_eq!(detect_worktree_kind(&wt_b002), WorktreeKind::AnvilManaged);

    let anvil_wt_alpha = tmp.path().join("anvil-wt-alpha");
    make_linked(&anvil_wt_alpha, "anvil-wt-alpha");
    assert_eq!(
        detect_worktree_kind(&anvil_wt_alpha),
        WorktreeKind::AnvilManaged
    );

    // Explicit non-symlink `<git_dir>/anvil-managed` wins precedence 1 even under `.claude/worktrees/`.
    let claude_marked = tmp.path().join(".claude/worktrees/marked-wt");
    let claude_marked_gd = make_linked(&claude_marked, "marked-wt");
    fs::write(claude_marked_gd.join("anvil-managed"), "1\n").expect("write marker");
    assert_eq!(
        detect_worktree_kind(&claude_marked),
        WorktreeKind::AnvilManaged
    );

    // Symlinked `<git_dir>/anvil-managed` marker is ignored fail-closed.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let sym_wt = tmp.path().join("symlink-marker-wt");
        let sym_gd = make_linked(&sym_wt, "symlink-marker-wt");
        let target_marker = tmp.path().join("real-marker");
        fs::write(&target_marker, "1\n").expect("write target marker");
        symlink(&target_marker, sym_gd.join("anvil-managed")).expect("symlink marker");
        assert_eq!(detect_worktree_kind(&sym_wt), WorktreeKind::LinkedHarness);
    }

    // -----------------------------------------------------------------------
    // 2. `discover_project_anchor`: `.git` boundary + non-git HOME-workspace subdir
    // -----------------------------------------------------------------------
    let mut client = LiveMcpClient::spawn(McpServerConfig::default(), env).await;

    // Case 2a: Parent dir has local `.anvil-rs/`, child dir is a separate uninitialized `.git` repo.
    // Querying inside the child git repo MUST NOT escape `.git` into the parent `.anvil-rs/`.
    let parent_with_local = tmp.path().join("parent-local");
    fs::create_dir_all(&parent_with_local).expect("create parent");
    init_workspace(
        &parent_with_local,
        &home,
        StateLayout::Local,
        EvidenceGatePolicy::default(),
    );
    let child_git_repo = parent_with_local.join("child-git-repo");
    fs::create_dir_all(child_git_repo.join(".git")).expect("create child .git");
    let child_status_err = client
        .call_tool_err(
            "status",
            json!({ "cwd": child_git_repo.display().to_string() }),
        )
        .await;
    assert_eq!(child_status_err["code"], "not_initialized");

    // Case 2b: Non-git project initialized in HOME layout, queried from a nested subdir.
    let nongit_proj = tmp.path().join("nongit-home-proj");
    let nongit_subdir = nongit_proj.join("packages/deep/sub");
    fs::create_dir_all(&nongit_subdir).expect("create non-git subdirs");
    let nongit_state = init_fixture(&nongit_proj, &home);
    let subdir_status = client
        .call_ok(
            "status",
            json!({ "cwd": nongit_subdir.display().to_string() }),
        )
        .await;
    assert_eq!(subdir_status["state_dir"], json!(nongit_state));
    let scoped_repo = tmp.path().join("scoped-repo");
    fs::create_dir(&scoped_repo).unwrap();
    let scoped_state_dir = init_fixture(&scoped_repo, &home);
    let prd_def_path = scoped_repo.join("prd-default.md");
    let prd_fx_path = scoped_repo.join("prd-fx.md");
    fs::write(&prd_def_path, SAMPLE_PRD_V1).expect("write def prd");
    fs::write(
        &prd_fx_path,
        SAMPLE_PRD_FEATURE_X.replace("src/lib.rs", "src/feature_x_only.rs"),
    )
    .expect("write fx prd");

    client
        .call_ok(
            "parse_prd",
            json!({ "cwd": scoped_repo.display().to_string(), "file": prd_def_path.display().to_string() }),
        )
        .await;
    client
        .call_ok(
            "parse_prd",
            json!({
                "cwd": scoped_repo.display().to_string(),
                "id": "feature-x",
                "file": prd_fx_path.display().to_string()
            }),
        )
        .await;
    prepare_tasks(&scoped_state_dir, false);
    // Claim `default:T001` AND `feature-x:T001` (disjoint files).
    let def_claim = client
        .call_ok(
            "claim",
            json!({
                "cwd": scoped_repo.display().to_string(),
                "task_id": "T001",
                "prd": "default"
            }),
        )
        .await;
    let def_claim_id = def_claim["claim"]["claim_id"]
        .as_str()
        .expect("def claim_id")
        .to_owned();
    client
        .call_ok(
            "claim",
            json!({
                "cwd": scoped_repo.display().to_string(),
                "task_id": "feature-x:T001"
            }),
        )
        .await;

    // `status(prd: "feature-x")` MUST scope PRDs, tasks, and active_claims to `PRD-feature-x`.
    let fx_status = client
        .call_ok(
            "status",
            json!({
                "cwd": scoped_repo.display().to_string(),
                "prd": "feature-x"
            }),
        )
        .await;
    assert_eq!(fx_status["task_total"], 1);
    assert_eq!(fx_status["active_claims_count"], 1);
    assert_eq!(fx_status["active_claims"][0]["task_id"], "feature-x:T001");
    assert_eq!(fx_status["prds"].as_array().expect("prds").len(), 1);
    assert_eq!(fx_status["prds"][0]["prd_id"], "PRD-feature-x");

    fs::create_dir_all(scoped_repo.join("artifacts")).expect("artifacts dir");
    fs::write(
        scoped_repo.join("artifacts/t001.json"),
        r#"{"status":"ready"}"#,
    )
    .expect("write t001 artifact");
    // -----------------------------------------------------------------------
    // 4. Pre-execution `timeout_secs` and `files_changed` guards on
    //    `submit` (must reject BEFORE running commands!)
    // -----------------------------------------------------------------------
    let probe = scoped_repo.join("preexec-probe.txt");
    let probe_cmd = format!("echo executed > {}", probe.display());

    let zero_timeout_err = client
        .call_tool_err(
            "submit",
            json!({
                "cwd": scoped_repo.display().to_string(),
                "task_id": "T001",
                "prd": "default",
                "timeout_secs": 0,
                "commands": [probe_cmd]
            }),
        )
        .await;
    assert_eq!(zero_timeout_err["code"], "invalid_input");
    assert!(!probe.exists(), "timeout_secs=0 must not run commands");

    let over_timeout_err = client
        .call_tool_err(
            "submit",
            json!({
                "cwd": scoped_repo.display().to_string(),
                "task_id": "T001",
                "prd": "default",
                "timeout_secs": 999_999,
                "commands": [format!("echo executed > {}", probe.display())]
            }),
        )
        .await;
    assert_eq!(over_timeout_err["code"], "invalid_input");
    assert!(
        !probe.exists(),
        "timeout_secs > max_command_timeout_secs must not run commands"
    );

    let bad_path_err = client
        .call_tool_err(
            "submit",
            json!({
                "cwd": scoped_repo.display().to_string(),
                "task_id": "T001",
                "prd": "default",
                "commands": [format!("echo executed > {}", probe.display())],
                "files_changed": ["../escape.rs"]
            }),
        )
        .await;
    assert_eq!(bad_path_err["code"], "core_error");
    assert!(
        !probe.exists(),
        "invalid files_changed path must fail closed before running commands"
    );

    fs::write(scoped_repo.join("README.md"), "# scoped\n").unwrap();
    client
        .call_ok(
            "submit",
            json!({
                "cwd": scoped_repo.display().to_string(),
                "task_id": "T001",
                "prd": "default",
                "commands": ["test -f README.md && echo ok-t001"],
                "files_changed": ["src/lib.rs"]
            }),
        )
        .await;
    record_passing_local_checks(&scoped_state_dir, "T001", &def_claim_id, "reg-checker");
    client
        .call_ok(
            "apply",
            json!({
                "cwd": scoped_repo.display().to_string(),
                "task_id": "T001",
                "prd": "default",
                "reviewer": "human:lead",
                "decision": "approved"
            }),
        )
        .await;

    client.shutdown().await;
}

#[tokio::test]
async fn security_regressions_managed_prd_fail_closed_harness_override() {
    #[cfg_attr(not(unix), allow(unused_variables))]
    let (tmp, home, repo, mut env) = make_repo_and_home();
    env.insert("ANVIL_ACTOR".to_owned(), "builder-sec2".to_owned());
    // Ambient Claude Code session is present in env, but explicit invalid `harness_override`
    // MUST fail closed to `None` rather than falling through to `"claude-code"`.
    env.insert(
        "CLAUDE_CODE_SESSION_ID".to_owned(),
        "ambient-claude-sess".to_owned(),
    );

    let mut client = LiveMcpClient::spawn(
        McpServerConfig {
            project_root: Some(repo.clone()),
            harness_override: Some("bad harness name".to_owned()),
            ..McpServerConfig::default()
        },
        env,
    )
    .await;

    let state_dir = init_fixture(&repo, &home);
    let prd_file = repo.join("prd.md");
    fs::write(&prd_file, SAMPLE_PRD_SIMPLE).expect("write prd");

    let parsed = client.call_ok("parse_prd", json!({})).await;
    let managed_prd = PathBuf::from(
        parsed["managed_prd_path"]
            .as_str()
            .expect("managed_prd_path"),
    );
    prepare_tasks(&state_dir, false);

    // 1. Invalid `harness_override` MUST fail closed to `null` (never ambient `"claude-code"`).
    let claimed = client.call_ok("claim", json!({ "task_id": "T001" })).await;
    assert!(
        claimed["claim"]["harness_name"].is_null(),
        "invalid explicit harness_override must fail closed to None, got: {}",
        claimed["claim"]
    );
    let claim_id = claimed["claim"]["claim_id"]
        .as_str()
        .expect("claim_id")
        .to_owned();

    // Advance T001 to `needs_review` + independent verification while `artifacts/result.json`
    // is INTENTIONALLY MISSING (so artifact assertion fails if managed PRD is honored).
    client
        .call_ok(
            "submit",
            json!({
                "task_id": "T001",
                "commands": ["test -f README.md && echo verified-t001"],
                "files_changed": ["src/main.rs"]
            }),
        )
        .await;

    client.call_ok("claim", json!({ "task_id": "T002" })).await;

    record_passing_local_checks(&state_dir, "T001", &claim_id, "sec2-checker");

    // Baseline: `apply` rejects approval because `artifacts/result.json` is missing.
    let baseline_reject = client
        .call_tool_err(
            "apply",
            json!({
                "task_id": "T001",
                "reviewer": "human:lead",
                "decision": "approved"
            }),
        )
        .await;
    assert_eq!(baseline_reject["code"], "evidence_gate_failed");

    let decision = |verdict: &str| {
        json!({
            "task_id": "T001", "reviewer": "human:lead", "decision": verdict,
            "rationale": "Independent review found missing artifacts."
        })
    };
    let log = state_dir.join("events.jsonl");
    let before = fs::read(&log).unwrap();
    // R004: modifying, deleting, corrupting, or symlinking the editable managed file on disk
    // NEVER weakens or drops stored approved artifact assertions (`apply` still enforces
    // `artifacts/result.json` from `prds.approved_markdown` and refuses with `evidence_gate_failed`).
    for revised in [
        Some(SAMPLE_PRD_SIMPLE.replace("src/main.rs", "src/changed.rs")),
        Some("corrupted unparseable markdown without sections\n".to_owned()),
        None,
    ] {
        match revised {
            Some(text) => fs::write(&managed_prd, text).unwrap(),
            None => fs::remove_file(&managed_prd).unwrap(),
        }
        let refusal = client.call_tool_err("apply", decision("approved")).await;
        assert_eq!(refusal["code"], "evidence_gate_failed", "{refusal}");
        assert_eq!(before, fs::read(&log).unwrap());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let external_prd = tmp.path().join("external-prd.md");
        fs::write(&external_prd, SAMPLE_PRD_SIMPLE).expect("write external prd");
        #[allow(
            clippy::let_underscore_must_use,
            reason = "test fixture cleanup removes managed PRD file if present before replacing with symlink"
        )]
        let _ = fs::remove_file(&managed_prd);
        symlink(&external_prd, &managed_prd).expect("symlink managed prd");

        let sym_apply = client
            .call_tool_err(
                "apply",
                json!({
                    "task_id": "T001",
                    "reviewer": "human:lead",
                    "decision": "approved"
                }),
            )
            .await;
        assert_eq!(sym_apply["code"], "evidence_gate_failed");

        // Verify T001 was NOT approved fail-open!
        let store = Store::open(&state_dir).expect("open store");
        let t1 = store
            .get_task(&TaskId::new("T001").expect("T001"))
            .expect("get T001");
        assert_eq!(t1.status.to_string(), "needs_review");
    }

    #[allow(
        clippy::let_underscore_must_use,
        reason = "test fixture cleanup removes managed PRD file or symlink if present"
    )]
    let _ = fs::remove_file(&managed_prd);
    // Parsing a weaker revision makes it current, but does not authorize it.
    let (prefix, remainder) = SAMPLE_PRD_SIMPLE
        .split_once("**Claims:** result_ok")
        .unwrap();
    let (_, second) = remainder.split_once("### T002:").unwrap();
    fs::write(&prd_file, format!("{prefix}### T002:{second}")).unwrap();
    let revised = client
        .call_ok(
            "parse_prd",
            json!({
                "expected_revision": parsed["revision"],
                "expected_digest": parsed["source_sha256"],
            }),
        )
        .await;
    assert_eq!(revised["revision"], 2);
    let before = fs::read(&log).unwrap();
    let refusal = client.call_tool_err("apply", decision("approved")).await;
    assert_eq!(refusal["code"], "prd_not_approved", "{refusal}");
    assert_eq!(before, fs::read(&log).unwrap());
    fs::write(&managed_prd, "broken source").unwrap();
    let rejected = client.call_ok("apply", decision("rejected")).await;
    assert_eq!(rejected["decision"], "rejected");
    let repeated = client.call_tool_err("apply", decision("rejected")).await;
    assert_eq!(repeated["code"], "not_found", "{repeated}");
    client.shutdown().await;
}

fn non_temp_mcp_scratch() -> TempDir {
    let base = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("target")
        .join("anvil-t004-2-mcp-scratch");
    fs::create_dir_all(&base).expect("create non-temp scratch base");
    let canonical_base =
        anvil_core::canonicalize_local_path(&base).expect("canonicalize non-temp scratch base");
    tempfile::Builder::new()
        .prefix("mcp-t004-2-")
        .tempdir_in(&canonical_base)
        .expect("create non-temp scratch dir")
}

#[tokio::test]
async fn mcp_tdd_parse_prd_auto_enroll_non_temp_preserves_config_and_skips_opt_out_and_temp() {
    use anvil_mcp::serve_catalog::{
        CatalogWorkspaceEntry, CatalogWorkspaceSource, SERVE_CATALOG_FILENAME,
        SERVE_CATALOG_SCHEMA_V2, ServeCatalogFile, WEB_AUTO_ENROLL_ENV_VAR, load_serve_catalog,
        repository_id_for_root, save_serve_catalog,
    };

    let scratch = non_temp_mcp_scratch();

    // 1. AC1: MCP `parse_prd` in a real non-temporary repository auto-enrolls `source: "auto_prd"`
    //    into `~/.anvil-rs/serve-catalog.json` v2 without touching legacy `~/.anvil/web/`.
    let home_ac1 = scratch.path().join("home-ac1");
    let repo_real = scratch.path().join("mcp-real-repo");
    fs::create_dir_all(&home_ac1).expect("create home_ac1");
    fs::create_dir_all(repo_real.join(".git")).expect("create repo_real .git");

    let mut env_ac1 = BTreeMap::new();
    env_ac1.insert("HOME".to_owned(), home_ac1.display().to_string());
    env_ac1.insert("ANVIL_ACTOR".to_owned(), "mcp-auto-enroll".to_owned());

    let cfg_ac1 = McpServerConfig {
        project_root: Some(repo_real.clone()),
        ..McpServerConfig::default()
    };
    let mut client = LiveMcpClient::spawn(cfg_ac1, env_ac1).await;
    let prd_path = init_fixture(&repo_real, &home_ac1).join("prds/PRD-default.md");
    fs::write(&prd_path, SAMPLE_PRD_V1).expect("write SAMPLE_PRD_V1");

    let catalog_path = home_ac1.join(".anvil-rs").join(SERVE_CATALOG_FILENAME);
    assert!(
        !catalog_path.exists(),
        "initialization alone must not write serve-catalog.json"
    );

    let parse_data = client.call_ok("parse_prd", json!({})).await;
    assert_eq!(parse_data["action"], "parsed");
    assert!(
        catalog_path.is_file(),
        "MCP parse_prd in non-temp repo must write ~/.anvil-rs/serve-catalog.json"
    );
    assert!(
        !home_ac1.join(".anvil").join("web").exists(),
        "MCP parse_prd must never couple to Python ~/.anvil/web/"
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&catalog_path)
            .expect("catalog meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "serve-catalog.json must be owner-private 0600");
    }

    let loaded = load_serve_catalog(&catalog_path).expect("load v2 serve-catalog.json");
    assert_eq!(loaded.schema_version, SERVE_CATALOG_SCHEMA_V2);
    assert_eq!(loaded.repositories.len(), 1);
    let expected_id = repository_id_for_root(&repo_real);
    assert_eq!(loaded.repositories[0].id, expected_id);
    assert_eq!(loaded.repositories[0].label, "MCP Real Project");
    assert_eq!(
        loaded.repositories[0].source,
        CatalogWorkspaceSource::AutoPrd
    );
    assert!(loaded.repositories[0].is_removable());
    assert!(loaded.repositories[0].opened_at.is_some());

    // 2. Existing `source: "config"` entry MUST NOT be overwritten when MCP `parse_prd` succeeds again.
    let pinned_catalog = ServeCatalogFile {
        schema_version: SERVE_CATALOG_SCHEMA_V2,
        repositories: vec![CatalogWorkspaceEntry {
            id: expected_id.clone(),
            label: "Operator Pinned Config".to_owned(),
            project_id: loaded.repositories[0].project_id.clone(),
            repo_root: loaded.repositories[0].repo_root.clone(),
            state_dir: loaded.repositories[0].state_dir.clone(),
            native_writer: false,
            source: CatalogWorkspaceSource::Config,
            opened_at: Some("2026-12-08T00:00:00Z".to_owned()),
        }],
        port: Some(9443),
        allowed_https_origins: vec!["https://mcp.example.test".to_owned()],
        remote_hosts: Vec::new(),
    };
    save_serve_catalog(&catalog_path, &pinned_catalog).expect("save pinned config catalog");

    let show_ac1 = client.call_ok("show_prd", json!({})).await;
    let reparse_data = client
        .call_ok(
            "parse_prd",
            json!({
                "expected_revision": show_ac1["revision"],
                "expected_digest": show_ac1["source_sha256"],
            }),
        )
        .await;
    assert_eq!(reparse_data["action"], "unchanged");

    let after_reparse = load_serve_catalog(&catalog_path).expect("reload catalog");
    assert_eq!(after_reparse.repositories.len(), 1);
    assert_eq!(
        after_reparse.repositories[0].source,
        CatalogWorkspaceSource::Config
    );
    assert!(!after_reparse.repositories[0].is_removable());
    assert_eq!(
        after_reparse.repositories[0].label,
        "Operator Pinned Config"
    );
    assert!(!after_reparse.repositories[0].native_writer);
    assert_eq!(after_reparse.port, Some(9443));
    assert_eq!(
        after_reparse.allowed_https_origins,
        vec!["https://mcp.example.test"]
    );
    client.shutdown().await;

    // 3. AC2a: `ANVIL_WEB_AUTO_ENROLL=0` skips enrollment cleanly while MCP `parse_prd` succeeds.
    let home_off = scratch.path().join("home-opt-out");
    let repo_off = scratch.path().join("mcp-opt-out-repo");
    fs::create_dir_all(&home_off).expect("create home_off");
    fs::create_dir_all(repo_off.join(".git")).expect("create repo_off .git");

    let mut env_off = BTreeMap::new();
    env_off.insert("HOME".to_owned(), home_off.display().to_string());
    env_off.insert(WEB_AUTO_ENROLL_ENV_VAR.to_owned(), "0".to_owned());
    env_off.insert("ANVIL_ACTOR".to_owned(), "mcp-opt-out".to_owned());

    let cfg_off = McpServerConfig {
        project_root: Some(repo_off.clone()),
        ..McpServerConfig::default()
    };
    let mut client_off = LiveMcpClient::spawn(cfg_off, env_off).await;
    init_fixture(&repo_off, &home_off);
    fs::write(repo_off.join("prd.md"), SAMPLE_PRD_V1).unwrap();
    let parse_off = client_off.call_ok("parse_prd", json!({})).await;
    assert_eq!(parse_off["action"], "parsed");
    assert!(
        !home_off
            .join(".anvil-rs")
            .join(SERVE_CATALOG_FILENAME)
            .exists(),
        "ANVIL_WEB_AUTO_ENROLL=0 must write zero entries to ~/.anvil-rs/serve-catalog.json"
    );
    assert!(!home_off.join(".anvil").join("web").exists());
    client_off.shutdown().await;

    // 4. AC2b: Repository inside system temp path skips enrollment cleanly while MCP `parse_prd` succeeds.
    let sys_tmp = TempDir::new().expect("create system temp dir");
    let home_tmp = scratch.path().join("home-sys-tmp");
    let repo_tmp = sys_tmp.path().join("mcp-temp-repo");
    fs::create_dir_all(&home_tmp).expect("create home_tmp");
    fs::create_dir_all(&repo_tmp).expect("create repo_tmp");

    let mut env_tmp = BTreeMap::new();
    env_tmp.insert("HOME".to_owned(), home_tmp.display().to_string());
    env_tmp.insert("ANVIL_ACTOR".to_owned(), "mcp-temp-skip".to_owned());

    let cfg_tmp = McpServerConfig {
        project_root: Some(repo_tmp.clone()),
        ..McpServerConfig::default()
    };
    let mut client_tmp = LiveMcpClient::spawn(cfg_tmp, env_tmp).await;
    init_fixture(&repo_tmp, &home_tmp);
    fs::write(repo_tmp.join("prd.md"), SAMPLE_PRD_V1).unwrap();
    let parse_tmp = client_tmp.call_ok("parse_prd", json!({})).await;
    assert_eq!(parse_tmp["action"], "parsed");
    assert!(
        !home_tmp
            .join(".anvil-rs")
            .join(SERVE_CATALOG_FILENAME)
            .exists(),
        "temp directory repo must write zero entries to ~/.anvil-rs/serve-catalog.json"
    );
    assert!(!home_tmp.join(".anvil").join("web").exists());
    client_tmp.shutdown().await;
}

fn synthetic_legacy_sqlite_v1_bytes() -> Vec<u8> {
    let mut header = vec![0u8; 100];
    header[..16].copy_from_slice(b"SQLite format 3\0");
    // Page size 4096 (big-endian) at offset 16..18, format versions at 18..20.
    header[16..18].copy_from_slice(&4096u16.to_be_bytes());
    header[18] = 1;
    header[19] = 1;
    // SQLite `user_version = 1` (legacy schema) at offset 60..64.
    header[60..64].copy_from_slice(&1u32.to_be_bytes());
    header
}

fn collect_tree_hashes(root: &Path) -> BTreeMap<PathBuf, String> {
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<PathBuf, String>) {
        if !cur.exists() {
            return;
        }
        let mut entries: Vec<PathBuf> = fs::read_dir(cur)
            .expect("read_dir for hash snapshot")
            .map(|e| e.expect("dir entry").path())
            .collect();
        entries.sort();
        for path in entries {
            let meta = fs::symlink_metadata(&path).expect("symlink_metadata");
            if meta.file_type().is_symlink() {
                let target = fs::read_link(&path).expect("read_link");
                let rel = path.strip_prefix(base).expect("strip prefix").to_path_buf();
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
                let bytes = fs::read(&path).expect("read file for hash");
                let rel = path.strip_prefix(base).expect("strip prefix").to_path_buf();
                out.insert(rel, anvil_core::sha256_hex(&bytes));
            }
        }
    }
    let mut hashes = BTreeMap::new();
    walk(root, root, &mut hashes);
    hashes
}

fn populate_legacy_dot_anvil(dir: &Path, marker: &str) {
    fs::create_dir_all(dir.join("prds")).expect("create legacy .anvil/prds");
    fs::write(
        dir.join("config.yaml"),
        format!("state_layout: local\n# legacy marker: {marker}\n"),
    )
    .expect("write legacy config.yaml");
    fs::write(
        dir.join("events.jsonl"),
        format!("{{\"legacy\":true,\"marker\":\"{marker}\"}}\n"),
    )
    .expect("write legacy events.jsonl");
    fs::write(dir.join("state.db"), synthetic_legacy_sqlite_v1_bytes())
        .expect("write legacy state.db");
    fs::write(
        dir.join("prds").join("PRD-default.md"),
        format!("# Legacy PRD ({marker})\n"),
    )
    .expect("write legacy prd");
}

fn init_git_repo_with_commit(repo: &Path) {
    fs::create_dir_all(repo).expect("create git repo dir");
    let run = |args: &[&str]| {
        git(repo, args);
    };
    run(&["init", "-b", "main", "-q"]);
    run(&["config", "user.name", "Anvil Test"]);
    run(&["config", "user.email", "anvil-test@example.test"]);
    fs::write(repo.join("README.md"), "hello\n").expect("write README");
    run(&["add", "README.md"]);
    run(&["commit", "-q", "-m", "initial commit"]);
}

#[tokio::test]
async fn rust_namespace_isolation_ignores_legacy_env_and_preserves_legacy_hashes_across_layouts_and_worktrees()
 {
    use anvil_mcp::serve_catalog::{SERVE_CATALOG_FILENAME, load_serve_catalog};

    let scratch = non_temp_mcp_scratch();
    let home = scratch.path().join("home");
    let custom_rs_home = scratch.path().join("custom-rs-home");
    let repo = scratch.path().join("primary-repo");
    let wt = scratch.path().join("linked-wt");
    fs::create_dir_all(&home).expect("create home");
    init_git_repo_with_commit(&repo);

    let wt_out = std::process::Command::new("git")
        .current_dir(&repo)
        .args([
            "worktree",
            "add",
            "-q",
            "-b",
            "feat/wt",
            &wt.display().to_string(),
        ])
        .output()
        .expect("git worktree add");
    assert!(
        wt_out.status.success(),
        "git worktree add failed: {}",
        String::from_utf8_lossy(&wt_out.stderr)
    );

    // Pre-populate legacy `.anvil` in BOTH home and repo (with `state_layout: local` trap).
    let legacy_home_dot_anvil = home.join(".anvil");
    populate_legacy_dot_anvil(&legacy_home_dot_anvil, "home-legacy");
    fs::create_dir_all(legacy_home_dot_anvil.join("web")).expect("create legacy web dir");
    fs::write(
        legacy_home_dot_anvil.join("web").join("workspaces.json"),
        "{\"legacy_web\":true}\n",
    )
    .expect("write legacy web workspaces.json");
    let legacy_repo_dot_anvil = repo.join(".anvil");
    populate_legacy_dot_anvil(&legacy_repo_dot_anvil, "repo-legacy");

    let legacy_home_hashes_before = collect_tree_hashes(&legacy_home_dot_anvil);
    let legacy_repo_hashes_before = collect_tree_hashes(&legacy_repo_dot_anvil);

    // 1. Default Home layout with inherited `ANVIL_ROOT` & `ANVIL_HOME` pointing at legacy dirs.
    let mut env_home = BTreeMap::new();
    env_home.insert("HOME".to_owned(), home.display().to_string());
    env_home.insert(
        "ANVIL_ROOT".to_owned(),
        legacy_repo_dot_anvil.display().to_string(),
    );
    env_home.insert(
        "ANVIL_HOME".to_owned(),
        legacy_home_dot_anvil.display().to_string(),
    );
    env_home.insert("ANVIL_ACTOR".to_owned(), "mcp-t022".to_owned());

    let mut client = LiveMcpClient::spawn(
        McpServerConfig {
            project_root: Some(repo.clone()),
            ..McpServerConfig::default()
        },
        env_home.clone(),
    )
    .await;

    let home_state_dir = init_fixture(&repo, &home);
    assert!(
        home_state_dir.starts_with(home.join(".anvil-rs").join("workspaces")),
        "default MCP home layout must resolve under ~/.anvil-rs/workspaces, got {}",
        home_state_dir.display()
    );
    assert_eq!(
        home_state_dir.file_name().and_then(|n| n.to_str()),
        Some(".anvil-rs")
    );

    let status_primary = client.call_ok("status", json!({})).await;
    assert_eq!(status_primary["state_dir"], json!(home_state_dir));
    assert_eq!(status_primary["layout"], "home");

    // Linked git worktree resolves the exact same Rust home workspace.
    let status_wt = client
        .call_ok("status", json!({ "cwd": wt.display().to_string() }))
        .await;
    assert_eq!(status_wt["workspace_key"], status_primary["workspace_key"]);
    assert_eq!(status_wt["workspace_dir"], status_primary["workspace_dir"]);
    assert_eq!(status_wt["state_dir"], status_primary["state_dir"]);
    assert_eq!(
        status_wt["managed_prds_dir"],
        status_primary["managed_prds_dir"]
    );
    assert_eq!(status_wt["prd_path"], status_primary["prd_path"]);
    client.shutdown().await;

    // 2. Custom `ANVIL_RS_HOME` layout + auto-enroll writes `$ANVIL_RS_HOME/serve-catalog.json`.
    let mut env_rs_home = env_home.clone();
    env_rs_home.insert(
        "ANVIL_RS_HOME".to_owned(),
        custom_rs_home.display().to_string(),
    );
    let mut client_rs = LiveMcpClient::spawn(
        McpServerConfig {
            project_root: Some(repo.clone()),
            ..McpServerConfig::default()
        },
        env_rs_home,
    )
    .await;

    let rs_state_dir = init_workspace(
        &repo,
        &custom_rs_home,
        StateLayout::Home,
        EvidenceGatePolicy::default(),
    );
    let status_rs = client_rs.call_ok("status", json!({})).await;
    assert_eq!(status_rs["state_dir"], json!(rs_state_dir));
    assert!(
        rs_state_dir.starts_with(custom_rs_home.join("workspaces")),
        "ANVIL_RS_HOME must route state under $ANVIL_RS_HOME/workspaces, got {}",
        rs_state_dir.display()
    );
    assert_eq!(status_rs["workspace_key"], status_primary["workspace_key"]);

    // Linked worktree matches primary under `ANVIL_RS_HOME`.
    let status_rs_wt = client_rs
        .call_ok("status", json!({ "cwd": wt.display().to_string() }))
        .await;
    assert_eq!(status_rs_wt["state_dir"], status_rs["state_dir"]);
    assert_eq!(status_rs_wt["workspace_key"], status_rs["workspace_key"]);

    // `parse_prd` auto-enrolls into `$ANVIL_RS_HOME/serve-catalog.json`, NOT `$HOME/.anvil-rs/`.
    fs::write(
        status_rs["prd_path"].as_str().expect("prd_path"),
        SAMPLE_PRD_V1,
    )
    .expect("write prd");
    let parsed = client_rs.call_ok("parse_prd", json!({})).await;
    assert_eq!(parsed["action"], "parsed");
    let custom_catalog = custom_rs_home.join(SERVE_CATALOG_FILENAME);
    assert!(
        custom_catalog.is_file(),
        "parse_prd must auto-enroll into $ANVIL_RS_HOME/serve-catalog.json"
    );
    let loaded_catalog = load_serve_catalog(&custom_catalog).expect("load custom catalog");
    assert_eq!(loaded_catalog.repositories.len(), 1);
    assert_eq!(loaded_catalog.repositories[0].state_dir, rs_state_dir);
    assert!(
        !home.join(".anvil-rs").join(SERVE_CATALOG_FILENAME).exists(),
        "ANVIL_RS_HOME parse_prd must not write into $HOME/.anvil-rs/serve-catalog.json"
    );
    client_rs.shutdown().await;

    // 3. Explicit local layout writes `<repo>/.anvil-rs` while preserving `<repo>/.anvil`.
    let mut client_local = LiveMcpClient::spawn(
        McpServerConfig {
            project_root: Some(repo.clone()),
            ..McpServerConfig::default()
        },
        env_home,
    )
    .await;
    init_workspace(
        &repo,
        &home,
        StateLayout::Local,
        EvidenceGatePolicy::default(),
    );
    let status_local = client_local.call_ok("status", json!({})).await;
    assert_eq!(status_local["layout"], "local");
    assert_eq!(
        PathBuf::from(status_local["state_dir"].as_str().expect("state_dir")),
        anvil_core::canonicalize_local_path(&repo)
            .expect("canon repo")
            .join(".anvil-rs")
    );
    let status_local_wt = client_local
        .call_ok("status", json!({ "cwd": wt.display().to_string() }))
        .await;
    assert_eq!(status_local_wt["state_dir"], status_local["state_dir"]);
    assert_eq!(
        status_local_wt["workspace_key"],
        status_local["workspace_key"]
    );
    client_local.shutdown().await;

    // 4. Every legacy `.anvil` file hash in both home and repo MUST be 100% unchanged!
    assert_eq!(
        collect_tree_hashes(&legacy_home_dot_anvil),
        legacy_home_hashes_before,
        "legacy home ~/.anvil files must remain byte-for-byte unchanged"
    );
    assert_eq!(
        collect_tree_hashes(&legacy_repo_dot_anvil),
        legacy_repo_hashes_before,
        "legacy repo .anvil files must remain byte-for-byte unchanged"
    );
}

#[tokio::test]
async fn mcp_legacy_root_rejects_local_access_at_or_below_dot_anvil() {
    let (_tmp, home, repo, mut env) = make_repo_and_home();
    env.insert("ANVIL_STATE_LAYOUT".into(), "local".into());
    let mut client = LiveMcpClient::spawn(McpServerConfig::default(), env).await;
    for relative in [".anvil", ".anvil/repo"] {
        let cwd = repo.join(relative);
        fs::create_dir_all(cwd.join(".git")).unwrap();
        let before = collect_tree_hashes(&repo);
        for (tool, args) in [
            ("parse_prd", json!({"cwd":cwd})),
            ("status", json!({"cwd": cwd})),
        ] {
            let error = client.call_tool_err(tool, args).await;
            assert_eq!(
                error["code"], "invalid_state_root",
                "{tool} {relative}: {error}"
            );
        }
        assert!(!cwd.join(".anvil-rs").exists());
        assert_eq!(collect_tree_hashes(&repo), before);
        assert!(home.read_dir().unwrap().next().is_none());
    }
    client.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn mcp_legacy_root_rejects_symlink_before_reading_project_config() {
    let (tmp, home, repo, env) = make_repo_and_home();
    let direct = tmp.path().join("direct");
    let legacy = repo.join(".anvil");
    fs::create_dir(&legacy).unwrap();
    // No state markers. Config lookup alone must not cross the directory symlink.
    fs::write(legacy.join("config.yaml"), "state_layout: SymlinkGuard\n").unwrap();
    std::os::unix::fs::symlink(&legacy, repo.join(".anvil-rs")).unwrap();
    let before = collect_tree_hashes(tmp.path());
    let mut client = LiveMcpClient::spawn(
        McpServerConfig {
            project_root: Some(repo),
            ..McpServerConfig::default()
        },
        env,
    )
    .await;
    for (tool, args) in [
        ("parse_prd", json!({})),
        ("status", json!({})),
        ("parse_prd", json!({"state_dir":direct})),
        ("status", json!({"state_dir": direct})),
    ] {
        let error = client.call_tool_err(tool, args).await;
        assert_eq!(error["code"], "invalid_state_root", "{tool}: {error}");
        assert!(!error.to_string().contains("SymlinkGuard"));
    }
    client.shutdown().await;
    assert_eq!(collect_tree_hashes(tmp.path()), before);
    assert_eq!(legacy.read_dir().unwrap().count(), 1);
    assert!(!direct.exists());
    assert!(home.read_dir().unwrap().next().is_none());
}

#[tokio::test]
async fn rust_namespace_overrides_fail_closed_without_mutating_legacy_state_hashes() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).expect("create home");
    fs::create_dir_all(repo.join(".git")).expect("create repo .git");

    let legacy_dot_anvil = repo.join(".anvil");
    populate_legacy_dot_anvil(&legacy_dot_anvil, "override-target");

    let legacy_sqlite_dir = tmp.path().join("legacy-sqlite-dir");
    fs::create_dir_all(&legacy_sqlite_dir).expect("create legacy_sqlite_dir");
    fs::write(
        legacy_sqlite_dir.join("state.db"),
        synthetic_legacy_sqlite_v1_bytes(),
    )
    .expect("write v1 state.db");

    let legacy_anvil_db_dir = tmp.path().join("legacy-anvil-db-dir");
    fs::create_dir_all(&legacy_anvil_db_dir).expect("create legacy_anvil_db_dir");
    fs::write(legacy_anvil_db_dir.join("anvil.db"), b"legacy-python-db").expect("write anvil.db");

    let legacy_events_dir = tmp.path().join("legacy-events-dir");
    fs::create_dir_all(&legacy_events_dir).expect("create legacy_events_dir");
    fs::write(
        legacy_events_dir.join("events.jsonl"),
        "{\"legacy_event\":true}\n",
    )
    .expect("write legacy events.jsonl");

    #[cfg(unix)]
    let symlink_to_legacy = {
        use std::os::unix::fs::symlink;
        let link = tmp.path().join("sym-to-legacy");
        symlink(&legacy_dot_anvil, &link).expect("symlink to legacy .anvil");
        link
    };

    #[cfg(unix)]
    let symlink_ancestor_child = {
        use std::os::unix::fs::symlink;
        let ancestor = tmp.path().join("sym-ancestor");
        symlink(&legacy_dot_anvil, &ancestor).expect("symlink ancestor");
        ancestor.join("nested-state")
    };

    let fixtures_before = collect_tree_hashes(tmp.path());

    let mut env = BTreeMap::new();
    env.insert("HOME".to_owned(), home.display().to_string());
    let mut client = LiveMcpClient::spawn(
        McpServerConfig {
            project_root: Some(repo.clone()),
            ..McpServerConfig::default()
        },
        env.clone(),
    )
    .await;

    let secret = "ghp_0123456789abcdefghijklmnopqrstuvwxyz";
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut bad_overrides: Vec<String> = vec![
        legacy_dot_anvil.display().to_string(),
        legacy_dot_anvil.join("sub").display().to_string(),
        legacy_sqlite_dir.display().to_string(),
        legacy_anvil_db_dir.display().to_string(),
        legacy_events_dir.display().to_string(),
        repo.display().to_string(),
        repo.join(".git").display().to_string(),
        "/".to_owned(),
        "   ".to_owned(),
        format!("/tmp/{secret}/.anvil\n"),
    ];
    #[cfg(unix)]
    {
        bad_overrides.push(symlink_to_legacy.display().to_string());
        bad_overrides.push(symlink_ancestor_child.display().to_string());
    }

    for bad_state in &bad_overrides {
        let init_err = client
            .call_tool_err("parse_prd", json!({"state_dir":bad_state}))
            .await;
        assert_eq!(
            init_err["code"], "invalid_state_root",
            "expected invalid_state_root for initialization(state_dir={bad_state:?}), got {init_err}"
        );
        let msg = init_err["message"].as_str().expect("error message");
        assert!(msg.len() <= 600, "error message must be bounded: {msg}");
        assert!(
            !msg.contains(secret),
            "secret leaked in invalid_state_root message: {msg}"
        );

        let status_err = client
            .call_tool_err("status", json!({ "state_dir": bad_state }))
            .await;
        assert_eq!(
            status_err["code"], "invalid_state_root",
            "expected invalid_state_root for status(state_dir={bad_state:?}), got {status_err}"
        );
    }
    client.shutdown().await;

    // Env-level `ANVIL_RS_STATE_DIR` pointing at legacy `.anvil` fails closed identically.
    let mut env_bad_state = env.clone();
    env_bad_state.insert(
        "ANVIL_RS_STATE_DIR".to_owned(),
        legacy_dot_anvil.display().to_string(),
    );
    let mut client_bad_state = LiveMcpClient::spawn(
        McpServerConfig {
            project_root: Some(repo.clone()),
            ..McpServerConfig::default()
        },
        env_bad_state,
    )
    .await;
    let env_state_err = client_bad_state.call_tool_err("parse_prd", json!({})).await;
    assert_eq!(env_state_err["code"], "invalid_state_root");
    client_bad_state.shutdown().await;

    // Invalid `ANVIL_RS_HOME` fails closed even when local state is requested.
    for bad_rs_home in [
        home.join(".anvil").display().to_string(),
        "relative/rust-home".to_owned(),
        "/".to_owned(),
    ] {
        let mut env_bad_home = env.clone();
        env_bad_home.insert("ANVIL_RS_HOME".to_owned(), bad_rs_home.clone());
        env_bad_home.insert("ANVIL_STATE_LAYOUT".into(), "local".into());
        let mut client_bad_home = LiveMcpClient::spawn(
            McpServerConfig {
                project_root: Some(repo.clone()),
                ..McpServerConfig::default()
            },
            env_bad_home,
        )
        .await;
        let err = client_bad_home.call_tool_err("parse_prd", json!({})).await;
        assert_eq!(
            err["code"], "invalid_state_root",
            "expected invalid_state_root for ANVIL_RS_HOME={bad_rs_home:?}, got {err}"
        );
        client_bad_home.shutdown().await;
    }

    // Zero filesystem mutations anywhere in fixture tree.
    assert_eq!(
        collect_tree_hashes(tmp.path()),
        fixtures_before,
        "failed legacy overrides must not mutate any fixture files"
    );
}

#[tokio::test]
async fn mcp_packet_context_is_complete_scoped_and_fails_closed_before_writing() {
    let (_tmp, home, repo, env) = make_repo_and_home();
    let mut client = LiveMcpClient::spawn(
        McpServerConfig {
            project_root: Some(repo.clone()),
            ..McpServerConfig::default()
        },
        env,
    )
    .await;
    let state_dir = init_fixture(&repo, &home);
    let source = repo.join("source.md");
    let lean = SAMPLE_PRD_SIMPLE
        .replace("## Non-Goals\n\n- None.\n", "")
        .replace("src/other.rs", "tests/other.rs")
        .replace(
            "## Requirements\n",
            "## Requirements\n- R002: Other feature.\n",
        );
    fs::write(&source, &lean).unwrap();
    let parse_args = json!({"prd":"feature-x", "file":source});
    let parsed = client.call_ok("parse_prd", parse_args.clone()).await;
    let managed = Path::new(parsed["managed_prd_path"].as_str().unwrap());
    prepare_tasks(&state_dir, false);
    let tool = "get_packet";
    let packet_args = json!({"task_id":"feature-x:T001","write_to_packets_dir":true});
    let initial = client.call_ok(tool, packet_args.clone()).await;
    let written = Path::new(initial["written_path"].as_str().unwrap());
    let baseline = &initial["packet"];
    assert_eq!(baseline["constraints"], json!([]));
    assert_eq!(baseline["decisions"], json!([]));
    assert_eq!(baseline["packet_context_bytes"], 0);
    assert_eq!(
        baseline["required_proofs"][0]["command"],
        "test -f README.md && echo verified-t001"
    );
    assert_eq!(baseline["assumptions"][0]["id"], "A001");
    assert_eq!(baseline["claims"][0]["id"], "result_ok");

    let non_goal = "Replicate data\n  to a remote service.";
    let decision = "D007: Permit access only\n  to the owner.";
    let tree = format!(
        "~~~text\nroot/\n{}    leaf\n~~~\n[layout](https://example.test/view.svg)\n",
        "  branch/\n".repeat(1_000)
    );
    let rich = format!(
        "{lean}\n## Non-Goals\n- {non_goal}\n## Decisions\n- {decision}\n\
         ## Architecture & Technical Constraints\nKeep changes local.\n\
         ### Storage\n**Requirements:** R001\n{tree}\
         ### Other\n**Requirements:** R002\nUnrelated rule.\n\
         ## Edge Cases & Failure Modes\n### Recovery\n**Required:** true\nKeep backups.\n\
         ## Problem Statement\npassword=optional_fixture\n~~~text\n{}\n~~~\n### Detail\n{}\n",
        "oversized".repeat(1_024),
        "🌍".repeat(3_000)
    );
    fs::write(&source, rich).unwrap();
    let mut latest = client
        .call_ok(
            "parse_prd",
            json!({
                "prd": "feature-x",
                "file": source,
                "expected_revision": parsed["revision"],
                "expected_digest": parsed["source_sha256"],
            }),
        )
        .await;
    let approve_latest = || {
        let store = Store::open(&state_dir).unwrap();
        let pid = anvil_core::PrdId::new("PRD-feature-x").unwrap();
        let auth = ApprovalAuthority::human_confirmed(ActorId::new("human:owner").unwrap());
        store
            .transition_prd(
                &pid,
                anvil_core::PrdStatus::Reviewed,
                None,
                None,
                ActorId::new("human:owner").unwrap(),
                Timestamp::now(),
            )
            .unwrap();
        store
            .transition_prd(
                &pid,
                anvil_core::PrdStatus::Approved,
                None,
                Some(&auth),
                ActorId::new("human:owner").unwrap(),
                Timestamp::now(),
            )
            .unwrap();
    };
    approve_latest();
    let limit = 2048;
    for task_id in ["feature-x:T001", "feature-x:T002"] {
        let response = client
            .call_raw(tool, json!({"task_id":task_id,"write_to_packets_dir":true}))
            .await;
        let result = &response["result"];
        let envelope = &result["structuredContent"];
        assert_eq!(result["isError"], false, "{}", envelope["error"]);
        assert_eq!(
            &serde_json::from_str::<Value>(result["content"][0]["text"].as_str().unwrap()).unwrap(),
            envelope
        );
        let data = &envelope["data"];
        let packet = &data["packet"];
        let markdown = data["markdown"].as_str().unwrap();
        assert_eq!(
            markdown,
            fs::read_to_string(data["written_path"].as_str().unwrap()).unwrap()
        );
        assert_eq!(packet["variant"], "lightweight");
        for view in [data, packet] {
            for key in ["scores", "review_tier", "risk_ceiling", "governor"] {
                assert!(view.get(key).is_none(), "unexpected {key}: {view}");
            }
        }
        assert_eq!(packet["decisions"][0]["decision"], decision);
        assert!(markdown.contains(decision));
        for text in [non_goal, "Keep changes local.", &tree, "Keep backups."] {
            assert!(markdown.contains(text));
            assert!(
                packet["constraints"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|c| c.as_str().unwrap().contains(text))
            );
        }
        let optional = packet["optional_context"].as_str().unwrap();
        assert!(optional.contains("[REDACTED]") && optional.contains('🌍'));
        assert!(optional.ends_with("(+2 optional items omitted)"));
        assert!(optional.len() <= limit && optional.len() > limit - 8);
        assert_eq!(packet["omitted_optional_items"], 2);
        assert_eq!(packet["optional_context_bytes"], optional.len());
        let mandatory = packet["mandatory_context_bytes"].as_u64().unwrap();
        assert!(mandatory > 8192);
        assert_eq!(
            packet["packet_context_bytes"],
            mandatory + optional.len() as u64
        );
        for phrase in ["optional_fixture", "oversized", "Unrelated rule."] {
            assert!(!response.to_string().contains(phrase));
        }
        if task_id == "feature-x:T001" {
            for key in [
                "description",
                "assumptions",
                "verification",
                "required_proofs",
                "claims",
                "artifact_assertions",
            ] {
                assert_eq!(packet[key], baseline[key]);
            }
        }
    }

    let previous = fs::read(written).unwrap();
    // R004: editing, corrupting, or deleting the editable file on disk leaves approved packet intact.
    for mutation in [Some(lean.as_str()), Some("malformed PRD"), None] {
        match mutation {
            Some(content) => fs::write(managed, content).unwrap(),
            None => fs::remove_file(managed).unwrap(),
        }
        let still_ok = client.call_ok(tool, packet_args.clone()).await;
        assert_eq!(still_ok["markdown"].as_str().unwrap().as_bytes(), previous);
    }

    let assert_refused = |response: Value| {
        let envelope = &response["result"]["structuredContent"];
        assert_eq!(response["result"]["isError"], true);
        assert!(
            matches!(
                envelope["error"]["code"].as_str(),
                Some("packet_error" | "invalid_input")
            ),
            "unexpected error code: {envelope}"
        );
        assert!(envelope.get("data").is_none());
        assert!(!response.to_string().contains("unsafe_fixture"));
        assert_eq!(fs::read(written).unwrap(), previous);
    };
    for invalid in [
        format!("{lean}\n## Non-Goals\n- Send data\n  password=unsafe_fixture\n"),
        lean.replace("Verification runs offline.", "Use password=unsafe_fixture"),
    ] {
        fs::write(&source, invalid).unwrap();
        latest = client
            .call_ok(
                "parse_prd",
                json!({
                    "prd": "feature-x",
                    "file": source,
                    "expected_revision": latest["revision"],
                    "expected_digest": latest["source_sha256"],
                }),
            )
            .await;
        approve_latest();
        assert_refused(client.call_raw(tool, packet_args.clone()).await);
    }

    // The escaped text and structured payload fit individually and together.
    // Adding the actual JSON-RPC ID pushes the full line over the stdio bound.
    let large = format!("{lean}\n## Non-Goals\n- {}\n", "\"".repeat(1_350_000));
    fs::write(&source, large).unwrap();
    let _ = client
        .call_ok(
            "parse_prd",
            json!({
                "prd": "feature-x",
                "file": source,
                "expected_revision": latest["revision"],
                "expected_digest": latest["source_sha256"],
            }),
        )
        .await;
    approve_latest();
    client
        .send_line(&json!({
            "jsonrpc": "2.0", "id": "a".repeat(640_000), "method": "tools/call",
            "params": {"name": tool, "arguments": packet_args}
        }))
        .await;
    let oversized = client.recv_line().await;
    assert_eq!(
        oversized["result"]["structuredContent"]["error"]["message"],
        anvil_core::PacketError::DeliveryLimit.to_string()
    );
    assert_refused(oversized);
    client.shutdown().await;
}

#[tokio::test]
async fn task_and_prd_reads_preserve_historical_v2_schema_and_report_invalid_claims() {
    let (_tmp, home, repo, mut env) = make_repo_and_home();
    let state_dir = init_fixture(&repo, &home);
    env.insert("ANVIL_ACTOR".to_owned(), "builder-mcp".to_owned());
    let source = repo.join("draft.md");
    fs::write(&source, SAMPLE_PRD_V1).unwrap();
    let mut client = LiveMcpClient::spawn(
        McpServerConfig {
            project_root: Some(repo),
            ..Default::default()
        },
        env,
    )
    .await;
    client.call_ok("parse_prd", json!({"file":source})).await;
    prepare_tasks(&state_dir, false);
    let task_args = json!({"task_id":"T001"});
    let claimed = client.call_ok("claim", task_args.clone()).await;

    // Simulate an older v2 projection. Opening a writable store would add this column.
    let projection = anvil_store::open_connection(&state_dir.join("state.db"), false).unwrap();
    projection
        .execute_batch("ALTER TABLE claims DROP COLUMN git_context_json")
        .unwrap();
    let shown = client.call_ok("show_prd", json!({})).await;
    assert_eq!(shown["is_approval_current"], true);
    let listed = client.call_ok("list_tasks", json!({"prd":"default"})).await;
    assert_eq!(listed["total"], 2);
    let task = client.call_ok("get_task", task_args.clone()).await;
    assert_eq!(
        task["active_claim"]["claim_id"],
        claimed["claim"]["claim_id"]
    );
    let migrated: bool = projection
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('claims') WHERE name='git_context_json')",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(!migrated);

    projection
        .execute_batch("UPDATE claims SET conflict_files_json = 'invalid'")
        .unwrap();
    let error = client.call_tool_err("get_task", task_args).await;
    assert_eq!(error["code"], "store_error");
    client.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn native_rust_home_never_redirects_catalog_enrollment_to_user_home() {
    #[cfg(not(target_os = "macos"))]
    use std::os::unix::ffi::OsStrExt;

    let scratch = non_temp_mcp_scratch();
    let repo = scratch.path().join("project");
    let home = scratch.path().join("home");
    // macOS APFS rejects invalid UTF-8 filenames (EILSEQ); use a non-ASCII UTF-8
    // directory name on macOS while keeping raw non-UTF-8 bytes on other Unixes.
    #[cfg(target_os = "macos")]
    let rust_home = scratch.path().join("native-home-\u{00e9}");
    #[cfg(not(target_os = "macos"))]
    let rust_home = scratch
        .path()
        .join(std::ffi::OsStr::from_bytes(b"native-\xff"));
    for path in [&repo, &home, &rust_home] {
        fs::create_dir(path).unwrap();
    }
    init_workspace(
        &repo,
        &rust_home,
        StateLayout::Local,
        EvidenceGatePolicy::default(),
    );
    fs::write(repo.join("prd.md"), SAMPLE_PRD_SIMPLE).unwrap();
    let server = AnvilMcpServer::new_with_os_env(
        McpServerConfig {
            project_root: Some(repo),
            ..Default::default()
        },
        |key| match key {
            "HOME" => Some(home.clone().into_os_string()),
            "ANVIL_RS_HOME" => Some(rust_home.clone().into_os_string()),
            "ANVIL_STATE_LAYOUT" => Some("local".into()),
            _ => None,
        },
    );
    let mut client = LiveMcpClient::connect(server).await;
    client.call_ok("parse_prd", json!({})).await;
    assert!(!home.join(".anvil-rs").exists());
    assert!(rust_home.join("serve-catalog.json").is_file());
    client.shutdown().await;
}

#[test]
fn replay_of_pre_origin_plans_does_not_drop_missing_artifact_checks() {
    use anvil_store::ParsedPrdSyncMetadata;
    let (_tmp, home, repo, _) = make_repo_and_home();
    let state = init_fixture(&repo, &home);
    let id = anvil_core::PrdId::new("PRD-default").unwrap();
    let sync = |store: &Store, source: &str| {
        let parsed = anvil_core::parse_prd(source).unwrap();
        store
            .sync_prd_bytes(
                id.clone(),
                source.as_bytes(),
                ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
                fixture_actor(),
                Timestamp::now(),
            )
            .unwrap();
        parsed
    };
    let store = Store::open(&state).unwrap();
    let original = sync(&store, SAMPLE_PRD_SIMPLE);
    assert!(!original.tasks[0].artifact_assertions.is_empty());
    prepare_tasks(&state, false);

    let manual_id = TaskId::new("T004").unwrap();
    store
        .create_task(
            anvil_store::CreateTaskInput {
                task_id: manual_id.clone(),
                prd_id: id.clone(),
                title: "Additional manual check".into(),
                acceptance_criteria: vec!["reports success".into()],
                conflict_files: vec![],
                conflict_groups: vec![],
                depends_on: vec![],
                verification_contract: anvil_core::VerificationContract {
                    required_commands: vec!["printf ok".into()],
                    ..Default::default()
                },
            },
            fixture_actor(),
            Timestamp::now(),
        )
        .unwrap();

    // Recreate the pre-origin fixture in a separate empty store. Recompute the
    // hash chain and require canonical replay without touching the source log.
    let replay = tempfile::tempdir().unwrap();
    let mut log = Vec::new();
    let mut parent = None;
    for line in fs::read_to_string(store.events_log_path()).unwrap().lines() {
        let mut old: anvil_core::Event = serde_json::from_str(line).unwrap();
        if let anvil_core::EventPayload::TaskCreated(data) = &mut old.payload {
            let expected = if data.task_id == manual_id {
                anvil_core::TaskOrigin::Manual
            } else {
                anvil_core::TaskOrigin::Planned
            };
            assert_eq!(data.origin.take(), Some(expected));
        }
        let event =
            anvil_core::Event::new(old.seq, parent, old.timestamp, old.actor, old.payload).unwrap();
        let bytes = anvil_core::canonical_json_bytes(&event).unwrap();
        let encoded: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(encoded["payload"]["data"].get("origin").is_none());
        log.extend(bytes);
        log.push(b'\n');
        parent = Some(event.id);
    }
    fs::write(replay.path().join("events.jsonl"), log).unwrap();
    let (restored, _) = Store::replay_from_empty(replay.path()).unwrap();
    let task = restored.get_task(&TaskId::new("T001").unwrap()).unwrap();
    restored
        .inspect_evidence_source(&task, Some(&original))
        .unwrap();
    let manual = restored.get_task(&manual_id).unwrap();
    restored
        .inspect_evidence_source(&manual, Some(&original))
        .unwrap();
    let revised = sync(&restored, &SAMPLE_PRD_SIMPLE.replace("T001:", "T003:"));
    prepare_tasks(replay.path(), false);
    let result = restored.inspect_evidence_source(&task, Some(&revised));
    assert!(
        matches!(
            result,
            Err(anvil_store::StoreError::Transition(
                anvil_core::TransitionError::OwningPrdLineageMismatch { .. }
            ))
        ),
        "{result:?}"
    );
}

#[tokio::test]
async fn gap_surface_6_add_task_exposes_checked_unplanned_work_in_every_task_view() {
    let (_tmp, home, repo, env) = make_repo_and_home();
    let state = init_fixture(&repo, &home);
    let mut client = LiveMcpClient::spawn(
        McpServerConfig {
            project_root: Some(repo.clone()),
            ..Default::default()
        },
        env,
    )
    .await;
    let tools = client.list_tools().await;
    assert!(
        tools.iter().any(|tool| tool["name"] == "add_task"),
        "missing add_task"
    );
    assert_eq!(tools.len(), 12);
    for invalid in [
        json!({"title":"No check"}),
        json!({"title":"Duplicate","check":"cargo test","task_id":"T001"}),
        json!({"title":"Scoped","check":"cargo test","prd":"small"}),
        json!({"title":"Bad claim","check":"cargo test","claim":"true"}),
        json!({"title":"Bad paths","check":"cargo test","files":"src"}),
    ] {
        let response = client.call_raw("add_task", invalid).await;
        assert_eq!(response["result"]["isError"], true, "{response}");
    }
    assert_eq!(Store::open(&state).unwrap().status().unwrap().task_count, 0);
    std::fs::write(repo.join("expected.txt"), "fixture").unwrap();
    let check = "test -f expected.txt";
    let added = client
        .call_ok(
            "add_task",
            json!({"title":"Check root","check":check,"claim":true,"actor":"builder"}),
        )
        .await;
    let id = &added["task_id"];
    assert_eq!(id, "small:T001");
    assert_eq!(added["unplanned"], true);
    assert_eq!(added["claim"]["task_id"], *id);
    assert_eq!(added["claim"]["holder"], "builder");
    assert!(added["overlap_warning"].is_string());
    assert!(added["claim"].get("git_context").is_none());
    let status = client.call_ok("status", json!({})).await;
    assert_eq!(status["unplanned_count"], 1);
    assert_eq!(status["prds"], json!([]));
    for full in [false, true] {
        let list = client.call_ok("list_tasks", json!({"full":full})).await;
        assert_eq!(list["tasks"][0]["unplanned"], true);
        let shown = client
            .call_ok("get_task", json!({"task_id":id,"full":full}))
            .await;
        assert_eq!(shown["task"]["unplanned"], true);
    }
    let packet = client.call_ok("get_packet", json!({"task_id":id})).await;
    assert_eq!(packet["unplanned"], true);
    assert_eq!(packet["packet"]["unplanned"], true);
    assert!(packet["markdown"].as_str().unwrap().contains("[unplanned]"));
    assert!(packet["markdown"].as_str().unwrap().contains(check));
    #[cfg(unix)]
    {
        let submitted = client
            .call_ok(
                "submit",
                json!({"task_id":id, "commands":[check],"actor":"builder"}),
            )
            .await;
        assert_eq!(submitted["status"], "needs_review");
    }
    client.shutdown().await;
}

#[tokio::test]
async fn add_task_does_not_grant_approval_to_a_managed_prd_named_small() {
    let (_tmp, home, repo, env) = make_repo_and_home();
    let state = init_fixture(&repo, &home);
    let source = repo.join("prd.md");
    let mut client = LiveMcpClient::spawn(
        McpServerConfig {
            project_root: Some(repo),
            ..Default::default()
        },
        env,
    )
    .await;
    fs::write(&source, SAMPLE_PRD_SIMPLE).unwrap();
    let parse = json!({"id":"small","file":source});
    let parsed_small = client.call_ok("parse_prd", parse.clone()).await;
    prepare_tasks(&state, false);
    let missing = client
        .call_tool_err("get_task", json!({"task_id":"small:T001"}))
        .await;
    assert_eq!(missing["code"], "not_found");
    let added = client
        .call_ok(
            "add_task",
            json!({"title":"Small change","check":"cargo test"}),
        )
        .await;
    fs::write(
        &source,
        SAMPLE_PRD_SIMPLE.replace("Failing and passing evidence", "New contract"),
    )
    .unwrap();
    client
        .call_ok(
            "parse_prd",
            json!({
                "id": "small",
                "file": source,
                "expected_revision": parsed_small["revision"],
                "expected_digest": parsed_small["source_sha256"],
            }),
        )
        .await;
    let refused = client
        .call_tool_err("claim", json!({"task_id":"T001","prd":"small"}))
        .await;
    assert_eq!(refused["code"], "prd_not_approved", "{refused}");
    let planned = client
        .call_ok("get_task", json!({"task_id":"T001","prd":"small"}))
        .await;
    assert_eq!(planned["task"]["task_id"], "PRD-small:T001");
    let acquired = client
        .call_ok("claim", json!({"task_id":added["task_id"]}))
        .await;
    assert_eq!(acquired["claim"]["task_id"], "small:T001");
    assert_eq!(acquired["unplanned"], true);
    client.shutdown().await;
}

#[tokio::test]
async fn t103_mcp_task_writes_preserve_d001_prose_and_reject_secret_literals() {
    let scratch = tempfile::tempdir().unwrap();
    let repo = scratch.path().join("repo");
    let home = scratch.path().join("home");
    fs::create_dir_all(&repo).unwrap();
    fs::create_dir_all(&home).unwrap();
    let state_dir = init_fixture(&repo, &home);

    let mut env = BTreeMap::new();
    env.insert("HOME".to_owned(), home.display().to_string());
    env.insert("ANVIL_ACTOR".to_owned(), "mcp-d001".to_owned());

    let mut client = LiveMcpClient::spawn(
        McpServerConfig {
            project_root: Some(repo),
            ..Default::default()
        },
        env,
    )
    .await;

    // 1. Allowed D001 prose/flags/URLs persist verbatim and read back unchanged.
    let allowed_title = "Auth policy: enforce --token-env ANTHROPIC_API_KEY (Token limit: 4096; ssh://git@example.test/org/repo.git)";
    let added = client
        .call_ok(
            "add_task",
            json!({
                "title": allowed_title,
                "check": "cargo test"
            }),
        )
        .await;
    let task_id = added["task_id"].as_str().unwrap();
    let fetched = client
        .call_ok("get_task", json!({ "task_id": task_id }))
        .await;
    assert_eq!(fetched["task"]["title"], allowed_title);

    // 1b. End-to-end PRD + packet readback via MCP (`parse_prd` -> `get_packet`) preserves
    //     D001 prose/flags (`--token-env ANVIL_SERVER_TOKEN`, `password: hashed before storage`)
    //     in Architecture constraints, tasks, and verification commands without redaction.
    let prd_md = "\
# MCP D001 Packet PRD

## Summary

Auth policy: reject unauthenticated requests and enforce Token limit: 4096.

## Goals

- Keep packet constraints and commands intact over MCP.

## Requirements

- R001: Preserve `--token-env ANVIL_SERVER_TOKEN` and `password: hashed before storage`.

## Architecture & Technical Constraints

- Pass `--token-env ANVIL_SERVER_TOKEN` in CLI verification.
- Enforce `password: hashed before storage` across all auth handlers.

## Open Questions

- Should max_tokens=4096 remain the default when --token-env ANVIL_SERVER_TOKEN is set?

## Features

### F001: Auth Contract

**Requirements:** R001

## Tasks

### T001: Enforce --token-env ANVIL_SERVER_TOKEN

**Feature:** F001
**Priority:** high
**Type:** feature
**Likely files:** src/auth.rs
**Claims:** auth_policy (behavioral_validation: password: hashed before storage)

Token limit: 4096; password: hashed before storage.

**Acceptance criteria:**

- When max_tokens=4096, return structured response.

**Artifact assertions:**

```yaml
- artifact: artifacts/auth.json
  claim: auth_policy
  assertions:
    - path: flag
      op: equals
      value: \"--token-env ANVIL_SERVER_TOKEN\"
    - path: output
      op: equals
      value: \"ok\"
```

**Verification:**

- `test -f artifacts/auth.json && printf 'ok'`
";
    let prd_path = scratch.path().join("repo").join("prd.md");
    fs::write(&prd_path, prd_md).unwrap();
    client
        .call_ok(
            "parse_prd",
            json!({ "file": prd_path.display().to_string() }),
        )
        .await;
    prepare_tasks(&state_dir, false);
    let packet = client
        .call_ok("get_packet", json!({ "task_id": "T001", "prd": "default" }))
        .await;
    let packet_json_str = packet["packet"].to_string();
    assert!(
        packet_json_str.contains("--token-env ANVIL_SERVER_TOKEN"),
        "get_packet.packet must preserve -env flag: {packet_json_str}"
    );
    assert!(
        packet_json_str.contains("password: hashed before storage"),
        "get_packet.packet must preserve prose colon in constraints and claims.subject: {packet_json_str}"
    );
    assert_eq!(
        packet["packet"]["claims"][0]["subject"],
        "password: hashed before storage"
    );
    assert_eq!(
        packet["packet"]["artifact_assertions"][0]["assertions"][0]["value"]["value"],
        "--token-env ANVIL_SERVER_TOKEN"
    );
    assert!(
        !packet_json_str.contains("[REDACTED]"),
        "get_packet.packet must not over-redact allowed D001 prose/commands: {packet_json_str}"
    );
    let packet_md = packet["markdown"].as_str().unwrap();
    assert!(
        packet_md.contains("--token-env ANVIL_SERVER_TOKEN")
            && packet_md.contains("password: hashed before storage"),
        "get_packet.markdown must preserve D001 constraints: {packet_md}"
    );
    let shown_prd = client
        .call_ok("show_prd", json!({ "prd": "default" }))
        .await;
    let shown_prd_str = shown_prd.to_string();
    assert!(
        shown_prd_str.contains("--token-env ANVIL_SERVER_TOKEN"),
        "show_prd must preserve -env flag: {shown_prd_str}"
    );
    assert!(
        shown_prd_str.contains("password: hashed before storage"),
        "show_prd must preserve prose colon: {shown_prd_str}"
    );
    assert!(
        shown_prd["open_decisions"][0]["context_paragraph"]
            .as_str()
            .unwrap_or("")
            .contains("max_tokens=4096"),
        "show_prd open_decisions.context_paragraph must preserve allowed D001 text: {shown_prd_str}"
    );
    assert!(
        !shown_prd_str.contains("[REDACTED]"),
        "show_prd must not over-redact allowed D001 prose: {shown_prd_str}"
    );

    // 1c. Untrusted on-disk artifact observations returned by `submit` MUST keep broad
    //     `redact_text` scrubbing on `observed.value` even though `get_packet` preserves
    //     stored `artifact_assertions[].assertions[].value`.
    let artifacts_dir = scratch.path().join("repo").join("artifacts");
    fs::create_dir_all(&artifacts_dir).unwrap();
    fs::write(
        artifacts_dir.join("auth.json"),
        json!({
            "flag": "--token-env ANVIL_SERVER_TOKEN",
            "output": "api_key: my-real-secret; password: hunter2"
        })
        .to_string(),
    )
    .unwrap();
    client
        .call_ok("claim", json!({ "task_id": "T001", "prd": "default" }))
        .await;
    let submitted = client
        .call_ok(
            "submit",
            json!({
                "task_id": "T001",
                "prd": "default",
                "commands": ["test -f artifacts/auth.json && printf 'ok'"],
                "files_changed": ["src/auth.rs"]
            }),
        )
        .await;
    let submitted_str = submitted.to_string();
    assert!(
        !submitted_str.contains("my-real-secret") && !submitted_str.contains("hunter2"),
        "submit must broadly redact colon-delimited secrets in observed artifact values: {submitted_str}"
    );
    assert!(
        submitted_str.contains("[REDACTED]"),
        "submit must redact observed artifact value to [REDACTED]: {submitted_str}"
    );

    // 2. Disallowed literals fail closed without echoing the secret or appending events.
    let events_before = fs::read(state_dir.join("events.jsonl")).unwrap();
    for secret in [
        "token=12345678",
        "access_token=12345678",
        "Basic dXNlcjpwYXNz",
        "[REDACTED]ghp_0123456789abcdef0123456789abcdef0123",
        "-----BEGIN PRIVATE KEY-----",
    ] {
        let err = client
            .call_tool_err(
                "add_task",
                json!({
                    "title": format!("Leaked {secret}"),
                    "check": "cargo test"
                }),
            )
            .await;
        let err_str = err.to_string();
        assert!(
            !err_str.contains(secret),
            "MCP error must never echo secret `{secret}`: {err_str}"
        );
    }
    assert_eq!(
        fs::read(state_dir.join("events.jsonl")).unwrap(),
        events_before,
        "rejected MCP task writes must append zero events"
    );

    client.shutdown().await;
}

#[test]
fn t105_mcp_serve_catalog_shares_core_label_policy_and_rejects_partial_writes() {
    use anvil_core::validate_workspace_label;
    use anvil_mcp::serve_catalog::{
        CatalogWorkspaceEntry, CatalogWorkspaceSource, SERVE_CATALOG_SCHEMA_V2, ServeCatalogFile,
        load_serve_catalog, save_serve_catalog,
    };

    let tmp = tempfile::tempdir().unwrap();
    let catalog_path = tmp.path().join("serve-catalog.json");
    let repo_root = tmp.path().join("repo-valid");
    let state_dir = repo_root.join(".anvil-rs");
    fs::create_dir_all(&state_dir).unwrap();

    let valid_entry = |label: &str| CatalogWorkspaceEntry {
        id: "a".repeat(24),
        label: label.to_owned(),
        project_id: "proj-valid".to_owned(),
        repo_root: repo_root.clone(),
        state_dir: state_dir.clone(),
        native_writer: true,
        source: CatalogWorkspaceSource::Config,
        opened_at: None,
    };

    let initial = ServeCatalogFile {
        schema_version: SERVE_CATALOG_SCHEMA_V2,
        port: None,
        allowed_https_origins: Vec::new(),
        repositories: vec![valid_entry("Valid Repo")],
        remote_hosts: Vec::new(),
    };
    save_serve_catalog(&catalog_path, &initial).unwrap();
    let initial_bytes = fs::read(&catalog_path).unwrap();

    let label_table = [
        "Valid Repo",
        "Payments: Core Service",
        "repo\u{061C}bidi",
        "repo\u{202E}rlo",
        "repo\x1bctrl",
        "AKIAIOSFODNN7EXAMPLE",
        "ghp_0123456789abcdef0123456789abcdef0123",
        "   ",
    ];
    for label in label_table {
        let core_ok = validate_workspace_label(label).is_ok();
        let candidate = ServeCatalogFile {
            schema_version: SERVE_CATALOG_SCHEMA_V2,
            port: None,
            allowed_https_origins: Vec::new(),
            repositories: vec![valid_entry(label)],
            remote_hosts: Vec::new(),
        };
        let mcp_res = save_serve_catalog(&catalog_path, &candidate);
        assert_eq!(
            mcp_res.is_ok(),
            core_ok,
            "MCP catalog decision diverged from core for label {label:?}"
        );
    }

    save_serve_catalog(&catalog_path, &initial).unwrap();
    let bad = ServeCatalogFile {
        schema_version: SERVE_CATALOG_SCHEMA_V2,
        port: None,
        allowed_https_origins: Vec::new(),
        repositories: vec![valid_entry("bad\u{061C}label")],
        remote_hosts: Vec::new(),
    };
    assert!(save_serve_catalog(&catalog_path, &bad).is_err());
    assert_eq!(fs::read(&catalog_path).unwrap(), initial_bytes);
    assert_eq!(
        load_serve_catalog(&catalog_path)
            .unwrap()
            .repositories
            .len(),
        1
    );
}

#[tokio::test]
async fn t103_mcp_notices_enforce_caller_authorization_clear_stale_and_survive_corrupted_store() {
    let (_tmp, home, repo, env) = make_repo_and_home();
    let state_dir = init_workspace(
        &repo,
        &home.join(".anvil-rs"),
        StateLayout::Home,
        EvidenceGatePolicy::default(),
    );

    let now = Timestamp::now();
    anvil_core::record_notice(
        &state_dir,
        anvil_core::NoticeInput {
            kind: anvil_core::NoticeKind::OneTimeEvent,
            code: "hook_post_edit_skipped".to_owned(),
            loss: "edit progress heartbeat skipped while store busy".to_owned(),
            next_command: "anvil-rs status".to_owned(),
            source: "hook:post-edit".to_owned(),
            audience: Some("alice".to_owned()),
        },
        now,
    )
    .unwrap();
    anvil_core::record_notice(
        &state_dir,
        anvil_core::NoticeInput {
            kind: anvil_core::NoticeKind::LastingFault,
            code: "store_degraded".to_owned(),
            loss: "state.db requires recovery".to_owned(),
            next_command: "anvil-rs replay".to_owned(),
            source: "store".to_owned(),
            audience: None,
        },
        now,
    )
    .unwrap();

    // 1. Bob runs first: receives project-wide notice, NEVER alice's targeted notice.
    let mut bob_client = LiveMcpClient::spawn(
        McpServerConfig {
            project_root: Some(repo.clone()),
            actor: Some("bob".to_owned()),
            ..McpServerConfig::default()
        },
        env.clone(),
    )
    .await;
    let bob_list = bob_client.call_ok("list_tasks", json!({})).await;
    let bob_notices = bob_list["notices"].as_array().unwrap();
    assert!(
        bob_notices.iter().any(|n| n["code"] == "store_degraded"),
        "bob should receive project-wide notice: {bob_list}"
    );
    assert!(
        !bob_notices
            .iter()
            .any(|n| n["code"] == "hook_post_edit_skipped"),
        "bob must NEVER receive alice's targeted notice: {bob_list}"
    );
    bob_client.shutdown().await;

    // 2. Alice runs next: targeted notice is still intact and delivered ONCE to alice.
    let mut alice_client = LiveMcpClient::spawn(
        McpServerConfig {
            project_root: Some(repo.clone()),
            actor: Some("alice".to_owned()),
            ..McpServerConfig::default()
        },
        env.clone(),
    )
    .await;
    let alice_list = alice_client.call_ok("list_tasks", json!({})).await;
    let alice_notices = alice_list["notices"].as_array().unwrap();
    assert!(
        alice_notices
            .iter()
            .any(|n| n["code"] == "hook_post_edit_skipped"),
        "alice must receive her targeted notice once: {alice_list}"
    );

    // Subsequent status for alice does not repeat the delivered one-time notice, while keeping
    // the open lasting fault until cleared.
    let alice_status_1 = alice_client.call_ok("status", json!({})).await;
    let status_notices_1 = alice_status_1["notices"].as_array().unwrap();
    assert_eq!(status_notices_1.len(), 1);
    assert_eq!(status_notices_1[0]["code"], "store_degraded");

    // 3. Clearing the lasting fault removes it cleanly from open `status`.
    anvil_core::clear_lasting_notices(&state_dir, "store_degraded", None).unwrap();
    let alice_status_2 = alice_client.call_ok("status", json!({})).await;
    assert_eq!(alice_status_2["open_notice_count"], 0);
    assert_eq!(alice_status_2["notices"].as_array().unwrap().len(), 0);

    // 4. Corrupted/offline store: MCP still reads notices.jsonl and surfaces ONLY the caller's
    // saved notice + next recovery command, never leaking another actor's targeted notice!
    anvil_core::record_notice(
        &state_dir,
        anvil_core::NoticeInput {
            kind: anvil_core::NoticeKind::LastingFault,
            code: "db_corrupt".to_owned(),
            loss: "state.db is unreadable".to_owned(),
            next_command: "anvil-rs doctor".to_owned(),
            source: "store".to_owned(),
            audience: None,
        },
        now,
    )
    .unwrap();
    anvil_core::record_notice(
        &state_dir,
        anvil_core::NoticeInput {
            kind: anvil_core::NoticeKind::OneTimeEvent,
            code: "bob_private_alert".to_owned(),
            loss: "bob private event".to_owned(),
            next_command: "anvil-rs status".to_owned(),
            source: "hook".to_owned(),
            audience: Some("bob".to_owned()),
        },
        now,
    )
    .unwrap();
    fs::write(state_dir.join("state.db"), b"not-a-valid-sqlite-header").unwrap();

    let err_payload = alice_client.call_tool_err("status", json!({})).await;
    let err_notices = err_payload["notices"].as_array().unwrap();
    assert!(
        err_notices.iter().any(|n| n["code"] == "db_corrupt"),
        "offline/corrupt store MCP error must surface saved notices: {err_payload}"
    );
    assert!(
        !err_notices.iter().any(|n| n["code"] == "bob_private_alert"),
        "offline/corrupt store MCP error must never leak bob's targeted notice: {err_payload}"
    );
    assert_eq!(err_payload["next_command"], "anvil-rs doctor");
    alice_client.shutdown().await;
}

#[tokio::test]
async fn t103_f1_f3_multi_prd_unreadable_clearing_and_show_prd_notice_delivery() {
    let (_tmp, home, repo, env) = make_repo_and_home();
    let state_dir = init_workspace(
        &repo,
        &home.join(".anvil-rs"),
        StateLayout::Home,
        EvidenceGatePolicy::default(),
    );

    let prd_a_file = repo.join("prd-a.md");
    let prd_b_file = repo.join("prd-b.md");
    fs::write(&prd_a_file, SAMPLE_PRD_V1).unwrap();
    fs::write(&prd_b_file, SAMPLE_PRD_V1).unwrap();

    let mut client = LiveMcpClient::spawn(
        McpServerConfig {
            project_root: Some(repo.clone()),
            actor: Some("alice".to_owned()),
            ..McpServerConfig::default()
        },
        env,
    )
    .await;

    let pa = client
        .call_ok(
            "parse_prd",
            json!({ "id": "alpha", "file": prd_a_file.display().to_string() }),
        )
        .await;
    let pb = client
        .call_ok(
            "parse_prd",
            json!({ "id": "beta", "file": prd_b_file.display().to_string() }),
        )
        .await;
    let managed_a = PathBuf::from(pa["managed_prd_path"].as_str().unwrap());
    let managed_b = PathBuf::from(pb["managed_prd_path"].as_str().unwrap());

    // Remove both managed PRD files -> status records `prd_unreadable` naming both.
    fs::remove_file(&managed_a).unwrap();
    fs::remove_file(&managed_b).unwrap();
    let st1 = client.call_ok("status", json!({})).await;
    assert_eq!(st1["open_notice_count"], 1);
    assert_eq!(st1["notices"][0]["code"], "prd_unreadable");

    // Re-parsing ONLY alpha must keep `prd_unreadable` open naming `PRD-beta` (`F1`).
    client
        .call_ok(
            "parse_prd",
            json!({
                "id": "alpha",
                "file": prd_a_file.display().to_string(),
                "expected_revision": pa["revision"],
                "expected_digest": pa["source_sha256"],
            }),
        )
        .await;
    let st2 = client.call_ok("status", json!({})).await;
    assert_eq!(st2["open_notice_count"], 1);
    assert_eq!(st2["notices"][0]["code"], "prd_unreadable");
    assert!(
        st2["notices"][0]["loss"]
            .as_str()
            .unwrap()
            .contains("PRD-beta"),
        "remaining unreadable PRD-beta must still be reported: {st2}"
    );

    // Re-parsing beta clears `prd_unreadable` completely.
    client
        .call_ok(
            "parse_prd",
            json!({
                "id": "beta",
                "file": prd_b_file.display().to_string(),
                "expected_revision": pb["revision"],
                "expected_digest": pb["source_sha256"],
            }),
        )
        .await;
    let st3 = client.call_ok("status", json!({})).await;
    assert_eq!(st3["open_notice_count"], 0);

    // `show_prd` delivers pending caller notices on success (`F3`).
    anvil_core::record_notice(
        &state_dir,
        anvil_core::NoticeInput {
            kind: anvil_core::NoticeKind::OneTimeEvent,
            code: "show_prd_delivery_check".to_owned(),
            loss: "one-time event pending for alice".to_owned(),
            next_command: "anvil-rs status".to_owned(),
            source: "hook:post-edit".to_owned(),
            audience: Some("alice".to_owned()),
        },
        Timestamp::now(),
    )
    .unwrap();
    let shown = client.call_ok("show_prd", json!({ "prd": "alpha" })).await;
    assert!(
        shown["notices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["code"] == "show_prd_delivery_check"),
        "show_prd must deliver pending caller notices on success: {shown}"
    );

    // Failed MCP `status` call (invalid `prd` parameter) must NOT consume pending OneTimeEvent (`F11`).
    anvil_core::record_notice(
        &state_dir,
        anvil_core::NoticeInput {
            kind: anvil_core::NoticeKind::OneTimeEvent,
            code: "survives_failed_status".to_owned(),
            loss: "must remain open if status fails validation".to_owned(),
            next_command: "anvil-rs status".to_owned(),
            source: "hook:post-edit".to_owned(),
            audience: Some("alice".to_owned()),
        },
        Timestamp::now(),
    )
    .unwrap();
    let _err = client
        .call_tool_err("status", json!({ "prd": "../invalid prd!" }))
        .await;
    let still_open = anvil_core::inspect_open_notices(&state_dir, Some("alice"), false).unwrap();
    assert!(
        still_open
            .iter()
            .any(|n| n.code == "survives_failed_status"),
        "failed MCP status must leave pending OneTimeEvent unconsumed"
    );
    let st_ok = client.call_ok("status", json!({})).await;
    assert!(
        st_ok["notices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["code"] == "survives_failed_status"),
        "subsequent valid MCP status must deliver the preserved OneTimeEvent: {st_ok}"
    );
    client.shutdown().await;
}

#[tokio::test]
async fn t104_t003_mcp_automatic_submit_background_check_only_add_check_and_unchecked_head() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    let state_dir = tmp.path().join("state");
    fs::create_dir_all(repo.join("scripts")).unwrap();

    let git = |dir: &Path, args: &[&str]| -> String {
        let out = std::process::Command::new("git")
            .current_dir(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.test")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.test")
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };

    git(&repo, &["init", "-q", "-b", "main"]);
    fs::write(repo.join("marker.txt"), "pass\n").unwrap();
    #[cfg(windows)]
    let (check_cmd, extra_cmd, slow_cmd) = (
        r"scripts\check.cmd",
        r"scripts\extra.cmd",
        r"scripts\slow.cmd",
    );
    #[cfg(not(windows))]
    let (check_cmd, extra_cmd, slow_cmd) = ("./scripts/check", "./scripts/extra", "./scripts/slow");
    #[cfg(windows)]
    {
        fs::write(
            repo.join("scripts/check.cmd"),
            "@echo off\r\nfindstr /C:\"pass\" marker.txt >nul\r\n",
        )
        .unwrap();
        fs::write(
            repo.join("scripts/extra.cmd"),
            "@echo off\r\nfindstr /C:\"extra\" extra.txt >nul\r\n",
        )
        .unwrap();
        fs::write(
            repo.join("scripts/slow.cmd"),
            "@echo off\r\nping -n 2 127.0.0.1 >nul\r\nfindstr /C:\"pass\" marker.txt >nul\r\n",
        )
        .unwrap();
        git(
            &repo,
            &[
                "add",
                "marker.txt",
                "scripts/check.cmd",
                "scripts/extra.cmd",
                "scripts/slow.cmd",
            ],
        );
    }
    #[cfg(not(windows))]
    {
        let check_script = repo.join("scripts/check");
        fs::write(
            &check_script,
            "#!/bin/sh\nset -e\ngrep -q pass marker.txt\n",
        )
        .unwrap();
        let extra_script = repo.join("scripts/extra");
        fs::write(
            &extra_script,
            "#!/bin/sh\nset -e\ngrep -q extra extra.txt\n",
        )
        .unwrap();
        let slow_script = repo.join("scripts/slow");
        fs::write(
            &slow_script,
            "#!/bin/sh\nset -e\nsleep 1\ngrep -q pass marker.txt\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for p in [&check_script, &extra_script, &slow_script] {
                let mut perms = fs::metadata(p).unwrap().permissions();
                perms.set_mode(0o755);
                fs::set_permissions(p, perms).unwrap();
            }
        }
        git(
            &repo,
            &[
                "add",
                "marker.txt",
                "scripts/check",
                "scripts/extra",
                "scripts/slow",
            ],
        );
    }
    git(&repo, &["commit", "-q", "-m", "init"]);

    Store::init(
        &state_dir,
        ProjectId::new("mcp-auto").unwrap(),
        "MCP Auto".to_owned(),
        ActorId::new("tester").unwrap(),
        Timestamp::now(),
        EvidenceGatePolicy::default(),
    )
    .unwrap();

    let mut client = LiveMcpClient::spawn(
        anvil_mcp::McpServerConfig {
            project_root: Some(repo.clone()),
            actor: Some("alice".to_owned()),
            harness_override: None,
            ..anvil_mcp::McpServerConfig::default()
        },
        BTreeMap::from([
            (
                "ANVIL_RS_STATE_DIR".to_owned(),
                state_dir.display().to_string(),
            ),
            ("ANVIL_RS_SUBMIT_WAIT_SECS".to_owned(), "0".to_owned()),
        ]),
    )
    .await;

    let added = client
        .call_ok(
            "add_task",
            json!({
                "title": "MCP auto submit",
                "check": check_cmd,
                "files": ["marker.txt"],
                "claim": true,
            }),
        )
        .await;
    let task_id = added["task_id"].as_str().unwrap().to_owned();
    let wt = PathBuf::from(added["worktree_path"].as_str().unwrap());

    // 1. Uncommitted folder rejected with dirty_paths; check_only reports results with no status change.
    fs::write(wt.join("untracked.txt"), "wip\n").unwrap();
    let err_dirty = client
        .call_tool_err(
            "submit",
            json!({ "task_id": &task_id, "cwd": wt.display().to_string() }),
        )
        .await;
    assert_eq!(err_dirty["code"], "uncommitted_changes");
    assert!(
        err_dirty["dirty_paths"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p == "untracked.txt"),
        "MCP uncommitted error must name dirty paths: {err_dirty}"
    );

    let co = client
        .call_ok(
            "submit",
            json!({
                "task_id": &task_id,
                "cwd": wt.display().to_string(),
                "check_only": true,
            }),
        )
        .await;
    assert_eq!(co["check_only"], true);
    assert_eq!(co["passed"], true);
    assert_eq!(co["status"], "claimed");

    fs::remove_file(wt.join("untracked.txt")).unwrap();

    // 2. add_check persists, get_task displays it as added, and failure blocks completion.
    let err_added = client
        .call_tool_err(
            "submit",
            json!({
                "task_id": &task_id,
                "cwd": wt.display().to_string(),
                "add_check": [extra_cmd],
                "wait": true,
            }),
        )
        .await;
    assert_eq!(err_added["code"], "evidence_gate_failed");
    assert_eq!(err_added["details"]["status"], "claimed");

    let shown = client
        .call_ok(
            "get_task",
            json!({ "task_id": &task_id, "cwd": wt.display().to_string() }),
        )
        .await;
    assert_eq!(shown["added_checks"], json!([extra_cmd]));

    // 3. R2-F01: Legacy `category: "diagnostic"` or `files_changed` without `commands` must route
    // to legacy validation (`missing_evidence`), NEVER triggering automatic submit / `done`.
    fs::write(wt.join("extra.txt"), "extra\n").unwrap();
    git(&wt, &["add", "extra.txt"]);
    git(&wt, &["commit", "-q", "-m", "add extra"]);
    let commit_pass = git(&wt, &["rev-parse", "HEAD"]);

    let err_cat = client
        .call_tool_err(
            "submit",
            json!({
                "task_id": &task_id,
                "cwd": wt.display().to_string(),
                "category": "diagnostic",
            }),
        )
        .await;
    assert_eq!(err_cat["code"], "missing_evidence");
    let err_diff = client
        .call_tool_err(
            "submit",
            json!({
                "task_id": &task_id,
                "cwd": wt.display().to_string(),
                "files_changed": ["marker.txt"],
            }),
        )
        .await;
    assert_eq!(err_diff["code"], "missing_evidence");

    // Honest commit passes -> single submit returns done with checked commit.

    let done = client
        .call_ok(
            "submit",
            json!({
                "task_id": &task_id,
                "cwd": wt.display().to_string(),
                "wait": true,
            }),
        )
        .await;
    assert_eq!(done["status"], "done");
    assert_eq!(done["commit_sha"], commit_pass);

    // 4. Commit after pass -> get_task reports unchecked head; failed resubmission returns claimed with reason.
    fs::write(wt.join("marker.txt"), "broken\n").unwrap();
    git(&wt, &["add", "marker.txt"]);
    git(&wt, &["commit", "-q", "-m", "break marker"]);
    let commit_broken = git(&wt, &["rev-parse", "HEAD"]);

    let shown_un = client
        .call_ok(
            "get_task",
            json!({ "task_id": &task_id, "cwd": wt.display().to_string() }),
        )
        .await;
    assert_eq!(shown_un["checked_commit"], commit_pass);
    assert_eq!(shown_un["head_commit"], commit_broken);
    assert_eq!(shown_un["head_unchecked"], true);
    assert_eq!(shown_un["head_status"], "unchecked");

    // F11: `get_task` from main repo CWD on Done task still falls back to its managed worktree.
    let shown_from_main = client
        .call_ok("get_task", json!({ "task_id": &task_id }))
        .await;
    assert_eq!(shown_from_main["head_unchecked"], true);
    assert_eq!(shown_from_main["head_commit"], commit_broken);

    // F09: Mixing legacy `commands` with automatic `wait` is rejected with `invalid_input`.
    let err_mix = client
        .call_tool_err(
            "submit",
            json!({
                "task_id": &task_id,
                "cwd": wt.display().to_string(),
                "commands": [check_cmd],
                "wait": true,
            }),
        )
        .await;
    assert_eq!(err_mix["code"], "invalid_input");

    let err_resub = client
        .call_tool_err(
            "submit",
            json!({
                "task_id": &task_id,
                "cwd": wt.display().to_string(),
                "wait": true,
            }),
        )
        .await;
    assert_eq!(err_resub["details"]["status"], "claimed");
    assert_eq!(err_resub["details"]["returned_to_claimed"], true);

    // 5. Background handoff without wait returns "still checking" and completes on its own.
    let slow_task = client
        .call_ok(
            "add_task",
            json!({
                "title": "MCP slow check",
                "check": slow_cmd,
                "files": ["other.txt"],
                "claim": true,
            }),
        )
        .await;
    let slow_id = slow_task["task_id"].as_str().unwrap().to_owned();
    let slow_wt = PathBuf::from(slow_task["worktree_path"].as_str().unwrap());

    let bg = client
        .call_ok(
            "submit",
            json!({
                "task_id": &slow_id,
                "cwd": slow_wt.display().to_string(),
            }),
        )
        .await;
    assert_eq!(bg["still_checking"], true);
    assert_eq!(bg["message"], "still checking");

    let mut slow_done = false;
    for _ in 0..80 {
        let info = client
            .call_ok(
                "get_task",
                json!({ "task_id": &slow_id, "cwd": slow_wt.display().to_string() }),
            )
            .await;
        if info["task"]["status"] == "done" {
            slow_done = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(slow_done, "MCP background worker must complete slow task");

    client.shutdown().await;
}

#[tokio::test]
async fn gap_trust_4_mcp_release_blocked_apply_reject_reopen_landed_and_refuse_failed_accept() {
    let (_tmp, home, repo, mut env) = make_repo_and_home();
    env.insert("ANVIL_ACTOR".to_owned(), "alice".to_owned());

    for args in [
        &["init", "-b", "main"][..],
        &["config", "user.name", "Anvil Test"][..],
        &["config", "user.email", "test@example.test"][..],
    ] {
        assert!(
            std::process::Command::new("git")
                .args(args)
                .current_dir(&repo)
                .output()
                .unwrap()
                .status
                .success()
        );
    }
    fs::create_dir_all(repo.join("scripts")).unwrap();
    #[cfg(windows)]
    let check_cmd = {
        let script_path = repo.join("scripts/check.cmd");
        fs::write(
            &script_path,
            "@echo off\r\nfindstr /X \"ok\" check.txt >nul\r\n",
        )
        .unwrap();
        r"scripts\check.cmd"
    };
    #[cfg(not(windows))]
    let check_cmd = {
        let script_path = repo.join("scripts/check");
        fs::write(&script_path, "#!/bin/sh\ngrep -q '^ok$' check.txt\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        "./scripts/check"
    };
    fs::write(repo.join("check.txt"), "fail\n").unwrap();
    for args in [&["add", "-A"][..], &["commit", "-m", "initial"][..]] {
        assert!(
            std::process::Command::new("git")
                .args(args)
                .current_dir(&repo)
                .output()
                .unwrap()
                .status
                .success()
        );
    }

    let state_dir = init_fixture(&repo, &home);
    let store = Store::open(&state_dir).unwrap();
    let ts = Timestamp::parse_rfc3339_z("2026-12-14T00:00:00Z").unwrap();
    let actor = ActorId::new("alice").unwrap();
    let tid = store
        .add_small_task("MCP exit path", check_cmd, &[], actor, ts)
        .unwrap();
    drop(store);

    let mut client = LiveMcpClient::spawn(
        McpServerConfig {
            project_root: Some(repo.clone()),
            ..McpServerConfig::default()
        },
        env,
    )
    .await;

    // 1. Claim -> release(blocked) -> apply(reopen).
    let claimed = client
        .call_ok("claim", json!({ "task_id": tid.as_str() }))
        .await;
    let claim_id = claimed["claim"]["claim_id"].as_str().unwrap().to_owned();

    let blocked = client
        .call_ok(
            "release",
            json!({
                "claim_id": claim_id,
                "blocked": "waiting on upstream schema"
            }),
        )
        .await;
    assert_eq!(blocked["status"], "blocked");
    assert_eq!(blocked["reason"], "waiting on upstream schema");

    let reopened = client
        .call_ok(
            "apply",
            json!({
                "task_id": tid.as_str(),
                "reopen": true,
                "rationale": "schema ready"
            }),
        )
        .await;
    assert_eq!(reopened["status"], "ready");

    // 2. Claim -> failed submit -> MCP `apply(decision: "approved")` MUST refuse without changing state.
    let claimed2 = client
        .call_ok("claim", json!({ "task_id": tid.as_str() }))
        .await;
    let wt2 = claimed2["worktree_path"]
        .as_str()
        .map(PathBuf::from)
        .unwrap_or_else(|| repo.clone());
    let _ = client
        .call_tool_err(
            "submit",
            json!({
                "task_id": tid.as_str(),
                "wait": true,
                "cwd": wt2.display().to_string()
            }),
        )
        .await;
    let refused = client
        .call_tool_err(
            "apply",
            json!({
                "task_id": tid.as_str(),
                "decision": "approved",
                "reviewer": "bob"
            }),
        )
        .await;
    assert!(
        refused["message"]
            .as_str()
            .unwrap_or_default()
            .to_ascii_lowercase()
            .contains("web inbox")
            || refused["code"] == "evidence_gate_failed",
        "MCP must refuse accepting failed checks: {refused}"
    );
    let inspected = client
        .call_ok("get_task", json!({ "task_id": tid.as_str() }))
        .await;
    assert_eq!(inspected["task"]["status"], "claimed");

    // 3. Fix -> submit -> done -> apply(landed) -> apply(reject).
    fs::write(wt2.join("check.txt"), "ok\n").unwrap();
    for args in [&["add", "-A"][..], &["commit", "-m", "fix"][..]] {
        assert!(
            std::process::Command::new("git")
                .args(args)
                .current_dir(&wt2)
                .output()
                .unwrap()
                .status
                .success()
        );
    }
    let submitted = client
        .call_ok(
            "submit",
            json!({
                "task_id": tid.as_str(),
                "wait": true,
                "cwd": wt2.display().to_string()
            }),
        )
        .await;
    assert_eq!(submitted["status"], "done");

    let landed = client
        .call_ok(
            "apply",
            json!({ "task_id": tid.as_str(), "landed": true, "reviewer": "bob" }),
        )
        .await;
    assert_eq!(landed["landed"], true);

    let rejected = client
        .call_ok(
            "apply",
            json!({
                "task_id": tid.as_str(),
                "reject": true,
                "rationale": "regression in prod",
                "reviewer": "bob"
            }),
        )
        .await;
    assert_eq!(rejected["status"], "ready");
    assert_eq!(rejected["reason"], "regression in prod");

    // F08: MCP JSON error envelope must surface custom `Refusal::with_next` in `next_command`.
    let ill_err = client
        .call_tool_err(
            "apply",
            json!({
                "task_id": tid.as_str(),
                "reject": true,
                "rationale": "cannot reject ready",
                "reviewer": "bob"
            }),
        )
        .await;
    assert_eq!(
        ill_err["next_command"],
        format!("anvil-rs claim {tid}"),
        "MCP error JSON must include custom Refusal::with_next: {ill_err}"
    );

    // F13: MCP `apply` rejects conflicting mode parameters and `commit` without `landed: true`.
    let _ = client
        .call_tool_err(
            "apply",
            json!({
                "task_id": tid.as_str(),
                "reject": true,
                "landed": true,
                "rationale": "conflict",
                "reviewer": "bob"
            }),
        )
        .await;
    let _ = client
        .call_tool_err(
            "apply",
            json!({
                "task_id": tid.as_str(),
                "decision": "approved",
                "commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "reviewer": "bob"
            }),
        )
        .await;

    // F03: MCP `submit` rejects collect-only `replace_check` and refuses non-holder without mutating.
    let _ = client
        .call_tool_err(
            "submit",
            json!({
                "task_id": tid.as_str(),
                "replace_check": "pytest --collect-only"
            }),
        )
        .await;
    let show_after = client
        .call_ok("get_task", json!({ "task_id": tid.as_str() }))
        .await;
    assert!(
        show_after["labels"]
            .as_array()
            .is_none_or(|arr| arr.is_empty()),
        "refused replace_check must not record task_labels: {show_after}"
    );

    // R2-06: mixing legacy `commands` with `replace_check` must be refused.
    let mix_err = client
        .call_tool_err(
            "submit",
            json!({
                "task_id": tid.as_str(),
                "commands": [":"],
                "replace_check": "cargo test"
            }),
        )
        .await;
    assert!(
        mix_err["message"]
            .as_str()
            .unwrap_or_default()
            .contains("replace_check"),
        "expected replace_check in mixed-mode error: {mix_err}"
    );

    client.shutdown().await;
}

#[tokio::test]
async fn t009_mcp_show_prd_and_parse_prd_carry_base_reject_conflicts_and_enforce_read_only() {
    let (_tmp, home, repo, env) = make_repo_and_home();
    let state_dir = init_fixture(&repo, &home);
    let mut client = LiveMcpClient::spawn(
        McpServerConfig {
            project_root: Some(repo.clone()),
            actor: Some("agent:mcp-author".to_owned()),
            ..McpServerConfig::default()
        },
        env.clone(),
    )
    .await;

    // 1. First create with expect_absent=true creates rev 1.
    let draft = repo.join("mcp_draft.md");
    fs::write(&draft, SAMPLE_PRD_V1).unwrap();
    let created = client
        .call_ok(
            "parse_prd",
            json!({
                "id": "concurrency",
                "file": draft,
                "expect_absent": true,
            }),
        )
        .await;
    assert_eq!(created["revision"], 1);
    let rev1_sha = created["source_sha256"].as_str().unwrap().to_owned();
    let ws_key = created["workspace_key"].as_str().unwrap().to_owned();

    // 2. `show_prd` returns exact verified Markdown + original base identity + guidance.
    let shown = client
        .call_ok("show_prd", json!({ "prd": "concurrency" }))
        .await;
    assert_eq!(shown["source_available"], true);
    assert_eq!(shown["editable_diverged"], false);
    assert_eq!(shown["markdown"], SAMPLE_PRD_V1);
    assert_eq!(shown["base"]["workspace_key"], ws_key);
    assert_eq!(shown["base"]["prd_id"], "PRD-concurrency");
    assert_eq!(shown["base"]["expected_revision"], 1);
    assert_eq!(shown["base"]["expected_digest"], rev1_sha);
    assert!(
        shown["workflow_guidance"]
            .as_str()
            .unwrap()
            .contains("parse_prd")
    );

    // 3. Editing local copy records zero changes until `parse_prd` is called.
    let events_before = fs::read(state_dir.join("events.jsonl")).unwrap();
    let edited_v2 = format!("{SAMPLE_PRD_V1}\n## Problem Statement\n\nMCP edited copy v2.\n");
    fs::write(&draft, &edited_v2).unwrap();
    assert_eq!(
        fs::read(state_dir.join("events.jsonl")).unwrap(),
        events_before
    );

    // 4. Valid submission carrying original base advances to rev 2.
    let v2 = client
        .call_ok(
            "parse_prd",
            json!({
                "id": "concurrency",
                "file": draft,
                "expected_revision": 1,
                "expected_digest": rev1_sha,
                "expected_workspace_key": ws_key,
            }),
        )
        .await;
    assert_eq!(v2["revision"], 2);
    let rev2_sha = v2["source_sha256"].as_str().unwrap().to_owned();

    // 5. Competing writer commits rev 3 via independent store handle.
    let competing_v3 = format!("{SAMPLE_PRD_V1}\n## Problem Statement\n\nCompeting writer v3.\n");
    let store2 = Store::open(&state_dir).unwrap();
    let parsed_v3 = anvil_core::parse_prd(&competing_v3).unwrap();
    store2
        .sync_prd_bytes_if_base(
            anvil_core::PrdId::new("PRD-concurrency").unwrap(),
            competing_v3.as_bytes(),
            anvil_store::ParsedPrdSyncMetadata::from_parsed_prd(&parsed_v3),
            &anvil_store::PrdWriteBase::revision(2, &rev2_sha),
            anvil_core::ActorId::new("cli:competitor").unwrap(),
            Timestamp::now(),
        )
        .unwrap();

    // 6. MCP submits with stale rev 2 base -> structured conflict with both revisions, no paths/source leaked, losing file intact.
    let losing_draft = format!("{edited_v2}\nLosing Secret Draft Line\n");
    fs::write(&draft, &losing_draft).unwrap();
    let conflict = client
        .call_tool_err(
            "parse_prd",
            json!({
                "id": "concurrency",
                "file": draft,
                "expected_revision": 2,
                "expected_digest": rev2_sha,
                "expected_workspace_key": ws_key,
            }),
        )
        .await;
    assert_eq!(conflict["code"], "stale_state");
    assert_eq!(conflict["prd_id"], "PRD-concurrency");
    assert_eq!(conflict["expected_revision"], 2);
    assert_eq!(conflict["current_revision"], 3);
    assert!(!conflict.to_string().contains(repo.to_str().unwrap()));
    assert!(!conflict.to_string().contains("Losing Secret Draft Line"));
    assert_eq!(fs::read_to_string(&draft).unwrap(), losing_draft);

    // 7. Missing base and cross-project / cross-PRD bases fail safely without disclosing paths/source.
    let missing_base = client
        .call_tool_err("parse_prd", json!({ "id": "concurrency", "file": draft }))
        .await;
    assert_eq!(missing_base["code"], "prd_already_exists");
    assert!(!missing_base.to_string().contains(repo.to_str().unwrap()));

    let cross_ws = client
        .call_tool_err(
            "parse_prd",
            json!({
                "id": "concurrency",
                "file": draft,
                "expected_revision": 3,
                "expected_digest": anvil_core::sha256_hex(competing_v3.as_bytes()),
                "expected_workspace_key": "other-workspace-key",
            }),
        )
        .await;
    assert_eq!(cross_ws["code"], "stale_state");
    assert!(!cross_ws.to_string().contains(repo.to_str().unwrap()));

    // 8. Fresh `show_prd` + reconciled resubmission succeeds once (rev 4).
    let fresh = client
        .call_ok("show_prd", json!({ "prd": "concurrency" }))
        .await;
    assert_eq!(fresh["revision"], 3);
    let v4 = client
        .call_ok(
            "parse_prd",
            json!({
                "id": "concurrency",
                "file": draft,
                "expected_revision": fresh["base"]["expected_revision"],
                "expected_digest": fresh["base"]["expected_digest"],
                "expected_workspace_key": fresh["base"]["workspace_key"],
            }),
        )
        .await;
    assert_eq!(v4["revision"], 4);
    client.shutdown().await;

    // 9. Read-only MCP client can call `show_prd` but CANNOT submit via `parse_prd`.
    let mut ro_client = LiveMcpClient::spawn(
        McpServerConfig {
            project_root: Some(repo.clone()),
            actor: Some("agent:ro".to_owned()),
            read_only: true,
            ..McpServerConfig::default()
        },
        env,
    )
    .await;
    let ro_show = ro_client
        .call_ok("show_prd", json!({ "prd": "concurrency" }))
        .await;
    assert_eq!(ro_show["revision"], 4);
    let ro_err = ro_client
        .call_tool_err(
            "parse_prd",
            json!({
                "id": "concurrency",
                "file": draft,
                "expected_revision": ro_show["base"]["expected_revision"],
                "expected_digest": ro_show["base"]["expected_digest"],
            }),
        )
        .await;
    assert_eq!(ro_err["code"], "read_only_client");
    ro_client.shutdown().await;
}

#[tokio::test]
async fn bpc04_f002_f005_f006_read_only_blocks_all_mutations_and_show_prd_uses_verified_copy() {
    let (_tmp, home, repo, env) = make_repo_and_home();
    let state_dir = init_fixture(&repo, &home);

    // Seed a PRD and ready task with a normal read-write client first.
    let mut rw = LiveMcpClient::spawn(
        McpServerConfig {
            project_root: Some(repo.clone()),
            actor: Some("agent:rw".to_owned()),
            ..McpServerConfig::default()
        },
        env.clone(),
    )
    .await;
    let draft = repo.join("ro_prd.md");
    fs::write(&draft, SAMPLE_PRD_V1).unwrap();
    let created = rw
        .call_ok(
            "parse_prd",
            json!({
                "id": "rotest",
                "file": draft,
                "expect_absent": true,
            }),
        )
        .await;
    let managed_path = PathBuf::from(created["managed_prd_path"].as_str().unwrap());
    let added = rw
        .call_ok(
            "add_task",
            json!({
                "title": "Read-only check task",
                "check": "cargo test",
                "files": ["src/ro.rs"],
            }),
        )
        .await;
    let task_id = added["task_id"].as_str().unwrap().to_owned();
    rw.shutdown().await;

    // F005/F006: Delete the editable managed file while `prd-sources/<sha>.md` remains intact.
    fs::remove_file(&managed_path).unwrap();

    // F002: Test `ANVIL_MCP_READ_ONLY=1` env var activates read-only mode and blocks ALL mutating tools.
    let mut ro_env = env;
    ro_env.insert("ANVIL_MCP_READ_ONLY".to_owned(), "1".to_owned());
    let mut ro = LiveMcpClient::spawn(
        McpServerConfig {
            project_root: Some(repo.clone()),
            actor: Some("agent:ro-env".to_owned()),
            ..McpServerConfig::default()
        },
        ro_env,
    )
    .await;

    // Read-only tools succeed, and `show_prd` serves full verified context despite deleted managed file.
    let _ = ro.call_ok("status", json!({})).await;
    let _ = ro.call_ok("list_tasks", json!({})).await;
    let _ = ro.call_ok("get_task", json!({ "task_id": task_id })).await;
    let _ = ro
        .call_ok("get_packet", json!({ "task_id": task_id }))
        .await;
    let shown = ro.call_ok("show_prd", json!({ "prd": "rotest" })).await;
    assert_eq!(shown["source_available"], true);
    assert_eq!(shown["editable_diverged"], true);
    assert_eq!(shown["markdown"], SAMPLE_PRD_V1);
    assert!(shown["readiness"].is_object());
    assert!(shown["open_decisions"].is_array());
    assert!(shown["rich_context"].is_object());

    // Every mutating tool and mutating `get_packet` option fails with `read_only_client`.
    let events_before = fs::read(state_dir.join("events.jsonl")).unwrap();
    for (tool, args) in [
        (
            "add_task",
            json!({ "title": "Blocked", "check": "cargo test", "files": ["src/no.rs"] }),
        ),
        ("claim", json!({ "task_id": task_id })),
        ("release", json!({ "claim_id": "CLM-test" })),
        (
            "submit",
            json!({ "task_id": task_id, "commands": ["echo ok"] }),
        ),
        (
            "apply",
            json!({ "task_id": task_id, "decision": "approved", "rationale": "nope" }),
        ),
        (
            "parse_prd",
            json!({ "id": "rotest", "file": draft, "expect_absent": true }),
        ),
        (
            "get_packet",
            json!({ "task_id": task_id, "renew": { "claim_id": "CLM-test" } }),
        ),
        (
            "get_packet",
            json!({ "task_id": task_id, "write_to_packets_dir": true }),
        ),
    ] {
        let err = ro.call_tool_err(tool, args).await;
        assert_eq!(
            err["code"], "read_only_client",
            "expected read_only_client for {tool}, got: {err}"
        );
    }
    assert_eq!(
        fs::read(state_dir.join("events.jsonl")).unwrap(),
        events_before,
        "read-only refusals must not append any events"
    );
    ro.shutdown().await;
}

#[tokio::test]
async fn r1_f07_mcp_parse_prd_and_show_prd_surface_parse_notices() {
    let (_tmp, home, repo_dir, env) = make_repo_and_home();
    let _state_dir = init_workspace(
        &repo_dir,
        &home.join(".anvil-rs"),
        StateLayout::Home,
        EvidenceGatePolicy::default(),
    );
    let cfg = McpServerConfig {
        project_root: Some(repo_dir.clone()),
        ..McpServerConfig::default()
    };
    let mut client = LiveMcpClient::spawn(cfg, env).await;

    let prd_md = "\
# Project: MCP Parse Notices

## Summary

Verify MCP parse_prd and show_prd return parse_notices.

## Goals

- Return parse notices from MCP tools.

## Requirements

- R001: Report intro paragraphs with 1-based line numbers.

## Features

### F001: MCP notices

**Requirements:** R001

## Tasks

Introductory note before tasks in MCP test.

### T001: Check MCP notices

**Feature:** F001
**Priority:** high
**Acceptance criteria:**
- MCP parse_prd and show_prd include parse_notices.
";
    let draft_path = repo_dir.join("v0.5-mcp.md");
    fs::write(&draft_path, prd_md).unwrap();

    let parsed = client
        .call_ok(
            "parse_prd",
            json!({
                "id": "v0.5-mcp",
                "file": draft_path.to_str().unwrap(),
                "expect_absent": true
            }),
        )
        .await;
    let parse_notices = parsed["parse_notices"]
        .as_array()
        .expect("MCP parse_prd must return parse_notices array");
    assert_eq!(parse_notices.len(), 1, "got: {parse_notices:?}");
    assert_eq!(parse_notices[0]["section"], "tasks");
    assert_eq!(parse_notices[0]["line"], 23);

    let shown = client
        .call_ok("show_prd", json!({ "prd": "v0.5-mcp" }))
        .await;
    let show_notices = shown["parse_notices"]
        .as_array()
        .expect("MCP show_prd must return parse_notices array");
    assert_eq!(show_notices, parse_notices);

    client.shutdown().await;
}

#[tokio::test]
async fn gap_new_18_t111_mcp_status_and_show_prd_match_topological_order_and_unmet_prerequisites() {
    let (_tmp, home, repo_dir, env) = make_repo_and_home();
    let _state_dir = init_workspace(
        &repo_dir,
        &home.join(".anvil-rs"),
        StateLayout::Home,
        EvidenceGatePolicy::default(),
    );
    let mut client = LiveMcpClient::spawn(
        McpServerConfig {
            project_root: Some(repo_dir.clone()),
            actor: Some("agent".to_owned()),
            ..McpServerConfig::default()
        },
        env,
    )
    .await;

    let prd_doc = |title: &str, dep_line: &str| {
        format!(
            "# Project: {title}\n{dep_line}\n## Summary\n\nOrdered MCP delivery.\n\n## Goals\n\n- Respect order.\n\n## Requirements\n\n- R001: Deliver {title}.\n\n## Features\n\n### F001: Core\n**Requirements:** R001\n\n## Tasks\n\n### T001: Complete {title}\n**Feature:** F001\n**Priority:** high\n**Acceptance criteria:**\n- {title} finishes.\n**Verification:**\n- `cargo test`\n"
        )
    };

    // Reverse alphabetical chain: alpha -> mid -> zeta, plus orphan -> missing.
    for (id, title, dep) in [
        ("alpha", "Alpha Top", "**Depends on PRDs:** mid\n"),
        ("mid", "Mid Layer", "**Depends on PRDs:** zeta\n"),
        ("zeta", "Zeta Base", ""),
        ("orphan", "Orphan", "**Depends on PRDs:** missing-prd\n"),
    ] {
        let p = repo_dir.join(format!("{id}.md"));
        fs::write(&p, prd_doc(title, dep)).unwrap();
        client
            .call_ok(
                "parse_prd",
                json!({
                    "id": id,
                    "file": p.to_str().unwrap(),
                    "expect_absent": true
                }),
            )
            .await;
    }

    let st = client.call_ok("status", json!({})).await;
    let build_order: Vec<&str> = st["build_order"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let prd_ids: Vec<&str> = st["prds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["prd_id"].as_str().unwrap())
        .collect();
    assert_eq!(prd_ids, build_order);
    let pos = |id: &str| prd_ids.iter().position(|&x| x == id).unwrap();
    assert!(pos("PRD-zeta") < pos("PRD-mid") && pos("PRD-mid") < pos("PRD-alpha"));
    assert_eq!(st["eligible_prds"], json!(["PRD-zeta"]));

    let orphan_row = st["prds"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["prd_id"] == "PRD-orphan")
        .unwrap();
    assert_eq!(orphan_row["eligible"], false);
    assert_eq!(
        orphan_row["unmet_prerequisites"][0]["prd_id"],
        "PRD-missing-prd"
    );
    assert_eq!(orphan_row["unmet_prerequisites"][0]["missing"], true);

    let shown_mid = client.call_ok("show_prd", json!({ "prd": "mid" })).await;
    assert_eq!(shown_mid["build_order"], st["build_order"]);
    assert_eq!(shown_mid["eligible_prds"], json!(["PRD-zeta"]));
    assert_eq!(shown_mid["eligible"], false);
    assert_eq!(shown_mid["prerequisites"], json!(["PRD-zeta"]));
    assert_eq!(shown_mid["unmet_prerequisites"][0]["prd_id"], "PRD-zeta");

    let _ = home;
    client.shutdown().await;
}

#[tokio::test]
async fn t005_mcp_status_and_show_prd_expose_all_delivery_states_and_zero_new_tools() {
    use std::collections::BTreeMap;

    use anvil_core::{
        CheckCompletedData, CheckOutcomeKind, CheckReuseInputs, ClaimId,
        ClosingFindingRecordedData, ClosingFindingStatus, ClosingFindingTestPhase,
        ClosingFindingTestRecordedData, ClosingOwnerDecisionKind, ClosingOwnerDecisionRecordedData,
        ClosingRequirementResult, ClosingRequirementStatus, ClosingResultIdentity,
        ClosingReviewRecordedData, ClosingReviewStatus, PrdId, TaskId,
    };
    use anvil_store::ClaimTaskInput;

    let temp = tempfile::tempdir().unwrap();
    let repo_dir = temp.path().join("repo");
    let home = temp.path().join("home");
    fs::create_dir_all(&repo_dir).unwrap();
    fs::create_dir_all(&home).unwrap();
    git(&repo_dir, &["init", "-q", "-b", "main"]);
    git(&repo_dir, &["config", "user.name", "Anvil Test"]);
    git(&repo_dir, &["config", "user.email", "anvil@example.test"]);
    fs::write(repo_dir.join("README.md"), "# MCP delivery test\n").unwrap();
    git(&repo_dir, &["add", "README.md"]);
    git(&repo_dir, &["commit", "-q", "-m", "initial commit"]);

    let state_dir = init_fixture(&repo_dir, &home);
    let mut env_map = BTreeMap::new();
    env_map.insert("HOME".to_owned(), home.to_string_lossy().into_owned());
    env_map.insert(
        "ANVIL_RS_STATE_DIR".to_owned(),
        state_dir.to_string_lossy().into_owned(),
    );
    let mut client = LiveMcpClient::spawn(
        McpServerConfig {
            project_root: Some(repo_dir.clone()),
            ..Default::default()
        },
        env_map.clone(),
    )
    .await;

    // AC2: MCP tool inventory reports zero new closing tools, and `submit` schema has no closing/known-problem fields.
    let tools = client.list_tools().await;
    assert_eq!(
        tools.len(),
        anvil_mcp::TOTAL_TOOL_COUNT,
        "MCP tool count must remain {} (zero new closing tools)",
        anvil_mcp::TOTAL_TOOL_COUNT
    );
    let submit_tool = tools
        .iter()
        .find(|t| t["name"] == "submit")
        .expect("submit tool present");
    let submit_schema_lower = submit_tool.to_string().to_ascii_lowercase();
    for forbidden in [
        "closing_review",
        "closing_reviewer",
        "known_problems",
        "deferred_faults",
    ] {
        assert!(
            !submit_schema_lower.contains(forbidden),
            "MCP submit schema must not expose `{forbidden}`"
        );
    }

    let prd_md = "# Delivery MCP PRD\n\n\
## Summary\n\
Verify MCP delivery projection.\n\n\
## Goals\n\
- Expose shared R012 delivery state.\n\n\
## Requirements\n\
- R001: Primary flow.\n\
- R002: Secondary flow.\n\
- R003: Third flow.\n\
- R004: Fourth flow.\n\n\
## Features\n\
### F001: Core\n\
Core feature.\n\n\
**Requirements:** R001, R002, R003, R004\n\n\
## Tasks\n\
### T001: Implement feature\n\
**Feature:** F001\n\
**Likely files:** README.md\n\n\
**Acceptance criteria:**\n\
- Works.\n\n\
**Verification:**\n\
- `cargo test --locked -p demo`\n";
    let prd_file = repo_dir.join("PRD-default.md");
    fs::write(&prd_file, prd_md).unwrap();
    client
        .call_ok(
            "parse_prd",
            json!({"id": "PRD-default", "file": prd_file.to_str().unwrap()}),
        )
        .await;

    let store = Store::open(&state_dir).unwrap();
    let actor = ActorId::new("human:owner").unwrap();
    let now = Timestamp::now();
    let prd_id = PrdId::new("PRD-default").unwrap();
    let auth = ApprovalAuthority::human_confirmed(actor.clone());
    store
        .transition_prd(
            &prd_id,
            anvil_core::PrdStatus::Reviewed,
            None,
            None,
            actor.clone(),
            now,
        )
        .unwrap();
    store
        .transition_prd(
            &prd_id,
            anvil_core::PrdStatus::Approved,
            None,
            Some(&auth),
            actor.clone(),
            now.checked_add_secs(1).unwrap(),
        )
        .unwrap();
    anvil_actions::plan::plan_approved(
        &store,
        &prd_id,
        false,
        actor.clone(),
        now.checked_add_secs(2).unwrap(),
    )
    .unwrap();

    // 1) BUILDING
    let st = client.call_ok("status", json!({})).await;
    let shown = client
        .call_ok("show_prd", json!({"prd": "PRD-default"}))
        .await;
    assert_eq!(st["prds"][0]["delivery"]["state"], "building");
    assert_eq!(shown["delivery"]["state"], "building");
    assert!(st["prds"][0]["delivery"].get("findings").is_none());

    // 2) WAITING_TO_LAND with waiter progress telemetry
    git(&repo_dir, &["checkout", "-q", "-b", "feat/t001"]);
    fs::write(repo_dir.join("README.md"), "# Updated feature\n").unwrap();
    git(&repo_dir, &["add", "README.md"]);
    git(&repo_dir, &["commit", "-q", "-m", "implement T001"]);
    let unlanded_sha = git(&repo_dir, &["rev-parse", "HEAD"]);
    let unlanded_tree = git(&repo_dir, &["rev-parse", "HEAD^{tree}"]);
    git(&repo_dir, &["checkout", "-q", "main"]);

    let t001 = TaskId::new("T001").unwrap();
    let claim_id = ClaimId::new("CLM-t005-t001").unwrap();
    store
        .claim_task(ClaimTaskInput {
            claim_id: claim_id.clone(),
            task_id: t001.clone(),
            holder: actor.clone(),
            lease_ttl_secs: 3600,
            max_claim_age_secs: 7200,
            identity: Default::default(),
            now: now.checked_add_secs(3).unwrap(),
        })
        .unwrap();
    let reuse_inputs = CheckReuseInputs {
        tree: unlanded_tree.clone(),
        command: "cargo test --locked -p demo".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        program_version: "test".to_owned(),
        setup_commands: Vec::new(),
        check_env: BTreeMap::new(),
    };
    let reuse_key = reuse_inputs.reuse_key().unwrap();
    let _ = store
        .commit_automatic_submit_pass(
            &t001,
            Some(&claim_id),
            vec![CheckCompletedData {
                result_id: "CHKRES-t005-1".to_owned(),
                check_id: None,
                task_id: t001.clone(),
                claim_id: Some(claim_id.clone()),
                commit_sha: Some(unlanded_sha.clone()),
                reuse_inputs,
                reuse_key,
                outcome: CheckOutcomeKind::Passed,
                exit_code: Some(0),
                test_count: Some(1),
                duration_ms: 5,
                output_extract: "ok".to_owned(),
                next_step: None,
                reused_from_result_id: None,
                attempt_count: 1,
                host_id: None,
                os: None,
                arch: None,
            }],
            actor.clone(),
            now.checked_add_secs(4).unwrap(),
        )
        .unwrap();

    let runner_dir = state_dir.join("check-runner");
    fs::create_dir_all(&runner_dir).unwrap();
    fs::write(
        runner_dir.join("closing-waiter.state"),
        format!(
            "version=1\npid=999999\nrunning=false\nlast_fetch_at={}\nlast_fetch_ok=false\nlast_fetch_error=fetch timed out\nconsecutive_fetch_failures=1\nfetch_failure_notice_emitted=false\nprd_wait_since=PRD-default={}\n",
            now.to_rfc3339_z(),
            now.to_rfc3339_z()
        ),
    )
    .unwrap();

    let st = client.call_ok("status", json!({})).await;
    let shown = client
        .call_ok("show_prd", json!({"prd": "PRD-default"}))
        .await;
    assert_eq!(st["prds"][0]["delivery"]["state"], "waiting_to_land");
    assert_eq!(shown["delivery"]["state"], "waiting_to_land");
    assert_eq!(
        st["prds"][0]["delivery"]["progress"]["last_fetch_error"],
        "fetch timed out"
    );
    assert_eq!(
        shown["delivery"]["progress"]["last_fetch_error"],
        "fetch timed out"
    );
    assert_eq!(
        st["prds"][0]["delivery"]["progress"]["runner_running"],
        false
    );
    assert!(st["prds"][0]["delivery"]["progress"]["pending_age_secs"].is_u64());

    // 3a) NOT_REVIEWED: merge feat/t001 onto main before any closing review is recorded.
    git(&repo_dir, &["merge", "-q", "--ff-only", "feat/t001"]);
    let landed_sha = git(&repo_dir, &["rev-parse", "HEAD"]);
    let st_norev = client.call_ok("status", json!({})).await;
    let shown_norev = client
        .call_ok("show_prd", json!({"prd": "PRD-default"}))
        .await;
    assert_eq!(st_norev["prds"][0]["delivery"]["state"], "not_reviewed");
    assert_eq!(shown_norev["delivery"]["state"], "not_reviewed");

    // 3b) IN_REVIEW: record Due closing review.
    let mut task_commits = BTreeMap::new();
    task_commits.insert(t001.clone(), landed_sha.clone());
    let ident = ClosingResultIdentity {
        prd_id: prd_id.clone(),
        approved_revision: 1,
        task_commits: task_commits.clone(),
    };
    let review_id = ident.review_id().unwrap();
    let result_key = ident.result_key().unwrap();
    let _ = store
        .record_closing_review(
            ClosingReviewRecordedData {
                review_id: review_id.clone(),
                prd_id: prd_id.clone(),
                approved_revision: 1,
                result_key: result_key.clone(),
                task_commits: task_commits.clone(),
                integrated_commit: landed_sha.clone(),
                status: ClosingReviewStatus::Due,
                manual: false,
                reason: None,
                requirement_results: Vec::new(),
            },
            actor.clone(),
            now.checked_add_secs(5).unwrap(),
        )
        .unwrap();

    let st = client.call_ok("status", json!({})).await;
    let shown = client
        .call_ok("show_prd", json!({"prd": "PRD-default"}))
        .await;
    assert_eq!(st["prds"][0]["delivery"]["state"], "in_review");
    assert_eq!(shown["delivery"]["state"], "in_review");
    assert_eq!(shown["delivery"]["review_id"], review_id);

    // 4) OPEN_FINDINGS with test command, test run, linked task, and counts
    let _ = store
        .record_closing_review(
            ClosingReviewRecordedData {
                review_id: review_id.clone(),
                prd_id: prd_id.clone(),
                approved_revision: 1,
                result_key,
                task_commits,
                integrated_commit: landed_sha.clone(),
                status: ClosingReviewStatus::Completed,
                manual: false,
                reason: None,
                requirement_results: vec![
                    ClosingRequirementResult {
                        requirement_id: "R001".to_owned(),
                        status: ClosingRequirementStatus::Shown,
                        test_command: Some("cargo test --locked r001".to_owned()),
                        reason: None,
                    },
                    ClosingRequirementResult {
                        requirement_id: "R002".to_owned(),
                        status: ClosingRequirementStatus::NotShown,
                        test_command: None,
                        reason: None,
                    },
                    ClosingRequirementResult {
                        requirement_id: "R003".to_owned(),
                        status: ClosingRequirementStatus::ReportedNotMet,
                        test_command: None,
                        reason: Some("no failing test".to_owned()),
                    },
                    ClosingRequirementResult {
                        requirement_id: "R004".to_owned(),
                        status: ClosingRequirementStatus::Broken,
                        test_command: Some("cargo test --locked r004_fail".to_owned()),
                        reason: None,
                    },
                ],
            },
            actor.clone(),
            now.checked_add_secs(6).unwrap(),
        )
        .unwrap();

    let linked_task = TaskId::new("T002").unwrap();
    let _ = store
        .record_closing_finding(
            ClosingFindingRecordedData {
                review_id: review_id.clone(),
                finding_id: "F001".to_owned(),
                prd_id: prd_id.clone(),
                requirement_id: Some("R004".to_owned()),
                title: "Missing flush on close".to_owned(),
                user_impact: "Trailing record lost.".to_owned(),
                test_command: "cargo test --locked r004_fail".to_owned(),
                status: ClosingFindingStatus::Linked,
                high_impact: false,
                status_reason: None,
                test_commit_ref: Some(landed_sha.clone()),
                linked_task_id: Some(linked_task.clone()),
                disputed_reason: None,
            },
            actor.clone(),
            now.checked_add_secs(7).unwrap(),
        )
        .unwrap();
    let _ = store
        .record_closing_finding_test(
            ClosingFindingTestRecordedData {
                review_id: review_id.clone(),
                finding_id: "F001".to_owned(),
                prd_id: prd_id.clone(),
                phase: ClosingFindingTestPhase::Confirmation,
                run_number: 1,
                commit_sha: landed_sha.clone(),
                command: "cargo test --locked r004_fail".to_owned(),
                outcome: CheckOutcomeKind::CheckFailed,
                exit_code: Some(101),
                test_count: Some(1),
                output_extract: "assertion failed: trailing record missing".to_owned(),
                duration_ms: 15,
            },
            actor.clone(),
            now.checked_add_secs(8).unwrap(),
        )
        .unwrap();
    let _ = store
        .record_closing_finding(
            ClosingFindingRecordedData {
                review_id: review_id.clone(),
                finding_id: "F002".to_owned(),
                prd_id: prd_id.clone(),
                requirement_id: None,
                title: "Outside-PRD warning".to_owned(),
                user_impact: "Cosmetic only.".to_owned(),
                test_command: "cargo test --locked outside_warn".to_owned(),
                status: ClosingFindingStatus::AwaitingOwner,
                high_impact: true,
                status_reason: None,
                test_commit_ref: Some(landed_sha.clone()),
                linked_task_id: None,
                disputed_reason: None,
            },
            actor.clone(),
            now.checked_add_secs(9).unwrap(),
        )
        .unwrap();

    let st = client.call_ok("status", json!({})).await;
    let shown = client
        .call_ok("show_prd", json!({"prd": "PRD-default"}))
        .await;
    assert_eq!(st["prds"][0]["delivery"]["state"], "open_findings");
    assert_eq!(shown["delivery"]["state"], "open_findings");
    assert_eq!(
        st["prds"][0]["delivery"]["counts"],
        shown["delivery"]["counts"]
    );
    assert_eq!(shown["delivery"]["counts"]["confirmed_open_findings"], 2);
    assert_eq!(shown["delivery"]["counts"]["requirements_shown"], 1);
    assert_eq!(shown["delivery"]["counts"]["requirements_not_shown"], 1);
    assert_eq!(
        shown["delivery"]["counts"]["requirements_reported_not_met"],
        1
    );
    assert_eq!(shown["delivery"]["counts"]["requirements_broken"], 1);
    assert!(st["prds"][0]["delivery"].get("findings").is_none());
    let f001 = shown["delivery"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["finding_id"] == "F001")
        .unwrap();
    assert_eq!(f001["test_command"], "cargo test --locked r004_fail");
    assert_eq!(f001["linked_task_id"], "T002");
    assert_eq!(f001["test_runs"][0]["outcome"], "check_failed");

    // 5) DELIVERED (resolve F001, leave F002 by owner, keep outside-PRD F003 Confirmed -> still delivered)
    let _ = store
        .record_closing_finding(
            ClosingFindingRecordedData {
                review_id: review_id.clone(),
                finding_id: "F001".to_owned(),
                prd_id: prd_id.clone(),
                requirement_id: Some("R004".to_owned()),
                title: "Missing flush on close".to_owned(),
                user_impact: "Trailing record lost.".to_owned(),
                test_command: "cargo test --locked r004_fail".to_owned(),
                status: ClosingFindingStatus::Resolved,
                high_impact: false,
                status_reason: Some("verified".to_owned()),
                test_commit_ref: Some(landed_sha.clone()),
                linked_task_id: Some(linked_task),
                disputed_reason: None,
            },
            actor.clone(),
            now.checked_add_secs(10).unwrap(),
        )
        .unwrap();
    let _ = store
        .record_closing_owner_decision(
            ClosingOwnerDecisionRecordedData {
                review_id: review_id.clone(),
                finding_id: "F002".to_owned(),
                prd_id: prd_id.clone(),
                decision: ClosingOwnerDecisionKind::LeaveIt,
                reason: "Accepted legacy behavior".to_owned(),
                created_task_id: None,
            },
            actor.clone(),
            now.checked_add_secs(11).unwrap(),
        )
        .unwrap();
    let _ = store
        .record_closing_finding(
            ClosingFindingRecordedData {
                review_id: review_id.clone(),
                finding_id: "F002".to_owned(),
                prd_id: prd_id.clone(),
                requirement_id: None,
                title: "Outside-PRD warning".to_owned(),
                user_impact: "Cosmetic only.".to_owned(),
                test_command: "cargo test --locked outside_warn".to_owned(),
                status: ClosingFindingStatus::LeftByOwner,
                high_impact: true,
                status_reason: Some("left by owner".to_owned()),
                test_commit_ref: Some(landed_sha.clone()),
                linked_task_id: None,
                disputed_reason: None,
            },
            actor.clone(),
            now.checked_add_secs(12).unwrap(),
        )
        .unwrap();
    let _ = store
        .record_closing_finding(
            ClosingFindingRecordedData {
                review_id,
                finding_id: "F003".to_owned(),
                prd_id,
                requirement_id: None,
                title: "Unrelated outside-PRD fault".to_owned(),
                user_impact: "Outside PRD.".to_owned(),
                test_command: "cargo test --locked outside_fault".to_owned(),
                status: ClosingFindingStatus::Confirmed,
                high_impact: false,
                status_reason: None,
                test_commit_ref: Some(landed_sha.clone()),
                linked_task_id: None,
                disputed_reason: None,
            },
            actor.clone(),
            now.checked_add_secs(13).unwrap(),
        )
        .unwrap();

    let st = client.call_ok("status", json!({})).await;
    let shown = client
        .call_ok("show_prd", json!({"prd": "PRD-default"}))
        .await;
    assert_eq!(st["prds"][0]["delivery"]["state"], "delivered");
    assert_eq!(shown["delivery"]["state"], "delivered");
    let f002 = shown["delivery"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["finding_id"] == "F002")
        .unwrap();
    assert_eq!(f002["owner_decision"]["decision"], "leave_it");
    assert_eq!(f002["owner_decision"]["reason"], "Accepted legacy behavior");

    // 6) ANVIL_RS_CLOSING=1 read-only inspection still returns identical delivery state.
    let mut closing_env = env_map;
    closing_env.insert("ANVIL_RS_CLOSING".to_owned(), "1".to_owned());
    let mut closing_client = LiveMcpClient::spawn(
        McpServerConfig {
            project_root: Some(repo_dir.clone()),
            ..Default::default()
        },
        closing_env,
    )
    .await;
    let ro_status = closing_client.call_ok("status", json!({})).await;
    let ro_show = closing_client
        .call_ok("show_prd", json!({"prd": "PRD-default"}))
        .await;
    assert_eq!(ro_status["prds"][0]["delivery"]["state"], "delivered");
    assert_eq!(ro_show["delivery"]["state"], "delivered");

    closing_client.shutdown().await;
    client.shutdown().await;
}

#[tokio::test]
async fn t003_mcp_ask_matches_cli_error_blocking_and_owner_followup_rules() {
    let (_tmp, home, repo_dir, mut env_map) = make_repo_and_home();
    let state_dir = init_fixture(&repo_dir, &home);
    let now = Timestamp::parse_rfc3339_z("2026-12-20T12:00:00Z").unwrap();
    let store = Store::open(&state_dir).unwrap();

    let t1 = store
        .add_small_task(
            "Add auth header",
            "cargo test",
            &["src/auth.rs".to_owned()],
            ActorId::new("human:owner").unwrap(),
            now,
        )
        .unwrap();
    let t2 = store
        .add_small_task(
            "Add cache metric",
            "cargo test",
            &["src/cache.rs".to_owned()],
            ActorId::new("human:owner").unwrap(),
            now,
        )
        .unwrap();

    env_map.insert("ANVIL_ACTOR".to_owned(), "agent:alice".to_owned());
    let mut client = LiveMcpClient::spawn(
        McpServerConfig {
            project_root: Some(repo_dir.clone()),
            ..Default::default()
        },
        env_map,
    )
    .await;

    // Claim t1 as agent:alice via MCP.
    let _ = client
        .call_ok(
            "claim",
            json!({"task_id": t1.as_str(), "actor": "agent:alice"}),
        )
        .await;

    // 1. Non-holder agent:bob rejected with same ClaimNotHolder error naming holder.
    let err = client
        .call_tool_err(
            "ask",
            json!({"task_id": t1.as_str(), "question": "Which header?", "actor": "agent:bob"}),
        )
        .await;
    assert_eq!(err["code"].as_str(), Some("claim_not_holder"));
    assert!(
        err["message"]
            .as_str()
            .unwrap_or("")
            .contains("agent:alice"),
        "expected holder name in MCP error: {err}"
    );
    assert!(store.list_task_questions(Some(&t1)).unwrap().is_empty());

    // 2. Ask WITHOUT assume via MCP blocks task, releases claim; owner answer via shared action restores readiness.
    let asked = client
        .call_ok(
            "ask",
            json!({"task_id": t1.as_str(), "question": "Bearer or Basic auth?", "actor": "agent:alice"}),
        )
        .await;
    let q1 = asked["question_id"].as_str().unwrap().to_owned();
    assert_eq!(asked["blocked_task"], true);
    assert!(asked["released_claim_id"].is_string());
    assert_eq!(store.get_task(&t1).unwrap().status, TaskStatus::Blocked);

    let answered = anvil_actions::questions::answer(
        &store,
        anvil_actions::questions::AnswerRequest {
            question_id: q1.clone(),
            answer: "Use Bearer token.".to_owned(),
            disagrees: false,
            actor: ActorId::new("human:owner").unwrap(),
            now: now.checked_add_secs(5).unwrap(),
        },
    )
    .unwrap();
    assert!(answered.reopened_to_ready);
    assert_eq!(store.get_task(&t1).unwrap().status, TaskStatus::Ready);

    // Packet returned via MCP shows the question and owner's answer.
    let pkt = client
        .call_ok("get_packet", json!({"task_id": t1.as_str()}))
        .await;
    let md = pkt["markdown"].as_str().unwrap();
    assert!(md.contains("## Questions and answers"), "{md}");
    assert!(md.contains("Bearer or Basic auth?"), "{md}");
    assert!(md.contains("Use Bearer token."), "{md}");

    // 3. Ask WITH assume on t2, finish t2, then owner disagree creates exactly 1 follow-up task; agreeing creates none.
    let claim2 = client
        .call_ok(
            "claim",
            json!({"task_id": t2.as_str(), "actor": "agent:alice"}),
        )
        .await;
    let cid2 = ClaimId::new(claim2["claim"]["claim_id"].as_str().unwrap()).unwrap();
    let q_agree = client
        .call_ok(
            "ask",
            json!({"task_id": t2.as_str(), "question": "Monotonic counter?", "assume": "Yes", "actor": "agent:alice"}),
        )
        .await;
    let q_disagree = client
        .call_ok(
            "ask",
            json!({"task_id": t2.as_str(), "question": "Reset on restart?", "assume": "Persist to disk", "actor": "agent:alice"}),
        )
        .await;
    assert_eq!(q_agree["blocked_task"], false);
    assert_eq!(q_disagree["blocked_task"], false);

    use anvil_core::{CheckCompletedData, CheckOutcomeKind, CheckReuseInputs};
    let reuse_inputs = CheckReuseInputs {
        tree: "b".repeat(40),
        command: "cargo test".to_owned(),
        working_dir_rel: ".".to_owned(),
        os: "linux-x86_64".to_owned(),
        program_version: "cargo 1.89".to_owned(),
        setup_commands: Vec::new(),
        check_env: BTreeMap::new(),
    };
    let reuse_key = reuse_inputs.reuse_key().unwrap();
    let _ = store
        .commit_automatic_submit_pass(
            &t2,
            Some(&cid2),
            vec![CheckCompletedData {
                result_id: "RES-t003-mcp-0".to_owned(),
                check_id: None,
                task_id: t2.clone(),
                claim_id: Some(cid2.clone()),
                commit_sha: Some("a".repeat(40)),
                reuse_inputs,
                reuse_key,
                outcome: CheckOutcomeKind::Passed,
                exit_code: Some(0),
                attempt_count: 1,
                test_count: Some(1),
                output_extract: "1 passed".to_owned(),
                next_step: None,
                reused_from_result_id: None,
                duration_ms: 10,
                host_id: None,
                os: None,
                arch: None,
            }],
            ActorId::new("agent:alice").unwrap(),
            now.checked_add_secs(10).unwrap(),
        )
        .unwrap();

    let count_before = store.list_tasks().unwrap().len();
    let agree_res = anvil_actions::questions::answer(
        &store,
        anvil_actions::questions::AnswerRequest {
            question_id: q_agree["question_id"].as_str().unwrap().to_owned(),
            answer: "Yes, monotonic.".to_owned(),
            disagrees: false,
            actor: ActorId::new("human:owner").unwrap(),
            now: now.checked_add_secs(11).unwrap(),
        },
    )
    .unwrap();
    assert!(agree_res.follow_up_task_id.is_none());
    assert_eq!(store.list_tasks().unwrap().len(), count_before);

    let disagree_id_str = q_disagree["question_id"].as_str().unwrap().to_owned();
    let disagree_res = anvil_actions::questions::answer(
        &store,
        anvil_actions::questions::AnswerRequest {
            question_id: disagree_id_str.clone(),
            answer: "Reset to zero on restart.".to_owned(),
            disagrees: true,
            actor: ActorId::new("human:owner").unwrap(),
            now: now.checked_add_secs(12).unwrap(),
        },
    )
    .unwrap();
    let follow_up_id = disagree_res.follow_up_task_id.expect("follow-up task");
    assert_eq!(store.list_tasks().unwrap().len(), count_before + 1);
    let follow_up = store.get_task(&follow_up_id).unwrap();
    assert!(follow_up.title.contains(t2.as_str()));
    assert!(follow_up.title.contains(&disagree_id_str));

    client.shutdown().await;
}
