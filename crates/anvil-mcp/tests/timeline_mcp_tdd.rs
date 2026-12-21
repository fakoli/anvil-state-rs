#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! MCP parity and side-effect-free read tests for `get_task` timeline selection
//! (`v0.6-delivery-timeline:T005`, `R003`, `R004`, `R010`).

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use anvil_actions::timeline::{TaskTimelineRequest, explain_task_timeline};
use anvil_core::{
    ActorId, ApprovalAuthority, EvidenceGatePolicy, NoticeInput, NoticeKind, ProjectId,
    StateLayout, TaskId, Timestamp, inspect_open_notices, record_notice,
};
use anvil_mcp::{AnvilMcpServer, McpServerConfig, TOTAL_TOOL_COUNT};
use anvil_store::Store;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};

const SAMPLE_PRD: &str = "\
# Timeline MCP PRD

## Summary

Verify MCP get_task timeline parity with anvil-actions.

## Goals

- Expose read-only scoped task timeline through MCP get_task.

## Requirements

- R001: Keep timeline parity between MCP and shared actions.

## Features

### F001: Scoped Timeline
**Requirements:** R001

## Tasks

### T001: First task
**Feature:** F001
**Priority:** high
**Acceptance criteria:**
- Task completes with verifiable proof.
**Verification:**
- `cargo test`

### T002: Dependent task
**Feature:** F001
**Priority:** medium
**Depends on:** T001
**Acceptance criteria:**
- Waits on T001 before becoming ready.
**Verification:**
- `cargo test`
";

fn fixture_actor() -> ActorId {
    ActorId::new("human:lead").unwrap()
}

fn git(repo: &Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .current_dir(repo)
        .args(["-c", "commit.gpgsign=false"])
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn init_git_repo(repo: &Path) {
    fs::create_dir_all(repo).unwrap();
    git(repo, &["init", "-b", "main"]);
    git(
        repo,
        &["config", "user.email", "timeline-test@example.test"],
    );
    git(repo, &["config", "user.name", "Timeline Test"]);
    fs::write(repo.join("README.md"), "# Timeline Fixture\n").unwrap();
    git(repo, &["add", "README.md"]);
    git(repo, &["commit", "-m", "initial"]);
}

fn init_fixture(repo: &Path, home: &Path) -> PathBuf {
    let rust_home = home.join(".anvil-rs");
    let paths =
        anvil_store::resolve_workspace_paths_in_rust_home(repo, &rust_home, StateLayout::Home)
            .unwrap();
    Store::init(
        &paths.state_dir,
        ProjectId::new("timeline-mcp-demo").unwrap(),
        "Timeline MCP Demo",
        fixture_actor(),
        Timestamp::now(),
        EvidenceGatePolicy::default(),
    )
    .unwrap();
    fs::create_dir_all(&paths.managed_prds_dir).unwrap();
    paths.state_dir
}

struct McpHarness {
    client: BufReader<DuplexStream>,
    next_id: u64,
    server_task: tokio::task::JoinHandle<()>,
}

impl McpHarness {
    async fn start(repo: &Path, home: &Path, read_only: bool) -> Self {
        let rust_home = home.join(".anvil-rs").to_string_lossy().into_owned();
        let home_str = home.to_string_lossy().into_owned();
        let config = McpServerConfig {
            project_root: Some(repo.to_path_buf()),
            actor: Some("agent:mcp-timeline".to_owned()),
            read_only,
            ..McpServerConfig::default()
        };
        let server = AnvilMcpServer::new_with_env(config, move |key| match key {
            "HOME" | "USERPROFILE" => Some(home_str.clone()),
            "ANVIL_RS_HOME" => Some(rust_home.clone()),
            _ => None,
        });
        let (client_stream, server_stream) = tokio::io::duplex(512 * 1024);
        let server_task = tokio::spawn(async move {
            drop(server.serve_transport(server_stream).await);
        });
        let mut harness = Self {
            client: BufReader::new(client_stream),
            next_id: 1,
            server_task,
        };
        let init_resp = harness
            .rpc(
                "initialize",
                json!({
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": { "name": "timeline-mcp-tdd", "version": "0.1.0" }
                }),
            )
            .await;
        assert!(
            init_resp.get("result").is_some(),
            "init failed: {init_resp}"
        );
        harness.notify("notifications/initialized", json!({})).await;
        harness
    }

    async fn notify(&mut self, method: &str, params: Value) {
        let msg = json!({ "jsonrpc": "2.0", "method": method, "params": params });
        let mut line = serde_json::to_string(&msg).unwrap();
        line.push('\n');
        self.client
            .get_mut()
            .write_all(line.as_bytes())
            .await
            .unwrap();
        self.client.get_mut().flush().await.unwrap();
    }

    async fn rpc(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let msg = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
        let mut line = serde_json::to_string(&msg).unwrap();
        line.push('\n');
        self.client
            .get_mut()
            .write_all(line.as_bytes())
            .await
            .unwrap();
        self.client.get_mut().flush().await.unwrap();

        loop {
            let mut resp_line = String::new();
            let n = self.client.read_line(&mut resp_line).await.unwrap();
            assert!(n > 0, "MCP server closed stream before replying to id={id}");
            let parsed: Value = serde_json::from_str(&resp_line).unwrap();
            if parsed.get("id").and_then(Value::as_u64) == Some(id) {
                return parsed;
            }
        }
    }

    async fn call_tool(&mut self, name: &str, arguments: Value) -> Value {
        let resp = self
            .rpc(
                "tools/call",
                json!({ "name": name, "arguments": arguments }),
            )
            .await;
        if let Some(err) = resp.get("error") {
            return json!({ "rpc_error": err });
        }
        let result = resp.get("result").expect("tools/call must return result");
        if let Some(sc) = result.get("structuredContent") {
            return sc.clone();
        }
        json!({ "tool_error": result })
    }

    async fn shutdown(self) {
        drop(self.client);
        self.server_task.await.unwrap();
    }
}

async fn setup_multi_attempt_fixture() -> (TempDir, PathBuf, PathBuf, PathBuf, String, String) {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();
    init_git_repo(&repo);
    let state_dir = init_fixture(&repo, &home);

    let prd_file = repo.join("prd.md");
    fs::write(&prd_file, SAMPLE_PRD).unwrap();

    let mut mcp = McpHarness::start(&repo, &home, false).await;
    let parsed = mcp
        .call_tool("parse_prd", json!({ "file": prd_file.to_string_lossy() }))
        .await;
    assert_eq!(parsed["ok"], true, "parse_prd failed: {parsed}");

    // Approve and plan via shared actions.
    {
        use anvil_actions::plan::{approve, plan};
        let store = Store::open(&state_dir).unwrap();
        let prd = store.list_prds().unwrap().into_iter().next().unwrap();
        let authority = ApprovalAuthority::human_confirmed(fixture_actor());
        let now = Timestamp::now();
        approve(&store, &prd, None, Some(&authority), fixture_actor(), now).unwrap();
        let approved = store.get_prd(&prd.prd_id).unwrap();
        let source = fs::read_to_string(store.managed_prd_path(&prd.prd_id)).unwrap();
        plan(&store, &approved, &source, false, fixture_actor(), now).unwrap();
    }

    // Attempt 1: claim T001 then release.
    let claim1 = mcp.call_tool("claim", json!({ "task_id": "T001" })).await;
    assert_eq!(claim1["ok"], true, "claim1 failed: {claim1}");
    let claim1_id = claim1["data"]["claim"]["claim_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let rel1 = mcp
        .call_tool(
            "release",
            json!({ "claim_id": claim1_id, "reason": "handoff" }),
        )
        .await;
    assert_eq!(rel1["ok"], true, "release1 failed: {rel1}");

    // Attempt 2: claim T001 again.
    let claim2 = mcp.call_tool("claim", json!({ "task_id": "T001" })).await;
    assert_eq!(claim2["ok"], true, "claim2 failed: {claim2}");
    let claim2_id = claim2["data"]["claim"]["claim_id"]
        .as_str()
        .unwrap()
        .to_owned();

    mcp.shutdown().await;
    (tmp, repo, home, state_dir, claim1_id, claim2_id)
}

#[tokio::test]
async fn mcp_get_task_omitting_timeline_preserves_existing_response_and_tool_count() {
    let (_tmp, repo, home, _state_dir, _c1, _c2) = setup_multi_attempt_fixture().await;
    let mut mcp = McpHarness::start(&repo, &home, false).await;

    // Tool count remains unchanged (no new MCP tool).
    let list_resp = mcp.rpc("tools/list", json!({})).await;
    let tools = list_resp["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), TOTAL_TOOL_COUNT);

    // Omitting `timeline` returns the exact existing get_task payload shape.
    let resp = mcp
        .call_tool("get_task", json!({ "task_id": "T001" }))
        .await;
    assert_eq!(resp["ok"], true, "get_task failed: {resp}");
    let data = resp["data"].as_object().unwrap();
    assert!(data.contains_key("task"));
    assert!(data.contains_key("active_claim"));
    assert!(data.contains_key("evidence_attempt_count"));
    assert!(data.contains_key("landed"));
    assert!(!data.contains_key("timeline"));
    assert!(!data.contains_key("encoded_page_bytes"));

    // Passing timeline options without `timeline: true` fails closed.
    let bad_opts = mcp
        .call_tool("get_task", json!({ "task_id": "T001", "limit": 10 }))
        .await;
    assert_eq!(bad_opts["ok"], false);
    assert_eq!(bad_opts["error"]["code"], "invalid_input");

    // External file arguments are rejected fail-closed (`deny_unknown_fields`).
    for external_key in ["observations", "observations_file", "file", "path"] {
        let mut args = serde_json::Map::new();
        args.insert("task_id".to_owned(), json!("T001"));
        args.insert("timeline".to_owned(), json!(true));
        args.insert(external_key.to_owned(), json!("/tmp/external.jsonl"));
        let rej = mcp.call_tool("get_task", Value::Object(args)).await;
        assert!(
            rej.get("rpc_error").is_some() || rej.get("tool_error").is_some(),
            "external file argument `{external_key}` must be rejected: {rej}"
        );
    }

    mcp.shutdown().await;
}

#[tokio::test]
async fn mcp_get_task_timeline_matches_shared_action_items_ordering_snapshot_bounds_and_errors() {
    let (_tmp, repo, home, state_dir, claim1_id, claim2_id) = setup_multi_attempt_fixture().await;
    let mut mcp = McpHarness::start(&repo, &home, true).await;

    // 1. Full timeline parity with `explain_task_timeline`.
    let action_req = TaskTimelineRequest::for_task(TaskId::new("T001").unwrap(), Timestamp::now());
    let expected = explain_task_timeline(&state_dir, &action_req).unwrap();

    let mcp_resp = mcp
        .call_tool("get_task", json!({ "task_id": "T001", "timeline": true }))
        .await;
    assert_eq!(mcp_resp["ok"], true, "mcp timeline failed: {mcp_resp}");
    let data = &mcp_resp["data"];

    assert_eq!(data["task_id"], json!(expected.task_id));
    assert_eq!(data["prd_id"], json!(expected.prd_id));
    assert_eq!(data["task_status"], json!(expected.task_status));
    assert_eq!(
        data["encoded_page_bytes"],
        json!(expected.encoded_page_bytes)
    );
    assert_eq!(data["timeline"], json!(expected.page));

    let mcp_items = data["timeline"]["items"].as_array().unwrap();
    assert_eq!(mcp_items.len(), expected.page.items.len());
    for (mcp_item, act_item) in mcp_items.iter().zip(expected.page.items.iter()) {
        assert_eq!(mcp_item["source"], json!(act_item.source));
        assert_eq!(mcp_item["kind"], json!(act_item.kind));
    }
    assert_eq!(data["timeline"]["snapshot"], json!(expected.page.snapshot));
    assert_eq!(
        data["timeline"]["stop_reason"],
        json!(expected.page.stop_reason)
    );
    assert_eq!(
        data["timeline"]["next_cursor"],
        json!(expected.page.next_cursor)
    );
    assert_eq!(data["attempts"].as_array().unwrap().len(), 2);

    // 2. Generation and claim_id selection parity.
    let gen1_req = TaskTimelineRequest::for_task(TaskId::new("T001").unwrap(), Timestamp::now())
        .with_generation(1);
    let expected_gen1 = explain_task_timeline(&state_dir, &gen1_req).unwrap();
    let mcp_gen1 = mcp
        .call_tool(
            "get_task",
            json!({ "task_id": "T001", "timeline": true, "generation": 1 }),
        )
        .await;
    assert_eq!(mcp_gen1["ok"], true);
    assert_eq!(mcp_gen1["data"]["timeline"], json!(expected_gen1.page));

    let mcp_claim2 = mcp
        .call_tool(
            "get_task",
            json!({ "task_id": "T001", "timeline": true, "claim_id": claim2_id }),
        )
        .await;
    assert_eq!(mcp_claim2["ok"], true);
    let c2_attempts = mcp_claim2["data"]["attempts"].as_array().unwrap();
    assert_eq!(c2_attempts.len(), 1);
    assert_eq!(c2_attempts[0]["claim_id"], json!(claim2_id));
    assert_ne!(c2_attempts[0]["claim_id"], json!(claim1_id));

    // 3. Cursor pagination matches full snapshot item-for-item with zero drops/duplicates.
    let mut collected_sources = Vec::new();
    let mut cursor: Option<String> = None;
    let mut first_snapshot: Option<Value> = None;
    loop {
        let mut args = json!({ "task_id": "T001", "timeline": true, "limit": 2 });
        if let Some(ref cur) = cursor {
            args["cursor"] = json!(cur);
        }
        let page_resp = mcp.call_tool("get_task", args).await;
        assert_eq!(page_resp["ok"], true, "paged timeline failed: {page_resp}");
        let page = &page_resp["data"]["timeline"];
        if let Some(ref snap) = first_snapshot {
            assert_eq!(&page["snapshot"], snap);
        } else {
            first_snapshot = Some(page["snapshot"].clone());
        }
        for item in page["items"].as_array().unwrap() {
            collected_sources.push(item["source"].clone());
        }
        match page["next_cursor"].as_str() {
            Some(next) => cursor = Some(next.to_owned()),
            None => break,
        }
    }
    let expected_sources: Vec<Value> = expected
        .page
        .items
        .iter()
        .map(|i| json!(i.source))
        .collect();
    assert_eq!(collected_sources, expected_sources);
    let unique: BTreeSet<String> = collected_sources.iter().map(Value::to_string).collect();
    assert_eq!(unique.len(), collected_sources.len());

    // 4. Error parity for invalid cursor and out-of-range limit.
    let bad_cursor_req =
        TaskTimelineRequest::for_task(TaskId::new("T001").unwrap(), Timestamp::now())
            .with_cursor("not-a-valid-cursor");
    let expected_err = explain_task_timeline(&state_dir, &bad_cursor_req)
        .unwrap_err()
        .into_refusal();
    let mcp_bad_cursor = mcp
        .call_tool(
            "get_task",
            json!({ "task_id": "T001", "timeline": true, "cursor": "not-a-valid-cursor" }),
        )
        .await;
    assert_eq!(mcp_bad_cursor["ok"], false);
    assert_eq!(mcp_bad_cursor["error"]["code"], json!(expected_err.code()));
    assert!(mcp_bad_cursor["error"]["next_command"].is_string());

    let mcp_bad_limit = mcp
        .call_tool(
            "get_task",
            json!({ "task_id": "T001", "timeline": true, "limit": 201 }),
        )
        .await;
    assert_eq!(mcp_bad_limit["ok"], false);
    assert_eq!(mcp_bad_limit["error"]["code"], "invalid_input");

    mcp.shutdown().await;
}

#[tokio::test]
async fn mcp_get_task_timeline_is_side_effect_free_on_notices_and_stale_or_missing_state() {
    let (_tmp, repo, home, state_dir, _c1, _c2) = setup_multi_attempt_fixture().await;

    // Record an open notice for the MCP actor; timeline reads must NOT consume or attach it (R010).
    record_notice(
        &state_dir,
        NoticeInput {
            kind: NoticeKind::OneTimeEvent,
            code: "timeline_read_notice_check".to_owned(),
            loss: "pending one-time notice must remain unconsumed".to_owned(),
            next_command: "anvil-rs status".to_owned(),
            source: "mcp".to_owned(),
            audience: Some("agent:mcp-timeline".to_owned()),
        },
        Timestamp::now(),
    )
    .unwrap();
    let notices_before =
        inspect_open_notices(&state_dir, Some("agent:mcp-timeline"), false).unwrap();
    assert_eq!(notices_before.len(), 1);

    let events_before = fs::read(state_dir.join("events.jsonl")).unwrap();

    let mut mcp = McpHarness::start(&repo, &home, false).await;
    let resp = mcp
        .call_tool("get_task", json!({ "task_id": "T001", "timeline": true }))
        .await;
    assert_eq!(resp["ok"], true, "timeline read failed: {resp}");
    assert!(
        resp["data"].get("notices").is_none(),
        "timeline read must not deliver or attach notices: {resp}"
    );
    let notices_after =
        inspect_open_notices(&state_dir, Some("agent:mcp-timeline"), false).unwrap();
    assert_eq!(
        notices_after.len(),
        1,
        "timeline read must not consume open notices"
    );
    assert_eq!(
        fs::read(state_dir.join("events.jsonl")).unwrap(),
        events_before
    );

    // Corrupt/append unprojected trailing bytes to events.jsonl -> fail closed with typed store_error
    // without repairing or rewriting events.jsonl.
    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(state_dir.join("events.jsonl"))
            .unwrap();
        writeln!(f, "{{\"unprojected\":true}}").unwrap();
    }
    let stale_bytes = fs::read(state_dir.join("events.jsonl")).unwrap();
    let stale_resp = mcp
        .call_tool("get_task", json!({ "task_id": "T001", "timeline": true }))
        .await;
    assert_eq!(stale_resp["ok"], false);
    assert_eq!(stale_resp["error"]["code"], "store_error");
    assert_eq!(
        fs::read(state_dir.join("events.jsonl")).unwrap(),
        stale_bytes
    );

    // Missing/uninitialized state dir fails closed without creating `.anvil-rs`.
    let empty_dir = _tmp.path().join("uninitialized-state");
    let missing_resp = mcp
        .call_tool(
            "get_task",
            json!({
                "task_id": "T001",
                "timeline": true,
                "state_dir": empty_dir.to_string_lossy(),
            }),
        )
        .await;
    assert_eq!(missing_resp["ok"], false);
    assert_eq!(missing_resp["error"]["code"], "not_initialized");
    assert!(
        !empty_dir.exists(),
        "timeline read must not create missing state_dir"
    );

    mcp.shutdown().await;
}

#[tokio::test]
async fn mcp_get_task_timeline_rejects_ambiguous_bare_task_and_resolves_with_prd_scope() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();
    init_git_repo(&repo);
    let state_dir = init_fixture(&repo, &home);

    let prd_a = repo.join("prd-a.md");
    let prd_b = repo.join("prd-b.md");
    fs::write(&prd_a, SAMPLE_PRD).unwrap();
    fs::write(
        &prd_b,
        SAMPLE_PRD.replace("# Timeline MCP PRD", "# Timeline MCP PRD B"),
    )
    .unwrap();

    let mut mcp = McpHarness::start(&repo, &home, false).await;
    assert_eq!(
        mcp.call_tool(
            "parse_prd",
            json!({ "id": "alpha", "file": prd_a.to_string_lossy() })
        )
        .await["ok"],
        true
    );
    assert_eq!(
        mcp.call_tool(
            "parse_prd",
            json!({ "id": "beta", "file": prd_b.to_string_lossy() })
        )
        .await["ok"],
        true
    );

    {
        use anvil_actions::plan::{approve, plan};
        let store = Store::open(&state_dir).unwrap();
        let authority = ApprovalAuthority::human_confirmed(fixture_actor());
        let now = Timestamp::now();
        for prd in store.list_prds().unwrap() {
            approve(&store, &prd, None, Some(&authority), fixture_actor(), now).unwrap();
            let approved = store.get_prd(&prd.prd_id).unwrap();
            let source = fs::read_to_string(store.managed_prd_path(&prd.prd_id)).unwrap();
            plan(&store, &approved, &source, true, fixture_actor(), now).unwrap();
        }
    }

    // Bare T001 across two PRDs must fail closed with ambiguous_task_id.
    let amb = mcp
        .call_tool("get_task", json!({ "task_id": "T001", "timeline": true }))
        .await;
    assert_eq!(amb["ok"], false);
    assert_eq!(amb["error"]["code"], "ambiguous_task_id");

    // Passing `prd: "alpha"` resolves cleanly to PRD-alpha.
    let scoped = mcp
        .call_tool(
            "get_task",
            json!({ "task_id": "T001", "prd": "alpha", "timeline": true }),
        )
        .await;
    assert_eq!(scoped["ok"], true, "scoped timeline failed: {scoped}");
    assert_eq!(scoped["data"]["prd_id"], "PRD-alpha");
    assert_eq!(scoped["data"]["task_id"], "alpha:T001");

    // Qualified task ID resolves cleanly without explicit `prd`.
    let qualified = mcp
        .call_tool(
            "get_task",
            json!({ "task_id": "beta:T001", "timeline": true }),
        )
        .await;
    assert_eq!(
        qualified["ok"], true,
        "qualified timeline failed: {qualified}"
    );
    assert_eq!(qualified["data"]["prd_id"], "PRD-beta");
    assert_eq!(qualified["data"]["task_id"], "beta:T001");

    mcp.shutdown().await;
}
