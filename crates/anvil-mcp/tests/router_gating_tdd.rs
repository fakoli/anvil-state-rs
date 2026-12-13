#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use anvil_mcp::{
    AnvilMcpServer, EXECUTION_TOOL_COUNT, EXECUTION_TOOL_NAMES, HARNESS_ENV_VAR, HarnessKind,
    McpServerConfig, PLANNING_ENV_VAR, PLANNING_TOOL_COUNT, PLANNING_TOOL_NAMES,
    SurfaceActivationReason, TOTAL_TOOL_COUNT, ToolSurface, ToolSurfaceMode, classify_tool,
    detect_harness_from_env, parse_planning_env, resolve_surface_with_env,
};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

fn env_from<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    let map: BTreeMap<&str, &str> = pairs.iter().copied().collect();
    move |key: &str| map.get(key).map(|v| (*v).to_string())
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .expect("workspace root")
        .to_path_buf()
}

#[test]
fn tool_manifests_are_sorted_disjoint_and_complete() {
    assert_eq!(EXECUTION_TOOL_COUNT, 16);
    assert_eq!(PLANNING_TOOL_COUNT, 11);
    assert_eq!(TOTAL_TOOL_COUNT, 27);

    let mut exec_sorted = EXECUTION_TOOL_NAMES.to_vec();
    exec_sorted.sort_unstable();
    exec_sorted.dedup();
    assert_eq!(exec_sorted.as_slice(), &EXECUTION_TOOL_NAMES);

    let mut plan_sorted = PLANNING_TOOL_NAMES.to_vec();
    plan_sorted.sort_unstable();
    plan_sorted.dedup();
    assert_eq!(plan_sorted.as_slice(), &PLANNING_TOOL_NAMES);

    let exec_set: BTreeSet<&str> = EXECUTION_TOOL_NAMES.into_iter().collect();
    let plan_set: BTreeSet<&str> = PLANNING_TOOL_NAMES.into_iter().collect();
    assert!(
        exec_set.is_disjoint(&plan_set),
        "execution and planning surfaces must be disjoint"
    );
    assert_eq!(exec_set.len() + plan_set.len(), TOTAL_TOOL_COUNT);

    for name in EXECUTION_TOOL_NAMES {
        assert_eq!(classify_tool(name), Some(ToolSurface::Execution));
    }
    for name in PLANNING_TOOL_NAMES {
        assert_eq!(classify_tool(name), Some(ToolSurface::Planning));
    }
    assert_eq!(classify_tool("nonexistent_tool"), None);
}

#[test]
fn parse_planning_env_handles_truthy_falsy_unset_and_fail_closed_invalid() {
    assert_eq!(parse_planning_env(None), None);
    assert_eq!(parse_planning_env(Some("")), None);
    assert_eq!(parse_planning_env(Some("   \t ")), None);

    for truthy in ["1", "true", "TRUE", "Yes", "on", " ON ", " 1 "] {
        assert_eq!(
            parse_planning_env(Some(truthy)),
            Some(true),
            "expected truthy for {truthy:?}"
        );
    }

    for falsy in ["0", "false", "FALSE", "no", "off", "maybe", "2", "invalid"] {
        assert_eq!(
            parse_planning_env(Some(falsy)),
            Some(false),
            "expected fail-closed false for {falsy:?}"
        );
    }
}

#[test]
fn harness_detection_and_deferred_loading_capabilities() {
    assert_eq!(detect_harness_from_env(&env_from(&[])), None);

    for env_pairs in [
        &[("CLAUDE_CODE", "1")][..],
        &[("CLAUDECODE", "true")][..],
        &[("CLAUDE_CODE_SESSION_ID", "sess-claude-1")][..],
        &[(HARNESS_ENV_VAR, "claude-code")][..],
        &[(HARNESS_ENV_VAR, "claude")][..],
        &[(HARNESS_ENV_VAR, "CLAUDE_CODE")][..],
    ] {
        let detected = detect_harness_from_env(&env_from(env_pairs));
        assert_eq!(detected, Some(HarnessKind::ClaudeCode));
        assert!(detected.unwrap().supports_deferred_tool_loading());
    }

    for env_pairs in [
        &[("ANTIGRAVITY_SESSION_ID", "sess-agy-1")][..],
        &[("AGY_SESSION_ID", "sess-agy-2")][..],
        &[("ANTIGRAVITY", "1")][..],
        &[("AGY", "yes")][..],
        &[(HARNESS_ENV_VAR, "antigravity")][..],
        &[(HARNESS_ENV_VAR, "agy")][..],
    ] {
        let detected = detect_harness_from_env(&env_from(env_pairs));
        assert_eq!(detected, Some(HarnessKind::Antigravity));
        assert!(detected.unwrap().supports_deferred_tool_loading());
    }

    for env_pairs in [
        &[("CODEX_SESSION_ID", "sess-codex-1")][..],
        &[("CODEX_CLI", "1")][..],
        &[(HARNESS_ENV_VAR, "codex")][..],
    ] {
        let detected = detect_harness_from_env(&env_from(env_pairs));
        assert_eq!(detected, Some(HarnessKind::Codex));
        assert!(!detected.unwrap().supports_deferred_tool_loading());
    }

    for env_pairs in [
        &[("PI_SESSION_ID", "sess-pi-1")][..],
        &[("PI_CODING_AGENT", "1")][..],
        &[(HARNESS_ENV_VAR, "pi")][..],
        &[(HARNESS_ENV_VAR, "pi-coding-agent")][..],
    ] {
        let detected = detect_harness_from_env(&env_from(env_pairs));
        assert_eq!(detected, Some(HarnessKind::Pi));
        assert!(!detected.unwrap().supports_deferred_tool_loading());
    }

    // Explicit ANVIL_HARNESS takes precedence over ambient CLAUDE_CODE.
    let overridden = detect_harness_from_env(&env_from(&[
        ("CLAUDE_CODE", "1"),
        (HARNESS_ENV_VAR, "codex"),
    ]));
    assert_eq!(overridden, Some(HarnessKind::Codex));

    // Unknown harnesses fail closed to non-deferred.
    let unknown = detect_harness_from_env(&env_from(&[(HARNESS_ENV_VAR, "custom-editor")]));
    assert_eq!(unknown, Some(HarnessKind::Other("custom-editor".into())));
    assert!(!unknown.unwrap().supports_deferred_tool_loading());

    // Hostile ANVIL_HARNESS values (oversized, control chars, interior whitespace, secret literals)
    // are rejected fail-closed.
    let oversized = "a".repeat(65);
    for hostile in [
        "",
        "   ",
        oversized.as_str(),
        "claude-code\ninjected",
        "claude code",
        "ghp_0123456789abcdefghijklmnopqrstuvwxyzABCD",
    ] {
        assert_eq!(
            HarnessKind::from_name(hostile),
            None,
            "hostile harness value {hostile:?} must be rejected"
        );
    }

    // Hostile non-empty ANVIL_HARNESS must NOT fall through to ambient CLAUDE_CODE=1.
    let hostile_override = detect_harness_from_env(&env_from(&[
        ("CLAUDE_CODE", "1"),
        (HARNESS_ENV_VAR, "claude-code\ninjected"),
    ]));
    assert_eq!(hostile_override, None);
}

#[test]
fn router_exposes_only_execution_tools_until_planning_is_enabled() {
    let expected_exec: Vec<String> = EXECUTION_TOOL_NAMES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let mut expected_all: Vec<String> = EXECUTION_TOOL_NAMES
        .iter()
        .chain(PLANNING_TOOL_NAMES.iter())
        .map(|s| (*s).to_string())
        .collect();
    expected_all.sort();

    // 1. Default lean mode (unset env, no flags) -> 16 tools.
    let lean = AnvilMcpServer::new_with_env(McpServerConfig::default(), env_from(&[]));
    assert_eq!(
        lean.surface_resolution().mode,
        ToolSurfaceMode::ExecutionOnly
    );
    assert_eq!(
        lean.surface_resolution().reason,
        SurfaceActivationReason::LeanDefault
    );
    assert_eq!(lean.visible_tools().len(), 16);
    assert_eq!(lean.visible_tool_names(), expected_exec);
    for tool in PLANNING_TOOL_NAMES {
        assert!(!lean.has_tool(tool), "lean router must hide {tool}");
    }

    // 2. Non-deferred harnesses (Codex, Pi) -> 16 tools by default.
    for pairs in [
        &[("CODEX_SESSION_ID", "codex-1")][..],
        &[("PI_SESSION_ID", "pi-1")][..],
    ] {
        let srv = AnvilMcpServer::new_with_env(McpServerConfig::default(), env_from(pairs));
        assert_eq!(srv.visible_tools().len(), 16);
        assert_eq!(
            srv.surface_resolution().reason,
            SurfaceActivationReason::LeanDefault
        );
    }

    // 3. Deferred-loading harnesses (Claude Code, Antigravity) -> 27 tools automatically.
    for pairs in [
        &[("CLAUDE_CODE", "1")][..],
        &[("CLAUDE_CODE_SESSION_ID", "cc-1")][..],
        &[("ANTIGRAVITY_SESSION_ID", "agy-1")][..],
        &[("AGY_SESSION_ID", "agy-2")][..],
        &[(HARNESS_ENV_VAR, "claude-code")][..],
        &[(HARNESS_ENV_VAR, "antigravity")][..],
    ] {
        let srv = AnvilMcpServer::new_with_env(McpServerConfig::default(), env_from(pairs));
        assert_eq!(srv.visible_tools().len(), 27);
        assert_eq!(srv.visible_tool_names(), expected_all);
        assert_eq!(
            srv.surface_resolution().mode,
            ToolSurfaceMode::FullWithPlanning
        );
        assert_eq!(
            srv.surface_resolution().reason,
            SurfaceActivationReason::DeferredLoadingHarness
        );
        assert!(srv.surface_resolution().deferred_loading_supported);
    }

    // 4. Explicit --planning CLI flag on non-deferred harness -> 27 tools.
    let cli_planning = AnvilMcpServer::new_with_env(
        McpServerConfig {
            planning_override: Some(true),
            ..Default::default()
        },
        env_from(&[("CODEX_SESSION_ID", "codex-1"), (PLANNING_ENV_VAR, "0")]),
    );
    assert_eq!(cli_planning.visible_tools().len(), 27);
    assert_eq!(
        cli_planning.surface_resolution().reason,
        SurfaceActivationReason::CliPlanningFlag
    );

    // 5. Explicit --no-planning CLI flag on deferred-loading harness -> 16 tools.
    let cli_no_planning = AnvilMcpServer::new_with_env(
        McpServerConfig {
            planning_override: Some(false),
            ..Default::default()
        },
        env_from(&[("CLAUDE_CODE", "1"), (PLANNING_ENV_VAR, "1")]),
    );
    assert_eq!(cli_no_planning.visible_tools().len(), 16);
    assert_eq!(
        cli_no_planning.surface_resolution().reason,
        SurfaceActivationReason::CliExecutionOnlyFlag
    );

    // 6. ANVIL_MCP_PLANNING=1 on non-deferred harness -> 27 tools.
    let env_planning = AnvilMcpServer::new_with_env(
        McpServerConfig::default(),
        env_from(&[("PI_SESSION_ID", "pi-1"), (PLANNING_ENV_VAR, "1")]),
    );
    assert_eq!(env_planning.visible_tools().len(), 27);
    assert_eq!(
        env_planning.surface_resolution().reason,
        SurfaceActivationReason::PlanningEnvEnabled
    );

    // 7. ANVIL_MCP_PLANNING=0 or invalid non-empty value fails closed to 16 even on Claude Code.
    for val in ["0", "false", "off", "bogus"] {
        let srv = AnvilMcpServer::new_with_env(
            McpServerConfig::default(),
            env_from(&[("CLAUDE_CODE", "1"), (PLANNING_ENV_VAR, val)]),
        );
        assert_eq!(srv.visible_tools().len(), 16);
        assert_eq!(
            srv.surface_resolution().reason,
            SurfaceActivationReason::PlanningEnvDisabled
        );
    }

    // 8. Blank ANVIL_MCP_PLANNING="" is treated as unset (preserves deferred-loading auto 27).
    let blank_env = resolve_surface_with_env(
        &McpServerConfig::default(),
        env_from(&[("ANTIGRAVITY_SESSION_ID", "ag-1"), (PLANNING_ENV_VAR, "  ")]),
    );
    assert_eq!(blank_env.mode, ToolSurfaceMode::FullWithPlanning);
    assert_eq!(
        blank_env.reason,
        SurfaceActivationReason::DeferredLoadingHarness
    );

    // 9. Explicit deferred_loading_override controls 27-vs-16 when planning flags are unset.
    let explicit_deferred = AnvilMcpServer::new_with_env(
        McpServerConfig {
            deferred_loading_override: Some(true),
            ..Default::default()
        },
        env_from(&[("CODEX_SESSION_ID", "codex-1")]),
    );
    assert_eq!(explicit_deferred.visible_tools().len(), 27);
    assert_eq!(
        explicit_deferred.surface_resolution().reason,
        SurfaceActivationReason::DeferredLoadingFlag
    );

    let explicit_no_deferred = AnvilMcpServer::new_with_env(
        McpServerConfig {
            deferred_loading_override: Some(false),
            ..Default::default()
        },
        env_from(&[("CLAUDE_CODE", "1")]),
    );
    assert_eq!(explicit_no_deferred.visible_tools().len(), 16);
    assert_eq!(
        explicit_no_deferred.surface_resolution().reason,
        SurfaceActivationReason::LeanDefault
    );

    // 10. Explicit harness_override overrides ambient environment.
    let harness_override_lean = AnvilMcpServer::new_with_env(
        McpServerConfig {
            harness_override: Some("codex".to_string()),
            ..Default::default()
        },
        env_from(&[("CLAUDE_CODE", "1")]),
    );
    assert_eq!(harness_override_lean.visible_tools().len(), 16);
    assert_eq!(
        harness_override_lean.surface_resolution().detected_harness,
        Some(HarnessKind::Codex)
    );
}

async fn send_json_line(writer: &mut tokio::io::DuplexStream, msg: &Value) {
    let mut line = serde_json::to_string(msg).expect("serialize JSON-RPC message");
    line.push('\n');
    writer
        .write_all(line.as_bytes())
        .await
        .expect("write JSON-RPC line");
    writer.flush().await.expect("flush JSON-RPC line");
}

async fn recv_json_line(reader: &mut BufReader<tokio::io::DuplexStream>) -> Value {
    let mut line = String::new();
    let n = reader
        .read_line(&mut line)
        .await
        .expect("read JSON-RPC line");
    assert!(n > 0, "unexpected EOF reading JSON-RPC response");
    serde_json::from_str(&line).expect("parse JSON-RPC response")
}

async fn assert_bundle_tools_retired(
    writer: &mut tokio::io::DuplexStream,
    reader: &mut BufReader<tokio::io::DuplexStream>,
    listed: &[Value],
) {
    let retired = [
        "checkpoint_bundle",
        "claim_bundle",
        "create_bundle",
        "finalize_bundle_review",
        "generate_bundle_packet",
        "get_bundle",
        "list_bundles",
        "reconcile_bundle",
        "record_bundle_review",
        "submit_bundle_progress",
        "supersede_bundle",
        "withdraw_bundle",
    ];
    for name in retired {
        send_json_line(
            writer,
            &json!({
                "jsonrpc": "2.0",
                "id": name,
                "method": "tools/call",
                "params": {"name": name, "arguments": {}},
            }),
        )
        .await;
        let response = recv_json_line(reader).await;
        assert_eq!(response["id"], name);
        assert_eq!(response["error"]["code"], -32602, "{name}: {response}");
        assert_eq!(
            response["error"]["message"], "tool not found",
            "{name}: {response}"
        );
        assert_eq!(classify_tool(name), None);
    }
    for tool in listed {
        let name = tool["name"].as_str().expect("tool name");
        assert!(!name.contains("bundle"), "{name} must not be listed");
    }
}

#[tokio::test]
async fn live_mcp_wire_session_enforces_tools_list_and_call_gating() {
    // --- Session A: Lean 16-tool mode over real rmcp async transport ---
    let (client_to_server_w, client_to_server_r) = tokio::io::duplex(64 * 1024);
    let (server_to_client_w, server_to_client_r) = tokio::io::duplex(64 * 1024);

    let lean_server = AnvilMcpServer::new_with_env(McpServerConfig::default(), env_from(&[]));
    let lean_task = tokio::spawn(async move {
        lean_server
            .serve_transport((client_to_server_r, server_to_client_w))
            .await
    });

    let mut client_w = client_to_server_w;
    let mut client_r = BufReader::new(server_to_client_r);

    send_json_line(
        &mut client_w,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "test-client", "version": "0.1.0" }
            }
        }),
    )
    .await;
    let init_resp = recv_json_line(&mut client_r).await;
    assert_eq!(init_resp["id"], 1);
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "anvil-mcp");
    assert!(init_resp["result"]["capabilities"]["tools"].is_object());

    send_json_line(
        &mut client_w,
        &json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
    )
    .await;

    send_json_line(
        &mut client_w,
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list"
        }),
    )
    .await;
    let list_resp = recv_json_line(&mut client_r).await;
    assert_eq!(list_resp["id"], 2);
    let lean_tools = list_resp["result"]["tools"]
        .as_array()
        .expect("tools array");
    assert_bundle_tools_retired(&mut client_w, &mut client_r, lean_tools).await;
    assert_eq!(lean_tools.len(), 16);
    let lean_names: Vec<&str> = lean_tools
        .iter()
        .map(|t| t["name"].as_str().expect("tool name"))
        .collect();
    assert_eq!(lean_names, EXECUTION_TOOL_NAMES);
    for tool in lean_tools {
        assert_eq!(tool["inputSchema"]["type"], "object");
        assert!(
            tool["description"].as_str().is_some_and(|d| !d.is_empty()),
            "tool must have non-empty description"
        );
        assert_eq!(tool["annotations"]["openWorldHint"], false);
    }

    // Calling a gated planning tool in lean mode must be rejected by ToolRouter.
    send_json_line(
        &mut client_w,
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "init_project",
                "arguments": {}
            }
        }),
    )
    .await;
    let blocked_call = recv_json_line(&mut client_r).await;
    assert_eq!(blocked_call["id"], 3);
    assert_eq!(blocked_call["error"]["code"], -32602);

    // Calling an active execution tool dispatches cleanly through ToolRouter.
    send_json_line(
        &mut client_w,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "get_project_status",
                "arguments": {}
            }
        }),
    )
    .await;
    let status_call = recv_json_line(&mut client_r).await;
    assert_eq!(status_call["id"], 4);
    assert_eq!(
        status_call["result"]["structuredContent"]["command"],
        "get_project_status"
    );

    drop(client_w);
    drop(client_r);
    lean_task
        .await
        .expect("join lean server")
        .expect("clean lean server shutdown");

    // --- Session B: Deferred-loading Claude Code 27-tool mode ---
    let (client_to_server_w, client_to_server_r) = tokio::io::duplex(64 * 1024);
    let (server_to_client_w, server_to_client_r) = tokio::io::duplex(64 * 1024);

    let full_server = AnvilMcpServer::new_with_env(
        McpServerConfig::default(),
        env_from(&[("CLAUDE_CODE_SESSION_ID", "sess-deferred-1")]),
    );
    let full_task = tokio::spawn(async move {
        full_server
            .serve_transport((client_to_server_r, server_to_client_w))
            .await
    });

    let mut client_w = client_to_server_w;
    let mut client_r = BufReader::new(server_to_client_r);

    send_json_line(
        &mut client_w,
        &json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "claude-code", "version": "1.0.0" }
            }
        }),
    )
    .await;
    let init_full = recv_json_line(&mut client_r).await;
    assert_eq!(init_full["id"], 10);

    send_json_line(
        &mut client_w,
        &json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }),
    )
    .await;

    send_json_line(
        &mut client_w,
        &json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/list"
        }),
    )
    .await;
    let full_list = recv_json_line(&mut client_r).await;
    let full_tools = full_list["result"]["tools"]
        .as_array()
        .expect("full tools array");
    assert_bundle_tools_retired(&mut client_w, &mut client_r, full_tools).await;
    assert_eq!(full_tools.len(), 27);

    let mut expected_all: Vec<&str> = EXECUTION_TOOL_NAMES
        .iter()
        .chain(PLANNING_TOOL_NAMES.iter())
        .copied()
        .collect();
    expected_all.sort_unstable();
    let full_names: Vec<&str> = full_tools
        .iter()
        .map(|t| t["name"].as_str().expect("tool name"))
        .collect();
    assert_eq!(full_names, expected_all);

    // Calling planning tool `describe_surface` succeeds in full 27-tool mode.
    send_json_line(
        &mut client_w,
        &json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "describe_surface",
                "arguments": {}
            }
        }),
    )
    .await;
    let describe_resp = recv_json_line(&mut client_r).await;
    assert_eq!(describe_resp["id"], 12);
    assert_eq!(describe_resp["result"]["isError"], false);
    let data = &describe_resp["result"]["structuredContent"]["data"];
    assert_eq!(data["visible_tool_count"], 27);
    assert_eq!(data["planning_enabled"], true);
    assert_eq!(data["detected_harness"], "claude-code");
    assert_eq!(data["deferred_loading_supported"], true);

    drop(client_w);
    drop(client_r);
    full_task
        .await
        .expect("join full server")
        .expect("clean full server shutdown");
}

#[test]
fn rmcp_features_exclude_reqwest_oauth2_and_preserve_order() {
    // 1. Runtime proof that serde_json/preserve_order is absent.
    let mut map = Map::new();
    map.insert("zeta".to_string(), json!(1));
    map.insert("alpha".to_string(), json!(2));
    map.insert("middle".to_string(), json!(3));
    let keys: Vec<&str> = map.keys().map(String::as_str).collect();
    assert_eq!(keys, vec!["alpha", "middle", "zeta"]);

    // 2. Root Cargo.toml pins rmcp 3.12 with default-features = false and minimal stdio features.
    let root_toml =
        std::fs::read_to_string(repo_root().join("Cargo.toml")).expect("read root Cargo.toml");
    let rmcp_line = root_toml
        .lines()
        .find(|line| line.trim_start().starts_with("rmcp ="))
        .expect("rmcp workspace dependency");
    assert!(
        rmcp_line.contains("3.12"),
        "rmcp must pin 3.12: {rmcp_line}"
    );
    assert!(
        rmcp_line.contains("default-features = false"),
        "rmcp must disable default features: {rmcp_line}"
    );
    for feat in ["\"server\"", "\"macros\"", "\"transport-io\""] {
        assert!(
            rmcp_line.contains(feat),
            "rmcp must enable {feat}: {rmcp_line}"
        );
    }

    // 3. Cargo.lock contains rmcp 3.12, excludes oauth2 and banned YAML crates globally,
    //    and proves rmcp / anvil-mcp / core offline crates never transitively depend on
    //    `reqwest`, `oauth2`, or opt-in `anvil-llm` (A006).
    let lock =
        std::fs::read_to_string(repo_root().join("Cargo.lock")).expect("read root Cargo.lock");
    assert!(
        lock.contains("name = \"rmcp\""),
        "Cargo.lock must contain rmcp"
    );
    for forbidden in [
        "name = \"oauth2\"",
        "name = \"serde_yaml\"",
        "name = \"serde_yml\"",
        "name = \"serde_yaml_ng\"",
        "name = \"serde_norway\"",
        "name = \"yaml_serde\"",
        "name = \"unsafe_libyaml\"",
    ] {
        assert!(
            !lock.contains(forbidden),
            "Cargo.lock must NOT pull forbidden crate {forbidden}"
        );
    }

    let lock_deps = parse_cargo_lock_dependency_graph(&lock);
    for root_pkg in [
        "rmcp",
        "anvil-mcp",
        "anvil-core",
        "anvil-store",
        "anvil-cli",
    ] {
        let reachable = transitive_closure(&lock_deps, root_pkg);
        assert!(
            reachable.contains(root_pkg),
            "Cargo.lock must include package {root_pkg}"
        );
        for forbidden in ["reqwest", "oauth2", "anvil-llm"] {
            assert!(
                !reachable.contains(forbidden),
                "core package {root_pkg} must NOT transitively depend on {forbidden} (A006)"
            );
        }
    }
}

fn parse_cargo_lock_dependency_graph(
    lock: &str,
) -> std::collections::BTreeMap<String, Vec<String>> {
    let mut graph: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    let mut current_name: Option<String> = None;
    let mut in_deps = false;

    for raw_line in lock.lines() {
        let line = raw_line.trim();
        if line == "[[package]]" {
            current_name = None;
            in_deps = false;
            continue;
        }
        if let Some(rest) = line.strip_prefix("name = \"")
            && let Some(name) = rest.strip_suffix('"')
        {
            current_name = Some(name.to_owned());
            graph.entry(name.to_owned()).or_default();
            in_deps = false;
            continue;
        }
        if line == "dependencies = [" {
            in_deps = true;
            continue;
        }
        if in_deps {
            if line == "]" {
                in_deps = false;
                continue;
            }
            let dep_entry = line.trim_end_matches(',').trim_matches('"');
            if let Some(dep_name) = dep_entry.split_whitespace().next()
                && !dep_name.is_empty()
                && let Some(ref owner) = current_name
            {
                graph
                    .entry(owner.clone())
                    .or_default()
                    .push(dep_name.to_owned());
            }
        }
    }

    graph
}

fn transitive_closure(
    graph: &std::collections::BTreeMap<String, Vec<String>>,
    start: &str,
) -> std::collections::BTreeSet<String> {
    let mut visited = std::collections::BTreeSet::new();
    let mut stack = vec![start.to_owned()];
    while let Some(pkg) = stack.pop() {
        if !visited.insert(pkg.clone()) {
            continue;
        }
        if let Some(deps) = graph.get(&pkg) {
            for dep in deps {
                if !visited.contains(dep) {
                    stack.push(dep.clone());
                }
            }
        }
    }
    visited
}
