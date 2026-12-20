#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use anvil_mcp::{
    AnvilMcpServer, HARNESS_ENV_VAR, HarnessKind, McpServerConfig, TOTAL_TOOL_COUNT,
    detect_harness_from_env,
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

const EXPECTED_TOOLS: [&str; 12] = [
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
];

#[test]
fn harness_detection_preserves_claim_identity() {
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
    }

    for env_pairs in [
        &[("CODEX_SESSION_ID", "sess-codex-1")][..],
        &[("CODEX_CLI", "1")][..],
        &[(HARNESS_ENV_VAR, "codex")][..],
    ] {
        let detected = detect_harness_from_env(&env_from(env_pairs));
        assert_eq!(detected, Some(HarnessKind::Codex));
    }

    for env_pairs in [
        &[("PI_SESSION_ID", "sess-pi-1")][..],
        &[("PI_CODING_AGENT", "1")][..],
        &[(HARNESS_ENV_VAR, "pi")][..],
        &[(HARNESS_ENV_VAR, "pi-coding-agent")][..],
    ] {
        let detected = detect_harness_from_env(&env_from(env_pairs));
        assert_eq!(detected, Some(HarnessKind::Pi));
    }

    // Explicit ANVIL_HARNESS takes precedence over ambient CLAUDE_CODE.
    let overridden = detect_harness_from_env(&env_from(&[
        ("CLAUDE_CODE", "1"),
        (HARNESS_ENV_VAR, "codex"),
    ]));
    assert_eq!(overridden, Some(HarnessKind::Codex));

    let unknown = detect_harness_from_env(&env_from(&[(HARNESS_ENV_VAR, "custom-editor")]));
    assert_eq!(unknown, Some(HarnessKind::Other("custom-editor".into())));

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
fn all_harnesses_share_the_same_router_even_with_legacy_environment_settings() {
    assert_eq!(TOTAL_TOOL_COUNT, EXPECTED_TOOLS.len());
    for harness in ["claude-code", "antigravity", "codex", "pi", "custom-editor"] {
        for planning in ["1", "0", "invalid"] {
            let server = AnvilMcpServer::new_with_env(
                McpServerConfig {
                    harness_override: Some(harness.to_owned()),
                    ..Default::default()
                },
                env_from(&[("ANVIL_MCP_PLANNING", planning)]),
            );
            assert_eq!(server.visible_tool_names(), EXPECTED_TOOLS, "{harness}");
        }
    }
}

fn description_chars(value: &Value) -> usize {
    match value {
        Value::Object(map) => map
            .iter()
            .map(|(key, value)| {
                if key == "description" {
                    value.as_str().expect("description string").chars().count()
                } else {
                    description_chars(value)
                }
            })
            .sum(),
        Value::Array(values) => values.iter().map(description_chars).sum(),
        _ => 0,
    }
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

async fn assert_retired_tools_rejected(
    writer: &mut tokio::io::DuplexStream,
    reader: &mut BufReader<tokio::io::DuplexStream>,
) {
    let retired = [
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
    }
}

#[tokio::test]
async fn gap_surface_10_live_clients_receive_identical_strict_tools_with_bounded_descriptions() {
    let mut reference = None;
    for client in ["test-client", "claude-code", "antigravity", "codex", "pi"] {
        let tools = query_tools(client).await;
        assert_eq!(reference.get_or_insert_with(|| tools.clone()), &tools);
    }
}

async fn query_tools(client: &str) -> Value {
    let (client_to_server_w, client_to_server_r) = tokio::io::duplex(64 * 1024);
    let (server_to_client_w, server_to_client_r) = tokio::io::duplex(64 * 1024);

    let server = AnvilMcpServer::new_with_env(
        McpServerConfig::default(),
        env_from(&[(HARNESS_ENV_VAR, client)]),
    );
    let server_task = tokio::spawn(async move {
        server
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
                "clientInfo": { "name": client, "version": "0.1.0" }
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
    let tools = &list_resp["result"]["tools"];
    let descriptions = description_chars(tools);
    assert!(
        descriptions <= 10_000,
        "{descriptions} description characters"
    );
    let listed = tools.as_array().expect("tools array");
    let names: Vec<&str> = listed
        .iter()
        .map(|tool| tool["name"].as_str().expect("tool name"))
        .collect();
    assert_eq!(names, EXPECTED_TOOLS);
    for tool in listed {
        assert_eq!(tool["inputSchema"]["type"], "object");
        assert_eq!(tool["inputSchema"]["additionalProperties"], false);
        assert!(tool["description"].as_str().is_some_and(|d| !d.is_empty()));
        let name = &tool["name"];
        assert_eq!(
            tool["annotations"]["openWorldHint"],
            name == "add_task" || name == "claim" || name == "submit"
        );
        if name == "submit" || name == "apply" || name == "parse_prd" {
            assert_eq!(tool["annotations"]["destructiveHint"], true);
        }
        send_json_line(
            &mut client_w,
            &json!({
                "jsonrpc": "2.0", "id": name, "method": "tools/call",
                "params": {"name": name, "arguments": {"unknown_option": true}}
            }),
        )
        .await;
        let response = recv_json_line(&mut client_r).await;
        assert_eq!(response["id"], *name);
        assert_eq!(response["result"]["isError"], true, "{response}");
        assert!(response.to_string().contains("unknown field"), "{response}");
    }
    assert_retired_tools_rejected(&mut client_w, &mut client_r).await;

    send_json_line(
        &mut client_w,
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "status",
                "arguments": {}
            }
        }),
    )
    .await;
    let status_call = recv_json_line(&mut client_r).await;
    assert_eq!(status_call["id"], 4);
    assert_eq!(
        status_call["result"]["structuredContent"]["command"],
        "status"
    );

    drop(client_w);
    drop(client_r);
    server_task
        .await
        .expect("join server")
        .expect("clean server shutdown");

    tools.clone()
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
