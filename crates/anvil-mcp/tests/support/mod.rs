//! Shared wire client for the integration suites. Keep protocol failures
//! distinct from errors returned by a successfully dispatched tool.

use std::path::Path;

use anvil_core::ActorId;
use anvil_mcp::{AnvilMcpServer, McpServerError};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream};

#[derive(Debug)]
pub struct LiveMcpClient {
    stream: BufReader<DuplexStream>,
    next_id: u64,
    server_task: tokio::task::JoinHandle<Result<(), McpServerError>>,
}

impl LiveMcpClient {
    pub async fn start(server: AnvilMcpServer, name: &str, version: &str, capacity: usize) -> Self {
        let (stream, transport) = tokio::io::duplex(capacity);
        let mut client = Self {
            stream: BufReader::new(stream),
            next_id: 1,
            server_task: tokio::spawn(server.serve_transport(transport)),
        };
        let init = client
            .request(
                "initialize",
                json!({
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": { "name": name, "version": version }
                }),
            )
            .await;
        assert_eq!(init["result"]["serverInfo"]["name"], "anvil-mcp", "{init}");
        assert!(init["result"]["capabilities"]["tools"].is_object());
        client
            .send(json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }))
            .await;
        client
    }

    async fn send(&mut self, frame: Value) {
        let mut line = serde_json::to_vec(&frame).unwrap();
        line.push(b'\n');
        self.stream.get_mut().write_all(&line).await.unwrap();
        self.stream.get_mut().flush().await.unwrap();
    }

    pub async fn request_with_id(
        &mut self,
        id: Value,
        method: &str,
        params: Option<Value>,
    ) -> Value {
        let mut request = json!({"jsonrpc": "2.0", "id": id, "method": method});
        if let Some(params) = params {
            request["params"] = params;
        }
        self.send(request).await;
        loop {
            let mut line = String::new();
            let read = self.stream.read_line(&mut line).await.unwrap();
            assert_ne!(read, 0, "unexpected EOF waiting for {method}");
            let response: Value = serde_json::from_str(&line).expect("valid JSON-RPC frame");
            assert_eq!(response["jsonrpc"], "2.0");
            if response.get("id").is_none() && response["method"].is_string() {
                continue; // Server notification.
            }
            assert_eq!(response["id"], id, "mismatched {method} response ID");
            return response;
        }
    }

    async fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.request_with_id(json!(id), method, Some(params)).await
    }

    pub async fn list_tools(&mut self) -> Vec<Value> {
        let response = self.request("tools/list", json!({})).await;
        let tools = response["result"]["tools"].as_array().expect("tools array");
        assert!(tools.iter().all(|tool| tool["name"].is_string()));
        tools.clone()
    }

    pub async fn call_raw(&mut self, name: &str, arguments: Value) -> Value {
        self.request("tools/call", json!({"name": name, "arguments": arguments}))
            .await
    }

    async fn checked_result(&mut self, name: &str, arguments: Value, expect_error: bool) -> Value {
        let mut response = self.call_raw(name, arguments).await;
        assert!(
            response.get("error").is_none(),
            "JSON-RPC error calling {name}: {response}"
        );
        let result = &mut response["result"];
        assert_eq!(
            result["isError"], expect_error,
            "unexpected {name} result: {result}"
        );
        let envelope = &mut result["structuredContent"];
        assert_eq!(envelope["ok"], !expect_error, "{name}: {envelope}");
        assert_eq!(envelope["command"], name);
        let field = if expect_error { "error" } else { "data" };
        assert!(
            envelope.get(field).is_some(),
            "{name} missing {field}: {envelope}"
        );
        envelope[field].take()
    }

    pub async fn call_ok(&mut self, name: &str, arguments: Value) -> Value {
        self.checked_result(name, arguments, false).await
    }

    pub async fn call_tool_err(&mut self, name: &str, arguments: Value) -> Value {
        self.checked_result(name, arguments, true).await
    }

    pub async fn assert_mutations_refused(&mut self, task_id: &str, draft: &Path) {
        for (tool, args) in [
            ("add_task", json!({ "title": "blocked", "check": "true" })),
            (
                "add_task",
                json!({ "title": "Blocked", "check": "cargo test", "files": ["src/no.rs"] }),
            ),
            ("claim", json!({ "task_id": task_id })),
            ("ask", json!({ "task_id": task_id, "question": "Proceed?" })),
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
            let err = self.call_tool_err(tool, args).await;
            assert_eq!(
                err["code"], "read_only_client",
                "expected read_only_client for {tool}, got: {err}"
            );
        }
    }

    pub async fn shutdown(self) {
        drop(self.stream);
        self.server_task
            .await
            .expect("join MCP server")
            .expect("clean MCP server shutdown");
    }
}

pub fn fixture_actor() -> ActorId {
    ActorId::new("human:lead").unwrap()
}

pub fn git(repo: &Path, arguments: &[&str]) -> String {
    let output = std::process::Command::new("git")
        .current_dir(repo)
        .args(["-c", "commit.gpgsign=false"])
        .args(arguments)
        .output()
        .unwrap();
    assert!(output.status.success(), "git {arguments:?}: {output:?}");
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}
