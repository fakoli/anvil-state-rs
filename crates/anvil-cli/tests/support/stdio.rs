//! Real MCP pipes shared by the CLI, installer, timeline and proof cases.
//! Each suite supplies its own command, environment and negotiated client version.

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

#[derive(Debug)]
pub struct StdioMcpProcess {
    child: Option<Child>,
    stdout: Option<BufReader<ChildStdout>>,
    next_id: u64,
}

impl StdioMcpProcess {
    #[track_caller]
    pub fn connect(cmd: &mut Command, protocol: &str, name: &str, version: &str) -> Self {
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn anvil-rs mcp");
        let mut client = Self {
            stdout: Some(BufReader::new(child.stdout.take().expect("piped stdout"))),
            child: Some(child),
            next_id: 1,
        };
        let (resp, _) = client.request(
            "initialize",
            json!({
                "protocolVersion": protocol,
                "capabilities": {},
                "clientInfo": {"name": name, "version": version},
            }),
        );
        assert!(
            resp["result"]["capabilities"]["tools"].is_object(),
            "{resp}"
        );
        assert_eq!(resp["result"]["serverInfo"]["name"], "anvil-mcp");
        client.send_json(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        }));
        client
    }

    fn send_json(&mut self, msg: &Value) {
        let stdin = self
            .child
            .as_mut()
            .and_then(|child| child.stdin.as_mut())
            .expect("stdin open");
        let mut line = serde_json::to_string(msg).expect("serialize JSON-RPC");
        line.push('\n');
        stdin.write_all(line.as_bytes()).expect("write JSON-RPC");
        stdin.flush().expect("flush JSON-RPC");
    }

    fn recv_json(&mut self) -> Value {
        let mut line = String::new();
        let n = self
            .stdout
            .as_mut()
            .expect("stdout open")
            .read_line(&mut line)
            .expect("read JSON-RPC");
        assert!(n > 0, "unexpected EOF reading JSON-RPC from anvil-rs mcp");
        serde_json::from_str(&line).unwrap_or_else(|e| {
            panic!("invalid JSON-RPC frame on stdout ({e}): {line:?}");
        })
    }

    // Preserve the measured interval from the first write to the parsed response.
    fn request(&mut self, method: &str, params: Value) -> (Value, Duration) {
        let id = self.next_id;
        self.next_id += 1;
        let payload = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let start = Instant::now();
        self.send_json(&payload);
        let resp = self.recv_json();
        let elapsed = start.elapsed();
        assert_eq!(resp["id"], id, "{method}: {resp}");
        (resp, elapsed)
    }

    pub fn list_tools(&mut self) -> Vec<Value> {
        let (mut resp, _) = self.request("tools/list", json!({}));
        let Value::Array(tools) = resp["result"]["tools"].take() else {
            panic!("expected MCP tool list")
        };
        tools
    }

    fn call_raw_timed(&mut self, name: &str, arguments: Value) -> (Value, Duration) {
        self.request("tools/call", json!({"name": name, "arguments": arguments}))
    }

    pub fn call_raw(&mut self, name: &str, arguments: Value) -> Value {
        self.call_raw_timed(name, arguments).0
    }

    #[track_caller]
    pub fn call_ok(&mut self, name: &str, arguments: Value) -> Value {
        self.call_ok_timed(name, arguments).0
    }

    #[track_caller]
    pub fn call_ok_timed(&mut self, name: &str, arguments: Value) -> (Value, Duration) {
        let (mut resp, elapsed) = self.call_raw_timed(name, arguments);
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
        (resp["result"]["structuredContent"]["data"].take(), elapsed)
    }

    #[track_caller]
    pub fn shutdown_cleanly(mut self) {
        // Return the pipe to Child so wait_with_output closes stdin and drains
        // stdout and stderr together. Include bytes already read ahead by BufReader.
        let mut child = self.child.take().unwrap();
        let stdout = self.stdout.take().unwrap();
        let mut trailing = stdout.buffer().to_vec();
        child.stdout = Some(stdout.into_inner());
        let output = child.wait_with_output().expect("wait for anvil-rs mcp");
        trailing.extend(output.stdout);
        assert!(
            output.status.success(),
            "MCP exited with {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            trailing.is_empty(),
            "unexpected MCP stdout: {}",
            String::from_utf8_lossy(&trailing)
        );
        assert!(
            output.stderr.is_empty(),
            "unexpected MCP stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

impl Drop for StdioMcpProcess {
    fn drop(&mut self) {
        // On assertion failure, reap the process without masking the test's panic.
        if let Some(mut child) = self.child.take() {
            drop(child.kill());
            drop(child.wait());
        }
    }
}
