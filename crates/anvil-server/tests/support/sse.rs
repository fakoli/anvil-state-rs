//! Live loopback SSE checks shared by filtered and all-repository streams.

use std::net::SocketAddr;
use std::time::Duration;

use anvil_protocol::v2::FrontierEventV2;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

pub async fn connect_live_sse(addr: SocketAddr, path: &str) -> BufReader<TcpStream> {
    let mut stream = TcpStream::connect(addr).await.expect("connect loopback");
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {addr}\r\nAccept: text/event-stream\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .expect("send SSE request");
    let mut reader = BufReader::new(stream);
    let mut status = String::new();
    reader.read_line(&mut status).await.expect("status");
    assert!(
        status.starts_with("HTTP/1.1 200"),
        "unexpected SSE status: {status}"
    );

    let mut is_sse = false;
    loop {
        let mut line = String::new();
        let bytes = reader.read_line(&mut line).await.expect("read HTTP header");
        assert!(bytes > 0, "EOF before end of HTTP headers");
        if line == "\r\n" || line == "\n" {
            break;
        }
        let header = line.to_ascii_lowercase();
        if header.starts_with("content-type:") && header.contains("text/event-stream") {
            is_sse = true;
        }
    }
    assert!(is_sse, "expected text/event-stream content-type");
    reader
}

pub async fn read_next_sse_frame(
    reader: &mut BufReader<TcpStream>,
    timeout: Duration,
) -> (String, FrontierEventV2) {
    tokio::time::timeout(timeout, async {
        let mut event_name = String::new();
        let mut data_lines: Vec<String> = Vec::new();
        loop {
            let mut raw = String::new();
            let n = reader.read_line(&mut raw).await.expect("read line");
            assert!(n > 0, "SSE stream closed unexpectedly");
            let trimmed = raw.trim_end_matches(['\r', '\n']);
            // Handle HTTP/1.1 chunked transfer framing transparently.
            if !trimmed.is_empty()
                && !trimmed.starts_with("event:")
                && !trimmed.starts_with("data:")
                && !trimmed.starts_with("id:")
                && !trimmed.starts_with(':')
                && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
            {
                continue;
            }
            if trimmed.is_empty() {
                if !data_lines.is_empty() {
                    let payload = data_lines.join("\n");
                    let parsed: FrontierEventV2 =
                        serde_json::from_str(&payload).expect("parse frontier event");
                    return (event_name, parsed);
                }
                continue;
            }
            if let Some(ev) = trimmed.strip_prefix("event:") {
                event_name = ev.trim().to_owned();
            } else if let Some(d) = trimmed.strip_prefix("data:") {
                data_lines.push(d.trim().to_owned());
            }
        }
    })
    .await
    .expect("timed out waiting for SSE frame")
}
