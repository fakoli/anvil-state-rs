//! Keep the server alive for TCP and SSE tests and propagate shutdown errors.

use std::time::Duration;

use anvil_server::{BoundServer, ServerError};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

pub struct LiveServer {
    shutdown: oneshot::Sender<()>,
    task: JoinHandle<Result<(), ServerError>>,
}

impl LiveServer {
    pub fn spawn(bound: BoundServer) -> Self {
        let (shutdown, signal) = oneshot::channel();
        let task = tokio::spawn(bound.serve_with_graceful_shutdown(async move {
            // Also stop the listener if the test unwinds and drops the sender.
            signal.await.unwrap_or(());
        }));
        Self { shutdown, task }
    }

    pub async fn shutdown(self, timeout: Duration) {
        self.shutdown.send(()).expect("server still running");
        tokio::time::timeout(timeout, self.task)
            .await
            .expect("graceful shutdown timed out")
            .expect("server task panicked")
            .expect("server failed");
    }
}
