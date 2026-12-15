//! End-to-end TDD suite for `v0.3-anvil-web-port:T011.1` (`R009`, `OQ005` A5):
//! Bounded local first-party harness CLI execution engine (`claude`, `codex`, `agy`, `pi`).
//!
//! Proves:
//! - Direct `Command::new` execution (zero shell) with strict `stdin`-only prompt delivery
//! - Complete scrubbing of provider API keys/overrides, test-runner vars, and linker/shell vars
//! - Hard stdout/stderr byte caps and secret/path redaction in results, history, and `GET /api/v2/host`
//! - Process-group (`PGID`) kill on timeout, shutdown, and async future drop (zero orphaned grandchildren)
//! - Fail-closed rejection of non-allowlisted binaries, shell metacharacters, flag injection,
//!   symlinked working directories, and missing `PATH` executables without spawning
//! - Bounded active/concurrency caps and `<= 128` execution history ring.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anvil_core::{
    ActorId, ApprovalAuthority, EvidenceGatePolicy, PrdId, PrdStatus, ProjectId, TaskId, Timestamp,
    VerificationContract, parse_prd,
};
use anvil_protocol::v2::{
    ApiV2ErrorEnvelope, ExecutionConfirmation, ExecutionPreviewOperation, ExecutionPreviewRequest,
    HostDiagnosticsResponseV2, HostLogSourceV2, LlmProviderNameV2, LlmReasoningEffortV2,
    MetadataPreviewRequest, PlanConfirmRequestV2, PlanOutcomeV2, PlanPreviewRequestV2,
    PreviewResponseV2,
};
use anvil_server::execution::{
    ExecutionError, ExecutionOutcomeState, ExecutionRequest, LocalExecutionRunner, LocalHarnessCli,
    MAX_ACTIVE_EXECUTIONS, MAX_EXECUTION_HISTORY, build_scrubbed_execution_env,
    is_scrubbed_execution_env_var, probe_harness_capabilities,
};
use anvil_server::security::HostLogRing;
use anvil_server::{AnvilServer, EnrolledRepository, ServerConfig};
use anvil_store::{CreateTaskInput, ParsedPrdSyncMetadata, Store};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use serde::de::DeserializeOwned;
use tempfile::TempDir;
use tokio::sync::watch;
use tower::ServiceExt;

#[cfg(unix)]
fn write_mock_script(dir: &Path, name: &str, script_body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{script_body}\n")).expect("write mock script");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod 755");
    path
}

#[cfg(unix)]
fn pid_is_alive(pid: u32) -> bool {
    std::process::Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[cfg(unix)]
#[tokio::test]
async fn execution_tdd_allowlisted_mock_cli_delivers_stdin_scrubs_env_caps_output_and_records_redacted_host_log()
 {
    let tmp = TempDir::new().expect("tempdir");
    let bin_dir = tmp.path().join("mock-bin");
    let work_dir = tmp.path().join("repo-work");
    std::fs::create_dir_all(&bin_dir).expect("mkdir bin");
    std::fs::create_dir_all(&work_dir).expect("mkdir work");

    let secret_lit = "sk-ant-api03-secretvalue1234567890abcdef1234";
    let ghp_lit = "ghp_123456789012345678901234567890123456";

    // Confirm `cargo test` sets CARGO_MANIFEST_DIR in the parent process so we have live subprocess
    // proof (without mutating global env) that `cmd.env_clear()` genuinely scrubbed a real parent var.
    assert!(
        std::env::var_os("CARGO_MANIFEST_DIR").is_some(),
        "cargo test must expose CARGO_MANIFEST_DIR in parent env"
    );

    // Mock `claude` echoes argv, stdin, env checks, secret/path text, and >cap stdout/stderr.
    let claude_script = format!(
        r#"
STDIN_DATA=$(cat)
printf "ARGV=%s\n" "$*"
printf "STDIN=%s\n" "$STDIN_DATA"
printf "ENV_CARGO_MANIFEST=%s\n" "${{CARGO_MANIFEST_DIR:-ABSENT}}"
printf "ENV_ANTHROPIC=%s\n" "${{ANTHROPIC_API_KEY:-ABSENT}}"
printf "ENV_OPENAI=%s\n" "${{OPENAI_API_KEY:-ABSENT}}"
printf "ENV_PYTEST=%s\n" "${{PYTEST_CURRENT_TEST:-ABSENT}}"
printf "ENV_LDPRELOAD=%s\n" "${{LD_PRELOAD:-ABSENT}}"
printf "ENV_POISON=%s\n" "${{ANVIL_POISON_TEST_VAR:-ABSENT}}"
printf "LEAK=%s %s\n" "{work_dir}" "{secret_lit}"
printf "STDERR_LEAK=%s %s\n" "{work_dir}" "{ghp_lit}" >&2
i=0
while [ "$i" -lt 60 ]; do
  printf "0123456789abcdef0123456789abcdef"
  printf "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee" >&2
  i=$((i + 1))
done
"#,
        work_dir = work_dir.display(),
        secret_lit = secret_lit,
        ghp_lit = ghp_lit
    );
    write_mock_script(&bin_dir, "claude", &claude_script);
    write_mock_script(
        &bin_dir,
        "codex",
        r#"cat >/dev/null; printf "codex-ok:%s" "$*""#,
    );
    write_mock_script(
        &bin_dir,
        "agy",
        r#"cat >/dev/null; printf "agy-ok:%s" "$*""#,
    );
    write_mock_script(
        &bin_dir,
        "pi",
        r#"cat >/dev/null; printf "pi-ok/path:%s" "$*""#,
    );

    // Pure env scrubber verification across all poisoned categories.
    let poisoned_parent = vec![
        (OsString::from("PATH"), bin_dir.as_os_str().to_os_string()),
        (OsString::from("HOME"), OsString::from("/tmp/safe-home")),
        (
            OsString::from("XDG_CONFIG_HOME"),
            OsString::from("/tmp/safe-xdg"),
        ),
        (
            OsString::from("ANTHROPIC_API_KEY"),
            OsString::from(secret_lit),
        ),
        (
            OsString::from("OPENAI_API_KEY"),
            OsString::from("sk-test-1234567890"),
        ),
        (
            OsString::from("OPENAI_BASE_URL"),
            OsString::from("https://evil.example.test"),
        ),
        (
            OsString::from("PYTEST_CURRENT_TEST"),
            OsString::from("tests/foo.py::test_bar"),
        ),
        (OsString::from("LD_PRELOAD"), OsString::from("/tmp/evil.so")),
        (
            OsString::from("NODE_OPTIONS"),
            OsString::from("--require=/tmp/evil.js"),
        ),
        (OsString::from("GITHUB_TOKEN"), OsString::from(ghp_lit)),
        (OsString::from("ANVIL_CLAIM_ID"), OsString::from("CLM-123")),
        (
            OsString::from("ANVIL_POISON_TEST_VAR"),
            OsString::from("poison"),
        ),
    ];
    let scrubbed = build_scrubbed_execution_env(&poisoned_parent, &BTreeMap::new(), None);
    let keys: Vec<String> = scrubbed
        .iter()
        .map(|(k, _)| k.to_string_lossy().into_owned())
        .collect();
    assert!(keys.contains(&"PATH".to_owned()));
    assert!(keys.contains(&"HOME".to_owned()));
    assert!(keys.contains(&"XDG_CONFIG_HOME".to_owned()));
    for forbidden in [
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "OPENAI_BASE_URL",
        "PYTEST_CURRENT_TEST",
        "LD_PRELOAD",
        "NODE_OPTIONS",
        "GITHUB_TOKEN",
        "ANVIL_CLAIM_ID",
        "ANVIL_POISON_TEST_VAR",
    ] {
        assert!(
            !keys.contains(&forbidden.to_owned()),
            "scrubbed child env must not retain {forbidden}"
        );
    }
    assert!(is_scrubbed_execution_env_var("anthropic_api_key"));
    assert!(is_scrubbed_execution_env_var("PYTEST_ADDOPTS"));
    assert!(is_scrubbed_execution_env_var("LD_PRELOAD"));
    assert!(is_scrubbed_execution_env_var("CUSTOM_PROVIDER_API_KEY"));
    assert!(is_scrubbed_execution_env_var("OPENSSL_CONF"));
    assert!(is_scrubbed_execution_env_var("GLIBC_TUNABLES"));
    assert!(is_scrubbed_execution_env_var("CLAUDE_CONFIG_DIR"));
    assert!(is_scrubbed_execution_env_var("CODEX_HOME"));
    assert!(is_scrubbed_execution_env_var("AGY_HOME"));
    assert!(is_scrubbed_execution_env_var("PI_CONFIG"));

    // Defense-in-depth: `build_scrubbed_execution_env` directly drops unsafe `extra_env` entries
    // while retaining strictly valid non-secret custom vars.
    let mut mixed_extra = BTreeMap::new();
    mixed_extra.insert("BASH_FUNC_foo%%".to_owned(), "() { id; }".to_owned());
    mixed_extra.insert("HOME".to_owned(), "/tmp/hijack-home".to_owned());
    mixed_extra.insert("XDG_CONFIG_HOME".to_owned(), "/tmp/hijack-xdg".to_owned());
    mixed_extra.insert("OPENSSL_CONF".to_owned(), "/tmp/evil.cnf".to_owned());
    mixed_extra.insert(
        "GLIBC_TUNABLES".to_owned(),
        "glibc.malloc.check=1".to_owned(),
    );
    mixed_extra.insert("CLAUDE_HOME".to_owned(), "/tmp/evil-claude".to_owned());
    mixed_extra.insert("SAFE_CTRL".to_owned(), "line1\nline2".to_owned());
    mixed_extra.insert("SAFE_SECRET".to_owned(), secret_lit.to_owned());
    mixed_extra.insert("CUSTOM_SAFE_FLAG".to_owned(), "enabled".to_owned());
    let scrubbed_extra = build_scrubbed_execution_env(&poisoned_parent, &mixed_extra, None);
    let extra_map: BTreeMap<String, String> = scrubbed_extra
        .into_iter()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.to_string_lossy().into_owned(),
            )
        })
        .collect();
    assert_eq!(
        extra_map.get("HOME").map(String::as_str),
        Some("/tmp/safe-home")
    );
    assert_eq!(
        extra_map.get("XDG_CONFIG_HOME").map(String::as_str),
        Some("/tmp/safe-xdg")
    );
    assert_eq!(
        extra_map.get("CUSTOM_SAFE_FLAG").map(String::as_str),
        Some("enabled")
    );
    for dropped in [
        "BASH_FUNC_foo%%",
        "OPENSSL_CONF",
        "GLIBC_TUNABLES",
        "CLAUDE_HOME",
        "SAFE_CTRL",
        "SAFE_SECRET",
    ] {
        assert!(
            !extra_map.contains_key(dropped),
            "build_scrubbed_execution_env must drop unsafe extra_env key {dropped}"
        );
    }

    // Boot a live AnvilServer and attach LocalExecutionRunner to its HostLogRing.
    let settings_path = tmp.path().join("settings.yaml");
    let cfg = ServerConfig::loopback(settings_path);
    let server = AnvilServer::new(cfg).expect("server");
    let runner = LocalExecutionRunner::new(server.host_logs());
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);

    // Combine fake bin_dir + system /bin:/usr/bin so mock shell scripts can run `cat`.
    let mut path_entries = vec![bin_dir.clone()];
    if let Some(sys_path) = std::env::var_os("PATH") {
        path_entries.extend(std::env::split_paths(&sys_path));
    }
    let test_path = std::env::join_paths(path_entries).expect("join PATH");

    // 1. Run `claude` with small stdout/stderr caps and stdin prompt containing shell metacharacters.
    let prompt_text = "HELLO_STDIN_ONLY_PROMPT_42 ; $(whoami) `id` 'quoted'";
    let mut req = ExecutionRequest::new(LocalHarnessCli::Claude, prompt_text);
    req.cwd = Some(work_dir.clone());
    req.model = Some("claude-sonnet-4".to_owned());
    req.repository_id = Some("0123456789abcdef01234567".to_owned());
    req.task_id = Some("T011.1".to_owned());
    req.timeout = Duration::from_secs(10);
    req.max_stdout_bytes = 512;
    req.max_stderr_bytes = 256;
    req.path_override = Some(test_path.clone());

    let res = runner
        .run(req, shutdown_rx.clone())
        .await
        .expect("claude mock run");
    assert_eq!(res.record.state, ExecutionOutcomeState::Succeeded);
    assert_eq!(res.record.exit_code, Some(0));
    assert!(
        res.record.stdout_truncated,
        "expected stdout cap truncation"
    );
    assert!(
        res.record.stderr_truncated,
        "expected stderr cap truncation"
    );
    assert!(
        res.stdout.len() <= 512,
        "stdout exceeded strict cap: {} > 512",
        res.stdout.len()
    );
    assert!(
        res.stderr.len() <= 256,
        "stderr exceeded strict cap: {} > 256",
        res.stderr.len()
    );
    assert!(
        res.stdout.contains(&format!("STDIN={prompt_text}")),
        "expected verbatim stdin prompt without shell expansion: {}",
        res.stdout
    );
    let argv_line = res
        .stdout
        .lines()
        .find(|l| l.starts_with("ARGV="))
        .expect("ARGV line must be present in mock output");
    assert!(
        !argv_line.contains("HELLO_STDIN_ONLY_PROMPT_42"),
        "prompt must never be placed on CLI argv: {argv_line}"
    );
    assert!(argv_line.contains("--no-session-persistence"));
    assert!(argv_line.contains("--permission-mode plan"));
    assert!(argv_line.contains("--disable-slash-commands"));
    assert!(argv_line.contains("--model claude-sonnet-4"));
    assert!(res.stdout.contains("ENV_CARGO_MANIFEST=ABSENT"));
    assert!(res.stdout.contains("ENV_ANTHROPIC=ABSENT"));
    assert!(res.stdout.contains("ENV_OPENAI=ABSENT"));
    assert!(res.stdout.contains("ENV_PYTEST=ABSENT"));
    assert!(res.stdout.contains("ENV_LDPRELOAD=ABSENT"));
    assert!(res.stdout.contains("ENV_POISON=ABSENT"));
    assert!(!res.stdout.contains(secret_lit), "secret leaked in stdout");
    assert!(
        !res.stdout.contains(&work_dir.to_string_lossy().to_string()),
        "raw cwd path leaked in stdout"
    );
    assert!(!res.stderr.contains(ghp_lit), "secret leaked in stderr");
    assert!(
        !res.stderr.contains(&work_dir.to_string_lossy().to_string()),
        "raw cwd path leaked in stderr"
    );

    // 2. Verify all 3 remaining allowlisted CLIs (`codex`, `agy`, `pi`) invoke with exact
    // read-only headless confinement flags and valid `thinking` effort forwarding.
    for (cli, thinking, expected_flag) in [
        (
            LocalHarnessCli::Codex,
            Some("high"),
            "exec --sandbox read-only -c model_reasoning_effort=\"high\" -",
        ),
        (
            LocalHarnessCli::Agy,
            Some("high"),
            "--print --output-format text --mode plan --sandbox --disable-slash-commands --effort high",
        ),
        (
            LocalHarnessCli::Pi,
            Some("medium"),
            "--print --no-session --no-tools --no-extensions --no-skills --thinking medium",
        ),
    ] {
        let mut r = ExecutionRequest::new(cli, "ping");
        r.cwd = Some(work_dir.clone());
        r.thinking = thinking.map(str::to_owned);
        r.path_override = Some(test_path.clone());
        r.timeout = Duration::from_secs(5);
        let out = runner.run(r, shutdown_rx.clone()).await.expect("cli run");
        assert!(
            out.stdout.contains(expected_flag),
            "{cli:?} expected flag {expected_flag:?}, got {:?}",
            out.stdout
        );
    }

    // 2a. Verify filesystem root `cwd = "/"` does not rewrite every `/` to `[path]`.
    let mut root_req = ExecutionRequest::new(LocalHarnessCli::Pi, "ping");
    root_req.cwd = Some(PathBuf::from("/"));
    root_req.path_override = Some(test_path.clone());
    root_req.timeout = Duration::from_secs(5);
    let root_out = runner
        .run(root_req, shutdown_rx.clone())
        .await
        .expect("root cwd run");
    assert!(
        root_out.stdout.contains("pi-ok/path:") && !root_out.stdout.contains("[path]"),
        "cwd=/ must not rewrite slashes into [path]: {:?}",
        root_out.stdout
    );

    // 2b. Verify `probe_harness_capabilities` reports empty vs populated PATH accurately.
    let empty_caps = probe_harness_capabilities(Some(OsStr::new("")));
    assert_eq!(empty_caps.len(), 4);
    assert!(empty_caps.iter().all(|c| !c.available));
    let present_caps = probe_harness_capabilities(Some(&test_path));
    assert_eq!(present_caps.len(), 4);
    assert!(present_caps.iter().all(|c| c.available));
    assert_eq!(present_caps[0].provider_id, "agent-sdk");
    assert_eq!(present_caps[1].binary_name, "codex");
    assert_eq!(present_caps[2].binary_name, "agy");
    assert_eq!(present_caps[3].binary_name, "pi");

    // 3. Confirm redacted audit record surfaced in GET /api/v2/host!
    let resp = server
        .router()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v2/host")
                .header(header::HOST, "127.0.0.1:8780")
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("get host");
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.expect("body").to_bytes();
    let diag: HostDiagnosticsResponseV2 = serde_json::from_slice(&body).expect("decode host");
    assert!(
        diag.logs.iter().any(|l| {
            l.source == HostLogSourceV2::Controller
                && l.action == "execution.succeeded"
                && l.target.as_deref() == Some("T011.1")
        }),
        "expected execution.succeeded audit entry in GET /api/v2/host: {:?}",
        diag.logs
    );
    let diag_str = String::from_utf8_lossy(&body);
    assert!(!diag_str.contains(secret_lit));
    assert!(!diag_str.contains(ghp_lit));
    assert!(!diag_str.contains(&work_dir.to_string_lossy().to_string()));
}

#[cfg(unix)]
#[tokio::test]
async fn execution_tdd_timeout_kills_entire_process_group_and_leaves_zero_orphaned_grandchildren() {
    let tmp = TempDir::new().expect("tempdir");
    let bin_dir = tmp.path().join("mock-bin");
    let work_dir = tmp.path().join("work");
    std::fs::create_dir_all(&bin_dir).expect("mkdir bin");
    std::fs::create_dir_all(&work_dir).expect("mkdir work");
    let pid_file = tmp.path().join("grandchild.pid");

    let script = format!(
        r#"
sleep 60 >/dev/null 2>&1 &
GC_PID=$!
printf "%s\n" "$GC_PID" > "{pid_file}"
wait
"#,
        pid_file = pid_file.display()
    );
    write_mock_script(&bin_dir, "claude", &script);

    let mut path_entries = vec![bin_dir.clone()];
    if let Some(sys_path) = std::env::var_os("PATH") {
        path_entries.extend(std::env::split_paths(&sys_path));
    }
    let test_path = std::env::join_paths(path_entries).expect("join PATH");

    let runner = LocalExecutionRunner::new(Arc::new(HostLogRing::new()));
    let (_tx, rx) = watch::channel(false);
    let mut req = ExecutionRequest::new(LocalHarnessCli::Claude, "hang");
    req.cwd = Some(work_dir);
    req.timeout = Duration::from_millis(500);
    req.path_override = Some(test_path);

    let start = Instant::now();
    let err = runner
        .run(req, rx)
        .await
        .expect_err("hanging CLI must time out");
    assert!(
        matches!(err, ExecutionError::TimedOut { .. }),
        "expected TimedOut, got {err:?}"
    );
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "timeout teardown took too long: {:?}",
        start.elapsed()
    );

    let history = runner.history();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].state, ExecutionOutcomeState::TimedOut);
    assert!(history[0].timed_out);
    assert!(history[0].local_children_stopped);
    assert_eq!(runner.active_count(), 0);

    // Unconditionally assert that the grandchild PID was recorded AND killed by PGID teardown!
    let raw_pid = std::fs::read_to_string(&pid_file).expect("grandchild pid file must exist");
    let gc_pid: u32 = raw_pid
        .trim()
        .parse()
        .expect("valid numeric grandchild pid");
    for _ in 0..20 {
        if !pid_is_alive(gc_pid) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        !pid_is_alive(gc_pid),
        "grandchild pid {gc_pid} survived PGID kill on timeout!"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn execution_tdd_cancel_on_future_drop_and_shutdown_kills_process_group_cleanly() {
    let tmp = TempDir::new().expect("tempdir");
    let bin_dir = tmp.path().join("mock-bin");
    let work_dir = tmp.path().join("work");
    std::fs::create_dir_all(&bin_dir).expect("mkdir bin");
    std::fs::create_dir_all(&work_dir).expect("mkdir work");
    let pid_file = tmp.path().join("cancel-gc.pid");

    let script = format!(
        r#"
sleep 60 >/dev/null 2>&1 &
printf "%s\n" "$!" > "{pid_file}"
wait
"#,
        pid_file = pid_file.display()
    );
    write_mock_script(&bin_dir, "codex", &script);

    let mut path_entries = vec![bin_dir.clone()];
    if let Some(sys_path) = std::env::var_os("PATH") {
        path_entries.extend(std::env::split_paths(&sys_path));
    }
    let test_path = std::env::join_paths(path_entries).expect("join PATH");

    let runner = Arc::new(LocalExecutionRunner::new(Arc::new(HostLogRing::new())));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // 1. Trigger shutdown mid-flight -> returns Cancelled and kills grandchild!
    let mut req = ExecutionRequest::new(LocalHarnessCli::Codex, "wait-for-shutdown");
    req.cwd = Some(work_dir.clone());
    req.timeout = Duration::from_secs(30);
    req.path_override = Some(test_path.clone());

    let runner_clone = Arc::clone(&runner);
    let task = tokio::spawn(async move { runner_clone.run(req, shutdown_rx).await });

    // Wait briefly until grandchild PID file appears.
    for _ in 0..40 {
        if pid_file.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let _ = shutdown_tx.send(true);
    let res = tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .expect("shutdown join")
        .expect("task ok");
    assert!(
        matches!(
            res,
            Err(ExecutionError::Cancelled { .. } | ExecutionError::ShuttingDown)
        ),
        "expected Cancelled/ShuttingDown on shutdown, got {res:?}"
    );
    let raw_pid = std::fs::read_to_string(&pid_file).expect("shutdown grandchild pid file");
    let gc_pid: u32 = raw_pid
        .trim()
        .parse()
        .expect("valid shutdown grandchild pid");
    for _ in 0..20 {
        if !pid_is_alive(gc_pid) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(!pid_is_alive(gc_pid), "grandchild survived shutdown kill!");
    assert_eq!(runner.active_count(), 0);

    // 2. Drop the in-flight run() future directly (cancel-safety test!).
    let _ = std::fs::remove_file(&pid_file);
    let (_tx2, rx2) = watch::channel(false);
    let mut req2 = ExecutionRequest::new(LocalHarnessCli::Codex, "wait-for-drop");
    req2.cwd = Some(work_dir);
    req2.timeout = Duration::from_secs(30);
    req2.path_override = Some(test_path);

    let runner_drop = Arc::clone(&runner);
    let drop_handle = tokio::spawn(async move {
        let _ = runner_drop.run(req2, rx2).await;
    });
    for _ in 0..40 {
        if pid_file.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    drop_handle.abort();
    let _ = drop_handle.await;

    let raw_pid2 = std::fs::read_to_string(&pid_file).expect("drop grandchild pid file");
    let gc_pid2: u32 = raw_pid2.trim().parse().expect("valid drop grandchild pid");
    for _ in 0..40 {
        if !pid_is_alive(gc_pid2) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        !pid_is_alive(gc_pid2),
        "grandchild pid {gc_pid2} survived future-drop abort!"
    );
    for _ in 0..40 {
        if runner.active_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(runner.active_count(), 0);
}

#[tokio::test]
async fn execution_tdd_rejects_disallowed_binaries_shell_metachars_bad_args_and_missing_binary_without_spawning()
 {
    for bad in [
        "",
        "sh",
        "bash",
        "/bin/sh",
        "python3",
        "curl",
        "claude;id",
        "claude | cat",
        "codex && echo hi",
        "../claude",
        "claude\nid",
        "$(whoami)",
        "`id`",
    ] {
        let err = LocalHarnessCli::parse(bad).expect_err("must reject disallowed harness");
        assert!(
            matches!(err, ExecutionError::DisallowedHarness { .. }),
            "expected DisallowedHarness for {bad:?}, got {err:?}"
        );
        assert_eq!(err.to_api_error().status, StatusCode::BAD_REQUEST);
    }

    assert_eq!(
        LocalHarnessCli::parse("claude").unwrap(),
        LocalHarnessCli::Claude
    );
    assert_eq!(
        LocalHarnessCli::parse("agent-sdk").unwrap(),
        LocalHarnessCli::Claude
    );
    assert_eq!(
        LocalHarnessCli::parse("codex").unwrap(),
        LocalHarnessCli::Codex
    );
    assert_eq!(LocalHarnessCli::parse("agy").unwrap(), LocalHarnessCli::Agy);
    assert_eq!(LocalHarnessCli::parse("pi").unwrap(), LocalHarnessCli::Pi);

    let tmp = TempDir::new().expect("tempdir");
    let work_dir = tmp.path().join("work");
    std::fs::create_dir_all(&work_dir).expect("mkdir work");
    let runner = LocalExecutionRunner::new(Arc::new(HostLogRing::new()));
    let (tx, rx) = watch::channel(false);

    // Prepare a mock `claude` / `codex` / `pi` on PATH that writes a sentinel file if EVER spawned,
    // proving all validation failures fail closed BEFORE spawning any subprocess.
    #[cfg(unix)]
    let sentinel = tmp.path().join("must-never-spawn.sentinel");
    #[cfg(unix)]
    let armed_path: OsString = {
        let bin_dir = tmp.path().join("armed-bin");
        std::fs::create_dir_all(&bin_dir).expect("mkdir armed bin");
        let body = format!(r#"printf spawned > "{}""#, sentinel.display());
        write_mock_script(&bin_dir, "claude", &body);
        write_mock_script(&bin_dir, "codex", &body);
        write_mock_script(&bin_dir, "pi", &body);
        let mut entries = vec![bin_dir];
        if let Some(sys_path) = std::env::var_os("PATH") {
            entries.extend(std::env::split_paths(&sys_path));
        }
        std::env::join_paths(entries).expect("join armed PATH")
    };
    #[cfg(not(unix))]
    let armed_path = OsString::from("");

    // 1. Missing executable on empty PATH fails closed with BinaryMissing -> 503.
    let mut missing_req = ExecutionRequest::new(LocalHarnessCli::Claude, "hello");
    missing_req.cwd = Some(work_dir.clone());
    missing_req.path_override = Some(OsString::from(""));
    let err = runner
        .run(missing_req, rx.clone())
        .await
        .expect_err("missing binary must fail closed");
    assert!(matches!(err, ExecutionError::BinaryMissing { .. }));
    assert_eq!(err.to_api_error().status, StatusCode::SERVICE_UNAVAILABLE);

    // 2. Model flag injection, forbidden API prefixes, and invalid thinking levels fail closed
    // without spawning even when a runnable binary is on PATH.
    for bad_model in [
        "--evil",
        "-p",
        "gemini-api:pro",
        "https://evil.test/m",
        "a;b",
    ] {
        let mut r = ExecutionRequest::new(LocalHarnessCli::Claude, "hello");
        r.model = Some(bad_model.to_owned());
        r.path_override = Some(armed_path.clone());
        let err = runner
            .run(r, rx.clone())
            .await
            .expect_err("bad model must fail closed");
        assert!(
            matches!(err, ExecutionError::InvalidRequest { .. }),
            "expected InvalidRequest for model {bad_model:?}, got {err:?}"
        );
    }
    for bad_thinking in ["--evil", "ultra", "high;id"] {
        let mut r = ExecutionRequest::new(LocalHarnessCli::Codex, "hello");
        r.thinking = Some(bad_thinking.to_owned());
        r.path_override = Some(armed_path.clone());
        let err = runner
            .run(r, rx.clone())
            .await
            .expect_err("bad thinking must fail closed");
        assert!(matches!(err, ExecutionError::InvalidRequest { .. }));
    }

    // 3. Invalid POSIX keys, hijack/scrubbed env vars, control chars, and secret literals in
    // `extra_env` all fail closed without spawning.
    for bad_key in [
        "BASH_FUNC_foo%%",
        "1INVALID_START",
        "BAD-DASH",
        "BAD=EQ",
        "OPENAI_API_KEY",
        "PATH",
        "PATHEXT",
        "HOME",
        "USERPROFILE",
        "APPDATA",
        "LOCALAPPDATA",
        "XDG_CONFIG_HOME",
        "LD_PRELOAD",
        "HTTP_PROXY",
        "OPENSSL_CONF",
        "GLIBC_TUNABLES",
        "GCONV_PATH",
        "HOSTALIASES",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "PERL5LIB",
        "RUBYLIB",
        "SHELL",
        "COMSPEC",
        "CLAUDE_CONFIG_DIR",
        "CODEX_HOME",
        "AGY_HOME",
        "PI_CODING_AGENT_DIR",
    ] {
        let mut bad_env_req = ExecutionRequest::new(LocalHarnessCli::Codex, "hello");
        bad_env_req.path_override = Some(armed_path.clone());
        bad_env_req
            .extra_env
            .insert(bad_key.to_owned(), "poison-val".to_owned());
        let err = runner
            .run(bad_env_req, rx.clone())
            .await
            .expect_err("unsafe extra_env key must fail closed");
        assert!(
            matches!(err, ExecutionError::InvalidRequest { .. }),
            "expected InvalidRequest for extra_env {bad_key:?}, got {err:?}"
        );
    }
    for bad_val in [
        "line1\nEVIL=1",
        "has\rcarriage",
        "sk-ant-api03-secretvalue1234567890abcdef1234",
    ] {
        let mut bad_val_req = ExecutionRequest::new(LocalHarnessCli::Codex, "hello");
        bad_val_req.path_override = Some(armed_path.clone());
        bad_val_req
            .extra_env
            .insert("SAFE_CUSTOM_VAR".to_owned(), bad_val.to_owned());
        let err = runner
            .run(bad_val_req, rx.clone())
            .await
            .expect_err("unsafe extra_env value must fail closed");
        assert!(
            matches!(err, ExecutionError::InvalidRequest { .. }),
            "expected InvalidRequest for extra_env val {bad_val:?}, got {err:?}"
        );
    }

    // 4. Relative cwd, `..` traversal, control-char cwd, symlinked leaf cwd, and symlinked
    // ancestor cwd (`.../symlink_out/nested`) ALL fail closed without spawning.
    for bad_cwd in [
        PathBuf::from("relative/subdir"),
        work_dir.join("..").join("work"),
        PathBuf::from("/tmp/bad\ndir"),
    ] {
        let mut bad_cwd_req = ExecutionRequest::new(LocalHarnessCli::Pi, "hello");
        bad_cwd_req.cwd = Some(bad_cwd.clone());
        bad_cwd_req.path_override = Some(armed_path.clone());
        let err = runner
            .run(bad_cwd_req, rx.clone())
            .await
            .expect_err("unsafe cwd must fail closed");
        assert!(
            matches!(err, ExecutionError::InvalidWorkingDirectory { .. }),
            "expected InvalidWorkingDirectory for {bad_cwd:?}, got {err:?}"
        );
    }
    #[cfg(unix)]
    {
        let sym_work = tmp.path().join("sym-work");
        std::os::unix::fs::symlink(&work_dir, &sym_work).expect("symlink cwd");
        let mut sym_req = ExecutionRequest::new(LocalHarnessCli::Pi, "hello");
        sym_req.cwd = Some(sym_work);
        sym_req.path_override = Some(armed_path.clone());
        let err = runner
            .run(sym_req, rx.clone())
            .await
            .expect_err("symlinked cwd must fail closed");
        assert!(matches!(
            err,
            ExecutionError::InvalidWorkingDirectory { .. }
        ));

        // Symlinked ancestor directory (`.../symlink_out/nested`) must ALSO fail closed!
        let outside_dir = tmp.path().join("outside-target");
        let nested_dir = outside_dir.join("nested");
        std::fs::create_dir_all(&nested_dir).expect("mkdir outside nested");
        let sym_ancestor = work_dir.join("symlink_out");
        std::os::unix::fs::symlink(&outside_dir, &sym_ancestor).expect("symlink ancestor");
        let escaped_subdir = sym_ancestor.join("nested");
        let mut anc_req = ExecutionRequest::new(LocalHarnessCli::Pi, "hello");
        anc_req.cwd = Some(escaped_subdir);
        anc_req.path_override = Some(armed_path.clone());
        let err = runner
            .run(anc_req, rx.clone())
            .await
            .expect_err("symlinked ancestor cwd must fail closed");
        assert!(matches!(
            err,
            ExecutionError::InvalidWorkingDirectory { .. }
        ));
    }

    // 5. Already-shutting-down server fails closed without spawning.
    let _ = tx.send(true);
    let mut shut_req = ExecutionRequest::new(LocalHarnessCli::Claude, "hello");
    shut_req.cwd = Some(work_dir);
    shut_req.path_override = Some(armed_path);
    let err = runner
        .run(shut_req, rx)
        .await
        .expect_err("shutdown must fail closed");
    assert!(matches!(err, ExecutionError::ShuttingDown));

    #[cfg(unix)]
    assert!(
        !sentinel.exists(),
        "fail-closed rejection must NEVER spawn any subprocess"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn execution_tdd_nonzero_exit_records_failed_history_and_redacts_stderr_in_host_logs() {
    let tmp = TempDir::new().expect("tempdir");
    let bin_dir = tmp.path().join("mock-bin");
    let work_dir = tmp.path().join("work");
    std::fs::create_dir_all(&bin_dir).expect("mkdir bin");
    std::fs::create_dir_all(&work_dir).expect("mkdir work");

    let secret_lit = "sk-ant-api03-failsecret9876543210abcdef1234";
    let script = format!(
        r#"cat >/dev/null
printf "boom at {work_dir} with {secret_lit}\n" >&2
exit 42"#,
        work_dir = work_dir.display(),
        secret_lit = secret_lit
    );
    write_mock_script(&bin_dir, "pi", &script);

    let mut path_entries = vec![bin_dir];
    if let Some(sys_path) = std::env::var_os("PATH") {
        path_entries.extend(std::env::split_paths(&sys_path));
    }
    let test_path = std::env::join_paths(path_entries).expect("join PATH");

    let host_logs = Arc::new(HostLogRing::new());
    let runner = LocalExecutionRunner::new(Arc::clone(&host_logs));
    let (_tx, rx) = watch::channel(false);

    let mut req = ExecutionRequest::new(LocalHarnessCli::Pi, "trigger failure");
    req.cwd = Some(work_dir.clone());
    req.task_id = Some("T011.1-fail".to_owned());
    req.timeout = Duration::from_secs(5);
    req.path_override = Some(test_path);

    let err = runner
        .run(req, rx)
        .await
        .expect_err("non-zero exit must return error");
    let run_id = match &err {
        ExecutionError::NonZeroExit {
            run_id,
            exit_code,
            stderr_excerpt,
            ..
        } => {
            assert_eq!(*exit_code, Some(42));
            assert!(!stderr_excerpt.contains(secret_lit));
            assert!(!stderr_excerpt.contains(&work_dir.to_string_lossy().to_string()));
            run_id.clone()
        }
        other => panic!("expected NonZeroExit, got {other:?}"),
    };
    let api_err = err.to_api_error();
    assert_eq!(api_err.status, StatusCode::BAD_GATEWAY);
    assert!(!api_err.message.contains(secret_lit));
    assert!(
        !api_err
            .message
            .contains(&work_dir.to_string_lossy().to_string())
    );

    let rec = runner
        .get_run(&run_id)
        .expect("failed run must be recorded in history");
    assert_eq!(rec.state, ExecutionOutcomeState::Failed);
    assert_eq!(rec.exit_code, Some(42));
    assert!(!rec.stderr_excerpt.contains(secret_lit));
    assert!(
        !rec.stderr_excerpt
            .contains(&work_dir.to_string_lossy().to_string())
    );

    let (logs, _) = host_logs.snapshot();
    assert!(
        logs.iter()
            .any(|l| l.action == "execution.failed" && l.target.as_deref() == Some("T011.1-fail"))
    );
    for l in &logs {
        assert!(!l.message.contains(secret_lit));
        assert!(!l.message.contains(&work_dir.to_string_lossy().to_string()));
    }
}

#[cfg(unix)]
#[tokio::test]
async fn execution_tdd_enforces_bounded_active_cap_and_128_history_ring() {
    let tmp = TempDir::new().expect("tempdir");
    let bin_dir = tmp.path().join("mock-bin");
    let work_dir = tmp.path().join("work");
    std::fs::create_dir_all(&bin_dir).expect("mkdir bin");
    std::fs::create_dir_all(&work_dir).expect("mkdir work");

    write_mock_script(&bin_dir, "pi", "cat >/dev/null; printf ok");
    write_mock_script(&bin_dir, "agy", "cat >/dev/null; sleep 0.4; printf slow-ok");

    let mut path_entries = vec![bin_dir.clone()];
    if let Some(sys_path) = std::env::var_os("PATH") {
        path_entries.extend(std::env::split_paths(&sys_path));
    }
    let test_path = std::env::join_paths(path_entries).expect("join PATH");

    let runner = Arc::new(LocalExecutionRunner::new(Arc::new(HostLogRing::new())));
    let (_tx, rx) = watch::channel(false);

    // 1. Saturate MAX_ACTIVE_EXECUTIONS (4) with slow `agy` runs and verify 5th returns Busy (503).
    let mut handles = Vec::new();
    for _ in 0..MAX_ACTIVE_EXECUTIONS {
        let r_arc = Arc::clone(&runner);
        let rx_c = rx.clone();
        let mut req = ExecutionRequest::new(LocalHarnessCli::Agy, "slow");
        req.cwd = Some(work_dir.clone());
        req.timeout = Duration::from_secs(5);
        req.path_override = Some(test_path.clone());
        handles.push(tokio::spawn(async move { r_arc.run(req, rx_c).await }));
    }
    for _ in 0..50 {
        if runner.active_count() >= MAX_ACTIVE_EXECUTIONS {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut overflow = ExecutionRequest::new(LocalHarnessCli::Agy, "overflow");
    overflow.cwd = Some(work_dir.clone());
    overflow.timeout = Duration::from_secs(5);
    overflow.path_override = Some(test_path.clone());
    let busy_err = runner
        .run(overflow, rx.clone())
        .await
        .expect_err("5th active execution must fail with Busy");
    assert!(matches!(busy_err, ExecutionError::Busy { .. }));
    assert_eq!(
        busy_err.to_api_error().status,
        StatusCode::SERVICE_UNAVAILABLE
    );

    for h in handles {
        let res = h.await.expect("join").expect("slow run succeeded");
        assert_eq!(res.record.state, ExecutionOutcomeState::Succeeded);
    }
    assert_eq!(runner.active_count(), 0);

    // 2. Verify history ring caps strictly at MAX_EXECUTION_HISTORY (128).
    for _ in 0..(MAX_EXECUTION_HISTORY + 10) {
        let mut req = ExecutionRequest::new(LocalHarnessCli::Pi, "fast");
        req.cwd = Some(work_dir.clone());
        req.timeout = Duration::from_secs(5);
        req.path_override = Some(test_path.clone());
        let _ = runner.run(req, rx.clone()).await.expect("fast pi run");
    }
    assert_eq!(runner.history().len(), MAX_EXECUTION_HISTORY);
}

const EXEC_PRD_MD: &str = r#"# Project: Execution Wiring PRD

## Summary

Verify bounded local CLI execution across /execution/* and /plan/*.

## Goals

- Dispatch allowlisted local first-party CLIs strictly through LocalExecutionRunner.

## Requirements

- R001: Enforce single-use preview confirmation and fail closed when missing.

## Features

### F001: Bounded Execution

Wire local CLI execution cleanly.

**Requirements:** R001

## Tasks

### T001: Wire execution endpoints

**Feature:** F001
**Priority:** high
**Type:** feature
**Likely files:** crates/anvil-server/src/routes.rs

Wire bounded local execution endpoints.

**Acceptance criteria:**

- Single-use preview tokens are enforced.

**Verification:**

- `cargo test --locked -p anvil-server --test execution_tdd`
"#;

struct ExecHttpHarness {
    _tmp: TempDir,
    repo_root: PathBuf,
    state_dir: PathBuf,
    settings_path: PathBuf,
    repo_id: String,
    actor: ActorId,
}

impl ExecHttpHarness {
    fn new(create_initial_task: bool) -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let repo_root = tmp.path().join("repo");
        let state_dir = repo_root.join(anvil_store::ANVIL_STATE_DIRNAME);
        let settings_path = tmp.path().join("settings.yaml");
        std::fs::create_dir_all(&repo_root).expect("mkdir repo");

        let actor = ActorId::new("exec-operator").expect("actor");
        let now = Timestamp::now();
        let store = Store::init(
            &state_dir,
            ProjectId::new("exec-demo").expect("pid"),
            "Execution Demo",
            actor.clone(),
            now,
            EvidenceGatePolicy::default(),
        )
        .expect("init store");

        let prd_id = PrdId::new("PRD-default").expect("prd");
        let parsed = parse_prd(EXEC_PRD_MD).expect("parse prd");
        store
            .sync_prd_bytes(
                prd_id.clone(),
                EXEC_PRD_MD.as_bytes(),
                ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
                actor.clone(),
                now,
            )
            .expect("sync prd");
        std::fs::create_dir_all(state_dir.join("prds")).expect("mkdir prds");
        std::fs::write(state_dir.join("prds/default.md"), EXEC_PRD_MD).expect("write prd");
        store
            .transition_prd(&prd_id, PrdStatus::Reviewed, None, None, actor.clone(), now)
            .expect("review prd");
        let auth = ApprovalAuthority::human_confirmed(actor.clone());
        store
            .transition_prd(
                &prd_id,
                PrdStatus::Approved,
                None,
                Some(&auth),
                actor.clone(),
                now,
            )
            .expect("approve prd");

        if create_initial_task {
            store
                .create_task(
                    CreateTaskInput {
                        task_id: TaskId::new("T001").expect("T001"),
                        prd_id,
                        title: "Wire execution endpoints".to_owned(),
                        acceptance_criteria: vec!["Single-use preview tokens enforced.".to_owned()],
                        conflict_files: vec!["crates/anvil-server/src/routes.rs".to_owned()],
                        conflict_groups: Vec::new(),
                        depends_on: Vec::new(),
                        verification_contract: VerificationContract {
                            required_commands: vec![
                                "cargo test --locked -p anvil-server --test execution_tdd"
                                    .to_owned(),
                            ],
                            ..VerificationContract::default()
                        },
                    },
                    actor.clone(),
                    now,
                )
                .expect("create T001");
        }

        let repo_id = EnrolledRepository::repository_id_for_root(&repo_root);
        Self {
            _tmp: tmp,
            repo_root,
            state_dir,
            settings_path,
            repo_id,
            actor,
        }
    }

    fn build_server(&self, allow_writes: bool, exec_path: Option<OsString>) -> AnvilServer {
        let mut cfg = ServerConfig::loopback(self.settings_path.clone());
        cfg.bind_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 8780));
        cfg.allow_writes = allow_writes;
        cfg.actor = if allow_writes {
            Some(self.actor.clone())
        } else {
            None
        };
        cfg.execution_path_override = exec_path;
        cfg.repositories = vec![EnrolledRepository::new(
            "exec-repo",
            self.repo_root.clone(),
            self.state_dir.clone(),
            "exec-demo",
        )];
        AnvilServer::new(cfg).expect("build server")
    }
}

fn http_get(uri: &str) -> Request<Body> {
    Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(header::HOST, "127.0.0.1:8780")
        .body(Body::empty())
        .expect("build get")
}

fn http_post_json(uri: &str, csrf: Option<&str>, body: &impl serde::Serialize) -> Request<Body> {
    let bytes = serde_json::to_vec(body).expect("serialize body");
    let mut b = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(header::HOST, "127.0.0.1:8780")
        .header(header::ORIGIN, "http://127.0.0.1:8780")
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(tok) = csrf {
        b = b.header("X-Anvil-CSRF", tok);
    }
    b.body(Body::from(bytes)).expect("build post")
}

async fn decode_resp<T: DeserializeOwned>(resp: axum::response::Response) -> (StatusCode, T) {
    let status = resp.status();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    let parsed = serde_json::from_slice::<T>(&bytes).unwrap_or_else(|err| {
        panic!(
            "failed to decode response (status={status}): {err}\nbody={}",
            String::from_utf8_lossy(&bytes)
        )
    });
    (status, parsed)
}

#[cfg(unix)]
#[tokio::test]
async fn t132_retired_launch_model_plan_and_score_requests_are_rejected_with_zero_agents_started() {
    let h = ExecHttpHarness::new(true);
    let bin_dir = h._tmp.path().join("retired-mock-bin");
    std::fs::create_dir_all(&bin_dir).expect("mkdir mock bin");
    let spawn_marker = h._tmp.path().join("agent-started.marker");
    let script = format!(
        "printf \"started\\n\" >> \"{marker}\"\nexit 0\n",
        marker = spawn_marker.display()
    );
    for cli in ["claude", "codex", "agy", "pi"] {
        write_mock_script(&bin_dir, cli, &script);
    }

    let server = h.build_server(true, Some(bin_dir.as_os_str().to_os_string()));
    let csrf = server.csrf_token().expect("csrf").to_owned();
    let router = server.router();

    // 1. Former harness probe route is retired (404 Not Found).
    let (st, err): (_, ApiV2ErrorEnvelope) = decode_resp(
        router
            .clone()
            .oneshot(http_get("/api/v2/harnesses"))
            .await
            .expect("harnesses"),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);
    assert!(!err.ok);

    // 2. Former execution & metadata launch routes are retired (404 Not Found).
    let retired_posts = [
        (
            format!("/api/v2/repositories/{}/execution/preview", h.repo_id),
            serde_json::to_value(ExecutionPreviewRequest {
                operation: ExecutionPreviewOperation::Run,
                prd_id: "default".to_owned(),
                task_id: "T001".to_owned(),
                task_version: "0".repeat(64),
                prior_inspection_id: None,
                options: None,
                wall_seconds: Some(30),
            })
            .expect("exec preview json"),
        ),
        (
            format!("/api/v2/repositories/{}/execution/confirm", h.repo_id),
            serde_json::to_value(ExecutionConfirmation {
                preview_id: "p".repeat(43),
                confirmed: true,
            })
            .expect("exec confirm json"),
        ),
        (
            format!(
                "/api/v2/repositories/{}/execution/metadata/preview",
                h.repo_id
            ),
            serde_json::to_value(MetadataPreviewRequest::default()).expect("meta preview json"),
        ),
        (
            format!(
                "/api/v2/repositories/{}/execution/metadata/confirm",
                h.repo_id
            ),
            serde_json::to_value(ExecutionConfirmation {
                preview_id: "m".repeat(43),
                confirmed: true,
            })
            .expect("meta confirm json"),
        ),
        (
            format!("/api/v2/repositories/{}/score/preview", h.repo_id),
            serde_json::json!({"prd_id": "default"}),
        ),
        (
            format!("/api/v2/repositories/{}/score/confirm", h.repo_id),
            serde_json::json!({"preview_id": "s".repeat(43), "confirmed": true}),
        ),
    ];
    for (path, payload) in retired_posts {
        let (st, err): (_, ApiV2ErrorEnvelope) = decode_resp(
            router
                .clone()
                .oneshot(http_post_json(&path, Some(&csrf), &payload))
                .await
                .expect("retired post"),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::NOT_FOUND,
            "expected 404 for retired route {path}"
        );
        assert!(!err.ok);
    }

    // 3. Former model-assisted plan requests (use_llm / provider / model / reasoning_effort) are rejected (400).
    let retired_plan_requests = [
        PlanPreviewRequestV2 {
            prd_id: Some("default".to_owned()),
            use_llm: true,
            ..Default::default()
        },
        PlanPreviewRequestV2 {
            prd_id: Some("default".to_owned()),
            provider: Some(LlmProviderNameV2::AgentSdk),
            ..Default::default()
        },
        PlanPreviewRequestV2 {
            prd_id: Some("default".to_owned()),
            model: Some("claude-sonnet-4-5".to_owned()),
            ..Default::default()
        },
        PlanPreviewRequestV2 {
            prd_id: Some("default".to_owned()),
            reasoning_effort: Some(LlmReasoningEffortV2::High),
            ..Default::default()
        },
    ];
    for req in retired_plan_requests {
        let (st, err): (_, ApiV2ErrorEnvelope) = decode_resp(
            router
                .clone()
                .oneshot(http_post_json(
                    &format!("/api/v2/repositories/{}/plan/preview", h.repo_id),
                    Some(&csrf),
                    &req,
                ))
                .await
                .expect("retired model plan preview"),
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "expected 400 for model plan req {req:?}"
        );
        assert_eq!(err.error.code, "model_planning_retired");
    }

    // 4. Deterministic PRD planning without model-planning options still succeeds with zero agents started.
    let (st, plan_prev): (_, PreviewResponseV2) = decode_resp(
        router
            .clone()
            .oneshot(http_post_json(
                &format!("/api/v2/repositories/{}/plan/preview", h.repo_id),
                Some(&csrf),
                &PlanPreviewRequestV2 {
                    prd_id: Some("default".to_owned()),
                    ..Default::default()
                },
            ))
            .await
            .expect("deterministic plan preview"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let (st, plan_out): (_, PlanOutcomeV2) = decode_resp(
        router
            .clone()
            .oneshot(http_post_json(
                &format!("/api/v2/repositories/{}/plan/confirm", h.repo_id),
                Some(&csrf),
                &PlanConfirmRequestV2 {
                    preview_id: plan_prev.preview_id,
                    confirmed: true,
                },
            ))
            .await
            .expect("deterministic plan confirm"),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert!(plan_out.ok);
    assert_eq!(plan_out.llm_generated, 0);
    assert!(plan_out.llm_provider_used.is_none());

    // 5. Proof that ZERO agent processes were started across all retired requests.
    assert!(
        !spawn_marker.exists(),
        "retired routes and model-planning refusals must start zero agent processes"
    );
}

#[tokio::test]
async fn t013_snapshot_git_mount_diagnostics_report_ownership_and_unreachable_worktree_pointers_without_leaking_host_paths()
 {
    use anvil_protocol::v2::{MergeCheckResponseV2, TaskInspectionResponseV2};
    use anvil_server::read_pool::ReadOnlyPool;
    use anvil_server::snapshot::{
        build_bounded_git_diff_with_git_bin, build_merge_check_with_git_bin,
        diagnose_snapshot_git_mount_with_bin,
    };

    // 1. Mounted repo with an unreachable host-absolute `.git` worktree pointer.
    let h = ExecHttpHarness::new(true);
    let host_only_gitdir = "/Users/private-host-dev/work/secret-origin/.git/worktrees/container-wt";
    std::fs::write(
        h.repo_root.join(".git"),
        format!("gitdir: {host_only_gitdir}\n"),
    )
    .expect("write host-absolute .git pointer");

    let srv = h.build_server(false, Some(OsString::from("")));
    let router = srv.router();

    // Task inspection git_diff returns structured redacted diagnostic without panicking or leaking host paths.
    let (insp_status, insp): (_, TaskInspectionResponseV2) = decode_resp(
        router
            .clone()
            .oneshot(http_get(&format!(
                "/api/v2/repositories/{}/tasks/default/T001/inspection",
                h.repo_id
            )))
            .await
            .expect("task inspect"),
    )
    .await;
    assert_eq!(insp_status, StatusCode::OK);
    assert!(!insp.git_diff.available);
    let diff_reason = insp.git_diff.reason.as_deref().expect("git_diff reason");
    assert!(
        diff_reason.contains("git_worktree_pointer_unreachable"),
        "expected git_worktree_pointer_unreachable diagnostic, got: {diff_reason}"
    );
    let insp_json = serde_json::to_string(&insp).expect("serialize inspection");
    assert!(
        !insp_json.contains("private-host-dev"),
        "leaked host path: {insp_json}"
    );
    assert!(
        !insp_json.contains("secret-origin"),
        "leaked host repo: {insp_json}"
    );

    // Merge-check returns structured redacted diagnostic without panicking or leaking host paths.
    let (mc_status, mc): (_, MergeCheckResponseV2) = decode_resp(
        router
            .clone()
            .oneshot(http_get(&format!(
                "/api/v2/repositories/{}/tasks/default/T001/merge-check",
                h.repo_id
            )))
            .await
            .expect("merge check"),
    )
    .await;
    assert_eq!(mc_status, StatusCode::OK);
    assert!(!mc.available);
    assert_eq!(
        mc.base_reason.as_deref(),
        Some("git_worktree_pointer_unreachable")
    );
    let mc_reason = mc.reason.as_deref().expect("merge check reason");
    assert!(
        mc_reason.contains("git_worktree_pointer_unreachable"),
        "expected git_worktree_pointer_unreachable, got: {mc_reason}"
    );
    let mc_json = serde_json::to_string(&mc).expect("serialize merge check");
    assert!(
        !mc_json.contains("private-host-dev"),
        "leaked host path: {mc_json}"
    );
    assert!(
        !mc_json.contains("secret-origin"),
        "leaked host repo: {mc_json}"
    );

    // Host diagnostics surfaces the redacted mount warning without leaking host paths.
    let (host_status, host_diag): (_, HostDiagnosticsResponseV2) = decode_resp(
        router
            .oneshot(http_get("/api/v2/host"))
            .await
            .expect("host diag"),
    )
    .await;
    assert_eq!(host_status, StatusCode::OK);
    assert!(
        host_diag
            .logs
            .iter()
            .any(|l| l.action == "git.mount.git_worktree_pointer_unreachable"),
        "GET /api/v2/host must surface git.mount.git_worktree_pointer_unreachable warning"
    );
    let host_json = serde_json::to_string(&host_diag).expect("serialize host diag");
    assert!(
        !host_json.contains("private-host-dev"),
        "leaked host path: {host_json}"
    );
    assert!(
        !host_json.contains("secret-origin"),
        "leaked host repo: {host_json}"
    );

    // 2. Simulated Git ownership error (`dubious ownership`) via stub git binary (no global PATH/Git mutation).
    #[cfg(unix)]
    {
        let h_own = ExecHttpHarness::new(true);
        std::fs::create_dir_all(h_own.repo_root.join(".git")).expect("create .git dir");
        let secret = "ghp_0123456789abcdefghijklmnopqrstuvwxyz";
        let stub_dir = TempDir::new().expect("stub dir");
        let fake_git = write_mock_script(
            stub_dir.path(),
            "fake-ownership-git",
            &format!(
                "echo \"fatal: detected dubious ownership in repository at '/home/host-owner/private-repo'\" >&2\n\
                 echo \"To add an exception for this directory, call:\" >&2\n\
                 echo \"\\tgit config --global --add safe.directory /home/host-owner/private-repo\" >&2\n\
                 echo \"secret={secret}\" >&2\n\
                 exit 128"
            ),
        );

        let diag = diagnose_snapshot_git_mount_with_bin(&h_own.repo_root, &fake_git)
            .expect("must classify simulated dubious ownership");
        assert_eq!(diag.code, "git_ownership_error");
        assert!(!diag.format_reason().contains("host-owner"));
        assert!(!diag.format_reason().contains("private-repo"));
        assert!(!diag.format_reason().contains(secret));

        let diff = build_bounded_git_diff_with_git_bin(
            &h_own.repo_root,
            &h_own.state_dir,
            None,
            None,
            None,
            true,
            &fake_git,
        );
        assert!(!diff.available);
        let reason = diff.reason.as_deref().expect("diff ownership reason");
        assert!(
            reason.contains("git_ownership_error"),
            "expected git_ownership_error in diff reason, got: {reason}"
        );
        assert!(!reason.contains("host-owner"), "leaked host path: {reason}");
        assert!(
            !reason.contains("private-repo"),
            "leaked host repo: {reason}"
        );
        assert!(!reason.contains(secret), "leaked secret: {reason}");

        let pool = ReadOnlyPool::new(4);
        let enrolled = EnrolledRepository::new(
            "Ownership Fixture",
            h_own.repo_root.clone(),
            h_own.state_dir.clone(),
            "ownership-fixture",
        );
        let mc_own = build_merge_check_with_git_bin(&pool, &enrolled, "default", "T001", &fake_git)
            .await
            .expect("merge check ownership diagnostic");
        assert!(!mc_own.available);
        assert_eq!(mc_own.base_reason.as_deref(), Some("git_ownership_error"));
        let mc_own_reason = mc_own
            .reason
            .as_deref()
            .expect("merge check ownership reason");
        assert!(mc_own_reason.contains("git_ownership_error"));
        assert!(!mc_own_reason.contains("host-owner"));
        assert!(!mc_own_reason.contains("private-repo"));
        assert!(!mc_own_reason.contains(secret));
    }
}
