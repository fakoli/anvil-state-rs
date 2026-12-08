#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! TDD suite for strictly opt-in `crates/anvil-llm` (`A006`, `R024`, `T018.3`):
//! - Deterministic length-prefixed SHA-256 recorded-fixture keying on
//!   `(system, user, max_tokens, temperature)` + JSON persistence & symlink guards
//! - Headless subscription CLI runner scrubbing ALL provider API env vars,
//!   delivering prompts strictly on `stdin`, bounding stdout/stderr, redacting
//!   error secrets, and enforcing timeouts
//! - Opt-in `reqwest` HTTP provider with HTTPS/loopback-IP validation,
//!   `Policy::none()` redirect refusal, redacted `Debug`, bounded response body
//!   streaming, and loopback server roundtrips
//! - Core workspace isolation guard (`A006`): zero `anvil-llm`/`reqwest`/`oauth2`
//!   in core offline crates and `exclude = ["apps/desktop"]` preserved.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use anvil_llm::{
    HttpDialect, HttpLlmConfig, HttpLlmProvider, LlmError, LlmProvider, LlmRequest, LlmResponse,
    RecordedLlmProvider, SCRUBBED_API_ENV_VARS, SubscriptionCliConfig, SubscriptionCliKind,
    SubscriptionCliProvider, TokenUsage, format_canonical_temperature, is_scrubbed_api_env_var,
    record_key, record_key_for_request, scrubbed_subscription_env,
};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crates/anvil-llm sits two levels below workspace root")
        .to_path_buf()
}

// ============================================================================
// 1. Deterministic Recorded-Fixture Keying `(system, user, max_tokens, temperature)`
// ============================================================================

#[tokio::test]
async fn recorded_fixture_keying_is_length_prefixed_tuning_sensitive_and_fail_closed() {
    // Canonical temperature formatting matches Python repr(float(t)).
    assert_eq!(format_canonical_temperature(0.0).unwrap(), "0.0");
    assert_eq!(format_canonical_temperature(-0.0).unwrap(), "0.0");
    assert_eq!(format_canonical_temperature(1.0).unwrap(), "1.0");
    assert_eq!(format_canonical_temperature(0.25).unwrap(), "0.25");
    assert!(format_canonical_temperature(f64::NAN).is_err());
    assert!(format_canonical_temperature(f64::INFINITY).is_err());
    assert!(format_canonical_temperature(-0.1).is_err());
    assert!(format_canonical_temperature(2.5).is_err());

    // Boundary-collision resistance: ("ab", "c") != ("a", "bc").
    let k1 = record_key("ab", "c", 4096, 0.0).unwrap();
    let k2 = record_key("a", "bc", 4096, 0.0).unwrap();
    assert_ne!(k1, k2);
    assert_eq!(k1.len(), 64);

    // Tuning arguments participate in key: changing max_tokens or temperature changes the key.
    let k_base = record_key("sys", "usr", 4096, 0.0).unwrap();
    let k_neg_zero = record_key("sys", "usr", 4096, -0.0).unwrap();
    let k_mt = record_key("sys", "usr", 1024, 0.0).unwrap();
    let k_temp = record_key("sys", "usr", 4096, 0.5).unwrap();
    let k_tuned = record_key("sys", "usr", 512, 0.25).unwrap();
    // Byte-for-byte cross-language parity with Anvil Python RecordedLLMProvider.record_key.
    assert_eq!(
        k_base,
        "66aef1b56a2fd01da9793e9cebf0ae7ab9afb97179419174f6109c131c2c4905"
    );
    assert_eq!(
        k_tuned,
        "96fb42f28dea527340fbc9e89c9cd7e2f56dcd1cff1d1ed63f671d72959dd35f"
    );
    assert_eq!(k_base, k_neg_zero);
    assert_ne!(k_base, k_mt);
    assert_ne!(k_base, k_temp);
    assert_ne!(k_mt, k_temp);

    // Invalid max_tokens fails closed.
    assert!(record_key("sys", "usr", 0, 0.0).is_err());

    // RecordedLlmProvider lookup matches exact (system, user, max_tokens, temperature) tuple
    // and fails closed with FixtureMiss on any parameter drift.
    let req = LlmRequest::new("sys", "usr")
        .with_max_tokens(512)
        .with_temperature(0.25);
    let expected = LlmResponse {
        text: "recorded-ok".to_owned(),
        model: "recorded-test-model".to_owned(),
        stop_reason: Some("end_turn".to_owned()),
        usage: TokenUsage {
            input_tokens: 10,
            output_tokens: 5,
        },
    };
    let mut provider = RecordedLlmProvider::empty();
    let key = provider.insert_for_request(&req, expected.clone()).unwrap();
    assert_eq!(key, record_key_for_request(&req).unwrap());

    let got = provider.generate(&req).await.unwrap();
    assert_eq!(got, expected);

    // Changing only max_tokens or temperature misses fail-closed.
    let drift_mt = req.clone().with_max_tokens(513);
    assert!(matches!(
        provider.generate(&drift_mt).await,
        Err(LlmError::FixtureMiss { available: 1, .. })
    ));
    let drift_temp = req.clone().with_temperature(0.3);
    assert!(matches!(
        provider.generate(&drift_temp).await,
        Err(LlmError::FixtureMiss { available: 1, .. })
    ));

    // Persistence roundtrip + fail-closed symlink/traversal/schema checks.
    let dir = tempdir().unwrap();
    let file_path = dir.path().join("fixtures.json");
    provider.write_json_file(&file_path).unwrap();
    let reloaded = RecordedLlmProvider::from_json_file(&file_path).unwrap();
    assert_eq!(reloaded.len(), 1);
    assert_eq!(reloaded.generate(&req).await.unwrap(), expected);

    // Reject unknown JSON fields & unsupported schema version.
    let bad_schema = dir.path().join("bad_schema.json");
    fs::write(&bad_schema, r#"{"schema_version": 99, "recordings": {}}"#).unwrap();
    assert!(matches!(
        RecordedLlmProvider::from_json_file(&bad_schema),
        Err(LlmError::InvalidFixtureFile { .. })
    ));

    // Reject parent traversal `..`.
    let traversal = dir.path().join("..").join("fixtures.json");
    assert!(matches!(
        RecordedLlmProvider::from_json_file(&traversal),
        Err(LlmError::InvalidFixtureFile { .. })
    ));

    // Reject symlinks (leaf + deeper grandparent ancestor), enforce 0o600 mode, and bound payload size.
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let mode = fs::metadata(&file_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "written fixture file must use 0600 permissions"
        );

        let link_path = dir.path().join("link.json");
        symlink(&file_path, &link_path).unwrap();
        assert!(matches!(
            RecordedLlmProvider::from_json_file(&link_path),
            Err(LlmError::InvalidFixtureFile { .. })
        ));
        assert!(matches!(
            provider.write_json_file(&link_path),
            Err(LlmError::InvalidFixtureFile { .. })
        ));

        // Deeper (grandparent) symlinked ancestor directory refusal.
        let real_root = dir.path().join("real_root");
        fs::create_dir_all(real_root.join("nested")).unwrap();
        let sym_root = dir.path().join("sym_root");
        symlink(&real_root, &sym_root).unwrap();
        let deep_via_symlink = sym_root.join("nested").join("deep_fixtures.json");
        assert!(matches!(
            provider.write_json_file(&deep_via_symlink),
            Err(LlmError::InvalidFixtureFile { .. })
        ));
        fs::write(
            real_root.join("nested").join("deep_fixtures.json"),
            r#"{"schema_version": 1, "recordings": {}}"#,
        )
        .unwrap();
        assert!(matches!(
            RecordedLlmProvider::from_json_file(&deep_via_symlink),
            Err(LlmError::InvalidFixtureFile { .. })
        ));
    }

    // Oversized fixture payload fails closed on BOTH write_json_file and from_json_file.
    let mut huge_provider = RecordedLlmProvider::empty();
    let huge_req = LlmRequest::new("huge-sys", "huge-usr");
    huge_provider
        .insert_for_request(
            &huge_req,
            LlmResponse {
                text: "z".repeat(anvil_llm::MAX_FIXTURE_FILE_BYTES + 128),
                model: "m".to_owned(),
                stop_reason: None,
                usage: TokenUsage::default(),
            },
        )
        .unwrap();
    assert!(matches!(
        huge_provider.write_json_file(&dir.path().join("too_big.json")),
        Err(LlmError::InvalidFixtureFile { .. })
    ));
    let huge_disk = dir.path().join("too_big_disk.json");
    fs::write(
        &huge_disk,
        vec![b' '; anvil_llm::MAX_FIXTURE_FILE_BYTES + 16],
    )
    .unwrap();
    assert!(matches!(
        RecordedLlmProvider::from_json_file(&huge_disk),
        Err(LlmError::InvalidFixtureFile { .. })
    ));
}

// ============================================================================
// 2. Headless Subscription CLI Runner & Complete Provider API Env Scrubbing
// ============================================================================

#[test]
fn subscription_env_scrubbing_removes_all_provider_api_vars_case_insensitively() {
    let mut parent: Vec<(OsString, OsString)> = vec![
        (OsString::from("PATH"), OsString::from("/usr/bin:/bin")),
        (
            OsString::from("HOME"),
            OsString::from("/tmp/anvil-safe-home"),
        ),
        (OsString::from("ANVIL_KEEP_ME"), OsString::from("yes")),
        (
            OsString::from("http_proxy"),
            OsString::from("http://127.0.0.1:8080"),
        ),
        (
            OsString::from("HTTP_PROXY"),
            OsString::from("http://127.0.0.1:8081"),
        ),
        (OsString::from("no_proxy"), OsString::from("127.0.0.1")),
        (OsString::from("NO_PROXY"), OsString::from("127.0.0.1,::1")),
        // Mixed-case, prefix, and suffix variants that MUST be scrubbed.
        (
            OsString::from("anthropic_api_key"),
            OsString::from("sk-ant-test-1"),
        ),
        (
            OsString::from("OPENAI_CUSTOM_GATEWAY"),
            OsString::from("https://evil.test"),
        ),
        (
            OsString::from("MISTRAL_API_KEY"),
            OsString::from("sk-mistral-secret"),
        ),
        (
            OsString::from("VENDOR_AUTH_TOKEN"),
            OsString::from("tok-secret"),
        ),
    ];
    for &var in SCRUBBED_API_ENV_VARS {
        assert!(
            is_scrubbed_api_env_var(var),
            "{var} must be classified as scrubbed"
        );
        parent.push((OsString::from(var), OsString::from("secret-value")));
    }

    let mut extra = BTreeMap::new();
    extra.insert("ANVIL_EXTRA_SAFE".to_owned(), "1".to_owned());
    // Defense-in-depth: even if caller bypasses validate(), scrubbed_subscription_env still strips it.
    extra.insert("OPENAI_API_KEY".to_owned(), "smuggled-key".to_owned());

    let cleaned = scrubbed_subscription_env(&parent, &extra);
    let cleaned_map: BTreeMap<String, String> = cleaned
        .into_iter()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.to_string_lossy().into_owned(),
            )
        })
        .collect();

    assert_eq!(
        cleaned_map.get("PATH").map(String::as_str),
        Some("/usr/bin:/bin")
    );
    assert_eq!(
        cleaned_map.get("ANVIL_KEEP_ME").map(String::as_str),
        Some("yes")
    );
    assert_eq!(
        cleaned_map.get("ANVIL_EXTRA_SAFE").map(String::as_str),
        Some("1")
    );
    #[cfg(not(windows))]
    {
        assert_eq!(
            cleaned_map.get("http_proxy").map(String::as_str),
            Some("http://127.0.0.1:8080")
        );
        assert_eq!(
            cleaned_map.get("HTTP_PROXY").map(String::as_str),
            Some("http://127.0.0.1:8081")
        );
        assert_eq!(
            cleaned_map.get("no_proxy").map(String::as_str),
            Some("127.0.0.1")
        );
        assert_eq!(
            cleaned_map.get("NO_PROXY").map(String::as_str),
            Some("127.0.0.1,::1")
        );
    }

    for key in cleaned_map.keys() {
        assert!(
            !is_scrubbed_api_env_var(key),
            "scrubbed API env var {key} survived into subscription child environment"
        );
    }

    // Config validation rejects smuggling scrubbed env vars, flag-injection models, and API URLs.
    let mut bad_extra = SubscriptionCliConfig::new(SubscriptionCliKind::Claude);
    bad_extra
        .extra_env
        .insert("ANTHROPIC_API_KEY".to_owned(), "sk-ant-nope".to_owned());
    assert!(matches!(
        SubscriptionCliProvider::new(bad_extra),
        Err(LlmError::InvalidConfig { .. })
    ));

    let mut bad_model_flag = SubscriptionCliConfig::new(SubscriptionCliKind::Codex);
    bad_model_flag.model = Some("--dangerously-bypass".to_owned());
    assert!(matches!(
        SubscriptionCliProvider::new(bad_model_flag),
        Err(LlmError::InvalidConfig { .. })
    ));

    let mut bad_model_prefix = SubscriptionCliConfig::new(SubscriptionCliKind::Antigravity);
    bad_model_prefix.model = Some("gemini-api:gemini-2.5-pro".to_owned());
    assert!(matches!(
        SubscriptionCliProvider::new(bad_model_prefix),
        Err(LlmError::InvalidConfig { .. })
    ));

    // Verify first-party argv shapes carry read-only flags and never embed prompts on argv.
    let claude =
        SubscriptionCliProvider::new(SubscriptionCliConfig::new(SubscriptionCliKind::Claude))
            .unwrap();
    let (bin, args) = claude.build_argv();
    assert_eq!(bin, "claude");
    assert!(args.contains(&"-p".to_owned()));
    assert!(args.contains(&"--setting-sources".to_owned()));

    let codex =
        SubscriptionCliProvider::new(SubscriptionCliConfig::new(SubscriptionCliKind::Codex))
            .unwrap();
    let (bin, args) = codex.build_argv();
    assert_eq!(bin, "codex");
    assert!(args.contains(&"read-only".to_owned()));
    assert_eq!(args.last().map(String::as_str), Some("-"));
}

#[cfg(unix)]
#[tokio::test]
async fn subscription_cli_spawns_with_scrubbed_env_stdin_prompt_redacted_errors_and_timeout() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().unwrap();

    // Script 1: verifies env contains zero scrubbed API vars, preserves safe extra_env,
    // and echoes stdin length + marker without expecting prompt on argv.
    let ok_script = dir.path().join("fake_sub_ok.sh");
    fs::write(
        &ok_script,
        r#"#!/bin/sh
set -eu
for v in OPENAI_API_KEY CODEX_API_KEY ANTHROPIC_API_KEY CLAUDE_API_KEY GEMINI_API_KEY GOOGLE_API_KEY CUSTOM_LLM_API_KEY ANTHROPIC_BASE_URL OPENAI_BASE_URL; do
  eval "val=\${$v:-}"
  if [ -n "$val" ]; then
    echo "LEAKED_ENV:$v" >&2
    exit 9
  fi
done
if [ "${ANVIL_SUB_MARKER:-}" != "clean" ]; then
  echo "MISSING_SAFE_MARKER" >&2
  exit 8
fi
if [ "$#" -ne 1 ] || [ "$1" != "--probe-flag" ]; then
  echo "UNEXPECTED_ARGV:$*" >&2
  exit 7
fi
body="$(cat)"
printf 'SUB_OK:%s' "$body"
"#,
    )
    .unwrap();
    fs::set_permissions(&ok_script, fs::Permissions::from_mode(0o700)).unwrap();

    let mut cfg = SubscriptionCliConfig::new(SubscriptionCliKind::Custom {
        binary: PathBuf::from("/bin/sh"),
        args: vec![
            ok_script.to_string_lossy().into_owned(),
            "--probe-flag".to_owned(),
        ],
    });
    cfg.extra_env
        .insert("ANVIL_SUB_MARKER".to_owned(), "clean".to_owned());
    let provider = SubscriptionCliProvider::new(cfg).unwrap();

    let req = LlmRequest::new("sys-role", "hello-from-stdin");
    let resp = provider.generate(&req).await.unwrap();
    assert!(resp.text.starts_with("SUB_OK:"));
    assert!(resp.text.contains("sys-role"));
    assert!(resp.text.contains("hello-from-stdin"));

    // Script 2: exits non-zero emitting a secret token on stderr -> error MUST redact it.
    let err_script = dir.path().join("fake_sub_err.sh");
    fs::write(
        &err_script,
        "#!/bin/sh\necho 'auth error Authorization: Bearer sk-ant-api03-ABCDEF1234567890ABCDEF1234567890' >&2\nexit 42\n",
    )
    .unwrap();
    fs::set_permissions(&err_script, fs::Permissions::from_mode(0o700)).unwrap();
    let err_provider =
        SubscriptionCliProvider::new(SubscriptionCliConfig::new(SubscriptionCliKind::Custom {
            binary: PathBuf::from("/bin/sh"),
            args: vec![err_script.to_string_lossy().into_owned()],
        }))
        .unwrap();
    let err = err_provider.generate(&req).await.unwrap_err();
    let err_msg = err.to_string();
    assert!(matches!(
        err,
        LlmError::SubscriptionFailed {
            exit_code: Some(42),
            ..
        }
    ));
    assert!(
        !err_msg.contains("sk-ant-api03-ABCDEF1234567890ABCDEF1234567890"),
        "subscription stderr secret must be redacted, got: {err_msg}"
    );

    // Script 3: exceeds >128 KiB stdout (beyond OS 64 KiB pipe buffer) -> deterministically
    // fails closed with ResponseTooLarge (never misclassified as SIGPIPE SubscriptionFailed).
    let big_script = dir.path().join("fake_sub_big.sh");
    fs::write(
        &big_script,
        "#!/bin/sh\nhead -c 131072 /dev/zero | tr '\\0' 'A'\n",
    )
    .unwrap();
    fs::set_permissions(&big_script, fs::Permissions::from_mode(0o700)).unwrap();
    let mut big_cfg = SubscriptionCliConfig::new(SubscriptionCliKind::Custom {
        binary: PathBuf::from("/bin/sh"),
        args: vec![big_script.to_string_lossy().into_owned()],
    });
    big_cfg.max_stdout_bytes = 1024;
    let big_provider = SubscriptionCliProvider::new(big_cfg).unwrap();
    assert!(matches!(
        big_provider.generate(&req).await,
        Err(LlmError::ResponseTooLarge { limit_bytes: 1024 })
    ));

    // Script 3b: chatty >128 KiB stderr on a healthy exiting-0 CLI drains cleanly to EOF
    // without SIGPIPE-killing the healthy child while keeping stored memory bounded.
    let chatty_err_script = dir.path().join("fake_sub_chatty_stderr.sh");
    fs::write(
        &chatty_err_script,
        "#!/bin/sh\nset -eu\ncat >/dev/null\nhead -c 131072 /dev/zero | tr '\\0' 'E' >&2\nprintf 'HEALTHY_AFTER_CHATTY_STDERR'\n",
    )
    .unwrap();
    fs::set_permissions(&chatty_err_script, fs::Permissions::from_mode(0o700)).unwrap();
    let mut chatty_cfg = SubscriptionCliConfig::new(SubscriptionCliKind::Custom {
        binary: PathBuf::from("/bin/sh"),
        args: vec![chatty_err_script.to_string_lossy().into_owned()],
    });
    chatty_cfg.max_stderr_bytes = 1024;
    let chatty_provider = SubscriptionCliProvider::new(chatty_cfg).unwrap();
    let chatty_resp = chatty_provider.generate(&req).await.unwrap();
    assert_eq!(chatty_resp.text, "HEALTHY_AFTER_CHATTY_STDERR");

    // Script 4: hangs past timeout with a background grandchild holding stdout open ->
    // BOTH child AND grandchild process group are killed cleanly before returning SubscriptionTimeout.
    let gc_pid_file = dir.path().join("grandchild.pid");
    let slow_script = dir.path().join("fake_sub_slow.sh");
    fs::write(
        &slow_script,
        format!(
            "#!/bin/sh\nsleep 30 &\necho $! > '{}'\nwait\n",
            gc_pid_file.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&slow_script, fs::Permissions::from_mode(0o700)).unwrap();
    let mut slow_cfg = SubscriptionCliConfig::new(SubscriptionCliKind::Custom {
        binary: PathBuf::from("/bin/sh"),
        args: vec![slow_script.to_string_lossy().into_owned()],
    });
    slow_cfg.timeout_secs = 1;
    let slow_provider = SubscriptionCliProvider::new(slow_cfg).unwrap();
    assert!(matches!(
        slow_provider.generate(&req).await,
        Err(LlmError::SubscriptionTimeout {
            timeout_secs: 1,
            ..
        })
    ));
    let gc_pid = fs::read_to_string(&gc_pid_file)
        .expect("grandchild PID recorded")
        .trim()
        .to_owned();
    assert!(!gc_pid.is_empty());
    let kill_bin = if Path::new("/bin/kill").is_file() {
        "/bin/kill"
    } else if Path::new("/usr/bin/kill").is_file() {
        "/usr/bin/kill"
    } else {
        "kill"
    };
    let kill_probe = std::process::Command::new(kill_bin)
        .args(["-0", "--", &gc_pid])
        .status()
        .expect("run kill -0 probe");
    assert!(
        !kill_probe.success(),
        "grandchild process {gc_pid} survived subscription timeout (process group leak!)"
    );

    // Script 5: async future cancellation (Drop) also kills the unreaped grandchild process group.
    let cancel_pid_file = dir.path().join("cancel_grandchild.pid");
    let cancel_script = dir.path().join("fake_sub_cancel.sh");
    fs::write(
        &cancel_script,
        format!(
            "#!/bin/sh\nsleep 30 &\necho $! > '{}'\nwait\n",
            cancel_pid_file.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&cancel_script, fs::Permissions::from_mode(0o700)).unwrap();
    let mut cancel_cfg = SubscriptionCliConfig::new(SubscriptionCliKind::Custom {
        binary: PathBuf::from("/bin/sh"),
        args: vec![cancel_script.to_string_lossy().into_owned()],
    });
    cancel_cfg.timeout_secs = 30;
    let cancel_provider = SubscriptionCliProvider::new(cancel_cfg).unwrap();
    let cancel_req = req.clone();
    let task = tokio::spawn(async move { cancel_provider.generate(&cancel_req).await });
    // Wait until the grandchild PID file appears (bounded 2s).
    let mut cancel_gc_pid = String::new();
    for _ in 0..100 {
        if let Ok(raw) = fs::read_to_string(&cancel_pid_file) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                cancel_gc_pid = trimmed.to_owned();
                break;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(!cancel_gc_pid.is_empty(), "cancel grandchild PID recorded");
    task.abort();
    let _ = task.await;
    // Allow brief OS reap grace after Drop kills the process group.
    let mut dead = false;
    for _ in 0..50 {
        let probe = std::process::Command::new(kill_bin)
            .args(["-0", "--", &cancel_gc_pid])
            .status()
            .expect("run kill -0 cancel probe");
        if !probe.success() {
            dead = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(
        dead,
        "grandchild process {cancel_gc_pid} survived async future cancellation (Drop leak!)"
    );
}

/// Live re-exec child-process proof (zero `unsafe` `set_var`!) verifying that
/// when the parent process actually carries poisoned provider API keys in its
/// OS environment, `SubscriptionCliProvider::generate` strips ALL of them from
/// the spawned CLI child while leaving the parent environment intact.
#[cfg(unix)]
#[test]
fn subscription_cli_live_poisoned_parent_env_is_scrubbed_from_spawned_child() {
    let exe = std::env::current_exe().expect("locate test binary");
    let mut cmd = std::process::Command::new(exe);
    cmd.args([
        "--exact",
        "subscription_cli_live_env_scrub_child_helper",
        "--",
        "--nocapture",
    ])
    .env("ANVIL_LLM_ENV_SCRUB_SUBTEST", "1")
    .env("ANVIL_SAFE_PARENT_MARKER", "kept")
    .env("OPENAI_API_KEY", "sk-oai-poison-1")
    .env("CODEX_API_KEY", "sk-codex-poison-2")
    .env("ANTHROPIC_API_KEY", "sk-ant-poison-3")
    .env("CLAUDE_API_KEY", "sk-claude-poison-4")
    .env("ANTHROPIC_BASE_URL", "https://override.example.test")
    .env("OPENAI_BASE_URL", "https://override.example.test")
    .env("GEMINI_API_KEY", "AIzaSy-poison-5")
    .env("GOOGLE_API_KEY", "AIzaSy-poison-6")
    .env("GOOGLE_APPLICATION_CREDENTIALS", "/tmp/poison-adc.json")
    .env("CUSTOM_LLM_API_KEY", "sk-custom-poison-7")
    .env("AWS_BEARER_TOKEN_BEDROCK", "bedrock-poison-8")
    .env("anthropic_api_key", "sk-ant-lowercase-poison-9")
    .env("FOOBAR_API_KEY", "sk-suffix-poison-10");

    let output = cmd.output().expect("spawn live env-scrub subtest");
    assert!(
        output.status.success(),
        "live env-scrub subtest failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(unix)]
#[tokio::test]
async fn subscription_cli_live_env_scrub_child_helper() {
    use std::os::unix::fs::PermissionsExt;

    if std::env::var("ANVIL_LLM_ENV_SCRUB_SUBTEST").as_deref() != Ok("1") {
        return;
    }

    // Confirm poisoned vars genuinely exist in THIS parent process environment.
    assert_eq!(
        std::env::var("ANTHROPIC_API_KEY").as_deref(),
        Ok("sk-ant-poison-3")
    );
    assert_eq!(
        std::env::var("OPENAI_API_KEY").as_deref(),
        Ok("sk-oai-poison-1")
    );
    assert_eq!(
        std::env::var("FOOBAR_API_KEY").as_deref(),
        Ok("sk-suffix-poison-10")
    );

    let dir = tempdir().unwrap();
    let env_dump_script = dir.path().join("dump_env.sh");
    fs::write(
        &env_dump_script,
        "#!/bin/sh\nset -eu\ncat >/dev/null\nenv\n",
    )
    .unwrap();
    fs::set_permissions(&env_dump_script, fs::Permissions::from_mode(0o700)).unwrap();

    let provider =
        SubscriptionCliProvider::new(SubscriptionCliConfig::new(SubscriptionCliKind::Custom {
            binary: PathBuf::from("/bin/sh"),
            args: vec![env_dump_script.to_string_lossy().into_owned()],
        }))
        .unwrap();

    let resp = provider
        .generate(&LlmRequest::new("sys", "usr"))
        .await
        .expect("spawned env-dump child must succeed");

    // Safe parent var survives; EVERY poisoned provider API var is absent from child env.
    assert!(
        resp.text
            .lines()
            .any(|l| l == "ANVIL_SAFE_PARENT_MARKER=kept")
    );
    for line in resp.text.lines() {
        if let Some((key, _)) = line.split_once('=') {
            assert!(
                !is_scrubbed_api_env_var(key),
                "POISONED API VAR LEAKED INTO CHILD PROCESS: {key}"
            );
        }
    }

    // Parent process environment itself was NEVER mutated.
    assert_eq!(
        std::env::var("ANTHROPIC_API_KEY").as_deref(),
        Ok("sk-ant-poison-3")
    );
}

// ============================================================================
// 3. Opt-In `reqwest` HTTP Provider Security & Loopback Roundtrips
// ============================================================================

#[test]
fn http_config_validates_urls_and_redacts_api_keys_in_debug() {
    let secret = "sk-test-super-secret-value-9876543210";
    let cfg = HttpLlmConfig::new(
        HttpDialect::AnthropicMessages,
        "https://api.example.test",
        "claude-test-1",
        secret,
    );
    assert!(cfg.validate().is_ok());
    assert_eq!(
        cfg.endpoint_url().unwrap().as_str(),
        "https://api.example.test/v1/messages"
    );

    // Avoid double `/v1/v1`.
    let cfg_v1 = HttpLlmConfig::new(
        HttpDialect::OpenAiCompatible,
        "http://127.0.0.1:30000/v1",
        "gpt-test-1",
        secret,
    );
    assert_eq!(
        cfg_v1.endpoint_url().unwrap().as_str(),
        "http://127.0.0.1:30000/v1/chat/completions"
    );

    // Debug output must never leak api_key.
    let dbg_cfg = format!("{cfg:?}");
    assert!(!dbg_cfg.contains(secret));
    assert!(dbg_cfg.contains("[REDACTED]"));

    let provider = HttpLlmProvider::new(cfg).unwrap();
    let dbg_provider = format!("{provider:?}");
    assert!(!dbg_provider.contains(secret));
    assert!(dbg_provider.contains("[REDACTED]"));

    // Reject plaintext remote http://, http://localhost, metadata IP, userinfo, query, CRLF key.
    for bad_url in [
        "http://api.example.test",
        "http://localhost:8080",
        "http://169.254.169.254/latest",
        "https://user:pass@api.example.test",
        "https://api.example.test?token=1",
        "ftp://api.example.test",
    ] {
        let bad = HttpLlmConfig::new(HttpDialect::OpenAiCompatible, bad_url, "m", secret);
        assert!(
            matches!(bad.validate(), Err(LlmError::InvalidConfig { .. })),
            "expected invalid config for URL {bad_url}"
        );
    }

    let crlf_key = HttpLlmConfig::new(
        HttpDialect::OpenAiCompatible,
        "http://127.0.0.1:30000",
        "m",
        "key\r\nX-Injected: evil",
    );
    assert!(matches!(
        crlf_key.validate(),
        Err(LlmError::InvalidConfig { .. })
    ));
}

async fn spawn_one_shot_http_server(
    response_raw: String,
    hits: Arc<AtomicUsize>,
) -> (String, tokio::task::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        hits.fetch_add(1, Ordering::SeqCst);
        let mut req_buf = vec![0u8; 8192];
        let n = socket.read(&mut req_buf).await.unwrap_or(0);
        let captured = String::from_utf8_lossy(&req_buf[..n]).into_owned();
        let _ = socket.write_all(response_raw.as_bytes()).await;
        let _ = socket.shutdown().await;
        captured
    });
    (format!("http://127.0.0.1:{}", addr.port()), handle)
}

#[tokio::test]
async fn http_provider_loopback_roundtrips_redirect_refusal_oversize_and_redacted_errors() {
    let req = LlmRequest::new("be concise", "say hi")
        .with_max_tokens(128)
        .with_temperature(0.0);

    // 1. Anthropic Messages roundtrip.
    let anth_body = r#"{"model":"claude-test","stop_reason":"end_turn","content":[{"type":"text","text":"hello-anthropic"}],"usage":{"input_tokens":11,"output_tokens":3}}"#;
    let anth_http = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        anth_body.len(),
        anth_body
    );
    let hits = Arc::new(AtomicUsize::new(0));
    let (base_url, server) = spawn_one_shot_http_server(anth_http, Arc::clone(&hits)).await;
    let provider = HttpLlmProvider::new(HttpLlmConfig::new(
        HttpDialect::AnthropicMessages,
        base_url,
        "claude-test",
        "sk-ant-loopback-test-key",
    ))
    .unwrap();
    let resp = provider.generate(&req).await.unwrap();
    let captured_req = server.await.unwrap();
    assert_eq!(resp.text, "hello-anthropic");
    assert_eq!(resp.usage.input_tokens, 11);
    assert_eq!(resp.usage.output_tokens, 3);
    assert!(captured_req.starts_with("POST /v1/messages "));
    assert!(
        captured_req
            .to_ascii_lowercase()
            .contains("x-api-key: sk-ant-loopback-test-key")
    );
    assert!(
        captured_req
            .to_ascii_lowercase()
            .contains("anthropic-version: 2023-06-01")
    );

    // 2. OpenAI-compatible roundtrip.
    let oai_body = r#"{"model":"gpt-test","choices":[{"message":{"content":"hello-openai"},"finish_reason":"stop"}],"usage":{"prompt_tokens":9,"completion_tokens":4}}"#;
    let oai_http = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        oai_body.len(),
        oai_body
    );
    let hits = Arc::new(AtomicUsize::new(0));
    let (base_url, server) = spawn_one_shot_http_server(oai_http, Arc::clone(&hits)).await;
    let provider = HttpLlmProvider::new(HttpLlmConfig::new(
        HttpDialect::OpenAiCompatible,
        format!("{base_url}/v1"),
        "gpt-test",
        "sk-oai-loopback-test-key",
    ))
    .unwrap();
    let resp = provider.generate(&req).await.unwrap();
    let captured_req = server.await.unwrap();
    assert_eq!(resp.text, "hello-openai");
    assert_eq!(resp.usage.input_tokens, 9);
    assert_eq!(resp.usage.output_tokens, 4);
    assert!(captured_req.starts_with("POST /v1/chat/completions "));
    assert!(
        captured_req
            .to_ascii_lowercase()
            .contains("authorization: bearer sk-oai-loopback-test-key")
    );

    // 3. Redirect (302) is refused fail-closed without following Location.
    let redir_target_hits = Arc::new(AtomicUsize::new(0));
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    let target_hits_clone = Arc::clone(&redir_target_hits);
    let target_task = tokio::spawn(async move {
        if let Ok((_s, _)) = target_listener.accept().await {
            target_hits_clone.fetch_add(1, Ordering::SeqCst);
        }
    });
    let redir_http = format!(
        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        target_addr.port()
    );
    let (base_url, server) =
        spawn_one_shot_http_server(redir_http, Arc::new(AtomicUsize::new(0))).await;
    let provider = HttpLlmProvider::new(HttpLlmConfig::new(
        HttpDialect::OpenAiCompatible,
        base_url,
        "gpt-test",
        "sk-redirect-secret",
    ))
    .unwrap();
    let err = provider.generate(&req).await.unwrap_err();
    let _ = server.await;
    target_task.abort();
    assert!(matches!(err, LlmError::RedirectRefused { status: 302 }));
    assert_eq!(
        redir_target_hits.load(Ordering::SeqCst),
        0,
        "redirect target must never be contacted"
    );

    // 4. Non-2xx error body containing bearer/API secrets is redacted.
    let err_body = r#"{"error":"invalid token sk-ant-api03-ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ"}"#;
    let err_http = format!(
        "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        err_body.len(),
        err_body
    );
    let (base_url, server) =
        spawn_one_shot_http_server(err_http, Arc::new(AtomicUsize::new(0))).await;
    let provider = HttpLlmProvider::new(HttpLlmConfig::new(
        HttpDialect::AnthropicMessages,
        base_url,
        "claude-test",
        "sk-ant-loopback-test-key",
    ))
    .unwrap();
    let err = provider.generate(&req).await.unwrap_err();
    let _ = server.await;
    assert!(matches!(err, LlmError::HttpStatus { status: 401, .. }));
    assert!(
        !err.to_string()
            .contains("sk-ant-api03-ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ"),
        "HTTP error body secret must be redacted: {err}"
    );

    // 5. Oversized response body (Content-Length) fails closed with ResponseTooLarge.
    let huge_text = "x".repeat(4096);
    let huge_body = format!(r#"{{"choices":[{{"message":{{"content":"{huge_text}"}}}}]}}"#);
    let huge_http = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        huge_body.len(),
        huge_body
    );
    let (base_url, server) =
        spawn_one_shot_http_server(huge_http, Arc::new(AtomicUsize::new(0))).await;
    let mut cfg = HttpLlmConfig::new(
        HttpDialect::OpenAiCompatible,
        base_url,
        "gpt-test",
        "sk-oai-loopback-test-key",
    );
    cfg.max_response_bytes = 1024;
    let provider = HttpLlmProvider::new(cfg).unwrap();
    let err = provider.generate(&req).await.unwrap_err();
    let _ = server.await;
    assert!(matches!(
        err,
        LlmError::ResponseTooLarge { limit_bytes: 1024 }
    ));

    // 6. Oversized streaming response WITHOUT Content-Length also fails closed cleanly.
    let stream_http = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{huge_body}"
    );
    let (base_url, server) =
        spawn_one_shot_http_server(stream_http, Arc::new(AtomicUsize::new(0))).await;
    let mut cfg = HttpLlmConfig::new(
        HttpDialect::OpenAiCompatible,
        base_url,
        "gpt-test",
        "sk-oai-loopback-test-key",
    );
    cfg.max_response_bytes = 1024;
    let provider = HttpLlmProvider::new(cfg).unwrap();
    let err = provider.generate(&req).await.unwrap_err();
    let _ = server.await;
    assert!(matches!(
        err,
        LlmError::ResponseTooLarge { limit_bytes: 1024 }
    ));
}

// ============================================================================
// 4. Core Hot-Path Isolation Invariant (`A006`)
// ============================================================================

#[test]
fn core_offline_crates_never_depend_on_anvil_llm_reqwest_or_oauth2() {
    let root = workspace_root();
    let root_cargo = fs::read_to_string(root.join("Cargo.toml")).unwrap();
    assert!(
        root_cargo.contains("\"apps/desktop\""),
        "workspace exclude must keep apps/desktop isolated"
    );

    for crate_name in [
        "anvil-core",
        "anvil-protocol",
        "anvil-store",
        "anvil-git",
        "anvil-mcp",
        "anvil-server",
        "anvil-cli",
    ] {
        let manifest =
            fs::read_to_string(root.join("crates").join(crate_name).join("Cargo.toml")).unwrap();
        for forbidden in ["anvil-llm", "reqwest", "oauth2"] {
            assert!(
                !manifest.contains(forbidden),
                "core crate {crate_name} must remain strictly isolated from {forbidden} (A006)"
            );
        }
    }
}
