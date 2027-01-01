//! TDD tests for `anvil_actions::agents` (`v0.5-lean-core:T130`).
//!
//! Covers:
//! - Rejection of disallowed program names and disallowed models before launch.
//! - Allowlisted CLI lookup on `PATH` (rejecting unsafe binary names and non-executables).
//! - Fail-closed environment scrubbing verified both in-memory and by launching an allowed
//!   test program and inspecting the exact environment keys it receives.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::Path;

use anvil_actions::agents::{
    ALLOWED_INHERITED_ENV_VARS, AgentHelperError, AllowlistedAgentCli,
    build_scrubbed_execution_env, find_executable_in_path, is_scrubbed_execution_env_var,
    prepare_bounded_command, resolve_allowlisted_binary, validate_model_arg, validate_thinking_arg,
};

fn create_test_executable(dir: &Path, name: &str, body: &str) -> std::path::PathBuf {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        fs::write(&path, body).unwrap();
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).unwrap();
        path
    }
    #[cfg(windows)]
    {
        let path = dir.join(format!("{name}.cmd"));
        fs::write(&path, body).unwrap();
        path
    }
}

#[test]
fn disallowed_program_names_and_models_are_rejected_before_launch() {
    let bin_dir = tempfile::tempdir().unwrap();
    // Even if an attacker places a binary named `sh` or `curl` on PATH, allowlist rejects it.
    create_test_executable(bin_dir.path(), "sh", "#!/bin/sh\nexit 0\n");
    create_test_executable(bin_dir.path(), "claude", "#!/bin/sh\nexit 0\n");

    let parent_env = vec![
        (
            OsString::from("PATH"),
            bin_dir.path().as_os_str().to_os_string(),
        ),
        (OsString::from("HOME"), OsString::from("/tmp/test-home")),
    ];
    let empty_extra = BTreeMap::new();

    let prepare = |program: &str, model: Option<&str>, thinking: Option<&str>| {
        prepare_bounded_command(
            program,
            model,
            thinking,
            &parent_env,
            &empty_extra,
            Some(bin_dir.path().as_os_str()),
        )
    };

    for bad_program in [
        "",
        "   ",
        "sh",
        "bash",
        "curl",
        "/usr/bin/claude",
        "../claude",
        "claude;id",
        "claude\nrm",
        "unknown-cli",
    ] {
        let err = prepare(bad_program, None, None).expect_err(&format!(
            "disallowed program {bad_program:?} must be rejected"
        ));
        assert!(
            matches!(err, AgentHelperError::DisallowedProgram { .. }),
            "expected DisallowedProgram for {bad_program:?}, got {err:?}"
        );
    }

    for bad_model in [
        "",
        "   ",
        "-evil-flag",
        "--model=injected",
        "gpt-5;rm -rf /",
        "model with spaces",
        "gemini-api:gemini-2.5-pro",
        "blade:internal-model",
        "evergreen:model",
        "beyond-api:model",
        "http://127.0.0.1:8080/model",
        "https://api.example.test/model",
    ] {
        let err = prepare("claude", Some(bad_model), None)
            .expect_err(&format!("disallowed model {bad_model:?} must be rejected"));
        assert!(
            matches!(err, AgentHelperError::InvalidModel { .. }),
            "expected InvalidModel for {bad_model:?}, got {err:?}"
        );
    }

    let bad_thinking = prepare("codex", Some("gpt-5.4"), Some("ultra-secret"))
        .expect_err("disallowed thinking level must be rejected");
    assert!(matches!(
        bad_thinking,
        AgentHelperError::InvalidThinking { .. }
    ));

    // Valid program + valid model + valid thinking succeeds and builds fixed headless args.
    let prepared = prepare("claude-code", Some("claude-sonnet-4-6"), Some("medium"))
        .expect("valid allowlisted program and model must prepare cleanly");
    assert_eq!(prepared.cli, AllowlistedAgentCli::Claude);
    assert!(prepared.args.contains(&"--model".to_owned()));
    assert!(prepared.args.contains(&"claude-sonnet-4-6".to_owned()));
}

#[test]
fn allowlisted_cli_lookup_rejects_unsafe_names_and_non_executable_files() {
    let bin_dir = tempfile::tempdir().unwrap();
    let path_var = bin_dir.path().as_os_str();

    // Non-executable file on Unix must not be returned.
    let non_exec = bin_dir.path().join("codex");
    fs::write(&non_exec, "#!/bin/sh\necho hi\n").unwrap();
    #[cfg(unix)]
    assert!(
        find_executable_in_path("codex", Some(path_var)).is_none(),
        "non-executable file must not match on Unix"
    );

    // Unsafe path traversal / separator binary names always return None.
    for unsafe_name in ["", ".", "..", "../codex", "dir/codex", "dir\\codex", "a\0b"] {
        assert!(
            find_executable_in_path(unsafe_name, Some(path_var)).is_none(),
            "unsafe binary name {unsafe_name:?} must be rejected"
        );
    }

    // Real executable allowlisted binary resolves cleanly.
    let exec_path = create_test_executable(bin_dir.path(), "pi", "#!/bin/sh\nexit 0\n");
    let (cli, resolved) = resolve_allowlisted_binary("pi", Some(path_var)).unwrap();
    assert_eq!(cli, AllowlistedAgentCli::Pi);
    #[cfg(windows)]
    assert_eq!(
        resolved.to_string_lossy().to_ascii_lowercase(),
        exec_path.to_string_lossy().to_ascii_lowercase()
    );
    #[cfg(not(windows))]
    assert_eq!(resolved, exec_path);

    // Missing allowlisted binary fails with BinaryNotFound.
    let missing = resolve_allowlisted_binary("agy", Some(path_var)).unwrap_err();
    assert_eq!(missing, AgentHelperError::BinaryNotFound { program: "agy" });
}

#[test]
fn allowed_test_program_receives_zero_unrelated_credentials_in_spawned_environment() {
    let bin_dir = tempfile::tempdir().unwrap();
    let env_dumper = create_test_executable(
        bin_dir.path(),
        "claude",
        #[cfg(unix)]
        "#!/bin/sh\n/usr/bin/env\n",
        #[cfg(windows)]
        "@echo off\r\nset\r\n",
    );
    assert!(env_dumper.is_file());

    // Populate a noisy parent environment packed with unrelated credentials, linker hooks,
    // proxies, and Anvil/harness secrets alongside safe inherited keys.
    let unrelated_credentials = [
        ("OPENAI_API_KEY", "sk-openai-synthetic-test-value-0001"),
        ("ANTHROPIC_API_KEY", "sk-ant-synthetic-test-value-0002"),
        ("GEMINI_API_KEY", "gm-synthetic-test-value-0003"),
        ("GITHUB_TOKEN", "ghp_synthetic_test_value_0004"),
        ("GH_TOKEN", "ghp_synthetic_test_value_0005"),
        ("AWS_SECRET_ACCESS_KEY", "aws-secret-synthetic-0006"),
        ("AWS_SESSION_TOKEN", "aws-session-synthetic-0007"),
        ("CUSTOM_VENDOR_API_KEY", "vendor-key-synthetic-0008"),
        ("MY_SERVICE_AUTH_TOKEN", "bearer-synthetic-0009"),
        ("OTHER_SECRET_KEY", "other-secret-synthetic-0010"),
        ("LD_PRELOAD", "/tmp/evil.so"),
        ("HTTP_PROXY", "http://127.0.0.1:9999"),
        ("ANVIL_ACTOR", "should-not-leak"),
        ("UNRELATED_APP_TOKEN", "non-allowlisted-key"),
    ];

    let mut path_entries: Vec<std::path::PathBuf> = vec![bin_dir.path().to_path_buf()];
    #[cfg(unix)]
    {
        path_entries.push(std::path::PathBuf::from("/usr/bin"));
        path_entries.push(std::path::PathBuf::from("/bin"));
    }
    #[cfg(windows)]
    {
        if let Some(sys_root) = std::env::var_os("SYSTEMROOT") {
            path_entries.push(std::path::PathBuf::from(&sys_root).join("System32"));
        }
    }
    let pinned_path = std::env::join_paths(&path_entries).unwrap();

    let mut parent_env: Vec<(OsString, OsString)> = vec![
        (OsString::from("PATH"), pinned_path.clone()),
        (
            OsString::from("HOME"),
            bin_dir.path().as_os_str().to_os_string(),
        ),
        (OsString::from("LANG"), OsString::from("C.UTF-8")),
        (OsString::from("NO_COLOR"), OsString::from("1")),
    ];
    #[cfg(windows)]
    {
        if let Some(sys_root) = std::env::var_os("SYSTEMROOT") {
            parent_env.push((OsString::from("SYSTEMROOT"), sys_root));
        }
    }
    for (k, v) in unrelated_credentials {
        parent_env.push((OsString::from(k), OsString::from(v)));
    }

    // Also attempt to smuggle forbidden keys & secret values via extra_env.
    let mut extra_env = BTreeMap::new();
    extra_env.insert("SAFE_REVIEW_FLAG".to_owned(), "enabled".to_owned());
    extra_env.insert("OPENAI_API_KEY".to_owned(), "smuggled".to_owned());
    extra_env.insert("PATH".to_owned(), "/tmp/attacker".to_owned());
    extra_env.insert("XDG_CONFIG_HOME".to_owned(), "/tmp/attacker-xdg".to_owned());
    extra_env.insert("BAD-KEY".to_owned(), "nope".to_owned());

    let prepared = prepare_bounded_command(
        "claude",
        Some("claude-sonnet-4-6"),
        None,
        &parent_env,
        &extra_env,
        Some(pinned_path.as_os_str()),
    )
    .expect("prepare allowed test program");

    let output = prepared
        .to_command()
        .output()
        .expect("spawn allowed test program");
    assert!(
        output.status.success(),
        "test program failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let received: BTreeMap<_, _> = stdout
        .lines()
        .filter_map(|line| line.split_once('='))
        .collect();

    // Zero unrelated credentials or scrubbed env vars may reach the child process.
    for (cred_key, cred_val) in unrelated_credentials {
        assert!(
            !received.contains_key(cred_key),
            "credential {cred_key} leaked to child process!"
        );
        assert!(
            !stdout.contains(cred_val),
            "credential value for {cred_key} leaked in child env output!"
        );
    }
    assert!(!received.contains_key("XDG_CONFIG_HOME"));
    assert!(!received.contains_key("BAD-KEY"));
    assert_eq!(received.get("SAFE_REVIEW_FLAG").copied(), Some("enabled"));
    let child_path = received
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("PATH"))
        .map(|(_, value)| *value);
    assert_eq!(child_path, Some(pinned_path.to_str().unwrap()));
    assert_eq!(received.get("NO_COLOR").copied(), Some("1"));

    // Every received key (other than shell-set variables and our explicit `SAFE_REVIEW_FLAG`)
    // must belong to ALLOWED_INHERITED_ENV_VARS and never be scrubbed.
    for &key in received.keys() {
        let upper = key.to_ascii_uppercase();
        #[cfg(windows)]
        if matches!(upper.as_str(), "COMSPEC" | "PROMPT" | "PATHEXT") {
            continue;
        }
        assert!(
            !is_scrubbed_execution_env_var(key),
            "scrubbed env var {key} appeared in child environment"
        );
        if matches!(key, "PWD" | "SHLVL" | "_" | "SAFE_REVIEW_FLAG") {
            continue;
        }
        assert!(
            ALLOWED_INHERITED_ENV_VARS.contains(&upper.as_str()),
            "unexpected non-allowlisted env var {key} passed to child"
        );
    }
}

#[test]
fn model_thinking_and_env_scrubbing_unit_helpers_stay_strict() {
    assert_eq!(
        validate_model_arg("  claude-sonnet-4-6  ").unwrap(),
        "claude-sonnet-4-6"
    );
    assert_eq!(validate_thinking_arg("HIGH").unwrap(), "high");
    assert!(validate_thinking_arg("turbo").is_err());

    assert!(is_scrubbed_execution_env_var("openai_api_key"));
    assert!(is_scrubbed_execution_env_var("CUSTOM_FOO_ACCESS_TOKEN"));
    assert!(is_scrubbed_execution_env_var("LD_PRELOAD"));
    assert!(!is_scrubbed_execution_env_var("HOME"));
    assert!(!is_scrubbed_execution_env_var("LANG"));

    let scrubbed = build_scrubbed_execution_env(
        &[
            (OsString::from("HOME"), OsString::from("/tmp/h")),
            (OsString::from("OPENAI_API_KEY"), OsString::from("secret")),
        ],
        &BTreeMap::new(),
        Some(OsStr::new("/usr/bin")),
    );
    let keys: BTreeSet<String> = scrubbed
        .iter()
        .map(|(k, _)| k.to_string_lossy().into_owned())
        .collect();
    assert!(keys.contains("HOME"));
    assert!(keys.contains("PATH"));
    assert!(!keys.contains("OPENAI_API_KEY"));
}

#[test]
fn reviewer_arguments_pin_the_exact_read_only_and_closing_modes() {
    use AllowlistedAgentCli::{Agy, Claude, Codex, Pi};

    // Split on a single space to retain the empty argument after --setting-sources.
    let cases = [
        (
            Claude,
            "-p --output-format text --setting-sources  --no-session-persistence --permission-mode plan --disable-slash-commands --model fixture",
            "-p --output-format text --setting-sources  --no-session-persistence --permission-mode acceptEdits --disable-slash-commands --model fixture --effort high",
        ),
        (
            Codex,
            r#"exec --sandbox read-only -m fixture -c model_reasoning_effort="high" -"#,
            r#"exec --sandbox workspace-write --ephemeral -m fixture -c model_reasoning_effort="high" -"#,
        ),
        (
            Agy,
            "--print --output-format text --mode plan --sandbox --disable-slash-commands --model fixture --effort high",
            "--print --output-format text --mode accept-edits --sandbox --disable-slash-commands --model fixture --effort high",
        ),
        (
            Pi,
            "--print --no-session --no-tools --no-extensions --no-skills --model fixture --thinking high",
            "--print --no-session --no-extensions --no-mcp --no-skills --tools read,bash,edit,write --model fixture --thinking high --offline --no-context-files --no-prompt-templates --no-themes --no-approve",
        ),
    ];
    assert_eq!(cases.map(|(cli, _, _)| cli), AllowlistedAgentCli::ALL);
    for (cli, read_only, closing) in cases {
        assert_eq!(
            cli.build_headless_args(Some("fixture"), Some("HIGH"))
                .unwrap(),
            read_only.split(' ').collect::<Vec<_>>(),
            "{cli:?}"
        );
        assert_eq!(
            cli.build_closing_review_args("fixture", "HIGH").unwrap(),
            closing.split(' ').collect::<Vec<_>>(),
            "{cli:?}"
        );
        let defaults = cli.build_headless_args(None, None).unwrap();
        assert!(!defaults.iter().any(|arg| matches!(
            arg.as_str(),
            "--model" | "-m" | "--effort" | "--thinking" | "-c"
        )));
    }
    for effort in ["off", "minimal"] {
        assert_eq!(
            Agy.build_headless_args(None, Some(effort)),
            Agy.build_headless_args(None, None)
        );
    }
}
