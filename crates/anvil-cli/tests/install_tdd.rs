#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

const BEGIN_MARKER: &str =
    "<!-- BEGIN ANVIL (managed by `anvil-rs install` — safe to delete this block) -->";
const END_MARKER: &str = "<!-- END ANVIL -->";

fn bin_path() -> PathBuf {
    let raw = PathBuf::from(env!("CARGO_BIN_EXE_anvil-rs"));
    fs::canonicalize(&raw).unwrap_or(raw)
}

fn run_cli(home: &Path, cwd: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(bin_path());
    cmd.current_dir(cwd)
        .args(args)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("PATH", "")
        .env_remove("ANVIL_ROOT")
        .env_remove("ANVIL_RS_STATE_DIR")
        .env_remove("ANVIL_RS_HOME")
        .env_remove("ANVIL_STATE_LAYOUT")
        .env_remove("ANVIL_PRD")
        .env_remove("ANVIL_MCP_PLANNING")
        .env_remove("ANVIL_HARNESS")
        .env_remove("ANVIL_PI_PACKAGE")
        .env_remove("ANVIL_ANTIGRAVITY_PLUGIN")
        .env_remove("CLAUDE_CODE")
        .env_remove("CLAUDECODE")
        .env_remove("ANTIGRAVITY")
        .env_remove("AGY")
        .env_remove("CODEX_CLI")
        .env_remove("PI_CODING_AGENT");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("anvil-rs binary must execute")
}

fn run_json_ok(home: &Path, cwd: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Value {
    let mut full = Vec::with_capacity(args.len() + 1);
    full.push("--json");
    full.extend_from_slice(args);
    let out = run_cli(home, cwd, &full, extra_env);
    assert!(
        out.status.success(),
        "expected success for {:?}, got code {:?}\nstdout={}\nstderr={}",
        full,
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON stdout for {:?}: {e}\nraw={}",
            full,
            String::from_utf8_lossy(&out.stdout)
        )
    });
    assert_eq!(parsed["ok"], Value::Bool(true), "parsed={parsed}");
    parsed["data"].clone()
}

fn run_json_err(home: &Path, cwd: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Value {
    let mut full = Vec::with_capacity(args.len() + 1);
    full.push("--json");
    full.extend_from_slice(args);
    let out = run_cli(home, cwd, &full, extra_env);
    assert!(
        !out.status.success(),
        "expected failure for {:?}, got success\nstdout={}",
        full,
        String::from_utf8_lossy(&out.stdout)
    );
    let parsed: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON error stdout for {:?}: {e}\nraw={}",
            full,
            String::from_utf8_lossy(&out.stdout)
        )
    });
    assert_eq!(parsed["ok"], Value::Bool(false), "parsed={parsed}");
    parsed["error"].clone()
}

/// Spawn the exact command and arguments emitted by `mcp-config` with an EMPTY `PATH`
/// (proving non-login daemon `ENOENT`-immunity!) and check the live tool list and project.
fn check_live_mcp_config(home: &Path, cwd: &Path, server_spec: &Value, expected_state_dir: &str) {
    let command = server_spec["command"]
        .as_str()
        .expect("server_spec.command must be string");
    let args: Vec<&str> = server_spec["args"]
        .as_array()
        .expect("server_spec.args must be array")
        .iter()
        .map(|v| v.as_str().expect("arg must be string"))
        .collect();

    let mut cmd = Command::new(command);
    cmd.current_dir(cwd)
        .args(&args)
        .env_clear()
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("PATH", "")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .expect("emitted absolute anvil-rs binary must spawn even with PATH=''");
    let mut stdin = child.stdin.take().unwrap();
    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);

    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "install-tdd", "version": "1.0"}
        }
    });
    writeln!(stdin, "{init_req}").unwrap();
    stdin.flush().unwrap();

    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let init_resp: Value = serde_json::from_str(&line).unwrap();
    assert!(init_resp.get("result").is_some(), "init_resp={init_resp}");

    let initialized = json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    });
    writeln!(stdin, "{initialized}").unwrap();
    let list_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {}
    });
    writeln!(stdin, "{list_req}").unwrap();
    stdin.flush().unwrap();

    line.clear();
    reader.read_line(&mut line).unwrap();
    let list_resp: Value = serde_json::from_str(&line).unwrap();
    let tools = list_resp["result"]["tools"]
        .as_array()
        .unwrap_or_else(|| panic!("expected tools array in {list_resp}"));
    assert_eq!(tools.len(), 11);
    assert!(tools.iter().any(|tool| tool["name"] == "add_task"));
    let status_req = json!({
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {"name": "status", "arguments": {}}
    });
    writeln!(stdin, "{status_req}").unwrap();
    stdin.flush().unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();
    let status_resp: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(status_resp["result"]["isError"], false, "{status_resp}");
    assert_eq!(
        status_resp["result"]["structuredContent"]["data"]["state_dir"],
        expected_state_dir
    );

    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success(), "mcp stdio process exited {status}");
}

#[test]
fn install_mcp_config_emits_absolute_binary_and_one_tool_set_for_all_targets() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let proj = tmp.path().join("project");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&proj).unwrap();
    let expected_bin = bin_path().display().to_string();

    let cases = [
        ("claude-code", "json", ".mcp.json"),
        ("antigravity", "json", "~/.gemini/config/mcp_config.json"),
        ("codex", "toml", "~/.codex/config.toml"),
        ("pi", "json", ".pi/mcp.json"),
    ];

    for (target, fmt, hint) in cases {
        let data = run_json_ok(&home, &proj, &["mcp-config", target], &[]);
        assert_eq!(data["target"], target);
        assert_eq!(data["format"], fmt);
        assert_eq!(data["target_file"], hint);
        for removed in ["planning_enabled", "deferred_loading", "tool_surface"] {
            assert!(data.get(removed).is_none());
        }
        assert_eq!(data["tool_count"], 11);
        assert_eq!(data["binary_path"], expected_bin);
        assert!(
            Path::new(data["binary_path"].as_str().unwrap()).is_absolute(),
            "emitted binary path must be absolute"
        );
        let spec = &data["server_spec"];
        assert_eq!(spec["command"], expected_bin);
        assert_eq!(spec["args"], json!(["mcp", "--harness", target]));
        assert!(spec.get("env").is_none());

        // Plain stdout mode must emit paste-clean JSON/TOML without header noise on stdout
        let plain = run_cli(&home, &proj, &["mcp-config", target], &[]);
        assert!(plain.status.success());
        let stdout_text = String::from_utf8(plain.stdout).unwrap();
        let stderr_text = String::from_utf8(plain.stderr).unwrap();
        assert!(stderr_text.contains(hint));
        assert!(stdout_text.contains(&expected_bin));
        if fmt == "json" {
            let parsed: Value = serde_json::from_str(&stdout_text).unwrap();
            assert_eq!(parsed["mcpServers"]["anvil"]["command"], expected_bin);
        } else {
            assert!(stdout_text.contains("[mcp_servers.anvil]"));
            assert!(stdout_text.contains("command = "));
        }
    }

    // 2. Aliases map to canonical first-class targets
    for (alias, canonical) in [
        ("claude", "claude-code"),
        ("claude_code", "claude-code"),
        ("agy", "antigravity"),
        ("pi-coding-agent", "pi"),
    ] {
        let data = run_json_ok(&home, &proj, &["mcp-config", alias], &[]);
        assert_eq!(data["target"], canonical);
    }

    for command in ["install", "mcp-config"] {
        for flag in ["--planning", "--no-planning"] {
            let output = run_cli(&home, &proj, &[command, "codex", flag], &[]);
            assert!(!output.status.success(), "{command} {flag}");
            assert!(String::from_utf8_lossy(&output.stderr).contains(flag));
        }
    }

    // 4. Fail-closed validation: unknown target, relative `--binary`, directory `--binary`, secret `--binary`
    let _ = run_json_err(&home, &proj, &["mcp-config", "unknown-harness"], &[]);
    let _ = run_json_err(
        &home,
        &proj,
        &["mcp-config", "codex", "--binary", "anvil-rs"],
        &[],
    );
    let _ = run_json_err(
        &home,
        &proj,
        &["mcp-config", "codex", "--binary", proj.to_str().unwrap()],
        &[],
    );
    let _ = run_json_err(
        &home,
        &proj,
        &[
            "mcp-config",
            "codex",
            "--binary",
            "/tmp/sk-ant-api03-secretvalue1234567890",
        ],
        &[],
    );

    // 5. `anvil-rs describe` automatically surfaces both `install` and `mcp-config`
    let desc = run_json_ok(&home, &proj, &["describe"], &[]);
    let paths: Vec<&str> = desc["commands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["path"].as_str().unwrap())
        .collect();
    assert!(paths.contains(&"install"));
    assert!(paths.contains(&"mcp-config"));
}

#[test]
fn install_pins_explicit_or_process_cwd_despite_legacy_root() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let legacy = tmp.path().join("legacy");
    let project = tmp.path().join("project");
    let nested = project.join("nested");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&legacy).unwrap();
    fs::create_dir_all(&nested).unwrap();
    let inherited = [("ANVIL_ROOT", legacy.to_str().unwrap())];

    for (expected, extra_args) in [(&project, &[][..]), (&nested, &["--cwd", "nested"][..])] {
        let mut args = vec!["install", "pi", "--pin-root", "--write"];
        args.extend_from_slice(extra_args);
        let installed = run_json_ok(&home, &project, &args, &inherited);
        let canonical_root = fs::canonicalize(expected).unwrap();
        assert_eq!(installed["project_root"], json!(canonical_root));
        let config: Value =
            serde_json::from_slice(&fs::read(expected.join(".pi/mcp.json")).unwrap()).unwrap();
        assert_eq!(
            config["mcpServers"]["anvil"]["args"],
            json!(["mcp", "--harness", "pi", "--cwd", canonical_root])
        );
    }
    assert_eq!(fs::read_dir(legacy).unwrap().count(), 0);
}

#[test]
fn mcp_pins_require_existing_directories() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir(&home).unwrap();
    fs::write(tmp.path().join("file"), "").unwrap();

    for invalid in ["missing", "file"] {
        for args in [
            &["mcp-config", "pi", "--cwd", invalid][..],
            &["install", "pi", "--pin-root", "--write", "--cwd", invalid][..],
        ] {
            let error = run_json_err(&home, tmp.path(), args, &[]);
            let message = error["message"].as_str().unwrap();
            assert!(
                message.contains("project root") && message.contains(invalid),
                "{message}"
            );
        }
    }
    assert!(!tmp.path().join("missing").exists());
}

#[test]
fn install_generated_configs_launch_live_stdio_mcp_with_expected_tools() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let proj = tmp.path().join("project");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&proj).unwrap();

    let project = run_json_ok(&home, &proj, &["init", "--name", "Pinned"], &[]);
    let expected = project["state_dir"]
        .as_str()
        .expect("initialized state directory");
    for target in ["claude-code", "antigravity", "codex", "pi"] {
        let data = run_json_ok(
            &home,
            &proj,
            &["mcp-config", target, "--root", proj.to_str().unwrap()],
            &[],
        );
        let spec = &data["server_spec"];
        assert_eq!(
            spec["args"],
            json!([
                "mcp",
                "--harness",
                target,
                "--cwd",
                fs::canonicalize(&proj).unwrap()
            ])
        );
        assert!(spec.get("env").is_none());
        assert!(data["config_text"].as_str().unwrap().contains("--cwd"));
        // The MCP server launches outside the pinned project.
        check_live_mcp_config(&home, tmp.path(), spec, expected);
    }
}

#[test]
fn install_dry_run_default_direct_json_merge_and_surgical_rollback_preserve_user_edits() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let proj = tmp.path().join("project");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&proj).unwrap();
    let expected_bin = bin_path().display().to_string();

    // 1. Dry-run by default mutates NOTHING
    let dry = run_json_ok(&home, &proj, &["install", "claude-code"], &[]);
    assert_eq!(dry["write"], false);
    assert_eq!(dry["mcp"]["action"], "would write");
    assert_eq!(dry["instruction"]["action"], "would write");
    assert!(!proj.join(".mcp.json").exists());
    assert!(!proj.join("CLAUDE.md").exists());
    assert!(!home.join(".anvil/install-log.json").exists());

    // 2. Pre-existing `.mcp.json` with sibling server + user's own `anvil` server + extra keys
    let mcp_path = proj.join(".mcp.json");
    let orig_mcp = json!({
        "customSetting": true,
        "mcpServers": {
            "github": {"command": "/usr/local/bin/gh-mcp", "args": []},
            "anvil": {"command": "/custom/user-anvil", "args": ["legacy"]}
        }
    });
    fs::write(
        &mcp_path,
        format!("{}\n", serde_json::to_string_pretty(&orig_mcp).unwrap()),
    )
    .unwrap();

    let applied = run_json_ok(&home, &proj, &["install", "claude-code", "--write"], &[]);
    assert_eq!(applied["write"], true);
    assert_eq!(applied["tool_count"], 11);
    assert_eq!(applied["mcp"]["action"], "merged");
    assert_eq!(applied["instruction"]["action"], "wrote");
    assert!(proj.join(".mcp.json.anvil-bak").is_file());

    let merged: Value = serde_json::from_str(&fs::read_to_string(&mcp_path).unwrap()).unwrap();
    assert_eq!(merged["customSetting"], true);
    assert_eq!(
        merged["mcpServers"]["github"]["command"],
        "/usr/local/bin/gh-mcp"
    );
    assert_eq!(merged["mcpServers"]["anvil"]["command"], expected_bin);
    assert_eq!(merged["mcpServers"]["anvil"]["type"], "stdio");
    assert!(merged["mcpServers"]["anvil"].get("env").is_none());

    // Re-running `--write` is idempotent and keeps the pristine first-touch backup
    let bak_before = fs::read(proj.join(".mcp.json.anvil-bak")).unwrap();
    let _ = run_json_ok(&home, &proj, &["install", "claude-code", "--write"], &[]);
    assert_eq!(
        fs::read(proj.join(".mcp.json.anvil-bak")).unwrap(),
        bak_before
    );

    // User adds a NEW sibling server AFTER install -> rollback MUST keep it AND restore user's original `anvil`!
    let mut edited: Value = serde_json::from_str(&fs::read_to_string(&mcp_path).unwrap()).unwrap();
    edited["mcpServers"]["postgres"] = json!({"command": "/usr/local/bin/pg-mcp", "args": []});
    fs::write(
        &mcp_path,
        format!("{}\n", serde_json::to_string_pretty(&edited).unwrap()),
    )
    .unwrap();

    let rb = run_json_ok(&home, &proj, &["install", "claude-code", "--rollback"], &[]);
    assert_eq!(rb["rollback"], true);
    let after_rb: Value = serde_json::from_str(&fs::read_to_string(&mcp_path).unwrap()).unwrap();
    assert_eq!(after_rb["customSetting"], true);
    assert_eq!(
        after_rb["mcpServers"]["github"]["command"],
        "/usr/local/bin/gh-mcp"
    );
    assert_eq!(
        after_rb["mcpServers"]["postgres"]["command"],
        "/usr/local/bin/pg-mcp"
    );
    assert_eq!(
        after_rb["mcpServers"]["anvil"]["command"],
        "/custom/user-anvil"
    );
    assert!(!proj.join(".mcp.json.anvil-bak").exists());
    assert!(
        !proj.join("CLAUDE.md").exists(),
        "anvil-created CLAUDE.md with no user edits should be deleted"
    );

    // 3. Antigravity standalone home-scoped merge & exact byte-for-byte backup restore
    let agy_cfg_dir = home.join(".gemini/config");
    fs::create_dir_all(&agy_cfg_dir).unwrap();
    let agy_cfg_path = agy_cfg_dir.join("mcp_config.json");
    let agy_orig = "{\n  \"mcpServers\": {\n    \"local\": {\"command\": \"/bin/true\"}\n  }\n}\n";
    fs::write(&agy_cfg_path, agy_orig).unwrap();

    let agy_write = run_json_ok(
        &home,
        &proj,
        &["install", "antigravity", "--write", "--no-instructions"],
        &[],
    );
    assert_eq!(agy_write["tool_count"], 11);
    let agy_merged: Value =
        serde_json::from_str(&fs::read_to_string(&agy_cfg_path).unwrap()).unwrap();
    assert_eq!(agy_merged["mcpServers"]["anvil"]["command"], expected_bin);
    assert!(agy_merged["mcpServers"]["anvil"].get("env").is_none());
    assert_eq!(agy_merged["mcpServers"]["local"]["command"], "/bin/true");

    let _ = run_json_ok(&home, &proj, &["install", "antigravity", "--rollback"], &[]);
    assert_eq!(fs::read_to_string(&agy_cfg_path).unwrap(), agy_orig);
    assert!(!agy_cfg_dir.join("mcp_config.json.anvil-bak").exists());

    // 4. Standalone Pi project `.pi/mcp.json` (`--pin-root`) creates and deletes cleanly
    let pi_write = run_json_ok(
        &home,
        &proj,
        &["install", "pi", "--pin-root", "--write"],
        &[],
    );
    assert_eq!(pi_write["tool_count"], 11);
    let pi_mcp = proj.join(".pi/mcp.json");
    let pi_doc: Value = serde_json::from_str(&fs::read_to_string(&pi_mcp).unwrap()).unwrap();
    assert_eq!(pi_doc["mcpServers"]["anvil"]["command"], expected_bin);
    assert!(pi_doc["mcpServers"]["anvil"].get("env").is_none());
    assert_eq!(
        pi_doc["mcpServers"]["anvil"]["args"],
        json!([
            "mcp",
            "--harness",
            "pi",
            "--cwd",
            fs::canonicalize(&proj).unwrap()
        ])
    );
    let _ = run_json_ok(&home, &proj, &["install", "pi", "--rollback"], &[]);
    assert!(!pi_mcp.exists());
    assert!(!proj.join("AGENTS.md").exists());

    // 5. Unmergeable JSON configs (duplicate keys, comments, non-object root, non-object table) fail closed!
    for bad_json in [
        r#"{"mcpServers": {"a": {}}, "mcpServers": {"b": {}}}"#,
        "// JSONC comment\n{\"mcpServers\": {}}\n",
        r#"[1, 2, 3]"#,
        r#"{"mcpServers": "not-an-object"}"#,
    ] {
        fs::write(&mcp_path, bad_json).unwrap();
        let _ = run_json_err(&home, &proj, &["install", "claude-code", "--write"], &[]);
        assert_eq!(
            fs::read_to_string(&mcp_path).unwrap(),
            bad_json,
            "failed JSON merge must leave existing file byte-identical"
        );
    }
}

#[test]
fn install_marker_splice_and_rollback_preserve_prose_and_reject_stray_duplicate_and_fenced_markers()
{
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let proj = tmp.path().join("project");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&proj).unwrap();

    // 1. User prose before AND after block + CRLF preservation + shared-file refcounting (`codex` + `pi`)
    let agents_path = proj.join("AGENTS.md");
    let initial_prose = "# Repo Rules\r\n\r\nAlways keep tests green.\r\n";
    fs::write(&agents_path, initial_prose).unwrap();

    // Install Pi (standalone) and Codex -> both share `AGENTS.md`
    let _ = run_json_ok(&home, &proj, &["install", "pi", "--write"], &[]);
    let _ = run_json_ok(&home, &proj, &["install", "codex", "--write"], &[]);

    let with_block = fs::read_to_string(&agents_path).unwrap();
    assert!(with_block.contains(BEGIN_MARKER));
    assert!(with_block.contains(END_MARKER));
    assert!(with_block.contains("Always keep tests green."));
    assert!(
        !with_block.replace("\r\n", "").contains('\n'),
        "must preserve CRLF"
    );

    // User appends additional prose AFTER Anvil's managed block!
    let with_after =
        format!("{with_block}\r\n## Local Team Notes\r\nDo not drop this section.\r\n");
    fs::write(&agents_path, &with_after).unwrap();

    // Rolling back only `codex` keeps `AGENTS.md` untouched because `pi` still references it!
    let rb_codex = run_json_ok(&home, &proj, &["install", "codex", "--rollback"], &[]);
    assert_eq!(rb_codex["restored"][0]["action"], "kept (shared)");
    assert_eq!(fs::read_to_string(&agents_path).unwrap(), with_after);

    // Rolling back `pi` drops the last ref -> strips ONLY Anvil's block while preserving BOTH top and bottom user prose!
    let rb_pi = run_json_ok(&home, &proj, &["install", "pi", "--rollback"], &[]);
    assert!(
        rb_pi["restored"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["action"] == "stripped")
    );
    let stripped = fs::read_to_string(&agents_path).unwrap();
    assert!(!stripped.contains(BEGIN_MARKER));
    assert!(!stripped.contains(END_MARKER));
    assert!(stripped.contains("# Repo Rules"));
    assert!(stripped.contains("Always keep tests green."));
    assert!(stripped.contains("## Local Team Notes"));
    assert!(stripped.contains("Do not drop this section."));

    // 2. Reject stray, duplicate, nested, inline, indented, code-fenced, unclosed-fence, and non-UTF8 files on BOTH install AND rollback!
    let bad_files: Vec<(&str, Vec<u8>)> = vec![
        (
            "stray_begin",
            format!("# Notes\n{BEGIN_MARKER}\norphan body\n").into_bytes(),
        ),
        ("stray_end", format!("# Notes\n{END_MARKER}\n").into_bytes()),
        (
            "reversed",
            format!("{END_MARKER}\n{BEGIN_MARKER}\n").into_bytes(),
        ),
        (
            "duplicate_blocks",
            format!("{BEGIN_MARKER}\na\n{END_MARKER}\n\n{BEGIN_MARKER}\nb\n{END_MARKER}\n")
                .into_bytes(),
        ),
        (
            "nested_begin",
            format!("{BEGIN_MARKER}\n{BEGIN_MARKER}\n{END_MARKER}\n{END_MARKER}\n").into_bytes(),
        ),
        (
            "backtick_code_fenced",
            format!("# Docs\n```markdown\n{BEGIN_MARKER}\nexample\n{END_MARKER}\n```\n")
                .into_bytes(),
        ),
        (
            "four_backtick_nested_fence",
            format!("# Docs\n````markdown\n```\n{BEGIN_MARKER}\n````\n").into_bytes(),
        ),
        (
            "tilde_code_fenced",
            format!("# Docs\n~~~html\n{BEGIN_MARKER}\n~~~\n").into_bytes(),
        ),
        (
            "inline_marker",
            format!("# Docs\nSee `{BEGIN_MARKER}` for details.\n").into_bytes(),
        ),
        (
            "indented_code_block",
            format!("# Docs\n    {BEGIN_MARKER}\n    body\n    {END_MARKER}\n").into_bytes(),
        ),
        ("unclosed_fence", b"# Docs\n```bash\necho hello\n".to_vec()),
        ("non_utf8", vec![0xff, 0xfe, 0x00, 0x61]),
    ];

    for (label, raw) in &bad_files {
        fs::write(&agents_path, raw).unwrap();
        let _ = run_json_err(&home, &proj, &["install", "pi", "--write"], &[]);
        assert_eq!(
            fs::read(&agents_path).unwrap(),
            *raw,
            "install must not mutate file on rejected marker case {label}"
        );
    }

    // 3. Rollback all-or-nothing pre-validation: if `CLAUDE.md` is later corrupted with a
    //    code-fenced marker, `install claude-code --rollback` MUST fail closed BEFORE touching `.mcp.json`!
    let _ = fs::remove_file(&agents_path);
    let _ = run_json_ok(&home, &proj, &["install", "claude-code", "--write"], &[]);
    let mcp_before = fs::read_to_string(proj.join(".mcp.json")).unwrap();
    let corrupted_claude = format!(
        "{}\n```md\n{BEGIN_MARKER}\nexample\n{END_MARKER}\n```\n",
        fs::read_to_string(proj.join("CLAUDE.md")).unwrap()
    );
    fs::write(proj.join("CLAUDE.md"), &corrupted_claude).unwrap();

    let _ = run_json_err(&home, &proj, &["install", "claude-code", "--rollback"], &[]);
    assert_eq!(
        fs::read_to_string(proj.join(".mcp.json")).unwrap(),
        mcp_before,
        "rollback must pre-validate all files so `.mcp.json` is untouched when `CLAUDE.md` fails marker validation"
    );
    assert_eq!(
        fs::read_to_string(proj.join("CLAUDE.md")).unwrap(),
        corrupted_claude
    );
}

#[cfg(unix)]
#[test]
fn install_native_delegation_never_hand_edits_externally_owned_configs_and_refcounts_rollbacks() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let proj_a = tmp.path().join("proj-a");
    let proj_b = tmp.path().join("proj-b");
    let proj_c = tmp.path().join("proj-c");
    let fake_bin = tmp.path().join("fake-bin");
    let plugin_dir = tmp.path().join("agy-plugin");
    for d in [&home, &proj_a, &proj_b, &proj_c, &fake_bin, &plugin_dir] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(plugin_dir.join("plugin.json"), "{}\n").unwrap();

    let log_file = tmp.path().join("native-invocations.log");
    let write_stub = |name: &str, body: &str| {
        let p = fake_bin.join(name);
        fs::write(&p, body).unwrap();
        let mut perms = fs::metadata(&p).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&p, perms).unwrap();
    };

    // Fake `codex` stub logging cwd + args and printing a secret-like stderr line to verify redaction
    write_stub(
        "codex",
        &format!(
            "#!/bin/sh\nprintf 'codex|%s|%s\\n' \"$PWD\" \"$*\" >> '{}'\necho 'note sk-ant-api03-secretvalue1234567890' >&2\nexit 0\n",
            log_file.display()
        ),
    );
    // Fake `agy` stub
    write_stub(
        "agy",
        &format!(
            "#!/bin/sh\nprintf 'agy|%s|%s\\n' \"$PWD\" \"$*\" >> '{}'\nexit 0\n",
            log_file.display()
        ),
    );
    // Fake `claude` stub
    write_stub(
        "claude",
        &format!(
            "#!/bin/sh\nprintf 'claude|%s|%s\\n' \"$PWD\" \"$*\" >> '{}'\nexit 0\n",
            log_file.display()
        ),
    );
    // Fake `pi` stub that manages `<cwd>/.pi/settings.json` (and can simulate failing to persist removal!)
    write_stub(
        "pi",
        &format!(
            "#!/bin/sh\nprintf 'pi|%s|%s\\n' \"$PWD\" \"$*\" >> '{}'\nif [ \"$1\" = \"install\" ]; then\n  mkdir -p \"$PWD/.pi\"\n  printf '{{\"packages\":[\"%s\"]}}\\n' \"$3\" > \"$PWD/.pi/settings.json\"\n  exit 0\nfi\nif [ \"$1\" = \"remove\" ]; then\n  if [ -n \"$PI_KEEP_STALE\" ]; then\n    exit 0\n  fi\n  printf '{{\"packages\":[]}}\\n' > \"$PWD/.pi/settings.json\"\n  exit 0\nfi\nexit 0\n",
            log_file.display()
        ),
    );

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let custom_path = format!("{}:{orig_path}", fake_bin.display());
    let expected_bin = bin_path().display().to_string();

    // 1. Codex: pre-populate `~/.codex/config.toml` and verify Anvil NEVER modifies it!
    fs::create_dir_all(home.join(".codex")).unwrap();
    let codex_toml_path = home.join(".codex/config.toml");
    let orig_codex_toml = "# user-owned codex config\nmodel = \"gpt-5\"\n";
    fs::write(&codex_toml_path, orig_codex_toml).unwrap();

    let codex_a = run_json_ok(
        &home,
        &proj_a,
        &["install", "codex", "--write"],
        &[("PATH", &custom_path)],
    );
    assert_eq!(codex_a["mcp"]["action"], "delegated");
    assert_eq!(codex_a["tool_count"], 11);
    assert_eq!(codex_a["native"][0]["ran"], true);
    assert_eq!(codex_a["native"][0]["ok"], true);
    assert!(
        !codex_a["native"][0]["detail"]
            .as_str()
            .unwrap()
            .contains("sk-ant-api03-secretvalue1234567890"),
        "native CLI stderr must be redacted"
    );
    assert_eq!(
        fs::read_to_string(&codex_toml_path).unwrap(),
        orig_codex_toml,
        "codex install must NEVER hand-edit ~/.codex/config.toml"
    );

    // Install Codex in Project B as well -> cross-project refcount!
    let _ = run_json_ok(
        &home,
        &proj_b,
        &["install", "codex", "--write"],
        &[("PATH", &custom_path)],
    );
    // Rollback Project C (never installed) -> clean no-op
    let rb_c = run_json_ok(
        &home,
        &proj_c,
        &["install", "codex", "--rollback"],
        &[("PATH", &custom_path)],
    );
    assert!(rb_c["native"].as_array().unwrap().is_empty());

    // Rollback Project A -> keeps global Codex registration because Project B still uses it!
    let rb_a = run_json_ok(
        &home,
        &proj_a,
        &["install", "codex", "--rollback"],
        &[("PATH", &custom_path)],
    );
    assert!(rb_a["native"].as_array().unwrap().is_empty());
    assert!(rb_a["note"].as_str().unwrap().contains("another project"));

    // Rollback Project B -> last project, so `codex mcp remove anvil` runs!
    let rb_b = run_json_ok(
        &home,
        &proj_b,
        &["install", "codex", "--rollback"],
        &[("PATH", &custom_path)],
    );
    assert_eq!(rb_b["native"][0]["ran"], true);
    assert_eq!(rb_b["native"][0]["ok"], true);

    // 2. Pi native `--package` delegation + persisted rollback verification + conflict guard!
    let spec_v1 = "git:example.test/anvil-pi@v1";
    let pi_res = run_json_ok(
        &home,
        &proj_a,
        &["install", "pi", "--package", spec_v1, "--write"],
        &[("PATH", &custom_path)],
    );
    assert_eq!(pi_res["mcp"]["action"], "delegated");
    assert!(!proj_a.join(".pi/mcp.json").exists());
    assert!(proj_a.join(".pi/settings.json").is_file());

    // Reject option-injection package spec (both CLI `--package=...` and `ANVIL_PI_PACKAGE` env)
    // and reject overwriting recorded spec with a different one!
    let _ = run_json_err(
        &home,
        &proj_a,
        &["install", "pi", "--package=--evil-flag", "--write"],
        &[("PATH", &custom_path)],
    );
    let _ = run_json_err(
        &home,
        &proj_a,
        &["install", "pi", "--write"],
        &[("PATH", &custom_path), ("ANVIL_PI_PACKAGE", "-rf")],
    );
    let _ = run_json_err(
        &home,
        &proj_a,
        &[
            "install",
            "pi",
            "--package",
            "git:example.test/anvil-pi@v2",
            "--write",
        ],
        &[("PATH", &custom_path)],
    );

    // If `pi remove` exits 0 WITHOUT removing the entry from `.pi/settings.json`, record is preserved!
    let rb_pi_stale = run_json_ok(
        &home,
        &proj_a,
        &["install", "pi", "--rollback"],
        &[("PATH", &custom_path), ("PI_KEEP_STALE", "1")],
    );
    assert_eq!(rb_pi_stale["record_preserved"], true);

    // Once `pi remove` persists removal (even with a DIFFERENT `ANVIL_PI_PACKAGE` env!),
    // rollback targets the RECORDED `spec_v1` and clears the install record!
    let rb_pi_ok = run_json_ok(
        &home,
        &proj_a,
        &["install", "pi", "--rollback"],
        &[
            ("PATH", &custom_path),
            ("ANVIL_PI_PACKAGE", "git:example.test/wrong@v99"),
        ],
    );
    assert_eq!(rb_pi_ok["record_preserved"], false);
    assert_eq!(
        rb_pi_ok["native"][0]["argv"],
        json!(["pi", "remove", "-l", spec_v1])
    );

    // 3. Antigravity `--plugin-dir` native delegation (never touches `~/.gemini/config/mcp_config.json`)
    let agy_res = run_json_ok(
        &home,
        &proj_a,
        &[
            "install",
            "antigravity",
            "--plugin-dir",
            plugin_dir.to_str().unwrap(),
            "--write",
        ],
        &[("PATH", &custom_path)],
    );
    assert_eq!(agy_res["mcp"]["action"], "delegated");
    assert_eq!(agy_res["instruction"]["action"], "skipped");
    assert!(!home.join(".gemini/config/mcp_config.json").exists());
    let _ = run_json_ok(
        &home,
        &proj_a,
        &["install", "antigravity", "--rollback"],
        &[("PATH", &custom_path)],
    );

    // 4. Claude Code `--native` delegation (never touches `.mcp.json`)
    let claude_res = run_json_ok(
        &home,
        &proj_a,
        &["install", "claude-code", "--native", "--write"],
        &[("PATH", &custom_path)],
    );
    assert_eq!(claude_res["mcp"]["action"], "delegated");
    assert!(!proj_a.join(".mcp.json").exists());
    let _ = run_json_ok(
        &home,
        &proj_a,
        &["install", "claude-code", "--rollback"],
        &[("PATH", &custom_path)],
    );

    let log_text = fs::read_to_string(&log_file).unwrap();
    assert!(
        log_text.contains(&format!(
            "codex mcp add anvil -- {expected_bin} mcp --harness codex"
        )) || log_text.contains(&format!(
            "mcp add anvil -- {expected_bin} mcp --harness codex"
        )),
        "expected absolute binary path in codex delegation log:\n{log_text}"
    );
    assert!(log_text.contains("codex|") && log_text.contains("mcp remove anvil"));
    assert!(log_text.contains("agy|") && log_text.contains("plugin install"));
    assert!(log_text.contains("agy|") && log_text.contains("plugin uninstall anvil"));
    assert!(
        log_text.contains("claude|")
            && log_text.contains(&format!("{expected_bin} mcp --harness claude-code"))
    );
    assert!(!log_text.contains("ANVIL_MCP_PLANNING"));
    assert!(!log_text.contains("--planning"));
    assert!(log_text.contains("claude|") && log_text.contains("mcp remove --scope project anvil"));
}

#[cfg(unix)]
#[test]
fn install_symlink_ancestor_guards_and_corrupt_manifest_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let proj = tmp.path().join("project");
    let outside = tmp.path().join("outside");
    for d in [&home, &proj, &outside] {
        fs::create_dir_all(d).unwrap();
    }

    // 1. Symlinked `.pi` ancestor directory escaping project root -> refused before writing!
    std::os::unix::fs::symlink(&outside, proj.join(".pi")).unwrap();
    let _ = run_json_err(&home, &proj, &["install", "pi", "--write"], &[]);
    assert!(!outside.join("mcp.json").exists());
    fs::remove_file(proj.join(".pi")).unwrap();

    // 2. Dangling symlink at `.mcp.json` -> refused on both dry-run and `--write`!
    std::os::unix::fs::symlink(outside.join("never-created.json"), proj.join(".mcp.json")).unwrap();
    let _ = run_json_err(&home, &proj, &["install", "claude-code"], &[]);
    let _ = run_json_err(&home, &proj, &["install", "claude-code", "--write"], &[]);
    assert!(!outside.join("never-created.json").exists());
    fs::remove_file(proj.join(".mcp.json")).unwrap();

    // 3. Symlinked `AGENTS.md` -> refused!
    fs::write(outside.join("victim.md"), "victim\n").unwrap();
    std::os::unix::fs::symlink(outside.join("victim.md"), proj.join("AGENTS.md")).unwrap();
    let _ = run_json_err(&home, &proj, &["install", "codex", "--write"], &[]);
    assert_eq!(
        fs::read_to_string(outside.join("victim.md")).unwrap(),
        "victim\n"
    );
    fs::remove_file(proj.join("AGENTS.md")).unwrap();

    // 4. Symlinked `~/.gemini` ancestor -> refused before touching external target!
    std::os::unix::fs::symlink(&outside, home.join(".gemini")).unwrap();
    let _ = run_json_err(
        &home,
        &proj,
        &["install", "antigravity", "--write", "--no-instructions"],
        &[],
    );
    assert!(!outside.join("config").exists());
    fs::remove_file(home.join(".gemini")).unwrap();

    // 5. Symlinked `.mcp.json.anvil-bak` -> refused!
    fs::write(proj.join(".mcp.json"), "{}\n").unwrap();
    std::os::unix::fs::symlink(outside.join("bak-target"), proj.join(".mcp.json.anvil-bak"))
        .unwrap();
    let _ = run_json_err(
        &home,
        &proj,
        &["install", "claude-code", "--write", "--no-instructions"],
        &[],
    );
    assert!(!outside.join("bak-target").exists());
    fs::remove_file(proj.join(".mcp.json.anvil-bak")).unwrap();
    fs::remove_file(proj.join(".mcp.json")).unwrap();

    // 6. Corrupt `~/.anvil/install-log.json` fails closed (never silently discards history!)
    fs::create_dir_all(home.join(".anvil")).unwrap();
    let log_path = home.join(".anvil/install-log.json");
    fs::write(&log_path, "{corrupt json").unwrap();
    let _ = run_json_err(&home, &proj, &["install", "claude-code", "--write"], &[]);
    let _ = run_json_err(&home, &proj, &["install", "claude-code", "--rollback"], &[]);
    assert_eq!(fs::read_to_string(&log_path).unwrap(), "{corrupt json");
}

#[test]
fn install_reinstall_preserves_shared_refs_and_blocks_conflicting_mode_switches() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let proj = tmp.path().join("project");
    let plugin_dir = tmp.path().join("agy-plugin");
    for d in [&home, &proj, &plugin_dir] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(plugin_dir.join("plugin.json"), "{}\n").unwrap();

    // 1. Re-installing `codex --no-instructions --write` while sharing `AGENTS.md` with `pi`
    //    MUST NOT drop `AGENTS.md` from `codex`'s `InstallRecord.paths` or leak ghost refs!
    let agents_path = proj.join("AGENTS.md");
    fs::write(&agents_path, "# Team Guide\n\nKeep prose intact.\n").unwrap();
    let _ = run_json_ok(&home, &proj, &["install", "pi", "--write"], &[]);
    let _ = run_json_ok(&home, &proj, &["install", "codex", "--write"], &[]);
    let _ = run_json_ok(
        &home,
        &proj,
        &["install", "codex", "--no-instructions", "--write"],
        &[],
    );

    let rb_codex = run_json_ok(&home, &proj, &["install", "codex", "--rollback"], &[]);
    assert!(
        rb_codex["restored"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["action"] == "kept (shared)"),
        "codex rollback must still visit shared AGENTS.md and drop its ref: {rb_codex}"
    );
    let rb_pi = run_json_ok(&home, &proj, &["install", "pi", "--rollback"], &[]);
    assert!(
        rb_pi["restored"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["action"] == "stripped"),
        "pi rollback must cleanly strip AGENTS.md with zero ghost refs: {rb_pi}"
    );
    assert_eq!(
        fs::read_to_string(&agents_path).unwrap(),
        "# Team Guide\n\nKeep prose intact.\n"
    );

    // 2. Switching between direct JSON and native modes without `--rollback` MUST fail closed!
    // (a) `pi --package` -> standalone `pi`
    let _ = run_json_ok(
        &home,
        &proj,
        &[
            "install",
            "pi",
            "--package",
            "git:example.test/anvil-pi@v1",
            "--write",
        ],
        &[],
    );
    let err_pi_switch = run_json_err(&home, &proj, &["install", "pi", "--write"], &[]);
    assert!(
        err_pi_switch["message"]
            .as_str()
            .unwrap()
            .contains("--rollback"),
        "expected mode-switch refusal mentioning --rollback, got {err_pi_switch}"
    );

    // (b) standalone `claude-code` -> `claude-code --native`
    let _ = run_json_ok(&home, &proj, &["install", "claude-code", "--write"], &[]);
    let err_claude_switch = run_json_err(
        &home,
        &proj,
        &["install", "claude-code", "--native", "--write"],
        &[],
    );
    assert!(
        err_claude_switch["message"]
            .as_str()
            .unwrap()
            .contains("--rollback")
    );
    let _ = run_json_ok(&home, &proj, &["install", "claude-code", "--rollback"], &[]);

    // (c) standalone `antigravity` -> `antigravity --plugin-dir`
    let _ = run_json_ok(&home, &proj, &["install", "antigravity", "--write"], &[]);
    let err_agy_switch = run_json_err(
        &home,
        &proj,
        &[
            "install",
            "antigravity",
            "--plugin-dir",
            plugin_dir.to_str().unwrap(),
            "--write",
        ],
        &[],
    );
    assert!(
        err_agy_switch["message"]
            .as_str()
            .unwrap()
            .contains("--rollback")
    );
    let _ = run_json_ok(&home, &proj, &["install", "antigravity", "--rollback"], &[]);
}

#[cfg(unix)]
#[test]
fn install_native_cli_failure_and_missing_binary_preserve_retryable_state() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let proj = tmp.path().join("project");
    let fake_bin = tmp.path().join("fake-bin");
    let plugin_dir = tmp.path().join("agy-plugin");
    for d in [&home, &proj, &fake_bin, &plugin_dir] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(plugin_dir.join("plugin.json"), "{}\n").unwrap();

    let write_stub = |name: &str, body: &str| {
        let p = fake_bin.join(name);
        fs::write(&p, body).unwrap();
        let mut perms = fs::metadata(&p).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&p, perms).unwrap();
    };
    write_stub(
        "codex",
        "#!/bin/sh\nif [ -n \"$FAIL_CLI\" ]; then echo 'codex boom sk-ant-api03-secretvalue1234567890' >&2; exit 1; fi\nexit 0\n",
    );
    write_stub(
        "agy",
        "#!/bin/sh\nif [ -n \"$FAIL_CLI\" ]; then echo 'agy boom' >&2; exit 1; fi\nexit 0\n",
    );
    write_stub(
        "claude",
        "#!/bin/sh\nif [ -n \"$FAIL_CLI\" ]; then echo 'claude boom' >&2; exit 1; fi\nexit 0\n",
    );

    let orig_path = std::env::var("PATH").unwrap_or_default();
    let custom_path = format!("{}:{orig_path}", fake_bin.display());

    // 1. Failing native CLI on `--write` MUST fail closed (`ok: false`, non-zero exit),
    //    redact secrets from error, AND keep pre-persisted manifest intact for rollback!
    let write_err = run_json_err(
        &home,
        &proj,
        &["install", "codex", "--write"],
        &[("PATH", &custom_path), ("FAIL_CLI", "1")],
    );
    let msg = write_err["message"].as_str().unwrap();
    assert!(msg.contains("--rollback"), "write_err={write_err}");
    assert!(!msg.contains("sk-ant-api03-secretvalue1234567890"));
    assert!(proj.join("AGENTS.md").is_file());

    // 2. Rollback with missing `codex` on PATH strips `AGENTS.md` AND preserves install record for retry!
    let rb_missing = run_json_ok(&home, &proj, &["install", "codex", "--rollback"], &[]);
    assert_eq!(rb_missing["record_preserved"], true);
    assert!(!proj.join("AGENTS.md").exists());

    // 3. Rollback with failing `codex mcp remove` still preserves install record!
    let rb_fail = run_json_ok(
        &home,
        &proj,
        &["install", "codex", "--rollback"],
        &[("PATH", &custom_path), ("FAIL_CLI", "1")],
    );
    assert_eq!(rb_fail["record_preserved"], true);

    // 4. Retrying rollback once `codex` succeeds clears the install record cleanly!
    let rb_ok = run_json_ok(
        &home,
        &proj,
        &["install", "codex", "--rollback"],
        &[("PATH", &custom_path)],
    );
    assert_eq!(rb_ok["record_preserved"], false);
    let rb_noop = run_json_ok(
        &home,
        &proj,
        &["install", "codex", "--rollback"],
        &[("PATH", &custom_path)],
    );
    assert!(rb_noop["native"].as_array().unwrap().is_empty());

    // 5. Same retryable preservation for `antigravity --plugin-dir` and `claude-code --native`!
    let _ = run_json_ok(
        &home,
        &proj,
        &[
            "install",
            "antigravity",
            "--plugin-dir",
            plugin_dir.to_str().unwrap(),
            "--write",
        ],
        &[("PATH", &custom_path)],
    );
    let agy_rb_fail = run_json_ok(
        &home,
        &proj,
        &["install", "antigravity", "--rollback"],
        &[("PATH", &custom_path), ("FAIL_CLI", "1")],
    );
    assert_eq!(agy_rb_fail["record_preserved"], true);
    let agy_rb_ok = run_json_ok(
        &home,
        &proj,
        &["install", "antigravity", "--rollback"],
        &[("PATH", &custom_path)],
    );
    assert_eq!(agy_rb_ok["record_preserved"], false);

    let _ = run_json_ok(
        &home,
        &proj,
        &["install", "claude-code", "--native", "--write"],
        &[("PATH", &custom_path)],
    );
    let claude_rb_fail = run_json_ok(
        &home,
        &proj,
        &["install", "claude-code", "--rollback"],
        &[("PATH", &custom_path), ("FAIL_CLI", "1")],
    );
    assert_eq!(claude_rb_fail["record_preserved"], true);
    let claude_rb_ok = run_json_ok(
        &home,
        &proj,
        &["install", "claude-code", "--rollback"],
        &[("PATH", &custom_path)],
    );
    assert_eq!(claude_rb_ok["record_preserved"], false);
}

#[test]
fn install_rollback_skips_unmergeable_table_and_rejects_tampered_manifest_and_edge_paths() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let proj = tmp.path().join("project");
    let other_dir = tmp.path().join("other");
    for d in [&home, &proj, &other_dir] {
        fs::create_dir_all(d).unwrap();
    }

    // 1. Unmergeable JSON table (`"mcpServers": []` / `"broken"`) during rollback MUST return
    //    `action: "skipped"`, leave live file byte-identical, and preserve `.anvil-bak`!
    let mcp_path = proj.join(".mcp.json");
    fs::write(&mcp_path, "{\n  \"mcpServers\": {}\n}\n").unwrap();
    let _ = run_json_ok(
        &home,
        &proj,
        &["install", "claude-code", "--write", "--no-instructions"],
        &[],
    );
    let unmergeable = "{\"mcpServers\": [\"user-edited-non-object\"], \"keep\": 1}\n";
    fs::write(&mcp_path, unmergeable).unwrap();
    let rb_skip = run_json_ok(&home, &proj, &["install", "claude-code", "--rollback"], &[]);
    assert_eq!(rb_skip["restored"][0]["action"], "skipped");
    assert_eq!(
        fs::read_to_string(&mcp_path).unwrap(),
        unmergeable,
        "unmergeable table rollback must NOT rewrite user's file"
    );
    assert!(
        proj.join(".mcp.json.anvil-bak").is_file(),
        "unmergeable table rollback must preserve backup"
    );
    fs::remove_file(proj.join(".mcp.json.anvil-bak")).unwrap();
    fs::remove_file(&mcp_path).unwrap();

    // 2. Non-regular `--binary` (`/dev/null`) & dangling-symlink `--root` MUST fail closed!
    #[cfg(unix)]
    {
        let _ = run_json_err(
            &home,
            &proj,
            &["mcp-config", "codex", "--binary", "/dev/null"],
            &[],
        );
        let dangling_root = tmp.path().join("dangling-root");
        std::os::unix::fs::symlink(tmp.path().join("does-not-exist"), &dangling_root).unwrap();
        let _ = run_json_err(
            &home,
            &proj,
            &[
                "mcp-config",
                "codex",
                "--root",
                dangling_root.to_str().unwrap(),
            ],
            &[],
        );
    }

    // 3. Tampered `install-log.json` defenses:
    let canon_proj = fs::canonicalize(&proj).unwrap();
    let canon_other = fs::canonicalize(&other_dir).unwrap();
    let log_path = home.join(".anvil/install-log.json");
    fs::create_dir_all(log_path.parent().unwrap()).unwrap();
    fs::create_dir_all(proj.join("src")).unwrap();
    let victim = canon_proj.join("src/victim.rs");
    fs::write(&victim, "pub fn do_not_delete() {}\n").unwrap();
    let mcp_canon = canon_proj.join(".mcp.json");
    fs::write(&mcp_canon, "{}\n").unwrap();
    let key = format!("{}::claude-code", canon_proj.display());

    // (a) Tampered `backup` pointing to unrelated regular file `src/victim.rs` -> REFUSED!
    let tampered_bak = json!({
        "schema_version": 1,
        "installs": {
            &key: {
                "target": "claude-code",
                "project_root": canon_proj.display().to_string(),
                "installed_at": "2026-12-08T00:00:00Z",
                "paths": [mcp_canon.display().to_string()],
                "native_mode": null,
                "native_package": null,
                "native_cwd": null
            }
        },
        "paths": {
            mcp_canon.display().to_string(): {
                "created": false,
                "backup": victim.display().to_string(),
                "kind": "config",
                "scope": "project",
                "target_client": "claude-code",
                "entry": null,
                "refs": [&key]
            }
        }
    });
    fs::write(
        &log_path,
        serde_json::to_string_pretty(&tampered_bak).unwrap(),
    )
    .unwrap();
    let _ = run_json_err(&home, &proj, &["install", "claude-code", "--rollback"], &[]);
    assert_eq!(
        fs::read_to_string(&victim).unwrap(),
        "pub fn do_not_delete() {}\n",
        "tampered backup victim file must never be deleted or modified"
    );

    // (b) Tampered `paths` pointing to non-Anvil file `src/victim.rs` -> REFUSED!
    let tampered_target = json!({
        "schema_version": 1,
        "installs": {
            &key: {
                "target": "claude-code",
                "project_root": canon_proj.display().to_string(),
                "installed_at": "2026-12-08T00:00:00Z",
                "paths": [victim.display().to_string()],
                "native_mode": null,
                "native_package": null,
                "native_cwd": null
            }
        },
        "paths": {
            victim.display().to_string(): {
                "created": true,
                "backup": null,
                "kind": "config",
                "scope": "project",
                "target_client": "claude-code",
                "entry": null,
                "refs": [&key]
            }
        }
    });
    fs::write(
        &log_path,
        serde_json::to_string_pretty(&tampered_target).unwrap(),
    )
    .unwrap();
    let _ = run_json_err(&home, &proj, &["install", "claude-code", "--rollback"], &[]);
    assert_eq!(
        fs::read_to_string(&victim).unwrap(),
        "pub fn do_not_delete() {}\n"
    );

    // (c) Tampered `native_package: "--evil"` & tampered `native_cwd` -> REFUSED!
    let pi_key = format!("{}::pi", canon_proj.display());
    let tampered_pi_pkg = json!({
        "schema_version": 1,
        "installs": {
            &pi_key: {
                "target": "pi",
                "project_root": canon_proj.display().to_string(),
                "installed_at": "2026-12-08T00:00:00Z",
                "paths": [],
                "native_mode": "pi",
                "native_package": "--evil-flag",
                "native_cwd": canon_proj.display().to_string()
            }
        },
        "paths": {}
    });
    fs::write(
        &log_path,
        serde_json::to_string_pretty(&tampered_pi_pkg).unwrap(),
    )
    .unwrap();
    let _ = run_json_err(&home, &proj, &["install", "pi", "--rollback"], &[]);

    let tampered_pi_cwd = json!({
        "schema_version": 1,
        "installs": {
            &pi_key: {
                "target": "pi",
                "project_root": canon_proj.display().to_string(),
                "installed_at": "2026-12-08T00:00:00Z",
                "paths": [],
                "native_mode": "pi",
                "native_package": "git:example.test/anvil-pi@v1",
                "native_cwd": canon_other.display().to_string()
            }
        },
        "paths": {}
    });
    fs::write(
        &log_path,
        serde_json::to_string_pretty(&tampered_pi_cwd).unwrap(),
    )
    .unwrap();
    let _ = run_json_err(&home, &proj, &["install", "pi", "--rollback"], &[]);

    // (d) Duplicate keys in `install-log.json` -> REFUSED via `StrictUniqueJson`!
    fs::write(
        &log_path,
        r#"{"schema_version": 1, "installs": {}, "installs": {}, "paths": {}}"#,
    )
    .unwrap();
    let _ = run_json_err(&home, &proj, &["install", "claude-code", "--write"], &[]);
    let _ = run_json_err(&home, &proj, &["install", "claude-code", "--rollback"], &[]);

    // (e) Duplicate keys in `.pi/settings.json` treated as unverifiable (record preserved!)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let fake_bin = tmp.path().join("dup-pi-bin");
        fs::create_dir_all(&fake_bin).unwrap();
        let pi_stub = fake_bin.join("pi");
        fs::write(&pi_stub, "#!/bin/sh\nexit 0\n").unwrap();
        let mut perms = fs::metadata(&pi_stub).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&pi_stub, perms).unwrap();
        let orig_path = std::env::var("PATH").unwrap_or_default();
        let custom_path = format!("{}:{orig_path}", fake_bin.display());

        let valid_pi_manifest = json!({
            "schema_version": 1,
            "installs": {
                &pi_key: {
                    "target": "pi",
                    "project_root": canon_proj.display().to_string(),
                    "installed_at": "2026-12-08T00:00:00Z",
                    "paths": [],
                    "native_mode": "pi",
                    "native_package": "git:example.test/anvil-pi@v1",
                    "native_cwd": canon_proj.display().to_string()
                }
            },
            "paths": {}
        });
        fs::write(
            &log_path,
            serde_json::to_string_pretty(&valid_pi_manifest).unwrap(),
        )
        .unwrap();
        fs::create_dir_all(proj.join(".pi")).unwrap();
        fs::write(
            proj.join(".pi/settings.json"),
            r#"{"packages": ["git:example.test/anvil-pi@v1"], "packages": []}"#,
        )
        .unwrap();

        let rb_dup_settings = run_json_ok(
            &home,
            &proj,
            &["install", "pi", "--rollback"],
            &[("PATH", &custom_path)],
        );
        assert_eq!(
            rb_dup_settings["record_preserved"], true,
            "duplicate-key .pi/settings.json must fail closed as unverifiable and preserve install record"
        );
    }
}

#[test]
fn install_concurrent_writes_serialize_cleanly_under_install_lock() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let projects: Vec<PathBuf> = (0..4)
        .map(|i| {
            let p = tmp.path().join(format!("proj-{i}"));
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("AGENTS.md"), format!("# Project {i}\n")).unwrap();
            p
        })
        .collect();

    // Launch 4 concurrent `install antigravity --write` sharing `~/.gemini/config/mcp_config.json`
    // and `~/.anvil/install-log.json` under the sidecar lock.
    let handles: Vec<_> = projects
        .iter()
        .cloned()
        .map(|p| {
            let h = home.clone();
            std::thread::spawn(move || {
                run_json_ok(&h, &p, &["install", "antigravity", "--write"], &[])
            })
        })
        .collect();
    for handle in handles {
        let res = handle.join().unwrap();
        assert_eq!(res["write"], true);
        assert_eq!(res["tool_count"], 11);
    }

    // Verify manifest recorded all 4 installs & all 4 refs on shared `~/.gemini/config/mcp_config.json`
    let manifest: Value =
        serde_json::from_str(&fs::read_to_string(home.join(".anvil/install-log.json")).unwrap())
            .unwrap();
    assert_eq!(manifest["installs"].as_object().unwrap().len(), 4);
    let agy_cfg = fs::canonicalize(&home)
        .unwrap()
        .join(".gemini/config/mcp_config.json");
    assert_eq!(
        manifest["paths"][agy_cfg.display().to_string()]["refs"]
            .as_array()
            .unwrap()
            .len(),
        4
    );

    // Concurrent `codex` + `pi` sharing one project's `AGENTS.md`
    let shared_proj = tmp.path().join("shared-proj");
    fs::create_dir_all(&shared_proj).unwrap();
    fs::write(shared_proj.join("AGENTS.md"), "# Shared Prose\n").unwrap();
    let h1 = {
        let h = home.clone();
        let p = shared_proj.clone();
        std::thread::spawn(move || run_json_ok(&h, &p, &["install", "pi", "--write"], &[]))
    };
    let h2 = {
        let h = home.clone();
        let p = shared_proj.clone();
        std::thread::spawn(move || run_json_ok(&h, &p, &["install", "codex", "--write"], &[]))
    };
    let _ = h1.join().unwrap();
    let _ = h2.join().unwrap();
    let agents_text = fs::read_to_string(shared_proj.join("AGENTS.md")).unwrap();
    assert_eq!(agents_text.matches(BEGIN_MARKER).count(), 1);
    assert_eq!(agents_text.matches(END_MARKER).count(), 1);
    assert!(agents_text.contains("# Shared Prose"));

    // Clean full rollback across all 4 Antigravity projects removes shared `mcp_config.json` only on #4!
    for (idx, p) in projects.iter().enumerate() {
        let _ = run_json_ok(&home, p, &["install", "antigravity", "--rollback"], &[]);
        if idx < 3 {
            assert!(agy_cfg.is_file());
        } else {
            assert!(!agy_cfg.exists());
        }
        assert_eq!(
            fs::read_to_string(p.join("AGENTS.md")).unwrap(),
            format!("# Project {idx}\n")
        );
    }
}
