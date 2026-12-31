#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

const BEGIN_MARKER: &str =
    "<!-- BEGIN ANVIL-RS (managed by `anvil-rs install` — safe to delete this block) -->";
const END_MARKER: &str = "<!-- END ANVIL-RS -->";

#[cfg(unix)]
fn write_stub(fake_bin: &Path, name: &str, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    let p = fake_bin.join(name);
    fs::write(&p, body).unwrap();
    let mut perms = fs::metadata(&p).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&p, perms).unwrap();
}

#[cfg(not(unix))]
fn write_stub(fake_bin: &Path, name: &str, _body: &str) {
    // On Windows, create `<name>.cmd` so `Command::new(name)` executes it via `PATHEXT`
    // without colliding with an extensionless non-PE file (`os error 193`).
    fs::write(
        fake_bin.join(format!("{name}.cmd")),
        "@echo off\r\nexit /b 0\r\n",
    )
    .unwrap();
}

fn bin_path() -> PathBuf {
    let raw = PathBuf::from(env!("CARGO_BIN_EXE_anvil-rs"));
    anvil_core::canonicalize_local_path(&raw).unwrap_or(raw)
}

#[path = "support/command.rs"]
mod command;
use command::{CliCommand, isolated_command};

fn project_dirs(root: &Path) -> (PathBuf, PathBuf) {
    let home = root.join("home");
    let project = root.join("project");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&project).unwrap();
    (home, project)
}

fn read_json(path: impl AsRef<Path>) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

#[derive(Clone, Copy)]
struct Installer<'a> {
    home: &'a Path,
    project: &'a Path,
    env: &'a [(&'a str, &'a str)],
}

impl<'a> Installer<'a> {
    fn new(home: &'a Path, project: &'a Path) -> Self {
        Self {
            home,
            project,
            env: &[],
        }
    }

    fn with_env(self, env: &'a [(&'a str, &'a str)]) -> Self {
        Self { env, ..self }
    }

    fn command(self) -> Command {
        let mut cmd = isolated_command(bin_path(), self.project, self.home);
        // Only stubs supplied by the current test may run native installers.
        cmd.env("PATH", "")
            .env_remove("FAIL_CLI")
            .env_remove("AGY")
            .env_remove("ANTIGRAVITY");
        cmd.with_env(self.env)
    }

    fn output(self, args: &[&str]) -> Output {
        self.command().args(args).output().expect("spawn anvil-rs")
    }

    #[track_caller]
    fn data(self, args: &[&str]) -> Value {
        self.command().json(args)["data"].take()
    }

    #[track_caller]
    fn error(self, args: &[&str]) -> Value {
        self.command().refused(args)["error"].take()
    }

    #[track_caller]
    fn write(self, target: &str) -> Value {
        self.data(&["install", target, "--write"])
    }

    #[track_caller]
    fn rollback(self, target: &str) -> Value {
        self.data(&["install", target, "--rollback"])
    }
}

/// Spawn the exact command and arguments emitted by `install` with an EMPTY `PATH`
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
    assert_eq!(tools.len(), 12);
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
    let (home, proj) = project_dirs(tmp.path());
    let cli = Installer::new(&home, &proj);
    let expected_bin = bin_path().display().to_string();

    for target in ["claude-code", "antigravity", "codex", "pi"] {
        let data = cli.data(&["install", target]);
        assert_eq!(data["target"], target);
        assert_eq!(data["write"], false);
        for removed in ["planning_enabled", "deferred_loading", "tool_surface"] {
            assert!(data.get(removed).is_none());
        }
        assert_eq!(data["tool_count"], 12);
        assert_eq!(data["binary_path"], expected_bin);
        assert!(
            Path::new(data["binary_path"].as_str().unwrap()).is_absolute(),
            "emitted binary path must be absolute"
        );
        let spec = &data["server_spec"];
        assert_eq!(spec["command"], expected_bin);
        assert_eq!(spec["args"], json!(["mcp", "--harness", target]));
        assert!(spec.get("env").is_none());
    }

    // 2. Aliases map to canonical first-class targets
    for (alias, canonical) in [
        ("claude", "claude-code"),
        ("claude_code", "claude-code"),
        ("agy", "antigravity"),
        ("pi-coding-agent", "pi"),
    ] {
        let data = cli.data(&["install", alias]);
        assert_eq!(data["target"], canonical);
    }

    let command = "install";
    for flag in ["--planning", "--no-planning"] {
        let output = cli.output(&[command, "codex", flag]);
        assert!(!output.status.success(), "{command} {flag}");
        assert!(String::from_utf8_lossy(&output.stderr).contains(flag));
    }

    cli.error(&["install", "unknown-harness"]);
    for invalid in [
        "anvil-rs",
        proj.to_str().unwrap(),
        "/tmp/sk-ant-api03-secretvalue1234567890",
    ] {
        cli.error(&["install", "codex", "--binary", invalid]);
    }
}

#[test]
fn install_pins_explicit_or_process_cwd_despite_legacy_root() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let legacy = tmp.path().join("legacy");
    let project = tmp.path().join("project");
    let cli = Installer::new(&home, &project);
    let nested = project.join("nested");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&legacy).unwrap();
    fs::create_dir_all(&nested).unwrap();
    let inherited = [("ANVIL_ROOT", legacy.to_str().unwrap())];

    for (expected, extra_args) in [(&project, &[][..]), (&nested, &["--cwd", "nested"][..])] {
        let mut args = vec!["install", "pi", "--pin-root", "--write"];
        args.extend_from_slice(extra_args);
        let installed = cli.with_env(&inherited).data(&args);
        let canonical_root = anvil_core::canonicalize_local_path(expected).unwrap();
        assert_eq!(installed["project_root"], json!(canonical_root));
        let config: Value = read_json(expected.join(".pi/mcp.json"));
        assert_eq!(
            config["mcpServers"]["anvil-rs"]["args"],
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
            &["install", "pi", "--pin-root", "--cwd", invalid][..],
            &["install", "pi", "--pin-root", "--write", "--cwd", invalid][..],
        ] {
            let error = Installer::new(&home, tmp.path()).error(args);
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
    let (home, proj) = project_dirs(tmp.path());
    let cli = Installer::new(&home, &proj);

    let project = cli.data(&["init", "--name", "Pinned"]);
    let expected = project["state_dir"]
        .as_str()
        .expect("initialized state directory");
    for target in ["claude-code", "antigravity", "codex", "pi"] {
        let data = cli.data(&[
            "install",
            target,
            "--pin-root",
            "--cwd",
            proj.to_str().unwrap(),
        ]);
        let spec = &data["server_spec"];
        assert_eq!(
            spec["args"],
            json!([
                "mcp",
                "--harness",
                target,
                "--cwd",
                anvil_core::canonicalize_local_path(&proj).unwrap()
            ])
        );
        assert!(spec.get("env").is_none());

        // The MCP server launches outside the pinned project.
        check_live_mcp_config(&home, tmp.path(), spec, expected);
    }
}

#[cfg(unix)]
fn guide_block() -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../skills/anvil/SKILL.md");
    let body = fs::read_to_string(path).unwrap().replace("\r\n", "\n");
    format!("{BEGIN_MARKER}\n{}\n{END_MARKER}\n", body.trim())
}

#[cfg(unix)]
#[test]
fn install_gives_each_agent_the_same_guide_and_repeating_changes_nothing() {
    for (target, instructions) in [
        ("claude-code", "CLAUDE.md"),
        ("antigravity", "AGENTS.md"),
        ("codex", "AGENTS.md"),
        ("pi", "AGENTS.md"),
    ] {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let project = tmp.path().join("project");
        let cli = Installer::new(&home, &project);
        let stubs = tmp.path().join("bin");
        for dir in [&home, &project, &stubs] {
            fs::create_dir(dir).unwrap();
        }
        write_stub(
            &stubs,
            "codex",
            "#!/bin/sh\necho \"$*\" >> \"$HOME/calls\"\n",
        );
        let env = [("PATH", stubs.to_str().unwrap())];
        let args = ["install", target, "--write"];
        let first = cli.with_env(&env).data(&args);
        let expected_changes = if matches!(target, "claude-code" | "antigravity") {
            3
        } else {
            2
        };
        assert_eq!(first["changes"], expected_changes, "{target}");
        let page = project.join(instructions);
        assert_eq!(first["instruction"]["action"], "wrote");
        assert_eq!(
            fs::read_to_string(&page).unwrap(),
            guide_block(),
            "{target}"
        );
        let mut files = vec![page, home.join(".anvil-rs/install-log.json")];
        if target == "codex" {
            assert_eq!(first["native"][0]["ok"], true);
            files.push(home.join("calls"));
        } else {
            files.push(PathBuf::from(first["mcp"]["path"].as_str().unwrap()));
        }
        // A sentinel mtime catches even byte-identical rewrites on fast filesystems.
        for file in &files {
            fs::File::options()
                .write(true)
                .open(file)
                .unwrap()
                .set_modified(std::time::UNIX_EPOCH)
                .unwrap();
        }
        let again = cli.with_env(&env).data(&args);
        assert_eq!(again["changes"], 0, "{target}");
        assert_eq!(again["instruction"]["action"], "unchanged");
        assert_eq!(again["mcp"]["action"], "unchanged");
        assert_eq!(again["native"], json!([]));
        for file in files {
            assert_eq!(
                fs::metadata(&file).unwrap().modified().unwrap(),
                std::time::UNIX_EPOCH,
                "{file:?}"
            );
        }
        cli.with_env(&env).rollback(target);
        assert!(!project.join(instructions).exists());
        assert!(!home.join(".anvil").exists());
    }
}

#[test]
fn gap_new_8_install_and_rollback_leave_python_state_and_registration_alone() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let python = home.join(".anvil");
    let project = tmp.path().join("project");
    let cli = Installer::new(&home, &project);
    fs::create_dir_all(&python).unwrap();
    fs::create_dir(&project).unwrap();
    // Neither the incompatible Python log nor its lock may be consulted.
    let python_log = python.join("install-log.json");
    let python_bytes = r#"{"installs": "Python only"}"#;
    fs::write(&python_log, python_bytes).unwrap();
    fs::create_dir(python.join("install-log.lock")).unwrap();
    let config = project.join(".mcp.json");
    let original = json!({"mcpServers":{"anvil":{"command":"anvil","args":["mcp"]}}});
    fs::write(&config, original.to_string()).unwrap();
    let instructions = project.join("CLAUDE.md");
    let python_page = "<!-- BEGIN ANVIL (managed by `anvil install` — safe to delete this block) -->\nPython instructions\n<!-- END ANVIL -->\n";
    fs::write(&instructions, python_page).unwrap();
    for backup in [".mcp.json.anvil-bak", "CLAUDE.md.anvil-bak"] {
        fs::write(project.join(backup), "Python backup").unwrap();
    }

    let check_python = || {
        assert_eq!(fs::read_to_string(&python_log).unwrap(), python_bytes);
        assert!(python.join("install-log.lock").is_dir());
        assert_eq!(fs::read_dir(&python).unwrap().count(), 2);
        for backup in [".mcp.json.anvil-bak", "CLAUDE.md.anvil-bak"] {
            assert_eq!(
                fs::read_to_string(project.join(backup)).unwrap(),
                "Python backup"
            );
        }
    };
    cli.write("claude-code");
    check_python();
    let merged: Value = read_json(&config);
    assert_eq!(
        merged["mcpServers"]["anvil"],
        original["mcpServers"]["anvil"]
    );
    assert_eq!(
        merged["mcpServers"]["anvil-rs"]["command"],
        json!(bin_path())
    );
    let text = fs::read_to_string(&instructions).unwrap();
    assert!(text.starts_with(python_page) && text.contains(BEGIN_MARKER));
    assert!(home.join(".anvil-rs/install-log.lock").is_file());
    assert!(home.join(".anvil-rs/install-log.json").is_file());

    cli.rollback("claude-code");
    check_python();
    assert_eq!(fs::read_to_string(config).unwrap(), original.to_string());
    assert_eq!(fs::read_to_string(instructions).unwrap(), python_page);
}

#[test]
fn install_uses_the_explicit_rust_home_even_for_rollback_and_refuses_python_paths() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let project = tmp.path().join("project");
    let cli = Installer::new(&home, &project);
    let rust = tmp.path().join("custom");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&project).unwrap();
    let env = [("ANVIL_RS_HOME", rust.to_str().unwrap())];
    let python = home.join(".anvil");
    let invalid = [("ANVIL_RS_HOME", python.to_str().unwrap())];
    let write = ["install", "pi", "--write"];
    let rollback = ["install", "pi", "--rollback"];
    cli.with_env(&env).data(&rollback);
    cli.with_env(&invalid).error(&write);
    cli.with_env(&env).data(&write);
    assert!(rust.join("install-log.json").is_file());
    assert!(rust.join("install-log.lock").is_file());
    cli.with_env(&invalid).error(&rollback);
    assert!(project.join(".pi/mcp.json").is_file());
    cli.with_env(&env).data(&rollback);
    assert!(!project.join(".pi/mcp.json").exists());
    assert!(!home.join(".anvil-rs").exists());
    assert!(!python.exists());
}

#[test]
fn install_dry_run_default_direct_json_merge_and_surgical_rollback_preserve_user_edits() {
    let tmp = TempDir::new().unwrap();
    let (home, proj) = project_dirs(tmp.path());
    let cli = Installer::new(&home, &proj);
    let expected_bin = bin_path().display().to_string();

    // 1. Dry-run by default mutates NOTHING
    let dry = cli.data(&["install", "claude-code"]);
    assert_eq!(dry["write"], false);
    assert_eq!(dry["mcp"]["action"], "would write");
    assert_eq!(dry["instruction"]["action"], "would write");
    assert!(!proj.join(".mcp.json").exists());
    assert!(!proj.join("CLAUDE.md").exists());
    assert!(!home.join(".anvil-rs/install-log.json").exists());

    // 2. Pre-existing `.mcp.json` with sibling server + user's own `anvil-rs` server + extra keys
    let mcp_path = proj.join(".mcp.json");
    let orig_mcp = json!({
        "customSetting": true,
        "mcpServers": {
            "github": {"command": "/usr/local/bin/gh-mcp", "args": []},
            "anvil-rs": {"command": "/custom/user-anvil", "args": ["legacy"]}
        }
    });
    fs::write(
        &mcp_path,
        format!("{}\n", serde_json::to_string_pretty(&orig_mcp).unwrap()),
    )
    .unwrap();

    let applied = cli.write("claude-code");
    assert_eq!(applied["write"], true);
    assert_eq!(applied["tool_count"], 12);
    assert_eq!(applied["mcp"]["action"], "merged");
    assert_eq!(applied["instruction"]["action"], "wrote");
    assert!(proj.join(".mcp.json.anvil-rs-bak").is_file());

    let merged: Value = read_json(&mcp_path);
    assert_eq!(merged["customSetting"], true);
    assert_eq!(
        merged["mcpServers"]["github"]["command"],
        "/usr/local/bin/gh-mcp"
    );
    assert_eq!(merged["mcpServers"]["anvil-rs"]["command"], expected_bin);
    assert_eq!(merged["mcpServers"]["anvil-rs"]["type"], "stdio");
    assert!(merged["mcpServers"]["anvil-rs"].get("env").is_none());

    // Re-running `--write` is idempotent and keeps the pristine first-touch backup
    let bak_before = fs::read(proj.join(".mcp.json.anvil-rs-bak")).unwrap();
    cli.write("claude-code");
    assert_eq!(
        fs::read(proj.join(".mcp.json.anvil-rs-bak")).unwrap(),
        bak_before
    );

    // User adds a NEW sibling server AFTER install -> rollback MUST keep it AND restore user's original `anvil-rs`!
    let mut edited: Value = read_json(&mcp_path);
    edited["mcpServers"]["postgres"] = json!({"command": "/usr/local/bin/pg-mcp", "args": []});
    fs::write(
        &mcp_path,
        format!("{}\n", serde_json::to_string_pretty(&edited).unwrap()),
    )
    .unwrap();

    let rb = cli.rollback("claude-code");
    assert_eq!(rb["rollback"], true);
    let after_rb: Value = read_json(&mcp_path);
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
        after_rb["mcpServers"]["anvil-rs"]["command"],
        "/custom/user-anvil"
    );
    assert!(!proj.join(".mcp.json.anvil-rs-bak").exists());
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

    let agy_write = cli.data(&["install", "antigravity", "--write", "--no-instructions"]);
    assert_eq!(agy_write["tool_count"], 12);
    let agy_merged: Value = read_json(&agy_cfg_path);
    assert_eq!(
        agy_merged["mcpServers"]["anvil-rs"]["command"],
        expected_bin
    );
    assert!(agy_merged["mcpServers"]["anvil-rs"].get("env").is_none());
    assert_eq!(agy_merged["mcpServers"]["local"]["command"], "/bin/true");

    cli.rollback("antigravity");
    assert_eq!(fs::read_to_string(&agy_cfg_path).unwrap(), agy_orig);
    assert!(!agy_cfg_dir.join("mcp_config.json.anvil-rs-bak").exists());

    // 4. Standalone Pi project `.pi/mcp.json` (`--pin-root`) creates and deletes cleanly
    let pi_write = cli.data(&["install", "pi", "--pin-root", "--write"]);
    assert_eq!(pi_write["tool_count"], 12);
    let pi_mcp = proj.join(".pi/mcp.json");
    let pi_doc: Value = read_json(&pi_mcp);
    assert_eq!(pi_doc["mcpServers"]["anvil-rs"]["command"], expected_bin);
    assert!(pi_doc["mcpServers"]["anvil-rs"].get("env").is_none());
    assert_eq!(
        pi_doc["mcpServers"]["anvil-rs"]["args"],
        json!([
            "mcp",
            "--harness",
            "pi",
            "--cwd",
            anvil_core::canonicalize_local_path(&proj).unwrap()
        ])
    );
    cli.rollback("pi");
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
        cli.error(&["install", "claude-code", "--write"]);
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
    let (home, proj) = project_dirs(tmp.path());
    let cli = Installer::new(&home, &proj);

    // 1. User prose before AND after block + CRLF preservation + shared-file refcounting (`codex` + `pi`)
    let agents_path = proj.join("AGENTS.md");
    let initial_prose = "# Repo Rules\r\n\r\nAlways keep tests green.\r\n";
    fs::write(&agents_path, initial_prose).unwrap();

    // Install Pi (standalone) and Codex -> both share `AGENTS.md`
    cli.write("pi");
    cli.write("codex");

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
    let rb_codex = cli.rollback("codex");
    assert_eq!(rb_codex["restored"][0]["action"], "kept (shared)");
    assert_eq!(fs::read_to_string(&agents_path).unwrap(), with_after);

    // Rolling back `pi` drops the last ref -> strips ONLY Anvil's block while preserving BOTH top and bottom user prose!
    let rb_pi = cli.rollback("pi");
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
        cli.error(&["install", "pi", "--write"]);
        assert_eq!(
            fs::read(&agents_path).unwrap(),
            *raw,
            "install must not mutate file on rejected marker case {label}"
        );
    }

    // 3. Rollback all-or-nothing pre-validation: if `CLAUDE.md` is later corrupted with a
    //    code-fenced marker, `install claude-code --rollback` MUST fail closed BEFORE touching `.mcp.json`!
    #[allow(
        clippy::let_underscore_must_use,
        reason = "AGENTS.md may already be absent before claude-code rollback test setup"
    )]
    let _ = fs::remove_file(&agents_path);
    cli.write("claude-code");
    let mcp_before = fs::read_to_string(proj.join(".mcp.json")).unwrap();
    let corrupted_claude = format!(
        "{}\n```md\n{BEGIN_MARKER}\nexample\n{END_MARKER}\n```\n",
        fs::read_to_string(proj.join("CLAUDE.md")).unwrap()
    );
    fs::write(proj.join("CLAUDE.md"), &corrupted_claude).unwrap();

    cli.error(&["install", "claude-code", "--rollback"]);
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
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let proj_a = tmp.path().join("proj-a");
    let cli_a = Installer::new(&home, &proj_a);
    let proj_b = tmp.path().join("proj-b");
    let cli_b = Installer::new(&home, &proj_b);
    let proj_c = tmp.path().join("proj-c");
    let cli_c = Installer::new(&home, &proj_c);
    let fake_bin = tmp.path().join("fake-bin");
    let plugin_dir = tmp.path().join("agy-plugin");
    for d in [&home, &proj_a, &proj_b, &proj_c, &fake_bin, &plugin_dir] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(plugin_dir.join("plugin.json"), r#"{"name":"anvil-rs"}"#).unwrap();

    let log_file = tmp.path().join("native-invocations.log");
    // Fake `codex` stub logging cwd + args and printing a secret-like stderr line to verify redaction
    write_stub(
        &fake_bin,
        "codex",
        &format!(
            "#!/bin/sh\nprintf 'codex|%s|%s\\n' \"$PWD\" \"$*\" >> '{}'\necho 'note sk-ant-api03-secretvalue1234567890' >&2\nexit 0\n",
            log_file.display()
        ),
    );
    // Fake `agy` stub
    write_stub(
        &fake_bin,
        "agy",
        &format!(
            "#!/bin/sh\nprintf 'agy|%s|%s\\n' \"$PWD\" \"$*\" >> '{}'\nexit 0\n",
            log_file.display()
        ),
    );
    // Fake `claude` stub
    write_stub(
        &fake_bin,
        "claude",
        &format!(
            "#!/bin/sh\nprintf 'claude|%s|%s\\n' \"$PWD\" \"$*\" >> '{}'\nexit 0\n",
            log_file.display()
        ),
    );
    fs::create_dir_all(proj_a.join(".pi")).unwrap();
    // Fake `pi` stub that manages `<cwd>/.pi/settings.json` (and can simulate failing to persist removal!)
    write_stub(
        &fake_bin,
        "pi",
        &format!(
            "#!/bin/sh\nprintf 'pi|%s|%s\\n' \"$PWD\" \"$*\" >> '{}'\nif [ \"$1\" = \"install\" ]; then\n  printf '{{\"packages\":[\"%s\"]}}\\n' \"$3\" > \"$PWD/.pi/settings.json\"\n  exit 0\nfi\nif [ \"$1\" = \"remove\" ]; then\n  if [ -n \"$PI_KEEP_STALE\" ]; then\n    exit 0\n  fi\n  printf '{{\"packages\":[]}}\\n' > \"$PWD/.pi/settings.json\"\n  exit 0\nfi\nexit 0\n",
            log_file.display()
        ),
    );

    let custom_path = fake_bin.to_str().unwrap();
    let native_env = [("PATH", custom_path)];
    let expected_bin = bin_path().display().to_string();

    // 1. Codex: pre-populate `~/.codex/config.toml` and verify Anvil NEVER modifies it!
    fs::create_dir_all(home.join(".codex")).unwrap();
    let codex_toml_path = home.join(".codex/config.toml");
    let orig_codex_toml = "# user-owned codex config\nmodel = \"gpt-5\"\n";
    fs::write(&codex_toml_path, orig_codex_toml).unwrap();

    let codex_a = cli_a.with_env(&native_env).write("codex");
    assert_eq!(codex_a["mcp"]["action"], "delegated");
    assert_eq!(codex_a["tool_count"], 12);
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
    cli_b.with_env(&native_env).write("codex");
    // A changed registration must not silently replace the one still used by A.
    let conflict =
        cli_b
            .with_env(&native_env)
            .error(&["install", "codex", "--write", "--pin-root"]);
    assert!(
        conflict["message"]
            .as_str()
            .unwrap()
            .contains("another project")
    );
    // Rollback Project C (never installed) -> clean no-op
    let rb_c = cli_c.with_env(&native_env).rollback("codex");
    assert!(rb_c["native"].as_array().unwrap().is_empty());

    // Rollback Project A -> keeps global Codex registration because Project B still uses it!
    let rb_a = cli_a.with_env(&native_env).rollback("codex");
    assert!(rb_a["native"].as_array().unwrap().is_empty());
    assert!(rb_a["note"].as_str().unwrap().contains("another project"));

    // Rollback Project B -> last project, so `codex mcp remove anvil-rs` runs!
    let rb_b = cli_b.with_env(&native_env).rollback("codex");
    assert_eq!(rb_b["native"][0]["ran"], true);
    assert_eq!(rb_b["native"][0]["ok"], true);

    // 2. Pi native `--package` delegation + persisted rollback verification + conflict guard!
    let spec_v1 = "git:example.test/anvil-pi@v1";
    let pi_res =
        cli_a
            .with_env(&native_env)
            .data(&["install", "pi", "--package", spec_v1, "--write"]);
    assert_eq!(pi_res["mcp"]["action"], "delegated");
    assert!(!proj_a.join(".pi/mcp.json").exists());
    assert!(proj_a.join(".pi/settings.json").is_file());

    // Reject option-injection package spec (both CLI `--package=...` and `ANVIL_RS_PI_PACKAGE` env)
    // and reject overwriting recorded spec with a different one!
    cli_a
        .with_env(&native_env)
        .error(&["install", "pi", "--package=--evil-flag", "--write"]);
    cli_a
        .with_env(&[("PATH", custom_path), ("ANVIL_RS_PI_PACKAGE", "-rf")])
        .error(&["install", "pi", "--write"]);
    cli_a.with_env(&native_env).error(&[
        "install",
        "pi",
        "--package",
        "git:example.test/anvil-pi@v2",
        "--write",
    ]);

    // If `pi remove` exits 0 WITHOUT removing the entry from `.pi/settings.json`, record is preserved!
    let rb_pi_stale = cli_a
        .with_env(&[("PATH", custom_path), ("PI_KEEP_STALE", "1")])
        .rollback("pi");
    assert_eq!(rb_pi_stale["record_preserved"], true);

    // Once `pi remove` persists removal (even with a DIFFERENT `ANVIL_RS_PI_PACKAGE` env!),
    // rollback targets the RECORDED `spec_v1` and clears the install record!
    let rb_pi_ok = cli_a
        .with_env(&[
            ("PATH", custom_path),
            ("ANVIL_RS_PI_PACKAGE", "git:example.test/wrong@v99"),
        ])
        .rollback("pi");
    assert_eq!(rb_pi_ok["record_preserved"], false);
    assert_eq!(
        rb_pi_ok["native"][0]["argv"],
        json!(["pi", "remove", "-l", spec_v1])
    );

    // 3. Antigravity `--plugin-dir` native delegation (never touches `~/.gemini/config/mcp_config.json`)
    let agy_res = cli_a.with_env(&native_env).data(&[
        "install",
        "antigravity",
        "--plugin-dir",
        plugin_dir.to_str().unwrap(),
        "--write",
    ]);
    assert_eq!(agy_res["mcp"]["action"], "delegated");
    assert_eq!(agy_res["instruction"]["action"], "wrote");
    assert_eq!(
        fs::read_to_string(proj_a.join("AGENTS.md")).unwrap(),
        guide_block()
    );
    assert!(!home.join(".gemini/config/mcp_config.json").exists());
    cli_a.with_env(&native_env).rollback("antigravity");

    // 4. Claude Code `--native` delegation (never touches `.mcp.json`)
    let claude_res =
        cli_a
            .with_env(&native_env)
            .data(&["install", "claude-code", "--native", "--write"]);
    assert_eq!(claude_res["mcp"]["action"], "delegated");
    assert!(!proj_a.join(".mcp.json").exists());
    cli_a.with_env(&native_env).rollback("claude-code");

    let log_text = fs::read_to_string(&log_file).unwrap();
    for (program, args) in [
        (
            "codex",
            format!("mcp add anvil-rs -- {expected_bin} mcp --harness codex"),
        ),
        ("codex", "mcp remove anvil-rs".to_owned()),
        (
            "agy",
            format!(
                "plugin install {}",
                anvil_core::canonicalize_local_path(plugin_dir)
                    .unwrap()
                    .display()
            ),
        ),
        ("agy", "plugin uninstall anvil-rs".to_owned()),
        (
            "claude",
            format!(
                "mcp add --scope project --transport stdio anvil-rs -- {expected_bin} mcp --harness claude-code"
            ),
        ),
        ("claude", "mcp remove --scope project anvil-rs".to_owned()),
    ] {
        assert!(
            log_text
                .lines()
                .any(|line| line.starts_with(&format!("{program}|"))
                    && line.ends_with(&format!("|{args}"))),
            "missing {program} {args} in {log_text}"
        );
    }
    assert!(!log_text.contains("ANVIL_MCP_PLANNING"));
    assert!(!log_text.contains("--planning"));
}

#[cfg(unix)]
#[test]
fn install_symlink_ancestor_guards_and_corrupt_manifest_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let proj = tmp.path().join("project");
    let cli = Installer::new(&home, &proj);
    let outside = tmp.path().join("outside");
    for d in [&home, &proj, &outside] {
        fs::create_dir_all(d).unwrap();
    }

    // 1. Symlinked `.pi` ancestor directory escaping project root -> refused before writing!
    std::os::unix::fs::symlink(&outside, proj.join(".pi")).unwrap();
    cli.error(&["install", "pi", "--write"]);
    assert!(!outside.join("mcp.json").exists());
    fs::remove_file(proj.join(".pi")).unwrap();

    // 2. Dangling symlink at `.mcp.json` -> refused on both dry-run and `--write`!
    std::os::unix::fs::symlink(outside.join("never-created.json"), proj.join(".mcp.json")).unwrap();
    cli.error(&["install", "claude-code"]);
    cli.error(&["install", "claude-code", "--write"]);
    assert!(!outside.join("never-created.json").exists());
    fs::remove_file(proj.join(".mcp.json")).unwrap();

    // 3. Symlinked `AGENTS.md` -> refused!
    fs::write(outside.join("victim.md"), "victim\n").unwrap();
    std::os::unix::fs::symlink(outside.join("victim.md"), proj.join("AGENTS.md")).unwrap();
    cli.error(&["install", "codex", "--write"]);
    assert_eq!(
        fs::read_to_string(outside.join("victim.md")).unwrap(),
        "victim\n"
    );
    fs::remove_file(proj.join("AGENTS.md")).unwrap();

    // 4. Symlinked `~/.gemini` ancestor -> refused before touching external target!
    std::os::unix::fs::symlink(&outside, home.join(".gemini")).unwrap();
    cli.error(&["install", "antigravity", "--write", "--no-instructions"]);
    assert!(!outside.join("config").exists());
    fs::remove_file(home.join(".gemini")).unwrap();

    // 5. Symlinked `.mcp.json.anvil-rs-bak` -> refused!
    fs::write(proj.join(".mcp.json"), "{}\n").unwrap();
    std::os::unix::fs::symlink(
        outside.join("bak-target"),
        proj.join(".mcp.json.anvil-rs-bak"),
    )
    .unwrap();
    cli.error(&["install", "claude-code", "--write", "--no-instructions"]);
    assert!(!outside.join("bak-target").exists());
    fs::remove_file(proj.join(".mcp.json.anvil-rs-bak")).unwrap();
    fs::remove_file(proj.join(".mcp.json")).unwrap();

    // 6. Corrupt `~/.anvil-rs/install-log.json` fails closed (never silently discards history!)
    fs::create_dir_all(home.join(".anvil-rs")).unwrap();
    let log_path = home.join(".anvil-rs/install-log.json");
    fs::write(&log_path, "{corrupt json").unwrap();
    cli.error(&["install", "claude-code", "--write"]);
    cli.error(&["install", "claude-code", "--rollback"]);
    assert_eq!(fs::read_to_string(&log_path).unwrap(), "{corrupt json");
}

#[test]
fn install_reinstall_preserves_shared_refs_and_blocks_conflicting_mode_switches() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let proj = tmp.path().join("project");
    let cli = Installer::new(&home, &proj);
    let plugin_dir = tmp.path().join("agy-plugin");
    for d in [&home, &proj, &plugin_dir] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(plugin_dir.join("plugin.json"), r#"{"name":"anvil-rs"}"#).unwrap();

    // 1. Re-installing `codex --no-instructions --write` while sharing `AGENTS.md` with `pi`
    //    MUST NOT drop `AGENTS.md` from `codex`'s `InstallRecord.paths` or leak ghost refs!
    let agents_path = proj.join("AGENTS.md");
    fs::write(&agents_path, "# Team Guide\n\nKeep prose intact.\n").unwrap();
    cli.write("pi");
    cli.write("codex");
    cli.data(&["install", "codex", "--no-instructions", "--write"]);

    let rb_codex = cli.rollback("codex");
    assert!(
        rb_codex["restored"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["action"] == "kept (shared)"),
        "codex rollback must still visit shared AGENTS.md and drop its ref: {rb_codex}"
    );
    let rb_pi = cli.rollback("pi");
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
    cli.data(&[
        "install",
        "pi",
        "--package",
        "git:example.test/anvil-pi@v1",
        "--write",
    ]);
    let err_pi_switch = cli.error(&["install", "pi", "--write"]);
    assert!(
        err_pi_switch["message"]
            .as_str()
            .unwrap()
            .contains("--rollback"),
        "expected mode-switch refusal mentioning --rollback, got {err_pi_switch}"
    );

    // (b) standalone `claude-code` -> `claude-code --native`
    cli.write("claude-code");
    let err_claude_switch = cli.error(&["install", "claude-code", "--native", "--write"]);
    assert!(
        err_claude_switch["message"]
            .as_str()
            .unwrap()
            .contains("--rollback")
    );
    cli.rollback("claude-code");

    // (c) standalone `antigravity` -> `antigravity --plugin-dir`
    cli.write("antigravity");
    let err_agy_switch = cli.error(&[
        "install",
        "antigravity",
        "--plugin-dir",
        plugin_dir.to_str().unwrap(),
        "--write",
    ]);
    assert!(
        err_agy_switch["message"]
            .as_str()
            .unwrap()
            .contains("--rollback")
    );
    cli.rollback("antigravity");
}

#[cfg(unix)]
#[test]
fn install_native_cli_failure_and_missing_binary_preserve_retryable_state() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let proj = tmp.path().join("project");
    let cli = Installer::new(&home, &proj);
    let fake_bin = tmp.path().join("fake-bin");
    let plugin_dir = tmp.path().join("agy-plugin");
    for d in [&home, &proj, &fake_bin, &plugin_dir] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(plugin_dir.join("plugin.json"), r#"{"name":"anvil-rs"}"#).unwrap();

    write_stub(
        &fake_bin,
        "codex",
        "#!/bin/sh\nif [ -n \"$FAIL_CLI\" ]; then echo 'codex boom sk-ant-api03-secretvalue1234567890' >&2; exit 1; fi\nexit 0\n",
    );
    write_stub(
        &fake_bin,
        "agy",
        "#!/bin/sh\nif [ -n \"$FAIL_CLI\" ]; then echo 'agy boom' >&2; exit 1; fi\nexit 0\n",
    );
    write_stub(
        &fake_bin,
        "claude",
        "#!/bin/sh\nif [ -n \"$FAIL_CLI\" ]; then echo 'claude boom' >&2; exit 1; fi\nexit 0\n",
    );

    let custom_path = fake_bin.to_str().unwrap();
    let native_env = [("PATH", custom_path)];

    // 1. Failing native CLI on `--write` MUST fail closed (`ok: false`, non-zero exit),
    //    redact secrets from error, AND keep pre-persisted manifest intact for rollback!
    let write_err = cli
        .with_env(&[("PATH", custom_path), ("FAIL_CLI", "1")])
        .error(&["install", "codex", "--write"]);
    let msg = write_err["message"].as_str().unwrap();
    assert!(msg.contains("--rollback"), "write_err={write_err}");
    assert!(!msg.contains("sk-ant-api03-secretvalue1234567890"));
    assert!(proj.join("AGENTS.md").is_file());

    // A failed add may mean that a registration was already present.
    let unowned = cli.with_env(&native_env).rollback("codex");
    assert!(unowned["native"].as_array().unwrap().is_empty());
    assert!(!proj.join("AGENTS.md").exists());
    cli.with_env(&native_env).write("codex");

    // 2. Rollback with missing `codex` on PATH strips `AGENTS.md` AND preserves install record for retry!
    let rb_missing = cli.rollback("codex");
    assert_eq!(rb_missing["record_preserved"], true);
    assert!(!proj.join("AGENTS.md").exists());

    // 3. Rollback with failing `codex mcp remove` still preserves install record!
    let rb_fail = cli
        .with_env(&[("PATH", custom_path), ("FAIL_CLI", "1")])
        .rollback("codex");
    assert_eq!(rb_fail["record_preserved"], true);

    // 4. Retrying rollback once `codex` succeeds clears the install record cleanly!
    let rb_ok = cli.with_env(&native_env).rollback("codex");
    assert_eq!(rb_ok["record_preserved"], false);
    let rb_noop = cli.with_env(&native_env).rollback("codex");
    assert!(rb_noop["native"].as_array().unwrap().is_empty());

    // Neither a missing binary nor a failed add counts as a successful registration.
    let add = ["install", "codex", "--write"];
    let missing = cli.data(&add);
    assert_eq!(missing["native"][0]["ran"], false);
    cli.with_env(&[("PATH", custom_path), ("FAIL_CLI", "1")])
        .error(&add);
    let retry = cli.with_env(&native_env).data(&add);
    assert_eq!(retry["native"][0]["ok"], true);
    assert_eq!(retry["changes"], 1);
    let pinned = cli
        .with_env(&native_env)
        .data(&["install", "codex", "--write", "--pin-root"]);
    assert_eq!(pinned["native"][0]["ok"], true);
    assert_eq!(pinned["changes"], 1);
    cli.with_env(&native_env).rollback("codex");

    // 5. Same retryable preservation for `antigravity --plugin-dir` and `claude-code --native`!
    cli.with_env(&native_env).data(&[
        "install",
        "antigravity",
        "--plugin-dir",
        plugin_dir.to_str().unwrap(),
        "--write",
    ]);
    let agy_rb_fail = cli
        .with_env(&[("PATH", custom_path), ("FAIL_CLI", "1")])
        .rollback("antigravity");
    assert_eq!(agy_rb_fail["record_preserved"], true);
    let agy_rb_ok = cli.with_env(&native_env).rollback("antigravity");
    assert_eq!(agy_rb_ok["record_preserved"], false);

    cli.with_env(&native_env)
        .data(&["install", "claude-code", "--native", "--write"]);
    let claude_rb_fail = cli
        .with_env(&[("PATH", custom_path), ("FAIL_CLI", "1")])
        .rollback("claude-code");
    assert_eq!(claude_rb_fail["record_preserved"], true);
    let claude_rb_ok = cli.with_env(&native_env).rollback("claude-code");
    assert_eq!(claude_rb_ok["record_preserved"], false);
}

#[test]
fn install_rollback_skips_unmergeable_table_and_rejects_tampered_manifest_and_edge_paths() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let proj = tmp.path().join("project");
    let cli = Installer::new(&home, &proj);
    let other_dir = tmp.path().join("other");
    for d in [&home, &proj, &other_dir] {
        fs::create_dir_all(d).unwrap();
    }

    // 1. Unmergeable JSON table (`"mcpServers": []` / `"broken"`) during rollback MUST return
    //    `action: "skipped"`, leave live file byte-identical, and preserve `.anvil-rs-bak`!
    let mcp_path = proj.join(".mcp.json");
    fs::write(&mcp_path, "{\n  \"mcpServers\": {}\n}\n").unwrap();
    cli.data(&["install", "claude-code", "--write", "--no-instructions"]);
    let unmergeable = "{\"mcpServers\": [\"user-edited-non-object\"], \"keep\": 1}\n";
    fs::write(&mcp_path, unmergeable).unwrap();
    let rb_skip = cli.rollback("claude-code");
    assert_eq!(rb_skip["restored"][0]["action"], "skipped");
    assert_eq!(
        fs::read_to_string(&mcp_path).unwrap(),
        unmergeable,
        "unmergeable table rollback must NOT rewrite user's file"
    );
    assert!(
        proj.join(".mcp.json.anvil-rs-bak").is_file(),
        "unmergeable table rollback must preserve backup"
    );
    fs::remove_file(proj.join(".mcp.json.anvil-rs-bak")).unwrap();
    fs::remove_file(&mcp_path).unwrap();

    // 2. Non-regular `--binary` (`/dev/null`) & dangling-symlink `--cwd` MUST fail closed!
    #[cfg(unix)]
    {
        cli.error(&["install", "codex", "--binary", "/dev/null"]);
        let dangling_root = tmp.path().join("dangling-root");
        std::os::unix::fs::symlink(tmp.path().join("does-not-exist"), &dangling_root).unwrap();
        cli.error(&[
            "install",
            "codex",
            "--pin-root",
            "--cwd",
            dangling_root.to_str().unwrap(),
        ]);
    }

    // 3. Tampered `install-log.json` defenses:
    let canon_proj = anvil_core::canonicalize_local_path(&proj).unwrap();
    let canon_other = anvil_core::canonicalize_local_path(&other_dir).unwrap();
    let log_path = home.join(".anvil-rs/install-log.json");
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
    cli.error(&["install", "claude-code", "--rollback"]);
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
    cli.error(&["install", "claude-code", "--rollback"]);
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
    cli.error(&["install", "pi", "--rollback"]);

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
    cli.error(&["install", "pi", "--rollback"]);

    // (d) Duplicate keys in `install-log.json` -> REFUSED via `StrictUniqueJson`!
    fs::write(
        &log_path,
        r#"{"schema_version": 1, "installs": {}, "installs": {}, "paths": {}}"#,
    )
    .unwrap();
    cli.error(&["install", "claude-code", "--write"]);
    cli.error(&["install", "claude-code", "--rollback"]);

    // (e) Duplicate keys in `.pi/settings.json` treated as unverifiable (record preserved!)
    #[cfg(unix)]
    {
        let fake_bin = tmp.path().join("dup-pi-bin");
        fs::create_dir_all(&fake_bin).unwrap();
        write_stub(&fake_bin, "pi", "#!/bin/sh\nexit 0\n");
        let custom_path = fake_bin.to_str().unwrap();
        let native_env = [("PATH", custom_path)];

        let valid_pi_manifest = json!({
            "schema_version": 1,
            "installs": {
                &pi_key: {
                    "target": "pi",
                    "project_root": canon_proj.display().to_string(),
                    "installed_at": "2026-12-08T00:00:00Z",
                    "paths": [],
                    "native_mode": "pi",
                    "native_owned": true,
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

        let rb_dup_settings = cli.with_env(&native_env).rollback("pi");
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
    // and `~/.anvil-rs/install-log.json` under the sidecar lock.
    std::thread::scope(|scope| {
        let installs: Vec<_> = projects
            .iter()
            .map(|project| scope.spawn(|| Installer::new(&home, project).write("antigravity")))
            .collect();
        for install in installs {
            let res = install.join().unwrap();
            assert_eq!(res["write"], true);
            assert_eq!(res["tool_count"], 12);
        }
    });

    // Verify manifest recorded all 4 installs & all 4 refs on shared `~/.gemini/config/mcp_config.json`
    let manifest: Value = read_json(home.join(".anvil-rs/install-log.json"));
    assert_eq!(manifest["installs"].as_object().unwrap().len(), 4);
    let agy_cfg = anvil_core::canonicalize_local_path(&home)
        .unwrap()
        .join(".gemini")
        .join("config")
        .join("mcp_config.json");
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
    let shared = Installer::new(&home, &shared_proj);
    std::thread::scope(|scope| {
        scope.spawn(|| shared.write("pi"));
        scope.spawn(|| shared.write("codex"));
    });
    let agents_text = fs::read_to_string(shared_proj.join("AGENTS.md")).unwrap();
    assert_eq!(agents_text.matches(BEGIN_MARKER).count(), 1);
    assert_eq!(agents_text.matches(END_MARKER).count(), 1);
    assert!(agents_text.contains("# Shared Prose"));

    // Clean full rollback across all 4 Antigravity projects removes shared `mcp_config.json` only on #4!
    for (idx, p) in projects.iter().enumerate() {
        Installer::new(&home, p).rollback("antigravity");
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

#[test]
fn install_refuses_project_inside_python_state_and_conflicting_shared_settings() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let python = home.join(".anvil");
    let project = tmp.path().join("project");
    let cli = Installer::new(&home, &project);
    let other = tmp.path().join("other");
    for dir in [&python, &project, &other] {
        fs::create_dir_all(dir).unwrap();
    }
    Installer::new(&home, &python).error(&["install", "pi", "--write"]);
    assert_eq!(fs::read_dir(&python).unwrap().count(), 0);

    let args = ["install", "antigravity", "--write", "--pin-root"];
    cli.data(&args);
    let config = home.join(".gemini/config/mcp_config.json");
    let before = fs::read(&config).unwrap();
    Installer::new(&home, &other).error(&args);
    assert_eq!(fs::read(&config).unwrap(), before);
    assert!(!other.join("AGENTS.md").exists());
}

#[test]
fn rollback_preserves_exact_existing_instruction_bytes() {
    let tmp = TempDir::new().unwrap();
    let (home, project) = project_dirs(tmp.path());
    let cli = Installer::new(&home, &project);
    let file = project.join("AGENTS.md");
    for original in ["", "# A project", "# Rules\r\n\r\n\r\n"] {
        fs::write(&file, original).unwrap();
        cli.write("pi");
        cli.rollback("pi");
        assert_eq!(fs::read_to_string(&file).unwrap(), original);
    }
}

#[test]
fn install_ignores_python_native_overrides_and_preserves_existing_packages() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let project = tmp.path().join("project");
    let cli = Installer::new(&home, &project);
    fs::create_dir(&home).unwrap();
    fs::create_dir_all(project.join(".pi")).unwrap();
    let plugin = tmp.path().join("python-plugin");
    fs::create_dir(&plugin).unwrap();
    fs::write(plugin.join("plugin.json"), r#"{"name":"anvil"}"#).unwrap();
    let spec = "git:example.test/python-agent@v1";
    let settings = project.join(".pi/settings.json");
    let packages = json!({"packages": [{"source": spec}]}).to_string();
    fs::write(&settings, &packages).unwrap();
    let inherited = [
        ("ANVIL_PI_PACKAGE", spec),
        ("ANVIL_ANTIGRAVITY_PLUGIN", plugin.to_str().unwrap()),
    ];
    for target in ["antigravity", "pi"] {
        let result = cli.with_env(&inherited).data(&["install", target]);
        assert_eq!(result["mcp"]["mode"], "direct_json_merge");
    }
    cli.error(&["install", "pi", "--package", spec, "--write"]);
    cli.error(&[
        "install",
        "antigravity",
        "--plugin-dir",
        plugin.to_str().unwrap(),
        "--write",
    ]);
    assert!(!project.join("AGENTS.md").exists());
    assert!(!home.join(".anvil-rs/install-log.json").exists());
    assert_eq!(fs::read_to_string(settings).unwrap(), packages);
}

#[test]
fn first_install_preflights_backups_and_refuses_to_adopt_another_homes_files() {
    let tmp = TempDir::new().unwrap();
    let (home, project) = project_dirs(tmp.path());
    let cli = Installer::new(&home, &project);
    let config = project.join(".mcp.json");
    let page = project.join("CLAUDE.md");
    fs::write(&config, "{}").unwrap();
    fs::write(&page, "existing").unwrap();
    let unexpected = project.join("CLAUDE.md.anvil-rs-bak");
    fs::write(&unexpected, "unrelated").unwrap();
    let args = ["install", "claude-code", "--write"];
    cli.error(&args);
    assert!(!project.join(".mcp.json.anvil-rs-bak").exists());
    assert_eq!(fs::read_to_string(&unexpected).unwrap(), "unrelated");
    fs::remove_file(unexpected).unwrap();
    cli.data(&args);

    let other = tmp.path().join("other");
    let env = [("ANVIL_RS_HOME", other.to_str().unwrap())];
    let args = ["install", "pi", "--write"];
    cli.data(&args);
    let read = || {
        [
            fs::read(project.join("AGENTS.md")).unwrap(),
            fs::read(project.join(".pi/mcp.json")).unwrap(),
        ]
    };
    let before = read();
    cli.with_env(&env).error(&args);
    cli.with_env(&env).rollback("pi");
    assert_eq!(read(), before);
}

#[cfg(unix)]
#[test]
fn missing_native_command_preserves_last_registration_and_never_runs_python_tools() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let project = tmp.path().join("project");
    let cli = Installer::new(&home, &project);
    let other = tmp.path().join("other");
    let tools = tmp.path().join("tools");
    let python = home.join(".anvil");
    for dir in [&python, &project, &other, &tools] {
        fs::create_dir_all(dir).unwrap();
    }
    let env = [("PATH", tools.to_str().unwrap())];
    let python_path = [("PATH", python.to_str().unwrap())];
    write_stub(
        &tools,
        "codex",
        "#!/bin/sh\necho \"$*\" >> \"$HOME/calls\"\n",
    );
    write_stub(&python, "codex", "#!/bin/sh\nexit 9\n");
    let add = ["install", "codex", "--write"];
    let pin = ["install", "codex", "--write", "--pin-root"];
    let rollback = ["install", "codex", "--rollback"];
    cli.with_env(&python_path).data(&add);
    cli.with_env(&env).data(&rollback);
    assert!(!home.join("calls").exists());
    cli.with_env(&env).data(&pin);
    cli.data(&add);
    Installer::new(&home, &other).with_env(&env).error(&pin);
    assert_eq!(
        fs::read_to_string(home.join("calls"))
            .unwrap()
            .lines()
            .count(),
        1
    );
}

#[test]
fn rollback_keeps_identical_preexisting_mcp_entry_byte_for_byte() {
    let tmp = TempDir::new().unwrap();
    let (home, project) = project_dirs(tmp.path());
    let cli = Installer::new(&home, &project);
    let config = project.join(".mcp.json");
    let install = ["install", "claude-code", "--write", "--no-instructions"];
    let rollback = ["install", "claude-code", "--rollback"];
    cli.data(&install);
    let original = fs::read(&config).unwrap();
    cli.data(&rollback);
    fs::write(&config, &original).unwrap();
    let second = cli.data(&install);
    assert_eq!(second["mcp"]["action"], "unchanged");
    assert_eq!(second["hooks"]["action"], "wrote");
    assert_eq!(second["changes"], 1);
    cli.data(&rollback);
    assert_eq!(fs::read(config).unwrap(), original);
    assert!(!project.join(".mcp.json.anvil-rs-bak").exists());
}

#[cfg(unix)]
#[test]
fn pi_retry_must_not_claim_a_package_installed_after_a_failed_launch() {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let project = tmp.path().join("project");
    let cli = Installer::new(&home, &project);
    let tools = tmp.path().join("tools");
    for dir in [&home, &project.join(".pi"), &tools] {
        fs::create_dir_all(dir).unwrap();
    }
    let spec = "git:example.test/agent@v1";
    let install = ["install", "pi", "--package", spec, "--write"];
    let env = [("PATH", tools.to_str().unwrap())];
    cli.with_env(&env).data(&install);
    write_stub(&tools, "pi", "#!/missing-interpreter\n");
    cli.with_env(&env).error(&install);
    let settings = project.join(".pi/settings.json");
    let packages = json!({"packages": [spec]}).to_string();
    fs::write(&settings, &packages).unwrap();
    write_stub(&tools, "pi", "#!/bin/sh\necho \"$*\" >> \"$HOME/calls\"\n");
    cli.with_env(&env).error(&install);
    cli.with_env(&env).rollback("pi");
    assert!(!home.join("calls").exists());
    assert_eq!(fs::read_to_string(settings).unwrap(), packages);
}

#[cfg(target_os = "macos")]
#[test]
fn install_manifest_accepts_a_rust_home_below_the_system_tmp_alias() {
    let tmp = TempDir::new_in("/tmp").unwrap();
    let home = tmp.path().join("home");
    let project = tmp.path().join("project");
    let cli = Installer::new(&home, &project);
    let rust_home = tmp.path().join("rust-home");
    let env = [("ANVIL_RS_HOME", rust_home.to_str().unwrap())];
    fs::create_dir(&home).unwrap();
    fs::create_dir(&project).unwrap();
    cli.with_env(&env).write("claude-code");
    assert!(rust_home.join("install-log.json").is_file());
    cli.with_env(&env).rollback("claude-code");
    assert!(!project.join(".mcp.json").exists());
}

#[test]
fn reject_oversize_install_outputs_before_mutating_live_files() {
    let tmp = TempDir::new().unwrap();
    let (home, project) = project_dirs(tmp.path());
    let cli = Installer::new(&home, &project);
    let config = project.join(".mcp.json");
    let page = project.join("CLAUDE.md");
    let almost_full = "a".repeat(2 * 1024 * 1024 - 64);
    for (path, text) in [
        (&page, almost_full.clone()),
        (&config, json!({"keep": almost_full}).to_string()),
    ] {
        fs::write(path, &text).unwrap();
        for args in [
            vec!["install", "claude-code"],
            vec!["install", "claude-code", "--write"],
        ] {
            cli.error(&args);
        }
        assert_eq!(fs::read_to_string(path).unwrap(), text);
        assert_eq!(fs::read_dir(&project).unwrap().count(), 1);
        assert!(!home.join(".anvil-rs/install-log.json").exists());
        fs::remove_file(path).unwrap();
    }
}

#[test]
fn rollback_retries_keep_the_original_entry_and_backup_until_completion() {
    let tmp = TempDir::new().unwrap();
    let (home, project) = project_dirs(tmp.path());
    let cli = Installer::new(&home, &project);
    let config = project.join(".mcp.json");
    let backup = project.join(".mcp.json.anvil-rs-bak");
    let install = ["install", "claude-code", "--write"];
    let rollback = ["install", "claude-code", "--rollback"];
    cli.data(&install);
    let original = fs::read(&config).unwrap();
    cli.data(&rollback);
    fs::write(&config, &original).unwrap();
    cli.data(&install);
    fs::remove_file(&backup).unwrap();
    cli.error(&rollback);
    assert_eq!(fs::read(&config).unwrap(), original);
    assert!(project.join("CLAUDE.md").exists());
    fs::write(&backup, &original).unwrap();
    cli.data(&rollback);
    assert_eq!(fs::read(&config).unwrap(), original);
    assert!(!backup.exists());
}

#[cfg(unix)]
#[test]
fn rollback_after_failed_pin_replacement_restores_original_file() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new().unwrap();
    let (home, project) = project_dirs(tmp.path());
    let cli = Installer::new(&home, &project);
    let config = project.join(".mcp.json");
    fs::write(&config, "{}").unwrap();
    cli.write("claude-code");
    fs::set_permissions(&project, fs::Permissions::from_mode(0o555)).unwrap();
    let failed = cli.output(&["install", "claude-code", "--write", "--pin-root"]);
    fs::set_permissions(&project, fs::Permissions::from_mode(0o755)).unwrap();
    if failed.status.success() {
        // Privileged users can still write into a read-only directory.
        return;
    }
    cli.rollback("claude-code");
    assert_eq!(fs::read_to_string(&config).unwrap(), "{}");
    assert!(!project.join(".mcp.json.anvil-rs-bak").exists());
}

#[cfg(unix)]
#[test]
fn retry_after_second_rollback_write_fails_keeps_identical_pi_config() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new().unwrap();
    let (home, project) = project_dirs(tmp.path());
    let cli = Installer::new(&home, &project);
    let config = project.join(".pi/mcp.json");
    let backup = project.join(".pi/mcp.json.anvil-rs-bak");
    let install = ["install", "pi", "--write"];
    let rollback = ["install", "pi", "--rollback"];
    cli.data(&install);
    let original = fs::read(&config).unwrap();
    cli.data(&rollback);
    fs::write(&config, &original).unwrap();
    cli.data(&install);
    fs::set_permissions(&project, fs::Permissions::from_mode(0o555)).unwrap();
    let attempt = cli.output(&rollback);
    fs::set_permissions(&project, fs::Permissions::from_mode(0o755)).unwrap();
    if !attempt.status.success() {
        assert_eq!(fs::read(&backup).unwrap(), original);
        assert!(project.join("AGENTS.md").is_file());
        cli.data(&rollback);
    }
    assert_eq!(fs::read(config).unwrap(), original);
    assert!(!backup.exists());
    assert!(!project.join("AGENTS.md").exists());
}

#[cfg(unix)]
#[test]
fn retry_after_stripping_an_installer_created_config_preserves_python_sibling() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new().unwrap();
    let (home, project) = project_dirs(tmp.path());
    let cli = Installer::new(&home, &project);
    let config = project.join(".pi/mcp.json");
    let rollback = ["install", "pi", "--rollback"];
    cli.write("pi");
    let mut doc: Value = read_json(&config);
    doc["mcpServers"]["anvil"] = json!({"command":"anvil","args":["mcp"]});
    fs::write(&config, doc.to_string()).unwrap();
    fs::set_permissions(&project, fs::Permissions::from_mode(0o555)).unwrap();
    let attempt = cli.output(&rollback);
    fs::set_permissions(&project, fs::Permissions::from_mode(0o755)).unwrap();
    let stripped = fs::read(&config).unwrap();
    doc["mcpServers"]
        .as_object_mut()
        .unwrap()
        .remove("anvil-rs");
    assert_eq!(serde_json::from_slice::<Value>(&stripped).unwrap(), doc);
    if !attempt.status.success() {
        assert_eq!(cli.data(&rollback)["record_preserved"], false);
    }
    assert_eq!(fs::read(config).unwrap(), stripped);
    assert!(!project.join("AGENTS.md").exists());
}

#[cfg(unix)]
#[test]
fn failed_backup_removal_is_retried_without_replacing_live_files() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new().unwrap();
    let (home, project) = project_dirs(tmp.path());
    let cli = Installer::new(&home, &project);
    let config = project.join(".mcp.json");
    let backup = project.join(".mcp.json.anvil-rs-bak");
    let install = ["install", "claude-code", "--write", "--no-instructions"];
    let rollback = ["install", "claude-code", "--rollback"];
    fs::write(&config, "{}").unwrap();
    cli.data(&install);
    fs::write(&config, "{}").unwrap();
    fs::set_permissions(&project, fs::Permissions::from_mode(0o555)).unwrap();
    let attempt = cli.output(&rollback);
    fs::set_permissions(&project, fs::Permissions::from_mode(0o755)).unwrap();
    if !attempt.status.success() {
        assert!(backup.exists());
        let edited = r#"{"mcpServers":{"anvil-rs":{"command":"edited"}}}"#;
        fs::write(&config, edited).unwrap();
        cli.error(&install);
        fs::write(&backup, "replacement").unwrap();
        cli.error(&rollback);
        assert_eq!(fs::read_to_string(&backup).unwrap(), "replacement");
        fs::write(&backup, "{}").unwrap();
        cli.data(&rollback);
        assert_eq!(fs::read_to_string(&config).unwrap(), edited);
    }
    assert!(!backup.exists());
    cli.data(&install);
}

#[test]
fn repeated_write_requires_the_original_backup() {
    let tmp = TempDir::new().unwrap();
    let (home, project) = project_dirs(tmp.path());
    let cli = Installer::new(&home, &project);
    let config = project.join(".mcp.json");
    let backup = project.join(".mcp.json.anvil-rs-bak");
    let manifest = home.join(".anvil-rs/install-log.json");
    fs::write(&config, "{}").unwrap();
    cli.write("claude-code");
    let before = || [fs::read(&config).unwrap(), fs::read(&manifest).unwrap()];
    let original = before();
    fs::remove_file(&backup).unwrap();
    for changed in [false, true] {
        if changed {
            fs::write(&backup, "replacement").unwrap();
        }
        cli.error(&["install", "claude-code", "--write", "--pin-root"]);
        assert_eq!(before(), original);
    }
    fs::write(&backup, "{}").unwrap();
    cli.rollback("claude-code");
    assert_eq!(fs::read_to_string(config).unwrap(), "{}");
}

#[cfg(unix)]
#[test]
fn unconfirmed_publication_cannot_remove_another_homes_identical_files() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let winner = tmp.path().join("other");
    let project = tmp.path().join("project");
    let cli = Installer::new(&home, &project);
    for dir in [&home, &winner, &project] {
        fs::create_dir(dir).unwrap();
    }
    let install = ["install", "claude-code", "--write"];
    let rollback = ["install", "claude-code", "--rollback"];
    fs::set_permissions(&project, fs::Permissions::from_mode(0o555)).unwrap();
    let attempt = cli.output(&install);
    fs::set_permissions(&project, fs::Permissions::from_mode(0o755)).unwrap();
    if attempt.status.success() {
        // Privileged users can still create files in read-only directories.
        return;
    }
    assert!(home.join(".anvil-rs/install-log.json").is_file());
    Installer::new(&winner, &project).data(&install);
    let read = || {
        [
            fs::read(project.join(".mcp.json")).unwrap(),
            fs::read(project.join("CLAUDE.md")).unwrap(),
        ]
    };
    let original = read();
    cli.error(&install);
    cli.data(&rollback);
    assert_eq!(read(), original);
    Installer::new(&winner, &project).data(&rollback);
    assert!(!project.join(".mcp.json").exists());
    assert!(!project.join("CLAUDE.md").exists());
}

#[track_caller]
fn assert_hook_file_restored(cli: Installer<'_>, target: &str, path: &Path, original: &str) {
    fs::write(path, original).unwrap();
    cli.write(target);
    let rollback = cli.rollback(target);
    let expected = anvil_core::canonicalize_local_path(path).unwrap();
    assert!(
        rollback["restored"]
            .as_array()
            .unwrap()
            .iter()
            .any(|action| {
                action["path"].as_str() == expected.to_str() && action["action"] == "restored"
            }),
        "{target} rollback of {original:?} must restore the file: {rollback}"
    );
    assert_eq!(fs::read_to_string(path).unwrap(), original, "{target}");
}

#[test]
fn malformed_hook_containers_and_events_fail_before_installation() {
    for (target, label) in [("claude-code", "hooks"), ("antigravity", "anvil-rs")] {
        let tmp = TempDir::new().unwrap();
        let (home, project) = project_dirs(tmp.path());
        let cli = Installer::new(&home, &project);
        let path = if target == "claude-code" {
            project.join(".claude/settings.json")
        } else {
            home.join(".gemini/config/hooks.json")
        };
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        for (broken, reason) in [
            (json!([]), "not a JSON object"),
            (
                json!({"PreToolUse": false}),
                "PreToolUse is not a JSON array",
            ),
            (
                json!({"PostToolUse": {}}),
                "PostToolUse is not a JSON array",
            ),
            (json!({"Stop": null}), "Stop is not a JSON array"),
        ] {
            let original = json!({(label):broken}).to_string();
            fs::write(&path, &original).unwrap();
            let error = cli.error(&["install", target, "--write"]);
            assert_eq!(error["code"], "invalid_input");
            assert!(
                error["message"].as_str().unwrap().contains(reason),
                "{target}: {error}"
            );
            assert_eq!(fs::read_to_string(&path).unwrap(), original);
            assert!(!project.join(".mcp.json").exists());
            assert!(!home.join(".gemini/config/mcp_config.json").exists());
        }
    }
}

#[test]
fn gap_plan_9_install_wires_supported_hooks_preserves_siblings_avoids_duplicates_and_rolls_back_byte_identically()
 {
    // 1. Claude Code: preserves non-Anvil settings/hooks, zero duplicates on repeat, byte-identical rollback.
    {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let project = tmp.path().join("project");
        let cli = Installer::new(&home, &project);
        fs::create_dir_all(project.join(".claude")).unwrap();
        fs::create_dir_all(&home).unwrap();
        let settings_path = project.join(".claude/settings.json");
        let original_bytes = r#"{
  "theme": "dark",
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          {
            "type": "command",
            "command": "custom-linter --check"
          },
          {
            "type": "command",
            "command": "/usr/local/bin/other-tool hook pre-edit"
          }
        ]
      }
    ],
    "Stop": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "custom-notify --done"
          }
        ]
      }
    ]
  }
}
"#;
        fs::write(&settings_path, original_bytes).unwrap();

        let first = cli.write("claude-code");
        assert_eq!(first["hooks"]["status"], "supported");
        assert_eq!(first["hooks"]["action"], "merged");
        let lines = first["hooks"]["installed_lines"].as_array().unwrap();
        assert_eq!(lines.len(), 3);
        assert!(lines[0].as_str().unwrap().ends_with(" hook pre-edit"));
        assert!(lines[1].as_str().unwrap().ends_with(" hook post-edit"));
        assert!(lines[2].as_str().unwrap().ends_with(" hook stop-gate"));

        let live: Value = read_json(&settings_path);
        assert_eq!(live["theme"], "dark");
        let pre = live["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(
            pre.len(),
            2,
            "must preserve existing PreToolUse hooks (incl. other-tool hook pre-edit) + add Anvil: {live}"
        );
        assert_eq!(pre[0]["hooks"][0]["command"], "custom-linter --check");
        assert_eq!(
            pre[0]["hooks"][1]["command"],
            "/usr/local/bin/other-tool hook pre-edit"
        );
        assert_eq!(live["hooks"]["PostToolUse"].as_array().unwrap().len(), 1);
        let stops = live["hooks"]["Stop"].as_array().unwrap();
        assert_eq!(
            stops.len(),
            2,
            "must preserve sibling Stop hook + add Anvil: {live}"
        );
        assert_eq!(stops[0]["hooks"][0]["command"], "custom-notify --done");
        assert!(
            stops[1].get("matcher").is_none(),
            "Claude Code Stop hook must omit matcher: {live}"
        );
        assert_eq!(stops[1]["hooks"][0]["type"], "command");
        assert!(
            stops[1]["hooks"][0]["command"]
                .as_str()
                .unwrap()
                .ends_with(" hook stop-gate"),
            "unexpected Claude Code Stop command: {live}"
        );

        // Second run: 0 duplicates, 0 changes!
        let second = cli.write("claude-code");
        assert_eq!(second["changes"], 0);
        assert_eq!(second["hooks"]["action"], "unchanged");
        let live2: Value = read_json(&settings_path);
        assert_eq!(live2["hooks"]["PreToolUse"].as_array().unwrap().len(), 2);
        assert_eq!(live2["hooks"]["PostToolUse"].as_array().unwrap().len(), 1);
        assert_eq!(live2["hooks"]["Stop"].as_array().unwrap().len(), 2);

        // Rollback restores original bytes identically!
        cli.rollback("claude-code");
        assert_eq!(
            fs::read_to_string(&settings_path).unwrap(),
            original_bytes,
            "Claude settings.json must restore byte-identically on rollback"
        );

        // Sibling non-Anvil hook added inside Anvil's own Claude matcher survives both
        // repeated `--write` and `--rollback`!
        cli.write("claude-code");
        let mut edited: Value = read_json(&settings_path);
        edited["hooks"]["PreToolUse"][1]["hooks"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "type": "command",
                "command": "user-sibling-check --fast"
            }));
        fs::write(
            &settings_path,
            format!("{}\n", serde_json::to_string_pretty(&edited).unwrap()),
        )
        .unwrap();
        cli.write("claude-code");
        let after_reinstall: Value = read_json(&settings_path);
        assert!(
            after_reinstall
                .to_string()
                .contains("user-sibling-check --fast"),
            "sibling hook in Anvil's matcher must survive repeated --write: {after_reinstall}"
        );
        cli.rollback("claude-code");
        let after_rollback: Value = read_json(&settings_path);
        let after_str = after_rollback.to_string();
        assert!(
            after_str.contains("user-sibling-check --fast")
                && after_str.contains("/usr/local/bin/other-tool hook pre-edit"),
            "sibling hook and unrelated other-tool hook must survive --rollback: {after_str}"
        );
        assert!(
            !after_str.contains("anvil-rs hook pre-edit")
                && !after_str.contains("anvil-rs hook post-edit")
                && !after_str.contains("anvil-rs hook stop-gate"),
            "Anvil hooks must be removed on --rollback: {after_str}"
        );

        // Include a user-owned empty matcher, whitespace and empty managed arrays.
        for original in [
            r#"{"hooks":{"PreToolUse":[{"matcher":"Read","hooks":[]}]}}"#,
            "   \n",
            "{\"hooks\": {}}\n",
            "{\"hooks\": {\"PreToolUse\": []}}\n",
            "{\"hooks\": {\"Stop\": []}}\n",
        ] {
            assert_hook_file_restored(cli, "claude-code", &settings_path, original);
        }

        // Duplicate JSON keys fail closed on install and are left untouched on rollback (F2).
        let dup_json = "{\"hooks\": {}, \"hooks\": {}}\n";
        fs::write(&settings_path, dup_json).unwrap();
        cli.error(&["install", "claude-code", "--write"]);
        assert_eq!(fs::read_to_string(&settings_path).unwrap(), dup_json);
    }

    // 2. Antigravity: top-level named `"anvil-rs"` PreToolUse/PostToolUse schema, sibling
    // preservation, legacy `hooks.{pre,post}_write_code` migration, zero duplicates on repeat,
    // stale binary update in place, and byte-identical rollback.
    {
        let tmp = TempDir::new().unwrap();
        let (home, project) = project_dirs(tmp.path());
        let cli = Installer::new(&home, &project);
        let hooks_path = home.join(".gemini/config/hooks.json");
        let expected_matcher =
            "edit_file|write_file|replace_file_content|multi_replace_file_content|write_to_file";

        // 2a. Fresh install writes top-level `"anvil-rs"` (never a `"hooks"` wrapper) and
        // rollback deletes the created file cleanly.
        let fresh = cli.write("antigravity");
        assert_eq!(fresh["hooks"]["status"], "supported");
        assert_eq!(fresh["hooks"]["action"], "wrote");
        let live: Value = read_json(&hooks_path);
        assert!(
            live.get("hooks").is_none(),
            "fresh Antigravity hooks.json must not create a top-level \"hooks\" wrapper: {live}"
        );
        for (event, subcmd) in [
            ("PreToolUse", "hook pre-edit"),
            ("PostToolUse", "hook post-edit"),
        ] {
            let arr = live["anvil-rs"][event].as_array().unwrap();
            assert_eq!(arr.len(), 1, "expected 1 {event} matcher group: {live}");
            assert_eq!(arr[0]["matcher"], expected_matcher);
            let inner = arr[0]["hooks"].as_array().unwrap();
            assert_eq!(inner.len(), 1);
            assert_eq!(inner[0]["type"], "command");
            assert!(
                inner[0]["command"].as_str().unwrap().ends_with(subcmd),
                "unexpected {event} command: {live}"
            );
        }
        // Antigravity Stop hook MUST be a flat handler array (no matcher/hooks wrapper).
        let agy_stops = live["anvil-rs"]["Stop"].as_array().unwrap();
        assert_eq!(agy_stops.len(), 1, "expected 1 flat Stop handler: {live}");
        assert!(agy_stops[0].get("matcher").is_none());
        assert!(agy_stops[0].get("hooks").is_none());
        assert_eq!(agy_stops[0]["type"], "command");
        assert!(
            agy_stops[0]["command"]
                .as_str()
                .unwrap()
                .ends_with(" hook stop-gate"),
            "unexpected Antigravity Stop command: {live}"
        );
        cli.rollback("antigravity");
        assert!(
            !hooks_path.exists(),
            "fresh Antigravity hooks.json must be deleted on rollback"
        );

        // 2b. Preserves sibling top-level hooks and non-Anvil `"hooks"` entries, updates stale
        // binary paths in place with zero duplicates, and restores byte-identically on rollback.
        fs::create_dir_all(home.join(".gemini/config")).unwrap();
        let original_bytes = r#"{
  "anvil-rs": {
    "Stop": [
      {
        "type": "command",
        "command": "custom-stop-notify --done"
      }
    ]
  },
  "lint-checker": {
    "PostToolUse": [
      {
        "matcher": "run_command",
        "hooks": [
          {
            "type": "command",
            "command": "./scripts/lint.sh"
          }
        ]
      }
    ]
  },
  "hooks": {
    "pre_write_code": [
      {
        "command": "user-guard --strict"
      }
    ]
  }
}
"#;
        fs::write(&hooks_path, original_bytes).unwrap();

        let first = cli.write("antigravity");
        assert_eq!(first["hooks"]["status"], "supported");
        assert_eq!(first["hooks"]["action"], "merged");
        assert_eq!(
            first["hooks"]["installed_lines"].as_array().unwrap().len(),
            3
        );

        let live: Value = read_json(&hooks_path);
        assert_eq!(
            live["lint-checker"]["PostToolUse"][0]["hooks"][0]["command"],
            "./scripts/lint.sh"
        );
        let legacy_pre = live["hooks"]["pre_write_code"].as_array().unwrap();
        assert_eq!(legacy_pre.len(), 1);
        assert_eq!(legacy_pre[0]["command"], "user-guard --strict");
        assert_eq!(live["anvil-rs"]["PreToolUse"].as_array().unwrap().len(), 1);
        assert_eq!(live["anvil-rs"]["PostToolUse"].as_array().unwrap().len(), 1);
        let agy_stops_2b = live["anvil-rs"]["Stop"].as_array().unwrap();
        assert_eq!(
            agy_stops_2b.len(),
            2,
            "must preserve sibling Stop hook + add Anvil: {live}"
        );
        assert_eq!(agy_stops_2b[0]["command"], "custom-stop-notify --done");
        assert!(
            agy_stops_2b[1]["command"]
                .as_str()
                .unwrap()
                .ends_with(" hook stop-gate"),
            "unexpected Antigravity Stop command: {live}"
        );

        // Second run: 0 duplicates, 0 changes!
        let second = cli.write("antigravity");
        assert_eq!(second["changes"], 0);
        assert_eq!(second["hooks"]["action"], "unchanged");

        // Re-running with a different binary path updates `"anvil-rs"` commands in place with 0 duplicates.
        let alt_bin_dir = tmp.path().join("alt-bin");
        fs::create_dir_all(&alt_bin_dir).unwrap();
        #[cfg(unix)]
        let alt_bin = {
            write_stub(&alt_bin_dir, "anvil-rs", "#!/bin/sh\nexit 0\n");
            alt_bin_dir.join("anvil-rs")
        };
        #[cfg(not(unix))]
        let alt_bin = {
            let p = alt_bin_dir.join("anvil-rs.exe");
            fs::write(&p, b"").unwrap();
            p
        };
        let third = cli.data(&[
            "install",
            "antigravity",
            "--write",
            "--binary",
            alt_bin.to_str().unwrap(),
        ]);
        assert_eq!(third["hooks"]["action"], "merged");
        let updated: Value = read_json(&hooks_path);
        assert_eq!(
            updated["anvil-rs"]["PreToolUse"].as_array().unwrap().len(),
            1
        );
        assert_eq!(
            updated["anvil-rs"]["PostToolUse"].as_array().unwrap().len(),
            1
        );
        let expected_alt_bin = anvil_core::canonicalize_local_path(&alt_bin)
            .unwrap()
            .display()
            .to_string();
        let pre_cmd = updated["anvil-rs"]["PreToolUse"][0]["hooks"][0]["command"]
            .as_str()
            .unwrap();
        assert!(
            !pre_cmd.contains(r"\\?\")
                && pre_cmd.contains(&expected_alt_bin)
                && pre_cmd.ends_with(" hook pre-edit"),
            "expected normalized updated binary path ({expected_alt_bin}) in PreToolUse: {updated}"
        );
        assert_eq!(updated["anvil-rs"]["Stop"].as_array().unwrap().len(), 2);
        let stop_cmd = updated["anvil-rs"]["Stop"][1]["command"].as_str().unwrap();
        assert!(
            stop_cmd.contains(&expected_alt_bin) && stop_cmd.ends_with(" hook stop-gate"),
            "expected updated binary path ({expected_alt_bin}) in Stop: {updated}"
        );

        // Rollback restores original bytes identically!
        cli.rollback("antigravity");
        assert_eq!(
            fs::read_to_string(&hooks_path).unwrap(),
            original_bytes,
            "Antigravity hooks.json must restore byte-identically on rollback"
        );

        // 2c. Upgrade from legacy `hooks.{pre,post}_write_code` removes only legacy `anvil-rs`
        // commands (dropping empty `"hooks"` when nothing else remains) and rolls back cleanly.
        let legacy_only_bytes = r#"{
  "hooks": {
    "pre_write_code": [
      {
        "command": "/old/bin/anvil-rs hook pre-edit"
      }
    ],
    "post_write_code": [
      {
        "command": "/old/bin/anvil-rs hook post-edit"
      }
    ]
  }
}
"#;
        fs::write(&hooks_path, legacy_only_bytes).unwrap();
        cli.write("antigravity");
        let migrated: Value = read_json(&hooks_path);
        assert!(
            migrated.get("hooks").is_none(),
            "empty legacy \"hooks\" wrapper must be dropped after migrating anvil-rs commands: {migrated}"
        );
        assert_eq!(
            migrated["anvil-rs"]["PreToolUse"].as_array().unwrap().len(),
            1
        );
        assert_eq!(
            migrated["anvil-rs"]["PostToolUse"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        cli.rollback("antigravity");
        assert_eq!(
            fs::read_to_string(&hooks_path).unwrap(),
            legacy_only_bytes,
            "legacy-only Antigravity hooks.json must restore byte-identically on rollback"
        );

        let legacy_mixed_bytes = r#"{
  "hooks": {
    "pre_write_code": [
      {
        "command": "user-guard --strict"
      },
      {
        "command": "/old/bin/anvil-rs hook pre-edit"
      }
    ],
    "post_write_code": [
      {
        "command": "/old/bin/anvil-rs hook post-edit"
      }
    ]
  }
}
"#;
        fs::write(&hooks_path, legacy_mixed_bytes).unwrap();
        cli.write("antigravity");
        let migrated_mixed: Value = read_json(&hooks_path);
        let remaining_pre = migrated_mixed["hooks"]["pre_write_code"]
            .as_array()
            .unwrap();
        assert_eq!(remaining_pre.len(), 1);
        assert_eq!(remaining_pre[0]["command"], "user-guard --strict");
        assert!(migrated_mixed["hooks"].get("post_write_code").is_none());
        assert_eq!(
            migrated_mixed["anvil-rs"]["PreToolUse"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        cli.rollback("antigravity");
        assert_eq!(
            fs::read_to_string(&hooks_path).unwrap(),
            legacy_mixed_bytes,
            "mixed legacy Antigravity hooks.json must restore byte-identically on rollback"
        );

        // 2d. Pre-existing empty containers (both new `"anvil-rs"` and legacy `"hooks"`) restore
        // byte-identically on unmodified rollback (R2 F1).
        for empty_hooks_bytes in [
            "{\"hooks\": {}}\n",
            "{\"hooks\": {\"pre_write_code\": []}}\n",
            "{\"anvil-rs\": {}}\n",
            "{\"anvil-rs\": {\"PreToolUse\": []}}\n",
            "{\"anvil-rs\": {\"Stop\": []}}\n",
        ] {
            assert_hook_file_restored(cli, "antigravity", &hooks_path, empty_hooks_bytes);
        }
    }

    // 3. Codex & Pi: exit 0 cleanly, report explicit hook limitations, write zero hook files.
    for target in ["codex", "pi"] {
        let tmp = TempDir::new().unwrap();
        let home = tmp.path().join("home");
        let project = tmp.path().join("project");
        let cli = Installer::new(&home, &project);
        let stubs = tmp.path().join("bin");
        for dir in [&home, &project, &stubs] {
            fs::create_dir_all(dir).unwrap();
        }
        write_stub(&stubs, "codex", "#!/bin/sh\nexit 0\n");
        let env = [("PATH", stubs.to_str().unwrap())];
        let res = cli.with_env(&env).write(target);
        assert_eq!(res["hooks"]["status"], "unsupported", "{target}: {res}");
        let limitations = res["hooks"]["limitations"].as_array().unwrap();
        assert!(
            !limitations.is_empty(),
            "{target} must report explicit hook limitations: {res}"
        );
        assert!(
            limitations
                .iter()
                .any(|l| l.as_str().unwrap_or("").contains("Stop")),
            "{target} limitations must explicitly mention Stop hook: {res}"
        );
        assert!(!project.join(".claude/settings.json").exists());
        assert!(!home.join(".gemini/config/hooks.json").exists());
    }
}
