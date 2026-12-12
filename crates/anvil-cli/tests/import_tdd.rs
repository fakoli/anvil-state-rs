#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! TDD integration tests for `v0.4-containerized-anvil:T007`:
//! Explicit `anvil-rs import --source` inventory, pinned format detection,
//! linked-worktree deduplication, conflict reporting, config non-disclosure,
//! and strict zero-write preview guarantees.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anvil_core::sha256_hex;
use anvil_store::{ANVIL_STATE_DIRNAME, LEGACY_ANVIL_STATE_DIRNAME, workspace_key_for_root};
use serde_json::{Value, json};
use tempfile::TempDir;

fn anvil_bin() -> &'static str {
    env!("CARGO_BIN_EXE_anvil-rs")
}

fn run_cli_with_env(
    cwd: Option<&Path>,
    envs: &[(&str, &Path)],
    args: &[&str],
) -> (bool, Value, String, String) {
    let mut cmd = Command::new(anvil_bin());
    cmd.env_remove("ANVIL_RS_HOME")
        .env_remove("ANVIL_RS_STATE_DIR")
        .env_remove("ANVIL_HOME")
        .env_remove("ANVIL_ROOT")
        .env_remove("ANVIL_PRD")
        .env_remove("ANVIL_STATE_LAYOUT")
        .env_remove("ANVIL_ACTOR");
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.args(args);
    let out = cmd.output().expect("spawn anvil-rs");
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let parsed = serde_json::from_str::<Value>(stdout.trim()).unwrap_or(Value::Null);
    (out.status.success(), parsed, stdout, stderr)
}

/// Build a synthetic 4096-byte SQLite 3 file header stamped with `PRAGMA user_version = ver`
/// without opening SQLite or creating `-shm`/`-wal` sidecars.
fn write_synthetic_sqlite_db(path: &Path, user_version: u32) {
    let mut page = vec![0u8; 4096];
    page[0..16].copy_from_slice(b"SQLite format 3\0");
    // Page size 4096 big-endian at bytes 16..18.
    page[16] = 0x10;
    page[17] = 0x00;
    page[18] = 1;
    page[19] = 1;
    page[21] = 64;
    page[22] = 32;
    page[23] = 32;
    page[60..64].copy_from_slice(&user_version.to_be_bytes());
    fs::write(path, &page).expect("write synthetic sqlite db");
}

fn python_workspace_key(root: &Path) -> String {
    let name = root
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let slug: String = if name.is_empty() {
        "project".to_owned()
    } else {
        name.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                    c
                } else {
                    '-'
                }
            })
            .collect()
    };
    let digest = sha256_hex(root.to_string_lossy().as_bytes());
    format!("{slug}-{}", &digest[..8])
}

/// Snapshot every directory and regular file SHA-256 under `root` for byte-exact non-mutation checks.
fn snapshot_tree_hashes(root: &Path) -> BTreeMap<PathBuf, String> {
    let mut out = BTreeMap::new();
    if !root.exists() {
        return out;
    }
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<PathBuf, String>) {
        let mut entries: Vec<PathBuf> = fs::read_dir(cur)
            .expect("read_dir")
            .flatten()
            .map(|e| e.path())
            .collect();
        entries.sort();
        for p in entries {
            let rel = p.strip_prefix(base).expect("strip_prefix").to_path_buf();
            let meta = fs::symlink_metadata(&p).expect("symlink_metadata");
            if meta.file_type().is_symlink() {
                out.insert(rel, "SYMLINK".to_owned());
            } else if meta.is_dir() {
                out.insert(rel, "DIR".to_owned());
                walk(base, &p, out);
            } else if meta.is_file() {
                let bytes = fs::read(&p).expect("read file");
                out.insert(rel, sha256_hex(&bytes));
            }
        }
    }
    walk(root, root, &mut out);
    out
}

fn init_git_repo_with_linked_worktree(base: &Path, name: &str) -> (PathBuf, PathBuf) {
    let main_repo = base.join(name);
    fs::create_dir_all(&main_repo).expect("create repo dir");
    let run_git = |dir: &Path, args: &[&str]| {
        let st = Command::new("git")
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "Test User")
            .env("GIT_AUTHOR_EMAIL", "test@example.test")
            .env("GIT_COMMITTER_NAME", "Test User")
            .env("GIT_COMMITTER_EMAIL", "test@example.test")
            .args(args)
            .output()
            .expect("run git");
        assert!(
            st.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&st.stderr)
        );
    };
    run_git(&main_repo, &["init", "-b", "main"]);
    fs::write(main_repo.join("README.md"), "# Demo\n").expect("write readme");
    run_git(&main_repo, &["add", "README.md"]);
    run_git(&main_repo, &["commit", "-m", "init"]);

    let wt_path = base.join(format!("{name}-wt1"));
    run_git(
        &main_repo,
        &[
            "worktree",
            "add",
            "-b",
            "wt-branch",
            wt_path.to_str().expect("utf8 wt path"),
        ],
    );
    (
        fs::canonicalize(&main_repo).expect("canon main"),
        fs::canonicalize(&wt_path).expect("canon wt"),
    )
}

fn valid_sample_prd(title: &str) -> String {
    format!(
        "# Project: {title}\n\n\
         ## Summary\n\n\
         Operators preview standalone PRD imports without mutating state.\n\n\
         ## Goals\n\n\
         - Preview mappings cleanly before applying.\n\n\
         ## Requirements\n\n\
         - R001: Preview reports parsed requirements and conflicts read-only.\n\n\
         ## Features\n\n\
         ### F001: Read-only import preview\n\n\
         Preview selected sources and conflicts without modifying disk state.\n\n\
         **Requirements:** R001\n\n\
         ## Tasks\n\n\
         ### T001: Verify preview output\n\n\
         **Feature:** F001\n\
         **Priority:** high\n\
         **Likely files:** src/lib.rs\n\n\
         Verify read-only preview output.\n\n\
         **Acceptance criteria:**\n\n\
         - When preview runs, then zero files are written.\n\n\
         **Verification:**\n\n\
         - `cargo test`\n"
    )
}

#[test]
fn import_help_describe_and_apply_disabled_contract() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).expect("mkdir home");

    // 1. `--help` documents selection, mapping, apply, and replacement.
    let (ok_help, _, help_out, help_err) =
        run_cli_with_env(None, &[("HOME", &home)], &["import", "--help"]);
    assert!(ok_help, "import --help failed: {help_out} / {help_err}");
    let help_lower = help_out.to_ascii_lowercase();
    for needle in [
        "selection",
        "--source",
        "--project",
        "mapping",
        "--map-path",
        "--target-root",
        "--layout",
        "apply",
        "--apply",
        "replacement",
        "--replace",
    ] {
        assert!(
            help_lower.contains(needle),
            "import --help missing `{needle}`:\n{help_out}"
        );
    }

    // 2. `describe --json` automatically publishes `import` and its flags.
    let (ok_desc, desc_json, desc_out, desc_err) =
        run_cli_with_env(None, &[("HOME", &home)], &["describe", "--json"]);
    assert!(ok_desc, "describe failed: {desc_out} / {desc_err}");
    let import_cmd = desc_json["data"]["commands"]
        .as_array()
        .expect("commands array")
        .iter()
        .find(|c| c["path"].as_str() == Some("import"))
        .expect("describe must publish `import` command");
    let flag_longs: Vec<&str> = import_cmd["flags"]
        .as_array()
        .expect("flags array")
        .iter()
        .filter_map(|f| f["long"].as_str())
        .collect();
    for expected in [
        "source",
        "project",
        "map-path",
        "target-root",
        "layout",
        "apply",
        "replace",
    ] {
        assert!(
            flag_longs.contains(&expected),
            "describe missing `--{expected}` on `import`: {flag_longs:?}"
        );
    }

    // 3. `--apply` fails closed before creating any files or directories.
    let fake_src = tmp.path().join("legacy-src");
    let rs_home = tmp.path().join("rs-home");
    fs::create_dir_all(&fake_src).expect("mkdir src");
    let (ok_apply, apply_json, apply_out, _) = run_cli_with_env(
        None,
        &[("HOME", &home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--source",
            fake_src.to_str().expect("utf8"),
            "--apply",
            "--json",
        ],
    );
    assert!(
        !ok_apply,
        "`--apply` must remain disabled in T007: {apply_out}"
    );
    assert_eq!(apply_json["ok"], json!(false));
    assert_eq!(apply_json["command"], json!("import"));
    assert_eq!(apply_json["error"]["code"], json!("invalid_input"));
    assert!(
        !rs_home.exists(),
        "disabled `--apply` must not create ANVIL_RS_HOME"
    );
}

#[test]
fn import_preview_inventories_home_local_conflicts_worktrees_and_never_mutates_or_leaks_config() {
    let tmp = TempDir::new().expect("tempdir");
    let user_home = tmp.path().join("user-home");
    let rs_home = tmp.path().join("anvil-rs-home");
    let legacy_home = tmp.path().join("legacy-anvil-home");
    let repos_dir = tmp.path().join("repos");
    fs::create_dir_all(&user_home).expect("mkdir user_home");
    fs::create_dir_all(&repos_dir).expect("mkdir repos");
    fs::create_dir_all(legacy_home.join("web")).expect("mkdir legacy web");
    fs::create_dir_all(legacy_home.join("workspaces")).expect("mkdir legacy workspaces");

    // 1. Create `alpha` with a linked git worktree `alpha-wt1` (both registered in legacy home!).
    let (alpha_main, alpha_wt) = init_git_repo_with_linked_worktree(&repos_dir, "alpha");
    let alpha_py_key = python_workspace_key(&alpha_main);
    let alpha_legacy_state = legacy_home
        .join("workspaces")
        .join(&alpha_py_key)
        .join(LEGACY_ANVIL_STATE_DIRNAME);
    fs::create_dir_all(alpha_legacy_state.join("prds")).expect("mkdir alpha prds");
    write_synthetic_sqlite_db(&alpha_legacy_state.join("state.db"), 28);
    fs::write(
        alpha_legacy_state.join("events.jsonl"),
        "{\"seq\":1,\"event_type\":\"project.initialized\",\"timestamp\":\"2026-12-01T00:00:00Z\"}\n",
    )
    .expect("write python events");
    fs::write(
        alpha_legacy_state.join("prds").join("PRD-default.md"),
        valid_sample_prd("Alpha"),
    )
    .expect("write alpha prd");

    // 2. Create `beta` with prior native Rust v2 state inside legacy `.anvil`, PLUS an existing
    //    Rust `.anvil-rs` target in `rs_home` so preview detects an existing-target conflict!
    let beta_repo = repos_dir.join("beta");
    fs::create_dir_all(&beta_repo).expect("mkdir beta");
    let beta_canon = fs::canonicalize(&beta_repo).expect("canon beta");
    // Initialize an existing Rust workspace in `rs_home` first (this is the existing destination!).
    let (ok_init, _, init_out, init_err) = run_cli_with_env(
        Some(&beta_canon),
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &["init", "--name", "Beta Existing", "--json"],
    );
    assert!(ok_init, "beta init failed: {init_out} / {init_err}");
    let beta_rs_key = workspace_key_for_root(&beta_canon);
    let beta_target_state = rs_home
        .join("workspaces")
        .join(&beta_rs_key)
        .join(ANVIL_STATE_DIRNAME);
    assert!(beta_target_state.join("events.jsonl").is_file());

    // Copy the valid Rust v2 files into a legacy home workspace for `beta` as the legacy source.
    let beta_legacy_state = legacy_home
        .join("workspaces")
        .join(&beta_rs_key)
        .join(LEGACY_ANVIL_STATE_DIRNAME);
    fs::create_dir_all(beta_legacy_state.join("prds")).expect("mkdir beta legacy prds");
    fs::copy(
        beta_target_state.join("state.db"),
        beta_legacy_state.join("state.db"),
    )
    .expect("copy rust state.db");
    fs::copy(
        beta_target_state.join("events.jsonl"),
        beta_legacy_state.join("events.jsonl"),
    )
    .expect("copy rust events.jsonl");

    // 3. Create an unregistered orphan workspace without owner marker (ambiguous).
    let orphan_state = legacy_home
        .join("workspaces")
        .join("orphan-no-owner")
        .join(LEGACY_ANVIL_STATE_DIRNAME);
    fs::create_dir_all(&orphan_state).expect("mkdir orphan");
    write_synthetic_sqlite_db(&orphan_state.join("state.db"), 28);

    // 4. Register `alpha`, `alpha-wt1` (linked worktree!), `beta`, and a missing `ghost` in web/workspaces.json.
    let ghost_root = repos_dir.join("ghost-missing");
    let workspaces_json = json!({
        "schema_id": "anvil.web.workspaces.v1",
        "repositories": [
            {
                "id": "111111111111111111111111",
                "label": "Alpha Main",
                "root": alpha_main.display().to_string(),
                "project_id": "alpha",
                "expected_schema_version": 28,
                "source": "web_ui"
            },
            {
                "id": "222222222222222222222222",
                "label": "Alpha Linked Worktree",
                "root": alpha_wt.display().to_string(),
                "project_id": "alpha",
                "expected_schema_version": 28,
                "source": "web_ui"
            },
            {
                "id": "333333333333333333333333",
                "label": "Beta Rust Legacy",
                "root": beta_canon.display().to_string(),
                "project_id": "beta",
                "expected_schema_version": 2,
                "source": "auto_prd"
            },
            {
                "id": "444444444444444444444444",
                "label": "Ghost Missing",
                "root": ghost_root.display().to_string(),
                "project_id": "ghost",
                "expected_schema_version": 28,
                "source": "web_ui"
            }
        ]
    });
    fs::write(
        legacy_home.join("web").join("workspaces.json"),
        serde_json::to_string_pretty(&workspaces_json).expect("json"),
    )
    .expect("write workspaces.json");

    // 5. Add home configs with canary values + sensitive files that MUST NOT be displayed or read.
    let cli_canary = "CANARY_CLI_CONFIG_VALUE_NEVER_DISPLAY";
    let secret_canary = "sk-ant-canary-secret-token-9876543210";
    let env_canary = "CANARY_DOTENV_PASSWORD_NEVER_READ";
    fs::write(
        legacy_home.join("config.yaml"),
        format!("project_name: \"{cli_canary}\"\ndefault_lease_secs: 7200\n"),
    )
    .expect("write home config.yaml");
    fs::write(
        legacy_home.join("web-settings.yaml"),
        format!("default_actor: \"{secret_canary}\"\nauto_expand: true\n"),
    )
    .expect("write home web-settings.yaml");
    fs::write(
        legacy_home.join(".env"),
        format!("ANVIL_SECRET={env_canary}\n"),
    )
    .expect("write .env");
    fs::create_dir_all(legacy_home.join("keys")).expect("mkdir keys");
    fs::write(
        legacy_home.join("keys").join("ed25519.pem"),
        "PRIVATE-KEY-CANARY-NEVER-DISPLAY\n",
    )
    .expect("write key");

    // 6. Add an unrelated sibling directory that MUST NOT be scanned.
    let unrelated_dir = tmp.path().join("unrelated-project");
    fs::create_dir_all(unrelated_dir.join(LEGACY_ANVIL_STATE_DIRNAME)).expect("mkdir unrelated");
    write_synthetic_sqlite_db(
        &unrelated_dir
            .join(LEGACY_ANVIL_STATE_DIRNAME)
            .join("state.db"),
        28,
    );

    // 7. Create an explicitly selected project-local state (`gamma/.anvil/`).
    let gamma_repo = repos_dir.join("gamma");
    let gamma_legacy = gamma_repo.join(LEGACY_ANVIL_STATE_DIRNAME);
    fs::create_dir_all(gamma_legacy.join("prds")).expect("mkdir gamma");
    write_synthetic_sqlite_db(&gamma_legacy.join("state.db"), 28);
    fs::write(
        gamma_legacy.join("prds").join("v1-local.md"),
        valid_sample_prd("Gamma Local"),
    )
    .expect("write gamma prd");
    let gamma_canon = fs::canonicalize(&gamma_repo).expect("canon gamma");

    // Capture full pre-preview file & hash snapshots across ALL directories.
    let before_legacy = snapshot_tree_hashes(&legacy_home);
    let before_repos = snapshot_tree_hashes(&repos_dir);
    let before_rs_home = snapshot_tree_hashes(&rs_home);
    let before_unrelated = snapshot_tree_hashes(&unrelated_dir);

    // 8. Run read-only preview (default mode, NO `--replace`).
    //    Pass linked worktree `alpha-wt1` as an extra explicit `--source` too — must NOT create a 2nd project!
    let (ok, payload, stdout, stderr) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--source",
            legacy_home.to_str().expect("utf8"),
            "--source",
            gamma_canon.to_str().expect("utf8"),
            "--source",
            alpha_wt.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(ok, "import preview failed: {stdout} / {stderr}");
    assert_eq!(payload["ok"], json!(true));
    assert_eq!(payload["command"], json!("import"));
    let data = &payload["data"];
    assert_eq!(data["mode"], json!("preview"));
    assert_eq!(data["apply_enabled"], json!(false));
    assert_eq!(data["wrote_any_files"], json!(false));

    let projects = data["projects"].as_array().expect("projects array");
    // Expected projects: alpha (deduplicated with alpha-wt1), beta (conflict), gamma (local), orphan-no-owner (ambiguous) = 4.
    assert_eq!(
        projects.len(),
        4,
        "expected exactly 4 projects (linked worktree deduplicated, unrelated excluded): {projects:#?}"
    );
    assert!(
        !stdout.contains("unrelated-project"),
        "preview must never scan unrelated sibling directories"
    );

    // Verify `alpha`: mapped, python_anvil_v28, deduplicated worktree!
    let alpha_entry = projects
        .iter()
        .find(|p| p["repo_root"].as_str() == Some(alpha_main.to_str().expect("utf8")))
        .expect("alpha project missing");
    assert_eq!(alpha_entry["detected_format"], json!("python_anvil_v28"));
    assert_eq!(alpha_entry["detected_sqlite_user_version"], json!(28));
    assert_eq!(alpha_entry["status"], json!("mapped"));
    assert_eq!(alpha_entry["target_exists"], json!(false));
    assert!(
        alpha_entry["linked_worktree_sources"]
            .as_array()
            .expect("linked_worktree_sources")
            .iter()
            .any(|v| v.as_str() == Some(alpha_wt.to_str().expect("utf8"))),
        "alpha should record deduplicated linked worktree path: {alpha_entry:#?}"
    );
    assert!(
        data["summary"]["deduplicated_worktrees"]
            .as_u64()
            .unwrap_or(0)
            >= 1,
        "summary must count deduplicated worktree"
    );

    // Verify `beta`: rust_v2_state, existing-target conflict detected!
    let beta_entry = projects
        .iter()
        .find(|p| p["repo_root"].as_str() == Some(beta_canon.to_str().expect("utf8")))
        .expect("beta project missing");
    assert_eq!(beta_entry["detected_format"], json!("rust_v2_state"));
    assert_eq!(beta_entry["detected_sqlite_user_version"], json!(2));
    assert_eq!(beta_entry["target_exists"], json!(true));
    assert_eq!(beta_entry["status"], json!("conflict"));
    assert_eq!(
        beta_entry["conflict"]["kind"],
        json!("target_already_exists")
    );
    assert_eq!(beta_entry["conflict"]["replace_requested"], json!(false));

    // Verify `gamma`: explicitly selected project-local state mapped cleanly with canonical PRD ID.
    let gamma_entry = projects
        .iter()
        .find(|p| p["repo_root"].as_str() == Some(gamma_canon.to_str().expect("utf8")))
        .expect("gamma project missing");
    assert_eq!(gamma_entry["detected_format"], json!("python_anvil_v28"));
    assert_eq!(gamma_entry["status"], json!("mapped"));
    assert_eq!(gamma_entry["discovered_prds"], json!(["PRD-v1-local"]));

    // Verify `orphan-no-owner`: ambiguous unmapped home workspace.
    let orphan_entry = projects
        .iter()
        .find(|p| p["project_key"].as_str() == Some("unmapped:orphan-no-owner"))
        .expect("orphan workspace missing");
    assert_eq!(orphan_entry["status"], json!("ambiguous"));

    // Verify `ghost`: reported in `missing_items`.
    let missing_items = data["missing_items"]
        .as_array()
        .expect("missing_items array");
    assert!(
        missing_items
            .iter()
            .any(|m| m["code"].as_str() == Some("registered_workspace_state_missing")),
        "missing ghost workspace must be reported: {missing_items:#?}"
    );

    // Verify config classification with ZERO content disclosure!
    let configs = data["configs"].as_array().expect("configs array");
    assert!(
        configs.iter().any(
            |c| c["classification"].as_str() == Some("rust_cli_config_yaml")
                && c["contents_displayed"] == json!(false)
        ),
        "expected rust_cli_config_yaml classification: {configs:#?}"
    );
    assert!(
        configs.iter().any(
            |c| c["classification"].as_str() == Some("rust_web_settings_yaml")
                && c["contains_secret_indicator"] == json!(true)
                && c["contents_displayed"] == json!(false)
        ),
        "expected rust_web_settings_yaml with secret indicator: {configs:#?}"
    );
    for canary in [
        cli_canary,
        secret_canary,
        env_canary,
        "PRIVATE-KEY-CANARY-NEVER-DISPLAY",
    ] {
        assert!(
            !stdout.contains(canary) && !stderr.contains(canary),
            "preview output leaked withheld config/secret canary `{canary}`!"
        );
    }

    let excluded = data["excluded_sensitive"]
        .as_array()
        .expect("excluded_sensitive");
    assert!(
        excluded.iter().any(|e| e["source_path"]
            .as_str()
            .is_some_and(|p| p.ends_with(".env")))
            && excluded.iter().any(|e| e["source_path"]
                .as_str()
                .is_some_and(|p| p.ends_with("keys"))),
        "expected .env and keys in excluded_sensitive: {excluded:#?}"
    );

    // 9. Re-run preview with `--replace`: `beta` transitions to `replace_preview`, still ZERO writes!
    let (ok_rep, rep_payload, rep_out, rep_err) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--source",
            legacy_home.to_str().expect("utf8"),
            "--replace",
            "--json",
        ],
    );
    assert!(ok_rep, "replace preview failed: {rep_out} / {rep_err}");
    let beta_rep = rep_payload["data"]["projects"]
        .as_array()
        .expect("projects")
        .iter()
        .find(|p| p["repo_root"].as_str() == Some(beta_canon.to_str().expect("utf8")))
        .expect("beta in replace preview");
    assert_eq!(beta_rep["status"], json!("replace_preview"));
    assert_eq!(beta_rep["conflict"]["replace_requested"], json!(true));

    // 10. Byte-exact non-mutation proof across every single directory (zero writes, zero `-shm`/`-wal`!).
    assert_eq!(
        before_legacy,
        snapshot_tree_hashes(&legacy_home),
        "legacy home mutated during preview!"
    );
    assert_eq!(
        before_repos,
        snapshot_tree_hashes(&repos_dir),
        "repos mutated during preview!"
    );
    assert_eq!(
        before_rs_home,
        snapshot_tree_hashes(&rs_home),
        "rust home mutated during preview!"
    );
    assert_eq!(
        before_unrelated,
        snapshot_tree_hashes(&unrelated_dir),
        "unrelated directory mutated during preview!"
    );
}

#[test]
fn import_preview_map_path_remaps_host_roots_and_project_filter_narrows_selection() {
    let tmp = TempDir::new().expect("tempdir");
    let user_home = tmp.path().join("user-home");
    let rs_home = tmp.path().join("rs-home");
    let legacy_home = tmp.path().join("host-anvil");
    let container_ws = tmp.path().join("workspaces");
    fs::create_dir_all(&user_home).expect("mkdir user_home");
    fs::create_dir_all(&container_ws).expect("mkdir workspaces");
    fs::create_dir_all(legacy_home.join("web")).expect("mkdir web");
    fs::create_dir_all(legacy_home.join("workspaces")).expect("mkdir workspaces");

    let (svc_main, svc_wt) = init_git_repo_with_linked_worktree(&container_ws, "service-a");
    let other_repo = container_ws.join("service-b");
    fs::create_dir_all(&other_repo).expect("mkdir service-b");
    let other_canon = fs::canonicalize(&other_repo).expect("canon service-b");

    // Host paths recorded in legacy home differ from container mount path `/workspaces/...`.
    let host_prefix = Path::new("/host/repos");
    let host_svc_main = host_prefix.join("service-a");
    let host_svc_wt = host_prefix.join("service-a-wt1");
    let host_other = host_prefix.join("service-b");

    let svc_host_key = python_workspace_key(&host_svc_main);
    let svc_state = legacy_home
        .join("workspaces")
        .join(&svc_host_key)
        .join(LEGACY_ANVIL_STATE_DIRNAME);
    fs::create_dir_all(&svc_state).expect("mkdir svc_state");
    write_synthetic_sqlite_db(&svc_state.join("state.db"), 28);

    let other_host_key = python_workspace_key(&host_other);
    let other_state = legacy_home
        .join("workspaces")
        .join(&other_host_key)
        .join(LEGACY_ANVIL_STATE_DIRNAME);
    fs::create_dir_all(&other_state).expect("mkdir other_state");
    write_synthetic_sqlite_db(&other_state.join("state.db"), 28);

    let workspaces_doc = json!({
        "schema_id": "anvil.web.workspaces.v1",
        "repositories": [
            {
                "id": "aaaaaaaaaaaaaaaaaaaaaaaa",
                "label": "Service A",
                "root": host_svc_main.display().to_string(),
                "project_id": "service-a",
                "expected_schema_version": 28,
                "source": "web_ui"
            },
            {
                "id": "bbbbbbbbbbbbbbbbbbbbbbbb",
                "label": "Service A Worktree",
                "root": host_svc_wt.display().to_string(),
                "project_id": "service-a",
                "expected_schema_version": 28,
                "source": "web_ui"
            },
            {
                "id": "cccccccccccccccccccccccc",
                "label": "Service B",
                "root": host_other.display().to_string(),
                "project_id": "service-b",
                "expected_schema_version": 28,
                "source": "web_ui"
            }
        ]
    });
    fs::write(
        legacy_home.join("web").join("workspaces.json"),
        serde_json::to_string_pretty(&workspaces_doc).expect("json"),
    )
    .expect("write workspaces.json");

    let map_arg = format!(
        "{}={}",
        host_prefix.display(),
        fs::canonicalize(&container_ws).expect("canon ws").display()
    );

    let (ok, payload, out, err) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--source",
            legacy_home.to_str().expect("utf8"),
            "--map-path",
            &map_arg,
            "--project",
            "service-a",
            "--json",
        ],
    );
    assert!(ok, "mapped import preview failed: {out} / {err}");
    let projects = payload["data"]["projects"].as_array().expect("projects");
    assert_eq!(
        projects.len(),
        1,
        "filter + linked-worktree deduplication should yield exactly 1 project: {projects:#?}"
    );
    assert_eq!(
        projects[0]["repo_root"].as_str(),
        Some(svc_main.to_str().expect("utf8"))
    );
    assert_eq!(
        projects[0]["mapped_from_repo_root"].as_str(),
        Some(host_svc_main.to_str().expect("utf8"))
    );
    assert!(
        projects[0]["linked_worktree_sources"]
            .as_array()
            .expect("linked")
            .iter()
            .any(|v| v.as_str() == Some(svc_wt.to_str().expect("utf8"))),
        "host-mapped linked worktree should collapse into service-a"
    );
    assert!(
        !out.contains(other_canon.to_str().expect("utf8")),
        "unselected service-b should be excluded by `--project service-a`"
    );
    assert!(!rs_home.exists(), "preview must create zero directories");
}

#[test]
fn import_preview_reports_bounded_diagnostics_for_unsupported_ambiguous_corrupt_symlink_and_standalone_prds()
 {
    let tmp = TempDir::new().expect("tempdir");
    let user_home = tmp.path().join("user-home");
    let rs_home = tmp.path().join("rs-home");
    fs::create_dir_all(&user_home).expect("mkdir user_home");

    // 1. Unsupported Python schema version (v19 != pinned v28).
    let old_py_repo = tmp.path().join("old-py");
    let old_py_state = old_py_repo.join(LEGACY_ANVIL_STATE_DIRNAME);
    fs::create_dir_all(&old_py_state).expect("mkdir old_py");
    write_synthetic_sqlite_db(&old_py_state.join("state.db"), 19);

    // 2. Unsupported legacy `anvil.db`.
    let legacy_db_repo = tmp.path().join("legacy-db");
    let legacy_db_state = legacy_db_repo.join(LEGACY_ANVIL_STATE_DIRNAME);
    fs::create_dir_all(&legacy_db_state).expect("mkdir legacy_db");
    fs::write(legacy_db_state.join("anvil.db"), b"legacy-db").expect("write anvil.db");

    // 3. Ambiguous mixed-engine state (Python v28 state.db + Rust v2 events.jsonl).
    let mixed_repo = tmp.path().join("mixed-engine");
    let mixed_state = mixed_repo.join(LEGACY_ANVIL_STATE_DIRNAME);
    fs::create_dir_all(&mixed_state).expect("mkdir mixed");
    write_synthetic_sqlite_db(&mixed_state.join("state.db"), 28);
    // Generate one valid Rust Event line by initializing a throwaway Rust workspace.
    let seed_repo = tmp.path().join("seed-rust");
    let seed_home = tmp.path().join("seed-rs-home");
    fs::create_dir_all(&seed_repo).expect("mkdir seed");
    let (ok_seed, _, seed_out, seed_err) = run_cli_with_env(
        Some(&seed_repo),
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &seed_home)],
        &["init", "--name", "Seed", "--json"],
    );
    assert!(ok_seed, "seed init failed: {seed_out} / {seed_err}");
    let seed_canon = fs::canonicalize(&seed_repo).expect("canon seed");
    let seed_key = workspace_key_for_root(&seed_canon);
    let seed_state = seed_home
        .join("workspaces")
        .join(&seed_key)
        .join(ANVIL_STATE_DIRNAME);
    fs::copy(
        seed_state.join("events.jsonl"),
        mixed_state.join("events.jsonl"),
    )
    .expect("copy rust events into mixed dir");

    // Also create a real native Rust snapshot backup from `seed` to verify `rust_snapshot_backup_v1` detection!
    let backup_dir = tmp.path().join("native-backup");
    let (ok_bak, _, bak_out, bak_err) = run_cli_with_env(
        Some(&seed_repo),
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &seed_home)],
        &[
            "snapshot",
            "create",
            "--out",
            backup_dir.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(ok_bak, "snapshot create failed: {bak_out} / {bak_err}");

    // 4. Corrupt non-SQLite `state.db`.
    let corrupt_repo = tmp.path().join("corrupt-db");
    let corrupt_state = corrupt_repo.join(LEGACY_ANVIL_STATE_DIRNAME);
    fs::create_dir_all(&corrupt_state).expect("mkdir corrupt");
    fs::write(corrupt_state.join("state.db"), b"not-a-sqlite-file").expect("write corrupt");

    // 5. Mixed CLI + Web `config.yaml` (ambiguous, contents MUST NOT appear in output!).
    let mixed_cfg_home = tmp.path().join("mixed-cfg-home");
    fs::create_dir_all(mixed_cfg_home.join("workspaces")).expect("mkdir mixed-cfg-home");
    let mixed_cfg_canary = "CANARY_MIXED_CONFIG_NEVER_DISPLAY";
    fs::write(
        mixed_cfg_home.join("config.yaml"),
        format!("default_lease_secs: 3600\ndefault_actor: \"{mixed_cfg_canary}\"\n"),
    )
    .expect("write mixed config.yaml");

    // 6. Standalone PRDs (one valid, one malformed) + missing path.
    let valid_prd = tmp.path().join("v2-feature.md");
    fs::write(&valid_prd, valid_sample_prd("Standalone Preview")).expect("write valid prd");
    let bad_prd = tmp.path().join("broken.md");
    fs::write(&bad_prd, "not a valid prd without required headings\n").expect("write bad prd");
    let missing_src = tmp.path().join("does-not-exist");

    let target_repo = tmp.path().join("target-repo");
    fs::create_dir_all(&target_repo).expect("mkdir target_repo");

    let before_snapshot = snapshot_tree_hashes(tmp.path());

    let (ok, payload, stdout, stderr) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--source",
            old_py_repo.to_str().expect("utf8"),
            "--source",
            legacy_db_repo.to_str().expect("utf8"),
            "--source",
            mixed_repo.to_str().expect("utf8"),
            "--source",
            corrupt_repo.to_str().expect("utf8"),
            "--source",
            mixed_cfg_home.to_str().expect("utf8"),
            "--source",
            valid_prd.to_str().expect("utf8"),
            "--source",
            bad_prd.to_str().expect("utf8"),
            "--source",
            missing_src.to_str().expect("utf8"),
            "--source",
            backup_dir.to_str().expect("utf8"),
            "--target-root",
            target_repo.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(ok, "preview diagnostics run failed: {stdout} / {stderr}");
    let data = &payload["data"];
    assert_eq!(data["wrote_any_files"], json!(false));

    // Check diagnostics cover every failure mode and stay bounded + secret-free.
    let diags = data["diagnostics"].as_array().expect("diagnostics array");
    let diag_codes: Vec<&str> = diags.iter().filter_map(|d| d["code"].as_str()).collect();
    for expected_code in [
        "unsupported_source_format",
        "ambiguous_mixed_engine_state",
        "corrupt_source",
        "ambiguous_mixed_config",
        "invalid_standalone_prd",
        "source_not_found",
    ] {
        assert!(
            diag_codes.contains(&expected_code),
            "expected diagnostic `{expected_code}` in {diag_codes:?}"
        );
    }
    assert!(
        !stdout.contains(mixed_cfg_canary) && !stderr.contains(mixed_cfg_canary),
        "ambiguous config diagnostic leaked raw file content!"
    );

    // Standalone valid PRD and native backup both detected cleanly.
    let standalone = data["standalone_prds"].as_array().expect("standalone_prds");
    assert_eq!(standalone.len(), 1);
    assert_eq!(
        standalone[0]["detected_format"],
        json!("standalone_prd_markdown_v1")
    );
    assert_eq!(standalone[0]["status"], json!("mapped"));

    let projects = data["projects"].as_array().expect("projects");
    assert!(
        projects
            .iter()
            .any(|p| p["detected_format"] == json!("rust_snapshot_backup_v1")
                && p["status"] == json!("mapped")),
        "native backup should be detected as rust_snapshot_backup_v1: {projects:#?}"
    );

    // Zero files created anywhere under `tmp`!
    assert_eq!(
        before_snapshot,
        snapshot_tree_hashes(tmp.path()),
        "preview must create zero source or destination files even on errors!"
    );
    assert!(!rs_home.exists(), "rs_home must not be created");

    // 7. Reject invalid `--map-path` and legacy `--state-dir` fail-closed.
    let (ok_bad_map, bad_map_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--source",
            valid_prd.to_str().expect("utf8"),
            "--map-path",
            "relative/a=/abs/b",
            "--json",
        ],
    );
    assert!(!ok_bad_map);
    assert_eq!(bad_map_json["error"]["code"], json!("invalid_input"));

    let legacy_target = tmp
        .path()
        .join("forbidden")
        .join(LEGACY_ANVIL_STATE_DIRNAME);
    let (ok_bad_state, bad_state_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            legacy_target.to_str().expect("utf8"),
            "--source",
            valid_prd.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(!ok_bad_state);
    assert_eq!(bad_state_json["error"]["code"], json!("invalid_state_root"));
    assert!(!legacy_target.exists());
}

#[cfg(unix)]
#[test]
fn import_preview_rejects_symlinks_without_following_or_writing() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().expect("tempdir");
    let user_home = tmp.path().join("user-home");
    let rs_home = tmp.path().join("rs-home");
    fs::create_dir_all(&user_home).expect("mkdir user_home");

    let real_repo = tmp.path().join("real-repo");
    let real_state = real_repo.join(LEGACY_ANVIL_STATE_DIRNAME);
    fs::create_dir_all(&real_state).expect("mkdir real_state");
    write_synthetic_sqlite_db(&real_state.join("state.db"), 28);

    let symlink_src = tmp.path().join("symlink-source");
    symlink(&real_repo, &symlink_src).expect("create symlink");

    let (ok, payload, stdout, stderr) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--source",
            symlink_src.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(
        ok,
        "symlink preview failed unexpectedly: {stdout} / {stderr}"
    );
    let diags = payload["data"]["diagnostics"].as_array().expect("diags");
    assert!(
        diags
            .iter()
            .any(|d| d["code"].as_str() == Some("symlink_rejected")),
        "expected symlink_rejected diagnostic: {diags:#?}"
    );
    assert_eq!(
        payload["data"]["projects"]
            .as_array()
            .expect("projects")
            .len(),
        0
    );
    assert!(!rs_home.exists());
}

#[test]
fn import_preview_prd_filter_matches_legacy_root_prd_md_and_unprefixed_stems() {
    let tmp = TempDir::new().expect("tempdir");
    let user_home = tmp.path().join("user-home");
    let rs_home = tmp.path().join("rs-home");
    fs::create_dir_all(&user_home).expect("mkdir user_home");

    let repo = tmp.path().join("legacy-py-prds");
    let state = repo.join(LEGACY_ANVIL_STATE_DIRNAME);
    fs::create_dir_all(state.join("prds")).expect("mkdir prds");
    write_synthetic_sqlite_db(&state.join("state.db"), 28);
    // Legacy Python root `prd.md` + unprefixed `prds/auth.md`.
    fs::write(state.join("prd.md"), valid_sample_prd("Root Default")).expect("write prd.md");
    fs::write(
        state.join("prds").join("auth.md"),
        valid_sample_prd("Auth Unprefixed"),
    )
    .expect("write auth.md");

    // 1. `--prd default` matches legacy root `prd.md` -> `PRD-default` with zero missing diagnostics.
    let (ok_def, def_json, def_out, def_err) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--source",
            repo.to_str().expect("utf8"),
            "--prd",
            "default",
            "--json",
        ],
    );
    assert!(ok_def, "prd default preview failed: {def_out} / {def_err}");
    assert_eq!(
        def_json["data"]["projects"][0]["discovered_prds"],
        json!(["PRD-default"])
    );
    assert_eq!(
        def_json["data"]["missing_items"]
            .as_array()
            .expect("missing")
            .len(),
        0
    );

    // 2. `--prd auth` matches unprefixed `prds/auth.md` -> `PRD-auth`.
    let (ok_auth, auth_json, auth_out, auth_err) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--source",
            repo.to_str().expect("utf8"),
            "--prd",
            "auth",
            "--json",
        ],
    );
    assert!(ok_auth, "prd auth preview failed: {auth_out} / {auth_err}");
    assert_eq!(
        auth_json["data"]["projects"][0]["discovered_prds"],
        json!(["PRD-auth"])
    );
    assert_eq!(
        auth_json["data"]["missing_items"]
            .as_array()
            .expect("missing")
            .len(),
        0
    );

    // 3. `--prd nonexistent` reports `selected_prd_missing`.
    let (ok_miss, miss_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--source",
            repo.to_str().expect("utf8"),
            "--prd",
            "nonexistent",
            "--json",
        ],
    );
    assert!(ok_miss);
    assert!(
        miss_json["data"]["missing_items"]
            .as_array()
            .expect("missing")
            .iter()
            .any(|m| m["code"].as_str() == Some("selected_prd_missing"))
    );
    assert!(!rs_home.exists());
}

#[test]
fn import_preview_dual_local_dot_anvil_on_linked_worktree_reports_ambiguous_not_mapped() {
    let tmp = TempDir::new().expect("tempdir");
    let user_home = tmp.path().join("user-home");
    let rs_home = tmp.path().join("rs-home");
    let repos_dir = tmp.path().join("repos");
    fs::create_dir_all(&user_home).expect("mkdir user_home");
    fs::create_dir_all(&repos_dir).expect("mkdir repos");

    let (main_repo, wt_repo) = init_git_repo_with_linked_worktree(&repos_dir, "dual-local");
    let main_state = main_repo.join(LEGACY_ANVIL_STATE_DIRNAME);
    let wt_state = wt_repo.join(LEGACY_ANVIL_STATE_DIRNAME);
    fs::create_dir_all(&main_state).expect("mkdir main state");
    fs::create_dir_all(&wt_state).expect("mkdir wt state");
    write_synthetic_sqlite_db(&main_state.join("state.db"), 28);
    write_synthetic_sqlite_db(&wt_state.join("state.db"), 28);

    let (ok, payload, out, err) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--source",
            wt_repo.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(ok, "dual-local preview failed: {out} / {err}");
    let projects = payload["data"]["projects"].as_array().expect("projects");
    assert_eq!(projects.len(), 1);
    assert_eq!(
        projects[0]["status"],
        json!("ambiguous"),
        "dual local `.anvil/` across main & worktree must be ambiguous, never mapped: {projects:#?}"
    );
    assert_eq!(payload["data"]["summary"]["mapped_projects"], json!(0));
    assert!(
        payload["data"]["diagnostics"]
            .as_array()
            .expect("diagnostics")
            .iter()
            .any(|d| d["code"].as_str() == Some("ambiguous_multiple_sources"))
    );
    assert!(!rs_home.exists());
}

#[cfg(unix)]
#[test]
fn import_preview_confines_catalog_hints_rejects_nested_and_target_symlinks_and_maps_direct_config()
{
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().expect("tempdir");
    let user_home = tmp.path().join("user-home");
    let rs_home = tmp.path().join("rs-home");
    fs::create_dir_all(&user_home).expect("mkdir user_home");

    // 1. Out-of-scope `serve-catalog.json` `state_dir` hint MUST be rejected without probing!
    let outside_dir = tmp.path().join("outside-secret-dir");
    fs::create_dir_all(&outside_dir).expect("mkdir outside");
    write_synthetic_sqlite_db(&outside_dir.join("state.db"), 28);
    let cat_home = tmp.path().join("catalog-home");
    fs::create_dir_all(cat_home.join("workspaces")).expect("mkdir cat_home");
    let scoped_repo = tmp.path().join("scoped-repo");
    fs::create_dir_all(&scoped_repo).expect("mkdir scoped_repo");
    let cat_doc = json!({
        "schema_version": 2,
        "repositories": [{
            "id": "dddddddddddddddddddddddd",
            "label": "Escaping Hint",
            "project_id": "scoped",
            "repo_root": fs::canonicalize(&scoped_repo).expect("canon").display().to_string(),
            "state_dir": fs::canonicalize(&outside_dir).expect("canon").display().to_string(),
            "source": "config"
        }]
    });
    fs::write(
        cat_home.join("serve-catalog.json"),
        serde_json::to_string_pretty(&cat_doc).expect("json"),
    )
    .expect("write serve-catalog.json");

    let (ok_cat, cat_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--source",
            cat_home.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(ok_cat);
    assert_eq!(
        cat_json["data"]["projects"]
            .as_array()
            .expect("projects")
            .len(),
        0,
        "out-of-scope state_dir hint must not be admitted as a project"
    );
    assert!(
        cat_json["data"]["diagnostics"]
            .as_array()
            .expect("diags")
            .iter()
            .any(|d| d["code"].as_str() == Some("out_of_scope_state_dir_hint")),
        "expected out_of_scope_state_dir_hint: {:#?}",
        cat_json["data"]["diagnostics"]
    );

    // 2. Symlinked `<repo>/.anvil` MUST be rejected BEFORE reading `.env` or `config.yaml` inside it!
    let symlink_target_dir = tmp.path().join("symlink-target-state");
    fs::create_dir_all(&symlink_target_dir).expect("mkdir target state");
    fs::write(symlink_target_dir.join(".env"), "SECRET=NEVER\n").expect("write .env");
    fs::write(
        symlink_target_dir.join("config.yaml"),
        "default_lease_secs: 3600\n",
    )
    .expect("write config.yaml");
    write_synthetic_sqlite_db(&symlink_target_dir.join("state.db"), 28);

    let sym_repo = tmp.path().join("repo-with-symlink-anvil");
    fs::create_dir_all(sym_repo.join(".git")).expect("mkdir .git");
    symlink(
        &symlink_target_dir,
        sym_repo.join(LEGACY_ANVIL_STATE_DIRNAME),
    )
    .expect("symlink .anvil");

    let (ok_sym_repo, sym_repo_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--source",
            sym_repo.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(ok_sym_repo);
    assert_eq!(
        sym_repo_json["data"]["excluded_sensitive"]
            .as_array()
            .expect("excluded")
            .len(),
        0,
        "symlinked .anvil must not be read_dir-enumerated"
    );
    assert_eq!(
        sym_repo_json["data"]["configs"]
            .as_array()
            .expect("configs")
            .len(),
        0,
        "symlinked .anvil config.yaml must not be read"
    );
    assert!(
        sym_repo_json["data"]["diagnostics"]
            .as_array()
            .expect("diags")
            .iter()
            .any(|d| d["code"].as_str() == Some("symlink_rejected"))
    );

    // 3. Symlinked `<home>/workspaces/<k>/.anvil` AND symlinked `<home>/web` AND symlinked registry `repo_root`.
    let sym_home = tmp.path().join("home-with-symlinks");
    fs::create_dir_all(sym_home.join("workspaces").join("ws-sym")).expect("mkdir ws-sym");
    symlink(
        &symlink_target_dir,
        sym_home
            .join("workspaces")
            .join("ws-sym")
            .join(LEGACY_ANVIL_STATE_DIRNAME),
    )
    .expect("symlink ws .anvil");
    let fake_web_dir = tmp.path().join("fake-web-dir");
    fs::create_dir_all(&fake_web_dir).expect("mkdir fake-web");
    symlink(&fake_web_dir, sym_home.join("web")).expect("symlink web");

    let (ok_sym_home, sym_home_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--source",
            sym_home.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(ok_sym_home);
    let sym_home_diags = sym_home_json["data"]["diagnostics"]
        .as_array()
        .expect("diags");
    assert!(
        sym_home_diags
            .iter()
            .filter(|d| d["code"].as_str() == Some("symlink_rejected"))
            .count()
            >= 2,
        "expected symlink_rejected for both home/web and home/workspaces/ws-sym/.anvil: {sym_home_diags:#?}"
    );

    // 4. Symlinked target `<rs_home>/workspaces/<key>` when repo is not mounted locally -> `unsafe_target_path`.
    let unmounted_home = tmp.path().join("unmounted-home");
    let ghost_repo = Path::new("/unmounted/host/repo-sym-target");
    let ghost_key = workspace_key_for_root(ghost_repo);
    let ghost_py_key = python_workspace_key(ghost_repo);
    let ghost_src_state = unmounted_home
        .join("workspaces")
        .join(&ghost_py_key)
        .join(LEGACY_ANVIL_STATE_DIRNAME);
    fs::create_dir_all(&ghost_src_state).expect("mkdir ghost_src_state");
    write_synthetic_sqlite_db(&ghost_src_state.join("state.db"), 28);
    fs::create_dir_all(unmounted_home.join("web")).expect("mkdir web");
    fs::write(
        unmounted_home.join("web").join("workspaces.json"),
        serde_json::to_string_pretty(&json!({
            "schema_id": "anvil.web.workspaces.v1",
            "repositories": [{
                "id": "eeeeeeeeeeeeeeeeeeeeeeee",
                "label": "Unmounted",
                "root": ghost_repo.display().to_string(),
                "project_id": "unmounted",
                "expected_schema_version": 28,
                "source": "web_ui"
            }]
        }))
        .expect("json"),
    )
    .expect("write workspaces.json");

    let rs_home_sym = tmp.path().join("rs-home-with-sym-ws");
    fs::create_dir_all(rs_home_sym.join("workspaces")).expect("mkdir rs_home_sym workspaces");
    let decoy_dir = tmp.path().join("decoy-target");
    fs::create_dir_all(&decoy_dir).expect("mkdir decoy");
    symlink(&decoy_dir, rs_home_sym.join("workspaces").join(&ghost_key))
        .expect("symlink target ws dir");

    let (ok_tgt_sym, tgt_sym_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home_sym)],
        &[
            "import",
            "--source",
            unmounted_home.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(ok_tgt_sym);
    assert_eq!(
        tgt_sym_json["data"]["projects"][0]["status"],
        json!("blocked")
    );
    assert!(
        tgt_sym_json["data"]["diagnostics"]
            .as_array()
            .expect("diags")
            .iter()
            .any(|d| d["code"].as_str() == Some("unsafe_target_path"))
    );

    // 5. Symlinked target `<state_dir>/prds` on standalone PRD (home layout!) -> `unsafe_target_path` + `blocked`.
    let prd_file = tmp.path().join("standalone.md");
    fs::write(&prd_file, valid_sample_prd("Symlink Prds Target")).expect("write prd");
    let home_prd_target_repo = tmp.path().join("home-prd-target-repo");
    fs::create_dir_all(&home_prd_target_repo).expect("mkdir home_prd_target_repo");
    let home_prd_canon = fs::canonicalize(&home_prd_target_repo).expect("canon repo");
    let home_prd_key = workspace_key_for_root(&home_prd_canon);
    let rs_home_sym_prds = tmp.path().join("rs-home-sym-prds");
    let target_st_dir = rs_home_sym_prds
        .join("workspaces")
        .join(&home_prd_key)
        .join(ANVIL_STATE_DIRNAME);
    fs::create_dir_all(&target_st_dir).expect("mkdir target_st_dir");
    let outside_prds = tmp.path().join("outside-prds");
    fs::create_dir_all(&outside_prds).expect("mkdir outside-prds");
    symlink(&outside_prds, target_st_dir.join("prds")).expect("symlink prds");

    let (ok_prd_sym, prd_sym_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home_sym_prds)],
        &[
            "import",
            "--target-root",
            home_prd_canon.to_str().expect("utf8"),
            "--source",
            prd_file.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(ok_prd_sym);
    assert_eq!(
        prd_sym_json["data"]["standalone_prds"][0]["status"],
        json!("blocked")
    );
    assert!(
        prd_sym_json["data"]["diagnostics"]
            .as_array()
            .expect("diags")
            .iter()
            .any(|d| d["code"].as_str() == Some("unsafe_target_path"))
    );

    // 6. Direct `--state-dir` maps project-scoped `config.yaml` to `<direct_state_dir>/config.yaml`.
    let proj_cfg_repo = tmp.path().join("proj-direct-cfg");
    let proj_cfg_state = proj_cfg_repo.join(LEGACY_ANVIL_STATE_DIRNAME);
    fs::create_dir_all(&proj_cfg_state).expect("mkdir proj_cfg_state");
    write_synthetic_sqlite_db(&proj_cfg_state.join("state.db"), 28);
    fs::write(
        proj_cfg_state.join("config.yaml"),
        "default_lease_secs: 3600\n",
    )
    .expect("write config.yaml");
    let direct_dest = tmp.path().join("explicit-rust-dest");

    let (ok_direct_cfg, direct_cfg_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            direct_dest.to_str().expect("utf8"),
            "--source",
            proj_cfg_repo.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(ok_direct_cfg);
    assert_eq!(
        direct_cfg_json["data"]["configs"][0]["target_path"].as_str(),
        Some(direct_dest.join("config.yaml").to_str().expect("utf8"))
    );
    assert!(!direct_dest.exists());
}
