#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! TDD integration tests for `v0.4-containerized-anvil:T007`:
//! Explicit `anvil-rs import --source` inventory, pinned format detection,
//! linked-worktree deduplication, conflict reporting, config non-disclosure,
//! and strict zero-write preview guarantees.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use anvil_core::{
    ActorId, BundleReviewPolicy, ClaimId, EvidenceGatePolicy, PrdId, PrdStatus, ProjectId, TaskId,
    TaskStatus, Timestamp, VerificationContract, parse_prd, sha256_hex,
};
use anvil_store::{
    ANVIL_STATE_DIRNAME, ClaimBundleInput, ClaimIdentity, ClaimTaskInput, CreateBundleInput,
    CreateTaskInput, LEGACY_ANVIL_STATE_DIRNAME, ParsedPrdSyncMetadata, ReadOnlyStore,
    SNAPSHOT_DB_FILENAME, SNAPSHOT_EVENTS_FILENAME, SNAPSHOT_MANIFEST_FILENAME, Store,
    workspace_key_for_root,
};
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

/// Build a synthetic 4096-byte valid empty SQLite 3 database file (0 tables) stamped with
/// `PRAGMA user_version = ver` without opening SQLite or creating `-shm`/`-wal` sidecars.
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
    // Database size in pages = 1 (bytes 28..32) and UTF-8 encoding = 1 (bytes 56..60).
    page[28..32].copy_from_slice(&1u32.to_be_bytes());
    page[56..60].copy_from_slice(&1u32.to_be_bytes());
    page[60..64].copy_from_slice(&user_version.to_be_bytes());
    // Valid empty leaf table B-tree header for `sqlite_master` starting at offset 100.
    page[100] = 0x0d;
    page[105..107].copy_from_slice(&4096u16.to_be_bytes());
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
    assert_eq!(data["apply_enabled"], json!(true));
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

#[test]
fn import_config_transform_web_only_cli_only_separate_files_and_idempotent_noop() {
    let tmp = TempDir::new().expect("tempdir");
    let user_home = tmp.path().join("user-home");
    fs::create_dir_all(&user_home).expect("mkdir user_home");

    // 1. Web-only legacy `config.yaml` -> converts ONLY into `$ANVIL_RS_HOME/web-settings.yaml`
    //    (leaving `config.yaml` untouched, preserving source bytes, idempotent on second run).
    let legacy_web_dir = tmp.path().join("legacy-web-only");
    fs::create_dir_all(&legacy_web_dir).expect("mkdir legacy_web_dir");
    let web_only_cfg = legacy_web_dir.join("config.yaml");
    fs::write(
        &web_only_cfg,
        "llm_provider: anthropic\nauto_expand: true\ndefault_actor: ops-bot\ncustom_api_key_env: ANVIL_T017_UNSET_WEB_KEY\n",
    )
    .expect("write web-only config.yaml");
    let before_web_sha = sha256_hex(&fs::read(&web_only_cfg).expect("read web-only"));
    let rs_home_a = tmp.path().join("rs-home-web-only");

    let (ok_w1, w1_json, w1_out, w1_err) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home_a)],
        &[
            "import",
            "--source",
            web_only_cfg.to_str().expect("utf8"),
            "--apply",
            "--json",
        ],
    );
    assert!(ok_w1, "web-only config apply failed: {w1_out} / {w1_err}");
    assert_eq!(w1_json["data"]["mode"], json!("apply"));
    assert_eq!(w1_json["data"]["wrote_any_files"], json!(true));
    assert_eq!(w1_json["data"]["all_noop"], json!(false));
    assert_eq!(
        w1_json["data"]["config_conversions"][0]["outcome"],
        json!("written")
    );
    assert!(
        rs_home_a.join("web-settings.yaml").is_file(),
        "web-only config.yaml must write web-settings.yaml"
    );
    assert!(
        !rs_home_a.join("config.yaml").exists(),
        "web-only config.yaml must not create CLI config.yaml"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(rs_home_a.join("web-settings.yaml"))
            .expect("stat web-settings.yaml")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "web-settings.yaml must be mode 0600");
    }
    assert!(
        w1_json["data"]["unresolved_secret_setup"]
            .as_array()
            .expect("unresolved_secret_setup")
            .iter()
            .any(
                |s| s["env_var"].as_str() == Some("ANVIL_T017_UNSET_WEB_KEY")
                    && s["resolved"] == json!(false)
            ),
        "unresolved custom_api_key_env must be reported: {w1_json:#?}"
    );
    assert_eq!(
        before_web_sha,
        sha256_hex(&fs::read(&web_only_cfg).expect("read web-only after")),
        "source config.yaml bytes must be preserved"
    );

    // Second identical conversion MUST be an idempotent no-op!
    let dest_sha_before =
        sha256_hex(&fs::read(rs_home_a.join("web-settings.yaml")).expect("read dest web-settings"));
    let (ok_w2, w2_json, w2_out, w2_err) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home_a)],
        &[
            "import",
            "--source",
            web_only_cfg.to_str().expect("utf8"),
            "--apply",
            "--json",
        ],
    );
    assert!(
        ok_w2,
        "second identical conversion failed: {w2_out} / {w2_err}"
    );
    assert_eq!(w2_json["data"]["wrote_any_files"], json!(false));
    assert_eq!(w2_json["data"]["all_noop"], json!(true));
    assert_eq!(
        w2_json["data"]["config_conversions"][0]["outcome"],
        json!("unchanged")
    );
    assert_eq!(
        dest_sha_before,
        sha256_hex(&fs::read(rs_home_a.join("web-settings.yaml")).expect("read dest after noop"))
    );

    // 2. CLI-only `config.yaml` with declared path references (`keys_dir` in legacy `.anvil`,
    //    `trust_list_path` remapped via `--map-path`) and `api_key_env` reference.
    let legacy_cli_dir = tmp.path().join("legacy-cli-only");
    fs::create_dir_all(&legacy_cli_dir).expect("mkdir legacy_cli_dir");
    let cli_only_cfg = legacy_cli_dir.join("config.yaml");
    let remapped_trust_target = tmp.path().join("rust-trust");
    fs::write(
        &cli_only_cfg,
        "default_lease_secs: 7200\n\
         worktree_isolation: require\n\
         merge_check: strict\n\
         keys_dir: /host/old/.anvil/keys\n\
         trust_list_path: /host/trust/trusted-keys.json\n\
         api_key_env: ANVIL_T017_UNSET_CLI_KEY\n",
    )
    .expect("write cli-only config.yaml");
    let before_cli_sha = sha256_hex(&fs::read(&cli_only_cfg).expect("read cli-only"));
    let rs_home_b = tmp.path().join("rs-home-cli-only");
    let map_trust = format!("/host/trust={}", remapped_trust_target.display());

    let (ok_c1, c1_json, c1_out, c1_err) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home_b)],
        &[
            "import",
            "--source",
            cli_only_cfg.to_str().expect("utf8"),
            "--map-path",
            &map_trust,
            "--apply",
            "--json",
        ],
    );
    assert!(ok_c1, "cli-only config apply failed: {c1_out} / {c1_err}");
    assert!(rs_home_b.join("config.yaml").is_file());
    assert!(!rs_home_b.join("web-settings.yaml").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(rs_home_b.join("config.yaml"))
            .expect("stat config.yaml")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "config.yaml must be mode 0600");
    }
    let converted_cli_text =
        fs::read_to_string(rs_home_b.join("config.yaml")).expect("read converted config.yaml");
    assert!(
        !converted_cli_text.contains(".anvil"),
        "converted Rust config.yaml must strip legacy `.anvil` keys_dir: {converted_cli_text}"
    );
    assert!(
        converted_cli_text.contains(
            &remapped_trust_target
                .join("trusted-keys.json")
                .display()
                .to_string()
        ),
        "trust_list_path must be remapped via --map-path: {converted_cli_text}"
    );
    assert!(
        c1_json["data"]["remapped_references"]
            .as_array()
            .expect("remapped_references")
            .iter()
            .any(|r| r["field"] == json!("keys_dir")
                && r["status"] == json!("stripped_legacy_reference")),
        "keys_dir strip must be recorded: {c1_json:#?}"
    );
    assert!(
        c1_json["data"]["unresolved_secret_setup"]
            .as_array()
            .expect("unresolved")
            .iter()
            .any(|s| s["env_var"] == json!("ANVIL_T017_UNSET_CLI_KEY")),
        "unset api_key_env must require explicit setup: {c1_json:#?}"
    );
    assert_eq!(
        before_cli_sha,
        sha256_hex(&fs::read(&cli_only_cfg).expect("read cli-only after"))
    );

    // Verify converted Rust `config.yaml` works cleanly with `anvil-rs init`, `status`, and `doctor`!
    let verify_repo = tmp.path().join("verify-cli-cfg-repo");
    fs::create_dir_all(&verify_repo).expect("mkdir verify_repo");
    let (ok_init, _, io, ie) = run_cli_with_env(
        Some(&verify_repo),
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home_b)],
        &["init", "--name", "Verify Cfg", "--json"],
    );
    assert!(
        ok_init,
        "init with converted config.yaml failed: {io} / {ie}"
    );
    let (ok_st, _, so, se) = run_cli_with_env(
        Some(&verify_repo),
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home_b)],
        &["status", "--json"],
    );
    assert!(
        ok_st,
        "status with converted config.yaml failed: {so} / {se}"
    );
    let (ok_doc, _, do_, de) = run_cli_with_env(
        Some(&verify_repo),
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home_b)],
        &["doctor", "--json"],
    );
    assert!(
        ok_doc,
        "doctor with converted config.yaml failed: {do_} / {de}"
    );

    // Second identical CLI conversion -> no-op!
    let (ok_c2, c2_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home_b)],
        &[
            "import",
            "--source",
            cli_only_cfg.to_str().expect("utf8"),
            "--map-path",
            &map_trust,
            "--apply",
            "--json",
        ],
    );
    assert!(ok_c2);
    assert_eq!(c2_json["data"]["all_noop"], json!(true));
    assert_eq!(c2_json["data"]["wrote_any_files"], json!(false));

    // 3. Legacy home with BOTH valid separate YAML files + `web/config.json` (`anvil.web.config.v1`)
    //    + sensitive files (`.env`, `keys/ed25519.pem`, `account.json`) that MUST NOT be copied.
    let legacy_home = tmp.path().join("legacy-home-full-cfg");
    fs::create_dir_all(legacy_home.join("web")).expect("mkdir web");
    fs::create_dir_all(legacy_home.join("workspaces")).expect("mkdir workspaces");
    fs::create_dir_all(legacy_home.join("keys")).expect("mkdir keys");
    let container_ws = tmp.path().join("container-ws");
    let (svc_main, svc_wt) = init_git_repo_with_linked_worktree(&container_ws, "app-svc");

    fs::write(
        legacy_home.join("config.yaml"),
        "default_lease_secs: 10800\nstate_layout: home\n",
    )
    .expect("write home cli config.yaml");
    fs::write(
        legacy_home.join("web-settings.yaml"),
        "default_actor: web-ops\nauto_expand: false\n",
    )
    .expect("write home web-settings.yaml");
    fs::write(
        legacy_home.join("web").join("config.json"),
        serde_json::to_string_pretty(&json!({
            "schema_id": "anvil.web.config.v1",
            "port": 8791,
            "allowed_https_origins": ["https://anvil.example.test"],
            "remote_hosts": [
                {
                    "id": "node-b",
                    "label": "Node B",
                    "base_url": "https://node-b.example.test:8780"
                }
            ],
            "repositories": [
                {
                    "id": "111111111111111111111111",
                    "label": "App Svc",
                    "root": "/host/ws/app-svc",
                    "project_id": "app-svc",
                    "expected_schema_version": 28
                },
                {
                    "id": "222222222222222222222222",
                    "label": "App Svc Worktree",
                    "root": "/host/ws/app-svc-wt1",
                    "project_id": "app-svc",
                    "expected_schema_version": 28
                }
            ]
        }))
        .expect("json"),
    )
    .expect("write web/config.json");
    fs::write(legacy_home.join(".env"), "TOP_SECRET=DO_NOT_COPY\n").expect("write .env");
    fs::write(legacy_home.join("account.json"), "{\"session\":\"nope\"}\n")
        .expect("write account.json");
    fs::write(
        legacy_home.join("keys").join("ed25519.pem"),
        "PRIVATE_KEY_DO_NOT_COPY\n",
    )
    .expect("write pem");

    let before_home_tree = snapshot_tree_hashes(&legacy_home);
    let rs_home_c = tmp.path().join("rs-home-separate");
    let map_ws = format!(
        "/host/ws={}",
        fs::canonicalize(&container_ws).expect("canon ws").display()
    );

    let (ok_sep, sep_json, sep_out, sep_err) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home_c)],
        &[
            "import",
            "--source",
            legacy_home.to_str().expect("utf8"),
            "--map-path",
            &map_ws,
            "--config-only",
            "--apply",
            "--json",
        ],
    );
    assert!(
        ok_sep,
        "separate config apply failed: {sep_out} / {sep_err}"
    );
    assert_eq!(sep_json["data"]["summary"]["written_count"], json!(3));
    assert!(rs_home_c.join("config.yaml").is_file());
    assert!(rs_home_c.join("web-settings.yaml").is_file());
    assert!(rs_home_c.join("serve-catalog.json").is_file());
    assert!(!rs_home_c.join(".env").exists());
    assert!(!rs_home_c.join("account.json").exists());
    assert!(!rs_home_c.join("keys").exists());
    assert!(!sep_out.contains("DO_NOT_COPY") && !sep_err.contains("DO_NOT_COPY"));

    // Verify converted serve-catalog.json v2 has remapped repo_root, `.anvil-rs` state_dir,
    // deduplicated worktree (1 repo, not 2!), and mapped remote_hosts[].url!
    let cat_val: Value = serde_json::from_str(
        &fs::read_to_string(rs_home_c.join("serve-catalog.json")).expect("read serve-catalog"),
    )
    .expect("parse serve-catalog");
    assert_eq!(cat_val["schema_version"], json!(2));
    assert_eq!(cat_val["port"], json!(8791));
    assert_eq!(
        cat_val["remote_hosts"][0]["url"],
        json!("https://node-b.example.test:8780")
    );
    let cat_repos = cat_val["repositories"].as_array().expect("repos");
    assert_eq!(
        cat_repos.len(),
        1,
        "linked worktree in web/config.json must deduplicate into 1 catalog repo: {cat_repos:#?}"
    );
    assert_eq!(
        cat_repos[0]["repo_root"].as_str(),
        Some(svc_main.to_str().expect("utf8"))
    );
    assert!(
        cat_repos[0]["state_dir"]
            .as_str()
            .is_some_and(|s| s.ends_with(".anvil-rs") && !s.contains("/.anvil/")),
        "catalog state_dir must target isolated `.anvil-rs`: {cat_repos:#?}"
    );
    let _ = svc_wt;

    // Source legacy home is byte-exact unchanged!
    assert_eq!(before_home_tree, snapshot_tree_hashes(&legacy_home));

    // Re-running `--config-only --apply` is a 100% no-op!
    let (ok_sep2, sep2_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home_c)],
        &[
            "import",
            "--source",
            legacy_home.to_str().expect("utf8"),
            "--map-path",
            &map_ws,
            "--config-only",
            "--apply",
            "--json",
        ],
    );
    assert!(ok_sep2);
    assert_eq!(sep2_json["data"]["all_noop"], json!(true));
    assert_eq!(sep2_json["data"]["summary"]["unchanged_count"], json!(3));
}

#[test]
fn import_config_transform_conflicts_replace_backup_mixed_unknown_secret_and_malformed_fail_closed()
{
    let tmp = TempDir::new().expect("tempdir");
    let user_home = tmp.path().join("user-home");
    fs::create_dir_all(&user_home).expect("mkdir user_home");

    // 1. Conflicting values: two sources mapping to `web-settings.yaml` with different values!
    let conflict_home = tmp.path().join("conflict-home");
    fs::create_dir_all(&conflict_home).expect("mkdir conflict_home");
    let c_web1 = conflict_home.join("config.yaml");
    let c_web2 = conflict_home.join("web-settings.yaml");
    fs::write(&c_web1, "default_actor: actor-a\n").expect("write c_web1");
    fs::write(&c_web2, "default_actor: actor-b\n").expect("write c_web2");
    let rs_conflict = tmp.path().join("rs-conflict");

    let (ok_conf, conf_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_conflict)],
        &[
            "import",
            "--source",
            c_web1.to_str().expect("utf8"),
            "--source",
            c_web2.to_str().expect("utf8"),
            "--apply",
            "--json",
        ],
    );
    assert!(!ok_conf, "conflicting config sources must fail closed");
    assert_eq!(conf_json["ok"], json!(false));
    assert!(!rs_conflict.exists(), "failed apply must create zero files");

    // 2. Existing destination with DIFFERENT values: refused without `--replace`,
    //    backed up & replaced with `--replace --apply`.
    let rs_replace = tmp.path().join("rs-replace");
    let (ok_init_w, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_replace)],
        &[
            "import",
            "--source",
            c_web1.to_str().expect("utf8"),
            "--apply",
            "--json",
        ],
    );
    assert!(ok_init_w);
    let prev_bytes = fs::read(rs_replace.join("web-settings.yaml")).expect("read prev");
    let prev_sha = sha256_hex(&prev_bytes);

    // Without `--replace`: MUST fail non-zero and leave previous destination untouched!
    let (ok_no_rep, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_replace)],
        &[
            "import",
            "--source",
            c_web2.to_str().expect("utf8"),
            "--apply",
            "--json",
        ],
    );
    assert!(
        !ok_no_rep,
        "differing destination without --replace must fail"
    );
    assert_eq!(
        prev_sha,
        sha256_hex(&fs::read(rs_replace.join("web-settings.yaml")).expect("read still prev"))
    );

    // With `--replace --apply`: backs up previous file byte-for-byte and replaces atomically!
    let (ok_rep, rep_json, rep_out, rep_err) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_replace)],
        &[
            "import",
            "--source",
            c_web2.to_str().expect("utf8"),
            "--replace",
            "--apply",
            "--json",
        ],
    );
    assert!(ok_rep, "--replace --apply failed: {rep_out} / {rep_err}");
    assert_eq!(
        rep_json["data"]["config_conversions"][0]["outcome"],
        json!("replaced")
    );
    let backup_path = PathBuf::from(
        rep_json["data"]["config_conversions"][0]["backup_path"]
            .as_str()
            .expect("backup_path"),
    );
    assert!(backup_path.is_file(), "backup file must exist");
    assert_eq!(
        prev_sha,
        sha256_hex(&fs::read(&backup_path).expect("read backup")),
        "backup must preserve previous destination bytes exactly"
    );
    let replaced_text =
        fs::read_to_string(rs_replace.join("web-settings.yaml")).expect("read replaced");
    assert!(replaced_text.contains("actor-b"));

    // 3. Mixed CLI+Web, ambiguous overlapping key, unknown schema, literal secret, malformed YAML,
    //    and direct sensitive `.env` MUST ALL exit non-zero with ZERO destination files written
    //    and ZERO secret/content leakage!
    let secret_lit = "sk-ant-api03-T017-FORBIDDEN-SECRET-LITERAL-999999";
    let cases: [(&str, &str); 6] = [
        (
            "mixed.yaml",
            "default_lease_secs: 3600\ndefault_actor: mixed-actor\n",
        ),
        ("ambiguous.yaml", "auto_expand_threshold: 4\n"),
        ("unknown.yaml", "totally_unknown_key: 123\n"),
        ("secret.yaml", &format!("default_actor: \"{secret_lit}\"\n")),
        ("malformed.yaml", "default_lease_secs: [unclosed\n"),
        ("anchor-bomb.yaml", "a: &a [1, 2]\nb: *a\n"),
    ];
    for (fname, body) in cases {
        let case_dir = tmp.path().join(format!("case-{fname}"));
        let rs_case = tmp.path().join(format!("rs-{fname}"));
        fs::create_dir_all(&case_dir).expect("mkdir case");
        let fpath = case_dir.join(fname);
        fs::write(&fpath, body).expect("write case");
        let before_src_sha = sha256_hex(&fs::read(&fpath).expect("read case"));

        let (ok, json_out, stdout, stderr) = run_cli_with_env(
            None,
            &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_case)],
            &[
                "import",
                "--source",
                fpath.to_str().expect("utf8"),
                "--apply",
                "--json",
            ],
        );
        assert!(
            !ok,
            "invalid config case `{fname}` must fail non-zero: {stdout} / {stderr}"
        );
        assert_eq!(json_out["ok"], json!(false));
        assert!(
            !rs_case.exists(),
            "failed case `{fname}` must not create destination home"
        );
        assert!(
            !stdout.contains(secret_lit) && !stderr.contains(secret_lit),
            "case `{fname}` leaked secret literal!"
        );
        assert_eq!(
            before_src_sha,
            sha256_hex(&fs::read(&fpath).expect("read case after"))
        );
    }

    // 4. All-or-nothing atomicity: valid CLI config + malformed Web config in one `--apply` -> ZERO files written!
    let atomic_dir = tmp.path().join("atomic-all-or-nothing");
    let rs_atomic = tmp.path().join("rs-atomic");
    fs::create_dir_all(&atomic_dir).expect("mkdir atomic");
    let good_cli = atomic_dir.join("config.yaml");
    let bad_web = atomic_dir.join("web-settings.yaml");
    fs::write(&good_cli, "default_lease_secs: 3600\n").expect("write good_cli");
    fs::write(&bad_web, "unknown_bad_key: true\n").expect("write bad_web");
    let (ok_atom, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_atomic)],
        &[
            "import",
            "--source",
            good_cli.to_str().expect("utf8"),
            "--source",
            bad_web.to_str().expect("utf8"),
            "--apply",
            "--json",
        ],
    );
    assert!(
        !ok_atom,
        "partial invalid config batch must fail atomically"
    );
    assert!(
        !rs_atomic.exists(),
        "atomic failure must write zero destination files"
    );

    // 5. Direct `.env` file with `--apply` is refused and never copied!
    let env_file = tmp.path().join(".env");
    let rs_env = tmp.path().join("rs-env");
    fs::write(&env_file, "API_TOKEN=NEVER_COPY\n").expect("write .env");
    let (ok_env, _, env_out, env_err) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_env)],
        &[
            "import",
            "--source",
            env_file.to_str().expect("utf8"),
            "--apply",
            "--json",
        ],
    );
    assert!(!ok_env);
    assert!(!rs_env.exists());
    assert!(!env_out.contains("NEVER_COPY") && !env_err.contains("NEVER_COPY"));

    // 6. Secret-bearing JSON config (`web/config.json` & `serve-catalog.json`) MUST fail closed
    //    on `--apply` even when paired with a valid sibling CLI `config.yaml` (all-or-nothing!).
    let json_sec_home = tmp.path().join("json-secret-home");
    let rs_json_sec = tmp.path().join("rs-json-secret");
    fs::create_dir_all(json_sec_home.join("web")).expect("mkdir web");
    fs::write(
        json_sec_home.join("config.yaml"),
        "default_lease_secs: 3600\n",
    )
    .expect("write sibling valid config.yaml");
    fs::write(
        json_sec_home.join("web").join("config.json"),
        serde_json::to_string_pretty(&json!({
            "schema_id": "anvil.web.config.v1",
            "port": 8780,
            "remote_hosts": [{
                "id": "bad-node",
                "label": secret_lit,
                "base_url": "https://node.example.test:8780"
            }]
        }))
        .expect("json"),
    )
    .expect("write secret web/config.json");

    let (ok_jsec, jsec_json, jsec_out, jsec_err) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_json_sec)],
        &[
            "import",
            "--source",
            json_sec_home.to_str().expect("utf8"),
            "--config-only",
            "--apply",
            "--json",
        ],
    );
    assert!(
        !ok_jsec,
        "secret-bearing web/config.json must fail closed on --apply: {jsec_out} / {jsec_err}"
    );
    assert_eq!(jsec_json["ok"], json!(false));
    assert!(
        !rs_json_sec.exists(),
        "secret-bearing JSON config must abort sibling config.yaml write atomically"
    );
    assert!(!jsec_out.contains(secret_lit) && !jsec_err.contains(secret_lit));

    // 7. Pre-validated `StoredGlobalSettings` invariant violation (`score_ceiling: 99`, forbidden
    //    `llm_model` prefix, non-HTTPS `custom_base_url`) MUST abort multi-file `--apply` BEFORE
    //    writing sibling valid `config.yaml`!
    for (label, bad_web_body) in [
        ("bad-ceiling", "score_ceiling: 99\n"),
        (
            "bad-model-prefix",
            "llm_model: \"https://evil.example.test/m\"\n",
        ),
        (
            "bad-http-url",
            "custom_base_url: \"http://remote.example.test:8080\"\n",
        ),
        ("lowercase-env", "custom_api_key_env: \"lowercase_key\"\n"),
    ] {
        let inv_dir = tmp.path().join(format!("inv-{label}"));
        let rs_inv = tmp.path().join(format!("rs-inv-{label}"));
        fs::create_dir_all(&inv_dir).expect("mkdir inv_dir");
        let valid_cli = inv_dir.join("config.yaml");
        let invalid_web = inv_dir.join("web-settings.yaml");
        fs::write(&valid_cli, "default_lease_secs: 3600\n").expect("write valid_cli");
        fs::write(&invalid_web, bad_web_body).expect("write invalid_web");

        let (ok_inv, inv_json, inv_out, inv_err) = run_cli_with_env(
            None,
            &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_inv)],
            &[
                "import",
                "--source",
                valid_cli.to_str().expect("utf8"),
                "--source",
                invalid_web.to_str().expect("utf8"),
                "--apply",
                "--json",
            ],
        );
        assert!(
            !ok_inv,
            "invalid web settings `{label}` must fail closed before writing sibling config.yaml: {inv_out} / {inv_err}"
        );
        assert_eq!(inv_json["ok"], json!(false));
        assert!(
            !rs_inv.exists(),
            "all-or-nothing batch `{label}` must write zero destination files"
        );
    }

    // 8. Semantic CLI invariant failure (`default_lease_secs: 0`) must also fail in staging
    //    before writing sibling valid `web-settings.yaml`!
    let bad_cli_dir = tmp.path().join("inv-bad-cli");
    let rs_bad_cli = tmp.path().join("rs-inv-bad-cli");
    fs::create_dir_all(&bad_cli_dir).expect("mkdir bad_cli_dir");
    fs::write(bad_cli_dir.join("config.yaml"), "default_lease_secs: 0\n").expect("write bad cli");
    fs::write(
        bad_cli_dir.join("web-settings.yaml"),
        "default_actor: valid-actor\n",
    )
    .expect("write valid web");
    let (ok_bcli, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_bad_cli)],
        &[
            "import",
            "--source",
            bad_cli_dir.join("config.yaml").to_str().expect("utf8"),
            "--source",
            bad_cli_dir
                .join("web-settings.yaml")
                .to_str()
                .expect("utf8"),
            "--apply",
            "--json",
        ],
    );
    assert!(!ok_bcli, "default_lease_secs=0 must fail pre-write staging");
    assert!(!rs_bad_cli.exists());

    // 9. Direct state directory with `--config-only --state-dir --apply` converts `<state_dir>/config.yaml`
    //    (including empty nested `evidence_gate: {}` round-trip!).
    let direct_src = tmp.path().join("direct-state-src");
    let direct_dst = tmp.path().join("direct-state-dst");
    fs::create_dir_all(&direct_src).expect("mkdir direct_src");
    write_synthetic_sqlite_db(&direct_src.join("state.db"), 28);
    fs::write(
        direct_src.join("config.yaml"),
        "default_lease_secs: 3600\nevidence_gate: {}\n",
    )
    .expect("write direct config.yaml");
    let (ok_ds, ds_json, ds_out, ds_err) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_bad_cli)],
        &[
            "import",
            "--state-dir",
            direct_dst.to_str().expect("utf8"),
            "--source",
            direct_src.to_str().expect("utf8"),
            "--config-only",
            "--apply",
            "--json",
        ],
    );
    assert!(
        ok_ds,
        "direct state --config-only --apply failed: {ds_out} / {ds_err}"
    );
    assert_eq!(ds_json["data"]["summary"]["written_count"], json!(1));
    assert!(direct_dst.join("config.yaml").is_file());
}

fn sample_t018_prd_markdown(title: &str) -> String {
    format!(
        "# {title}\n\n\
## Summary\n\n\
Stage native Rust checkpoints and standalone PRDs safely.\n\n\
## Goals\n\n\
- Preserve native event hashes and source PRD digests.\n\n\
## Requirements\n\n\
- R001: Preserve native event hashes and source PRD digests.\n\
- R002: Reject active claims and unsafe overlap before apply.\n\n\
## Features\n\n\
### F001: Native Rust import staging\n\n\
Stage checkpoints and PRDs into an unactivated directory.\n\n\
**Requirements:** R001, R002\n\n\
## Tasks\n\n\
### T001: Verify staged snapshot\n\n\
**Feature:** F001\n\
**Priority:** high\n\
**Likely files:** src/lib.rs\n\n\
Verify staged checkpoint digests and quiescence.\n\n\
**Acceptance criteria:**\n\n\
- When staging runs, then event and source digests match.\n\n\
**Verification:**\n\n\
- `cargo test --locked -p anvil-store`\n"
    )
}

fn build_native_rust_state_fixture(
    state_dir: &Path,
    prd_id_raw: &str,
    keep_active_claim: bool,
    keep_active_bundle_claim: bool,
) -> (Store, String) {
    let ts = Timestamp::parse_rfc3339_z("2026-12-10T01:00:00Z").expect("ts");
    let actor = ActorId::new("fixture-builder").expect("actor");
    let project_id = ProjectId::new("native-demo").expect("project_id");
    let store = Store::init(
        state_dir,
        project_id,
        "Native Demo".to_owned(),
        actor.clone(),
        ts,
        EvidenceGatePolicy::default(),
    )
    .expect("init native rust store");

    let prd_md = sample_t018_prd_markdown("Native Demo PRD");
    let parsed = parse_prd(&prd_md).expect("parse sample prd");
    let prd_id = PrdId::new(prd_id_raw).expect("prd_id");
    store
        .sync_prd_bytes(
            prd_id.clone(),
            prd_md.as_bytes(),
            ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
            actor.clone(),
            ts,
        )
        .expect("sync prd bytes");
    store
        .transition_prd(&prd_id, PrdStatus::Reviewed, None, None, actor.clone(), ts)
        .expect("review prd");
    let approval = anvil_core::ApprovalAuthority::HumanConfirmed {
        approver: actor.clone(),
        confirmed: true,
    };
    store
        .transition_prd(
            &prd_id,
            PrdStatus::Approved,
            None,
            Some(&approval),
            actor.clone(),
            ts,
        )
        .expect("approve prd");

    let task_id = TaskId::new("T001").expect("task_id");
    store
        .create_task(
            CreateTaskInput {
                task_id: task_id.clone(),
                prd_id: prd_id.clone(),
                title: "Verify staged snapshot".to_owned(),
                acceptance_criteria: vec!["Digest matches".to_owned()],
                verification_contract: VerificationContract {
                    required_commands: vec!["cargo test --locked -p anvil-store".to_owned()],
                    ..VerificationContract::default()
                },
                depends_on: Vec::new(),
                conflict_files: vec!["src/lib.rs".to_owned()],
                conflict_groups: Vec::new(),
            },
            actor.clone(),
            ts,
        )
        .expect("create task");

    store
        .transition_task(&task_id, TaskStatus::Reviewed, None, actor.clone(), ts)
        .expect("review task");
    store
        .transition_task(&task_id, TaskStatus::Ready, None, actor.clone(), ts)
        .expect("mark task ready");

    if keep_active_bundle_claim {
        store
            .create_bundle(CreateBundleInput {
                bundle_id: "B001".to_owned(),
                prd_id: prd_id.clone(),
                coordinator: actor.clone(),
                member_task_ids: vec![task_id.clone()],
                review_policy: BundleReviewPolicy::default(),
                replaces_bundle_id: None,
                actor: actor.clone(),
                now: ts,
            })
            .expect("create bundle");
        store
            .claim_bundle(ClaimBundleInput {
                bundle_id: "B001".to_owned(),
                bundle_claim_id: "BCLM-001".to_owned(),
                actor,
                lease_ttl_secs: 3600,
                max_claim_age_secs: 7200,
                identity: ClaimIdentity::default(),
                now: ts,
            })
            .expect("claim bundle");
    } else {
        let claim_id = ClaimId::new("CLM-0001").expect("claim_id");
        store
            .claim_task(ClaimTaskInput {
                task_id: task_id.clone(),
                claim_id: claim_id.clone(),
                holder: actor.clone(),
                lease_ttl_secs: 3600,
                max_claim_age_secs: 7200,
                identity: ClaimIdentity::default(),
                now: ts,
            })
            .expect("claim task");
        if !keep_active_claim {
            store
                .release_claim(&claim_id, "quiesce before staging", actor, ts)
                .expect("release claim");
        }
    }

    (store, prd_md)
}

#[test]
fn import_stage_native_snapshot_backup_and_prior_rust_state_preserves_hashes_and_leaves_source_and_dest_untouched()
 {
    let tmp = TempDir::new().expect("tempdir");
    let user_home = tmp.path().join("home");
    let rs_home = tmp.path().join("anvil-rs-home");
    let repo = tmp.path().join("demo-repo");
    fs::create_dir_all(&user_home).expect("mkdir home");
    fs::create_dir_all(&repo).expect("mkdir repo");

    // 1. Build a quiescent prior native Rust `.anvil` state inside `<repo>/.anvil`
    //    (with a released historical claim and managed PRD file).
    let legacy_rust_dir = repo.join(LEGACY_ANVIL_STATE_DIRNAME);
    let (store, prd_md) =
        build_native_rust_state_fixture(&legacy_rust_dir, "PRD-alpha", false, false);
    let orig_snapshot = store.canonical_snapshot().expect("orig snapshot");
    let orig_events_sha =
        sha256_hex(&fs::read(legacy_rust_dir.join("events.jsonl")).expect("read events"));
    let orig_prd_sha = sha256_hex(prd_md.as_bytes());

    // 2. Create a verified online snapshot backup (standard output without `prds/`).
    let backup_dir = tmp.path().join("backup-v1");
    let backup_ts = Timestamp::parse_rfc3339_z("2026-12-10T02:00:00Z").expect("ts");
    let backup_report = store
        .create_online_snapshot_backup(&backup_dir, backup_ts)
        .expect("create online snapshot backup");
    assert_eq!(backup_report.manifest.events_sha256, orig_events_sha);
    assert_eq!(
        backup_report.manifest.state_sha256,
        orig_snapshot.state_sha256
    );

    // Also create a backup copy that bundles matching `prds/PRD-alpha.md`.
    let backup_with_prds = tmp.path().join("backup-v1-with-prds");
    fs::create_dir_all(backup_with_prds.join("prds")).expect("mkdir backup prds");
    for name in [
        SNAPSHOT_DB_FILENAME,
        SNAPSHOT_EVENTS_FILENAME,
        SNAPSHOT_MANIFEST_FILENAME,
    ] {
        fs::copy(backup_dir.join(name), backup_with_prds.join(name)).expect("copy backup file");
    }
    fs::write(
        backup_with_prds.join("prds").join("PRD-alpha.md"),
        prd_md.as_bytes(),
    )
    .expect("write backup prd");

    let canonical_repo = fs::canonicalize(&repo).expect("canon repo");
    let expected_dest = rs_home
        .join("workspaces")
        .join(workspace_key_for_root(&canonical_repo))
        .join(ANVIL_STATE_DIRNAME);

    let legacy_before = snapshot_tree_hashes(&legacy_rust_dir);
    let backup_before = snapshot_tree_hashes(&backup_dir);
    let backup_prds_before = snapshot_tree_hashes(&backup_with_prds);

    // 3. Stage the standard online snapshot backup (default auto stage dir under `$ANVIL_RS_HOME/.import-staging/`).
    let (ok_bak, bak_json, bak_out, bak_err) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--source",
            backup_dir.to_str().expect("utf8"),
            "--target-root",
            repo.to_str().expect("utf8"),
            "--stage",
            "--json",
        ],
    );
    assert!(
        ok_bak,
        "snapshot backup staging failed: {bak_out} / {bak_err}"
    );
    assert_eq!(bak_json["ok"], json!(true));
    assert_eq!(bak_json["data"]["mode"], json!("stage"));
    assert_eq!(bak_json["data"]["activated"], json!(false));
    assert_eq!(bak_json["data"]["wrote_final_destination"], json!(false));
    assert_eq!(bak_json["data"]["modified_source"], json!(false));
    assert_eq!(bak_json["data"]["active_claim_count"], json!(0));
    assert_eq!(bak_json["data"]["conflict_lock_count"], json!(0));
    assert_eq!(
        bak_json["data"]["summary"]["all_digests_matched"],
        json!(true)
    );

    let bak_item = &bak_json["data"]["staged_items"][0];
    assert_eq!(
        bak_item["detected_format"],
        json!("rust_snapshot_backup_v1")
    );
    assert_eq!(bak_item["events_sha256"], json!(orig_events_sha));
    assert_eq!(bak_item["source_events_sha256"], json!(orig_events_sha));
    assert_eq!(bak_item["events_digest_matched"], json!(true));
    assert_eq!(bak_item["state_sha256"], json!(orig_snapshot.state_sha256));
    assert_eq!(
        bak_item["source_state_sha256"],
        json!(orig_snapshot.state_sha256)
    );
    assert_eq!(bak_item["state_digest_matched"], json!(true));
    assert_eq!(bak_item["active_claim_count"], json!(0));
    assert_eq!(bak_item["prds"][0]["prd_id"], json!("PRD-alpha"));
    assert_eq!(bak_item["prds"][0]["source_sha256"], json!(orig_prd_sha));
    assert_eq!(bak_item["prds"][0]["source_file_staged"], json!(false));

    // Verify staged store is readable, replay-equivalent, and quiescent on disk.
    let staged_bak_state = PathBuf::from(bak_item["staged_state_dir"].as_str().expect("str"));
    let mut ro_bak = ReadOnlyStore::open(&staged_bak_state).expect("open staged backup store");
    let eq_bak = ro_bak
        .verify_replay_equivalence_readonly()
        .expect("replay equiv");
    assert!(eq_bak.matches);
    assert_eq!(eq_bak.replayed_state_sha256, orig_snapshot.state_sha256);
    assert_eq!(ro_bak.status().expect("status").active_claim_count, 0);

    // Neither source backup nor final destination changed!
    assert_eq!(backup_before, snapshot_tree_hashes(&backup_dir));
    assert!(
        !expected_dest.exists(),
        "final destination must not be created before apply"
    );

    // 4. Stage the snapshot backup WITH bundled `prds/` into an explicit `--stage-dir`.
    let explicit_stage_bak = tmp.path().join("stage-bak-prds");
    let (ok_bp, bp_json, bp_out, bp_err) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--source",
            backup_with_prds.to_str().expect("utf8"),
            "--target-root",
            repo.to_str().expect("utf8"),
            "--stage",
            "--stage-dir",
            explicit_stage_bak.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(
        ok_bp,
        "backup-with-prds staging failed: {bp_out} / {bp_err}"
    );
    let bp_item = &bp_json["data"]["staged_items"][0];
    assert_eq!(bp_item["prds"][0]["source_file_staged"], json!(true));
    assert_eq!(bp_item["prds"][0]["staged_sha256"], json!(orig_prd_sha));
    assert_eq!(bp_item["prds"][0]["digest_matched"], json!(true));
    assert_eq!(backup_prds_before, snapshot_tree_hashes(&backup_with_prds));
    assert!(!expected_dest.exists());

    // 5. Stage the prior native Rust `<repo>/.anvil` state directory directly via `--source <repo>`
    //    while an existing destination already holds a sentinel file — proving neither legacy state
    //    nor the existing final destination changes by a single byte!
    fs::create_dir_all(&expected_dest).expect("mkdir existing dest");
    fs::write(
        expected_dest.join("config.yaml"),
        "default_lease_secs: 1800\n",
    )
    .expect("write existing dest sentinel");
    let dest_before = snapshot_tree_hashes(&expected_dest);

    let explicit_stage_rust = tmp.path().join("stage-native-rust");
    let (ok_rs, rs_json, rs_out, rs_err) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--source",
            repo.to_str().expect("utf8"),
            "--stage",
            "--stage-dir",
            explicit_stage_rust.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(
        ok_rs,
        "prior native Rust staging failed: {rs_out} / {rs_err}"
    );
    assert_eq!(rs_json["data"]["activated"], json!(false));
    assert_eq!(rs_json["data"]["active_claim_count"], json!(0));
    let rs_item = &rs_json["data"]["staged_items"][0];
    assert_eq!(rs_item["detected_format"], json!("rust_v2_state"));
    assert_eq!(rs_item["events_sha256"], json!(orig_events_sha));
    assert_eq!(rs_item["source_events_sha256"], json!(orig_events_sha));
    assert_eq!(rs_item["events_digest_matched"], json!(true));
    assert_eq!(rs_item["state_sha256"], json!(orig_snapshot.state_sha256));
    assert_eq!(
        rs_item["source_state_sha256"],
        json!(orig_snapshot.state_sha256)
    );
    assert_eq!(rs_item["state_digest_matched"], json!(true));
    assert_eq!(rs_item["target_exists"], json!(true));
    assert_eq!(rs_item["requires_replace_on_apply"], json!(true));
    assert_eq!(rs_item["prds"][0]["prd_id"], json!("PRD-alpha"));
    assert_eq!(rs_item["prds"][0]["source_sha256"], json!(orig_prd_sha));
    assert_eq!(rs_item["prds"][0]["staged_sha256"], json!(orig_prd_sha));
    assert_eq!(rs_item["prds"][0]["source_file_staged"], json!(true));
    assert_eq!(rs_item["prds"][0]["digest_matched"], json!(true));

    // Verify staged manifest file permissions (`0600`) on Unix and staged PRD byte parity.
    let manifest_path = explicit_stage_rust.join("stage-manifest.json");
    assert!(manifest_path.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&manifest_path)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "stage-manifest.json must be 0600");
    }
    let staged_rust_dir = PathBuf::from(rs_item["staged_state_dir"].as_str().expect("str"));
    assert_eq!(
        sha256_hex(
            &fs::read(staged_rust_dir.join("prds").join("PRD-alpha.md")).expect("read staged prd")
        ),
        orig_prd_sha
    );
    assert_eq!(
        sha256_hex(&fs::read(staged_rust_dir.join("events.jsonl")).expect("read staged events")),
        orig_events_sha
    );

    // Byte-exact invariance of BOTH legacy `<repo>/.anvil` (zero `-shm`/`-wal`!) and existing final destination!
    assert_eq!(legacy_before, snapshot_tree_hashes(&legacy_rust_dir));
    assert_eq!(dest_before, snapshot_tree_hashes(&expected_dest));
}

#[test]
fn import_stage_standalone_prd_preserves_source_digest_and_leaves_source_and_dest_untouched() {
    let tmp = TempDir::new().expect("tempdir");
    let user_home = tmp.path().join("home");
    let rs_home = tmp.path().join("anvil-rs-home");
    let repo = tmp.path().join("prd-repo");
    fs::create_dir_all(&user_home).expect("mkdir home");
    fs::create_dir_all(&repo).expect("mkdir repo");

    let prd_path = tmp.path().join("standalone-spec.md");
    let prd_body = sample_t018_prd_markdown("Standalone Spec PRD");
    let expected_sha = sha256_hex(prd_body.as_bytes());
    fs::write(&prd_path, prd_body.as_bytes()).expect("write standalone prd");

    let canonical_repo = fs::canonicalize(&repo).expect("canon repo");
    let expected_dest = rs_home
        .join("workspaces")
        .join(workspace_key_for_root(&canonical_repo))
        .join(ANVIL_STATE_DIRNAME);

    let stage_dir = tmp.path().join("stage-standalone");
    let (ok, json_out, stdout, stderr) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--source",
            prd_path.to_str().expect("utf8"),
            "--target-root",
            repo.to_str().expect("utf8"),
            "--prd",
            "custom",
            "--stage",
            "--stage-dir",
            stage_dir.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(ok, "standalone PRD staging failed: {stdout} / {stderr}");
    assert_eq!(json_out["ok"], json!(true));
    assert_eq!(json_out["data"]["mode"], json!("stage"));
    assert_eq!(json_out["data"]["activated"], json!(false));
    assert_eq!(json_out["data"]["wrote_final_destination"], json!(false));
    assert_eq!(json_out["data"]["modified_source"], json!(false));
    assert_eq!(json_out["data"]["active_claim_count"], json!(0));
    assert_eq!(json_out["data"]["conflict_lock_count"], json!(0));
    assert_eq!(
        json_out["data"]["summary"]["standalone_prd_count"],
        json!(1)
    );
    assert_eq!(
        json_out["data"]["summary"]["all_digests_matched"],
        json!(true)
    );

    let item = &json_out["data"]["staged_items"][0];
    assert_eq!(item["detected_format"], json!("standalone_prd_markdown_v1"));
    assert_eq!(item["events_digest_matched"], json!(true));
    assert_eq!(item["state_digest_matched"], json!(true));
    assert_eq!(item["prds"][0]["prd_id"], json!("PRD-custom"));
    assert_eq!(item["prds"][0]["source_sha256"], json!(expected_sha));
    assert_eq!(item["prds"][0]["staged_sha256"], json!(expected_sha));
    assert_eq!(item["prds"][0]["source_file_staged"], json!(true));
    assert_eq!(item["prds"][0]["digest_matched"], json!(true));

    let staged_state = PathBuf::from(item["staged_state_dir"].as_str().expect("str"));
    let mut ro = ReadOnlyStore::open(&staged_state).expect("open staged prd store");
    let eq = ro
        .verify_replay_equivalence_readonly()
        .expect("replay equiv");
    assert!(eq.matches);
    let prds = ro.list_prds().expect("list prds");
    assert_eq!(prds.len(), 1);
    assert_eq!(prds[0].prd_id.as_str(), "PRD-custom");
    assert_eq!(prds[0].content_sha256, expected_sha);
    assert_eq!(ro.status().expect("status").active_claim_count, 0);
    assert_eq!(
        sha256_hex(
            &fs::read(staged_state.join("prds").join("PRD-custom.md")).expect("read staged prd")
        ),
        expected_sha
    );

    // Original PRD and final destination untouched!
    assert_eq!(
        sha256_hex(&fs::read(&prd_path).expect("read orig")),
        expected_sha
    );
    assert!(
        !expected_dest.exists(),
        "final destination must remain untouched before apply"
    );
}

#[test]
fn import_stage_rejects_active_claims_active_bundle_claims_and_unverifiable_source_claims() {
    let tmp = TempDir::new().expect("tempdir");
    let user_home = tmp.path().join("home");
    let rs_home = tmp.path().join("anvil-rs-home");
    fs::create_dir_all(&user_home).expect("mkdir home");

    // 1. Active task claim in prior native Rust `.anvil` state -> rejected + staging cleaned up!
    let repo_active = tmp.path().join("repo-active-claim");
    fs::create_dir_all(&repo_active).expect("mkdir repo_active");
    let legacy_active = repo_active.join(LEGACY_ANVIL_STATE_DIRNAME);
    let (active_store, _) =
        build_native_rust_state_fixture(&legacy_active, "PRD-alpha", true, false);
    let active_src_before = snapshot_tree_hashes(&legacy_active);
    let dest_active = tmp.path().join("dest-active");
    let stage_active = tmp.path().join("stage-active");

    let (ok_act, act_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest_active.to_str().expect("utf8"),
            "--source",
            legacy_active.to_str().expect("utf8"),
            "--stage",
            "--stage-dir",
            stage_active.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(!ok_act, "active source task claim must be rejected");
    assert_eq!(act_json["ok"], json!(false));
    assert!(
        act_json["error"]["details"]["codes"]
            .as_array()
            .expect("codes")
            .iter()
            .any(|c| c == "active_source_claims"),
        "expected active_source_claims code, got {act_json}"
    );
    assert!(
        act_json["error"]["details"]["active_claim_blockers"]
            .as_array()
            .expect("blockers")
            .iter()
            .any(|b| b["kind"] == "task_claim"),
        "expected task_claim blocker, got {act_json}"
    );
    assert!(
        !stage_active.exists(),
        "failed staging must clean up stage dir"
    );
    assert!(!dest_active.exists(), "destination must remain untouched");
    assert_eq!(active_src_before, snapshot_tree_hashes(&legacy_active));

    // 2. Active task claim inside a verified online snapshot backup -> rejected!
    let backup_active = tmp.path().join("backup-active-claim");
    active_store
        .create_online_snapshot_backup(
            &backup_active,
            Timestamp::parse_rfc3339_z("2026-12-10T02:00:00Z").expect("ts"),
        )
        .expect("backup active store");
    let stage_bak_active = tmp.path().join("stage-bak-active");
    let (ok_ba, ba_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest_active.to_str().expect("utf8"),
            "--source",
            backup_active.to_str().expect("utf8"),
            "--stage",
            "--stage-dir",
            stage_bak_active.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(!ok_ba, "snapshot backup with active claim must be rejected");
    assert!(
        ba_json["error"]["details"]["codes"]
            .as_array()
            .expect("codes")
            .iter()
            .any(|c| c == "active_source_claims")
    );
    assert!(!stage_bak_active.exists());
    assert!(!dest_active.exists());

    // 3. Active bundle claim in prior native Rust `.anvil` state -> rejected!
    let legacy_bundle = tmp.path().join("legacy-active-bundle");
    let (_bundle_store, _) =
        build_native_rust_state_fixture(&legacy_bundle, "PRD-alpha", false, true);
    let stage_bundle = tmp.path().join("stage-active-bundle");
    let (ok_bc, bc_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest_active.to_str().expect("utf8"),
            "--source",
            legacy_bundle.to_str().expect("utf8"),
            "--stage",
            "--stage-dir",
            stage_bundle.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(!ok_bc, "active bundle claim must be rejected");
    assert!(
        bc_json["error"]["details"]["active_claim_blockers"]
            .as_array()
            .expect("blockers")
            .iter()
            .any(|b| b["kind"] == "bundle_claim"),
        "expected bundle_claim blocker, got {bc_json}"
    );
    assert!(!stage_bundle.exists());
    assert!(!dest_active.exists());

    // 4. Unverifiable claims: non-empty `state.db-wal` sidecar (non-quiescent source DB).
    let legacy_wal = tmp.path().join("legacy-wal");
    let _ = build_native_rust_state_fixture(&legacy_wal, "PRD-alpha", false, false);
    fs::write(
        legacy_wal.join("state.db-wal"),
        b"uncheckpointed-wal-frames",
    )
    .expect("write wal");
    let stage_wal = tmp.path().join("stage-wal");
    let (ok_wal, wal_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest_active.to_str().expect("utf8"),
            "--source",
            legacy_wal.to_str().expect("utf8"),
            "--stage",
            "--stage-dir",
            stage_wal.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(!ok_wal, "non-empty state.db-wal must fail closed");
    assert!(
        wal_json["error"]["details"]["codes"]
            .as_array()
            .expect("codes")
            .iter()
            .any(|c| c == "unverifiable_source_claims"),
        "expected unverifiable_source_claims code, got {wal_json}"
    );
    assert!(!stage_wal.exists());
    assert!(!dest_active.exists());

    // 5. Unverifiable claims: `state.db` diverges from `events.jsonl` (swap in active-claim DB!).
    let legacy_diverged = tmp.path().join("legacy-diverged");
    let _ = build_native_rust_state_fixture(&legacy_diverged, "PRD-alpha", false, false);
    fs::copy(
        legacy_active.join("state.db"),
        legacy_diverged.join("state.db"),
    )
    .expect("swap diverged state.db");
    let diverged_before = snapshot_tree_hashes(&legacy_diverged);
    let stage_div = tmp.path().join("stage-diverged");
    let (ok_div, div_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest_active.to_str().expect("utf8"),
            "--source",
            legacy_diverged.to_str().expect("utf8"),
            "--stage",
            "--stage-dir",
            stage_div.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(
        !ok_div,
        "diverged state.db vs events.jsonl must fail closed"
    );
    assert!(
        div_json["error"]["details"]["codes"]
            .as_array()
            .expect("codes")
            .iter()
            .any(|c| c == "unverifiable_source_claims"),
        "expected unverifiable_source_claims code, got {div_json}"
    );
    assert!(!stage_div.exists());
    assert!(!dest_active.exists());
    assert_eq!(diverged_before, snapshot_tree_hashes(&legacy_diverged));

    // 6. Unverifiable claims: corrupted hash chain on line 2 of `events.jsonl`.
    let legacy_corrupt = tmp.path().join("legacy-corrupt-chain");
    let _ = build_native_rust_state_fixture(&legacy_corrupt, "PRD-alpha", false, false);
    let events_raw = fs::read_to_string(legacy_corrupt.join("events.jsonl")).expect("read events");
    let mut lines: Vec<String> = events_raw.lines().map(str::to_owned).collect();
    assert!(lines.len() >= 2);
    lines[1] = lines[1].replace("Native Demo PRD", "Tampered PRD");
    fs::write(
        legacy_corrupt.join("events.jsonl"),
        format!("{}\n", lines.join("\n")),
    )
    .expect("write tampered events");
    let stage_corrupt = tmp.path().join("stage-corrupt");
    let (ok_cor, cor_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest_active.to_str().expect("utf8"),
            "--source",
            legacy_corrupt.to_str().expect("utf8"),
            "--stage",
            "--stage-dir",
            stage_corrupt.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(!ok_cor, "broken events.jsonl hash chain must fail closed");
    assert!(
        cor_json["error"]["details"]["codes"]
            .as_array()
            .expect("codes")
            .iter()
            .any(|c| c == "unverifiable_source_claims"),
        "expected unverifiable_source_claims code, got {cor_json}"
    );
    assert!(!stage_corrupt.exists());
    assert!(!dest_active.exists());
}

#[test]
fn import_stage_rejects_overlap_unsupported_snapshot_version_missing_source_files_and_unsafe_paths()
{
    let tmp = TempDir::new().expect("tempdir");
    let user_home = tmp.path().join("home");
    let rs_home = tmp.path().join("anvil-rs-home");
    fs::create_dir_all(&user_home).expect("mkdir home");

    // Prepare a valid quiescent native Rust state and online snapshot backup.
    let valid_src = tmp.path().join("valid-native-src");
    let (store, _) = build_native_rust_state_fixture(&valid_src, "PRD-alpha", false, false);
    let valid_backup = tmp.path().join("valid-backup");
    store
        .create_online_snapshot_backup(
            &valid_backup,
            Timestamp::parse_rfc3339_z("2026-12-10T02:00:00Z").expect("ts"),
        )
        .expect("create backup");

    let sentinel_dest = tmp.path().join("protected-dest");
    fs::create_dir_all(&sentinel_dest).expect("mkdir sentinel_dest");
    fs::write(sentinel_dest.join("sentinel.txt"), "do-not-touch\n").expect("write sentinel");
    let dest_before = snapshot_tree_hashes(&sentinel_dest);

    // 1. Source/destination overlap (exact & nested & stage-dir overlap & standalone PRD overlap).
    let (ok_ov1, ov1_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            valid_src.to_str().expect("utf8"),
            "--source",
            valid_src.to_str().expect("utf8"),
            "--stage",
            "--json",
        ],
    );
    assert!(!ok_ov1, "exact source/destination overlap must fail closed");
    assert!(
        ov1_json["error"]["details"]["codes"]
            .as_array()
            .expect("codes")
            .iter()
            .any(|c| c == "source_target_overlap"),
        "expected source_target_overlap, got {ov1_json}"
    );

    let nested_dest = valid_src.join("nested-target");
    let (ok_ov2, ov2_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            nested_dest.to_str().expect("utf8"),
            "--source",
            valid_src.to_str().expect("utf8"),
            "--stage",
            "--json",
        ],
    );
    assert!(
        !ok_ov2,
        "nested source/destination overlap must fail closed"
    );
    assert!(
        ov2_json["error"]["details"]["codes"]
            .as_array()
            .expect("codes")
            .iter()
            .any(|c| c == "source_target_overlap")
    );
    assert!(!nested_dest.exists());

    // Stage-dir overlapping final destination must fail closed without touching destination!
    let (ok_ov3, ov3_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            sentinel_dest.to_str().expect("utf8"),
            "--source",
            valid_src.to_str().expect("utf8"),
            "--stage",
            "--stage-dir",
            sentinel_dest.join("sub-stage").to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(!ok_ov3, "stage-dir inside destination must fail closed");
    assert!(
        ov3_json["error"]["details"]["codes"]
            .as_array()
            .expect("codes")
            .iter()
            .any(|c| c == "source_target_overlap")
    );
    assert_eq!(dest_before, snapshot_tree_hashes(&sentinel_dest));

    // Standalone PRD overlapping destination state dir must fail closed!
    let prd_in_dest_dir = tmp.path().join("prd-overlap-dest");
    fs::create_dir_all(prd_in_dest_dir.join("prds")).expect("mkdir prds");
    let prd_in_dest = prd_in_dest_dir.join("prds").join("PRD-overlap.md");
    fs::write(&prd_in_dest, sample_t018_prd_markdown("Overlap PRD")).expect("write prd");
    let prd_overlap_before = snapshot_tree_hashes(&prd_in_dest_dir);
    let (ok_ov4, ov4_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            prd_in_dest_dir.to_str().expect("utf8"),
            "--source",
            prd_in_dest.to_str().expect("utf8"),
            "--stage",
            "--json",
        ],
    );
    assert!(
        !ok_ov4,
        "standalone PRD overlapping target state dir must fail closed"
    );
    assert!(
        ov4_json["error"]["details"]["codes"]
            .as_array()
            .expect("codes")
            .iter()
            .any(|c| c == "source_target_overlap")
    );
    assert_eq!(prd_overlap_before, snapshot_tree_hashes(&prd_in_dest_dir));

    // 2. Unsupported snapshot version (`manifest_version: 99`).
    let bad_ver_backup = tmp.path().join("bad-ver-backup");
    fs::create_dir_all(&bad_ver_backup).expect("mkdir bad_ver_backup");
    fs::copy(
        valid_backup.join("snapshot.db"),
        bad_ver_backup.join("snapshot.db"),
    )
    .expect("copy db");
    fs::copy(
        valid_backup.join("events.jsonl"),
        bad_ver_backup.join("events.jsonl"),
    )
    .expect("copy events");
    let manifest_raw =
        fs::read_to_string(valid_backup.join(SNAPSHOT_MANIFEST_FILENAME)).expect("read manifest");
    fs::write(
        bad_ver_backup.join(SNAPSHOT_MANIFEST_FILENAME),
        manifest_raw.replace("\"manifest_version\":1", "\"manifest_version\":99"),
    )
    .expect("write bad manifest");
    let stage_bad_ver = tmp.path().join("stage-bad-ver");
    let (ok_bv, bv_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            sentinel_dest.to_str().expect("utf8"),
            "--source",
            bad_ver_backup.to_str().expect("utf8"),
            "--stage",
            "--stage-dir",
            stage_bad_ver.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(
        !ok_bv,
        "unsupported snapshot manifest_version must fail closed"
    );
    assert!(
        bv_json["error"]["details"]["codes"]
            .as_array()
            .expect("codes")
            .iter()
            .any(|c| c == "unsupported_snapshot_version"),
        "expected unsupported_snapshot_version, got {bv_json}"
    );
    assert!(!stage_bad_ver.exists());
    assert_eq!(dest_before, snapshot_tree_hashes(&sentinel_dest));

    // 3. Missing source files:
    // 3a. Native Rust state dir with `state.db` ONLY and missing `events.jsonl`.
    let missing_events_dir = tmp.path().join("missing-events-src");
    fs::create_dir_all(&missing_events_dir).expect("mkdir missing_events");
    fs::copy(
        valid_src.join("state.db"),
        missing_events_dir.join("state.db"),
    )
    .expect("copy state.db");
    let stage_me = tmp.path().join("stage-missing-events");
    let (ok_me, me_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            sentinel_dest.to_str().expect("utf8"),
            "--source",
            missing_events_dir.to_str().expect("utf8"),
            "--stage",
            "--stage-dir",
            stage_me.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(
        !ok_me,
        "native Rust state missing events.jsonl must fail closed"
    );
    assert!(
        me_json["error"]["details"]["codes"]
            .as_array()
            .expect("codes")
            .iter()
            .any(|c| c == "missing_source_file"),
        "expected missing_source_file, got {me_json}"
    );
    assert!(!stage_me.exists());

    // 3b. Native Rust state dir missing its managed `prds/PRD-alpha.md` source file.
    let missing_prd_src = tmp.path().join("missing-prd-src");
    let _ = build_native_rust_state_fixture(&missing_prd_src, "PRD-alpha", false, false);
    fs::remove_file(missing_prd_src.join("prds").join("PRD-alpha.md")).expect("remove prd");
    let stage_mp = tmp.path().join("stage-missing-prd");
    let (ok_mp, mp_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            sentinel_dest.to_str().expect("utf8"),
            "--source",
            missing_prd_src.to_str().expect("utf8"),
            "--stage",
            "--stage-dir",
            stage_mp.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(!ok_mp, "missing managed PRD source file must fail closed");
    assert!(
        mp_json["error"]["details"]["codes"]
            .as_array()
            .expect("codes")
            .iter()
            .any(|c| c == "missing_source_file"),
        "expected missing_source_file, got {mp_json}"
    );
    assert!(!stage_mp.exists());

    // 3c. Native Rust state dir with tampered `prds/PRD-alpha.md` (digest mismatch vs event log).
    let tampered_prd_src = tmp.path().join("tampered-prd-src");
    let _ = build_native_rust_state_fixture(&tampered_prd_src, "PRD-alpha", false, false);
    fs::write(
        tampered_prd_src.join("prds").join("PRD-alpha.md"),
        sample_t018_prd_markdown("Tampered Content"),
    )
    .expect("overwrite prd");
    let stage_tp = tmp.path().join("stage-tampered-prd");
    let (ok_tp, tp_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            sentinel_dest.to_str().expect("utf8"),
            "--source",
            tampered_prd_src.to_str().expect("utf8"),
            "--stage",
            "--stage-dir",
            stage_tp.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(!ok_tp, "tampered PRD source file must fail closed");
    assert!(
        tp_json["error"]["details"]["codes"]
            .as_array()
            .expect("codes")
            .iter()
            .any(|c| c == "source_digest_mismatch"),
        "expected source_digest_mismatch, got {tp_json}"
    );
    assert!(!stage_tp.exists());

    // 3d. Snapshot backup missing `snapshot.db`.
    let missing_db_backup = tmp.path().join("missing-db-backup");
    fs::create_dir_all(&missing_db_backup).expect("mkdir missing_db_backup");
    fs::copy(
        valid_backup.join(SNAPSHOT_MANIFEST_FILENAME),
        missing_db_backup.join(SNAPSHOT_MANIFEST_FILENAME),
    )
    .expect("copy manifest");
    fs::copy(
        valid_backup.join("events.jsonl"),
        missing_db_backup.join("events.jsonl"),
    )
    .expect("copy events");
    let (ok_mdb, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            sentinel_dest.to_str().expect("utf8"),
            "--source",
            missing_db_backup.to_str().expect("utf8"),
            "--stage",
            "--json",
        ],
    );
    assert!(
        !ok_mdb,
        "snapshot backup missing snapshot.db must fail closed"
    );

    // 4. Flag & path safety: `--stage --apply`, `--stage-dir` without `--stage`, non-empty `--stage-dir`,
    //    legacy `.anvil` `--stage-dir`, and Python v28 source (deferred to T019).
    let (ok_sa, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--source",
            valid_src.to_str().expect("utf8"),
            "--stage",
            "--apply",
            "--json",
        ],
    );
    assert!(!ok_sa, "--stage --apply must be rejected");

    let (ok_sd_only, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--source",
            valid_src.to_str().expect("utf8"),
            "--stage-dir",
            tmp.path().join("unused-stage").to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(!ok_sd_only, "--stage-dir without --stage must be rejected");

    let nonempty_stage = tmp.path().join("nonempty-stage");
    fs::create_dir_all(&nonempty_stage).expect("mkdir nonempty");
    fs::write(nonempty_stage.join("existing.txt"), "keep\n").expect("write existing");
    let (ok_ne, ne_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            sentinel_dest.to_str().expect("utf8"),
            "--source",
            valid_src.to_str().expect("utf8"),
            "--stage",
            "--stage-dir",
            nonempty_stage.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(!ok_ne, "non-empty --stage-dir must be rejected");
    assert!(
        ne_json["error"]["details"]["codes"]
            .as_array()
            .expect("codes")
            .iter()
            .any(|c| c == "stage_dir_not_empty")
    );
    assert!(nonempty_stage.join("existing.txt").is_file());

    // Synthetic header-only Python v28 `state.db` (missing required v28 tables) must fail closed!
    let py_src = tmp.path().join("python-v28-src");
    fs::create_dir_all(&py_src).expect("mkdir py_src");
    write_synthetic_sqlite_db(&py_src.join("state.db"), 28);
    let (ok_py, py_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            sentinel_dest.to_str().expect("utf8"),
            "--source",
            py_src.to_str().expect("utf8"),
            "--stage",
            "--json",
        ],
    );
    assert!(
        !ok_py,
        "header-only synthetic Python v28 DB missing required tables must fail closed"
    );
    assert!(
        py_json["error"]["details"]["codes"]
            .as_array()
            .expect("codes")
            .iter()
            .any(|c| c == "unverifiable_source_claims")
    );

    // Legacy `.anvil` path for `--stage-dir` must be refused.
    let legacy_stage_dir = tmp.path().join(".anvil").join("stage");
    let (ok_lsd, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            sentinel_dest.to_str().expect("utf8"),
            "--source",
            valid_src.to_str().expect("utf8"),
            "--stage",
            "--stage-dir",
            legacy_stage_dir.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(!ok_lsd, "legacy `.anvil` --stage-dir must fail closed");
    assert!(!legacy_stage_dir.exists());

    // Symlinked `--stage-dir` must be refused on Unix without following it.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let real_outside = tmp.path().join("symlink-stage-target");
        fs::create_dir_all(&real_outside).expect("mkdir real_outside");
        let symlink_stage = tmp.path().join("symlink-stage");
        symlink(&real_outside, &symlink_stage).expect("create symlink");
        let (ok_sym, sym_json, _, _) = run_cli_with_env(
            None,
            &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
            &[
                "import",
                "--state-dir",
                sentinel_dest.to_str().expect("utf8"),
                "--source",
                valid_src.to_str().expect("utf8"),
                "--stage",
                "--stage-dir",
                symlink_stage.to_str().expect("utf8"),
                "--json",
            ],
        );
        assert!(!ok_sym, "symlinked --stage-dir must fail closed");
        assert!(
            sym_json["error"]["details"]["codes"]
                .as_array()
                .expect("codes")
                .iter()
                .any(|c| c == "symlink_rejected")
        );
        assert!(
            fs::read_dir(&real_outside)
                .expect("read_dir")
                .next()
                .is_none(),
            "symlink target directory must remain completely empty"
        );
    }

    // Final destination remained 100% byte-identical across ALL failure scenarios!
    assert_eq!(dest_before, snapshot_tree_hashes(&sentinel_dest));
}

fn fixture_import_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("import")
}

/// Build an authentic Python Anvil v28 SQLite `state.db` using the pinned schema fixture
/// and the test runner's `python3` stdlib `sqlite3` (zero extra Rust crate dependencies).
fn build_python_v28_db_from_sql(db_path: &Path, extra_sql: &str, blob_bindings: &[(&str, &[u8])]) {
    let schema_path = fixture_import_dir().join("python-v28-schema.sql");
    let script = r#"
import json, sqlite3, sys
db_path, schema_path, extra_sql, blobs_json = sys.argv[1:5]
conn = sqlite3.connect(db_path)
with open(schema_path, "r", encoding="utf-8") as f:
    conn.executescript(f.read())
if extra_sql.strip():
    conn.executescript(extra_sql)
for prd_id, hex_bytes in json.loads(blobs_json):
    raw = bytes.fromhex(hex_bytes)
    conn.execute("UPDATE prds SET source_bytes = ?, source_size_bytes = ?, content_available = 1 WHERE id = ?", (raw, len(raw), prd_id))
conn.commit()
conn.close()
"#;
    let encoded_blobs: Vec<(String, String)> = blob_bindings
        .iter()
        .map(|(prd_id, bytes)| {
            let mut hex = String::with_capacity(bytes.len() * 2);
            for b in *bytes {
                use std::fmt::Write;
                let _ = write!(&mut hex, "{b:02x}");
            }
            ((*prd_id).to_owned(), hex)
        })
        .collect();
    let blobs_json = serde_json::to_string(&encoded_blobs).expect("serialize blobs");
    let out = Command::new("python3")
        .args([
            "-c",
            script,
            db_path.to_str().expect("utf8"),
            schema_path.to_str().expect("utf8"),
            extra_sql,
            &blobs_json,
        ])
        .output()
        .expect("spawn python3 sqlite3 builder");
    assert!(
        out.status.success(),
        "python3 sqlite3 builder failed: {} / {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn import_convert_python_v28_fixture_preserves_lean_rich_prds_tasks_deps_config_artifacts_and_provenance()
 {
    let tmp = TempDir::new().expect("tempdir");
    let user_home = tmp.path().join("home");
    let rs_home = tmp.path().join("anvil-rs-home");
    let repo = tmp.path().join("py-legacy-repo");
    fs::create_dir_all(&user_home).expect("mkdir home");
    fs::create_dir_all(&repo).expect("mkdir repo");

    let lean_bytes = fs::read(fixture_import_dir().join("lean-prd.md")).expect("read lean prd");
    let rich_bytes =
        fs::read(fixture_import_dir().join("rich-fragment-prd.md")).expect("read rich prd");
    let lean_sha = sha256_hex(&lean_bytes);
    let rich_sha = sha256_hex(&rich_bytes);

    let legacy_dir = repo.join(LEGACY_ANVIL_STATE_DIRNAME);
    fs::create_dir_all(legacy_dir.join("prds")).expect("mkdir legacy prds");
    fs::create_dir_all(legacy_dir.join("decisions")).expect("mkdir decisions");

    // Rich PRD on disk; lean PRD stored as SQLite `source_bytes` BLOB!
    fs::write(
        legacy_dir.join("prds").join("v0.4-rich-demo.md"),
        &rich_bytes,
    )
    .expect("write rich prd");
    fs::write(
        legacy_dir.join("config.yaml"),
        "default_lease_secs: 2400\nmax_claim_age_secs: 7200\n",
    )
    .expect("write project config.yaml");
    let adr_body = "# ADR-001\n\nAdopt isolated Rust `.anvil-rs` namespace.\n";
    let adr_sha = sha256_hex(adr_body.as_bytes());
    fs::write(legacy_dir.join("decisions").join("ADR-001.md"), adr_body).expect("write ADR");
    let foreign_events_body = "{\"id\":\"E000001\",\"timestamp\":\"2026-12-01T00:00:00Z\",\"actor\":\"py-cli\",\"action\":\"project.initialized\",\"target_kind\":\"project\",\"target_id\":\"My Legacy Project\",\"payload_json\":\"{}\",\"seq\":1}\n";
    let foreign_events_sha = sha256_hex(foreign_events_body.as_bytes());
    fs::write(legacy_dir.join("events.jsonl"), foreign_events_body).expect("write foreign events");

    let sql = format!(
        r#"
ALTER TABLE prds ADD COLUMN legacy_tag TEXT;
CREATE TABLE custom_notes (id TEXT PRIMARY KEY, body TEXT);
INSERT INTO custom_notes VALUES ('N1', 'non-secret note');

INSERT INTO projects (id, name, description, created_at, updated_at)
VALUES ('My Legacy Project', 'My Legacy Project', 'Pinned Python v28 fixture', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');

INSERT INTO prds (id, project_id, title, status, summary, is_default, revision, source_sha256, source_encoding, provenance_state, content_available, created_at, updated_at, legacy_tag)
VALUES
  ('default', 'My Legacy Project', 'Lean Fixture PRD', 'reviewed', 'Lean summary', 1, 1, '{lean_sha}', 'utf-8', 'available', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z', 'lean-tag'),
  ('v0.4-rich-demo', 'My Legacy Project', 'Rich Fragment Fixture PRD', 'approved', 'Rich summary', 0, 2, '{rich_sha}', 'utf-8', 'available', 0, '2026-12-01T00:00:00Z', '2026-12-02T00:00:00Z', 'rich-tag');

UPDATE prds SET last_reviewed_by = 'human-lead', last_reviewed_at = '2026-12-02T00:00:00Z', review_event_id = 'E000010' WHERE id = 'v0.4-rich-demo';

INSERT INTO features (id, prd_id, title, description, status)
VALUES ('v0.4-rich-demo:F001', 'v0.4-rich-demo', 'Pinned Python v28 Conversion', 'Convert fixtures', 'approved');

INSERT INTO tasks (id, feature_id, prd_id, title, description, status, closure, priority, task_type, dependencies, conflict_groups, scores, acceptance_criteria, implementation_notes, verification, likely_files, claims, revision, created_at, updated_at)
VALUES
  ('T001', 'v0.4-rich-demo:F001', 'v0.4-rich-demo', 'Convert base PRD and core task', 'Base task description', 'done', NULL, 'high', 'feature', '[]', '["CG-import-core"]', '{{}}', '["Native Rust store built via Store APIs"]', '[]', '{{"commands":["cargo test --locked -p anvil-cli --test import_tdd"],"manual_steps":["Inspect provenance.json"]}}', '["src/lib.rs","src/convert.rs"]', '[]', 1, '2026-12-01T00:00:00Z', '2026-12-02T00:00:00Z'),
  ('v0.4-rich-demo:T002', 'v0.4-rich-demo:F001', 'v0.4-rich-demo', 'Convert dependent follow-up task', 'Follow-up description', 'ready', NULL, 'medium', 'feature', '["T001"]', '[]', '{{}}', '["Upstream dependency preserved"]', '[]', '{{"commands":["cargo test --locked -p anvil-cli --test import_tdd"]}}', '["src/provenance.rs"]', '[]', 1, '2026-12-01T00:00:00Z', '2026-12-02T00:00:00Z'),
  ('T003', 'v0.4-rich-demo:F001', 'v0.4-rich-demo', 'Retired legacy task', 'Closed task', 'closed', '{{"resolution":"obsolete","reason":"Superseded by v0.4"}}', 'low', 'feature', '[]', '[]', '{{}}', '["Closed cleanly"]', '[]', '{{}}', '[]', '[]', 1, '2026-12-01T00:00:00Z', '2026-12-02T00:00:00Z');

INSERT INTO claims (id, task_id, claimed_by, claim_type, status, session_id, generation, created_at, lease_expires_at, last_heartbeat_at, released_at, release_reason)
VALUES ('C99990001', 'T001', 'py-agent-1', 'task', 'released', 'secret-session-token-must-not-transfer', 1, '2026-12-01T01:00:00Z', '2026-12-01T05:00:00Z', '2026-12-01T02:00:00Z', '2026-12-01T02:30:00Z', 'completed');

INSERT INTO evidence (id, task_id, claim_id, commands_run, files_changed, pr_url, commit_sha, proofs, category, submitted_at, submitted_by)
VALUES ('EV0001', 'T001', 'C99990001', '["pytest -q"]', '["src/lib.rs"]', 'https://example.test/pr/1', 'abc1234', '[{{"kind":"command","command":"pytest -q","exit_code":0}}]', 'completion', '2026-12-01T02:25:00Z', 'py-agent-1');

INSERT INTO reviews (id, target_kind, target_id, reviewed_by, decision, notes, created_at)
VALUES ('REV0001', 'task', 'T001', 'human-reviewer', 'approved', 'LGTM in Python', '2026-12-01T02:29:00Z');

INSERT INTO decisions (id, title, context, decision, consequences, created_at, related_tasks, related_features)
VALUES ('DEC001', 'One-way import', 'Need isolation', 'Use explicit importer', 'Independent authority', '2026-12-01T00:30:00Z', '["T001"]', '["v0.4-rich-demo:F001"]');

INSERT INTO sync_mappings (task_id, external_system, external_id, external_url, last_synced_at, sync_state, prd_id, entity_kind)
VALUES ('T001', 'github', '42', 'https://example.test/issues/42', '2026-12-02T00:00:00Z', 'in_sync', 'v0.4-rich-demo', 'task');

INSERT INTO events (id, timestamp, actor, action, target_kind, target_id, payload_json, seq)
VALUES ('E000001', '2026-12-01T00:00:00Z', 'py-cli', 'project.initialized', 'project', 'My Legacy Project', '{{}}', 1);
"#
    );
    let source_db_path = legacy_dir.join("state.db");
    build_python_v28_db_from_sql(&source_db_path, &sql, &[("default", &lean_bytes)]);
    let source_db_sha = sha256_hex(&fs::read(&source_db_path).expect("read source db"));

    let legacy_before = snapshot_tree_hashes(&legacy_dir);
    let canonical_repo = fs::canonicalize(&repo).expect("canon repo");
    let expected_dest = rs_home
        .join("workspaces")
        .join(workspace_key_for_root(&canonical_repo))
        .join(ANVIL_STATE_DIRNAME);

    let stage_dir = tmp.path().join("stage-py-v28");
    let (ok, json_out, stdout, stderr) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--source",
            repo.to_str().expect("utf8"),
            "--stage",
            "--stage-dir",
            stage_dir.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(
        ok,
        "Python v28 conversion staging failed: {stdout} / {stderr}"
    );
    assert_eq!(json_out["ok"], json!(true));
    assert_eq!(json_out["data"]["mode"], json!("stage"));
    assert_eq!(json_out["data"]["activated"], json!(false));
    assert_eq!(json_out["data"]["wrote_final_destination"], json!(false));
    assert_eq!(json_out["data"]["modified_source"], json!(false));
    assert_eq!(json_out["data"]["active_claim_count"], json!(0));
    assert_eq!(json_out["data"]["conflict_lock_count"], json!(0));

    let item = &json_out["data"]["staged_items"][0];
    assert_eq!(item["detected_format"], json!("python_anvil_v28"));
    assert_eq!(item["source_db_sha256"], json!(source_db_sha));
    assert_eq!(item["source_events_sha256"], json!(foreign_events_sha));
    assert_eq!(item["foreign_sqlite_installed_as_native"], json!(false));
    assert_eq!(item["foreign_events_installed_as_native"], json!(false));
    assert_eq!(item["project_id"], json!("my-legacy-project"));

    // Verify ID mappings preserve representable IDs (`T001`, `T003`) and record changed IDs.
    let mappings = item["id_mappings"].as_array().expect("id_mappings");
    assert!(mappings.iter().any(|m| {
        m["kind"] == "project"
            && m["source_id"] == "My Legacy Project"
            && m["target_id"] == "my-legacy-project"
            && m["changed"] == json!(true)
    }));
    assert!(mappings.iter().any(|m| {
        m["kind"] == "prd"
            && m["source_id"] == "default"
            && m["target_id"] == "PRD-default"
            && m["changed"] == json!(true)
    }));
    assert!(mappings.iter().any(|m| {
        m["kind"] == "prd"
            && m["source_id"] == "v0.4-rich-demo"
            && m["target_id"] == "PRD-v0-4-rich-demo"
            && m["changed"] == json!(true)
    }));
    assert!(mappings.iter().any(|m| {
        m["kind"] == "task"
            && m["source_id"] == "T001"
            && m["target_id"] == "T001"
            && m["changed"] == json!(false)
    }));
    assert!(mappings.iter().any(|m| {
        m["kind"] == "task"
            && m["source_id"] == "v0.4-rich-demo:T002"
            && m["target_id"] == "v0-4-rich-demo:T002"
            && m["changed"] == json!(true)
    }));

    // Verify conversion report covers mapped, historical, archived, config, and artifacts!
    let report = &item["conversion_report"];
    assert_eq!(report["activation_blocked"], json!(false));
    assert_eq!(report["foreign_sqlite_installed_as_native"], json!(false));
    assert_eq!(report["foreign_events_installed_as_native"], json!(false));
    assert_eq!(report["config_staged"], json!(true));
    assert_eq!(report["summary"]["unsupported_count"], json!(0));
    assert_eq!(report["summary"]["missing_count"], json!(0));
    assert!(report["summary"]["mapped_count"].as_u64().expect("u64") >= 6);
    assert!(report["summary"]["historical_count"].as_u64().expect("u64") >= 6);
    assert!(report["summary"]["archived_count"].as_u64().expect("u64") >= 3);
    assert_eq!(report["summary"]["artifacts_count"], json!(1));
    assert_eq!(report["artifacts"][0]["source_sha256"], json!(adr_sha));
    assert_eq!(report["artifacts"][0]["staged_sha256"], json!(adr_sha));
    assert_eq!(report["artifacts"][0]["digest_matched"], json!(true));

    // Open staged Rust v2 store and prove native Rust API materialization, zero foreign proofs,
    // exact PRD byte survival, and lean + rich Markdown parseability!
    let staged_state = PathBuf::from(item["staged_state_dir"].as_str().expect("str"));
    assert_ne!(
        sha256_hex(&fs::read(staged_state.join("state.db")).expect("read staged db")),
        source_db_sha,
        "foreign SQLite bytes must never be installed as native Rust state.db"
    );
    assert_ne!(
        sha256_hex(&fs::read(staged_state.join("events.jsonl")).expect("read staged events")),
        foreign_events_sha,
        "foreign events.jsonl bytes must never be installed as native Rust events.jsonl"
    );

    let mut ro = ReadOnlyStore::open(&staged_state).expect("open converted native Rust store");
    let eq = ro
        .verify_replay_equivalence_readonly()
        .expect("replay equiv");
    assert!(
        eq.matches,
        "converted store must pass replay_from_empty equivalence"
    );
    let snap = ro.canonical_snapshot().expect("canonical snapshot");
    assert_eq!(snap.document.status.schema_version, 2);
    assert_eq!(snap.document.status.active_claim_count, 0);
    assert_eq!(snap.document.status.conflict_lock_count, 0);
    assert!(
        snap.document.evidence_records.is_empty(),
        "foreign Python evidence must NOT be forged as native Rust proof records"
    );
    assert!(
        snap.document.claims.is_empty(),
        "foreign Python claims/sessions must NOT become native Rust claims"
    );

    // Both lean and rich PRDs survived byte-for-byte and re-parse cleanly with `parse_prd`!
    let staged_lean_bytes =
        fs::read(staged_state.join("prds").join("PRD-default.md")).expect("read staged lean prd");
    let staged_rich_bytes = fs::read(staged_state.join("prds").join("PRD-v0-4-rich-demo.md"))
        .expect("read staged rich prd");
    assert_eq!(sha256_hex(&staged_lean_bytes), lean_sha);
    assert_eq!(sha256_hex(&staged_rich_bytes), rich_sha);
    let parsed_lean = parse_prd(std::str::from_utf8(&staged_lean_bytes).expect("utf8"))
        .expect("imported lean PRD must remain parseable");
    assert_eq!(parsed_lean.requirements.len(), 2);
    let parsed_rich = parse_prd(std::str::from_utf8(&staged_rich_bytes).expect("utf8"))
        .expect("imported rich Markdown fragment PRD must remain parseable");
    assert_eq!(parsed_rich.requirements.len(), 2);
    assert_eq!(parsed_rich.tasks.len(), 2);

    // Foreign-approved PRD staged as `Reviewed` (not forged `Approved`); `T001` staged as `Reviewed`
    // (not forged `Done`), `v0-4-rich-demo:T002` preserves `depends_on == [T001]`, `T003` is `Closed`!
    let rich_prd_view = snap
        .document
        .prds
        .iter()
        .find(|p| p.prd_id.as_str() == "PRD-v0-4-rich-demo")
        .expect("rich prd view");
    assert_eq!(rich_prd_view.status, PrdStatus::Reviewed);
    let t1 = snap
        .document
        .tasks
        .iter()
        .find(|t| t.task_id.as_str() == "T001")
        .expect("T001");
    assert_eq!(t1.status, TaskStatus::Reviewed);
    assert_eq!(
        t1.verification_contract.required_commands,
        vec!["cargo test --locked -p anvil-cli --test import_tdd".to_owned()]
    );
    let t2 = snap
        .document
        .tasks
        .iter()
        .find(|t| t.task_id.as_str() == "v0-4-rich-demo:T002")
        .expect("T002");
    assert_eq!(t2.depends_on, vec![TaskId::new("T001").expect("T001")]);
    let t3 = snap
        .document
        .tasks
        .iter()
        .find(|t| t.task_id.as_str() == "T003")
        .expect("T003");
    assert_eq!(t3.status, TaskStatus::Closed);

    // Verify staged config.yaml, associated artifact, provenance.json, history.json, archived-unknown.json!
    let staged_cfg = fs::read_to_string(staged_state.join("config.yaml")).expect("read staged cfg");
    assert!(staged_cfg.contains("default_lease_secs: 2400"));
    assert_eq!(
        sha256_hex(
            &fs::read(
                staged_state
                    .join("import-provenance")
                    .join("artifacts")
                    .join("decisions")
                    .join("ADR-001.md")
            )
            .expect("read staged ADR")
        ),
        adr_sha
    );
    let history_raw =
        fs::read_to_string(staged_state.join("import-provenance").join("history.json"))
            .expect("read history.json");
    assert!(history_raw.contains("\"authoritative_native_proof\": false"));
    assert!(history_raw.contains("foreign_evidence"));
    assert!(history_raw.contains("foreign_review"));
    assert!(history_raw.contains("foreign_prd_approval"));
    assert!(!history_raw.contains("secret-session-token-must-not-transfer"));
    let archived_raw = fs::read_to_string(
        staged_state
            .join("import-provenance")
            .join("archived-unknown.json"),
    )
    .expect("read archived-unknown.json");
    assert!(archived_raw.contains("custom_notes"));
    assert!(archived_raw.contains("legacy_tag"));
    assert!(archived_raw.contains("Inspect provenance.json"));

    // Legacy Python source and final destination are 100% byte-identical / untouched!
    assert_eq!(legacy_before, snapshot_tree_hashes(&legacy_dir));
    assert!(!expected_dest.exists());
}

#[test]
fn import_convert_python_v28_blocks_outside_selection_deps_missing_artifacts_unsupported_fields_active_claims_and_secrets()
 {
    let tmp = TempDir::new().expect("tempdir");
    let user_home = tmp.path().join("home");
    let rs_home = tmp.path().join("anvil-rs-home");
    fs::create_dir_all(&user_home).expect("mkdir home");

    let lean_bytes = fs::read(fixture_import_dir().join("lean-prd.md")).expect("read lean prd");
    let lean_sha = sha256_hex(&lean_bytes);
    let dest = tmp.path().join("protected-py-dest");
    fs::create_dir_all(&dest).expect("mkdir dest");
    fs::write(dest.join("keep.txt"), "untouched\n").expect("write sentinel");
    let dest_before = snapshot_tree_hashes(&dest);

    // 1. Outside-selection dependency (`PRD-target` task depends on unselected `PRD-other` task)
    //    AND active claim isolation (unselected `PRD-other` has an active claim, `PRD-clean` has none!).
    let dep_src = tmp.path().join("py-outside-dep");
    fs::create_dir_all(&dep_src).expect("mkdir dep_src");
    let dep_sql = format!(
        r#"
INSERT INTO projects VALUES ('dep-demo', 'Dep Demo', 'Test', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
INSERT INTO prds (id, project_id, title, status, summary, is_default, revision, source_sha256, source_encoding, provenance_state, content_available, created_at, updated_at)
VALUES
  ('PRD-other', 'dep-demo', 'Other PRD', 'reviewed', 'Other', 0, 1, '{lean_sha}', 'utf-8', 'available', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'),
  ('PRD-target', 'dep-demo', 'Target PRD', 'reviewed', 'Target', 0, 1, '{lean_sha}', 'utf-8', 'available', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'),
  ('PRD-clean', 'dep-demo', 'Clean PRD', 'reviewed', 'Clean', 0, 1, '{lean_sha}', 'utf-8', 'available', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
INSERT INTO features VALUES
  ('F-other', 'PRD-other', 'Other F', 'Desc', 'proposed', '[]', '[]'),
  ('F-target', 'PRD-target', 'Target F', 'Desc', 'proposed', '[]', '[]'),
  ('F-clean', 'PRD-clean', 'Clean F', 'Desc', 'proposed', '[]', '[]');
INSERT INTO tasks (id, feature_id, prd_id, title, description, status, priority, task_type, dependencies, conflict_groups, scores, acceptance_criteria, implementation_notes, verification, likely_files, claims, revision, created_at, updated_at)
VALUES
  ('T001', 'F-other', 'PRD-other', 'Upstream task', 'Desc', 'claimed', 'high', 'feature', '[]', '[]', '{{}}', '["AC"]', '[]', '{{}}', '[]', '[]', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'),
  ('T002', 'F-target', 'PRD-target', 'Dependent task', 'Desc', 'drafted', 'high', 'feature', '["T001"]', '[]', '{{}}', '["AC"]', '[]', '{{}}', '[]', '[]', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'),
  ('T003', 'F-clean', 'PRD-clean', 'Independent task', 'Desc', 'drafted', 'medium', 'feature', '[]', '[]', '{{}}', '["AC"]', '[]', '{{}}', '[]', '[]', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
INSERT INTO claims (id, task_id, claimed_by, claim_type, status, generation, created_at, lease_expires_at, last_heartbeat_at)
VALUES ('C10000001', 'T001', 'py-worker', 'task', 'active', 1, '2026-12-01T00:00:00Z', '2026-12-01T04:00:00Z', '2026-12-01T00:00:00Z');
"#
    );
    build_python_v28_db_from_sql(
        &dep_src.join("state.db"),
        &dep_sql,
        &[
            ("PRD-other", &lean_bytes),
            ("PRD-target", &lean_bytes),
            ("PRD-clean", &lean_bytes),
        ],
    );
    let dep_src_before = snapshot_tree_hashes(&dep_src);

    // 1a. Selecting `--prd PRD-target` blocks due to outside-selection dependency `T001`!
    let stage_dep = tmp.path().join("stage-outside-dep");
    let (ok_dep, dep_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest.to_str().expect("utf8"),
            "--source",
            dep_src.to_str().expect("utf8"),
            "--prd",
            "PRD-target",
            "--stage",
            "--stage-dir",
            stage_dep.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(
        !ok_dep,
        "outside-selection dependency must block activation"
    );
    assert_eq!(
        dep_json["error"]["details"]["conversion_report"]["activation_blocked"],
        json!(true)
    );
    assert_eq!(
        dep_json["error"]["details"]["conversion_report"]["foreign_sqlite_installed_as_native"],
        json!(false)
    );
    assert!(
        dep_json["error"]["details"]["conversion_report"]["missing"]
            .as_array()
            .expect("missing")
            .iter()
            .any(|m| m["code"] == "outside_selection_dependency"),
        "expected outside_selection_dependency in conversion_report.missing: {dep_json}"
    );
    assert!(!stage_dep.exists());

    // 1b. Selecting `--prd PRD-other` blocks due to active claim `C10000001`!
    let stage_act = tmp.path().join("stage-other-active");
    let (ok_act, act_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest.to_str().expect("utf8"),
            "--source",
            dep_src.to_str().expect("utf8"),
            "--prd",
            "PRD-other",
            "--stage",
            "--stage-dir",
            stage_act.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(
        !ok_act,
        "active claim on selected PRD-other must block staging"
    );
    assert!(
        act_json["error"]["details"]["codes"]
            .as_array()
            .expect("codes")
            .iter()
            .any(|c| c == "active_source_claims")
    );
    assert!(!stage_act.exists());

    // 1c. Selecting `--prd PRD-clean` (dependency-complete, zero active claims) SUCCEEDS!
    let stage_clean = tmp.path().join("stage-clean-prd");
    let (ok_clean, clean_json, c_out, c_err) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest.to_str().expect("utf8"),
            "--source",
            dep_src.to_str().expect("utf8"),
            "--prd",
            "PRD-clean",
            "--stage",
            "--stage-dir",
            stage_clean.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(
        ok_clean,
        "dependency-complete PRD-clean must succeed: {c_out} / {c_err}"
    );
    assert_eq!(clean_json["data"]["active_claim_count"], json!(0));
    assert_eq!(dep_src_before, snapshot_tree_hashes(&dep_src));

    // 2. Missing required PRD artifact + unsupported mandatory field + foreign review reported together!
    let bad_src = tmp.path().join("py-missing-and-unsupported");
    fs::create_dir_all(&bad_src).expect("mkdir bad_src");
    let bad_sql = format!(
        r#"
INSERT INTO projects VALUES ('bad-demo', 'Bad Demo', 'Test', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
INSERT INTO prds (id, project_id, title, status, summary, is_default, revision, source_sha256, source_encoding, provenance_state, content_available, created_at, updated_at)
VALUES
  ('PRD-missing', 'bad-demo', 'Missing Artifact PRD', 'draft', 'No bytes', 0, 1, NULL, 'utf-8', 'legacy_unbound', 0, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'),
  ('PRD-ok', 'bad-demo', 'Lean Fixture PRD', 'reviewed', 'Has bytes', 0, 1, '{lean_sha}', 'utf-8', 'available', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
INSERT INTO features VALUES ('F1', 'PRD-ok', 'Feature', 'Desc', 'proposed', '[]', '[]');
INSERT INTO tasks (id, feature_id, prd_id, title, description, status, priority, task_type, dependencies, conflict_groups, scores, acceptance_criteria, implementation_notes, verification, likely_files, claims, revision, created_at, updated_at)
VALUES ('T001', 'F1', 'PRD-ok', 'Bad status task', 'Desc', 'teleporting', 'high', 'feature', '[]', '[]', '{{}}', '["AC"]', '[]', '{{}}', '[]', '[]', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
INSERT INTO reviews (id, target_kind, target_id, reviewed_by, decision, notes, created_at)
VALUES ('REV9', 'prd', 'PRD-ok', 'reviewer', 'approved', 'Foreign review', '2026-12-01T00:00:00Z');
"#
    );
    build_python_v28_db_from_sql(
        &bad_src.join("state.db"),
        &bad_sql,
        &[("PRD-ok", &lean_bytes)],
    );
    let stage_bad = tmp.path().join("stage-bad-py");
    let (ok_bad, bad_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest.to_str().expect("utf8"),
            "--source",
            bad_src.to_str().expect("utf8"),
            "--stage",
            "--stage-dir",
            stage_bad.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(
        !ok_bad,
        "missing artifact and unsupported mandatory field must block"
    );
    let bad_rep = &bad_json["error"]["details"]["conversion_report"];
    assert_eq!(bad_rep["activation_blocked"], json!(true));
    assert!(
        bad_rep["mapped"]
            .as_array()
            .expect("mapped")
            .iter()
            .any(|m| m["code"] == "prd_mapped")
    );
    assert!(
        bad_rep["historical"]
            .as_array()
            .expect("hist")
            .iter()
            .any(|h| h["code"] == "foreign_review_record")
    );
    assert!(
        bad_rep["missing"]
            .as_array()
            .expect("miss")
            .iter()
            .any(|m| m["code"] == "missing_required_artifact")
    );
    assert!(
        bad_rep["unsupported"]
            .as_array()
            .expect("unsup")
            .iter()
            .any(|u| u["code"] == "unsupported_mandatory_field")
    );
    assert!(!stage_bad.exists());

    // 3. Secret literal inside an unknown column must refuse archiving and block activation!
    let sec_src = tmp.path().join("py-secret-col");
    fs::create_dir_all(&sec_src).expect("mkdir sec_src");
    let synthetic_secret_val = ["sk", "ant", "api03", "T019SYNTHETICSECRET1234567890"].join("-");
    let sec_sql = format!(
        r#"
ALTER TABLE prds ADD COLUMN custom_note TEXT;
INSERT INTO projects VALUES ('sec-demo', 'Sec Demo', 'Test', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
INSERT INTO prds (id, project_id, title, status, summary, is_default, revision, source_sha256, source_encoding, provenance_state, content_available, created_at, updated_at, custom_note)
VALUES ('PRD-sec', 'sec-demo', 'Lean Fixture PRD', 'draft', 'Has secret col', 0, 1, '{lean_sha}', 'utf-8', 'available', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z', '{synthetic_secret_val}');
"#
    );
    build_python_v28_db_from_sql(
        &sec_src.join("state.db"),
        &sec_sql,
        &[("PRD-sec", &lean_bytes)],
    );
    let stage_sec = tmp.path().join("stage-sec-col");
    let (ok_sec, sec_json, sec_out, sec_err) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest.to_str().expect("utf8"),
            "--source",
            sec_src.to_str().expect("utf8"),
            "--stage",
            "--stage-dir",
            stage_sec.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(!ok_sec, "secret literal in unknown column must fail closed");
    assert!(
        sec_json["error"]["details"]["conversion_report"]["unsupported"]
            .as_array()
            .expect("unsup")
            .iter()
            .any(|u| u["code"] == "secret_in_unknown_field")
    );
    assert!(!sec_out.contains(&synthetic_secret_val));
    assert!(!sec_err.contains(&synthetic_secret_val));
    assert!(!stage_sec.exists());

    // 4. Regression tests for #659:
    // 4a. Closed task with missing closure JSON must fail with `unsupported_mandatory_field`
    //     (never silently reopened as `drafted`), AND upstream validation failure must NOT
    //     emit a spurious `dependency_cycle` on downstream tasks!
    let closed_bad_src = tmp.path().join("py-closed-bad-and-downstream");
    fs::create_dir_all(&closed_bad_src).expect("mkdir closed_bad_src");
    let closed_bad_sql = format!(
        r#"
INSERT INTO projects VALUES ('closed-demo', 'Closed Demo', 'Test', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
INSERT INTO prds (id, project_id, title, status, summary, is_default, revision, source_sha256, source_encoding, provenance_state, content_available, created_at, updated_at)
VALUES ('PRD-closed', 'closed-demo', 'Lean Fixture PRD', 'reviewed', 'Closed test', 0, 1, '{lean_sha}', 'utf-8', 'available', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
INSERT INTO features VALUES ('F1', 'PRD-closed', 'Feature', 'Desc', 'proposed', '[]', '[]');
INSERT INTO tasks (id, feature_id, prd_id, title, description, status, closure, priority, task_type, dependencies, conflict_groups, scores, acceptance_criteria, implementation_notes, verification, likely_files, claims, revision, created_at, updated_at)
VALUES
  ('T001', 'F1', 'PRD-closed', 'Closed without closure json', 'Desc', 'closed', NULL, 'high', 'feature', '[]', '[]', '{{}}', '["AC"]', '[]', '{{}}', '[]', '[]', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'),
  ('T002', 'F1', 'PRD-closed', 'Downstream task', 'Desc', 'drafted', NULL, 'medium', 'feature', '["T001"]', '[]', '{{}}', '["AC"]', '[]', '{{}}', '[]', '[]', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
"#
    );
    build_python_v28_db_from_sql(
        &closed_bad_src.join("state.db"),
        &closed_bad_sql,
        &[("PRD-closed", &lean_bytes)],
    );
    let stage_cb = tmp.path().join("stage-closed-bad");
    let (ok_cb, cb_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest.to_str().expect("utf8"),
            "--source",
            closed_bad_src.to_str().expect("utf8"),
            "--stage",
            "--stage-dir",
            stage_cb.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(!ok_cb, "closed task missing closure JSON must fail closed");
    let cb_unsup = cb_json["error"]["details"]["conversion_report"]["unsupported"]
        .as_array()
        .expect("unsupported");
    assert!(
        cb_unsup
            .iter()
            .any(|u| u["code"] == "unsupported_mandatory_field"),
        "expected unsupported_mandatory_field for closed task without closure JSON: {cb_json}"
    );
    assert!(
        !cb_unsup.iter().any(|u| u["code"] == "dependency_cycle"),
        "upstream validation failure must NOT emit a spurious dependency_cycle: {cb_json}"
    );
    assert!(!stage_cb.exists());

    // 4b. Closed duplicate task referencing `duplicate_of` in an unselected PRD must report
    //     `outside_selection_dependency` in `conversion_report.missing` and block activation!
    let dup_outside_src = tmp.path().join("py-dup-outside");
    fs::create_dir_all(&dup_outside_src).expect("mkdir dup_outside_src");
    let dup_outside_sql = format!(
        r#"
INSERT INTO projects VALUES ('dup-demo', 'Dup Demo', 'Test', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
INSERT INTO prds (id, project_id, title, status, summary, is_default, revision, source_sha256, source_encoding, provenance_state, content_available, created_at, updated_at)
VALUES
  ('PRD-unselected', 'dup-demo', 'Lean Fixture PRD', 'reviewed', 'Other', 0, 1, '{lean_sha}', 'utf-8', 'available', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'),
  ('PRD-selected', 'dup-demo', 'Lean Fixture PRD', 'reviewed', 'Selected', 0, 1, '{lean_sha}', 'utf-8', 'available', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
INSERT INTO features VALUES
  ('F-un', 'PRD-unselected', 'F1', 'Desc', 'proposed', '[]', '[]'),
  ('F-sel', 'PRD-selected', 'F2', 'Desc', 'proposed', '[]', '[]');
INSERT INTO tasks (id, feature_id, prd_id, title, description, status, closure, priority, task_type, dependencies, conflict_groups, scores, acceptance_criteria, implementation_notes, verification, likely_files, claims, revision, created_at, updated_at)
VALUES
  ('T001', 'F-un', 'PRD-unselected', 'Surviving task in unselected PRD', 'Desc', 'drafted', NULL, 'high', 'feature', '[]', '[]', '{{}}', '["AC"]', '[]', '{{}}', '[]', '[]', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'),
  ('T002', 'F-sel', 'PRD-selected', 'Duplicate task', 'Desc', 'closed', '{{"resolution":"duplicate","duplicate_of":"T001","reason":"Same work"}}', 'medium', 'feature', '[]', '[]', '{{}}', '["AC"]', '[]', '{{}}', '[]', '[]', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
"#
    );
    build_python_v28_db_from_sql(
        &dup_outside_src.join("state.db"),
        &dup_outside_sql,
        &[
            ("PRD-unselected", &lean_bytes),
            ("PRD-selected", &lean_bytes),
        ],
    );
    let stage_do = tmp.path().join("stage-dup-outside");
    let (ok_do, do_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest.to_str().expect("utf8"),
            "--source",
            dup_outside_src.to_str().expect("utf8"),
            "--prd",
            "PRD-selected",
            "--stage",
            "--stage-dir",
            stage_do.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(
        !ok_do,
        "closed duplicate_of in unselected PRD must block activation"
    );
    assert!(
        do_json["error"]["details"]["conversion_report"]["missing"]
            .as_array()
            .expect("missing")
            .iter()
            .any(|m| m["code"] == "outside_selection_dependency"),
        "expected outside_selection_dependency for unselected duplicate_of: {do_json}"
    );
    assert!(!stage_do.exists());

    // 5. Security regressions for #661:
    // 5a. Non-SQL-ident unknown column name (`"bad-col"`) must fail closed (never silently archived
    //     without secret scanning).
    let bad_col_src = tmp.path().join("py-bad-col-ident");
    fs::create_dir_all(&bad_col_src).expect("mkdir bad_col_src");
    let bad_col_sql = format!(
        r#"
ALTER TABLE prds ADD COLUMN "bad-col" TEXT;
INSERT INTO projects VALUES ('badcol-demo', 'BadCol Demo', 'Test', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
INSERT INTO prds (id, project_id, title, status, summary, is_default, revision, source_sha256, source_encoding, provenance_state, content_available, created_at, updated_at, "bad-col")
VALUES ('PRD-bc', 'badcol-demo', 'Lean Fixture PRD', 'draft', 'Bad col', 0, 1, '{lean_sha}', 'utf-8', 'available', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z', 'val');
"#
    );
    build_python_v28_db_from_sql(
        &bad_col_src.join("state.db"),
        &bad_col_sql,
        &[("PRD-bc", &lean_bytes)],
    );
    let stage_bc = tmp.path().join("stage-bad-col");
    let (ok_bc, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest.to_str().expect("utf8"),
            "--source",
            bad_col_src.to_str().expect("utf8"),
            "--stage",
            "--stage-dir",
            stage_bc.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(
        !ok_bc,
        "uninspectable non-SQL-ident unknown column must fail closed"
    );
    assert!(!stage_bc.exists());

    // 5b. Oversized unknown column value (> 16 KiB) must fail closed.
    let big_val_src = tmp.path().join("py-big-unknown-val");
    fs::create_dir_all(&big_val_src).expect("mkdir big_val_src");
    let big_val = "A".repeat(20_000);
    let big_val_sql = format!(
        r#"
ALTER TABLE prds ADD COLUMN extra_blob TEXT;
INSERT INTO projects VALUES ('bigval-demo', 'BigVal Demo', 'Test', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
INSERT INTO prds (id, project_id, title, status, summary, is_default, revision, source_sha256, source_encoding, provenance_state, content_available, created_at, updated_at, extra_blob)
VALUES ('PRD-bv', 'bigval-demo', 'Lean Fixture PRD', 'draft', 'Big val', 0, 1, '{lean_sha}', 'utf-8', 'available', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z', '{big_val}');
"#
    );
    build_python_v28_db_from_sql(
        &big_val_src.join("state.db"),
        &big_val_sql,
        &[("PRD-bv", &lean_bytes)],
    );
    let stage_bv = tmp.path().join("stage-big-val");
    let (ok_bv, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest.to_str().expect("utf8"),
            "--source",
            big_val_src.to_str().expect("utf8"),
            "--stage",
            "--stage-dir",
            stage_bv.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(!ok_bv, "oversized unknown column value must fail closed");
    assert!(!stage_bv.exists());

    // 5c. Non-terminal (`stale`) or unrecognized `claims.status` must fail closed with
    //     `unverifiable_source_claims` (never silently treated as benign historical claim).
    let stale_claim_src = tmp.path().join("py-stale-claim");
    fs::create_dir_all(&stale_claim_src).expect("mkdir stale_claim_src");
    let stale_claim_sql = format!(
        r#"
INSERT INTO projects VALUES ('stale-demo', 'Stale Demo', 'Test', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
INSERT INTO prds (id, project_id, title, status, summary, is_default, revision, source_sha256, source_encoding, provenance_state, content_available, created_at, updated_at)
VALUES ('PRD-stale', 'stale-demo', 'Lean Fixture PRD', 'reviewed', 'Stale', 0, 1, '{lean_sha}', 'utf-8', 'available', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
INSERT INTO features VALUES ('F1', 'PRD-stale', 'F1', 'Desc', 'proposed', '[]', '[]');
INSERT INTO tasks (id, feature_id, prd_id, title, description, status, priority, task_type, dependencies, conflict_groups, scores, acceptance_criteria, implementation_notes, verification, likely_files, claims, revision, created_at, updated_at)
VALUES ('T001', 'F1', 'PRD-stale', 'Task', 'Desc', 'drafted', 'high', 'feature', '[]', '[]', '{{}}', '["AC"]', '[]', '{{}}', '[]', '[]', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
INSERT INTO claims (id, task_id, claimed_by, claim_type, status, generation, created_at, lease_expires_at, last_heartbeat_at)
VALUES ('C88880001', 'T001', 'py-worker', 'task', 'stale', 1, '2026-12-01T00:00:00Z', '2026-12-01T04:00:00Z', '2026-12-01T00:00:00Z');
"#
    );
    build_python_v28_db_from_sql(
        &stale_claim_src.join("state.db"),
        &stale_claim_sql,
        &[("PRD-stale", &lean_bytes)],
    );
    let stage_sc = tmp.path().join("stage-stale-claim");
    let (ok_sc, sc_json, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest.to_str().expect("utf8"),
            "--source",
            stale_claim_src.to_str().expect("utf8"),
            "--stage",
            "--stage-dir",
            stage_sc.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(
        !ok_sc,
        "stale claim status must fail closed as unverifiable"
    );
    assert!(
        sc_json["error"]["details"]["conversion_report"]["unsupported"]
            .as_array()
            .expect("unsupported")
            .iter()
            .any(|u| u["code"] == "unverifiable_source_claims"),
        "expected unverifiable_source_claims for stale claim: {sc_json}"
    );
    assert!(!stage_sc.exists());

    // 5d. Non-UTF-8 artifact containing an ASCII secret literal must be caught (no UTF-8 bypass!).
    let bin_sec_src = tmp.path().join("py-nonutf8-secret-artifact");
    fs::create_dir_all(bin_sec_src.join("artifacts")).expect("mkdir artifacts");
    let bin_sec_sql = format!(
        r#"
INSERT INTO projects VALUES ('binsec-demo', 'BinSec Demo', 'Test', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
INSERT INTO prds (id, project_id, title, status, summary, is_default, revision, source_sha256, source_encoding, provenance_state, content_available, created_at, updated_at)
VALUES ('PRD-bs', 'binsec-demo', 'Lean Fixture PRD', 'draft', 'BinSec', 0, 1, '{lean_sha}', 'utf-8', 'available', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
"#
    );
    build_python_v28_db_from_sql(
        &bin_sec_src.join("state.db"),
        &bin_sec_sql,
        &[("PRD-bs", &lean_bytes)],
    );
    let mut non_utf8_payload = vec![0xffu8, 0xfe, 0x00, b'\n'];
    non_utf8_payload.extend_from_slice(synthetic_secret_val.as_bytes());
    non_utf8_payload.push(b'\n');
    fs::write(
        bin_sec_src.join("artifacts").join("dump.bin"),
        &non_utf8_payload,
    )
    .expect("write non-utf8 secret artifact");
    let stage_bs = tmp.path().join("stage-nonutf8-sec");
    let (ok_bs, bs_json, bs_out, bs_err) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest.to_str().expect("utf8"),
            "--source",
            bin_sec_src.to_str().expect("utf8"),
            "--stage",
            "--stage-dir",
            stage_bs.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(
        !ok_bs,
        "non-UTF-8 artifact containing ASCII secret must fail closed"
    );
    assert!(
        bs_json["error"]["details"]["conversion_report"]["unsupported"]
            .as_array()
            .expect("unsupported")
            .iter()
            .any(|u| u["code"] == "secret_in_artifact"),
        "expected secret_in_artifact for non-UTF-8 secret artifact: {bs_json}"
    );
    assert!(!bs_out.contains(&synthetic_secret_val));
    assert!(!bs_err.contains(&synthetic_secret_val));
    assert!(!stage_bs.exists());

    // Final destination remained 100% byte-identical across ALL failure scenarios!
    assert_eq!(dest_before, snapshot_tree_hashes(&dest));
}

// ---------------------------------------------------------------------------
// T020 AC1, AC2, AC3: Apply validated imports, unit backup/replace, CAS,
// active target writer/claim exclusion, crash recovery, per-project outcomes,
// post-import independence, and active/released/unverifiable PRD closure.
// ---------------------------------------------------------------------------

fn exec_python_sqlite_sql(db_path: &Path, sql: &str) {
    let script = r#"
import sqlite3, sys
db_path, sql = sys.argv[1:3]
conn = sqlite3.connect(db_path)
conn.executescript(sql)
conn.commit()
conn.close()
"#;
    let out = Command::new("python3")
        .args(["-c", script, db_path.to_str().expect("utf8"), sql])
        .output()
        .expect("run python3 sqlite3 helper");
    assert!(
        out.status.success(),
        "python3 sqlite3 exec failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn import_apply_idempotent_noop_conflict_replace_backup_cas_writer_claim_and_safety_guards() {
    let tmp = TempDir::new().expect("tempdir");
    let user_home = tmp.path().join("home");
    let rs_home = tmp.path().join("rs-home");
    let py_v1_src = tmp.path().join("py-v1-src");
    let py_v2_src = tmp.path().join("py-v2-src");
    let dest = tmp.path().join("rust-dest");
    fs::create_dir_all(&user_home).expect("mkdir home");
    fs::create_dir_all(&py_v1_src).expect("mkdir v1");
    fs::create_dir_all(&py_v2_src).expect("mkdir v2");

    let prd_v1_bytes = fs::read(fixture_import_dir().join("lean-prd.md")).expect("read lean prd");
    let prd_v1_sha = sha256_hex(&prd_v1_bytes);
    let sql_v1 = format!(
        r#"
INSERT INTO projects VALUES ('proj-v1', 'Project V1', 'V1 test', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
INSERT INTO prds (id, project_id, title, status, summary, is_default, revision, source_sha256, source_encoding, provenance_state, content_available, created_at, updated_at)
VALUES ('PRD-v1', 'proj-v1', 'V1 Import PRD', 'approved', 'V1 summary', 1, 1, '{prd_v1_sha}', 'utf-8', 'available', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
INSERT INTO features VALUES ('F1', 'PRD-v1', 'Core', 'Core feature', 'proposed', '[]', '[]');
INSERT INTO tasks (id, feature_id, prd_id, title, description, status, priority, task_type, dependencies, conflict_groups, scores, acceptance_criteria, implementation_notes, verification, likely_files, claims, revision, created_at, updated_at)
VALUES ('T001', 'F1', 'PRD-v1', 'V1 Task One', 'Desc', 'ready', 'high', 'feature', '[]', '[]', '{{}}', '["V1 works"]', '[]', '{{"commands":["cargo test -q"]}}', '[]', '[]', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
"#
    );
    build_python_v28_db_from_sql(
        &py_v1_src.join("state.db"),
        &sql_v1,
        &[("PRD-v1", &prd_v1_bytes)],
    );

    let prd_v2_bytes =
        fs::read(fixture_import_dir().join("rich-fragment-prd.md")).expect("read rich prd");
    let prd_v2_sha = sha256_hex(&prd_v2_bytes);
    let sql_v2 = format!(
        r#"
INSERT INTO projects VALUES ('proj-v2', 'Project V2', 'V2 test', '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z');
INSERT INTO prds (id, project_id, title, status, summary, is_default, revision, source_sha256, source_encoding, provenance_state, content_available, created_at, updated_at)
VALUES ('PRD-v2', 'proj-v2', 'V2 Replacement PRD', 'approved', 'V2 summary', 1, 1, '{prd_v2_sha}', 'utf-8', 'available', 1, '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z');
INSERT INTO features VALUES ('F1', 'PRD-v2', 'Core V2', 'V2 feature', 'proposed', '[]', '[]');
INSERT INTO tasks (id, feature_id, prd_id, title, description, status, priority, task_type, dependencies, conflict_groups, scores, acceptance_criteria, implementation_notes, verification, likely_files, claims, revision, created_at, updated_at)
VALUES ('T001', 'F1', 'PRD-v2', 'V2 Task Alpha', 'Desc V2', 'ready', 'high', 'feature', '[]', '[]', '{{}}', '["V2 works"]', '[]', '{{"commands":["cargo test -q"]}}', '[]', '[]', 1, '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z');
"#
    );
    build_python_v28_db_from_sql(
        &py_v2_src.join("state.db"),
        &sql_v2,
        &[("PRD-v2", &prd_v2_bytes)],
    );

    let v1_src_before = snapshot_tree_hashes(&py_v1_src);

    // 1. Fresh `--apply` creates destination + `import-receipt.json` (0600) and never mutates source.
    let (ok1, j1, out1, err1) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest.to_str().expect("utf8"),
            "--source",
            py_v1_src.to_str().expect("utf8"),
            "--apply",
            "--json",
        ],
    );
    assert!(ok1, "fresh --apply failed: {out1} / {err1}");
    assert_eq!(j1["data"]["mode"], json!("apply"));
    assert_eq!(j1["data"]["wrote_any_files"], json!(true));
    assert_eq!(
        j1["data"]["project_outcomes"][0]["outcome"],
        json!("applied")
    );
    assert!(dest.join("import-receipt.json").is_file());
    assert!(dest.join("prds/PRD-v1.md").is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dest.join("import-receipt.json"))
            .expect("receipt meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "import-receipt.json must be 0600");
    }
    assert_eq!(v1_src_before, snapshot_tree_hashes(&py_v1_src));
    let dest_after_v1 = snapshot_tree_hashes(&dest);

    // 2. Identical rerun returns idempotent no-op (`unchanged`, `wrote: false`) with 0 destination mutations!
    let (ok2, j2, out2, err2) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest.to_str().expect("utf8"),
            "--source",
            py_v1_src.to_str().expect("utf8"),
            "--apply",
            "--json",
        ],
    );
    assert!(ok2, "idempotent rerun failed: {out2} / {err2}");
    assert_eq!(j2["data"]["wrote_any_files"], json!(false));
    assert_eq!(j2["data"]["all_noop"], json!(true));
    assert_eq!(
        j2["data"]["project_outcomes"][0]["outcome"],
        json!("unchanged")
    );
    assert_eq!(j2["data"]["project_outcomes"][0]["no_op"], json!(true));
    assert_eq!(dest_after_v1, snapshot_tree_hashes(&dest));

    // 3. Changed source (V2) refused by default without `--replace`.
    let (ok_chg, j_chg, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest.to_str().expect("utf8"),
            "--source",
            py_v2_src.to_str().expect("utf8"),
            "--apply",
            "--json",
        ],
    );
    assert!(
        !ok_chg,
        "changed source must refuse existing destination by default"
    );
    assert_eq!(
        j_chg["error"]["details"]["project_outcomes"][0]["error_code"],
        json!("target_conflict")
    );
    assert_eq!(dest_after_v1, snapshot_tree_hashes(&dest));

    // 4. Subsequent Rust edit on destination causes EVEN the identical V1 source to conflict!
    let actor = ActorId::new("rust-editor").expect("actor");
    let now = Timestamp::parse_rfc3339_z("2026-12-03T00:00:00Z").expect("ts");
    {
        let store = Store::open(&dest).expect("open dest");
        store
            .create_task(
                CreateTaskInput {
                    task_id: TaskId::new("T900").expect("T900"),
                    prd_id: PrdId::new("PRD-v1").expect("PRD-v1"),
                    title: "Post-import Rust task".to_owned(),
                    acceptance_criteria: vec!["edited".to_owned()],
                    verification_contract: VerificationContract::default(),
                    depends_on: Vec::new(),
                    conflict_files: Vec::new(),
                    conflict_groups: Vec::new(),
                },
                actor.clone(),
                now,
            )
            .expect("create post-import task");
    }
    let (ok_div, j_div, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest.to_str().expect("utf8"),
            "--source",
            py_v1_src.to_str().expect("utf8"),
            "--apply",
            "--json",
        ],
    );
    assert!(
        !ok_div,
        "subsequent Rust edit on destination must cause identical import to conflict"
    );
    assert_eq!(
        j_div["error"]["details"]["project_outcomes"][0]["error_code"],
        json!("target_conflict")
    );

    // 5. Add an extra destination artifact and verify `--replace` preview lists EVERY existing
    //    PRD and artifact that replacement would remove + live `current_revision`.
    fs::create_dir_all(dest.join("artifacts")).expect("mkdir artifacts");
    fs::write(
        dest.join("artifacts/extra-note.txt"),
        b"custom rust artifact\n",
    )
    .expect("write artifact");
    let (ok_prev, j_prev, out_prev, err_prev) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest.to_str().expect("utf8"),
            "--source",
            py_v2_src.to_str().expect("utf8"),
            "--replace",
            "--json",
        ],
    );
    assert!(ok_prev, "replace preview failed: {out_prev} / {err_prev}");
    let proj_prev = &j_prev["data"]["projects"][0];
    assert_eq!(proj_prev["status"], json!("replace_preview"));
    let conflict = &proj_prev["conflict"];
    let removed = conflict["removed_on_replace"]
        .as_array()
        .expect("removed_on_replace array");
    assert!(
        removed.iter().any(|v| v == "prds/PRD-v1.md"),
        "preview must list existing PRD: {removed:?}"
    );
    assert!(
        removed.iter().any(|v| v == "artifacts/extra-note.txt"),
        "preview must list existing artifact: {removed:?}"
    );
    let live_rev = conflict["current_revision"]["revision_id"]
        .as_str()
        .expect("current_revision.revision_id")
        .to_owned();

    let dest_before_guards = snapshot_tree_hashes(&dest);

    // 6. Unexpected `--expected-revision` fails closed BEFORE backup or replacement.
    let (ok_bad_rev, j_bad_rev, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest.to_str().expect("utf8"),
            "--source",
            py_v2_src.to_str().expect("utf8"),
            "--replace",
            "--apply",
            "--expected-revision",
            "seq:999:events:0000000000000000000000000000000000000000000000000000000000000000",
            "--json",
        ],
    );
    assert!(!ok_bad_rev, "wrong expected revision must fail closed");
    assert_eq!(
        j_bad_rev["error"]["details"]["project_outcomes"][0]["error_code"],
        json!("unexpected_destination_revision")
    );
    assert_eq!(dest_before_guards, snapshot_tree_hashes(&dest));
    assert!(!rs_home.join(".import-backups").exists());

    // 7. Active target claim blocks `--replace --apply` BEFORE backup/replacement.
    let claim_id = ClaimId::new("CLM-T020-TGT1").expect("claim id");
    {
        let store = Store::open(&dest).expect("open dest");
        let ts_claim = Timestamp::parse_rfc3339_z("2026-12-03T00:01:00Z").expect("ts");
        let approval = anvil_core::ApprovalAuthority::HumanConfirmed {
            approver: actor.clone(),
            confirmed: true,
        };
        store
            .transition_prd(
                &PrdId::new("PRD-v1").expect("PRD-v1"),
                PrdStatus::Approved,
                Some("approved in Rust".to_owned()),
                Some(&approval),
                actor.clone(),
                ts_claim,
            )
            .expect("approve prd in rust");
        store
            .transition_task(
                &TaskId::new("T001").expect("T001"),
                TaskStatus::Ready,
                None,
                actor.clone(),
                ts_claim,
            )
            .expect("mark T001 ready in rust");
        store
            .claim_task(ClaimTaskInput {
                task_id: TaskId::new("T001").expect("T001"),
                claim_id: claim_id.clone(),
                holder: actor.clone(),
                lease_ttl_secs: 3600,
                max_claim_age_secs: 7200,
                identity: ClaimIdentity::default(),
                now: ts_claim,
            })
            .expect("claim target task");
    }
    let (ok_tclaim, j_tclaim, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest.to_str().expect("utf8"),
            "--source",
            py_v2_src.to_str().expect("utf8"),
            "--replace",
            "--apply",
            "--json",
        ],
    );
    assert!(!ok_tclaim, "active target claim must block replacement");
    assert_eq!(
        j_tclaim["error"]["details"]["project_outcomes"][0]["error_code"],
        json!("active_destination_claims")
    );
    assert!(
        !j_tclaim["error"]["details"]["project_outcomes"][0]["active_claim_blockers"]
            .as_array()
            .expect("blockers")
            .is_empty()
    );
    // Release the target claim cleanly.
    {
        let store = Store::open(&dest).expect("open dest");
        store
            .release_claim(
                &claim_id,
                "finished before replacement",
                actor.clone(),
                Timestamp::parse_rfc3339_z("2026-12-03T00:02:00Z").expect("ts"),
            )
            .expect("release target claim");
    }

    // 8. Active target writer (`state.lock` held AND non-empty `state.db-wal`) fail closed BEFORE replacement.
    {
        let lock_file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dest.join("state.lock"))
            .expect("open dest state.lock");
        lock_file.lock().expect("hold dest state.lock");
        let (ok_lock, j_lock, _, _) = run_cli_with_env(
            None,
            &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
            &[
                "import",
                "--state-dir",
                dest.to_str().expect("utf8"),
                "--source",
                py_v2_src.to_str().expect("utf8"),
                "--replace",
                "--apply",
                "--json",
            ],
        );
        assert!(
            !ok_lock,
            "held destination state.lock must block replacement"
        );
        assert_eq!(
            j_lock["error"]["details"]["project_outcomes"][0]["error_code"],
            json!("active_destination_writer")
        );
    }
    {
        let fake_wal = dest.join("state.db-wal");
        fs::write(&fake_wal, b"uncheckpointed wal bytes").expect("write fake wal");
        let (ok_wal, j_wal, _, _) = run_cli_with_env(
            None,
            &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
            &[
                "import",
                "--state-dir",
                dest.to_str().expect("utf8"),
                "--source",
                py_v2_src.to_str().expect("utf8"),
                "--replace",
                "--apply",
                "--json",
            ],
        );
        assert!(!ok_wal, "non-empty destination WAL must block replacement");
        assert_eq!(
            j_wal["error"]["details"]["project_outcomes"][0]["error_code"],
            json!("active_destination_writer")
        );
        fs::remove_file(&fake_wal).expect("remove fake wal");
    }

    // 9. Source/destination overlap and symlink escape fail closed BEFORE replacement.
    let (ok_ov, j_ov, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest.to_str().expect("utf8"),
            "--source",
            dest.to_str().expect("utf8"),
            "--replace",
            "--apply",
            "--json",
        ],
    );
    assert!(!ok_ov, "source/destination overlap must fail closed");
    assert_eq!(
        j_ov["error"]["details"]["project_outcomes"][0]["error_code"],
        json!("source_target_overlap")
    );

    #[cfg(unix)]
    {
        let outside = tmp.path().join("outside-secret.txt");
        fs::write(&outside, b"do not touch").expect("write outside");
        let bad_link = dest.join("artifacts/escape-link.txt");
        std::os::unix::fs::symlink(&outside, &bad_link).expect("symlink");
        let (ok_sym, _, _, _) = run_cli_with_env(
            None,
            &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
            &[
                "import",
                "--state-dir",
                dest.to_str().expect("utf8"),
                "--source",
                py_v2_src.to_str().expect("utf8"),
                "--replace",
                "--apply",
                "--json",
            ],
        );
        assert!(
            !ok_sym,
            "symlink inside destination must fail before replacement"
        );
        fs::remove_file(&bad_link).expect("remove symlink");
    }

    // 10. Explicit `--replace --apply --expected-revision <current>` backs up the whole destination
    //     as a unit and atomically replaces it WITHOUT merging event histories!
    let (ok_prev2, j_prev2, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest.to_str().expect("utf8"),
            "--source",
            py_v2_src.to_str().expect("utf8"),
            "--replace",
            "--json",
        ],
    );
    assert!(ok_prev2);
    let current_rev = j_prev2["data"]["projects"][0]["conflict"]["current_revision"]["revision_id"]
        .as_str()
        .expect("current revision id")
        .to_owned();
    assert_ne!(
        current_rev, live_rev,
        "claiming and releasing a task must advance destination revision"
    );

    let (ok_rep, j_rep, out_rep, err_rep) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest.to_str().expect("utf8"),
            "--source",
            py_v2_src.to_str().expect("utf8"),
            "--replace",
            "--apply",
            "--expected-revision",
            &current_rev,
            "--json",
        ],
    );
    assert!(
        ok_rep,
        "explicit --replace --apply failed: {out_rep} / {err_rep}"
    );
    let rep_outcome = &j_rep["data"]["project_outcomes"][0];
    assert_eq!(rep_outcome["outcome"], json!("replaced"));
    assert_eq!(rep_outcome["wrote"], json!(true));
    let backup_dir = PathBuf::from(rep_outcome["backup_dir"].as_str().expect("backup_dir"));
    let backup_manifest_sha = rep_outcome["backup_manifest_sha256"]
        .as_str()
        .expect("backup_manifest_sha256");
    let manifest_bytes =
        fs::read(backup_dir.join("backup-manifest.json")).expect("read backup-manifest.json");
    assert_eq!(sha256_hex(&manifest_bytes), backup_manifest_sha);
    assert_eq!(
        fs::read(backup_dir.join("state/artifacts/extra-note.txt")).expect("backed up artifact"),
        b"custom rust artifact\n"
    );
    assert!(backup_dir.join("state/prds/PRD-v1.md").is_file());

    // Destination was replaced as a unit: V2 PRD present, V1 PRD & artifact gone, zero merged history!
    assert!(dest.join("prds/PRD-v2.md").is_file());
    assert!(!dest.join("prds/PRD-v1.md").exists());
    assert!(!dest.join("artifacts/extra-note.txt").exists());
    let mut ro = ReadOnlyStore::open(&dest).expect("open replaced dest");
    let replay = ro
        .verify_replay_equivalence_readonly()
        .expect("replay check");
    assert!(replay.matches);
    let snap = ro.canonical_snapshot().expect("snapshot");
    assert!(
        snap.document
            .prds
            .iter()
            .any(|p| p.prd_id.as_str() == "PRD-v2")
    );
    assert!(
        !snap
            .document
            .prds
            .iter()
            .any(|p| p.prd_id.as_str() == "PRD-v1"),
        "replacement must never merge old and new event histories"
    );
    assert!(
        !snap
            .document
            .tasks
            .iter()
            .any(|t| t.task_id.as_str() == "T900"),
        "post-import V1 task must not survive unit replacement"
    );
}

#[test]
fn import_apply_crash_recovery_from_verified_backup_completed_receipt_and_multi_project_explicit_outcomes()
 {
    let tmp = TempDir::new().expect("tempdir");
    let user_home = tmp.path().join("home");
    let rs_home = tmp.path().join("rs-home");
    let py_v1 = tmp.path().join("py-v1");
    let py_v2 = tmp.path().join("py-v2");
    let dest = tmp.path().join("dest-state");
    fs::create_dir_all(&user_home).expect("mkdir home");
    fs::create_dir_all(&py_v1).expect("mkdir v1");
    fs::create_dir_all(&py_v2).expect("mkdir v2");

    let md1 = fs::read(fixture_import_dir().join("lean-prd.md")).expect("read lean prd");
    let md2 = fs::read(fixture_import_dir().join("rich-fragment-prd.md")).expect("read rich prd");
    let sha1 = sha256_hex(&md1);
    let sha2 = sha256_hex(&md2);

    let sql1 = format!(
        r#"
INSERT INTO projects VALUES ('rec-v1', 'Rec V1', 'V1', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
INSERT INTO prds (id, project_id, title, status, summary, is_default, revision, source_sha256, source_encoding, provenance_state, content_available, created_at, updated_at)
VALUES ('PRD-rec1', 'rec-v1', 'Recovery V1', 'approved', 'V1', 1, 1, '{sha1}', 'utf-8', 'available', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
"#
    );
    let sql2 = format!(
        r#"
INSERT INTO projects VALUES ('rec-v2', 'Rec V2', 'V2', '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z');
INSERT INTO prds (id, project_id, title, status, summary, is_default, revision, source_sha256, source_encoding, provenance_state, content_available, created_at, updated_at)
VALUES ('PRD-rec2', 'rec-v2', 'Recovery V2', 'approved', 'V2', 1, 1, '{sha2}', 'utf-8', 'available', 1, '2026-12-02T00:00:00Z', '2026-12-02T00:00:00Z');
"#
    );
    build_python_v28_db_from_sql(&py_v1.join("state.db"), &sql1, &[("PRD-rec1", &md1)]);
    build_python_v28_db_from_sql(&py_v2.join("state.db"), &sql2, &[("PRD-rec2", &md2)]);

    // Apply V1, then replace with V2 once to obtain a genuine verified unit backup of V1!
    let (ok_v1, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest.to_str().expect("utf8"),
            "--source",
            py_v1.to_str().expect("utf8"),
            "--apply",
            "--json",
        ],
    );
    assert!(ok_v1);
    let v1_hashes = snapshot_tree_hashes(&dest);

    let (ok_rep, j_rep, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest.to_str().expect("utf8"),
            "--source",
            py_v2.to_str().expect("utf8"),
            "--replace",
            "--apply",
            "--json",
        ],
    );
    assert!(ok_rep);
    let v1_backup_dir = j_rep["data"]["project_outcomes"][0]["backup_dir"]
        .as_str()
        .expect("backup_dir")
        .to_owned();
    let v1_backup_manifest_sha = j_rep["data"]["project_outcomes"][0]["backup_manifest_sha256"]
        .as_str()
        .expect("backup_manifest_sha256")
        .to_owned();
    let v2_receipt: Value = serde_json::from_slice(
        &fs::read(dest.join("import-receipt.json")).expect("read v2 receipt"),
    )
    .expect("parse v2 receipt");

    let txn_path = tmp.path().join(".dest-state.import-txn.json");

    // 1. Interrupted AFTER completed swap (destination already has valid completed V2 receipt,
    //    but crashed before deleting `.import-txn.json`): retry recognizes completed receipt!
    let completed_txn = json!({
        "txn_version": 1,
        "txn_id": "txn-completed-sim",
        "created_at": "2026-12-03T00:00:00Z",
        "phase": "swapping",
        "target_state_dir": dest.display().to_string(),
        "previous_target_existed": true,
        "backup_dir": v1_backup_dir,
        "backup_manifest_sha256": v1_backup_manifest_sha,
        "expected_receipt_import_id": v2_receipt["import_id"],
        "expected_staged_state_sha256": v2_receipt["imported_state_sha256"],
        "expected_staged_events_sha256": v2_receipt["imported_events_sha256"],
    });
    fs::write(
        &txn_path,
        serde_json::to_vec_pretty(&completed_txn).expect("json"),
    )
    .expect("write completed txn");

    let (ok_rec_done, j_rec_done, out_rd, err_rd) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest.to_str().expect("utf8"),
            "--source",
            py_v2.to_str().expect("utf8"),
            "--apply",
            "--json",
        ],
    );
    assert!(
        ok_rec_done,
        "retry after completed swap must recognize completed receipt: {out_rd} / {err_rd}"
    );
    assert_eq!(
        j_rec_done["data"]["project_outcomes"][0]["outcome"],
        json!("unchanged")
    );
    assert_eq!(
        j_rec_done["data"]["project_outcomes"][0]["recovery_action"],
        json!("recognized_completed_receipt")
    );
    assert!(
        !txn_path.exists(),
        "completed txn journal must be cleaned up"
    );

    // 2. Interrupted MID-REPLACE (half-converted destination: missing `state.db`, stray `half.tmp`):
    //    retry WITHOUT `--replace` recovers V1 byte-for-byte from verified backup and refuses overwrite!
    fs::remove_dir_all(&dest).expect("remove dest");
    fs::create_dir_all(&dest).expect("mkdir broken dest");
    fs::write(dest.join("half-converted.tmp"), b"partial crash garbage").expect("write half");
    let crashed_txn = json!({
        "txn_version": 1,
        "txn_id": "txn-crashed-mid-swap",
        "created_at": "2026-12-03T00:05:00Z",
        "phase": "swapping",
        "target_state_dir": dest.display().to_string(),
        "previous_target_existed": true,
        "backup_dir": v1_backup_dir,
        "backup_manifest_sha256": v1_backup_manifest_sha,
        "expected_receipt_import_id": "imp-never-finished",
        "expected_staged_state_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
        "expected_staged_events_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
    });
    fs::write(
        &txn_path,
        serde_json::to_vec_pretty(&crashed_txn).expect("json"),
    )
    .expect("write crashed txn");

    let (ok_rec_bak, j_rec_bak, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest.to_str().expect("utf8"),
            "--source",
            py_v2.to_str().expect("utf8"),
            "--apply",
            "--json",
        ],
    );
    assert!(
        !ok_rec_bak,
        "retry without --replace must recover V1 and refuse overwrite with V2"
    );
    assert_eq!(
        j_rec_bak["error"]["details"]["project_outcomes"][0]["recovery_action"],
        json!("restored_previous_destination_from_backup")
    );
    assert_eq!(
        j_rec_bak["error"]["details"]["project_outcomes"][0]["error_code"],
        json!("target_conflict")
    );
    assert!(!txn_path.exists());
    assert!(!dest.join("half-converted.tmp").exists());
    // Every non-lock file in V1 was restored byte-for-byte!
    for (rel, expected_hash) in &v1_hashes {
        let rel_str = rel.to_string_lossy();
        if rel_str == "state.lock" || rel_str.ends_with("-wal") || rel_str.ends_with("-shm") {
            continue;
        }
        if dest.join(rel).is_dir() {
            continue;
        }
        let restored = fs::read(dest.join(rel)).expect("restored file missing");
        assert_eq!(
            &sha256_hex(&restored),
            expected_hash,
            "restored file {} must match V1 byte-for-byte",
            rel.display()
        );
    }

    // 3. Tampered backup during interrupted replacement fails closed (`corrupt_backup_recovery_failed`)!
    let tampered_backup_dir = tmp.path().join("tampered-backup");
    fs::create_dir_all(tampered_backup_dir.join("state")).expect("mkdir tampered");
    fs::copy(
        Path::new(&v1_backup_dir).join("backup-manifest.json"),
        tampered_backup_dir.join("backup-manifest.json"),
    )
    .expect("copy manifest");
    fs::write(
        tampered_backup_dir.join("state/events.jsonl"),
        b"tampered!\n",
    )
    .expect("tamper events");
    let bad_txn = json!({
        "txn_version": 1,
        "txn_id": "txn-tampered-backup",
        "created_at": "2026-12-03T00:06:00Z",
        "phase": "swapping",
        "target_state_dir": dest.display().to_string(),
        "previous_target_existed": true,
        "backup_dir": tampered_backup_dir.display().to_string(),
        "backup_manifest_sha256": v1_backup_manifest_sha,
        "expected_receipt_import_id": "imp-never-finished",
        "expected_staged_state_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
        "expected_staged_events_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
    });
    fs::write(
        &txn_path,
        serde_json::to_vec_pretty(&bad_txn).expect("json"),
    )
    .expect("write bad txn");
    let (ok_tamp, j_tamp, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest.to_str().expect("utf8"),
            "--source",
            py_v2.to_str().expect("utf8"),
            "--replace",
            "--apply",
            "--json",
        ],
    );
    assert!(!ok_tamp, "tampered backup must fail closed during recovery");
    assert_eq!(
        j_tamp["error"]["details"]["project_outcomes"][0]["error_code"],
        json!("corrupt_backup_recovery_failed")
    );
    fs::remove_file(&txn_path).expect("cleanup bad txn");

    // 4. Multi-project `--source <legacy_home> --apply` where Project A succeeds and Project B
    //    fails (active source claim): exits non-zero while reporting explicit outcomes for BOTH!
    let legacy_home = tmp.path().join("legacy-multi-home");
    let repo_good = tmp.path().join("repo-good");
    let repo_bad = tmp.path().join("repo-bad");
    fs::create_dir_all(&repo_good).expect("mkdir repo_good");
    fs::create_dir_all(&repo_bad).expect("mkdir repo_bad");
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&repo_good)
            .status()
            .expect("git init good")
            .success()
    );
    assert!(
        Command::new("git")
            .args(["init", "-q"])
            .current_dir(&repo_bad)
            .status()
            .expect("git init bad")
            .success()
    );
    let good_canon = fs::canonicalize(&repo_good).expect("canon good");
    let bad_canon = fs::canonicalize(&repo_bad).expect("canon bad");

    let good_key = workspace_key_for_root(&good_canon);
    let bad_key = workspace_key_for_root(&bad_canon);
    let good_src = legacy_home
        .join("workspaces")
        .join(&good_key)
        .join(".anvil");
    let bad_src = legacy_home.join("workspaces").join(&bad_key).join(".anvil");
    fs::create_dir_all(&good_src).expect("mkdir good src");
    fs::create_dir_all(&bad_src).expect("mkdir bad src");
    fs::create_dir_all(legacy_home.join("web")).expect("mkdir web");

    build_python_v28_db_from_sql(&good_src.join("state.db"), &sql1, &[("PRD-rec1", &md1)]);

    let sql_blocked = format!(
        r#"
INSERT INTO projects VALUES ('blk', 'Blocked Proj', 'Blocked', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
INSERT INTO prds (id, project_id, title, status, summary, is_default, revision, source_sha256, source_encoding, provenance_state, content_available, created_at, updated_at)
VALUES ('PRD-blk', 'blk', 'Recovery V2', 'approved', 'Blocked', 1, 1, '{sha2}', 'utf-8', 'available', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
INSERT INTO features VALUES ('F1', 'PRD-blk', 'F1', 'Desc', 'proposed', '[]', '[]');
INSERT INTO tasks (id, feature_id, prd_id, title, description, status, priority, task_type, dependencies, conflict_groups, scores, acceptance_criteria, implementation_notes, verification, likely_files, claims, revision, created_at, updated_at)
VALUES ('T001', 'F1', 'PRD-blk', 'Blocked Task', 'Desc', 'claimed', 'high', 'feature', '[]', '[]', '{{}}', '["AC"]', '[]', '{{}}', '[]', '["C11110001"]', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
INSERT INTO claims (id, task_id, claimed_by, claim_type, status, generation, created_at, lease_expires_at, last_heartbeat_at)
VALUES ('C11110001', 'T001', 'legacy-worker', 'task', 'active', 1, '2026-12-01T00:00:00Z', '2026-12-02T00:00:00Z', '2026-12-01T00:00:00Z');
"#
    );
    build_python_v28_db_from_sql(
        &bad_src.join("state.db"),
        &sql_blocked,
        &[("PRD-blk", &md2)],
    );

    let ws_reg = json!({
        "schema_id": "anvil.web.workspaces.v1",
        "repositories": [
            { "id": "aaaa", "label": "Good", "root": good_canon.display().to_string(), "project_id": "rec-v1", "expected_schema_version": 28, "source": "web_ui" },
            { "id": "bbbb", "label": "Bad", "root": bad_canon.display().to_string(), "project_id": "blk", "expected_schema_version": 28, "source": "web_ui" }
        ]
    });
    fs::write(
        legacy_home.join("web/workspaces.json"),
        serde_json::to_vec_pretty(&ws_reg).expect("ws reg"),
    )
    .expect("write ws reg");

    let multi_rs_home = tmp.path().join("multi-rs-home");
    let (ok_multi, j_multi, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &multi_rs_home)],
        &[
            "import",
            "--source",
            legacy_home.to_str().expect("utf8"),
            "--apply",
            "--json",
        ],
    );
    assert!(
        !ok_multi,
        "partial multi-project failure must exit non-zero"
    );
    let outcomes = j_multi["error"]["details"]["project_outcomes"]
        .as_array()
        .expect("project_outcomes array");
    assert_eq!(
        outcomes.len(),
        2,
        "must report explicit outcome for every project: {outcomes:#?}"
    );
    assert_eq!(
        j_multi["error"]["details"]["summary"]["applied_count"],
        json!(1)
    );
    assert_eq!(
        j_multi["error"]["details"]["summary"]["refused_count"],
        json!(1)
    );

    let good_out = outcomes
        .iter()
        .find(|o| o["project_key"].as_str() == Some(good_key.as_str()))
        .expect("good project outcome");
    assert_eq!(good_out["outcome"], json!("applied"));
    assert_eq!(good_out["wrote"], json!(true));
    assert!(
        multi_rs_home
            .join("workspaces")
            .join(&good_key)
            .join(ANVIL_STATE_DIRNAME)
            .join("import-receipt.json")
            .is_file()
    );

    let bad_out = outcomes
        .iter()
        .find(|o| o["project_key"].as_str() == Some(bad_key.as_str()))
        .expect("bad project outcome");
    assert_eq!(bad_out["outcome"], json!("refused"));
    assert_eq!(bad_out["wrote"], json!(false));
    assert_eq!(bad_out["error_code"], json!("active_source_claims"));
    assert!(
        !multi_rs_home
            .join("workspaces")
            .join(&bad_key)
            .join(ANVIL_STATE_DIRNAME)
            .exists(),
        "blocked project destination must never be created"
    );
}

#[test]
fn import_apply_post_import_independence_zero_lease_transfer_and_active_released_unverifiable_prd_closure()
 {
    let tmp = TempDir::new().expect("tempdir");
    let user_home = tmp.path().join("home");
    let rs_home = tmp.path().join("rs-home");
    let py_src = tmp.path().join("py-multi-prd");
    let dest_active = tmp.path().join("dest-active");
    let dest_clean = tmp.path().join("dest-clean");
    let dest_dep = tmp.path().join("dest-dep");
    fs::create_dir_all(&user_home).expect("mkdir home");
    fs::create_dir_all(&py_src).expect("mkdir py_src");

    let md_active = fs::read(fixture_import_dir().join("lean-prd.md")).expect("read lean prd");
    let md_clean =
        fs::read(fixture_import_dir().join("rich-fragment-prd.md")).expect("read rich prd");
    let md_dep = md_active.clone();

    let sha_active = sha256_hex(&md_active);
    let sha_clean = sha256_hex(&md_clean);
    let sha_dep = sha256_hex(&md_dep);

    let sql = format!(
        r#"
INSERT INTO projects VALUES ('multi-prd', 'Multi PRD', 'Closure test', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
INSERT INTO prds (id, project_id, title, status, summary, is_default, revision, source_sha256, source_encoding, provenance_state, content_available, created_at, updated_at)
VALUES
  ('PRD-active', 'multi-prd', 'Active PRD', 'approved', 'Active', 1, 1, '{sha_active}', 'utf-8', 'available', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'),
  ('PRD-clean', 'multi-prd', 'Clean PRD', 'approved', 'Clean', 0, 1, '{sha_clean}', 'utf-8', 'available', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'),
  ('PRD-dep', 'multi-prd', 'Dependent PRD', 'approved', 'Dep', 0, 1, '{sha_dep}', 'utf-8', 'available', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
INSERT INTO features VALUES
  ('F-act', 'PRD-active', 'Active F', 'Desc', 'proposed', '[]', '[]'),
  ('F-cln', 'PRD-clean', 'Clean F', 'Desc', 'proposed', '[]', '[]'),
  ('F-dep', 'PRD-dep', 'Dep F', 'Desc', 'proposed', '[]', '[]');
INSERT INTO tasks (id, feature_id, prd_id, title, description, status, priority, task_type, dependencies, conflict_groups, scores, acceptance_criteria, implementation_notes, verification, likely_files, claims, revision, created_at, updated_at)
VALUES
  ('T001', 'F-act', 'PRD-active', 'Active Claim Task', 'Desc', 'claimed', 'high', 'feature', '[]', '[]', '{{}}', '["AC1"]', '[]', '{{"commands":["cargo test -q"]}}', '[]', '["C77770001"]', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'),
  ('T002', 'F-cln', 'PRD-clean', 'Independent Clean Task', 'Desc', 'ready', 'high', 'feature', '[]', '[]', '{{}}', '["AC2"]', '[]', '{{"commands":["cargo test -q"]}}', '[]', '[]', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'),
  ('T003', 'F-dep', 'PRD-dep', 'Cross-PRD Dep Task', 'Desc', 'drafted', 'high', 'feature', '["T001"]', '[]', '{{}}', '["AC3"]', '[]', '{{"commands":["cargo test -q"]}}', '[]', '[]', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
INSERT INTO claims (id, task_id, claimed_by, claim_type, status, generation, created_at, lease_expires_at, last_heartbeat_at)
VALUES ('C77770001', 'T001', 'legacy-session-agent', 'task', 'active', 1, '2026-12-01T00:00:00Z', '2026-12-02T00:00:00Z', '2026-12-01T00:00:00Z');
"#
    );
    build_python_v28_db_from_sql(
        &py_src.join("state.db"),
        &sql,
        &[
            ("PRD-active", &md_active),
            ("PRD-clean", &md_clean),
            ("PRD-dep", &md_dep),
        ],
    );
    let src_before_active = snapshot_tree_hashes(&py_src);

    // 1. Active claim case: preview reports blockers; apply returns non-zero without creating
    //    destination or changing source claims!
    let (ok_prev_act, j_prev_act, out_pa, err_pa) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest_active.to_str().expect("utf8"),
            "--prd",
            "PRD-active",
            "--source",
            py_src.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(
        ok_prev_act,
        "preview should succeed while reporting blocker: {out_pa} / {err_pa}"
    );
    assert_eq!(
        j_prev_act["data"]["projects"][0]["status"],
        json!("blocked")
    );
    let blockers = j_prev_act["data"]["projects"][0]["active_claim_blockers"]
        .as_array()
        .expect("active_claim_blockers");
    assert!(
        blockers.iter().any(|b| b["claim_id"] == "C77770001"),
        "preview must report active source claim blocker C77770001: {blockers:?}"
    );
    assert!(!dest_active.exists());

    let (ok_apply_act, j_apply_act, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest_active.to_str().expect("utf8"),
            "--prd",
            "PRD-active",
            "--source",
            py_src.to_str().expect("utf8"),
            "--apply",
            "--json",
        ],
    );
    assert!(
        !ok_apply_act,
        "apply with active source claim must return non-zero"
    );
    assert_eq!(
        j_apply_act["error"]["details"]["project_outcomes"][0]["error_code"],
        json!("active_source_claims")
    );
    assert!(
        !dest_active.exists(),
        "blocked PRD must not create destination"
    );
    assert_eq!(src_before_active, snapshot_tree_hashes(&py_src));

    // 2. Other selected PRDs proceed ONLY with complete dependency closure:
    //    `PRD-clean` succeeds, while `PRD-dep` (depends on `PRD-active`'s `T001`) fails closed!
    let (ok_clean, j_clean, out_cln, err_cln) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest_clean.to_str().expect("utf8"),
            "--prd",
            "PRD-clean",
            "--source",
            py_src.to_str().expect("utf8"),
            "--apply",
            "--json",
        ],
    );
    assert!(
        ok_clean,
        "independent PRD-clean must succeed: {out_cln} / {err_cln}"
    );
    assert_eq!(
        j_clean["data"]["project_outcomes"][0]["outcome"],
        json!("applied")
    );
    assert!(dest_clean.join("prds/PRD-clean.md").is_file());

    let (ok_dep, j_dep, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest_dep.to_str().expect("utf8"),
            "--prd",
            "PRD-dep",
            "--source",
            py_src.to_str().expect("utf8"),
            "--apply",
            "--json",
        ],
    );
    assert!(
        !ok_dep,
        "PRD-dep with incomplete dependency closure must fail closed"
    );
    assert!(
        j_dep["error"]["details"]["project_outcomes"][0]["conversion_report"]["missing"]
            .as_array()
            .expect("missing")
            .iter()
            .any(|m| m["code"] == "outside_selection_dependency"),
        "expected outside_selection_dependency: {j_dep}"
    );
    assert!(!dest_dep.exists());

    // 3. Stale claim status -> still blocks preview & apply (`unverifiable_source_claims`).
    exec_python_sqlite_sql(
        &py_src.join("state.db"),
        "UPDATE claims SET status = 'stale' WHERE id = 'C77770001';",
    );
    let (ok_stale_prev, j_stale_prev, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest_active.to_str().expect("utf8"),
            "--prd",
            "PRD-active",
            "--source",
            py_src.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(ok_stale_prev);
    assert_eq!(
        j_stale_prev["data"]["projects"][0]["status"],
        json!("blocked")
    );

    let (ok_stale_app, j_stale_app, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest_active.to_str().expect("utf8"),
            "--prd",
            "PRD-active",
            "--source",
            py_src.to_str().expect("utf8"),
            "--apply",
            "--json",
        ],
    );
    assert!(!ok_stale_app, "stale source claim must block apply");
    assert_eq!(
        j_stale_app["error"]["details"]["project_outcomes"][0]["error_code"],
        json!("unverifiable_source_claims")
    );
    assert!(!dest_active.exists());

    // 4. Release the claim in source, but add non-empty `-wal` -> unverifiable still blocks!
    exec_python_sqlite_sql(
        &py_src.join("state.db"),
        "UPDATE claims SET status = 'released' WHERE id = 'C77770001'; UPDATE tasks SET status = 'ready' WHERE id = 'T001';",
    );
    let py_wal = py_src.join("state.db-wal");
    fs::write(&py_wal, b"active python wal frame").expect("write py wal");
    let (ok_wal_app, j_wal_app, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest_active.to_str().expect("utf8"),
            "--prd",
            "PRD-active",
            "--source",
            py_src.to_str().expect("utf8"),
            "--apply",
            "--json",
        ],
    );
    assert!(!ok_wal_app, "unverifiable non-empty WAL must block apply");
    assert_eq!(
        j_wal_app["error"]["details"]["project_outcomes"][0]["error_code"],
        json!("unverifiable_source_claims")
    );
    assert!(!dest_active.exists());
    fs::remove_file(&py_wal).expect("remove py wal");

    // 5. Released claim + clean source -> revalidated preview is Mapped & apply succeeds with
    //    ZERO active claims / leases transferred!
    let (ok_rel_prev, j_rel_prev, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest_active.to_str().expect("utf8"),
            "--prd",
            "PRD-active",
            "--source",
            py_src.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(ok_rel_prev);
    assert_eq!(j_rel_prev["data"]["projects"][0]["status"], json!("mapped"));

    let (ok_rel_app, j_rel_app, out_ra, err_ra) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dest_active.to_str().expect("utf8"),
            "--prd",
            "PRD-active",
            "--source",
            py_src.to_str().expect("utf8"),
            "--apply",
            "--json",
        ],
    );
    assert!(
        ok_rel_app,
        "released claim revalidated apply failed: {out_ra} / {err_ra}"
    );
    assert_eq!(
        j_rel_app["data"]["project_outcomes"][0]["outcome"],
        json!("applied")
    );

    let mut ro_act = ReadOnlyStore::open(&dest_active).expect("open imported active dest");
    let snap_act = ro_act.canonical_snapshot().expect("snapshot");
    assert_eq!(snap_act.document.status.active_claim_count, 0);
    assert_eq!(snap_act.document.status.conflict_lock_count, 0);
    assert!(
        snap_act.document.claims.is_empty(),
        "no legacy claim or session lease may become a Rust claim"
    );

    // 6. Post-import independence: Rust edits/claims never touch legacy source, and legacy
    //    edits/claims never touch Rust destination!
    let src_before_rust_edit = snapshot_tree_hashes(&py_src);
    {
        let store = Store::open(&dest_active).expect("open rust dest");
        let rust_actor = ActorId::new("rust-independent-agent").expect("actor");
        let ts = Timestamp::parse_rfc3339_z("2026-12-04T00:00:00Z").expect("ts");
        let approval = anvil_core::ApprovalAuthority::HumanConfirmed {
            approver: rust_actor.clone(),
            confirmed: true,
        };
        store
            .transition_prd(
                &PrdId::new("PRD-active").expect("PRD-active"),
                PrdStatus::Approved,
                Some("approved post-import".to_owned()),
                Some(&approval),
                rust_actor.clone(),
                ts,
            )
            .expect("approve imported prd");
        store
            .transition_task(
                &TaskId::new("T001").expect("T001"),
                TaskStatus::Ready,
                None,
                rust_actor.clone(),
                ts,
            )
            .expect("ready imported task");
        store
            .claim_task(ClaimTaskInput {
                task_id: TaskId::new("T001").expect("T001"),
                claim_id: ClaimId::new("CLM-RUST-INDEP1").expect("claim"),
                holder: rust_actor.clone(),
                lease_ttl_secs: 1800,
                max_claim_age_secs: 3600,
                identity: ClaimIdentity::default(),
                now: ts,
            })
            .expect("rust claim");
        store
            .create_task(
                CreateTaskInput {
                    task_id: TaskId::new("T999").expect("T999"),
                    prd_id: PrdId::new("PRD-active").expect("PRD-active"),
                    title: "Rust-only task".to_owned(),
                    acceptance_criteria: vec!["isolated".to_owned()],
                    verification_contract: VerificationContract::default(),
                    depends_on: Vec::new(),
                    conflict_files: Vec::new(),
                    conflict_groups: Vec::new(),
                },
                rust_actor,
                Timestamp::parse_rfc3339_z("2026-12-04T00:01:00Z").expect("ts"),
            )
            .expect("rust create_task");
    }
    assert_eq!(
        src_before_rust_edit,
        snapshot_tree_hashes(&py_src),
        "Rust edits and claims must never alter legacy source files or claims"
    );

    let dest_before_legacy_edit = snapshot_tree_hashes(&dest_active);
    exec_python_sqlite_sql(
        &py_src.join("state.db"),
        "INSERT INTO claims (id, task_id, claimed_by, claim_type, status, generation, created_at, lease_expires_at, last_heartbeat_at) \
         VALUES ('C77779999', 'T001', 'legacy-post-import', 'task', 'active', 2, '2026-12-04T01:00:00Z', '2026-12-04T05:00:00Z', '2026-12-04T01:00:00Z');",
    );
    assert_eq!(
        dest_before_legacy_edit,
        snapshot_tree_hashes(&dest_active),
        "legacy edits and claims must never alter imported Rust files or claims"
    );
}

#[test]
fn import_apply_and_preview_fail_closed_on_unreadable_dest_file_cap_partial_schema_shm_symlink_and_claim_cap()
 {
    let tmp = TempDir::new().expect("tempdir");
    let user_home = tmp.path().join("home");
    let rs_home = tmp.path().join("rs-home");
    let py_src = tmp.path().join("py-src");
    fs::create_dir_all(&user_home).expect("mkdir home");
    fs::create_dir_all(&py_src).expect("mkdir py_src");

    let lean_bytes = fs::read(fixture_import_dir().join("lean-prd.md")).expect("read lean prd");
    let lean_sha = sha256_hex(&lean_bytes);
    let valid_sql = format!(
        r#"
INSERT INTO projects VALUES ('sec-demo', 'Sec Demo', 'Test', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
INSERT INTO prds (id, project_id, title, status, summary, is_default, revision, source_sha256, source_encoding, provenance_state, content_available, created_at, updated_at)
VALUES ('PRD-sec', 'sec-demo', 'Lean Fixture PRD', 'approved', 'Sec', 1, 1, '{lean_sha}', 'utf-8', 'available', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
"#
    );
    build_python_v28_db_from_sql(
        &py_src.join("state.db"),
        &valid_sql,
        &[("PRD-sec", &lean_bytes)],
    );

    // 1. Regression for #684/#685 (1): Unreadable non-empty target directory MUST fail closed
    //    and never be treated as empty (bypassing `--replace`, CAS, and backup).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let unreadable_dest = tmp.path().join("unreadable-dest");
        fs::create_dir_all(&unreadable_dest).expect("mkdir unreadable_dest");
        fs::write(unreadable_dest.join("sentinel.txt"), b"must survive").expect("write sentinel");
        fs::set_permissions(&unreadable_dest, fs::Permissions::from_mode(0o000))
            .expect("chmod 000");

        let (ok_unr, j_unr, _, _) = run_cli_with_env(
            None,
            &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
            &[
                "import",
                "--state-dir",
                unreadable_dest.to_str().expect("utf8"),
                "--source",
                py_src.to_str().expect("utf8"),
                "--apply",
                "--json",
            ],
        );
        // Restore mode immediately so assertions and TempDir cleanup succeed!
        fs::set_permissions(&unreadable_dest, fs::Permissions::from_mode(0o700))
            .expect("chmod 700");

        assert!(
            !ok_unr,
            "unreadable destination directory must fail closed on --apply: {j_unr}"
        );
        assert_eq!(
            fs::read(unreadable_dest.join("sentinel.txt")).expect("sentinel survives"),
            b"must survive",
            "unreadable destination must never be overwritten or moved aside"
        );
    }

    // 2. Regression for #684/#685 (2): Target directory exceeding `MAX_INVENTORY_ENTRIES` (512)
    //    files MUST fail closed on BOTH preview and `--replace --apply` (never silently truncate).
    let overflow_dest = tmp.path().join("overflow-dest");
    let (ok_seed, _, out_seed, err_seed) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            overflow_dest.to_str().expect("utf8"),
            "--source",
            py_src.to_str().expect("utf8"),
            "--apply",
            "--json",
        ],
    );
    assert!(
        ok_seed,
        "seed overflow dest failed: {out_seed} / {err_seed}"
    );
    let extra_dir = overflow_dest.join("artifacts");
    fs::create_dir_all(&extra_dir).expect("mkdir artifacts");
    for i in 0..520 {
        fs::write(extra_dir.join(format!("f-{i:04}.txt")), b"x").expect("write extra file");
    }
    let (ok_ov_prev, j_ov_prev, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            overflow_dest.to_str().expect("utf8"),
            "--source",
            py_src.to_str().expect("utf8"),
            "--replace",
            "--json",
        ],
    );
    assert!(ok_ov_prev);
    assert_eq!(
        j_ov_prev["data"]["projects"][0]["status"],
        json!("blocked"),
        "preview must fail closed when target exceeds bounded file cap: {j_ov_prev}"
    );

    let (ok_ov_rep, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            overflow_dest.to_str().expect("utf8"),
            "--source",
            py_src.to_str().expect("utf8"),
            "--replace",
            "--apply",
            "--json",
        ],
    );
    assert!(
        !ok_ov_rep,
        "--replace --apply must fail closed rather than silently dropping files over cap"
    );
    assert!(
        extra_dir.join("f-0519.txt").is_file(),
        "overflow destination must remain untouched"
    );

    // 3. Regression for #684/#685 (4a): Partial Python schema (tables present, `claims` dropped)
    //    MUST report `blocked` (`unverifiable_source_claims`) in preview (never `Clear`).
    let partial_src = tmp.path().join("py-partial-schema");
    fs::create_dir_all(&partial_src).expect("mkdir partial_src");
    build_python_v28_db_from_sql(
        &partial_src.join("state.db"),
        &valid_sql,
        &[("PRD-sec", &lean_bytes)],
    );
    exec_python_sqlite_sql(&partial_src.join("state.db"), "DROP TABLE claims;");
    let dummy_dest = tmp.path().join("dummy-dest");
    let (ok_part, j_part, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dummy_dest.to_str().expect("utf8"),
            "--source",
            partial_src.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(ok_part);
    assert_eq!(
        j_part["data"]["projects"][0]["status"],
        json!("blocked"),
        "partial schema missing claims table must block preview: {j_part}"
    );

    // 4. Regression for #684/#685 (4b): Symlinked `state.db-shm` sidecar MUST block preview.
    #[cfg(unix)]
    {
        let shm_src = tmp.path().join("py-shm-symlink");
        fs::create_dir_all(&shm_src).expect("mkdir shm_src");
        build_python_v28_db_from_sql(
            &shm_src.join("state.db"),
            &valid_sql,
            &[("PRD-sec", &lean_bytes)],
        );
        let outside = tmp.path().join("outside-shm.bin");
        fs::write(&outside, b"").expect("write outside");
        std::os::unix::fs::symlink(&outside, shm_src.join("state.db-shm"))
            .expect("symlink state.db-shm");

        let (ok_shm, j_shm, _, _) = run_cli_with_env(
            None,
            &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
            &[
                "import",
                "--state-dir",
                dummy_dest.to_str().expect("utf8"),
                "--source",
                shm_src.to_str().expect("utf8"),
                "--json",
            ],
        );
        assert!(ok_shm);
        assert_eq!(
            j_shm["data"]["projects"][0]["status"],
            json!("blocked"),
            "symlinked state.db-shm must block preview: {j_shm}"
        );
    }

    // 5. Regression for #684/#685 (4c): Claims table exceeding preview cap (`> 4096` rows)
    //    MUST return `blocked` (`unverifiable_source_claims`), never silently truncate to `Clear`.
    let big_claims_src = tmp.path().join("py-big-claims");
    fs::create_dir_all(&big_claims_src).expect("mkdir big_claims_src");
    build_python_v28_db_from_sql(
        &big_claims_src.join("state.db"),
        &valid_sql,
        &[("PRD-sec", &lean_bytes)],
    );
    let insert_many_sql = r#"
INSERT INTO features VALUES ('F1', 'PRD-sec', 'F1', 'Desc', 'proposed', '[]', '[]');
INSERT INTO tasks (id, feature_id, prd_id, title, description, status, priority, task_type, dependencies, conflict_groups, scores, acceptance_criteria, implementation_notes, verification, likely_files, claims, revision, created_at, updated_at)
VALUES ('T001', 'F1', 'PRD-sec', 'Task', 'Desc', 'ready', 'high', 'feature', '[]', '[]', '{}', '["AC"]', '[]', '{"commands":["cargo test -q"]}', '[]', '[]', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM cnt WHERE x < 4100)
INSERT INTO claims (id, task_id, claimed_by, claim_type, status, generation, created_at, lease_expires_at, last_heartbeat_at)
SELECT printf('C%08d', x), 'T001', 'hist-worker', 'task', 'released', x, '2026-12-01T00:00:00Z', '2026-12-01T01:00:00Z', '2026-12-01T00:00:00Z'
FROM cnt;
"#;
    exec_python_sqlite_sql(&big_claims_src.join("state.db"), insert_many_sql);

    let (ok_cap, j_cap, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            dummy_dest.to_str().expect("utf8"),
            "--source",
            big_claims_src.to_str().expect("utf8"),
            "--json",
        ],
    );
    assert!(ok_cap);
    assert_eq!(
        j_cap["data"]["projects"][0]["status"],
        json!("blocked"),
        "claims table exceeding 4096 rows must fail closed as unverifiable in preview: {j_cap}"
    );
}

#[test]
fn import_tdd_v04_t021_complete_operator_handoff_qualification_journey() {
    let tmp = TempDir::new().expect("tempdir");
    let user_home = tmp.path().join("home");
    let rs_home = tmp.path().join("anvil-rs-home");
    let legacy_home = tmp.path().join("legacy-anvil-home");
    let repos_dir = tmp.path().join("repos");
    fs::create_dir_all(&user_home).expect("mkdir home");
    fs::create_dir_all(legacy_home.join("web")).expect("mkdir legacy web");
    fs::create_dir_all(legacy_home.join("workspaces")).expect("mkdir legacy workspaces");
    fs::create_dir_all(&repos_dir).expect("mkdir repos");

    // 1. Create three realistic repositories:
    //    - `alpha` (+ linked git worktree `alpha-wt`): registered in legacy_home with 3 PRDs
    //      (`PRD-active` has active claim `C90010001`, `PRD-clean` independent, `PRD-dep` depends on `PRD-active`).
    //    - `beta`: registered in legacy_home, clean Python v28 project ready for immediate import.
    //    - `gamma`: unimported repository with legacy local `.anvil/` that operator chooses to initialize fresh (`anvil-rs init`).
    let (alpha_main, alpha_wt) = init_git_repo_with_linked_worktree(&repos_dir, "alpha");
    let beta_repo = repos_dir.join("beta");
    let gamma_repo = repos_dir.join("gamma");
    fs::create_dir_all(&beta_repo).expect("mkdir beta");
    fs::create_dir_all(&gamma_repo).expect("mkdir gamma");
    for r in [&beta_repo, &gamma_repo] {
        assert!(
            Command::new("git")
                .args(["init", "-q"])
                .current_dir(r)
                .status()
                .expect("git init")
                .success()
        );
    }
    let alpha_canon = fs::canonicalize(&alpha_main).expect("canon alpha");
    let beta_canon = fs::canonicalize(&beta_repo).expect("canon beta");
    let gamma_canon = fs::canonicalize(&gamma_repo).expect("canon gamma");
    let repos_canon = fs::canonicalize(&repos_dir).expect("canon repos");

    // Seed legacy local `.anvil` on `gamma` to prove unimported repo offers fresh init without touching `.anvil`.
    let gamma_legacy = gamma_canon.join(LEGACY_ANVIL_STATE_DIRNAME);
    fs::create_dir_all(&gamma_legacy).expect("mkdir gamma legacy");
    write_synthetic_sqlite_db(&gamma_legacy.join("state.db"), 28);
    let gamma_legacy_before = snapshot_tree_hashes(&gamma_legacy);

    // Unimported `gamma` status fails cleanly without creating `.anvil-rs` or mutating `.anvil`.
    let (ok_g_stat, _, _, _) = run_cli_with_env(
        Some(&gamma_canon),
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &["status", "--json"],
    );
    assert!(
        !ok_g_stat,
        "unimported gamma must not silently open legacy .anvil"
    );
    assert_eq!(gamma_legacy_before, snapshot_tree_hashes(&gamma_legacy));

    // Operator explicitly chooses fresh Rust initialization (`anvil-rs init`) on `gamma`:
    let (ok_g_init, _, out_gi, err_gi) = run_cli_with_env(
        Some(&gamma_canon),
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &["init", "--json"],
    );
    assert!(
        ok_g_init,
        "explicit fresh init on gamma failed: {out_gi} / {err_gi}"
    );
    let gamma_key = workspace_key_for_root(&gamma_canon);
    assert!(
        rs_home
            .join("workspaces")
            .join(&gamma_key)
            .join(ANVIL_STATE_DIRNAME)
            .join("events.jsonl")
            .is_file()
    );
    assert_eq!(
        gamma_legacy_before,
        snapshot_tree_hashes(&gamma_legacy),
        "fresh Rust init must never modify legacy .anvil"
    );

    // 2. Seed legacy home configs + Python v28 fixtures for `alpha` and `beta`.
    let lean_md = fs::read(fixture_import_dir().join("lean-prd.md")).expect("read lean prd");
    let rich_md =
        fs::read(fixture_import_dir().join("rich-fragment-prd.md")).expect("read rich prd");
    let lean_sha = sha256_hex(&lean_md);
    let rich_sha = sha256_hex(&rich_md);

    let alpha_key = workspace_key_for_root(&alpha_canon);
    let beta_key = workspace_key_for_root(&beta_canon);
    let alpha_src = legacy_home
        .join("workspaces")
        .join(&alpha_key)
        .join(".anvil");
    let beta_src = legacy_home
        .join("workspaces")
        .join(&beta_key)
        .join(".anvil");
    fs::create_dir_all(&alpha_src).expect("mkdir alpha src");
    fs::create_dir_all(&beta_src).expect("mkdir beta src");

    let alpha_sql = format!(
        r#"
INSERT INTO projects VALUES ('alpha-proj', 'Alpha Project', 'Active + clean + dep PRDs', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
INSERT INTO prds (id, project_id, title, status, summary, is_default, revision, source_sha256, source_encoding, provenance_state, content_available, created_at, updated_at)
VALUES
  ('PRD-active', 'alpha-proj', 'Active PRD', 'approved', 'Active', 1, 1, '{lean_sha}', 'utf-8', 'available', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'),
  ('PRD-clean', 'alpha-proj', 'Clean PRD', 'approved', 'Clean', 0, 1, '{rich_sha}', 'utf-8', 'available', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'),
  ('PRD-dep', 'alpha-proj', 'Dep PRD', 'approved', 'Dep', 0, 1, '{lean_sha}', 'utf-8', 'available', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
INSERT INTO features VALUES
  ('F-act', 'PRD-active', 'F-act', 'Desc', 'proposed', '[]', '[]'),
  ('F-cln', 'PRD-clean', 'F-cln', 'Desc', 'proposed', '[]', '[]'),
  ('F-dep', 'PRD-dep', 'F-dep', 'Desc', 'proposed', '[]', '[]');
INSERT INTO tasks (id, feature_id, prd_id, title, description, status, priority, task_type, dependencies, conflict_groups, scores, acceptance_criteria, implementation_notes, verification, likely_files, claims, revision, created_at, updated_at)
VALUES
  ('T001', 'F-act', 'PRD-active', 'Active Task', 'Desc', 'claimed', 'high', 'feature', '[]', '[]', '{{}}', '["AC1"]', '[]', '{{"commands":["cargo test -q"]}}', '[]', '["C90010001"]', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'),
  ('T002', 'F-cln', 'PRD-clean', 'Clean Task', 'Desc', 'ready', 'high', 'feature', '[]', '[]', '{{}}', '["AC2"]', '[]', '{{"commands":["cargo test -q"]}}', '[]', '[]', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z'),
  ('T003', 'F-dep', 'PRD-dep', 'Dep Task', 'Desc', 'drafted', 'high', 'feature', '["T001"]', '[]', '{{}}', '["AC3"]', '[]', '{{"commands":["cargo test -q"]}}', '[]', '[]', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
INSERT INTO claims (id, task_id, claimed_by, claim_type, status, generation, created_at, lease_expires_at, last_heartbeat_at)
VALUES ('C90010001', 'T001', 'legacy-agent', 'task', 'active', 1, '2026-12-01T00:00:00Z', '2026-12-02T00:00:00Z', '2026-12-01T00:00:00Z');
"#
    );
    build_python_v28_db_from_sql(
        &alpha_src.join("state.db"),
        &alpha_sql,
        &[
            ("PRD-active", &lean_md),
            ("PRD-clean", &rich_md),
            ("PRD-dep", &lean_md),
        ],
    );

    let beta_sql = format!(
        r#"
INSERT INTO projects VALUES ('beta-proj', 'Beta Project', 'Clean project', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
INSERT INTO prds (id, project_id, title, status, summary, is_default, revision, source_sha256, source_encoding, provenance_state, content_available, created_at, updated_at)
VALUES ('PRD-beta', 'beta-proj', 'Beta PRD', 'approved', 'Beta', 1, 1, '{lean_sha}', 'utf-8', 'available', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
INSERT INTO features VALUES ('F1', 'PRD-beta', 'Core', 'Desc', 'proposed', '[]', '[]');
INSERT INTO tasks (id, feature_id, prd_id, title, description, status, priority, task_type, dependencies, conflict_groups, scores, acceptance_criteria, implementation_notes, verification, likely_files, claims, revision, created_at, updated_at)
VALUES ('T001', 'F1', 'PRD-beta', 'Beta Task', 'Desc', 'ready', 'high', 'feature', '[]', '[]', '{{}}', '["Beta works"]', '[]', '{{"commands":["cargo test -q"]}}', '[]', '[]', 1, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
"#
    );
    build_python_v28_db_from_sql(
        &beta_src.join("state.db"),
        &beta_sql,
        &[("PRD-beta", &lean_md)],
    );

    // Home-level CLI config + legacy web/workspaces.json using a synthetic `/host-repos` prefix remapped via `--map-path`.
    fs::write(
        legacy_home.join("config.yaml"),
        "default_lease_secs: 7200\nstate_layout: home\n",
    )
    .expect("write legacy config.yaml");
    let ws_json = json!({
        "schema_id": "anvil.web.workspaces.v1",
        "repositories": [
            { "id": "1111", "label": "Alpha Main", "root": "/host-repos/alpha", "project_id": "alpha-proj", "expected_schema_version": 28, "source": "web_ui" },
            { "id": "2222", "label": "Beta Main", "root": "/host-repos/beta", "project_id": "beta-proj", "expected_schema_version": 28, "source": "web_ui" }
        ]
    });
    fs::write(
        legacy_home.join("web/workspaces.json"),
        serde_json::to_vec_pretty(&ws_json).expect("ws json"),
    )
    .expect("write workspaces.json");
    let map_arg = format!("/host-repos={}", repos_canon.display());

    let legacy_home_before = snapshot_tree_hashes(&legacy_home);

    // 3. Preview combined home + linked worktree: zero writes, `alpha` blocked with claim blocker, `beta` mapped.
    let (ok_prev, j_prev, out_p, err_p) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--source",
            legacy_home.to_str().expect("utf8"),
            "--source",
            alpha_wt.to_str().expect("utf8"),
            "--map-path",
            &map_arg,
            "--json",
        ],
    );
    assert!(ok_prev, "combined preview failed: {out_p} / {err_p}");
    assert_eq!(j_prev["data"]["wrote_any_files"], json!(false));
    assert_eq!(
        j_prev["data"]["summary"]["deduplicated_worktrees"],
        json!(1)
    );
    assert_eq!(legacy_home_before, snapshot_tree_hashes(&legacy_home));

    // 4. Apply home configuration conversion (`--config-only --apply`) + idempotent no-op rerun.
    let (ok_cfg, j_cfg, out_c, err_c) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--source",
            legacy_home.to_str().expect("utf8"),
            "--map-path",
            &map_arg,
            "--config-only",
            "--apply",
            "--json",
        ],
    );
    assert!(ok_cfg, "config-only apply failed: {out_c} / {err_c}");
    assert_eq!(j_cfg["data"]["wrote_any_files"], json!(true));
    assert!(rs_home.join("config.yaml").is_file());

    let (ok_cfg2, j_cfg2, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--source",
            legacy_home.to_str().expect("utf8"),
            "--map-path",
            &map_arg,
            "--config-only",
            "--apply",
            "--json",
        ],
    );
    assert!(ok_cfg2);
    assert_eq!(j_cfg2["data"]["all_noop"], json!(true));

    // 5. Combined home `--apply`: `beta` succeeds with receipt while `alpha` is refused (`active_source_claims`)!
    let (ok_home_app, j_home_app, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--source",
            legacy_home.to_str().expect("utf8"),
            "--map-path",
            &map_arg,
            "--apply",
            "--json",
        ],
    );
    assert!(
        !ok_home_app,
        "combined apply with active claim on alpha must exit non-zero"
    );
    let outcomes = j_home_app["error"]["details"]["project_outcomes"]
        .as_array()
        .expect("project_outcomes");
    assert_eq!(outcomes.len(), 2);
    let beta_out = outcomes
        .iter()
        .find(|o| o["project_key"].as_str() == Some(beta_key.as_str()))
        .expect("beta outcome");
    assert_eq!(beta_out["outcome"], json!("applied"));
    assert!(beta_out["receipt_path"].as_str().is_some());

    let alpha_out = outcomes
        .iter()
        .find(|o| o["project_key"].as_str() == Some(alpha_key.as_str()))
        .expect("alpha outcome");
    assert_eq!(alpha_out["outcome"], json!("refused"));
    assert_eq!(alpha_out["error_code"], json!("active_source_claims"));
    let alpha_dest = rs_home
        .join("workspaces")
        .join(&alpha_key)
        .join(ANVIL_STATE_DIRNAME);
    let beta_dest = rs_home
        .join("workspaces")
        .join(&beta_key)
        .join(ANVIL_STATE_DIRNAME);
    assert!(
        !alpha_dest.exists(),
        "blocked alpha destination must not exist"
    );
    assert!(beta_dest.join("import-receipt.json").is_file());
    assert_eq!(legacy_home_before, snapshot_tree_hashes(&legacy_home));

    // 6. Selective PRD import on `alpha`: `PRD-clean` succeeds (complete closure), `PRD-dep` refuses!
    let alpha_clean_dest = tmp.path().join("alpha-clean-dest");
    let (ok_ac, j_ac, out_ac, err_ac) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            alpha_clean_dest.to_str().expect("utf8"),
            "--prd",
            "PRD-clean",
            "--source",
            alpha_src.to_str().expect("utf8"),
            "--apply",
            "--json",
        ],
    );
    assert!(ok_ac, "PRD-clean must succeed: {out_ac} / {err_ac}");
    assert_eq!(
        j_ac["data"]["project_outcomes"][0]["outcome"],
        json!("applied")
    );
    assert!(alpha_clean_dest.join("import-receipt.json").is_file());

    let alpha_dep_dest = tmp.path().join("alpha-dep-dest");
    let (ok_ad, _, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--state-dir",
            alpha_dep_dest.to_str().expect("utf8"),
            "--prd",
            "PRD-dep",
            "--source",
            alpha_src.to_str().expect("utf8"),
            "--apply",
            "--json",
        ],
    );
    assert!(!ok_ad, "PRD-dep must fail closed on incomplete closure");
    assert!(!alpha_dep_dest.exists());

    // 7. Unverifiable claim (`stale`) blocks `alpha`, then releasing claim lets full `alpha` import succeed!
    exec_python_sqlite_sql(
        &alpha_src.join("state.db"),
        "UPDATE claims SET status = 'stale' WHERE id = 'C90010001';",
    );
    let (ok_st, j_st, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--source",
            legacy_home.to_str().expect("utf8"),
            "--map-path",
            &map_arg,
            "--project",
            &alpha_key,
            "--apply",
            "--json",
        ],
    );
    assert!(!ok_st, "stale claim must block alpha");
    assert_eq!(
        j_st["error"]["details"]["project_outcomes"][0]["error_code"],
        json!("unverifiable_source_claims")
    );
    assert!(!alpha_dest.exists());

    exec_python_sqlite_sql(
        &alpha_src.join("state.db"),
        "UPDATE claims SET status = 'released' WHERE id = 'C90010001'; UPDATE tasks SET status = 'ready' WHERE id = 'T001';",
    );
    let alpha_src_released_hashes = snapshot_tree_hashes(&alpha_src);
    let (ok_alpha_go, j_alpha_go, out_ag, err_ag) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--source",
            legacy_home.to_str().expect("utf8"),
            "--map-path",
            &map_arg,
            "--project",
            &alpha_key,
            "--apply",
            "--json",
        ],
    );
    assert!(
        ok_alpha_go,
        "released alpha import failed: {out_ag} / {err_ag}"
    );
    assert_eq!(
        j_alpha_go["data"]["project_outcomes"][0]["outcome"],
        json!("applied")
    );
    assert!(alpha_dest.join("import-receipt.json").is_file());
    assert_eq!(alpha_src_released_hashes, snapshot_tree_hashes(&alpha_src));

    // 8. Full home rerun is now 100% idempotent no-op across BOTH `alpha` and `beta`!
    let (ok_noop, j_noop, out_n, err_n) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--source",
            legacy_home.to_str().expect("utf8"),
            "--map-path",
            &map_arg,
            "--apply",
            "--json",
        ],
    );
    assert!(ok_noop, "idempotent home rerun failed: {out_n} / {err_n}");
    assert_eq!(j_noop["data"]["all_noop"], json!(true));
    assert_eq!(j_noop["data"]["summary"]["unchanged_count"], json!(2));

    // 9. Post-import Rust edit on `beta` causes conflict by default, leaves legacy `beta_src` untouched,
    //    and explicit `--replace --apply --expected-revision` backs up & replaces cleanly!
    let beta_src_before = snapshot_tree_hashes(&beta_src);
    {
        let store = Store::open(&beta_dest).expect("open beta dest");
        store
            .create_task(
                CreateTaskInput {
                    task_id: TaskId::new("T800").expect("T800"),
                    prd_id: PrdId::new("PRD-beta").expect("PRD-beta"),
                    title: "Independent Rust beta task".to_owned(),
                    acceptance_criteria: vec!["isolated".to_owned()],
                    verification_contract: VerificationContract::default(),
                    depends_on: Vec::new(),
                    conflict_files: Vec::new(),
                    conflict_groups: Vec::new(),
                },
                ActorId::new("rust-handoff-op").expect("actor"),
                Timestamp::parse_rfc3339_z("2026-12-05T00:00:00Z").expect("ts"),
            )
            .expect("create rust task on beta");
    }
    assert_eq!(beta_src_before, snapshot_tree_hashes(&beta_src));

    let (ok_conf, j_conf, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--source",
            legacy_home.to_str().expect("utf8"),
            "--map-path",
            &map_arg,
            "--project",
            &beta_key,
            "--apply",
            "--json",
        ],
    );
    assert!(
        !ok_conf,
        "post-import Rust edit on beta must cause conflict"
    );
    assert_eq!(
        j_conf["error"]["details"]["project_outcomes"][0]["error_code"],
        json!("target_conflict")
    );

    let (ok_rp, j_rp, _, _) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--source",
            legacy_home.to_str().expect("utf8"),
            "--map-path",
            &map_arg,
            "--project",
            &beta_key,
            "--replace",
            "--json",
        ],
    );
    assert!(ok_rp);
    let beta_rev = j_rp["data"]["projects"][0]["conflict"]["current_revision"]["revision_id"]
        .as_str()
        .expect("beta revision_id")
        .to_owned();

    let (ok_rep, j_rep, out_r, err_r) = run_cli_with_env(
        None,
        &[("HOME", &user_home), ("ANVIL_RS_HOME", &rs_home)],
        &[
            "import",
            "--source",
            legacy_home.to_str().expect("utf8"),
            "--map-path",
            &map_arg,
            "--project",
            &beta_key,
            "--replace",
            "--apply",
            "--expected-revision",
            &beta_rev,
            "--json",
        ],
    );
    assert!(
        ok_rep,
        "explicit --replace --apply on beta failed: {out_r} / {err_r}"
    );
    assert_eq!(
        j_rep["data"]["project_outcomes"][0]["outcome"],
        json!("replaced")
    );
    assert!(
        Path::new(
            j_rep["data"]["project_outcomes"][0]["backup_dir"]
                .as_str()
                .expect("backup_dir")
        )
        .join("backup-manifest.json")
        .is_file()
    );
    assert_eq!(beta_src_before, snapshot_tree_hashes(&beta_src));
}

#[test]
fn imported_rich_prd_replays_and_diverges_until_explicit_backed_up_replacement() {
    const FRAGMENT: &str = "### Rollback layout
**Requirements:** R002
**Required:** true

```text
release/
  └── previous/
```
[Layout](docs/layout.svg) [Guide](https://example.test/rollback)
";
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let rust_home = home.join(ANVIL_STATE_DIRNAME);
    let repo = tmp.path().join("repo");
    let legacy = repo.join(LEGACY_ANVIL_STATE_DIRNAME);
    let destination = repo.join(ANVIL_STATE_DIRNAME);
    let legacy_db = legacy.join("state.db");
    let legacy_file = legacy.join("prds/PRD-rich.md");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(legacy.join("prds")).unwrap();
    let fixture = include_str!("fixtures/import/lean-prd.md");
    let original = format!("{fixture}\n## Rollout, Observability & Rollback\n\n{FRAGMENT}");
    let original_digest = sha256_hex(original.as_bytes());
    fs::write(&legacy_file, &original).unwrap();
    let sql = format!(
        "INSERT INTO projects VALUES ('demo', 'Demo', '', '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z');
         INSERT INTO prds (id, project_id, title, is_default, source_sha256, provenance_state)
         VALUES ('PRD-rich', 'demo', 'Rich PRD', 1, '{original_digest}', 'available');"
    );
    build_python_v28_db_from_sql(&legacy_db, &sql, &[]);
    let legacy_before = snapshot_tree_hashes(&legacy);

    let run = |args: &[&str]| {
        let mut command = vec!["--state-dir", destination.to_str().unwrap(), "--json"];
        command.extend_from_slice(args);
        let env = [
            ("HOME", home.as_path()),
            ("ANVIL_RS_HOME", rust_home.as_path()),
        ];
        let (ok, mut response, stdout, stderr) = run_cli_with_env(Some(&repo), &env, &command);
        assert!(response.is_object(), "{args:?}: {stdout} / {stderr}");
        if ok {
            Ok(response["data"].take())
        } else {
            Err(response["error"].take())
        }
    };
    let id = PrdId::new("PRD-rich").unwrap();
    let check_current = |source: &str, revision| {
        let store = Store::open(&destination).unwrap();
        assert_eq!(
            fs::read(store.managed_prd_path(&id)).unwrap(),
            source.as_bytes()
        );
        let lineage = store.get_prd_lineage(&id).unwrap();
        let digest = sha256_hex(source.as_bytes());
        assert_eq!(lineage.current.revision, revision);
        assert_eq!(lineage.current.source_sha256, digest);
        assert_eq!(
            lineage.current_rich_context(&digest),
            Some(&parse_prd(source).unwrap().rich_context)
        );
        lineage
    };

    let source = legacy.to_str().unwrap();
    let apply = ["import", "--source", source, "--apply"];
    assert_eq!(
        run(&apply).unwrap()["project_outcomes"][0]["outcome"],
        "applied"
    );
    check_current(&original, 1);
    let replay = || {
        run(&["replay"]).unwrap()["events_replayed"]
            .as_u64()
            .unwrap()
    };
    let imported_events = replay();
    assert!(imported_events > 0);
    let replayed = check_current(&original, 1);
    let context = replayed.current_rich_context(&original_digest).unwrap();
    let block = &context.sections[0].blocks[0];
    assert!(block.required);
    assert_eq!(block.requirement_ids, ["R002"]);
    assert_eq!(block.markdown, FRAGMENT);
    assert_eq!(
        block.asset_references,
        ["docs/layout.svg", "https://example.test/rollback"]
    );

    let rust_edit = original.replace("previous/", "rust-only/");
    fs::write(repo.join("edit.md"), &rust_edit).unwrap();
    let parsed = run(&["prd", "parse", "--id", id.as_str(), "--file", "edit.md"]).unwrap();
    assert_eq!(parsed["outcome"], "revised");
    let edited = check_current(&rust_edit, 2);
    assert!(edited.current_rich_context(&original_digest).is_none());
    assert_eq!(snapshot_tree_hashes(&legacy), legacy_before);

    // Give both edits revision 2 so the digest check catches a silent refresh.
    let rust_before = snapshot_tree_hashes(&destination);
    let legacy_edit = original.replace("previous/", "legacy-only/");
    fs::write(&legacy_file, &legacy_edit).unwrap();
    let new_digest = sha256_hex(legacy_edit.as_bytes());
    exec_python_sqlite_sql(
        &legacy_db,
        &format!(
            "UPDATE prds SET revision = 2, source_sha256 = '{new_digest}' WHERE id = 'PRD-rich'"
        ),
    );
    let legacy_after = snapshot_tree_hashes(&legacy);
    let shown = run(&["prd", "show", "--id", id.as_str()]).unwrap();
    assert_eq!(shown["lineage"]["current"], json!(edited.current));
    assert_eq!(shown["revision"], edited.current.revision);
    assert_eq!(shown["source_sha256"], edited.current.source_sha256);
    assert_eq!(
        shown["rich_context"],
        json!(parse_prd(&rust_edit).unwrap().rich_context)
    );
    assert_eq!(snapshot_tree_hashes(&destination), rust_before);
    let conflict = run(&apply).unwrap_err();
    assert_eq!(
        conflict["details"]["project_outcomes"][0]["error_code"],
        "target_conflict"
    );
    assert_eq!(snapshot_tree_hashes(&destination), rust_before);

    // Replace the same PRD ID. Its previous two revisions must survive only in the backup.
    let preview = run(&["import", "--source", source, "--replace"]).unwrap();
    let revision = &preview["projects"][0]["conflict"]["current_revision"]["revision_id"];
    let replaced = run(&[
        "import",
        "--source",
        source,
        "--replace",
        "--apply",
        "--expected-revision",
        revision.as_str().unwrap(),
    ])
    .unwrap();
    let outcome = &replaced["project_outcomes"][0];
    assert_eq!(outcome["outcome"], "replaced");
    let backup = Path::new(outcome["backup_dir"].as_str().unwrap());
    let manifest = fs::read(backup.join("backup-manifest.json")).unwrap();
    assert_eq!(outcome["backup_manifest_sha256"], sha256_hex(&manifest));
    let backed_up = snapshot_tree_hashes(&backup.join("state"));
    for path in ["prds/PRD-rich.md", "events.jsonl", "state.db"] {
        assert_eq!(backed_up[Path::new(path)], rust_before[Path::new(path)]);
    }
    assert_eq!(replay(), imported_events);
    assert_eq!(check_current(&legacy_edit, 1).revisions.len(), 1);
    assert_eq!(snapshot_tree_hashes(&legacy), legacy_after);
}
