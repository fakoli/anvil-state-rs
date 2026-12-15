#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anvil_core::inspect_doctor_notices;
use anvil_store::{SCHEMA_VERSION, Store, open_connection};
use serde_json::Value;
use tempfile::TempDir;

fn anvil_bin() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_anvil-rs"));
    cmd.env_remove("ANVIL_RS_HOME")
        .env_remove("ANVIL_STATE_LAYOUT")
        .env_remove("ANVIL_ROOT")
        .env_remove("ANVIL_ACTOR")
        .env_remove("ANVIL_HARNESS");
    cmd
}

fn run_cli(
    repo: &Path,
    home: &Path,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
) -> (bool, Value, String, String) {
    let mut cmd = anvil_bin();
    cmd.env("HOME", home)
        .env("USERPROFILE", home)
        .args(["--cwd", repo.to_str().unwrap(), "--json"])
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd.spawn().unwrap();
    if let Some(input) = stdin_bytes {
        child.stdin.as_mut().unwrap().write_all(input).unwrap();
    }
    let output = child.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let json = serde_json::from_str::<Value>(&stdout).unwrap_or(Value::Null);
    (output.status.success(), json, stdout, stderr)
}

fn sample_prd_markdown(title: &str) -> String {
    format!(
        r#"# {title}

## Summary

Deterministic local state management.

## Goals

- Keep state recovery safe and explicit.

## Requirements

- **R001:** Deterministic local state management.

## Features

### F001: Core

## Tasks

### T001: Implement feature
**Feature:** F001
**Acceptance Criteria:**
- Feature passes tests
**Likely Files:**
- `src/lib.rs`
**Verification:**
- `test -f README.md`
"#
    )
}

fn init_git_repo_with_ready_task() -> (TempDir, PathBuf, PathBuf, PathBuf) {
    let tmp = TempDir::new().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();

    for git_args in [
        &["init", "-b", "main"][..],
        &["config", "user.email", "dev@example.test"],
        &["config", "user.name", "Dev User"],
    ] {
        let out = Command::new("git")
            .current_dir(&repo)
            .args(git_args)
            .output()
            .unwrap();
        assert!(out.status.success(), "git {git_args:?} failed");
    }
    fs::write(repo.join("README.md"), "# Test Repo\n").unwrap();
    let _ = Command::new("git")
        .current_dir(&repo)
        .args(["add", "README.md"])
        .output()
        .unwrap();
    let out = Command::new("git")
        .current_dir(&repo)
        .args(["commit", "-m", "init"])
        .output()
        .unwrap();
    assert!(out.status.success());

    let (ok, init_json, _, err) = run_cli(&repo, &home, &["--actor", "lead", "init"], None);
    assert!(ok, "init failed: {init_json} / {err}");
    let state_dir = PathBuf::from(init_json["data"]["state_dir"].as_str().unwrap());

    fs::write(repo.join("prd.md"), sample_prd_markdown("Doctor PRD")).unwrap();
    let (ok, j, _, err) = run_cli(&repo, &home, &["--actor", "lead", "prd", "parse"], None);
    assert!(ok, "prd parse failed: {j} / {err}");
    let (ok, j, _, err) = run_cli(&repo, &home, &["--actor", "lead", "prd", "approve"], None);
    assert!(ok, "prd approve failed: {j} / {err}");
    let (ok, j, _, err) = run_cli(&repo, &home, &["--actor", "lead", "plan"], None);
    assert!(ok, "plan failed: {j} / {err}");

    (tmp, home, repo, state_dir)
}

fn snapshot_state_dir_files(state_dir: &Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    let mut map = std::collections::BTreeMap::new();
    for entry in fs::read_dir(state_dir).unwrap() {
        let entry = entry.unwrap();
        let meta = fs::symlink_metadata(entry.path()).unwrap();
        if meta.is_file() {
            let name = entry.file_name().to_string_lossy().into_owned();
            // SQLite WAL read-only opens may create/remove transient 0-byte `-wal`/`-shm` sidecars.
            if name == "state.db-shm" || (name == "state.db-wal" && meta.len() == 0) {
                continue;
            }
            map.insert(name, fs::read(entry.path()).unwrap());
        }
    }
    map
}

fn assert_files_unchanged(
    state_dir: &Path,
    before: &std::collections::BTreeMap<String, Vec<u8>>,
    context: &str,
) {
    let after = snapshot_state_dir_files(state_dir);
    let before_keys: Vec<_> = before.keys().collect();
    let after_keys: Vec<_> = after.keys().collect();
    assert_eq!(before_keys, after_keys, "{context}: file list changed");
    for (name, orig) in before {
        assert_eq!(
            after.get(name).map(Vec::len),
            Some(orig.len()),
            "{context}: file `{name}` length changed"
        );
        assert_eq!(
            after.get(name).map(Vec::as_slice),
            Some(orig.as_slice()),
            "{context}: file `{name}` bytes changed"
        );
    }
}

#[test]
fn gap_surface_2_doctor_exits_nonzero_on_config_error_and_names_corrective_command() {
    let (_tmp, home, repo, state_dir) = init_git_repo_with_ready_task();
    fs::write(
        state_dir.join("config.yaml"),
        "unknown_setting_typo: true\n",
    )
    .unwrap();

    let files_before = snapshot_state_dir_files(&state_dir);
    let (ok, json, _, _) = run_cli(&repo, &home, &["doctor"], None);
    assert!(
        !ok,
        "doctor MUST exit non-zero when config.yaml has a typo: {json}"
    );
    assert_eq!(json["data"]["healthy"], false);
    let config_finding = json["data"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "config")
        .expect("config finding");
    assert_eq!(config_finding["severity"], "error");
    assert_eq!(config_finding["detail"]["next_command"], "anvil-rs doctor");
    assert_files_unchanged(
        &state_dir,
        &files_before,
        "plain doctor must never mutate any file on config error",
    );
}

#[test]
fn gap_chk_20_doctor_reports_all_write_refusal_conditions_readonly_without_mutating_files() {
    // 1. Truncated final line in events.jsonl -> error + next_command + zero file mutation.
    {
        let (_tmp, home, repo, state_dir) = init_git_repo_with_ready_task();
        let events_path = state_dir.join("events.jsonl");
        {
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(&events_path)
                .unwrap();
            f.write_all(b"{\"seq\":99,\"partial\":true").unwrap();
            f.sync_all().unwrap();
        }
        let before = snapshot_state_dir_files(&state_dir);
        let (ok, json, _, _) = run_cli(&repo, &home, &["doctor"], None);
        assert!(!ok, "doctor must exit non-zero on truncated tail: {json}");
        let hp = json["data"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["check"] == "head_parity")
            .unwrap();
        assert_eq!(hp["severity"], "error");
        assert_eq!(hp["detail"]["log_tail_truncated"], true);
        assert_eq!(hp["detail"]["next_command"], "anvil-rs doctor --repair");
        assert_files_unchanged(
            &state_dir,
            &before,
            "plain doctor must NOT quarantine or mutate truncated events.jsonl",
        );
    }

    // 2. Shorter events.jsonl behind state.db -> reports exact missing count & start seq/timestamp.
    {
        let (_tmp, home, repo, state_dir) = init_git_repo_with_ready_task();
        let events_path = state_dir.join("events.jsonl");
        let full_lines: Vec<String> = fs::read_to_string(&events_path)
            .unwrap()
            .lines()
            .map(ToOwned::to_owned)
            .collect();
        let total = full_lines.len();
        assert!(total >= 4);
        // Remove the last 2 events from events.jsonl while state.db still has all `total`.
        let truncated = format!("{}\n", full_lines[..total - 2].join("\n"));
        fs::write(&events_path, truncated).unwrap();

        let before = snapshot_state_dir_files(&state_dir);
        let (ok, json, _, _) = run_cli(&repo, &home, &["doctor"], None);
        assert!(
            !ok,
            "doctor must exit non-zero when events.jsonl is shorter: {json}"
        );
        let hp = json["data"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["check"] == "head_parity")
            .unwrap();
        assert_eq!(hp["severity"], "error");
        assert_eq!(hp["detail"]["missing_events_count"], 2);
        assert_eq!(
            hp["detail"]["missing_events_start_seq"],
            u64::try_from(total - 1).unwrap()
        );
        assert!(
            hp["detail"]["missing_events_start_timestamp"].is_string(),
            "expected missing_events_start_timestamp in {hp}"
        );
        assert_eq!(hp["detail"]["next_command"], "anvil-rs doctor --repair");
        assert_files_unchanged(
            &state_dir,
            &before,
            "plain doctor must leave all files byte-identical on shorter log",
        );
    }

    // 3. Missing state.db, older schema (v1), and newer schema (v99) all fail closed read-only.
    {
        let (_tmp, home, repo, state_dir) = init_git_repo_with_ready_task();
        let db_path = state_dir.join("state.db");
        let db_bytes_orig = fs::read(&db_path).unwrap();

        // 3a. Missing state.db
        for suffix in ["", "-wal", "-shm"] {
            let p = state_dir.join(format!("state.db{suffix}"));
            if p.exists() {
                fs::remove_file(p).unwrap();
            }
        }
        let before_missing = snapshot_state_dir_files(&state_dir);
        let (ok, json, _, _) = run_cli(&repo, &home, &["doctor"], None);
        assert!(!ok, "doctor must exit non-zero when state.db is missing");
        let db_f = json["data"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["check"] == "state_db")
            .unwrap();
        assert_eq!(db_f["severity"], "error");
        assert_eq!(db_f["detail"]["next_command"], "anvil-rs doctor --repair");
        assert_files_unchanged(&state_dir, &before_missing, "missing state.db");

        // 3b. Older schema v1
        fs::write(&db_path, &db_bytes_orig).unwrap();
        {
            let conn = open_connection(&db_path, false).unwrap();
            conn.pragma_update(None, "user_version", 1i64).unwrap();
        }
        let before_old = snapshot_state_dir_files(&state_dir);
        let (ok, json, _, _) = run_cli(&repo, &home, &["doctor"], None);
        assert!(!ok, "doctor must exit non-zero on older schema v1");
        let db_f = json["data"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["check"] == "state_db")
            .unwrap();
        assert_eq!(db_f["detail"]["found_schema_version"], 1);
        assert_eq!(db_f["detail"]["next_command"], "anvil-rs doctor --repair");
        assert_files_unchanged(&state_dir, &before_old, "older schema v1");

        // 3c. Newer schema v99
        fs::write(&db_path, &db_bytes_orig).unwrap();
        {
            let conn = open_connection(&db_path, false).unwrap();
            conn.pragma_update(None, "user_version", 99i64).unwrap();
        }
        let before_new = snapshot_state_dir_files(&state_dir);
        let (ok, json, _, _) = run_cli(&repo, &home, &["doctor"], None);
        assert!(!ok, "doctor must exit non-zero on newer schema v99");
        let db_f = json["data"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["check"] == "state_db")
            .unwrap();
        assert_eq!(db_f["detail"]["found_schema_version"], 99);
        assert!(
            db_f["message"].as_str().unwrap().contains("v99")
                && db_f["message"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("v{SCHEMA_VERSION}")),
            "newer schema message must name both versions: {db_f}"
        );
        assert_files_unchanged(&state_dir, &before_new, "newer schema v99");
    }
}

#[test]
fn t109_doctor_zero_exit_guarantees_immediate_claim_succeeds_and_reports_hooks_and_prd_warning() {
    let (_tmp, home, repo, state_dir) = init_git_repo_with_ready_task();

    // Connect Claude Code hooks so doctor reports them.
    let (ok, j, _, err) = run_cli(&repo, &home, &["install", "claude", "--write"], None);
    assert!(ok, "install claude --write failed: {j} / {err}");

    // Plain doctor exits 0 and reports connected hooks.
    let (ok, doc, _, err) = run_cli(&repo, &home, &["doctor"], None);
    assert!(ok, "doctor should be healthy: {doc} / {err}");
    assert_eq!(doc["data"]["healthy"], true);
    let hooks_f = doc["data"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "hooks")
        .expect("hooks finding");
    assert_eq!(hooks_f["severity"], "ok");
    assert!(
        hooks_f["detail"]["connected"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "claude"),
        "expected claude in connected hooks: {hooks_f}"
    );

    // Acceptance guarantee: when doctor exits 0, an immediate eligible claim succeeds.
    let (ok, claim, _, err) = run_cli(&repo, &home, &["--actor", "worker", "claim", "T001"], None);
    assert!(
        ok,
        "immediate claim after doctor exit 0 must succeed: {claim} / {err}"
    );
    assert!(
        claim["data"]["claim"]["claim_id"].as_str().is_some()
            || claim["data"]["claim_id"].as_str().is_some(),
        "expected claim_id in claim output: {claim}"
    );

    // Delete managed PRD file on disk -> doctor reports prd_readability WARNING (non-fatal exit 0)
    // and notes that `packet` still requires the PRD file on disk.
    fs::remove_file(state_dir.join("prds/PRD-default.md")).unwrap();
    let (ok, doc2, _, err) = run_cli(&repo, &home, &["doctor"], None);
    assert!(
        ok,
        "missing approved PRD file is a warning, not a doctor error: {doc2} / {err}"
    );
    let prd_f = doc2["data"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "prd_readability")
        .expect("prd_readability finding");
    assert_eq!(prd_f["severity"], "warning");
    assert_eq!(prd_f["detail"]["packet_requires_disk_file"], true);
    assert!(
        prd_f["message"].as_str().unwrap().contains("packet"),
        "prd_readability warning must note packet disk requirement: {prd_f}"
    );
}

#[test]
fn t110_doctor_repair_requires_consent_creates_0600_backup_and_fails_closed_when_backup_fails() {
    let (_tmp, home, repo, state_dir) = init_git_repo_with_ready_task();
    let events_path = state_dir.join("events.jsonl");

    // Truncate the last event from events.jsonl so events.jsonl is shorter than state.db (destructive loss).
    let full_lines: Vec<String> = fs::read_to_string(&events_path)
        .unwrap()
        .lines()
        .map(ToOwned::to_owned)
        .collect();
    let shortened = format!("{}\n", full_lines[..full_lines.len() - 1].join("\n"));
    fs::write(&events_path, &shortened).unwrap();
    let orig_db_bytes = fs::read(state_dir.join("state.db")).unwrap();

    // 1. Declining interactive prompt ("n\n") cancels cleanly leaving ALL files byte-identical.
    let before_decline = snapshot_state_dir_files(&state_dir);
    let (ok, cancel_json, _, cancel_stderr) =
        run_cli(&repo, &home, &["doctor", "--repair"], Some(b"n\n"));
    assert!(!ok, "declined repair must exit non-zero: {cancel_json}");
    assert_eq!(cancel_json["data"]["cancelled"], true);
    assert_eq!(cancel_json["data"]["repaired"], false);
    assert!(
        cancel_stderr.contains("Expected data losses") || cancel_stderr.contains("missing"),
        "must report losses before prompting: {cancel_stderr}"
    );
    assert_files_unchanged(
        &state_dir,
        &before_decline,
        "declined repair must leave every file byte-identical",
    );

    // 2. If backup directory cannot be created (symlink at <state_dir>/backups), fail closed
    //    naming the path and preserving all originals untouched.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let backups_link = state_dir.join("backups");
        let outside = _tmp.path().join("outside-backups");
        fs::create_dir_all(&outside).unwrap();
        symlink(&outside, &backups_link).unwrap();
        let (ok, err_json, _, _) = run_cli(&repo, &home, &["doctor", "--repair", "--yes"], None);
        assert!(!ok, "repair must fail closed when backups dir is a symlink");
        let msg = err_json.to_string();
        assert!(
            msg.contains("backups") && msg.contains("symlink"),
            "error must name the failing backup path: {msg}"
        );
        assert_eq!(
            fs::read(state_dir.join("state.db")).unwrap(),
            orig_db_bytes,
            "failed backup must leave original state.db untouched"
        );
        fs::remove_file(&backups_link).unwrap();
    }

    // 3. Confirming with "y\n" creates a 0600 backup BEFORE rebuilding state.db, then succeeds
    //    and allows subsequent writes cleanly.
    let (ok, repair_json, _, err) = run_cli(&repo, &home, &["doctor", "--repair"], Some(b"y\n"));
    assert!(ok, "confirmed repair failed: {repair_json} / {err}");
    assert_eq!(repair_json["data"]["repaired"], true);
    let backup_dir = PathBuf::from(repair_json["data"]["backup_dir"].as_str().unwrap());
    assert!(backup_dir.is_dir(), "backup_dir must exist");
    let backed_up_db = backup_dir.join("state.db");
    assert_eq!(
        fs::read(&backed_up_db).unwrap(),
        orig_db_bytes,
        "backup must contain exact original state.db bytes"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&backed_up_db).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "backup state.db must be 0600");
    }

    // After repair, doctor is healthy (exit 0) and a new write succeeds cleanly!
    let (ok, doc_after, _, err) = run_cli(&repo, &home, &["doctor"], None);
    assert!(ok, "doctor after repair must pass: {doc_after} / {err}");
    let (ok, add_json, _, err) = run_cli(
        &repo,
        &home,
        &[
            "--actor",
            "lead",
            "add",
            "Post-repair task",
            "--check",
            "cargo test",
        ],
        None,
    );
    assert!(ok, "write after repair must succeed: {add_json} / {err}");

    assert!(
        err.contains("store_repaired") || err.contains("Repaired state.db"),
        "next ordinary command must deliver store_repaired notice on stderr: {err}"
    );
    let notices = inspect_doctor_notices(&state_dir, anvil_core::Timestamp::now()).unwrap();
    assert!(
        notices.iter().any(|n| n.code == "store_repaired"),
        "repair should record store_repaired notice in doctor history; got {notices:?}"
    );
    assert!(
        Store::open(&state_dir)
            .unwrap()
            .verify_head_parity()
            .is_ok()
    );
}

#[test]
fn t110_standalone_replay_command_is_removed_with_doctor_repair_guidance() {
    let (_tmp, home, repo, _state_dir) = init_git_repo_with_ready_task();
    let out = anvil_bin()
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .args(["--cwd", repo.to_str().unwrap(), "replay"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("This command was removed") && stderr.contains("doctor --repair"),
        "removed `replay` must point to `doctor --repair`: {stderr}"
    );
}

#[test]
fn f001_f003_f004_corrupt_or_v0_db_rebuilds_cleanly_and_approved_prd_small_is_checked() {
    // 1. F001: user_version = 0 causes doctor to exit 1 and doctor --repair --yes to back up & rebuild.
    {
        let (_tmp, home, repo, state_dir) = init_git_repo_with_ready_task();
        let db_path = state_dir.join("state.db");
        {
            let conn = open_connection(&db_path, false).unwrap();
            conn.pragma_update(None, "user_version", 0i64).unwrap();
        }
        let (ok_doc, doc_j, _, _) = run_cli(&repo, &home, &["doctor"], None);
        assert!(!ok_doc, "doctor must exit 1 on user_version = 0: {doc_j}");
        let (ok_rep, rep_j, _, err) = run_cli(&repo, &home, &["doctor", "--repair", "--yes"], None);
        assert!(
            ok_rep,
            "doctor --repair must rebuild user_version = 0: {rep_j} / {err}"
        );
        assert_eq!(rep_j["data"]["repaired"], true);
        assert!(PathBuf::from(rep_j["data"]["backup_dir"].as_str().unwrap()).is_dir());
        assert!(run_cli(&repo, &home, &["doctor"], None).0);
    }

    // 2. F001 + F003: corrupt state.db bytes -> inspect_store_health_readonly yields db_head_seq = None,
    //    doctor exits 1, and doctor --repair --yes backs up & rebuilds cleanly.
    {
        let (_tmp, home, repo, state_dir) = init_git_repo_with_ready_task();
        let db_path = state_dir.join("state.db");
        fs::write(&db_path, b"not-a-valid-sqlite-database-file").unwrap();
        let health = anvil_store::inspect_store_health_readonly(&state_dir).unwrap();
        assert_eq!(health.db_head_seq, None);
        assert_eq!(health.lagging_db_events_count, None);

        let (ok_doc, _, _, _) = run_cli(&repo, &home, &["doctor"], None);
        assert!(!ok_doc, "doctor must exit 1 on corrupt state.db");
        let (ok_rep, rep_j, _, err) = run_cli(&repo, &home, &["doctor", "--repair", "--yes"], None);
        assert!(
            ok_rep,
            "doctor --repair must rebuild corrupt state.db: {rep_j} / {err}"
        );
        assert_eq!(rep_j["data"]["repaired"], true);
        assert!(run_cli(&repo, &home, &["doctor"], None).0);
    }

    // 3. F004: user-created approved PRD-small (with material_sha256) IS checked by probe_prd_readability.
    {
        let (_tmp, home, repo, state_dir) = init_git_repo_with_ready_task();
        let small_prd = repo.join("small-prd.md");
        fs::write(&small_prd, sample_prd_markdown("Small Approved PRD")).unwrap();
        let (ok, j, _, err) = run_cli(
            &repo,
            &home,
            &[
                "--actor",
                "lead",
                "--prd",
                "small",
                "prd",
                "parse",
                "--file",
                small_prd.to_str().unwrap(),
            ],
            None,
        );
        assert!(ok, "prd parse --prd small failed: {j} / {err}");
        let (ok, j, _, err) = run_cli(
            &repo,
            &home,
            &["--actor", "lead", "--prd", "small", "prd", "approve"],
            None,
        );
        assert!(ok, "prd approve --prd small failed: {j} / {err}");

        fs::remove_file(state_dir.join("prds/PRD-small.md")).unwrap();
        let (ok_doc, doc_j, _, err) = run_cli(&repo, &home, &["doctor"], None);
        assert!(
            ok_doc,
            "missing approved PRD-small is warning-only: {doc_j} / {err}"
        );
        let prd_f = doc_j["data"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["check"] == "prd_readability")
            .unwrap();
        assert_eq!(prd_f["severity"], "warning");
        assert!(
            prd_f["message"].as_str().unwrap().contains("PRD-small"),
            "approved PRD-small missing on disk must be warned: {prd_f}"
        );
    }
}

#[test]
fn gap_new_5_missing_prd_file_surfaces_in_doctor_while_packet_uses_approved_snapshot() {
    let (_tmp, home, repo, state_dir) = init_git_repo_with_ready_task();

    // Remove managed PRD file on disk -> doctor must surface `prd_readability` warning.
    let managed_prd = state_dir.join("prds/PRD-default.md");
    assert!(managed_prd.is_file(), "expected managed PRD file");
    fs::remove_file(&managed_prd).unwrap();

    let (ok_doc, doc, _, err_doc) = run_cli(&repo, &home, &["doctor"], None);
    assert!(ok_doc, "doctor failed: {doc} / {err_doc}");
    let prd_finding = doc["data"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["check"] == "prd_readability")
        .expect("doctor must surface prd_readability finding when PRD file is missing");
    assert_eq!(prd_finding["severity"], "warning");
    assert_eq!(prd_finding["detail"]["packet_requires_disk_file"], true);

    // Removing the verified `prd-sources/` directory as well leaves zero disk PRD files;
    // `packet` still builds strictly from the approved snapshot in SQLite while `doctor` continues
    // to warn loudly about the missing disk file.
    let verified_dir = state_dir.join("prd-sources");
    if verified_dir.exists() {
        fs::remove_dir_all(&verified_dir).unwrap();
    }
    let (ok_pkt, pkt, _, err_pkt) = run_cli(&repo, &home, &["packet", "T001"], None);
    assert!(
        ok_pkt,
        "packet should resolve from stored approved snapshot: {pkt} / {err_pkt}"
    );
    assert_eq!(pkt["data"]["packet"]["task_id"], "T001");
}
