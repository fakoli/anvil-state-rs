#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anvil_core::inspect_doctor_notices;
use anvil_store::{SCHEMA_VERSION, Store, open_connection};
use serde_json::Value;

#[path = "support/command.rs"]
pub mod command;
#[path = "support/diagnostics.rs"]
mod diagnostics;
use command::CliCommand;
use diagnostics::{
    cli, finding, sample_prd_markdown, setup_workspace, unhealthy_report, with_stdin,
};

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
    let (_tmp, home, repo, state_dir) = setup_workspace("Doctor PRD");
    fs::write(
        state_dir.join("config.yaml"),
        "unknown_setting_typo: true\n",
    )
    .unwrap();

    let files_before = snapshot_state_dir_files(&state_dir);
    let json = unhealthy_report(&repo, &home);
    assert_eq!(json["data"]["healthy"], false);
    let config_finding = finding(&json, "config");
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
        let (_tmp, home, repo, state_dir) = setup_workspace("Doctor PRD");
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
        let json = unhealthy_report(&repo, &home);
        let hp = finding(&json, "head_parity");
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
        let (_tmp, home, repo, state_dir) = setup_workspace("Doctor PRD");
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
        let json = unhealthy_report(&repo, &home);
        let hp = finding(&json, "head_parity");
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
        let (_tmp, home, repo, state_dir) = setup_workspace("Doctor PRD");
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
        let json = unhealthy_report(&repo, &home);
        let db_f = finding(&json, "state_db");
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
        let json = unhealthy_report(&repo, &home);
        let db_f = finding(&json, "state_db");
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
        let json = unhealthy_report(&repo, &home);
        let db_f = finding(&json, "state_db");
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
    let (_tmp, home, repo, state_dir) = setup_workspace("Doctor PRD");

    // Connect Claude Code hooks so doctor reports them.
    cli(&repo, &home).json(&["install", "claude", "--write"]);

    // Plain doctor exits 0 and reports connected hooks.
    let doc = cli(&repo, &home).json(&["doctor"]);
    assert_eq!(doc["data"]["healthy"], true);
    let hooks_f = finding(&doc, "hooks");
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
    let claim = cli(&repo, &home).json(&["--actor", "worker", "claim", "T001"]);
    assert!(
        claim["data"]["claim"]["claim_id"].as_str().is_some()
            || claim["data"]["claim_id"].as_str().is_some(),
        "expected claim_id in claim output: {claim}"
    );

    // Delete managed PRD file on disk -> doctor reports prd_readability WARNING (non-fatal exit 0)
    // and notes that `packet` still requires the PRD file on disk.
    fs::remove_file(state_dir.join("prds/PRD-default.md")).unwrap();
    let doc2 = cli(&repo, &home).json(&["doctor"]);
    let prd_f = finding(&doc2, "prd_readability");
    assert_eq!(prd_f["severity"], "warning");
    assert_eq!(prd_f["detail"]["packet_requires_disk_file"], true);
    assert!(
        prd_f["message"].as_str().unwrap().contains("packet"),
        "prd_readability warning must note packet disk requirement: {prd_f}"
    );
}

#[test]
fn t110_doctor_repair_requires_consent_creates_0600_backup_and_fails_closed_when_backup_fails() {
    let (_tmp, home, repo, state_dir) = setup_workspace("Doctor PRD");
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
    let reply = with_stdin(
        cli(&repo, &home).args(["--json", "doctor", "--repair"]),
        b"n\n",
    );
    let cancel_json: Value = serde_json::from_slice(&reply.stdout).unwrap();
    let cancel_stderr = String::from_utf8_lossy(&reply.stderr);
    assert!(
        !reply.status.success(),
        "declined repair must exit non-zero: {cancel_json}"
    );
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
        let err_json = cli(&repo, &home).refused(&["doctor", "--repair", "--yes"]);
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
    let reply = with_stdin(
        cli(&repo, &home).args(["--json", "doctor", "--repair"]),
        b"y\n",
    );
    let repair_json: Value = serde_json::from_slice(&reply.stdout).unwrap();
    let err = String::from_utf8_lossy(&reply.stderr);
    assert!(
        reply.status.success(),
        "confirmed repair failed: {repair_json} / {err}"
    );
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
    cli(&repo, &home).json(&["doctor"]);
    let (added, response, stdout, add_stderr) = cli(&repo, &home).run(&[
        "--json",
        "--actor",
        "lead",
        "add",
        "Post-repair task",
        "--check",
        "cargo test",
    ]);

    assert!(
        added && response["ok"] == true,
        "post-repair add failed: {stdout} {add_stderr}"
    );
    assert!(
        add_stderr.contains("store_repaired") || add_stderr.contains("Repaired state.db"),
        "next ordinary command must deliver store_repaired notice on stderr: {add_stderr}"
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
    let (_tmp, home, repo, _state_dir) = setup_workspace("Doctor PRD");
    let out = cli(&repo, &home).args(["replay"]).output().unwrap();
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
        let (_tmp, home, repo, state_dir) = setup_workspace("Doctor PRD");
        let db_path = state_dir.join("state.db");
        {
            let conn = open_connection(&db_path, false).unwrap();
            conn.pragma_update(None, "user_version", 0i64).unwrap();
        }
        unhealthy_report(&repo, &home);
        let rep_j = cli(&repo, &home).json(&["doctor", "--repair", "--yes"]);
        assert_eq!(rep_j["data"]["repaired"], true);
        assert!(PathBuf::from(rep_j["data"]["backup_dir"].as_str().unwrap()).is_dir());
        cli(&repo, &home).json(&["doctor"]);
    }

    // 2. F001 + F003: corrupt state.db bytes -> inspect_store_health_readonly yields db_head_seq = None,
    //    doctor exits 1, and doctor --repair --yes backs up & rebuilds cleanly.
    {
        let (_tmp, home, repo, state_dir) = setup_workspace("Doctor PRD");
        let db_path = state_dir.join("state.db");
        fs::write(&db_path, b"not-a-valid-sqlite-database-file").unwrap();
        let health = anvil_store::inspect_store_health_readonly(&state_dir).unwrap();
        assert_eq!(health.db_head_seq, None);
        assert_eq!(health.lagging_db_events_count, None);

        unhealthy_report(&repo, &home);
        let rep_j = cli(&repo, &home).json(&["doctor", "--repair", "--yes"]);
        assert_eq!(rep_j["data"]["repaired"], true);
        cli(&repo, &home).json(&["doctor"]);
    }

    // 3. F004: user-created approved PRD-small (with material_sha256) IS checked by probe_prd_readability.
    {
        let (_tmp, home, repo, state_dir) = setup_workspace("Doctor PRD");
        let small_prd = repo.join("small-prd.md");
        fs::write(&small_prd, sample_prd_markdown("Small Approved PRD")).unwrap();
        cli(&repo, &home).json(&[
            "--actor",
            "lead",
            "--prd",
            "small",
            "prd",
            "parse",
            "--file",
            small_prd.to_str().unwrap(),
        ]);
        cli(&repo, &home).json(&["--actor", "lead", "--prd", "small", "prd", "approve"]);

        fs::remove_file(state_dir.join("prds/PRD-small.md")).unwrap();
        let doc_j = cli(&repo, &home).json(&["doctor"]);
        let prd_f = finding(&doc_j, "prd_readability");
        assert_eq!(prd_f["severity"], "warning");
        assert!(
            prd_f["message"].as_str().unwrap().contains("PRD-small"),
            "approved PRD-small missing on disk must be warned: {prd_f}"
        );
    }
}

#[test]
fn gap_new_5_missing_prd_file_surfaces_in_doctor_while_packet_uses_approved_snapshot() {
    let (_tmp, home, repo, state_dir) = setup_workspace("Doctor PRD");

    // Remove managed PRD file on disk -> doctor must surface `prd_readability` warning.
    let managed_prd = state_dir.join("prds/PRD-default.md");
    assert!(managed_prd.is_file(), "expected managed PRD file");
    fs::remove_file(&managed_prd).unwrap();

    let doc = cli(&repo, &home).json(&["doctor"]);
    let prd_finding = finding(&doc, "prd_readability");
    assert_eq!(prd_finding["severity"], "warning");
    assert_eq!(prd_finding["detail"]["packet_requires_disk_file"], true);

    // Removing the verified `prd-sources/` directory as well leaves zero disk PRD files;
    // `packet` still builds strictly from the approved snapshot in SQLite while `doctor` continues
    // to warn loudly about the missing disk file.
    let verified_dir = state_dir.join("prd-sources");
    if verified_dir.exists() {
        fs::remove_dir_all(&verified_dir).unwrap();
    }
    let pkt = cli(&repo, &home).json(&["packet", "T001"]);
    assert_eq!(pkt["data"]["packet"]["task_id"], "T001");
}
