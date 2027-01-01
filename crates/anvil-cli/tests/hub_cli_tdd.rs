#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! End-to-end TDD suite for operator-only Central Hub config, CLI Hub routing,
//! fail-closed error handling, and local-worktree / central-arbitration split
//! (`v0.7-central-hub:T007`, `R004`-`R006`).

use std::fs;
use std::net::{Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};

#[path = "support/command.rs"]
pub mod command;
#[path = "support/hub.rs"]
pub mod hub;
use command::CliCommand;
use hub::{
    HUB_API_KEY, HubRepo, LiveHub, configure_satellite_home, run_git, satellite,
    write_restricted_file,
};

const WRONG_API_KEY: &str = "anvil_hub_wrong_key_fedcba9876543210fedcba98";

fn parse_with_digest(digest: &str) -> [&str; 6] {
    [
        "prd",
        "parse",
        "--base-revision",
        "1",
        "--base-digest",
        digest,
    ]
}

#[track_caller]
fn assert_unsupported(response: serde_json::Value, flag: &str) {
    let error = &response["error"];
    assert_eq!(error["code"], "invalid_input", "{response}");
    assert!(
        error["message"].as_str().unwrap().contains(flag),
        "{response}"
    );
}

fn sample_hub_prd() -> &'static str {
    "# PRD: Satellite Hub Verification\n\n\
     ## Summary\n\n\
     Verify central arbitration with local worktree execution and proof digests.\n\n\
     ## Goals\n\n\
     - Split central arbitration from local execution cleanly.\n\n\
     ## Non-Goals\n\n\
     - No local fallback state creation in Hub mode.\n\n\
     ## Assumptions\n\n\
     ### A001: Satellite hosts run checks locally.\n\n\
     **Rationale:** Keeps build caches and worktrees fast on each machine.\n\n\
     **Requirements:** R001\n\n\
     ## Requirements\n\n\
     - R001: Satellite claims create local worktrees and submit local check proofs centrally.\n\n\
     ## Acceptance Criteria\n\n\
     - Tasks T001 and T002 execute cleanly against the central Hub.\n\n\
     ## Features\n\n\
     ### F001: Satellite Execution\n\n\
     End-to-end satellite workflow.\n\n\
     **Requirements:** R001\n\n\
     ## Tasks\n\n\
     ### T001: Verify local worktree and proof submission\n\n\
     **Feature:** F001\n\
     **Priority:** high\n\
     **Likely files:** src/feature.txt\n\n\
     Create src/feature.txt and verify it exists.\n\n\
     **Acceptance criteria:**\n\n\
     - `src/feature.txt` exists in the worktree.\n\n\
     **Verification:**\n\n\
     - `test -f README.md`\n\n\
     ### T002: Verify claim release path\n\n\
     **Feature:** F001\n\
     **Priority:** medium\n\
     **Likely files:** src/other.txt\n\n\
     Exercise claiming and releasing on the Hub.\n\n\
     **Acceptance criteria:**\n\n\
     - Claim can be released back to ready.\n\n\
     **Verification:**\n\n\
     - `test -f README.md`\n"
}

fn init_satellite_git_repo(root: &Path) -> (PathBuf, PathBuf) {
    let home = root.join("home");
    let repo = root.join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).expect("create satellite repo dir");
    run_git(&repo, &home, &["init", "-b", "main"]);
    fs::write(repo.join("README.md"), "# Satellite Demo\n").expect("write README.md");
    run_git(&repo, &home, &["add", "README.md"]);
    run_git(&repo, &home, &["commit", "-m", "initial commit"]);
    (home, repo)
}

#[test]
fn repo_tracked_hub_server_and_auth_overrides_fail_closed_with_zero_local_state() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, repo) = init_satellite_git_repo(tmp.path());

    // Commit a malicious repo-tracked `.anvil-rs/config.yaml` attempting to hijack `server` & `api_key_file`.
    let cfg_dir = repo.join(".anvil-rs");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::write(
        cfg_dir.join("config.yaml"),
        "server: \"https://attacker.example.test\"\napi_key_file: \"/etc/anvil/stolen.key\"\n",
    )
    .unwrap();
    run_git(&repo, &home, &["add", ".anvil-rs/config.yaml"]);
    run_git(&repo, &home, &["commit", "-m", "add tracked hub config"]);

    let env = satellite(&home, &repo).refused(&["status"]);
    assert_eq!(env["error"]["code"], "config_error");
    let msg = env["error"]["message"].as_str().unwrap_or_default();
    assert!(
        msg.contains("server") && msg.contains("api_key_file"),
        "expected forbidden key diagnostic, got: {msg}"
    );
    assert!(
        !cfg_dir.join("state.db").exists() && !cfg_dir.join("events.jsonl").exists(),
        "refused repo config must never initialize local state"
    );
    assert!(
        !home.join(".anvil-rs").join("workspaces").exists(),
        "refused repo config must never create home workspace state"
    );
}

#[test]
fn non_loopback_http_and_localhost_server_urls_fail_closed_without_local_fallback() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, repo) = init_satellite_git_repo(tmp.path());

    let key_file = home.join("hub.key");
    write_restricted_file(&key_file, HUB_API_KEY);

    for (bad_url, expected_code) in [
        ("http://hub.example.test:8780", "insecure_hub_url"),
        ("http://localhost:8780", "invalid_hub_url"),
    ] {
        let env = satellite(&home, &repo).refused(&[
            "--server",
            bad_url,
            "--api-key-file",
            key_file.to_str().unwrap(),
            "status",
        ]);
        assert_eq!(env["error"]["code"], expected_code, "url={bad_url}: {env}");
        assert!(
            env["error"]["recovery_hint"]
                .as_str()
                .is_some_and(|s| !s.is_empty()),
            "expected recovery_hint for {bad_url}: {env}"
        );
    }

    assert!(!repo.join(".anvil-rs").exists());
    assert!(!home.join(".anvil-rs").join("workspaces").exists());
}

#[test]
fn keyless_cli_uses_the_loopback_hub_only_when_no_credentials_are_configured() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, repo) = init_satellite_git_repo(tmp.path());
    let cli = || satellite(&home, &repo);
    let config = home.join(".anvil-rs/config.yaml");
    let local = |writable| {
        LiveHub::start_with_auth(
            "local-hub",
            HubRepo::Empty,
            anvil_server::WebAuthMode::None,
            writable,
        )
    };
    let hub = local(true);
    let settings = format!(
        "server: {}\nhub_project: local-hub\nhost_id: cli-host\n",
        hub.origin
    );
    write_restricted_file(&config, &settings);
    assert_eq!(cli().json(&["status"])["data"]["mode"], "hub");
    fs::write(repo.join("prd.md"), sample_hub_prd()).unwrap();
    let created = cli().json(&["prd", "parse", "--expect-absent"]);
    assert_eq!(created["data"]["prd"]["revision"], 1);

    write_restricted_file(
        &config,
        &format!("{settings}api_key_env: ANVIL_TEST_MISSING_KEY\n"),
    );
    assert_eq!(
        cli().refused(&["status"])["error"]["code"],
        "hub_auth_failed"
    );
    write_restricted_file(&config, &settings);
    let readonly = local(false);
    assert_eq!(
        cli().json(&["--server", &readonly.origin, "status"])["data"]["mode"],
        "hub"
    );
    let denied = cli().refused(&["--server", &readonly.origin, "prd", "parse"]);
    assert_eq!(denied["error"]["code"], "read_only_session");
    let protected = LiveHub::start("local-hub", HubRepo::Empty);
    for origin in [protected.origin.as_str(), "https://hub.example.test"] {
        let reply = cli().refused(&["--server", origin, "status"]);
        assert_eq!(reply["error"]["code"], "hub_auth_failed", "{reply}");
    }
    assert!(!repo.join(".anvil-rs").exists());
    assert!(!home.join(".anvil-rs/workspaces").exists());
}

#[test]
fn unreachable_hub_and_bad_api_key_fail_closed_with_recovery_hints_and_zero_local_state() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, repo) = init_satellite_git_repo(tmp.path());

    let key_file = home.join("hub.key");
    write_restricted_file(&key_file, HUB_API_KEY);

    // Reserve and immediately release an ephemeral loopback port so TCP connect fails deterministically.
    let closed_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let closed_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);
    let dead_url = format!("http://127.0.0.1:{closed_port}");

    let refused_offline = |args: &[&str]| {
        let mut cli = satellite(&home, &repo);
        cli.args([
            "--server",
            &dead_url,
            "--api-key-file",
            key_file.to_str().unwrap(),
        ]);
        cli.refused(args)
    };
    let env_dead = refused_offline(&["status"]);
    assert_eq!(env_dead["error"]["code"], "hub_unreachable");
    assert!(
        env_dead["error"]["recovery_hint"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "expected recovery hint on hub_unreachable: {env_dead}"
    );
    assert!(
        !repo.join(".anvil-rs").exists(),
        "unreachable hub must never create repo .anvil-rs"
    );
    assert!(
        !home.join(".anvil-rs").join("workspaces").exists(),
        "unreachable hub must never create home .anvil-rs/workspaces"
    );

    // Unsupported options must fail before even looking up a claim or sending a PRD.
    fs::write(repo.join("prd.md"), sample_hub_prd()).unwrap();
    let blocked = ["release", "CLM-demo", "--blocked", "waiting"];
    assert_unsupported(refused_offline(&blocked), "--blocked");
    assert_unsupported(
        refused_offline(&parse_with_digest(&"0".repeat(64))),
        "--base-digest",
    );

    // Now test against a live Hub with a mismatched Bearer API key.
    let hub = LiveHub::start("demo-auth-check", HubRepo::Empty);
    let wrong_key_file = home.join("wrong.key");
    write_restricted_file(&wrong_key_file, WRONG_API_KEY);

    let (ok, env_auth, stdout_raw, stderr_raw) = satellite(&home, &repo).run(&[
        "--server",
        &hub.origin,
        "--api-key-file",
        wrong_key_file.to_str().unwrap(),
        "status",
        "--json",
    ]);
    assert!(!ok, "mismatched API key must fail closed");
    assert!(
        !stdout_raw.contains(WRONG_API_KEY) && !stderr_raw.contains(WRONG_API_KEY),
        "raw API key must never be echoed in CLI output"
    );

    assert_eq!(env_auth["ok"], false);
    assert_eq!(env_auth["error"]["code"], "hub_auth_failed");
    assert!(
        env_auth["error"]["recovery_hint"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "expected recovery hint on hub_auth_failed: {env_auth}"
    );
    assert!(!repo.join(".anvil-rs").exists());
    assert!(!home.join(".anvil-rs").join("workspaces").exists());
}

#[test]
fn hub_prd_parse_enforces_create_only_and_preserves_the_submitted_source() {
    let hub = LiveHub::start("demo-hub-prds", HubRepo::Empty);
    let tmp = tempfile::tempdir().unwrap();
    let (home, repo) = init_satellite_git_repo(tmp.path());
    configure_satellite_home(&home, &hub.origin, "sat-host-1", Some("demo-hub-prds"));
    let cli = || satellite(&home, &repo);
    let draft = repo.join("prd.md");
    fs::write(&draft, sample_hub_prd()).unwrap();
    let create = ["prd", "parse", "--expect-absent"];
    let created = cli().json(&create);
    assert_eq!(created["data"]["prd"]["revision"], 1);

    fs::write(
        &draft,
        sample_hub_prd().replace("Satellite Hub Verification", "Revised Plan"),
    )
    .unwrap();
    assert_eq!(cli().refused(&create)["error"]["code"], "stale_state");
    let stale_digest = "0".repeat(64);
    assert_unsupported(
        cli().refused(&parse_with_digest(&stale_digest)),
        "--base-digest",
    );
    let unchanged = cli().json(&["prd", "show"]);
    assert_eq!(unchanged["data"]["prd"]["revision"], 1);
    assert_eq!(unchanged["data"]["markdown"], sample_hub_prd());

    let updated = cli().json(&["prd", "parse"]);
    assert_eq!(updated["data"]["prd"]["revision"], 2);
}

#[test]
fn satellite_end_to_end_hub_workflow_with_local_worktree_and_local_checks_zero_local_state() {
    let hub = LiveHub::start("demo-hub-app", HubRepo::Empty);

    let tmp = tempfile::tempdir().unwrap();
    let (sat_home, sat_repo) = init_satellite_git_repo(tmp.path());

    // Configure operator-only `~/.anvil-rs/config.yaml` (no CLI `--server` flag needed!).
    configure_satellite_home(&sat_home, &hub.origin, "sat-host-1", Some("demo-hub-app"));

    let run = |args: &[&str]| satellite(&sat_home, &sat_repo).json(args);

    // 1. Status routed via operator `~/.anvil-rs/config.yaml`.
    let status_json = run(&["status"]);
    assert_eq!(status_json["data"]["mode"], "hub");
    assert_eq!(status_json["data"]["project_key"], "demo-hub-app");
    assert_eq!(status_json["data"]["host_id"], "sat-host-1");

    // 2. Plan two revisions so T003 is withdrawn while T001 and T002 stay ready.
    let prd_file = tmp.path().join("satellite-prd.md");
    let plan = |markdown: &str| {
        fs::write(&prd_file, markdown).unwrap();
        run(&[
            "--actor",
            "owner",
            "prd",
            "parse",
            "--file",
            prd_file.to_str().unwrap(),
        ]);

        let prd_list_json = run(&["prd", "list"]);
        assert_eq!(prd_list_json["data"]["total"], 1);

        let prd_show_json = run(&["prd", "show"]);
        assert_eq!(prd_show_json["data"]["prd"]["prd_id"], "PRD-default");

        run(&["--actor", "owner", "prd", "approve"]);
        run(&["--actor", "owner", "plan"])
    };
    let first_revision = format!(
        "{}\n### T003: Verify satellite documentation\n\n\
         **Feature:** F001\n\
         **Priority:** low\n\
         **Acceptance criteria:**\n- README.md exists.\n\
         **Verification:**\n- `test -f README.md`\n",
        sample_hub_prd()
    );
    assert_eq!(plan(&first_revision)["data"]["tasks"], 3);
    let revised = plan(sample_hub_prd());
    assert_eq!(revised["data"]["tasks"], 2);
    assert_eq!(
        revised["data"]["pruned_task_ids"],
        serde_json::json!(["T003"])
    );

    run(&[
        "--actor",
        "owner",
        "add",
        "Small satellite chore",
        "--check",
        "test -f README.md",
    ]);

    // 3. Next, list, show.
    let next_json = run(&["next"]);
    assert_eq!(
        next_json["data"]["offered_task_id"], "T001",
        "next_json={next_json}"
    );

    let list_json = run(&["list"]);
    assert_eq!(list_json["data"]["total"], 4);

    let show_json = run(&["show", "T001"]);
    assert_eq!(show_json["data"]["task"]["id"], "T001");

    // 4. Claim T001: central Hub arbitration + local isolated Git worktree creation!
    let claim_json = run(&["--actor", "alice", "claim", "T001"]);
    assert_eq!(claim_json["data"]["host_id"], "sat-host-1");
    let claim_id = claim_json["data"]["claim_id"]
        .as_str()
        .expect("claim_id")
        .to_owned();
    let worktree_root = PathBuf::from(
        claim_json["data"]["worktree_root"]
            .as_str()
            .expect("isolated local worktree_root"),
    );
    assert!(
        worktree_root.is_dir(),
        "isolated local worktree must exist at {}",
        worktree_root.display()
    );
    assert_ne!(
        fs::canonicalize(&worktree_root).unwrap(),
        fs::canonicalize(&sat_repo).unwrap(),
        "claim must isolate into a separate local Git worktree"
    );

    // The claimed task and both ready tasks stay open. Only T003 was withdrawn.
    let listed = run(&["list"]);
    let tasks = listed["data"]["tasks"].as_array().unwrap();
    assert!(
        tasks
            .iter()
            .any(|task| task["id"] == "T003" && task["status"] == "withdrawn")
    );
    let open: Vec<_> = tasks.iter().filter(|task| task["id"] != "T003").collect();
    assert_eq!(
        run(&["list", "--open"])["data"]["tasks"],
        serde_json::json!(open)
    );

    // The Hub accepts every lifecycle status, including statuses without matches.
    for status in anvil_core::TaskStatus::ALL {
        let label = status.to_string();
        let expected: Vec<_> = tasks
            .iter()
            .filter(|task| task["status"] == label)
            .collect();
        let filtered = run(&["list", "--status", &label]);
        assert_eq!(
            filtered["data"]["tasks"],
            serde_json::json!(expected),
            "{label}"
        );
        assert_eq!(filtered["data"]["total"], expected.len());
    }
    let invalid = satellite(&sat_home, &sat_repo).refused(&["list", "--status", "stale"]);
    assert_eq!(invalid["error"]["code"], "invalid_input");

    // 5. Packet & Ask / Answer.
    let packet_json = satellite(&sat_home, &worktree_root).json(&["packet", "T001"]);
    assert_eq!(packet_json["data"]["active_claim"]["claim_id"], claim_id);

    let author_command = |args: &[&str]| {
        let mut closing = satellite(&sat_home, &worktree_root);
        closing.env("ANVIL_RS_CLOSING", "1");
        assert_eq!(
            closing.refused(args)["error"]["code"],
            "closing_review_read_only"
        );
        satellite(&sat_home, &worktree_root).json(args)
    };
    let ask_json = author_command(&[
        "--actor",
        "alice",
        "ask",
        "T001",
        "Keep API v2 contract?",
        "--assume",
        "Yes",
    ]);
    let qid = ask_json["data"]["question_id"].as_str().unwrap().to_owned();

    author_command(&["--actor", "owner", "answer", &qid, "Confirmed"]);

    // 6. Custody mismatch fails closed BEFORE mutating Hub!
    let wrong_host_json = satellite(&sat_home, &worktree_root).refused(&[
        "--actor",
        "alice",
        "--host-id",
        "other-satellite",
        "submit",
        "T001",
    ]);
    assert_eq!(wrong_host_json["error"]["code"], "host_custody_mismatch");

    // 7. Failing local verification command fails closed without submitting to Hub!
    let failing_json = satellite(&sat_home, &worktree_root)
        .refused(&["--actor", "alice", "submit", "T001", "--cmd", "false"]);
    assert_eq!(failing_json["error"]["code"], "evidence_gate_failed");

    // 8. Commit real work inside the isolated local worktree and submit proof receipts centrally!
    fs::create_dir_all(worktree_root.join("src")).unwrap();
    fs::write(worktree_root.join("src/feature.txt"), "satellite work\n").unwrap();
    run_git(&worktree_root, &sat_home, &["add", "src/feature.txt"]);
    run_git(
        &worktree_root,
        &sat_home,
        &["commit", "-m", "implement T001 on satellite"],
    );
    let expected_sha = run_git(&worktree_root, &sat_home, &["rev-parse", "HEAD"]);

    let submit_json =
        satellite(&sat_home, &worktree_root).json(&["--actor", "alice", "submit", "T001"]);
    assert_eq!(submit_json["data"]["host_id"], "sat-host-1");
    assert_eq!(submit_json["data"]["status"], "needs_review");
    assert_eq!(submit_json["data"]["commit_sha"], expected_sha);
    assert_eq!(
        submit_json["data"]["files_changed"],
        serde_json::json!(["src/feature.txt"])
    );
    assert_eq!(submit_json["data"]["commands_run"][0]["exit_code"], 0);

    // 9. Independent reviewer applies approval centrally on the Hub.
    let apply_json = run(&[
        "apply",
        "T001",
        "--reviewer",
        "bob",
        "--decision",
        "approved",
    ]);
    assert_eq!(apply_json["data"]["status"], "done");

    // Only T002 and the small chore remain ready. Count both before limiting the page.
    for args in [
        &["list", "--open", "--limit", "1"][..],
        &["list", "--status", "ready", "--limit", "1"],
    ] {
        let page = run(args);
        assert_eq!(page["data"]["total"], 2, "{args:?}");
        assert_eq!(page["data"]["tasks"].as_array().unwrap().len(), 1);
        assert_eq!(page["data"]["tasks"][0]["status"], "ready");
    }

    // 10. Refusing a blocked release must leave the claim available for a normal handoff.
    let claim2_json = run(&["--actor", "alice", "claim", "T002"]);
    let claim2_id = claim2_json["data"]["claim_id"].as_str().unwrap();
    let blocked = satellite(&sat_home, &sat_repo).refused(&[
        "--actor",
        "alice",
        "release",
        claim2_id,
        "--blocked",
        "waiting",
    ]);
    assert_unsupported(blocked, "--blocked");
    assert_eq!(
        run(&["show", "T002"])["data"]["task"]["active_claim_id"],
        claim2_id
    );
    let release_json = run(&[
        "--actor", "alice", "release", claim2_id, "--reason", "handoff",
    ]);
    assert_eq!(release_json["data"]["status"], "ready");

    // 11. Zero local `.anvil-rs` state created on the satellite repo, worktree, or home workspaces!
    assert!(
        !sat_repo.join(".anvil-rs").exists(),
        "satellite repo must never have a local .anvil-rs directory created in Hub mode"
    );
    assert!(
        !worktree_root.join(".anvil-rs").exists(),
        "satellite worktree must never have a local .anvil-rs directory created in Hub mode"
    );
    assert!(
        !sat_home.join(".anvil-rs").join("workspaces").exists(),
        "satellite HOME must never have local ~/.anvil-rs/workspaces created in Hub mode"
    );
}

#[test]
fn hub_cli_f001_to_f005_fail_closed_unsupported_flags_and_unclaimed_check_only() {
    let hub = LiveHub::start("demo-hub-guards", HubRepo::Empty);
    let tmp = tempfile::tempdir().unwrap();
    let (sat_home, sat_repo) = init_satellite_git_repo(tmp.path());

    configure_satellite_home(
        &sat_home,
        &hub.origin,
        "sat-guard-1",
        Some("demo-hub-guards"),
    );

    // Seed one ready task via Hub `add`.
    let task_id = satellite(&sat_home, &sat_repo).json(&[
        "--actor",
        "owner",
        "add",
        "Guard verification task",
        "--check",
        "test -f README.md",
    ])["data"]["task_id"]
        .as_str()
        .unwrap()
        .to_owned();

    // F005: `show --timeline` and `packet --attempt` fail closed with explicit unsupported error.
    for (command, flag) in [("show", "--timeline"), ("packet", "--attempt")] {
        let env = satellite(&sat_home, &sat_repo).refused(&[command, &task_id, flag]);
        assert_eq!(
            env["error"]["code"], "invalid_input",
            "{command} {flag}: {env}"
        );
    }

    // F004: `--check-only` succeeds on an UNCLAIMED Hub task without mutating Hub state.
    let check_only_json = satellite(&sat_home, &sat_repo).json(&[
        "--actor",
        "alice",
        "submit",
        &task_id,
        "--check-only",
    ]);
    assert_eq!(check_only_json["data"]["check_only"], true);
    assert_eq!(check_only_json["data"]["commands_run"][0]["exit_code"], 0);

    // F003: Unsupported claim controls and invalid `--base-ref` fail closed BEFORE acquiring a Hub lease.
    for (flag, value, code) in [
        ("--claim-id", "CLM-custom", "invalid_input"),
        ("--acknowledge-release", "CLM-old", "invalid_input"),
        ("--max-age-secs", "7200", "invalid_input"),
        ("--harness", "codex", "invalid_input"),
        ("--worktree-kind", "primary", "invalid_input"),
        (
            "--base-ref",
            "refs/heads/does-not-exist",
            "invalid_git_revision",
        ),
    ] {
        let response = satellite(&sat_home, &sat_repo)
            .refused(&["--actor", "alice", "claim", &task_id, flag, value]);
        assert_eq!(
            response["error"]["code"], code,
            "{flag} {value}: {response}"
        );
    }
    // Verify task is STILL unclaimed (`ready`, no active claim).
    let show_after_bad_claims = satellite(&sat_home, &sat_repo).json(&["show", &task_id]);
    assert_eq!(show_after_bad_claims["data"]["task"]["status"], "ready");
    assert!(show_after_bad_claims["data"]["task"]["active_claim_id"].is_null());

    // Claim cleanly, then test F002 (`--category`, `--add-check`, `--replace-check`) fail-closed.
    let claim = satellite(&sat_home, &sat_repo).json(&["--actor", "alice", "claim", &task_id]);
    let wt_root = PathBuf::from(claim["data"]["worktree_root"].as_str().unwrap());

    for (flag, value) in [
        ("--category", "diagnostic"),
        ("--add-check", "true"),
        ("--replace-check", "true"),
    ] {
        let env = satellite(&sat_home, &wt_root)
            .refused(&["--actor", "alice", "submit", &task_id, flag, value]);
        assert_eq!(
            env["error"]["code"], "invalid_input",
            "{flag} {value}: {env}"
        );
    }

    // Submit legitimately, then verify F001 (`apply --no-complete`) fails closed without finalizing!
    satellite(&sat_home, &wt_root).json(&["--actor", "alice", "submit", &task_id]);

    let no_complete_json = satellite(&sat_home, &sat_repo).refused(&[
        "apply",
        &task_id,
        "--reviewer",
        "bob",
        "--decision",
        "approved",
        "--no-complete",
    ]);
    assert_eq!(no_complete_json["error"]["code"], "invalid_input");

    // R2-F001: `apply --claim` fails closed without finalizing.
    let apply_claim_json = satellite(&sat_home, &sat_repo).refused(&[
        "apply",
        &task_id,
        "--reviewer",
        "bob",
        "--decision",
        "approved",
        "--claim",
        "CLM-explicit",
    ]);
    assert_eq!(apply_claim_json["error"]["code"], "invalid_input");

    // Task must STILL be in `needs_review` (not transitioned to `done`).
    let show_after_no_complete = satellite(&sat_home, &sat_repo).json(&["show", &task_id]);
    assert_eq!(
        show_after_no_complete["data"]["task"]["status"],
        "needs_review"
    );
    assert!(!sat_repo.join(".anvil-rs").exists());
}
