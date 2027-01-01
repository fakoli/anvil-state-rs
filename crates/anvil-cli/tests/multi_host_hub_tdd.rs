#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! End-to-end multi-host Central Hub contention, pushed-commit enforcement,
//! outage fail-closed behavior, canonical remote identity, and public-safe docs
//! parity suite (`v0.7-central-hub:T010`, `R008`, `R011`).

use anvil_git::hub_identity::{derive_hub_project_key, normalize_git_remote_url};
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;

#[path = "support/command.rs"]
pub mod command;
#[path = "support/hub.rs"]
pub mod hub;
use command::CliCommand;
use hub::{HUB_API_KEY, HubRepo, LiveHub, configure_satellite_home, run_git, satellite};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root two levels above crates/anvil-cli")
        .to_path_buf()
}

fn satellite_homes(root: &Path, hub: &LiveHub) -> [PathBuf; 2] {
    ["a", "b"].map(|suffix| {
        let home = root.join(format!("home-{suffix}"));
        configure_satellite_home(&home, &hub.origin, &format!("host-{suffix}"), None);
        home
    })
}

fn multi_host_prd() -> &'static str {
    "# PRD: Multi-Host Contention Verification\n\n\
     ## Summary\n\n\
     Verify concurrent satellite claims, file-conflict refusals, independent parallel work, and pushed-commit checks.\n\n\
     ## Goals\n\n\
     - Guarantee single-winner arbitration across independent satellite hosts.\n\n\
     ## Requirements\n\n\
     - R001: Central Hub grants at most one active claim per task and conflict file.\n\n\
     ## Features\n\n\
     ### F001: Multi-Host Coordination\n\n\
     Contention and parallel execution tasks.\n\n\
     **Requirements:** R001\n\n\
     ## Tasks\n\n\
     ### T001: Shared file primary task\n\n\
     **Feature:** F001\n\
     **Priority:** high\n\
     **Likely files:** src/shared.txt\n\n\
     Modify src/shared.txt cleanly.\n\n\
     **Acceptance criteria:**\n\n\
     - `README.md` exists in the worktree.\n\n\
     **Verification:**\n\n\
     - `test -f README.md`\n\n\
     ### T002: Shared file conflicting task\n\n\
     **Feature:** F001\n\
     **Priority:** medium\n\
     **Likely files:** src/shared.txt\n\n\
     Also targets src/shared.txt so conflict locks refuse concurrent claims.\n\n\
     **Acceptance criteria:**\n\n\
     - Waits while T001 holds src/shared.txt.\n\n\
     **Verification:**\n\n\
     - `test -f README.md`\n\n\
     ### T003: Independent parallel task\n\n\
     **Feature:** F001\n\
     **Priority:** medium\n\
     **Likely files:** src/independent.txt\n\n\
     Targets an unrelated file so a second satellite can execute in parallel.\n\n\
     **Acceptance criteria:**\n\n\
     - Executes in parallel while T001 is claimed.\n\n\
     **Verification:**\n\n\
     - `test -f README.md`\n"
}

fn init_satellite_clone(
    parent_dir: &Path,
    name: &str,
    home_dir: &Path,
    remote_url_or_path: &str,
    hub_project_override: Option<&str>,
) -> PathBuf {
    let repo_dir = parent_dir.join(name);
    fs::create_dir_all(&repo_dir).expect("create satellite repo dir");
    if Path::new(remote_url_or_path).exists() {
        run_git(
            &repo_dir,
            home_dir,
            &["clone", "-q", remote_url_or_path, "."],
        );
    } else {
        run_git(&repo_dir, home_dir, &["init", "-q", "-b", "main"]);
        run_git(
            &repo_dir,
            home_dir,
            &["remote", "add", "origin", remote_url_or_path],
        );
        fs::write(repo_dir.join("README.md"), "# Satellite Clone\n").expect("write README.md");
        run_git(&repo_dir, home_dir, &["add", "README.md"]);
        run_git(&repo_dir, home_dir, &["commit", "-q", "-m", "initial"]);
    }
    if let Some(proj) = hub_project_override {
        let cfg_dir = repo_dir.join(".anvil-rs");
        fs::create_dir_all(&cfg_dir).expect("create repo .anvil-rs");
        fs::write(
            cfg_dir.join("config.yaml"),
            format!("hub_project: {proj}\n"),
        )
        .expect("write repo hub_project");
        run_git(&repo_dir, home_dir, &["add", ".anvil-rs/config.yaml"]);
        run_git(
            &repo_dir,
            home_dir,
            &["commit", "-q", "-m", "pin hub_project"],
        );
    }
    repo_dir
}

fn seed_prd_via_cli(home: &Path, repo: &Path, prd_name: &str) {
    let prd_file = home.join(format!("{prd_name}.md"));
    fs::write(&prd_file, multi_host_prd()).expect("write prd markdown");

    satellite(home, repo).json(&[
        "--actor",
        "human:owner",
        "prd",
        "parse",
        "--id",
        prd_name,
        "--file",
        prd_file.to_str().unwrap(),
    ]);

    satellite(home, repo).json(&[
        "--actor",
        "human:owner",
        "prd",
        "approve",
        "--prd",
        prd_name,
    ]);

    satellite(home, repo).json(&["--actor", "human:owner", "plan", "--prd", prd_name]);
}

#[test]
fn multi_host_concurrent_claim_race_conflict_refusal_parallel_work_and_custody_guard() {
    let project_key = "contend-proj";
    let hub = LiveHub::start(project_key, HubRepo::Git);

    let sat_tmp = tempfile::tempdir().expect("satellites tempdir");
    let [home_a, home_b] = satellite_homes(sat_tmp.path(), &hub);

    let repo_a = init_satellite_clone(
        sat_tmp.path(),
        "repo-a",
        &home_a,
        "git@git.example.test:Team/Contend.git",
        Some(project_key),
    );
    let repo_b = init_satellite_clone(
        sat_tmp.path(),
        "repo-b",
        &home_b,
        "https://git.example.test/Team/Contend.git",
        Some(project_key),
    );

    seed_prd_via_cli(&home_a, &repo_a, "contention");

    // 1. Barrier-synchronized simultaneous claim race on `contention:T001` from host-a & host-b.
    let barrier = std::sync::Barrier::new(2);
    let claim = |home: &Path, repo: &Path, actor: &str| {
        barrier.wait();
        let (ok, json, stdout, stderr) =
            satellite(home, repo).run(&["--actor", actor, "claim", "contention:T001", "--json"]);
        assert_eq!(json["ok"], ok, "{actor}: {stdout} {stderr}");
        json
    };
    let (json_a, json_b) = thread::scope(|scope| {
        let handle_a = scope.spawn(|| claim(&home_a, &repo_a, "agent-a"));
        let json_b = claim(&home_b, &repo_b, "agent-b");
        (handle_a.join().expect("join host-a race"), json_b)
    });
    let a_won = json_a["ok"] == true;
    assert_ne!(
        a_won,
        json_b["ok"] == true,
        "exactly ONE satellite host must win the concurrent claim race (a={json_a}, b={json_b})"
    );

    let (
        winner_host,
        winner_actor,
        winner_home,
        winner_repo,
        winner_json,
        loser_actor,
        loser_home,
        loser_repo,
        loser_json,
    ) = if a_won {
        (
            "host-a", "agent-a", &home_a, &repo_a, json_a, "agent-b", &home_b, &repo_b, json_b,
        )
    } else {
        (
            "host-b", "agent-b", &home_b, &repo_b, json_b, "agent-a", &home_a, &repo_a, json_a,
        )
    };

    assert_eq!(winner_json["data"]["host_id"], winner_host);
    let winner_wt = PathBuf::from(
        winner_json["data"]["worktree_root"]
            .as_str()
            .expect("winner worktree_root"),
    );
    assert!(winner_wt.is_dir(), "winner must have a real local worktree");

    assert_eq!(loser_json["ok"], false);
    let loser_code = loser_json["error"]["code"].as_str().unwrap_or_default();
    assert!(
        matches!(loser_code, "conflict_locked" | "state_conflict"),
        "expected conflict_locked or state_conflict for race loser, got {loser_json}"
    );

    // 2. Conflicting task `contention:T002` (overlapping `src/shared.txt`) is refused fail-closed.
    let conflict_json = satellite(loser_home, loser_repo).refused(&[
        "--actor",
        loser_actor,
        "claim",
        "contention:T002",
    ]);
    assert_eq!(conflict_json["error"]["code"], "conflict_locked");

    // 3. Independent task `contention:T003` (`src/independent.txt`) claims & runs in parallel on loser host!
    let parallel_json = satellite(loser_home, loser_repo).json(&[
        "--actor",
        loser_actor,
        "claim",
        "contention:T003",
    ]);
    let parallel_wt = PathBuf::from(
        parallel_json["data"]["worktree_root"]
            .as_str()
            .expect("parallel worktree_root"),
    );
    assert!(parallel_wt.is_dir());

    // 4. Cross-host custody enforcement: loser host attempting to submit winner's `T001` fails closed!
    let spoof_json = satellite(loser_home, loser_repo).refused(&[
        "--actor",
        winner_actor,
        "submit",
        "contention:T001",
        "--cmd",
        "test -f README.md",
    ]);
    assert_eq!(spoof_json["error"]["code"], "host_custody_mismatch");

    // 5. Both hosts commit locally in their isolated worktrees, submit proofs, and approve cleanly.
    fs::create_dir_all(winner_wt.join("src")).unwrap();
    fs::write(winner_wt.join("src/shared.txt"), "winner change\n").unwrap();
    run_git(&winner_wt, winner_home, &["add", "src/shared.txt"]);
    run_git(
        &winner_wt,
        winner_home,
        &["commit", "-q", "-m", "complete T001"],
    );

    let sub1_json = satellite(winner_home, &winner_wt).json(&[
        "--actor",
        winner_actor,
        "submit",
        "contention:T001",
    ]);
    assert_eq!(sub1_json["data"]["host_id"], winner_host);

    fs::create_dir_all(parallel_wt.join("src")).unwrap();
    fs::write(parallel_wt.join("src/independent.txt"), "parallel change\n").unwrap();
    run_git(&parallel_wt, loser_home, &["add", "src/independent.txt"]);
    run_git(
        &parallel_wt,
        loser_home,
        &["commit", "-q", "-m", "complete T003"],
    );

    satellite(loser_home, &parallel_wt).json(&[
        "--actor",
        loser_actor,
        "submit",
        "contention:T003",
    ]);

    // Zero local `.anvil-rs/state.db` or `events.jsonl` created on either satellite host.
    for dir in [winner_repo, loser_repo, &winner_wt, &parallel_wt] {
        assert!(!dir.join(".anvil-rs/state.db").exists());
        assert!(!dir.join(".anvil-rs/events.jsonl").exists());
    }
    assert!(!home_a.join(".anvil-rs/workspaces").exists());
    assert!(!home_b.join(".anvil-rs/workspaces").exists());
}

#[test]
fn multi_host_require_pushed_commit_blocks_unpushed_approval_and_allows_after_push() {
    let git_tmp = tempfile::tempdir().expect("git tempdir");
    let bare_remote = git_tmp.path().join("origin.git");
    let seed_home = git_tmp.path().join("seed-home");
    let seed_repo = git_tmp.path().join("seed-repo");
    fs::create_dir_all(&bare_remote).unwrap();
    fs::create_dir_all(&seed_home).unwrap();
    fs::create_dir_all(&seed_repo).unwrap();

    run_git(
        &bare_remote,
        &seed_home,
        &["init", "-q", "--bare", "-b", "main"],
    );
    run_git(&seed_repo, &seed_home, &["init", "-q", "-b", "main"]);
    run_git(
        &seed_repo,
        &seed_home,
        &["remote", "add", "origin", bare_remote.to_str().unwrap()],
    );
    fs::write(seed_repo.join("README.md"), "# Pushed Policy Fixture\n").unwrap();
    let cfg_dir = seed_repo.join(".anvil-rs");
    fs::create_dir_all(&cfg_dir).unwrap();
    fs::write(
        cfg_dir.join("config.yaml"),
        "hub_project: pushed-policy-proj\n",
    )
    .unwrap();
    run_git(&seed_repo, &seed_home, &["add", "-A"]);
    run_git(&seed_repo, &seed_home, &["commit", "-q", "-m", "initial"]);
    run_git(
        &seed_repo,
        &seed_home,
        &["push", "-q", "-u", "origin", "main"],
    );

    let hub = LiveHub::start(
        "pushed-policy-proj",
        HubRepo::RequirePushedCommit(&bare_remote),
    );

    let [home_a, home_b] = satellite_homes(git_tmp.path(), &hub);

    let repo_a = init_satellite_clone(
        git_tmp.path(),
        "sat-a",
        &home_a,
        bare_remote.to_str().unwrap(),
        None,
    );
    let repo_b = init_satellite_clone(
        git_tmp.path(),
        "sat-b",
        &home_b,
        bare_remote.to_str().unwrap(),
        None,
    );

    seed_prd_via_cli(&home_a, &repo_a, "pushgate");

    // Verify status advertises `require_pushed_commit: true`.
    let st_json = satellite(&home_a, &repo_a).json(&["status"]);
    assert_eq!(st_json["data"]["require_pushed_commit"], true);

    // host-a claims T001, commits locally WITHOUT pushing, and submits.
    let claim_json =
        satellite(&home_a, &repo_a).json(&["--actor", "agent-a", "claim", "pushgate:T001"]);
    let wt_a = PathBuf::from(claim_json["data"]["worktree_root"].as_str().unwrap());

    fs::create_dir_all(wt_a.join("src")).unwrap();
    fs::write(wt_a.join("src/shared.txt"), "needs push before approve\n").unwrap();
    run_git(&wt_a, &home_a, &["add", "src/shared.txt"]);
    run_git(&wt_a, &home_a, &["commit", "-q", "-m", "unpushed commit"]);

    satellite(&home_a, &wt_a).json(&["--actor", "agent-a", "submit", "pushgate:T001"]);

    // host-b tries to approve BEFORE host-a pushes -> MUST FAIL CLOSED with `commit_not_pushed`!
    let reject_json = satellite(&home_b, &repo_b).refused(&[
        "--actor",
        "human:reviewer",
        "apply",
        "pushgate:T001",
        "--decision",
        "approved",
        "--rationale",
        "checking push gate",
    ]);
    assert_eq!(reject_json["error"]["code"], "commit_not_pushed");

    // host-a pushes the branch to origin; reviewer (host-b) and Hub mirror fetch origin so
    // the pushed commit is reachable from remote-tracking refs before approval.
    run_git(&wt_a, &home_a, &["push", "-q", "origin", "HEAD"]);
    run_git(&repo_b, &home_b, &["fetch", "-q", "origin"]);
    run_git(&hub.hub_repo, &seed_home, &["fetch", "-q", "origin"]);

    let ok_json = satellite(&home_b, &repo_b).json(&[
        "--actor",
        "human:reviewer",
        "apply",
        "pushgate:T001",
        "--decision",
        "approved",
        "--rationale",
        "commit verified on remote",
    ]);
    assert_eq!(ok_json["data"]["pushed_commit_verified"], true);
}

#[test]
fn multi_host_canonical_remote_identity_outage_fail_closed_and_timeline_mode_guards() {
    // 1. Canonical remote URL normalization: SSH on host-a and HTTPS on host-b map to ONE project_key!
    let norm_ssh =
        normalize_git_remote_url("git@github.com:ExampleOrg/SharedFleetApp.git").unwrap();
    let norm_https =
        normalize_git_remote_url("https://github.com/exampleorg/sharedfleetapp.git").unwrap();
    assert_eq!(norm_ssh, norm_https);
    let canonical_key = derive_hub_project_key(&norm_ssh).unwrap();

    let hub = LiveHub::start(canonical_key.as_str(), HubRepo::Git);
    let sat_tmp = tempfile::tempdir().expect("satellites tempdir");
    let [home_a, home_b] = satellite_homes(sat_tmp.path(), &hub);

    // Two checkouts at unrelated paths with different remote URL styles and NO `hub_project` override.
    let repo_a = init_satellite_clone(
        sat_tmp.path(),
        "linux-checkout",
        &home_a,
        "git@github.com:ExampleOrg/SharedFleetApp.git",
        None,
    );
    let repo_b = init_satellite_clone(
        sat_tmp.path(),
        "macos-checkout",
        &home_b,
        "https://github.com/exampleorg/sharedfleetapp.git",
        None,
    );

    let st_a = satellite(&home_a, &repo_a).json(&["status"]);
    let st_b = satellite(&home_b, &repo_b).json(&["status"]);
    assert_eq!(st_a["data"]["project_key"], canonical_key.as_str());
    assert_eq!(st_b["data"]["project_key"], canonical_key.as_str());

    // 2. Timeline selection guard in Hub mode: `show --timeline` and `stats --timeline` fail closed
    //    cleanly instead of reading local disk.
    let tl_show_json = satellite(&home_a, &repo_a).refused(&["show", "T001", "--timeline"]);
    assert_eq!(tl_show_json["error"]["code"], "invalid_input");

    let tl_stats_json = satellite(&home_a, &repo_a).refused(&["stats", "--timeline", "T001"]);
    assert_eq!(tl_stats_json["error"]["code"], "invalid_input");

    // 3. Hub outage: stop the Central Hub server; both satellites fail closed with `hub_unreachable`
    //    and ZERO local `.anvil-rs` state creation!
    drop(hub);

    for (home, repo) in [(&home_a, &repo_a), (&home_b, &repo_b)] {
        for subcmd in ["status", "next"] {
            let env = satellite(home, repo).refused(&[subcmd]);
            assert_eq!(env["error"]["code"], "hub_unreachable");
            let msg = env["error"]["message"].as_str().unwrap_or_default();
            assert!(!msg.contains(HUB_API_KEY), "error must never leak API key");
        }
        assert!(!repo.join(".anvil-rs").exists());
        assert!(!home.join(".anvil-rs/workspaces").exists());
    }
}

#[test]
fn multi_host_hub_docs_enforce_public_hygiene_and_interface_parity() {
    let root = repo_root();
    let hub_doc_path = root.join("docs/hub-mode.md");
    let readme_path = root.join("README.md");
    let cli_ref_path = root.join("docs/reference/cli.md");
    let cfg_ref_path = root.join("docs/reference/configuration.md");
    let mcp_ref_path = root.join("docs/reference/mcp.md");

    let hub_doc = fs::read_to_string(&hub_doc_path).expect("docs/hub-mode.md must exist");
    let readme = fs::read_to_string(&readme_path).expect("README.md must exist");
    let cli_ref = fs::read_to_string(&cli_ref_path).expect("docs/reference/cli.md must exist");
    let cfg_ref =
        fs::read_to_string(&cfg_ref_path).expect("docs/reference/configuration.md must exist");
    let mcp_ref = fs::read_to_string(&mcp_ref_path).expect("docs/reference/mcp.md must exist");

    // 1. Strict public-safe hygiene across all Hub docs and refreshed reference pages.
    let forbidden_tokens = [
        "/home/",
        "/Users/",
        "100.64.",
        ".ts.net",
        "localhost",
        "Koli-0",
        "anvil-rs import",
        "anvil import",
    ];
    for (label, text) in [
        ("docs/hub-mode.md", &hub_doc),
        ("README.md", &readme),
        ("docs/reference/cli.md", &cli_ref),
        ("docs/reference/configuration.md", &cfg_ref),
        ("docs/reference/mcp.md", &mcp_ref),
    ] {
        for forbidden in forbidden_tokens {
            assert!(
                !text.contains(forbidden),
                "{label} must not contain forbidden private/obsolete token {forbidden:?}"
            );
        }
    }

    // 2. `docs/hub-mode.md` must not escape `docs/` with `../` links.
    assert!(
        !hub_doc.contains("](../"),
        "docs/hub-mode.md must not contain relative links escaping docs/"
    );

    // 3. `README.md` links `docs/hub-mode.md`.
    assert!(
        readme.contains("docs/hub-mode.md"),
        "README.md must link docs/hub-mode.md"
    );

    // 4. `docs/hub-mode.md` documents synthetic hosts, operator config, policy, MCP, and error codes.
    for required in [
        "https://hub.example.test",
        "127.0.0.1",
        "~/.anvil-rs/config.yaml",
        "ANVIL_RS_SERVER",
        "ANVIL_RS_API_KEY_FILE",
        "ANVIL_RS_HOST_ID",
        "--server",
        "--api-key-file",
        "--host-id",
        "require_pushed_commit",
        "hub_project",
        "hub_unreachable",
        "hub_auth_failed",
        "lease_expired",
        "host_custody_mismatch",
        "commit_not_pushed",
        "anvil-rs mcp",
    ] {
        assert!(
            hub_doc.contains(required),
            "docs/hub-mode.md missing required documented item {required:?}"
        );
    }

    // 5. Reference docs reflect shipped Hub flags, operator keys, and MCP forwarding.
    for flag in ["--server", "--api-key-file", "--host-id"] {
        assert!(
            cli_ref.contains(flag),
            "docs/reference/cli.md missing Hub global flag {flag}"
        );
    }
    for key in [
        "`server`",
        "`api_key_file`",
        "`api_key_env`",
        "`hub_project`",
        "`host_id`",
        "`require_pushed_commit`",
        "`ANVIL_RS_SERVER`",
        "`ANVIL_RS_API_KEY`",
        "`ANVIL_RS_API_KEY_FILE`",
        "`ANVIL_RS_HOST_ID`",
    ] {
        assert!(
            cfg_ref.contains(key),
            "docs/reference/configuration.md missing Hub setting {key}"
        );
    }
    for mcp_item in ["ANVIL_RS_SERVER", "hub_unreachable", "hub-mode.md"] {
        assert!(
            mcp_ref.contains(mcp_item),
            "docs/reference/mcp.md missing Hub forwarding detail {mcp_item}"
        );
    }
}
