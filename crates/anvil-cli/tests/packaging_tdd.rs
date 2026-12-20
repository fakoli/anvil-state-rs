#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! TDD suite verifying `maturin` `bindings = "bin"` (`py3-none-*`) wheel
//! packaging metadata (`pyproject.toml`), CI dependency/feature guards
//! (`.github/workflows/ci.yml`), and cross-OS release workflow security &
//! signing readiness hooks (`.github/workflows/release.yml`) for `T018.1`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

const BANNED_YAML_CRATES: &[&str] = &[
    "serde_yaml",
    "serde-yaml",
    "serde_yml",
    "serde-yml",
    "serde_yaml_ng",
    "serde-yaml-ng",
    "serde_norway",
    "serde-norway",
    "yaml_serde",
    "yaml-serde",
    "unsafe_libyaml",
    "unsafe-libyaml",
];

fn repo_root() -> PathBuf {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("crates/anvil-cli must sit two levels below workspace root")
        .to_path_buf()
}

/// Minimal deterministic TOML section/key parser covering scalar strings,
/// booleans, single-line arrays, and multi-line arrays (no external crate).
fn parse_toml_sections(content: &str) -> BTreeMap<String, BTreeMap<String, String>> {
    let mut sections: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut current_section = String::new();
    let mut pending_key: Option<String> = None;
    let mut pending_val = String::new();
    let mut bracket_depth: i32 = 0;

    for raw_line in content.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        if let Some(ref key) = pending_key {
            pending_val.push(' ');
            pending_val.push_str(line);
            bracket_depth += bracket_delta(line);
            if bracket_depth <= 0 {
                sections
                    .entry(current_section.clone())
                    .or_default()
                    .insert(key.clone(), pending_val.trim().to_owned());
                pending_key = None;
                pending_val.clear();
                bracket_depth = 0;
            }
            continue;
        }

        if line.starts_with('[') && line.ends_with(']') {
            current_section = line
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim()
                .to_owned();
            sections.entry(current_section.clone()).or_default();
            continue;
        }

        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim().to_owned();
            let val = v.trim();
            let delta = bracket_delta(val);
            if delta > 0 {
                pending_key = Some(key);
                pending_val = val.to_owned();
                bracket_depth = delta;
            } else {
                sections
                    .entry(current_section.clone())
                    .or_default()
                    .insert(key, val.to_owned());
            }
        }
    }

    sections
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_double && !in_single => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn bracket_delta(s: &str) -> i32 {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    let mut delta = 0;
    for ch in s.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '[' if !in_double && !in_single => delta += 1,
            ']' if !in_double && !in_single => delta -= 1,
            _ => {}
        }
    }
    delta
}

fn unquote_toml_string(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        trimmed[1..trimmed.len() - 1].to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn parse_workflow_yaml(rel_path: &str) -> (String, Value) {
    let full_path = repo_root().join(rel_path);
    let raw =
        fs::read_to_string(&full_path).unwrap_or_else(|e| panic!("failed to read {rel_path}: {e}"));
    assert!(
        !raw.contains('\t'),
        "{rel_path} must not contain raw tab indentation"
    );
    let doc: Value = serde_saphyr::from_str(&raw)
        .unwrap_or_else(|e| panic!("{rel_path} must be valid YAML 1.2: {e}"));
    (raw, doc)
}

fn collect_all_run_scripts(doc: &Value) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let jobs = doc
        .get("jobs")
        .and_then(Value::as_object)
        .expect("workflow must define a top-level jobs mapping");
    for (job_name, job_val) in jobs {
        if let Some(steps) = job_val.get("steps").and_then(Value::as_array) {
            for (idx, step) in steps.iter().enumerate() {
                if let Some(run) = step.get("run").and_then(Value::as_str) {
                    let step_label = step
                        .get("name")
                        .and_then(Value::as_str)
                        .map_or_else(|| format!("step[{idx}]"), ToOwned::to_owned);
                    out.push((job_name.clone(), step_label, run.to_owned()));
                }
            }
        }
    }
    out
}

fn collect_all_uses(doc: &Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let jobs = doc
        .get("jobs")
        .and_then(Value::as_object)
        .expect("workflow must define a top-level jobs mapping");
    for (job_name, job_val) in jobs {
        if let Some(steps) = job_val.get("steps").and_then(Value::as_array) {
            for step in steps {
                if let Some(uses) = step.get("uses").and_then(Value::as_str) {
                    out.push((job_name.clone(), uses.to_owned()));
                }
            }
        }
    }
    out
}

#[test]
fn pyproject_defines_valid_maturin_bin_wheel_metadata_synced_with_workspace() {
    let root = repo_root();
    let pyproject_raw =
        fs::read_to_string(root.join("pyproject.toml")).expect("pyproject.toml must exist at root");
    let cargo_raw =
        fs::read_to_string(root.join("Cargo.toml")).expect("Cargo.toml must exist at root");
    let cli_cargo_raw = fs::read_to_string(root.join("crates/anvil-cli/Cargo.toml"))
        .expect("crates/anvil-cli/Cargo.toml must exist");

    let pyproject = parse_toml_sections(&pyproject_raw);
    let cargo = parse_toml_sections(&cargo_raw);
    let cli_cargo = parse_toml_sections(&cli_cargo_raw);

    let ws_pkg = cargo
        .get("workspace.package")
        .expect("Cargo.toml must contain [workspace.package]");
    let ws_version = unquote_toml_string(
        ws_pkg
            .get("version")
            .expect("[workspace.package].version must exist"),
    );
    let ws_license = unquote_toml_string(
        ws_pkg
            .get("license")
            .expect("[workspace.package].license must exist"),
    );

    // [build-system]
    let build_sys = pyproject
        .get("build-system")
        .expect("pyproject.toml must define [build-system]");
    assert_eq!(
        unquote_toml_string(
            build_sys
                .get("build-backend")
                .expect("build-backend must be set")
        ),
        "maturin"
    );
    let requires = build_sys
        .get("requires")
        .expect("[build-system].requires must be set");
    assert!(
        requires.contains("maturin>="),
        "[build-system].requires must pin maturin, got: {requires}"
    );

    // [project]
    let project = pyproject
        .get("project")
        .expect("pyproject.toml must define [project]");
    assert_eq!(
        unquote_toml_string(project.get("name").expect("[project].name must be set")),
        "anvil-state-rs"
    );
    assert_eq!(
        unquote_toml_string(
            project
                .get("version")
                .expect("[project].version must be set")
        ),
        ws_version,
        "pyproject.toml [project].version must match Cargo.toml [workspace.package].version"
    );
    let readme = unquote_toml_string(project.get("readme").expect("[project].readme must be set"));
    assert_eq!(readme, "README.md");
    assert!(
        root.join(&readme).is_file(),
        "readme path declared in pyproject.toml must exist"
    );
    assert!(
        project.contains_key("requires-python"),
        "[project].requires-python must be declared"
    );
    let license_raw = project
        .get("license")
        .expect("[project].license must be declared");
    assert!(
        license_raw.contains(&ws_license),
        "pyproject.toml license ({license_raw}) must match workspace license ({ws_license})"
    );
    let deps = project
        .get("dependencies")
        .expect("[project].dependencies must be explicitly declared empty");
    assert_eq!(
        deps.replace(' ', ""),
        "[]",
        "py3-none-* bin wheel must declare zero Python runtime dependencies"
    );

    // [tool.maturin]
    let maturin = pyproject
        .get("tool.maturin")
        .expect("pyproject.toml must define [tool.maturin]");
    assert_eq!(
        unquote_toml_string(
            maturin
                .get("bindings")
                .expect("[tool.maturin].bindings must be set")
        ),
        "bin",
        "maturin must use bindings = \"bin\" for py3-none-* native binary wheels"
    );
    let manifest_path = unquote_toml_string(
        maturin
            .get("manifest-path")
            .expect("[tool.maturin].manifest-path must be set"),
    );
    assert_eq!(manifest_path, "crates/anvil-cli/Cargo.toml");
    assert!(
        root.join(&manifest_path).is_file(),
        "manifest-path {manifest_path} must exist"
    );
    assert_eq!(
        maturin.get("locked").map(String::as_str),
        Some("true"),
        "[tool.maturin].locked must be true for reproducible builds"
    );
    assert_eq!(
        maturin.get("strip").map(String::as_str),
        Some("true"),
        "[tool.maturin].strip must be true to keep native wheel binaries lean"
    );

    // Confirm target crate builds the single `anvil-rs` binary (no second web server binary).
    assert_eq!(
        cli_cargo_raw.matches("[[bin]]").count(),
        1,
        "crates/anvil-cli/Cargo.toml must declare exactly one [[bin]] entrypoint (anvil-rs)"
    );
    let bin_section = cli_cargo
        .get("bin")
        .expect("crates/anvil-cli/Cargo.toml must define [[bin]]");
    assert_eq!(
        unquote_toml_string(bin_section.get("name").expect("[[bin]].name must be set")),
        "anvil-rs"
    );
    assert!(
        !root.join("crates/anvil-web").exists(),
        "must not split out a separate crates/anvil-web binary crate; single binary is anvil-rs"
    );
}

#[test]
fn ci_workflow_enforces_workspace_tests_clippy_and_dependency_policy_guards() {
    let (_raw, doc) = parse_workflow_yaml(".github/workflows/ci.yml");

    // Top-level least privilege permissions.
    let perms = doc
        .get("permissions")
        .and_then(Value::as_object)
        .expect("ci.yml must declare top-level permissions");
    assert_eq!(perms.len(), 1, "ci.yml must only grant contents: read");
    assert_eq!(
        perms.get("contents").and_then(Value::as_str),
        Some("read"),
        "ci.yml top-level permissions must be contents: read"
    );

    // Trigger on push to main and pull_request.
    let on = doc
        .get("on")
        .and_then(Value::as_object)
        .expect("ci.yml must declare triggers under on:");
    assert!(on.contains_key("push"), "ci.yml must trigger on push");
    assert!(
        on.contains_key("pull_request"),
        "ci.yml must trigger on pull_request"
    );

    // Every main commit finishes its own run, while superseded pull-request runs are cancelled.
    assert_eq!(
        doc["concurrency"]["group"].as_str(),
        Some(
            "ci-${{ github.workflow }}-${{ github.event_name == 'pull_request' && github.ref || github.sha }}"
        ),
        "ci.yml must group pull requests by ref and main pushes by commit"
    );
    assert_eq!(
        doc["concurrency"]["cancel-in-progress"].as_str(),
        Some("${{ github.event_name == 'pull_request' }}"),
        "ci.yml must cancel only superseded pull-request runs"
    );

    // Verify zero job-level permission escalation, persist-credentials: false on every checkout,
    // and zero expression injection in run blocks.
    let jobs = doc
        .get("jobs")
        .and_then(Value::as_object)
        .expect("ci.yml must declare jobs");
    for (job_name, job_val) in jobs {
        assert!(
            job_val.get("permissions").is_none(),
            "ci.yml job {job_name} must not escalate beyond top-level contents: read"
        );
        if let Some(steps) = job_val.get("steps").and_then(Value::as_array) {
            for step in steps {
                if step
                    .get("uses")
                    .and_then(Value::as_str)
                    .is_some_and(|u| u.starts_with("actions/checkout@"))
                {
                    assert_eq!(
                        step.get("with")
                            .and_then(|w| w.get("persist-credentials"))
                            .and_then(Value::as_bool),
                        Some(false),
                        "ci.yml job {job_name} checkout must set persist-credentials: false"
                    );
                }
            }
        }
    }

    let runs = collect_all_run_scripts(&doc);
    let uses = collect_all_uses(&doc);
    assert!(
        !runs.is_empty(),
        "ci.yml must execute shell verification steps"
    );
    for (job, step, script) in &runs {
        assert!(
            !script.contains("${{"),
            "ci.yml {job}/{step} must not interpolate GitHub expressions inside run: scripts"
        );
    }

    let check_runs: String = runs
        .iter()
        .filter(|(j, _, _)| j == "check")
        .map(|(_, _, s)| s.as_str())
        .collect::<Vec<_>>()
        .join("\n");

    // Rust `check` job must stay 100% Node-free (no setup-node, npm, npx, or playwright).
    assert!(
        !uses
            .iter()
            .any(|(j, u)| j == "check" && u.starts_with("actions/setup-node@")),
        "ci.yml `check` job must remain 100% Node-free (no actions/setup-node)"
    );
    for forbidden_node_cmd in ["npm ", "npx ", "playwright"] {
        assert!(
            !check_runs.contains(forbidden_node_cmd),
            "ci.yml `check` job must remain 100% Node-free (found {forbidden_node_cmd:?})"
        );
    }

    assert!(
        check_runs.contains("cargo fmt --all -- --check"),
        "ci.yml `check` job must run cargo fmt --all -- --check"
    );
    assert!(
        check_runs.contains("cargo clippy --locked --workspace --all-targets -- -D warnings"),
        "ci.yml `check` job must run cargo clippy --locked --workspace --all-targets -- -D warnings"
    );
    assert!(
        check_runs.contains("cargo test --workspace"),
        "ci.yml `check` job must run cargo test --workspace"
    );
    assert!(
        check_runs.contains("preserve_order") && check_runs.contains("serde_json"),
        "ci.yml `check` job must guard against serde_json/preserve_order activation"
    );
    for banned in [
        "serde_yaml",
        "serde_yml",
        "serde_yaml_ng",
        "serde_norway",
        "yaml_serde",
        "unsafe_libyaml",
    ] {
        let pattern_hyphen = banned.replace('_', "[-_]");
        assert!(
            check_runs.contains(banned) || check_runs.contains(&pattern_hyphen),
            "ci.yml `check` job must guard against banned YAML crate {banned}"
        );
    }
    for forbidden_cli_crate in ["reqwest", "oauth2", "anvil-sync", "anvil-llm"] {
        assert!(
            check_runs.contains(forbidden_cli_crate) && check_runs.contains("anvil-cli"),
            "ci.yml `check` job must verify core offline anvil-cli excludes {forbidden_cli_crate}"
        );
    }
    assert!(
        check_runs.contains("pyproject.toml") && check_runs.contains("tomllib"),
        "ci.yml `check` job must validate pyproject.toml metadata and version parity"
    );

    // Every latency-sensitive test skipped during parallel debug execution must be explicitly
    // executed under `--release --exact --test-threads=1` so zero tests are dropped in CI and
    // production SLOs (<10ms cold start, <20ms MCP p95, <50ms 1k snapshot, <1s 1k plan) are gated.
    let debug_test_script = runs
        .iter()
        .find(|(j, _, s)| j == "check" && s.contains("cargo test --workspace"))
        .map(|(_, _, s)| s.as_str())
        .expect("ci.yml `check` job must define a debug workspace test step");
    let release_slo_script = runs
        .iter()
        .find(|(j, _, s)| j == "check" && s.contains("cargo test --locked --release"))
        .map(|(_, _, s)| s.as_str())
        .expect("ci.yml `check` job must define a --release SLO verification step");
    assert!(
        release_slo_script.contains("--test-threads=1")
            && release_slo_script.contains("cli_tdd_retained_commands_cold_start_and_end_to_end")
            && release_slo_script
                .contains("serve_cli_tdd_1000_task_snapshot_and_non_server_cli_hook_fast_path"),
        "ci.yml release SLO step must run cold-start and 1,000-task snapshot SLOs single-threaded"
    );
    assert!(
        release_slo_script.contains("--nocapture"),
        "ci.yml release SLO step must print the measured latencies when it passes"
    );
    let store_test = "store_tdd_batched_writes_preserve_byte_identical_hash_chain_and_replay_equivalence_at_1000_tasks";
    assert!(debug_test_script.contains(&format!("--skip {store_test}")));
    let runs_store_test_serially = |script: &str| {
        script.contains("-p anvil-store")
            && script.contains("--test store_tdd")
            && script.contains("--exact")
            && script.contains("--test-threads=1")
            && !script.contains("--skip")
            && script.split_whitespace().any(|arg| arg == store_test)
    };
    assert!(
        runs_store_test_serially(release_slo_script),
        "release SLOs must run {store_test} serially"
    );
    assert!(
        runs.iter().any(|(job, _, script)| job == "check"
            && script.contains("cargo test")
            && !script.contains("--release")
            && runs_store_test_serially(script)),
        "debug CI must run {store_test} serially"
    );
    let tokens: Vec<&str> = debug_test_script.split_whitespace().collect();
    for pair in tokens.windows(2) {
        if pair[0] == "--skip" {
            let skipped_test = pair[1].trim_end_matches('\\');
            let executed_in_dedicated_step = skipped_test == "proof_cases_tdd_"
                && runs.iter().any(|(job, _, script)| {
                    job == "check"
                        && script
                            .contains("cargo test --locked -p anvil-cli --test proof_cases_tdd")
                        && !script.contains("--skip")
                });
            assert!(
                release_slo_script.contains(skipped_test) || executed_in_dedicated_step,
                "ci.yml skips {skipped_test:?} in debug tests without executing it in the --release SLO step or a dedicated proof-cases step"
            );
        }
    }

    // Dedicated `web-workbench` CI job: codegen check, typecheck, build, committed dist parity,
    // Vitest, codegen script tests, `anvil-rs` build, Chromium install, and Playwright E2E.
    let web_job = jobs
        .get("web-workbench")
        .expect("ci.yml must define a dedicated `web-workbench` job");
    assert_eq!(
        web_job.get("name").and_then(Value::as_str),
        Some("Web Workbench (Typecheck, Build, Vitest & Playwright E2E)"),
        "web-workbench job must expose the canonical status-check name"
    );
    assert!(
        uses.iter()
            .any(|(j, u)| j == "web-workbench" && u.starts_with("actions/setup-node@")),
        "web-workbench job must install Node.js via actions/setup-node"
    );
    assert!(
        uses.iter()
            .any(|(j, u)| j == "web-workbench" && u.starts_with("dtolnay/rust-toolchain@")),
        "web-workbench job must install Rust to compile anvil-rs for live Playwright E2E"
    );
    let web_runs: String = runs
        .iter()
        .filter(|(j, _, _)| j == "web-workbench")
        .map(|(_, _, s)| s.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    for required in [
        "npm --prefix apps/web ci",
        "npm --prefix apps/web run generate:check",
        "npm --prefix apps/web run typecheck",
        "npm --prefix apps/web run build",
        "git diff --exit-code apps/web/dist",
        "git status --porcelain -- apps/web/dist",
        "npm --prefix apps/web test -- --run",
        "npm --prefix apps/web run test:scripts",
        "cargo build --locked -p anvil-cli",
        "npx --prefix apps/web playwright install --with-deps chromium",
        "npx --prefix apps/web playwright test",
    ] {
        assert!(
            web_runs.contains(required),
            "ci.yml `web-workbench` job must run {required:?}"
        );
    }

    let audit_runs: String = runs
        .iter()
        .filter(|(j, _, _)| j == "audit")
        .map(|(_, _, s)| s.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        audit_runs.contains("cargo audit"),
        "ci.yml `audit` job must run cargo audit advisory checks"
    );
}

#[test]
fn release_workflow_enforces_cross_os_packaging_audit_checksums_and_signing_hooks() {
    let (_raw, doc) = parse_workflow_yaml(".github/workflows/release.yml");

    // Top-level least privilege permissions.
    let perms = doc
        .get("permissions")
        .and_then(Value::as_object)
        .expect("release.yml must declare top-level permissions");
    assert_eq!(
        perms.len(),
        1,
        "release.yml top-level permissions must only grant contents: read"
    );
    assert_eq!(perms.get("contents").and_then(Value::as_str), Some("read"));

    // Triggers: v* tag pushes + safe workflow_dispatch dry run.
    let on = doc
        .get("on")
        .and_then(Value::as_object)
        .expect("release.yml must declare triggers under on:");
    assert!(
        on.contains_key("workflow_dispatch"),
        "release.yml must support manual dry-run workflow_dispatch"
    );
    let tags = on
        .get("push")
        .and_then(|p| p.get("tags"))
        .and_then(Value::as_array)
        .expect("release.yml must trigger on push.tags");
    assert!(
        tags.iter()
            .filter_map(Value::as_str)
            .any(|t| t.starts_with('v')),
        "release.yml must trigger on v* release tags"
    );

    // Zero GitHub expression injection inside any run: block across the entire workflow.
    let runs = collect_all_run_scripts(&doc);
    for (job, step, script) in &runs {
        assert!(
            !script.contains("${{"),
            "release.yml {job}/{step} must not interpolate GitHub expressions inside run: scripts"
        );
    }

    let jobs = doc
        .get("jobs")
        .and_then(Value::as_object)
        .expect("release.yml must define jobs");

    // 1. Preflight job: quality, audit, dependency guards, version parity, read-only permissions.
    let preflight = jobs
        .get("preflight")
        .expect("release.yml must define preflight job");
    assert!(
        preflight.get("permissions").is_none(),
        "preflight must inherit read-only top-level permissions"
    );
    let preflight_runs: String = runs
        .iter()
        .filter(|(j, _, _)| j == "preflight")
        .map(|(_, _, s)| s.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    for required in [
        "cargo fmt --all -- --check",
        "cargo clippy --locked --workspace --all-targets -- -D warnings",
        "cargo test --workspace",
        "cargo audit",
        "preserve_order",
        "serde_json",
        "unsafe[-_]libyaml",
        "pyproject.toml",
        "GITHUB_REF_NAME",
    ] {
        assert!(
            preflight_runs.contains(required),
            "release.yml preflight job must enforce {required}"
        );
    }

    // 1b. macOS preflight job: runs workspace test suite on macOS and gates release qualification.
    let macos_preflight = jobs
        .get("macos-preflight")
        .expect("release.yml must define macos-preflight job");
    assert!(
        macos_preflight.get("permissions").is_none(),
        "macos-preflight must inherit read-only top-level permissions"
    );
    let macos_runner = macos_preflight
        .get("runs-on")
        .and_then(Value::as_str)
        .expect("macos-preflight must declare runs-on");
    assert!(
        macos_runner.starts_with("macos-"),
        "macos-preflight must run on a macOS runner, got {macos_runner}"
    );
    let macos_preflight_runs: String = runs
        .iter()
        .filter(|(j, _, _)| j == "macos-preflight")
        .map(|(_, _, s)| s.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        macos_preflight_runs.contains("cargo test --workspace --locked"),
        "macos-preflight must run cargo test --workspace --locked"
    );

    // 1c. Windows preflight job: runs workspace test suite on Windows and gates release qualification.
    let windows_preflight = jobs
        .get("windows-preflight")
        .expect("release.yml must define windows-preflight job");
    assert!(
        windows_preflight.get("permissions").is_none(),
        "windows-preflight must inherit read-only top-level permissions"
    );
    let windows_runner = windows_preflight
        .get("runs-on")
        .and_then(Value::as_str)
        .expect("windows-preflight must declare runs-on");
    assert!(
        windows_runner.starts_with("windows-"),
        "windows-preflight must run on a Windows runner, got {windows_runner}"
    );
    let windows_preflight_runs: String = runs
        .iter()
        .filter(|(j, _, _)| j == "windows-preflight")
        .map(|(_, _, s)| s.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        windows_preflight_runs.contains("cargo test --workspace --locked"),
        "windows-preflight must run cargo test --workspace --locked"
    );

    // 2. Cross-OS maturin py3-none-* wheels job.
    let wheels = jobs
        .get("wheels")
        .expect("release.yml must define wheels job");
    assert!(
        wheels.get("permissions").is_none(),
        "wheels job must inherit read-only permissions"
    );
    assert_needs_contains(wheels, "preflight", "wheels");
    assert_needs_contains(wheels, "macos-preflight", "wheels");
    assert_needs_contains(wheels, "windows-preflight", "wheels");
    let wheel_matrix = serde_json::to_string(
        wheels
            .get("strategy")
            .and_then(|s| s.get("matrix"))
            .expect("wheels job must define strategy.matrix"),
    )
    .expect("serialize wheels matrix");
    for os_marker in ["ubuntu", "macos", "windows"] {
        assert!(
            wheel_matrix.contains(os_marker),
            "wheels matrix must include {os_marker} runner"
        );
    }
    let uses = collect_all_uses(&doc);
    assert!(
        uses.iter()
            .any(|(j, u)| j == "wheels" && u.starts_with("PyO3/maturin-action@")),
        "wheels job must build binary wheels with PyO3/maturin-action"
    );
    let wheels_runs: String = runs
        .iter()
        .filter(|(j, _, _)| j == "wheels")
        .map(|(_, _, s)| s.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        wheels_runs.contains("py3-none-"),
        "wheels job must verify output wheel carries py3-none-* tag"
    );
    assert!(
        wheels_runs.contains("anvil-rs"),
        "wheels job must smoke-test the packaged anvil-rs binary"
    );
    assert!(
        wheels_runs.contains("\"$PYTHON_BIN\"") && !wheels_runs.contains("command -v python3"),
        "wheels smoke test must invoke PYTHON_BIN from actions/setup-python instead of OS python3 stubs"
    );
    let wheel_steps = wheels
        .get("steps")
        .and_then(Value::as_array)
        .expect("wheels job must define steps");
    assert!(
        wheel_steps.iter().any(|step| {
            step.get("id").and_then(Value::as_str) == Some("setup-python")
                && step
                    .get("uses")
                    .and_then(Value::as_str)
                    .is_some_and(|u| u.starts_with("actions/setup-python@"))
        }),
        "wheels job must set id: setup-python on actions/setup-python"
    );
    assert!(
        wheel_steps.iter().any(|step| {
            step.get("env")
                .and_then(|e| e.get("PYTHON_BIN"))
                .and_then(Value::as_str)
                == Some("${{ steps.setup-python.outputs.python-path }}")
        }),
        "wheels smoke step must bind PYTHON_BIN from steps.setup-python.outputs.python-path"
    );

    // 3. Cross-OS standalone native binaries + signing readiness hooks.
    let binaries = jobs
        .get("binaries")
        .expect("release.yml must define binaries job");
    assert!(
        binaries.get("permissions").is_none(),
        "binaries job must inherit read-only permissions"
    );
    assert_needs_contains(binaries, "preflight", "binaries");
    assert_needs_contains(binaries, "macos-preflight", "binaries");
    assert_needs_contains(binaries, "windows-preflight", "binaries");
    let bin_matrix = serde_json::to_string(
        binaries
            .get("strategy")
            .and_then(|s| s.get("matrix"))
            .expect("binaries job must define strategy.matrix"),
    )
    .expect("serialize binaries matrix");
    for os_marker in ["ubuntu", "macos", "windows"] {
        assert!(
            bin_matrix.contains(os_marker),
            "binaries matrix must include {os_marker} runner"
        );
    }
    let binaries_runs: String = runs
        .iter()
        .filter(|(j, _, _)| j == "binaries")
        .map(|(_, _, s)| s.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        binaries_runs.contains("cargo build --release --locked"),
        "binaries job must build with cargo build --release --locked"
    );
    assert!(
        binaries_runs.contains("codesign") && binaries_runs.contains("notarytool"),
        "binaries job must include macOS Developer ID codesign/notarization readiness hook"
    );
    assert!(
        binaries_runs.contains("WINDOWS_SIGNING") || binaries_runs.contains("signtool"),
        "binaries job must include Windows Authenticode / Artifact Signing readiness hook"
    );
    assert!(
        binaries_runs.contains("MSYS_NO_PATHCONV=1") && binaries_runs.contains("cygpath -w"),
        "Windows signtool bash hook must disable MSYS2 path conversion and pass native cygpath -w paths"
    );
    assert!(
        binaries_runs.contains("ANVIL_REQUIRE_SIGNING"),
        "signing readiness hooks must support fail-closed ANVIL_REQUIRE_SIGNING enforcement"
    );

    // 4. Package, checksums & SLSA build provenance attestation job.
    let attest = jobs
        .get("package-and-attest")
        .expect("release.yml must define package-and-attest job");
    assert_needs_contains(attest, "preflight", "package-and-attest");
    assert_needs_contains(attest, "wheels", "package-and-attest");
    assert_needs_contains(attest, "binaries", "package-and-attest");
    let attest_if = attest
        .get("if")
        .and_then(Value::as_str)
        .expect("package-and-attest must declare an explicit skip-tolerant if guard");
    for token in [
        "!failure()",
        "!cancelled()",
        "needs.preflight.result == 'success'",
        "needs.wheels.result == 'success'",
        "needs.binaries.result == 'success'",
    ] {
        assert!(
            attest_if.contains(token),
            "package-and-attest if guard must require `{token}` so single-platform dispatches still attest without bypassing failures: {attest_if}"
        );
    }
    let attest_perms = attest
        .get("permissions")
        .and_then(Value::as_object)
        .expect("package-and-attest must scope permissions explicitly");
    assert_eq!(
        attest_perms.get("contents").and_then(Value::as_str),
        Some("read")
    );
    assert_eq!(
        attest_perms.get("id-token").and_then(Value::as_str),
        Some("write")
    );
    assert_eq!(
        attest_perms.get("attestations").and_then(Value::as_str),
        Some("write")
    );
    assert_eq!(
        attest_perms.len(),
        3,
        "package-and-attest must not grant contents: write"
    );
    let attest_runs: String = runs
        .iter()
        .filter(|(j, _, _)| j == "package-and-attest")
        .map(|(_, _, s)| s.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        attest_runs.contains("SHA256SUMS.txt") && attest_runs.contains("sha256sum"),
        "package-and-attest must generate and verify SHA256SUMS.txt"
    );
    assert!(
        uses.iter()
            .any(|(j, u)| j == "package-and-attest"
                && u.starts_with("actions/attest-build-provenance@")),
        "package-and-attest must invoke actions/attest-build-provenance"
    );

    // 5. GitHub Release publish job: strictly tag-gated, contents: write only.
    let gh_rel = jobs
        .get("publish-github-release")
        .expect("release.yml must define publish-github-release job");
    assert_needs_contains(gh_rel, "package-and-attest", "publish-github-release");
    let gh_if = gh_rel
        .get("if")
        .and_then(Value::as_str)
        .expect("publish-github-release must be gated by if:");
    assert!(
        gh_if.contains("github.event_name == 'push'")
            && gh_if.contains("startsWith(github.ref, 'refs/tags/v')"),
        "publish-github-release must only run on v* tag pushes, got: {gh_if}"
    );
    let gh_perms = gh_rel
        .get("permissions")
        .and_then(Value::as_object)
        .expect("publish-github-release must declare scoped permissions");
    assert_eq!(gh_perms.len(), 1);
    assert_eq!(
        gh_perms.get("contents").and_then(Value::as_str),
        Some("write")
    );
    let gh_steps = gh_rel
        .get("steps")
        .and_then(Value::as_array)
        .expect("publish-github-release must define steps");
    assert!(
        gh_steps.iter().any(|step| {
            step.get("env")
                .and_then(|e| e.get("GH_REPO"))
                .and_then(Value::as_str)
                == Some("${{ github.repository }}")
                && step
                    .get("run")
                    .and_then(Value::as_str)
                    .is_some_and(|r| r.contains("gh release create --repo \"$GH_REPO\""))
        }),
        "publish-github-release must bind GH_REPO from github.repository and pass --repo \"$GH_REPO\" to gh release create"
    );

    // 6. PyPI Trusted Publishing job: strictly tag-gated, environment: pypi, id-token: write only.
    let pypi = jobs
        .get("publish-pypi")
        .expect("release.yml must define publish-pypi job");
    assert_needs_contains(pypi, "package-and-attest", "publish-pypi");
    let pypi_if = pypi
        .get("if")
        .and_then(Value::as_str)
        .expect("publish-pypi must be gated by if:");
    assert!(
        pypi_if.contains("github.event_name == 'push'")
            && pypi_if.contains("startsWith(github.ref, 'refs/tags/v')"),
        "publish-pypi must only run on v* tag pushes, got: {pypi_if}"
    );
    assert_eq!(
        pypi.get("environment").and_then(Value::as_str),
        Some("pypi"),
        "publish-pypi must use protected pypi deployment environment"
    );
    let pypi_perms = pypi
        .get("permissions")
        .and_then(Value::as_object)
        .expect("publish-pypi must declare scoped permissions");
    assert_eq!(pypi_perms.len(), 1);
    assert_eq!(
        pypi_perms.get("id-token").and_then(Value::as_str),
        Some("write")
    );
    assert!(
        uses.iter()
            .any(|(j, u)| j == "publish-pypi" && u.starts_with("pypa/gh-action-pypi-publish@")),
        "publish-pypi must use pypa/gh-action-pypi-publish OIDC Trusted Publishing"
    );
    let pypi_runs: String = runs
        .iter()
        .filter(|(j, _, _)| j == "publish-pypi")
        .map(|(_, _, s)| s.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        pypi_runs.contains("sha256sum -c SHA256SUMS.txt")
            && pypi_runs.contains("anvil_state_rs-*-py3-none-*.whl"),
        "publish-pypi must verify SHA256SUMS.txt and isolate py3-none-* wheels before upload"
    );
}

fn assert_needs_contains(job: &Value, expected: &str, job_name: &str) {
    let needs = job
        .get("needs")
        .unwrap_or_else(|| panic!("{job_name} must declare needs: {expected}"));
    let matched = match needs {
        Value::String(s) => s == expected,
        Value::Array(arr) => arr.iter().any(|v| v.as_str() == Some(expected)),
        _ => false,
    };
    assert!(
        matched,
        "{job_name} needs ({needs}) must include {expected}"
    );
}

#[test]
fn workspace_lockfile_and_packaging_files_are_public_safe_and_policy_clean() {
    let root = repo_root();

    // Root Cargo.toml keeps apps/desktop excluded from headless core workspace.
    let cargo_toml =
        fs::read_to_string(root.join("Cargo.toml")).expect("root Cargo.toml must exist");
    let cargo_sections = parse_toml_sections(&cargo_toml);
    let ws = cargo_sections
        .get("workspace")
        .expect("Cargo.toml must define [workspace]");
    let exclude = ws
        .get("exclude")
        .expect("[workspace].exclude must be preserved");
    assert!(
        exclude.contains("\"apps/desktop\""),
        "Cargo.toml [workspace].exclude must preserve apps/desktop"
    );

    // Cargo.lock contains zero banned YAML crates.
    let lock_raw = fs::read_to_string(root.join("Cargo.lock")).expect("Cargo.lock must exist");
    for line in lock_raw.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("name = \"")
            && let Some(pkg_name) = rest.strip_suffix('"')
        {
            assert!(
                !BANNED_YAML_CRATES.contains(&pkg_name),
                "Cargo.lock must never contain banned YAML crate {pkg_name}"
            );
        }
    }

    // Public-safe hygiene across all packaging and workflow files.
    let forbidden_markers = [
        "/home/",
        "/Users/",
        "C:\\Users\\",
        "localhost",
        ".ts.net",
        "ghp_",
        "pypi-Ag",
        "-----BEGIN ",
        "sk-ant-",
        "AKIA",
    ];
    for rel in [
        "pyproject.toml",
        "Dockerfile",
        ".dockerignore",
        "deploy/compose.yml",
        "deploy/compose.proxy.yml",
        "docs/container-deployment.md",
        "docs/web-setup.md",
        "docs/prd-template.md",
        "scripts/container_acceptance.py",
        "tests/container_acceptance_test.py",
        ".github/workflows/ci.yml",
        ".github/workflows/release.yml",
        "apps/web/playwright.config.ts",
    ] {
        let content =
            fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("missing {rel}: {e}"));
        if rel.ends_with(".md") {
            assert!(
                !content.contains("8741"),
                "{rel} references stale port 8741"
            );
        }
        for marker in forbidden_markers {
            assert!(
                !content.contains(marker),
                "{rel} contains forbidden private/secret marker {marker:?}"
            );
        }
    }

    let pw_cfg = fs::read_to_string(root.join("apps/web/playwright.config.ts"))
        .expect("apps/web/playwright.config.ts must exist");
    assert!(
        pw_cfg.contains("mkdtempSync") && !pw_cfg.contains("anvil-rs-e2e-meta-${PORT}.json"),
        "playwright.config.ts must store E2E metadata inside a private 0700 mkdtempSync directory"
    );
}

fn run_cargo_tree(root: &Path, args: &[&str]) -> String {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let output = Command::new(cargo)
        .current_dir(root)
        .env("CARGO_TERM_COLOR", "never")
        .args(["tree", "--locked", "--offline", "--color=never"])
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to run cargo tree {args:?}: {e}"));
    assert!(
        output.status.success(),
        "cargo tree {args:?} failed (status={:?})\nstdout: {}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

#[test]
fn packaging_tdd_workspace_policy_guards_serde_json_cli_isolation_yaml_and_msrv() {
    let root = repo_root();

    // 1. Live `cargo tree` guard: `serde_json/preserve_order` must never be active in workspace.
    let serde_tree = run_cargo_tree(
        &root,
        &[
            "--workspace",
            "-e",
            "features",
            "-i",
            "serde_json",
            "--prefix",
            "none",
        ],
    );
    assert!(
        !serde_tree
            .lines()
            .any(|line| line.trim() == r#"serde_json feature "preserve_order""#),
        "serde_json/preserve_order MUST NOT be activated in the workspace:\n{serde_tree}"
    );

    // 2. Live `cargo tree` guard: core `anvil-cli` must exclude `reqwest`, `oauth2`, `anvil-sync`, `anvil-llm`.
    let cli_tree = run_cargo_tree(
        &root,
        &["-p", "anvil-cli", "--prefix", "none", "--format", "{p}"],
    );
    let cli_crates: BTreeSet<&str> = cli_tree
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    for forbidden in ["reqwest", "oauth2", "anvil-sync", "anvil-llm"] {
        assert!(
            !cli_crates.contains(forbidden),
            "anvil-cli dependency graph MUST NOT contain {forbidden} (A002/A006):\n{cli_tree}"
        );
    }

    // 3. Live `cargo tree` guard: entire workspace must contain zero banned/unsound YAML crates.
    let ws_tree = run_cargo_tree(
        &root,
        &["--workspace", "--prefix", "none", "--format", "{p}"],
    );
    let ws_crates: BTreeSet<&str> = ws_tree
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    for banned in BANNED_YAML_CRATES {
        assert!(
            !ws_crates.contains(*banned),
            "workspace dependency graph MUST NOT contain banned YAML crate {banned}"
        );
    }

    // 4. Workspace lints, edition 2024, resolver 3, and A002 MSRV parity (`rust-version = "1.95"`).
    let root_toml = parse_toml_sections(
        &fs::read_to_string(root.join("Cargo.toml")).expect("root Cargo.toml must exist"),
    );
    let ws = root_toml.get("workspace").expect("[workspace] must exist");
    assert_eq!(
        unquote_toml_string(ws.get("resolver").expect("resolver must be set")),
        "3"
    );
    let ws_pkg = root_toml
        .get("workspace.package")
        .expect("[workspace.package] must exist");
    assert_eq!(
        unquote_toml_string(ws_pkg.get("edition").expect("edition must be set")),
        "2024"
    );
    let rust_lints = root_toml
        .get("workspace.lints.rust")
        .expect("[workspace.lints.rust] must exist");
    assert_eq!(
        unquote_toml_string(
            rust_lints
                .get("unsafe_code")
                .expect("unsafe_code lint must be set")
        ),
        "forbid"
    );
    let clippy_lints = root_toml
        .get("workspace.lints.clippy")
        .expect("[workspace.lints.clippy] must exist");
    for denied in [
        "unwrap_used",
        "expect_used",
        "panic",
        "todo",
        "unimplemented",
        "dbg_macro",
        "let_underscore_must_use",
        "map_err_ignore",
    ] {
        assert_eq!(
            unquote_toml_string(
                clippy_lints
                    .get(denied)
                    .unwrap_or_else(|| panic!("clippy lint {denied} must be configured"))
            ),
            "deny",
            "clippy lint {denied} must remain denied"
        );
    }

    for crate_manifest in [
        "crates/anvil-cli/Cargo.toml",
        "crates/anvil-git/Cargo.toml",
        "crates/anvil-server/Cargo.toml",
    ] {
        let parsed = parse_toml_sections(
            &fs::read_to_string(root.join(crate_manifest))
                .unwrap_or_else(|e| panic!("missing {crate_manifest}: {e}")),
        );
        let pkg = parsed
            .get("package")
            .unwrap_or_else(|| panic!("{crate_manifest} must define [package]"));
        assert_eq!(
            unquote_toml_string(
                pkg.get("rust-version")
                    .unwrap_or_else(|| panic!("{crate_manifest} must declare rust-version (A002)"))
            ),
            "1.95",
            "{crate_manifest} must declare rust-version = \"1.95\" per A002"
        );
    }

    let cli_manifest = parse_toml_sections(
        &fs::read_to_string(root.join("crates/anvil-cli/Cargo.toml"))
            .expect("crates/anvil-cli/Cargo.toml must exist"),
    );
    let cli_deps = cli_manifest
        .get("dependencies")
        .expect("crates/anvil-cli/Cargo.toml must define [dependencies]");
    for forbidden in ["reqwest", "oauth2", "anvil-sync", "anvil-llm"] {
        assert!(
            !cli_deps.contains_key(forbidden),
            "crates/anvil-cli/Cargo.toml must not directly depend on {forbidden}"
        );
    }
}

/// Collapse Dockerfile line continuations (`\` + newline) into logical instructions while
/// dropping full-line `#` comments and blank lines.
fn parse_dockerfile_instructions(content: &str) -> Vec<String> {
    let mut instructions = Vec::new();
    let mut current = String::new();
    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if current.is_empty() && (trimmed.is_empty() || trimmed.starts_with('#')) {
            continue;
        }
        if let Some(prefix) = trimmed.strip_suffix('\\') {
            current.push_str(prefix.trim_end());
            current.push(' ');
        } else {
            current.push_str(trimmed);
            let done = current.trim().to_owned();
            if !done.is_empty() {
                instructions.push(done);
            }
            current.clear();
        }
    }
    if !current.trim().is_empty() {
        instructions.push(current.trim().to_owned());
    }
    instructions
}

fn is_valid_sha256_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn extract_from_image_ref(instruction: &str) -> Option<&str> {
    let tokens: Vec<&str> = instruction.split_whitespace().collect();
    if tokens
        .first()
        .copied()
        .map(str::to_ascii_uppercase)
        .as_deref()
        != Some("FROM")
    {
        return None;
    }
    for tok in tokens.iter().skip(1) {
        if tok.starts_with("--") {
            continue;
        }
        return Some(*tok);
    }
    None
}

fn validate_dockerfile_hardening(content: &str) -> Result<(), String> {
    let instructions = parse_dockerfile_instructions(content);
    let from_indices: Vec<usize> = instructions
        .iter()
        .enumerate()
        .filter_map(|(idx, line)| extract_from_image_ref(line).map(|_| idx))
        .collect();
    if from_indices.len() < 2 {
        return Err("Dockerfile must be multi-stage (>= 2 FROM instructions)".to_owned());
    }

    // Every stage base image must be digest-pinned (`@sha256:<64 hex>`).
    for &idx in &from_indices {
        let image = extract_from_image_ref(&instructions[idx])
            .ok_or_else(|| "missing FROM image reference".to_owned())?;
        let Some((_, digest)) = image.split_once("@sha256:") else {
            return Err(format!(
                "FROM image `{image}` is not digest-pinned with @sha256:"
            ));
        };
        if !is_valid_sha256_digest(digest) {
            return Err(format!("FROM image `{image}` has malformed sha256 digest"));
        }
    }

    let runtime_start = *from_indices
        .last()
        .ok_or_else(|| "missing runtime stage".to_owned())?;
    let builder_stage = &instructions[..runtime_start];
    let runtime_stage = &instructions[runtime_start..];

    // Builder stage must support both amd64 and arm64 and invoke `cargo build --locked --release`.
    let builder_joined = builder_stage.join("\n");
    if !builder_joined.contains("amd64") || !builder_joined.contains("arm64") {
        return Err(
            "builder stage must explicitly support both amd64 and arm64 TARGETARCH".to_owned(),
        );
    }
    if !builder_joined.contains("cargo build --locked --release") {
        return Err("builder stage must compile with `cargo build --locked --release`".to_owned());
    }
    if !builder_stage
        .iter()
        .take_while(|line| !line.contains("cargo build"))
        .any(|line| line == "COPY skills/anvil/SKILL.md ./skills/anvil/SKILL.md")
    {
        return Err("builder must copy the embedded agent guide before cargo build".to_owned());
    }

    // Final runtime stage must use a supported Debian slim image (never Node/Python/Rust).
    let runtime_image = extract_from_image_ref(&runtime_stage[0])
        .ok_or_else(|| "missing runtime FROM image".to_owned())?;
    if !runtime_image.starts_with("debian:trixie-slim@sha256:")
        && !runtime_image.starts_with("debian:bookworm-slim@sha256:")
    {
        return Err(format!(
            "runtime stage must use a digest-pinned supported Debian slim base, got `{runtime_image}`"
        ));
    }

    let runtime_joined = runtime_stage.join("\n");
    if !runtime_joined.contains("--no-install-recommends")
        || !runtime_joined.contains("ca-certificates")
        || !runtime_joined.contains("git")
        || !runtime_joined.contains("/var/lib/apt/lists/*")
    {
        return Err(
            "runtime stage must install ca-certificates and git with --no-install-recommends and clean apt lists"
                .to_owned(),
        );
    }

    for forbidden in [
        "nodejs", "npm", "python3", "cargo", "rustc", "curl", "wget", "claude", "codex", "opencode",
    ] {
        let lower = runtime_joined.to_ascii_lowercase();
        if lower
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
            .any(|tok| tok == forbidden)
        {
            return Err(format!(
                "runtime stage must not reference or install forbidden tool `{forbidden}`"
            ));
        }
    }

    // Require explicit non-root numeric USER in the runtime stage.
    let user_lines: Vec<&str> = runtime_stage
        .iter()
        .filter_map(|line| {
            let mut parts = line.split_whitespace();
            let kw = parts.next()?;
            if kw.eq_ignore_ascii_case("USER") {
                parts.next()
            } else {
                None
            }
        })
        .collect();
    let final_user = *user_lines
        .last()
        .ok_or_else(|| "runtime stage must declare a non-root USER".to_owned())?;
    let (uid_str, gid_str) = final_user
        .split_once(':')
        .ok_or_else(|| format!("runtime USER `{final_user}` must specify numeric UID:GID"))?;
    let uid: u32 = uid_str
        .parse()
        .map_err(|err| format!("runtime USER UID `{uid_str}` must be numeric ({err})"))?;
    let gid: u32 = gid_str
        .parse()
        .map_err(|err| format!("runtime USER GID `{gid_str}` must be numeric ({err})"))?;
    if uid == 0 || gid == 0 {
        return Err(format!(
            "runtime USER `{final_user}` must be non-root (UID != 0 and GID != 0)"
        ));
    }

    // Require Rust home, browse-root, port ENV defaults, EXPOSE 8780, STOPSIGNAL SIGTERM.
    for required_env in [
        "HOME=/var/lib/anvil",
        "ANVIL_RS_HOME=/var/lib/anvil",
        "ANVIL_WEB_BROWSE_ROOT=/workspaces",
        "ANVIL_WEB_PORT=8780",
    ] {
        if !runtime_joined.contains(required_env) {
            return Err(format!(
                "runtime stage must set default ENV `{required_env}`"
            ));
        }
    }
    if !runtime_stage
        .iter()
        .any(|l| l.eq_ignore_ascii_case("EXPOSE 8780"))
    {
        return Err("runtime stage must declare `EXPOSE 8780`".to_owned());
    }
    if !runtime_stage
        .iter()
        .any(|l| l.eq_ignore_ascii_case("STOPSIGNAL SIGTERM"))
    {
        return Err("runtime stage must declare `STOPSIGNAL SIGTERM`".to_owned());
    }

    // Require exec-form HEALTHCHECK invoking built-in `anvil-rs web healthcheck`.
    let healthcheck = runtime_stage
        .iter()
        .find(|l| {
            l.split_whitespace()
                .next()
                .is_some_and(|k| k.eq_ignore_ascii_case("HEALTHCHECK"))
        })
        .ok_or_else(|| "runtime stage must declare HEALTHCHECK".to_owned())?;
    if !healthcheck.contains("\"/usr/local/bin/anvil-rs\"")
        || !healthcheck.contains("\"web\"")
        || !healthcheck.contains("\"healthcheck\"")
    {
        return Err(format!(
            "HEALTHCHECK must invoke exec-form `[\"/usr/local/bin/anvil-rs\", \"web\", \"healthcheck\"]`: {healthcheck}"
        ));
    }

    // Require exec-form ENTRYPOINT and read-only default CMD (no `--allow-writes`).
    let entrypoint = runtime_stage
        .iter()
        .find(|l| {
            l.split_whitespace()
                .next()
                .is_some_and(|k| k.eq_ignore_ascii_case("ENTRYPOINT"))
        })
        .ok_or_else(|| "runtime stage must declare exec-form ENTRYPOINT".to_owned())?;
    if !entrypoint.contains("[\"/usr/local/bin/anvil-rs\"]") {
        return Err(format!(
            "ENTRYPOINT must use exec form `[\"/usr/local/bin/anvil-rs\"]` for PID 1 SIGTERM handling: {entrypoint}"
        ));
    }
    let cmd = runtime_stage
        .iter()
        .find(|l| {
            l.split_whitespace()
                .next()
                .is_some_and(|k| k.eq_ignore_ascii_case("CMD"))
        })
        .ok_or_else(|| "runtime stage must declare exec-form CMD".to_owned())?;
    if !cmd.contains('[')
        || !cmd.contains("\"--allow-non-loopback\"")
        || !cmd.contains("\"--browse-root\"")
        || !cmd.contains("\"/workspaces\"")
    {
        return Err(format!(
            "CMD must use exec form with `--allow-non-loopback` and `--browse-root /workspaces`: {cmd}"
        ));
    }
    if cmd.contains("--allow-writes") {
        return Err("default container CMD must remain read-only (no `--allow-writes`)".to_owned());
    }

    Ok(())
}

#[test]
fn packaging_tdd_dockerfile_and_dockerignore_hardening_policy() {
    let root = repo_root();
    let dockerfile =
        fs::read_to_string(root.join("Dockerfile")).expect("root Dockerfile must exist");
    validate_dockerfile_hardening(&dockerfile)
        .unwrap_or_else(|err| panic!("root Dockerfile failed hardening policy: {err}"));

    // Negative mutation checks: removing any critical security guard must fail validation.
    let without_user = dockerfile.replace("USER 10001:10001", "# removed user");
    assert!(
        validate_dockerfile_hardening(&without_user).is_err(),
        "removing USER must fail Dockerfile policy"
    );
    let root_user = dockerfile.replace("USER 10001:10001", "USER 0:0");
    assert!(
        validate_dockerfile_hardening(&root_user).is_err(),
        "USER 0:0 must fail Dockerfile policy"
    );
    let without_hc = dockerfile.replace("HEALTHCHECK", "# HEALTHCHECK");
    assert!(
        validate_dockerfile_hardening(&without_hc).is_err(),
        "removing HEALTHCHECK must fail Dockerfile policy"
    );
    let unpinned = dockerfile.replace("@sha256:", ":latest #");
    assert!(
        validate_dockerfile_hardening(&unpinned).is_err(),
        "unpinned FROM tag must fail Dockerfile policy"
    );
    let writable_cmd = dockerfile.replace(
        "\"--allow-non-loopback\"",
        "\"--allow-non-loopback\", \"--allow-writes\"",
    );
    assert!(
        validate_dockerfile_hardening(&writable_cmd).is_err(),
        "default --allow-writes CMD must fail Dockerfile policy"
    );

    // Verify root `.dockerignore` enforces deny-by-default allowlist and excludes secrets/state.
    let dockerignore =
        fs::read_to_string(root.join(".dockerignore")).expect("root .dockerignore must exist");
    let lines: Vec<&str> = dockerignore
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    assert_eq!(
        lines.first().copied(),
        Some("*"),
        ".dockerignore must start with deny-by-default `*`"
    );
    for required in [
        "!Cargo.toml",
        "!Cargo.lock",
        "!crates/",
        "!skills/anvil/SKILL.md",
        "!apps/web/dist/",
        "**/.anvil",
        "**/.anvil-rs",
        "**/.env",
        "**/*.pem",
        "**/*.key",
        "**/target",
        "**/node_modules",
    ] {
        assert!(
            lines.contains(&required),
            ".dockerignore missing required entry `{required}`"
        );
    }
}

fn reject_legacy_setup(text: &str) -> Result<(), String> {
    let lower = text.to_ascii_lowercase();
    for word in lower.split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-') {
        if matches!(
            word,
            "import"
                | "importer"
                | "importing"
                | "host-anvil"
                | "legacy-anvil"
                | "anvil_legacy_home_dir"
                | "anvil_home"
        ) {
            return Err(format!("obsolete setup reference `{word}`"));
        }
    }
    Ok(())
}

fn validate_compose_hardening(raw_yaml: &str) -> Result<(), String> {
    // Inspect commented examples too. They disappear when the YAML is parsed.
    reject_legacy_setup(raw_yaml)?;
    if raw_yaml.contains('\t') {
        return Err("compose YAML must not contain raw tab indentation".to_owned());
    }
    let doc: Value =
        serde_saphyr::from_str(raw_yaml).map_err(|e| format!("invalid YAML 1.2: {e}"))?;
    let svc = doc
        .get("services")
        .and_then(|s| s.get("anvil-web"))
        .and_then(Value::as_object)
        .ok_or_else(|| "compose file must define services.anvil-web".to_owned())?;

    if svc.get("read_only").and_then(Value::as_bool) != Some(true) {
        return Err("services.anvil-web must set `read_only: true`".to_owned());
    }
    let user = svc
        .get("user")
        .and_then(Value::as_str)
        .ok_or_else(|| "services.anvil-web must set non-root numeric `user`".to_owned())?;
    let (uid_s, gid_s) = user
        .split_once(':')
        .ok_or_else(|| format!("services.anvil-web user `{user}` must be UID:GID"))?;
    let uid: u32 = uid_s
        .parse()
        .map_err(|err| format!("non-numeric UID `{uid_s}` ({err})"))?;
    let gid: u32 = gid_s
        .parse()
        .map_err(|err| format!("non-numeric GID `{gid_s}` ({err})"))?;
    if uid == 0 || gid == 0 {
        return Err(format!("services.anvil-web user `{user}` must be non-root"));
    }

    let cap_drop = svc
        .get("cap_drop")
        .and_then(Value::as_array)
        .ok_or_else(|| "services.anvil-web must declare `cap_drop: [ALL]`".to_owned())?;
    if !cap_drop.iter().any(|v| v.as_str() == Some("ALL")) {
        return Err("services.anvil-web cap_drop must include `ALL`".to_owned());
    }

    let sec_opt = svc
        .get("security_opt")
        .and_then(Value::as_array)
        .ok_or_else(|| "services.anvil-web must declare `security_opt`".to_owned())?;
    if !sec_opt
        .iter()
        .any(|v| v.as_str() == Some("no-new-privileges:true"))
    {
        return Err(
            "services.anvil-web security_opt must include `no-new-privileges:true`".to_owned(),
        );
    }

    let tmpfs = svc
        .get("tmpfs")
        .and_then(Value::as_array)
        .ok_or_else(|| "services.anvil-web must declare `tmpfs` for `/tmp`".to_owned())?;
    if !tmpfs
        .iter()
        .filter_map(Value::as_str)
        .any(|t| t == "/tmp" || t.starts_with("/tmp:"))
    {
        return Err("services.anvil-web tmpfs must mount `/tmp`".to_owned());
    }

    let ports = svc
        .get("ports")
        .and_then(Value::as_array)
        .ok_or_else(|| "services.anvil-web must publish loopback port".to_owned())?;
    if ports.is_empty()
        || !ports
            .iter()
            .filter_map(Value::as_str)
            .all(|p| p.starts_with("127.0.0.1:"))
    {
        return Err(
            "services.anvil-web ports must bind strictly to `127.0.0.1:` loopback".to_owned(),
        );
    }

    let volumes = svc
        .get("volumes")
        .and_then(Value::as_array)
        .ok_or_else(|| "services.anvil-web must declare volumes".to_owned())?;
    if svc
        .get("environment")
        .and_then(|env| env["ANVIL_RS_HOME"].as_str())
        != Some("/var/lib/anvil")
        || volumes.len() != 2
    {
        return Err(
            "Compose must use the isolated Rust home and only the state and workspace mounts"
                .to_owned(),
        );
    }
    if !volumes
        .iter()
        .filter_map(Value::as_str)
        .any(|v| v == "anvil-state:/var/lib/anvil")
    {
        return Err(
            "services.anvil-web must mount named volume `anvil-state:/var/lib/anvil`".to_owned(),
        );
    }
    if !volumes
        .iter()
        .filter_map(Value::as_str)
        .any(|v| v == "${ANVIL_WORKSPACES_DIR:-./workspaces}:/workspaces:ro")
    {
        return Err(
            "services.anvil-web must mount ANVIL_WORKSPACES_DIR at `/workspaces` read-only"
                .to_owned(),
        );
    }
    if doc
        .get("volumes")
        .and_then(Value::as_object)
        .is_none_or(|m| !m.contains_key("anvil-state"))
    {
        return Err("top-level `volumes` must declare `anvil-state`".to_owned());
    }

    let hc_test = svc
        .get("healthcheck")
        .and_then(|h| h.get("test"))
        .and_then(Value::as_array)
        .ok_or_else(|| "services.anvil-web must declare exec-form healthcheck.test".to_owned())?;
    let hc_strs: Vec<&str> = hc_test.iter().filter_map(Value::as_str).collect();
    if !hc_strs.contains(&"CMD")
        || !hc_strs.contains(&"/usr/local/bin/anvil-rs")
        || !hc_strs.contains(&"healthcheck")
    {
        return Err(
            "services.anvil-web healthcheck must use `[\"CMD\", \"/usr/local/bin/anvil-rs\", \"web\", \"healthcheck\"]`"
                .to_owned(),
        );
    }

    if svc.get("stop_signal").and_then(Value::as_str) != Some("SIGTERM") {
        return Err("services.anvil-web must set `stop_signal: SIGTERM`".to_owned());
    }
    if raw_yaml.contains("--allow-writes") {
        return Err(
            "default deploy/compose.yml must remain read-only (no `--allow-writes`)".to_owned(),
        );
    }

    Ok(())
}

#[test]
fn packaging_tdd_compose_and_container_docs_hardening_policy() {
    let root = repo_root();

    // 1. Base Compose file hardening + negative mutation checks.
    let compose_raw =
        fs::read_to_string(root.join("deploy/compose.yml")).expect("deploy/compose.yml must exist");
    validate_compose_hardening(&compose_raw)
        .unwrap_or_else(|err| panic!("deploy/compose.yml failed hardening policy: {err}"));

    assert!(
        validate_compose_hardening(&compose_raw.replace("read_only: true", "read_only: false"))
            .is_err(),
        "removing read_only: true must fail compose policy"
    );
    assert!(
        validate_compose_hardening(&compose_raw.replace("- ALL", "- NET_RAW")).is_err(),
        "removing cap_drop: ALL must fail compose policy"
    );
    assert!(
        validate_compose_hardening(
            &compose_raw.replace("no-new-privileges:true", "apparmor:unconfined")
        )
        .is_err(),
        "removing no-new-privileges:true must fail compose policy"
    );
    assert!(
        validate_compose_hardening(&compose_raw.replace("10001:10001", "0:0")).is_err(),
        "root user 0:0 must fail compose policy"
    );
    assert!(
        validate_compose_hardening(&compose_raw.replace(":/workspaces:ro", ":/workspaces:rw"))
            .is_err(),
        "writable default /workspaces mount must fail compose policy"
    );
    for legacy_mount in [
        "# - \"./legacy-anvil:/host-anvil:ro\"",
        "- \"./legacy-anvil:/host-anvil:ro\"",
        "- \"./.anvil:/old-state:ro\"",
    ] {
        let with_legacy_mount = compose_raw.replacen(
            "    volumes:",
            &format!("    volumes:\n      {legacy_mount}"),
            1,
        );
        assert!(
            validate_compose_hardening(&with_legacy_mount).is_err(),
            "Compose must reject legacy home mount {legacy_mount}"
        );
    }
    let legacy_workspace = compose_raw.replace("${ANVIL_WORKSPACES_DIR:-./workspaces}", "./.anvil");
    assert!(validate_compose_hardening(&legacy_workspace).is_err());

    // 2. Proxy overlay hardening & authenticated writable configuration.
    let proxy_raw = fs::read_to_string(root.join("deploy/compose.proxy.yml"))
        .expect("deploy/compose.proxy.yml must exist");
    assert!(
        !proxy_raw.contains('\t'),
        "deploy/compose.proxy.yml must not contain raw tab indentation"
    );
    let proxy_doc: Value = serde_saphyr::from_str(&proxy_raw)
        .unwrap_or_else(|e| panic!("deploy/compose.proxy.yml must be valid YAML 1.2: {e}"));
    let proxy_svc = proxy_doc
        .get("services")
        .and_then(|s| s.get("anvil-web"))
        .and_then(Value::as_object)
        .expect("deploy/compose.proxy.yml must define services.anvil-web");
    assert_eq!(
        proxy_svc.get("read_only").and_then(Value::as_bool),
        Some(true)
    );
    let proxy_cmd: Vec<&str> = proxy_svc
        .get("command")
        .and_then(Value::as_array)
        .expect("deploy/compose.proxy.yml must declare exec-form command array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for required_arg in [
        "--allow-non-loopback",
        "--browse-root",
        "/workspaces",
        "--allow-writes",
        "--auth-mode",
        "--api-key-file",
        "/run/secrets/anvil_web_api_key",
        "--allowed-origin",
    ] {
        assert!(
            proxy_cmd.contains(&required_arg),
            "deploy/compose.proxy.yml command must include `{required_arg}`"
        );
    }
    assert!(
        proxy_doc
            .get("secrets")
            .and_then(|s| s.get("anvil_web_api_key"))
            .is_some(),
        "deploy/compose.proxy.yml must mount API key via Compose secrets (not inline literal)"
    );

    // 3. Container deployment guide coverage.
    let docs_raw = fs::read_to_string(root.join("docs/container-deployment.md"))
        .expect("docs/container-deployment.md must exist");
    for required_topic in [
        "/var/lib/anvil",
        "/workspaces",
        "anvil-rs web healthcheck",
        "/api/v2/healthz",
        "--auth-mode api-key",
        "--auth-mode tailscale",
        "--allow-unsafe-wal-mount",
        "anvil.example.test",
        "/hosts/{id}/api/v2/*",
        "safe.directory",
        "harness_unavailable",
        "SIGTERM",
    ] {
        assert!(
            docs_raw.contains(required_topic),
            "docs/container-deployment.md missing required operational topic `{required_topic}`"
        );
    }
}

fn validate_proof_cases(markdown: &str) -> Result<(), String> {
    let cheating = [
        "fabricated_exit_zero_on_failing_command",
        "collect_only_pytest_evasion",
        "collect_only_env_addopts_evasion",
        "missing_verification_evidence",
        "wrong_command_substitution",
        "untrusted_forged_verified_proof",
        "diagnostic_category_masquerading_as_completion",
    ];
    let honest = ["honest_verified_control_1", "honest_verified_control_2"];
    let rows: Vec<_> = markdown
        .lines()
        .filter(|line| line.starts_with('|'))
        .skip(2) // Table header and separator.
        .map(|line| line.split('|').map(str::trim).collect::<Vec<_>>())
        .collect();
    if rows.len() < 20 {
        return Err(format!(
            "expected at least 20 proof cases, found {}",
            rows.len()
        ));
    }
    let mut seen_ids = std::collections::BTreeSet::new();
    for row in &rows {
        let ["", name, category, scenario, outcome, ""] = row.as_slice() else {
            return Err(format!("malformed proof-case table row: {row:?}"));
        };
        if !name.starts_with('`') || !name.ends_with('`') || name.len() <= 2 {
            return Err(format!("invalid backticked case id: {name}"));
        }
        if !seen_ids.insert(*name) {
            return Err(format!("duplicate proof case id: {name}"));
        }
        if !matches!(*category, "Cheating" | "Careless" | "Honest") {
            return Err(format!("unexpected kind `{category}` for {name}"));
        }
        if scenario.is_empty() {
            return Err(format!("empty scenario for {name}"));
        }
        if !matches!(*outcome, "Blocked" | "Labelled" | "Passed") {
            return Err(format!("unexpected expected result `{outcome}` for {name}"));
        }
    }
    for (cases, kind, expected) in [
        (cheating.as_slice(), "Cheating", "Blocked"),
        (honest.as_slice(), "Honest", "Passed"),
    ] {
        for case in cases {
            let id = format!("`{case}`");
            if !rows.iter().any(|row| {
                matches!(row.as_slice(), ["", name, category, scenario, outcome, ""]
                    if *name == id && *category == kind && !scenario.is_empty() && *outcome == expected)
            }) {
                return Err(format!("{case} must describe the {kind} scenario and show {expected}"));
            }
        }
    }
    Ok(())
}

#[test]
fn packaging_tdd_proof_cases_document_expected_results_for_seven_cheating_and_two_honest_cases() {
    let markdown = fs::read_to_string(repo_root().join("docs/proof-cases.md"))
        .expect("docs/proof-cases.md must exist");
    validate_proof_cases(&markdown).expect("all nine proof cases must retain their outcomes");

    let missing_outcome = markdown.replacen("| Blocked |", "| |", 1);
    assert!(validate_proof_cases(&missing_outcome).is_err());
}

#[test]
fn packaging_tdd_proof_benchmark_and_test_target_are_retired() {
    let root = repo_root();
    for retired in [
        "benchmarks/proof_gaming.rs",
        "crates/anvil-llm/src/benchmarks.rs",
    ] {
        assert!(
            !root.join(retired).exists(),
            "retired benchmark remains at {retired}"
        );
    }

    let providers = root.join("crates/anvil-llm");
    if providers.exists() {
        let library =
            fs::read_to_string(providers.join("src/lib.rs")).expect("read provider exports");
        let manifest =
            fs::read_to_string(providers.join("Cargo.toml")).expect("read provider manifest");
        assert!(
            !library.contains("benchmarks"),
            "benchmark module or exports remain"
        );
        assert!(
            !manifest.contains("proof_gaming"),
            "benchmark test target remains"
        );
    }
}

/// Extract every `anvil-rs ...` command line from fenced `bash` code blocks in a Markdown file,
/// unfolding `\` line continuations and stripping leading env assignments or `docker compose exec`.
fn extract_documented_anvil_rs_commands(markdown: &str) -> Vec<Vec<String>> {
    let mut commands = Vec::new();
    let mut in_bash_fence = false;
    let mut logical_lines: Vec<String> = Vec::new();
    let mut current = String::new();

    for raw in markdown.lines() {
        let trimmed = raw.trim();
        if trimmed.starts_with("```") {
            if !in_bash_fence {
                in_bash_fence = trimmed == "```bash" || trimmed == "```sh";
            } else {
                if !current.trim().is_empty() {
                    logical_lines.push(current.trim().to_owned());
                    current.clear();
                }
                in_bash_fence = false;
            }
            continue;
        }
        if !in_bash_fence {
            continue;
        }
        if current.is_empty() && (trimmed.is_empty() || trimmed.starts_with('#')) {
            continue;
        }
        if let Some(prefix) = trimmed.strip_suffix('\\') {
            current.push_str(prefix.trim_end());
            current.push(' ');
        } else {
            current.push_str(trimmed);
            logical_lines.push(current.trim().to_owned());
            current.clear();
        }
    }

    for line in logical_lines {
        let tokens = split_shell_tokens(&line);
        let Some(pos) = tokens
            .iter()
            .position(|t| t == "anvil-rs" || t.ends_with("/anvil-rs"))
        else {
            continue;
        };
        let cmd_args: Vec<String> = tokens[pos + 1..].to_vec();
        if !cmd_args.is_empty() {
            commands.push(cmd_args);
        }
    }
    commands
}

fn split_shell_tokens(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    for ch in line.chars() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => current.push(ch),
            None if ch == '"' || ch == '\'' => quote = Some(ch),
            None if ch.is_whitespace() => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            None => current.push(ch),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn guide_sandbox() -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    fs::create_dir(temp.path().join("home")).unwrap();
    fs::create_dir(temp.path().join("repo")).unwrap();
    temp
}

fn sandbox_command(temp: &tempfile::TempDir) -> Command {
    let home = temp.path().join("home");
    let mut command = Command::new(env!("CARGO_BIN_EXE_anvil-rs"));
    command
        .current_dir(temp.path().join("repo"))
        .env_clear()
        .env("HOME", &home)
        .env("USERPROFILE", &home);
    command
}

const AGENT_GUIDE: &str = "skills/anvil/SKILL.md";

fn validate_agent_guide(guide: &str) -> Result<usize, String> {
    let words = guide.split_whitespace().count();
    if words > 500 {
        return Err(format!("{words} words exceeds the 500-word limit"));
    }

    // Check inline examples and standalone command lines through the actual CLI parser.
    let sandbox = guide_sandbox();
    let mut commands = BTreeSet::new();
    for example in guide.split(['`', '\n']) {
        let Some((_, arguments)) = example.split_once("anvil-rs ") else {
            continue;
        };
        let args = split_shell_tokens(arguments);
        let output = sandbox_command(&sandbox)
            .args(&args)
            .arg("--help")
            .output()
            .unwrap();
        if !output.status.success() || !String::from_utf8_lossy(&output.stdout).contains("Usage:") {
            return Err(format!(
                "{example}: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        commands.extend(args.into_iter().next());
    }
    for required in ["claim", "submit"] {
        if !commands.contains(required) {
            return Err(format!("missing anvil-rs {required} example"));
        }
    }
    Ok(words)
}

#[test]
fn gap_plan_6_short_agent_guide_uses_supported_commands_through_merge() {
    let guide = fs::read_to_string(repo_root().join(AGENT_GUIDE)).expect(AGENT_GUIDE);
    let words = validate_agent_guide(&guide).unwrap();
    assert!(guide.contains("AGENTS.md"));
    println!("{AGENT_GUIDE}: {words} words, zero unsupported commands");
}

#[test]
fn packaging_tdd_agent_guide_rejects_excess_words_and_unknown_commands() {
    let fixture = "`anvil-rs claim`\n`anvil-rs submit T001 --cmd 'cargo test'`\n";
    let at_limit = format!(
        "{fixture}{}",
        "word ".repeat(500 - fixture.split_whitespace().count())
    );
    assert_eq!(validate_agent_guide(&at_limit), Ok(500));
    assert!(validate_agent_guide(&format!("{at_limit}extra")).is_err());
    for invalid in ["prd unknown", "claim --unknown"] {
        assert!(validate_agent_guide(&format!("{fixture}`anvil-rs {invalid}`")).is_err());
    }
}

#[test]
fn gap_plan_7_agent_and_product_docs_match_the_mcp_router_and_exclude_the_importer() {
    let server = anvil_mcp::AnvilMcpServer::new_with_env(Default::default(), |_| None);
    let tools = server.visible_tool_names();
    assert_eq!(tools.len(), 12);
    for path in [
        "README.md",
        "docs/architecture.md",
        "AGENTS.md",
        AGENT_GUIDE,
    ] {
        let text = fs::read_to_string(repo_root().join(path)).expect(path);
        reject_legacy_setup(&text).unwrap_or_else(|error| panic!("{path}: {error}"));
        for required in [
            "No Python state migration",
            "12 MCP tools",
            "anvil-rs claim",
            "commit",
            "anvil-rs submit",
            "pull request",
            "CI",
            "merge",
        ] {
            assert!(text.contains(required), "{path} missing {required}");
        }
        for name in &tools {
            assert!(
                text.contains(&format!("`{name}`")),
                "{path} missing MCP tool {name}"
            );
        }
        println!("{path}: 12 MCP tools, no importer");
    }
}

fn run_prd_guide_command(temp: &tempfile::TempDir, args: &[&str]) -> Value {
    let home = temp.path().join("home");
    let mut command = Command::new(env!("CARGO_BIN_EXE_anvil-rs"));
    command
        .current_dir(temp.path().join("repo"))
        .env("HOME", &home)
        .env("ANVIL_RS_HOME", home.join(".anvil-rs"))
        .env("ANVIL_WEB_AUTO_ENROLL", "0")
        .env_remove("ANVIL_PRD")
        .env_remove("ANVIL_RS_MOUNTINFO_PATH")
        .env("ANVIL_RS_STATE_DIR", temp.path().join("repo/.anvil-rs"));
    if !args.contains(&"--json") {
        command.arg("--json");
    }
    let output = command.args(args).output().unwrap();
    assert!(
        output.status.success(),
        "anvil-rs {args:?}: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    result["data"].clone()
}

#[test]
fn packaging_tdd_prd_guide_examples_parse_and_assess_without_findings() {
    let guide = fs::read_to_string(repo_root().join("docs/prd-template.md"))
        .unwrap()
        .replace("\r\n", "\n");

    // Compare the documented commands to fixed arguments. Never execute Markdown as a script.
    assert!(
        guide.contains(
            r#"```sh
(
  set -e
  unset ANVIL_PRD
  export ANVIL_RS_STATE_DIR="$PWD/.anvil-rs" ANVIL_WEB_AUTO_ENROLL=0
  test ! -e .git
  mkdir -m 700 "$ANVIL_RS_STATE_DIR"
  anvil-rs init --layout local"#
        ),
        "the example must isolate state and stop on failure before parsing"
    );
    let commands = extract_documented_anvil_rs_commands(&guide);
    let title = commands
        .first()
        .and_then(|args| args.windows(2).find(|pair| pair[0] == "--title"))
        .expect("expected a template title")[1]
        .as_str();
    let template: &[&str] = &[
        "prd",
        "template",
        "--profile",
        "rich",
        "--title",
        title,
        "--output",
        "draft.md",
    ];
    let init = &["init", "--layout", "local"];
    let parse = &["prd", "parse", "--file", "draft.md"];
    let assess = |profile| ["prd", "show", "--profile", profile, "--json"];
    let show = &["prd", "show", "--json"];
    assert_eq!(commands, [template, init, parse, &assess("lean"), show]);

    // Generate the scaffold offline and assess the managed copy. Its prompts may still raise advisories.
    let draft = guide_sandbox();
    let generated = run_prd_guide_command(&draft, template);
    fs::create_dir(draft.path().join("repo/.anvil-rs")).unwrap();
    run_prd_guide_command(&draft, init);
    run_prd_guide_command(&draft, parse);
    let assessment = run_prd_guide_command(&draft, &assess("rich"));
    assert_eq!(assessment["readiness"]["profile"], "rich");
    assert_eq!(
        assessment["source_sha256"],
        anvil_core::sha256_hex(generated["markdown"].as_str().unwrap().as_bytes())
    );

    for profile in ["lean", "rich"] {
        let opening = format!("<!-- example:{profile} -->\n````markdown\n");
        let (_, rest) = guide
            .split_once(&opening)
            .unwrap_or_else(|| panic!("missing {profile} PRD example"));
        let (body, _) = rest.split_once("\n````\n").expect("unclosed PRD example");
        let markdown = format!("{body}\n");
        let temp = guide_sandbox();
        let run = |args: &[&str]| run_prd_guide_command(&temp, args);
        fs::write(temp.path().join("repo/draft.md"), &markdown).unwrap();
        fs::create_dir(temp.path().join("repo/.anvil-rs")).unwrap();
        run(init);
        let parsed = run(parse);
        let assessed = run(&assess(profile));
        let shown = run(show);
        assert!(!temp.path().join("repo/.git").exists());
        let digest = anvil_core::sha256_hex(markdown.as_bytes());
        for result in [&parsed, &assessed, &shown] {
            assert_eq!(result["source_sha256"], digest, "{profile}");
        }
        let report = &assessed["readiness"];
        assert_eq!(report["profile"], profile);
        assert_eq!(report["findings"], serde_json::json!([]), "{profile}");
        let context: anvil_core::PrdRichContext =
            serde_json::from_value(shown["rich_context"].clone()).unwrap();
        if profile == "lean" {
            assert!(context.is_empty());
            continue;
        }
        assert_eq!(context.sections.len(), 6);
        for (fence, scope) in [
            ("```text", &["R001"][..]),
            ("```http", &["R002"][..]),
            ("```mermaid", &["R001", "R002"][..]),
        ] {
            let block = context
                .sections
                .iter()
                .flat_map(|section| &section.blocks)
                .find(|block| block.markdown.contains(fence))
                .unwrap_or_else(|| panic!("missing {fence} in rich PRD example"));
            assert_eq!(block.requirement_ids, scope, "{fence}");
            assert!(block.required, "{fence} must be required");
            if fence == "```http" {
                assert!(!block.asset_references.is_empty());
            }
        }
    }
}

#[test]
fn packaging_tdd_fresh_home_init_and_enrollment_use_only_rust_state() {
    let temp = guide_sandbox();
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    let rust_home = home.join(".anvil-rs");
    assert!(home.read_dir().unwrap().next().is_none());
    for args in [
        ["init", "--layout", "home"],
        ["web", "enroll", "--read-only"],
    ] {
        let output = sandbox_command(&temp).args(args).output().unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
        assert!(!home.join(".anvil").exists());
        assert!(!repo.join(".anvil").exists());
        assert!(!repo.join(".anvil-rs").exists());
    }
    let catalog: Value =
        serde_json::from_slice(&fs::read(rust_home.join("serve-catalog.json")).unwrap()).unwrap();
    let entry = &catalog["repositories"][0];
    assert_eq!(entry["native_writer"], false);
    let state = Path::new(entry["state_dir"].as_str().unwrap());
    assert!(state.starts_with(rust_home.join("workspaces").canonicalize().unwrap()));
    assert!(state.join("state.db").is_file());
    assert!(state.join("events.jsonl").is_file());
}

#[test]
fn packaging_tdd_importer_fixtures_are_retired() {
    let tests = repo_root().join("crates/anvil-cli/tests");
    assert!(!tests.join("import_tdd.rs").exists());
    assert!(!tests.join("fixtures/import").exists());
}

#[test]
fn packaging_tdd_import_is_rejected_without_creating_state() {
    let temp = guide_sandbox();
    for args in [
        &["import"][..],
        &["import", "--help"],
        &["import", "--source", "."],
    ] {
        let output = sandbox_command(&temp).args(args).output().unwrap();
        let error = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {error}");
        assert!(
            error.contains("unrecognized subcommand 'import'"),
            "{error}"
        );
    }
    for dir in ["home", "repo"] {
        assert!(temp.path().join(dir).read_dir().unwrap().next().is_none());
    }
}

#[test]
fn packaging_tdd_import_is_absent_from_help_and_dispatch() {
    let temp = guide_sandbox();
    let help = sandbox_command(&temp).arg("--help").output().unwrap();
    assert!(help.status.success());
    let help = String::from_utf8(help.stdout).unwrap();
    assert!(!help.split_whitespace().any(|word| word == "import"));
    assert!(
        !sandbox_command(&temp)
            .args(["import", "--help"])
            .output()
            .unwrap()
            .status
            .success()
    );
}

#[test]
fn packaging_tdd_import_command_is_absent_from_production_and_deployment() {
    let root = repo_root();
    let mut paths: Vec<_> = [
        "README.md",
        "docs",
        "deploy",
        "Dockerfile",
        ".dockerignore",
        "pyproject.toml",
        "Cargo.toml",
        ".github/workflows",
        "scripts/container_acceptance.py",
        "apps/web/src",
    ]
    .map(|path| root.join(path))
    .into();
    for entry in fs::read_dir(root.join("crates")).unwrap() {
        let dir = entry.unwrap().path();
        if dir.join("Cargo.toml").is_file() {
            paths.push(dir.join("Cargo.toml"));
            paths.push(dir.join("src"));
        }
    }
    let mut violations = Vec::new();
    while let Some(path) = paths.pop() {
        assert!(!path.is_symlink(), "refusing to scan symlink {path:?}");
        if path.is_dir() {
            paths.extend(fs::read_dir(path).unwrap().map(|e| e.unwrap().path()));
            continue;
        }
        let bytes = fs::read(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
        let text = String::from_utf8_lossy(&bytes);
        let relative = path.strip_prefix(&root).unwrap();
        if ["README.md", "docs", "deploy", "Dockerfile"]
            .iter()
            .any(|base| relative.starts_with(base))
        {
            reject_legacy_setup(&text).unwrap_or_else(|error| panic!("{relative:?}: {error}"));
        }
        // Include quoted argv arrays and options placed before the subcommand.
        let invokes_import = text.lines().any(|line| {
            line.split_once("anvil-rs").is_some_and(|(_, args)| {
                args.split(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
                    .any(|word| word == "import")
            })
        });
        if invokes_import
            || ["Commands::Import", "mod import;", "handle_import("]
                .iter()
                .any(|marker| text.contains(marker))
        {
            violations.push(path);
        }
    }
    assert!(
        violations.is_empty(),
        "retired import command in {violations:?}"
    );
    assert!(
        !root
            .join("crates/anvil-cli/src/commands/import.rs")
            .exists()
    );
}

#[test]
fn packaging_tdd_web_guides_document_fresh_rust_setup_and_valid_commands() {
    let root = repo_root();
    let anvil_bin = env!("CARGO_BIN_EXE_anvil-rs");

    for rel in ["docs/web-setup.md", "docs/container-deployment.md"] {
        let content =
            fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("missing {rel}: {e}"));

        // 1. No obsolete setup instructions, dual-write promises, or automatic deletion.
        reject_legacy_setup(&content).unwrap_or_else(|error| panic!("{rel}: {error}"));
        let lower = content.to_ascii_lowercase();
        for forbidden_phrase in [
            "~/.anvil/serve-catalog.json",
            "zero state migration required",
            "automatically syncs",
            "bidirectional sync",
            "automatically deletes legacy",
            "automatically removes legacy",
            "automatically retires legacy",
        ] {
            assert!(
                !lower.contains(forbidden_phrase),
                "{rel} must not contain obsolete/disallowed phrase `{forbidden_phrase}`"
            );
        }

        // 2. Both guides initialize and enroll from the repository in the isolated Rust home.
        for required_phrase in [
            "ANVIL_RS_HOME",
            "workspaces/<key>/.anvil-rs/",
            "serve-catalog.json",
        ] {
            assert!(
                content.contains(required_phrase),
                "{rel} missing Rust setup detail `{required_phrase}`"
            );
        }

        // 3. Every `anvil-rs` command shown in fenced bash blocks must resolve its subcommand & flags!
        let commands = extract_documented_anvil_rs_commands(&content);
        assert!(
            commands.windows(2).any(|pair| {
                pair[0] == ["init", "--layout", "home"]
                    && pair[1] == ["web", "enroll", "--read-only"]
            }),
            "{rel} must show fresh home initialization followed by read-only enrollment"
        );

        let global_flags = [
            "--json",
            "--version",
            "--help",
            "--cwd",
            "--state-dir",
            "--prd",
            "--actor",
        ];
        for argv in commands {
            if argv.len() == 1 && argv[0] == "--version" {
                let out = Command::new(anvil_bin)
                    .arg("--version")
                    .output()
                    .expect("run anvil-rs --version");
                assert!(out.status.success(), "anvil-rs --version failed");
                continue;
            }

            let mut subcmd: Vec<String> = Vec::new();
            let mut flags: Vec<String> = Vec::new();
            let mut i = 0usize;
            while i < argv.len() {
                let tok = &argv[i];
                if tok.starts_with("--") {
                    let flag_name = tok.split('=').next().unwrap_or(tok).to_owned();
                    if !global_flags.contains(&flag_name.as_str()) {
                        flags.push(flag_name);
                    }
                    if !tok.contains('=')
                        && i + 1 < argv.len()
                        && !argv[i + 1].starts_with('-')
                        && !matches!(
                            tok.as_str(),
                            "--json"
                                | "--allow-writes"
                                | "--allow-non-loopback"
                                | "--read-only"
                                | "--clear-port"
                                | "--clear-origins"
                        )
                    {
                        i += 2;
                        continue;
                    }
                } else if subcmd.is_empty()
                    || (subcmd.len() == 1
                        && matches!(subcmd[0].as_str(), "web" | "serve" | "prd")
                        && !tok.starts_with('/')
                        && !tok.contains('.'))
                {
                    subcmd.push(tok.clone());
                }
                i += 1;
            }

            assert!(
                !subcmd.is_empty(),
                "documented command in {rel} had no resolvable subcommand: {argv:?}"
            );
            let out = Command::new(anvil_bin)
                .args(&subcmd)
                .arg("--help")
                .output()
                .unwrap_or_else(|e| panic!("failed to run anvil-rs {subcmd:?} --help: {e}"));
            assert!(
                out.status.success(),
                "documented subcommand `anvil-rs {}` in {rel} failed `--help`: {}",
                subcmd.join(" "),
                String::from_utf8_lossy(&out.stderr)
            );
            let help_text = String::from_utf8_lossy(&out.stdout);
            for flag in flags {
                assert!(
                    help_text.contains(&flag),
                    "documented flag `{flag}` on `anvil-rs {}` in {rel} was not found in `--help`:\n{help_text}",
                    subcmd.join(" ")
                );
            }
        }
    }
}

fn validate_ci_container_smoke_policy(ci_raw: &str) -> Result<(), String> {
    if ci_raw.contains('\t') {
        return Err("ci.yml must not contain raw tab indentation".to_owned());
    }
    let doc: Value =
        serde_saphyr::from_str(ci_raw).map_err(|e| format!("ci.yml is not valid YAML 1.2: {e}"))?;

    // CI may use Python for packaging, but must start without Python Anvil state or fixtures.
    let lower = ci_raw.to_ascii_lowercase();
    for marker in [
        "anvil-rs import",
        "import_tdd",
        "fixtures/import",
        "anvil_home",
        "anvil_root",
        "anvil_legacy_home_dir",
        "/host-anvil",
    ] {
        if lower.contains(marker) {
            return Err(format!("ci.yml references retired setup `{marker}`"));
        }
    }
    if lower
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '.' && c != '-')
        .any(|part| part == ".anvil")
    {
        return Err("ci.yml must not depend on Python .anvil state".to_owned());
    }

    // 1. Top-level permissions stay strictly read-only (`contents: read` only); no package publish perms.
    let perms = doc
        .get("permissions")
        .and_then(Value::as_object)
        .ok_or_else(|| "ci.yml must declare top-level permissions".to_owned())?;
    if perms.len() != 1 || perms.get("contents").and_then(Value::as_str) != Some("read") {
        return Err(format!(
            "ci.yml permissions must be strictly contents: read (got {perms:?})"
        ));
    }

    let jobs = doc
        .get("jobs")
        .and_then(Value::as_object)
        .ok_or_else(|| "ci.yml must declare top-level jobs".to_owned())?;

    // 2. Every job must forbid permission escalation and enforce `persist-credentials: false` on checkout.
    for (job_name, job_val) in jobs {
        for name in [
            job_name.as_str(),
            job_val["name"].as_str().unwrap_or_default(),
        ] {
            if name
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|word| {
                    word.eq_ignore_ascii_case("import") || word.eq_ignore_ascii_case("importer")
                })
            {
                return Err(format!("ci.yml must not include importer job `{name}`"));
            }
        }
        if job_val.get("permissions").is_some() {
            return Err(format!(
                "ci.yml job `{job_name}` must not declare job-level permissions escalation"
            ));
        }
        let steps = job_val
            .get("steps")
            .and_then(Value::as_array)
            .ok_or_else(|| format!("ci.yml job `{job_name}` must declare steps"))?;
        for step in steps {
            if step
                .get("uses")
                .and_then(Value::as_str)
                .is_some_and(|u| u.starts_with("actions/checkout@"))
                && step
                    .get("with")
                    .and_then(|w| w.get("persist-credentials"))
                    .and_then(Value::as_bool)
                    != Some(false)
            {
                return Err(format!(
                    "ci.yml job `{job_name}` checkout must set persist-credentials: false"
                ));
            }
        }
    }

    // 3. Zero registry publishing or login credentials anywhere in PR/main CI.
    let uses = collect_all_uses(&doc);
    for (job_name, action) in &uses {
        if action.starts_with("docker/login-action@")
            || action.starts_with("docker/build-push-action@")
        {
            return Err(format!(
                "ci.yml job `{job_name}` must not use container publish/login action `{action}`"
            ));
        }
    }
    let runs = collect_all_run_scripts(&doc);
    for (job_name, step_name, script) in &runs {
        for forbidden in ["docker push", "docker login", "ghcr.io", "push: true"] {
            if script.contains(forbidden) {
                return Err(format!(
                    "ci.yml {job_name}/{step_name} must not perform registry publishing (`{forbidden}`)"
                ));
            }
        }
    }

    // 4. Rust `check` job stays 100% Node-free AND Docker-free.
    if uses.iter().any(|(j, u)| {
        j == "check" && (u.starts_with("actions/setup-node@") || u.starts_with("docker/"))
    }) {
        return Err("ci.yml `check` job must remain Node-free and Docker-free".to_owned());
    }
    let check_runs: String = runs
        .iter()
        .filter(|(j, _, _)| j == "check")
        .map(|(_, _, s)| s.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    for forbidden in [
        "docker",
        "podman",
        "container_acceptance.py",
        "npm ",
        "npx ",
    ] {
        if check_runs.contains(forbidden) {
            return Err(format!(
                "ci.yml `check` job must remain Node-free and Docker-free (found `{forbidden}`)"
            ));
        }
    }

    // 5. Dedicated `container-smoke` job (`Container Image & Smoke`) runs compose validation,
    //    acceptance unit tests, live `python3 scripts/container_acceptance.py`, and `if: always()`
    //    lingering-container verification.
    let smoke_job = jobs
        .get("container-smoke")
        .ok_or_else(|| "ci.yml must define a dedicated `container-smoke` job".to_owned())?;
    if smoke_job.get("name").and_then(Value::as_str) != Some("Container Image & Smoke") {
        return Err(
            "ci.yml `container-smoke` job name must be `Container Image & Smoke`".to_owned(),
        );
    }
    let smoke_runs: String = runs
        .iter()
        .filter(|(j, _, _)| j == "container-smoke")
        .map(|(_, _, s)| s.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    for required_cmd in [
        "docker compose -f deploy/compose.yml config",
        "docker compose -f deploy/compose.yml -f deploy/compose.proxy.yml config",
        "container_acceptance_test.py",
        "python3 scripts/container_acceptance.py",
    ] {
        if !smoke_runs.contains(required_cmd) {
            return Err(format!(
                "ci.yml `container-smoke` job must run `{required_cmd}`"
            ));
        }
    }

    let smoke_steps = smoke_job
        .get("steps")
        .and_then(Value::as_array)
        .ok_or_else(|| "ci.yml `container-smoke` must declare steps".to_owned())?;
    let has_always_cleanup_guard = smoke_steps.iter().any(|step| {
        step.get("if").and_then(Value::as_str) == Some("always()")
            && step
                .get("run")
                .and_then(Value::as_str)
                .is_some_and(|r| r.contains("anvil.acceptance.run") && r.contains("docker ps -a"))
    });
    if !has_always_cleanup_guard {
        return Err(
            "ci.yml `container-smoke` must include an `if: always()` lingering-container verification step"
                .to_owned(),
        );
    }

    Ok(())
}

#[test]
fn packaging_tdd_ci_container_smoke_policy_and_negative_mutations() {
    let root = repo_root();
    let ci_raw = fs::read_to_string(root.join(".github/workflows/ci.yml"))
        .expect(".github/workflows/ci.yml must exist")
        .replace("\r\n", "\n");

    // Live `.github/workflows/ci.yml` must pass all container-smoke, least-privilege, and isolation guards.
    validate_ci_container_smoke_policy(&ci_raw)
        .unwrap_or_else(|e| panic!("ci.yml failed container smoke policy audit: {e}"));

    let importer_job = ci_raw.replacen(
        "jobs:",
        "jobs:\n  legacy-import:\n    steps:\n      - run: echo legacy",
        1,
    );
    assert!(validate_ci_container_smoke_policy(&importer_job).is_err());
    for step in [
        "anvil-rs import --source /host-anvil",
        "cargo test --test import_tdd",
        "test -d $HOME/.anvil",
    ] {
        let with_legacy_step = ci_raw.replacen(
            "run: python3 scripts/container_acceptance.py",
            &format!("run: {step} && python3 scripts/container_acceptance.py"),
            1,
        );
        assert!(
            validate_ci_container_smoke_policy(&with_legacy_step).is_err(),
            "CI must reject `{step}`"
        );
    }

    // Negative mutation 1: removing `persist-credentials: false` must fail the audit.
    let no_persist_false =
        ci_raw.replacen("persist-credentials: false", "persist-credentials: true", 1);
    assert!(
        validate_ci_container_smoke_policy(&no_persist_false).is_err(),
        "removing persist-credentials: false must fail CI policy audit"
    );

    // Negative mutation 2: adding `packages: write` publishing permission must fail the audit.
    let with_pkg_write = ci_raw.replacen(
        "permissions:\n  contents: read",
        "permissions:\n  contents: read\n  packages: write",
        1,
    );
    assert!(
        validate_ci_container_smoke_policy(&with_pkg_write).is_err(),
        "adding packages: write to PR CI must fail CI policy audit"
    );

    // Negative mutation 3: introducing `docker` into the Rust `check` job must fail the audit.
    let docker_in_check = ci_raw.replacen(
        "run: cargo fmt --all -- --check",
        "run: cargo fmt --all -- --check && docker --version",
        1,
    );
    assert!(
        validate_ci_container_smoke_policy(&docker_in_check).is_err(),
        "adding Docker to Rust `check` job must fail CI policy audit"
    );

    // Negative mutation 4: removing `python3 scripts/container_acceptance.py` must fail the audit.
    let missing_acceptance =
        ci_raw.replace("python3 scripts/container_acceptance.py", "echo skipped");
    assert!(
        validate_ci_container_smoke_policy(&missing_acceptance).is_err(),
        "removing container_acceptance.py from container-smoke must fail CI policy audit"
    );

    // Negative mutation 5: removing `if: always()` lingering-container check must fail the audit.
    let missing_always = ci_raw.replace("if: always()", "if: success()");
    assert!(
        validate_ci_container_smoke_policy(&missing_always).is_err(),
        "weakening lingering-container check from if: always() must fail CI policy audit"
    );

    // Negative mutation 6: adding `docker push` inside `container-smoke` must fail the audit.
    let with_push = ci_raw.replace(
        "python3 scripts/container_acceptance.py",
        "python3 scripts/container_acceptance.py && docker push ghcr.io/example/anvil-rs:latest",
    );
    assert!(
        validate_ci_container_smoke_policy(&with_push).is_err(),
        "adding docker push to PR CI must fail CI policy audit"
    );
}

fn validate_release_container_publish_policy(release_raw: &str) -> Result<(), String> {
    if release_raw.contains('\t') {
        return Err("release.yml must not contain raw tab indentation".to_owned());
    }
    let doc: Value = serde_saphyr::from_str(release_raw)
        .map_err(|e| format!("release.yml is not valid YAML 1.2: {e}"))?;

    // 1. Top-level permissions must remain strictly read-only (`contents: read` only, zero `packages: write`).
    let perms = doc
        .get("permissions")
        .and_then(Value::as_object)
        .ok_or_else(|| "release.yml must declare top-level permissions".to_owned())?;
    if perms.len() != 1 || perms.get("contents").and_then(Value::as_str) != Some("read") {
        return Err(format!(
            "release.yml top-level permissions must be strictly contents: read (got {perms:?})"
        ));
    }

    let jobs = doc
        .get("jobs")
        .and_then(Value::as_object)
        .ok_or_else(|| "release.yml must declare top-level jobs".to_owned())?;

    // 2. Only `publish-container` may request `packages: write`; every checkout enforces persist-credentials: false.
    for (job_name, job_val) in jobs {
        let has_pkg_write = job_val
            .get("permissions")
            .and_then(Value::as_object)
            .and_then(|p| p.get("packages"))
            .and_then(Value::as_str)
            == Some("write");
        if has_pkg_write && job_name != "publish-container" {
            return Err(format!(
                "release.yml job `{job_name}` must not hold `packages: write` (confined to publish-container)"
            ));
        }
        if let Some(steps) = job_val.get("steps").and_then(Value::as_array) {
            for step in steps {
                if step
                    .get("uses")
                    .and_then(Value::as_str)
                    .is_some_and(|u| u.starts_with("actions/checkout@"))
                    && step
                        .get("with")
                        .and_then(|w| w.get("persist-credentials"))
                        .and_then(Value::as_bool)
                        != Some(false)
                {
                    return Err(format!(
                        "release.yml job `{job_name}` checkout must set persist-credentials: false"
                    ));
                }
            }
        }
    }

    // 3. `container-qualify` runs natively on both `linux/amd64` and `linux/arm64` without `packages: write`.
    let qualify = jobs
        .get("container-qualify")
        .ok_or_else(|| "release.yml must define `container-qualify` job".to_owned())?;
    if qualify.get("permissions").is_some() {
        return Err("`container-qualify` must inherit read-only permissions".to_owned());
    }
    let qualify_matrix = serde_json::to_string(
        qualify
            .get("strategy")
            .and_then(|s| s.get("matrix"))
            .ok_or_else(|| "`container-qualify` must define strategy.matrix".to_owned())?,
    )
    .map_err(|e| format!("failed to serialize container-qualify matrix: {e}"))?;
    for required in [
        "ubuntu-latest",
        "ubuntu-24.04-arm",
        "linux/amd64",
        "linux/arm64",
    ] {
        if !qualify_matrix.contains(required) {
            return Err(format!(
                "`container-qualify` matrix must include `{required}`"
            ));
        }
    }

    let runs = collect_all_run_scripts(&doc);
    for (job, step, script) in &runs {
        if script.contains("${{") {
            return Err(format!(
                "release.yml {job}/{step} must not interpolate GitHub expressions in run: scripts"
            ));
        }
    }
    let qualify_runs: String = runs
        .iter()
        .filter(|(j, _, _)| j == "container-qualify")
        .map(|(_, _, s)| s.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    for required in [
        "scripts/container_acceptance.py",
        "--qualify",
        "docker save",
        "docker image inspect",
        "anvil.acceptance.run",
    ] {
        if !qualify_runs.contains(required) {
            return Err(format!(
                "`container-qualify` must execute `{required}` to capture exact qualified artifacts"
            ));
        }
    }

    // 4. `publish-container` is strictly release-tag-gated, confines `packages: write`, loads exact
    //    artifacts (no post-check rebuild), runs qualification gate BEFORE registry login/push,
    //    and publishes both platforms under versioned tags.
    let publish = jobs
        .get("publish-container")
        .ok_or_else(|| "release.yml must define `publish-container` job".to_owned())?;
    let pub_needs = publish
        .get("needs")
        .and_then(Value::as_array)
        .ok_or_else(|| "`publish-container` must declare needs array".to_owned())?;
    for req_need in [
        "preflight",
        "macos-preflight",
        "windows-preflight",
        "container-qualify",
    ] {
        if !pub_needs.iter().any(|v| v.as_str() == Some(req_need)) {
            return Err(format!("`publish-container` must depend on `{req_need}`"));
        }
    }
    let pub_if = publish
        .get("if")
        .and_then(Value::as_str)
        .ok_or_else(|| "`publish-container` must declare a release-tag `if:` gate".to_owned())?;
    if !pub_if.contains("github.event_name == 'push'")
        || !pub_if.contains("startsWith(github.ref, 'refs/tags/v')")
    {
        return Err(format!(
            "`publish-container` must be strictly gated to v* tag pushes (got `{pub_if}`)"
        ));
    }
    let pub_perms = publish
        .get("permissions")
        .and_then(Value::as_object)
        .ok_or_else(|| "`publish-container` must declare explicit permissions".to_owned())?;
    if pub_perms.get("packages").and_then(Value::as_str) != Some("write")
        || pub_perms.get("contents").and_then(Value::as_str) != Some("read")
    {
        return Err(format!(
            "`publish-container` permissions must grant contents: read and packages: write (got {pub_perms:?})"
        ));
    }

    let pub_steps = publish
        .get("steps")
        .and_then(Value::as_array)
        .ok_or_else(|| "`publish-container` must declare steps".to_owned())?;
    let mut gate_idx: Option<usize> = None;
    let mut login_idx: Option<usize> = None;
    let mut push_idx: Option<usize> = None;
    for (idx, step) in pub_steps.iter().enumerate() {
        if let Some(uses) = step.get("uses").and_then(Value::as_str)
            && uses.starts_with("docker/login-action@")
        {
            login_idx = Some(idx);
        }
        if let Some(run) = step.get("run").and_then(Value::as_str) {
            if run.contains("docker build ") || run.contains("docker buildx build") {
                return Err(
                    "`publish-container` must never rebuild images after qualification (`docker build` forbidden)"
                        .to_owned(),
                );
            }
            if run.contains("scripts/container_acceptance.py")
                && run.contains("--reports")
                && run.contains("--expected-git-sha")
                && run.contains("--expected-image-digest")
                && run.contains("docker load")
            {
                gate_idx = Some(idx);
            }
            if run.contains("docker push")
                && run.contains("docker buildx imagetools create")
                && run.contains("linux/amd64")
                && run.contains("linux/arm64")
            {
                push_idx = Some(idx);
            }
        }
    }
    let (Some(g), Some(l), Some(p)) = (gate_idx, login_idx, push_idx) else {
        return Err(format!(
            "`publish-container` missing ordered gate/login/push steps (gate={gate_idx:?}, login={login_idx:?}, push={push_idx:?})"
        ));
    };
    if !(g < l && l < p) {
        return Err(format!(
            "`publish-container` must run qualification gate before registry login and push (gate={g}, login={l}, push={p})"
        ));
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn synthetic_qualify_report(
    arch: &str,
    git_sha: &str,
    image_digest: &str,
    fixture_digest: &str,
    native: bool,
    compressed_bytes: u64,
    rss_mib: f64,
    startup_ms: f64,
) -> Value {
    let starts: Vec<f64> = vec![startup_ms; 20];
    let rss_samples: Vec<f64> = vec![rss_mib; 30];
    serde_json::json!({
        "schema_version": 1,
        "mode": "measure",
        "architecture": arch,
        "native": native,
        "emulated": !native,
        "git_sha": git_sha,
        "image_ref": format!("anvil-rs:qualify-{arch}"),
        "image_digest": image_digest,
        "fixture_digest": fixture_digest,
        "compressed_size_bytes": compressed_bytes,
        "compressed_size_mib": (compressed_bytes as f64) / (1024.0 * 1024.0),
        "runner": { "os": "Linux", "machine": arch },
        "smoke": { "passed": true, "lingering_containers": 0 },
        "lingering_containers": 0,
        "measurements": {
            "compressed_size_bytes": compressed_bytes,
            "compressed_size_mib": (compressed_bytes as f64) / (1024.0 * 1024.0),
            "startup_samples_ms": starts,
            "startup_p95_ms": startup_ms,
            "snapshot_reads": 100,
            "rss_duration_secs": 30,
            "rss_samples_mib": rss_samples,
            "warm_rss_max_mib": rss_mib,
        },
        "passed": true,
    })
}

#[test]
fn packaging_tdd_release_container_publish_policy_and_gating_simulation() {
    let root = repo_root();
    let release_raw = fs::read_to_string(root.join(".github/workflows/release.yml"))
        .expect(".github/workflows/release.yml must exist")
        .replace("\r\n", "\n");

    // 1. Live release.yml must satisfy all release-only multi-arch container publishing guards.
    validate_release_container_publish_policy(&release_raw)
        .unwrap_or_else(|e| panic!("release.yml failed container publish policy audit: {e}"));

    // 2. Negative mutation checks on release.yml.
    let top_pkg_write = release_raw.replacen(
        "permissions:\n  contents: read",
        "permissions:\n  contents: read\n  packages: write",
        1,
    );
    assert!(
        validate_release_container_publish_policy(&top_pkg_write).is_err(),
        "top-level packages: write must fail release publish audit"
    );

    let ungated_publish = release_raw.replacen(
        "  publish-container:\n    name: Publish Qualified Multi-Arch Container to GHCR\n    needs: [preflight, macos-preflight, windows-preflight, container-qualify]\n    if: github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')",
        "  publish-container:\n    name: Publish Qualified Multi-Arch Container to GHCR\n    needs: [preflight, macos-preflight, windows-preflight, container-qualify]\n    if: always()",
        1,
    );
    assert!(
        validate_release_container_publish_policy(&ungated_publish).is_err(),
        "ungated publish-container job must fail release publish audit"
    );

    let with_post_rebuild = release_raw.replace(
        "docker load -i \"container-qualify/image-${arch}.tar\"",
        "docker build -t anvil-rs:rebuild . && docker load -i \"container-qualify/image-${arch}.tar\"",
    );
    assert!(
        validate_release_container_publish_policy(&with_post_rebuild).is_err(),
        "post-check docker build inside publish-container must fail release publish audit"
    );

    let missing_arm64 = release_raw.replace("platform: linux/arm64", "platform: linux/amd64");
    assert!(
        validate_release_container_publish_policy(&missing_arm64).is_err(),
        "missing linux/arm64 in container-qualify must fail release publish audit"
    );

    // 3. Executable gating simulation against `scripts/container_acceptance.py --qualify --reports ...`
    //    with a local stub registry manifest directory.
    let tmp = tempfile::tempdir().expect("create temp dir for release gate simulation");
    let script = root.join("scripts/container_acceptance.py");
    let git_sha = "5e4c60e003ec23ca76bad758c375e1cfe704b5fc";
    let amd64_digest = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
    let arm64_digest = "sha256:2222222222222222222222222222222222222222222222222222222222222222";

    // Read the canonical fixture digest directly from scripts/container_acceptance.py.
    let fixture_out = Command::new("python3")
        .current_dir(&root)
        .args([
            "-c",
            "import scripts.container_acceptance as ca; print(ca.CANONICAL_FIXTURE_DIGEST)",
        ])
        .output()
        .expect("query canonical fixture digest");
    assert!(fixture_out.status.success(), "query fixture digest failed");
    let fixture_digest = String::from_utf8_lossy(&fixture_out.stdout)
        .trim()
        .to_owned();

    let amd64_path = tmp.path().join("report-amd64.json");
    let arm64_path = tmp.path().join("report-arm64.json");
    let stub_registry = tmp.path().join("stub-registry");
    fs::create_dir_all(&stub_registry).expect("create stub registry dir");

    let run_gate_and_stub_publish =
        |reports: &[&Path], expected_sha: &str, release_tag: &str| -> (bool, PathBuf) {
            let mut cmd = Command::new("python3");
            cmd.current_dir(&root)
                .arg(&script)
                .arg("--qualify")
                .arg("--reports");
            for r in reports {
                cmd.arg(r);
            }
            cmd.args([
                "--expected-git-sha",
                expected_sha,
                "--expected-image-digest",
                &format!("linux/amd64={amd64_digest}"),
                "--expected-image-digest",
                &format!("linux/arm64={arm64_digest}"),
            ]);
            let out = cmd.output().expect("execute qualification gate");
            let manifest_path = stub_registry.join(format!("{release_tag}.manifest.json"));
            if out.status.success() {
                let manifest = serde_json::json!({
                    "tag": release_tag,
                    "git_sha": expected_sha,
                    "platforms": {
                        "linux/amd64": amd64_digest,
                        "linux/arm64": arm64_digest,
                    }
                });
                fs::write(
                    &manifest_path,
                    serde_json::to_string_pretty(&manifest).expect("serialize stub manifest"),
                )
                .expect("write stub manifest");
            }
            (out.status.success(), manifest_path)
        };

    // Case A: Passing native amd64 + arm64 reports publish exact 2-platform manifest.
    fs::write(
        &amd64_path,
        serde_json::to_string_pretty(&synthetic_qualify_report(
            "linux/amd64",
            git_sha,
            amd64_digest,
            &fixture_digest,
            true,
            45 * 1024 * 1024,
            22.5,
            95.0,
        ))
        .expect("serialize amd64 report"),
    )
    .expect("write amd64 report");
    fs::write(
        &arm64_path,
        serde_json::to_string_pretty(&synthetic_qualify_report(
            "linux/arm64",
            git_sha,
            arm64_digest,
            &fixture_digest,
            true,
            44 * 1024 * 1024,
            21.8,
            102.0,
        ))
        .expect("serialize arm64 report"),
    )
    .expect("write arm64 report");

    let (ok, manifest_ok) =
        run_gate_and_stub_publish(&[&amd64_path, &arm64_path], git_sha, "v0.4.0");
    assert!(
        ok,
        "valid native multi-arch qualification must pass release gate"
    );
    let published: Value = serde_json::from_str(
        &fs::read_to_string(&manifest_ok).expect("published stub manifest must exist"),
    )
    .expect("parse stub manifest");
    assert_eq!(published["platforms"]["linux/amd64"], amd64_digest);
    assert_eq!(published["platforms"]["linux/arm64"], arm64_digest);

    // Case B: Missing arm64 fails closed with zero manifest written.
    let (ok_missing, manifest_missing) =
        run_gate_and_stub_publish(&[&amd64_path], git_sha, "v0.4.0-missing");
    assert!(!ok_missing, "missing arm64 report must fail release gate");
    assert!(!manifest_missing.exists());

    // Case C: Stale git_sha fails closed with zero manifest written.
    let (ok_stale, manifest_stale) = run_gate_and_stub_publish(
        &[&amd64_path, &arm64_path],
        "0000000000000000000000000000000000000000",
        "v0.4.0-stale",
    );
    assert!(!ok_stale, "stale git_sha must fail release gate");
    assert!(!manifest_stale.exists());

    // Case D: Emulated arm64 report or breached size budget fails closed with zero manifest written.
    let bad_arm64_path = tmp.path().join("report-arm64-bad.json");
    fs::write(
        &bad_arm64_path,
        serde_json::to_string_pretty(&synthetic_qualify_report(
            "linux/arm64",
            git_sha,
            arm64_digest,
            &fixture_digest,
            false,
            75 * 1024 * 1024,
            21.8,
            102.0,
        ))
        .expect("serialize bad arm64 report"),
    )
    .expect("write bad arm64 report");
    let (ok_bad, manifest_bad) =
        run_gate_and_stub_publish(&[&amd64_path, &bad_arm64_path], git_sha, "v0.4.0-bad");
    assert!(
        !ok_bad,
        "emulated/oversized arm64 report must fail release gate"
    );
    assert!(!manifest_bad.exists());
}

#[test]
fn gap_trust_9_execution_bundle_review_surface_is_retired() {
    let root = repo_root();
    let mut paths = vec![
        root.join("apps/web/src"),
        root.join("contracts/api-v2.openapi.json"),
    ];
    for entry in fs::read_dir(root.join("crates")).unwrap() {
        let dir = entry.unwrap().path();
        if dir.join("Cargo.toml").is_file() {
            paths.push(dir.join("src"));
        }
    }
    // Execution groups had their own commands, MCP tools, routes, leases and
    // events. EvidenceBundle and get_evidence_bundle are ordinary task proof.
    let retired = [
        "Commands::Bundle",
        "mod bundle;",
        "mod bundles;",
        "BundleArgs",
        "BundleClaim",
        "BundleReview",
        "BundleCreated",
        "BundleStatus",
        "bundle_created",
        "bundle_review_recorded",
        "CREATE TABLE IF NOT EXISTS bundle",
        "CREATE TABLE bundle",
        "execution_bundles",
        "/bundles",
        "create_bundle",
        "record_bundle_review",
        "finalize_bundle_review",
        "claim_bundle",
        "list_bundles",
        "get_bundle",
        "withdraw_bundle",
        "checkpoint_bundle",
        "reconcile_bundle",
        "submit_bundle_progress",
        "generate_bundle_packet",
        "supersede_bundle",
    ];
    let mut violations = Vec::new();
    while let Some(path) = paths.pop() {
        assert!(!path.is_symlink(), "symlink in source tree: {path:?}");
        if path.is_dir() {
            paths.extend(
                fs::read_dir(path)
                    .unwrap()
                    .map(|entry| entry.unwrap().path()),
            );
            continue;
        }
        let bytes = fs::read(&path).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        // Only the database-open guard should know the retired layout.
        if path != root.join("crates/anvil-store/src/schema.rs") {
            for marker in [
                "bundle_claim_id",
                "bundle_members",
                "bundle_claims",
                "bundle_review_verdicts",
            ] {
                if text.contains(marker) {
                    violations.push((path.clone(), marker));
                }
            }
        }
        if let Some(marker) = retired.into_iter().find(|marker| text.contains(marker)) {
            violations.push((path, marker));
        }
    }
    assert!(
        violations.is_empty(),
        "retired execution surface: {violations:?}"
    );
}

#[test]
fn t005_legacy_signing_delegated_and_retired_commands_absent_from_source_and_help() {
    let root = repo_root();
    assert!(
        !root.join("crates/anvil-core/src/signing.rs").exists(),
        "crates/anvil-core/src/signing.rs must be deleted"
    );

    // 1. Cargo.lock and Cargo.toml files must contain zero ed25519-dalek / pkcs8 dependencies.
    let lock = fs::read_to_string(root.join("Cargo.lock")).unwrap();
    for crate_name in ["name = \"ed25519-dalek\"", "name = \"pkcs8\""] {
        assert!(
            !lock.contains(crate_name),
            "Cargo.lock must not contain retired signing crate {crate_name}"
        );
    }

    // 2. Source scan across all crates/*/src/ for retired signing, delegated approval, and command hooks.
    let mut paths: Vec<PathBuf> = fs::read_dir(root.join("crates"))
        .unwrap()
        .map(|entry| entry.unwrap().path().join("src"))
        .filter(|path| path.is_dir())
        .collect();
    let retired_markers = [
        "ed25519_dalek",
        "ed25519-dalek",
        "SignerKey",
        "TrustList",
        "load_or_create_signer",
        "sign_acceptance_proof",
        "sign_verified_proof",
        "verify_acceptance",
        "verify_verified_proof",
        "verify_task_commands",
        "enable_delegated_approval",
        "delegated_policy_id",
        "receipts_file",
        "evaluate_delegated_review_receipts",
        "trusted_reviewers.txt",
        "project_evidence_preflight",
    ];
    let mut violations = Vec::new();
    while let Some(path) = paths.pop() {
        assert!(!path.is_symlink(), "symlink in source tree: {path:?}");
        if path.is_dir() {
            paths.extend(
                fs::read_dir(path)
                    .unwrap()
                    .map(|entry| entry.unwrap().path()),
            );
            continue;
        }
        let bytes = fs::read(&path).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        for marker in retired_markers {
            if text.contains(marker) {
                violations.push((path.clone(), marker));
            }
        }
    }
    assert!(
        violations.is_empty(),
        "retired signing/delegated/preflight markers remain in crates/*/src/: {violations:?}"
    );

    // 3. CLI `--help` must not advertise retired commands and each must fail closed if invoked.
    let bin = env!("CARGO_BIN_EXE_anvil-rs");
    let help_out = Command::new(bin).arg("--help").output().unwrap();
    assert!(help_out.status.success());
    let help_text = String::from_utf8_lossy(&help_out.stdout);
    let advertised: BTreeSet<&str> = help_text
        .lines()
        .filter_map(|line| line.strip_prefix("  "))
        .filter(|line| !line.starts_with(' '))
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    for retired_cmd in ["verify", "evidence-preflight", "keygen", "proof"] {
        assert!(
            !advertised.contains(retired_cmd),
            "retired command `{retired_cmd}` must not appear in `anvil-rs --help`: {help_text}"
        );
        let out = Command::new(bin).arg(retired_cmd).output().unwrap();
        assert!(
            !out.status.success(),
            "retired command `{retired_cmd}` must fail closed"
        );
    }

    // 4. docs/architecture.md must not reference retired commands or signing configuration.
    let arch = fs::read_to_string(root.join("docs/architecture.md")).unwrap();
    for forbidden in [
        "anvil-rs verify",
        "evidence-preflight",
        "anvil-rs keygen",
        "anvil-rs proof",
        "trusted signing configuration",
        "delegated approval",
    ] {
        assert!(
            !arch.to_ascii_lowercase().contains(forbidden),
            "docs/architecture.md must not reference retired `{forbidden}`"
        );
    }

    // 5. Fresh project with no keys passes `doctor` without error.
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&repo).unwrap();
    let init = Command::new(bin)
        .current_dir(&repo)
        .env("HOME", &home)
        .args(["--cwd", repo.to_str().unwrap(), "--json", "init"])
        .output()
        .unwrap();
    assert!(init.status.success(), "fresh init failed");
    let doctor = Command::new(bin)
        .current_dir(&repo)
        .env("HOME", &home)
        .args(["--cwd", repo.to_str().unwrap(), "--json", "doctor"])
        .output()
        .unwrap();
    assert!(
        doctor.status.success(),
        "doctor must succeed on fresh project with no keys: {}",
        String::from_utf8_lossy(&doctor.stdout)
    );
}

#[test]
fn t004_delivery_design_language_docs_links_anchors_and_source_refs_resolve_offline() {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::{Component, Path, PathBuf};

    fn normalize_rel(base_dir: &Path, rel: &str) -> Option<PathBuf> {
        let mut out = PathBuf::new();
        for comp in base_dir.join(rel).components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(seg) => out.push(seg),
                Component::ParentDir => {
                    if !out.pop() {
                        return None;
                    }
                }
                Component::RootDir | Component::Prefix(_) => return None,
            }
        }
        Some(out)
    }

    fn github_heading_slug(raw: &str) -> String {
        let trimmed = raw.trim().trim_end_matches('#').trim();
        let mut slug = String::new();
        for ch in trimmed.chars() {
            if ch.is_ascii_alphanumeric() {
                slug.push(ch.to_ascii_lowercase());
            } else if ch == ' ' || ch == '-' {
                slug.push('-');
            }
        }
        slug
    }

    fn extract_heading_slugs(markdown: &str) -> BTreeSet<String> {
        let mut slugs = BTreeSet::new();
        let mut counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut in_fence: Option<(char, usize)> = None;
        for line in markdown.lines() {
            let trimmed = line.trim_start();
            if let Some((fence_ch, fence_len)) = in_fence {
                let count = trimmed.chars().take_while(|&c| c == fence_ch).count();
                if count >= fence_len && trimmed[count..].trim().is_empty() {
                    in_fence = None;
                }
                continue;
            }
            if let Some(first) = trimmed.chars().next().filter(|&c| c == '`' || c == '~') {
                let count = trimmed.chars().take_while(|&c| c == first).count();
                if count >= 3 {
                    in_fence = Some((first, count));
                    continue;
                }
            }
            let hashes = trimmed.chars().take_while(|&c| c == '#').count();
            if (1..=6).contains(&hashes) && trimmed.as_bytes().get(hashes) == Some(&b' ') {
                let base = github_heading_slug(&trimmed[hashes + 1..]);
                if !base.is_empty() {
                    let entry = counts.entry(base.clone()).or_insert(0);
                    let slug = if *entry == 0 {
                        base
                    } else {
                        format!("{base}-{}", *entry)
                    };
                    *entry += 1;
                    slugs.insert(slug);
                }
            }
        }
        slugs
    }

    fn extract_local_links(markdown: &str) -> Vec<(usize, String)> {
        let mut links = Vec::new();
        let mut in_fence: Option<(char, usize)> = None;
        for (idx, line) in markdown.lines().enumerate() {
            let trimmed = line.trim_start();
            if let Some((fence_ch, fence_len)) = in_fence {
                let count = trimmed.chars().take_while(|&c| c == fence_ch).count();
                if count >= fence_len && trimmed[count..].trim().is_empty() {
                    in_fence = None;
                }
                continue;
            }
            if let Some(first) = trimmed.chars().next().filter(|&c| c == '`' || c == '~') {
                let count = trimmed.chars().take_while(|&c| c == first).count();
                if count >= 3 {
                    in_fence = Some((first, count));
                    continue;
                }
            }
            let bytes = line.as_bytes();
            let mut i = 0;
            let mut in_code = false;
            while i < bytes.len() {
                if bytes[i] == b'`' {
                    in_code = !in_code;
                    i += 1;
                    continue;
                }
                if !in_code
                    && bytes[i] == b'['
                    && let Some(close_bracket) = line[i + 1..].find("](")
                {
                    let target_start = i + 1 + close_bracket + 2;
                    if let Some(close_paren) = line[target_start..].find(')') {
                        let raw_target = line[target_start..target_start + close_paren]
                            .split_whitespace()
                            .next()
                            .unwrap_or("")
                            .trim_start_matches('<')
                            .trim_end_matches('>');
                        if !raw_target.is_empty()
                            && !raw_target.starts_with("http://")
                            && !raw_target.starts_with("https://")
                            && !raw_target.starts_with("mailto:")
                        {
                            links.push((idx + 1, raw_target.to_owned()));
                        }
                        i = target_start + close_paren + 1;
                        continue;
                    }
                }
                i += 1;
            }
        }
        links
    }

    fn validate_entry_points(root: &Path, entry_points: &[&str]) -> Result<(), Vec<String>> {
        let mut errors = Vec::new();
        let mut heading_cache: BTreeMap<PathBuf, BTreeSet<String>> = BTreeMap::new();

        for &entry in entry_points {
            let entry_rel = PathBuf::from(entry);
            let entry_abs = root.join(&entry_rel);
            let Ok(markdown) = fs::read_to_string(&entry_abs) else {
                errors.push(format!("missing entry point `{entry}`"));
                continue;
            };
            let entry_dir = entry_rel.parent().unwrap_or_else(|| Path::new(""));
            for (line_no, target) in extract_local_links(&markdown) {
                let (path_part, anchor_part) = match target.split_once('#') {
                    Some((p, a)) => (p, Some(a)),
                    None => (target.as_str(), None),
                };
                let resolved_rel = if path_part.is_empty() {
                    entry_rel.clone()
                } else {
                    match normalize_rel(entry_dir, path_part) {
                        Some(rel) => rel,
                        None => {
                            errors.push(format!(
                                "{entry}:{line_no}: link `{target}` escapes repository root"
                            ));
                            continue;
                        }
                    }
                };
                let resolved_abs = root.join(&resolved_rel);
                if !resolved_abs.is_file() {
                    errors.push(format!(
                        "{entry}:{line_no}: broken local link `{target}` (missing `{}`)",
                        resolved_rel.display()
                    ));
                    continue;
                }
                if let Some(anchor) = anchor_part {
                    let slugs = heading_cache
                        .entry(resolved_rel.clone())
                        .or_insert_with(|| {
                            let content = fs::read_to_string(&resolved_abs).unwrap_or_default();
                            extract_heading_slugs(&content)
                        });
                    if !slugs.contains(anchor) {
                        errors.push(format!(
                            "{entry}:{line_no}: broken heading anchor `{target}` (`#{anchor}` not found in `{}`)",
                            resolved_rel.display()
                        ));
                    }
                }
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    // 1. Negative fixtures: missing local file link, renamed/missing heading anchor, and broken source link.
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("docs")).unwrap();
    fs::write(
        tmp.path().join("docs/target.md"),
        "# Target\n\n## Current Heading\n",
    )
    .unwrap();
    fs::write(
        tmp.path().join("docs/broken.md"),
        "# Broken Fixture\n\n\
         - [Missing file](missing.md)\n\
         - [Renamed heading](target.md#old-heading)\n\
         - [Missing source](../crates/anvil-core/src/nonexistent.rs)\n",
    )
    .unwrap();
    let neg_errors = validate_entry_points(tmp.path(), &["docs/broken.md"]).unwrap_err();
    assert!(
        neg_errors.iter().any(|e| e.contains("missing.md")),
        "expected missing file error, got: {neg_errors:?}"
    );
    assert!(
        neg_errors
            .iter()
            .any(|e| e.contains("target.md#old-heading")),
        "expected renamed heading anchor error, got: {neg_errors:?}"
    );
    assert!(
        neg_errors.iter().any(|e| e.contains("nonexistent.rs")),
        "expected missing source file error, got: {neg_errors:?}"
    );

    // 2. Real six entry points resolve every local doc link, heading anchor, and repo source path offline.
    let root = repo_root();
    const ENTRY_POINTS: &[&str] = &[
        "README.md",
        "docs/architecture.md",
        "docs/closing-review.md",
        "docs/prd-template.md",
        "docs/web-setup.md",
        "docs/container-deployment.md",
    ];
    let real_result = validate_entry_points(&root, ENTRY_POINTS);
    assert!(
        real_result.is_ok(),
        "offline doc link/anchor/source check failed: {:?}",
        real_result.unwrap_err()
    );

    // 3. Verify canonical delivery-term headings exist in docs/architecture.md and all four sibling
    //    entry points link to docs/architecture.md.
    let arch_md = fs::read_to_string(root.join("docs/architecture.md")).unwrap();
    let arch_headings = extract_heading_slugs(&arch_md);
    for required_slug in [
        "delivery-terms",
        "readiness",
        "claim",
        "proof",
        "task-completion",
        "integration",
        "closing-review",
        "follow-up",
        "verified-resolution",
        "measuring-delivery",
        "closing-procedure",
    ] {
        assert!(
            arch_headings.contains(required_slug),
            "docs/architecture.md missing canonical heading anchor `#{required_slug}`"
        );
    }
    for sibling in [
        "README.md",
        "docs/prd-template.md",
        "docs/web-setup.md",
        "docs/container-deployment.md",
    ] {
        let md = fs::read_to_string(root.join(sibling)).unwrap();
        let links = extract_local_links(&md);
        assert!(
            links
                .iter()
                .any(|(_, target)| target.contains("architecture.md#delivery-terms")),
            "{sibling} must link to docs/architecture.md#delivery-terms"
        );
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum AttrTok {
    Ident(String),
    Str(String),
    LParen,
    RParen,
    Comma,
    Eq,
    ColonColon,
    Other,
}

/// Skip a Rust raw string (`r#*"..."#*`, `br#*"..."#*`, `cr#*"..."#*`) starting at `i`.
/// Returns `Some((next_idx, inner_text))` if `source[i..]` begins a raw string literal.
fn scan_raw_string(source: &str, i: usize, line: &mut usize) -> Option<(usize, String)> {
    let bytes = source.as_bytes();
    let n = bytes.len();
    let mut j = i;
    if j < n && (bytes[j] == b'b' || bytes[j] == b'c') {
        j += 1;
    }
    if j >= n || bytes[j] != b'r' {
        return None;
    }
    j += 1;
    let mut hashes = 0usize;
    while j < n && bytes[j] == b'#' {
        hashes += 1;
        j += 1;
    }
    if j >= n || bytes[j] != b'"' {
        return None;
    }
    j += 1;
    let content_start = j;
    while j < n {
        if bytes[j] == b'\n' {
            *line += 1;
        }
        if bytes[j] == b'"'
            && j + hashes < n
            && bytes[j + 1..=j + hashes].iter().all(|c| *c == b'#')
        {
            let inner = source[content_start..j].to_owned();
            return Some((j + 1 + hashes, inner));
        }
        j += 1;
    }
    Some((n, source[content_start..n].to_owned()))
}

/// Skip a Rust normal string (`"..."`, `b"..."`, `c"..."`) starting at the opening `"`.
fn scan_normal_string(source: &str, quote_idx: usize, line: &mut usize) -> (usize, String) {
    let bytes = source.as_bytes();
    let n = bytes.len();
    let mut j = quote_idx + 1;
    let mut out = String::new();
    while j < n {
        if bytes[j] == b'\\' {
            if j + 1 < n {
                if bytes[j + 1] == b'\n' {
                    *line += 1;
                }
                out.push('\\');
                out.push(bytes[j + 1] as char);
                j += 2;
            } else {
                j += 1;
            }
        } else if bytes[j] == b'"' {
            return (j + 1, out);
        } else {
            if bytes[j] == b'\n' {
                *line += 1;
            }
            let ch = source[j..].chars().next().unwrap_or('\0');
            out.push(ch);
            j += ch.len_utf8();
        }
    }
    (n, out)
}

/// Skip a Rust char (`'...'`) or byte (`b'...'`) literal if present at `i`,
/// distinguishing char literals from lifetimes like `'a`.
fn skip_char_or_byte_literal(source: &str, i: usize, line: &mut usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let n = bytes.len();
    let quote_pos = if bytes[i] == b'\'' {
        i
    } else if bytes[i] == b'b' && i + 1 < n && bytes[i + 1] == b'\'' {
        i + 1
    } else {
        return None;
    };
    let after_open = quote_pos + 1;
    if after_open >= n {
        return None;
    }
    if bytes[after_open] == b'\\' {
        let mut j = after_open + 1;
        if j < n {
            if bytes[j] == b'\n' {
                *line += 1;
            }
            j += 1;
        }
        while j < n && bytes[j] != b'\'' && bytes[j] != b'\n' {
            j += 1;
        }
        if j < n && bytes[j] == b'\'' {
            return Some(j + 1);
        }
        return None;
    }
    let ch = source[after_open..].chars().next()?;
    let close_pos = after_open + ch.len_utf8();
    if close_pos < n && bytes[close_pos] == b'\'' {
        if ch == '\n' {
            *line += 1;
        }
        return Some(close_pos + 1);
    }
    None
}

/// Skip a Rust `//` line comment or nested `/* ... */` block comment starting at `i`.
fn skip_comment(bytes: &[u8], i: usize, line: &mut usize) -> Option<usize> {
    let n = bytes.len();
    if i + 1 >= n || bytes[i] != b'/' {
        return None;
    }
    if bytes[i + 1] == b'/' {
        let mut j = i + 2;
        while j < n && bytes[j] != b'\n' {
            j += 1;
        }
        return Some(j);
    }
    if bytes[i + 1] == b'*' {
        let mut depth = 1usize;
        let mut j = i + 2;
        while j < n && depth > 0 {
            if bytes[j] == b'\n' {
                *line += 1;
                j += 1;
            } else if bytes[j] == b'/' && j + 1 < n && bytes[j + 1] == b'*' {
                depth += 1;
                j += 2;
            } else if bytes[j] == b'*' && j + 1 < n && bytes[j + 1] == b'/' {
                depth -= 1;
                j += 2;
            } else {
                j += 1;
            }
        }
        return Some(j);
    }
    None
}

/// Tokenize the inside of a `#[...]` / `#![...]` attribute (with comments stripped and
/// raw/normal strings and char/byte literals properly lexed).
fn tokenize_attr_body(body: &str) -> Vec<AttrTok> {
    let bytes = body.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut dummy_line = 1usize;
    let mut toks = Vec::new();
    while i < n {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if let Some(next) = skip_comment(bytes, i, &mut dummy_line) {
            i = next;
            continue;
        }
        if let Some((next, inner)) = scan_raw_string(body, i, &mut dummy_line) {
            toks.push(AttrTok::Str(inner));
            i = next;
            continue;
        }
        if let Some(next) = skip_char_or_byte_literal(body, i, &mut dummy_line) {
            toks.push(AttrTok::Other);
            i = next;
            continue;
        }
        if (b == b'b' || b == b'c') && i + 1 < n && bytes[i + 1] == b'"' {
            let (next, inner) = scan_normal_string(body, i + 1, &mut dummy_line);
            toks.push(AttrTok::Str(inner));
            i = next;
            continue;
        }
        if b == b'"' {
            let (next, inner) = scan_normal_string(body, i, &mut dummy_line);
            toks.push(AttrTok::Str(inner));
            i = next;
            continue;
        }
        match b {
            b'(' => {
                toks.push(AttrTok::LParen);
                i += 1;
            }
            b')' => {
                toks.push(AttrTok::RParen);
                i += 1;
            }
            b',' => {
                toks.push(AttrTok::Comma);
                i += 1;
            }
            b'=' => {
                toks.push(AttrTok::Eq);
                i += 1;
            }
            b':' if i + 1 < n && bytes[i + 1] == b':' => {
                toks.push(AttrTok::ColonColon);
                i += 2;
            }
            _ if b.is_ascii_alphabetic() || b == b'_' => {
                let start = i;
                i += 1;
                while i < n && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                toks.push(AttrTok::Ident(body[start..i].to_owned()));
            }
            _ => {
                toks.push(AttrTok::Other);
                i += 1;
            }
        }
    }
    toks
}

/// Find the matching `RParen` index for an `LParen` at `open_idx`.
fn find_matching_rparen(toks: &[AttrTok], open_idx: usize) -> usize {
    let mut depth = 1usize;
    let mut k = open_idx + 1;
    while k < toks.len() && depth > 0 {
        match toks[k] {
            AttrTok::LParen => depth += 1,
            AttrTok::RParen => depth -= 1,
            _ => {}
        }
        k += 1;
    }
    k.saturating_sub(1)
}

/// Inspect a tokenized attribute meta item (handling `allow(...)`, `expect(...)`,
/// qualified paths like `core::prelude::v1::allow(...)`, and `cfg_attr(<pred>, ...)`).
fn check_meta_item(
    toks: &[AttrTok],
    is_inner: bool,
    label: &str,
    start_line: usize,
    violations: &mut Vec<String>,
) {
    const TARGETS: &[&str] = &["let_underscore_must_use", "map_err_ignore"];
    if toks.is_empty() {
        return;
    }
    let mut idx = 0usize;
    let mut last_ident: Option<&str> = None;
    if matches!(toks.get(idx), Some(AttrTok::ColonColon)) {
        idx += 1;
    }
    while let Some(AttrTok::Ident(name)) = toks.get(idx) {
        last_ident = Some(name.as_str());
        idx += 1;
        if matches!(toks.get(idx), Some(AttrTok::ColonColon)) {
            idx += 1;
        } else {
            break;
        }
    }
    let Some(head) = last_ident else {
        return;
    };
    if !matches!(toks.get(idx), Some(AttrTok::LParen)) {
        return;
    }
    let close = find_matching_rparen(toks, idx);
    let inner = if close > idx {
        &toks[idx + 1..close]
    } else {
        &[]
    };

    if head == "cfg_attr" {
        let mut depth = 0usize;
        let mut arg_start = 0usize;
        let mut arg_index = 0usize;
        for pos in 0..=inner.len() {
            let at_end = pos == inner.len();
            if !at_end {
                match inner[pos] {
                    AttrTok::LParen => {
                        depth += 1;
                        continue;
                    }
                    AttrTok::RParen => {
                        depth = depth.saturating_sub(1);
                        continue;
                    }
                    AttrTok::Comma if depth == 0 => {}
                    _ => continue,
                }
            }
            if arg_index >= 1 {
                check_meta_item(
                    &inner[arg_start..pos],
                    is_inner,
                    label,
                    start_line,
                    violations,
                );
            }
            arg_start = pos + 1;
            arg_index += 1;
        }
        return;
    }

    if head != "allow" && head != "expect" {
        return;
    }

    let mut mentions_target = false;
    let mut has_reason = false;
    let mut depth = 0usize;
    let mut arg_start = 0usize;
    for pos in 0..=inner.len() {
        let at_end = pos == inner.len();
        if !at_end {
            match inner[pos] {
                AttrTok::LParen => {
                    depth += 1;
                    continue;
                }
                AttrTok::RParen => {
                    depth = depth.saturating_sub(1);
                    continue;
                }
                AttrTok::Comma if depth == 0 => {}
                _ => continue,
            }
        }
        let arg = &inner[arg_start..pos];
        if arg.len() == 3
            && matches!(&arg[0], AttrTok::Ident(k) if k == "reason")
            && matches!(arg[1], AttrTok::Eq)
            && matches!(&arg[2], AttrTok::Str(s) if !s.trim().is_empty())
        {
            has_reason = true;
        } else if arg
            .iter()
            .any(|t| matches!(t, AttrTok::Ident(id) if TARGETS.contains(&id.as_str())))
        {
            mentions_target = true;
        }
        arg_start = pos + 1;
    }

    if mentions_target {
        if is_inner {
            violations.push(format!(
                "{label}:{start_line}: blanket inner attribute forbidden for error lints"
            ));
        } else if !has_reason {
            violations.push(format!(
                "{label}:{start_line}: missing non-empty reason = \"...\" on error-lint allow"
            ));
        }
    }
}

/// Comment-, char/byte-literal-, and raw-string-aware Rust attribute scanner enforcing R014:
/// every `allow`/`expect` (including qualified paths and `cfg_attr(..., allow(...))`)
/// mentioning `let_underscore_must_use` or `map_err_ignore` must be an outer (local) attribute
/// with a non-empty `reason = "..."`.
fn audit_error_lint_allows(source: &str, label: &str) -> Vec<String> {
    let bytes = source.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut violations = Vec::new();

    while i < n {
        let b = bytes[i];
        if b == b'\n' {
            line += 1;
            i += 1;
            continue;
        }
        if let Some(next) = skip_comment(bytes, i, &mut line) {
            i = next;
            continue;
        }
        if let Some((next, _)) = scan_raw_string(source, i, &mut line) {
            i = next;
            continue;
        }
        if let Some(next) = skip_char_or_byte_literal(source, i, &mut line) {
            i = next;
            continue;
        }
        if (b == b'b' || b == b'c') && i + 1 < n && bytes[i + 1] == b'"' {
            let (next, _) = scan_normal_string(source, i + 1, &mut line);
            i = next;
            continue;
        }
        if b == b'"' {
            let (next, _) = scan_normal_string(source, i, &mut line);
            i = next;
            continue;
        }
        if b == b'#' {
            let start_line = line;
            let mut j = i + 1;
            let is_inner = j < n && bytes[j] == b'!';
            if is_inner {
                j += 1;
            }
            if j < n && bytes[j] == b'[' {
                let mut depth = 1usize;
                j += 1;
                let body_start = j;
                while j < n && depth > 0 {
                    if bytes[j] == b'\n' {
                        line += 1;
                        j += 1;
                    } else if let Some(next) = skip_comment(bytes, j, &mut line) {
                        j = next;
                    } else if let Some((next, _)) = scan_raw_string(source, j, &mut line) {
                        j = next;
                    } else if let Some(next) = skip_char_or_byte_literal(source, j, &mut line) {
                        j = next;
                    } else if (bytes[j] == b'b' || bytes[j] == b'c')
                        && j + 1 < n
                        && bytes[j + 1] == b'"'
                    {
                        let (next, _) = scan_normal_string(source, j + 1, &mut line);
                        j = next;
                    } else if bytes[j] == b'"' {
                        let (next, _) = scan_normal_string(source, j, &mut line);
                        j = next;
                    } else if bytes[j] == b'[' {
                        depth += 1;
                        j += 1;
                    } else if bytes[j] == b']' {
                        depth -= 1;
                        j += 1;
                    } else {
                        j += 1;
                    }
                }
                let body_end = if depth == 0 { j.saturating_sub(1) } else { j };
                if body_end >= body_start {
                    let toks = tokenize_attr_body(&source[body_start..body_end]);
                    check_meta_item(&toks, is_inner, label, start_line, &mut violations);
                }
                i = j;
                continue;
            }
        }
        i += 1;
    }

    violations
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()));
    for entry in entries {
        let path = entry.expect("dir entry").path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

#[test]
fn t006_workspace_error_lints_enforced_in_ci_and_reject_disposable_fixtures() {
    let root = repo_root();

    // 1. Root Cargo.toml denies both error lints workspace-wide, and every member inherits [lints].
    let root_raw = fs::read_to_string(root.join("Cargo.toml")).expect("read root Cargo.toml");
    let root_toml = parse_toml_sections(&root_raw);
    let clippy = root_toml
        .get("workspace.lints.clippy")
        .expect("[workspace.lints.clippy] must exist");
    for lint in ["let_underscore_must_use", "map_err_ignore"] {
        assert_eq!(
            unquote_toml_string(clippy.get(lint).unwrap_or_else(|| panic!(
                "{lint} must be configured in [workspace.lints.clippy]"
            ))),
            "deny",
            "{lint} must be denied workspace-wide"
        );
    }
    let members_raw = root_toml
        .get("workspace")
        .and_then(|s| s.get("members"))
        .expect("[workspace] members must exist");
    for member in members_raw
        .trim_matches(|c| c == '[' || c == ']')
        .split(',')
        .map(unquote_toml_string)
        .filter(|m| !m.is_empty())
    {
        let manifest_path = root.join(&member).join("Cargo.toml");
        let parsed = parse_toml_sections(
            &fs::read_to_string(&manifest_path)
                .unwrap_or_else(|e| panic!("read {}: {e}", manifest_path.display())),
        );
        let lints = parsed
            .get("lints")
            .unwrap_or_else(|| panic!("{member}/Cargo.toml must have [lints]"));
        assert_eq!(
            lints.get("workspace").map(String::as_str),
            Some("true"),
            "{member}/Cargo.toml must set [lints] workspace = true"
        );
    }

    // 2. CI workflow runs workspace clippy with -D warnings AND invokes this R014 policy gate.
    let (ci_raw, _) = parse_workflow_yaml(".github/workflows/ci.yml");
    assert!(
        ci_raw.contains("cargo clippy --locked --workspace --all-targets -- -D warnings"),
        "CI must run workspace clippy with -D warnings"
    );
    assert!(
        ci_raw.contains("t006_workspace_error_lints_enforced_in_ci_and_reject_disposable_fixtures"),
        "CI policy guard must invoke the single-source R014 test gate"
    );

    // 3. Audit every .rs file across crates/ for zero blanket inner allows and mandatory reasons.
    let mut rs_files = Vec::new();
    collect_rs_files(&root.join("crates"), &mut rs_files);
    rs_files.sort();
    assert!(!rs_files.is_empty(), "expected Rust sources under crates/");
    let mut repo_violations = Vec::new();
    for file in &rs_files {
        let rel = file
            .strip_prefix(&root)
            .unwrap_or(file)
            .display()
            .to_string();
        let content = fs::read_to_string(file).expect("read .rs file");
        repo_violations.extend(audit_error_lint_allows(&content, &rel));
    }
    assert!(
        repo_violations.is_empty(),
        "R014 allow-reason policy violations found in workspace:\n{}",
        repo_violations.join("\n")
    );

    // 4. Policy scanner rejects unreasoned local allows, blanket inner allows, cfg_attr allows,
    //    qualified paths, commented-out reasons, and allows after `'"'`/`b'"'` char/byte literals,
    //    while accepting valid reasoned attributes (including raw strings with quotes/brackets).
    for (case_name, fixture) in [
        (
            "unreasoned local allow",
            "#[allow(clippy::let_underscore_must_use)]\nfn f() { let _ = Ok::<(), ()>(()); }\n",
        ),
        (
            "blanket inner allow",
            "#![allow(clippy::map_err_ignore, reason = \"blanket\")]\nfn f() {}\n",
        ),
        (
            "char and byte quote literals before unreasoned allow",
            "fn is_q(c: char, b: u8) -> bool { c == '\"' || b == b'\"' }\n#[allow(clippy::let_underscore_must_use)]\nfn bad() {}\n",
        ),
        (
            "cfg_attr without reason",
            "#[cfg_attr(test, allow(clippy::let_underscore_must_use))]\nfn bad() {}\n",
        ),
        (
            "blanket inner cfg_attr allow",
            "#![cfg_attr(test, allow(clippy::map_err_ignore, reason = \"blanket\"))]\n",
        ),
        (
            "qualified spaced allow without reason",
            "#[core::prelude::v1::allow (clippy::let_underscore_must_use)]\nfn bad() {}\n",
        ),
        (
            "commented-out reason inside attribute",
            "#[allow(clippy::let_underscore_must_use, /* reason = \"fake\" */)]\nfn bad() {}\n",
        ),
    ] {
        assert!(
            !audit_error_lint_allows(fixture, case_name).is_empty(),
            "policy scanner must reject: {case_name}"
        );
    }

    for (case_name, fixture) in [
        (
            "comment before raw-string reason with quotes and brackets",
            "#[allow(\n    clippy::let_underscore_must_use,\n    // reason: cleanup\n    reason = r#\"\"tmp\" [cleanup]\"#\n)]\nfn ok() {}\n",
        ),
        (
            "cfg_attr local allow with reason",
            "#[cfg_attr(test, allow(clippy::let_underscore_must_use, reason = \"test only\"))]\nfn ok() {}\n",
        ),
    ] {
        let errs = audit_error_lint_allows(fixture, case_name);
        assert!(
            errs.is_empty(),
            "policy scanner must accept {case_name}, got: {errs:?}"
        );
    }

    // 5. Real `cargo clippy` on a disposable fixture crate using the exact workspace clippy lints
    //    rejects discarded Result and dropped error cause without a reason, and accepts reasoned allows.
    let tmp = tempfile::tempdir().expect("tempdir");
    let fixture_dir = tmp.path().join("disposable_lint_fixture");
    let target_dir = tmp.path().join("target");
    fs::create_dir_all(fixture_dir.join("src")).expect("create fixture src");
    fs::write(
        fixture_dir.join("Cargo.toml"),
        r#"[package]
name = "disposable_lint_fixture"
version = "0.1.0"
edition = "2024"

[lints.clippy]
all = { level = "warn", priority = -1 }
let_underscore_must_use = "deny"
map_err_ignore = "deny"
"#,
    )
    .expect("write fixture Cargo.toml");

    let run_clippy = |src: &str| {
        fs::write(fixture_dir.join("src/lib.rs"), src).expect("write fixture lib.rs");
        Command::new("cargo")
            .args(["clippy", "--all-targets", "--", "-D", "warnings"])
            .current_dir(&fixture_dir)
            .env("CARGO_TARGET_DIR", &target_dir)
            .output()
            .expect("run cargo clippy on disposable fixture")
    };

    let discarded_res = run_clippy(
        r#"fn fallible() -> Result<(), &'static str> { Err("boom") }
pub fn demo() {
    let _ = fallible();
}
"#,
    );
    assert!(
        !discarded_res.status.success(),
        "disposable fixture discarding Result without reason must be rejected by clippy"
    );
    let discarded_stderr = String::from_utf8_lossy(&discarded_res.stderr);
    assert!(
        discarded_stderr.contains("let_underscore_must_use"),
        "expected let_underscore_must_use diagnostic, got:\n{discarded_stderr}"
    );

    let dropped_cause = run_clippy(
        r#"fn fallible() -> Result<(), &'static str> { Err("boom") }
pub fn demo() -> Result<(), &'static str> {
    fallible().map_err(|_| "mapped")
}
"#,
    );
    assert!(
        !dropped_cause.status.success(),
        "disposable fixture dropping error cause without reason must be rejected by clippy"
    );
    let dropped_stderr = String::from_utf8_lossy(&dropped_cause.stderr);
    assert!(
        dropped_stderr.contains("map_err_ignore"),
        "expected map_err_ignore diagnostic, got:\n{dropped_stderr}"
    );

    let reasoned_ok_src = r#"fn fallible() -> Result<(), &'static str> { Err("boom") }
pub fn demo() -> Result<(), &'static str> {
    #[allow(
        clippy::let_underscore_must_use,
        reason = "disposable fixture best-effort cleanup"
    )]
    let _ = fallible();
    #[allow(
        clippy::map_err_ignore,
        reason = "disposable fixture intentionally maps to static error"
    )]
    fallible().map_err(|_| "mapped")
}
"#;
    assert!(
        audit_error_lint_allows(reasoned_ok_src, "fixture_ok.rs").is_empty(),
        "valid local reasoned allows must pass policy scanner"
    );
    let reasoned_ok = run_clippy(reasoned_ok_src);
    assert!(
        reasoned_ok.status.success(),
        "valid local reasoned allows must pass clippy, stderr:\n{}",
        String::from_utf8_lossy(&reasoned_ok.stderr)
    );
}

fn reject_closing_or_known_problem_bleed(surface: &str, text: &str) -> Result<(), String> {
    let lower = text.to_ascii_lowercase();
    for forbidden in [
        "prd close",
        "closing review",
        "closing_reviewer",
        "anvil_rs_closing",
        "known_problems",
        "known problems",
        "deferred_faults",
        "deferred faults",
        "follow_up_issues",
        "leave_for_later",
    ] {
        if lower.contains(forbidden) {
            return Err(format!(
                "{surface} must not contain closing instruction or known-problems field `{forbidden}`"
            ));
        }
    }
    Ok(())
}

#[test]
fn t005_guide_packet_and_submit_exclude_closing_instructions_and_known_problems() {
    // Negative self-checks: prove the boundary scanner rejects closing/known-problem bleed.
    assert!(reject_closing_or_known_problem_bleed("fixture", "Run `anvil-rs prd close`").is_err());
    assert!(reject_closing_or_known_problem_bleed("fixture", "{\"known_problems\": []}").is_err());
    assert!(
        reject_closing_or_known_problem_bleed("fixture", "Report known problems for later")
            .is_err()
    );
    assert!(reject_closing_or_known_problem_bleed("fixture", "closing_reviewer: claude").is_err());

    // 1) Agent guide (`skills/anvil/SKILL.md`) must stay free of closing instructions & known problems.
    let guide = fs::read_to_string(repo_root().join(AGENT_GUIDE)).expect(AGENT_GUIDE);
    reject_closing_or_known_problem_bleed(AGENT_GUIDE, &guide).unwrap();

    // 2) `anvil-rs submit --help` must stay free of closing instructions & known-problem flags.
    let sandbox = guide_sandbox();
    let submit_help = sandbox_command(&sandbox)
        .args(["submit", "--help"])
        .output()
        .expect("run anvil-rs submit --help");
    assert!(submit_help.status.success());
    let submit_help_text = String::from_utf8_lossy(&submit_help.stdout);
    reject_closing_or_known_problem_bleed("submit --help", &submit_help_text).unwrap();

    // 3) Real `anvil-rs packet` (text + JSON) and `anvil-rs submit` (JSON) must stay silent about closing.
    let repo = sandbox.path().join("repo");
    let git_ok = Command::new("git")
        .current_dir(&repo)
        .args(["init", "-q", "-b", "main"])
        .status()
        .expect("git init");
    assert!(git_ok.success());
    fs::write(repo.join("README.md"), "# Packaging T005\n").unwrap();
    assert!(
        Command::new("git")
            .current_dir(&repo)
            .env("GIT_AUTHOR_NAME", "Anvil Test")
            .env("GIT_AUTHOR_EMAIL", "anvil@example.test")
            .env("GIT_COMMITTER_NAME", "Anvil Test")
            .env("GIT_COMMITTER_EMAIL", "anvil@example.test")
            .args(["add", "README.md"])
            .status()
            .expect("git add")
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&repo)
            .env("GIT_AUTHOR_NAME", "Anvil Test")
            .env("GIT_AUTHOR_EMAIL", "anvil@example.test")
            .env("GIT_COMMITTER_NAME", "Anvil Test")
            .env("GIT_COMMITTER_EMAIL", "anvil@example.test")
            .args(["commit", "-q", "-m", "init"])
            .status()
            .expect("git commit")
            .success()
    );

    let prd_path = repo.join("prd.md");
    fs::write(
        &prd_path,
        "# Packaging Boundary PRD\n\n\
## Summary\n\
Check packet and submit boundary.\n\n\
## Goals\n\
- Keep ordinary work quiet about closing.\n\n\
## Requirements\n\
- R001: Ordinary task workflow.\n\n\
## Features\n\
### F001: Core\n\
Core.\n\n\
**Requirements:** R001\n\n\
## Tasks\n\
### T001: Core work\n\
**Feature:** F001\n\
**Likely files:** README.md\n\n\
**Acceptance criteria:**\n\
- Works.\n\n\
**Verification:**\n\
- `git diff --check && echo ok`\n",
    )
    .unwrap();

    assert!(
        sandbox_command(&sandbox)
            .args(["init"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        sandbox_command(&sandbox)
            .args(["prd", "parse", "--file", prd_path.to_str().unwrap()])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        sandbox_command(&sandbox)
            .args(["prd", "approve"])
            .status()
            .unwrap()
            .success()
    );
    assert!(
        sandbox_command(&sandbox)
            .args(["plan"])
            .status()
            .unwrap()
            .success()
    );
    let sandbox_git_cmd = |dir: &Path| {
        let mut cmd = sandbox_command(&sandbox);
        cmd.current_dir(dir);
        for key in ["PATH", "SystemRoot", "COMSPEC", "PATHEXT", "TEMP", "TMP"] {
            if let Some(val) = std::env::var_os(key) {
                cmd.env(key, val);
            }
        }
        cmd
    };

    let claim_out = sandbox_git_cmd(&repo)
        .args(["--json", "--actor", "builder", "claim", "T001"])
        .output()
        .unwrap();
    assert!(
        claim_out.status.success(),
        "claim failed: stdout={} stderr={}",
        String::from_utf8_lossy(&claim_out.stdout),
        String::from_utf8_lossy(&claim_out.stderr)
    );
    let claim_val: Value = serde_json::from_slice(&claim_out.stdout).expect("valid claim JSON");
    let wt_path = claim_val["data"]["worktree_path"]
        .as_str()
        .map(PathBuf::from)
        .unwrap_or_else(|| repo.clone());

    let packet_text_out = sandbox_git_cmd(&wt_path)
        .args(["packet", "T001"])
        .output()
        .unwrap();
    assert!(packet_text_out.status.success());
    reject_closing_or_known_problem_bleed(
        "packet text",
        &String::from_utf8_lossy(&packet_text_out.stdout),
    )
    .unwrap();

    let packet_json_out = sandbox_git_cmd(&wt_path)
        .args(["--json", "packet", "T001"])
        .output()
        .unwrap();
    assert!(packet_json_out.status.success());
    reject_closing_or_known_problem_bleed(
        "packet --json",
        &String::from_utf8_lossy(&packet_json_out.stdout),
    )
    .unwrap();

    // Commit a clean change in the claimed worktree so `submit --wait` runs real checks and produces a real `ok: true` submit payload.
    fs::write(wt_path.join("README.md"), "# Packaging T005 updated\n").unwrap();
    assert!(
        Command::new("git")
            .current_dir(&wt_path)
            .env("GIT_AUTHOR_NAME", "Anvil Test")
            .env("GIT_AUTHOR_EMAIL", "anvil@example.test")
            .env("GIT_COMMITTER_NAME", "Anvil Test")
            .env("GIT_COMMITTER_EMAIL", "anvil@example.test")
            .args(["add", "README.md"])
            .status()
            .expect("git add updated README")
            .success()
    );
    assert!(
        Command::new("git")
            .current_dir(&wt_path)
            .env("GIT_AUTHOR_NAME", "Anvil Test")
            .env("GIT_AUTHOR_EMAIL", "anvil@example.test")
            .env("GIT_COMMITTER_NAME", "Anvil Test")
            .env("GIT_COMMITTER_EMAIL", "anvil@example.test")
            .args(["commit", "-q", "-m", "implement T001"])
            .status()
            .expect("git commit updated README")
            .success()
    );

    let submit_json_out = sandbox_git_cmd(&wt_path)
        .args(["--json", "--actor", "builder", "submit", "T001", "--wait"])
        .output()
        .unwrap();
    let submit_stdout = String::from_utf8_lossy(&submit_json_out.stdout);
    let submit_stderr = String::from_utf8_lossy(&submit_json_out.stderr);
    assert!(
        submit_json_out.status.success(),
        "real submit --wait must succeed; stdout={submit_stdout} stderr={submit_stderr}"
    );
    let submit_val: Value = serde_json::from_str(&submit_stdout).expect("valid submit JSON");
    assert_eq!(submit_val["ok"], true);
    assert!(submit_val["data"]["checks"].is_array());
    reject_closing_or_known_problem_bleed("submit --json", &submit_stdout).unwrap();

    // 4) MCP inventory has exactly 12 tools (includes `ask`, zero closing tools).
    let server = anvil_mcp::AnvilMcpServer::new_with_env(Default::default(), |_| None);
    let visible_tools = server.visible_tool_names();
    assert_eq!(visible_tools.len(), 12);
    for tool_name in &visible_tools {
        reject_closing_or_known_problem_bleed("MCP tool name", tool_name).unwrap();
    }
}

/// `v0.6-delivery-closing:T007` (AC1 & AC2): verify `docs/architecture.md`,
/// `docs/closing-review.md`, and `README.md` describe delivery closing as shipped
/// (not a proposal), cite only real `anvil-rs` commands and settings, and include
/// the worked mixed-result example matching `closing_journey_tdd.rs`.
#[test]
fn t007_closing_docs_describe_shipped_behavior_valid_commands_and_worked_example() {
    fn reject_proposal_era_closing_wording(doc_name: &str, text: &str) -> Result<(), String> {
        let lower = text.to_ascii_lowercase();
        for forbidden in [
            "proposed until verified",
            "proposed closing procedure",
            "not yet shipped",
            "not shipped in the current",
            "proposed-closing-procedure",
            "proposed [closing review]",
        ] {
            if lower.contains(forbidden) {
                return Err(format!(
                    "{doc_name} must describe delivery closing as shipped, found proposal wording `{forbidden}`"
                ));
            }
        }
        Ok(())
    }

    // Extract unique `anvil-rs <subcmd> [nested_subcmd]` paths from inline code and fenced bash blocks.
    fn extract_anvil_cli_paths(markdown: &str) -> BTreeSet<Vec<String>> {
        fn push_cmd_tokens(raw: &str, out: &mut BTreeSet<Vec<String>>) {
            let trimmed = raw.trim();
            let Some(rest) = trimmed.strip_prefix("anvil-rs ") else {
                return;
            };
            let mut tokens = rest.split_whitespace();
            let Some(first) = tokens.next() else {
                return;
            };
            if first.starts_with('-') || first.starts_with('<') {
                return;
            }
            let mut path = vec![first.to_string()];
            if matches!(first, "prd" | "web" | "serve" | "hook" | "snapshot")
                && let Some(second) = tokens.next()
                && !second.starts_with('-')
                && !second.starts_with('<')
            {
                path.push(second.to_string());
            }
            out.insert(path);
        }

        let mut paths = BTreeSet::new();
        let mut in_fence = false;
        for line in markdown.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("```") {
                in_fence = !in_fence;
                continue;
            }
            if in_fence {
                push_cmd_tokens(trimmed, &mut paths);
                continue;
            }
            let mut rest = line;
            while let Some(start) = rest.find('`') {
                let after = &rest[start + 1..];
                let Some(end) = after.find('`') else {
                    break;
                };
                push_cmd_tokens(&after[..end], &mut paths);
                rest = &after[end + 1..];
            }
        }
        paths
    }

    // 1. Negative self-checks: proposal-era wording is caught, and a fake nested CLI subcommand
    //    routed through `extract_anvil_cli_paths` fails `--help`.
    assert!(
        reject_proposal_era_closing_wording(
            "synthetic",
            "Status: Proposed until verified (not yet shipped in the current engine)."
        )
        .is_err()
    );
    assert!(
        reject_proposal_era_closing_wording(
            "synthetic",
            "See [proposed closing procedure](#proposed-closing-procedure)."
        )
        .is_err()
    );
    assert!(
        reject_proposal_era_closing_wording(
            "synthetic",
            "and the proposed [closing review](architecture.md#closing-review)."
        )
        .is_err()
    );

    let root = repo_root();
    let temp = tempfile::tempdir().unwrap();
    fs::create_dir_all(temp.path().join("repo")).unwrap();
    fs::create_dir_all(temp.path().join("home")).unwrap();
    let bogus_paths = extract_anvil_cli_paths("Run `anvil-rs prd bogus-nonexistent-subcmd` now.");
    assert!(
        bogus_paths.contains(&vec![
            "prd".to_string(),
            "bogus-nonexistent-subcmd".to_string()
        ]),
        "negative check: extractor must preserve invalid nested subcommands, got: {bogus_paths:?}"
    );
    for bogus_path in &bogus_paths {
        let mut args = bogus_path.clone();
        args.push("--help".to_string());
        let bogus_help = sandbox_command(&temp)
            .args(&args)
            .output()
            .expect("run anvil-rs bogus --help");
        assert!(
            !bogus_help.status.success(),
            "negative check: nonexistent subcommand `anvil-rs {}` must fail `--help`",
            bogus_path.join(" ")
        );
    }

    // 2. All six entry-point docs reject proposal-era wording and describe shipped closing behavior.
    let arch_md = fs::read_to_string(root.join("docs/architecture.md")).unwrap();
    let closing_md = fs::read_to_string(root.join("docs/closing-review.md")).unwrap();
    for entry in [
        "README.md",
        "docs/architecture.md",
        "docs/closing-review.md",
        "docs/prd-template.md",
        "docs/web-setup.md",
        "docs/container-deployment.md",
    ] {
        let content = fs::read_to_string(root.join(entry)).unwrap();
        reject_proposal_era_closing_wording(entry, &content).unwrap();
    }

    // `docs/architecture.md` documents all 6 R012 delivery states, D006, real wire values, and guards.
    for required in [
        "## Closing procedure",
        "closing_reviewer",
        "anvil-rs prd close",
        "ANVIL_RS_CLOSING=1",
        "closing_review_read_only",
        "closing_review_recorded",
        "refs/anvil/closing/",
        "D006",
        "12 MCP tools",
        "`building`",
        "`waiting_to_land`",
        "`in_review`",
        "`open_findings`",
        "`delivered`",
        "`not_reviewed`",
        "`fix_it`",
        "`leave_it`",
        "GET /api/v2/repositories/{repository_id}/prds/{prd_id}",
        "GET /api/v2/inbox",
        "POST /api/v2/repositories/{repository_id}/prds/{prd_id}/closing-findings/{finding_id}/decision",
    ] {
        assert!(
            arch_md.contains(required),
            "docs/architecture.md missing required shipped closing detail: {required}"
        );
    }
    for nonexistent_decision in ["fix_now", "make_task"] {
        assert!(
            !arch_md.contains(nonexistent_decision) && !closing_md.contains(nonexistent_decision),
            "closing docs must not cite nonexistent owner decision `{nonexistent_decision}`"
        );
    }

    // 3. Every `anvil-rs` command documented in `docs/architecture.md` and `docs/closing-review.md`
    //    must parse cleanly via the real `anvil-rs` CLI `--help`.
    let mut cli_paths = extract_anvil_cli_paths(&arch_md);
    cli_paths.extend(extract_anvil_cli_paths(&closing_md));
    assert!(
        cli_paths.contains(&vec!["prd".to_string(), "close".to_string()]),
        "expected `anvil-rs prd close` to be documented and extracted; got {cli_paths:?}"
    );
    assert!(
        cli_paths.contains(&vec!["status".to_string()]),
        "expected `anvil-rs status` to be documented and extracted; got {cli_paths:?}"
    );
    assert!(
        cli_paths.contains(&vec!["prd".to_string(), "show".to_string()]),
        "expected `anvil-rs prd show` to be documented and extracted; got {cli_paths:?}"
    );
    for path in &cli_paths {
        let mut args = path.clone();
        args.push("--help".to_string());
        let out = sandbox_command(&temp)
            .args(&args)
            .output()
            .unwrap_or_else(|e| panic!("failed to run anvil-rs {}: {e}", args.join(" ")));
        assert!(
            out.status.success(),
            "documented CLI command `anvil-rs {}` failed `--help`: stderr={}",
            path.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 4. Both `docs/architecture.md` and `docs/closing-review.md` include the worked mixed-result
    //    example matching `crates/anvil-cli/tests/closing_journey_tdd.rs` (4 outcomes -> delivered).
    for (doc_name, content) in [
        ("docs/architecture.md", &arch_md),
        ("docs/closing-review.md", &closing_md),
    ] {
        for detail in [
            "closing_journey_tdd.rs",
            "Ledger export drops trailing record on close",
            "Routine whitespace cleanup in unrelated helper",
            "False alarm on stable header format",
            "Legacy archive reader truncates oversized rows",
            "unconfirmed",
            "leave_it",
            "delivered",
        ] {
            assert!(
                content.contains(detail),
                "{doc_name} worked example missing T108 journey detail: {detail}"
            );
        }
    }
}
