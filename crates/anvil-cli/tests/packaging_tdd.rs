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
            && release_slo_script.contains(
                "cli_tdd_v02_parity_describe_cold_start_and_all_eight_capabilities_end_to_end"
            )
            && release_slo_script
                .contains("serve_cli_tdd_1000_task_snapshot_and_non_server_cli_hook_fast_path"),
        "ci.yml release SLO step must run cold-start and 1,000-task snapshot SLOs single-threaded"
    );
    let tokens: Vec<&str> = debug_test_script.split_whitespace().collect();
    for pair in tokens.windows(2) {
        if pair[0] == "--skip" {
            let skipped_test = pair[1].trim_end_matches('\\');
            assert!(
                release_slo_script.contains(skipped_test),
                "ci.yml skips {skipped_test:?} in debug tests without executing it in the --release SLO step"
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
        "cargo clippy --workspace --all-targets -- -D warnings",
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

    // 2. Cross-OS maturin py3-none-* wheels job.
    let wheels = jobs
        .get("wheels")
        .expect("release.yml must define wheels job");
    assert!(
        wheels.get("permissions").is_none(),
        "wheels job must inherit read-only permissions"
    );
    assert_needs_contains(wheels, "preflight", "wheels");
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
        "ghp_",
        "pypi-Ag",
        "-----BEGIN ",
        "sk-ant-",
        "AKIA",
    ];
    for rel in [
        "pyproject.toml",
        ".github/workflows/ci.yml",
        ".github/workflows/release.yml",
        "apps/web/playwright.config.ts",
    ] {
        let content =
            fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("missing {rel}: {e}"));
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
