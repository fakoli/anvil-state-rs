#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;
use std::path::Path;
use std::process::Command;

fn workspace_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .unwrap()
}

fn assert_crate_removed(name: &str) {
    let root = workspace_root();
    let manifest = fs::read_to_string(root.join("Cargo.toml")).unwrap();
    let lockfile = fs::read_to_string(root.join("Cargo.lock")).unwrap();
    assert!(
        !manifest.contains(name),
        "{name} remains in the workspace manifest"
    );
    assert!(
        !lockfile.contains(&format!("name = \"{name}\"")),
        "{name} remains in Cargo.lock"
    );
    let crate_manifest = root.join("crates").join(name).join("Cargo.toml");
    assert!(!crate_manifest.try_exists().unwrap(), "{name} still exists");
}

#[test]
fn gap_mkt_a_11_disconnected_github_sync_crate_is_removed() {
    assert_crate_removed("anvil-sync");
}

#[test]
fn gap_history_10_llm_crate_is_removed() {
    assert_crate_removed("anvil-llm");
}

// Cargo reports the original package name even for renamed, optional and target-specific dependencies.
fn check_workspace_dependencies(root: &Path) -> Result<(), String> {
    const RETIRED_CRATES: [&str; 2] = ["anvil-sync", "anvil-llm"];
    let output = Command::new(env!("CARGO"))
        .current_dir(root)
        .args([
            "metadata",
            "--locked",
            "--offline",
            "--no-deps",
            "--format-version",
            "1",
        ])
        .output()
        .expect("run cargo metadata");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let metadata: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    for member in metadata["packages"].as_array().unwrap() {
        let member_name = member["name"].as_str().unwrap();
        if RETIRED_CRATES.contains(&member_name) {
            return Err(format!("{member_name} is a workspace member"));
        }
        for dependency in member["dependencies"].as_array().unwrap() {
            let name = dependency["name"].as_str().unwrap();
            if RETIRED_CRATES.contains(&name) {
                return Err(format!("{member_name} depends on {name}"));
            }
        }
    }
    Ok(())
}

#[test]
fn gap_history_5_retired_crates_are_neither_workspace_members_nor_dependencies() {
    check_workspace_dependencies(workspace_root()).unwrap();
}

#[test]
fn dependency_guard_rejects_restored_crates_even_under_an_alias() {
    let fixture = tempfile::tempdir().unwrap();
    let root = fixture.path();
    fs::create_dir(root.join("retired")).unwrap();
    fs::write(root.join("lib.rs"), "").unwrap();
    fs::write(root.join("retired/lib.rs"), "").unwrap();
    for name in ["anvil-sync", "anvil-llm"] {
        fs::write(
            root.join("retired/Cargo.toml"),
            format!("[package]\nname = '{name}'\nversion = '0.1.0'\n[lib]\npath = 'lib.rs'\n"),
        )
        .unwrap();
        fs::write(
            root.join("Cargo.toml"),
            format!(
                r#"[workspace]
exclude = ["retired"]
[package]
name = "fixture"
version = "0.1.0"
[lib]
path = "lib.rs"
[dependencies]
restored = {{ package = "{name}", path = "retired", optional = true }}
"#
            ),
        )
        .unwrap();
        assert_eq!(
            check_workspace_dependencies(root),
            Err(format!("fixture depends on {name}"))
        );
    }
}
