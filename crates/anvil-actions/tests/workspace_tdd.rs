#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::Path;
use std::process::Command;

use anvil_actions::RefusalKind;
use anvil_actions::workspace::{resolve_workspace, resolve_workspace_lenient_config};
use anvil_core::StateLayout;

// Run with a disposable Rust home without mutating process-global variables.
#[test]
fn shared_resolver_explains_precedence_and_keeps_invalid_config_visible() {
    const CHILD: &str = "ANVIL_TEST_WORKSPACE_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let directory = tempfile::tempdir().unwrap();
        let result = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "shared_resolver_explains_precedence_and_keeps_invalid_config_visible",
            ])
            .current_dir(directory.path())
            .env(CHILD, "1")
            .env("ANVIL_RS_HOME", directory.path().join("home"))
            .env_remove("ANVIL_STATE_LAYOUT")
            .status()
            .unwrap();
        assert!(result.success());
        return;
    }
    let root = std::env::current_dir().unwrap();
    fs::create_dir("project").unwrap();
    fs::create_dir("project/.git").unwrap();
    fs::create_dir("project/subdir").unwrap();
    let cwd = Some(Path::new("project/subdir"));
    let default = resolve_workspace(cwd, None, None).unwrap();
    assert!(default.state_dir.starts_with(root.join("home/workspaces")));
    assert_eq!(default.checkout_root, root.join("project"));
    assert!(default.state_reason.contains("home"));
    let local = root.join("project/.anvil-rs");
    fs::create_dir(&local).unwrap();
    fs::write(local.join("events.jsonl"), "").unwrap();
    let existing = resolve_workspace(cwd, None, None).unwrap();
    assert_eq!(existing.state_dir, local);
    assert!(existing.state_reason.contains("initialized"));
    let direct =
        resolve_workspace(cwd, Some(Path::new("custom")), Some(StateLayout::Home)).unwrap();
    assert_eq!(direct.state_dir, root.join("project/subdir/custom"));
    assert!(direct.state_reason.contains("explicit"));
    let invalid = resolve_workspace(cwd, Some(Path::new(".anvil")), None).unwrap_err();
    assert_eq!(invalid.kind, RefusalKind::InvalidStateRoot);
    fs::write(local.join("config.yaml"), "state_layout: invalid").unwrap();
    let invalid = resolve_workspace(cwd, None, None).unwrap_err();
    assert_eq!(invalid.code(), "config_error");
    let (diagnostic, error) = resolve_workspace_lenient_config(cwd, None).unwrap();
    assert!(error.is_some());
    assert_eq!(diagnostic.state_dir, local);
}
