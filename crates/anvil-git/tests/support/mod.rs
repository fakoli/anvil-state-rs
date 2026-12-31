//! Git CLI fixtures provide an independent oracle for native plumbing tests.
use std::fs;
use std::path::Path;
use std::process::Command;

#[track_caller]
pub fn git_fixture(dir: &Path, args: &[&str]) -> String {
    let mut command = Command::new("git");
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("GIT_") {
            command.env_remove(key);
        }
    }
    let out = command
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Anvil Test")
        .env("GIT_AUTHOR_EMAIL", "anvil@example.test")
        .env("GIT_COMMITTER_NAME", "Anvil Test")
        .env("GIT_COMMITTER_EMAIL", "anvil@example.test")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(args)
        .output()
        .expect("git binary must be available for test fixture setup");
    assert!(
        out.status.success(),
        "git {:?} failed in {}: stdout={}, stderr={}",
        args,
        dir.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

pub fn initialize_repo(dir: &Path, files: &[(&str, &str)]) {
    fs::create_dir_all(dir).unwrap();
    git_fixture(dir, &["init", "-b", "main"]);
    for (name, content) in files {
        let path = dir.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }
    git_fixture(dir, &["add", "."]);
    git_fixture(dir, &["commit", "-m", "initial commit"]);
}

pub fn git_head(dir: &Path) -> String {
    git_fixture(dir, &["rev-parse", "HEAD"])
}

#[track_caller]
pub fn add_worktree(dir: &Path, branch: &str, path: &Path) {
    git_fixture(
        dir,
        &["worktree", "add", "-b", branch, path.to_str().unwrap()],
    );
}

#[track_caller]
pub fn commit_file(dir: &Path, file: &str, content: &str, message: &str) {
    fs::write(dir.join(file), content).unwrap();
    git_fixture(dir, &["add", file]);
    git_fixture(dir, &["commit", "-m", message]);
}

#[track_caller]
pub fn assert_strict_json<T>(value: &T)
where
    T: serde::Serialize + serde::de::DeserializeOwned + std::fmt::Debug + PartialEq,
{
    let mut json = serde_json::to_value(value).unwrap();
    assert_eq!(&serde_json::from_value::<T>(json.clone()).unwrap(), value);
    json["unexpected"] = serde_json::json!(true);
    assert!(
        serde_json::from_value::<T>(json).is_err(),
        "{}",
        std::any::type_name::<T>()
    );
}
