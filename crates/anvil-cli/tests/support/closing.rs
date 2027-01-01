//! Disposable closing projects. The CLI, MCP and reviewer stubs share one isolated home.
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[path = "stdio.rs"]
pub mod stdio;
pub use stdio::StdioMcpProcess;

#[path = "command.rs"]
pub mod command;
pub use command::CliCommand;
use command::isolated_command;

pub const ANVIL: &str = env!("CARGO_BIN_EXE_anvil-rs");

#[derive(Debug)]
pub struct Project {
    _dir: tempfile::TempDir,
    pub root: PathBuf,
    pub repo: PathBuf,
    pub home: PathBuf,
    pub state: PathBuf,
}

impl Project {
    pub fn empty() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = anvil_core::canonicalize_local_path(dir.path()).unwrap();
        let repo = root.join("repo");
        let home = root.join("home");
        fs::create_dir(&repo).unwrap();
        fs::create_dir_all(home.join("bin")).unwrap();
        git(&repo, &home, &["init", "-q", "-b", "main"]);
        Self {
            _dir: dir,
            state: root.join("state"),
            root,
            repo,
            home,
        }
    }

    pub fn cli(&self) -> Command {
        cli(&self.repo, &self.home, &self.state)
    }

    pub fn snapshot(&self, name: &str) -> PathBuf {
        let output = self.root.join(name);
        self.cli()
            .json(&["snapshot", "create", "--out", output.to_str().unwrap()]);
        output
    }

    pub fn restore(&self, snapshot: &Path, name: &str) -> PathBuf {
        let state = self.root.join(name);
        self.cli().json(&[
            "snapshot",
            "restore",
            snapshot.to_str().unwrap(),
            "--target-state-dir",
            state.to_str().unwrap(),
        ]);
        state
    }

    pub fn pytest_attempts(&self, file: &str) -> Vec<String> {
        let prefix = format!("{file} ");
        fs::read_to_string(self.home.join("bin/attempts"))
            .unwrap()
            .lines()
            .filter_map(|line| line.strip_prefix(&prefix).map(str::to_owned))
            .collect()
    }

    pub fn git(&self, args: &[&str]) -> String {
        git(&self.repo, &self.home, args)
    }
}

pub fn cli(cwd: &Path, home: &Path, state: &Path) -> Command {
    let mut cmd = isolated_command(ANVIL, cwd, home);
    #[cfg(unix)]
    let path = "/usr/bin:/bin";
    #[cfg(windows)]
    let path = std::env::var_os("PATH").unwrap_or_default();
    let paths = std::iter::once(home.join("bin")).chain(std::env::split_paths(&path));
    cmd.env("PATH", std::env::join_paths(paths).unwrap())
        .env("ANVIL_RS_HOME", home.join(".anvil-rs"))
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .arg("--state-dir")
        .arg(state);
    cmd
}

#[track_caller]
pub fn git(dir: &Path, home: &Path, args: &[&str]) -> String {
    let out = isolated_command("git", dir, home)
        .env("GIT_AUTHOR_NAME", "Anvil Test")
        .env("GIT_AUTHOR_EMAIL", "anvil@example.test")
        .env("GIT_COMMITTER_NAME", "Anvil Test")
        .env("GIT_COMMITTER_EMAIL", "anvil@example.test")
        .args(args)
        .output()
        .expect("spawn git");
    assert!(
        out.status.success(),
        "git {args:?} in {} failed: {} {}",
        dir.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

pub fn stub(bin: &Path, name: &str, script: &str) {
    let path = bin.join(name);
    #[cfg(windows)]
    fs::write(path.with_extension("cmd"), script.replace('\n', "\r\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::write(&path, script).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

// A named test over a real tracked input. Both reporters run the same condition
// as the Python file and reject missing tests rather than inventing a pass.
#[derive(Debug)]
pub struct PytestCase {
    pub file: &'static str,
    pub name: &'static str,
    pub marker: &'static str,
}

impl PytestCase {
    pub fn write(&self, repo: &Path, input: &str) {
        fs::create_dir_all(repo.join("tests")).unwrap();
        let source = format!(
            "def {}():\n    assert '{}' in open('{input}').read()\n",
            self.name, self.marker
        );
        fs::write(repo.join(self.file), source).unwrap();
    }
}

pub fn pytest(bin: &Path, input: &str, cases: &[PytestCase]) {
    #[cfg(unix)]
    let mut script = String::from(
        r#"#!/bin/sh
set -eu
for arg in "$@"; do
    case "$arg" in -*) ;; *) file="$arg" ;; esac
done
test -f "$file" || exit 2
case "$file" in
"#,
    );
    #[cfg(windows)]
    // The journey supplies one relative file followed by pytest's report flags.
    // Use the native path for IO and the original slash form in pytest node IDs.
    let mut script = String::from(
        r#"@echo off
setlocal
set "file=%~1"
set "file=%file:\=/%"
set "marker="
if not exist "%~f1" exit /b 2
"#,
    );
    for PytestCase { file, name, marker } in cases {
        #[cfg(unix)]
        script.push_str(&format!("{file}) name={name}; marker={marker} ;;\n"));
        #[cfg(windows)]
        script.push_str(&format!(
            "if \"%file%\"==\"{file}\" (\n  set \"name={name}\"\n  set \"marker={marker}\"\n)\n"
        ));
    }
    #[cfg(unix)]
    script.push_str(&format!(
        r#"*) exit 2 ;;
esac
grep -Fq "$name" "$file" && grep -Fq "$marker" "$file" || exit 2
test -f {input} || exit 2
if grep -Fq "$marker" {input}; then
    echo "$file pass" >> "$(dirname "$0")/attempts"
    echo "PASSED $file::$name"
    echo "1 passed in 0.01s"
else
    echo "$file fail" >> "$(dirname "$0")/attempts"
    echo "$file:2: AssertionError"
    echo "FAILED $file::$name - AssertionError: missing $marker"
    echo "1 failed in 0.01s"
    exit 1
fi
"#
    ));
    #[cfg(windows)]
    script.push_str(&format!(
        r#"if not defined marker exit /b 2
findstr /l /c:"%name%" <"%~f1" >nul || exit /b 2
findstr /l /c:"%marker%" <"%~f1" >nul || exit /b 2
if not exist "{input}" exit /b 2
findstr /l /c:"%marker%" <"{input}" >nul
if errorlevel 2 exit /b 2
if errorlevel 1 (
  >>"%~dp0attempts" echo %file% fail
  echo %file%:2: AssertionError
  echo FAILED %file%::%name% - AssertionError: missing %marker%
  echo 1 failed in 0.01s
  exit /b 1
)
>>"%~dp0attempts" echo %file% pass
echo PASSED %file%::%name%
echo 1 passed in 0.01s
exit /b 0
"#,
        input = input.replace('/', "\\")
    ));
    stub(bin, "pytest", &script);
}

pub fn mcp(repo: &Path, home: &Path, state: &Path) -> StdioMcpProcess {
    StdioMcpProcess::connect(
        cli(repo, home, state).arg("mcp"),
        "2024-11-05",
        "closing-journey-test",
        "1.0",
    )
}

pub fn wait_until(
    label: &str,
    timeout_secs: u64,
    mut pending: impl FnMut() -> Option<&'static str>,
) {
    let started = std::time::Instant::now();
    while let Some(reason) = pending() {
        assert!(
            started.elapsed().as_secs() < timeout_secs,
            "timed out after {timeout_secs}s waiting for {label} ({reason})"
        );
        std::thread::sleep(std::time::Duration::from_millis(35));
    }
}

pub fn wait_for_idle(state_dir: &Path, phase: &str) {
    let selected = state_dir.join("check-runner/closing-selected.json");
    // One review can launch dozens of Git commands and repeat several checks.
    wait_until(phase, 60, || {
        if selected.exists() {
            return Some("selection pending");
        }
        anvil_actions::closing::inspect_closing_waiter(
            state_dir,
            anvil_actions::checks::default_is_pid_alive,
        )
        .unwrap()
        .running
        .then_some("worker still running")
    });
}
