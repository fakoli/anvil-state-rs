use std::process::Command;

pub fn isolate_cli(cmd: &mut Command) {
    let prefixes = [
        "GIT_",
        "ANVIL_",
        "CLAUDE",
        "CODEX_",
        "ANTIGRAVITY_",
        "AGY_",
        "PI_",
        "XDG_",
    ];
    for (key, _) in std::env::vars_os() {
        let name = key.to_string_lossy();
        if prefixes.iter().any(|prefix| name.starts_with(prefix)) {
            cmd.env_remove(key);
        }
    }
    cmd.env("GIT_CONFIG_NOSYSTEM", "1").env(
        "GIT_CONFIG_GLOBAL",
        if cfg!(windows) { "NUL" } else { "/dev/null" },
    );
}
