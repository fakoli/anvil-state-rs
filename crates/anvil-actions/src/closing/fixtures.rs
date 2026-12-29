//! Run approved Cargo tests with a disposable home, build tree and network namespace.

use std::path::Path;
use std::process::Command;

use anvil_core::config::ClosingFixtureInputs;

use super::{Refusal, RefusalKind};

fn unavailable(reason: &str) -> Refusal {
    Refusal::new(RefusalKind::IoError).with_detail(reason.to_owned())
}

#[cfg(not(target_os = "linux"))]
pub(super) fn command(
    _inputs: &ClosingFixtureInputs,
    _checkout: &Path,
    _args: &[&str],
    _low_priority: bool,
) -> Result<Command, Refusal> {
    Err(unavailable(
        "isolated Cargo tests require Linux and Bubblewrap",
    ))
}

#[cfg(target_os = "linux")]
pub(super) fn command(
    inputs: &ClosingFixtureInputs,
    checkout: &Path,
    args: &[&str],
    low_priority: bool,
) -> Result<Command, Refusal> {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    let plain_dir = |path: &Path| fs::symlink_metadata(path).is_ok_and(|m| m.is_dir());
    let plain_file = |path: &Path| fs::symlink_metadata(path).is_ok_and(|m| m.is_file());
    if !checkout.is_absolute()
        || !fs::symlink_metadata(checkout)
            .is_ok_and(|m| m.is_dir() && m.permissions().mode() & 0o077 == 0)
        || !plain_dir(&checkout.join(".git"))
    {
        return Err(unavailable("isolated Cargo tests need a private checkout"));
    }
    let toolchain = &inputs.toolchain;
    if !toolchain.is_absolute()
        || !plain_dir(toolchain)
        || !plain_dir(&toolchain.join("bin"))
        || !plain_dir(&toolchain.join("lib"))
        || !plain_file(&toolchain.join("bin/cargo"))
        || !plain_file(&toolchain.join("bin/rustc"))
    {
        return Err(unavailable("invalid isolated Rust toolchain"));
    }
    // Accept a dedicated cargo vendor export. Cargo validates package checksums.
    let invalid_vendor =
        || unavailable("isolated Cargo tests require a dedicated vendor directory");
    if !inputs.vendor.is_absolute() || !plain_dir(&inputs.vendor) {
        return Err(invalid_vendor());
    }
    let mut packages = fs::read_dir(&inputs.vendor)
        .map_err(|_error| invalid_vendor())?
        .peekable();
    if packages.peek().is_none() {
        return Err(invalid_vendor());
    }
    for entry in packages {
        let package = entry.map_err(|_error| invalid_vendor())?.path();
        if !plain_dir(&package) || !plain_file(&package.join(".cargo-checksum.json")) {
            return Err(invalid_vendor());
        }
    }

    let mut cmd = Command::new("/usr/bin/bwrap");
    cmd.env_clear();
    cmd.args([
        "--unshare-all",
        "--unshare-user",
        "--disable-userns",
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--size",
    ]);
    cmd.arg(super::DEFAULT_MAX_BUILD_DIR_BYTES.to_string());
    cmd.args([
        "--tmpfs",
        "/tmp",
        "--dir",
        "/tmp/home",
        "--dir",
        "/tmp/home/.cargo",
        "--dir",
        "/tmp/target",
    ]);

    for dir in [
        "/usr/bin",
        "/usr/lib",
        "/usr/lib64",
        "/usr/include",
        "/usr/libexec/gcc",
        "/usr/share/git-core",
    ] {
        if Path::new(dir).is_dir() {
            cmd.args(["--ro-bind", dir, dir]);
        }
    }

    cmd.args([
        "--symlink",
        "usr/bin",
        "/bin",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib64",
        "/lib64",
        "--symlink",
        "/usr/bin/gcc",
        "/etc/alternatives/cc",
    ]);

    cmd.arg("--ro-bind")
        .arg(inputs.toolchain.join("bin"))
        .arg("/rust/bin");
    cmd.arg("--ro-bind")
        .arg(inputs.toolchain.join("lib"))
        .arg("/rust/lib");
    cmd.arg("--ro-bind").arg(&inputs.vendor).arg("/vendor");
    cmd.arg("--ro-bind").arg(checkout).arg("/src");
    cmd.args([
        "--tmpfs",
        "/src/.git",
        "--remount-ro",
        "/src/.git",
        "--chdir",
        "/src",
    ]);

    for (key, value) in [
        ("HOME", "/tmp/home"),
        ("CARGO_HOME", "/tmp/home/.cargo"),
        ("PATH", "/rust/bin:/usr/bin:/bin"),
        ("CARGO_TARGET_DIR", "/tmp/target"),
        ("CARGO_PROFILE_TEST_DEBUG", "0"),
        ("CARGO_BUILD_JOBS", "8"),
        ("CARGO_INCREMENTAL", "0"),
        ("NO_COLOR", "1"),
        ("CARGO_NET_OFFLINE", "true"),
        ("GIT_CONFIG_NOSYSTEM", "1"),
    ] {
        cmd.args(["--setenv", key, value]);
    }

    cmd.arg("--");
    if low_priority {
        cmd.args(["/usr/bin/nice", "-n", "10"]);
    }
    cmd.args([
        "/rust/bin/cargo",
        "--config",
        r#"source.crates-io.replace-with="vendored-sources""#,
        "--config",
        r#"source.vendored-sources.directory="/vendor""#,
        "--frozen",
    ]);
    cmd.args(args);
    Ok(cmd)
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
