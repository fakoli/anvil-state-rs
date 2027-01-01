# Installation & Harnesses

Install the CLI and stdio MCP server together. For a team, use one [Central Hub](hub-mode.md). Standalone projects need no server or key.

## Install `anvil-rs`

On macOS and Linux, `install.sh` selects the native archive for your architecture and verifies it against `SHA256SUMS.txt` before extracting to `~/.local/bin`.

=== "macOS"

    ```sh
    curl -fsSL https://raw.githubusercontent.com/fakoli/anvil-state-rs/main/install.sh | sh
    anvil-rs --version
    ```

    If needed, add `export PATH="$HOME/.local/bin:$PATH"` to `~/.zshrc` and open a new shell.

=== "Linux"

    ```sh
    curl -fsSL https://raw.githubusercontent.com/fakoli/anvil-state-rs/main/install.sh | sh
    anvil-rs --version
    ```

    If needed, add `export PATH="$HOME/.local/bin:$PATH"` to your shell profile and open a new shell.

=== "Windows (Linux container)"

    On Windows, `anvil-rs` runs only in a Linux container. Set Docker Desktop to Linux container mode. If you already have a checkout, start at `docker build` in its root.

    ```sh
    git clone https://github.com/fakoli/anvil-state-rs.git
    cd anvil-state-rs
    docker build -t anvil-rs:local .
    docker run --rm --read-only --network none anvil-rs:local --version
    ```

    Follow the [container guide](container-deployment.md) to start the Web Workbench and persist state. Run CLI commands inside the Linux container.

## Connect to the Hub

[Enroll the project on the Hub](hub-mode.md#enroll-projects-on-the-hub) once, then [configure each client](hub-mode.md#connect-a-client). For a shared Hub, set the HTTPS origin, a distinct `host_id` and a protected `api_key_file` in the operator's config. A trusted loopback Hub can accept keyless connections.

Run `anvil-rs status --json` in the checkout and verify `"mode":"hub"` before claiming work. A connection failure stops the client. For a new standalone project, follow [Getting Started](getting-started.md).

## Native installation options

[GitHub Releases](https://github.com/fakoli/anvil-state-rs/releases) lists macOS and Linux archives for x86_64 and arm64, plus `SHA256SUMS.txt` for direct downloads. To choose a specific release and install directory, use a published tag.

```sh
curl -fsSL https://raw.githubusercontent.com/fakoli/anvil-state-rs/main/install.sh | sh -s -- --version v0.2.0 --install-dir /usr/local/bin
```

You can also set `ANVIL_RS_VERSION=v0.2.0` and `ANVIL_RS_INSTALL_DIR`. To build from source with Rust 1.89 or newer, use Cargo.

```sh
cargo install --git https://github.com/fakoli/anvil-state-rs --tag v0.2.0 anvil-cli --locked
```

On macOS and Linux, `scripts/install_smoke.py` checks that the installer rejects a bad checksum and verifies a clean installation with two tasks. To test the latest published release in a temporary directory, run the following command from this repository.

```sh
python3 scripts/install_smoke.py --live-version latest
```

## Connect a coding-agent harness

From the project root, preview the paths, `server_spec` and any native commands.

```sh
anvil-rs install codex --json
```

After reviewing the preview, run `anvil-rs install codex --write`. Replace `codex` with your target. By default, the installer registers the local `anvil-rs` stdio server and adds a marked block of project instructions. Use `--pin-root` in both commands to pin the checkout, `--binary <PATH>` for an absolute executable path or `--no-instructions` to skip the block.

| Target | Instructions | Native registration |
| --- | --- | --- |
| `codex` | `AGENTS.md` | Always uses `codex mcp add`. |
| `claude-code` (`claude`) | `CLAUDE.md` | `--native` uses `claude mcp add`. |
| `pi` (`pi-coding-agent`) | `AGENTS.md` | `--package <SPEC>` or `ANVIL_RS_PI_PACKAGE` selects a dedicated package for `pi install -l`. |
| `antigravity` (`agy`) | `AGENTS.md` | `--plugin-dir <DIR>` or `ANVIL_RS_ANTIGRAVITY_PLUGIN` selects a plugin named `anvil-rs` in `plugin.json`. |

### Retry or undo setup

Check the registration result. If the executable is missing, restore it and repeat the write. After a failed or interrupted command, inspect the harness for partial changes first. Repeat writes skip unchanged files and successful commands, so reconcile any later external edits directly in the harness.

For Codex, run `anvil-rs install codex --rollback`. Use the original target, project and Rust home. The install record and lock live under `$ANVIL_RS_HOME` (default `~/.anvil-rs`). Backups use `.anvil-rs-bak`. Only successful native registrations qualify for automatic removal.

## Next steps

- Follow the eight-command [Getting Started](getting-started.md) walkthrough.
- Learn how Anvil stores and shares state across worktrees in [Where State Lives](state-location.md).
- Review canonical terms in the [Glossary](glossary.md).
