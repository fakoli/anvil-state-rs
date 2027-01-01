# Installation & Harnesses

For a team, run one [Central Hub](hub-mode.md) to coordinate tasks and record verification results. Install `anvil-rs` on each client. The CLI and the local stdio MCP server share the same Hub settings. Git worktrees, builds and tests stay on each client.

To work standalone, leave `server` unset. No configuration is required.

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

Follow the [Hub setup guide](hub-mode.md) to enroll the project on the server. On each client, set `server` to the Hub’s HTTPS address, choose a distinct `host_id` and point `api_key_file` to a protected file (`0600`). Keep these settings outside your checkout in `$ANVIL_RS_HOME/config.yaml` (default `~/.anvil-rs/config.yaml`).

Run `anvil-rs status` in the checkout to confirm the Hub and project. If a configured Hub is unreachable, fix the connection before continuing. For a new standalone project, follow [Getting Started](getting-started.md).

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

`anvil-rs install <TARGET>` previews, applies, or rolls back MCP server registration and marked project instructions for four first-class harnesses.

| Target | Aliases | Instruction File | Native Registration |
| --- | --- | --- | --- |
| `codex` | — | `AGENTS.md` | `codex mcp add` (`--native`) |
| `claude-code` | `claude` | `CLAUDE.md` | `claude mcp add` (`--native`) |
| `pi` | `pi-coding-agent` | `AGENTS.md` | `pi install -l <spec>` (`--package`) |
| `antigravity` | `agy` | `AGENTS.md` | `agy plugin install <dir>` (`--plugin-dir`) |

### 1. Preview changes (dry-run by default)

Running `anvil-rs install` without `--write` never modifies disk. Inspect the planned file writes, MCP server spec, and native commands first:

```sh
anvil-rs install codex --json
```

### 2. Apply setup

```sh
anvil-rs install codex --write
```

Replace `codex` with `claude-code`, `pi`, or `antigravity`. By default, `anvil-rs install --write`:

- Registers the stdio MCP server named `anvil-rs` pointing to your canonical `anvil-rs` executable.
- Splices Anvil's marked agent instructions block into `CLAUDE.md` (Claude Code) or `AGENTS.md` (Codex, Pi, Antigravity).
- Saves backups of any modified files with the `.anvil-rs-bak` suffix and records the install manifest under `~/.anvil-rs` (or `$ANVIL_RS_HOME`).

### Useful install options

| Flag | Purpose |
| --- | --- |
| `--write` | Apply planned writes and native harness registrations (omit for dry-run). |
| `--rollback` | Surgically undo a prior `--write` for this target and project without discarding later user edits. |
| `--pin-root` | Pass the resolved repository root to `anvil-rs mcp` via `--cwd`. |
| `--no-instructions` | Skip splicing the marked instructions block into `AGENTS.md` or `CLAUDE.md`. |
| `--binary <PATH>` | Pin an explicit absolute path to the `anvil-rs` executable. |
| `--native` | Delegate registration to the harness's own CLI (`codex`, `claude`, `pi`, `agy`). |
| `--package <SPEC>` | Pi only: install a Pi package spec via `pi install -l <spec>` (overrides `ANVIL_RS_PI_PACKAGE`). |
| `--plugin-dir <DIR>` | Antigravity only: install a plugin directory via `agy plugin install <dir>` (overrides `ANVIL_RS_ANTIGRAVITY_PLUGIN`). |

### 3. Roll back cleanly

To undo Anvil's configuration for a target in the current repository without touching your other edits:

```sh
anvil-rs install codex --rollback
```

## Next steps

- Follow the eight-command [Getting Started](getting-started.md) walkthrough.
- Learn how Anvil stores and shares state across worktrees in [Where State Lives](state-location.md).
- Review canonical terms in the [Glossary](glossary.md).
