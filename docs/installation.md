# Installation & Harnesses

Install the standalone `anvil-rs` Rust binary and connect your coding-agent harness in minutes. Every official release installer verifies `SHA256SUMS.txt` before extracting.

## Install `anvil-rs`

Choose your operating system below. Each installer detects your architecture, downloads the matching release archive and `SHA256SUMS.txt`, and verifies the SHA-256 digest before extracting.

The examples below use `v0.2.0`. To pin a version, choose a tag listed in [GitHub Releases](https://github.com/fakoli/anvil-state-rs/releases).

=== "macOS"

    Install the latest release (default directory: `~/.local/bin`):

    ```sh
    curl -fsSL https://raw.githubusercontent.com/fakoli/anvil-state-rs/main/install.sh | sh
    ```

    Pin a specific release tag or choose a custom install directory:

    ```sh
    curl -fsSL https://raw.githubusercontent.com/fakoli/anvil-state-rs/main/install.sh \
      | sh -s -- --version v0.2.0 --install-dir /usr/local/bin
    ```

    If `~/.local/bin` is not yet on your `PATH`, add it to `~/.zshrc`:

    ```sh
    export PATH="$HOME/.local/bin:$PATH"
    ```

    Verify the binary runs:

    ```sh
    anvil-rs --version
    anvil-rs --help
    ```

=== "Linux"

    Install the latest release (default directory: `~/.local/bin`):

    ```sh
    curl -fsSL https://raw.githubusercontent.com/fakoli/anvil-state-rs/main/install.sh | sh
    ```

    Pin a specific release tag or choose a custom install directory:

    ```sh
    curl -fsSL https://raw.githubusercontent.com/fakoli/anvil-state-rs/main/install.sh \
      | sh -s -- --version v0.2.0 --install-dir /usr/local/bin
    ```

    You can also pass `ANVIL_RS_VERSION=v0.2.0` and `ANVIL_RS_INSTALL_DIR=/usr/local/bin` via environment variables.

    If `~/.local/bin` is not yet on your `PATH`, add it to `~/.bashrc` (or your shell profile):

    ```sh
    export PATH="$HOME/.local/bin:$PATH"
    ```

    Verify the binary runs:

    ```sh
    anvil-rs --version
    anvil-rs --help
    ```

=== "Windows (PowerShell)"

    Install the latest release (default directory: `$HOME\.local\bin`):

    ```powershell
    irm https://raw.githubusercontent.com/fakoli/anvil-state-rs/main/install.ps1 | iex
    ```

    Pin a version or target directory:

    ```powershell
    $env:ANVIL_RS_VERSION = 'v0.2.0'
    irm https://raw.githubusercontent.com/fakoli/anvil-state-rs/main/install.ps1 | iex
    ```

    Or download `install.ps1` and run `.\install.ps1 -Version v0.2.0 -InstallDir <dir>`.

    If `$HOME\.local\bin` is not yet on your `PATH`, add it for the current session or persistently for your user account:

    ```powershell
    $installDir = Join-Path $HOME '.local\bin'
    $env:PATH = "$installDir;$env:PATH"
    $userPath = [Environment]::GetEnvironmentVariable('PATH', 'User')
    [Environment]::SetEnvironmentVariable('PATH', (@($installDir, $userPath) | Where-Object { $_ }) -join ';', 'User')
    ```

    Verify the binary runs:

    ```powershell
    anvil-rs --version
    anvil-rs --help
    ```

### Prebuilt GitHub Releases binaries

Download platform archives (`linux x86_64/arm64`, `macos arm64/x86_64`, `windows x86_64`) and `SHA256SUMS.txt` directly from [GitHub Releases](https://github.com/fakoli/anvil-state-rs/releases).

### Build from source with Cargo

Requires Rust `1.89` or newer (Edition 2024):

```sh
cargo install --git https://github.com/fakoli/anvil-state-rs --tag v0.2.0 anvil-cli --locked
```

### Container image

GitHub Releases provides native binaries. For Docker, clone the repository and build the image locally from its Dockerfile.

```sh
git clone https://github.com/fakoli/anvil-state-rs.git
cd anvil-state-rs
docker build -t anvil-rs:local .
docker run --rm --read-only --network none anvil-rs:local --version
```

For a specific release, run `git checkout v0.2.0` (or another release tag) before `docker build`. Follow the [container guide](container-deployment.md) to start the Web Workbench.

## Cross-OS install smoke test

CI runs `scripts/install_smoke.py` on Linux, macOS, and Windows for every pull request. In a temporary directory, the test checks that the installer rejects a bad checksum, installs `anvil-rs`, and completes a small task and a planned PRD task.

The test waits for `submit --wait` to return before it fast-forwards the test repository to the PRD commit. It checks `status` until the closing worker stops, then runs `list` and `doctor`. The test uses an empty owner configuration and needs no model. For a live Pi test, follow [Closing review](https://github.com/fakoli/anvil-state-rs/blob/main/docs/closing-review.md).

To smoke-test the latest published GitHub Release on your machine without touching your existing install or state directory:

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
