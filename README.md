# Anvil State-RS

Use one [Central Hub](docs/hub-mode.md) to coordinate tasks, file reservations and reviews across machines. Each agent talks to a local `anvil-rs mcp` process over stdio. Git worktrees, builds and tests stay on the machine that claimed the task.

[Documentation](https://anvilstate.com/) · [Installation](docs/installation.md) · [Daily workflow](docs/guides/delivery-loop.md) · [CLI](docs/reference/cli.md) · [MCP](docs/reference/mcp.md) · [Web Workbench](docs/web-setup.md)

## Install

### macOS and Linux

The installer verifies the native archive against `SHA256SUMS.txt` from [GitHub Releases](https://github.com/fakoli/anvil-state-rs/releases).

```sh
curl -fsSL https://raw.githubusercontent.com/fakoli/anvil-state-rs/main/install.sh | sh
```

To pin the release, use `--version v0.2.0` or `ANVIL_RS_VERSION=v0.2.0`. To build that tag from source, run the following command.

```sh
cargo install --git https://github.com/fakoli/anvil-state-rs --tag v0.2.0 anvil-cli --locked
```

### Windows

Use Docker Desktop in Linux container mode. From the root of this repository, build and check the image.

```sh
docker build -t anvil-rs:local .
docker run --rm --read-only --network none anvil-rs:local --version
```

Follow the [Windows client guide](docs/container-deployment.md#linux-container-client-on-windows) to persist your checkout and run the CLI and stdio MCP server inside Linux.

## Connect a project

| Where you work | Setup |
| --- | --- |
| Team | [Enroll the repository](docs/hub-mode.md#enroll-projects-on-the-hub) on the Hub. On each client, [configure](docs/hub-mode.md#connect-a-client) the HTTPS origin, stable host ID and protected key file. |
| Same machine | A Hub at `http://127.0.0.1:8780` accepts keyless clients unless the server requires a key. |
| Standalone | Leave `server` unset. Run `anvil-rs init` only for a [new standalone project](docs/getting-started.md). |

Run `anvil-rs status --json` in your checkout. A Hub client reports `"mode":"hub"` and stops if the Hub is unavailable. **No Python state migration** is available. The owner controls any tracker switch (D005).

## Deliver a change

For a small fix in a Rust project, reserve the file and name the required check.

```sh
anvil-rs add "Fix the parser" --file src/parser.rs --check "cargo test" --claim
```

In the returned worktree, read `anvil-rs packet small:T001` using the actual task ID. Make the change, test and commit. Run `anvil-rs submit small:T001 --wait` there. Check the resulting status. A Hub submission sends evidence for independent review.

For [planned work](docs/prd-template.md), have an authorized reviewer approve the current PRD before planning. Run `anvil-rs next` to preview available tasks or `anvil-rs claim` to take one. Follow the [agent guide](skills/anvil/SKILL.md) for independent verification, pull request review, CI and merge.

## Connect an agent

Preview `anvil-rs install codex --json`. The [installation guide](docs/installation.md#connect-a-coding-agent-harness) covers setup and rollback for Codex, Claude Code, Pi and Antigravity.

All four clients share 12 MCP tools.

- Inspect work with `status`, `list_tasks`, `get_task` and `get_packet`.
- Register and inspect requirements with `parse_prd` and `show_prd`. Approve and plan through the CLI.
- Coordinate changes with `add_task`, `claim`, `submit`, `apply`, `ask` and `release`.

## Development and verification

See the [crate map and local checks](docs/contributing.md), [delivery terms](docs/architecture.md#delivery-terms), [delivery measurements](docs/architecture.md#measuring-delivery) and [closing review setup](docs/closing-review.md). Follow [AGENTS.md](AGENTS.md) for web and container checks.

```sh
cargo build --locked --release -p anvil-cli
./target/release/anvil-rs --version
```
