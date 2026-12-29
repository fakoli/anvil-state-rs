# Anvil State-RS

Clean-slate Rust 2024 implementation of the **Anvil State** event-sourced project-state engine (MSRV `1.89`, `resolver = "3"`, `unsafe_code = "forbid"`).

Documentation site: [https://anvilstate.com/](https://anvilstate.com/) · [Getting Started](docs/getting-started.md) · [Installation & Harnesses](docs/installation.md) · [Central Hub Mode](docs/hub-mode.md) · [Where State Lives](docs/state-location.md) · [Glossary](docs/glossary.md)

## Delivery principle

Keep verified work moving. Coordinate conflicting changes, let independent tasks proceed in parallel and interrupt the owner only for decisions that need their authority. Every accepted task still needs evidence.

For example, when `T001` and `T002` both edit `src/parser.rs`, `T001`'s active claim holds `src/parser.rs` so `T002` waits with a `file_conflict` refusal; meanwhile, while a reviewer waits on `T001`, another ready agent can claim and complete independent `T003` (`src/render.rs`) immediately.

Compare delivery changes over the **same workload and period** using five measurements together — idle time (treating sustained idle time with eligible work as an incident to diagnose), owner interruptions, verified completions, regressions, and reopened defects — see [Measuring delivery](docs/architecture.md#measuring-delivery). A run that shortens elapsed time by skipping a required check reports the failed outcome (`evidence_gate_failed`) and rejects the apparent improvement.

The [architecture guide](docs/architecture.md) defines all eight canonical [delivery terms](docs/architecture.md#delivery-terms) — [readiness](docs/architecture.md#readiness), [claim](docs/architecture.md#claim), [proof](docs/architecture.md#proof), [task completion](docs/architecture.md#task-completion), [integration](docs/architecture.md#integration), [closing review](docs/architecture.md#closing-review), [follow-up](docs/architecture.md#follow-up), and [verified resolution](docs/architecture.md#verified-resolution) — alongside the shipped [closing procedure](docs/architecture.md#closing-procedure) and [closing review setup guide](docs/closing-review.md) (`closing_reviewer` and `anvil-rs prd close`).

## Install

Install the standalone `anvil-rs` binary from GitHub Releases (each installer verifies `SHA256SUMS.txt` before extracting):

- **macOS / Linux:**

  ```sh
  curl -fsSL https://raw.githubusercontent.com/fakoli/anvil-state-rs/main/install.sh | sh
  ```

- **Windows (PowerShell):**

  ```powershell
  irm https://raw.githubusercontent.com/fakoli/anvil-state-rs/main/install.ps1 | iex
  ```

To install a specific version, choose a published tag from [GitHub Releases](https://github.com/fakoli/anvil-state-rs/releases). These examples use `v0.2.0` and override the default `~/.local/bin` directory.

- **macOS / Linux:** `curl -fsSL https://raw.githubusercontent.com/fakoli/anvil-state-rs/main/install.sh | sh -s -- --version v0.2.0 --install-dir /usr/local/bin` (or set `ANVIL_RS_VERSION=v0.2.0` / `ANVIL_RS_INSTALL_DIR`).
- **Windows (PowerShell):** `$env:ANVIL_RS_VERSION = 'v0.2.0'; irm https://raw.githubusercontent.com/fakoli/anvil-state-rs/main/install.ps1 | iex` (or download and run `.\install.ps1 -Version v0.2.0 -InstallDir <dir>`).

- **Direct binary download:** Grab platform archives (`linux x86_64/arm64`, `macos arm64/x86_64`, `windows x86_64`) and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/fakoli/anvil-state-rs/releases).
- **Build from source with Cargo:**

  ```sh
  cargo install --git https://github.com/fakoli/anvil-state-rs --tag v0.2.0 anvil-cli --locked
  ```

- **Docker** — From the root of an Anvil State RS checkout, build the [Dockerfile](Dockerfile) and check the installed version.

  ```sh
  docker build -t anvil-rs:local .
  docker run --rm --read-only --network none anvil-rs:local --version
  ```

  See the [container guide](docs/container-deployment.md) to start the Web Workbench.

## Start a project

New to Anvil State-RS? Follow the [getting-started guide](docs/getting-started.md) to go from an empty folder to two completed tasks (one with `add` and one from a small PRD), each backed by a real file change and passing test. The guide runs verbatim in CI.

Run `anvil-rs status` in the intended checkout to inspect the project and state directory. For a new project, run `anvil-rs init`. **No Python state migration** is available. The owner decides when to switch trackers manually (D005). Installing the Rust client leaves Python Anvil in place.

For planned work, follow the [PRD guide](docs/prd-template.md) to register and inspect requirements. An authorized reviewer approves the current revision with `anvil-rs prd approve`. Run `anvil-rs plan` to create tasks. Specify `--prd` when selecting among multiple PRDs.

Run `anvil-rs next` to preview work or `anvil-rs claim` to take the next eligible task. In the returned checkout, read `anvil-rs packet T001` with the actual task ID. Implement, test and commit the change. Run `anvil-rs submit T001 --cmd "cargo test"` with the required checks, repeating `--cmd` as needed.

Arrange independent verification and review. Follow the project's `AGENTS.md` to open a pull request when authorized, wait for CI and approvals, resolve findings and merge the reviewed head. The [agent guide](skills/anvil/SKILL.md) covers refusals and updating a branch.

## Connect an agent

Preview with `anvil-rs install codex --json`. Check the target paths, native commands and `server_spec`. To pin the server to this project, include `--pin-root` in both preview and write. Apply the default setup with `anvil-rs install codex --write`. Check the reported registration result. To undo this project's setup, run `anvil-rs install codex --rollback` from the same project and Rust home.

Replace `codex` with `claude-code`, `pi` or `antigravity` as needed. All four receive the same page from [skills/anvil/SKILL.md](skills/anvil/SKILL.md) in a marked block in the project's `CLAUDE.md` for Claude Code or `AGENTS.md` for the others. Use `--no-instructions` to skip that block.

The Rust server registers as `anvil-rs`. The install record and lock live under `~/.anvil-rs` or the directory selected by `ANVIL_RS_HOME`. Backups of existing files use the suffix `.anvil-rs-bak`.

The default Pi and Antigravity setups merge an MCP entry. Native delegation uses `--package` or `ANVIL_RS_PI_PACKAGE` for Pi and `--plugin-dir` or `ANVIL_RS_ANTIGRAVITY_PLUGIN` for Antigravity. The plugin must declare the name `anvil-rs` in `plugin.json`. Use a dedicated package or plugin. The installer ignores Python's package and plugin overrides.

An identical repeat write skips unchanged files and previously successful native commands. The reported change count covers agent files and completed registrations. It does not check external tools for later edits. If a registration was removed outside Anvil, reconcile it with the agent before reinstalling. A missing executable leaves the native step pending. Restore the executable and repeat the write. Only a successful native registration permits automatic removal. If a command fails or is interrupted, check the agent for partial changes before retrying.

## Small tasks

In an initialized project, run `anvil-rs add "Fix the parser" --check "cargo test" --file src/parser.rs --claim`. Commit the fix in the returned checkout, then run `anvil-rs submit small:T001 --cmd "cargo test"` there, using the ID Anvil gave you.

Use a direct check such as `cargo test`, `npm test`, `pytest` or `test -f output`. For a single commit, `git diff --check HEAD~1 HEAD` checks that commit for whitespace errors. For two revisions, use `HEAD~N HEAD` with a positive number and put any file paths after `--`. Join checks with `&&`.

Direct checks support a limited set of commands and options. Examples include `make test`, `ruff check .` and `ctest --output-on-failure`. Anvil rejects common no-ops, inline environment assignments, shell expansions, pipelines and fallbacks. For a custom tool or unsupported options, put the command and its arguments in a project script such as `./scripts/check`. Invoke the script without arguments and have it exit nonzero on failure. The reviewer still needs to check what the script verifies.

Anvil marks these tasks as unplanned. Omit `--claim` to leave the task ready. If another worker holds the file, the refusal includes the new task ID so you can claim it later. Ordinary PRD tasks still need approval.

## MCP clients

Run `anvil-rs mcp` over stdio. All clients get the same 12 MCP tools.

- Use `add_task` for a small task with a required check and an optional immediate claim.
- Inspect work with `status`, `list_tasks`, `get_task` and `get_packet`.
- Use `claim`, `submit`, `apply`, `ask` and `release` to deliver a task. Run checks from the checkout returned by `claim`. Submission records its Git commit.
- Use `parse_prd` and `show_prd` to register and inspect a PRD. Approve and plan through the CLI.

To request a lease renewal with a packet, pass the task ID and a nested `renew` object containing the claim ID. For example, use `{"task_id":"T001","renew":{"claim_id":"CLM-A"}}`. An ordinary packet request leaves the lease unchanged.

## Central Hub mode

Coordinate multiple workstations, laptops, and coding agents against one central `anvil-rs web` server while keeping Git worktrees and test execution local on each satellite host. Configure `server`, `api_key_file`, and `host_id` strictly in operator-only `~/.anvil-rs/config.yaml` (or via `--server` / `ANVIL_RS_SERVER`, `--api-key-file` / `ANVIL_RS_API_KEY_FILE`, and `--host-id` / `ANVIL_RS_HOST_ID`). Both CLI commands and stdio `anvil-rs mcp` forward transparently over `crates/anvil-remote` and fail closed without creating fallback local state when the Hub is unreachable. See the [Central Hub Mode guide](docs/hub-mode.md).

## Workspace layout

- `crates/anvil-core` defines validated IDs, normalized conflict paths, state transitions, strict evidence checks and bounded command verification. It uses canonical UTF-8 JSON, domain-separated SHA-256 hashes, strict Ed25519 verification and fail-closed trust lists.
- `crates/anvil-store` locks `state.lock`, verifies the event and database heads and appends to `events.jsonl` before committing the SQLite WAL projection. The log supports deterministic replay.
- `crates/anvil-actions` shares workspace, lease and review rules across the CLI, MCP and web clients.
- `crates/anvil-remote` provides the hardened `hyper` + `tokio-rustls` Central Hub API v2 client (zero `reqwest` or `oauth2`, `#![forbid(unsafe_code)]`) powering opt-in satellite CLI and stdio MCP forwarding.

## Development and verification

Run `anvil-rs --help` for the 16 everyday commands and the separate administration list. See [AGENTS.md](AGENTS.md) for crate boundaries and the additional web and container checks.

```bash
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo build --locked --release -p anvil-cli
./target/release/anvil-rs --version
```
