# Anvil State-RS

Clean-slate Rust 2024 implementation of the **Anvil State** event-sourced project-state engine (MSRV `1.89`, `resolver = "3"`, `unsafe_code = "forbid"`).

## Delivery principle

Keep verified work moving. Coordinate conflicting changes, let independent tasks proceed in parallel and interrupt the owner only for decisions that need their authority. Every accepted task still needs evidence.

The [architecture guide](docs/architecture.md) explains how claims, approvals and proof work together. It also describes a [proposed closing procedure](docs/architecture.md#proposed-closing-procedure) for finding defects across completed tasks.

## Workspace Layout

- `crates/anvil-core`: Pure domain engine — zero-cost validated newtype IDs and conflict-path normalization, strongly typed `#[serde(deny_unknown_fields)]` models with strict RFC 3339 `Z` timestamps, pure state transitions with strict evidence gating ON by default, single canonical UTF-8 JSON encoder + NUL-delimited domain-separated SHA-256 hashing, Ed25519 `0600` PKCS#8 PEM (`O_NOFOLLOW`) signing + `verify_strict` + fail-closed trust lists, and bounded subprocess verification (`verify`).
- `crates/anvil-store`: Event-sourced persistence — log-first append to `events.jsonl` with log/DB head integrity checks, dedicated sidecar `state.lock` (`std::fs::File::lock`), bundled `rusqlite` WAL projection with `BEGIN IMMEDIATE` and `foreign_keys = ON`, cross-PRD file conflict-group guards, progress-gated claim renewals with hard max-age cutoffs, stale claim reaping, and deterministic `replay_from_empty()`.
- `crates/anvil-cli`: Thin `clap` binary (`anvil-rs`) with sub-2ms cold start covering `init`, `status`, `prd`, `task`, `claim`, `progress`, `renew`, `reap`, `submit`, `verify`, `apply`, `replay`, `keygen`, and `hook`.

## Small tasks

In an initialized project, run `anvil-rs add "Fix the parser" --check "cargo test" --file src/parser.rs --claim`. Commit the fix in the returned checkout, then run `anvil-rs submit small:T001 --cmd "cargo test"` there, using the ID Anvil gave you.

Use a direct check such as `cargo test`, `npm test`, `pytest` or `test -f output`. For a single commit, `git diff --check HEAD~1 HEAD` checks that commit for whitespace errors. For two revisions, use `HEAD~N HEAD` with a positive number and put any file paths after `--`. Join checks with `&&`.

Direct checks support a limited set of commands and options. Examples include `make test`, `ruff check .` and `ctest --output-on-failure`. Anvil rejects common no-ops, inline environment assignments, shell expansions, pipelines and fallbacks. For a custom tool or unsupported options, put the command and its arguments in a project script such as `./scripts/check`. Invoke the script without arguments and have it exit nonzero on failure. The reviewer still needs to check what the script verifies.

Anvil marks these tasks as unplanned. Omit `--claim` to leave the task ready. If another worker holds the file, the refusal includes the new task ID so you can claim it later. Ordinary PRD tasks still need approval.

## MCP clients

Run `anvil-rs mcp` over stdio. Every harness gets the same tools.

- Use `add_task` for a small task with a required check and an optional immediate claim.
- Inspect work with `status`, `list_tasks`, `get_task` and `get_packet`.
- Use `claim`, `submit`, `apply` and `release` to deliver a task. Run checks from the checkout returned by `claim`. Submission records its Git commit and needs no progress call.
- Use `parse_prd` and `show_prd` to register and inspect a PRD. Approve and plan through the CLI.

For an existing client, run `anvil-rs mcp-config codex` with your harness name and update its launch arguments. To keep a client pinned to one project, run `anvil-rs mcp-config codex --cwd /path/to/project` and replace the old `ANVIL_ROOT` setting with the generated arguments. Remove the old planning and deferred-loading switches. A harness name identifies the caller and leaves tool availability unchanged.

To request a lease renewal with a packet, pass the task ID and a nested `renew` object containing the claim ID. For example, use `{"task_id":"T001","renew":{"claim_id":"CLM-A"}}`. An ordinary packet request leaves the lease unchanged.

## Development & Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release -p anvil-cli
./target/release/anvil-rs --version
```
