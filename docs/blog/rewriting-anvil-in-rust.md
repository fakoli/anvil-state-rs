# Rewriting Anvil State in Rust

When we first built Anvil State, a Python CLI and stdio MCP server let us iterate quickly on event-sourced project state, claim leases, and evidence gates. Once we started running multiple coding agents in parallel every day — firing lifecycle hooks on every file edit, polling live board snapshots, and accumulating tens of thousands of events — the runtime overhead and feature sprawl became the bottleneck.

So we rebuilt Anvil State from a clean slate in Rust 2024 (`anvil-rs`), compiled eight focused crates into one static binary, and trimmed every feature that did not directly serve fast, evidence-gated multi-agent delivery. Every number below is anchored in [the tracked evidence brief](../evidence/rust-conversion-brief.md) and enforced by automated tests in `fakoli/anvil-state-rs`.

## Why we replaced the Python engine

Three practical limits pushed us to a clean-slate rewrite:

- **Hook and CLI startup latency:** Coding-agent hooks (`session-start`, `pre-edit`, `post-edit`, `stop-gate`) run on every turn and file edit. Even a 200ms–400ms interpreter startup penalty adds visible drag across dozens of turns.
- **Large-log and snapshot pressure:** As workspaces grew toward tens of thousands of events and hundreds of tasks, subprocess Git wrappers and ad-hoc projection queries created lock contention and slow board refreshes.
- **Accumulated surface area:** Over early prototypes, Anvil had accrued multi-task coordination wrappers, LLM-driven scoring loops, external issue-tracker synchronization, staging buffers, and detached launcher scripts that complicated every change without helping daily single-repo or multi-agent work.

## Eight crates, one static binary

The Rust workspace (`Cargo.toml`, Edition `2024`, MSRV `1.89`, `MIT OR Apache-2.0`, `unsafe_code = "forbid"`) separates pure domain logic from storage, Git isolation, and delivery surfaces:

- **`anvil-core`** owns validated IDs, normalized file-conflict paths, state transitions, config precedence, and timeline types with zero I/O.
- **`anvil-store`** locks `state.lock`, appends canonical UTF-8 JSON with domain-separated SHA-256 hash chaining to `events.jsonl`, and commits the SQLite WAL projection (`state.db`) atomically.
- **`anvil-git`** manages linked Git worktrees and clean-copy checkouts bound to exact commit and tree SHAs.
- **`anvil-protocol`** and **`anvil-actions`** share canonical JSON envelopes and workflow orchestration across every interface.
- **`anvil-mcp`** exposes a focused `12`-tool stdio MCP server (`TOTAL_TOOL_COUNT = 12`) over `rmcp`.
- **`anvil-server`** embeds the pre-built Web Workbench SPA directly inside the binary and streams live SSE updates from `127.0.0.1:8780`.
- **`anvil-cli`** packages everything into one `anvil-rs` executable and is CI-gated to forbid HTTP client, OAuth, sync, and LLM crates (`reqwest`, `oauth2`, `anvil-sync`, `anvil-llm`).

<figure markdown="1">
![Architecture diagram of the eight Rust crates in anvil-state-rs and the events.jsonl plus SQLite WAL storage layer](../img/architecture-crates.webp)
<figcaption>All three interfaces — CLI, stdio MCP, and embedded Web Workbench — share one deterministic domain and storage engine.</figcaption>
</figure>

## What we deliberately cut

Rewriting from scratch let us keep the core loop sharp:

- **One 12-tool MCP router:** Every harness (Codex, Claude Code, Pi, Antigravity) gets the same 12 tools (`status`, `list_tasks`, `get_task`, `show_prd`, `get_packet`, `add_task`, `claim`, `submit`, `apply`, `ask`, `release`, `parse_prd`) instead of dozens of overlapping planning and sync endpoints.
- **No hidden LLM or network calls in the core CLI:** PRD parsing, planning, conflict detection, and clean-copy verification run locally and deterministically.
- **Automatic clean-copy proof instead of self-reported checks:** `anvil-rs submit --wait` checks out the committed Git tree into an isolated clean copy and executes the planned checks itself. All `22` proof cases in [Automatic Proof](../proof.md) run continuously in CI through both CLI and MCP.

## Verified performance budgets and cutover results

Rather than relying on one-off laptop timings, we turned our core latency targets into single-threaded release CI gates (`.github/workflows/ci.yml`):

| Workload | CI Release Budget | Enforcing Suite |
| --- | --- | --- |
| CLI cold start (`anvil-rs`) | `< 10 ms` | `cli_tdd` |
| Warm stdio MCP round-trip (p95) | `< 20 ms` | `mcp_cli_tdd` |
| 1,000-task board snapshot | `< 50 ms` | `snapshot_perf_tdd` |
| 50,000-event board snapshot | `< 50 ms` | `snapshot_perf_tdd` |
| 50,000-event CLI `status` / `next` / `claim` | `< 250 ms` | `large_log_tdd` |
| Batched 1,000-task plan + hash-chain replay | `< 1,000 ms` | `store_tdd` |

For containerized Workbench deployments (`docs/container-deployment.md`), native `linux/amd64` and `linux/arm64` qualification enforces `<= 60 MiB` compressed layer sum, `<= 32 MiB` warm RSS, `<= 250 ms` startup-to-health p95, and `0` lingering containers.

During our recorded Linux workstation cutover trial (`docs/cutover-trial.json`, `2026-12-15`):

- All `4` first-class harnesses (`claude-code`, `codex`, `antigravity`, `pi`) completed `2` tasks each with `0` help calls and `doctor_exit_code = 0`.
- A concurrent two-vendor trial (`claude-code` + `antigravity`) completed `2` tasks with `0` overlapping claims and `0` duplicate completions.
- Across `10` repositories, `182` Markdown PRDs parsed cleanly into `anvil-rs` with `0` parse failures.

## Try it in under a minute

Install `anvil-rs` from [Installation & Harnesses](../installation.md) and walk through the eight-command [Getting Started](../getting-started.md) guide, or inspect the complete source citations in [the evidence brief](../evidence/rust-conversion-brief.md).
