# Why Rust

Anvil State is written as a clean-slate Rust 2024 workspace compiled into a single static binary (`anvil-rs`). That architecture choice directly serves multi-agent engineering workflows where dozens of hook invocations, CLI calls, MCP requests, and live Web Workbench updates run concurrently.

<figure markdown="1">
![Architecture diagram of the eight Rust crates in anvil-state-rs and the events.jsonl plus SQLite WAL storage layer](../img/architecture-crates.webp)
<figcaption>Eight focused crates share one deterministic state machine and storage engine with <code>unsafe_code = "forbid"</code>.</figcaption>
</figure>

## Single binary, zero runtime sprawl

- **No interpreter or virtualenv startup cost:** Cold CLI invocations finish in under 10ms, keeping harness hooks (`session-start`, `pre-edit`, `post-edit`, `stop-gate`) invisible to the engineer.
- **Bundled SQLite WAL + embedded Web UI:** `rusqlite` is statically bundled and the compiled Web Workbench SPA (`apps/web/dist/`) is embedded directly inside `anvil-rs`, so installation is one checksum-verified binary.
- **Strict offline core:** `anvil-cli` is CI-gated to forbid HTTP client, OAuth, sync, and LLM crates (`reqwest`, `oauth2`, `anvil-sync`, `anvil-llm`), keeping local state transitions fast and predictable.

## Performance budgets enforced in CI

| Operation | Release CI Budget |
| --- | --- |
| CLI cold start (`anvil-rs`) | `< 10 ms` |
| Warm stdio MCP round-trip (p95) | `< 20 ms` |
| 1,000-task snapshot read | `< 50 ms` |
| 50,000-event snapshot read | `< 50 ms` |
| 50,000-event CLI `status` / `next` / `claim` | `< 250 ms` |
| Batched 1,000-task plan + hash-chain replay | `< 1,000 ms` |

## Safety and deterministic replay

- **Memory safety by default:** The workspace sets `unsafe_code = "forbid"` and denies `unwrap_used`, `expect_used`, `panic`, and `todo` via workspace Clippy lints.
- **Tamper-evident ledger:** Every mutation appends canonical UTF-8 JSON to `events.jsonl` with domain-separated SHA-256 hash chaining before committing the SQLite WAL projection under `state.lock`.
- **Verified recovery:** `anvil-rs doctor` verifies `events.jsonl` and `state.db` head parity and runs deterministic `replay_from_empty` equivalence checks without mutating live state.

## Further reading

- Read the full engineering write-up in [Rewriting Anvil State in Rust](../blog/rewriting-anvil-in-rust.md).
- Inspect every tracked source citation and cutover trial receipt in the [Rust Conversion Evidence Brief](../evidence/rust-conversion-brief.md).
