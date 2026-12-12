# Anvil State-RS

Clean-slate Rust 2024 implementation of the **Anvil State** event-sourced project-state engine (MSRV `1.89`, `resolver = "3"`, `unsafe_code = "forbid"`).

## Delivery principle

Keep verified work moving. Coordinate conflicting changes, let independent tasks proceed in parallel and interrupt the owner only for decisions that need their authority. Every accepted task still needs evidence.

The [architecture guide](docs/architecture.md) explains how claims, approvals and proof work together. It also describes a [proposed closing procedure](docs/architecture.md#proposed-closing-procedure) for finding defects across completed tasks.

## Workspace Layout

- `crates/anvil-core`: Pure domain engine — zero-cost validated newtype IDs and conflict-path normalization, strongly typed `#[serde(deny_unknown_fields)]` models with strict RFC 3339 `Z` timestamps, pure state transitions with strict evidence gating ON by default, single canonical UTF-8 JSON encoder + NUL-delimited domain-separated SHA-256 hashing, Ed25519 `0600` PKCS#8 PEM (`O_NOFOLLOW`) signing + `verify_strict` + fail-closed trust lists, and bounded subprocess verification (`verify`).
- `crates/anvil-store`: Event-sourced persistence — log-first append to `events.jsonl` with log/DB head integrity checks, dedicated sidecar `state.lock` (`std::fs::File::lock`), bundled `rusqlite` WAL projection with `BEGIN IMMEDIATE` and `foreign_keys = ON`, cross-PRD file conflict-group guards, progress-gated claim renewals with hard max-age cutoffs, stale claim reaping, and deterministic `replay_from_empty()`.
- `crates/anvil-cli`: Thin `clap` binary (`anvil-rs`) with sub-2ms cold start covering `init`, `status`, `prd`, `task`, `claim`, `progress`, `renew`, `reap`, `submit`, `verify`, `apply`, `replay`, `keygen`, and `hook`.

## Development & Verification

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release -p anvil-cli
./target/release/anvil-rs --version
```
