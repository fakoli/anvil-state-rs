# Anvil State-RS

Clean-slate Rust 2024 implementation of the **Anvil State** event-sourced project-state engine.

## Workspace Layout

- `crates/anvil-core`: Pure domain engine — validated newtype IDs, strongly typed `#[serde(deny_unknown_fields)]` models with RFC 3339 `Z` timestamps, state transitions with strict evidence gating ON by default, single canonical UTF-8 JSON encoder + domain-separated SHA-256 hashing, Ed25519 PKCS#8 PEM signing/strict verification + fail-closed trust lists, and bounded independent command re-execution (`verify`).
- `crates/anvil-store`: Event-sourced persistence — log-first append to `events.jsonl`, dedicated sidecar `state.lock` (`std::fs::File::lock`), bundled `rusqlite` WAL projection with `BEGIN IMMEDIATE` and `foreign_keys = ON`, cross-PRD file conflict-group guards, progress-gated claim renewals with hard max-age cutoffs, stale claim reaping, and deterministic `replay_from_empty()`.
- `crates/anvil-cli`: Thin `clap` binary (`anvil-rs`) with sub-10ms cold start covering `init`, `status`, `prd`, `task`, `claim`, `progress`, `renew`, `reap`, `submit`, `verify`, `apply`, `replay`, `keygen`, and `hook`.

## Development & Verification

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release -p anvil-cli
./target/release/anvil-rs --version
```
