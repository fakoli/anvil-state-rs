# Contributing

Anvil State is MIT / Apache-2.0 dual-licensed and developed in the open at [github.com/fakoli/anvil-state-rs](https://github.com/fakoli/anvil-state-rs).

## Quick Start

Requires Rust `1.89` or newer (Edition 2024) and Python 3.12+ for docs/harness verification tests:

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
python3 -m unittest discover -s tests -p docs_site_test.py -v
python3 -m unittest discover -s tests -p docs_parity_test.py -v
```

## Workspace crate map

| Crate | Role |
| --- | --- |
| `crates/anvil-core` | Pure domain state machine, validated IDs, transition guards, config layers, and timeline types (`zero I/O`). |
| `crates/anvil-store` | Append-only SHA-256 `events.jsonl`, SQLite WAL projection, `state.lock` coordination, and read-only snapshots. |
| `crates/anvil-git` | Linked Git worktree management, clean-copy checkout isolation, and tree SHA binding. |
| `crates/anvil-protocol` | Versioned request/response schemas and canonical JSON envelope types. |
| `crates/anvil-actions` | Shared workflow orchestration (PRD parsing, planning, claims, checks, delivery runs/metrics, closing review). |
| `crates/anvil-mcp` | Built-in stdio MCP server (`rmcp`) exporting all 12 tools. |
| `crates/anvil-server` | Axum HTTP + SSE server serving the embedded Web Workbench (`apps/web/dist/`). |
| `crates/anvil-cli` | Single-binary `anvil-rs` entrypoint, Clap subcommands, harness installer, and packaging TDD suites. |

## Policy invariants enforced in CI

- **Memory and panic safety:** `unsafe_code = "forbid"` across the workspace; `unwrap_used`, `expect_used`, `panic`, `todo`, and `dbg_macro` are denied by workspace Clippy lints.
- **Offline CLI isolation:** `crates/anvil-cli` must never depend on `reqwest`, `oauth2`, `anvil-sync`, or `anvil-llm`.
- **Dependency hygiene:** `serde_json/preserve_order` and legacy unsound YAML crates (`serde_yaml`, `unsafe_libyaml`, etc.) are forbidden across the workspace.
- **Public-safe hygiene:** Zero personal home paths, private hostnames, tailnet addresses, secrets, or literal loopback hostname aliases (always use `127.0.0.1` and `example.test`).

## Documentation standards

When adding or changing CLI flags, MCP tools, hooks, or configuration keys:

- Update the corresponding reference page under `docs/reference/` in the same pull request.
- Keep blank lines before every Markdown list and avoid ASCII box-frame diagrams (use visual block diagrams instead).
- Use `<figure markdown="1">` with relative image paths for diagrams and screenshots.
- Keep `docs/requirements.txt` strictly pinned to `mkdocs>=1.6,<2` and `mkdocs-material>=9.5,<10` for offline builds.
- Verify both `docs_site_test.py` (`mkdocs build --strict`) and `docs_parity_test.py` pass before opening a PR.
