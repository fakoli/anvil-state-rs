# Contributing

Anvil State is MIT / Apache-2.0 dual-licensed and developed in the open at [github.com/fakoli/anvil-state-rs](https://github.com/fakoli/anvil-state-rs).

## Quick Start

Run the Rust checks from the repository root with Rust 1.89 or newer (edition 2024).

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

For docs, use Python 3.12+ in a virtual environment with `docs/requirements.txt` installed. Check the published site, CLI and MCP references, and evidence.

```sh
python3 -m unittest discover -s tests -p docs_site_test.py
python3 -m unittest discover -s tests -p docs_parity_test.py
python3 -m unittest discover -s tests -p blog_evidence_test.py
mkdocs build --strict
```

See [AGENTS.md](https://github.com/fakoli/anvil-state-rs/blob/main/AGENTS.md#verification) for the additional Workbench, API contract and container checks.

## Workspace crate map

| Crate | Role |
| --- | --- |
| `crates/anvil-core` | Domain types, transition rules, configuration, PRD parsing and bounded checks. |
| `crates/anvil-store` | Append-only SHA-256 `events.jsonl`, SQLite WAL projection, `state.lock` coordination, and read-only snapshots. |
| `crates/anvil-git` | Linked Git worktree management, clean-copy checkout isolation, and tree SHA binding. |
| `crates/anvil-protocol` | Versioned request/response schemas and canonical JSON envelope types. |
| `crates/anvil-actions` | Shared workflow orchestration (PRD parsing, planning, claims, checks, delivery runs/metrics, closing review). |
| `crates/anvil-remote` | Shared [Hub](hub-mode.md) client for the CLI and local stdio MCP server. |
| `crates/anvil-mcp` | Built-in stdio MCP server (`rmcp`) exporting all 12 tools. |
| `crates/anvil-server` | Axum HTTP + SSE server serving the embedded Web Workbench (`apps/web/dist/`). |
| `crates/anvil-cli` | Single-binary `anvil-rs` entrypoint, Clap subcommands, harness installer, and packaging TDD suites. |

## Policy invariants enforced in CI

- The workspace forbids unsafe Rust. Production code must avoid `unwrap()`, `expect()` and `panic!()`.
- **CLI dependency boundaries:** `crates/anvil-cli` must never depend on `reqwest`, `oauth2`, `anvil-sync`, or `anvil-llm`.
- **Dependency hygiene:** `serde_json/preserve_order` and legacy unsound YAML crates (`serde_yaml`, `unsafe_libyaml`, etc.) are forbidden across the workspace.
- **Public-safe hygiene:** Zero personal home paths, private hostnames, tailnet addresses, secrets, or literal loopback hostname aliases (always use `127.0.0.1` and `example.test`).

## Documentation standards

Update [CLI](reference/cli.md), [MCP](reference/mcp.md), [hook](reference/hooks.md) or [configuration](reference/configuration.md) references in the same pull request as any interface changes. Leave blank lines before Markdown lists. Use figures with relative image paths for diagrams and screenshots.
