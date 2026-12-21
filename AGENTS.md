# Anvil State RS contributor rules

## Delivering changes

Use the project's current tracker. Only the owner switches trackers manually (D005). **No Python state migration** is available. Keep existing state intact. Installation does not authorize a switch.

For Rust projects, follow [skills/anvil/SKILL.md](skills/anvil/SKILL.md). Check `anvil-rs status` in the exact checkout. Use `anvil-rs claim` to take eligible work. Read the packet in the returned checkout, preserve unrelated changes and commit only the task's files. Use `anvil-rs submit T001` (or `--check-only` before committing, `--wait` past 60s, `--fresh`, `--add-check`) so Anvil runs checks automatically and finishes the task on pass. Resolve refusals and verify every acceptance criterion. Keep independent work moving and ask the owner only for decisions that need their authority.

Require independent verification and review. For authorized delivery, open a pull request, resolve actionable feedback and wait for required CI, approvals and branch protections. When behind, merge the latest main into the task branch. Refresh evidence and reviews on changed heads. Recheck the head before merging and confirm the merge on the default branch.

## Architecture and safety

- Keep Rust 2024, resolver 3, `exclude = ["apps/desktop"]` and workspace-wide `unsafe_code = "forbid"`. No `unwrap()`, `expect()` or `panic!()` in non-test source.
- Keep `serde_json/preserve_order` out of the workspace. Use `serde-saphyr` for YAML. Ban `serde_yaml`, `serde_yml`, `serde_yaml_ng` and `serde_norway`.
- Keep `cargo tree -p anvil-cli` free of `reqwest`, `oauth2`, model and sync dependencies. Use `hyper`, `hyper-util` and `tokio-rustls` for gateway proxying.
- Ship one `anvil-rs` binary. Start Tokio lazily for `anvil-rs web` and its alias `anvil-rs serve` on `127.0.0.1:8780` by default. Do not add a separate web binary.
- Keep Rust state under `~/.anvil-rs` or `ANVIL_RS_HOME`, or in an explicit local `.anvil-rs`. Keep `serve-catalog.json` v2 and `web-settings.yaml` isolated. Never read, write or lock Python Anvil state in `~/.anvil` or `.anvil`.
- Keep `events.jsonl` changes additive with stored-byte event hashing; older SQLite `user_version` projections rebuild automatically from verified `events.jsonl` while newer `user_version` layouts fail closed. Preserve canonical UTF-8 JSON, RFC 3339 UTC timestamps ending in `Z`, strict evidence verification by default and MCP `deny_unknown_fields`. Use supported commands for state changes.
- Default to read-only web access. Require explicit opt-in for non-loopback binds, enforce Host and Origin checks and confine browsing with `--browse-root`. Protect writes with explicit authorization and require a protected API key or trusted Tailscale Serve authentication off loopback. Reject unsafe SQLite WAL mounts (`virtiofs`, `nfs`, `cifs`, `9p`) before writable startup.
- Treat tracked files as public. Exclude personal paths, private hostnames, tailnet addresses, private repositories, session IDs and secrets. Use `127.0.0.1` for loopback and synthetic domains such as `example.test`.

## Code ownership

| Path under `crates/` | Responsibility |
| --- | --- |
| `anvil-core` | Domain models, canonical hashing, PRDs, decisions, readiness, packets, signing and bounded command verification |
| `anvil-store` | Event log, SQLite projections, atomic append, read-only views, replay, quiescence and snapshot verification |
| `anvil-git` | Worktree isolation, merge checks, mount and `safe.directory` diagnostics |
| `anvil-actions` | Shared workspace discovery, planning, approval, small tasks, claims, renewal, release, submission and review. Keep CLI, MCP and server dependencies out. |
| `anvil-protocol` | API v2 types synchronized with `contracts/api-v2.openapi.json` |
| `anvil-mcp` | Stdio tools and catalog helpers |
| `anvil-server` | Axum, 250 ms read pool acquisition limit, SSE, embedded assets, proxy, authentication and confined execution |
| `anvil-cli` | Thin command handlers and agent installation |

The `anvil-rs` server publishes 12 MCP tools. Keep `status`, `list_tasks`, `get_task`, `add_task`, `claim`, `get_packet`, `submit`, `apply`, `ask`, `release`, `parse_prd` and `show_prd` synchronized with the [agent guide](skills/anvil/SKILL.md).

Install the same guide in the project's `CLAUDE.md` for Claude Code or `AGENTS.md` for Codex, Pi and Antigravity. Respect `--no-instructions`. Keep the install record and lock in the Rust home and use `.anvil-rs-bak` for backups.

## Verification

```bash
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

For `apps/web/` or `contracts/` changes, run the React 19 Workbench checks and commit deterministic `apps/web/dist/` output. Rebuild and verify a clean diff. Keep Rust tests and release binary builds independent of Node and Docker.

```bash
npm --prefix apps/web run generate:check
npm --prefix apps/web run typecheck
npm --prefix apps/web run build
npm --prefix apps/web test -- --run
npm --prefix apps/web run test:e2e
git diff --exit-code apps/web/dist
```

For Dockerfile, deployment or container script changes, run both container checks. Use `--rm`, a non-root user, a read-only root filesystem and ephemeral container-local state. Never mount host home, Python or Rust state, or repository directories. Verify zero lingering containers.

```bash
python3 -m unittest discover -s tests -p container_acceptance_test.py
python3 scripts/container_acceptance.py
```
