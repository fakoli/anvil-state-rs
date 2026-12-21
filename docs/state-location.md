# Where State Lives

Anvil State stores project state outside your repository by default so every linked Git worktree shares one authoritative ledger without polluting `git status`.

## Default layout (`home`)

When you run `anvil-rs init`, Anvil creates a per-repository workspace under your Rust home directory:

```text
~/.anvil-rs/
├── config.yaml
├── serve-catalog.json
├── web-settings.yaml
└── workspaces/
    └── <repo-slug>-<hash>/
        └── .anvil-rs/
            ├── events.jsonl
            ├── state.db
            ├── state.db-wal
            ├── state.lock
            └── prds/
```

Run `anvil-rs status` inside any repository checkout or linked worktree to print the exact resolved state directory.

## Layout options and overrides

| Mechanism | Scope | Behavior |
| --- | --- | --- |
| Default (`home`) | Per-repository, shared across worktrees | Stores `.anvil-rs/` under `~/.anvil-rs/workspaces/<key>/`. |
| `ANVIL_RS_HOME` | Global home override | Relocates `~/.anvil-rs/` (workspaces, `config.yaml`, `serve-catalog.json`, `web-settings.yaml`). |
| `ANVIL_RS_STATE_DIR` / `--state-dir` | Single invocation or session | Points directly to an explicit `.anvil-rs/` directory. |
| `anvil-rs init --layout local` | Opt-in in-repo layout | Stores state at `<repo>/.anvil-rs/` (useful for disposable demos and CI sandboxes). |

## Files inside `.anvil-rs/`

| File | Role |
| --- | --- |
| `events.jsonl` | Append-only, SHA-256 hash-chained canonical event log. Source of truth for deterministic replay. |
| `state.db` | SQLite WAL read/write projection updated atomically with each appended event. |
| `state.lock` | Advisory file lock serializing state mutations across concurrent CLI, MCP, and Web processes. |
| `prds/` | Stored Markdown PRD sources and revision history for the workspace. |

<figure markdown="1">
![Architecture diagram of the eight Rust crates and the events.jsonl plus SQLite WAL storage layer](img/architecture-crates.webp)
<figcaption>CLI, MCP, and Web Workbench share one deterministic storage layer backed by <code>events.jsonl</code>, <code>state.db</code> (SQLite WAL), and <code>state.lock</code>.</figcaption>
</figure>

## Owner-private home files

Files under `$ANVIL_RS_HOME` (default `~/.anvil-rs/`) keep global operator settings isolated from individual repository state:

- `config.yaml` — CLI defaults such as lease duration and verification timeout.
- `serve-catalog.json` — Owner-private (`0600`) catalog of repositories enrolled in `anvil-rs web`, port overrides, allowed HTTPS origins, and configured remote hosts.
- `web-settings.yaml` — Web Workbench UI preferences, stored separately so they never collide with CLI `config.yaml`.

## Snapshots, restore, and health checks

Create a verified backup snapshot of a workspace:

```sh
anvil-rs snapshot create
```

Restore from a verified snapshot into a fresh target state directory:

```sh
anvil-rs snapshot restore <snapshot-path> --target-state-dir <fresh-state-dir>
```

Verify hash-chain integrity, SQLite WAL head parity, and deterministic replay equivalence at any time:

```sh
anvil-rs doctor
```
