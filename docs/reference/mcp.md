# MCP Server Reference

`anvil-rs mcp` runs a built-in stdio Model Context Protocol server (`rmcp`) exposing the exact same 12 tools to Codex, Claude Code, Pi, and Antigravity.

## Quick Start

Register the server automatically with `anvil-rs install <target> --write`, or launch it directly over stdio:

```sh
anvil-rs mcp --cwd /path/to/repo --harness codex
```

Set `ANVIL_MCP_READ_ONLY=1` to enforce read-only mode (all mutating tools and `get_packet` lease renewals fail closed with `ReadOnlyClient`).

## Exported MCP tools (12)

| Tool | Access | Role |
| --- | --- | --- |
| `status` | Read-only | Read high-level project status, resolved state directory, task counts, and active claims. |
| `list_tasks` | Read-only | List tasks filtered by `status`, `prd`, `open`, or `limit`. |
| `get_task` | Read-only | Inspect checks, dependencies, active claim, or opt-in scoped delivery timeline (`timeline: true`). |
| `show_prd` | Read-only | Return the selected managed PRD with verified Markdown and base identity (`workspace_key`, `prd_id`, `revision`, `source_sha256`). |
| `get_packet` | Read-only (mutating with `renew` / `write_to_packets_dir`) | Return a bounded work packet; pass `renew` to extend an active lease. |
| `add_task` | Mutating | Add an unplanned small task with a required check and optional immediate claim. |
| `claim` | Mutating | Claim a ready task (or next eligible task) and create its isolated Git worktree. |
| `submit` | Mutating | Run verification commands and submit evidence for the claimed task at the current commit. |
| `apply` | Mutating | Apply an acceptance, rejection, landing, reopen, or supersede decision. |
| `ask` | Mutating | Ask a question on a held task (with `assume` to keep working, or without `assume` to block and release). |
| `release` | Mutating | Release a claim and its locks (forced release requires `reason`). |
| `parse_prd` | Mutating | Parse a Markdown PRD offline and atomically sync it into managed state with optimistic concurrency checks. |

## Scoped delivery timeline via `get_task`

When `timeline` is omitted or `false`, `get_task` returns the standard task summary. Set `timeline: true` to page the strictly read-only native delivery timeline (identical snapshot semantics and bounds to `anvil-rs show --timeline`: at most 200 items and 256 KiB per page):

```json
{
  "task_id": "feature-x:T001",
  "timeline": true,
  "generation": 1,
  "claim_id": "CLM-1234abcd",
  "limit": 50,
  "cursor": null
}
```

| Parameter | Type | Role |
| --- | --- | --- |
| `task_id` | `string` | Required bare (`T001`) or qualified (`feature-x:T001`) task ID. |
| `timeline` | `boolean` | Opt into bounded read-only delivery timeline output (default `false`). |
| `generation` | `integer` | Optional 1-based claim generation filter (requires `timeline: true`). |
| `claim_id` | `string` | Optional claim ID filter (`CLM-...`, alias `claim`; requires `timeline: true`). |
| `limit` | `integer` | Maximum items per page (`1..=200`, default `50`; requires `timeline: true`). |
| `cursor` | `string` | Opaque continuation token returned by a previous timeline page (requires `timeline: true`). |

## Lease renewal via `get_packet`

Calling `get_packet` without `renew` leaves the active lease unchanged. Pass a nested `renew` object to extend the lease:

```json
{
  "task_id": "feature-x:T001",
  "renew": {
    "claim_id": "CLM-1234abcd"
  }
}
```

## Safe PRD updates via `parse_prd`

Always call `show_prd` first to capture `revision` and `source_sha256`, then pass them as `expected_revision` and `expected_digest` (or `expect_absent: true` for a new PRD) so concurrent edits never silently overwrite each other:

```json
{
  "file": "prd.md",
  "prd": "feature-x",
  "expected_revision": 2,
  "expected_digest": "<sha256-from-show-prd>"
}
```

## Central Hub mode forwarding

With no server configured, `anvil-rs mcp` runs locally without credentials. Set `--server`, `ANVIL_RS_SERVER` or `server` in the operator's `$ANVIL_RS_HOME/config.yaml` to forward all 12 tools to a Hub. Agents still connect over local stdio.

The CLI and MCP share key settings. Use an owner-only `api_key_file` for an HTTPS Hub. Only `http://127.0.0.1:<port>` accepts a client without a key, and a protected server still requires one. A read-only Hub refuses writes. Clients never retry a rejected key anonymously.

- Local Git worktree isolation and `submit` verification commands still execute locally on the satellite machine while claims, conflict locks, and proof receipts commit to the Hub.
- Unreachable or unauthorized Hub calls fail closed with typed errors (`hub_unreachable`, `hub_auth_failed`, `lease_expired`, `host_custody_mismatch`) and never create fallback local `.anvil-rs/` state.
- Unsupported Hub-mode modifiers (`get_task` with `timeline: true`, `get_packet` with `renew`, `apply` with `claim`/`no_complete`/`landed`, and non-completion `submit` categories or check-contract overrides) fail closed with explicit unsupported-mode errors.

See [Central Hub Mode](../hub-mode.md) for full operator configuration and troubleshooting.
