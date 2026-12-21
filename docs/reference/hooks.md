# Hooks Reference

`anvil-rs hook <ACTION>` processes harness lifecycle events with sub-10ms overhead, keeping active claim leases warm, warning on file conflicts before edits, and reminding agents before stopping with an unsubmitted claim.

## Quick Start

Verify hook latency and connectivity in any initialized repository:

```sh
anvil-rs hook smoke --json
```

## Shipped hook actions

| Action | Side Effects | Role |
| --- | --- | --- |
| `session-start` | Read-only | Emits concise workspace/claim context at session start; silent on uninitialized directories. |
| `pre-edit` | Read-only | Non-blocking pre-edit conflict check warning if another active claim holds the target path. |
| `post-edit` | Bounded write | Coalesced post-edit progress update and lease renewal for the active claim. |
| `stop-gate` | Read-only | Strictly read-only stop reminder: reminds once per active claim, then allows on the second stop or while a verification check is already running. |
| `heartbeat` | Bounded write | Standalone silent progress-gated lease heartbeat. |
| `smoke` | Read-only | Fast low-latency probe verifying hook dispatch works without touching task state. |

## Claude Code (`hooks.json`) example

All hooks invoke `anvil-rs` directly with no shell wrapper so Linux, macOS, and Windows behave identically:

```json
{
  "hooks": {
    "SessionStart": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "anvil-rs hook session-start"
          }
        ]
      }
    ],
    "PreToolUse": [
      {
        "matcher": "Edit|Write",
        "hooks": [
          {
            "type": "command",
            "command": "anvil-rs hook pre-edit"
          }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "Edit|Write",
        "hooks": [
          {
            "type": "command",
            "command": "anvil-rs hook post-edit"
          }
        ]
      }
    ],
    "Stop": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "anvil-rs hook stop-gate"
          }
        ]
      }
    ]
  }
}
```

## Antigravity (`hooks.json`) example

```json
{
  "hooks": {
    "SessionStart": [
      {
        "type": "command",
        "command": "anvil-rs hook session-start"
      }
    ],
    "Stop": [
      {
        "type": "command",
        "command": "anvil-rs hook stop-gate"
      }
    ]
  }
}
```

## `stop-gate` guarantees

- **Strictly read-only:** `stop-gate` never mutates `events.jsonl`, `state.db`, or active claim leases.
- **No infinite loops:** Reminds once per active claim if the worker attempts to exit with uncommitted or unsubmitted work, and allows exit on the second stop or whenever an automatic check is already running.
- **Silent outside Anvil:** On directories without an initialized `.anvil-rs` workspace, `session-start`, `pre-edit`, and `stop-gate` exit cleanly with no output.
