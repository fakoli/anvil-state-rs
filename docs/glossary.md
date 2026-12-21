# Glossary

Canonical terms used across `anvil-rs`, the stdio MCP server, and the Web Workbench.

## Delivery lifecycle

| Term | Definition |
| --- | --- |
| **Readiness** | A task has its requirements, acceptance criteria, and verification checks defined and all upstream dependencies satisfied, making it eligible to claim. |
| **Claim** | An exclusive, time-bounded ownership lease (`CLM-*`) held by one actor on one task. Competing claims on the same task or overlapping file fail closed. |
| **Lease** | The expiration window on an active claim (default 4 hours). Active workers renew leases through their packet/progress calls; expired leases can be cleanly reaped. |
| **Worktree** | A dedicated linked Git worktree created automatically by `anvil-rs claim` so each active task edits on its own branch without interfering with other worktrees. |
| **Work Packet** | The bounded Markdown or JSON instruction set returned by `anvil-rs packet <task-id>`, containing acceptance criteria, likely files, required checks, and active claim metadata. |
| **Proof** | Recorded verification evidence binding a specific Git commit SHA and tree SHA to the exact executed commands and exit codes. |
| **Automatic Proof** | Anvil's built-in verification flow (`anvil-rs submit --wait`): Anvil checks out the submitted Git tree into an isolated clean copy and executes every planned check itself. |
| **Task Completion** | The atomic ledger transition marking a task `done` after its required proof passes (or after an explicit owner decision). |
| **Integration** | Landing verified task commits onto the target branch (`main`) and recording landed state so downstream tasks and closing checks reflect the merged history. |
| **Closing Review** | An independent review executed after every planned task of an approved PRD has landed on `main`, inspecting the landed commit in an isolated copy. |
| **Follow-up** | A new tracked task created from findings discovered during review, closing review, or production verification. |
| **Verified Resolution** | Confirmation that a follow-up fix passed its checks and resolved the original finding with recorded proof. |

## State & storage

| Term | Definition |
| --- | --- |
| **Event Log (`events.jsonl`)** | Append-only, SHA-256 hash-chained log of every state transition in a workspace. Supports full deterministic replay. |
| **SQLite WAL Projection (`state.db`)** | Materialized SQLite database in Write-Ahead Logging mode updated atomically alongside `events.jsonl` for fast queries and snapshots. |
| **Conflict Group** | A normalized file path or declared resource boundary used to detect overlapping edits between concurrent claims (`file_conflict`). |
| **Event Frontier** | The live sequence head and hash broadcast over Server-Sent Events (`/api/v2/events`) by `anvil-rs web` so connected Workbench clients stay synchronized in real time. |
| **Unplanned Task (`small:T*`)** | A lightweight task created directly with `anvil-rs add` (with `--file` and `--check`) outside a formal PRD partition. |
| **PRD Partition (`--prd`)** | A named namespace inside a workspace (such as `PRD-default` or `PRD-feature-x`) isolating a PRD's requirements, features, and tasks. |
