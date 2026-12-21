# Coordinating Concurrent Agents

Anvil State lets multiple coding agents work on the same repository in parallel without clobbering each other's files or duplicating work. Every coordination rule is enforced fail-closed in `anvil-store` and `anvil-actions`.

## Plan conflict-free parallel waves

Before fanning out workers, group open tasks into non-overlapping waves and stacked PR slices:

```sh
anvil-rs list --waves --prd feature-x
```

Customize slice sizing when coordinating a swarm:

```sh
anvil-rs list --waves --prd feature-x --max-slice-tasks 4 --max-slice-files 12
```

Inspect a single task's dependencies and file overlaps before claiming:

```sh
anvil-rs show feature-x:T002
```

## Exclusive leases and Git worktree isolation

When an agent runs `anvil-rs claim <task-id>`, Anvil atomically:

- Acquires a time-bounded exclusive lease (`CLM-*`, default 4 hours; configurable with `--ttl-secs` and `--max-age-secs`).
- Checks every declared file path against all currently active claims. If another active claim holds the same task or an overlapping path, the claim fails closed with `same_task` or `file_conflict`.
- Creates a linked Git worktree on `agent/<task>-<slug>` outside the primary checkout so each worker edits, compiles, and tests in isolation.

<figure markdown="1">
![Anvil Web Workbench Claims and Conflicts lens showing an active agent lease and merge check](../img/web/03-claims-conflicts.webp)
<figcaption>The Claims &amp; Conflicts lens displays every active lease, remaining TTL, and conflict group in real time.</figcaption>
</figure>

### Key `claim` flags for multi-agent runs

| Flag | Purpose |
| --- | --- |
| `--actor <NAME>` | Identifies the agent or operator holding the lease (`--actor > ANVIL_ACTOR > derived`). |
| `--session-tag <TAG>` | Distinguishes concurrent loops sharing one checkout or harness session (`ANVIL_SESSION_TAG`). |
| `--ttl-secs <SECS>` | Sets the lease TTL in seconds (bounded by `--max-age-secs`). |
| `--worktree-path <PATH>` | Places the linked Git worktree at an explicit path outside existing checkouts. |
| `--base-ref <REV>` | Fails closed unless the resolved default branch tip matches `<REV>`. |
| `--acknowledge-release <CLAIM_ID>` | Explicitly acknowledges a prior forced release before reclaiming the same task. |

## Running multiple sessions with `--session-tag`

If you launch multiple concurrent agent loops from the same machine or checkout, pass a distinct `--actor` and `--session-tag` (or set `ANVIL_ACTOR` and `ANVIL_SESSION_TAG` in each worker's environment):

```sh
# Worker 1
anvil-rs --actor worker-api --session-tag api-wave-1 claim feature-x:T001

# Worker 2 (runs in parallel on non-overlapping files)
anvil-rs --actor worker-ui --session-tag ui-wave-1 claim feature-x:T002
```

Both workers get separate linked worktrees and separate claim leases while sharing one synchronized event ledger in `~/.anvil-rs/workspaces/<key>/.anvil-rs/`.

## Observing live progress over the Event Frontier

Start `anvil-rs web` to monitor concurrent workers live without polling:

```sh
anvil-rs web --host 127.0.0.1 --port 8780
```

<figure markdown="1">
![Anvil Web Workbench Event Frontier lens showing live SSE stream status and event count](../img/web/04-event-frontier.webp)
<figcaption>The Event Frontier lens streams committed ledger sequence updates over <code>/api/v2/events</code> as parallel workers claim and submit tasks.</figcaption>
</figure>

## Voluntary release, blocking, and forced handoffs

If a worker must stop before finishing a task, release its claim cleanly so another agent can pick it up:

```sh
# Return the task to the ready queue
anvil-rs release CLM-1234abcd --reason "Pausing for higher-priority task"

# Voluntarily mark the task blocked and release the lease
anvil-rs release CLM-1234abcd --blocked "Waiting on upstream schema decision"
```

When an operator must reclaim a task from a wedged or abandoned worker, use `--force` with a mandatory `--reason`:

```sh
anvil-rs release CLM-1234abcd --force --reason "Worker session disconnected"
```

The forced release is appended to `events.jsonl`, and if the original actor later returns, it must pass `--acknowledge-release CLM-1234abcd` before reclaiming that task.
