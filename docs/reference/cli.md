# CLI Reference

Use `--json` to request a structured result. In an existing project, check the selected workspace before adding a task.

```sh
anvil-rs status --json
anvil-rs add "Add parser validation" --file src/parser.rs --check "cargo test" --claim
```

In the returned worktree, run `anvil-rs packet small:T001` with the assigned ID, make and commit the change, then run `anvil-rs submit small:T001 --wait`. See the [delivery loop](../guides/delivery-loop.md) for submission and review in each mode.

## Global options

Pass global flags before or after the subcommand:

| Flag | Purpose |
| --- | --- |
| `--cwd <DIR>` (`--root`) | Working directory or repository root. |
| `--state-dir <DIR>` | Explicit `.anvil-rs` state directory override (`ANVIL_RS_STATE_DIR`). |
| `--prd <PRD>` | Target PRD partition (`feature-x`, `PRD-feature-x`, or `default`; `ANVIL_PRD`). |
| `--actor <ACTOR>` | Explicit actor identifier (`--actor > ANVIL_ACTOR > ANVIL_GATE_ACTOR > derived`). |
| `--session-tag <TAG>` | Session tag distinguishing concurrent loops sharing one checkout (`ANVIL_SESSION_TAG`). |
| `--server <URL>` | Opt-in Central Hub server origin (`https://hub.example.test` or loopback `http://127.0.0.1:<port>`; `ANVIL_RS_SERVER`). |
| `--api-key-file <PATH>` | Path to an owner-private (`0600`) file holding the Central Hub Bearer API key (`ANVIL_RS_API_KEY_FILE`). |
| `--host-id <ID>` | Stable operator host identifier attributed to Central Hub claims and proof receipts (`ANVIL_RS_HOST_ID`). |
| `--json` | Emit one JSON object with `ok`, `command` and either `data` or `error`. |
| `--full` | Opt into verbose/unbounded JSON payloads instead of compact bounded defaults. |

## Everyday commands

| Command | Purpose |
| --- | --- |
| `anvil-rs init` | Initialize a workspace (`--name`, `--project-id`, `--layout home|local`). |
| `anvil-rs status` | Show project identity, resolved state directory, event count, active claims, and delivery state separate from PRD approval. |
| `anvil-rs prd <SUBCOMMAND>` | Parse, inspect, approve, list, template, or close PRDs and closing reviews. |
| `anvil-rs plan` | Plan ready tasks from an approved PRD (`--file`, `--qualify`). |
| `anvil-rs add <TITLE>` | Add an unplanned small task with `--check <CMD>`, `--file <PATH>`, and optional `--claim`. |
| `anvil-rs next` | Show the highest-priority eligible task, oldest first. |
| `anvil-rs list` | List tasks and holders (`--status`, `--open`, `--limit`, `--waves`, `--max-slice-tasks`, `--max-slice-files`). |
| `anvil-rs show <TASK_ID>` | Inspect a task's checks, dependencies, overlaps, or opt-in delivery timeline (`--timeline`). |
| `anvil-rs claim [TASK_ID]` | Claim a named task or the next ready task (`--ttl-secs`, `--max-age-secs`, `--worktree`, `--worktree-path`, `--base-ref`, `--acknowledge-release`). |
| `anvil-rs packet <TASK_ID>` | Read bounded task instructions, acceptance criteria, and verification checks. |
| `anvil-rs submit <TASK_ID>` | Run verification checks and submit evidence (`--wait`, `--check-only`, `--timeout-secs`). Standalone automatic proof also accepts `--fresh`, `--add-check` and `--replace-check`. Keep legacy `--cmd` and `--diff-file` separate from automatic proof options. |
| `anvil-rs apply <TASK_IDS>...` | Record a review decision (`--decision approved|rejected`, `--reviewer`, `--rationale`, `--landed`, `--commit`, `--reopen`, `--reject`, `--supersede`, `--no-complete`). |
| `anvil-rs release <CLAIM_ID>` | Release a claim voluntarily (`--reason`, `--blocked`) or force a handoff (`--force --reason`). |
| `anvil-rs ask <TASK_ID> <QUESTION>` | Ask the owner a question on a held task (add `--assume <ANSWER>` to keep working without blocking). |
| `anvil-rs answer <QUESTION_ID> <ANSWER>` | Record an owner answer (add `--different` when the answer differs from an assumption). |

## Administration, integrations, and telemetry

| Command | Purpose |
| --- | --- |
| `anvil-rs doctor` | Diagnose workspace health read-only (`--preflight`, `--repair`, `--yes`). |
| `anvil-rs stats` | Report daily-use metrics (`--days`, `--since`, `--until`) or opt-in delivery timeline reports (`--timeline`, `--observations`). |
| `anvil-rs snapshot <SUBCOMMAND>` | Create or restore a verified workspace backup (`create`, `restore`). |
| `anvil-rs install <TARGET>` | Preview, apply (`--write`), or undo (`--rollback`) harness setup (`codex`, `claude-code`, `pi`, `antigravity`). |
| `anvil-rs mcp` | Start the built-in stdio MCP server (`--harness`). |
| `anvil-rs hook <ACTION>` | Run one harness lifecycle hook (`session-start`, `pre-edit`, `post-edit`, `stop-gate`, `heartbeat`, `smoke`). |
| `anvil-rs web [SUBCOMMAND]` (`anvil-rs serve`) | Serve the embedded Web Workbench or manage the catalog (`enroll`, `list`, `unenroll`, `host-add`, `host-list`, `host-remove`, `config`, `healthcheck`). |

## Subcommand reference

### `anvil-rs prd`

| Subcommand | Purpose |
| --- | --- |
| `anvil-rs prd template` | Write an offline Markdown PRD draft (`--profile lean|standard|rich`, `--title`, `--output`, `--force`). |
| `anvil-rs prd parse` | Parse a Markdown PRD and sync it into managed `<state_dir>/prds/` (`--id`, `--file`, `--base-revision`, `--base-digest`, `--expect-absent`, `--compare`, `--reconcile`). |
| `anvil-rs prd show` | Show managed source path, revision lineage, readiness advisories, open decisions, and delivery status separate from PRD approval. |
| `anvil-rs prd list` | List every PRD's ID, status, active holders, and title. |
| `anvil-rs prd approve` | Approve the current managed PRD revision for planning. |
| `anvil-rs prd close [ID]` | Start or inspect one landed result, including an older due review. Accepts `--id` and `--main-ref`. Repeated calls reuse the same result. |

Anvil watches newly completed planned work and starts a background review after landing. Run `anvil-rs status` to recover an interrupted selection. Older results require an explicit request. See [Closing review](https://github.com/fakoli/anvil-state-rs/blob/main/docs/closing-review.md) for setup and recovery.

### `anvil-rs snapshot`

| Subcommand | Purpose |
| --- | --- |
| `anvil-rs snapshot create` | Create a warm SQLite online backup + point-in-time `events.jsonl` + manifest (`--out <DIR>`). |
| `anvil-rs snapshot restore <BACKUP_DIR> --target-state-dir <DIR>` | Restore a verified backup via `replay_from_empty` into a fresh state directory. |

### `anvil-rs hook`

| Action | Purpose |
| --- | --- |
| `anvil-rs hook session-start` | Read-only session initialization hook; silent on uninitialized directories. |
| `anvil-rs hook pre-edit` | Non-blocking pre-edit conflict check across active claims. |
| `anvil-rs hook post-edit` | Coalesced post-edit progress and lease renewal hook. |
| `anvil-rs hook stop-gate` | Strictly read-only stop reminder hook (reminds once per claim; allows on second stop or running check). |
| `anvil-rs hook heartbeat` | Standalone silent progress-gated lease heartbeat. |
| `anvil-rs hook smoke` | Fast low-latency hook smoke probe. |

### `anvil-rs web` (alias: `serve`)

| Subcommand | Purpose |
| --- | --- |
| `anvil-rs web enroll [PATH]` | Enroll an initialized repository into `$ANVIL_RS_HOME/serve-catalog.json` (`--label`, `--read-only`). |
| `anvil-rs web list` | List enrolled repositories without mutating project state. |
| `anvil-rs web unenroll <TARGET>` | Remove a repository from the catalog by ID or path (alias: `remove`). |
| `anvil-rs web host-add <ID> <URL>` | Register or update a remote gateway host (`--label`). |
| `anvil-rs web host-list` | List configured remote hosts without network calls. |
| `anvil-rs web host-remove <ID>` | Remove a remote gateway host by ID. |
| `anvil-rs web config` | Inspect or persist default `port` and `allowed_https_origins`. |
| `anvil-rs web healthcheck` | Built-in bounded-time loopback liveness probe against `GET /api/v2/healthz`. |

## Delivery timeline queries (`show --timeline` and `stats --timeline`)

Inspect one task's bounded, strictly read-only native timeline (default `anvil-rs show <TASK_ID>` output is unchanged when `--timeline` is omitted):

```sh
anvil-rs show feature-x:T001 \
  --timeline \
  --generation 1 \
  --claim CLM-1234abcd \
  --limit 50 \
  --cursor <opaque-cursor>
```

Generate an opt-in multi-task delivery report across up to 32 qualified tasks, optionally joining local `anvil.observations.v1` JSONL harness observations (default `anvil-rs stats`, `--days`, `--since`, and `--until` remain unchanged when `--timeline` is omitted):

```sh
anvil-rs stats \
  --timeline feature-x:T001 \
  --timeline feature-x:T002 \
  --observations observations.jsonl \
  --json
```

See [Delivery Timeline & Opt-In Delivery Report](../delivery-timeline.md) for provenance rules, occupancy math, and hard byte/item bounds.

## Central Hub mode

[Connect a client](../hub-mode.md#connect-a-client) to forward `status`, `next`, `list`, `show`, `packet`, `add`, `plan`, managed `prd` operations, `claim`, `submit`, `apply`, `release`, `ask` and `answer` to the Hub. Git operations and checks run on the client.

Use the Hub host without client forwarding for `init`, `snapshot`, `stats`, `show --timeline` and `apply --landed`. Hub clients can approve or reject a submission, but cannot use `apply --claim`, `--no-complete` or `--supersede`.
