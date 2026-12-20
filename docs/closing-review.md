# Closing Review — Reviewer Settings & Qualified Launch Commands

Anvil runs one independent closing review after every planned task of an approved PRD has landed on `main`.
Anvil invokes the configured first-party coding-agent CLI directly in an isolated copy of the landed commit and links no HTTP client or model-service SDK in `anvil-cli`.

## Configuring `closing_reviewer` (Owner-Only)

Set `closing_reviewer` in your owner-local configuration file (`~/.anvil-rs/config.yaml`, or `$ANVIL_RS_HOME/config.yaml` when `ANVIL_RS_HOME` is set) using the three-token format `<program> <model> <effort>`:

```yaml
closing_reviewer: "claude claude-fable-5-2 high"
```

- **Owner-only boundary:** `closing_reviewer` is accepted only from owner-local settings and is refused fail-closed if supplied in any Git-tracked configuration file.
- **Permitted programs:** `claude`, `codex`, `agy`, `pi`.
- **Permitted efforts:** `low`, `medium`, `high`, `xhigh`.
- **Missing setting:** When `closing_reviewer` is unset, a due review is recorded as `not reviewed: no reviewer set` and Anvil emits a single notice showing the example line above.
- **Validation guards:** Unknown programs or efforts are rejected with the permitted values; model identifiers reject leading `-` flags, disallowed characters, secret literals, and API/gateway URL prefixes (`http:`, `https:`, `gemini-api:`, `blade:`, `evergreen:`, `beyond-api:`).

## Write-Enabled Headless Start Lines

Unlike read-only plan-mode invocations, a closing reviewer must write tests and its findings file inside its own isolated copy without interactive prompts. Every invocation receives its prompt on `stdin` (never argv), runs with a scrubbed allowlisted environment, pins `ANVIL_RS_CLOSING=1` so state-mutating Anvil commands and hooks fail closed (`T109`), and points `CARGO_TARGET_DIR` at the closing review's own size-capped build folder (`T103`).

## Isolated Review Folder & Cleanup (`R004`, `R005`, `T103`)

Each closing review runs inside `<state_dir>/closing-review/`, strictly separate from `<state_dir>/check-runner/` and all author worktrees, and holds no task claim or store write lock:

- `<state_dir>/closing-review/runs/<review_id>/copy/` — Shallow (`--depth=1`) detached copy of the integrated commit with zero later commits and no remote pointing at the main checkout.
- `<state_dir>/closing-review/build-dir/` — Dedicated build folder capped at `max_build_dir_bytes` (same default limit as the task check-runner); cleared and recreated when oversized without touching `<state_dir>/check-runner/` or any author worktree.
- `INSTRUCTIONS.md` — Independent review instructions, test-proof rules, `ANVIL_RS_CLOSING=1` guardrails, and the `findings.json` schema.
- `APPROVED_PRD.md` — Exact stored approved PRD markdown for the reviewed revision.
- `COMBINED_DIFF.patch` — Bounded, redacted diff of the reviewed change up to the integrated commit.
- `CONTEXT.md` — All `R004` inputs (author identities, per-task commits, checks, refusals, retries, labels, unchecked commits, files changed outside plan, open tasks, and other PRD requirements) with zero author-supplied known-problem fields (`R006`).
- `findings.json` — Structured output file written by the reviewer.

When a review ends, `cleanup_closing_review_workspace` removes `<state_dir>/closing-review/runs/<review_id>/` and enforces the build-dir size cap without modifying any author worktree or `<state_dir>/check-runner/`.

## Execution, Retry, Time Limit & Slot Isolation (`R003`, `R005`, `R013`, `T002`)

- **Strict program selection (no fallback):** `run_closing_review` invokes ONLY the configured qualified CLI in `closing_reviewer` with its write-mode model and effort arguments; if the configured program is missing or unqualified, the run fails closed without falling back to another CLI.
- **20-minute timeout & single retry (`R003`, `R013`):** Each attempt runs in an isolated process group with a 20-minute default timeout (`CLOSING_REVIEW_TIMEOUT_SECS`). If attempt 1 crashes, times out, or produces a missing/unreadable `findings.json`, Anvil records the attempt outcome and retries once. After a second failure or timeout, the PRD is recorded as `not reviewed` and emits a single `closing_review_failed` notice.
- **Serialized low-priority checks without blocking authors (`R005`):** Closing runs and reviewer checks serialize under `<state_dir>/closing-review/closing-run.lock` and `<state_dir>/closing-review/closing-checks.lock` at low OS priority (`nice -n 10` on Unix when available) using `<state_dir>/closing-review/build-dir/`. They never acquire `<state_dir>/check-runner/runner.lock`, hold no task claim, and never delay task check submissions.

The argument templates below were checked against each CLI's `--help` surface and verified in automated tests with isolated stub executables; each program must still pass live host qualification via `qualify_closing_reviewer_in_dir` before unattended closing runs accept it.

| Program | Write-Enabled Headless Arguments | Model Argument | Effort Argument | Isolation / Write Scope |
| --- | --- | --- | --- | --- |
| `claude` | `-p --output-format text --setting-sources "" --no-session-persistence --permission-mode acceptEdits --disable-slash-commands` | `--model <model>` | `--effort <effort>` | Isolated copy + `acceptEdits` non-interactive mode |
| `codex` | `exec --sandbox workspace-write --ephemeral -` | `-m <model>` | `-c model_reasoning_effort="<effort>"` | Built-in `workspace-write` sandbox |
| `agy` | `--print --output-format text --mode accept-edits --sandbox --disable-slash-commands` | `--model <model>` | `--effort <effort>` | Built-in `--sandbox` + `accept-edits` mode |
| `pi` | `--print --no-session --no-extensions --no-mcp --no-skills --tools read,bash,edit,write` | `--model <model>` | `--thinking <effort>` | Explicit built-in tool allowlist, no MCP/extensions/skills |

## Unattended Qualification Contract

Before a program is accepted for unattended closing reviews, `qualify_closing_reviewer_in_dir` verifies one write-enabled headless run inside a disposable project directory with a bounded timeout and confirms all four conditions:

1. The allowlisted executable resolves on `PATH` and exits with status `0` without prompting.
2. At least one new regular, non-symlink test file is added under `tests/`.
3. A non-empty regular, non-symlink `test_run.log` records the test execution.
4. A non-empty regular, non-symlink `findings.json` output file is written.

Any missing executable, timeout, non-zero exit, or missing artifact marks the program unqualified and excludes it from accepted `closing_reviewer` settings.

## Recommended Strong-Model Examples

```yaml
# Claude Code (Fable 5.2 at high effort)
closing_reviewer: "claude claude-fable-5-2 high"

# Codex (Astra-class model at extra-high effort)
closing_reviewer: "codex gpt-6-astra xhigh"

# Antigravity CLI (Neon at extra-high effort)
closing_reviewer: "agy gemini-4-neon xhigh"

# Pi CLI (Fable 5.2 at high effort)
closing_reviewer: "pi claude-fable-5-2 high"
```

## Triggering, Delivery States, and Client Surfaces (`R012`)

Anvil starts the closing review automatically once every planned task of an approved PRD revision is `done` and its commit has landed on `main`. You can also check or start a due closing review manually:

```bash
anvil-rs prd close
anvil-rs status
anvil-rs prd show
```

One shared read-only state model in [closing.rs](../crates/anvil-actions/src/closing.rs) exposes six delivery states consistently across CLI (`anvil-rs status`, `anvil-rs prd show`), MCP (`status`, `show_prd` — still 12 MCP tools with zero new closing tools), and Web Workbench (`GET /api/v2/repositories/{repository_id}/prds/{prd_id}`, `GET /api/v2/inbox`, `POST /api/v2/repositories/{repository_id}/prds/{prd_id}/closing-findings/{finding_id}/decision`):

- `building` — Planned tasks are still in progress.
- `waiting_to_land` — All planned tasks are `done`, waiting for their commits to merge onto `main`.
- `in_review` — All planned tasks have landed on `main` and the closing review is due or running.
- `open_findings` — Closing review completed with one or more open PRD requirement findings (`requirement_id` set).
- `delivered` — Closing review passed cleanly or every open PRD requirement finding has been verified resolved on `main` (outside-plan D006 small tasks and outside-plan owner inbox items are tracked independently without holding back `delivered`).
- `not_reviewed` — No reviewer is configured (`not reviewed: no reviewer set`), the configured program is unavailable/unqualified, or the review failed after its single automatic retry.

## Double-Run Confirmation, D006 Routing, and Landed Verification (`R008`, `D006`, `R014`)

Before Anvil creates any task or owner inbox item, it executes each reported finding's test command **twice** against the isolated landed copy (`R008`), verifies that at least one real test ran and failed both times, and preserves confirmed tests under `refs/anvil/closing/`. Findings whose tests pass or run zero tests are marked `unconfirmed` and create no task and no owner prompt.

Confirmed findings follow **D006** routing:

1. **Broken PRD requirement** -> High-priority corrective task (`open_findings`); never deferrable.
2. **Confirmed low-impact fault outside the PRD plan** -> Automatic low-priority small task backed by the failing test without waiting for owner approval.
3. **Confirmed high-impact or disputed outside-plan fault** -> Waits in the Workbench owner inbox for a single explicit decision (`fix_it` or `leave_it`).

When a corrective task is fixed, submitted (`anvil-rs submit <task> --wait`), and merged to `main`, Anvil re-runs the preserved test from `refs/anvil/closing/` against the landed commit (`R014`) before marking the finding `resolved`.

## Worked Mixed-Result Example

The end-to-end journey in [closing_journey_tdd.rs](../crates/anvil-cli/tests/closing_journey_tdd.rs) (see also [Closing procedure](architecture.md#closing-procedure)) runs one mixed closing review on an approved PRD (`R001` flush trailing record on close; `R002` stable header format) and produces all four outcomes from a single review:

1. **High-priority corrective task (`R001`):** *Ledger export drops trailing record on close* (`pytest tests/test_closing_planted.py` fails twice -> preserved under `refs/anvil/closing/`, corrective task created).
2. **Low-priority small task (outside plan, D006):** *Routine whitespace cleanup in unrelated helper* (`pytest tests/test_closing_routine.py` fails twice -> automatic low-priority small task, no owner interruption).
3. **Unconfirmed finding (wrong finding):** *False alarm on stable header format* (`pytest tests/test_closing_wrong.py` passes -> marked `unconfirmed`, zero tasks created, zero owner prompts).
4. **Single owner decision (high-impact outside plan):** *Legacy archive reader truncates oversized rows* (`pytest tests/test_closing_serious.py` fails twice, `high_impact: true` -> waits in owner inbox; owner records `leave_it`).

After an author fixes and lands the `R001` corrective task on `main`, Anvil re-runs the preserved `R001` test on the landed commit, marks `R001` `resolved`, and transitions the PRD from `open_findings` to `delivered`.
