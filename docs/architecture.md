# Anvil State RS architecture

<figure markdown="1">
![Architecture diagram of the eight Rust crates in anvil-state-rs and the events.jsonl plus SQLite WAL storage layer](img/architecture-crates.webp)
<figcaption>Eight Rust crates share one deterministic domain core and append-only <code>events.jsonl</code> + SQLite WAL storage layer.</figcaption>
</figure>

## Keep verified work moving

**Let agents finish as much work in parallel as they safely can. Interrupt only the work that needs a decision.** Every accepted change still has to meet its requirements and pass its checks.

Suppose two changes need the same file and a third touches a separate component. Coordinate the first two through their claims. Let the third proceed as soon as its dependencies are satisfied. If an agent is waiting for a review, it should be able to take another ready task.

Treat a stalled build as an operational problem. If work is ready and nobody can take it, make the cause visible. Judge design changes by how long ready work sits idle, how often an owner must intervene, how much verified work finishes and how many defects turn up later. A change that speeds up submission by hiding failures makes delivery worse.

## Delivery terms

Each term below has one canonical definition describing **who acts next**, **what action happens**, **what evidence proves the state**, and its **shipped** implementation in this repository. Existing `anvil-rs` CLI and MCP command names are preserved unchanged.

### Readiness

- **Status:** Shipped.
- **Actor:** An authorized reviewer approves the PRD revision (`anvil-rs prd approve`); a worker inspects eligible tasks with `anvil-rs next`.
- **Action:** A task is ready when its owning PRD revision is approved, all declared prerequisite PRDs are approved and completed, and all upstream task dependencies are done. Unplanned small tasks created via `anvil-rs add` enter the ready queue immediately with their required check.
- **Evidence:** Approved PRD lineage and satisfied dependency/prerequisite graph in [plan.rs](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-actions/src/plan.rs), [projection.rs](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-store/src/projection.rs), and [transitions.rs](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-core/src/transitions.rs).

### Claim

- **Status:** Shipped.
- **Actor:** A worker acquires an exclusive lease with `anvil-rs claim` (CLI or MCP `claim`).
- **Action:** Atomically reserves one eligible task, its declared conflict files and conflict groups across all PRDs in the project, and an isolated Git worktree and branch under `state.lock`.
- **Evidence:** Durable `task_claimed` event with `claim_id`, monotonic generation, lease expiry, and checkout identity in [claims.rs](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-actions/src/claims.rs), [store.rs](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-store/src/store.rs), and [worktree.rs](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-git/src/worktree.rs).

### Proof

- **Status:** Shipped.
- **Actor:** Anvil's local check runner, invoked when a worker runs `anvil-rs submit <task> --wait` (CLI or MCP `submit`).
- **Action:** Verifies the claimed checkout is clean, materializes that exact Git tree into an isolated clean copy with its own build directory, and executes every planned check with a scrubbed environment.
- **Evidence:** Passing local `check_results` bound to `(commit_sha, tree_sha, command)` plus any review labels (`tests changed`, `check replaced`) in [checks.rs](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-actions/src/checks.rs), [changed_tests.rs](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-actions/src/changed_tests.rs), and [gates.rs](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-core/src/gates.rs).

### Task completion

- **Status:** Shipped.
- **Actor:** Anvil completes the task automatically once all required checks pass on the submitted commit; an authorized owner handles exceptions or reopening (`anvil-rs apply` or Workbench inbox).
- **Action:** Atomically records the passing `check_results` and transitions the task to `done`, releasing its active lease. Missing or failing proof leaves the task unfinished and rejects premature completion.
- **Evidence:** Durable `check_completed` and `task_completed` events in `events.jsonl` and SQLite projection ([submit.rs](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-actions/src/submit.rs), [apply.rs](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-actions/src/apply.rs), [store.rs](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-store/src/store.rs)).

### Integration

- **Status:** Shipped (Git/PR workflow and Workbench Merge Check).
- **Actor:** An authorized integrator or reviewer lands the verified task commit onto the target integration branch (`main`).
- **Action:** Checks branch overlap with **Merge Check** in the Workbench, resolves any merge conflicts by re-running `anvil-rs submit <task> --wait` on the updated commit, waits for required CI and reviews, and merges to the default branch.
- **Evidence:** Merged commit on the default branch and recorded landing state in [landed.rs](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-git/src/landed.rs) and [routes.rs](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-server/src/routes.rs).

### Closing review

- **Status:** Shipped.
- **Actor:** An independent coding-agent CLI configured via owner-only `closing_reviewer` (never the task author), scheduled automatically once every planned task of an approved PRD revision has landed on `main`, or started manually with `anvil-rs prd close`.
- **Action:** Inspects the combined landed commit inside an isolated shallow copy under `<state_dir>/closing-review/` with `ANVIL_RS_CLOSING=1` read-only enforcement, comparing integrated behavior against the approved PRD requirements, writing focused failing tests for gaps, and holding no task claim.
- **Evidence:** A closing record bound to `(PRD revision, integrated commit)` with double-run counted verification, preserved tests under `refs/anvil/closing/`, and routed outcomes in [closing.rs](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-actions/src/closing.rs), [findings.rs](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-actions/src/findings.rs), and [agents.rs](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-actions/src/agents.rs) (see [Closing procedure](#closing-procedure) and [Closing review guide](https://github.com/fakoli/anvil-state-rs/blob/main/docs/closing-review.md)).

### Follow-up

- **Status:** Shipped.
- **Actor:** Anvil's closing-finding router after independent double-run test confirmation (authors have no deferral option).
- **Action:** Under **D006**, confirmed low-impact faults outside the approved PRD plan automatically become low-priority small tasks backed by the failing test without waiting for owner approval. High-impact or disputed outside-plan findings wait in the owner inbox for a single explicit decision (`fix_it` or `leave_it`). Broken PRD requirements always become high-priority corrective tasks and can never be deferred.
- **Evidence:** Confirmed closing finding, preserved test commit under `refs/anvil/closing/`, and linked task ID or owner decision in [findings.rs](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-actions/src/findings.rs) and [writer.rs](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-server/src/writer.rs).

### Verified resolution

- **Status:** Shipped.
- **Actor:** Anvil's landed-verification runner after a corrective task's commit lands on `main`.
- **Action:** Re-runs the preserved closing test from `refs/anvil/closing/` against the landed commit on `main` in an isolated clean copy and closes the finding as `resolved` only when the test passes; never auto-succeeds on timeout, missing reviewer, or missing proof.
- **Evidence:** Passing landed verification bound to `(finding_id, landed_commit)` in [findings.rs](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-actions/src/findings.rs) and [closing_journey_tdd.rs](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-cli/tests/closing_journey_tdd.rs).

## Measuring delivery

Compare delivery changes over the **same workload and period** across five measurements together:

| Measurement | What it tracks | How to inspect (shipped) |
| --- | --- | --- |
| **Idle time** | Time eligible ready work sits unclaimed or blocked. Treat sustained idle time with eligible work as an incident to diagnose. | `anvil-rs status`, `anvil-rs next`, `anvil-rs list`, `anvil-rs doctor` |
| **Owner interruptions** | Decisions that require explicit owner intervention (approvals, inbox exceptions, disputed escalations). | Workbench review inbox (`anvil-rs web`), `anvil-rs prd show` |
| **Verified completions** | Tasks reaching `done` with passing `check_results` bound to their committed tree. | `anvil-rs list --json`, `anvil-rs show <task>` |
| **Regressions** | Failures discovered after integration or during combined testing. | CI / post-merge checks and reopened defect history |
| **Reopened defects** | Completed tasks returned to `ready` after review or defect discovery (`--reject` for `done` tasks; `--reopen` for `blocked`/`rejected` tasks). | `anvil-rs apply <task> --reject --rationale "..."`, `anvil-rs apply <task> --reopen --rationale "..."`, `events.jsonl` |

**Reject false speedups:** Suppose Run A finishes a workload in 18 minutes with all required checks passing, while Run B finishes in 9 minutes by skipping a required check. Run B does **not** count as an improvement: `anvil-rs submit` reports `evidence_gate_failed` (missing required command proof), leaves the task unfinished, and rejects the apparent speedup.

## Worked coordination and operator examples

### Conflicting edits, independent work, and missing evidence

Suppose an approved PRD has three ready tasks:

- `T001` declares `src/parser.rs` (Worker A claims `T001`).
- `T002` also declares `src/parser.rs`.
- `T003` declares `src/render.rs` (independent).

1. **Who waits and why:** Worker B tries to claim `T002` and receives a `file_conflict` refusal naming `T001`'s active holder and overlapping path `src/parser.rs`. `T002` waits until `T001`'s lease ends.
2. **Independent work proceeds:** While `T002` waits (or while Worker A waits for review on `T001`), Worker B or another ready agent runs `anvil-rs claim` and immediately takes `T003` because `src/render.rs` has no conflict.
3. **New commit invalidates prior proof:** If Worker A commits a follow-up fix on `T001` (or merges `main` into `T001`'s branch), the Git tree changes. Prior `check_results` bound to the old `(commit_sha, tree_sha)` cannot authorize the new commit; `anvil-rs submit T001 --wait` runs the required checks on the new tree.
4. **Missing evidence reports a pending decision:** If a required check is missing or fails on the new commit, Anvil reports a pending decision (`evidence_gate_failed` with the missing/failing check) and rejects any premature claim of success.

### Operator example: a healthy process does not prove a delivery passed

In the Web Workbench or container deployment, `anvil-rs web healthcheck` and `GET /api/v2/healthz` returning HTTP `200` prove only that the server process is alive and serving requests. They never prove that a task's checks passed. If `T001`'s verification command failed on its latest commit, `/api/v2/healthz` still returns `200`, while `anvil-rs show T001`, `anvil-rs status`, and the Workbench review inbox report the failing `check_results` and block task completion.

## How the current engine coordinates work

| Question | Responsibility | Implementation |
| --- | --- | --- |
| What did the owner approve? | A PRD revision records the requirements. Approval is tied to that revision and its content. | [PRD lineage](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-store/src/prd_store.rs) |
| Which tasks can proceed together? | Dependencies determine readiness. Leased claims protect conflicting files and groups across PRDs in a project. | [Claim rules](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-core/src/transitions.rs) and [store operations](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-store/src/store.rs) |
| What justifies completion? | Submitting a clean commit runs every planned check locally in an isolated clean copy of that Git tree. Passing local `check_results` and completion commit atomically; changed tests or replaced checks attach visible labels, and an owner can handle exceptions in the web inbox. | [Automatic submission](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-actions/src/submit.rs) and [store operations](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-store/src/store.rs) |
| What survives a restart? | The store records events and maintains a SQLite projection. Replay lets the operator check the resulting state. | [Event store](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-store/src/store.rs) |

A [PRD](prd-template.md) defines the user outcome and the checks that make it observable. An agent who encounters a defect while working should fix it or report a blocker. Listing a limitation cannot satisfy a failed acceptance criterion.

### One rule across clients

[Shared actions](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-actions/src/lib.rs) enforce planning, approval, claims, submission and review rules. Clients translate requests and display results. The CLI lists 16 everyday commands first. Use the CLI or MCP to submit checks from the claimed checkout. The Workbench displays evidence and accepts authorized decisions.

The `anvil-rs` stdio server exposes 12 MCP tools. Use `status`, `list_tasks`, `get_task` and `get_packet` to inspect work, `add_task`, `claim`, `submit`, `apply`, `ask` and `release` to manage it, and `parse_prd` and `show_prd` for requirements.

### Client installation and state

**No Python state migration** is available. The owner switches trackers manually (D005). The Rust installer keeps its lock and record under `~/.anvil-rs` or `ANVIL_RS_HOME`. Its MCP registration uses the distinct name `anvil-rs`. Existing files backed up by the installer use the suffix `.anvil-rs-bak`.

Unless given `--no-instructions`, the installer places the [same embedded page](https://github.com/fakoli/anvil-state-rs/blob/main/skills/anvil/SKILL.md) in a managed block in the project's `CLAUDE.md` for Claude Code or `AGENTS.md` for Codex, Pi and Antigravity. Project rules outside the block remain in place.

### How the CLI isolates a claim

Use `anvil-rs next` to preview eligible work or `anvil-rs claim` to take it. For an explicit claim, use the offered reference and include `--prd` when shown. JSON returns the reference in `offered_task_id`, the required scope in `required_prd` and the stored identifier in `task.task_id`. Selection checks local conditions. Acquisition rechecks the task and checkout and resolves the remote base.

Run `anvil-rs claim T001` in the project and work in the checkout it reports. In a Git repository, the first claim and later claims each get a branch. The default destination is a sibling directory named `<project>.anvil-rs-worktrees`. A relative `--worktree-path` resolves under that sibling directory. Choose a destination outside any Git checkout, Git metadata and Anvil state directories. New PRD-qualified branches separate the task from its title with two dashes so a task-like title cannot collide with a PRD name. An existing clean tool checkout keeps its branch. If that checkout has edits, save them before retrying or claim from the main checkout. In a project without Git, omit `--shared-tree` and `--worktree` to claim without a checkout.

The [Git resolver](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-git/src/worktree.rs) fetches the remote default branch with a ten-second budget. If the server is unavailable, the CLI reports why it used the local default. A claim records both the default tip and the actual starting commit. Worktree preparation hashes the task ID into a bounded set of locks. Other tasks can proceed during fetch unless they share the same lock. The [store](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-store/src/store.rs) checks eligibility, ownership and the next claim generation again under its writer lock.

A reservation for `src` conflicts with `src/lib.rs` in either order. A reservation for `src2` remains independent. With no files listed, Anvil warns that it cannot check file overlap. Explicit conflict groups still apply.

### From a claim to main

Read the packet in the claimed checkout, implement and commit the change, then run `anvil-rs submit T001 --wait` (or `submit` via MCP). Anvil verifies the checkout is clean, checks out that exact Git tree into an isolated clean copy with its own build directory (`CARGO_TARGET_DIR`), and runs every planned check itself with a scrubbed environment (`PYTEST_ADDOPTS` and similar overrides removed).

When all planned checks pass on that commit, Anvil atomically records the local `check_results` and marks the task `Done` — no signing keys, trust lists, or separate verification command are required. Identical trees with identical check inputs reuse stored passes without re-running. If existing tests were rewritten, deleted, or skipped, Anvil replays the base tests and attaches a `tests changed` label (or blocks completion if an owner-configured `review_command` rejects the diff). Replacing a planned check via `--replace-check` attaches a `check replaced` label, and adding an extra check via `--add-check` requires it to pass too. Legacy `evidence_bundles` or historical `verified_proofs` records alone never authorize completion of an unchecked commit.

Automatic proof is a local-machine boundary: it proves what passed on this host for that exact Git tree, not formal correctness or remote CI parity. When a check fails or a label needs human judgment, the owner can inspect the check output and decide explicitly in the web inbox (`anvil-rs web --allow-writes --actor operator`) — including accepting a failed task with recorded rationale, dismissing a review label, rejecting, or reopening.

Task completion and Git integration are separate. Follow the project's `AGENTS.md` to open a pull request when authorized. If the branch falls behind, merge main into the task branch and re-run `anvil-rs submit T001 --wait` on the new head. Resolve findings and wait for required CI and reviews before merging. Confirm the merge on the default branch.

### Resume interrupted work

Read the refusal and follow the suggested recovery command if authorized. Check `anvil-rs show T001` for dependencies and overlaps. Stop editing if another holder has taken the task.

Claim the same eligible task again after release or expiration. To return a rejected task to the ready queue, run `anvil-rs apply T001 --reopen --rationale "Add the missing test"` with the task ID and reason. The original review remains in the event log.

Every lease advances the generation. A state-only lease leaves the previous verified checkout available for recovery. A legacy branch name alone cannot authorize reuse. Anvil checks the repository, checkout registration, branch and task marker before reuse. It reports private commits and uncommitted paths. Only a clean checkout with no private commits can fast-forward to a newer default. If the checkout is missing or its identity changed, inspect `git worktree list` and restore the original worktree before retrying. Keep any existing branch and edits intact.

Use **Merge Check** in the Workbench review cockpit to compare the task branch with the base and active siblings. Before merging, check the pull request’s base and head against the task branch and the intended integration branch.

For an existing draft with its checks in place and its PRD approved, choose **Make ready** in a writable Workbench (`anvil-rs web --allow-writes --actor operator`). Planning creates new tasks and leaves existing ones alone.

Run `anvil-rs hook stop-gate --actor worker` for an explicit claim holder. The hook reads the current directory and optional session identifier (`session_id` or `conversationId`) from JSON on standard input. Missing verification evidence blocks the stop with exit code 2. This hook allows the session to continue on read failure. Use the submission and verification results for the delivery decision.

## Closing procedure

Anvil's delivery closing procedure is **shipped** across the CLI, MCP server, and Web Workbench. It runs after execution, adds zero new MCP tools (the server remains at 12 MCP tools), adds zero new author-facing submission fields, and requires only one owner-local setting (`closing_reviewer`) in `~/.anvil-rs/config.yaml` (or `$ANVIL_RS_HOME/config.yaml`). See the [closing review guide](https://github.com/fakoli/anvil-state-rs/blob/main/docs/closing-review.md) for reviewer setup, CLI launch flags, and qualification details.

### Start once after the last task lands

When the last planned task finishes, Anvil records the selected revision and finished tasks in private workspace state. The background worker waits for landing, records `closing_review_recorded` with status `due` and runs the review. The next ordinary CLI command can resume an interrupted selection. A snapshot carries the recorded evidence, without scheduling work on restore. Use `anvil-rs prd close <ID>` to request an older result.

The review binds the PRD revision to its integrated commit. Inside `<state_dir>/closing-review/`, `ANVIL_RS_CLOSING=1` causes state-changing commands and hooks to return `closing_review_read_only`. The worker leaves claims and `<state_dir>/check-runner/runner.lock` free while the configured reviewer and independent checks run. Reviews in one project run serially. A terminal result stays in history.

Qualification requires a new, nonempty regular file under `tests/`, a passing `test_run.log` and a valid `findings.json`. Independent verification accepts explicit JavaScript files with `node --test`. The offline journey uses local substitutes for the reviewer and test program.

### Six shared delivery states across CLI, MCP, and Web

One shared read-only state model in [closing.rs](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-actions/src/closing.rs) computes the delivery state for every approved PRD and exposes it consistently in `anvil-rs status`, `anvil-rs prd show`, MCP `status` and `show_prd` ([tools.rs](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-mcp/src/tools.rs)), and the Workbench Web API (`GET /api/v2/repositories/{repository_id}/prds/{prd_id}`, `GET /api/v2/inbox`, `POST /api/v2/repositories/{repository_id}/prds/{prd_id}/closing-findings/{finding_id}/decision`):

| State | Meaning |
| --- | --- |
| `building` | Planned tasks are still in progress or not yet `done`. |
| `waiting_to_land` | All planned tasks are `done`, waiting for their commits to land on `main`. |
| `in_review` | All planned tasks landed on `main` and the closing review is due or running. |
| `open_findings` | Closing review completed with one or more open PRD requirement findings (`requirement_id` set). |
| `delivered` | Closing review passed with zero open PRD requirement findings, or every open PRD requirement finding has been verified resolved on `main` (outside-plan D006 small tasks and outside-plan owner inbox items are tracked independently without holding back `delivered`). |
| `not_reviewed` | Closing review could not run (`not reviewed: no reviewer set`, missing/unqualified reviewer, or failed after retry). |

### Confirm every finding with a double-run test

The reviewer receives the approved PRD, combined diff, and task evidence (`CONTEXT.md`) in its isolated shallow copy and writes focused failing tests for any gap between tasks or unmet requirement. Before Anvil creates any task or owner inbox item, Anvil runs each finding's test command **twice** against the isolated landed copy, verifies it executes at least one real test and fails both times, and preserves the confirmed test under `refs/anvil/closing/`. A finding whose test passes or runs zero tests is recorded as `unconfirmed` and creates no task and no owner prompt.

### Route findings under D006 and verify resolutions on `main`

Confirmed findings are routed deterministically in [findings.rs](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-actions/src/findings.rs):

| Finding | Decision & Next Action | Evidence Required |
| --- | --- | --- |
| **A required PRD outcome fails** | Creates a **high-priority corrective task** (`open_findings`). Cannot be deferred by an author or routed around; fixing it sends the change through normal `anvil-rs claim` and `anvil-rs submit <task> --wait`. | Double-run failing test preserved under `refs/anvil/closing/`, then passing landed verification on `main`. |
| **Confirmed low-impact fault outside the PRD plan (D006)** | Automatically creates a **low-priority small task** backed by the failing test without waiting for owner approval. Does not block unrelated work. | Double-run failing test preserved under `refs/anvil/closing/` and attached as the small task's required check. |
| **Confirmed high-impact or disputed fault outside the PRD plan** | Waits in the Workbench **owner inbox** for one explicit owner decision (`fix_it` or `leave_it`). | Double-run failing test and concise user-impact summary in `GET /api/v2/inbox`. |
| **Wrong or unconfirmed finding** | Marked `unconfirmed`. Creates no task and sends no owner notification. | Passing or zero-test verification run recorded in the closing review log. |

Once a corrective task is fixed, submitted, and merged to `main`, Anvil re-runs the preserved test from `refs/anvil/closing/` against the landed commit in an isolated clean copy. Only a passing landed run marks the finding `resolved`; once no open PRD requirement findings remain, the PRD moves to `delivered` (while outside-plan D006 tasks and outside-plan owner inbox items continue tracking independently).

### Worked example: mixed closing review

The [closing_journey_tdd.rs](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-cli/tests/closing_journey_tdd.rs) test covers three ledger requirements. The reviewer finds a missing flush in `R001`, demonstrates a stable header for `R002`, and leaves legacy compatibility in `R003` unshown. Delivery preserves this gap in `requirements_not_shown`.

1. **All tasks land on `main`:** `T001` completes and merges to `main` with a subtle planted fault (`BUG_MISSING_FLUSH`) that ordinary unit checks missed. Delivery state transitions from `waiting_to_land` to `in_review`.
2. **Independent reviewer runs in isolation:** Anvil launches the configured `closing_reviewer` inside `<state_dir>/closing-review/` with `ANVIL_RS_CLOSING=1` (state-mutating CLI calls fail closed with `closing_review_read_only`). The reviewer inspects the landed tree, writes focused tests, and reports four findings.
3. **Double-run confirmation and D006 routing:** Anvil runs each test twice and routes all four outcomes:
   - **1 high-priority corrective task (`R001`):** *Ledger export drops trailing record on close* (`pytest tests/test_closing_planted.py` fails twice -> confirmed, preserved under `refs/anvil/closing/`, high-priority corrective task created).
   - **1 low-priority small task (outside plan, D006):** *Routine whitespace cleanup in unrelated helper* (`pytest tests/test_closing_routine.py` fails twice -> confirmed low-impact fault, automatic low-priority small task created without interrupting the owner).
   - **1 unconfirmed finding (wrong finding):** *False alarm on stable header format* (`pytest tests/test_closing_wrong.py` passes -> marked `unconfirmed`, zero tasks created, zero owner prompts).
   - **1 single owner decision (high-impact outside plan):** *Legacy archive reader truncates oversized rows* (`pytest tests/test_closing_serious.py` fails twice with `high_impact: true` -> waits in the owner inbox; the owner records `leave_it`).
4. **Fix, land, and verified resolution:** Delivery state is `open_findings` while the `R001` corrective task is open. An author claims the high-priority task, fixes the missing flush, submits with `anvil-rs submit <task> --wait`, and merges to `main`. Anvil re-runs the preserved `R001` test from `refs/anvil/closing/` against the landed commit, marks `R001` `resolved`, and moves the PRD to `delivered` across `anvil-rs status`, `anvil-rs prd show`, MCP `status` / `show_prd`, and the Workbench.

### Retries, failures, and commit changes

Closing review state enforces four invariants yielding **1 resumable review per delivery identity** and **0 unverified resolutions**:

| Event | Shipped Behavior |
| --- | --- |
| **Duplicate completion notification arrives twice** | Deduplicates by delivery identity `(PRD revision, integrated commit)` so only one review runs per landed commit. |
| **Missing `closing_reviewer` setting** | Records `not reviewed: no reviewer set` and emits a single notice with the example config line; never auto-succeeds. |
| **Failed launch, unreadable `findings.json` or 20-minute timeout** | Anvil retains the attempt evidence and retries once. A second failure records `not_reviewed` and emits `closing_review_failed`. |
| **Integrated commit changes** | Preserves prior evidence as historical context, invalidates conclusions tied to the old commit, and requires fresh verification on the new landed commit (`0` unverified resolutions). |

Track one finding per distinct failure even if several tasks mention it. Resolve the original finding only when landed verification of the linked fix demonstrates the required outcome.

## Multi-host Hub coordination

When teams coordinate across multiple workstations, `anvil-rs` supports an opt-in **Central Hub mode** powered by `crates/anvil-remote` (`hyper` + `hyper-util` + `tokio-rustls`, zero `reqwest`/`oauth2`) and the authenticated Hub API v2 routes in `crates/anvil-server`:

- **Canonical project identity:** Satellite checkouts on Linux, macOS, and Windows resolve to one canonical hub project key derived from the normalized Git remote URL (or an explicit operator-configured `hub_project` override).
- **Single-writer arbitration and custody:** The Hub serializes all claims, submissions, and approvals through `StoreBackend`, enforcing `(actor, host_id, claim_id)` custody on leases and proof submissions while checks still execute locally in each satellite's isolated Git worktree.
- **Pushed-commit policy:** Projects can opt into `require_pushed_commit = true` so `apply --approve` verifies that the reviewed evidence commit SHA exists on the configured Git remote before marking a task `done`.
- **Unified Fleet Workbench:** `anvil-rs web` surfaces `actor @ host_id` attribution badges and host filters across projects while preserving read-only vs `--allow-writes` authorization.

See [Central Hub mode](hub-mode.md) and [multi_host_hub_tdd.rs](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-cli/tests/multi_host_hub_tdd.rs) for the complete operational setup and contention verification suite.
