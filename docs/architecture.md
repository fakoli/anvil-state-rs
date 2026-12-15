# Anvil State RS architecture

## Keep verified work moving

**Let agents finish as much work in parallel as they safely can. Interrupt only the work that needs a decision.** Every accepted change still has to meet its requirements and pass its checks.

Suppose two changes need the same file and a third touches a separate component. Coordinate the first two through their claims. Let the third proceed as soon as its dependencies are satisfied. If an agent is waiting for a review, it should be able to take another ready task.

Treat a stalled build as an operational problem. If work is ready and nobody can take it, make the cause visible. Judge design changes by how long ready work sits idle, how often an owner must intervene, how much verified work finishes and how many defects turn up later. A change that speeds up submission by hiding failures makes delivery worse.

## Delivery terms

Each term below has one canonical definition describing **who acts next**, **what action happens**, **what evidence proves the state**, and whether the behavior is **shipped** in this repository or **proposed** for a future release. Existing `anvil-rs` CLI and MCP command names are preserved unchanged.

### Readiness

- **Status:** Shipped.
- **Actor:** An authorized reviewer approves the PRD revision (`anvil-rs prd approve`); a worker inspects eligible tasks with `anvil-rs next`.
- **Action:** A task is ready when its owning PRD revision is approved, all declared prerequisite PRDs are approved and completed, and all upstream task dependencies are done. Unplanned small tasks created via `anvil-rs add` enter the ready queue immediately with their required check.
- **Evidence:** Approved PRD lineage and satisfied dependency/prerequisite graph in [plan.rs](../crates/anvil-actions/src/plan.rs), [projection.rs](../crates/anvil-store/src/projection.rs), and [transitions.rs](../crates/anvil-core/src/transitions.rs).

### Claim

- **Status:** Shipped.
- **Actor:** A worker acquires an exclusive lease with `anvil-rs claim` (CLI or MCP `claim`).
- **Action:** Atomically reserves one eligible task, its declared conflict files and conflict groups across all PRDs in the project, and an isolated Git worktree and branch under `state.lock`.
- **Evidence:** Durable `task_claimed` event with `claim_id`, monotonic generation, lease expiry, and checkout identity in [claims.rs](../crates/anvil-actions/src/claims.rs), [store.rs](../crates/anvil-store/src/store.rs), and [worktree.rs](../crates/anvil-git/src/worktree.rs).

### Proof

- **Status:** Shipped.
- **Actor:** Anvil's local check runner, invoked when a worker runs `anvil-rs submit <task> --wait` (CLI or MCP `submit`).
- **Action:** Verifies the claimed checkout is clean, materializes that exact Git tree into an isolated clean copy with its own build directory, and executes every planned check with a scrubbed environment.
- **Evidence:** Passing local `check_results` bound to `(commit_sha, tree_sha, command)` plus any review labels (`tests changed`, `check replaced`) in [checks.rs](../crates/anvil-actions/src/checks.rs), [changed_tests.rs](../crates/anvil-actions/src/changed_tests.rs), and [gates.rs](../crates/anvil-core/src/gates.rs).

### Task completion

- **Status:** Shipped.
- **Actor:** Anvil completes the task automatically once all required checks pass on the submitted commit; an authorized owner handles exceptions or reopening (`anvil-rs apply` or Workbench inbox).
- **Action:** Atomically records the passing `check_results` and transitions the task to `done`, releasing its active lease. Missing or failing proof leaves the task unfinished and rejects premature completion.
- **Evidence:** Durable `check_completed` and `task_completed` events in `events.jsonl` and SQLite projection ([submit.rs](../crates/anvil-actions/src/submit.rs), [apply.rs](../crates/anvil-actions/src/apply.rs), [store.rs](../crates/anvil-store/src/store.rs)).

### Integration

- **Status:** Shipped (Git/PR workflow and Workbench Merge Check).
- **Actor:** An authorized integrator or reviewer lands the verified task commit onto the target integration branch (`main`).
- **Action:** Checks branch overlap with **Merge Check** in the Workbench, resolves any merge conflicts by re-running `anvil-rs submit <task> --wait` on the updated commit, waits for required CI and reviews, and merges to the default branch.
- **Evidence:** Merged commit on the default branch and recorded landing state in [landed.rs](../crates/anvil-git/src/landed.rs) and [routes.rs](../crates/anvil-server/src/routes.rs).

### Closing review

- **Status:** Proposed until verified (not yet shipped in the current engine).
- **Actor:** An independent reviewer (never the task author), scheduled automatically once after the last task of an approved PRD revision completes and integrates.
- **Action:** Inspects the combined commit against the approved PRD requirements using existing task evidence and focused reproductions, holding no task claim and never blocking unrelated builds.
- **Evidence:** A closing record bound to `(PRD revision, integrated commit)` citing passing `check_results`, review decisions, and any reproduction output (see [Proposed closing procedure](#proposed-closing-procedure)).

### Follow-up

- **Status:** Proposed until verified (not yet shipped in the current engine).
- **Actor:** An independent reviewer only (authors have no deferral option).
- **Action:** For a confirmed defect outside the approved PRD scope, links real tracked work (or drafts the smallest suitable item) after checking existing acceptance criteria first. A draft link records work owed and grants no permission to implement it.
- **Evidence:** Linked work item identifier, reproduction evidence, responsible owner or queue, and a testable acceptance criterion.

### Verified resolution

- **Status:** Proposed until verified (not yet shipped in the current engine).
- **Actor:** An independent reviewer or verifier after a linked fix lands.
- **Action:** Closes the original closing-review finding only when fresh verification demonstrates the required outcome on the fixing commit; never auto-succeeds on timeout, missing reviewer, or missing proof.
- **Evidence:** Passing verification results on the fixing commit linked back to the original finding.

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
| What did the owner approve? | A PRD revision records the requirements. Approval is tied to that revision and its content. | [PRD lineage](../crates/anvil-store/src/prd_store.rs) |
| Which tasks can proceed together? | Dependencies determine readiness. Leased claims protect conflicting files and groups across PRDs in a project. | [Claim rules](../crates/anvil-core/src/transitions.rs) and [store operations](../crates/anvil-store/src/store.rs) |
| What justifies completion? | Submitting a clean commit runs every planned check locally in an isolated clean copy of that Git tree. Passing local `check_results` and completion commit atomically; changed tests or replaced checks attach visible labels, and an owner can handle exceptions in the web inbox. | [Automatic submission](../crates/anvil-actions/src/submit.rs) and [store operations](../crates/anvil-store/src/store.rs) |
| What survives a restart? | The store records events and maintains a SQLite projection. Replay lets the operator check the resulting state. | [Event store](../crates/anvil-store/src/store.rs) |

A [PRD](prd-template.md) defines the user outcome and the checks that make it observable. An agent who encounters a defect while working should fix it or report a blocker. Listing a limitation cannot satisfy a failed acceptance criterion.

### One rule across clients

[Shared actions](../crates/anvil-actions/src/lib.rs) enforce planning, approval, claims, submission and review rules. Clients translate requests and display results. The CLI lists 16 everyday commands first. Use the CLI or MCP to submit checks from the claimed checkout. The Workbench displays evidence and accepts authorized decisions.

The `anvil-rs` stdio server exposes 11 MCP tools. Use `status`, `list_tasks`, `get_task` and `get_packet` to inspect work, `add_task`, `claim`, `submit`, `apply` and `release` to manage it, and `parse_prd` and `show_prd` for requirements.

### Client installation and state

**No Python state migration** is available. The owner switches trackers manually (D005). The Rust installer keeps its lock and record under `~/.anvil-rs` or `ANVIL_RS_HOME`. Its MCP registration uses the distinct name `anvil-rs`. Existing files backed up by the installer use the suffix `.anvil-rs-bak`.

Unless given `--no-instructions`, the installer places the [same embedded page](../skills/anvil/SKILL.md) in a managed block in the project's `CLAUDE.md` for Claude Code or `AGENTS.md` for Codex, Pi and Antigravity. Project rules outside the block remain in place.

### How the CLI isolates a claim

Use `anvil-rs next` to preview eligible work or `anvil-rs claim` to take it. For an explicit claim, use the offered reference and include `--prd` when shown. JSON returns the reference in `offered_task_id`, the required scope in `required_prd` and the stored identifier in `task.task_id`. Selection checks local conditions. Acquisition rechecks the task and checkout and resolves the remote base.

Run `anvil-rs claim T001` in the project and work in the checkout it reports. In a Git repository, the first claim and later claims each get a branch. The default destination is a sibling directory named `<project>.anvil-rs-worktrees`. A relative `--worktree-path` resolves under that sibling directory. Choose a destination outside any Git checkout, Git metadata and Anvil state directories. New PRD-qualified branches separate the task from its title with two dashes so a task-like title cannot collide with a PRD name. An existing clean tool checkout keeps its branch. If that checkout has edits, save them before retrying or claim from the main checkout. In a project without Git, omit `--shared-tree` and `--worktree` to claim without a checkout.

The [Git resolver](../crates/anvil-git/src/worktree.rs) fetches the remote default branch with a ten-second budget. If the server is unavailable, the CLI reports why it used the local default. A claim records both the default tip and the actual starting commit. Worktree preparation hashes the task ID into a bounded set of locks. Other tasks can proceed during fetch unless they share the same lock. The [store](../crates/anvil-store/src/store.rs) checks eligibility, ownership and the next claim generation again under its writer lock.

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

## Proposed closing procedure

> **Status: Proposed until verified.** The procedure below is a design for a future release and is **not** shipped in the current `anvil-rs` engine. It runs after execution, adds no new field to task submission, and prescribes no new database schema.

### Start once after the last task

When all tasks for an approved PRD revision are done, Anvil should automatically schedule an independent closing review of the combined commit without an owner prompt. Keep task completion and closing status separate. If integration is still running, wait for its result in the background. Hold no task claim and leave unrelated builds free to proceed.

Bind the review to the delivery identity `(PRD revision, integrated commit)`. Authors have **no deferral option**: known failures remain actionable during execution, and an independent reviewer rejects any attempt to defer a failed acceptance criterion.

### Look for gaps between tasks

Use existing task results, failures, retries, skipped checks, review comments, and delivery notes. Compare the integrated behavior with the approved requirements. Reuse valid evidence and run a focused reproduction where results disagree. A clean review closes with a link to its evidence.

For example, a test may show that an editor hides stale text after a file changes. That leaves a separate question: can a stale save overwrite a revision committed by another writer? Look for a test of two writers. If it is missing, reproduce the sequence and check that the losing save reports a conflict and the winning revision remains intact.

### Decide what happens to each finding

A reviewer independent of the authors records the evidence, reasoning, and next action. Check existing acceptance criteria first. Link existing work when its acceptance criteria cover the failure; a shared file or similar title alone is insufficient.

| Finding | Decision & Next Action | Evidence Required |
| --- | --- | --- |
| **A required outcome fails** | Flag the affected delivery for **correction**. Name *which requirement failed*, *the correction needed*, and *the evidence required to accept it*. Preserve earlier evidence and send the fix through normal verification. Reject any author deferral — a link cannot turn a failure into a pass. | Failing check/reproduction on the integrated commit, then passing `check_results` on the fixing commit. |
| **A confirmed defect falls outside the approved scope** | Independent reviewer creates or links a **follow-up** item with reproduction evidence, a responsible owner or queue, and a testable result. A draft link records work owed and grants **no permission to implement it**. Distinguish this from the later **Delivery Closing D006** proposal (proposed until verified), which would create a low-priority small task for a confirmed low-impact defect. | Reproduction evidence, owner/queue assignment, testable acceptance criterion, and later verified resolution. |
| **Intentional behavior or already fixed** | Close as **intentional** or **already fixed** only when backed by a prior decision or passing verification. If evidence is missing, leave the conclusion **open**. | Cited decision ID (for example `D005`) or passing verification record. |
| **High-impact or disputed finding** | Narrow **owner escalation** for that specific decision only. Retain all applicable safety and release gates and let unaffected work continue. | Concise summary of the disputed evidence and the exact owner decision needed. |

### Synthetic delivery record (proposed example)

The following synthetic record illustrates one mixed closing review across a completed PRD revision (proposed format, not a shipped schema):

| Field | Example Value |
| --- | --- |
| **PRD revision** | `PRD-v0.5-checkout` rev `3` |
| **Commit** | `9f3c2a1` (integrated on `main`) |
| **Evidence** | Task `check_results` for `T001`–`T004`, plus focused two-writer conflict reproduction |
| **Reviewer** | `reviewer:independent-1` (distinct from all task authors) |
| **Decision** | Mixed — 1 correction required (`R002`), 1 out-of-scope follow-up linked, 1 intentional behavior cited (`D005`), 1 disputed timeout escalated to owner; author deferral attempt on `R002` rejected; 1 unsupported hypothesis left `open` |
| **Linked item** | `PRD-v0.5-checkout:T002` (correction for `R002`: stale-save conflict test required); `DRAFT-followup-metrics-null` (out-of-scope defect, owner: `queue:observability`, testable result: null metric returns `400`, draft link grants no implementation permission) |
| **Verification status** | `pending_correction` (`0` unverified resolutions; closes only after `R002` fix passes verification and owner resolves escalation) |

### Retries, failures, and commit changes

Without prescribing a new database schema, closing review state obeys four invariants yielding **1 resumable review per delivery identity** and **0 unverified resolutions**:

| Event | Required Behavior |
| --- | --- |
| **Duplicate completion notification arrives twice** | Deduplicate by delivery identity `(PRD revision, integrated commit)` and resume the single existing review (1 resumable review, zero duplicates). |
| **Missing reviewer** | Keep the review `pending` and show uncertainty; never auto-succeed on timeout. |
| **Failed review or failed reproduction** | Preserve prior evidence, record the failed attempt and uncertainty, and keep the review resumable (`0` unverified resolutions). |
| **Integrated commit changes** | Preserve prior evidence as historical context, invalidate conclusions tied to the old commit, and require fresh verification on the new commit (`0` unverified resolutions). |

Track one finding per distinct failure even if several tasks mention it. Resolve the original finding only when verification of the linked fix demonstrates the required outcome.
