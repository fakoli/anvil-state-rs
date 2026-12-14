# Anvil State RS architecture

## Keep verified work moving

**Let agents finish as much work in parallel as they safely can. Interrupt only the work that needs a decision.** Every accepted change still has to meet its requirements and pass its checks.

Suppose two changes need the same file and a third touches a separate component. Coordinate the first two through their claims. Let the third proceed as soon as its dependencies are satisfied. If an agent is waiting for a review, it should be able to take another ready task.

Treat a stalled build as an operational problem. If work is ready and nobody can take it, make the cause visible. Judge design changes by how long ready work sits idle, how often an owner must intervene, how much verified work finishes and how many defects turn up later. A change that speeds up submission by hiding failures makes delivery worse.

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

The following procedure is a design for a future release. It runs after execution and adds no new field to a task submission.

### Start once after the last task

When all tasks for an approved PRD revision are done, Anvil should automatically schedule an independent review of the combined result. The owner should never need to prompt it. Keep task completion and closing status separate. If integration is still running, wait for its result in the background. Hold no claim and leave unrelated builds free to proceed.

Bind the review to the PRD revision and the exact integrated commit. Repeated completion events should resume the same review. A changed result requires fresh evidence for the affected work.

### Look for gaps between tasks

Use existing task results, failures, retries, skipped checks, review comments and delivery notes. Compare the integrated behavior with the approved requirements. Reuse valid evidence and run a focused reproduction where results disagree. A clean review should close with a link to its evidence.

For example, a test may show that an editor hides stale text after a file changes. That leaves a separate question. Can a stale save overwrite a revision committed by another writer? Look for a test of two writers. If it is missing, reproduce the sequence and check that the losing save reports a conflict and the winning revision remains intact.

### Decide what happens to each finding

A reviewer independent of the authors records the evidence, reasoning and next action. Authors cannot defer their own findings. Check existing tasks and draft requirements first. Link existing work when its acceptance criteria cover the failure. A shared file or similar title alone is insufficient.

| Finding | Action |
| --- | --- |
| A required outcome fails | Flag the affected delivery for correction. Preserve earlier evidence and send the fix through normal verification. A link cannot turn a failure into a pass. |
| A confirmed defect falls outside the approved scope | The reviewer may defer it only to a tracked item with evidence, an owner or responsible queue and a testable outcome. If none exists, draft the smallest suitable item and link it. Keep the defect visible until the fix is verified. |
| The behavior is intentional or already fixed | Cite the decision or passing verification. If evidence is missing, keep the question open. |
| Impact is high or classification is disputed | Escalate the specific decision to the owner. Retain all applicable safety and release gates. Continue unaffected work. |

Track one finding per distinct failure even if several tasks mention it. Show outstanding reviews, decisions and linked work with delivery status. Resume interrupted reviews without creating duplicates. Resolve the original finding when verification of the linked fix demonstrates the required outcome.
