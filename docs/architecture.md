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
| What justifies completion? | A submission records evidence. The review decision applies the task's evidence policy. A successful command alone cannot waive required proof. | [Evidence rules](../crates/anvil-core/src/gates.rs) and [review application](../crates/anvil-store/src/store.rs) |
| What survives a restart? | The store records events and maintains a SQLite projection. Replay lets the operator check the resulting state. | [Event store](../crates/anvil-store/src/store.rs) |

A [PRD](prd-template.md) defines the user outcome and the checks that make it observable. An agent who encounters a defect while working should fix it or report a blocker. Listing a limitation cannot satisfy a failed acceptance criterion.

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
