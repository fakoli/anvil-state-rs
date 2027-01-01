# Daily Delivery Loop

Start in a [Hub client checkout](../hub-mode.md#connect-a-client) or an [initialized standalone project](../getting-started.md). Run `anvil-rs status --json` to verify the project before claiming work.

<figure markdown="1">
![Four-step Anvil State loop diagram: Init and Plan, Claim and Isolate, Automatic Proof, and Review and Land](../img/how-it-works.webp)
<figcaption>Plan explicit checks, claim a worktree, verify the change and land it.</figcaption>
</figure>

## Fast path: small unplanned tasks

Create and claim a focused fix in one command.

```sh
anvil-rs add "Fix URL normalization" \
  --file src/normalize.rs \
  --check "cargo test" \
  --claim
```

Read `anvil-rs packet small:T001` in the returned worktree, substituting the actual task ID. Make the change, test it and commit. Run `anvil-rs submit small:T001 --wait` in that worktree. Omit `--claim` at creation to queue the task for another agent.

## Planned path: PRD to ready tasks

Run `anvil-rs prd template --output prd.md` and fill in the [PRD](../prd-template.md). For a new PRD, check the parsed requirements, acceptance criteria and verification commands before approval.

```sh
anvil-rs prd parse --file prd.md --prd feature-x --expect-absent
anvil-rs prd show --prd feature-x
```

An authorized reviewer approves the current revision with `anvil-rs prd approve --prd feature-x`. Then run `anvil-rs plan --prd feature-x`.

## Claim, build, and verify

Preview work with `anvil-rs next --prd feature-x`, then use `anvil-rs claim feature-x:T001` with the selected task ID. In the returned checkout, read the packet before editing. Test and commit the change before submitting it.

```sh
anvil-rs packet feature-x:T001
# Implement, test and commit the change here.
anvil-rs submit feature-x:T001 --wait
```

`--check-only` runs checks against the working directory, including uncommitted changes. It does not complete the task.

| Mode | What happens on submission |
| --- | --- |
| [Hub](../hub-mode.md#work-from-a-client) | The claiming client runs checks in its checkout. The Hub records evidence for independent review. Use `apply --decision approved` after review. |
| [Standalone](../proof.md) | Anvil verifies the committed tree in a clean copy or reuses matching proof. Use `--fresh` to force a new run. A passing automatic check completes the task. |

In standalone mode, `--add-check "<cmd>"` adds a required check and `--replace-check "<cmd>"` replaces an unrunnable one with a visible review label. The Hub refuses both options.

## Asking questions without stalling

Ask with `anvil-rs ask feature-x:T001 "How should expired tokens be handled?"`. By default, Anvil releases the claim and blocks the task. Append `--assume "Return 401"` to record an assumption and keep working. The owner answers with `anvil-rs answer <question-id> "<answer>"` and adds `--different` if the assumption was wrong.

## Review and land

Follow the project's independent review, CI and merge rules. A completed task and a merged change are [separate milestones](../architecture.md#delivery-terms). After verifying the merge on the default branch, record it from the project that owns the ledger. For a shared project, run this on the Hub host without a client `server` setting. Set `merge_sha` to the verified merge commit.

```sh
anvil-rs apply feature-x:T001 --landed --commit "$merge_sha"
```

Once every planned task has landed on `main`, inspect or record the closing review.

```sh
anvil-rs prd close --prd feature-x
```
