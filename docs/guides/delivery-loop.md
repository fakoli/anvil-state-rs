# Daily Delivery Loop

Use `anvil-rs` for both quick single-task changes (`anvil-rs add`) and multi-task PRD plans (`anvil-rs prd parse` and `anvil-rs plan`). Both paths share the same exclusive claim leases, isolated Git worktrees, and automatic clean-copy proof.

<figure markdown="1">
![Four-step Anvil State loop diagram: Init and Plan, Claim and Isolate, Automatic Proof, and Review and Land](../img/how-it-works.webp)
<figcaption>Every task moves through the same four-stage loop: plan with explicit checks, claim an isolated worktree, verify in a clean copy, and land.</figcaption>
</figure>

## Fast path: small unplanned tasks

For a focused fix or small feature that does not need a full PRD, create and claim the task in one command:

```sh
anvil-rs add "Fix URL normalization" \
  --file src/normalize.rs \
  --check "cargo test" \
  --claim
```

Anvil creates an unplanned task (`small:T001`), opens a linked Git worktree on its own branch, and prints the worktree path. Make your change, commit it inside that worktree, and submit:

```sh
anvil-rs submit small:T001 --cwd <worktree-path> --wait
```

Omit `--claim` to leave the task in the ready queue for another agent.

## Planned path: PRD to ready tasks

For multi-task features, start from a structured Markdown PRD:

```sh
anvil-rs prd template --output prd.md
anvil-rs prd parse --file prd.md --prd feature-x
anvil-rs prd show --prd feature-x
```

Review the parsed requirements, acceptance criteria, and verification checks, then approve the revision and generate ready tasks:

```sh
anvil-rs prd approve --prd feature-x
anvil-rs plan --prd feature-x
```

See [PRD Authoring & Recovery](../prd-template.md) for the complete PRD format and revision rules.

## Claim, build, and verify

Pick the next eligible task or claim a specific task ID:

```sh
anvil-rs next --prd feature-x
anvil-rs claim feature-x:T001
anvil-rs packet feature-x:T001
```

Read the returned work packet before editing. Inside the task's linked Git worktree, implement the change, run local checks, and commit cleanly.

### Dry-run checks vs. automatic proof

| Command | Behavior |
| --- | --- |
| `anvil-rs submit <task> --cwd <wt> --check-only` | Runs checks on the current working folder (including uncommitted edits) with zero state mutation. |
| `anvil-rs submit <task> --cwd <wt> --wait` | Checks out the exact committed Git tree into an isolated clean copy, runs all required checks, and marks the task `done` on pass. |
| `anvil-rs submit <task> --cwd <wt> --wait --fresh` | Ignores cached reusable check passes and verifies from a brand-new clean copy. |
| `anvil-rs submit <task> --cwd <wt> --wait --add-check "<cmd>"` | Appends an extra required check before running verification. |
| `anvil-rs submit <task> --cwd <wt> --wait --replace-check "<cmd>"` | Replaces an unrunnable planned check and labels the completion `check replaced`. |

## Asking questions without stalling

When an agent hits an ambiguous decision while holding a task:

- Ask and block until the owner answers:

  ```sh
  anvil-rs ask feature-x:T001 "Should expired tokens return 401 or 403?"
  ```

- Record an explicit assumption and keep working without blocking:

  ```sh
  anvil-rs ask feature-x:T001 "Should expired tokens return 401 or 403?" --assume "Return 401"
  ```

The owner resolves any open question with `anvil-rs answer`:

```sh
anvil-rs answer Q-1 "Return 401 with WWW-Authenticate header"
```

Pass `--different` when the owner's answer differs from the agent's recorded assumption.

## Landing, review decisions, and closing a PRD

After a verified branch merges to `main`, record its landed state:

```sh
anvil-rs apply feature-x:T001 --landed --commit <merge-sha>
```

Common `anvil-rs apply` governance flags:

| Flag | Purpose |
| --- | --- |
| `--decision approved\|rejected` | Record an independent review decision (with optional `--reviewer` and `--rationale`). |
| `--landed [--commit <oid>]` | Mark a `done` task as landed on `main`. |
| `--reopen` | Return a rejected or blocked task to `ready` with an audited rationale. |
| `--reject` | Send a `done` task back to `ready` when a defect is found after completion. |
| `--supersede` | Close tasks as superseded (`closed`) when replaced by a newer plan. |

Once every planned task of an approved PRD has landed on `main`, inspect or record the closing review:

```sh
anvil-rs prd close --prd feature-x
```
