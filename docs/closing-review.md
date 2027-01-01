# Closing review

Set the reviewer once in your own `$HOME/.anvil-rs/config.yaml`. If you use `ANVIL_RS_HOME`, edit `config.yaml` there instead. Replace `local/demo` with a working Pi provider and model on this machine.

```yaml
closing_reviewer: "pi local/demo high"
```

Finish the planned tasks and merge them into `main`. Anvil watches newly completed work and starts one background review when it lands. The submitting command can exit before the review starts.

```bash
anvil-rs status
anvil-rs prd show --id PRD-fresh
```

Use your PRD ID in place of `PRD-fresh`. Approval lets work begin. A task reaches `done` when its checks or review pass. Delivery accounts for the integrated result. Look at `delivery.state`, `delivery.counts` and the requirement details in `anvil-rs --json --full prd show --id PRD-fresh`.

## Request an older review

Upgrading, checking status and restoring a snapshot leave earlier results alone. Select an older landed PRD explicitly, even if its review already says `due`. If the record lacks the Markdown saved at approval, Anvil reports the missing source and leaves the review queue unchanged.

```bash
anvil-rs prd close older
```

The command returns the review ID immediately. Repeating it reuses that identity, including a terminal result. Without an ID, `anvil-rs prd close` uses the current PRD.

Anvil checks `origin/main` by default, then local `main`, then the equivalent `master` refs. Use `--main-ref release` to check the `release` branch. In this workspace, Anvil checks linked fixes for that review against the same branch. A new revision gets its own review.

### When an older review predates the landing

An older installation could queue a review before the implementation reached the main branch. Check the saved result with `anvil-rs --json --full prd show --id PRD-older`. Compare `delivery.integrated_commit` with the verified landing for the task. A squash merge can change commit IDs while preserving the work, so compare the relevant files too.

If the reviewed tree lacks the implementation, preserve the review ID, commit and requirement results. Repeating `prd close` with a newer `--main-ref` reuses the completed review for the same approved revision and task commits. Restoring a snapshot preserves that result too.

To verify the landing, check out the verified landing commit in a disposable worktree and run the original requirement checks there. Record the commit, commands and outcomes alongside the original review ID in the delivery record. This supplemental evidence leaves the historical verdict unchanged. If a requirement still fails, track the repair separately.

## Understand the result

| Delivery state | What to check |
| --- | --- |
| `building` | Complete the remaining planned tasks. A blocked task holds the review. |
| `waiting_to_land` | Confirm the merge on the selected ref. For a squash or manual integration, use `anvil-rs apply T001 --landed --commit <SHA>` only after checking the landed change. |
| `in_review` | Inspect `delivery.progress.runner_running`, the review ID and the reason. A due review can be waiting for its worker. |
| `open_findings` | Fix the linked requirement failures and land the corrections. |
| `delivered` | Read the counts as well. Requirements the reviewer could not demonstrate remain visible under `requirements_not_shown`. |
| `not_reviewed` | Check the reason. A missing owner setting, unavailable program, failed qualification, rejected report or exhausted attempt budget cannot show delivery. |

Both `anvil-rs apply T001 --landed` and the MCP `apply` tool with `landed` set to `true` save the landing before waking the worker. If the worker fails to start, the landing stays recorded. Run `anvil-rs status` to retry the launch.

The CLI, MCP `status` and `show_prd`, and Workbench use the same delivery record. After an interruption, run `anvil-rs status` in the workspace. Anvil resumes only work it recorded for review. It preserves completed attempts and discards stale replies.

Anvil waits for a previous reviewer to exit before reusing its directory. If the saved `reviewer.pid` is unreadable or invalid, recovery pauses and preserves the directory. Confirm the previous reviewer has stopped and resolve the file error before retrying.

If a notice says Anvil could not queue a review, the completed task or landing still stands. After landing, run `anvil-rs prd close ID` with the affected PRD ID. If a queued review stops because the state directory is temporarily unavailable, restore access and run `anvil-rs status`.

Anvil allows 20 minutes per review attempt. A failed launch, timeout or missing or unreadable report gets one retry. A terminal review stays in history. Fix configuration before the next result. Anvil uses only the selected program, model and effort.

## Configure the reviewer

Use `<program> <model> <effort>`. Supported programs are `pi`, `codex`, `agy` and `claude`. Effort can be `low`, `medium`, `high` or `xhigh` when supported by the program. A tracked project setting is refused. An untracked project override cannot select a reviewer. With no owner setting, Anvil records `not reviewed: no reviewer set`.

Use a trusted executable and workspace. Pi retains its provider configuration and can run shell commands in a disposable checkout. The separate Git copy protects the evidence from changes in the review copy. It does not provide an operating-system sandbox. Anvil removes inherited API key variables, rejects `openrouter/` Pi models for automatic closing, and disables extra Pi context and extensions. Pi still contacts the selected provider.

Before each review Anvil qualifies the configured command in a disposable project. It requires a successful exit, a fresh nonempty regular test file under `tests/`, `test_run.log` containing `PASS` and a newline, and a `findings.json` object with an empty `findings` array.

### Launch arguments

| Program | Write-Enabled Headless Arguments | Model Argument | Effort Argument | Isolation / Write Scope |
| --- | --- | --- | --- | --- |
| `claude` | `-p --output-format text --setting-sources "" --no-session-persistence --permission-mode acceptEdits --disable-slash-commands` | `--model <model>` | `--effort <effort>` | Isolated copy + `acceptEdits` non-interactive mode |
| `codex` | `exec --sandbox workspace-write --ephemeral -` | `-m <model>` | `-c model_reasoning_effort="<effort>"` | Built-in `workspace-write` sandbox |
| `agy` | `--print --output-format text --mode accept-edits --sandbox --disable-slash-commands` | `--model <model>` | `--effort <effort>` | Built-in `--sandbox` + `accept-edits` mode |
| `pi` | `--print --no-session --no-extensions --no-mcp --no-skills --tools read,bash,edit,write --offline --no-context-files --no-prompt-templates --no-themes --no-approve` | `--model <model>` | `--thinking <effort>` | Explicit built-in tool allowlist, offline mode, no MCP/extensions/skills |

## Verify the evidence

The reviewer tests the pinned integrated commit in a detached copy. The patch shows only the changes Anvil can attribute to the approved PRD from its checked attempts and Git landings. The context and instructions explain missing history, inseparable edits and clipped patches. A neighboring change can affect the tests without belonging to the PRD.

The worker runs reviews serially within a project and holds no task claim. The copy lives under `<state_dir>/closing-review/runs/<review_id>/copy/`. The `ANVIL_RS_CLOSING=1` guard blocks state-changing Anvil commands. The report must identify the PRD, review and commit and account for every requirement. A passing command must exit successfully and run at least one test.

### How Anvil decides whether to open a repair

1. Anvil checks the named test on the delivered code. Two runs must fail at the same assertion with the same test source and count. A summary count alone cannot identify the assertion.
2. In a separate checkout, Anvil reverses the proven changes, checks the affected files against their recorded versions and verifies that restoring the changes reproduces the integrated tree. It keeps the delivered tests and any validated reviewer tests.
3. Anvil repeats the delivered failure with a clean build and matching Git metadata. The same command must then pass twice on the comparison tree with the original test and count.
4. If the same assertion already failed, Anvil keeps the observation without charging the PRD. An exception applies when the exact approved check directly covers the promised outcome, passed on the checked task revision, and the same single assertion still fails on both trees. A requirement ID alone cannot establish this link.

For example, if a journal repair lands just before a guide update, the guide review tests the integrated journal. Removing the guide must fix the failure before Anvil attributes a regression to the guide.

Read `delivery.findings[].status_reason` in `anvil-rs --json --full prd show --id PRD-fresh` or MCP `show_prd` for the comparison and any repair update. The owner’s choice and explanation appear separately under `owner_decision`. When several requirements cite the same command on the same tree, they share one result. A later pass cannot erase a failed run.

An unconfirmed finding remains visible with its reason. It does not mark a requirement as broken. Unresolved ownership, later overlapping edits, a changed test harness, inconsistent results, incomplete output, setup errors, timeouts and empty runs can leave the finding unconfirmed. They create no corrective work.

### Choosing a reproducer

Use a focused `cargo test`, `cargo nextest run`, `pytest`, `vitest`, `go test` or `node --test` command. For Cargo, use a single integration target and an `assert!`, `assert_eq!` or `assert_ne!` site in the test source. A closing write refusal in a panic message is a setup error. For Node, name an explicit relative file such as `node --test tests/export.test.mjs`. Multiple files can count toward requirement checks, but ambiguous test names or packages cannot prove a repair. Shell syntax, extra Node flags and directory traversal are refused.

Anvil imports reviewer test commits into a fresh repository and ignores the reviewer’s Git settings, refs and alternate object stores. It retains confirmed test commits under `refs/anvil/closing/`. When a repair lands, the original test must pass with its source unchanged before and after the run. Altering runner settings, replacing the assertion or passing a sibling test leaves the finding unresolved.

Older records that lack an assertion identity may require two fresh reproductions on the original commit. Missing or conflicting evidence leaves the finding unresolved. The original records stay intact.

- A requirement failure creates a high-priority correction.
- For a low-impact issue outside the plan, Anvil links an existing task when one covers the issue, even in another PRD. If no task covers it, or the linked task becomes blocked, withdrawn or closed, Anvil creates or reuses a low-priority correction.
- If a correction itself becomes blocked, withdrawn or closed, Anvil asks the owner to decide. Serious or disputed issues also require the owner to choose `fix_it` or `leave_it` (D006).

These rules also apply when three consecutive check refusals automatically block a task. If Anvil saves the task update but cannot update the finding, run `anvil-rs prd close ID` with the ID of the PRD that reported the finding. Anvil retries the update without calling the model again.

### Isolated Cargo self-tests

Anvil's integration tests create temporary Anvil projects. The closing write guard normally prevents this. On Linux you can let the independent verifier run approved `cargo test` commands in Bubblewrap. The reviewer and its subprocesses keep the write guard. Other runners, including `cargo nextest`, keep their existing behavior.

You need `/usr/bin/bwrap`, unprivileged user namespaces, Git, GCC and a trusted Rust toolchain. Run the ignored isolation test directly on the host from the Anvil source tree. It needs host tools unavailable inside the verifier. Prepare a fresh directory outside the checkout for public crates.io dependencies. Use an empty destination dedicated to this export. Cargo may remove existing files there.

```bash
cargo test --locked -p anvil-actions --lib disposable_cargo_is_isolated -- --ignored
rustc --print sysroot
cargo vendor --locked "$HOME/anvil-vendor"
```

Add this block alongside `closing_reviewer` in your own `$HOME/.anvil-rs/config.yaml` or `$ANVIL_RS_HOME/config.yaml`. Replace the examples with the absolute sysroot printed by Rust and the absolute export path. Anvil supplies the Cargo source settings. Keep private packages, caches and credentials out of both inputs.

```yaml
closing_fixture_inputs:
  toolchain: /absolute/path/to/rust/sysroot
  vendor: /absolute/path/to/anvil-vendor
```

Each check gets read-only sources, a fresh home and build tree, empty Git metadata and a private network namespace. The writable `/tmp` has a 4 GiB limit. Cargo runs offline against the lockfile. On unsupported systems, or when setup fails, Anvil reports missing evidence and never retries with wider access.

- Check `delivery.counts` and `delivery.requirements[].reason` with `anvil-rs --json --full prd show --id PRD-fresh`. MCP exposes the same summary in `status` and details in `show_prd`. Even a `delivered` PRD can have zero requirements shown.
- If the toolchain or vendor directory is missing, fix the paths before the next check. A repair that Anvil cannot verify stays unresolved and may require an owner decision. Check `delivery.counts.awaiting_owner_findings`.
- After an interruption, `anvil-rs status` resumes pending work. Repeating `prd close` preserves completed evidence.
- To return to guarded verification for future checks, remove `closing_fixture_inputs` from your owner configuration.

### Worked example

The [closing_journey_tdd.rs](https://github.com/fakoli/anvil-state-rs/blob/main/crates/anvil-cli/tests/closing_journey_tdd.rs) exercises four outcomes in one review.

| Finding | Outcome |
| --- | --- |
| Ledger export drops trailing record on close | The original regression fails twice. `R001` blocks delivery until the fix lands and the preserved test passes. |
| Routine whitespace cleanup in unrelated helper | A low-priority task stays open outside the requirements. |
| False alarm on stable header format | A passing test leaves the finding `unconfirmed`. |
| Legacy archive reader truncates oversized rows | The owner records `leave_it` for this outside-plan issue. |

Once Anvil verifies the landed fix, delivery changes to `delivered`. Two requirements remain unshown. The reviewer could not assess `R003`, and the deliberately missing Rust toolchain prevented the check for `R004`. The original review counts remain visible.

## Test an installation

Run the offline journey from a source checkout. It uses disposable programs and needs neither Node nor a model.

```bash
cargo test --locked -p anvil-cli --test closing_runner_tdd --test closing_journey_tdd
```

For a live rehearsal, use a disposable Git project with a separate Rust home, real Node tests and the installed Pi provider. Keep the old executable and your configuration available for rollback.

1. Before upgrading, leave one approved, finished and landed PRD named `older` with a due review. Record its review ID and event position.
2. Install the candidate separately. Configure Pi in the test home. Approve, plan and complete a second PRD named `fresh`. Use three testable requirements and three passing tests per PRD.
3. Land `fresh` and let the submitting command exit. Check that only `fresh` reaches `delivered`. Run `anvil-rs prd close older` twice. Both requests must reuse the original ID and start one review.
4. Compare both PRDs through CLI and MCP. Require three distinct shown requirements, positive test counts, zero broken or unshown requirements, no findings, no active claims and a stopped worker. Match the local qualification and review receipts against the configured model and served route. Record timing separately and keep the receipts private.
5. Save and replay the result in a fresh directory. Compare the review IDs, integrated commits, counts and requirement evidence. Reading the restored result must launch no reviewer.

```bash
anvil-rs snapshot create --out backup
anvil-rs snapshot restore backup --target-state-dir restored
anvil-rs --state-dir restored status
```

To rehearse rollback, wait for the worker to stop and put the previous executable back in the isolated prefix. Confirm its checksum, the event position and the owner settings. Reinstall the candidate and compare again. Keep all history and configuration intact.
