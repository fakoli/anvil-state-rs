---
name: anvil
description: Use Anvil State RS to claim a task, prove the change and deliver it to the project's default branch.
---

# Deliver a task

Read the project's `AGENTS.md` and contribution rules first. In the intended checkout, run `anvil-rs status` and confirm the project and state directory. If either is wrong, stop and check the workspace. Never edit the database.

For planned work, inspect the current revision with `anvil-rs prd show`. After an authorized reviewer approves it with `anvil-rs prd approve`, use `anvil-rs plan` to create tasks. Select the intended PRD with `--prd` when needed.

1. **Claim.** Run `anvil-rs next` to preview work. Use `anvil-rs claim` or `anvil-rs claim T001`, keeping the returned task ID and any `--prd` scope. For a small unplanned fix, use `anvil-rs add "Fix the parser" --check "cargo test" --file src/parser.rs --claim`.
2. **Work.** Enter the returned checkout and read `anvil-rs packet T001`. Preserve unrelated changes, implement and test the fix, review the diff, and commit only the task files.
3. **Submit.** From the same checkout and session (repeating any `--session-id`), commit first or run `anvil-rs submit T001 --check-only` on uncommitted edits with no status change. Run `anvil-rs submit T001` to run task checks on the committed snapshot and mark the task `done` on pass. Use `anvil-rs submit T001 --add-check "cargo test"` to add a check, `anvil-rs submit T001 --fresh` to skip cached passes, or `anvil-rs submit T001 --wait` to wait past 60s. Otherwise `submit` returns `still checking`, keeps the claim live, and finishes in the background. Confirm the checked commit with `anvil-rs show T001` or `anvil-rs status`, fix failures, and resubmit.
4. **Deliver.** When authorized, push the branch and open a pull request against the default branch. Follow project review and merge rules, wait for CI and approvals, resolve findings, and recheck the head commit before merging.

If the branch falls behind, fetch and merge the remote default tip (such as `origin/main`) without discarding edits, then recheck the new head.

## Recover from a refusal

Read the reason and follow the suggested command within your authority. Inspect `anvil-rs status` and `anvil-rs show T001` for blockers, background checks, dirty paths, or unchecked head commits. If ownership changed, stop and coordinate a handoff. For overlapping claims, take unrelated work. Ask the owner only for decisions needing their authority.

## Client setup

No Python state migration is available. Only the owner switches trackers manually (D005).

The installer copies this page into the project's `CLAUDE.md` for Claude Code or `AGENTS.md` for Codex, Pi and Antigravity unless you pass `--no-instructions`. It keeps records in `~/.anvil-rs` or `ANVIL_RS_HOME` and uses the backup suffix `.anvil-rs-bak`.

The `anvil-rs` server offers 12 MCP tools. They are `status`, `list_tasks`, `get_task`, `add_task`, `claim`, `get_packet`, `submit`, `apply`, `ask`, `release`, `parse_prd` and `show_prd`.
