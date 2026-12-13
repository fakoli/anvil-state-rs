---
name: anvil
description: Use Anvil State RS to claim a task, prove the change and deliver it to the project's default branch.
---

# Deliver a task

Read the project's `AGENTS.md` and contribution rules first. In the intended checkout, run `anvil-rs status` and confirm the project and state directory. If either is wrong, stop and check the workspace. Never edit the database.

For planned work, inspect the current revision with `anvil-rs prd show`. After an authorized reviewer approves it with `anvil-rs prd approve`, use `anvil-rs plan` to create tasks. Select the intended PRD with `--prd` when needed.

1. **Claim.** Run `anvil-rs next` to preview eligible work. Use `anvil-rs claim` for the next task or `anvil-rs claim T001` for a specific one. Substitute the returned task ID throughout and include the indicated `--prd` scope when required. For a small unplanned fix, use `anvil-rs add "Fix the parser" --check "cargo test" --file src/parser.rs --claim` instead.
2. **Work.** Enter the returned checkout. Read `anvil-rs packet T001`, including dependencies, acceptance criteria and checks. Inspect the branch and existing changes. Preserve other people's work. Implement and test the change, review the diff and commit only the intended files.
3. **Submit.** From the same checkout and session, repeat any explicit `--session-id` override. Run `anvil-rs submit T001 --cmd "cargo test"`, using the exact check from `anvil-rs show T001 --json`. Repeat `--cmd` for each additional check. Confirm the recorded commit and results. Fix failures and retry. An independent verifier runs `anvil-rs verify T001`. Only an authorized independent reviewer may approve with `anvil-rs apply T001 --decision approved`. Use the project's trusted keys and trust lists. Never approve your own work.
4. **Deliver.** When authorized, push the task branch and open a pull request against the default branch. Follow project rules for review and merge. Wait for required CI and approvals, resolve findings and recheck the head commit. Merge only the approved head and confirm it landed. Report the pull request, checks and merge commit.

If the branch falls behind, fetch the remote and merge main into the task branch. Use the fetched tip, such as `origin/main`. Resolve conflicts without discarding edits. After any head change, refresh evidence, review and CI for the new commit.

## Recover from a refusal

Read the reason and follow the suggested command within your authority. Inspect `anvil-rs show T001` for blockers. If ownership changed, stop editing and coordinate a handoff. For overlapping claims, take unrelated work. Ask the owner only for decisions that require their authority.

## Client setup

No Python state migration is available. Only the owner switches trackers manually (D005).

The installer copies this page into the project's `CLAUDE.md` for Claude Code or `AGENTS.md` for Codex, Pi and Antigravity unless you pass `--no-instructions`. It keeps records in `~/.anvil-rs` or `ANVIL_RS_HOME` and uses the backup suffix `.anvil-rs-bak`.

The `anvil-rs` server offers 11 MCP tools. They are `status`, `list_tasks`, `get_task`, `add_task`, `claim`, `get_packet`, `submit`, `apply`, `release`, `parse_prd` and `show_prd`.
