# Frequently Asked Questions

## General

### Where does Anvil State store my project's ledger?

By default (`--layout home`), Anvil stores state outside your repository under `~/.anvil-rs/workspaces/<repo-key>/.anvil-rs/`. Every linked Git worktree shares that single ledger without dirtying `git status`. Run `anvil-rs status` to print the exact resolved directory, or pass `--layout local` during `anvil-rs init` for disposable sandboxes. See [Where State Lives](state-location.md).

### Does `anvil-rs` make network calls or call an LLM API?

No. The `anvil-cli` binary is CI-gated to exclude HTTP clients, OAuth stacks, and LLM SDKs. All state transitions, PRD parsing, worktree isolation, and automatic clean-copy checks run locally and deterministically.

## Coordination & proof

### How do multiple coding agents avoid clobbering each other's files?

Every task declares its target files (`--file` on `anvil-rs add` or `**Likely files:**` in a PRD). When an agent runs `anvil-rs claim`, Anvil acquires an exclusive timed lease (`CLM-*`), verifies zero path overlap with active claims, and creates an isolated linked Git worktree. Competing claims fail closed with `same_task` or `file_conflict`. See [Coordinating Concurrent Agents](guides/concurrent-agents.md).

### How is automatic proof different from CI?

Automatic proof (`anvil-rs submit --wait`) checks out the exact committed Git tree into an isolated clean copy on your machine and executes the task's planned checks itself before marking the task `done`. It catches unverified self-reports and dirty-tree passes immediately, while remote CI still verifies cross-OS matrices and repository branch protections. See [Automatic Proof](proof.md).

### Can an agent ask a question without stalling the whole queue?

Yes. `anvil-rs ask <task-id> "<question>" --assume "<answer>"` records the question and assumption so the agent keeps working without blocking, while `anvil-rs ask <task-id> "<question>"` without `--assume` blocks the task and releases the claim cleanly until the owner runs `anvil-rs answer`.

## Harnesses & Web Workbench

### Which coding-agent harnesses work out of the box?

`anvil-rs install` supports `codex`, `claude-code` (`claude`), `pi` (`pi-coding-agent`), and `antigravity` (`agy`), with safe dry-run previews by default, `--write` to apply, and `--rollback` to undo cleanly. See [Installation & Harnesses](installation.md).

### Why does `anvil-rs web` start read-only on `127.0.0.1:8780`?

Fail-closed defaults protect local state from accidental browser or network mutations. Pass `--allow-writes --actor <name>` to enable browser mutations on loopback, or configure `--allow-non-loopback --browse-root <dir>` with `--auth-mode api-key` or `--auth-mode tailscale` for remote access. See [Web Workbench Setup](web-setup.md).

### How do I back up and restore a workspace?

Run `anvil-rs snapshot create` to take a warm SQLite online backup plus point-in-time `events.jsonl` and manifest without blocking writers. Restore into a fresh state directory with `anvil-rs snapshot restore <snapshot-path> --target-state-dir <fresh-state-dir>`.
