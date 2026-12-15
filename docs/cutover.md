# Anvil to Anvil-RS Cutover Guide

This guide covers moving one project at a time from Python Anvil (`anvil`) to **Anvil State-RS** (`anvil-rs`) on a single machine, verifying readiness before switching, returning to Python Anvil in under five minutes if anything fails, and retiring Python Anvil after a two-week soak.

No Python-to-Rust state migration is performed (D005). Unfinished plans move as Markdown, and completed history stays preserved in the read-only Python state backup. See the canonical [delivery terms](architecture.md#delivery-terms) ([readiness](architecture.md#readiness), [claim](architecture.md#claim), [proof](architecture.md#proof), [task completion](architecture.md#task-completion), [integration](architecture.md#integration)) in [docs/architecture.md](architecture.md).

## 1. Machine and Gap Preflight (Read-Only)

Keep the private gap-register checklist outside the repository. Run the read-only preflight checks before touching any project state:

```bash
# 1. Verify every R001 gap item is answered, finished in the right PRD, and backed by passing gap_ tests
python3 scripts/cutover_check.py --gaps /path/to/private/gap-register.md

# 2. Inspect installed versions, port 8780 web service, agent plugins, and projects with open work
python3 scripts/cutover_check.py --machine --project-dir /srv/projects/my-app

# 3. Confirm the target project has zero active claims before moving
python3 scripts/cutover_check.py --project /srv/projects/my-app
```

Stop if `--gaps` exits non-zero (missing answer, unfinished "before cutover" task, or missing/failing `gap_` test) or if `--project` exits non-zero due to an active claim.

The private gap-register checklist supports 6-column tables (`| ID | Finding | Answer | Where | When | Note |`), 4-column tables (`| ID | Answer | Timing | Ref |`), 3-column tables (`| ID | Answer | Ref |`), or bullet lines (`- ID: answer`); summary/legend tables whose first header is `Answer` are skipped automatically. Rows marked `Before cutover` must reference a PRD-qualified task (`<prd>:Txxx` or `` `<prd>` Txxx ``, never a bare task number) that is finished in that exact PRD. Rows whose `Answer` is `Fix`/`Fixed` (excluding `Already fixed` and `After cutover` rows) must have at least one passing workspace Cargo test named `gap_<normalized_id>_*` (for example `PLAN-1` -> `gap_plan_1_*`):

```markdown
| ID | Finding | Answer | Where | When | Note |
| --- | --- | --- | --- | --- | --- |
| PLAN-1 | Wrapped bullets truncated | Fix | `v0.5-plan-fidelity` T001 | Before cutover | |
| WEB-2 | Documented behavior | Kept | | | Covered in docs/web-setup.md |
```

## 2. Move One Project

### Step A: Finish or release active claims

In the target project, finish or explicitly release every active Python Anvil claim so zero leases remain open:

```bash
anvil status --json
anvil release <claim-id> --reason "Cutover pause"
python3 scripts/cutover_check.py --project /srv/projects/my-app
```

### Step B: Back up legacy state

Archive the existing Python Anvil state directory (either `<repo>/.anvil` or `~/.anvil/workspaces/<key>/.anvil`) outside the repository before initializing Rust state:

```bash
backup_dir="/path/to/backups/my-app-legacy-anvil-$(date -u +%Y%m%d)"
cp -a /path/to/legacy/.anvil "$backup_dir"
chmod -R a-w "$backup_dir"
```

### Step C: Carry over unfinished PRD plans

Choose which unfinished PRDs to keep and carry them over as Markdown with the **same filename**. `--carry` removes finished tasks (`done`, `accepted`, `closed`, `withdrawn`, `completed`) and every dependency on them, normalizes remaining multiline bullet or same-PRD qualified `**Dependencies:**` into `anvil-rs` inline comma-separated bare IDs while preserving all other text unchanged, and refuses to overwrite an existing destination file. If an unfinished task still references another PRD (`other-prd:Txxx`), `--carry` fails closed so you can move it to `**Depends on PRDs:** <other-prd>` (or pass `--allow-cross-prd-deps` to preserve it verbatim):

```bash
python3 scripts/cutover_check.py \
  --carry /path/to/legacy/prds/feature-x.md \
  --prd feature-x \
  --out /tmp/carried-prds
```

### Step D: Initialize Anvil-RS, approve once, and run clean-copy project checks

Initialize the project in Anvil-RS, register and approve each carried PRD once, and verify the project's checks pass in a clean copy:

```bash
cd /srv/projects/my-app
anvil-rs init --layout home
anvil-rs prd parse --id feature-x --file /tmp/carried-prds/feature-x.md
anvil-rs prd approve --prd feature-x
anvil-rs plan --prd feature-x
anvil-rs doctor --json
```

Run the project's verification checks once in a clean copy (for example, via `anvil-rs submit <task> --check-only` in a claimed worktree). If the project relies on ignored build artifacts, local generated files, or local setup steps inside clean-copy checkouts, configure `worktree_setup_commands` in `$ANVIL_RS_HOME/config.yaml` (not in tracked repository files) before cutting over.

### Step E: Lock legacy state read-only with a move note

Write a short note inside the legacy `.anvil` directory recording where the project moved, then remove write permissions so no legacy tool can mutate it accidentally:

```bash
cat <<'EOF' > /path/to/legacy/.anvil/MOVED.md
Moved to Anvil State-RS (`anvil-rs`) on 2026-12-14.
Active state lives under `$ANVIL_RS_HOME/workspaces/` (inspect via `anvil-rs status`).
Do not write to this legacy directory.
EOF
chmod -R a-w /path/to/legacy/.anvil
```

Verify `--project` now classifies the project as `moved`:

```bash
python3 scripts/cutover_check.py --project /srv/projects/my-app
```

### Step F: Switch the web service on `127.0.0.1:8780`

Stop any Python Anvil web server bound to `127.0.0.1:8780`, then start `anvil-rs web` (read-only by default, or with `--allow-writes --actor <name>` when authorized) and enroll the moved project:

```bash
anvil-rs web enroll /srv/projects/my-app --label "My App"
anvil-rs web --host 127.0.0.1 --port 8780
```

In a second terminal (or after starting the service via systemd/launchd), confirm the web server is healthy:

```bash
anvil-rs web healthcheck --json
curl -fsS http://127.0.0.1:8780/api/v2/healthz
```

> **Note:** `anvil-rs web` manages only Rust Anvil-RS workspaces and cannot manage remote machines still running Python Anvil. See [docs/web-setup.md](web-setup.md) and [docs/container-deployment.md](container-deployment.md) for daemon and container hardening.

### Step G: Switch all four agents together and update `AGENTS.md`

Switch **Claude Code**, **Codex**, **Pi**, and **Antigravity** together on the same machine so no agent talks to the wrong tracker:

```bash
for target in claude-code codex pi antigravity; do
  anvil-rs install "$target" --json
  anvil-rs install "$target" --write
done
```

In the same step:

1. Replace the installed Python continuous-delivery skill (which asks for four reviews per change) with the single-page `anvil-rs` guide installed from [skills/anvil/SKILL.md](../skills/anvil/SKILL.md).
2. Update the moved project's `AGENTS.md` (and `CLAUDE.md` where applicable): until a project has moved, its `AGENTS.md` names Python Anvil (`anvil`); after the move, it names `anvil-rs`.
3. Verify each of the four agents displays `anvil-rs` as the active tracker for `/srv/projects/my-app`, and confirm `anvil-rs status --json` and `anvil-rs next` work cleanly.

## 3. Return Drill (Rollback in Under 5 Minutes)

Practice and verify the return path before moving production work. Going back requires zero destructive state deletion:

1. **Roll back `anvil-rs` agent registrations** for all four agents:

   ```bash
   for target in claude-code codex pi antigravity; do
     anvil-rs install "$target" --rollback
   done
   ```

2. **Re-enable the Python Anvil plugin/MCP entry** for each agent and switch the project's `AGENTS.md` back to Python Anvil (`anvil`).
3. **Stop `anvil-rs web`** on `127.0.0.1:8780` and restart the Python Anvil web service if used.
4. **Unlock the legacy state directory** and remove the move note:

   ```bash
   chmod -R u+w /path/to/legacy/.anvil
   rm -f /path/to/legacy/.anvil/MOVED.md
   ```

5. **Record any post-move work** completed under `anvil-rs` back into the Python Anvil plan (or close the corresponding Python tasks) so nothing is lost.
6. **Verify Python Anvil access** within five minutes:

   ```bash
   anvil status --json
   anvil list --json
   ```

## 4. Retirement (After Two Weeks)

Once all projects have run cleanly on `anvil-rs` for two weeks with zero rollbacks:

1. Uninstall the Python Anvil CLI/MCP packages and remove remaining Python Anvil plugins, hooks, and web services.
2. Keep the read-only legacy `.anvil` folders and backups intact as historical archives.
3. Run the read-only retirement check and confirm zero active Python Anvil binaries, plugins, or services remain:

```bash
python3 scripts/cutover_check.py --retired --json
```

## 5. Agent and Carry-Over Trial Evidence

Full release-binary trial results across all four agents (`claude-code`, `codex`, `antigravity`, `pi`), concurrent two-vendor execution, and 10-project PRD carry-over (`182/182` carried and parsed) are recorded in [docs/cutover-trial.json](cutover-trial.json) and validated by [tests/cutover_trial_test.py](../tests/cutover_trial_test.py):

```bash
python3 -m unittest discover -s tests -p cutover_trial_test.py
```

Operational notes observed during the trial:

- **Long verification commands (> 60s):** `anvil-rs submit --wait` caps each verification command at 60 seconds by default. For projects with checks longer than 60 seconds, set `max_command_timeout_secs` (for example, `300`) in `$ANVIL_RS_HOME/config.yaml` (default `~/.anvil-rs/config.yaml`) or `<state_dir>/config.yaml`.
- **Antigravity edit hooks:** `anvil-rs install antigravity` writes top-level named `"anvil-rs"` `PreToolUse` and `PostToolUse` hooks into `~/.gemini/config/hooks.json` matching `agy 1.5.31` (migrating any legacy `hooks.pre_write_code`/`hooks.post_write_code` entries from `anvil-rs 0.1.0`, which had been recorded as `unsupported` in the initial `0.1.0` trial evidence).
