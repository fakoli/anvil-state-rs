# Closing Review — Reviewer Settings & Qualified Launch Commands

Anvil runs one independent closing review after every planned task of an approved PRD has landed on `main`.
Anvil invokes the configured first-party coding-agent CLI directly in an isolated copy of the landed commit and links no HTTP client or model-service SDK in `anvil-cli`.

## Configuring `closing_reviewer` (Owner-Only)

Set `closing_reviewer` in your owner-local configuration file (`~/.anvil-rs/config.yaml`, or `$ANVIL_RS_HOME/config.yaml` when `ANVIL_RS_HOME` is set) using the three-token format `<program> <model> <effort>`:

```yaml
closing_reviewer: "claude claude-fable-5-2 high"
```

- **Owner-only boundary:** `closing_reviewer` is accepted only from owner-local settings and is refused fail-closed if supplied in any Git-tracked configuration file.
- **Permitted programs:** `claude`, `codex`, `agy`, `pi`.
- **Permitted efforts:** `low`, `medium`, `high`, `xhigh`.
- **Missing setting:** When `closing_reviewer` is unset, a due review is recorded as `not reviewed: no reviewer set` and Anvil emits a single notice showing the example line above.
- **Validation guards:** Unknown programs or efforts are rejected with the permitted values; model identifiers reject leading `-` flags, disallowed characters, secret literals, and API/gateway URL prefixes (`http:`, `https:`, `gemini-api:`, `blade:`, `evergreen:`, `beyond-api:`).

## Write-Enabled Headless Start Lines

Unlike read-only plan-mode invocations, a closing reviewer must write tests and its findings file inside its own isolated copy without interactive prompts. Every invocation receives its prompt on `stdin` (never argv), runs with a scrubbed allowlisted environment, and pins `ANVIL_RS_CLOSING=1` on the child environment (write-guard blocking of state-mutating Anvil commands and hooks on `ANVIL_RS_CLOSING=1` is wired in `T109`).

The argument templates below were checked against each CLI's `--help` surface and verified in automated tests with isolated stub executables; each program must still pass live host qualification via `qualify_closing_reviewer_in_dir` before unattended closing runs accept it.

| Program | Write-Enabled Headless Arguments | Model Argument | Effort Argument | Isolation / Write Scope |
| --- | --- | --- | --- | --- |
| `claude` | `-p --output-format text --setting-sources "" --no-session-persistence --permission-mode acceptEdits --disable-slash-commands` | `--model <model>` | `--effort <effort>` | Isolated copy + `acceptEdits` non-interactive mode |
| `codex` | `exec --sandbox workspace-write --ephemeral -` | `-m <model>` | `-c model_reasoning_effort="<effort>"` | Built-in `workspace-write` sandbox |
| `agy` | `--print --output-format text --mode accept-edits --sandbox --disable-slash-commands` | `--model <model>` | `--effort <effort>` | Built-in `--sandbox` + `accept-edits` mode |
| `pi` | `--print --no-session --no-extensions --no-mcp --no-skills --tools read,bash,edit,write` | `--model <model>` | `--thinking <effort>` | Explicit built-in tool allowlist, no MCP/extensions/skills |

## Unattended Qualification Contract

Before a program is accepted for unattended closing reviews, `qualify_closing_reviewer_in_dir` verifies one write-enabled headless run inside a disposable project directory with a bounded timeout and confirms all four conditions:

1. The allowlisted executable resolves on `PATH` and exits with status `0` without prompting.
2. At least one new regular, non-symlink test file is added under `tests/`.
3. A non-empty regular, non-symlink `test_run.log` records the test execution.
4. A non-empty regular, non-symlink `findings.json` output file is written.

Any missing executable, timeout, non-zero exit, or missing artifact marks the program unqualified and excludes it from accepted `closing_reviewer` settings.

## Recommended Strong-Model Examples

```yaml
# Claude Code (Fable 5.2 at high effort)
closing_reviewer: "claude claude-fable-5-2 high"

# Codex (Astra-class model at extra-high effort)
closing_reviewer: "codex gpt-6-astra xhigh"

# Antigravity CLI (Neon at extra-high effort)
closing_reviewer: "agy gemini-4-neon xhigh"

# Pi CLI (Fable 5.2 at high effort)
closing_reviewer: "pi claude-fable-5-2 high"
```
