# Configuration & Environment Reference

Anvil State resolves configuration in strict precedence order: **CLI flags > project config > global config (`$ANVIL_RS_HOME/config.yaml`) > built-in defaults**. Unknown YAML keys fail closed (`deny_unknown_fields`).

## Quick Start

Inspect effective configuration and workspace health at any time:

```sh
anvil-rs doctor --json
```

Minimal `$ANVIL_RS_HOME/config.yaml`:

```yaml
state_layout: home
default_lease_secs: 14400
max_command_timeout_secs: 300
capture_evidence: true
```

## YAML configuration keys (`ConfigLayer`)

### General keys

| Key | Type | Default / Role |
| --- | --- | --- |
| `project_id` | `string` | Validated lowercase project slug. |
| `project_name` | `string` | Human-readable project display name. |
| `state_layout` | `home \| local` | Default `home` (`~/.anvil-rs/workspaces/<key>/.anvil-rs/`); `local` stores state in `<repo>/.anvil-rs/`. |
| `default_lease_secs` | `integer` | Default claim lease duration in seconds (`14400` = 4 hours). |
| `max_command_timeout_secs` | `integer` | Per-command wall-clock timeout in seconds during `submit` verification. |
| `capture_evidence` | `boolean` | Controls whether hooks capture command verification evidence automatically. |
| `check_env` | `list<string>` | Environment variable names included in reusable clean-copy check cache keys. |

### Operator-only local keys (refused in git-tracked config)

To prevent untrusted repositories from executing arbitrary commands on an operator's machine, Anvil refuses these keys if they appear in any git-tracked config file:

| Key | Type | Role |
| --- | --- | --- |
| `worktree_setup_commands` | `list<string>` | Local operator commands executed when a fresh task worktree is created. |
| `review_command` | `string` | Local operator review command executed on labelled completions (`tests changed` / `check replaced`). |
| `review_scope` | `labelled \| all` | Controls whether `review_command` runs on labelled tasks (`labelled`, default) or every completion (`all`). |
| `closing_reviewer` | `string` | Owner-configured closing reviewer (`"<program> <model> <effort>"`). |
| `pr_status` | `boolean` | When `true`, posts commit status via the installed `gh` CLI (default `false`). |

## Environment variables

| Variable | Role |
| --- | --- |
| `ANVIL_RS_HOME` | Relocates `~/.anvil-rs/` (workspaces, `config.yaml`, `serve-catalog.json`, `web-settings.yaml`). |
| `ANVIL_RS_STATE_DIR` | Points directly to an explicit `.anvil-rs/` state directory (`--state-dir`). |
| `ANVIL_STATE_LAYOUT` | Overrides default state layout (`home` or `local`). |
| `ANVIL_PRD` | Default target PRD partition (`--prd`). |
| `ANVIL_ACTOR` | Default actor identifier (`--actor > ANVIL_ACTOR > ANVIL_GATE_ACTOR > derived`). |
| `ANVIL_HARNESS` | Explicit coding-agent harness identifier (`codex`, `claude-code`, `pi`, `antigravity`). |
| `ANVIL_SESSION_ID` | Explicit session identifier bound to claims. |
| `ANVIL_SESSION_TAG` | Session tag distinguishing concurrent loops sharing one checkout (`--session-tag`). |
| `ANVIL_MCP_READ_ONLY` | When truthy (`1`/`true`/`yes`/`on`), disables mutating MCP tools. |
| `ANVIL_RS_SUBMIT_WAIT_SECS` | Overrides the default wait window for `anvil-rs submit`. |
| `ANVIL_RS_PI_PACKAGE` | Default Pi package spec for `anvil-rs install pi --native`. |
| `ANVIL_RS_ANTIGRAVITY_PLUGIN` | Default Antigravity plugin directory for `anvil-rs install antigravity --native`. |
| `ANVIL_WEB_AUTO_ENROLL` | Set to `0` to disable automatic `serve-catalog.json` enrollment on `prd parse`. |
| `ANVIL_WEB_ALLOW_NON_LOOPBACK` | Opt-in non-loopback binding for `anvil-rs web` (requires `ANVIL_WEB_BROWSE_ROOT`). |
| `ANVIL_WEB_BROWSE_ROOT` | Confined filesystem root for `anvil-rs web` when non-loopback binding is enabled. |
| `ANVIL_WEB_PUBLIC_PORT` | Authorized host loopback port when running `anvil-rs web` behind container port remapping. |
| `ANVIL_WEB_AUTH_MODE` | Authentication mode for writable non-loopback `anvil-rs web` (`none`, `api-key`, `tailscale`). |
| `ANVIL_WEB_API_KEY` / `ANVIL_WEB_API_KEY_FILE` | Bearer token or owner-private (`0600`) key file for `--auth-mode api-key`. |
| `ANVIL_WEB_TAILSCALE_ALLOWED_USERS` | Allowlisted `Tailscale-User-Login` principals for `--auth-mode tailscale`. |
| `ANVIL_WEB_TRUSTED_PROXY_IPS` | Trusted proxy peer IPs for `--auth-mode tailscale`. |
