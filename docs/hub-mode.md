# Central Hub Mode

Central Hub mode lets a fleet of laptops, workstations, and coding agents coordinate claims, file-conflict locks, PRDs, and proof receipts through one central `anvil-rs web` server while keeping Git worktrees and build/test execution fast and local on each machine.

## How it works

Central Hub mode splits **arbitration** from **execution**:

- **Central Hub (`anvil-rs web`):** Owns the canonical event log (`events.jsonl`) and SQLite WAL projection (`state.db`), arbitrates task readiness, conflict locks, claim leases, PRD revisions, and review approvals through a single serialized writer, and serves the Unified Fleet Workbench UI (`actor @ host_id` badges and host filters).
- **Satellite hosts (`anvil-rs` CLI and `anvil-rs mcp`):** Connect to the Hub over `crates/anvil-remote` (`hyper` + `tokio-rustls` + OS platform certificate verification), create local isolated Git worktrees, run verification commands locally, and submit commit SHAs, changed file paths, and proof digests validated against `(actor, host_id, claim_id)` custody.

Central Hub mode is **strictly opt-in and fail-closed**. When `server` is unset, `anvil-rs` runs locally with zero network overhead. When Hub mode is enabled, unreachable or unauthorized Hub calls fail closed with typed errors and never create or modify a fallback local `.anvil-rs/` directory.

## 1. Run the Central Hub server

On the always-on Hub host, initialize or enroll each repository, create an owner-private (`0600`) Bearer API key file, and start `anvil-rs web` with API-key authentication and writes enabled:

```sh
anvil-rs init --cwd /path/to/repo
anvil-rs web enroll /path/to/repo

# Generate a strong random API key with owner-only permissions
umask 077
openssl rand -hex 32 > ~/.anvil-rs/hub.key
chmod 600 ~/.anvil-rs/hub.key

anvil-rs web \
  --host 127.0.0.1 \
  --port 8780 \
  --allow-writes \
  --actor human:hub-operator \
  --auth-mode api-key \
  --api-key-file ~/.anvil-rs/hub.key \
  --allowed-origin https://hub.example.test
```

`--allow-writes` requires an explicit actor via `--actor` (or the `ANVIL_ACTOR` environment variable); starting a writable server without an actor fails closed.

Place an HTTPS reverse proxy (such as Caddy, nginx, or your private mesh TLS terminator) in front of `127.0.0.1:8780` so satellite hosts reach the Hub over TLS at `https://hub.example.test`.

For local development and integration testing on the same machine, plaintext `http://127.0.0.1:<port>` is permitted. Non-loopback plaintext `http://` URLs and named loopback hostnames are refused fail-closed.

## 2. Configure each satellite host

Hub connection settings (`server`, `api_key_file`, `api_key_env`) are **operator-only**. Configure them via `~/.anvil-rs/config.yaml`, environment variables, or CLI flags — never in repository-tracked `.anvil-rs/config.yaml` (any repo-tracked config attempting to set `server`, `api_key_file`, or `api_key_env` is refused fail-closed).

Copy the Bearer key to each satellite host with `0600` permissions:

```sh
mkdir -p ~/.anvil-rs
chmod 700 ~/.anvil-rs
# Copy key material into ~/.anvil-rs/hub.key, then lock down permissions:
chmod 600 ~/.anvil-rs/hub.key
```

Add the operator-only Hub block to `~/.anvil-rs/config.yaml`:

```yaml
server: "https://hub.example.test"
api_key_file: "~/.anvil-rs/hub.key"
host_id: "workstation-a"
```

Precedence follows strict operator priority:

1. **CLI global flags:** `--server <URL>`, `--api-key-file <PATH>`, `--host-id <ID>`
2. **Environment variables:** `ANVIL_RS_SERVER`, `ANVIL_RS_API_KEY_FILE` (or `ANVIL_RS_API_KEY`, or custom `api_key_env`), `ANVIL_RS_HOST_ID`
3. **Global operator config:** `$ANVIL_RS_HOME/config.yaml` (default `~/.anvil-rs/config.yaml`)

Verify connectivity without mutating state:

```sh
anvil-rs --cwd /path/to/repo status --json
```

## 3. Canonical cross-host project identity

Two satellites can check out the same repository at unrelated paths and with different Git remote URL styles (for example, `git@github.com:ExampleOrg/App.git` on Linux and `https://github.com/exampleorg/app.git` on macOS). Anvil normalizes the `origin` remote URL and hashes it into one deterministic `project_key` (preserving repository path case on generic self-hosted Git servers).

To pin an explicit canonical project key across both the Hub and satellites (for example, when clones do not share a remote URL), set `hub_project` in `.anvil-rs/config.yaml`:

```yaml
hub_project: "shared-app"
```

### Starting fresh on a Hub (PRD carry-over)

Existing projects adopt Central Hub mode cleanly by parsing their Markdown PRDs (`anvil-rs prd parse` -> `anvil-rs prd approve` -> `anvil-rs plan`). All state changes flow through the single serialized Hub writer rather than an offline multi-master merge queue.

## 4. Everyday satellite workflow

Once configured, everyday CLI commands route transparently to the Hub while running worktrees and checks locally:

```sh
# Preview ready work on the Hub
anvil-rs next

# Acquire a Hub lease and create a local isolated worktree
anvil-rs claim feature-x:T001 --json

# Read the bounded work packet from the Hub
anvil-rs packet feature-x:T001

# Edit, commit, and verify locally; submit proof digests to the Hub
anvil-rs submit feature-x:T001 --cwd /path/to/worktree --wait

# Review and approve from any authorized satellite host
anvil-rs apply feature-x:T001 --decision approved --rationale "Checks verified"
```

Supported Hub-routed commands include `status`, `next`, `list`, `show`, `packet`, `add`, `plan`, `prd` (`parse`, `show`, `list`, `approve`, `close`), `claim`, `submit` (including `--check-only` on unclaimed tasks), `apply`, `release`, `ask`, and `answer`.

Local administrative commands (`init`, `snapshot`, `stats`, and `show --timeline`) run on the Hub server host rather than over the satellite Hub API and fail closed if invoked in Hub mode.

## 5. Optional pushed-commit enforcement (`require_pushed_commit`)

Because satellites execute builds and tests in local worktrees, teams that want every approved commit pushed to the shared Git remote before `apply --approve` can enable `require_pushed_commit` on the Hub repository's `<state_dir>/config.yaml`:

```yaml
hub_project: "shared-app"
require_pushed_commit: true
```

When enabled:

- Satellites commit and submit proof receipts as usual.
- `anvil-rs apply <TASK_ID> --decision approved` verifies that the reviewed claim's evidence commit SHA exists on a remote ref before marking the task `done`.
- Unpushed commits fail closed with `commit_not_pushed`; pushing the branch (`git push origin HEAD`) and re-running `apply` succeeds.

## 6. Transparent stdio MCP parity (`anvil-rs mcp`)

Coding agents connected to `anvil-rs mcp` (Codex, Claude Code, Pi, and Antigravity) continue using the exact same local stdio transport and all 12 MCP tools (`status`, `list_tasks`, `get_task`, `show_prd`, `get_packet`, `add_task`, `claim`, `submit`, `apply`, `ask`, `release`, `parse_prd`).

When Hub mode is active via `~/.anvil-rs/config.yaml`, `ANVIL_RS_SERVER`, or `--server`, `anvil-rs mcp` forwards all 12 tools asynchronously over `crates/anvil-remote` with zero local `.anvil-rs` side effects:

```sh
anvil-rs mcp \
  --cwd /path/to/repo \
  --harness codex \
  --server https://hub.example.test \
  --api-key-file ~/.anvil-rs/hub.key \
  --host-id workstation-a
```

See the [MCP Server Reference](reference/mcp.md) for tool parameters and Hub-mode fail-closed guards.

## 7. Unified Fleet Workbench UI

Open the Hub's Web Workbench (`https://hub.example.test`) to inspect every enrolled project on one unified dashboard:

- Active claims, task details, inbox items, and proof checks display `actor @ host_id` attribution badges.
- Filter tasks, claims, and inbox queues by `host_id` to see what each machine is holding in real time.
- Optional federated `remote_hosts` gateway proxying (`anvil-rs web host-add`) remains available alongside Hub mode.

## 8. Fail-closed errors & recovery

Hub clients never fall back to local disk state on failure and always redact API keys from diagnostics.

| Error code | Meaning | Recovery |
| --- | --- | --- |
| `hub_unreachable` | TCP/DNS failure, TLS handshake/certificate error, or timeout reaching the Hub. | Check network/TLS connectivity and confirm `anvil-rs web` is running at the configured origin. |
| `hub_auth_failed` | Missing, malformed, or rejected Bearer API key, or key file permissions looser than `0600`. | Verify `chmod 600 ~/.anvil-rs/hub.key` and confirm the token matches the Hub server. |
| `lease_expired` | Your claim lease expired on the Hub before submission. | Re-claim the task (`anvil-rs claim <TASK_ID>`) and resubmit. |
| `host_custody_mismatch` | Submission or release came from a different `host_id` than the active claim holder. | Submit from the claiming host or coordinate an explicit release. |
| `conflict_locked` | Another satellite host already holds the task or an overlapping conflict file. | Pick an independent task via `anvil-rs next` or wait for the holder to finish. |
| `commit_not_pushed` | `require_pushed_commit: true` rejected approval for an unpushed evidence commit. | Push the commit (`git push origin HEAD`) and retry `anvil-rs apply`. |
| `read_only_session` | Hub server is running without `--allow-writes`. | Start `anvil-rs web` with `--allow-writes` and `--actor` (or `ANVIL_ACTOR`) for writable Hub sessions. |

See the [CLI Reference](reference/cli.md), [Configuration & Environment Reference](reference/configuration.md), and [Web Workbench Setup](web-setup.md) for complete flag and option tables.
