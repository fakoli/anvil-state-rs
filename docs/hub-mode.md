# Central Hub mode

Use one `anvil-rs web` server to coordinate a team. The Hub owns the event log, task queue, leases, file conflicts and review records. Each developer or agent works in a local Git checkout and runs checks there. A local `anvil-rs mcp` process serves the same 12 tools over stdio and sends project requests to the Hub.

| Setup | Client configuration | Access |
| --- | --- | --- |
| Shared Hub | `server: https://hub.example.test` and an owner-only key file | The CLI and MCP require a bearer key. |
| Same-machine Hub | `server: http://127.0.0.1:8780` | A key is optional unless the server requires one. |
| Standalone | Leave `server` unset and omit `--server` and `ANVIL_RS_SERVER`. | Existing local projects need no key, network or new settings. |

## Enroll projects on the Hub

Run these steps on the server with no client `server` setting. Keep the Hub's state on a local filesystem. In each Git checkout, run `anvil-rs init` **only for a new project**. Enroll an initialized project with the following command.

```sh
anvil-rs web enroll
```

Use `anvil-rs web list` to check enrollment. Add `--read-only` to the enrollment command to keep that project read-only even when other projects accept writes. Enrollment leaves existing state in place. Switching trackers is a separate owner decision.

## Start the server

For a shared Hub, use an existing protected key or create one once. The example assumes the default Rust home and refuses to overwrite an existing file.

```sh
(umask 077 && set -C && openssl rand -hex 32 > ~/.anvil-rs/hub.key)
```

Run the Hub behind an [HTTPS reverse proxy](container-deployment.md). Forward the public Host and Origin headers to the default loopback listener on port 8780. Replace the example origin with the name clients use.

```sh
anvil-rs web --auth-mode api-key --api-key-file ~/.anvil-rs/hub.key \
  --allowed-origin https://hub.example.test \
  --allow-writes --actor human:hub-operator
```

For a same-machine trial, `anvil-rs web` starts a read-only server at `http://127.0.0.1:8780`. To allow edits, run `anvil-rs web --allow-writes --actor human:hub-operator`. A keyless client uses the server's existing origin and CSRF checks. Only use this mode when you trust local processes. To require a key on loopback, supply `--api-key-file` on the server and configure the clients to match.

All servers default to read-only. Enabling writes requires an explicit actor. Binding off loopback also requires `--allow-non-loopback` and `--browse-root`. Writable off-loopback servers require authentication. For CLI and MCP clients use API-key mode.

## Connect a client

[Install the client](installation.md) on macOS or Linux. On Windows, use the [Linux container client](container-deployment.md#linux-container-client-on-windows). Give each client a stable, distinct `host_id`. Provision the shared key through your usual private channel with mode `0600`.

Put these settings in the client's `~/.anvil-rs/config.yaml`, or `$ANVIL_RS_HOME/config.yaml` when set.

```yaml
server: https://hub.example.test
host_id: workstation-a
api_key_file: ~/.anvil-rs/hub.key
```

For a keyless same-machine Hub, change `server` to `http://127.0.0.1:8780` and omit `api_key_file`. Plain HTTP requires that literal address. A configured key that cannot be read or a rejected request stops the operation. Clients never retry anonymously or create fallback project state.

Keep `server`, `api_key_file` and `api_key_env` out of the repository. The CLI and MCP accept the same operator overrides. Flags (`--server`, `--api-key-file`, `--host-id`) take precedence over `ANVIL_RS_SERVER`, `ANVIL_RS_API_KEY_FILE` and `ANVIL_RS_HOST_ID`. Existing `ANVIL_RS_API_KEY` and named `api_key_env` configurations remain supported. See the [configuration reference](reference/configuration.md).

Anvil matches clones by normalized Git `origin`. For clones without a common origin, set the same `hub_project: shared-app` in the project's `.anvil-rs/config.yaml` on each host, including the Hub. Run `anvil-rs status --json` from a client checkout and check for `"mode":"hub"`. Start the agent's existing `anvil-rs mcp` command from that checkout. The [MCP reference](reference/mcp.md) lists supported options.

## Work from a client

Run `anvil-rs next`, then `anvil-rs claim`. Open the returned worktree on the claiming machine, read the packet and commit your changes there. Use `anvil-rs submit <task> --wait` to run checks locally and send the evidence to the Hub. The Workbench shows the actor and host for each claim.

- To require a pushed evidence commit before `apply --decision approved`, set `require_pushed_commit: true` in the Hub project's state configuration.
- `prd parse --expect-absent` creates a new PRD only. The Hub refuses `--base-digest` and `release --blocked` because it cannot honor those options.
- Run local administration commands such as `init` and `snapshot` on the Hub host. The [CLI reference](reference/cli.md) lists the commands that support Hub mode.

## Troubleshooting

| Error | Action |
| --- | --- |
| `hub_unreachable` | Check the server, address and TLS certificate. |
| `hub_auth_failed` | Check the server's authentication mode, key and file permissions. |
| `read_only_session` | Check project enrollment and the server's write settings. |
| `lease_expired` | Claim the task again before submitting. |
| `host_custody_mismatch` | Submit from the host that claimed the task. |
| `conflict_locked` | Use `anvil-rs next` to find independent work. |
| `commit_not_pushed` | Push the evidence commit to the shared remote and retry approval. |
