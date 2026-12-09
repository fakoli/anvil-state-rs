# Anvil State-RS Web Workbench Setup

Run the embedded **Anvil Web Workbench** directly from the single `anvil-rs` binary using `anvil-rs web` (alias of `anvil-rs serve`). The server binds strictly to IPv4 loopback `127.0.0.1:8780` by default, runs read-only unless `--allow-writes --actor <name>` is passed, and persists enrolled workspaces, port overrides, HTTPS reverse-proxy origins, and remote gateway hosts in a clean-slate owner-private (`0600`) catalog at `~/.anvil/serve-catalog.json`.

## Quick Start

Install or build `anvil-rs`, confirm the binary version, and start the workbench on `127.0.0.1:8780`:

```bash
# Build from source (Node-free Rust build; embedded SPA assets are pre-built)
cargo build --release -p anvil-cli
./target/release/anvil-rs --version

# Start read-only on strict IPv4 loopback 127.0.0.1:8780
anvil-rs web --host 127.0.0.1 --port 8780
```

Open `http://127.0.0.1:8780/` in your browser. To enable confirmed browser writes (task revisions, Kanban transitions, score/plan actions, and workspace open/close), pass both `--allow-writes` and an explicit `--actor`:

```bash
anvil-rs web --host 127.0.0.1 --port 8780 --allow-writes --actor operator
```

For machine-readable startup readiness output (one JSON line emitted once the TCP socket is bound):

```bash
anvil-rs --json web --host 127.0.0.1 --port 8780
```

The readiness envelope reports `url`, `host`, `port`, `allow_writes`, `catalog_path`, `repositories`, `remote_hosts`, `allowed_https_origins`, and API endpoint paths (`catalog`, `events`, `hosts`, `ui`) without ever printing the session `X-Anvil-CSRF` token to stdout.

## Clean-Slate Catalog (`~/.anvil/serve-catalog.json`)

`anvil-rs web` stores all web daemon configuration and workspace enrollments exclusively in `~/.anvil/serve-catalog.json` (schema version `2`, owner-private `0600`, `O_NOFOLLOW`, coordinated via `.serve-catalog.json.lock`). Legacy Python web configuration files are never read or mutated.

### Persisted Fields & Limits

| Field | Default | Limit / Rule |
| --- | --- | --- |
| `schema_version` | `2` | Reads `1` and `2` seamlessly; writes `2`. |
| `port` | `8780` (omitted) | Integer `1..=65535`. Precedence: CLI `--port` > catalog `port` > `8780`. |
| `allowed_https_origins` | `[]` | At most `4` bare `https://<host>[:port]` origins. |
| `repositories` | `[]` | At most `64` workspaces (`config`, `web_ui`, or `auto_prd`). |
| `remote_hosts` | `[]` | At most `16` gateway-proxied hosts (`https://...` or `http://127.0.0.1[:port]`). |

### Managing Workspaces

```bash
# Explicitly enroll an initialized repository (`source: "config"`, `removable: false`)
anvil-rs web enroll /srv/projects/my-app --label "My App"

# Enroll as read-only even when the server runs with `--allow-writes`
anvil-rs web enroll /srv/projects/readonly-repo --label "Read-Only Audit" --read-only

# Inspect enrolled repositories (shows `source` and `removable` without mutating state)
anvil-rs --json web list

# Remove a repository from the catalog by 24-hex ID or path (leaves `.anvil/` untouched)
anvil-rs web unenroll /srv/projects/my-app
```

When `anvil-rs prd parse` or MCP `parse_prd` succeeds in a real non-temporary repository, Anvil automatically records a `source: "auto_prd"` (`removable: true`) entry in `~/.anvil/serve-catalog.json` without overwriting existing `source: "config"` or `source: "web_ui"` entries. System temporary directories are always skipped, and you can disable auto-enrollment explicitly with:

```bash
ANVIL_WEB_AUTO_ENROLL=0 anvil-rs prd parse
```

### Persisting Default Port & Allowed HTTPS Origins

```bash
# Inspect current catalog port, effective port (default 8780), and allowed origins
anvil-rs --json web config

# Persist a custom default port and authorized HTTPS reverse-proxy origin
anvil-rs --json web config --port 8785 --add-origin https://anvil.example.test

# Remove an origin or reset back to default port 8780
anvil-rs --json web config --remove-origin https://anvil.example.test --clear-port
```

Use `--config <path>` before any subcommand (`anvil-rs web --config /srv/anvil/serve-catalog.json ...`) to manage an alternate owner-private catalog file.

## TLS Reverse Proxy Setup

`anvil-rs web` intentionally refuses to bind any address other than `127.0.0.1`. To reach the workbench over a network, place an authenticated TLS reverse proxy in front of `127.0.0.1:8780` and authorize the exact public HTTPS origin (`<=4` origins total across catalog and CLI `--allowed-origin`):

```bash
# Persist the reverse-proxy origin once in `~/.anvil/serve-catalog.json`
anvil-rs --json web config --add-origin https://anvil.example.test

# Or pass it at launch time (repeatable, up to 4 merged origins)
anvil-rs web --host 127.0.0.1 --port 8780 --allowed-origin https://anvil.example.test
```

### Caddy Example (`Caddyfile`)

```caddyfile
anvil.example.test {
    reverse_proxy 127.0.0.1:8780 {
        # Preserve the authorized public Host header and flush SSE frames immediately
        header_up Host {host}
        flush_interval -1
    }
}
```

### Nginx Example

```nginx
server {
    listen 443 ssl http2;
    server_name anvil.example.test;

    ssl_certificate     /etc/ssl/certs/anvil.example.test.pem;
    ssl_certificate_key /etc/ssl/private/anvil.example.test.key;

    location / {
        proxy_pass http://127.0.0.1:8780;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header Connection "";

        # Required for live SSE streaming on /api/v2/events and /hosts/*/api/v2/events
        proxy_buffering off;
        proxy_cache off;
        proxy_read_timeout 3600s;
    }
}
```

### Security Model & Guardrails

- **Strict loopback bind:** Only `127.0.0.1` is accepted by `--host`; wildcard, LAN, IPv6, and hostname bind targets fail closed before opening a socket.
- **Host, Origin, and CSRF enforcement:** Requests must present an allowed `Host` (`127.0.0.1:<port>` or an explicitly configured `allowed_https_origins` authority) and matching `Origin` on writes. Mutating endpoints require `--allow-writes --actor <name>`, a valid session `X-Anvil-CSRF` header, and single-use 5-minute preview tokens for destructive/batch actions.
- **Self-only CSP & symlink defenses:** The embedded Web UI enforces strict self-only Content Security Policy headers (zero inline scripts, zero external CDN URLs). Catalog, lock, settings, and state-directory operations refuse symlinks (`O_NOFOLLOW`) and `..` traversal segments fail closed.
- **Read-only by default:** Omit `--allow-writes` whenever exposing a status-only dashboard.

## Multi-Host Gateway Enrollment

A single local `anvil-rs web` instance can reverse-proxy up to `16` remote Anvil controllers under `/hosts/<id>/api/v2/*` (both JSON endpoints and streaming SSE `/hosts/<id>/api/v2/events`) using a minimal direct `hyper` + `tokio-rustls` client.

```bash
# Register an HTTPS remote controller
anvil-rs --json web host-add peer-east https://peer.example.test:8443 --label "East Build Node"

# Register a second local loopback controller (only 127.0.0.1 is allowed over plaintext http://)
anvil-rs --json web host-add peer-local http://127.0.0.1:8781 --label "Local Secondary"

# List configured remote hosts without making network calls
anvil-rs --json web host-list

# Remove a remote host by ID
anvil-rs --json web host-remove peer-east
```

Gateway validation fails closed without modifying `~/.anvil/serve-catalog.json` when:

- The URL uses plaintext `http://` for any host other than exact `127.0.0.1` (for example `http://example.test`),
- The URL targets a hostname alias, unspecified/link-local/broadcast/multicast IP, embedded credentials, path suffix, query string, or fragment,
- The host ID violates `^[a-z0-9](?:[a-z0-9_-]{0,62}[a-z0-9])?$` or uses reserved IDs `local` / `local-controller`,
- The label contains control characters, bidirectional overrides, or secret literals, or
- More than `16` remote hosts are configured.

Remote proxy requests never follow HTTP `3xx` redirects, strip cookies and ambient authorization headers, rewrite `Host`/`Origin` to the configured upstream origin, and forward `X-Anvil-CSRF` only on explicit `POST` writes.

## Running as a Background Service

All shipped service templates invoke `anvil-rs web` directly with a CWD-independent working directory, owner-private file modes, and read-only defaults on `127.0.0.1:8780`.

### Linux (`systemd --user`)

Template: `deploy/systemd/anvil-web.service`

```bash
mkdir -p ~/.config/systemd/user
cp deploy/systemd/anvil-web.service ~/.config/systemd/user/anvil-web.service

# Confirm the binary path in ExecStart matches `command -v anvil-rs`
systemctl --user daemon-reload
systemctl --user enable --now anvil-web.service
systemctl --user status anvil-web.service
journalctl --user -u anvil-web.service -f
```

Hardening included in the unit: `WorkingDirectory=/`, `UMask=0077`, `NoNewPrivileges=yes`, `MemoryMax=512M`, `TasksMax=64`, and `KillSignal=SIGTERM` (`TimeoutStopSec=15`) for clean HTTP/SSE draining.

### macOS (`launchd` LaunchAgent)

Template: `deploy/launchd/dev.anvil.web.plist`

```bash
mkdir -p ~/Library/LaunchAgents
cp deploy/launchd/dev.anvil.web.plist ~/Library/LaunchAgents/dev.anvil.web.plist

# Update ProgramArguments[0] if `command -v anvil-rs` is not `/usr/local/bin/anvil-rs`
launchctl bootstrap "gui/$(id -u)" ~/Library/LaunchAgents/dev.anvil.web.plist
launchctl kickstart -k "gui/$(id -u)/dev.anvil.web"
launchctl print "gui/$(id -u)/dev.anvil.web"
```

Hardening included in the plist: `WorkingDirectory` set to `/`, `Umask` set to `63` (`0077`), `KeepAlive` on non-zero exit only, `ExitTimeOut` `15` seconds, and explicit file descriptor limits.

### Windows (Scheduled Task)

Template: `deploy/windows/anvil-web-task.xml`

```powershell
# Review `<Command>` in deploy\windows\anvil-web-task.xml so it matches your anvil-rs.exe path
schtasks /Create /TN "\Anvil\AnvilWebWorkbench" /XML "deploy\windows\anvil-web-task.xml" /F
schtasks /Run /TN "\Anvil\AnvilWebWorkbench"
schtasks /Query /TN "\Anvil\AnvilWebWorkbench" /V /FO LIST
```

Hardening included in the task XML: `LeastPrivilege` execution under the interactive user token, `WorkingDirectory` set to `%SystemDrive%\`, `MultipleInstancesPolicy` set to `IgnoreNew`, and strict `127.0.0.1:8780` arguments.

## Health & Diagnostics Checks

Verify the running service over loopback with `curl`:

```bash
# Local controller identity, bounded path-redacted activity tail, and score/harness status
curl -fsS http://127.0.0.1:8780/api/v2/host

# Enrolled workspaces (source, removable, writable status)
curl -fsS http://127.0.0.1:8780/api/v2/catalog

# Local + gateway-managed remote host summaries (proxy paths only; raw upstream URLs are omitted)
curl -fsS http://127.0.0.1:8780/api/v2/hosts

# Verify live SSE frontier stream connects and emits initial `event: hello`
curl -fsSN --max-time 3 http://127.0.0.1:8780/api/v2/events
```

If startup fails before binding, check `anvil-rs --json web config` for invalid catalog paths, symlink rejections, or origin/host count limits, and inspect service logs (`journalctl --user -u anvil-web.service` on Linux or `launchctl print` on macOS).

## Cutover from Python `anvil web`

`anvil-rs web` is a clean-slate drop-in replacement on default port `8780`:

1. Stop any legacy Python web service currently bound to `127.0.0.1:8780` so the port is free.
2. Re-enroll pinned repositories, reverse-proxy origins, and remote gateway hosts into the clean-slate Rust catalog `~/.anvil/serve-catalog.json` using `anvil-rs web enroll`, `anvil-rs web config`, and `anvil-rs web host-add` (legacy Python web JSON files are intentionally ignored).
3. Install and start one of the OS service templates above invoking `anvil-rs web --host 127.0.0.1 --port 8780` directly (use `anvil-rs web` or `anvil-rs serve`; no separate legacy binary alias is installed).
4. Confirm `curl -fsS http://127.0.0.1:8780/api/v2/host` and `curl -fsS http://127.0.0.1:8780/api/v2/catalog` return HTTP `200`, and verify existing `.anvil/` SQLite/event workspaces render cleanly with zero state migration required.

## CLI Reference Summary

Run `anvil-rs web --help` or `anvil-rs describe --json` for the complete live flag schema:

| Command | Role |
| --- | --- |
| `anvil-rs web` (`anvil-rs serve`) | Launch the loopback HTTP/SSE server and embedded Web UI (`--host`, `--port`, `--config`, `--allow-writes`, `--actor`, `--allowed-origin`, `--settings-path`, `--no-fs-watcher`, `--frontier-rescan-ms`). |
| `anvil-rs web enroll [path]` | Persist a `source: "config"` (`removable: false`) workspace entry (`--label`, `--read-only`). |
| `anvil-rs web list` | List enrolled workspaces with `source`, `removable`, and `writable` metadata. |
| `anvil-rs web unenroll <target>` | Remove a workspace from `serve-catalog.json` by ID or path (alias: `remove`). |
| `anvil-rs web host-add <id> <url>` | Add or update a validated remote gateway host (`--label`). |
| `anvil-rs web host-list` | List configured remote gateway hosts without network calls. |
| `anvil-rs web host-remove <id>` | Remove a remote gateway host by ID. |
| `anvil-rs web config` | Inspect or persist catalog `port` (`--port`, `--clear-port`) and `allowed_https_origins` (`--add-origin`, `--remove-origin`, `--clear-origins`). |
