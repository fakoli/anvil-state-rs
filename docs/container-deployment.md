# Container Deployment Guide (`anvil-rs web`)

Anvil State RS ships a hardened, multi-architecture (`linux/amd64`, `linux/arm64`) single-binary OCI image containing `anvil-rs` and the embedded Web Workbench (`apps/web/dist/`). The runtime stage is built on digest-pinned `debian:trixie-slim` with only `git` and `ca-certificates`—zero Node.js, Python, build toolchains, agent CLIs, or operator credentials.

## Quick Start (Read-Only Default)

Build the image locally and launch the hardened Compose stack:

```bash
docker build -t anvil-rs:local .
mkdir -p deploy/workspaces
docker compose -f deploy/compose.yml up -d
```

Verify container health and open the Workbench at `http://127.0.0.1:8780`:

```bash
docker compose -f deploy/compose.yml ps
docker compose -f deploy/compose.yml exec anvil-web anvil-rs web healthcheck
curl -sS http://127.0.0.1:8780/api/v2/healthz
```

`deploy/compose.yml` runs read-only (`read_only: true`, no `--allow-writes`), binds host publishing strictly to `127.0.0.1:8780`, drops all Linux capabilities (`cap_drop: [ALL]`), enforces `no-new-privileges:true`, runs as non-root `10001:10001`, and uses a container-owned named volume for `/var/lib/anvil`.

To publish on a remapped loopback port (for example `127.0.0.1:18780`), set `ANVIL_WEB_PUBLIC_PORT=18780`. `anvil-rs web` uses `--public-port` / `ANVIL_WEB_PUBLIC_PORT` to authorize `Host: 127.0.0.1:18780` and `Origin: http://127.0.0.1:18780` while continuing to reject forged `Host`/`Origin` headers with HTTP `403`.

## Volume Layout & SQLite WAL Safety

| Container Path | Purpose | Default Mount |
| --- | --- | --- |
| `/var/lib/anvil` | Isolated Rust home (`ANVIL_RS_HOME`): `workspaces/<key>/.anvil-rs/`, `serve-catalog.json`, `web-settings.yaml`, `config.yaml` | Named local Docker volume (`anvil-state`, writable, `0700`) |
| `/workspaces` | Confined repository browse root (`--browse-root /workspaces`) | Host bind mount (`:ro` read-only by default) |
| `/host-anvil` | Optional legacy Anvil home for explicit `anvil-rs import` | Unmounted by default (mount `:ro` only when importing) |
| `/tmp` | Ephemeral scratch space under `--read-only` rootfs | `tmpfs` (`rw,noexec,nosuid,size=64m`) |

- **Settings separation:** Saving Web UI settings writes `$ANVIL_RS_HOME/web-settings.yaml` (`0600`) without touching CLI `$ANVIL_RS_HOME/config.yaml`.
- **Browse confinement:** `--browse-root /workspaces` restricts `GET /api/v2/filesystem/browse` and `POST /api/v2/repositories/open` to canonical paths under `/workspaces`; requests targeting `/etc`, `/proc`, `..` traversals, or symlinks escaping `/workspaces` return HTTP `403`.
- **SQLite WAL & `flock` boundary:** SQLite WAL (`-shm` mmap) and `state.lock` (`flock`) require single-kernel POSIX semantics. Keep `/var/lib/anvil` on a local, container-owned named volume rather than NFS, SMB/CIFS, 9p, or VM-shared host bind mounts (`virtiofs`, `fuse.*`).
- **Explicitly writable local-layout mounts:** If you intentionally use project-local `<repo>/.anvil-rs` state inside `/workspaces`, mount that repository explicitly `:rw` only when it resides on a single-kernel local Linux filesystem and is not written concurrently from the host. Before writable startup (`--allow-writes`), `anvil-rs web` inspects the actual mount of `ANVIL_RS_HOME` and every enrolled repository `state_dir`. Detected network/VM mounts (`unsafe`) or unavailable mount inspection (`unknown`) fail closed unless you pass the per-invocation `--allow-unsafe-wal-mount` flag (which is never persisted and never alters WAL/locking semantics). Run `anvil-rs doctor --json` inside the container to inspect resolved mount classifications.

## Authenticated Writable Operation & Reverse-Proxy Boundary

Combining `--allow-non-loopback` with `--allow-writes` requires an explicit authentication mode (`--auth-mode api-key` or `--auth-mode tailscale`). Loopback-only Docker port publishing (`-p 127.0.0.1:8780:8780`) is not an exemption.

### Option A: Protected Bearer API Key (`--auth-mode api-key`)

Generate an owner-private key file (`0600`, 16–512 visible ASCII characters) and launch with `deploy/compose.proxy.yml`:

```bash
mkdir -p deploy/secrets
chmod 0700 deploy/secrets
openssl rand -hex 24 > deploy/secrets/anvil-web-api-key.txt
chmod 0600 deploy/secrets/anvil-web-api-key.txt

ANVIL_WEB_ALLOWED_ORIGIN=https://anvil.example.test \
  docker compose -f deploy/compose.yml -f deploy/compose.proxy.yml up -d
```

- Open `https://anvil.example.test` in your browser, click **Configure Host Auth** (or **Manage** in the Host panel), edit **Local Controller**, and paste the key.
- The browser keeps the key strictly in tab memory (never in `localStorage`, `sessionStorage`, cookies, or URL query strings) and sends `Authorization: Bearer <key>` on API reads, preview/confirm mutations, and `/api/v2/events` SSE streams.
- Only static UI assets (`/`, `/assets/*`) and `GET /api/v2/healthz` remain accessible without credentials. Tokens in query parameters (`?token=...`) are rejected with HTTP `401`.

### Option B: Trusted Tailscale Serve Identity (`--auth-mode tailscale`)

Keep Tailscale installation and enrollment strictly on the host outside the container image. Configure Tailscale Serve on the host to proxy `https://anvil.example.test` to `http://127.0.0.1:8780`, then launch `anvil-rs web` with:

```bash
anvil-rs web \
  --host 0.0.0.0 --port 8780 --allow-non-loopback \
  --browse-root /workspaces \
  --allow-writes --actor container-operator \
  --auth-mode tailscale \
  --allowed-origin https://anvil.example.test \
  --trusted-proxy-ip 127.0.0.1 \
  --tailscale-allowed-user alice@example.test
```

- Every API, SSE, and gateway request must arrive from an explicitly listed `--trusted-proxy-ip`, carry a configured HTTPS `--allowed-origin` `Host` header, and present a single allowlisted `Tailscale-User-Login` principal. Direct untrusted backend requests return HTTP `403`; missing or denied identities return `401`/`403` without state mutation.
- Tagged devices without a user login (`tagged-devices` / `tag:*` or absent header) are rejected in `tailscale` mode; configure `--auth-mode api-key` explicitly for automated or tagged-device clients (no silent fallback occurs).
- `GET /api/v2/healthz` and `anvil-rs web healthcheck` remain reachable locally without Serve identity headers.

### Reverse-Proxy Configuration Notes (Caddy / Nginx)

Ensure your TLS-terminating proxy forwards the public `Host` and `Origin` headers verbatim, disables response buffering on `/api/v2/events` for real-time SSE, and binds the backend strictly to `127.0.0.1`:

```caddyfile
anvil.example.test {
    reverse_proxy 127.0.0.1:8780 {
        flush_interval -1
    }
}
```

```nginx
server {
    listen 443 ssl http2;
    server_name anvil.example.test;

    location / {
        proxy_pass http://127.0.0.1:8780;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_read_timeout 3600s;
    }
}
```

## Multi-Host Federation (`/hosts/{id}/api/v2/*`)

A containerized controller can federate remote Anvil nodes over same-origin `/hosts/{id}/api/v2/*` routes without weakening the browser's strict `default-src 'self'` CSP:

```bash
docker compose -f deploy/compose.yml exec anvil-web \
  anvil-rs web host-add companion-node https://companion.example.test --label "Companion Node"
```

Verify registered hosts with `anvil-rs web host-list`. Remote hosts appear automatically in the Workbench Host selector.

## Explicit Legacy Import & Workspace Registration

Mount an existing legacy Anvil home read-only at `/host-anvil:ro` only as an explicit importer input (never as `ANVIL_RS_HOME` or `--browse-root`):

```bash
# 1. Inventory and preview (creates zero files, never mutates /host-anvil)
docker compose -f deploy/compose.yml exec anvil-web \
  anvil-rs import --source /host-anvil --map-path /srv/host-repos=/workspaces

# 2. Optional: convert configuration/catalog files only (config.yaml, web-settings.yaml, serve-catalog.json)
docker compose -f deploy/compose.yml exec anvil-web \
  anvil-rs import --source /host-anvil --map-path /srv/host-repos=/workspaces --config-only --apply

# 3. Stage and validate conversion into isolated Rust state without modifying final targets
docker compose -f deploy/compose.yml exec anvil-web \
  anvil-rs import --source /host-anvil --map-path /srv/host-repos=/workspaces --stage

# 4. Explicitly apply into /var/lib/anvil (original /host-anvil remains untouched)
docker compose -f deploy/compose.yml exec anvil-web \
  anvil-rs import --source /host-anvil --map-path /srv/host-repos=/workspaces --apply
```

- **No-overwrite default & recoverable replacement:** Re-running an identical import against an unchanged destination returns a no-op (`unchanged`). Overwriting a modified destination requires explicit `--replace --apply --expected-revision <rev>`, which backs up the existing target as a unit under `/var/lib/anvil/.import-backups/`, excludes active target writers/claims, and never merges two event histories. If an import or replacement is interrupted, retry either recognizes the completed `import-receipt.json` or recovers the previous destination from the verified backup.
- **Active claims & independent post-import operation:** Projects or PRDs with active, stale, or unverifiable source claims are blocked in preview and refused on `--apply` without creating the destination or altering source claims; unrelated dependency-complete PRDs can proceed via `--prd <id>`. No legacy lease or session token becomes a Rust claim. After import, legacy `/host-anvil` and containerized `/var/lib/anvil` operate completely independently (no dual-write synchronization and no automatic legacy source retirement or directory deletion; any final consolidation remains future work).
- **Workspace discovery & fresh initialization:** When opening a repository under `/workspaces` whose host path differs from `/workspaces/<repo>`, pass an explicit `--map-path <host-root>=/workspaces` mapping so registration resolves its existing Rust workspace identity (linked worktrees reuse the existing canonical Rust workspace). If only legacy `.anvil` state exists, discovery creates no state and offers either the explicit `anvil-rs import --source ...` command or explicit fresh `.anvil-rs` initialization (`anvil-rs init`).

## Git Ownership, Worktrees & Non-Root Troubleshooting

- **Non-root permissions (`10001:10001`):** Avoid running `chmod -R` or `chown -R` blindly across host repositories. Keep `/workspaces` mounted read-only (`:ro`) for browsing; when write access to `/var/lib/anvil` is needed, Docker named volumes initialize ownership from the image's `0700` `/var/lib/anvil` directory automatically.
- **Git `safe.directory` & host-absolute worktrees:** Bind-mounted repositories owned by a different host UID or linked worktrees containing host-absolute `.git` pointers are diagnosed cleanly by `anvil-rs doctor --json` and workspace snapshots without panicking, leaking raw host paths, or silently modifying host Git config or worktree pointers.
- **Absent agent CLIs:** By design, the container image excludes `claude`, `codex`, `agy`, `pi`, and provider tokens. Execution confirm endpoints fail closed with HTTP `503 harness_unavailable` and zero task state mutations.
- **Healthcheck & graceful `SIGTERM`:** The image uses exec-form `ENTRYPOINT ["/usr/local/bin/anvil-rs"]`, `STOPSIGNAL SIGTERM`, and built-in `HEALTHCHECK CMD ["/usr/local/bin/anvil-rs", "web", "healthcheck"]` (zero `curl`/`wget` dependencies). Sending `SIGTERM` drains active HTTP/SSE connections and exits `0`.

## Reproducible Container Qualification & Acceptance

Run the zero-dependency Python qualification harness to verify hardened runtime behavior with zero host mounts (`--read-only`, non-root `10001:10001`, `cap_drop=ALL`, `no-new-privileges`, loopback-only publishing, built-in `healthcheck`, strict CSP, `/api/v2/catalog`, `/api/v2/events` SSE framing, `/etc` browse-root confinement, and graceful `SIGTERM` cleanup with `0` lingering containers):

```bash
# Default PR / local hardened runtime smoke (builds image, zero host mounts, 0 lingering containers)
python3 scripts/container_acceptance.py

# Native architecture measurement (20 PID-1 starts, 100 snapshot reads, 30s warm RSS, compressed layer sum)
python3 scripts/container_acceptance.py \
  --qualify \
  --image anvil-rs:release-amd64 \
  --skip-build \
  --report-out artifacts/qualification-amd64.json

# Multi-architecture release qualification gate (requires passing native linux/amd64 + linux/arm64 reports)
python3 scripts/container_acceptance.py \
  --qualify \
  --reports artifacts/qualification-amd64.json artifacts/qualification-arm64.json
```

Release qualification enforces all thresholds fail-closed against the committed synthetic fixture (one enrolled repository, one minimal PRD, zero tasks) without silently relaxing any claim:

| Metric | Threshold | Notes |
| --- | --- | --- |
| Architectures | `linux/amd64` + `linux/arm64` | Both must pass native runtime smoke and measurements; emulated smoke cannot satisfy performance claims. |
| Compressed layer sum | `<= 60 MiB` | Breached size or missing/stale image or fixture digest exits non-zero. |
| Idle / warm process RSS | `<= 32 MiB` | Sampled for 30 seconds after 100 snapshot reads. |
| Startup-to-health p95 | `<= 250 ms` | Measured across 20 PID-1 starts to first HTTP 200 `/api/v2/healthz` (excluding image build/pull). |
| Lingering containers | `0` | Verified after both pass and failure. |
