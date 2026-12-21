# Fleet Upgrade Runbook

Use `scripts/upgrade_fleet.py` to roll out a pinned GitHub Release of `anvil-rs` across Linux (`systemd`), macOS (`launchd`), and Windows (`schtasks`) hosts. The helper is stdlib-only, defaults to `--dry-run`, verifies SHA-256 archive checksums through `install.sh` and `install.ps1`, restarts managed `anvil-web` services, and checks `http://127.0.0.1:<port>/api/v2/healthz` after each restart.

## Prerequisites

- An explicit release tag matching `vX.Y.Z` (for example `v0.2.0`) already published on GitHub Releases with `SHA256SUMS.txt`.
- Non-interactive SSH access for remote hosts (or `"transport": "local"` for the current host).
- Managed `anvil-web` service definitions installed per [docs/web-setup.md](web-setup.md).

## Fleet Manifest Format

Keep your real host inventory outside Git (for example in an untracked local file or private operator repository). Use synthetic domains (`example.test`) and loopback `127.0.0.1` in shared templates:

```json
{
  "schema_version": 1,
  "repo": "fakoli/anvil-state-rs",
  "hosts": [
    {
      "name": "linux-node-01",
      "os": "linux",
      "service_manager": "systemd",
      "transport": "ssh",
      "ssh_host": "operator@linux-node-01.example.test",
      "install_dir": "$HOME/.local/bin",
      "service_name": "anvil-web.service",
      "healthz_port": 8780
    },
    {
      "name": "macos-node-01",
      "os": "macos",
      "service_manager": "launchd",
      "transport": "ssh",
      "ssh_host": "operator@macos-node-01.example.test",
      "install_dir": "$HOME/.local/bin",
      "service_name": "dev.anvil.web",
      "healthz_port": 8780
    },
    {
      "name": "windows-node-01",
      "os": "windows",
      "service_manager": "schtasks",
      "transport": "ssh",
      "ssh_host": "operator@windows-node-01.example.test",
      "install_dir": "%USERPROFILE%\\.local\\bin",
      "service_name": "\\Anvil\\AnvilWebWorkbench",
      "healthz_port": 8780
    }
  ]
}
```

Set `"skip_restart": true` on CLI-only hosts that do not run `anvil-web` (this also skips `/api/v2/healthz` by default unless `"skip_healthcheck": false` is explicitly set).

## Dry-Run First (Default)

Always inspect the exact per-host install, restart, and healthcheck commands before executing mutations:

```bash
python3 scripts/upgrade_fleet.py --manifest fleet.json --version v0.2.0 --dry-run
```

For machine-readable output:

```bash
python3 scripts/upgrade_fleet.py --manifest fleet.json --version v0.2.0 --dry-run --json
```

Target a single host first as a canary with `--host`:

```bash
python3 scripts/upgrade_fleet.py --manifest fleet.json --version v0.2.0 --host linux-node-01 --apply
```

Once the canary passes `/api/v2/healthz`, roll out to the full manifest:

```bash
python3 scripts/upgrade_fleet.py --manifest fleet.json --version v0.2.0 --apply
```

## Per-Platform Operations

| Platform | Installer | Service Restart | Health Check |
| --- | --- | --- | --- |
| Linux (`systemd --user`) | `install.sh --version <tag>` (`SHA256SUMS.txt` verified) | `systemctl --user daemon-reload && systemctl --user restart anvil-web.service` | `curl -fsS --max-time 5 http://127.0.0.1:8780/api/v2/healthz` |
| macOS (`launchd`) | `install.sh --version <tag>` (`SHA256SUMS.txt` verified) | `launchctl kickstart -k "gui/$(id -u)/dev.anvil.web"` | `curl -fsS --max-time 5 http://127.0.0.1:8780/api/v2/healthz` |
| Windows (`schtasks`) | `install.ps1 -Version <tag>` (`Get-FileHash` verified) | `schtasks /End /TN "\Anvil\AnvilWebWorkbench"` then `schtasks /Run /TN "\Anvil\AnvilWebWorkbench"` | `Invoke-WebRequest -UseBasicParsing http://127.0.0.1:8780/api/v2/healthz` |

## Safety Guardrails

- **Checksum-verified only:** Every binary download passes through `install.sh` or `install.ps1` and fails closed if `SHA256SUMS.txt` is missing or mismatched.
- **Strict version tags:** `--version` must match `vX.Y.Z` (unpinned `latest`, path traversal, and shell metacharacters are rejected).
- **Loopback health checks:** `healthz_host` must be `127.0.0.1` (loopback hostname aliases and non-loopback targets are rejected).
- **Zero private defaults:** The helper carries no hardcoded operator hostnames, tailnet domains, or personal paths.

## Offline Verification

```bash
python3 -m unittest discover -s tests -p upgrade_fleet_test.py
python3 -m unittest discover -s tests -p install_scripts_test.py
python3 -m unittest discover -s tests -p release_runs_test.py
```
