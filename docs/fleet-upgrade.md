# Fleet upgrade runbook

Use `scripts/upgrade_fleet.py` to install a pinned `anvil-rs` release on Linux or macOS. On Windows, [build and run a Linux container](container-deployment.md) and keep that host out of the native fleet manifest. The helper rejects unsupported hosts before applying any upgrades.

## Prepare the fleet

Choose a published tag such as `v0.2.0` with a `SHA256SUMS.txt` file. Each target needs `curl`, `tar` and either `sha256sum` or `shasum`. Configure non-interactive SSH for remote hosts and [set up the web service](web-setup.md) on each host that runs the Workbench.

Keep your real inventory outside Git. This sample `fleet.json` uses the default service names, install directory (`$HOME/.local/bin`) and health port (`8780`).

```json
{
  "schema_version": 1,
  "hosts": [
    {
      "name": "linux-node-01",
      "os": "linux",
      "ssh_host": "operator@linux-node-01.example.test"
    },
    {
      "name": "macos-node-01",
      "os": "macos",
      "ssh_host": "operator@macos-node-01.example.test"
    }
  ]
}
```

| OS | Service manager | Default service |
| --- | --- | --- |
| `linux` | `systemd` (user unit) | `anvil-web.service` |
| `macos` | `launchd` | `dev.anvil.web` |

Set `"transport": "local"` in place of `ssh_host` for the current machine. Override `install_dir`, `service_name` or `healthz_port` per host if needed. On CLI-only hosts, `"skip_restart": true` also skips the health check unless you set `"skip_healthcheck": false`.

## Preview and apply

Inspect the install, restart and health check commands. The default `--dry-run` makes no changes. Add `--json` for machine-readable output.

```bash
python3 scripts/upgrade_fleet.py --manifest fleet.json --version v0.2.0 --dry-run
```

Try one host first. The helper requires a pinned tag and rejects `latest`. Each host runs `install.sh`, which checks the release archive against `SHA256SUMS.txt` before replacing the binary.

```bash
python3 scripts/upgrade_fleet.py --manifest fleet.json --version v0.2.0 --host linux-node-01 --apply
```

After the service restarts, the helper checks `http://127.0.0.1:8780/api/v2/healthz` on that host. Only `127.0.0.1` is allowed. Once the check passes, upgrade the fleet.

```bash
python3 scripts/upgrade_fleet.py --manifest fleet.json --version v0.2.0 --apply
```

A failed step stops work on that host. The helper continues with other hosts and exits with a failure if any host failed.

## Offline verification

```bash
python3 -m unittest discover -s tests -p upgrade_fleet_test.py
python3 -m unittest discover -s tests -p install_scripts_test.py
python3 -m unittest discover -s tests -p install_smoke_test.py
python3 -m unittest discover -s tests -p release_runs_test.py
```
