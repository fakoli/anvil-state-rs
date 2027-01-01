# Site cutover and legacy Python retirement runbook

This runbook defines the readiness gates, staged offline payloads, and human approval boundaries for cutting `https://anvilstate.com/` over to `fakoli/anvil-state-rs` and retiring the legacy Python repository (`fakoli/anvil`) and PyPI package (`anvil-state`).

> **Staging authority boundary:** Staging patches, manifests, and verification scripts in this repository grants **no authority** to deploy to the production static-site host, push to the private site-deployment repository (`<private-site-repo>`), archive `fakoli/anvil`, or publish to PyPI. Every live mutation requires separate, explicit owner approval of the exact staged payload.

## Replacement install channels

Direct users to the [installation guide](installation.md) for their platform.

- On macOS and Linux, use `install.sh` to install a checksum-verified native binary from [GitHub Releases](https://github.com/fakoli/anvil-state-rs/releases).
- On Windows, run `anvil-rs` only in a [Linux container built locally](container-deployment.md).
- See [Getting started](getting-started.md) for first use.

## Readiness gates (all required before live execution)

Run `python3 scripts/verify_retirement_bundle.py` offline to inspect the staged bundle. Record the following evidence privately. After the owner approves the exact payload, rerun the verifier with `--readiness <private-readiness.json>`. Live retirement is blocked unless every gate passes.

1. **Verified Rust install channels.** Set `install_sh` only after verifying a clean, checksum-checked install on both macOS and Linux. Set `linux_container` only after building the reviewed revision as a Linux container on Windows and checking the binary version and Workbench health as described in the [container guide](container-deployment.md).
2. **Two weeks of clean operation (`>= 14` days):** All active projects run cleanly on `anvil-rs` for at least 14 consecutive days with **zero intervening rollbacks** (`intervening_rollbacks == 0`). Any rollback resets the 14-day clock.
3. **Preserved backups:** Read-only archive backups of prior static-site deployment manifests and legacy repository state are preserved outside the live host.
4. **Integrated Hub & site evidence:** The offline verifier confirms commit-bound Hub contention and documentation evidence (`multi_host_hub_tdd.rs` and [Central Hub mode](hub-mode.md)), current CLI/MCP parity (`docs_parity_test.py`), strict site build (`docs_site_test.py`), and refreshed desktop (`1280x800`) and mobile (`390x844`) browser sign-off bound to the exact final site revision.
5. **Separate owner approval:** The owner explicitly approves the exact SHA-256 hashes recorded in [packaging/retirement/manifest.json](https://github.com/fakoli/anvil-state-rs/blob/main/packaging/retirement/manifest.json) (and the SHA-256 of the manifest itself in `approved_manifest_sha256`). Any substitution of placeholders (such as pinning `<PINNED_ANVIL_STATE_RS_MAIN_SHA>` or resolving private host paths in operator-private storage) produces a new payload that must be re-hashed and re-approved before applying.

## Phase 1 — Staged `anvilstate.com` static-site cutover (`<private-site-repo>`)

Public template artifact: [packaging/retirement/ai-infra-anvilstate-cutover.patch](https://github.com/fakoli/anvil-state-rs/blob/main/packaging/retirement/ai-infra-anvilstate-cutover.patch). Concrete host paths and private repository references stay strictly in operator-private storage and are verified by SHA-256 before cutover.

The staged cutover updates three configuration/script targets while preserving the offline `--network=none` MkDocs build contract (`docs/requirements.txt` containing only `mkdocs>=1.6,<2` and `mkdocs-material>=9.5,<10`):

- `anvil_docs_build.py`: switches the `anvilstate.com` clone source from `https://github.com/fakoli/anvil.git` to `https://github.com/fakoli/anvil-state-rs.git`.
- `websites.json`: updates the `anvilstate.com` source cache entry and repository URL to `git@github.com:fakoli/anvil-state-rs.git` (pinning the reviewed `main` commit SHA at cutover).
- `website_host.py`: updates `ANVIL_DOC_ENTRY_PAGES['anvilstate.com']` from `how-to/getting-started/` to `getting-started/` so post-deploy health probes verify the flat Rust Getting Started route.

### Human-gated execution steps (Phase 1)

1. Resolve the template placeholders (`<website-source-cache>`, `<PINNED_ANVIL_STATE_RS_MAIN_SHA>`) inside a clean branch of `<private-site-repo>`, then re-hash the concrete diff for owner sign-off.
2. Run the private deployment repo's offline test suite and dry-run build locally before pushing.
3. Obtain explicit owner sign-off on the resolved diff and deployment manifest, then run the standard static-site release workflow.
4. Verify live HTTP 200 responses on `https://anvilstate.com/` and `https://anvilstate.com/getting-started/`.

## Phase 2 — Staged `fakoli/anvil` deprecation & archival

Staged artifact: [packaging/retirement/anvil-python-retirement.patch](https://github.com/fakoli/anvil-state-rs/blob/main/packaging/retirement/anvil-python-retirement.patch).

The staged patch updates four files in `fakoli/anvil` before archival:

- `README.md`: prepends a deprecation banner pointing users to `https://github.com/fakoli/anvil-state-rs`, `install.sh` for macOS and Linux, the [Linux container guide](container-deployment.md) for Windows, and `https://anvilstate.com/`.
- `.claude-plugin/plugin.json` and `.claude-plugin/marketplace.json`: marks the legacy plugin metadata as `[DEPRECATED]` with the canonical Rust repository URL.
- `docs/index.md`: prepends a deprecation notice above the legacy landing page pointing visitors to `https://anvilstate.com/` and `https://github.com/fakoli/anvil-state-rs`.

### Human-gated execution steps (Phase 2)

1. Apply `anvil-python-retirement.patch` to a clean branch of `fakoli/anvil`, verify the diff, and merge to `main` only after Phase 1 is live and healthy.
2. Confirm backups are preserved and obtain explicit owner approval for archival.
3. Archive the legacy repository manually (`gh repo archive fakoli/anvil --yes` — never automated from CI).

## Phase 3 — Staged PyPI `anvil-state` deprecation

Staged artifact: [packaging/retirement/pypi-deprecation-notice.md](https://github.com/fakoli/anvil-state-rs/blob/main/packaging/retirement/pypi-deprecation-notice.md).

- **Preserve existing pinned wheels:** Never delete or yank working historical `anvil-state` releases on PyPI so pinned downstream environments do not break unexpectedly.
- **Publish deprecation metadata only after owner approval:** If publishing a final deprecation patch release, set the Trove classifier to `Development Status :: 7 - Inactive` and include the replacement install links (`install.sh` for macOS and Linux, the [Linux container guide](container-deployment.md) for Windows, and `https://github.com/fakoli/anvil-state-rs`) in the PyPI project description.

## Offline verification

Verify the staged bundle integrity, Hub commit binding, CLI/MCP parity, and browser sign-off offline:

```bash
python3 scripts/verify_retirement_bundle.py
python3 scripts/verify_retirement_bundle.py --readiness <private-readiness.json>
python3 tests/retirement_bundle_test.py
```
