# Release Reconciliation and Recovery

This runbook records the reconciled state of the partial `v0.1.0` release and defines the read-only verification and recovery procedure for handling partially published versions without mutating immutable tags or historical qualification records.

## `v0.1.0` Partial Release Reconciliation

Release workflow run [49867724968](https://github.com/fakoli/anvil-state-rs/actions/runs/49867724968) (commit `ac5c93d8c0fc02972d1fd643b3a11e618f3ab7a0`, tag `v0.1.0`, `2026-12-16T18:07:27Z` to `2026-12-16T18:46:27Z`) completed preflight, native binary builds, and native container qualification, then finished with a partial channel outcome.

The machine-readable reconciliation record lives in [docs/release-reliability.json](release-reliability.json). Historical pre-release qualification evidence remains untouched in [docs/release-runs.json](release-runs.json).

| Channel | Status | Lifecycle | Source Job | Observed Evidence | Owner Action |
| --- | --- | --- | --- | --- | --- |
| GitHub Releases | `published` | Active | `153698064900` | [Release `v0.1.0`](https://github.com/fakoli/anvil-state-rs/releases/tag/v0.1.0) published at `2026-12-16T18:46:23Z` with all 5 native target archives and `SHA256SUMS.txt` (plus legacy pre-PR #210 wheel and container artifacts). | Keep `v0.1.0` immutable; do not delete or re-tag it. Cut `v0.1.1` or `v0.2.0` after rehearsal. |
| GHCR (`ghcr.io/fakoli/anvil-state-rs`) | `unpublished` | Active | `153696299525` | Step 4 stopped before registry login due to an `arm64` `{{.Id}}` digest mismatch across Docker `28.0.4` and `29.4.2`; read-only GHCR package query returned HTTP `404`. | Do not backfill `v0.1.0`. Rehearse via `workflow_dispatch` and publish on the next clean tag after owner approval. |
| PyPI (`maturin` wheels) | `retired` | Retired | `153698064966` | Failed on PyPI OIDC Trusted Publishing during `v0.1.0`; retired in [PR #210](https://github.com/fakoli/anvil-state-rs/pull/210) (`105e15ed11081270d9276ad51bd5a1389098d42e`) in favor of native GitHub Releases archives (`install.sh` / `install.ps1`). | None. PyPI is permanently retired. |

### Root Causes Addressed in PR #210

PR #210 (`105e15ed11081270d9276ad51bd5a1389098d42e`) resolved the channel defects exposed by run `49867724968`:

- **Store-agnostic OCI config digest:** Replaced Docker engine-dependent `{{.Id}}` checks with `scripts/container_acceptance.py --print-digest` across save, transfer, and load so `linux/amd64` and `linux/arm64` digests stay consistent across Docker versions.
- **Artifact isolation:** Scoped `package-and-attest` downloads to `binary-*` so `container-qualify-*` tarballs and reports never leak into GitHub Release assets.
- **Native-only distribution:** Retired PyPI/`maturin` wheels and shipped checksum-verified `install.sh` and `install.ps1` installers targeting GitHub Releases.

## Read-Only Channel Reconciliation Commands

Run these read-only commands before making any release decision. Never treat a network error, missing token, or `401`/`403` response as proof that a channel is `unpublished` — record missing registry access as `unknown`.

```bash
# 1. Inspect the workflow run and per-job conclusions
gh run view 49867724968 --repo fakoli/anvil-state-rs \
  --json databaseId,headBranch,headSha,conclusion,createdAt,updatedAt,jobs

# 2. Inspect GitHub Release assets and publish timestamp for a tag
gh release view v0.1.0 --repo fakoli/anvil-state-rs \
  --json tagName,targetCommitish,publishedAt,url,isDraft,assets

# 3. Inspect GHCR package versions (HTTP 404 = unpublished; 401/403 or network error = unknown)
gh api /users/fakoli/packages/container/anvil-state-rs/versions

# 4. Inspect a specific GHCR multi-arch manifest when accessible
docker buildx imagetools inspect ghcr.io/fakoli/anvil-state-rs:v0.1.0
```

Validate the checked-in reconciliation record and negative controls offline:

```bash
python3 -m unittest discover -s tests -p release_reliability_test.py
python3 -m unittest discover -s tests -p release_runs_test.py
```

## Policy for Partially or Already Published Versions

1. **Never rewrite an immutable tag.** Once a version tag has published assets on any active channel (such as GitHub Releases for `v0.1.0`), do not force-push the tag, delete the release, or overwrite published checksums.
2. **Preserve historical qualification records.** Keep `docs/release-runs.json` intact as historical qualification evidence; record per-channel release outcomes separately in `docs/release-reliability.json`.
3. **Treat missing evidence as `unknown`.** If GHCR or GitHub Releases cannot be queried due to missing credentials or registry outages, record `result: "unknown"` and refuse to mark `overall_status` as `"complete"`.
4. **Recover forward with a new version.** To ship after a partial release:
   - Fix the underlying workflow or packaging issue on `main` via reviewed PRs.
   - Rehearse the full non-publishing pipeline with `workflow_dispatch` (`platforms: all`).
   - Bump `[workspace.package].version` in `Cargo.toml` to the next semantic version (for example `0.1.1` or `0.2.0`).
   - Wait for explicit owner approval before creating or pushing the new `vX.Y.Z` tag.

## Channel Outcome Matrix

| `github_releases` | `ghcr` | `overall_status` | Required Owner Action |
| --- | --- | --- | --- |
| `published` (all expected artifacts) | `published` (all expected platforms) | `complete` | Record verification evidence; no recovery needed. |
| `published` | `unpublished` / `failed` / `unknown` | `partial` | Freeze the tag; diagnose GHCR or registry access; recover forward on the next version tag. |
| `unpublished` / `failed` / `unknown` | `published` | `partial` | Freeze the tag; diagnose GitHub Releases; recover forward on the next version tag. |
| `unknown` | `unpublished` / `failed` / `unknown` | `unknown` | Restore read-only registry/API access and re-reconcile before any release action. |
| `unpublished` | `unpublished` | `unpublished` | Rehearse via `workflow_dispatch` and obtain owner approval before tagging. |
| `failed` | `unpublished` / `failed` | `failed` | Inspect the earliest failing job in the source run and fix on `main` before rehearsing again. |

## Combined Rehearsal, Rollback, and Remaining Owner Decisions (T010)

### Offline Zero-Write Rehearsal vs. Hosted Build Evidence

The integrated revision `9f8395783df5acd707728af01460418a4e7240f1` was rehearsed offline with zero remote writes (`combined_rehearsal.mode = "offline_zero_write_rehearsal"` in [docs/release-reliability.json](release-reliability.json)). A passing offline rehearsal verifies the workflow DAG, cross-channel tag-gate isolation, `binary-*` artifact scoping, store-agnostic OCI config digest handoff, and CI retry accounting — it **never** substitutes for hosted `workflow_dispatch` build artifacts and **never** marks GitHub Releases or GHCR as `published`.

Replay the full offline rehearsal locally:

```bash
python3 scripts/ci_reliability.py --format summary
python3 -m unittest discover -s tests -p release_reliability_test.py
python3 -m unittest discover -s tests -p ci_reliability_test.py
python3 -m unittest discover -s tests -p release_runs_test.py
python3 -m unittest discover -s tests -p upgrade_fleet_test.py
python3 -m unittest discover -s tests -p release_image_test.py
python3 -m unittest discover -s tests -p release_gate_test.py
python3 -m unittest discover -s tests -p windows_process_evidence_test.py
python3 -m unittest discover -s tests -p windows_sse_evidence_test.py
```

### Rollback Procedure Without Republishing

If a workflow or gate change must be rolled back before cutting a new release:

1. Revert the workflow or gate PR cleanly on `main` (never rewrite history and never delete or force-push existing published tags such as `v0.1.0`).
2. Re-run `python3 -m unittest discover -s tests -p release_gate_test.py` and `cargo test --locked -p anvil-cli --test packaging_tdd` to verify tag-only publishing (`push` on `refs/tags/v*`), least-privilege top-level `contents: read`, and `binary-*` artifact isolation remain intact.
3. Rehearse again via non-publishing `workflow_dispatch` before considering any future tag.

### Remaining Owner-Gated Decisions

- **Hosted `workflow_dispatch` rehearsal:** Run `.github/workflows/release.yml` with `platforms: all` on the integrated `main` revision to produce hosted `release-bundle` and `container-handoff-evaluation` artifacts without publishing.
- **Native Windows `--nocapture` evidence:** Capture `WINDOWS_SSE_QUALIFICATION_JSON` (`docs/windows-sse-evidence.json`, Issue #97) and `WINDOWS_PROCESS_EVIDENCE_JSON` (`docs/windows-process-evidence.json`, T006) on `windows-latest` before marking `qualifies_windows: true` or closing Issue #97.
- **macOS 5-run clean review window:** One clean first-attempt `macos-15` run (`50722467739`, job `156517643936`) is recorded; four additional consecutive clean first-attempt runs on one head remain open to complete the 5-run window.
- **Cutting a real release:** Bumping `[workspace.package].version` in `Cargo.toml` and pushing a new `v0.1.1` or `v0.2.0` tag remains a separate, explicit owner decision.

## Non-Goals

- This runbook and its offline validation tests perform zero remote writes.
- Passing offline validation or a `workflow_dispatch` rehearsal never authorizes tag creation, release replacement, GHCR upload, account changes, or external issue closure.
