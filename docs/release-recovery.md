# Release reconciliation and recovery

New versions publish only to GitHub Releases. Expect four native `.tar.gz` archives, one each for Linux and macOS on x86_64 and arm64, plus `SHA256SUMS.txt`.

Windows users [build and run the Linux container locally](container-deployment.md). Pull-request CI verifies the Linux image and container smoke tests. It does not build a native Windows executable.

## Check a release without publishing

Use the run ID and tag under investigation. These examples inspect the existing `v0.2.0` release.

```bash
gh run view 52627441386 --repo fakoli/anvil-state-rs \
  --json databaseId,headBranch,headSha,conclusion,createdAt,updatedAt,jobs

gh release view v0.2.0 --repo fakoli/anvil-state-rs \
  --json tagName,targetCommitish,publishedAt,url,isDraft,assets
```

1. Match the run head to the tagged commit and confirm that the release is public and out of draft.
2. Check the assets required by the release policy in effect for that tag. For `v0.2.0`, use the [historical asset list](#historical-releases). Download the assets into an empty directory, verify the checksums and check provenance for each file.
3. Record the observed outcome in [docs/release-reliability.json](release-reliability.json). For new versions, use only `github_releases` under `active_channels`. Mark the release complete only when all expected assets are verified. If access or network failures prevent verification, record `unknown`. If an asset is missing or verification fails, stop the rollout.
4. Preserve the existing release, tag and checksums. Never delete, overwrite, re-tag or backfill a published version. Keep [docs/release-runs.json](https://github.com/fakoli/anvil-state-rs/blob/main/docs/release-runs.json) intact as historical qualification evidence.

## Recover forward

Fix or revert the failing change through a reviewed PR. Choose a new version for a replacement release. Verify the workflow locally before requesting a hosted rehearsal.

```bash
python3 -m unittest discover -s tests -p 'release_*_test.py'
cargo test --locked -p anvil-cli --test packaging_tdd
```

After approval, rehearse the integrated revision with `workflow_dispatch` and `platforms: all`. Inspect the native tests, the `release-bundle` artifact, checksums and attestations. A rehearsal must leave publication skipped, even on a tag ref. Only a separately approved `v*` tag push can publish a GitHub Release.

## Historical releases

Both tags below shipped five native archives and `SHA256SUMS.txt`. Their asset lists include the Windows x86_64 ZIP alongside the four Linux and macOS archives. Preserve the original Windows measurements and two-channel release records. The recorded recovery actions describe the policy at the time. Do not retry their GHCR jobs.

- [`v0.1.0` run 49867724968](https://github.com/fakoli/anvil-state-rs/actions/runs/49867724968) published the native archives. The arm64 image digest differed across Docker versions before registry login. [PR #210](https://github.com/fakoli/anvil-state-rs/pull/210) corrected the digest check, isolated binary artifacts and retired PyPI wheels.
- [`v0.2.0` run 52627441386](https://github.com/fakoli/anvil-state-rs/actions/runs/52627441386) published the [native release](https://github.com/fakoli/anvil-state-rs/releases/tag/v0.2.0). GHCR denied the image push.

The [CI reliability report](ci-reliability.md) records the earlier offline rehearsal and its open platform checks. Offline tests cannot establish hosted publication.
