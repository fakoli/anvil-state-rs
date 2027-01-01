# PyPI `anvil-state` deprecation instructions (human-gated)

> **Human approval required:** Do not upload, yank, or delete any PyPI release automatically. Execute these steps only after explicit owner approval and after `https://anvilstate.com/` cutover and `>= 14` days of clean Rust operation with zero rollbacks.

## Preservation rule

- **Keep existing pinned wheels intact.** Do not delete or yank working historical `anvil-state` releases on PyPI. Existing pinned installations must remain reproducible.

## Optional final deprecation patch release

If the owner approves publishing a final deprecation notice release on PyPI:

1. In `fakoli/anvil` (prior to archiving the repository), update `pyproject.toml`:
   - Set classifier `"Development Status :: 7 - Inactive"`.
   - Update `project.urls` so `Homepage`, `Documentation`, and `Repository` point to `https://anvilstate.com/` and `https://github.com/fakoli/anvil-state-rs`.
2. Ensure the top of `README.md` (rendered as the PyPI long description) explains how to install the replacement.
   - On macOS and Linux, use [`install.sh`](https://raw.githubusercontent.com/fakoli/anvil-state-rs/main/install.sh) to install the native binary from [GitHub Releases](https://github.com/fakoli/anvil-state-rs/releases).
   - On Windows, use only a [Linux container built locally](https://github.com/fakoli/anvil-state-rs/blob/main/docs/container-deployment.md).
   - Documentation: `https://anvilstate.com/`
3. Build the wheel and sdist locally and inspect the rendered metadata (`PKG-INFO` / `METADATA`) before uploading.
4. Upload with owner credentials only after explicit approval of the built artifacts.
