# Windows Cutover Failure Inventory

Baseline diagnostic run on `windows-latest` (`x86_64-pc-windows-msvc`):

- **Workflow run:** [`49665573175`](https://github.com/fakoli/anvil-state-rs/actions/runs/49665573175/job/152975780535)
- **Diagnostic commit:** `1d0897e`
- **Scope:** Bounded per-crate `cargo clippy` and `cargo test` (`timeout 120` per crate/target) across the workspace prior to Windows hardening.

## Group A — `v0.5-cutover:T103` (Core Timeout Cleanup & `anvil-core` Windows Parity)

Addressed in `v0.5-cutover:T103` and gated fail-closed by the `windows-t103` CI job on `windows-latest`:

| Surface | Diagnostic Result | Root Cause | Resolution (`T103`) |
| --- | --- | --- | --- |
| `crates/anvil-core/src/verify.rs` | No Job Object isolation; bare `"taskkill"` fallback | Orphaned grandchildren survive if direct shell child exits early; bare `taskkill` relies on `PATH` | Wrap Windows spawns in `process-wrap` (`JobObject` + `KillOnDrop`, zero `unsafe`) + hardened `%SystemRoot%\System32\taskkill.exe` fallback |
| `crates/anvil-core/src/fs_safe.rs:11` | `cargo clippy -p anvil-core --all-targets -- -D warnings` failed (`unused_mut`) | `let mut builder = DirBuilder::new();` only mutates under `#[cfg(unix)]` | Split `#[cfg(unix)]` / `#[cfg(not(unix))]` cleanly in `create_private_dir` |
| `crates/anvil-core/tests/config_security_tdd.rs:115` | Failed (`Cargo.lock` check) | Windows git checkout uses `\r\n` line endings in `Cargo.lock` | Normalize `\r\n` to `\n` before asserting `serde-saphyr` 3.x pin |
| `crates/anvil-core/src/config.rs` (`read_config_text`) | `config_security_tdd.rs:507` failed (`ConfigError::Io` / `PermissionDenied`) | Windows `File::open` on a directory fails with `ERROR_ACCESS_DENIED` before post-open `is_file()` | Check `!meta.is_file()` before `open` on Windows so directories return `ConfigError::NotRegularFile` |
| `crates/anvil-core/src/config.rs` (`is_tracked_in_work_tree`) | `config_security_tdd.rs:868` failed (`TrackedConfigForbiddenKeys` on untracked file) | `fs::canonicalize` produces `\\?\C:\...` verbatim prefix rejected by `git --git-dir=... --work-tree=...` | Strip Windows `\\?\` / `\\?\UNC\` verbatim prefix before invoking `git` |
| `crates/anvil-core/tests/core_tdd.rs` & `crates/anvil-cli/tests/verify_env_scrub_tdd.rs` | `verify_env_scrub_tdd` ran `0 passed; 0 failed` (`#[cfg(unix)]`); Windows timeout cleanup had no live grandchild test | Unix-only test gating | Add live Windows Job Object child/grandchild & orphan timeout tests plus Windows `submit` env-scrub + timeout tests |

## Group B — Follow-Up Tasks (`T105`, `T106`, `T104`)

Retained for the dedicated follow-up tasks in `PRD-v0.5-cutover` (rev 2):

### Already Passing in Diagnostic Run

- `anvil-protocol`: `16 passed; 0 failed`
- `anvil-cli --test large_log_tdd`: `1 passed; 0 failed`

### `T105` — Windows Verbatim Path & CRLF Portability (`anvil-git`, `anvil-mcp`, `anvil-cli`)

- `anvil-git`: `32 passed; 25 failed` — `fs::canonicalize` `\\?\C:\...` verbatim paths passed to `git worktree add` and git porcelain commands.
- `anvil-mcp`: `36 passed; 5 failed` — same `\\?\` worktree path failure propagated through `anvil-git`.
- `anvil-cli --test cli_tdd`: `71 passed; 19 failed` — `\\?\` worktree path failures plus CRLF `dirty_shared_tree` check.
- `anvil-cli --test packaging_tdd`: `23 passed; 2 failed` — CRLF handling in `.replacen("\n", ...)` assertions.

### `T106` — Windows Store, Server, Doctor & Shell-Script Test Portability

- `anvil-store`: `64 passed; 1 failed` (`write_batch_or_truncate_rolls_back_partial_uncommitted_lines`) + `rc=124` (120s timeout hang).
- `anvil-server`: `rc=124` (120s timeout hang).
- `anvil-actions`: `100 passed; 24 failed` — POSIX `sh` / executable-bit test assumptions.
- `anvil-cli --bin anvil-rs`: `11 passed; 1 failed` (`doctor::wal_mount_tests` assumes Linux mountinfo).
- `anvil-cli --test doctor_tdd`: `6 passed; 1 failed` — `doctor.rs` WAL mount inspection.
- `anvil-cli --test serve_cli_tdd`: `13 passed; 8 failed` (`doctor.rs` WAL mount refused on Windows) + `rc=124` (120s timeout hang).
- `anvil-cli --test install_tdd`: compile error `E0425` at lines `2585` and `2768` calling `#[cfg(unix)] write_stub`.
- `anvil-cli --test hooks_tdd`: `13 passed; 7 failed` — POSIX shell / path assumptions.
- `anvil-cli --test mcp_cli_tdd`: `9 passed; 6 failed` — POSIX shell / path assumptions.
- `anvil-cli --test no_silence_tdd`: `1 passed; 4 failed` — POSIX shell / path assumptions.

### `T104` — Full Windows Workspace CI & Release Matrix Qualification

- Promote full-workspace `windows-latest` Clippy + test suite to a required CI gate once `T105` and `T106` land, and record verified Windows release artifacts before `T005`.
