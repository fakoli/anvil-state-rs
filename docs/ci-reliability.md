# CI reliability diagnostics and retry accounting

This guide defines how `anvil-state-rs` records first-attempt CI failures,
accounts for retries and carried job results, classifies failure phases, and
evaluates clean review windows offline.

## Quick start (offline)

Run the default report from the repository root with Python 3.12+:

```sh
python3 scripts/ci_reliability.py --format summary
python3 scripts/ci_reliability.py
python3 -m unittest discover -s tests -p ci_reliability_test.py -v
```

The command reads the checked-in, hash-verified metadata in
`benchmarks/build_verification/baseline.json` and
`benchmarks/build_verification/summary.json` without calling
Git, Cargo, Docker, or the network. It reuses the timestamp, canonical JSON
fingerprinting, and test-inventory rules from
`benchmarks/build_verification/run.py`.

## Original failed examples

All six original first-attempt failures and cancellations in the checked-in
baseline and restored-control metadata remain preserved in `original_failures`:

| Run ID | Attempt | Job ID | OS | Head (short) | Outcome | Critical phase | Failing step | Retries |
| --- | ---: | ---: | --- | --- | --- | --- | --- | --- |
| `49751847084` | 1 | `153264920311` | `linux` | `16f9863c` | `failure` | `command` | Verify release SLOs | `153280934595` |
| `49758913284` | 1 | `153288639175` | `windows` | `6fddc063` | `failure` | `command` | Run workspace tests (debug) | — |
| `49774459985` | 1 | `153341290517` | `linux` | `a91ea4f6` | `failure` | `command` | Verify release SLOs | — |
| `49782965474` | 1 | `153370673368` | `windows` | `36a8e08d` | `cancelled` | `command` | Run workspace tests (debug) | — |
| `49788157698` | 1 | `153388531046` | `macos` | `ac5c93d8` | `failure` | `command` | Verify release SLOs (macOS) | — |
| `50526133769` | 1 | `155902081523` | `macos` | `5dd37c6b` | `failure` | `command` | Run workspace tests (debug) | `155910523388` (attempt 2, `success`) |

In run `50526133769` (`rollback.main`), attempt 1 failed
`server_tdd_sse_busy_repo_preserves_last_sample_and_recovers_by_polling` on
macOS with 941 test result lines (incomplete relative to the 949-line macOS
reference inventory). Attempt 2 reran `macos-test` as job `155910523388` and
passed with all 949 lines. Both the failing first attempt and the exact retry
are retained; the passing retry never replaces attempt 1.

## Failure phase taxonomy (R004)

Every non-passing job is classified into one of five distinct phases based on
its execution timestamps and first non-success, non-skipped step:

- **`scheduling`**: Runner acquisition or queueing failure (`startup_failure`,
  missing `started_at`, empty steps, or queue/provisioning cancellation).
- **`setup`**: Environment preparation failures (`Set up job`, `Checkout
  repository`, toolchain or Node installation, dependency install, or cache
  restore).
- **`launch`**: Service, daemon, or test-fixture startup failures (bind, spawn,
  or readiness wait before the test assertion runs).
- **`command`**: Build, lint, policy, proof, workspace test, SLO, audit, or
  container smoke command failures.
- **`cleanup`**: Teardown failures (`Post ...`, `Complete job`, or lingering
  container checks) when all preceding steps succeeded.

Skipped post-job steps after an earlier failure never overwrite the critical
phase of the step that actually failed.

## Carried results and retry accounting

When GitHub Actions reruns only failed jobs on attempt 2+, it assigns fresh job
IDs to passing jobs carried forward from attempt 1. `scripts/ci_reliability.py`
detects carried jobs (via explicit flag, matching `log_sha256`, matching
`(started_at, completed_at)`, or `started_at < attempt_created_at` for the same
`(run_id, job_name, os)`):

- A carried job's runner cost is counted **once** (`counted_elapsed_ms = 0` on
  the carried entry, linked via `carried_from_job_id`).
- A real retry retains both the failing first attempt and the exact retry job
  (`retry_of_job_id` / `retry_job_ids`) and counts the cost of each executed
  attempt separately.
- Non-carried retries whose `started_at` precedes the previous attempt's
  `completed_at` fail closed with an error.
- Timings are grouped strictly by `(head_sha, os)` and never pooled across
  different revisions or across rerun attempts.

## Clean review window gate

The proposed review window for an intermittent failure is **five consecutive
clean first-attempt executions on the affected OS at one head plus the ordinary
CI job**. Run a window check offline with:

```sh
python3 scripts/ci_reliability.py \
  --input path/to/window.json \
  --window-head <40-char-sha> \
  --window-os macos \
  --require-test server_tdd_sse_busy_repo_preserves_last_sample_and_recovers_by_polling
```

A window is disqualified (`"status": "not_clean"`) whenever any observation is:

- `cancelled` or `skipped` (including a skipped required test),
- `empty` (zero tests executed or empty observation list),
- from `other_revision` or `other_os` (excluded from the window count),
- `missing_affected_test` (required test or reference inventory missing),
- `shorter_than_window` (fewer than five eligible consecutive first attempts),
- `missing_ordinary_ci` (no clean first-attempt ordinary CI job on that head and OS), or
- `first_attempt_failure` (a passing retry never replaces a failed first attempt).

Even when a window reports `"status": "clean"`, `proves_fix` is always `false`:
a clean window alone cannot prove a defect fixed. Record whether the regression
was reproduced before the fix (`reproduced_before_fix`) or remains an
`unresolved_observation`.

## Test inventory extraction and log privacy

To compute the T001 test inventory count and SHA-256 from a local private log
without printing or committing raw log lines:

```sh
python3 scripts/ci_reliability.py --parse-log /path/to/private-job.log
```

Keep raw logs private and out of Git. Diagnostic summaries scrub personal home
paths, tailnet hostnames (replaced with `example.test`), GitHub tokens, and
non-IP loopback hostnames (replaced with `127.0.0.1`).

## Event-stream startup `503` diagnosis (T008)

### Observed macOS failures

Parallel `cargo test` runs on 3-core `macos-15` runners intermittently failed
the very first `GET /api/v2/events` open with `HTTP 503 Service Unavailable`
before any test-controlled lock or overload condition existed:

- `server_tdd_sse_busy_repo_preserves_last_sample_and_recovers_by_polling`
  failed at `crates/anvil-server/tests/server_tdd.rs:251` (`expected HTTP 200
  for SSE, got "HTTP/1.1 503 Service Unavailable\r\n"`) in runs `50526133769`
  (job `155902081523`), `50700941181`, and `50719192662` (job `156507258933`).
- `refuses_symlinked_settings_file_cross_origin_get_and_sse_saturation` failed
  at `crates/anvil-server/tests/server_api_tdd.rs:2568` (`left: 503, right:
  200`) on an in-process `router.oneshot(get_req("/api/v2/events"))` call in
  run `50657487216` (job `156312588132`).

Because the `server_api_tdd` failure occurred on the very first in-process
`oneshot` request (no TCP bind/accept race, `max_sse_connections = 1` unused,
and `ReadOnlyPool` untouched by `/api/v2/events`), the `503` was definitively
`frontier_busy` from `build_sse_response` -> `scan_for_stream` ->
`committed_revision` -> `File::try_lock_shared()` returning `WouldBlock`.

### Root cause and pre-fix reproduction

On Unix, `flock(2)` locks belong to the kernel **open file description**, not
to an individual file descriptor. `SidecarLockGuard` (`state.lock`),
`ClaimPreparation` (`claim-*.lock`), and `ServeCatalogLockGuard`
(`.<catalog>.lock`) acquired exclusive `flock(LOCK_EX)` locks and relied solely
on `close(fd)` during `Drop` without calling `File::unlock()`.

Whenever another thread in the same process spawned a child subprocess with
`Command::process_group(0)` (for example `anvil-server`'s `run_git_bounded` in
`/inspection` and `/merge-check`, `anvil-git`, or parallel tests calling `git`),
`fork()` duplicated the open `state.lock` file description into the child until
`execve()` closed `O_CLOEXEC` descriptors. Dropping `SidecarLockGuard` before
the child completed `execve()` left `flock(LOCK_EX)` held, causing an immediate
nonblocking `committed_revision` probe on `/api/v2/events` to fail with
`WouldBlock` and return `503 frontier_busy`.

Two pre-fix regressions reproduced the failure deterministically before the
fix:

1. `store::batch_unit_tests::sidecar_lock_drop_unlocks_even_when_open_file_description_is_duplicated`
   failed with `WouldBlock` when a `try_clone()` duplicate outlived
   `SidecarLockGuard::drop`.
2. `server_tdd_sse_startup_does_not_503_under_concurrent_subprocess_forks`
   failed on iteration 1 in 0.03 s with `503 Service Unavailable`
   (`{"ok":false,"error":{"code":"frontier_busy","message":"Repository is changing. Retry shortly."}}`).

### Fix and preserved guarantees

- Added explicit `Drop` implementations calling `File::unlock()` on
  `SidecarLockGuard`, `ClaimPreparation`, and `ServeCatalogLockGuard`, matching
  the existing fork-safe explicit `unlock()` in `committed_revision`.
- Preserved the 250 ms `ReadOnlyPool` acquisition bound, `too_many_connections`
  and `frontier_busy` `503` + `Retry-After` responses on genuine overload or
  active writers, and zero blind connection retries in `connect_sse`.
- Extended `server_tdd` and `read_pool` unit tests to verify that a busy or
  exhausted repository keeps its `503` observable while a stream or read on an
  unrelated repository succeeds immediately.
- Native `macos-15` CI first-attempt result recorded on commit
  `6d9dadeab32fb3708bff1c6ef77b4456c008c45f` (run `50722467739`, job
  `156517643936`, `macOS Workspace Test Suite` = `success`): both previously
  failing tests (`server_tdd_sse_busy_repo_preserves_last_sample_and_recovers_by_polling`
  and `refuses_symlinked_settings_file_cross_origin_get_and_sse_saturation`),
  all 8 `server_tdd_sse_*` tests (including
  `server_tdd_sse_startup_does_not_503_under_concurrent_subprocess_forks`), and
  `sidecar_lock_drop_unlocks_even_when_open_file_description_is_duplicated`
  passed on attempt 1. A single clean run does not yet complete a 5-run review
  window.

## Latency & Large-Log Diagnostics (T005)

### Running the locked Linux release SLO gate

Run the exact Linux release SLO step from `.github/workflows/ci.yml` locally
with identical Cargo build settings (`CARGO_PROFILE_RELEASE_LTO=false`,
`CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16`) and all nine serial `--exact
--test-threads=1 --nocapture` selectors:

```sh
python3 scripts/ci_reliability.py --linux-release
```

The runner parses interleaved `--nocapture` output and fails closed if any of
the nine selected tests is missing (`missing_tests != []`), fails, or breaches a
latency budget.

### Setup separation and contractual thresholds

- **`crates/anvil-cli/tests/mcp_cli_tdd.rs`**: Pre-creates all 61 linked
  worktree checkouts during the timed `setup` phase before spawning the warm
  `anvil-rs mcp` stdio process (`launch`), preventing interleaved
  `git worktree add` filesystem contention from distorting contractual MCP
  round-trip measurements. Preserves all contractual limits (`60` measured
  rounds + `1` warmup, nearest-rank p95, debug combined p95 `< 25 ms`, release
  combined and per-operation p95 `< 20 ms`, per-operation median `< 20 ms`) and
  adds a deterministic over-budget control
  (`latency_over_budget_control_identifies_phase_and_retains_sample`).
- **`crates/anvil-cli/tests/large_log_tdd.rs`**: Separates `setup_seed_ms`
  (seeding `>= 50,000` genuine events through public `Store` APIs) from the
  contractual `status`, `next`, and `claim` CLI measurements (`< 250 ms` each),
  emits `LARGE_LOG_DIAGNOSTIC_JSON`, and adds a deterministic over-budget
  control (`large_log_over_budget_control_identifies_phase_and_retains_sample`).
- Linux enforces all nine release checks serially. macOS runs seven. The
  large-log CLI claim and warm MCP round-trip limits are calibrated for
  Linux writes and fsync.

### Recorded first-attempt measurements (Linux)

| Check | Mode | Setup / Launch | Measured contractual result | Budget | Outcome |
| --- | --- | --- | --- | --- | --- |
| `mcp_cli_tdd` (`mcp_stdio_warm_round_trip_latency_stays_under_20ms_p95`) | Isolated debug | `setup=403.48 ms`, `launch=4.89 ms` | `combined_p95=20.08 ms` (`status=17.56`, `claim=20.15`, `get_task=8.02`, `submit=24.35`) | `< 25.0 ms` | Pass |
| `mcp_cli_tdd` (`mcp_stdio_warm_round_trip_latency_stays_under_20ms_p95`) | Locked `--linux-release` | `setup=340.51 ms`, `launch=1.91 ms` | `combined_p95=7.47 ms` (`status=7.44`, `claim=6.74`, `get_task=1.69`, `submit=8.33`) | `< 20.0 ms` | Pass |
| `large_log_tdd` (`50,881` events) | Normal debug suite | `setup_seed=8281.37 ms` | `status=69.07 ms`, `next=20.58 ms`, `claim=245.90 ms` | `< 250 ms` | Pass |
| `large_log_tdd` (`50,881` events) | Locked `--linux-release` | `setup_seed=1807.58 ms` | `status=20.42 ms`, `next=8.79 ms`, `claim=149.54 ms` | `< 250 ms` | Pass |
| All 9 Linux release SLO selectors | Locked `--linux-release` | `9/9` executed | `0` missing, `0` failed, `7445 ms` warm total | All 9 gates | Pass |

**Remaining variation note**: Unoptimized debug `large_log_tdd` `claim` runs
close to the 250 ms ceiling (`245.90 ms` debug vs. `149.54 ms` release) due to
unoptimized `gix` + SQLite worktree/claim work in debug builds; CI continues to
enforce this gate under `--release --test-threads=1` and skip it in debug.
Shared-runner disk I/O jitter on hosted runners remains an observed external
variable; any breach retains its exact `phase=command:<op>` and sample values
in the failure report.

## Integrated Rehearsal Status (T010)

On integrated revision `9f8395783df5acd707728af01460418a4e7240f1`, the offline
combined rehearsal matches the pinned baseline CI inventory verbatim
(`34` executed jobs, `0` carried, `27` first-attempt passes, `5` first-attempt
failures, `1` cancellation, `2` retries, `6` preserved original failures,
`374.717` counted runner minutes) and keeps every unresolved platform gap
explicit in [release-reliability.json](release-reliability.json):

| Platform | Evidence kind | Named native tests passed | Remaining explicit gap |
| --- | --- | ---: | --- |
| `linux` | Local native + CI | `9` (all 9 locked release SLO selectors) | 5-run hosted review window on `9f839578` still open; shared-runner I/O jitter remains external. |
| `macos` | Hosted native CI (`50722467739` / `156517643936`) | `8` (`server_tdd_sse_*` + `server_api_tdd`) | 4 more consecutive clean first-attempt `macos-15` runs needed for a full 5-run review window. |
| `windows` | Hosted native CI partial (`50722467739` / `156517644121`) | `40` (`33` `anvil-server --lib` + `7` `server_tdd_sse_*`) | `--nocapture` JSON captures still pending in `docs/windows-sse-evidence.json` (Issue #97) and `docs/windows-process-evidence.json` (T006); `qualifies_windows` remains `false`. |

The historical rehearsal recorded `published: false` for both `github_releases`
and `ghcr`. See [release recovery](release-recovery.md) for the current
native release checks and rollback procedure.

## Local Windows validation

Use Docker Desktop with [the Linux container client](container-deployment.md#linux-container-client-on-windows).
Check the Hub connection from the container, then run the local stdio MCP
client against the same checkout. Keep Git worktrees on Linux volumes.

### Historical native Windows results

Before native Windows builds retired, the [Windows job for PR #249](https://github.com/fakoli/anvil-state-rs/actions/runs/53073763019/job/164347108806)
passed 20 scanner tests and seven loopback tests on `e757e4993b`.
The [ten recorded scenarios](windows-sse-evidence.json) meet the limits in
[#97](https://github.com/fakoli/anvil-state-rs/issues/97). Ordinary checkpoints
produced no extra refreshes. When the last writer closed and either the database
or the committed WAL exceeded 64 MiB, each case produced one extra refresh.
Repeated polls added none and the next genuine write reached the client.

These measurements apply to that native revision. Windows deployments now
use the Linux container, which exercises Linux SQLite behavior.
