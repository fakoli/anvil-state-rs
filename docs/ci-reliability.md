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
[baseline.json](../benchmarks/build_verification/baseline.json) and
[summary.json](../benchmarks/build_verification/summary.json) without calling
Git, Cargo, Docker, or the network. It reuses the timestamp, canonical JSON
fingerprinting, and test-inventory rules from
[benchmarks/build_verification/run.py](../benchmarks/build_verification/run.py).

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
