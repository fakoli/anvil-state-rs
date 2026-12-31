# Build and verification baseline

Run `python3 benchmarks/build_verification/run.py` from the repository root.
This checks the committed measurements offline and prints the recomputed report.
Add `--jobs` for each CI job's step times, waiting time and exclusions.
Use `--check FILE` to verify a copy. Run `python3 tests/build_baseline_test.py`
for the offline regression suite.

The Daily Use baseline ID is the `baseline_id` in `baseline.json`. It pins the
exact source records with SHA-256 over UTF-8 JSON of `evidence` using Python
`json.dumps(sort_keys=True, separators=(",", ":"), allow_nan=False)`. The
checker compares the ID with an independent constant in `run.py` and rebuilds
the summary. A different observation set needs its own review and ID. The
digest detects edits but cannot authenticate the original measurements.
Before any pilot, separately record the baseline **file** digest, model,
environment and cache preparation and obtain the required approvals.

Offline replay uses the original CI workflow stored in `t001-ci.txt`. This is
the exact `.github/workflows/ci.yml` blob from the baseline commit `ac5c93d`.
The cache and runner checks verify its pinned SHA-256 before reading the jobs.
A fresh runner trial checks the current checkout against the same pin before
downloading any tools.

## Local Cargo measurements

To collect fresh samples, use a full repository clone on Linux with Python 3.12+,
the pinned toolchain and dependencies already cached. Run

```sh
python3 benchmarks/build_verification/run.py --collect target/build-baseline
```

Choose a new private directory on local storage for each invocation. The command
retains raw logs, Cargo timing HTML and `local.json` there, including failures.
Keep them local. The reports can contain absolute paths. A failed build stops
the sequence and yields no complete summary. A fresh run leaves the reviewed
baseline untouched.

The control uses a Linux x86-64 runner with 36 logical CPUs, Rust and Cargo
1.98.1, 16 Cargo jobs and the dev profile. The collector extracts Git commit
`ac5c93d8c0fc02972d1fd643b3a11e618f3ab7a0` into a disposable directory.
Every repetition starts with the original source and its own empty
`CARGO_TARGET_DIR`. The offline dependency registry and OS page cache can stay
warm. The pinned command is `cargo build --locked --offline --timings -p anvil-cli -j 16`.
It measures the CLI build only and runs zero tests.

| Order within each of five repetitions | Target and source | Median wall time | Range |
| --- | --- | ---: | ---: |
| Cold | Empty target, original CLI | 24.746 s | 24.142–25.188 s |
| Warm | Same target, unchanged input | 0.139 s | 0.135–0.148 s |
| Incremental | Same target, one help text edit | 1.366 s | 1.324–1.389 s |

The edit replaces `Clean-slate` with `Incremental` once in the CLI's
`about` literal. Settings record source hashes before and after the edit,
lockfile hashes and versions. Each sample ID names a repetition and state,
and references `<id>.html` by digest. Unit identity hashes cover the sorted
multiset of name, version, target and features from Cargo's `UNIT_DATA`.
This workload rebuilt 327, 0 and 1 units respectively. Monotonic elapsed
milliseconds measure the Cargo process including startup and linking.
The nested Cargo times use rounded unit spans. Elapsed spans first start to
last finish, busy counts the union, and work sums all durations including
concurrent units. No separate linker time is inferred.

## GitHub Actions observations

These are the three Rust jobs from the seven most recent CI runs through
[the pinned main push](https://github.com/fakoli/anvil-state-rs/actions/runs/49788157698).
Only attempt 1 contributes to timings. Count later job retries separately
by ID. A retry cannot replace an original failure. Attempt 2 of run
49751847084 includes one rerun (Linux job 153280934595) and carries
forward older results. Count only jobs executed during the new attempt.
All 21 observations have the same workflow and Cargo.lock blobs and
rustc 1.100.1. Group within platform, runner label and successful test
inventory. The commits and cache hits vary, so these historical timings
cannot establish a speedup or qualify a candidate.

| Platform | Successful jobs | Median | Cache hits in those jobs | Test result lines per successful job |
| --- | ---: | ---: | ---: | ---: |
| Linux | 5 | 468 s | 5 | 952 |
| macOS | 6 | 567.5 s | 6 | 949 |
| Windows | 5 | 1649 s | 2 | 891 |

The Windows hit median is 1059.5 s from just two observations.
Four failed jobs and one cancellation remain in `excluded` and runner time.
A successful job can belong to a failed workflow. `through_last_rust_job_ms`
measures run creation to last observed Rust job completion, including waits.
`runner_ms` sums the three job durations, even when concurrent. Neither
metric includes the other CI jobs. Runner minutes are elapsed usage before
billing multipliers. `queue_ms` measures job creation to job start. Cache
hit rates use successful jobs with a known cache state. Transfer sums
include completed transfers even for unsuccessful jobs.
Step timings can combine compilation and execution. Missing phases or
overlapping steps on a reported success invalidate the baseline.

To audit the evidence against GitHub while logs remain available, use
`repos/fakoli/anvil-state-rs` as the REST API root.

1. For each `run_id`, inspect `actions/runs/{run_id}/attempts/1/jobs` and
   `actions/jobs/{job_id}/logs`. Preserve the job and step clocks and
   conclusions, job creation as `queued_at`, original run creation as
   `run_created_at`, retry IDs from subsequent attempts, first runner label,
   event and head SHA. The checked-out `sha` comes from checkout's
   `git log -1 --format=%H`. Resolve Git blob IDs from the contents API at
   that commit for `.github/workflows/ci.yml` and `Cargo.lock`.
2. Read the rustc version, cache restore success or explicit miss and
   byte count from the completed Received or Sent progress line. Zero
   means no completed transfer was observed in that direction.
3. Strip ANSI colors, CRs, timestamp prefixes and surrounding whitespace.
   Normalize backslashes to slashes. Capture test names with
   `test (.+?) \.\.\. (?:ok|FAILED|ignored.*)` matching the entire line.
   Prefix each name with `debug:`, switching to `release:` after Cargo's
   release profile completion message. Sort with duplicates and ignored
   cases intact, join with LF without a trailing newline, and hash UTF-8
   bytes with SHA-256. Interleaved output can obscure test binary names.
   This inventory checks comparable line sets. Runner parity still requires
   the separate per-binary, per-profile verification in T004.
