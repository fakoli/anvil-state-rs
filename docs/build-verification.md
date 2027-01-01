# Build and verification decisions

This report covers the original six CI jobs. For current platforms, see
[installation](installation.md) and [local validation](ci-reliability.md).
In the original trials, Windows partitions
finished earlier but used more runner time. Local compiler caching missed the
10% threshold once cache management was included. No candidate has a matched
comparison through the last required CI result at equal or lower runner cost.

## Reproduce the report

From the repository root with Python 3.11 or later, run

```sh
python3 benchmarks/build_verification/report.py
python3 tests/build_report_test.py
```

The first command verifies the seven frozen inputs and the restored control,
recomputes [summary.json](../benchmarks/build_verification/summary.json) and
prints it. Both commands work offline without Git, Cargo, Docker or a model.
The tests include synthetic failures and boundary cases. They contribute no
measurements. The SHA-256 values cover parsed JSON serialized with sorted keys
and compact separators, encoded as UTF-8. They detect changed records. Audit
the original source logs separately while available.

Each key under `trials` or `accounting` names its input JSON file in
[build_verification](../benchmarks/build_verification/). Use its `evidence`
for source commits, configuration, ordered samples and log or run references.
`paired_ms` is candidate minus control in eligible pair order. Negative is a
win. The report preserves ranges, exclusions, retries and observed costs.
Local minutes measure elapsed work on one machine. Hosted minutes sum job
intervals before billing multipliers. Queue time contributes to elapsed time
only. Totals across attempts cannot establish a median cost for either arm.

## How to read the decisions

R006 requires identical checks and isolation, verified fallback, at least five
valid alternating pairs, at least 10% lower median time, wins in at least 80%
of pairs, no increase in total median runner time and at most 5% regression in
any other affected median. Compare unrounded medians. Keep failures and their
costs visible and exclude failed or incomplete pairs from wins. Missing or
changed inventories, a lost planted failure or invalid rollback proof fail
verification. A measured miss rejects that comparison. Missing coverage makes
the wider decision inconclusive. Both outcomes retain the control.

| Trial | Control and candidate | Observed result | Decision |
| --- | --- | --- | --- |
| [T003](../benchmarks/build_verification/compiler_cache.json) | Plain Cargo vs sccache 0.21.0 in fresh Linux targets | 21.240 → 19.333 s, 5/5 wins, 8.98% faster | Reject |
| [T004](../benchmarks/build_verification/test_runner.json) | Cargo vs nextest 0.9.154 plus Cargo doctests | Warm debug Linux 82.628 → 16.318 s and Windows 550.234 → 470.871 s, both 5/5 wins. No eligible macOS pairs | Inconclusive |
| [T005](../benchmarks/build_verification/ci_cache.json) | Read-only dependency restore vs bypass | Only Linux warm passed both speed thresholds, 42 → 18 s, 4/5 wins | Inconclusive |
| [T006](../benchmarks/build_verification/windows.json) | One Windows nextest consumer vs two using the same archive | Last result 643 → 404 s, 5/5 wins. Runner time 640 → 690 s | Reject |
| [T007](../benchmarks/build_verification/container.json) | Ordinary Docker layers vs locked BuildKit registry and target mounts | Through smoke, source edits saved 32.89% and embedded asset edits 32.70%, both 5/5 wins | Inconclusive |

**Interacting changes remain inconclusive.** T006 holds nextest fixed on both
sides. It cannot qualify switching from stock Cargo to partitioned nextest.
No matched combined run covers compiler caching with runner changes, CI
cache policy with runner or partition changes, or any combination across the
workflow. Do not add individual savings. A combined rerun against the original
control and separate delivery review are required before adopting changes.

## Targets and limits

[T001](../benchmarks/build_verification/README.md) uses historical Rust jobs
across commits. Successful cache-hit medians exceeded the Linux 300 s target
by 168 s (5 jobs), macOS 420 s by 147.5 s (6 jobs) and Windows 600 s by
459.5 s (2 jobs). These observations cover three jobs. The local CLI build
ran zero tests. Neither establishes a paired workflow improvement.

[T002](../benchmarks/build_verification/worktrees.json) measured five isolated
worktrees. A fresh focused repeat took 3.546 s at the median. A 40% reduction
would require 2.1276 s or less on the same workload. No paired candidate
measured that repeat. The 44 ms proof lookup ran zero tests. The first
focused check took 21.407 s. All five full workspace attempts failed on the
historical source. [PR #194](https://github.com/fakoli/anvil-state-rs/pull/194)
separately changed the combined debug MCP p95 budget. It earns no trial
credit and clears no failures. CI deferred that case from debug and kept
the Linux release limit below 20 ms.

- **T003** timed 14 CLI tests with incremental compilation enabled in both
  arms. Cargo alone went from 21.162 to 18.709 s. The decision includes
  validation, server lifecycle and evidence collection. The warm hit rate was
  95.78% with zero remote transfer. One cold preflight failed. Both arms caught
  the planted fault. The trial cost 5.1339 local minutes. Disable the wrapper
  and use a clean target, as in the corrupt-artifact fallback.
- **T004** timed only warm debug execution. Cargo still ran the proof and
  serial gates separately. Linux used 21.521 local minutes, Windows 188.483
  hosted minutes and macOS 79.067 hosted minutes including failed attempts.
  All four macOS attempts failed or stopped early. Keep the original Cargo
  commands, skips and isolated checks on each platform.
- **T005** timed nine Rust IDs tests or npm installation and three script
  tests. Warm bypass won 3/5 on each remaining platform or workload. Every
  cold comparison missed the median target. Job costs include both arms,
  with zero trial saves. Historical saves and the separate uncached fallback
  cannot establish paired workflow cost. Remove the temporary trial jobs
  and retain the original cache actions.
- **T006** measured five pairs after one common build. Each wave includes
  queue, setup, archive transfer and teardown. The 339,689,747-byte artifact
  was downloaded once per worker. Adding the common build once per arm
  projects 2,000 → 1,761 s elapsed and 1,994 → 2,044 s runner time. The first
  attempt failed and cost 33 of 169.333 total hosted minutes. The trial
  favored the original single Windows Cargo job.
- **T007** measured local Linux amd64 builds and smoke checks. Cold, warm
  and lockfile changes missed the speed threshold. Warm control startup p95
  exceeded 250 ms on pair 1. Both arms were excluded and repeated. Cold
  priming for that retry gives six cold pairs. Local costs were 79.4087 min
  for paired tests, 5.8672 min for native qualification and 120.750 s for
  the stock rebuild. Keep the original pinned Dockerfile as in that rollback.
  Arm64 and full hosted cost remain unmeasured. Release gates still apply.

## Restored control

[PR #198 control](https://github.com/fakoli/anvil-state-rs/actions/runs/50523087027)
passed all six original jobs in one attempt. From creation through the last
result it took **27 min 20 s** and consumed **49.8 runner minutes**. This is
one rollback observation with ordinary cache restores. It supplies no paired
performance estimate. The PR head was `8ffd77e`. All six jobs checked out
`bf8cb11`, whose Git tree `c3b2ecd` matches main at `5dd37c6`.

[The main push](https://github.com/fakoli/anvil-state-rs/actions/runs/50526133769)
used 43.083 runner minutes on attempt 1. The macOS debug workspace failed
`server_tdd_sse_busy_repo_preserves_last_sample_and_recovers_by_polling`
with HTTP 503 instead of 200. Its 941 result lines are incomplete. Only macOS reran.
It passed with all 949 expected lines and used another 8.3 runner minutes.
GitHub assigned fresh job IDs to five carried results. Their start times
precede retry creation and their raw log digests match attempt 1. They
count once. No elapsed comparison combines attempts.

The unchanged workflow ran formatting, policy, packaging metadata, Clippy,
proof, workspace and isolated tests on their original platforms. The Rust
result sets matched T001 on Linux (952 lines), macOS (949) and Windows
(891). These counts include duplicates and ignored results. They complement
the per-binary parity checks in T004. Web passed 83 Vitest, 3 script and 17
Playwright tests plus generated-file and embedded asset checks. The audit,
16 container unit tests, smoke and cleanup passed. No release, publication
or deployment was performed.

To audit the two records in `rollback`, use the public GitHub Actions run,
the jobs for each numbered attempt and each job's raw log. Match only jobs
executed in that attempt. Check the head and the SHA printed by checkout's
`git log -1 --format=%H`. Resolve that commit's tree, workflow, lockfile and
Dockerfile blobs. Retain the ordered workflow step conclusions, omitting
Actions setup, post and completion bookkeeping. Only the failure-only web
upload skips on success. Match the log byte digest before stripping timestamps
and ANSI colors. Use T001's [result-line rule](../benchmarks/build_verification/README.md#github-actions-observations)
for Rust. For web and container checks read the suite totals and smoke
outcome. Transfer arrays contain completed log byte counts in order. Empty
means no completed transfer was observed. Keep raw logs private.
