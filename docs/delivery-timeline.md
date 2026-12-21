# Delivery Timeline & Opt-In Delivery Report

Anvil State provides strictly read-only, bounded task timelines (`show --timeline` and MCP `get_task` with `timeline: true`) and an opt-in multi-task delivery report (`stats --timeline`) that combines authoritative native state with optional local harness observations.

## Quick queries

Inspect one task's bounded native timeline (with optional generation, claim, limit, and cursor filters):

```sh
anvil-rs show feature-x:T001 --timeline --limit 50
```

Generate a delivery report across selected qualified tasks, optionally joining a local JSONL observations file (see [delivery-observations.md](delivery-observations.md) for the `anvil.observations.v1` format):

```sh
anvil-rs stats --timeline feature-x:T001 --timeline feature-x:T002 --observations observations.jsonl
```

Default period statistics (`anvil-rs stats`, `--days`, `--since`, `--until`) remain unchanged when `--timeline` is omitted.

## Source authority and provenance

Every fact in a delivery report carries explicit provenance so external reports never overwrite native decisions:

- **Native (`native`)**: Derived solely from Anvil's hash-chained `events.jsonl` and v2 SQLite projection (`tasks`, `claims`, `check_results`, `task_landings`, `closing_reviews`, and `timeline_refs`). Only native review decisions grant acceptance, and only native proof records establish verified check reuse.
- **Reported (`reported`)**: Loaded from an explicit `--observations FILE` when requested. External observations remain untrusted, local, and optional: a reported `approved` review outcome never creates native acceptance, a late verdict for an old `head_sha` stays anchored to its original candidate, and a reported merge time is displayed separately from Anvil's native landing timestamp.
- **Opaque references**: `case_id`, `artifact_id`, `recovery_ref`, and `closing_disposition_ref` values are stored as safe opaque identifiers and are never opened on disk or fetched over the network.

## Coverage and explicit unknowns

Delivery reports avoid converting missing data into zeroes, dollar estimates, or causal speedup claims:

- **Elapsed window**: Runs from earliest native claim to last confirmed reconciliation. When any endpoint is absent or any selected task is unreconciled, the window is labeled `incomplete` and `accepted_tasks_per_elapsed_hour` is omitted.
- **Occupancy**: Uses half-open intervals `[start, end)` so adjacent intervals never overlap, reporting peak concurrent workers, union busy wall time, and worker-seconds separately.
- **Waits**: Separates `owner`, `dependency`, `conflict`, `slot`, and `runner` waits, reports overlapping intervals explicitly, and leaves open waits or reversed clocks without invented durations.
- **Deduplication and coverage**: Shared executions and token deltas deduplicate by `(source, stable_identity)` while preserving per-task links. Token totals always show worker coverage (`covered / total`) and remain unavailable (`null`) when zero workers reported usage.

## Bounded, side-effect-free reads

Timeline and delivery reads execute inside one consistent read-only SQLite snapshot (`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`) with head-parity verification:

- **Zero side effects**: Timeline reads never mutate `events.jsonl` or `state.db`, never renew leases, never consume `notices.jsonl`, never restart checks, and never start closing reviews. Stale, busy, unindexed, or damaged projections fail closed with a typed unavailable error and recovery hint.
- **Hard limits**:
  - `show --timeline` and MCP `get_task` (`timeline: true`): at most 200 items and 256 KiB per page, anchored to an immutable `(high_water_seq, history_id)` snapshot via opaque cursors.
  - `stats --timeline`: at most 32 selected tasks and 10,000 native timeline items per report.
  - `--observations FILE`: at most 8 MiB file size, 16 KiB per line, 32 distinct tasks, and 10,000 observations. Over-limit or malformed files fail closed without returning partial totals; missing optional files leave native reporting available with `unavailable_not_found`.

## Comparing three similar groups

To compare three comparable delivery groups (for example, three similar PRDs or three cohorts of 4–8 tasks) without conflating missing telemetry with performance changes:

1. **Fix comparable scopes**: Select three groups of similar task count, dependency depth, and verification contract size, keeping each selection within the 32-task report limit.
2. **Capture the same schema**: Emit local `anvil.observations.v1` JSONL files from the same harness stages (dispatch, review rounds, CI attempts, resource waits) for all three groups.
3. **Run identical local reports**: Run `anvil-rs --json stats --timeline ... --observations group-N.jsonl` for each group and verify `elapsed_window.status == "complete"` before comparing throughput.
4. **Check coverage before comparing**: Compare `source_coverage.tasks_with_observations`, `source_coverage.worker_token_coverage`, and `diagnostics` across all three groups first. Treat incomplete windows, open waits, or unequal token coverage as measurement gaps rather than performance differences.
5. **Inspect breakdown before totals**: Compare separated wait categories (`owner`, `dependency`, `conflict`, `slot`, `runner`), review failure vs. change-request counts, and native proof reuse ratios rather than drawing causal speedup conclusions from raw elapsed time alone.
