# Anvil With/Without Comparison (`v0.6-daily-use`)

This directory defines the controlled before/after benchmark that measures whether working **with Anvil** (work packet + `skills/anvil/SKILL.md` guide) improves or slows down coding-agent outcomes compared to working **without Anvil** (plain-text goal and acceptance criteria) on real merged tasks from this repository.

## Full T001 comparison · 20 December 2026 UTC

The [full report](../../docs/does-it-help.md) explains the 48 fresh subscription
sessions, exclusions, limitations and R002 decision. The packet arm passed
15/24 and the plain arm passed 14/24. The [full results](results.json) and
[original pilot](pilot.json) are separate artifacts.

Replay the published comparison offline with zero new calls.

```bash
python3 benchmarks/with_without/run.py --fixture benchmarks/with_without/results.json
```

A new live study requires fresh owner approval for 48 sessions. With that
approval, use a committed runner, the same environment as the pilot and a
new private directory outside the checkout.

```bash
python3 benchmarks/with_without/run.py --live --owner-approved-budget --study-dir ../private-study --out-json ../private-study/results.json
```

If interrupted, preserve the private directory. Inspect the session receipts
and setup failures first. The same command with `--resume` checks the full
slot order, receipts, session events, timing and assessments against the
approved plan before continuing. Gaps, partial records and changed inputs
stop the run. Keep the original runner and private files intact.

## Measured T102 pilot · 19 December 2026

[The pilot report](pilot.json) records eight fresh ChatGPT subscription sessions using `gpt-6-astra` at medium effort, plus three earlier setup failures listed separately. The matched sessions used **4,237,881 tokens** and **38 min 38 s** including scoring. They incurred **$0 in API charges**. The subscription still consumed quota.

| Condition | Hidden suites passed | Median seconds including scoring | Median tokens | Workspace commands |
| --- | ---: | ---: | ---: | ---: |
| With packet and guide | 3 of 4 | 284.74 | 566,039 | 62 |
| Plain task | 4 of 4 | 305.94 | 501,332 | 62 |

All four small-task candidates passed. The second guided medium candidate lacked `PartialEq` on `AgentHelperError`. The evaluator reported Rust error `E0369` while compiling the held-back suite, so no tests ran for that candidate. The interface clarification did not specify this trait. The failure measures incompatibility with that suite and does not establish a defect in process execution. This two-task pilot cannot establish that either prompt works better. It supports a budget estimate only. No packet or guide change follows from it.

| Scope | Sessions | Agent time | Sequential time including scoring | Total tokens | API charges |
| --- | ---: | ---: | ---: | ---: | ---: |
| Measured matched pilot | 8 | 37 min 00 s | 38 min 38 s | 4,237,881 | $0 |
| Forecast for the minimum comparison | 40 | 3 h 05 min | 3 h 13 min | 21,189,405 | $0 |
| Forecast for the full manifest | 48 | 3 h 42 min | 3 h 52 min | 25,427,286 | $0 |

The matched total includes 3,855,850 cached input tokens. Across all 11 authorized sessions, usage was 4,301,024 tokens and 2,247.260 active agent seconds. Only the eight matched sessions contribute to the table. The owner separately approved the 48-session comparison after reviewing the pilot estimate. That approval covered the recorded study only.

View the matched outcomes and recomputed budget offline with zero new model calls.

```bash
python3 benchmarks/with_without/run.py --fixture benchmarks/with_without/pilot.json
```

The measured runner came from checkpoint `d097ed66f25086390b926b825d647f97a25174d2` with SHA-256 `549bcf06216d4617494b64c25688ea180ad2c358362c4056dc605d499087c385`. The source pin predates the offline report viewer update. The report records the source pin, baseline, session order, hashes of both input prompts for each task, and the dated rule. Raw command logs and trial workspaces stay private.

## Running a separately approved pilot

A new pilot uses the clarified T001 contracts in both arms, including MED-01 equality. The archived T102 contracts remain available only for checking the original prompt hashes. The T102 command consumes one separately approved eight-attempt budget. Run it only with the owner's approval of quota and elapsed time. Choose a new private directory outside the checkout. The runner never retries a turn or reuses a prior directory.

```bash
python3 benchmarks/with_without/run.py --live --pilot --owner-approved-budget --pilot-dir ../private-pilot --out-json ../private-pilot/results.json
```

See [the full comparison](../../docs/does-it-help.md) for the separate T001 protocol. This command requires Python 3.11+ on Linux x86_64, 36 logical CPUs, Bubblewrap, Rustup with Rust/Cargo 1.98.1, a populated offline crates.io cache, a full Git history and Codex CLI 0.153.4 signed into ChatGPT. It accepts no API keys. The CLI's read-only login mount is confined to a fresh controller, separate from every shell and scorer. If an infrastructure or accounting failure stops the pilot, preserve the private directory and review the consumed attempts before any further authorization. Keep command logs, prompts and workspaces private.

Before the first turn the runner checks the pinned Build & Verification Performance baseline, toolchain, both merged positive controls, offline dependencies, all eight independent empty targets and the ChatGPT model catalog. It records the baseline digest, prompt hashes, cache policy and approval in `preflight.json`. Preflight alone records `preflight_only`, zero authorized attempts and no approval timestamp. Both the slot runner and the controller reject a preflight-only record. Each ephemeral session requests `gpt-6-astra` at medium effort with provider fallback disabled and no loaded instructions, MCP servers or native workspace access. Only the benchmark's offline Bash tool can access candidate files. Each slot gets a fresh Cargo home, a read-only snapshot of public lockfile dependencies and 16 build jobs. Order within each task is guided, plain, plain, guided.

### Pilot preparation and excluded attempts

After inspecting the public interfaces required by the historical changes, we added the same API clarifications to both prompts. These specify public names, coverage syntax, diagnostic and summary formats, and argument rules. No implementation or held-back tests are included. The original goals and acceptance criteria stay unchanged.

Three early sessions were excluded for controller setup errors. The first lacked the model's required code-mode host. The next two received read-only instructions and inspected files without editing them. These sessions consumed **63,143 tokens** and **27.042 seconds of active agent time** with **$0 API charges**. Scoring was interrupted, so a complete wall-time total is unavailable. They provide no comparison evidence and do not enter the forecast.

The revised runner verifies the prewarmed code-mode helper and the CLI's workspace-write policy for `/work`, with network access disabled for commands. Before inference, each offline workspace must create, modify, read back and delete a probe in each crate source directory. If a turn ends without a command or source change, the runner stops for inspection.

The public coverage notice template was clarified after those excluded sessions. SHA-256 prefixes for the small task changed from `b7e0a093a395` to `84d2b431b333` (guided) and from `843d43773a82` to `acb136005400` (plain). The medium prompts remained `8285197b9769` (guided) and `9a4b85fb33eb` (plain).

Both conditions receive the same constraints. Only guided prompts receive the structured task packet and the guide from the historical base. The guide file is blank in both working trees to keep the compile-time include valid. Git archives omit history, and the runner removes automatic project instructions and the held-back test files. Separate sessions and filesystems matter because the small task's base already contains the medium change.

The evaluator copies only Rust files from crate source directories into a fresh base, restores the original merged test files and runs the pinned commands with `--no-fail-fast` in another offline sandbox. A pass requires the same test names and counts as the merged controls (63 small, 4 medium). A compile failure counts as a failed attempt and can indicate an API mismatch. A pass measures compatibility with the held-back suites. In particular, the medium suite alone cannot establish timeout behavior or server delegation.

Each recorded model call denotes a fresh coding session, which may use multiple inference requests. `agent_seconds` measures the session alone. Command count is the number of workspace tool invocations, including failures. Token totals come from the final cumulative session usage. Cached inputs are included once. Time spans the individual session through independent scoring, excluding shared preflight. The forecast multiplies the measured eight-session totals by five for the 40-attempt minimum and by six for the 48-attempt manifest. The sample omits large tasks, so actual time and quota could be higher. Neither forecast approves the full comparison. Pilot data stay outside its totals and do not trigger R002.

## Decision Rule (`R002` — Recorded Before Any Model Run)

- **Recorded Date:** `2026-12-15` (before the first live model run)
- **Rule:**

  > So few runs can show only a large difference. A part of the packet or guide is therefore cut only when it clearly adds time or tokens and the results show no sign that it helps. The report says this plainly.

- **Automated heuristic (`evaluate_r002_decision`):** On complete live runs, the script flags a trim recommendation only when `with_anvil` shows no pass-rate improvement over `without_anvil` (`with_anvil <= without_anvil`) **and** median wall time or median total tokens is at least `1.25x` the `without_anvil` median.

## Comparison Protocol (`R001` & `D003`)

- **Task set:** 12 real merged tasks from this repository's `main` history spanning **4 small**, **4 medium**, and **4 large** changes across `anvil-core`, `anvil-store`, `anvil-actions`, `anvil-cli`, `anvil-mcp`, and `anvil-server`.
- **Repeats per task:** Each task runs **twice with Anvil** (`with_anvil`, repeats 1–2) and **twice without Anvil** (`without_anvil`, repeats 1–2) — 4 runs per task (8 runs for the 2-task `T102` pilot; 48 runs for the full 12-task comparison).
- **Condition parity:**
  - Both conditions start from a clean Git archive at the exact same pre-task commit (`base_sha`, the first parent of `merged_sha`).
  - Held-back test files introduced or updated in `merged_sha` are withheld during the agent run and restored only during hidden-test evaluation.
  - `with_anvil` receives the Anvil work packet generated from the pinned task metadata plus `skills/anvil/SKILL.md`.
  - `without_anvil` receives the plain-text task goal and acceptance criteria without Anvil packet scaffolding or the Anvil guide.
- **Per-run telemetry:** Every run records task ID, base commit revision (`task_rev`), condition, repeat index, hidden-test outcome (`PASS`, `FAIL`, `EXCLUDED (infra)`, or `MISSING (gap)`), wall-clock seconds, token counts (`input_tokens`, `output_tokens`, `total_tokens`), and shell/tool command count.
- **Infrastructure failures:** Failures outside the agent's work (transient API outages, container/host errors, sandbox crashes) are recorded with `status = "infra_failure"`, listed in a dedicated **Excluded Infrastructure Failures** table, and **excluded from both groups** so neither pass rates nor medians are skewed.
- **Missing results:** Any absent run slot or incomplete run record (such as a missing `hidden_tests_passed` boolean or missing metric) is recorded in **Missing Results (Gaps)** and **never counted as a pass**. Passing `--fail-on-missing` exits with status `2` while still outputting the gap report.

## Selected Real Merged Tasks (12 Tasks)

Tasks marked **Yes** in the **Pilot** column form the 2-task / 8-run `T102` pilot under **D003**.

| Task ID | Size | Pilot | Source / PR | Base SHA (`base_sha`) | Merged SHA (`merged_sha`) | Held-Back Tests |
| --- | --- | --- | --- | --- | --- | --- |
| `T-SMALL-01` | small | **Yes** | `v0.5-plan-fidelity:T181` (#154) | `c935b54f05ba` | `2f5185d08d9e` | `crates/anvil-core/tests/prd_parser_tdd.rs`, `crates/anvil-core/tests/planning_tdd.rs` |
| `T-SMALL-02` | small | No | `v0.5-no-silent-failures:T161` (#153) | `251cdda8a693` | `c935b54f05ba` | `crates/anvil-store/tests/concurrency_tdd.rs`, `crates/anvil-store/tests/prd_lineage_tdd.rs`, `crates/anvil-store/tests/recovery_tdd.rs` |
| `T-SMALL-03` | small | No | `v0.5-plan-fidelity:T183` (#162) | `e44595e58647` | `f5a1a3c988fa` | `crates/anvil-server/tests/server_api_tdd.rs` |
| `T-SMALL-04` | small | No | `fix/hooks-antigravity-schema` (#147) | `5ca2e74d0206` | `483a04a07b47` | `crates/anvil-cli/tests/hooks_tdd.rs`, `crates/anvil-cli/tests/install_tdd.rs` |
| `T-MED-01` | medium | **Yes** | `v0.5-lean-core:T130` (#151) | `e6df73120b87` | `251cdda8a693` | `crates/anvil-actions/tests/agents_tdd.rs` |
| `T-MED-02` | medium | No | `v0.5-plan-fidelity:T009` (#156) | `d44c4e187d38` | `9ff2614f38b2` | `crates/anvil-core/tests/planning_tdd.rs`, `crates/anvil-cli/tests/cli_tdd.rs` |
| `T-MED-03` | medium | No | `v0.5-no-silent-failures:T162` (#164) | `bd4155c2d18d` | `2553a873d8fa` | `crates/anvil-mcp/tests/mcp_tdd.rs`, `crates/anvil-server/tests/{proxy,server_api,server,workspaces}_tdd.rs` |
| `T-MED-04` | medium | No | `v0.5-plan-fidelity:BPF05A` (#138) | `638b53b65cd1` | `031e4136f80c` | `crates/anvil-store/tests/prd_lineage_tdd.rs`, `crates/anvil-actions/tests/plan_tdd.rs`, `crates/anvil-server/tests/server_api_tdd.rs` |
| `T-LARGE-01` | large | No | `v0.5-plan-fidelity:BPF02` (#133) | `79fae068ffd6` | `f9f6f189c2e7` | `crates/anvil-core/tests/{models,prd_parser}_tdd.rs`, `crates/anvil-store/tests/{prd_lineage,recovery,store,write_coordinator}_tdd.rs` |
| `T-LARGE-02` | large | No | `v0.5-plan-fidelity:BPF03A` (#134) | `f9f6f189c2e7` | `97b7d5ad591d` | `crates/anvil-core/tests/{core,planning}_tdd.rs`, `crates/anvil-actions/tests/{checks,claim,plan}_tdd.rs` |
| `T-LARGE-03` | large | No | `v0.5-plan-fidelity:BPF04A` (#136) | `ad63866f128b` | `67c3d5a458c9` | `crates/anvil-core/tests/{models,prd_parser}_tdd.rs`, `crates/anvil-store/tests/{prd_lineage,store}_tdd.rs`, `crates/anvil-actions/tests/{claim,plan}_tdd.rs` |
| `T-LARGE-04` | large | No | `v0.5-plan-fidelity:BPF05B` (#139) | `031e4136f80c` | `c096f05fbfee` | `crates/anvil-core/tests/revision_diff_tdd.rs`, `crates/anvil-actions/tests/{plan,states}_tdd.rs`, `crates/anvil-cli/tests/cli_tdd.rs`, `crates/anvil-store/tests/prd_lineage_tdd.rs` |

Full 40-character SHAs, plain-text goals, acceptance criteria, and exact `cargo test` commands live in `benchmarks/with_without/run.py` and are verified against local Git history by `tests/with_without_test.py`.

## `T102` Pilot Cost Estimate (`D003` — Owner Sign-Off Gate)

The original T101 planning estimates below predate subscription-only execution. The USD figures are historical estimates. The pilot incurs $0 in API billing and consumes subscription quota and elapsed time.

| Scenario | Tokens / Run | Pilot Total Tokens (8 runs) | Sequential Wall Time (8 runs) | Effective Cost / Run | Pilot Estimate (8 runs) | Full Extrapolation (48 runs) |
| --- | --- | --- | --- | --- | --- | --- |
| **Low** | 150,000 | 1,200,000 | ~40 min | $0.40 | **$3.20** | $19.20 |
| **Expected** | 350,000 | 2,800,000 | ~80 min | $1.15 | **$9.20** | $55.20 |
| **High** | 650,000 | 5,200,000 | ~144 min | $2.75 | **$22.00** | $132.00 |

**Assumptions:**

- Per-run token totals reflect multi-turn Rust coding-agent sessions with high prompt-cache hit rates (small tasks ~120k–350k tokens; medium tasks ~250k–700k tokens; output ~10k–45k tokens).
- Wall time assumes sequential execution including `cargo test` build/test cycles; running 2 isolated worktrees in parallel halves elapsed clock time without changing token cost.
- Per **D003**, the full `T001` budget must be re-calculated from the measured `T102` pilot numbers before launching the remaining runs.

## Offline Validation Usage

All commands below make **zero live model calls** and **zero network requests**:

```bash
# 1. Validate all 12 pinned git SHAs and held-back test paths against this repo
python3 benchmarks/with_without/run.py --validate-manifest

# 2. Run the offline deterministic fixture across all 12 tasks (48 synthetic runs)
python3 benchmarks/with_without/run.py --fake

# 3. Run the offline deterministic fixture on the 2-task / 8-run pilot subset
python3 benchmarks/with_without/run.py --fake --pilot --json

# 4. Print the machine-readable T102 pilot cost estimate
python3 benchmarks/with_without/run.py --cost-estimate

# 5. Run the full offline unit test suite
python3 -m unittest discover -s tests -p with_without_test.py -v
```
