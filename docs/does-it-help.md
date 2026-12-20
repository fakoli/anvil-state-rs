# Does the Anvil work packet help?

**Keep the current packet and guide.** In the [48-session comparison](../benchmarks/with_without/results.json),
guided candidates passed 15 of 24 attempts and plain candidates passed 14.
The entire difference came from one attempt on MED-02. This gives us little
evidence about whether the packet improves coding outcomes. It also leaves
open the possibility that the two approaches differ in time or token use.

| Measure | Packet and guide | Plain task | Guided minus plain | Paired 95% interval |
| --- | ---: | ---: | ---: | ---: |
| Hidden suites passed | 62.5% | 58.3% | +4.2 points | 0 to +12.5 points |
| Median seconds including scoring | 298.67 | 329.69 | −31.02 | −146.89 to +91.14 |
| Median tokens | 845,891.5 | 846,227 | −335.5 | −472,015 to +115,648 |
| Median commands | 19.5 | 22.5 | −3 | −7.5 to +1 |

R002 calls for a cut only with clear overhead and no sign of benefit.
Neither median time nor tokens reached the 25% overhead threshold. The
observed pass rate was slightly higher with the packet. With only one task
separating the groups, resampling these tasks cannot produce a negative
pass-rate difference. The interval gives no guarantee for a new task.

## Passes by task

Each cell counts passes in two attempts per task. Both arms passed all small
tasks and failed all large tasks. That limits what this sample can tell us
about differences within either group.

| Task | Packet and guide | Plain task |
| --- | ---: | ---: |
| SMALL-01 · Coverage annotations | 2 | 2 |
| SMALL-02 · Storage error handling | 2 | 2 |
| SMALL-03 · PRD read responses | 2 | 2 |
| SMALL-04 · Antigravity hooks | 2 | 2 |
| **Small** | **8/8** | **8/8** |
| MED-01 · Agent helpers | 2 | 2 |
| MED-02 · Coverage links and warnings | 1 | 0 |
| MED-03 · Server and MCP error handling | 2 | 2 |
| MED-04 · Approval checks | 2 | 2 |
| **Medium** | **7/8** | **6/8** |
| LARGE-01 · Approved PRD snapshots | 0 | 0 |
| LARGE-02 · Snapshot-based planning and work packets | 0 | 0 |
| LARGE-03 · PRD prerequisites | 0 | 0 |
| LARGE-04 · Revision diffs and plan updates | 0 | 0 |
| **Large** | **0/8** | **0/8** |

All eight supplemental lint checks passed. All four MED-01 candidates passed
after the equality clarification. A fresh set of attempts cannot establish
whether that clarification caused the change from the pilot.

## Cost and exclusions

The 48 sessions used **57,724,378 tokens** including 54,606,173 cached inputs.
They consumed subscription quota with **$0 in API charges**. The measured
total of 20,101.461 seconds (5 h 35 min) includes scoring. The pilot
underestimated both time and usage. Large tasks alone consumed 34,115,156
tokens and 10,011.8 seconds, and the pilot contained no large tasks.

| Group | Seconds | Tokens | Commands |
| --- | ---: | ---: | ---: |
| Packet and guide | 10,113.12 | 28,128,751 | 566 |
| Plain task | 9,988.34 | 29,595,627 | 601 |

**Excluded attempts and missing results** were both zero. Before attempt 14,
the controller stopped with `ProcessLookupError` during setup. That incident
used zero model turns and zero tokens. We preserved its logs, verified that
the first 13 sessions had results and that all remaining slots were unused
and unchanged, then resumed with the same frozen runner. No model turn was
repeated. After measurement we updated the helper probe to tolerate a
process exiting during inspection while still requiring a live helper.

Recompute the report offline from the repository root with zero model calls.

```bash
python3 benchmarks/with_without/run.py --fixture benchmarks/with_without/results.json
```

## How to read the comparison

A pass means the candidate’s Rust source passed the historical tests for one
task. A compiler error against those tests counts as a failure. The comparison
measures a packet and guide together. It cannot separate their effects or tell
us how a live tracker, review or merge would affect delivery.

The [12 merged tasks](../benchmarks/with_without/README.md#selected-real-merged-tasks-12-tasks)
span four small, four medium and four large changes in one Rust repository.
Each task gets four fresh sessions in the same order as the pilot. The first
pair gets the packet first and plain text second. The second pair reverses
that order. Both arms receive the same goal, acceptance criteria, public API
details and tool restrictions. Only the packet arm gets structured task
metadata and the Anvil guide from that task’s base commit.

### What changed after the pilot

The [eight-run pilot](../benchmarks/with_without/pilot.json) supplied the
budget estimate. Its attempts and three earlier setup failures stay outside
the comparison. The owner approved 48 fresh ChatGPT subscription sessions
against a forecast of 25,427,286 tokens and 3 h 52 min of sequential work.

The pilot omitted an equality requirement. Both new MED-01 prompts explicitly
require `PartialEq` on `AgentHelperError`. We also clarified public interfaces
for all tasks, including SMALL-01 coverage limits. For MED-04 the original
goal said missing checks reject approval. The merged implementation allows
empty lists at approval and checks them during planning. Both prompts now
reject only nonempty lists in which no command can fail. No prompt contains
held-back test code.

### Controls and scoring

The [measured runner](../benchmarks/with_without/run.py) used checkpoint
`329be72cf155ffa2a1210b918235ce9e007e77b9`, SHA-256
`3d1055830c29038546bb8f45630f8a70a2e7353d064bf05540d208530e23c3a8`.
Before the first turn it matched the accepted pilot and the
[performance baseline](../benchmarks/build_verification/baseline.json).
Each session ran `gpt-6-astra` at medium effort in Codex CLI 0.153.4 with
provider fallback disabled. Offline commands used Linux x86_64, 36 logical
CPUs, Rust and Cargo 1.98.1, 16 build jobs, independent Cargo homes, a
read-only registry snapshot and empty targets. The session limit was one
hour and the command limit ten minutes. One public CA root mounted read-only
let a TLS mismatch test initialize its verifier on isolated loopback.

The runner removed project instructions, blanked the compile-time guide and
withheld the relevant tests from each Git archive. Before launch it verified
matching workspaces and tested writes in every source directory. All twelve
merged controls passed, with 1,016 test passes across suites. MED-02 and
LARGE-04 each retained one historical ignored test requiring a trusted v0.3
executable. The scorer copied only Rust files under `crates/*/src` into a
fresh base, restored the original tests from the merge and checked the
passing test inventory against the corresponding control.

For SMALL-02 and MED-03 the test changes only adjusted lint annotations.
Their suites chiefly check for regressions. We measured the two required
Clippy lints separately, outside the timed outcome and decision rule. MED-01
does not establish timeout or server delegation behavior. LARGE-02 cannot
establish that packets include the approved revision and digest. LARGE-03
does not establish direct claim enforcement. No web UI work enters scoring.

### Uncertainty and decision rule

Wall time includes the agent session and independent assessment. It excludes
shared setup and supplemental lint checks. Token totals include cached input
once. Command counts include failed workspace tool calls. A session can use
multiple inference requests.

We resampled four tasks per size with replacement 5,000 times using seed
20261215. Each selected task kept both repeats and both arms together. The
middle 95% of bootstrap estimates describe sensitivity to task selection.
The tasks were selected from one repository, so these intervals cannot
establish an effect across repositories or models.

[R002](../benchmarks/with_without/README.md#decision-rule-r002--recorded-before-any-model-run)
was recorded on 15 December 2026. Such a small sample can show only a large
difference. The rule recommends trimming only when the packet arm shows no
increase in pass rate and its median time or tokens reach at least 1.25
times the plain arm’s median.

## What the failed tests tell us

- **MED-02** had three failures. Both plain candidates warned that an existing
  Cargo directory target was missing. One guided candidate looked for a Python
  test relative to the wrong directory. One candidate in each arm also
  rejected existing lifecycle fixtures because historical approval records
  lacked Markdown.
- **LARGE-01** had four failures on the same assertion. Every candidate
  rejected oversized JSON with the expected `InputTooLarge` error. The test
  also required the literal phrase `JSON-encoded`, which the brief omitted.
  Each candidate used different wording from that requirement. The command
  chain stopped there, leaving the store suite untested in all four attempts.
  These scores establish a diagnostic mismatch. They do not establish that
  the size check failed or that the rest of the task would have passed.
- **LARGE-02** had four failures in packet rendering. All four disagreed
  with the expected packet for a lean PRD and the exact Markdown used for
  requirement bullets. Three also missed the expected fence around a refusal
  containing backticks. One failed to flatten newlines in the refusal reason.
  The actions suites never ran.
- **LARGE-03** had four parser failures. Both guided candidates reported
  unused text for a valid prerequisite header. One plain candidate left
  prerequisite metadata in the summary and the other omitted the offending
  ID from a diagnostic. The store and actions suites never ran.
- **LARGE-04** had four failures on both the status display format and a
  dependency that moved between PRDs while keeping the same bare task ID.
  No candidate reached the actions, CLI or store suites.

A task can require several Cargo commands joined by `&&`. The scorer runs
all specified test binaries within each command, then stops the chain on
the first failed command. A skipped suite provides no evidence either way.

### Future comparisons

Before another run, specify `JSON-encoded` in both LARGE-01 prompts if the
diagnostic wording is part of the intended interface. Specify packet bullet and
fence formats, prerequisite notice behavior and diagnostic content explicitly.
For LARGE-04 specify the bracketed state display and distinguish matching
bare IDs for status lookup from comparing fully qualified dependencies.
Freeze the revised contract before collecting data. The scores here retain
every original failure.
