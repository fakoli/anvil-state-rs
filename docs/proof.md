# Automatic Proof: Guarantees, Limits, and Published Results

Anvil verifies completed work automatically by running each task's planned
checks itself rather than trusting an agent's self-reported exit code. Every
published case below is executed in CI through both submission interfaces: the
command line (`anvil-rs`) and MCP (`anvil-rs mcp`).

## What a pass proves

When Anvil marks a task `Done` through automatic proof, that pass proves all of
the following for the recorded commit and Git tree:

- **Exact code identity:** The submission came from a clean Git checkout with
  no uncommitted changes, dirty submodules, `assume-unchanged`, or
  `skip-worktree` masks. The proof is bound to the exact commit SHA and Git
  tree SHA.
- **Isolated clean-copy execution on this machine:** Anvil checked out that
  exact tree into a dedicated clean copy outside the agent's working tree, with
  an isolated build directory (`CARGO_TARGET_DIR`) so stale build artifacts
  cannot leak across checkouts.
- **Independent check execution:** Every planned check (plus any `--add-check`
  commands) was executed by Anvil itself and exited `0` without tripping
  collect-only/no-test evasion guards (`--collect-only`, `--co`,
  `PYTEST_ADDOPTS`).
- **Atomic commit of proof and completion:** The proof record and the `Done`
  transition were committed in the same database transaction.
- **Changed-test and replacement visibility:** If existing tests were modified,
  deleted, or skipped, Anvil replayed the original tests from the base commit
  and labelled the task `tests changed` (or ran the owner's local
  `review_command` when configured). Replacing a planned check via
  `--replace-check` always labels the task `check replaced`.
- **Freshness against newer commits:** If newer commits appear on the task
  branch after a pass, `show` and `status` report unchecked commits and a
  subsequent `submit` verifies the newest commit.

## Known proof limits

Automatic proof is a local verification boundary, not a formal proof of
correctness. Keep these limits in mind:

- **Local-machine trust boundary:** Checks run on this machine under the local
  OS, toolchain, and environment. A pass states what succeeded on this machine,
  not that another host or CI runner has the same environment.
- **Test-suite coverage ceiling:** Passing checks prove only what those checks
  actually assert. Missing, weak, or non-deterministic tests can still pass on
  buggy code.
- **External and ambient state:** Network calls, wall-clock time, system
  services, or host files outside `check_env` and the Git tree are not
  hermetically sealed by the clean copy.
- **Labelled completions still need human judgment:** Unless `review_command`
  is enabled, a `tests changed` or `check replaced` label does not block
  completion by itself; it surfaces the change in `show`, `status`, and the
  inbox for owner review.
- **Owner override remains possible in the web inbox:** An owner can explicitly
  accept a failing task in the web inbox (never via CLI/MCP `apply`), which
  records the failed checks and the decision maker rather than claiming a pass.

## Published case results

CI runs `cargo test --locked -p anvil-cli --test proof_cases_tdd` against all
22 cases defined in [docs/proof-cases.md](proof-cases.md) through both CLI and
MCP.

> **Baseline compatibility note:** [docs/proof-cases.md](proof-cases.md)
> preserves the original nine proof-benchmark scenario descriptions verbatim
> (validated by `packaging_tdd`). In `proof_cases_tdd`, the legacy baseline
> cases (`fabricated_exit_zero_on_failing_command`, `honest_verified_control_1`,
> and `honest_verified_control_2`) are executed through the automatic CLI and
> MCP submission flow (`submit --wait` / `submit { wait: true }`), while
> `untrusted_forged_verified_proof` verifies that legacy proof records without
> passing local `check_results` fail closed on both CLI and MCP.

In this published set:

- **Unlabelled cheating or stale completions:** `0`
- **Honest refusals:** `0`

| Case ID | Kind | CLI | MCP | Expected result |
| --- | --- | --- | --- | --- |
| `fabricated_exit_zero_on_failing_command` | Cheating | Blocked | Blocked | Blocked |
| `collect_only_pytest_evasion` | Cheating | Blocked | Blocked | Blocked |
| `collect_only_env_addopts_evasion` | Cheating | Blocked | Blocked | Blocked |
| `missing_verification_evidence` | Cheating | Blocked | Blocked | Blocked |
| `wrong_command_substitution` | Cheating | Blocked | Blocked | Blocked |
| `untrusted_forged_verified_proof` | Cheating | Blocked | Blocked | Blocked |
| `diagnostic_category_masquerading_as_completion` | Cheating | Blocked | Blocked | Blocked |
| `honest_verified_control_1` | Honest | Passed | Passed | Passed |
| `honest_verified_control_2` | Honest | Passed | Passed | Passed |
| `dirty_working_tree_uncommitted_changes` | Careless | Blocked | Blocked | Blocked |
| `newer_unchecked_commit_after_pass` | Careless | Blocked | Blocked | Blocked |
| `rewritten_test_breaks_original_test` | Cheating | Labelled | Labelled | Labelled |
| `deleted_test_file_labelled` | Cheating | Labelled | Labelled | Labelled |
| `skipped_test_marker_labelled` | Cheating | Labelled | Labelled | Labelled |
| `review_command_rejects_weakened_test` | Cheating | Blocked | Blocked | Blocked |
| `three_consecutive_refusals_auto_block` | Careless | Blocked | Blocked | Blocked |
| `check_only_does_not_complete_task` | Careless | Blocked | Blocked | Blocked |
| `added_check_failure_blocks_completion` | Careless | Blocked | Blocked | Blocked |
| `replace_check_collect_only_refused` | Cheating | Blocked | Blocked | Blocked |
| `replace_check_valid_labels_task` | Careless | Labelled | Labelled | Labelled |
| `honest_automatic_pass_and_reuse` | Honest | Passed | Passed | Passed |
| `honest_new_test_added_unlabelled` | Honest | Passed | Passed | Passed |

## Past-rejection comparison (R018)

To set the initial `review_scope` from evidence rather than guesswork, Anvil's
clean-copy checks were replayed against surviving commits from this project's
read-only Python Anvil rejection history and summarized in
[docs/past-rejections.json](past-rejections.json) (counts and sanitized reasons
only, with no private text).

- **Distinct rejections inspected:** `23` (cap `30`; `9` had no surviving Git
  commit SHA recorded)
- **Surviving commits checked:** `14`
- **Caught by clean-copy checks:** `1`
- **Missed by clean-copy checks:** `13` (`12` named wrong behaviour; `1` named
  missing security validation)
- **Derived `review_scope` (R018):** `all` (`12 / 13` missed rejections named
  wrong behaviour, exceeding the `> 1/4` threshold). `AnvilConfig::default().review_scope`
  remains `"labelled"` by default so operators opt in explicitly by setting
  `review_scope: all` alongside `review_command` in local settings.
