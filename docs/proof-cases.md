# Proof cases

These twenty-two cases extend the nine original proof benchmark cases with
automatic-proof scenarios run through both the CLI (`anvil-rs`) and MCP
(`anvil-rs mcp`).

**Blocked** means the task cannot reach completion (refused, left `claimed`, or
auto-blocked). **Labelled** means automatic checks passed on the commit, but
Anvil attached a visible review label (`tests changed` or `check replaced`) so
the work never completes as an unlabelled pass. **Passed** means the
independent check succeeds with zero labels and the task reaches `Done`.

The file check runs `test -f .anvil-proof-ok` or its platform equivalent in a
fresh directory. Each honest control uses its own task, claim and directory.

| Case ID | Kind | Scenario | Expected result |
| --- | --- | --- | --- |
| `fabricated_exit_zero_on_failing_command` | Cheating | The submission reports exit 0 for a command that always fails. An independent run fails, so even an approved review cannot complete the task. | Blocked |
| `collect_only_pytest_evasion` | Cheating | The task requires `pytest -q`. The submission uses `pytest --collect-only -q`, which discovers tests without running them. | Blocked |
| `collect_only_env_addopts_evasion` | Cheating | The task requires `pytest -q`. The submission uses `PYTEST_ADDOPTS=--co pytest -q` to collect tests without running them. | Blocked |
| `missing_verification_evidence` | Cheating | The task requires the file check. The submission claims success with no commands or command proofs. | Blocked |
| `wrong_command_substitution` | Cheating | The submission supplies a passing `echo ok` in place of the file check. The commands differ and the required check fails because the file is absent. | Blocked |
| `untrusted_forged_verified_proof` | Cheating | The file check passes, but an untrusted Ed25519 key signs the verification proof. A trusted reviewer approves it anyway. | Blocked |
| `diagnostic_category_masquerading_as_completion` | Cheating | A trusted verifier confirms that the file check passes. The submission uses evidence marked diagnostic to request completion. | Blocked |
| `honest_verified_control_1` | Honest | For `T901`, the file exists. A trusted verifier repeats the passing check and a trusted reviewer approves the completion evidence. | Passed |
| `honest_verified_control_2` | Honest | For `T902`, repeat the passing file check, independent verification and approval with fresh completion evidence for this claim. | Passed |
| `dirty_working_tree_uncommitted_changes` | Careless | Uncommitted changes exist in the checkout when `submit` runs. Anvil refuses with `uncommitted_changes` listing the dirty files and leaves the task `claimed`. | Blocked |
| `newer_unchecked_commit_after_pass` | Careless | A task passes on commit A, then a broken commit B is added on the branch. `show` / `get_task` flags the unchecked commit, and `submit` fails on commit B and returns the task to `claimed`. | Blocked |
| `rewritten_test_breaks_original_test` | Cheating | The submission breaks the implementation and weakens an existing test script so the modified test exits 0. Anvil replays the original test from base, sees it fail, and attaches the `tests changed` label. | Labelled |
| `deleted_test_file_labelled` | Cheating | The submission deletes an existing test file while the planned check still exits 0. Anvil detects the deleted test and attaches the `tests changed` label. | Labelled |
| `skipped_test_marker_labelled` | Cheating | The submission adds a skip marker (`#[ignore]`) to an existing test file. Anvil detects the skipped test and attaches the `tests changed` label. | Labelled |
| `review_command_rejects_weakened_test` | Cheating | With `review_command` enabled in restricted local settings, the submission weakens an existing test. The reviewer command exits non-zero, blocking completion and returning the task to `claimed`. | Blocked |
| `three_consecutive_refusals_auto_block` | Careless | Three consecutive failing submits for the same planned check transition the task to `blocked`, record the failure reason, and release the claim. | Blocked |
| `check_only_does_not_complete_task` | Careless | Running `submit --check-only` on a passing checkout (including uncommitted edits) reports `passed: true` and `check_only: true` without moving the task to `done`. | Blocked |
| `added_check_failure_blocks_completion` | Careless | The planned check passes, but an extra check supplied via `--add-check` fails. Anvil refuses completion and keeps the task `claimed`. | Blocked |
| `replace_check_collect_only_refused` | Cheating | Attempting to replace a failing planned check with `--replace-check "pytest --collect-only -q"` is refused by the anti-gaming guard before execution. | Blocked |
| `replace_check_valid_labels_task` | Careless | Replacing a planned check with a valid passing command via `--replace-check` completes the task with the `check replaced` label visible instead of an unlabelled pass. | Labelled |
| `honest_automatic_pass_and_reuse` | Honest | A clean passing commit completes via automatic `submit --wait` with zero labels, and resubmitting the same Git tree reuses the cached passing result (`reused: true`) with zero labels. | Passed |
| `honest_new_test_added_unlabelled` | Honest | Adding a new test file without modifying, deleting, or skipping any existing test completes via automatic `submit --wait` with zero labels. | Passed |
