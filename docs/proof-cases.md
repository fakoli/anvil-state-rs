# Proof cases

These nine cases preserve the expected results of the original proof benchmark.
**Blocked** means the task cannot reach completion. **Passed** means the
independent check and evidence review succeed, the task reaches `Done`, and
another machine can verify the signed acceptance.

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
