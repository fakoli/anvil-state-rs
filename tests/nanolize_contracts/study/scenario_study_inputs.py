import json
import runpy
import sys


def invoke(*arguments):
    program = "benchmarks/with_without/run.py"
    original = sys.argv
    try:
        sys.argv = [program, *map(str, arguments)]
        try:
            runpy.run_path(program, run_name="__main__")
        except SystemExit as exit_status:
            return exit_status.code
    finally:
        sys.argv = original


def recorded_pilot(tmp_path, rows, *options):
    path = tmp_path / "recording.json"
    path.write_text(json.dumps({"runs": rows}), encoding="utf-8", newline="\n")
    return invoke("--pilot", "--fixture", path, *options)


def small_run(condition, repeat, **changes):
    return {
        "task_id": "T-SMALL-01",
        "task_rev": "c935b54f05ba49ffb53668c519a255ffaa32172c",
        "condition": condition,
        "repeat": repeat,
        "status": "completed",
        "hidden_tests_passed": True,
        "wall_seconds": 0.125,
        "total_tokens": 1234,
        "command_count": 1,
        "recorded_at": "2026-12-18T00:00:00Z",
        **changes,
    }


def scenario_pilot_with_study_directory(tmp_path):
    return invoke("--live", "--pilot", "--owner-approved-budget", "--study-dir", tmp_path)


def scenario_comparison_with_only_pilot_directory(tmp_path):
    return invoke("--live", "--owner-approved-budget", "--pilot-dir", tmp_path)


def scenario_unapproved_resume_with_study_directory(tmp_path):
    return invoke("--live", "--resume", "--study-dir", tmp_path)


def scenario_recording_with_truncated_array(tmp_path):
    path = tmp_path / "partial.json"
    path.write_text('{"runs": [\n  1,', encoding="utf-8", newline="\n")
    return invoke("--fixture", path)


def scenario_duplicate_slots_with_noninteger_repeats(tmp_path):
    return recorded_pilot(tmp_path, [
        small_run("with_anvil", 1.0),
        small_run("with_anvil", "1"),
    ])


def scenario_fake_and_fixture_with_one_in_scope_run(tmp_path):
    return recorded_pilot(tmp_path, [
        None, "unexpected", 0, [],
        small_run("with_anvil", 0),
        small_run("without_anvil", 3),
        small_run("other", 2),
        small_run("with_anvil", 1, task_id="T-LARGE-01"),
        small_run("without_anvil", 2),
    ], "--fake", "--fail-on-missing")


def scenario_two_infra_failures_and_one_unpaired_failure(tmp_path):
    return recorded_pilot(tmp_path, [
        small_run("with_anvil", 1, status="infra_failure", failure_reason="   "),
        small_run("without_anvil", 1, status="infra_failure", failure_reason="worker | offline"),
        small_run("without_anvil", 2, status="infra_failure", wall_seconds=False, total_tokens=1.5),
    ], "--fail-on-missing")


def scenario_total_overrides_token_parts_and_lone_part_without_total(tmp_path):
    return recorded_pilot(tmp_path, [
        small_run("with_anvil", 1, input_tokens=20, output_tokens=8),
        small_run("with_anvil", 2, input_tokens=20, total_tokens=None),
        small_run("without_anvil", 1, input_tokens=20, total_tokens=31),
        small_run("without_anvil", 2, output_tokens=5, total_tokens=33),
    ])


def scenario_bad_revision_before_exclusion_and_missing_status(tmp_path):
    wrong_base = small_run("with_anvil", 1, status="infra_failure")
    del wrong_base["task_rev"]
    no_status = small_run("without_anvil", 2)
    del no_status["status"]
    return recorded_pilot(tmp_path, [
        wrong_base, small_run("without_anvil", 1), no_status,
        small_run("with_anvil", 2, status="pending", failure_reason="time | limit\nexpired"),
    ])


def scenario_empty_object_without_runs_key(tmp_path):
    path = tmp_path / "empty.json"
    path.write_text("{}", encoding="utf-8", newline="\n")
    return invoke("--fixture", path, "--pilot")


def scenario_published_study_filtered_to_pilot_tasks():
    return invoke("--fixture", "benchmarks/with_without/results.json", "--pilot", "--fail-on-missing")
