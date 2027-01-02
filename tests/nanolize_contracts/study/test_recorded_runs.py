import json
import math
import runpy
import sys

import pytest


PROGRAM = "benchmarks/with_without/run.py"


def invoke(capsys, *arguments):
    original = sys.argv
    try:
        sys.argv = [PROGRAM, *map(str, arguments)]
        with pytest.raises(SystemExit) as exit_info:
            runpy.run_path(PROGRAM, run_name="__main__")
    finally:
        sys.argv = original
    captured = capsys.readouterr()
    return exit_info.value.code, captured.out, captured.err


SMALL = "c935b54f05ba49ffb53668c519a255ffaa32172c"
MEDIUM = "e6df73120b877413c0ffaa166db51674b8493b06"
ABSENT = "No recorded run result found for this (task, condition, repeat) slot."


def pilot_rows():
    return [
        {
            "task_id": task,
            "task_rev": revision,
            "condition": condition,
            "repeat": repeat,
            "status": "completed",
            "hidden_tests_passed": True,
            "wall_seconds": seconds,
            "total_tokens": 10 * seconds,
            "command_count": seconds,
            "recorded_at": "2026-12-15T00:00:00Z",
        }
        for task, revision, condition, repeat, seconds in [
            ("T-SMALL-01", SMALL, "with_anvil", 1, 0),
            ("T-SMALL-01", SMALL, "with_anvil", 2, 2),
            ("T-SMALL-01", SMALL, "without_anvil", 1, 1),
            ("T-SMALL-01", SMALL, "without_anvil", 2, 3),
            ("T-MED-01", MEDIUM, "with_anvil", 1, 4),
            ("T-MED-01", MEDIUM, "with_anvil", 2, 5),
            ("T-MED-01", MEDIUM, "without_anvil", 1, 6),
            ("T-MED-01", MEDIUM, "without_anvil", 2, 7),
        ]
    ]


def replay(capsys, tmp_path, fixture, *options, expected_code=0):
    path = tmp_path / "recording.json"
    path.write_text(json.dumps(fixture), encoding="utf-8", newline="\n")
    code, output, errors = invoke(capsys, "--fixture", path, "--json", *options)
    assert (code, errors) == (expected_code, "")
    report = json.loads(output)
    assert report["mode"] == "recorded_fixture"
    assert report["model_calls"] == 0
    return report


def test_empty_recording_strict_mode_still_writes_both_reports(capsys, tmp_path):
    fixture = {"pilot_only": True, "runs": [], "model_calls": 600}
    report = replay(capsys, tmp_path, fixture)
    assert report["pilot_only"] is True
    assert report["has_gaps"] is True
    assert report["expected_total_runs"] == report["missing_run_count"] == 8
    assert report["completed_total_runs"] == report["excluded_infra_failure_count"] == 0
    assert report["runs"] == report["missing_runs"] == [
        {
            "task_id": slot["task_id"], "task_rev": slot["task_rev"],
            "size": "small" if slot["task_id"] == "T-SMALL-01" else "medium",
            "condition": slot["condition"], "repeat": slot["repeat"],
            "status": "missing", "hidden_tests_passed": None, "outcome_label": "MISSING (gap)",
            "wall_seconds": None, "input_tokens": None, "output_tokens": None,
            "total_tokens": None, "command_count": None, "failure_reason": ABSENT,
            "recorded_at": None,
        }
        for slot in pilot_rows()
    ]
    for condition in ("with_anvil", "without_anvil"):
        assert report["summaries"][condition] == {
            "condition": condition, "expected_runs": 4, "completed_runs": 0,
            "passed_runs": 0, "failed_runs": 0, "pass_rate": None,
            "excluded_infra_failures": 0, "missing_runs": 4,
            "mean_wall_seconds": None, "median_wall_seconds": None, "total_wall_seconds": 0,
            "mean_total_tokens": None, "median_total_tokens": None, "total_tokens": 0,
            "mean_command_count": None, "median_command_count": None, "total_command_count": 0,
        }
    saved_json = tmp_path / "strict.json"
    saved_md = tmp_path / "strict.md"
    strict = replay(
        capsys, tmp_path, fixture, "--fail-on-missing", "--out-json", saved_json,
        "--out-md", saved_md, expected_code=2,
    )
    assert strict == report
    assert json.loads(saved_json.read_bytes()) == report
    with saved_md.open(encoding="utf-8", newline="") as saved:
        lines = saved.read().splitlines()
    assert "| `with_anvil` | 0 / 4 | n/a (0 completed) | n/a | n/a | n/a | n/a | n/a | 0 | 4 |" in lines
    assert lines[-1] == f"| `T-MED-01` | `e6df73120b87` | `without_anvil` | 2 | {ABSENT} |"


def test_infra_excludes_only_the_matched_repeat_even_in_strict_mode(capsys, tmp_path):
    rows = pilot_rows()
    rows[1].update(status="infra_failure", failure_reason="Host\npipe | broken", wall_seconds=99999,
                   total_tokens=9999999, command_count=True)
    rows[3].update(hidden_tests_passed=False, recorded_at="invalid", total_tokens=60000)
    rows[4].update(hidden_tests_passed=False, failure_reason="expected | actual\rfailed")
    rows[5].update(failure_reason="discard on success")
    markdown = tmp_path / "paired.md"
    report = replay(
        capsys, tmp_path, {"runs": rows[::-1]}, "--pilot", "--fail-on-missing", "--out-md", markdown
    )
    assert report["completed_total_runs"] == 6
    assert report["excluded_infra_failure_count"] == 2
    assert report["has_gaps"] is False
    assert report["decision_rule"]["preceded_all_runs"] is True
    assert report["missing_runs"] == []
    assert report["runs"][5]["failure_reason"] is None
    assert report["runs"][4]["outcome_label"] == "FAIL"
    assert report["runs"][4]["failure_reason"] == "expected | actual\rfailed"
    paired_reason = "Excluded from both groups: paired run (with_anvil) suffered an infrastructure failure."
    assert report["excluded_runs"] == [report["runs"][1], report["runs"][3]]
    assert report["excluded_runs"] == [
        {
            **rows[1], "size": "small", "outcome_label": "EXCLUDED (infra)",
            "hidden_tests_passed": None, "command_count": None,
            "input_tokens": None, "output_tokens": None,
        },
        {
            **rows[3], "size": "small", "outcome_label": "EXCLUDED (infra)",
            "hidden_tests_passed": None, "status": "infra_failure",
            "input_tokens": None, "output_tokens": None, "failure_reason": paired_reason,
        },
    ]
    assert report["summaries"]["with_anvil"] == {
        "condition": "with_anvil", "expected_runs": 4, "completed_runs": 3,
        "passed_runs": 2, "failed_runs": 1, "pass_rate": pytest.approx(0.6667),
        "excluded_infra_failures": 1, "missing_runs": 0,
        "mean_wall_seconds": 3, "median_wall_seconds": 4, "total_wall_seconds": 9,
        "mean_total_tokens": 30, "median_total_tokens": 40, "total_tokens": 90,
        "mean_command_count": 3, "median_command_count": 4, "total_command_count": 9,
    }
    assert report["summaries"]["without_anvil"] == {
        "condition": "without_anvil", "expected_runs": 4, "completed_runs": 3,
        "passed_runs": 3, "failed_runs": 0, "pass_rate": 1,
        "excluded_infra_failures": 1, "missing_runs": 0,
        "mean_wall_seconds": pytest.approx(4.67), "median_wall_seconds": 6, "total_wall_seconds": 14,
        "mean_total_tokens": pytest.approx(46.7), "median_total_tokens": 60, "total_tokens": 140,
        "mean_command_count": pytest.approx(4.67), "median_command_count": 6, "total_command_count": 14,
    }
    with markdown.open(encoding="utf-8", newline="") as saved:
        lines = saved.read().splitlines()
    assert r"| `T-MED-01` | `e6df73120b87` | `with_anvil` | 1 | FAIL | 4.0 | 40 | 4 | expected \| actual failed |" in lines
    assert lines[-8:] == [
        "| Task | Base Rev | Condition | Repeat | Failure Reason |",
        "| --- | --- | --- | --- | --- |",
        r"| `T-SMALL-01` | `c935b54f05ba` | `with_anvil` | 2 | Host pipe \| broken |",
        f"| `T-SMALL-01` | `c935b54f05ba` | `without_anvil` | 2 | {paired_reason} |",
        "", "## Missing Results (Gaps)", "", "None.",
    ]


def test_incomplete_pilot_then_corrected_recording_recomputes_budget(capsys, tmp_path):
    rows = pilot_rows()
    fixture = {"mode": "live_pilot", "model_calls": 8, "budget": {"measured": {}}, "runs": rows}
    rows[0].update(input_tokens=0, output_tokens=0, total_tokens=None)
    rows[1].update(input_tokens=130, output_tokens=11, wall_seconds=2.12378)
    del rows[1]["total_tokens"]
    rows[2]["task_rev"] = "old"
    rows[3]["repeat"] = True
    rows[4].update(hidden_tests_passed=1, wall_seconds=-1, input_tokens=False, command_count=0.5)
    rows[5].update(status="skipped", failure_reason="not scheduled")
    rows[6].update(status="aborted", failure_reason=" ")
    report = replay(capsys, tmp_path, fixture, "--fail-on-missing", expected_code=2)
    assert report["pilot_only"] is True
    assert report["completed_total_runs"] == 3
    assert report["missing_run_count"] == 5
    assert report["summaries"]["with_anvil"]["total_tokens"] == 141
    assert report["summaries"]["without_anvil"]["passed_runs"] == 1
    assert report["runs"][0]["total_tokens"] == 0
    assert report["runs"][1]["total_tokens"] == 141
    assert report["runs"][1]["wall_seconds"] == pytest.approx(2.124)
    assert report["runs"][7]["input_tokens"] is None
    assert report["runs"][7]["output_tokens"] is None
    assert report["runs"][7]["total_tokens"] == 70
    assert report["missing_runs"] == report["runs"][2:7]
    assert [gap["failure_reason"] for gap in report["missing_runs"]] == [
        f"Task revision mismatch: expected {SMALL}, got 'old'.",
        ABSENT,
        "Incomplete run result (missing or invalid fields: hidden_tests_passed, wall_seconds, "
        "input_tokens, command_count); recorded as a gap, never a pass.",
        "not scheduled",
        "Result marked as 'aborted'; not counted as a pass.",
    ]
    for gap in report["missing_runs"]:
        assert gap["hidden_tests_passed"] is None
        assert gap["wall_seconds"] is None
        assert gap["total_tokens"] is None
        assert gap["outcome_label"] == "MISSING (gap)"
    assert "budget" not in report
    assert report["r002_evaluation"]["verdict"] == "offline_validation_only"

    rows[2:] = pilot_rows()[2:]
    corrected = replay(capsys, tmp_path, fixture, "--fail-on-missing")
    assert corrected["missing_runs"] == []
    assert corrected["completed_total_runs"] == 8
    assert corrected["r002_evaluation"]["verdict"] == "pilot_only"
    assert "pilot_cost_estimate" not in corrected
    assert corrected["budget"] == {
        "measured": {"attempts": 8, "api_usd": 0, "total_tokens": 401, "wall_seconds": pytest.approx(28.124)},
        "forecast_40": {"attempts": 40, "api_usd": 0, "total_tokens": 2005, "wall_seconds": pytest.approx(140.62)},
        "forecast_48": {"attempts": 48, "api_usd": 0, "total_tokens": 2406, "wall_seconds": pytest.approx(168.744)},
    }


@pytest.mark.parametrize(("timestamp", "precedes"), [
    (" 2026-12-14T19:00:00-05:00 ", True),
    ("2026-12-15T00:00:00+00:01", False),
    ("2026-12-16T09:01:00", False),
    ("2026-02-30T00:00:00Z", False),
    ("0001-01-01T00:00:00+01:00", False),
    (123456, False),
])
def test_rule_uses_utc_day_of_completed_runs(capsys, tmp_path, timestamp, precedes):
    rows = pilot_rows()
    rows[0]["recorded_at"] = timestamp
    report = replay(capsys, tmp_path, {"runs": rows}, "--pilot", "--fail-on-missing")
    assert report["decision_rule"]["date"] == "2026-12-15"
    assert report["decision_rule"]["preceded_all_runs"] == precedes
    assert report["completed_total_runs"] == 8
    assert report["runs"][0]["recorded_at"] == (timestamp if isinstance(timestamp, str) else None)


def test_measurement_limits_and_invalid_counts(capsys, tmp_path):
    rows = pilot_rows()
    maximum = sys.float_info.max / 48
    rows[0]["wall_seconds"] = maximum
    rows[1]["wall_seconds"] = math.nextafter(maximum, math.inf)
    rows[2]["wall_seconds"] = True
    rows[3]["total_tokens"] = 10**400
    rows[4].update(input_tokens=4, output_tokens=-1, total_tokens=None)
    rows[5]["total_tokens"] = False
    rows[6]["command_count"] = -1
    rows[7]["wall_seconds"] = float("inf")
    report = replay(capsys, tmp_path, {"runs": rows}, "--pilot", "--fail-on-missing", expected_code=2)
    assert report["completed_total_runs"] == 1
    assert report["runs"][0]["wall_seconds"] == pytest.approx(maximum, rel=1e-15)
    assert report["runs"][0]["outcome_label"] == "PASS"
    assert report["missing_run_count"] == 7
    assert [gap["failure_reason"] for gap in report["missing_runs"]] == [
        f"Incomplete run result (missing or invalid fields: {fields}); recorded as a gap, never a pass."
        for fields in ("wall_seconds", "wall_seconds", "total_tokens", "output_tokens, total_tokens",
                       "total_tokens", "command_count", "wall_seconds")
    ]


@pytest.mark.parametrize(("fixture", "reason"), [
    ([], "Fixture JSON root must be an object."),
    ({"runs": None}, "Fixture field 'runs' must be a list."),
    ({"runs": [{"task_id": "A", "condition": "with_anvil", "repeat": 2}] * 3},
     "Duplicate (task_id, condition, repeat) entries in fixture: A:with_anvil:r2, A:with_anvil:r2"),
])
def test_invalid_fixture_stops_before_writing(capsys, tmp_path, fixture, reason):
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(fixture), encoding="utf-8", newline="\n")
    destination = tmp_path / "report.md"
    assert invoke(capsys, "--fixture", path, "--out-md", destination) == (1, "", f"error: {reason}\n")
    assert not destination.exists()
