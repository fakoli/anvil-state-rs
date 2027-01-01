import json
import runpy
import sys

import pytest


def replay(capsys, fixture, markdown_path):
    program = "benchmarks/with_without/run.py"
    original = sys.argv
    try:
        sys.argv = [
            program, "--fixture", str(fixture), "--fail-on-missing",
            "--out-md", str(markdown_path), "--json",
        ]
        with pytest.raises(SystemExit) as exited:
            runpy.run_path(program, run_name="__main__")
    finally:
        sys.argv = original
    output = capsys.readouterr()
    assert (exited.value.code, output.err) == (0, "")
    report = json.loads(output.out)
    assert report["mode"] == "recorded_fixture"
    assert report["model_calls"] == 0
    assert report["decision_rule"]["preceded_all_runs"] is True
    assert report["missing_runs"] == []
    assert report["excluded_runs"] == []
    assert report["r002_evaluation"]["cut_recommended"] is False
    with markdown_path.open(encoding="utf-8", newline="") as saved:
        lines = saved.read().splitlines()
    assert lines[2] == "- **Mode:** `recorded_fixture` (model calls: `0`)"
    return report, lines


def test_published_pilot_replays_only_matched_sessions(capsys, tmp_path):
    report, lines = replay(capsys, "benchmarks/with_without/pilot.json", tmp_path / "pilot.md")
    assert report["pilot_only"] is True
    assert report["task_count"] == 2
    assert report["completed_total_runs"] == report["expected_total_runs"] == len(report["runs"]) == 8
    assert report["r002_evaluation"]["verdict"] == "pilot_only"
    assert report["r002_evaluation"]["summary"] == (
        "Offline replay of eight recorded pilot sessions. No new calls or recommendations."
    )
    assert "pilot_cost_estimate" not in report
    assert "uncertainty" not in report
    assert report["budget"] == {
        "measured": {
            "attempts": 8, "api_usd": 0, "total_tokens": 4237881,
            "wall_seconds": pytest.approx(2318.181, abs=0.00001),
        },
        "forecast_40": {
            "attempts": 40, "api_usd": 0, "total_tokens": 21189405,
            "wall_seconds": pytest.approx(11590.905, abs=0.00001),
        },
        "forecast_48": {
            "attempts": 48, "api_usd": 0, "total_tokens": 25427286,
            "wall_seconds": pytest.approx(13909.086, abs=0.00001),
        },
    }
    assert [row for row in report["runs"] if row["outcome_label"] == "FAIL"] == [{
        "task_id": "T-MED-01",
        "task_rev": "e6df73120b877413c0ffaa166db51674b8493b06",
        "size": "medium",
        "condition": "with_anvil",
        "repeat": 2,
        "status": "completed",
        "hidden_tests_passed": False,
        "outcome_label": "FAIL",
        "wall_seconds": pytest.approx(286.51),
        "input_tokens": 590423,
        "output_tokens": 9813,
        "total_tokens": 600236,
        "command_count": 16,
        "failure_reason": (
            "E0369 compiling the hidden suite. AgentHelperError lacked PartialEq, "
            "a trait absent from the prompt specification."
        ),
        "recorded_at": "2026-12-19T22:47:21.994193Z",
    }]
    assert lines[12:14] == [
        "| `with_anvil` | 4 / 4 | 75.0% (3/4) | 284.7 | 280.0 | 566039.0 | 539455.5 | 15.5 | 0 | 0 |",
        "| `without_anvil` | 4 / 4 | 100.0% (4/4) | 305.9 | 299.6 | 501332.0 | 520014.8 | 15.0 | 0 | 0 |",
    ]
    assert lines[-5:] == [
        "## Subscription budget", "",
        "- measured (8 attempts) 4,237,881 tokens, 38.6 sequential minutes, $0 API charges",
        "- forecast_40 (40 attempts) 21,189,405 tokens, 193.2 sequential minutes, $0 API charges",
        "- forecast_48 (48 attempts) 25,427,286 tokens, 231.8 sequential minutes, $0 API charges",
    ]


def test_published_study_and_relabelled_export_have_different_evidence(capsys, tmp_path):
    destination = tmp_path / "study.md"
    report, lines = replay(capsys, "benchmarks/with_without/results.json", destination)
    assert report["pilot_only"] is False
    assert report["task_count"] == 12
    assert report["completed_total_runs"] == report["expected_total_runs"] == len(report["runs"]) == 48
    assert "pilot_cost_estimate" not in report
    guided = report["summaries"]["with_anvil"]
    plain = report["summaries"]["without_anvil"]
    assert (guided["passed_runs"], guided["failed_runs"], guided["total_tokens"]) == (15, 9, 28128751)
    assert (plain["passed_runs"], plain["failed_runs"], plain["total_tokens"]) == (14, 10, 29595627)
    assert guided["pass_rate"] == pytest.approx(0.625)
    assert plain["pass_rate"] == pytest.approx(0.5833)
    assert report["r002_evaluation"]["verdict"] == "keep_current_packet_and_guide"
    assert report["r002_evaluation"]["summary"] == (
        "Pass rate: with_anvil=62.5% (15/24) vs without_anvil=58.3% (14/24); "
        "wall ratio=0.91x, token ratio=1.00x. "
        "Small sample size can show only a large difference; no cut is warranted."
    )
    assert report["setup_incidents"] == [{
        "before_attempt": 14, "kind": "ProcessLookupError", "model_calls": 0,
        "total_tokens": 0, "at": "2026-12-20T02:10:51.774183Z",
    }]
    assert report["budget"] == {"measured": {
        "attempts": 48, "api_usd": 0, "wall_seconds": pytest.approx(20101.461, abs=0.00001),
        "total_tokens": 57724378, "command_count": 1167,
        "input_tokens": 57155539, "output_tokens": 568839,
    }}
    assert report["uncertainty"] == {
        "method": "Paired task bootstrap within size, 95% percentile intervals",
        "draws": 5000,
        "seed": 20261215,
        "intervals": {
            "with_anvil": {
                "pass_rate": pytest.approx([0.5417, 0.6667]),
                "median_wall_seconds": pytest.approx([278.42, 544.435], abs=0.00001),
                "median_total_tokens": pytest.approx([653523.5, 1124647.0], abs=0.00001),
                "median_command_count": pytest.approx([17.0, 25.0]),
            },
            "without_anvil": {
                "pass_rate": pytest.approx([0.4167, 0.6667]),
                "median_wall_seconds": pytest.approx([255.127, 491.2145], abs=0.00001),
                "median_total_tokens": pytest.approx([577679.0, 1430555.5], abs=0.00001),
                "median_command_count": pytest.approx([16.5, 31.0]),
            },
            "with_minus_without": {
                "pass_rate": pytest.approx([0.0, 0.125]),
                "median_wall_seconds": pytest.approx([-146.888, 91.1355], abs=0.00001),
                "median_total_tokens": pytest.approx([-472015.0, 115648.425], abs=0.00001),
                "median_command_count": pytest.approx([-7.5, 1.0]),
            },
        },
    }
    assert "Before attempt 14, `ProcessLookupError` stopped setup. The incident used 0 sessions and 0 tokens." in lines
    assert lines[-5:] == [
        "- with_minus_without pass_rate [0.0, 0.125], median_wall_seconds [-146.888, 91.1355], "
        "median_total_tokens [-472015.0, 115648.425], median_command_count [-7.5, 1.0]",
        "", "## Subscription budget", "",
        "- measured (48 attempts) 57,724,378 tokens, 335.0 sequential minutes, $0 API charges",
    ]

    # Same slots and rule, but this export is no longer the published recording.
    edited = tmp_path / "results.json"
    edited.write_text(json.dumps({**report, "mode": "live", "model_calls": 48}),
                      encoding="utf-8", newline="\n")
    replayed, replacement_lines = replay(capsys, edited, destination)
    assert replayed["summaries"] == report["summaries"]
    assert replayed["r002_evaluation"]["verdict"] == "offline_validation_only"
    assert replayed["pilot_cost_estimate"]["decision_ref"] == "D003"
    assert "budget" not in replayed
    assert "uncertainty" not in replayed
    assert "setup_incidents" not in replayed
    assert replacement_lines[-3:] == ["## Missing Results (Gaps)", "", "None."]
