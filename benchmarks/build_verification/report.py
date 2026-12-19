"""Rebuild and verify summary.json offline. See docs/build-verification.md."""
import json
from pathlib import Path
import runpy
import sys

sys.dont_write_bytecode = True
import compiler_cache
import container
import run
import test_runner
import windows
import worktrees

BASE = Path(__file__).resolve().parent
# T005 keeps its offline verifier and exact original workflow parser with its tests.
cache = runpy.run_path(str(BASE.parents[1] / "tests/build_ci_cache_test.py"))
VERIFIERS = dict(baseline=run.verify, worktrees=worktrees.verify, compiler_cache=compiler_cache.verify,
                 test_runner=test_runner.verify, ci_cache=cache["verify"], windows=windows.verify,
                 container=container.verify)
TREE = "c3b2ecd83c55ac101836020897db9425406832f4"
RUNS = {
    "control": (50523087027, "pull_request", "8ffd77e10c00067f25eafde77f9cced20c04e6a4",
                "bf8cb1134b8848e1166f0477c83cd94ece32df1b"),
    "main": (50526133769, "push", "5dd37c6b828330fb7468df1065e10e6b34b1cb78",
             "5dd37c6b828330fb7468df1065e10e6b34b1cb78"),
}
ROLLBACK_ID = "7d464a8daf233a5a30249e47fd302d480843b11c683ecce1e88c72b52cbc3975"


def parse(text):
    def invalid(value):
        raise ValueError(f"Nonfinite number {value}")

    return json.loads(text, object_pairs_hook=run.unique_fields, parse_constant=invalid)


def read(name):
    return parse((BASE / (name + ".json")).read_text(encoding="utf-8"))


def evaluate(control_ms, candidate_ms, differences, *, runner_ms, other_medians,
             checks_passed, rollback, gaps):
    """Decide on unrounded medians. Only complete, successful pairs supply deltas."""
    missing = list(gaps)
    failures = []
    wins = sum(delta < 0 for delta in differences)
    if checks_passed is None:
        missing.append("qualification incomplete")
    elif checks_passed is not True:
        failures.append("correctness or isolation failed")
    if rollback is not True:
        missing.append("rollback unverified")
    if len(differences) < 5:
        missing.append("fewer than five pairs")
    else:
        if 10 * candidate_ms > 9 * control_ms:
            failures.append("median reduction below 10%")
        if 5 * wins < 4 * len(differences):
            failures.append("fewer than 80% wins")
    if runner_ms is None:
        missing.append("no matched runner cost")
    elif runner_ms[1] > runner_ms[0]:
        failures.append("runner cost increased")
    if other_medians is None:
        missing.append("other affected medians unknown")
    elif any(100 * candidate > 105 * control for control, candidate in other_medians):
        failures.append("another median regressed over 5%")
    return dict(decision="reject" if failures else "inconclusive" if missing else "adopt",
                failures=failures, gaps=missing, wins=wins,
                reduction_pct=round(100 * (1 - candidate_ms / control_ms), 3) if control_ms else None)


def check_result(name, job, steps, baseline_jobs):
    expected = {step.splitlines()[0]: "skipped" if "if: failure()" in step else "success"
                for step in steps}
    if job["conclusion"] != "success" or list(job["steps"].items()) != list(expected.items()):
        raise ValueError(f"Incomplete required steps for {name}")
    platforms = {"check": "linux", "macos-test": "macos", "windows-test": "windows"}
    if name in platforms:
        reference = next(row for row in baseline_jobs if row["platform"] == platforms[name]
                         and row["conclusion"] == "success")
        for key, original in (("runner", "runner"), ("result_lines", "inventory_count"),
                              ("result_sha256", "inventory")):
            if job[key] != reference[original]:
                raise ValueError(f"Wrong {key} for {name}")
    elif name == "web-workbench":
        if (job["vitest_passed"], job["scripts_passed"], job["playwright_passed"]) != (83, 3, 17):
            raise ValueError("Incomplete web inventory")
    elif name == "container-smoke":
        if job["unit_tests"] != 16 or job["smoke_passed"] is not True or job["lingering"] != 0:
            raise ValueError("Incomplete container qualification")


def control_metrics(control, baseline_jobs, role):
    """Only a single complete attempt supplies elapsed time through all jobs."""
    required = cache["required_jobs"]()
    run_id, event, head, checkout = RUNS[role]
    attempts = [control["jobs"], *control.get("retries", [])]
    if (control["head_sha"] != head or control["event"] != event or control["tree"] != TREE
            or control["run_id"] != run_id or control["attempt"] != len(attempts)
            or control["lock_blob"] != baseline_jobs[0]["lock_blob"]
            or control["workflow_blob"] != baseline_jobs[0]["workflow_blob"]
            or control["conclusion"] != "success" or (role == "control" and len(attempts) != 1)):
        raise ValueError("Wrong control run")
    created = run.timestamp(control["created_at"])
    previous_end = created
    remaining = set(required)
    seen = set()
    costs = []
    for attempt, jobs in enumerate(attempts, 1):
        if not jobs or jobs.keys() != remaining:
            raise ValueError("Missing or unexpected job")
        runner = last = 0
        remaining = set()
        for name, job in jobs.items():
            if (job["checkout"] != checkout or job["run_id"] != run_id
                    or job["attempt"] != attempt or job["id"] in seen):
                raise ValueError("Mixed or duplicate jobs")
            seen.add(job["id"])
            start, end = run.timestamp(job["started_at"]), run.timestamp(job["completed_at"])
            if not previous_end <= run.timestamp(job["created_at"]) <= start < end:
                raise ValueError("Invalid control interval")
            last = max(last, end)
            runner += end - start
            if job["conclusion"] == "failure" and "failure" in job["steps"].values():
                remaining.add(name)
            else:
                check_result(name, job, required[name], baseline_jobs)
        previous_end = last
        costs.append(dict(attempt=attempt, failed=sorted(remaining), runner_ms=runner,
                          runner_minutes=round(runner / 60000, 3)))
    if remaining:
        raise ValueError("Failed control job lacks a passing retry")
    if role == "main":
        return dict(attempts=costs)
    return dict(through_last_ms=last - created, **costs[0])


def compare(control, candidate, differences, *, runner_ms=None, other=None, gaps):
    # Only called after source validation (including fault and inventory checks)
    # and independent rollback validation. Unknown workflow effects remain gaps.
    if not control["count"] == candidate["count"] == len(differences):
        raise ValueError("Unmatched timing data")
    decision = evaluate(control["median_ms"], candidate["median_ms"], differences,
                        runner_ms=runner_ms, other_medians=other, checks_passed=True,
                        rollback=True, gaps=gaps)
    return dict(**decision, control=control, candidate=candidate, paired_ms=differences,
                median_runner_ms=runner_ms)


def incomplete(cases, reason):
    # A group of narrower measurements has no paired end-to-end observations.
    decision = evaluate(None, None, [], runner_ms=None, other_medians=None,
                        checks_passed=None, rollback=True, gaps=[reason])
    return dict(**decision, cases=cases)


def decisions(sources):
    compiler = sources["compiler_cache"]["summary"]
    runner = sources["test_runner"]["summary"]
    caches = sources["ci_cache"]["summary"]
    layout = sources["windows"]["summary"]
    workloads = sources["container"]["summary"]["workloads"]
    smoke = {state: case["through_smoke"] for state, case in workloads.items()}
    waves = layout["through_last"]
    cost = layout["runner"]
    return dict(
        compiler_cache=compare(compiler["control_trial"], compiler["cached_trial"],
                               compiler["trial_cached_minus_control_ms"],
                               gaps=["focused binary only"]),
        test_runner=incomplete({
            system: compare(row["cargo"], row["nextest"], row["candidate_minus_control_ms"],
                            gaps=["warm debug only"] if row["parity"] else ["parity incomplete"])
            for system, row in runner.items()
        }, "no complete macOS parity or matched workflow runs"),
        ci_cache=incomplete({
            f"{lane}-{state}": compare(row[state]["control"], row[state]["bypass"],
                                       row[state]["bypass_minus_control_ms"],
                                       other=[(row[key]["control"]["median_ms"], row[key]["bypass"]["median_ms"])
                                              for key in ("warm", "cold") if key != state],
                                       gaps=["focused restore versus bypass only"])
            for lane, row in caches.items() for state in ("warm", "cold")
        }, "no matched full jobs with setup and saves"),
        windows=compare(waves["single"], waves["partitioned"], waves["partitioned_minus_single_ms"],
                        runner_ms=[cost["single"]["median_ms"], cost["partitioned"]["median_ms"]],
                        gaps=["nextest consumer waves only"]),
        container=incomplete({
            state: compare(case["control"], case["candidate"], case["candidate_minus_control_ms"],
                           other=[(row["control"]["median_ms"], row["candidate"]["median_ms"])
                                  for key, row in smoke.items() if key != state],
                           gaps=["local amd64 through smoke only"])
            for state, case in smoke.items()
        }, "no arm64 qualification or matched full CI"),
        interactions=incomplete({}, "no matched combined rerun against stock Cargo for any set"),
    )


def accounting(sources):
    """Preserve exclusions and observed costs separately from paired medians."""
    def select(row, *keys):
        return {key: row[key] for key in keys}

    data = {name: source["summary"] for name, source in sources.items()}
    local = data["container"]
    return dict(
        baseline=select(data["baseline"], "failures", "cancellations", "retries", "excluded"),
        worktrees=select(data["worktrees"], "failures", "retries", "interrupted", "excluded",
                         "runner_minutes", "proof_reuses", "detected_faults"),
        compiler_cache=select(data["compiler_cache"], "failures", "retries", "excluded", "runner_minutes",
                              "cache_hit_rate", "remote_transfer_bytes", "detected_faults"),
        test_runner={system: select(row, "missing_pairs", "excluded_samples", "total_failures",
                                    "failure_phases", "retries",
                                    "total_local_minutes" if system == "Linux" else "total_runner_minutes")
                     for system, row in data["test_runner"].items()},
        ci_cache={lane: select(row, "failures", "cancellations", "retries", "missing_pairs",
                               "excluded", "runner_minutes", "restored_bytes")
                  for lane, row in data["ci_cache"].items()},
        windows=select(data["windows"], "failures", "retries", "excluded_runner_minutes",
                       "total_runner_minutes", "artifact_upload_bytes"),
        container=dict(**select(local, "qualification_failures", "paired_retries", "unmatched",
                                "paired_runner_minutes", "qualification_minutes", "fallback_ms"),
                       excluded={name: row["excluded_pairs"] for name, row in local["workloads"].items()}),
    )


def rebuild(rollback):
    sources = {}
    for name, verify_source in VERIFIERS.items():
        sources[name] = read(name)
        verify_source(sources[name])
    if run.fingerprint(sources["ci_cache"]["fallback_qualification"]) != (
            "0c0179afa6277756e96b9df11bcddabde439705fe3b0908aeeb1bb93c7107e8d"):
        raise ValueError("Changed cache fallback")
    if run.fingerprint(rollback) != ROLLBACK_ID:
        raise ValueError("Missing or unrecognized rollback evidence")
    baseline = sources["baseline"]
    control = control_metrics(rollback["control"], baseline["evidence"]["jobs"], "control")
    main = control_metrics(rollback["main"], baseline["evidence"]["jobs"], "main")
    targets = {}
    for system, minutes in (("linux", 5), ("macos", 7), ("windows", 10)):
        warm = baseline["summary"]["ci"][system]["by_cache"]["hit"]
        targets[system] = dict(warm=warm, target_ms=minutes * 60000,
                               gap_ms=warm["median_ms"] - minutes * 60000)
    repeated = sources["worktrees"]["summary"]["fresh"]
    targets["repeated"] = dict(control=repeated, target_ms=repeated["median_ms"] * 6 / 10,
                               gap_ms=None, reason="no paired repeated verification candidate")
    return dict(source_sha256={name + ".json": run.fingerprint(source) for name, source in sources.items()},
                control=control, main=main, targets=targets, accounting=accounting(sources),
                trials=decisions(sources), default_changed=False)


def verify(document):
    result = rebuild(document["rollback"])
    if set(document) != {"rollback", "summary"} or run.fingerprint(result) != run.fingerprint(document["summary"]):
        raise ValueError("Report differs from the verified sources")
    return result


if __name__ == "__main__":
    document = read("summary")
    document["summary"] = verify(document)
    print(json.dumps(document, indent=2, allow_nan=False))
