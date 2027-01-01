"""Collect local build measurements or check the portable baseline offline."""
import argparse
from datetime import datetime, timezone
import hashlib
import io
import json
import math
import os
from pathlib import Path
import platform
import shutil
import statistics
import subprocess
import sys
import tarfile
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
BASELINE = Path(__file__).with_name("baseline.json")
COMMIT = "ac5c93d8c0fc02972d1fd643b3a11e618f3ab7a0"
BUILD = ["cargo", "build", "--locked", "--offline", "--timings", "-p", "anvil-cli", "-j", "16"]
STATES = ("cold", "warm", "incremental")
SAMPLES = 5
SOURCE = "crates/anvil-cli/src/main.rs"
LOCAL_IDS = [f"{i}-{state}" for i in range(1, SAMPLES + 1) for state in STATES]
PLATFORMS = ("linux", "macos", "windows")
# Independent pin for the reviewed source records. Do not trust an ID supplied by a report.
BASELINE_ID = "sha256:48cb6329c237cb3f81500755766e004ca360bc3ba59e11404c7253dd656cfb5e"
ROLLBACK_ID = "7d464a8daf233a5a30249e47fd302d480843b11c683ecce1e88c72b52cbc3975"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def edit(original):
    old = b'about = "Clean-slate Rust event-sourced project-state engine"'
    if original.count(old) != 1:
        raise ValueError("Unexpected CLI source at pinned revision")
    return original.replace(old, old.replace(b"Clean-slate", b"Incremental"))


def utc():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def collect_local(directory):
    """Extract one disposable source and use a fresh target per triplet."""
    directory.mkdir(parents=True, mode=0o700)
    environment = {key: os.environ[key] for key in
                   ("HOME", "PATH", "RUSTUP_HOME", "CARGO_HOME", "TMPDIR") if key in os.environ}
    archive = subprocess.check_output(["git", "--no-replace-objects", "archive", COMMIT],
                                      cwd=ROOT, env=environment)
    with tempfile.TemporaryDirectory(dir=directory) as scratch:
        project = Path(scratch)
        with tarfile.open(fileobj=io.BytesIO(archive)) as files:
            files.extractall(project, filter="data")
        source = project / SOURCE
        original = source.read_bytes()
        changed = edit(original)
        settings = {
            "sha": COMMIT, "build": BUILD, "platform": platform.system(),
            "architecture": platform.machine(), "logical_cpus": os.cpu_count(),
            "rustc": subprocess.check_output(["rustc", "-vV"], env=environment, text=True).splitlines(),
            "cargo": subprocess.check_output(["cargo", "-V"], env=environment, text=True).strip(),
            "source": SOURCE, "original_sha256": sha(original), "incremental_sha256": sha(changed),
            "lockfiles": {name: sha((project / name).read_bytes())
                          for name in ["Cargo.lock", "apps/web/package-lock.json"]},
        }
        rows = []
        for repetition in range(1, SAMPLES + 1):
            source.write_bytes(original)
            with tempfile.TemporaryDirectory(dir=directory) as target:
                environment["CARGO_TARGET_DIR"] = target
                timing = Path(target) / "cargo-timings/cargo-timing.html"
                for state in STATES:
                    if state == "incremental":
                        source.write_bytes(changed)
                    label = f"{repetition}-{state}"
                    print(label, file=sys.stderr, flush=True)
                    timing.unlink(missing_ok=True)
                    with (directory / f"{label}.log").open("wb") as log:
                        started_at = utc()
                        start = time.perf_counter_ns()
                        result = subprocess.run(BUILD, env=environment, cwd=project,
                                                stdout=log, stderr=subprocess.STDOUT)
                        elapsed_ms = round((time.perf_counter_ns() - start) / 1_000_000)
                        completed_at = utc()
                    row = dict(id=label, started_at=started_at, completed_at=completed_at,
                               elapsed_ms=elapsed_ms, exit_code=result.returncode)
                    if timing.is_file():
                        shutil.copyfile(timing, directory / f"{label}.html")
                        row["timing_sha256"] = sha(timing.read_bytes())
                    rows.append(row)
                    (directory / "local.json").write_text(json.dumps(
                        {"settings": settings, "samples": rows}, indent=2) + "\n")
                    result.check_returncode()
                    if "timing_sha256" not in row:
                        raise ValueError(f"Missing Cargo timing report for {label}")


def fingerprint(value):
    return sha(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode())


def interval_ms(intervals):
    """Keep gaps, concurrent coverage and summed work separate."""
    busy = 0
    start = end = min(a for a, _ in intervals)
    for a, b in sorted(intervals):
        if b < a:
            raise ValueError("Reversed timestamps")
        busy += max(0, b - max(a, end))
        end = max(end, b)
    return dict(elapsed_ms=end - start, busy_ms=busy, work_ms=sum(b - a for a, b in intervals))


def timestamp(value):
    if not value.endswith("Z"):
        raise ValueError("Expected a UTC timestamp ending in Z")
    return round(datetime.fromisoformat(value[:-1] + "+00:00").timestamp() * 1000)


def cargo_units(report, row):
    """Extract public aggregate unit timings from the pinned Cargo HTML format."""
    if sha(report) != row["timing_sha256"]:
        raise ValueError("Cargo report digest mismatch")
    html = report.decode()
    if "<td>Profile:</td><td>dev</td>" not in html:
        raise ValueError("Unexpected Cargo profile")
    payload = html.partition("const UNIT_DATA = ")[2]
    units, _ = json.JSONDecoder().raw_decode(payload)
    dirty = int(html.partition("<td>Dirty units:</td><td>")[2].partition("</td>")[0])
    spans = [(round(unit["start"] * 1000), round((unit["start"] + unit["duration"]) * 1000))
             for unit in units if unit["duration"] > 0]
    inventory = sorted((u["name"], u["version"], u["target"], u["features"]) for u in units)
    return dict(units=len(units), dirty=dirty, unit_inventory_sha256=fingerprint(inventory),
                **interval_ms(spans or [(0, 0)]))


def load_local(directory):
    local = json.loads((directory / "local.json").read_text())
    local["settings"].update(profile="dev", tests=[], cache="fresh target per triplet; offline registry")
    for row in local["samples"]:
        # Never interpret an input sample identifier as a path.
        if row["id"] not in LOCAL_IDS:
            raise ValueError("Unrecognized local sample")
        if not row["exit_code"]:
            report = directory / (row["id"] + ".html")
            row["cargo_units"] = cargo_units(report.read_bytes(), row)
    return local


def metrics(values):
    return dict(count=len(values), median_ms=statistics.median(values) if values else None,
                min_ms=min(values, default=None), max_ms=max(values, default=None))


def local_report(local):
    settings = local["settings"]
    if settings["sha"] != COMMIT or settings["build"] != BUILD or settings["source"] != SOURCE:
        raise ValueError("Unexpected workload")
    for name in ("architecture", "platform", "logical_cpus", "cargo", "rustc",
                 "original_sha256", "incremental_sha256"):
        if not settings.get(name):
            raise ValueError(f"Missing local {name}")
    if set(settings["lockfiles"]) != {"Cargo.lock", "apps/web/package-lock.json"}:
        raise ValueError("Missing lockfile identity")
    rows = local["samples"]
    if [row["id"] for row in rows] != LOCAL_IDS:
        raise ValueError("Expected five ordered cold, warm and incremental triplets")
    durations = {state: [] for state in STATES}
    previous_end = 0
    inventories = set()
    for row in rows:
        state = row["id"].split("-")[1]
        start, end = timestamp(row["started_at"]), timestamp(row["completed_at"])
        drift = abs(end - start - row["elapsed_ms"])
        if row["exit_code"] or start < previous_end or row["elapsed_ms"] <= 0 or end <= start or drift > 100:
            raise ValueError(f"Unsuccessful or inconsistent local run: {row['id']}")
        previous_end = end
        cargo = row["cargo_units"]
        inventories.add((cargo["units"], cargo["unit_inventory_sha256"]))
        if cargo["units"] <= 1 or cargo["dirty"] != {
            "cold": cargo["units"], "warm": 0, "incremental": 1
        }[state]:
            raise ValueError("Cargo cache state disagrees with sample label")
        durations[state].append(row["elapsed_ms"])
    if len(inventories) != 1:
        raise ValueError("Mixed compilation inventories")
    return {state: metrics(values) for state, values in durations.items()}


def job_report(job):
    """Use the workflow API's job clock. A sum of step durations is not wall time."""
    start, end = timestamp(job["started_at"]), timestamp(job["completed_at"])
    queued = timestamp(job["queued_at"])
    created = timestamp(job["run_created_at"])
    if not created <= queued <= start < end:
        raise ValueError("Invalid job interval")
    steps = {}
    intervals = []
    excluded = []
    if job["conclusion"] != "success":
        excluded.append(job["conclusion"])
    for step in job["steps"]:
        name = step["name"]
        if name in steps:
            raise ValueError(f"Duplicate step {name}")
        if step["conclusion"] == "skipped":
            excluded.append(f"skipped {name}")
            steps[name] = None
            continue
        if step["conclusion"] != "success":
            excluded.append(f"{step['conclusion']} {name}")
        a, b = timestamp(step["started_at"]), timestamp(step["completed_at"])
        if not start <= a <= b <= end:
            raise ValueError(f"Step outside job: {name}")
        intervals.append((a, b))
        steps[name] = b - a
    required = ["Set up job", "Checkout repository", "Install Rust toolchain",
                "Cache Cargo artifacts", "Run Clippy", "Run published proof cases",
                "Run workspace tests (debug)", "Check batch replay", "Verify release SLOs",
                "Post Cache Cargo artifacts", "Post Checkout repository", "Complete job"]
    if job["platform"] == "linux":
        required.extend(["Check formatting", "Enforce dependency and feature policies",
                         "Validate pyproject.toml maturin metadata"])
    for phase in required:
        if not any(name.startswith(phase) for name in steps):
            excluded.append(f"missing {phase}")
    times = interval_ms(intervals or [(0, 0)])
    if times["work_ms"] != times["busy_ms"]:
        excluded.append("overlapping steps")
    return dict(elapsed_ms=end - start, queue_ms=start - queued, from_run_ms=end - created,
                work_ms=times["work_ms"], busy_ms=times["busy_ms"], steps_ms=steps, excluded=excluded)


def summarize(local, jobs):
    grouped = {name: [] for name in PLATFORMS}
    by_run = {}
    identifiers = set()
    for job in jobs:
        key = job["platform"]
        group = by_run.setdefault(job["run_id"], {})
        if key not in grouped or key in group or job["job_id"] in identifiers or job["attempt"] != 1:
            raise ValueError("Duplicate or unexpected CI observation")
        if job["cache"] not in ("hit", "miss", "unknown") or job["inventory_count"] <= 0:
            raise ValueError("Missing cache policy or inventory")
        identifiers.add(job["job_id"])
        timing = job_report(job)
        group[key] = timing
        grouped[key].append((job, timing))

    platform_results = {}
    exclusions = {}
    for name, observations in grouped.items():
        cohorts = set()
        durations = []
        caches = {"hit": [], "miss": [], "unknown": []}
        for job, timing in observations:
            if timing["excluded"]:
                exclusions[str(job["job_id"])] = timing["excluded"]
                continue
            cohorts.add(tuple(job[key] for key in (
                "runner", "toolchain", "profile", "workflow_blob", "lock_blob", "inventory", "inventory_count")))
            durations.append(timing["elapsed_ms"])
            caches[job["cache"]].append(timing["elapsed_ms"])
        if len(cohorts) > 1:
            raise ValueError(f"Mixed {name} environments or test inventories")
        known = len(caches["hit"]) + len(caches["miss"])
        platform_results[name] = {
            "successful": metrics(durations),
            "by_cache": {k: metrics(v) for k, v in caches.items() if v},
            "successful_cache_hit_rate": len(caches["hit"]) / known if known else None,
            "successful_known_cache_count": known,
            "total_restored_bytes": sum(j["restored_bytes"] for j, _ in observations),
            "total_sent_bytes": sum(j["sent_bytes"] for j, _ in observations),
            "runner_minutes_observed": round(sum(t["elapsed_ms"] for _, t in observations) / 60000, 3),
        }
    rust_runs = {}
    for run_id, group in by_run.items():
        missing = grouped.keys() - group.keys()
        if missing:
            exclusions[f"run-{run_id}"] = [f"missing {k}" for k in sorted(missing)]
        rust_runs[str(run_id)] = {
            "through_last_rust_job_ms": max(t["from_run_ms"] for t in group.values()),
            "runner_ms": sum(t["elapsed_ms"] for t in group.values()),
            "all_passed": not missing and all(not t["excluded"] for t in group.values()),
        }
    return {
        "rust_runs": rust_runs,
        "local": local_report(local),
        "ci": platform_results, "excluded": exclusions,
        "retries": sum(len(job["retry_job_ids"]) for job in jobs),
        "total_restored_bytes": sum(job["restored_bytes"] for job in jobs),
        "failures": sum(job["conclusion"] == "failure" for job in jobs),
        "cancellations": sum(job["conclusion"] == "cancelled" for job in jobs),
        "complete": (
            all(p["successful"]["count"] >= SAMPLES for p in platform_results.values())
            and all(group.keys() == grouped.keys() for group in by_run.values())
            and not any(str(job["job_id"]) in exclusions and job["conclusion"] == "success"
                        for job in jobs)
        ),
    }


def verify_rollback(rollback):
    if fingerprint(rollback) != ROLLBACK_ID:
        raise ValueError("Missing or unrecognized rollback evidence")


def verify(document):
    """Validate the frozen measurement set without consulting Git, Cargo or the network."""
    if not isinstance(document, dict) or set(document) != {"baseline_id", "summary", "evidence"}:
        raise ValueError("Expected baseline_id, summary and evidence")
    if document["baseline_id"] != BASELINE_ID or "sha256:" + fingerprint(document["evidence"]) != BASELINE_ID:
        raise ValueError("Unrecognized measurement set or modified evidence")
    report = summarize(**document["evidence"])
    if not report["complete"] or fingerprint(report) != fingerprint(document["summary"]):
        raise ValueError("Incomplete or inconsistent summary")
    return report


def unique_fields(pairs, *, message="Duplicate JSON key"):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError(message)
    return fields


def parse_json(text, *, object_pairs_hook=unique_fields, nonfinite="Nonfinite number"):
    """Reject duplicate fields and all nonfinite values, including exponent overflow."""
    def finite_number(value):
        number = float(value)
        if not math.isfinite(number):
            raise ValueError(f"{nonfinite} {value}")
        return number

    return json.loads(text, object_pairs_hook=object_pairs_hook,
                      parse_float=finite_number, parse_constant=finite_number)


def read_json(path, *, object_pairs_hook=unique_fields):
    return parse_json(path.read_text(encoding="utf-8"), object_pairs_hook=object_pairs_hook)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--collect", type=Path, metavar="NEW_DIR",
                        help="Run five local build triplets and retain raw reports privately")
    action.add_argument("--jobs", action="store_true", help="Show per-job step durations and exclusions")
    action.add_argument("--check", type=Path, metavar="FILE", help="Validate a copy of the pinned report")
    args = parser.parse_args()
    if args.collect:
        directory = args.collect.resolve()
        collect_local(directory)
        result = local_report(load_local(directory))
    else:
        document = read_json(args.check or BASELINE)
        result = dict(baseline_id=BASELINE_ID, **verify(document))
        if args.jobs:
            result = {job["job_id"]: job_report(job) for job in document["evidence"]["jobs"]}
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.CalledProcessError, KeyError, TypeError, ValueError) as error:
        sys.exit(f"Baseline error: {error}")
