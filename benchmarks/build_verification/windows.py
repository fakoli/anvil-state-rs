"""Verify the Windows archive observations offline with Python 3.11+.

    python3 benchmarks/build_verification/windows.py

The draft workflow at TRIAL_HEAD pins the exact collector and unmodified
control workflow at SOURCE. The temporary jobs require a same-repository
draft PR on the exact trial branch. They are not part of the default CI.
To inspect or stage a fresh run, use a full clone. If the trial history
is missing after squash, fetch it first. The default report needs no Git.

    git fetch origin refs/pull/198/head
    python3 benchmarks/build_verification/windows.py --prepare target/windows-review

Preparation verifies the historical collector, control and workflow, then
writes only draft-workflow.txt in a new directory. It never launches CI.
A hosted rerun requires a separately reviewed draft with this temporary
workflow and the same pinned checkout. The consumer preparation step fetches
locked dependencies for offline tests and loads Rust and PowerShell tools.
The original four failed tests are retained. Logs establish their names
and exit status, not the causes of the live Cargo or timeout failures.

The cold producer builds the debug archive once, verifies the inventory
against T004, runs Cargo doctests, proof cases, isolated debug batch and
release gates, then uploads only the archive and manifest. Every consumer
uses a fresh hosted Windows VM and target at the same path, required for
compile-time Cargo binary paths. No shared cache is restored or saved.

The observed layout rows start when the previous wave finishes. Each
includes queue, setup, download, manifest verification, extraction, tests
and teardown. Elapsed time ends at the last job completion. Runner time
sums job intervals and excludes queues. Adding the common prefix once to
each row projects a standalone comparison. It does not give fresh build
measurements, six-job CI durations, billed minutes or a comparison against
stock Cargo. The archive size is payload bytes. The artifact size includes the
manifest and ZIP packaging. Protocol overhead is unknown.

To audit each job, use its run_id, run_attempt and id in GitHub Actions.
Transfer and setup clocks are from the jobs API. The job log contains the
artifact byte count and digest, and T006_REPORT contains the UTC collector
interval and elapsed commands. The producer sorts discovered binary/name
pairs, then removes ignored and deferred cases. Each character of assignment
is that runnable ordinal's shard. A worker emits only ordinals with a PASS
after checking all binary/name/status triples and the nested resolver case.
Source hashes detect edits to the reviewed records and do not authenticate
GitHub or replace direct verification of logs while available.
"""
import argparse
import json
from pathlib import Path
import re
import runpy
import statistics
import subprocess
from types import SimpleNamespace

BASE = Path(__file__).resolve().parent
runner = SimpleNamespace(**runpy.run_path(str(BASE / "test_runner.py")))
baseline = SimpleNamespace(**runpy.run_path(str(BASE / "run.py")))
SOURCE = "898a86394df5a7c50c80331ae9d554bc291710d5"
FIRST_HEAD = "98fab9adc3a4698bdb45142cbca56ed1664ae76f"
TRIAL_HEAD = "56e1d6674cb240229e96e3a256c994fa75acdc2f"
EVIDENCE_ID = "de426343ae3be712b5b60cf3b1296259adadbe58162ee4c14b8e73ddcae8f561"
WIDTHS = (1, 2, 2, 1, 1, 2, 2, 1, 1, 2)


def prerequisite():
    document = json.loads(runner.REPORT.read_text(encoding="utf-8"), object_pairs_hook=runner.unique_fields)
    if not runner.verify(document)["Windows"]["parity"]:
        raise ValueError("T004 Windows parity prerequisite failed")
    return next(row for row in document["evidence"] if row["system"] == "Windows")


def coverage(size, workers, width):
    if width not in (1, 2):
        raise ValueError("unknown worker count")
    parts = [0] if width == 1 else [1, 2]
    runner.parity(parts, [worker["part"] for worker in workers])
    passed = []
    for worker in workers:
        if type(worker["part"]) is not int or worker["conclusion"] != "success" or not worker["passed"]:
            raise ValueError("unsuccessful or empty partition")
        if any(type(index) is not int for index in worker["passed"]):
            raise ValueError("invalid ordinal")
        passed.extend(worker["passed"])
    runner.parity(list(range(size)), passed)


def executed(output, roster, part):
    """Require one result per binary and name, including ignored and deferred SKIPs."""
    seen = []
    for line in output.splitlines():
        match = re.fullmatch(r"\s*(PASS|SKIP|FAIL) \[[^]]+\]\s+(\S+) (.+)", line)
        if match:
            seen.append((match[2], match[3], match[1]))
    expected = [(binary, name, "PASS" if owner and (not part or owner == part) else "SKIP")
                for binary, name, owner in roster]
    runner.parity(expected, seen)
    ordinal = {(binary, name): i for i, (binary, name, _) in
               enumerate(row for row in roster if row[2])}
    if (*runner.RESOLVER[:2], "PASS") in seen:
        runner.verify_child(output, "nextest")
    return sorted(ordinal[binary, name] for binary, name, status in seen if status == "PASS")


def timing(eligible_at, jobs):
    """Keep the parallel critical path separate from the summed runner cost."""
    eligible = baseline.timestamp(eligible_at)
    queues, transfers, durations, finishes = [], [], [], []
    for job in jobs:
        created = baseline.timestamp(job["created_at"])
        start = baseline.timestamp(job["started_at"])
        end = baseline.timestamp(job["completed_at"])
        sent = baseline.timestamp(job["transfer"]["started_at"])
        received = baseline.timestamp(job["transfer"]["completed_at"])
        if (not max(eligible, created) <= start <= sent <= received <= end
                or not 0 < job["execute_ms"] <= end - start - (received - sent) + 1000):
            raise ValueError("invalid job, transfer or measurement interval")
        queues.append(start - max(eligible, created))
        transfers.append(received - sent)
        durations.append(end - start)
        finishes.append(end)
    return dict(last_ms=max(finishes) - eligible, runner_ms=sum(durations),
                slowest_worker_ms=max(durations), slowest_execution_ms=max(job["execute_ms"] for job in jobs),
                queue_ms=queues, transfer_ms=transfers)


def compare(samples, key, prefix_ms=0):
    groups = {layout: [sample[key] + prefix_ms for sample in samples if sample["layout"] == layout]
              for layout in ["single", "partitioned"]}
    single, partitioned = groups.values()
    changes = [b - a for a, b in zip(single, partitioned, strict=True)]
    return dict(single=runner.metrics(single), partitioned=runner.metrics(partitioned),
                partitioned_minus_single_ms=changes, wins=sum(value < 0 for value in changes),
                median_change_pct=round(100 * (statistics.median(partitioned) / statistics.median(single) - 1), 3))


def validate_build(build, reference):
    identity = build["identity"]
    if (identity["sha"] != SOURCE or identity["nextest"] != runner.VERSION
            or any(identity[k] != reference[k] for k in ("system", "arch", "cpus", "cargo", "rustc", "workflow", "lock"))
            or build["discovery"] != reference["discovery"]["sha256"]
            or build["selection"] != runner.DEBUG_SHA256["Windows"]
            or len(build["assignment"]) != reference["debug"]["runnable"]
            or set(build["assignment"]) != {"1", "2"}):
        raise ValueError("changed build, inventory or runner")
    for gate in ("proof", "batch", "release"):
        expected = reference["gates"][gate + "-cargo"]
        actual = build["gates"][gate]
        if any(actual[k] != expected[k] for k in ["count", "sha256"]) or actual["elapsed_ms"] <= 0:
            raise ValueError("missing or incompatible dedicated gate")
    if (build["archive_bytes"] <= 0 or min(build["archive_ms"], build["list_ms"], build["docs_ms"]) <= 0
            or any(not re.fullmatch("[a-f0-9]{64}", build[key]) for key in ("manifest", "archive"))):
        raise ValueError("invalid archive or gate timing")


def validate_job(job, name, build, head):
    transfer = job["transfer"]
    if (job["name"] != name or job["head_sha"] != head or job["labels"] != ["windows-latest"]
            or job["conclusion"] != "success" or transfer["conclusion"] != "success"
            or transfer["name"] != ("Upload" if name == "T006 build" else "Download") + " Windows archive"
            or transfer["bytes"] <= build["archive_bytes"]
            or not re.fullmatch("[0-9a-f]{64}", transfer["sha256"])
            or any(transfer[k] != build["transfer"][k] for k in ["bytes", "sha256"])
            or str(job["run_id"]) != build["identity"]["run"]
            or str(job["run_attempt"]) != build["identity"]["attempt"]
            or any(job[k] != build[k] for k in ["identity", "manifest", "archive", "archive_bytes"])):
        raise ValueError("unsuccessful or mismatched source")
    if name != "T006 build":
        setup = job["setup"]
        if (setup["name"] != "Prepare offline Cargo checks and Windows process tools"
                or setup["conclusion"] != "success"
                or not baseline.timestamp(job["started_at"]) <= baseline.timestamp(setup["started_at"])
                < baseline.timestamp(setup["completed_at"]) <= baseline.timestamp(transfer["started_at"])):
            raise ValueError("missing consumer setup")
    begin, finish = (baseline.timestamp(job[k]) for k in ["measure_start", "measure_end"])
    if not (baseline.timestamp(job["started_at"]) <= begin < finish <= baseline.timestamp(job["completed_at"]) + 1000
            and 0 < job["execute_ms"] <= finish - begin + 2):
        raise ValueError("invalid collector timing")
    # GitHub's transfer times are only precise to the second.
    if (name == "T006 build" and finish > baseline.timestamp(transfer["started_at"]) + 1000
            or name != "T006 build" and begin < baseline.timestamp(transfer["completed_at"]) - 1000):
        raise ValueError("invalid collector timing")


def summarize(evidence):
    reference = prerequisite()
    build, jobs = evidence["build"], evidence["workers"]
    validate_build(build, reference)
    if evidence["head"] != TRIAL_HEAD:
        raise ValueError("unrecognized trial revision")
    validate_job(build, "T006 build", build, evidence["head"])
    if (len(jobs) != sum(WIDTHS) or len({j["id"] for j in [build, *jobs]}) != len(jobs) + 1
            or build["execute_ms"] != (sum(build[k] for k in ["archive_ms", "docs_ms", "list_ms"])
                                       + sum(g["elapsed_ms"] for g in build["gates"].values()))):
        raise ValueError("incomplete, duplicate or mixed trial")
    excluded = evidence["excluded"]["jobs"]
    original, failed = excluded
    validate_build(original, reference)
    validate_job(original, "T006 build", original, FIRST_HEAD)
    if (evidence["excluded"]["skipped_waves"] != 9 or failed["name"] != "T006 wave 1 part 0"
            or failed["conclusion"] != "failure" or failed["exit_code"] != 100 or len(failed["failed_cases"]) != 4
            or failed["run_id"] == build["run_id"] or failed["run_id"] != original["run_id"]
            or failed["head_sha"] != FIRST_HEAD or failed["transfer"]["sha256"] != original["transfer"]["sha256"]):
        raise ValueError("missing failed attempt")
    excluded_ms = sum(baseline.timestamp(job["completed_at"]) - baseline.timestamp(job["started_at"])
                      for job in (original, failed))
    prefix = timing(evidence["created_at"], [build])
    eligible = build["completed_at"]
    samples = []
    assignment = build["assignment"]
    offset = 0
    for wave, width in enumerate(WIDTHS, 1):
        group = jobs[offset:offset + width]
        offset += width
        coverage(len(assignment), group, width)
        for job in group:
            part = job["part"]
            validate_job(job, f"T006 wave {wave} part {part}", build, evidence["head"])
            if job["passed"] != [i for i, owner in enumerate(assignment) if not part or int(owner) == part]:
                raise ValueError("incorrect partition assignment")
        cost = timing(eligible, group)
        samples.append(dict(wave=wave, pair=(wave + 1) // 2, layout="single" if width == 1 else "partitioned",
                            runner_minutes=round(cost["runner_ms"] / 60000, 3),
                            setup_ms=[baseline.timestamp(j["setup"]["completed_at"]) -
                                      baseline.timestamp(j["setup"]["started_at"]) for j in group],
                            artifact_download_bytes=width * build["transfer"]["bytes"], **cost))
        eligible = max(job["completed_at"] for job in group)
    trial_ms = prefix["runner_ms"] + sum(row["runner_ms"] for row in samples)
    elapsed = compare(samples, "last_ms")
    cost = compare(samples, "runner_ms")
    cost_regressed = cost["partitioned"]["median_ms"] > cost["single"]["median_ms"]
    target_missed = (elapsed["wins"] < 4 or
                     10 * elapsed["partitioned"]["median_ms"] > 9 * elapsed["single"]["median_ms"])
    return dict(decision="reject" if cost_regressed or target_missed else "inconclusive",
                cost_regressed=cost_regressed, elapsed_target_missed=target_missed,
                windows_parity=True, eligible_pairs=len(samples) // 2,
                failures=sum(job["conclusion"] != "success" for job in excluded),
                retries=len({job["run_id"] for job in excluded}),
                excluded_runner_minutes=round(excluded_ms / 60000, 3),
                successful_runner_minutes=round(trial_ms / 60000, 3),
                common_build=prefix, artifact_upload_bytes=build["transfer"]["bytes"], samples=samples,
                through_last=elapsed, runner=cost,
                projected_through_last=compare(samples, "last_ms", prefix["last_ms"]),
                projected_runner=compare(samples, "runner_ms", prefix["runner_ms"]),
                total_runner_minutes=round((trial_ms + excluded_ms) / 60000, 3),
                successful_elapsed_ms=baseline.timestamp(eligible) - baseline.timestamp(evidence["created_at"]),
                default_changed=False, shared_cache=False)


def verify(document):
    evidence = document["evidence"]
    if baseline.fingerprint(evidence) != EVIDENCE_ID:
        raise ValueError("unrecognized evidence")
    expected = summarize(evidence)
    if document != dict(evidence=evidence, summary=expected):
        raise ValueError("inconsistent report")
    return expected


def load():
    return json.loads((BASE / "windows.json").read_text(encoding="utf-8"), object_pairs_hook=runner.unique_fields)


def historical_files():
    prerequisite()
    workflow = ".github/workflows/ci.yml"
    def read_blob(commit, path, expected):
        data = subprocess.check_output(["git", "--no-replace-objects", "cat-file", "blob", f"{commit}:{path}"],
                                       cwd=runner.ROOT)
        if runner.sha(data) != expected:
            raise ValueError(f"Unexpected historical file at {commit} for {path}")
        return data

    read_blob(SOURCE, workflow, runner.WORKFLOW_SHA256)

    read_blob(SOURCE, "benchmarks/build_verification/windows.py",
              "8c01b49a52e967cc209b43a69ef3dd7153d71c2a96f16fe43912f069326443a6")
    return read_blob(TRIAL_HEAD, workflow, "c8ed49f4a41aaf6e2af3dd48b11a27bac46f10fa4fcfa4a74fef7bfa468c7f4a")


def prepare(directory):
    workflow = historical_files()
    directory.mkdir(mode=0o700, parents=True)
    (directory / "draft-workflow.txt").write_bytes(workflow)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--prepare", type=Path, metavar="NEW_DIRECTORY")
    args = parser.parse_args()
    if args.prepare:
        prepare(args.prepare)
    else:
        print(json.dumps(verify(load()), indent=2))
