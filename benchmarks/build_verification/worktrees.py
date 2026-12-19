"""Check worktrees.json offline, or --collect NEW_DIR for five private Linux runs.

Use a full clone with T001's offline Cargo setup and anvil-rs on PATH.
Each sample creates an independent Git and Anvil project. The task runner
owns its target. A second worktree gets a changed-test target. The closing
workload runs the full Cargo suite directly in a third empty target.
Only repeated submits share the task's build directory and proof store.
Cargo metadata must resolve final outputs and intermediate artifacts to
the same per-role directory before any check. A proof lookup does not
repeat the original attempts or their retries.
Times include process startup. No candidate is enabled by this control.
Within a sample N, N/task is Anvil's check-runner/build-dir, N/changed-test
is changed-build and N/closing is closing-build. Each row references
<id>.log and direct runs also retain <id>.html. Inventory hashes use the
sorted multiset of test names, including ignored cases. Anvil's short
output identifies the binary, whose --list count must match the proof.
Workspace counts are observed result lines, including the nested child of
shared_resolver_explains_precedence_and_keeps_invalid_config_visible.
One ignored line requires a historical binary. Counts are not unique tests.
Workspace failures retain their elapsed cost and are excluded from paired
differences and successful medians. A failed preflight used fail-fast Cargo,
and two more were interrupted by generated Python bytecode. The report
retains those costs using the private logs' creation/modification clocks.
All five repetitions count toward cost. A failed workspace cannot supply
a workspace delta. Independent successful focused/repeated executions
still form a pair. Collection exits nonzero on any failed verification.
An interrupted sample stays in local.json under partial. Only completed
samples enter the summary. The evidence digest detects changes to the
reviewed data, not source authenticity.
"""
import argparse
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
import run

REPORT = Path(__file__).with_name("worktrees.json")
EVIDENCE_ID = "bc398fe8c7329462cdf6f125181c94ea09b46d4b0d783e0854800825b92bace1"
FOCUSED = "cargo test --locked -p anvil-cli --bin anvil-rs"
WORKSPACE = "cargo test --locked --workspace --no-fail-fast --timings"
FAULT = "tests::registered_commands_match_the_help_groups"


def results(log):
    cases = re.findall(r"^test (.+?) \.\.\. (ok|FAILED|ignored.*)$", log, re.MULTILINE)
    return (sorted(name for name, _ in cases),
            sorted(name for name, status in cases if status == "FAILED"),
            sum(not status.startswith("ignored") for _, status in cases))


def environment(directory):
    home = directory / "home"
    home.mkdir()
    env = {key: os.environ[key] for key in ("PATH", "RUSTUP_HOME", "CARGO_HOME") if key in os.environ}
    env.setdefault("RUSTUP_HOME", str(Path.home() / ".rustup"))
    env.setdefault("CARGO_HOME", str(Path.home() / ".cargo"))
    env.update(HOME=str(home), ANVIL_RS_HOME=str(directory / "state"),
               CARGO_NET_OFFLINE="true", CARGO_BUILD_JOBS="16", PYTHONDONTWRITEBYTECODE="1",
               GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0")
    (home / ".gitconfig").write_text("[user]\n name = Benchmark\n email = bench@example.test\n")
    return env


def output(directory, env, *command):
    return subprocess.check_output(command, cwd=directory, env=env, text=True).strip()


def identity(tree, env):
    commit, tree_id = output(tree, env, "git", "rev-parse", "HEAD", "HEAD^{tree}").splitlines()
    status = output(tree, env, "git", "status", "--porcelain", "-uall")
    if status:
        raise ValueError(f"Dirty trial worktree: {status[:500]}")
    return dict(commit=commit, tree=tree_id)


def commit_source(tree, env, content):
    (tree / run.SOURCE).write_bytes(content)
    dates = dict(GIT_AUTHOR_DATE="2026-12-01T00:00:00Z", GIT_COMMITTER_DATE="2026-12-01T00:00:00Z")
    output(tree, dict(env, **dates), "git", "commit", "-qm", "Verification fixture", "--", run.SOURCE)


def prepare(directory, env):
    source = directory / "source"
    output(directory, env, "git", "init", "-qb", "main", str(source))
    output(source, env, "git", "--no-replace-objects", "fetch", "-q", "--no-tags", str(run.ROOT), run.COMMIT)
    output(source, env, "git", "checkout", "-qB", "main", "FETCH_HEAD")
    init = json.loads(output(source, env, "anvil-rs", "init", "--json"))["data"]
    state = Path(init["state_dir"])
    if not state.resolve().is_relative_to(directory / "state"):
        raise ValueError("Expected disposable Anvil home")
    task = json.loads(output(source, env, "anvil-rs", "add", "Verification fixture", "--file",
                             run.SOURCE, "--check", FOCUSED, "--claim", "--actor", "tester", "--json"))["data"]
    edited = Path(task["worktree_path"])
    if task["base_sha"] != run.COMMIT or not edited.resolve().is_relative_to(directory):
        raise ValueError("Unexpected checkout")
    changed = run.edit((edited / run.SOURCE).read_bytes())
    commit_source(edited, env, changed)
    fault = directory / "changed-test"
    output(edited, env, "git", "worktree", "add", "-qd", str(fault), "HEAD")
    assertion = b"root.clone().debug_assert();"
    if changed.count(assertion) != 1:
        raise ValueError("Unexpected test source")
    commit_source(fault, env, changed.replace(assertion, b'panic!("planted failure");'))
    targets = {"task": state / "check-runner/build-dir", "changed-test": directory / "changed-build",
               "closing": directory / "closing-build"}
    return edited, fault, task["task_id"], targets


def elapsed(start):
    return round((time.perf_counter_ns() - start) / 1_000_000)


def checked_environment(tree, env, target):
    # Cargo can redirect intermediates via build.build-dir even with CARGO_TARGET_DIR.
    isolated = dict(env, CARGO_TARGET_DIR=str(target))
    metadata = json.loads(output(tree, isolated, "cargo", "metadata", "--locked",
                                 "--offline", "--no-deps", "--format-version=1"))
    if any(metadata.get(key) != str(target) for key in ("target_directory", "build_directory")):
        raise ValueError("Unexpected Cargo target or build directory")
    return isolated


def measure(logs, label, kind, tree, env, target, task_id, *, observation=None):
    """Gather actual proof metadata, or direct Cargo results, with a private raw log."""
    print(label, flush=True, file=sys.stderr)
    head = identity(tree, env)
    env = checked_environment(tree, env, target)
    direct = kind in ("workspace", "fault")
    command = ["anvil-rs", "submit", task_id, "--actor", "tester", "--wait", "--json"]
    if direct:
        command = (WORKSPACE if kind == "workspace" else FOCUSED + " --timings").split()
        del env["ANVIL_RS_HOME"]
    else:
        # Anvil replaces CARGO_TARGET_DIR when checking its clean copy.
        # Pin the separate Cargo intermediate setting there as well.
        env["CARGO_BUILD_BUILD_DIR"] = str(target)
        if kind != "reuse":
            command.append("--fresh")
    log = logs / f"{label}.log"
    # Preserve the result even on interruption or a later proof/artifact error.
    row = {} if observation is None else observation
    with log.open("wb") as stream:
        row.update(id=label, kind=kind, started_at=run.utc(), exit_code=None, **head)
        start = time.perf_counter_ns()
        try:
            process = subprocess.run(command, cwd=tree, env=env, stdout=stream, stderr=subprocess.STDOUT)
            row["exit_code"] = process.returncode
        finally:
            row.update(elapsed_ms=elapsed(start), completed_at=run.utc())
            stream.flush()
            row["log_sha256"] = run.sha(log.read_bytes())
    if direct:
        cases, failed, executed = results(log.read_text())
        html = target / "cargo-timings/cargo-timing.html"
        shutil.copyfile(html, logs / f"{label}.html")
        row.update(timing_sha256=run.sha(html.read_bytes()), reused=False, attempts=1)
    else:
        process.check_returncode()
        data = json.loads(log.read_text())["data"]
        check, = data["checks"]
        if (data["commit_sha"] != head["commit"] or data["tree_sha"] != head["tree"]
                or check["command"] != FOCUSED or check["exit_code"] != 0 or data["status"] != "done"):
            raise ValueError("Proof is not for the checked tree and command")
        row.update(reused=check["reused"], attempts=check["attempt_count"])
        binary, = [file for file in (target / "debug/deps").glob("anvil_rs-*") if os.access(file, os.X_OK)]
        if str(binary) not in check["output_extract"]:
            raise ValueError("Unexpected test target")
        listing = output(tree, env, str(binary), "--list")
        cases = sorted(line[:-6] for line in listing.splitlines() if line.endswith(": test"))
        if not cases or len(cases) != check["test_count"]:
            raise ValueError("Unexpected test count")
        executed, failed = (0 if check["reused"] else len(cases)), []
    if identity(tree, env) != head:
        raise ValueError("Trial checkout changed during verification")
    row.update(inventory=run.fingerprint(cases), discovered=len(cases), executed=executed, failed=failed)
    return row


def order(index):
    cold = ["focused", "workspace"]
    repeat = ["fresh", "reuse"]
    if index % 2 == 0:
        cold.reverse()
        repeat.reverse()
    return cold + ["fault"] + repeat


def workspace_check(sample):
    workspace, = [row for row in sample["checks"] if row["kind"] == "workspace"]
    return workspace


def save_progress(logs, evidence):
    temporary = logs / "local.json.tmp"
    temporary.write_text(json.dumps(evidence, indent=2) + "\n")
    temporary.replace(logs / "local.json")


def collect(logs):
    logs.mkdir(mode=0o700, parents=True)
    samples = []
    evidence = {"samples": samples}
    for index in range(1, run.SAMPLES + 1):
        started_at = run.utc()
        start = time.perf_counter_ns()
        with tempfile.TemporaryDirectory(dir=logs) as scratch:
            directory = Path(scratch)
            env = environment(directory)
            edited, fault, task_id, targets = prepare(directory, env)
            setup = elapsed(start)
            settings = dict(sha=run.COMMIT, source=run.SOURCE, edit_sha256=run.sha((edited / run.SOURCE).read_bytes()),
                            lockfiles={name: run.sha((edited / name).read_bytes())
                                       for name in ("Cargo.lock", "apps/web/package-lock.json")},
                            platform=platform.system(), architecture=platform.machine(), logical_cpus=os.cpu_count(),
                            rustc=output(edited, env, "rustc", "-vV").splitlines(),
                            cargo=output(edited, env, "cargo", "-V"), anvil=output(edited, env, "anvil-rs", "--version"),
                            anvil_sha256=run.sha(Path(shutil.which("anvil-rs")).read_bytes()),
                            profile="test", jobs=16, python_bytecode=False, cache="empty targets per sample, offline registry",
                            focused=FOCUSED, workspace=WORKSPACE, fault=FOCUSED + " --timings")
            if evidence.setdefault("settings", settings) != settings:
                raise ValueError("Mixed environments")
            checks = []
            evidence["partial"] = dict(started_at=started_at, setup_ms=setup, checks=checks)
            for kind in order(index):
                role = {"workspace": "closing", "fault": "changed-test"}.get(kind, "task")
                target = targets[role]
                if kind not in ("fresh", "reuse") and target.exists():
                    raise ValueError("Expected an empty target")
                row = dict(id=f"{index}-{kind}", kind=kind, target=f"{index}/{role}")
                checks.append(row)
                try:
                    measure(logs, row["id"], kind, fault if kind == "fault" else edited,
                            env, target, task_id, observation=row)
                finally:
                    save_progress(logs, evidence)
                if kind == "fault" and (row["failed"] != [FAULT] or not row["exit_code"]):
                    raise ValueError("Missing planted failure")
            cleanup_start = time.perf_counter_ns()
        samples.append(dict(evidence.pop("partial"), completed_at=run.utc(), cleanup_ms=elapsed(cleanup_start)))
        save_progress(logs, evidence)
    return evidence


def summarize(evidence):
    """Never pool proof lookups, fault injections and actual passing executions."""
    if "partial" in evidence:
        raise ValueError("Incomplete sample retained in local.json")
    settings = evidence["settings"]
    baseline = json.loads(run.BASELINE.read_text(), object_pairs_hook=run.unique_fields)
    run.verify(baseline)
    pinned = baseline["evidence"]["local"]["settings"]
    if (any(settings[key] != pinned[key] for key in (
            "sha", "source", "rustc", "cargo", "platform", "logical_cpus", "architecture", "lockfiles"))
            or settings["edit_sha256"] != pinned["incremental_sha256"]
            or settings["focused"] != FOCUSED or settings["workspace"] != WORKSPACE
            or settings["fault"] != FOCUSED + " --timings" or settings["jobs"] != 16
            or settings["profile"] != "test" or settings["python_bytecode"]):
        raise ValueError("Expected the pinned workload and runner")
    if len(evidence["samples"]) != run.SAMPLES:
        raise ValueError("Missing or unmatched samples")
    durations = {name: [] for name in ("setup", "cleanup", "focused", "workspace", "fresh", "reuse")}
    # Never pair across sample boundaries, even if one side failed.
    workspace_deltas = {}
    workspace_attempts = []
    excluded = {}
    inventories = {}
    heads = {}
    previous_end = 0
    runner_ms = retries = 0
    interruptions = 0
    for attempt in evidence.get("preflights", []):
        attempt_start, attempt_end = run.timestamp(attempt["started_at"]), run.timestamp(attempt["completed_at"])
        if attempt_start < previous_end or attempt_end <= attempt_start:
            raise ValueError("Inconsistent preflight clocks")
        previous_end = attempt_end
        excluded[attempt["id"]] = attempt["exclusion"]
        if not attempt["failed"]:
            interruptions += 1
        runner_ms += attempt_end - attempt_start
    for index, sample in enumerate(evidence["samples"], 1):
        start = run.timestamp(sample["started_at"])
        end = run.timestamp(sample["completed_at"])
        if start < previous_end or end <= start:
            raise ValueError("Invalid sample interval")
        if [check["kind"] for check in sample["checks"]] != order(index):
            raise ValueError("Missing, duplicate or unordered workload")
        workspace = workspace_check(sample)
        successful = workspace["exit_code"] == 0
        for name in ("setup", "cleanup"):
            duration = sample[name + "_ms"]
            if duration < 0:
                raise ValueError("Invalid setup or cleanup")
            durations[name].append(duration)
        runner_ms += end - start
        previous_end = start + sample["setup_ms"]
        for row in sample["checks"]:
            kind = row["kind"]
            label = f"{index}-{kind}"
            role = {"workspace": "closing", "fault": "changed-test"}.get(kind, "task")
            if row["id"] != label or row["target"] != f"{index}/{role}":
                raise ValueError(f"Wrong sample or target: {label}")
            begin = run.timestamp(row["started_at"])
            finish = run.timestamp(row["completed_at"])
            if (begin < previous_end - 1 or finish <= begin or row["elapsed_ms"] <= 0
                    or abs(finish - begin - row["elapsed_ms"]) > 100):
                raise ValueError(f"Inconsistent timing: {label}")
            previous_end = finish
            source = "changed-test" if kind == "fault" else "edit"
            head = row["commit"], row["tree"]
            if heads.setdefault(source, head) != head:
                raise ValueError(f"Unexpected commit or tree: {label}")
            suite = "workspace" if kind == "workspace" else "focused"
            inventory = row["inventory"], row["discovered"]
            if row["discovered"] <= 0 or inventories.setdefault(suite, inventory) != inventory:
                raise ValueError(f"Mixed test inventories: {label}")
            expected = row["discovered"] - int(kind == "workspace")
            if (row["reused"] != (kind == "reuse") or row["attempts"] < 1
                    or row["executed"] != (0 if kind == "reuse" else expected)):
                raise ValueError(f"Wrong test execution or reuse: {label}")
            if not row["reused"]:
                retries += row["attempts"] - 1
            if kind == "fault":
                if row["exit_code"] != 101 or row["failed"] != [FAULT]:
                    raise ValueError("Expected exactly the planted Cargo failure")
            elif kind == "workspace" and row["exit_code"] == 101 and row["failed"]:
                excluded[label] = row["failed"]
            elif row["exit_code"] != 0 or row["failed"]:
                raise ValueError(f"Unsuccessful sample: {label}")
            else:
                durations[kind].append(row["elapsed_ms"])
        workspace_attempts.append(workspace["elapsed_ms"])
        if successful:
            workspace_deltas[workspace["id"]] = workspace["elapsed_ms"] - durations["focused"][-1]
        if previous_end + sample["cleanup_ms"] > end + 1:
            raise ValueError("Cleanup outside sample")
        previous_end = end
    if any(left == right for left, right in zip(heads["edit"], heads["changed-test"])):
        raise ValueError("Expected distinct changed-test commit and tree")
    if inventories["workspace"][1] <= inventories["focused"][1]:
        raise ValueError("Expected full workspace coverage")
    return dict(
        **{name: run.metrics(values) for name, values in durations.items()},
        repeat_minus_focused_ms=[fresh - cold for fresh, cold in zip(durations["fresh"], durations["focused"])],
        workspace_attempts=run.metrics(workspace_attempts), workspace_minus_focused_ms=workspace_deltas,
        runner_minutes=round(runner_ms / 60000, 3), cache_hit_rate=None, transferred_bytes=0,
        failures=len(excluded) - interruptions, interrupted=interruptions, excluded=excluded,
        retries=retries, workspace_comparison_complete=len(workspace_deltas) == run.SAMPLES,
        proof_reuses=len(workspace_attempts), detected_faults=len(workspace_attempts),
    )


def verify(document):
    if (set(document) != {"evidence_id", "evidence", "summary"} or document["evidence_id"] != EVIDENCE_ID
            or run.fingerprint(document["evidence"]) != EVIDENCE_ID):
        raise ValueError("Unrecognized measurement set or modified evidence")
    summary = summarize(document["evidence"])
    if run.fingerprint(summary) != run.fingerprint(document["summary"]):
        raise ValueError("Inconsistent summary")
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--check", type=Path, default=REPORT, help="Validate a copy of the pinned control")
    action.add_argument("--collect", type=Path, metavar="NEW_DIR", help="Retain logs and local.json privately")
    args = parser.parse_args()
    if args.collect:
        report = summarize(collect(args.collect.resolve()))
    else:
        report = verify(json.loads(args.check.read_text(), object_pairs_hook=run.unique_fields))
    print(json.dumps(report, indent=2))
    if args.collect and report["failures"]:
        sys.exit("Failed checks retained in local.json")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(f"Worktree verification error: {error}")
