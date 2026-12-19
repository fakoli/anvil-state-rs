"""Check compiler_cache.json offline or use --collect NEW_DIR on the T002 Linux host.

Put the official sccache v0.21.0 x86_64-unknown-linux-musl binary on PATH.
Archive SHA256 178e37c0b0d48f8f95f72b6ea9e1f2c1327be93822dc98de36d25c851dc65c80.
Use a short new private path for Unix sockets. Keep logs and local.json local.
Only this process's temporary cache is eligible. Never import cache artifacts.
Use a config-free CARGO_HOME with the offline registry and no ancestor Cargo
config. Set CARGO_HOME explicitly if a custom launcher normally supplies it.
Collection runs Cargo from the Rust toolchain to avoid launcher overrides.

Run T002's focused binary directly with Cargo timings in fresh targets. No
doctests, ignored cases, serial gates, proof reuse or workspace closing checks
belong to this binary. Retain T002's failed workspace result separately.
Compare five alternating pairs after one cold fill. Check the planted failure
on each side. Change compiler flags in a new namespace, then corrupt an
artifact in the original namespace to exercise cold fallback. An unexpected
failure stops collection, preserving the partial run for diagnosis.

Each id identifies .log, .html and (when wrapped) .stats.json. Cargo wall
times include tests and linking. The last binary's compile+link span cannot
isolate linking alone. Trial wall times additionally include cache validation,
server lifecycle and evidence capture, excluding common checkout preparation
and cleanup. Keep sccache's compile_fails distinct from cache errors and the
Cargo exit status. The failed cold preflight used CARGO_INCREMENTAL=1 alone.
SCCACHE_ALLOW_INCREMENTAL=1 preserves that setting on both sides while caching
only non-incremental work on the candidate. The preflight log is separate
from the completed trial. Runner minutes sum measured trial time, including
fault checks and the failed preflight. Retrying the cold fill counts once,
outside the five pairs. Hit rate covers all warm hits and misses, excluding
non-cacheable requests and compiler failures. All cache traffic stays local.
A digest detects edits, not source authenticity.
"""
import argparse
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile
import time

sys.dont_write_bytecode = True
import run
import worktrees

REPORT = Path(__file__).with_suffix(".json")
EVIDENCE_ID = "e3a600a7054a4c90c50187c95e39dfd04be050040013a6285b5e4fd12a58434e"
BINARY_SHA256 = "0d9adcd5f95857aa5a4e04bd9db0d22e95c9f0c395f34f9a85d40e7e233c0889"
CHANGED_FLAGS = "--cfg cache_isolation_probe"
OUTAGE = "artifact digest mismatch"


def schedule():
    yield "cold"
    for index in range(1, run.SAMPLES + 1):
        for side in (("control", "cached") if index % 2 else ("cached", "control")):
            yield f"{index}-{side}"
    yield from ("fault-control", "fault-cached", "incompatible", "fallback")


def reference():
    document = json.loads(worktrees.REPORT.read_text(), object_pairs_hook=run.unique_fields)
    worktrees.verify(document)
    checks = document["evidence"]["samples"][0]["checks"]
    return document["evidence"]["settings"], {row["kind"]: row for row in checks}


def namespace(settings):
    return run.fingerprint(settings)


def manifest(directory):
    """The trusted reference lives in memory, outside this disposable disk cache."""
    if directory.is_symlink():
        raise ValueError("Unsafe cache root")
    entries = {}
    for path in sorted(directory.rglob("*")):
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ValueError("Unsafe cache entry")
        if path.is_file():
            entries[str(path.relative_to(directory))] = run.sha(path.read_bytes())
    return run.fingerprint(entries)


def check_inventory(log, expected):
    names, _, executed = worktrees.results(log)
    if (not names or len(set(names)) != len(names) or executed != len(names)
            or executed != expected["executed"] or run.fingerprint(names) != expected["inventory"]):
        raise ValueError("Expected exactly the pinned focused tests")


def isolate_cargo(tree, env, *other_trees):
    # Cargo [env] with force=true can override a private socket or cache even
    # when the invoking process explicitly supplies those variables.
    tree = tree.resolve()
    home = (tree / env["CARGO_HOME"]).resolve()
    directories = {home}
    for checkout in (tree, *other_trees):
        checkout = checkout.resolve()
        directories.update(parent / ".cargo" for parent in (checkout, *checkout.parents))
    for directory in directories:
        for name in ("config", "config.toml"):
            try:
                (directory / name).lstat()
            except FileNotFoundError:
                continue
            raise ValueError("Ambient Cargo config could redirect the trial")
    tools = Path(worktrees.output(tree, env, "rustc", "--print", "sysroot")) / "bin"
    if (not tools.is_absolute() or os.pathsep in str(tools)
            or not (tools / "cargo").is_file() or not os.access(tools / "cargo", os.X_OK)):
        raise ValueError("Expected toolchain Cargo")
    env.update(CARGO_HOME=str(home), PATH=str(tools) + os.pathsep + env["PATH"])


def settings_for(tree, env):
    rustc = worktrees.output(tree, env, "rustc", "-vV").splitlines()
    target, = [line.removeprefix("host: ") for line in rustc if line.startswith("host: ")]
    return dict(sha=run.COMMIT, source=run.SOURCE, edit_sha256=run.sha((tree / run.SOURCE).read_bytes()),
                lockfiles={name: run.sha((tree / name).read_bytes())
                           for name in ("Cargo.lock", "apps/web/package-lock.json")},
                platform=platform.system(), architecture=platform.machine(), logical_cpus=os.cpu_count(),
                rustc=rustc, target=target, cargo=worktrees.output(tree, env, "cargo", "-V"),
                profile="test", jobs=16, incremental="1", allow_incremental="1", rustflags="", sccache_sha256=BINARY_SHA256,
                command=worktrees.FOCUSED + " --timings", worktrees_id=worktrees.EVIDENCE_ID)


def statistics(logs, row, tree, env):
    raw = worktrees.output(tree, env, env["RUSTC_WRAPPER"], "--show-stats", "--stats-format", "json")
    (logs / (row["id"] + ".stats.json")).write_text(raw)
    row["stats_sha256"] = run.sha(raw.encode())
    data = json.loads(raw)
    if data["cache_location"] != f'Local disk: "{env["SCCACHE_DIR"]}"':
        raise ValueError("Expected only the private disk cache")
    return compiler_counts(data["stats"])


def compiler_counts(stats):
    return dict(requests=stats["compile_requests"], hits=sum(stats["cache_hits"]["counts"].values()),
                misses=sum(stats["cache_misses"]["counts"].values()),
                rust_hits=stats["cache_hits"]["counts"].get("Rust", 0),
                rust_misses=stats["cache_misses"]["counts"].get("Rust", 0),
                compile_fails=stats["compile_fails"],
                non_cacheable=stats["requests_not_cacheable"], reasons=stats["not_cached"],
                non_compile=stats["requests_not_compile"], unsupported=stats["requests_unsupported_compiler"],
                errors=sum(stats["cache_errors"]["counts"].values()) + stats["cache_read_errors"]
                + stats["cache_write_errors"] + stats["cache_timeouts"])


def measure(logs, row, tree, env, target, expected):
    # T002's direct "fault" path runs the focused command on whichever tree is supplied.
    worktrees.measure(logs, row["id"], "fault", tree, env, target, None, observation=row)
    row.pop("kind")
    check_inventory((logs / (row["id"] + ".log")).read_text(), expected)
    report = (logs / (row["id"] + ".html")).read_text()
    units, _ = json.JSONDecoder().raw_decode(report.partition("const UNIT_DATA = ")[2])
    binary, = [unit for unit in units if unit["name"] == "anvil-cli"]
    row["compile_link_ms"] = round(binary["duration"] * 1000)


def trial(logs, root, manifests, row, tree, env, settings, expected, binary):
    label = row["id"]
    target = tree.parent / (label + "-build")
    if target.exists():
        raise ValueError("Expected an empty target")
    env.update(RUSTC_WRAPPER="", RUSTC_WORKSPACE_WRAPPER="",
               CARGO_INCREMENTAL=settings["incremental"], RUSTFLAGS=settings["rustflags"],
               RUSTC=str(Path(worktrees.output(tree, env, "rustc", "--print", "sysroot")) / "bin/rustc"))
    row.update(target=label, namespace=None, stats=None, outage=None)
    if label.endswith("-control"):
        measure(logs, row, tree, env, target, expected)
        return
    key = namespace(settings)
    cache = root / key
    if label == "fallback":
        if manifest(cache) != manifests[key]:
            raise ValueError("Unexpected corruption before fallback test")
        artifact = next(path for path in cache.rglob("*") if path.is_file() and path.name != "CACHEDIR.TAG")
        artifact.unlink()
        with artifact.open("xb") as stream:
            stream.write(b"invalid")
    if key in manifests and manifest(cache) != manifests[key]:
        row["outage"] = OUTAGE
        measure(logs, row, tree, env, target, expected)
        return
    if key not in manifests:
        cache.mkdir(mode=0o700)
    socket = root / ("s" + label)
    wrapped = dict(env, SCCACHE_ALLOW_INCREMENTAL=settings["allow_incremental"], SCCACHE_DIR=str(cache),
                   SCCACHE_SERVER_UDS=str(socket), RUSTC_WRAPPER=binary)
    try:
        worktrees.output(tree, wrapped, binary, "--start-server")
    except (OSError, subprocess.CalledProcessError):
        row["outage"] = "private server failed to start"
        measure(logs, row, tree, env, target, expected)
        return
    row["namespace"] = key
    try:
        if not socket.is_socket():
            raise ValueError("Private server socket unavailable")
        measure(logs, row, tree, wrapped, target, expected)
        row["stats"] = statistics(logs, row, tree, wrapped)
    finally:
        worktrees.output(tree, wrapped, binary, "--stop-server")
    manifests[key] = manifest(cache)


def collect(logs):
    binary = shutil.which("sccache")
    if not binary or run.sha(Path(binary).read_bytes()) != BINARY_SHA256:
        raise ValueError("Use the pinned sccache executable")
    binary = str(Path(binary).resolve())
    logs.mkdir(mode=0o700, parents=True)
    evidence = {"samples": []}
    manifests = {}
    pinned, checks = reference()
    with tempfile.TemporaryDirectory(dir=logs) as private:
        for label in schedule():
            with tempfile.TemporaryDirectory(dir=private) as scratch:
                env = worktrees.environment(Path(scratch))
                edited, fault, _, _ = worktrees.prepare(Path(scratch), env)
                isolate_cargo(edited, env, fault)
                settings = settings_for(edited, env)
                if (any(settings[key] != pinned[key] for key in settings.keys() & pinned.keys())
                        or evidence.setdefault("settings", settings) != settings):
                    raise ValueError("Changed pinned environment")
                if label == "incompatible":
                    settings = dict(settings, rustflags=CHANGED_FLAGS)
                broken = label.startswith("fault-")
                tree = fault if broken else edited
                expected = checks["fault" if broken else "focused"]
                row = {"id": label}
                evidence["partial"] = row
                start = time.perf_counter_ns()
                try:
                    trial(logs, Path(private), manifests, row, tree, env, settings, expected, binary)
                    if (row["exit_code"], row["failed"]) != (expected["exit_code"], expected["failed"]):
                        raise ValueError(f"{label}: Cargo exited {row['exit_code']}, failures {row['failed']}")
                    if row["outage"] and label != "fallback":
                        raise ValueError(f"{label}: {row['outage']}, clean Cargo exited {row['exit_code']}")
                    evidence["samples"].append(evidence.pop("partial"))
                finally:
                    row["trial_ms"] = worktrees.elapsed(start)
                    worktrees.save_progress(logs, evidence)
    return evidence


def validate_stats(row, settings):
    label = row["id"]
    stats = row["stats"]
    if label == "fallback" or label.endswith("-control"):
        if (stats is not None or row["namespace"] is not None or "stats_sha256" in row
                or row["outage"] != (OUTAGE if label == "fallback" else None)):
            raise ValueError(f"Expected a clean control: {label}")
        return
    if label == "incompatible":
        settings = dict(settings, rustflags=CHANGED_FLAGS)
    if (row["namespace"] != namespace(settings) or row["outage"] is not None
            or not stats or not row.get("stats_sha256")):
        raise ValueError(f"Missing or incompatible cache: {label}")
    if (any(type(value) is not int or value < 0 for key, value in stats.items() if key != "reasons")
            or stats["errors"] or stats["unsupported"]
            or stats["requests"] != sum(stats[key] for key in (
                "non_compile", "hits", "misses", "non_cacheable", "compile_fails"))
            or sum(stats["reasons"].values()) != stats["non_cacheable"]
            or stats["rust_hits"] > stats["hits"] or stats["rust_misses"] > stats["misses"]
            or not stats["reasons"].get("incremental")):
        raise ValueError(f"Invalid compiler statistics: {label}")
    if label in ("cold", "incompatible"):
        if stats["hits"] or not stats["rust_misses"]:
            raise ValueError(f"Expected cold cache: {label}")
    elif not stats["rust_hits"]:
        raise ValueError(f"No measured Rust reuse: {label}")


def summarize(evidence):
    pinned, checks = reference()
    settings = evidence["settings"]
    if (any(settings[key] != pinned[key] for key in (
            "sha", "source", "edit_sha256", "lockfiles", "platform", "architecture",
            "logical_cpus", "rustc", "cargo", "profile", "jobs"))
            or settings["command"] != pinned["fault"] or settings["worktrees_id"] != worktrees.EVIDENCE_ID
            or settings["sccache_sha256"] != BINARY_SHA256 or settings["rustflags"] != ""
            or settings["incremental"] != "1" or settings["allow_incremental"] != "1"
            or "host: " + settings["target"] not in settings["rustc"]):
        raise ValueError("Expected T002 source, toolchain, platform and binary")
    if "partial" in evidence or [row["id"] for row in evidence["samples"]] != list(schedule()):
        raise ValueError("Missing or unordered workload")
    previous_end = 0
    excluded = {}
    preflights = evidence.get("preflights", [])
    for failure in preflights:
        start, end = run.timestamp(failure["started_at"]), run.timestamp(failure["completed_at"])
        if (not failure["exit_code"] or not failure["log_sha256"] or not failure["reason"]
                or failure["id"] in excluded or start < previous_end or end <= start
                or abs(end - start - failure["elapsed_ms"]) > 100
                or not 0 < failure["elapsed_ms"] <= failure["trial_ms"]):
            raise ValueError("Missing failed preflight evidence")
        previous_end = end
        excluded[failure["id"]] = failure["reason"]
    pairs = {"control": [], "cached": []}
    for row in evidence["samples"]:
        label = row["id"]
        expected = checks["fault" if label.startswith("fault-") else "focused"]
        if (row["target"] != label or not row["log_sha256"] or not row["timing_sha256"]
                or any(row[key] != expected[key] for key in (
                    "commit", "tree", "inventory", "discovered", "executed", "failed", "exit_code"))
                or row["reused"] or row["attempts"] != 1):
            raise ValueError(f"Unexpected workload or outcome: {label}")
        start, end = run.timestamp(row["started_at"]), run.timestamp(row["completed_at"])
        if (start < previous_end or end <= start or abs(end - start - row["elapsed_ms"]) > 100
                or not 0 < row["compile_link_ms"] <= row["elapsed_ms"] <= row["trial_ms"]):
            raise ValueError(f"Unexpected timings: {label}")
        previous_end = end
        validate_stats(row, settings)
        if label[0].isdigit():
            pairs[label.split("-")[1]].append(row)
    summary = {}
    for side, samples in pairs.items():
        summary[side] = run.metrics([row["elapsed_ms"] for row in samples])
        summary[side + "_trial"] = run.metrics([row["trial_ms"] for row in samples])
        summary[side + "_compile_link"] = run.metrics([row["compile_link_ms"] for row in samples])
    for field, prefix in (("elapsed_ms", ""), ("trial_ms", "trial_")):
        differences = [cached[field] - control[field]
                       for control, cached in zip(pairs["control"], pairs["cached"], strict=True)]
        summary[prefix + "cached_minus_control_ms"] = differences
        summary[prefix + "wins"] = sum(delta < 0 for delta in differences)
    summary["trial_reduction_pct"] = round(
        100 * (1 - summary["cached_trial"]["median_ms"] / summary["control_trial"]["median_ms"]), 2)
    counts = {field: sum(row["stats"][field] for row in pairs["cached"])
              for field in ("hits", "misses", "rust_hits", "rust_misses", "non_cacheable", "compile_fails")}
    fallback = evidence["samples"][-1]
    runner_ms = sum(row["trial_ms"] for row in evidence["samples"] + preflights)
    return dict(**summary, warm_compiler_counts=counts, detected_faults=2, excluded=excluded,
                failures=len(excluded), retries=len(preflights), paired_retries=0,
                runner_minutes=round(runner_ms / 60000, 4), remote_transfer_bytes=0,
                cache_hit_rate=counts["hits"] / (counts["hits"] + counts["misses"]),
                fallback=dict(outage=fallback["outage"], exit_code=fallback["exit_code"]),
                workspace_comparison_complete=False, default_changed=False)


def verify(document):
    if (set(document) != {"evidence", "evidence_id", "summary"} or document["evidence_id"] != EVIDENCE_ID
            or run.fingerprint(document["evidence"]) != EVIDENCE_ID):
        raise ValueError("Unrecognized measurement set or modified evidence")
    summary = summarize(document["evidence"])
    if run.fingerprint(summary) != run.fingerprint(document["summary"]):
        raise ValueError("Inconsistent summary")
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--check", type=Path, default=REPORT)
    action.add_argument("--collect", type=Path, metavar="NEW_DIR")
    args = parser.parse_args()
    if args.collect:
        summary = summarize(collect(args.collect.resolve()))
    else:
        summary = verify(json.loads(args.check.read_text(), object_pairs_hook=run.unique_fields))
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    try:
        main()
    except (ValueError, KeyError, TypeError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(f"Compiler cache verification error: {error}")
