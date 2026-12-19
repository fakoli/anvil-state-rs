"""Check the original observations offline or repeat them on a trusted Linux amd64 host.

    python3 benchmarks/build_verification/container.py
    python3 benchmarks/build_verification/container.py --collect target/container-trial

Collection runs 55 builds and 8 native measurement suites. Allow roughly 90
minutes and 40 GiB of BuildKit space on a matching local Docker engine. Use
Python 3.12+, Git and the pinned commit in a full clone. Base layers may stay
warm. Unpinned apt packages, registry availability and host load can vary.

The original container.json came from a private harness. This replay automates
its schedule including one warm retry. It adds input and cleanup checks and
forces a fresh stock builder stage via --no-cache-filter builder, even when
the original rollback layer remains cached. That can refresh apt packages.
It never overwrites the original. The new directory contains private
logs, a separate report and the trial prefix for identifying local BuildKit
records. Only ephemeral trial tags and temporary files are removed. Leave
build cache eviction to Docker. No shared cache export or global pruning.
The command requires the historical host class in container.json (36 CPUs,
Docker 29.8.0 on the local Unix socket, Buildx 0.37.0, BuildKit 0.33.0).
A qualification failure leaves a report and exits nonzero. A failed build
or smoke stops collection and retains only the available evidence.
"""
import argparse
from contextlib import ExitStack
import io
import json
import os
from pathlib import Path
import platform
import re
import runpy
import subprocess
import sys
import tarfile
import tempfile
import time
from types import SimpleNamespace
import uuid

BASE = Path(__file__).resolve().parent
ROOT = BASE.parents[1]
baseline = SimpleNamespace(**runpy.run_path(str(BASE / "run.py")))
smoke = SimpleNamespace(**runpy.run_path(str(ROOT / "scripts/container_acceptance.py")))
EVIDENCE_ID = "461b743c303e006b020d2514285635c108fe26e84e7b2e5e4ce8fd79d1046596"
STATES = ("cold", "warm", "source", "asset", "lockfile")
ARMS = ("control", "candidate")
CHECKS = sorted("""
    healthz_200 builtin_healthcheck_exit_0 non_root_uid_10001 git_present ca_certs_present
    banned_tools_absent synthetic_fixture_enrolled ui_strict_csp catalog_api_200 sse_events_stream
    browse_root_confines_etc_403 sigterm_exit_0 sigterm_within_3s
""".split())


def schedule():
    for pair in range(1, 7):
        # The warm retry and its independent cold priming follow the stock rollback.
        for state in (STATES[:2] if pair == 6 else STATES):
            for arm in ARMS if pair % 2 else reversed(ARMS):
                yield pair, state, arm


def compare(rows, field, excluded_pairs):
    eligible = [row for row in rows if row["pair"] not in excluded_pairs]
    control, candidate = [[row[field] for row in eligible if row["arm"] == arm] for arm in ARMS]
    differences = [b - a for a, b in zip(control, candidate, strict=True)]
    return dict(control=baseline.metrics(control), candidate=baseline.metrics(candidate),
                candidate_minus_control_ms=differences,
                wins=sum(d < 0 for d in differences),
                reduction_pct=round(100 * (1 - baseline.metrics(candidate)["median_ms"]
                                           / baseline.metrics(control)["median_ms"]), 2))


def check_sample(row, settings):
    state = row["state"]
    expected = [settings["markers"][name][int(name == state)] for name in STATES[2:]]
    lock = settings["lockfiles"]["edited" if state == "lockfile" else "Cargo.lock"]
    if (row["exit_code"] != 0 or row["lingering"] != 0 or row["checks"] != CHECKS
            or row["smoke_passed"] is not True or row["markers"] != expected
            or row["lock_sha256"] != lock or row["platform"] != "linux/amd64"
            or row["user"] != "10001:10001" or not smoke.is_valid_sha256_digest(row["image"])
            or not 0 < row["compressed_bytes"] <= smoke.MAX_COMPRESSED_SIZE_BYTES):
        raise ValueError(f"Unexpected artifact or smoke failure in {row['id']}")
    for key in ("binary_sha256", "log_sha256", "dockerfile_sha256"):
        if not smoke.is_valid_sha256_digest("sha256:" + row[key]):
            raise ValueError(f"Missing or invalid digest for {key}")
    start = baseline.timestamp(row["started_at"])
    if (abs(baseline.timestamp(row["built_at"]) - start - row["build_ms"]) > 100
            or abs(baseline.timestamp(row["completed_at"]) - start - row["wall_ms"]) > 100
            or not 0 < row["build_ms"] < row["wall_ms"]):
        raise ValueError("Invalid build or acceptance timing")


def check_build(row, settings):
    # For this pinned workspace only the two touched crates rebuild incrementally.
    warm = row["state"] == "warm"
    incremental = row["arm"] == "candidate" and row["state"] in ("source", "asset")
    expected = (257, 260)
    if warm:
        expected = (0, 0)
    elif incremental:
        expected = (2, 0)
    if (row["compiled"], row["downloaded"]) != expected:
        raise ValueError(f"Unexpected compilation or download count for {row['id']}")
    if row["arm"] != "stock" and (row["layer_hit"] is not warm
                                  or row.get("tools", []) != ([] if warm else settings["tools"])):
        raise ValueError(f"Unexpected layer or toolchain for {row['id']}")


def check_cleanup_report(runtime, measurement=None):
    # A performance miss is evidence. A harness or cleanup error invalidates the run.
    records = [runtime, runtime.get("checks", {})]
    if measurement is not None:
        records.append(measurement)
    for record in records:
        count = record.get("lingering_containers")
        if type(count) is not int or count != 0 or record.get("error"):
            raise ValueError("Unresolved cleanup or harness error. See the saved report.")
    if runtime.get("passed") is not True:
        raise ValueError("Runtime smoke failed")


def summarize(evidence):
    settings = evidence["settings"]
    binaries, keys, recipes = {}, {}, {}
    previous = 0
    rows = evidence["samples"]
    for row, (pair, state, arm) in zip(rows, schedule(), strict=True):
        if (row["id"] != f"{pair}-{state}-{arm}" or row["pair"] != pair
                or row["arm"] != arm or row["state"] != state
                or baseline.timestamp(row["started_at"]) < previous):
            raise ValueError("Overlapping samples or incorrect pairing")
        previous = baseline.timestamp(row["completed_at"])
        check_sample(row, settings)
        warm = state == "warm"
        check_build(row, settings)
        namespace = (pair, arm, row["lock_sha256"])
        if (row["cache_key"] != keys.setdefault(namespace, row["cache_key"])
                or row["dockerfile_sha256"] != recipes.setdefault(namespace, row["dockerfile_sha256"])
                or not row["cache_key"].endswith(row["lock_sha256"])):
            raise ValueError("Unexpected cache reuse, toolchain or compilation")
        workload = "cold" if warm else state
        if row["binary_sha256"] != binaries.setdefault(workload, row["binary_sha256"]):
            raise ValueError("Binary differs for identical inputs")
    if (len(set(keys.values())) != 22 or len(set(recipes.values())) != 22
            or len(set(binaries.values())) != 4):
        raise ValueError("Expected distinct namespaces, recipes and changed binaries")
    fallback = evidence["fallback"]
    check_sample(fallback, settings)
    check_build(fallback, settings)
    last_primary, first_retry = rows[-5:-3]
    if (not last_primary["stale_rejected"] or fallback["arm"] != "stock"
            or fallback["state"] != "cold" or fallback["cache_key"] is not None
            or fallback["dockerfile_sha256"] != settings["files"]["Dockerfile"]
            or baseline.timestamp(fallback["started_at"]) < baseline.timestamp(last_primary["completed_at"])
            or baseline.timestamp(fallback["completed_at"]) > baseline.timestamp(first_retry["started_at"])
            or fallback["binary_sha256"] != binaries["cold"]):
        raise ValueError("Missing stale image rejection or rollback proof")
    qualifications = {}
    excluded = {state: [] for state in STATES}
    qualification_ms = 0
    for index in [0, 1, 2, 3, -4, -3, -2, -1]:
        sample = rows[index]
        label = sample["id"]
        report = evidence["qualification"][label]
        check_cleanup_report(report["smoke"], report)
        qualifications[label] = smoke.evaluate_arch_report(
            report, expected_fixture_digest=smoke.CANONICAL_FIXTURE_DIGEST,
            expected_git_sha=settings["sha"], expected_image_digest=sample["image"])
        start, end = baseline.timestamp(report["started_at"]), baseline.timestamp(report["completed_at"])
        qualification_ms += end - start
        if (not baseline.timestamp(sample["completed_at"]) <= start < end
                or (index != -1 and end > baseline.timestamp(rows[index + 1]["started_at"]))
                or report["architecture"] != sample["platform"]
                or report["image_digest"] != sample["image"] or report["git_sha"] != settings["sha"]
                or report["fixture_digest"] != smoke.CANONICAL_FIXTURE_DIGEST
                or report["measurements"]["compressed_size_bytes"] != sample["compressed_bytes"]
                or report["evaluation"] != qualifications[label]
                or qualifications[label]["passed"] != report["passed"]):
            raise ValueError("Mixed native evidence or incorrect evaluation")
        if not report["passed"] and sample["pair"] not in excluded[sample["state"]]:
            excluded[sample["state"]].append(sample["pair"])
    summary = {}
    for state in STATES:
        samples = [row for row in rows if row["state"] == state]
        summary[state] = dict(build=compare(samples, "build_ms", excluded[state]),
                              through_smoke=compare(samples, "wall_ms", excluded[state]),
                              excluded_pairs=excluded[state],
                              eligible_pairs=[row["pair"] for row in samples
                                              if row["arm"] == "control" and row["pair"] not in excluded[state]])
        for arm in ARMS:
            runs = [sample for sample in samples if sample["arm"] == arm]
            summary[state][arm] = dict(
                cargo_layer_hit_rate=sum(sample["layer_hit"] for sample in runs) / len(runs),
                runner_minutes=round(sum(sample["wall_ms"] for sample in runs) / 60000, 4))
    return dict(workloads=summary, native_qualification=qualifications, missing_platforms=["linux/arm64"],
                measured_samples=len(rows), build_smoke_failures=0, paired_retries=1,
                unmatched=[], retry_priming="6-cold", retry="6-warm",
                qualification_failures=sum(not record["passed"] for record in qualifications.values()),
                qualification_minutes=round(qualification_ms / 60000, 4),
                paired_runner_minutes=round(sum(row["wall_ms"] for row in rows) / 60000, 4),
                fallback_ms=fallback["wall_ms"], remote_cache_transfer_bytes=0, default_changed=False)


def verify(report):
    if (baseline.fingerprint(report["evidence"]) != EVIDENCE_ID
            or report["decision"] != "inconclusive"
            or summarize(report["evidence"]) != report["summary"]):
        raise ValueError("Unrecognized evidence, altered summary or unsupported adoption")


def load():
    return json.loads((BASE / "container.json").read_text(encoding="utf-8"),
                      object_pairs_hook=baseline.unique_fields)


def collection_order():
    for pair, state, arm in schedule():
        if (pair, state, arm) == (6, "cold", "candidate"):
            yield 6, "cold", "stock"
        yield pair, state, arm


def recipe(original, arm, key):
    if arm == "stock":
        return original
    instruction = 'RUN set -eux; \\\n    if [ "${TARGETARCH}" = "${BUILDARCH}" ]; then'
    source = original.decode()
    if source.count(instruction) != 1 or arm not in ARMS:
        raise ValueError("Expected a single pinned Cargo RUN and a known arm")
    mounts = touch = ""
    if arm == "candidate":
        mounts = (f"--mount=type=cache,id={key}-registry,target=/usr/local/cargo/registry,sharing=locked "
                  f"--mount=type=cache,id={key}-target,target=/src/target,sharing=locked ")
        touch = "touch crates/anvil-cli/src/main.rs crates/anvil-server/src/assets.rs; "
    prefix = f"RUN {mounts}set -eux; echo {key}; rustc -V; cargo -V; {touch}"
    return source.replace(instruction, prefix + instruction.removeprefix("RUN set -eux; ")).encode()


def binary_markers(binary, state, markers):
    observed = [value for name in STATES[2:] for value in markers[name] if value.encode() in binary]
    if observed != [markers[name][int(name == state)] for name in STATES[2:]]:
        raise ValueError(f"Stale or missing binary marker for {state}")
    return observed


def output(*args, cwd=ROOT):
    return subprocess.check_output(args, cwd=cwd, timeout=90).decode().strip()


def preflight(settings):
    runner = settings["runner"]
    engine = output("docker", "info", "--format", "{{.OSType}} {{.Architecture}} {{.Driver}} {{.NCPU}} {{.ServerVersion}}")
    builder = output("docker", "buildx", "inspect", "default")
    if (platform.system() != "Linux" or platform.machine() != "x86_64"
            or os.cpu_count() != runner["logical_cpus"]
            or engine != f"linux x86_64 {runner['snapshotter']} {runner['logical_cpus']} {runner['docker']}"
            or not re.search(r"^Driver:\s+docker$", builder, re.M)
            or not re.search(r"^BuildKit version:\s+v" + re.escape(runner["buildkit"]) + "$", builder, re.M)
            or output("docker", "buildx", "version").split()[1] != "v" + runner["buildx"]):
        raise ValueError(f"Require the pinned native runner and Docker engine: {runner}")


def prepare(directory, settings):
    # Keep the qualification harness's git rev-parse HEAD tied to the build inputs.
    source, context = directory / "source", directory / "context"
    output("git", "clone", "--shared", "--no-checkout", "--quiet", ROOT, source)
    output("git", "checkout", "--quiet", "--detach", settings["sha"], cwd=source)
    if smoke.detect_git_sha(source) != settings["sha"]:
        raise ValueError("Source revision mismatch")
    for name, digest in settings["files"].items():
        if baseline.sha((source / name).read_bytes()) != digest:
            raise ValueError(f"Unexpected pinned {name}")
    harness = "scripts/container_acceptance.py"
    if baseline.sha((ROOT / harness).read_bytes()) != settings["files"][harness]:
        raise ValueError("Acceptance script differs from the measured revision")
    archive = subprocess.check_output([
        "git", "--no-replace-objects", "archive", settings["sha"], "Dockerfile", ".dockerignore",
        "Cargo.toml", "Cargo.lock", "crates", "skills/anvil/SKILL.md", "apps/web/dist"
    ], cwd=source)
    with tarfile.open(fileobj=io.BytesIO(archive)) as files:
        files.extractall(context, filter="data")
    inputs = {}
    for state, edit in settings["edits"].items():
        original = (context / edit["path"]).read_bytes()
        if state == "lockfile":
            changed = original.replace(b'name = "serde_json"\nversion = "1.0.157"',
                                       b'name = "serde_json"\nversion = "1.0.156"').replace(
                b"debc07d7854b58dfc9e9b75c1ed833dbc8fa7e5a1458fc0c7e33d217567eb9cc",
                b"5ff6772e1658675ee7446b4443a9723add91340a1081c4e31432767c910f7cc3")
        else:
            before, after = settings["markers"][state]
            changed = original.replace(before.encode(), after.encode(), 1)
        if baseline.sha(original) != edit["before"] or baseline.sha(changed) != edit["after"]:
            raise ValueError(f"Unexpected {state} edit")
        inputs[state] = original, changed
    return source, context, inputs


def build_stats(log, key):
    stats = dict(compiled=len(re.findall(r"Compiling [a-zA-Z0-9_-]+ v\d", log)),
                 downloaded=len(re.findall(r"Downloaded \S+ v\d", log)))
    if key:
        steps = set(re.findall(r"^(#\d+) \[builder [^]]+\] RUN .*?" + re.escape(key), log, re.M))
        if len(steps) != 1:
            raise ValueError("Missing or ambiguous Cargo layer")
        stats["layer_hit"] = steps.pop() + " CACHED" in log
        if not stats["layer_hit"]:
            stats["tools"] = re.findall(r"^#\d+ [0-9.]+ ((?:cargo|rustc) \d[^\n]*)$", log, re.M)
    return stats


def write(path, data):
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def inspect_binary(image, label):
    return subprocess.check_output([
        "docker", "run", "--rm", "--network", "none", "--user", "10001:10001", "--read-only",
        "--cap-drop=ALL", "--security-opt=no-new-privileges:true", "--label", "anvil.acceptance.run=" + label,
        "--entrypoint", "/bin/cat", image, "/usr/local/bin/anvil-rs"
    ], timeout=90)


def remove_trial_tag(tag, row):
    if output("docker", "image", "ls", "-q", tag):
        if output("docker", "image", "inspect", "--format", "{{.Id}}", tag) != row.get("image"):
            raise ValueError(f"Unverified tag {tag} left intact")
        output("docker", "image", "rm", tag)


def verify_cleanup(docker, run_id, native):
    unresolved = []
    for suffix in ("", "-measure", "-measure-smoke"):
        label = "anvil.acceptance.run=" + run_id + suffix
        try:
            if docker.list_containers_by_label(label) != []:
                unresolved.append(label)
        except (OSError, RuntimeError, subprocess.SubprocessError):
            unresolved.append(label)
    if native:
        names = f"name=^anvil-acc-(state|ws)-{run_id}-measure$"
        if output("docker", "volume", "ls", "-q", "--filter", names):
            unresolved.append(names)
    if unresolved:
        raise ValueError(f"Unresolved cleanup for {unresolved}")


def sample(directory, prepared, settings, prefix, pair, state, arm):
    source, context, inputs = prepared
    label = f"{pair}-{state}-{arm}"
    run_id = f"{prefix}-{pair}-{arm}-{state}"
    tag = "anvil-rs:" + run_id
    if output("docker", "image", "ls", "-q", tag):
        raise ValueError(f"Refusing to overwrite {tag}")
    for name, (original, changed) in inputs.items():
        (context / settings["edits"][name]["path"]).write_bytes(changed if state == name else original)
    lock = baseline.sha((context / "Cargo.lock").read_bytes())
    key = None if arm == "stock" else f"{prefix}-{pair}-{arm}-{lock}"
    dockerfile = recipe((source / "Dockerfile").read_bytes(), arm, key)
    (context / "Dockerfile").write_bytes(dockerfile)
    log_path = directory / f"{label}.log"
    row = dict(id=label, pair=pair, state=state, arm=arm, cache_key=key,
               lock_sha256=lock, dockerfile_sha256=baseline.sha(dockerfile))
    docker = smoke.DockerClient()
    report = None
    native = arm != "stock" and pair in (1, 6) and state in ("cold", "warm")
    print(label, file=sys.stderr, flush=True)
    with ExitStack() as cleanup:
        cleanup.callback(verify_cleanup, docker, run_id, native)
        cleanup.callback(write, directory / f"{label}.json", row)
        cleanup.callback(remove_trial_tag, tag, row)
        with log_path.open("xb") as stream:
            row["started_at"] = baseline.utc()
            start = time.monotonic_ns()
            result = subprocess.run([
                "docker", "build", "--builder", "default", "--progress=plain", "--platform", "linux/amd64",
                *(["--no-cache-filter", "builder"] if arm == "stock" else []), "-t", tag, "."
            ], cwd=context, timeout=900, stdout=stream, stderr=subprocess.STDOUT)
            row.update(build_ms=round((time.monotonic_ns() - start) / 1e6),
                       built_at=baseline.utc(), exit_code=result.returncode)
        row["log_sha256"] = baseline.sha(log_path.read_bytes())
        result.check_returncode()
        log = log_path.read_text(encoding="utf-8")
        platform_name, user, image = output("docker", "image", "inspect", "--format",
                                           "{{.Os}}/{{.Architecture}} {{.Config.User}} {{.Id}}", tag).split()
        if not smoke.is_valid_sha256_digest(image) or f"exporting manifest list {image}" not in log:
            raise ValueError("Unexpected image identity")
        row.update(platform=platform_name, user=user, image=image)
        if platform_name != "linux/amd64" or user != "10001:10001":
            raise ValueError("Unexpected platform or user")
        row.update(build_stats(log, key))
        check_build(row, settings)
        binary = inspect_binary(image, run_id)
        row.update(binary_sha256=baseline.sha(binary), markers=binary_markers(binary, state, settings["markers"]))
        if label == "5-lockfile-candidate":
            try:
                binary_markers(binary, "cold", settings["markers"])
            except ValueError:
                row["stale_rejected"] = True
            else:
                raise ValueError("Accepted stale lockfile image")
        runtime = smoke.run_smoke_suite(docker, image_ref=image, run_id=run_id)
        write(directory / f"{label}.smoke.json", runtime)
        check_cleanup_report(runtime)
        row.update(checks=sorted(k for k, v in runtime["checks"].items() if v is True),
                   smoke_passed=runtime["passed"], lingering=runtime["lingering_containers"],
                   compressed_bytes=docker.measure_compressed_layers_bytes(image),
                   wall_ms=round((time.monotonic_ns() - start) / 1e6), completed_at=baseline.utc())
        check_sample(row, settings)
        if native:
            started = baseline.utc()
            report = smoke.run_measure_suite(
                docker, image_ref=image, run_id=run_id + "-measure", architecture=platform_name, native=True,
                starts=20, snapshot_reads=100, rss_duration_secs=30, repo_root=source)
            report.update(started_at=started, completed_at=baseline.utc())
            write(directory / f"{label}.measure.json", report)
            check_cleanup_report(report["smoke"], report)
            print(report["evaluation"], file=sys.stderr)
        return row, report


def collect(directory):
    directory.mkdir(mode=0o700, parents=True)
    historical = load()
    verify(historical)
    settings = historical["evidence"]["settings"]
    # A new collection has no known qualification outcome and always runs both sequences.
    settings.pop("recipe")
    settings.update(reproduced_from=EVIDENCE_ID,
                    collector_sha256=baseline.sha(Path(__file__).read_bytes()),
                    reproduce="python3 benchmarks/build_verification/container.py --collect NEW_DIR")
    prefix = "bvp" + uuid.uuid4().hex[:12]
    (directory / "prefix").write_text(prefix + "\n", encoding="ascii")
    evidence = dict(settings=settings, samples=[], qualification={})
    with tempfile.TemporaryDirectory(dir=directory) as temporary:
        # Local Docker engine only. Exclude ambient credentials and remote builder settings.
        previous = os.environ.copy()
        try:
            os.environ.clear()
            os.environ.update(PATH=previous["PATH"], HOME=temporary, GIT_CONFIG_NOSYSTEM="1",
                              DOCKER_HOST="unix:///var/run/docker.sock")
            preflight(settings)
            prepared = prepare(Path(temporary), settings)
            for pair, state, arm in collection_order():
                row, report = sample(directory, prepared, settings, prefix, pair, state, arm)
                if arm == "stock":
                    evidence["fallback"] = row
                else:
                    evidence["samples"].append(row)
                if report:
                    evidence["qualification"][row["id"]] = report
        finally:
            os.environ.clear()
            os.environ.update(previous)
    summary = summarize(evidence)
    write(directory / "replay.json", dict(evidence=evidence, summary=summary, decision="inconclusive"))
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--collect", type=Path, metavar="NEW_DIR", help="Run the full local Docker trial")
    args = parser.parse_args()
    if args.collect:
        summary = collect(args.collect.resolve())
    else:
        report = load()
        verify(report)
        summary = report["summary"]
    print(json.dumps(summary, indent=2))
    return int(bool(args.collect and summary["qualification_failures"]))


if __name__ == "__main__":
    sys.exit(main())
