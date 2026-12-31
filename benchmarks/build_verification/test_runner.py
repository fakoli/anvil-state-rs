"""T004. Run with Python 3.11+ for offline replay of test_runner.json.

Opt in with --collect target/runner-trial in a clean checkout. This downloads
the pinned nextest executable and builds twice. Keep the directory private:
only report.json is portable. Timings cover warm debug workspace tests,
including doctests. Proof and serial gates qualify both lanes separately.
The default command never downloads or runs a test tool. Fresh collections
check the toolchain and checkout before and after each command. Those probes
are outside elapsed_ms. The historical trials recorded tool versions once.

The evidence uses one report per platform. Earlier attempts stay in excluded.
The first hosted collector rejected the nested resolver result as a duplicate.
The corrected collector checks both harness summaries. A failed or incomplete
trial never contributes to paired times, even when debug preflights matched.
Hosted reports come from T004_REPORT in the linked job logs. For offline
review the Linux rows were augmented separately after --collect. In each
warm row set logs to the SHA-256 hex digest of the raw <id>.log bytes keyed
by filename. Include <id>-docs.log for nextest. In the nextest log multiply
each bracketed PASS duration by 1000, round to milliseconds and sum into
summed_case_ms. Require exactly debug.runnable PASS lines. Convert the
single bracketed Summary duration likewise into nextest_exec_ms.
Their ratio estimates concurrent tests, including wait time. Process startup
is included in the timed commands and cannot be isolated from execution.
No shared cache is restored or saved. The trials do not time complete CI jobs.
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
from functools import partial
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import statistics
import subprocess
import sys
import tarfile
import tempfile
import time
import traceback
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/ci.yml"
REPLAY_WORKFLOW = Path(__file__).with_name("t001-ci.txt")
REPORT = Path(__file__).with_suffix(".json")
VERSION = "cargo-nextest-0.9.154"
ARCHIVES = {
    "Linux": ("x86_64-unknown-linux-gnu", "4168dffaa1d41dd9490c7027e4f59fe654d0a139cebcc96bf418d42c7c4b0e31"),
    "Windows": ("x86_64-pc-windows-msvc", "f87b8ed439cdcee1a9d623a9535babf964ab02854904c8a25380d8bded267b40"),
    "Darwin": ("universal-apple-darwin", "0418664e66de28e13d9e2cf8c3e0db947b2f59c6d5133c593538aef4e23f4ca8"),
}
LANES = ("cargo", "nextest")
PAIRS = 5
# The T001 workflow pins profiles, selectors, argument order and gate settings.
WORKFLOW_SHA256 = "19b59280afc639e80a9aa090e5ec98c8ae30c58622249fa70e65017ea1344d34"

# Independent of the live checkout. T001's name-only baseline cannot detect
# a case moved to another binary or marked ignored in both live inventories.
DISCOVERY_SHA256 = {
    "Linux": "f2c1bcebe982ddf827c1d2ba41d4c9d51bff75a9db5163476fb3e394c990ed31",
    "Darwin": "c3bb1f713f7fbd385f6c42116f697ed87a946ad62063ef05b4f3e3b7d59800b5",
    "Windows": "ac87f0d369c6dbbbbfc407ece2271c1fff728998f6212ac566e60994379d631e",
}
DEBUG_SHA256 = {
    "Linux": "2a329f94f1eb59f7b4cb1f550f55be394ee6443197091615d606878fc1b8abcd",
    "Darwin": "3150edb52e5c770f9b94e9c677a9098884fb3569930100d6ffd4b38b289fc0f4",
    "Windows": "5e1f91836850c868caf5bb27ffd7e6319c7afcce538f553a00d1e28c574d5dae",
}


class TrialError(ValueError):
    """A diagnostic with no untrusted output or path data."""


def utc():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def fingerprint(cases):
    return sha(json.dumps(sorted(cases), separators=(",", ":")).encode())


def pinned_workflow(path):
    """Verify the complete T001 workflow, allowing checkout newline conversion."""
    workflow = path.read_text(encoding="utf-8")
    if sha(workflow.encode()) != WORKFLOW_SHA256:
        raise TrialError("CI workflow differs from the pinned trial")
    return workflow


def ci_commands(system, *, replay=False):
    """Read only the known Cargo test command lines, never evaluate workflow shell."""
    job = {"Linux": "check", "Darwin": "macos-test", "Windows": "windows-test"}[system]
    workflow = pinned_workflow(REPLAY_WORKFLOW if replay else WORKFLOW)
    workflow = workflow.replace("\\\n", " ")
    body = workflow.split(f"\n  {job}:\n", 1)[1]
    body = re.split(r"\n  [\w-]+:\n", body)[0]
    commands = [line.split("|")[0].split() for line in
                re.findall(r"^ +(?:run: )?(cargo test .*)$", body, re.MULTILINE)]
    gates = (["policy"] if system == "Linux" else []) + ["proof", "debug", "batch", "release"]
    plan = dict(zip(gates, commands, strict=True))
    for name in ("batch", "release"):
        if not {"--exact", "--test-threads=1"}.issubset(plan[name]):
            raise TrialError("missing serial Cargo gate")
    if any("--locked" not in command for command in commands):
        raise TrialError("unlocked Cargo command")
    return plan


def parity(expected, actual):
    if not expected or len(set(expected)) != len(expected):
        raise TrialError("empty or duplicate control")
    if sorted(expected) != sorted(actual):
        missing = Counter(expected) - Counter(actual)
        extra = Counter(actual) - Counter(expected)
        # Only report identifiers from the known inventory, never raw output.
        affected = [case for case in expected if case in missing or case in extra]
        labels = [f"{case[0]}::{case[1]}" for case in affected if isinstance(case, tuple)
                  and re.fullmatch(r"[\w:-]+", case[0]) and re.fullmatch(r"[\w:]+", case[1])]
        raise TrialError(f"inventory mismatch: expected={len(expected)} actual={len(actual)} "
                         f"missing={missing.total()} extra={extra.total()} cases={labels[:3]}")


def cargo_binary_ids(metadata):
    """Determine expected executable identities from Cargo independently."""
    binaries = {}
    for package in metadata["packages"]:
        for target in package["targets"]:
            name = target["name"]
            stem = name.replace("-", "_")
            if stem in binaries:
                raise TrialError("ambiguous Cargo executable stem")
            suffix = {"lib": "", "bin": "::bin/" + name, "test": "::" + name}
            binaries[stem] = package["name"] + suffix[target["kind"][0]]
    return binaries


def observed_binary(path, profile):
    # Support Cargo's deps layout and the newer per-unit build directory.
    match = re.search(r"(?:^|/)(debug|release)/(?:deps|build/[^/]+/[^/]+/out)/"
                      r"([\w-]+)-[0-9a-f]+(?:\.exe)?$", path.replace("\\", "/"))
    if not match or match[1] != profile:
        raise TrialError("unexpected test executable profile")
    return match[2].replace("-", "_")


def nextest_inventory(suites):
    binaries, cases = {}, []
    for binary, suite in suites.items():
        stem = suite["binary-name"].replace("-", "_")
        if observed_binary(suite["binary-path"], "debug") != stem:
            raise TrialError("nextest executable identity mismatch")
        if stem in binaries or suite["status"] != "listed":
            raise TrialError("ambiguous or unlisted binary")
        binaries[stem] = binary
        for name, case in suite["testcases"].items():
            cases.append((binary, name, "ignored" if case["ignored"] else "ok"))
    return cases, binaries


def cargo_cases(output, binaries, listing=False, *, profile="debug"):
    """Parse merged stdout/stderr so each result retains its binary identity."""
    binary, cases = None, []
    pattern = r"(.+): test" if listing else r"test (.+?) \.\.\. (.*)"
    for line in output.replace("\\", "/").splitlines():
        header = re.fullmatch(r"\s*Running .+ \((.+)\)", line)
        if header:
            binary = binaries[observed_binary(header[1], profile)]
        elif line.strip().startswith("Running "):
            raise TrialError("unrecognized test binary")
        elif line.strip().startswith("Doc-tests "):
            binary = "doc:" + line.split()[-1]
            cases.append((binary, "", "suite"))
        elif match := re.fullmatch(pattern, line):
            if not binary:
                raise TrialError("test without a binary")
            # Serial --nocapture tests can write diagnostics before their
            # final 'ok'. The process exit is checked independently.
            if not listing and match[2] == "FAILED":
                raise TrialError("failed Cargo test")
            ignored = not listing and match[2].startswith("ignored")
            cases.append((binary, match[1], "ignored" if ignored else "ok"))
    return cases


def nextest_cases(output, discovery, skips):
    seen, expected, active = [], [], []
    for binary, name, status in discovery:
        deferred = any(pattern in name for pattern in skips)
        expected.append((binary, name, "SKIP" if deferred or status == "ignored" else "PASS"))
        if not deferred:
            active.append((binary, name, status))
    for line in output.splitlines():
        match = re.fullmatch(r"\s*(PASS|SKIP|FAIL) \[[^]]+\]\s+(\S+) (.+)", line)
        if match:
            seen.append((match[2], match[3], match[1]))
    parity(expected, seen)
    return active


# This test re-execs its own binary under --exact with a disposable Rust home.
# T001 includes both result lines. Distinguish the child from the outer case.
RESOLVER = ("anvil-actions::workspace_tdd",
            "shared_resolver_explains_precedence_and_keeps_invalid_config_visible", "ok")
CHILD = ("child:" + RESOLVER[0], *RESOLVER[1:])


def verify_child(output, lane):
    binary, name, _ = RESOLVER
    lines = [line.strip() for line in output.replace("\\", "/").splitlines()]
    inner = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out;"
    if lane == "cargo":
        header = r"Running (?:.*/)?tests/workspace_tdd\.rs .*"
        boundary = r"Running |Doc-tests "
        outer = "test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;"
    else:
        header = rf"PASS \[[^]]+\]\s+{binary} {name}"
        boundary = r"(?:PASS|SKIP|FAIL) \["
        outer = inner
    headers = [i for i, line in enumerate(lines) if re.fullmatch(header, line)]
    if len(headers) != 1:
        raise TrialError("missing or duplicate resolver harness")
    block = lines[headers[0] + 1:]
    block = block[:next((i for i, line in enumerate(block) if re.match(boundary, line)), len(block))]
    if lane == "cargo":
        if block.count("running 2 tests") != 1:
            raise TrialError("missing or duplicate resolver outer suite")
        block = block[block.index("running 2 tests"):]
    events = [line.split(" finished")[0] for line in block
              if line == f"test {name} ... ok" or line.startswith("test result:")]
    if events != [f"test {name} ... ok", inner, f"test {name} ... ok", outer]:
        raise TrialError("missing, duplicate or unsuccessful resolver child")


def download(directory, system):
    target, digest = ARCHIVES[system]
    url = f"https://github.com/nextest-rs/nextest/releases/download/{VERSION}/{VERSION}-{target}.tar.gz"
    with urllib.request.urlopen(url, timeout=60) as response:
        data = response.read()
    if sha(data) != digest:
        raise TrialError("nextest archive digest mismatch")
    executable = directory / ("cargo-nextest.exe" if system == "Windows" else "cargo-nextest")
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        executable.write_bytes(archive.extractfile(executable.name).read())
    executable.chmod(0o700)
    return str(executable)


def run(directory, label, command, environment, *, fault=False):
    print(label, file=sys.stderr, flush=True)
    start = time.perf_counter_ns()
    result = subprocess.run(command, env=environment, cwd=directory / "fault" if fault else ROOT,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    elapsed = round((time.perf_counter_ns() - start) / 1_000_000)
    (directory / f"{label}.log").write_bytes(result.stdout)
    output = result.stdout.decode("utf-8", errors="replace")
    if fault:
        if result.returncode <= 0 or "test planted_failure ... FAILED" not in output:
            raise TrialError("lost planted failure")
        return result.returncode
    if result.returncode:
        # Only Rust identifiers may cross the log boundary.
        failures = re.findall(r"^\s*(?:test ([\w:]+) \.\.\. FAILED|FAIL \[[^]]+\] [\w:/-]+ ([\w:]+))",
                              output, re.MULTILINE)
        error = subprocess.CalledProcessError(result.returncode, command)
        error.failed_cases = sorted({a or b for a, b in failures})[:5]
        raise error
    return output, elapsed


def baseline_inventory(system):
    platform_name = {"Linux": "linux", "Darwin": "macos", "Windows": "windows"}[system]
    baseline = json.loads(REPORT.with_name("baseline.json").read_text(encoding="utf-8"))
    return next(job["inventory"] for job in baseline["evidence"]["jobs"]
                if job["platform"] == platform_name and job["conclusion"] == "success")


def check_baseline(system, names):
    """Reject a case removed from both runners, even if their current lists agree."""
    digest = sha("\n".join(sorted(names)).encode())
    if digest != baseline_inventory(system):
        raise TrialError(f"T001 inventory mismatch: {len(names)} cases")
    return digest


def verify_target(environment, project):
    """Cargo configuration may direct intermediates to a shared build directory."""
    target = Path(environment["CARGO_TARGET_DIR"]).resolve()
    command = ["cargo", "metadata", "--offline", "--no-deps", "--format-version=1"]
    if project == ROOT:
        command.append("--locked")
    metadata = json.loads(subprocess.check_output(command, cwd=project, env=environment, stderr=subprocess.PIPE))
    if any(Path(metadata[key]).resolve() != target for key in ("target_directory", "build_directory")):
        raise TrialError("Cargo outputs are not isolated")
    return metadata


def trial_environment():
    # Pin Cargo's effective compiler and rustdoc to the tools we probe.
    base = {k: v for k, v in os.environ.items()
            if not k.upper().startswith(("NEXTEST_", "CARGO_PROFILE_", "CARGO_BUILD_RUST"))
            and not k.upper().endswith("_API_KEY")}
    for key in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_BUILD_DIR",
                "CARGO_BUILD_TARGET_DIR", "RUST_TEST_THREADS"):
        base.pop(key, None)
    base.update(CARGO_TERM_COLOR="never", CARGO_INCREMENTAL="0", PYTHONDONTWRITEBYTECODE="1",
                CARGO="cargo", RUSTC="rustc", RUSTDOC="rustdoc",
                RUSTC_WRAPPER="", RUSTC_WORKSPACE_WRAPPER="")
    return base


def require_clean_checkout(environment):
    if subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, env=environment):
        raise TrialError("trial needs an unchanged clean checkout")


def trial_inputs(environment, executable):
    def read(*args):
        return subprocess.check_output(args, env=environment, cwd=ROOT, text=True).strip()

    require_clean_checkout(environment)
    return dict(sha=read("git", "rev-parse", "HEAD"), rustc=read("rustc", "-V"),
                cargo=read("cargo", "-V"), rustdoc=read("rustdoc", "-V"),
                lock=sha((ROOT / "Cargo.lock").read_bytes()), workflow=sha(WORKFLOW.read_bytes()),
                nextest_sha256=sha(Path(executable).read_bytes()), system=platform.system(),
                arch=platform.machine(), cpus=os.cpu_count())


def checked_run(directory, report, executable, label, command, environment, *, fault=False):
    # Neither identity probe contributes to the subprocess elapsed time.
    def check():
        for key, value in trial_inputs(environment, executable).items():
            if report[key] != value:
                raise TrialError(f"trial input changed: {key}")

    check()
    result = run(directory, label, command, environment, fault=fault)
    check()
    return result


def trial(directory, report):
    system = report["system"]
    commands = ci_commands(system)
    base = trial_environment()
    require_clean_checkout(base)
    executable = download(directory, system)
    report.update(trial_inputs(base, executable))
    nextest = [executable, "nextest"]
    candidate = nextest + ["run", "--status-level", "skip", "--show-progress", "none",
                           "--final-status-level", "none", "--success-output", "immediate"]
    execute = partial(checked_run, directory, report, executable)
    # Separate every writable target, including the deliberate failure.
    report["incremental"] = False
    environments = {lane: dict(base, CARGO_TARGET_DIR=str(directory / lane)) for lane in LANES}
    binaries = cargo_binary_ids(verify_target(environments["cargo"], ROOT))
    verify_target(environments["nextest"], ROOT)
    fault = directory / "fault"
    (fault / "src").mkdir(parents=True)
    (fault / "Cargo.toml").write_text('[package]\nname="fault"\nversion="0.1.0"\nedition="2024"\n[workspace]\n')
    (fault / "src/lib.rs").write_text("#[test] fn planted_failure() { assert!(false); }\n")
    report["phase"] = "fault"
    for lane, command in zip(LANES, [["cargo", "test"], candidate]):
        env = dict(base, CARGO_TARGET_DIR=str(fault / lane))
        verify_target(env, fault)
        report["fault"][lane] = execute(f"fault-{lane}", command + ["--offline"], env, fault=True)

    report["phase"] = "discovery"
    list_command = nextest + ["list", "--locked", "--workspace", "--message-format", "json"]
    output, _ = execute("nextest-list", list_command, environments["nextest"])
    listing = next(line for line in output.splitlines() if line.startswith('{"rust-build-meta"'))
    suites = json.loads(listing, object_pairs_hook=unique_fields)["rust-suites"]
    discovery, observed_binaries = nextest_inventory(suites)
    if observed_binaries != binaries:
        raise TrialError("Cargo and nextest binary identities differ")
    listed = []
    for flag in ([], ["--ignored"]):
        label = "cargo-ignored" if flag else "cargo-list"
        command = ["cargo", "test", "--locked", "--workspace", "--", "--list"] + flag
        output, _ = execute(label, command, environments["cargo"])
        listed.append(cargo_cases(output, binaries, listing=True))
    all_cases, ignored = listed
    ignored_cases = {(binary, name) for binary, name, _ in ignored if name}
    if len(set(ignored)) != len(ignored) or not set(ignored).issubset(all_cases):
        raise TrialError("duplicate or unexpected ignored listing")
    expected = [(binary, name, "ignored" if (binary, name) in ignored_cases else status)
                for binary, name, status in all_cases]
    parity([case for case in expected if not case[0].startswith("doc:")], discovery)
    debug = commands["debug"]
    filters = debug[debug.index("--") + 1:]
    skips = filters[1::2]
    active = [case for case in expected if not any(pattern in case[1] for pattern in skips)]
    report["discovery"] = dict(total=len(discovery), ignored=len(ignored_cases),
                               doctests=sum(binary.startswith("doc:") and bool(name)
                                            for binary, name, _ in expected),
                               doc_suites=sum(status == "suite" for _, _, status in expected),
                               sha256=fingerprint(expected))
    # Compare before executing any gates or collecting timing samples. The
    # unfiltered list includes ignored, deferred, platform-only and doc cases.
    if report["discovery"]["sha256"] != DISCOVERY_SHA256[system]:
        raise TrialError("platform discovery differs from the recorded inventory")
    # Cargo starts one harness per binary, nextest one per runnable case.
    # Process startup and test execution overlap. No isolated CPU time is inferred.
    report["debug"] = dict(harnesses=len(binaries),
                           runnable=sum(status == "ok" and not binary.startswith("doc:")
                                        for binary, _, status in active))
    if not report["debug"]["runnable"] or not report["discovery"]["doc_suites"]:
        raise TrialError("empty debug suite")
    if RESOLVER not in active:
        raise TrialError("missing resolver test")
    active.append(CHILD)
    if fingerprint(active) != DEBUG_SHA256[system]:
        raise TrialError("debug execution selection differs from the recorded inventory")
    names_by_profile = ["debug:" + name for _, name, _ in active if name]

    def workspace(lane, label):
        report["phase"] = label
        environment = environments[lane]
        if lane == "cargo":
            output, elapsed = execute(label, debug, environment)
            verify_child(output, lane)
            actual = cargo_cases(output, binaries)
            if actual.count(RESOLVER) != 2:
                raise TrialError("expected parent and child Cargo results")
            actual[actual.index(RESOLVER)] = CHILD
        else:
            output, elapsed = execute(label, candidate + debug[2:], environment)
            verify_child(output, lane)
            actual = nextest_cases(output, discovery, skips) + [CHILD]
            docs = ["cargo", "test", "--locked", "--workspace", "--doc", "--no-fail-fast", "--"]
            output, docs_ms = execute(label + "-docs", docs + filters, environment)
            elapsed += docs_ms
            actual += cargo_cases(output, binaries)
        parity(active, actual)
        return dict(lane=lane, elapsed_ms=elapsed, sha256=fingerprint(actual),
                    separate_doc_ms=docs_ms if lane == "nextest" else None)

    # Qualify the exact debug execution before paying for any timing runs.
    for lane in LANES:
        report["preflight"].append(workspace(lane, f"preflight-{lane}"))
    for gate, command in commands.items():
        if gate == "debug":
            continue
        if gate == "proof":
            required = [case for case in discovery if case[0] == "anvil-cli::proof_cases_tdd"]
        else:
            names = command[command.index("--exact") + 1:]
            names = [name for name in names if not name.startswith("--")]
            required = [case for case in discovery if case[1] in names]
            parity(names, [case[1] for case in required])
        if not required or any(status != "ok" for _, _, status in required):
            raise TrialError("empty or ignored dedicated suite")
        profile = "release" if gate == "release" else "debug"
        names_by_profile.extend(f"{profile}:{name}" for _, name, _ in required)
        for lane in LANES:
            label = f"{gate}-{lane}"
            report["phase"] = label
            environment = environments[lane].copy()
            if gate == "release":
                # Bound hosted disk usage. Never share a writable target.
                with tempfile.TemporaryDirectory(dir=directory) as target:
                    environment.update(CARGO_PROFILE_RELEASE_LTO="false",
                                       CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16", CARGO_TARGET_DIR=target)
                    verify_target(environment, ROOT)
                    output, elapsed = execute(label, command, environment)
            else:
                output, elapsed = execute(label, command, environment)
            actual = cargo_cases(output, binaries, profile=profile)
            parity(required, actual)
            report["gates"][label] = dict(count=len(actual), sha256=fingerprint(actual), elapsed_ms=elapsed)

    report["phase"] = "baseline"
    report["baseline"] = check_baseline(system, names_by_profile)
    for index in range(PAIRS):
        for lane in LANES if index % 2 == 0 else reversed(LANES):
            label = f"warm-{index + 1}-{lane}"
            row = dict(id=label, started_at=utc())
            row.update(workspace(lane, label))
            row["completed_at"] = utc()
            report["samples"].append(row)
    report["phase"] = "complete"


def collect(directory):
    directory.mkdir(mode=0o700, parents=True)
    report = dict(system=platform.system(), arch=platform.machine(), cpus=os.cpu_count(),
                  nextest=VERSION, started_at=utc(), phase="setup", fault={}, gates={},
                  preflight=[], samples=[])
    try:
        report.update(run=os.getenv("GITHUB_RUN_ID"), attempt=os.getenv("GITHUB_RUN_ATTEMPT"))
        trial(directory.resolve(), report)
    except Exception as error:
        (directory / "error.log").write_text(traceback.format_exc(), encoding="utf-8")
        report["error"] = str(error) if isinstance(error, TrialError) else type(error).__name__
        if isinstance(error, subprocess.CalledProcessError):
            report["exit"] = error.returncode
            report["failed_cases"] = getattr(error, "failed_cases", [])
        raise SystemExit(report.get("exit") or 1) from None
    finally:
        report["completed_at"] = utc()
        (directory / "report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print("T004_REPORT=" + json.dumps(report, separators=(",", ":")), flush=True)


# Detect edits to the reviewed source records independently of the summaries.
# These digests do not authenticate the origin of the measurements.
EVIDENCE_SHA256 = "d938750a2d63e6108cf0dc2d4a277b6b5a4fa50d06bcdab140c57a177e0019de"
TRIAL_SHA = "6a0be536ba1cb3ce26d612d667eed4164e9c83a3"


def metrics(durations):
    return dict(count=len(durations), median_ms=statistics.median(durations) if durations else None,
                min_ms=min(durations, default=None), max_ms=max(durations, default=None))


def matching_debug(record):
    preflight = record["preflight"]
    return ([row["lane"] for row in preflight] == list(LANES)
            and preflight[0]["sha256"] == preflight[1]["sha256"] == DEBUG_SHA256[record["system"]])


def summarize(record):
    """Recompute one platform. A failed trial cannot claim any speed wins."""
    system, samples = record["system"], record["samples"]
    failed = "error" in record
    start = datetime.fromisoformat(record["started_at"])
    end = datetime.fromisoformat(record["completed_at"])
    if (end <= start or record["sha"] != TRIAL_SHA or record["nextest"] != VERSION
            or record["incremental"] is not False or failed != (record["phase"] != "complete")):
        raise ValueError("invalid trial identity or status")
    if not failed:
        if record["baseline"] != baseline_inventory(system):
            raise ValueError("unrecognized platform inventory")
        if any(record["fault"].get(lane, 0) <= 0 for lane in LANES):
            raise ValueError("lost planted failure")
        if not matching_debug(record):
            raise ValueError("missing or inconsistent preflight")
        inventory = record["preflight"][0]["sha256"]
        if any(row["sha256"] != inventory for row in samples):
            raise ValueError("mixed execution inventories")
        for gate in ci_commands(system, replay=True):
            if gate == "debug":
                continue
            control = record["gates"][gate + "-cargo"]
            candidate = record["gates"][gate + "-nextest"]
            if control["count"] < 1 or any(control[k] != candidate[k] for k in ("count", "sha256")):
                raise ValueError("mismatched dedicated gates")
        if len(samples) != 2 * PAIRS:
            raise ValueError("incomplete trial")

    durations = {lane: [] for lane in LANES}
    previous = start
    for index, row in enumerate(samples):
        pair, position = divmod(index, 2)
        lane = LANES[(position + pair) % 2]
        begun = datetime.fromisoformat(row["started_at"])
        finished = datetime.fromisoformat(row["completed_at"])
        elapsed = row["elapsed_ms"]
        if (row["id"] != f"warm-{pair + 1}-{lane}" or row["lane"] != lane or elapsed <= 0
                or not previous <= begun < finished <= end
                or elapsed > (finished - begun).total_seconds() * 1000 + 2):
            raise ValueError("out-of-order or invalid measurement")
        previous = finished
        if not failed:
            durations[lane].append(elapsed)
    differences = [candidate - control for control, candidate in
                   zip(durations["cargo"], durations["nextest"], strict=True)]
    delta = None
    if differences:
        delta = round(100 * (statistics.median(durations["nextest"]) /
                             statistics.median(durations["cargo"]) - 1), 2)
    overlaps = [row["summed_case_ms"] / row["nextest_exec_ms"] for row in samples
                if not failed and "summed_case_ms" in row]
    return dict(parity=not failed, median_change_pct=delta,
                median_nextest_concurrency=round(statistics.median(overlaps), 2) if overlaps else None,
                eligible_pairs=len(differences), missing_pairs=PAIRS - len(differences),
                failures=int(failed), excluded_samples=len(samples) if failed else 0,
                trial_minutes=round((end - start).total_seconds() / 60, 3),
                cargo=metrics(durations["cargo"]), nextest=metrics(durations["nextest"]),
                candidate_minus_control_ms=differences, wins=sum(delta < 0 for delta in differences))


def summaries(evidence):
    results = {}
    for record in evidence:
        system = record["system"]
        if system in results:
            raise ValueError("duplicate platform")
        result = summarize(record)
        previous = record["excluded"]
        if any("error" not in attempt or attempt["system"] != system for attempt in previous):
            raise ValueError("a retry cannot supersede a success")
        attempts = previous + [record]
        if any(trial["discovery"]["sha256"] != DISCOVERY_SHA256[system] for trial in attempts):
            raise ValueError("platform discovery differs from the recorded inventory")
        result["matched_debug_preflights"] = sum(matching_debug(trial) for trial in attempts)
        result["excluded_samples"] += sum(len(trial["samples"]) for trial in previous)
        result["total_failures"] = len(previous) + result["failures"]
        result["retries"] = len(previous)
        result["failure_phases"] = [trial["phase"] for trial in attempts if "error" in trial]
        if record["run"]:
            for attempt in attempts:
                job = attempt["job"]
                if str(job["run_id"]) != attempt["run"] or str(job["run_attempt"]) != attempt["attempt"]:
                    raise ValueError("job and trial sources disagree")
                if (job["conclusion"] == "success") != ("error" not in attempt):
                    raise ValueError("job and trial disagree")
        clocks = [attempt["job"] for attempt in attempts] if record["run"] else attempts
        seconds = sum((datetime.fromisoformat(clock["completed_at"]) -
                       datetime.fromisoformat(clock["started_at"])).total_seconds() for clock in clocks)
        cost = "total_runner_minutes" if record["run"] else "total_local_minutes"
        result[cost] = round(seconds / 60, 3)
        results[system] = result
    if set(results) != set(ARCHIVES):
        raise ValueError("missing platform")
    return results


def verify(document):
    evidence = document["evidence"]
    digest = sha(json.dumps(evidence, sort_keys=True, separators=(",", ":"), allow_nan=False).encode())
    if digest != EVIDENCE_SHA256:
        raise ValueError("modified trial evidence")
    summary = summaries(evidence)
    if set(document) != {"evidence", "summary"} or summary != document["summary"]:
        raise ValueError("inconsistent platform summary")
    return summary


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate JSON field")
    return fields


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--collect", type=Path, metavar="PRIVATE_DIRECTORY")
    args = parser.parse_args()
    if args.collect:
        collect(args.collect)
    else:
        document = json.loads(REPORT.read_text(encoding="utf-8"), object_pairs_hook=unique_fields)
        print(json.dumps(verify(document), indent=2))
