"""T004. Cargo vs nextest runner trial.

Opt in with --collect target/runner-trial in a clean checkout. This downloads
the pinned nextest executable and builds twice. Keep the directory private:
only report.json is portable. Timings cover warm debug workspace tests,
including doctests. Proof and serial gates qualify both lanes separately.
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tarfile
import tempfile
import time
import traceback
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/ci.yml"
REPORT = Path(__file__).with_suffix(".json")
VERSION = "cargo-nextest-0.9.154"
ARCHIVES = {
    "Linux": ("x86_64-unknown-linux-gnu", "4168dffaa1d41dd9490c7027e4f59fe654d0a139cebcc96bf418d42c7c4b0e31"),
    "Windows": ("x86_64-pc-windows-msvc", "f87b8ed439cdcee1a9d623a9535babf964ab02854904c8a25380d8bded267b40"),
    "Darwin": ("universal-apple-darwin", "0418664e66de28e13d9e2cf8c3e0db947b2f59c6d5133c593538aef4e23f4ca8"),
}
LANES = ("cargo", "nextest")
PAIRS = 5


class TrialError(ValueError):
    """A diagnostic with no untrusted output or path data."""


def utc():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def fingerprint(cases):
    return sha(json.dumps(sorted(cases), separators=(",", ":")).encode())


def ci_commands(system):
    """Read only the known Cargo test command lines, never evaluate workflow shell."""
    job = {"Linux": "check", "Darwin": "macos-test", "Windows": "windows-test"}[system]
    workflow = WORKFLOW.read_text(encoding="utf-8").replace("\\\n", " ")
    body = workflow.split(f"\n  {job}:\n", 1)[1]
    body = re.split(r"\n  [\w-]+:\n", body)[0]
    commands = [line.split("|")[0].split() for line in
                re.findall(r"^ +(?:run: )?(cargo test .*)$", body, re.MULTILINE)]
    gates = (["policy"] if system == "Linux" else []) + ["proof", "debug", "batch", "release"]
    return dict(zip(gates, commands, strict=True))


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


def nextest_inventory(suites):
    """Map Cargo's executable stems to package-qualified nextest binary IDs."""
    binaries, cases = {}, []
    for binary, suite in suites.items():
        stem = suite["binary-name"].replace("-", "_")
        if stem in binaries or suite["status"] != "listed":
            raise TrialError("ambiguous or unlisted binary")
        binaries[stem] = binary
        for name, case in suite["testcases"].items():
            cases.append((binary, name, "ignored" if case["ignored"] else "ok"))
    return cases, binaries


def cargo_cases(output, binaries, listing=False):
    """Parse merged stdout/stderr so each result retains its binary identity."""
    binary, cases = None, []
    pattern = r"(.+): test" if listing else r"test (.+?) \.\.\. (.*)"
    for line in output.replace("\\", "/").splitlines():
        header = re.fullmatch(r"\s*Running .+ \(.*/([\w-]+)-[0-9a-f]+(?:\.exe)?\)", line)
        if header:
            binary = binaries[header[1].replace("-", "_")]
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


def check_baseline(system, names):
    """Reject a case removed from both runners, even if their current lists agree."""
    platform_name = {"Linux": "linux", "Darwin": "macos", "Windows": "windows"}[system]
    baseline = json.loads(REPORT.with_name("baseline.json").read_text(encoding="utf-8"))
    expected = next(job["inventory"] for job in baseline["evidence"]["jobs"]
                    if job["platform"] == platform_name and job["conclusion"] == "success")
    digest = sha("\n".join(sorted(names)).encode())
    if digest != expected:
        raise TrialError(f"T001 inventory mismatch: {len(names)} cases")
    return digest


def trial(directory, report):
    system = report["system"]
    commands = ci_commands(system)
    executable = download(directory, system)
    nextest = [executable, "nextest"]
    candidate = nextest + ["run", "--status-level", "skip", "--show-progress", "none",
                           "--final-status-level", "none", "--success-output", "immediate"]
    # Separate every writable target, including the deliberate failure.
    base = {k: v for k, v in os.environ.items()
            if not k.upper().startswith(("NEXTEST_", "CARGO_PROFILE_"))
            and not k.upper().endswith("_API_KEY")}
    for key in ("RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS",
                "CARGO_BUILD_BUILD_DIR", "CARGO_BUILD_TARGET_DIR", "RUST_TEST_THREADS"):
        base.pop(key, None)
    base.update(CARGO_TERM_COLOR="never", CARGO_INCREMENTAL="0", PYTHONDONTWRITEBYTECODE="1")
    report["incremental"] = False
    environments = {lane: dict(base, CARGO_TARGET_DIR=str(directory / lane)) for lane in LANES}
    fault = directory / "fault"
    (fault / "src").mkdir(parents=True)
    (fault / "Cargo.toml").write_text('[package]\nname="fault"\nversion="0.1.0"\nedition="2024"\n[workspace]\n')
    (fault / "src/lib.rs").write_text("#[test] fn planted_failure() { assert!(false); }\n")
    report["phase"] = "fault"
    for lane, command in zip(LANES, [["cargo", "test"], candidate]):
        env = dict(base, CARGO_TARGET_DIR=str(fault / lane))
        report["fault"][lane] = run(directory, f"fault-{lane}", command + ["--offline"], env, fault=True)

    report["phase"] = "discovery"
    output, _ = run(directory, "nextest-list", nextest + ["list", "--locked", "--workspace",
                    "--message-format", "json"], environments["nextest"])
    suites = json.loads(next(line for line in output.splitlines()
                             if line.startswith('{"rust-build-meta"')))["rust-suites"]
    discovery, binaries = nextest_inventory(suites)
    listed = []
    for flag in ([], ["--ignored"]):
        label = "cargo-ignored" if flag else "cargo-list"
        output, _ = run(directory, label, ["cargo", "test", "--locked", "--workspace", "--", "--list"] + flag,
                        environments["cargo"])
        listed.append(cargo_cases(output, binaries, listing=True))
    all_cases, ignored = listed
    ignored_cases = {(binary, name) for binary, name, _ in ignored if name}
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
    # Cargo starts one harness per binary, nextest one per runnable case.
    # Process startup and test execution overlap. No isolated CPU time is inferred.
    report["debug"] = dict(harnesses=len(binaries),
                           runnable=sum(status == "ok" and not binary.startswith("doc:")
                                        for binary, _, status in active))
    if not report["debug"]["runnable"]:
        raise TrialError("empty debug suite")
    if RESOLVER not in active:
        raise TrialError("missing resolver test")
    active.append(CHILD)
    names_by_profile = ["debug:" + name for _, name, _ in active if name]

    def workspace(lane, label):
        report["phase"] = label
        environment = environments[lane]
        if lane == "cargo":
            output, elapsed = run(directory, label, debug, environment)
            verify_child(output, lane)
            actual = cargo_cases(output, binaries)
            if actual.count(RESOLVER) != 2:
                raise TrialError("expected parent and child Cargo results")
            actual[actual.index(RESOLVER)] = CHILD
        else:
            output, elapsed = run(directory, label, candidate + debug[2:], environment)
            verify_child(output, lane)
            actual = nextest_cases(output, discovery, skips) + [CHILD]
            output, docs_ms = run(directory, label + "-docs",
                                  ["cargo", "test", "--locked", "--workspace", "--doc",
                                   "--no-fail-fast", "--"] + filters, environment)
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
                    output, elapsed = run(directory, label, command, environment)
            else:
                output, elapsed = run(directory, label, command, environment)
            actual = cargo_cases(output, binaries)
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
        def read(*args):
            return subprocess.check_output(args, cwd=ROOT, text=True).strip()

        if read("git", "status", "--porcelain"):
            raise TrialError("use a clean checkout")
        report.update(sha=read("git", "rev-parse", "HEAD"), rustc=read("rustc", "-V"),
                      cargo=read("cargo", "-V"), lock=sha((ROOT / "Cargo.lock").read_bytes()),
                      workflow=sha(WORKFLOW.read_bytes()),
                      run=os.getenv("GITHUB_RUN_ID"), attempt=os.getenv("GITHUB_RUN_ATTEMPT"))
        trial(directory.resolve(), report)
        if read("git", "status", "--porcelain") or read("git", "rev-parse", "HEAD") != report["sha"]:
            raise TrialError("tree changed")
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--collect", type=Path, metavar="PRIVATE_DIRECTORY", required=True)
    collect(parser.parse_args().collect)
