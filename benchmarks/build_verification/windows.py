"""T006 hosted collector. Use the pinned draft CI jobs, never a shared cache."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

import test_runner as runner

OUTPUT = runner.ROOT / "target/t006"
EXTRACTION = OUTPUT / "build"
ARCHIVE = OUTPUT / "suite.tar.zst"
MANIFEST = OUTPUT / "manifest.json"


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


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def produce(reference, environment, commands, metadata, report, execute, nextest):
    binaries = runner.cargo_binary_ids(metadata)
    archive = nextest + ["archive", "--workspace", "--locked", "--archive-file", str(ARCHIVE)]
    _, report["archive_ms"] = execute("archive", archive, environment)
    debug = commands["debug"]
    filters = debug[debug.index("--") + 1:]
    listing = nextest + ["list", "--workspace", "--locked", "--message-format", "json",
                         "--partition", "hash:1/2", "--", *filters]
    output, report["list_ms"] = execute("discovery", listing, environment)
    listing = next(line for line in output.splitlines() if line.startswith('{"rust-build-meta"'))
    suites = json.loads(listing, object_pairs_hook=runner.unique_fields)["rust-suites"]
    discovery, observed = runner.nextest_inventory(suites)
    if observed != binaries:
        raise ValueError("executable mismatch")
    docs = ["cargo", "test", "--locked", "--workspace", "--doc", "--no-fail-fast", "--", *filters]
    output, report["docs_ms"] = execute("docs", docs, environment)
    documents = runner.cargo_cases(output, binaries)
    report["discovery"] = runner.fingerprint(discovery + documents)
    if report["discovery"] != runner.DISCOVERY_SHA256["Windows"]:
        raise ValueError("unexpected Windows inventory")
    roster, selected = [], []
    for binary, name, status in sorted(discovery):
        match = suites[binary]["testcases"][name]["filter-match"]
        deferred = any(skip in name for skip in filters[1::2])
        if not deferred:
            selected.append((binary, name, status))
        owner = 0
        if not deferred and status == "ok":
            if match["status"] == "matches":
                owner = 1
            elif match.get("reason") == "partition":
                owner = 2
            else:
                raise ValueError("unexpected exclusion")
        roster.append([binary, name, owner])
    report["selection"] = runner.fingerprint(selected + documents + [runner.CHILD])
    if report["selection"] != runner.DEBUG_SHA256["Windows"]:
        raise ValueError("unexpected debug selection")
    assignment = [owner for _, _, owner in roster if owner]
    report["assignment"] = "".join(map(str, assignment))
    coverage(reference["debug"]["runnable"],
             [dict(part=part, conclusion="success", passed=[i for i, owner in enumerate(assignment)
                                                         if owner == part]) for part in [1, 2]], 2)
    report["gates"] = {}
    for gate in ["proof", "batch", "release"]:
        env = environment.copy()
        if gate == "release":
            env.update(CARGO_PROFILE_RELEASE_LTO="false", CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16",
                       CARGO_TARGET_DIR=str(OUTPUT / "release"))
            runner.verify_target(env, runner.ROOT)
        output, elapsed = execute(gate, commands[gate], env)
        actual = runner.cargo_cases(output, binaries, profile="release" if gate == "release" else "debug")
        summary = dict(count=len(actual), sha256=runner.fingerprint(actual))
        if summary != {k: reference["gates"][gate + "-cargo"][k] for k in summary}:
            raise ValueError("dedicated gate mismatch")
        report["gates"][gate] = dict(**summary, elapsed_ms=elapsed)
    return roster


def collect():
    reference = prerequisite()
    commands = runner.ci_commands("Windows")
    environment = dict(runner.trial_environment(), CARGO_TARGET_DIR=str(EXTRACTION / "target"))
    EXTRACTION.mkdir(parents=True)
    executable = runner.download(OUTPUT, "Windows")
    identity = runner.trial_inputs(environment, executable)
    identity.update(image=os.environ["ImageVersion"], run=os.environ["GITHUB_RUN_ID"],
                    attempt=os.environ["GITHUB_RUN_ATTEMPT"], nextest=runner.VERSION,
                    workspace=runner.sha(str(runner.ROOT).encode()))
    if any(identity[key] != reference[key] for key in ["system", "arch", "cpus", "rustc", "cargo", "lock", "workflow"]):
        raise ValueError("runner changed since T004")
    metadata = runner.verify_target(environment, runner.ROOT)
    nextest = [executable, "nextest"]
    report = dict(identity=identity, started_at=runner.utc())

    def execute(label, command, env):
        return runner.checked_run(OUTPUT, identity, executable, label, command, env)

    if sys.argv[1] == "build":
        roster = produce(reference, environment, commands, metadata, report, execute, nextest)
        manifest = dict(identity=identity, archive=digest(ARCHIVE), roster=roster)
        MANIFEST.write_text(json.dumps(manifest), encoding="utf-8")
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
            print("manifest=" + digest(MANIFEST), file=stream)
    else:
        if digest(MANIFEST) != os.environ["EXPECTED_MANIFEST"]:
            raise ValueError("invalid manifest")
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"), object_pairs_hook=runner.unique_fields)
        if identity != manifest["identity"] or digest(ARCHIVE) != manifest["archive"]:
            raise ValueError("archive or worker mismatch")
        part = report["part"] = int(sys.argv[1])
        debug = commands["debug"]
        command = nextest + ["run", "--archive-file", str(ARCHIVE), "--extract-to", str(EXTRACTION),
                             "--workspace-remap", str(runner.ROOT), "--no-fail-fast",
                             "--status-level", "skip", "--show-progress", "none",
                             "--final-status-level", "none", "--success-output", "immediate"]
        if part:
            command += ["--partition", f"hash:{part}/2"]
        output, report["execute_ms"] = execute("run", command + debug[debug.index("--"):], environment)
        report["passed"] = executed(output, manifest["roster"], part)
        if not report["passed"] or not (EXTRACTION / "target/debug/anvil-rs.exe").is_file():
            raise ValueError("empty partition or missing CLI")
    report.update(archive=manifest["archive"], archive_bytes=ARCHIVE.stat().st_size,
                  manifest=digest(MANIFEST), completed_at=runner.utc())
    print("T006_REPORT=" + json.dumps(report, separators=(",", ":")))


if __name__ == "__main__":
    try:
        collect()
    except runner.TrialError as error:
        print("Trial refused", error)
        raise SystemExit(1) from None
    except subprocess.CalledProcessError as error:
        print("Exit status", error.returncode, getattr(error, "failed_cases", []))
        raise SystemExit(1) from None
