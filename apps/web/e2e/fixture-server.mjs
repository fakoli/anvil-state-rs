#!/usr/bin/env node
/**
 * Self-contained ephemeral E2E fixture server for Playwright Workbench v2 tests.
 *
 * Pure Node.js + compiled `anvil-rs` binary (zero Python dependency).
 * Seeds isolated temporary Git repositories and `~/.anvil/` state under `os.tmpdir()`
 * (never touching the host user's `~/.anvil`), enrolls them via `anvil-rs web enroll`,
 * optionally registers gateway-managed remote hosts via `anvil-rs web host-add`,
 * spawns `anvil-rs --json web --host 127.0.0.1 --allow-writes ...`, and cleans up
 * both the child server process and all temporary files on exit.
 */

import { execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

const SCRIPT_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(SCRIPT_DIR, "..", "..", "..");

function parseArgs(argv) {
  const opts = {
    port: 18781,
    variant: "default",
    remoteHosts: [],
    metadataFile: null,
    bin: null,
    allowNonLoopback: false,
    publicPort: null,
    authMode: null,
    apiKeyFileAuto: false,
    allowedOrigins: [],
    tailscaleAllowedUsers: [],
    trustedProxyIps: [],
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--port") {
      const val = argv[++i];
      const parsed = Number(val);
      if (!Number.isInteger(parsed) || parsed < 0 || parsed > 65535) {
        throw new Error(`Invalid --port value: ${val}`);
      }
      opts.port = parsed;
    } else if (arg === "--variant") {
      const val = argv[++i];
      if (val !== "default" && val !== "host-b") {
        throw new Error(`Invalid --variant value: ${val}`);
      }
      opts.variant = val;
    } else if (arg === "--remote-host") {
      const spec = argv[++i];
      if (!spec) {
        throw new Error("Missing value for --remote-host id=label=url");
      }
      const firstEq = spec.indexOf("=");
      const secondEq = firstEq >= 0 ? spec.indexOf("=", firstEq + 1) : -1;
      if (firstEq <= 0 || secondEq <= firstEq + 1) {
        throw new Error(`--remote-host must use id=label=url format, got: ${spec}`);
      }
      opts.remoteHosts.push({
        id: spec.slice(0, firstEq),
        label: spec.slice(firstEq + 1, secondEq),
        url: spec.slice(secondEq + 1),
      });
    } else if (arg === "--metadata-file") {
      opts.metadataFile = argv[++i] ?? null;
    } else if (arg === "--metadata-file-env") {
      const envName = argv[++i];
      if (!envName || !/^[A-Z0-9_]+$/i.test(envName)) {
        throw new Error(`Invalid --metadata-file-env name: ${String(envName)}`);
      }
      const envVal = process.env[envName]?.trim();
      if (!envVal) {
        throw new Error(`Environment variable ${envName} is unset or empty for --metadata-file-env`);
      }
      opts.metadataFile = envVal;
    } else if (arg === "--bin") {
      opts.bin = argv[++i] ?? null;
    } else if (arg === "--allow-non-loopback") {
      opts.allowNonLoopback = true;
    } else if (arg === "--public-port") {
      const val = argv[++i];
      const parsed = Number(val);
      if (!Number.isInteger(parsed) || parsed < 1 || parsed > 65535) {
        throw new Error(`Invalid --public-port value: ${val}`);
      }
      opts.publicPort = parsed;
    } else if (arg === "--auth-mode") {
      const val = argv[++i];
      if (val !== "none" && val !== "api-key" && val !== "tailscale") {
        throw new Error(`Invalid --auth-mode value: ${String(val)}`);
      }
      opts.authMode = val;
    } else if (arg === "--api-key-file-auto") {
      opts.apiKeyFileAuto = true;
    } else if (arg === "--allowed-origin") {
      const val = argv[++i];
      if (!val) throw new Error("Missing value for --allowed-origin");
      opts.allowedOrigins.push(val);
    } else if (arg === "--tailscale-allowed-user") {
      const val = argv[++i];
      if (!val) throw new Error("Missing value for --tailscale-allowed-user");
      opts.tailscaleAllowedUsers.push(val);
    } else if (arg === "--trusted-proxy-ip") {
      const val = argv[++i];
      if (!val) throw new Error("Missing value for --trusted-proxy-ip");
      opts.trustedProxyIps.push(val);
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  return opts;
}

function resolveAnvilBinary(explicitBin) {
  const candidates = [
    explicitBin,
    process.env.ANVIL_E2E_BIN,
    path.join(REPO_ROOT, "target", "debug", process.platform === "win32" ? "anvil-rs.exe" : "anvil-rs"),
    path.join(REPO_ROOT, "target", "release", process.platform === "win32" ? "anvil-rs.exe" : "anvil-rs"),
  ].filter(Boolean);

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  throw new Error(
    `Compiled anvil-rs binary not found. Run 'cargo build --locked -p anvil-cli' first (checked: ${candidates.join(", ")}).`,
  );
}

function buildIsolatedEnv(fakeHome, actor) {
  const env = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (value === undefined) continue;
    if (
      key.startsWith("ANVIL_") ||
      key.startsWith("GIT_") ||
      key === "HOME" ||
      key === "USERPROFILE" ||
      key === "XDG_CONFIG_HOME" ||
      key === "XDG_DATA_HOME" ||
      key === "XDG_STATE_HOME"
    ) {
      continue;
    }
    env[key] = value;
  }
  env.HOME = fakeHome;
  env.USERPROFILE = fakeHome;
  env.XDG_CONFIG_HOME = path.join(fakeHome, ".config");
  env.XDG_DATA_HOME = path.join(fakeHome, ".local", "share");
  env.XDG_STATE_HOME = path.join(fakeHome, ".local", "state");
  env.ANVIL_ACTOR = actor;
  env.GIT_AUTHOR_NAME = "Anvil E2E";
  env.GIT_AUTHOR_EMAIL = "e2e@example.test";
  env.GIT_COMMITTER_NAME = "Anvil E2E";
  env.GIT_COMMITTER_EMAIL = "e2e@example.test";
  env.GIT_CONFIG_NOSYSTEM = "1";
  env.GIT_CONFIG_GLOBAL = process.platform === "win32" ? "NUL" : "/dev/null";
  return env;
}

function runCmd(bin, args, { cwd, env }) {
  try {
    return execFileSync(bin, args, {
      cwd,
      env,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
  } catch (err) {
    const stdout = err?.stdout ? String(err.stdout) : "";
    const stderr = err?.stderr ? String(err.stderr) : "";
    throw new Error(
      `Command failed: ${bin} ${args.join(" ")} (cwd=${cwd})\nstdout:\n${stdout}\nstderr:\n${stderr}`,
    );
  }
}

function runAnvilJson(anvilBin, args, { cwd, env }) {
  const raw = runCmd(anvilBin, ["--json", ...args], { cwd, env }).trim();
  const parsed = JSON.parse(raw);
  if (!parsed || parsed.ok !== true) {
    throw new Error(`anvil-rs returned error for '${args.join(" ")}': ${raw}`);
  }
  return parsed.data;
}

function initGitRepo(repoDir, files, env) {
  fs.mkdirSync(repoDir, { recursive: true });
  runCmd("git", ["init", "-b", "main"], { cwd: repoDir, env });
  for (const [relPath, content] of Object.entries(files)) {
    const abs = path.join(repoDir, relPath);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, "utf8");
  }
  runCmd("git", ["add", "."], { cwd: repoDir, env });
  runCmd("git", ["commit", "-m", "Initial commit"], { cwd: repoDir, env });
}

function writeSettingsFile(settingsPath, lines) {
  fs.mkdirSync(path.dirname(settingsPath), { recursive: true, mode: 0o700 });
  fs.writeFileSync(settingsPath, `${lines.join("\n")}\n`, { encoding: "utf8", mode: 0o600 });
}

function seedAlphaRepo(anvilBin, repoDir, actor, env) {
  initGitRepo(
    repoDir,
    {
      "src/math_ops.mjs": "export function add(a, b) {\n  return a + b;\n}\n",
      "src/middleware.mjs": "export function wrapHandler(fn) {\n  return (req) => fn(req);\n}\n",
      "src/telemetry.mjs": "export function recordMetric(name, value) {\n  return { name, value };\n}\n",
      "src/config.mjs": "export function validateConfig(cfg) {\n  return Boolean(cfg);\n}\n",
      "src/notes.mjs": "export function formatReleaseNote(version) {\n  return `Release ${version}`;\n}\n",
      "tests/math.test.mjs":
        'import test from "node:test";\n' +
        'import assert from "node:assert/strict";\n' +
        'import { add } from "../src/math_ops.mjs";\n\n' +
        'test("add returns sum", () => {\n' +
        "  assert.equal(add(2, 3), 5);\n" +
        "});\n",
    },
    env,
  );

  const initData = runAnvilJson(
    anvilBin,
    ["init", "--name", "Alpha App", "--project-id", "alpha-app"],
    {
      cwd: repoDir,
      env,
    },
  );
  const keygenData = runAnvilJson(anvilBin, ["keygen", "--actor", actor], {
    cwd: repoDir,
    env,
  });
  const stateDir = initData.state_dir ?? keygenData.state_dir;
  const pubKeyHex = keygenData.public_key ?? keygenData.public_key_hex;
  if (!stateDir || !pubKeyHex) {
    throw new Error(
      `Expected state_dir and public_key_hex from init/keygen, got: ${JSON.stringify({ initData, keygenData })}`,
    );
  }
  fs.writeFileSync(path.join(stateDir, "trusted_reviewers.txt"), `${pubKeyHex}\n`, {
    encoding: "utf8",
    mode: 0o600,
  });

  const prdMarkdown = `# Alpha App

## Summary
Core math operations, middleware pipeline, telemetry exporter, and config validation for the E2E workbench.

## Goals
- Deliver verified math helpers with automated Node test proofs.
- Maintain clean dependency ordering and conflict-free concurrent claims.

## Requirements
- R001: Provide a verified subtract helper with automated tests.
- R002: Provide a request middleware wrapper with active claim tracking.
- R003: Wire telemetry exporter after core math helpers complete.
- R004: Provide strict configuration schema validation.

## Open Questions
- **OQ001:** Should telemetry metrics use sliding windows or fixed buckets?

## Features

### F001: Core Operations
**Requirements:** R001, R002, R003, R004
Core math, middleware, telemetry, and configuration workflows.

## Tasks

### T001: Implement subtract helper
**Feature:** F001
**Priority:** high
**Type:** feature
**Likely files:** src/math_ops.mjs, tests/math.test.mjs
Add a deterministic subtract helper with unit tests.
**Acceptance criteria:**
- \`subtract(a, b)\` returns \`a - b\`
- Node unit tests pass
**Verification:**
- \`node --test tests/math.test.mjs\`

### T002: Build request middleware
**Feature:** F001
**Priority:** high
**Type:** feature
**Likely files:** src/middleware.mjs
Add request lifecycle middleware for structured logging.
**Acceptance criteria:**
- Request middleware wraps synchronous and async handlers
**Verification:**
- \`node --test tests/math.test.mjs\`

### T003: Wire telemetry exporter
**Feature:** F001
**Priority:** medium
**Type:** feature
**Dependencies:** T001
**Likely files:** src/telemetry.mjs
Export structured metrics after core helpers land.
**Acceptance criteria:**
- Exporter emits counter snapshots cleanly
**Verification:**
- \`node --test tests/math.test.mjs\`

### T004: Add configuration schema validation
**Feature:** F001
**Priority:** medium
**Type:** feature
**Likely files:** src/config.mjs
Validate startup configuration bounds and defaults.
**Acceptance criteria:**
- Invalid port values are rejected cleanly
**Verification:**
- \`node --test tests/math.test.mjs\`

### T005: Publish release notes helper
**Feature:** F001
**Priority:** low
**Type:** feature
**Likely files:** src/notes.mjs
Provide a deterministic release note formatter for bundle checkpoint testing.
**Acceptance criteria:**
- Formatter returns non-empty version banner
**Verification:**
- \`node --test tests/math.test.mjs\`
`;

  const prdPath = path.join(repoDir, "prd.md");
  fs.writeFileSync(prdPath, prdMarkdown, "utf8");
  runAnvilJson(anvilBin, ["prd", "parse", "--file", prdPath], { cwd: repoDir, env });
  runAnvilJson(anvilBin, ["prd", "review"], { cwd: repoDir, env });
  runAnvilJson(anvilBin, ["prd", "review", "--approve"], { cwd: repoDir, env });
  runAnvilJson(anvilBin, ["plan"], { cwd: repoDir, env });
  runAnvilJson(anvilBin, ["score"], { cwd: repoDir, env });
  runAnvilJson(anvilBin, ["review", "tasks", "--ready"], { cwd: repoDir, env });

  // T001 -> claimed & submitted by distinct builder actor (respecting forbid_self_review)
  const builderActor = "e2e-builder";
  const t1Claim = runAnvilJson(
    anvilBin,
    ["claim", "T001", "--worktree", "--actor", builderActor],
    { cwd: repoDir, env },
  );
  const t1ClaimId = t1Claim.claim_id ?? t1Claim.claim?.claim_id;
  const t1Worktree = t1Claim.worktree_path ?? t1Claim.claim?.worktree_path;
  if (!t1ClaimId || !t1Worktree || !fs.existsSync(t1Worktree)) {
    throw new Error(`Expected linked worktree and claim_id for T001, got: ${JSON.stringify(t1Claim)}`);
  }
  fs.writeFileSync(
    path.join(t1Worktree, "src/math_ops.mjs"),
    "export function add(a, b) {\n  return a + b;\n}\n\nexport function subtract(a, b) {\n  return a - b;\n}\n",
    "utf8",
  );
  fs.writeFileSync(
    path.join(t1Worktree, "tests/math.test.mjs"),
    'import test from "node:test";\n' +
      'import assert from "node:assert/strict";\n' +
      'import { add, subtract } from "../src/math_ops.mjs";\n\n' +
      'test("add returns sum", () => {\n' +
      "  assert.equal(add(2, 3), 5);\n" +
      "});\n\n" +
      'test("subtract returns difference", () => {\n' +
      "  assert.equal(subtract(9, 4), 5);\n" +
      "});\n",
    "utf8",
  );
  runCmd("git", ["add", "src/math_ops.mjs", "tests/math.test.mjs"], { cwd: t1Worktree, env });
  runCmd("git", ["commit", "-m", "Implement subtract helper"], { cwd: t1Worktree, env });
  runAnvilJson(
    anvilBin,
    [
      "progress",
      "T001",
      "--claim",
      t1ClaimId,
      "--phase",
      "implement",
      "--summary",
      "Implemented subtract helper and unit tests",
      "--file",
      "src/math_ops.mjs",
      "--file",
      "tests/math.test.mjs",
      "--actor",
      builderActor,
    ],
    { cwd: t1Worktree, env },
  );
  runAnvilJson(
    anvilBin,
    [
      "submit",
      "T001",
      "--claim",
      t1ClaimId,
      "--cmd",
      "node --test tests/math.test.mjs",
      "--diff-file",
      "src/math_ops.mjs",
      "--diff-file",
      "tests/math.test.mjs",
      "--actor",
      builderActor,
    ],
    { cwd: t1Worktree, env },
  );

  // T002 -> claimed in a linked worktree + progress recorded (eligible for lease renewal + merge-check)
  const t2Claim = runAnvilJson(
    anvilBin,
    ["claim", "T002", "--worktree", "--actor", actor],
    { cwd: repoDir, env },
  );
  const t2ClaimId = t2Claim.claim_id ?? t2Claim.claim?.claim_id;
  const t2Worktree = t2Claim.worktree_path ?? t2Claim.claim?.worktree_path;
  if (!t2ClaimId || !t2Worktree || !fs.existsSync(t2Worktree)) {
    throw new Error(`Expected linked worktree and claim_id for T002, got: ${JSON.stringify(t2Claim)}`);
  }
  fs.writeFileSync(
    path.join(t2Worktree, "src/middleware.mjs"),
    "export function wrapHandler(fn) {\n  return (req) => ({ handled: true, result: fn(req) });\n}\n",
    "utf8",
  );
  runCmd("git", ["add", "src/middleware.mjs"], { cwd: t2Worktree, env });
  runCmd("git", ["commit", "-m", "Draft request middleware wrapper"], { cwd: t2Worktree, env });
  runAnvilJson(
    anvilBin,
    [
      "progress",
      "T002",
      "--claim",
      t2ClaimId,
      "--phase",
      "implement",
      "--summary",
      "Implemented initial middleware wrapper",
      "--file",
      "src/middleware.mjs",
      "--actor",
      actor,
    ],
    { cwd: t2Worktree, env },
  );

  // Seed a completed execution bundle B000 (T005) with 3 independent PASS reviews so J08 can checkpoint it cleanly.
  runAnvilJson(
    anvilBin,
    ["bundle", "create", "B000", "T005", "--coordinator", actor, "--actor", actor],
    { cwd: repoDir, env },
  );
  runAnvilJson(anvilBin, ["bundle", "claim", "B000", "--actor", actor], {
    cwd: repoDir,
    env,
  });
  runAnvilJson(
    anvilBin,
    [
      "progress",
      "T005",
      "--phase",
      "implement",
      "--summary",
      "Implemented release note formatter",
      "--file",
      "src/notes.mjs",
      "--actor",
      actor,
    ],
    { cwd: repoDir, env },
  );
  runAnvilJson(
    anvilBin,
    [
      "submit",
      "T005",
      "--cmd",
      "node --test tests/math.test.mjs",
      "--diff-file",
      "src/notes.mjs",
      "--actor",
      actor,
    ],
    { cwd: repoDir, env },
  );
  runAnvilJson(anvilBin, ["bundle", "complete", "B000", "--actor", actor], {
    cwd: repoDir,
    env,
  });
  for (const [angle, reviewer] of [
    ["architecture", "rev-arch"],
    ["correctness", "rev-corr"],
    ["security", "rev-sec"],
  ]) {
    runAnvilJson(
      anvilBin,
      [
        "bundle",
        "review",
        "B000",
        "--angle",
        angle,
        "--decision",
        "approved",
        "--notes",
        `${angle} check passed`,
        "--actor",
        reviewer,
      ],
      { cwd: repoDir, env },
    );
  }
  runAnvilJson(anvilBin, ["bundle", "finalize-review", "B000", "--actor", actor], {
    cwd: repoDir,
    env,
  });

  // Secondary named PRD `mobile-companion` in draft with unresolved OQ001 decision
  const mobilePrd = `# Mobile Companion

## Summary
Offline-first synchronization companion client.

## Goals
- Support resilient local queue replay when connectivity resumes.

## Requirements
- R001: Queue outbound status mutations while offline.

## Open Questions
- **OQ001:** Which offline storage engine should the mobile companion use?

## Features

### F001: Offline Sync
**Requirements:** R001
Resilient queue persistence.

## Tasks

### T001: Implement offline mutation queue
**Feature:** F001
**Priority:** medium
**Type:** feature
**Likely files:** src/offline_queue.mjs
Persist pending mutations cleanly across restarts.
**Acceptance criteria:**
- Pending mutations replay in FIFO order
**Verification:**
- \`node --test tests/math.test.mjs\`
`;
  const mobilePrdPath = path.join(repoDir, "mobile-companion.md");
  fs.writeFileSync(mobilePrdPath, mobilePrd, "utf8");
  runAnvilJson(
    anvilBin,
    ["prd", "create", "--id", "mobile-companion", "--title", "Mobile Companion"],
    { cwd: repoDir, env },
  );
  runAnvilJson(
    anvilBin,
    ["prd", "parse", "--id", "mobile-companion", "--file", mobilePrdPath],
    { cwd: repoDir, env },
  );

  return {
    t1_claim_id: t1ClaimId,
    t2_claim_id: t2ClaimId,
  };
}

function seedSimpleRepo(anvilBin, repoDir, { name, projectId, taskTitle, likelyFile }, env) {
  initGitRepo(
    repoDir,
    {
      [likelyFile]: "export function health() {\n  return { ok: true };\n}\n",
      "tests/smoke.test.mjs":
        'import test from "node:test";\nimport assert from "node:assert/strict";\ntest("ok", () => assert.equal(1 + 1, 2));\n',
    },
    env,
  );
  runAnvilJson(anvilBin, ["init", "--name", name, "--project-id", projectId], {
    cwd: repoDir,
    env,
  });
  const prdPath = path.join(repoDir, "prd.md");
  fs.writeFileSync(
    prdPath,
    `# ${name}

## Summary
Service workspace for ${name}.

## Goals
- Ship reliable ${name} handlers.

## Requirements
- R001: Provide core ${name} entrypoint.

## Features

### F001: Service Core
**Requirements:** R001
Primary handler implementation.

## Tasks

### T001: ${taskTitle}
**Feature:** F001
**Priority:** high
**Type:** feature
**Likely files:** ${likelyFile}
Implement ${taskTitle.toLowerCase()}.
**Acceptance criteria:**
- Handler returns deterministic structured status
**Verification:**
- \`node --test tests/smoke.test.mjs\`
`,
    "utf8",
  );
  runAnvilJson(anvilBin, ["prd", "parse", "--file", prdPath], { cwd: repoDir, env });
  runAnvilJson(anvilBin, ["prd", "review"], { cwd: repoDir, env });
  runAnvilJson(anvilBin, ["prd", "review", "--approve"], { cwd: repoDir, env });
  runAnvilJson(anvilBin, ["plan"], { cwd: repoDir, env });
  runAnvilJson(anvilBin, ["score"], { cwd: repoDir, env });
  runAnvilJson(anvilBin, ["review", "tasks", "--ready"], { cwd: repoDir, env });
}

function ensureSafeMetadataParent(parentDir) {
  const resolvedParent = path.resolve(parentDir);
  const tmpRaw = path.resolve(os.tmpdir());
  const tmpReal = fs.realpathSync(tmpRaw);
  let basePrefix = null;
  let rel = null;
  if (resolvedParent === tmpRaw || resolvedParent.startsWith(`${tmpRaw}${path.sep}`)) {
    basePrefix = tmpReal;
    rel = path.relative(tmpRaw, resolvedParent);
  } else if (resolvedParent === tmpReal || resolvedParent.startsWith(`${tmpReal}${path.sep}`)) {
    basePrefix = tmpReal;
    rel = path.relative(tmpReal, resolvedParent);
  }

  if (basePrefix !== null && rel !== null) {
    let current = basePrefix;
    const segments = rel ? rel.split(path.sep).filter(Boolean) : [];
    for (const segment of segments) {
      current = path.join(current, segment);
      try {
        const st = fs.lstatSync(current);
        if (st.isSymbolicLink() || !st.isDirectory()) {
          throw new Error(
            `Refusing to traverse symlinked or non-directory metadata ancestor: ${current}`,
          );
        }
      } catch (err) {
        if (err && err.code === "ENOENT") {
          fs.mkdirSync(current, { mode: 0o700 });
          fs.chmodSync(current, 0o700);
        } else {
          throw err;
        }
      }
    }
    return current;
  }

  try {
    const st = fs.lstatSync(resolvedParent);
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new Error(
        `Refusing to write metadata into symlinked or non-directory parent: ${resolvedParent}`,
      );
    }
  } catch (err) {
    if (err && err.code === "ENOENT") {
      fs.mkdirSync(resolvedParent, { recursive: true, mode: 0o700 });
      const created = fs.lstatSync(resolvedParent);
      if (created.isSymbolicLink() || !created.isDirectory()) {
        throw new Error(`Refusing to write metadata into symlinked parent: ${resolvedParent}`);
      }
    } else {
      throw err;
    }
  }
  return resolvedParent;
}

function assertMetadataTargetNotSymlink(targetPath) {
  try {
    const st = fs.lstatSync(targetPath);
    if (st.isSymbolicLink() || !st.isFile()) {
      throw new Error(
        `Refusing to overwrite symlink or non-regular metadata file: ${targetPath}`,
      );
    }
  } catch (err) {
    if (!err || err.code !== "ENOENT") {
      throw err;
    }
  }
}

function writeMetadataFileSafely(metadataFile, content) {
  const resolvedTarget = path.resolve(metadataFile);
  const safeParent = ensureSafeMetadataParent(path.dirname(resolvedTarget));
  const safeTarget = path.join(safeParent, path.basename(resolvedTarget));
  assertMetadataTargetNotSymlink(safeTarget);

  const tmpName = `.meta-${process.pid}-${crypto.randomBytes(8).toString("hex")}.tmp`;
  const tmpPath = path.join(safeParent, tmpName);
  const openFlags =
    fs.constants.O_CREAT |
    fs.constants.O_EXCL |
    fs.constants.O_WRONLY |
    (fs.constants.O_NOFOLLOW ?? 0);

  let fd = null;
  try {
    fd = fs.openSync(tmpPath, openFlags, 0o600);
    fs.writeFileSync(fd, content, "utf8");
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = null;

    assertMetadataTargetNotSymlink(safeTarget);
    fs.renameSync(tmpPath, safeTarget);
  } catch (err) {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // Ignore close error on failure path.
      }
    }
    try {
      fs.unlinkSync(tmpPath);
    } catch {
      // Ignore temp unlink error on failure path.
    }
    throw err;
  }
}

function cleanupMetadataFileSafely(metadataFile) {
  try {
    const resolvedTarget = path.resolve(metadataFile);
    const parentDir = path.dirname(resolvedTarget);
    const parentStat = fs.lstatSync(parentDir);
    if (parentStat.isSymbolicLink() || !parentStat.isDirectory()) {
      return;
    }
    try {
      const targetStat = fs.lstatSync(resolvedTarget);
      if (!targetStat.isSymbolicLink() && targetStat.isFile()) {
        fs.unlinkSync(resolvedTarget);
      }
    } catch {
      // Ignore already-removed metadata file.
    }
    if (path.basename(parentDir).startsWith("anvil-rs-e2e-meta-")) {
      try {
        fs.rmdirSync(parentDir);
      } catch {
        // Ignore if directory is non-empty or already removed.
      }
    }
  } catch {
    // Ignore cleanup errors.
  }
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const anvilBin = resolveAnvilBinary(opts.bin);
  const actor = opts.variant === "host-b" ? "host-b-operator" : "e2e-operator";

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), `anvil-rs-e2e-${opts.variant}-`));
  fs.chmodSync(tmpRoot, 0o700);
  const fakeHome = path.join(tmpRoot, "home");
  const workspacesRoot = path.join(tmpRoot, "workspaces");
  fs.mkdirSync(fakeHome, { recursive: true, mode: 0o700 });
  fs.mkdirSync(workspacesRoot, { recursive: true, mode: 0o700 });

  const catalogPath = path.join(fakeHome, ".anvil", "serve-catalog.json");
  const settingsPath = path.join(fakeHome, ".config", "anvil", "web-settings.yaml");
  const env = buildIsolatedEnv(fakeHome, actor);

  let serverProc = null;
  let cleanedUp = false;

  const cleanup = async (exitCode = 0) => {
    if (cleanedUp) return;
    cleanedUp = true;

    if (serverProc && serverProc.exitCode === null && serverProc.signalCode === null) {
      const waitExit = new Promise((resolve) => {
        serverProc.once("exit", () => resolve());
      });
      try {
        serverProc.kill("SIGTERM");
      } catch {
        // Already exited.
      }
      const timeout = setTimeout(() => {
        if (serverProc && serverProc.exitCode === null && serverProc.signalCode === null) {
          try {
            serverProc.kill("SIGKILL");
          } catch {
            // Ignore.
          }
        }
      }, 3000);
      await waitExit;
      clearTimeout(timeout);
    }

    if (opts.metadataFile) {
      cleanupMetadataFileSafely(opts.metadataFile);
    }
    try {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    } catch {
      // Ignore.
    }
    process.exit(exitCode);
  };

  process.on("SIGTERM", () => {
    void cleanup(0);
  });
  process.on("SIGINT", () => {
    void cleanup(0);
  });
  process.on("SIGHUP", () => {
    void cleanup(0);
  });

  let openableRepoPath = null;
  let alphaMeta = null;

  try {
    if (opts.variant === "default") {
      writeSettingsFile(settingsPath, [
        "llm_provider: agent-sdk",
        "llm_model: claude-sonnet-4-6",
        "default_actor: e2e-operator",
      ]);

      const alphaDir = path.join(workspacesRoot, "alpha-app");
      const betaDir = path.join(workspacesRoot, "beta-service");
      const deltaDir = path.join(workspacesRoot, "delta-openable");
      openableRepoPath = deltaDir;

      alphaMeta = seedAlphaRepo(anvilBin, alphaDir, actor, env);
      seedSimpleRepo(
        anvilBin,
        betaDir,
        {
          name: "Beta Service",
          projectId: "beta-service",
          taskTitle: "Implement health check handler",
          likelyFile: "src/health.mjs",
        },
        env,
      );
      seedSimpleRepo(
        anvilBin,
        deltaDir,
        {
          name: "Delta Openable",
          projectId: "delta-openable",
          taskTitle: "Implement delta sync handler",
          likelyFile: "src/delta.mjs",
        },
        env,
      );

      // Enroll Alpha App and Beta Service only; leave Delta Openable unenrolled for browser Open/Close E2E.
      runAnvilJson(
        anvilBin,
        ["web", "--config", catalogPath, "enroll", alphaDir, "--label", "Alpha App"],
        { cwd: tmpRoot, env },
      );
      runAnvilJson(
        anvilBin,
        ["web", "--config", catalogPath, "enroll", betaDir, "--label", "Beta Service"],
        { cwd: tmpRoot, env },
      );
    } else {
      writeSettingsFile(settingsPath, [
        "llm_provider: codex",
        "llm_model: gpt-5.4-mini",
        "default_actor: host-b-operator",
      ]);

      const gammaDir = path.join(workspacesRoot, "gamma-worker");
      seedSimpleRepo(
        anvilBin,
        gammaDir,
        {
          name: "Gamma Worker",
          projectId: "gamma-worker",
          taskTitle: "Implement Host B telemetry pipeline",
          likelyFile: "src/worker.mjs",
        },
        env,
      );
      runAnvilJson(
        anvilBin,
        ["web", "--config", catalogPath, "enroll", gammaDir, "--label", "Gamma Worker"],
        { cwd: tmpRoot, env },
      );
    }

    for (const remote of opts.remoteHosts) {
      runAnvilJson(
        anvilBin,
        [
          "web",
          "--config",
          catalogPath,
          "host-add",
          remote.id,
          remote.url,
          "--label",
          remote.label,
        ],
        { cwd: tmpRoot, env },
      );
    }

    const serveArgs = [
      "--json",
      "web",
      "--host",
      opts.allowNonLoopback ? "0.0.0.0" : "127.0.0.1",
      "--port",
      String(opts.port),
      "--allow-writes",
      "--actor",
      actor,
      "--config",
      catalogPath,
      "--settings-path",
      settingsPath,
      "--frontier-rescan-ms",
      "250",
    ];
    if (opts.allowNonLoopback) {
      serveArgs.push("--allow-non-loopback", "--browse-root", workspacesRoot);
    }
    if (opts.publicPort !== null) {
      serveArgs.push("--public-port", String(opts.publicPort));
    }
    if (opts.authMode !== null) {
      serveArgs.push("--auth-mode", opts.authMode);
    }
    let generatedApiKey = null;
    if (opts.apiKeyFileAuto) {
      generatedApiKey = `anvil-e2e-${crypto.randomBytes(20).toString("hex")}`;
      const apiKeyPath = path.join(tmpRoot, "api-key.secret");
      fs.writeFileSync(apiKeyPath, `${generatedApiKey}\n`, { encoding: "utf8", mode: 0o600 });
      fs.chmodSync(apiKeyPath, 0o600);
      serveArgs.push("--api-key-file", apiKeyPath);
    }
    for (const origin of opts.allowedOrigins) {
      serveArgs.push("--allowed-origin", origin);
    }
    for (const user of opts.tailscaleAllowedUsers) {
      serveArgs.push("--tailscale-allowed-user", user);
    }
    for (const ip of opts.trustedProxyIps) {
      serveArgs.push("--trusted-proxy-ip", ip);
    }

    serverProc = spawn(anvilBin, serveArgs, {
      cwd: tmpRoot,
      env,
      stdio: ["ignore", "pipe", "pipe"],
    });

    let stderrBuf = "";
    serverProc.stderr.on("data", (chunk) => {
      stderrBuf += chunk.toString("utf8");
    });

    const readyPayload = await new Promise((resolve, reject) => {
      const rl = readline.createInterface({ input: serverProc.stdout });
      const timer = setTimeout(() => {
        rl.close();
        reject(new Error(`Timed out waiting for anvil-rs web readiness. stderr:\n${stderrBuf}`));
      }, 20_000);

      serverProc.once("exit", (code, signal) => {
        clearTimeout(timer);
        rl.close();
        reject(
          new Error(
            `anvil-rs web exited prematurely (code=${code}, signal=${signal}). stderr:\n${stderrBuf}`,
          ),
        );
      });

      rl.on("line", (line) => {
        const trimmed = line.trim();
        if (!trimmed) return;
        try {
          const parsed = JSON.parse(trimmed);
          if (parsed && parsed.ok === true && parsed.event === "ready" && parsed.data) {
            clearTimeout(timer);
            rl.close();
            resolve(parsed.data);
          }
        } catch {
          // Ignore non-JSON lines if any.
        }
      });
    });

    const meta = {
      variant: opts.variant,
      actor,
      base_url: `http://127.0.0.1:${readyPayload.port}`,
      port: readyPayload.port,
      server_pid: serverProc.pid,
      wrapper_pid: process.pid,
      tmp_root: tmpRoot,
      browse_root: workspacesRoot,
      openable_repo_path: openableRepoPath,
      catalog_path: catalogPath,
      settings_path: settingsPath,
      repositories: readyPayload.repositories ?? [],
      remote_hosts: readyPayload.remote_hosts ?? [],
      ...(generatedApiKey ? { api_key: generatedApiKey } : {}),
      ...(alphaMeta ? { alpha: alphaMeta } : {}),
    };

    if (opts.metadataFile) {
      writeMetadataFileSafely(opts.metadataFile, `${JSON.stringify(meta, null, 2)}\n`);
    }

    process.stdout.write(`ANVIL_E2E_READY ${JSON.stringify(meta)}\n`);

    await new Promise((resolve) => {
      serverProc.once("exit", () => resolve());
    });
    await cleanup(0);
  } catch (err) {
    process.stderr.write(`${err instanceof Error ? err.stack || err.message : String(err)}\n`);
    await cleanup(1);
  }
}

void main();
