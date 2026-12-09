import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const NOFOLLOW_FLAG = fs.constants.O_NOFOLLOW ?? 0;
const NONBLOCK_FLAG = fs.constants.O_NONBLOCK ?? 0;

function isWithinDir(baseDir, candidatePath) {
  const rel = path.relative(baseDir, candidatePath);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

function resolveAncestorWalkRoot(baseDir, parentDir) {
  const resolvedBase = path.resolve(baseDir);
  if (isWithinDir(resolvedBase, parentDir)) {
    return resolvedBase;
  }

  const tmpCandidates = [path.resolve(os.tmpdir())];
  try {
    const realTmp = fs.realpathSync(tmpCandidates[0]);
    if (realTmp !== tmpCandidates[0]) {
      tmpCandidates.push(realTmp);
    }
  } catch {
    // Fall back to resolved os.tmpdir() if realpath fails.
  }

  for (const tmpRoot of tmpCandidates) {
    if (isWithinDir(tmpRoot, parentDir)) {
      return tmpRoot;
    }
  }

  return path.parse(parentDir).root;
}

export function assertRegularNonSymlink(filePath, { allowMissing = false } = {}) {
  let stat;
  try {
    stat = fs.lstatSync(filePath);
  } catch (err) {
    if (allowMissing && err && err.code === "ENOENT") {
      return null;
    }
    throw err;
  }
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new Error(`Refusing symlink or non-regular file: ${filePath}`);
  }
  return stat;
}

export function assertNoSymlinkParentChain(
  baseDir,
  targetPath,
  { allowMissingParent = false } = {},
) {
  const parentDir = path.resolve(path.dirname(targetPath));
  const walkRoot = resolveAncestorWalkRoot(baseDir, parentDir);
  const rel = path.relative(walkRoot, parentDir);

  let cursor = walkRoot;
  for (const segment of rel.split(path.sep).filter(Boolean)) {
    cursor = path.join(cursor, segment);
    try {
      const st = fs.lstatSync(cursor);
      if (st.isSymbolicLink() || !st.isDirectory()) {
        throw new Error(`Refusing symlink or non-directory ancestor: ${cursor}`);
      }
    } catch (err) {
      if (allowMissingParent && err && err.code === "ENOENT") {
        break;
      }
      throw err;
    }
  }
}

export function readBoundedBufferNoFollow(filePath, maxBytes) {
  assertRegularNonSymlink(filePath);
  let fd;
  try {
    fd = fs.openSync(filePath, fs.constants.O_RDONLY | NOFOLLOW_FLAG | NONBLOCK_FLAG);
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) {
      throw new Error(`Refusing non-regular file: ${filePath}`);
    }
    if (stat.size > maxBytes) {
      throw new Error(`File exceeds ${maxBytes} byte limit: ${filePath}`);
    }
    const chunks = [];
    let total = 0;
    const chunkSize = Math.min(65_536, maxBytes + 1);
    while (true) {
      const buf = Buffer.allocUnsafe(chunkSize);
      const n = fs.readSync(fd, buf, 0, chunkSize, null);
      if (n === 0) {
        break;
      }
      total += n;
      if (total > maxBytes) {
        throw new Error(`File exceeds ${maxBytes} byte limit while reading: ${filePath}`);
      }
      chunks.push(n === chunkSize ? buf : buf.subarray(0, n));
    }
    return Buffer.concat(chunks, total);
  } finally {
    if (fd !== undefined) {
      fs.closeSync(fd);
    }
  }
}

export function atomicWriteUtf8(baseDir, targetPath, content) {
  assertNoSymlinkParentChain(baseDir, targetPath, { allowMissingParent: true });
  const parentDir = path.dirname(targetPath);
  fs.mkdirSync(parentDir, { recursive: true });
  assertNoSymlinkParentChain(baseDir, targetPath);
  assertRegularNonSymlink(targetPath, { allowMissing: true });

  const suffix = crypto.randomBytes(8).toString("hex");
  const tmpPath = path.join(parentDir, `.${path.basename(targetPath)}.${process.pid}.${suffix}.tmp`);
  const flags = fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_WRONLY | NOFOLLOW_FLAG;
  let fd;
  try {
    fd = fs.openSync(tmpPath, flags, 0o644);
    fs.writeFileSync(fd, content, { encoding: "utf8" });
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    fs.renameSync(tmpPath, targetPath);
  } catch (err) {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // Ignore cleanup close error.
      }
    }
    try {
      fs.unlinkSync(tmpPath);
    } catch {
      // Ignore cleanup unlink error.
    }
    throw err;
  }
}

export function parseCodegenArgs(argv, defaultOutPath) {
  let checkMode = false;
  let outPath = defaultOutPath;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--check") {
      checkMode = true;
    } else if (arg === "--out") {
      const value = argv[i + 1];
      if (!value || value.startsWith("-") || value.includes("\0")) {
        throw new Error("Missing or invalid path argument after --out");
      }
      outPath = path.resolve(value);
      i += 1;
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  return { checkMode, outPath };
}
