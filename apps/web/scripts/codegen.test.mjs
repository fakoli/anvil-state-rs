import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_ROOT = path.resolve(__dirname, "..");
const TOKENS_SCRIPT = path.join(WEB_ROOT, "scripts", "generate-tokens.mjs");
const TYPES_SCRIPT = path.join(WEB_ROOT, "scripts", "generate-types.mjs");
const GENERATED_TOKENS = path.join(WEB_ROOT, "src", "styles", "tokens.css");
const GENERATED_TYPES = path.join(WEB_ROOT, "src", "api", "schema.generated.ts");

function runNodeScript(scriptPath, args) {
  try {
    execFileSync(process.execPath, [scriptPath, ...args], {
      cwd: WEB_ROOT,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    return { status: 0, stderr: "" };
  } catch (err) {
    return {
      status: typeof err.status === "number" ? err.status : 1,
      stderr: typeof err.stderr === "string" ? err.stderr : String(err.stderr ?? ""),
    };
  }
}

test("committed tokens.css and schema.generated.ts match contracts byte-for-byte", () => {
  assert.equal(runNodeScript(TOKENS_SCRIPT, ["--check"]).status, 0);
  assert.equal(runNodeScript(TYPES_SCRIPT, ["--check"]).status, 0);

  const tokensCss = fs.readFileSync(GENERATED_TOKENS, "utf8");
  assert.match(tokensCss, /:root\[data-theme="forge_dark"\]/);
  assert.match(tokensCss, /:root\[data-theme="drafting_table"\]/);

  const schemaTs = fs.readFileSync(GENERATED_TYPES, "utf8");
  assert.match(schemaTs, /export const API_V2_DEFAULT_BASE_URL = "http:\/\/127\.0\.0\.1:8780"/);
  assert.match(schemaTs, /export interface FilesystemBrowseResponseV2/);
  assert.match(schemaTs, /export interface RepositoryOpenResponseV2/);
  assert.match(schemaTs, /export interface RepositoryCloseResponseV2/);
  assert.match(schemaTs, /state_revision_tag\?:/);
});

test("codegen scripts detect missing/stale outputs and refuse symlink targets fail-closed", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "anvil-web-codegen-"));
  try {
    for (const [scriptPath, baselinePath, filename] of [
      [TOKENS_SCRIPT, GENERATED_TOKENS, "tokens.css"],
      [TYPES_SCRIPT, GENERATED_TYPES, "schema.generated.ts"],
    ]) {
      const outPath = path.join(tmpDir, "nested", filename);

      // Missing file fails --check
      assert.notEqual(runNodeScript(scriptPath, ["--check", "--out", outPath]).status, 0);

      // Fresh write succeeds and matches committed output byte-for-byte
      assert.equal(runNodeScript(scriptPath, ["--out", outPath]).status, 0);
      assert.equal(fs.readFileSync(outPath).equals(fs.readFileSync(baselinePath)), true);
      assert.equal(runNodeScript(scriptPath, ["--check", "--out", outPath]).status, 0);

      // Drift fails --check
      fs.appendFileSync(outPath, "\n/* drift */\n", "utf8");
      assert.notEqual(runNodeScript(scriptPath, ["--check", "--out", outPath]).status, 0);

      // Symlink target refused for both write and --check
      const targetPath = path.join(tmpDir, `${filename}.real`);
      const linkPath = path.join(tmpDir, `${filename}.link`);
      fs.writeFileSync(targetPath, "sentinel", "utf8");
      fs.symlinkSync(targetPath, linkPath);

      assert.notEqual(runNodeScript(scriptPath, ["--out", linkPath]).status, 0);
      assert.equal(fs.readFileSync(targetPath, "utf8"), "sentinel");
      assert.notEqual(runNodeScript(scriptPath, ["--check", "--out", linkPath]).status, 0);

      // Symlink parent directory (direct, missing subdir, and already-existing subdir) refused for write and --check
      const realDir = path.join(tmpDir, `${filename}.dir`);
      const existingSubDir = path.join(realDir, "existing-sub");
      const existingSubRealFile = path.join(existingSubDir, filename);
      const linkDir = path.join(tmpDir, `${filename}.dirlink`);
      fs.mkdirSync(existingSubDir, { recursive: true });
      fs.writeFileSync(existingSubRealFile, "existing-sentinel", "utf8");
      fs.symlinkSync(realDir, linkDir);
      assert.notEqual(
        runNodeScript(scriptPath, ["--out", path.join(linkDir, filename)]).status,
        0,
      );
      assert.notEqual(
        runNodeScript(scriptPath, ["--out", path.join(linkDir, "missing-sub", filename)]).status,
        0,
      );
      assert.notEqual(
        runNodeScript(scriptPath, ["--out", path.join(linkDir, "existing-sub", filename)]).status,
        0,
      );
      assert.equal(fs.readFileSync(existingSubRealFile, "utf8"), "existing-sentinel");
      assert.notEqual(
        runNodeScript(scriptPath, ["--check", "--out", path.join(linkDir, filename)]).status,
        0,
      );
      assert.notEqual(
        runNodeScript(scriptPath, ["--check", "--out", path.join(linkDir, "existing-sub", filename)])
          .status,
        0,
      );

      // Unknown CLI flags fail closed
      assert.notEqual(runNodeScript(scriptPath, ["--chek"]).status, 0);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("apps/web config enforces loopback proxy, no sync-embedded/_data/web/CDNs, and tracked dist/", () => {
  const pkgText = fs.readFileSync(path.join(WEB_ROOT, "package.json"), "utf8");
  const viteText = fs.readFileSync(path.join(WEB_ROOT, "vite.config.ts"), "utf8");
  const gitignoreText = fs.readFileSync(path.join(WEB_ROOT, ".gitignore"), "utf8");

  assert.ok(viteText.includes("http://127.0.0.1:8780"));
  assert.ok(viteText.includes('host: "127.0.0.1"'));
  assert.ok(viteText.includes("cors: false"));
  assert.ok(viteText.includes('"/api"'));
  assert.ok(viteText.includes('"/hosts"'));

  for (const content of [pkgText, viteText]) {
    assert.ok(!content.includes("sync-embedded.mjs"));
    assert.ok(!content.includes("_data/web"));
    assert.ok(!/https:\/\//i.test(content));
    assert.ok(!/\blocalhost\b/i.test(content));
  }

  const ignoredLines = gitignoreText
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith("#"));
  assert.ok(ignoredLines.includes("node_modules/"));
  assert.ok(!ignoredLines.includes("dist/"));
  assert.ok(!ignoredLines.includes("dist"));
});
