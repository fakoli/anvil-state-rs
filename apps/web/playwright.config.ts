import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { chromium, defineConfig } from "@playwright/test";

const CONFIG_DIR = fs.existsSync(path.join(process.cwd(), "e2e", "fixture-server.mjs"))
  ? process.cwd()
  : path.join(process.cwd(), "apps", "web");
const PORT = Number(process.env.ANVIL_E2E_PORT || "18781");
if (!Number.isInteger(PORT) || PORT < 1 || PORT > 65535) {
  throw new Error(`Invalid ANVIL_E2E_PORT: ${String(process.env.ANVIL_E2E_PORT)}`);
}
const BASE_URL = `http://127.0.0.1:${PORT}`;

function resolveMetadataFile(): string {
  const existing = process.env.ANVIL_E2E_META_FILE?.trim();
  if (existing) {
    return existing;
  }
  const metaDir = fs.mkdtempSync(path.join(os.tmpdir(), "anvil-rs-e2e-meta-"));
  fs.chmodSync(metaDir, 0o700);
  process.once("exit", () => {
    try {
      fs.rmSync(metaDir, { recursive: true, force: true });
    } catch {
      // Ignore best-effort cleanup on process exit.
    }
  });
  return path.join(metaDir, "meta.json");
}

const META_FILE = resolveMetadataFile();
process.env.ANVIL_E2E_META_FILE = META_FILE;

function resolveChromiumExecutable(): string | undefined {
  const envPath = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH?.trim();
  if (envPath && fs.existsSync(envPath)) {
    return envPath;
  }

  // Prefer Playwright's own bundled Chromium binary whenever it is installed (e.g. CI).
  try {
    const defaultExec = chromium.executablePath();
    if (defaultExec && fs.existsSync(defaultExec)) {
      return undefined;
    }
  } catch {
    // Fall through to local ms-playwright cache discovery.
  }

  const cacheRoots = Array.from(
    new Set(
      [
        process.env.PLAYWRIGHT_BROWSERS_PATH?.trim(),
        path.join(os.homedir(), ".cache", "ms-playwright"),
        path.join(os.homedir(), "Library", "Caches", "ms-playwright"),
      ].filter((root): root is string => Boolean(root) && fs.existsSync(root)),
    ),
  );

  for (const cacheRoot of cacheRoots) {
    const entries = fs.readdirSync(cacheRoot).sort().reverse();
    // Prefer headless shell for headless runs, then full Chromium binaries.
    const headlessDirs = entries.filter((d) =>
      d.startsWith("chromium_headless_shell-"),
    );
    const fullDirs = entries.filter((d) => d.startsWith("chromium-"));

    for (const dir of [...fullDirs, ...headlessDirs]) {
      const base = path.join(cacheRoot, dir);
      const candidates = [
        path.join(base, "chrome-linux64", "chrome"),
        path.join(base, "chrome-linux", "chrome"),
        path.join(base, "chrome-headless-shell-linux64", "chrome-headless-shell"),
        path.join(base, "chrome-linux", "headless_shell"),
        path.join(base, "chrome-mac-arm64", "Google Chrome for Testing.app", "Contents", "MacOS", "Google Chrome for Testing"),
        path.join(base, "chrome-mac", "Chromium.app", "Contents", "MacOS", "Chromium"),
        path.join(base, "chrome-headless-shell-mac-arm64", "chrome-headless-shell"),
        path.join(base, "chrome-win64", "chrome.exe"),
      ];
      for (const candidate of candidates) {
        if (fs.existsSync(candidate)) {
          return candidate;
        }
      }
    }
  }
  return undefined;
}

const executablePath = resolveChromiumExecutable();

export default defineConfig({
  testDir: path.join(CONFIG_DIR, "e2e"),
  outputDir: path.join(CONFIG_DIR, "test-results"),
  timeout: 60_000,
  expect: {
    timeout: 15_000,
  },
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: [["list"]],
  use: {
    baseURL: BASE_URL,
    viewport: { width: 1440, height: 900 },
    headless: true,
    launchOptions: executablePath ? { executablePath } : undefined,
    trace: "retain-on-failure",
  },
  webServer: {
    command: `node e2e/fixture-server.mjs --port ${PORT} --metadata-file-env ANVIL_E2E_META_FILE`,
    cwd: CONFIG_DIR,
    env: {
      ...process.env,
      ANVIL_E2E_META_FILE: META_FILE,
    },
    url: `${BASE_URL}/api/v2/catalog`,
    reuseExistingServer: false,
    timeout: 45_000,
    gracefulShutdown: { signal: "SIGTERM", timeout: 5_000 },
    stdout: "pipe",
    stderr: "pipe",
  },
});
