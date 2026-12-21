import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import type net from "node:net";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";
import { expect, test } from "@playwright/test";
import type { ConsoleMessage, Page, Response } from "@playwright/test";

const SPEC_DIR = path.dirname(fileURLToPath(import.meta.url));
const FIXTURE_SERVER_SCRIPT = path.join(SPEC_DIR, "fixture-server.mjs");

interface FixtureMeta {
  variant: string;
  actor: string;
  base_url: string;
  port: number;
  server_pid: number;
  wrapper_pid: number;
  tmp_root: string;
  browse_root: string;
  openable_repo_path: string | null;
  catalog_path: string;
  settings_path: string;
  repositories: Array<{ id: string; label: string }>;
  remote_hosts: Array<{ id: string; label: string; proxy_path: string }>;
  api_key?: string;
  alpha?: {
    t1_claim_id: string;
    t2_claim_id: string;
  };
}

interface StrictGuards {
  consoleErrors: string[];
  pageErrors: string[];
  apiErrors: string[];
  allowExpected409: boolean;
  observedExpected409: number;
  assertClean: () => void;
}

function readPrimaryFixtureMeta(): FixtureMeta {
  const metaFile = process.env.ANVIL_E2E_META_FILE;
  if (!metaFile || !fs.existsSync(metaFile)) {
    throw new Error(`Expected ANVIL_E2E_META_FILE to exist, got: ${String(metaFile)}`);
  }
  return JSON.parse(fs.readFileSync(metaFile, "utf8")) as FixtureMeta;
}

function attachStrictGuards(page: Page): StrictGuards {
  const guards: StrictGuards = {
    consoleErrors: [],
    pageErrors: [],
    apiErrors: [],
    allowExpected409: false,
    observedExpected409: 0,
    assertClean() {
      expect(guards.pageErrors, "Uncaught page errors").toEqual([]);
      expect(guards.apiErrors, "Unexpected 4xx/5xx API responses").toEqual([]);
      expect(guards.consoleErrors, "Browser console errors").toEqual([]);
    },
  };

  page.on("console", (msg: ConsoleMessage) => {
    if (msg.type() !== "error") return;
    const text = msg.text();
    if (guards.allowExpected409 && text.includes("status of 409")) {
      return;
    }
    guards.consoleErrors.push(text);
  });

  page.on("pageerror", (err: Error) => {
    guards.pageErrors.push(err.stack || err.message || String(err));
  });

  page.on("response", (res: Response) => {
    const status = res.status();
    if (status < 400) return;
    const url = res.url();
    if (
      guards.allowExpected409 &&
      status === 409 &&
      url.includes("/prds/") &&
      (url.includes("/revise") || url.includes("/closing-findings/"))
    ) {
      guards.observedExpected409 += 1;
      return;
    }
    guards.apiErrors.push(`${status} ${res.request().method()} ${url}`);
  });

  return guards;
}

async function waitForConnectedWorkbench(page: Page, url = "/") {
  await page.goto(url);
  await expect(page.getByLabel("Primary navigation")).toBeVisible();
  await expect(page.getByText("Frontier: connected", { exact: true })).toBeVisible({
    timeout: 15_000,
  });
}

async function selectRepository(page: Page, label: string) {
  const selector = page.locator("#repo-selector");
  await expect(selector).toBeVisible();
  await selector.selectOption({ label });
}

async function confirmActionModal(page: Page, options?: { reason?: string }) {
  const dialog = page.locator('[role="dialog"]').last();
  await expect(dialog).toBeVisible();
  if (options?.reason) {
    const reasonField = dialog.locator("textarea, input[type='text']").first();
    await expect(reasonField).toBeVisible();
    await reasonField.fill(options.reason);
  }
  await dialog.getByRole("button", { name: /^Confirm$/ }).click();
  await expect(dialog).toBeHidden({ timeout: 15_000 });
}

interface SpawnedFixture {
  meta: FixtureMeta;
  getStderr: () => string;
  stop: () => Promise<void>;
}

async function spawnFixtureServer(extraArgs: string[]): Promise<SpawnedFixture> {
  const child = spawn(process.execPath, [FIXTURE_SERVER_SCRIPT, ...extraArgs], {
    stdio: ["ignore", "pipe", "pipe"],
  });

  let stderr = "";
  child.stderr.on("data", (chunk) => {
    stderr += chunk.toString("utf8");
  });

  const rl = readline.createInterface({ input: child.stdout });
  const meta = await new Promise<FixtureMeta>((resolve, reject) => {
    const timer = setTimeout(() => {
      rl.close();
      reject(new Error(`Timed out waiting for fixture-server (${extraArgs.join(" ")}). stderr:\n${stderr}`));
    }, 30_000);

    child.once("exit", (code, signal) => {
      clearTimeout(timer);
      rl.close();
      reject(
        new Error(
          `fixture-server exited prematurely (code=${code}, signal=${signal}). stderr:\n${stderr}`,
        ),
      );
    });

    rl.on("line", (line) => {
      if (line.startsWith("ANVIL_E2E_READY ")) {
        clearTimeout(timer);
        rl.close();
        resolve(JSON.parse(line.slice("ANVIL_E2E_READY ".length)) as FixtureMeta);
      }
    });
  });

  let stopped = false;
  const stop = async () => {
    if (stopped) return;
    stopped = true;
    if (child.exitCode === null && child.signalCode === null) {
      const waitExit = new Promise<void>((resolve) => {
        child.once("exit", () => resolve());
      });
      child.kill("SIGTERM");
      const killTimer = setTimeout(() => {
        if (child.exitCode === null && child.signalCode === null) {
          child.kill("SIGKILL");
        }
      }, 5_000);
      await waitExit;
      clearTimeout(killTimer);
    }
  };

  return { meta, getStderr: () => stderr, stop };
}

interface SimulatedServeProxy {
  port: number;
  origin: string;
  setUpstreamPort: (port: number) => void;
  setTailscaleUser: (user: string | null) => void;
  stop: () => Promise<void>;
}

async function startSimulatedTailscaleServeProxy(): Promise<SimulatedServeProxy> {
  const certDir = fs.mkdtempSync(path.join(os.tmpdir(), "anvil-e2e-ts-tls-"));
  fs.chmodSync(certDir, 0o700);
  const keyPath = path.join(certDir, "key.pem");
  const certPath = path.join(certDir, "cert.pem");
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-keyout",
      keyPath,
      "-out",
      certPath,
      "-days",
      "1",
      "-subj",
      "/CN=127.0.0.1",
      "-addext",
      "subjectAltName=IP:127.0.0.1",
    ],
    { stdio: "ignore" },
  );
  const tlsOptions = {
    key: fs.readFileSync(keyPath),
    cert: fs.readFileSync(certPath),
  };

  let upstreamPort = 0;
  let tailscaleUser: string | null = null;
  let proxyPort = 0;
  const activeSockets = new Set<net.Socket>();

  const server = https.createServer(tlsOptions, (req, res) => {
    if (!upstreamPort) {
      res.writeHead(503, { "Content-Type": "text/plain" });
      res.end("upstream unavailable");
      return;
    }
    const headers: Record<string, string | string[]> = {};
    for (const [k, v] of Object.entries(req.headers)) {
      if (v === undefined) continue;
      const lower = k.toLowerCase();
      if (lower === "tailscale-user-login" || lower === "connection") continue;
      headers[k] = v;
    }
    headers["host"] = `127.0.0.1:${proxyPort}`;
    if (tailscaleUser !== null) {
      headers["tailscale-user-login"] = tailscaleUser;
    }

    const upstreamReq = http.request(
      {
        host: "127.0.0.1",
        port: upstreamPort,
        method: req.method,
        path: req.url,
        headers,
      },
      (upstreamRes) => {
        res.writeHead(upstreamRes.statusCode ?? 502, upstreamRes.headers);
        upstreamRes.pipe(res);
      },
    );
    upstreamReq.on("error", () => {
      if (!res.headersSent) {
        res.writeHead(502, { "Content-Type": "text/plain" });
      }
      res.end();
    });
    res.on("close", () => {
      if (!res.writableEnded) {
        upstreamReq.destroy();
      }
    });
    req.pipe(upstreamReq);
  });

  server.on("connection", (socket) => {
    activeSockets.add(socket);
    socket.once("close", () => activeSockets.delete(socket));
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        reject(new Error("Failed to bind simulated HTTPS proxy"));
        return;
      }
      proxyPort = addr.port;
      resolve();
    });
  });

  return {
    port: proxyPort,
    origin: `https://127.0.0.1:${proxyPort}`,
    setUpstreamPort(port: number) {
      upstreamPort = port;
    },
    setTailscaleUser(user: string | null) {
      tailscaleUser = user;
    },
    async stop() {
      for (const socket of activeSockets) {
        socket.destroy();
      }
      activeSockets.clear();
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
      });
      try {
        fs.rmSync(certDir, { recursive: true, force: true });
      } catch {
        // Ignore cleanup errors.
      }
    },
  };
}

async function rawHttpRequest(
  url: string,
  options: {
    method?: string;
    headers?: Record<string, string>;
    body?: string;
    rejectUnauthorized?: boolean;
  } = {},
): Promise<{ status: number; body: string }> {
  const parsed = new URL(url);
  const mod = parsed.protocol === "https:" ? https : http;
  return new Promise((resolve, reject) => {
    const req = mod.request(
      {
        hostname: parsed.hostname,
        port: parsed.port || (parsed.protocol === "https:" ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method: options.method ?? "GET",
        headers: options.headers ?? {},
        ...(parsed.protocol === "https:"
          ? { rejectUnauthorized: options.rejectUnauthorized ?? false }
          : {}),
      },
      (res) => {
        let data = "";
        res.setEncoding("utf8");
        res.on("data", (chunk) => {
          data += chunk;
        });
        res.on("end", () => {
          resolve({ status: res.statusCode ?? 0, body: data });
        });
      },
    );
    req.on("error", reject);
    if (options.body !== undefined) {
      req.write(options.body);
    }
    req.end();
  });
}

async function enterBearerTokenViaHostManager(page: Page, token: string) {
  const manageBtn = page.getByRole("button", { name: "Manage host profiles" });
  await expect(manageBtn).toBeVisible();
  await manageBtn.click();
  const dialog = page.getByRole("dialog", { name: "Manage Workbench Host Profiles" });
  await expect(dialog).toBeVisible();
  const localRow = dialog.locator('[data-host-id="local-controller"]');
  await localRow.getByRole("button", { name: "Edit" }).click();
  await dialog.locator("#host-token-input").fill(token);
  await dialog.getByRole("button", { name: "Save Changes" }).click();
  await dialog.getByRole("button", { name: "Close host manager" }).click();
  await expect(dialog).toBeHidden();
}

function isPidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

test.describe.serial("Anvil Workbench v2 Live Rust E2E Journeys (J01–J14)", () => {
  test("J01: List + Task Cockpit (SSE connected, repo switch, rail bounds, Task Word Processor v2, no launcher controls)", async ({
    page,
  }) => {
    const guards = attachStrictGuards(page);
    await waitForConnectedWorkbench(page);

    // Zero horizontal clipping in the navigation rail.
    const railOverflow = await page.getByLabel("Primary navigation").evaluate((el) => ({
      scrollWidth: el.scrollWidth,
      clientWidth: el.clientWidth,
    }));
    expect(railOverflow.scrollWidth).toBeLessThanOrEqual(railOverflow.clientWidth + 1);

    // Switch between Beta Service and Alpha App.
    await selectRepository(page, "Beta Service");
    await expect(page.getByText("Implement health check handler")).toBeVisible();
    await selectRepository(page, "Alpha App");
    await expect(page.getByText("Implement subtract helper")).toBeVisible();

    // T001 (needs_review) is locked read-only in the inline Task Word Processor.
    await page.getByText("Implement subtract helper").first().click();
    await expect(page.getByRole("tablist", { name: "Task inspection tabs" })).toBeVisible();
    await expect(page.getByText(/read-only|locked/i).first()).toBeVisible();

    // T004 (ready) is editable and exposes no agent launcher, model planning, or scoring controls.
    await page.getByText("Add configuration schema validation").first().click();
    await expect(page.getByLabel("Agentic Execution Strip")).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Inspect Capabilities" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Preview Run" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: /^Score( Details)?$/i })).toHaveCount(0);

    // Edit T004 title and save v2 revision directly via CAS, then verify persistence across reload.
    const titleInput = page.getByRole("textbox", { name: "Title", exact: true });
    await expect(titleInput).toBeVisible();
    await titleInput.fill("Add strict configuration schema validation");
    await page.getByRole("button", { name: /Save New Version \(v2\)/ }).click();
    await expect(page.getByText("default:T004")).toBeVisible();
    await expect(page.getByRole("button", { name: /Save New Version \(v3\)/ })).toBeVisible({
      timeout: 15_000,
    });
    await expect(page.getByText("Add strict configuration schema validation").first()).toBeVisible();

    await page.reload();
    await expect(page.getByText("Frontier: connected", { exact: true })).toBeVisible();
    await selectRepository(page, "Alpha App");
    await expect(page.getByText("Add strict configuration schema validation").first()).toBeVisible();

    guards.assertClean();
  });

  test("J02: 6-column Kanban + Expand Board + Escape + confirmed Board Move (no optimistic move)", async ({
    page,
  }) => {
    const guards = attachStrictGuards(page);
    await waitForConnectedWorkbench(page);
    await selectRepository(page, "Alpha App");

    // Switch to Board (Columns) view.
    await page.getByRole("tab", { name: /Board|Columns/i }).click();
    const board = page.getByRole("region", { name: "Kanban columns" });
    await expect(board).toBeVisible();

    // Verify all 6 Kanban columns render with >= 200px width and zero horizontal card overflow.
    const columnLabels = [
      "Backlog",
      "Ready",
      "In Progress",
      "Needs Review",
      "Blocked",
      "Done / Closed",
    ];
    for (const label of columnLabels) {
      const col = board.locator(`[aria-label="${label} column"]`);
      await expect(col).toBeVisible();
      const box = await col.boundingBox();
      expect(box, `Column ${label} bounding box`).not.toBeNull();
      expect(box!.width).toBeGreaterThanOrEqual(200);
    }

    // Expand Board -> verify collapse toggle -> press Escape to collapse.
    await page.getByRole("button", { name: "Expand Board" }).click();
    await expect(page.getByRole("button", { name: "Collapse Board" })).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.getByRole("button", { name: "Expand Board" })).toBeVisible();

    // Move T003 from Ready -> Blocked via dropdown: verify NO optimistic move before Confirm.
    const readyCol = board.locator('[aria-label="Ready column"]');
    const blockedCol = board.locator('[aria-label="Blocked column"]');
    await expect(readyCol.getByText("Wire telemetry exporter")).toBeVisible();

    const moveSelect = readyCol.locator('select[aria-label="Move T003"]');
    await expect(moveSelect).toBeVisible();
    await moveSelect.selectOption({ label: "Mark blocked" });

    // Dialog open -> T003 must STILL be in Ready column before confirming (no optimistic move).
    const dialog = page.locator('[role="dialog"]').last();
    await expect(dialog).toBeVisible();
    await expect(readyCol.getByText("Wire telemetry exporter")).toBeVisible();

    const reasonField = dialog.locator("textarea, input[type='text']").first();
    if (await reasonField.isVisible()) {
      await reasonField.fill("Waiting for T001 review completion");
    }
    await dialog.getByRole("button", { name: /^Confirm$/ }).click();
    await expect(dialog).toBeHidden({ timeout: 15_000 });

    // After confirm, T003 resides in Blocked column.
    await expect(blockedCol.getByText("Wire telemetry exporter")).toBeVisible({ timeout: 15_000 });

    guards.assertClean();
  });

  test("J03: Dependencies DAG multi-layer rendering (T003 -> T001) & node selection", async ({
    page,
  }) => {
    const guards = attachStrictGuards(page);
    await waitForConnectedWorkbench(page);
    await selectRepository(page, "Alpha App");

    await page.getByRole("tab", { name: /Dependencies|Graph/i }).click();
    const dagRegion = page.getByRole("region", { name: "Task dependency graph" });
    await expect(dagRegion).toBeVisible();

    // Verify SVG renders nodes and at least one dependency edge path.
    const edgeCount = await dagRegion.locator("svg path").count();
    expect(edgeCount).toBeGreaterThanOrEqual(1);

    // Click T003 node and confirm inspector opens T003.
    const t3Node = dagRegion.getByText("T003").first();
    await expect(t3Node).toBeVisible();
    await t3Node.click();
    await expect(page.getByRole("tablist", { name: "Task inspection tabs" })).toBeVisible();
    await expect(page.getByText("Wire telemetry exporter").first()).toBeVisible();

    guards.assertClean();
  });

  test("J04: Edit PRD markdown + CAS 409 conflict recovery + Decision Resolution (OQ001) + Create PRD", async ({
    page,
    baseURL,
  }) => {
    const guards = attachStrictGuards(page);
    await waitForConnectedWorkbench(page);
    await selectRepository(page, "Alpha App");

    // Open Edit PRD for default PRD and create a dirty local draft pinned to v1.
    await page.getByRole("button", { name: "Edit PRD" }).click();
    const prdTextarea = page.getByLabel("PRD markdown document");
    await expect(prdTextarea).toBeVisible();
    const originalMarkdown = await prdTextarea.inputValue();
    await prdTextarea.fill(`${originalMarkdown.trimEnd()}\n\n<!-- Browser stale edit -->\n`);

    // Simulate a concurrent external edit via API v2 so the dirty browser draft is now stale against v2.
    const catalogRes = await page.request.get("/api/v2/catalog");
    expect(catalogRes.status()).toBe(200);
    const catalogJson = (await catalogRes.json()) as {
      csrf_token?: string;
      repositories: Array<{ id: string; label: string }>;
    };
    const alphaRepo = catalogJson.repositories.find((r) => r.label === "Alpha App");
    expect(alphaRepo).toBeDefined();
    expect(catalogJson.csrf_token).toBeTruthy();

    const prdRes = await page.request.get(
      `/api/v2/repositories/${alphaRepo!.id}/prds/default`,
    );
    expect(prdRes.status()).toBe(200);
    const prdDoc = (await prdRes.json()) as {
      revision: number;
      source_digest?: string;
      markdown: string;
    };
    const bumpedMarkdown = `${prdDoc.markdown.trimEnd()}\n\n<!-- Concurrent CAS edit -->\n`;

    const reviseRes = await page.request.post(
      `/api/v2/repositories/${alphaRepo!.id}/prds/default/revise`,
      {
        headers: {
          "Content-Type": "application/json",
          "X-Anvil-CSRF": catalogJson.csrf_token!,
          Origin: baseURL!,
        },
        data: {
          expected_revision: prdDoc.revision,
          ...(prdDoc.source_digest ? { expected_source_digest: prdDoc.source_digest } : {}),
          markdown: bumpedMarkdown,
        },
      },
    );
    expect(reviseRes.status()).toBe(200);

    // Attempt to save stale local draft -> triggers real 409 CAS conflict modal!
    guards.allowExpected409 = true;
    await page.getByRole("button", { name: /Save New Version/ }).click();
    await expect(page.getByRole("button", { name: "Reload Latest Server Version" })).toBeVisible({
      timeout: 15_000,
    });
    guards.allowExpected409 = false;
    expect(guards.observedExpected409).toBeGreaterThanOrEqual(1);

    // Recover cleanly via "Reload Latest Server Version" -> "Discard Draft & Use Server", then save v3 cleanly.
    await page.getByRole("button", { name: "Reload Latest Server Version" }).click();
    await expect(page.getByRole("button", { name: "Discard Draft & Use Server" })).toBeVisible({
      timeout: 15_000,
    });
    await page.getByRole("button", { name: "Discard Draft & Use Server" }).click();
    await expect(prdTextarea).toHaveValue(/Concurrent CAS edit/);
    const reloadedMarkdown = await prdTextarea.inputValue();
    await expect(page.getByLabel("Readiness profile")).toHaveCount(0);
    const linkedRequests: string[] = [];
    page.on("request", (request) => {
      if (/example\.test|docs\/mock\.svg/.test(request.url())) linkedRequests.push(request.url());
    });
    const fragment = [
      "### Storage",
      "```text", "app/", "    api/", "```",
      "```http", "GET /v2/schema", "```",
      "```mermaid", "graph LR", "    Draft --> Saved", "```",
      "![Mockup](docs/mock.svg) [API](https://example.test/schema)", "",
    ].join("\n");
    const heading = "Architecture & Technical Constraints";
    const richMarkdown = `${reloadedMarkdown.trimEnd()}\n\n<!-- Post-CAS browser edit verified -->\n\n## ${heading}\n${fragment}`;
    await prdTextarea.fill(richMarkdown);
    await page.getByRole("button", { name: /Save New Version/ }).click();
    await expect(page.getByRole("button", { name: /Save New Version \(v4\)/ })).toBeVisible({
      timeout: 15_000,
    });
    await expect(prdTextarea).toHaveValue(richMarkdown);
    await waitForConnectedWorkbench(page);
    await selectRepository(page, "Alpha App");
    await page.getByRole("button", { name: "Edit PRD" }).click();
    await expect(prdTextarea).toHaveValue(richMarkdown);
    await page.getByText(heading, { exact: true }).click();
    expect(await page.locator("details code").first().textContent()).toBe(fragment);
    await expect(page.getByRole("link", { name: "https://example.test/schema" })).toHaveAttribute(
      "href", "https://example.test/schema",
    );
    await page.getByLabel("Readiness profile").selectOption("rich");
    await expect(page.getByText(/KPIs?|measurable/i).first()).toBeVisible();
    await page.getByRole("tab", { name: "Preview" }).click();
    expect(linkedRequests).toEqual([]);
    await page.getByRole("tab", { name: "Write" }).click();

    // Approve the edited PRD directly from draft.
    await expect(page.getByRole("button", { name: "Mark Reviewed" })).toHaveCount(0);
    const approvePrdBtn = page.getByRole("button", { name: "Approve PRD" });
    await expect(approvePrdBtn).toBeVisible({ timeout: 15_000 });
    await approvePrdBtn.click();
    await confirmActionModal(page);
    await expect(approvePrdBtn).toBeHidden({ timeout: 15_000 });

    // Switch to mobile-companion PRD and resolve OQ001.
    const prdSelect = page.locator("#prd-selector, select[aria-label*='PRD']").first();
    await expect(prdSelect).toBeVisible();
    await prdSelect.selectOption({ value: "mobile-companion" });
    await page.getByRole("button", { name: "Edit PRD" }).click();

    const decisionsSection = page.getByLabel("Unresolved PRD Decisions");
    await expect(decisionsSection).toBeVisible();
    const resInput = decisionsSection.getByLabel("Resolution for OQ001");
    await expect(resInput).toBeVisible();
    await resInput.fill("Use embedded SQLite WAL queue for offline mobile sync");
    await decisionsSection.getByRole("button", { name: "Resolve" }).click();
    await confirmActionModal(page);
    await expect(decisionsSection.getByLabel("Resolution for OQ001")).toHaveCount(0);

    // Create a new PRD via modal.
    await page.getByRole("button", { name: "Create PRD" }).click();
    const createDialog = page.getByRole("dialog", { name: "Create New PRD" });
    await expect(createDialog).toBeVisible();
    await createDialog.locator("input").nth(0).fill("qa-smoke");
    await createDialog.locator("input").nth(1).fill("QA Smoke Verification PRD");
    await createDialog.getByRole("button", { name: "Preview Create PRD" }).click();
    await confirmActionModal(page);
    await expect(prdSelect.locator('option[value="qa-smoke"]')).toHaveCount(1);

    guards.assertClean();
  });

  test("J05: Review Cockpit + Merge Check (verification proofs, real unified git_diff, Request changes confirm without scoring or task promotion)", async ({
    page,
  }) => {
    const guards = attachStrictGuards(page);
    await waitForConnectedWorkbench(page);
    await selectRepository(page, "Alpha App");

    // Open T001 (needs_review) and switch to Review & Evidence tab.
    await page.getByText("Implement subtract helper").first().click();
    await page.getByRole("tab", { name: /Review & Evidence/i }).click();

    // Verify Verification Proofs and Unified Git Diff render real worktree evidence.
    const proofsSection = page.getByLabel("Verification Proofs");
    await expect(proofsSection).toBeVisible();
    await expect(
      proofsSection.getByText(/node --test tests\/math\.test\.mjs/).first(),
    ).toBeVisible();

    const diffSection = page.getByLabel("Unified Git Diff");
    await expect(diffSection).toBeVisible();
    const diffViewer = diffSection.getByLabel("Unified diff hunks");
    await expect(diffViewer).toBeVisible();
    await expect(diffViewer).toContainText("subtract");

    // Run Merge Check inside Review Cockpit.
    const mergeSection = page.getByLabel("Merge Check");
    await expect(mergeSection).toBeVisible();
    await mergeSection.getByRole("button", { name: "Check Merge" }).click();
    await expect(mergeSection.getByRole("button", { name: "Re-check Merge" })).toBeVisible({
      timeout: 15_000,
    });

    // Click Request changes -> enter reason -> confirm.
    await page.getByRole("button", { name: /Request changes/i }).click();
    await confirmActionModal(page, { reason: "Add edge-case coverage for negative operands" });

    await expect(page.getByRole("button", { name: /^(Score|Score Details|Promote Ready)$/ })).toHaveCount(0);

    guards.assertClean();
  });

  test("J06: Review Inbox (cross-repository pending review items & open decisions)", async ({
    page,
  }) => {
    const guards = attachStrictGuards(page);
    await waitForConnectedWorkbench(page);

    await page.getByRole("button", { name: /Review Inbox/i }).click();
    const inbox = page.getByRole("region", { name: "Cross-repository Review Inbox" });
    await expect(inbox).toBeVisible();

    // Default PRD still has OQ001 open (mobile-companion OQ001 was resolved in J04).
    await expect(inbox.getByText(/OQ001|sliding windows/i).first()).toBeVisible();
    await expect(inbox.getByText("Zero open notices.")).toBeVisible();

    guards.assertClean();
  });

  test("J07: Claims & Conflicts (T002 active claim + progress-gated renewal + Check Merge)", async ({
    page,
  }) => {
    const guards = attachStrictGuards(page);
    await waitForConnectedWorkbench(page);
    await selectRepository(page, "Alpha App");

    await page.getByRole("button", { name: "Claims & Conflicts" }).click();
    const claimsRegion = page.getByRole("region", { name: "Active Claims and Conflicts" });
    await expect(claimsRegion).toBeVisible();

    const activeClaims = claimsRegion.getByLabel("Active claims");
    const t2Card = activeClaims.locator(".lens-card", { hasText: "T002" });
    await expect(t2Card).toBeVisible();

    // The edit hook renewed once. The UI cannot spend the same progress twice.
    await expect(t2Card.getByText(/1x renewed/i)).toBeVisible();
    const confirmation = page.waitForResponse((response) =>
      response.url().endsWith("/claim/renew/confirm") && response.request().method() === "POST",
    );
    await t2Card.getByRole("button", { name: "Renew claim lease" }).click();
    await confirmActionModal(page);
    expect(await (await confirmation).json()).toMatchObject({ ok: true, renewed: false, renewal_count: 1 });
    await expect(t2Card.getByText(/1x renewed/i)).toBeVisible({
      timeout: 15_000,
    });

    // Run Merge Check directly on T002's active claim card.
    const mergeBtn = t2Card.getByRole("button", { name: "Check Merge" });
    if (await mergeBtn.isVisible()) {
      await mergeBtn.click();
      await expect(t2Card.getByRole("button", { name: "Re-check Merge" })).toBeVisible({
        timeout: 15_000,
      });
    } else {
      await page.getByRole("button", { name: "Workspace" }).click();
      await page.getByText("Build request middleware").first().click();
      await page.getByRole("tab", { name: /Review & Evidence/i }).click();
      await page.getByLabel("Merge Check").getByRole("button", { name: "Check Merge" }).click();
      await expect(
        page.getByLabel("Merge Check").getByRole("button", { name: "Re-check Merge" }),
      ).toBeVisible({ timeout: 15_000 });
    }

    guards.assertClean();
  });

  test("J08: A retired bundle link opens the workspace without bundle actions or requests", async ({
    page,
  }) => {
    const guards = attachStrictGuards(page);
    const retiredRequests: string[] = [];
    page.on("request", (request) => {
      const { pathname } = new URL(request.url());
      if (pathname.includes("/api/v2/") && pathname.split("/").includes("bundles")) {
        retiredRequests.push(pathname);
      }
    });

    await waitForConnectedWorkbench(page, "/bundles/B001?lens=bundles");
    await selectRepository(page, "Alpha App");
    await expect(page.getByRole("button", { name: "Bundles" })).toHaveCount(0);
    await page.keyboard.press("Control+k");
    const palette = page.getByRole("dialog", { name: "Command palette" });
    await expect(palette).toBeVisible();
    await expect(palette.getByText(/Execution Bundles/i)).toHaveCount(0);
    await page.keyboard.press("Escape");

    await page.getByText("Build request middleware").first().click();
    await expect(page.getByRole("tab", { name: /Review & Evidence/i })).toBeVisible();
    await page.getByRole("button", { name: /Review Inbox/i }).click();
    await expect(page.getByRole("region", { name: "Cross-repository Review Inbox" })).toBeVisible();
    expect(retiredRequests).toEqual([]);
    guards.assertClean();
  });

  test("J08b: An invalid launcher URL opens the supported recovery view without starting any process", async ({
    page,
  }) => {
    const guards = attachStrictGuards(page);
    const retiredLauncherRequests: string[] = [];
    page.on("request", (request) => {
      const { pathname } = new URL(request.url());
      if (
        pathname.includes("/api/v2/") &&
        (pathname.includes("/execution") || pathname.includes("/harnesses"))
      ) {
        retiredLauncherRequests.push(pathname);
      }
    });

    await waitForConnectedWorkbench(page, "/execution/run?lens=execution");
    await expect(
      page.getByText(/Web agent launch, model planning, and scoring routes were retired/i),
    ).toBeVisible();
    await selectRepository(page, "Alpha App");
    await expect(page.getByLabel("Agentic Execution Strip")).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Preview Run" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Inspect Capabilities" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: /^Score( Details)?$/i })).toHaveCount(0);
    await page.getByText("Build request middleware").first().click();
    await expect(page.getByRole("tab", { name: /Review & Evidence/i })).toBeVisible();
    expect(retiredLauncherRequests).toEqual([]);
    guards.assertClean();
  });

  test("J09: Event Frontier live SSE multi-client sync without manual page reload", async ({
    browser,
    baseURL,
  }) => {
    const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page1 = await context.newPage();
    const page2 = await context.newPage();
    const guards1 = attachStrictGuards(page1);
    const guards2 = attachStrictGuards(page2);

    try {
      await waitForConnectedWorkbench(page1, baseURL!);
      await waitForConnectedWorkbench(page2, baseURL!);

      await selectRepository(page1, "Beta Service");
      await selectRepository(page2, "Beta Service");
      await expect(page2.getByText("Implement health check handler")).toBeVisible();

      // Open Event Frontier on page2 briefly to verify SSE frontier lens renders live state.
      await page2.getByRole("button", { name: "Event Frontier" }).click();
      await expect(page2.getByRole("region", { name: "Event Frontier" })).toBeVisible();
      await page2.getByRole("button", { name: "Workspace" }).click();

      // Mutate Beta Service T001 on page1; page2 MUST update automatically via SSE without reload.
      await page1.getByText("Implement health check handler").first().click();
      const titleInput = page1.getByRole("textbox", { name: "Title", exact: true });
      await expect(titleInput).toBeVisible();
      await titleInput.fill("Implement live SSE verified health check handler");
      await page1.getByRole("button", { name: /Save New Version \(v2\)/ }).click();
      await expect(page1.getByRole("button", { name: /Save New Version \(v3\)/ })).toBeVisible({
        timeout: 15_000,
      });

      await expect(
        page2.getByText("Implement live SSE verified health check handler").first(),
      ).toBeVisible({ timeout: 15_000 });

      guards1.assertClean();
      guards2.assertClean();
    } finally {
      await context.close();
    }
  });

  test("J10: Open/Close workspace browser (OpenRepositoryModal browse -> open -> live refresh -> close)", async ({
    page,
  }) => {
    const guards = attachStrictGuards(page);
    const meta = readPrimaryFixtureMeta();
    expect(meta.browse_root).toBeTruthy();

    await waitForConnectedWorkbench(page);

    // Open the repository browser modal and navigate to the ephemeral browse_root.
    await page.getByRole("button", { name: "Open repository directory" }).click();
    const pathInput = page.getByLabel("Workspace path");
    // Let the initial directory populate before Playwright selects the text to replace.
    await expect(pathInput).toHaveValue(/\S/);
    await pathInput.fill(meta.browse_root);
    await expect(pathInput).toHaveValue(meta.browse_root);
    await page.getByRole("button", { name: "Browse", exact: true }).click();

    // Locate delta-openable entry with Anvil badge and click Open.
    const deltaRow = page.locator(".browse-entry", { hasText: "delta-openable/" });
    await expect(deltaRow).toBeVisible({ timeout: 15_000 });
    await expect(deltaRow.getByText(/Anvil/i)).toBeVisible();
    await deltaRow.getByRole("button", { name: "Open", exact: true }).click();

    // Modal closes, Delta Openable is selected automatically, and its task is visible without reload.
    await expect(pathInput).toBeHidden({ timeout: 15_000 });
    await expect(page.getByText("Implement delta sync handler").first()).toBeVisible({
      timeout: 15_000,
    });

    // Because Delta Openable was opened dynamically (`source: web_ui`), Close button is enabled.
    const closeBtn = page.getByRole("button", { name: "Close Delta Openable" });
    await expect(closeBtn).toBeVisible();
    await closeBtn.click();

    await expect(page.getByText(/Closed workspace "Delta Openable"/i)).toBeVisible({
      timeout: 15_000,
    });
    await expect(page.locator('#repo-selector option', { hasText: "Delta Openable" })).toHaveCount(0);

    guards.assertClean();
  });

  test("J11: Multi-Host gateway switcher + Host Config & Logs + remote CAS mutation (strict CSP, zero bypassCSP)", async ({
    browser,
  }) => {
    // Spawn isolated Host B + Host A gateway with `--remote-host host-b=Host B Gateway=<hostB.baseUrl>`.
    const hostB = await spawnFixtureServer(["--port", "0", "--variant", "host-b"]);
    let hostA: SpawnedFixture | null = null;
    const context = await browser.newContext({
      viewport: { width: 1440, height: 900 },
      // Strict CSP enforced — NEVER enable bypassCSP.
    });
    const page = await context.newPage();
    const guards = attachStrictGuards(page);

    try {
      hostA = await spawnFixtureServer([
        "--port",
        "0",
        "--variant",
        "default",
        "--remote-host",
        `host-b=Host B Gateway=${hostB.meta.base_url}`,
      ]);

      await waitForConnectedWorkbench(page, hostA.meta.base_url);

      // 1. Inspect Host A Config & Logs diagnostics modal.
      await page.getByRole("button", { name: "Inspect host config and logs" }).click();
      const diagDialog = page.getByRole("dialog", { name: "Host Config and Logs" });
      await expect(diagDialog).toBeVisible();
      await expect(diagDialog.getByLabel("Host Configuration")).toBeVisible();
      await diagDialog.getByRole("button", { name: "Close host diagnostics" }).click();
      await expect(diagDialog).toBeHidden();

      // 2. Switch to Host B Gateway via `#host-selector` (same-origin `/hosts/host-b/api/v2/*`).
      const hostSelector = page.locator("#host-selector");
      await expect(hostSelector).toBeVisible();
      await expect(hostSelector.locator('option', { hasText: "Host B Gateway" })).toHaveCount(1, {
        timeout: 15_000,
      });
      await hostSelector.selectOption({ label: "Host B Gateway" });

      // 3. Verify Host B's Gamma Worker workspace loaded over same-origin gateway proxy.
      await expect(page.getByText("Implement Host B telemetry pipeline").first()).toBeVisible({
        timeout: 15_000,
      });

      // Verify Host B displays its own defaults.
      await page.getByRole("button", { name: "Open global settings" }).click();
      const settingsDialog = page.getByRole("dialog", { name: "Global Settings" });
      await expect(settingsDialog).toBeVisible();
      await expect(settingsDialog.getByText("7200 seconds")).toBeVisible();
      await expect(settingsDialog.getByText("180 seconds")).toBeVisible();
      await page.keyboard.press("Escape");
      await expect(settingsDialog).toBeHidden();

      // 5. Inspect Host B Config & Logs diagnostics + search filter.
      await page.getByRole("button", { name: "Inspect host config and logs" }).click();
      await expect(diagDialog).toBeVisible();
      await expect(diagDialog.getByLabel("Host Activity Logs")).toBeVisible();
      await diagDialog.getByLabel("Search redacted logs").fill("host");
      await diagDialog.getByRole("button", { name: "Close host diagnostics" }).click();

      // 6. Execute a remote CAS task write mutation through `/hosts/host-b/api/v2/...` and verify persistence.
      await page.getByText("Implement Host B telemetry pipeline").first().click();
      const titleInput = page.getByRole("textbox", { name: "Title", exact: true });
      await expect(titleInput).toBeVisible();
      await titleInput.fill("Implement Host B gateway-proxied telemetry pipeline");
      await page.getByRole("button", { name: /Save New Version \(v2\)/ }).click();
      await expect(page.getByRole("button", { name: /Save New Version \(v3\)/ })).toBeVisible({
        timeout: 15_000,
      });
      await expect(
        page.getByText("Implement Host B gateway-proxied telemetry pipeline").first(),
      ).toBeVisible();

      // Reload while on Host B -> persisted remote mutation remains visible.
      await page.reload();
      await expect(page.getByText("Frontier: connected", { exact: true })).toBeVisible();
      await expect(
        page.getByText("Implement Host B gateway-proxied telemetry pipeline").first(),
      ).toBeVisible({ timeout: 15_000 });

      // 7. Switch back to Local Controller -> verify zero Host B workspace leakage.
      await hostSelector.selectOption({ value: "local-controller" });
      await expect(page.locator('#repo-selector option', { hasText: "Alpha App" })).toHaveCount(1, {
        timeout: 15_000,
      });
      await expect(page.locator('#repo-selector option', { hasText: "Gamma Worker" })).toHaveCount(
        0,
      );
      await selectRepository(page, "Alpha App");
      await expect(page.getByText("Implement subtract helper").first()).toBeVisible({
        timeout: 15_000,
      });
      await expect(page.getByText("Gamma Worker")).toHaveCount(0);

      guards.assertClean();
    } finally {
      await context.close();
      if (hostA) {
        await hostA.stop();
        expect(isPidAlive(hostA.meta.server_pid)).toBe(false);
        expect(fs.existsSync(hostA.meta.tmp_root)).toBe(false);
      }
      await hostB.stop();
      expect(isPidAlive(hostB.meta.server_pid)).toBe(false);
      expect(fs.existsSync(hostB.meta.tmp_root)).toBe(false);
    }
  });

  test("J12: Settings + Themes + Command Palette (Forge Dark <-> Drafting Table & read-only Global Settings)", async ({
    page,
  }) => {
    const guards = attachStrictGuards(page);
    await waitForConnectedWorkbench(page);

    // Command palette open & Escape close.
    await page.keyboard.press("Control+k");
    const palette = page.getByRole("dialog", { name: "Command palette" });
    await expect(palette).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(palette).toBeHidden();

    // Theme switch Forge Dark <-> Drafting Table persists across page reload.
    const initialTheme = await page.locator("html").getAttribute("data-theme");
    expect(["forge_dark", "drafting_table"]).toContain(initialTheme);
    const toggledTheme = initialTheme === "forge_dark" ? "drafting_table" : "forge_dark";

    await page.getByRole("button", { name: /Switch theme/i }).click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", toggledTheme);
    await page.reload();
    await expect(page.getByText("Frontier: connected", { exact: true })).toBeVisible();
    await expect(page.locator("html")).toHaveAttribute("data-theme", toggledTheme);

    // Toggle back to original theme.
    await page.getByRole("button", { name: /Switch theme/i }).click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", initialTheme!);

    // Read-only settings and the theme survive reloads.
    await page.getByRole("button", { name: "Open global settings" }).click();
    const settingsDialog = page.getByRole("dialog", { name: "Global Settings" });
    await expect(settingsDialog).toBeVisible();

    await expect(settingsDialog.getByText("3600 seconds")).toBeVisible();
    await expect(settingsDialog.getByText("120 seconds")).toBeVisible();
    await expect(settingsDialog.getByText(/Read-only web settings/)).toBeVisible();
    await expect(settingsDialog.locator("input, select, textarea")).toHaveCount(0);
    await page.reload();
    await expect(page.getByText("Frontier: connected", { exact: true })).toBeVisible();
    await expect(page.locator("html")).toHaveAttribute("data-theme", initialTheme!);
    await page.getByRole("button", { name: "Open global settings" }).click();
    await expect(settingsDialog.getByText("3600 seconds")).toBeVisible();

    guards.assertClean();
  });

  test("J13: Browser API-key mode (in-memory key entry, authenticated catalog/preview-confirm/SSE sync, zero leaks, 401/403 guards, health probe)", async ({
    browser,
  }) => {
    const fixture = await spawnFixtureServer([
      "--port",
      "0",
      "--variant",
      "host-b",
      "--allow-non-loopback",
      "--auth-mode",
      "api-key",
      "--api-key-file-auto",
    ]);
    const apiKey = fixture.meta.api_key;
    expect(apiKey).toBeTruthy();
    const baseUrl = fixture.meta.base_url;
    const repoId = fixture.meta.repositories[0]?.id;
    expect(repoId).toBeTruthy();

    const context1 = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const context2 = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page1 = await context1.newPage();
    const page2 = await context2.newPage();
    const seenUrls: string[] = [];
    const seenConsoleText: string[] = [];

    for (const p of [page1, page2]) {
      p.on("request", (req) => {
        seenUrls.push(req.url());
      });
      p.on("console", (msg) => {
        seenConsoleText.push(msg.text());
      });
    }

    try {
      // 1. Missing/wrong key and query-string key fail closed with 401 and zero mutations.
      const unauthCatalog = await rawHttpRequest(`${baseUrl}/api/v2/catalog`);
      expect(unauthCatalog.status).toBe(401);
      const wrongKeyCatalog = await rawHttpRequest(`${baseUrl}/api/v2/catalog`, {
        headers: { Authorization: "Bearer wrong-api-key-value-0000000000" },
      });
      expect(wrongKeyCatalog.status).toBe(401);
      const queryKeyEvents = await rawHttpRequest(
        `${baseUrl}/api/v2/events?token=${encodeURIComponent(apiKey!)}`,
      );
      expect(queryKeyEvents.status).toBe(401);
      const unauthMutate = await rawHttpRequest(
        `${baseUrl}/api/v2/repositories/${repoId}/tasks/default/T001/preview`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Origin: baseUrl,
            Authorization: "Bearer wrong-api-key-value-0000000000",
          },
          body: JSON.stringify({ action: "block", task_version: "a".repeat(64) }),
        },
      );
      expect(unauthMutate.status).toBe(401);

      // Built-in health probe path never requires user credentials.
      const healthRes = await rawHttpRequest(`${baseUrl}/api/v2/healthz`);
      expect([401, 403]).not.toContain(healthRes.status);
      expect(healthRes.body).not.toContain(apiKey!);

      // 2. Real browser loads static UI without key -> sees 401 alert + Configure Host Auth button.
      await page1.goto(baseUrl);
      await expect(page1.getByRole("button", { name: "Configure Host Auth" })).toBeVisible({
        timeout: 15_000,
      });

      // Entering a wrong key keeps 401 refusal and does not connect SSE.
      await enterBearerTokenViaHostManager(page1, "wrong-browser-api-key-0000000000");
      await expect(page1.getByRole("alert")).toContainText(/unauthorized/i, { timeout: 15_000 });
      await expect(page1.getByText("Frontier: connected", { exact: true })).toHaveCount(0);

      // 3. Entering valid key authenticates catalog, snapshot, and header-only SSE stream.
      await enterBearerTokenViaHostManager(page1, apiKey!);
      await expect(page1.getByText("Frontier: connected", { exact: true })).toBeVisible({
        timeout: 15_000,
      });
      await expect(page1.getByText("Implement Host B telemetry pipeline").first()).toBeVisible({
        timeout: 15_000,
      });

      // Second authenticated browser tab connects to SSE as well.
      await page2.goto(baseUrl);
      await expect(page2.getByRole("button", { name: "Configure Host Auth" })).toBeVisible({
        timeout: 15_000,
      });
      await enterBearerTokenViaHostManager(page2, apiKey!);
      await expect(page2.getByText("Frontier: connected", { exact: true })).toBeVisible({
        timeout: 15_000,
      });
      await page2.getByRole("tab", { name: /Board|Columns/i }).click();
      const board2 = page2.getByRole("region", { name: "Kanban columns" });
      await expect(
        board2.locator('[aria-label="Ready column"]').getByText("Implement Host B telemetry pipeline"),
      ).toBeVisible();

      // 4. Authorized Preview -> Confirm mutation on page1 propagates live to page2 via SSE without reload.
      await page1.getByRole("tab", { name: /Board|Columns/i }).click();
      const board1 = page1.getByRole("region", { name: "Kanban columns" });
      const moveSelect = board1
        .locator('[aria-label="Ready column"]')
        .locator('select[aria-label="Move T001"]');
      await expect(moveSelect).toBeVisible();
      await moveSelect.selectOption({ label: "Mark blocked" });
      await confirmActionModal(page1, { reason: "Verified API-key authenticated preview/confirm" });

      await expect(
        board1
          .locator('[aria-label="Blocked column"]')
          .getByText("Implement Host B telemetry pipeline"),
      ).toBeVisible({ timeout: 15_000 });
      await expect(
        board2
          .locator('[aria-label="Blocked column"]')
          .getByText("Implement Host B telemetry pipeline"),
      ).toBeVisible({ timeout: 15_000 });

      // 5. Key never appears in URLs, storage, cookies, console logs, or server stderr.
      for (const url of seenUrls) {
        expect(url).not.toContain(apiKey!);
      }
      for (const line of seenConsoleText) {
        expect(line).not.toContain(apiKey!);
      }
      expect(fixture.getStderr()).not.toContain(apiKey!);
      for (const p of [page1, page2]) {
        const storageDump = await p.evaluate(() => ({
          local: JSON.stringify(window.localStorage),
          session: JSON.stringify(window.sessionStorage),
          cookie: document.cookie,
          href: window.location.href,
        }));
        expect(storageDump.local).not.toContain(apiKey!);
        expect(storageDump.session).not.toContain(apiKey!);
        expect(storageDump.cookie).not.toContain(apiKey!);
        expect(storageDump.href).not.toContain(apiKey!);
      }

      // 6. Reload clears memory-only key -> requires auth again (never persisted).
      await page1.reload();
      await expect(page1.getByRole("button", { name: "Configure Host Auth" })).toBeVisible({
        timeout: 15_000,
      });
    } finally {
      await context1.close();
      await context2.close();
      await fixture.stop();
      expect(isPidAlive(fixture.meta.server_pid)).toBe(false);
      expect(fs.existsSync(fixture.meta.tmp_root)).toBe(false);
    }
  });

  test("J14: Browser Tailscale Serve identity mode + untrusted ingress refusal + tagged-device key path", async ({
    browser,
  }) => {
    const tsProxy = await startSimulatedTailscaleServeProxy();
    const keyProxy = await startSimulatedTailscaleServeProxy();
    let tsFixture: SpawnedFixture | null = null;
    let keyFixture: SpawnedFixture | null = null;
    const context = await browser.newContext({
      viewport: { width: 1440, height: 900 },
      ignoreHTTPSErrors: true,
      // Strict CSP enforced — NEVER enable bypassCSP.
    });
    const page1 = await context.newPage();
    const page2 = await context.newPage();

    try {
      tsFixture = await spawnFixtureServer([
        "--port",
        "0",
        "--variant",
        "host-b",
        "--allow-non-loopback",
        "--auth-mode",
        "tailscale",
        "--allowed-origin",
        tsProxy.origin,
        "--trusted-proxy-ip",
        "127.0.0.1",
        "--tailscale-allowed-user",
        "alice@example.test",
      ]);
      tsProxy.setUpstreamPort(tsFixture.meta.port);
      const repoId = tsFixture.meta.repositories[0]?.id;
      expect(repoId).toBeTruthy();

      // 1. Direct untrusted ingress (bypassing configured HTTPS Serve host) returns 403 even with forged header.
      const directBypass = await rawHttpRequest(`${tsFixture.meta.base_url}/api/v2/catalog`, {
        headers: { "Tailscale-User-Login": "alice@example.test" },
      });
      expect(directBypass.status).toBe(403);

      // Built-in health probe path remains reachable locally without Serve identity headers.
      const healthRes = await rawHttpRequest(`${tsFixture.meta.base_url}/api/v2/healthz`);
      expect([401, 403]).not.toContain(healthRes.status);

      // 2. Missing identity (tagged device), tagged-devices principal, and unauthorized user fail closed (401/403) with zero mutations.
      tsProxy.setTailscaleUser(null);
      expect((await rawHttpRequest(`${tsProxy.origin}/api/v2/catalog`)).status).toBe(401);
      expect(
        (
          await rawHttpRequest(
            `${tsProxy.origin}/api/v2/repositories/${repoId}/tasks/default/T001/preview`,
            {
              method: "POST",
              headers: { "Content-Type": "application/json", Origin: tsProxy.origin },
              body: JSON.stringify({ action: "block", task_version: "a".repeat(64) }),
            },
          )
        ).status,
      ).toBe(401);

      tsProxy.setTailscaleUser("tagged-devices");
      expect((await rawHttpRequest(`${tsProxy.origin}/api/v2/catalog`)).status).toBe(403);

      tsProxy.setTailscaleUser("bob@example.test");
      expect((await rawHttpRequest(`${tsProxy.origin}/api/v2/catalog`)).status).toBe(403);
      expect((await rawHttpRequest(`${tsProxy.origin}/api/v2/events`)).status).toBe(403);

      // 3. Allowed Tailscale Serve identity succeeds in real browser without any API key: catalog, SSE, preview/confirm mutation.
      tsProxy.setTailscaleUser("alice@example.test");
      const guards1 = attachStrictGuards(page1);
      const guards2 = attachStrictGuards(page2);

      await waitForConnectedWorkbench(page1, tsProxy.origin);
      await waitForConnectedWorkbench(page2, tsProxy.origin);

      await expect(page1.getByText("Implement Host B telemetry pipeline").first()).toBeVisible({
        timeout: 15_000,
      });
      await page2.getByRole("tab", { name: /Board|Columns/i }).click();
      const board2 = page2.getByRole("region", { name: "Kanban columns" });
      await expect(
        board2
          .locator('[aria-label="Ready column"]')
          .getByText("Implement Host B telemetry pipeline"),
      ).toBeVisible();

      await page1.getByRole("tab", { name: /Board|Columns/i }).click();
      const board1 = page1.getByRole("region", { name: "Kanban columns" });
      const moveSelect = board1
        .locator('[aria-label="Ready column"]')
        .locator('select[aria-label="Move T001"]');
      await expect(moveSelect).toBeVisible();
      await moveSelect.selectOption({ label: "Mark blocked" });
      await confirmActionModal(page1, { reason: "Verified Tailscale Serve preview/confirm" });

      await expect(
        board1
          .locator('[aria-label="Blocked column"]')
          .getByText("Implement Host B telemetry pipeline"),
      ).toBeVisible({ timeout: 15_000 });
      await expect(
        board2
          .locator('[aria-label="Blocked column"]')
          .getByText("Implement Host B telemetry pipeline"),
      ).toBeVisible({ timeout: 15_000 });

      guards1.assertClean();
      guards2.assertClean();

      // 4. Tagged-device traffic lacking user identity requires the explicitly configured API-key path.
      keyFixture = await spawnFixtureServer([
        "--port",
        "0",
        "--variant",
        "host-b",
        "--allow-non-loopback",
        "--auth-mode",
        "api-key",
        "--api-key-file-auto",
        "--allowed-origin",
        keyProxy.origin,
      ]);
      keyProxy.setUpstreamPort(keyFixture.meta.port);
      keyProxy.setTailscaleUser(null);
      const taggedKey = keyFixture.meta.api_key!;
      expect(taggedKey).toBeTruthy();

      expect((await rawHttpRequest(`${keyProxy.origin}/api/v2/catalog`)).status).toBe(401);
      expect((await rawHttpRequest(`${keyProxy.origin}/api/v2/events`)).status).toBe(401);
      const taggedAuthed = await rawHttpRequest(`${keyProxy.origin}/api/v2/catalog`, {
        headers: { Authorization: `Bearer ${taggedKey}` },
      });
      expect(taggedAuthed.status).toBe(200);
      const taggedHealth = await rawHttpRequest(`${keyFixture.meta.base_url}/api/v2/healthz`);
      expect([401, 403]).not.toContain(taggedHealth.status);
    } finally {
      await context.close();
      if (tsFixture) {
        await tsFixture.stop();
        expect(isPidAlive(tsFixture.meta.server_pid)).toBe(false);
        expect(fs.existsSync(tsFixture.meta.tmp_root)).toBe(false);
      }
      if (keyFixture) {
        await keyFixture.stop();
        expect(isPidAlive(keyFixture.meta.server_pid)).toBe(false);
        expect(fs.existsSync(keyFixture.meta.tmp_root)).toBe(false);
      }
      await tsProxy.stop();
      await keyProxy.stop();
    }
  });

  test("T010: Preserve, compare, explicitly reconcile, and discard PRD drafts across competing writes and refresh", async ({
    page,
    baseURL,
  }) => {
    const guards = attachStrictGuards(page);
    await waitForConnectedWorkbench(page);
    await selectRepository(page, "Alpha App");

    const catalogRes = await page.request.get("/api/v2/catalog");
    expect(catalogRes.status()).toBe(200);
    const catalogJson = (await catalogRes.json()) as {
      csrf_token?: string;
      repositories: Array<{ id: string; label: string }>;
    };
    const alphaRepo = catalogJson.repositories.find((r) => r.label === "Alpha App")!;
    expect(alphaRepo).toBeDefined();
    expect(catalogJson.csrf_token).toBeTruthy();

    // Open Edit PRD and create a local draft + an unrelated second draft in localStorage.
    await page.getByRole("button", { name: "Edit PRD" }).click();
    const prdTextarea = page.getByLabel("PRD markdown document");
    await expect(prdTextarea).toBeVisible();
    const initialMarkdown = await prdTextarea.inputValue();
    const localDraftMarkdown = `${initialMarkdown.trimEnd()}\n\n<!-- T010 local browser draft -->\n`;
    await prdTextarea.fill(localDraftMarkdown);

    const otherDraftKey = `anvil:draft:prd:${alphaRepo.id}:PRD-other-isolated`;
    await page.evaluate(
      ([k]) => window.localStorage.setItem(k, JSON.stringify({ baseRevision: 1, value: "# Other\n" })),
      [otherDraftKey],
    );

    // Competing writer commits a new revision via API v2.
    const prdRes1 = await page.request.get(`/api/v2/repositories/${alphaRepo.id}/prds/default`);
    expect(prdRes1.status()).toBe(200);
    const prdDoc1 = (await prdRes1.json()) as {
      revision: number;
      source_digest: string;
      markdown: string;
    };
    const competingMarkdownV1 = `${prdDoc1.markdown.trimEnd()}\n\n<!-- T010 competing winner A -->\n`;
    const revRes1 = await page.request.post(
      `/api/v2/repositories/${alphaRepo.id}/prds/default/revise`,
      {
        headers: {
          "Content-Type": "application/json",
          "X-Anvil-CSRF": catalogJson.csrf_token!,
          Origin: baseURL!,
        },
        data: {
          expected_revision: prdDoc1.revision,
          expected_source_digest: prdDoc1.source_digest,
          markdown: competingMarkdownV1,
        },
      },
    );
    expect(revRes1.status()).toBe(200);
    const prdDoc2 = (await revRes1.json()) as {
      revision: number;
      source_digest: string;
      markdown: string;
    };

    // Track any automatic `/revise` POSTs during refresh + compare + reconcile.
    let revisePostCount = 0;
    page.on("request", (req) => {
      if (req.method() === "POST" && req.url().includes("/prds/") && req.url().includes("/revise")) {
        revisePostCount += 1;
      }
    });

    // Refresh browser -> draft & original base retained, both revisions visible, zero auto-submits.
    await waitForConnectedWorkbench(page);
    await selectRepository(page, "Alpha App");
    await page.getByRole("button", { name: "Edit PRD" }).click();
    await expect(prdTextarea).toHaveValue(localDraftMarkdown);
    const comparePanel = page.getByRole("region", {
      name: "PRD draft comparison and reconciliation",
    });
    await expect(comparePanel).toBeVisible();
    await expect(comparePanel).toContainText("T010 competing winner A");
    expect(revisePostCount).toBe(0);

    // Explicit Reconcile binds base to compared revision without auto-submitting.
    await page.getByRole("button", { name: `Reconcile to v${prdDoc2.revision}` }).click();
    await expect(comparePanel).toBeHidden();
    expect(revisePostCount).toBe(0);

    // Merge text, then a SECOND competing write intervenes before Save New Version -> HTTP 409!
    const reconciledMarkdown = `${prdDoc2.markdown.trimEnd()}\n\n<!-- T010 reconciled merge -->\n`;
    await prdTextarea.fill(reconciledMarkdown);

    const competingMarkdownV2 = `${prdDoc2.markdown.trimEnd()}\n\n<!-- T010 competing winner B -->\n`;
    const revRes2 = await page.request.post(
      `/api/v2/repositories/${alphaRepo.id}/prds/default/revise`,
      {
        headers: {
          "Content-Type": "application/json",
          "X-Anvil-CSRF": catalogJson.csrf_token!,
          Origin: baseURL!,
        },
        data: {
          expected_revision: prdDoc2.revision,
          expected_source_digest: prdDoc2.source_digest,
          markdown: competingMarkdownV2,
        },
      },
    );
    expect(revRes2.status()).toBe(200);
    const prdDoc3 = (await revRes2.json()) as { revision: number };

    guards.allowExpected409 = true;
    await page.getByRole("button", { name: /Save New Version/ }).click();
    await expect(page.getByRole("button", { name: "Reload Latest Server Version" })).toBeVisible({
      timeout: 15_000,
    });
    guards.allowExpected409 = false;
    expect(guards.observedExpected409).toBeGreaterThanOrEqual(1);
    await expect(prdTextarea).toHaveValue(reconciledMarkdown);

    // Reload -> Reconcile to v3 -> Save New Version succeeds!
    const conflictDialog = page.getByRole("dialog");
    await conflictDialog.getByRole("button", { name: "Reload Latest Server Version" }).click();
    await conflictDialog.getByRole("button", { name: `Reconcile to v${prdDoc3.revision}` }).click();
    await expect(conflictDialog).toBeHidden();
    await page.getByRole("button", { name: `Save New Version (v${prdDoc3.revision + 1})` }).click();
    await expect(
      page.getByRole("button", { name: `Save New Version (v${prdDoc3.revision + 2})` }),
    ).toBeVisible({ timeout: 15_000 });

    // Create a fresh draft and explicitly discard it -> removes ONLY this PRD's draft.
    await prdTextarea.fill(`${reconciledMarkdown}\n<!-- discard me -->\n`);
    await page.getByRole("button", { name: "Discard Draft" }).click();
    const otherStillPresent = await page.evaluate(
      ([k]) => window.localStorage.getItem(k) !== null,
      [otherDraftKey],
    );
    expect(otherStillPresent).toBe(true);
    guards.assertClean();
  });

  test("J17: Closing delivery status on PRD page & owner inbox decisions (blank refusal, Fix it, stale 409)", async ({
    page,
  }) => {
    const guards = attachStrictGuards(page);
    const catalogRes = await page.request.get("/api/v2/catalog");
    expect(catalogRes.status()).toBe(200);
    const catalog = (await catalogRes.json()) as {
      repositories: Array<{ id: string; label: string; project_id: string }>;
    };
    const alphaRepo = catalog.repositories.find((r) => r.label === "Alpha App")!;

    let stalePostCount = 0;
    let pendingFindings = [
      {
        repository_id: alphaRepo.id,
        repository_label: alphaRepo.label,
        project_id: alphaRepo.project_id,
        prd_id: "PRD-default",
        review_id: "CR-e2e-001",
        finding_id: "F001",
        kind: "high_impact_out_of_plan",
        title: "Crash drops buffered save",
        user_impact: "Buffered writes can vanish on power loss.",
        test_command: "cargo test --locked crash_loss_test",
        output_extract: "assertion failed: persisted_count == 1",
        test_commit_ref: "refs/anvil/closing/CR-e2e-001/F001",
        linked_task_id: null,
        disputed_reason: null,
        recorded_at: "2026-12-16T00:05:00Z",
      },
      {
        repository_id: alphaRepo.id,
        repository_label: alphaRepo.label,
        project_id: alphaRepo.project_id,
        prd_id: "PRD-default",
        review_id: "CR-e2e-001",
        finding_id: "F002",
        kind: "disputed_by_agent",
        title: "Disputed timeout cleanup",
        user_impact: "Grandchild process survives timeout.",
        test_command: "cargo test --locked timeout_orphan",
        output_extract: "expected 0 survivors, found 1",
        test_commit_ref: null,
        linked_task_id: "T9001",
        disputed_reason: "Test assumes Unix sleep behavior.",
        recorded_at: "2026-12-16T00:06:00Z",
      },
    ];

    // Intercept inbox and PRD delivery payloads on the live workbench to test all 4 T006 UI flows.
    await page.route("**/api/v2/inbox", async (route) => {
      const upstream = await route.fetch();
      const body = (await upstream.json()) as Record<string, unknown>;
      const summary = (body.summary as Record<string, unknown>) ?? {};
      body.closing_findings = pendingFindings;
      body.summary = { ...summary, closing_finding_count: pendingFindings.length };
      await route.fulfill({ response: upstream, json: body });
    });

    await page.route(`**/api/v2/repositories/${alphaRepo.id}/prds/default`, async (route) => {
      const upstream = await route.fetch();
      const body = (await upstream.json()) as Record<string, unknown>;
      body.delivery = {
        state: "open_findings",
        summary_label: "open findings, 1 unconfirmed finding",
        review_id: "CR-e2e-001",
        approved_revision: 1,
        integrated_commit: "a".repeat(40),
        counts: {
          confirmed_open_findings: pendingFindings.length,
          unconfirmed_findings: 1,
          awaiting_owner_findings: pendingFindings.length,
          resolved_findings: 0,
          left_by_owner_findings: 0,
          requirements_shown: 1,
          requirements_not_shown: 0,
          requirements_reported_not_met: 0,
          requirements_broken: 1,
        },
        requirements: [
          {
            requirement_id: "R001",
            status: "broken",
            test_command: "cargo test --locked timeout_orphan",
            reason: "Fails on orphan process",
          },
        ],
        findings: [
          {
            review_id: "CR-e2e-001",
            finding_id: "F001",
            title: "Crash drops buffered save",
            user_impact: "Buffered writes can vanish on power loss.",
            test_command: "cargo test --locked crash_loss_test",
            status: "awaiting_owner",
            broken_requirement_id: null,
            high_impact: true,
            unconfirmed_reason: null,
            test_commit_ref: "refs/anvil/closing/CR-e2e-001/F001",
            linked_task_id: null,
            disputed_reason: null,
            test_runs: [
              {
                phase: "confirmation",
                run_number: 1,
                commit_sha: "a".repeat(40),
                command: "cargo test --locked crash_loss_test",
                passed: false,
                exit_code: 101,
                test_count: 1,
                output_extract: "assertion failed: persisted_count == 1",
                recorded_at: "2026-12-16T00:05:00Z",
              },
            ],
            owner_decision: null,
            recorded_at: "2026-12-16T00:05:00Z",
          },
        ],
      };
      await route.fulfill({ response: upstream, json: body });
    });

    await page.route(
      `**/api/v2/repositories/${alphaRepo.id}/prds/default/closing-findings/*/decision`,
      async (route) => {
        const url = route.request().url();
        const reqBody = route.request().postDataJSON() as {
          review_id: string;
          finding_id: string;
          decision: "fix_it" | "leave_it";
          reason: string;
        };
        if (url.includes("/F001/decision")) {
          pendingFindings = pendingFindings.filter((f) => f.finding_id !== "F001");
          await route.fulfill({
            status: 200,
            contentType: "application/json",
            json: {
              api_version: "2.0",
              repository_id: alphaRepo.id,
              prd_id: "PRD-default",
              review_id: reqBody.review_id,
              finding_id: "F001",
              decision: reqBody.decision,
              status: "linked",
              reason: reqBody.reason,
              task_id: "default:T9002",
              recorded_at: "2026-12-16T00:15:00Z",
            },
          });
          return;
        }
        // F002 simulates a late answer to an already-resolved finding -> 409 stale error.
        stalePostCount += 1;
        await route.fulfill({
          status: 409,
          contentType: "application/json",
          json: {
            ok: false,
            error: {
              code: "stale_closing_finding",
              message: "Closing finding F002 is resolved and no longer awaiting an owner decision.",
            },
          },
        });
      },
    );

    let openedTaskInspectionPath: string | null = null;
    await page.route(
      `**/api/v2/repositories/${alphaRepo.id}/tasks/default/T9002/inspection`,
      async (route) => {
        openedTaskInspectionPath = new URL(route.request().url()).pathname;
        await route.fulfill({
          status: 200,
          contentType: "application/json",
          json: {
            api_version: "2.0",
            repository_id: alphaRepo.id,
            prd_id: "PRD-default",
            task_id: "T9002",
            stored_task_id: "default:T9002",
            revision: 1,
            editable: true,
            task: {
              id: "default:T9002",
              title: "Crash drops buffered save",
              status: "ready",
              description: "Fix crash durability.",
              unplanned: false,
            },
            actions: [],
            execution: {},
            evidence: null,
            attempt_view: {},
            evidence_preflight: {},
            reviews: [],
            git_diff: { available: false, files_changed_count: 0 },
          },
        });
      },
    );

    await waitForConnectedWorkbench(page);
    await selectRepository(page, "Alpha App");

    // 1. Open PRD page -> verify Delivery Status, requirement checks, and findings render.
    await page.getByRole("button", { name: "Edit PRD" }).click();
    const deliveryRegion = page.getByRole("region", { name: "PRD Delivery Status" });
    await expect(deliveryRegion).toBeVisible({ timeout: 10_000 });
    await expect(deliveryRegion).toContainText("open findings, 1 unconfirmed finding");
    await expect(deliveryRegion).toContainText("Crash drops buffered save");
    await expect(deliveryRegion).toContainText("assertion failed: persisted_count == 1");

    // 2. Open Review Inbox -> verify both high-impact & disputed findings display with actions.
    await page.getByRole("button", { name: /Review Inbox/i }).click();
    const closingSection = page.getByLabel("Closing Findings Awaiting Owner");
    await expect(closingSection).toBeVisible({ timeout: 10_000 });
    await expect(closingSection).toContainText("High impact (outside plan)");
    await expect(closingSection).toContainText("Disputed by agent");
    await expect(closingSection).toContainText("Buffered writes can vanish on power loss.");
    await expect(closingSection).toContainText("Test assumes Unix sleep behavior.");

    // 3. Submit "Leave it" without a reason -> reports refusal and retains entry.
    await closingSection.getByRole("button", { name: "Leave it" }).first().click();
    await expect(closingSection.getByRole("alert")).toContainText(/reason is required/i);
    await expect(closingSection).toContainText("Crash drops buffered save");

    // 4. Select "Fix it" with a reason on F001 -> displays ready small task T9002 and removes F001.
    await closingSection
      .getByLabel("Owner decision reason (required)")
      .first()
      .fill("Fix crash durability immediately.");
    await closingSection.getByRole("button", { name: "Fix it" }).first().click();
    await expect(page.getByText("Ready small task T9002 created for F001")).toBeVisible({
      timeout: 10_000,
    });
    await expect(closingSection).not.toContainText("Crash drops buffered save");

    // 5. Late answer targeting already resolved F002 -> displays stale 409 error and retains entry.
    guards.allowExpected409 = true;
    await closingSection
      .getByLabel("Owner decision reason (required)")
      .first()
      .fill("Late decision.");
    await closingSection.getByRole("button", { name: "Leave it" }).first().click();
    await expect(closingSection.getByRole("alert")).toContainText(/Stale finding:.*resolved/i, {
      timeout: 10_000,
    });
    guards.allowExpected409 = false;
    expect(stalePostCount).toBe(1);
    await expect(closingSection).toContainText("Disputed timeout cleanup");

    // 6. Click "Open T9002" on the ready small-task banner -> navigates to bare task_id without 400 invalid_identifier.
    await page.getByRole("button", { name: "Open T9002" }).click();
    await expect.poll(() => openedTaskInspectionPath).toBe(
      `/api/v2/repositories/${alphaRepo.id}/tasks/default/T9002/inspection`,
    );

    guards.assertClean();
  });

  test("Journey 11: Multi-host attribution badges, cross-project host filters, and empty/read-only states (T009)", async ({
    page,
  }) => {
    const meta = readPrimaryFixtureMeta();
    const alphaRepo = meta.repositories.find((r) => r.label === "Alpha App");
    const betaRepo = meta.repositories.find((r) => r.label === "Beta Service");
    expect(alphaRepo).toBeTruthy();
    expect(betaRepo).toBeTruthy();
    if (!alphaRepo || !betaRepo) return;

    const guards = attachStrictGuards(page);

    // Enrich live snapshot/conflicts/inbox/inspection responses with distinct satellite host_id values.
    await page.route(`**/api/v2/repositories/${alphaRepo.id}/snapshot*`, async (route) => {
      const response = await route.fetch();
      const body = (await response.json()) as {
        claim_telemetry?: Record<string, Record<string, unknown>>;
      };
      const telemetry = body.claim_telemetry ?? {};
      for (const [key, item] of Object.entries(telemetry)) {
        item.host_id = key.endsWith(":T002") ? "workstation-alpha" : "laptop-beta";
      }
      telemetry["default:T004"] = {
        claim_id: "CLM-E2E-BETA",
        claimed_by: "claude-agent",
        session_id: "claude-e2e",
        host_id: "laptop-beta",
        created_at: "2026-12-20T10:00:00Z",
        lease_expires_at: "2099-01-01T00:00:00Z",
        last_heartbeat_at: "2026-12-20T10:05:00Z",
        renewal_count: 1,
        last_renewed_at: "2026-12-20T10:05:00Z",
        latest_progress_phase: "testing",
      };
      body.claim_telemetry = telemetry;
      await route.fulfill({ response, json: body });
    });

    await page.route(`**/api/v2/repositories/${alphaRepo.id}/conflicts*`, async (route) => {
      const response = await route.fetch();
      const body = (await response.json()) as {
        active_claims?: Array<Record<string, unknown>>;
      };
      const claims = body.active_claims ?? [];
      for (const item of claims) {
        item.host_id = "workstation-alpha";
      }
      claims.push({
        claim_id: "CLM-E2E-BETA",
        task_id: "default:T004",
        prd_id: "default",
        local_task_id: "T004",
        claimed_by: "claude-agent",
        session_id: "claude-e2e",
        branch: "agent/t004",
        host_id: "laptop-beta",
        created_at: "2026-12-20T10:00:00Z",
        lease_expires_at: "2099-01-01T00:00:00Z",
        last_heartbeat_at: "2026-12-20T10:05:00Z",
        renewal_count: 1,
        last_renewed_at: "2026-12-20T10:05:00Z",
        latest_progress_phase: "testing",
      });
      body.active_claims = claims;
      await route.fulfill({ response, json: body });
    });

    await page.route("**/api/v2/inbox*", async (route) => {
      const response = await route.fetch();
      const body = (await response.json()) as {
        tasks?: Array<Record<string, unknown>>;
        questions?: Array<Record<string, unknown>>;
        summary?: Record<string, number>;
      };
      const tasks = body.tasks ?? [];
      for (const task of tasks) {
        if (task.repository_id === alphaRepo.id) {
          task.claimed_by = "e2e-builder";
          task.host_id = "workstation-alpha";
        } else {
          task.claimed_by = "claude-agent";
          task.host_id = "laptop-beta";
        }
      }
      tasks.push({
        repository_id: betaRepo.id,
        repository_label: betaRepo.label,
        project_id: "beta-service",
        prd_id: "default",
        task_id: "T099",
        stored_task_id: "default:T099",
        title: "Verify cross-host lease attribution",
        priority: "medium",
        updated_at: "2026-12-20T12:00:00Z",
        revision: 1,
        has_evidence: true,
        unplanned: false,
        status: "needs_review",
        inbox_kind: "needs_review",
        claimed_by: "claude-agent",
        host_id: "laptop-beta",
        actions: [],
      });
      body.tasks = tasks;
      body.questions = [
        ...(body.questions ?? []),
        {
          repository_id: betaRepo.id,
          repository_label: betaRepo.label,
          project_id: "beta-service",
          prd_id: "default",
          task_id: "default:T099",
          question_id: "Q-HOST-1",
          asked_by: "claude-agent",
          asked_at: "2026-12-20T11:55:00Z",
          question: "Should Beta enforce pushed commit checks on release branches?",
          assumption: "Yes, enforce pushed commits.",
          blocked_task: false,
          host_id: "laptop-beta",
        },
      ];
      if (body.summary) {
        body.summary.needs_review_count = tasks.filter(
          (t) => t.status === "needs_review",
        ).length;
        body.summary.question_count = body.questions.length;
      }
      await route.fulfill({ response, json: body });
    });

    await page.route(
      `**/api/v2/repositories/${alphaRepo.id}/tasks/default/T002/inspection*`,
      async (route) => {
        const response = await route.fetch();
        const body = (await response.json()) as {
          claim_telemetry?: Record<string, unknown> | null;
          attempt_view?: Record<string, unknown>;
          proof?: { checks?: Array<Record<string, unknown>> } | null;
        };
        if (body.claim_telemetry) {
          body.claim_telemetry.host_id = "workstation-alpha";
        }
        body.proof = {
          ...(body.proof ?? { local_machine_statement: "Verified on workstation-alpha." }),
          checks: [
            {
              command: "node --test tests/math.test.mjs",
              outcome: "passed",
              display_label: "passed",
              duration_ms: 145,
              host_id: "workstation-alpha",
              recorded_at: "2026-12-20T10:15:00Z",
            },
          ],
        };
        body.attempt_view = {
          ...(body.attempt_view ?? {}),
          current: {
            claim_id: meta.alpha?.t2_claim_id ?? "CLM-T2",
            holder: meta.actor,
            host_id: "workstation-alpha",
            attempts: [],
            reviews: [],
          },
          attempts: [
            {
              attempt_id: "ATT-E2E-1",
              claim_id: meta.alpha?.t2_claim_id ?? "CLM-T2",
              command: "node --test tests/math.test.mjs",
              passed: true,
              duration_ms: 145,
              host_id: "workstation-alpha",
              recorded_at: "2026-12-20T10:15:00Z",
            },
          ],
          history: {
            events: [
              {
                action: "task_claimed",
                actor: meta.actor,
                host_id: "workstation-alpha",
                timestamp: "2026-12-20T10:00:00Z",
              },
            ],
          },
        };
        await route.fulfill({ response, json: body });
      },
    );

    await waitForConnectedWorkbench(page);
    await selectRepository(page, "Alpha App");

    // 1. LeftPane renders `actor @ host_id` badges and filters tasks by host.
    await expect(page.getByText(`${meta.actor} @ workstation-alpha`).first()).toBeVisible({
      timeout: 10_000,
    });
    await expect(page.getByText("claude-agent @ laptop-beta").first()).toBeVisible();

    const leftHostFilter = page.getByTestId("left-pane-host-filter");
    await leftHostFilter.selectOption("laptop-beta");
    await expect(page.getByText(/configuration schema validation/i)).toBeVisible();
    await expect(page.getByText("Build request middleware")).toBeHidden();
    await leftHostFilter.selectOption("");
    await expect(page.getByText("Build request middleware")).toBeVisible();

    // 2. Task inspection shows `actor @ host_id` on proof checks, evidence attempts, and timeline events.
    await page.getByRole("button", { name: /Build request middleware/i }).click();
    await page.getByRole("tab", { name: "Review & Evidence" }).click();
    await expect(page.getByTestId("proof-check-host-badge")).toContainText(
      `${meta.actor} @ workstation-alpha`,
    );
    await page.getByRole("tab", { name: "Versions & Activity" }).click();
    await expect(page.getByTestId("attempt-host-badge")).toContainText(
      `${meta.actor} @ workstation-alpha`,
    );
    await expect(page.getByTestId("timeline-host-badge")).toContainText(
      `${meta.actor} @ workstation-alpha`,
    );

    // 3. Active Claims lens renders `actor @ host_id` and filters claims by host.
    await page.getByRole("button", { name: /Claims & Conflicts/i }).click();
    const claimsRegion = page.getByRole("region", { name: "Active Claims and Conflicts" });
    const claimsFilter = claimsRegion.getByTestId("claims-host-filter");
    await expect(claimsFilter).toBeVisible({ timeout: 10_000 });
    await claimsFilter.selectOption("laptop-beta");
    await expect(claimsRegion.getByText("claude-agent @ laptop-beta")).toBeVisible();
    await expect(claimsRegion.getByText(`${meta.actor} @ workstation-alpha`)).toBeHidden();
    await claimsFilter.selectOption("");

    // 4. Unified Fleet Review Inbox renders multi-project tasks + open questions with `actor @ host_id` and filters by host.
    await page.getByRole("button", { name: /Review Inbox/i }).click();
    const inboxFilter = page.getByTestId("inbox-host-filter");
    await expect(inboxFilter).toBeVisible({ timeout: 10_000 });
    await expect(page.getByTestId("question-host-badge")).toContainText(
      "by claude-agent @ laptop-beta",
    );
    await inboxFilter.selectOption("workstation-alpha");
    await expect(page.getByText("e2e-builder @ workstation-alpha").first()).toBeVisible();
    await expect(page.getByText("Verify cross-host lease attribution")).toBeHidden();
    await expect(page.getByTestId("question-host-badge")).toBeHidden();

    await inboxFilter.selectOption("laptop-beta");
    await expect(page.getByText("Verify cross-host lease attribution")).toBeVisible();
    await expect(page.getByTestId("question-host-badge")).toBeVisible();

    guards.assertClean();
  });
});
