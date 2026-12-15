import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { AnvilApiClient } from "../api/client";
import type { FrontierEventSourceLike } from "../api/useFrontierEvents";
import { formatRemainingLease, inferHarnessLabel } from "../utils/claimTelemetry";

const REPO_ID = "0123456789abcdef01234567";

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function passiveSource(): FrontierEventSourceLike {
  return {
    onopen: null,
    onmessage: null,
    onerror: null,
    addEventListener: vi.fn(),
    removeEventListener: vi.fn(),
    close: vi.fn(),
  };
}

describe("Review & Evidence cockpit and retired launcher removal", () => {
  it("renders 3-reviewer gate, command proofs, escaped unified git diff, and exposes no launcher controls", async () => {
    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith("/api/v2/catalog")) {
        return jsonResponse({
          api_version: "2.0",
          machine: { id: "local", kind: "local", label: "dev" },
          repositories: [
            {
              id: REPO_ID,
              label: "anvil",
              project_id: "anvil-ui-v2",
              expected_schema_version: 28,
              native_writer: true,
              writable: true,
            },
          ],
          workflow: { enabled: true, actor: "operator", reason: null },
          csrf_token: "csrf-cockpit",
        });
      }
      if (url.endsWith("/api/v2/inbox")) {
        return jsonResponse({
          api_version: "2.0",
          observed_at: "2026-12-07T15:00:00Z",
          summary: {
            repositories_total: 1,
            repositories_ok: 1,
            repositories_failed: 0,
            needs_review_count: 1,
            decision_count: 0,
          },
          tasks: [],
          decisions: [],
          repository_errors: [],
        });
      }
      if (url.includes(`/repositories/${REPO_ID}/snapshot`)) {
        return jsonResponse({
          api_version: "2.0",
          observed_at: "2026-12-07T15:00:00Z",
          machine: { id: "local", kind: "local", label: "dev" },
          repository: {
            id: REPO_ID,
            label: "anvil",
            project_id: "anvil-ui-v2",
            expected_schema_version: 28,
            native_writer: true,
            writable: true,
          },
          snapshot: {
            payload: {
              prds: [{ ref: { prd_id: "default" }, title: "Main", status: "approved" }],
              features: [],
              tasks: [
                {
                  ref: { prd_id: "default", task_id: "T001" },
                  unplanned: false,
                  local_id: "T001",
                  prd_ref: { prd_id: "default" },
                  title: "Verify review cockpit",
                  status: "needs_review",
                  priority: "high",
                  dependency_refs: [],
                  acceptance_criteria: ["All 3 PASS"],
                },
              ],
            },
          },
          task_revisions: { "default:T001": 1 },
          task_editability: { "default:T001": { editable: false, reason: "Pending review" } },
          workflow: {
            enabled: true,
            versions: { "default:T001": "a".repeat(64) },
            actions: {
              "default:T001": [
                { id: "approve", label: "Approve", column: "closed", requires_reason: false },
              ],
            },
          },
        });
      }
      if (url.endsWith(`/tasks/default/T001/inspection`)) {
        return jsonResponse({
          api_version: "2.0",
          repository_id: REPO_ID,
          prd_id: "default",
          task_id: "T001",
          stored_task_id: "T001",
          revision: 1,
          editable: false,
          editability_reason: "Pending review",
          task: {
            unplanned: false,
            id: "T001",
            title: "Verify review cockpit",
            status: "needs_review",
            priority: "high",
            description: "Cockpit test task",
            updated_at: "2026-12-07T15:00:00Z",
          },
          actions: [{ id: "approve", label: "Approve", column: "closed", requires_reason: false }],
          execution: { run: true },
          evidence: {
            evidence_id: "EV1001",
            submitted_by: "agent-1",
            commands_run: ["pytest -q"],
            files_changed: ["src/main.py"],
          },
          attempt_view: {
            current: {
              reviews: [
                {
                  reviewed_by: "critic",
                  angle: "Correctness",
                  decision: "accepted",
                  reason: "Solid.",
                },
                {
                  reviewed_by: "security",
                  angle: "CSP",
                  decision: "accepted",
                  reason: "Safe.",
                },
                {
                  reviewed_by: "sentinel",
                  angle: "Evidence",
                  decision: "accepted",
                  reason: "Verified.",
                },
              ],
            },
            history: {
              reviews: [
                {
                  kind: "acceptance_invalidation",
                  reviewed_by: "stale-reviewer",
                  angle: "Prior",
                  decision: "rejected",
                  reason: "Prior attempt",
                },
              ],
            },
          },
          evidence_preflight: {
            problems: [],
            required_command_proofs: [{ command: "pytest -q", satisfied: true }],
          },
          reviews: [
            { reviewed_by: "critic", angle: "Correctness", decision: "accepted", reason: "Solid." },
            { reviewed_by: "security", angle: "CSP", decision: "accepted", reason: "Safe." },
            { reviewed_by: "sentinel", angle: "Evidence", decision: "accepted", reason: "Verified." },
            {
              kind: "acceptance_invalidation",
              reviewed_by: "stale-reviewer",
              angle: "Prior",
              decision: "rejected",
              reason: "Prior attempt",
            },
          ],
          git_diff: {
            available: true,
            base_ref: "main",
            files_changed_count: 1,
            files: [{ path: "src/main.py", additions: 2, deletions: 1, binary: false }],
            patch:
              "diff --git a/src/main.py b/src/main.py\n@@ -1,2 +1,3 @@\n-old\n+<img src=x onerror=alert(1)>\n+new",
          },
        });
      }
      return jsonResponse({});
    });

    const client = new AnvilApiClient({ fetchImpl: fetchMock });
    render(<App client={client} createEventSource={passiveSource} />);

    fireEvent.click(await screen.findByRole("button", { name: /T001/ }));
    fireEvent.click(await screen.findByRole("tab", { name: "Review & Evidence" }));

    expect(screen.getByText("Recorded Reviews (3)")).toBeTruthy();
    expect(screen.queryByText(/\/3 PASS/)).toBeNull();
    expect(screen.getByText("critic")).toBeTruthy();
    expect(screen.queryByText("stale-reviewer")).toBeNull();
    expect(screen.getByText("SATISFIED")).toBeTruthy();
    expect(screen.getByLabelText("Unified diff hunks").textContent).toContain(
      "<img src=x onerror=alert(1)>",
    );
    expect(document.querySelector("img")).toBeNull();

    // Agent launcher, model planning, and scoring controls are retired.
    expect(screen.queryByLabelText("Agentic Execution Strip")).toBeNull();
    expect(screen.queryByRole("button", { name: "Preview Run" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Preview Continue" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Inspect Capabilities" })).toBeNull();
    expect(screen.queryByRole("button", { name: /^Score( Details)?$/i })).toBeNull();
    const requestedUrls = fetchMock.mock.calls.map(([input]) => String(input));
    expect(requestedUrls.some((url) => url.includes("/execution") || url.includes("/harnesses"))).toBe(
      false,
    );
  });

  it("displays a supported recovery view and starts no process when an invalid launcher URL is opened", async ({
    onTestFinished,
  }) => {
    const originalUrl = window.location.href;
    window.history.replaceState(null, "", "/execution/run?lens=execution");
    onTestFinished(() => window.history.replaceState(null, "", originalUrl));

    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith("/api/v2/catalog")) {
        return jsonResponse({
          api_version: "2.0",
          machine: { id: "local", kind: "local", label: "dev" },
          repositories: [
            {
              id: REPO_ID,
              label: "anvil",
              project_id: "anvil-ui-v2",
              expected_schema_version: 28,
              native_writer: true,
              writable: true,
            },
          ],
          workflow: { enabled: true, actor: "operator", reason: null },
          csrf_token: "csrf-recovery-1",
        });
      }
      if (url.endsWith("/api/v2/inbox")) {
        return jsonResponse({
          api_version: "2.0",
          observed_at: "2026-12-07T15:00:00Z",
          summary: {
            repositories_total: 1,
            repositories_ok: 1,
            repositories_failed: 0,
            needs_review_count: 0,
            decision_count: 0,
          },
          tasks: [],
          decisions: [],
          repository_errors: [],
        });
      }
      if (url.includes(`/repositories/${REPO_ID}/snapshot`)) {
        return jsonResponse({
          api_version: "2.0",
          observed_at: "2026-12-07T15:00:00Z",
          machine: { id: "local", kind: "local", label: "dev" },
          repository: {
            id: REPO_ID,
            label: "anvil",
            project_id: "anvil-ui-v2",
            expected_schema_version: 28,
            native_writer: true,
            writable: true,
          },
          snapshot: {
            payload: {
              prds: [{ ref: { prd_id: "default" }, title: "Main PRD", status: "approved" }],
              features: [],
              tasks: [
                {
                  ref: { prd_id: "default", task_id: "T001" },
                  unplanned: false,
                  local_id: "T001",
                  prd_ref: { prd_id: "default" },
                  title: "Verify supported recovery view",
                  status: "ready",
                  priority: "high",
                  dependency_refs: [],
                },
              ],
            },
          },
          task_revisions: { "default:T001": 1 },
          task_editability: { "default:T001": { editable: true, reason: null } },
          workflow: { enabled: true, versions: { "default:T001": "v".repeat(64) }, actions: {} },
        });
      }
      return jsonResponse({});
    });

    const client = new AnvilApiClient({ fetchImpl: fetchMock });
    render(<App client={client} createEventSource={passiveSource} />);

    expect(await screen.findByText(/Verify supported recovery view/i)).toBeTruthy();
    expect(
      screen.getByText(/Web agent launch, model planning, and scoring routes were retired/i),
    ).toBeTruthy();
    expect(screen.queryByLabelText("Agentic Execution Strip")).toBeNull();
    expect(screen.queryByRole("button", { name: "Preview Run" })).toBeNull();
    const requestedUrls = fetchMock.mock.calls.map(([input]) => String(input));
    expect(
      requestedUrls.some(
        (url) => url.includes("/execution") || url.includes("/harnesses") || url.includes("/score"),
      ),
    ).toBe(false);
  });

  it("excludes acceptance_invalidation markers and invalidated accepted reviews inside attempt_view.current.reviews", async () => {
    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith("/api/v2/catalog")) {
        return jsonResponse({
          api_version: "2.0",
          machine: { id: "local", kind: "local", label: "dev" },
          repositories: [
            {
              id: REPO_ID,
              label: "anvil",
              project_id: "anvil-ui-v2",
              expected_schema_version: 28,
              native_writer: true,
              writable: true,
            },
          ],
          workflow: { enabled: true, actor: "operator", reason: null },
          csrf_token: "csrf-cockpit-2",
        });
      }
      if (url.endsWith("/api/v2/inbox")) {
        return jsonResponse({
          api_version: "2.0",
          observed_at: "2026-12-07T15:00:00Z",
          summary: {
            repositories_total: 1,
            repositories_ok: 1,
            repositories_failed: 0,
            needs_review_count: 0,
            decision_count: 0,
          },
          tasks: [],
          decisions: [],
          repository_errors: [],
        });
      }
      if (url.includes(`/repositories/${REPO_ID}/snapshot`)) {
        return jsonResponse({
          api_version: "2.0",
          observed_at: "2026-12-07T15:00:00Z",
          machine: { id: "local", kind: "local", label: "dev" },
          repository: {
            id: REPO_ID,
            label: "anvil",
            project_id: "anvil-ui-v2",
            expected_schema_version: 28,
            native_writer: true,
            writable: true,
          },
          snapshot: {
            payload: {
              prds: [{ ref: { prd_id: "default" }, title: "Main", status: "approved" }],
              features: [],
              tasks: [
                {
                  ref: { prd_id: "default", task_id: "T002" },
                  unplanned: false,
                  local_id: "T002",
                  prd_ref: { prd_id: "default" },
                  title: "Invalidated task",
                  status: "needs_review",
                  priority: "high",
                  dependency_refs: [],
                  acceptance_criteria: [],
                },
              ],
            },
          },
          task_revisions: { "default:T002": 1 },
          task_editability: {},
          workflow: { enabled: true, versions: {}, actions: {} },
        });
      }
      if (url.endsWith(`/tasks/default/T002/inspection`)) {
        return jsonResponse({
          api_version: "2.0",
          repository_id: REPO_ID,
          prd_id: "default",
          task_id: "T002",
          stored_task_id: "T002",
          revision: 1,
          editable: false,
          task: {
            unplanned: false,
            id: "T002",
            title: "Invalidated task",
            status: "needs_review",
            priority: "high",
            description: "Desc",
            updated_at: "2026-12-07T15:00:00Z",
          },
          actions: [],
          execution: {},
          evidence: null,
          attempt_view: {
            current: {
              reviews: [
                {
                  event_id: "EV-ACC-1",
                  reviewed_by: "stale-accepter",
                  angle: "Correctness",
                  decision: "accepted",
                  reason: "Accepted before invalidation",
                },
                {
                  kind: "acceptance_invalidation",
                  reviewed_by: "reopener",
                  decision: "rejected",
                  invalidation: { accepted_event_id: "EV-ACC-1" },
                },
              ],
            },
          },
          evidence_preflight: {},
          reviews: [],
          git_diff: { available: false, files_changed_count: 0 },
        });
      }
      return jsonResponse({});
    });

    const client = new AnvilApiClient({ fetchImpl: fetchMock });
    render(<App client={client} createEventSource={passiveSource} />);

    fireEvent.click(await screen.findByRole("button", { name: /T002/ }));
    fireEvent.click(await screen.findByRole("tab", { name: "Review & Evidence" }));

    expect(screen.getByText(/No local check results recorded yet/i)).toBeTruthy();
    expect(screen.queryByText(/\/3 PASS/)).toBeNull();
    expect(screen.queryByText("stale-accepter")).toBeNull();
    expect(screen.queryByText("reopener")).toBeNull();
  });

  it.each([true, false])("allows web lease actions only for unbound claims (session-bound=%s)", async (bound) => {
    const now = Date.now();
    let currentTelemetry = {
      claim_id: "C9001",
      claimed_by: "codex-dev",
      session_id: bound ? "codex:sess-42" : null,
      created_at: new Date(now - 30 * 60_000).toISOString(),
      lease_expires_at: new Date(now + 10 * 60_000).toISOString(),
      last_heartbeat_at: new Date(now - 5 * 60_000).toISOString(),
      last_renewed_at: new Date(now - 5 * 60_000).toISOString(),
      renewal_count: 2,
      latest_progress_phase: "implementing_ui",
    };

    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith("/api/v2/catalog")) {
        return jsonResponse({
          api_version: "2.0",
          machine: { id: "local", kind: "local", label: "dev" },
          repositories: [
            {
              id: REPO_ID,
              label: "anvil",
              project_id: "anvil-ui-v2",
              expected_schema_version: 28,
              native_writer: true,
              writable: true,
            },
          ],
          workflow: { enabled: true, actor: "operator", reason: null },
          csrf_token: "csrf-claims-1",
        });
      }
      if (url.endsWith("/api/v2/inbox")) {
        return jsonResponse({
          api_version: "2.0",
          observed_at: new Date(now).toISOString(),
          summary: {
            repositories_total: 1,
            repositories_ok: 1,
            repositories_failed: 0,
            needs_review_count: 0,
            decision_count: 0,
          },
          tasks: [],
          decisions: [],
          repository_errors: [],
        });
      }
      if (url.includes(`/repositories/${REPO_ID}/snapshot`)) {
        return jsonResponse({
          api_version: "2.0",
          observed_at: new Date(now).toISOString(),
          machine: { id: "local", kind: "local", label: "dev" },
          repository: {
            id: REPO_ID,
            label: "anvil",
            project_id: "anvil-ui-v2",
            expected_schema_version: 28,
            native_writer: true,
            writable: true,
          },
          snapshot: {
            payload: {
              prds: [{ ref: { prd_id: "default" }, title: "Main", status: "approved" }],
              features: [],
              tasks: [
                {
                  ref: { prd_id: "default", task_id: "T010" },
                  unplanned: false,
                  local_id: "T010",
                  prd_ref: { prd_id: "default" },
                  title: "Claimed UI Task",
                  status: "claimed",
                  priority: "high",
                  dependency_refs: [],
                  acceptance_criteria: ["Show telemetry"],
                },
              ],
            },
          },
          claim_telemetry: {
            "default:T010": currentTelemetry,
          },
          task_revisions: { "default:T010": 1 },
          task_editability: { "default:T010": { editable: true, reason: null } },
          workflow: {
            enabled: true,
            versions: { "default:T010": "v".repeat(64) },
            actions: {
              "default:T010": [
                { id: "start", label: "Start", column: "active", requires_reason: false },
                { id: "release", label: "Release", column: "ready", requires_reason: false },
              ],
            },
          },
        });
      }
      if (url.endsWith(`/tasks/default/T010/inspection`)) {
        return jsonResponse({
          api_version: "2.0",
          repository_id: REPO_ID,
          prd_id: "default",
          task_id: "T010",
          stored_task_id: "T010",
          revision: 1,
          editable: true,
          task: {
            unplanned: false,
            id: "T010",
            title: "Claimed UI Task",
            status: "claimed",
            priority: "high",
            description: "Inspect claim telemetry",
            updated_at: new Date(now).toISOString(),
          },
          actions: [
            { id: "start", label: "Start", column: "active", requires_reason: false },
            { id: "release", label: "Release", column: "ready", requires_reason: false },
          ],
          execution: {},
          evidence: null,
          claim_telemetry: currentTelemetry,
          attempt_view: { current: { claim: { id: "C9001", claimed_by: "codex-dev" } } },
          evidence_preflight: {},
          reviews: [],
          git_diff: { available: false, files_changed_count: 0 },
        });
      }
      if (url.endsWith(`/tasks/default/T010/claim/renew/preview`)) {
        return jsonResponse({
          preview_id: "r".repeat(43),
          title: "Renew claim C9001",
          details: ["Task: default:T010", "Claim: C9001"],
          requires_confirmation: true,
          requires_reason: false,
          resolutions: [],
        });
      }
      if (url.endsWith(`/tasks/default/T010/claim/renew/confirm`)) {
        const renewedExpiry = new Date(now + 240 * 60_000).toISOString();
        const renewedAt = new Date(now).toISOString();
        currentTelemetry = {
          ...currentTelemetry,
          lease_expires_at: renewedExpiry,
          last_heartbeat_at: renewedAt,
          last_renewed_at: renewedAt,
          renewal_count: 3,
        };
        return jsonResponse({
          ok: true,
          claim_id: "C9001",
          renewed: true,
          lease_expires_at: renewedExpiry,
          last_heartbeat_at: renewedAt,
          last_renewed_at: renewedAt,
          renewal_count: 3,
          progress_source: "explicit",
        });
      }
      if (url.endsWith(`/tasks/default/T010/preview`)) {
        return jsonResponse({
          preview_id: "x".repeat(43),
          title: "Release claim C9001",
          details: ["Task: default:T010"],
          requires_confirmation: true,
          requires_reason: false,
          resolutions: [],
        });
      }
      if (url.endsWith(`/tasks/default/T010/confirm`)) {
        return jsonResponse({ ok: true, action: "release", claim_id: "C9001" });
      }
      if (url.includes(`/repositories/${REPO_ID}/conflicts`)) {
        return jsonResponse({
          api_version: "2.0",
          repository_id: REPO_ID,
          project_id: "anvil-ui-v2",
          prd_id: "default",
          count: 1,
          conflict_groups: [
            {
              id: "CG-1",
              name: "Web Shared UI",
              reason: "Shares App.tsx",
              task_ids: ["T010", "T011"],
              active_task_ids: ["T010"],
            },
          ],
          active_claims: [
            {
              ...currentTelemetry,
              prd_id: "PRD-default",
              task_id: "T010",
              local_task_id: "T010",
              branch: "agent/t010-ui",
            },
          ],
        });
      }
      if (url.endsWith(`/tasks/default/T010/merge-check`)) {
        return jsonResponse({
          api_version: "2.0",
          repository_id: REPO_ID,
          prd_id: "default",
          task_id: "T010",
          stored_task_id: "T010",
          available: true,
          ok: false,
          branch: "agent/t010-ui",
          base_ref: "main",
          behind_count: 2,
          has_conflicts: true,
          conflict_probe: "merge-tree",
          reason: "Overlaps with sibling branch",
          siblings: {
            conflicts: [
              {
                branch: "agent/t011-other",
                files: ["apps/web/src/App.tsx"],
                tasks: [{ task_id: "T011", claimed_by: "other-dev", claim_id: "C9002" }],
              },
            ],
            shared_surfaces: [
              {
                branch: "agent/t012-css",
                surfaces: [
                  {
                    surface: "styles",
                    files: ["apps/web/src/styles/global.css"],
                    sibling_files: ["apps/web/src/styles/global.css"],
                  },
                ],
                tasks: [{ task_id: "T012", claimed_by: "css-dev", claim_id: "C9003" }],
              },
            ],
          },
        });
      }
      return jsonResponse({});
    });

    expect(inferHarnessLabel("codex-dev", "codex:sess-42")).toBe("codex");
    expect(formatRemainingLease(new Date(now + 10 * 60_000).toISOString(), now).isExpiring).toBe(
      true,
    );

    const client = new AnvilApiClient({ fetchImpl: fetchMock });
    render(<App client={client} createEventSource={passiveSource} />);

    // List row shows harness/actor badge, expiring TTL warning, 2x renewed, and progress phase
    const listTelemetry = await screen.findByTestId("claim-telemetry-list");
    expect(within(listTelemetry).getByText("codex-dev")).toBeTruthy();
    expect(within(listTelemetry).getByText("codex")).toBeTruthy();
    expect(within(listTelemetry).getByText("2x renewed")).toBeTruthy();
    expect(within(listTelemetry).getByText("implementing_ui")).toBeTruthy();
    const listTtl = within(listTelemetry).getByText(/m left/);
    expect(listTtl.className).toContain("is-expiring");

    // Board card renders compact claim badges cleanly inside 220px column
    fireEvent.click(screen.getByRole("tab", { name: "Board" }));
    const boardCard = screen.getByTestId("kanban-card-T010");
    const boardTelemetry = within(boardCard).getByTestId("claim-telemetry-board");
    expect(within(boardTelemetry).getByText("codex-dev")).toBeTruthy();
    expect(within(boardTelemetry).getByText("2x renewed")).toBeTruthy();
    expect(within(boardTelemetry).getByText("implementing_ui")).toBeTruthy();

    // Open Task Inspector -> shows detail telemetry + Renew & Release
    fireEvent.click(within(boardCard).getByRole("button", { name: /Claimed UI Task/ }));
    const detailTelemetry = await screen.findByTestId("claim-telemetry-detail");
    expect(within(detailTelemetry).getByText("C9001")).toBeTruthy();
    expect(within(detailTelemetry).getByText("2x renewed")).toBeTruthy();

    if (bound) {
      expect(within(boardCard).queryByRole("combobox")).toBeNull();
      fireEvent.click(screen.getByRole("tab", { name: "Versions & Activity" }));
      expect(screen.queryByRole("button", { name: /^(Start|Release|Renew claim lease|Release claim)$/ })).toBeNull();
      fireEvent.click(screen.getByRole("button", { name: "Claims & Conflicts" }));
      await screen.findByText("Web Shared UI");
      expect(screen.queryAllByRole("button", { name: /^(Renew claim lease|Release claim)$/ })).toHaveLength(0);
      return;
    }

    // Click Renew -> Preview -> Confirm -> immediate TTL + renewal_count update
    fireEvent.click(within(detailTelemetry).getByRole("button", { name: "Renew claim lease" }));
    const renewDialog = await screen.findByRole("dialog");
    expect(within(renewDialog).getByText("Renew claim C9001")).toBeTruthy();
    fireEvent.click(within(renewDialog).getByRole("button", { name: "Confirm" }));

    await waitFor(() => {
      expect(screen.queryByRole("dialog")).toBeNull();
      const updatedDetail = screen.getByTestId("claim-telemetry-detail");
      expect(within(updatedDetail).getByText("3x renewed")).toBeTruthy();
      expect(within(updatedDetail).getByText("4h left")).toBeTruthy();
    });

    // Review & Evidence tab also exposes Check Merge
    fireEvent.click(screen.getByRole("tab", { name: "Review & Evidence" }));
    const cockpitMergePanel = await screen.findByTestId("merge-check-panel");
    fireEvent.click(within(cockpitMergePanel).getByRole("button", { name: "Check Merge" }));
    await waitFor(() => {
      expect(within(cockpitMergePanel).getByText("CONFLICTS")).toBeTruthy();
      expect(within(cockpitMergePanel).getByText("2 behind")).toBeTruthy();
      expect(within(cockpitMergePanel).getByText(/apps\/web\/src\/App\.tsx/)).toBeTruthy();
    });

    // Claims & Conflicts lens shows active claim, conflict group, and Merge Check + Release
    fireEvent.click(screen.getByRole("button", { name: "Claims & Conflicts" }));
    const claimsRegion = await screen.findByRole("region", {
      name: "Active Claims and Conflicts",
    });
    expect(within(claimsRegion).getByText("Web Shared UI")).toBeTruthy();
    expect(within(screen.getByRole("region", { name: "Active claims" })).getByText("T010")).toBeTruthy();
    expect(within(claimsRegion).getByText("1 active")).toBeTruthy();
    expect(within(claimsRegion).getAllByText("agent/t010-ui").length).toBeGreaterThanOrEqual(1);

    // Release from Claims & Conflicts routes through Preview -> Confirm
    fireEvent.click(within(claimsRegion).getByRole("button", { name: "Release claim" }));
    const releaseDialog = await screen.findByRole("dialog");
    expect(within(releaseDialog).getByText("Release claim C9001")).toBeTruthy();
    fireEvent.click(within(releaseDialog).getByRole("button", { name: "Confirm" }));
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).toBeNull();
    });
  });

  it("t111_t006_renders_local_check_proof_unchecked_head_undeclared_files_local_note_and_owner_decisions", async () => {
    const { ReviewCockpit } = await import("../components/ReviewCockpit");
    const onRequestAction = vi.fn();

    render(
      <ReviewCockpit
        reviews={[]}
        proof={{
          checked_commit: "1111111111111111111111111111111111111111",
          head_commit: "2222222222222222222222222222222222222222",
          head_unchecked: true,
          checks: [
            {
              command: "cargo test --locked",
              outcome: "passed_flaky",
              display_label: "passed (flaky)",
              reused: true,
              flaky: true,
              attempt_count: 2,
              retries: 1,
              test_count: 42,
              exit_code: 0,
              duration_ms: 810,
              output_extract: "",
              recorded_at: "2026-12-14T00:00:00Z",
            },
            {
              command: "npm test",
              outcome: "check_failed",
              display_label: "check failed",
              reused: false,
              flaky: false,
              attempt_count: 1,
              retries: 0,
              test_count: 12,
              exit_code: 1,
              duration_ms: 420,
              output_extract: "AssertionError: expected 200",
              recorded_at: "2026-12-14T00:01:00Z",
            },
          ],
          reused_count: 1,
          flaky_count: 1,
          total_retries: 1,
          changed_tests: ["tests/proof.rs"],
          labels: [
            {
              label: "tests changed",
              active: true,
              commit_sha: "1111111111111111111111111111111111111111",
              detail: "tests/proof.rs",
              recorded_by: "agent-1",
              recorded_at: "2026-12-14T00:00:00Z",
            },
            {
              label: "check replaced",
              active: false,
              commit_sha: "1111111111111111111111111111111111111111",
              replaced_check_old: "pytest -q",
              replaced_check_new: "cargo test --locked",
              recorded_by: "agent-1",
              recorded_at: "2026-12-14T00:00:01Z",
            },
          ],
          undeclared_changed_files: ["docs/extra.md"],
          local_machine_statement:
            "Checks ran on this local machine, not in an external CI environment.",
          owner_decisions: [
            {
              decision: "accept_failure",
              actor: "owner-alice",
              recorded_at: "2026-12-14T00:02:00Z",
              reason: "Known transient flake on Windows runner",
              failed_checks: ["npm test"],
            },
          ],
          landed: false,
        }}
        evidence={null}
        evidencePreflight={{}}
        gitDiff={{ available: false, files_changed_count: 0 }}
        workflowEnabled={true}
        actions={[
          { id: "dismiss_label", label: "Dismiss label", column: "active", requires_reason: false },
          { id: "accept_failure", label: "Accept failure", column: "closed", requires_reason: true },
          { id: "resume", label: "Resume to ready", column: "ready", requires_reason: false },
        ]}
        onRequestAction={onRequestAction}
      />,
    );

    expect(screen.getByText("Local Check Proof (2)")).toBeTruthy();
    expect(screen.queryByText(/\/3 PASS/)).toBeNull();
    expect(screen.queryByText(/evidence ready/i)).toBeNull();
    expect(screen.getByText(/Newer unchecked commits exist/)).toBeTruthy();
    expect(screen.getByText("42 tests")).toBeTruthy();
    expect(screen.getByText("passed (flaky)")).toBeTruthy();
    expect(screen.getByText("check failed")).toBeTruthy();
    expect(screen.getByText(/AssertionError: expected 200/)).toBeTruthy();
    expect(screen.getByText("docs/extra.md")).toBeTruthy();
    expect(
      screen.getByText("Checks ran on this local machine, not in an external CI environment."),
    ).toBeTruthy();
    expect(screen.getByText("owner-alice")).toBeTruthy();
    expect(screen.getByText(/Known transient flake on Windows runner/)).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Dismiss label" }));
    fireEvent.click(screen.getByRole("button", { name: "Accept failure" }));
    fireEvent.click(screen.getByRole("button", { name: "Resume to ready" }));
    expect(onRequestAction).toHaveBeenCalledWith("dismiss_label");
    expect(onRequestAction).toHaveBeenCalledWith("accept_failure");
    expect(onRequestAction).toHaveBeenCalledWith("resume");
  });

  it("f001_app_executes_dismiss_label_and_accept_failure_from_inspection_actions_via_preview_confirm", async () => {
    const previewBodies: unknown[] = [];
    const confirmBodies: unknown[] = [];
    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async (input, init) => {
      const url = String(input);
      if (url.endsWith("/api/v2/catalog")) {
        return jsonResponse({
          api_version: "2.0",
          machine: { id: "local", kind: "local", label: "dev" },
          repositories: [
            {
              id: REPO_ID,
              label: "anvil",
              project_id: "anvil-ui-v2",
              expected_schema_version: 28,
              native_writer: true,
              writable: true,
            },
          ],
          workflow: { enabled: true, actor: "owner-alice", reason: null },
          csrf_token: "csrf-f001",
        });
      }
      if (url.endsWith("/api/v2/inbox")) {
        return jsonResponse({
          api_version: "2.0",
          observed_at: "2026-12-14T06:00:00Z",
          summary: {
            repositories_total: 1,
            repositories_ok: 1,
            repositories_failed: 0,
            needs_review_count: 0,
            blocked_count: 1,
            labelled_count: 0,
            notice_count: 0,
            decision_count: 0,
          },
          tasks: [],
          decisions: [],
          notices: [],
          repository_errors: [],
        });
      }
      if (url.includes(`/repositories/${REPO_ID}/snapshot`)) {
        return jsonResponse({
          api_version: "2.0",
          observed_at: "2026-12-14T06:00:00Z",
          machine: { id: "local", kind: "local", label: "dev" },
          repository: {
            id: REPO_ID,
            label: "anvil",
            project_id: "anvil-ui-v2",
            expected_schema_version: 28,
            native_writer: true,
            writable: true,
          },
          snapshot: {
            payload: {
              prds: [{ ref: { prd_id: "default" }, title: "Main", status: "approved" }],
              features: [],
              tasks: [
                {
                  ref: { prd_id: "default", task_id: "T001" },
                  unplanned: false,
                  local_id: "T001",
                  prd_ref: { prd_id: "default" },
                  title: "Blocked labelled task",
                  status: "blocked",
                  priority: "high",
                  dependency_refs: [],
                  acceptance_criteria: [],
                },
              ],
            },
          },
          task_revisions: { "default:T001": 1 },
          task_editability: { "default:T001": { editable: false, reason: "Blocked" } },
          workflow: {
            enabled: true,
            versions: { "default:T001": "b".repeat(64) },
            // Snapshot intentionally omits dismiss_label and accept_failure to keep snapshot lean!
            actions: {
              "default:T001": [
                { id: "resume", label: "Resume to ready", column: "ready", requires_reason: false },
              ],
            },
          },
        });
      }
      if (url.endsWith(`/tasks/default/T001/inspection`)) {
        return jsonResponse({
          api_version: "2.0",
          repository_id: REPO_ID,
          prd_id: "default",
          task_id: "T001",
          stored_task_id: "T001",
          revision: 1,
          editable: false,
          editability_reason: "Blocked",
          task: {
            unplanned: false,
            id: "T001",
            title: "Blocked labelled task",
            status: "blocked",
            priority: "high",
            description: "F001 live wiring test",
            updated_at: "2026-12-14T06:00:00Z",
          },
          actions: [
            { id: "resume", label: "Resume to ready", column: "ready", requires_reason: false },
            { id: "dismiss_label", label: "Dismiss label", column: "active", requires_reason: false },
            { id: "accept_failure", label: "Accept failure", column: "closed", requires_reason: true },
          ],
          execution: { run: false },
          evidence: null,
          attempt_view: {},
          evidence_preflight: {},
          reviews: [],
          git_diff: { available: false, files_changed_count: 0 },
          proof: {
            checked_commit: null,
            head_commit: null,
            head_unchecked: false,
            checks: [
              {
                command: "cargo test",
                outcome: "check_failed",
                display_label: "check failed",
                reused: false,
                flaky: false,
                attempt_count: 1,
                retries: 0,
                test_count: 3,
                exit_code: 1,
                duration_ms: 50,
                output_extract: "boom",
                recorded_at: "2026-12-14T06:00:00Z",
              },
            ],
            reused_count: 0,
            flaky_count: 0,
            total_retries: 0,
            changed_tests: [],
            labels: [
              {
                label: "tests changed",
                active: true,
                dismissed: false,
                recorded_by: "agent-1",
                recorded_at: "2026-12-14T06:00:00Z",
              },
              {
                label: "check replaced",
                active: false,
                dismissed: false,
                recorded_by: "agent-1",
                recorded_at: "2026-12-14T06:00:00Z",
              },
            ],
            undeclared_changed_files: [],
            local_machine_statement:
              "Checks ran on this local machine, not in an external CI environment.",
            owner_decisions: [],
            landed: false,
          },
        });
      }
      if (url.endsWith(`/tasks/default/T001/preview`)) {
        const body = JSON.parse(String(init?.body ?? "{}")) as { action?: string };
        previewBodies.push(body);
        const isAccept = body.action === "accept_failure";
        return jsonResponse({
          preview_id: (isAccept ? "a" : "d").repeat(43),
          title: isAccept ? "AcceptFailure task T001" : "DismissLabel task T001",
          details: ["Task: T001"],
          requires_confirmation: true,
          requires_reason: isAccept,
        });
      }
      if (url.endsWith(`/tasks/default/T001/confirm`)) {
        const body = JSON.parse(String(init?.body ?? "{}"));
        confirmBodies.push(body);
        return jsonResponse({ ok: true });
      }
      return jsonResponse({});
    });

    const client = new AnvilApiClient({ fetchImpl: fetchMock });
    render(<App client={client} createEventSource={passiveSource} />);

    fireEvent.click(await screen.findByRole("button", { name: /T001/ }));
    fireEvent.click(await screen.findByRole("tab", { name: "Review & Evidence" }));

    // F006: non-dismissed inactive label renders "landed" rather than "dismissed"
    expect(screen.getByText("landed")).toBeTruthy();

    // 1. Click Dismiss label -> preview + confirm invoked
    fireEvent.click(screen.getByRole("button", { name: "Dismiss label" }));
    const dismissDialog = await screen.findByRole("dialog");
    expect(within(dismissDialog).getByText("DismissLabel task T001")).toBeTruthy();
    fireEvent.click(within(dismissDialog).getByRole("button", { name: "Confirm" }));
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).toBeNull();
    });

    // 2. Click Accept failure -> fill reason -> preview + confirm invoked
    fireEvent.click(screen.getByRole("button", { name: "Accept failure" }));
    const acceptDialog = await screen.findByRole("dialog");
    expect(within(acceptDialog).getByText("AcceptFailure task T001")).toBeTruthy();
    fireEvent.change(within(acceptDialog).getByRole("textbox"), {
      target: { value: "Known flake accepted" },
    });
    fireEvent.click(within(acceptDialog).getByRole("button", { name: "Confirm" }));
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).toBeNull();
    });

    expect(previewBodies).toEqual([
      expect.objectContaining({ action: "dismiss_label" }),
      expect.objectContaining({ action: "accept_failure" }),
    ]);
    expect(confirmBodies).toEqual([
      expect.objectContaining({ preview_id: "d".repeat(43), confirmed: true }),
      expect.objectContaining({
        preview_id: "a".repeat(43),
        confirmed: true,
        reason: "Known flake accepted",
      }),
    ]);
  });
});
