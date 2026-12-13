import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { AnvilApiClient } from "../api/client";
import type { FrontierEventSourceLike } from "../api/useFrontierEvents";

const REPO_ID = "0123456789abcdef01234567";
const REPO_B_ID = "fedcba9876543210fedcba98";

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

class ControlledEventSource implements FrontierEventSourceLike {
  onopen: ((event: Event) => void) | null = null;
  onmessage: ((event: MessageEvent<string>) => void) | null = null;
  onerror: ((event: Event) => void) | null = null;
  private listeners = new Map<string, Set<EventListener>>();
  readonly close = vi.fn();

  addEventListener(type: string, listener: EventListener): void {
    const bucket = this.listeners.get(type) ?? new Set<EventListener>();
    bucket.add(listener);
    this.listeners.set(type, bucket);
  }

  removeEventListener(type: string, listener: EventListener): void {
    this.listeners.get(type)?.delete(listener);
  }

  emitOpen(): void {
    this.onopen?.(new Event("open"));
  }

  emitFrontier(payload: unknown): void {
    const event = new MessageEvent("frontier", { data: JSON.stringify(payload) });
    for (const listener of this.listeners.get("frontier") ?? []) {
      listener(event);
    }
  }
}

describe("App shell", () => {
  it("renders navigation rail, theme toggle, split pane keyboard/pointer resize, and live SSE updates without flicker", async () => {
    let inboxCount = 1;
    let observedAt = "2026-12-07T15:00:00Z";
    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith("/api/v2/catalog")) {
        return jsonResponse({
          api_version: "2.0",
          machine: { id: "local-box", kind: "local", label: "dev-box" },
          repositories: [
            {
              id: REPO_ID,
              label: "anvil-core",
              project_id: "anvil-ui-v2",
              expected_schema_version: 28,
              native_writer: true,
              writable: true,
            },
          ],
          workflow: { enabled: true, actor: "operator", reason: null },
          csrf_token: "tok-123",
        });
      }
      if (url.endsWith("/api/v2/inbox")) {
        return jsonResponse({
          api_version: "2.0",
          observed_at: observedAt,
          summary: {
            repositories_total: 1,
            repositories_ok: 1,
            repositories_failed: 0,
            needs_review_count: inboxCount,
            decision_count: 2,
          },
          tasks: [],
          decisions: [],
          repository_errors: [],
        });
      }
      if (url.includes(`/api/v2/repositories/${REPO_ID}/snapshot`)) {
        return jsonResponse({
          api_version: "2.0",
          observed_at: observedAt,
          machine: { id: "local-box", kind: "local", label: "dev-box" },
          repository: {
            id: REPO_ID,
            label: "anvil-core",
            project_id: "anvil-ui-v2",
            expected_schema_version: 28,
            native_writer: true,
            writable: true,
          },
          snapshot: {
            payload: {
              prds: [{ ref: { prd_id: "default" }, title: "Core PRD", status: "approved" }],
              features: [],
              tasks: [
                {
                  ref: { prd_id: "default", task_id: "T001" },
                  unplanned: false,
                  local_id: "T001",
                  prd_ref: { prd_id: "default" },
                  title: `Task at ${observedAt}`,
                  status: "ready",
                  priority: "high",
                  dependency_refs: [],
                  acceptance_criteria: ["Clean shell"],
                },
              ],
            },
          },
          task_revisions: { "default:T001": 1 },
          task_editability: {},
          workflow: { enabled: true, versions: {}, actions: {} },
        });
      }
      return jsonResponse({});
    });

    let capturedSource: ControlledEventSource | null = null;
    const client = new AnvilApiClient({ fetchImpl: fetchMock });
    render(
      <App
        client={client}
        createEventSource={() => {
          capturedSource = new ControlledEventSource();
          return capturedSource;
        }}
      />,
    );

    await waitFor(() => {
      expect(screen.getByRole("region", { name: "Agile stages" })).toBeTruthy();
      expect(screen.getByText(/Task at 2026-12-07T15:00:00Z/)).toBeTruthy();
      expect(screen.getByLabelText("3 pending items")).toBeTruthy();
    });
    expect(screen.getByText("write: operator")).toBeTruthy();

    const themeBtn = screen.getByRole("button", { name: /Switch theme/i });
    const initialTheme = document.documentElement.dataset.theme;
    fireEvent.click(themeBtn);
    expect(document.documentElement.dataset.theme).not.toBe(initialTheme);

    const separator = screen.getByRole("separator", { name: "Resize workspace panes" });
    const initialValue = Number(separator.getAttribute("aria-valuenow"));
    fireEvent.keyDown(separator, { key: "ArrowRight" });
    expect(Number(separator.getAttribute("aria-valuenow"))).toBeGreaterThan(initialValue);
    fireEvent.keyDown(separator, { key: "Home" });
    expect(Number(separator.getAttribute("aria-valuenow"))).toBe(25);
    fireEvent.keyDown(separator, { key: "Enter" });
    expect(Number(separator.getAttribute("aria-valuenow"))).toBe(47);

    // Exercise pointer drag with realistic container width (leftMin 320, rightMin 360, handle 6 -> max 64%)
    const splitContainer = separator.parentElement as HTMLElement;
    vi.spyOn(splitContainer, "getBoundingClientRect").mockReturnValue({
      left: 0,
      width: 1006,
      top: 0,
      height: 600,
      right: 1006,
      bottom: 600,
      x: 0,
      y: 0,
      toJSON: () => ({}),
    });
    fireEvent.pointerDown(separator);
    const moveEvt = Object.assign(new Event("pointermove", { bubbles: true }), { clientX: 900 });
    act(() => {
      window.dispatchEvent(moveEvt);
    });
    fireEvent.pointerUp(window);
    expect(Number(separator.getAttribute("aria-valuenow"))).toBe(64);
    fireEvent.keyDown(separator, { key: "Enter" });
    expect(Number(separator.getAttribute("aria-valuenow"))).toBe(47);

    // Emit live SSE frontier update and verify inbox + snapshot update without clearing snapshot
    inboxCount = 4;
    observedAt = "2026-12-07T15:05:00Z";
    act(() => {
      capturedSource?.emitOpen();
      capturedSource?.emitFrontier({
        api_version: "2.0",
        observed_at: observedAt,
        repositories: [
          {
            repository_id: REPO_ID,
            available: true,
            event_count: 10,
            frontier_sha256: "b".repeat(64),
            size_bytes: 100,
          },
        ],
      });
    });

    await waitFor(() => {
      expect(screen.getByLabelText("6 pending items")).toBeTruthy();
      expect(screen.getByText(/Task at 2026-12-07T15:05:00Z/)).toBeTruthy();
    });

    fireEvent.click(screen.getByRole("button", { name: /Review Inbox/i }));
    expect(screen.getByRole("region", { name: "Cross-repository Review Inbox" })).toBeTruthy();
    expect(screen.getByText(/4 task\(s\) awaiting review/)).toBeTruthy();
  });

  it("discards out-of-order responses on rapid repo switching and renders API errors cleanly", async () => {
    let resolveSlowRepoA: ((res: Response) => void) | null = null;
    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith("/api/v2/catalog")) {
        return jsonResponse({
          api_version: "2.0",
          machine: { id: "local-box", kind: "local", label: "dev-box" },
          repositories: [
            {
              id: REPO_ID,
              label: "repo-alpha",
              project_id: "proj-alpha",
              expected_schema_version: 28,
              native_writer: true,
              writable: true,
            },
            {
              id: REPO_B_ID,
              label: "repo-beta",
              project_id: "proj-beta",
              expected_schema_version: 28,
              native_writer: true,
              writable: true,
            },
          ],
          workflow: { enabled: false, actor: null, reason: "Read-only" },
          csrf_token: null,
        });
      }
      if (url.endsWith("/api/v2/inbox")) {
        return jsonResponse(
          { ok: false, error: { code: "busy", message: "Inbox snapshot temporarily busy." } },
          503,
        );
      }
      if (url.includes(`/api/v2/repositories/${REPO_ID}/snapshot`)) {
        return new Promise<Response>((resolve) => {
          resolveSlowRepoA = resolve;
        });
      }
      if (url.includes(`/api/v2/repositories/${REPO_B_ID}/snapshot`)) {
        return jsonResponse({
          api_version: "2.0",
          observed_at: "2026-12-07T15:01:00Z",
          machine: { id: "local-box", kind: "local", label: "dev-box" },
          repository: {
            id: REPO_B_ID,
            label: "repo-beta",
            project_id: "proj-beta",
            expected_schema_version: 28,
            native_writer: true,
            writable: true,
          },
          snapshot: {
            payload: {
              prds: [{ ref: { prd_id: "default" }, title: "Beta PRD", status: "approved" }],
              features: [],
              tasks: [
                {
                  ref: { prd_id: "default", task_id: "TB1" },
                  unplanned: false,
                  local_id: "TB1",
                  prd_ref: { prd_id: "default" },
                  title: "Beta task marker",
                  status: "ready",
                  priority: "medium",
                  dependency_refs: [],
                  acceptance_criteria: [],
                },
              ],
            },
          },
          task_revisions: { "default:TB1": 1 },
          task_editability: {},
          workflow: { enabled: false, versions: {}, actions: {} },
        });
      }
      return jsonResponse({});
    });

    const client = new AnvilApiClient({ fetchImpl: fetchMock });
    render(<App client={client} createEventSource={() => new ControlledEventSource()} />);

    await waitFor(() => {
      expect(screen.getByRole("option", { name: "repo-beta" })).toBeTruthy();
      expect(screen.getByRole("alert").textContent).toContain("Inbox snapshot temporarily busy.");
    });

    // Switch quickly to repo-beta before slow repo-alpha resolves
    fireEvent.change(screen.getByLabelText("Select repository"), { target: { value: REPO_B_ID } });
    await waitFor(() => {
      expect(screen.getByText("Beta task marker")).toBeTruthy();
    });
    expect(screen.queryByRole("button", { name: "Plan" })).toBeNull();
    fireEvent.keyDown(window, { key: "k", metaKey: true });
    const palette = await screen.findByLabelText("Search commands, PRDs, and tasks");
    expect(screen.queryByText("Create New Named PRD")).toBeNull();
    expect(screen.queryByText("Score Tasks & Inspect Expansion Queue")).toBeNull();
    fireEvent.keyDown(palette, { key: "Escape" });

    // Inbox error banner must remain visible even after snapshot succeeds
    expect(screen.getByRole("alert").textContent).toContain("Inbox snapshot temporarily busy.");

    // Switching to Review Inbox when inbox === null still exposes a Refresh retry button
    fireEvent.click(screen.getByRole("button", { name: /Review Inbox/i }));
    expect(screen.getByText("Review Inbox unavailable.")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Refresh" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Workspace" }));

    // Stale slow response from repo-alpha arrives late and must be ignored
    await act(async () => {
      resolveSlowRepoA?.(
        jsonResponse({
          api_version: "2.0",
          observed_at: "2026-12-07T14:59:00Z",
          machine: { id: "local-box", kind: "local", label: "dev-box" },
          repository: {
            id: REPO_ID,
            label: "repo-alpha",
            project_id: "proj-alpha",
            expected_schema_version: 28,
            native_writer: true,
            writable: true,
          },
          snapshot: {
            payload: {
              prds: [{ ref: { prd_id: "default" }, title: "Alpha PRD", status: "draft" }],
              features: [],
              tasks: [
                {
                  ref: { prd_id: "default", task_id: "TA1" },
                  unplanned: false,
                  local_id: "TA1",
                  prd_ref: { prd_id: "default" },
                  title: "Stale alpha marker",
                  status: "ready",
                  priority: "medium",
                  dependency_refs: [],
                  acceptance_criteria: [],
                },
              ],
            },
          },
          task_revisions: {},
          task_editability: {},
          workflow: { enabled: false, versions: {} },
        }),
      );
    });
    expect(screen.getByText("Beta task marker")).toBeTruthy();
    expect(screen.queryByText("Stale alpha marker")).toBeNull();
  });

  it("discards stale task inspections on rapid switches and clears failed target instead of leaving previous data", async () => {
    let resolveSlowT1: ((res: Response) => void) | null = null;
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
          csrf_token: "tok",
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
                  ref: { prd_id: "default", task_id: "T001" },
                  unplanned: false,
                  local_id: "T001",
                  prd_ref: { prd_id: "default" },
                  title: "First task",
                  status: "ready",
                  priority: "high",
                  dependency_refs: [],
                  acceptance_criteria: [],
                },
                {
                  ref: { prd_id: "default", task_id: "T002" },
                  unplanned: false,
                  local_id: "T002",
                  prd_ref: { prd_id: "default" },
                  title: "Second task",
                  status: "ready",
                  priority: "medium",
                  dependency_refs: [],
                  acceptance_criteria: [],
                },
                {
                  ref: { prd_id: "default", task_id: "T003" },
                  unplanned: false,
                  local_id: "T003",
                  prd_ref: { prd_id: "default" },
                  title: "Failing task",
                  status: "ready",
                  priority: "medium",
                  dependency_refs: [],
                  acceptance_criteria: [],
                },
              ],
            },
          },
          task_revisions: { "default:T001": 1, "default:T002": 1, "default:T003": 1 },
          task_editability: {},
          workflow: { enabled: true, versions: {}, actions: {} },
        });
      }
      if (url.includes(`/tasks/default/T001/inspection`)) {
        return new Promise<Response>((resolve) => {
          resolveSlowT1 = resolve;
        });
      }
      if (url.includes(`/tasks/default/T002/inspection`)) {
        return jsonResponse({
          api_version: "2.0",
          repository_id: REPO_ID,
          prd_id: "default",
          task_id: "T002",
          stored_task_id: "T002",
          revision: 1,
          editable: true,
          task: { unplanned: false, id: "T002", title: "Second task", status: "ready", description: "Detail T002" },
          actions: [],
          execution: {},
          evidence: null,
          attempt_view: {},
          evidence_preflight: {},
          reviews: [],
          git_diff: { available: false, files_changed_count: 0 },
        });
      }
      if (url.includes(`/tasks/default/T003/inspection`)) {
        return jsonResponse(
          { ok: false, error: { code: "not_found", message: "T003 missing" } },
          404,
        );
      }
      return jsonResponse({});
    });

    const client = new AnvilApiClient({ fetchImpl: fetchMock });
    render(<App client={client} createEventSource={() => new ControlledEventSource()} />);

    fireEvent.click(await screen.findByRole("button", { name: /T001/ }));
    fireEvent.click(screen.getByRole("button", { name: /T002/ }));

    await waitFor(() => {
      expect(screen.getByText("Detail T002")).toBeTruthy();
    });

    // Late response for T001 must not overwrite T002
    await act(async () => {
      resolveSlowT1?.(
        jsonResponse({
          api_version: "2.0",
          repository_id: REPO_ID,
          prd_id: "default",
          task_id: "T001",
          stored_task_id: "T001",
          revision: 1,
          editable: true,
          task: { unplanned: false, id: "T001", title: "First task", status: "ready", description: "Stale T001" },
          actions: [],
          execution: {},
          evidence: null,
          attempt_view: {},
          evidence_preflight: {},
          reviews: [],
          git_diff: { available: false, files_changed_count: 0 },
        }),
      );
    });
    expect(screen.getByText("Detail T002")).toBeTruthy();
    expect(screen.queryByText("Stale T001")).toBeNull();

    // Selecting failing T003 clears T002 immediately and displays the error
    fireEvent.click(screen.getByRole("button", { name: /T003/ }));
    await waitFor(() => {
      expect(screen.getByRole("alert").textContent).toContain("T003 missing");
    });
    expect(screen.queryByText("Detail T002")).toBeNull();
  });

  it("selects opened workspace and shows banner even when concurrent SSE catalogChanged arrives mid-open or mid-close", async () => {
    const betaRepo = {
      id: REPO_ID,
      label: "Beta Service",
      project_id: "beta-service",
      expected_schema_version: 28,
      native_writer: true,
      writable: true,
      source: "config",
      removable: false,
    };
    const deltaRepo = {
      id: REPO_B_ID,
      label: "Delta Openable",
      project_id: "delta-openable",
      expected_schema_version: 28,
      native_writer: true,
      writable: true,
      source: "web_ui",
      removable: true,
    };

    let phase: "initial" | "opening" | "closing" = "initial";
    let openCatalogCalls = 0;
    let closeCatalogCalls = 0;
    let resolveDelayedOpenCatalog: ((res: Response) => void) | null = null;
    let resolveDelayedCloseCatalog: ((res: Response) => void) | null = null;

    const makeCatalogPayload = (repos: Array<typeof betaRepo>) => ({
      api_version: "2.0",
      machine: { id: "local-box", kind: "local", label: "dev-box" },
      repositories: repos,
      workflow: { enabled: true, actor: "operator", reason: null },
      csrf_token: "tok-race",
    });

    const makeSnapshotPayload = (repo: typeof betaRepo, taskId: string, taskTitle: string) => ({
      api_version: "2.0",
      observed_at: "2026-12-09T07:40:00Z",
      machine: { id: "local-box", kind: "local", label: "dev-box" },
      repository: repo,
      snapshot: {
        payload: {
          prds: [{ ref: { prd_id: "default" }, title: `${repo.label} PRD`, status: "approved" }],
          features: [],
          tasks: [
            {
              ref: { prd_id: "default", task_id: taskId },
              unplanned: false,
              local_id: taskId,
              prd_ref: { prd_id: "default" },
              title: taskTitle,
              status: "ready",
              priority: "high",
              dependency_refs: [],
              acceptance_criteria: ["Clean race handling"],
            },
          ],
        },
      },
      task_revisions: { [`default:${taskId}`]: 1 },
      task_editability: {},
      workflow: { enabled: true, versions: {}, actions: {} },
    });

    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async (input, init) => {
      const url = String(input);
      const method = (init?.method ?? "GET").toUpperCase();

      if (url.endsWith("/api/v2/catalog")) {
        if (phase === "initial") {
          return jsonResponse(makeCatalogPayload([betaRepo]));
        }
        if (phase === "opening") {
          openCatalogCalls += 1;
          if (openCatalogCalls === 1) {
            return new Promise<Response>((resolve) => {
              resolveDelayedOpenCatalog = resolve;
            });
          }
          return jsonResponse(makeCatalogPayload([betaRepo, deltaRepo]));
        }
        closeCatalogCalls += 1;
        if (closeCatalogCalls === 1) {
          return new Promise<Response>((resolve) => {
            resolveDelayedCloseCatalog = resolve;
          });
        }
        return jsonResponse(makeCatalogPayload([betaRepo]));
      }

      if (url.includes("/api/v2/filesystem/browse")) {
        return jsonResponse({
          api_version: "2.0",
          current_path: "/workspaces",
          parent_path: "/",
          roots: [],
          entries: [],
        });
      }

      if (url.endsWith("/api/v2/repositories/open") && method === "POST") {
        phase = "opening";
        return jsonResponse({
          api_version: "2.0",
          action: "opened",
          repository: deltaRepo,
        });
      }

      if (url.endsWith(`/api/v2/repositories/${REPO_B_ID}/close`) && method === "POST") {
        phase = "closing";
        return jsonResponse({
          api_version: "2.0",
          closed: true,
          repository_id: REPO_B_ID,
        });
      }

      if (url.endsWith("/api/v2/inbox")) {
        return jsonResponse({
          api_version: "2.0",
          observed_at: "2026-12-09T07:40:00Z",
          summary: {
            repositories_total: phase === "opening" ? 2 : 1,
            repositories_ok: phase === "opening" ? 2 : 1,
            repositories_failed: 0,
            needs_review_count: 0,
            decision_count: 0,
          },
          tasks: [],
          decisions: [],
          repository_errors: [],
        });
      }

      if (url.includes(`/api/v2/repositories/${REPO_ID}/snapshot`)) {
        return jsonResponse(makeSnapshotPayload(betaRepo, "TB1", "Implement health check handler"));
      }
      if (url.includes(`/api/v2/repositories/${REPO_B_ID}/snapshot`)) {
        return jsonResponse(makeSnapshotPayload(deltaRepo, "TD1", "Implement delta sync handler"));
      }
      return jsonResponse({});
    });

    let capturedSource: ControlledEventSource | null = null;
    const client = new AnvilApiClient({ fetchImpl: fetchMock });
    render(
      <App
        client={client}
        createEventSource={() => {
          capturedSource = new ControlledEventSource();
          return capturedSource;
        }}
      />,
    );

    await waitFor(() => {
      expect(screen.getByText("Implement health check handler")).toBeTruthy();
    });

    // Open Delta Openable via modal while handleRepositoryOpened's getCatalog() stays delayed.
    fireEvent.click(screen.getByRole("button", { name: "Open repository directory" }));
    const pathInput = await screen.findByLabelText("Workspace path");
    fireEvent.change(pathInput, { target: { value: "/workspaces/delta-openable" } });
    fireEvent.click(screen.getByRole("button", { name: "Open Path" }));

    await waitFor(() => {
      expect(resolveDelayedOpenCatalog).not.toBeNull();
    });

    // Concurrent SSE catalogChanged arrives mid-open and its getCatalog() resolves FIRST.
    act(() => {
      capturedSource?.emitOpen();
      capturedSource?.emitFrontier({
        api_version: "2.0",
        observed_at: "2026-12-09T07:40:01Z",
        repositories: [
          { repository_id: REPO_ID, available: true, event_count: 1, frontier_sha256: "a".repeat(64) },
          { repository_id: REPO_B_ID, available: true, event_count: 1, frontier_sha256: "b".repeat(64) },
        ],
      });
    });

    // Even before the delayed open getCatalog() settles, SSE must prefer the pending opened repo.
    await waitFor(() => {
      const selector = screen.getByLabelText("Select repository") as HTMLSelectElement;
      expect(selector.value).toBe(REPO_B_ID);
      expect(screen.getByText("Implement delta sync handler")).toBeTruthy();
    });

    // Delayed getCatalog() from handleRepositoryOpened now settles with a stale seq;
    // Delta Openable must remain selected and the Opened banner must still appear.
    await act(async () => {
      resolveDelayedOpenCatalog?.(jsonResponse(makeCatalogPayload([betaRepo, deltaRepo])));
    });
    await waitFor(() => {
      const selector = screen.getByLabelText("Select repository") as HTMLSelectElement;
      expect(selector.value).toBe(REPO_B_ID);
      expect(screen.getByText('Opened workspace "Delta Openable".')).toBeTruthy();
      expect(screen.getByText("Implement delta sync handler")).toBeTruthy();
    });

    // Now trigger Close while handleCloseRepository's getCatalog() is delayed and SSE beats it.
    fireEvent.click(screen.getByRole("button", { name: "Close Delta Openable" }));
    await waitFor(() => {
      expect(resolveDelayedCloseCatalog).not.toBeNull();
    });

    act(() => {
      capturedSource?.emitFrontier({
        api_version: "2.0",
        observed_at: "2026-12-09T07:40:02Z",
        repositories: [
          { repository_id: REPO_ID, available: true, event_count: 1, frontier_sha256: "a".repeat(64) },
        ],
      });
    });

    await act(async () => {
      resolveDelayedCloseCatalog?.(jsonResponse(makeCatalogPayload([betaRepo])));
    });

    await waitFor(() => {
      const selector = screen.getByLabelText("Select repository") as HTMLSelectElement;
      expect(selector.value).toBe(REPO_ID);
      expect(screen.queryByRole("option", { name: "Delta Openable" })).toBeNull();
      expect(screen.getByText('Closed workspace "Delta Openable" (files kept on disk).')).toBeTruthy();
      expect(screen.getByText("Implement health check handler")).toBeTruthy();
    });
  });
});
