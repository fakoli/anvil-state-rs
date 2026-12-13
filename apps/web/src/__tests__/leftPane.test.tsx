import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { AnvilApiClient } from "../api/client";
import type { FrontierEventSourceLike } from "../api/useFrontierEvents";

const REPO_ID = "0123456789abcdef01234567";

function jsonResponse(payload: unknown): Response {
  return new Response(JSON.stringify(payload), {
    status: 200,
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

describe("LeftPane, PRD selector, and StagesView", () => {
  it("opens the workspace from a retired link, switches PRDs, filters tasks, and clears stale selection", async ({ onTestFinished }) => {
    const originalUrl = window.location.href;
    window.history.replaceState(null, "", "?lens=bundles#B001");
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
          csrf_token: "csrf-1",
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
      if (url.includes(`/api/v2/repositories/${REPO_ID}/snapshot`)) {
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
              prds: [
                { ref: { prd_id: "default" }, title: "Main Spec", status: "approved" },
                { ref: { prd_id: "ui" }, title: "UI Spec", status: "reviewed" },
                { ref: { prd_id: "small" }, title: "Small project", status: "approved" },
              ],
              features: [],
              tasks: [
                {
                  id: "PRD-small:T001",
                  ref: { prd_id: "small", task_id: "T001" },
                  unplanned: false,
                  local_id: "T001",
                  title: "Planned change",
                  status: "ready",
                },
                {
                  id: "small:T001",
                  ref: { prd_id: "anvil-small-list-1", task_id: "T001" },
                  unplanned: true,
                  local_id: "T001",
                  prd_ref: { prd_id: "anvil-small-list-1" },
                  title: "One-off change",
                  status: "ready",
                },
                {
                  ref: { prd_id: "default", task_id: "T001" },
                  unplanned: false,
                  local_id: "T001",
                  prd_ref: { prd_id: "default" },
                  title: "API v2 read projections",
                  status: "needs_review",
                  priority: "high",
                  dependency_refs: [],
                  acceptance_criteria: [],
                },
                {
                  ref: { prd_id: "default", task_id: "T002" },
                  unplanned: false,
                  local_id: "T002",
                  prd_ref: { prd_id: "default" },
                  title: "Archive cleanup",
                  status: "done",
                  priority: "low",
                  dependency_refs: [],
                  acceptance_criteria: [],
                },
                {
                  ref: { prd_id: "ui", task_id: "U001" },
                  unplanned: false,
                  local_id: "U001",
                  prd_ref: { prd_id: "ui" },
                  title: "UI left rail",
                  status: "ready",
                  priority: "high",
                  dependency_refs: [],
                  acceptance_criteria: [],
                },
              ],
            },
          },
          task_revisions: { "default:T001": 2, "default:T002": 1, "ui:U001": 1 },
          task_editability: {},
          workflow: { enabled: true, versions: {}, actions: {} },
        });
      }
      if (url.endsWith("/tasks/anvil-small-list-1/T001/inspection")) {
        return jsonResponse({
          repository_id: REPO_ID, prd_id: "anvil-small-list-1", task_id: "T001",
          stored_task_id: "small:T001", revision: 1, editable: true,
          task: { unplanned: true, id: "small:T001", title: "One-off change", status: "ready" },
          actions: [], execution: {}, evidence: null, attempt_view: {}, evidence_preflight: {},
          reviews: [], git_diff: { available: false, files_changed_count: 0 },
        });
      }
      if (url.includes(`/tasks/default/T001/inspection`)) {
        return jsonResponse({
          api_version: "2.0",
          repository_id: REPO_ID,
          prd_id: "default",
          task_id: "T001",
          stored_task_id: "T001",
          revision: 2,
          editable: true,
          task: { unplanned: false, id: "T001", title: "API v2 read projections", status: "needs_review", description: "Backend read endpoints" },
          actions: [],
          execution: {},
          evidence: null,
          attempt_view: {},
          evidence_preflight: {},
          reviews: [],
          git_diff: { available: false, files_changed_count: 0 },
        });
      }
      if (url.includes(`/prds/ui`)) {
        return jsonResponse({
          api_version: "2.0",
          repository_id: REPO_ID,
          prd_id: "ui",
          title: "UI Spec",
          status: "reviewed",
          revision: 3,
          is_default: false,
          content_available: true,
          decisions: [],
          counts_by_kind: {},
          markdown: "# UI Spec\nDetails here.",
        });
      }
      return jsonResponse({});
    });

    const client = new AnvilApiClient({ fetchImpl: fetchMock });
    render(<App client={client} createEventSource={passiveSource} />);

    await waitFor(() => {
      expect(screen.getByText("API v2 read projections")).toBeTruthy();
    });

    expect(screen.getByRole("button", { name: "Plan" })).toBeTruthy();
    // Done band is collapsed by default; expand it cleanly
    expect(screen.queryByText("Archive cleanup")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: /Done & Closed/i }));
    expect(screen.getByText("Archive cleanup")).toBeTruthy();

    // Filter tasks by text, then switch PRD -> filter resets cleanly
    const filter = screen.getByPlaceholderText("Filter tasks...") as HTMLInputElement;
    fireEvent.change(filter, { target: { value: "cleanup" } });
    expect(screen.queryByText("API v2 read projections")).toBeNull();
    expect(screen.getByText("Archive cleanup")).toBeTruthy();

    // Select T001 first by clearing filter
    fireEvent.change(filter, { target: { value: "" } });
    fireEvent.click(screen.getByRole("button", { name: /T001/ }));
    await waitFor(() => {
      expect(screen.getByText("Backend read endpoints")).toBeTruthy();
    });

    // Apply filter again before switching PRD -> query resets and stale inspection clears
    fireEvent.change(filter, { target: { value: "nomatch" } });
    fireEvent.change(screen.getByLabelText("Active PRD"), { target: { value: "ui" } });
    expect(filter.value).toBe("");
    expect(screen.queryByText("Backend read endpoints")).toBeNull();
    expect(screen.getByText("UI left rail")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Plan" })).toBeNull();

    // Open PRD editor preview
    fireEvent.click(screen.getByRole("button", { name: "Edit PRD" }));
    await waitFor(() => {
      expect(screen.getByText(/# UI Spec/)).toBeTruthy();
    });

    // A user PRD named small remains editable even when the built-in list has tasks.
    const selector = screen.getByLabelText("Active PRD");
    fireEvent.change(selector, { target: { value: "small" } });
    expect(screen.getByRole("button", { name: "Plan" })).toBeTruthy();
    expect(screen.queryByText("One-off change")).toBeNull();
    expect(screen.getByText("PRD-small:T001")).toBeTruthy();
    fireEvent.change(selector, { target: { value: "anvil-small-list-1" } });
    expect(screen.getByText("One-off change")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Edit PRD" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Plan" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Promote Ready" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Bundles" })).toBeNull();
    expect(screen.getByText("small:T001")).toBeTruthy();
    fireEvent.keyDown(window, { key: "k", metaKey: true });
    const search = await screen.findByLabelText("Search commands, PRDs, and tasks");
    fireEvent.change(search, { target: { value: "small:T001" } });
    expect(screen.getByText("PRD-small:T001 — Planned change")).toBeTruthy();
    expect(screen.getByText("small:T001 — One-off change")).toBeTruthy();
    expect(screen.queryByText(/anvil-small-list-1/)).toBeNull();
    fireEvent.click(screen.getByText("small:T001 — One-off change"));
    expect(await screen.findByText("Unplanned")).toBeTruthy();
    expect(screen.getAllByText("small:T001")).toHaveLength(2);
    const requests = fetchMock.mock.calls.map(([input]) => new URL(String(input), window.location.href));
    expect(requests.some(({ pathname }) => pathname.split("/").includes("bundles"))).toBe(false);
  });
});
