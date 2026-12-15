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

  it("gap_new_18: displays PRDs in topological dependency order, marks next eligible, and names unmet prerequisites", async () => {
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
              build_order: ["PRD-zeta", "PRD-mid", "PRD-alpha"],
              eligible_prds: ["PRD-zeta"],
              prds: [
                {
                  id: "PRD-zeta",
                  ref: { prd_id: "zeta" },
                  title: "Zeta Base",
                  status: "approved",
                  prerequisites: [],
                  unmet_prerequisites: [],
                  eligible: true,
                },
                {
                  id: "PRD-mid",
                  ref: { prd_id: "mid" },
                  title: "Mid Layer",
                  status: "draft",
                  prerequisites: ["PRD-zeta"],
                  unmet_prerequisites: [
                    { prd_id: "PRD-zeta", missing: false, open_task_count: 1, total_task_count: 1 },
                  ],
                  eligible: false,
                },
                {
                  id: "PRD-alpha",
                  ref: { prd_id: "alpha" },
                  title: "Alpha Top",
                  status: "draft",
                  prerequisites: ["PRD-mid"],
                  unmet_prerequisites: [
                    { prd_id: "PRD-mid", missing: false, open_task_count: 0, total_task_count: 0 },
                  ],
                  eligible: false,
                },
              ],
              features: [],
              tasks: [],
            },
          },
          task_revisions: {},
          task_editability: {},
          workflow: { enabled: true, actions: {}, versions: {}, closures: {}, review_blockers: {} },
        });
      }
      return jsonResponse({});
    });

    const client = new AnvilApiClient({ fetchImpl: fetchMock });
    render(<App client={client} createEventSource={passiveSource} />);

    const selector = (await screen.findByLabelText("Active PRD")) as HTMLSelectElement;
    await waitFor(() => {
      expect(selector.options.length).toBe(3);
    });
    const optionValues = Array.from(selector.options).map((o) => o.value);
    expect(optionValues).toEqual(["zeta", "mid", "alpha"]);
    expect(selector.options[0]?.textContent).toContain("next eligible");
    expect(selector.options[1]?.textContent).toContain("waiting on PRD-zeta (1 open)");
    expect(selector.options[2]?.textContent).toContain("waiting on PRD-mid (unplanned)");

    // Active PRD defaults to first in topological order (`zeta`) -> marked next eligible.
    expect(screen.getByTestId("prd-eligible-badge").textContent).toContain("next eligible");

    // Switching to `mid` displays unmet prerequisite `PRD-zeta (1 open)`.
    fireEvent.change(selector, { target: { value: "mid" } });
    expect(screen.getByTestId("prd-unmet-prerequisites").textContent).toContain(
      "waiting on PRD-zeta (1 open)",
    );

    // Switching to `alpha` displays unmet prerequisite `PRD-mid (unplanned)`.
    fireEvent.change(selector, { target: { value: "alpha" } });
    expect(screen.getByTestId("prd-unmet-prerequisites").textContent).toContain(
      "waiting on PRD-mid (unplanned)",
    );
  });

  it("gap_new_18_f3: labels completed upstream PRD as complete rather than next eligible", async () => {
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
              build_order: ["PRD-zeta", "PRD-mid"],
              eligible_prds: ["PRD-zeta", "PRD-mid"],
              prds: [
                {
                  id: "PRD-zeta",
                  ref: { prd_id: "zeta" },
                  title: "Zeta Base",
                  status: "approved",
                  prerequisites: [],
                  unmet_prerequisites: [],
                  eligible: true,
                },
                {
                  id: "PRD-mid",
                  ref: { prd_id: "mid" },
                  title: "Mid Layer",
                  status: "approved",
                  prerequisites: ["PRD-zeta"],
                  unmet_prerequisites: [],
                  eligible: true,
                },
              ],
              features: [],
              tasks: [
                {
                  id: "zeta:T001",
                  ref: { prd_id: "zeta", task_id: "T001" },
                  prd_ref: { prd_id: "zeta" },
                  unplanned: false,
                  local_id: "T001",
                  title: "Finish zeta",
                  status: "done",
                },
                {
                  id: "mid:T001",
                  ref: { prd_id: "mid", task_id: "T001" },
                  prd_ref: { prd_id: "mid" },
                  unplanned: false,
                  local_id: "T001",
                  title: "Build mid",
                  status: "ready",
                },
              ],
            },
          },
          task_revisions: {},
          task_editability: {},
          workflow: { enabled: true, actions: {}, versions: {}, closures: {}, review_blockers: {} },
        });
      }
      return jsonResponse({});
    });

    const client = new AnvilApiClient({ fetchImpl: fetchMock });
    render(<App client={client} createEventSource={passiveSource} />);

    const selector = (await screen.findByLabelText("Active PRD")) as HTMLSelectElement;
    await waitFor(() => {
      expect(selector.options.length).toBe(2);
    });
    expect(selector.options[0]?.textContent).toContain("complete");
    expect(selector.options[0]?.textContent).not.toContain("next eligible");
    expect(selector.options[1]?.textContent).toContain("next eligible");
    expect(screen.getByTestId("prd-complete-badge").textContent).toContain("complete");

    fireEvent.change(selector, { target: { value: "mid" } });
    expect(screen.getByTestId("prd-eligible-badge").textContent).toContain("next eligible");
  });

  it("gap_new_18_r2_f1: never labels accepted-task or revised-draft PRDs as complete", async () => {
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
              build_order: ["PRD-acc", "PRD-rev", "PRD-down"],
              eligible_prds: ["PRD-acc", "PRD-rev"],
              prds: [
                {
                  id: "PRD-acc",
                  ref: { prd_id: "acc" },
                  title: "Accepted Task PRD",
                  status: "approved",
                  prerequisites: [],
                  unmet_prerequisites: [],
                  eligible: true,
                },
                {
                  id: "PRD-rev",
                  ref: { prd_id: "rev" },
                  title: "Revised Draft PRD",
                  status: "draft",
                  prerequisites: [],
                  unmet_prerequisites: [],
                  eligible: true,
                },
                {
                  id: "PRD-down",
                  ref: { prd_id: "down" },
                  title: "Downstream PRD",
                  status: "draft",
                  prerequisites: ["PRD-acc", "PRD-rev"],
                  unmet_prerequisites: [
                    { prd_id: "PRD-acc", missing: false, open_task_count: 1, total_task_count: 1 },
                    { prd_id: "PRD-rev", missing: false, open_task_count: 0, total_task_count: 1 },
                  ],
                  eligible: false,
                },
              ],
              features: [],
              tasks: [
                {
                  id: "acc:T001",
                  ref: { prd_id: "acc", task_id: "T001" },
                  prd_ref: { prd_id: "acc" },
                  unplanned: false,
                  local_id: "T001",
                  title: "Accepted but not done",
                  status: "accepted",
                },
                {
                  id: "rev:T001",
                  ref: { prd_id: "rev", task_id: "T001" },
                  prd_ref: { prd_id: "rev" },
                  unplanned: false,
                  local_id: "T001",
                  title: "Old done task under revised draft",
                  status: "done",
                },
              ],
            },
          },
          task_revisions: {},
          task_editability: {},
          workflow: { enabled: true, actions: {}, versions: {}, closures: {}, review_blockers: {} },
        });
      }
      return jsonResponse({});
    });

    const client = new AnvilApiClient({ fetchImpl: fetchMock });
    render(<App client={client} createEventSource={passiveSource} />);

    const selector = (await screen.findByLabelText("Active PRD")) as HTMLSelectElement;
    await waitFor(() => {
      expect(selector.options.length).toBe(3);
    });
    // Neither `acc` (task status "accepted") nor `rev` (PRD status "draft") may be labeled complete.
    expect(selector.options[0]?.textContent).not.toContain("complete");
    expect(selector.options[0]?.textContent).toContain("next eligible");
    expect(screen.queryByTestId("prd-complete-badge")).toBeNull();
    expect(screen.getByTestId("prd-eligible-badge").textContent).toContain("next eligible");

    fireEvent.change(selector, { target: { value: "rev" } });
    expect(selector.options[1]?.textContent).not.toContain("complete");
    expect(screen.queryByTestId("prd-complete-badge")).toBeNull();
  });
});
