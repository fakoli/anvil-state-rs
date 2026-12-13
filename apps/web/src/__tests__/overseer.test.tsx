import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { AnvilApiClient } from "../api/client";
import type { FrontierEventSourceLike } from "../api/useFrontierEvents";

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

describe("Overseer controls", () => {
  it("plans without scoring or task promotion and creates a named PRD", async () => {
    const capturedPrdCreate: Array<Record<string, unknown>> = [];
    let prds = [{ ref: { prd_id: "default" }, title: "Main PRD", status: "approved" }];
    const tasks = [
      {
        ref: { prd_id: "anvil-small-list-1", task_id: "T001" },
        unplanned: true,
        local_id: "T001",
        prd_ref: { prd_id: "anvil-small-list-1" },
        title: "One-off change",
        status: "ready",
        priority: "medium",
        dependency_refs: [],
        acceptance_criteria: [],
      },
      {
        ref: { prd_id: "default", task_id: "T001" },
        unplanned: false,
        local_id: "T001",
        prd_ref: { prd_id: "default" },
        title: "Blocked task",
        status: "blocked",
        priority: "high",
        dependency_refs: [],
        acceptance_criteria: ["Clean UI"],
      },
      {
        ref: { prd_id: "default", task_id: "T002" },
        unplanned: false,
        local_id: "T002",
        prd_ref: { prd_id: "default" },
        title: "Ready task",
        status: "ready",
        priority: "medium",
        dependency_refs: [],
        acceptance_criteria: ["Passes"],
      },
    ];

    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async (input, init) => {
      const url = String(input);
      const bodyText = init?.body ? String(init.body) : "{}";

      if (url.endsWith("/api/v2/catalog")) {
        return jsonResponse({
          api_version: "2.0",
          machine: { id: "local", kind: "local", label: "dev-box" },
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
          csrf_token: "csrf-overseer-1",
        });
      }
      if (url.endsWith("/api/v2/inbox")) {
        return jsonResponse({
          api_version: "2.0",
          observed_at: "2026-12-07T16:00:00Z",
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
          observed_at: "2026-12-07T16:00:00Z",
          machine: { id: "local", kind: "local", label: "dev-box" },
          repository: {
            id: REPO_ID,
            label: "anvil",
            project_id: "anvil-ui-v2",
            expected_schema_version: 28,
            native_writer: true,
            writable: true,
          },
          snapshot: { payload: { prds, features: [], tasks } },
          task_revisions: { "default:T001": 1, "default:T002": 1 },
          task_editability: {},
          workflow: { enabled: true, versions: {}, actions: {} },
        });
      }
      if (url.endsWith(`/repositories/${REPO_ID}/plan/preview`)) {
        return jsonResponse({
          preview_id: "p".repeat(43),
          title: "Plan PRD default",
          details: ["PRD: default"],
          requires_confirmation: true,
          requires_reason: false,
          resolutions: [],
        });
      }
      if (url.endsWith(`/repositories/${REPO_ID}/plan/confirm`)) {
        return jsonResponse({
          ok: true,
          prd_id: "default",
          tasks: 2,
          created_tasks: ["T001", "T002"],
          features: 1,
          conflict_groups: 0,
        });
      }
      if (url.endsWith(`/repositories/${REPO_ID}/prds/create/preview`)) {
        capturedPrdCreate.push(JSON.parse(bodyText));
        return jsonResponse({
          preview_id: "n".repeat(43),
          title: "Create PRD campaign-alpha",
          details: ["PRD ID: campaign-alpha"],
          requires_confirmation: true,
          requires_reason: false,
          resolutions: [],
        });
      }
      if (url.endsWith(`/repositories/${REPO_ID}/prds/create/confirm`)) {
        prds = [...prds, { ref: { prd_id: "campaign-alpha" }, title: "Campaign Alpha", status: "draft" }];
        return jsonResponse({
          api_version: "2.0",
          repository_id: REPO_ID,
          prd_id: "campaign-alpha",
          title: "Campaign Alpha",
          status: "draft",
          revision: 1,
          is_default: false,
          content_available: true,
          markdown: "# Project: Campaign Alpha\n",
          counts_by_kind: {},
          decisions: [],
        });
      }
      if (url.endsWith(`/repositories/${REPO_ID}/prds/campaign-alpha`)) {
        return jsonResponse({
          api_version: "2.0",
          repository_id: REPO_ID,
          prd_id: "campaign-alpha",
          title: "Campaign Alpha",
          status: "draft",
          revision: 1,
          is_default: false,
          content_available: true,
          markdown: "# Project: Campaign Alpha\n",
          counts_by_kind: {},
          decisions: [],
        });
      }
      return jsonResponse({});
    });

    const client = new AnvilApiClient({ fetchImpl: fetchMock });
    render(
      <App
        client={client}
        createEventSource={passiveSource}
      />,
    );

    await screen.findByText("Ready task");
    expect(screen.getByText("Blocked task")).toBeTruthy();

    expect(screen.queryByRole("button", { name: /^Score( Details)?$/ })).toBeNull();
    expect(screen.queryByRole("button", { name: "Promote Ready" })).toBeNull();

    fireEvent.change(screen.getByLabelText("Active PRD"), { target: { value: "anvil-small-list-1" } });
    expect(screen.queryByRole("button", { name: /^Score( Details)?$/ })).toBeNull();
    fireEvent.change(screen.getByLabelText("Active PRD"), { target: { value: "default" } });

    // Plan the approved PRD.
    fireEvent.click(screen.getByRole("button", { name: "Plan" }));
    const planDialog = await screen.findByRole("dialog");
    expect(within(planDialog).getByText("Plan PRD default")).toBeTruthy();
    fireEvent.click(within(planDialog).getByRole("button", { name: "Confirm" }));
    await screen.findByText(/Planned 2 task\(s\) across 1 feature\(s\)/i);

    // Create Named PRD -> opens new PRD editor
    fireEvent.click(screen.getByRole("button", { name: "Create PRD" }));
    const createPrdDialog = await screen.findByRole("dialog", { name: "Create New PRD" });
    fireEvent.change(within(createPrdDialog).getByLabelText("PRD ID"), {
      target: { value: "campaign-alpha" },
    });
    fireEvent.change(within(createPrdDialog).getByLabelText("Title"), {
      target: { value: "Campaign Alpha" },
    });
    fireEvent.click(within(createPrdDialog).getByRole("button", { name: "Preview Create PRD" }));

    const confirmCreatePrd = await screen.findByRole("dialog");
    expect(within(confirmCreatePrd).getByText("Create PRD campaign-alpha")).toBeTruthy();
    fireEvent.click(within(confirmCreatePrd).getByRole("button", { name: "Confirm" }));

    await waitFor(() => {
      expect(screen.getByText("PRD: campaign-alpha")).toBeTruthy();
      expect(capturedPrdCreate[0]).toMatchObject({
        prd_id: "campaign-alpha",
        title: "Campaign Alpha",
      });
    });
  });
});
