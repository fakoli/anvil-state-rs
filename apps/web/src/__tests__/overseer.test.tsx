import { act, fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { renderWorkbench } from "./renderWorkbench";
import {
  REPO_ID,
  jsonResponse,
  makeCatalog,
  makeInbox,
  makeInspection,
  makePrd,
  makeSnapshot,
  makeTask,
  pendingRequest,
} from "./fixtures";

describe("Overseer controls", () => {
  it.each(["task", "rail", "palette"])("ignores a late plan preview after navigation via %s", async (path) => {
    const plan = pendingRequest<Response>();
    const { fetchMock } = renderWorkbench({
      snapshot: () => makeSnapshot({
        prds: [{ ref: { prd_id: "default" }, title: "Main PRD", status: "approved" }],
        tasks: [makeTask("T001", "Ready task")],
      }),
      request(url) {
        if (url.endsWith("/plan/preview")) return plan.promise;
        if (url.endsWith("/tasks/default/T001/inspection")) {
          return jsonResponse(makeInspection({
            task: { id: "T001", unplanned: false, title: "Ready task", status: "ready" },
          }));
        }
      },
    });
    fireEvent.click(await screen.findByRole("button", { name: "Plan" }));
    expect(fetchMock.mock.calls.some(([input]) => String(input).endsWith("/plan/preview"))).toBe(true);
    if (path === "task") {
      fireEvent.click(screen.getByRole("button", { name: /T001/ }));
      await screen.findByLabelText("Title");
    } else {
      if (path === "palette") {
        fireEvent.keyDown(window, { key: "k", ctrlKey: true });
        fireEvent.click(screen.getByRole("option", { name: /Open Event Frontier/ }));
      } else {
        fireEvent.click(screen.getByRole("button", { name: "Event Frontier" }));
      }
      expect(screen.getByRole("region", { name: "Event Frontier" })).toBeTruthy();
    }
    await act(async () => plan.resolve(jsonResponse({
      preview_id: "p".repeat(43),
      title: "Late plan",
      details: ["PRD: default"],
      requires_confirmation: true,
      requires_reason: false,
      resolutions: [],
    })));
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("plans without scoring or task promotion and creates a named PRD", async () => {
    const capturedPrdCreate: Array<Record<string, unknown>> = [];
    const campaign = makePrd({
      api_version: "2.0",
      prd_id: "campaign-alpha",
      title: "Campaign Alpha",
      is_default: false,
      markdown: "# Project: Campaign Alpha\n",
    });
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
      makeTask("T001", "Blocked task", { status: "blocked", acceptance_criteria: ["Clean UI"] }),
      makeTask("T002", "Ready task", { priority: "medium", acceptance_criteria: ["Passes"] }),
    ];

    renderWorkbench({
      catalog: () => makeCatalog({
        machine: { id: "local", kind: "local", label: "dev-box" },
        csrf_token: "csrf-overseer-1",
      }),
      inbox: () => makeInbox({ observed_at: "2026-12-07T16:00:00Z" }),
      snapshot: () => makeSnapshot({ prds, tasks }, {
        observed_at: "2026-12-07T16:00:00Z",
        machine: { id: "local", kind: "local", label: "dev-box" },
        task_revisions: { "default:T001": 1, "default:T002": 1 },
      }),
      request(url, init) {
        const bodyText = init?.body ? String(init.body) : "{}";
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
          return jsonResponse(campaign);
        }
        if (url.endsWith(`/repositories/${REPO_ID}/prds/campaign-alpha`)) {
          return jsonResponse(campaign);
        }
      },
    });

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
    const create = within(createPrdDialog);
    const id = create.getByLabelText("PRD ID");
    const close = create.getByRole("button", { name: "Close create PRD dialog" });
    const preview = create.getByRole("button", { name: "Preview Create PRD" });
    expect(document.activeElement).toBe(id);
    close.focus();
    fireEvent.keyDown(window, { key: "Tab", shiftKey: true });
    expect(document.activeElement).toBe(preview);
    fireEvent.keyDown(window, { key: "Tab" });
    expect(document.activeElement).toBe(close);

    fireEvent.change(id, { target: { value: "campaign-alpha" } });
    fireEvent.change(create.getByLabelText("Title"), { target: { value: "Campaign Alpha" } });
    fireEvent.click(preview);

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
