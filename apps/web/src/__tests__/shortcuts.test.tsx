import { fireEvent, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { renderWorkbench } from "./renderWorkbench";
import {
  jsonResponse,
  makeCatalog,
  makeInspection,
  makeSnapshot,
  makeTask,
} from "./fixtures";

describe("Keyboard shortcuts (j/k navigation and Cmd+K command palette)", () => {
  it("steps tasks with j/k except inside inputs, and jumps via Cmd+K command palette", async () => {
    renderWorkbench({
      catalog: () => makeCatalog({ csrf_token: "csrf-keys" }),
      snapshot: () => makeSnapshot({
        prds: [{ ref: { prd_id: "default" }, title: "Main", status: "approved" }],
        tasks: [
          makeTask("T001", "Alpha task"),
          makeTask("T002", "Beta target task", { priority: "medium" }),
        ],
      }, { task_revisions: { "default:T001": 1, "default:T002": 1 } }),
      request(url) {
        if (url.endsWith(`/tasks/default/T001/inspection`)) {
          return jsonResponse(makeInspection({
            task: {
              unplanned: false,
              id: "T001",
              title: "Alpha task",
              status: "ready",
              priority: "high",
              description: "First detail",
              updated_at: "2026-12-07T15:00:00Z",
            },
          }));
        }
        if (url.endsWith(`/tasks/default/T002/inspection`)) {
          return jsonResponse(makeInspection({
            task_id: "T002",
            task: {
              unplanned: false,
              id: "T002",
              title: "Beta target task",
              status: "ready",
              priority: "medium",
              description: "Second detail",
              updated_at: "2026-12-07T15:00:00Z",
            },
          }));
        }
      },
    });

    await screen.findByText("Alpha task");

    // Press j from document -> selects T001; press j again -> steps to T002
    fireEvent.keyDown(window, { key: "j" });
    await waitFor(() => {
      expect((screen.getByLabelText("Title") as HTMLInputElement).value).toBe("Alpha task");
    });

    fireEvent.keyDown(window, { key: "j" });
    await waitFor(() => {
      expect((screen.getByLabelText("Title") as HTMLInputElement).value).toBe("Beta target task");
    });

    // Pressing k while focused inside Title input must NOT change selection back to T001
    const titleInput = screen.getByLabelText("Title") as HTMLInputElement;
    titleInput.focus();
    fireEvent.keyDown(titleInput, { key: "k" });
    expect((screen.getByLabelText("Title") as HTMLInputElement).value).toBe("Beta target task");

    // Blur back to document body and press k -> steps back to T001
    titleInput.blur();
    fireEvent.keyDown(document.body, { key: "k" });
    await waitFor(() => {
      expect((screen.getByLabelText("Title") as HTMLInputElement).value).toBe("Alpha task");
    });

    // Open Cmd+K command palette and jump to Beta target task
    fireEvent.keyDown(window, { key: "k", metaKey: true });
    const searchBox = await screen.findByLabelText("Search commands, PRDs, and tasks");
    fireEvent.change(searchBox, { target: { value: "Beta target" } });
    fireEvent.keyDown(searchBox, { key: "Enter" });
    await waitFor(() => {
      expect((screen.getByLabelText("Title") as HTMLInputElement).value).toBe("Beta target task");
    });
  });
});
