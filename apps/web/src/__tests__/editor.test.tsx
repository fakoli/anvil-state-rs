import { PrdEditor } from "../components/PrdEditor";
import { TaskEditor } from "../components/TaskEditor";
import type { PrdDocumentResponseV2, TaskInspectionResponseV2 } from "../api/schema.generated";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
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

async function pressSaveOnFirstRender(trigger: HTMLElement, fieldLabel: string, revision: string) {
  // A normal findBy* can yield until after passive effects install the shortcut.
  // The task list can display the new revision before the editor receives it.
  let firstRender: { value: string; dirty: boolean; shortcutPrevented: boolean } | undefined;
  const observer = new MutationObserver(() => {
    const field = screen.queryByLabelText<HTMLInputElement | HTMLTextAreaElement>(fieldLabel);
    if (!field || !screen.queryByText(revision, { selector: ".right-editor-header .rev-pill" })) return;
    observer.disconnect();
    firstRender = {
      value: field.value,
      dirty: Boolean(screen.queryByText("Unsaved draft")),
      shortcutPrevented: !fireEvent.keyDown(window, { key: "s", metaKey: true }),
    };
  });
  observer.observe(document.body, { childList: true, subtree: true, characterData: true });
  try {
    fireEvent.click(trigger);
    await waitFor(() => expect(firstRender).toBeDefined());
    return firstRender;
  } finally {
    observer.disconnect();
  }
}

describe("Task & PRD inline word processor, localStorage drafts, and CAS 409 recovery", () => {
  beforeEach(() => {
    window.localStorage.clear();
  });

  it("preserves unchanged mixed line endings in both Save and CAS retry bodies", () => {
    const fragment = "## Architecture & Technical Constraints\r\n### Tree\r\n```text\rapp/\r\n    api/\n```\r\n";
    const prd: PrdDocumentResponseV2 = {
      repository_id: REPO_ID, prd_id: "default", title: "Spec", status: "draft", revision: 1,
      content_available: true, is_default: true, counts_by_kind: {}, decisions: [],
      markdown: "# Old\r\n" + fragment, source_digest: "a".repeat(64),
    };
    const onSavePrd = vi.fn();
    const onRegisterCasHandlers = vi.fn();
    render(
      <PrdEditor
        repositoryId={REPO_ID}
        prd={prd}
        workflowEnabled
        saving={false}
        onSavePrd={onSavePrd}
        onRequestPrdAction={vi.fn()}
        onRegisterCasHandlers={onRegisterCasHandlers}
      />,
    );

    const textarea = screen.getByLabelText("PRD markdown document") as HTMLTextAreaElement;
    fireEvent.change(textarea, { target: { value: textarea.value.replace("Old", "New\nSummary") } });
    fireEvent.change(textarea, { target: { value: textarea.value + "End" } });
    fireEvent.click(screen.getByRole("button", { name: "Save New Version (v2)" }));
    const expectedMarkdown = "# New\r\nSummary\r\n" + fragment + "End";
    expect(onSavePrd.mock.calls[0]?.[0].markdown).toBe(expectedMarkdown);

    const latest = { ...prd, revision: 2, markdown: "A\nB\rC\nD", source_digest: "b".repeat(64) };
    const handlers = onRegisterCasHandlers.mock.calls.at(-1)?.[0];
    act(() => handlers.adoptServer(latest));
    for (const [edit, expected] of [
      ["A\nB\n\nC\nD", "A\nB\r\r\nC\nD"],
      ["A\nB\nC\nD", "A\nB\rC\nD"],
      ["A\nB\n\nD", "A\nB\r\r\nD"],
    ] as const) {
      onSavePrd.mockClear();
      fireEvent.change(textarea, { target: { value: edit } });
      expect(textarea.value).toBe(edit);
      fireEvent.click(screen.getByRole("button", { name: "Save New Version (v2)" }));
      expect(onSavePrd.mock.calls[0]?.[0].markdown).toBe(expected);
    }
  });

  it("inspects the saved PRD, keeps fragments literal and hides old context during edits", () => {
    const fragment = "### Schema\n```html\n<script>example()</script>\n```\n";
    const markdown = "# Spec\n## Architecture & Technical Constraints\n" + fragment;
    const prd: PrdDocumentResponseV2 = {
      repository_id: REPO_ID, prd_id: "default", title: "Spec", status: "draft", revision: 3,
      content_available: true, is_default: true, counts_by_kind: {}, decisions: [],
      markdown, source_digest: "a".repeat(64), content_digest: "a".repeat(64),
      rich_context: {
        sections: [{
          kind: "architecture",
          heading: "Architecture & Technical Constraints",
          blocks: [{
            markdown: fragment, required: true, requirement_ids: ["R002"],
            asset_references: [
              "docs/mock%20up.svg", "https://example.test/ui#mock",
              "javascript:alert(1)", "//example.test", "%2e%2e/private", "https://name@example.test",
            ],
          }],
        }],
      },
      readiness: {
        lean: [], standard: [],
        rich: [{
          category: "rollout", challenge_question: "How will operators roll back?",
          id: "BR-ROLL", severity: "warning", location: "Rollout", line: 7,
          message: "Describe rollback.",
        }],
      },
    };
    const onSavePrd = vi.fn();
    const props = {
      repositoryId: REPO_ID, workflowEnabled: true, saving: false, onSavePrd,
      onRequestPrdAction: vi.fn(), onRegisterCasHandlers: vi.fn(),
    };
    const { container, rerender } = render(<PrdEditor {...props} prd={prd} />);
    const summary = screen.getByText("Architecture & Technical Constraints");
    fireEvent.click(summary);
    expect(container.querySelector("details code")?.textContent).toBe(fragment);
    expect(container.querySelector("script, img, iframe")).toBeNull();
    expect(screen.getByText(/Required.*R002/)).toBeTruthy();
    expect(screen.getAllByRole("link").map((link) => link.getAttribute("href"))).toEqual([
      "https://example.test/ui#mock",
    ]);
    expect(screen.getByText("docs/mock%20up.svg").closest("a")).toBeNull();
    expect(screen.getAllByText(/Invalid reference/)).toHaveLength(4);
    const profile = screen.getByRole("combobox", { name: "Readiness profile" });
    expect((profile as HTMLSelectElement).value).toBe("standard");
    fireEvent.change(profile, { target: { value: "rich" } });
    expect(screen.getByText(/Describe rollback/)).toBeTruthy();
    expect(screen.getByText(/How will operators roll back/)).toBeTruthy();

    expect(screen.queryByRole("button", { name: "Mark Reviewed" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Approve PRD" }));
    expect(props.onRequestPrdAction).toHaveBeenCalledWith({
      action: "approve", expected_revision: 3, expected_status: "draft",
    });
    const draft = markdown + "Another line.\n";
    fireEvent.change(screen.getByLabelText("PRD markdown document"), { target: { value: draft } });
    expect(screen.queryByRole("button", { name: "Approve PRD" })).toBeNull();
    expect(screen.queryByText(/Describe rollback/)).toBeNull();
    expect(container.querySelector("details")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Save New Version (v4)" }));
    expect(onSavePrd.mock.calls[0]?.[0]).toEqual({
      expected_revision: 3, expected_source_digest: prd.source_digest, markdown: draft,
    });
    fireEvent.click(screen.getByRole("button", { name: "Discard Draft" }));
    rerender(<PrdEditor {...props} prd={{ ...prd, content_digest: "b".repeat(64) }} />);
    expect(container.querySelector("details")).toBeNull();
    rerender(<PrdEditor {...props} prd={{
      ...prd, content_available: false, markdown: null, parse_warnings: ["Fix reference on line 5."],
    }} />);
    expect(screen.getByText("Fix reference on line 5.")).toBeTruthy();
    expect(container.querySelector("details")).toBeNull();
    expect(screen.queryByLabelText("Readiness profile")).toBeNull();
  });

  async function openTaskEditor() {
    let taskRevision = 1;
    let taskTitle = "Initial task title";
    let taskDesc = "Initial description";
    let updatedAt = "2026-12-07T15:00:00Z";
    const savedBodies: Array<Record<string, unknown>> = [];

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
          workflow: { enabled: true, actor: "operator", reason: null },
          csrf_token: "csrf-editor",
        });
      }
      if (url.endsWith("/api/v2/filesystem/browse")) {
        return jsonResponse({ current_path: "/workspaces", entries: [], roots: [] });
      }
      if (url.endsWith("/api/v2/inbox")) {
        return jsonResponse({
          api_version: "2.0",
          observed_at: updatedAt,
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
          observed_at: updatedAt,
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
                  title: taskTitle,
                  status: "ready",
                  priority: "high",
                  dependency_refs: [],
                  acceptance_criteria: ["One"],
                },
              ],
            },
          },
          task_revisions: { "default:T001": taskRevision },
          task_editability: { "default:T001": { editable: true, reason: null } },
          workflow: { enabled: true, versions: { "default:T001": "a".repeat(64) }, actions: {} },
        });
      }
      if (url.endsWith(`/tasks/default/T001/inspection`)) {
        return jsonResponse({
          api_version: "2.0",
          repository_id: REPO_ID,
          prd_id: "default",
          task_id: "T001",
          stored_task_id: "T001",
          revision: taskRevision,
          editable: true,
          task: {
            unplanned: false,
            id: "T001",
            title: taskTitle,
            status: "ready",
            priority: "high",
            description: taskDesc,
            acceptance_criteria: ["One"],
            verification: { commands: ["npm test"] },
            likely_files: ["src/App.tsx"],
            updated_at: updatedAt,
          },
          actions: [],
          execution: { run: false },
          evidence: null,
          attempt_view: {},
          evidence_preflight: {},
          reviews: [],
          git_diff: { available: false, files_changed_count: 0 },
        });
      }
      if (url.endsWith(`/tasks/default/T001/revise`)) {
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        savedBodies.push(body);
        if (body.expected_revision !== taskRevision || body.expected_updated_at !== updatedAt) {
          return jsonResponse(
            {
              ok: false,
              error: {
                code: "revision_conflict",
                message: "Task changed since your last read.",
              },
            },
            409,
          );
        }
        taskRevision += 1;
        taskTitle = String(body.title ?? taskTitle);
        taskDesc = String(body.description ?? taskDesc);
        updatedAt = "2026-12-07T15:01:00Z";
        return jsonResponse({
          api_version: "2.0",
          repository_id: REPO_ID,
          prd_id: "default",
          task_id: "T001",
          stored_task_id: "T001",
          revision: taskRevision,
          editable: true,
          task: {
            unplanned: false,
            id: "T001",
            title: taskTitle,
            status: "ready",
            priority: "high",
            description: taskDesc,
            acceptance_criteria: body.acceptance_criteria ?? ["One"],
            verification: { commands: body.verification_commands ?? ["npm test"] },
            likely_files: body.likely_files ?? ["src/App.tsx"],
            updated_at: updatedAt,
          },
          actions: [],
          execution: { run: false },
          evidence: null,
          attempt_view: {},
          evidence_preflight: {},
          reviews: [],
          git_diff: { available: false, files_changed_count: 0 },
        });
      }
      return jsonResponse({});
    });

    const client = new AnvilApiClient({ fetchImpl: fetchMock });
    const firstRender = render(<App client={client} createEventSource={passiveSource} />);

    fireEvent.click(await screen.findByRole("button", { name: /T001/ }));
    const titleInput = (await screen.findByLabelText("Title")) as HTMLInputElement;
    expect(titleInput.value).toBe("Initial task title");
    return {
      client, firstRender, savedBodies, titleInput,
      updateServer(state: { revision: number; title: string; desc?: string }) {
        taskRevision = state.revision;
        taskTitle = state.title;
        taskDesc = state.desc ?? taskDesc;
        updatedAt = "2026-12-07T15:02:00Z";
      },
    };
  }

  it("does not submit old task content when a clean editor refreshes", async () => {
    const { updateServer, savedBodies } = await openTaskEditor();
    updateServer({ revision: 2, title: "External title" });
    const firstRender = await pressSaveOnFirstRender(
      screen.getByRole("button", { name: "Refresh workbench" }), "Title", "v2",
    );
    expect(savedBodies).toHaveLength(0);
    expect(firstRender).toEqual({ value: "External title", dirty: false, shortcutPrevented: true });
  });

  it("keeps a task draft pinned to its original revision when the server refreshes", async () => {
    const { titleInput, updateServer, savedBodies } = await openTaskEditor();
    fireEvent.change(titleInput, { target: { value: "Local title" } });
    updateServer({ revision: 2, title: "External title" });
    const firstRender = await pressSaveOnFirstRender(
      screen.getByRole("button", { name: "Refresh workbench" }), "Title", "v2",
    );
    expect(firstRender).toEqual({ value: "Local title", dirty: true, shortcutPrevented: true });
    expect(savedBodies).toHaveLength(1);
    expect(savedBodies[0]).toMatchObject({ title: "Local title", expected_revision: 1 });
    expect(await screen.findByRole("dialog", { name: /Version Conflict/i })).toBeTruthy();
    expect(titleInput.value).toBe("Local title");
  });

  it("ignores editor and palette shortcuts behind the workspace browser", async () => {
    const { titleInput, savedBodies } = await openTaskEditor();
    fireEvent.change(titleInput, { target: { value: "Local title" } });
    fireEvent.click(screen.getByRole("button", { name: "Open repository directory" }));
    expect(screen.getByRole("dialog", { name: "Open Workspace Directory" })).toBeTruthy();
    expect(fireEvent.keyDown(window, { key: "s", ctrlKey: true })).toBe(true);
    expect(fireEvent.keyDown(window, { key: "k", metaKey: true })).toBe(true);
    expect(savedBodies).toHaveLength(0);
    expect(screen.getByText("Unsaved draft")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Close workspace browser" }));
    fireEvent.keyDown(window, { key: "s", ctrlKey: true });
    expect(await screen.findByText("v2", { selector: ".right-editor-header .rev-pill" })).toBeTruthy();
    expect(savedBodies).toHaveLength(1);
  });

  it("persists dirty task draft across reload, commits Cmd+S CAS v1->v2, and recovers from 409 conflict", async () => {
    const { client, firstRender, savedBodies, titleInput, updateServer } = await openTaskEditor();

    // Edit title -> stored in localStorage automatically
    fireEvent.change(titleInput, { target: { value: "Edited local title" } });
    expect(window.localStorage.getItem(`anvil:draft:task:${REPO_ID}:default:T001`)).toContain(
      "Edited local title",
    );

    // Unmount and remount ("reload") -> local draft is restored cleanly
    firstRender.unmount();
    render(<App client={client} createEventSource={passiveSource} />);
    const restored = await pressSaveOnFirstRender(
      await screen.findByRole("button", { name: /T001/ }), "Title", "v1",
    );
    expect(restored).toEqual({ value: "Edited local title", dirty: true, shortcutPrevented: true });

    // Cmd+S saves v1 -> v2 and clears the draft
    await waitFor(() => {
      expect(screen.getByText("v2")).toBeTruthy();
      expect(screen.queryByText("Unsaved draft")).toBeNull();
    });
    expect(savedBodies).toHaveLength(1);
    expect(savedBodies[0]?.expected_revision).toBe(1);
    expect(savedBodies[0]?.title).toBe("Edited local title");

    // Edit again and hit a 409 conflict on save -> local draft preserved + compare modal
    fireEvent.change(screen.getByLabelText("Title"), {
      target: { value: "Winning local title" },
    });
    updateServer({
      revision: 3,
      title: "Concurrent server title",
      desc: "Concurrent server desc",
    });
    fireEvent.keyDown(window, { key: "s", ctrlKey: true });

    await waitFor(() => {
      expect(screen.getByRole("dialog", { name: /Version Conflict/i })).toBeTruthy();
      expect(screen.getByText(/revision_conflict/)).toBeTruthy();
    });

    // Reload server v3, compare, and Save Over as v4
    fireEvent.click(screen.getByRole("button", { name: "Reload Latest Server Version" }));
    await waitFor(() => {
      expect(screen.getByText("Latest Server Version (v3)")).toBeTruthy();
      expect(screen.getByText(/Concurrent server title/)).toBeTruthy();
    });
    fireEvent.click(screen.getByRole("button", { name: "Save Over as v4" }));
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).toBeNull();
      expect(screen.getByText("v4")).toBeTruthy();
      expect((screen.getByLabelText("Title") as HTMLInputElement).value).toBe(
        "Winning local title",
      );
    });
    expect(savedBodies[2]?.expected_revision).toBe(3);

    // Trigger a same-revision 409 conflict (e.g. status/updated_at changed while revision stayed v4)
    fireEvent.change(screen.getByLabelText("Title"), {
      target: { value: "Draft against stale status" },
    });
    updateServer({
      revision: 4,
      title: "Server v4 title",
      desc: "Server v4 updated desc",
    });
    fireEvent.keyDown(window, { key: "s", metaKey: true });

    await waitFor(() => {
      expect(screen.getByRole("dialog", { name: /Version Conflict/i })).toBeTruthy();
    });
    fireEvent.click(screen.getByRole("button", { name: "Reload Latest Server Version" }));
    await waitFor(() => {
      expect(screen.getByText("Latest Server Version (v4)")).toBeTruthy();
      expect(screen.getByRole("button", { name: "Discard Draft & Use Server" })).toBeTruthy();
    });
    fireEvent.click(screen.getByRole("button", { name: "Discard Draft & Use Server" }));
    await waitFor(() => {
      expect(screen.queryByRole("dialog")).toBeNull();
      expect((screen.getByLabelText("Title") as HTMLInputElement).value).toBe("Server v4 title");
    });
  });

  it("renders safe PRD markdown preview and resolves PRD decisions via Preview -> Confirm", async () => {
    let prdMarkdown = "# Spec\n\n[Click](javascript:alert(1)) <script>evil()</script>\n";
    let prdRevision = 2;
    let decisionsRemaining = [
      {
        id: "D001",
        kind: "needs_decision",
        location: "Architecture",
        context_paragraph: "Choose persistence layer.",
        text: "Use SQLite WAL?",
        suggested_resolution_field: "resolution",
      },
    ];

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
          csrf_token: "csrf-prd",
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
            decision_count: decisionsRemaining.length,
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
              prds: [{ ref: { prd_id: "default" }, title: "Main Spec", status: "draft" }],
              features: [],
              tasks: [],
            },
          },
          task_revisions: {},
          task_editability: {},
          workflow: { enabled: true, versions: {}, actions: {} },
        });
      }
      if (url.endsWith(`/prds/default`)) {
        return jsonResponse({
          api_version: "2.0",
          repository_id: REPO_ID,
          prd_id: "default",
          title: "Main Spec",
          status: "draft",
          revision: prdRevision,
          is_default: true,
          content_available: true,
          source_digest: "d".repeat(64),
          decisions: decisionsRemaining,
          counts_by_kind: {},
          markdown: prdMarkdown,
        });
      }
      if (url.endsWith(`/prds/default/actions/preview`)) {
        return jsonResponse({
          preview_id: "p".repeat(43),
          title: "Resolve decision D001",
          details: ["Decision: D001", "Resolution: Yes, use SQLite WAL"],
          requires_confirmation: true,
          requires_reason: false,
          resolutions: [],
        });
      }
      if (url.endsWith(`/prds/default/actions/confirm`)) {
        prdRevision += 1;
        prdMarkdown = "# Spec\nResolved.";
        decisionsRemaining = [];
        return jsonResponse({
          api_version: "2.0",
          repository_id: REPO_ID,
          prd_id: "default",
          title: "Main Spec",
          status: "draft",
          revision: prdRevision,
          is_default: true,
          content_available: true,
          source_digest: "e".repeat(64),
          decisions: [],
          counts_by_kind: {},
          markdown: prdMarkdown,
        });
      }
      return jsonResponse({});
    });

    const client = new AnvilApiClient({ fetchImpl: fetchMock });
    render(<App client={client} createEventSource={passiveSource} />);

    fireEvent.click(await screen.findByRole("button", { name: "Edit PRD" }));
    await screen.findByLabelText("PRD markdown document");

    // Verify Markdown preview blocks javascript: URI and escapes script tags
    fireEvent.click(screen.getByRole("tab", { name: "Preview" }));
    expect(document.querySelector('a[href^="javascript:"]')).toBeNull();
    expect(document.querySelector("script")).toBeNull();
    expect(screen.getByText(/<script>evil\(\)<\/script>/)).toBeTruthy();

    // Resolve decision via Preview -> Confirm
    fireEvent.change(screen.getByLabelText("Resolution for D001"), {
      target: { value: "Yes, use SQLite WAL" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Resolve" }));

    await waitFor(() => {
      expect(screen.getByRole("dialog")).toBeTruthy();
      expect(screen.getByText("Resolve decision D001")).toBeTruthy();
    });
    fireEvent.click(screen.getByRole("button", { name: "Confirm" }));

    await waitFor(() => {
      expect(screen.queryByRole("dialog")).toBeNull();
      expect(screen.getByText("All PRD decisions are resolved.")).toBeTruthy();
      expect(screen.getByText("v3")).toBeTruthy();
    });
  });

  async function openPrdEditor() {
    let prdRevision = 1;
    let prdMarkdown = "# Spec\nInitial body.\n";
    const reviseBodies: Array<Record<string, unknown>> = [];

    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const method = (init?.method ?? "GET").toUpperCase();
      if (url.endsWith("/api/v2/catalog")) {
        return jsonResponse({
          api_version: "2.0",
          observed_at: "2026-12-09T07:00:00Z",
          machine: { id: "m1", label: "M1" },
          csrf_token: "csrf-prd-canonical",
          workflow: { enabled: true, actor: "e2e-operator" },
          repositories: [
            {
              id: REPO_ID,
              label: "Alpha",
              project_id: "alpha",
              expected_schema_version: 2,
              writable: true,
              native_writer: true,
            },
          ],
        });
      }
      if (url.endsWith("/api/v2/inbox")) {
        return jsonResponse({
          api_version: "2.0",
          observed_at: "2026-12-09T07:00:00Z",
          tasks: [],
          decisions: [],
          repository_errors: [],
          summary: {
            repositories_total: 1,
            repositories_ok: 1,
            repositories_failed: 0,
            needs_review_count: 0,
            decision_count: 0,
          },
        });
      }
      if (url.endsWith(`/api/v2/repositories/${REPO_ID}/snapshot`)) {
        return jsonResponse({
          api_version: "2.0",
          observed_at: "2026-12-09T07:00:00Z",
          machine: { id: "local", kind: "local", label: "dev" },
          repository: {
            id: REPO_ID,
            label: "Alpha",
            project_id: "alpha",
            expected_schema_version: 2,
            native_writer: true,
            writable: true,
          },
          snapshot: {
            payload: {
              prds: [{ ref: { prd_id: "default" }, title: "Alpha Spec", status: "approved" }],
              features: [],
              tasks: [],
            },
          },
          task_revisions: {},
          task_editability: {},
          workflow: { enabled: true, versions: {}, actions: {} },
        });
      }
      if (
        (url.endsWith(`/api/v2/repositories/${REPO_ID}/prds/default`) ||
          url.endsWith(`/api/v2/repositories/${REPO_ID}/prds/PRD-default`)) &&
        method === "GET"
      ) {
        return jsonResponse({
          api_version: "2.0",
          repository_id: REPO_ID,
          prd_id: "PRD-default",
          is_default: true,
          counts_by_kind: {},
          title: "Alpha Spec",
          status: "approved",
          revision: prdRevision,
          source_digest: `sha256:rev-${prdRevision}`,
          content_available: true,
          markdown: prdMarkdown,
          decisions: [],
        });
      }
      if (
        (url.endsWith(`/api/v2/repositories/${REPO_ID}/prds/PRD-default/revise`) ||
          url.endsWith(`/api/v2/repositories/${REPO_ID}/prds/default/revise`)) &&
        method === "POST"
      ) {
        const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
        reviseBodies.push(body);
        if (body.expected_revision !== prdRevision) {
          return jsonResponse(
            { ok: false, error: { code: "revision_conflict", message: "PRD has changed." } },
            409,
          );
        }
        prdRevision += 1;
        prdMarkdown = String(body.markdown ?? prdMarkdown);
        return jsonResponse({
          api_version: "2.0",
          repository_id: REPO_ID,
          prd_id: "PRD-default",
          is_default: true,
          counts_by_kind: {},
          title: "Alpha Spec",
          status: "draft",
          revision: prdRevision,
          source_digest: `sha256:rev-${prdRevision}`,
          content_available: true,
          markdown: prdMarkdown,
          decisions: [],
        });
      }
      return jsonResponse({});
    });

    const client = new AnvilApiClient({ fetchImpl: fetchMock });
    const firstRender = render(<App client={client} createEventSource={passiveSource} />);

    fireEvent.click(await screen.findByRole("button", { name: "Edit PRD" }));
    const textarea = await screen.findByLabelText<HTMLTextAreaElement>("PRD markdown document");
    return {
      client, firstRender, reviseBodies, textarea,
      updateServer(markdown: string) {
        prdRevision += 1;
        prdMarkdown = markdown;
      },
    };
  }

  it("does not submit old PRD content when a clean editor refreshes", async () => {
    const { updateServer, reviseBodies } = await openPrdEditor();
    const markdown = "# Spec\nExternal edit.\n";
    updateServer(markdown);
    const firstRender = await pressSaveOnFirstRender(
      screen.getByRole("button", { name: "Refresh workbench" }), "PRD markdown document", "v2",
    );
    expect(reviseBodies).toHaveLength(0);
    expect(firstRender).toEqual({ value: markdown, dirty: false, shortcutPrevented: true });
  });

  it("keeps a PRD draft pinned to its original revision when the server refreshes", async () => {
    const { textarea, updateServer, reviseBodies } = await openPrdEditor();
    const markdown = "# Spec\nLocal edit.\n";
    fireEvent.change(textarea, { target: { value: markdown } });
    updateServer("# Spec\nExternal edit.\n");
    const firstRender = await pressSaveOnFirstRender(
      screen.getByRole("button", { name: "Refresh workbench" }), "PRD markdown document", "v2",
    );
    expect(firstRender).toEqual({ value: markdown, dirty: true, shortcutPrevented: true });
    expect(reviseBodies).toEqual([
      { markdown, expected_revision: 1, expected_source_digest: "sha256:rev-1" },
    ]);
    expect(await screen.findByRole("dialog", { name: /Version Conflict/i })).toBeTruthy();
    expect(textarea.value).toBe(markdown);
  });

  it("saves PRD revisions by button and Cmd+S on reload with canonical PRD-default id for slug default", async () => {
    const { client, firstRender, reviseBodies, textarea } = await openPrdEditor();
    fireEvent.change(textarea, { target: { value: "# Spec\nUpdated body.\n" } });
    fireEvent.click(screen.getByRole("button", { name: "Save New Version (v2)" }));

    await waitFor(() => {
      expect(screen.getByText("v2")).toBeTruthy();
      expect(screen.getByRole("button", { name: "Save New Version (v3)" })).toBeTruthy();
    });
    expect(reviseBodies).toHaveLength(1);
    expect(reviseBodies[0]?.expected_revision).toBe(1);

    const draft = "# Spec\nRestored draft.\n";
    fireEvent.change(screen.getByLabelText("PRD markdown document"), { target: { value: draft } });
    firstRender.unmount();
    render(<App client={client} createEventSource={passiveSource} />);
    const restored = await pressSaveOnFirstRender(
      await screen.findByRole("button", { name: "Edit PRD" }), "PRD markdown document", "v2",
    );
    expect(restored).toEqual({ value: draft, dirty: true, shortcutPrevented: true });
    await waitFor(() => {
      expect(screen.getByText("v3")).toBeTruthy();
      expect(screen.queryByText("Unsaved draft")).toBeNull();
    });
    expect(reviseBodies).toHaveLength(2);
    expect(reviseBodies[1]).toEqual({
      expected_revision: 2,
      expected_source_digest: "sha256:rev-2",
      markdown: draft,
    });
  });

  it("T102: retains original base identity across restart, blocks unbound legacy drafts, and discards only selected draft", () => {
    const onSavePrd = vi.fn();
    const shaV1 = "1".repeat(64);
    const shaV2 = "2".repeat(64);
    const prdV1: PrdDocumentResponseV2 = {
      repository_id: REPO_ID,
      prd_id: "PRD-default",
      title: "Spec",
      status: "draft",
      revision: 1,
      content_available: true,
      is_default: true,
      counts_by_kind: {},
      decisions: [],
      markdown: "# Spec\nBase v1.\n",
      source_digest: shaV1,
      content_digest: shaV1,
    };
    const prdV2: PrdDocumentResponseV2 = {
      ...prdV1,
      revision: 2,
      markdown: "# Spec\nCompeting v2.\n",
      source_digest: shaV2,
      content_digest: shaV2,
    };

    // Seed an unrelated draft for another PRD to ensure discard removes only the selected draft.
    const otherKey = `anvil:draft:prd:${REPO_ID}:PRD-other`;
    window.localStorage.setItem(
      otherKey,
      JSON.stringify({ baseRevision: 1, baseDigest: shaV1, updatedAt: "", value: "# Other\n" }),
    );

    const { unmount } = render(
      <PrdEditor
        repositoryId={REPO_ID}
        prd={prdV1}
        workflowEnabled
        saving={false}
        onSavePrd={onSavePrd}
        onRequestPrdAction={vi.fn()}
        onRegisterCasHandlers={vi.fn()}
      />,
    );
    const localDraft = "# Spec\nMy unsaved draft.\n";
    fireEvent.change(screen.getByLabelText("PRD markdown document"), {
      target: { value: localDraft },
    });
    unmount();

    // Restart editor against competing server v2: original draft + base v1 are retained, zero auto-submits.
    const restarted = render(
      <PrdEditor
        repositoryId={REPO_ID}
        prd={prdV2}
        workflowEnabled
        saving={false}
        onSavePrd={onSavePrd}
        onRequestPrdAction={vi.fn()}
        onRegisterCasHandlers={vi.fn()}
      />,
    );
    expect((screen.getByLabelText("PRD markdown document") as HTMLTextAreaElement).value).toBe(
      localDraft,
    );
    const compareRegion = screen.getByRole("region", {
      name: "PRD draft comparison and reconciliation",
    });
    expect(compareRegion.textContent).toContain("My unsaved draft.");
    expect(compareRegion.textContent).toContain("Competing v2.");
    expect(onSavePrd).not.toHaveBeenCalled();
    restarted.unmount();

    // Legacy/base-less draft: remains editable for comparison, Save New Version is disabled,
    // and discarding removes only this PRD's record.
    window.localStorage.setItem(
      `anvil:draft:prd:${REPO_ID}:PRD-default`,
      JSON.stringify({ updatedAt: "", value: "# Legacy\nUnbound draft.\n" }),
    );
    render(
      <PrdEditor
        repositoryId={REPO_ID}
        prd={prdV2}
        workflowEnabled
        saving={false}
        onSavePrd={onSavePrd}
        onRequestPrdAction={vi.fn()}
        onRegisterCasHandlers={vi.fn()}
      />,
    );
    expect((screen.getByLabelText("PRD markdown document") as HTMLTextAreaElement).value).toBe(
      "# Legacy\nUnbound draft.\n",
    );
    expect(
      (screen.getByRole("button", { name: "Save New Version (v3)" }) as HTMLButtonElement).disabled,
    ).toBe(true);
    fireEvent.keyDown(window, { key: "s", metaKey: true });
    expect(onSavePrd).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "Discard Draft" }));
    expect(window.localStorage.getItem(`anvil:draft:prd:${REPO_ID}:PRD-default`)).toBeNull();
    expect(window.localStorage.getItem(otherKey)).not.toBeNull();
  });

  it("T103 & T010: requires explicit reconciliation, blocks rebinding without verified copy, and preserves text on intervening 409", async () => {
    const { textarea, updateServer, reviseBodies } = await openPrdEditor();
    const localEdit = "# Spec\nLocal edit before conflict.\n";
    fireEvent.change(textarea, { target: { value: localEdit } });

    // Competing writer commits v2.
    updateServer("# Spec\nWinner v2.\n");
    fireEvent.click(screen.getByRole("button", { name: "Refresh workbench" }));

    // Editor displays both versions, retains draft, and sends zero automatic submissions.
    expect(
      await screen.findByRole("region", { name: "PRD draft comparison and reconciliation" }),
    ).toBeTruthy();
    expect(textarea.value).toBe(localEdit);
    expect(screen.getByText(/Winner v2\./)).toBeTruthy();
    expect(reviseBodies).toHaveLength(0);

    // Explicit Reconcile binds to v2 without auto-submitting.
    fireEvent.click(screen.getByRole("button", { name: "Reconcile to v2" }));
    expect(reviseBodies).toHaveLength(0);
    expect(screen.queryByRole("region", { name: "PRD draft comparison and reconciliation" })).toBeNull();

    // User merges text, then a SECOND writer commits v3 before Save New Version.
    const reconciled = "# Spec\nMerged v2 + local edit.\n";
    fireEvent.change(textarea, { target: { value: reconciled } });
    updateServer("# Spec\nIntervening v3.\n");

    fireEvent.click(screen.getByRole("button", { name: "Save New Version (v3)" }));
    expect(await screen.findByRole("dialog", { name: /Version Conflict/i })).toBeTruthy();
    expect(reviseBodies).toEqual([
      {
        expected_revision: 2,
        expected_source_digest: "sha256:rev-2",
        markdown: reconciled,
      },
    ]);
    // Reconciled text is preserved!
    expect(textarea.value).toBe(reconciled);

    // Modal Reload -> Reconcile to v3 binds without auto-saving; Save New Version is a separate action.
    fireEvent.click(screen.getByRole("button", { name: "Reload Latest Server Version" }));
    fireEvent.click(await screen.findByRole("button", { name: "Reconcile to v3" }));
    expect(reviseBodies).toHaveLength(1);
    fireEvent.click(screen.getByRole("button", { name: "Save New Version (v4)" }));
    await waitFor(() => {
      expect(reviseBodies).toHaveLength(2);
      expect(screen.getByText("v4")).toBeTruthy();
    });
    expect(reviseBodies[1]).toEqual({
      expected_revision: 3,
      expected_source_digest: "sha256:rev-3",
      markdown: reconciled,
    });
  });

  it("T103 & T010: missing verified copy prevents rebinding and hides unverified rich context", () => {
    const onSavePrd = vi.fn();
    const shaV1 = "1".repeat(64);
    const shaV2 = "2".repeat(64);
    window.localStorage.setItem(
      `anvil:draft:prd:${REPO_ID}:PRD-default`,
      JSON.stringify({
        baseRevision: 1,
        baseDigest: shaV1,
        updatedAt: "",
        value: "# Spec\nLocal draft.\n",
      }),
    );

    const unavailablePrd: PrdDocumentResponseV2 = {
      repository_id: REPO_ID,
      prd_id: "PRD-default",
      title: "Spec",
      status: "draft",
      revision: 2,
      content_available: false,
      is_default: true,
      counts_by_kind: {},
      decisions: [],
      markdown: null,
      source_digest: shaV1,
      content_digest: shaV2,
      parse_warnings: [
        "Verified PRD source is unavailable and the local editable file differs from the stored revision.",
      ],
    };

    render(
      <PrdEditor
        repositoryId={REPO_ID}
        prd={unavailablePrd}
        workflowEnabled
        saving={false}
        onSavePrd={onSavePrd}
        onRequestPrdAction={vi.fn()}
        onRegisterCasHandlers={vi.fn()}
      />,
    );

    expect(
      screen.getByText(/Verified submitted Markdown is unavailable for v2/),
    ).toBeTruthy();
    expect(
      (screen.getByRole("button", { name: "Reconcile to v2" }) as HTMLButtonElement).disabled,
    ).toBe(true);
    expect(screen.queryByLabelText("Saved PRD details")).toBeNull();
  });

  it("F1: TaskEditor rejects missing-base drafts fail-closed instead of adopting server revision", () => {
    window.localStorage.setItem(
      `anvil:draft:task:${REPO_ID}:PRD-default:T001`,
      JSON.stringify({
        baseRevision: null,
        updatedAt: "",
        value: {
          title: "Unbound rogue task title",
          priority: "high",
          description: "Should never be restored",
          acceptanceCriteriaText: "",
          verificationCommandsText: "",
          likelyFilesText: "",
          revisionNote: "",
        },
      }),
    );

    const inspection = {
      api_version: "2.0",
      repository_id: REPO_ID,
      prd_id: "PRD-default",
      task_id: "T001",
      stored_task_id: "T001",
      revision: 4,
      editable: true,
      actions: [],
      attempt_view: { current: null, history: null },
      evidence_preflight: { ok: true, missing: [], warnings: [] },
      execution: {
        supported: false,
        available_harnesses: [],
        active_runs: [],
        recent_runs: [],
      },
      git_diff: null,
      task: {
        title: "Canonical server title",
        priority: "medium",
        status: "ready",
        description: "Server description",
        acceptance_criteria: [],
        verification: { commands: [] },
        likely_files: [],
        unplanned: false,
      },
    } as unknown as TaskInspectionResponseV2;

    const onSaveRevision = vi.fn();
    render(
      <TaskEditor
        repositoryId={REPO_ID}
        inspection={inspection}
        workflowEnabled
        saving={false}
        onSaveRevision={onSaveRevision}
        onRequestAction={vi.fn()}
        onRegisterCasHandlers={vi.fn()}
      />,
    );

    const titleInput = screen.getByLabelText<HTMLInputElement>("Title");
    expect(titleInput.value).toBe("Canonical server title");
    expect(screen.queryByText("Unsaved draft")).toBeNull();
    fireEvent.keyDown(window, { key: "s", metaKey: true });
    expect(onSaveRevision).not.toHaveBeenCalled();
  });

  it("t006: displays revision effects, unused text, and uncovered criteria before Approve PRD without adding a coverage gate", () => {
    const digest = "c".repeat(64);
    const prd: PrdDocumentResponseV2 = {
      repository_id: REPO_ID,
      prd_id: "PRD-plan",
      title: "Plan Fidelity",
      status: "draft",
      revision: 2,
      is_default: false,
      content_available: true,
      source_digest: digest,
      content_digest: digest,
      markdown: "# Project: Plan Fidelity\n",
      decisions: [],
      counts_by_kind: {},
      revision_preview: {
        status: "available",
        approved_revision: 1,
        diff: {
          added: [
            {
              task_id: "T004",
              title: "Add coverage panel",
              acceptance_criteria: ["Displays uncovered criteria"],
            },
          ],
          changed: [
            {
              task_id: "T002",
              title: "Update claimed parser task",
              status: "claimed",
              changes: [
                {
                  field: "acceptance_criteria",
                  old: "Old criterion",
                  new: "New criterion",
                },
              ],
            },
          ],
          removed: [
            {
              task_id: "T003",
              title: "Retire obsolete task",
              status: "ready",
            },
          ],
        },
      },
      parse_notices: [
        {
          section: "tasks",
          line: 19,
          message: "Unused prose paragraph under Tasks",
        },
      ],
      coverage: {
        total_criteria: 3,
        covered_criteria: 2,
        uncovered_criteria: 1,
        has_any_coverage_marks: true,
        tasks: [
          {
            task_id: "T001",
            total_criteria: 3,
            covered_indices: [1, 2],
            uncovered: [
              {
                index: 3,
                text: "Third criterion remains uncovered for review.",
              },
            ],
            has_coverage_marks: true,
          },
        ],
      },
      verification_warnings: [
        {
          line: 27,
          task_id: "T001",
          kind: "missing_test_file",
          command: "python3 tests/missing_test.py",
          cause: "test file `tests/missing_test.py` does not exist and is not listed in any task's likely files",
        },
      ],
    };

    const onRequestPrdAction = vi.fn();
    render(
      <PrdEditor
        repositoryId={REPO_ID}
        prd={prd}
        workflowEnabled
        saving={false}
        onSavePrd={vi.fn()}
        onRequestPrdAction={onRequestPrdAction}
        onRegisterCasHandlers={vi.fn()}
      />,
    );

    const addedTask = screen.getByText(/\+ T004/);
    const changedTask = screen.getByText(/~ T002/);
    const removedTask = screen.getByText(/- T003/);
    const unusedNotice = screen.getByText("Unused prose paragraph under Tasks");
    const uncoveredItem = screen.getByText(/\[criterion 3\] Third criterion remains uncovered for review\./);
    const checkWarning = screen.getByText(/tests\/missing_test\.py/);
    const approveBtn = screen.getByRole("button", { name: "Approve PRD" });

    expect(screen.getByText("claimed")).toBeTruthy();
    expect(screen.getByText("ready")).toBeTruthy();
    expect(screen.getByText(/Old criterion → New criterion/)).toBeTruthy();

    // Every revision effect, unused-text notice, uncovered criterion, and check warning
    // MUST appear before the Approve PRD button in DOM order.
    for (const el of [addedTask, changedTask, removedTask, unusedNotice, uncoveredItem, checkWarning]) {
      expect(el.compareDocumentPosition(approveBtn) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    }

    // Coverage is advisory only (D001): Approve PRD remains enabled and fires cleanly.
    expect((approveBtn as HTMLButtonElement).disabled).toBe(false);
    fireEvent.click(approveBtn);
    expect(onRequestPrdAction).toHaveBeenCalledWith({
      action: "approve",
      expected_revision: 2,
      expected_status: "draft",
    });
  });

  it("t006: never displays a missing or unavailable revision preview as an unchanged plan, and distinguishes verified empty diff", () => {
    const digest = "d".repeat(64);
    const basePrd: PrdDocumentResponseV2 = {
      repository_id: REPO_ID,
      prd_id: "PRD-plan",
      title: "Plan Fidelity",
      status: "draft",
      revision: 2,
      is_default: false,
      content_available: true,
      source_digest: digest,
      content_digest: digest,
      markdown: "# Project: Plan Fidelity\n",
      decisions: [],
      counts_by_kind: {},
    };

    const props = {
      repositoryId: REPO_ID,
      workflowEnabled: true,
      saving: false,
      onSavePrd: vi.fn(),
      onRequestPrdAction: vi.fn(),
      onRegisterCasHandlers: vi.fn(),
    };

    // 1. Missing revision_preview field -> explicit unavailable warning, never "no task changes".
    const { rerender } = render(<PrdEditor {...props} prd={basePrd} />);
    expect(screen.getByText("Revision preview unavailable")).toBeTruthy();
    expect(screen.queryByText(/no task changes/i)).toBeNull();

    // 2. Explicit status: "unavailable" -> shows reason, never "no task changes".
    rerender(
      <PrdEditor
        {...props}
        prd={{
          ...basePrd,
          revision_preview: {
            status: "unavailable",
            approved_revision: 1,
            unavailable_reason: "Verified approved PRD snapshot is unavailable for comparison.",
          },
        }}
      />,
    );
    expect(screen.getByText("Revision preview unavailable")).toBeTruthy();
    expect(
      screen.getByText("Verified approved PRD snapshot is unavailable for comparison."),
    ).toBeTruthy();
    expect(screen.queryByText(/no task changes/i)).toBeNull();

    // 2b. Unrecognized runtime status string -> fails closed to unavailable, never "no task changes".
    rerender(
      <PrdEditor
        {...props}
        prd={{
          ...basePrd,
          revision_preview: {
            status: "unknown_future_status" as "unavailable",
            approved_revision: 1,
          },
        }}
      />,
    );
    expect(screen.getByText("Revision preview unavailable")).toBeTruthy();
    expect(screen.queryByText(/no task changes/i)).toBeNull();

    // 3. Verified empty diff -> clearly distinguished from unavailable.
    rerender(
      <PrdEditor
        {...props}
        prd={{
          ...basePrd,
          revision_preview: {
            status: "available",
            approved_revision: 1,
            diff: { added: [], changed: [], removed: [] },
          },
          coverage: {
            total_criteria: 3,
            covered_criteria: 0,
            uncovered_criteria: 3,
            has_any_coverage_marks: false,
            tasks: [],
            summary_line: "3 acceptance criteria across 1 task have no (covers ...) marks.",
          },
        }}
      />,
    );
    expect(screen.queryByText("Revision preview unavailable")).toBeNull();
    expect(
      screen.getByText("Verified comparison against approved v1: no task changes."),
    ).toBeTruthy();
    expect(
      screen.getByText("3 acceptance criteria across 1 task have no (covers ...) marks."),
    ).toBeTruthy();
  });

  it("t006_prd_editor_renders_delivery_state_requirement_checks_and_closing_findings", () => {
    render(
      <PrdEditor
        repositoryId={REPO_ID}
        workflowEnabled={true}
        saving={false}
        onSavePrd={vi.fn()}
        onRequestPrdAction={vi.fn()}
        onRegisterCasHandlers={vi.fn()}
        prd={{
          api_version: "2.0",
          repository_id: REPO_ID,
          prd_id: "PRD-default",
          title: "Delivery Status PRD",
          status: "approved",
          revision: 2,
          is_default: true,
          content_available: true,
          source_digest: "b".repeat(64),
          content_digest: "b".repeat(64),
          markdown: "# Delivery Status PRD\n",
          decisions: [],
          counts_by_kind: {},
          delivery: {
            state: "open_findings",
            summary_label: "open findings, 1 requirement not shown, 1 unconfirmed finding",
            review_id: "CR-202",
            approved_revision: 2,
            integrated_commit: "a".repeat(40),
            counts: {
              confirmed_open_findings: 1,
              unconfirmed_findings: 1,
              awaiting_owner_findings: 1,
              resolved_findings: 0,
              left_by_owner_findings: 0,
              requirements_shown: 1,
              requirements_not_shown: 1,
              requirements_reported_not_met: 0,
              requirements_broken: 1,
            },
            requirements: [
              {
                requirement_id: "R001",
                status: "broken",
                test_command: "cargo test --locked r001_regression",
                reason: "Concurrent write lost",
              },
              {
                requirement_id: "R002",
                status: "not_shown",
                test_command: null,
                reason: "No counted test",
              },
            ],
            findings: [
              {
                review_id: "CR-202",
                finding_id: "F001",
                title: "Concurrent write lost",
                user_impact: "Second save overwrites first.",
                test_command: "cargo test --locked r001_regression",
                status: "awaiting_owner",
                broken_requirement_id: "R001",
                high_impact: true,
                unconfirmed_reason: null,
                test_commit_ref: null,
                linked_task_id: "T9001",
                disputed_reason: "Fixture outdated",
                test_runs: [
                  {
                    phase: "confirmation",
                    run_number: 1,
                    commit_sha: "a".repeat(40),
                    command: "cargo test --locked r001_regression",
                    passed: false,
                    exit_code: 101,
                    test_count: 1,
                    output_extract: "test r001_regression ... FAILED",
                    recorded_at: "2026-12-16T00:00:00Z",
                  },
                ],
                owner_decision: null,
                recorded_at: "2026-12-16T00:00:00Z",
              },
              {
                review_id: "CR-202",
                finding_id: "F002",
                title: "Flaky timing observation",
                user_impact: "Failed once on slow machine.",
                test_command: "cargo test --locked flaky_case",
                status: "unconfirmed",
                broken_requirement_id: null,
                high_impact: false,
                unconfirmed_reason: "failed only once",
                test_commit_ref: null,
                linked_task_id: null,
                disputed_reason: null,
                test_runs: [],
                owner_decision: null,
                recorded_at: "2026-12-16T00:01:00Z",
              },
            ],
          },
        }}
      />,
    );

    expect(screen.getByRole("region", { name: "PRD Delivery Status" })).toBeTruthy();
    expect(
      screen.getByText("open findings, 1 requirement not shown, 1 unconfirmed finding"),
    ).toBeTruthy();
    expect(screen.getByText("Requirement Checks (2)")).toBeTruthy();
    expect(screen.getByText("Closing Findings (2)")).toBeTruthy();
    expect(screen.getByText("Breaks R001")).toBeTruthy();
    expect(screen.getByText("Task T9001")).toBeTruthy();
    expect(screen.getByText(/Unconfirmed: failed only once/)).toBeTruthy();
    expect(screen.getByText(/test r001_regression ... FAILED/)).toBeTruthy();
  });
});
