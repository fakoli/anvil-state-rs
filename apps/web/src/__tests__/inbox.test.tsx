import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { AnvilApiClient, ApiV2ClientError } from "../api/client";
import type { FrontierEventSourceLike } from "../api/useFrontierEvents";
import { ReviewInbox } from "../components/ReviewInbox";

const REPO_A = "111111111111111111111111";
const REPO_B = "222222222222222222222222";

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

describe("ReviewInbox cross-repo navigation", () => {
  it.each([false, true])("opens the correct pending task from the inbox (unplanned=%s)", async (unplanned) => {
    const owner = unplanned ? "anvil-small-list-1" : "mobile";
    const storedId = unplanned ? "small:T010" : "mobile:T010";
    const key = `${owner}:T010`;
    const approve = { id: "approve", label: "Approve task", column: "closed", requires_reason: false };
    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith("/api/v2/catalog")) {
        return jsonResponse({
          api_version: "2.0",
          machine: { id: "local", kind: "local", label: "dev" },
          repositories: [
            {
              id: REPO_A,
              label: "repo-a",
              project_id: "proj-a",
              expected_schema_version: 28,
              native_writer: true,
              writable: true,
            },
            {
              id: REPO_B,
              label: "repo-b",
              project_id: "proj-b",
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
            repositories_total: 2,
            repositories_ok: 1,
            repositories_failed: 1,
            needs_review_count: 1,
            decision_count: 1,
          },
          tasks: [
            {
              repository_id: REPO_B,
              repository_label: "repo-b",
              project_id: "proj-b",
              prd_id: `PRD-${owner}`,
              task_id: "T010",
              stored_task_id: storedId,
              title: "Verify menu bar notification",
              priority: "high",
              revision: 3,
              updated_at: "2026-12-07T15:00:00Z",
              unplanned,
              has_evidence: true,
              actions: [],
            },
          ],
          decisions: [
            {
              repository_id: REPO_B,
              repository_label: "repo-b",
              project_id: "proj-b",
              prd_id: "PRD-mobile",
              decision_id: "D1",
              kind: "needs_decision",
              location: "Summary",
              text: "Pick packaging signed team",
              suggested_resolution_field: "resolution",
            },
          ],
          repository_errors: [
            {
              repository_id: "333333333333333333333333",
              repository_label: "offline-repo",
              code: "unavailable",
              message: "Path missing on disk",
            },
          ],
        });
      }
      if (url.includes(`/repositories/${REPO_A}/snapshot`)) {
        return jsonResponse({
          api_version: "2.0",
          observed_at: "2026-12-07T15:00:00Z",
          machine: { id: "local", kind: "local", label: "dev" },
          repository: {
            id: REPO_A,
            label: "repo-a",
            project_id: "proj-a",
            expected_schema_version: 28,
            native_writer: true,
            writable: true,
          },
          snapshot: {
            payload: {
              prds: [{ ref: { prd_id: "default" }, title: "Alpha", status: "approved" }],
              features: [],
              tasks: [],
            },
          },
          task_revisions: {},
          task_editability: {},
          workflow: { enabled: true, versions: {}, actions: {} },
        });
      }
      if (url.includes(`/repositories/${REPO_B}/snapshot`)) {
        return jsonResponse({
          api_version: "2.0",
          observed_at: "2026-12-07T15:00:00Z",
          machine: { id: "local", kind: "local", label: "dev" },
          repository: {
            id: REPO_B,
            label: "repo-b",
            project_id: "proj-b",
            expected_schema_version: 28,
            native_writer: true,
            writable: true,
          },
          snapshot: {
            payload: {
              prds: [
                { ref: { prd_id: "default" }, title: "Default", status: "approved" },
                { ref: { prd_id: "mobile" }, title: "Mobile App", status: "reviewed" },
              ],
              features: [],
              tasks: [
                {
                  id: storedId, ref: { prd_id: owner, task_id: "T010" },
                  unplanned,
                  local_id: "T010",
                  prd_ref: { prd_id: owner },
                  title: "Verify menu bar notification",
                  status: "needs_review",
                  priority: "high",
                  dependency_refs: [],
                  acceptance_criteria: [],
                },
              ],
            },
          },
          task_revisions: { [key]: 3 },
          task_editability: {},
          workflow: {
            enabled: true,
            versions: { [key]: "a".repeat(64) },
            actions: { [key]: [approve] },
          },
        });
      }
      if (url.endsWith(`/repositories/${REPO_B}/tasks/${owner}/T010/preview`)) {
        return jsonResponse({ preview_id: "p".repeat(43), title: `Approve ${storedId}`, details: [] });
      }
      if (url.includes(`/repositories/${REPO_B}/tasks/${owner}/T010/inspection`)) {
        return jsonResponse({
          api_version: "2.0",
          repository_id: REPO_B,
          prd_id: owner,
          task_id: "T010",
          stored_task_id: storedId,
          revision: 3,
          editable: false,
          editability_reason: "Pending human review",
          task: {
            unplanned,
            id: storedId,
            title: "Verify menu bar notification",
            status: "needs_review",
            description: "Delivered menu bar hook.",
          },
          actions: [approve],
          execution: {},
          evidence: null,
          attempt_view: {},
          evidence_preflight: {},
          reviews: [],
          git_diff: { available: true, files_changed_count: 2 },
        });
      }
      if (url.includes(`/repositories/${REPO_B}/prds/mobile`)) {
        return jsonResponse({
          api_version: "2.0",
          repository_id: REPO_B,
          prd_id: "mobile",
          title: "Mobile App",
          status: "reviewed",
          revision: 2,
          is_default: false,
          content_available: true,
          decisions: [],
          counts_by_kind: {},
          markdown: "# Mobile PRD\n[NEEDS DECISION]",
        });
      }
      return jsonResponse({});
    });

    const client = new AnvilApiClient({ fetchImpl: fetchMock });
    render(<App client={client} createEventSource={passiveSource} />);

    fireEvent.click(await screen.findByRole("button", { name: /Review Inbox/i }));
    await waitFor(() => {
      expect(screen.getByText(/offline-repo/)).toBeTruthy();
      expect(screen.getByText("Verify menu bar notification")).toBeTruthy();
      expect(screen.getByText("Pick packaging signed team")).toBeTruthy();
    });

    // Click pending task in repo-b -> switches repo, selects the matching board list, loads inspection
    fireEvent.click(screen.getByRole("button", { name: /Verify menu bar notification/ }));
    await waitFor(() => {
      expect(screen.getByText("Delivered menu bar hook.")).toBeTruthy();
      expect((screen.getByLabelText("Active PRD") as HTMLSelectElement).value).toBe(owner);
    });

    fireEvent.click(screen.getByRole("tab", { name: "Review & Evidence" }));
    fireEvent.click(screen.getByRole("button", { name: "Approve task" }));
    expect(await screen.findByText(`Approve ${storedId}`)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));

    // Jump via decision item -> opens PRD editor view directly
    fireEvent.click(screen.getByRole("button", { name: /Review Inbox/i }));
    fireEvent.click(await screen.findByRole("button", { name: /Pick packaging signed team/ }));
    await waitFor(() => {
      expect(screen.getByText(/# Mobile PRD/)).toBeTruthy();
    });
  });

  it("gap_chk_21_workbench_shows_open_notices_once_blocked_reasons_with_next_step_and_zero_notices_on_clean_task", () => {
    const onOpenTask = vi.fn();
    const { rerender } = render(
      <ReviewInbox
        inbox={{
          api_version: "2.0",
          observed_at: "2026-12-13T12:00:00Z",
          summary: {
            repositories_total: 1,
            repositories_ok: 1,
            repositories_failed: 0,
            needs_review_count: 1,
            blocked_count: 1,
            notice_count: 1,
            decision_count: 0,
          },
          notices: [
            {
              repository_id: REPO_A,
              repository_label: "repo-a",
              kind: "lasting_fault",
              code: "prd_unreadable",
              loss: "managed plan text is missing or unreadable",
              next_command: "anvil-rs prd parse --prd PRD-default --file prd.md",
              source: "cli:status",
              audience: null,
              count: 2,
              first_seen_at: "2026-12-13T11:50:00Z",
              last_seen_at: "2026-12-13T11:55:00Z",
            },
            {
              repository_id: REPO_A,
              repository_label: "repo-a",
              kind: "lasting_fault",
              code: "prd_unreadable",
              loss: "managed plan text is missing or unreadable",
              next_command: "anvil-rs prd parse --prd PRD-default --file prd.md",
              source: "cli:status",
              audience: null,
              count: 1,
              first_seen_at: "2026-12-13T11:56:00Z",
              last_seen_at: "2026-12-13T12:00:00Z",
            },
          ],
          tasks: [
            {
              repository_id: REPO_A,
              repository_label: "repo-a",
              project_id: "proj-a",
              prd_id: "PRD-default",
              task_id: "T001",
              stored_task_id: "T001",
              title: "Clean review task",
              priority: "medium",
              revision: 2,
              updated_at: "2026-12-13T12:00:00Z",
              unplanned: false,
              has_evidence: true,
              status: "needs_review",
              blocked_reason: null,
              next_command: null,
              actions: [],
            },
            {
              repository_id: REPO_A,
              repository_label: "repo-a",
              project_id: "proj-a",
              prd_id: "PRD-default",
              task_id: "T002",
              stored_task_id: "T002",
              title: "Blocked database migration",
              priority: "high",
              revision: 1,
              updated_at: "2026-12-13T12:00:00Z",
              unplanned: false,
              has_evidence: false,
              status: "blocked",
              blocked_reason: "Waiting on schema approval",
              next_command: "anvil-rs show T002",
              actions: [],
            },
          ],
          decisions: [],
          repository_errors: [],
        }}
        onRefresh={vi.fn()}
        onOpenTask={onOpenTask}
        onOpenDecision={vi.fn()}
      />,
    );

    // Deduplicated open notice cause appears once with combined occurrence count and next step.
    expect(screen.getAllByText(/repo-a \/ prd_unreadable/)).toHaveLength(1);
    expect(screen.getByText("x3")).toBeTruthy();
    expect(screen.getByText("managed plan text is missing or unreadable")).toBeTruthy();
    expect(screen.getByText("anvil-rs prd parse --prd PRD-default --file prd.md")).toBeTruthy();

    // Blocked task shows recorded reason and next step alongside the task.
    expect(screen.getByText("Blocked Tasks (1)")).toBeTruthy();
    expect(screen.getByText("Blocked database migration")).toBeTruthy();
    expect(screen.getByText("Blocked: Waiting on schema approval")).toBeTruthy();
    expect(screen.getByText("anvil-rs show T002")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: /Blocked database migration/ }));
    expect(onOpenTask).toHaveBeenCalledWith(REPO_A, "default", "T002");

    // Ordinary clean inbox reports zero open notices and zero blocked tasks.
    rerender(
      <ReviewInbox
        inbox={{
          api_version: "2.0",
          observed_at: "2026-12-13T12:05:00Z",
          summary: {
            repositories_total: 1,
            repositories_ok: 1,
            repositories_failed: 0,
            needs_review_count: 1,
            blocked_count: 0,
            notice_count: 0,
            decision_count: 0,
          },
          notices: [],
          tasks: [
            {
              repository_id: REPO_A,
              repository_label: "repo-a",
              project_id: "proj-a",
              prd_id: "PRD-default",
              task_id: "T001",
              stored_task_id: "T001",
              title: "Clean review task",
              priority: "medium",
              revision: 2,
              updated_at: "2026-12-13T12:05:00Z",
              unplanned: false,
              has_evidence: true,
              status: "needs_review",
              blocked_reason: null,
              next_command: null,
              actions: [],
            },
          ],
          decisions: [],
          repository_errors: [],
        }}
        onRefresh={vi.fn()}
        onOpenTask={vi.fn()}
        onOpenDecision={vi.fn()}
      />,
    );
    expect(screen.getByText("Zero open notices.")).toBeTruthy();
    expect(screen.queryByText(/Blocked Tasks/)).toBeNull();
  });

  it("rejects malformed inbox notices fail-closed at runtime", async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      jsonResponse({
        api_version: "2.0",
        observed_at: "2026-12-13T12:00:00Z",
        summary: {
          repositories_total: 1,
          repositories_ok: 1,
          repositories_failed: 0,
          needs_review_count: 0,
          decision_count: 0,
        },
        notices: [
          {
            repository_id: REPO_A,
            code: "prd_unreadable",
            // missing required fields: repository_label, kind, loss, next_command, source, count, timestamps
          },
        ],
        tasks: [],
        decisions: [],
        repository_errors: [],
      }),
    );
    const client = new AnvilApiClient({ fetchImpl: fetchMock });
    await expect(client.getInbox()).rejects.toThrow();
  });

  it("t111_t006_inbox_renders_blocked_last_failing_output_and_active_labelled_work_without_evidence_ready", () => {
    const onOpenTask = vi.fn();
    render(
      <ReviewInbox
        inbox={{
          api_version: "2.0",
          observed_at: "2026-12-14T00:00:00Z",
          summary: {
            repositories_total: 1,
            repositories_ok: 1,
            repositories_failed: 0,
            needs_review_count: 0,
            blocked_count: 1,
            labelled_count: 1,
            notice_count: 0,
            decision_count: 0,
          },
          notices: [],
          tasks: [
            {
              repository_id: REPO_A,
              repository_label: "repo-a",
              project_id: "proj-a",
              prd_id: "PRD-default",
              task_id: "T001",
              stored_task_id: "T001",
              title: "Blocked failing task",
              priority: "high",
              updated_at: "2026-12-14T00:00:00Z",
              revision: 1,
              has_evidence: false,
              unplanned: false,
              status: "blocked",
              inbox_kind: "blocked",
              blocked_reason: "Three consecutive check failures",
              last_failing_output: "cargo test (check failed): test_auth panicked",
              next_command: "anvil-rs show T001",
              labels: [],
              actions: [{ id: "resume", label: "Resume to ready", column: "ready", requires_reason: false }],
            },
            {
              repository_id: REPO_A,
              repository_label: "repo-a",
              project_id: "proj-a",
              prd_id: "PRD-default",
              task_id: "T002",
              stored_task_id: "T002",
              title: "Labelled completed task",
              priority: "medium",
              updated_at: "2026-12-14T00:00:01Z",
              revision: 1,
              has_evidence: true,
              unplanned: false,
              status: "done",
              inbox_kind: "labelled",
              blocked_reason: null,
              last_failing_output: null,
              next_command: null,
              labels: ["tests changed"],
              actions: [{ id: "dismiss_label", label: "Dismiss label", column: "active", requires_reason: false }],
            },
          ],
          decisions: [],
          repository_errors: [],
        }}
        onRefresh={vi.fn()}
        onOpenTask={onOpenTask}
        onOpenDecision={vi.fn()}
      />,
    );

    expect(screen.getByText("Blocked Tasks (1)")).toBeTruthy();
    expect(screen.getByText(/Three consecutive check failures/)).toBeTruthy();
    expect(screen.getByText(/test_auth panicked/)).toBeTruthy();
    expect(screen.getByText("Active Labelled Work (1)")).toBeTruthy();
    expect(screen.getByText("tests changed")).toBeTruthy();
    expect(screen.queryByText(/evidence ready/i)).toBeNull();
  });

  it("f001_renders_labelled_needs_review_task_consistently_with_last_failing_output", () => {
    render(
      <ReviewInbox
        inbox={{
          api_version: "2.0",
          observed_at: "2026-12-14T06:15:00Z",
          summary: {
            repositories_total: 1,
            repositories_ok: 1,
            repositories_failed: 0,
            needs_review_count: 1,
            blocked_count: 0,
            labelled_count: 1,
            notice_count: 0,
            decision_count: 0,
          },
          notices: [],
          tasks: [
            {
              repository_id: REPO_A,
              repository_label: "repo-a",
              project_id: "proj-a",
              prd_id: "PRD-default",
              task_id: "T003",
              stored_task_id: "T003",
              title: "Labelled needs-review task",
              priority: "high",
              updated_at: "2026-12-14T06:15:00Z",
              revision: 2,
              has_evidence: true,
              unplanned: false,
              status: "needs_review",
              inbox_kind: "labelled",
              blocked_reason: null,
              last_failing_output: "cargo test (check failed): test_review_gate failed",
              next_command: null,
              labels: ["tests changed"],
              actions: [
                { id: "dismiss_label", label: "Dismiss label", column: "active", requires_reason: false },
                { id: "accept_failure", label: "Accept failure", column: "closed", requires_reason: true },
              ],
            },
          ],
          decisions: [],
          repository_errors: [],
        }}
        onRefresh={vi.fn()}
        onOpenTask={vi.fn()}
        onOpenDecision={vi.fn()}
      />,
    );

    expect(screen.getByText("Needs Review (1)")).toBeTruthy();
    expect(screen.queryByText("Zero tasks pending review.")).toBeNull();
    expect(screen.getByText("Labelled needs-review task")).toBeTruthy();
    expect(screen.getByText("tests changed")).toBeTruthy();
    expect(screen.getByText(/test_review_gate failed/)).toBeTruthy();
  });

  it("t006_closing_findings_inbox_enforces_reason_handles_fix_it_and_stale_409", async () => {
    const onOpenTask = vi.fn();
    const onDecide = vi.fn();
    const { ApiV2ClientError } = await import("../api/client");

    const inboxData = {
      api_version: "2.0" as const,
      observed_at: "2026-12-16T00:10:00Z",
      summary: {
        repositories_total: 1,
        repositories_ok: 1,
        repositories_failed: 0,
        needs_review_count: 0,
        blocked_count: 0,
        labelled_count: 0,
        notice_count: 0,
        decision_count: 0,
        closing_finding_count: 2,
      },
      notices: [],
      tasks: [],
      decisions: [],
      closing_findings: [
        {
          repository_id: REPO_A,
          repository_label: "repo-a",
          project_id: "proj-a",
          prd_id: "PRD-default",
          review_id: "CR-101",
          finding_id: "F001",
          kind: "high_impact_out_of_plan" as const,
          title: "Unbuffered crash loses saved state",
          user_impact: "Restarting immediately after save drops the last write.",
          test_command: "cargo test --locked crash_durability",
          output_extract: "assertion failed: recovered_events == 1",
          test_commit_ref: "refs/anvil/closing/CR-101/F001",
          linked_task_id: null,
          disputed_reason: null,
          recorded_at: "2026-12-16T00:05:00Z",
        },
        {
          repository_id: REPO_A,
          repository_label: "repo-a",
          project_id: "proj-a",
          prd_id: "PRD-default",
          review_id: "CR-101",
          finding_id: "F002",
          kind: "disputed_by_agent" as const,
          title: "Disputed pagination boundary",
          user_impact: "Empty page returned when cursor hits end.",
          test_command: "cargo test --locked pagination_edge",
          output_extract: "expected 0 items, got error",
          test_commit_ref: null,
          linked_task_id: "T9001",
          disputed_reason: "Test checks legacy v1 cursor format.",
          recorded_at: "2026-12-16T00:06:00Z",
        },
      ],
      repository_errors: [],
    };

    const { rerender } = render(
      <ReviewInbox
        inbox={inboxData}
        onRefresh={vi.fn()}
        onOpenTask={onOpenTask}
        onOpenDecision={vi.fn()}
        onDecideClosingFinding={onDecide}
      />,
    );

    // 1. Both high-impact and disputed entries render observed effect, test, output, and actions.
    expect(screen.getByText("Closing Findings Awaiting Owner (2)")).toBeTruthy();
    expect(screen.getByText("High impact (outside plan)")).toBeTruthy();
    expect(screen.getByText("Disputed by agent")).toBeTruthy();
    expect(screen.getByText(/Restarting immediately after save/)).toBeTruthy();
    expect(screen.getByText(/cargo test --locked crash_durability/)).toBeTruthy();
    expect(screen.getByText(/assertion failed: recovered_events == 1/)).toBeTruthy();
    expect(screen.getByText(/Test checks legacy v1 cursor format/)).toBeTruthy();

    // 2. Submitting "Leave it" without a reason reports refusal and retains the entry.
    const leaveButtons = screen.getAllByRole("button", { name: "Leave it" });
    fireEvent.click(leaveButtons[0]!);
    expect(
      await screen.findByText(/A reason is required before recording a closing finding decision/i),
    ).toBeTruthy();
    expect(onDecide).not.toHaveBeenCalled();
    expect(screen.getByText("Unbuffered crash loses saved state")).toBeTruthy();

    // 3. Selecting "Fix it" with a reason calls API (live Rust returns PRD-qualified "default:T9002")
    //    and normalizes it to bare "T9002" when opening the task.
    onDecide.mockResolvedValueOnce({
      api_version: "2.0",
      repository_id: REPO_A,
      prd_id: "PRD-default",
      review_id: "CR-101",
      finding_id: "F001",
      decision: "fix_it",
      status: "linked",
      reason: "Protect durability before release.",
      task_id: "default:T9002",
      recorded_at: "2026-12-16T00:11:00Z",
    });
    const reasonInputs = screen.getAllByLabelText(/Owner decision reason/i);
    fireEvent.change(reasonInputs[0]!, {
      target: { value: "Protect durability before release." },
    });
    const fixButtons = screen.getAllByRole("button", { name: "Fix it" });
    fireEvent.click(fixButtons[0]!);

    await waitFor(() => {
      expect(onDecide).toHaveBeenCalledWith(
        inboxData.closing_findings[0],
        "fix_it",
        "Protect durability before release.",
      );
      expect(screen.getByText(/Ready small task T9002 created for F001/)).toBeTruthy();
    });
    fireEvent.click(screen.getByRole("button", { name: "Open T9002" }));
    expect(onOpenTask).toHaveBeenCalledWith(REPO_A, "default", "T9002");

    // 4. Late answer targeting already resolved finding -> displays stale 409 error and retains entry.
    rerender(
      <ReviewInbox
        inbox={{
          ...inboxData,
          closing_findings: [inboxData.closing_findings[1]!],
          summary: { ...inboxData.summary, closing_finding_count: 1 },
        }}
        onRefresh={vi.fn()}
        onOpenTask={onOpenTask}
        onOpenDecision={vi.fn()}
        onDecideClosingFinding={onDecide}
      />,
    );
    onDecide.mockRejectedValueOnce(
      new ApiV2ClientError(
        409,
        "stale_closing_finding",
        "closing finding `F002` is `resolved` (expected `awaiting_owner`); owner decision refused",
      ),
    );
    fireEvent.change(screen.getByLabelText(/Owner decision reason/i), {
      target: { value: "Accepting late." },
    });
    fireEvent.click(screen.getByRole("button", { name: "Leave it" }));
    expect(await screen.findByText(/Stale finding:.*resolved/i)).toBeTruthy();
    expect(screen.getByText("Disputed pagination boundary")).toBeTruthy();

    // 5. Read-only mode hides write controls and shows explicit read-only indicator.
    rerender(
      <ReviewInbox
        inbox={inboxData}
        onRefresh={vi.fn()}
        onOpenTask={onOpenTask}
        onOpenDecision={vi.fn()}
        writableRepoIds={new Set()}
        onDecideClosingFinding={undefined}
      />,
    );
    expect(screen.queryByRole("button", { name: "Fix it" })).toBeNull();
    expect(
      screen.getAllByText(/Read-only mode: owner decisions are disabled/i).length,
    ).toBe(2);
  });

  it("t004_open_questions_render_first_support_agree_disagree_and_preserve_on_error", async () => {
    const onAnswer = vi.fn();
    const inboxData = {
      api_version: "2.0" as const,
      observed_at: "2026-12-20T20:00:00Z",
      summary: {
        repositories_total: 1,
        repositories_ok: 1,
        repositories_failed: 0,
        needs_review_count: 0,
        decision_count: 0,
        blocked_count: 1,
        question_count: 2,
      },
      tasks: [
        {
          repository_id: REPO_A,
          repository_label: "repo-a",
          project_id: "proj-a",
          prd_id: "PRD-default",
          task_id: "T009",
          stored_task_id: "default:T009",
          title: "Blocked task beneath questions",
          priority: "high",
          revision: 1,
          updated_at: "2026-12-20T19:00:00Z",
          unplanned: false,
          has_evidence: false,
          status: "blocked",
          inbox_kind: "blocked",
          actions: [],
        },
      ],
      decisions: [],
      notices: [],
      questions: [
        {
          repository_id: REPO_A,
          repository_label: "repo-a",
          project_id: "proj-a",
          prd_id: "v0.6-daily-use",
          task_id: "v0.6-daily-use:T004",
          question_id: "Q-1",
          asked_by: "lane-s6-web",
          asked_at: "2026-12-20T18:00:00Z",
          question: "Should open questions render first?",
          assumption: "Yes, show questions first.",
          blocked_task: false,
        },
        {
          repository_id: REPO_A,
          repository_label: "repo-a",
          project_id: "proj-a",
          prd_id: "v0.6-daily-use",
          task_id: "v0.6-daily-use:T005",
          question_id: "Q-2",
          asked_by: "lane-s6-web",
          asked_at: "2026-12-20T19:45:00Z",
          question: "Which default timeout should apply?",
          assumption: null,
          blocked_task: true,
        },
      ],
      repository_errors: [],
    };

    const { rerender } = render(
      <ReviewInbox
        inbox={inboxData}
        onRefresh={vi.fn()}
        onOpenTask={vi.fn()}
        onOpenDecision={vi.fn()}
        writableRepoIds={new Set([REPO_A])}
        onAnswerQuestion={onAnswer}
      />,
    );

    // 1. Open Questions section appears FIRST before Blocked Tasks / Needs Review.
    const headings = screen.getAllByRole("heading", { level: 3 }).map((h) => h.textContent ?? "");
    expect(headings[0]).toBe("Open Questions (2)");
    expect(screen.getByText(/v0\.6-daily-use:T004 \/ Q-1/)).toBeTruthy();
    expect(screen.getByText("Yes, show questions first.")).toBeTruthy();
    expect(screen.getByText("Asked 2h ago")).toBeTruthy();
    expect(screen.getByText("Asked 15m ago")).toBeTruthy();

    // 2. Server rejection preserves the question and typed answer and shows error.
    onAnswer.mockRejectedValueOnce(
      new ApiV2ClientError(409, "question_already_answered", "Question Q-1 already answered."),
    );
    const diffInput = screen.getByPlaceholderText("Enter a different answer...");
    fireEvent.change(diffInput, { target: { value: "Show blocked first." } });
    fireEvent.click(screen.getByRole("button", { name: "Send different answer" }));
    expect(await screen.findByText(/Already answered:.*Q-1/i)).toBeTruthy();
    expect(screen.getByText("Should open questions render first?")).toBeTruthy();
    expect((diffInput as HTMLTextAreaElement).value).toBe("Show blocked first.");

    // 3. Successful Agree removes Q-1 and displays confirmation banner.
    onAnswer.mockResolvedValueOnce({
      api_version: "2.0",
      repository_id: REPO_A,
      task_id: "v0.6-daily-use:T004",
      question_id: "Q-1",
      decision: "agree",
      disagrees: false,
      reopened_to_ready: false,
      notified_holder: false,
      follow_up_task_id: null,
      answered_at: "2026-12-20T20:01:00Z",
    });
    fireEvent.click(screen.getByRole("button", { name: "Agree" }));
    await waitFor(() => {
      expect(onAnswer).toHaveBeenLastCalledWith(
        inboxData.questions[0],
        "agree",
        "Yes, show questions first.",
      );
      expect(screen.queryByText("Should open questions render first?")).toBeNull();
      expect(screen.getByText(/Answer recorded for Q-1/)).toBeTruthy();
    });

    // 4. Blocked question Q-2 accepts typed answer and shows reopened status.
    onAnswer.mockResolvedValueOnce({
      api_version: "2.0",
      repository_id: REPO_A,
      task_id: "v0.6-daily-use:T005",
      question_id: "Q-2",
      decision: "agree",
      disagrees: false,
      reopened_to_ready: true,
      notified_holder: false,
      follow_up_task_id: null,
      answered_at: "2026-12-20T20:02:00Z",
    });
    fireEvent.change(screen.getByPlaceholderText("Enter an answer for the agent..."), {
      target: { value: "30 seconds." },
    });
    fireEvent.click(screen.getByRole("button", { name: "Send answer" }));
    await waitFor(() => {
      expect(onAnswer).toHaveBeenLastCalledWith(inboxData.questions[1], "agree", "30 seconds.");
      expect(screen.queryByText("Which default timeout should apply?")).toBeNull();
      expect(screen.getByText("Task reopened to ready.")).toBeTruthy();
    });

    // 5. Read-only mode hides answer buttons and displays read-only message.
    rerender(
      <ReviewInbox
        inbox={{
          ...inboxData,
          questions: [
            {
              ...inboxData.questions[0]!,
              question_id: "Q-3",
            },
          ],
        }}
        onRefresh={vi.fn()}
        onOpenTask={vi.fn()}
        onOpenDecision={vi.fn()}
        writableRepoIds={new Set()}
        onAnswerQuestion={undefined}
      />,
    );
    expect(screen.queryByRole("button", { name: "Agree" })).toBeNull();
    expect(screen.getByText(/Read-only mode: answering questions is disabled/i)).toBeTruthy();
  });
});
