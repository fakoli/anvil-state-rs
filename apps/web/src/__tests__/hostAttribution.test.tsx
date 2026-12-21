import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import type {
  ClaimTelemetryV2,
  ConflictsResponseV2,
  InboxResponseV2,
  TaskInspectionResponseV2,
} from "../api/schema.generated";
import type { ParsedSnapshot } from "../api/snapshotTypes";
import { ClaimsLens } from "../components/ClaimsLens";
import { ClaimTelemetryStrip } from "../components/ClaimTelemetryStrip";
import { LeftPane } from "../components/LeftPane";
import { ReviewCockpit } from "../components/ReviewCockpit";
import { ReviewInbox } from "../components/ReviewInbox";
import { TaskEditor } from "../components/TaskEditor";

const FUTURE_LEASE = "2099-01-01T00:00:00Z";

function makeTelemetry(overrides: Partial<ClaimTelemetryV2> = {}): ClaimTelemetryV2 {
  return {
    claim_id: "CLM-100",
    claimed_by: "codex-agent",
    session_id: "codex-session-1",
    host_id: "workstation-alpha",
    created_at: "2026-12-20T10:00:00Z",
    lease_expires_at: FUTURE_LEASE,
    last_heartbeat_at: "2026-12-20T10:05:00Z",
    renewal_count: 1,
    last_renewed_at: "2026-12-20T10:05:00Z",
    latest_progress_phase: "implementing",
    ...overrides,
  };
}

describe("Host attribution badges and filters (v0.7-central-hub:T009)", () => {
  it("renders actor @ host_id in ClaimTelemetryStrip across board, list, and detail variants and omits host when absent", () => {
    const { rerender } = render(
      <ClaimTelemetryStrip telemetry={makeTelemetry()} variant="board" />,
    );
    expect(screen.getByTestId("claim-actor-badge").textContent).toBe(
      "codex-agent @ workstation-alpha",
    );

    rerender(<ClaimTelemetryStrip telemetry={makeTelemetry()} variant="detail" />);
    expect(screen.getByTestId("claim-actor-badge").textContent).toBe(
      "codex-agent @ workstation-alpha",
    );
    expect(screen.getByText("workstation-alpha")).toBeTruthy();

    rerender(
      <ClaimTelemetryStrip
        telemetry={makeTelemetry({ host_id: null })}
        variant="list"
      />,
    );
    expect(screen.getByTestId("claim-actor-badge").textContent).toBe("codex-agent");
    expect(screen.getByTestId("claim-actor-badge").textContent).not.toContain("@");
  });

  it("filters tasks by host_id in LeftPane across List and Board views", () => {
    const parsedSnapshot: ParsedSnapshot = {
      prds: [{ prd_id: "default", title: "Fleet Hub", status: "approved" }],
      features: [],
      tasks: [
        {
          id: "T001",
          unplanned: false,
          key: "default:T001",
          prd_id: "default",
          task_id: "T001",
          feature_id: null,
          title: "Alpha workstation task",
          status: "in_progress",
          priority: "high",
          dependencies: [],
          acceptance_criteria: [],
          closure_resolution: null,
        },
        {
          id: "T002",
          unplanned: false,
          key: "default:T002",
          prd_id: "default",
          task_id: "T002",
          feature_id: null,
          title: "Beta laptop task",
          status: "claimed",
          priority: "medium",
          dependencies: [],
          acceptance_criteria: [],
          closure_resolution: null,
        },
      ],
      workflowEnabled: false,
      versions: {},
      actionsByTask: {},
      closuresByTask: {},
      reviewBlockers: {},
    };

    const claimTelemetry: Record<string, ClaimTelemetryV2> = {
      "default:T001": makeTelemetry({
        claim_id: "CLM-1",
        claimed_by: "codex",
        host_id: "workstation-alpha",
      }),
      "default:T002": makeTelemetry({
        claim_id: "CLM-2",
        claimed_by: "claude",
        host_id: "laptop-beta",
      }),
    };

    render(
      <LeftPane
        repositoryId="0123456789abcdef01234567"
        repositoryLabel="Alpha App"
        parsedSnapshot={parsedSnapshot}
        taskRevisions={{ "default:T001": 1, "default:T002": 1 }}
        claimTelemetry={claimTelemetry}
        loading={false}
        selectedPrdId="default"
        selectedTaskKey={null}
        onSelectPrd={vi.fn()}
        onOpenPrdEditor={vi.fn()}
        onSelectTask={vi.fn()}
        onRequestTransition={vi.fn()}
        onRefuseTransition={vi.fn()}
      />,
    );

    expect(screen.getByText("codex @ workstation-alpha")).toBeTruthy();
    expect(screen.getByText("claude @ laptop-beta")).toBeTruthy();

    const hostSelect = screen.getByTestId("left-pane-host-filter");
    fireEvent.change(hostSelect, { target: { value: "laptop-beta" } });

    expect(screen.queryByText("Alpha workstation task")).toBeNull();
    expect(screen.getByText("Beta laptop task")).toBeTruthy();
    expect(screen.getByText("claude @ laptop-beta")).toBeTruthy();

    fireEvent.change(hostSelect, { target: { value: "" } });
    expect(screen.getByText("Alpha workstation task")).toBeTruthy();
    expect(screen.getByText("Beta laptop task")).toBeTruthy();
  });

  it("filters active claims by host_id in ClaimsLens and respects read-only mode", () => {
    const conflicts: ConflictsResponseV2 = {
      api_version: "2.0",
      repository_id: "0123456789abcdef01234567",
      project_id: "alpha-app",
      prd_id: "default",
      conflict_groups: [],
      count: 0,
      active_claims: [
        {
          claim_id: "CLM-A",
          task_id: "default:T001",
          prd_id: "default",
          local_task_id: "T001",
          claimed_by: "codex",
          host_id: "workstation-alpha",
          session_id: null,
          branch: "agent/t001",
          created_at: "2026-12-20T10:00:00Z",
          lease_expires_at: FUTURE_LEASE,
          last_heartbeat_at: "2026-12-20T10:05:00Z",
          renewal_count: 1,
          last_renewed_at: "2026-12-20T10:05:00Z",
          latest_progress_phase: "testing",
        },
        {
          claim_id: "CLM-B",
          task_id: "default:T002",
          prd_id: "default",
          local_task_id: "T002",
          claimed_by: "claude",
          host_id: "laptop-beta",
          session_id: null,
          branch: "agent/t002",
          created_at: "2026-12-20T10:00:00Z",
          lease_expires_at: FUTURE_LEASE,
          last_heartbeat_at: "2026-12-20T10:05:00Z",
          renewal_count: 0,
          last_renewed_at: null,
          latest_progress_phase: "editing",
        },
      ],
    };

    render(
      <ClaimsLens
        repositoryId="0123456789abcdef01234567"
        selectedPrdId="default"
        unplanned={false}
        conflicts={conflicts}
        loading={false}
        workflowEnabled={false}
        releasableTaskKeys={new Set(["default:T001"])}
        mergeCheckByTaskKey={{}}
        mergeCheckLoadingByTaskKey={{}}
        mergeCheckErrorByTaskKey={{}}
        onRefresh={vi.fn()}
        onOpenTask={vi.fn()}
        onRenewClaim={vi.fn()}
        onReleaseClaim={vi.fn()}
        onCheckMerge={vi.fn()}
      />,
    );

    expect(screen.getByText("codex @ workstation-alpha")).toBeTruthy();
    expect(screen.getByText("claude @ laptop-beta")).toBeTruthy();
    // Read-only mode must hide Renew/Release controls.
    expect(screen.queryByRole("button", { name: "Renew claim lease" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Release claim" })).toBeNull();

    fireEvent.change(screen.getByTestId("claims-host-filter"), {
      target: { value: "workstation-alpha" },
    });
    expect(screen.getByText("codex @ workstation-alpha")).toBeTruthy();
    expect(screen.queryByText("claude @ laptop-beta")).toBeNull();
  });

  it("renders multi-project host badges and filters across projects in ReviewInbox while preserving read-only guard", () => {
    const inbox: InboxResponseV2 = {
      api_version: "2.0",
      observed_at: "2026-12-20T12:00:00Z",
      tasks: [
        {
          repository_id: "0123456789abcdef01234567",
          repository_label: "Alpha App",
          project_id: "alpha-app",
          prd_id: "default",
          task_id: "T001",
          stored_task_id: "default:T001",
          title: "Alpha review task",
          priority: "high",
          updated_at: "2026-12-20T11:30:00Z",
          revision: 2,
          has_evidence: true,
          unplanned: false,
          status: "needs_review",
          inbox_kind: "needs_review",
          claimed_by: "codex",
          host_id: "workstation-alpha",
          actions: [],
        },
        {
          repository_id: "fedcba9876543210fedcba98",
          repository_label: "Beta Service",
          project_id: "beta-service",
          prd_id: "default",
          task_id: "T009",
          stored_task_id: "default:T009",
          title: "Beta blocked task",
          priority: "medium",
          updated_at: "2026-12-20T11:40:00Z",
          revision: 1,
          has_evidence: false,
          unplanned: false,
          status: "blocked",
          inbox_kind: "blocked",
          blocked_reason: "Waiting on schema approval",
          claimed_by: "claude",
          host_id: "laptop-beta",
          actions: [],
        },
      ],
      questions: [
        {
          repository_id: "fedcba9876543210fedcba98",
          repository_label: "Beta Service",
          project_id: "beta-service",
          prd_id: "default",
          task_id: "default:T009",
          question_id: "Q001",
          asked_by: "claude",
          asked_at: "2026-12-20T11:50:00Z",
          question: "Should Beta retry on 503?",
          assumption: "Retry twice with backoff.",
          blocked_task: false,
          host_id: "laptop-beta",
        },
      ],
      decisions: [],
      repository_errors: [],
      summary: {
        repositories_total: 2,
        repositories_ok: 2,
        repositories_failed: 0,
        needs_review_count: 1,
        blocked_count: 1,
        decision_count: 0,
        question_count: 1,
      },
    };

    render(
      <ReviewInbox
        inbox={inbox}
        onRefresh={vi.fn()}
        onOpenTask={vi.fn()}
        onOpenDecision={vi.fn()}
        writableRepoIds={new Set()}
      />,
    );

    expect(screen.getByText("codex @ workstation-alpha")).toBeTruthy();
    expect(screen.getByText("claude @ laptop-beta")).toBeTruthy();
    expect(screen.getByTestId("question-host-badge").textContent).toBe(
      "by claude @ laptop-beta",
    );
    expect(
      screen.getByText(/Read-only mode: answering questions is disabled/i),
    ).toBeTruthy();

    const filter = screen.getByTestId("inbox-host-filter");
    fireEvent.change(filter, { target: { value: "workstation-alpha" } });

    expect(screen.getByText("Alpha review task")).toBeTruthy();
    expect(screen.queryByText("Beta blocked task")).toBeNull();
    expect(screen.queryByText("Should Beta retry on 503?")).toBeNull();

    fireEvent.change(filter, { target: { value: "laptop-beta" } });
    expect(screen.queryByText("Alpha review task")).toBeNull();
    expect(screen.getByText("Beta blocked task")).toBeTruthy();
    expect(screen.getByText("Should Beta retry on 503?")).toBeTruthy();
  });

  it("renders host attribution on proof checks, evidence attempts, and timeline events", () => {
    const telemetry = makeTelemetry({
      claimed_by: "codex",
      host_id: "workstation-alpha",
    });

    const { unmount } = render(
      <ReviewCockpit
        reviews={[]}
        claimTelemetry={telemetry}
        proof={{
          checked_commit: "abcdef1234567890",
          local_machine_statement: "Verified on satellite host.",
          checks: [
            {
              command: "cargo test -p anvil-core",
              outcome: "passed",
              display_label: "passed",
              duration_ms: 210,
              host_id: "workstation-alpha",
              recorded_at: "2026-12-20T10:15:00Z",
            },
          ],
        }}
        evidence={null}
        evidencePreflight={{}}
        gitDiff={{ available: false, files_changed_count: 0 }}
        workflowEnabled={false}
        actions={[]}
        onRequestAction={vi.fn()}
      />,
    );

    expect(screen.getByTestId("proof-check-host-badge").textContent).toBe(
      "workstation-alpha",
    );
    expect(screen.getByTestId("proof-check-host-badge").textContent).not.toContain(
      "codex",
    );
    unmount();

    const inspection: TaskInspectionResponseV2 = {
      api_version: "2.0",
      repository_id: "0123456789abcdef01234567",
      prd_id: "default",
      task_id: "T001",
      stored_task_id: "default:T001",
      revision: 2,
      editable: false,
      editability_reason: "Claimed on remote host",
      task: {
        id: "default:T001",
        title: "Verify remote attempt attribution",
        status: "in_progress",
        updated_at: "2026-12-20T10:15:00Z",
        unplanned: false,
      },
      actions: [],
      claim_telemetry: telemetry,
      evidence: null,
      attempt_view: {
        current: {
          claim_id: "CLM-100",
          holder: "codex",
          host_id: "workstation-alpha",
          attempts: [],
          reviews: [],
        },
        attempts: [
          {
            attempt_id: "ATT-0",
            claim_id: "CLM-PRIOR",
            command: "cargo test -p anvil-core --old",
            passed: false,
            duration_ms: 190,
            host_id: "laptop-beta",
            recorded_at: "2026-12-20T09:00:00Z",
          },
          {
            attempt_id: "ATT-1",
            claim_id: "CLM-100",
            command: "cargo test -p anvil-core",
            passed: true,
            duration_ms: 210,
            host_id: "workstation-alpha",
            recorded_at: "2026-12-20T10:15:00Z",
          },
        ],
        history: {
          events: [
            {
              action: "task_claimed",
              actor: "codex",
              host_id: "workstation-alpha",
              timestamp: "2026-12-20T10:00:00Z",
            },
          ],
        },
      },
      evidence_preflight: {},
      reviews: [],
      git_diff: { available: false, files_changed_count: 0 },
    };

    render(
      <TaskEditor
        repositoryId="0123456789abcdef01234567"
        inspection={inspection}
        workflowEnabled={false}
        saving={false}
        onSaveRevision={vi.fn()}
        onRequestAction={vi.fn()}
        onRegisterCasHandlers={vi.fn()}
      />,
    );

    fireEvent.click(screen.getByRole("tab", { name: "Versions & Activity" }));

    const attemptsSection = screen.getByLabelText("Evidence Attempts");
    const attemptBadges = within(attemptsSection).getAllByTestId("attempt-host-badge");
    expect(attemptBadges).toHaveLength(2);
    // Historical attempt from a prior claim renders host-only (never misattributed to new claimant).
    expect(attemptBadges[0]?.textContent).toBe("laptop-beta");
    expect(attemptBadges[0]?.textContent).not.toContain("codex");
    // Current claim's attempt renders actor @ host_id.
    expect(attemptBadges[1]?.textContent).toBe("codex @ workstation-alpha");

    const historySection = screen.getByLabelText("Activity History");
    expect(within(historySection).getByTestId("timeline-host-badge").textContent).toBe(
      "codex @ workstation-alpha",
    );
  });
});
