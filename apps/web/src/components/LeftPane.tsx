import { useEffect, useMemo, useState } from "react";
import type { ClaimTelemetryV2 } from "../api/schema.generated";
import type {
  ParsedSnapshot,
  PrdEntry,
  TaskEntry,
  UnmetPrdPrerequisite,
  WorkflowActionEntry,
} from "../api/snapshotTypes";
import { collectDistinctHostIds, normalizeHostId } from "../utils/claimTelemetry";
import { ColumnsView } from "./ColumnsView";
import { DependencyGraph } from "./DependencyGraph";
import { StagesView } from "./StagesView";

export type LeftViewMode = "stages" | "columns" | "graph";

export interface LeftPaneProps {
  repositoryId: string | null;
  repositoryLabel: string;
  parsedSnapshot: ParsedSnapshot | null;
  taskRevisions: Record<string, number>;
  claimTelemetry?: Record<string, ClaimTelemetryV2>;
  loading: boolean;
  selectedPrdId: string | null;
  selectedTaskKey: string | null;
  boardExpanded?: boolean;
  onToggleBoardExpanded?: () => void;
  onViewModeChange?: (mode: LeftViewMode) => void;
  onSelectPrd: (prdId: string) => void;
  onOpenPrdEditor: (prdId: string) => void;
  onOpenCreatePrd?: () => void;
  onRequestPlan?: (prdId: string) => void;
  onSelectTask: (task: TaskEntry) => void;
  onRequestTransition: (
    task: TaskEntry,
    action: WorkflowActionEntry,
    taskVersion: string,
  ) => void;
  onRefuseTransition: (message: string) => void;
}

function formatUnmetPrerequisite(unmet: UnmetPrdPrerequisite): string {
  if (unmet.missing) {
    return `${unmet.prd_id} (missing)`;
  }
  if (unmet.total_task_count === 0) {
    return `${unmet.prd_id} (unplanned)`;
  }
  if (unmet.open_task_count > 0) {
    return `${unmet.prd_id} (${unmet.open_task_count} open)`;
  }
  return `${unmet.prd_id} (unmet)`;
}

function formatPrdOptionLabel(
  prd: PrdEntry,
  showPrerequisiteBadges: boolean,
  isComplete: boolean,
): string {
  const base = prd.unplanned ? prd.title : `${prd.title} (${prd.prd_id})`;
  if (!showPrerequisiteBadges || prd.unplanned) {
    return base;
  }
  const unmet = prd.unmet_prerequisites ?? [];
  if (unmet.length > 0) {
    return `${base} — waiting on ${unmet.map(formatUnmetPrerequisite).join(", ")}`;
  }
  if (isComplete) {
    return `${base} — complete`;
  }
  if (prd.eligible !== false) {
    return `${base} — next eligible`;
  }
  return base;
}

export function LeftPane({
  repositoryId,
  repositoryLabel,
  parsedSnapshot,
  taskRevisions,
  claimTelemetry = {},
  loading,
  selectedPrdId,
  selectedTaskKey,
  boardExpanded = false,
  onToggleBoardExpanded,
  onViewModeChange,
  onSelectPrd,
  onOpenPrdEditor,
  onOpenCreatePrd,
  onRequestPlan,
  onSelectTask,
  onRequestTransition,
  onRefuseTransition,
}: LeftPaneProps) {
  const [viewMode, setViewMode] = useState<LeftViewMode>("stages");
  const [query, setQuery] = useState("");
  const [hostFilter, setHostFilter] = useState("");

  useEffect(() => {
    setQuery("");
  }, [repositoryId, selectedPrdId]);

  useEffect(() => {
    setHostFilter("");
  }, [repositoryId]);

  const prds = parsedSnapshot?.prds ?? [];
  const activePrd = prds.find((item) => item.prd_id === selectedPrdId) ?? prds[0] ?? null;
  const showPrerequisiteBadges = prds.some(
    (item) =>
      !item.unplanned &&
      ((item.prerequisites?.length ?? 0) > 0 || (item.unmet_prerequisites?.length ?? 0) > 0),
  );
  const completedPrdIds = useMemo(() => {
    const approvedPrdIds = new Set(
      (parsedSnapshot?.prds ?? [])
        .filter((p) => !p.unplanned && p.status === "approved")
        .map((p) => p.prd_id),
    );
    const counts = new Map<string, { total: number; terminal: number }>();
    for (const task of parsedSnapshot?.tasks ?? []) {
      if (task.unplanned || !approvedPrdIds.has(task.prd_id)) {
        continue;
      }
      const entry = counts.get(task.prd_id) ?? { total: 0, terminal: 0 };
      entry.total += 1;
      if (task.status === "done" || task.status === "closed" || task.status === "withdrawn") {
        entry.terminal += 1;
      }
      counts.set(task.prd_id, entry);
    }
    const done = new Set<string>();
    for (const [prdId, { total, terminal }] of counts) {
      if (total > 0 && terminal === total) {
        done.add(prdId);
      }
    }
    return done;
  }, [parsedSnapshot]);
  const activeUnmet = activePrd?.unmet_prerequisites ?? [];
  const activePrdComplete = activePrd ? completedPrdIds.has(activePrd.prd_id) : false;

  const hostOptions = useMemo(() => {
    const allTasks = parsedSnapshot?.tasks ?? [];
    const prdFiltered = activePrd
      ? allTasks.filter((task) => task.prd_id === activePrd.prd_id)
      : allTasks;
    return collectDistinctHostIds(
      prdFiltered.map((task) => claimTelemetry[task.key]?.host_id),
    );
  }, [parsedSnapshot, activePrd, claimTelemetry]);

  const visibleTasks = useMemo(() => {
    const allTasks = parsedSnapshot?.tasks ?? [];
    const prdFiltered = activePrd
      ? allTasks.filter((task) => task.prd_id === activePrd.prd_id)
      : allTasks;
    const hostFiltered = hostFilter
      ? prdFiltered.filter(
          (task) => normalizeHostId(claimTelemetry[task.key]?.host_id) === hostFilter,
        )
      : prdFiltered;
    const trimmed = query.trim().toLowerCase();
    if (!trimmed) {
      return hostFiltered;
    }
    return hostFiltered.filter((task) => {
      const telemetry = claimTelemetry[task.key];
      return (
        task.id.toLowerCase().includes(trimmed) ||
        task.title.toLowerCase().includes(trimmed) ||
        (task.feature_id?.toLowerCase().includes(trimmed) ?? false) ||
        (telemetry?.claimed_by.toLowerCase().includes(trimmed) ?? false) ||
        (telemetry?.host_id?.toLowerCase().includes(trimmed) ?? false)
      );
    });
  }, [parsedSnapshot, activePrd, hostFilter, query, claimTelemetry]);

  return (
    <div className="left-pane-shell">
      <div className="prd-strip">
        <div className="prd-strip-row">
          <div className="prd-selector-group">
            <label htmlFor="prd-selector" className="sr-only">
              Active PRD
            </label>
            <select
              id="prd-selector"
              className="prd-select"
              value={activePrd?.prd_id ?? ""}
              disabled={prds.length === 0}
              onChange={(e) => onSelectPrd(e.target.value)}
            >
              {prds.length === 0 ? (
                <option value="">No PRDs</option>
              ) : (
                prds.map((prd) => (
                  <option key={prd.prd_id} value={prd.prd_id}>
                    {formatPrdOptionLabel(
                      prd,
                      showPrerequisiteBadges,
                      completedPrdIds.has(prd.prd_id),
                    )}
                  </option>
                ))
              )}
            </select>
            {activePrd && <span className="prd-status-pill">{activePrd.status}</span>}
            {showPrerequisiteBadges && activePrd && !activePrd.unplanned && activeUnmet.length > 0 && (
              <span
                className="prd-status-pill"
                data-testid="prd-unmet-prerequisites"
              >
                waiting on {activeUnmet.map(formatUnmetPrerequisite).join(", ")}
              </span>
            )}
            {showPrerequisiteBadges &&
              activePrd &&
              !activePrd.unplanned &&
              activeUnmet.length === 0 &&
              activePrdComplete && (
                <span className="prd-status-pill" data-testid="prd-complete-badge">
                  complete
                </span>
              )}
            {showPrerequisiteBadges &&
              activePrd &&
              !activePrd.unplanned &&
              activeUnmet.length === 0 &&
              !activePrdComplete &&
              activePrd.eligible !== false && (
                <span className="prd-status-pill" data-testid="prd-eligible-badge">
                  next eligible
                </span>
              )}
          </div>

          <div className="prd-view-actions">
            {parsedSnapshot?.workflowEnabled && onOpenCreatePrd && (
              <button
                type="button"
                className="btn-secondary"
                onClick={onOpenCreatePrd}
                aria-label="Create PRD"
              >
                + New PRD
              </button>
            )}
            {activePrd && !activePrd.unplanned && (
              <button
                type="button"
                className="btn-secondary"
                onClick={() => onOpenPrdEditor(activePrd.prd_id)}
              >
                Edit PRD
              </button>
            )}
            {parsedSnapshot?.workflowEnabled && activePrd?.status === "approved" && onRequestPlan && (
              <button
                type="button"
                className="btn-secondary"
                onClick={() => onRequestPlan(activePrd.prd_id)}
              >
                Plan
              </button>
            )}
          </div>
        </div>

        <div className="prd-controls-row">
          <div className="prd-view-actions">
            <div className="segmented-tabs" role="tablist" aria-label="Left pane visualization">
              {(
                [
                  { id: "stages", label: "List" },
                  { id: "columns", label: "Board" },
                  { id: "graph", label: "Dependencies" },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={viewMode === tab.id}
                  className={`segmented-tab ${viewMode === tab.id ? "is-active" : ""}`}
                  onClick={() => {
                    setViewMode(tab.id);
                    onViewModeChange?.(tab.id);
                  }}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            {viewMode === "columns" && onToggleBoardExpanded && (
              <button
                type="button"
                data-testid="board-expand-toggle"
                className={`btn-secondary ${boardExpanded ? "is-active" : ""}`}
                aria-pressed={boardExpanded}
                onClick={onToggleBoardExpanded}
              >
                {boardExpanded ? "Collapse Board" : "Expand Board"}
              </button>
            )}
          </div>

          <div className="prd-view-actions">
            {(hostOptions.length > 0 || hostFilter !== "") && (
              <select
                aria-label={`Filter tasks by host in ${repositoryLabel}`}
                data-testid="left-pane-host-filter"
                className="host-filter-select"
                value={hostFilter}
                onChange={(e) => setHostFilter(e.target.value)}
              >
                <option value="">All hosts</option>
                {hostOptions.map((hostId) => (
                  <option key={hostId} value={hostId}>
                    Host: {hostId}
                  </option>
                ))}
              </select>
            )}

            <input
              type="search"
              className="task-filter-input"
              aria-label={`Filter tasks in ${repositoryLabel}`}
              placeholder="Filter tasks..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>
        </div>
      </div>

      <div className="left-pane-content">
        {loading && !parsedSnapshot ? (
          <div className="pane-card">
            <p className="pane-muted">Loading snapshot for {repositoryLabel}...</p>
          </div>
        ) : !parsedSnapshot ? (
          <div className="pane-card">
            <p className="pane-muted">Select an enrolled repository to inspect PRDs and tasks.</p>
          </div>
        ) : viewMode === "stages" ? (
          <StagesView
            tasks={visibleTasks}
            taskRevisions={taskRevisions}
            claimTelemetry={claimTelemetry}
            selectedTaskKey={selectedTaskKey}
            onSelectTask={onSelectTask}
          />
        ) : viewMode === "columns" ? (
          <ColumnsView
            tasks={visibleTasks}
            taskRevisions={taskRevisions}
            claimTelemetry={claimTelemetry}
            selectedTaskKey={selectedTaskKey}
            workflowEnabled={parsedSnapshot.workflowEnabled}
            actionsByTask={parsedSnapshot.actionsByTask}
            versions={parsedSnapshot.versions}
            onSelectTask={onSelectTask}
            onRequestTransition={onRequestTransition}
            onRefuseTransition={onRefuseTransition}
          />
        ) : (
          <DependencyGraph
            tasks={visibleTasks}
            selectedTaskKey={selectedTaskKey}
            onSelectTask={onSelectTask}
          />
        )}
      </div>
    </div>
  );
}
