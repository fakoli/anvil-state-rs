import { TASK_ACTIONS, type ClaimTelemetryV2, type TaskActionPreviewRequestV2 } from "./schema.generated";

export type TaskActionId = TaskActionPreviewRequestV2["action"];

export function normalizePrdTargetKey(prdId: string): string {
  return prdId.replace(/^PRD-/, "");
}

export function isWebTaskAction(value: unknown, sessionId?: string | null): value is TaskActionId {
  if (sessionId != null && (value === "start" || value === "release")) return false;
  return TASK_ACTIONS.some((id) => id === value);
}

export type KanbanColumnId =
  | "backlog"
  | "ready"
  | "active"
  | "needs_review"
  | "blocked"
  | "closed";

export interface UnmetPrdPrerequisite {
  prd_id: string;
  missing: boolean;
  open_task_count: number;
  total_task_count: number;
}

export interface PrdEntry {
  unplanned?: boolean;
  prd_id: string;
  title: string;
  status: string;
  prerequisites?: string[];
  unmet_prerequisites?: UnmetPrdPrerequisite[];
  eligible?: boolean;
}

export interface FeatureEntry {
  feature_id: string;
  prd_id: string;
  title: string;
  status: string;
}

export interface TaskDepRef {
  prd_id: string;
  task_id: string;
  key: string;
}

export interface TaskEntry {
  // The stored public ID can differ from the slug/local key used by workflow and routes.
  id: string;
  unplanned: boolean;
  key: string;
  prd_id: string;
  task_id: string;
  feature_id: string | null;
  title: string;
  status: string;
  priority: string;
  dependencies: TaskDepRef[];
  acceptance_criteria: string[];
  closure_resolution: string | null;
}

export interface WorkflowActionEntry {
  id: TaskActionId;
  label: string;
  column: KanbanColumnId;
  requires_reason: boolean;
}

export interface ParsedSnapshot {
  prds: PrdEntry[];
  buildOrder: string[];
  eligiblePrds: string[];
  features: FeatureEntry[];
  tasks: TaskEntry[];
  workflowEnabled: boolean;
  versions: Record<string, string>;
  actionsByTask: Record<string, WorkflowActionEntry[]>;
  closuresByTask: Record<string, Record<string, unknown>>;
  reviewBlockers: Record<string, string>;
}

export const KANBAN_COLUMNS: Array<{ id: KanbanColumnId; label: string }> = [
  { id: "backlog", label: "Backlog" },
  { id: "ready", label: "Ready" },
  { id: "active", label: "In Progress" },
  { id: "needs_review", label: "Needs Review" },
  { id: "blocked", label: "Blocked" },
  { id: "closed", label: "Done / Closed" },
];

export const STAGE_BANDS: Array<{
  id: KanbanColumnId;
  label: string;
  defaultExpanded: boolean;
}> = [
  { id: "needs_review", label: "Needs Review", defaultExpanded: true },
  { id: "active", label: "In Progress & Claimed", defaultExpanded: true },
  { id: "ready", label: "Ready Queue", defaultExpanded: true },
  { id: "blocked", label: "Blocked", defaultExpanded: true },
  { id: "backlog", label: "Proposed / Drafted / Reviewed", defaultExpanded: false },
  { id: "closed", label: "Done & Closed", defaultExpanded: false },
];

export function statusToColumn(status: string): KanbanColumnId {
  switch (status) {
    case "ready":
      return "ready";
    case "claimed":
    case "in_progress":
      return "active";
    case "needs_review":
      return "needs_review";
    case "blocked":
      return "blocked";
    case "done":
    case "closed":
    case "cancelled":
    case "accepted":
      return "closed";
    default:
      return "backlog";
  }
}

function asRecord(val: unknown): Record<string, unknown> | null {
  return val !== null && typeof val === "object" && !Array.isArray(val)
    ? (val as Record<string, unknown>)
    : null;
}

function asString(val: unknown, fallback = ""): string {
  return typeof val === "string" ? val : fallback;
}

export function parseSnapshotData(
  snapshotObj: Record<string, unknown>,
  workflowObj: Record<string, unknown>,
  claimTelemetry: Record<string, ClaimTelemetryV2> = {},
): ParsedSnapshot {
  const payloadObj = asRecord(snapshotObj.payload) ?? snapshotObj;
  const rawPrds = Array.isArray(payloadObj.prds) ? payloadObj.prds : [];
  const prds: PrdEntry[] = [];
  for (const item of rawPrds) {
    const rec = asRecord(item);
    if (!rec) {
      continue;
    }
    const ref = asRecord(rec.ref);
    const prdId = asString(ref?.prd_id, asString(rec.prd_id, asString(rec.id)));
    if (!prdId) {
      continue;
    }
    const prerequisites = Array.isArray(rec.prerequisites)
      ? rec.prerequisites.filter((p): p is string => typeof p === "string")
      : [];
    const unmetPrerequisites: UnmetPrdPrerequisite[] = [];
    if (Array.isArray(rec.unmet_prerequisites)) {
      for (const unmetRaw of rec.unmet_prerequisites) {
        const unmetRec = asRecord(unmetRaw);
        if (!unmetRec) {
          continue;
        }
        const depId = asString(unmetRec.prd_id);
        if (!depId) {
          continue;
        }
        unmetPrerequisites.push({
          prd_id: depId,
          missing: unmetRec.missing === true,
          open_task_count:
            typeof unmetRec.open_task_count === "number" ? unmetRec.open_task_count : 0,
          total_task_count:
            typeof unmetRec.total_task_count === "number" ? unmetRec.total_task_count : 0,
        });
      }
    }
    const eligible =
      typeof rec.eligible === "boolean" ? rec.eligible : unmetPrerequisites.length === 0;
    prds.push({
      prd_id: prdId,
      title: asString(rec.title) || prdId,
      status: asString(rec.status, "draft"),
      prerequisites,
      unmet_prerequisites: unmetPrerequisites,
      eligible,
    });
  }

  const buildOrder = Array.isArray(payloadObj.build_order)
    ? payloadObj.build_order.filter((id): id is string => typeof id === "string")
    : prds.map((p) => p.prd_id);
  const eligiblePrds = Array.isArray(payloadObj.eligible_prds)
    ? payloadObj.eligible_prds.filter((id): id is string => typeof id === "string")
    : prds.filter((p) => p.eligible !== false).map((p) => p.prd_id);

  const rawFeatures = Array.isArray(payloadObj.features) ? payloadObj.features : [];
  const features: FeatureEntry[] = [];
  for (const item of rawFeatures) {
    const rec = asRecord(item);
    if (!rec) {
      continue;
    }
    const ref = asRecord(rec.ref);
    const prdRef = asRecord(rec.prd_ref);
    const prdId = asString(prdRef?.prd_id, asString(ref?.prd_id, "default"));
    const featureId = asString(rec.local_id, asString(ref?.feature_id, asString(rec.id)));
    if (!featureId) {
      continue;
    }
    features.push({
      feature_id: featureId,
      prd_id: prdId,
      title: asString(rec.title) || featureId,
      status: asString(rec.status, "proposed"),
    });
  }

  const unplannedLists = new Set<string>();
  const rawTasks = Array.isArray(payloadObj.tasks) ? payloadObj.tasks : [];
  const tasks: TaskEntry[] = [];
  for (const item of rawTasks) {
    const rec = asRecord(item);
    if (!rec) {
      continue;
    }
    const ref = asRecord(rec.ref);
    const prdRef = asRecord(rec.prd_ref);
    const featureRef = asRecord(rec.feature_ref);
    const prdId = asString(prdRef?.prd_id, asString(ref?.prd_id, asString(rec.prd_id, "default")));
    const taskId = asString(rec.local_id, asString(ref?.task_id, asString(rec.id)));
    if (!taskId) {
      continue;
    }
    if (rec.unplanned === true) unplannedLists.add(prdId);
    const deps: TaskDepRef[] = [];
    if (Array.isArray(rec.dependency_refs)) {
      for (const depRaw of rec.dependency_refs) {
        const depRec = asRecord(depRaw);
        if (!depRec) {
          continue;
        }
        const depPrd = asString(depRec.prd_id, prdId);
        const depTask = asString(depRec.task_id);
        if (depTask) {
          deps.push({ prd_id: depPrd, task_id: depTask, key: `${depPrd}:${depTask}` });
        }
      }
    }
    const closureRec = asRecord(rec.closure);
    const criteria = Array.isArray(rec.acceptance_criteria)
      ? rec.acceptance_criteria.filter((c): c is string => typeof c === "string")
      : [];

    tasks.push({
      id: asString(rec.id) || taskId,
      unplanned: rec.unplanned === true,
      key: `${prdId}:${taskId}`,
      prd_id: prdId,
      task_id: taskId,
      feature_id: asString(featureRef?.feature_id) || null,
      title: asString(rec.title) || taskId,
      status: asString(rec.status, "proposed"),
      priority: asString(rec.priority, "medium"),
      dependencies: deps,
      acceptance_criteria: criteria,
      closure_resolution: asString(closureRec?.resolution) || null,
    });
  }

  // The small list owns tasks but has no editable PRD document.
  for (const prdId of unplannedLists) {
    prds.push({ prd_id: prdId, title: "Small tasks", status: "unplanned", unplanned: true });
  }

  const workflowEnabled = workflowObj.enabled === true;
  const rawVersions = asRecord(workflowObj.versions) ?? {};
  const versions: Record<string, string> = {};
  for (const [k, v] of Object.entries(rawVersions)) {
    if (typeof v === "string") {
      versions[k] = v;
    }
  }

  const rawActions = asRecord(workflowObj.actions) ?? {};
  const actionsByTask: Record<string, WorkflowActionEntry[]> = {};
  for (const [k, v] of Object.entries(rawActions)) {
    if (!Array.isArray(v)) {
      continue;
    }
    const parsedActions: WorkflowActionEntry[] = [];
    for (const entry of v) {
      const a = asRecord(entry);
      if (!a) {
        continue;
      }
      const id = a.id;
      const column = asString(a.column) as KanbanColumnId;
      if (isWebTaskAction(id, claimTelemetry[k]?.session_id) && column) {
        parsedActions.push({
          id,
          label: asString(a.label, id),
          column,
          requires_reason: a.requires_reason === true,
        });
      }
    }
    actionsByTask[k] = parsedActions;
  }

  const rawClosures = asRecord(workflowObj.closures) ?? {};
  const closuresByTask: Record<string, Record<string, unknown>> = {};
  for (const [k, v] of Object.entries(rawClosures)) {
    const rec = asRecord(v);
    if (rec) {
      closuresByTask[k] = rec;
    }
  }

  const rawBlockers = asRecord(workflowObj.review_blockers) ?? {};
  const reviewBlockers: Record<string, string> = {};
  for (const [k, v] of Object.entries(rawBlockers)) {
    if (typeof v === "string") {
      reviewBlockers[k] = v;
    }
  }

  return {
    prds,
    buildOrder,
    eligiblePrds,
    features,
    tasks,
    workflowEnabled,
    versions,
    actionsByTask,
    closuresByTask,
    reviewBlockers,
  };
}
