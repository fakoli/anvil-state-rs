import { vi } from "vitest";
import type {
  CatalogResponseV2,
  InboxResponseV2,
  InboxSummaryV2,
  PrdDocumentResponseV2,
  RepositorySnapshotResponseV2,
  RepositorySummaryV2,
  TaskInspectionResponseV2,
} from "../api/schema.generated";
import type { FrontierEventSourceLike } from "../api/useFrontierEvents";

export const REPO_ID = "0123456789abcdef01234567";
const observedAt = "2026-12-07T15:00:00Z";
const machine = { id: "local", kind: "local", label: "dev" } as const;

export function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

export function pendingRequest<T>() {
  let resolve!: (response: T) => void;
  let reject!: (error: Error) => void;
  const promise = new Promise<T>((success, failure) => {
    resolve = success;
    reject = failure;
  });
  return { promise, resolve, reject };
}

export function makeRepository(overrides: Partial<RepositorySummaryV2> = {}): RepositorySummaryV2 {
  return {
    id: REPO_ID,
    label: "anvil",
    project_id: "anvil-ui-v2",
    expected_schema_version: 28,
    native_writer: true,
    writable: true,
    ...overrides,
  };
}

export function makeCatalog(overrides: Partial<CatalogResponseV2> = {}): CatalogResponseV2 {
  return {
    api_version: "2.0",
    machine,
    repositories: [makeRepository()],
    workflow: { enabled: true, actor: "operator", reason: null },
    csrf_token: "csrf-1",
    ...overrides,
  };
}

type InboxOptions = Partial<Omit<InboxResponseV2, "summary">> & { summary?: Partial<InboxSummaryV2> };

export function makeInbox({ summary, ...overrides }: InboxOptions = {}): InboxResponseV2 {
  return {
    api_version: "2.0",
    observed_at: observedAt,
    summary: {
      repositories_total: 1,
      repositories_ok: 1,
      repositories_failed: 0,
      needs_review_count: 0,
      decision_count: 0,
      ...summary,
    },
    tasks: [],
    decisions: [],
    repository_errors: [],
    ...overrides,
  };
}

type SnapshotPayload = RepositorySnapshotResponseV2["snapshot"]["payload"];
type SnapshotOptions = Partial<Omit<RepositorySnapshotResponseV2, "snapshot">> & {
  prd_revisions?: Record<string, number>;
};

export function makeSnapshot(
  payload: Partial<SnapshotPayload> = {},
  overrides: SnapshotOptions = {},
): RepositorySnapshotResponseV2 {
  return {
    api_version: "2.0",
    observed_at: observedAt,
    machine,
    repository: makeRepository(),
    snapshot: { payload: { prds: [], features: [], tasks: [], ...payload } },
    task_revisions: {},
    task_editability: {},
    workflow: { enabled: true, versions: {}, actions: {} },
    ...overrides,
  };
}

export function makeTask(taskId: string, title: string, overrides: Record<string, unknown> = {}) {
  return {
    ref: { prd_id: "default", task_id: taskId },
    local_id: taskId,
    prd_ref: { prd_id: "default" },
    unplanned: false,
    title,
    status: "ready",
    priority: "high",
    dependency_refs: [],
    acceptance_criteria: [],
    ...overrides,
  };
}

type InspectionOptions = Pick<TaskInspectionResponseV2, "task"> & Partial<TaskInspectionResponseV2> & {
  execution?: Record<string, unknown>;
};

export function makeInspection(overrides: InspectionOptions): TaskInspectionResponseV2 {
  return {
    api_version: "2.0",
    repository_id: REPO_ID,
    prd_id: "default",
    task_id: "T001",
    stored_task_id: overrides.task_id ?? "T001",
    revision: 1,
    editable: true,
    actions: [],
    execution: {},
    evidence: null,
    attempt_view: {},
    evidence_preflight: {},
    reviews: [],
    git_diff: { available: false, files_changed_count: 0 },
    ...overrides,
  };
}

export function makePrd(overrides: Partial<PrdDocumentResponseV2>): PrdDocumentResponseV2 {
  return {
    repository_id: REPO_ID,
    prd_id: "default",
    title: "Spec",
    status: "draft",
    revision: 1,
    content_available: true,
    is_default: true,
    decisions: [],
    counts_by_kind: {},
    ...overrides,
  };
}

export class ControlledEventSource implements FrontierEventSourceLike {
  onopen: ((event: Event) => void) | null = null;
  onmessage: ((event: MessageEvent<string>) => void) | null = null;
  onerror: ((event: Event) => void) | null = null;
  private listeners = new Map<string, Set<EventListener>>();
  readonly close = vi.fn();

  constructor(readonly url = "") {}

  addEventListener(type: string, listener: EventListener): void {
    const bucket = this.listeners.get(type) ?? new Set<EventListener>();
    bucket.add(listener);
    this.listeners.set(type, bucket);
  }

  removeEventListener(type: string, listener: EventListener): void {
    this.listeners.get(type)?.delete(listener);
  }

  emitOpen(): void {
    this.onopen?.(new Event("open"));
  }

  emitFrontier(payload: unknown): void {
    const event = new MessageEvent("frontier", { data: JSON.stringify(payload) });
    for (const listener of this.listeners.get("frontier") ?? []) {
      listener(event);
    }
  }

  emitError(): void {
    this.onerror?.(new Event("error"));
  }
}

export const passiveSource = () => new ControlledEventSource();
