import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { AnvilApiClient, ApiV2ClientError } from "./api/client";
import type {
  ActionConfirmation,
  CatalogResponseV2,
  ConflictsResponseV2,
  FrontierEventV2,
  ClosingFindingDecisionOutcomeV2,
  ClosingFindingDecisionRequestV2,
  InboxClosingFindingItemV2,
  InboxQuestionItemV2,
  InboxResponseV2,
  PrdActionPreviewRequestV2,
  PrdCreatePreviewRequestV2,
  PrdDocumentResponseV2,
  PrdReviseRequestV2,
  QuestionAnswerOutcomeV2,
  QuestionAnswerRequestV2,
  RepositoryOpenResponseV2,
  RepositorySnapshotResponseV2,
  RepositorySummaryV2,
  TaskInspectionResponseV2,
  TaskReviseRequestV2,
} from "./api/schema.generated";
import { isWebTaskAction, normalizePrdTargetKey, parseSnapshotData } from "./api/snapshotTypes";
import type { TaskEntry, TaskActionId } from "./api/snapshotTypes";
import { useFrontierEvents } from "./api/useFrontierEvents";
import type { UseFrontierEventsOptions } from "./api/useFrontierEvents";
import { ActionConfirmModal } from "./components/ActionConfirmModal";
import type { ConfirmModalPreview } from "./components/ActionConfirmModal";
import { CasConfirmModal } from "./components/CasConfirmModal";
import type { CasConflictState } from "./components/CasConfirmModal";
import { ClaimsLens } from "./components/ClaimsLens";
import { CommandPalette } from "./components/CommandPalette";
import type { CommandPaletteItem } from "./components/CommandPalette";
import { CreatePrdModal } from "./components/CreatePrdModal";
import { EventFrontierLens } from "./components/EventFrontierLens";
import { HostDiagnosticsModal } from "./components/HostDiagnosticsModal";
import { HostManagerModal } from "./components/HostManagerModal";
import type { HostSaveInput } from "./components/HostManagerModal";
import { LeftPane } from "./components/LeftPane";
import type { MergeCheckState } from "./components/MergeCheckPanel";
import { NavigationRail } from "./components/NavigationRail";
import type { WorkbenchLens } from "./components/NavigationRail";
import { OpenRepositoryModal } from "./components/OpenRepositoryModal";
import { getVerifiedPrdDigest, PrdEditor, type PrdCasHandlers } from "./components/PrdEditor";
import { ReviewInbox } from "./components/ReviewInbox";
import { SettingsModal } from "./components/SettingsModal";
import { SplitPane } from "./components/SplitPane";
import { extractTaskDraft, formatTaskCasSummary, TaskEditor, type TaskCasHandlers } from "./components/TaskEditor";
import {
  DEFAULT_HOST_ID,
  getActiveHost,
  loadHostStore,
  mergeGatewayHosts,
  removeHostProfile,
  saveHostStore,
  selectActiveHost,
  upsertHostProfile,
} from "./state/hosts";
import type { HostStoreState, HostTokenMap } from "./state/hosts";
import { useTheme } from "./theme/useTheme";

export interface AppProps {
  client?: AnvilApiClient;
  createEventSource?: UseFrontierEventsOptions["createEventSource"];
}

type EditorTarget =
  | { kind: "task"; prdId: string; taskId: string }
  | { kind: "prd"; prdId: string };

type EditorDocument = TaskInspectionResponseV2 | PrdDocumentResponseV2;

function editorKey(repoId: string, target: EditorTarget) {
  const prefix = `${repoId}:${target.kind}:${normalizePrdTargetKey(target.prdId)}`;
  return target.kind === "task" ? `${prefix}:${target.taskId}` : prefix;
}

type PreviewTarget =
  | { kind: "task"; prdId: string; taskId: string; action: TaskActionId }
  | { kind: "prd_action"; prdId: string; action: PrdActionPreviewRequestV2 }
  | { kind: "prd_create" | "plan"; prdId: string }
  | { kind: "claim_renew"; prdId: string; taskId: string };

type PendingModal = PreviewTarget & { repoId: string; preview: ConfirmModalPreview };

const RETIRED_LAUNCHER_SEGMENTS = new Set([
  "execution",
  "launcher",
  "launch",
  "agents",
  "harnesses",
  "score",
  "scoring",
  "model-plan",
  "model-planning",
]);

function isRetiredLauncherLocation(pathname: string, search: string): boolean {
  const params = new URLSearchParams(search);
  const routes = [...pathname.split("/"), params.get("lens"), params.get("view")];
  return routes.some((route) => route && RETIRED_LAUNCHER_SEGMENTS.has(route.trim().toLowerCase()));
}

function getInitialRetiredLauncherNotice(): string | null {
  if (typeof window === "undefined") {
    return null;
  }
  if (isRetiredLauncherLocation(window.location.pathname, window.location.search)) {
    return "Web agent launch, model planning, and scoring routes were retired. Showing the supported Workbench view.";
  }
  return null;
}

interface PendingJump {
  repoId: string;
  target: EditorTarget;
}

function formatError(err: unknown, fallback: string): string {
  if (err instanceof ApiV2ClientError) {
    return `${err.code}: ${err.message}`;
  }
  return err instanceof Error ? err.message : fallback;
}

function resolveSelectedRepoId(
  nextCatalog: CatalogResponseV2,
  current: string | null,
  preferredRepoId: string | null,
): string | null {
  if (
    preferredRepoId &&
    nextCatalog.repositories.some((repo) => repo.id === preferredRepoId)
  ) {
    return preferredRepoId;
  }
  if (current && nextCatalog.repositories.some((repo) => repo.id === current)) {
    return current;
  }
  const firstWritable = nextCatalog.repositories.find((repo) => repo.writable);
  return firstWritable?.id ?? nextCatalog.repositories[0]?.id ?? null;
}

export function App({ client: providedClient, createEventSource }: AppProps) {
  const [hostStore, setHostStore] = useState<HostStoreState>(() => loadHostStore());
  const [hostTokens, setHostTokens] = useState<HostTokenMap>({});
  const [hostSwitchEpoch, setHostSwitchEpoch] = useState(0);
  const [hostManagerOpen, setHostManagerOpen] = useState(false);
  const [hostDiagnosticsOpen, setHostDiagnosticsOpen] = useState(false);

  const activeHost = useMemo(() => getActiveHost(hostStore), [hostStore]);
  const activeHostToken = hostTokens[activeHost.id] ?? null;
  const localHostToken = hostTokens[DEFAULT_HOST_ID] ?? null;

  const client = useMemo(() => {
    if (providedClient && hostSwitchEpoch === 0) {
      return providedClient;
    }
    return new AnvilApiClient({
      baseUrl: activeHost.baseUrl,
      bearerToken: activeHostToken,
      fetchImpl: providedClient?.getFetchImpl(),
    });
  }, [providedClient, activeHost.baseUrl, activeHostToken, hostSwitchEpoch]);
  const { resolvedTheme, toggleTheme } = useTheme();

  const [catalog, setCatalog] = useState<CatalogResponseV2 | null>(null);
  const [inbox, setInbox] = useState<InboxResponseV2 | null>(null);
  const [selectedRepoId, setSelectedRepoId] = useState<string | null>(null);
  const [selectedPrdId, setSelectedPrdId] = useState<string | null>(null);
  const [rightMode, setRightMode] = useState<EditorTarget | null>(null);
  const [activeLens, setActiveLens] = useState<WorkbenchLens>("workbench");
  const [boardExpanded, setBoardExpanded] = useState(false);

  const [snapshot, setSnapshot] = useState<RepositorySnapshotResponseV2 | null>(null);
  const [editorDocument, setEditorDocument] = useState<EditorDocument | null>(null);
  const taskInspection = editorDocument && "task_id" in editorDocument ? editorDocument : null;
  const prdDocument = editorDocument && !("task_id" in editorDocument) ? editorDocument : null;
  const [conflicts, setConflicts] = useState<ConflictsResponseV2 | null>(null);
  const [frontierLog, setFrontierLog] = useState<FrontierEventV2[]>([]);

  const [loading, setLoading] = useState(true);
  const [snapshotLoading, setSnapshotLoading] = useState(false);
  const [conflictsLoading, setConflictsLoading] = useState(false);
  const [rightLoading, setRightLoading] = useState(false);
  const [noticeBanner, setNoticeBanner] = useState<string | null>(() =>
    getInitialRetiredLauncherNotice(),
  );

  const [pendingModal, setPendingModal] = useState<PendingModal | null>(null);
  const [modalBusy, setModalBusy] = useState(false);
  const [modalRetryBlocked, setModalRetryBlocked] = useState(false);
  const [modalError, setModalError] = useState<string | null>(null);
  const [savingRevision, setSavingRevision] = useState(false);
  const [casConflict, setCasConflict] = useState<(CasConflictState & { latest?: EditorDocument }) | null>(null);
  const [casLoading, setCasLoading] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [createPrdModalOpen, setCreatePrdModalOpen] = useState(false);
  const [openRepoModalOpen, setOpenRepoModalOpen] = useState(false);
  const [mergeCheckByTaskKey, setMergeCheckByTaskKey] = useState<Record<string, MergeCheckState>>({});

  const [errors, setErrors] = useState<{
    catalog?: string;
    inbox?: string;
    snapshot?: string;
    right?: string;
    conflicts?: string;
  }>({});
  const [catalogAuthError, setCatalogAuthError] = useState(false);
  const [refreshTick, setRefreshTick] = useState(0);

  const catalogSeqRef = useRef(0);
  const selectionSeqRef = useRef(0);
  const inboxSeqRef = useRef(0);
  const rightSeqRef = useRef(0);
  const conflictsSeqRef = useRef(0);
  const previewSeqRef = useRef(0);
  const saveSeqRef = useRef(0);
  const casEpochRef = useRef(0);
  const modalEpochRef = useRef(0);
  const modalBusyRef = useRef(false);
  const savingRevisionRef = useRef(false);
  const loadedSnapshotRepoIdRef = useRef<string | null>(null);
  const loadedRightKeyRef = useRef<string | null>(null);
  const lastRepoSigsRef = useRef<Record<string, string> | null>(null);
  const catalogRef = useRef<CatalogResponseV2 | null>(null);
  catalogRef.current = catalog;
  const catalogRepoIdsRef = useRef<string>("");
  const selectedRepoIdRef = useRef<string | null>(null);
  selectedRepoIdRef.current = selectedRepoId;
  catalogRepoIdsRef.current = (catalog?.repositories ?? [])
    .map((repo) => repo.id)
    .sort()
    .join(",");
  const hostEpochRef = useRef(0);
  const pendingSelectRepoIdRef = useRef<string | null>(null);
  const hiddenAtRef = useRef<number | null>(null);
  const pendingJumpRef = useRef<PendingJump | null>(null);
  const taskCasHandlersRef = useRef<TaskCasHandlers | null>(null);
  const prdCasHandlersRef = useRef<PrdCasHandlers | null>(null);

  const errorMessage =
    errors.catalog ?? errors.snapshot ?? errors.right ?? errors.inbox ??
    (activeLens === "claims" ? errors.conflicts : null) ?? null;

  const selectEditor = useCallback((target: EditorTarget | null) => {
    rightSeqRef.current += 1;
    previewSeqRef.current += 1;
    saveSeqRef.current += 1;
    casEpochRef.current += 1;
    savingRevisionRef.current = false;
    setSavingRevision(false);
    setCasLoading(false);
    setCasConflict(null);
    setRightMode(target);
    setErrors((prev) => (prev.right === undefined ? prev : { ...prev, right: undefined }));
    if (!target) {
      loadedRightKeyRef.current = null;
      setEditorDocument(null);
      setRightLoading(false);
    }
  }, []);

  const resetRepoContext = useCallback(
    (nextRepoId: string | null, jump: PendingJump | null = null) => {
      pendingJumpRef.current = jump;
      selectionSeqRef.current += 1;
      conflictsSeqRef.current += 1;
      modalEpochRef.current += 1;
      loadedSnapshotRepoIdRef.current = null;
      modalBusyRef.current = false;
      selectEditor(null);
      setSnapshot(null);
      setSnapshotLoading(nextRepoId !== null);
      setSelectedPrdId(null);
      setConflicts(null);
      setConflictsLoading(false);
      setMergeCheckByTaskKey({});
      setPendingModal(null);
      setModalBusy(false);
      setModalRetryBlocked(false);
      setModalError(null);
      setPaletteOpen(false);
      setCreatePrdModalOpen(false);
      setErrors((prev) => ({ ...prev, snapshot: undefined, conflicts: undefined }));
      const unchanged = selectedRepoIdRef.current === nextRepoId;
      selectedRepoIdRef.current = nextRepoId;
      setSelectedRepoId(nextRepoId);
      if (unchanged && nextRepoId !== null) setRefreshTick((t) => t + 1);
    },
    [selectEditor],
  );

  const resetHostContext = useCallback(() => {
    hostEpochRef.current += 1;
    pendingSelectRepoIdRef.current = null;
    catalogSeqRef.current += 1;
    inboxSeqRef.current += 1;
    lastRepoSigsRef.current = null;
    resetRepoContext(null);
    setCatalog(null);
    setInbox(null);
    setBoardExpanded(false);
    setFrontierLog([]);
    setErrors({});
    setCatalogAuthError(false);
    setNoticeBanner(null);
    setSettingsOpen(false);
    setHostDiagnosticsOpen(false);
    setOpenRepoModalOpen(false);
    setLoading(true);
    setRefreshTick(0);
    setHostSwitchEpoch((epoch) => epoch + 1);
  }, [resetRepoContext]);

  const refreshInbox = useCallback(
    async (signal?: AbortSignal) => {
      const seq = ++inboxSeqRef.current;
      try {
        const nextInbox = await client.getInbox({ signal });
        if (!signal?.aborted && seq === inboxSeqRef.current) {
          setInbox(nextInbox);
          setErrors((prev) => (prev.inbox === undefined ? prev : { ...prev, inbox: undefined }));
        }
      } catch (err) {
        if (
          signal?.aborted ||
          seq !== inboxSeqRef.current ||
          (err as { name?: string })?.name === "AbortError"
        ) {
          return;
        }
        const message = formatError(err, "Failed to load review inbox.");
        setErrors((prev) => ({ ...prev, inbox: message }));
      }
    },
    [client],
  );

  const refreshCatalog = useCallback(
    async (source: "initial" | "manual" | "frontier" | "workspace", signal?: AbortSignal) => {
      const seq = ++catalogSeqRef.current;
      const isCurrent = () => !signal?.aborted && seq === catalogSeqRef.current;
      try {
        const next = await client.getCatalog({ signal });
        if (!isCurrent()) return null;
        setCatalog(next);
        setCatalogAuthError(false);
        setErrors((prev) => (prev.catalog === undefined ? prev : { ...prev, catalog: undefined }));

        // Open and close have their own fallback if a concurrent frontier refresh wins.
        if (source !== "workspace") {
          const current = selectedRepoIdRef.current;
          const preferred = pendingSelectRepoIdRef.current;
          const selected = resolveSelectedRepoId(next, current, preferred);
          if (selected === preferred) pendingSelectRepoIdRef.current = null;
          if (selected !== current) resetRepoContext(selected);
        }
        if (source === "frontier") setRefreshTick((t) => t + 1);
        return next;
      } catch (err) {
        if (!isCurrent()) return null;
        const authFailure = err instanceof ApiV2ClientError && (err.status === 401 || err.status === 403);
        if (source === "initial" || authFailure) {
          setCatalogAuthError(authFailure);
          setErrors((prev) => ({ ...prev, catalog: formatError(err, "Failed to load Anvil catalog.") }));
        }
        if (source === "workspace") setRefreshTick((t) => t + 1);
        return null;
      } finally {
        if (isCurrent()) setLoading(false);
      }
    },
    [client, resetRepoContext],
  );

  useEffect(() => {
    const controller = new AbortController();
    const originClient = new AnvilApiClient({
      baseUrl: "",
      bearerToken: localHostToken,
      fetchImpl: providedClient?.getFetchImpl(),
    });
    void originClient
      .getHosts({ signal: controller.signal })
      .then((directory) => {
        if (
          controller.signal.aborted ||
          !directory ||
          directory.schema_id !== "anvil.api.v2.hosts" ||
          !directory.local ||
          typeof directory.local.label !== "string" ||
          (directory.remote_hosts !== undefined && !Array.isArray(directory.remote_hosts))
        ) {
          return;
        }
        setHostStore((prev) => {
          const merged = mergeGatewayHosts(prev, directory);
          if (merged === prev) {
            return prev;
          }
          return saveHostStore(merged);
        });
      })
      .catch(() => {
        // Optional gateway discovery; standalone/older controllers omit /api/v2/hosts.
      });
    return () => controller.abort();
  }, [providedClient, localHostToken]);

  useEffect(() => {
    const controller = new AbortController();
    void refreshCatalog("initial", controller.signal).then((initial) => {
      if (initial && !controller.signal.aborted) void refreshInbox(controller.signal);
    });
    return () => controller.abort();
  }, [refreshCatalog, refreshInbox]);

  useEffect(() => {
    if (refreshTick === 0) {
      return;
    }
    const controller = new AbortController();
    void refreshInbox(controller.signal);
    return () => controller.abort();
  }, [refreshTick, refreshInbox]);

  const parsedSnapshot = useMemo(
    () => (snapshot ? parseSnapshotData(snapshot.snapshot, snapshot.workflow, snapshot.claim_telemetry) : null),
    [snapshot],
  );

  useEffect(() => {
    if (!selectedRepoId) {
      loadedSnapshotRepoIdRef.current = null;
      setSnapshot(null);
      setSnapshotLoading(false);
      return;
    }
    const seq = ++selectionSeqRef.current;
    const controller = new AbortController();
    const isInitialRepoLoad = loadedSnapshotRepoIdRef.current !== selectedRepoId;
    if (isInitialRepoLoad) {
      loadedSnapshotRepoIdRef.current = null;
      setSnapshot(null);
      setSnapshotLoading(true);
    }

    void client
      .getRepositorySnapshot(selectedRepoId, { signal: controller.signal })
      .then((nextSnapshot) => {
        if (controller.signal.aborted || seq !== selectionSeqRef.current) {
          return;
        }
        loadedSnapshotRepoIdRef.current = selectedRepoId;
        setSnapshot(nextSnapshot);
        setSnapshotLoading(false);
        setErrors((prev) => (prev.snapshot === undefined ? prev : { ...prev, snapshot: undefined }));

        const parsed = parseSnapshotData(nextSnapshot.snapshot, nextSnapshot.workflow, nextSnapshot.claim_telemetry);
        const jump = pendingJumpRef.current;
        if (jump && jump.repoId === selectedRepoId) {
          pendingJumpRef.current = null;
          setSelectedPrdId(jump.target.prdId);
          setRightMode(jump.target);
          return;
        }

        setSelectedPrdId((cur) => {
          if (cur && parsed.prds.some((prd) => prd.prd_id === cur)) {
            return cur;
          }
          return (
            parsed.prds.find((prd) => prd.prd_id === "default")?.prd_id ??
            parsed.prds[0]?.prd_id ??
            null
          );
        });
      })
      .catch((err) => {
        if (controller.signal.aborted || seq !== selectionSeqRef.current) {
          return;
        }
        if (pendingJumpRef.current?.repoId === selectedRepoId) {
          pendingJumpRef.current = null;
        }
        if (isInitialRepoLoad) {
          loadedSnapshotRepoIdRef.current = null;
          setSnapshot(null);
        }
        setSnapshotLoading(false);
        const message = formatError(err, "Failed to load repository snapshot.");
        setErrors((prev) => ({ ...prev, snapshot: message }));
      });

    return () => controller.abort();
  }, [client, selectedRepoId, refreshTick]);

  const loadEditor = useCallback(
    (repoId: string, target: EditorTarget, signal?: AbortSignal): Promise<EditorDocument> =>
      target.kind === "task"
        ? client.getTaskInspection(repoId, target.prdId, target.taskId, { signal })
        : client.getPrdDocument(repoId, target.prdId, { signal }),
    [client],
  );

  // Keep the existing editor during a refresh, but never display another target's document.
  useEffect(() => {
    if (!selectedRepoId || !rightMode) {
      loadedRightKeyRef.current = null;
      setEditorDocument(null);
      setRightLoading(false);
      return;
    }
    const targetKey = editorKey(selectedRepoId, rightMode);
    const seq = ++rightSeqRef.current;
    const controller = new AbortController();
    if (loadedRightKeyRef.current !== targetKey) {
      loadedRightKeyRef.current = null;
      setEditorDocument(null);
      setRightLoading(true);
    }

    void loadEditor(selectedRepoId, rightMode, controller.signal)
      .then((document) => {
        if (controller.signal.aborted || seq !== rightSeqRef.current) return;
        loadedRightKeyRef.current = targetKey;
        setEditorDocument(document);
        setRightLoading(false);
        setErrors((prev) => (prev.right === undefined ? prev : { ...prev, right: undefined }));
      })
      .catch((err) => {
        if (controller.signal.aborted || seq !== rightSeqRef.current) return;
        setRightLoading(false);
        const label = rightMode.kind === "task" ? "task" : "PRD";
        setErrors((prev) => ({ ...prev, right: formatError(err, `Failed to load ${label}.`) }));
      });

    return () => controller.abort();
  }, [loadEditor, selectedRepoId, rightMode, refreshTick]);

  // Claims & Conflicts lens fetch
  useEffect(() => {
    if (activeLens !== "claims" || !selectedRepoId) {
      return;
    }
    const seq = ++conflictsSeqRef.current;
    const controller = new AbortController();
    setConflictsLoading(true);
    void client
      .getConflicts(
        selectedRepoId,
        selectedPrdId ? { prd_id: selectedPrdId } : undefined,
        { signal: controller.signal },
      )
      .then((nextConflicts) => {
        if (controller.signal.aborted || seq !== conflictsSeqRef.current) {
          return;
        }
        setConflicts(nextConflicts);
        setConflictsLoading(false);
        setErrors((prev) =>
          prev.conflicts === undefined ? prev : { ...prev, conflicts: undefined },
        );
      })
      .catch((err) => {
        if (controller.signal.aborted || seq !== conflictsSeqRef.current) {
          return;
        }
        setConflictsLoading(false);
        setErrors((prev) => ({
          ...prev,
          conflicts: formatError(err, "Failed to load active claims and conflicts."),
        }));
      });
    return () => controller.abort();
  }, [client, activeLens, selectedRepoId, selectedPrdId, refreshTick]);

  const eventsUrl = useMemo(() => client.getEventsUrl(), [client]);
  const openEventsStream = useMemo<UseFrontierEventsOptions["openStream"]>(() => {
    if (createEventSource) {
      return undefined;
    }
    return (signal) => client.openEventsStream(undefined, { signal });
  }, [client, createEventSource]);
  const frontier = useFrontierEvents({
    eventsUrl,
    enabled: catalog !== null,
    openStream: openEventsStream,
    createEventSource,
    onAuthError: (err) => {
      setCatalogAuthError(true);
      setErrors((prev) => ({
        ...prev,
        catalog: formatError(err, "Authentication failed for live event stream."),
      }));
    },
    onFrontier: (event, meta) => {
      setFrontierLog((prev) => [event, ...prev].slice(0, 30));
      const nextSigs: Record<string, string> = {};
      for (const repo of event.repositories) {
        nextSigs[repo.repository_id] = JSON.stringify([
          repo.available,
          repo.event_count ?? null,
          repo.frontier_sha256 ?? null,
          repo.size_bytes ?? null,
          repo.state_revision_tag ?? null,
        ]);
      }
      const incomingIds = event.repositories
        .map((repo) => repo.repository_id)
        .sort()
        .join(",");
      const catalogChanged =
        catalogRef.current !== null && incomingIds !== catalogRepoIdsRef.current;

      const prevSigs = lastRepoSigsRef.current;
      lastRepoSigsRef.current = nextSigs;

      if (catalogChanged) {
        void refreshCatalog("frontier");
        return;
      }
      if (!prevSigs && meta?.eventType === "hello") return;
      if (prevSigs && Object.keys(prevSigs).length === event.repositories.length &&
          event.repositories.every(({ repository_id }) => prevSigs[repository_id] === nextSigs[repository_id])) {
        return;
      }
      const active = selectedRepoIdRef.current;
      if (active && loadedSnapshotRepoIdRef.current === active &&
          (!prevSigs || prevSigs[active] !== nextSigs[active])) {
        setRefreshTick((t) => t + 1);
      } else {
        void refreshInbox();
      }
    },
  });

  const handleManualRefresh = useCallback(() => {
    void refreshCatalog("manual");
    setRefreshTick((t) => t + 1);
  }, [refreshCatalog]);

  useEffect(() => {
    const onVisibilityChange = () => {
      if (document.hidden) {
        hiddenAtRef.current = Date.now();
        return;
      }
      const hiddenAt = hiddenAtRef.current;
      hiddenAtRef.current = null;
      if (hiddenAt !== null && Date.now() - hiddenAt > 3000) {
        handleManualRefresh();
      }
    };
    document.addEventListener("visibilitychange", onVisibilityChange);
    return () => document.removeEventListener("visibilitychange", onVisibilityChange);
  }, [handleManualRefresh]);

  useEffect(() => {
    if (
      catalog === null ||
      catalogAuthError ||
      (frontier.status !== "reconnecting" && frontier.status !== "offline")
    ) {
      return;
    }
    const timer = window.setInterval(() => {
      handleManualRefresh();
    }, 5000);
    return () => window.clearInterval(timer);
  }, [catalog, catalogAuthError, frontier.status, handleManualRefresh]);

  const repositories = catalog?.repositories ?? [];
  const selectedRepo = repositories.find((repo) => repo.id === selectedRepoId) ?? null;
  const repoLabelsById = useMemo(
    () => Object.fromEntries(repositories.map((repo) => [repo.id, repo.label])),
    [repositories],
  );
  const pendingCount =
    (inbox?.summary.needs_review_count ?? 0) +
    (inbox?.summary.decision_count ?? 0) +
    (inbox?.summary.closing_finding_count ?? 0);

  const handleSelectHost = useCallback(
    (hostId: string) => {
      if (modalBusyRef.current) {
        return;
      }
      const nextStore = selectActiveHost(hostStore, hostId);
      if (nextStore === hostStore) {
        return;
      }
      const saved = saveHostStore(nextStore);
      setHostStore(saved);
      resetHostContext();
    },
    [hostStore, resetHostContext],
  );

  const handleSaveHost = useCallback(
    (input: HostSaveInput): { ok: true } | { ok: false; error: string } => {
      if (modalBusyRef.current) {
        return { ok: false, error: "Wait for the active confirmation action to finish." };
      }
      const result = upsertHostProfile(
        hostStore,
        { id: input.id, label: input.label, baseUrl: input.baseUrl },
        { activate: input.activate },
      );
      if (!result.ok) {
        return result;
      }
      const saved = saveHostStore(result.state);
      setHostStore(saved);
      if (!input.keepExistingToken) {
        setHostTokens((prev) => {
          const next = { ...prev };
          if (input.bearerToken) {
            next[result.host.id] = input.bearerToken;
          } else {
            delete next[result.host.id];
          }
          return next;
        });
      }
      if (saved.activeHostId === result.host.id) {
        resetHostContext();
      }
      return { ok: true };
    },
    [hostStore, resetHostContext],
  );

  const handleRemoveHost = useCallback(
    (hostId: string): { ok: true } | { ok: false; error: string } => {
      if (modalBusyRef.current) {
        return { ok: false, error: "Wait for the active confirmation action to finish." };
      }
      const wasActive = hostStore.activeHostId === hostId;
      const result = removeHostProfile(hostStore, hostId);
      if (!result.ok) {
        return result;
      }
      const saved = saveHostStore(result.state);
      setHostStore(saved);
      setHostTokens((prev) => {
        if (!(hostId in prev)) {
          return prev;
        }
        const next = { ...prev };
        delete next[hostId];
        return next;
      });
      if (wasActive) {
        resetHostContext();
      }
      return { ok: true };
    },
    [hostStore, resetHostContext],
  );

  const handleSelectRepository = useCallback(
    (repositoryId: string) => {
      if (modalBusyRef.current) {
        return;
      }
      pendingSelectRepoIdRef.current = null;
      pendingJumpRef.current = null;
      setNoticeBanner(null);
      if (repositoryId !== selectedRepoId) {
        resetRepoContext(repositoryId);
      }
      setActiveLens((lens) => (lens === "inbox" ? "workbench" : lens));
    },
    [selectedRepoId, resetRepoContext],
  );

  const handleRepositoryOpened = useCallback(
    async (response: RepositoryOpenResponseV2) => {
      setOpenRepoModalOpen(false);
      const hostEpoch = hostEpochRef.current;
      const openedId = response.repository.id;
      pendingSelectRepoIdRef.current = openedId;
      const nextCatalog = await refreshCatalog("workspace");
      if (hostEpoch !== hostEpochRef.current) return;
      if (nextCatalog && pendingSelectRepoIdRef.current === openedId) {
        pendingSelectRepoIdRef.current = null;
      }
      if (openedId !== selectedRepoIdRef.current) {
        resetRepoContext(openedId);
      } else {
        setRefreshTick((t) => t + 1);
      }
      setActiveLens("workbench");
      setNoticeBanner(
        response.action === "opened"
          ? `Opened workspace "${response.repository.label}".`
          : `Switched to open workspace "${response.repository.label}".`,
      );
      void refreshInbox();
    },
    [refreshCatalog, resetRepoContext, refreshInbox],
  );

  const handleCloseRepository = useCallback(
    async (repo: RepositorySummaryV2) => {
      if (modalBusyRef.current) {
        return;
      }
      const hostEpoch = hostEpochRef.current;
      const wasSelected = selectedRepoIdRef.current === repo.id;
      try {
        await client.closeRepository(repo.id);
        if (hostEpoch !== hostEpochRef.current) {
          return;
        }
        if (pendingSelectRepoIdRef.current === repo.id) {
          pendingSelectRepoIdRef.current = null;
        }
        const nextCatalog = await refreshCatalog("workspace");
        if (hostEpoch !== hostEpochRef.current) return;
        if (selectedRepoIdRef.current === repo.id) {
          const remainingRepos =
            nextCatalog?.repositories ??
            (catalogRef.current?.repositories ?? []).filter((item) => item.id !== repo.id);
          const nextFallback =
            remainingRepos.find((item) => item.writable)?.id ??
            remainingRepos[0]?.id ??
            null;
          resetRepoContext(nextFallback);
        } else if (wasSelected) {
          setRefreshTick((t) => t + 1);
        }
        setNoticeBanner(`Closed workspace "${repo.label}" (files kept on disk).`);
        void refreshInbox();
      } catch (err) {
        if (hostEpoch !== hostEpochRef.current) {
          return;
        }
        setErrors((prev) => ({
          ...prev,
          catalog: formatError(err, `Failed to close workspace "${repo.label}".`),
        }));
      }
    },
    [client, refreshCatalog, resetRepoContext, refreshInbox],
  );

  const handleSelectPrd = useCallback((prdId: string) => {
    pendingJumpRef.current = null;
    setNoticeBanner(null);
    setSelectedPrdId(prdId);
    selectEditor(null);
  }, [selectEditor]);

  const handleOpenPrdEditor = useCallback((prdId: string) => {
    setBoardExpanded(false);
    setNoticeBanner(null);
    selectEditor({ kind: "prd", prdId });
  }, [selectEditor]);

  const handleSelectTask = useCallback((task: TaskEntry) => {
    setNoticeBanner(null);
    selectEditor({ kind: "task", prdId: task.prd_id, taskId: task.task_id });
  }, [selectEditor]);

  function openInboxTarget(repoId: string, prdId: string, taskId?: string) {
    const target: EditorTarget = taskId ? { kind: "task", prdId, taskId } : { kind: "prd", prdId };
    setNoticeBanner(null);
    if (repoId === selectedRepoId) {
      pendingJumpRef.current = null;
      setSelectedPrdId(prdId);
      selectEditor(target);
    } else {
      resetRepoContext(repoId, { repoId, target });
    }
    setActiveLens("workbench");
  }

  const handleDecideClosingFinding = useCallback(
    async (
      item: InboxClosingFindingItemV2,
      decision: ClosingFindingDecisionRequestV2["decision"],
      reason: string,
    ): Promise<ClosingFindingDecisionOutcomeV2> => {
      const outcome = await client.decideClosingFinding(
        item.repository_id,
        normalizePrdTargetKey(item.prd_id),
        item.finding_id,
        {
          review_id: item.review_id,
          finding_id: item.finding_id,
          decision,
          reason,
        },
      );
      setRefreshTick((t) => t + 1);
      return outcome;
    },
    [client],
  );

  const handleAnswerQuestion = useCallback(
    async (
      item: InboxQuestionItemV2,
      decision: QuestionAnswerRequestV2["decision"],
      answer: string,
    ): Promise<QuestionAnswerOutcomeV2> => {
      const outcome = await client.answerQuestion(item.repository_id, item.question_id, {
        decision,
        answer,
      });
      setRefreshTick((t) => t + 1);
      return outcome;
    },
    [client],
  );

  async function requestPreview(
    target: PreviewTarget,
    load: (repoId: string) => Promise<ConfirmModalPreview>,
    fallback: string,
  ) {
    if (!selectedRepoId || modalBusyRef.current) return;
    const previewSeq = ++previewSeqRef.current;
    setNoticeBanner(null);
    setModalError(null);
    setModalRetryBlocked(false);
    try {
      const preview = await load(selectedRepoId);
      if (previewSeq === previewSeqRef.current && !modalBusyRef.current) {
        setPendingModal({ ...target, repoId: selectedRepoId, preview });
      }
    } catch (err) {
      if (previewSeq === previewSeqRef.current) setNoticeBanner(formatError(err, fallback));
    }
  }

  function requestTransition(task: TaskEntry, action: TaskActionId, taskVersion: string) {
    const { prd_id: prdId, task_id: taskId } = task;
    return requestPreview(
      { kind: "task", prdId, taskId, action },
      (repoId) => client.previewTaskAction(repoId, prdId, taskId, { action, task_version: taskVersion }),
      "Could not create transition preview.",
    );
  }

  function handleRequestClaimRenew(prdId: string, taskId: string, claimId?: string) {
    return requestPreview(
      { kind: "claim_renew", prdId, taskId },
      (repoId) => client.previewClaimRenew(repoId, prdId, taskId, claimId ? { claim_id: claimId } : {}),
      "Could not preview claim renewal.",
    );
  }

  function handleRequestCreatePrd(request: PrdCreatePreviewRequestV2) {
    return requestPreview(
      { kind: "prd_create", prdId: request.prd_id },
      (repoId) => client.previewPrdCreate(repoId, request),
      "Could not preview PRD creation.",
    );
  }

  function handleRequestPlan(prdId: string) {
    return requestPreview(
      { kind: "plan", prdId },
      (repoId) => client.previewPlan(repoId, { prd_id: prdId }),
      "Could not preview PRD planning.",
    );
  }

  function handleRequestPrdAction(action: PrdActionPreviewRequestV2) {
    if (!prdDocument) return;
    const prdId = prdDocument.prd_id;
    return requestPreview(
      { kind: "prd_action", prdId, action },
      (repoId) => client.previewPrdAction(repoId, prdId, action),
      "Could not preview PRD action.",
    );
  }

  async function handleRunMergeCheck(prdId: string, taskId: string) {
    if (!selectedRepoId) return;
    const key = `${selectedRepoId}:${prdId}:${taskId}`;
    const pending = { status: "loading" } as const;
    setMergeCheckByTaskKey((prev) => ({ ...prev, [key]: pending }));
    let next: MergeCheckState;
    try {
      const result = await client.getMergeCheck(selectedRepoId, prdId, taskId);
      next = { status: "success", result };
    } catch (err) {
      next = { status: "error", error: formatError(err, "Failed to run merge check.") };
    }
    // A newer check or a workspace reset has already replaced this request.
    setMergeCheckByTaskKey((prev) => (prev[key] === pending ? { ...prev, [key]: next } : prev));
  }

  const handleConfirmModal = useCallback(
    async (payload: ActionConfirmation) => {
      if (!pendingModal || modalBusyRef.current || modalRetryBlocked) {
        return;
      }
      const { repoId, prdId } = pendingModal;
      const confirmation = { preview_id: payload.preview_id, confirmed: true as const };
      const confirmEpoch = ++modalEpochRef.current;
      modalBusyRef.current = true;
      setModalBusy(true);
      setModalError(null);
      try {
        if (pendingModal.kind === "task") {
          await client.confirmTaskAction(
            repoId,
            prdId,
            pendingModal.taskId,
            payload,
            { expectedAction: pendingModal.action },
          );
        } else if (pendingModal.kind === "prd_action") {
          const updatedPrd = await client.confirmPrdAction(
            repoId,
            prdId,
            {
              ...confirmation,
              ...(pendingModal.action.action === "resolve_decision"
                ? pendingModal.action.resolution
                  ? { resolution: pendingModal.action.resolution }
                  : {}
                : payload.reason
                  ? { notes: payload.reason }
                  : {}),
            },
          );
          if (confirmEpoch === modalEpochRef.current) {
            setEditorDocument(updatedPrd);
          }
        } else if (pendingModal.kind === "prd_create") {
          const createdPrd = await client.confirmPrdCreate(repoId, confirmation);
          if (confirmEpoch === modalEpochRef.current) {
            setSelectedPrdId(createdPrd.prd_id);
            setEditorDocument(createdPrd);
            setRightMode({ kind: "prd", prdId: createdPrd.prd_id });
            setActiveLens("workbench");
            setNoticeBanner(`Created PRD ${createdPrd.prd_id}.`);
          }
        } else if (pendingModal.kind === "plan") {
          const planOutcome = await client.confirmPlan(repoId, confirmation);
          if (confirmEpoch === modalEpochRef.current) {
            setNoticeBanner(
              `Planned ${planOutcome.tasks} task(s) across ${planOutcome.features} feature(s) in ${planOutcome.prd_id}.`,
            );
          }
        } else if (pendingModal.kind === "claim_renew") {
          const { taskId } = pendingModal;
          const renewal = await client.confirmClaimRenew(repoId, prdId, taskId, confirmation);
          if (confirmEpoch !== modalEpochRef.current) return;
          const taskKey = `${prdId}:${taskId}`;
          const telemetry = {
            lease_expires_at: renewal.lease_expires_at,
            last_heartbeat_at: renewal.last_heartbeat_at,
            last_renewed_at: renewal.last_renewed_at ?? renewal.last_heartbeat_at,
            renewal_count: renewal.renewal_count,
          };
          setSnapshot((prev) => {
            const claim = prev?.claim_telemetry?.[taskKey];
            if (prev?.repository.id !== repoId || claim?.claim_id !== renewal.claim_id) return prev;
            return {
              ...prev,
              claim_telemetry: { ...prev.claim_telemetry, [taskKey]: { ...claim, ...telemetry } },
            };
          });
          setEditorDocument((prev) => {
            if (!prev || !("task_id" in prev) || prev.repository_id !== repoId ||
                prev.prd_id !== prdId || prev.task_id !== taskId ||
                prev.claim_telemetry?.claim_id !== renewal.claim_id) return prev;
            return { ...prev, claim_telemetry: { ...prev.claim_telemetry, ...telemetry } };
          });
          setConflicts((prev) => {
            if (prev?.repository_id !== repoId || !prev.active_claims) return prev;
            return {
              ...prev,
              active_claims: prev.active_claims.map((claim) =>
                claim.claim_id === renewal.claim_id ? { ...claim, ...telemetry } : claim,
              ),
            };
          });
        }
        if (confirmEpoch !== modalEpochRef.current) {
          return;
        }
        modalBusyRef.current = false;
        setPendingModal(null);
        setModalBusy(false);
        setModalRetryBlocked(false);
        setRefreshTick((t) => t + 1);
      } catch (err) {
        if (confirmEpoch !== modalEpochRef.current) {
          return;
        }
        modalBusyRef.current = false;
        setModalBusy(false);
        if (err instanceof ApiV2ClientError && err.isOutcomeUnknown) {
          setModalRetryBlocked(true);
          setModalError(
            "409 outcome_unknown: Refreshing canonical state before allowing another retry.",
          );
          setRefreshTick((t) => t + 1);
        } else if (err instanceof ApiV2ClientError && err.status === 409) {
          setModalRetryBlocked(true);
          setModalError(
            `${err.code}: ${err.message} Cancel and request a fresh preview before retrying.`,
          );
          setRefreshTick((t) => t + 1);
        } else {
          setModalError(formatError(err, "Confirmation failed."));
        }
      }
    },
    [client, pendingModal, modalRetryBlocked],
  );

  const saveRevision = useCallback(async function saveRevision<Result extends EditorDocument>(
    target: EditorTarget,
    attemptedRevision: number,
    localPreview: string,
    save: (repoId: string) => Promise<Result>,
    onSaved: (updated: Result) => void,
  ) {
    if (!selectedRepoId || savingRevisionRef.current) return;
    const targetKey = editorKey(selectedRepoId, target);
    const saveSeq = ++saveSeqRef.current;
    const isCurrent = () => saveSeq === saveSeqRef.current && loadedRightKeyRef.current === targetKey;
    savingRevisionRef.current = true;
    setSavingRevision(true);
    setNoticeBanner(null);
    try {
      const updated = await save(selectedRepoId);
      if (!isCurrent()) return;
      setEditorDocument(updated);
      setCasConflict(null);
      onSaved(updated);
      setRefreshTick((t) => t + 1);
    } catch (err) {
      if (!isCurrent()) return;
      if (err instanceof ApiV2ClientError && err.status === 409) {
        casEpochRef.current += 1;
        setCasConflict({
          targetKind: target.kind,
          targetLabel: target.kind === "task" ? `${target.prdId}:${target.taskId}` : `PRD:${target.prdId}`,
          code: err.code,
          message: err.message,
          attemptedRevision,
          reloaded: false,
          localPreview,
        });
      } else {
        const label = target.kind === "task" ? "task" : "PRD";
        setNoticeBanner(formatError(err, `Failed to save ${label} revision.`));
      }
    } finally {
      if (saveSeq === saveSeqRef.current) {
        savingRevisionRef.current = false;
        setSavingRevision(false);
      }
    }
  }, [selectedRepoId]);

  const handleSaveTaskRevision = useCallback(
    (request: TaskReviseRequestV2, onSaved: (task: TaskInspectionResponseV2) => void, summary: string) => {
      if (!taskInspection) return;
      const { prd_id: prdId, task_id: taskId } = taskInspection;
      return saveRevision(
        { kind: "task", prdId, taskId }, request.expected_revision, summary,
        (repoId) => client.reviseTask(repoId, prdId, taskId, request),
        onSaved,
      );
    },
    [client, taskInspection, saveRevision],
  );

  const handleSavePrdRevision = useCallback(
    (request: PrdReviseRequestV2, onSaved: (prd: PrdDocumentResponseV2) => void, summary: string) => {
      if (!prdDocument) return;
      const prdId = prdDocument.prd_id;
      return saveRevision(
        { kind: "prd", prdId }, request.expected_revision, summary,
        (repoId) => client.revisePrd(repoId, prdId, request),
        onSaved,
      );
    },
    [client, prdDocument, saveRevision],
  );

  const handleReloadCasServer = useCallback(async () => {
    if (!selectedRepoId || !casConflict || !rightMode || rightMode.kind !== casConflict.targetKind) return;
    const targetKey = editorKey(selectedRepoId, rightMode);
    const reloadEpoch = ++casEpochRef.current;
    setCasLoading(true);
    try {
      const latest = await loadEditor(selectedRepoId, rightMode);
      if (casEpochRef.current !== reloadEpoch || loadedRightKeyRef.current !== targetKey) return;
      const serverEditable = "task_id" in latest ? latest.editable : getVerifiedPrdDigest(latest) !== null;
      const serverPreview = "task_id" in latest
        ? formatTaskCasSummary(extractTaskDraft(latest.task, latest.task_id))
        : serverEditable
          ? (latest.markdown ?? "")
          : "Verified submitted Markdown is unavailable for this revision.";
      setCasConflict({
        ...casConflict,
        latest,
        reloaded: true,
        serverEditable,
        latestRevision: latest.revision,
        serverPreview,
      });
    } catch (err) {
      if (casEpochRef.current !== reloadEpoch) return;
      setNoticeBanner(formatError(err, "Failed to reload latest server state."));
      setCasConflict(null);
    } finally {
      if (casEpochRef.current === reloadEpoch) setCasLoading(false);
    }
  }, [loadEditor, selectedRepoId, casConflict, rightMode]);

  const handleAdoptCasServer = useCallback(() => {
    const latest = casConflict?.latest;
    if (!latest) return;
    setEditorDocument(latest);
    if ("task_id" in latest) {
      taskCasHandlersRef.current?.adoptServer(latest);
    } else {
      prdCasHandlersRef.current?.adoptServer(latest);
    }
    setCasConflict(null);
    setRefreshTick((t) => t + 1);
  }, [casConflict]);

  const handleRetryCasSave = useCallback(() => {
    const latest = casConflict?.latest;
    if (!latest) return;
    if ("task_id" in latest) {
      const retry = taskCasHandlersRef.current?.getRetryRequest(latest);
      if (!retry) return;
      setCasConflict(null);
      void handleSaveTaskRevision(retry.request, retry.applySaved, retry.localSummary);
    } else if (prdCasHandlersRef.current) {
      // A PRD reconciliation binds the draft to the verified revision. Save remains explicit.
      setEditorDocument(latest);
      prdCasHandlersRef.current.rebindToLatest(latest);
      setCasConflict(null);
    }
  }, [casConflict, handleSaveTaskRevision]);

  function handleTaskActionForTarget(prdId: string, taskId: string, actionId: string) {
    if (!parsedSnapshot) return;
    const key = `${prdId}:${taskId}`;
    const task = parsedSnapshot.tasks.find((entry) => entry.key === key);
    const version = parsedSnapshot.versions[key];
    const inspected = taskInspection?.prd_id === prdId && taskInspection.task_id === taskId
      ? taskInspection
      : null;
    const available = parsedSnapshot.actionsByTask[key]?.some((action) => action.id === actionId)
      || inspected?.actions.some((action) => action.id === actionId);
    const sessionId = inspected?.claim_telemetry?.session_id ?? snapshot?.claim_telemetry?.[key]?.session_id;
    if (!task || !version || !available || !isWebTaskAction(actionId, sessionId)) {
      setNoticeBanner("Current action metadata is unavailable; refresh state and retry.");
      return;
    }
    void requestTransition(task, actionId, version);
  }

  const handleCancelModal = useCallback(() => {
    if (modalBusyRef.current) {
      return;
    }
    previewSeqRef.current += 1;
    modalEpochRef.current += 1;
    setPendingModal(null);
    setModalError(null);
    setModalRetryBlocked(false);
  }, []);

  const selectedTaskKey =
    rightMode?.kind === "task" ? `${rightMode.prdId}:${rightMode.taskId}` : null;

  const unplannedList = parsedSnapshot?.prds.some((prd) => prd.unplanned && prd.prd_id === selectedPrdId) ?? false;
  const visiblePrdTasks = useMemo(() => {
    const all = parsedSnapshot?.tasks ?? [];
    if (!selectedPrdId) {
      return all;
    }
    return all.filter((task) => task.prd_id === selectedPrdId);
  }, [parsedSnapshot, selectedPrdId]);

  const globalShortcutsDisabled =
    pendingModal !== null ||
    casConflict !== null ||
    settingsOpen ||
    hostManagerOpen ||
    hostDiagnosticsOpen ||
    createPrdModalOpen ||
    openRepoModalOpen;

  useLayoutEffect(() => {
    if (globalShortcutsDisabled) {
      return;
    }
    const handleGlobalShortcuts = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setPaletteOpen((prev) => !prev);
        return;
      }
      if (
        event.key === "Escape" &&
        !paletteOpen &&
        activeLens === "workbench" &&
        boardExpanded
      ) {
        event.preventDefault();
        setBoardExpanded(false);
        return;
      }
      if (
        paletteOpen ||
        activeLens !== "workbench" ||
        event.metaKey ||
        event.ctrlKey ||
        event.altKey ||
        event.shiftKey
      ) {
        return;
      }
      const target = event.target as HTMLElement | null;
      const tag = target?.tagName?.toUpperCase() ?? "";
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || target?.isContentEditable) {
        return;
      }
      if (visiblePrdTasks.length === 0) {
        return;
      }
      if (event.key === "j" || event.key === "k") {
        event.preventDefault();
        const currentIndex = selectedTaskKey
          ? visiblePrdTasks.findIndex((item) => item.key === selectedTaskKey)
          : -1;
        const nextIndex =
          event.key === "j"
            ? currentIndex < 0
              ? 0
              : Math.min(visiblePrdTasks.length - 1, currentIndex + 1)
            : currentIndex <= 0
              ? 0
              : currentIndex - 1;
        const targetTask = visiblePrdTasks[nextIndex];
        if (targetTask) {
          handleSelectTask(targetTask);
        }
      }
    };
    window.addEventListener("keydown", handleGlobalShortcuts);
    return () => window.removeEventListener("keydown", handleGlobalShortcuts);
  }, [
    globalShortcutsDisabled,
    paletteOpen,
    activeLens,
    boardExpanded,
    visiblePrdTasks,
    selectedTaskKey,
    handleSelectTask,
  ]);

  const paletteItems: CommandPaletteItem[] = useMemo(() => {
    const items: CommandPaletteItem[] = [
      {
        id: "lens-workbench",
        label: "Open Workspace",
        category: "Lens",
        onSelect: () => setActiveLens("workbench"),
      },
      {
        id: "lens-inbox",
        label: "Open Cross-Repo Review Inbox",
        category: "Lens",
        onSelect: () => setActiveLens("inbox"),
      },
      {
        id: "lens-claims",
        label: "Open Active Claims & Conflicts",
        category: "Lens",
        onSelect: () => setActiveLens("claims"),
      },
      {
        id: "lens-events",
        label: "Open Event Frontier",
        category: "Lens",
        onSelect: () => setActiveLens("events"),
      },
      ...(catalog?.workflow.enabled
        ? [
            {
              id: "action-open-workspace",
              label: "Open Repository / Workspace...",
              category: "Repository",
              onSelect: () => setOpenRepoModalOpen(true),
            },
          ]
        : []),
      {
        id: "action-hosts",
        label: "Manage Host Profiles / Switch Host",
        category: "Host",
        onSelect: () => setHostManagerOpen(true),
      },
      {
        id: "action-host-diagnostics",
        label: "Host Config & Logs — Inspect controller diagnostics",
        category: "Host",
        onSelect: () => setHostDiagnosticsOpen(true),
      },
      {
        id: "action-settings",
        label: "Open Global Settings",
        category: "Preference",
        onSelect: () => setSettingsOpen(true),
      },
      {
        id: "action-theme",
        label: `Switch Theme (current: ${resolvedTheme})`,
        category: "Preference",
        onSelect: toggleTheme,
      },
    ];
    if (parsedSnapshot?.workflowEnabled) {
      items.push({
        id: "action-create-prd",
        label: "Create New Named PRD",
        category: "Overseer",
        onSelect: () => setCreatePrdModalOpen(true),
      });
    }
    for (const host of hostStore.hosts) {
      if (host.id !== activeHost.id) {
        items.push({
          id: `host-${host.id}`,
          label: `Switch Host: ${host.label} (${host.baseUrl})`,
          category: "Host",
          onSelect: () => handleSelectHost(host.id),
        });
      }
    }
    for (const repo of repositories) {
      items.push({
        id: `repo-${repo.id}`,
        label: `Switch Repository: ${repo.label}`,
        category: "Repository",
        onSelect: () => handleSelectRepository(repo.id),
      });
    }
    for (const prd of parsedSnapshot?.prds ?? []) {
      if (prd.unplanned) continue;
      items.push({
        id: `prd-${prd.prd_id}`,
        label: `Edit PRD: ${prd.title} (${prd.prd_id})`,
        category: "PRD",
        onSelect: () => {
          handleSelectPrd(prd.prd_id);
          handleOpenPrdEditor(prd.prd_id);
          setActiveLens("workbench");
        },
      });
    }
    for (const task of parsedSnapshot?.tasks ?? []) {
      items.push({
        id: `task-${task.key}`,
        label: `${task.id} — ${task.title}`,
        category: `${task.unplanned ? "Unplanned" : "Task"} (${task.status})`,
        onSelect: () => {
          setSelectedPrdId(task.prd_id);
          handleSelectTask(task);
          setActiveLens("workbench");
        },
      });
    }
    return items;
  }, [
    resolvedTheme,
    toggleTheme,
    catalog?.workflow.enabled,
    hostStore.hosts,
    activeHost.id,
    handleSelectHost,
    repositories,
    parsedSnapshot,
    handleSelectRepository,
    handleSelectPrd,
    handleOpenPrdEditor,
    handleSelectTask,
  ]);

  const releasableTaskKeys = useMemo(() => {
    const keys = new Set<string>();
    for (const [taskKey, actions] of Object.entries(parsedSnapshot?.actionsByTask ?? {})) {
      if (actions.some((action) => action.id === "release")) {
        keys.add(taskKey);
      }
    }
    return keys;
  }, [parsedSnapshot]);

  const writableRepoIds = useMemo(() => {
    const ids = new Set<string>();
    if (catalog?.workflow.enabled) {
      for (const repo of repositories) {
        if (repo.writable && repo.native_writer) {
          ids.add(repo.id);
        }
      }
    }
    return ids;
  }, [catalog?.workflow.enabled, repositories]);

  const leftPane =
    activeLens === "inbox" ? (
      <ReviewInbox
        key={`inbox-${activeHost.id}-${hostSwitchEpoch}`}
        inbox={inbox}
        loading={loading}
        onRefresh={() => {
          void refreshInbox();
        }}
        onOpenTask={openInboxTarget}
        onOpenDecision={openInboxTarget}
        writableRepoIds={writableRepoIds}
        onDecideClosingFinding={
          catalog?.workflow.enabled ? handleDecideClosingFinding : undefined
        }
        onAnswerQuestion={
          catalog?.workflow.enabled ? handleAnswerQuestion : undefined
        }
      />
    ) : activeLens === "claims" ? (
      <ClaimsLens
        repositoryId={selectedRepoId}
        selectedPrdId={selectedPrdId}
        unplanned={unplannedList}
        conflicts={conflicts}
        loading={conflictsLoading}
        workflowEnabled={parsedSnapshot?.workflowEnabled ?? false}
        releasableTaskKeys={releasableTaskKeys}
        mergeCheckByTaskKey={mergeCheckByTaskKey}
        onRefresh={() => setRefreshTick((t) => t + 1)}
        onOpenTask={(prdId, taskId) => {
          setSelectedPrdId(prdId);
          selectEditor({ kind: "task", prdId, taskId });
          setActiveLens("workbench");
        }}
        onRenewClaim={handleRequestClaimRenew}
        onReleaseClaim={(prdId, taskId) => {
          handleTaskActionForTarget(prdId, taskId, "release");
        }}
        onCheckMerge={handleRunMergeCheck}
      />
    ) : activeLens === "events" ? (
      <EventFrontierLens
        status={frontier.status}
        events={frontierLog}
        repoLabelsById={repoLabelsById}
      />
    ) : (
      <LeftPane
        repositoryId={selectedRepoId}
        repositoryLabel={selectedRepo?.label ?? "Repository"}
        parsedSnapshot={parsedSnapshot}
        taskRevisions={snapshot?.task_revisions ?? {}}
        claimTelemetry={snapshot?.claim_telemetry ?? {}}
        loading={loading || snapshotLoading}
        selectedPrdId={selectedPrdId}
        selectedTaskKey={selectedTaskKey}
        boardExpanded={boardExpanded}
        onToggleBoardExpanded={() => setBoardExpanded((prev) => !prev)}
        onViewModeChange={(mode) => {
          if (mode !== "columns") {
            setBoardExpanded(false);
          }
        }}
        onSelectPrd={handleSelectPrd}
        onOpenPrdEditor={handleOpenPrdEditor}
        onOpenCreatePrd={() => setCreatePrdModalOpen(true)}
        onRequestPlan={handleRequestPlan}
        onSelectTask={handleSelectTask}
        onRequestTransition={(task, action, version) => {
          void requestTransition(task, action.id, version);
        }}
        onRefuseTransition={(msg) => setNoticeBanner(msg)}
      />
    );

  const handleRegisterTaskCasHandlers = useCallback((handlers: TaskCasHandlers | null) => {
    taskCasHandlersRef.current = handlers;
  }, []);
  const handleRegisterPrdCasHandlers = useCallback((handlers: PrdCasHandlers | null) => {
    prdCasHandlersRef.current = handlers;
  }, []);

  const anyModalOpen = globalShortcutsDisabled || paletteOpen;

  const currentTaskScopeKey =
    selectedRepoId && taskInspection
      ? `${selectedRepoId}:${taskInspection.prd_id}:${taskInspection.task_id}`
      : null;

  const rightPane = (
    <div className="pane-card right-pane-card">
      {rightLoading ? (
        <p className="pane-muted">Loading details...</p>
      ) : taskInspection && selectedRepoId ? (
        <TaskEditor
          key={`${selectedRepoId}:${taskInspection.prd_id}:${taskInspection.task_id}`}
          repositoryId={selectedRepoId}
          inspection={taskInspection}
          workflowEnabled={parsedSnapshot?.workflowEnabled ?? false}
          saving={savingRevision}
          shortcutDisabled={anyModalOpen}
          snapshotClaimTelemetry={
            snapshot?.claim_telemetry?.[
              `${taskInspection.prd_id}:${taskInspection.task_id}`
            ] ?? null
          }
          mergeCheck={currentTaskScopeKey ? mergeCheckByTaskKey[currentTaskScopeKey] : undefined}
          onSaveRevision={handleSaveTaskRevision}
          onRequestAction={(actionId) => handleTaskActionForTarget(taskInspection.prd_id, taskInspection.task_id, actionId)}
          onRenewClaim={(claimId) => {
            void handleRequestClaimRenew(taskInspection.prd_id, taskInspection.task_id, claimId);
          }}
          onCheckMerge={() => {
            void handleRunMergeCheck(taskInspection.prd_id, taskInspection.task_id);
          }}
          onRegisterCasHandlers={handleRegisterTaskCasHandlers}
        />
      ) : prdDocument && selectedRepoId ? (
        <PrdEditor
          key={`${selectedRepoId}:${prdDocument.prd_id}`}
          repositoryId={selectedRepoId}
          prd={prdDocument}
          workflowEnabled={parsedSnapshot?.workflowEnabled ?? false}
          saving={savingRevision}
          shortcutDisabled={anyModalOpen}
          onSavePrd={handleSavePrdRevision}
          onRequestPrdAction={handleRequestPrdAction}
          onRegisterCasHandlers={handleRegisterPrdCasHandlers}
        />
      ) : (
        <div>
          <h2 className="pane-heading">Task &amp; PRD Cockpit</h2>
          <p className="pane-muted">
            Select a task or click Edit PRD in the left pane to inspect details, edit specs, and
            review proofs. Use <code>j</code>/<code>k</code> to step tasks or{" "}
            <code>⌘K</code> for command palette.
          </p>
        </div>
      )}
    </div>
  );

  return (
    <div className="workbench-shell" data-theme={resolvedTheme}>
      <NavigationRail
        hosts={hostStore.hosts}
        activeHostId={activeHost.id}
        activeHostHasToken={Boolean(activeHostToken)}
        repositories={repositories}
        selectedRepoId={selectedRepoId}
        activeLens={activeLens}
        inboxPendingCount={pendingCount}
        frontierStatus={frontier.status}
        theme={resolvedTheme}
        canWrite={Boolean(catalog?.workflow.enabled)}
        onSelectHost={handleSelectHost}
        onOpenHostManager={() => setHostManagerOpen(true)}
        onOpenHostDiagnostics={() => setHostDiagnosticsOpen(true)}
        onOpenWorkspaceModal={() => setOpenRepoModalOpen(true)}
        onCloseRepository={handleCloseRepository}
        onSelectInbox={() => {
          previewSeqRef.current += 1;
          setBoardExpanded(false);
          setActiveLens("inbox");
        }}
        onSelectRepository={handleSelectRepository}
        onSelectLens={(lens) => {
          previewSeqRef.current += 1;
          setNoticeBanner(null);
          if (lens !== "workbench") {
            setBoardExpanded(false);
          }
          setActiveLens(lens);
        }}
        onToggleTheme={toggleTheme}
        onOpenSettings={() => setSettingsOpen(true)}
      />
      <main className="workbench-main">
        <header className="titlebar">
          <div className="titlebar-title">
            <span>{selectedRepo ? selectedRepo.label : "Anvil Workbench"}</span>
            <span className="titlebar-subtitle">
              {catalog ? `${activeHost.label} · ${catalog.machine.label}` : activeHost.label}
            </span>
          </div>
          <div className="titlebar-actions">
            {catalog && (
              <span
                className="live-pill"
                title={`Change watcher status: ${frontier.status}`}
                aria-label={`Change watcher: ${frontier.status}`}
              >
                <span className="frontier-dot" data-status={frontier.status} aria-hidden="true" />
                <span>
                  {frontier.status === "connected"
                    ? "Live"
                    : frontier.status === "reconnecting"
                      ? "Reconnecting"
                      : frontier.status === "offline"
                        ? "Offline"
                        : "Connecting"}
                </span>
              </span>
            )}
            <button
              type="button"
              className="btn-secondary"
              onClick={handleManualRefresh}
              aria-label="Refresh workbench"
            >
              Refresh
            </button>
            <button
              type="button"
              className="btn-secondary"
              onClick={() => setPaletteOpen(true)}
              aria-label="Open command palette"
            >
              ⌘K Jump
            </button>
            {catalog && (
              <span className={`mode-badge ${catalog.workflow.enabled ? "is-writable" : ""}`}>
                {catalog.workflow.enabled
                  ? `write: ${catalog.workflow.actor ?? "operator"}`
                  : "read-only"}
              </span>
            )}
          </div>
        </header>

        {errorMessage && (
          <div className="status-banner" role="alert">
            <span>{errorMessage}</span>
            {catalogAuthError && (
              <button
                type="button"
                className="btn-secondary"
                onClick={() => setHostManagerOpen(true)}
              >
                Configure Host Auth
              </button>
            )}
          </div>
        )}
        {noticeBanner && (
          <div className="notice-banner" role="status">
            <span>{noticeBanner}</span>
            <button
              type="button"
              className="btn-ghost"
              onClick={() => setNoticeBanner(null)}
              aria-label="Dismiss notice"
            >
              Dismiss
            </button>
          </div>
        )}

        <SplitPane
          left={leftPane}
          right={rightPane}
          hideRight={activeLens === "workbench" && boardExpanded}
        />
      </main>

      <ActionConfirmModal
        preview={pendingModal?.preview ?? null}
        busy={modalBusy}
        confirmDisabled={modalRetryBlocked}
        error={modalError}
        onCancel={handleCancelModal}
        onConfirm={handleConfirmModal}
      />

      <CasConfirmModal
        conflict={casConflict}
        busy={casLoading || savingRevision}
        onReloadServer={handleReloadCasServer}
        onAdoptServer={handleAdoptCasServer}
        onRetrySave={handleRetryCasSave}
        onClose={() => {
          if (!casLoading && !savingRevision) {
            setCasConflict(null);
          }
        }}
      />

      <CommandPalette
        open={paletteOpen}
        items={paletteItems}
        onClose={() => setPaletteOpen(false)}
      />

      <SettingsModal
        key={hostSwitchEpoch}
        open={settingsOpen}
        client={client}
        onClose={() => setSettingsOpen(false)}
      />

      <HostManagerModal
        open={hostManagerOpen}
        hosts={hostStore.hosts}
        activeHostId={activeHost.id}
        tokens={hostTokens}
        onClose={() => setHostManagerOpen(false)}
        onSelectHost={handleSelectHost}
        onSaveHost={handleSaveHost}
        onRemoveHost={handleRemoveHost}
      />

      <HostDiagnosticsModal
        key={`host-diag-${hostSwitchEpoch}`}
        open={hostDiagnosticsOpen}
        client={client}
        activeHost={activeHost}
        activeHostHasToken={Boolean(activeHostToken)}
        onClose={() => setHostDiagnosticsOpen(false)}
      />

      <CreatePrdModal
        open={createPrdModalOpen}
        onClose={() => setCreatePrdModalOpen(false)}
        onPreviewCreatePrd={handleRequestCreatePrd}
      />

      <OpenRepositoryModal
        key={`open-repo-${hostSwitchEpoch}`}
        open={openRepoModalOpen}
        client={client}
        activeHostLabel={activeHost.label}
        onClose={() => setOpenRepoModalOpen(false)}
        onOpened={handleRepositoryOpened}
      />
    </div>
  );
}
export default App;
