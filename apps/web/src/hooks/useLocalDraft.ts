import { useCallback, useLayoutEffect, useMemo, useRef, useState } from "react";

interface StoredDraftEnvelope<T> {
  baseRevision: number | null;
  baseDigest?: string | null;
  updatedAt: string;
  value: T;
}

export function buildTaskDraftKey(repositoryId: string, prdId: string, taskId: string): string {
  return `anvil:draft:task:${repositoryId}:${prdId}:${taskId}`;
}

export function buildPrdDraftKey(repositoryId: string, prdId: string): string {
  return `anvil:draft:prd:${repositoryId}:${prdId}`;
}

function normalizeDigest(value: unknown): string | null {
  return typeof value === "string" && value.trim().length > 0 ? value.trim() : null;
}

function readStoredDraft<T>(
  key: string,
  allowMissingBase: boolean,
): StoredDraftEnvelope<T> | null {
  if (typeof window === "undefined") {
    return null;
  }
  try {
    const raw = window.localStorage.getItem(key);
    if (!raw) {
      return null;
    }
    const parsed = JSON.parse(raw) as Partial<StoredDraftEnvelope<T>> | null;
    if (parsed && typeof parsed === "object" && "value" in parsed) {
      const baseRevision =
        typeof parsed.baseRevision === "number" && Number.isFinite(parsed.baseRevision)
          ? parsed.baseRevision
          : null;
      if (baseRevision === null && !allowMissingBase) {
        return null;
      }
      return {
        baseRevision,
        baseDigest: normalizeDigest(parsed.baseDigest),
        updatedAt: typeof parsed.updatedAt === "string" ? parsed.updatedAt : "",
        value: parsed.value as T,
      };
    }
  } catch {
    // Ignore storage read/JSON errors gracefully.
  }
  return null;
}

function writeStoredDraft<T>(key: string, envelope: StoredDraftEnvelope<T>): void {
  if (typeof window === "undefined") {
    return;
  }
  try {
    window.localStorage.setItem(key, JSON.stringify(envelope));
  } catch {
    // Ignore storage quota or private-mode errors gracefully.
  }
}

function removeStoredDraft(key: string): void {
  if (typeof window === "undefined") {
    return;
  }
  try {
    window.localStorage.removeItem(key);
  } catch {
    // Ignore storage errors gracefully.
  }
}

export interface UseLocalDraftOptions<T> {
  storageKey: string;
  serverRevision: number;
  serverDigest?: string | null;
  serverValue: T;
  allowMissingBase?: boolean;
  isEqual?: (a: T, b: T) => boolean;
}

export interface UseLocalDraftResult<T> {
  value: T;
  dirty: boolean;
  hasSavedDraft: boolean;
  draftBaseRevision: number | null;
  draftBaseDigest: string | null;
  staleAgainstRevision: number | null;
  isBaseMissing: boolean;
  isBaseMismatched: boolean;
  setValue: (next: T | ((prev: T) => T)) => void;
  discardDraft: () => void;
  markSavedRevision: (newRevision: number, savedValue: T, newDigest?: string | null) => void;
  rebindDraftBase: (newRevision: number, newDigest: string | null) => void;
}

function defaultEqual<T>(a: T, b: T): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}

export function useLocalDraft<T>({
  storageKey,
  serverRevision,
  serverDigest,
  serverValue,
  allowMissingBase = false,
  isEqual = defaultEqual,
}: UseLocalDraftOptions<T>): UseLocalDraftResult<T> {
  const trackDigest = serverDigest !== undefined;
  const normalizedServerDigest = normalizeDigest(serverDigest);
  const initialStored = useMemo(
    () => readStoredDraft<T>(storageKey, allowMissingBase),
    [storageKey, allowMissingBase],
  );

  const [value, setLocalValue] = useState<T>(() =>
    initialStored ? initialStored.value : serverValue,
  );
  const [hasSavedDraft, setHasSavedDraft] = useState<boolean>(() => initialStored !== null);
  const [draftBaseRevision, setDraftBaseRevision] = useState<number | null>(() =>
    initialStored ? initialStored.baseRevision : serverRevision,
  );
  const [draftBaseDigest, setDraftBaseDigest] = useState<string | null>(() =>
    initialStored ? normalizeDigest(initialStored.baseDigest) : normalizedServerDigest,
  );

  const prevKeyRef = useRef<string>(storageKey);
  const prevServerRevisionRef = useRef<number>(serverRevision);
  const prevServerDigestRef = useRef<string | null>(normalizedServerDigest);
  const valueRef = useRef<T>(value);
  valueRef.current = value;
  const serverValueRef = useRef<T>(serverValue);
  serverValueRef.current = serverValue;
  const baseRevisionRef = useRef<number | null>(draftBaseRevision);
  baseRevisionRef.current = draftBaseRevision;
  const baseDigestRef = useRef<string | null>(draftBaseDigest);
  baseDigestRef.current = draftBaseDigest;

  // Synchronize clean fields before the new server revision becomes interactive.
  useLayoutEffect(() => {
    const stored = readStoredDraft<T>(storageKey, allowMissingBase);
    if (prevKeyRef.current !== storageKey) {
      prevKeyRef.current = storageKey;
      prevServerRevisionRef.current = serverRevision;
      prevServerDigestRef.current = normalizedServerDigest;
      if (stored) {
        valueRef.current = stored.value;
        baseRevisionRef.current = stored.baseRevision;
        baseDigestRef.current = normalizeDigest(stored.baseDigest);
        setLocalValue(stored.value);
        setHasSavedDraft(true);
        setDraftBaseRevision(stored.baseRevision);
        setDraftBaseDigest(normalizeDigest(stored.baseDigest));
      } else {
        valueRef.current = serverValue;
        baseRevisionRef.current = serverRevision;
        baseDigestRef.current = normalizedServerDigest;
        setLocalValue(serverValue);
        setHasSavedDraft(false);
        setDraftBaseRevision(serverRevision);
        setDraftBaseDigest(normalizedServerDigest);
      }
      return;
    }

    if (
      prevServerRevisionRef.current !== serverRevision ||
      prevServerDigestRef.current !== normalizedServerDigest ||
      !stored
    ) {
      prevServerRevisionRef.current = serverRevision;
      prevServerDigestRef.current = normalizedServerDigest;
      if (!stored) {
        valueRef.current = serverValue;
        baseRevisionRef.current = serverRevision;
        baseDigestRef.current = normalizedServerDigest;
        setLocalValue(serverValue);
        setHasSavedDraft(false);
        setDraftBaseRevision(serverRevision);
        setDraftBaseDigest(normalizedServerDigest);
      }
    }
  }, [storageKey, serverRevision, normalizedServerDigest, serverValue, allowMissingBase]);

  const setValue = useCallback(
    (next: T | ((prev: T) => T)) => {
      const resolved =
        typeof next === "function" ? (next as (p: T) => T)(valueRef.current) : next;
      valueRef.current = resolved;
      setLocalValue(resolved);

      const isCurrentBase =
        !hasSavedDraft ||
        (baseRevisionRef.current === serverRevision &&
          (!trackDigest || baseDigestRef.current === normalizedServerDigest));

      if (isCurrentBase && isEqual(resolved, serverValueRef.current)) {
        removeStoredDraft(storageKey);
        baseRevisionRef.current = serverRevision;
        baseDigestRef.current = normalizedServerDigest;
        setHasSavedDraft(false);
        setDraftBaseRevision(serverRevision);
        setDraftBaseDigest(normalizedServerDigest);
      } else {
        const nextBaseRevision = hasSavedDraft ? baseRevisionRef.current : serverRevision;
        const nextBaseDigest = hasSavedDraft ? baseDigestRef.current : normalizedServerDigest;
        baseRevisionRef.current = nextBaseRevision;
        baseDigestRef.current = nextBaseDigest;
        writeStoredDraft(storageKey, {
          baseRevision: nextBaseRevision,
          ...(trackDigest ? { baseDigest: nextBaseDigest } : {}),
          updatedAt: new Date().toISOString(),
          value: resolved,
        });
        setHasSavedDraft(true);
        setDraftBaseRevision(nextBaseRevision);
        setDraftBaseDigest(nextBaseDigest);
      }
    },
    [storageKey, serverRevision, normalizedServerDigest, trackDigest, hasSavedDraft, isEqual],
  );

  const discardDraft = useCallback(() => {
    removeStoredDraft(storageKey);
    valueRef.current = serverValueRef.current;
    baseRevisionRef.current = serverRevision;
    baseDigestRef.current = normalizedServerDigest;
    setLocalValue(serverValueRef.current);
    setHasSavedDraft(false);
    setDraftBaseRevision(serverRevision);
    setDraftBaseDigest(normalizedServerDigest);
  }, [storageKey, serverRevision, normalizedServerDigest]);

  const markSavedRevision = useCallback(
    (newRevision: number, savedValue: T, newDigest?: string | null) => {
      const resolvedDigest = newDigest !== undefined ? normalizeDigest(newDigest) : null;
      removeStoredDraft(storageKey);
      valueRef.current = savedValue;
      baseRevisionRef.current = newRevision;
      baseDigestRef.current = resolvedDigest;
      prevServerRevisionRef.current = newRevision;
      prevServerDigestRef.current = resolvedDigest;
      setLocalValue(savedValue);
      setHasSavedDraft(false);
      setDraftBaseRevision(newRevision);
      setDraftBaseDigest(resolvedDigest);
    },
    [storageKey],
  );

  const rebindDraftBase = useCallback(
    (newRevision: number, newDigest: string | null) => {
      const resolvedDigest = normalizeDigest(newDigest);
      baseRevisionRef.current = newRevision;
      baseDigestRef.current = resolvedDigest;
      writeStoredDraft(storageKey, {
        baseRevision: newRevision,
        ...(trackDigest ? { baseDigest: resolvedDigest } : {}),
        updatedAt: new Date().toISOString(),
        value: valueRef.current,
      });
      setHasSavedDraft(true);
      setDraftBaseRevision(newRevision);
      setDraftBaseDigest(resolvedDigest);
    },
    [storageKey, trackDigest],
  );

  const isBaseMissing =
    hasSavedDraft && (draftBaseRevision === null || (trackDigest && draftBaseDigest === null));
  const isBaseMismatched =
    hasSavedDraft &&
    !isBaseMissing &&
    (draftBaseRevision !== serverRevision ||
      (trackDigest && draftBaseDigest !== normalizedServerDigest));
  const staleAgainstRevision =
    hasSavedDraft && draftBaseRevision !== null && draftBaseRevision !== serverRevision
      ? draftBaseRevision
      : null;

  return {
    value,
    // A server refresh can change serverValue before value catches up.
    // Only an actual local edit or restored draft can enable saving.
    dirty: hasSavedDraft,
    hasSavedDraft,
    draftBaseRevision,
    draftBaseDigest,
    staleAgainstRevision,
    isBaseMissing,
    isBaseMismatched,
    setValue,
    discardDraft,
    markSavedRevision,
    rebindDraftBase,
  };
}
