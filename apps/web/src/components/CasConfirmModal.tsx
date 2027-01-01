import { useDialogFocus } from "../hooks/useDialogFocus";
import { useEffect, useRef } from "react";

export interface CasConflictState {
  targetKind: "task" | "prd";
  targetLabel: string;
  code: string;
  message: string;
  attemptedRevision: number;
  latestRevision?: number;
  reloaded?: boolean;
  serverEditable?: boolean;
  localPreview: string;
  serverPreview?: string;
}

export interface CasConfirmModalProps {
  conflict: CasConflictState | null;
  busy?: boolean;
  onReloadServer: () => void;
  onAdoptServer: () => void;
  onRetrySave: () => void;
  onClose: () => void;
}

export function CasConfirmModal({
  conflict,
  busy = false,
  onReloadServer,
  onAdoptServer,
  onRetrySave,
  onClose,
}: CasConfirmModalProps) {
  const primaryRef = useRef<HTMLButtonElement | null>(null);
  const dialogRef = useDialogFocus(conflict !== null, busy ? undefined : onClose);

  useEffect(() => {
    if (conflict && !busy) primaryRef.current?.focus();
  }, [conflict, busy]);

  if (!conflict) {
    return null;
  }

  const hasReloadedLatest = conflict.reloaded === true;
  const canRetryOver = hasReloadedLatest && conflict.serverEditable !== false;

  return (
    <div className="modal-backdrop" role="presentation">
      <div
        ref={dialogRef}
        tabIndex={-1}
        className="modal-card modal-card-wide"
        role="dialog"
        aria-modal="true"
        aria-labelledby="cas-conflict-title"
      >
        <div className="modal-header">
          <h3 id="cas-conflict-title" className="modal-title">
            Version Conflict ({conflict.targetLabel})
          </h3>
          <button
            type="button"
            className="btn-ghost"
            disabled={busy}
            onClick={onClose}
            aria-label="Close conflict dialog"
          >
            Esc
          </button>
        </div>

        <div className="modal-error" role="alert">
          {conflict.code}: {conflict.message}
        </div>

        <p className="pane-muted">
          Your local draft was preserved cleanly in browser storage (attempted base{" "}
          <code>v{conflict.attemptedRevision}</code>
          {typeof conflict.latestRevision === "number" && (
            <>
              ; canonical server version is now <code>v{conflict.latestRevision}</code>
            </>
          )}
          ).
        </p>

        <div className="cas-compare-grid">
          <div className="cas-compare-col">
            <div className="cas-compare-label">Your Local Draft</div>
            <pre className="prd-preview-excerpt">{conflict.localPreview.slice(0, 600)}</pre>
          </div>
          {conflict.serverPreview !== undefined && (
            <div className="cas-compare-col">
              <div className="cas-compare-label">
                Latest Server Version
                {typeof conflict.latestRevision === "number"
                  ? ` (v${conflict.latestRevision})`
                  : ""}
              </div>
              <pre className="prd-preview-excerpt">{conflict.serverPreview.slice(0, 600)}</pre>
            </div>
          )}
        </div>

        <div className="modal-actions cas-actions">
          <button type="button" className="btn-secondary" disabled={busy} onClick={onClose}>
            Keep Editing Locally
          </button>
          {!hasReloadedLatest ? (
            <button
              ref={primaryRef}
              type="button"
              className="btn-primary"
              disabled={busy}
              onClick={onReloadServer}
            >
              {busy ? "Refreshing..." : "Reload Latest Server Version"}
            </button>
          ) : (
            <>
              <button
                ref={!canRetryOver ? primaryRef : undefined}
                type="button"
                className={canRetryOver ? "btn-secondary" : "btn-primary"}
                disabled={busy}
                onClick={onAdoptServer}
              >
                Discard Draft &amp; Use Server
              </button>
              {canRetryOver && typeof conflict.latestRevision === "number" && (
                <button
                  ref={primaryRef}
                  type="button"
                  className="btn-primary"
                  disabled={busy}
                  onClick={onRetrySave}
                >
                  {conflict.targetKind === "prd"
                    ? `Reconcile to v${conflict.latestRevision}`
                    : busy
                      ? "Saving..."
                      : `Save Over as v${conflict.latestRevision + 1}`}
                </button>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}
