import { useEffect, useRef, useState } from "react";
import { ApiV2ClientError, type AnvilApiClient } from "../api/client";
import type { GlobalSettingsResponseV2 } from "../api/schema.generated";

export interface SettingsModalProps {
  open: boolean;
  client: AnvilApiClient;
  onClose: () => void;
}

export function SettingsModal({ open, client, onClose }: SettingsModalProps) {
  const [settings, setSettings] = useState<GlobalSettingsResponseV2 | null>(null);
  const [refresh, setRefresh] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const dialogRef = useRef<HTMLDivElement | null>(null);
  const closeButtonRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const controller = new AbortController();
    setError(null);
    setSettings(null);
    void client.getSettings({ signal: controller.signal })
      .then((value) => {
        if (!controller.signal.aborted) setSettings(value);
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        setError(err instanceof ApiV2ClientError ? `${err.code}: ${err.message}` : "Failed to load global settings.");
      });
    return () => controller.abort();
  }, [open, client, refresh]);

  useEffect(() => {
    if (!open) return;
    const previousFocus =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;
    closeButtonRef.current?.focus();
    return () => {
      if (previousFocus?.isConnected) previousFocus.focus();
    };
  }, [open]);

  useEffect(() => {
    if (!open) {
      return;
    }
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        onClose();
        return;
      }
      if (event.key === "Tab" && dialogRef.current) {
        const focusable = Array.from(
          dialogRef.current.querySelectorAll<HTMLElement>(
            'button:not(:disabled), [href], input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex="-1"])',
          ),
        );
        if (focusable.length === 0) {
          event.preventDefault();
          return;
        }
        const first = focusable[0]!;
        const last = focusable[focusable.length - 1]!;
        const active = document.activeElement as HTMLElement | null;
        if (!active || active === dialogRef.current || !dialogRef.current.contains(active)) {
          event.preventDefault();
          (event.shiftKey ? last : first).focus();
        } else if (event.shiftKey && active === first) {
          event.preventDefault();
          last.focus();
        } else if (!event.shiftKey && active === last) {
          event.preventDefault();
          first.focus();
        }
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  if (!open) return null;
  const loading = settings === null && error === null;

  return (
    <div className="modal-backdrop" role="presentation">
      <div
        ref={dialogRef}
        tabIndex={-1}
        className="modal-card"
        role="dialog"
        aria-modal="true"
        aria-label="Global Settings"
      >
        <div className="settings-modal-header">
          <h2 className="modal-title">Global Settings</h2>
          <div className="editor-actions">
            <button
              type="button"
              className="btn-secondary"
              disabled={loading}
              onClick={() => setRefresh((count) => count + 1)}
            >
              Refresh
            </button>
            <button ref={closeButtonRef} type="button" className="btn-ghost" onClick={onClose}>
              Close
            </button>
          </div>
        </div>
        <p className="pane-muted">
          Read-only web settings. These values do not control claim leases or verification timeouts.
        </p>
        {loading && <p role="status">Loading settings…</p>}
        {error && <div className="status-banner" role="alert">{error}</div>}
        {settings && (
          <div className="settings-body">
            <p>
              {settings.exists
                ? "Saved values from web-settings.yaml. Missing fields use built-in defaults."
                : "No web-settings.yaml file found. Showing built-in defaults."}
            </p>
            <dl className="settings-fields-grid">
              <div className="host-diag-card">
                <dt className="editor-label">Lease duration</dt>
                <dd>{settings.default_lease_secs} seconds</dd>
              </div>
              <div className="host-diag-card">
                <dt className="editor-label">Command timeout</dt>
                <dd>{settings.max_command_timeout_secs} seconds</dd>
              </div>
            </dl>
            <p className="pane-muted">
              Settings digest {settings.config_digest.slice(0, 12)}
            </p>
          </div>
        )}
      </div>
    </div>
  );
}
