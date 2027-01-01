import { useDialogFocus } from "../hooks/useDialogFocus";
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
  const closeButtonRef = useRef<HTMLButtonElement>(null);
  const dialogRef = useDialogFocus(open, onClose, closeButtonRef);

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
