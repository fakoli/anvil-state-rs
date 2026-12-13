import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { App } from "../App";
import { AnvilApiClient } from "../api/client";
import type { GlobalSettingsResponseV2 } from "../api/schema.generated";
import type { FrontierEventSourceLike } from "../api/useFrontierEvents";
import { SettingsModal } from "../components/SettingsModal";

const REPO_ID = "111111111111111111111111";

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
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

function sampleSettings(): GlobalSettingsResponseV2 {
  return {
    api_version: "2.0",
    exists: true,
    writable: false,
    default_lease_secs: 3600,
    max_command_timeout_secs: 120,
    config_digest: "a".repeat(64),
  };
}

describe("SettingsModal and Global Settings integration", () => {
  it("identifies saved web settings as inactive and clears stale values on a failed refresh", async () => {
    let failed = false;
    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async () => {
      return failed
        ? jsonResponse({ ok: false, error: { code: "settings_parse_failed", message: "Unknown field at line 3" } }, 502)
        : jsonResponse(sampleSettings());
    });
    const client = new AnvilApiClient({ fetchImpl: fetchMock });
    render(<SettingsModal open client={client} onClose={vi.fn()} />);
    const dialog = within(await screen.findByRole("dialog", { name: /global settings/i }));
    expect(await dialog.findByText(/digest aaaaaaaaaaaa/)).toBeTruthy();
    expect(dialog.getByText(/Saved values from web-settings.yaml/)).toBeTruthy();
    expect(dialog.getByText(/Missing fields use built-in defaults/)).toBeTruthy();
    expect(dialog.getByText(/do not control claim leases or verification timeouts/)).toBeTruthy();
    expect(dialog.queryByText(/Score Ceiling|Model Override|Auto Expand|Reasoning Effort/i)).toBeNull();
    expect(dialog.getByText("3600 seconds")).toBeTruthy();
    expect(dialog.getByText("120 seconds")).toBeTruthy();
    failed = true;
    fireEvent.click(dialog.getByRole("button", { name: "Refresh" }));
    expect((await dialog.findByRole("alert")).textContent).toContain("line 3");
    expect(dialog.queryByText("3600 seconds")).toBeNull();
    expect(dialog.queryByText(/Saved values from/)).toBeNull();
    expect(dialog.queryByRole("button", { name: /Preview Changes|Confirm Save/ })).toBeNull();
    expect(dialog.getByText(/Read-only/i)).toBeTruthy();
    expect(fetchMock.mock.calls.every(([, init]) => !init?.method || init.method === "GET")).toBe(true);
  });

  it("identifies built-in defaults when the host has no web settings file", async () => {
    const client = new AnvilApiClient({
      fetchImpl: async () => jsonResponse({
        ...sampleSettings(),
        exists: false,
        default_lease_secs: 14400,
        max_command_timeout_secs: 60,
      }),
    });
    render(<SettingsModal open client={client} onClose={vi.fn()} />);
    const dialog = within(screen.getByRole("dialog", { name: /global settings/i }));
    expect(await dialog.findByText("No web-settings.yaml file found. Showing built-in defaults.")).toBeTruthy();
    expect(dialog.queryByText(/Saved values from/)).toBeNull();
    expect(dialog.getByText(/do not control claim leases or verification timeouts/)).toBeTruthy();
    expect(dialog.getByText("14400 seconds")).toBeTruthy();
    expect(dialog.getByText("60 seconds")).toBeTruthy();
  });

  it("opens from the NavigationRail Settings button inside App", async () => {
    const fetchMock = vi.fn<typeof fetch>().mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith("/api/v2/catalog")) {
        return jsonResponse({
          api_version: "2.0",
          machine: { id: "local", kind: "local", label: "Primary Node" },
          workflow: { enabled: true, actor: "operator", source: "cli", versions: {}, actions: {} },
          csrf_token: "csrf-app-1",
          repositories: [
            {
              id: REPO_ID,
              label: "anvil",
              project_id: "anvil",
              expected_schema_version: 28,
              native_writer: true,
              writable: true,
            },
          ],
        });
      }
      if (url.endsWith("/api/v2/inbox")) {
        return jsonResponse({
          api_version: "2.0",
          observed_at: "2026-12-07T22:00:00Z",
          tasks: [],
          decisions: [],
          repository_errors: [],
          summary: {
            repositories_total: 1,
            repositories_ok: 1,
            repositories_failed: 0,
            needs_review_count: 0,
            decision_count: 0,
          },
        });
      }
      if (url.endsWith(`/api/v2/repositories/${REPO_ID}/snapshot`)) {
        return jsonResponse({
          api_version: "2.0",
          observed_at: "2026-12-07T22:00:00Z",
          machine: { id: "local", kind: "local", label: "Primary Node" },
          repository: {
            id: REPO_ID,
            label: "anvil",
            project_id: "anvil",
            expected_schema_version: 28,
            native_writer: true,
            writable: true,
          },
          snapshot: { payload: { prds: [], features: [], tasks: [] } },
          task_revisions: {},
          task_editability: {},
          workflow: { enabled: true, versions: {}, actions: {} },
        });
      }
      if (url.endsWith("/api/v2/settings")) {
        return jsonResponse(sampleSettings());
      }
      return jsonResponse({ ok: false, error: { code: "not_found", message: url } }, 404);
    });

    const client = new AnvilApiClient({ fetchImpl: fetchMock });
    render(<App client={client} createEventSource={() => passiveSource()} />);

    const openBtn = await screen.findByRole("button", { name: /Open global settings/i });
    fireEvent.click(openBtn);

    await screen.findByRole("dialog", { name: /Global Settings/i });
    expect(await screen.findByText("3600 seconds")).toBeTruthy();
  });
});
