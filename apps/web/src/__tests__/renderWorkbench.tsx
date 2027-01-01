import { render } from "@testing-library/react";
import { vi } from "vitest";
import { App } from "../App";
import { AnvilApiClient } from "../api/client";
import type { CatalogResponseV2, InboxResponseV2, RepositorySnapshotResponseV2 } from "../api/schema.generated";
import { REPO_ID, jsonResponse, makeCatalog, makeInbox, passiveSource } from "./fixtures";

interface WorkbenchRoutes {
  catalog?: () => CatalogResponseV2;
  inbox?: () => InboxResponseV2;
  snapshot: () => RepositorySnapshotResponseV2;
  request?: (url: string, init?: RequestInit) => Response | Promise<Response> | undefined;
}

// Read the current fixture on each refresh, including after a write or remount.
export function renderWorkbench({ catalog = makeCatalog, inbox = makeInbox, snapshot, request }: WorkbenchRoutes) {
  const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
    const url = String(input);
    if (url.endsWith("/api/v2/catalog")) return jsonResponse(catalog());
    if (url.endsWith("/api/v2/inbox")) return jsonResponse(inbox());
    if (url.endsWith(`/api/v2/repositories/${REPO_ID}/snapshot`)) return jsonResponse(snapshot());
    return request?.(url, init) ?? jsonResponse({});
  });
  const client = new AnvilApiClient({ fetchImpl: fetchMock });
  const firstRender = render(<App client={client} createEventSource={passiveSource} />);
  return { client, firstRender, fetchMock };
}
