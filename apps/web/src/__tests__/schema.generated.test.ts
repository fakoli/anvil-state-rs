import { describe, expect, it } from "vitest";
import { API_V2_DEFAULT_BASE_URL, API_V2_VERSION } from "../api/schema.generated";
import type {
  CatalogResponseV2,
  ConfirmTaskActionOutcomeV2,
  FilesystemBrowseResponseV2,
  FrontierRepoStateV2,
  RepositoryCloseResponseV2,
  RepositoryOpenRequestV2,
  RepositoryOpenResponseV2,
  RepositorySummaryV2,
} from "../api/schema.generated";

describe("schema.generated API v2 contracts", () => {
  it("exports API v2 loopback defaults and compiles all v0.3 OpenAPI DTOs", () => {
    expect(API_V2_DEFAULT_BASE_URL).toBe("http://127.0.0.1:8780");
    expect(API_V2_VERSION).toBe("2.0");

    const repoSummary: RepositorySummaryV2 = {
      id: "a".repeat(24),
      label: "Demo Repo",
      project_id: "demo",
      expected_schema_version: 2,
      writable: true,
      native_writer: true,
      source: "web_ui",
      removable: true,
    };
    const frontierState: FrontierRepoStateV2 = {
      repository_id: repoSummary.id,
      available: true,
      event_count: 10,
      frontier_sha256: "b".repeat(64),
      size_bytes: 2048,
      state_revision_tag: "c".repeat(16),
    };
    const browseResp: FilesystemBrowseResponseV2 = {
      api_version: "2.0",
      current_path: "/workspaces",
      parent_path: "/",
      roots: [{ label: "Home", path: "/workspaces" }],
      entries: [
        {
          name: "demo",
          path: "/workspaces/demo",
          has_anvil_state: true,
          is_git_repo: true,
          project_id: "demo",
          project_name: "Demo",
          already_open: false,
        },
      ],
      entries_truncated: false,
      current_has_anvil_state: false,
      current_already_open: false,
    };
    const openReq: RepositoryOpenRequestV2 = { root: "/workspaces/demo", label: "Demo" };
    const openResp: RepositoryOpenResponseV2 = {
      api_version: "2.0",
      action: "opened",
      repository: repoSummary,
    };
    const closeResp: RepositoryCloseResponseV2 = {
      api_version: "2.0",
      action: "closed",
      repository_id: repoSummary.id,
    };
    const taskConfirm: ConfirmTaskActionOutcomeV2 = { ok: true };
    const catalogSample: CatalogResponseV2 = {
      api_version: "2.0",
      machine: { id: "node-1", label: "Primary Node", kind: "local" },
      repositories: [repoSummary],
      workflow: { enabled: false },
    };

    expect(frontierState.state_revision_tag).toHaveLength(16);
    expect(browseResp.entries).toHaveLength(1);
    expect(openReq.root).toBe("/workspaces/demo");
    expect(openResp.action).toBe("opened");
    expect(closeResp.action).toBe("closed");
    expect(taskConfirm.ok).toBe(true);
    expect(catalogSample.repositories[0]?.removable).toBe(true);
  });
});
