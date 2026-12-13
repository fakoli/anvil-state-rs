import { describe, expect, it, vi } from "vitest";
import { AnvilApiClient, ApiV2ClientError } from "../api/client";

const REPO_ID = "0123456789abcdef01234567";

function jsonResponse(payload: unknown, status = 200): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}

const observedAt = "2026-12-07T00:00:00Z";
const preview = { preview_id: "p".repeat(43), title: "Preview", details: [] };
const documentResponse = {
  repository_id: REPO_ID, prd_id: "default", title: "Example", status: "approved", revision: 1,
  is_default: true, content_available: true, decisions: [], counts_by_kind: {},
};

function mockJsonResponses(...payloads: unknown[]) {
  const fetchMock = vi.fn<typeof fetch>();
  for (const payload of payloads) fetchMock.mockResolvedValueOnce(jsonResponse(payload));
  return fetchMock;
}

describe("AnvilApiClient", () => {
  it("rejects missing fields before exposing a catalog, task, preview, or successful write", async () => {
    const fetchMock = vi.fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({
        machine: { id: "local", label: "dev" },
        repositories: [], workflow: {}, csrf_token: "invalid-catalog",
      }))
      .mockResolvedValueOnce(jsonResponse({
        observed_at: "2026-12-07T15:00:00Z", machine: { id: "local", label: "dev" },
        repository: { id: REPO_ID, label: "Demo", project_id: "demo",
          expected_schema_version: 2, writable: true, native_writer: true },
        snapshot: { payload: { tasks: [{ local_id: "T001", title: "Missing origin" }] } },
        task_revisions: {}, task_editability: {}, workflow: { enabled: true },
      }))
      .mockResolvedValueOnce(jsonResponse({ title: "Claim", details: [] }))
      .mockResolvedValueOnce(jsonResponse({ ok: true, action: "claim" }))
      .mockResolvedValueOnce(jsonResponse({ ok: true, tasks: 1, features: 1, prd_id: "default" }));
    const client = new AnvilApiClient({ fetchImpl: fetchMock });
    const invalid = { status: 502, code: "invalid_response" };
    await expect(client.getCatalog()).rejects.toMatchObject(invalid);
    expect(client.getCsrfToken()).toBeNull();
    await expect(client.getRepositorySnapshot(REPO_ID)).rejects.toMatchObject(invalid);
    client.setCsrfToken("csrf");
    await expect(client.previewTaskAction(REPO_ID, "default", "T001", {
      action: "claim", task_version: "a".repeat(64),
    })).rejects.toMatchObject(invalid);
    const confirm = { preview_id: "p".repeat(43), confirmed: true } as const;
    await expect(client.confirmTaskAction(REPO_ID, "default", "T001", confirm)).rejects.toMatchObject(invalid);
    await expect(client.confirmPlan(REPO_ID, confirm)).rejects.toMatchObject(invalid);
  });

  it("rejects unsuccessful and mismatched confirmation outcomes even on HTTP 200", async () => {
    const fetchMock = mockJsonResponses(
      { ok: false }, { ok: false, action: "claim", claim_id: "C1" },
      {}, { ok: true, action: "release", claim_id: "C1" },
      { ok: false, claim_id: "C1", renewed: true, progress_source: "explicit",
        lease_expires_at: observedAt, last_heartbeat_at: observedAt, renewal_count: 1 },
      { ok: false, prd_id: "default", tasks: 1, features: 1, conflict_groups: 0 },
      { ok: false, promoted_to_ready: ["T001"], blocked: [] },
      { action: "claim", claim_id: "C1" },
    );
    const client = new AnvilApiClient({ fetchImpl: fetchMock, csrfToken: "csrf" });
    const invalid = { status: 502, code: "invalid_response" };
    const confirm = { preview_id: preview.preview_id, confirmed: true } as const;
    const claim = () => client.confirmTaskAction(REPO_ID, "default", "T001", confirm, {
      expectedAction: "claim",
    });
    await expect(client.confirmTaskAction(REPO_ID, "default", "T001", confirm)).rejects.toMatchObject(invalid);
    await expect(claim()).rejects.toMatchObject(invalid);
    await expect(claim()).rejects.toMatchObject(invalid);
    await expect(claim()).rejects.toMatchObject(invalid);
    await expect(client.confirmClaimRenew(REPO_ID, "default", "T001", confirm)).rejects.toMatchObject(invalid);
    await expect(client.confirmPlan(REPO_ID, confirm)).rejects.toMatchObject(invalid);
    await expect(client.confirmReviewTasks(REPO_ID, confirm)).rejects.toMatchObject(invalid);
    await expect(claim()).resolves.toMatchObject({ action: "claim", claim_id: "C1" });
  });

  it("captures CSRF token from getCatalog and injects X-Anvil-CSRF on POST", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({
          api_version: "2.0",
          machine: { id: "local-box", kind: "local", label: "workstation" },
          repositories: [],
          workflow: { enabled: true, actor: "operator", reason: null },
          csrf_token: "csrf-secret-123",
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse({
          details: ["Claim T001"],
          preview_id: "p".repeat(43),
          requires_confirmation: true,
          requires_reason: false,
          resolutions: [],
          title: "Claim task",
        }),
      );

    const client = new AnvilApiClient({ fetchImpl: fetchMock });
    const catalog = await client.getCatalog();
    expect(catalog.csrf_token).toBe("csrf-secret-123");
    expect(client.getCsrfToken()).toBe("csrf-secret-123");

    const preview = await client.previewTaskAction(REPO_ID, "default", "T001", {
      action: "claim",
      task_version: "a".repeat(64),
    });
    expect(preview.title).toBe("Claim task");

    const postCall = fetchMock.mock.calls[1];
    expect(postCall?.[0]).toBe(`/api/v2/repositories/${REPO_ID}/tasks/default/T001/preview`);
    const init = postCall?.[1] as RequestInit;
    const headers = init.headers as Record<string, string>;
    expect(headers["X-Anvil-CSRF"]).toBe("csrf-secret-123");
    expect(headers["Content-Type"]).toBe("application/json");
    expect(init.credentials).toBe("same-origin");
  });

  it("refuses POST mutations cleanly when CSRF token is absent", async () => {
    const fetchMock = vi.fn<typeof fetch>();
    const client = new AnvilApiClient({ fetchImpl: fetchMock });

    await expect(
      client.confirmTaskAction(REPO_ID, "default", "T001", {
        preview_id: "p".repeat(43),
        confirmed: true,
      }),
    ).rejects.toMatchObject({
      status: 403,
      code: "csrf_missing",
    });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("exposes no retired execution bundle operations", () => {
    const methods = Object.getOwnPropertyNames(AnvilApiClient.prototype);
    expect(methods.filter((name) => /bundle/i.test(name))).toEqual([]);
  });

  it("rejects colons and traversal in prd_id/task_id", async () => {
    const fetchMock = vi.fn<typeof fetch>();
    const client = new AnvilApiClient({ fetchImpl: fetchMock, csrfToken: "tok" });

    await expect(client.getPrdDocument(REPO_ID, "ui:extra")).rejects.toMatchObject({
      status: 400,
      code: "invalid_identifier",
    });
    await expect(client.getTaskInspection(REPO_ID, "default", "bad..id")).rejects.toMatchObject({
      status: 400,
      code: "invalid_identifier",
    });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("parses JSON error envelopes (including 409 outcome_unknown) and HTML/empty HTTP errors", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse(
          {
            ok: false,
            error: {
              code: "outcome_unknown",
              message: "Result could not be confirmed.",
            },
          },
          409,
        ),
      )
      .mockResolvedValueOnce(
        new Response("<h1>Method Not Allowed</h1>", {
          status: 405,
          headers: { "Content-Type": "text/html" },
        }),
      )
      .mockResolvedValueOnce(new Response("", { status: 503 }))
      .mockResolvedValueOnce(new Response("", { status: 503 }))
      .mockResolvedValueOnce(new Response("", { status: 503 }));

    const client = new AnvilApiClient({
      fetchImpl: fetchMock,
      csrfToken: "tok",
      getRetryDelaysMs: [1, 1],
    });

    let caughtUnknown: unknown;
    try {
      await client.confirmExecution(REPO_ID, { preview_id: "p".repeat(43), confirmed: true });
    } catch (err) {
      caughtUnknown = err;
    }
    expect(caughtUnknown).toBeInstanceOf(ApiV2ClientError);
    expect((caughtUnknown as ApiV2ClientError).isOutcomeUnknown).toBe(true);

    await expect(client.getInbox()).rejects.toMatchObject({
      status: 405,
      code: "http_405",
      isOutcomeUnknown: false,
    });

    await expect(client.getConflicts(REPO_ID, { prd_id: "default" })).rejects.toMatchObject({
      status: 503,
      code: "http_503",
    });
  });

  it("validates getEventsUrl and covers all remaining API v2 endpoints cleanly", async () => {
    const inspection = {
      repository_id: REPO_ID, prd_id: "default", task_id: "T001", stored_task_id: "T001",
      revision: 1, editable: true, task: { unplanned: false }, actions: [], execution: {},
      attempt_view: {}, evidence_preflight: {}, reviews: [], git_diff: { available: false },
    };
    const settings = { exists: true, writable: true, config_digest: "a".repeat(64) };
    const fetchMock = mockJsonResponses(
      {
        observed_at: observedAt, machine: { id: "local", label: "dev" },
        repository: { id: REPO_ID, label: "Demo", project_id: "demo",
          expected_schema_version: 2, writable: true, native_writer: true },
        snapshot: { payload: { tasks: [] } }, task_revisions: {}, task_editability: {},
        workflow: { enabled: true },
      },
      inspection, documentResponse, inspection, documentResponse, { ok: true },
      preview, documentResponse, preview,
      { ...preview, operation: "run", inspection_id: "i1" },
      { ...preview, operation: "metadata", inspection_id: "i2" },
      { operation: "metadata", inspection_id: "i2", state: "capabilities_ready", continuation: { reason: "done" } },
      settings,
      { active_provider: "agy", llm_allow_api: false, harnesses: [] },
      { ...preview, expires_at: observedAt, actor: "dev", summary: "Update", diff_keys: [],
        expected_config_digest: settings.config_digest },
      { updated_keys: [], settings },
    );
    const client = new AnvilApiClient({
      baseUrl: "http://127.0.0.1:8780",
      fetchImpl: fetchMock,
      csrfToken: "tok",
    });

    expect(client.getEventsUrl()).toBe("http://127.0.0.1:8780/api/v2/events");
    expect(client.getEventsUrl(REPO_ID)).toBe(
      `http://127.0.0.1:8780/api/v2/events?repository_id=${REPO_ID}`,
    );

    const ac = new AbortController();
    await client.getRepositorySnapshot(REPO_ID, { signal: ac.signal });
    await client.getTaskInspection(REPO_ID, "default", "T001");
    await client.getPrdDocument(REPO_ID, "default");
    await client.reviseTask(REPO_ID, "default", "T001", {
      expected_revision: 1,
      expected_status: "ready",
      expected_updated_at: "2026-12-07T00:00:00Z",
      title: "Updated",
    });
    await client.revisePrd(REPO_ID, "default", { expected_revision: 1, markdown: "# PRD" });
    await client.confirmTaskAction(REPO_ID, "default", "T001", {
      preview_id: "p".repeat(43),
      confirmed: true,
    });
    await client.previewPrdAction(REPO_ID, "default", { action: "review", expected_revision: 1 });
    await client.confirmPrdAction(REPO_ID, "default", {
      preview_id: "p".repeat(43),
      confirmed: true,
    });
    await client.previewClaimRenew(REPO_ID, "default", "T001");
    await client.previewExecution(REPO_ID, {
      operation: "run",
      prd_id: "default",
      task_id: "T001",
      task_version: "a".repeat(64),
    });
    await client.previewExecutionMetadata(REPO_ID);
    await client.confirmExecutionMetadata(REPO_ID, {
      preview_id: "p".repeat(43),
      confirmed: true,
    });
    await client.getSettings();
    await client.getHarnesses();
    await client.previewSettingsUpdate({ llm_provider: "agy" });
    await client.confirmSettingsUpdate({
      preview_id: "s".repeat(43),
      confirmed: true,
    });

    expect(fetchMock).toHaveBeenCalledTimes(16);
    expect(fetchMock.mock.calls[12]?.[0]).toBe("http://127.0.0.1:8780/api/v2/settings");
    expect(fetchMock.mock.calls[13]?.[0]).toBe("http://127.0.0.1:8780/api/v2/harnesses");
    expect(fetchMock.mock.calls[14]?.[0]).toBe("http://127.0.0.1:8780/api/v2/settings/preview");
    expect(fetchMock.mock.calls[15]?.[0]).toBe("http://127.0.0.1:8780/api/v2/settings/confirm");
    expect(fetchMock.mock.calls[1]?.[0]).toBe(
      `http://127.0.0.1:8780/api/v2/repositories/${REPO_ID}/tasks/default/T001/inspection`,
    );
    expect(fetchMock.mock.calls[2]?.[0]).toBe(
      `http://127.0.0.1:8780/api/v2/repositories/${REPO_ID}/prds/default`,
    );

    client.setCsrfToken("bad\ntoken");
    await expect(client.previewClaimRenew(REPO_ID, "default", "T001")).rejects.toMatchObject({
      status: 403,
      code: "csrf_missing",
    });

    client.setCsrfToken("valid-tok");
    fetchMock.mockResolvedValueOnce(new Response("{not json", { status: 200 }));
    await expect(client.getInbox()).rejects.toMatchObject({
      status: 502,
      code: "invalid_response",
    });

    fetchMock.mockResolvedValueOnce(
      jsonResponse({ ok: false, error: { code: "", message: "bad" } }, 502),
    );
    await expect(client.getInbox()).rejects.toMatchObject({
      status: 502,
      code: "http_502",
    });
  });

  it("checks required fields inside optional containers only when present", async () => {
    const conflicts = { repository_id: REPO_ID, project_id: "demo", conflict_groups: [], count: 0 };
    const missingPrd = {
      claim_id: "C1", claimed_by: "dev", task_id: "T001", local_task_id: "T001",
      created_at: observedAt, last_heartbeat_at: observedAt, lease_expires_at: observedAt, renewal_count: 0,
    };
    const client = new AnvilApiClient({ fetchImpl: mockJsonResponses(
      conflicts, { ...conflicts, active_claims: [missingPrd] },
      {
        observed_at: observedAt, machine: { id: "local", label: "dev" },
        repository: { id: REPO_ID, label: "Demo", project_id: "demo",
          expected_schema_version: 2, writable: true, native_writer: true },
        snapshot: { payload: { tasks: [] } }, task_revisions: {}, task_editability: {},
        workflow: { enabled: true }, claim_telemetry: { T001: {} },
      },
    ) });
    await expect(client.getConflicts(REPO_ID)).resolves.toEqual(conflicts);
    const invalid = { status: 502, code: "invalid_response" };
    await expect(client.getConflicts(REPO_ID)).rejects.toMatchObject(invalid);
    await expect(client.getRepositorySnapshot(REPO_ID)).rejects.toMatchObject(invalid);
  });

  it("supports conflicts, merge-check, and claim renew preview/confirm with identifier validation", async () => {
    const conflicts = { repository_id: REPO_ID, project_id: "demo", conflict_groups: [], count: 0 };
    const fetchMock = mockJsonResponses(
      conflicts, conflicts,
      { repository_id: REPO_ID, prd_id: "default", task_id: "T001", stored_task_id: "T001",
        available: true, ok: true },
      preview,
      { ok: true, claim_id: "C123", renewed: false, progress_source: "none",
        lease_expires_at: observedAt, last_heartbeat_at: observedAt, renewal_count: 0 },
    );
    const client = new AnvilApiClient({
      baseUrl: "http://127.0.0.1:8780",
      fetchImpl: fetchMock,
      csrfToken: "tok-claim",
    });

    await client.getConflicts(REPO_ID);
    await client.getConflicts(REPO_ID, { prd_id: "default" });
    await client.getMergeCheck(REPO_ID, "default", "T001");
    await client.previewClaimRenew(REPO_ID, "default", "T001", {
      claim_id: "C123",
      lease_minutes: 60,
    });
    await client.confirmClaimRenew(REPO_ID, "default", "T001", {
      preview_id: "c".repeat(43),
      confirmed: true,
    });

    expect(fetchMock.mock.calls[0]?.[0]).toBe(
      `http://127.0.0.1:8780/api/v2/repositories/${REPO_ID}/conflicts`,
    );
    expect(fetchMock.mock.calls[1]?.[0]).toBe(
      `http://127.0.0.1:8780/api/v2/repositories/${REPO_ID}/conflicts?prd_id=default`,
    );
    expect(fetchMock.mock.calls[2]?.[0]).toBe(
      `http://127.0.0.1:8780/api/v2/repositories/${REPO_ID}/tasks/default/T001/merge-check`,
    );
    expect(fetchMock.mock.calls[3]?.[0]).toBe(
      `http://127.0.0.1:8780/api/v2/repositories/${REPO_ID}/tasks/default/T001/claim/renew/preview`,
    );
    expect(fetchMock.mock.calls[4]?.[0]).toBe(
      `http://127.0.0.1:8780/api/v2/repositories/${REPO_ID}/tasks/default/T001/claim/renew/confirm`,
    );

    await expect(client.getMergeCheck(REPO_ID, "bad:prd", "T001")).rejects.toMatchObject({
      code: "invalid_identifier",
    });
    await expect(
      client.previewClaimRenew(REPO_ID, "default", "../escape"),
    ).rejects.toMatchObject({
      code: "invalid_identifier",
    });
  });

  it("supports overseer score, plan, review-tasks, and PRD create endpoints", async () => {
    const job = { job_id: "job123", repository_id: REPO_ID, state: "queued", queued_at: observedAt };
    const fetchMock = mockJsonResponses(
      preview, documentResponse, preview, job, { repository_id: REPO_ID }, job,
      preview, { ok: true, prd_id: "default", tasks: 1, features: 1, conflict_groups: 0 },
      preview, { ok: true },
    );
    const client = new AnvilApiClient({
      baseUrl: "http://127.0.0.1:8780",
      fetchImpl: fetchMock,
      csrfToken: "tok-overseer",
    });

    await client.previewPrdCreate(REPO_ID, { prd_id: "campaign-x", title: "Campaign X" });
    await client.confirmPrdCreate(REPO_ID, { preview_id: "p".repeat(43), confirmed: true });
    await client.previewScore(REPO_ID, { prd_id: "default", use_llm: false });
    await client.confirmScore(REPO_ID, { preview_id: "s".repeat(43), confirmed: true });
    await client.listScoreJobs(REPO_ID);
    await client.getScoreJob(REPO_ID, "job123");
    await client.previewPlan(REPO_ID, { prd_id: "default", use_llm: false });
    await client.confirmPlan(REPO_ID, { preview_id: "l".repeat(43), confirmed: true });
    await client.previewReviewTasks(REPO_ID, { prd_id: "default" });
    await client.confirmReviewTasks(REPO_ID, { preview_id: "r".repeat(43), confirmed: true });

    expect(fetchMock).toHaveBeenCalledTimes(10);
    expect(fetchMock.mock.calls[0]?.[0]).toBe(
      `http://127.0.0.1:8780/api/v2/repositories/${REPO_ID}/prds/create/preview`,
    );
    expect(fetchMock.mock.calls[3]?.[0]).toBe(
      `http://127.0.0.1:8780/api/v2/repositories/${REPO_ID}/score/confirm`,
    );
    expect(fetchMock.mock.calls[5]?.[0]).toBe(
      `http://127.0.0.1:8780/api/v2/repositories/${REPO_ID}/score/jobs/job123`,
    );
    expect(fetchMock.mock.calls[9]?.[0]).toBe(
      `http://127.0.0.1:8780/api/v2/repositories/${REPO_ID}/review-tasks/confirm`,
    );

    await expect(
      client.previewPrdCreate(REPO_ID, { prd_id: "create", title: "Bad" }),
    ).rejects.toMatchObject({ code: "invalid_identifier" });
    await expect(client.getScoreJob(REPO_ID, "bad..job")).rejects.toMatchObject({
      code: "invalid_identifier",
    });
  });

  it("calls getHostDiagnostics on /api/v2/host", async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(
      new Response(
        JSON.stringify({
          api_version: "2.0",
          observed_at: "2026-12-07T16:00:00Z",
          host_label: "local-box",
          machine: { id: "local", kind: "local", label: "local-box" },
          anvil_version: "0.2.0",
          schema_version: 28,
          enrolled_repositories: 2,
          write_policy: {
            allow_writes: true,
            actor: "operator",
            mode: "read_write",
            writable_repositories: 2,
            read_only_repositories: 0,
            allowed_origins_count: 0,
          },
          logs: [],
          logs_truncated: false,
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );
    const client = new AnvilApiClient({
      baseUrl: "http://127.0.0.1:8780",
      fetchImpl: fetchMock,
    });
    const host = await client.getHostDiagnostics();
    expect(host.host_label).toBe("local-box");
    expect(host.schema_version).toBe(28);
    expect(fetchMock).toHaveBeenCalledWith(
      "http://127.0.0.1:8780/api/v2/host",
      expect.objectContaining({ method: "GET" }),
    );
  });

  it("retries transient 503 on GET requests cleanly without retrying POST mutations", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(new Response("", { status: 503 }))
      .mockResolvedValueOnce(jsonResponse({ api_version: "2.0", observed_at: "2026-12-08T00:00:00Z", tasks: [], decisions: [], repository_errors: [], summary: { repositories_total: 0, repositories_ok: 0, repositories_failed: 0, needs_review_count: 0, decision_count: 0 } }))
      .mockResolvedValueOnce(new Response("", { status: 503 }));

    const client = new AnvilApiClient({
      baseUrl: "http://127.0.0.1:8780",
      fetchImpl: fetchMock,
      csrfToken: "tok",
      getRetryDelaysMs: [1, 1],
    });
    const inbox = await client.getInbox();
    expect(inbox.summary.repositories_total).toBe(0);
    expect(fetchMock).toHaveBeenCalledTimes(2);

    await expect(
      client.openRepository({ root: "/srv/projects/demo" }),
    ).rejects.toMatchObject({ status: 503, code: "http_503" });
    expect(fetchMock).toHaveBeenCalledTimes(3);
  });

  it("calls browseFilesystem, openRepository, and closeRepository endpoints", async () => {
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({
          api_version: "2.0",
          current_path: "/srv/projects",
          parent_path: "/data",
          roots: [{ label: "workspaces", path: "/srv/projects" }],
          entries: [],
          entries_truncated: false,
          current_has_anvil_state: false,
          current_already_open: false,
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse({
          api_version: "2.0",
          action: "opened",
          repository: {
            id: REPO_ID,
            label: "Demo Repo",
            project_id: "demo",
            expected_schema_version: 28,
            native_writer: true,
            writable: true,
            source: "web_ui",
            removable: true,
          },
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse({
          api_version: "2.0",
          action: "closed",
          repository_id: REPO_ID,
        }),
      );

    const client = new AnvilApiClient({
      baseUrl: "http://127.0.0.1:8780",
      fetchImpl: fetchMock,
      csrfToken: "tok",
    });
    const browse = await client.browseFilesystem("/srv/projects");
    expect(browse.current_path).toBe("/srv/projects");
    expect(fetchMock.mock.calls[0]?.[0]).toBe(
      "http://127.0.0.1:8780/api/v2/filesystem/browse?path=%2Fsrv%2Fprojects",
    );

    const opened = await client.openRepository({ root: "/srv/projects/demo" });
    expect(opened.action).toBe("opened");
    expect(opened.repository.removable).toBe(true);

    const closed = await client.closeRepository(REPO_ID);
    expect(closed.repository_id).toBe(REPO_ID);
  });

  it("opens authenticated SSE streams via Authorization header only without query-string secrets", async () => {
    const sseBody = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode(": keep-alive\n\n"));
      },
    });
    const fetchMock = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        new Response(sseBody, {
          status: 200,
          headers: { "Content-Type": "text/event-stream; charset=utf-8" },
        }),
      )
      .mockResolvedValueOnce(
        new Response(null, {
          status: 302,
          headers: { Location: "https://evil.example.test/steal" },
        }),
      )
      .mockResolvedValueOnce(
        jsonResponse(
          {
            ok: false,
            error: {
              code: "unauthorized",
              message: "Invalid bearer authentication token.",
            },
          },
          401,
        ),
      )
      .mockResolvedValueOnce(
        new Response("<html>not sse</html>", {
          status: 200,
          headers: { "Content-Type": "text/html" },
        }),
      );

    const secretKey = "anvil-test-bearer-secret-token-0123456789";
    const client = new AnvilApiClient({
      baseUrl: "https://anvil.example.test",
      bearerToken: secretKey,
      fetchImpl: fetchMock,
    });
    expect(client.hasBearerToken()).toBe(true);
    expect(client.getEventsUrl()).toBe("https://anvil.example.test/api/v2/events");
    expect(client.getEventsUrl()).not.toContain(secretKey);

    const ac = new AbortController();
    const res = await client.openEventsStream(REPO_ID, { signal: ac.signal });
    expect(res.status).toBe(200);
    await res.body?.cancel();

    const firstCall = fetchMock.mock.calls[0];
    expect(firstCall?.[0]).toBe(
      `https://anvil.example.test/api/v2/events?repository_id=${REPO_ID}`,
    );
    expect(String(firstCall?.[0])).not.toContain(secretKey);
    const firstInit = firstCall?.[1] as RequestInit;
    const firstHeaders = firstInit.headers as Record<string, string>;
    expect(firstHeaders["Authorization"]).toBe(`Bearer ${secretKey}`);
    expect(firstHeaders["Accept"]).toBe("text/event-stream");
    expect(firstInit.credentials).toBe("same-origin");
    expect(firstInit.redirect).toBe("error");
    expect(firstInit.cache).toBe("no-store");
    expect(firstInit.signal).toBe(ac.signal);

    await expect(client.openEventsStream()).rejects.toMatchObject({
      status: 302,
      code: "redirect_refused",
    });

    await expect(client.openEventsStream()).rejects.toMatchObject({
      status: 401,
      code: "unauthorized",
    });

    await expect(client.openEventsStream()).rejects.toMatchObject({
      status: 502,
      code: "invalid_response",
    });

    // Tailscale / direct-loopback client omits Authorization header completely.
    const unauthFetch = vi.fn<typeof fetch>().mockResolvedValueOnce(
      new Response(
        new ReadableStream<Uint8Array>({
          start(controller) {
            controller.close();
          },
        }),
        {
          status: 200,
          headers: { "Content-Type": "text/event-stream" },
        },
      ),
    );
    const tailscaleClient = new AnvilApiClient({
      baseUrl: "https://anvil.example.test",
      fetchImpl: unauthFetch,
    });
    expect(tailscaleClient.hasBearerToken()).toBe(false);
    const tsRes = await tailscaleClient.openEventsStream();
    await tsRes.body?.cancel();
    const tsHeaders = (unauthFetch.mock.calls[0]?.[1] as RequestInit).headers as Record<
      string,
      string
    >;
    expect("Authorization" in tsHeaders).toBe(false);
  });
});
