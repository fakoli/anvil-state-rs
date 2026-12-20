import { validateBearerToken, validateHostUrl } from "../state/hosts";
import { REQUIRED_RESPONSE_FIELDS } from "./schema.generated";
import type {
  JsonResponses,
  ActionConfirmation,
  ApiV2ErrorEnvelope,
  CatalogResponseV2,
  ClaimRenewConfirmRequestV2,
  ClaimRenewOutcomeV2,
  ClaimRenewPreviewRequestV2,
  ClosingFindingDecisionOutcomeV2,
  ClosingFindingDecisionRequestV2,
  ConfirmTaskActionOutcomeV2,
  ConflictsResponseV2,
  FilesystemBrowseResponseV2,
  GlobalSettingsResponseV2,
  HostDiagnosticsResponseV2,
  HostDirectoryResponseV2,
  InboxResponseV2,
  MergeCheckResponseV2,
  PlanConfirmRequestV2,
  PlanOutcomeV2,
  PlanPreviewRequestV2,
  PrdActionConfirmRequestV2,
  PrdActionPreviewRequestV2,
  PrdCreateConfirmRequestV2,
  PrdCreatePreviewRequestV2,
  PrdDocumentResponseV2,
  PrdReviseRequestV2,
  PreviewResponseV2,
  QuestionAnswerOutcomeV2,
  QuestionAnswerRequestV2,
  RepositoryCloseResponseV2,
  RepositoryOpenRequestV2,
  RepositoryOpenResponseV2,
  RepositorySnapshotResponseV2,
  TaskActionPreviewRequestV2,
  TaskInspectionResponseV2,
  TaskReviseRequestV2,
} from "./schema.generated";

const REPO_ID_RE = /^[0-9a-f]{24}$/;
const SAFE_PRD_TASK_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

export interface RequestOptions {
  signal?: AbortSignal;
}

export class ApiV2ClientError extends Error {
  readonly status: number;
  readonly code: string;
  readonly isOutcomeUnknown: boolean;
  readonly rawBody?: string;

  constructor(
    status: number,
    code: string,
    message: string,
    options?: { rawBody?: string },
  ) {
    super(message);
    this.name = "ApiV2ClientError";
    this.status = status;
    this.code = code;
    this.isOutcomeUnknown = status === 409 && code === "outcome_unknown";
    this.rawBody = options?.rawBody;
  }
}

export function assertValidRepoId(repositoryId: string): string {
  if (!REPO_ID_RE.test(repositoryId)) {
    throw new ApiV2ClientError(400, "invalid_identifier", "Invalid repository identifier.");
  }
  return repositoryId;
}

export function assertValidPrdOrTaskId(
  value: string,
  field: "prd_id" | "task_id" | "finding_id" | "question_id",
): string {
  if (!SAFE_PRD_TASK_ID_RE.test(value) || value.includes("..")) {
    throw new ApiV2ClientError(400, "invalid_identifier", `Invalid ${field} identifier.`);
  }
  return value;
}

function defaultErrorMessageForStatus(status: number): string {
  switch (status) {
    case 400:
      return "Malformed request rejected by workbench server.";
    case 401:
      return "Authentication required or invalid credentials.";
    case 403:
      return "Request blocked by origin, CSRF, or read-only guard.";
    case 404:
      return "Requested repository, PRD, or task was not found.";
    case 405:
      return "Mutations are disabled on this read-only workbench server.";
    case 409:
      return "Version conflict or expired preview token. Refresh state and retry.";
    case 413:
      return "Payload exceeds configured server size limit.";
    case 502:
      return "Repository snapshot or projection failed.";
    case 503:
      return "Workbench server is temporarily busy. Retry shortly.";
    default:
      return `Workbench server returned HTTP ${status}.`;
  }
}

function isAsciiToken(value: unknown): value is string {
  if (typeof value !== "string" || value.length === 0) {
    return false;
  }
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x20 || code >= 0x7f) {
      return false;
    }
  }
  return true;
}

function matchesRequiredFields(value: unknown, shape: unknown): boolean {
  if (Array.isArray(shape)) {
    return Array.isArray(value) && value.every((item) => matchesRequiredFields(item, shape[0]));
  }
  if (shape === "integer") return Number.isInteger(value);
  if (typeof shape === "string") return typeof value === shape;
  if (!shape || typeof shape !== "object") return false;
  if ("$nullable" in shape) return value === null || matchesRequiredFields(value, shape.$nullable);
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  if ("$values" in shape) {
    return Object.values(value).every((item) => matchesRequiredFields(item, shape.$values));
  }
  return Object.entries(shape).every(([name, field]) => {
    const optional = name.endsWith("?");
    const key = optional ? name.slice(0, -1) : name;
    if (!Object.hasOwn(value, key)) return optional;
    return matchesRequiredFields((value as Record<string, unknown>)[key], field);
  });
}

function validateResponse(schema: keyof JsonResponses, value: unknown, isConfirmation: boolean): void {
  // A partial claim or release cannot fall through to the plain action outcome.
  const record = value && typeof value === "object" ? value : null;
  const lock = record && ("action" in record || "claim_id" in record);
  const name = schema === "ConfirmTaskActionOutcomeV2"
    ? (lock ? "TaskLockOutcomeV2" : "ActionOutcomeV2")
    : schema;
  const invalidAction = name === "TaskLockOutcomeV2" && record && "action" in record &&
    record.action !== "claim" && record.action !== "release";
  // Confirmation outcomes default to true when omitted. Merge checks can legitimately report false.
  const invalidOk = isConfirmation && record && "ok" in record && record.ok !== true;
  if (invalidOk || invalidAction || !matchesRequiredFields(value, REQUIRED_RESPONSE_FIELDS[name])) {
    throw new ApiV2ClientError(502, "invalid_response", `Invalid or missing fields in ${name}.`);
  }
}

export interface AnvilApiClientOptions {
  baseUrl?: string;
  bearerToken?: string | null;
  fetchImpl?: typeof fetch;
  csrfToken?: string | null;
  getRetryDelaysMs?: readonly number[];
}

const DEFAULT_GET_503_RETRY_DELAYS_MS: readonly number[] = [150, 350];

function sleepWithSignal(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0) {
    return Promise.resolve();
  }
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      const abortErr = new Error("Aborted");
      abortErr.name = "AbortError";
      reject(abortErr);
      return;
    }
    let timer: ReturnType<typeof globalThis.setTimeout>;
    const onAbort = () => {
      globalThis.clearTimeout(timer);
      const abortErr = new Error("Aborted");
      abortErr.name = "AbortError";
      reject(abortErr);
    };
    timer = globalThis.setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

export class AnvilApiClient {
  private readonly baseUrl: string;
  private readonly bearerToken: string | null;
  private readonly fetchImpl: typeof fetch;
  private readonly getRetryDelaysMs: readonly number[];
  private csrfToken: string | null;

  constructor(options: AnvilApiClientOptions = {}) {
    const rawBaseUrl = (options.baseUrl ?? "").trim();
    if (rawBaseUrl === "") {
      this.baseUrl = "";
    } else {
      const urlCheck = validateHostUrl(rawBaseUrl);
      if (!urlCheck.ok) {
        throw new ApiV2ClientError(400, "invalid_endpoint", urlCheck.error);
      }
      this.baseUrl = urlCheck.value;
    }

    if (options.bearerToken !== undefined && options.bearerToken !== null) {
      const tokenCheck = validateBearerToken(options.bearerToken);
      if (!tokenCheck.ok) {
        throw new ApiV2ClientError(400, "invalid_token", tokenCheck.error);
      }
      this.bearerToken = tokenCheck.value;
    } else {
      this.bearerToken = null;
    }

    this.fetchImpl = options.fetchImpl ?? ((...args) => globalThis.fetch(...args));
    this.getRetryDelaysMs = options.getRetryDelaysMs ?? DEFAULT_GET_503_RETRY_DELAYS_MS;
    this.csrfToken = options.csrfToken ?? null;
  }

  getBaseUrl(): string {
    return this.baseUrl;
  }

  getFetchImpl(): typeof fetch {
    return this.fetchImpl;
  }

  hasBearerToken(): boolean {
    return this.bearerToken !== null;
  }

  setCsrfToken(token: string | null): void {
    this.csrfToken = token;
  }

  getCsrfToken(): string | null {
    return this.csrfToken;
  }

  getEventsUrl(repositoryId?: string): string {
    if (repositoryId !== undefined) {
      assertValidRepoId(repositoryId);
      return `${this.baseUrl}/api/v2/events?repository_id=${repositoryId}`;
    }
    return `${this.baseUrl}/api/v2/events`;
  }

  async openEventsStream(repositoryId?: string, options?: RequestOptions): Promise<Response> {
    const url = this.getEventsUrl(repositoryId);
    const headers: Record<string, string> = {
      Accept: "text/event-stream",
      "Cache-Control": "no-cache",
    };
    if (this.bearerToken) {
      headers["Authorization"] = `Bearer ${this.bearerToken}`;
    }

    const response = await this.fetchImpl(url, {
      method: "GET",
      headers,
      signal: options?.signal,
      credentials: "same-origin",
      redirect: "error",
      cache: "no-store",
    });

    if (
      response.redirected ||
      response.type === "opaqueredirect" ||
      (response.status >= 300 && response.status < 400)
    ) {
      void response.body?.cancel().catch(() => {});
      throw new ApiV2ClientError(
        response.status >= 300 && response.status < 400 ? response.status : 403,
        "redirect_refused",
        "HTTP redirects are refused by the Anvil API client.",
      );
    }

    if (!response.ok) {
      const rawText = await response.text();
      const contentType = (response.headers.get("content-type") ?? "").toLowerCase();
      if (contentType.includes("application/json") && rawText) {
        try {
          const parsed = JSON.parse(rawText) as Partial<ApiV2ErrorEnvelope>;
          if (
            parsed?.ok === false &&
            parsed.error &&
            typeof parsed.error.code === "string" &&
            parsed.error.code.length > 0 &&
            typeof parsed.error.message === "string"
          ) {
            throw new ApiV2ClientError(
              response.status,
              parsed.error.code,
              parsed.error.message || defaultErrorMessageForStatus(response.status),
              { rawBody: rawText },
            );
          }
        } catch (err) {
          if (err instanceof ApiV2ClientError) {
            throw err;
          }
        }
      }
      throw new ApiV2ClientError(
        response.status,
        `http_${response.status}`,
        defaultErrorMessageForStatus(response.status),
        { rawBody: rawText || undefined },
      );
    }

    const contentType = (response.headers.get("content-type") ?? "").toLowerCase();
    if (!contentType.includes("text/event-stream")) {
      void response.body?.cancel().catch(() => {});
      throw new ApiV2ClientError(
        502,
        "invalid_response",
        "Event stream did not return text/event-stream.",
      );
    }

    if (!response.body) {
      throw new ApiV2ClientError(
        502,
        "invalid_response",
        "Event stream response body is unavailable.",
      );
    }

    return response;
  }

  async getHosts(options?: RequestOptions): Promise<HostDirectoryResponseV2> {
    return this.requestJson("HostDirectoryResponseV2", "GET", "/api/v2/hosts", undefined, options);
  }

  async getCatalog(options?: RequestOptions): Promise<CatalogResponseV2> {
    const catalog = await this.requestJson("CatalogResponseV2", "GET", "/api/v2/catalog", undefined, options);
    this.csrfToken = catalog.csrf_token ?? null;
    return catalog;
  }

  async getInbox(options?: RequestOptions): Promise<InboxResponseV2> {
    return this.requestJson("InboxResponseV2", "GET", "/api/v2/inbox", undefined, options);
  }

  async getRepositorySnapshot(
    repositoryId: string,
    options?: RequestOptions,
  ): Promise<RepositorySnapshotResponseV2> {
    const repo = assertValidRepoId(repositoryId);
    return this.requestJson(
      "RepositorySnapshotResponseV2",
      "GET",
      `/api/v2/repositories/${repo}/snapshot`,
      undefined,
      options,
    );
  }

  async getTaskInspection(
    repositoryId: string,
    prdId: string,
    taskId: string,
    options?: RequestOptions,
  ): Promise<TaskInspectionResponseV2> {
    const repo = assertValidRepoId(repositoryId);
    const prd = encodeURIComponent(assertValidPrdOrTaskId(prdId, "prd_id"));
    const task = encodeURIComponent(assertValidPrdOrTaskId(taskId, "task_id"));
    return this.requestJson(
      "TaskInspectionResponseV2",
      "GET",
      `/api/v2/repositories/${repo}/tasks/${prd}/${task}/inspection`,
      undefined,
      options,
    );
  }

  async getPrdDocument(
    repositoryId: string,
    prdId: string,
    options?: RequestOptions,
  ): Promise<PrdDocumentResponseV2> {
    const repo = assertValidRepoId(repositoryId);
    const prd = encodeURIComponent(assertValidPrdOrTaskId(prdId, "prd_id"));
    return this.requestJson(
      "PrdDocumentResponseV2",
      "GET",
      `/api/v2/repositories/${repo}/prds/${prd}`,
      undefined,
      options,
    );
  }

  async getConflicts(
    repositoryId: string,
    params?: { prd_id?: string },
    options?: RequestOptions,
  ): Promise<ConflictsResponseV2> {
    const repo = assertValidRepoId(repositoryId);
    const search = new URLSearchParams();
    if (params?.prd_id !== undefined) {
      search.set("prd_id", assertValidPrdOrTaskId(params.prd_id, "prd_id"));
    }
    const qs = search.toString();
    const path = qs
      ? `/api/v2/repositories/${repo}/conflicts?${qs}`
      : `/api/v2/repositories/${repo}/conflicts`;
    return this.requestJson("ConflictsResponseV2", "GET", path, undefined, options);
  }

  async getMergeCheck(
    repositoryId: string,
    prdId: string,
    taskId: string,
    options?: RequestOptions,
  ): Promise<MergeCheckResponseV2> {
    const repo = assertValidRepoId(repositoryId);
    const prd = encodeURIComponent(assertValidPrdOrTaskId(prdId, "prd_id"));
    const task = encodeURIComponent(assertValidPrdOrTaskId(taskId, "task_id"));
    return this.requestJson(
      "MergeCheckResponseV2",
      "GET",
      `/api/v2/repositories/${repo}/tasks/${prd}/${task}/merge-check`,
      undefined,
      options,
    );
  }

  async previewClaimRenew(
    repositoryId: string,
    prdId: string,
    taskId: string,
    body: ClaimRenewPreviewRequestV2 = {},
    options?: RequestOptions,
  ): Promise<PreviewResponseV2> {
    const repo = assertValidRepoId(repositoryId);
    const prd = encodeURIComponent(assertValidPrdOrTaskId(prdId, "prd_id"));
    const task = encodeURIComponent(assertValidPrdOrTaskId(taskId, "task_id"));
    return this.requestJson(
      "PreviewResponseV2",
      "POST",
      `/api/v2/repositories/${repo}/tasks/${prd}/${task}/claim/renew/preview`,
      body,
      options,
    );
  }

  async confirmClaimRenew(
    repositoryId: string,
    prdId: string,
    taskId: string,
    body: ClaimRenewConfirmRequestV2,
    options?: RequestOptions,
  ): Promise<ClaimRenewOutcomeV2> {
    const repo = assertValidRepoId(repositoryId);
    const prd = encodeURIComponent(assertValidPrdOrTaskId(prdId, "prd_id"));
    const task = encodeURIComponent(assertValidPrdOrTaskId(taskId, "task_id"));
    return this.requestJson(
      "ClaimRenewOutcomeV2",
      "POST",
      `/api/v2/repositories/${repo}/tasks/${prd}/${task}/claim/renew/confirm`,
      body,
      options,
    );
  }

  async reviseTask(
    repositoryId: string,
    prdId: string,
    taskId: string,
    body: TaskReviseRequestV2,
    options?: RequestOptions,
  ): Promise<TaskInspectionResponseV2> {
    const repo = assertValidRepoId(repositoryId);
    const prd = encodeURIComponent(assertValidPrdOrTaskId(prdId, "prd_id"));
    const task = encodeURIComponent(assertValidPrdOrTaskId(taskId, "task_id"));
    return this.requestJson(
      "TaskInspectionResponseV2",
      "POST",
      `/api/v2/repositories/${repo}/tasks/${prd}/${task}/revise`,
      body,
      options,
    );
  }

  async revisePrd(
    repositoryId: string,
    prdId: string,
    body: PrdReviseRequestV2,
    options?: RequestOptions,
  ): Promise<PrdDocumentResponseV2> {
    const repo = assertValidRepoId(repositoryId);
    const prd = encodeURIComponent(assertValidPrdOrTaskId(prdId, "prd_id"));
    return this.requestJson(
      "PrdDocumentResponseV2",
      "POST",
      `/api/v2/repositories/${repo}/prds/${prd}/revise`,
      body,
      options,
    );
  }

  async previewTaskAction(
    repositoryId: string,
    prdId: string,
    taskId: string,
    body: TaskActionPreviewRequestV2,
    options?: RequestOptions,
  ): Promise<PreviewResponseV2> {
    const repo = assertValidRepoId(repositoryId);
    const prd = encodeURIComponent(assertValidPrdOrTaskId(prdId, "prd_id"));
    const task = encodeURIComponent(assertValidPrdOrTaskId(taskId, "task_id"));
    return this.requestJson(
      "PreviewResponseV2",
      "POST",
      `/api/v2/repositories/${repo}/tasks/${prd}/${task}/preview`,
      body,
      options,
    );
  }

  async confirmTaskAction(
    repositoryId: string,
    prdId: string,
    taskId: string,
    body: ActionConfirmation,
    options?: RequestOptions & { expectedAction?: TaskActionPreviewRequestV2["action"] },
  ): Promise<ConfirmTaskActionOutcomeV2> {
    const repo = assertValidRepoId(repositoryId);
    const prd = encodeURIComponent(assertValidPrdOrTaskId(prdId, "prd_id"));
    const task = encodeURIComponent(assertValidPrdOrTaskId(taskId, "task_id"));
    const outcome = await this.requestJson(
      "ConfirmTaskActionOutcomeV2",
      "POST",
      `/api/v2/repositories/${repo}/tasks/${prd}/${task}/confirm`,
      body,
      options,
    );
    const expected = options?.expectedAction;
    if (expected) {
      const expectedLock = expected === "claim" || expected === "release" ? expected : undefined;
      if (("action" in outcome ? outcome.action : undefined) !== expectedLock) {
        throw new ApiV2ClientError(502, "invalid_response", "Unexpected task confirmation outcome.");
      }
    }
    return outcome;
  }

  async previewPrdAction(
    repositoryId: string,
    prdId: string,
    body: PrdActionPreviewRequestV2,
    options?: RequestOptions,
  ): Promise<PreviewResponseV2> {
    const repo = assertValidRepoId(repositoryId);
    const prd = encodeURIComponent(assertValidPrdOrTaskId(prdId, "prd_id"));
    return this.requestJson(
      "PreviewResponseV2",
      "POST",
      `/api/v2/repositories/${repo}/prds/${prd}/actions/preview`,
      body,
      options,
    );
  }

  async confirmPrdAction(
    repositoryId: string,
    prdId: string,
    body: PrdActionConfirmRequestV2,
    options?: RequestOptions,
  ): Promise<PrdDocumentResponseV2> {
    const repo = assertValidRepoId(repositoryId);
    const prd = encodeURIComponent(assertValidPrdOrTaskId(prdId, "prd_id"));
    return this.requestJson(
      "PrdDocumentResponseV2",
      "POST",
      `/api/v2/repositories/${repo}/prds/${prd}/actions/confirm`,
      body,
      options,
    );
  }

  async decideClosingFinding(
    repositoryId: string,
    prdId: string,
    findingId: string,
    body: ClosingFindingDecisionRequestV2,
    options?: RequestOptions,
  ): Promise<ClosingFindingDecisionOutcomeV2> {
    const repo = assertValidRepoId(repositoryId);
    const prd = encodeURIComponent(assertValidPrdOrTaskId(prdId, "prd_id"));
    const finding = encodeURIComponent(assertValidPrdOrTaskId(findingId, "finding_id"));
    return this.requestJson(
      "ClosingFindingDecisionOutcomeV2",
      "POST",
      `/api/v2/repositories/${repo}/prds/${prd}/closing-findings/${finding}/decision`,
      body,
      options,
    );
  }

  async answerQuestion(
    repositoryId: string,
    questionId: string,
    body: QuestionAnswerRequestV2,
    options?: RequestOptions,
  ): Promise<QuestionAnswerOutcomeV2> {
    const repo = assertValidRepoId(repositoryId);
    const qid = encodeURIComponent(assertValidPrdOrTaskId(questionId, "question_id"));
    return this.requestJson(
      "QuestionAnswerOutcomeV2",
      "POST",
      `/api/v2/repositories/${repo}/questions/${qid}/answer`,
      body,
      options,
    );
  }

  async previewPrdCreate(
    repositoryId: string,
    body: PrdCreatePreviewRequestV2,
    options?: RequestOptions,
  ): Promise<PreviewResponseV2> {
    const repo = assertValidRepoId(repositoryId);
    const prdId = assertValidPrdOrTaskId(body.prd_id, "prd_id");
    if (prdId === "prd" || prdId === "create") {
      throw new ApiV2ClientError(
        400,
        "invalid_identifier",
        "Reserved prd_id identifier; use a campaign slug.",
      );
    }
    return this.requestJson(
      "PreviewResponseV2",
      "POST",
      `/api/v2/repositories/${repo}/prds/create/preview`,
      { ...body, prd_id: prdId },
      options,
    );
  }

  async confirmPrdCreate(
    repositoryId: string,
    body: PrdCreateConfirmRequestV2,
    options?: RequestOptions,
  ): Promise<PrdDocumentResponseV2> {
    const repo = assertValidRepoId(repositoryId);
    return this.requestJson(
      "PrdDocumentResponseV2",
      "POST",
      `/api/v2/repositories/${repo}/prds/create/confirm`,
      body,
      options,
    );
  }

  async previewPlan(
    repositoryId: string,
    body: Pick<
      PlanPreviewRequestV2,
      "prd_id" | "expected_prd_revision" | "expected_source_digest" | "prune_force"
    > = {},
    options?: RequestOptions,
  ): Promise<PreviewResponseV2> {
    const repo = assertValidRepoId(repositoryId);
    const deterministicBody: Pick<
      PlanPreviewRequestV2,
      "prd_id" | "expected_prd_revision" | "expected_source_digest" | "prune_force"
    > = {};
    if (body.prd_id !== undefined && body.prd_id !== null) {
      deterministicBody.prd_id = assertValidPrdOrTaskId(body.prd_id, "prd_id");
    }
    if (body.expected_prd_revision !== undefined) {
      deterministicBody.expected_prd_revision = body.expected_prd_revision;
    }
    if (body.expected_source_digest !== undefined) {
      deterministicBody.expected_source_digest = body.expected_source_digest;
    }
    if (body.prune_force !== undefined) {
      deterministicBody.prune_force = body.prune_force;
    }
    return this.requestJson(
      "PreviewResponseV2",
      "POST",
      `/api/v2/repositories/${repo}/plan/preview`,
      deterministicBody,
      options,
    );
  }

  async confirmPlan(
    repositoryId: string,
    body: PlanConfirmRequestV2,
    options?: RequestOptions,
  ): Promise<PlanOutcomeV2> {
    const repo = assertValidRepoId(repositoryId);
    return this.requestJson(
      "PlanOutcomeV2",
      "POST",
      `/api/v2/repositories/${repo}/plan/confirm`,
      body,
      options,
    );
  }

  async getHostDiagnostics(options?: RequestOptions): Promise<HostDiagnosticsResponseV2> {
    return this.requestJson("HostDiagnosticsResponseV2", "GET", "/api/v2/host", undefined, options);
  }

  async browseFilesystem(
    path?: string | null,
    options?: RequestOptions,
  ): Promise<FilesystemBrowseResponseV2> {
    const trimmed = path?.trim();
    const endpoint =
      trimmed && trimmed.length > 0
        ? `/api/v2/filesystem/browse?path=${encodeURIComponent(trimmed)}`
        : "/api/v2/filesystem/browse";
    return this.requestJson("FilesystemBrowseResponseV2", "GET", endpoint, undefined, options);
  }

  async openRepository(
    body: RepositoryOpenRequestV2,
    options?: RequestOptions,
  ): Promise<RepositoryOpenResponseV2> {
    return this.requestJson(
      "RepositoryOpenResponseV2",
      "POST",
      "/api/v2/repositories/open",
      body,
      options,
    );
  }

  async closeRepository(
    repositoryId: string,
    options?: RequestOptions,
  ): Promise<RepositoryCloseResponseV2> {
    const repo = assertValidRepoId(repositoryId);
    return this.requestJson(
      "RepositoryCloseResponseV2",
      "POST",
      `/api/v2/repositories/${repo}/close`,
      {},
      options,
    );
  }

  async getSettings(options?: RequestOptions): Promise<GlobalSettingsResponseV2> {
    return this.requestJson("GlobalSettingsResponseV2", "GET", "/api/v2/settings", undefined, options);
  }

  private async requestJson<K extends keyof JsonResponses>(
    schema: K,
    method: "GET" | "POST",
    path: string,
    body?: unknown,
    options?: RequestOptions,
  ): Promise<JsonResponses[K]> {
    const headers: Record<string, string> = {
      Accept: "application/json",
    };
    if (this.bearerToken) {
      headers["Authorization"] = `Bearer ${this.bearerToken}`;
    }

    let encodedBody: string | undefined;
    if (method === "POST") {
      if (!this.csrfToken || !isAsciiToken(this.csrfToken)) {
        throw new ApiV2ClientError(
          403,
          "csrf_missing",
          "No valid CSRF token available. Server may be read-only or catalog has not loaded.",
        );
      }
      headers["Content-Type"] = "application/json";
      headers["X-Anvil-CSRF"] = this.csrfToken;
      encodedBody = JSON.stringify(body ?? {});
    }

    const maxAttempts = method === "GET" ? 1 + this.getRetryDelaysMs.length : 1;
    let response: Response | null = null;
    for (let attempt = 0; attempt < maxAttempts; attempt += 1) {
      response = await this.fetchImpl(`${this.baseUrl}${path}`, {
        method,
        headers,
        body: encodedBody,
        signal: options?.signal,
        credentials: "same-origin",
        redirect: "error",
      });
      if (
        method === "GET" &&
        response.status === 503 &&
        attempt < maxAttempts - 1 &&
        !options?.signal?.aborted
      ) {
        const delayMs = this.getRetryDelaysMs[attempt] ?? 400;
        await sleepWithSignal(delayMs, options?.signal);
        continue;
      }
      break;
    }
    if (!response) {
      throw new ApiV2ClientError(503, "http_503", defaultErrorMessageForStatus(503));
    }

    if (
      response.redirected ||
      response.type === "opaqueredirect" ||
      (response.status >= 300 && response.status < 400)
    ) {
      throw new ApiV2ClientError(
        response.status >= 300 && response.status < 400 ? response.status : 403,
        "redirect_refused",
        "HTTP redirects are refused by the Anvil API client.",
      );
    }

    const rawText = await response.text();
    const contentType = (response.headers.get("content-type") ?? "").toLowerCase();
    const looksJson = contentType.includes("application/json");

    if (!response.ok) {
      if (looksJson && rawText) {
        try {
          const parsed = JSON.parse(rawText) as Partial<ApiV2ErrorEnvelope>;
          if (
            parsed?.ok === false &&
            parsed.error &&
            typeof parsed.error.code === "string" &&
            parsed.error.code.length > 0 &&
            typeof parsed.error.message === "string"
          ) {
            throw new ApiV2ClientError(
              response.status,
              parsed.error.code,
              parsed.error.message || defaultErrorMessageForStatus(response.status),
              { rawBody: rawText },
            );
          }
        } catch (err) {
          if (err instanceof ApiV2ClientError) {
            throw err;
          }
        }
      }
      throw new ApiV2ClientError(
        response.status,
        `http_${response.status}`,
        defaultErrorMessageForStatus(response.status),
        { rawBody: rawText || undefined },
      );
    }

    if (!rawText) {
      throw new ApiV2ClientError(502, "invalid_response", "Empty JSON response from workbench server.");
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawText);
    } catch {
      throw new ApiV2ClientError(502, "invalid_response", "Malformed JSON returned by workbench server.", {
        rawBody: rawText,
      });
    }
    validateResponse(schema, parsed, method === "POST" && path.endsWith("/confirm"));
    return parsed as JsonResponses[K];
  }
}
