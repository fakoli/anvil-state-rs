import { useMemo, useRef, useState } from "react";
import { ApiV2ClientError } from "../api/client";
import { normalizePrdTargetKey } from "../api/snapshotTypes";
import {
  collectDistinctHostIds,
  formatActorAttribution,
  normalizeHostId,
} from "../utils/claimTelemetry";
import type {
  ClosingFindingDecisionOutcomeV2,
  ClosingFindingDecisionRequestV2,
  InboxClosingFindingItemV2,
  InboxNoticeItemV2,
  InboxQuestionItemV2,
  InboxResponseV2,
  QuestionAnswerOutcomeV2,
  QuestionAnswerRequestV2,
} from "../api/schema.generated";

type ClosingDecisionKind = ClosingFindingDecisionRequestV2["decision"];
type QuestionAnswerDecision = QuestionAnswerRequestV2["decision"];

function formatQuestionAge(askedAt: string, observedAt: string): string {
  const askedMs = Date.parse(askedAt);
  const nowMs = Date.parse(observedAt);
  if (!Number.isFinite(askedMs) || !Number.isFinite(nowMs)) {
    return askedAt;
  }
  const diffSecs = Math.max(0, Math.floor((nowMs - askedMs) / 1000));
  if (diffSecs < 60) {
    return "just now";
  }
  const diffMins = Math.floor(diffSecs / 60);
  if (diffMins < 60) {
    return `${diffMins}m ago`;
  }
  const diffHours = Math.floor(diffMins / 60);
  if (diffHours < 48) {
    return `${diffHours}h ago`;
  }
  const diffDays = Math.floor(diffHours / 24);
  return `${diffDays}d ago`;
}

function bareTaskId(raw: string): string {
  const idx = raw.lastIndexOf(":");
  return idx >= 0 ? raw.slice(idx + 1) : raw;
}

export interface ReviewInboxProps {
  inbox: InboxResponseV2 | null;
  loading?: boolean;
  onRefresh: () => void;
  onOpenTask: (repositoryId: string, prdId: string, taskId: string) => void;
  onOpenDecision: (repositoryId: string, prdId: string) => void;
  writableRepoIds?: ReadonlySet<string>;
  onDecideClosingFinding?: (
    item: InboxClosingFindingItemV2,
    decision: ClosingDecisionKind,
    reason: string,
  ) => Promise<ClosingFindingDecisionOutcomeV2>;
  onAnswerQuestion?: (
    item: InboxQuestionItemV2,
    decision: QuestionAnswerDecision,
    answer: string,
  ) => Promise<QuestionAnswerOutcomeV2>;
}

function deduplicateNotices(notices: InboxNoticeItemV2[]): InboxNoticeItemV2[] {
  const byCause = new Map<string, InboxNoticeItemV2>();
  for (const notice of notices) {
    const key = `${notice.repository_id}:${notice.kind}:${notice.code}:${notice.audience ?? ""}`;
    const existing = byCause.get(key);
    if (!existing) {
      byCause.set(key, { ...notice });
    } else {
      existing.count += notice.count;
      if (notice.last_seen_at > existing.last_seen_at) {
        existing.last_seen_at = notice.last_seen_at;
        existing.loss = notice.loss;
        existing.next_command = notice.next_command;
      }
    }
  }
  return Array.from(byCause.values());
}

export function ReviewInbox({
  inbox,
  loading = false,
  onRefresh,
  onOpenTask,
  onOpenDecision,
  writableRepoIds,
  onDecideClosingFinding,
  onAnswerQuestion,
}: ReviewInboxProps) {
  const [reasonByKey, setReasonByKey] = useState<Record<string, string>>({});
  const [hostFilter, setHostFilter] = useState<string>("");
  const [errorByKey, setErrorByKey] = useState<Record<string, string>>({});
  const [submittingByKey, setSubmittingByKey] = useState<Record<string, boolean>>({});
  const inFlightKeysRef = useRef<Set<string>>(new Set());
  const [answerByQuestionKey, setAnswerByQuestionKey] = useState<Record<string, string>>({});
  const [questionErrorByKey, setQuestionErrorByKey] = useState<Record<string, string>>({});
  const [questionSubmittingByKey, setQuestionSubmittingByKey] = useState<Record<string, boolean>>({});
  const [answeredQuestionKeys, setAnsweredQuestionKeys] = useState<Record<string, boolean>>({});
  const questionInFlightRef = useRef<Set<string>>(new Set());
  const [answeredBanner, setAnsweredBanner] = useState<{
    questionId: string;
    taskId: string;
    repositoryId: string;
    prdId: string;
    decision: QuestionAnswerDecision;
    reopenedToReady: boolean;
    followUpTaskId: string | null;
  } | null>(null);
  const [resolvedBanner, setResolvedBanner] = useState<{
    findingId: string;
    title: string;
    decision: ClosingDecisionKind;
    taskId: string | null;
    storedTaskId: string | null;
    repositoryId: string;
    prdId: string;
  } | null>(null);

  const hostOptions = useMemo(() => {
    if (!inbox) {
      return [];
    }
    return collectDistinctHostIds([
      ...inbox.tasks.map((task) => task.host_id),
      ...(inbox.questions ?? []).map((question) => question.host_id),
    ]);
  }, [inbox]);

  if (loading && !inbox) {
    return (
      <div className="pane-card">
        <p className="pane-muted">Loading cross-repository Review Inbox...</p>
      </div>
    );
  }

  if (!inbox) {
    return (
      <div className="pane-card">
        <div className="lens-header">
          <p className="pane-muted">Review Inbox unavailable.</p>
          <button type="button" className="btn-secondary" onClick={onRefresh}>
            Refresh
          </button>
        </div>
      </div>
    );
  }

  const matchesHostFilter = (hostId?: string | null): boolean =>
    !hostFilter || normalizeHostId(hostId) === hostFilter;

  const filteredTasks = inbox.tasks.filter((task) => matchesHostFilter(task.host_id));
  const blockedTasks = filteredTasks.filter(
    (task) => task.inbox_kind === "blocked" || task.status === "blocked",
  );
  const reviewTasks = filteredTasks.filter(
    (task) =>
      task.status !== "blocked" &&
      task.inbox_kind !== "blocked" &&
      (task.status === "needs_review" ||
        (task.inbox_kind !== "labelled" && !(task.labels && task.labels.length > 0))),
  );
  const labelledTasks = filteredTasks.filter(
    (task) =>
      task.status !== "blocked" &&
      task.inbox_kind !== "blocked" &&
      task.status !== "needs_review" &&
      (task.inbox_kind === "labelled" || (task.labels && task.labels.length > 0)),
  );
  const openNotices = deduplicateNotices(inbox.notices ?? []);
  const openQuestions = (inbox.questions ?? []).filter(
    (q) =>
      !answeredQuestionKeys[`${q.repository_id}:${q.question_id}`] &&
      matchesHostFilter(q.host_id),
  );
  const closingFindings = inbox.closing_findings ?? [];
  const questionCount =
    inbox.questions !== undefined || hostFilter
      ? openQuestions.length
      : (inbox.summary.question_count ?? 0);
  const blockedCount = hostFilter
    ? blockedTasks.length
    : (inbox.summary.blocked_count ?? blockedTasks.length);
  const labelledCount =
    hostFilter || inbox.tasks.length > 0
      ? labelledTasks.length
      : (inbox.summary.labelled_count ?? 0);
  const reviewCount = hostFilter ? reviewTasks.length : inbox.summary.needs_review_count;
  const noticeCount = inbox.notices !== undefined ? openNotices.length : (inbox.summary.notice_count ?? 0);
  const closingFindingCount =
    inbox.closing_findings !== undefined
      ? closingFindings.length
      : (inbox.summary.closing_finding_count ?? 0);
  const hostFilterEmpty =
    Boolean(hostFilter) &&
    openQuestions.length === 0 &&
    blockedTasks.length === 0 &&
    labelledTasks.length === 0 &&
    reviewTasks.length === 0;

  async function submitClosingDecision(
    item: InboxClosingFindingItemV2,
    decision: ClosingDecisionKind,
  ) {
    const key = `${item.repository_id}:${item.review_id}:${item.finding_id}`;
    if (inFlightKeysRef.current.has(key)) {
      return;
    }
    const trimmed = (reasonByKey[key] ?? "").trim();
    if (!trimmed) {
      setErrorByKey((prev) => ({
        ...prev,
        [key]: "A reason is required before recording a closing finding decision.",
      }));
      return;
    }
    if (
      !onDecideClosingFinding ||
      (writableRepoIds !== undefined && !writableRepoIds.has(item.repository_id))
    ) {
      setErrorByKey((prev) => ({
        ...prev,
        [key]: "Closing finding decisions are unavailable in read-only mode.",
      }));
      return;
    }
    inFlightKeysRef.current.add(key);
    setSubmittingByKey((prev) => ({ ...prev, [key]: true }));
    setErrorByKey((prev) => {
      const next = { ...prev };
      delete next[key];
      return next;
    });
    try {
      const outcome = await onDecideClosingFinding(item, decision, trimmed);
      setReasonByKey((prev) => {
        const next = { ...prev };
        delete next[key];
        return next;
      });
      const storedTaskId = outcome.task_id ?? null;
      setResolvedBanner({
        findingId: item.finding_id,
        title: item.title,
        decision: outcome.decision,
        taskId: storedTaskId ? bareTaskId(storedTaskId) : null,
        storedTaskId,
        repositoryId: item.repository_id,
        prdId: normalizePrdTargetKey(item.prd_id),
      });
    } catch (err) {
      let msg: string;
      if (err instanceof ApiV2ClientError) {
        msg =
          err.status === 409 || err.code === "stale_closing_finding"
            ? `Stale finding: ${err.message}`
            : err.message;
      } else if (err instanceof Error) {
        msg = err.message;
      } else {
        msg = "Failed to record closing finding decision.";
      }
      setErrorByKey((prev) => ({ ...prev, [key]: msg }));
    } finally {
      inFlightKeysRef.current.delete(key);
      setSubmittingByKey((prev) => {
        if (!prev[key]) return prev;
        const next = { ...prev };
        delete next[key];
        return next;
      });
    }
  }

  async function submitQuestionAnswer(
    item: InboxQuestionItemV2,
    decision: QuestionAnswerDecision,
    overrideAnswer?: string,
  ) {
    const key = `${item.repository_id}:${item.question_id}`;
    if (questionInFlightRef.current.has(key)) {
      return;
    }
    const rawAnswer = overrideAnswer ?? answerByQuestionKey[key] ?? "";
    const trimmed = rawAnswer.trim();
    if (!trimmed) {
      setQuestionErrorByKey((prev) => ({
        ...prev,
        [key]: item.assumption
          ? "Enter a different answer before sending."
          : "Enter an answer before sending.",
      }));
      return;
    }
    if (
      !onAnswerQuestion ||
      (writableRepoIds !== undefined && !writableRepoIds.has(item.repository_id))
    ) {
      setQuestionErrorByKey((prev) => ({
        ...prev,
        [key]: "Answering questions is unavailable in read-only mode.",
      }));
      return;
    }
    questionInFlightRef.current.add(key);
    setQuestionSubmittingByKey((prev) => ({ ...prev, [key]: true }));
    setQuestionErrorByKey((prev) => {
      const next = { ...prev };
      delete next[key];
      return next;
    });
    try {
      const outcome = await onAnswerQuestion(item, decision, trimmed);
      setAnsweredQuestionKeys((prev) => ({ ...prev, [key]: true }));
      setAnswerByQuestionKey((prev) => {
        const next = { ...prev };
        delete next[key];
        return next;
      });
      setAnsweredBanner({
        questionId: outcome.question_id,
        taskId: outcome.task_id,
        repositoryId: item.repository_id,
        prdId: normalizePrdTargetKey(item.prd_id),
        decision: outcome.decision,
        reopenedToReady: outcome.reopened_to_ready,
        followUpTaskId: outcome.follow_up_task_id ?? null,
      });
    } catch (err) {
      let msg: string;
      if (err instanceof ApiV2ClientError) {
        msg =
          err.status === 409 || err.code === "question_already_answered"
            ? `Already answered: ${err.message}`
            : err.message;
      } else if (err instanceof Error) {
        msg = err.message;
      } else {
        msg = "Failed to record answer.";
      }
      setQuestionErrorByKey((prev) => ({ ...prev, [key]: msg }));
    } finally {
      questionInFlightRef.current.delete(key);
      setQuestionSubmittingByKey((prev) => {
        if (!prev[key]) return prev;
        const next = { ...prev };
        delete next[key];
        return next;
      });
    }
  }

  return (
    <div className="inbox-lens" role="region" aria-label="Cross-repository Review Inbox">
      <div className="lens-header">
        <div>
          <h2 className="pane-heading">Review Inbox</h2>
          <p className="pane-muted">
            {questionCount} open question(s) &middot;{" "}
            {closingFindingCount} closing finding(s) &middot;{" "}
            {blockedCount} blocked &middot; {labelledCount} labelled &middot;{" "}
            {noticeCount} open notice(s) &middot;{" "}
            {reviewCount} task(s) awaiting review &middot;{" "}
            {inbox.summary.decision_count} open decision(s) across{" "}
            {inbox.summary.repositories_ok}/{inbox.summary.repositories_total} repositories
          </p>
        </div>
        <div className="lens-header-actions">
          {(hostOptions.length > 0 || hostFilter !== "") && (
            <select
              aria-label="Filter inbox by host"
              data-testid="inbox-host-filter"
              className="host-filter-select"
              value={hostFilter}
              onChange={(e) => setHostFilter(e.target.value)}
            >
              <option value="">All hosts</option>
              {hostOptions.map((hostId) => (
                <option key={hostId} value={hostId}>
                  Host: {hostId}
                </option>
              ))}
            </select>
          )}
          <button type="button" className="btn-secondary" onClick={onRefresh}>
            Refresh
          </button>
        </div>
      </div>

      {hostFilterEmpty && (
        <div className="pane-card" role="status" data-testid="inbox-host-empty">
          <p className="pane-muted">
            No inbox items match host <code>{hostFilter}</code>.
          </p>
          <button
            type="button"
            className="btn-secondary"
            onClick={() => setHostFilter("")}
          >
            Clear host filter
          </button>
        </div>
      )}

      {answeredBanner && (
        <div className="inbox-section" role="status" aria-live="polite">
          <div className="cockpit-card closing-outcome-banner">
            <div className="inbox-item-top">
              <strong>
                {answeredBanner.decision === "disagree"
                  ? `Different answer recorded for ${answeredBanner.questionId} (${answeredBanner.taskId})`
                  : `Answer recorded for ${answeredBanner.questionId} (${answeredBanner.taskId})`}
              </strong>
              <button
                type="button"
                className="btn-secondary"
                onClick={() => setAnsweredBanner(null)}
              >
                Dismiss
              </button>
            </div>
            {answeredBanner.reopenedToReady && (
              <p className="pane-muted">Task reopened to ready.</p>
            )}
            {answeredBanner.followUpTaskId && (
              <p className="pane-muted">
                Follow-up small task <code>{answeredBanner.followUpTaskId}</code> created.
              </p>
            )}
          </div>
        </div>
      )}

      {openQuestions.length > 0 && (
        <div className="inbox-section" aria-label="Open Questions">
          <h3 className="inbox-section-title">Open Questions ({openQuestions.length})</h3>
          <div className="inbox-cards">
            {openQuestions.map((item) => {
              const key = `${item.repository_id}:${item.question_id}`;
              const answerValue = answerByQuestionKey[key] ?? "";
              const errorMessage = questionErrorByKey[key];
              const isSubmitting = Boolean(questionSubmittingByKey[key]);
              const canAnswer =
                Boolean(onAnswerQuestion) &&
                (writableRepoIds === undefined || writableRepoIds.has(item.repository_id));
              const hasAssumption = Boolean(item.assumption);
              const ageLabel = formatQuestionAge(item.asked_at, inbox.observed_at);
              return (
                <article key={key} className="cockpit-card inbox-question-card">
                  <div className="inbox-item-top">
                    <span className="task-id-pill">
                      {item.repository_label} / {item.task_id} / {item.question_id}
                    </span>
                    <span className={item.blocked_task ? "verdict-pill is-warn" : "prd-status-pill"}>
                      {item.blocked_task ? "Blocked" : "Open question"}
                    </span>
                  </div>
                  <div className="inbox-item-title">{item.question}</div>
                  <div className="inbox-item-meta">
                    <span title={item.asked_at}>Asked {ageLabel}</span>
                    <span
                      className={item.host_id ? "claim-chip claim-chip-actor" : undefined}
                      data-testid={item.host_id ? "question-host-badge" : undefined}
                    >
                      by {formatActorAttribution(item.asked_by, item.host_id)}
                    </span>
                  </div>
                  {item.assumption ? (
                    <p className="inbox-question-assumption">
                      <strong>Assumed answer:</strong> {item.assumption}
                    </p>
                  ) : (
                    <p className="pane-muted">
                      No assumption provided &mdash; task is blocked until answered.
                    </p>
                  )}
                  {canAnswer ? (
                    <div className="inbox-question-controls">
                      {hasAssumption && (
                        <div className="cockpit-action-row">
                          <button
                            type="button"
                            className="btn-primary"
                            disabled={isSubmitting}
                            onClick={() =>
                              void submitQuestionAnswer(item, "agree", item.assumption ?? "")
                            }
                          >
                            {isSubmitting ? "Submitting..." : "Agree"}
                          </button>
                        </div>
                      )}
                      <label className="closing-reason-label" htmlFor={`question-answer-${key}`}>
                        {hasAssumption ? "Different answer" : "Answer to unblock task"}
                      </label>
                      <textarea
                        id={`question-answer-${key}`}
                        className="modal-input closing-reason-input"
                        rows={2}
                        placeholder={
                          hasAssumption
                            ? "Enter a different answer..."
                            : "Enter an answer for the agent..."
                        }
                        value={answerValue}
                        disabled={isSubmitting}
                        onChange={(e) => {
                          const nextVal = e.target.value;
                          setAnswerByQuestionKey((prev) => ({ ...prev, [key]: nextVal }));
                          if (questionErrorByKey[key]) {
                            setQuestionErrorByKey((prev) => {
                              const next = { ...prev };
                              delete next[key];
                              return next;
                            });
                          }
                        }}
                      />
                      {errorMessage && (
                        <div className="inbox-error-card" role="alert">
                          {errorMessage}
                        </div>
                      )}
                      <div className="cockpit-action-row">
                        <button
                          type="button"
                          className={hasAssumption ? "btn-secondary" : "btn-primary"}
                          disabled={isSubmitting}
                          onClick={() =>
                            void submitQuestionAnswer(
                              item,
                              hasAssumption ? "disagree" : "agree",
                            )
                          }
                        >
                          {isSubmitting
                            ? "Submitting..."
                            : hasAssumption
                              ? "Send different answer"
                              : "Send answer"}
                        </button>
                      </div>
                    </div>
                  ) : (
                    <p className="pane-muted" role="status">
                      Read-only mode: answering questions is disabled for this repository.
                    </p>
                  )}
                </article>
              );
            })}
          </div>
        </div>
      )}

      {resolvedBanner && (
        <div className="inbox-section" role="status" aria-live="polite">
          <div className="cockpit-card closing-outcome-banner">
            <div className="inbox-item-top">
              <strong>
                {resolvedBanner.decision === "fix_it" && resolvedBanner.taskId
                  ? `Ready small task ${resolvedBanner.taskId} created for ${resolvedBanner.findingId}`
                  : `Decision recorded: left ${resolvedBanner.findingId} as-is`}
              </strong>
              <button
                type="button"
                className="btn-secondary"
                onClick={() => setResolvedBanner(null)}
              >
                Dismiss
              </button>
            </div>
            <p className="pane-muted">{resolvedBanner.title}</p>
            {resolvedBanner.decision === "fix_it" && resolvedBanner.taskId && (
              <div className="cockpit-action-row">
                <button
                  type="button"
                  className="btn-primary"
                  onClick={() =>
                    onOpenTask(
                      resolvedBanner.repositoryId,
                      resolvedBanner.prdId,
                      resolvedBanner.taskId!,
                    )
                  }
                >
                  Open {resolvedBanner.taskId}
                </button>
              </div>
            )}
          </div>
        </div>
      )}

      {closingFindings.length > 0 && (
        <div className="inbox-section" aria-label="Closing Findings Awaiting Owner">
          <h3 className="inbox-section-title">
            Closing Findings Awaiting Owner ({closingFindings.length})
          </h3>
          <div className="inbox-cards">
            {closingFindings.map((item) => {
              const key = `${item.repository_id}:${item.review_id}:${item.finding_id}`;
              const reasonValue = reasonByKey[key] ?? "";
              const errorMessage = errorByKey[key];
              const isSubmitting = Boolean(submittingByKey[key]);
              const canDecide =
                Boolean(onDecideClosingFinding) &&
                (writableRepoIds === undefined || writableRepoIds.has(item.repository_id));
              return (
                <article key={key} className="cockpit-card closing-finding-card">
                  <div className="inbox-item-top">
                    <span className="task-id-pill">
                      {item.repository_label} / {item.prd_id} / {item.finding_id}
                    </span>
                    <span className="verdict-pill is-warn">
                      {item.kind === "disputed_by_agent"
                        ? "Disputed by agent"
                        : "High impact (outside plan)"}
                    </span>
                  </div>
                  <div className="inbox-item-title">{item.title}</div>
                  <p className="closing-finding-effect">
                    <strong>Observed effect:</strong> {item.user_impact}
                  </p>
                  {item.disputed_reason && (
                    <p className="closing-finding-dispute">
                      <strong>Dispute reason</strong>
                      {item.linked_task_id ? ` (${item.linked_task_id})` : ""}:{" "}
                      {item.disputed_reason}
                    </p>
                  )}
                  <div className="inbox-item-meta">
                    <span>
                      Test: <code>{item.test_command}</code>
                    </span>
                  </div>
                  {item.output_extract && (
                    <pre className="closing-output-extract">
                      <code>{item.output_extract}</code>
                    </pre>
                  )}
                  {canDecide ? (
                    <div className="closing-decision-controls">
                      <label className="closing-reason-label" htmlFor={`closing-reason-${key}`}>
                        Owner decision reason (required)
                      </label>
                      <textarea
                        id={`closing-reason-${key}`}
                        className="modal-input closing-reason-input"
                        rows={2}
                        placeholder="Explain why to fix or leave this finding..."
                        value={reasonValue}
                        disabled={isSubmitting}
                        onChange={(e) => {
                          const nextVal = e.target.value;
                          setReasonByKey((prev) => ({ ...prev, [key]: nextVal }));
                          if (errorByKey[key]) {
                            setErrorByKey((prev) => {
                              const next = { ...prev };
                              delete next[key];
                              return next;
                            });
                          }
                        }}
                      />
                      {errorMessage && (
                        <div className="inbox-error-card" role="alert">
                          {errorMessage}
                        </div>
                      )}
                      <div className="cockpit-action-row">
                        <button
                          type="button"
                          className="btn-primary"
                          disabled={isSubmitting}
                          onClick={() => void submitClosingDecision(item, "fix_it")}
                        >
                          {isSubmitting ? "Submitting..." : "Fix it"}
                        </button>
                        <button
                          type="button"
                          className="btn-secondary"
                          disabled={isSubmitting}
                          onClick={() => void submitClosingDecision(item, "leave_it")}
                        >
                          Leave it
                        </button>
                      </div>
                    </div>
                  ) : (
                    <p className="pane-muted" role="status">
                      Read-only mode: owner decisions are disabled for this repository.
                    </p>
                  )}
                </article>
              );
            })}
          </div>
        </div>
      )}

      {inbox.repository_errors.length > 0 && (
        <div className="inbox-section">
          <h3 className="inbox-section-title">Unavailable Repositories</h3>
          {inbox.repository_errors.map((err) => (
            <div key={err.repository_id} className="inbox-error-card" role="status">
              <strong>{err.repository_label}</strong> ({err.code}): {err.message}
            </div>
          ))}
        </div>
      )}

      <div className="inbox-section" aria-label="Open Notices">
        <h3 className="inbox-section-title">Open Notices ({openNotices.length})</h3>
        {openNotices.length === 0 ? (
          <p className="pane-muted">Zero open notices.</p>
        ) : (
          <div className="inbox-cards">
            {openNotices.map((notice) => (
              <div
                key={`${notice.repository_id}:${notice.kind}:${notice.code}:${notice.audience ?? ""}`}
                className="inbox-error-card"
                role="status"
              >
                <div className="inbox-item-top">
                  <span className="task-id-pill">
                    {notice.repository_label} / {notice.code}
                  </span>
                  <span className="prd-status-pill">x{notice.count}</span>
                </div>
                <div className="inbox-item-title">{notice.loss}</div>
                <div className="inbox-item-meta">
                  <span>Next: <code>{notice.next_command}</code></span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {blockedTasks.length > 0 && (
        <div className="inbox-section" aria-label="Blocked Tasks">
          <h3 className="inbox-section-title">Blocked Tasks ({blockedTasks.length})</h3>
          <div className="inbox-cards">
            {blockedTasks.map((task) => (
              <button
                key={`${task.repository_id}:${task.prd_id}:${task.task_id}`}
                type="button"
                className="inbox-item-card"
                onClick={() => onOpenTask(task.repository_id, normalizePrdTargetKey(task.prd_id), task.task_id)}
              >
                <span className="inbox-item-top">
                  <span className="task-id-pill">
                    {task.repository_label} / {task.stored_task_id}
                  </span>
                  <span className={`priority-pill is-${task.priority}`}>{task.priority}</span>
                </span>
                <span className="inbox-item-title">{task.title}</span>
                {(task.claimed_by || task.host_id) && (
                  <span className="inbox-item-meta">
                    <span className="claim-chip claim-chip-actor" data-testid="inbox-task-host-badge">
                      {formatActorAttribution(task.claimed_by ?? "agent", task.host_id)}
                    </span>
                  </span>
                )}
                {task.blocked_reason && (
                  <span className="inbox-item-meta">
                    <span>Blocked: {task.blocked_reason}</span>
                  </span>
                )}
                {task.last_failing_output && (
                  <span className="inbox-item-meta">
                    <span>Last failure: <code>{task.last_failing_output}</code></span>
                  </span>
                )}
                {task.next_command && (
                  <span className="inbox-item-meta">
                    <span>Next: <code>{task.next_command}</code></span>
                  </span>
                )}
              </button>
            ))}
          </div>
        </div>
      )}

      {labelledTasks.length > 0 && (
        <div className="inbox-section" aria-label="Active Labelled Work">
          <h3 className="inbox-section-title">Active Labelled Work ({labelledTasks.length})</h3>
          <div className="inbox-cards">
            {labelledTasks.map((task) => (
              <button
                key={`${task.repository_id}:${task.prd_id}:${task.task_id}`}
                type="button"
                className="inbox-item-card"
                onClick={() => onOpenTask(task.repository_id, normalizePrdTargetKey(task.prd_id), task.task_id)}
              >
                <span className="inbox-item-top">
                  <span className="task-id-pill">
                    {task.repository_label} / {task.stored_task_id}
                  </span>
                  <span className={`priority-pill is-${task.priority}`}>{task.priority}</span>
                </span>
                <span className="inbox-item-title">{task.title}</span>
                {task.last_failing_output && (
                  <span className="inbox-item-meta">
                    <span>Last failure: <code>{task.last_failing_output}</code></span>
                  </span>
                )}
                <span className="inbox-item-meta">
                  {(task.claimed_by || task.host_id) && (
                    <span className="claim-chip claim-chip-actor" data-testid="inbox-task-host-badge">
                      {formatActorAttribution(task.claimed_by ?? "agent", task.host_id)}
                    </span>
                  )}
                  {(task.labels ?? []).map((lbl) => (
                    <span key={lbl} className="verdict-pill is-warn">
                      {lbl}
                    </span>
                  ))}
                  {task.unplanned && <span>Unplanned</span>}
                  <span>v{task.revision}</span>
                </span>
              </button>
            ))}
          </div>
        </div>
      )}

      <div className="inbox-section">
        <h3 className="inbox-section-title">Needs Review ({reviewTasks.length})</h3>
        {reviewTasks.length === 0 ? (
          <p className="pane-muted">Zero tasks pending review.</p>
        ) : (
          <div className="inbox-cards">
            {reviewTasks.map((task) => (
              <button
                key={`${task.repository_id}:${task.prd_id}:${task.task_id}`}
                type="button"
                className="inbox-item-card"
                onClick={() => onOpenTask(task.repository_id, normalizePrdTargetKey(task.prd_id), task.task_id)}
              >
                <span className="inbox-item-top">
                  <span className="task-id-pill">
                    {task.repository_label} / {task.stored_task_id}
                  </span>
                  <span className={`priority-pill is-${task.priority}`}>{task.priority}</span>
                </span>
                <span className="inbox-item-title">{task.title}</span>
                {task.last_failing_output && (
                  <span className="inbox-item-meta">
                    <span>Last failure: <code>{task.last_failing_output}</code></span>
                  </span>
                )}
                <span className="inbox-item-meta">
                  {(task.claimed_by || task.host_id) && (
                    <span className="claim-chip claim-chip-actor" data-testid="inbox-task-host-badge">
                      {formatActorAttribution(task.claimed_by ?? "agent", task.host_id)}
                    </span>
                  )}
                  {(task.labels ?? []).map((lbl) => (
                    <span key={lbl} className="verdict-pill is-warn">
                      {lbl}
                    </span>
                  ))}
                  {task.unplanned && <span>Unplanned</span>}
                  <span>v{task.revision}</span>
                  <span>{task.has_evidence ? "checks recorded" : "no checks recorded"}</span>
                </span>
              </button>
            ))}
          </div>
        )}
      </div>

      <div className="inbox-section">
        <h3 className="inbox-section-title">Open PRD Decisions ({inbox.decisions.length})</h3>
        {inbox.decisions.length === 0 ? (
          <p className="pane-muted">Zero unresolved PRD decision markers.</p>
        ) : (
          <div className="inbox-cards">
            {inbox.decisions.map((decision) => (
              <button
                key={`${decision.repository_id}:${decision.prd_id}:${decision.decision_id}`}
                type="button"
                className="inbox-item-card"
                onClick={() => onOpenDecision(decision.repository_id, normalizePrdTargetKey(decision.prd_id))}
              >
                <span className="inbox-item-top">
                  <span className="task-id-pill">
                    {decision.repository_label} / {decision.prd_id}
                  </span>
                  <span className="prd-status-pill">{decision.kind}</span>
                </span>
                <span className="inbox-item-title">{decision.text}</span>
                <span className="inbox-item-meta">{decision.location}</span>
              </button>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
