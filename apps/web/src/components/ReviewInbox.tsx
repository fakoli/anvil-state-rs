import { normalizePrdTargetKey } from "../api/snapshotTypes";
import type { InboxNoticeItemV2, InboxResponseV2 } from "../api/schema.generated";

export interface ReviewInboxProps {
  inbox: InboxResponseV2 | null;
  loading?: boolean;
  onRefresh: () => void;
  onOpenTask: (repositoryId: string, prdId: string, taskId: string) => void;
  onOpenDecision: (repositoryId: string, prdId: string) => void;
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
}: ReviewInboxProps) {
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

  const blockedTasks = inbox.tasks.filter(
    (task) => task.inbox_kind === "blocked" || task.status === "blocked",
  );
  const reviewTasks = inbox.tasks.filter(
    (task) =>
      task.status !== "blocked" &&
      task.inbox_kind !== "blocked" &&
      (task.status === "needs_review" ||
        (task.inbox_kind !== "labelled" && !(task.labels && task.labels.length > 0))),
  );
  const labelledTasks = inbox.tasks.filter(
    (task) =>
      task.status !== "blocked" &&
      task.inbox_kind !== "blocked" &&
      task.status !== "needs_review" &&
      (task.inbox_kind === "labelled" || (task.labels && task.labels.length > 0)),
  );
  const openNotices = deduplicateNotices(inbox.notices ?? []);
  const blockedCount = inbox.summary.blocked_count ?? blockedTasks.length;
  const labelledCount =
    inbox.tasks.length > 0 ? labelledTasks.length : (inbox.summary.labelled_count ?? 0);
  const noticeCount = inbox.notices !== undefined ? openNotices.length : (inbox.summary.notice_count ?? 0);

  return (
    <div className="inbox-lens" role="region" aria-label="Cross-repository Review Inbox">
      <div className="lens-header">
        <div>
          <h2 className="pane-heading">Review Inbox</h2>
          <p className="pane-muted">
            {blockedCount} blocked &middot; {labelledCount} labelled &middot;{" "}
            {noticeCount} open notice(s) &middot;{" "}
            {inbox.summary.needs_review_count} task(s) awaiting review &middot;{" "}
            {inbox.summary.decision_count} open decision(s) across{" "}
            {inbox.summary.repositories_ok}/{inbox.summary.repositories_total} repositories
          </p>
        </div>
        <button type="button" className="btn-secondary" onClick={onRefresh}>
          Refresh
        </button>
      </div>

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
