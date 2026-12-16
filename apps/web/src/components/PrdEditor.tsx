import { useCallback, useEffect, useLayoutEffect, useState } from "react";
import type {
  ClosingFindingItemV2,
  PrdActionPreviewRequestV2,
  PrdDeliveryStatusV2,
  PrdDocumentResponseV2,
  PrdReviseRequestV2,
} from "../api/schema.generated";
import { buildPrdDraftKey, useLocalDraft } from "../hooks/useLocalDraft";
import { MarkdownPreview } from "./MarkdownPreview";

export function getVerifiedPrdDigest(prd: PrdDocumentResponseV2): string | null {
  if (
    !prd.content_available ||
    prd.markdown == null ||
    !prd.source_digest ||
    (prd.content_digest && prd.source_digest !== prd.content_digest)
  ) {
    return null;
  }
  return prd.source_digest;
}

export interface PrdEditorProps {
  repositoryId: string;
  prd: PrdDocumentResponseV2;
  workflowEnabled: boolean;
  saving: boolean;
  shortcutDisabled?: boolean;
  onSavePrd: (
    request: PrdReviseRequestV2,
    onSaved: (updated: PrdDocumentResponseV2) => void,
    localSummary: string,
  ) => void;
  onRequestPrdAction: (request: PrdActionPreviewRequestV2) => void;
  onRegisterCasHandlers: (handlers: {
    rebindToLatest: (latest: PrdDocumentResponseV2) => void;
    adoptServer: (latest: PrdDocumentResponseV2) => void;
  } | null) => void;
}

function textareaValue(markdown: string): string {
  return markdown.replace(/\r\n?/g, "\n");
}

// Textareas normalize all line endings to LF. Splice the edit into the raw draft
// so even a mixed-ending design fragment outside the edit stays byte-for-byte intact.
function applyMarkdownEdit(markdown: string, next: string): string {
  if (!markdown.includes("\r")) return next;

  const previous = textareaValue(markdown);
  let start = 0;
  while (start < previous.length && previous[start] === next[start]) start++;
  let end = previous.length;
  let nextEnd = next.length;
  while (end > start && nextEnd > start && previous[end - 1] === next[nextEnd - 1]) {
    end--;
    nextEnd--;
  }

  function rawOffset(index: number): number {
    let offset = index;
    for (let i = 0; i < offset; i++) {
      if (markdown[i] === "\r" && markdown[i + 1] === "\n") {
        offset++;
        i++;
      }
    }
    return offset;
  }

  const newline = markdown.match(/\r\n?|\n/)?.[0] ?? "\n";
  const inserted = next.slice(start, nextEnd).replace(/\n/g, newline);
  // A bare CR and a separate LF must remain two line breaks at either seam.
  function join(left: string, right: string): string {
    return left.endsWith("\r") && right.startsWith("\n") ? left + "\r" + right : left + right;
  }
  return join(join(markdown.slice(0, rawOffset(start)), inserted), markdown.slice(rawOffset(end)));
}

// Only the server's parsed references become links. Keep code and diagram source literal.
function isValidReference(reference: string): boolean {
  if (!reference || /[\s\\\p{Cc}\p{Cf}]/u.test(reference)) return false;
  try {
    const remote = /^https:\/\//i.test(reference);
    const path = reference.split(/[?#]/, 1)[0] ?? "";
    if (remote) {
      const authority = path.slice(8).split("/", 1)[0];
      if (!authority || /[@%]/.test(authority) || new URL(reference).protocol !== "https:") {
        return false;
      }
    } else if (!path || path.startsWith("/") || path.includes(":")) {
      return false;
    }
    return path.split("/").every((segment) => {
      const name = decodeURIComponent(segment);
      return name !== ".." && !/[\\/%\p{Cc}\p{Cf}]/u.test(name) && (remote || !name.includes(":"));
    });
  } catch {
    return false;
  }
}

function PrdPreApprovalReview({
  prd,
  showApproveButton,
  onApprove,
}: {
  prd: PrdDocumentResponseV2;
  showApproveButton: boolean;
  onApprove: () => void;
}) {
  const isUnapproved = prd.status === "draft" || prd.status === "reviewed";
  const hasVerifiedDigest = getVerifiedPrdDigest(prd) !== null;
  const preview = prd.revision_preview;
  const parseNotices = hasVerifiedDigest ? (prd.parse_notices ?? []) : [];
  const coverage = hasVerifiedDigest ? prd.coverage : undefined;
  const verificationWarnings = hasVerifiedDigest ? (prd.verification_warnings ?? []) : [];

  const uncoveredTasks = coverage?.has_any_coverage_marks
    ? coverage.tasks.filter((task) => task.uncovered.length > 0)
    : [];
  const showCoverage = Boolean(
    coverage &&
      (uncoveredTasks.length > 0 ||
        (!coverage.has_any_coverage_marks && coverage.summary_line)),
  );
  const diff = hasVerifiedDigest && preview?.status === "available" ? preview.diff : undefined;
  const hasTaskChanges = Boolean(
    diff && (diff.added.length > 0 || diff.changed.length > 0 || diff.removed.length > 0),
  );
  const isUnavailable =
    preview == null || (preview.status !== "no_approved_revision" && diff == null);
  const showPreview =
    isUnapproved ||
    hasTaskChanges ||
    (preview != null && preview.status !== "no_approved_revision" && diff == null);

  if (
    !showApproveButton &&
    !showPreview &&
    parseNotices.length === 0 &&
    !showCoverage &&
    verificationWarnings.length === 0
  ) {
    return null;
  }

  return (
    <section
      className="cockpit-section prd-revision-review"
      aria-label="PRD revision effects and advisories"
    >
      {showPreview && (
        <div className="cockpit-list">
          <h3 className="inbox-section-title">Revision Effects</h3>
          {isUnavailable ? (
            <div className="inbox-error-card" role="status">
              <strong>Revision preview unavailable</strong>
              <p className="cockpit-card-body">
                {preview?.unavailable_reason ??
                  "Verified comparison against the approved PRD is unavailable; do not treat this as an unchanged plan."}
              </p>
            </div>
          ) : preview.status === "no_approved_revision" ? (
            <p className="pane-muted">
              Initial draft — no previously approved revision to compare.
            </p>
          ) : !hasTaskChanges ? (
            <p className="pane-muted">
              Verified comparison against approved v{preview.approved_revision ?? 1}: no task
              changes.
            </p>
          ) : (
            <div className="cockpit-list">
              <p className="pane-muted">
                Comparing against approved v{preview.approved_revision ?? 1}: +
                {diff!.added.length} added, ~{diff!.changed.length} changed, -
                {diff!.removed.length} removed
              </p>
              {diff!.added.map((task) => (
                <div key={`add-${task.task_id}`} className="cockpit-card">
                  <div className="cockpit-card-top">
                    <span>
                      <strong>+ {task.task_id}</strong> · {task.title}
                    </span>
                    <span className="prd-status-pill">added</span>
                  </div>
                </div>
              ))}
              {diff!.changed.map((task) => (
                <div key={`chg-${task.task_id}`} className="cockpit-card">
                  <div className="cockpit-card-top">
                    <span>
                      <strong>~ {task.task_id}</strong> · {task.title}
                    </span>
                    <span className="prd-status-pill">{task.status ?? "unplanned"}</span>
                  </div>
                  {task.changes.map((change, index) => (
                    <p key={index} className="pane-muted">
                      <strong>{change.field}:</strong> {change.old} → {change.new}
                    </p>
                  ))}
                </div>
              ))}
              {diff!.removed.map((task) => (
                <div key={`rem-${task.task_id}`} className="cockpit-card">
                  <div className="cockpit-card-top">
                    <span>
                      <strong>- {task.task_id}</strong> · {task.title}
                    </span>
                    <span className="prd-status-pill">{task.status ?? "unplanned"}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {parseNotices.length > 0 && (
        <div className="cockpit-list">
          <h3 className="inbox-section-title">Unused Text Notices ({parseNotices.length})</h3>
          {parseNotices.map((notice, index) => (
            <div key={index} className="cockpit-card" role="status">
              <span className="pane-muted">
                Line {notice.line} · {notice.section}
              </span>
              <span>{notice.message}</span>
            </div>
          ))}
        </div>
      )}

      {showCoverage && coverage && (
        <div className="cockpit-list">
          <h3 className="inbox-section-title">
            Criterion Coverage (advisory · {coverage.uncovered_criteria} uncovered)
          </h3>
          {coverage.has_any_coverage_marks ? (
            uncoveredTasks.map((task) => (
              <div key={task.task_id} className="cockpit-card">
                <strong>Uncovered criteria ({task.task_id})</strong>
                {task.uncovered.map((item) => (
                  <span key={item.index}>
                    [criterion {item.index}] {item.text}
                  </span>
                ))}
              </div>
            ))
          ) : (
            coverage.summary_line && (
              <p className="pane-muted" role="status">
                {coverage.summary_line}
              </p>
            )
          )}
        </div>
      )}

      {verificationWarnings.length > 0 && (
        <div className="cockpit-list">
          <h3 className="inbox-section-title">
            Verification Check Warnings ({verificationWarnings.length})
          </h3>
          {verificationWarnings.map((warn, index) => (
            <div key={index} className="cockpit-card" role="status">
              <span className="pane-muted">
                Line {warn.line} · {warn.task_id} · {warn.kind}
              </span>
              <span>{warn.cause}</span>
            </div>
          ))}
        </div>
      )}

      {showApproveButton && (
        <div className="cockpit-action-row">
          <button type="button" className="btn-primary" onClick={onApprove}>
            Approve PRD
          </button>
        </div>
      )}
    </section>
  );
}

function deliveryStateClass(state: PrdDeliveryStatusV2["state"]): string {
  switch (state) {
    case "delivered":
      return "verdict-pill is-pass";
    case "open_findings":
      return "verdict-pill is-danger";
    case "not_reviewed":
    case "waiting_to_land":
    case "in_review":
      return "verdict-pill is-warn";
    default:
      return "prd-status-pill";
  }
}

function findingStatusClass(status: ClosingFindingItemV2["status"]): string {
  switch (status) {
    case "resolved":
    case "left_by_owner":
      return "verdict-pill is-pass";
    case "confirmed":
    case "awaiting_owner":
    case "linked":
      return "verdict-pill is-danger";
    case "unconfirmed":
      return "prd-status-pill";
  }
}

function findingStatusLabel(status: ClosingFindingItemV2["status"]): string {
  switch (status) {
    case "awaiting_owner":
      return "awaiting owner";
    case "left_by_owner":
      return "left by owner";
    default:
      return status;
  }
}

function PrdDeliverySection({ delivery }: { delivery: PrdDeliveryStatusV2 }) {
  const { counts, progress } = delivery;
  const requirements = delivery.requirements ?? [];
  const findings = delivery.findings ?? [];
  return (
    <section className="cockpit-section" aria-label="PRD Delivery Status">
      <div className="cockpit-card-top">
        <h3 className="inbox-section-title">Delivery Status</h3>
        <span className={deliveryStateClass(delivery.state)}>{delivery.summary_label}</span>
      </div>

      {delivery.reason && (
        <p className="pane-muted" role="status">
          Reason: {delivery.reason}
        </p>
      )}

      {progress && (
        <p className="pane-muted">
          {progress.runner_running ? "Runner active" : "Runner idle"}
          {progress.since ? ` · waiting since ${progress.since}` : ""}
          {progress.last_fetch_at ? ` · last fetch ${progress.last_fetch_at}` : ""}
          {progress.last_fetch_error ? ` · fetch error: ${progress.last_fetch_error}` : ""}
        </p>
      )}

      {delivery.review_id && (
        <div className="closing-delivery-counts pane-muted">
          <span>
            Findings: {counts.confirmed_open_findings} open ({counts.awaiting_owner_findings}{" "}
            awaiting owner), {counts.resolved_findings} resolved, {counts.left_by_owner_findings}{" "}
            left by owner, {counts.unconfirmed_findings} unconfirmed
          </span>
          <span>
            Requirements: {counts.requirements_shown} shown, {counts.requirements_not_shown} not
            shown, {counts.requirements_reported_not_met} reported not met,{" "}
            {counts.requirements_broken} broken
          </span>
        </div>
      )}

      {requirements.length > 0 && (
        <div className="cockpit-list">
          <h4 className="inbox-section-title">Requirement Checks ({requirements.length})</h4>
          {requirements.map((req) => (
            <div key={req.requirement_id} className="cockpit-card">
              <div className="cockpit-card-top">
                <strong>{req.requirement_id}</strong>
                <span
                  className={
                    req.status === "shown"
                      ? "verdict-pill is-pass"
                      : req.status === "broken"
                        ? "verdict-pill is-danger"
                        : "verdict-pill is-warn"
                  }
                >
                  {req.status.replace(/_/g, " ")}
                </span>
              </div>
              {req.test_command && (
                <div className="inbox-item-meta">
                  <span>
                    Test: <code>{req.test_command}</code>
                  </span>
                </div>
              )}
              {req.reason && <p className="pane-muted">{req.reason}</p>}
            </div>
          ))}
        </div>
      )}

      {findings.length > 0 && (
        <div className="cockpit-list">
          <h4 className="inbox-section-title">Closing Findings ({findings.length})</h4>
          {findings.map((finding) => {
            const testRuns = finding.test_runs ?? [];
            const latestRun =
              testRuns.length > 0 ? testRuns[testRuns.length - 1] : null;
            return (
              <div key={`${finding.review_id}:${finding.finding_id}`} className="cockpit-card">
                <div className="cockpit-card-top">
                  <span>
                    <strong>{finding.finding_id}</strong> · {finding.title}
                  </span>
                  <span className={findingStatusClass(finding.status)}>
                    {findingStatusLabel(finding.status)}
                  </span>
                </div>
                <p className="cockpit-card-body">{finding.user_impact}</p>
                <div className="inbox-item-meta">
                  <span>
                    Test: <code>{finding.test_command}</code>
                  </span>
                  {finding.broken_requirement_id && (
                    <span className="verdict-pill is-danger">
                      Breaks {finding.broken_requirement_id}
                    </span>
                  )}
                  {finding.high_impact && (
                    <span className="verdict-pill is-warn">High impact</span>
                  )}
                  {finding.linked_task_id && (
                    <span className="task-id-pill">Task {finding.linked_task_id}</span>
                  )}
                </div>
                {finding.unconfirmed_reason && (
                  <p className="pane-muted">Unconfirmed: {finding.unconfirmed_reason}</p>
                )}
                {finding.disputed_reason && (
                  <p className="pane-muted">Disputed: {finding.disputed_reason}</p>
                )}
                {latestRun && latestRun.output_extract && (
                  <pre className="closing-output-extract">
                    <code>{latestRun.output_extract}</code>
                  </pre>
                )}
                {finding.owner_decision && (
                  <p className="pane-muted">
                    Owner decision ({finding.owner_decision.decision.replace("_", " ")} by{" "}
                    {finding.owner_decision.actor}): {finding.owner_decision.reason}
                  </p>
                )}
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}

function PrdInspection({ prd }: { prd: PrdDocumentResponseV2 }) {
  const [profile, setProfile] = useState<"lean" | "standard" | "rich">("standard");
  const sections = prd.rich_context?.sections;
  const findings = prd.readiness?.[profile];
  if (!prd.content_available || prd.markdown == null || !prd.source_digest ||
      prd.source_digest !== prd.content_digest || (!sections?.length && !findings)) {
    return null;
  }

  return (
    <section className="cockpit-section prd-inspection" aria-label="Saved PRD details">
      {sections?.map((section) => (
        <details key={section.kind}>
          <summary>{section.heading}</summary>
          {section.blocks.map((block, index) => (
            <div key={index} className="prd-fragment">
              <span className="pane-muted">
                {block.required ? "Required" : "Optional"} · {block.requirement_ids.join(", ") || "All requirements"}
              </span>
              <pre className="md-code-block"><code>{block.markdown}</code></pre>
              {block.asset_references.map((reference, position) =>
                !isValidReference(reference) ? (
                  <span key={position} role="status">
                    Invalid reference. Use a repository path or an HTTPS URL without credentials.
                  </span>
                ) : /^https:\/\//i.test(reference) ? (
                  <a key={position} href={reference} target="_blank" rel="noopener noreferrer">
                    {reference}
                  </a>
                ) : (
                  <div key={position}>Repository file · <code>{reference}</code></div>
                ),
              )}
            </div>
          ))}
        </details>
      ))}
      {findings && (
        <>
          <div className="cockpit-section-header">
            <h3 className="inbox-section-title">Readiness ({findings.length})</h3>
            <select
              className="modal-input"
              aria-label="Readiness profile"
              value={profile}
              onChange={(event) => setProfile(event.target.value as typeof profile)}
            >
              <option value="lean">Lean</option>
              <option value="standard">Standard</option>
              <option value="rich">Rich</option>
            </select>
          </div>
          {findings.length === 0 && <p className="pane-muted">No advisories for this profile.</p>}
          {findings.map((finding, index) => (
            <div key={index} className="cockpit-card">
              <span className="pane-muted">
                {finding.id} · {finding.severity} · {finding.location}
                {finding.line != null && ` · Line ${finding.line}`}
              </span>
              <strong>{finding.message}</strong>
              <span>{finding.challenge_question}</span>
            </div>
          ))}
        </>
      )}
    </section>
  );
}

export function PrdEditor({
  repositoryId,
  prd,
  workflowEnabled,
  saving,
  shortcutDisabled = false,
  onSavePrd,
  onRequestPrdAction,
  onRegisterCasHandlers,
}: PrdEditorProps) {
  const [mode, setMode] = useState<"write" | "preview">("write");
  const [resolutionDrafts, setResolutionDrafts] = useState<Record<string, string>>({});

  const storageKey = buildPrdDraftKey(repositoryId, prd.prd_id);
  const serverMarkdown = prd.markdown ?? "";
  const verifiedServerDigest = getVerifiedPrdDigest(prd);

  const {
    value: markdown,
    dirty,
    draftBaseRevision,
    draftBaseDigest,
    staleAgainstRevision,
    isBaseMissing,
    isBaseMismatched,
    setValue: setMarkdown,
    discardDraft,
    markSavedRevision,
    rebindDraftBase,
  } = useLocalDraft<string>({
    storageKey,
    serverRevision: prd.revision,
    serverDigest: verifiedServerDigest,
    serverValue: serverMarkdown,
    allowMissingBase: true,
  });

  const canEdit = workflowEnabled && prd.content_available;
  const canEditDraft = canEdit || (workflowEnabled && dirty);
  const needsReconciliation = dirty && (isBaseMissing || isBaseMismatched);
  const canReconcile = needsReconciliation && verifiedServerDigest !== null;
  const canSave = canEdit && dirty && !saving && Boolean(markdown.trim()) && !isBaseMissing;

  const triggerSave = useCallback(() => {
    if (!canSave || draftBaseRevision === null) {
      return;
    }
    const request: PrdReviseRequestV2 = {
      expected_revision: draftBaseRevision,
      ...(draftBaseDigest ? { expected_source_digest: draftBaseDigest } : {}),
      markdown,
    };
    onSavePrd(
      request,
      (updated) => {
        markSavedRevision(updated.revision, updated.markdown ?? "", updated.source_digest ?? null);
      },
      markdown,
    );
  }, [canSave, draftBaseRevision, draftBaseDigest, markdown, onSavePrd, markSavedRevision]);

  useEffect(() => {
    onRegisterCasHandlers({
      rebindToLatest: (latest) => {
        const latestVerifiedDigest = getVerifiedPrdDigest(latest);
        if (latestVerifiedDigest) {
          rebindDraftBase(latest.revision, latestVerifiedDigest);
        }
      },
      adoptServer: (latest) => {
        markSavedRevision(latest.revision, latest.markdown ?? "", latest.source_digest ?? null);
      },
    });
    return () => onRegisterCasHandlers(null);
  }, [markSavedRevision, rebindDraftBase, onRegisterCasHandlers]);

  useLayoutEffect(() => {
    if (shortcutDisabled) {
      return;
    }
    const handleKeyDown = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "s") {
        event.preventDefault();
        triggerSave();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [triggerSave, shortcutDisabled]);

  const status = prd.status;
  const approvableStatus = status === "draft" || status === "reviewed" ? status : null;
  const showApproveButton = canEdit && !dirty && !saving && approvableStatus !== null;
  return (
    <div className="right-editor-shell">
      <div className="right-editor-header">
        <div className="right-preview-header">
          <span className="task-id-pill">PRD: {prd.prd_id}</span>
          <span className="prd-status-pill">{prd.status}</span>
          <span className="rev-pill">v{prd.revision}</span>
          {dirty && <span className="draft-pill">Unsaved draft</span>}
        </div>
      </div>

      {!prd.content_available && (
        <div className="notice-banner" role="status">
          <span>PRD source content is not available for inline editing.</span>
        </div>
      )}

      <div className="right-editor-scroll">
        <div className="editor-form-stack">
          {!dirty && markdown === serverMarkdown && (
            <PrdPreApprovalReview
              prd={prd}
              showApproveButton={showApproveButton}
              onApprove={() => {
                if (approvableStatus !== null) {
                  onRequestPrdAction({
                    action: "approve",
                    expected_revision: prd.revision,
                    expected_status: approvableStatus,
                  });
                }
              }}
            />
          )}
          {needsReconciliation && (
            <section
              className="inbox-error-card prd-reconcile-panel"
              role="region"
              aria-label="PRD draft comparison and reconciliation"
            >
              <div role="status">
                {isBaseMissing ? (
                  <>
                    Local PRD draft is missing its original base identity. Compare against server{" "}
                    <strong>v{prd.revision}</strong> and explicitly reconcile before saving.
                  </>
                ) : (
                  <>
                    Local PRD draft is based on{" "}
                    <strong>v{staleAgainstRevision ?? draftBaseRevision}</strong>, while server is
                    now <strong>v{prd.revision}</strong>. Compare both versions and explicitly
                    reconcile before saving.
                  </>
                )}
              </div>
              <div className="cas-compare-grid">
                <div className="cas-compare-col">
                  <div className="cas-compare-label">
                    Your Local Draft
                    {draftBaseRevision !== null
                      ? ` (base v${draftBaseRevision})`
                      : " (base missing)"}
                  </div>
                  <pre className="prd-preview-excerpt">{markdown}</pre>
                </div>
                <div className="cas-compare-col">
                  <div className="cas-compare-label">
                    Verified Server Version (v{prd.revision})
                  </div>
                  {verifiedServerDigest !== null && prd.markdown != null ? (
                    <pre className="prd-preview-excerpt">{prd.markdown}</pre>
                  ) : (
                    <p className="pane-muted" role="status">
                      Verified submitted Markdown is unavailable for v{prd.revision}. Rebinding is
                      disabled until a verified copy is available.
                    </p>
                  )}
                </div>
              </div>
              <div className="cockpit-action-row">
                <button
                  type="button"
                  className="btn-primary"
                  disabled={!canReconcile || saving}
                  onClick={() => {
                    if (verifiedServerDigest !== null) {
                      rebindDraftBase(prd.revision, verifiedServerDigest);
                    }
                  }}
                >
                  Reconcile to v{prd.revision}
                </button>
                <button
                  type="button"
                  className="btn-secondary"
                  disabled={saving}
                  onClick={discardDraft}
                >
                  Load Server v{prd.revision}
                </button>
              </div>
            </section>
          )}
          <div className="editor-field-header">
            <h2 className="pane-heading">{prd.title}</h2>
            <div className="segmented-tabs" role="tablist" aria-label="PRD view mode">
              <button
                type="button"
                role="tab"
                aria-selected={mode === "write"}
                className={`segmented-tab ${mode === "write" ? "is-active" : ""}`}
                onClick={() => setMode("write")}
              >
                Write
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={mode === "preview"}
                className={`segmented-tab ${mode === "preview" ? "is-active" : ""}`}
                onClick={() => setMode("preview")}
              >
                Preview
              </button>
            </div>
          </div>

          {mode === "write" ? (
            <textarea
              aria-label="PRD markdown document"
              className="modal-input editor-textarea editor-prd-textarea"
              rows={14}
              value={textareaValue(markdown)}
              disabled={!canEditDraft || saving}
              onChange={(e) => setMarkdown(applyMarkdownEdit(markdown, e.target.value))}
            />
          ) : (
            <div className="editor-preview-box">
              <MarkdownPreview markdown={markdown} emptyText="Empty PRD document." />
            </div>
          )}

          <div className="editor-save-bar">
            <button
              type="button"
              className="btn-secondary"
              disabled={!dirty || saving}
              onClick={discardDraft}
            >
              Discard Draft
            </button>
            <button
              type="button"
              className="btn-primary"
              disabled={!canSave}
              onClick={triggerSave}
            >
              {saving ? "Saving..." : `Save New Version (v${prd.revision + 1})`}
            </button>
          </div>

          {prd.parse_warnings?.map((warning, index) => (
            <div key={index} className="cockpit-card" role="status">{warning}</div>
          ))}
          {!dirty && markdown === prd.markdown && (
            <PrdInspection key={storageKey} prd={prd} />
          )}
          {prd.delivery && <PrdDeliverySection delivery={prd.delivery} />}

          <section className="cockpit-section" aria-label="Unresolved PRD Decisions">
            <h3 className="inbox-section-title">
              Unresolved Decisions ({prd.decisions.length})
            </h3>
            {prd.decisions.length === 0 ? (
              <p className="pane-muted">All PRD decisions are resolved.</p>
            ) : (
              <div className="cockpit-list">
                {prd.decisions.map((decision) => {
                  const draftKey = `${prd.prd_id}:${prd.revision}:${decision.id}`;
                  const resValue = resolutionDrafts[draftKey] ?? "";
                  const expectedStatus =
                    prd.status === "draft" || prd.status === "reviewed" || prd.status === "approved"
                      ? prd.status
                      : null;
                  const canResolveDecision =
                    workflowEnabled && prd.content_available && prd.status !== "rejected";
                  return (
                    <div key={decision.id} className="cockpit-card">
                      <div className="cockpit-card-top">
                        <span>
                          <strong>{decision.id}</strong> ({decision.kind}) &middot;{" "}
                          {decision.location}
                        </span>
                      </div>
                      <p className="cockpit-card-body">{decision.text}</p>
                      {decision.context_paragraph && (
                        <p className="pane-muted">{decision.context_paragraph}</p>
                      )}
                      {canResolveDecision && (
                        <div className="decision-resolve-row">
                          <input
                            type="text"
                            className="modal-input"
                            aria-label={`Resolution for ${decision.id}`}
                            placeholder="Enter chosen decision resolution..."
                            value={resValue}
                            onChange={(e) =>
                              setResolutionDrafts((prev) => ({
                                ...prev,
                                [draftKey]: e.target.value,
                              }))
                            }
                          />
                          <button
                            type="button"
                            className="btn-secondary"
                            disabled={!resValue.trim()}
                            onClick={() =>
                              onRequestPrdAction({
                                action: "resolve_decision",
                                expected_revision: prd.revision,
                                expected_status: expectedStatus,
                                decision_id: decision.id,
                                resolution: resValue.trim(),
                              })
                            }
                          >
                            Resolve
                          </button>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}
