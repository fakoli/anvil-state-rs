import type {
  ClaimTelemetryV2,
  GitDiffFileStatV2,
  GitDiffSummaryV2,
  MergeCheckResponseV2,
  TaskProofCheckItemV2,
  TaskProofSummaryV2,
} from "../api/schema.generated";
import { formatActorAttribution, normalizeHostId } from "../utils/claimTelemetry";
import { ClaimTelemetryStrip } from "./ClaimTelemetryStrip";
import { MergeCheckPanel } from "./MergeCheckPanel";

export interface ReviewCockpitProps {
  reviews: Record<string, unknown>[];
  attemptView?: Record<string, unknown>;
  claimTelemetry?: ClaimTelemetryV2 | null;
  mergeCheck?: MergeCheckResponseV2 | null;
  mergeCheckLoading?: boolean;
  mergeCheckError?: string | null;
  proof?: TaskProofSummaryV2 | null;
  evidence: Record<string, unknown> | null | undefined;
  evidencePreflight: Record<string, unknown>;
  gitDiff: GitDiffSummaryV2;
  workflowEnabled: boolean;
  actions: Record<string, unknown>[];
  onRequestAction: (actionId: string) => void;
  onCheckMerge?: () => void;
  onRenewClaim?: () => void;
  onReleaseClaim?: () => void;
}

function asString(val: unknown, fallback = ""): string {
  return typeof val === "string" ? val : fallback;
}

function asRecord(val: unknown): Record<string, unknown> | null {
  return val !== null && typeof val === "object" && !Array.isArray(val)
    ? (val as Record<string, unknown>)
    : null;
}

function asStringList(val: unknown): string[] {
  return Array.isArray(val) ? val.filter((item): item is string => typeof item === "string") : [];
}

function isPassVerdict(verdictUpper: string): boolean {
  return verdictUpper === "PASS" || verdictUpper === "ACCEPTED" || verdictUpper === "APPROVE";
}

function isFailVerdict(verdictUpper: string): boolean {
  return (
    verdictUpper.includes("MUST") ||
    verdictUpper === "FAIL" ||
    verdictUpper === "REJECTED" ||
    verdictUpper === "REJECT" ||
    verdictUpper === "NEEDS_CHANGES"
  );
}

function extractVerdict(review: Record<string, unknown>): string {
  return asString(
    review.verdict,
    asString(review.outcome, asString(review.decision, "RECORDED")),
  ).toUpperCase();
}

function classifyDiffLine(line: string): string {
  if (line.startsWith("+++") || line.startsWith("---") || line.startsWith("diff --git")) {
    return "diff-line-header";
  }
  if (line.startsWith("@@")) {
    return "diff-line-hunk";
  }
  if (line.startsWith("+")) {
    return "diff-line-add";
  }
  if (line.startsWith("-")) {
    return "diff-line-del";
  }
  return "diff-line-ctx";
}

function checkBadgeClass(check: TaskProofCheckItemV2): string {
  if (check.outcome === "passed") {
    return "is-pass";
  }
  if (check.outcome === "passed_flaky") {
    return "is-warn";
  }
  return "is-danger";
}

function shortCommit(sha: string | null | undefined): string {
  if (!sha) return "none";
  return sha.length > 12 ? sha.slice(0, 12) : sha;
}

export function ReviewCockpit({
  reviews,
  attemptView,
  claimTelemetry = null,
  mergeCheck = null,
  mergeCheckLoading = false,
  mergeCheckError = null,
  proof = null,
  evidence,
  evidencePreflight,
  gitDiff,
  workflowEnabled,
  actions,
  onRequestAction,
  onCheckMerge,
  onRenewClaim,
  onReleaseClaim,
}: ReviewCockpitProps) {
  const attemptCurrent = asRecord(attemptView?.current);
  const rawCurrentReviews = Array.isArray(attemptCurrent?.reviews)
    ? attemptCurrent.reviews
        .map(asRecord)
        .filter((r): r is Record<string, unknown> => r !== null)
    : reviews;
  const invalidatedAcceptedIds = new Set(
    rawCurrentReviews
      .filter((item) => asString(item.kind) === "acceptance_invalidation")
      .map((item) => asString(asRecord(item.invalidation)?.accepted_event_id))
      .filter((id) => id.length > 0),
  );
  const currentReviews = rawCurrentReviews.filter(
    (item) =>
      asString(item.kind) !== "acceptance_invalidation" &&
      !invalidatedAcceptedIds.has(asString(item.event_id)),
  );

  const cockpitActions = workflowEnabled
    ? actions.filter((a) => {
        const id = asString(a.id);
        return (
          id === "dismiss_label" ||
          id === "accept_failure" ||
          id === "resume" ||
          id === "approve" ||
          id === "reject"
        );
      })
    : [];

  const requiredProofs = Array.isArray(evidencePreflight.required_command_proofs)
    ? evidencePreflight.required_command_proofs
        .map((item) => asRecord(item))
        .filter((item): item is Record<string, unknown> => item !== null)
    : [];
  const problems = asStringList(evidencePreflight.problems);

  const proofChecks = proof?.checks ?? [];
  const proofLabels = proof?.labels ?? [];
  const changedTests = proof?.changed_tests ?? [];
  const undeclaredFiles = proof?.undeclared_changed_files ?? [];
  const ownerDecisions = proof?.owner_decisions ?? [];

  const evidenceCommands = evidence ? asStringList(evidence.commands_run) : [];
  const evidenceFiles = evidence ? asStringList(evidence.files_changed) : [];
  const diffFiles: GitDiffFileStatV2[] = gitDiff.files ?? [];
  const patchLines = gitDiff.patch ? gitDiff.patch.replace(/\r?\n$/, "").split("\n") : [];

  return (
    <div className="cockpit-stack">
      {claimTelemetry && (
        <section className="cockpit-section" aria-label="Active Claim Lease">
          <h3 className="inbox-section-title">Active Claim Lease</h3>
          <ClaimTelemetryStrip
            telemetry={claimTelemetry}
            variant="detail"
            workflowEnabled={workflowEnabled}
            onRenew={onRenewClaim}
            onRelease={onReleaseClaim}
          />
        </section>
      )}

      {(onCheckMerge || mergeCheck || mergeCheckError) && (
        <section className="cockpit-section" aria-label="Merge Check">
          <MergeCheckPanel
            result={mergeCheck}
            loading={mergeCheckLoading}
            error={mergeCheckError}
            onRunCheck={onCheckMerge}
          />
        </section>
      )}

      <section className="cockpit-section" aria-label="Local Check Proof">
        <div className="cockpit-section-header">
          <h3 className="inbox-section-title">
            Local Check Proof ({proofChecks.length})
          </h3>
          {cockpitActions.length > 0 && (
            <div className="cockpit-action-row">
              {cockpitActions.map((action) => {
                const id = asString(action.id);
                const label = asString(action.label, id);
                return (
                  <button
                    key={id}
                    type="button"
                    className={
                      id === "approve" || id === "resume" ? "btn-primary" : "btn-secondary"
                    }
                    onClick={() => onRequestAction(id)}
                  >
                    {label}
                  </button>
                );
              })}
            </div>
          )}
        </div>

        {!proof ? (
          <p className="pane-muted">
            No local check results recorded yet. Missing proof does not indicate a passing task.
          </p>
        ) : (
          <div className="cockpit-list">
            <div className="cockpit-card">
              <div className="cockpit-card-top">
                <span>
                  <strong>Checked commit:</strong>{" "}
                  <code>{shortCommit(proof.checked_commit)}</code>
                  {proof.landed && (
                    <>
                      {" "}
                      <span className="prd-status-pill">landed</span>
                    </>
                  )}
                </span>
                {proof.head_commit && (
                  <span className="rev-pill">HEAD: {shortCommit(proof.head_commit)}</span>
                )}
              </div>
              {proof.head_unchecked && (
                <div className="inbox-error-card" role="status">
                  Newer unchecked commits exist on branch HEAD (
                  <code>{shortCommit(proof.head_commit)}</code>) after checked commit{" "}
                  <code>{shortCommit(proof.checked_commit)}</code>.
                </div>
              )}
              <p className="pane-muted">{proof.local_machine_statement}</p>
              {((proof.reused_count ?? 0) > 0 ||
                (proof.flaky_count ?? 0) > 0 ||
                (proof.total_retries ?? 0) > 0) && (
                <div className="inbox-item-meta">
                  {(proof.reused_count ?? 0) > 0 && (
                    <span>Reused: {proof.reused_count}</span>
                  )}
                  {(proof.flaky_count ?? 0) > 0 && <span>Flaky: {proof.flaky_count}</span>}
                  {(proof.total_retries ?? 0) > 0 && (
                    <span>Retries: {proof.total_retries}</span>
                  )}
                </div>
              )}
            </div>

            {proofChecks.length > 0 ? (
              <ul className="proof-list" aria-label="Recorded local check results">
                {proofChecks.map((check, index) => (
                  <li key={`${check.command}:${index}`} className="cockpit-card">
                    <div className="proof-row">
                      <code className="proof-cmd">{check.command}</code>
                      <span className={`verdict-pill ${checkBadgeClass(check)}`}>
                        {check.display_label}
                      </span>
                    </div>
                    <div className="inbox-item-meta">
                      {normalizeHostId(check.host_id) && (
                        <span
                          className="claim-chip claim-chip-host"
                          data-testid="proof-check-host-badge"
                        >
                          {formatActorAttribution(
                            claimTelemetry?.claimed_by ??
                              asString(attemptCurrent?.holder, "agent"),
                            check.host_id,
                          )}
                        </span>
                      )}
                      {check.test_count != null && <span>{check.test_count} tests</span>}
                      {check.reused && <span className="prd-status-pill">reused</span>}
                      {check.flaky && <span className="verdict-pill is-warn">flaky</span>}
                      {(check.retries ?? 0) > 0 && <span>{check.retries} retries</span>}
                      {check.duration_ms != null && <span>{check.duration_ms} ms</span>}
                    </div>
                    {check.outcome !== "passed" && check.output_extract && (
                      <pre className="diff-viewer" aria-label="Check failure output">
                        {check.output_extract}
                      </pre>
                    )}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="pane-muted">No local check runs recorded yet.</p>
            )}

            {proofLabels.length > 0 && (
              <div className="cockpit-card">
                <div className="cas-compare-label">Task Labels</div>
                <ul className="proof-list">
                  {proofLabels.map((lbl, idx) => (
                    <li key={`${lbl.label}:${idx}`} className="proof-row">
                      <span>
                        <strong>{lbl.label}</strong>
                        {lbl.replaced_check_old && lbl.replaced_check_new && (
                          <>
                            {" "}
                            (<code>{lbl.replaced_check_old}</code> &rarr;{" "}
                            <code>{lbl.replaced_check_new}</code>)
                          </>
                        )}
                        {lbl.detail && <> &middot; {lbl.detail}</>}
                      </span>
                      <span
                        className={`verdict-pill ${lbl.active ? "is-warn" : "is-pass"}`}
                      >
                        {lbl.active ? "active" : lbl.dismissed ? "dismissed" : "landed"}
                      </span>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {changedTests.length > 0 && (
              <div className="cockpit-card">
                <div className="cas-compare-label">
                  Changed Tests ({changedTests.length})
                </div>
                <ul className="proof-list">
                  {changedTests.map((file) => (
                    <li key={file}>
                      <code>{file}</code>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {undeclaredFiles.length > 0 && (
              <div className="inbox-error-card" role="status">
                <strong>Undeclared changed files ({undeclaredFiles.length}):</strong>{" "}
                {undeclaredFiles.map((file, idx) => (
                  <span key={file}>
                    {idx > 0 ? ", " : ""}
                    <code>{file}</code>
                  </span>
                ))}
              </div>
            )}

            {ownerDecisions.length > 0 && (
              <div className="cockpit-card" aria-label="Owner Decision History">
                <div className="cas-compare-label">Owner Decision History</div>
                <ul className="proof-list">
                  {ownerDecisions.map((dec, idx) => (
                    <li key={`${dec.decision}:${dec.recorded_at}:${idx}`}>
                      <strong>{dec.decision}</strong> by <strong>{dec.actor}</strong>
                      {dec.label && <> (label: {dec.label})</>}
                      {dec.failed_checks && dec.failed_checks.length > 0 && (
                        <> [failed checks: {dec.failed_checks.join(", ")}]</>
                      )}
                      {dec.reason && <> &mdash; {dec.reason}</>}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}
      </section>

      {currentReviews.length > 0 && (
        <section className="cockpit-section" aria-label="Recorded Reviews">
          <h3 className="inbox-section-title">
            Recorded Reviews ({currentReviews.length})
          </h3>
          <div className="cockpit-list">
            {currentReviews.map((review, index) => {
              const reviewer = asString(
                review.reviewed_by,
                asString(review.reviewer, asString(review.agent, `Reviewer ${index + 1}`)),
              );
              const angle = asString(review.angle, asString(review.perspective, "General"));
              const verdict = extractVerdict(review);
              const summary = asString(
                review.summary,
                asString(review.reason, asString(review.notes)),
              );
              const badgeClass = isPassVerdict(verdict)
                ? "is-pass"
                : isFailVerdict(verdict)
                  ? "is-danger"
                  : "is-warn";

              return (
                <div key={index} className="cockpit-card">
                  <div className="cockpit-card-top">
                    <span>
                      <strong>{reviewer}</strong> &middot; {angle}
                    </span>
                    <span className={`verdict-pill ${badgeClass}`}>{verdict}</span>
                  </div>
                  {summary && <p className="cockpit-card-body">{summary}</p>}
                </div>
              );
            })}
          </div>
        </section>
      )}

      <section className="cockpit-section" aria-label="Verification Proofs">
        <h3 className="inbox-section-title">Verification &amp; Evidence Preflight</h3>
        {problems.length > 0 && (
          <div className="inbox-error-card" role="status">
            Preflight warnings: {problems.join(", ")}
          </div>
        )}

        {requiredProofs.length > 0 && (
          <ul className="proof-list">
            {requiredProofs.map((proof, index) => {
              const cmd = asString(proof.command, asString(proof.label, `Proof ${index + 1}`));
              const satisfied = proof.satisfied === true;
              return (
                <li key={index} className="proof-row">
                  <code className="proof-cmd">{cmd}</code>
                  <span className={`verdict-pill ${satisfied ? "is-pass" : "is-warn"}`}>
                    {satisfied ? "SATISFIED" : "MISSING"}
                  </span>
                </li>
              );
            })}
          </ul>
        )}

        {evidence ? (
          <div className="cockpit-card">
            <div className="cockpit-card-top">
              <span>
                Evidence <code>{asString(evidence.id, asString(evidence.evidence_id, "recorded"))}</code>
              </span>
              <span className="pane-muted">by {asString(evidence.submitted_by, "operator")}</span>
            </div>
            {evidenceCommands.length > 0 && (
              <div className="cockpit-meta-block">
                <div className="cas-compare-label">Commands Run</div>
                <ul className="proof-list">
                  {evidenceCommands.map((cmd, idx) => (
                    <li key={idx}>
                      <code>{cmd}</code>
                    </li>
                  ))}
                </ul>
              </div>
            )}
            {evidenceFiles.length > 0 && (
              <div className="cockpit-meta-block">
                <div className="cas-compare-label">Files Changed ({evidenceFiles.length})</div>
                <ul className="proof-list">
                  {evidenceFiles.map((file) => (
                    <li key={file}>
                      <code>{file}</code>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        ) : (
          <p className="pane-muted">No completion evidence submitted yet.</p>
        )}
      </section>

      <section className="cockpit-section" aria-label="Unified Git Diff">
        <div className="cockpit-section-header">
          <h3 className="inbox-section-title">
            Git Diff ({gitDiff.files_changed_count ?? diffFiles.length} files)
          </h3>
          {gitDiff.base_ref && <span className="rev-pill">base: {gitDiff.base_ref}</span>}
        </div>

        {!gitDiff.available ? (
          <p className="pane-muted">
            {gitDiff.reason ?? "Git diff unavailable for the current claim/evidence baseline."}
          </p>
        ) : (
          <>
            {diffFiles.length > 0 && (
              <div className="diff-files-list">
                {diffFiles.map((file) => (
                  <div key={file.path} className="diff-file-row">
                    <code>{file.path}</code>
                    <span className="diff-file-stat">
                      {file.binary ? (
                        "binary"
                      ) : (
                        <>
                          <span className="diff-stat-add">+{file.additions ?? 0}</span>{" "}
                          <span className="diff-stat-del">-{file.deletions ?? 0}</span>
                        </>
                      )}
                    </span>
                  </div>
                ))}
              </div>
            )}

            {gitDiff.truncated && (
              <p className="pane-muted">Diff output truncated to configured server byte limit.</p>
            )}

            {patchLines.length > 0 && (
              <pre className="diff-viewer" aria-label="Unified diff hunks">
                {patchLines.map((line, index) => (
                  <span key={index} className={`diff-line ${classifyDiffLine(line)}`}>
                    {line}
                    {"\n"}
                  </span>
                ))}
              </pre>
            )}
          </>
        )}
      </section>
    </div>
  );
}
