import { useEffect, useMemo, useState } from "react";
import { normalizePrdTargetKey } from "../api/snapshotTypes";
import type { ConflictsResponseV2, MergeCheckResponseV2 } from "../api/schema.generated";
import { collectDistinctHostIds, normalizeHostId } from "../utils/claimTelemetry";
import { ClaimTelemetryStrip } from "./ClaimTelemetryStrip";
import { MergeCheckPanel } from "./MergeCheckPanel";

export interface ClaimsLensProps {
  repositoryId: string | null;
  selectedPrdId: string | null;
  unplanned: boolean;
  conflicts: ConflictsResponseV2 | null;
  loading: boolean;
  workflowEnabled: boolean;
  releasableTaskKeys: Set<string>;
  mergeCheckByTaskKey: Record<string, MergeCheckResponseV2>;
  mergeCheckLoadingByTaskKey: Record<string, boolean>;
  mergeCheckErrorByTaskKey: Record<string, string>;
  onRefresh: () => void;
  onOpenTask: (prdId: string, taskId: string) => void;
  onRenewClaim: (prdId: string, taskId: string, claimId: string) => void;
  onReleaseClaim: (prdId: string, taskId: string) => void;
  onCheckMerge: (prdId: string, taskId: string) => void;
}

export function ClaimsLens({
  repositoryId,
  selectedPrdId,
  unplanned,
  conflicts,
  loading,
  workflowEnabled,
  releasableTaskKeys,
  mergeCheckByTaskKey,
  mergeCheckLoadingByTaskKey,
  mergeCheckErrorByTaskKey,
  onRefresh,
  onOpenTask,
  onRenewClaim,
  onReleaseClaim,
  onCheckMerge,
}: ClaimsLensProps) {
  const [hostFilter, setHostFilter] = useState<string>("");

  useEffect(() => {
    setHostFilter("");
  }, [repositoryId]);

  const activeClaims = conflicts?.active_claims ?? [];
  const conflictGroups = conflicts?.conflict_groups ?? [];
  const hostOptions = useMemo(
    () => collectDistinctHostIds(activeClaims.map((claim) => claim.host_id)),
    [activeClaims],
  );
  const hasUnattributedClaims = useMemo(
    () => activeClaims.some((claim) => normalizeHostId(claim.host_id) === null),
    [activeClaims],
  );
  const filteredClaims = useMemo(() => {
    if (!hostFilter) {
      return activeClaims;
    }
    if (hostFilter === "__unattributed__") {
      return activeClaims.filter((claim) => normalizeHostId(claim.host_id) === null);
    }
    return activeClaims.filter((claim) => normalizeHostId(claim.host_id) === hostFilter);
  }, [activeClaims, hostFilter]);

  return (
    <div className="inbox-lens" role="region" aria-label="Active Claims and Conflicts">
      <div className="lens-header">
        <div>
          <h2 className="pane-heading">Active Claims &amp; Conflicts</h2>
          <p className="pane-muted">
            Scope: {unplanned ? "Small tasks (unplanned)" : selectedPrdId ? `PRD ${selectedPrdId}` : "All PRDs"} &middot;{" "}
            {filteredClaims.length} active claim(s)
            {hostFilter ? ` (of ${activeClaims.length})` : ""} &middot; {conflictGroups.length} conflict
            group(s)
          </p>
        </div>
        <div className="lens-header-actions">
          {(hostOptions.length > 0 || hostFilter !== "") && (
            <select
              aria-label="Filter claims by host"
              data-testid="claims-host-filter"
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
              {hasUnattributedClaims && (
                <option value="__unattributed__">Host: unattributed</option>
              )}
            </select>
          )}
          <button
            type="button"
            className="btn-secondary"
            disabled={!repositoryId || loading}
            onClick={onRefresh}
          >
            {loading ? "Refreshing..." : "Refresh"}
          </button>
        </div>
      </div>

      {!repositoryId ? (
        <div className="pane-card">
          <p className="pane-muted">Select an enrolled repository to inspect active claims.</p>
        </div>
      ) : loading && !conflicts ? (
        <div className="pane-card">
          <p className="pane-muted">Loading active claims and conflict groups...</p>
        </div>
      ) : (
        <>
          <section className="inbox-section" aria-label="Active claims">
            <h3 className="inbox-section-title">Active Claims ({filteredClaims.length})</h3>
            {filteredClaims.length === 0 ? (
              <div className="pane-card">
                <p className="pane-muted">
                  {hostFilter
                    ? `No active claims match host ${hostFilter === "__unattributed__" ? "unattributed" : hostFilter}.`
                    : "No active claims in the current scope."}
                </p>
                {hostFilter && (
                  <button
                    type="button"
                    className="btn-secondary"
                    onClick={() => setHostFilter("")}
                  >
                    Clear host filter
                  </button>
                )}
              </div>
            ) : (
              <div className="inbox-cards">
                {filteredClaims.map((claim) => {
                  const prdId = normalizePrdTargetKey(claim.prd_id);
                  const taskKey = `${prdId}:${claim.local_task_id}`;
                  const scopedKey = `${repositoryId}:${taskKey}`;
                  const canRelease = workflowEnabled && releasableTaskKeys.has(taskKey);

                  return (
                    <div key={claim.claim_id} className="lens-card">
                      <div className="lens-card-top">
                        <div className="claim-detail-badges">
                          <span className="task-id-pill">{claim.task_id}</span>
                          {claim.branch && (
                            <span className="rev-pill" title={claim.branch}>
                              {claim.branch}
                            </span>
                          )}
                        </div>
                        <button
                          type="button"
                          className="btn-ghost"
                          onClick={() => onOpenTask(prdId, claim.local_task_id)}
                        >
                          Open Task
                        </button>
                      </div>

                      <ClaimTelemetryStrip
                        telemetry={claim}
                        variant="detail"
                        workflowEnabled={workflowEnabled}
                        onRenew={() =>
                          onRenewClaim(prdId, claim.local_task_id, claim.claim_id)
                        }
                        onRelease={
                          canRelease
                            ? () => onReleaseClaim(prdId, claim.local_task_id)
                            : undefined
                        }
                      />

                      <MergeCheckPanel
                        result={mergeCheckByTaskKey[scopedKey] ?? null}
                        loading={Boolean(mergeCheckLoadingByTaskKey[scopedKey])}
                        error={mergeCheckErrorByTaskKey[scopedKey] ?? null}
                        onRunCheck={() => onCheckMerge(prdId, claim.local_task_id)}
                      />
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          <section className="inbox-section" aria-label="Conflict groups">
            <h3 className="inbox-section-title">Conflict Groups ({conflictGroups.length})</h3>
            {conflictGroups.length === 0 ? (
              <div className="pane-card">
                <p className="pane-muted">No conflict groups declared.</p>
              </div>
            ) : (
              <div className="inbox-cards">
                {conflictGroups.map((group) => {
                  const activeTasks = group.active_task_ids ?? [];
                  return (
                    <div key={group.id} className="lens-card">
                      <div className="lens-card-top">
                        <strong>{group.name}</strong>
                        <span className={`rev-pill ${activeTasks.length > 0 ? "is-alert" : ""}`}>
                          {activeTasks.length > 0
                            ? `${activeTasks.length} active`
                            : `${group.task_ids.length} task(s)`}
                        </span>
                      </div>
                      <p className="cockpit-card-body">{group.reason}</p>
                      <div className="claim-detail-meta">
                        <span>
                          Tasks: <code>{group.task_ids.join(", ")}</code>
                        </span>
                        {activeTasks.length > 0 && (
                          <span>
                            Active: <code>{activeTasks.join(", ")}</code>
                          </span>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}
