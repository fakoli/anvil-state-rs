//! Unified coordinator execution bundle CLI subcommands (`R020`, `T016`).
//!
//! Exposes all 15 coordinator execution bundle verbs (`create`, `list`, `show` [alias `status`],
//! `claim`, `renew`, `release`, `packet`, `progress`, `complete`, `review`, `finalize-review`,
//! `checkpoint`, `reconcile`, `supersede`, `withdraw`) unified onto the exact same typed-proof
//! and `anvil-rs verify` pipeline as ordinary task claims.

use std::fmt::Write as _;

use anvil_core::{
    AcceptanceDecision, ActorId, BundleReviewPolicy, MIN_DELEGATED_REVIEW_RECEIPTS, TaskId,
    Timestamp, redact_text, sha256_hex,
};
use anvil_store::{
    BundleCheckpointInput, BundleDetailView, BundleProgressInput, BundleReconcileInput,
    ClaimBundleInput, CompleteBundleInput, CreateBundleInput, FinalizeBundleReviewInput,
    ReadOnlyStore, RecordBundleReviewInput, ReleaseBundleClaimInput, RenewBundleClaimInput, Store,
    SupersedeBundleInput, WithdrawBundleInput, validate_bundle_id,
};
use clap::{Args, Subcommand};
use serde_json::{Value, json};

use crate::commands::tasks::{DecisionArg, WorktreeKindArg};
use crate::workspace::{
    CliError, GlobalOpts, ResolvedWorkspace, build_claim_identity, normalize_prd_input,
    resolve_actor, resolve_task_id, write_symlink_safe_file,
};

const DEFAULT_BUNDLE_LIST_LIMIT: usize = 50;

#[derive(Debug, Args)]
pub struct BundleArgs {
    #[command(subcommand)]
    pub action: BundleCommand,
}

/// All 15 coordinator execution bundle subcommands (`R020`, `T016`).
#[derive(Debug, Subcommand)]
pub enum BundleCommand {
    /// Plan a new coordinator execution bundle with fail-closed deadlock & eligibility checks.
    Create {
        /// Unique bundle identifier (e.g., `B001`).
        bundle_id: String,
        /// One or more ordered member task IDs (bare or PRD-qualified).
        #[arg(required = true)]
        member_task_ids: Vec<String>,
        /// Designated single coordinator actor (defaults to resolved `--actor`).
        #[arg(long)]
        coordinator: Option<String>,
        /// Required independent review angles (repeatable; defaults to architecture/correctness/security).
        #[arg(long = "required-angle")]
        required_angles: Vec<String>,
        /// Minimum distinct non-coordinator reviewers per review round (hard floor: 3).
        #[arg(long, default_value_t = MIN_DELEGATED_REVIEW_RECEIPTS)]
        min_reviewers: u32,
        /// Maximum review rounds before unresolved blocking findings force `replan_required`.
        #[arg(long, default_value_t = 2)]
        max_review_rounds: u32,
        /// Maximum member tasks permitted in this bundle.
        #[arg(long, default_value_t = 8)]
        max_tasks: u32,
        /// Maximum critical-path serial stages permitted across intra-bundle dependencies.
        #[arg(long, default_value_t = 4)]
        max_serial_stages: u32,
        /// Optional existing `replan_required` source bundle ID that this generation will supersede.
        #[arg(long)]
        replaces: Option<String>,
    },
    /// List coordinator execution bundles (optionally filtered by `--prd`, `--status`, `--open`).
    List {
        /// Filter by bundle lifecycle status (`planned`, `active`, `in_review`, `completed`, `replan_required`, `superseded`, `withdrawn`).
        #[arg(long)]
        status: Option<String>,
        /// Exclude terminal bundles (`superseded`, `withdrawn`).
        #[arg(long)]
        open: bool,
        /// Maximum bundles returned in compact mode (default: 50).
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Show detailed status, members, claims, verdicts, and checkpoint for a bundle (alias: `status`).
    #[command(visible_alias = "status")]
    Show {
        /// Target bundle ID.
        bundle_id: String,
    },
    /// Atomically claim a planned bundle as its single coordinator and mint member task claims.
    Claim {
        /// Target planned bundle ID.
        bundle_id: String,
        /// Explicit bundle claim ID (generated deterministically if omitted).
        #[arg(long)]
        claim_id: Option<String>,
        /// Lease TTL in seconds (defaults to configured `default_lease_secs`).
        #[arg(long)]
        ttl_secs: Option<i64>,
        /// Hard max claim age in seconds (`<= 4x ttl_secs`, defaults to configured `max_claim_age_secs`).
        #[arg(long)]
        max_age_secs: Option<i64>,
        /// Explicit harness name override.
        #[arg(long)]
        harness: Option<String>,
        /// Explicit session ID override.
        #[arg(long)]
        session_id: Option<String>,
        /// Explicit worktree kind override (`primary`, `linked-harness`, `anvil-managed`).
        #[arg(long, value_enum)]
        worktree_kind: Option<WorktreeKindArg>,
    },
    /// Atomically renew an active coordinator bundle claim and all active member claims.
    Renew {
        /// Target bundle ID.
        bundle_id: String,
        /// Lease extension in seconds (defaults to configured `default_lease_secs`).
        #[arg(long)]
        ttl_secs: Option<i64>,
    },
    /// Release an active bundle claim into `replan_required`, preserving external worker reservations.
    Release {
        /// Target bundle ID.
        bundle_id: String,
        /// Required non-empty release reason.
        #[arg(long, default_value = "released via cli")]
        reason: String,
    },
    /// Render an aggregate coordinator work packet covering topological member order, active claims, and verification contracts.
    Packet {
        /// Target bundle ID.
        bundle_id: String,
        /// Also write the rendered Markdown packet symlink-safely under `<state_dir>/packets/`.
        #[arg(long)]
        write_to_packets_dir: bool,
    },
    /// Record an observational progress note against an active bundle claim (does not authorize lease renewal).
    Progress {
        /// Target bundle ID.
        bundle_id: String,
        /// Short observational phase label (for example, `implementing`, `integrating`).
        phase: String,
        /// Optional member task ID referenced by this progress note.
        #[arg(long)]
        member_task: Option<String>,
        /// Optional observational detail text.
        #[arg(long, default_value = "")]
        detail: String,
    },
    /// Transition an active bundle to `in_review` once every member has submitted completion evidence.
    Complete {
        /// Target active bundle ID.
        bundle_id: String,
    },
    /// Record an independent non-coordinator reviewer verdict for a bundle review round.
    Review {
        /// Target `in_review` bundle ID.
        bundle_id: String,
        /// 1-based review round (defaults to current bundle review round).
        #[arg(long)]
        round: Option<u64>,
        /// Adversarial review angle label (for example, `correctness`, `security`, `architecture`).
        #[arg(long)]
        angle: String,
        /// Independent reviewer decision (`approved` or `rejected`).
        #[arg(long, value_enum)]
        decision: DecisionArg,
        /// Optional concise review notes.
        #[arg(long)]
        notes: Option<String>,
    },
    /// Evaluate the active review round quorum and finalize `in_review -> completed | replan_required`.
    FinalizeReview {
        /// Target `in_review` bundle ID.
        bundle_id: String,
    },
    /// Record a delivery checkpoint (`--commit` and/or `--pr-url`) on a reviewed `completed` bundle.
    Checkpoint {
        /// Target `completed` bundle ID.
        bundle_id: String,
        /// Observed Git commit SHA (hex).
        #[arg(long)]
        commit: Option<String>,
        /// Observed PR URL (`https://...`).
        #[arg(long)]
        pr_url: Option<String>,
    },
    /// Monotonically reconcile delivery (`integrated` or `--merged`), releasing coordinator custody on merge.
    Reconcile {
        /// Target `completed` bundle ID.
        bundle_id: String,
        /// Observed Git commit SHA (hex).
        #[arg(long)]
        commit: Option<String>,
        /// Observed PR URL (`https://...`).
        #[arg(long)]
        pr_url: Option<String>,
        /// Mark delivery as terminal `merged` and release coordinator custody (idempotent on retry).
        #[arg(long)]
        merged: bool,
    },
    /// Supersede a non-completed bundle with an existing replacement bundle in the same PRD.
    Supersede {
        /// Source bundle ID to supersede.
        bundle_id: String,
        /// Existing replacement bundle ID in the same PRD.
        #[arg(long)]
        replacement: String,
    },
    /// Withdraw a pristine, never-claimed `planned` bundle cleanly.
    Withdraw {
        /// Pristine `planned` bundle ID.
        bundle_id: String,
        /// Required non-empty withdrawal reason.
        #[arg(long)]
        reason: String,
    },
}

pub fn handle_bundle(
    args: BundleArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    match args.action {
        BundleCommand::Create {
            bundle_id,
            member_task_ids,
            coordinator,
            required_angles,
            min_reviewers,
            max_review_rounds,
            max_tasks,
            max_serial_stages,
            replaces,
        } => {
            let store = Store::open(&ws.state_dir)?;
            let actor = resolve_actor(global.actor.as_deref(), "cli:bundle")?;
            let coordinator_actor = match coordinator
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw) => ActorId::new(raw)?,
                None => actor.clone(),
            };

            let mut resolved_ids: Vec<TaskId> = Vec::with_capacity(member_task_ids.len());
            for raw_tid in &member_task_ids {
                resolved_ids.push(resolve_task_id(&store, raw_tid, global.prd.as_deref())?);
            }
            let prd_id = match global
                .prd
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw_prd) => normalize_prd_input(raw_prd)?,
                None => {
                    let first_tid = resolved_ids.first().ok_or_else(|| {
                        CliError::InvalidInput(
                            "bundle create requires at least one member task".to_owned(),
                        )
                    })?;
                    store.get_task(first_tid)?.prd_id
                }
            };

            let default_policy = BundleReviewPolicy::default();
            let review_policy = BundleReviewPolicy {
                required_angles: if required_angles.is_empty() {
                    default_policy.required_angles
                } else {
                    required_angles
                },
                min_independent_reviewers: min_reviewers,
                max_review_rounds,
                max_tasks,
                max_serial_stages,
            };

            let ev = store.create_bundle(CreateBundleInput {
                bundle_id: bundle_id.clone(),
                prd_id: prd_id.clone(),
                coordinator: coordinator_actor.clone(),
                member_task_ids: resolved_ids.clone(),
                review_policy,
                replaces_bundle_id: replaces,
                actor,
                now,
            })?;
            let detail = store.get_bundle(&bundle_id)?;
            let text = format!(
                "Created bundle {} (prd={}, coordinator={}, members={}, stages={})",
                detail.bundle.bundle_id,
                detail.bundle.prd_id,
                detail.bundle.coordinator,
                detail.members.len(),
                detail.max_serial_stages,
            );
            Ok((
                text,
                json!({
                    "event_id": ev.id,
                    "bundle_id": detail.bundle.bundle_id,
                    "prd_id": detail.bundle.prd_id,
                    "coordinator": detail.bundle.coordinator,
                    "status": detail.bundle.status,
                    "member_task_ids": resolved_ids,
                    "execution_order": detail.execution_order,
                    "max_serial_stages": detail.max_serial_stages,
                    "review_policy": detail.review_policy,
                }),
            ))
        }
        BundleCommand::List {
            status,
            open,
            limit,
        } => {
            if let Some(ref st) = status
                && !matches!(
                    st.as_str(),
                    "planned"
                        | "active"
                        | "in_review"
                        | "completed"
                        | "replan_required"
                        | "superseded"
                        | "withdrawn"
                )
            {
                return Err(CliError::InvalidInput(format!(
                    "unknown bundle status filter {st:?}; expected one of planned, active, in_review, completed, replan_required, superseded, withdrawn"
                )));
            }
            let store = ReadOnlyStore::open(&ws.state_dir)?;
            let prd_filter = match global
                .prd
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw) => Some(normalize_prd_input(raw)?),
                None => None,
            };
            let mut bundles = store.list_bundles(prd_filter.as_ref(), status.as_deref())?;
            if open {
                bundles.retain(|b| !matches!(b.status.as_str(), "superseded" | "withdrawn"));
            }
            let total = bundles.len();
            let effective_limit = if global.full {
                limit
            } else {
                Some(limit.unwrap_or(DEFAULT_BUNDLE_LIST_LIMIT))
            };
            if let Some(lim) = effective_limit
                && bundles.len() > lim
            {
                bundles.truncate(lim);
            }
            let text = format!("Listed {} of {} bundle(s)", bundles.len(), total);
            Ok((
                text,
                json!({
                    "total": total,
                    "returned": bundles.len(),
                    "compact": !global.full,
                    "bundles": bundles,
                }),
            ))
        }
        BundleCommand::Show { bundle_id } => {
            let store = ReadOnlyStore::open(&ws.state_dir)?;
            let detail = store.get_bundle(&bundle_id)?;
            let text = format!(
                "Bundle {} | prd={} | status={} | coordinator={} | members={} | claim={}",
                detail.bundle.bundle_id,
                detail.bundle.prd_id,
                detail.bundle.status,
                detail.bundle.coordinator,
                detail.members.len(),
                detail.bundle.active_claim_id.as_deref().unwrap_or("none"),
            );
            let data = if global.full {
                serde_json::to_value(&detail)?
            } else {
                compact_bundle_detail_json(&detail)?
            };
            Ok((text, data))
        }
        BundleCommand::Claim {
            bundle_id,
            claim_id,
            ttl_secs,
            max_age_secs,
            harness,
            session_id,
            worktree_kind,
        } => {
            let store = Store::open(&ws.state_dir)?;
            let actor = resolve_actor(global.actor.as_deref(), "cli:bundle")?;
            let existing_claims_count = store
                .get_bundle(&bundle_id)
                .map(|d| d.claims.len())
                .unwrap_or(0);
            let bundle_claim_id = match claim_id.as_deref().map(str::trim).filter(|s| !s.is_empty())
            {
                Some(explicit) => explicit.to_owned(),
                None => {
                    let seed = format!(
                        "anvil:bundle-claim:{bundle_id}:{}:{existing_claims_count}",
                        now.to_rfc3339_z()
                    );
                    let digest = sha256_hex(seed.as_bytes());
                    let short = digest
                        .get(..12)
                        .unwrap_or("000000000000")
                        .to_ascii_uppercase();
                    format!("BCLM-{short}")
                }
            };
            let default_ttl = i64::try_from(ws.config.default_lease_secs).unwrap_or(1800);
            let default_max_age = i64::try_from(ws.config.max_claim_age_secs).unwrap_or(7200);
            let ttl = ttl_secs.unwrap_or(default_ttl);
            let max_age = max_age_secs.unwrap_or_else(|| {
                default_max_age
                    .max(ttl)
                    .min(ttl.saturating_mul(anvil_store::MAX_CLAIM_AGE_MULTIPLIER))
            });
            let identity = build_claim_identity(
                &ws.working_dir,
                harness.as_deref(),
                session_id.as_deref(),
                global.session_tag.as_deref(),
                worktree_kind.map(Into::into),
            )?;

            let ev = store.claim_bundle(ClaimBundleInput {
                bundle_id: bundle_id.clone(),
                bundle_claim_id: bundle_claim_id.clone(),
                actor,
                lease_ttl_secs: ttl,
                max_claim_age_secs: max_age,
                identity,
                now,
            })?;
            let detail = store.get_bundle(&bundle_id)?;
            let member_claims: Vec<Value> = detail
                .members
                .iter()
                .map(|m| {
                    json!({
                        "task_id": m.task.task_id,
                        "status": m.task.status,
                        "claim_id": m.task.active_claim_id,
                        "serial_stage": m.serial_stage,
                    })
                })
                .collect();
            let text = format!(
                "Claimed bundle {} with {} ({} member task claims minted)",
                detail.bundle.bundle_id,
                bundle_claim_id,
                member_claims.len()
            );
            Ok((
                text,
                json!({
                    "event_id": ev.id,
                    "bundle_id": detail.bundle.bundle_id,
                    "bundle_claim_id": bundle_claim_id,
                    "status": detail.bundle.status,
                    "active_claim": detail.active_claim,
                    "member_claims": member_claims,
                }),
            ))
        }
        BundleCommand::Renew {
            bundle_id,
            ttl_secs,
        } => {
            let store = Store::open(&ws.state_dir)?;
            let actor = resolve_actor(global.actor.as_deref(), "cli:bundle")?;
            let default_ttl = i64::try_from(ws.config.default_lease_secs).unwrap_or(1800);
            let ttl = ttl_secs.unwrap_or(default_ttl);
            let ev = store.renew_bundle_claim(RenewBundleClaimInput {
                bundle_id: bundle_id.clone(),
                actor,
                lease_ttl_secs: ttl,
                now,
            })?;
            let detail = store.get_bundle(&bundle_id)?;
            let lease_expires_at = detail.active_claim.as_ref().map(|c| c.lease_expires_at);
            let text = format!(
                "Renewed bundle {} lease until {}",
                detail.bundle.bundle_id,
                lease_expires_at
                    .map(|t| t.to_rfc3339_z())
                    .unwrap_or_else(|| "unknown".to_owned())
            );
            Ok((
                text,
                json!({
                    "event_id": ev.id,
                    "bundle_id": detail.bundle.bundle_id,
                    "bundle_claim_id": detail.bundle.active_claim_id,
                    "lease_expires_at": lease_expires_at,
                }),
            ))
        }
        BundleCommand::Release { bundle_id, reason } => {
            let store = Store::open(&ws.state_dir)?;
            let actor = resolve_actor(global.actor.as_deref(), "cli:bundle")?;
            let ev = store.release_bundle_claim(ReleaseBundleClaimInput {
                bundle_id: bundle_id.clone(),
                actor,
                reason,
                now,
            })?;
            let detail = store.get_bundle(&bundle_id)?;
            let text = format!(
                "Released bundle {} -> status={}",
                detail.bundle.bundle_id, detail.bundle.status
            );
            Ok((
                text,
                json!({
                    "event_id": ev.id,
                    "bundle_id": detail.bundle.bundle_id,
                    "status": detail.bundle.status,
                    "checkpoint": detail.checkpoint,
                }),
            ))
        }
        BundleCommand::Packet {
            bundle_id,
            write_to_packets_dir,
        } => {
            let store = ReadOnlyStore::open(&ws.state_dir)?;
            let detail = store.get_bundle(&bundle_id)?;
            let markdown = render_bundle_packet_markdown(&detail);
            let packet_path = if write_to_packets_dir {
                let safe_id = validate_bundle_id(&detail.bundle.bundle_id, "bundle_id")?;
                let out_path = ws
                    .state_dir
                    .join("packets")
                    .join("bundles")
                    .join(format!("{safe_id}.md"));
                write_symlink_safe_file(&out_path, &markdown)?;
                Some(out_path.display().to_string())
            } else {
                None
            };

            let member_entries: Vec<Value> = detail
                .members
                .iter()
                .map(|m| {
                    json!({
                        "position": m.position,
                        "serial_stage": m.serial_stage,
                        "task_id": m.task.task_id,
                        "title": m.task.title,
                        "status": m.task.status,
                        "active_claim_id": m.task.active_claim_id,
                        "depends_on": m.task.depends_on,
                        "conflict_files": m.task.conflict_files,
                        "conflict_groups": m.task.conflict_groups,
                        "required_commands": m.task.verification_contract.required_commands,
                    })
                })
                .collect();

            Ok((
                markdown.clone(),
                json!({
                    "bundle_id": detail.bundle.bundle_id,
                    "prd_id": detail.bundle.prd_id,
                    "coordinator": detail.bundle.coordinator,
                    "status": detail.bundle.status,
                    "active_claim_id": detail.bundle.active_claim_id,
                    "execution_order": detail.execution_order,
                    "max_serial_stages": detail.max_serial_stages,
                    "review_policy": detail.review_policy,
                    "checkpoint": detail.checkpoint,
                    "members": member_entries,
                    "markdown": markdown,
                    "packet_path": packet_path,
                }),
            ))
        }
        BundleCommand::Progress {
            bundle_id,
            phase,
            member_task,
            detail,
        } => {
            let store = Store::open(&ws.state_dir)?;
            let actor = resolve_actor(global.actor.as_deref(), "cli:bundle")?;
            let member_task_id = match member_task
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(raw) => Some(resolve_task_id(&store, raw, global.prd.as_deref())?),
                None => None,
            };
            let ev = store.record_bundle_progress(BundleProgressInput {
                bundle_id: bundle_id.clone(),
                actor,
                phase: phase.clone(),
                member_task_id: member_task_id.clone(),
                detail,
                now,
            })?;
            let text = format!("Recorded bundle progress on {bundle_id} (phase={phase})");
            Ok((
                text,
                json!({
                    "event_id": ev.id,
                    "bundle_id": bundle_id,
                    "phase": phase,
                    "member_task_id": member_task_id,
                }),
            ))
        }
        BundleCommand::Complete { bundle_id } => {
            let store = Store::open(&ws.state_dir)?;
            let actor = resolve_actor(global.actor.as_deref(), "cli:bundle")?;
            let ev = store.complete_bundle(CompleteBundleInput {
                bundle_id: bundle_id.clone(),
                actor,
                now,
            })?;
            let detail = store.get_bundle(&bundle_id)?;
            let text = format!(
                "Completed bundle {} -> status={} (disposition={})",
                detail.bundle.bundle_id, detail.bundle.status, ev.id
            );
            Ok((
                text,
                json!({
                    "event_id": ev.id,
                    "bundle_id": detail.bundle.bundle_id,
                    "status": detail.bundle.status,
                    "review_disposition_event_id": detail.checkpoint.review_disposition_event_id,
                    "member_evidence_digests": detail.checkpoint.member_evidence_digests,
                }),
            ))
        }
        BundleCommand::Review {
            bundle_id,
            round,
            angle,
            decision,
            notes,
        } => {
            let store = Store::open(&ws.state_dir)?;
            let reviewer = resolve_actor(global.actor.as_deref(), "cli:reviewer")?;
            let effective_round = match round {
                Some(r) => r,
                None => store
                    .get_bundle(&bundle_id)?
                    .checkpoint
                    .current_review_round
                    .unwrap_or(1),
            };
            let core_decision = match decision {
                DecisionArg::Approved => AcceptanceDecision::Approved,
                DecisionArg::Rejected => AcceptanceDecision::Rejected,
            };
            let ev = store.record_bundle_review(RecordBundleReviewInput {
                bundle_id: bundle_id.clone(),
                review_round: effective_round,
                angle: angle.clone(),
                decision: core_decision,
                notes,
                reviewer: reviewer.clone(),
                now,
            })?;
            let text = format!(
                "Recorded bundle review on {bundle_id} round {effective_round}: angle={angle} decision={core_decision} by {reviewer}"
            );
            Ok((
                text,
                json!({
                    "event_id": ev.id,
                    "bundle_id": bundle_id,
                    "review_round": effective_round,
                    "angle": angle.trim().to_ascii_lowercase(),
                    "decision": core_decision,
                    "reviewer": reviewer,
                }),
            ))
        }
        BundleCommand::FinalizeReview { bundle_id } => {
            let store = Store::open(&ws.state_dir)?;
            let actor = resolve_actor(global.actor.as_deref(), "cli:bundle")?;
            let (ev, gate) = store.finalize_bundle_review(FinalizeBundleReviewInput {
                bundle_id: bundle_id.clone(),
                actor,
                now,
            })?;
            let detail = store.get_bundle(&bundle_id)?;
            let text = format!(
                "Finalized bundle {} review round {} -> status={} ({})",
                detail.bundle.bundle_id,
                gate.review_round,
                detail.bundle.status,
                redact_text(&gate.summary),
            );
            Ok((
                text,
                json!({
                    "event_id": ev.id,
                    "bundle_id": detail.bundle.bundle_id,
                    "status": detail.bundle.status,
                    "delivery_stage": detail.checkpoint.delivery_stage,
                    "gate": gate,
                }),
            ))
        }
        BundleCommand::Checkpoint {
            bundle_id,
            commit,
            pr_url,
        } => {
            let store = Store::open(&ws.state_dir)?;
            let actor = resolve_actor(global.actor.as_deref(), "cli:bundle")?;
            let ev = store.checkpoint_bundle(BundleCheckpointInput {
                bundle_id: bundle_id.clone(),
                actor,
                commit_sha: commit,
                pr_url,
                now,
            })?;
            let detail = store.get_bundle(&bundle_id)?;
            let text = format!(
                "Checkpointed bundle {} (commit={}, pr={})",
                detail.bundle.bundle_id,
                detail.checkpoint.commit_sha.as_deref().unwrap_or("none"),
                detail.checkpoint.pr_url.as_deref().unwrap_or("none"),
            );
            Ok((
                text,
                json!({
                    "event_id": ev.id,
                    "bundle_id": detail.bundle.bundle_id,
                    "status": detail.bundle.status,
                    "checkpoint": detail.checkpoint,
                }),
            ))
        }
        BundleCommand::Reconcile {
            bundle_id,
            commit,
            pr_url,
            merged,
        } => {
            let store = Store::open(&ws.state_dir)?;
            let actor = resolve_actor(global.actor.as_deref(), "cli:bundle")?;
            let outcome = store.reconcile_bundle(BundleReconcileInput {
                bundle_id: bundle_id.clone(),
                actor,
                commit_sha: commit,
                pr_url,
                merged,
                now,
            })?;
            let detail = store.get_bundle(&bundle_id)?;
            let text = format!(
                "Reconciled bundle {} -> delivery_stage={} (idempotent_noop={})",
                detail.bundle.bundle_id, outcome.delivery_stage, outcome.idempotent_noop
            );
            Ok((
                text,
                json!({
                    "event_id": outcome.event.as_ref().map(|e| &e.id),
                    "bundle_id": detail.bundle.bundle_id,
                    "status": detail.bundle.status,
                    "delivery_stage": outcome.delivery_stage,
                    "idempotent_noop": outcome.idempotent_noop,
                    "active_claim_id": detail.bundle.active_claim_id,
                    "checkpoint": detail.checkpoint,
                }),
            ))
        }
        BundleCommand::Supersede {
            bundle_id,
            replacement,
        } => {
            let store = Store::open(&ws.state_dir)?;
            let actor = resolve_actor(global.actor.as_deref(), "cli:bundle")?;
            let ev = store.supersede_bundle(SupersedeBundleInput {
                bundle_id: bundle_id.clone(),
                replacement_bundle_id: replacement.clone(),
                actor,
                now,
            })?;
            let detail = store.get_bundle(&bundle_id)?;
            let text = format!(
                "Superseded bundle {} with {} -> status={}",
                detail.bundle.bundle_id, replacement, detail.bundle.status
            );
            Ok((
                text,
                json!({
                    "event_id": ev.id,
                    "bundle_id": detail.bundle.bundle_id,
                    "status": detail.bundle.status,
                    "superseded_by": detail.bundle.superseded_by,
                }),
            ))
        }
        BundleCommand::Withdraw { bundle_id, reason } => {
            let store = Store::open(&ws.state_dir)?;
            let actor = resolve_actor(global.actor.as_deref(), "cli:bundle")?;
            let ev = store.withdraw_bundle(WithdrawBundleInput {
                bundle_id: bundle_id.clone(),
                actor,
                reason,
                now,
            })?;
            let detail = store.get_bundle(&bundle_id)?;
            let text = format!(
                "Withdrew pristine bundle {} -> status={}",
                detail.bundle.bundle_id, detail.bundle.status
            );
            Ok((
                text,
                json!({
                    "event_id": ev.id,
                    "bundle_id": detail.bundle.bundle_id,
                    "status": detail.bundle.status,
                    "checkpoint": detail.checkpoint,
                }),
            ))
        }
    }
}

fn compact_bundle_detail_json(detail: &BundleDetailView) -> Result<Value, CliError> {
    let members: Vec<Value> = detail
        .members
        .iter()
        .map(|m| {
            json!({
                "position": m.position,
                "serial_stage": m.serial_stage,
                "task_id": m.task.task_id,
                "title": m.task.title,
                "status": m.task.status,
                "active_claim_id": m.task.active_claim_id,
                "depends_on": m.task.depends_on,
            })
        })
        .collect();
    Ok(json!({
        "compact": true,
        "bundle": detail.bundle,
        "review_policy": detail.review_policy,
        "checkpoint": detail.checkpoint,
        "active_claim": detail.active_claim,
        "execution_order": detail.execution_order,
        "max_serial_stages": detail.max_serial_stages,
        "members": members,
        "verdict_count": detail.verdicts.len(),
        "review_gate": detail.review_gate,
    }))
}

fn render_bundle_packet_markdown(detail: &BundleDetailView) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Coordinator Execution Bundle: {}",
        detail.bundle.bundle_id
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "- **PRD:** `{}`", detail.bundle.prd_id);
    let _ = writeln!(out, "- **Coordinator:** `{}`", detail.bundle.coordinator);
    let _ = writeln!(out, "- **Status:** `{}`", detail.bundle.status);
    let _ = writeln!(
        out,
        "- **Active Bundle Claim:** `{}`",
        detail.bundle.active_claim_id.as_deref().unwrap_or("none")
    );
    let _ = writeln!(
        out,
        "- **Serial Stages:** {} (limit: {})",
        detail.max_serial_stages, detail.review_policy.max_serial_stages
    );
    let _ = writeln!(
        out,
        "- **Review Policy:** >= {} independent reviewers across {:?} (max {} rounds)",
        detail.review_policy.min_independent_reviewers,
        detail.review_policy.required_angles,
        detail.review_policy.max_review_rounds
    );
    if let Some(stage) = detail.checkpoint.delivery_stage {
        let _ = writeln!(out, "- **Delivery Stage:** `{stage}`");
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "## Topological Execution Order");
    let _ = writeln!(out);
    for (idx, tid) in detail.execution_order.iter().enumerate() {
        if let Some(member) = detail.members.iter().find(|m| &m.task.task_id == tid) {
            let _ = writeln!(
                out,
                "{}. **{}** (stage {}, status=`{}`, claim=`{}`): {}",
                idx + 1,
                member.task.task_id,
                member.serial_stage,
                member.task.status,
                member
                    .task
                    .active_claim_id
                    .as_ref()
                    .map_or("none", anvil_core::ClaimId::as_str),
                redact_text(&member.task.title),
            );
            if !member.task.depends_on.is_empty() {
                let deps: Vec<&str> = member.task.depends_on.iter().map(TaskId::as_str).collect();
                let _ = writeln!(out, "   - Depends on: `{}`", deps.join("`, `"));
            }
            if !member.task.conflict_files.is_empty() {
                let _ = writeln!(
                    out,
                    "   - Conflict files: `{}`",
                    member.task.conflict_files.join("`, `")
                );
            }
            if !member
                .task
                .verification_contract
                .required_commands
                .is_empty()
            {
                let _ = writeln!(out, "   - Verification commands:");
                for cmd in &member.task.verification_contract.required_commands {
                    let _ = writeln!(out, "     - `{}`", redact_text(cmd));
                }
            }
        }
    }
    out
}
