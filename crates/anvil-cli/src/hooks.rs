//! Coalesced silent `<10 ms` native hooks (`session-start`, `pre-edit`, `post-edit`,
//! `post-bash`, `heartbeat`, `smoke`, `dispatch`) and opt-in strictly read-only
//! `gate-check` / `stop-gate` (`R017`, `A004`, `T013`).
//!
//! Contract invariants:
//! - Auto-wired hooks (`session-start`, `pre-edit`, `post-edit`, `post-bash`, `heartbeat`)
//!   are strictly non-blocking (always exit `0` on internal errors, never pollute stderr).
//! - Outside an initialized workspace, hooks emit **zero bytes** on stdout and stderr.
//! - Hooks scope workspace resolution and language detection to the active tool target path
//!   rather than a hardcoded root or stale `ANVIL_ROOT`, and never emit `install-skew` warnings.
//! - `gate-check` and `hook stop-gate` open SQLite strictly read-only (`SQLITE_OPEN_READ_ONLY` +
//!   `PRAGMA query_only = ON`) and share `anvil_core::gates` verification matchers with `post-bash`.

use std::collections::BTreeSet;
use std::fs;
use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::time::Instant;

use anvil_actions::claims;
use anvil_core::{
    ActorId, ClaimId, EvidenceCategory, EvidenceGateSubmission, PrdId, ProofId, Timestamp,
    WorktreeKind, is_verification_command, normalize_conflict_path, preview_evidence_gate,
    redact_json_value, redact_text, sha256_hex,
};
use anvil_store::{
    ClaimView, ReadOnlyStore, RecordEvidenceAttemptInput, RecordProgressInput, RenewClaimInput,
    STATE_DB_FILENAME, Store,
};
use clap::{Args, Subcommand};
use serde_json::{Map, Value, json};

use crate::commands::CommandOutput;
use crate::commands::prd::try_load_parsed_prd;
use crate::commands::tasks::build_task_evidence_contract;
use crate::workspace::{
    CliError, GlobalOpts, ResolvedWorkspace, detect_harness_name, detect_session_id,
    detect_worktree_kind, is_initialized_state_dir, normalize_prd_input, resolve_actor,
    resolve_workspace, resolve_workspace_for_target,
};

const MAX_HOOK_STDIN_BYTES: usize = 1024 * 1024;
const MAX_SUMMARY_CHARS: usize = 200;

#[derive(Debug, Args)]
pub struct HookArgs {
    #[command(subcommand)]
    pub action: HookCommand,
}

#[derive(Debug, Subcommand)]
pub enum HookCommand {
    /// Read-only session initialization hook (`detect-state` alias); silent on uninitialized dirs.
    #[command(visible_alias = "detect-state")]
    SessionStart,
    /// Non-blocking pre-edit conflict inspection (`check-claim` alias); silent on uninitialized dirs.
    #[command(visible_alias = "check-claim")]
    PreEdit,
    /// Coalesced single-invocation post-edit hook (file-change progress + lease heartbeat).
    PostEdit,
    /// Coalesced single-invocation post-bash hook (shared-matcher evidence capture + lease heartbeat).
    PostBash,
    /// Strictly opt-in read-only stop hook sharing `gate-check` (exits 0 continue / 2 block).
    StopGate,
    /// Standalone silent progress-gated lease heartbeat.
    Heartbeat,
    /// Fast low-latency hook smoke probe.
    Smoke,
    /// Compatibility dispatcher routing hook event names (`session-start`, `post-edit`, `post-bash`, ...).
    Dispatch {
        /// Hook event name to execute.
        event: String,
    },
}

#[derive(Debug, Args)]
pub struct GateCheckArgs {
    /// Exit-code only (`0` continue / `2` block); print zero bytes to stdout and stderr.
    #[arg(short = 'q', long)]
    pub quiet: bool,
}

#[derive(Debug, Clone)]
struct GateDecision {
    block: bool,
    action: &'static str,
    actor: String,
    task: Option<String>,
    claim: Option<String>,
    passed: bool,
    missing: Vec<String>,
    rejected_gaming_commands: Vec<String>,
    passing_verification_attempts: usize,
    instruction: String,
}

impl GateDecision {
    fn allow(actor: impl Into<String>, instruction: impl Into<String>) -> Self {
        Self {
            block: false,
            action: "continue",
            actor: actor.into(),
            task: None,
            claim: None,
            passed: true,
            missing: Vec::new(),
            rejected_gaming_commands: Vec::new(),
            passing_verification_attempts: 0,
            instruction: redact_text(&instruction.into()),
        }
    }

    fn to_json(&self) -> Value {
        let raw = json!({
            "block": self.block,
            "action": self.action,
            "actor": self.actor,
            "task": self.task,
            "claim": self.claim,
            "evidence_gate": {
                "passed": self.passed,
                "missing": self.missing,
                "rejected_gaming_commands": self.rejected_gaming_commands,
                "passing_verification_attempts": self.passing_verification_attempts,
            },
            "instruction": self.instruction,
        });
        redact_json_value(&raw)
    }
}

/// Dispatch `anvil-rs hook <action>` before `resolve_workspace` so target-path resolution and
/// silent uninitialized short-circuiting run with `<10 ms` latency and zero noise (`R017`).
pub fn handle_hook(args: HookArgs, global: &GlobalOpts, now: Timestamp) -> CommandOutput {
    match args.action {
        HookCommand::Smoke => handle_smoke(global),
        HookCommand::SessionStart => handle_session_start(global),
        HookCommand::PreEdit => handle_pre_edit(global),
        HookCommand::PostEdit => handle_post_edit(global, now),
        HookCommand::PostBash => handle_post_bash(global, now),
        HookCommand::Heartbeat => handle_heartbeat(global, now),
        HookCommand::StopGate => handle_stop_gate(global),
        HookCommand::Dispatch { event } => match event.trim().to_ascii_lowercase().as_str() {
            "session-start" | "detect-state" => handle_session_start(global),
            "pre-edit" | "check-claim" => handle_pre_edit(global),
            "post-edit" | "record-file-change" => handle_post_edit(global, now),
            "post-bash" | "capture-evidence" => handle_post_bash(global, now),
            "heartbeat" => handle_heartbeat(global, now),
            "stop-gate" => handle_stop_gate(global),
            "smoke" => handle_smoke(global),
            _ => CommandOutput::silent(0),
        },
    }
}

/// Top-level strictly read-only `anvil-rs gate-check` (`0` continue, `2` block, `1` invalid input / unsafe or corrupt state).
pub fn handle_gate_check(
    args: GateCheckArgs,
    global: &GlobalOpts,
) -> Result<CommandOutput, CliError> {
    let actor = resolve_actor(global.actor.as_deref(), "agent")?;
    let prd_filter = match global
        .prd
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(normalize_prd_input(raw)?),
        None => None,
    };
    let ws = resolve_workspace(global, None)?;

    let decision = if !is_initialized_state_dir(&ws.state_dir)
        && fs::symlink_metadata(ws.state_dir.join(STATE_DB_FILENAME)).is_err()
        && fs::symlink_metadata(ws.state_dir.join(anvil_store::EVENTS_LOG_FILENAME)).is_err()
    {
        GateDecision::allow(
            actor.as_str(),
            "Directory is not a tracked anvil project; finalization may proceed.",
        )
    } else {
        evaluate_actor_gate_readonly(&ws, &actor, prd_filter.as_ref())?
    };

    let exit_code = if decision.block { 2 } else { 0 };
    if args.quiet {
        return Ok(CommandOutput::silent(exit_code));
    }
    Ok(CommandOutput {
        text: redact_text(&decision.instruction),
        data: decision.to_json(),
        exit_code,
        silent: false,
        raw_stdout: false,
        raw_stderr: None,
    })
}

fn handle_smoke(global: &GlobalOpts) -> CommandOutput {
    let start = Instant::now();
    let workspace = resolve_workspace(global, None).ok();
    let initialized = workspace
        .as_ref()
        .is_some_and(|ws| ws.state_dir.join(STATE_DB_FILENAME).is_file());
    let elapsed_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
    let text = format!("hook:smoke ok ({elapsed_us}us)");
    CommandOutput::ok(
        text,
        json!({
            "hook": "smoke",
            "state_initialized": initialized,
            "state_dir": workspace.as_ref().map(|ws| ws.state_dir.display().to_string()),
            "elapsed_us": elapsed_us,
        }),
    )
}

fn handle_session_start(global: &GlobalOpts) -> CommandOutput {
    let payload = read_bounded_stdin_json();
    let antigravity = is_antigravity_payload(&payload);
    let Some(ws) = resolve_hook_workspace_from_cwd(global, &payload) else {
        return CommandOutput::silent(0);
    };
    if !is_initialized_state_dir(&ws.state_dir) {
        return CommandOutput::silent(0);
    }

    let Ok(ro) = ReadOnlyStore::open(&ws.state_dir) else {
        return CommandOutput::silent(0);
    };
    let Ok(status) = ro.status() else {
        return CommandOutput::silent(0);
    };

    let language = detect_project_language(&ws.checkout_root);
    let worktree_kind = detect_worktree_kind(&ws.checkout_root);
    let harness = detect_hook_harness(antigravity);

    let context_line = format!(
        "[anvil-rs] {} ({}) | schema v{} | lang={} | harness={} | worktree={} | prds={} | tasks={} | active_claims={}",
        status.name,
        status.project_id,
        status.schema_version,
        language,
        harness,
        worktree_kind_label(worktree_kind),
        status.prd_count,
        status.task_count,
        status.active_claim_count,
    );

    let envelope = if antigravity {
        json!({
            "injectSteps": [
                { "systemMessage": { "systemMessage": context_line } }
            ]
        })
    } else {
        json!({
            "hookSpecificOutput": {
                "hookEventName": "SessionStart",
                "additionalContext": context_line,
            }
        })
    };

    match serde_json::to_string(&envelope) {
        Ok(line) => CommandOutput::raw(line, 0),
        Err(_) => CommandOutput::silent(0),
    }
}

fn handle_pre_edit(global: &GlobalOpts) -> CommandOutput {
    let payload = read_bounded_stdin_json();
    let antigravity = is_antigravity_payload(&payload);
    let target_file = extract_file_path(&payload);
    let Some(ws) = resolve_hook_workspace_for_file(global, &payload, target_file.as_deref()) else {
        return CommandOutput::silent(0);
    };
    if !is_initialized_state_dir(&ws.state_dir) {
        return CommandOutput::silent(0);
    }

    // Strictly non-blocking read-only check; never blocks edits (`A004`).
    let _ = ReadOnlyStore::open(&ws.state_dir);
    if antigravity {
        CommandOutput::raw(r#"{"decision":"allow"}"#.to_owned(), 0)
    } else {
        CommandOutput::silent(0)
    }
}

fn handle_post_edit(global: &GlobalOpts, now: Timestamp) -> CommandOutput {
    let payload = read_bounded_stdin_json();
    let antigravity = is_antigravity_payload(&payload);
    let target_file = extract_file_path(&payload);
    let Some(ws) = resolve_hook_workspace_for_file(global, &payload, target_file.as_deref()) else {
        return CommandOutput::silent(0);
    };
    if !is_initialized_state_dir(&ws.state_dir) {
        return CommandOutput::silent(0);
    }

    let _ = run_coalesced_post_edit(
        &ws,
        global,
        &payload,
        target_file.as_deref(),
        antigravity,
        now,
    );

    if antigravity {
        CommandOutput::raw("{}".to_owned(), 0)
    } else {
        CommandOutput::silent(0)
    }
}

fn run_coalesced_post_edit(
    ws: &ResolvedWorkspace,
    global: &GlobalOpts,
    payload: &Map<String, Value>,
    target_file: Option<&str>,
    antigravity: bool,
    now: Timestamp,
) -> Result<(), ()> {
    let raw_file = target_file
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(())?;
    let base_dir =
        extract_tool_or_payload_cwd(global, payload).unwrap_or_else(|| ws.working_dir.clone());
    let rel_path =
        normalize_file_within_checkout(raw_file, &base_dir, &ws.checkout_root).ok_or(())?;

    let actor = resolve_hook_actor(global, payload).ok_or(())?;
    let session_id = extract_effective_session_id(payload);
    let ro = ReadOnlyStore::open(&ws.state_dir).map_err(|_| ())?;
    let claim = select_target_claim(
        &ro,
        &actor,
        global.prd.as_deref(),
        session_id.as_deref(),
        Some(&rel_path),
        None,
    )?;

    let tool = extract_tool_name(payload);
    let lang = detect_project_language(&ws.checkout_root);
    let wt_kind = worktree_kind_label(detect_worktree_kind(&ws.checkout_root));
    let harness = detect_hook_harness(antigravity);
    let raw_summary = format!("hook:post-edit {tool} ({lang}, {harness}, {wt_kind})");
    let summary = truncate_summary(&redact_text(&raw_summary));

    let store = Store::open(&ws.state_dir).map_err(|_| ())?;
    let renew = || renew_hook_claim(&store, ws, &claim, &actor, session_id.as_deref(), now);
    // A validated edit is fresh file progress. Restore an elapsed lease before
    // recording it, and never issue two renewals for the same edit.
    let resuming = now.max(Timestamp::now()) >= claim.lease_expires_at;
    if resuming {
        renew()?;
    }
    store
        .record_live_progress(RecordProgressInput {
            claim_id: claim.claim_id.clone(),
            task_id: claim.task_id.clone(),
            actor: actor.clone(),
            phase: "edit".to_owned(),
            summary,
            files_touched: vec![rel_path],
            expected_generation: Some(claim.generation),
            session_id: claims::effective_session(&claim, session_id.clone()),
            now,
        })
        .map_err(|_| ())?;
    if !resuming {
        renew()?;
    }
    Ok(())
}

fn renew_hook_claim(
    store: &Store,
    ws: &ResolvedWorkspace,
    claim: &ClaimView,
    actor: &ActorId,
    session_id: Option<&str>,
    now: Timestamp,
) -> Result<(), ()> {
    claims::try_renew_from_hook(
        store,
        RenewClaimInput {
            claim_id: claim.claim_id.clone(),
            actor: actor.clone(),
            lease_ttl_secs: i64::try_from(ws.config.default_lease_secs).map_err(|_| ())?,
            expected_generation: Some(claim.generation),
            session_id: session_id.map(str::to_owned),
            now,
        },
    )
    .map_err(|_| ())?;
    Ok(())
}

fn handle_post_bash(global: &GlobalOpts, now: Timestamp) -> CommandOutput {
    let payload = read_bounded_stdin_json();
    let antigravity = is_antigravity_payload(&payload);
    let Some(ws) = resolve_hook_workspace_for_bash(global, &payload) else {
        return CommandOutput::silent(0);
    };
    if !is_initialized_state_dir(&ws.state_dir) {
        return CommandOutput::silent(0);
    }

    let _ = run_coalesced_post_bash(&ws, global, &payload, antigravity, now);

    if antigravity {
        CommandOutput::raw("{}".to_owned(), 0)
    } else {
        CommandOutput::silent(0)
    }
}

fn run_coalesced_post_bash(
    ws: &ResolvedWorkspace,
    global: &GlobalOpts,
    payload: &Map<String, Value>,
    antigravity: bool,
    now: Timestamp,
) -> Result<(), ()> {
    let actor = resolve_hook_actor(global, payload).ok_or(())?;
    let session_id = extract_effective_session_id(payload);
    let command = extract_bash_command(payload);
    let ro = ReadOnlyStore::open(&ws.state_dir).map_err(|_| ())?;
    let claim = select_target_claim(
        &ro,
        &actor,
        global.prd.as_deref(),
        session_id.as_deref(),
        None,
        command.as_deref(),
    )?;

    let capture_cmd = if ws.config.capture_evidence
        && let Some(raw_cmd) = command.as_deref().map(str::trim).filter(|s| !s.is_empty())
        && let Some(exit_code) = extract_bash_exit_code(payload, antigravity)
        && let Ok(task) = ro.get_task(&claim.task_id)
        && is_verification_command(raw_cmd, &task.verification_contract.required_commands)
    {
        Some((raw_cmd.to_owned(), exit_code))
    } else {
        None
    };

    let should_renew = claim.last_progress_seq > claim.last_renewed_progress_seq;
    if capture_cmd.is_none() && !should_renew {
        return Ok(());
    }

    // Open read-write store lazily only when capture or progress-gated renewal is actually needed.
    let store = Store::open(&ws.state_dir).map_err(|_| ())?;

    // Only pre-existing progress qualifies. Capture attempts require a live lease.
    if should_renew {
        let _ = renew_hook_claim(&store, ws, &claim, &actor, session_id.as_deref(), now);
    }
    if let Some((raw_cmd, exit_code)) = capture_cmd {
        let redacted_cmd = redact_text(&raw_cmd);
        let (stdout, stderr, duration_ms) = extract_bash_io(payload, antigravity);
        let stdout_sha256 = sha256_hex(stdout.as_bytes());
        let stderr_sha256 = sha256_hex(stderr.as_bytes());
        let seed = format!(
            "{}:{}:{}:{}:{}:{}",
            claim.task_id,
            claim.claim_id,
            redacted_cmd,
            exit_code,
            duration_ms,
            now.to_rfc3339_z()
        );
        let digest = sha256_hex(seed.as_bytes());
        let suffix = digest.get(..12).unwrap_or("000000000000");
        if let Ok(attempt_id) = ProofId::new(format!("PRF-att-{suffix}")) {
            let working_dir_rel = extract_tool_or_payload_cwd(global, payload)
                .and_then(|d| relative_subdir_within_checkout(&d, &ws.checkout_root));
            let _ = store.record_live_evidence_attempts(vec![RecordEvidenceAttemptInput {
                attempt_id,
                task_id: claim.task_id.clone(),
                claim_id: claim.claim_id.clone(),
                actor: actor.clone(),
                command: redacted_cmd,
                exit_code,
                passed: exit_code == 0,
                duration_ms,
                stdout_sha256,
                stderr_sha256,
                working_dir_rel,
                now,
            }]);
        }
    }
    Ok(())
}

fn handle_heartbeat(global: &GlobalOpts, now: Timestamp) -> CommandOutput {
    let payload = read_bounded_stdin_json();
    let antigravity = is_antigravity_payload(&payload);
    let Some(ws) = resolve_hook_workspace_from_cwd(global, &payload) else {
        return CommandOutput::silent(0);
    };
    if !is_initialized_state_dir(&ws.state_dir) {
        return CommandOutput::silent(0);
    }

    let session_id = extract_effective_session_id(&payload);
    if let Some(actor) = resolve_hook_actor(global, &payload)
        && let Ok(ro) = ReadOnlyStore::open(&ws.state_dir)
        && let Ok(claims) =
            matching_hook_claims(&ro, &actor, global.prd.as_deref(), session_id.as_deref())
        && let Ok(store) = Store::open(&ws.state_dir)
    {
        for claim in claims {
            if claim.last_progress_seq > claim.last_renewed_progress_seq {
                let _ = renew_hook_claim(&store, &ws, &claim, &actor, session_id.as_deref(), now);
            }
        }
    }

    if antigravity {
        CommandOutput::raw("{}".to_owned(), 0)
    } else {
        CommandOutput::silent(0)
    }
}

fn handle_stop_gate(global: &GlobalOpts) -> CommandOutput {
    let payload = read_bounded_stdin_json();
    // Loop guard: never re-block inside a continuation turn already triggered by stop-gate.
    if payload
        .get("stop_hook_active")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return CommandOutput::silent(0);
    }

    let Some(ws) = resolve_hook_workspace_from_cwd(global, &payload) else {
        return CommandOutput::silent(0);
    };
    if !is_initialized_state_dir(&ws.state_dir) {
        return CommandOutput::silent(0);
    }

    let Some(actor) = resolve_hook_actor(global, &payload) else {
        return CommandOutput::silent(0);
    };

    let prd_filter = match global
        .prd
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match normalize_prd_input(raw) {
            Ok(pid) => Some(pid),
            Err(_) => return CommandOutput::silent(0),
        },
        None => None,
    };

    let Ok(decision) = evaluate_actor_gate_readonly(&ws, &actor, prd_filter.as_ref()) else {
        // Default-OPEN on any read failure so stop-gate never bricks a session.
        return CommandOutput::silent(0);
    };

    if !decision.block {
        return CommandOutput::silent(0);
    }

    let reason = redact_text(&decision.instruction);
    let stdout_json = redact_json_value(&json!({
        "decision": "block",
        "reason": reason,
    }));
    let text = serde_json::to_string(&stdout_json).unwrap_or_else(|_| {
        r#"{"decision":"block","reason":"Submit verification evidence before finishing."}"#
            .to_owned()
    });
    CommandOutput {
        text,
        data: stdout_json,
        exit_code: 2,
        silent: false,
        raw_stdout: true,
        raw_stderr: Some(reason),
    }
}

/// Strictly read-only evidence-gate evaluation shared by `gate-check` and `hook stop-gate`.
///
/// Opens SQLite via [`ReadOnlyStore::open`] (`SQLITE_OPEN_READ_ONLY` + `PRAGMA query_only = ON`)
/// and evaluates every active claim held by `actor` through the shared `preview_evidence_gate`
/// and `is_verification_command` matcher.
fn evaluate_actor_gate_readonly(
    ws: &ResolvedWorkspace,
    actor: &ActorId,
    prd_filter: Option<&PrdId>,
) -> Result<GateDecision, CliError> {
    let ro = ReadOnlyStore::open(&ws.state_dir)?;
    let status = ro.status()?;
    let active_claims: Vec<ClaimView> = ro
        .list_active_claims()?
        .into_iter()
        .filter(|c| c.holder == *actor)
        .filter(|c| prd_filter.is_none_or(|pid| &c.prd_id == pid))
        .collect();

    if active_claims.is_empty() {
        return Ok(GateDecision::allow(
            actor.as_str(),
            "No active anvil claims held by this actor; finalization may proceed.",
        ));
    }

    struct IncompleteClaim {
        task_id: String,
        claim_id: String,
        missing: Vec<String>,
        rejected_gaming: Vec<String>,
        passing_attempts: usize,
    }

    let mut incomplete = Vec::new();

    for claim in active_claims {
        let Ok(task) = ro.get_task(&claim.task_id) else {
            continue;
        };
        let parsed_prd = try_load_parsed_prd(ws, &task.prd_id);
        let contract = build_task_evidence_contract(
            &task,
            parsed_prd.as_ref(),
            status.policy.strict_evidence_gate,
        );
        let bundle = ro.get_evidence_bundle(&task.task_id, &claim.claim_id)?;
        let verified_proof = ro.get_latest_verified_proof(&task.task_id, &claim.claim_id)?;
        let attempts = ro.list_evidence_attempts(&task.task_id, Some(&claim.claim_id))?;

        let passing_attempts = attempts
            .iter()
            .filter(|a| {
                a.passed
                    && is_verification_command(
                        &a.command,
                        &task.verification_contract.required_commands,
                    )
            })
            .count();

        let submission = bundle.map(|b| {
            let commands_run: Vec<String> =
                b.command_proofs.iter().map(|c| c.command.clone()).collect();
            let files_changed: Vec<String> = b
                .diff_proofs
                .iter()
                .flat_map(|d| d.files_changed.iter().cloned())
                .collect();
            EvidenceGateSubmission {
                evidence_id: format!("GATE-CHECK-{}", claim.claim_id),
                claim_id: claim.claim_id.clone(),
                submitted_by: actor.clone(),
                category: EvidenceCategory::Completion,
                bundle: b,
                verified_proof,
                commands_run,
                files_changed,
                pr_url: None,
                output_excerpt: None,
                known_limitations: None,
            }
        });

        let report =
            preview_evidence_gate(&contract, submission.as_ref(), None, &ws.checkout_root)?;
        if !report.passed {
            let mut missing_set = BTreeSet::new();
            for item in report
                .blocking_reasons
                .iter()
                .chain(report.completeness.missing.iter())
            {
                missing_set.insert(item.clone());
            }
            incomplete.push(IncompleteClaim {
                task_id: task.task_id.to_string(),
                claim_id: claim.claim_id.to_string(),
                missing: missing_set.into_iter().collect(),
                rejected_gaming: report.completeness.rejected_gaming_commands,
                passing_attempts,
            });
        }
    }

    if incomplete.is_empty() {
        return Ok(GateDecision::allow(
            actor.as_str(),
            "No claimed-but-unverified anvil task; finalization may proceed.",
        ));
    }

    incomplete.sort_by(|a, b| a.task_id.cmp(&b.task_id).then(a.claim_id.cmp(&b.claim_id)));
    let others = incomplete.len().saturating_sub(1);
    let first = &incomplete[0];
    let missing_summary = if first.missing.is_empty() {
        "verification evidence".to_owned()
    } else {
        first.missing.join(", ")
    };
    let extra = if others > 0 {
        format!(" (and {others} other claimed task(s) also need evidence)")
    } else {
        String::new()
    };
    let instruction = redact_text(&format!(
        "Task {} (claim {}) is claimed by {} with incomplete verification evidence (missing: {}){extra}. Run required verification commands, submit evidence, and verify before finishing.",
        first.task_id, first.claim_id, actor, missing_summary
    ));

    Ok(GateDecision {
        block: true,
        action: "revise",
        actor: actor.to_string(),
        task: Some(first.task_id.clone()),
        claim: Some(first.claim_id.clone()),
        passed: false,
        missing: first.missing.clone(),
        rejected_gaming_commands: first.rejected_gaming.clone(),
        passing_verification_attempts: first.passing_attempts,
        instruction,
    })
}

fn matching_hook_claims(
    ro: &ReadOnlyStore,
    actor: &ActorId,
    explicit_prd: Option<&str>,
    session_id: Option<&str>,
) -> Result<Vec<ClaimView>, ()> {
    // Never guess which historical lease to restore. An explicit claim ID
    // binds the hook to one generation, revalidated under the writer lock.
    let explicit = std::env::var("ANVIL_CLAIM_ID")
        .ok()
        .filter(|raw| !raw.trim().is_empty())
        .map(|raw| ClaimId::new(raw.trim()))
        .transpose()
        .map_err(|_| ())?;
    let mut candidates: Vec<ClaimView> = ro
        .list_claims()
        .map_err(|_| ())?
        .into_iter()
        .filter(|claim| match &explicit {
            Some(id) => {
                claim.claim_id == *id
                    && matches!(
                        claim.status,
                        anvil_core::ClaimStatus::Active | anvil_core::ClaimStatus::Expired
                    )
            }
            None => claim.status == anvil_core::ClaimStatus::Active,
        })
        .filter(|c| c.holder == *actor)
        .filter(|c| match (c.session_id.as_deref(), session_id) {
            (Some(claim_sess), Some(hook_sess)) => claim_sess == hook_sess,
            (Some(_), None) => false,
            (None, Some(session)) if explicit.is_none() && c.generation > 1 => {
                matches!(ro.session_was_displaced(c, session), Ok(false))
            }
            (None, _) => true,
        })
        .collect();

    if let Some(raw_prd) = explicit_prd.map(str::trim).filter(|s| !s.is_empty()) {
        let target_prd = normalize_prd_input(raw_prd).map_err(|_| ())?;
        candidates.retain(|c| c.prd_id == target_prd);
    }

    Ok(candidates)
}

fn select_target_claim(
    ro: &ReadOnlyStore,
    actor: &ActorId,
    explicit_prd: Option<&str>,
    session_id: Option<&str>,
    rel_file: Option<&str>,
    bash_cmd: Option<&str>,
) -> Result<ClaimView, ()> {
    let candidates = matching_hook_claims(ro, actor, explicit_prd, session_id)?;
    if candidates.len() == 1 {
        return candidates.into_iter().next().ok_or(());
    }
    if candidates.is_empty() {
        return Err(());
    }

    if let Some(rel) = rel_file {
        let matching: Vec<ClaimView> = candidates
            .iter()
            .filter(|c| c.conflict_files.iter().any(|f| f == rel))
            .cloned()
            .collect();
        if matching.len() == 1 {
            return matching.into_iter().next().ok_or(());
        }
    }

    if let Some(cmd) = bash_cmd.map(str::trim).filter(|s| !s.is_empty()) {
        let matching: Vec<ClaimView> = candidates
            .iter()
            .filter(|c| {
                ro.get_task(&c.task_id)
                    .map(|t| {
                        t.verification_contract
                            .required_commands
                            .iter()
                            .any(|req| req.trim() == cmd)
                    })
                    .unwrap_or(false)
            })
            .cloned()
            .collect();
        if matching.len() == 1 {
            return matching.into_iter().next().ok_or(());
        }
    }

    Err(())
}

fn read_bounded_stdin_json() -> Map<String, Value> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        return Map::new();
    }
    let mut buf = Vec::new();
    let limit = u64::try_from(MAX_HOOK_STDIN_BYTES).unwrap_or(u64::MAX);
    if stdin
        .take(limit.saturating_add(1))
        .read_to_end(&mut buf)
        .is_err()
    {
        return Map::new();
    }
    if buf.is_empty() || buf.len() > MAX_HOOK_STDIN_BYTES {
        return Map::new();
    }
    match serde_json::from_slice::<Value>(&buf) {
        Ok(Value::Object(map)) => map,
        _ => Map::new(),
    }
}

fn is_antigravity_payload(payload: &Map<String, Value>) -> bool {
    payload.contains_key("conversationId")
        || payload.contains_key("toolCall")
        || payload.contains_key("workspacePaths")
}

fn payload_tool_input(payload: &Map<String, Value>) -> Option<&Map<String, Value>> {
    if let Some(Value::Object(map)) = payload.get("tool_input") {
        return Some(map);
    }
    if let Some(Value::Object(tc)) = payload.get("toolCall")
        && let Some(Value::Object(args)) = tc.get("args")
    {
        return Some(args);
    }
    None
}

fn extract_tool_name(payload: &Map<String, Value>) -> String {
    if let Some(name) = payload
        .get("tool_name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return name.to_owned();
    }
    if let Some(name) = payload
        .get("toolCall")
        .and_then(|tc| tc.get("name"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return name.to_owned();
    }
    "edit".to_owned()
}

fn extract_file_path(payload: &Map<String, Value>) -> Option<String> {
    let input = payload_tool_input(payload)?;
    for key in [
        "file_path",
        "path",
        "Path",
        "TargetFile",
        "AbsolutePath",
        "notebook_path",
    ] {
        if let Some(s) = input
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(s.to_owned());
        }
    }
    None
}

fn extract_bash_command(payload: &Map<String, Value>) -> Option<String> {
    let input = payload_tool_input(payload)?;
    for key in ["command", "CommandLine"] {
        if let Some(s) = input
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(s.to_owned());
        }
    }
    None
}

fn extract_tool_cwd(payload: &Map<String, Value>) -> Option<PathBuf> {
    let input = payload_tool_input(payload)?;
    for key in ["cwd", "Cwd", "working_dir"] {
        if let Some(s) = input
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(PathBuf::from(s));
        }
    }
    None
}

fn extract_payload_cwd(payload: &Map<String, Value>) -> Option<PathBuf> {
    if let Some(s) = payload
        .get("cwd")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(PathBuf::from(s));
    }
    if let Some(Value::Array(items)) = payload.get("workspacePaths") {
        for item in items {
            if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                return Some(PathBuf::from(s));
            }
        }
    }
    None
}

fn extract_tool_or_payload_cwd(
    global: &GlobalOpts,
    payload: &Map<String, Value>,
) -> Option<PathBuf> {
    extract_tool_cwd(payload)
        .or_else(|| extract_payload_cwd(payload))
        .or_else(|| global.cwd.clone())
        .or_else(|| std::env::current_dir().ok())
}

fn extract_payload_session_id(payload: &Map<String, Value>) -> Option<String> {
    for key in ["session_id", "conversationId"] {
        if let Some(s) = payload
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(s.to_owned());
        }
    }
    None
}

fn extract_effective_session_id(payload: &Map<String, Value>) -> Option<String> {
    extract_payload_session_id(payload).or_else(detect_session_id)
}

fn extract_bash_exit_code(payload: &Map<String, Value>, antigravity: bool) -> Option<i32> {
    if let Some(v) = payload
        .get("tool_response")
        .and_then(|r| r.get("exit_code"))
        .or_else(|| payload.get("toolResponse").and_then(|r| r.get("exitCode")))
    {
        // Strict integer check: reject JSON floats such as `0.5`!
        return v.as_i64().and_then(|n| i32::try_from(n).ok());
    }
    if antigravity {
        match payload.get("error") {
            None | Some(Value::Null) => return Some(0),
            Some(Value::String(s)) if s.trim().is_empty() => return Some(0),
            Some(Value::String(s)) => {
                return Some(parse_exit_status_from_text(s).unwrap_or(1));
            }
            Some(_) => return Some(1),
        }
    }
    None
}

fn parse_exit_status_from_text(text: &str) -> Option<i32> {
    let lower = text.to_ascii_lowercase();
    let needle = "exit status ";
    let idx = lower.find(needle)?;
    let rest = &lower[idx + needle.len()..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<i32>().ok()
}

fn extract_bash_io(payload: &Map<String, Value>, antigravity: bool) -> (String, String, u64) {
    let resp = payload
        .get("tool_response")
        .or_else(|| payload.get("toolResponse"))
        .and_then(Value::as_object);
    let stdout = resp
        .and_then(|r| r.get("stdout"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let stderr = resp
        .and_then(|r| r.get("stderr"))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| {
            if antigravity {
                payload
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned()
            } else {
                String::new()
            }
        });
    let duration_ms = resp
        .and_then(|r| r.get("duration_ms"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    (stdout, stderr, duration_ms)
}

fn resolve_hook_workspace_from_cwd(
    global: &GlobalOpts,
    payload: &Map<String, Value>,
) -> Option<ResolvedWorkspace> {
    if let Some(dir) = extract_payload_cwd(payload) {
        return resolve_workspace_for_target(global, &dir).ok();
    }
    resolve_workspace(global, None).ok()
}

fn resolve_hook_workspace_for_file(
    global: &GlobalOpts,
    payload: &Map<String, Value>,
    target_file: Option<&str>,
) -> Option<ResolvedWorkspace> {
    if let Some(raw) = target_file.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(raw);
        let full = if p.is_absolute() {
            p
        } else {
            let base = extract_tool_or_payload_cwd(global, payload)?;
            base.join(p)
        };
        let target_dir = full.parent().unwrap_or(full.as_path());
        return resolve_workspace_for_target(global, target_dir).ok();
    }
    resolve_hook_workspace_from_cwd(global, payload)
}

fn resolve_hook_workspace_for_bash(
    global: &GlobalOpts,
    payload: &Map<String, Value>,
) -> Option<ResolvedWorkspace> {
    if let Some(dir) = extract_tool_cwd(payload).or_else(|| extract_payload_cwd(payload)) {
        return resolve_workspace_for_target(global, &dir).ok();
    }
    resolve_workspace(global, None).ok()
}

fn resolve_hook_actor(global: &GlobalOpts, payload: &Map<String, Value>) -> Option<ActorId> {
    if global.actor.is_some()
        || std::env::var_os("ANVIL_ACTOR").is_some_and(|v| !v.is_empty())
        || std::env::var_os("ANVIL_GATE_ACTOR").is_some_and(|v| !v.is_empty())
    {
        return resolve_actor(global.actor.as_deref(), "agent").ok();
    }
    if let Some(sess) = extract_payload_session_id(payload)
        && let Ok(actor) = ActorId::new(sess)
    {
        return Some(actor);
    }
    resolve_actor(None, "agent").ok()
}

fn normalize_file_within_checkout(
    raw_file: &str,
    base_dir: &Path,
    checkout_root: &Path,
) -> Option<String> {
    let raw_path = PathBuf::from(raw_file);
    let abs_path = if raw_path.is_absolute() {
        raw_path
    } else {
        base_dir.join(raw_path)
    };
    let canonical_checkout =
        fs::canonicalize(checkout_root).unwrap_or_else(|_| checkout_root.to_path_buf());
    if let Ok(meta) = fs::symlink_metadata(&abs_path)
        && meta.file_type().is_symlink()
        && !abs_path.exists()
    {
        return None;
    }
    let resolved = if abs_path.exists() {
        fs::canonicalize(&abs_path).ok()?
    } else {
        // Canonicalize nearest existing parent directory and re-attach remaining tail components.
        let mut tail = Vec::new();
        let mut cur = abs_path.as_path();
        while !cur.exists() {
            let name = cur.file_name()?.to_os_string();
            tail.push(name);
            cur = cur.parent()?;
        }
        let mut out = fs::canonicalize(cur).ok()?;
        for comp in tail.into_iter().rev() {
            out.push(comp);
        }
        out
    };
    let rel = resolved.strip_prefix(&canonical_checkout).ok()?;
    let rel_str = rel.to_str()?;
    normalize_conflict_path(rel_str).ok()
}

fn relative_subdir_within_checkout(dir: &Path, checkout_root: &Path) -> Option<String> {
    let canonical_dir = fs::canonicalize(dir).ok()?;
    let canonical_root =
        fs::canonicalize(checkout_root).unwrap_or_else(|_| checkout_root.to_path_buf());
    let rel = canonical_dir.strip_prefix(&canonical_root).ok()?;
    let rel_str = rel.to_str()?;
    if rel_str.is_empty() {
        return None;
    }
    normalize_conflict_path(rel_str).ok()
}

/// Detect the primary language of a target repository checkout root (`R017`).
#[must_use]
pub fn detect_project_language(root: &Path) -> &'static str {
    if root.join("Cargo.toml").is_file() {
        return "Rust";
    }
    if root.join("pyproject.toml").is_file() || root.join("setup.py").is_file() {
        return "Python";
    }
    if root.join("tsconfig.json").is_file() || root.join("package.json").is_file() {
        return "TypeScript";
    }
    if root.join("go.mod").is_file() {
        return "Go";
    }
    "unknown"
}

fn detect_hook_harness(antigravity: bool) -> String {
    if antigravity {
        return "antigravity".to_owned();
    }
    detect_harness_name().unwrap_or_else(|| "unknown".to_owned())
}

const fn worktree_kind_label(kind: WorktreeKind) -> &'static str {
    match kind {
        WorktreeKind::Primary => "primary",
        WorktreeKind::LinkedHarness => "linked_harness",
        WorktreeKind::AnvilManaged => "anvil_managed",
    }
}

fn truncate_summary(s: &str) -> String {
    s.chars().take(MAX_SUMMARY_CHARS).collect()
}
