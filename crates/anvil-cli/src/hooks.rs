//! Honest `<10 ms` native hooks (`session-start`, `pre-edit`, `post-edit`,
//! `heartbeat`, `smoke`) and strictly read-only `stop-gate` (`R004`, `T002`, `R009`, `T006`).
//!
//! Contract invariants:
//! - Hook-based test-result capture is retired; use `anvil-rs submit`.
//! - `pre-edit` checks active claims across relative, absolute, and worktree paths and emits
//!   non-blocking conflict warnings in the agent's documented display format.
//! - `post-edit` renews eligible claims cleanly and always exits `0` permitting the agent to continue.
//! - Unknown payload shapes, missing required fields, or store errors in initialized workspaces
//!   record a targeted notice via `anvil_core::record_notice` (falling back to stderr if the notice
//!   file cannot be written) instead of returning silent `Ok(())`.
//! - Outside an initialized workspace, hooks emit **zero bytes** on stdout and stderr.
//! - `hook stop-gate` opens SQLite strictly read-only (`SQLITE_OPEN_READ_ONLY` +
//!   `PRAGMA query_only = ON`), reminds at most once per claim (tracked in `stop-reminders.json`),
//!   skips claims with a queued or running check, and records a notice on missing/unreadable state.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{IsTerminal, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use anvil_actions::claims;
use anvil_actions::submit::build_task_evidence_contract;
use anvil_core::{
    ActorId, ClaimId, EvidenceCategory, EvidenceGateSubmission, NoticeInput, NoticeKind,
    PendingCheckStatus, PrdId, Timestamp, WorktreeKind, claim_paths_overlap,
    normalize_conflict_path, preview_evidence_gate, record_notice, redact_json_value, redact_text,
};
use anvil_store::{
    ClaimView, ReadOnlyStore, RecordProgressInput, RenewClaimInput, STATE_DB_FILENAME, Store,
    StoreError,
};
use clap::{Args, ValueEnum};
use serde_json::{Map, Value, json};

use crate::commands::CommandOutput;
use crate::workspace::{
    CliError, GlobalOpts, ResolvedWorkspace, detect_harness_name, detect_session_id,
    detect_worktree_kind, is_initialized_state_dir, normalize_prd_input, resolve_actor,
    resolve_hook_workspace, resolve_workspace,
};

const MAX_HOOK_STDIN_BYTES: usize = 1024 * 1024;
const MAX_SUMMARY_CHARS: usize = 200;
const STOP_REMINDERS_FILENAME: &str = "stop-reminders.json";
const STOP_REMINDERS_LOCK_FILENAME: &str = "stop-reminders.lock";
const MAX_STOP_REMINDERS_BYTES: u64 = 256 * 1024;

static REMINDER_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Args)]
pub struct HookArgs {
    #[arg(value_enum)]
    pub action: HookCommand,
}

#[derive(Debug, Clone, ValueEnum)]
pub enum HookCommand {
    /// Read-only session initialization hook; silent on uninitialized dirs.
    SessionStart,
    /// Non-blocking pre-edit conflict check across active claims; silent on uninitialized dirs.
    PreEdit,
    /// Coalesced single-invocation post-edit hook (file-change progress + lease renewal).
    PostEdit,
    /// Strictly read-only stop reminder hook (reminds once per claim; allows on second stop or running check).
    StopGate,
    /// Standalone silent progress-gated lease heartbeat.
    Heartbeat,
    /// Fast low-latency hook smoke probe.
    Smoke,
}

enum HookStdin {
    Empty,
    Valid(Map<String, Value>),
    InvalidJson,
    Oversize,
}

impl HookStdin {
    fn payload_map(&self) -> Option<&Map<String, Value>> {
        match self {
            Self::Valid(map) => Some(map),
            Self::Empty | Self::InvalidJson | Self::Oversize => None,
        }
    }

    fn is_malformed(&self) -> bool {
        matches!(self, Self::InvalidJson | Self::Oversize)
    }
}

/// Dispatch hooks before workspace resolution so uninitialized directories remain silent.
pub fn handle_hook(
    args: HookArgs,
    global: &GlobalOpts,
    now: Timestamp,
) -> Result<CommandOutput, CliError> {
    if matches!(args.action, HookCommand::Smoke) {
        return handle_smoke(global);
    }
    let stdin_state = read_bounded_stdin_json();
    let empty_map = Map::new();
    let payload = stdin_state.payload_map().unwrap_or(&empty_map);
    let antigravity = is_antigravity_payload(payload);
    if anvil_actions::is_closing_process() {
        // T109: Hooks inside a closing-review process must exit cleanly without opening
        // or mutating Anvil state, recording notices, renewing leases, or starting a nested
        // closing review. Allow edits in the isolated review copy so the reviewer can write
        // tests and its findings report unimpeded.
        return Ok(match args.action {
            HookCommand::PreEdit => pre_edit_allow(antigravity, None),
            HookCommand::PostEdit | HookCommand::Heartbeat | HookCommand::SessionStart => {
                hook_ack(antigravity, None)
            }
            HookCommand::StopGate | HookCommand::Smoke => CommandOutput::silent(0),
        });
    }
    let target_file = extract_file_path(payload);
    let target = match args.action {
        HookCommand::PreEdit | HookCommand::PostEdit => {
            hook_file_directory(global, payload, target_file.as_deref())
        }
        _ => extract_payload_cwd(payload),
    };
    let Ok((ws, config_error)) = resolve_hook_workspace(global, target.as_deref()) else {
        return Ok(CommandOutput::silent(0));
    };
    if !is_initialized_state_dir(&ws.state_dir) {
        return Ok(CommandOutput::silent(0));
    }
    if matches!(args.action, HookCommand::StopGate) && is_stop_continuation(payload) {
        // Never re-block a continuation triggered by the gate itself.
        return Ok(hook_ack(antigravity, None));
    }
    if let Some(error) = config_error {
        return Err(error.into());
    }
    match args.action {
        HookCommand::Smoke => handle_smoke(global),
        HookCommand::SessionStart => Ok(handle_session_start(&ws, payload, antigravity)),
        HookCommand::PreEdit => Ok(handle_pre_edit(
            &ws,
            global,
            &stdin_state,
            payload,
            target_file.as_deref(),
            antigravity,
            now,
        )),
        HookCommand::PostEdit => Ok(handle_post_edit(
            &ws,
            global,
            &stdin_state,
            payload,
            target_file.as_deref(),
            antigravity,
            now,
        )),
        HookCommand::Heartbeat => {
            handle_heartbeat(&ws, global, payload, now);
            Ok(hook_ack(antigravity, None))
        }
        HookCommand::StopGate => Ok(handle_stop_gate(
            &ws,
            global,
            &stdin_state,
            payload,
            antigravity,
            now,
        )),
    }
}

fn hook_ack(antigravity: bool, stderr_warning: Option<String>) -> CommandOutput {
    if antigravity {
        CommandOutput {
            text: "{}".to_owned(),
            data: json!({}),
            exit_code: 0,
            silent: false,
            raw_stdout: true,
            raw_stderr: stderr_warning,
        }
    } else if let Some(warn) = stderr_warning {
        CommandOutput {
            text: String::new(),
            data: Value::Null,
            exit_code: 0,
            silent: true,
            raw_stdout: false,
            raw_stderr: Some(warn),
        }
    } else {
        CommandOutput::silent(0)
    }
}

fn pre_edit_allow(antigravity: bool, stderr_warning: Option<String>) -> CommandOutput {
    if antigravity {
        CommandOutput {
            text: r#"{"decision":"allow"}"#.to_owned(),
            data: json!({"decision": "allow"}),
            exit_code: 0,
            silent: false,
            raw_stdout: true,
            raw_stderr: stderr_warning,
        }
    } else if let Some(warn) = stderr_warning {
        CommandOutput {
            text: String::new(),
            data: Value::Null,
            exit_code: 0,
            silent: true,
            raw_stdout: false,
            raw_stderr: Some(warn),
        }
    } else {
        CommandOutput::silent(0)
    }
}

fn record_hook_notice(
    ws: &ResolvedWorkspace,
    hook_name: &str,
    agent: &str,
    audience: Option<&ActorId>,
    code: &str,
    loss: String,
    now: Timestamp,
) -> Option<String> {
    let source = format!("hook:{hook_name}:{agent}");
    let input = NoticeInput {
        kind: NoticeKind::OneTimeEvent,
        code: code.to_owned(),
        loss: loss.clone(),
        next_command: "anvil-rs doctor".to_owned(),
        source: source.clone(),
        audience: audience.map(ToString::to_string),
    };
    match record_notice(&ws.state_dir, input, now) {
        Ok(_saved) => None,
        Err(err) => Some(redact_text(&format!(
            "[anvil-rs] {source} warning ({code}): {loss} (notice write failed: {err})"
        ))),
    }
}

fn handle_smoke(global: &GlobalOpts) -> Result<CommandOutput, CliError> {
    let start = Instant::now();
    let workspace = resolve_workspace(global, None)?;
    let initialized = workspace.state_dir.join(STATE_DB_FILENAME).is_file();
    let elapsed_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
    let text = format!("hook:smoke ok ({elapsed_us}us)");
    Ok(CommandOutput::ok(
        text,
        json!({
            "hook": "smoke",
            "state_initialized": initialized,
            "state_dir": workspace.state_dir.display().to_string(),
            "elapsed_us": elapsed_us,
        }),
    ))
}

fn handle_session_start(
    ws: &ResolvedWorkspace,
    payload: &Map<String, Value>,
    antigravity: bool,
) -> CommandOutput {
    let Ok(ro) = ReadOnlyStore::open(&ws.state_dir) else {
        return CommandOutput::silent(0);
    };
    let Ok(status) = ro.status() else {
        return CommandOutput::silent(0);
    };

    let language = detect_project_language(&ws.checkout_root);
    let worktree_kind = detect_worktree_kind(&ws.checkout_root);
    let harness = detect_hook_harness(payload, antigravity);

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
        Err(_err) => CommandOutput::silent(0),
    }
}

fn handle_pre_edit(
    ws: &ResolvedWorkspace,
    global: &GlobalOpts,
    stdin_state: &HookStdin,
    payload: &Map<String, Value>,
    target_file: Option<&str>,
    antigravity: bool,
    now: Timestamp,
) -> CommandOutput {
    let agent = detect_hook_harness(payload, antigravity);
    let actor = resolve_hook_actor(global, payload);

    if stdin_state.is_malformed() {
        let warn = record_hook_notice(
            ws,
            "pre-edit",
            &agent,
            actor.as_ref(),
            "hook_malformed_payload",
            format!(
                "Skipped pre-edit conflict check for {agent}: malformed or oversize stdin JSON payload."
            ),
            now,
        );
        return pre_edit_allow(antigravity, warn);
    }

    let Some(raw_file) = target_file.map(str::trim).filter(|s| !s.is_empty()) else {
        let warn = record_hook_notice(
            ws,
            "pre-edit",
            &agent,
            actor.as_ref(),
            "hook_missing_file_path",
            format!(
                "Skipped pre-edit conflict check for {agent}: hook payload missing file_path/TargetFile."
            ),
            now,
        );
        return pre_edit_allow(antigravity, warn);
    };

    let base_dir =
        extract_tool_or_payload_cwd(global, payload).unwrap_or_else(|| ws.working_dir.clone());
    let Some(rel_path) =
        normalize_file_within_workspace(raw_file, &base_dir, &ws.checkout_root, &ws.repo_root)
    else {
        // File outside this repository is not a claim conflict.
        return pre_edit_allow(antigravity, None);
    };

    let ro = match ReadOnlyStore::open(&ws.state_dir) {
        Ok(store) => store,
        Err(err) => {
            let warn = record_hook_notice(
                ws,
                "pre-edit",
                &agent,
                actor.as_ref(),
                "hook_store_unavailable",
                format!(
                    "Skipped pre-edit conflict check for {agent}: state store unreadable ({err})."
                ),
                now,
            );
            return pre_edit_allow(antigravity, warn);
        }
    };

    let active_claims = match ro.list_active_claims() {
        Ok(claims) => claims,
        Err(err) => {
            let warn = record_hook_notice(
                ws,
                "pre-edit",
                &agent,
                actor.as_ref(),
                "hook_store_unavailable",
                format!(
                    "Skipped pre-edit conflict check for {agent}: failed to read active claims ({err})."
                ),
                now,
            );
            return pre_edit_allow(antigravity, warn);
        }
    };

    let conflicts: Vec<&ClaimView> = active_claims
        .iter()
        .filter(|claim| {
            let is_other_holder = actor
                .as_ref()
                .is_none_or(|current| claim.holder != *current);
            is_other_holder
                && claim
                    .conflict_files
                    .iter()
                    .any(|claimed_path| claim_paths_overlap(&rel_path, claimed_path))
        })
        .collect();

    if conflicts.is_empty() {
        return pre_edit_allow(antigravity, None);
    }

    let summary_parts: Vec<String> = conflicts
        .iter()
        .take(3)
        .map(|c| format!("{} ({} by {})", c.task_id, c.claim_id, c.holder))
        .collect();
    let extra = if conflicts.len() > 3 {
        format!(" (+{} more)", conflicts.len() - 3)
    } else {
        String::new()
    };
    let warning = redact_text(&format!(
        "[anvil-rs] Conflict warning: `{rel_path}` overlaps active claim {}{extra}. Coordinate or run `anvil-rs status` before editing.",
        summary_parts.join(", ")
    ));

    let envelope = if antigravity {
        json!({
            "decision": "allow",
            "reason": warning,
        })
    } else {
        json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "additionalContext": warning,
            }
        })
    };

    match serde_json::to_string(&envelope) {
        Ok(line) => CommandOutput::raw(line, 0),
        Err(_err) => pre_edit_allow(antigravity, Some(warning)),
    }
}

fn handle_post_edit(
    ws: &ResolvedWorkspace,
    global: &GlobalOpts,
    stdin_state: &HookStdin,
    payload: &Map<String, Value>,
    target_file: Option<&str>,
    antigravity: bool,
    now: Timestamp,
) -> CommandOutput {
    let agent = detect_hook_harness(payload, antigravity);
    let actor = resolve_hook_actor(global, payload);

    if stdin_state.is_malformed() {
        let warn = record_hook_notice(
            ws,
            "post-edit",
            &agent,
            actor.as_ref(),
            "hook_malformed_payload",
            format!(
                "Skipped post-edit lease renewal for {agent}: malformed or oversize stdin JSON payload."
            ),
            now,
        );
        return hook_ack(antigravity, warn);
    }

    let Some(raw_file) = target_file.map(str::trim).filter(|s| !s.is_empty()) else {
        let warn = record_hook_notice(
            ws,
            "post-edit",
            &agent,
            actor.as_ref(),
            "hook_missing_file_path",
            format!(
                "Skipped post-edit lease renewal for {agent}: hook payload missing file_path/TargetFile."
            ),
            now,
        );
        return hook_ack(antigravity, warn);
    };

    let warn = match actor.as_ref() {
        None => None,
        Some(resolved_actor) => match run_coalesced_post_edit(
            ws,
            global,
            payload,
            raw_file,
            &agent,
            resolved_actor,
            now,
        ) {
            Ok(()) | Err(PostEditOutcome::NoMatchingClaim) => None,
            Err(PostEditOutcome::StoreFailure(detail)) => record_hook_notice(
                ws,
                "post-edit",
                &agent,
                Some(resolved_actor),
                "hook_lease_renew_failed",
                format!("Post-edit lease renewal failed for {agent}: {detail}"),
                now,
            ),
        },
    };
    hook_ack(antigravity, warn)
}

enum PostEditOutcome {
    NoMatchingClaim,
    StoreFailure(String),
}

fn run_coalesced_post_edit(
    ws: &ResolvedWorkspace,
    global: &GlobalOpts,
    payload: &Map<String, Value>,
    raw_file: &str,
    harness: &str,
    actor: &ActorId,
    now: Timestamp,
) -> Result<(), PostEditOutcome> {
    let base_dir =
        extract_tool_or_payload_cwd(global, payload).unwrap_or_else(|| ws.working_dir.clone());
    let Some(rel_path) =
        normalize_file_within_workspace(raw_file, &base_dir, &ws.checkout_root, &ws.repo_root)
    else {
        return Err(PostEditOutcome::NoMatchingClaim);
    };

    let session_id = extract_effective_session_id(payload);
    let ro = ReadOnlyStore::open(&ws.state_dir)
        .map_err(|err| PostEditOutcome::StoreFailure(err.to_string()))?;
    let claim = select_target_claim(
        &ro,
        actor,
        global.prd.as_deref(),
        session_id.as_deref(),
        &rel_path,
    )?;

    let tool = extract_tool_name(payload);
    let lang = detect_project_language(&ws.checkout_root);
    let wt_kind = worktree_kind_label(detect_worktree_kind(&ws.checkout_root));
    let raw_summary = format!("hook:post-edit {tool} ({lang}, {harness}, {wt_kind})");
    let summary = truncate_summary(&redact_text(&raw_summary));

    let store =
        Store::open(&ws.state_dir).map_err(|err| PostEditOutcome::StoreFailure(err.to_string()))?;
    let renew = || renew_hook_claim(&store, ws, &claim, actor, session_id.as_deref(), now);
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
        .map_err(classify_store_err)?;
    if !resuming {
        renew()?;
    }
    Ok(())
}

fn classify_store_err(err: StoreError) -> PostEditOutcome {
    match err {
        StoreError::Io(_) | StoreError::Sqlite(_) => PostEditOutcome::StoreFailure(err.to_string()),
        _ => PostEditOutcome::NoMatchingClaim,
    }
}

fn renew_hook_claim(
    store: &Store,
    ws: &ResolvedWorkspace,
    claim: &ClaimView,
    actor: &ActorId,
    session_id: Option<&str>,
    now: Timestamp,
) -> Result<(), PostEditOutcome> {
    let lease_ttl_secs = i64::try_from(ws.config.default_lease_secs)
        .map_err(|err| PostEditOutcome::StoreFailure(err.to_string()))?;
    claims::try_renew_from_hook(
        store,
        RenewClaimInput {
            claim_id: claim.claim_id.clone(),
            actor: actor.clone(),
            lease_ttl_secs,
            expected_generation: Some(claim.generation),
            session_id: session_id.map(str::to_owned),
            now,
        },
    )
    .map_err(|refusal| match refusal.kind {
        anvil_actions::RefusalKind::IoError | anvil_actions::RefusalKind::StoreError => {
            PostEditOutcome::StoreFailure(
                refusal
                    .detail()
                    .map(str::to_owned)
                    .unwrap_or_else(|| "store error".to_owned()),
            )
        }
        _ => PostEditOutcome::NoMatchingClaim,
    })?;
    Ok(())
}

fn handle_heartbeat(
    ws: &ResolvedWorkspace,
    global: &GlobalOpts,
    payload: &Map<String, Value>,
    now: Timestamp,
) {
    let session_id = extract_effective_session_id(payload);
    if let Some(actor) = resolve_hook_actor(global, payload)
        && let Ok(ro) = ReadOnlyStore::open(&ws.state_dir)
        && let Ok(claims) =
            matching_hook_claims(&ro, &actor, global.prd.as_deref(), session_id.as_deref())
        && let Ok(store) = Store::open(&ws.state_dir)
    {
        for claim in claims {
            if claim.last_progress_seq > claim.last_renewed_progress_seq
                && let Err(_outcome) =
                    renew_hook_claim(&store, ws, &claim, &actor, session_id.as_deref(), now)
            {
            }
        }
    }
}

struct IncompleteClaim {
    task_id: String,
    claim_id: String,
    generation: u64,
    missing: Vec<String>,
}

impl IncompleteClaim {
    fn reminder_key(&self) -> String {
        format!("{}:{}", self.claim_id, self.generation)
    }
}

fn is_stop_continuation(payload: &Map<String, Value>) -> bool {
    payload.get("stop_hook_active").and_then(Value::as_bool) == Some(true)
        || payload.get("continuationActive").and_then(Value::as_bool) == Some(true)
}

fn is_non_normal_stop_termination(payload: &Map<String, Value>) -> bool {
    payload
        .get("terminationReason")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_some_and(|reason| reason != "NO_TOOL_CALL")
}

fn load_stop_reminders(state_dir: &Path) -> Result<BTreeMap<String, String>, String> {
    let path = state_dir.join(STOP_REMINDERS_FILENAME);
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(err) => return Err(err.to_string()),
    };
    if !meta.is_file() {
        return Err("non-regular file".to_owned());
    }
    if meta.len() > MAX_STOP_REMINDERS_BYTES {
        return Err("file exceeds size limit".to_owned());
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc_o_nofollow());
    let file = opts.open(&path).map_err(|err| err.to_string())?;
    let mut buf = Vec::new();
    file.take(MAX_STOP_REMINDERS_BYTES.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|err| err.to_string())?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > MAX_STOP_REMINDERS_BYTES {
        return Err("file exceeds size limit".to_owned());
    }
    if buf.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(BTreeMap::new());
    }
    serde_json::from_slice(&buf).map_err(|err| err.to_string())
}

#[cfg(unix)]
const fn libc_o_nofollow() -> i32 {
    // O_NOFOLLOW is 0x20000 on Linux x86_64/aarch64 and 0x100 on macOS/BSD.
    #[cfg(target_os = "macos")]
    {
        0x0100
    }
    #[cfg(not(target_os = "macos"))]
    {
        0x0002_0000
    }
}

fn list_active_claim_keys_readonly(state_dir: &Path) -> Result<BTreeSet<String>, CliError> {
    let ro = ReadOnlyStore::open(state_dir)?;
    let keys = ro
        .list_active_claims()?
        .into_iter()
        .map(|c| format!("{}:{}", c.claim_id, c.generation))
        .collect();
    Ok(keys)
}

fn acquire_stop_reminders_lock(state_dir: &Path) -> Result<fs::File, String> {
    let lock_path = state_dir.join(STOP_REMINDERS_LOCK_FILENAME);
    if let Ok(meta) = fs::symlink_metadata(&lock_path)
        && !meta.is_file()
    {
        return Err("lockfile is not a regular file".to_owned());
    }
    let mut opts = OpenOptions::new();
    opts.create(true).read(true).write(true);
    #[cfg(unix)]
    {
        opts.mode(0o600);
        opts.custom_flags(libc_o_nofollow());
    }
    let file = opts.open(&lock_path).map_err(|err| err.to_string())?;
    if !file.metadata().map_err(|err| err.to_string())?.is_file() {
        return Err("lockfile is not a regular file".to_owned());
    }
    file.lock().map_err(|err| err.to_string())?;
    Ok(file)
}

fn save_stop_reminders(
    state_dir: &Path,
    reminders: &BTreeMap<String, String>,
) -> Result<(), String> {
    let path = state_dir.join(STOP_REMINDERS_FILENAME);
    if let Ok(meta) = fs::symlink_metadata(&path)
        && !meta.is_file()
    {
        return Err("non-regular file".to_owned());
    }
    let payload = serde_json::to_vec(reminders).map_err(|err| err.to_string())?;
    if u64::try_from(payload.len()).unwrap_or(u64::MAX) > MAX_STOP_REMINDERS_BYTES {
        return Err("serialized reminder state exceeds size limit".to_owned());
    }
    let pid = std::process::id();
    let seq = REMINDER_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = state_dir.join(format!(".{STOP_REMINDERS_FILENAME}.{pid}.{seq}.tmp"));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let write_res = opts.open(&tmp_path).and_then(|mut f| {
        f.write_all(&payload)?;
        f.sync_all()
    });
    if let Err(err) = write_res {
        drop(fs::remove_file(&tmp_path));
        return Err(err.to_string());
    }
    #[cfg(unix)]
    if let Ok(meta) = fs::metadata(&tmp_path) {
        let mut perms = meta.permissions();
        perms.set_mode(0o600);
        drop(fs::set_permissions(&tmp_path, perms));
    }
    if let Err(err) = fs::rename(&tmp_path, &path) {
        drop(fs::remove_file(&tmp_path));
        return Err(err.to_string());
    }
    Ok(())
}

fn handle_stop_gate(
    ws: &ResolvedWorkspace,
    global: &GlobalOpts,
    stdin_state: &HookStdin,
    payload: &Map<String, Value>,
    antigravity: bool,
    now: Timestamp,
) -> CommandOutput {
    if antigravity && is_non_normal_stop_termination(payload) {
        return hook_ack(true, None);
    }

    let agent = detect_hook_harness(payload, antigravity);
    let actor = resolve_hook_actor(global, payload);

    if stdin_state.is_malformed() {
        let warn = record_hook_notice(
            ws,
            "stop-gate",
            &agent,
            actor.as_ref(),
            "hook_malformed_payload",
            format!(
                "Skipped stop-gate check for {agent}: malformed or oversize stdin JSON payload."
            ),
            now,
        );
        return hook_ack(antigravity, warn);
    }

    let Some(actor) = actor else {
        return hook_ack(antigravity, None);
    };

    let prd_filter = match global
        .prd
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match normalize_prd_input(raw) {
            Ok(pid) => Some(pid),
            Err(_err) => return hook_ack(antigravity, None),
        },
        None => None,
    };

    // Allow on read failure and record a notice so the stop hook cannot brick a session.
    let incomplete = match evaluate_actor_gate_readonly(ws, &actor, prd_filter.as_ref()) {
        Ok(list) => list,
        Err(err) => {
            let warn = record_hook_notice(
                ws,
                "stop-gate",
                &agent,
                Some(&actor),
                "hook_store_unavailable",
                format!(
                    "Skipped stop-gate check for {agent}: state store missing or unreadable ({err})."
                ),
                now,
            );
            return hook_ack(antigravity, warn);
        }
    };
    if incomplete.is_empty() {
        return hook_ack(antigravity, None);
    }

    // Serialize load/check/prune/save under an exclusive lock so concurrent stop hooks
    // never lose each other's suppression entries or double-remind on the same claim.
    let _lock = match acquire_stop_reminders_lock(&ws.state_dir) {
        Ok(file) => file,
        Err(err) => {
            let warn = record_hook_notice(
                ws,
                "stop-gate",
                &agent,
                Some(&actor),
                "hook_stop_reminder_persist_failed",
                format!(
                    "Skipped stop-gate reminder for {agent}: could not lock reminder state ({err})."
                ),
                now,
            );
            return hook_ack(antigravity, warn);
        }
    };
    let mut reminders = match load_stop_reminders(&ws.state_dir) {
        Ok(map) => map,
        Err(err) => {
            let warn = record_hook_notice(
                ws,
                "stop-gate",
                &agent,
                Some(&actor),
                "hook_stop_reminder_state_unreadable",
                format!(
                    "Skipped stop-gate reminder for {agent}: {STOP_REMINDERS_FILENAME} unreadable ({err})."
                ),
                now,
            );
            return hook_ack(antigravity, warn);
        }
    };
    let unreminded: Vec<&IncompleteClaim> = incomplete
        .iter()
        .filter(|item| !reminders.contains_key(&item.reminder_key()))
        .collect();
    if unreminded.is_empty() {
        return hook_ack(antigravity, None);
    }

    // Refresh active claims inside the reminder lock so a claim created and reminded
    // between the initial evaluation and lock acquisition is never pruned.
    let active_claim_keys = match list_active_claim_keys_readonly(&ws.state_dir) {
        Ok(keys) => keys,
        Err(err) => {
            let warn = record_hook_notice(
                ws,
                "stop-gate",
                &agent,
                Some(&actor),
                "hook_store_unavailable",
                format!(
                    "Skipped stop-gate reminder for {agent}: failed to refresh active claims ({err})."
                ),
                now,
            );
            return hook_ack(antigravity, warn);
        }
    };
    reminders.retain(|key, _| active_claim_keys.contains(key));
    let now_str = now.to_string();
    for item in &unreminded {
        reminders.insert(item.reminder_key(), now_str.clone());
    }
    if let Err(err) = save_stop_reminders(&ws.state_dir, &reminders) {
        let warn = record_hook_notice(
            ws,
            "stop-gate",
            &agent,
            Some(&actor),
            "hook_stop_reminder_persist_failed",
            format!(
                "Skipped stop-gate reminder for {agent}: could not persist reminder state ({err})."
            ),
            now,
        );
        return hook_ack(antigravity, warn);
    }
    drop(_lock);

    let first = unreminded[0];
    let others = unreminded.len().saturating_sub(1);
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
    let reason = redact_text(&format!(
        "Task {} (claim {}) is claimed by {} with incomplete verification evidence (missing: {}){extra}. Next: run `anvil-rs submit {}` (or `anvil-rs release {}` if stopping without work) before finishing.",
        first.task_id, first.claim_id, actor, missing_summary, first.task_id, first.claim_id
    ));

    if antigravity {
        let stdout_json = redact_json_value(&json!({
            "decision": "continue",
            "reason": reason,
        }));
        let text = serde_json::to_string(&stdout_json).unwrap_or_else(|_err| {
            r#"{"decision":"continue","reason":"Submit verification evidence before finishing."}"#
                .to_owned()
        });
        CommandOutput {
            text,
            data: stdout_json,
            exit_code: 0,
            silent: false,
            raw_stdout: true,
            raw_stderr: None,
        }
    } else {
        let stdout_json = redact_json_value(&json!({
            "decision": "block",
            "reason": reason,
        }));
        let text = serde_json::to_string(&stdout_json).unwrap_or_else(|_err| {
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
}

/// Evaluate evidence for all active claims held by this actor without taking a write lock.
fn evaluate_actor_gate_readonly(
    ws: &ResolvedWorkspace,
    actor: &ActorId,
    prd_filter: Option<&PrdId>,
) -> Result<Vec<IncompleteClaim>, CliError> {
    let ro = ReadOnlyStore::open(&ws.state_dir)?;
    let status = ro.status()?;
    let active_claims: Vec<ClaimView> = ro
        .list_active_claims()?
        .into_iter()
        .filter(|c| c.holder == *actor)
        .filter(|c| prd_filter.is_none_or(|pid| &c.prd_id == pid))
        .collect();

    let mut incomplete = Vec::new();

    for claim in active_claims {
        let Ok(task) = ro.get_task(&claim.task_id) else {
            continue;
        };
        // Do not remind when an automatic check for this claim is queued or actively running.
        let check_in_flight = ro
            .list_pending_checks(Some(&task.task_id))?
            .into_iter()
            .any(|pc| {
                matches!(
                    pc.status,
                    PendingCheckStatus::Queued | PendingCheckStatus::Running
                ) && pc
                    .claim_id
                    .as_ref()
                    .is_none_or(|cid| cid == &claim.claim_id)
            });
        if check_in_flight {
            continue;
        }
        let parsed_prd = if task.unplanned {
            None
        } else {
            ro.load_approved_prd(&task.prd_id)
                .ok()
                .map(|approved| approved.parsed)
        };
        let contract = build_task_evidence_contract(
            &task,
            parsed_prd.as_ref(),
            status.policy.strict_evidence_gate,
        );
        let bundle = ro.get_evidence_bundle(&task.task_id, &claim.claim_id)?;
        let verified_proof = ro.get_latest_verified_proof(&task.task_id, &claim.claim_id)?;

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
                generation: claim.generation,
                missing: missing_set.into_iter().collect(),
            });
        }
    }

    incomplete.sort_by(|a, b| a.task_id.cmp(&b.task_id).then(a.claim_id.cmp(&b.claim_id)));
    Ok(incomplete)
}

fn matching_hook_claims(
    ro: &ReadOnlyStore,
    actor: &ActorId,
    explicit_prd: Option<&str>,
    session_id: Option<&str>,
) -> Result<Vec<ClaimView>, PostEditOutcome> {
    // Never guess which historical lease to restore. An explicit claim ID
    // binds the hook to one generation, revalidated under the writer lock.
    let explicit = std::env::var("ANVIL_CLAIM_ID")
        .ok()
        .filter(|raw| !raw.trim().is_empty())
        .map(|raw| ClaimId::new(raw.trim()))
        .transpose()
        .map_err(|_err| PostEditOutcome::NoMatchingClaim)?;
    let mut candidates: Vec<ClaimView> = ro
        .list_claims()
        .map_err(|err| PostEditOutcome::StoreFailure(err.to_string()))?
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
        let target_prd =
            normalize_prd_input(raw_prd).map_err(|_err| PostEditOutcome::NoMatchingClaim)?;
        candidates.retain(|c| c.prd_id == target_prd);
    }

    Ok(candidates)
}

fn select_target_claim(
    ro: &ReadOnlyStore,
    actor: &ActorId,
    explicit_prd: Option<&str>,
    session_id: Option<&str>,
    rel_file: &str,
) -> Result<ClaimView, PostEditOutcome> {
    let candidates = matching_hook_claims(ro, actor, explicit_prd, session_id)?;
    if candidates.len() == 1 {
        return candidates
            .into_iter()
            .next()
            .ok_or(PostEditOutcome::NoMatchingClaim);
    }
    if candidates.is_empty() {
        return Err(PostEditOutcome::NoMatchingClaim);
    }

    let matching: Vec<ClaimView> = candidates
        .iter()
        .filter(|c| {
            c.conflict_files
                .iter()
                .any(|f| claim_paths_overlap(rel_file, f))
        })
        .cloned()
        .collect();
    if matching.len() == 1 {
        return matching
            .into_iter()
            .next()
            .ok_or(PostEditOutcome::NoMatchingClaim);
    }

    Err(PostEditOutcome::NoMatchingClaim)
}

fn read_bounded_stdin_json() -> HookStdin {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        return HookStdin::Empty;
    }
    let mut buf = Vec::new();
    let limit = u64::try_from(MAX_HOOK_STDIN_BYTES).unwrap_or(u64::MAX);
    if stdin
        .take(limit.saturating_add(1))
        .read_to_end(&mut buf)
        .is_err()
    {
        return HookStdin::InvalidJson;
    }
    if buf.is_empty() || buf.iter().all(|b| b.is_ascii_whitespace()) {
        return HookStdin::Empty;
    }
    if buf.len() > MAX_HOOK_STDIN_BYTES {
        return HookStdin::Oversize;
    }
    match serde_json::from_slice::<Value>(&buf) {
        Ok(Value::Object(map)) => HookStdin::Valid(map),
        _ => HookStdin::InvalidJson,
    }
}

fn is_antigravity_payload(payload: &Map<String, Value>) -> bool {
    payload.contains_key("conversationId")
        || payload.contains_key("toolCall")
        || payload.contains_key("workspacePaths")
        || payload.contains_key("continuationActive")
        || payload.contains_key("terminationReason")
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

fn hook_file_directory(
    global: &GlobalOpts,
    payload: &Map<String, Value>,
    target_file: Option<&str>,
) -> Option<PathBuf> {
    if let Some(raw) = target_file.map(str::trim).filter(|s| !s.is_empty()) {
        let p = PathBuf::from(raw);
        let full = if p.is_absolute() {
            p
        } else {
            let base = extract_tool_or_payload_cwd(global, payload)?;
            base.join(p)
        };
        return Some(full.parent().unwrap_or(full.as_path()).to_path_buf());
    }
    extract_payload_cwd(payload)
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

fn normalize_file_within_workspace(
    raw_file: &str,
    base_dir: &Path,
    checkout_root: &Path,
    repo_root: &Path,
) -> Option<String> {
    normalize_file_within_checkout(raw_file, base_dir, checkout_root).or_else(|| {
        if checkout_root == repo_root {
            None
        } else {
            normalize_file_within_checkout(raw_file, base_dir, repo_root)
        }
    })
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
    let canonical_checkout = anvil_core::canonicalize_local_path(checkout_root)
        .unwrap_or_else(|_err| checkout_root.to_path_buf());
    if let Ok(meta) = fs::symlink_metadata(&abs_path)
        && meta.file_type().is_symlink()
        && !abs_path.exists()
    {
        return None;
    }
    let resolved = if abs_path.exists() {
        anvil_core::canonicalize_local_path(&abs_path).ok()?
    } else {
        // Canonicalize nearest existing parent directory and re-attach remaining tail components.
        let mut tail = Vec::new();
        let mut cur = abs_path.as_path();
        while !cur.exists() {
            let name = cur.file_name()?.to_os_string();
            tail.push(name);
            cur = cur.parent()?;
        }
        let mut out = anvil_core::canonicalize_local_path(cur).ok()?;
        for comp in tail.into_iter().rev() {
            out.push(comp);
        }
        out
    };
    let rel = resolved.strip_prefix(&canonical_checkout).ok()?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        match comp {
            std::path::Component::Normal(seg) => parts.push(seg.to_str()?),
            std::path::Component::CurDir => {}
            _ => return None,
        }
    }
    let rel_str = parts.join("/");
    normalize_conflict_path(&rel_str).ok()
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

fn detect_hook_harness(payload: &Map<String, Value>, antigravity: bool) -> String {
    if antigravity {
        return "antigravity".to_owned();
    }
    if let Some(name) = detect_harness_name() {
        return name;
    }
    if payload.contains_key("hook_event_name") || payload.contains_key("tool_input") {
        return "claude-code".to_owned();
    }
    "unknown".to_owned()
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
