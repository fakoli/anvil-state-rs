//! Strictly read-only one-shot health diagnostics (`anvil-rs doctor`, `R017`, `T013`).
//!
//! Probes `state_db` (`SQLITE_OPEN_READ_ONLY`), bounded `config.yaml`, active/stale claims,
//! `events.jsonl` head parity, full in-memory `replay` equivalence, and local `reconciliation`
//! drift without ever mutating `state.db`, `events.jsonl`, or acquiring `state.lock`.
//! Exits `0` when healthy (`worst_severity != "error"`), or `1` when any ERROR finding exists.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use anvil_core::{
    ConfigError, DriftClaimRef, DriftInputs, DriftKind, DriftTaskRef, PrdId, TaskId, Timestamp,
    assess_behavioral_readiness, diagnose_local_drift, redact_json_value, redact_text,
};
use anvil_store::{
    EVENTS_LOG_FILENAME, ReadOnlyStore, SCHEMA_VERSION, STATE_DB_FILENAME, StoreError,
};
use clap::Args;
use serde::Serialize;
use serde_json::{Value, json};

use crate::commands::CommandOutput;
use crate::commands::prd::{read_and_parse_prd_file, resolve_prd_source_file};
use crate::workspace::{
    CliError, GlobalOpts, ResolvedWorkspace, is_initialized_state_dir, normalize_prd_input,
    resolve_workspace_lenient_config, safe_task_filename,
};

#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Additive GO/NO-GO preflight checks (PRD parsing, readiness advisories, key/trust probes).
    #[arg(long)]
    pub preflight: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
enum Severity {
    Ok,
    Info,
    Warning,
    Error,
}

impl Severity {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }
}

#[derive(Debug, Serialize)]
struct DoctorFinding {
    check: &'static str,
    severity: Severity,
    message: String,
    detail: Value,
}

impl DoctorFinding {
    fn new(
        check: &'static str,
        severity: Severity,
        message: impl Into<String>,
        detail: Value,
    ) -> Self {
        Self {
            check,
            severity,
            message: redact_text(&message.into()),
            detail: redact_json_value(&detail),
        }
    }
}

/// Run read-only health diagnosis across state, config, claims, parity, replay, and drift.
pub fn handle_doctor(
    args: DoctorArgs,
    global: &GlobalOpts,
    now: Timestamp,
) -> Result<CommandOutput, CliError> {
    let (ws, config_error) = resolve_workspace_lenient_config(global)?;
    if !is_initialized_state_dir(&ws.state_dir) {
        return Err(CliError::Store(StoreError::NotInitialized(
            ws.state_dir.display().to_string(),
        )));
    }

    let mut findings = Vec::new();
    let db_path = ws.state_dir.join(STATE_DB_FILENAME);
    let events_path = ws.state_dir.join(EVENTS_LOG_FILENAME);

    // 1. Config probe (always runs even if DB has issues).
    match config_error {
        None => findings.push(DoctorFinding::new(
            "config",
            Severity::Ok,
            format!(
                "config valid (lease={}s, max_age={}s, heartbeat={}s, strict_gate={})",
                ws.config.default_lease_secs,
                ws.config.max_claim_age_secs,
                ws.config.default_heartbeat_secs,
                ws.config.evidence_gate.strict_evidence_gate,
            ),
            json!({
                "default_lease_secs": ws.config.default_lease_secs,
                "max_claim_age_secs": ws.config.max_claim_age_secs,
                "default_heartbeat_secs": ws.config.default_heartbeat_secs,
                "lease_warning_secs": ws.config.lease_warning_secs,
                "strict_evidence_gate": ws.config.evidence_gate.strict_evidence_gate,
                "capture_evidence": ws.config.capture_evidence,
            }),
        )),
        Some(cfg_err) => {
            let is_security_violation = matches!(
                cfg_err,
                ConfigError::NotRegularFile { .. }
                    | ConfigError::TrackedConfigForbiddenKeys { .. }
                    | ConfigError::YamlAliasOrAnchorForbidden { .. }
                    | ConfigError::NestingDepthExceeded { .. }
                    | ConfigError::UnsupportedYamlTag { .. }
                    | ConfigError::MergeKeyForbidden { .. }
                    | ConfigError::DuplicateKey { .. }
                    | ConfigError::MultipleDocumentsForbidden
                    | ConfigError::BudgetExceeded { .. }
                    | ConfigError::InputTooLarge { .. }
            );
            let err_msg = redact_text(&cfg_err.to_string());
            findings.push(DoctorFinding::new(
                "config",
                if is_security_violation {
                    Severity::Error
                } else {
                    Severity::Warning
                },
                format!("config.yaml failed to load; defaults used for diagnosis: {err_msg}"),
                json!({
                    "error": err_msg,
                    "security_violation": is_security_violation,
                }),
            ));
        }
    }

    // 2. State DB reachability + schema version strictly read-only (`SQLITE_OPEN_READ_ONLY`).
    let mut ro_opt: Option<ReadOnlyStore> = None;
    match ReadOnlyStore::open(&ws.state_dir) {
        Ok(ro) => {
            let status_detail = match ro.status() {
                Ok(st) => json!({
                    "project_id": st.project_id,
                    "schema_version": st.schema_version,
                    "last_event_seq": st.last_event_seq,
                    "prd_count": st.prd_count,
                    "task_count": st.task_count,
                    "events_exists": fs::symlink_metadata(&events_path)
                        .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file()),
                }),
                Err(err) => json!({ "status_error": redact_text(&err.to_string()) }),
            };
            findings.push(DoctorFinding::new(
                "state_db",
                Severity::Ok,
                format!(
                    "state.db reachable read-only (schema v{SCHEMA_VERSION}) at {}",
                    db_path.display()
                ),
                status_detail,
            ));
            ro_opt = Some(ro);
        }
        Err(err) => {
            let found_schema = match &err {
                StoreError::UnsupportedSchemaVersion { found, .. } => Some(*found),
                _ => None,
            };
            findings.push(DoctorFinding::new(
                "state_db",
                Severity::Error,
                format!("state.db read-only check failed: {err}"),
                json!({
                    "expected_schema_version": SCHEMA_VERSION,
                    "found_schema_version": found_schema,
                    "error": redact_text(&err.to_string()),
                }),
            ));
        }
    }

    if let Some(mut ro) = ro_opt {
        // 3. Active & stale claim probe (strictly read-only: NEVER reaps).
        probe_claims(&ro, now, &mut findings);

        // 4. Head parity probe (`events.jsonl` vs `state.db`).
        match ro.verify_head_parity_readonly() {
            Ok((seq, event_id)) => findings.push(DoctorFinding::new(
                "head_parity",
                Severity::Ok,
                format!("events.jsonl and state.db head match at seq={seq}"),
                json!({
                    "last_event_seq": seq,
                    "last_event_id": event_id,
                }),
            )),
            Err(err) => findings.push(DoctorFinding::new(
                "head_parity",
                Severity::Error,
                format!("event log and SQLite projection head diverged: {err}"),
                json!({ "error": redact_text(&err.to_string()) }),
            )),
        }

        // 5. Replay integrity probe (in-memory SQLite v2 replay vs live read-only canonical snapshot).
        match ro.verify_replay_equivalence_readonly() {
            Ok(report) if report.matches => findings.push(DoctorFinding::new(
                "replay",
                Severity::Ok,
                format!(
                    "replay equivalence verified ({} event(s), state_sha256={})",
                    report.events_replayed, report.live_state_sha256
                ),
                serde_json::to_value(report)?,
            )),
            Ok(report) => findings.push(DoctorFinding::new(
                "replay",
                Severity::Error,
                format!(
                    "replay canonical snapshot mismatch (live={} vs replayed={})",
                    report.live_state_sha256, report.replayed_state_sha256
                ),
                serde_json::to_value(report)?,
            )),
            Err(err) => findings.push(DoctorFinding::new(
                "replay",
                Severity::Error,
                format!("replay verification failed: {err}"),
                json!({ "error": redact_text(&err.to_string()) }),
            )),
        }

        // 6. Local reconciliation drift summary (read-only).
        probe_reconciliation(&mut ro, &ws, now, &mut findings);

        // 7. Additive `--preflight` probes.
        if args.preflight {
            probe_preflight(&ro, &ws, global.prd.as_deref(), &mut findings);
        }
    } else {
        for skipped in ["claims", "head_parity", "replay", "reconciliation"] {
            findings.push(DoctorFinding::new(
                skipped,
                Severity::Info,
                format!("skipped '{skipped}' probe because state.db could not be opened read-only"),
                json!({ "skipped": true }),
            ));
        }
        if args.preflight {
            findings.push(DoctorFinding::new(
                "prd_parse",
                Severity::Info,
                "skipped preflight PRD probe because state.db could not be opened read-only",
                json!({ "skipped": true }),
            ));
        }
    }

    let worst = findings
        .iter()
        .map(|f| f.severity)
        .max()
        .unwrap_or(Severity::Ok);
    let healthy = worst != Severity::Error;

    let mut data = json!({
        "healthy": healthy,
        "worst_severity": worst.as_str(),
        "state_dir": ws.state_dir.display().to_string(),
        "checkout_root": ws.checkout_root.display().to_string(),
        "schema_version": SCHEMA_VERSION,
        "findings": findings,
    });
    if args.preflight
        && let Some(obj) = data.as_object_mut()
    {
        obj.insert("preflight".to_owned(), Value::Bool(true));
        obj.insert("go".to_owned(), Value::Bool(healthy));
    }

    let mut lines = Vec::new();
    for f in &findings {
        lines.push(format!(
            "[{}] {}: {}",
            f.severity.as_str().to_uppercase(),
            f.check,
            f.message
        ));
    }
    if args.preflight {
        lines.push(if healthy {
            "PREFLIGHT: GO".to_owned()
        } else {
            "PREFLIGHT: NO-GO — fix the ERROR finding(s) above.".to_owned()
        });
    } else {
        lines.push(format!(
            "Doctor summary: healthy={healthy} worst_severity={}",
            worst.as_str()
        ));
    }

    Ok(CommandOutput {
        text: lines.join("\n"),
        data,
        exit_code: if healthy { 0 } else { 1 },
        silent: false,
        raw_stdout: false,
        raw_stderr: None,
    })
}

fn probe_claims(ro: &ReadOnlyStore, now: Timestamp, findings: &mut Vec<DoctorFinding>) {
    match ro.list_active_claims() {
        Ok(active) => {
            let stale: Vec<Value> = active
                .iter()
                .filter(|c| now >= c.lease_expires_at || now >= c.max_expires_at)
                .map(|c| {
                    json!({
                        "claim_id": c.claim_id,
                        "task_id": c.task_id,
                        "holder": c.holder,
                        "lease_expires_at": c.lease_expires_at,
                        "max_expires_at": c.max_expires_at,
                    })
                })
                .collect();
            if stale.is_empty() {
                findings.push(DoctorFinding::new(
                    "claims",
                    Severity::Ok,
                    format!("{} active claim(s), 0 stale/expired", active.len()),
                    json!({
                        "active_count": active.len(),
                        "stale_count": 0,
                    }),
                ));
            } else {
                findings.push(DoctorFinding::new(
                    "claims",
                    Severity::Error,
                    format!(
                        "{} stale/expired active claim(s) detected out of {} active (run `anvil-rs reap`)",
                        stale.len(),
                        active.len()
                    ),
                    json!({
                        "active_count": active.len(),
                        "stale_count": stale.len(),
                        "stale_claims": stale,
                    }),
                ));
            }
        }
        Err(err) => findings.push(DoctorFinding::new(
            "claims",
            Severity::Error,
            format!("failed to read active claims: {err}"),
            json!({ "error": redact_text(&err.to_string()) }),
        )),
    }
}

fn probe_reconciliation(
    ro: &mut ReadOnlyStore,
    ws: &ResolvedWorkspace,
    now: Timestamp,
    findings: &mut Vec<DoctorFinding>,
) {
    let snap = match ro.canonical_snapshot() {
        Ok(s) => s,
        Err(err) => {
            findings.push(DoctorFinding::new(
                "reconciliation",
                Severity::Error,
                format!("failed to snapshot state for drift probe: {err}"),
                json!({ "error": redact_text(&err.to_string()) }),
            ));
            return;
        }
    };

    let tasks: Vec<DriftTaskRef> = snap
        .document
        .tasks
        .iter()
        .map(|t| DriftTaskRef {
            id: t.task_id.clone(),
            status: t.status,
            likely_files: t.conflict_files.clone(),
        })
        .collect();
    let claims: Vec<DriftClaimRef> = snap
        .document
        .claims
        .iter()
        .map(|c| DriftClaimRef {
            claim_id: c.claim_id.clone(),
            task_id: c.task_id.clone(),
            status: c.status,
            lease_expires_at: c.lease_expires_at,
            branch: None,
            worktree_path: None,
        })
        .collect();

    let mut packet_task_ids = Vec::new();
    let packets_dir = ws.state_dir.join("packets");
    if let Ok(entries) = fs::read_dir(&packets_dir) {
        for entry in entries.flatten() {
            if !entry.file_type().is_ok_and(|ft| ft.is_file()) {
                continue;
            }
            if let Some(stem) = entry
                .path()
                .file_stem()
                .and_then(|s| s.to_str())
                .map(ToOwned::to_owned)
            {
                if let Ok(tid) = TaskId::new(&stem) {
                    packet_task_ids.push(tid);
                } else if let Some(existing) =
                    tasks.iter().find(|t| safe_task_filename(&t.id) == stem)
                {
                    packet_task_ids.push(existing.id.clone());
                } else if let Some((prefix, bare)) = stem.rsplit_once('-')
                    && let Ok(qualified) = TaskId::qualify(prefix, bare)
                {
                    packet_task_ids.push(qualified);
                }
            }
        }
    }

    let mut existing_files = BTreeSet::new();
    for task in &tasks {
        for rel in &task.likely_files {
            if ws.checkout_root.join(rel).exists() {
                existing_files.insert(rel.clone());
            }
        }
    }

    let report = diagnose_local_drift(&DriftInputs {
        as_of: now,
        tasks,
        claims,
        agent_branches: Vec::new(),
        git_worktrees: Vec::new(),
        packet_task_ids,
        existing_files,
    });

    let non_stale = report
        .discrepancies
        .iter()
        .filter(|d| d.kind != DriftKind::StaleClaim)
        .count();
    let severity = if non_stale > 0 {
        Severity::Warning
    } else {
        Severity::Ok
    };
    findings.push(DoctorFinding::new(
        "reconciliation",
        severity,
        format!(
            "local drift summary: {} total discrepancy(ies) ({} non-stale)",
            report.summary.total, non_stale
        ),
        json!({
            "total": report.summary.total,
            "non_stale": non_stale,
            "summary": report.summary,
        }),
    ));
}

fn probe_preflight(
    ro: &ReadOnlyStore,
    ws: &ResolvedWorkspace,
    explicit_prd: Option<&str>,
    findings: &mut Vec<DoctorFinding>,
) {
    let target_prd = resolve_preflight_prd_id(ro, explicit_prd);
    match target_prd {
        Ok(prd_id) => match resolve_prd_source_file(ws, &prd_id, None) {
            Ok(source_path) => match read_and_parse_prd_file(&source_path) {
                Ok((_raw, parsed)) => {
                    let readiness = assess_behavioral_readiness(&parsed);
                    findings.push(DoctorFinding::new(
                        "prd_parse",
                        Severity::Ok,
                        format!(
                            "PRD {prd_id} parsed cleanly ({} reqs, {} tasks, {} advisory readiness finding(s))",
                            parsed.requirements.len(),
                            parsed.tasks.len(),
                            readiness.findings.len(),
                        ),
                        json!({
                            "prd_id": prd_id,
                            "source_path": source_path.display().to_string(),
                            "requirement_count": parsed.requirements.len(),
                            "task_count": parsed.tasks.len(),
                            "advisory_readiness_findings": readiness.findings.len(),
                        }),
                    ));
                }
                Err(err) => findings.push(DoctorFinding::new(
                    "prd_parse",
                    Severity::Error,
                    format!("PRD {prd_id} parse failed: {err}"),
                    err.to_error_json(),
                )),
            },
            Err(err) => findings.push(DoctorFinding::new(
                "prd_parse",
                Severity::Info,
                format!("no managed/checkout PRD markdown source found for {prd_id}: {err}"),
                json!({ "prd_id": prd_id }),
            )),
        },
        Err(msg) => findings.push(DoctorFinding::new(
            "prd_parse",
            Severity::Info,
            msg,
            json!({ "skipped": true }),
        )),
    }

    let keys_dir = ws
        .config
        .keys_dir
        .clone()
        .unwrap_or_else(|| ws.state_dir.join("keys"));
    let trust_path = ws
        .config
        .trust_list_path
        .clone()
        .unwrap_or_else(|| ws.state_dir.join("trusted_reviewers.txt"));
    let has_key = Path::new(&keys_dir).join("ed25519.pem").is_file();
    let has_trust = trust_path.is_file();
    findings.push(DoctorFinding::new(
        "keys_and_trust",
        Severity::Info,
        format!("signing key present={has_key}, trust list present={has_trust}"),
        json!({
            "keys_dir": keys_dir.display().to_string(),
            "signing_key_present": has_key,
            "trust_list_path": trust_path.display().to_string(),
            "trust_list_present": has_trust,
        }),
    ));
}

fn resolve_preflight_prd_id(
    ro: &ReadOnlyStore,
    explicit_prd: Option<&str>,
) -> Result<PrdId, String> {
    if let Some(raw) = explicit_prd.map(str::trim).filter(|s| !s.is_empty()) {
        return normalize_prd_input(raw).map_err(|e| e.to_string());
    }
    let prds = ro.list_prds().map_err(|e| e.to_string())?;
    if prds.len() == 1 {
        return Ok(prds[0].prd_id.clone());
    }
    if let Some(def) = prds.iter().find(|p| p.prd_id.as_str() == "PRD-default") {
        return Ok(def.prd_id.clone());
    }
    if prds.is_empty() {
        return PrdId::new("PRD-default").map_err(|e| e.to_string());
    }
    Err(format!(
        "multiple PRDs present; pass --prd <id> to check a specific PRD ({})",
        prds.iter()
            .map(|p| p.prd_id.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    ))
}
