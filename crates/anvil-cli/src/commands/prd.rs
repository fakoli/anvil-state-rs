//! PRD management, offline parsing & readiness assessment, planning, deterministic
//! six-dimension scoring, task review promotion, and pull-boundary `next` offer selection.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use anvil_core::{
    ActiveClaimRef, ApprovalAuthority, ClaimStatus, DependencyEdit, DependencyGraph,
    GovernorConfig, MAX_PRD_BYTES, MAX_TITLE_BYTES, OfferCandidate, OfferRequest, ParsedPrd,
    PrdDecisionError, PrdId, PrdParseError, PrdStatus, ReadinessProfile, ReadinessProfileError,
    ReviewTierThresholds, RiskCeiling, ScoringInput, TaskId, TaskPriority, TaskStatus, TaskType,
    Timestamp, TransitionError, VerificationContract, apply_prd_decision_resolution,
    assess_behavioral_readiness_with_profile, contains_secret_literal, derive_review_tier,
    diagnose_next_offer, extract_prd_decisions_from_parsed, parse_prd, redact_text, score_task,
    sha256_hex, within_risk_ceiling,
};
use anvil_store::{
    CreateTaskInput, ParsedPrdSyncMetadata, PrdSyncOutcome, Store, StoreError, TaskView,
    TransitionTaskInput,
};
use clap::builder::{PossibleValue, StringValueParser, TypedValueParser};
use clap::{Args, Subcommand};
use serde_json::{Value, json};

use crate::workspace::{
    CliError, GlobalOpts, ResolvedWorkspace, is_default_prd, normalize_prd_input, prd_slug,
    read_bounded_utf8_with_limit, resolve_actor, resolve_target_prd, resolve_task_id,
    validate_symlink_safe_out_dir, write_symlink_safe_file,
};

/// Keep invalid profiles in the CLI's typed error envelope, including under --json.
/// Both help and describe still discover the choices from the live clap parser.
#[derive(Clone)]
struct ProfileParser;

impl TypedValueParser for ProfileParser {
    type Value = Result<ReadinessProfile, ReadinessProfileError>;

    fn parse_ref(
        &self,
        cmd: &clap::Command,
        arg: Option<&clap::Arg>,
        value: &std::ffi::OsStr,
    ) -> Result<Self::Value, clap::Error> {
        StringValueParser::new()
            .parse_ref(cmd, arg, value)
            .map(|value| value.parse())
    }

    fn possible_values(&self) -> Option<Box<dyn Iterator<Item = PossibleValue> + '_>> {
        Some(Box::new(
            ["lean", "standard", "rich"]
                .into_iter()
                .map(PossibleValue::new),
        ))
    }
}

#[derive(Debug, Args)]
pub struct PrdArgs {
    #[command(subcommand)]
    pub action: PrdAction,
}

#[derive(Debug, Subcommand)]
pub enum PrdAction {
    /// Generate a Markdown PRD draft offline, without a workspace.
    Template {
        /// Amount of guidance to include in the draft.
        #[arg(long, default_value = "standard", value_parser = ProfileParser)]
        profile: Result<ReadinessProfile, ReadinessProfileError>,
        /// Plain-text project title.
        #[arg(long, default_value = "TODO: Project name")]
        title: String,
        /// Save Markdown to a file instead of printing it.
        #[arg(long)]
        output: Option<PathBuf>,
        /// Replace an existing regular file. Symlinks are always refused.
        #[arg(long, requires = "output")]
        force: bool,
    },
    /// Run deterministic offline advisory behavioural readiness checks on a PRD file.
    Assess {
        /// PRD ID (used to resolve managed PRD path when --file is omitted).
        #[arg(long)]
        id: Option<String>,
        /// Optional explicit PRD Markdown file path.
        #[arg(long)]
        file: Option<PathBuf>,
        /// Advisory checks to run, independent of the PRD ID.
        #[arg(long, default_value = "standard", value_parser = ProfileParser)]
        profile: Result<ReadinessProfile, ReadinessProfileError>,
    },
    #[command(flatten)]
    Managed(PrdCommand),
}

#[derive(Debug, Subcommand)]
pub enum PrdCommand {
    /// Register a new PRD in `draft` status.
    Create {
        /// PRD ID (defaults to `--prd` or `PRD-default`).
        #[arg(long)]
        id: Option<String>,
        /// PRD title.
        #[arg(long)]
        title: String,
        /// Optional pre-computed SHA-256 hex digest.
        #[arg(long)]
        content_sha256: Option<String>,
    },
    /// Parse a CommonMark PRD file offline and atomically sync it into managed `<state_dir>/prds/`.
    Parse {
        /// PRD ID (defaults to `--prd` or `PRD-default`).
        #[arg(long)]
        id: Option<String>,
        /// Path to Markdown PRD source file (defaults to managed PRD path or `<repo_root>/prd.md`).
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// Scan a PRD for open inline `[NEEDS DECISION]` markers and `## Open Questions` items.
    FindDecisions {
        /// PRD ID (defaults to `--prd`, single PRD, or `PRD-default`).
        #[arg(long)]
        id: Option<String>,
        /// Optional explicit PRD Markdown file path (defaults to managed PRD path).
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// Resolve an open PRD decision (`OQ###` or `ND-###`), update `## Decisions`, and sync revision lineage.
    ResolveDecision {
        /// Decision ID reported by `prd find-decisions` (for example, `OQ001` or `ND-001`).
        decision_id: String,
        /// Resolution text recorded in `## Decisions` (and rewritten inline for `ND-###` markers).
        #[arg(long, short = 'r')]
        resolution: String,
        /// PRD ID (defaults to `--prd`, single PRD, or `PRD-default`).
        #[arg(long)]
        id: Option<String>,
        /// Optional explicit PRD Markdown file path (updated atomically alongside managed store).
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// Show detailed 4-tuple revision lineage and managed source path for a PRD.
    Show {
        /// PRD ID (defaults to `--prd`, single PRD, or `PRD-default`).
        #[arg(long)]
        id: Option<String>,
    },
    /// List all PRDs with their status, revision, and canonical managed file paths.
    List,
    /// Transition a PRD (`draft -> reviewed`, or `reviewed -> approved` with `--approve`).
    Review {
        /// PRD ID (defaults to `--prd`, single PRD, or `PRD-default`).
        #[arg(long)]
        id: Option<String>,
        /// Explicitly approve a reviewed PRD (`reviewed -> approved`, human confirmation).
        #[arg(long)]
        approve: bool,
        /// Optional review note.
        #[arg(long)]
        note: Option<String>,
    },
    /// Explicitly bulk-approve multiple reviewed PRDs with human confirmation (`R016`, `A005`).
    ApproveBulk {
        /// Comma-separated list of PRD IDs to approve.
        #[arg(long, value_delimiter = ',')]
        prds: Vec<String>,
        /// Target all PRDs currently in `reviewed` status when `--prds` is omitted.
        #[arg(long)]
        all_reviewed: bool,
        /// Required explicit human confirmation flag; omitting runs read-only preview and fails closed.
        #[arg(long)]
        confirm: bool,
        /// Optional audit note attached to each PRD approval event.
        #[arg(long)]
        note: Option<String>,
    },
    /// Transition one or more PRDs to `superseded`.
    Supersede {
        /// PRD IDs to mark superseded (falls back to `--prd` if omitted).
        #[arg(long = "id", value_delimiter = ',')]
        ids: Vec<String>,
        /// Required rationale note explaining supersession.
        #[arg(long)]
        note: Option<String>,
    },
}

#[derive(Debug, Args)]
pub struct PlanArgs {
    /// Optional explicit PRD Markdown file path (defaults to managed PRD path).
    #[arg(long)]
    pub file: Option<PathBuf>,

    /// Always qualify created task IDs with `<prd-slug>:T###` even for `PRD-default`.
    #[arg(long)]
    pub qualify: bool,
}

#[derive(Debug, Args)]
pub struct ScoreArgs {
    /// Optional single task ID to score (scores all tasks in scope if omitted).
    pub task_id: Option<String>,

    /// Optional risk ceiling for `blast_radius` (`1..=5`).
    #[arg(long)]
    pub max_blast: Option<u8>,

    /// Optional risk ceiling for `review_risk` (`1..=5`).
    #[arg(long)]
    pub max_review_risk: Option<u8>,
}

#[derive(Debug, Args)]
pub struct ReviewArgs {
    #[command(subcommand)]
    pub action: ReviewCommand,
}

#[derive(Debug, Subcommand)]
pub enum ReviewCommand {
    /// Review drafted tasks (`drafted -> reviewed`, and `reviewed -> ready` when `--ready` is passed).
    Tasks {
        /// Specific task IDs to review (targets all drafted/reviewed tasks in PRD scope if empty).
        task_ids: Vec<String>,
        /// Also promote `reviewed -> ready` (enforces approved owning PRD & readiness gate).
        #[arg(long)]
        ready: bool,
    },
    /// Review a single task (`drafted -> reviewed`, or `--ready` for `reviewed -> ready`).
    Task {
        /// Target task ID.
        task_id: String,
        /// Also promote `reviewed -> ready`.
        #[arg(long)]
        ready: bool,
    },
}

#[derive(Debug, Args)]
pub struct NextArgs {
    /// Optional risk ceiling on confirmed `blast_radius` (`1..=5`).
    #[arg(long)]
    pub max_blast: Option<u8>,

    /// Optional risk ceiling on confirmed `review_risk` (`1..=5`).
    #[arg(long)]
    pub max_review_risk: Option<u8>,

    /// Enable the accept-rate pull-boundary governor with default settings.
    #[arg(long)]
    pub enable_governor: bool,
}

/// Best-effort loader for a PRD's managed Markdown file (used by `score`, `packet`, `evidence-preflight`).
pub fn try_load_parsed_prd(ws: &ResolvedWorkspace, prd_id: &PrdId) -> Option<ParsedPrd> {
    let path = ws.managed_prd_path(prd_id);
    let raw = read_bounded_utf8_with_limit(&path, MAX_PRD_BYTES).ok()?;
    parse_prd(&raw).ok()
}

pub(crate) fn resolve_prd_source_file(
    ws: &ResolvedWorkspace,
    prd_id: &PrdId,
    explicit: Option<&Path>,
) -> Result<PathBuf, CliError> {
    if let Some(p) = explicit {
        return Ok(if p.is_absolute() {
            p.to_path_buf()
        } else {
            ws.working_dir.join(p)
        });
    }
    let managed = ws.managed_prd_path(prd_id);
    if managed.is_file() {
        return Ok(managed);
    }
    let checkout_prd = ws.checkout_root.join("prd.md");
    if checkout_prd.is_file() {
        return Ok(checkout_prd);
    }
    let repo_prd = ws.repo_root.join("prd.md");
    if repo_prd.is_file() {
        return Ok(repo_prd);
    }
    Err(CliError::NotFound(format!(
        "PRD source file not found at {} or {}; pass --file <path>",
        managed.display(),
        repo_prd.display()
    )))
}

fn prd_parse_error_to_cli(err: PrdParseError) -> CliError {
    let count = err.diagnostics.len();
    let summary = err
        .diagnostics
        .first()
        .map_or_else(|| err.to_string(), |d| d.message.clone());
    let diagnostics = serde_json::to_value(&err.diagnostics).unwrap_or(Value::Null);
    CliError::PrdParseFailed {
        count,
        summary,
        diagnostics,
    }
}

fn map_decision_error(err: PrdDecisionError) -> CliError {
    match err {
        PrdDecisionError::UnsafeControlChar { .. } | PrdDecisionError::InvalidInput(_) => {
            CliError::InvalidInput(err.to_string())
        }
        PrdDecisionError::SecretLiteralForbidden { .. } => {
            CliError::SecretLiteralForbidden(err.to_string())
        }
        PrdDecisionError::DecisionNotFound { .. } => CliError::NotFound(err.to_string()),
        PrdDecisionError::ParseFailed(parse_err) => prd_parse_error_to_cli(parse_err),
    }
}

fn validate_symlink_safe_write_target(path: &Path, allow_replace: bool) -> Result<(), CliError> {
    let parent = path.parent().ok_or_else(|| {
        CliError::InvalidInput(format!("invalid PRD output path: {}", path.display()))
    })?;
    let pmeta = fs::symlink_metadata(parent)?;
    if pmeta.file_type().is_symlink() || !pmeta.is_dir() {
        return Err(CliError::InvalidInput(format!(
            "refusing to write PRD through symlink or non-directory parent at {}",
            parent.display()
        )));
    }
    match fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_file() => Err(CliError::InvalidInput(format!(
            "refusing to overwrite symlink or non-regular file at {}",
            path.display()
        ))),
        Ok(_) if !allow_replace => Err(CliError::InvalidInput(format!(
            "{} already exists. Use --force to replace it.",
            path.display()
        ))),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

fn resolve_scoped_prd_source_file(
    ws: &ResolvedWorkspace,
    prd_id: &PrdId,
    explicit: Option<&Path>,
) -> Result<PathBuf, CliError> {
    if let Some(p) = explicit {
        return Ok(if p.is_absolute() {
            p.to_path_buf()
        } else {
            ws.working_dir.join(p)
        });
    }
    if let Ok(dir_meta) = fs::symlink_metadata(&ws.managed_prds_dir)
        && (dir_meta.file_type().is_symlink() || !dir_meta.is_dir())
    {
        return Err(CliError::InvalidInput(format!(
            "refusing to read managed PRD through symlink or non-directory path: {}",
            ws.managed_prds_dir.display()
        )));
    }
    let managed = ws.managed_prd_path(prd_id);
    if fs::symlink_metadata(&managed).is_ok() {
        return Ok(managed);
    }
    if is_default_prd(prd_id) {
        let checkout_prd = ws.checkout_root.join("prd.md");
        if fs::symlink_metadata(&checkout_prd).is_ok() {
            return Ok(checkout_prd);
        }
        let repo_prd = ws.repo_root.join("prd.md");
        if fs::symlink_metadata(&repo_prd).is_ok() {
            return Ok(repo_prd);
        }
    }
    Err(CliError::NotFound(format!(
        "PRD source file not found for {prd_id} at {}; run `anvil-rs prd parse` or pass --file <path>",
        managed.display()
    )))
}

/// Read and parse a PRD Markdown file once (`MAX_PRD_BYTES`, `O_NOFOLLOW | O_NONBLOCK`) so
/// callers can both inspect the parsed AST and persist the exact same bytes without TOCTOU drift.
pub(crate) fn read_and_parse_prd_file(path: &Path) -> Result<(String, ParsedPrd), CliError> {
    let raw = read_bounded_utf8_with_limit(path, MAX_PRD_BYTES)?;
    let parsed = parse_prd(&raw).map_err(prd_parse_error_to_cli)?;
    Ok((raw, parsed))
}

const ESSENTIALS: &str = "
## Summary

TODO: Who needs this change and why?

## Goals

- TODO: What observable outcome would demonstrate success?

## Requirements

- R001: TODO: Which behavior must the product support?
";

// Standalone non-goal paragraphs become mandatory packet controls. Keep the prompt in a comment.
const STANDARD_SECTIONS: &str = "
## Non-Goals

<!-- TODO: List exclusions as bullets. -->

## Acceptance Criteria

- TODO: What result should be observable under each condition?

## Risks

TODO: List risks and mitigations as bullets.
";

const RICH_SECTIONS: &str = "
## Problem Statement

TODO: What is going wrong today and why act now?

## Target Users & Journeys

TODO: Who encounters the problem, and what steps do they take?

## Success Metrics & KPIs

TODO: Which metric, target value and measurement window will show success?

## Architecture & Technical Constraints

TODO: Which design constraints, security controls and migration rules apply?

## Edge Cases & Failure Modes

TODO: What can go wrong and how should the product respond?

## Rollout, Observability & Rollback

TODO: How will rollout proceed, what will you monitor and when will you trigger rollback?
";

pub(super) fn handle_template(
    profile: ReadinessProfile,
    title: &str,
    output: Option<&Path>,
    force: bool,
) -> Result<(String, Value), CliError> {
    if title.trim().is_empty()
        || title.len() > MAX_TITLE_BYTES
        || title.chars().any(char::is_control)
        || title.contains(['<', '>', '[', ']'])
        || contains_secret_literal(title)
    {
        return Err(CliError::InvalidInput(format!(
            "expected a plain-text project title of 1 to {MAX_TITLE_BYTES} bytes without links, controls or credentials"
        )));
    }
    let mut markdown = format!("# Project: {title}\n{ESSENTIALS}");
    if profile != ReadinessProfile::Lean {
        markdown.push_str(STANDARD_SECTIONS);
    }
    if profile == ReadinessProfile::Rich {
        markdown.push_str(RICH_SECTIONS);
    }
    let parsed = parse_prd(&markdown).map_err(prd_parse_error_to_cli)?;
    if parsed.title != title {
        return Err(CliError::InvalidInput(
            "title must round-trip as a single Markdown heading".to_owned(),
        ));
    }
    let text = if let Some(path) = output {
        write_template(path, &markdown, force)?;
        format!("Wrote {profile} PRD template to {}", path.display())
    } else {
        // The normal CLI renderer supplies the final newline.
        markdown.trim_end_matches('\n').to_owned()
    };
    Ok((
        text,
        json!({
            "profile": profile, "title": title, "markdown": markdown,
            "output": output.map(|path| path.display().to_string()),
        }),
    ))
}

fn write_template(path: &Path, markdown: &str, force: bool) -> Result<(), CliError> {
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::OpenOptionsExt;

    let path = std::path::absolute(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| CliError::InvalidInput("expected an output file".to_owned()))?;
    validate_symlink_safe_out_dir(parent, parent)?;
    validate_symlink_safe_write_target(&path, force)?;
    if force {
        return write_symlink_safe_file(&path, markdown);
    }

    // Publish only a complete file. A hard link in the same directory cannot replace
    // a competing writer's destination, even if it appeared after validation.
    let staged = parent.join(format!(".anvil-prd-{}.tmp", std::process::id()));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    let mut file = options.open(&staged)?;
    let result = (|| {
        file.write_all(markdown.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::hard_link(&staged, &path)
    })();
    let cleanup = fs::remove_file(staged);
    result?;
    cleanup?;
    Ok(())
}

pub(super) fn handle_assess(
    id: Option<String>,
    file: Option<PathBuf>,
    profile: ReadinessProfile,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
) -> Result<(String, Value), CliError> {
    let store = Store::open(&ws.state_dir)?;
    let requested = id.as_deref().or(global.prd.as_deref());
    let mut prd_id = match requested {
        Some(raw) => normalize_prd_input(raw)?,
        None => match resolve_target_prd(&store, None) {
            Ok(existing) => existing,
            Err(CliError::NotFound(_) | CliError::AmbiguousPrd { .. }) => {
                PrdId::new("PRD-default")?
            }
            Err(err) => return Err(err),
        },
    };
    let source_path = match resolve_scoped_prd_source_file(ws, &prd_id, file.as_deref()) {
        // A checkout draft can still be assessed when the only registered PRD
        // has lost its source. Never label the draft as that named PRD.
        Err(CliError::NotFound(_)) if requested.is_none() && !is_default_prd(&prd_id) => {
            prd_id = PrdId::new("PRD-default")?;
            resolve_scoped_prd_source_file(ws, &prd_id, None)?
        }
        result => result?,
    };
    let (_, parsed) = read_and_parse_prd_file(&source_path)?;
    let report = assess_behavioral_readiness_with_profile(&parsed, profile);
    let mut lines = vec![format!(
        "PRD readiness assessment for {prd_id}: {} finding(s) (advisory, {profile})",
        report.findings.len()
    )];
    for finding in &report.findings {
        lines.push(format!(
            "  [{}] {}: {} {}",
            finding.id, finding.location, finding.message, finding.challenge_question
        ));
    }
    Ok((
        lines.join("\n"),
        json!({
            "prd_id": prd_id,
            "source_sha256": parsed.source_sha256,
            "source_path": source_path.display().to_string(),
            "advisory_only": true,
            "report": report,
        }),
    ))
}

pub fn handle_prd(
    action: PrdCommand,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    let store = Store::open(&ws.state_dir)?;
    match action {
        PrdCommand::Create {
            id,
            title,
            content_sha256,
        } => {
            let prd_id = match id.as_deref().or(global.prd.as_deref()) {
                Some(raw) => normalize_prd_input(raw)?,
                None => PrdId::new("PRD-default")?,
            };
            let actor = resolve_actor(global.actor.as_deref(), "cli:prd")?;
            let digest = content_sha256.unwrap_or_else(|| sha256_hex(title.as_bytes()));
            let ev = store.create_prd(prd_id.clone(), &title, digest, actor, now)?;
            let managed_path = ws.managed_prd_path(&prd_id);
            Ok((
                format!("Created PRD {prd_id}: {title}"),
                json!({
                    "event_id": ev.id,
                    "prd_id": prd_id,
                    "title": title,
                    "status": PrdStatus::Draft,
                    "managed_prd_path": managed_path.display().to_string(),
                }),
            ))
        }
        PrdCommand::Parse { id, file } => {
            let prd_id = match id.as_deref().or(global.prd.as_deref()) {
                Some(raw) => normalize_prd_input(raw)?,
                None => PrdId::new("PRD-default")?,
            };
            let actor = resolve_actor(global.actor.as_deref(), "cli:prd")?;
            let source_path = resolve_prd_source_file(ws, &prd_id, file.as_deref())?;
            let (raw_text, parsed) = read_and_parse_prd_file(&source_path)?;
            let metadata = ParsedPrdSyncMetadata::from_parsed_prd(&parsed);
            let outcome =
                store.sync_prd_bytes(prd_id.clone(), raw_text.as_bytes(), metadata, actor, now)?;

            // Best-effort clean-slate `serve-catalog.json` v2 auto-enrollment (`R004`, `T004.2`):
            // skips system temp paths and `ANVIL_WEB_AUTO_ENROLL=0`, never overwrites `config`/`web_ui`,
            // and never fails `prd parse`.
            if let Ok(status) = store.status() {
                let _ = anvil_mcp::serve_catalog::auto_enroll_prd_workspace(
                    &ws.repo_root,
                    &ws.checkout_root,
                    &ws.state_dir,
                    &status.project_id,
                    &status.name,
                    now,
                    &|key| std::env::var(key).ok(),
                );
            }

            let (outcome_label, event_id, managed_path, prd_view) = match &outcome {
                PrdSyncOutcome::Created {
                    event,
                    managed_path,
                    prd,
                } => ("created", Some(event.id.clone()), managed_path, prd),
                PrdSyncOutcome::Revised {
                    event,
                    managed_path,
                    prd,
                    ..
                } => ("revised", Some(event.id.clone()), managed_path, prd),
                PrdSyncOutcome::Unchanged { managed_path, prd } => {
                    ("unchanged", None, managed_path, prd)
                }
            };

            let text = format!(
                "PRD {prd_id} {outcome_label} (rev {}, {} reqs, {} tasks) -> {}",
                prd_view.revision,
                parsed.requirements.len(),
                parsed.tasks.len(),
                managed_path.display()
            );
            Ok((
                text,
                json!({
                    "outcome": outcome_label,
                    "event_id": event_id,
                    "prd_id": prd_id,
                    "title": prd_view.title,
                    "status": prd_view.status,
                    "revision": prd_view.revision,
                    "source_sha256": prd_view.content_sha256,
                    "material_sha256": prd_view.material_sha256,
                    "managed_prd_path": managed_path.display().to_string(),
                    "requirement_count": parsed.requirements.len(),
                    "task_count": parsed.tasks.len(),
                }),
            ))
        }
        PrdCommand::FindDecisions { id, file } => {
            let prd_id = match id.as_deref().or(global.prd.as_deref()) {
                Some(raw) => normalize_prd_input(raw)?,
                None => match resolve_target_prd(&store, None) {
                    Ok(existing) => existing,
                    Err(CliError::NotFound(_)) if file.is_some() => PrdId::new("PRD-default")?,
                    Err(other) => return Err(other),
                },
            };
            let source_path = resolve_scoped_prd_source_file(ws, &prd_id, file.as_deref())?;
            let (raw_text, parsed) = read_and_parse_prd_file(&source_path)?;
            let report = extract_prd_decisions_from_parsed(prd_id.as_str(), &raw_text, &parsed);
            let count = report.decisions.len();
            let text = if count == 0 {
                format!("PRD {prd_id}: 0 open decision(s)")
            } else {
                let mut lines = Vec::with_capacity(count + 1);
                let nd_count = report
                    .counts_by_kind
                    .get("needs_decision")
                    .copied()
                    .unwrap_or(0);
                let oq_count = report
                    .counts_by_kind
                    .get("open_question")
                    .copied()
                    .unwrap_or(0);
                lines.push(format!(
                    "PRD {prd_id}: {count} open decision(s) ({nd_count} needs_decision, {oq_count} open_question)"
                ));
                for item in &report.decisions {
                    lines.push(format!(
                        "  [{}] ({}) {}: {}",
                        item.id, item.kind, item.location, item.text
                    ));
                }
                lines.join("\n")
            };
            Ok((
                text,
                json!({
                    "prd_id": prd_id,
                    "source_path": source_path.display().to_string(),
                    "count": count,
                    "decision_count": count,
                    "counts_by_kind": report.counts_by_kind,
                    "decisions": report.decisions,
                }),
            ))
        }
        PrdCommand::ResolveDecision {
            decision_id,
            resolution,
            id,
            file,
        } => {
            let prd_id = match id.as_deref().or(global.prd.as_deref()) {
                Some(raw) => normalize_prd_input(raw)?,
                None => match resolve_target_prd(&store, None) {
                    Ok(existing) => existing,
                    Err(CliError::NotFound(_)) if file.is_some() => PrdId::new("PRD-default")?,
                    Err(other) => return Err(other),
                },
            };
            if let Ok(existing) = store.get_prd(&prd_id)
                && matches!(existing.status, PrdStatus::Superseded | PrdStatus::Archived)
            {
                return Err(CliError::Store(StoreError::Transition(
                    TransitionError::InvalidPrdTransition {
                        from: existing.status.to_string(),
                        to: PrdStatus::Draft.to_string(),
                    },
                )));
            }
            let actor = resolve_actor(global.actor.as_deref(), "cli:prd")?;
            let source_path = resolve_scoped_prd_source_file(ws, &prd_id, file.as_deref())?;
            let raw_text = read_bounded_utf8_with_limit(&source_path, MAX_PRD_BYTES)?;
            let resolved = apply_prd_decision_resolution(
                prd_id.as_str(),
                &raw_text,
                &decision_id,
                &resolution,
            )
            .map_err(map_decision_error)?;
            let updated_parsed =
                parse_prd(&resolved.updated_markdown).map_err(prd_parse_error_to_cli)?;
            let expected_managed_path = ws.managed_prd_path(&prd_id);
            let same_as_expected_managed = source_path == expected_managed_path
                || (fs::canonicalize(&source_path).ok().is_some()
                    && fs::canonicalize(&source_path).ok()
                        == fs::canonicalize(&expected_managed_path).ok());
            if !same_as_expected_managed {
                // Fail closed on symlinked parent/target BEFORE mutating SQLite or events.jsonl.
                validate_symlink_safe_write_target(&source_path, true)?;
            }
            let metadata = ParsedPrdSyncMetadata::from_parsed_prd(&updated_parsed);
            let outcome = store.sync_prd_bytes(
                prd_id.clone(),
                resolved.updated_markdown.as_bytes(),
                metadata,
                actor,
                now,
            )?;

            let (outcome_label, event_id, managed_path, prd_view) = match &outcome {
                PrdSyncOutcome::Created {
                    event,
                    managed_path,
                    prd,
                } => ("created", Some(event.id.clone()), managed_path, prd),
                PrdSyncOutcome::Revised {
                    event,
                    managed_path,
                    prd,
                    ..
                } => ("revised", Some(event.id.clone()), managed_path, prd),
                PrdSyncOutcome::Unchanged { managed_path, prd } => {
                    ("unchanged", None, managed_path, prd)
                }
            };

            if !same_as_expected_managed && source_path != *managed_path {
                write_symlink_safe_file(&source_path, &resolved.updated_markdown)?;
            }

            let remaining = extract_prd_decisions_from_parsed(
                prd_id.as_str(),
                &resolved.updated_markdown,
                &updated_parsed,
            );
            let text = format!(
                "Resolved {} on {prd_id} ({outcome_label}, rev {}, {} remaining) -> {}",
                resolved.decision_id,
                prd_view.revision,
                remaining.decisions.len(),
                managed_path.display()
            );
            Ok((
                text,
                json!({
                    "prd_id": prd_id,
                    "decision_id": resolved.decision_id,
                    "decision_kind": resolved.decision_kind,
                    "prd_ref": resolved.prd_ref,
                    "resolution": resolution.trim(),
                    "section": resolved.section,
                    "before": resolved.before,
                    "after": resolved.after,
                    "outcome": outcome_label,
                    "event_id": event_id,
                    "status": prd_view.status,
                    "revision": prd_view.revision,
                    "source_sha256": prd_view.content_sha256,
                    "material_sha256": prd_view.material_sha256,
                    "source_path": source_path.display().to_string(),
                    "managed_prd_path": managed_path.display().to_string(),
                    "remaining_decision_count": remaining.decisions.len(),
                }),
            ))
        }
        PrdCommand::Show { id } => {
            let prd_id = resolve_target_prd(&store, id.as_deref().or(global.prd.as_deref()))?;
            let mut lineage = store.get_prd_lineage(&prd_id)?;
            let managed_path = ws.managed_prd_path(&prd_id);
            let approval_current = lineage.is_approval_current();
            let context = if fs::symlink_metadata(&ws.managed_prds_dir)
                .is_ok_and(|meta| meta.is_dir())
                && fs::symlink_metadata(&managed_path).is_ok_and(|meta| meta.is_file())
            {
                read_bounded_utf8_with_limit(&managed_path, MAX_PRD_BYTES)
                    .ok()
                    .and_then(|source| lineage.current_rich_context(&sha256_hex(source.as_bytes())))
                    .filter(|context| {
                        // A Markdown entity may hide a sensitive key from the raw
                        // text scrubber. Its definition can be in a different block.
                        context
                            .sections
                            .iter()
                            .flat_map(|section| &section.blocks)
                            .all(|block| {
                                !contains_secret_literal(&block.markdown)
                                    && !block
                                        .asset_references
                                        .iter()
                                        .any(|target| contains_secret_literal(target))
                            })
                    })
                    .cloned()
            } else {
                None
            };
            // The revision history retains its original metadata. Expose rich content only
            // once, from the verified current revision, even if an older file reappears.
            for row in &mut lineage.revisions {
                row.rich_context = Default::default();
            }
            let mut text = format!(
                "{} [{}] rev {} ({}) | managed={}",
                lineage.prd_id,
                lineage.status,
                lineage.current.revision,
                lineage.title,
                managed_path.display()
            );
            if let Some(context) = &context {
                for section in &context.sections {
                    text.push_str(&format!("\n\n## {}\n", section.heading));
                    for block in &section.blocks {
                        text.push_str(&block.markdown);
                    }
                }
            } else if !lineage.revisions.is_empty() {
                text.push_str("\nRich context unavailable: managed source is missing, unreadable, out of date or requires redaction.");
            }
            Ok((
                text,
                json!({
                    "prd_id": lineage.prd_id,
                    "revision": lineage.current.revision,
                    "source_sha256": lineage.current.source_sha256,
                    "rich_context": context,
                    "managed_prd_path": managed_path.display().to_string(),
                    "is_approval_current": approval_current,
                    "lineage": lineage,
                }),
            ))
        }
        PrdCommand::List => {
            let prds = store.list_prds()?;
            let items: Vec<Value> = prds
                .iter()
                .map(|p| {
                    let managed = ws.managed_prd_path(&p.prd_id);
                    if global.full {
                        let mut v = serde_json::to_value(p).unwrap_or(Value::Null);
                        if let Some(obj) = v.as_object_mut() {
                            obj.insert(
                                "managed_prd_path".to_owned(),
                                Value::String(managed.display().to_string()),
                            );
                        }
                        v
                    } else {
                        json!({
                            "prd_id": p.prd_id,
                            "title": p.title,
                            "status": p.status,
                            "revision": p.revision,
                            "approved_revision": p.approved_revision,
                            "managed_prd_path": managed.display().to_string(),
                        })
                    }
                })
                .collect();
            let text = format!("{} PRD(s)", prds.len());
            Ok((
                text,
                json!({
                    "compact": !global.full,
                    "managed_prds_dir": ws.managed_prds_dir.display().to_string(),
                    "prds": items,
                }),
            ))
        }
        PrdCommand::Review { id, approve, note } => {
            let prd_id = resolve_target_prd(&store, id.as_deref().or(global.prd.as_deref()))?;
            let actor = resolve_actor(global.actor.as_deref(), "cli:prd")?;
            let (target, authority) = if approve {
                (
                    PrdStatus::Approved,
                    Some(ApprovalAuthority::human_confirmed(actor.clone())),
                )
            } else {
                (PrdStatus::Reviewed, None)
            };
            let ev = store.transition_prd(&prd_id, target, note, authority.as_ref(), actor, now)?;
            let managed_path = ws.managed_prd_path(&prd_id);
            Ok((
                format!("PRD {prd_id} -> {target}"),
                json!({
                    "event_id": ev.id,
                    "prd_id": prd_id,
                    "status": target,
                    "managed_prd_path": managed_path.display().to_string(),
                }),
            ))
        }
        PrdCommand::ApproveBulk {
            prds,
            all_reviewed,
            confirm,
            note,
        } => {
            let actor = resolve_actor(global.actor.as_deref(), "human:approver")?;
            let targets: Vec<PrdId> = if !prds.is_empty() {
                let mut seen = BTreeSet::new();
                let mut out = Vec::with_capacity(prds.len());
                for raw in prds {
                    let pid = normalize_prd_input(&raw)?;
                    if seen.insert(pid.clone()) {
                        out.push(pid);
                    }
                }
                out
            } else if all_reviewed {
                store
                    .list_prds()?
                    .into_iter()
                    .filter(|p| p.status == PrdStatus::Reviewed)
                    .map(|p| p.prd_id)
                    .collect()
            } else {
                return Err(CliError::InvalidInput(
                    "specify --prds <ID1,ID2,...> or --all-reviewed".to_owned(),
                ));
            };

            if targets.is_empty() {
                return Err(CliError::NotFound(
                    "no eligible PRDs found for bulk approval".to_owned(),
                ));
            }

            if !confirm {
                let mut preview = Vec::with_capacity(targets.len());
                for pid in &targets {
                    let view = store.get_prd(pid)?;
                    preview.push(json!({
                        "prd_id": view.prd_id,
                        "current_status": view.status,
                        "eligible": view.status == PrdStatus::Reviewed,
                    }));
                }
                return Err(CliError::ConfirmationRequired(format!(
                    "explicit human --confirm is required to bulk-approve {} PRD(s); preview: {}",
                    targets.len(),
                    serde_json::to_string(&preview).unwrap_or_default()
                )));
            }

            let authority = ApprovalAuthority::human_confirmed(actor.clone());
            let mut approved = Vec::new();
            let mut failed = Vec::new();
            for pid in targets {
                match store.transition_prd(
                    &pid,
                    PrdStatus::Approved,
                    note.clone(),
                    Some(&authority),
                    actor.clone(),
                    now,
                ) {
                    Ok(ev) => approved.push(json!({
                        "prd_id": pid,
                        "event_id": ev.id,
                        "status": PrdStatus::Approved,
                    })),
                    Err(err) => failed.push(json!({
                        "prd_id": pid,
                        "error": redact_text(&err.to_string()),
                    })),
                }
            }

            if !failed.is_empty() {
                return Err(CliError::BatchPartialFailure {
                    message: format!(
                        "bulk PRD approval completed with {} approved and {} failed",
                        approved.len(),
                        failed.len()
                    ),
                    details: json!({
                        "approved": approved,
                        "failed": failed,
                    }),
                });
            }

            let text = format!("Bulk-approved {} PRD(s)", approved.len());
            Ok((
                text,
                json!({
                    "approved": approved,
                    "failed": failed,
                }),
            ))
        }
        PrdCommand::Supersede { ids, note } => {
            let actor = resolve_actor(global.actor.as_deref(), "cli:prd")?;
            let targets: Vec<PrdId> = if !ids.is_empty() {
                ids.iter()
                    .map(|raw| normalize_prd_input(raw))
                    .collect::<Result<Vec<_>, _>>()?
            } else {
                vec![resolve_target_prd(&store, global.prd.as_deref())?]
            };
            let mut superseded = Vec::new();
            let mut failed = Vec::new();
            for pid in targets {
                match store.transition_prd(
                    &pid,
                    PrdStatus::Superseded,
                    note.clone(),
                    None,
                    actor.clone(),
                    now,
                ) {
                    Ok(ev) => superseded.push(json!({
                        "prd_id": pid,
                        "event_id": ev.id,
                        "status": PrdStatus::Superseded,
                    })),
                    Err(err) => failed.push(json!({
                        "prd_id": pid,
                        "error": redact_text(&err.to_string()),
                    })),
                }
            }
            if !failed.is_empty() {
                return Err(CliError::BatchPartialFailure {
                    message: format!(
                        "prd supersede completed with {} superseded and {} failed",
                        superseded.len(),
                        failed.len()
                    ),
                    details: json!({ "superseded": superseded, "failed": failed }),
                });
            }
            let text = format!("Superseded {} PRD(s)", superseded.len());
            Ok((
                text,
                json!({
                    "superseded": superseded,
                    "failed": failed,
                }),
            ))
        }
    }
}

pub fn handle_plan(
    args: PlanArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    let store = Store::open(&ws.state_dir)?;
    let prd_id = resolve_target_prd(&store, global.prd.as_deref())?;
    let actor = resolve_actor(global.actor.as_deref(), "cli:plan")?;
    let source_path = resolve_prd_source_file(ws, &prd_id, args.file.as_deref())?;
    let (_, parsed) = read_and_parse_prd_file(&source_path)?;

    let qualify_ids = args.qualify || !is_default_prd(&prd_id);
    let slug = prd_slug(&prd_id);
    let map_id = |bare: &TaskId| -> Result<TaskId, CliError> {
        if qualify_ids && bare.prd_prefix().is_none() {
            Ok(TaskId::qualify(slug, bare.as_str())?)
        } else {
            Ok(bare.clone())
        }
    };

    // Validate the parsed task dependency graph is acyclic before mutating the store.
    let mut graph = DependencyGraph::default();
    let mut edits = Vec::new();
    for pt in &parsed.tasks {
        let qid = map_id(&pt.id)?;
        graph.edges.entry(qid.clone()).or_default();
        for dep in &pt.dependencies {
            let qdep = map_id(dep)?;
            edits.push(DependencyEdit::Add {
                task_id: qid.clone(),
                depends_on: qdep,
            });
        }
    }
    let _validated_graph = anvil_core::apply_dependency_edits(&graph, &edits)?;

    let existing_ids: BTreeSet<TaskId> =
        store.list_tasks()?.into_iter().map(|t| t.task_id).collect();

    let mut inputs = Vec::new();
    let mut created = Vec::new();
    let mut existing = Vec::new();

    for pt in &parsed.tasks {
        let task_id = map_id(&pt.id)?;
        if existing_ids.contains(&task_id) {
            existing.push(task_id.to_string());
            continue;
        }
        let deps: Vec<TaskId> = pt
            .dependencies
            .iter()
            .map(&map_id)
            .collect::<Result<Vec<_>, _>>()?;

        let conflict_files: Vec<String> = pt
            .likely_files
            .iter()
            .filter_map(|p| {
                let trimmed = p.trim_end_matches('/');
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_owned())
                }
            })
            .collect();

        created.push(task_id.to_string());
        inputs.push(CreateTaskInput {
            task_id,
            prd_id: prd_id.clone(),
            title: pt.title.clone(),
            acceptance_criteria: pt.acceptance_criteria.clone(),
            conflict_files,
            conflict_groups: Vec::new(),
            depends_on: deps,
            verification_contract: VerificationContract {
                required_commands: pt.verification_commands.clone(),
                require_independent_verification: true,
                require_diff_proof: false,
                ..VerificationContract::default()
            },
        });
    }

    if !inputs.is_empty() {
        let _events = store.create_tasks_batch(inputs, actor, now)?;
    }

    let managed_path = ws.managed_prd_path(&prd_id);
    let text = format!(
        "Planned PRD {prd_id}: created {} task(s), {} already existed",
        created.len(),
        existing.len()
    );
    Ok((
        text,
        json!({
            "prd_id": prd_id,
            "managed_prd_path": managed_path.display().to_string(),
            "created_count": created.len(),
            "existing_count": existing.len(),
            "created_tasks": created,
            "existing_tasks": existing,
        }),
    ))
}

struct IndexedParsedPrd {
    parsed: ParsedPrd,
    by_bare_id: BTreeMap<String, usize>,
}

impl IndexedParsedPrd {
    fn from_parsed(parsed: ParsedPrd) -> Self {
        let mut by_bare_id = BTreeMap::new();
        for (idx, task) in parsed.tasks.iter().enumerate() {
            by_bare_id.entry(task.id.as_str().to_owned()).or_insert(idx);
        }
        Self { parsed, by_bare_id }
    }

    fn get_task(&self, bare_id: &str) -> Option<&anvil_core::ParsedTask> {
        self.by_bare_id
            .get(bare_id)
            .and_then(|&idx| self.parsed.tasks.get(idx))
    }
}

fn score_store_task_with_description(
    task: &TaskView,
    description: Option<&str>,
) -> anvil_core::TaskScore {
    let input = ScoringInput {
        title: task.title.clone(),
        description: description.unwrap_or_default().to_owned(),
        likely_files: task.conflict_files.clone(),
        dependencies: task.depends_on.clone(),
        conflict_groups: task.conflict_groups.clone(),
        acceptance_criteria: task.acceptance_criteria.clone(),
    };
    score_task(&input)
}

pub fn score_store_task(task: &TaskView, parsed_prd: Option<&ParsedPrd>) -> anvil_core::TaskScore {
    let bare = task.task_id.bare_part();
    let description = parsed_prd
        .and_then(|p| p.tasks.iter().find(|t| t.id.as_str() == bare))
        .map(|t| t.description.as_str());
    score_store_task_with_description(task, description)
}

pub fn handle_score(
    args: ScoreArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
) -> Result<(String, Value), CliError> {
    let store = Store::open(&ws.state_dir)?;
    let ceiling = RiskCeiling {
        max_blast: args.max_blast,
        max_review_risk: args.max_review_risk,
    };
    let thresholds = ReviewTierThresholds {
        fast_lane_complexity_max: ws.config.fast_lane_complexity_max,
        fast_lane_blast_radius_max: ws.config.fast_lane_blast_radius_max,
        review_tier_max_min: ws.config.review_tier_max_min,
        review_tier_light_risk_max: ws.config.review_tier_light_risk_max,
    };

    let tasks: Vec<TaskView> = if let Some(ref raw_id) = args.task_id {
        let tid = resolve_task_id(&store, raw_id, global.prd.as_deref())?;
        vec![store.get_task(&tid)?]
    } else if let Some(ref raw_prd) = global.prd {
        let pid = normalize_prd_input(raw_prd)?;
        store.list_tasks_for_prd(&pid)?
    } else {
        store.list_tasks()?
    };

    let mut prd_cache: BTreeMap<PrdId, Option<IndexedParsedPrd>> = BTreeMap::new();
    let mut rows = Vec::with_capacity(tasks.len());

    for task in &tasks {
        let indexed = prd_cache
            .entry(task.prd_id.clone())
            .or_insert_with(|| {
                try_load_parsed_prd(ws, &task.prd_id).map(IndexedParsedPrd::from_parsed)
            })
            .as_ref();
        let description = indexed
            .and_then(|idx| idx.get_task(task.task_id.bare_part()))
            .map(|t| t.description.as_str());
        let score = score_store_task_with_description(task, description);
        let tier = derive_review_tier(&score, &thresholds);
        let within_ceiling = within_risk_ceiling(&score, &ceiling);
        rows.push(json!({
            "task_id": task.task_id,
            "prd_id": task.prd_id,
            "status": task.status,
            "review_tier": tier,
            "within_risk_ceiling": within_ceiling,
            "scores": score,
        }));
    }

    let text = format!("Scored {} task(s)", rows.len());
    Ok((
        text,
        json!({
            "count": rows.len(),
            "risk_ceiling": ceiling,
            "scores": rows,
        }),
    ))
}

pub fn handle_review(
    args: ReviewArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    let store = Store::open(&ws.state_dir)?;
    let actor = resolve_actor(global.actor.as_deref(), "cli:review")?;

    let (target_tasks, promote_ready): (Vec<TaskView>, bool) = match args.action {
        ReviewCommand::Task { task_id, ready } => {
            let resolved = resolve_task_id(&store, &task_id, global.prd.as_deref())?;
            (vec![store.get_task(&resolved)?], ready)
        }
        ReviewCommand::Tasks { task_ids, ready } => {
            if !task_ids.is_empty() {
                let mut seen = BTreeSet::new();
                let mut tasks = Vec::with_capacity(task_ids.len());
                for raw in task_ids {
                    let resolved = resolve_task_id(&store, &raw, global.prd.as_deref())?;
                    if seen.insert(resolved.clone()) {
                        tasks.push(store.get_task(&resolved)?);
                    }
                }
                (tasks, ready)
            } else {
                let all = if let Some(ref raw_prd) = global.prd {
                    let pid = normalize_prd_input(raw_prd)?;
                    store.list_tasks_for_prd(&pid)?
                } else {
                    store.list_tasks()?
                };
                let eligible = all
                    .into_iter()
                    .filter(|t| {
                        t.status == TaskStatus::Drafted
                            || (ready && t.status == TaskStatus::Reviewed)
                    })
                    .collect();
                (eligible, ready)
            }
        }
    };

    let mut reviewed = Vec::new();
    let mut ready_list = Vec::new();
    let mut transitions = Vec::with_capacity(target_tasks.len().saturating_mul(2));

    for task in target_tasks {
        let mut current_status = task.status;
        if current_status == TaskStatus::Drafted {
            transitions.push(TransitionTaskInput {
                task_id: task.task_id.clone(),
                to: TaskStatus::Reviewed,
                reason: None,
            });
            reviewed.push(task.task_id.to_string());
            current_status = TaskStatus::Reviewed;
        }
        if promote_ready && current_status == TaskStatus::Reviewed {
            transitions.push(TransitionTaskInput {
                task_id: task.task_id.clone(),
                to: TaskStatus::Ready,
                reason: None,
            });
            ready_list.push(task.task_id.to_string());
        }
    }

    if !transitions.is_empty() {
        let _events = store.transition_tasks_batch(transitions, actor, now)?;
    }

    let text = format!(
        "Reviewed {} task(s), promoted {} to ready",
        reviewed.len(),
        ready_list.len()
    );
    Ok((
        text,
        json!({
            "reviewed_count": reviewed.len(),
            "ready_count": ready_list.len(),
            "reviewed": reviewed,
            "ready": ready_list,
        }),
    ))
}

pub fn handle_next(
    args: NextArgs,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    let store = Store::open(&ws.state_dir)?;
    let actor = resolve_actor(global.actor.as_deref(), "agent")?;
    let prd_filter = match global.prd.as_deref() {
        Some(raw) => Some(normalize_prd_input(raw)?),
        None => None,
    };

    let snap = store.canonical_snapshot()?;
    let mut prd_cache: BTreeMap<PrdId, Option<IndexedParsedPrd>> = BTreeMap::new();
    let mut candidates = Vec::with_capacity(snap.document.tasks.len());

    for task in &snap.document.tasks {
        let indexed = prd_cache
            .entry(task.prd_id.clone())
            .or_insert_with(|| {
                try_load_parsed_prd(ws, &task.prd_id).map(IndexedParsedPrd::from_parsed)
            })
            .as_ref();
        let parsed_task = indexed.and_then(|idx| idx.get_task(task.task_id.bare_part()));
        let priority = parsed_task.map_or(TaskPriority::Medium, |t| t.priority);
        let task_type = parsed_task.map_or(TaskType::Feature, |t| t.task_type);
        let scores =
            score_store_task_with_description(task, parsed_task.map(|t| t.description.as_str()));

        // Include both conflict_groups and conflict_files so overlapping files exclude cleanly.
        let mut groups = task.conflict_groups.clone();
        for f in &task.conflict_files {
            groups.push(format!("file:{f}"));
        }

        candidates.push(OfferCandidate {
            id: task.task_id.clone(),
            prd_id: task.prd_id.clone(),
            status: task.status,
            priority,
            task_type,
            scores,
            dependencies: task.depends_on.clone(),
            conflict_groups: groups,
            created_at: task.created_at,
        });
    }

    let active_claims: Vec<ActiveClaimRef> = snap
        .document
        .claims
        .iter()
        .filter(|c| c.status == ClaimStatus::Active)
        .map(|c| ActiveClaimRef {
            claim_id: c.claim_id.clone(),
            task_id: c.task_id.clone(),
            claimed_by: c.holder.clone(),
            lease_expires_at: c.lease_expires_at,
        })
        .collect();

    let request = OfferRequest {
        actor,
        as_of: now,
        prd_id: prd_filter,
        task_type: None,
        risk_ceiling: RiskCeiling {
            max_blast: args.max_blast,
            max_review_risk: args.max_review_risk,
        },
        governor: args.enable_governor.then(GovernorConfig::default),
    };

    let diagnosis = diagnose_next_offer(&request, &candidates, &active_claims, &[], &[])?;
    let offered_task = diagnosis
        .task_id
        .as_ref()
        .and_then(|tid| snap.document.tasks.iter().find(|t| &t.task_id == tid));

    let text = match offered_task {
        Some(t) => format!(
            "Next ready task: {} ({}) — {}",
            t.task_id, t.prd_id, t.title
        ),
        None => format!(
            "No task offered (reason: {:?}, ready_count={})",
            diagnosis.withheld_reason, diagnosis.ready_count
        ),
    };
    Ok((
        text,
        json!({
            "offered_task_id": diagnosis.task_id,
            "task": offered_task.map(|t| json!({
                "task_id": t.task_id,
                "prd_id": t.prd_id,
                "title": t.title,
                "status": t.status,
            })),
            "withheld_reason": diagnosis.withheld_reason,
            "ready_count": diagnosis.ready_count,
            "governor": diagnosis.governor,
        }),
    ))
}
