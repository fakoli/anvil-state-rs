use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use anvil_core::{
    ApprovalAuthority, DEFAULT_REDACT_MAX_DEPTH, MAX_PRD_BYTES, MAX_TITLE_BYTES, ParsedPrd,
    PrdDecisionsReport, PrdId, PrdParseError, PrdStatus, REDACTED, REDACTED_DEPTH_LIMIT,
    ReadinessProfile, ReadinessProfileError, ReadinessReport, Timestamp, contains_secret_literal,
    is_sensitive_key, parse_prd, redact_text,
};
use anvil_store::{ParsedPrdSyncMetadata, PrdSyncOutcome, Store, TaskView};
use clap::builder::{PossibleValue, StringValueParser, TypedValueParser};
use clap::{Args, Subcommand};
use serde_json::{Value, json};

use crate::workspace::{
    CliError, GlobalOpts, ResolvedWorkspace, normalize_prd_input, read_bounded_utf8_with_limit,
    resolve_actor, resolve_target_prd, resolve_target_prd_from_views,
    validate_symlink_safe_out_dir, write_symlink_safe_file,
};

/// Keep invalid profiles in the CLI's typed error  including under --json.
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
    #[command(flatten)]
    Managed(PrdCommand),
}

#[derive(Debug, Subcommand)]
pub enum PrdCommand {
    /// Parse a CommonMark PRD file offline and atomically sync it into managed `<state_dir>/prds/`.
    Parse {
        /// PRD ID (defaults to `--prd` or `PRD-default`).
        #[arg(long)]
        id: Option<String>,
        /// Path to Markdown PRD source file (defaults to managed PRD path or `<repo_root>/prd.md`).
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// Show the managed source path, revision lineage, advisory readiness and open decisions.
    Show {
        /// PRD ID (defaults to `--prd`, single PRD, or `PRD-default`).
        #[arg(long)]
        id: Option<String>,
        /// Advisory checks to run against the current managed revision.
        #[arg(long, default_value = "standard", value_parser = ProfileParser)]
        profile: Result<ReadinessProfile, ReadinessProfileError>,
    },
    /// List each PRD's ID, state, active task holders and title.
    List,
    /// Approve the current managed revision for planning.
    Approve {
        /// PRD ID (defaults to `--prd`, single PRD, or `PRD-default`).
        #[arg(long)]
        id: Option<String>,
        /// Optional review note.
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

/// Unplanned tasks have no source, even if an unrelated file matches their storage ID.
pub fn try_load_task_prd(ws: &ResolvedWorkspace, task: &TaskView) -> Option<ParsedPrd> {
    if task.unplanned {
        return None;
    }
    let path = ws.managed_prd_path(&task.prd_id);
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
    let summary = err.summary();
    let diagnostics = serde_json::to_value(&err.diagnostics).unwrap_or(Value::Null);
    CliError::PrdParseFailed {
        count,
        summary,
        diagnostics,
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
    anvil_mcp::tools::scoped_prd_source(
        prd_id,
        explicit,
        &ws.working_dir,
        &ws.managed_prds_dir,
        &ws.checkout_root,
        &ws.repo_root,
    )
    .map_err(|error| match error.kind() {
        std::io::ErrorKind::InvalidInput => CliError::InvalidInput(error.to_string()),
        std::io::ErrorKind::NotFound => CliError::NotFound(error.to_string()),
        _ => CliError::Io(error),
    })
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

fn render_readiness(prd_id: &PrdId, report: &ReadinessReport) -> String {
    let mut lines = vec![format!(
        "PRD readiness assessment for {prd_id}: {} finding(s) (advisory, {})",
        report.findings.len(),
        report.profile
    )];
    for finding in &report.findings {
        lines.push(format!(
            "  [{}] {}: {} {}",
            finding.id, finding.location, finding.message, finding.challenge_question
        ));
    }
    lines.join("\n")
}

fn render_open_decisions(prd_id: &PrdId, report: &PrdDecisionsReport) -> String {
    let count = report.decisions.len();
    if count == 0 {
        return format!("PRD {prd_id}: 0 open decision(s)");
    }
    let needs_decision = report
        .counts_by_kind
        .get("needs_decision")
        .copied()
        .unwrap_or(0);
    let open_question = report
        .counts_by_kind
        .get("open_question")
        .copied()
        .unwrap_or(0);
    let mut lines = vec![format!(
        "PRD {prd_id}: {count} open decision(s) ({needs_decision} needs_decision, {open_question} open_question)"
    )];
    for item in &report.decisions {
        lines.push(format!(
            "  [{}] ({}) {}: {}",
            item.id, item.kind, item.location, item.text
        ));
    }
    lines.join("\n")
}

pub fn handle_prd(
    action: PrdCommand,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    match action {
        PrdCommand::Parse { id, file } => {
            let store = Store::open(&ws.state_dir)?;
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
                    &|key| std::env::var_os(key),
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
        PrdCommand::Show { id, profile } => {
            let profile = profile.map_err(|err| CliError::InvalidInput(err.to_string()))?;
            let store = super::open_lookup(ws)?;
            let prd_id = match id
                .as_deref()
                .or(global.prd.as_deref())
                .map(str::trim)
                .filter(|raw| !raw.is_empty())
            {
                Some(raw) => normalize_prd_input(raw)?,
                None => resolve_target_prd_from_views(store.list_prds()?)?,
            };
            let mut lineage = store.get_prd_lineage(&prd_id)?;
            let managed_path = ws.managed_prd_path(&prd_id);
            let approval_current = lineage.is_approval_current();
            let source = anvil_actions::plan::inspect_for_display(
                &lineage,
                &managed_path,
                profile,
                |path| read_bounded_utf8_with_limit(path, MAX_PRD_BYTES).ok(),
            );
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
            let (readiness, open_decisions, context) = if let Some(
                anvil_actions::plan::PrdDisplay {
                    context,
                    readiness,
                    decisions,
                },
            ) = source
            {
                text.push('\n');
                text.push_str(&render_readiness(&prd_id, &readiness));
                text.push('\n');
                text.push_str(&render_open_decisions(&prd_id, &decisions));
                for section in &context.sections {
                    text.push_str(&format!("\n\n## {}\n", section.heading));
                    for block in &section.blocks {
                        text.push_str(&block.markdown);
                    }
                }
                (Some(readiness), Some(decisions.decisions), Some(context))
            } else {
                text.push_str("\nReadiness and open decisions unavailable. Rich context unavailable because the managed source is missing, unreadable, out of date or requires redaction.");
                (None, None, None)
            };
            let display_text =
                if contains_secret_literal(&text) || text.contains("PRIVATE KEY-----") {
                    redact_text(&text)
                } else {
                    text
                };
            let display_json = redact_secret_literals_in_json(json!({
                "prd_id": lineage.prd_id,
                "revision": lineage.current.revision,
                "source_sha256": lineage.current.source_sha256,
                "rich_context": context,
                "readiness": readiness,
                "open_decisions": open_decisions,
                "managed_prd_path": managed_path.display().to_string(),
                "is_approval_current": approval_current,
                "lineage": lineage,
            }));
            Ok((display_text, display_json))
        }
        PrdCommand::List => {
            let store = super::open_lookup(ws)?;
            let prds = store.list_prds()?;
            let mut holders_by_prd = BTreeMap::<PrdId, BTreeSet<String>>::new();
            for claim in store.list_blocking_claims(Timestamp::now())? {
                holders_by_prd
                    .entry(claim.prd_id)
                    .or_default()
                    .insert(claim.holder.to_string());
            }
            let mut rows = Vec::new();
            let mut items = Vec::new();
            for prd in prds {
                let holders: Vec<_> = holders_by_prd
                    .remove(&prd.prd_id)
                    .unwrap_or_default()
                    .into_iter()
                    .collect();
                if !global.json {
                    rows.push(super::lookup_row(
                        prd.prd_id.as_str(),
                        &prd.status.to_string(),
                        &holders,
                        &prd.title,
                        false,
                    ));
                    continue;
                }
                let mut item = if global.full {
                    serde_json::to_value(&prd)?
                } else {
                    json!({
                        "prd_id": prd.prd_id,
                        "title": prd.title,
                        "status": prd.status,
                        "revision": prd.revision,
                        "approved_revision": prd.approved_revision,
                    })
                };
                item["managed_prd_path"] =
                    json!(ws.managed_prd_path(&prd.prd_id).display().to_string());
                item["holders"] = json!(holders);
                items.push(item);
            }
            if !global.json {
                return Ok((rows.join("\n"), Value::Null));
            }
            Ok((
                String::new(),
                json!({
                    "compact": !global.full,
                    "managed_prds_dir": ws.managed_prds_dir.display().to_string(),
                    "prds": items,
                }),
            ))
        }
        PrdCommand::Approve { id, note } => {
            let store = Store::open(&ws.state_dir)?;
            let prd_id = resolve_target_prd(&store, id.as_deref().or(global.prd.as_deref()))?;
            let actor = resolve_actor(global.actor.as_deref(), "cli:prd")?;
            let inspected = store.get_prd(&prd_id)?;
            let authority = ApprovalAuthority::human_confirmed(actor.clone());
            let target = PrdStatus::Approved;
            let ev = anvil_actions::plan::approve(
                &store,
                &inspected,
                note,
                Some(&authority),
                actor,
                now,
            )?;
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
    let inspected = store.get_prd(&prd_id)?;
    anvil_actions::plan::require_approved(&inspected)?;
    let source_path = resolve_scoped_prd_source_file(ws, &prd_id, args.file.as_deref())?;
    let markdown = read_bounded_utf8_with_limit(&source_path, MAX_PRD_BYTES)?;
    let anvil_actions::plan::PlanOutcome {
        created_tasks: created,
        existing_tasks: existing,
    } = anvil_actions::plan::plan(&store, &inspected, &markdown, args.qualify, actor, now)?;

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

/// Scrub PRD show JSON payloads with bounded recursion (`DEFAULT_REDACT_MAX_DEPTH`),
/// `is_sensitive_key` protection, and key scrubbing while gating stored PRD text values on
/// D001 secret literals / PEM headers so permitted PRD prose, `-env` uppercase flags, numeric
/// token limits, and user-only SSH/HTTPS URLs survive readback verbatim.
fn redact_secret_literals_in_json(value: Value) -> Value {
    redact_secret_literals_in_json_recursive(value, 0, false)
}

fn redact_secret_literals_in_json_recursive(
    value: Value,
    depth: usize,
    in_sensitive_subtree: bool,
) -> Value {
    match value {
        Value::Null | Value::Bool(_) => value,
        Value::Number(_) => {
            if in_sensitive_subtree {
                Value::String(REDACTED.to_owned())
            } else {
                value
            }
        }
        Value::String(s) => {
            if in_sensitive_subtree {
                Value::String(REDACTED.to_owned())
            } else if contains_secret_literal(&s) || s.contains("PRIVATE KEY-----") {
                Value::String(redact_text(&s))
            } else {
                Value::String(s)
            }
        }
        Value::Array(items) => {
            if depth >= DEFAULT_REDACT_MAX_DEPTH {
                return Value::String(REDACTED_DEPTH_LIMIT.to_owned());
            }
            let next_depth = depth.saturating_add(1);
            Value::Array(
                items
                    .into_iter()
                    .map(|item| {
                        redact_secret_literals_in_json_recursive(
                            item,
                            next_depth,
                            in_sensitive_subtree,
                        )
                    })
                    .collect(),
            )
        }
        Value::Object(map) => {
            if depth >= DEFAULT_REDACT_MAX_DEPTH {
                return Value::String(REDACTED_DEPTH_LIMIT.to_owned());
            }
            let next_depth = depth.saturating_add(1);
            Value::Object(
                map.into_iter()
                    .map(|(k, v)| {
                        let child_sensitive = in_sensitive_subtree || is_sensitive_key(&k);
                        let red_key = redact_text(&k);
                        let red_val = redact_secret_literals_in_json_recursive(
                            v,
                            next_depth,
                            child_sensitive,
                        );
                        (red_key, red_val)
                    })
                    .collect(),
            )
        }
    }
}
