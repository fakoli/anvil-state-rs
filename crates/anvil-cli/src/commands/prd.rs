use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use anvil_core::{
    ApprovalAuthority, MAX_PRD_BYTES, MAX_TITLE_BYTES, ParsedPrd, PrdDecisionsReport, PrdId,
    PrdParseError, PrdStatus, ReadinessProfile, ReadinessProfileError, ReadinessReport, Timestamp,
    contains_disallowed_secret_input, parse_prd, redact_json_value_preserving_d001_fields,
    redact_text, sha256_hex,
};
use anvil_store::{
    DivergentLocalPolicy, ParsedPrdSyncMetadata, PrdConflictDetails, PrdConflictKind,
    PrdSyncOutcome, PrdWriteBase, Store, StoreError,
};
use clap::builder::{PossibleValue, StringValueParser, TypedValueParser};
use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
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
        /// Explicit expected current PRD revision for automation (requires `--base-digest`).
        #[arg(long, requires = "base_digest", conflicts_with_all = ["expect_absent", "compare", "reconcile"])]
        base_revision: Option<u64>,
        /// Explicit expected current PRD source SHA-256 for automation (requires `--base-revision`).
        #[arg(long, requires = "base_revision", conflicts_with_all = ["expect_absent", "compare", "reconcile"])]
        base_digest: Option<String>,
        /// Require the PRD to be absent before creating revision 1 (create-only).
        #[arg(long, conflicts_with_all = ["base_revision", "base_digest", "compare", "reconcile"])]
        expect_absent: bool,
        /// Compare the draft file against the current verified submission without mutating state.
        #[arg(long, conflicts_with_all = ["reconcile", "base_revision", "base_digest", "expect_absent"])]
        compare: bool,
        /// Explicitly bind the draft's sidecar base to the current verified submission without submitting.
        #[arg(long, conflicts_with_all = ["compare", "base_revision", "base_digest", "expect_absent"])]
        reconcile: bool,
    },
    /// Show the managed source path, revision lineage, advisory readiness and open decisions.
    Show {
        /// PRD ID (defaults to `--prd`, single PRD, or `PRD-default`).
        #[arg(long)]
        id: Option<String>,
        /// Advisory checks to run against the current managed revision.
        #[arg(long, default_value = "standard", value_parser = ProfileParser)]
        profile: Result<ReadinessProfile, ReadinessProfileError>,
        /// Export the verified submitted Markdown to an independent draft file with paired base metadata.
        #[arg(long, visible_alias = "export")]
        out: Option<PathBuf>,
        /// Replace an existing regular draft file when used with `--out`. Symlinks are always refused.
        #[arg(long, requires = "out")]
        force: bool,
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
        /// Approve even when prerequisite PRDs have unfinished tasks (`next` still withholds dependent tasks until prerequisites complete).
        #[arg(long)]
        force: bool,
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
        || contains_disallowed_secret_input(title)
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

const DRAFT_BASE_SIDECAR_SCHEMA_VERSION: u32 = 1;
const MAX_DRAFT_BASE_SIDECAR_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PrdDraftBaseSidecar {
    schema_version: u32,
    workspace_key: String,
    prd_id: String,
    base_revision: u64,
    base_source_sha256: String,
}

fn draft_base_sidecar_path(draft_path: &Path) -> PathBuf {
    let mut os = draft_path.as_os_str().to_os_string();
    os.push(".anvil-base.json");
    PathBuf::from(os)
}

fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn paths_refer_to_same_file(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    let norm = |p: &Path| -> Option<PathBuf> {
        fs::canonicalize(p).ok().or_else(|| {
            let parent = p.parent().filter(|d| !d.as_os_str().is_empty())?;
            let name = p.file_name()?;
            Some(fs::canonicalize(parent).ok()?.join(name))
        })
    };
    matches!((norm(a), norm(b)), (Some(ca), Some(cb)) if ca == cb)
}

fn ensure_sidecar_is_regular_or_absent(draft_path: &Path) -> Result<bool, CliError> {
    let sidecar_path = draft_base_sidecar_path(draft_path);
    match fs::symlink_metadata(&sidecar_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(CliError::InvalidInput(
                    "Refusing non-regular or symlink PRD draft base sidecar.".to_owned(),
                ));
            }
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(CliError::Io(err)),
    }
}

fn read_draft_base_sidecar(draft_path: &Path) -> Result<Option<PrdDraftBaseSidecar>, CliError> {
    if !ensure_sidecar_is_regular_or_absent(draft_path)? {
        return Ok(None);
    }
    let sidecar_path = draft_base_sidecar_path(draft_path);
    let raw = read_bounded_utf8_with_limit(&sidecar_path, MAX_DRAFT_BASE_SIDECAR_BYTES)?;
    let mut parsed: PrdDraftBaseSidecar = serde_json::from_str(&raw).map_err(|_| {
        CliError::InvalidInput(
            "PRD draft base sidecar is malformed; compare with current submission and reconcile."
                .to_owned(),
        )
    })?;
    parsed.base_source_sha256 = parsed.base_source_sha256.trim().to_ascii_lowercase();
    if parsed.schema_version != DRAFT_BASE_SIDECAR_SCHEMA_VERSION
        || parsed.base_revision == 0
        || parsed.workspace_key.trim().is_empty()
        || parsed.prd_id.trim().is_empty()
        || !is_valid_sha256_hex(&parsed.base_source_sha256)
    {
        return Err(CliError::InvalidInput(
            "PRD draft base sidecar has invalid metadata; compare with current submission and reconcile."
                .to_owned(),
        ));
    }
    Ok(Some(parsed))
}

fn write_draft_base_sidecar(
    draft_path: &Path,
    sidecar: &PrdDraftBaseSidecar,
) -> Result<PathBuf, CliError> {
    let sidecar_path = draft_base_sidecar_path(draft_path);
    let mut text = serde_json::to_string_pretty(sidecar)?;
    text.push('\n');
    write_symlink_safe_file(&sidecar_path, &text)?;
    Ok(sidecar_path)
}

fn check_export_target(path: &Path, force: bool, label: &str) -> Result<(), CliError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(CliError::InvalidInput(format!(
                    "Refusing to write {label} through a symlink."
                )));
            }
            if !meta.file_type().is_file() {
                return Err(CliError::InvalidInput(format!(
                    "Refusing to overwrite non-regular path for {label}."
                )));
            }
            if !force {
                return Err(CliError::InvalidInput(format!(
                    "{label} already exists; pass --force to replace it."
                )));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(CliError::Io(err)),
    }
    Ok(())
}

fn write_exported_draft_with_sidecar(
    raw_out_path: &Path,
    working_dir: &Path,
    markdown: &str,
    sidecar: &PrdDraftBaseSidecar,
    force: bool,
) -> Result<(PathBuf, PathBuf), CliError> {
    let resolved_out = if raw_out_path.is_absolute() {
        raw_out_path.to_path_buf()
    } else {
        working_dir.join(raw_out_path)
    };
    let parent = resolved_out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(working_dir);
    validate_symlink_safe_out_dir(parent, working_dir)?;
    let sidecar_path = draft_base_sidecar_path(&resolved_out);
    // Validate BOTH target files before writing either (`F001`).
    check_export_target(&resolved_out, force, "Exported PRD draft")?;
    check_export_target(&sidecar_path, force, "PRD draft base sidecar")?;
    write_symlink_safe_file(&resolved_out, markdown)?;
    let written_sidecar = write_draft_base_sidecar(&resolved_out, sidecar)?;
    Ok((resolved_out, written_sidecar))
}

fn summarize_markdown_diff(current: &str, draft: &str) -> Value {
    let current_lines: Vec<&str> = current.lines().collect();
    let draft_lines: Vec<&str> = draft.lines().collect();
    let mut added = 0usize;
    let mut removed = 0usize;
    let max_len = current_lines.len().max(draft_lines.len());
    for idx in 0..max_len {
        match (current_lines.get(idx), draft_lines.get(idx)) {
            (Some(a), Some(b)) if a == b => {}
            (Some(_), Some(_)) => {
                removed += 1;
                added += 1;
            }
            (Some(_), None) => removed += 1,
            (None, Some(_)) => added += 1,
            (None, None) => {}
        }
    }
    json!({
        "identical": current == draft,
        "current_lines": current_lines.len(),
        "draft_lines": draft_lines.len(),
        "lines_added_or_changed": added,
        "lines_removed_or_changed": removed,
    })
}

pub fn handle_prd(
    action: PrdCommand,
    global: &GlobalOpts,
    ws: &ResolvedWorkspace,
    now: Timestamp,
) -> Result<(String, Value), CliError> {
    match action {
        PrdCommand::Parse {
            id,
            file,
            base_revision,
            base_digest,
            expect_absent,
            compare,
            reconcile,
        } => {
            let prd_id = match id.as_deref().or(global.prd.as_deref()) {
                Some(raw) => normalize_prd_input(raw)?,
                None => PrdId::new("PRD-default")?,
            };
            let source_path = resolve_prd_source_file(ws, &prd_id, file.as_deref())?;
            let (raw_text, parsed) = read_and_parse_prd_file(&source_path)?;
            let draft_sha256 = sha256_hex(raw_text.as_bytes());
            let sidecar_exists = ensure_sidecar_is_regular_or_absent(&source_path)?;

            if compare {
                let lookup = super::open_lookup(ws)?;
                let verified = lookup.read_verified_prd_source(&prd_id)?;
                let (sidecar, sidecar_status) = if !sidecar_exists {
                    (None, "absent")
                } else {
                    match read_draft_base_sidecar(&source_path) {
                        Ok(sc) => (sc, "valid"),
                        Err(_) => (None, "malformed"),
                    }
                };
                // Apply D001 secret redaction before emitting draft-derived readiness/decisions (`F003`).
                let draft_has_secret = contains_disallowed_secret_input(&raw_text)
                    || parsed.rich_context.for_display().is_none();
                let (readiness, open_decisions) = if draft_has_secret {
                    (None, None)
                } else {
                    let readiness = anvil_core::assess_behavioral_readiness_with_profile(
                        &parsed,
                        ReadinessProfile::Standard,
                    );
                    let decisions = anvil_core::extract_prd_decisions_from_parsed(
                        prd_id.as_str(),
                        &raw_text,
                        &parsed,
                    );
                    (Some(readiness), Some(decisions.decisions))
                };
                let base_matches_current = sidecar.as_ref().is_some_and(|s| {
                    s.workspace_key == ws.workspace_key
                        && s.prd_id == prd_id.as_str()
                        && s.base_revision == verified.revision
                        && s.base_source_sha256 == verified.source_sha256
                });
                let diff = summarize_markdown_diff(&verified.markdown, &raw_text);
                let next_command = format!(
                    "anvil-rs prd parse --id {prd_id} --file <draft.md> --reconcile (then re-run prd parse to submit)"
                );
                let raw_text_out = format!(
                    "Compare PRD {prd_id} against current rev {} ({}): identical={}, base_matches_current={}, sidecar={sidecar_status}\nNext: {next_command}",
                    verified.revision,
                    &verified.source_sha256[..12],
                    verified.markdown == raw_text,
                    base_matches_current,
                );
                let display_text = if contains_disallowed_secret_input(&raw_text_out) {
                    redact_text(&raw_text_out)
                } else {
                    raw_text_out
                };
                let display_json = redact_json_value_preserving_d001_fields(
                    &json!({
                        "outcome": "compared",
                        "submitted": false,
                        "workspace_key": ws.workspace_key,
                        "prd_id": prd_id,
                        "current_revision": verified.revision,
                        "current_source_sha256": verified.source_sha256,
                        "editable_diverged": verified.editable_diverged,
                        "draft_sha256": draft_sha256,
                        "sidecar_base": sidecar,
                        "sidecar_status": sidecar_status,
                        "base_matches_current": base_matches_current,
                        "diff": diff,
                        "readiness": readiness,
                        "open_decisions": open_decisions,
                        "next_command": next_command,
                    }),
                    |_| true,
                );
                return Ok((display_text, display_json));
            }

            if reconcile {
                let lookup = super::open_lookup(ws)?;
                let verified = lookup.read_verified_prd_source(&prd_id)?;
                let new_sidecar = PrdDraftBaseSidecar {
                    schema_version: DRAFT_BASE_SIDECAR_SCHEMA_VERSION,
                    workspace_key: ws.workspace_key.clone(),
                    prd_id: prd_id.to_string(),
                    base_revision: verified.revision,
                    base_source_sha256: verified.source_sha256.clone(),
                };
                write_draft_base_sidecar(&source_path, &new_sidecar)?;
                let diff = summarize_markdown_diff(&verified.markdown, &raw_text);
                let next_command = format!("anvil-rs prd parse --id {prd_id} --file <draft.md>");
                let text = format!(
                    "Reconciled draft base for PRD {prd_id} to rev {} ({}); not submitted yet.\nNext: {next_command}",
                    verified.revision,
                    &verified.source_sha256[..12],
                );
                return Ok((
                    text,
                    json!({
                        "outcome": "reconciled",
                        "submitted": false,
                        "workspace_key": ws.workspace_key,
                        "prd_id": prd_id,
                        "reconciled_base_revision": verified.revision,
                        "reconciled_base_digest": verified.source_sha256,
                        "draft_sha256": draft_sha256,
                        "diff": diff,
                        "next_command": next_command,
                    }),
                ));
            }

            let store = Store::open(&ws.state_dir)?;
            let actor = resolve_actor(global.actor.as_deref(), "cli:prd")?;

            let mut used_sidecar = false;
            let expected_base = if expect_absent {
                PrdWriteBase::Absent
            } else if let (Some(rev), Some(raw_digest)) = (base_revision, base_digest.as_deref()) {
                let digest = raw_digest.trim().to_ascii_lowercase();
                if rev == 0 || !is_valid_sha256_hex(&digest) {
                    return Err(CliError::InvalidInput(
                        "--base-revision must be >= 1 and --base-digest must be a 64-character hex SHA-256."
                            .to_owned(),
                    ));
                }
                PrdWriteBase::revision(rev, digest)
            } else if let Some(sc) = read_draft_base_sidecar(&source_path)? {
                used_sidecar = true;
                if sc.workspace_key != ws.workspace_key || sc.prd_id != prd_id.as_str() {
                    let current = store.get_prd(&prd_id).ok();
                    return Err(CliError::Store(StoreError::PrdConflict(Box::new(
                        PrdConflictDetails {
                            prd_id: prd_id.to_string(),
                            kind: PrdConflictKind::DigestMismatch,
                            expected_revision: Some(sc.base_revision),
                            expected_source_sha256: Some(sc.base_source_sha256.clone()),
                            actual_revision: current.as_ref().map(|p| p.revision),
                            actual_source_sha256: current.map(|p| p.content_sha256),
                            reason: format!(
                                "draft base is scoped to a different workspace or PRD ({}); compare with current {prd_id} and reconcile before submitting",
                                sc.prd_id
                            ),
                        },
                    ))));
                }
                PrdWriteBase::revision(sc.base_revision, sc.base_source_sha256)
            } else {
                PrdWriteBase::Absent
            };

            let managed_target = ws.managed_prd_path(&prd_id);
            let is_managed_source = paths_refer_to_same_file(&source_path, &managed_target);
            let divergent_policy = if is_managed_source {
                DivergentLocalPolicy::AllowExplicitLocalSubmit
            } else {
                DivergentLocalPolicy::RejectIfDiverged
            };

            let metadata = ParsedPrdSyncMetadata::from_parsed_prd(&parsed);
            let outcome = store.sync_prd_from_file_if_base(
                prd_id.clone(),
                &source_path,
                metadata,
                &expected_base,
                divergent_policy,
                actor,
                now,
            )?;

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
                    ..
                } => ("created", Some(event.id.clone()), managed_path, prd),
                PrdSyncOutcome::Revised {
                    event,
                    managed_path,
                    prd,
                    ..
                } => ("revised", Some(event.id.clone()), managed_path, prd),
                PrdSyncOutcome::Unchanged {
                    managed_path, prd, ..
                } => ("unchanged", None, managed_path, prd),
            };

            // Update ONLY the submitted draft's sidecar (and the managed default sidecar when
            // submitting directly from it) AFTER commit succeeds (`T008`, `R010`).
            let updated_sidecar = PrdDraftBaseSidecar {
                schema_version: DRAFT_BASE_SIDECAR_SCHEMA_VERSION,
                workspace_key: ws.workspace_key.clone(),
                prd_id: prd_id.to_string(),
                base_revision: prd_view.revision,
                base_source_sha256: prd_view.content_sha256.clone(),
            };
            if used_sidecar || sidecar_exists || is_managed_source {
                let _ = write_draft_base_sidecar(&source_path, &updated_sidecar);
            }
            if !is_managed_source && matches!(outcome, PrdSyncOutcome::Created { .. }) {
                // Seed the managed file's sidecar on initial creation so a later local edit to
                // the managed default path carries rev 1's base automatically.
                let _ = write_draft_base_sidecar(managed_path, &updated_sidecar);
            }

            let mut text = format!(
                "PRD {prd_id} {outcome_label} (rev {}, {} reqs, {} tasks) -> {}",
                prd_view.revision,
                parsed.requirements.len(),
                parsed.tasks.len(),
                managed_path.display()
            );
            for notice in &parsed.notices {
                text.push_str(&format!(
                    "\nNotice [line {}, {}]: {}",
                    notice.line, notice.section, notice.message
                ));
            }
            for warning in outcome.warnings() {
                text.push_str(&format!("\nWarning: {warning}"));
            }
            let display_text = if contains_disallowed_secret_input(&text) {
                redact_text(&text)
            } else {
                text
            };
            let mut raw_json = json!({
                "outcome": outcome_label,
                "event_id": event_id,
                "workspace_key": ws.workspace_key,
                "prd_id": prd_id,
                "title": prd_view.title,
                "status": prd_view.status,
                "revision": prd_view.revision,
                "source_sha256": prd_view.content_sha256,
                "material_sha256": prd_view.material_sha256,
                "managed_prd_path": managed_path.display().to_string(),
                "requirement_count": parsed.requirements.len(),
                "task_count": parsed.tasks.len(),
                "parse_notices": parsed.notices,
            });
            if !outcome.warnings().is_empty()
                && let Some(obj) = raw_json.as_object_mut()
            {
                obj.insert("warnings".to_owned(), json!(outcome.warnings()));
            }
            let display_json = redact_json_value_preserving_d001_fields(&raw_json, |_| true);
            Ok((display_text, display_json))
        }
        PrdCommand::Show {
            id,
            profile,
            out,
            force,
        } => {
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
            let verified_res = store.read_verified_prd_source(&prd_id);

            let (verified_opt, source_available, editable_diverged) = match verified_res {
                Ok(verified) => {
                    let legacy_parent_safe = verified.origin
                        != anvil_store::VerifiedPrdSourceOrigin::LegacyManagedFile
                        || managed_path
                            .parent()
                            .and_then(|parent| fs::symlink_metadata(parent).ok())
                            .is_some_and(|meta| meta.is_dir() && !meta.file_type().is_symlink());
                    if legacy_parent_safe {
                        let diverged = verified.editable_diverged;
                        (Some(verified), true, diverged)
                    } else {
                        (None, false, true)
                    }
                }
                Err(StoreError::PrdSourceUnavailable { .. }) => (None, false, true),
                Err(err) => return Err(CliError::Store(err)),
            };

            let mut exported_draft_path: Option<String> = None;
            let mut base_sidecar_path: Option<String> = None;
            if let Some(out_path) = out {
                let verified = verified_opt.as_ref().ok_or_else(|| {
                    CliError::Store(StoreError::PrdSourceUnavailable {
                        prd_id: prd_id.to_string(),
                        revision: lineage.current.revision,
                        expected_source_sha256: lineage.current.source_sha256.clone(),
                        reason: "verified submitted Markdown is unavailable for export".to_owned(),
                    })
                })?;
                let sc = PrdDraftBaseSidecar {
                    schema_version: DRAFT_BASE_SIDECAR_SCHEMA_VERSION,
                    workspace_key: ws.workspace_key.clone(),
                    prd_id: prd_id.to_string(),
                    base_revision: verified.revision,
                    base_source_sha256: verified.source_sha256.clone(),
                };
                let (written_out, written_sc) = write_exported_draft_with_sidecar(
                    &out_path,
                    &ws.working_dir,
                    &verified.markdown,
                    &sc,
                    force,
                )?;
                exported_draft_path = Some(written_out.display().to_string());
                base_sidecar_path = Some(written_sc.display().to_string());
            }

            let source = verified_opt.as_ref().and_then(|verified| {
                anvil_actions::plan::inspect_verified_markdown_for_display(
                    &lineage,
                    &verified.markdown,
                    profile,
                )
            });
            // The revision history retains its original metadata. Expose rich content only
            // once, from the verified current revision, even if an older file reappears.
            for row in &mut lineage.revisions {
                row.rich_context = Default::default();
            }
            let approved_revision = lineage.approved.as_ref().map(|a| a.revision);
            let has_unapproved_draft = lineage
                .approved
                .as_ref()
                .is_some_and(|a| a.revision != lineage.current.revision || !approval_current);
            let editable_missing = match verified_opt.as_ref() {
                Some(verified) => {
                    verified.editable_sha256.is_none()
                        && matches!(
                            fs::symlink_metadata(&managed_path),
                            Err(err) if err.kind() == std::io::ErrorKind::NotFound
                        )
                }
                None => matches!(
                    fs::symlink_metadata(&managed_path),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound
                ),
            };
            let mut text = format!(
                "{} [{}] rev {} ({}) | managed={}",
                lineage.prd_id,
                lineage.status,
                lineage.current.revision,
                lineage.title,
                managed_path.display()
            );
            if let Some(ref draft_str) = exported_draft_path {
                text.push_str(&format!("\nExported draft -> {draft_str}"));
            }
            if let Some(app_rev) = approved_revision
                && has_unapproved_draft
            {
                text.push_str(&format!(
                    "\nUnapproved draft at rev {}; approved rev {app_rev} remains active for claim, packet, and checks (approve rev {} before running plan).",
                    lineage.current.revision, lineage.current.revision
                ));
            }
            if editable_missing {
                text.push_str(
                    "\nEditable PRD file is missing; stored verified/approved copy remains intact.",
                );
            } else if editable_diverged && source_available {
                text.push_str("\nUnsubmitted local edits exist in the editable PRD file; submitted revision is unchanged.");
            }
            let prereq_graph = store.prd_prerequisite_graph()?;
            let any_prerequisites = prereq_graph
                .prds
                .values()
                .any(|entry| !entry.prerequisites.is_empty());
            let eligibility = prereq_graph.prds.get(&prd_id);
            let prerequisites = eligibility
                .map(|e| e.prerequisites.clone())
                .unwrap_or_default();
            let unmet_prerequisites = eligibility
                .map(|e| e.unmet_prerequisites.clone())
                .unwrap_or_default();
            let eligible = eligibility.is_none_or(|e| e.eligible);
            if !prerequisites.is_empty() {
                let deps_str = prerequisites
                    .iter()
                    .map(PrdId::as_str)
                    .collect::<Vec<_>>()
                    .join(", ");
                text.push_str(&format!("\nPrerequisites: {deps_str}"));
                if unmet_prerequisites.is_empty() {
                    text.push_str("\nPrerequisite status: eligible");
                } else {
                    let unmet_str = unmet_prerequisites
                        .iter()
                        .map(format_unmet_prerequisite)
                        .collect::<Vec<_>>()
                        .join(", ");
                    text.push_str(&format!("\nUnmet prerequisites: {unmet_str}"));
                }
            }
            if any_prerequisites && !prereq_graph.topological_order.is_empty() {
                let order_str = prereq_graph
                    .topological_order
                    .iter()
                    .map(PrdId::as_str)
                    .collect::<Vec<_>>()
                    .join(" -> ");
                text.push_str(&format!("\nBuild order: {order_str}"));
                if !prereq_graph.eligible_prds.is_empty() {
                    let next_str = prereq_graph
                        .eligible_prds
                        .iter()
                        .map(PrdId::as_str)
                        .collect::<Vec<_>>()
                        .join(", ");
                    text.push_str(&format!("\nNext eligible: {next_str}"));
                }
            }
            let (
                readiness,
                open_decisions,
                context,
                parse_notices,
                coverage,
                verification_warnings,
            ) = if let Some(anvil_actions::plan::PrdDisplay {
                context,
                readiness,
                decisions,
                notices,
            }) = source
            {
                text.push('\n');
                text.push_str(&render_readiness(&prd_id, &readiness));
                text.push('\n');
                text.push_str(&render_open_decisions(&prd_id, &decisions));
                for notice in &notices {
                    text.push_str(&format!(
                        "\nNotice [line {}, {}]: {}",
                        notice.line, notice.section, notice.message
                    ));
                }
                let (cov_opt, check_warnings) = verified_opt
                    .as_ref()
                    .and_then(|v| anvil_core::parse_prd(&v.markdown).ok())
                    .map(|parsed_prd| {
                        let cov = anvil_core::compute_prd_coverage(&parsed_prd);
                        let warnings =
                            inspect_prd_verification_warnings(&parsed_prd, &ws.repo_root);
                        (Some(cov), warnings)
                    })
                    .unwrap_or((None, Vec::new()));
                if let Some(ref cov) = cov_opt {
                    render_prd_coverage_text(&mut text, cov);
                }
                for warn in &check_warnings {
                    text.push_str(&format!(
                        "\nWarning [line {}, {}]: {}",
                        warn.line, warn.kind, warn.cause
                    ));
                }
                for section in &context.sections {
                    text.push_str(&format!("\n\n## {}\n", section.heading));
                    for block in &section.blocks {
                        text.push_str(&block.markdown);
                    }
                }
                (
                    Some(readiness),
                    Some(decisions.decisions),
                    Some(context),
                    notices,
                    cov_opt,
                    check_warnings,
                )
            } else {
                text.push_str("\nReadiness and open decisions unavailable. Rich context unavailable because the verified submitted source is missing, unreadable, out of date or requires redaction.");
                (None, None, None, Vec::new(), None, Vec::new())
            };
            let safe_markdown = if context.is_some() {
                verified_opt.as_ref().and_then(|v| {
                    if contains_disallowed_secret_input(&v.markdown) {
                        None
                    } else {
                        Some(v.markdown.as_str())
                    }
                })
            } else {
                None
            };
            let display_text = if contains_disallowed_secret_input(&text) {
                redact_text(&text)
            } else {
                text
            };
            let mut raw_json = json!({
                "workspace_key": ws.workspace_key,
                "prd_id": lineage.prd_id,
                "revision": lineage.current.revision,
                "approved_revision": approved_revision,
                "has_unapproved_draft": has_unapproved_draft,
                "source_sha256": lineage.current.source_sha256,
                "source_available": source_available,
                "editable_diverged": editable_diverged,
                "editable_missing": editable_missing,
                "markdown": safe_markdown,
                "base": {
                    "workspace_key": ws.workspace_key,
                    "prd_id": lineage.prd_id,
                    "expected_revision": lineage.current.revision,
                    "expected_digest": lineage.current.source_sha256,
                },
                "rich_context": context,
                "readiness": readiness,
                "open_decisions": open_decisions,
                "parse_notices": parse_notices,
                "coverage": coverage,
                "verification_warnings": verification_warnings,
                "managed_prd_path": managed_path.display().to_string(),
                "is_approval_current": approval_current,
                "prerequisites": prerequisites,
                "unmet_prerequisites": unmet_prerequisites,
                "eligible": eligible,
                "build_order": prereq_graph.topological_order,
                "eligible_prds": prereq_graph.eligible_prds,
                "lineage": lineage,
            });
            if let Some(ref draft_str) = exported_draft_path {
                raw_json["exported_draft_path"] = json!(draft_str);
            }
            if let Some(ref sidecar_str) = base_sidecar_path {
                raw_json["base_sidecar_path"] = json!(sidecar_str);
            }
            let display_json = redact_json_value_preserving_d001_fields(&raw_json, |_| true);
            Ok((display_text, display_json))
        }
        PrdCommand::List => {
            let store = super::open_lookup(ws)?;
            let mut prds = store.list_prds()?;
            let prereq_graph = store.prd_prerequisite_graph()?;
            let topo_pos: BTreeMap<&PrdId, usize> = prereq_graph
                .topological_order
                .iter()
                .enumerate()
                .map(|(idx, id)| (id, idx))
                .collect();
            prds.sort_by_key(|p| {
                (
                    topo_pos.get(&p.prd_id).copied().unwrap_or(usize::MAX),
                    p.prd_id.clone(),
                )
            });
            let any_prerequisites = prereq_graph
                .prds
                .values()
                .any(|entry| !entry.prerequisites.is_empty());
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
                let eligibility = prereq_graph.prds.get(&prd.prd_id);
                let prerequisites = eligibility
                    .map(|e| e.prerequisites.clone())
                    .unwrap_or_default();
                let unmet_prerequisites = eligibility
                    .map(|e| e.unmet_prerequisites.clone())
                    .unwrap_or_default();
                let eligible = eligibility.is_none_or(|e| e.eligible);
                let holders: Vec<_> = holders_by_prd
                    .remove(&prd.prd_id)
                    .unwrap_or_default()
                    .into_iter()
                    .collect();
                if !global.json {
                    let display_title = if !unmet_prerequisites.is_empty() {
                        let unmet_str = unmet_prerequisites
                            .iter()
                            .map(format_unmet_prerequisite)
                            .collect::<Vec<_>>()
                            .join(", ");
                        format!("{} [waiting on: {unmet_str}]", prd.title)
                    } else if any_prerequisites && eligible {
                        format!("{} [next eligible]", prd.title)
                    } else {
                        prd.title.clone()
                    };
                    rows.push(super::lookup_row(
                        prd.prd_id.as_str(),
                        &prd.status.to_string(),
                        &holders,
                        &display_title,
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
                item["prerequisites"] = json!(prerequisites);
                item["unmet_prerequisites"] = json!(unmet_prerequisites);
                item["eligible"] = json!(eligible);
                items.push(item);
            }
            if !global.json {
                if any_prerequisites && !prereq_graph.eligible_prds.is_empty() {
                    let next_str = prereq_graph
                        .eligible_prds
                        .iter()
                        .map(PrdId::as_str)
                        .collect::<Vec<_>>()
                        .join(", ");
                    rows.push(format!("Next eligible: {next_str}"));
                }
                return Ok((rows.join("\n"), Value::Null));
            }
            Ok((
                String::new(),
                json!({
                    "compact": !global.full,
                    "managed_prds_dir": ws.managed_prds_dir.display().to_string(),
                    "build_order": prereq_graph.topological_order,
                    "eligible_prds": prereq_graph.eligible_prds,
                    "prds": items,
                }),
            ))
        }
        PrdCommand::Approve { id, note, force } => {
            let store = Store::open(&ws.state_dir)?;
            let prd_id = resolve_target_prd(&store, id.as_deref().or(global.prd.as_deref()))?;
            let actor = resolve_actor(global.actor.as_deref(), "cli:prd")?;
            let inspected = store.get_prd(&prd_id)?;
            let revision_effect =
                anvil_actions::plan::preview_prd_revision_for_inspected(&store, &inspected)?;
            let authority = ApprovalAuthority::human_confirmed(actor.clone());
            let target = PrdStatus::Approved;
            let ev = anvil_actions::plan::approve_with_options(
                &store,
                &inspected,
                note,
                Some(&authority),
                force,
                actor,
                now,
            )?;
            let managed_path = ws.managed_prd_path(&prd_id);
            let coverage = store
                .load_approved_prd(&prd_id)
                .ok()
                .map(|approved| anvil_core::compute_prd_coverage(&approved.parsed));
            let mut text = match revision_effect.as_ref() {
                Some(diff) if !diff.is_empty() => {
                    format!(
                        "{}\nPRD {prd_id} -> {target}",
                        redact_text(&diff.format_summary())
                    )
                }
                _ => format!("PRD {prd_id} -> {target}"),
            };
            if let Some(ref cov) = coverage {
                render_prd_coverage_text(&mut text, cov);
            }
            let mut data = json!({
                "event_id": ev.id,
                "prd_id": prd_id,
                "status": target,
                "forced_prerequisites": force,
                "managed_prd_path": managed_path.display().to_string(),
            });
            if let Some(ref cov) = coverage {
                data["coverage"] = serde_json::to_value(cov)?;
            }
            if let Some(diff) = revision_effect {
                let raw_diff = json!(diff);
                data["revision_effect"] =
                    redact_json_value_preserving_d001_fields(&raw_diff, |_| true);
            }
            Ok((text, data))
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
    let anvil_actions::plan::PlanOutcome {
        created_tasks: created,
        existing_tasks: existing,
        updated_tasks: updated,
        notified_claimed_tasks: notified_claimed,
        withdrawn_tasks: withdrawn,
        completed_earlier_revision,
    } = if let Some(explicit_file) = args.file.as_deref() {
        let inspected = store.get_prd(&prd_id)?;
        anvil_actions::plan::require_approved(&inspected)?;
        let source_path = resolve_scoped_prd_source_file(ws, &prd_id, Some(explicit_file))?;
        let markdown = read_bounded_utf8_with_limit(&source_path, MAX_PRD_BYTES)?;
        anvil_actions::plan::plan(&store, &inspected, &markdown, args.qualify, actor, now)?
    } else {
        anvil_actions::plan::plan_approved(&store, &prd_id, args.qualify, actor, now)?
    };

    let managed_path = ws.managed_prd_path(&prd_id);
    let mut text = format!(
        "Planned PRD {prd_id}: created {} task(s), {} already existed",
        created.len(),
        existing.len()
    );
    if !updated.is_empty() {
        text.push_str(&format!(", {} updated", updated.len()));
    }
    if !notified_claimed.is_empty() {
        text.push_str(&format!(
            ", {} active notified to resubmit",
            notified_claimed.len()
        ));
    }
    if !withdrawn.is_empty() {
        text.push_str(&format!(", {} withdrawn", withdrawn.len()));
    }
    for task_id in &updated {
        if let Ok(task) = store.get_task(task_id) {
            text.push_str(&format!(
                "\nUpdated {task_id} ({}): {}",
                task.status,
                task.acceptance_criteria.join("; ")
            ));
        }
    }
    for task_id in &notified_claimed {
        text.push_str(&format!(
            "\nNotified holder of {task_id}: resubmit required against revised PRD"
        ));
    }
    for task_id in &withdrawn {
        text.push_str(&format!("\nWithdrawn {task_id}"));
    }
    for (task_id, rev) in &completed_earlier_revision {
        if let Some(rev) = rev {
            text.push_str(&format!(
                "\nCompleted {task_id} against earlier approved rev {rev}"
            ));
        }
    }
    let completed_earlier_json: Vec<Value> = completed_earlier_revision
        .iter()
        .map(|(id, rev)| json!({ "task_id": id, "approved_prd_revision": rev }))
        .collect();
    Ok((
        text,
        json!({
            "prd_id": prd_id,
            "managed_prd_path": managed_path.display().to_string(),
            "created_count": created.len(),
            "existing_count": existing.len(),
            "updated_count": updated.len(),
            "notified_claimed_count": notified_claimed.len(),
            "withdrawn_count": withdrawn.len(),
            "created_tasks": created,
            "existing_tasks": existing,
            "updated_tasks": updated,
            "notified_claimed_tasks": notified_claimed,
            "withdrawn_tasks": withdrawn,
            "completed_earlier_revision": completed_earlier_json,
        }),
    ))
}

pub(crate) fn format_unmet_prerequisite(u: &anvil_store::UnmetPrdPrerequisite) -> String {
    if u.missing {
        format!("{} (missing)", u.prd_id)
    } else if u.total_task_count == 0 {
        format!("{} (unplanned)", u.prd_id)
    } else if u.open_task_count > 0 {
        format!("{} ({} open)", u.prd_id, u.open_task_count)
    } else {
        format!("{} (unmet)", u.prd_id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
struct VerificationCheckWarning {
    line: usize,
    task_id: String,
    kind: &'static str,
    command: String,
    cause: String,
}

fn render_prd_coverage_text(text: &mut String, cov: &anvil_core::PrdCoverageReport) {
    if cov.has_any_coverage_marks {
        for task in &cov.tasks {
            if !task.uncovered.is_empty() {
                text.push_str(&format!("\nUncovered criteria ({}):", task.task_id));
                for item in &task.uncovered {
                    text.push_str(&format!("\n- [criterion {}] {}", item.index, item.text));
                }
            }
        }
    } else if let Some(ref summary) = cov.summary_line {
        text.push_str(&format!("\nCoverage: {summary}"));
    }
}

fn split_command_segments(cmd: &str) -> Vec<Vec<String>> {
    let mut segments: Vec<Vec<String>> = Vec::new();
    let mut current_seg: Vec<String> = Vec::new();
    let mut current_tok = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = cmd.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current_tok.push(ch);
            }
            continue;
        }
        if in_double {
            if ch == '"' {
                in_double = false;
            } else if ch == '\\'
                && let Some(next) = chars.next()
            {
                current_tok.push(next);
            } else {
                current_tok.push(ch);
            }
            continue;
        }
        match ch {
            '\'' => in_single = true,
            '"' => in_double = true,
            '\\' => {
                if let Some(next) = chars.next() {
                    current_tok.push(next);
                }
            }
            c if c.is_ascii_whitespace() => {
                if !current_tok.is_empty() {
                    current_seg.push(std::mem::take(&mut current_tok));
                }
            }
            ';' | '|' | '&' => {
                if !current_tok.is_empty() {
                    current_seg.push(std::mem::take(&mut current_tok));
                }
                if (ch == '|' || ch == '&') && chars.peek() == Some(&ch) {
                    let _ = chars.next();
                }
                if !current_seg.is_empty() {
                    segments.push(std::mem::take(&mut current_seg));
                }
            }
            _ => current_tok.push(ch),
        }
    }
    if !current_tok.is_empty() {
        current_seg.push(current_tok);
    }
    if !current_seg.is_empty() {
        segments.push(current_seg);
    }
    segments
}

fn is_env_assignment_token(tok: &str) -> bool {
    let Some((name, _)) = tok.split_once('=') else {
        return false;
    };
    !name.is_empty()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !name.as_bytes()[0].is_ascii_digit()
}

fn is_shell_builtin(prog: &str) -> bool {
    matches!(
        prog,
        "test"
            | "["
            | "cd"
            | "echo"
            | "printf"
            | "true"
            | "false"
            | "export"
            | "set"
            | "unset"
            | "if"
            | "then"
            | "else"
            | "elif"
            | "fi"
            | "for"
            | "while"
            | "do"
            | "done"
            | "exit"
            | "return"
            | ":"
            | "!"
    )
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn is_program_in_path(program: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(program);
        if is_executable_file(&candidate) {
            return true;
        }
        #[cfg(windows)]
        {
            let pathext =
                std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_owned());
            for ext in pathext.split(';').filter(|e| !e.is_empty()) {
                let with_ext = dir.join(format!("{program}{ext}"));
                if is_executable_file(&with_ext) {
                    return true;
                }
            }
        }
    }
    false
}

fn is_test_file_token(path_str: &str) -> bool {
    let lower = path_str.to_ascii_lowercase();
    let has_code_ext = [
        ".rs", ".py", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".go", ".sh",
    ]
    .iter()
    .any(|ext| lower.ends_with(ext));
    if !has_code_ext {
        return false;
    }
    lower.contains("tests/")
        || lower.contains("/test/")
        || lower.starts_with("test/")
        || lower.ends_with("_test.py")
        || lower.ends_with("_test.rs")
        || lower.ends_with("_tdd.rs")
        || lower.ends_with("_test.go")
        || lower.ends_with(".test.ts")
        || lower.ends_with(".test.tsx")
        || lower.ends_with(".test.js")
        || lower.ends_with(".test.mjs")
        || lower.ends_with(".spec.ts")
        || lower.ends_with(".spec.js")
}

fn cargo_test_target_exists_or_declared(
    repo_root: &Path,
    pkg: Option<&str>,
    test_name: &str,
    declared_likely_files: &BTreeSet<String>,
) -> Option<String> {
    if test_name.is_empty()
        || test_name.contains('/')
        || test_name.contains('\\')
        || test_name.contains("..")
    {
        return None;
    }
    let expected_rel = if let Some(pkg_name) = pkg {
        format!("crates/{pkg_name}/tests/{test_name}.rs")
    } else {
        format!("tests/{test_name}.rs")
    };
    let root_candidate = format!("tests/{test_name}.rs");
    if repo_root.join(&expected_rel).exists()
        || repo_root.join(&root_candidate).exists()
        || declared_likely_files.contains(&expected_rel)
        || declared_likely_files.contains(&root_candidate)
    {
        return None;
    }
    if pkg.is_none() {
        let crates_dir = repo_root.join("crates");
        if let Ok(entries) = fs::read_dir(&crates_dir) {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    let candidate = format!("crates/{name}/tests/{test_name}.rs");
                    if repo_root.join(&candidate).exists()
                        || declared_likely_files.contains(&candidate)
                    {
                        return None;
                    }
                }
            }
        }
    }
    Some(expected_rel)
}

fn inspect_prd_verification_warnings(
    parsed: &anvil_core::ParsedPrd,
    repo_root: &Path,
) -> Vec<VerificationCheckWarning> {
    let mut declared_likely_files: BTreeSet<String> = BTreeSet::new();
    for task in &parsed.tasks {
        for raw_file in &task.likely_files {
            if let Ok(norm) = anvil_core::normalize_conflict_path(raw_file) {
                declared_likely_files.insert(norm);
            }
        }
    }

    let mut warnings = Vec::new();
    for task in &parsed.tasks {
        for check in &task.verification_checks {
            for seg in split_command_segments(&check.command) {
                let mut idx = 0usize;
                while idx < seg.len() && is_env_assignment_token(&seg[idx]) {
                    idx += 1;
                }
                if idx < seg.len() && seg[idx] == "env" {
                    idx += 1;
                    while idx < seg.len()
                        && (seg[idx].starts_with('-') || is_env_assignment_token(&seg[idx]))
                    {
                        if seg[idx] == "-u" && idx + 1 < seg.len() {
                            idx += 2;
                        } else {
                            idx += 1;
                        }
                    }
                }
                if idx >= seg.len() {
                    continue;
                }
                let prog = &seg[idx];
                if !is_shell_builtin(prog) {
                    if prog.contains('/') || prog.contains('\\') {
                        let candidate = Path::new(prog);
                        let resolved = if candidate.is_absolute() {
                            candidate.to_path_buf()
                        } else {
                            repo_root.join(candidate)
                        };
                        let declared = anvil_core::normalize_conflict_path(prog)
                            .ok()
                            .is_some_and(|n| declared_likely_files.contains(&n));
                        if !resolved.exists() && !declared {
                            warnings.push(VerificationCheckWarning {
                                line: check.line,
                                task_id: task.id.to_string(),
                                kind: "unavailable_program",
                                command: check.command.clone(),
                                cause: format!("program `{prog}` was not found"),
                            });
                        }
                    } else if !is_program_in_path(prog) {
                        warnings.push(VerificationCheckWarning {
                            line: check.line,
                            task_id: task.id.to_string(),
                            kind: "unavailable_program",
                            command: check.command.clone(),
                            cause: format!("program `{prog}` is not installed on PATH"),
                        });
                    }
                }

                let args = &seg[idx + 1..];
                if prog == "cargo"
                    && matches!(args.first().map(String::as_str), Some("test" | "nextest"))
                {
                    let mut pkg: Option<&str> = None;
                    let mut test_targets: Vec<&str> = Vec::new();
                    let mut j = 0usize;
                    while j < args.len() {
                        match args[j].as_str() {
                            "-p" | "--package" if j + 1 < args.len() => {
                                pkg = Some(args[j + 1].as_str());
                                j += 2;
                            }
                            "--test" if j + 1 < args.len() => {
                                test_targets.push(args[j + 1].as_str());
                                j += 2;
                            }
                            tok if tok.starts_with("--package=") => {
                                pkg = tok.strip_prefix("--package=");
                                j += 1;
                            }
                            tok if tok.starts_with("--test=") => {
                                if let Some(name) = tok.strip_prefix("--test=") {
                                    test_targets.push(name);
                                }
                                j += 1;
                            }
                            "--" => break,
                            _ => j += 1,
                        }
                    }
                    for target in test_targets {
                        if let Some(missing) = cargo_test_target_exists_or_declared(
                            repo_root,
                            pkg,
                            target,
                            &declared_likely_files,
                        ) {
                            warnings.push(VerificationCheckWarning {
                                line: check.line,
                                task_id: task.id.to_string(),
                                kind: "missing_test_file",
                                command: check.command.clone(),
                                cause: format!(
                                    "test file `{missing}` does not exist and is not listed in any task's likely files"
                                ),
                            });
                        }
                    }
                } else {
                    for tok in args {
                        if tok.starts_with('-')
                            || tok.contains('*')
                            || tok.contains('?')
                            || tok.contains("://")
                        {
                            continue;
                        }
                        let clean_path = tok.split("::").next().unwrap_or(tok);
                        if !is_test_file_token(clean_path) {
                            continue;
                        }
                        if let Ok(norm) = anvil_core::normalize_conflict_path(clean_path)
                            && !repo_root.join(&norm).exists()
                            && !declared_likely_files.contains(&norm)
                        {
                            warnings.push(VerificationCheckWarning {
                                line: check.line,
                                task_id: task.id.to_string(),
                                kind: "missing_test_file",
                                command: check.command.clone(),
                                cause: format!(
                                    "test file `{norm}` does not exist and is not listed in any task's likely files"
                                ),
                            });
                        }
                    }
                }
            }
        }
    }
    warnings
}
