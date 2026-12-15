#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;

use anvil_core::{TaskId, TaskStatus, diff_prd_revisions, parse_prd};

const BASE_PRD: &str = "\
# Project: Revision Diff Demo

## Summary

Initial summary text.

## Goals

- Keep revision previews accurate.

## Requirements

- R001: Preview task changes cleanly.

## Features

### F001: Preview
**Requirements:** R001

## Tasks

### T001: Implement parser
**Feature:** F001
**Priority:** high
**Acceptance criteria:**
- Parser accepts valid input.
**Verification:**
- `cargo test`

### T002: Wire CLI command
**Feature:** F001
**Priority:** medium
**Acceptance criteria:**
- CLI prints summary.
**Verification:**
- `cargo test`
";

#[test]
fn t003_criterion_change_shows_old_and_new_text_with_current_state() {
    let old = parse_prd(BASE_PRD).unwrap();
    let updated_md = BASE_PRD.replace(
        "- Parser accepts valid input.",
        "- Parser accepts valid input and rejects malformed labels.",
    );
    let new = parse_prd(&updated_md).unwrap();

    let mut statuses = BTreeMap::new();
    statuses.insert(TaskId::new("T001").unwrap(), TaskStatus::InProgress);
    statuses.insert(TaskId::new("T002").unwrap(), TaskStatus::Done);

    let diff = diff_prd_revisions(&old, &new, &statuses);
    assert!(!diff.is_empty());
    assert!(diff.added.is_empty());
    assert!(diff.removed.is_empty());
    assert_eq!(diff.changed.len(), 1);

    let item = &diff.changed[0];
    assert_eq!(item.task_id.as_str(), "T001");
    assert_eq!(item.status, Some(TaskStatus::InProgress));
    assert_eq!(item.changes.len(), 1);
    assert_eq!(item.changes[0].field, "acceptance_criteria");
    assert_eq!(item.changes[0].old, "Parser accepts valid input.");
    assert_eq!(
        item.changes[0].new,
        "Parser accepts valid input and rejects malformed labels."
    );

    let rendered = diff.format_summary();
    assert!(rendered.contains("T001 [in_progress]"));
    assert!(rendered.contains("Parser accepts valid input."));
    assert!(rendered.contains("Parser accepts valid input and rejects malformed labels."));
}

#[test]
fn t003_reused_id_with_different_title_and_criteria_is_both_removal_and_addition() {
    let old = parse_prd(BASE_PRD).unwrap();
    let reused_md = BASE_PRD
        .replace(
            "### T002: Wire CLI command",
            "### T002: Build telemetry sink",
        )
        .replace(
            "- CLI prints summary.",
            "- Telemetry sink writes structured JSON.",
        );
    let new = parse_prd(&reused_md).unwrap();

    let mut statuses = BTreeMap::new();
    statuses.insert(TaskId::new("T002").unwrap(), TaskStatus::Ready);

    let diff = diff_prd_revisions(&old, &new, &statuses);
    assert!(diff.changed.is_empty());
    assert_eq!(diff.removed.len(), 1);
    assert_eq!(diff.removed[0].task_id.as_str(), "T002");
    assert_eq!(diff.removed[0].title, "Wire CLI command");
    assert_eq!(diff.removed[0].status, Some(TaskStatus::Ready));

    assert_eq!(diff.added.len(), 1);
    assert_eq!(diff.added[0].task_id.as_str(), "T002");
    assert_eq!(diff.added[0].title, "Build telemetry sink");
    assert_eq!(
        diff.added[0].acceptance_criteria,
        vec!["Telemetry sink writes structured JSON.".to_owned()]
    );
}

#[test]
fn t003_prose_only_intro_change_returns_empty_affected_task_list() {
    let old = parse_prd(BASE_PRD).unwrap();
    let prose_only = BASE_PRD.replace(
        "Initial summary text.",
        "Expanded introduction explaining background context and motivation.",
    );
    let new = parse_prd(&prose_only).unwrap();

    let statuses = BTreeMap::new();
    let diff = diff_prd_revisions(&old, &new, &statuses);
    assert!(diff.is_empty());
    assert!(diff.added.is_empty());
    assert!(diff.changed.is_empty());
    assert!(diff.removed.is_empty());
}

#[test]
fn t003_added_and_removed_tasks_carry_qualified_status_lookup() {
    let old = parse_prd(BASE_PRD).unwrap();
    let revised_md = "\
# Project: Revision Diff Demo

## Summary

Initial summary text.

## Goals

- Keep revision previews accurate.

## Requirements

- R001: Preview task changes cleanly.

## Features

### F001: Preview
**Requirements:** R001

## Tasks

### T001: Implement parser
**Feature:** F001
**Priority:** high
**Acceptance criteria:**
- Parser accepts valid input.
**Verification:**
- `cargo test`

### T003: Add regression test
**Feature:** F001
**Priority:** low
**Acceptance criteria:**
- Regression suite passes.
**Verification:**
- `cargo test`
";
    let new = parse_prd(revised_md).unwrap();

    let mut statuses = BTreeMap::new();
    statuses.insert(TaskId::new("demo:T002").unwrap(), TaskStatus::Done);

    let diff = diff_prd_revisions(&old, &new, &statuses);
    assert_eq!(diff.added.len(), 1);
    assert_eq!(diff.added[0].task_id.as_str(), "T003");
    assert_eq!(diff.removed.len(), 1);
    assert_eq!(diff.removed[0].task_id.as_str(), "T002");
    assert_eq!(diff.removed[0].status, Some(TaskStatus::Done));
}

#[test]
fn f011_cross_prd_dependency_prefix_change_detected() {
    let base_md = "\
# Cross PRD Diff

## Summary

Cross-PRD dependency prefix diff test.

## Goals

- Detect cross-PRD dependency prefix edits.

## Requirements

- R001: Track cross-PRD dependency prefixes.

## Features

### F001: Deps
**Requirements:** R001

## Tasks

### T001: Wire client
**Feature:** F001
**Priority:** high
**Acceptance criteria:**
- Client connects cleanly.
**Verification:**
- `cargo test`
";
    let mut old = parse_prd(base_md).unwrap();
    let mut new = parse_prd(base_md).unwrap();
    old.tasks[0].dependencies = vec![TaskId::new("auth:T001").unwrap()];
    new.tasks[0].dependencies = vec![TaskId::new("billing:T001").unwrap()];
    let diff = diff_prd_revisions(&old, &new, &BTreeMap::new());
    assert_eq!(diff.changed.len(), 1);
    let dep_change = diff.changed[0]
        .changes
        .iter()
        .find(|c| c.field == "dependencies")
        .unwrap();
    assert_eq!(dep_change.old, "auth:T001");
    assert_eq!(dep_change.new, "billing:T001");
}
