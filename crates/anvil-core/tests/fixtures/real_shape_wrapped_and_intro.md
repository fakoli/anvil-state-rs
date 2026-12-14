# Project: Plan Fidelity Fixture

## Summary

Teams author specifications with wrapped prose, nested checklists, and
short introductory notes before structured sections.

## Goals

Introductory note in goals that is not a bullet.

- Keep wrapped requirement and criterion text intact across multiple lines
  without dropping continuations or nested examples.
- Report every unused paragraph with its original 1-based line number.

## Architecture & Technical Constraints

Refer to [Summary](#summary) for the high-level scope. Parsers return
`Result<Draft, Error>` values without silently discarding prose.

## Requirements

Requirements below cover bullet wrapping and unused-text reporting.

- R001: Keep the full text of wrapped bullets
  across three lines so nothing is truncated
  when authors wrap at eighty columns.
  - Preserve nested bullet details
  - Preserve second nested detail

  ```json
  {"wrapped": true, "nested": 2}
  ```
- R002: Report unclaimed paragraphs with their original line numbers.

## Features

Features group the parser work into reviewable slices.

### F001: Wrapped text and notices

**Requirements:** R001, R002

Preserve wrapped bullets and report unused paragraphs.

## Tasks

Tasks below execute in dependency order.

### T001: Preserve wrapped criteria and notices

**Feature:** F001
**Priority:** high
**Likely files:** `crates/anvil-core/src/prd_parser.rs`
**Acceptance criteria:**
- When a criterion wraps over three lines
  with additional context on line two
  and completion details on line three, the parser keeps all lines.
  - Nested check one
  - Nested check two

  ```text
  expected-output: ok
  ```
- When an introductory paragraph appears before tasks, a notice reports its line number.
**Verification:**
- `cargo test --locked -p anvil-core --test prd_parser_tdd`

## Appendix

Supplemental background paragraph not claimed by any structured section.
