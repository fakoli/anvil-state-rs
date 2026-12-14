# Project: Release v0.5 Cutover Fixture

## Summary

Operators coordinate release cutover specifications using dotted version
identifiers across commands, managed files, and qualified tasks.

## Release

**Version:** 0.5.0
**Tag:** v0.5-cutover

## Goals

- Allow dotted version slugs such as `v0.5-cutover` while rejecting traversal
  segments and malformed dot boundaries.

## Non-Goals

- Do not normalize dots into dashes or collapse distinct PRD identifiers.

## Requirements

- R001: Accept dotted PRD identifiers in commands, managed filenames, and
  qualified task IDs while keeping dot and dash distinct.
- R002: Reject leading dots, trailing dots, adjacent dots, and path separators
  before any write.

## Features

### F001: Dotted PRD identifiers

**Requirements:** R001, R002

Support dotted version slugs consistently across validation and storage.

## Tasks

### T001: Validate dotted PRD identifiers

**Feature:** F001
**Priority:** high
**Likely files:** `crates/anvil-core/src/ids.rs`, `crates/anvil-store/src/prd_store.rs`
**Acceptance criteria:**
- When `v0.5-cutover` and `v0-5-cutover` coexist, each keeps its own managed filename.
- When an identifier starts or ends with a dot or contains `..`, validation rejects it.
**Verification:**
- `cargo test --locked -p anvil-core --test ids_tdd`
