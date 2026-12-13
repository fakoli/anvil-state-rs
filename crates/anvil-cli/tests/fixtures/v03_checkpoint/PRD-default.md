# Project: Checkpoint Fixture

## Summary

Clean-slate sample PRD for CLI integration tests.

## Goals

- Deliver deterministic planning and verification.

## Non-Goals

- No external network calls.

## Assumptions

### A001: Local verification runs offline.

**Rationale:** Deterministic execution keeps tests fast.

**Requirements:** R001

## Requirements

- R001: Implement deterministic CLI workflow commands with strict proof verification.

## Acceptance Criteria

- All verification commands pass cleanly.

## Features

### F001: Core Workflow

End-to-end CLI workflow.

**Requirements:** R001

## Tasks

### T001: Build core module

**Feature:** F001
**Priority:** high
**Likely files:** src/core.rs

Implement core functionality.

**Acceptance criteria:**

- Core module passes deterministic verification.

**Verification:**

- `printf 'core-ok'`

### T002: Wire CLI consumer

**Feature:** F001
**Priority:** medium
**Likely files:** src/cli.rs
**Dependencies:** T001

Wire CLI command into consumer.

**Acceptance criteria:**

- CLI consumer passes deterministic verification.

**Verification:**

- `printf 'cli-ok'`
