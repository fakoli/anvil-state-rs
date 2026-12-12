# Rich Fragment Fixture PRD

## Summary

A rich Markdown PRD fixture exercising tables, fenced code blocks, blockquotes, Mermaid diagrams, and custom narrative subsections alongside structured features and tasks.

> Note: Foreign Python proofs and approvals must be preserved as attributed history rather than native Rust proof records.

## Goals

- Convert pinned Python v28 project records into native Rust staged state.
- Preserve rich Markdown fragments verbatim without breaking parser round-trips.

## Architecture Notes

| Layer | Responsibility | Guarantee |
| --- | --- | --- |
| Reader | Isolated scratch SQLite v28 extraction | Zero writes to legacy source |
| Converter | Native Rust `Store` API materialization | Zero foreign SQLite/event bytes installed |
| Provenance | Attributed history and ID mapping bundle | Traceable non-authoritative history |

```mermaid
flowchart LR
  Source["Legacy Python v28"] --> Scratch["Isolated Scratch Copy"]
  Scratch --> Staged["Unactivated Rust v2 Stage"]
```

```rust
// Example fenced Rust fragment preserved verbatim in managed PRD source.
pub fn verify_digest(a: &str, b: &str) -> bool {
    a == b
}
```

## Requirements

- R001: Selected PRD source bytes, task dependencies, configuration meaning, and associated artifacts survive conversion with traceable provenance.
- R002: Foreign proof records, unknown fields, missing artifacts, and outside-selection dependencies are reported explicitly and block unsafe activation.

## Features

### F001: Pinned Python v28 Conversion

Convert pinned Python v28 project snapshots into native staged Rust state with attributed provenance.

**Requirements:** R001, R002

## Tasks

### T001: Convert base PRD and core task

**Feature:** F001
**Priority:** high
**Likely files:** src/lib.rs, src/convert.rs

Convert the foundational task with preserved ID and verification contract.

**Acceptance criteria:**

- When converted, then native Rust `state.db` and `events.jsonl` are built through Rust APIs.

**Verification:**

- `cargo test --locked -p anvil-cli --test import_tdd`

### T002: Convert dependent follow-up task

**Feature:** F001
**Priority:** medium
**Depends on:** T001
**Likely files:** src/provenance.rs

Convert a dependent task preserving topological dependency closure.

**Acceptance criteria:**

- When converted, then upstream dependency links survive intact.

**Verification:**

- `cargo test --locked -p anvil-cli --test import_tdd`
