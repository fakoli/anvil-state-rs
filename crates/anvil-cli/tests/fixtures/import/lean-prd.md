# Lean Fixture PRD

## Summary

A minimal lean PRD fixture verifying that lean documents without tasks or features survive Python v28 import byte-for-byte and remain parseable in Rust.

## Goals

- Preserve exact UTF-8 source bytes and SHA-256 digests across import.
- Keep lean PRD documents parseable without requiring synthetic task sections.

## Requirements

- R001: Lean PRD source bytes must survive Python v28 import with identical SHA-256 digest.
- R002: Imported lean PRDs must re-parse cleanly with the native Rust PRD parser.
