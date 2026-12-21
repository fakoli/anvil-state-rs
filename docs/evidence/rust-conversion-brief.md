# Evidence Brief: Rewriting Anvil State in Rust

Every metric, architectural count, and cutover result cited in [Rewriting Anvil State in Rust](../blog/rewriting-anvil-in-rust.md) and [Why Rust](../concepts/why-rust.md) is anchored to a tracked file or CI-enforced gate in `fakoli/anvil-state-rs`.

## 1. Workspace & Safety Invariants

| Claim | Verified Value | Source Artifact |
| --- | --- | --- |
| Workspace crate count | `8` crates (`anvil-core`, `anvil-store`, `anvil-git`, `anvil-protocol`, `anvil-actions`, `anvil-mcp`, `anvil-server`, `anvil-cli`) | `Cargo.toml` |
| Rust edition & MSRV | Edition `2024`, MSRV `1.89` | `Cargo.toml` |
| License | `MIT OR Apache-2.0` | `Cargo.toml` |
| Unsafe code policy | `unsafe_code = "forbid"` | `Cargo.toml` |
| Exported stdio MCP tools | `12` tools (`TOTAL_TOOL_COUNT = 12`) | `crates/anvil-mcp/src/lib.rs` |
| Offline CLI crate boundary | Zero `reqwest`, `oauth2`, `anvil-sync`, or `anvil-llm` in `anvil-cli` | `.github/workflows/ci.yml` |

## 2. Release CI Performance Budgets

All six latency budgets below are enforced single-threaded (`--release --exact --test-threads=1`) in `.github/workflows/ci.yml` on Linux runners:

| Metric | Budget | Enforcing Test |
| --- | --- | --- |
| CLI cold start (`anvil-rs`) | `< 10 ms` | `crates/anvil-cli/tests/cli_tdd.rs` |
| Warm stdio MCP round-trip (p95) | `< 20 ms` | `crates/anvil-cli/tests/mcp_cli_tdd.rs` |
| 1,000-task board snapshot | `< 50 ms` | `crates/anvil-server/tests/snapshot_perf_tdd.rs` |
| 50,000-event board snapshot | `< 50 ms` | `crates/anvil-server/tests/snapshot_perf_tdd.rs` |
| 50,000-event CLI `status` / `next` / `claim` | `< 250 ms` | `crates/anvil-cli/tests/large_log_tdd.rs` |
| Batched 1,000-task plan + hash-chain replay | `< 1,000 ms` | `crates/anvil-store/tests/store_tdd.rs` |

## 3. Automatic Proof & Container Qualification

| Metric | Verified Value | Source Artifact |
| --- | --- | --- |
| CI-executed proof cases (CLI + MCP) | `22` cases | `docs/proof.md`, `docs/proof-cases.md` |
| Container compressed layer sum | `<= 60 MiB` | `docs/container-deployment.md` |
| Container warm RSS (30s after 100 reads) | `<= 32 MiB` | `docs/container-deployment.md` |
| Container startup-to-health p95 | `<= 250 ms` | `docs/container-deployment.md` |
| Lingering acceptance containers | `0` | `docs/container-deployment.md` |

## 4. Recorded Linux Workstation Cutover Trial

Recorded in `docs/cutover-trial.json` (release commit `96e6e17f`, recorded `2026-12-15T07:18:00Z`):

| Dimension | Verified Result | Notes / Conditions |
| --- | --- | --- |
| Single-agent trials | `4` harnesses (`claude-code`, `codex`, `antigravity`, `pi`), `2` tasks completed each, `0` help calls, `doctor_exit_code = 0` | Pre/post-edit hooks observed on `claude-code` (`3` calls each); MCP + instructions verified on all `4` harnesses. |
| Concurrent multi-agent trial | `2` tasks completed (`claude-code` + `antigravity`), `0` overlapping claims, `0` duplicate completions | Verified exclusive claim leasing and isolated worktrees across two distinct agent vendors. |
| PRD carry & parse trial | `182` PRDs tested across `10` projects, `182` parsed (`0` carry failures, `0` parse failures) | Plain Markdown PRDs parsed cleanly without state-database conversion. |

## 5. Honest Scope & Conditions

- Budgets above are enforced on Linux CI runners; macOS and Windows write-fsync SLOs are tracked separately in `.github/workflows/ci.yml` and `docs/ci-reliability.md`.
- No synthetic head-to-head Python-vs-Rust multiplier is fabricated here; every figure above is a directly verifiable gate or recorded receipt in this repository.
