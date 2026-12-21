# Optional Harness Observations (`anvil.observations.v1`)

Harness developers can supply an optional, local UTF-8 JSON Lines (`.jsonl`)
file of stage and queue observations to supplement Anvil's native event
timeline. Collection stays outside `anvil-rs`: observations are strictly
untrusted, local, read-only inputs that never mutate Anvil state, never create
proof or acceptance records, and never open external references.

## Limits and fail-closed rules

- **Maximum file size:** 8 MiB (`8,388,608` bytes).
- **Maximum record size:** 16 KiB (`16,384` bytes) per JSONL line.
- **Maximum tasks per report:** 32 distinct tasks.
- **Maximum observations per report:** 10,000 validated records.
- **Strict allowlist:** Unknown keys, raw transcript/message/prompt fields,
  shell commands, filesystem paths, URLs, personal `@` identifiers, tailnet
  hostnames, and secrets fail closed without returning partial totals.
- **Deduplication:** Identical `(observation_id, payload)` records collapse to
  one observation; conflicting duplicate `observation_id` values fail closed.
- **Provenance:** Every record carries `provenance: "reported"`. A reported
  `approved` outcome never implies or creates native acceptance.
- **Optionality:** If no observation file is supplied or an optional file is
  missing on disk, native Anvil timeline data remains usable and the report
  marks `unavailable_not_found`.

## Record schema (`schema_version = 1`)

Each non-empty UTF-8 line is a single JSON object with the following allowlisted
fields:

| Field | Required | Type / Constraints |
| --- | --- | --- |
| `schema_version` | Yes | Integer `1` |
| `observation_id` | Yes | Safe opaque ID (`<= 128` bytes, no paths/URLs/whitespace/`@`) |
| `project_id` | Yes | Canonical `ProjectId` matching the current workspace |
| `provenance` | Optional | `"reported"` (default and only accepted value) |
| `kind` | Yes | `dispatch`, `slot_capacity`, `resource_wait`, `review_attempt`, `ci_attempt`, `pr_opened`, `candidate_published`, `integration` |
| `source` | Yes | Safe opaque source identifier (e.g. `anvil-review`, `github-actions`, `codex-harness`) |
| `run_id` | Yes | Safe opaque run identifier |
| `task_attempts` | Yes | Non-empty array (`1..=32`) of `{ task_id, prd_id?, claim_id?, generation? }` |
| `head_sha` | Optional | Full 40-character lowercase hex Git commit SHA |
| `queued_at`, `started_at`, `finished_at` | Optional | Canonical RFC 3339 UTC timestamps ending in `Z` |
| `outcome` | Yes | `queued`, `running`, `passed`, `execution_failed`, `cancelled`, `superseded`, `changes_requested`, `approved`, `merged`, `published`, `blocked`, `unknown` |
| `agent_role`, `harness` | Optional | Safe opaque identifiers |
| `slot_capacity` | Optional | `{ used_slots, max_slots }` with `max_slots >= 1` and `used_slots <= max_slots` |
| `wait_reason` | Optional | `slot_unavailable`, `dependency`, `ci_runner`, `review_slot`, `rate_limit`, `human_gate`, `other` |
| `review_stage`, `review_round` | Optional | Safe opaque stage ID; 1-based round integer |
| `ci_attempt` | Optional | 1-based CI attempt integer |
| `change_reason` | Optional | `initial`, `review_fix`, `ci_fix`, `rebase`, `recovery`, `other` |
| `finding_ids` | Optional | Array (`<= 64`) of safe opaque finding IDs |
| `recovery_ref`, `case_id`, `artifact_id` | Optional | Safe opaque reference IDs (never opened by Anvil) |
| `pr_number` | Optional | 1-based pull request number |
| `closing_disposition_ref`, `followup_ids` | Optional | Safe opaque disposition ID; array (`<= 32`) of safe follow-up IDs |
| `token_delta` | Optional | `{ input_tokens, cached_input_tokens, output_tokens }` where `input_tokens` is inclusive and `cached_input_tokens <= input_tokens` |

Stale observations whose `head_sha` differs from a task's current candidate are
retained with their original `head_sha` and flagged in `diagnostics`
(`stale_candidate_head`). Missing timestamps and non-monotonic clocks are
reported explicitly in `diagnostics` without inventing timestamps or computing
negative durations.

## Synthetic writer example

The following standalone Python example emits a valid synthetic two-line
`anvil.observations.v1` JSONL file for local coordinator analysis:

```python
import json

records = [
    {
        "schema_version": 1,
        "observation_id": "obs-dispatch-001",
        "project_id": "prj-demo-timeline",
        "kind": "dispatch",
        "source": "codex-harness",
        "run_id": "run-demo-01",
        "task_attempts": [
            {
                "task_id": "T001",
                "claim_id": "CLM-000000000001",
                "generation": 1,
            }
        ],
        "head_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "queued_at": "2026-12-20T10:00:00Z",
        "started_at": "2026-12-20T10:00:05Z",
        "finished_at": "2026-12-20T10:01:05Z",
        "outcome": "passed",
        "agent_role": "implementer",
        "harness": "codex",
        "slot_capacity": {"used_slots": 2, "max_slots": 4},
        "token_delta": {
            "input_tokens": 1200,
            "cached_input_tokens": 400,
            "output_tokens": 300,
        },
    },
    {
        "schema_version": 1,
        "observation_id": "obs-review-r1",
        "project_id": "prj-demo-timeline",
        "kind": "review_attempt",
        "source": "anvil-review",
        "run_id": "run-rev-01",
        "task_attempts": [{"task_id": "T001"}],
        "head_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "queued_at": "2026-12-20T10:01:10Z",
        "started_at": "2026-12-20T10:01:15Z",
        "finished_at": "2026-12-20T10:02:00Z",
        "outcome": "changes_requested",
        "review_stage": "verifier_judge",
        "review_round": 1,
        "finding_ids": ["F001"],
        "case_id": "case-pr-221",
        "pr_number": 221,
    },
]

with open("observations.jsonl", "w", encoding="utf-8") as handle:
    for row in records:
        handle.write(json.dumps(row, separators=(",", ":")) + "\n")
```
