# PRD authoring and recovery

Use the same conversation for a small edit and a release plan. Start with
the person, the problem and the outcome. Add detail when it changes what
someone will build, test or roll back.

## Start a draft

Create a draft offline with an unused filename. To check its readiness,
parse the draft and inspect the saved revision as shown below.

```sh
anvil-rs prd template --profile rich --title "Draft recovery" --output draft.md
```

Omit `--output` to print the Markdown. Replacing an existing regular file
requires `--force`. The template command refuses symlinks even with that flag.
If you need a fresh draft, use another filename.

A generated template contains questions. A successful assessment can still
return findings in `data.readiness.findings`. Replace each prompt with a decision
or remove an optional section that does not apply. Leave unanswered targets
open for the owner. A made-up number can mislead the team even if it passes
a rubric.

| Profile | When to use it | What to expect |
| --- | --- | --- |
| `lean` | A small change with a known audience | The template starts with a title, summary, goals and requirements. Assessment still asks about missing boundaries and risks. |
| `standard` | The usual starting point | Adds non-goals, acceptance criteria and risks. Checks related sections together and flags empty architecture guidance when present. |
| `rich` | A change with design, measurement or rollout decisions | Adds six optional sections. Assessment also asks for measurable targets, security and migration constraints, failure handling and rollback. |

Template generation and assessment default to `standard`, including for
versioned PRDs. Choose the assessment profile separately from the template.
Use `anvil-rs prd show --help` to inspect the assessment options.
MCP exposes `parse_prd` and `show_prd` for reading a PRD into the workspace and inspecting its current revision.

## One interview for `start-prd` and `prd`

This repository's interview guide covers both starting and revising a PRD.
Installed plugins have their own release process.

1. **Name the change.** Who is trying to do what? What happens today, and
   what will they be able to observe after the change? Write a title, a
   summary, a concrete goal and a numbered requirement such as `R001`.
2. **Draw the boundary.** What stays out of scope? Ask for one success
   case, one failure or empty state and the biggest risk. Record acceptance
   criteria as outcomes someone can check. A small change can stop here.
3. **Offer the questions that matter.** For a new workflow, walk through
   the user's steps. For a migration, ask what must survive. For a risky
   launch, agree on a signal and when to revert. Use the relevant headings
   below and skip questions the existing draft already answers.
4. **Read back the decisions.** Separate firm requirements from optional
   examples. Resolve conflicting answers with the owner. Assess again,
   review the remaining advisories and get explicit approval before execution.

### Plan for parallel work and verification

Describe which tasks genuinely depend on one another and which files they
share. Give each task an observable result. When one task depends on another
(for example, `T002` depending on `T001`), include a verification check that
exercises their combined interaction rather than testing each task only in
isolation — for instance, a save and a review can each pass alone while a
concurrent edit invalidates the reviewer's decision, so `T002`'s check runs the
two-writer conflict test (`cargo test --test prd_lineage_tdd`).

Optionally link each verification command to the 1-based acceptance criteria it
proves by ending the bullet with `(covers 1, 3)` — for example:

```markdown
**Verification:**
- `cargo test --locked -p anvil-core --test prd_parser_tdd` (covers 1, 3)
```

Coverage marks are advisory and never block parsing or approval. When a PRD uses
`(covers ...)`, `anvil-rs prd show`, `anvil-rs packet`, and task review display
any uncovered criteria; when no coverage marks are present, `prd show` groups
uncovered criteria into a single summary line. `prd show` also warns (with line
number and cause) if a verification command names a missing test file that no
task lists in `**Likely files:**` or a program that is not installed.

Keep known failures visible during execution. The PRD template intentionally
provides **no field for deferring a defect** and no list of suggested
limitations to fill in: a limitation note cannot satisfy a failed acceptance
criterion. See the canonical [delivery terms](architecture.md#delivery-terms)
in the [architecture guide](architecture.md) — [readiness](architecture.md#readiness),
[claim](architecture.md#claim), [proof](architecture.md#proof),
[task completion](architecture.md#task-completion), [integration](architecture.md#integration),
and the proposed [closing review](architecture.md#closing-review),
[follow-up](architecture.md#follow-up), and [verified resolution](architecture.md#verified-resolution)
— for how independent work continues while an affected task needs attention.

### Optional level-two headings

Use `##` and one spelling per row. A canonical heading and its alias in the
same PRD count as a duplicate. Keep each rich section body within 32 KiB
of UTF-8. Markdown headings inside fenced examples stay part of the example.

| Heading | Also accepted | Ask the owner |
| --- | --- | --- |
| Problem Statement | Problem Statement & Why Now | What changed, and what does the current problem cost? |
| Target Users & Journeys | Target Users & User Journeys | Who takes each step, from the trigger to the result? |
| Success Metrics & KPIs | — | What will you measure, against which target and over what period? |
| Architecture & Technical Constraints | Architecture, Security & Migration Constraints | Who has access, and what must survive an upgrade? |
| Edge Cases & Failure Modes | — | What happens on invalid input, interruption or a stale save? |
| Rollout, Observability & Rollback | — | Who goes first, what will you watch and when will you revert? |

### Design fragments and work packets

Use an H3 (`###`) to start a fragment. Put `**Requirements:** R001, R002`
directly below it to limit the fragment to tasks whose owning feature
references either ID. Declare each ID in `## Requirements`. Scope ends at
the next H3 or H2. Unscoped
fragments and the section introduction apply globally.

All applicable architecture blocks are mandatory. In another rich section,
add `**Required:** true` directly below the H3 or after its requirements
paragraph to make the fragment mandatory. Keep both markers before the prose.
Fence trees, code, request bodies and diagrams to retain indentation and
literal source. The editor displays diagrams as text.

CLI `packet` and MCP `get_packet` include applicable non-goals,
accepted decisions and mandatory fragments in full. Only optional excerpts
share the **2,048-byte lightweight** or **8,192-byte full** allowance,
including omission markers. Matching optional blocks come before global
ones. The total can exceed the allowance. If a required instruction cannot
travel intact, packet generation fails. Correct the source before retrying.

In the packet, `mandatory_context_bytes` plus `optional_context_bytes` equals
`packet_context_bytes`. Check `omitted_optional_items` for skipped optional
material. The counters cover the context portion of the packet.

Use repository-relative paths or HTTPS links without credentials. Avoid
absolute paths, parent traversal and executable schemes. Parsing, packet
generation and preview do not fetch or embed linked files. Workbench shows
repository paths as text and HTTPS destinations as links. Replay preserves
the reference alone. For evidence that must stay reproducible, use a
commit-pinned URL or record a SHA-256 digest of the referenced file.

## Try the worked examples

For each example, create a new temporary directory outside existing projects.
Enter that directory and copy one example into a new `draft.md`. You can
try the examples without creating a Git repository.

Run the whole block together. It overrides inherited state settings, disables
catalog enrollment and stops on any error, including an existing state
directory or Git repository. It initializes local Rust state, saves the
**lean** example as a managed revision, assesses it and shows its source digest.

```sh
(
  set -e
  unset ANVIL_PRD
  export ANVIL_RS_STATE_DIR="$PWD/.anvil-rs" ANVIL_WEB_AUTO_ENROLL=0
  test ! -e .git
  mkdir -m 700 "$ANVIL_RS_STATE_DIR"
  anvil-rs init --layout local
  anvil-rs prd parse --file draft.md
  anvil-rs prd show --profile lean --json
  anvil-rs prd show --json
)
```

For the **rich** example, change the assessment flag to `--profile rich`.
Expect an empty findings array for each completed example. Compare
`data.source_sha256` in assessment and inspection to confirm the same
source. If the managed file has changed outside Anvil, inspect the changes
and parse the intended revision before relying on rich details.

In Workbench, open **Edit PRD** to expand the saved fragments and switch
readiness profiles. Markdown is the editable source. Save your draft for
updated details. If another writer saved first, compare versions before
retrying or discarding local work.

### Lean example

<!-- example:lean -->
````markdown
# Project: Recent drafts

## Summary
Editorial team members need to find their last saved draft when they
reopen the editor.

## Goals
- Display the most recently saved draft first.

## Non-Goals
- Searching across other authors' drafts.

## Requirements
- R001: Editors see their drafts in descending order of last save time.

## Acceptance Criteria
- When an editor saves A and then B, the list shows B before A.
- When the list is empty, the editor sees a link to create a draft.

## Risks
- Two drafts can share a timestamp. Break ties by ascending draft ID.
````

### Rich example

The pilot target and links below are illustrative. The layout applies to
R001, the save contract to R002 and the required conflict diagram to either.

<!-- example:rich -->
````markdown
# Project: Draft recovery

## Summary
Editorial team members can recover work interrupted between saves without
replacing a newer revision.

## Problem Statement & Why Now
After a connection drops, editors sometimes paste old text over newer work
because the editor cannot tell them which revision they started from.

## Target Users & Journeys
An editor reopens a draft, compares the saved revision with local changes,
and chooses whether to keep editing or reload the saved text.

## Goals
- Restore interrupted edits on the original device.
- Prevent a stale save from replacing newer text.

## Non-Goals
- Synchronizing unsaved edits between devices.

## Requirements
- R001: Editors can restore their own unsaved text after reopening a draft.
- R002: A save based on an older revision leaves both versions intact.

## Success Metrics & KPIs
In the first week of the pilot, at least 95% of interrupted sessions that
reopen on the same device recover the last local edit. Count each session once.

## Architecture, Security & Migration Constraints
Check author permissions on every read and save. Keep local drafts separate
by author and project. Migration must preserve existing revision numbers.

### Local layout
**Requirements:** R001

```text
drafts/
    author-id/
        project-id/
            draft-id/
                base-revision
                unsaved.md
```

### Save contract
**Requirements:** R002

```http
PUT /drafts/42 HTTP/1.1
Content-Type: application/json

{"base_revision":7,"text":"Edited heading"}
```

A successful save returns the new revision. A mismatch returns HTTP 409
and the latest revision number. See the [comparison view](docs/compare.svg)
and [save flow](https://example.test/design/save-flow).

## Edge Cases & Failure Modes
If the server is offline, preserve the local draft and show the last save time.
If access has expired, require sign-in before displaying either copy.

### Conflicting revisions
**Requirements:** R001, R002

**Required:** true

```mermaid
flowchart LR
    Open --> Compare
    Compare -->|same revision| Resume
    Compare -->|newer revision| Review
    Review --> KeepLocal
    Review --> ReloadSaved
```

## Acceptance Criteria
- When the editor reopens an interrupted session, the unsaved heading is visible.
- When revision 8 exists, a save based on revision 7 fails and both texts remain available.

## Risks
- A shared device could expose text to another author. Clear local copies on sign-out.

## Rollout, Observability & Rollback
Pilot with one editorial team. Count recoveries and conflicts without logging
draft text. Disable automatic restore if a stale save replaces a newer revision.
Keep manual recovery available.
````

## Collaborate across CLI, MCP, and Workbench

Two authors or agents can edit the same PRD concurrently across the CLI, MCP, and
Workbench without overwriting each other. Every submission is checked against the
revision and SHA-256 digest the author started from, and every submitted revision
is stored as an immutable verified copy.

### Operations that never change submitted state

The following operations are strictly local or read-only and leave the submitted
PRD, revision number, status, and event log unchanged:

- Editing a local Markdown file on disk or in the Workbench editor.
- Exporting an independent draft with `anvil-rs prd show --id <slug> --out draft.md`
  (which writes `draft.md` and its paired `draft.md.anvil-base.json` sidecar).
- Inspecting or assessing a PRD with `anvil-rs prd show --id <slug> --profile <lean|standard|rich>`
  or MCP `show_prd`.
- Comparing a local draft against the latest submission with
  `anvil-rs prd parse --id <slug> --file draft.md --compare`.
- Rebinding a local draft's base with `--reconcile` or **Reconcile to vN**, or
  discarding a local draft in Workbench.

### Revision `5 -> 6 -> 7`: competing edits from the same base

Suppose `PRD-collab` is currently at **revision 5** (`approved`), and two authors
start from revision 5 at the same time:

1. **Start from the verified revision 5 base.**
   - **CLI:** export an independent draft and paired base sidecar:
     ```console
     anvil-rs prd show --id collab --out cli-draft.md
     ```
   - **MCP:** call `show_prd` with `{"prd": "collab"}` to receive the verified
     `markdown` along with `base.expected_revision` (`5`), `base.expected_digest`,
     and `base.workspace_key`.
   - **Workbench:** open `PRD-collab` at `http://127.0.0.1:8780` (or your
     configured loopback port). Local edits are saved per `(repository, prd)` in
     browser storage alongside `{ baseRevision: 5, baseDigest }`.

2. **First writer submits revision 6.**
   Whichever author submits first against base revision 5 creates **revision 6**
   in `draft` status. Earlier approved revision 5 remains recorded unchanged in
   lineage.

3. **Second writer hits a recoverable conflict, compares, reconciles, and submits revision 7.**
   When the second author submits with stale base revision 5, Anvil rejects the
   write with `stale_state` (HTTP `409` in Workbench), reports both expected
   revision `5` and current revision `6`, and leaves the losing draft intact:
   - **CLI:**
     ```console
     anvil-rs prd parse --id collab --file cli-draft.md --compare
     # Merge both authors' changes into cli-draft.md, then rebind the base without submitting:
     anvil-rs prd parse --id collab --file cli-draft.md --reconcile
     # Submit the reconciled draft as revision 7:
     anvil-rs prd parse --id collab --file cli-draft.md
     ```
   - **MCP:** call `show_prd` to read verified revision 6, merge both changes into
     the local draft file, and call `parse_prd` with `expected_revision: 6`,
     `expected_digest`, and `expected_workspace_key`.
   - **Workbench:** review the side-by-side comparison of your local draft against
     verified revision 6, merge the intended edits, click **Reconcile to v6**
     (rebinds the local base without submitting), and then click
     **Save New Version**.

   Resubmitting against revision 6 creates **revision 7** in `draft` status
   containing both authors' changes.

### Recover an unbound or detached draft

If a local Markdown file has no `.anvil-base.json` sidecar (or a legacy browser
draft has no recorded base), automatic submission is refused fail-closed. Compare
the draft against the current verified submission first (`--compare`, `show_prd`,
or Workbench comparison), then explicitly bind the base (`--reconcile`, explicit
`expected_revision` and `expected_digest`, or **Reconcile to vN**) before
submitting.

### Separate review and approval per revision

Submitting revision 7 always creates a `draft` revision and never inherits
revision 5's approval. Lineage continues to report revision 5 as the earlier
approved revision unchanged. A separate review action bound to revision 7 marks
only revision 7 `reviewed`, and explicit approval is required before planning
against revision 7.

## Recover a native Rust checkpoint after a rich PRD upgrade

Direct downgrade after writing rich events is unsupported. The v0.3 reader rejects
new event fields. To return to a known revision, restore the **pre-upgrade**
checkpoint and its matching Markdown in a separate repository. Work after that
checkpoint remains available only in the preserved upgraded workspace.

### Before upgrading

1. Stop writers and source edits for the duration of this capture. Identify the
   native Rust state directory and each managed PRD. An old Rust directory may
   use the name `.anvil`. Never point these commands at a Python store.
2. Keep the original binary, its SHA-256 and its build revision. The reader
   used for this procedure was built from v0.3 commit
   `a16e8beab1fd37303368a81dfdd5afe7d6681478`. Set `V03` to that pinned
   executable, `STATE` to the old Rust state directory, and `ARCHIVE` to a new,
   empty private directory outside both workspaces. Use absolute paths.
3. Run the following commands from the original repository. Stop on any failure.
   Record `data.manifest.state_sha256` from creation and require
   `data.verified` to be true.

```sh
"$V03" --state-dir "$STATE" --json snapshot create --out "$ARCHIVE/checkpoint"
"$V03" --json snapshot verify "$ARCHIVE/checkpoint"
```

4. The snapshot covers the database and event history. Archive the entire
   managed `prds/` directory separately while writers are still stopped.
   Check that `prds/` is a real directory and contains only regular files.
   Reject symlinks, including the directory itself. Check each file against
   `data.lineage.current.source_sha256` and keep the ID, revision and digest
   with the checkpoint. The example checks the default PRD. Repeat for every
   managed ID, substituting its filename. Stop on any missing file or
   digest mismatch.

```sh
cp -a "$STATE/prds" "$ARCHIVE/prds"
"$V03" --state-dir "$STATE" --json prd show --id PRD-default
sha256sum "$ARCHIVE/prds/PRD-default.md"
```

Keep the verified archive unchanged. Resume work only after the checkpoint
and Markdown agree.

### Recover into a fresh directory

Preserve the entire upgraded repository, its Rust state and managed sources,
including every post-checkpoint edit. Stop writers. Record the list and
SHA-256 hashes of all upgraded files, keeping this record outside that
workspace. Do not truncate, rewrite or replace its event log.

Verify the pinned executable's checksum. In a **separate, fresh**
checkout, set `RECOVERED` to a new absolute state path that does not exist yet.
Keep it outside the archive and the upgraded workspace.

```sh
"$V03" --json snapshot verify "$ARCHIVE/checkpoint"
"$V03" --json snapshot restore "$ARCHIVE/checkpoint" --target-state-dir "$RECOVERED"
```

Require a verified checkpoint, `data.matched_backup_db_snapshot` equal to
`true` and `data.state_sha256` equal to the recorded checkpoint digest.
If any check fails, stop and leave the old and upgraded workspaces untouched.
Before copying, confirm the archived `prds/` is still a real directory containing
only the recorded regular files. Require the destination `prds/` to be absent
or an empty directory. Reject symlinks at either directory or any entry. Restore
the sources and hash the actual recovered bytes before allowing edits.

```sh
mkdir -p "$RECOVERED/prds"
cp -a "$ARCHIVE/prds/." "$RECOVERED/prds/"
diff -r "$ARCHIVE/prds" "$RECOVERED/prds"
sha256sum "$RECOVERED/prds/PRD-default.md"
"$V03" --state-dir "$RECOVERED" --json prd show --id PRD-default
```

Expect no differences. Repeat the last two commands for **every recorded ID**.
The old reader reports stored metadata. Require the actual file hash to match
both that ID's original source digest and its recovered lineage, and check that
the revision matches the pre-upgrade record. Stop on any missing file, mismatch
or symlink. Verify the upgraded file list and hashes against the pre-recovery
record. List any newer work separately so operators know which
changes the recovered view lacks. Keep using the newer reader for that work.

### Reproduce the compatibility check

In the source checkout, export `V03` as the absolute path of the trusted
executable built from the commit above. With its checksum verified, run

```console
cargo test --locked -p anvil-cli --test cli_tdd -- --ignored --exact cli_pinned_v03_checkpoint_recovery
```

Expect one passing test. This opt-in test creates a checkpoint with the old
reader, replays and revises the PRD with the current binary, checks that the
old reader rejects a rich snapshot, and recovers the original checkpoint in
a separate temporary repository. The regular suite exercises the same recovery
procedure with the current binary and needs no historical executable.
