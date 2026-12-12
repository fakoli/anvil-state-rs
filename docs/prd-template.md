# PRD authoring and recovery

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
