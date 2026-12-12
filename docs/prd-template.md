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
   Check each regular source file against its PRD's
   `data.lineage.current.source_sha256` and keep the ID, revision and digest
   with the checkpoint. The example checks the default PRD. Repeat for every
   managed ID, substituting its filename. Stop if a file is missing, is a
   symlink or has a different digest.

```sh
cp -a "$STATE/prds" "$ARCHIVE/prds"
"$V03" --state-dir "$STATE" --json prd show --id PRD-default
sha256sum "$ARCHIVE/prds/PRD-default.md"
```

Keep the verified archive unchanged. Resume work only after the checkpoint
and Markdown agree.

### Recover into a fresh directory

Preserve the entire upgraded repository, its Rust state and managed sources,
including every post-checkpoint edit. Do not truncate, rewrite or replace its
event log. Verify the pinned executable's checksum. In a **separate, fresh**
checkout, set `RECOVERED` to a new absolute state path that does not exist yet.
Keep it outside the archive and the upgraded workspace.

```sh
"$V03" --json snapshot verify "$ARCHIVE/checkpoint"
"$V03" --json snapshot restore "$ARCHIVE/checkpoint" --target-state-dir "$RECOVERED"
```

Require a verified checkpoint, `data.matched_backup_db_snapshot` equal to
`true` and `data.state_sha256` equal to the recorded checkpoint digest.
If any check fails, stop and leave the old and upgraded workspaces untouched.
Before opening the recovered state for edits, restore the archived sources to
the fresh target and verify their bytes.

```sh
mkdir -p "$RECOVERED/prds"
cp -a "$ARCHIVE/prds/." "$RECOVERED/prds/"
diff -r "$ARCHIVE/prds" "$RECOVERED/prds"
"$V03" --state-dir "$RECOVERED" --json prd show --id PRD-default
```

Expect no differences. Check each recovered revision and source digest against
the pre-upgrade record. Verify the preserved upgraded files still match their
pre-recovery hashes. List any newer work separately so operators know which
changes the recovered view lacks. Keep using the newer reader for that work.
