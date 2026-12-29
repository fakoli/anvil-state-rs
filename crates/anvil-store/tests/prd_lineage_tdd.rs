#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::Path;
use std::sync::{Arc, Barrier};
use std::thread;

use anvil_core::{
    ActorId, ApprovalAuthority, ClaimId, ClaimStatus, CommandProof, DiffProof, EvidenceBundle,
    EvidenceGatePolicy, MAX_PRD_BYTES, PrdId, PrdRequirementRecord, PrdStatus, ProjectId, ProofId,
    StateLayout, TaskId, TaskStatus, Timestamp, TransitionError, VerificationContract, parse_prd,
    sha256_hex,
};
use anvil_store::{
    ANVIL_STATE_DIRNAME, AuditKind, ClaimIdentity, ClaimTaskInput, CreateTaskInput,
    DivergentLocalPolicy, ExpectedPrdRevision, LEGACY_ANVIL_STATE_DIRNAME, ParsedPrdSyncMetadata,
    PrdConflictKind, PrdRequirementStatus, PrdSyncOutcome, PrdWriteBase, ReadOnlyStore,
    RecordEvidenceAttemptInput, RecordProgressInput, SCHEMA_VERSION, SNAPSHOT_DB_FILENAME,
    SNAPSHOT_EVENTS_FILENAME, SNAPSHOT_MANIFEST_FILENAME, SnapshotBackupManifest, Store,
    StoreError, VerifiedPrdSourceOrigin, inspect_readonly_schema_version, resolve_rust_home_dir,
    resolve_rust_home_dir_from_env, resolve_workspace_paths, resolve_workspace_paths_in_rust_home,
    restore_from_snapshot_backup, validate_direct_rust_state_dir, verify_snapshot_backup,
};

fn ts(s: &str) -> Timestamp {
    Timestamp::parse_rfc3339_z(s).unwrap()
}

fn actor(s: &str) -> ActorId {
    ActorId::new(s).unwrap()
}

fn sample_prd_markdown(title: &str, requirements: &[(&str, &str)]) -> String {
    let mut req_lines = String::new();
    for (id, text) in requirements {
        req_lines.push_str(&format!("- {id}: {text}\n"));
    }
    format!(
        "# Project: {title}\n\n\
         ## Summary\n\n\
         Multi-PRD event-sourced state engine.\n\n\
         ## Goals\n\n\
         - Maintain exact revision lineage.\n\n\
         ## Non-Goals\n\n\
         - Legacy schema migrations.\n\n\
         ## Requirements\n\n\
         {req_lines}\n\
         ## Features\n\n\
         ### F001: Core Storage\n\n\
         Event-sourced projection storage.\n\n\
         **Requirements:** {}\n\n\
         ## Tasks\n\n\
         ### T001: Build storage engine\n\n\
         **Feature:** F001\n\
         **Priority:** high\n\
         **Likely files:** crates/anvil-store/src/prd_store.rs\n\n\
         Implement storage engine.\n\n\
         **Acceptance criteria:**\n\n\
         - Lineage persists cleanly.\n\n\
         **Verification:**\n\n\
         - `cargo test -p anvil-store prd_lineage`\n",
        requirements
            .iter()
            .map(|(id, _)| *id)
            .collect::<Vec<_>>()
            .join(", ")
    )
}

fn create_approved_prd_via_file(
    store: &Store,
    source_path: &Path,
    prd_id: &str,
    markdown: &str,
    t0: Timestamp,
) -> (PrdId, ParsedPrdSyncMetadata) {
    fs::write(source_path, markdown).unwrap();
    let parsed = parse_prd(markdown).unwrap();
    let meta = ParsedPrdSyncMetadata::from_parsed_prd(&parsed);
    let pid = PrdId::new(prd_id).unwrap();
    let outcome = store
        .sync_prd_from_file(
            pid.clone(),
            source_path,
            meta.clone(),
            actor("human:lead"),
            t0,
        )
        .unwrap();
    assert!(matches!(outcome, PrdSyncOutcome::Created { .. }));

    store
        .transition_prd(
            &pid,
            PrdStatus::Reviewed,
            Some("reviewed".to_owned()),
            None,
            actor("human:lead"),
            t0.checked_add_secs(1).unwrap(),
        )
        .unwrap();
    let auth = ApprovalAuthority::human_confirmed(actor("human:lead"));
    store
        .transition_prd(
            &pid,
            PrdStatus::Approved,
            Some("approved".to_owned()),
            Some(&auth),
            actor("human:lead"),
            t0.checked_add_secs(2).unwrap(),
        )
        .unwrap();
    (pid, meta)
}

fn create_ready_task(
    store: &Store,
    prd_id: &PrdId,
    task_id: &str,
    file: &str,
    t0: Timestamp,
) -> TaskId {
    let tid = TaskId::new(task_id).unwrap();
    store
        .create_task(
            CreateTaskInput {
                task_id: tid.clone(),
                prd_id: prd_id.clone(),
                title: format!("Task {task_id}"),
                acceptance_criteria: vec!["Criterion passes".to_owned()],
                conflict_files: vec![file.to_owned()],
                conflict_groups: Vec::new(),
                depends_on: Vec::new(),
                verification_contract: VerificationContract {
                    required_commands: vec!["printf 'ok'".to_owned()],
                    require_independent_verification: false,
                    require_diff_proof: false,
                    ..VerificationContract::default()
                },
            },
            actor("human:lead"),
            t0,
        )
        .unwrap();
    store
        .transition_task(
            &tid,
            TaskStatus::Reviewed,
            None,
            actor("human:lead"),
            t0.checked_add_secs(1).unwrap(),
        )
        .unwrap();
    store
        .transition_task(
            &tid,
            TaskStatus::Ready,
            None,
            actor("human:lead"),
            t0.checked_add_secs(2).unwrap(),
        )
        .unwrap();
    tid
}

mod rich_revisions {
    use super::*;
    use anvil_core::{Event, EventPayload, canonical_json_bytes};

    const FRAGMENT: &str = "\n## Architecture & Technical Constraints\n\n### Layout\n**Requirements:** R001\n\n```text\nsrc/\n  api/\n```\n[Design](docs/design.md)\n";

    const ROLLOUT: &str = "\n## Rollout, Observability & Rollback\n### Layout\n**Requirements:** R001\n**Required:** true\n\n[Design [v1]](docs/layout.md)\n";

    fn fixture() -> (tempfile::TempDir, Store, PrdId, Timestamp) {
        let dir = tempfile::tempdir().unwrap();
        let at = ts("2026-12-08T10:00:00Z");
        let store = Store::init(
            dir.path(),
            ProjectId::new("rich-replay").unwrap(),
            "Replay",
            actor("operator"),
            at,
            EvidenceGatePolicy::default(),
        )
        .unwrap();
        (dir, store, PrdId::new("PRD-RICH").unwrap(), at)
    }

    fn sync(store: &Store, id: &PrdId, at: Timestamp, source: &str) -> PrdSyncOutcome {
        let parsed = parse_prd(source).unwrap();
        store
            .sync_prd_bytes(
                id.clone(),
                source.as_bytes(),
                ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
                actor("operator"),
                at,
            )
            .unwrap()
    }

    #[test]
    fn replay_preserves_native_context_independently_of_managed_sources() {
        let (dir, store, id, at) = fixture();
        let lean = sample_prd_markdown("Demo", &[("R001", "Ship.")]);
        let rich = format!("{lean}{FRAGMENT}");
        let revised = rich.replace("docs/design.md", "https://example.test/design");
        for source in [&rich, &revised] {
            let outcome = sync(&store, &id, at, source);
            let context = parse_prd(source).unwrap().rich_context;
            let payload = serde_json::to_value(&outcome.event().unwrap().payload).unwrap();
            assert_eq!(
                payload["data"]["rich_context"],
                serde_json::to_value(context).unwrap()
            );
            assert!(matches!(
                sync(&store, &id, at, source),
                PrdSyncOutcome::Unchanged { .. }
            ));
        }
        fs::remove_file(store.managed_prd_path(&id)).unwrap();
        let snapshot = store.canonical_snapshot().unwrap();
        let (replayed, report) = Store::replay_from_empty(dir.path()).unwrap();
        assert_eq!(report.state_sha256, snapshot.state_sha256);
        let revisions = replayed.list_prd_revisions(&id).unwrap();
        assert_eq!(revisions.len(), 2);
        for (revision, source) in revisions.iter().zip([&rich, &revised]) {
            assert_eq!(revision.source_sha256, sha256_hex(source.as_bytes()));
            assert_eq!(
                canonical_json_bytes(&revision.rich_context).unwrap(),
                canonical_json_bytes(&parse_prd(source).unwrap().rich_context).unwrap()
            );
        }
        let lineage = replayed.get_prd_lineage(&id).unwrap();
        let parsed = parse_prd(&revised).unwrap();
        assert_eq!(
            lineage.current_rich_context(&parsed.source_sha256),
            Some(&parsed.rich_context)
        );
        assert!(
            lineage
                .current_rich_context(&sha256_hex(rich.as_bytes()))
                .is_none()
        );
        // Dropping all rich sections must not re-use the previous context.
        sync(&replayed, &id, at, &lean);
        let lineage = replayed.get_prd_lineage(&id).unwrap();
        assert_eq!(lineage.current.revision, 3);
        assert!(
            lineage
                .current_rich_context(&sha256_hex(revised.as_bytes()))
                .is_none()
        );
        assert!(
            lineage
                .current_rich_context(&sha256_hex(lean.as_bytes()))
                .unwrap()
                .is_empty()
        );
        assert!(
            serde_json::to_value(&lineage.revisions[2])
                .unwrap()
                .get("rich_context")
                .is_none()
        );
    }

    // Recompute a valid event ID so replay must independently validate the payload.
    fn replace_last_event(store: &Store, prefix: &[u8], event: &Event, payload: EventPayload) {
        let replacement = Event::new(
            event.seq,
            event.parent_id.clone(),
            event.timestamp,
            event.actor.clone(),
            payload,
        )
        .unwrap();
        let mut bytes = prefix.to_vec();
        bytes.extend_from_slice(&canonical_json_bytes(&replacement).unwrap());
        bytes.push(b'\n');
        fs::write(store.events_log_path(), bytes).unwrap();
    }

    #[test]
    fn sync_upgrades_legacy_source_with_rich_headings_once() {
        let (dir, store, id, at) = fixture();
        let lean = sample_prd_markdown("Demo", &[("R001", "Ship.")]);
        let rich = format!("{lean}{FRAGMENT}");
        let parsed = parse_prd(&rich).unwrap();
        // Older parsers ignored these H2s but kept the source and material hashes.
        let prefix = fs::read(store.events_log_path()).unwrap();
        let outcome = sync(&store, &id, at, &rich);
        let event = outcome.event().unwrap();
        let mut legacy = event.payload.clone();
        let EventPayload::PrdParsed(data) = &mut legacy else {
            panic!("expected initial PRD")
        };
        data.rich_context = Default::default();
        replace_last_event(&store, &prefix, event, legacy);
        let (replayed, _) = Store::replay_from_empty(dir.path()).unwrap();
        assert!(matches!(
            sync(&replayed, &id, at, &rich),
            PrdSyncOutcome::Revised { .. }
        ));
        assert!(matches!(
            sync(&replayed, &id, at, &rich),
            PrdSyncOutcome::Unchanged { .. }
        ));
        let lineage = replayed.get_prd_lineage(&id).unwrap();
        assert_eq!(lineage.current.revision, 2);
        assert!(lineage.revisions[0].rich_context.is_empty());
        assert_eq!(
            lineage.current_rich_context(&parsed.source_sha256),
            Some(&parsed.rich_context)
        );
    }

    #[test]
    fn lean_events_and_surviving_snapshot_fields_keep_their_pre_rich_digests() {
        let (dir, store, id, at) = fixture();
        for title in ["First", "Revised"] {
            sync(
                &store,
                &id,
                at,
                &sample_prd_markdown(title, &[("R001", "Ship.")]),
            );
        }
        let events = fs::read_to_string(store.events_log_path()).unwrap();
        assert!(!events.contains("rich_context"));
        assert!(!events.contains("rich_reference_bindings"));
        let snapshot = store.canonical_snapshot().unwrap();
        let before = snapshot.state_sha256;
        assert_eq!(
            sha256_hex(events.as_bytes()),
            "76eb7ce2b5192aeb11fcf54b93529b581cef89f18f375a8aab35e22990276b63"
        );
        // Reconstruct the pre-rich fixture by adding back only the four retired
        // empty tables. This pins every surviving field to the original digest.
        let mut historical = serde_json::to_value(snapshot.document).unwrap();
        for table in [
            "bundles",
            "bundle_claims",
            "bundle_members",
            "bundle_review_verdicts",
        ] {
            assert!(historical.get(table).is_none());
            historical[table] = serde_json::json!([]);
        }
        assert_eq!(
            anvil_core::domain_separated_sha256(anvil_core::DOMAIN_STATE_SNAPSHOT, &historical)
                .unwrap(),
            "05bdcbebf6367479e04699d61143d695880cc57e7b6b1283f640c81eb29c9b41"
        );
        let (_, report) = Store::replay_from_empty(dir.path()).unwrap();
        assert_eq!(report.state_sha256, before);
        assert_eq!(fs::read_to_string(store.events_log_path()).unwrap(), events);
    }

    #[test]
    fn replay_accepts_assets_defined_outside_their_block() {
        let (dir, store, id, at) = fixture();
        let lean = sample_prd_markdown("Demo", &[("R001", "Ship.")]);
        let source = format!(
            "{lean}\n[external]: docs/external.md\n{ROLLOUT}\n[prose] [Details][layout] [external] [Icon [v1]](icon.png)\n\n### More\n[layout]: docs/layout.png\n"
        );
        sync(&store, &id, at, &source);
        fs::remove_file(store.managed_prd_path(&id)).unwrap();
        let (replayed, _) = Store::replay_from_empty(dir.path()).unwrap();
        let lineage = replayed.get_prd_lineage(&id).unwrap();
        let context = lineage
            .current_rich_context(&sha256_hex(source.as_bytes()))
            .unwrap();
        assert_eq!(
            context.sections[0].blocks[0].asset_references,
            [
                "docs/layout.md",
                "docs/layout.png",
                "docs/external.md",
                "icon.png"
            ]
        );
    }

    #[test]
    fn earlier_external_definition_wins_over_a_later_rich_definition() {
        let lean = sample_prd_markdown("Demo", &[("R001", "Ship.")]);
        let lean = lean.replace("## Goals\n", "## Goals\n\n[map]: docs/first.md\n");
        let source = format!(
            "{lean}\n## Architecture & Technical Constraints\n[Plan][map] ![Diagram][map]\n\n[map]: docs/second.md\n"
        );
        let parsed = parse_prd(&source).unwrap();
        assert_eq!(
            parsed.rich_context.sections[0].blocks[0].asset_references,
            ["docs/first.md", "docs/first.md"]
        );
        let (dir, store, id, at) = fixture();
        let outcome = sync(&store, &id, at, &source);
        let EventPayload::PrdParsed(data) = &outcome.event().unwrap().payload else {
            panic!("expected initial PRD")
        };
        assert_eq!(data.rich_reference_bindings["map"], "docs/first.md");
        let mut corrupt = data.rich_context.clone();
        corrupt.sections[0].blocks[0].asset_references[0] = "docs/second.md".to_owned();
        assert!(
            corrupt
                .validate_for_replay(["R001"].into_iter(), &data.rich_reference_bindings)
                .is_err()
        );
        fs::remove_file(store.managed_prd_path(&id)).unwrap();
        let (replayed, _) = Store::replay_from_empty(dir.path()).unwrap();
        let lineage = replayed.get_prd_lineage(&id).unwrap();
        assert_eq!(
            lineage.current_rich_context(&parsed.source_sha256),
            Some(&parsed.rich_context)
        );
    }

    #[test]
    fn nested_shortcuts_keep_the_full_document_resolution() {
        let lean = sample_prd_markdown("Demo", &[("R001", "Ship.")]);
        for location in ["### Second", "## Edge Cases & Failure Modes", "## Appendix"] {
            let source = format!("{lean}{ROLLOUT}{location}\n[v1]: docs/revision.md\n");
            let parsed = parse_prd(&source).unwrap();
            assert_eq!(
                parsed.rich_context.sections[0].blocks[0].asset_references,
                ["docs/revision.md"]
            );
            let (dir, store, id, at) = fixture();
            let outcome = sync(&store, &id, at, &source);
            let anvil_core::EventPayload::PrdParsed(data) = &outcome.event().unwrap().payload
            else {
                panic!("expected initial PRD")
            };
            if location == "## Appendix" {
                assert_eq!(data.rich_reference_bindings.len(), 1);
                assert_eq!(data.rich_reference_bindings["v1"], "docs/revision.md");
            } else {
                assert!(data.rich_reference_bindings.is_empty());
                parsed
                    .rich_context
                    .validate_for_storage(["R001"].into_iter())
                    .unwrap();
            }
            fs::remove_file(store.managed_prd_path(&id)).unwrap();
            let (replayed, _) = Store::replay_from_empty(dir.path()).unwrap();
            let lineage = replayed.get_prd_lineage(&id).unwrap();
            assert_eq!(
                lineage.current_rich_context(&parsed.source_sha256),
                Some(&parsed.rich_context)
            );
        }
    }

    #[test]
    fn replay_refuses_invalid_rich_context_before_publishing_any_rows() {
        use anvil_store::EventLogCorruptionKind;
        let (dir, store, id, at) = fixture();
        let lean = sample_prd_markdown("Demo", &[("R001", "Ship."), ("R002", "Verify.")]);
        sync(&store, &id, at, &lean);
        let prefix = fs::read(store.events_log_path()).unwrap();
        let architecture = "\n## Architecture & Technical Constraints\n[Design][A] [Again][A]\n\n[A]: docs/layout.md\n\n```md\n## Literal\n### Also literal\n```\n";
        let outcome = sync(&store, &id, at, &format!("{lean}{ROLLOUT}{architecture}"));
        let event = outcome.event().unwrap();
        let before = store.canonical_snapshot().unwrap().state_sha256;

        let corruptions: &[fn(&mut [anvil_core::prd_parser::RichSection])] = &[
            |sections| sections[1].blocks[0].asset_references[1] = "docs/different.md".to_owned(),
            |sections| {
                sections[1].blocks[0]
                    .markdown
                    .push_str("\n## Edge Cases & Failure Modes\n### Independent\nHidden.\n")
            },
            |sections| {
                sections[1].blocks[0]
                    .markdown
                    .push_str("\n### Independent\nHidden.\n")
            },
            |sections| sections[0].blocks[0].markdown = "x".repeat(32 * 1024 + 1),
            |sections| sections[0].blocks[0].markdown.push('\u{202e}'),
            |sections| sections[0].blocks[0].required = false,
            |sections| sections[0].blocks[0].requirement_ids[0] = "R002".to_owned(),
            |sections| sections[0].blocks[0].asset_references.clear(),
            |sections| sections[0].blocks[0].asset_references[0] = "docs/other.md".to_owned(),
            |sections| sections[0].blocks[0].requirement_ids[0] = "R999".to_owned(),
            |sections| sections[0].blocks[0].asset_references[0] = "../outside".to_owned(),
            |sections| sections[0].heading = "Edge Cases & Failure Modes".to_owned(),
        ];
        for corrupt in corruptions {
            let mut payload = event.payload.clone();
            let EventPayload::PrdRevised(data) = &mut payload else {
                panic!("expected revision")
            };
            corrupt(&mut data.rich_context.sections);
            replace_last_event(&store, &prefix, event, payload);
            assert!(matches!(
                Store::replay_from_empty(dir.path()),
                Err(StoreError::CorruptEventLog {
                    line: 3,
                    kind: EventLogCorruptionKind::ProjectionInvariant,
                    ..
                })
            ));
            assert_eq!(store.canonical_snapshot().unwrap().state_sha256, before);
            assert!(!dir.path().join("state.db.rebuilding").exists());
        }
    }

    #[test]
    fn mismatched_source_and_context_cannot_be_synced() {
        let (_dir, store, id, at) = fixture();
        let lean = sample_prd_markdown("Demo", &[("R001", "Ship.")]);
        let rich = format!("{lean}{FRAGMENT}");
        let parsed = parse_prd(&rich).unwrap();
        let before = fs::read(store.events_log_path()).unwrap();
        assert!(
            store
                .sync_prd_bytes(
                    id.clone(),
                    lean.as_bytes(),
                    ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
                    actor("operator"),
                    at,
                )
                .is_err()
        );
        let copied = parse_prd(&format!("{lean}{ROLLOUT}")).unwrap();
        let mut edited = parsed.rich_context.clone();
        edited.sections[0].blocks[0].markdown.push_str("Changed.\n");
        for context in [copied.rich_context, edited, Default::default()] {
            let mut invalid = ParsedPrdSyncMetadata::from_parsed_prd(&parsed);
            invalid.rich_context = context;
            assert!(
                store
                    .sync_prd_bytes(id.clone(), rich.as_bytes(), invalid, actor("operator"), at)
                    .is_err()
            );
        }
        let mut invalid = ParsedPrdSyncMetadata::from_parsed_prd(&parsed);
        invalid.rich_context.sections[0].blocks[0].required = false;
        assert!(
            store
                .sync_prd_bytes(id.clone(), rich.as_bytes(), invalid, actor("operator"), at)
                .is_err()
        );
        let mut invalid = ParsedPrdSyncMetadata::from_parsed_prd(&parsed);
        invalid.rich_context.sections[0].blocks[0]
            .asset_references
            .clear();
        assert!(
            store
                .sync_prd_bytes(id.clone(), rich.as_bytes(), invalid, actor("operator"), at)
                .is_err()
        );
        assert_eq!(fs::read(store.events_log_path()).unwrap(), before);
        assert!(!store.managed_prd_path(&id).exists());
    }
}

mod prd_lineage {
    use super::*;

    #[test]
    fn identical_basename_clones_map_to_distinct_home_workspaces_with_zero_collision() {
        let root = tempfile::tempdir().unwrap();
        let home_dir = root.path().join("home");
        let clone_a = root.path().join("team-a").join("anvil-app");
        let clone_b = root.path().join("team-b").join("anvil-app");
        fs::create_dir_all(&home_dir).unwrap();
        fs::create_dir_all(clone_a.join(".git")).unwrap();
        fs::create_dir_all(clone_b.join(".git")).unwrap();

        let ws_a = resolve_workspace_paths(&clone_a, &home_dir, StateLayout::Home).unwrap();
        let ws_b = resolve_workspace_paths(&clone_b, &home_dir, StateLayout::Home).unwrap();

        // Both carry the same sanitized basename prefix but distinct 8-hex canonical hashes.
        assert!(ws_a.workspace_key.starts_with("anvil-app-"));
        assert!(ws_b.workspace_key.starts_with("anvil-app-"));
        assert_ne!(ws_a.workspace_key, ws_b.workspace_key);
        assert_ne!(ws_a.workspace_dir, ws_b.workspace_dir);
        assert_ne!(ws_a.state_dir, ws_b.state_dir);
        assert!(ws_a.state_dir.ends_with(ANVIL_STATE_DIRNAME));
        assert!(ws_b.state_dir.ends_with(ANVIL_STATE_DIRNAME));

        // Initializing and writing PRDs into both workspaces has zero state collision.
        let t0 = ts("2026-12-08T10:00:00Z");
        let store_a = Store::init(
            &ws_a.state_dir,
            ProjectId::new("proj-a").unwrap(),
            "Clone A",
            actor("human:lead"),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();
        let store_b = Store::init(
            &ws_b.state_dir,
            ProjectId::new("proj-b").unwrap(),
            "Clone B",
            actor("human:lead"),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();

        store_a
            .create_prd(
                PrdId::new("PRD-A").unwrap(),
                "PRD A",
                sha256_hex(b"a"),
                actor("human:lead"),
                t0.checked_add_secs(1).unwrap(),
            )
            .unwrap();
        store_b
            .create_prd(
                PrdId::new("PRD-B").unwrap(),
                "PRD B",
                sha256_hex(b"b"),
                actor("human:lead"),
                t0.checked_add_secs(1).unwrap(),
            )
            .unwrap();

        assert_eq!(store_a.status().unwrap().project_id.as_str(), "proj-a");
        assert_eq!(store_b.status().unwrap().project_id.as_str(), "proj-b");
        assert_eq!(store_a.list_prds().unwrap().len(), 1);
        assert_eq!(store_a.list_prds().unwrap()[0].prd_id.as_str(), "PRD-A");
        assert_eq!(store_b.list_prds().unwrap().len(), 1);
        assert_eq!(store_b.list_prds().unwrap()[0].prd_id.as_str(), "PRD-B");

        // Linked git worktree of clone_a maps to the SAME canonical workspace as clone_a!
        let wt_gitdir = clone_a.join(".git").join("worktrees").join("wt-feature");
        fs::create_dir_all(&wt_gitdir).unwrap();
        fs::write(wt_gitdir.join("commondir"), "../..\n").unwrap();
        let wt_dir = root.path().join("wt-feature");
        fs::create_dir_all(&wt_dir).unwrap();
        fs::write(
            wt_dir.join(".git"),
            format!("gitdir: {}\n", wt_gitdir.display()),
        )
        .unwrap();
        let ws_wt = resolve_workspace_paths(&wt_dir, &home_dir, StateLayout::Home).unwrap();
        assert_eq!(ws_wt.workspace_key, ws_a.workspace_key);
        assert_eq!(ws_wt.state_dir, ws_a.state_dir);

        // Symlinked path to clone_a also maps to the SAME canonical workspace.
        #[cfg(unix)]
        {
            let link_a = root.path().join("symlink-to-a");
            std::os::unix::fs::symlink(&clone_a, &link_a).unwrap();
            let ws_link = resolve_workspace_paths(&link_a, &home_dir, StateLayout::Home).unwrap();
            assert_eq!(ws_link.workspace_key, ws_a.workspace_key);
            assert_eq!(ws_link.state_dir, ws_a.state_dir);
        }

        // Local layout resolves directly to `<canonical_repo_root>/.anvil-rs`.
        let ws_local = resolve_workspace_paths(&clone_a, &home_dir, StateLayout::Local).unwrap();
        assert_eq!(
            ws_local.state_dir,
            ws_a.canonical_repo_root.join(ANVIL_STATE_DIRNAME)
        );
        assert_eq!(
            ws_local.managed_prd_path(&PrdId::new("PRD-A").unwrap()),
            ws_local.state_dir.join("prds").join("PRD-A.md")
        );
    }

    #[test]
    fn multi_prd_partitioning_and_exact_four_tuple_approval_lineage() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join(anvil_store::ANVIL_STATE_DIRNAME);
        let t0 = ts("2026-12-08T10:00:00Z");

        let store = Store::init(
            &state_dir,
            ProjectId::new("multi-prd-proj").unwrap(),
            "Multi-PRD Store",
            actor("human:lead"),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();

        let md_alpha = sample_prd_markdown("Alpha PRD", &[("R001", "Alpha req one")]);
        let md_beta = sample_prd_markdown("Beta PRD", &[("R001", "Beta req one")]);

        let (prd_a, meta_a) = create_approved_prd_via_file(
            &store,
            &dir.path().join("alpha.md"),
            "PRD-ALPHA",
            &md_alpha,
            t0.checked_add_secs(10).unwrap(),
        );
        let (prd_b, _meta_b) = create_approved_prd_via_file(
            &store,
            &dir.path().join("beta.md"),
            "PRD-BETA",
            &md_beta,
            t0.checked_add_secs(20).unwrap(),
        );

        let ta = create_ready_task(
            &store,
            &prd_a,
            "T001",
            "src/alpha.rs",
            t0.checked_add_secs(30).unwrap(),
        );
        let tb = create_ready_task(
            &store,
            &prd_b,
            "T002",
            "src/beta.rs",
            t0.checked_add_secs(40).unwrap(),
        );

        // Tasks are partitioned cleanly by `prd_id` inside one `state.db` / `events.jsonl`.
        let tasks_a = store.list_tasks_for_prd(&prd_a).unwrap();
        let tasks_b = store.list_tasks_for_prd(&prd_b).unwrap();
        assert_eq!(tasks_a.len(), 1);
        assert_eq!(tasks_a[0].task_id, ta);
        assert_eq!(tasks_b.len(), 1);
        assert_eq!(tasks_b[0].task_id, tb);

        // Exact 4-tuple `(revision, source_sha256, material_sha256, content_event_id)` lineage matches.
        let lineage_a = store.get_prd_lineage(&prd_a).unwrap();
        assert!(lineage_a.is_approval_current());
        assert_eq!(lineage_a.current.revision, 1);
        assert_eq!(
            lineage_a.current.source_sha256,
            sha256_hex(md_alpha.as_bytes())
        );
        assert_eq!(
            lineage_a.current.material_sha256.as_deref(),
            Some(meta_a.material_sha256.as_str())
        );
        assert!(lineage_a.current.content_event_id.is_some());
        assert_eq!(lineage_a.approved.as_ref(), Some(&lineage_a.current));

        // Tampering `approved_content_event_id` in SQLite fails closed on claimability even if
        // revision, source_sha256, and material_sha256 still match!
        {
            let conn = rusqlite::Connection::open(store.db_path()).unwrap();
            conn.execute(
                "UPDATE prds SET approved_content_event_id = 'E-0000000000000000' WHERE prd_id = 'PRD-ALPHA'",
                [],
            )
            .unwrap();
        }
        assert!(!store.get_prd_lineage(&prd_a).unwrap().is_approval_current());
        let claim_err = store
            .claim_task(ClaimTaskInput {
                task_id: ta,
                claim_id: ClaimId::new("CLM-ALPHA-1").unwrap(),
                holder: actor("agent:w1"),
                identity: ClaimIdentity::default(),
                lease_ttl_secs: 600,
                max_claim_age_secs: 2400,
                now: t0.checked_add_secs(50).unwrap(),
            })
            .unwrap_err();
        assert!(matches!(
            claim_err,
            StoreError::Transition(TransitionError::OwningPrdLineageMismatch { .. })
        ));

        // Meanwhile PRD-BETA's claimability is completely unaffected!
        store
            .claim_task(ClaimTaskInput {
                task_id: tb,
                claim_id: ClaimId::new("CLM-BETA-1").unwrap(),
                holder: actor("agent:w2"),
                identity: ClaimIdentity::default(),
                lease_ttl_secs: 600,
                max_claim_age_secs: 2400,
                now: t0.checked_add_secs(51).unwrap(),
            })
            .unwrap();
    }

    #[test]
    fn atomic_file_sync_demotes_approval_preserves_active_claims_and_supersedes_requirements_nondestructively()
     {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join(anvil_store::ANVIL_STATE_DIRNAME);
        let prd_file = dir.path().join("external-prd.md");
        let t0 = ts("2026-12-08T10:00:00Z");

        let store = Store::init(
            &state_dir,
            ProjectId::new("prd-sync-proj").unwrap(),
            "Atomic PRD Sync",
            actor("human:lead"),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();

        let md_v1 = sample_prd_markdown(
            "Storage Engine v1",
            &[
                ("R001", "Original requirement one"),
                ("R002", "Deprecated requirement two"),
                ("R003", "Stable requirement three"),
            ],
        );
        let (prd_id, meta_v1) = create_approved_prd_via_file(
            &store,
            &prd_file,
            "PRD-001",
            &md_v1,
            t0.checked_add_secs(10).unwrap(),
        );

        let managed_path = store.managed_prd_path(&prd_id);
        assert_eq!(fs::read_to_string(&managed_path).unwrap(), md_v1);
        let v1_lineage = store.get_prd_lineage(&prd_id).unwrap();
        assert!(v1_lineage.is_approval_current());
        let v1_event_id = v1_lineage.current.content_event_id.clone().unwrap();

        // Create two ready tasks and claim T001 while leaving T002 unclaimed.
        let t1 = create_ready_task(
            &store,
            &prd_id,
            "T001",
            "src/claimed.rs",
            t0.checked_add_secs(20).unwrap(),
        );
        let t2 = create_ready_task(
            &store,
            &prd_id,
            "T002",
            "src/unclaimed.rs",
            t0.checked_add_secs(30).unwrap(),
        );
        let claim_id = ClaimId::new("CLM-ACTIVE-1").unwrap();
        store
            .claim_task(ClaimTaskInput {
                task_id: t1.clone(),
                claim_id: claim_id.clone(),
                holder: actor("agent:builder"),
                identity: ClaimIdentity::default(),
                lease_ttl_secs: 600,
                max_claim_age_secs: 2400,
                now: t0.checked_add_secs(40).unwrap(),
            })
            .unwrap();

        // Re-parsing unchanged `--file` is an idempotent no-op: does NOT demote approval!
        let seq_before_noop = store.status().unwrap().last_event_seq;
        let noop_outcome = store
            .sync_prd_from_file(
                prd_id.clone(),
                &prd_file,
                meta_v1.clone(),
                actor("human:lead"),
                t0.checked_add_secs(50).unwrap(),
            )
            .unwrap();
        assert!(matches!(noop_outcome, PrdSyncOutcome::Unchanged { .. }));
        assert_eq!(store.status().unwrap().last_event_seq, seq_before_noop);
        assert_eq!(store.get_prd(&prd_id).unwrap().status, PrdStatus::Approved);
        assert!(
            store
                .read_audit_log()
                .unwrap()
                .iter()
                .any(|r| r.kind == AuditKind::IdempotentNoOp && r.action == "prd_synced")
        );

        // Modify `--file` to v2: edit R001, remove R002, keep R003 unchanged, add R004.
        let md_v2 = sample_prd_markdown(
            "Storage Engine v2",
            &[
                ("R001", "Revised requirement one with stronger guarantees"),
                ("R003", "Stable requirement three"),
                ("R004", "Brand-new requirement four"),
            ],
        );
        fs::write(&prd_file, &md_v2).unwrap();
        let parsed_v2 = parse_prd(&md_v2).unwrap();
        let meta_v2 = ParsedPrdSyncMetadata::from_parsed_prd(&parsed_v2);

        let rev_outcome = store
            .sync_prd_from_file(
                prd_id.clone(),
                &prd_file,
                meta_v2.clone(),
                actor("human:lead"),
                t0.checked_add_secs(60).unwrap(),
            )
            .unwrap();
        let (rev_event, prev_status) = match rev_outcome {
            PrdSyncOutcome::Revised {
                event,
                managed_path: synced_path,
                prd,
                previous_status,
                ..
            } => {
                assert_eq!(synced_path, managed_path);
                assert_eq!(prd.status, PrdStatus::Draft);
                assert_eq!(prd.revision, 2);
                (event, previous_status)
            }
            other => panic!("expected Revised outcome, got {other:?}"),
        };
        assert_eq!(prev_status, PrdStatus::Approved);

        // 1. Managed PRD file atomically updated to exact v2 bytes with zero leftover temp files!
        assert_eq!(fs::read_to_string(&managed_path).unwrap(), md_v2);
        let managed_entries: Vec<String> = fs::read_dir(store.managed_prds_dir())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(managed_entries, vec!["PRD-001.md".to_owned()]);

        // 2. Approval demoted to `draft` while preserving exact historical v1 4-tuple approval lineage!
        let lineage_v2 = store.get_prd_lineage(&prd_id).unwrap();
        assert_eq!(lineage_v2.status, PrdStatus::Draft);
        assert!(!lineage_v2.is_approval_current());
        assert_eq!(lineage_v2.current.revision, 2);
        assert_eq!(
            lineage_v2.current.source_sha256,
            sha256_hex(md_v2.as_bytes())
        );
        assert_eq!(
            lineage_v2.current.material_sha256.as_deref(),
            Some(meta_v2.material_sha256.as_str())
        );
        assert_eq!(
            lineage_v2.current.content_event_id.as_ref(),
            Some(&rev_event.id)
        );
        let approved = lineage_v2
            .approved
            .as_ref()
            .expect("historical approval lineage must be retained");
        assert_eq!(approved.revision, 1);
        assert_eq!(approved.source_sha256, sha256_hex(md_v1.as_bytes()));
        assert_eq!(
            approved.material_sha256.as_deref(),
            Some(meta_v1.material_sha256.as_str())
        );
        assert_eq!(approved.content_event_id.as_ref(), Some(&v1_event_id));

        // 3. Active claim on T001 and its conflict lock are PRESERVED intact!
        let active_claim = store.get_claim(&claim_id).unwrap();
        assert_eq!(active_claim.status, ClaimStatus::Active);
        assert_eq!(
            store.get_task(&t1).unwrap().active_claim_id,
            Some(claim_id.clone())
        );
        assert_eq!(store.list_conflict_locks().unwrap().len(), 1);
        assert_eq!(
            store.list_conflict_locks().unwrap()[0].file_path,
            "src/claimed.rs"
        );
        // Holder can still record progress on preserved active claim!
        store
            .record_progress(RecordProgressInput {
                claim_id: claim_id.clone(),
                task_id: t1.clone(),
                actor: actor("agent:builder"),
                expected_generation: None,
                session_id: None,
                phase: "green".to_owned(),
                summary: "Still working under preserved claim".to_owned(),
                files_touched: vec!["src/claimed.rs".to_owned()],
                now: t0.checked_add_secs(70).unwrap(),
            })
            .unwrap();

        // 4. Unclaimed T002 CANNOT be claimed while PRD is demoted to draft!
        let err = store
            .claim_task(ClaimTaskInput {
                task_id: t2,
                claim_id: ClaimId::new("CLM-BLOCKED").unwrap(),
                holder: actor("agent:other"),
                identity: ClaimIdentity::default(),
                lease_ttl_secs: 600,
                max_claim_age_secs: 2400,
                now: t0.checked_add_secs(75).unwrap(),
            })
            .unwrap_err();
        assert!(matches!(
            err,
            StoreError::Transition(TransitionError::OwningPrdNotApproved { .. })
        ));

        // 5. Historical PRD revisions and requirement rows are NEVER deleted!
        assert_eq!(lineage_v2.revisions.len(), 2);
        assert_eq!(lineage_v2.revisions[0].revision, 1);
        assert_eq!(lineage_v2.revisions[1].revision, 2);

        assert_eq!(lineage_v2.active_requirements.len(), 3);
        assert_eq!(lineage_v2.active_requirements[0].requirement_id, "R001");
        assert_eq!(lineage_v2.active_requirements[0].revision, 2);
        assert_eq!(
            lineage_v2.active_requirements[0].text,
            "Revised requirement one with stronger guarantees"
        );
        assert_eq!(lineage_v2.active_requirements[1].requirement_id, "R003");
        assert_eq!(lineage_v2.active_requirements[1].revision, 1);
        assert_eq!(lineage_v2.active_requirements[2].requirement_id, "R004");
        assert_eq!(lineage_v2.active_requirements[2].revision, 2);

        assert_eq!(lineage_v2.superseded_requirements.len(), 2);
        assert_eq!(lineage_v2.superseded_requirements[0].requirement_id, "R001");
        assert_eq!(lineage_v2.superseded_requirements[0].revision, 1);
        assert_eq!(
            lineage_v2.superseded_requirements[0].status,
            PrdRequirementStatus::Superseded
        );
        assert_eq!(
            lineage_v2.superseded_requirements[0].superseded_at_revision,
            Some(2)
        );
        assert_eq!(lineage_v2.superseded_requirements[1].requirement_id, "R002");
        assert_eq!(lineage_v2.superseded_requirements[1].revision, 1);
        assert_eq!(
            lineage_v2.superseded_requirements[1].superseded_at_revision,
            Some(2)
        );

        // 6. Re-introducing R002 in revision 3 coexists cleanly with historical rev 1 superseded row!
        let md_v3 = sample_prd_markdown(
            "Storage Engine v3",
            &[
                ("R001", "Revised requirement one with stronger guarantees"),
                ("R002", "Reborn requirement two"),
                ("R003", "Stable requirement three"),
                ("R004", "Brand-new requirement four"),
            ],
        );
        fs::write(&prd_file, &md_v3).unwrap();
        let parsed_v3 = parse_prd(&md_v3).unwrap();
        let meta_v3 = ParsedPrdSyncMetadata::from_parsed_prd(&parsed_v3);
        store
            .sync_prd_from_file(
                prd_id.clone(),
                &prd_file,
                meta_v3,
                actor("human:lead"),
                t0.checked_add_secs(80).unwrap(),
            )
            .unwrap();
        let all_reqs_v3 = store.list_prd_requirements(&prd_id).unwrap();
        let r002_rows: Vec<_> = all_reqs_v3
            .iter()
            .filter(|r| r.requirement_id == "R002")
            .collect();
        assert_eq!(r002_rows.len(), 2);
        assert_eq!(r002_rows[0].revision, 1);
        assert_eq!(r002_rows[0].status, PrdRequirementStatus::Superseded);
        assert_eq!(r002_rows[1].revision, 3);
        assert_eq!(r002_rows[1].status, PrdRequirementStatus::Active);

        // 7. Full `replay_from_empty()` produces bit-identical canonical state SHA-256 and lineage!
        let live_snap = store.canonical_snapshot().unwrap();
        let (replayed, report) = Store::replay_from_empty(&state_dir).unwrap();
        assert_eq!(report.state_sha256, live_snap.state_sha256);
        assert_eq!(
            replayed.get_prd_lineage(&prd_id).unwrap(),
            store.get_prd_lineage(&prd_id).unwrap()
        );
    }

    #[test]
    fn atomic_file_sync_refuses_symlinks_archived_prds_oversized_and_fifo_sources_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join(anvil_store::ANVIL_STATE_DIRNAME);
        let t0 = ts("2026-12-08T10:00:00Z");

        let store = Store::init(
            &state_dir,
            ProjectId::new("prd-safety").unwrap(),
            "PRD Safety",
            actor("human:lead"),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();

        let md_v1 = sample_prd_markdown("Safe PRD", &[("R001", "Safe requirement")]);
        let prd_file = dir.path().join("safe.md");
        let (prd_id, meta_v1) = create_approved_prd_via_file(
            &store,
            &prd_file,
            "PRD-SAFE",
            &md_v1,
            t0.checked_add_secs(5).unwrap(),
        );

        // 1. Self-syncing directly from the managed PRD file works cleanly without corrupting it!
        let managed = store.managed_prd_path(&prd_id);
        let self_outcome = store
            .sync_prd_from_file(
                prd_id.clone(),
                &managed,
                meta_v1.clone(),
                actor("human:lead"),
                t0.checked_add_secs(10).unwrap(),
            )
            .unwrap();
        assert!(matches!(self_outcome, PrdSyncOutcome::Unchanged { .. }));
        assert_eq!(fs::read_to_string(&managed).unwrap(), md_v1);

        // 2. Oversized, empty, invalid UTF-8, and duplicate-req metadata fail closed
        let huge_file = dir.path().join("huge.md");
        fs::write(&huge_file, vec![b'a'; MAX_PRD_BYTES + 1]).unwrap();
        assert!(
            store
                .sync_prd_from_file(
                    prd_id.clone(),
                    &huge_file,
                    meta_v1.clone(),
                    actor("human:lead"),
                    t0.checked_add_secs(11).unwrap(),
                )
                .is_err()
        );

        let bad_utf8 = dir.path().join("bad_utf8.md");
        fs::write(&bad_utf8, [0xff, 0xfe, 0x00]).unwrap();
        assert!(
            store
                .sync_prd_from_file(
                    prd_id.clone(),
                    &bad_utf8,
                    meta_v1.clone(),
                    actor("human:lead"),
                    t0.checked_add_secs(12).unwrap(),
                )
                .is_err()
        );

        let dup_meta = ParsedPrdSyncMetadata {
            title: "Dup".to_owned(),
            source_sha256: sha256_hex(md_v1.as_bytes()),
            rich_context: Default::default(),
            material_sha256: sha256_hex(b"dup"),
            prerequisites: Vec::new(),
            requirements: vec![
                PrdRequirementRecord {
                    requirement_id: "R001".to_owned(),
                    text: "a".to_owned(),
                },
                PrdRequirementRecord {
                    requirement_id: "R001".to_owned(),
                    text: "b".to_owned(),
                },
            ],
        };
        assert!(
            store
                .sync_prd_from_file(
                    prd_id.clone(),
                    &prd_file,
                    dup_meta,
                    actor("human:lead"),
                    t0.checked_add_secs(13).unwrap(),
                )
                .is_err()
        );

        // 3. Unix symlinked destination file & FIFO source fail closed promptly
        #[cfg(unix)]
        {
            let fifo = dir.path().join("prd.fifo");
            let mk = std::process::Command::new("mkfifo").arg(&fifo).status();
            if mk.is_ok_and(|s| s.success()) {
                let start = std::time::Instant::now();
                assert!(
                    store
                        .sync_prd_from_file(
                            prd_id.clone(),
                            &fifo,
                            meta_v1.clone(),
                            actor("human:lead"),
                            t0.checked_add_secs(14).unwrap(),
                        )
                        .is_err()
                );
                assert!(start.elapsed() < std::time::Duration::from_secs(1));
            }

            let victim = dir.path().join("victim.txt");
            fs::write(&victim, "original-victim").unwrap();
            let sym_prd_id = PrdId::new("PRD-SYM").unwrap();
            let sym_managed = store.managed_prd_path(&sym_prd_id);
            std::os::unix::fs::symlink(&victim, &sym_managed).unwrap();
            assert!(
                store
                    .sync_prd_from_file(
                        sym_prd_id,
                        &prd_file,
                        meta_v1.clone(),
                        actor("human:lead"),
                        t0.checked_add_secs(15).unwrap(),
                    )
                    .is_err()
            );
            assert_eq!(fs::read_to_string(&victim).unwrap(), "original-victim");
            fs::remove_file(&sym_managed).unwrap();
        }

        // 4. Archived PRD rejects both unmodified and modified re-syncs fail-closed
        store
            .transition_prd(
                &prd_id,
                PrdStatus::Archived,
                Some("retire".to_owned()),
                None,
                actor("human:lead"),
                t0.checked_add_secs(20).unwrap(),
            )
            .unwrap();
        let err = store
            .sync_prd_from_file(
                prd_id.clone(),
                &prd_file,
                meta_v1,
                actor("human:lead"),
                t0.checked_add_secs(21).unwrap(),
            )
            .unwrap_err();
        assert!(matches!(
            err,
            StoreError::Transition(TransitionError::InvalidPrdTransition { .. })
        ));
    }

    #[test]
    fn lossless_evidence_attempts_retain_over_50_passing_and_failing_runs_with_exact_durations() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join(anvil_store::ANVIL_STATE_DIRNAME);
        let t0 = ts("2026-12-08T10:00:00Z");

        let store = Store::init(
            &state_dir,
            ProjectId::new("lossless-attempts").unwrap(),
            "Lossless Evidence Attempts",
            actor("human:lead"),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();

        let md = sample_prd_markdown("Lossless PRD", &[("R001", "Retain all attempts")]);
        let (prd_id, _) = create_approved_prd_via_file(
            &store,
            &dir.path().join("prd.md"),
            "PRD-001",
            &md,
            t0.checked_add_secs(5).unwrap(),
        );
        let task_id = create_ready_task(
            &store,
            &prd_id,
            "T001",
            "src/work.rs",
            t0.checked_add_secs(10).unwrap(),
        );
        let claim_id = ClaimId::new("CLM-LOSS-1").unwrap();
        let worker = actor("agent:builder");
        store
            .claim_task(ClaimTaskInput {
                task_id: task_id.clone(),
                claim_id: claim_id.clone(),
                holder: worker.clone(),
                identity: ClaimIdentity::default(),
                lease_ttl_secs: 3600,
                max_claim_age_secs: 7200,
                now: t0.checked_add_secs(20).unwrap(),
            })
            .unwrap();

        // Record 75 mixed passing & failing evidence capture attempts (>50!) with exact durations.
        const TOTAL_ATTEMPTS: usize = 75;
        let mut expected_durations = Vec::with_capacity(TOTAL_ATTEMPTS);
        let mut expected_passed = Vec::with_capacity(TOTAL_ATTEMPTS);
        let mut expected_exit_codes = Vec::with_capacity(TOTAL_ATTEMPTS);

        for i in 0..TOTAL_ATTEMPTS {
            let passed = i % 3 == 0;
            let exit_code = if passed {
                0
            } else if i % 5 == 0 {
                -1
            } else {
                i32::try_from((i % 7) + 1).unwrap()
            };
            let duration_ms: u64 = match i {
                0 => 0,
                1 => 1,
                2 => 1_337,
                3 => 999_999,
                _ => u64::try_from(i).unwrap() * 137 + 19,
            };
            expected_durations.push(duration_ms);
            expected_passed.push(passed);
            expected_exit_codes.push(exit_code);

            store
                .record_evidence_attempt(RecordEvidenceAttemptInput {
                    attempt_id: ProofId::new(format!("PRF-att-{i:03}")).unwrap(),
                    task_id: task_id.clone(),
                    claim_id: claim_id.clone(),
                    actor: worker.clone(),
                    command: "cargo test -p anvil-store".to_owned(),
                    exit_code,
                    passed,
                    duration_ms,
                    stdout_sha256: sha256_hex(format!("stdout-{i}").as_bytes()),
                    stderr_sha256: sha256_hex(format!("stderr-{i}").as_bytes()),
                    working_dir_rel: if i % 4 == 0 {
                        Some("crates/anvil-store/".to_owned())
                    } else {
                        None
                    },
                    now: t0.checked_add_secs(30 + i64::try_from(i).unwrap()).unwrap(),
                })
                .unwrap();
        }

        // All 75 attempts are retained in exact order with exact durations and zero truncation!
        let retained = store
            .list_evidence_attempts(&task_id, Some(&claim_id))
            .unwrap();
        assert_eq!(retained.len(), TOTAL_ATTEMPTS);
        for (i, att) in retained.iter().enumerate() {
            assert_eq!(att.attempt_id.as_str(), format!("PRF-att-{i:03}"));
            assert_eq!(att.duration_ms, expected_durations[i]);
            assert_eq!(att.passed, expected_passed[i]);
            assert_eq!(att.exit_code, expected_exit_codes[i]);
            assert_eq!(
                att.stdout_sha256,
                sha256_hex(format!("stdout-{i}").as_bytes())
            );
            assert_eq!(
                att.stderr_sha256,
                sha256_hex(format!("stderr-{i}").as_bytes())
            );
            if i % 4 == 0 {
                assert_eq!(att.working_dir_rel.as_deref(), Some("crates/anvil-store"));
            } else {
                assert_eq!(att.working_dir_rel, None);
            }
            if i > 0 {
                assert!(att.seq > retained[i - 1].seq);
            }
        }

        // Fail-closed validation: duplicate attempt_id, wrong actor, expired claim, inconsistent passed=true
        assert!(matches!(
            store.record_evidence_attempt(RecordEvidenceAttemptInput {
                attempt_id: ProofId::new("PRF-att-000").unwrap(),
                task_id: task_id.clone(),
                claim_id: claim_id.clone(),
                actor: worker.clone(),
                command: "cargo test".to_owned(),
                exit_code: 0,
                passed: true,
                duration_ms: 10,
                stdout_sha256: sha256_hex(b"o"),
                stderr_sha256: sha256_hex(b""),
                working_dir_rel: None,
                now: t0.checked_add_secs(200).unwrap(),
            }),
            Err(StoreError::AlreadyExists {
                kind: "EvidenceAttempt",
                ..
            })
        ));
        assert!(
            store
                .record_evidence_attempt(RecordEvidenceAttemptInput {
                    attempt_id: ProofId::new("PRF-att-bad-pass").unwrap(),
                    task_id: task_id.clone(),
                    claim_id: claim_id.clone(),
                    actor: worker.clone(),
                    command: "cargo test".to_owned(),
                    exit_code: 1,
                    passed: true,
                    duration_ms: 10,
                    stdout_sha256: sha256_hex(b"o"),
                    stderr_sha256: sha256_hex(b""),
                    working_dir_rel: None,
                    now: t0.checked_add_secs(201).unwrap(),
                })
                .is_err()
        );
        assert!(matches!(
            store.record_evidence_attempt(RecordEvidenceAttemptInput {
                attempt_id: ProofId::new("PRF-att-expired").unwrap(),
                task_id: task_id.clone(),
                claim_id: claim_id.clone(),
                actor: worker.clone(),
                command: "cargo test".to_owned(),
                exit_code: 0,
                passed: true,
                duration_ms: 10,
                stdout_sha256: sha256_hex(b"o"),
                stderr_sha256: sha256_hex(b""),
                working_dir_rel: None,
                now: t0.checked_add_secs(9000).unwrap(),
            }),
            Err(StoreError::ClaimExpired { .. })
        ));

        // Recording attempts NEVER breaks normal progress + submit_evidence + load_evidence_bundle!
        store
            .record_progress(RecordProgressInput {
                claim_id: claim_id.clone(),
                task_id: task_id.clone(),
                actor: worker.clone(),
                expected_generation: None,
                session_id: None,
                phase: "green".to_owned(),
                summary: "Ready to submit".to_owned(),
                files_touched: vec!["src/work.rs".to_owned()],
                now: t0.checked_add_secs(210).unwrap(),
            })
            .unwrap();
        let bundle = EvidenceBundle {
            command_proofs: vec![CommandProof {
                id: ProofId::new("PRF-cmd-final").unwrap(),
                command: "printf 'ok'".to_owned(),
                exit_code: 0,
                stdout_sha256: sha256_hex(b"ok"),
                stderr_sha256: sha256_hex(b""),
                duration_ms: 12,
                recorded_at: t0.checked_add_secs(220).unwrap(),
                working_dir_rel: None,
            }],
            diff_proofs: vec![DiffProof {
                id: ProofId::new("PRF-diff-final").unwrap(),
                base_commit: None,
                head_commit: None,
                files_changed: vec!["src/work.rs".to_owned()],
                diff_sha256: sha256_hex(b"diff"),
                recorded_at: t0.checked_add_secs(220).unwrap(),
            }],
            assertion_proofs: Vec::new(),
        };
        store
            .submit_evidence(
                &task_id,
                &claim_id,
                bundle.clone(),
                worker,
                t0.checked_add_secs(220).unwrap(),
            )
            .unwrap();
        assert_eq!(
            store.get_evidence_bundle(&task_id, &claim_id).unwrap(),
            bundle
        );
        assert_eq!(
            store.list_all_evidence_attempts().unwrap().len(),
            TOTAL_ATTEMPTS
        );

        // `replay_from_empty()` retains all 75 attempts and exact durations identically!
        let live_snap = store.canonical_snapshot().unwrap();
        let (replayed, report) = Store::replay_from_empty(&state_dir).unwrap();
        assert_eq!(report.state_sha256, live_snap.state_sha256);
        assert_eq!(
            replayed
                .list_evidence_attempts(&task_id, Some(&claim_id))
                .unwrap(),
            retained
        );
    }
}

mod backup {
    use super::*;

    #[test]
    fn online_snapshot_and_replay_restore_recovers_identical_canonical_state() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("live-state");
        let backup_dir = dir.path().join("snapshot-backup");
        let restored_dir = dir.path().join("restored-state");
        let t0 = ts("2026-12-08T11:00:00Z");

        let store = Store::init(
            &state_dir,
            ProjectId::new("backup-proj").unwrap(),
            "Warm Online Backup Project",
            actor("human:lead"),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();

        let md_v1 =
            sample_prd_markdown("Backup PRD v1", &[("R001", "Req one"), ("R002", "Req two")]);
        let prd_file = dir.path().join("prd.md");
        let (prd_id, _) = create_approved_prd_via_file(
            &store,
            &prd_file,
            "PRD-001",
            &md_v1,
            t0.checked_add_secs(5).unwrap(),
        );
        let task_id = create_ready_task(
            &store,
            &prd_id,
            "T001",
            "src/backup.rs",
            t0.checked_add_secs(10).unwrap(),
        );
        let claim_id = ClaimId::new("CLM-BKP-1").unwrap();
        let worker = actor("agent:builder");
        store
            .claim_task(ClaimTaskInput {
                task_id: task_id.clone(),
                claim_id: claim_id.clone(),
                holder: worker.clone(),
                identity: ClaimIdentity::default(),
                lease_ttl_secs: 3600,
                max_claim_age_secs: 7200,
                now: t0.checked_add_secs(20).unwrap(),
            })
            .unwrap();

        // Populate 55 passing & failing attempts + PRD revision supersession so all new tables have rows.
        for i in 0..55u64 {
            store
                .record_evidence_attempt(RecordEvidenceAttemptInput {
                    attempt_id: ProofId::new(format!("PRF-bkp-{i:03}")).unwrap(),
                    task_id: task_id.clone(),
                    claim_id: claim_id.clone(),
                    actor: worker.clone(),
                    command: "cargo test -p anvil-store".to_owned(),
                    exit_code: if i % 2 == 0 { 0 } else { 1 },
                    passed: i % 2 == 0,
                    duration_ms: i * 41 + 7,
                    stdout_sha256: sha256_hex(format!("o-{i}").as_bytes()),
                    stderr_sha256: sha256_hex(format!("e-{i}").as_bytes()),
                    working_dir_rel: None,
                    now: t0.checked_add_secs(30 + i64::try_from(i).unwrap()).unwrap(),
                })
                .unwrap();
        }
        let md_v2 = sample_prd_markdown(
            "Backup PRD v2",
            &[("R001", "Req one updated"), ("R003", "Req three")],
        );
        fs::write(&prd_file, &md_v2).unwrap();
        let parsed_v2 = parse_prd(&md_v2).unwrap();
        store
            .sync_prd_from_file(
                prd_id.clone(),
                &prd_file,
                ParsedPrdSyncMetadata::from_parsed_prd(&parsed_v2),
                actor("human:lead"),
                t0.checked_add_secs(120).unwrap(),
            )
            .unwrap();

        let live_snapshot = store.canonical_snapshot().unwrap();
        let backup_report = store
            .create_online_snapshot_backup(&backup_dir, t0.checked_add_secs(130).unwrap())
            .unwrap();

        assert_eq!(
            backup_report.manifest.state_sha256,
            live_snapshot.state_sha256
        );
        assert_eq!(
            backup_report.manifest.last_event_seq,
            live_snapshot.document.status.last_event_seq
        );
        assert_eq!(
            backup_report.manifest.last_event_id,
            live_snapshot.document.status.last_event_id
        );
        assert!(!backup_dir.join("snapshot.db-wal").exists());
        assert!(!backup_dir.join("snapshot.db-shm").exists());

        // Repeated read-only verification succeeds and never mutates `snapshot.db` bytes/hash.
        let v1 = verify_snapshot_backup(&backup_dir).unwrap();
        let v2 = verify_snapshot_backup(&backup_dir).unwrap();
        assert_eq!(v1, backup_report.manifest);
        assert_eq!(v2, backup_report.manifest);

        // Manifest enforces `#[serde(deny_unknown_fields)]`.
        let mut bad_manifest = serde_json::to_value(&v1).unwrap();
        bad_manifest
            .as_object_mut()
            .unwrap()
            .insert("unknown_field".to_owned(), serde_json::json!(true));
        assert!(serde_json::from_value::<SnapshotBackupManifest>(bad_manifest).is_err());

        // Replay restore recovers an identical canonical database state across all projected tables.
        let (restored_store, restore_report) =
            restore_from_snapshot_backup(&backup_dir, &restored_dir).unwrap();
        assert!(restore_report.matched_backup_db_snapshot);
        assert_eq!(restore_report.state_sha256, live_snapshot.state_sha256);
        assert_eq!(
            restore_report.events_replayed,
            live_snapshot.document.status.last_event_seq
        );

        let restored_snapshot = restored_store.canonical_snapshot().unwrap();
        assert_eq!(restored_snapshot.state_sha256, live_snapshot.state_sha256);
        assert_eq!(restored_snapshot.document, live_snapshot.document);
        assert_eq!(
            restored_store.list_all_evidence_attempts().unwrap().len(),
            55
        );
        assert_eq!(
            restored_store.get_prd_lineage(&prd_id).unwrap(),
            store.get_prd_lineage(&prd_id).unwrap()
        );
        restored_store.verify_head_parity().unwrap();

        // Restored store is immediately usable for live WAL writes!
        restored_store
            .record_progress(RecordProgressInput {
                claim_id,
                task_id,
                actor: worker,
                expected_generation: None,
                session_id: None,
                phase: "post-restore".to_owned(),
                summary: "Continuing work cleanly after restore".to_owned(),
                files_touched: vec!["src/backup.rs".to_owned()],
                now: t0.checked_add_secs(140).unwrap(),
            })
            .unwrap();
    }

    #[test]
    fn online_snapshot_and_replay_restore_is_consistent_under_active_wal_traffic() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("wal-live");
        let t0 = ts("2026-12-08T12:00:00Z");

        let store = Store::init(
            &state_dir,
            ProjectId::new("wal-backup-proj").unwrap(),
            "Active WAL Traffic Backup",
            actor("human:lead"),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();

        let md = sample_prd_markdown("WAL Traffic PRD", &[("R001", "Survive live WAL backups")]);
        let (prd_id, _) = create_approved_prd_via_file(
            &store,
            &dir.path().join("wal-prd.md"),
            "PRD-WAL",
            &md,
            t0.checked_add_secs(5).unwrap(),
        );
        let task_id = create_ready_task(
            &store,
            &prd_id,
            "T001",
            "src/wal.rs",
            t0.checked_add_secs(10).unwrap(),
        );
        let claim_id = ClaimId::new("CLM-WAL-1").unwrap();
        let worker = actor("agent:wal-worker");
        store
            .claim_task(ClaimTaskInput {
                task_id: task_id.clone(),
                claim_id: claim_id.clone(),
                holder: worker.clone(),
                identity: ClaimIdentity::default(),
                lease_ttl_secs: 3600,
                max_claim_age_secs: 7200,
                now: t0.checked_add_secs(20).unwrap(),
            })
            .unwrap();

        // Spawn 3 concurrent writer threads generating sustained WAL commits while taking
        // 4 overlapping warm online backups in parallel!
        let barrier = Arc::new(Barrier::new(4));
        let mut writer_handles = Vec::new();
        for writer_idx in 0..3usize {
            let sd = state_dir.clone();
            let tid = task_id.clone();
            let cid = claim_id.clone();
            let w = worker.clone();
            let gate = Arc::clone(&barrier);
            writer_handles.push(thread::spawn(move || {
                let s = Store::open(&sd).unwrap();
                gate.wait();
                for step in 0..15u64 {
                    let offset = 30
                        + i64::try_from(writer_idx).unwrap() * 100
                        + i64::try_from(step).unwrap();
                    s.record_evidence_attempt(RecordEvidenceAttemptInput {
                        attempt_id: ProofId::new(format!("PRF-wal-w{writer_idx}-s{step:02}"))
                            .unwrap(),
                        task_id: tid.clone(),
                        claim_id: cid.clone(),
                        actor: w.clone(),
                        command: "cargo test -p anvil-store".to_owned(),
                        exit_code: if step % 2 == 0 { 0 } else { 1 },
                        passed: step % 2 == 0,
                        duration_ms: step * 17 + u64::try_from(writer_idx).unwrap(),
                        stdout_sha256: sha256_hex(format!("w{writer_idx}-s{step}").as_bytes()),
                        stderr_sha256: sha256_hex(b""),
                        working_dir_rel: None,
                        now: t0.checked_add_secs(offset).unwrap(),
                    })
                    .unwrap();
                }
            }));
        }

        barrier.wait();
        let mut backup_dirs = Vec::new();
        for snap_idx in 0..4usize {
            let bdir = dir.path().join(format!("wal-backup-{snap_idx}"));
            let report = store
                .create_online_snapshot_backup(
                    &bdir,
                    t0.checked_add_secs(500 + i64::try_from(snap_idx).unwrap())
                        .unwrap(),
                )
                .unwrap();
            assert!(report.manifest.last_event_seq >= 8);
            backup_dirs.push((bdir, report.manifest));
            thread::sleep(std::time::Duration::from_millis(5));
        }

        for h in writer_handles {
            h.join().unwrap();
        }

        // Every single warm backup captured mid-traffic verifies and replay-restores identically!
        for (idx, (bdir, manifest)) in backup_dirs.iter().enumerate() {
            let verified = verify_snapshot_backup(bdir).unwrap();
            assert_eq!(verified, *manifest);

            let restore_dir = dir.path().join(format!("wal-restored-{idx}"));
            let (restored, restore_report) =
                restore_from_snapshot_backup(bdir, &restore_dir).unwrap();
            assert!(restore_report.matched_backup_db_snapshot);
            assert_eq!(restore_report.state_sha256, manifest.state_sha256);
            assert_eq!(restore_report.events_replayed, manifest.last_event_seq);
            assert_eq!(
                restored.canonical_snapshot().unwrap().state_sha256,
                manifest.state_sha256
            );
            restored.verify_head_parity().unwrap();
        }

        // Live store retained all 45 concurrent attempts and replays identically.
        assert_eq!(store.list_all_evidence_attempts().unwrap().len(), 45);
        let final_live_sha = store.canonical_snapshot().unwrap().state_sha256;
        let (_replayed, replay_report) = Store::replay_from_empty(&state_dir).unwrap();
        assert_eq!(replay_report.state_sha256, final_live_sha);
    }

    #[test]
    fn backup_verify_and_restore_fail_closed_on_tampering_sidecars_symlinks_and_existing_target() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("live");
        let backup_dir = dir.path().join("backup");
        let t0 = ts("2026-12-08T13:00:00Z");

        let store = Store::init(
            &state_dir,
            ProjectId::new("tamper-proj").unwrap(),
            "Tamper Guard",
            actor("human:lead"),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();
        store
            .create_prd(
                PrdId::new("PRD-1").unwrap(),
                "PRD 1",
                sha256_hex(b"prd1"),
                actor("human:lead"),
                t0.checked_add_secs(1).unwrap(),
            )
            .unwrap();

        let report = store
            .create_online_snapshot_backup(&backup_dir, t0.checked_add_secs(2).unwrap())
            .unwrap();

        // 1. Re-backing up into an already-occupied directory fails closed with AlreadyExists
        assert!(matches!(
            store.create_online_snapshot_backup(&backup_dir, t0.checked_add_secs(3).unwrap()),
            Err(StoreError::AlreadyExists {
                kind: "SnapshotBackup",
                ..
            })
        ));

        // 2. Restoring into an already-initialized target directory fails closed with AlreadyInitialized
        assert!(matches!(
            restore_from_snapshot_backup(&backup_dir, &state_dir),
            Err(StoreError::AlreadyInitialized(_))
        ));

        // 3. Stray `-wal` sidecar inside backup directory fails verification
        let stray_wal = backup_dir.join("snapshot.db-wal");
        fs::write(&stray_wal, b"stray-wal").unwrap();
        assert!(verify_snapshot_backup(&backup_dir).is_err());
        fs::remove_file(&stray_wal).unwrap();
        assert_eq!(
            verify_snapshot_backup(&backup_dir).unwrap(),
            report.manifest
        );

        // 4. Tampered `events.jsonl` fails verification & restore without initializing target dir
        let tampered_events_dir = dir.path().join("backup-bad-events");
        copy_backup_dir(&backup_dir, &tampered_events_dir);
        let mut ev_bytes = fs::read(tampered_events_dir.join(SNAPSHOT_EVENTS_FILENAME)).unwrap();
        ev_bytes.push(b' ');
        fs::write(tampered_events_dir.join(SNAPSHOT_EVENTS_FILENAME), ev_bytes).unwrap();
        assert!(verify_snapshot_backup(&tampered_events_dir).is_err());
        let clean_target = dir.path().join("untouched-target");
        assert!(restore_from_snapshot_backup(&tampered_events_dir, &clean_target).is_err());
        assert!(!clean_target.join("state.db").exists());

        // 5. Tampered `snapshot.db` fails verification
        let tampered_db_dir = dir.path().join("backup-bad-db");
        copy_backup_dir(&backup_dir, &tampered_db_dir);
        let mut db_bytes = fs::read(tampered_db_dir.join(SNAPSHOT_DB_FILENAME)).unwrap();
        db_bytes[0] ^= 0xff;
        fs::write(tampered_db_dir.join(SNAPSHOT_DB_FILENAME), db_bytes).unwrap();
        assert!(verify_snapshot_backup(&tampered_db_dir).is_err());

        // 6. Tampered `snapshot_manifest.json` (wrong state_sha256) fails verification
        let tampered_manifest_dir = dir.path().join("backup-bad-manifest");
        copy_backup_dir(&backup_dir, &tampered_manifest_dir);
        let mut bad_m = report.manifest.clone();
        bad_m.state_sha256 = sha256_hex(b"forged-state");
        fs::write(
            tampered_manifest_dir.join(SNAPSHOT_MANIFEST_FILENAME),
            serde_json::to_vec(&bad_m).unwrap(),
        )
        .unwrap();
        assert!(verify_snapshot_backup(&tampered_manifest_dir).is_err());

        // 7. Retired rows must not vanish from the verified snapshot even when
        // the file checksum matches and the ordinary projection is unchanged.
        let retired_dir = dir.path().join("backup-retired-lease");
        copy_backup_dir(&backup_dir, &retired_dir);
        let db = retired_dir.join(SNAPSHOT_DB_FILENAME);
        rusqlite::Connection::open(&db)
            .unwrap()
            .execute_batch(
                "CREATE TABLE bundle_claims (id TEXT PRIMARY KEY);
                 INSERT INTO bundle_claims VALUES ('BCLM-001');",
            )
            .unwrap();
        let mut modified = report.manifest.clone();
        modified.db_sha256 = sha256_hex(&fs::read(db).unwrap());
        fs::write(
            retired_dir.join(SNAPSHOT_MANIFEST_FILENAME),
            serde_json::to_vec(&modified).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            verify_snapshot_backup(&retired_dir),
            Err(StoreError::InvalidSchema(reason)) if reason.contains("retired execution groups")
        ));
        assert!(restore_from_snapshot_backup(&retired_dir, &clean_target).is_err());
        assert!(!clean_target.join("state.db").exists());

        // 8. Symlinked backup directory fails closed on Unix
        #[cfg(unix)]
        {
            let sym_backup = dir.path().join("symlink-backup");
            std::os::unix::fs::symlink(&backup_dir, &sym_backup).unwrap();
            assert!(verify_snapshot_backup(&sym_backup).is_err());
            assert!(
                restore_from_snapshot_backup(&sym_backup, dir.path().join("sym-restore")).is_err()
            );
        }
    }

    #[test]
    fn t001_isolated_rust_home_local_layout_and_direct_state_validation() {
        let root = tempfile::tempdir().unwrap();
        let user_home = root.path().join("home");
        let custom_rust_home = root.path().join("var-lib-anvil");
        let repo = root.path().join("demo-repo");
        fs::create_dir_all(&user_home).unwrap();
        fs::create_dir_all(&custom_rust_home).unwrap();
        fs::create_dir_all(repo.join(".git")).unwrap();

        // Seed a legacy `.anvil` directory inside the repo and user home to ensure isolation.
        let legacy_repo_dir = repo.join(LEGACY_ANVIL_STATE_DIRNAME);
        let legacy_home_dir = user_home.join(LEGACY_ANVIL_STATE_DIRNAME);
        fs::create_dir_all(&legacy_repo_dir).unwrap();
        fs::create_dir_all(&legacy_home_dir).unwrap();
        fs::write(legacy_repo_dir.join("sentinel.txt"), "legacy-repo").unwrap();
        fs::write(legacy_home_dir.join("sentinel.txt"), "legacy-home").unwrap();

        // 1. Default Rust home is `<user_home>/.anvil-rs`; explicit ANVIL_RS_HOME overrides directly.
        let default_rh = resolve_rust_home_dir(None, Some(&user_home)).unwrap();
        assert_eq!(default_rh, user_home.join(ANVIL_STATE_DIRNAME));
        let explicit_rh = resolve_rust_home_dir(Some(&custom_rust_home), Some(&user_home)).unwrap();
        assert_eq!(explicit_rh, custom_rust_home);

        // 2. Home layout resolves under `<rust_home>/workspaces/<key>/.anvil-rs` and linked worktrees share it.
        let ws_custom =
            resolve_workspace_paths_in_rust_home(&repo, &custom_rust_home, StateLayout::Home)
                .unwrap();
        assert_eq!(
            ws_custom.workspace_dir,
            custom_rust_home
                .join("workspaces")
                .join(&ws_custom.workspace_key)
        );
        assert_eq!(
            ws_custom.state_dir,
            ws_custom.workspace_dir.join(ANVIL_STATE_DIRNAME)
        );

        let wt_gitdir = repo.join(".git").join("worktrees").join("wt-isolated");
        fs::create_dir_all(&wt_gitdir).unwrap();
        fs::write(wt_gitdir.join("commondir"), "../..\n").unwrap();
        let wt_dir = root.path().join("wt-isolated");
        fs::create_dir_all(&wt_dir).unwrap();
        fs::write(
            wt_dir.join(".git"),
            format!("gitdir: {}\n", wt_gitdir.display()),
        )
        .unwrap();
        let ws_wt =
            resolve_workspace_paths_in_rust_home(&wt_dir, &custom_rust_home, StateLayout::Home)
                .unwrap();
        assert_eq!(ws_wt.state_dir, ws_custom.state_dir);

        // 3. Explicit local layout resolves to `<repo>/.anvil-rs` beside legacy `<repo>/.anvil`.
        let ws_local =
            resolve_workspace_paths_in_rust_home(&repo, &custom_rust_home, StateLayout::Local)
                .unwrap();
        assert_eq!(
            ws_local.state_dir,
            ws_custom.canonical_repo_root.join(ANVIL_STATE_DIRNAME)
        );

        // 4. `resolve_rust_home_dir` rejects unsafe or legacy targets fail-closed.
        assert!(resolve_rust_home_dir(Some(Path::new("relative/home")), Some(&user_home)).is_err());
        assert!(
            resolve_rust_home_dir(Some(Path::new("/tmp/../escape")), Some(&user_home)).is_err()
        );
        assert!(
            resolve_rust_home_dir(Some(Path::new("/tmp/bad\npath")), Some(&user_home)).is_err()
        );
        assert!(resolve_rust_home_dir(Some(Path::new("/")), Some(&user_home)).is_err());
        assert!(resolve_rust_home_dir(Some(&legacy_home_dir), Some(&user_home)).is_err());
        assert!(resolve_rust_home_dir(Some(&repo), Some(&user_home)).is_err());

        let file_target = root.path().join("not-a-dir");
        fs::write(&file_target, "plain-file").unwrap();
        assert!(resolve_rust_home_dir(Some(&file_target), Some(&user_home)).is_err());

        // 5. `validate_direct_rust_state_dir` accepts fresh & valid Rust v2 dirs, rejects legacy & unsafe targets.
        let fresh_direct = root.path().join("direct-rust-state");
        assert_eq!(
            validate_direct_rust_state_dir(&fresh_direct).unwrap(),
            fresh_direct
        );

        let t0 = ts("2026-12-11T19:00:00Z");
        let _store = Store::init(
            &fresh_direct,
            ProjectId::new("direct-ok").unwrap(),
            "Direct Rust",
            actor("rust-builder"),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();
        assert_eq!(
            validate_direct_rust_state_dir(&fresh_direct).unwrap(),
            fresh_direct
        );

        // Reject legacy `.anvil` path components (both existing and nonexistent).
        assert!(validate_direct_rust_state_dir(&legacy_repo_dir).is_err());
        assert!(validate_direct_rust_state_dir(root.path().join("nested").join(".anvil")).is_err());
        assert!(
            validate_direct_rust_state_dir(
                legacy_home_dir
                    .join("workspaces")
                    .join("proj")
                    .join(".anvil")
            )
            .is_err()
        );

        // Reject copied/renamed Python SQLite DB (`user_version = 28`, WAL mode) even when not named `.anvil`,
        // and guarantee ZERO `-shm`/`-wal` sidecar files are created during the read-only probe!
        let renamed_legacy_db = root.path().join("renamed-py-db-state");
        fs::create_dir_all(&renamed_legacy_db).unwrap();
        {
            let conn = rusqlite::Connection::open(renamed_legacy_db.join("state.db")).unwrap();
            conn.execute_batch(
                "PRAGMA journal_mode = WAL; PRAGMA user_version = 28; CREATE TABLE meta (k TEXT);",
            )
            .unwrap();
        }
        #[allow(
            clippy::let_underscore_must_use,
            reason = "optional SQLite -shm sidecar may already be absent after connection close"
        )]
        let _ = fs::remove_file(renamed_legacy_db.join("state.db-shm"));
        #[allow(
            clippy::let_underscore_must_use,
            reason = "optional SQLite -wal sidecar may already be absent after connection close"
        )]
        let _ = fs::remove_file(renamed_legacy_db.join("state.db-wal"));
        assert!(validate_direct_rust_state_dir(&renamed_legacy_db).is_err());
        assert!(
            !renamed_legacy_db.join("state.db-shm").exists()
                && !renamed_legacy_db.join("state.db-wal").exists(),
            "read-only direct-state probe must never create -shm/-wal sidecars on legacy WAL DB"
        );

        // Reject corrupt `state.db` even when coexisting with valid Rust `events.jsonl`.
        let corrupt_db_dir = root.path().join("corrupt-db-with-events");
        let _seed_corrupt = Store::init(
            &corrupt_db_dir,
            ProjectId::new("corrupt-db").unwrap(),
            "Corrupt DB",
            actor("rust-builder"),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();
        fs::write(corrupt_db_dir.join("state.db"), b"not-a-sqlite-file").unwrap();
        assert!(validate_direct_rust_state_dir(&corrupt_db_dir).is_err());

        // Reject malformed/non-UTF-8/non-object/empty/oversized-first-line `events.jsonl` fail-closed.
        for (name, content) in [
            ("non-utf8-events", vec![0xffu8, 0xfe, b'\n']),
            ("malformed-json-events", b"{not json\n".to_vec()),
            ("non-object-json-events", b"[1, 2, 3]\n".to_vec()),
            ("empty-events", Vec::new()),
            ("oversized-first-line", vec![b'x'; 70_000]),
        ] {
            let bad_ev_dir = root.path().join(name);
            fs::create_dir_all(&bad_ev_dir).unwrap();
            fs::write(bad_ev_dir.join("events.jsonl"), content).unwrap();
            assert!(
                validate_direct_rust_state_dir(&bad_ev_dir).is_err(),
                "expected direct-state validation failure for {name}"
            );
        }

        // Reject relative or `.anvil` `$HOME` fallback in `resolve_rust_home_dir`.
        assert!(resolve_rust_home_dir(None, Some(Path::new("relative/home"))).is_err());
        assert!(resolve_rust_home_dir(None, Some(&legacy_home_dir)).is_err());

        // Reject copied/renamed legacy Python `events.jsonl` lacking Rust v2 Event schema,
        // including >64 KiB files where byte 65,537 splits a multi-byte UTF-8 character later in the file!
        let renamed_legacy_events = root.path().join("renamed-py-events-state");
        fs::create_dir_all(&renamed_legacy_events).unwrap();
        let mut oversized_legacy_events = String::from(
            "{\"event_id\":\"E000001\",\"event_type\":\"project_initialized\",\"payload\":{}}\n",
        );
        while oversized_legacy_events.len() < 65_535 {
            oversized_legacy_events.push('a');
        }
        // Append a 4-byte emoji right across the 64 KiB + 1 read boundary.
        oversized_legacy_events.push_str("\u{1F980}\u{1F980}\n");
        fs::write(
            renamed_legacy_events.join("events.jsonl"),
            &oversized_legacy_events,
        )
        .unwrap();
        assert!(validate_direct_rust_state_dir(&renamed_legacy_events).is_err());

        // Reject legacy `anvil.db` / `tasks.db` even when coexisting with a valid Rust `events.jsonl`.
        let coexisting_legacy_db = root.path().join("coexisting-anvil-db");
        let _seed_store = Store::init(
            &coexisting_legacy_db,
            ProjectId::new("coexist-check").unwrap(),
            "Coexist Check",
            actor("rust-builder"),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();
        fs::write(coexisting_legacy_db.join("anvil.db"), b"legacy-db").unwrap();
        assert!(validate_direct_rust_state_dir(&coexisting_legacy_db).is_err());

        // Reject `.git` repo root, filesystem root, regular file, `..`, and control characters.
        assert!(validate_direct_rust_state_dir(&repo).is_err());
        assert!(validate_direct_rust_state_dir(Path::new("/")).is_err());
        assert!(validate_direct_rust_state_dir(&file_target).is_err());
        assert!(validate_direct_rust_state_dir(root.path().join("a/../b")).is_err());
        assert!(validate_direct_rust_state_dir(Path::new("/tmp/bad\0state")).is_err());

        // Reject symlinks (target, ancestor, canonical `.anvil` alias, and inner state entries) on Unix.
        #[cfg(unix)]
        {
            let real_dir = root.path().join("real-target");
            fs::create_dir_all(&real_dir).unwrap();
            let sym_dir = root.path().join("sym-target");
            std::os::unix::fs::symlink(&real_dir, &sym_dir).unwrap();
            assert!(validate_direct_rust_state_dir(&sym_dir).is_err());
            assert!(validate_direct_rust_state_dir(sym_dir.join("child-state")).is_err());
            assert!(resolve_rust_home_dir(Some(&sym_dir), Some(&user_home)).is_err());
            assert!(
                resolve_rust_home_dir(Some(&sym_dir.join("nested")), Some(&user_home)).is_err()
            );

            // Symlinked ancestor pointing to legacy `.anvil/` with an EXISTING child dir `sub/`
            // must STILL fail closed for both `--state-dir` and `ANVIL_RS_HOME`!
            let legacy_sub = legacy_repo_dir.join("sub");
            fs::create_dir_all(&legacy_sub).unwrap();
            let alias_to_legacy = root.path().join("alias-to-legacy");
            std::os::unix::fs::symlink(&legacy_repo_dir, &alias_to_legacy).unwrap();
            assert!(validate_direct_rust_state_dir(alias_to_legacy.join("sub")).is_err());
            assert!(
                validate_direct_rust_state_dir(alias_to_legacy.join("sub").join("new-child"))
                    .is_err()
            );
            assert!(
                resolve_rust_home_dir(Some(&alias_to_legacy.join("sub")), Some(&user_home))
                    .is_err()
            );

            let sym_entry_dir = root.path().join("sym-entry-state");
            fs::create_dir_all(&sym_entry_dir).unwrap();
            std::os::unix::fs::symlink(&file_target, sym_entry_dir.join("events.jsonl")).unwrap();
            assert!(validate_direct_rust_state_dir(&sym_entry_dir).is_err());

            // Symlinked `<rust_home>/workspaces` or `<rust_home>/workspaces/<key>/.anvil-rs`
            // must fail closed in `resolve_workspace_paths_in_rust_home` (`StateLayout::Home`).
            let sym_ws_rh = root.path().join("sym-workspaces-rh");
            fs::create_dir_all(&sym_ws_rh).unwrap();
            std::os::unix::fs::symlink(&legacy_repo_dir, sym_ws_rh.join("workspaces")).unwrap();
            assert!(
                resolve_workspace_paths_in_rust_home(&repo, &sym_ws_rh, StateLayout::Home).is_err()
            );

            let sym_st_rh = root.path().join("sym-state-rh");
            let expected_key = ws_custom.workspace_key.clone();
            let ws_parent = sym_st_rh.join("workspaces").join(&expected_key);
            fs::create_dir_all(&ws_parent).unwrap();
            std::os::unix::fs::symlink(&legacy_repo_dir, ws_parent.join(ANVIL_STATE_DIRNAME))
                .unwrap();
            assert!(
                resolve_workspace_paths_in_rust_home(&repo, &sym_st_rh, StateLayout::Home).is_err()
            );
        }

        // Verify legacy files remained 100% untouched.
        assert_eq!(
            fs::read_to_string(legacy_repo_dir.join("sentinel.txt")).unwrap(),
            "legacy-repo"
        );
        assert_eq!(
            fs::read_to_string(legacy_home_dir.join("sentinel.txt")).unwrap(),
            "legacy-home"
        );
    }

    #[test]
    fn t108_plan_transaction_checks_expected_revision_and_sha256_under_write_lock() {
        use anvil_core::{TaskPriority, TransitionError, VerificationContract};
        use anvil_store::{CreateTaskInput, ExpectedPrdRevision};

        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join(".anvil-rs");
        let store = Store::init(
            &state_dir,
            ProjectId::new("proj-plan-tx").unwrap(),
            "Plan Tx Project".to_owned(),
            actor("human:owner"),
            ts("2026-12-13T10:00:00Z"),
            EvidenceGatePolicy::default(),
        )
        .unwrap();

        let prd_id = PrdId::new("PRD-plan-tx").unwrap();
        let src_v1 = sample_prd_markdown("Plan Tx v1", &[("R001", "Check revision under lock.")]);
        let src_v2 = sample_prd_markdown("Plan Tx v2", &[("R001", "Intervening revision.")]);
        let prd_file = tmp.path().join("prd.md");
        fs::write(&prd_file, &src_v1).unwrap();

        // Revision 1: sync, review, approve.
        let parsed_v1 = parse_prd(&src_v1).unwrap();
        store
            .sync_prd_from_file(
                prd_id.clone(),
                &prd_file,
                ParsedPrdSyncMetadata::from_parsed_prd(&parsed_v1),
                actor("human:owner"),
                ts("2026-12-13T10:01:00Z"),
            )
            .unwrap();
        store
            .transition_prd(
                &prd_id,
                PrdStatus::Reviewed,
                None,
                None,
                actor("human:owner"),
                ts("2026-12-13T10:01:30Z"),
            )
            .unwrap();
        let authority = ApprovalAuthority::human_confirmed(actor("human:owner"));
        store
            .transition_prd(
                &prd_id,
                PrdStatus::Approved,
                None,
                Some(&authority),
                actor("human:owner"),
                ts("2026-12-13T10:02:00Z"),
            )
            .unwrap();
        let rev1 = store.get_prd(&prd_id).unwrap();
        assert_eq!(rev1.revision, 1);
        let expected_v1 = ExpectedPrdRevision::from_prd(&rev1);

        let make_planned = || {
            vec![(
                CreateTaskInput {
                    task_id: TaskId::new("plan-tx:T001").unwrap(),
                    prd_id: prd_id.clone(),
                    title: "Planned task under lock".to_owned(),
                    acceptance_criteria: vec!["Verify revision under lock".to_owned()],
                    conflict_files: vec!["crates/anvil-store/src/store.rs".to_owned()],
                    conflict_groups: Vec::new(),
                    depends_on: Vec::new(),
                    verification_contract: VerificationContract {
                        required_commands: vec!["cargo test".to_owned()],
                        ..VerificationContract::default()
                    },
                },
                TaskPriority::High,
            )]
        };

        // Intervening writer commits revision 2 (different bytes) and approves it.
        fs::write(&prd_file, &src_v2).unwrap();
        let parsed_v2 = parse_prd(&src_v2).unwrap();
        store
            .sync_prd_from_file(
                prd_id.clone(),
                &prd_file,
                ParsedPrdSyncMetadata::from_parsed_prd(&parsed_v2),
                actor("human:other"),
                ts("2026-12-13T10:03:00Z"),
            )
            .unwrap();
        store
            .transition_prd(
                &prd_id,
                PrdStatus::Reviewed,
                None,
                None,
                actor("human:owner"),
                ts("2026-12-13T10:03:10Z"),
            )
            .unwrap();
        store
            .transition_prd(
                &prd_id,
                PrdStatus::Approved,
                None,
                Some(&authority),
                actor("human:owner"),
                ts("2026-12-13T10:03:20Z"),
            )
            .unwrap();

        let events_before_v2_conflict = fs::read(store.events_log_path()).unwrap();
        let err = store
            .create_prioritized_plan_for_revision(
                &rev1,
                &expected_v1,
                make_planned(),
                Vec::new(),
                actor("human:owner"),
                ts("2026-12-13T10:03:30Z"),
            )
            .unwrap_err();
        assert!(
            matches!(
                err,
                StoreError::Transition(TransitionError::OwningPrdLineageMismatch { .. })
            ),
            "expected OwningPrdLineageMismatch on stale revision, got {err:?}"
        );
        assert_eq!(
            fs::read(store.events_log_path()).unwrap(),
            events_before_v2_conflict,
            "stale plan commit must append zero events"
        );
        assert!(store.list_tasks_for_prd(&prd_id).unwrap().is_empty());

        // Intervening writer reverts back to IDENTICAL v1 bytes at revision 3 and re-approves.
        fs::write(&prd_file, &src_v1).unwrap();
        store
            .sync_prd_from_file(
                prd_id.clone(),
                &prd_file,
                ParsedPrdSyncMetadata::from_parsed_prd(&parsed_v1),
                actor("human:other"),
                ts("2026-12-13T10:04:00Z"),
            )
            .unwrap();
        store
            .transition_prd(
                &prd_id,
                PrdStatus::Reviewed,
                None,
                None,
                actor("human:owner"),
                ts("2026-12-13T10:04:10Z"),
            )
            .unwrap();
        store
            .transition_prd(
                &prd_id,
                PrdStatus::Approved,
                None,
                Some(&authority),
                actor("human:owner"),
                ts("2026-12-13T10:04:20Z"),
            )
            .unwrap();
        let rev3 = store.get_prd(&prd_id).unwrap();
        assert_eq!(rev3.revision, 3);
        assert_eq!(
            rev3.content_sha256, rev1.content_sha256,
            "revision 3 must have identical source bytes to revision 1"
        );

        let events_before_v3_conflict = fs::read(store.events_log_path()).unwrap();
        // Even if caller passes the live rev3 PrdView alongside stale expected_v1 (rev 1, same bytes),
        // the write-lock expected_revision check MUST reject and append zero task events.
        let err_same_bytes = store
            .create_prioritized_plan_for_revision(
                &rev3,
                &expected_v1,
                make_planned(),
                Vec::new(),
                actor("human:owner"),
                ts("2026-12-13T10:04:30Z"),
            )
            .unwrap_err();
        assert!(
            matches!(
                err_same_bytes,
                StoreError::Transition(TransitionError::OwningPrdLineageMismatch { .. })
            ),
            "identical bytes at newer revision must still fail closed, got {err_same_bytes:?}"
        );
        assert_eq!(
            fs::read(store.events_log_path()).unwrap(),
            events_before_v3_conflict,
            "identical-bytes revision conflict must append zero events"
        );
        assert!(store.list_tasks_for_prd(&prd_id).unwrap().is_empty());

        // Mismatched expected_source_sha256 at matching revision 3 must also fail closed.
        let wrong_sha = ExpectedPrdRevision {
            expected_revision: rev3.revision,
            expected_source_sha256: "0".repeat(64),
        };
        let err_wrong_sha = store
            .create_prioritized_plan_for_revision(
                &rev3,
                &wrong_sha,
                make_planned(),
                Vec::new(),
                actor("human:owner"),
                ts("2026-12-13T10:04:40Z"),
            )
            .unwrap_err();
        assert!(
            matches!(
                err_wrong_sha,
                StoreError::Transition(TransitionError::OwningPrdLineageMismatch { .. })
            ),
            "wrong source sha256 must fail closed, got {err_wrong_sha:?}"
        );
        assert_eq!(
            fs::read(store.events_log_path()).unwrap(),
            events_before_v3_conflict
        );

        // When both expected_revision and expected_source_sha256 match under lock,
        // tasks are committed and visible exactly once after replay.
        let expected_v3 = ExpectedPrdRevision::from_prd(&rev3);
        let events = store
            .create_prioritized_plan_for_revision(
                &rev3,
                &expected_v3,
                make_planned(),
                Vec::new(),
                actor("human:owner"),
                ts("2026-12-13T10:05:00Z"),
            )
            .unwrap();
        assert!(!events.is_empty());
        let before_replay = store.list_tasks_for_prd(&prd_id).unwrap();
        assert_eq!(before_replay.len(), 1);
        assert_eq!(before_replay[0].task_id.as_str(), "plan-tx:T001");

        let (replayed_store, replay_report) = Store::replay_from_empty(&state_dir).unwrap();
        assert!(replay_report.events_replayed > 0);
        let after_replay = replayed_store.list_tasks_for_prd(&prd_id).unwrap();
        assert_eq!(after_replay.len(), 1);
        assert_eq!(after_replay[0].task_id.as_str(), "plan-tx:T001");
    }

    fn copy_backup_dir(src: &Path, dst: &Path) {
        fs::create_dir_all(dst).unwrap();
        for name in [
            SNAPSHOT_DB_FILENAME,
            SNAPSHOT_EVENTS_FILENAME,
            SNAPSHOT_MANIFEST_FILENAME,
        ] {
            fs::copy(src.join(name), dst.join(name)).unwrap();
        }
    }
}

mod prd_concurrency {
    use super::*;

    #[test]
    fn t001_two_handle_create_race_rejects_second_without_touching_files_or_events() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join(".anvil-rs");
        let t0 = ts("2026-12-14T10:00:00Z");

        let store_a = Store::init(
            &state_dir,
            ProjectId::new("t001-create-race").unwrap(),
            "T001 Create Race",
            actor("human:alice"),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();
        let store_b = Store::open(&state_dir).unwrap();

        let prd_id = PrdId::new("PRD-race").unwrap();
        assert!(matches!(
            store_a.get_prd(&prd_id),
            Err(StoreError::NotFound { kind: "PRD", .. })
        ));
        assert!(matches!(
            store_b.get_prd(&prd_id),
            Err(StoreError::NotFound { kind: "PRD", .. })
        ));

        let md_a = sample_prd_markdown("Alpha Create", &[("R001", "First writer wins.")]);
        let meta_a = ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&md_a).unwrap());
        let md_b = sample_prd_markdown("Beta Create", &[("R001", "Second writer loses.")]);
        let meta_b = ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&md_b).unwrap());

        let created = store_a
            .sync_prd_bytes_if_base(
                prd_id.clone(),
                md_a.as_bytes(),
                meta_a.clone(),
                &PrdWriteBase::Absent,
                actor("human:alice"),
                t0.checked_add_secs(1).unwrap(),
            )
            .unwrap();
        assert!(matches!(created, PrdSyncOutcome::Created { ref prd, .. } if prd.revision == 1));

        let events_after_create = fs::read(store_a.events_log_path()).unwrap();
        let managed_after_create = fs::read(store_a.managed_prd_path(&prd_id)).unwrap();

        // Second handle with different bytes expecting Absent -> AlreadyExists conflict.
        let err_diff = store_b
            .sync_prd_bytes_if_base(
                prd_id.clone(),
                md_b.as_bytes(),
                meta_b,
                &PrdWriteBase::Absent,
                actor("human:bob"),
                t0.checked_add_secs(2).unwrap(),
            )
            .unwrap_err();
        let conflict_diff = err_diff.prd_conflict().expect("expected PrdConflict");
        assert_eq!(conflict_diff.kind, PrdConflictKind::AlreadyExists);
        assert_eq!(conflict_diff.expected_revision, None);
        assert_eq!(conflict_diff.actual_revision, Some(1));

        // Second handle with IDENTICAL bytes expecting Absent -> still AlreadyExists conflict.
        let err_same = store_b
            .sync_prd_bytes_if_base(
                prd_id.clone(),
                md_a.as_bytes(),
                meta_a,
                &PrdWriteBase::Absent,
                actor("human:bob"),
                t0.checked_add_secs(3).unwrap(),
            )
            .unwrap_err();
        let conflict_same = err_same.prd_conflict().expect("expected PrdConflict");
        assert_eq!(conflict_same.kind, PrdConflictKind::AlreadyExists);
        assert_eq!(conflict_same.expected_revision, None);
        assert_eq!(conflict_same.actual_revision, Some(1));

        assert_eq!(
            fs::read(store_a.events_log_path()).unwrap(),
            events_after_create
        );
        assert_eq!(
            fs::read(store_a.managed_prd_path(&prd_id)).unwrap(),
            managed_after_create
        );
    }

    #[test]
    fn t001_two_handle_edit_race_and_stale_base_matrix() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join(".anvil-rs");
        let t0 = ts("2026-12-14T10:10:00Z");

        let store_a = Store::init(
            &state_dir,
            ProjectId::new("t001-edit-race").unwrap(),
            "T001 Edit Race",
            actor("human:alice"),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();
        let store_b = Store::open(&state_dir).unwrap();

        let prd_id = PrdId::new("PRD-edit").unwrap();
        let md_v1 = sample_prd_markdown("Edit Race v1", &[("R001", "Initial contract.")]);
        let meta_v1 = ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&md_v1).unwrap());
        let sha_v1 = sha256_hex(md_v1.as_bytes());

        store_a
            .sync_prd_bytes_if_base(
                prd_id.clone(),
                md_v1.as_bytes(),
                meta_v1,
                &PrdWriteBase::Absent,
                actor("human:alice"),
                t0.checked_add_secs(1).unwrap(),
            )
            .unwrap();

        // Both handles observe revision 1 before either writes.
        let inspected_a = store_a.get_prd(&prd_id).unwrap();
        let inspected_b = store_b.get_prd(&prd_id).unwrap();
        assert_eq!(inspected_a.revision, 1);
        assert_eq!(inspected_b.revision, 1);

        let md_v2 = sample_prd_markdown("Edit Race v2", &[("R001", "Handle A updated contract.")]);
        let meta_v2 = ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&md_v2).unwrap());
        let sha_v2 = sha256_hex(md_v2.as_bytes());
        let md_v2_b =
            sample_prd_markdown("Edit Race v2b", &[("R001", "Handle B stale replacement.")]);
        let meta_v2_b = ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&md_v2_b).unwrap());

        let rev2 = store_a
            .sync_prd_bytes_if_base(
                prd_id.clone(),
                md_v2.as_bytes(),
                meta_v2.clone(),
                &PrdWriteBase::from_prd(&inspected_a),
                actor("human:alice"),
                t0.checked_add_secs(2).unwrap(),
            )
            .unwrap();
        assert!(matches!(rev2, PrdSyncOutcome::Revised { ref prd, .. } if prd.revision == 2));

        let events_after_v2 = fs::read(store_a.events_log_path()).unwrap();
        let managed_after_v2 = fs::read(store_a.managed_prd_path(&prd_id)).unwrap();

        // (a) Stale base with different bytes -> RevisionMismatch.
        let err_stale = store_b
            .sync_prd_bytes_if_base(
                prd_id.clone(),
                md_v2_b.as_bytes(),
                meta_v2_b.clone(),
                &PrdWriteBase::from_prd(&inspected_b),
                actor("human:bob"),
                t0.checked_add_secs(3).unwrap(),
            )
            .unwrap_err();
        let c_stale = err_stale.prd_conflict().expect("expected PrdConflict");
        assert_eq!(c_stale.kind, PrdConflictKind::RevisionMismatch);
        assert_eq!(c_stale.expected_revision, Some(1));
        assert_eq!(c_stale.actual_revision, Some(2));

        // (b) Stale base carrying IDENTICAL proposed bytes to rev 2 -> still RevisionMismatch!
        let err_stale_same_bytes = store_b
            .sync_prd_bytes_if_base(
                prd_id.clone(),
                md_v2.as_bytes(),
                meta_v2.clone(),
                &PrdWriteBase::from_prd(&inspected_b),
                actor("human:bob"),
                t0.checked_add_secs(4).unwrap(),
            )
            .unwrap_err();
        let c_same = err_stale_same_bytes
            .prd_conflict()
            .expect("expected PrdConflict");
        assert_eq!(c_same.kind, PrdConflictKind::RevisionMismatch);
        assert_eq!(c_same.expected_revision, Some(1));
        assert_eq!(c_same.actual_revision, Some(2));

        // (c) Old revision number paired with current digest -> RevisionMismatch.
        let err_old_rev_new_sha = store_b
            .sync_prd_bytes_if_base(
                prd_id.clone(),
                md_v2_b.as_bytes(),
                meta_v2_b.clone(),
                &PrdWriteBase::revision(1, sha_v2.clone()),
                actor("human:bob"),
                t0.checked_add_secs(5).unwrap(),
            )
            .unwrap_err();
        let c_old_rev = err_old_rev_new_sha
            .prd_conflict()
            .expect("expected PrdConflict");
        assert_eq!(c_old_rev.kind, PrdConflictKind::RevisionMismatch);
        assert_eq!(c_old_rev.expected_revision, Some(1));
        assert_eq!(c_old_rev.actual_revision, Some(2));

        // (d) Current revision number paired with wrong digest -> DigestMismatch.
        let err_cur_rev_old_sha = store_b
            .sync_prd_bytes_if_base(
                prd_id.clone(),
                md_v2_b.as_bytes(),
                meta_v2_b.clone(),
                &PrdWriteBase::revision(2, sha_v1),
                actor("human:bob"),
                t0.checked_add_secs(6).unwrap(),
            )
            .unwrap_err();
        let c_digest = err_cur_rev_old_sha
            .prd_conflict()
            .expect("expected PrdConflict");
        assert_eq!(c_digest.kind, PrdConflictKind::DigestMismatch);
        assert_eq!(c_digest.expected_revision, Some(2));
        assert_eq!(c_digest.actual_revision, Some(2));

        // (e) Explicit `--file` replacement with stale base -> RevisionMismatch.
        let ext_file = tmp.path().join("external.md");
        fs::write(&ext_file, &md_v2_b).unwrap();
        let err_file_stale = store_b
            .sync_prd_from_file_if_base(
                prd_id.clone(),
                &ext_file,
                meta_v2_b.clone(),
                &PrdWriteBase::from_prd(&inspected_b),
                DivergentLocalPolicy::RejectIfDiverged,
                actor("human:bob"),
                t0.checked_add_secs(7).unwrap(),
            )
            .unwrap_err();
        let c_file = err_file_stale.prd_conflict().expect("expected PrdConflict");
        assert_eq!(c_file.kind, PrdConflictKind::RevisionMismatch);
        assert_eq!(c_file.expected_revision, Some(1));
        assert_eq!(c_file.actual_revision, Some(2));

        // (f) Revision base targeting a missing PRD -> Missing conflict.
        let missing_id = PrdId::new("PRD-missing").unwrap();
        let err_missing = store_b
            .sync_prd_bytes_if_base(
                missing_id,
                md_v2_b.as_bytes(),
                meta_v2_b,
                &PrdWriteBase::revision(1, sha_v2),
                actor("human:bob"),
                t0.checked_add_secs(8).unwrap(),
            )
            .unwrap_err();
        let c_missing = err_missing.prd_conflict().expect("expected PrdConflict");
        assert_eq!(c_missing.kind, PrdConflictKind::Missing);
        assert_eq!(c_missing.expected_revision, Some(1));
        assert_eq!(c_missing.actual_revision, None);

        // Zero events appended and zero file changes across every rejected write.
        assert_eq!(
            fs::read(store_a.events_log_path()).unwrap(),
            events_after_v2
        );
        assert_eq!(
            fs::read(store_a.managed_prd_path(&prd_id)).unwrap(),
            managed_after_v2
        );
    }

    #[test]
    fn t001_other_prd_change_does_not_invalidate_and_prose_vs_unchanged_semantics() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join(".anvil-rs");
        let t0 = ts("2026-12-14T10:20:00Z");

        let store_a = Store::init(
            &state_dir,
            ProjectId::new("t001-isolation").unwrap(),
            "T001 Isolation",
            actor("human:alice"),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();
        let store_b = Store::open(&state_dir).unwrap();

        let prd_alpha = PrdId::new("PRD-alpha").unwrap();
        let prd_beta = PrdId::new("PRD-beta").unwrap();

        let md_a1 = sample_prd_markdown("Alpha", &[("R001", "Core behavior.")]);
        let meta_a1 = ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&md_a1).unwrap());
        store_a
            .sync_prd_bytes_if_base(
                prd_alpha.clone(),
                md_a1.as_bytes(),
                meta_a1.clone(),
                &PrdWriteBase::Absent,
                actor("human:alice"),
                t0.checked_add_secs(1).unwrap(),
            )
            .unwrap();
        // Review and approve Alpha rev 1.
        let base_a1 = ExpectedPrdRevision::from_prd(&store_a.get_prd(&prd_alpha).unwrap());
        store_a
            .transition_prd_if_base(
                &prd_alpha,
                PrdStatus::Reviewed,
                &base_a1,
                None,
                None,
                actor("human:alice"),
                t0.checked_add_secs(2).unwrap(),
            )
            .unwrap();
        let auth = ApprovalAuthority::human_confirmed(actor("human:alice"));
        store_a
            .transition_prd_if_base(
                &prd_alpha,
                PrdStatus::Approved,
                &base_a1,
                None,
                Some(&auth),
                actor("human:alice"),
                t0.checked_add_secs(3).unwrap(),
            )
            .unwrap();

        // Handle A inspects Alpha at rev 1; Handle B creates and revises Beta concurrently.
        let inspected_a1 = store_a.get_prd(&prd_alpha).unwrap();
        let md_b1 = sample_prd_markdown("Beta", &[("R001", "Unrelated PRD.")]);
        let meta_b1 = ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&md_b1).unwrap());
        store_b
            .sync_prd_bytes_if_base(
                prd_beta.clone(),
                md_b1.as_bytes(),
                meta_b1,
                &PrdWriteBase::Absent,
                actor("human:bob"),
                t0.checked_add_secs(4).unwrap(),
            )
            .unwrap();

        // Unchanged bytes + metadata on current base returns same revision with zero extra events.
        let events_before_noop = fs::read(store_a.events_log_path()).unwrap();
        let noop = store_a
            .sync_prd_bytes_if_base(
                prd_alpha.clone(),
                md_a1.as_bytes(),
                meta_a1,
                &PrdWriteBase::from_prd(&inspected_a1),
                actor("human:alice"),
                t0.checked_add_secs(5).unwrap(),
            )
            .unwrap();
        assert!(matches!(
            noop,
            PrdSyncOutcome::Unchanged { ref prd, .. }
                if prd.revision == 1 && prd.status == PrdStatus::Approved
        ));
        assert_eq!(
            fs::read(store_a.events_log_path()).unwrap(),
            events_before_noop
        );

        // Prose/title-only change (identical material_sha256) on current base records ONE new draft
        // revision while preserving prior approval history.
        let md_a2_prose = md_a1.replace("# Project: Alpha", "# Project: Alpha Clarified");
        let parsed_a2 = parse_prd(&md_a2_prose).unwrap();
        let meta_a2 = ParsedPrdSyncMetadata::from_parsed_prd(&parsed_a2);
        assert_eq!(
            meta_a2.material_sha256,
            inspected_a1.material_sha256.clone().unwrap(),
            "test fixture must be prose-only (identical material_sha256)"
        );
        assert_ne!(meta_a2.source_sha256, inspected_a1.content_sha256);

        let lines_before_prose = fs::read_to_string(store_a.events_log_path())
            .unwrap()
            .lines()
            .count();
        let revised = store_a
            .sync_prd_bytes_if_base(
                prd_alpha.clone(),
                md_a2_prose.as_bytes(),
                meta_a2,
                &PrdWriteBase::from_prd(&inspected_a1),
                actor("human:alice"),
                t0.checked_add_secs(6).unwrap(),
            )
            .unwrap();
        match revised {
            PrdSyncOutcome::Revised {
                prd,
                previous_status,
                ..
            } => {
                assert_eq!(previous_status, PrdStatus::Approved);
                assert_eq!(prd.revision, 2);
                assert_eq!(prd.status, PrdStatus::Draft);
                assert_eq!(prd.approved_revision, Some(1));
                assert_eq!(
                    prd.approved_content_sha256.as_deref(),
                    Some(inspected_a1.content_sha256.as_str())
                );
                assert_eq!(prd.approved_material_sha256, inspected_a1.material_sha256);
            }
            other => panic!("expected Revised outcome, got {other:?}"),
        }
        let lines_after_prose = fs::read_to_string(store_a.events_log_path())
            .unwrap()
            .lines()
            .count();
        assert_eq!(lines_after_prose, lines_before_prose + 1);
    }

    #[test]
    fn t002_status_transitions_bound_to_inspected_revision_and_authority() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join(".anvil-rs");
        let t0 = ts("2026-12-14T10:30:00Z");

        let store_a = Store::init(
            &state_dir,
            ProjectId::new("t002-status-bind").unwrap(),
            "T002 Status Bind",
            actor("human:alice"),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();
        let store_b = Store::open(&state_dir).unwrap();

        let prd_id = PrdId::new("PRD-status").unwrap();
        let md_v1 = sample_prd_markdown("Status v1", &[("R001", "v1")]);
        let meta_v1 = ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&md_v1).unwrap());
        store_a
            .sync_prd_bytes_if_base(
                prd_id.clone(),
                md_v1.as_bytes(),
                meta_v1,
                &PrdWriteBase::Absent,
                actor("human:alice"),
                t0.checked_add_secs(1).unwrap(),
            )
            .unwrap();

        let base_v1 = ExpectedPrdRevision::from_prd(&store_b.get_prd(&prd_id).unwrap());

        // Handle A replaces draft v1 with draft v2.
        let md_v2 = sample_prd_markdown("Status v2", &[("R001", "v2")]);
        let meta_v2 = ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&md_v2).unwrap());
        store_a
            .sync_prd_bytes_if_base(
                prd_id.clone(),
                md_v2.as_bytes(),
                meta_v2,
                &PrdWriteBase::Revision(base_v1.clone()),
                actor("human:alice"),
                t0.checked_add_secs(2).unwrap(),
            )
            .unwrap();

        // Handle B tries to mark stale v1 as Reviewed -> RevisionMismatch, zero events appended.
        let events_before_stale_review = fs::read(store_a.events_log_path()).unwrap();
        let err_stale_review = store_b
            .transition_prd_if_base(
                &prd_id,
                PrdStatus::Reviewed,
                &base_v1,
                Some("stale review".to_owned()),
                None,
                actor("human:bob"),
                t0.checked_add_secs(3).unwrap(),
            )
            .unwrap_err();
        let c_stale_rev = err_stale_review
            .prd_conflict()
            .expect("expected PrdConflict");
        assert_eq!(c_stale_rev.kind, PrdConflictKind::RevisionMismatch);
        assert_eq!(c_stale_rev.expected_revision, Some(1));
        assert_eq!(c_stale_rev.actual_revision, Some(2));
        assert_eq!(
            fs::read(store_a.events_log_path()).unwrap(),
            events_before_stale_review
        );

        // Handle A reviews v2, then revises to v3 and reviews v3 (newer revision also in Reviewed).
        let base_v2 = ExpectedPrdRevision::from_prd(&store_a.get_prd(&prd_id).unwrap());
        store_a
            .transition_prd_if_base(
                &prd_id,
                PrdStatus::Reviewed,
                &base_v2,
                None,
                None,
                actor("human:alice"),
                t0.checked_add_secs(4).unwrap(),
            )
            .unwrap();

        let md_v3 = sample_prd_markdown("Status v3", &[("R001", "v3")]);
        let meta_v3 = ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&md_v3).unwrap());
        store_a
            .sync_prd_bytes_if_base(
                prd_id.clone(),
                md_v3.as_bytes(),
                meta_v3,
                &PrdWriteBase::Revision(base_v2.clone()),
                actor("human:alice"),
                t0.checked_add_secs(5).unwrap(),
            )
            .unwrap();
        let base_v3 = ExpectedPrdRevision::from_prd(&store_a.get_prd(&prd_id).unwrap());
        store_a
            .transition_prd_if_base(
                &prd_id,
                PrdStatus::Reviewed,
                &base_v3,
                None,
                None,
                actor("human:alice"),
                t0.checked_add_secs(6).unwrap(),
            )
            .unwrap();

        let events_before_approve_checks = fs::read(store_a.events_log_path()).unwrap();
        let auth = ApprovalAuthority::human_confirmed(actor("human:bob"));

        // Handle B tries to approve stale v2 even though v3 is already Reviewed -> RevisionMismatch.
        let err_stale_approve = store_b
            .transition_prd_if_base(
                &prd_id,
                PrdStatus::Approved,
                &base_v2,
                None,
                Some(&auth),
                actor("human:bob"),
                t0.checked_add_secs(7).unwrap(),
            )
            .unwrap_err();
        let c_stale_app = err_stale_approve
            .prd_conflict()
            .expect("expected PrdConflict");
        assert_eq!(c_stale_app.kind, PrdConflictKind::RevisionMismatch);
        assert_eq!(c_stale_app.expected_revision, Some(2));
        assert_eq!(c_stale_app.actual_revision, Some(3));

        // Wrong digest on current rev 3 -> DigestMismatch.
        let err_wrong_digest = store_b
            .transition_prd_if_base(
                &prd_id,
                PrdStatus::Approved,
                &ExpectedPrdRevision {
                    expected_revision: 3,
                    expected_source_sha256: base_v2.expected_source_sha256.clone(),
                },
                None,
                Some(&auth),
                actor("human:bob"),
                t0.checked_add_secs(8).unwrap(),
            )
            .unwrap_err();
        let c_wrong_dig = err_wrong_digest
            .prd_conflict()
            .expect("expected PrdConflict");
        assert_eq!(c_wrong_dig.kind, PrdConflictKind::DigestMismatch);
        assert_eq!(c_wrong_dig.expected_revision, Some(3));
        assert_eq!(c_wrong_dig.actual_revision, Some(3));

        // Current rev 3 without human approval authority -> HumanApprovalRequired.
        let err_no_auth = store_b
            .transition_prd_if_base(
                &prd_id,
                PrdStatus::Approved,
                &base_v3,
                None,
                None,
                actor("human:bob"),
                t0.checked_add_secs(9).unwrap(),
            )
            .unwrap_err();
        assert!(matches!(
            err_no_auth,
            StoreError::Transition(TransitionError::HumanApprovalRequired { .. })
        ));
        assert_eq!(
            fs::read(store_a.events_log_path()).unwrap(),
            events_before_approve_checks
        );

        // Refreshing and re-confirming at rev 3 records exactly one status event.
        let lines_before_ok = fs::read_to_string(store_a.events_log_path())
            .unwrap()
            .lines()
            .count();
        let ev = store_b
            .transition_prd_if_base(
                &prd_id,
                PrdStatus::Approved,
                &base_v3,
                Some("confirmed v3".to_owned()),
                Some(&auth),
                actor("human:bob"),
                t0.checked_add_secs(10).unwrap(),
            )
            .unwrap();
        assert_eq!(ev.payload.action_name(), "prd_status_changed");
        let lines_after_ok = fs::read_to_string(store_a.events_log_path())
            .unwrap()
            .lines()
            .count();
        assert_eq!(lines_after_ok, lines_before_ok + 1);
        assert_eq!(
            store_a.get_prd(&prd_id).unwrap().status,
            PrdStatus::Approved
        );
    }

    #[test]
    fn t007_verified_copy_survives_local_divergence_reopen_replay_and_legacy_fallback() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join(".anvil-rs");
        let t0 = ts("2026-12-14T10:40:00Z");

        let store = Store::init(
            &state_dir,
            ProjectId::new("t007-verified").unwrap(),
            "T007 Verified Copy",
            actor("human:alice"),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();

        let prd_id = PrdId::new("PRD-ver").unwrap();
        let md_v1 = sample_prd_markdown("Verified v1", &[("R001", "Submitted contract bytes.")]);
        let meta_v1 = ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&md_v1).unwrap());
        let sha_v1 = sha256_hex(md_v1.as_bytes());

        store
            .sync_prd_bytes_if_base(
                prd_id.clone(),
                md_v1.as_bytes(),
                meta_v1,
                &PrdWriteBase::Absent,
                actor("human:alice"),
                t0.checked_add_secs(1).unwrap(),
            )
            .unwrap();

        let verified_clean = store.read_verified_prd_source(&prd_id).unwrap();
        assert_eq!(verified_clean.revision, 1);
        assert_eq!(verified_clean.source_sha256, sha_v1);
        assert_eq!(verified_clean.bytes, md_v1.as_bytes());
        assert_eq!(verified_clean.markdown, md_v1);
        assert_eq!(verified_clean.origin, VerifiedPrdSourceOrigin::VerifiedCopy);
        assert!(!verified_clean.editable_diverged);
        assert_eq!(
            verified_clean.editable_sha256.as_deref(),
            Some(sha_v1.as_str())
        );

        // Modify editable managed file after submission.
        let md_local_edit =
            sample_prd_markdown("Local Unsubmitted Edit", &[("R001", "Draft edit.")]);
        let sha_local = sha256_hex(md_local_edit.as_bytes());
        let editable_path = store.managed_prd_path(&prd_id);
        fs::write(&editable_path, &md_local_edit).unwrap();

        // Verified read returns submitted bytes + divergence flag while leaving both files intact.
        let verified_div = store.read_verified_prd_source(&prd_id).unwrap();
        assert_eq!(verified_div.bytes, md_v1.as_bytes());
        assert_eq!(verified_div.source_sha256, sha_v1);
        assert_eq!(verified_div.revision, 1);
        assert_eq!(verified_div.origin, VerifiedPrdSourceOrigin::VerifiedCopy);
        assert!(verified_div.editable_diverged);
        assert_eq!(
            verified_div.editable_sha256.as_deref(),
            Some(sha_local.as_str())
        );
        assert_eq!(fs::read_to_string(&editable_path).unwrap(), md_local_edit);

        // Survives reopen (Store & ReadOnlyStore) and replay_from_empty() with schema v2 intact.
        let ro = ReadOnlyStore::open(&state_dir).unwrap();
        let ro_verified = ro.read_verified_prd_source(&prd_id).unwrap();
        assert_eq!(ro_verified, verified_div);
        drop(ro);

        let events_before_replay = fs::read(store.events_log_path()).unwrap();
        let (replayed, report) = Store::replay_from_empty(&state_dir).unwrap();
        assert!(report.events_replayed >= 2);
        assert_eq!(
            inspect_readonly_schema_version(&replayed.db_path()).unwrap(),
            SCHEMA_VERSION
        );
        assert_eq!(
            fs::read(replayed.events_log_path()).unwrap(),
            events_before_replay
        );
        let after_replay = replayed.read_verified_prd_source(&prd_id).unwrap();
        assert_eq!(after_replay, verified_div);
        assert_eq!(fs::read_to_string(&editable_path).unwrap(), md_local_edit);

        // Legacy fallback: remove verified copies directory to simulate an older state dir.
        fs::remove_dir_all(replayed.verified_prd_sources_dir()).unwrap();

        // Legacy file mismatched -> PrdSourceUnavailable (never invents content).
        let err_mismatch = replayed.read_verified_prd_source(&prd_id).unwrap_err();
        assert!(matches!(
            err_mismatch,
            StoreError::PrdSourceUnavailable { revision: 1, .. }
        ));

        // Legacy file restored to exact recorded digest -> LegacyManagedFile fallback succeeds.
        fs::write(&editable_path, &md_v1).unwrap();
        let legacy_ok = replayed.read_verified_prd_source(&prd_id).unwrap();
        assert_eq!(legacy_ok.bytes, md_v1.as_bytes());
        assert_eq!(legacy_ok.origin, VerifiedPrdSourceOrigin::LegacyManagedFile);
        assert!(!legacy_ok.editable_diverged);

        // Legacy file missing -> PrdSourceUnavailable.
        fs::remove_file(&editable_path).unwrap();
        let err_missing = replayed.read_verified_prd_source(&prd_id).unwrap_err();
        assert!(matches!(
            err_missing,
            StoreError::PrdSourceUnavailable { revision: 1, .. }
        ));
    }

    #[test]
    fn t007_divergent_local_conflict_and_explicit_local_submit_with_final_check() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join(".anvil-rs");
        let t0 = ts("2026-12-14T10:50:00Z");

        let store = Store::init(
            &state_dir,
            ProjectId::new("t007-div-submit").unwrap(),
            "T007 Divergent Submit",
            actor("human:alice"),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();

        let prd_id = PrdId::new("PRD-div").unwrap();
        let md_v1 = sample_prd_markdown("Div v1", &[("R001", "Base version.")]);
        let meta_v1 = ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&md_v1).unwrap());
        store
            .sync_prd_bytes_if_base(
                prd_id.clone(),
                md_v1.as_bytes(),
                meta_v1,
                &PrdWriteBase::Absent,
                actor("human:alice"),
                t0.checked_add_secs(1).unwrap(),
            )
            .unwrap();
        let base_v1 = PrdWriteBase::from_prd(&store.get_prd(&prd_id).unwrap());

        // Local user edits editable managed Markdown on disk.
        let editable_path = store.managed_prd_path(&prd_id);
        let md_local_v2 = sample_prd_markdown("Div Local v2", &[("R001", "Local edit v2.")]);
        fs::write(&editable_path, &md_local_v2).unwrap();

        let events_before = fs::read(store.events_log_path()).unwrap();

        // 1. Unrelated byte edit on valid base MUST conflict rather than clobber local Markdown.
        let md_unrelated = sample_prd_markdown("Unrelated API Edit", &[("R001", "API edit.")]);
        let meta_unrelated =
            ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&md_unrelated).unwrap());
        let err_div_bytes = store
            .sync_prd_bytes_if_base(
                prd_id.clone(),
                md_unrelated.as_bytes(),
                meta_unrelated.clone(),
                &base_v1,
                actor("human:bob"),
                t0.checked_add_secs(2).unwrap(),
            )
            .unwrap_err();
        let c_div_bytes = err_div_bytes.prd_conflict().expect("expected PrdConflict");
        assert_eq!(c_div_bytes.kind, PrdConflictKind::LocalSourceDiverged);
        assert_eq!(c_div_bytes.actual_revision, Some(1));

        // 2. Unrelated external `--file` edit with RejectIfDiverged MUST also conflict.
        let other_file = tmp.path().join("other.md");
        fs::write(&other_file, &md_unrelated).unwrap();
        let err_div_file = store
            .sync_prd_from_file_if_base(
                prd_id.clone(),
                &other_file,
                meta_unrelated,
                &base_v1,
                DivergentLocalPolicy::RejectIfDiverged,
                actor("human:bob"),
                t0.checked_add_secs(3).unwrap(),
            )
            .unwrap_err();
        let c_div_file = err_div_file.prd_conflict().expect("expected PrdConflict");
        assert_eq!(c_div_file.kind, PrdConflictKind::LocalSourceDiverged);
        assert_eq!(c_div_file.actual_revision, Some(1));

        // Both local file and submitted verified copy remain untouched.
        assert_eq!(fs::read_to_string(&editable_path).unwrap(), md_local_v2);
        assert_eq!(
            store.read_verified_prd_source(&prd_id).unwrap().markdown,
            md_v1
        );
        assert_eq!(fs::read(store.events_log_path()).unwrap(), events_before);

        // 3. Explicit submission of divergent local file STILL requires a valid base.
        let meta_local_v2 =
            ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&md_local_v2).unwrap());
        let err_stale_explicit = store
            .sync_prd_from_file_if_base(
                prd_id.clone(),
                &editable_path,
                meta_local_v2.clone(),
                &PrdWriteBase::revision(99, sha256_hex(md_v1.as_bytes())),
                DivergentLocalPolicy::AllowExplicitLocalSubmit,
                actor("human:alice"),
                t0.checked_add_secs(4).unwrap(),
            )
            .unwrap_err();
        let c_stale_exp = err_stale_explicit
            .prd_conflict()
            .expect("expected PrdConflict");
        assert_eq!(c_stale_exp.kind, PrdConflictKind::RevisionMismatch);

        // 4. Deterministic under-lock final check: hold `state.lock` while the caller enters
        // `sync_prd_from_file_if_base`, mutate `editable_path` before releasing the lock, and
        // prove the final under-lock re-read rejects with `InputChangedSinceRead`!
        let lock_file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(store.lock_path())
            .unwrap();
        lock_file.lock().unwrap();

        let md_local_v3 = sample_prd_markdown("Div Local v3", &[("R001", "Changed mid-flight.")]);
        let barrier = Arc::new(Barrier::new(2));
        let barrier_worker = Arc::clone(&barrier);
        let state_dir_worker = state_dir.clone();
        let prd_id_worker = prd_id.clone();
        let editable_worker = editable_path.clone();
        let meta_worker = meta_local_v2;
        let base_worker = base_v1.clone();
        let t_worker = t0.checked_add_secs(5).unwrap();

        let handle = thread::spawn(move || {
            let store_worker = Store::open(&state_dir_worker).unwrap();
            // Signal before entering `sync_prd_from_file_if_base`, which reads `source_file`
            // strictly under `state.lock`. While the main thread holds `state.lock` and mutates
            // `editable_path` to `md_local_v3`, the worker deterministically observes the drift
            // under lock and returns `PrdConflictKind::InputChangedSinceRead`.
            barrier_worker.wait();
            store_worker.sync_prd_from_file_if_base(
                prd_id_worker,
                &editable_worker,
                meta_worker,
                &base_worker,
                DivergentLocalPolicy::AllowExplicitLocalSubmit,
                actor("human:alice"),
                t_worker,
            )
        });

        barrier.wait();
        fs::write(&editable_path, &md_local_v3).unwrap();
        lock_file.unlock().unwrap();

        let midflight_err = handle.join().unwrap().unwrap_err();
        let midflight_conflict = midflight_err
            .prd_conflict()
            .expect("mid-flight input change must return typed PrdConflict");
        assert_eq!(
            midflight_conflict.kind,
            PrdConflictKind::InputChangedSinceRead
        );
        assert_eq!(midflight_conflict.prd_id, prd_id.as_str());
        assert_eq!(midflight_conflict.expected_revision, Some(1));
        assert_eq!(midflight_conflict.actual_revision, Some(1));
        assert!(
            !midflight_conflict
                .reason
                .contains(&tmp.path().display().to_string()),
            "InputChangedSinceRead reason leaked host path: {}",
            midflight_conflict.reason
        );
        assert_eq!(fs::read(store.events_log_path()).unwrap(), events_before);

        // 5. Re-parse current local file (`md_local_v3`) and explicitly submit with valid base -> succeeds!
        let meta_local_v3 =
            ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&md_local_v3).unwrap());
        let committed = store
            .sync_prd_from_file_if_base(
                prd_id.clone(),
                &editable_path,
                meta_local_v3,
                &base_v1,
                DivergentLocalPolicy::AllowExplicitLocalSubmit,
                actor("human:alice"),
                t0.checked_add_secs(6).unwrap(),
            )
            .unwrap();
        assert!(matches!(committed, PrdSyncOutcome::Revised { ref prd, .. } if prd.revision == 2));

        let verified_v2 = store.read_verified_prd_source(&prd_id).unwrap();
        assert_eq!(verified_v2.revision, 2);
        assert_eq!(verified_v2.markdown, md_local_v3);
        assert!(!verified_v2.editable_diverged);
    }

    #[test]
    fn t001_read_error_never_turns_into_create() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join(".anvil-rs");
        let t0 = ts("2026-12-14T11:00:00Z");

        let store = Store::init(
            &state_dir,
            ProjectId::new("t001-read-err").unwrap(),
            "T001 Read Error",
            actor("human:alice"),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();

        // Corrupt the projection's `prds` table so reading the PRD row fails with a SQLite error
        // (not `NotFound`). Guarded create MUST propagate the read error and NEVER append events
        // or write managed files.
        {
            let conn = rusqlite::Connection::open(store.db_path()).unwrap();
            conn.execute_batch("DROP TABLE prds;").unwrap();
        }
        let events_before = fs::read(store.events_log_path()).unwrap();

        let prd_id = PrdId::new("PRD-readerr").unwrap();
        let md = sample_prd_markdown("Read Error", &[("R001", "Should not be created.")]);
        let meta = ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&md).unwrap());
        let err = store
            .sync_prd_bytes_if_base(
                prd_id.clone(),
                md.as_bytes(),
                meta,
                &PrdWriteBase::Absent,
                actor("human:alice"),
                t0.checked_add_secs(1).unwrap(),
            )
            .unwrap_err();
        assert!(
            err.prd_conflict().is_none(),
            "a database read error must not masquerade as a conflict or succeed as create, got {err:?}"
        );
        assert_eq!(fs::read(store.events_log_path()).unwrap(), events_before);
        assert!(!store.managed_prd_path(&prd_id).exists());
    }

    #[test]
    fn t007_verified_read_resilient_to_corrupt_oversized_editable_file_and_omits_host_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join(".anvil-rs");
        let t0 = ts("2026-12-14T11:10:00Z");

        let store = Store::init(
            &state_dir,
            ProjectId::new("t007-resilience").unwrap(),
            "T007 Resilience",
            actor("human:alice"),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();

        let prd_id = PrdId::new("PRD-res").unwrap();
        let md_v1 = sample_prd_markdown("Resilient v1", &[("R001", "Verified source bytes.")]);
        let meta_v1 = ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&md_v1).unwrap());
        let sha_v1 = sha256_hex(md_v1.as_bytes());

        store
            .sync_prd_bytes_if_base(
                prd_id.clone(),
                md_v1.as_bytes(),
                meta_v1,
                &PrdWriteBase::Absent,
                actor("human:alice"),
                t0.checked_add_secs(1).unwrap(),
            )
            .unwrap();
        let base_v1 = PrdWriteBase::from_prd(&store.get_prd(&prd_id).unwrap());
        let editable_path = store.managed_prd_path(&prd_id);

        // 1. Oversized (> MAX_PRD_BYTES) local editable file must NOT break verified reads,
        // MUST trigger `LocalSourceDiverged` under `RejectIfDiverged`, and MUST allow
        // `AllowExplicitLocalSubmit` to overwrite it with valid PRD bytes (F2).
        let oversized = vec![b'x'; MAX_PRD_BYTES + 64];
        fs::write(&editable_path, &oversized).unwrap();
        let res_oversized = store.read_verified_prd_source(&prd_id).unwrap();
        assert_eq!(res_oversized.origin, VerifiedPrdSourceOrigin::VerifiedCopy);
        assert_eq!(res_oversized.bytes, md_v1.as_bytes());
        assert_eq!(res_oversized.source_sha256, sha_v1);
        assert!(res_oversized.editable_diverged);
        assert_eq!(res_oversized.editable_sha256, None);
        assert_eq!(fs::read(&editable_path).unwrap().len(), MAX_PRD_BYTES + 64);

        let host_prefix = tmp.path().display().to_string();
        let md_other = sample_prd_markdown("Other Edit", &[("R001", "Other.")]);
        let meta_other = ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&md_other).unwrap());
        let err_oversized_reject = store
            .sync_prd_bytes_if_base(
                prd_id.clone(),
                md_other.as_bytes(),
                meta_other.clone(),
                &base_v1,
                actor("human:bob"),
                t0.checked_add_secs(2).unwrap(),
            )
            .unwrap_err();
        let oversized_conflict = err_oversized_reject
            .prd_conflict()
            .expect("oversized editable file under RejectIfDiverged must return PrdConflict");
        assert_eq!(
            oversized_conflict.kind,
            PrdConflictKind::LocalSourceDiverged
        );
        assert!(
            !oversized_conflict.reason.contains(&host_prefix),
            "oversized LocalSourceDiverged reason leaked host path: {}",
            oversized_conflict.reason
        );

        // 2. Non-UTF-8 / binary corrupt local editable file must NOT break verified reads.
        let non_utf8 = vec![0xff, 0xfe, 0x00, 0x80, b'b', b'a', b'd'];
        fs::write(&editable_path, &non_utf8).unwrap();
        let res_non_utf8 = store.read_verified_prd_source(&prd_id).unwrap();
        assert_eq!(res_non_utf8.origin, VerifiedPrdSourceOrigin::VerifiedCopy);
        assert_eq!(res_non_utf8.bytes, md_v1.as_bytes());
        assert!(res_non_utf8.editable_diverged);
        assert_eq!(fs::read(&editable_path).unwrap(), non_utf8);

        // 3. Verify `LocalSourceDiverged` and `PrdSourceUnavailable` (including oversized legacy
        // fallback, F6) reason strings omit raw absolute host paths (R005).
        let md_local = sample_prd_markdown("Local Diverged", &[("R001", "Diverged.")]);
        fs::write(&editable_path, &md_local).unwrap();
        let err_div = store
            .sync_prd_bytes_if_base(
                prd_id.clone(),
                md_other.as_bytes(),
                meta_other.clone(),
                &base_v1,
                actor("human:bob"),
                t0.checked_add_secs(3).unwrap(),
            )
            .unwrap_err();
        let div_reason = &err_div.prd_conflict().expect("PrdConflict").reason;
        assert!(
            !div_reason.contains(&host_prefix),
            "LocalSourceDiverged reason leaked host path: {div_reason}"
        );

        // Explicitly overwriting an oversized editable file via AllowExplicitLocalSubmit succeeds.
        fs::write(&editable_path, &oversized).unwrap();
        let recovered = store
            .sync_prd_bytes_if_base_with_policy(
                prd_id.clone(),
                md_other.as_bytes(),
                meta_other,
                &base_v1,
                DivergentLocalPolicy::AllowExplicitLocalSubmit,
                actor("human:alice"),
                t0.checked_add_secs(4).unwrap(),
            )
            .unwrap();
        assert!(matches!(recovered, PrdSyncOutcome::Revised { ref prd, .. } if prd.revision == 2));
        assert_eq!(fs::read_to_string(&editable_path).unwrap(), md_other);

        // Legacy fallback with oversized editable file returns PrdSourceUnavailable (F6), not Io(InvalidData).
        fs::remove_dir_all(store.verified_prd_sources_dir()).unwrap();
        fs::write(&editable_path, &oversized).unwrap();
        let err_unavail = store.read_verified_prd_source(&prd_id).unwrap_err();
        match err_unavail {
            StoreError::PrdSourceUnavailable {
                revision: 2,
                reason,
                ..
            } => {
                assert!(
                    !reason.contains(&host_prefix),
                    "PrdSourceUnavailable reason leaked host path: {reason}"
                );
            }
            other => panic!("expected PrdSourceUnavailable, got {other:?}"),
        }
    }

    #[test]
    fn t103_dotted_and_dashed_prds_coexist_with_distinct_managed_files_and_qualified_tasks() {
        use anvil_core::VerificationContract;
        use anvil_store::CreateTaskInput;

        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join(".anvil-rs");
        let t0 = ts("2026-12-14T11:00:00Z");

        let store = Store::init(
            &state_dir,
            ProjectId::new("dotted-ids-store").unwrap(),
            "Dotted IDs Store",
            actor("human:owner"),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();

        let dotted_id = PrdId::new("PRD-v0.5-cutover").unwrap();
        let dashed_id = PrdId::new("PRD-v0-5-cutover").unwrap();
        assert_ne!(dotted_id, dashed_id);

        let dotted_md = sample_prd_markdown("Dotted v0.5 Cutover", &[("R001", "Dotted slug.")]);
        let dashed_md = sample_prd_markdown("Dashed v0-5 Cutover", &[("R001", "Dashed slug.")]);
        let dotted_meta = ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&dotted_md).unwrap());
        let dashed_meta = ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&dashed_md).unwrap());

        let out_dotted = store
            .sync_prd_bytes_if_base(
                dotted_id.clone(),
                dotted_md.as_bytes(),
                dotted_meta,
                &PrdWriteBase::Absent,
                actor("human:owner"),
                t0.checked_add_secs(1).unwrap(),
            )
            .unwrap();
        let out_dashed = store
            .sync_prd_bytes_if_base(
                dashed_id.clone(),
                dashed_md.as_bytes(),
                dashed_meta,
                &PrdWriteBase::Absent,
                actor("human:owner"),
                t0.checked_add_secs(2).unwrap(),
            )
            .unwrap();

        let dotted_path = match out_dotted {
            PrdSyncOutcome::Created { managed_path, .. } => managed_path,
            other => panic!("expected Created for dotted PRD, got {other:?}"),
        };
        let dashed_path = match out_dashed {
            PrdSyncOutcome::Created { managed_path, .. } => managed_path,
            other => panic!("expected Created for dashed PRD, got {other:?}"),
        };

        assert_ne!(dotted_path, dashed_path);
        assert_eq!(
            dotted_path.file_name().and_then(|n| n.to_str()),
            Some("PRD-v0.5-cutover.md")
        );
        assert_eq!(
            dashed_path.file_name().and_then(|n| n.to_str()),
            Some("PRD-v0-5-cutover.md")
        );

        let authority = ApprovalAuthority::human_confirmed(actor("human:owner"));
        for (idx, pid) in [&dotted_id, &dashed_id].into_iter().enumerate() {
            let base_ts = t0.checked_add_secs(10 + idx as i64 * 5).unwrap();
            store
                .transition_prd(
                    pid,
                    PrdStatus::Reviewed,
                    None,
                    None,
                    actor("human:owner"),
                    base_ts,
                )
                .unwrap();
            store
                .transition_prd(
                    pid,
                    PrdStatus::Approved,
                    None,
                    Some(&authority),
                    actor("human:owner"),
                    base_ts.checked_add_secs(1).unwrap(),
                )
                .unwrap();
        }

        let dotted_task_id = TaskId::new("v0.5-cutover:T001").unwrap();
        let dashed_task_id = TaskId::new("v0-5-cutover:T001").unwrap();
        store
            .create_task(
                CreateTaskInput {
                    task_id: dotted_task_id.clone(),
                    prd_id: dotted_id.clone(),
                    title: "Dotted cutover task".to_owned(),
                    acceptance_criteria: vec!["Accept v0.5-cutover:T001".to_owned()],
                    conflict_files: Vec::new(),
                    conflict_groups: Vec::new(),
                    depends_on: Vec::new(),
                    verification_contract: VerificationContract::default(),
                },
                actor("human:owner"),
                t0.checked_add_secs(30).unwrap(),
            )
            .unwrap();
        store
            .create_task(
                CreateTaskInput {
                    task_id: dashed_task_id.clone(),
                    prd_id: dashed_id.clone(),
                    title: "Dashed cutover task".to_owned(),
                    acceptance_criteria: vec!["Accept v0-5-cutover:T001".to_owned()],
                    conflict_files: Vec::new(),
                    conflict_groups: Vec::new(),
                    depends_on: Vec::new(),
                    verification_contract: VerificationContract::default(),
                },
                actor("human:owner"),
                t0.checked_add_secs(31).unwrap(),
            )
            .unwrap();

        assert_eq!(store.get_task(&dotted_task_id).unwrap().prd_id, dotted_id);
        assert_eq!(store.get_task(&dashed_task_id).unwrap().prd_id, dashed_id);

        // Replay equivalence with dotted and dashed PRDs coexisting
        let (replayed, _report) = Store::replay_from_empty(&state_dir).unwrap();
        assert_eq!(
            replayed.get_task(&dotted_task_id).unwrap().prd_id,
            dotted_id
        );
        assert_eq!(
            replayed.get_task(&dashed_task_id).unwrap().prd_id,
            dashed_id
        );
    }

    #[test]
    fn t101_two_approvals_later_draft_and_historical_missing_bytes_replay_schema_v2() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let t0 = ts("2026-12-14T12:00:00Z");
        let store = Store::init(
            &state_dir,
            ProjectId::new("proj-t101").unwrap(),
            "T101 Replay Approved Markdown",
            actor("human:owner"),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();
        let prd_id = PrdId::new("PRD-t101").unwrap();
        let authority = ApprovalAuthority::human_confirmed(actor("human:owner"));

        // 1. Two approvals (rev 1 approved, rev 2 approved) followed by a later draft (rev 3).
        let md_v1 = sample_prd_markdown("T101 v1", &[("R001", "First approved version.")]);
        let md_v2 = sample_prd_markdown("T101 v2", &[("R001", "Second approved version.")]);
        let md_v3 = sample_prd_markdown("T101 v3 Draft", &[("R001", "Later unapproved draft.")]);

        for (idx, (md, approve)) in [(&md_v1, true), (&md_v2, true), (&md_v3, false)]
            .into_iter()
            .enumerate()
        {
            let base = t0.checked_add_secs(10 + idx as i64 * 10).unwrap();
            let parsed = parse_prd(md).unwrap();
            store
                .sync_prd_bytes(
                    prd_id.clone(),
                    md.as_bytes(),
                    ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
                    actor("human:owner"),
                    base,
                )
                .unwrap();
            if approve {
                store
                    .transition_prd(
                        &prd_id,
                        PrdStatus::Reviewed,
                        None,
                        None,
                        actor("human:owner"),
                        base.checked_add_secs(1).unwrap(),
                    )
                    .unwrap();
                store
                    .transition_prd(
                        &prd_id,
                        PrdStatus::Approved,
                        Some(format!("Approve rev {}", idx + 1)),
                        Some(&authority),
                        actor("human:owner"),
                        base.checked_add_secs(2).unwrap(),
                    )
                    .unwrap();
            }
        }

        // Verify schema version remains 2 and replay returns the SECOND approved text independently of draft rev 3.
        assert_eq!(
            anvil_store::inspect_readonly_schema_version(&store.db_path()).unwrap(),
            anvil_store::SCHEMA_VERSION
        );
        assert_eq!(anvil_store::SCHEMA_VERSION, 2);

        let before_snap = store.canonical_snapshot().unwrap();
        let replay_db = tmp.path().join("replay-v2.db");
        let (fresh_snap, _) =
            Store::replay_into_fresh_db(store.events_log_path(), &replay_db).unwrap();
        assert_eq!(fresh_snap.state_sha256, before_snap.state_sha256);

        let (replayed, _) = Store::replay_from_empty(&state_dir).unwrap();
        let prd_view = replayed.get_prd(&prd_id).unwrap();
        assert_eq!(prd_view.revision, 3);
        assert_eq!(prd_view.status, PrdStatus::Draft);
        assert_eq!(prd_view.approved_revision, Some(2));
        assert_eq!(
            prd_view.approved_content_sha256.as_deref(),
            Some(sha256_hex(md_v2.as_bytes()).as_str())
        );
        assert_eq!(prd_view.approved_markdown.as_deref(), Some(md_v2.as_str()));

        let approved = replayed.load_approved_prd(&prd_id).unwrap();
        assert_eq!(approved.revision, 2);
        assert_eq!(approved.source_sha256, sha256_hex(md_v2.as_bytes()));
        assert_eq!(approved.markdown, md_v2);
        assert_eq!(approved.parsed.title, "T101 v2");

        // 2. Historical pre-v0.5 approval event lacking approved_markdown replays without rewriting
        //    events.jsonl and reports missing verified bytes without substituting the later draft.
        let hist_dir = tmp.path().join("historical");
        fs::create_dir_all(&hist_dir).unwrap();
        let init_ev = anvil_core::Event::new(
            1,
            None,
            t0,
            actor("human:owner"),
            anvil_core::EventPayload::ProjectInitialized(anvil_core::ProjectInitializedData {
                project_id: ProjectId::new("proj-hist").unwrap(),
                name: "Historical v0.4".to_owned(),
                policy: EvidenceGatePolicy::default(),
            }),
        )
        .unwrap();
        let parsed_h1 = parse_prd(&md_v1).unwrap();
        let parsed_h2 = parse_prd(&md_v3).unwrap();
        let ev_parse1 = anvil_core::Event::new(
            2,
            Some(init_ev.id.clone()),
            t0.checked_add_secs(1).unwrap(),
            actor("human:owner"),
            anvil_core::EventPayload::PrdParsed(anvil_core::PrdParsedData {
                prd_id: prd_id.clone(),
                title: parsed_h1.title.clone(),
                source_sha256: sha256_hex(md_v1.as_bytes()),
                material_sha256: parsed_h1.material_sha256.clone(),
                requirements: Vec::new(),
                prerequisites: Vec::new(),
                rich_context: Default::default(),
                rich_reference_bindings: Default::default(),
            }),
        )
        .unwrap();
        let ev_rev = anvil_core::Event::new(
            3,
            Some(ev_parse1.id.clone()),
            t0.checked_add_secs(2).unwrap(),
            actor("human:owner"),
            anvil_core::EventPayload::PrdStatusChanged(anvil_core::PrdStatusChangedData {
                prd_id: prd_id.clone(),
                from: PrdStatus::Draft,
                to: PrdStatus::Reviewed,
                note: None,
                approved_markdown: None,
                approved_revision: None,
                approved_source_sha256: None,
            }),
        )
        .unwrap();
        let ev_app = anvil_core::Event::new(
            4,
            Some(ev_rev.id.clone()),
            t0.checked_add_secs(3).unwrap(),
            actor("human:owner"),
            anvil_core::EventPayload::PrdStatusChanged(anvil_core::PrdStatusChangedData {
                prd_id: prd_id.clone(),
                from: PrdStatus::Reviewed,
                to: PrdStatus::Approved,
                note: Some("Pre-v0.5 approval".to_owned()),
                approved_markdown: None,
                approved_revision: None,
                approved_source_sha256: None,
            }),
        )
        .unwrap();
        // Verify pre-v0.5 approval event omits all new optional fields so historical hashes are preserved.
        let ev_app_json = serde_json::to_string(&ev_app).unwrap();
        assert!(!ev_app_json.contains("approved_markdown"));
        assert!(!ev_app_json.contains("approved_revision"));
        assert!(!ev_app_json.contains("approved_source_sha256"));

        let ev_draft2 = anvil_core::Event::new(
            5,
            Some(ev_app.id.clone()),
            t0.checked_add_secs(4).unwrap(),
            actor("human:owner"),
            anvil_core::EventPayload::PrdRevised(anvil_core::PrdRevisedData {
                prd_id: prd_id.clone(),
                title: parsed_h2.title.clone(),
                revision: 2,
                source_sha256: sha256_hex(md_v3.as_bytes()),
                material_sha256: parsed_h2.material_sha256.clone(),
                requirements: Vec::new(),
                prerequisites: Vec::new(),
                rich_context: Default::default(),
                rich_reference_bindings: Default::default(),
            }),
        )
        .unwrap();
        let log_lines: String = [&init_ev, &ev_parse1, &ev_rev, &ev_app, &ev_draft2]
            .into_iter()
            .map(|e| format!("{}\n", serde_json::to_string(e).unwrap()))
            .collect();
        let hist_events_path = hist_dir.join("events.jsonl");
        fs::write(&hist_events_path, &log_lines).unwrap();
        let hist_events_before = fs::read(&hist_events_path).unwrap();

        let (hist_store, _) = Store::replay_from_empty(&hist_dir).unwrap();
        assert_eq!(fs::read(&hist_events_path).unwrap(), hist_events_before);
        let hist_prd = hist_store.get_prd(&prd_id).unwrap();
        assert_eq!(hist_prd.approved_revision, Some(1));
        assert_eq!(hist_prd.approved_markdown, None);
        let missing_err = hist_store.load_approved_prd(&prd_id).unwrap_err();
        assert!(
            matches!(
                missing_err,
                StoreError::PrdSourceUnavailable {
                    revision: 1,
                    ref reason,
                    ..
                } if reason.contains("missing")
            ),
            "expected PrdSourceUnavailable reporting missing historical bytes, got {missing_err:?}"
        );
    }

    #[test]
    fn t002_store_approved_markdown_from_verified_copy_survives_delete_draft_replay_and_reports_corrupt()
     {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let t0 = ts("2026-12-14T12:10:00Z");
        let store = Store::init(
            &state_dir,
            ProjectId::new("proj-t002").unwrap(),
            "T002 Stored Approved Plan",
            actor("human:owner"),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();
        let prd_id = PrdId::new("PRD-plan-fidelity").unwrap();
        let authority = ApprovalAuthority::human_confirmed(actor("human:owner"));

        let approved_md = "\
# Project: Plan Fidelity Storage

## Summary

Persist full approved PRD text in the approval event so downstream reads never depend on disk files.

## Goals

- Keep task descriptions, priorities, and verification checks faithful to the approved PRD.

## Non-Goals

- Reading unsubmitted local edits during planning.

## Requirements

- R001: Store exact verified approved Markdown on approval.

## Features

### F001: Stored Approved Snapshot
**Requirements:** R001

## Tasks

### T001: Persist approved bytes
**Feature:** F001
**Priority:** critical
**Description:** Capture the exact verified Markdown copy on approval and never read the editable file.
**Acceptance criteria:**
- Deleting the editable file leaves the parsed approved plan identical.
**Verification:**
- `cargo test --locked -p anvil-store --test prd_lineage_tdd`

### T002: Load parsed approved revision
**Feature:** F001
**Priority:** high
**Description:** Return the parsed approved revision strictly from stored bytes.
**Acceptance criteria:**
- Corrupt stored bytes fail closed with a named cause.
**Verification:**
- `cargo test --locked -p anvil-store --test store_tdd`
";
        let expected_parsed = parse_prd(approved_md).unwrap();
        let approved_sha = sha256_hex(approved_md.as_bytes());
        store
            .sync_prd_bytes(
                prd_id.clone(),
                approved_md.as_bytes(),
                ParsedPrdSyncMetadata::from_parsed_prd(&expected_parsed),
                actor("human:owner"),
                t0.checked_add_secs(1).unwrap(),
            )
            .unwrap();
        store
            .transition_prd(
                &prd_id,
                PrdStatus::Reviewed,
                None,
                None,
                actor("human:owner"),
                t0.checked_add_secs(2).unwrap(),
            )
            .unwrap();

        // Tamper with the editable file BEFORE approving: approval MUST read strictly from the
        // immutable verified copy (`prd-sources/<sha>.md`) and NEVER from `prds/<id>.md`.
        let editable_path = store.managed_prd_path(&prd_id);
        let tampered_editable = approved_md.replace("critical", "low");
        fs::write(&editable_path, &tampered_editable).unwrap();

        let approve_ev = store
            .transition_prd(
                &prd_id,
                PrdStatus::Approved,
                Some("Owner approved rev 1".to_owned()),
                Some(&authority),
                actor("human:owner"),
                t0.checked_add_secs(3).unwrap(),
            )
            .unwrap();
        match &approve_ev.payload {
            anvil_core::EventPayload::PrdStatusChanged(data) => {
                assert_eq!(data.approved_markdown.as_deref(), Some(approved_md));
                assert_eq!(data.approved_revision, Some(1));
                assert_eq!(
                    data.approved_source_sha256.as_deref(),
                    Some(approved_sha.as_str())
                );
            }
            other => panic!("expected PrdStatusChanged, got {other:?}"),
        }

        // AC #1: Delete BOTH the editable file AND verified copy on disk -> store still returns the
        // exact same parsed plan (descriptions, priorities, and verification checks).
        fs::remove_file(&editable_path).unwrap();
        fs::remove_dir_all(store.verified_prd_sources_dir()).unwrap();

        let loaded = store.load_approved_prd(&prd_id).unwrap();
        assert_eq!(loaded.revision, 1);
        assert_eq!(loaded.source_sha256, approved_sha);
        assert_eq!(loaded.markdown, approved_md);
        assert_eq!(loaded.parsed.tasks.len(), 2);
        assert_eq!(
            loaded.parsed.tasks[0].description,
            expected_parsed.tasks[0].description
        );
        assert_eq!(
            loaded.parsed.tasks[0].priority,
            anvil_core::TaskPriority::Critical
        );
        assert_eq!(
            loaded.parsed.tasks[0].verification_commands,
            vec!["cargo test --locked -p anvil-store --test prd_lineage_tdd"]
        );
        assert_eq!(
            loaded.parsed.tasks[1].description,
            expected_parsed.tasks[1].description
        );
        assert_eq!(
            loaded.parsed.tasks[1].priority,
            anvil_core::TaskPriority::High
        );
        assert_eq!(
            loaded.parsed.tasks[1].verification_commands,
            vec!["cargo test --locked -p anvil-store --test store_tdd"]
        );

        let ro_loaded = anvil_store::ReadOnlyStore::open(&state_dir)
            .unwrap()
            .load_approved_prd(&prd_id)
            .unwrap();
        assert_eq!(ro_loaded, loaded);

        // AC #2: Submit a newer draft (rev 2) -> store STILL returns rev 1 approved text & parsed plan.
        let draft_v2 = approved_md.replace("Plan Fidelity Storage", "Newer Unapproved Draft v2");
        let parsed_v2 = parse_prd(&draft_v2).unwrap();
        store
            .sync_prd_bytes(
                prd_id.clone(),
                draft_v2.as_bytes(),
                ParsedPrdSyncMetadata::from_parsed_prd(&parsed_v2),
                actor("human:owner"),
                t0.checked_add_secs(4).unwrap(),
            )
            .unwrap();
        assert_eq!(store.get_prd(&prd_id).unwrap().revision, 2);
        let after_draft = store.load_approved_prd(&prd_id).unwrap();
        assert_eq!(after_draft.revision, 1);
        assert_eq!(after_draft.markdown, approved_md);
        assert_eq!(after_draft.parsed, loaded.parsed);

        // Verify approving rev 2 fails closed if verified copy is deleted (never reads editable file).
        store
            .transition_prd(
                &prd_id,
                PrdStatus::Reviewed,
                None,
                None,
                actor("human:owner"),
                t0.checked_add_secs(5).unwrap(),
            )
            .unwrap();
        fs::remove_dir_all(store.verified_prd_sources_dir()).unwrap();
        assert!(editable_path.is_file());
        let missing_verified_err = store
            .transition_prd(
                &prd_id,
                PrdStatus::Approved,
                None,
                Some(&authority),
                actor("human:owner"),
                t0.checked_add_secs(6).unwrap(),
            )
            .unwrap_err();
        assert!(
            matches!(
                missing_verified_err,
                StoreError::PrdSourceUnavailable { ref reason, .. }
                    if reason.contains("verified copy") && reason.contains("editable file")
            ),
            "expected fail-closed verified copy error, got {missing_verified_err:?}"
        );

        // AC #3: Rebuild database from events.jsonl -> returns exact approved bytes & rev 1.
        let (rebuilt, _) = Store::replay_from_empty(&state_dir).unwrap();
        let rebuilt_approved = rebuilt.load_approved_prd(&prd_id).unwrap();
        assert_eq!(rebuilt_approved.revision, 1);
        assert_eq!(rebuilt_approved.source_sha256, approved_sha);
        assert_eq!(rebuilt_approved.markdown, approved_md);
        assert_eq!(rebuilt_approved.parsed, loaded.parsed);

        // AC #4: Corrupt/unparseable stored text returns an error naming the cause, never an empty plan.
        let conn = rusqlite::Connection::open(store.db_path()).unwrap();
        conn.execute(
            "UPDATE prds SET approved_markdown = 'corrupted bytes' WHERE prd_id = ?1",
            [prd_id.as_str()],
        )
        .unwrap();
        let digest_err = store.load_approved_prd(&prd_id).unwrap_err();
        assert!(
            matches!(
                digest_err,
                StoreError::PrdSourceUnavailable { ref reason, .. }
                    if reason.contains("digest") && reason.contains("corrupt")
            ),
            "expected digest-mismatch error, got {digest_err:?}"
        );

        let unparseable = "not a valid prd without title heading";
        let unparseable_sha = sha256_hex(unparseable.as_bytes());
        conn.execute(
            "UPDATE prds SET approved_markdown = ?1, approved_content_sha256 = ?2 WHERE prd_id = ?3",
            [unparseable, unparseable_sha.as_str(), prd_id.as_str()],
        )
        .unwrap();
        let parse_err = store.load_approved_prd(&prd_id).unwrap_err();
        assert!(
            matches!(
                parse_err,
                StoreError::PrdSourceUnavailable { ref reason, .. }
                    if reason.contains("could not be parsed")
            ),
            "expected parse-failure error naming cause, got {parse_err:?}"
        );
    }

    #[test]
    fn r1_f1_near_max_prd_bytes_with_json_escapes_approves_and_replays_cleanly() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        let t0 = ts("2026-12-14T12:30:00Z");
        let store = Store::init(
            &state_dir,
            ProjectId::new("proj-f1-big").unwrap(),
            "Near-4MiB PRD Approval",
            actor("human:owner"),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();
        let prd_id = PrdId::new("PRD-large").unwrap();
        let authority = ApprovalAuthority::human_confirmed(actor("human:owner"));

        // Build a ~3.9 MiB PRD heavy with newlines, quotes, and backslashes so its JSON-encoded
        // `PrdStatusChanged` event line exceeds 4 MiB while raw Markdown stays under MAX_PRD_BYTES.
        let mut large_md = String::with_capacity(4 * 1024 * 1024);
        large_md.push_str(
            "# Project: Large Escaped PRD\n\n\
             ## Summary\n\n\
             Verify near-4MiB approved Markdown survives JSON escaping in events.jsonl and replay.\n\n\
             ## Goals\n\n\
             - Approve and replay large Markdown PRDs without hitting the event line ceiling.\n\n\
             ## Requirements\n\n\
             - R001: Persist full verified approved Markdown up to MAX_PRD_BYTES.\n\n\
             ## Features\n\n\
             ### F001: Large Plan\n\
             **Requirements:** R001\n\n\
             ## Tasks\n\n\
             ### T001: Verify large approval\n\
             **Feature:** F001\n\
             **Priority:** high\n\
             **Acceptance criteria:**\n\
             - Replays cleanly.\n\
             **Verification:**\n\
             - `cargo test --locked -p anvil-store --test prd_lineage_tdd`\n\n\
             ## Appendix\n\n",
        );
        let chunk = "line with \"quotes\" and \\backslash\\ and newline\n";
        while large_md.len() + chunk.len() < 3_950_000 {
            large_md.push_str(chunk);
        }
        assert!(large_md.len() > 3_900_000 && large_md.len() < anvil_core::MAX_PRD_BYTES);

        let parsed = parse_prd(&large_md).unwrap();
        let expected_sha = sha256_hex(large_md.as_bytes());
        store
            .sync_prd_bytes(
                prd_id.clone(),
                large_md.as_bytes(),
                ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
                actor("human:owner"),
                t0.checked_add_secs(1).unwrap(),
            )
            .unwrap();
        store
            .transition_prd(
                &prd_id,
                PrdStatus::Reviewed,
                None,
                None,
                actor("human:owner"),
                t0.checked_add_secs(2).unwrap(),
            )
            .unwrap();
        let ev = store
            .transition_prd(
                &prd_id,
                PrdStatus::Approved,
                Some("Approve near-4MiB PRD".to_owned()),
                Some(&authority),
                actor("human:owner"),
                t0.checked_add_secs(3).unwrap(),
            )
            .unwrap();
        let encoded_len = serde_json::to_string(&ev).unwrap().len();
        assert!(
            encoded_len > 4 * 1024 * 1024,
            "expected JSON-escaped approval event to exceed 4 MiB, got {encoded_len} bytes"
        );

        let replay_db = tmp.path().join("replay-large.db");
        let (replayed_snap, _) =
            Store::replay_into_fresh_db(store.events_log_path(), &replay_db).unwrap();
        assert_eq!(
            store.canonical_snapshot().unwrap().state_sha256,
            replayed_snap.state_sha256
        );
        let loaded = store.load_approved_prd(&prd_id).unwrap();
        assert_eq!(loaded.revision, 1);
        assert_eq!(loaded.source_sha256, expected_sha);
        assert_eq!(loaded.markdown.len(), large_md.len());
        assert_eq!(loaded.parsed.tasks.len(), 1);

        // Also verify heavy-escape PRDs:
        // (a) exceeding MAX_PRD_ENCODED_JSON_BYTES (even when raw < MAX_PRD_BYTES) fails closed at sync_prd_bytes;
        let mut over_encoded = String::from(
            "# Project: Over Encoded\n\n\
             ## Summary\n\n\
             Heavy escapes.\n\n\
             ## Goals\n\n\
             - Reject over-encoded PRD at ingest.\n\n\
             ## Requirements\n\n\
             - R001: Stay below encoded ceiling.\n\n\
             ## Appendix\n\n",
        );
        let over_base_len = anvil_core::prd_json_encoded_len(&over_encoded);
        let over_quotes =
            (anvil_core::MAX_PRD_ENCODED_JSON_BYTES.saturating_sub(over_base_len)) / 2 + 128;
        over_encoded.push_str(&"\"".repeat(over_quotes));
        assert!(over_encoded.len() < anvil_core::MAX_PRD_BYTES);
        assert!(
            anvil_core::prd_json_encoded_len(&over_encoded)
                > anvil_core::MAX_PRD_ENCODED_JSON_BYTES
        );
        let over_err = store
            .sync_prd_bytes(
                PrdId::new("PRD-over-encoded").unwrap(),
                over_encoded.as_bytes(),
                ParsedPrdSyncMetadata::from_parsed_prd(&parsed),
                actor("human:owner"),
                t0.checked_add_secs(4).unwrap(),
            )
            .unwrap_err();
        assert!(
            matches!(
                over_err,
                StoreError::Io(ref io_err)
                    if io_err.kind() == std::io::ErrorKind::InvalidData
                        && io_err.to_string().contains("JSON-encoded")
            ),
            "expected InvalidData naming JSON-encoded ceiling, got {over_err:?}"
        );

        // (b) heavy-escape PRD right at the MAX_PRD_ENCODED_JSON_BYTES boundary passes parse, sync, approve, and replay.
        let mut exact_boundary = String::from(
            "# Project: Exact Encoded Boundary\n\n\
             ## Summary\n\n\
             Heavy quotes right at MAX_PRD_ENCODED_JSON_BYTES.\n\n\
             ## Goals\n\n\
             - Approve and replay at exact encoded boundary.\n\n\
             ## Requirements\n\n\
             - R001: Boundary PRD must approve cleanly.\n\n\
             ## Appendix\n\n",
        );
        let boundary_base_len = anvil_core::prd_json_encoded_len(&exact_boundary);
        let remaining = anvil_core::MAX_PRD_ENCODED_JSON_BYTES - boundary_base_len;
        exact_boundary.push_str(&"\"".repeat(remaining / 2));
        if remaining % 2 == 1 {
            exact_boundary.push('a');
        }
        assert_eq!(
            anvil_core::prd_json_encoded_len(&exact_boundary),
            anvil_core::MAX_PRD_ENCODED_JSON_BYTES
        );
        let boundary_parsed = parse_prd(&exact_boundary).unwrap();
        let boundary_state_dir = tmp.path().join("boundary-state");
        let boundary_store = Store::init(
            &boundary_state_dir,
            ProjectId::new("proj-f1-boundary").unwrap(),
            "Exact Encoded Boundary",
            actor("human:owner"),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();
        let boundary_id = PrdId::new("PRD-exact-boundary").unwrap();
        boundary_store
            .sync_prd_bytes(
                boundary_id.clone(),
                exact_boundary.as_bytes(),
                ParsedPrdSyncMetadata::from_parsed_prd(&boundary_parsed),
                actor("human:owner"),
                t0.checked_add_secs(5).unwrap(),
            )
            .unwrap();
        boundary_store
            .transition_prd(
                &boundary_id,
                PrdStatus::Reviewed,
                None,
                None,
                actor("human:owner"),
                t0.checked_add_secs(6).unwrap(),
            )
            .unwrap();
        boundary_store
            .transition_prd(
                &boundary_id,
                PrdStatus::Approved,
                Some("Approve exact encoded boundary".to_owned()),
                Some(&authority),
                actor("human:owner"),
                t0.checked_add_secs(7).unwrap(),
            )
            .unwrap();
        let boundary_replay_db = tmp.path().join("replay-exact-boundary.db");
        let (boundary_snap, _) =
            Store::replay_into_fresh_db(boundary_store.events_log_path(), &boundary_replay_db)
                .unwrap();
        assert_eq!(
            boundary_store.canonical_snapshot().unwrap().state_sha256,
            boundary_snap.state_sha256
        );
        let loaded_boundary = boundary_store.load_approved_prd(&boundary_id).unwrap();
        assert_eq!(loaded_boundary.revision, 1);
        assert_eq!(loaded_boundary.markdown.len(), exact_boundary.len());
    }

    #[test]
    fn t108_prd_prerequisites_persist_replay_missing_warning_and_cycle_rejection() {
        use anvil_core::{ApprovalAuthority, TaskStatus, VerificationContract};
        use anvil_store::CreateTaskInput;

        let tmp = tempfile::TempDir::new().unwrap();
        let state_dir = tmp.path().join(".anvil-rs");
        let t0 = ts("2026-06-01T12:00:00Z");
        let store = Store::init(
            &state_dir,
            ProjectId::new("prereqs-proj").unwrap(),
            "Prereqs Project".to_owned(),
            actor("human:owner"),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();

        let prd_a = PrdId::new("PRD-a").unwrap();
        let prd_b = PrdId::new("PRD-b").unwrap();
        let prd_c = PrdId::new("PRD-c").unwrap();
        let prd_self = PrdId::new("PRD-self").unwrap();

        let md_b = "\
# Project: PRD B

**Depends on PRDs:** PRD-a

## Summary

Depends on PRD-a before PRD-a is submitted.

## Goals

- Wait for PRD-a.

## Requirements

- R001: Block until PRD-a finishes.
";
        let parsed_b = parse_prd(md_b).unwrap();
        let outcome_b = store
            .sync_prd_bytes(
                prd_b.clone(),
                md_b.as_bytes(),
                ParsedPrdSyncMetadata::from_parsed_prd(&parsed_b),
                actor("human:owner"),
                t0.checked_add_secs(1).unwrap(),
            )
            .unwrap();
        assert!(matches!(outcome_b, PrdSyncOutcome::Created { .. }));
        assert_eq!(
            outcome_b.warnings().len(),
            1,
            "missing prerequisite should emit a non-fatal warning"
        );
        assert!(outcome_b.warnings()[0].contains("PRD-a"));

        // Missing prerequisite is reported as unmet until parsed and completed.
        let elig_b = store.prd_eligibility(&prd_b).unwrap();
        assert!(!elig_b.eligible);
        assert_eq!(elig_b.unmet_prerequisites.len(), 1);
        assert_eq!(elig_b.unmet_prerequisites[0].prd_id, prd_a);
        assert!(elig_b.unmet_prerequisites[0].missing);

        // Submit PRD-a (no prerequisites) and verify pre-v0.5 digest omission for empty prereqs.
        let md_a = "\
# Project: PRD A

## Summary

Foundation PRD with no prerequisites.

## Goals

- Land foundation.

## Requirements

- R001: Provide foundation.
";
        let parsed_a = parse_prd(md_a).unwrap();
        let outcome_a = store
            .sync_prd_bytes(
                prd_a.clone(),
                md_a.as_bytes(),
                ParsedPrdSyncMetadata::from_parsed_prd(&parsed_a),
                actor("human:owner"),
                t0.checked_add_secs(2).unwrap(),
            )
            .unwrap();
        assert!(outcome_a.warnings().is_empty());
        let a_event_json = serde_json::to_string(outcome_a.event().unwrap()).unwrap();
        assert!(
            !a_event_json.contains("\"prerequisites\""),
            "PRD without prerequisites must omit key from event JSON to preserve pre-v0.5 digests"
        );
        let a_view_json = serde_json::to_string(outcome_a.prd()).unwrap();
        assert!(
            !a_view_json.contains("\"prerequisites\""),
            "PRD without prerequisites must omit key from PrdView JSON"
        );

        // Submit PRD-c depending on PRD-b -> chain PRD-a -> PRD-b -> PRD-c.
        let md_c = "\
# Project: PRD C

## Summary

Depends on PRD-b.

## Prerequisites

- PRD-b

## Goals

- Run after PRD-b.

## Requirements

- R001: Chain after PRD-b.
";
        let parsed_c = parse_prd(md_c).unwrap();
        let outcome_c = store
            .sync_prd_bytes(
                prd_c.clone(),
                md_c.as_bytes(),
                ParsedPrdSyncMetadata::from_parsed_prd(&parsed_c),
                actor("human:owner"),
                t0.checked_add_secs(3).unwrap(),
            )
            .unwrap();
        assert!(outcome_c.warnings().is_empty());

        // Topological order puts prerequisites strictly before dependents.
        let graph = store.prd_prerequisite_graph().unwrap();
        assert_eq!(
            graph.topological_order,
            vec![prd_a.clone(), prd_b.clone(), prd_c.clone()]
        );
        assert_eq!(graph.eligible_prds, vec![prd_a.clone()]);

        // Direct self-dependency rejected before any write.
        let events_before = fs::read(store.events_log_path()).unwrap();
        let snap_before = store.canonical_snapshot().unwrap().state_sha256;

        let md_self = "\
# Project: Self Cycle

**Depends on PRDs:** PRD-self

## Summary

Invalid self-dependency.

## Goals

- Never persist.

## Requirements

- R001: Reject self cycle.
";
        let err_self = store
            .sync_prd_bytes(
                prd_self.clone(),
                md_self.as_bytes(),
                ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(md_self).unwrap()),
                actor("human:owner"),
                t0.checked_add_secs(4).unwrap(),
            )
            .unwrap_err();
        match err_self {
            StoreError::PrdPrerequisiteCycle { ref cycle, .. } => {
                assert!(cycle.contains("PRD-self -> PRD-self"), "got {cycle}");
            }
            other => panic!("expected PrdPrerequisiteCycle, got {other:?}"),
        }

        // Transitive cycle (PRD-a revised to depend on PRD-c) rejected with named cycle and zero changes.
        let md_a_cycle = "\
# Project: PRD A

**Depends on PRDs:** PRD-c

## Summary

Creates cycle PRD-a -> PRD-c -> PRD-b -> PRD-a.

## Goals

- Never persist.

## Requirements

- R001: Reject transitive cycle.
";
        let err_cycle = store
            .sync_prd_bytes(
                prd_a.clone(),
                md_a_cycle.as_bytes(),
                ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(md_a_cycle).unwrap()),
                actor("human:owner"),
                t0.checked_add_secs(5).unwrap(),
            )
            .unwrap_err();
        match err_cycle {
            StoreError::PrdPrerequisiteCycle {
                ref cycle,
                ref cycle_nodes,
                ..
            } => {
                assert_eq!(
                    cycle, "PRD-a -> PRD-c -> PRD-b -> PRD-a",
                    "cycle path should name every participating PRD"
                );
                assert_eq!(cycle_nodes.len(), 4);
            }
            other => panic!("expected PrdPrerequisiteCycle, got {other:?}"),
        }

        assert_eq!(
            fs::read(store.events_log_path()).unwrap(),
            events_before,
            "rejected cycles must record zero events"
        );
        assert_eq!(
            store.canonical_snapshot().unwrap().state_sha256,
            snap_before,
            "rejected cycles must leave projection state untouched"
        );

        // Event replay rebuilds the exact pre-attempt dependency graph.
        let replay_db = tmp.path().join("replay-prereqs.db");
        let (replayed_snap, _) =
            Store::replay_into_fresh_db(store.events_log_path(), &replay_db).unwrap();
        assert_eq!(replayed_snap.state_sha256, snap_before);
        let ro = ReadOnlyStore::open_consistent_read(&state_dir).unwrap();
        assert_eq!(
            ro.prd_prerequisite_graph().unwrap().topological_order,
            vec![prd_a.clone(), prd_b.clone(), prd_c.clone()]
        );

        // Completing PRD-a's tasks makes PRD-b eligible.
        let authority = ApprovalAuthority::human_confirmed(actor("human:owner"));
        store
            .transition_prd(
                &prd_a,
                PrdStatus::Reviewed,
                None,
                None,
                actor("human:owner"),
                t0.checked_add_secs(6).unwrap(),
            )
            .unwrap();
        store
            .transition_prd(
                &prd_a,
                PrdStatus::Approved,
                None,
                Some(&authority),
                actor("human:owner"),
                t0.checked_add_secs(7).unwrap(),
            )
            .unwrap();
        let task_a = TaskId::new("a:T001").unwrap();
        store
            .create_task(
                CreateTaskInput {
                    task_id: task_a.clone(),
                    prd_id: prd_a.clone(),
                    title: "Foundation task".to_owned(),
                    acceptance_criteria: vec!["Done".to_owned()],
                    conflict_files: Vec::new(),
                    conflict_groups: Vec::new(),
                    depends_on: Vec::new(),
                    verification_contract: VerificationContract::default(),
                },
                actor("human:owner"),
                t0.checked_add_secs(8).unwrap(),
            )
            .unwrap();
        let elig_b_open = store.prd_eligibility(&prd_b).unwrap();
        assert!(!elig_b_open.eligible);
        assert_eq!(elig_b_open.unmet_prerequisites[0].open_task_count, 1);
        assert!(!elig_b_open.unmet_prerequisites[0].missing);

        store
            .transition_task(
                &task_a,
                TaskStatus::Closed,
                Some("Completed foundation".to_owned()),
                actor("human:owner"),
                t0.checked_add_secs(9).unwrap(),
            )
            .unwrap();
        let elig_b_done = store.prd_eligibility(&prd_b).unwrap();
        assert!(elig_b_done.eligible);
        assert!(elig_b_done.unmet_prerequisites.is_empty());

        // F3a: Transitive ineligibility — if PRD-b is approved & its tasks closed while PRD-a
        // is revised back to Draft (so PRD-b becomes ineligible), PRD-c MUST ALSO be ineligible!
        store
            .transition_prd(
                &prd_b,
                PrdStatus::Reviewed,
                None,
                None,
                actor("human:owner"),
                t0.checked_add_secs(10).unwrap(),
            )
            .unwrap();
        store
            .transition_prd(
                &prd_b,
                PrdStatus::Approved,
                None,
                Some(&authority),
                actor("human:owner"),
                t0.checked_add_secs(11).unwrap(),
            )
            .unwrap();
        let task_b = TaskId::new("b:T001").unwrap();
        store
            .create_task(
                CreateTaskInput {
                    task_id: task_b.clone(),
                    prd_id: prd_b.clone(),
                    title: "PRD-b task".to_owned(),
                    acceptance_criteria: vec!["Done".to_owned()],
                    conflict_files: Vec::new(),
                    conflict_groups: Vec::new(),
                    depends_on: Vec::new(),
                    verification_contract: VerificationContract::default(),
                },
                actor("human:owner"),
                t0.checked_add_secs(12).unwrap(),
            )
            .unwrap();
        store
            .transition_task(
                &task_b,
                TaskStatus::Closed,
                Some("Completed PRD-b".to_owned()),
                actor("human:owner"),
                t0.checked_add_secs(13).unwrap(),
            )
            .unwrap();
        assert!(
            store.prd_eligibility(&prd_c).unwrap().eligible,
            "PRD-c should be eligible once both PRD-a and PRD-b are approved and completed"
        );

        // F3b: Revising PRD-a demotes PRD-a to Draft; even though PRD-a's old task is Closed,
        // PRD-b (direct) and PRD-c (transitive) must both become ineligible!
        let md_a_v2 = "\
# Project: PRD A

## Summary

Revised foundation PRD now back in draft.

## Goals

- Land revised foundation.

## Requirements

- R001: Provide revised foundation.
";
        store
            .sync_prd_bytes(
                prd_a.clone(),
                md_a_v2.as_bytes(),
                ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(md_a_v2).unwrap()),
                actor("human:owner"),
                t0.checked_add_secs(14).unwrap(),
            )
            .unwrap();
        assert_eq!(store.get_prd(&prd_a).unwrap().status, PrdStatus::Draft);
        assert!(
            !store.prd_eligibility(&prd_b).unwrap().eligible,
            "revised-to-Draft prerequisite PRD-a must make PRD-b ineligible"
        );
        assert!(
            !store.prd_eligibility(&prd_c).unwrap().eligible,
            "transitive ineligibility must propagate from PRD-a -> PRD-b -> PRD-c"
        );
    }

    #[test]
    fn t005_store_refuses_prd_approval_when_no_check_can_fail_and_accepts_mixed() {
        use anvil_core::ApprovalAuthority;

        let tmp = tempfile::TempDir::new().unwrap();
        let state_dir = tmp.path().join(".anvil-rs");
        let t0 = ts("2026-06-10T12:00:00Z");
        let store = Store::init(
            &state_dir,
            ProjectId::new("t005-store").unwrap(),
            "T005 Store Gate".to_owned(),
            actor("human:owner"),
            t0,
            EvidenceGatePolicy::default(),
        )
        .unwrap();
        let authority = ApprovalAuthority::human_confirmed(actor("human:owner"));

        let prd_doc = |checks: &str| {
            format!(
                "\
# Project: T005 Store Check

## Summary

Store-level approval gate for checks that cannot fail.

## Goals

- Refuse trivial checks.

## Requirements

- R001: Require at least one check that can fail.

## Features

### F001: Core

**Requirements:** R001

## Tasks

### T001: Target task

**Feature:** F001
**Priority:** high
**Acceptance criteria:**
- Verified by a check that can fail.
**Verification:**
{checks}
"
            )
        };

        for (slug, checks) in [("only-true", "- `true`"), ("only-echo", "- `echo ok`")] {
            let pid = PrdId::new(format!("PRD-{slug}")).unwrap();
            let md = prd_doc(checks);
            store
                .sync_prd_bytes(
                    pid.clone(),
                    md.as_bytes(),
                    ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&md).unwrap()),
                    actor("human:owner"),
                    t0.checked_add_secs(1).unwrap(),
                )
                .unwrap();
            store
                .transition_prd(
                    &pid,
                    PrdStatus::Reviewed,
                    None,
                    None,
                    actor("human:owner"),
                    t0.checked_add_secs(2).unwrap(),
                )
                .unwrap();
            let events_before = fs::read(store.events_log_path()).unwrap();
            let err = store
                .transition_prd(
                    &pid,
                    PrdStatus::Approved,
                    None,
                    Some(&authority),
                    actor("human:owner"),
                    t0.checked_add_secs(3).unwrap(),
                )
                .unwrap_err();
            match err {
                StoreError::IneffectivePrdChecks {
                    ref task_ids,
                    ref task_ids_display,
                    ..
                } => {
                    assert_eq!(task_ids, &[TaskId::new("T001").unwrap()]);
                    assert_eq!(task_ids_display, "T001");
                }
                other => panic!("expected IneffectivePrdChecks for {slug}, got {other:?}"),
            }
            assert_eq!(
                fs::read(store.events_log_path()).unwrap(),
                events_before,
                "refused approval must record zero events"
            );
            assert_eq!(store.get_prd(&pid).unwrap().status, PrdStatus::Reviewed);
        }

        // Mixed `true` + real test command passes.
        let mixed_id = PrdId::new("PRD-mixed").unwrap();
        let mixed_md = prd_doc("- `true`\n- `cargo test`");
        store
            .sync_prd_bytes(
                mixed_id.clone(),
                mixed_md.as_bytes(),
                ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&mixed_md).unwrap()),
                actor("human:owner"),
                t0.checked_add_secs(4).unwrap(),
            )
            .unwrap();
        store
            .transition_prd(
                &mixed_id,
                PrdStatus::Reviewed,
                None,
                None,
                actor("human:owner"),
                t0.checked_add_secs(5).unwrap(),
            )
            .unwrap();
        store
            .transition_prd(
                &mixed_id,
                PrdStatus::Approved,
                None,
                Some(&authority),
                actor("human:owner"),
                t0.checked_add_secs(6).unwrap(),
            )
            .unwrap();
        assert_eq!(
            store.get_prd(&mixed_id).unwrap().status,
            PrdStatus::Approved
        );
    }

    #[test]
    fn t102_completed_task_preserves_original_proof_and_approved_revision_across_replay() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::init(
            dir.path(),
            ProjectId::new("t102-replay").unwrap(),
            "T102 Replay",
            actor("human:owner"),
            ts("2026-12-14T10:00:00Z"),
            EvidenceGatePolicy::default(),
        )
        .unwrap();
        let prd_id = PrdId::new("PRD-t102").unwrap();
        let authority = ApprovalAuthority::human_confirmed(actor("human:owner"));
        let v1_md = "\
# Project: T102 Revision Preservation

## Summary

Preserve approved PRD revision and proof behind completed tasks.

## Goals

- Keep completed tasks bound to their original approved revision.

## Requirements

- R001: Preserve revision and proof.

## Features

### F001: Replay
**Requirements:** R001

## Tasks

### T001: Complete on rev 1
**Feature:** F001
**Priority:** high
**Acceptance criteria:**
- Rev 1 task completes.
**Verification:**
- `cargo test`

### T002: Withdraw before claim
**Feature:** F001
**Priority:** low
**Acceptance criteria:**
- Rev 1 task can be withdrawn.
**Verification:**
- `cargo test`
";
        let t0 = ts("2026-12-14T10:01:00Z");
        store
            .sync_prd_bytes(
                prd_id.clone(),
                v1_md.as_bytes(),
                ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(v1_md).unwrap()),
                actor("human:owner"),
                t0,
            )
            .unwrap();
        store
            .transition_prd(
                &prd_id,
                PrdStatus::Reviewed,
                None,
                None,
                actor("human:owner"),
                t0.checked_add_secs(1).unwrap(),
            )
            .unwrap();
        store
            .transition_prd(
                &prd_id,
                PrdStatus::Approved,
                None,
                Some(&authority),
                actor("human:owner"),
                t0.checked_add_secs(2).unwrap(),
            )
            .unwrap();
        let rev1 = store.get_prd(&prd_id).unwrap();
        let expected_v1 = ExpectedPrdRevision::from_prd(&rev1);
        let t1 = TaskId::new("t102:T001").unwrap();
        let t2 = TaskId::new("t102:T002").unwrap();
        store
            .create_prioritized_plan_from_approved_revision(
                &rev1,
                &expected_v1,
                vec![
                    (
                        CreateTaskInput {
                            task_id: t1.clone(),
                            prd_id: prd_id.clone(),
                            title: "Complete on rev 1".to_owned(),
                            acceptance_criteria: vec!["Rev 1 task completes.".to_owned()],
                            conflict_files: Vec::new(),
                            conflict_groups: Vec::new(),
                            depends_on: Vec::new(),
                            verification_contract: VerificationContract {
                                required_commands: vec!["cargo test".to_owned()],
                                ..VerificationContract::default()
                            },
                        },
                        anvil_core::TaskPriority::High,
                    ),
                    (
                        CreateTaskInput {
                            task_id: t2.clone(),
                            prd_id: prd_id.clone(),
                            title: "Withdraw before claim".to_owned(),
                            acceptance_criteria: vec!["Rev 1 task can be withdrawn.".to_owned()],
                            conflict_files: Vec::new(),
                            conflict_groups: Vec::new(),
                            depends_on: Vec::new(),
                            verification_contract: VerificationContract {
                                required_commands: vec!["cargo test".to_owned()],
                                ..VerificationContract::default()
                            },
                        },
                        anvil_core::TaskPriority::Low,
                    ),
                ],
                Vec::new(),
                actor("human:owner"),
                t0.checked_add_secs(3).unwrap(),
            )
            .unwrap();

        assert_eq!(store.get_task(&t1).unwrap().approved_prd_revision, Some(1));
        assert_eq!(store.get_task(&t2).unwrap().approved_prd_revision, Some(1));

        // Claim and complete T001 with real passing check result, and withdraw T002 independently.
        let claim_id = ClaimId::new("CLM-t102-done").unwrap();
        store
            .claim_task(ClaimTaskInput {
                task_id: t1.clone(),
                claim_id: claim_id.clone(),
                holder: actor("worker"),
                identity: ClaimIdentity::default(),
                lease_ttl_secs: 600,
                max_claim_age_secs: 2400,
                now: t0.checked_add_secs(4).unwrap(),
            })
            .unwrap();
        let reuse_inputs = anvil_core::CheckReuseInputs {
            tree: "a".repeat(40),
            command: "cargo test".to_owned(),
            working_dir_rel: ".".to_owned(),
            os: "linux-x86_64".to_owned(),
            program_version: "cargo 1.98".to_owned(),
            setup_commands: Vec::new(),
            check_env: Default::default(),
        };
        let reuse_key = reuse_inputs.reuse_key().unwrap();
        store
            .commit_automatic_submit_pass(
                &t1,
                Some(&claim_id),
                vec![anvil_core::CheckCompletedData {
                    result_id: "chkres-t102-1".to_owned(),
                    check_id: None,
                    task_id: t1.clone(),
                    claim_id: Some(claim_id.clone()),
                    commit_sha: Some("b".repeat(40)),
                    reuse_inputs,
                    reuse_key,
                    outcome: anvil_core::CheckOutcomeKind::Passed,
                    exit_code: Some(0),
                    attempt_count: 1,
                    test_count: Some(2),
                    output_extract: "2 passed".to_owned(),
                    next_step: None,
                    reused_from_result_id: None,
                    duration_ms: 4,
                    host_id: None,
                    os: None,
                    arch: None,
                }],
                actor("worker"),
                t0.checked_add_secs(5).unwrap(),
            )
            .unwrap();
        store
            .transition_task(
                &t2,
                TaskStatus::Withdrawn,
                Some("Withdrawn directly".to_owned()),
                actor("human:owner"),
                t0.checked_add_secs(6).unwrap(),
            )
            .unwrap();

        // Approve rev 2 of the PRD and replay from empty: T001 still reports Done + rev 1 + original proof,
        // and T002 replays as Withdrawn!
        let v2_md = v1_md.replace("Rev 1 task completes.", "Rev 2 updated criterion.");
        store
            .sync_prd_bytes(
                prd_id.clone(),
                v2_md.as_bytes(),
                ParsedPrdSyncMetadata::from_parsed_prd(&parse_prd(&v2_md).unwrap()),
                actor("human:owner"),
                t0.checked_add_secs(7).unwrap(),
            )
            .unwrap();
        store
            .transition_prd(
                &prd_id,
                PrdStatus::Approved,
                None,
                Some(&authority),
                actor("human:owner"),
                t0.checked_add_secs(8).unwrap(),
            )
            .unwrap();

        let (replayed, _) = Store::replay_from_empty(dir.path()).unwrap();
        let replayed_t1 = replayed.get_task(&t1).unwrap();
        assert_eq!(replayed_t1.status, TaskStatus::Done);
        assert_eq!(replayed_t1.approved_prd_revision, Some(1));
        let checks = replayed.list_check_results(Some(&t1)).unwrap();
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].result_id, "chkres-t102-1");
        assert_eq!(
            replayed.get_task(&t2).unwrap().status,
            TaskStatus::Withdrawn
        );
    }
}

#[test]
fn resolve_rust_home_dir_from_env_empty_home_falls_back_to_userprofile() {
    const MARKER_ENV: &str = "ANVIL_TEST_RESOLVE_RUST_HOME_CHILD";

    if std::env::var_os(MARKER_ENV).is_some() {
        let profile = std::env::var_os("USERPROFILE").unwrap();
        let profile = std::path::PathBuf::from(profile);
        let resolved = resolve_rust_home_dir_from_env().unwrap();
        assert_eq!(resolved, profile.join(ANVIL_STATE_DIRNAME));
        return;
    }

    let profile_dir = tempfile::tempdir().unwrap();
    let profile = fs::canonicalize(profile_dir.path()).unwrap();
    let exe = std::env::current_exe().unwrap();
    let output = std::process::Command::new(exe)
        .arg("--exact")
        .arg("resolve_rust_home_dir_from_env_empty_home_falls_back_to_userprofile")
        .env(MARKER_ENV, "1")
        .env_remove("ANVIL_RS_HOME")
        .env("HOME", "")
        .env("USERPROFILE", profile.as_os_str())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "child test failed: stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.contains("test result: ok. 1 passed"),
        "expected exactly one child test to run: stdout={stdout} stderr={stderr}"
    );
}
