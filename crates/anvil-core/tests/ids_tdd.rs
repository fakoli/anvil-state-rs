#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::borrow::Borrow;
use std::collections::{BTreeSet, HashMap};
use std::mem::{align_of, size_of};
use std::str::FromStr;

use anvil_core::{
    ActorId, ClaimId, CoreError, EventId, PrdId, ProjectId, ProofId, TaskId,
    normalize_conflict_path,
};
use proptest::prelude::*;

#[test]
fn ids_have_zero_cost_transparent_layout_and_borrow_str() {
    assert_eq!(size_of::<ProjectId>(), size_of::<String>());
    assert_eq!(align_of::<ProjectId>(), align_of::<String>());
    assert_eq!(size_of::<PrdId>(), size_of::<String>());
    assert_eq!(size_of::<TaskId>(), size_of::<String>());
    assert_eq!(size_of::<ClaimId>(), size_of::<String>());
    assert_eq!(size_of::<EventId>(), size_of::<String>());
    assert_eq!(size_of::<ProofId>(), size_of::<String>());
    assert_eq!(size_of::<ActorId>(), size_of::<String>());

    let mut map: HashMap<TaskId, u32> = HashMap::new();
    let tid = TaskId::new("T001.1").unwrap();
    map.insert(tid.clone(), 42);
    // Zero-allocation lookup via Borrow<str>
    assert_eq!(map.get("T001.1"), Some(&42));
    let borrowed: &str = tid.borrow();
    assert_eq!(borrowed, "T001.1");
}

#[test]
fn ids_validate_bounds_prefixes_control_chars_and_traversal() {
    // ProjectId: ^[a-z0-9][a-z0-9_-]{0,63}$
    assert!(ProjectId::new("a").is_ok());
    assert!(ProjectId::new("a".repeat(64)).is_ok());
    assert!(ProjectId::new("a".repeat(65)).is_err());
    assert!(ProjectId::new("-leading-dash").is_err());
    assert!(ProjectId::new("_leading_underscore").is_err());
    assert!(ProjectId::new("proj\0nul").is_err());
    assert!(ProjectId::new("proj\nnewline").is_err());
    assert!(ProjectId::new("proj/sub").is_err());
    assert!(ProjectId::new("..").is_err());
    assert!(ProjectId::new("proj-é").is_err());

    // PrdId: ^PRD-[A-Za-z0-9][A-Za-z0-9_-]{0,59}$
    assert!(PrdId::new("PRD-1").is_ok());
    assert!(PrdId::new(format!("PRD-{}", "a".repeat(60))).is_ok());
    assert!(PrdId::new(format!("PRD-{}", "a".repeat(61))).is_err());
    assert!(PrdId::new("PRD-").is_err());
    assert!(PrdId::new("PRD--bad").is_err());
    assert!(PrdId::new("prd-001").is_err());
    assert!(PrdId::new("PRD-001\x7f").is_err());
    assert!(PrdId::new("PRD-../escape").is_err());

    // TaskId: ^T[0-9]{3,9}(\.[0-9]{1,4}){0,4}$
    assert!(TaskId::new("T001").is_ok());
    assert!(TaskId::new("T123456789").is_ok());
    assert!(TaskId::new("T001.1").is_ok());
    assert!(TaskId::new("T014.3").is_ok());
    assert!(TaskId::new("T001.1.2.3.4").is_ok());
    assert!(TaskId::new("T001.1.2.3.4.5").is_err()); // depth > 4
    assert!(TaskId::new("T001.").is_err());
    assert!(TaskId::new("T001..1").is_err());
    assert!(TaskId::new("T001.a").is_err());
    assert!(TaskId::new("T001.12345").is_err()); // segment > 4 digits
    assert!(TaskId::new("T1234567890").is_err()); // > 9 root digits
    assert!(TaskId::new("T01").is_err()); // < 3 root digits
    assert!(TaskId::new("T001\t").is_err());
    assert!(TaskId::new("T001/../T002").is_err());
    // PRD-qualified TaskId support (`feature-x:T001`)
    let q = TaskId::qualify("feature-x", "T001.2").unwrap();
    assert_eq!(q.as_str(), "feature-x:T001.2");
    assert_eq!(q.prd_prefix(), Some("feature-x"));
    assert_eq!(q.bare_part(), "T001.2");
    assert_eq!(TaskId::new("T001").unwrap().prd_prefix(), None);
    assert_eq!(TaskId::new("T001").unwrap().bare_part(), "T001");
    assert!(TaskId::new("default:T001").is_ok());
    assert!(TaskId::new("PRD-feature-x:T001").is_ok());
    assert!(TaskId::new(":T001").is_err());
    assert!(TaskId::new("-bad:T001").is_err());
    assert!(TaskId::new("a:b:T001").is_err());
    assert!(TaskId::new("feature-x:T1").is_err());
    assert!(TaskId::new("../bad:T001").is_err());

    // ClaimId: ^CLM-[A-Za-z0-9][A-Za-z0-9_-]{0,59}$
    assert!(ClaimId::new("CLM-a").is_ok());
    assert!(ClaimId::new(format!("CLM-{}", "z".repeat(60))).is_ok());
    assert!(ClaimId::new(format!("CLM-{}", "z".repeat(61))).is_err());
    assert!(ClaimId::new("CLM-").is_err());
    assert!(ClaimId::new("CLM-../1").is_err());
    assert!(ClaimId::new("CLM-1\r").is_err());

    // EventId: ^E-[a-f0-9]{12,64}$
    assert!(EventId::new(format!("E-{}", "a".repeat(12))).is_ok());
    assert!(EventId::new(format!("E-{}", "f".repeat(64))).is_ok());
    assert!(EventId::new(format!("E-{}", "a".repeat(11))).is_err());
    assert!(EventId::new(format!("E-{}", "a".repeat(65))).is_err());
    assert!(EventId::new("E-0123456789abg").is_err());
    assert!(EventId::new("E-0123456789AB").is_err());
    assert!(EventId::new("E-0123456789ab\0").is_err());

    // ProofId: ^PRF-[A-Za-z0-9][A-Za-z0-9_-]{0,59}$
    assert!(ProofId::new("PRF-0").is_ok());
    assert!(ProofId::new(format!("PRF-{}", "9".repeat(60))).is_ok());
    assert!(ProofId::new(format!("PRF-{}", "9".repeat(61))).is_err());
    assert!(ProofId::new("PRF-").is_err());
    assert!(ProofId::new("PRF-a/b").is_err());

    // ActorId: safe printable ASCII, no traversal/dot-segments/whitespace/controls
    assert!(ActorId::new("rust-builder").is_ok());
    assert!(ActorId::new("agent:worker-1@ci/job_2.0").is_ok());
    assert!(ActorId::new("a".repeat(128)).is_ok());
    assert!(ActorId::new("a".repeat(129)).is_err());
    assert!(ActorId::new("").is_err());
    assert!(ActorId::new("agent/.").is_err());
    assert!(ActorId::new("agent/./worker").is_err());
    assert!(ActorId::new("agent/../root").is_err());
    assert!(ActorId::new("agent//worker").is_err());
    assert!(ActorId::new("agent/").is_err());
    assert!(ActorId::new("agent\\worker").is_err());
    assert!(ActorId::new("agent worker").is_err());
    assert!(ActorId::new("agent\x1b[31m").is_err());
}

#[test]
fn ids_serde_roundtrip_and_typed_error_variants() {
    let err = TaskId::from_str("../escape").unwrap_err();
    assert!(matches!(err, CoreError::InvalidId { kind: "TaskId", .. }));

    let pid = ProjectId::try_from("anvil-state-rs").unwrap();
    let json = serde_json::to_string(&pid).unwrap();
    assert_eq!(json, r#""anvil-state-rs""#);
    let back: ProjectId = serde_json::from_str(&json).unwrap();
    assert_eq!(back, pid);

    // Every newtype rejects malformed values on deserialization
    assert!(serde_json::from_str::<ProjectId>(r#""../bad""#).is_err());
    assert!(serde_json::from_str::<PrdId>(r#""bad-prd""#).is_err());
    assert!(serde_json::from_str::<TaskId>(r#""T1""#).is_err());
    assert!(serde_json::from_str::<ClaimId>(r#""CLM-../1""#).is_err());
    assert!(serde_json::from_str::<EventId>(r#""E-NOTHEX123456""#).is_err());
    assert!(serde_json::from_str::<ProofId>(r#""PRF-bad\n""#).is_err());
    assert!(serde_json::from_str::<ActorId>(r#""bad/./actor""#).is_err());

    // Ordering & hashing work deterministically
    let mut set = BTreeSet::new();
    set.insert(TaskId::new("T002").unwrap());
    set.insert(TaskId::new("T001.2").unwrap());
    set.insert(TaskId::new("T001.1").unwrap());
    set.insert(TaskId::new("T001").unwrap());
    let ordered: Vec<&str> = set.iter().map(TaskId::as_str).collect();
    assert_eq!(ordered, vec!["T001", "T001.1", "T001.2", "T002"]);
}

#[test]
fn ids_conflict_path_normalization_handles_edge_cases_and_bypasses() {
    // Pure normalization of nonexistent relative paths (zero filesystem I/O)
    assert_eq!(
        normalize_conflict_path("./nonexistent/./dir///file.rs").unwrap(),
        "nonexistent/dir/file.rs"
    );
    assert_eq!(
        normalize_conflict_path("././Cargo.toml").unwrap(),
        "Cargo.toml"
    );
    assert_eq!(normalize_conflict_path("a/b/c.txt").unwrap(), "a/b/c.txt");

    // Refusals: empty, whitespace-only, trailing slash, root/dot-only, traversal, drives, controls
    let rejected = [
        "",
        "   ",
        "./   ",
        "././ ",
        "./\u{00A0}",
        "src/   /lib.rs",
        ".",
        "./",
        "./.",
        "/",
        "/etc/passwd",
        "src/",
        "src/lib.rs/",
        "../outside.rs",
        "a/../b.rs",
        "a/b/..",
        "a\\b.rs",
        "C:\\Windows\\win.ini",
        "C:relative.rs",
        "./C:/bypass/secret.rs",
        "./d:bypass.rs",
        "src/nul\0.rs",
        "src/ctrl\n.rs",
        "src/del\x7f.rs",
        "src/bidi\u{202E}rs.txt",
    ];
    for bad in rejected {
        let err = normalize_conflict_path(bad).unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidConflictPath { .. }),
            "expected InvalidConflictPath for {bad:?}, got {err:?}"
        );
    }

    // Length bound (512 bytes)
    let ok_512 = "a".repeat(512);
    assert_eq!(normalize_conflict_path(&ok_512).unwrap(), ok_512);
    let too_long = "a".repeat(513);
    assert!(matches!(
        normalize_conflict_path(&too_long),
        Err(CoreError::InvalidConflictPath { .. })
    ));
}

proptest! {
    #[test]
    fn ids_conflict_path_normalization_is_idempotent_and_canonical(
        segments in prop::collection::vec("[a-zA-Z0-9_.-]{1,12}", 1..8),
        leading_dots in 0usize..3,
        extra_slashes in 1usize..4,
    ) {
        // Filter out segments that are ".", "..", or drive-prefixed
        let safe_segs: Vec<String> = segments
            .into_iter()
            .filter(|s| {
                s != "."
                    && s != ".."
                    && !(s.len() >= 2 && s.as_bytes()[0].is_ascii_alphabetic() && s.as_bytes()[1] == b':')
            })
            .collect();
        prop_assume!(!safe_segs.is_empty());

        let sep = "/".repeat(extra_slashes);
        let prefix = "./".repeat(leading_dots);
        let raw = format!("{prefix}{}", safe_segs.join(&sep));
        let expected = safe_segs.join("/");

        let first = normalize_conflict_path(&raw).unwrap();
        let second = normalize_conflict_path(&first).unwrap();
        prop_assert_eq!(&first, &expected);
        prop_assert_eq!(&first, &second);
        prop_assert!(!first.starts_with('/'));
        prop_assert!(!first.ends_with('/'));
        prop_assert!(!first.contains("//"));
    }

    #[test]
    fn ids_conflict_path_normalization_is_globally_idempotent_over_arbitrary_inputs(
        raw in "[a-zA-Z0-9 ./:\\\\_\u{00A0}-]{0,40}"
    ) {
        if let Ok(normalized) = normalize_conflict_path(&raw) {
            let renormalized = normalize_conflict_path(&normalized);
            prop_assert_eq!(renormalized.as_deref().ok(), Some(normalized.as_str()));
            prop_assert!(!normalized.trim().is_empty());
            prop_assert!(!normalized.starts_with('/'));
            prop_assert!(!normalized.ends_with('/'));
            prop_assert!(!normalized.contains("//"));
        }
    }

    #[test]
    fn ids_never_accept_control_chars_or_traversal(
        prefix in prop::sample::select(vec!["", "PRD-", "T", "CLM-", "E-", "PRF-"]),
        body in "[a-zA-Z0-9]{0,8}",
        bad in prop::sample::select(vec!["\0", "\n", "\r", "\x1b", "\x7f", "..", "/", "\\"]),
        tail in "[a-zA-Z0-9]{0,8}",
    ) {
        let candidate = format!("{prefix}{body}{bad}{tail}");
        prop_assert!(ProjectId::new(candidate.clone()).is_err());
        prop_assert!(PrdId::new(candidate.clone()).is_err());
        prop_assert!(TaskId::new(candidate.clone()).is_err());
        prop_assert!(ClaimId::new(candidate.clone()).is_err());
        prop_assert!(EventId::new(candidate.clone()).is_err());
        prop_assert!(ProofId::new(candidate.clone()).is_err());
        if bad != "/" {
            prop_assert!(ActorId::new(candidate).is_err());
        }
    }
}

#[test]
fn t104_shared_bidi_and_workspace_label_policy_enforces_unicode_controls_and_secrets() {
    use anvil_core::{MAX_WORKSPACE_LABEL_BYTES, is_bidi_control, validate_workspace_label};

    // Every canonical bidi control (including U+061C) must be detected.
    for ch in [
        '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}',
        '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
    ] {
        assert!(
            is_bidi_control(ch),
            "expected bidi control U+{:04X}",
            ch as u32
        );
    }
    for ch in ['a', ' ', '-', '_', 'é', '日'] {
        assert!(!is_bidi_control(ch));
    }

    // Valid documented labels are preserved verbatim (trimmed of outer ASCII whitespace).
    for (raw, expected) in [
        ("anvil-state-rs", "anvil-state-rs"),
        ("  Anvil Workbench (Primary)  ", "Anvil Workbench (Primary)"),
        ("Payments: Core Service", "Payments: Core Service"),
        ("max_tokens: 4096", "max_tokens: 4096"),
        (
            "ssh://git@example.test/repo.git",
            "ssh://git@example.test/repo.git",
        ),
    ] {
        assert_eq!(validate_workspace_label(raw).unwrap(), expected);
    }
    let max_len = "a".repeat(MAX_WORKSPACE_LABEL_BYTES);
    assert_eq!(validate_workspace_label(&max_len).unwrap(), max_len);

    // Invalid table: U+061C, bidi overrides, C0/C1 controls, AWS key-IDs, tokens, PEM, empty/oversize.
    let invalid_cases = [
        "",
        "   ",
        &"a".repeat(MAX_WORKSPACE_LABEL_BYTES + 1),
        "repo\u{061C}name",
        "repo\u{202E}txt",
        "repo\u{2066}iso",
        "repo\0nul",
        "repo\nline2",
        "repo\x1b[31m",
        "repo\u{0085}nel",
        "AKIAIOSFODNN7EXAMPLE",
        "prod ASIA1234567890ABCDEF",
        "AROA1234567890ABCDEF",
        "AIDA1234567890ABCDEF",
        "ghp_0123456789abcdef0123456789abcdef0123",
        "-----BEGIN PRIVATE KEY-----",
        "token=12345678",
    ];
    for raw in invalid_cases {
        let err = validate_workspace_label(raw).unwrap_err();
        assert!(
            matches!(err, CoreError::InvalidWorkspaceLabel { .. }),
            "expected InvalidWorkspaceLabel for {raw:?}, got {err:?}"
        );
        // Must never echo secret literals in error text.
        let msg = err.to_string();
        assert!(!msg.contains("AKIAIOSFODNN7EXAMPLE"), "{msg}");
        assert!(!msg.contains("ghp_0123456789"), "{msg}");
        assert!(!msg.contains("12345678"), "{msg}");
    }
}

#[test]
fn t103_dotted_prd_ids_and_qualified_task_ids_preserve_dot_vs_dash_and_reject_path_like_inputs() {
    let dotted = PrdId::new("PRD-v0.5-cutover").unwrap();
    let dashed = PrdId::new("PRD-v0-5-cutover").unwrap();
    assert_ne!(dotted, dashed, "dot and dash PRD IDs must stay distinct");
    assert_eq!(dotted.as_str(), "PRD-v0.5-cutover");
    assert!(PrdId::new("PRD-v0.5.1-rc.2").is_ok());

    let dotted_task = TaskId::qualify("v0.5-cutover", "T001").unwrap();
    let dashed_task = TaskId::qualify("v0-5-cutover", "T001").unwrap();
    assert_ne!(
        dotted_task, dashed_task,
        "dot and dash qualified task IDs must stay distinct"
    );
    assert_eq!(dotted_task.as_str(), "v0.5-cutover:T001");
    assert_eq!(dotted_task.prd_prefix(), Some("v0.5-cutover"));
    assert_eq!(dotted_task.bare_part(), "T001");
    assert!(TaskId::new("PRD-v0.5-cutover:T001.2").is_ok());

    let rejected_slugs = [
        "../x", ".x", "x.", "a..b", "a/b", "a\\b", "a\0b", "a\nb", "v0.5.", ".v0.5", "v0..5",
    ];
    for bad in rejected_slugs {
        let prd_candidate = format!("PRD-{bad}");
        assert!(
            PrdId::new(&prd_candidate).is_err(),
            "PrdId must reject malformed/path-like slug {prd_candidate:?}"
        );
        let task_candidate = format!("{bad}:T001");
        assert!(
            TaskId::new(&task_candidate).is_err(),
            "TaskId must reject malformed/path-like prefix {task_candidate:?}"
        );
        let prefixed_task = format!("PRD-{bad}:T001");
        assert!(
            TaskId::new(&prefixed_task).is_err(),
            "TaskId must reject malformed PRD-prefixed slug {prefixed_task:?}"
        );
    }
}
