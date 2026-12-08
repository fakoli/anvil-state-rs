#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;

use anvil_core::{
    AcceptanceDecision, ActorId, ArtifactAssertion, ArtifactFormat, AssertionProof, AssertionValue,
    ClaimBoundProofRequirement, ClaimId, ClaimVerdictStatus, CommandProof, DelegatedApprovalPolicy,
    DelegatedReviewGateInput, DiffProof, DoubleSubmitOutcome, EvidenceBundle, EvidenceCategory,
    EvidenceGateSubmission, GateError, GateMode, MAX_ARTIFACT_FILE_BYTES, Predicate, PredicateOp,
    PriorEvidenceSubmission, ProofId, ProofKind, ReceiptViolationCode, RequiredProofSpec,
    ReviewerReceipt, ReviewerReceiptRef, TaskClaimKind, TaskClaimSpec, TaskEvidenceContract,
    TaskId, Timestamp, VerificationContract, VerifiedCommandResult, VerifiedProof,
    canonical_json_bytes, check_double_submit_conflict, enforce_evidence_gate,
    evaluate_assertion_value, evaluate_assertions, evaluate_delegated_review_receipts,
    evidence_complete, is_collect_only_test_command, is_valid_test_command,
    json_value_to_assertion_value, lint_intent, preview_evidence_gate,
};
use proptest::prelude::*;
use tempfile::TempDir;

fn ts(s: &str) -> Timestamp {
    s.parse().unwrap()
}

fn tid(s: &str) -> TaskId {
    TaskId::new(s).unwrap()
}

fn aid(s: &str) -> ActorId {
    ActorId::new(s).unwrap()
}

fn cid(s: &str) -> ClaimId {
    ClaimId::new(format!("CLM-{s}")).unwrap()
}

fn prfid(s: &str) -> ProofId {
    ProofId::new(format!("PRF-{s}")).unwrap()
}

fn hex64(ch: char) -> String {
    std::iter::repeat_n(ch, 64).collect()
}

fn pred(path: &str, op: PredicateOp, value: Option<AssertionValue>) -> Predicate {
    Predicate {
        path: path.to_owned(),
        op,
        value,
    }
}

#[test]
fn assertions_all_12_operators_wildcards_vacuous_truth_and_exact_decimals() {
    let raw_json = serde_json::json!({
        "candidate_identity": { "candidate_id": "gemma4-12b-it" },
        "status": "measured",
        "flag": true,
        "nullable": null,
        "stage_timings_ms": { "stt_ms": 42, "llm_ms": 12.5 },
        "score": 0.95,
        "scientific": 1e-3,
        "neg_zero": -0.0,
        "tags": ["verified", "fast"],
        "summary": "all checks passed cleanly",
        "errors": [
            { "stage": "tts", "code": 500 }
        ],
        "empty_items": []
    });
    let doc = json_value_to_assertion_value(&raw_json);

    // Passing assertion exercising ALL 12 operators + exact decimal comparisons + vacuous truth
    let passing = ArtifactAssertion {
        artifact: "report.json".to_owned(),
        format: ArtifactFormat::Json,
        claim: Some("bench".to_owned()),
        assertions: vec![
            pred("nullable", PredicateOp::Exists, None),
            pred("stage_timings_ms.llm_ms", PredicateOp::NotNull, None),
            pred(
                "candidate_identity.candidate_id",
                PredicateOp::Equals,
                Some(AssertionValue::String("gemma4-12b-it".to_owned())),
            ),
            pred(
                "stage_timings_ms.stt_ms",
                PredicateOp::Equals,
                Some(AssertionValue::Decimal("42.0".to_owned())),
            ),
            pred(
                "scientific",
                PredicateOp::Equals,
                Some(AssertionValue::Decimal("0.001".to_owned())),
            ),
            pred(
                "neg_zero",
                PredicateOp::Equals,
                Some(AssertionValue::Int(0)),
            ),
            pred(
                "status",
                PredicateOp::NotEquals,
                Some(AssertionValue::String("failed".to_owned())),
            ),
            pred(
                "missing_field",
                PredicateOp::NotEquals,
                Some(AssertionValue::String("failed".to_owned())),
            ),
            pred(
                "tags",
                PredicateOp::Contains,
                Some(AssertionValue::String("verified".to_owned())),
            ),
            pred(
                "summary",
                PredicateOp::Contains,
                Some(AssertionValue::String("passed".to_owned())),
            ),
            pred(
                "errors[*].stage",
                PredicateOp::NotContains,
                Some(AssertionValue::String("stt".to_owned())),
            ),
            pred(
                "nonexistent[*].stage",
                PredicateOp::NotContains,
                Some(AssertionValue::String("stt".to_owned())),
            ),
            pred(
                "score",
                PredicateOp::Gt,
                Some(AssertionValue::Decimal("0.9".to_owned())),
            ),
            pred(
                "stage_timings_ms.stt_ms",
                PredicateOp::Gte,
                Some(AssertionValue::Int(42)),
            ),
            pred(
                "stage_timings_ms.llm_ms",
                PredicateOp::Lt,
                Some(AssertionValue::Decimal("12.51".to_owned())),
            ),
            pred(
                "stage_timings_ms.llm_ms",
                PredicateOp::Lte,
                Some(AssertionValue::Decimal("12.50".to_owned())),
            ),
            pred("tags", PredicateOp::LenEq, Some(AssertionValue::Int(2))),
            pred(
                "empty_items[*]",
                PredicateOp::LenEq,
                Some(AssertionValue::Int(0)),
            ),
            pred("tags", PredicateOp::LenGte, Some(AssertionValue::Int(1))),
        ],
        stage_order: vec![],
        stage_path: None,
        must_reach: None,
        must_not_fail_before: None,
    };

    let res = evaluate_assertion_value(&passing, &doc);
    assert!(
        res.passed,
        "expected pass, got failures: {:?}",
        res.failures
    );
    assert!(canonical_json_bytes(&res).is_ok());

    // Failing checks: bool is NOT numeric/equal to 1, missing path fails non-vacuous ops,
    // empty wildcard fails not_null/equals, and numeric comparisons reject wrong values
    let failing = ArtifactAssertion {
        artifact: "report.json".to_owned(),
        format: ArtifactFormat::Json,
        claim: None,
        assertions: vec![
            pred("missing", PredicateOp::Exists, None),
            pred("nullable", PredicateOp::NotNull, None),
            pred("empty_items[*]", PredicateOp::NotNull, None),
            pred("flag", PredicateOp::Equals, Some(AssertionValue::Int(1))),
            pred("flag", PredicateOp::Gt, Some(AssertionValue::Int(0))),
            pred(
                "errors[*].stage",
                PredicateOp::NotContains,
                Some(AssertionValue::String("tts".to_owned())),
            ),
            pred(
                "score",
                PredicateOp::Gt,
                Some(AssertionValue::Decimal("0.95".to_owned())),
            ),
            pred("tags", PredicateOp::LenEq, Some(AssertionValue::Int(5))),
        ],
        stage_order: vec![],
        stage_path: None,
        must_reach: None,
        must_not_fail_before: None,
    };
    let fail_res = evaluate_assertion_value(&failing, &doc);
    assert!(!fail_res.passed);
    assert_eq!(fail_res.failures.len(), 8);
    assert!(canonical_json_bytes(&fail_res).is_ok());

    // Malformed path syntax MUST NEVER pass vacuously under NotContains / NotEquals!
    let malformed_paths = ArtifactAssertion {
        artifact: "report.json".to_owned(),
        format: ArtifactFormat::Json,
        claim: None,
        assertions: vec![
            pred(
                "",
                PredicateOp::NotContains,
                Some(AssertionValue::String("x".to_owned())),
            ),
            pred(
                "a..b",
                PredicateOp::NotEquals,
                Some(AssertionValue::String("x".to_owned())),
            ),
            pred(
                "errors[*].nested[*]",
                PredicateOp::NotContains,
                Some(AssertionValue::String("x".to_owned())),
            ),
            pred(
                "errors[0].stage",
                PredicateOp::NotEquals,
                Some(AssertionValue::String("x".to_owned())),
            ),
        ],
        stage_order: vec![],
        stage_path: None,
        must_reach: None,
        must_not_fail_before: None,
    };
    let bad_path_res = evaluate_assertion_value(&malformed_paths, &doc);
    assert!(!bad_path_res.passed);
    assert_eq!(bad_path_res.failures.len(), 4);

    // Malformed NotContains/NotEquals with value: None MUST fail closed even on NotFound path
    let missing_val_vacuous = ArtifactAssertion {
        artifact: "report.json".to_owned(),
        format: ArtifactFormat::Json,
        claim: None,
        assertions: vec![
            pred("nonexistent_field", PredicateOp::NotContains, None),
            pred("nonexistent_field", PredicateOp::NotEquals, None),
        ],
        stage_order: vec![],
        stage_path: None,
        must_reach: None,
        must_not_fail_before: None,
    };
    let mv_res = evaluate_assertion_value(&missing_val_vacuous, &doc);
    assert!(!mv_res.passed);
    assert_eq!(mv_res.failures.len(), 2);

    // Heterogeneous post-wildcard lists: missing field on an earlier element MUST NOT hide
    // later entries from not_contains/not_equals/contains, and universal quantifiers MUST fail closed!
    let hetero_doc = json_value_to_assertion_value(&serde_json::json!({
        "errors": [
            { "message": "advisory note without stage" },
            { "stage": "stt", "score": 10 }
        ]
    }));
    let hetero_must_fail = ArtifactAssertion {
        artifact: "hetero.json".to_owned(),
        format: ArtifactFormat::Json,
        claim: None,
        assertions: vec![
            pred(
                "errors[*].stage",
                PredicateOp::NotContains,
                Some(AssertionValue::String("stt".to_owned())),
            ),
            pred(
                "errors[*].stage",
                PredicateOp::NotEquals,
                Some(AssertionValue::String("stt".to_owned())),
            ),
            pred("errors[*].stage", PredicateOp::Exists, None),
            pred("errors[*].stage", PredicateOp::NotNull, None),
            pred(
                "errors[*].stage",
                PredicateOp::Equals,
                Some(AssertionValue::String("stt".to_owned())),
            ),
            pred(
                "errors[*].score",
                PredicateOp::Gt,
                Some(AssertionValue::Int(1)),
            ),
            pred(
                "errors[*].score",
                PredicateOp::Gte,
                Some(AssertionValue::Int(1)),
            ),
            pred(
                "errors[*].score",
                PredicateOp::Lt,
                Some(AssertionValue::Int(100)),
            ),
            pred(
                "errors[*].score",
                PredicateOp::Lte,
                Some(AssertionValue::Int(100)),
            ),
        ],
        stage_order: vec![],
        stage_path: None,
        must_reach: None,
        must_not_fail_before: None,
    };
    let hf_res = evaluate_assertion_value(&hetero_must_fail, &hetero_doc);
    assert!(!hf_res.passed);
    assert_eq!(hf_res.failures.len(), 9, "failures: {:?}", hf_res.failures);

    let hetero_must_pass = ArtifactAssertion {
        artifact: "hetero.json".to_owned(),
        format: ArtifactFormat::Json,
        claim: None,
        assertions: vec![
            pred(
                "errors[*].stage",
                PredicateOp::Contains,
                Some(AssertionValue::String("stt".to_owned())),
            ),
            pred(
                "errors[*].stage",
                PredicateOp::NotContains,
                Some(AssertionValue::String("tts".to_owned())),
            ),
            pred(
                "errors[*].stage",
                PredicateOp::NotEquals,
                Some(AssertionValue::String("tts".to_owned())),
            ),
        ],
        stage_order: vec![],
        stage_path: None,
        must_reach: None,
        must_not_fail_before: None,
    };
    let hp_res = evaluate_assertion_value(&hetero_must_pass, &hetero_doc);
    assert!(hp_res.passed, "expected pass, got {:?}", hp_res.failures);
}

#[test]
fn assertions_phase_predicates_enforce_stage_order_and_loudly_reject_unknown_stages() {
    let base_assertion = ArtifactAssertion {
        artifact: "run.json".to_owned(),
        format: ArtifactFormat::Json,
        claim: Some("voice_bench".to_owned()),
        assertions: vec![],
        stage_order: vec!["stt".to_owned(), "llm".to_owned(), "tts".to_owned()],
        stage_path: Some("errors[*].stage".to_owned()),
        must_reach: None,
        must_not_fail_before: Some("llm".to_owned()),
    };

    // Failure at stt (< llm) fails must_not_fail_before: llm
    let doc_stt_fail = json_value_to_assertion_value(&serde_json::json!({
        "errors": [{ "stage": "stt" }]
    }));
    let r1 = evaluate_assertion_value(&base_assertion, &doc_stt_fail);
    assert!(!r1.passed);
    assert!(r1.failures.iter().any(|f| f.contains("before")));

    // Failure at llm passes must_not_fail_before: llm, but FAILS must_reach: llm
    let doc_llm_fail = json_value_to_assertion_value(&serde_json::json!({
        "errors": [{ "stage": "llm" }]
    }));
    assert!(evaluate_assertion_value(&base_assertion, &doc_llm_fail).passed);

    let mut must_reach_llm = base_assertion.clone();
    must_reach_llm.must_not_fail_before = None;
    must_reach_llm.must_reach = Some("llm".to_owned());
    let r2 = evaluate_assertion_value(&must_reach_llm, &doc_llm_fail);
    assert!(!r2.passed);
    assert!(r2.failures.iter().any(|f| f.contains("never completed")));

    // Failure only at tts (> llm) passes must_reach: llm
    let doc_tts_fail = json_value_to_assertion_value(&serde_json::json!({
        "errors": [{ "stage": "tts" }]
    }));
    assert!(evaluate_assertion_value(&must_reach_llm, &doc_tts_fail).passed);

    // Unknown stage recorded in artifact MUST fail loudly (never silently ignored!)
    let doc_unknown_stage = json_value_to_assertion_value(&serde_json::json!({
        "errors": [{ "stage": "llm_typo" }]
    }));
    let r_unk = evaluate_assertion_value(&base_assertion, &doc_unknown_stage);
    assert!(!r_unk.passed);
    assert!(r_unk.failures.iter().any(|f| f.contains("unknown stage")));

    // Heterogeneous errors list where an earlier object lacks `stage` MUST still catch later
    // stage failures and unknown stage typos (no silent early-return bypass!)
    let doc_hetero_stt = json_value_to_assertion_value(&serde_json::json!({
        "errors": [{ "message": "note" }, { "stage": "stt" }]
    }));
    let r_hetero_before = evaluate_assertion_value(&base_assertion, &doc_hetero_stt);
    assert!(!r_hetero_before.passed);
    assert!(
        r_hetero_before
            .failures
            .iter()
            .any(|f| f.contains("before"))
    );
    let r_hetero_reach = evaluate_assertion_value(&must_reach_llm, &doc_hetero_stt);
    assert!(!r_hetero_reach.passed);
    assert!(
        r_hetero_reach
            .failures
            .iter()
            .any(|f| f.contains("never completed"))
    );

    let doc_hetero_unknown = json_value_to_assertion_value(&serde_json::json!({
        "errors": [{ "message": "note" }, { "stage": "llm_typo" }]
    }));
    let r_hetero_unk = evaluate_assertion_value(&base_assertion, &doc_hetero_unknown);
    assert!(!r_hetero_unk.passed);
    assert!(
        r_hetero_unk
            .failures
            .iter()
            .any(|f| f.contains("unknown stage"))
    );

    // Unknown stage declared in must_reach / must_not_fail_before MUST fail loudly
    let mut bad_target = base_assertion;
    bad_target.must_not_fail_before = Some("nonexistent_stage".to_owned());
    let doc_no_errors = json_value_to_assertion_value(&serde_json::json!({ "errors": [] }));
    let r_bad_target = evaluate_assertion_value(&bad_target, &doc_no_errors);
    assert!(!r_bad_target.passed);
    assert!(
        r_bad_target
            .failures
            .iter()
            .any(|f| f.contains("not in stage_order"))
    );
}

#[test]
fn assertions_path_escape_symlinks_oversized_and_missing_artifacts_fail_loudly() {
    let root = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    let secret = outside.path().join("secret.json");
    fs::write(&secret, r#"{"ok": true}"#).unwrap();

    // Valid in-root artifact
    let valid_path = root.path().join("evidence/ok.json");
    fs::create_dir_all(valid_path.parent().unwrap()).unwrap();
    fs::write(&valid_path, r#"{"ok": true}"#).unwrap();

    // Malformed JSON artifact
    let bad_json = root.path().join("evidence/bad.json");
    fs::write(&bad_json, "{not valid json").unwrap();

    // Oversized JSON artifact (> MAX_ARTIFACT_FILE_BYTES)
    let huge_json = root.path().join("evidence/huge.json");
    let mut huge_bytes = vec![b' '; MAX_ARTIFACT_FILE_BYTES + 32];
    huge_bytes[0] = b'{';
    let last = huge_bytes.len() - 1;
    huge_bytes[last] = b'}';
    fs::write(&huge_json, &huge_bytes).unwrap();

    let mut cases = vec![
        ArtifactAssertion {
            artifact: "evidence/ok.json".to_owned(),
            format: ArtifactFormat::Json,
            claim: None,
            assertions: vec![pred(
                "ok",
                PredicateOp::Equals,
                Some(AssertionValue::Bool(true)),
            )],
            stage_order: vec![],
            stage_path: None,
            must_reach: None,
            must_not_fail_before: None,
        },
        ArtifactAssertion {
            artifact: "../outside.json".to_owned(),
            format: ArtifactFormat::Json,
            claim: None,
            assertions: vec![],
            stage_order: vec![],
            stage_path: None,
            must_reach: None,
            must_not_fail_before: None,
        },
        ArtifactAssertion {
            artifact: secret.to_string_lossy().into_owned(),
            format: ArtifactFormat::Json,
            claim: None,
            assertions: vec![],
            stage_order: vec![],
            stage_path: None,
            must_reach: None,
            must_not_fail_before: None,
        },
        ArtifactAssertion {
            artifact: "evidence/missing.json".to_owned(),
            format: ArtifactFormat::Json,
            claim: None,
            assertions: vec![],
            stage_order: vec![],
            stage_path: None,
            must_reach: None,
            must_not_fail_before: None,
        },
        ArtifactAssertion {
            artifact: "evidence/bad.json".to_owned(),
            format: ArtifactFormat::Json,
            claim: None,
            assertions: vec![],
            stage_order: vec![],
            stage_path: None,
            must_reach: None,
            must_not_fail_before: None,
        },
        ArtifactAssertion {
            artifact: "evidence/huge.json".to_owned(),
            format: ArtifactFormat::Json,
            claim: None,
            assertions: vec![],
            stage_order: vec![],
            stage_path: None,
            must_reach: None,
            must_not_fail_before: None,
        },
    ];

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(&secret, root.path().join("evidence/symlink_escape.json")).unwrap();
        symlink(outside.path(), root.path().join("evidence/symlink_dir")).unwrap();
        // Relative dangling symlink pointing outside project_root via `..`
        symlink(
            "../../../nonexistent_outside_escape.json",
            root.path().join("evidence/dangling_escape.json"),
        )
        .unwrap();
        // Relative dangling symlink staying inside project_root -> missing_artifact == true
        symlink(
            "not_written_yet.json",
            root.path().join("evidence/dangling_in_root.json"),
        )
        .unwrap();
        // Unix FIFO MUST fail loudly non-blocking (never hang!)
        let fifo_path = root.path().join("evidence/trap.fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo_path)
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo failed");

        // Multi-hop chained dangling symlinks escaping project_root -> Escape (not Missing)
        symlink(
            "chained_hop2.json",
            root.path().join("evidence/chained_hop1.json"),
        )
        .unwrap();
        symlink(
            "../../../nonexistent_chained_escape.json",
            root.path().join("evidence/chained_hop2.json"),
        )
        .unwrap();
        // Dangling symlink targeting a missing file through an outside-escaping symlink dir -> Escape
        symlink(
            "symlink_dir/nonexistent_outside.json",
            root.path().join("evidence/dangling_via_dir.json"),
        )
        .unwrap();
        // Multi-hop chained dangling symlink staying inside project_root -> missing_artifact == true
        symlink(
            "in_root_hop2.json",
            root.path().join("evidence/in_root_hop1.json"),
        )
        .unwrap();
        symlink(
            "still_not_written.json",
            root.path().join("evidence/in_root_hop2.json"),
        )
        .unwrap();

        for art in [
            "evidence/symlink_escape.json",
            "evidence/symlink_dir/secret.json",
            "evidence/dangling_escape.json",
            "evidence/dangling_in_root.json",
            "evidence/trap.fifo",
            "evidence/chained_hop1.json",
            "evidence/dangling_via_dir.json",
            "evidence/in_root_hop1.json",
        ] {
            cases.push(ArtifactAssertion {
                artifact: art.to_owned(),
                format: ArtifactFormat::Json,
                claim: None,
                assertions: vec![],
                stage_order: vec![],
                stage_path: None,
                must_reach: None,
                must_not_fail_before: None,
            });
        }
    }

    let results = evaluate_assertions(&cases, root.path());
    assert!(results[0].passed);
    assert!(!results[1].passed && !results[1].missing_artifact);
    assert!(
        results[1].failures[0].contains("escape") || results[1].failures[0].contains("invalid")
    );
    assert!(!results[2].passed && !results[2].missing_artifact);
    assert!(!results[3].passed && results[3].missing_artifact);
    assert!(!results[4].passed && !results[4].missing_artifact);
    assert!(!results[5].passed && !results[5].missing_artifact);
    assert!(results[5].failures[0].contains("exceeds maximum size"));

    #[cfg(unix)]
    {
        assert!(!results[6].passed && !results[6].missing_artifact);
        assert!(results[6].failures[0].contains("escapes the project root"));
        assert!(!results[7].passed && !results[7].missing_artifact);
        assert!(results[7].failures[0].contains("escapes the project root"));
        assert!(!results[8].passed && !results[8].missing_artifact);
        assert!(results[8].failures[0].contains("escapes the project root"));
        assert!(!results[9].passed && results[9].missing_artifact);
        assert!(!results[10].passed && !results[10].missing_artifact);
        assert!(results[10].failures[0].contains("not a regular file"));
        assert!(!results[11].passed && !results[11].missing_artifact);
        assert!(results[11].failures[0].contains("escapes the project root"));
        assert!(!results[12].passed && !results[12].missing_artifact);
        assert!(results[12].failures[0].contains("escapes the project root"));
        assert!(!results[13].passed && results[13].missing_artifact);
    }
}

fn sample_contract() -> TaskEvidenceContract {
    TaskEvidenceContract {
        task_id: tid("T005"),
        title: "Run candidate benchmark verification".to_owned(),
        description: "Verify candidate benchmark artifact contract.".to_owned(),
        verification: VerificationContract {
            required_commands: vec!["cargo test -p anvil-core assertions".to_owned()],
            require_independent_verification: false,
            require_diff_proof: false,
            ..VerificationContract::default()
        },
        required_proofs: vec![ClaimBoundProofRequirement {
            spec: RequiredProofSpec {
                kind: ProofKind::Command,
                label: "`cargo test -p anvil-core assertions` exits 0".to_owned(),
                command: Some("cargo test -p anvil-core assertions".to_owned()),
                passing_exit_codes: vec![0],
            },
            claim: Some("candidate_benchmark_completed".to_owned()),
        }],
        required_evidence: vec![],
        claims: vec![TaskClaimSpec {
            id: "candidate_benchmark_completed".to_owned(),
            kind: TaskClaimKind::Measurement,
            subject: Some("candidate benchmark".to_owned()),
        }],
        artifact_assertions: vec![ArtifactAssertion {
            artifact: "evidence/bench.json".to_owned(),
            format: ArtifactFormat::Json,
            claim: Some("candidate_benchmark_completed".to_owned()),
            assertions: vec![pred(
                "status",
                PredicateOp::Equals,
                Some(AssertionValue::String("measured".to_owned())),
            )],
            stage_order: vec!["stt".to_owned(), "llm".to_owned()],
            stage_path: Some("errors[*].stage".to_owned()),
            must_reach: Some("llm".to_owned()),
            must_not_fail_before: None,
        }],
        strict_evidence: true,
    }
}

fn sample_submission(category: EvidenceCategory) -> EvidenceGateSubmission {
    EvidenceGateSubmission {
        evidence_id: "EV-001".to_owned(),
        claim_id: cid("500"),
        submitted_by: aid("rust-builder"),
        category,
        bundle: EvidenceBundle {
            command_proofs: vec![CommandProof {
                id: prfid("001"),
                command: "cargo test -p anvil-core assertions".to_owned(),
                exit_code: 0,
                stdout_sha256: hex64('a'),
                stderr_sha256: hex64('b'),
                duration_ms: 40,
                recorded_at: ts("2026-12-08T12:00:00Z"),
                working_dir_rel: None,
            }],
            diff_proofs: vec![],
            assertion_proofs: vec![],
        },
        verified_proof: None,
        commands_run: vec!["cargo test -p anvil-core assertions".to_owned()],
        files_changed: vec!["crates/anvil-core/src/assertions.rs".to_owned()],
        pr_url: Some("https://example.test/pr/1".to_owned()),
        output_excerpt: None,
        known_limitations: None,
    }
}

#[test]
fn gates_preview_and_enforcing_produce_identical_verdicts_across_claims_and_taxonomy() {
    let root = TempDir::new().unwrap();
    fs::create_dir_all(root.path().join("evidence")).unwrap();
    let contract = sample_contract();
    let sub = sample_submission(EvidenceCategory::Completion);

    // 1. Missing artifact -> BOTH preview and enforcing fail with Incomplete
    let prev_miss = preview_evidence_gate(&contract, Some(&sub), None, root.path()).unwrap();
    let enf_miss = enforce_evidence_gate(&contract, Some(&sub), None, root.path()).unwrap();
    assert_eq!(prev_miss.mode, GateMode::AdvisoryPreview);
    assert_eq!(enf_miss.mode, GateMode::EnforcingApply);
    assert!(!prev_miss.passed);
    assert_eq!(prev_miss.passed, enf_miss.passed);
    assert_eq!(prev_miss.claim_verdict, enf_miss.claim_verdict);
    assert_eq!(prev_miss.blocking_reasons, enf_miss.blocking_reasons);
    assert_eq!(
        prev_miss.claim_verdict.overall,
        ClaimVerdictStatus::Incomplete
    );

    // 2. Valid artifact + completion evidence -> BOTH pass!
    fs::write(
        root.path().join("evidence/bench.json"),
        r#"{"status":"measured","errors":[]}"#,
    )
    .unwrap();
    let prev_ok = preview_evidence_gate(&contract, Some(&sub), None, root.path()).unwrap();
    let enf_ok = enforce_evidence_gate(&contract, Some(&sub), None, root.path()).unwrap();
    assert!(prev_ok.passed);
    assert_eq!(prev_ok.passed, enf_ok.passed);
    assert_eq!(prev_ok.claim_verdict.overall, ClaimVerdictStatus::Passed);
    assert!(canonical_json_bytes(&prev_ok).is_ok());

    // 3. Diagnostic evidence NEVER satisfies completion claims (voice-incident rule)
    let diag_sub = sample_submission(EvidenceCategory::Diagnostic);
    let prev_diag = preview_evidence_gate(&contract, Some(&diag_sub), None, root.path()).unwrap();
    let enf_diag = enforce_evidence_gate(&contract, Some(&diag_sub), None, root.path()).unwrap();
    assert!(!prev_diag.passed);
    assert_eq!(prev_diag.passed, enf_diag.passed);
    assert_eq!(
        prev_diag.claim_verdict.overall,
        ClaimVerdictStatus::DiagnosticOnly
    );

    // 4. Contradicting artifact outranks Blocked category (Failed > Blocked)
    fs::write(
        root.path().join("evidence/bench.json"),
        r#"{"status":"failed","errors":[{"stage":"stt"}]}"#,
    )
    .unwrap();
    let blocked_sub = sample_submission(EvidenceCategory::Blocked);
    let prev_fail =
        preview_evidence_gate(&contract, Some(&blocked_sub), None, root.path()).unwrap();
    let enf_fail = enforce_evidence_gate(&contract, Some(&blocked_sub), None, root.path()).unwrap();
    assert!(!prev_fail.passed);
    assert_eq!(prev_fail.passed, enf_fail.passed);
    assert_eq!(prev_fail.claim_verdict.overall, ClaimVerdictStatus::Failed);

    // 5. Named claim with ZERO bound requirements fails closed (Incomplete)
    let mut unbacked = sample_contract();
    unbacked.claims.push(TaskClaimSpec {
        id: "unbacked_claim".to_owned(),
        kind: TaskClaimKind::Generic,
        subject: None,
    });
    fs::write(
        root.path().join("evidence/bench.json"),
        r#"{"status":"measured","errors":[]}"#,
    )
    .unwrap();
    let prev_unbacked = preview_evidence_gate(&unbacked, Some(&sub), None, root.path()).unwrap();
    assert!(!prev_unbacked.passed);
    assert!(
        prev_unbacked
            .claim_verdict
            .enforceable_unproven()
            .iter()
            .any(|c| c.claim == "unbacked_claim")
    );

    // 6. On-disk valid artifact with NO evidence submission fails closed
    let prev_none = preview_evidence_gate(&contract, None, None, root.path()).unwrap();
    assert!(!prev_none.passed);
    assert_eq!(
        prev_none.claim_verdict.overall,
        ClaimVerdictStatus::Incomplete
    );

    // 7. Advisory intent linter: word-boundary avoids "deliver" false-positive on "live"
    let no_warn = lint_intent("Deliver parser", "Delivery of parser module.", &[], &[]);
    assert!(no_warn.is_empty());
    let warn = lint_intent("Live security deploy", "Check live traffic.", &[], &[]);
    assert!(warn.len() >= 2);
}

#[test]
fn gates_anti_gaming_rejects_collect_only_and_double_submit_conflicts() {
    // Anti-gaming: collect-only pytest commands MUST be rejected
    for gaming_cmd in [
        "pytest --collect-only",
        "pytest --co",
        "pytest --co -q",
        "python -m pytest --collect-only tests/",
        "uv run pytest --co",
        "pytest '--co'",
        "pytest \"--collect-only\"",
        "PYTEST_ADDOPTS=--collect-only pytest",
        "PYTEST_ADDOPTS=\"--co -q\" pytest",
    ] {
        assert!(
            is_collect_only_test_command(gaming_cmd),
            "must detect collect-only in: {gaming_cmd}"
        );
        assert!(
            !is_valid_test_command(gaming_cmd),
            "must reject gaming command: {gaming_cmd}"
        );
    }

    // Legitimate --co* flags MUST NOT false-positive
    for legit_cmd in [
        "pytest -q",
        "pytest --color=yes",
        "pytest --config=pyproject.toml",
        "pytest --continue-on-collection-errors",
        "pytest --cov=src",
        "cargo test -p anvil-core gates",
    ] {
        assert!(
            !is_collect_only_test_command(legit_cmd),
            "must not false-positive on: {legit_cmd}"
        );
        assert!(
            is_valid_test_command(legit_cmd),
            "must accept legitimate test command: {legit_cmd}"
        );
    }

    // Typed CommandProof carrying `pytest --collect-only` MUST fail evidence_complete even if exit_code == 0!
    let mut contract = sample_contract();
    contract.verification.required_commands = vec!["pytest --collect-only".to_owned()];
    contract.required_proofs = vec![ClaimBoundProofRequirement {
        spec: RequiredProofSpec {
            kind: ProofKind::Command,
            label: "pytest runs".to_owned(),
            command: Some("pytest --collect-only".to_owned()),
            passing_exit_codes: vec![0],
        },
        claim: None,
    }];
    contract.required_evidence = vec!["pytest tests pass".to_owned()];
    let mut gaming_sub = sample_submission(EvidenceCategory::Completion);
    gaming_sub.bundle.command_proofs[0].command = "pytest --collect-only".to_owned();
    gaming_sub.commands_run = vec!["pytest --collect-only".to_owned()];

    let comp = evidence_complete(&contract, &gaming_sub);
    assert!(!comp.passed);
    assert!(!comp.rejected_gaming_commands.is_empty());

    // Double-submit conflict guard
    let prior = PriorEvidenceSubmission {
        claim_id: cid("500"),
        evidence_id: "EV-001".to_owned(),
        evidence_digest: hex64('a'),
    };
    assert_eq!(
        check_double_submit_conflict(None, &cid("500"), "EV-001", &hex64('a')).unwrap(),
        DoubleSubmitOutcome::Fresh
    );
    assert_eq!(
        check_double_submit_conflict(Some(&prior), &cid("500"), "EV-001", &hex64('a')).unwrap(),
        DoubleSubmitOutcome::IdempotentReplay
    );
    // Conflicting evidence_id on same claim MUST fail loudly
    assert!(matches!(
        check_double_submit_conflict(Some(&prior), &cid("500"), "EV-002", &hex64('a')),
        Err(GateError::ConflictingEvidenceSubmission { .. })
    ));
    // Same evidence_id with different digest MUST fail loudly
    assert!(matches!(
        check_double_submit_conflict(Some(&prior), &cid("500"), "EV-001", &hex64('b')),
        Err(GateError::ConflictingEvidenceSubmission { .. })
    ));

    // End-to-end double-submit conflict inside evaluate_evidence_gate (both preview and enforcing)
    let root = TempDir::new().unwrap();
    fs::create_dir_all(root.path().join("evidence")).unwrap();
    fs::write(
        root.path().join("evidence/bench.json"),
        r#"{"status":"measured","errors":[]}"#,
    )
    .unwrap();
    let e2e_contract = sample_contract();
    let e2e_sub = sample_submission(EvidenceCategory::Completion);
    let exact_digest = e2e_sub.bundle.digest().unwrap();
    let matching_prior = PriorEvidenceSubmission {
        claim_id: cid("500"),
        evidence_id: "EV-001".to_owned(),
        evidence_digest: exact_digest.clone(),
    };
    assert!(
        preview_evidence_gate(
            &e2e_contract,
            Some(&e2e_sub),
            Some(&matching_prior),
            root.path()
        )
        .unwrap()
        .passed
    );
    let conflicting_prior = PriorEvidenceSubmission {
        claim_id: cid("500"),
        evidence_id: "EV-OTHER".to_owned(),
        evidence_digest: exact_digest,
    };
    assert!(matches!(
        preview_evidence_gate(
            &e2e_contract,
            Some(&e2e_sub),
            Some(&conflicting_prior),
            root.path()
        ),
        Err(GateError::ConflictingEvidenceSubmission { .. })
    ));
    assert!(matches!(
        enforce_evidence_gate(
            &e2e_contract,
            Some(&e2e_sub),
            Some(&conflicting_prior),
            root.path()
        ),
        Err(GateError::ConflictingEvidenceSubmission { .. })
    ));

    // Contract flags: require_diff_proof, require_independent_verification (rejects self-verify),
    // failing AssertionProof rejected, and legacy "improve" != "PR" word-boundary check.
    let mut strict_contract = sample_contract();
    strict_contract.verification.require_diff_proof = true;
    strict_contract
        .verification
        .require_independent_verification = true;
    strict_contract
        .required_proofs
        .push(ClaimBoundProofRequirement {
            spec: RequiredProofSpec {
                kind: ProofKind::Assertion,
                label: "assertion passes".to_owned(),
                command: None,
                passing_exit_codes: vec![],
            },
            claim: None,
        });
    strict_contract.required_evidence =
        vec!["improve latency".to_owned(), "PR link attached".to_owned()];

    let mut strict_sub = sample_submission(EvidenceCategory::Completion);
    strict_sub.pr_url = None;
    strict_sub.output_excerpt = Some("we improve latency by 40%".to_owned());
    strict_sub.bundle.assertion_proofs.push(AssertionProof {
        id: prfid("A1"),
        criterion: "latency".to_owned(),
        passed: false,
        detail: "failed check".to_owned(),
        recorded_at: ts("2026-12-08T12:00:00Z"),
    });
    // Self-verified VerifiedProof MUST be rejected!
    strict_sub.verified_proof = Some(VerifiedProof {
        id: prfid("V1"),
        task_id: tid("T005"),
        claim_id: cid("500"),
        verifier_id: aid("rust-builder"),
        verified_at: ts("2026-12-08T12:05:00Z"),
        results: vec![VerifiedCommandResult {
            command: "cargo test -p anvil-core assertions".to_owned(),
            expected_exit_code: 0,
            actual_exit_code: 0,
            stdout_sha256: hex64('a'),
            stderr_sha256: hex64('b'),
            output_sha256: hex64('c'),
            duration_ms: 10,
            timed_out: false,
            truncated: false,
            passed: true,
        }],
        all_passed: true,
        algorithm: "ed25519".to_owned(),
        public_key: hex64('1'),
        signer_id: "0123456789abcdef".to_owned(),
        signature: format!("{}{}", hex64('2'), hex64('3')),
    });

    let comp_fail = evidence_complete(&strict_contract, &strict_sub);
    assert!(!comp_fail.passed);
    assert!(
        comp_fail
            .legacy_missing
            .contains(&"PR link attached".to_owned())
    );
    assert!(
        !comp_fail
            .legacy_missing
            .contains(&"improve latency".to_owned())
    );
    assert!(
        comp_fail
            .proof_missing
            .iter()
            .any(|m| m.contains("diff proof"))
    );
    assert!(
        comp_fail
            .proof_missing
            .iter()
            .any(|m| m.contains("VerifiedProof"))
    );
    assert!(
        comp_fail
            .proof_missing
            .contains(&"assertion passes".to_owned())
    );

    // Satisfy all three properly -> passes cleanly!
    strict_sub.pr_url = Some("https://example.test/pr/5".to_owned());
    strict_sub.bundle.diff_proofs.push(DiffProof {
        id: prfid("D1"),
        base_commit: None,
        head_commit: None,
        files_changed: vec!["crates/anvil-core/src/gates.rs".to_owned()],
        diff_sha256: hex64('d'),
        recorded_at: ts("2026-12-08T12:00:00Z"),
    });
    strict_sub.bundle.assertion_proofs[0].passed = true;
    strict_sub.verified_proof.as_mut().unwrap().verifier_id = aid("verifier");
    let comp_ok = evidence_complete(&strict_contract, &strict_sub);
    assert!(
        comp_ok.passed,
        "expected pass, got missing: {:?}",
        comp_ok.missing
    );
}

fn make_receipt(
    id: &str,
    reviewer: &str,
    angle: &str,
    decision: AcceptanceDecision,
) -> ReviewerReceipt {
    ReviewerReceipt {
        receipt: ReviewerReceiptRef {
            receipt_id: prfid(id),
            task_id: tid("T005"),
            claim_id: cid("500"),
            evidence_digest: hex64('e'),
            reviewer_id: aid(reviewer),
            angle: angle.to_owned(),
            decision,
            reviewed_at: ts("2026-12-08T12:30:00Z"),
        },
        notes: Some("independent review passed".to_owned()),
    }
}

#[test]
fn gates_delegated_review_receipts_enforce_n_ge_3_distinct_angles_and_no_self_review() {
    let policy_enabled = DelegatedApprovalPolicy::enabled_with_min_reviews(3).unwrap();
    let valid_input = DelegatedReviewGateInput {
        policy_id: "campaign-wave-1".to_owned(),
        task_id: tid("T005"),
        claim_id: cid("500"),
        author: aid("rust-builder"),
        evidence_digest: hex64('e'),
        required_angles: vec![
            "verification".to_owned(),
            "security".to_owned(),
            "architecture".to_owned(),
        ],
        receipts: vec![
            make_receipt(
                "R1",
                "verifier",
                "verification",
                AcceptanceDecision::Approved,
            ),
            make_receipt(
                "R2",
                "rev-security",
                "security",
                AcceptanceDecision::Approved,
            ),
            make_receipt(
                "R3",
                "rev-design",
                "architecture",
                AcceptanceDecision::Approved,
            ),
        ],
    };

    // 1. Disabled policy fails closed
    let disabled_rep =
        evaluate_delegated_review_receipts(&DelegatedApprovalPolicy::disabled(), &valid_input);
    assert!(!disabled_rep.passed);
    assert!(
        disabled_rep
            .violations
            .iter()
            .any(|v| v.code == ReceiptViolationCode::PolicyDisabled)
    );

    // 2. 3 distinct independent reviewers + 3 distinct angles passes cleanly
    let ok_rep = evaluate_delegated_review_receipts(&policy_enabled, &valid_input);
    assert!(ok_rep.passed, "expected pass, got {:?}", ok_rep.violations);
    assert_eq!(ok_rep.valid_approvals, 3);
    assert_eq!(ok_rep.required_min_reviews, 3);
    assert!(canonical_json_bytes(&ok_rep).is_ok());

    // 3. Hard N >= 3 floor holds even if policy struct is hand-constructed with min_independent_reviews = 1
    let mut only_two = valid_input.clone();
    only_two.required_angles.clear();
    only_two.receipts.pop();
    let weak_policy = DelegatedApprovalPolicy {
        enabled: true,
        min_independent_reviews: 1,
    };
    let weak_rep = evaluate_delegated_review_receipts(&weak_policy, &only_two);
    assert!(!weak_rep.passed);
    assert_eq!(weak_rep.required_min_reviews, 3);
    assert!(
        weak_rep
            .violations
            .iter()
            .any(|v| v.code == ReceiptViolationCode::InsufficientIndependentReceipts)
    );

    // 4. Author self-review rejected
    let mut self_rev = valid_input.clone();
    self_rev.receipts[0].receipt.reviewer_id = aid("rust-builder");
    let sr_rep = evaluate_delegated_review_receipts(&policy_enabled, &self_rev);
    assert!(!sr_rep.passed);
    assert!(
        sr_rep
            .violations
            .iter()
            .any(|v| v.code == ReceiptViolationCode::SelfReviewForbidden)
    );

    // 5. Duplicate normalized angle rejected
    let mut dup_angle = valid_input.clone();
    dup_angle.receipts[2].receipt.angle = " SECURITY ".to_owned();
    let da_rep = evaluate_delegated_review_receipts(&policy_enabled, &dup_angle);
    assert!(!da_rep.passed);
    assert!(
        da_rep
            .violations
            .iter()
            .any(|v| v.code == ReceiptViolationCode::DuplicateAngle)
    );

    // 6. Duplicate reviewer rejected
    let mut dup_rev = valid_input.clone();
    dup_rev.receipts[2].receipt.reviewer_id = aid("verifier");
    let dr_rep = evaluate_delegated_review_receipts(&policy_enabled, &dup_rev);
    assert!(!dr_rep.passed);
    assert!(
        dr_rep
            .violations
            .iter()
            .any(|v| v.code == ReceiptViolationCode::DuplicateReviewer)
    );

    // 7. Target digest mismatch & blocking rejection verdict rejected
    let mut wrong_digest = valid_input.clone();
    wrong_digest.receipts[1].receipt.evidence_digest = hex64('f');
    let wd_rep = evaluate_delegated_review_receipts(&policy_enabled, &wrong_digest);
    assert!(!wd_rep.passed);
    assert!(
        wd_rep
            .violations
            .iter()
            .any(|v| v.code == ReceiptViolationCode::TargetDigestMismatch)
    );

    let mut blocking = valid_input;
    blocking.receipts[2].receipt.decision = AcceptanceDecision::Rejected;
    let blk_rep = evaluate_delegated_review_receipts(&policy_enabled, &blocking);
    assert!(!blk_rep.passed);
    assert!(
        blk_rep
            .violations
            .iter()
            .any(|v| v.code == ReceiptViolationCode::BlockingVerdict)
    );
}

proptest! {
    #[test]
    fn assertions_proptest_exact_decimal_ordering_consistent_with_scaled_integers(
        a in -10_000i64..10_000,
        b in -10_000i64..10_000,
    ) {
        let doc = json_value_to_assertion_value(&serde_json::json!({
            "x": (a as f64) / 100.0
        }));
        let rhs_str = format!("{}{}.{:02}", if b < 0 { "-" } else { "" }, b.abs() / 100, b.abs() % 100);
        let assertion = ArtifactAssertion {
            artifact: "p.json".to_owned(),
            format: ArtifactFormat::Json,
            claim: None,
            assertions: vec![
                pred("x", PredicateOp::Lt, Some(AssertionValue::Decimal(rhs_str.clone()))),
            ],
            stage_order: vec![],
            stage_path: None,
            must_reach: None,
            must_not_fail_before: None,
        };
        let res = evaluate_assertion_value(&assertion, &doc);
        prop_assert_eq!(res.passed, a < b);
    }

    #[test]
    fn gates_proptest_preview_and_enforcing_always_agree(
        category_idx in 0u8..5,
        artifact_ok in any::<bool>(),
    ) {
        let root = TempDir::new().unwrap();
        fs::create_dir_all(root.path().join("evidence")).unwrap();
        let status = if artifact_ok { "measured" } else { "failed" };
        fs::write(
            root.path().join("evidence/bench.json"),
            format!(r#"{{"status":"{status}","errors":[]}}"#),
        )
        .unwrap();
        let category = match category_idx {
            0 => EvidenceCategory::Completion,
            1 => EvidenceCategory::Diagnostic,
            2 => EvidenceCategory::Blocked,
            3 => EvidenceCategory::Advisory,
            _ => EvidenceCategory::PromotionQuality,
        };
        let contract = sample_contract();
        let sub = sample_submission(category);
        let preview = preview_evidence_gate(&contract, Some(&sub), None, root.path()).unwrap();
        let enforcing = enforce_evidence_gate(&contract, Some(&sub), None, root.path()).unwrap();
        prop_assert_eq!(preview.passed, enforcing.passed);
        prop_assert_eq!(preview.claim_verdict, enforcing.claim_verdict);
        prop_assert_eq!(preview.blocking_reasons, enforcing.blocking_reasons);
    }
}
