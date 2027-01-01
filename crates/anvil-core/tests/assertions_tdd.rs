#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;

use anvil_core::{
    ActorId, ArtifactAssertion, ArtifactFormat, AssertionProof, AssertionValue,
    ClaimBoundProofRequirement, ClaimId, ClaimVerdictStatus, CommandProof, DiffProof,
    DoubleSubmitOutcome, EvidenceBundle, EvidenceCategory, EvidenceGateSubmission, GateError,
    GateMode, MAX_ARTIFACT_FILE_BYTES, Predicate, PredicateOp, PriorEvidenceSubmission, ProofId,
    ProofKind, RequiredProofSpec, TaskClaimKind, TaskClaimSpec, TaskEvidenceContract, TaskId,
    Timestamp, VerificationContract, VerifiedCommandResult, VerifiedProof, canonical_json_bytes,
    check_double_submit_conflict, enforce_evidence_gate, evaluate_assertion_value,
    evaluate_assertions, evidence_complete, is_collect_only_test_command, is_valid_test_command,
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

fn json_artifact(path: &str, assertions: Vec<Predicate>) -> ArtifactAssertion {
    ArtifactAssertion {
        artifact: path.to_owned(),
        format: ArtifactFormat::Json,
        claim: None,
        assertions,
        stage_order: vec![],
        stage_path: None,
        must_reach: None,
        must_not_fail_before: None,
    }
}

fn text(value: &str) -> AssertionValue {
    AssertionValue::String(value.to_owned())
}

fn decimal(value: &str) -> AssertionValue {
    AssertionValue::Decimal(value.to_owned())
}

fn pred(path: &str, op: PredicateOp, value: impl Into<Option<AssertionValue>>) -> Predicate {
    Predicate {
        path: path.to_owned(),
        op,
        value: value.into(),
    }
}

#[test]
fn decimal_comparison_rejects_exponents_outside_the_supported_range() {
    let doc = json_value_to_assertion_value(&serde_json::json!({"score": 1}));
    for (exponent, operator, valid) in [
        (-10_000, PredicateOp::Gt, true),
        (10_000, PredicateOp::Lt, true),
        (-10_001, PredicateOp::Gt, false),
        (10_001, PredicateOp::Lt, false),
        (i64::MIN, PredicateOp::Gt, false),
    ] {
        let predicate = pred("score", operator, decimal(&format!("1e{exponent}")));
        let assertion = json_artifact("report.json", vec![predicate]);
        assert_eq!(
            evaluate_assertion_value(&assertion, &doc).passed,
            valid,
            "{exponent}"
        );
    }
}

#[test]
fn assertions_all_12_operators_wildcards_vacuous_truth_and_exact_decimals() {
    use AssertionValue::Int;
    use PredicateOp::{
        Contains, Equals, Exists, Gt, Gte, LenEq, LenGte, Lt, Lte, NotContains, NotEquals, NotNull,
    };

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
    let mut passing = json_artifact(
        "report.json",
        vec![
            pred("nullable", Exists, None),
            pred("empty_items", Exists, None),
            pred("stage_timings_ms.llm_ms", NotNull, None),
            pred(
                "candidate_identity.candidate_id",
                Equals,
                text("gemma4-12b-it"),
            ),
            pred("stage_timings_ms.stt_ms", Equals, decimal("42.0")),
            pred("scientific", Equals, decimal("0.001")),
            pred("neg_zero", Equals, Int(0)),
            pred("status", NotEquals, text("failed")),
            pred("missing_field", NotEquals, text("failed")),
            pred("tags", Contains, text("verified")),
            pred("summary", Contains, text("passed")),
            pred("errors[*].stage", NotContains, text("stt")),
            pred("nonexistent[*].stage", NotContains, text("stt")),
            pred("score", Gt, decimal("0.9")),
            pred("stage_timings_ms.stt_ms", Gte, Int(42)),
            pred("stage_timings_ms.llm_ms", Lt, decimal("12.51")),
            pred("stage_timings_ms.llm_ms", Lte, decimal("12.50")),
            pred("tags", LenEq, Int(2)),
            pred("empty_items[*]", LenEq, Int(0)),
            pred("tags", LenGte, Int(1)),
        ],
    );
    passing.claim = Some("bench".to_owned());

    let res = evaluate_assertion_value(&passing, &doc);
    assert!(
        res.passed,
        "expected pass, got failures: {:?}",
        res.failures
    );
    assert!(canonical_json_bytes(&res).is_ok());

    // Failing checks: bool is NOT numeric/equal to 1, missing path fails non-vacuous ops,
    // empty wildcard fails not_null/equals, and numeric comparisons reject wrong values
    let failing = json_artifact(
        "report.json",
        vec![
            pred("missing", Exists, None),
            pred("nullable", NotNull, None),
            pred("empty_items[*]", Exists, None),
            pred("empty_items[*].id", Exists, None),
            pred("empty_items[*]", NotNull, None),
            pred("flag", Equals, Int(1)),
            pred("flag", Gt, Int(0)),
            pred("errors[*].stage", NotContains, text("tts")),
            pred("score", Gt, decimal("0.95")),
            pred("tags", LenEq, Int(5)),
        ],
    );
    let fail_res = evaluate_assertion_value(&failing, &doc);
    assert!(!fail_res.passed);
    assert_eq!(fail_res.failures.len(), 10);
    assert!(canonical_json_bytes(&fail_res).is_ok());

    // Malformed path syntax MUST NEVER pass vacuously under NotContains / NotEquals!
    let malformed_paths = json_artifact(
        "report.json",
        vec![
            pred("", NotContains, text("x")),
            pred("a..b", NotEquals, text("x")),
            pred("errors[*].nested[*]", NotContains, text("x")),
            pred("errors[0].stage", NotEquals, text("x")),
        ],
    );
    let bad_path_res = evaluate_assertion_value(&malformed_paths, &doc);
    assert!(!bad_path_res.passed);
    assert_eq!(bad_path_res.failures.len(), 4);

    // Malformed NotContains/NotEquals with value: None MUST fail closed even on NotFound path
    let missing_val_vacuous = json_artifact(
        "report.json",
        vec![
            pred("nonexistent_field", NotContains, None),
            pred("nonexistent_field", NotEquals, None),
        ],
    );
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
    let hetero_must_fail = json_artifact(
        "hetero.json",
        vec![
            pred("errors[*].stage", NotContains, text("stt")),
            pred("errors[*].stage", NotEquals, text("stt")),
            pred("errors[*].stage", Exists, None),
            pred("errors[*].stage", NotNull, None),
            pred("errors[*].stage", Equals, text("stt")),
            pred("errors[*].score", Gt, Int(1)),
            pred("errors[*].score", Gte, Int(1)),
            pred("errors[*].score", Lt, Int(100)),
            pred("errors[*].score", Lte, Int(100)),
        ],
    );
    let hf_res = evaluate_assertion_value(&hetero_must_fail, &hetero_doc);
    assert!(!hf_res.passed);
    assert_eq!(hf_res.failures.len(), 9, "failures: {:?}", hf_res.failures);

    let hetero_must_pass = json_artifact(
        "hetero.json",
        vec![
            pred("errors[*].stage", Contains, text("stt")),
            pred("errors[*].stage", NotContains, text("tts")),
            pred("errors[*].stage", NotEquals, text("tts")),
        ],
    );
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

    let mut must_reach = base_assertion.clone();
    must_reach.must_not_fail_before = None;
    must_reach.must_reach = Some("llm".to_owned());

    // Failure at the target meets the "not before" rule but prevents completion.
    // An earlier entry without a stage must never hide a subsequent failure.
    for (rule, stage, expected_failure) in [
        (&base_assertion, "stt", Some("before")),
        (&base_assertion, "llm", None),
        (&must_reach, "stt", Some("never completed")),
        (&must_reach, "llm", Some("never completed")),
        (&must_reach, "tts", None),
        (&base_assertion, "llm_typo", Some("unknown stage")),
    ] {
        for errors in [
            serde_json::json!([{ "stage": stage }]),
            serde_json::json!([{ "message": "note" }, { "stage": stage }]),
        ] {
            let doc = json_value_to_assertion_value(&serde_json::json!({ "errors": errors }));
            let result = evaluate_assertion_value(rule, &doc);
            assert_eq!(
                result.passed,
                expected_failure.is_none(),
                "{stage}: {result:?}"
            );
            if let Some(message) = expected_failure {
                assert!(
                    result.failures.iter().any(|f| f.contains(message)),
                    "{stage}: {result:?}"
                );
            }
        }
    }

    let doc = json_value_to_assertion_value(&serde_json::json!({ "errors": [] }));
    for mut rule in [base_assertion, must_reach] {
        let target = rule
            .must_reach
            .as_mut()
            .or(rule.must_not_fail_before.as_mut())
            .unwrap();
        *target = "nonexistent_stage".to_owned();
        let result = evaluate_assertion_value(&rule, &doc);
        assert!(!result.passed);
        assert!(
            result
                .failures
                .iter()
                .any(|f| f.contains("not in stage_order"))
        );
    }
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

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let evidence = root.path().join("evidence");
        symlink(&secret, evidence.join("symlink_escape.json")).unwrap();
        symlink(outside.path(), evidence.join("symlink_dir")).unwrap();
        for (link, target) in [
            (
                "dangling_escape.json",
                "../../../nonexistent_outside_escape.json",
            ),
            ("dangling_in_root.json", "not_written_yet.json"),
            ("chained_hop1.json", "chained_hop2.json"),
            (
                "chained_hop2.json",
                "../../../nonexistent_chained_escape.json",
            ),
            (
                "dangling_via_dir.json",
                "symlink_dir/nonexistent_outside.json",
            ),
            ("in_root_hop1.json", "in_root_hop2.json"),
            ("in_root_hop2.json", "still_not_written.json"),
            ("inside.json", "ok.json"),
        ] {
            symlink(target, evidence.join(link)).unwrap();
        }
        let status = std::process::Command::new("mkfifo")
            .arg(evidence.join("trap.fifo"))
            .status()
            .unwrap();
        assert!(status.success(), "mkfifo failed");
    }

    #[derive(Clone, Copy, Debug)]
    enum Expected {
        Pass,
        Missing,
        Refused(&'static str),
    }
    use Expected::{Missing, Pass, Refused};
    let absolute_path = secret.to_string_lossy();
    let escape = Refused("escapes the project root");
    let cases = [
        ("evidence/ok.json", Pass),
        ("../outside.json", escape),
        (absolute_path.as_ref(), escape),
        ("evidence/missing.json", Missing),
        ("evidence/bad.json", Refused("not valid JSON")),
        ("evidence/huge.json", Refused("exceeds maximum size")),
        #[cfg(unix)]
        ("evidence/symlink_escape.json", escape),
        #[cfg(unix)]
        ("evidence/symlink_dir/secret.json", escape),
        #[cfg(unix)]
        ("evidence/dangling_escape.json", escape),
        #[cfg(unix)]
        ("evidence/dangling_in_root.json", Missing),
        #[cfg(unix)]
        ("evidence/trap.fifo", Refused("not a regular file")),
        #[cfg(unix)]
        ("evidence/chained_hop1.json", escape),
        #[cfg(unix)]
        ("evidence/dangling_via_dir.json", escape),
        #[cfg(unix)]
        ("evidence/in_root_hop1.json", Missing),
        #[cfg(unix)]
        ("evidence/inside.json", Pass),
    ];
    let assertions = cases.map(|(path, expected)| {
        let checks = if matches!(expected, Pass) {
            vec![pred("ok", PredicateOp::Equals, AssertionValue::Bool(true))]
        } else {
            vec![]
        };
        json_artifact(path, checks)
    });
    let results = evaluate_assertions(&assertions, root.path());
    assert_eq!(results.len(), cases.len());
    for ((path, expected), result) in cases.into_iter().zip(results) {
        assert_eq!(result.artifact, path);
        assert_eq!(
            result.passed,
            matches!(expected, Pass),
            "{path}: {result:?}"
        );
        assert_eq!(
            result.missing_artifact,
            matches!(expected, Missing),
            "{path}: {result:?}"
        );
        if let Refused(reason) = expected {
            assert!(result.failures[0].contains(reason), "{path}: {result:?}");
        }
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
            assertions: vec![pred("status", PredicateOp::Equals, text("measured"))],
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

    let artifact = root.path().join("evidence/bench.json");
    let check_verdict = |submission: &EvidenceGateSubmission, expected| {
        let preview =
            preview_evidence_gate(&contract, Some(submission), None, root.path()).unwrap();
        let enforced =
            enforce_evidence_gate(&contract, Some(submission), None, root.path()).unwrap();
        assert_eq!(preview.mode, GateMode::AdvisoryPreview);
        assert_eq!(enforced.mode, GateMode::EnforcingApply);
        assert_eq!(preview.passed, expected == ClaimVerdictStatus::Passed);
        assert_eq!(preview.passed, enforced.passed);
        assert_eq!(preview.claim_verdict, enforced.claim_verdict);
        assert_eq!(preview.blocking_reasons, enforced.blocking_reasons);
        assert_eq!(preview.claim_verdict.overall, expected);
        assert!(canonical_json_bytes(&preview).is_ok());
    };
    check_verdict(&sub, ClaimVerdictStatus::Incomplete);
    let measured = r#"{"status":"measured","errors":[]}"#;
    fs::write(&artifact, measured).unwrap();
    check_verdict(&sub, ClaimVerdictStatus::Passed);
    check_verdict(
        &sample_submission(EvidenceCategory::Diagnostic),
        ClaimVerdictStatus::DiagnosticOnly,
    );

    // A contradictory artifact outranks the blocked category.
    fs::write(
        &artifact,
        r#"{"status":"failed","errors":[{"stage":"stt"}]}"#,
    )
    .unwrap();
    check_verdict(
        &sample_submission(EvidenceCategory::Blocked),
        ClaimVerdictStatus::Failed,
    );

    // Named claim with ZERO bound requirements fails closed (Incomplete)
    let mut unbacked = sample_contract();
    unbacked.claims.push(TaskClaimSpec {
        id: "unbacked_claim".to_owned(),
        kind: TaskClaimKind::Generic,
        subject: None,
    });
    fs::write(&artifact, measured).unwrap();
    let prev_unbacked = preview_evidence_gate(&unbacked, Some(&sub), None, root.path()).unwrap();
    assert!(!prev_unbacked.passed);
    assert!(
        prev_unbacked
            .claim_verdict
            .enforceable_unproven()
            .iter()
            .any(|c| c.claim == "unbacked_claim")
    );

    // On-disk valid artifact with NO evidence submission fails closed
    let prev_none = preview_evidence_gate(&contract, None, None, root.path()).unwrap();
    assert!(!prev_none.passed);
    assert_eq!(
        prev_none.claim_verdict.overall,
        ClaimVerdictStatus::Incomplete
    );

    // Advisory intent linter: word-boundary avoids "deliver" false-positive on "live"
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
        let assertion = json_artifact("p.json", vec![pred("x", PredicateOp::Lt, decimal(&rhs_str))]);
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
