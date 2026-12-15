#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use anvil_core::{
    ArtifactFormat, AssertionValue, MAX_ASSUMPTIONS, MAX_TITLE_BYTES, PrdDecisionError,
    PrdDecisionKind, PrdErrorCode, PredicateOp, ReadinessSeverity, TaskClaimKind, TaskId,
    TaskPriority, TaskType, apply_prd_decision_resolution, assess_behavioral_readiness,
    canonical_json_bytes, compute_material_sha256, extract_prd_decisions, parse_prd,
};
use proptest::prelude::*;

fn valid_prd_template(title: &str) -> String {
    format!(
        r#"<!-- Top-level comment ignored by parser -->
> # Fake Quoted Heading Should Be Ignored

```markdown
# Fake Fenced H1 Should Be Ignored
## Fake Section
```

# Project: {title}

## Summary

An operator CLI that validates project specifications and reports deterministic diagnostics to engineering teams.
**Release:** v2.0.0 (tag: v2.0)

## Goals

- Allow operators to validate PRD documents offline and return exit code 0 on valid specs.
- Reject malformed requirement IDs and report bounded diagnostics with exact line numbers.

## Non-Goals

- Network-dependent LLM generation during offline parsing.

## Requirements

- R001: The operator can parse a CommonMark PRD offline and receive deterministic requirement records.
- R002: Invalid or suffixed requirement IDs are rejected with an error before mutating state.
- R003: Title-only H1 edits preserve the canonical material digest for approved PRDs.
- R004: Task evidence contracts validate claims and bounded YAML artifact assertions.

## Acceptance Criteria

- Running offline parsing on a valid PRD returns parsed sections and exits 0.
- Running offline parsing on a missing required section fails with an error naming the section.

## Risks

- Malformed YAML assertion blocks could cause excessive nesting without strict parser budgets.

## Open Questions

- Should future versions support custom section extensions?

## Decisions

- D001: Use pure-Rust CommonMark and bounded YAML 1.2 parsing offline.

## Assumptions

### A001: All PRD inputs are UTF-8 CommonMark files within the 4 MiB ceiling.

**Rationale:** Bounding input size keeps parsing linear-time and safe for untrusted local files.

**Requirements:** R001, R002

### A002: Offline mode remains the default execution path.

**Rationale:** Zero network calls guarantee reproducible verification across machines.

## Features

### F001: Deterministic CommonMark Parsing

Parses headings, requirements, and typed assumptions deterministically.

**Requirements:** R001, R002, R003

### F002: Declarative Task Evidence Contracts

Validates structured task claims and YAML artifact assertions.

**Requirements:** R004

## Tasks

### T001: Implement core CommonMark section parser

**Feature:** F001
**Priority:** critical
**Type:** feature
**Likely files:** ./crates/anvil-core//src/prd_parser.rs, crates/anvil-core/tests/prd_parser_tdd.rs, crates/anvil-cli/src/commands/, benchmarks/

Parse required and optional sections with strict ID validation.

**Acceptance criteria:**

- Valid template PRDs parse with all sections populated.
- Missing required sections fail with typed diagnostics and error codes.

**Verification:**

- `cargo test -p anvil-core prd_parser`
- `cargo clippy -p anvil-core --all-targets -- -D warnings`

### T001.1: Validate evidence claims and YAML assertions

**Feature:** F002
**Priority:** high
**Type:** feature
**Likely files:** crates/anvil-core/src/prd_parser.rs
**Dependencies:** T001
**Claims:** candidate_benchmark_completed (measurement: gemma4-12b-it), integrity_ok (data_integrity), behavior_ok (behavioral_validation), review_ok (review_verdict), bare_default

Validate bounded YAML artifact assertions without aliases or deep nesting.

**Artifact assertions:**

```yaml
- artifact: ./.anvil/evidence/voice-gemma4-12b.json
  claim: candidate_benchmark_completed
  assertions:
    - path: candidate_identity.candidate_id
      op: equals
      value: gemma4-12b-it
    - path: status
      op: not_equals
      value: failed
    - path: stage_timings_ms.llm_ms
      op: not_null
    - path: stage_timings_ms.stt_ms
      op: exists
    - path: errors[*].stage
      op: not_contains
      value: stt
    - path: tags
      op: contains
      value: verified
    - path: latency_ms
      op: lte
      value: 12.5
    - path: score
      op: gt
      value: 0.95
    - path: retries
      op: gte
      value: 0
    - path: errors_count
      op: lt
      value: 1
    - path: stages
      op: len_eq
      value: 3
    - path: samples
      op: len_gte
      value: 1
  stage_order: [stt, llm, tts]
  stage_path: errors[*].stage
  must_reach: tts
  must_not_fail_before: llm
```

**Acceptance criteria:**

- Malformed YAML fences or aliases fail with a typed error.
- Valid artifact assertions normalize relative paths deterministically.

**Verification:**

- `cargo test -p anvil-core prd_parser`
"#
    )
}

#[test]
fn prd_parser_parses_full_valid_template_with_assumptions_claims_and_yaml_assertions() {
    let md = valid_prd_template("Anvil State RS 🚀");
    let parsed = parse_prd(&md).unwrap();

    assert_eq!(parsed.title, "Anvil State RS 🚀");
    assert!(parsed.summary.contains("operator CLI"));
    assert!(!parsed.summary.contains("**Release:**"));
    let release = parsed.release.as_ref().unwrap();
    assert_eq!(release.version, "v2.0.0");
    assert_eq!(release.tag.as_deref(), Some("v2.0"));

    assert_eq!(parsed.goals.len(), 2);
    assert_eq!(parsed.non_goals.len(), 1);
    assert_eq!(parsed.requirements.len(), 4);
    assert_eq!(parsed.requirements[0].id, "R001");
    assert_eq!(parsed.requirements[3].id, "R004");
    assert_eq!(parsed.acceptance_criteria.len(), 2);
    assert_eq!(parsed.risks.len(), 1);
    assert_eq!(parsed.open_questions.len(), 1);
    assert_eq!(parsed.decisions.len(), 1);

    assert_eq!(parsed.assumptions.len(), 2);
    assert_eq!(parsed.assumptions[0].id, "A001");
    assert_eq!(parsed.assumptions[0].requirements, vec!["R001", "R002"]);
    assert_eq!(parsed.assumptions[1].id, "A002");
    assert!(parsed.assumptions[1].requirements.is_empty());

    assert_eq!(parsed.features.len(), 2);
    assert_eq!(parsed.features[0].id, "F001");
    assert_eq!(
        parsed.features[0].requirements,
        vec!["R001", "R002", "R003"]
    );

    assert_eq!(parsed.tasks.len(), 2);
    let t1 = &parsed.tasks[0];
    assert_eq!(t1.id, TaskId::new("T001").unwrap());
    assert_eq!(t1.feature_id, "F001");
    assert_eq!(t1.priority, TaskPriority::Critical);
    assert_eq!(t1.task_type, TaskType::Feature);
    assert_eq!(
        t1.likely_files,
        vec![
            "crates/anvil-core/src/prd_parser.rs",
            "crates/anvil-core/tests/prd_parser_tdd.rs",
            "crates/anvil-cli/src/commands",
            "benchmarks",
        ]
    );
    assert_eq!(t1.verification_commands.len(), 2);
    assert_eq!(
        t1.verification_commands[0],
        "cargo test -p anvil-core prd_parser"
    );

    let t1_1 = &parsed.tasks[1];
    assert_eq!(t1_1.id, TaskId::new("T001.1").unwrap());
    assert_eq!(t1_1.dependencies, vec![TaskId::new("T001").unwrap()]);
    assert_eq!(t1_1.claims.len(), 5);
    assert_eq!(t1_1.claims[0].id, "candidate_benchmark_completed");
    assert_eq!(t1_1.claims[0].kind, TaskClaimKind::Measurement);
    assert_eq!(t1_1.claims[0].subject.as_deref(), Some("gemma4-12b-it"));
    assert_eq!(t1_1.claims[1].kind, TaskClaimKind::DataIntegrity);
    assert_eq!(t1_1.claims[2].kind, TaskClaimKind::BehavioralValidation);
    assert_eq!(t1_1.claims[3].kind, TaskClaimKind::ReviewVerdict);
    assert_eq!(t1_1.claims[4].id, "bare_default");
    assert_eq!(t1_1.claims[4].kind, TaskClaimKind::Generic);
    assert_eq!(t1_1.claims[4].subject, None);

    assert_eq!(t1_1.artifact_assertions.len(), 1);
    let aa = &t1_1.artifact_assertions[0];
    assert_eq!(aa.artifact, ".anvil/evidence/voice-gemma4-12b.json");
    assert_eq!(aa.format, ArtifactFormat::Json);
    assert_eq!(aa.claim.as_deref(), Some("candidate_benchmark_completed"));
    assert_eq!(aa.assertions.len(), 12);
    assert_eq!(aa.assertions[0].op, PredicateOp::Equals);
    assert_eq!(
        aa.assertions[0].value,
        Some(AssertionValue::String("gemma4-12b-it".to_owned()))
    );
    assert_eq!(aa.assertions[3].op, PredicateOp::Exists);
    assert_eq!(aa.assertions[3].value, None);
    assert_eq!(aa.assertions[6].op, PredicateOp::Lte);
    assert_eq!(
        aa.assertions[6].value,
        Some(AssertionValue::Decimal("12.5".to_owned()))
    );
    assert_eq!(aa.assertions[7].op, PredicateOp::Gt);
    assert_eq!(
        aa.assertions[7].value,
        Some(AssertionValue::Decimal("0.95".to_owned()))
    );
    assert_eq!(aa.assertions[10].op, PredicateOp::LenEq);
    assert_eq!(aa.assertions[10].value, Some(AssertionValue::Int(3)));
    assert_eq!(aa.assertions[11].op, PredicateOp::LenGte);
    assert_eq!(aa.stage_order, vec!["stt", "llm", "tts"]);
    assert_eq!(aa.stage_path.as_deref(), Some("errors[*].stage"));
    assert_eq!(aa.must_reach.as_deref(), Some("tts"));
    assert_eq!(aa.must_not_fail_before.as_deref(), Some("llm"));

    // ParsedPrd MUST remain strictly float-free and canonical-JSON serializable (R003)
    let canonical_bytes = canonical_json_bytes(&parsed)
        .expect("ParsedPrd with decimal predicates must be float-free");
    assert!(!canonical_bytes.is_empty());
}

#[test]
fn prd_parser_rejects_missing_required_sections_and_unsafe_titles() {
    // Missing H1
    let no_h1 = "## Summary\nHello.\n\n## Goals\n- Do X.\n\n## Requirements\n- R001: X.\n";
    let err = parse_prd(no_h1).unwrap_err();
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == PrdErrorCode::MissingRequiredSection)
    );

    // Missing Summary / Goals / Requirements
    for missing in ["## Summary", "## Goals", "## Requirements"] {
        let mut md = valid_prd_template("Test");
        md = md.replace(missing, "## UnrelatedHeading");
        let err = parse_prd(&md).unwrap_err();
        assert!(
            err.diagnostics
                .iter()
                .any(|d| d.code == PrdErrorCode::MissingRequiredSection),
            "removing {missing} must yield MissingRequiredSection, got {err:?}"
        );
    }

    // Oversized title (> 512 bytes) fails without echoing raw title bytes
    let big_title = "SECRET_TITLE_MARKER_".to_owned() + &"a".repeat(MAX_TITLE_BYTES);
    let err = parse_prd(&valid_prd_template(&big_title)).unwrap_err();
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == PrdErrorCode::InvalidHeading)
    );
    assert!(
        !err.to_string().contains("SECRET_TITLE_MARKER_"),
        "error must never echo rejected title bytes"
    );

    // Bidi override and invisible format controls in title fail closed without echoing title bytes
    for unsafe_title in [
        "SENSITIVE_BIDI_\u{202E}txt",
        "SENSITIVE_ZWSP_\u{200B}txt",
        "SENSITIVE_BOM_\u{FEFF}txt",
    ] {
        let err = parse_prd(&valid_prd_template(unsafe_title)).unwrap_err();
        assert!(
            err.diagnostics
                .iter()
                .any(|d| d.code == PrdErrorCode::UnsafeControlChar)
        );
        assert!(!err.to_string().contains("SENSITIVE_"));
    }

    // Setext H1 heading MUST NOT satisfy root-level ATX H1 requirement
    let setext_h1 = "Project: Setext\n===============\n\n## Summary\nOperator tool.\n\n## Goals\n- Allow checks.\n\n## Requirements\n- R001: Works.\n";
    let err = parse_prd(setext_h1).unwrap_err();
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == PrdErrorCode::MissingRequiredSection)
    );

    // Multi-byte UTF-8 / emoji across byte 8 of bare H1 (and ZWJ emoji) MUST parse safely
    for safe_h1 in [
        "# 🚀🔥💥 Anvil Engine",
        "# a🚀bcdefg Engine",
        "# Project: Builder 👨‍💻 Café",
    ] {
        let md = format!(
            "{safe_h1}\n\n## Summary\nOperator tool.\n\n## Goals\n- Allow checks.\n\n## Requirements\n- Retry: backoff on transient error.\n"
        );
        let parsed =
            parse_prd(&md).expect("valid Unicode/ZWJ title and prose requirement must parse");
        assert_eq!(parsed.requirements.len(), 1);
        assert_eq!(parsed.requirements[0].id, "R001");
        assert_eq!(
            parsed.requirements[0].text,
            "Retry: backoff on transient error."
        );
    }
}

#[test]
fn prd_parser_rejects_suffixed_malformed_duplicate_ids_and_unknown_refs() {
    // Suffixed requirement ID R003a MUST be rejected
    let suffixed = valid_prd_template("Test").replace("- R003:", "- R003a:");
    let err = parse_prd(&suffixed).unwrap_err();
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == PrdErrorCode::InvalidId)
    );

    // Duplicate requirement ID R001
    let dup_req = valid_prd_template("Test").replace("- R002:", "- R001:");
    let err = parse_prd(&dup_req).unwrap_err();
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == PrdErrorCode::DuplicateId)
    );

    // Unknown requirement reference in Feature
    let unknown_feat_req = valid_prd_template("Test").replace(
        "**Requirements:** R001, R002, R003",
        "**Requirements:** R001, R999",
    );
    let err = parse_prd(&unknown_feat_req).unwrap_err();
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == PrdErrorCode::UnknownReference)
    );

    // Unknown requirement reference in Assumption
    let unknown_assump_req = valid_prd_template("Test").replace(
        "**Requirements:** R001, R002\n",
        "**Requirements:** R001, R888\n",
    );
    let err = parse_prd(&unknown_assump_req).unwrap_err();
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == PrdErrorCode::UnknownReference)
    );

    // Suffixed TaskId T001a
    let bad_task_id = valid_prd_template("Test").replace("### T001.1:", "### T001a:");
    let err = parse_prd(&bad_task_id).unwrap_err();
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == PrdErrorCode::InvalidId)
    );

    // Unknown feature on task
    let bad_feat = valid_prd_template("Test").replace("**Feature:** F002", "**Feature:** F999");
    let err = parse_prd(&bad_feat).unwrap_err();
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == PrdErrorCode::UnknownReference)
    );

    // Short assumption ID A01 MUST be rejected (strict A<3..=31 digits>)
    let short_assump = valid_prd_template("Test").replace("### A001:", "### A01:");
    let err = parse_prd(&short_assump).unwrap_err();
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == PrdErrorCode::InvalidId)
    );

    // Self-dependency on task
    let self_dep =
        valid_prd_template("Test").replace("**Dependencies:** T001", "**Dependencies:** T001.1");
    let err = parse_prd(&self_dep).unwrap_err();
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == PrdErrorCode::SelfDependency)
    );
}

#[test]
fn prd_parser_enforces_single_line_assumptions_and_bounds() {
    // Wrapped continuation line inside A001 MUST fail
    let wrapped = valid_prd_template("Test").replace(
        "**Rationale:** Bounding input size keeps parsing linear-time and safe for untrusted local files.",
        "**Rationale:** Bounding input size keeps parsing linear-time\nand wrapped onto a second line.",
    );
    let err = parse_prd(&wrapped).unwrap_err();
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == PrdErrorCode::MalformedAssumption)
    );

    // Missing rationale MUST fail
    let no_rationale = valid_prd_template("Test").replace(
        "**Rationale:** Zero network calls guarantee reproducible verification across machines.",
        "",
    );
    let err = parse_prd(&no_rationale).unwrap_err();
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == PrdErrorCode::MalformedAssumption)
    );

    // Exceeding MAX_ASSUMPTIONS (100) MUST fail with bounded diagnostics
    let mut many = String::from(
        "# Project: Many\n\n## Summary\nOperator tool.\n\n## Goals\n- Allow checks.\n\n## Requirements\n- R001: Works.\n\n## Assumptions\n\n",
    );
    for i in 1..=(MAX_ASSUMPTIONS + 2) {
        many.push_str(&format!(
            "### A{i:03}: Premise {i}.\n\n**Rationale:** Bounded premise.\n\n"
        ));
    }
    let err = parse_prd(&many).unwrap_err();
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == PrdErrorCode::MalformedAssumption)
    );
}

fn prd_with_assertion_yaml(yaml: &str) -> String {
    format!(
        r#"# Project: Contract Test

## Summary

Operators verify artifact contracts deterministically.

## Goals

- Validate evidence contracts offline.

## Requirements

- R001: Validate claims and YAML assertions.

## Features

### F001: Evidence Contracts

**Requirements:** R001

## Tasks

### T001: Check artifact assertions

**Feature:** F001
**Priority:** high
**Claims:** bench_done (measurement: model-x)

**Artifact assertions:**

```yaml
{yaml}
```
"#
    )
}

#[test]
fn prd_parser_validates_claims_and_rejects_malformed_or_hostile_yaml_assertions() {
    // Unknown claim kind MUST fail
    let bad_claim = prd_with_assertion_yaml("- artifact: out.json\n  claim: bench_done").replace(
        "**Claims:** bench_done (measurement: model-x)",
        "**Claims:** bench_done (bogus_kind: nope)",
    );
    let err = parse_prd(&bad_claim).unwrap_err();
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == PrdErrorCode::MalformedField)
    );

    // Claims declared AFTER Artifact assertions MUST still cross-reference cleanly
    let reordered = r#"# Project: Reordered

## Summary

Operators verify contracts.

## Goals

- Allow flexible task field order.

## Requirements

- R001: Parse flexible task fields.

## Features

### F001: Contracts

**Requirements:** R001

## Tasks

### T001: Check order

**Feature:** F001
**Artifact assertions:**

```yaml
- artifact: report.json
  claim: late_claim
  assertions:
    - path: status
      op: equals
      value: null
```

**Claims:** late_claim (generic)
"#;
    let parsed_reordered = parse_prd(reordered).expect("claims after assertions must resolve");
    assert_eq!(
        parsed_reordered.tasks[0].artifact_assertions[0].assertions[0].value,
        Some(AssertionValue::Null)
    );

    // Undeclared claim reference in ArtifactAssertion MUST fail with UnknownReference
    let unknown_claim = prd_with_assertion_yaml("- artifact: out.json\n  claim: undeclared_claim");
    let err = parse_prd(&unknown_claim).unwrap_err();
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == PrdErrorCode::UnknownReference)
    );

    // Missing fence after **Artifact assertions:**
    let no_fence = prd_with_assertion_yaml("- artifact: out.json")
        .replace("```yaml\n- artifact: out.json\n```", "- not a yaml fence");
    let err = parse_prd(&no_fence).unwrap_err();
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == PrdErrorCode::MalformedYamlBlock)
    );

    // Unclosed YAML fence
    let unclosed = prd_with_assertion_yaml("- artifact: out.json").replace("\n```\n", "\n");
    let err = parse_prd(&unclosed).unwrap_err();
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == PrdErrorCode::MalformedYamlBlock)
    );

    // Hostile & malformed YAML payloads MUST fail closed with MalformedYamlBlock
    let hostile_yaml_cases: &[(&str, &str)] = &[
        ("alias_and_anchor", "- &a\n  artifact: out.json\n- *a"),
        ("merge_key", "- artifact: out.json\n  <<: { format: json }"),
        ("custom_tag", "- artifact: !custom out.json"),
        ("include_tag", "- artifact: !include /etc/passwd"),
        ("omap_tag", "- !!omap\n  - artifact: out.json"),
        ("binary_tag", "- artifact: !!binary SGVsbG8="),
        (
            "timestamp_tag",
            "- artifact: out.json\n  assertions:\n    - path: ts\n      op: equals\n      value: !!timestamp 2026-01-01",
        ),
        ("bare_tag", "- artifact: ! out.json"),
        ("tagged_field_name", "- !!int artifact: out.json"),
        (
            "directive_tag",
            "%TAG !x! tag:example.test,2026:\n---\n- artifact: out.json",
        ),
        (
            "non_finite_float_nan",
            "- artifact: out.json\n  assertions:\n    - path: score\n      op: gt\n      value: .nan",
        ),
        (
            "non_finite_float_inf",
            "- artifact: out.json\n  assertions:\n    - path: score\n      op: lt\n      value: .inf",
        ),
        ("unknown_field", "- artifact: out.json\n  sneaky: true"),
        ("unsupported_format", "- artifact: out.json\n  format: xml"),
        (
            "unknown_operator",
            "- artifact: out.json\n  assertions:\n    - path: status\n      op: regex_match\n      value: ok",
        ),
        (
            "double_wildcard_path",
            "- artifact: out.json\n  assertions:\n    - path: a[*].b[*].c\n      op: exists",
        ),
        (
            "missing_value_for_equals",
            "- artifact: out.json\n  assertions:\n    - path: status\n      op: equals",
        ),
        (
            "unexpected_value_for_exists",
            "- artifact: out.json\n  assertions:\n    - path: status\n      op: exists\n      value: true",
        ),
        (
            "negative_len_gte",
            "- artifact: out.json\n  assertions:\n    - path: items\n      op: len_gte\n      value: -1",
        ),
        (
            "unknown_phase_stage",
            "- artifact: out.json\n  stage_order: [stt, llm]\n  stage_path: errors[*].stage\n  must_reach: tts",
        ),
        (
            "phase_without_stage_path",
            "- artifact: out.json\n  stage_order: [stt, llm]\n  must_not_fail_before: llm",
        ),
        ("path_traversal", "- artifact: ../outside.json"),
        (
            "duplicate_yaml_keys",
            "- artifact: out.json\n  artifact: other.json",
        ),
        ("empty_yaml_block", "   "),
    ];

    for (name, yaml) in hostile_yaml_cases {
        let err = parse_prd(&prd_with_assertion_yaml(yaml))
            .expect_err(&format!("case '{name}' must fail closed"));
        assert!(
            err.diagnostics
                .iter()
                .any(|d| d.code == PrdErrorCode::MalformedYamlBlock),
            "case '{name}' must fail with MalformedYamlBlock, got {err:?}"
        );
    }

    // Deep YAML nesting bomb (>16 levels) MUST be rejected
    let nested_bomb = format!("{}{}", "[".repeat(24), "]".repeat(24));
    let err = parse_prd(&prd_with_assertion_yaml(&nested_bomb)).unwrap_err();
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == PrdErrorCode::MalformedYamlBlock)
    );

    // YAML errors MUST NOT echo multi-line raw snippets (with_snippet = false)
    let bad_yaml = "- artifact: out.json\n  SECRET_YAML_SNIPPET_MARKER: [unclosed";
    let err = parse_prd(&prd_with_assertion_yaml(bad_yaml)).unwrap_err();
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == PrdErrorCode::MalformedYamlBlock)
    );
    assert!(
        !err.to_string().contains("SECRET_YAML_SNIPPET_MARKER"),
        "with_snippet = false must not echo raw untrusted YAML snippet lines: {err}"
    );

    // Duplicate **Priority:** and duplicate **Claims:** IDs MUST fail closed
    let dup_priority = valid_prd_template("Test").replace(
        "**Priority:** high",
        "**Priority:** high\n**Priority:** low",
    );
    let err = parse_prd(&dup_priority).unwrap_err();
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == PrdErrorCode::MalformedField)
    );

    let dup_claim = prd_with_assertion_yaml("- artifact: out.json\n  claim: bench_done").replace(
        "**Claims:** bench_done (measurement: model-x)",
        "**Claims:** bench_done (measurement), bench_done (generic)",
    );
    let err = parse_prd(&dup_claim).unwrap_err();
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == PrdErrorCode::DuplicateId)
    );
}

#[test]
fn prd_parser_closes_silent_overwrites_unlabelled_sections_and_likely_file_edges() {
    // Duplicate **Requirements:** in ## Features MUST fail closed
    let dup_feat_req = valid_prd_template("Test").replace(
        "**Requirements:** R001, R002, R003",
        "**Requirements:** R001, R002\n**Requirements:** R003",
    );
    let err = parse_prd(&dup_feat_req).unwrap_err();
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == PrdErrorCode::MalformedField)
    );

    // ## Release with **Tag:** but no **Version:** MUST fail closed
    let tag_only_release = r#"# Project: Tag Only

## Summary

Operator CLI.

## Release

**Tag:** v0.2

## Goals

- Parse safely.

## Requirements

- R001: Reject incomplete release metadata.
"#;
    let err = parse_prd(tag_only_release).unwrap_err();
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == PrdErrorCode::MalformedField)
    );

    // Unlabelled non-empty content in ## Features or ## Tasks MUST fail closed
    let bullet_only_features = r#"# Project: Bullet Features

## Summary

Operator CLI.

## Goals

- Parse safely.

## Requirements

- R001: Reject unlabelled feature bullets.

## Features

- Not a heading feature
"#;
    let err = parse_prd(bullet_only_features).unwrap_err();
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == PrdErrorCode::MalformedField)
    );

    let bullet_only_tasks = r#"# Project: Bullet Tasks

## Summary

Operator CLI.

## Goals

- Parse safely.

## Requirements

- R001: Reject unlabelled task bullets.

## Tasks

- Not a heading task
"#;
    let err = parse_prd(bullet_only_tasks).unwrap_err();
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == PrdErrorCode::MalformedField)
    );

    // HTML-comment-only ## Features and ## Tasks sections remain valid empty lists
    let comment_only = r#"# Project: Comment Sections

## Summary

Operator CLI.

## Goals

- Parse safely.

## Requirements

- R001: Empty comment-only sections are valid.

## Features

<!-- Planned later -->

## Tasks

<!-- No hand-authored tasks yet -->
"#;
    let parsed = parse_prd(comment_only).expect("comment-only Features/Tasks must parse empty");
    assert!(parsed.features.is_empty());
    assert!(parsed.tasks.is_empty());

    // Invalid directory / slash shapes in **Likely files:** MUST still be rejected
    for bad_likely in [
        "/",
        "//",
        "./",
        "../",
        "crates/foo//",
        "C:/tmp/",
        "../escape/",
    ] {
        let md = valid_prd_template("Test").replace(
            "**Likely files:** crates/anvil-core/src/prd_parser.rs",
            &format!("**Likely files:** {bad_likely}"),
        );
        let err = parse_prd(&md).unwrap_err();
        assert!(
            err.diagnostics
                .iter()
                .any(|d| d.code == PrdErrorCode::MalformedField),
            "expected MalformedField for likely file '{bad_likely}', got {err:?}"
        );
    }
}

#[test]
fn prd_parser_ignores_fields_inside_task_code_fences_and_handles_crlf_and_4tick_yaml() {
    let md = r#####"# Project: Alpha

## Summary

Operators parse PRDs safely.

## Goals

- Allow operators to validate PRDs.

## Requirements

- R001: Operator parses fenced code inside descriptions without error.

## Features

### F001: Fenced Code Safety

**Requirements:** R001

```markdown
**Requirements:** R999
```

## Tasks

### T001: Parse safely

**Feature:** F001
**Priority:** high
**Artifact assertions:**

````yaml
- artifact: report.json
  assertions:
    - path: ok
      op: exists
````

Example code block in task description:

```markdown
**Priority:** bogus_priority
**Feature:** F999
- fake bullet
```
"#####;

    let parsed = parse_prd(md).expect("fenced examples inside descriptions must be ignored");
    assert_eq!(parsed.features[0].requirements, vec!["R001"]);
    assert_eq!(parsed.tasks.len(), 1);
    assert_eq!(parsed.tasks[0].priority, TaskPriority::High);
    assert_eq!(parsed.tasks[0].artifact_assertions.len(), 1);
    assert!(parsed.tasks[0].description.contains("bogus_priority"));

    // CRLF title invariance
    let crlf_a = md.replace('\n', "\r\n");
    let crlf_b = md
        .replace("# Project: Alpha", "# Project: Beta 🚀")
        .replace('\n', "\r\n");
    let pa = parse_prd(&crlf_a).unwrap();
    let pb = parse_prd(&crlf_b).unwrap();
    assert_ne!(pa.source_sha256, pb.source_sha256);
    assert_eq!(pa.material_sha256, pb.material_sha256);
}

#[test]
fn prd_parser_material_sha256_is_title_invariant_and_detects_material_edits() {
    let md_a = valid_prd_template("Alpha Release");
    let md_b = valid_prd_template("Completely Different Title v2 🚀");

    let parsed_a = parse_prd(&md_a).unwrap();
    let parsed_b = parse_prd(&md_b).unwrap();

    assert_ne!(parsed_a.source_sha256, parsed_b.source_sha256);
    assert_eq!(parsed_a.material_sha256, parsed_b.material_sha256);
    assert_eq!(
        parsed_a.material_sha256,
        compute_material_sha256(&md_a).unwrap()
    );

    // Editing a requirement MUST change material_sha256
    let edited_req = md_a.replace("R001: The operator", "R001: Any authenticated operator");
    let parsed_req = parse_prd(&edited_req).unwrap();
    assert_ne!(parsed_a.material_sha256, parsed_req.material_sha256);

    // Editing an assumption MUST change material_sha256
    let edited_assump = md_a.replace("4 MiB ceiling", "2 MiB ceiling");
    let parsed_assump = parse_prd(&edited_assump).unwrap();
    assert_ne!(parsed_a.material_sha256, parsed_assump.material_sha256);

    // Editing a task MUST change material_sha256
    let edited_task = md_a.replace("gemma4-12b-it", "gemma4-27b-it");
    let parsed_task = parse_prd(&edited_task).unwrap();
    assert_ne!(parsed_a.material_sha256, parsed_task.material_sha256);
}

#[test]
fn readiness_assess_produces_deterministic_source_anchored_advisory_findings() {
    let underspecified = r#"# Project: Internal Rewrite

## Summary

A cleaner backend engine.

## Goals

- Make the system fast and seamless.

## Requirements

- R001: Refactor the sqlite database schema table for migrations.
- R002: Add another internal endpoint helper.

## Features

### F001: Core Storage

Implements internal tables.

**Requirements:** R001

## Tasks

### T001: Build storage tables

**Feature:** F001
**Priority:** high

Create sqlite tables.
"#;

    let parsed = parse_prd(underspecified).unwrap();
    let snapshot_before = parsed.clone();

    let report1 = assess_behavioral_readiness(&parsed);
    let report2 = assess_behavioral_readiness(&parsed);

    // Pure, read-only, deterministic, advisory-only
    assert_eq!(parsed, snapshot_before);
    assert_eq!(report1, report2);
    assert!(report1.advisory_only);
    assert_eq!(
        report1.warning_count,
        report1
            .findings
            .iter()
            .filter(|f| f.severity == ReadinessSeverity::Warning)
            .count()
    );
    assert_eq!(
        report1.info_count,
        report1
            .findings
            .iter()
            .filter(|f| f.severity == ReadinessSeverity::Info)
            .count()
    );

    let ids: Vec<&str> = report1.findings.iter().map(|f| f.id.as_str()).collect();
    assert!(
        ids.contains(&"BR-001"),
        "expected missing actor warning: {ids:?}"
    );
    assert!(
        ids.contains(&"BR-002"),
        "expected vague goals warning: {ids:?}"
    );
    assert!(
        ids.contains(&"BR-003"),
        "expected missing non-goals warning: {ids:?}"
    );
    assert!(
        ids.contains(&"BR-004"),
        "expected missing risks info: {ids:?}"
    );
    assert!(
        ids.contains(&"BR-REQ-R001-IMPLEMENTATION"),
        "expected implementation-led req info: {ids:?}"
    );
    assert!(
        ids.contains(&"BR-REQ-R002-UNCOVERED"),
        "expected uncovered req warning: {ids:?}"
    );
    assert!(
        ids.contains(&"BR-TASK-T001-CRITERIA"),
        "expected missing task criteria warning: {ids:?}"
    );
    assert!(
        ids.contains(&"BR-TASK-T001-VERIFICATION"),
        "expected missing task verification warning: {ids:?}"
    );

    // Every finding carries non-empty source anchor and challenge question
    for finding in &report1.findings {
        assert!(!finding.location.is_empty());
        assert!(!finding.message.is_empty());
        assert!(!finding.challenge_question.is_empty());
    }
}

#[test]
fn readiness_assess_has_zero_warnings_for_well_specified_behavioral_prd() {
    let parsed = parse_prd(&valid_prd_template("Well Specified")).unwrap();
    let report = assess_behavioral_readiness(&parsed);
    assert!(report.advisory_only);
    assert_eq!(
        report.warning_count, 0,
        "well-specified PRD should have 0 warnings, got: {:?}",
        report.findings
    );
}

#[test]
fn prd_parser_decisions_extract_inline_markers_and_open_questions_ignoring_fences_comments_and_code()
 {
    let md = r#"# Project: Decision Extraction Fixture

## Summary

Use `[NEEDS DECISION: backtick docs example]` strictly as syntax documentation.
<!-- [NEEDS DECISION: commented out single-line] -->
<!--
[NEEDS DECISION: commented out multi-line]
-->

```markdown
## Decisions

- FAKE001: Inside backtick fence

## Open Questions

- Should fenced question be ignored?

[NEEDS DECISION: inside backtick fence]
```

~~~markdown
[NEEDS DECISION: inside tilde fence]
~~~

> ## Decisions
> - QUOTED001: Inside blockquote

## Goals

- Support deterministic offline resolution ignoring `<!--` in backticks [NEEDS DECISION: JSON or CBOR?] and [NEEDS DECISION].

## Requirements

- R001: Preserve task blocks cleanly during decision back-propagation.

## Open Questions

<!--
- Commented out question inside HTML comment?
-->
- None identified.
- OQ007: Should retries use exponential backoff?
- Auth: Should session tokens expire in 1 hour or 24 hours?
- Should SSE keepalive default to 15 seconds?
- D001: Already decided item should be excluded.

## Decisions

- D001: Use pure-Rust CommonMark parsing offline.

## Features

### F001: Decision Engine

Resolves inline markers [NEEDS DECISION: keep audit trail?] cleanly.

**Requirements:** R001

## Tasks

### T001: Verify preservation

**Feature:** F001
**Priority:** high
**Type:** feature
**Likely files:** crates/anvil-core/src/prd_parser.rs

Verify task metadata survives edits.

**Acceptance criteria:**

- Task verification commands stay exact.

**Verification:**

- `cargo test -p anvil-core prd_parser`
"#;

    let report = extract_prd_decisions("PRD-demo", md);
    assert!(
        report.parse_warnings.is_empty(),
        "expected clean parse: {:?}",
        report.parse_warnings
    );

    let ids: Vec<&str> = report.decisions.iter().map(|d| d.id.as_str()).collect();
    assert_eq!(
        ids,
        vec!["ND-001", "ND-002", "ND-003", "OQ007", "OQ001", "OQ002"],
        "unexpected extracted decision IDs: {:?}",
        report.decisions
    );

    assert_eq!(report.counts_by_kind.get("needs_decision"), Some(&3));
    assert_eq!(report.counts_by_kind.get("open_question"), Some(&3));

    assert_eq!(report.decisions[0].kind, PrdDecisionKind::NeedsDecision);
    assert_eq!(report.decisions[0].text, "JSON or CBOR?");
    assert_eq!(report.decisions[0].prd_ref, "PRD-demo#ND-001");
    assert!(report.decisions[0].location.starts_with("Goals (line "));
    assert!(report.decisions[0].line.is_some());

    assert_eq!(report.decisions[1].kind, PrdDecisionKind::NeedsDecision);
    assert_eq!(report.decisions[1].text, "(no question provided)");

    assert_eq!(report.decisions[2].kind, PrdDecisionKind::NeedsDecision);
    assert_eq!(report.decisions[2].text, "keep audit trail?");
    assert!(
        report.decisions[2]
            .location
            .starts_with("Features -> F001: Decision Engine (line ")
    );

    // Prose prefix "Auth:" must NOT become ID "AUTH"; it receives auto-assigned OQ001.
    assert_eq!(report.decisions[3].id, "OQ007");
    assert_eq!(report.decisions[4].id, "OQ001");
    assert!(report.decisions[4].text.starts_with("Auth:"));
    assert_eq!(report.decisions[5].id, "OQ002");
}

#[test]
fn prd_parser_decision_resolution_preserves_tasks_handles_crlf_and_keeps_remaining_ids_stable() {
    let md_lf = r#"# Project: Resolution Stability Fixture

## Summary

Choose serialization format [NEEDS DECISION: JSON or CBOR?] and transport [NEEDS DECISION: stdio or socket?].

```markdown
## Decisions

- FAKE001: Fenced heading must never receive resolved bullets
```

## Goals

- Keep task definitions byte-accurate during decision resolution.

## Requirements

- R001: Persist resolved decisions in top-level ## Decisions.

## Open Questions

<!--
- Commented question before real bullets must not shift line indices
-->
- Should default lease TTL remain 60 minutes?
  Continuation details that belong to the first open question.
- Should SSE keepalive default to 15 seconds?

## Features

### F001: Core Flow

Core decision resolution flow.

**Requirements:** R001

## Tasks

### T001: Preserve verification block

**Feature:** F001
**Priority:** high
**Type:** feature
**Likely files:** crates/anvil-core/src/prd_parser.rs

Keep verification commands exact.

**Acceptance criteria:**

- Verification commands are preserved verbatim.

**Verification:**

- `cargo test -p anvil-core prd_parser`
"#;

    // Exercise CRLF line endings as well.
    let md_crlf = md_lf.replace('\n', "\r\n");

    // 1. Resolve OQ001 (creates real top-level ## Decisions before ## Features/## Tasks, ignores fenced ## Decisions).
    let step1 = apply_prd_decision_resolution(
        "PRD-stable",
        &md_crlf,
        "OQ001",
        "Keep 60-minute default lease TTL.",
    )
    .expect("resolve OQ001");
    assert_eq!(step1.decision_id, "OQ001");
    assert_eq!(step1.decision_kind, PrdDecisionKind::OpenQuestion);
    assert!(step1.before.contains("Continuation details"));
    assert_eq!(step1.after, "- OQ001: Keep 60-minute default lease TTL.");

    let parsed1 = parse_prd(&step1.updated_markdown).expect("reparse after OQ001");
    assert_eq!(parsed1.tasks.len(), 1);
    assert_eq!(
        parsed1.tasks[0].verification_commands,
        vec!["cargo test -p anvil-core prd_parser".to_owned()]
    );
    assert!(
        parsed1
            .decisions
            .iter()
            .any(|d| d == "OQ001: Keep 60-minute default lease TTL."),
        "expected OQ001 in ## Decisions: {:?}",
        parsed1.decisions
    );
    assert!(
        !step1.updated_markdown.contains("Continuation details"),
        "indented continuation lines for resolved bullet must be removed"
    );
    assert!(
        step1
            .updated_markdown
            .contains("- FAKE001: Fenced heading must never receive resolved bullets"),
        "fenced code block must remain untouched"
    );
    let after1 = extract_prd_decisions("PRD-stable", &step1.updated_markdown);
    let ids1: Vec<&str> = after1.decisions.iter().map(|d| d.id.as_str()).collect();
    assert_eq!(
        ids1,
        vec!["ND-001", "ND-002", "OQ002"],
        "OQ001 must clear while OQ002/ND-001/ND-002 stay stable"
    );

    // 2. Resolve ND-001 on a two-marker line -> rewrites ONLY marker 1 and keeps ND-002 stable!
    let step2 = apply_prd_decision_resolution(
        "PRD-stable",
        &step1.updated_markdown,
        "ND-001",
        "canonical UTF-8 JSON",
    )
    .expect("resolve ND-001");
    assert_eq!(step2.decision_id, "ND-001");
    assert_eq!(step2.decision_kind, PrdDecisionKind::NeedsDecision);
    assert!(step2.after.contains("canonical UTF-8 JSON"));
    assert!(step2.after.contains("[NEEDS DECISION: stdio or socket?]"));

    let after2 = extract_prd_decisions("PRD-stable", &step2.updated_markdown);
    let ids2: Vec<&str> = after2.decisions.iter().map(|d| d.id.as_str()).collect();
    assert_eq!(
        ids2,
        vec!["ND-002", "OQ002"],
        "ND-001 must clear while ND-002 and OQ002 retain stable IDs"
    );

    // 3. Resolve remaining ND-002 and OQ002 -> 0 open decisions, tasks intact!
    let step3 =
        apply_prd_decision_resolution("PRD-stable", &step2.updated_markdown, "ND-002", "stdio")
            .expect("resolve ND-002");
    let step4 = apply_prd_decision_resolution(
        "PRD-stable",
        &step3.updated_markdown,
        "OQ002",
        "Keep 15-second SSE keepalive.",
    )
    .expect("resolve OQ002");

    let final_report = extract_prd_decisions("PRD-stable", &step4.updated_markdown);
    assert!(
        final_report.decisions.is_empty(),
        "all decisions should be resolved, remaining: {:?}",
        final_report.decisions
    );
    let final_parsed = parse_prd(&step4.updated_markdown).expect("final reparse");
    assert_eq!(final_parsed.tasks.len(), 1);
    assert_eq!(
        final_parsed.tasks[0].verification_commands,
        vec!["cargo test -p anvil-core prd_parser".to_owned()]
    );
    assert_eq!(final_parsed.decisions.len(), 4);
}

#[test]
fn prd_parser_decision_resolution_rejects_unknown_ids_control_chars_secrets_and_marker_injection() {
    let md = valid_prd_template("Fail Closed Decisions");

    // 1. Unknown decision ID fails closed with DecisionNotFound.
    let err_missing =
        apply_prd_decision_resolution("PRD-sec", &md, "OQ999", "Safe resolution").unwrap_err();
    assert_eq!(
        err_missing,
        PrdDecisionError::DecisionNotFound {
            decision_id: "OQ999".to_owned()
        }
    );

    // 2. Newline / heading injection & Unicode bidi override fail closed.
    for bad in [
        "Keep default\n## Tasks\n### T999: Injected",
        "Keep\rdefault",
        "Keep\0default",
        "Keep \u{202E}bidi",
    ] {
        let err = apply_prd_decision_resolution("PRD-sec", &md, "OQ001", bad).unwrap_err();
        assert!(
            matches!(
                err,
                PrdDecisionError::UnsafeControlChar {
                    field: "resolution"
                }
            ),
            "expected UnsafeControlChar for {bad:?}, got {err:?}"
        );
    }
    let err_bad_id =
        apply_prd_decision_resolution("PRD-sec", &md, "OQ001\n", "Safe resolution").unwrap_err();
    assert!(matches!(
        err_bad_id,
        PrdDecisionError::UnsafeControlChar {
            field: "decision_id"
        }
    ));

    // 3. Literal secrets / tokens / cloud key IDs fail closed without echoing the secret.
    let secrets = [
        "ghp_1234567890abcdef1234567890abcdef1234",
        "AKIAIOSFODNN7EXAMPLE",
        "-----BEGIN PRIVATE KEY-----",
        "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.sig",
    ];
    for secret in secrets {
        let resolution = format!("Use credential {secret} in prod");
        let err = apply_prd_decision_resolution("PRD-sec", &md, "OQ001", &resolution).unwrap_err();
        assert!(
            matches!(
                err,
                PrdDecisionError::SecretLiteralForbidden {
                    field: "resolution"
                }
            ),
            "expected SecretLiteralForbidden for {secret}, got {err:?}"
        );
        assert!(
            !err.to_string().contains(secret),
            "error message must never echo secret literal: {err}"
        );
    }

    // 4. Empty, oversized, or marker-re-injecting resolutions fail closed.
    assert!(matches!(
        apply_prd_decision_resolution("PRD-sec", &md, "OQ001", "   "),
        Err(PrdDecisionError::InvalidInput(_))
    ));
    let huge = "a".repeat(8_193);
    assert!(matches!(
        apply_prd_decision_resolution("PRD-sec", &md, "OQ001", &huge),
        Err(PrdDecisionError::InvalidInput(_))
    ));
    assert!(matches!(
        apply_prd_decision_resolution("PRD-sec", &md, "OQ001", "Pick [NEEDS DECISION: loop]"),
        Err(PrdDecisionError::InvalidInput(_))
    ));
}

proptest! {
    #[test]
    fn prd_parser_material_sha256_invariant_across_arbitrary_safe_titles(
        title_a in "[A-Za-z0-9][A-Za-z0-9 _:-]{0,60}",
        title_b in "[A-Za-z0-9][A-Za-z0-9 _:-]{0,60}",
    ) {
        let ta = title_a.trim();
        let tb = title_b.trim();
        prop_assume!(!ta.is_empty() && !tb.is_empty());
        // Avoid trailing ` #` ATX closing heading ambiguity
        prop_assume!(!ta.ends_with('#') && !tb.ends_with('#'));

        let md_a = valid_prd_template(ta);
        let md_b = valid_prd_template(tb);
        let ha = compute_material_sha256(&md_a).unwrap();
        let hb = compute_material_sha256(&md_b).unwrap();
        prop_assert_eq!(ha, hb);
    }
}

const LEAN_SPEC: &str = "# Project: Editor\n\n## Summary\nOperators edit specs.\n\n## Goals\n- Save drafts.\n\n## Requirements\n- R001: Save.\n- R002: Preview.\n";

#[test]
fn rich_sections_reject_duplicate_aliases_controls_and_excess_bytes_with_bounded_errors() {
    let metrics = format!(
        "{LEAN_SPEC}\n## Success Metrics & KPIs\n{}",
        "é".repeat(16_384)
    );
    parse_prd(&metrics).expect("exactly 32 KiB of UTF-8 is allowed");
    let too_large = parse_prd(&format!("{metrics}a")).unwrap_err();
    assert_eq!(too_large.diagnostics[0].code, PrdErrorCode::InputTooLarge);
    for (invalid, code) in [
        (
            "## Problem Statement\nFirst\n## Problem Statement & Why Now\nSecond",
            PrdErrorCode::DuplicateId,
        ),
        (
            "## Problem Statement\u{202e}\nPrevent a silent drop.",
            PrdErrorCode::UnsafeControlChar,
        ),
        (
            "## Problem Statement\u{85}\nKeep this clean.",
            PrdErrorCode::UnsafeControlChar,
        ),
        (
            "## Target Users & Journeys\nOperator\u{202e} role",
            PrdErrorCode::UnsafeControlChar,
        ),
        (
            "## Edge Cases & Failure Modes\nReject \0 bytes",
            PrdErrorCode::UnsafeControlChar,
        ),
        (
            "## Rollout, Observability & Rollback\nDeployment\u{85}",
            PrdErrorCode::UnsafeControlChar,
        ),
    ] {
        let source = format!("{LEAN_SPEC}\n{invalid}");
        let error = parse_prd(&source).expect_err("invalid rich section must fail");
        assert_eq!(error.diagnostics[0].code, code);
        assert!(error.diagnostics.len() <= anvil_core::MAX_DIAGNOSTICS);
        for diagnostic in &error.diagnostics {
            assert!(diagnostic.message.chars().count() <= anvil_core::MAX_DIAGNOSTIC_MESSAGE_CHARS);
        }
    }
}

#[test]
fn lean_prds_keep_their_original_hashes_and_wire_shape() {
    let lean = parse_prd(LEAN_SPEC).unwrap();
    assert!(lean.rich_context.is_empty());
    assert_eq!(
        lean.source_sha256,
        "25b5491167ccb2ca1d62866a44cca49c129b733986fd469088201039f5173113"
    );
    assert_eq!(
        lean.material_sha256,
        "031d6209f4509cc951ae5c43f1d1961dc7de541ea0bf157f2e7dd422b429495c"
    );
    let wire = serde_json::to_value(&lean).unwrap();
    assert!(wire.get("rich_context").is_none());
    assert_eq!(
        serde_json::from_value::<anvil_core::ParsedPrd>(wire).unwrap(),
        lean
    );
}

#[test]
fn rich_sections_round_trip_in_source_order_with_scoped_and_global_fragments() {
    use anvil_core::prd_parser::RichSectionKind;

    let tree = "### Layout\r\n**Requirements:** R001, R002\r\n\r\n**Required:** true\r\n\r\n\
        ```text\r\napp/\r\n\tassets/  \r\n    preview.png\r\n## Tasks\r\n### Not a block\r\n```\r\n";
    let design = r#"### Preview
**Requirements:** R002

![Mockup](docs/preview%20v1.png) [Design](https://example.test/ui?v=1#layout)

~~~mermaid
graph LR
  Draft --> Preview
**Required: true
~~~
```json
{"example": "[literal](../not-an-asset)"}
```
"#;
    let markdown = format!(
        "{LEAN_SPEC}
## Target Users & User Journeys
- Operators preview changes.
## Problem Statement & Why Now
Drafts disappear.
## Success Metrics & KPIs
- 99% saved.
## Architecture, Security & Migration Constraints
Keep existing storage.
### Writes
**Requirements:** R001

Use atomic writes.
## Edge Cases & Failure Modes
Report write errors.
## Rollout, Observability & Rollback
Ship incrementally.
{tree}{design}### Monitor
Watch failures.
"
    );
    let parsed = parse_prd(&markdown).unwrap();
    let encoded = canonical_json_bytes(&parsed).unwrap();
    let restored: anvil_core::ParsedPrd = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(restored, parsed);
    assert_eq!(restored.requirements.len(), 2);
    assert!(restored.tasks.is_empty());
    let sections = &restored.rich_context.sections;
    let kinds: Vec<_> = sections.iter().map(|section| section.kind).collect();
    assert_eq!(
        kinds,
        [
            RichSectionKind::TargetUsers,
            RichSectionKind::ProblemStatement,
            RichSectionKind::SuccessMetrics,
            RichSectionKind::Architecture,
            RichSectionKind::EdgeCases,
            RichSectionKind::Rollout
        ]
    );
    assert_eq!(sections[1].heading, "Problem Statement & Why Now");
    let constraints = &sections[3].blocks;
    assert_eq!(constraints.len(), 2);
    assert!(constraints.iter().all(|block| block.required));
    assert!(constraints[0].requirement_ids.is_empty());
    assert_eq!(constraints[1].requirement_ids, ["R001"]);

    let rollout = &sections[5].blocks;
    assert_eq!(rollout.len(), 4);
    assert!(!rollout[0].required);
    assert!(rollout[1].required);
    assert_eq!(rollout[1].requirement_ids, ["R001", "R002"]);
    assert_eq!(rollout[1].markdown, tree);
    assert_eq!(rollout[2].markdown, design);
    assert_eq!(rollout[2].requirement_ids, ["R002"]);
    assert!(!rollout[2].required);
    assert_eq!(
        rollout[2].asset_references,
        [
            "docs/preview%20v1.png",
            "https://example.test/ui?v=1#layout"
        ]
    );
    assert!(rollout[3].requirement_ids.is_empty());
}

#[test]
fn rich_metadata_cannot_silently_broaden_scope_or_drop_required_context() {
    for invalid in [
        "**Requirements:**R999",
        "**requirements** R002",
        "**required** true",
        "**Requirements: R003**",
        "**Required: true**",
        "**Requirements: R002",
        "**Required: true",
        "**Requirements** R001",
        "**Requirements:** R003",
        "**Requirements:** R001,,R002",
        "**Requirements:** R001a",
        "**Requirements:**",
        "**Requirements:** R001\n**Requirements:** R002",
        "**Required:** sometimes",
        "Already inside prose.\n\n**Requirements:** R002",
    ] {
        let markdown = format!(
            "{LEAN_SPEC}\n## Target Users & Journeys\n### Operators\n{invalid}\n\nPreview.\n"
        );
        assert!(parse_prd(&markdown).is_err(), "accepted {invalid:?}");
    }
}

#[test]
fn rich_assets_allow_only_repository_relative_paths_and_well_formed_https_references() {
    for invalid in [
        "![asset][missing]",
        "[asset][missing]",
        "[asset](docs/broken link.png)",
        "[asset](   )",
        "[asset](../private.md)",
        "![asset](docs/%2e%2e/private.png)",
        "[asset](/absolute/path)",
        "[asset](//example.test/path)",
        "[asset](file:///asset)",
        "[asset](javascript:alert(1))",
        "[asset](https:///no-host)",
        "[asset](https://bad..example.test/path)",
        "[asset](https://example.test:invalid/path)",
        "[asset](https://user:pass@example.test/path)",
        "![diagram][ref]\n\n[ref]: ../diagram.svg",
    ] {
        let markdown = format!("{LEAN_SPEC}\n## Architecture & Technical Constraints\n{invalid}\n");
        assert!(parse_prd(&markdown).is_err(), "accepted {invalid:?}");
    }
}

#[test]
fn short_reference_links_cannot_expand_past_the_section_budget() {
    let destination = "a".repeat(1024);
    let links = "[asset][ref] ".repeat(33);
    let markdown =
        format!("{LEAN_SPEC}\n## Problem Statement\n{links}\n\n[ref]: docs/{destination}\n");
    let error = parse_prd(&markdown).unwrap_err();
    assert_eq!(error.diagnostics[0].code, PrdErrorCode::InputTooLarge);
}

#[test]
fn indented_rich_headings_preserve_their_leading_spaces_and_line_endings() {
    for newline in ["\r\n", "\r"] {
        let block = "  ### Operators\n**Requirements:** R001\n\nChange.\n".replace('\n', newline);
        let source = format!("{LEAN_SPEC}\n## Problem Statement{newline}{block}");
        let parsed = parse_prd(&source).unwrap();
        let blocks = &parsed.rich_context.sections[0].blocks;
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].markdown, block);
        assert_eq!(blocks[0].requirement_ids, ["R001"]);
    }
}

#[test]
fn malformed_scope_diagnostics_do_not_echo_untrusted_values() {
    let source = format!(
        "{LEAN_SPEC}\n## Target Users & Journeys\n### Save\n**Requirements:** private-{}",
        "x".repeat(600)
    );
    let error = parse_prd(&source).unwrap_err();
    assert_eq!(error.diagnostics[0].code, PrdErrorCode::InvalidId);
    assert!(error.diagnostics.iter().all(|diagnostic| {
        diagnostic.message.chars().count() <= anvil_core::MAX_DIAGNOSTIC_MESSAGE_CHARS
            && !diagnostic.message.contains("private-")
    }));
}

#[test]
fn rich_metadata_adjacent_values_and_https_paths_preserve_scope() {
    let parsed = parse_prd(&format!("{LEAN_SPEC}\n## Problem Statement\n### Design\n**Required:**true\n**Requirements:**R002\n[preview](https://example.test/docs:alpha)")).unwrap();
    let block = &parsed.rich_context.sections[0].blocks[0];
    assert_eq!(block.requirement_ids, ["R002"]);
    assert!(block.required);
    assert_eq!(block.asset_references, ["https://example.test/docs:alpha"]);
}

#[test]
fn packet_controls_keep_wrapped_qualifiers_and_nested_fragments_once() {
    let controls = r#"
## Non-Goals

- Replicate data
  to a remote service.
- Export user files
without explicit consent.

<!-- skipped -->
```markdown
- This example is not a control.
```

## Decisions

- D007: Permit access only
  to the owner.

  Keep the following layout:

  ```text
  output/
    draft
  ```
  - Preserve indentation.
- D008: Sync explicitly.
"#;
    for separator in ["\n", "\r\n"] {
        let source = format!("{LEAN_SPEC}{controls}").replace('\n', separator);
        let parsed = parse_prd(&source).unwrap();
        assert_eq!(
            parsed.non_goals,
            [
                format!("Replicate data{separator}  to a remote service."),
                format!("Export user files{separator}without explicit consent.")
            ]
        );
        let start = source.find("D007:").unwrap();
        let end = source.find("- D008:").unwrap();
        assert_eq!(
            parsed.decisions,
            [source[start..end].trim_end(), "D008: Sync explicitly."]
        );
    }
}

#[test]
fn packet_controls_accept_prose_and_numbered_items_but_ignore_empty_sections() {
    let source = format!(
        "{LEAN_SPEC}
## Decisions
D003: Keep drafts local.

1. D004: Use atomic writes.
2. D005: Keep the
   previous version.

## Non-Goals
None declared.
"
    );
    let parsed = parse_prd(&source).unwrap();
    assert_eq!(
        parsed.decisions,
        [
            "D003: Keep drafts local.",
            "D004: Use atomic writes.",
            "D005: Keep the\n   previous version."
        ]
    );
    assert!(parsed.non_goals.is_empty());
}

#[test]
fn packet_controls_keep_literal_comments_without_promoting_real_comments() {
    let source = format!(
        "{LEAN_SPEC}
## Decisions
- D001: Keep the literal `<!--` marker and `<!-- preview -->`.
- D002: Keep <!-- hidden -->all writes local.
- D003: Preserve this example.
  - Example

    ```html
    <!-- example -->
    ```
<!--
- D004: Hidden.
-->
- D005: End.
"
    );
    let parsed = parse_prd(&source).unwrap();
    assert_eq!(
        parsed.decisions,
        [
            "D001: Keep the literal `<!--` marker and `<!-- preview -->`.",
            "D002: Keep all writes local.",
            "D003: Preserve this example.\n  - Example\n\n    ```html\n    <!-- example -->\n    ```",
            "D005: End.",
        ]
    );
}

#[test]
fn nested_resolutions_survive_packet_grouping_and_ignore_fenced_examples() {
    let source = format!(
        "{LEAN_SPEC}
## Open Questions
- OQ001: Where should drafts live?
- OQ002: How should drafts sync?

## Decisions
- Storage:
  - OQ001: Keep drafts local.

  ```text
  - OQ002: This is an example.
  ```
"
    );
    for (parent, padding) in [
        ("- Storage:\n", "  "),
        ("- Storage:\n\n", "    "),
        ("- Storage:\n", "    "),
        ("- Storage:\n", "     "),
        ("10. Storage:\n", "    "),
    ] {
        for id in [
            "OQ001:",
            "<!-- rationale --> OQ001:",
            "\nINDENT  OQ001:",
            "<!-- first --> <!-- second --> OQ001:",
            "<!-- first -->\nINDENT  <!-- second -->\nINDENT  OQ001:",
            "<!-- rationale -->\nINDENT  OQ001:",
            "<!-- a\nINDENT  b -->\nINDENT  **OQ001:**",
        ] {
            // A bare dash after prose is a Setext underline. Start a
            // separate paragraph so this fixture actually exercises a list.
            let gap = if id.starts_with('\n') && !parent.ends_with("\n\n") {
                "\n"
            } else {
                ""
            };
            let id = id.replace("INDENT", padding);
            let source = source.replace(
                "- Storage:\n  - OQ001: Keep",
                &format!("{parent}{gap}{padding}- {id} Keep"),
            );
            let questions = extract_prd_decisions("PRD-default", &source);
            assert_eq!(
                questions
                    .decisions
                    .iter()
                    .map(|item| item.id.as_str())
                    .collect::<Vec<_>>(),
                ["OQ002"],
                "{source}"
            );
            assert!(
                apply_prd_decision_resolution("PRD-default", &source, "OQ001", "Other answer")
                    .is_err()
            );
        }
    }
}

#[test]
fn t102_prd_parser_and_decision_resolution_apply_d001_input_rule() {
    let source = "\
# D001 Decision Input Fixture

## Summary
Validate syntax-aware secret filtering in PRD parsing and decision resolution.

## Goals
- Keep prose constraints intact while blocking literal secrets.

## Requirements
- R001: Auth policy: reject unauthenticated requests and enforce Token limit: 4096.

## Architecture & Technical Constraints
- password: hashed before storage
- Pass `--token-env ANTHROPIC_API_KEY` and `--api-key-env=ANVIL_SERVER_TOKEN`
- Clone via ssh://git@example.test/org/repo.git
- max_tokens: 4096

## Open Questions
- OQ001: How should API keys be supplied?
";
    let parsed = parse_prd(source).expect("parse PRD with allowed prose/flags");
    assert!(
        parsed.rich_context.for_display().is_some(),
        "allowed prose colons, -env flags, and user-only SSH URLs must pass rich_context.for_display()"
    );

    let allowed_resolutions = [
        "Auth policy: reject unauthenticated requests",
        "Token limit: 4096 via --token-env ANTHROPIC_API_KEY",
        "password: hashed before storage; clone ssh://git@example.test/org/repo.git",
        "max_tokens=4096",
    ];
    for answer in allowed_resolutions {
        let updated = apply_prd_decision_resolution("PRD-default", source, "OQ001", answer)
            .unwrap_or_else(|e| panic!("allowed resolution `{answer}` failed: {e:?}"));
        assert!(
            updated.updated_markdown.contains(answer),
            "resolution must preserve original text `{answer}`"
        );
    }

    let disallowed_resolutions = [
        "Use ghp_0123456789abcdef0123456789abcdef0123",
        "Use AROAIOSFODNN7EXAMPLE",
        "Use AIDAIOSFODNN7EXAMPLE",
        "Use https://alice:hunter2@example.test/repo.git",
        "Use Basic dXNlcjpwYXNz",
        "Use [REDACTED]ghp_0123456789abcdef0123456789abcdef0123",
        "Set api_key=real_secret_value_123",
    ];
    for bad in disallowed_resolutions {
        let err = apply_prd_decision_resolution("PRD-default", source, "OQ001", bad).unwrap_err();
        assert!(
            matches!(
                err,
                PrdDecisionError::SecretLiteralForbidden {
                    field: "resolution"
                }
            ),
            "expected SecretLiteralForbidden for `{bad}`, got {err:?}"
        );
        assert!(
            !err.to_string().contains(bad),
            "error must never echo secret literal `{bad}`: {err}"
        );
    }
}

#[test]
fn gap_new_12_prd_rich_sections_accept_same_document_heading_links_and_reject_unsafe_targets() {
    let valid_source = "\
# Heading Link Fixture

## Summary
See [the goals](#goals) and [requirements](#requirements) for context.

## Goals
- Support same-document heading links in rich sections.

## Requirements
- R001: Preserve safe same-document heading links.

## Architecture & Technical Constraints
- Cross-reference [the goals](#goals) and [section link](#goals-and-metrics) plus [spec](docs/spec.md#overview).
";
    let parsed = parse_prd(valid_source).expect("same-document heading links must parse cleanly");
    let assets: Vec<&str> = parsed
        .rich_context
        .sections
        .iter()
        .flat_map(|s| s.blocks.iter())
        .flat_map(|b| b.asset_references.iter().map(String::as_str))
        .collect();
    assert!(
        assets.contains(&"#goals")
            && assets.contains(&"#goals-and-metrics")
            && assets.contains(&"docs/spec.md#overview"),
        "expected same-document heading links in asset_references, got {assets:?}"
    );

    let unsafe_destinations = [
        "[bare](#)",
        "[abs](/etc/passwd)",
        "[traversal](../secret)",
        "[cred](https://alice:hunter2@example.test/doc.md)",
        "[js](javascript:alert(1))",
        "[backslash](#bad\\path)",
    ];
    for link in unsafe_destinations {
        let bad_source = format!(
            "\
# Unsafe Asset Fixture

## Summary
Reject unsafe link destinations.

## Goals
- Block unsafe destinations.

## Requirements
- R001: Reject unsafe links.

## Architecture & Technical Constraints
- Unsafe reference: {link}
"
        );
        let result = parse_prd(&bad_source);
        assert!(
            result.is_err(),
            "unsafe link `{link}` must be rejected by PRD rich asset validation, got {result:?}"
        );
    }

    // Fragment with literal whitespace (angle-bracket CommonMark destination) must also be rejected.
    let space_frag = "\
# Whitespace Fragment Fixture

## Summary
Reject whitespace in fragment.

## Goals
- Block whitespace in fragment.

## Requirements
- R001: Reject whitespace fragments.

## Architecture & Technical Constraints
- Unsafe reference: [space](<#bad space>)
";
    assert!(
        parse_prd(space_frag).is_err(),
        "fragment containing whitespace must be rejected"
    );
}

#[test]
fn t001_wrapped_bullets_nested_bullets_and_fenced_blocks_preserve_full_text() {
    let fixture = include_str!("fixtures/real_shape_wrapped_and_intro.md");
    let first = parse_prd(fixture).expect("wrapped/intro fixture must parse cleanly");
    let second = parse_prd(fixture).expect("second parse must succeed");
    assert_eq!(
        first, second,
        "repeated parses of fixture must return identical results"
    );

    // 3-line wrapped requirement + nested bullets + fenced JSON block
    let r1 = first
        .requirements
        .iter()
        .find(|r| r.id == "R001")
        .expect("R001 must be parsed");
    assert!(
        r1.text.contains("Keep the full text of wrapped bullets across three lines so nothing is truncated when authors wrap at eighty columns."),
        "wrapped 3-line requirement prose must be joined cleanly, got: {:?}",
        r1.text
    );
    assert!(
        r1.text.contains("- Preserve nested bullet details")
            && r1.text.contains("- Preserve second nested detail"),
        "nested bullets under requirement must survive, got: {:?}",
        r1.text
    );
    assert!(
        r1.text.contains("```json") && r1.text.contains(r#"{"wrapped": true, "nested": 2}"#),
        "fenced block under requirement must survive, got: {:?}",
        r1.text
    );

    // 3-line wrapped task acceptance criterion + nested bullets + fenced text block
    let t1 = first
        .tasks
        .iter()
        .find(|t| t.id.as_str() == "T001")
        .expect("T001 must be parsed");
    assert_eq!(t1.acceptance_criteria.len(), 2);
    let ac1 = &t1.acceptance_criteria[0];
    assert!(
        ac1.contains("When a criterion wraps over three lines with additional context on line two and completion details on line three, the parser keeps all lines."),
        "wrapped 3-line acceptance criterion must be joined cleanly, got: {ac1:?}"
    );
    assert!(
        ac1.contains("- Nested check one") && ac1.contains("- Nested check two"),
        "nested bullets under task acceptance criterion must survive, got: {ac1:?}"
    );
    assert!(
        ac1.contains("```text") && ac1.contains("expected-output: ok"),
        "fenced block under task acceptance criterion must survive, got: {ac1:?}"
    );

    // Rich section same-document heading link and type brackets preserved
    assert_eq!(first.rich_context.sections.len(), 1);
    let rich_block = &first.rich_context.sections[0].blocks[0];
    assert!(rich_block.asset_references.contains(&"#summary".to_owned()));
    assert!(rich_block.markdown.contains("Result<Draft, Error>"));

    // Verify unused-text notices carry exact original 1-based line numbers
    let line_of = |needle: &str| {
        fixture
            .lines()
            .enumerate()
            .find_map(|(idx, line)| line.contains(needle).then_some(idx + 1))
            .expect("fixture needle must exist")
    };
    let expected_notices = [
        ("goals", line_of("Introductory note in goals")),
        ("requirements", line_of("Requirements below cover")),
        ("features", line_of("Features group the parser work")),
        ("tasks", line_of("Tasks below execute in dependency order.")),
        ("Appendix", line_of("Supplemental background paragraph")),
    ];
    for (section, expected_line) in expected_notices {
        assert!(
            first
                .notices
                .iter()
                .any(|n| n.section == section && n.line == expected_line),
            "expected notice for section={section:?} at line {expected_line}, got: {:?}",
            first.notices
        );
    }

    // Second sanitized fixture (dotted release shape) parses deterministically with zero notices.
    let dotted_fixture = include_str!("fixtures/real_shape_dotted_release.md");
    let d1 = parse_prd(dotted_fixture).expect("dotted release fixture must parse");
    let d2 = parse_prd(dotted_fixture).expect("second dotted parse must succeed");
    assert_eq!(d1, d2);
    assert!(
        d1.notices.is_empty(),
        "expected zero notices, got {:?}",
        d1.notices
    );
    assert_eq!(d1.requirements.len(), 2);
    assert!(
        d1.requirements[0]
            .text
            .contains("qualified task IDs while keeping dot and dash distinct.")
    );
}

#[test]
fn t007_malformed_labels_are_rejected_with_line_number_and_expected_format_without_renumbering() {
    // 1. Malformed requirement label `RX2:`
    let bad_req = "\
# Project: Bad Req Label

## Summary

Validate labels.

## Goals

- Reject malformed labels.

## Requirements

- RX2: This must fail with line 13 and expected format.
";
    let err = parse_prd(bad_req).unwrap_err();
    assert!(
        err.diagnostics.iter().any(|d| {
            d.code == PrdErrorCode::InvalidId
                && d.line == 13
                && d.message.contains("RX2")
                && d.message.contains("R<digits>")
        }),
        "expected InvalidId at line 13 for RX2:, got: {:?}",
        err.diagnostics
    );

    // 2. Malformed task heading `### Task 2: ...`
    let bad_task_heading = "\
# Project: Bad Task Heading

## Summary

Validate labels.

## Goals

- Reject malformed labels.

## Requirements

- R001: Keep strict IDs.

## Tasks

### Task 2: Must be rejected without renumbering
";
    let err = parse_prd(bad_task_heading).unwrap_err();
    assert!(
        err.diagnostics.iter().any(|d| {
            d.code == PrdErrorCode::InvalidId
                && d.line == 17
                && d.message.contains("Task 2")
                && d.message.contains("T<3-9 digits>")
        }),
        "expected InvalidId at line 17 for '### Task 2:', got: {:?}",
        err.diagnostics
    );

    // 3. Malformed task label in preamble (`Task 2: ...` without `###`)
    let bad_task_preamble = "\
# Project: Bad Task Preamble

## Summary

Validate labels.

## Goals

- Reject malformed labels.

## Requirements

- R001: Keep strict IDs.

## Tasks

Task 2: Must also be rejected with exact line number.

### T001: Valid task
";
    let err = parse_prd(bad_task_preamble).unwrap_err();
    assert!(
        err.diagnostics.iter().any(|d| {
            d.code == PrdErrorCode::InvalidId
                && d.line == 17
                && d.message.contains("Task 2")
                && d.message.contains("### T<3-9 digits>")
        }),
        "expected InvalidId at line 17 for preamble 'Task 2:', got: {:?}",
        err.diagnostics
    );

    // 4. Malformed feature label in preamble (`Feature 2: ...`)
    let bad_feature_preamble = "\
# Project: Bad Feature Preamble

## Summary

Validate labels.

## Goals

- Reject malformed labels.

## Requirements

- R001: Keep strict IDs.

## Features

Feature 2: Must be rejected with line 17.

### F001: Valid feature

**Requirements:** R001
";
    let err = parse_prd(bad_feature_preamble).unwrap_err();
    assert!(
        err.diagnostics.iter().any(|d| {
            d.code == PrdErrorCode::InvalidId
                && d.line == 17
                && d.message.contains("Feature 2")
                && d.message.contains("### F<3+ digits>")
        }),
        "expected InvalidId at line 17 for preamble 'Feature 2:', got: {:?}",
        err.diagnostics
    );

    // 5. Genuine prose prefixes in Requirements (`Retry: ...`, `Runtime: ...`) remain valid
    let prose_req = "\
# Project: Prose Prefix

## Summary

Allow non-ID prose prefixes.

## Goals

- Keep prose requirements working.

## Requirements

- Retry: Back off exponentially on transient errors.
- Runtime: Bound command execution duration.
";
    let parsed = parse_prd(prose_req).expect("prose prefixes without digits must parse cleanly");
    assert_eq!(parsed.requirements.len(), 2);
    assert_eq!(parsed.requirements[0].id, "R001");
    assert_eq!(parsed.requirements[1].id, "R002");
}

#[test]
fn r1_f01_parse_notices_are_capped_with_summary_truncation_notice() {
    use anvil_core::MAX_PARSE_NOTICES;

    let total_unused = MAX_PARSE_NOTICES + 16;
    let mut md = String::from(
        "# Project: Bounded Notices\n\n## Summary\n\nKeep notice count bounded.\n\n## Goals\n\n",
    );
    for idx in 1..=total_unused {
        md.push_str(&format!("Unused goal paragraph number {idx}.\n\n"));
    }
    md.push_str("- Keep a valid goal.\n\n## Requirements\n\n- R001: Cap unused-text notices.\n");

    let parsed = parse_prd(&md).expect("PRD with many unused paragraphs must still parse");
    assert_eq!(
        parsed.notices.len(),
        MAX_PARSE_NOTICES + 1,
        "expected MAX_PARSE_NOTICES + 1 truncation summary notice"
    );
    let last = parsed.notices.last().expect("truncation notice must exist");
    assert_eq!(last.section, "parser");
    assert_eq!(last.line, 0);
    assert!(
        last.message.contains("16 omitted"),
        "truncation notice must report exact omitted count, got: {:?}",
        last.message
    );
}

#[test]
fn r1_f02_f03_indented_bullets_and_four_space_nested_fences_parse_cleanly() {
    let md = "\
# Project: Indented Bullets and Fences

## Summary

Exercise CommonMark 2/3-space top-level bullets and 4-space/nested fenced blocks.

## Goals

  - Two-space indented goal bullet.
   - Three-space indented goal bullet.

## Requirements

  - R001: Requirement with a 4-space indented fence and nested bullet fence.
    - Nested item

      ```json
      {\"nested\": true}
      ```

    ```text
    four-space-fenced-body
    ```
   - R002: Three-space indented requirement must not be swallowed.

## Features

### F001: Bullet fences

**Requirements:** R001, R002

## Tasks

### T001: Criterion with 4-space indented fence

**Feature:** F001
**Priority:** high
**Acceptance criteria:**
- Criterion with 4-space indented fence
    ```text
    criterion-fence-body
    ```
  - Nested check with 6-space fence
      ```yaml
      ok: true
      ```
- Second criterion must not be swallowed by the 4-space-closed fence.

### T002: Following task must still parse cleanly

**Feature:** F001
**Priority:** medium
**Acceptance criteria:**
- Subsequent task parses cleanly.
";
    let parsed = parse_prd(md).expect("indented bullets and 4-space fences must parse cleanly");
    assert!(
        parsed.notices.is_empty(),
        "2/3-space top-level bullets must not become unused notices: {:?}",
        parsed.notices
    );
    assert_eq!(parsed.goals.len(), 2);
    assert_eq!(parsed.requirements.len(), 2);
    assert!(parsed.requirements[0].text.contains("{\"nested\": true}"));
    assert!(
        parsed.requirements[0]
            .text
            .contains("four-space-fenced-body")
    );
    assert_eq!(parsed.requirements[1].id, "R002");

    assert_eq!(parsed.tasks.len(), 2);
    assert_eq!(parsed.tasks[0].acceptance_criteria.len(), 2);
    assert!(
        parsed.tasks[0].acceptance_criteria[0].contains("criterion-fence-body")
            && parsed.tasks[0].acceptance_criteria[0].contains("ok: true")
    );
    assert_eq!(
        parsed.tasks[0].acceptance_criteria[1],
        "Second criterion must not be swallowed by the 4-space-closed fence."
    );
    assert_eq!(parsed.tasks[1].id.as_str(), "T002");
}

#[test]
fn r1_f04_f05_f06_prose_digit_prefixes_fenced_intros_and_wrapped_verification_backticks() {
    let md = "\
# Project: Prose Prefixes Fenced Intros and Wrapped Verification

## Summary

Validate F04, F05, and F06 fixes.

## Goals

- Allow prose prefixes with digits and fenced intro examples.

## Requirements

Example fenced snippet in requirements intro:
```text
r1: not a malformed label
- not a bullet
```

- Rust2024: Edition 2024 is used across all workspace crates.
- React19: Frontend uses React 19 strict mode.
- RFC9110: HTTP status semantics follow RFC 9110.
- RS256: JWT signing uses RS256 when enabled.
- TLS1.3: Transport requires TLS 1.3.

## Features

Example fenced snippet in features intro:
```text
f1: not a malformed feature label
- bullet inside fence
```

### F001: Valid feature

**Requirements:** R001

## Tasks

Example fenced snippet in tasks intro:
```text
t1: not a malformed task label
- bullet inside fence
```

### T001: Wrapped verification command

**Feature:** F001
**Priority:** high
**Acceptance criteria:**
- Wrapped verification backticks are stripped after joining.
**Verification:**
- `cargo test --locked
  --workspace`
";
    let parsed = parse_prd(md).expect("prose prefixes with digits and fenced intros must parse");
    assert_eq!(parsed.requirements.len(), 5);
    assert!(parsed.requirements[0].text.starts_with("Rust2024:"));
    assert!(parsed.requirements[1].text.starts_with("React19:"));
    assert!(parsed.requirements[2].text.starts_with("RFC9110:"));
    assert!(parsed.requirements[3].text.starts_with("RS256:"));
    assert!(parsed.requirements[4].text.starts_with("TLS1.3:"));

    assert_eq!(parsed.tasks.len(), 1);
    assert_eq!(
        parsed.tasks[0].verification_commands,
        vec!["cargo test --locked --workspace".to_owned()]
    );
    assert_eq!(
        parsed.notices.len(),
        3,
        "fenced intro blocks should produce 3 notices without errors: {:?}",
        parsed.notices
    );
}

#[test]
fn r2_f02_top_level_fenced_intro_ignores_four_space_indented_backticks() {
    let md = "\
# Project: Top-Level Fenced Intro

## Summary

Verify 4-space indented backticks inside top-level fenced intros do not prematurely close fences.

## Goals

- Keep CommonMark 0..=3 space rule for top-level fences.

## Requirements

```markdown
Example snippet:
    ```
r1: still inside outer fence
- still inside outer fence
```

- R001: Real requirement after fenced intro.

## Features

```markdown
Example feature snippet:
    ```
f1: still inside outer fence
- bullet still inside outer fence
```

### F001: Real feature

**Requirements:** R001

## Tasks

```markdown
Example task snippet:
    ```
t1: still inside outer fence
- bullet still inside outer fence
```

### T001: Real task

**Feature:** F001
**Priority:** high
**Acceptance criteria:**
- Top-level fenced intro stays closed only at 0..=3 spaces.
";
    let parsed = parse_prd(md).expect("4-space indented backticks must not close top-level fence");
    assert_eq!(parsed.requirements.len(), 1);
    assert_eq!(parsed.requirements[0].id, "R001");
    assert_eq!(parsed.features.len(), 1);
    assert_eq!(parsed.tasks.len(), 1);
    assert_eq!(
        parsed.notices.len(),
        3,
        "expected 3 intro notices, got: {:?}",
        parsed.notices
    );
}

#[test]
fn r2_f03_resolving_multiline_open_question_drains_nested_bullets_paragraphs_and_fences() {
    use anvil_core::{apply_prd_decision_resolution, extract_prd_decisions};

    let md = "\
# Project: Multiline Open Question Resolution

## Summary

Resolving a multiline open question removes all nested content cleanly.

## Goals

- Leave zero orphaned sub-bullets or phantom open questions.

## Requirements

- R001: Drain full multiline open question span on resolution.

## Open Questions

- OQ001: Which serialization layout should we standardize on?
  - Option A: compact canonical JSON
  - Option B: indented canonical JSON

  Additional indented continuation paragraph explaining trade-offs.

  ```json
  {\"option\": \"A\"}
  ```
- OQ002: Should we retain legacy aliases?

## Decisions

- None yet.
";
    let before = extract_prd_decisions("PRD-oq-span", md);
    assert_eq!(before.decisions.len(), 2);
    assert_eq!(before.decisions[0].id, "OQ001");
    assert_eq!(before.decisions[1].id, "OQ002");

    let resolved =
        apply_prd_decision_resolution("PRD-oq-span", md, "OQ001", "Use compact canonical JSON.")
            .expect("resolving multiline OQ001 must succeed");

    assert!(
        !resolved.updated_markdown.contains("Option A"),
        "nested sub-bullet must be drained:\n{}",
        resolved.updated_markdown
    );
    assert!(
        !resolved
            .updated_markdown
            .contains("Additional indented continuation paragraph"),
        "blank-line-separated continuation paragraph must be drained:\n{}",
        resolved.updated_markdown
    );
    assert!(
        !resolved.updated_markdown.contains(r#"{"option": "A"}"#),
        "fenced block under resolved open question must be drained:\n{}",
        resolved.updated_markdown
    );

    let after = extract_prd_decisions("PRD-oq-span", &resolved.updated_markdown);
    assert_eq!(
        after.decisions.len(),
        1,
        "zero phantom open questions should remain, got: {:?}",
        after.decisions
    );
    assert_eq!(after.decisions[0].id, "OQ002");
}

#[test]
fn r2_f1_prd_json_encoded_len_matches_canonical_json_and_enforces_ingest_ceiling() {
    use anvil_core::{
        MAX_PRD_BYTES, MAX_PRD_ENCODED_JSON_BYTES, canonical_json_bytes, prd_json_encoded_len,
    };

    // 1. Exact byte-length parity with `canonical_json_bytes` across escapes, control chars, and UTF-8.
    let samples = [
        "",
        "plain ascii",
        "quotes \" and \\ backslashes",
        "tabs\tand\r\nnewlines\u{0008}\u{000C}",
        "controls \u{0001}\u{0002}\u{0007}\u{000B}\u{000E}\u{001F}",
        "utf8 café 🚀 日本語 — \"quoted\" \\path\\\n",
    ];
    for s in samples {
        let canonical_len = canonical_json_bytes(&s).unwrap().len();
        assert_eq!(
            prd_json_encoded_len(s),
            canonical_len,
            "mismatch for sample {s:?}"
        );
    }

    // 2. Heavy-escape PRD under MAX_PRD_BYTES (4 MiB) that exceeds MAX_PRD_ENCODED_JSON_BYTES
    //    fails closed in `parse_prd` with `PrdErrorCode::InputTooLarge`.
    let mut heavy = String::from(
        "# Project: Heavy Escapes\n\n\
         ## Summary\n\n\
         Verify encoded JSON ceiling.\n\n\
         ## Goals\n\n\
         - Fail closed on encoded overflow.\n\n\
         ## Requirements\n\n\
         - R001: Keep encoded size within event ceiling.\n\n\
         ## Appendix\n\n",
    );
    // Each `"` encodes as `\"` (2 bytes), so ~2.65 MiB raw -> ~5.3 MiB encoded > MAX_PRD_ENCODED_JSON_BYTES.
    while prd_json_encoded_len(&heavy) <= MAX_PRD_ENCODED_JSON_BYTES {
        heavy.push_str(&"\"".repeat(4096));
        heavy.push('\n');
    }
    assert!(
        heavy.len() < MAX_PRD_BYTES,
        "test fixture must be under MAX_PRD_BYTES raw ({})",
        heavy.len()
    );
    assert!(prd_json_encoded_len(&heavy) > MAX_PRD_ENCODED_JSON_BYTES);

    let err = parse_prd(&heavy).unwrap_err();
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == PrdErrorCode::InputTooLarge && d.message.contains("JSON-encoded")),
        "expected InputTooLarge for encoded JSON ceiling, got: {err:?}"
    );
}

#[test]
fn gap_new_18_prd_prerequisites_header_and_section_equivalent() {
    use anvil_core::{PrdId, parse_prd_for_id, validate_prd_prerequisites};

    let header_md = "\
# Project: Checkout Cutover

**Depends on PRDs:** v0.5-foundation, `PRD-v0.5.1-auth`, PRD-v0.5-foundation

## Summary

Roll out the new checkout flow after foundation and auth land.

## Goals

- Cut over checkout cleanly.

## Requirements

- R001: Require foundation and auth prerequisites before rollout.
";
    let section_md = "\
# Project: Checkout Cutover

## Summary

Roll out the new checkout flow after foundation and auth land.

## Prerequisites

- `v0.5-foundation`
- PRD-v0.5.1-auth
- v0.5-foundation

## Goals

- Cut over checkout cleanly.

## Requirements

- R001: Require foundation and auth prerequisites before rollout.
";
    let summary_md = "\
# Project: Checkout Cutover

## Summary

**Depends on PRDs:** PRD-v0.5-foundation, v0.5.1-auth
Roll out the new checkout flow after foundation and auth land.

## Goals

- Cut over checkout cleanly.

## Requirements

- R001: Require foundation and auth prerequisites before rollout.
";

    let parsed_header = parse_prd(header_md).unwrap();
    let parsed_section = parse_prd(section_md).unwrap();
    let parsed_summary = parse_prd(summary_md).unwrap();

    let expected = vec![
        PrdId::new("PRD-v0.5-foundation").unwrap(),
        PrdId::new("PRD-v0.5.1-auth").unwrap(),
    ];
    assert_eq!(parsed_header.prerequisites, expected);
    assert_eq!(parsed_section.prerequisites, expected);
    assert_eq!(parsed_summary.prerequisites, expected);
    assert!(
        parsed_header.notices.is_empty(),
        "header **Depends on PRDs:** must not emit unused preamble notices: {:?}",
        parsed_header.notices
    );
    assert!(
        parsed_section.notices.is_empty(),
        "## Prerequisites must not emit unrecognized section notices: {:?}",
        parsed_section.notices
    );
    assert_eq!(
        parsed_summary.summary,
        "Roll out the new checkout flow after foundation and auth land."
    );

    // Explicit None / empty declarations produce empty prerequisites and omit the JSON key.
    let none_md = "\
# Project: Standalone

**Depends on PRDs:** None

## Summary

Standalone PRD with no prerequisites.

## Goals

- Ship independently.

## Requirements

- R001: Stay backwards compatible.
";
    let parsed_none = parse_prd(none_md).unwrap();
    assert!(parsed_none.prerequisites.is_empty());
    let backtick_none_md =
        none_md.replace("**Depends on PRDs:** None", "**Depends on PRDs:** `None`");
    let parsed_backtick_none = parse_prd(&backtick_none_md).unwrap();
    assert!(
        parsed_backtick_none.prerequisites.is_empty(),
        "backticked `None` must not parse as PRD-None: {:?}",
        parsed_backtick_none.prerequisites
    );
    let serialized = serde_json::to_string(&parsed_none).unwrap();
    assert!(
        !serialized.contains("\"prerequisites\""),
        "empty prerequisites must be omitted from ParsedPrd JSON: {serialized}"
    );

    // Invalid PRD IDs fail offline with InvalidId naming the offending entry and 1-based line.
    let bad_md = "\
# Project: Bad Prereqs

**Depends on PRDs:** v0..5-bad, ../escape, bad id

## Summary

Invalid prerequisites.

## Goals

- Reject malformed IDs offline.

## Requirements

- R001: Reject invalid prerequisite entries.
";
    let err = parse_prd(bad_md).unwrap_err();
    assert_eq!(err.diagnostics.len(), 3);
    for (diag, needle) in err
        .diagnostics
        .iter()
        .zip(["v0..5-bad", "../escape", "bad id"])
    {
        assert_eq!(diag.code, PrdErrorCode::InvalidId);
        assert_eq!(diag.line, 3);
        assert!(
            diag.message.contains(needle),
            "diagnostic should name offending entry {needle:?}: {diag:?}"
        );
    }

    // Self-dependency rejected offline by parse_prd_for_id / validate_prd_prerequisites.
    let self_id = PrdId::new("PRD-v0.5-foundation").unwrap();
    let self_err = parse_prd_for_id(&self_id, header_md).unwrap_err();
    assert_eq!(self_err.diagnostics.len(), 1);
    assert_eq!(self_err.diagnostics[0].code, PrdErrorCode::SelfDependency);
    assert!(
        self_err.diagnostics[0]
            .message
            .contains("PRD-v0.5-foundation")
    );
    assert!(validate_prd_prerequisites(&PrdId::new("PRD-other").unwrap(), &expected).is_ok());
}

#[test]
fn gap_plan_1_wrapped_and_nested_bullets_preserve_full_text() {
    let md = "\
# Project: Gap PLAN-1 Wrapped Bullets

## Summary

Preserve wrapped continuation lines and nested bullet points without truncation.

## Goals

- Keep the first line of a goal
  together with its wrapped second line
  - and preserve nested sub-bullets verbatim.

## Requirements

- R001: Preserve every continuation line of a requirement
  including the second wrapped line
  - plus nested acceptance detail underneath.

## Features

### F001: Wrapped Parser

**Requirements:** R001

## Tasks

### T001: Parse wrapped acceptance criteria

**Feature:** F001
**Priority:** high
**Acceptance criteria:**
- First acceptance line
  continues on the second line
  - with a nested bullet item.
**Verification:**
- `cargo test`
";
    let parsed = parse_prd(md).expect("wrapped and nested bullets should parse cleanly");
    assert_eq!(parsed.goals.len(), 1);
    assert!(parsed.goals[0].contains("wrapped second line"));
    assert!(parsed.goals[0].contains("nested sub-bullets verbatim"));

    assert_eq!(parsed.requirements.len(), 1);
    assert!(parsed.requirements[0].text.contains("second wrapped line"));
    assert!(
        parsed.requirements[0]
            .text
            .contains("nested acceptance detail underneath")
    );

    assert_eq!(parsed.tasks.len(), 1);
    assert_eq!(parsed.tasks[0].acceptance_criteria.len(), 1);
    assert!(parsed.tasks[0].acceptance_criteria[0].contains("continues on the second line"));
    assert!(parsed.tasks[0].acceptance_criteria[0].contains("nested bullet item"));
}

#[test]
fn gap_chk_6_malformed_ids_rejected_without_renumbering() {
    let md = "\
# Project: Gap CHK-6 Malformed IDs

## Summary

Reject malformed requirement, feature, and task IDs instead of silently renumbering them.

## Goals

- Fail closed with line-numbered diagnostics on malformed IDs.

## Requirements

- R001a: Suffixed requirement ID must be rejected.

## Features

### F01: Two-digit feature ID must be rejected

**Requirements:** R001a

## Tasks

### T1: Single-digit task ID must be rejected

**Feature:** F01
**Priority:** high
";
    let err = parse_prd(md).expect_err("malformed IDs must be rejected without renumbering");
    assert!(
        !err.diagnostics.is_empty(),
        "expected structured diagnostics for malformed IDs"
    );
    assert!(
        err.diagnostics
            .iter()
            .any(|d| d.code == PrdErrorCode::InvalidId && d.line > 0),
        "expected at least one line-numbered InvalidId diagnostic: {:?}",
        err.diagnostics
    );
}

#[test]
fn gap_new_2_dotted_prd_ids_parse_and_preserve_dot_vs_dash() {
    use anvil_core::PrdId;

    let dotted = PrdId::new("PRD-v0.5-plan-fidelity").expect("dotted PRD ID must be accepted");
    let dashed = PrdId::new("PRD-v0-5-plan-fidelity").expect("dashed PRD ID must be accepted");
    let multi_dot = PrdId::new("PRD-v0.5.1-cutover").expect("multi-dot PRD ID must be accepted");

    assert_ne!(
        dotted, dashed,
        "dotted and dashed PRD IDs must remain distinct"
    );
    assert_eq!(dotted.as_str(), "PRD-v0.5-plan-fidelity");
    assert_eq!(dashed.as_str(), "PRD-v0-5-plan-fidelity");
    assert_eq!(multi_dot.as_str(), "PRD-v0.5.1-cutover");

    for bad in ["PRD-..", "PRD-.hidden", "PRD-v0..5-bad", "PRD-bad/id"] {
        assert!(
            PrdId::new(bad).is_err(),
            "unsafe PRD ID {bad:?} must be rejected"
        );
    }
}

#[test]
fn gap_new_3_prose_under_tasks_heading_does_not_block_prd_load() {
    let md = "\
# Project: Gap NEW-3 Prose Under Tasks Heading

## Summary

Allow introductory prose directly under `## Tasks` without blocking PRD loading.

## Goals

- Keep PRD loading resilient to narrative overview paragraphs under Tasks.

## Requirements

- R001: Introductory prose under `## Tasks` does not fail parsing.

## Features

### F001: Task Loader

**Requirements:** R001

## Tasks

Tasks below execute in dependency order and cover the core milestone scope.

### T001: First task after prose

**Feature:** F001
**Priority:** high
**Acceptance criteria:**
- Loads cleanly after prose paragraph.
**Verification:**
- `cargo test`
";
    let parsed = parse_prd(md).expect("prose under `## Tasks` must not block PRD load");
    assert_eq!(parsed.tasks.len(), 1);
    assert_eq!(parsed.tasks[0].id, TaskId::new("T001").unwrap());
    assert!(
        !parsed.notices.is_empty(),
        "expected a non-blocking parse notice for prose under `## Tasks`"
    );
}

#[test]
fn t181_verification_coverage_suffix_parses_separately_and_preserves_command() {
    use anvil_core::split_verification_coverage_suffix;

    let (cmd, covers) =
        split_verification_coverage_suffix("`cargo test --locked -p anvil-core` (covers 1, 3)");
    assert_eq!(cmd, "cargo test --locked -p anvil-core");
    assert_eq!(covers, vec![1, 3]);

    // Shell commands ending in `)` without `covers` must never be altered.
    let (shell_cmd, shell_covers) =
        split_verification_coverage_suffix(r#"`sh -c "(test -f Cargo.toml)"`"#);
    assert_eq!(shell_cmd, r#"sh -c "(test -f Cargo.toml)""#);
    assert!(shell_covers.is_empty());

    let (py_cmd, py_covers) = split_verification_coverage_suffix(r#"python3 -c "print(1)""#);
    assert_eq!(py_cmd, r#"python3 -c "print(1)""#);
    assert!(py_covers.is_empty());

    // Case-insensitive + range syntax + colon form.
    let (range_cmd, range_covers) =
        split_verification_coverage_suffix("`cargo test --locked` (Covers: 1-2, 4)");
    assert_eq!(range_cmd, "cargo test --locked");
    assert_eq!(range_covers, vec![1, 2, 4]);

    // Cumulative index expansion across repeated ranges must be bounded (`F001`).
    let repeated_ranges = format!("`cargo test` (covers {})", ["1-600", "1-600"].join(", "));
    let (_, bounded_covers) = split_verification_coverage_suffix(&repeated_ranges);
    assert!(
        bounded_covers.is_empty(),
        "cumulative range expansion exceeding cap must be rejected"
    );

    let md = "\
# Project: T181 Coverage Parsing

## Summary

Parse `(covers ...)` suffixes separately from executable verification commands.

## Goals

- Keep commands unchanged while recording covered acceptance criteria.

## Requirements

- R001: Parse optional `(covers 1, 3)` suffixes on verification bullets.

## Features

### F001: Coverage Annotations

**Requirements:** R001

## Tasks

### T001: Parse coverage marks cleanly

**Feature:** F001
**Priority:** medium
**Acceptance criteria:**
- Criterion one is verified.
- Criterion two is not yet covered.
- Criterion three is verified.
**Verification:**
- `cargo test --locked -p anvil-core --test prd_parser_tdd` (covers 1, 3)
- `sh -c \"(test -f Cargo.toml)\"`
- `cargo test --locked -p anvil-core --test planning_tdd` (covers 0, 99)
";

    let parsed = parse_prd(md).expect("PRD with coverage annotations must parse cleanly");
    assert_eq!(parsed.tasks.len(), 1);
    let task = &parsed.tasks[0];
    assert_eq!(
        task.verification_commands,
        vec![
            "cargo test --locked -p anvil-core --test prd_parser_tdd".to_owned(),
            "sh -c \"(test -f Cargo.toml)\"".to_owned(),
            "cargo test --locked -p anvil-core --test planning_tdd".to_owned(),
        ]
    );
    assert_eq!(task.verification_checks.len(), 3);
    assert_eq!(task.verification_checks[0].covers, vec![1, 3]);
    assert!(task.verification_checks[0].line > 0);
    assert!(task.verification_checks[1].covers.is_empty());
    // Out-of-range indices (0, 99) are dropped from valid `covers` and reported via a parse notice.
    assert!(task.verification_checks[2].covers.is_empty());
    assert!(
        parsed
            .notices
            .iter()
            .any(|n| n.message.contains("out-of-range criterion index (0, 99)")),
        "expected out-of-range coverage notice, got: {:?}",
        parsed.notices
    );
}
