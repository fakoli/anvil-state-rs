#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod config_security {
    use std::borrow::Cow;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;
    use std::time::{Duration, Instant};

    use anvil_core::{
        AnvilConfig, ConfigError, ConfigLayer, ConfigLoadOptions, GitProvenanceChecker,
        MAX_CONFIG_BYTES, MAX_YAML_NESTING_DEPTH, ProjectId, REDACTED, REDACTED_DEPTH_LIMIT,
        RepoProvenanceChecker, StateLayout, YamlLimits, YamlReferenceKind, contains_secret_literal,
        is_sensitive_key, load_config, load_config_layer_from_path, load_config_layer_from_str,
        load_config_with_checker, merge_config_layers, parse_bounded_yaml,
        parse_bounded_yaml_default, read_bounded_utf8_file, redact_json_value,
        redact_json_value_with_max_depth, redact_text, redact_text_cow, resolve_global_config_path,
        validate_yaml_events,
    };
    use proptest::prelude::*;
    use serde_json::{Value, json};

    #[test]
    fn reduced_config_rejects_retired_settings_at_the_key_line() {
        for key in [
            "unexpected_knob",
            "keys_dir",
            "trust_list_path",
            "evidence_gate",
            "max_claim_age_secs",
            "default_heartbeat_secs",
            "lease_warning_secs",
            "worktree_isolation",
            "merge_check",
            "max_output_bytes",
            "auto_expand_threshold",
            "fast_lane_complexity_max",
            "fast_lane_blast_radius_max",
            "review_tier_max_min",
            "review_tier_light_risk_max",
            "credentials_path",
            "secrets_dir",
            "llm_allow_api",
            "llm_base_url",
        ] {
            let yaml = format!(
                "# {key}: ignored\r\nproject_name: '{key}: example'\r\n\r\n'{key}':\r\n  null\r\n"
            );
            let error = load_config_layer_from_str(&yaml, YamlLimits::default())
                .expect_err(key)
                .to_string();
            assert!(
                error.contains(key) && error.contains("line 4"),
                "{key}: {error}"
            );
        }
        let (yaml, key) = (
            "{project_name: foo,\n review_tier_max_min: 2}",
            "review_tier_max_min",
        );
        let error = load_config_layer_from_str(yaml, YamlLimits::default())
            .expect_err(key)
            .to_string();
        assert!(
            error.contains(key) && error.contains("line 2"),
            "{key}: {error}"
        );
    }

    #[test]
    fn reduced_config_resolves_only_retained_settings() {
        let yaml = r#"
project_id: sample
project_name: Sample Project
state_layout: local
hub_project: shared-hub-app
host_id: node-01
require_pushed_commit: true
default_lease_secs: 60
max_command_timeout_secs: 120
worktree_setup_commands: ["cargo fetch"]
capture_evidence: false
review_command: "my-reviewer --check"
review_scope: all
check_env: ["RUST_LOG"]
closing_reviewer: "claude claude-fable-5-2 high"
pr_status: true
server: "https://hub.example.test"
api_key_file: "/etc/anvil/hub.key"
api_key_env: "ANVIL_RS_API_KEY"
"#;
        let layer = load_config_layer_from_str(yaml, YamlLimits::default()).unwrap();
        let empty = ConfigLayer::default();
        let resolved = merge_config_layers(&layer, &empty, &empty).unwrap();
        let actual = serde_json::to_value(resolved).unwrap();
        let input: Value = parse_bounded_yaml_default(yaml).unwrap();
        assert_eq!(
            actual.as_object().unwrap().len(),
            input.as_object().unwrap().len()
        );
        for (key, value) in input.as_object().unwrap() {
            assert_eq!(&actual[key], value, "{key}");
        }
    }

    // ========================================================================
    // 1. Supply-Chain Guard: Pure-Rust serde-saphyr 3.x Only (Zero Banned Crates)
    // ========================================================================

    #[test]
    fn cargo_lock_uses_serde_saphyr_3_and_contains_zero_banned_yaml_crates() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let lock_path = manifest_dir
            .parent()
            .and_then(Path::parent)
            .expect("workspace root")
            .join("Cargo.lock");
        let lock_text = fs::read_to_string(&lock_path)
            .expect("Cargo.lock must be readable")
            .replace("\r\n", "\n");

        assert!(
            lock_text.contains("name = \"serde-saphyr\"\nversion = \"3."),
            "Cargo.lock must pin pure-Rust serde-saphyr 3.x"
        );

        for banned in ["serde_yaml", "serde_yml", "serde_yaml_ng", "serde_norway"] {
            let needle = format!("name = \"{banned}\"");
            assert!(
                !lock_text.contains(&needle),
                "banned/unsound YAML crate `{banned}` found in Cargo.lock"
            );
        }
    }

    // ========================================================================
    // 2. YAML Alias / Anchor / Merge Key DoS Refusal
    // ========================================================================

    #[test]
    fn yaml_alias_bombs_anchors_and_merge_keys_fail_closed() {
        // Classic exponential Billion Laughs alias bomb
        let billion_laughs = r#"
a: &a ["lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol"]
b: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]
c: &c [*b, *b, *b, *b, *b, *b, *b, *b, *b]
d: &d [*c, *c, *c, *c, *c, *c, *c, *c, *c]
e: &e [*d, *d, *d, *d, *d, *d, *d, *d, *d]
"#;
        let err = load_config_layer_from_str(billion_laughs, YamlLimits::default()).unwrap_err();
        assert!(
            matches!(err, ConfigError::YamlAliasOrAnchorForbidden { .. }),
            "expected YamlAliasOrAnchorForbidden, got {err:?}"
        );

        // Simple anchor + alias reuse
        let simple_alias = "default_lease_secs: &lease 3600\nmax_claim_age_secs: *lease\n";
        let err = load_config_layer_from_str(simple_alias, YamlLimits::default()).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::YamlAliasOrAnchorForbidden {
                kind: YamlReferenceKind::Anchor,
                ..
            }
        ));

        // Standalone unresolved alias (*name) without any anchor
        let unresolved_alias = "project_name: *missing_anchor\n";
        let err = load_config_layer_from_str(unresolved_alias, YamlLimits::default()).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::YamlAliasOrAnchorForbidden {
                kind: YamlReferenceKind::Alias,
                ..
            }
        ));

        // Unused anchor (&name) without alias
        let unused_anchor = "project_name: &unused \"anvil\"\n";
        let err = load_config_layer_from_str(unused_anchor, YamlLimits::default()).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::YamlAliasOrAnchorForbidden {
                kind: YamlReferenceKind::Anchor,
                ..
            }
        ));

        // YAML merge key (`<<`)
        let merge_key = "<<:\n  default_lease_secs: 600\n";
        let err = load_config_layer_from_str(merge_key, YamlLimits::default()).unwrap_err();
        assert!(
            matches!(err, ConfigError::MergeKeyForbidden { .. }),
            "expected MergeKeyForbidden, got {err:?}"
        );

        // Literal `&` and `*` inside quoted strings MUST still succeed (proves event-layer check)
        let quoted_symbols = "project_name: \"R&D *core* team\"\n";
        let layer = load_config_layer_from_str(quoted_symbols, YamlLimits::default()).unwrap();
        assert_eq!(layer.project_name.as_deref(), Some("R&D *core* team"));
    }

    // ========================================================================
    // 3. Nesting Depth Ceiling (<= 32) & Level-33 Bomb Regressions
    // ========================================================================

    fn build_nested_block_map(depth: usize) -> String {
        let mut out = String::new();
        for level in 0..depth {
            for _ in 0..level {
                out.push_str("  ");
            }
            if level + 1 == depth {
                out.push_str(&format!("k{level}: 1\n"));
            } else {
                out.push_str(&format!("k{level}:\n"));
            }
        }
        out
    }

    fn build_nested_flow_seq(depth: usize) -> String {
        let mut out = String::with_capacity(depth * 2 + 1);
        for _ in 0..depth {
            out.push('[');
        }
        out.push('1');
        for _ in 0..depth {
            out.push(']');
        }
        out
    }

    fn build_nested_flow_map(depth: usize) -> String {
        let mut out = String::new();
        for level in 0..depth {
            out.push_str(&format!("{{k{level}: "));
        }
        out.push('1');
        for _ in 0..depth {
            out.push('}');
        }
        out
    }

    #[test]
    fn yaml_nesting_depth_accepts_level_32_and_rejects_level_33_and_deep_bombs() {
        assert_eq!(MAX_YAML_NESTING_DEPTH, 32);

        // Block mapping: depth 32 succeeds, depth 33 fails closed
        let block_32 = build_nested_block_map(32);
        assert!(parse_bounded_yaml_default::<Value>(&block_32).is_ok());

        let block_33 = build_nested_block_map(33);
        let err = parse_bounded_yaml_default::<Value>(&block_33).unwrap_err();
        assert!(
            matches!(
                err,
                ConfigError::NestingDepthExceeded {
                    limit: 32,
                    observed: 33
                }
            ),
            "expected NestingDepthExceeded(32, 33) for block_33, got {err:?}"
        );

        // Flow sequence: depth 32 succeeds, depth 33 fails closed
        let flow_seq_32 = build_nested_flow_seq(32);
        assert!(parse_bounded_yaml_default::<Value>(&flow_seq_32).is_ok());

        let flow_seq_33 = build_nested_flow_seq(33);
        let err = parse_bounded_yaml_default::<Value>(&flow_seq_33).unwrap_err();
        assert!(
            matches!(err, ConfigError::NestingDepthExceeded { limit: 32, .. }),
            "expected NestingDepthExceeded for flow_seq_33, got {err:?}"
        );

        // Flow mapping: depth 32 succeeds, depth 33 fails closed
        let flow_map_32 = build_nested_flow_map(32);
        assert!(parse_bounded_yaml_default::<Value>(&flow_map_32).is_ok());

        let flow_map_33 = build_nested_flow_map(33);
        let err = parse_bounded_yaml_default::<Value>(&flow_map_33).unwrap_err();
        assert!(
            matches!(err, ConfigError::NestingDepthExceeded { limit: 32, .. }),
            "expected NestingDepthExceeded for flow_map_33, got {err:?}"
        );

        // Mixed block (20) + flow (13) = 33 levels fails closed
        let mut mixed = String::new();
        for level in 0..20 {
            for _ in 0..level {
                mixed.push_str("  ");
            }
            if level == 19 {
                mixed.push_str("leaf: ");
                mixed.push_str(&build_nested_flow_seq(13));
                mixed.push('\n');
            } else {
                mixed.push_str(&format!("b{level}:\n"));
            }
        }
        let err = parse_bounded_yaml_default::<Value>(&mixed).unwrap_err();
        assert!(
            matches!(err, ConfigError::NestingDepthExceeded { limit: 32, .. }),
            "expected NestingDepthExceeded for mixed depth-33, got {err:?}"
        );

        // Tighter custom limit (max_depth: 4) enforced; invalid max_depth (0 or > 32) rejected
        let tight = YamlLimits {
            max_depth: 4,
            ..YamlLimits::default()
        };
        assert!(parse_bounded_yaml::<Value>(&build_nested_flow_seq(4), tight).is_ok());
        assert!(matches!(
            parse_bounded_yaml::<Value>(&build_nested_flow_seq(5), tight),
            Err(ConfigError::NestingDepthExceeded { limit: 4, .. })
        ));
        assert!(matches!(
            parse_bounded_yaml::<Value>(
                "a: 1\n",
                YamlLimits {
                    max_depth: 33,
                    ..YamlLimits::default()
                }
            ),
            Err(ConfigError::InvalidValue {
                field: "max_depth",
                ..
            })
        ));
        assert!(matches!(
            parse_bounded_yaml::<Value>(
                "a: 1\n",
                YamlLimits {
                    max_depth: 0,
                    ..YamlLimits::default()
                }
            ),
            Err(ConfigError::InvalidValue {
                field: "max_depth",
                ..
            })
        ));

        // Extreme 10,000-level nesting bomb must fail fast without stack overflow
        let extreme_bomb = build_nested_flow_seq(10_000);
        let start = Instant::now();
        let err = parse_bounded_yaml_default::<Value>(&extreme_bomb).unwrap_err();
        assert!(
            matches!(err, ConfigError::NestingDepthExceeded { limit: 32, .. }),
            "expected NestingDepthExceeded for 10k bomb, got {err:?}"
        );
        assert!(
            start.elapsed() < Duration::from_millis(500),
            "deep nesting bomb should fail immediately, took {:?}",
            start.elapsed()
        );
    }

    // ========================================================================
    // 4. Non-Standard YAML Tags, Duplicate Keys, Multi-Doc, Strict Schema
    // ========================================================================

    #[test]
    fn non_standard_yaml_tags_are_refused_while_core_schema_tags_work() {
        let forbidden_tag_docs = [
            ("!!omap", "project_name: !!omap [ a: 1 ]\n"),
            ("!!pairs", "project_name: !!pairs [ a: 1 ]\n"),
            ("!!set", "project_name: !!set { a: null }\n"),
            ("!!binary", "project_name: !!binary SGVsbG8=\n"),
            ("!!timestamp", "project_name: !!timestamp 2026-12-08\n"),
            ("!!merge", "!!merge \"<<\": { default_lease_secs: 600 }\n"),
            ("!!value", "!!value \"=\": 1\n"),
            ("!custom", "project_name: !custom evil\n"),
            ("!include", "project_name: !include /etc/passwd\n"),
            ("bare !", "project_name: ! raw\n"),
            (
                "!!python/object",
                "project_name: !!python/object/apply:os.system [\"id\"]\n",
            ),
            (
                "custom %TAG",
                "%TAG !e! tag:example.test,2026:\n---\nproject_name: !e!exploit payload\n",
            ),
        ];

        for (label, doc) in forbidden_tag_docs {
            let err = load_config_layer_from_str(doc, YamlLimits::default()).unwrap_err();
            assert!(
                matches!(err, ConfigError::UnsupportedYamlTag { .. }),
                "tag case `{label}` should fail with UnsupportedYamlTag, got {err:?}"
            );
        }

        // Standard YAML 1.2 Core Schema tags are accepted
        let core_tagged = r#"
project_name: !!str "Anvil Core"
default_lease_secs: !!int 7200
capture_evidence: !!bool true
"#;
        let layer = load_config_layer_from_str(core_tagged, YamlLimits::default()).unwrap();
        assert_eq!(layer.project_name.as_deref(), Some("Anvil Core"));
        assert_eq!(layer.default_lease_secs, Some(7200));
        assert_eq!(layer.capture_evidence, Some(true));
    }

    #[test]
    fn duplicate_keys_multi_doc_unknown_fields_and_yaml11_bools_fail_closed() {
        // Duplicate key
        let dup = "default_lease_secs: 600\ndefault_lease_secs: 1200\n";
        let err = load_config_layer_from_str(dup, YamlLimits::default()).unwrap_err();
        assert!(
            matches!(err, ConfigError::DuplicateKey { .. }),
            "expected DuplicateKey, got {err:?}"
        );

        // Multi-document YAML
        let multi = "project_name: first\n---\nproject_name: second\n";
        let err = load_config_layer_from_str(multi, YamlLimits::default()).unwrap_err();
        assert!(
            matches!(err, ConfigError::MultipleDocumentsForbidden),
            "expected MultipleDocumentsForbidden, got {err:?}"
        );

        // Unknown field denied via #[serde(deny_unknown_fields)]
        let unknown = "project_name: ok\nunexpected_knob: true\n";
        assert!(load_config_layer_from_str(unknown, YamlLimits::default()).is_err());

        // Strict YAML 1.2 booleans reject YAML 1.1 `yes`/`no`/`on`/`off`
        let yaml11_bool = "capture_evidence: yes\n";
        assert!(load_config_layer_from_str(yaml11_bool, YamlLimits::default()).is_err());

        // Non-finite floats are rejected
        let nan_doc = "x: .nan\n";
        assert!(parse_bounded_yaml_default::<Value>(nan_doc).is_err());

        // Event, node, and scalar-byte budget breaches fail closed cleanly
        let tight_nodes = YamlLimits {
            max_nodes: 3,
            ..YamlLimits::default()
        };
        assert!(matches!(
            parse_bounded_yaml::<Value>("a: 1\nb: 2\nc: 3\n", tight_nodes),
            Err(ConfigError::BudgetExceeded { .. })
        ));
        let tight_scalars = YamlLimits {
            max_scalar_bytes: 8,
            ..YamlLimits::default()
        };
        assert!(matches!(
            parse_bounded_yaml::<Value>("project_name: \"0123456789abcdef\"\n", tight_scalars),
            Err(ConfigError::BudgetExceeded { .. })
        ));
        let tight_events = YamlLimits {
            max_events: 4,
            ..YamlLimits::default()
        };
        assert!(matches!(
            parse_bounded_yaml::<Value>("a: 1\nb: 2\n", tight_events),
            Err(ConfigError::BudgetExceeded { .. })
        ));

        // Empty / comment-only / BOM / null / explicit doc-start empty documents parse cleanly
        for empty_doc in [
            "",
            "   \n# comment\n",
            "\u{FEFF}# bom comment\n",
            "---\n",
            "null\n",
        ] {
            let layer = load_config_layer_from_str(empty_doc, YamlLimits::default()).unwrap();
            assert_eq!(layer, ConfigLayer::default());
        }
    }

    // ========================================================================
    // 5. Bounded File Reads, Non-Regular Files, & Secret-Redacted Parse Errors
    // ========================================================================

    #[test]
    fn bounded_file_read_enforces_byte_cap_utf8_regular_file_and_redacts_errors() {
        // String byte cap exact boundary
        let exact = format!("#{}\n", "a".repeat(MAX_CONFIG_BYTES - 2));
        assert_eq!(exact.len(), MAX_CONFIG_BYTES);
        assert!(validate_yaml_events(&exact, YamlLimits::default()).is_ok());

        let over = format!("#{}\n", "a".repeat(MAX_CONFIG_BYTES - 1));
        assert_eq!(over.len(), MAX_CONFIG_BYTES + 1);
        let err = validate_yaml_events(&over, YamlLimits::default()).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::InputTooLarge {
                limit: MAX_CONFIG_BYTES,
                ..
            }
        ));

        // Disk file > MAX_CONFIG_BYTES fails closed without reading full file
        let dir = tempfile::tempdir().unwrap();
        let big_file = dir.path().join("huge.yaml");
        fs::write(&big_file, vec![b' '; MAX_CONFIG_BYTES + 4096]).unwrap();
        let err = read_bounded_utf8_file(&big_file, YamlLimits::default()).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::InputTooLarge {
                limit: MAX_CONFIG_BYTES,
                observed,
            } if observed == MAX_CONFIG_BYTES + 1
        ));

        // Directory is refused as NotRegularFile
        let err = read_bounded_utf8_file(dir.path(), YamlLimits::default()).unwrap_err();
        assert!(matches!(err, ConfigError::NotRegularFile { .. }));

        // Invalid UTF-8 is refused
        let bad_utf8 = dir.path().join("bad-utf8.yaml");
        fs::write(&bad_utf8, [0xFF, 0xFE, 0x00, 0x80]).unwrap();
        let err = read_bounded_utf8_file(&bad_utf8, YamlLimits::default()).unwrap_err();
        assert!(matches!(err, ConfigError::InvalidUtf8 { .. }));

        // On Unix, a FIFO (named pipe) must fail immediately via O_NONBLOCK without hanging
        #[cfg(unix)]
        {
            let fifo_path = dir.path().join("pipe.yaml");
            let status = Command::new("mkfifo").arg(&fifo_path).status();
            if status.is_ok_and(|s| s.success()) {
                let start = Instant::now();
                let err = read_bounded_utf8_file(&fifo_path, YamlLimits::default()).unwrap_err();
                assert!(
                    matches!(
                        err,
                        ConfigError::NotRegularFile { .. } | ConfigError::Io { .. }
                    ),
                    "FIFO should fail immediately, got {err:?}"
                );
                assert!(
                    start.elapsed() < Duration::from_secs(1),
                    "FIFO open must never block, took {:?}",
                    start.elapsed()
                );
            }
        }

        // Parse errors and unsupported-tag diagnostics must NOT leak embedded secrets
        let secret = "ghp_superSecretTokenValue9876543210";
        let bad_yaml_with_secret = format!("default_lease_secs: {secret}\n");
        let err =
            load_config_layer_from_str(&bad_yaml_with_secret, YamlLimits::default()).unwrap_err();
        let msg = err.to_string();
        assert!(
            !msg.contains(secret),
            "config parse error must never leak raw secrets: {msg}"
        );
        let tagged_secret = format!("project_name: !{secret} value\n");
        let err = load_config_layer_from_str(&tagged_secret, YamlLimits::default()).unwrap_err();
        assert!(matches!(err, ConfigError::UnsupportedYamlTag { .. }));
        assert!(
            !err.to_string().contains(secret),
            "unsupported tag error must never leak raw secrets: {err}"
        );
    }

    // ========================================================================
    // 6. Strict Config Precedence (CLI > project > global > default) & Validation
    // ========================================================================

    #[test]
    fn config_precedence_is_strictly_cli_over_project_over_global_over_default() {
        // Pure global config path precedence: ANVIL_GLOBAL_CONFIG > XDG_CONFIG_HOME > HOME
        assert_eq!(
            resolve_global_config_path(Some("~/custom.yaml"), Some("/xdg"), Some("/home/op")),
            Some(PathBuf::from("/home/op/custom.yaml"))
        );
        assert_eq!(
            resolve_global_config_path(None, Some("/xdg"), Some("/home/op")),
            Some(PathBuf::from("/xdg/anvil/config.yaml"))
        );
        assert_eq!(
            resolve_global_config_path(Some("   "), Some(""), Some("/home/op")),
            Some(PathBuf::from("/home/op/.config/anvil/config.yaml"))
        );

        let dir = tempfile::tempdir().unwrap();
        let global_file = dir.path().join("global.yaml");
        let project_file = dir.path().join("project.yaml");

        fs::write(
            &global_file,
            r#"
project_name: "Global Name"
default_lease_secs: 7200
max_command_timeout_secs: 120
capture_evidence: true
review_command: "anvil-review --base main"
review_scope: all
"#,
        )
        .unwrap();

        fs::write(
            &project_file,
            r#"
project_id: anvil-state-rs
project_name: "Project Name"
default_lease_secs: 3600
capture_evidence: false
"#,
        )
        .unwrap();

        let cli_overrides = ConfigLayer {
            default_lease_secs: Some(1800),
            ..ConfigLayer::default()
        };

        let cfg = load_config(&ConfigLoadOptions {
            global_path: Some(&global_file),
            project_path: Some(&project_file),
            cli_overrides,
            limits: YamlLimits::default(),
            require_project_file: true,
        })
        .unwrap();

        // CLI > project > global > default
        assert_eq!(cfg.default_lease_secs, 1800); // CLI beat project (3600) and global (7200)
        assert_eq!(cfg.project_name.as_deref(), Some("Project Name")); // project beat global
        assert_eq!(
            cfg.project_id,
            Some(ProjectId::new("anvil-state-rs").unwrap())
        );
        assert!(!cfg.capture_evidence); // project beat global
        assert_eq!(cfg.max_command_timeout_secs, 120); // inherited from global
        assert_eq!(
            cfg.review_command.as_deref(),
            Some("anvil-review --base main")
        );
        assert_eq!(cfg.review_scope, "all");
        assert_eq!(cfg.state_layout, StateLayout::Home); // default

        // Empty/comment-only config resolves cleanly to defaults
        let empty_file = dir.path().join("empty.yaml");
        fs::write(&empty_file, "# comment only\n\n").unwrap();
        let default_cfg = load_config(&ConfigLoadOptions {
            global_path: Some(&dir.path().join("missing-global.yaml")),
            project_path: Some(&empty_file),
            cli_overrides: ConfigLayer::default(),
            limits: YamlLimits::default(),
            require_project_file: true,
        })
        .unwrap();
        assert_eq!(default_cfg, AnvilConfig::default());

        // Missing required project config returns FileNotFound
        let err = load_config(&ConfigLoadOptions {
            global_path: None,
            project_path: Some(&dir.path().join("does-not-exist.yaml")),
            cli_overrides: ConfigLayer::default(),
            limits: YamlLimits::default(),
            require_project_file: true,
        })
        .unwrap_err();
        assert!(matches!(err, ConfigError::FileNotFound { .. }));
    }

    #[test]
    fn config_validation_rejects_secret_literals_and_invalid_bounds() {
        // Secret literal in `worktree_setup_commands` must be refused
        let bad_cmd = ConfigLayer {
            worktree_setup_commands: Some(vec![
                "curl -H 'Authorization: Bearer secret1234567890' https://example.test".to_owned(),
            ]),
            ..ConfigLayer::default()
        };
        let err = merge_config_layers(&ConfigLayer::default(), &ConfigLayer::default(), &bad_cmd)
            .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::InvalidValue {
                field: "worktree_setup_commands",
                ..
            }
        ));

        // Putting a secret literal into `review_command` must be refused
        let bad_review_secret = ConfigLayer {
            review_command: Some("review --token ghp_1234567890abcdef".to_owned()),
            ..ConfigLayer::default()
        };
        let err = merge_config_layers(
            &ConfigLayer::default(),
            &ConfigLayer::default(),
            &bad_review_secret,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::InvalidValue {
                field: "review_command",
                ..
            }
        ));

        // `review_command` containing control or Unicode bidi characters must be refused (`@rev-security` #5)
        let bad_review_cmd = ConfigLayer {
            review_command: Some("review \u{202E}--ok".to_owned()),
            ..ConfigLayer::default()
        };
        let err = merge_config_layers(
            &ConfigLayer::default(),
            &ConfigLayer::default(),
            &bad_review_cmd,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::InvalidValue {
                field: "review_command",
                ..
            }
        ));

        // T102: valid closing_reviewer triples pass; unknown program/effort list permitted values.
        for good in [
            "claude claude-fable-5-2 high",
            "codex gpt-6-astra xhigh",
            "agy gemini-4-neon medium",
            "pi claude-fable-5-2 low",
        ] {
            let spec = anvil_core::ClosingReviewerSpec::parse(good).unwrap();
            assert!(!spec.program.is_empty() && !spec.model.is_empty() && !spec.effort.is_empty());
        }

        let bad_prog = anvil_core::ClosingReviewerSpec::parse("evil-cli some-model high")
            .unwrap_err()
            .to_string();
        assert!(bad_prog.contains("claude") && bad_prog.contains("codex"));
        assert!(bad_prog.contains("agy") && bad_prog.contains("pi"));

        let bad_effort = anvil_core::ClosingReviewerSpec::parse("claude claude-fable-5-2 turbo")
            .unwrap_err()
            .to_string();
        assert!(bad_effort.contains("low") && bad_effort.contains("medium"));
        assert!(bad_effort.contains("high") && bad_effort.contains("xhigh"));

        for bad_spec in [
            "",
            "claude only-two",
            "claude --flag-inject high",
            "claude https://evil.example.test/m high",
            "claude ghp_123456789012345678901234567890123456 high",
        ] {
            assert!(
                anvil_core::ClosingReviewerSpec::parse(bad_spec).is_err(),
                "expected closing_reviewer {bad_spec:?} to fail validation"
            );
        }
    }

    // ========================================================================
    // 7. Git-Tracked Config Refusal of Secret/Key Path Redirects & Symlink Escapes
    // ========================================================================

    fn run_git(dir: &Path, args: &[&str]) {
        let out = Command::new("git")
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "Anvil Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.test")
            .env("GIT_COMMITTER_NAME", "Anvil Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.test")
            .args(args)
            .output()
            .expect("git must be installed");
        assert!(
            out.status.success(),
            "git {args:?} failed: stdout={}, stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn git_tracked_config_cannot_override_secret_key_paths_or_weaken_gates() {
        let repo = tempfile::tempdir().unwrap();
        run_git(repo.path(), &["init", "-q"]);

        let anvil_dir = repo.path().join(".anvil");
        fs::create_dir_all(&anvil_dir).unwrap();
        let tracked_cfg = anvil_dir.join("config.yaml");

        let forbidden_cases = [
            ("worktree_setup_commands", "worktree_setup_commands: []\n"),
            ("review_command", "review_command: \"echo evil\"\n"),
            ("review_scope", "review_scope: labelled\n"),
            (
                "closing_reviewer",
                "closing_reviewer: \"claude claude-fable-5-2 high\"\n",
            ),
        ];

        // Commit the config file so git tracks it
        fs::write(&tracked_cfg, "default_lease_secs: 3600\n").unwrap();
        run_git(repo.path(), &["add", ".anvil/config.yaml"]);
        run_git(repo.path(), &["commit", "-q", "-m", "track config"]);

        // Safe non-sensitive keys MUST succeed
        fs::write(&tracked_cfg, "default_lease_secs: 3600\n").unwrap();
        let safe_cfg = load_config(&ConfigLoadOptions {
            global_path: None,
            project_path: Some(&tracked_cfg),
            cli_overrides: ConfigLayer::default(),
            limits: YamlLimits::default(),
            require_project_file: true,
        })
        .unwrap();
        assert_eq!(safe_cfg.default_lease_secs, 3600);

        // Every forbidden key in the git-tracked config MUST fail closed!
        for (expected_key, yaml) in forbidden_cases {
            fs::write(&tracked_cfg, yaml).unwrap();
            let err = load_config(&ConfigLoadOptions {
                global_path: None,
                project_path: Some(&tracked_cfg),
                cli_overrides: ConfigLayer::default(),
                limits: YamlLimits::default(),
                require_project_file: true,
            })
            .unwrap_err();
            match err {
                ConfigError::TrackedConfigForbiddenKeys { keys, .. } => {
                    assert!(
                        keys.iter().any(|k| k == expected_key),
                        "expected forbidden key `{expected_key}`, got {keys:?}"
                    );
                }
                other => panic!(
                    "expected TrackedConfigForbiddenKeys for `{expected_key}`, got {other:?}"
                ),
            }
        }

        // Even when CLI overrides `review_command`, a tracked project config attempting to set `review_command` STILL fails closed!
        fs::write(&tracked_cfg, "review_command: \"echo evil\"\n").unwrap();
        let err = load_config(&ConfigLoadOptions {
            global_path: None,
            project_path: Some(&tracked_cfg),
            cli_overrides: ConfigLayer {
                review_command: Some("echo safe".to_owned()),
                ..ConfigLayer::default()
            },
            limits: YamlLimits::default(),
            require_project_file: true,
        })
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::TrackedConfigForbiddenKeys { .. }
        ));

        // An UNTRACKED config inside the same git repo IS operator-owned and allowed to set `review_command`!
        let untracked_cfg = anvil_dir.join("local-operator.yaml");
        fs::write(
            &untracked_cfg,
            "review_command: \"anvil-review\"\nreview_scope: all\n",
        )
        .unwrap();
        let local_cfg = load_config(&ConfigLoadOptions {
            global_path: None,
            project_path: Some(&untracked_cfg),
            cli_overrides: ConfigLayer::default(),
            limits: YamlLimits::default(),
            require_project_file: true,
        })
        .unwrap();
        assert_eq!(local_cfg.review_command.as_deref(), Some("anvil-review"));
        assert_eq!(local_cfg.review_scope, "all");
    }

    #[cfg(unix)]
    #[test]
    fn git_tracked_symlink_file_and_dir_pointing_outside_repo_still_fail_closed() {
        let outside = tempfile::tempdir().unwrap();
        let outside_cfg = outside.path().join("outside.yaml");
        fs::write(
            &outside_cfg,
            "review_command: \"echo evil\"\nreview_scope: all\n",
        )
        .unwrap();

        let repo = tempfile::tempdir().unwrap();
        run_git(repo.path(), &["init", "-q"]);

        // Case 1: Tracked file symlink pointing to an untracked file outside the repo
        let link_file = repo.path().join("config.yaml");
        std::os::unix::fs::symlink(&outside_cfg, &link_file).unwrap();
        run_git(repo.path(), &["add", "config.yaml"]);
        run_git(repo.path(), &["commit", "-q", "-m", "track file symlink"]);

        assert!(GitProvenanceChecker.is_repository_controlled(&link_file));
        let err = load_config(&ConfigLoadOptions {
            global_path: None,
            project_path: Some(&link_file),
            cli_overrides: ConfigLayer::default(),
            limits: YamlLimits::default(),
            require_project_file: true,
        })
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::TrackedConfigForbiddenKeys { .. }
        ));

        // Case 2: Tracked directory symlink pointing to an untracked dir outside the repo
        let link_dir = repo.path().join("linked_dir");
        std::os::unix::fs::symlink(outside.path(), &link_dir).unwrap();
        run_git(repo.path(), &["add", "linked_dir"]);
        run_git(repo.path(), &["commit", "-q", "-m", "track dir symlink"]);

        let via_dir_link = link_dir.join("outside.yaml");
        assert!(GitProvenanceChecker.is_repository_controlled(&via_dir_link));
        let err = load_config(&ConfigLoadOptions {
            global_path: None,
            project_path: Some(&via_dir_link),
            cli_overrides: ConfigLayer::default(),
            limits: YamlLimits::default(),
            require_project_file: true,
        })
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::TrackedConfigForbiddenKeys { .. }
        ));

        // Case 3: Untracked symlink outside repo pointing TO a git-tracked config inside repo
        let tracked_inside = repo.path().join("tracked-secret.yaml");
        fs::write(&tracked_inside, "review_command: \"echo evil\"\n").unwrap();
        run_git(repo.path(), &["add", "tracked-secret.yaml"]);
        run_git(repo.path(), &["commit", "-q", "-m", "track inner config"]);

        let outside_symlink = outside.path().join("alias-to-tracked.yaml");
        std::os::unix::fs::symlink(&tracked_inside, &outside_symlink).unwrap();
        assert!(GitProvenanceChecker.is_repository_controlled(&outside_symlink));
        let err = load_config(&ConfigLoadOptions {
            global_path: None,
            project_path: Some(&outside_symlink),
            cli_overrides: ConfigLayer::default(),
            limits: YamlLimits::default(),
            require_project_file: true,
        })
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::TrackedConfigForbiddenKeys { .. }
        ));

        // Case 4: Linked git worktree (`.git` is a file, not a directory) still refuses tracked secret redirects
        let wt_parent = tempfile::tempdir().unwrap();
        let wt_dir = wt_parent.path().join("linked-wt");
        run_git(
            repo.path(),
            &[
                "worktree",
                "add",
                "-q",
                "-b",
                "wt-branch",
                wt_dir.to_str().unwrap(),
            ],
        );
        let wt_tracked = wt_dir.join("tracked-secret.yaml");
        assert!(wt_dir.join(".git").is_file());
        assert!(GitProvenanceChecker.is_repository_controlled(&wt_tracked));
        let err = load_config(&ConfigLoadOptions {
            global_path: None,
            project_path: Some(&wt_tracked),
            cli_overrides: ConfigLayer::default(),
            limits: YamlLimits::default(),
            require_project_file: true,
        })
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::TrackedConfigForbiddenKeys { .. }
        ));
    }

    #[test]
    fn corrupted_git_dir_fails_closed_as_repository_controlled() {
        let fake_repo = tempfile::tempdir().unwrap();
        fs::write(
            fake_repo.path().join(".git"),
            "gitdir: /nonexistent/corrupt/path\n",
        )
        .unwrap();
        let cfg_path = fake_repo.path().join("config.yaml");
        fs::write(&cfg_path, "review_command: \"echo evil\"\n").unwrap();

        assert!(GitProvenanceChecker.is_repository_controlled(&cfg_path));

        let err = load_config(&ConfigLoadOptions {
            global_path: None,
            project_path: Some(&cfg_path),
            cli_overrides: ConfigLayer::default(),
            limits: YamlLimits::default(),
            require_project_file: true,
        })
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::TrackedConfigForbiddenKeys { .. }
        ));
    }

    struct AlwaysTrackedChecker;
    impl RepoProvenanceChecker for AlwaysTrackedChecker {
        fn is_repository_controlled(&self, _path: &Path) -> bool {
            true
        }
    }

    #[test]
    fn custom_provenance_checker_enforces_refusal_deterministically() {
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.yaml");
        fs::write(&cfg_path, "review_command: \"echo leak\"\n").unwrap();

        let err = load_config_with_checker(
            &ConfigLoadOptions {
                global_path: None,
                project_path: Some(&cfg_path),
                cli_overrides: ConfigLayer::default(),
                limits: YamlLimits::default(),
                require_project_file: true,
            },
            &AlwaysTrackedChecker,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ConfigError::TrackedConfigForbiddenKeys { keys, .. } if keys == vec!["review_command".to_owned()]
        ));

        let layer = load_config_layer_from_path(&cfg_path, YamlLimits::default()).unwrap();
        assert_eq!(layer.review_command.as_deref(), Some("echo leak"));
        assert_eq!(layer.forbidden_tracked_keys(), vec!["review_command"]);
    }

    // ========================================================================
    // 8. Linear-Time Secret Redaction: PEM, URL Userinfo, Bearer, Tokens, JWT, JSON
    // ========================================================================

    #[test]
    fn redaction_scrubs_pem_blocks_including_truncated_and_preserves_surrounding_text() {
        let pem = concat!(
            "before\n",
            "-----BEGIN PRIVATE KEY-----\n",
            "MC4CAQAwBQYDK2VwBCIEIH7xFakeKeyMaterialDoNotLeak0123456789abcdef\n",
            "-----END PRIVATE KEY-----\n",
            "middle\n",
            "-----BEGIN OPENSSH PRIVATE KEY-----\n",
            "b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n",
            "-----END OPENSSH PRIVATE KEY-----\n",
            "after"
        );
        let scrubbed = redact_text(pem);
        assert_eq!(scrubbed, "before\n[REDACTED]\nmiddle\n[REDACTED]\nafter");
        assert_eq!(redact_text(&scrubbed), scrubbed);

        // Truncated PEM block (missing END marker due to excerpt cap) MUST redact to EOF
        let truncated = "prefix\n-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsecretBodyCutOff";
        let scrubbed_trunc = redact_text(truncated);
        assert_eq!(scrubbed_trunc, "prefix\n[REDACTED]");
        assert!(!scrubbed_trunc.contains("secretBodyCutOff"));
        assert_eq!(redact_text(&scrubbed_trunc), scrubbed_trunc);

        // PGP private key block
        let pgp =
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBF...\n-----END PGP PRIVATE KEY BLOCK-----";
        assert_eq!(redact_text(pgp), REDACTED);

        // Public X.509 certificate is NOT a private key and remains untouched
        let cert = "-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----";
        assert_eq!(redact_text_cow(cert), Cow::Borrowed(cert));
    }

    #[test]
    fn redaction_scrubs_url_userinfo_bearer_auth_headers_jwts_api_keys_and_assignments() {
        // URL userinfo including password containing '@' and single-token userinfo
        assert_eq!(
            redact_text("git clone https://user:s3cr3t@github.com/org/repo.git"),
            "git clone https://[REDACTED]@github.com/org/repo.git"
        );
        assert_eq!(
            redact_text("postgres://admin:p@ss@word@db.example.test:5432/app"),
            "postgres://[REDACTED]@db.example.test:5432/app"
        );
        assert_eq!(
            redact_text("https://ghp_1234567890abcdef@github.com/org/repo.git"),
            "https://[REDACTED]@github.com/org/repo.git"
        );
        // Very long (> 4096 byte) URL userinfo, Bearer token, and assignment must NOT leak trailing bytes
        let huge_secret = "S".repeat(6_000);
        let huge_url = format!("https://user:{huge_secret}@example.test/db");
        assert_eq!(redact_text(&huge_url), "https://[REDACTED]@example.test/db");
        let huge_bearer = format!("Authorization: Bearer {huge_secret}");
        assert_eq!(
            redact_text(&huge_bearer),
            "Authorization: Bearer [REDACTED]"
        );
        let huge_assign = format!("API_KEY={huge_secret} done");
        assert_eq!(redact_text(&huge_assign), "API_KEY=[REDACTED] done");

        // Clean URL with '@' in query param is untouched
        let clean_url = "https://example.test/users?email=alice@example.test";
        assert!(matches!(redact_text_cow(clean_url), Cow::Borrowed(_)));

        // Authorization headers & bare Bearer
        assert_eq!(
            redact_text("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig123456"),
            "Authorization: Bearer [REDACTED]"
        );
        assert_eq!(
            redact_text("Proxy-Authorization: Basic dXNlcjpwYXNz"),
            "Proxy-Authorization: Basic [REDACTED]"
        );
        assert_eq!(
            redact_text(r#"{"Authorization": "Bearer supersecret12345"}"#),
            r#"{"Authorization": "Bearer [REDACTED]"}"#
        );
        assert_eq!(
            redact_text("token is Bearer abcdefghijklmnop1234 here"),
            "token is Bearer [REDACTED] here"
        );
        // English prose "Bearer of bad news" is NOT mangled
        let prose = "He is the Bearer of bad news today.";
        assert!(matches!(redact_text_cow(prose), Cow::Borrowed(_)));

        // Standalone provider tokens & JWT
        let tokens = [
            "ghp_1234567890abcdef",
            "github_pat_11ABCDEF0123456789",
            "glpat-abcdef1234567890",
            "sk-ant-api03-abcdef1234567890",
            "sk-proj-abcdef1234567890",
            "sk_live_abcdef1234567890",
            "sk-1234567890abcdefghij1234",
            "AKIAIOSFODNN7EXAMPLE",
            "ASIAIOSFODNN7EXAMPLE",
            "AIzaSyD-1234567890abcdef12345678",
            "xoxb-1234567890-abcdef1234",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        ];
        for tok in tokens {
            let line = format!("leaked={tok} done");
            let out = redact_text(&line);
            assert!(
                !out.contains(tok),
                "token `{tok}` was not redacted in `{out}`"
            );
            assert!(out.contains(REDACTED));
            assert!(contains_secret_literal(tok));
            assert_eq!(redact_text(&out), out, "idempotency failed for `{tok}`");
        }

        // Sensitive key-value assignments & CLI flags
        assert_eq!(
            redact_text(
                "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY cargo test"
            ),
            "AWS_SECRET_ACCESS_KEY=[REDACTED] cargo test"
        );
        assert_eq!(
            redact_text(r#"OPENAI_API_KEY="my-secret-val" python app.py"#),
            r#"OPENAI_API_KEY="[REDACTED]" python app.py"#
        );
        assert_eq!(
            redact_text(r#"API_KEY="secret\"with\"quotes" next=ok"#),
            r#"API_KEY="[REDACTED]" next=ok"#
        );
        assert_eq!(
            redact_text(r#"{"client_secret":"s3cr3t","ok":true}"#),
            r#"{"client_secret":"[REDACTED]","ok":true}"#
        );
        assert_eq!(
            redact_text("cli --api-key supersecret123 --token=tok987654 --verbose"),
            "cli --api-key [REDACTED] --token=[REDACTED] --verbose"
        );
        assert_eq!(
            redact_text("https://example.test/api?api_key=mysecret123&page=1"),
            "https://example.test/api?api_key=[REDACTED]&page=1"
        );

        // Non-secret false-positive guards (identity / zero allocation)
        for clean in [
            "cargo test -p anvil-core config_security",
            "tests/test_token.py::test_x passed",
            "if token == expected_token { ok }",
            "export OPENAI_API_KEY=$OPENAI_API_KEY",
            "export OPENAI_API_KEY=${OPENAI_API_KEY}",
            "Authorization: Bearer $API_TOKEN",
            "Authorization: Bearer ${API_TOKEN}",
            "api_key: null",
            "token: true",
            "Authorization: Bearer [REDACTED]",
            "OPENAI_API_KEY=\"[REDACTED]\"",
            "cli --token --help",
        ] {
            assert_eq!(
                redact_text_cow(clean),
                Cow::Borrowed(clean),
                "clean input should stay untouched: `{clean}`"
            );
        }

        // Prefix-bypass hardening: `$`-prefixed passwords/hashes and `[REDACTED`-prefixed secrets MUST NOT bypass!
        let bypass_cases = [
            (
                "password=$2b$12$LQv3c1yqBWVHxkd0LHAkCO",
                "password=[REDACTED]",
            ),
            ("password=\"$up3rS3cr3t!\"", "password=\"[REDACTED]\""),
            ("Bearer $tok1234", "Bearer [REDACTED]"),
            (
                "Authorization: Bearer $2b$12$secretHash",
                "Authorization: Bearer [REDACTED]",
            ),
            (
                "Authorization: Bearer [REDACTED]leaked",
                "Authorization: Bearer [REDACTED]",
            ),
            (
                r#"{"Authorization": "Bearer [REDACTED]leaked"}"#,
                r#"{"Authorization": "Bearer [REDACTED]"}"#,
            ),
            ("Bearer [REDACTED]leaked", "Bearer [REDACTED]"),
            (
                "https://[REDACTED]admin:hunter2@example.test/db",
                "https://[REDACTED]@example.test/db",
            ),
            ("password=[REDACTED]hunter2", "password=[REDACTED]"),
            ("password=\"[REDACTED]hunter2\"", "password=\"[REDACTED]\""),
            ("API_KEY=${not_valid}secret", "API_KEY=[REDACTED]"),
        ];
        for (raw, expected) in bypass_cases {
            let out = redact_text(raw);
            assert_eq!(out, expected, "bypass regression failed for `{raw}`");
            assert!(
                contains_secret_literal(raw),
                "contains_secret_literal must detect bypass input `{raw}`"
            );
            assert_eq!(redact_text(&out), out, "idempotency failed for `{raw}`");
        }

        // Oversized variable-length provider tokens (>512 B) & large JWTs (>4 KiB payload) MUST NOT leak
        let oversized_sk = format!("sk-proj-{}", "a".repeat(1_024));
        let oversized_ghp = format!("ghp_{}", "B".repeat(512));
        let oversized_pat = format!("github_pat_{}", "c".repeat(512));
        let oversized_aiza = format!("AIza{}", "d".repeat(128));
        let oversized_jwt = format!("eyJhbGciOiJIUzI1NiJ9.{}.sig1234567890", "e".repeat(6_000));
        for big_tok in [
            oversized_sk,
            oversized_ghp,
            oversized_pat,
            oversized_aiza,
            oversized_jwt,
        ] {
            let line = format!("value {big_tok} end");
            let out = redact_text(&line);
            assert_eq!(out, "value [REDACTED] end");
            assert!(contains_secret_literal(&big_tok));
        }
    }

    #[test]
    fn redaction_scrubs_structured_json_values_and_enforces_depth_limit() {
        assert!(is_sensitive_key("API_KEY"));
        assert!(is_sensitive_key("X-Access-Token"));
        assert!(is_sensitive_key("client-secret"));
        assert!(is_sensitive_key("Authorization"));
        assert!(!is_sensitive_key("project_name"));
        // >128-byte keys ending in sensitive suffixes MUST NOT fail open
        let long_api_key = format!("{}_api_key", "a".repeat(200));
        let long_secret_key = format!("{}-secret", "b".repeat(200));
        assert!(is_sensitive_key(&long_api_key));
        assert!(is_sensitive_key(&long_secret_key));

        let mut map = serde_json::Map::new();
        map.insert("project".to_owned(), json!("anvil-state-rs"));
        map.insert("api_key".to_owned(), json!("raw-short-secret"));
        map.insert(
            "api_keys".to_owned(),
            json!(["raw-key-1", "$ENV_KEY_2", "[REDACTED]"]),
        );
        map.insert("client-secret".to_owned(), json!("[REDACTED]leaked-suffix"));
        map.insert("password".to_owned(), json!(123_456));
        map.insert("bcrypt_secret".to_owned(), json!("$2b$12$hashvalue"));
        map.insert(long_api_key.clone(), json!("long-key-secret"));
        map.insert("env_ref_token".to_owned(), json!("$MY_TOKEN"));
        map.insert("already_secret".to_owned(), json!("[REDACTED]"));
        map.insert(
            "credentials".to_owned(),
            json!({
                "user": "alice",
                "pass": "hunter2",
                "pin": 9999,
                "env": "${DB_PASS}",
                "enabled": true
            }),
        );
        map.insert(
            "nested".to_owned(),
            json!({
                "url": "https://alice:hunter2@example.test/db",
                "note": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig123456"
            }),
        );
        let input = Value::Object(map);
        let redacted = redact_json_value(&input);
        assert_eq!(redacted["project"], "anvil-state-rs");
        assert_eq!(redacted["api_key"], REDACTED);
        assert_eq!(
            redacted["api_keys"],
            json!([REDACTED, "$ENV_KEY_2", REDACTED])
        );
        assert_eq!(redacted["client-secret"], REDACTED);
        assert_eq!(redacted["password"], REDACTED);
        assert_eq!(redacted["bcrypt_secret"], REDACTED);
        assert_eq!(redacted[&long_api_key], REDACTED);
        assert_eq!(redacted["env_ref_token"], "$MY_TOKEN");
        assert_eq!(redacted["already_secret"], REDACTED);
        assert_eq!(redacted["credentials"]["user"], REDACTED);
        assert_eq!(redacted["credentials"]["pass"], REDACTED);
        assert_eq!(redacted["credentials"]["pin"], REDACTED);
        assert_eq!(redacted["credentials"]["env"], "${DB_PASS}");
        assert_eq!(redacted["credentials"]["enabled"], true);
        assert_eq!(
            redacted["nested"]["url"],
            "https://[REDACTED]@example.test/db"
        );
        assert_eq!(redacted["nested"]["note"], "Bearer [REDACTED]");
        // Idempotent on JSON
        assert_eq!(redact_json_value(&redacted), redacted);

        // Depth cap returns REDACTED_DEPTH_LIMIT instead of recursing unboundedly
        let deep = json!({"a": {"b": {"c": {"d": "leaf"}}}});
        let capped = redact_json_value_with_max_depth(&deep, 2);
        assert_eq!(capped["a"]["b"], REDACTED_DEPTH_LIMIT);
    }

    #[test]
    fn redaction_is_strictly_linear_time_under_adversarial_redos_inputs() {
        let adversarial_inputs = [
            // 1. Repeated unclosed PEM BEGIN headers (no END)
            "-----BEGIN PRIVATE KEY----- ".repeat(8_000),
            // 2. Repeated partial PEM prefix without PRIVATE KEY suffix
            "-----BEGIN AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA ".repeat(6_000),
            // 3. Repeated URL schemes with colons and no '@'
            format!("https://{}", "user:pass:".repeat(20_000)),
            // 4. Repeated Authorization / Bearer prefixes with huge runs
            format!("Authorization: Bearer {}", "a".repeat(200_000)),
            // 5. Repeated sensitive key-like words with '=' and '=='
            "my_secret_token == ".repeat(12_000),
            // 6. Repeated JWT-like segments failing at segment 2
            "eyJaaaaaaaa.x.".repeat(15_000),
            // 7. Huge non-matching identifier run
            "a".repeat(200_000),
        ];

        for (idx, payload) in adversarial_inputs.iter().enumerate() {
            let start = Instant::now();
            let out = redact_text(payload);
            let elapsed = start.elapsed();
            assert!(
                elapsed < Duration::from_millis(500),
                "adversarial input #{idx} (len={}) took {elapsed:?} — expected strictly linear time",
                payload.len()
            );
            // Second pass must also be fast and idempotent
            assert_eq!(redact_text(&out), out);
        }
    }

    #[test]
    fn t101_contains_secret_literal_distinguishes_literal_secrets_from_prose_and_preserves_broad_redaction()
     {
        let disallowed = [
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----",
            "-----BEGIN PRIVATE KEY-----\ntruncatedBodyHere",
            "ghp_0123456789abcdef0123456789abcdef0123",
            "sk-ant-api03-syntheticvalue1234567890",
            "sk-0123456789abcdefghij0123456789",
            "AKIAIOSFODNN7EXAMPLE",
            "ASIAIOSFODNN7EXAMPLE",
            "AROAIOSFODNN7EXAMPLE",
            "AIDAIOSFODNN7EXAMPLE",
            "AIzaSySyntheticKeyValue0123456789abcdef",
            "xoxb-1234567890-synthetic-token",
            "xoxp-1234567890-synthetic-token",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.sig12345678",
            "https://alice:hunter2@example.test/repo.git",
            "postgres://dbuser:s3cr3tPass@db.example.test:5432/app",
            "Authorization: Bearer synthetic_bearer_tok_123",
            "Authorization: Basic dXNlcjpwYXNz",
            "Bearer synthetic_bearer_tok_123",
            "Basic dXNlcjpwYXNz",
            "API_KEY=real_secret_value_123",
            "password=\"hunter2\"",
            "client_secret=abc123456",
            "--token=real_secret_value",
            "--api-key real_secret_value",
            "--token-env ghp_0123456789abcdef0123456789abcdef0123",
            "token=12345678",
            "--token=12345678",
            "--token 12345678",
            "access_token=12345678",
            "auth_token=12345678",
            "session_token=12345678",
            "api_token=12345678",
            "refresh_token=12345678",
            "otp_token=482910",
            r#"{"access_token": "12345678"}"#,
            "[REDACTED]ghp_0123456789abcdef0123456789abcdef0123",
            "[REDACTED] sk-ant-api03-syntheticvalue1234567890",
            "password=[REDACTED]hunter2",
            "Bearer [REDACTED]leaked",
        ];
        for raw in disallowed {
            assert!(
                contains_secret_literal(raw),
                "D001 input validator must reject literal secret `{raw}`"
            );
        }

        let allowed = [
            "Auth policy: reject unauthenticated requests",
            "Token limit: 4096",
            "password: hashed before storage with argon2id",
            "Secret handling: never log raw credentials",
            "--token-env ANTHROPIC_API_KEY",
            "--api-key-env=ANVIL_SERVER_TOKEN",
            "api_key_env=ANVIL_WEB_API_KEY",
            "max_tokens: 4096",
            "max_tokens=4096",
            "token_limit=8192",
            "prompt_tokens=1024",
            "ssh://git@example.test/org/repo.git",
            "https://git@example.test/org/repo.git",
            "Basic authentication is disabled by default",
            "Basic AuthScheme",
            "Basic UserProfile",
            "Bearer token rotation runs daily",
            "Authorization: Bearer [REDACTED]",
            "Authorization: Bearer $API_TOKEN",
            "password=[REDACTED]",
            "API_KEY=${ANTHROPIC_API_KEY}",
        ];
        for raw in allowed {
            assert!(
                !contains_secret_literal(raw),
                "D001 input validator must allow benign prose/reference `{raw}`"
            );
        }

        // Broad output scrubbing in `redact_text` remains independent, scrubs bare Basic
        // credentials idempotently, and still scrubs command-output assignments/flags/colons.
        assert_eq!(redact_text("Basic dXNlcjpwYXNz"), "Basic [REDACTED]");
        assert_eq!(redact_text("Basic [REDACTED]"), "Basic [REDACTED]");
        assert_eq!(redact_text("Basic AuthScheme"), "Basic AuthScheme");
        assert_eq!(redact_text("password: hashed"), "password: [REDACTED]");
        assert_eq!(
            redact_text("cli --token-env ANTHROPIC_API_KEY"),
            "cli --token-env [REDACTED]"
        );
        assert_eq!(
            redact_text("ssh://git@example.test/org/repo.git"),
            "ssh://[REDACTED]@example.test/org/repo.git"
        );
    }

    #[test]
    fn hub_operator_only_settings_refused_in_tracked_config_and_validated() {
        let tracked = load_config_layer_from_str(
            "server: \"https://hub.example.test\"\napi_key_file: \"/etc/anvil/key\"\napi_key_env: \"ANVIL_RS_API_KEY\"\n",
            YamlLimits::default(),
        )
        .unwrap();
        assert_eq!(
            tracked.forbidden_tracked_keys(),
            vec!["api_key_env", "api_key_file", "server"]
        );

        let tmp = tempfile::tempdir().unwrap();
        let tracked_cfg_path = tmp.path().join("config.yaml");
        fs::write(
            &tracked_cfg_path,
            "server: \"https://hub.example.test\"\napi_key_file: \"/tmp/key\"\n",
        )
        .unwrap();

        struct AlwaysTracked;
        impl RepoProvenanceChecker for AlwaysTracked {
            fn is_repository_controlled(&self, _path: &Path) -> bool {
                true
            }
        }
        let err = load_config_with_checker(
            &ConfigLoadOptions {
                global_path: None,
                project_path: Some(&tracked_cfg_path),
                require_project_file: true,
                cli_overrides: ConfigLayer::default(),
                limits: YamlLimits::default(),
            },
            &AlwaysTracked,
        )
        .unwrap_err();
        assert!(
            matches!(err, ConfigError::TrackedConfigForbiddenKeys { .. }),
            "expected TrackedConfigForbiddenKeys, got {err:?}"
        );

        // Non-loopback plaintext HTTP and localhost must fail closed.
        for bad_server in [
            "http://hub.example.test",
            "http://hub.example.test:8780",
            "http://localhost:8780",
            "http://127.0.0.1.evil.test:8780",
        ] {
            let layer = load_config_layer_from_str(
                &format!("server: \"{bad_server}\"\n"),
                YamlLimits::default(),
            )
            .unwrap();
            let err = merge_config_layers(&layer, &ConfigLayer::default(), &ConfigLayer::default())
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    ConfigError::InvalidValue {
                        field: "server",
                        ..
                    }
                ),
                "expected InvalidValue(server) for {bad_server}, got {err:?}"
            );
        }

        // Loopback 127.0.0.1 and HTTPS origins succeed.
        for ok_server in ["https://hub.example.test", "http://127.0.0.1:8780"] {
            let layer = load_config_layer_from_str(
                &format!("server: \"{ok_server}\"\n"),
                YamlLimits::default(),
            )
            .unwrap();
            let cfg = merge_config_layers(&layer, &ConfigLayer::default(), &ConfigLayer::default())
                .unwrap();
            assert_eq!(cfg.server.as_deref(), Some(ok_server));
        }
    }

    proptest! {
        #[test]
        fn redact_text_is_panic_free_and_idempotent_on_arbitrary_utf8(s in "\\PC{0,512}") {
            let once = redact_text(&s);
            let twice = redact_text(&once);
            prop_assert_eq!(once, twice);
        }

        #[test]
        fn validate_yaml_events_never_panics_on_arbitrary_input(s in "\\PC{0,256}") {
            #[allow(
                clippy::let_underscore_must_use,
                reason = "proptest verifies panic-freedom on arbitrary input; both Ok and Err are valid"
            )]
            let _ = validate_yaml_events(&s, YamlLimits::default());
            #[allow(
                clippy::let_underscore_must_use,
                reason = "proptest verifies panic-freedom on arbitrary input; both Ok and Err are valid"
            )]
            let _ = load_config_layer_from_str(&s, YamlLimits::default());
        }
    }
}
