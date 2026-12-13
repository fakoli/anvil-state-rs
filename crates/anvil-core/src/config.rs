//! Bounded pure-Rust `serde-saphyr` YAML configuration loader.
//!
//! Enforces strict event-layer DoS protections before and during YAML
//! deserialization:
//!
//! - Pure-Rust `serde-saphyr 3.0` + `granit-parser` only (zero C `libyaml`,
//!   zero deprecated `serde_yaml`/`serde_yml`/`serde_yaml_ng`/`serde_norway`).
//! - Hard byte ceiling (`MAX_CONFIG_BYTES = 128 KiB`) enforced via bounded
//!   reads without pre-allocating untrusted file lengths.
//! - Refuses all YAML anchors (`&name`), aliases (`*name`), merge keys (`<<`),
//!   duplicate mapping keys, and multi-document streams.
//! - Caps container nesting depth at `<= 32` (`MAX_YAML_NESTING_DEPTH = 32`)
//!   across block and flow collections alike.
//! - Refuses all non-standard YAML tags outside the YAML 1.2 Core Schema
//!   (`!!omap`, `!!pairs`, `!!set`, `!!binary`, `!!timestamp`, `!custom`,
//!   `!include`, etc.).
//! - Strict layered precedence: `CLI > project > global > default`.
//! - Fail-closed refusal of git-tracked / repository-controlled config files
//!   attempting to redirect secret/key/credential paths, authorize remote API
//!   access, inject `worktree_setup_commands`, or weaken evidence gates.

use std::env;
use std::fs;
use std::io::{ErrorKind as IoErrorKind, Read};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_saphyr::budget::BudgetBreach;
use serde_saphyr::granit_parser::{self, ErrorKind as ScanErrorKind, Event, Parser};
use serde_saphyr::{DuplicateKeyPolicy, MergeKeyPolicy, NonFiniteFloatPolicy, Options};

use crate::error::{ConfigError, YamlReferenceKind};
use crate::ids::ProjectId;
use crate::models::{DelegatedApprovalPolicy, EvidenceGatePolicy, MIN_DELEGATED_REVIEW_RECEIPTS};
use crate::redact::{contains_secret_literal, redact_text};

/// Hard maximum size in bytes for a single YAML configuration file (`128 KiB`).
pub const MAX_CONFIG_BYTES: usize = 128 * 1024;

/// Hard maximum container nesting depth for YAML configuration (`32` levels).
pub const MAX_YAML_NESTING_DEPTH: usize = 32;

/// Default maximum parser events permitted for a single YAML document.
pub const MAX_YAML_EVENTS: usize = 16_384;

/// Default maximum YAML nodes permitted for a single YAML document.
pub const MAX_YAML_NODES: usize = 4_096;

/// Default maximum cumulative scalar bytes permitted for a single YAML document.
pub const MAX_YAML_SCALAR_BYTES: usize = 128 * 1024;

/// Default task lease duration in seconds (`4` hours / `240` minutes).
pub const DEFAULT_LEASE_SECS: u64 = 14_400;

/// Default hard upper claim age in seconds (`24` hours).
pub const DEFAULT_MAX_CLAIM_AGE_SECS: u64 = 86_400;

/// Default heartbeat interval in seconds (`5` minutes).
pub const DEFAULT_HEARTBEAT_SECS: u64 = 300;

/// Default pre-expiry lease warning threshold in seconds (`10` minutes).
pub const DEFAULT_LEASE_WARNING_SECS: u64 = 600;

/// Default verification command timeout in seconds.
pub const DEFAULT_MAX_COMMAND_TIMEOUT_SECS: u64 = 60;

/// Default maximum output bytes captured per verification command stream (`1 MiB`).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 1_048_576;

/// Default complexity threshold at/above which tasks expand into subtasks.
pub const DEFAULT_AUTO_EXPAND_THRESHOLD: u8 = 4;

/// Default fast-lane complexity score ceiling (`1..=5`).
pub const DEFAULT_FAST_LANE_COMPLEXITY_MAX: u8 = 2;

/// Default fast-lane blast radius score ceiling (`1..=5`).
pub const DEFAULT_FAST_LANE_BLAST_RADIUS_MAX: u8 = 2;

/// Default score floor forcing the `max` review tier (`1..=5`).
pub const DEFAULT_REVIEW_TIER_MAX_MIN: u8 = 4;

/// Default confirmed risk ceiling eligible for the `light` review tier (`1..=5`).
pub const DEFAULT_REVIEW_TIER_LIGHT_RISK_MAX: u8 = 2;

const MAX_SYMLINK_HOPS: usize = 40;
const GIT_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const INITIAL_READ_CAPACITY_CAP: usize = 8 * 1024;

const GIT_REDIRECTING_ENV: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_QUARANTINE_PATH",
    "GIT_NAMESPACE",
    "GIT_PREFIX",
    "GIT_LITERAL_PATHSPECS",
    "GIT_GLOB_PATHSPECS",
    "GIT_NOGLOB_PATHSPECS",
    "GIT_ICASE_PATHSPECS",
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_EXEC_PATH",
    "GIT_EXTERNAL_DIFF",
    "GIT_TEMPLATE_DIR",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_ASKPASS",
    "GIT_PAGER",
    "GIT_DIFF_OPTS",
];

/// Resource limits enforced at both the YAML event layer and Serde deserializer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct YamlLimits {
    /// Maximum input size in UTF-8 bytes.
    pub max_bytes: usize,
    /// Maximum nested mapping/sequence depth (`<= 32` recommended).
    pub max_depth: usize,
    /// Maximum total parser events.
    pub max_events: usize,
    /// Maximum total YAML nodes (scalars + mappings + sequences).
    pub max_nodes: usize,
    /// Maximum cumulative scalar bytes.
    pub max_scalar_bytes: usize,
}

impl Default for YamlLimits {
    fn default() -> Self {
        Self {
            max_bytes: MAX_CONFIG_BYTES,
            max_depth: MAX_YAML_NESTING_DEPTH,
            max_events: MAX_YAML_EVENTS,
            max_nodes: MAX_YAML_NODES,
            max_scalar_bytes: MAX_YAML_SCALAR_BYTES,
        }
    }
}

/// Workspace storage layout mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StateLayout {
    /// Shared per-project workspace under `~/.anvil-rs/workspaces/<name>-<hash8>/.anvil-rs/`.
    #[default]
    Home,
    /// Explicit in-repository `<repo>/.anvil-rs/` layout.
    Local,
}

/// Git worktree isolation policy for task claims.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorktreeIsolation {
    /// Automatically isolate in a worktree when another active claim exists.
    #[default]
    Auto,
    /// Warn when sharing a working tree with another active claim.
    Advisory,
    /// Require worktree isolation for write-capable claims by default.
    Require,
    /// Only create worktrees when `--worktree` is explicitly requested.
    Off,
}

/// Pre-merge freshness gate mode on task acceptance.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MergeCheckMode {
    /// No freshness check at apply time.
    Off,
    /// Report base staleness alongside evidence gate without blocking.
    #[default]
    Advisory,
    /// Refuse approval when the task branch is verifiably behind or conflicted.
    Strict,
}

/// Partial overlay for [`DelegatedApprovalPolicy`] enabling field-level merges.
///
/// Fail-closed default: `enabled = false`, `min_independent_reviews = 3` (`A005`/`OQ003`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegatedApprovalPolicyLayer {
    /// Override whether delegated multi-review task acceptance is enabled.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Override minimum distinct-angle independent reviewer receipts (`3..=10`).
    #[serde(default)]
    pub min_independent_reviews: Option<u32>,
}

impl DelegatedApprovalPolicyLayer {
    /// Apply `higher` over `self`, preserving unset fields from `self`.
    #[must_use]
    pub const fn merge_over(self, higher: Self) -> Self {
        Self {
            enabled: match higher.enabled {
                Some(v) => Some(v),
                None => self.enabled,
            },
            min_independent_reviews: match higher.min_independent_reviews {
                Some(v) => Some(v),
                None => self.min_independent_reviews,
            },
        }
    }

    /// Resolve against fail-closed [`DelegatedApprovalPolicy::default()`].
    #[must_use]
    pub fn resolve(self) -> DelegatedApprovalPolicy {
        let base = DelegatedApprovalPolicy::default();
        DelegatedApprovalPolicy {
            enabled: self.enabled.unwrap_or(base.enabled),
            min_independent_reviews: self
                .min_independent_reviews
                .unwrap_or(base.min_independent_reviews),
        }
    }
}

/// Partial overlay for [`EvidenceGatePolicy`] enabling field-level layer merges.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceGatePolicyLayer {
    /// Override `strict_evidence_gate`.
    #[serde(default)]
    pub strict_evidence_gate: Option<bool>,
    /// Override `require_independent_verification`.
    #[serde(default)]
    pub require_independent_verification: Option<bool>,
    /// Override `forbid_self_review`.
    #[serde(default)]
    pub forbid_self_review: Option<bool>,
    /// Override opt-in delegated multi-review approval policy.
    #[serde(default)]
    pub delegated_approval: Option<DelegatedApprovalPolicyLayer>,
}

impl EvidenceGatePolicyLayer {
    /// Apply `higher` over `self`, preserving unset fields from `self`.
    #[must_use]
    pub const fn merge_over(self, higher: Self) -> Self {
        let delegated_approval = match (self.delegated_approval, higher.delegated_approval) {
            (Some(lo), Some(hi)) => Some(lo.merge_over(hi)),
            (None, Some(hi)) => Some(hi),
            (Some(lo), None) => Some(lo),
            (None, None) => None,
        };
        Self {
            strict_evidence_gate: match higher.strict_evidence_gate {
                Some(v) => Some(v),
                None => self.strict_evidence_gate,
            },
            require_independent_verification: match higher.require_independent_verification {
                Some(v) => Some(v),
                None => self.require_independent_verification,
            },
            forbid_self_review: match higher.forbid_self_review {
                Some(v) => Some(v),
                None => self.forbid_self_review,
            },
            delegated_approval,
        }
    }

    /// Resolve against strict-by-default [`EvidenceGatePolicy::default()`].
    #[must_use]
    pub fn resolve(self) -> EvidenceGatePolicy {
        let base = EvidenceGatePolicy::default();
        EvidenceGatePolicy {
            strict_evidence_gate: self
                .strict_evidence_gate
                .unwrap_or(base.strict_evidence_gate),
            require_independent_verification: self
                .require_independent_verification
                .unwrap_or(base.require_independent_verification),
            forbid_self_review: self.forbid_self_review.unwrap_or(base.forbid_self_review),
            delegated_approval: self
                .delegated_approval
                .map(DelegatedApprovalPolicyLayer::resolve)
                .unwrap_or(base.delegated_approval),
        }
    }
}

/// Partial configuration layer deserialized from a YAML file or CLI overrides.
///
/// Every field is optional so omitted keys inherit cleanly from lower-precedence
/// layers (`CLI > project > global > default`). Unknown keys are always refused
/// via `#[serde(deny_unknown_fields)]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigLayer {
    /// Validated project identifier.
    #[serde(default)]
    pub project_id: Option<ProjectId>,
    /// Human-readable project display name.
    #[serde(default)]
    pub project_name: Option<String>,
    /// State workspace storage layout (`home` or `local`).
    #[serde(default)]
    pub state_layout: Option<StateLayout>,

    /// Default claim lease duration in seconds.
    #[serde(default)]
    pub default_lease_secs: Option<u64>,
    /// Hard upper claim age cutoff in seconds.
    #[serde(default)]
    pub max_claim_age_secs: Option<u64>,
    /// Default heartbeat interval in seconds.
    #[serde(default)]
    pub default_heartbeat_secs: Option<u64>,
    /// Pre-expiry lease warning threshold in seconds (`0` disables warnings).
    #[serde(default)]
    pub lease_warning_secs: Option<u64>,
    /// Git worktree isolation policy.
    #[serde(default)]
    pub worktree_isolation: Option<WorktreeIsolation>,
    /// Pre-merge freshness check mode.
    #[serde(default)]
    pub merge_check: Option<MergeCheckMode>,

    /// Evidence gate policy overrides (strict ON by default).
    #[serde(default)]
    pub evidence_gate: Option<EvidenceGatePolicyLayer>,
    /// Wall-clock verification command timeout in seconds.
    #[serde(default)]
    pub max_command_timeout_secs: Option<u64>,
    /// Maximum verification stdout/stderr capture bytes per stream.
    #[serde(default)]
    pub max_output_bytes: Option<usize>,
    /// Whether hooks capture command verification evidence automatically.
    #[serde(default)]
    pub capture_evidence: Option<bool>,

    /// Complexity threshold (`1..=5`) for subtask expansion.
    #[serde(default)]
    pub auto_expand_threshold: Option<u8>,
    /// Fast-lane complexity score ceiling (`1..=5`).
    #[serde(default)]
    pub fast_lane_complexity_max: Option<u8>,
    /// Fast-lane blast radius score ceiling (`1..=5`).
    #[serde(default)]
    pub fast_lane_blast_radius_max: Option<u8>,
    /// Score threshold (`1..=5`) forcing `max` review tier.
    #[serde(default)]
    pub review_tier_max_min: Option<u8>,
    /// Maximum confirmed risk score (`1..=5`) eligible for `light` review tier.
    #[serde(default)]
    pub review_tier_light_risk_max: Option<u8>,

    // --- Operator-only security, credential, key-storage, and execution paths ---
    // Refused when present in any git-tracked / repository-controlled config file.
    /// Operator-only override for Ed25519 signing keys directory.
    #[serde(default)]
    pub keys_dir: Option<PathBuf>,
    /// Operator-only override for fail-closed Ed25519 trust list path.
    #[serde(default)]
    pub trust_list_path: Option<PathBuf>,
    /// Operator-only override for credentials store file path.
    #[serde(default)]
    pub credentials_path: Option<PathBuf>,
    /// Operator-only override for secrets storage directory.
    #[serde(default)]
    pub secrets_dir: Option<PathBuf>,
    /// Operator-only override for API key file path.
    #[serde(default)]
    pub api_key_file: Option<PathBuf>,
    /// Operator-only name of the environment variable holding an API key.
    #[serde(default)]
    pub api_key_env: Option<String>,
    /// Operator-only permission to invoke optional remote LLM APIs (`false` by default).
    #[serde(default)]
    pub llm_allow_api: Option<bool>,
    /// Operator-only custom LLM API endpoint base URL.
    #[serde(default)]
    pub llm_base_url: Option<String>,
    /// Operator-only commands executed on freshly created worktrees.
    #[serde(default)]
    pub worktree_setup_commands: Option<Vec<String>>,
}

impl ConfigLayer {
    /// Return the sorted list of operator-only / security-sensitive keys set in this layer
    /// that MUST be refused in any git-tracked / repository-controlled config file.
    #[must_use]
    pub fn forbidden_tracked_keys(&self) -> Vec<String> {
        let mut keys = Vec::new();
        if self.keys_dir.is_some() {
            keys.push("keys_dir".to_owned());
        }
        if self.trust_list_path.is_some() {
            keys.push("trust_list_path".to_owned());
        }
        if self.credentials_path.is_some() {
            keys.push("credentials_path".to_owned());
        }
        if self.secrets_dir.is_some() {
            keys.push("secrets_dir".to_owned());
        }
        if self.api_key_file.is_some() {
            keys.push("api_key_file".to_owned());
        }
        if self.api_key_env.is_some() {
            keys.push("api_key_env".to_owned());
        }
        if self.llm_allow_api == Some(true) {
            keys.push("llm_allow_api".to_owned());
        }
        if self.llm_base_url.is_some() {
            keys.push("llm_base_url".to_owned());
        }
        if self.worktree_setup_commands.is_some() {
            keys.push("worktree_setup_commands".to_owned());
        }
        if let Some(gate) = self.evidence_gate {
            if gate.strict_evidence_gate == Some(false) {
                keys.push("evidence_gate.strict_evidence_gate".to_owned());
            }
            if gate.require_independent_verification == Some(false) {
                keys.push("evidence_gate.require_independent_verification".to_owned());
            }
            if gate.forbid_self_review == Some(false) {
                keys.push("evidence_gate.forbid_self_review".to_owned());
            }
            if let Some(delegated) = gate.delegated_approval {
                if delegated.enabled == Some(true) {
                    keys.push("evidence_gate.delegated_approval.enabled".to_owned());
                }
                if delegated.min_independent_reviews.is_some() {
                    keys.push(
                        "evidence_gate.delegated_approval.min_independent_reviews".to_owned(),
                    );
                }
            }
        }
        keys.sort();
        keys
    }

    /// Merge `higher` on top of `self` (values in `higher` win when `Some`).
    #[must_use]
    pub fn merge_over(&self, higher: &Self) -> Self {
        let evidence_gate = match (self.evidence_gate, higher.evidence_gate) {
            (Some(lo), Some(hi)) => Some(lo.merge_over(hi)),
            (None, Some(hi)) => Some(hi),
            (Some(lo), None) => Some(lo),
            (None, None) => None,
        };
        Self {
            project_id: higher
                .project_id
                .clone()
                .or_else(|| self.project_id.clone()),
            project_name: higher
                .project_name
                .clone()
                .or_else(|| self.project_name.clone()),
            state_layout: higher.state_layout.or(self.state_layout),
            default_lease_secs: higher.default_lease_secs.or(self.default_lease_secs),
            max_claim_age_secs: higher.max_claim_age_secs.or(self.max_claim_age_secs),
            default_heartbeat_secs: higher
                .default_heartbeat_secs
                .or(self.default_heartbeat_secs),
            lease_warning_secs: higher.lease_warning_secs.or(self.lease_warning_secs),
            worktree_isolation: higher.worktree_isolation.or(self.worktree_isolation),
            merge_check: higher.merge_check.or(self.merge_check),
            evidence_gate,
            max_command_timeout_secs: higher
                .max_command_timeout_secs
                .or(self.max_command_timeout_secs),
            max_output_bytes: higher.max_output_bytes.or(self.max_output_bytes),
            capture_evidence: higher.capture_evidence.or(self.capture_evidence),
            auto_expand_threshold: higher.auto_expand_threshold.or(self.auto_expand_threshold),
            fast_lane_complexity_max: higher
                .fast_lane_complexity_max
                .or(self.fast_lane_complexity_max),
            fast_lane_blast_radius_max: higher
                .fast_lane_blast_radius_max
                .or(self.fast_lane_blast_radius_max),
            review_tier_max_min: higher.review_tier_max_min.or(self.review_tier_max_min),
            review_tier_light_risk_max: higher
                .review_tier_light_risk_max
                .or(self.review_tier_light_risk_max),
            keys_dir: higher.keys_dir.clone().or_else(|| self.keys_dir.clone()),
            trust_list_path: higher
                .trust_list_path
                .clone()
                .or_else(|| self.trust_list_path.clone()),
            credentials_path: higher
                .credentials_path
                .clone()
                .or_else(|| self.credentials_path.clone()),
            secrets_dir: higher
                .secrets_dir
                .clone()
                .or_else(|| self.secrets_dir.clone()),
            api_key_file: higher
                .api_key_file
                .clone()
                .or_else(|| self.api_key_file.clone()),
            api_key_env: higher
                .api_key_env
                .clone()
                .or_else(|| self.api_key_env.clone()),
            llm_allow_api: higher.llm_allow_api.or(self.llm_allow_api),
            llm_base_url: higher
                .llm_base_url
                .clone()
                .or_else(|| self.llm_base_url.clone()),
            worktree_setup_commands: higher
                .worktree_setup_commands
                .clone()
                .or_else(|| self.worktree_setup_commands.clone()),
        }
    }
}

/// Fully resolved, validated Anvil State-RS configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AnvilConfig {
    /// Optional validated project identifier.
    pub project_id: Option<ProjectId>,
    /// Optional human-readable project name.
    pub project_name: Option<String>,
    /// Workspace storage layout.
    pub state_layout: StateLayout,

    /// Default claim lease duration in seconds.
    pub default_lease_secs: u64,
    /// Hard upper claim age cutoff in seconds.
    pub max_claim_age_secs: u64,
    /// Default heartbeat interval in seconds.
    pub default_heartbeat_secs: u64,
    /// Pre-expiry lease warning threshold in seconds.
    pub lease_warning_secs: u64,
    /// Git worktree isolation policy.
    pub worktree_isolation: WorktreeIsolation,
    /// Pre-merge freshness check mode.
    pub merge_check: MergeCheckMode,

    /// Evidence gate policy (strict ON by default).
    pub evidence_gate: EvidenceGatePolicy,
    /// Verification command timeout in seconds.
    pub max_command_timeout_secs: u64,
    /// Maximum captured bytes per verification stream.
    pub max_output_bytes: usize,
    /// Whether hooks automatically capture command evidence.
    pub capture_evidence: bool,

    /// Complexity threshold (`1..=5`) for subtask expansion.
    pub auto_expand_threshold: u8,
    /// Fast-lane complexity score ceiling (`1..=5`).
    pub fast_lane_complexity_max: u8,
    /// Fast-lane blast radius score ceiling (`1..=5`).
    pub fast_lane_blast_radius_max: u8,
    /// Score floor (`1..=5`) forcing `max` review tier.
    pub review_tier_max_min: u8,
    /// Confirmed risk ceiling (`1..=5`) eligible for `light` review tier.
    pub review_tier_light_risk_max: u8,

    /// Operator-only signing keys directory override.
    pub keys_dir: Option<PathBuf>,
    /// Operator-only Ed25519 trust list path override.
    pub trust_list_path: Option<PathBuf>,
    /// Operator-only credentials store path override.
    pub credentials_path: Option<PathBuf>,
    /// Operator-only secrets storage directory override.
    pub secrets_dir: Option<PathBuf>,
    /// Operator-only API key file path override.
    pub api_key_file: Option<PathBuf>,
    /// Operator-only API key environment variable name.
    pub api_key_env: Option<String>,
    /// Operator-only permission to invoke remote LLM APIs (`false` by default).
    pub llm_allow_api: bool,
    /// Operator-only custom LLM API endpoint base URL.
    pub llm_base_url: Option<String>,
    /// Operator-only worktree bootstrap commands.
    pub worktree_setup_commands: Vec<String>,
}

impl Default for AnvilConfig {
    fn default() -> Self {
        Self {
            project_id: None,
            project_name: None,
            state_layout: StateLayout::Home,
            default_lease_secs: DEFAULT_LEASE_SECS,
            max_claim_age_secs: DEFAULT_MAX_CLAIM_AGE_SECS,
            default_heartbeat_secs: DEFAULT_HEARTBEAT_SECS,
            lease_warning_secs: DEFAULT_LEASE_WARNING_SECS,
            worktree_isolation: WorktreeIsolation::Auto,
            merge_check: MergeCheckMode::Advisory,
            evidence_gate: EvidenceGatePolicy::default(),
            max_command_timeout_secs: DEFAULT_MAX_COMMAND_TIMEOUT_SECS,
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            capture_evidence: true,
            auto_expand_threshold: DEFAULT_AUTO_EXPAND_THRESHOLD,
            fast_lane_complexity_max: DEFAULT_FAST_LANE_COMPLEXITY_MAX,
            fast_lane_blast_radius_max: DEFAULT_FAST_LANE_BLAST_RADIUS_MAX,
            review_tier_max_min: DEFAULT_REVIEW_TIER_MAX_MIN,
            review_tier_light_risk_max: DEFAULT_REVIEW_TIER_LIGHT_RISK_MAX,
            keys_dir: None,
            trust_list_path: None,
            credentials_path: None,
            secrets_dir: None,
            api_key_file: None,
            api_key_env: None,
            llm_allow_api: false,
            llm_base_url: None,
            worktree_setup_commands: Vec::new(),
        }
    }
}

impl AnvilConfig {
    /// Validate all domain bounds, path hygiene, env-var naming, and secret-literal guards.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if let Some(name) = &self.project_name {
            let trimmed = name.trim();
            if trimmed.is_empty() || trimmed.len() > 256 {
                return Err(ConfigError::InvalidValue {
                    field: "project_name",
                    reason: "must be 1..=256 non-whitespace characters".to_owned(),
                });
            }
            if name.chars().any(|c| c.is_control()) {
                return Err(ConfigError::InvalidValue {
                    field: "project_name",
                    reason: "must not contain control characters".to_owned(),
                });
            }
            if contains_secret_literal(name) {
                return Err(ConfigError::InvalidValue {
                    field: "project_name",
                    reason: "must not contain embedded secret literals".to_owned(),
                });
            }
        }

        if !(60..=86_400).contains(&self.default_lease_secs) {
            return Err(ConfigError::InvalidValue {
                field: "default_lease_secs",
                reason: "must be between 60 and 86400 seconds".to_owned(),
            });
        }
        if self.max_claim_age_secs < self.default_lease_secs || self.max_claim_age_secs > 604_800 {
            return Err(ConfigError::InvalidValue {
                field: "max_claim_age_secs",
                reason: "must be >= default_lease_secs and <= 604800 seconds".to_owned(),
            });
        }
        if !(10..=3_600).contains(&self.default_heartbeat_secs) {
            return Err(ConfigError::InvalidValue {
                field: "default_heartbeat_secs",
                reason: "must be between 10 and 3600 seconds".to_owned(),
            });
        }
        if self.lease_warning_secs > self.default_lease_secs {
            return Err(ConfigError::InvalidValue {
                field: "lease_warning_secs",
                reason: "must be <= default_lease_secs".to_owned(),
            });
        }
        if !(1..=3_600).contains(&self.max_command_timeout_secs) {
            return Err(ConfigError::InvalidValue {
                field: "max_command_timeout_secs",
                reason: "must be between 1 and 3600 seconds".to_owned(),
            });
        }
        if !(1_024..=16_777_216).contains(&self.max_output_bytes) {
            return Err(ConfigError::InvalidValue {
                field: "max_output_bytes",
                reason: "must be between 1024 and 16777216 bytes".to_owned(),
            });
        }

        validate_score_range("auto_expand_threshold", self.auto_expand_threshold)?;
        validate_score_range("fast_lane_complexity_max", self.fast_lane_complexity_max)?;
        validate_score_range(
            "fast_lane_blast_radius_max",
            self.fast_lane_blast_radius_max,
        )?;
        validate_score_range("review_tier_max_min", self.review_tier_max_min)?;
        validate_score_range(
            "review_tier_light_risk_max",
            self.review_tier_light_risk_max,
        )?;
        if !(MIN_DELEGATED_REVIEW_RECEIPTS..=10).contains(
            &self
                .evidence_gate
                .delegated_approval
                .min_independent_reviews,
        ) {
            return Err(ConfigError::InvalidValue {
                field: "evidence_gate.delegated_approval.min_independent_reviews",
                reason: format!("must be between {MIN_DELEGATED_REVIEW_RECEIPTS} and 10"),
            });
        }

        validate_optional_path("keys_dir", self.keys_dir.as_deref())?;
        validate_optional_path("trust_list_path", self.trust_list_path.as_deref())?;
        validate_optional_path("credentials_path", self.credentials_path.as_deref())?;
        validate_optional_path("secrets_dir", self.secrets_dir.as_deref())?;
        validate_optional_path("api_key_file", self.api_key_file.as_deref())?;

        if let Some(env_name) = &self.api_key_env {
            validate_env_var_name("api_key_env", env_name)?;
        }
        if let Some(base_url) = &self.llm_base_url {
            validate_base_url("llm_base_url", base_url)?;
        }
        for cmd in &self.worktree_setup_commands {
            if cmd.trim().is_empty() || cmd.contains('\0') {
                return Err(ConfigError::InvalidValue {
                    field: "worktree_setup_commands",
                    reason: "commands must be non-empty and contain no NUL bytes".to_owned(),
                });
            }
            if contains_secret_literal(cmd) {
                return Err(ConfigError::InvalidValue {
                    field: "worktree_setup_commands",
                    reason: "commands must not contain embedded secret literals".to_owned(),
                });
            }
        }

        Ok(())
    }
}

fn validate_score_range(field: &'static str, val: u8) -> Result<(), ConfigError> {
    if !(1..=5).contains(&val) {
        return Err(ConfigError::InvalidValue {
            field,
            reason: format!("must be in 1..=5, got {val}"),
        });
    }
    Ok(())
}

fn validate_optional_path(field: &'static str, path: Option<&Path>) -> Result<(), ConfigError> {
    let Some(path) = path else {
        return Ok(());
    };
    let text = path.to_string_lossy();
    if text.trim().is_empty() || text.len() > 4096 {
        return Err(ConfigError::InvalidValue {
            field,
            reason: "path must be 1..=4096 characters".to_owned(),
        });
    }
    if text.chars().any(|c| c.is_control()) {
        return Err(ConfigError::InvalidValue {
            field,
            reason: "path must not contain NUL or control characters".to_owned(),
        });
    }
    if contains_secret_literal(&text) {
        return Err(ConfigError::InvalidValue {
            field,
            reason: "path must not contain embedded secret literals".to_owned(),
        });
    }
    Ok(())
}

fn validate_env_var_name(field: &'static str, name: &str) -> Result<(), ConfigError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 128 {
        return Err(ConfigError::InvalidValue {
            field,
            reason: "environment variable name must be 1..=128 ASCII characters".to_owned(),
        });
    }
    let valid_first = bytes[0].is_ascii_uppercase() || bytes[0] == b'_';
    let valid_rest = bytes
        .iter()
        .all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    if !valid_first || !valid_rest {
        return Err(ConfigError::InvalidValue {
            field,
            reason:
                "must be an uppercase POSIX env var name (^[A-Z_][A-Z0-9_]*$), not a secret literal"
                    .to_owned(),
        });
    }
    Ok(())
}

fn validate_base_url(field: &'static str, url: &str) -> Result<(), ConfigError> {
    if url.is_empty() || url.len() > 2048 {
        return Err(ConfigError::InvalidValue {
            field,
            reason: "URL must be 1..=2048 characters".to_owned(),
        });
    }
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ConfigError::InvalidValue {
            field,
            reason: "URL must not contain whitespace or control characters".to_owned(),
        });
    }
    let after_scheme = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or_else(|| ConfigError::InvalidValue {
            field,
            reason: "URL must start with http:// or https://".to_owned(),
        })?;
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    if authority.is_empty() {
        return Err(ConfigError::InvalidValue {
            field,
            reason: "URL must include a non-empty host".to_owned(),
        });
    }
    if authority.contains('@') || contains_secret_literal(url) {
        return Err(ConfigError::InvalidValue {
            field,
            reason: "URL must not embed credentials or secret literals".to_owned(),
        });
    }
    Ok(())
}

// ============================================================================
// Event-Layer Bounded YAML Validation & Deserialization (serde-saphyr 3.0)
// ============================================================================

#[derive(Clone, Copy)]
enum EventContainer {
    Sequence,
    Mapping { expecting_key: bool },
}

/// Validate a YAML document at the streaming parser event layer before deserialization.
///
/// Enforces byte limits, zero anchors (`&name`), zero aliases (`*name`),
/// nesting depth `<= limits.max_depth`, YAML 1.2 Core Schema tags only
/// (refusing `!!omap`, `!!pairs`, `!!set`, `!!binary`, `!!timestamp`, `!custom`,
/// `!include`, etc.), single document only, zero merge keys (`<<`), and bounded
/// event/node/scalar-byte counts.
pub fn validate_yaml_events(yaml: &str, limits: YamlLimits) -> Result<(), ConfigError> {
    if limits.max_depth == 0 || limits.max_depth > MAX_YAML_NESTING_DEPTH {
        return Err(ConfigError::InvalidValue {
            field: "max_depth",
            reason: format!("YAML max_depth must be in 1..={MAX_YAML_NESTING_DEPTH}"),
        });
    }
    if yaml.len() > limits.max_bytes {
        return Err(ConfigError::InputTooLarge {
            limit: limits.max_bytes,
            observed: yaml.len(),
        });
    }

    let parser_opts = granit_parser::options! {
        emit_unresolved_aliases: true,
        emit_anchor_events: true,
        block_nesting_limit: limits.max_depth.saturating_add(1),
        flow_nesting_limit: limits.max_depth.saturating_add(1),
        simple_key_max_lookahead: 1024,
        max_directive_bytes: 1024,
        max_reserved_directive_params: 16,
    };

    let mut events = 0usize;
    let mut nodes = 0usize;
    let mut documents = 0usize;
    let mut depth = 0usize;
    let mut total_scalar_bytes = 0usize;
    let mut stack: Vec<EventContainer> = Vec::with_capacity(limits.max_depth.min(64));

    for item in Parser::new_from_str_with_options(yaml, parser_opts) {
        let (event, span) = item.map_err(|err| map_scan_error(&err, limits))?;
        let line = span.start.line();
        let column = span.start.col().saturating_add(1);

        events = events.saturating_add(1);
        if events > limits.max_events {
            return Err(ConfigError::BudgetExceeded {
                reason: format!("event count exceeded limit ({})", limits.max_events),
            });
        }

        // Refuse all aliases and anchors immediately at the event layer.
        match &event {
            Event::Alias { .. } | Event::UnresolvedAlias { .. } => {
                return Err(ConfigError::YamlAliasOrAnchorForbidden {
                    kind: YamlReferenceKind::Alias,
                    line,
                    column,
                });
            }
            Event::Anchor { .. } => {
                return Err(ConfigError::YamlAliasOrAnchorForbidden {
                    kind: YamlReferenceKind::Anchor,
                    line,
                    column,
                });
            }
            _ => {}
        }
        if event.anchor_id().is_some() {
            return Err(ConfigError::YamlAliasOrAnchorForbidden {
                kind: YamlReferenceKind::Anchor,
                line,
                column,
            });
        }

        // Refuse every tag outside the YAML 1.2 Core Schema (`null`, `bool`, `int`, `float`, `str`, `seq`, `map`).
        if let Some(tag) = event.tag()
            && !tag.is_yaml_core_schema()
        {
            return Err(ConfigError::UnsupportedYamlTag {
                tag: redact_text(&tag.original()),
                line,
                column,
            });
        }

        match event {
            Event::DocumentStart { .. } => {
                documents = documents.saturating_add(1);
                if documents > 1 {
                    return Err(ConfigError::MultipleDocumentsForbidden);
                }
            }
            Event::MappingStart { .. } => {
                nodes = nodes.saturating_add(1);
                if nodes > limits.max_nodes {
                    return Err(ConfigError::BudgetExceeded {
                        reason: format!("node count exceeded limit ({})", limits.max_nodes),
                    });
                }
                depth = depth.saturating_add(1);
                if depth > limits.max_depth {
                    return Err(ConfigError::NestingDepthExceeded {
                        limit: limits.max_depth,
                        observed: depth,
                    });
                }
                stack.push(EventContainer::Mapping {
                    expecting_key: true,
                });
            }
            Event::SequenceStart { .. } => {
                nodes = nodes.saturating_add(1);
                if nodes > limits.max_nodes {
                    return Err(ConfigError::BudgetExceeded {
                        reason: format!("node count exceeded limit ({})", limits.max_nodes),
                    });
                }
                depth = depth.saturating_add(1);
                if depth > limits.max_depth {
                    return Err(ConfigError::NestingDepthExceeded {
                        limit: limits.max_depth,
                        observed: depth,
                    });
                }
                stack.push(EventContainer::Sequence);
            }
            Event::MappingEnd { .. } | Event::SequenceEnd { .. } => {
                depth = depth.saturating_sub(1);
                stack.pop();
                toggle_parent_mapping_slot(&mut stack);
            }
            Event::Scalar { value, style, .. } => {
                nodes = nodes.saturating_add(1);
                if nodes > limits.max_nodes {
                    return Err(ConfigError::BudgetExceeded {
                        reason: format!("node count exceeded limit ({})", limits.max_nodes),
                    });
                }
                total_scalar_bytes = total_scalar_bytes.saturating_add(value.len());
                if total_scalar_bytes > limits.max_scalar_bytes {
                    return Err(ConfigError::BudgetExceeded {
                        reason: format!(
                            "total scalar bytes exceeded limit ({})",
                            limits.max_scalar_bytes
                        ),
                    });
                }
                let in_mapping_key = matches!(
                    stack.last(),
                    Some(EventContainer::Mapping {
                        expecting_key: true
                    })
                );
                if in_mapping_key && style.is_plain() && value == "<<" {
                    return Err(ConfigError::MergeKeyForbidden { line, column });
                }
                toggle_parent_mapping_slot(&mut stack);
            }
            _ => {}
        }
    }

    Ok(())
}

fn toggle_parent_mapping_slot(stack: &mut [EventContainer]) {
    if let Some(EventContainer::Mapping { expecting_key }) = stack.last_mut() {
        *expecting_key = !*expecting_key;
    }
}

fn map_scan_error(err: &granit_parser::ScanError, limits: YamlLimits) -> ConfigError {
    let line = err.marker().line();
    let column = err.marker().col().saturating_add(1);
    match err.kind() {
        ScanErrorKind::RecursionLimitExceeded => ConfigError::NestingDepthExceeded {
            limit: limits.max_depth,
            observed: limits.max_depth.saturating_add(1),
        },
        ScanErrorKind::UnknownAnchor => ConfigError::YamlAliasOrAnchorForbidden {
            kind: YamlReferenceKind::Alias,
            line,
            column,
        },
        ScanErrorKind::UndeclaredTagHandle => ConfigError::UnsupportedYamlTag {
            tag: "<undeclared-tag-handle>".to_owned(),
            line,
            column,
        },
        ScanErrorKind::InputByteLimitExceeded { limit } => ConfigError::InputTooLarge {
            limit: *limit,
            observed: limit.saturating_add(1),
        },
        ScanErrorKind::DirectiveByteLimitExceeded { limit } => ConfigError::BudgetExceeded {
            reason: format!("directive bytes exceeded limit ({limit})"),
        },
        ScanErrorKind::TooManyReservedDirectiveParams { limit } => ConfigError::BudgetExceeded {
            reason: format!("reserved directive parameters exceeded limit ({limit})"),
        },
        ScanErrorKind::MultipleDocumentsUnsupported => ConfigError::MultipleDocumentsForbidden,
        _ => ConfigError::YamlParse {
            reason: redact_text(&err.to_string()),
        },
    }
}

fn strict_saphyr_options(limits: YamlLimits) -> Options {
    let budget = serde_saphyr::budget! {
        max_reader_input_bytes: Some(limits.max_bytes),
        simple_key_max_lookahead: 1024,
        flow_nesting_limit: limits.max_depth.saturating_add(1),
        max_events: limits.max_events,
        max_aliases: 0,
        max_anchors: 0,
        max_recorded_anchor_events: 0,
        max_recorded_anchor_bytes: 0,
        max_depth: limits.max_depth,
        max_inclusion_depth: 0,
        max_documents: 1,
        max_nodes: limits.max_nodes,
        max_total_scalar_bytes: limits.max_scalar_bytes,
        max_merge_keys: 0,
        enforce_alias_anchor_ratio: true,
        alias_anchor_min_aliases: 1,
        alias_anchor_ratio_multiplier: 1,
    };

    let alias_limits = serde_saphyr::alias_limits! {
        max_total_replayed_events: 0,
        max_replay_stack_depth: 0,
        max_alias_expansions_per_anchor: 0,
    };

    serde_saphyr::options! {
        budget: budget,
        duplicate_keys: DuplicateKeyPolicy::Error,
        merge_keys: MergeKeyPolicy::Error,
        alias_limits: alias_limits,
        strict_booleans: true,
        reject_unsupported_tags: true,
        reject_tagged_field_names: true,
        non_finite_float_policy: NonFiniteFloatPolicy::Reject,
        with_snippet: false,
    }
}

fn map_saphyr_error(err: &serde_saphyr::Error, limits: YamlLimits) -> ConfigError {
    match err {
        serde_saphyr::Error::WithSnippet { error, .. } => map_saphyr_error(error, limits),
        serde_saphyr::Error::AliasError { error, .. } => map_saphyr_error(error, limits),
        serde_saphyr::Error::UnknownAnchor { location } => {
            ConfigError::YamlAliasOrAnchorForbidden {
                kind: YamlReferenceKind::Alias,
                line: location.line() as usize,
                column: location.column() as usize,
            }
        }
        serde_saphyr::Error::AliasReplayLimitExceeded { location, .. }
        | serde_saphyr::Error::AliasExpansionLimitExceeded { location, .. }
        | serde_saphyr::Error::AliasReplayStackDepthExceeded { location, .. }
        | serde_saphyr::Error::AliasReplayCounterOverflow { location } => {
            ConfigError::YamlAliasOrAnchorForbidden {
                kind: YamlReferenceKind::Alias,
                line: location.line() as usize,
                column: location.column() as usize,
            }
        }
        serde_saphyr::Error::UnsupportedTag { tag, location } => ConfigError::UnsupportedYamlTag {
            tag: redact_text(tag),
            line: location.line() as usize,
            column: location.column() as usize,
        },
        serde_saphyr::Error::MergeKeyNotAllowed { location } => ConfigError::MergeKeyForbidden {
            line: location.line() as usize,
            column: location.column() as usize,
        },
        serde_saphyr::Error::DuplicateMappingKey { key, .. } => ConfigError::DuplicateKey {
            key: redact_text(key.as_deref().unwrap_or("<unknown>")),
        },
        serde_saphyr::Error::MultipleDocuments { .. } => ConfigError::MultipleDocumentsForbidden,
        serde_saphyr::Error::Budget { breach, location } => match breach {
            BudgetBreach::Aliases { .. } | BudgetBreach::AliasAnchorRatio { .. } => {
                ConfigError::YamlAliasOrAnchorForbidden {
                    kind: YamlReferenceKind::Alias,
                    line: location.line() as usize,
                    column: location.column() as usize,
                }
            }
            BudgetBreach::Anchors { .. }
            | BudgetBreach::RecordedAnchorEvents { .. }
            | BudgetBreach::RecordedAnchorBytes { .. } => ConfigError::YamlAliasOrAnchorForbidden {
                kind: YamlReferenceKind::Anchor,
                line: location.line() as usize,
                column: location.column() as usize,
            },
            BudgetBreach::Depth { depth } => ConfigError::NestingDepthExceeded {
                limit: limits.max_depth,
                observed: *depth,
            },
            BudgetBreach::Documents { .. } => ConfigError::MultipleDocumentsForbidden,
            BudgetBreach::MergeKeys { .. } => ConfigError::MergeKeyForbidden {
                line: location.line() as usize,
                column: location.column() as usize,
            },
            BudgetBreach::InputBytes { input_bytes } => ConfigError::InputTooLarge {
                limit: limits.max_bytes,
                observed: *input_bytes,
            },
            other => ConfigError::BudgetExceeded {
                reason: redact_text(&format!("{other:?}")),
            },
        },
        other => ConfigError::YamlParse {
            reason: redact_text(&other.to_string()),
        },
    }
}

/// Deserialize a typed value from YAML text using two-layer bounded `serde-saphyr` hardening.
pub fn parse_bounded_yaml<T: DeserializeOwned>(
    yaml: &str,
    limits: YamlLimits,
) -> Result<T, ConfigError> {
    validate_yaml_events(yaml, limits)?;
    let opts = strict_saphyr_options(limits);
    serde_saphyr::from_str_with_options(yaml, opts).map_err(|err| map_saphyr_error(&err, limits))
}

/// Deserialize a typed value from YAML text using default [`YamlLimits`].
pub fn parse_bounded_yaml_default<T: DeserializeOwned>(yaml: &str) -> Result<T, ConfigError> {
    parse_bounded_yaml(yaml, YamlLimits::default())
}

/// Parse a [`ConfigLayer`] from YAML text, treating empty/null/comment-only files as empty defaults.
pub fn load_config_layer_from_str(
    yaml: &str,
    limits: YamlLimits,
) -> Result<ConfigLayer, ConfigError> {
    validate_yaml_events(yaml, limits)?;
    if is_effectively_empty_yaml(yaml) {
        return Ok(ConfigLayer::default());
    }
    let opts = strict_saphyr_options(limits);
    let parsed: Option<ConfigLayer> = serde_saphyr::from_str_with_options(yaml, opts)
        .map_err(|err| map_saphyr_error(&err, limits))?;
    Ok(parsed.unwrap_or_default())
}

fn is_effectively_empty_yaml(yaml: &str) -> bool {
    yaml.lines().all(|line| {
        let trimmed = line.trim();
        trimmed.is_empty() || trimmed.starts_with('#')
    })
}

/// Read UTF-8 text from a regular file on disk enforcing `limits.max_bytes` strictly.
///
/// On Unix, opens with `O_NONBLOCK` so named pipes (FIFOs) cannot hang the loader
/// before the regular-file check rejects them.
pub fn read_bounded_utf8_file(path: &Path, limits: YamlLimits) -> Result<String, ConfigError> {
    read_config_text(path, limits, false)
}

fn read_config_text(
    path: &Path,
    limits: YamlLimits,
    no_follow: bool,
) -> Result<String, ConfigError> {
    if no_follow && fs::symlink_metadata(path).is_ok_and(|meta| !meta.is_file()) {
        return Err(ConfigError::NotRegularFile {
            path: path.display().to_string(),
        });
    }
    let mut open_opts = fs::OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(libc::O_NONBLOCK | if no_follow { libc::O_NOFOLLOW } else { 0 });
    }

    let file = open_opts.open(path).map_err(|err| {
        if err.kind() == IoErrorKind::NotFound {
            ConfigError::FileNotFound {
                path: path.display().to_string(),
            }
        } else {
            ConfigError::Io {
                path: path.display().to_string(),
                reason: redact_text(&err.to_string()),
            }
        }
    })?;

    let meta = file.metadata().map_err(|err| ConfigError::Io {
        path: path.display().to_string(),
        reason: redact_text(&err.to_string()),
    })?;
    if !meta.is_file() {
        return Err(ConfigError::NotRegularFile {
            path: path.display().to_string(),
        });
    }

    // Never trust `meta.len()` for unbounded pre-allocation; bound both capacity and read bytes.
    let mut buf = Vec::with_capacity(limits.max_bytes.min(INITIAL_READ_CAPACITY_CAP));
    let read_cap = (limits.max_bytes as u64).saturating_add(1);
    file.take(read_cap)
        .read_to_end(&mut buf)
        .map_err(|err| ConfigError::Io {
            path: path.display().to_string(),
            reason: redact_text(&err.to_string()),
        })?;

    if buf.len() > limits.max_bytes {
        return Err(ConfigError::InputTooLarge {
            limit: limits.max_bytes,
            observed: buf.len(),
        });
    }

    String::from_utf8(buf).map_err(|_| ConfigError::InvalidUtf8 {
        path: path.display().to_string(),
    })
}

/// Read and parse a [`ConfigLayer`] from a file on disk using bounded `serde-saphyr` parsing.
pub fn load_config_layer_from_path(
    path: &Path,
    limits: YamlLimits,
) -> Result<ConfigLayer, ConfigError> {
    let text = read_bounded_utf8_file(path, limits)?;
    load_config_layer_from_str(&text, limits)
}

/// Load a native state layer without following a redirected config file.
pub fn load_workspace_config_layer(
    path: &Path,
    limits: YamlLimits,
) -> Result<ConfigLayer, ConfigError> {
    let text = read_config_text(path, limits, true)?;
    load_config_layer_from_str(&text, limits)
}

// ============================================================================
// Precedence Merging & Global Config Resolution
// ============================================================================

/// Merge config layers with strict precedence `CLI > project > global > default` and validate.
pub fn merge_config_layers(
    global: &ConfigLayer,
    project: &ConfigLayer,
    cli: &ConfigLayer,
) -> Result<AnvilConfig, ConfigError> {
    let merged = global.merge_over(project).merge_over(cli);
    let defaults = AnvilConfig::default();

    let resolved = AnvilConfig {
        project_id: merged.project_id,
        project_name: merged.project_name,
        state_layout: merged.state_layout.unwrap_or(defaults.state_layout),
        default_lease_secs: merged
            .default_lease_secs
            .unwrap_or(defaults.default_lease_secs),
        max_claim_age_secs: merged
            .max_claim_age_secs
            .unwrap_or(defaults.max_claim_age_secs),
        default_heartbeat_secs: merged
            .default_heartbeat_secs
            .unwrap_or(defaults.default_heartbeat_secs),
        lease_warning_secs: merged
            .lease_warning_secs
            .unwrap_or(defaults.lease_warning_secs),
        worktree_isolation: merged
            .worktree_isolation
            .unwrap_or(defaults.worktree_isolation),
        merge_check: merged.merge_check.unwrap_or(defaults.merge_check),
        evidence_gate: merged
            .evidence_gate
            .map(EvidenceGatePolicyLayer::resolve)
            .unwrap_or(defaults.evidence_gate),
        max_command_timeout_secs: merged
            .max_command_timeout_secs
            .unwrap_or(defaults.max_command_timeout_secs),
        max_output_bytes: merged.max_output_bytes.unwrap_or(defaults.max_output_bytes),
        capture_evidence: merged.capture_evidence.unwrap_or(defaults.capture_evidence),
        auto_expand_threshold: merged
            .auto_expand_threshold
            .unwrap_or(defaults.auto_expand_threshold),
        fast_lane_complexity_max: merged
            .fast_lane_complexity_max
            .unwrap_or(defaults.fast_lane_complexity_max),
        fast_lane_blast_radius_max: merged
            .fast_lane_blast_radius_max
            .unwrap_or(defaults.fast_lane_blast_radius_max),
        review_tier_max_min: merged
            .review_tier_max_min
            .unwrap_or(defaults.review_tier_max_min),
        review_tier_light_risk_max: merged
            .review_tier_light_risk_max
            .unwrap_or(defaults.review_tier_light_risk_max),
        keys_dir: merged.keys_dir,
        trust_list_path: merged.trust_list_path,
        credentials_path: merged.credentials_path,
        secrets_dir: merged.secrets_dir,
        api_key_file: merged.api_key_file,
        api_key_env: merged.api_key_env,
        llm_allow_api: merged.llm_allow_api.unwrap_or(defaults.llm_allow_api),
        llm_base_url: merged.llm_base_url,
        worktree_setup_commands: merged
            .worktree_setup_commands
            .unwrap_or(defaults.worktree_setup_commands),
    };

    resolved.validate()?;
    Ok(resolved)
}

/// Resolve the default operator global configuration path from process environment:
/// 1. `ANVIL_GLOBAL_CONFIG`
/// 2. `$XDG_CONFIG_HOME/anvil/config.yaml`
/// 3. `$HOME/.config/anvil/config.yaml`
#[must_use]
pub fn global_config_path() -> Option<PathBuf> {
    let explicit = env::var("ANVIL_GLOBAL_CONFIG").ok();
    let xdg = env::var("XDG_CONFIG_HOME").ok();
    let home = home_dir().map(|p| p.to_string_lossy().into_owned());
    resolve_global_config_path(explicit.as_deref(), xdg.as_deref(), home.as_deref())
}

/// Pure global configuration path resolver (`ANVIL_GLOBAL_CONFIG > XDG_CONFIG_HOME > HOME`).
#[must_use]
pub fn resolve_global_config_path(
    anvil_global_config: Option<&str>,
    xdg_config_home: Option<&str>,
    home: Option<&str>,
) -> Option<PathBuf> {
    let home_path = home
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    if let Some(explicit) = anvil_global_config.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(expand_home_prefix_with(explicit, home_path.as_deref()));
    }
    if let Some(xdg) = xdg_config_home.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(
            expand_home_prefix_with(xdg, home_path.as_deref())
                .join("anvil")
                .join("config.yaml"),
        );
    }
    home_path.map(|h| h.join(".config").join("anvil").join("config.yaml"))
}

fn home_dir() -> Option<PathBuf> {
    if let Ok(home) = env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    if let Ok(profile) = env::var("USERPROFILE") {
        let trimmed = profile.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    None
}

fn expand_home_prefix_with(raw: &str, home: Option<&Path>) -> PathBuf {
    if raw == "~" {
        return home
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from(raw));
    }
    if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\"))
        && let Some(home) = home
    {
        return home.join(rest);
    }
    PathBuf::from(raw)
}

// ============================================================================
// Repository Provenance Check (Fail-Closed Git-Tracked Detection)
// ============================================================================

/// Determines whether a configuration file path is controlled by a git repository.
///
/// Implementations MUST fail closed (returning `true`) whenever provenance
/// cannot be positively verified as untracked.
pub trait RepoProvenanceChecker {
    /// Return `true` if `path` (or any symlink traversed to reach it) is tracked
    /// by a git repository or cannot be proven untracked.
    fn is_repository_controlled(&self, path: &Path) -> bool;
}

/// Fail-closed git provenance checker that walks symlinks, strips `GIT_*`
/// redirecting environment variables, and verifies enclosing `.git` checkouts.
#[derive(Debug, Default, Clone, Copy)]
pub struct GitProvenanceChecker;

impl RepoProvenanceChecker for GitProvenanceChecker {
    fn is_repository_controlled(&self, path: &Path) -> bool {
        let literal = if path.is_absolute() {
            path.to_path_buf()
        } else {
            match env::current_dir() {
                Ok(cwd) => cwd.join(path),
                Err(_) => return true, // fail closed
            }
        };

        // Check every symlink encountered while resolving `literal` so a git-tracked
        // symlink pointing outside the checkout cannot masquerade as untracked.
        let links = match collect_followed_symlinks(&literal) {
            Ok(links) => links,
            Err(_) => return true, // symlink loop or unreadable ancestry: fail closed
        };
        if links
            .iter()
            .any(|link| is_tracked_by_any_enclosing_git(link))
        {
            return true;
        }

        let resolved = match fs::canonicalize(&literal) {
            Ok(canon) => canon,
            Err(_) => return true, // unreadable/unresolvable target: fail closed
        };
        is_tracked_by_any_enclosing_git(&resolved)
    }
}

fn collect_followed_symlinks(path: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut links = Vec::new();
    let mut here = PathBuf::new();

    // Seed initial path components into an owned component stack so link targets
    // can be pushed cleanly without lifetime entanglement.
    let mut init_parts: Vec<PathComponent> =
        path.components().map(PathComponent::from_std).collect();
    init_parts.reverse();

    let mut hops = 0usize;

    while let Some(part) = init_parts.pop() {
        match part {
            PathComponent::Prefix(p) => {
                here.push(p);
                continue;
            }
            PathComponent::RootDir => {
                here.push(Path::new("/"));
                continue;
            }
            PathComponent::CurDir => continue,
            PathComponent::ParentDir => {
                here.pop();
                continue;
            }
            PathComponent::Normal(seg) => {
                let step = here.join(&seg);
                match fs::symlink_metadata(&step) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        hops += 1;
                        if hops > MAX_SYMLINK_HOPS {
                            return Err(std::io::Error::other("too many symbolic links"));
                        }
                        links.push(step.clone());
                        let target = fs::read_link(&step)?;
                        if target.is_absolute() {
                            here = PathBuf::new();
                        }
                        let mut target_parts: Vec<PathComponent> =
                            target.components().map(PathComponent::from_std).collect();
                        target_parts.reverse();
                        init_parts.extend(target_parts);
                    }
                    Ok(_) => {
                        here = step;
                    }
                    Err(err) if err.kind() == IoErrorKind::NotFound => {
                        here = step;
                    }
                    Err(err) => return Err(err),
                }
            }
        }
    }

    Ok(links)
}

enum PathComponent {
    Prefix(std::ffi::OsString),
    RootDir,
    CurDir,
    ParentDir,
    Normal(std::ffi::OsString),
}

impl PathComponent {
    fn from_std(c: Component<'_>) -> Self {
        match c {
            Component::Prefix(p) => Self::Prefix(p.as_os_str().to_os_string()),
            Component::RootDir => Self::RootDir,
            Component::CurDir => Self::CurDir,
            Component::ParentDir => Self::ParentDir,
            Component::Normal(s) => Self::Normal(s.to_os_string()),
        }
    }
}

fn is_tracked_by_any_enclosing_git(path: &Path) -> bool {
    for ancestor in path.ancestors().skip(1) {
        let dot_git = ancestor.join(".git");
        if fs::symlink_metadata(&dot_git).is_ok() {
            let Ok(rel) = path.strip_prefix(ancestor) else {
                return true; // fail closed
            };
            let rel_posix = path_to_posix(rel);
            if is_tracked_in_work_tree(ancestor, &rel_posix) {
                return true;
            }
        }
    }
    false
}

fn path_to_posix(rel: &Path) -> String {
    let mut parts = Vec::new();
    for comp in rel.components() {
        parts.push(comp.as_os_str().to_string_lossy().into_owned());
    }
    parts.join("/")
}

fn is_tracked_in_work_tree(root: &Path, relative_posix: &str) -> bool {
    let pathspec = format!(":(icase,literal){relative_posix}");
    let dot_git = root.join(".git");

    let mut ls_cmd = sanitized_git_command(root);
    ls_cmd
        .arg("-c")
        .arg("core.fsmonitor=false")
        .arg(format!("--git-dir={}", dot_git.display()))
        .arg(format!("--work-tree={}", root.display()))
        .arg("ls-files")
        .arg("--error-unmatch")
        .arg("--")
        .arg(&pathspec);

    let Some((ls_code, _ls_stdout, ls_stderr)) = run_command_bounded(ls_cmd, GIT_PROBE_TIMEOUT)
    else {
        return true; // fail closed on spawn error or timeout
    };

    let expected_unmatched = format!("error: pathspec '{pathspec}' did not match any file");
    let stderr_text = String::from_utf8_lossy(&ls_stderr);
    if ls_code != 1 || !stderr_text.contains(&expected_unmatched) {
        return true; // tracked or unverifiable
    }

    // Ownership probe without `--git-dir`/`--work-tree`: ensures foreign-owned
    // checkouts (rejected by Git's `safe.directory` guard) also fail closed.
    let mut own_cmd = sanitized_git_command(root);
    own_cmd
        .arg("-c")
        .arg("core.fsmonitor=false")
        .arg("rev-parse")
        .arg("--git-dir");

    let Some((own_code, _, _)) = run_command_bounded(own_cmd, GIT_PROBE_TIMEOUT) else {
        return true;
    };
    own_code != 0
}

fn sanitized_git_command(cwd: &Path) -> Command {
    let mut cmd = Command::new("git");
    cmd.current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("LC_ALL", "C")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0");
    for var in GIT_REDIRECTING_ENV {
        cmd.env_remove(var);
    }
    cmd
}

fn terminate_probe_process_tree(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        let pgid = format!("-{}", child.id());
        let _ = Command::new("kill")
            .args(["-s", "KILL", "--", &pgid])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let _ = child.kill();
}

fn run_command_bounded(mut cmd: Command, timeout: Duration) -> Option<(i32, Vec<u8>, Vec<u8>)> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd.spawn().ok()?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let stdout_handle = stdout_pipe.map(|r| thread::spawn(move || read_capped(r, 64 * 1024)));
    let stderr_handle = stderr_pipe.map(|r| thread::spawn(move || read_capped(r, 64 * 1024)));

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    terminate_probe_process_tree(&mut child);
                    let _ = child.wait();
                    break None;
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                terminate_probe_process_tree(&mut child);
                let _ = child.wait();
                break None;
            }
        }
    };

    let stdout = stdout_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();
    let stderr = stderr_handle
        .and_then(|h| h.join().ok())
        .unwrap_or_default();

    let code = status?.code()?;
    Some((code, stdout, stderr))
}

fn read_capped<R: Read>(mut reader: R, max_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let remaining = max_bytes.saturating_sub(out.len());
                if remaining > 0 {
                    out.extend_from_slice(&chunk[..remaining.min(n)]);
                }
            }
        }
    }
    out
}

// ============================================================================
// High-Level Config Loader Entrypoints
// ============================================================================

/// Options controlling multi-layer configuration loading.
#[derive(Debug, Clone, Default)]
pub struct ConfigLoadOptions<'a> {
    /// Optional explicit global config path. Missing file is treated as empty defaults.
    pub global_path: Option<&'a Path>,
    /// Optional project config path.
    pub project_path: Option<&'a Path>,
    /// Highest-precedence CLI override layer.
    pub cli_overrides: ConfigLayer,
    /// Bounded YAML parsing limits.
    pub limits: YamlLimits,
    /// When `true`, a missing `project_path` returns [`ConfigError::FileNotFound`].
    pub require_project_file: bool,
}

/// Load and merge configuration (`CLI > project > global > default`) using [`GitProvenanceChecker`].
pub fn load_config(opts: &ConfigLoadOptions<'_>) -> Result<AnvilConfig, ConfigError> {
    load_config_with_checker(opts, &GitProvenanceChecker)
}

/// Load and merge configuration (`CLI > project > global > default`) with an explicit provenance checker.
pub fn load_config_with_checker(
    opts: &ConfigLoadOptions<'_>,
    checker: &dyn RepoProvenanceChecker,
) -> Result<AnvilConfig, ConfigError> {
    load_layers(opts, checker, load_config_layer_from_path)
}

/// Native workspaces never follow configuration symlinks. The general-purpose
/// loader still supports Git provenance checks for explicitly supplied links.
pub fn load_workspace_config(opts: &ConfigLoadOptions<'_>) -> Result<AnvilConfig, ConfigError> {
    load_layers(opts, &GitProvenanceChecker, load_workspace_config_layer)
}

fn load_layers(
    opts: &ConfigLoadOptions<'_>,
    checker: &dyn RepoProvenanceChecker,
    read_layer: fn(&Path, YamlLimits) -> Result<ConfigLayer, ConfigError>,
) -> Result<AnvilConfig, ConfigError> {
    let global_layer = match opts.global_path {
        Some(path) => match read_layer(path, opts.limits) {
            Ok(layer) => layer,
            Err(ConfigError::FileNotFound { .. }) => ConfigLayer::default(),
            Err(err) => return Err(err),
        },
        None => ConfigLayer::default(),
    };

    let project_layer = match opts.project_path {
        Some(path) => match read_layer(path, opts.limits) {
            Ok(layer) => {
                let forbidden = layer.forbidden_tracked_keys();
                if !forbidden.is_empty() && checker.is_repository_controlled(path) {
                    return Err(ConfigError::TrackedConfigForbiddenKeys {
                        path: path.display().to_string(),
                        keys: forbidden,
                    });
                }
                layer
            }
            Err(ConfigError::FileNotFound { .. }) if !opts.require_project_file => {
                ConfigLayer::default()
            }
            Err(err) => return Err(err),
        },
        None => ConfigLayer::default(),
    };

    merge_config_layers(&global_layer, &project_layer, &opts.cli_overrides)
}
