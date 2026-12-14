//! Typed error hierarchy for `anvil-core`.

use thiserror::Error;

/// Typed category for [`CoreError::InvalidWorkspaceLabel`] failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceLabelViolation {
    /// Label contained C0/C1 control characters.
    ControlChars,
    /// Label contained Unicode bidirectional control/override characters (including `U+061C`).
    BidiControl,
    /// Label contained a disallowed secret literal (including AWS key-ID shapes).
    SecretLiteral,
    /// Trimmed label was empty or exceeded [`crate::MAX_WORKSPACE_LABEL_BYTES`].
    InvalidLength,
}

/// Top-level error type for domain operations in `anvil-core`.
#[derive(Debug, Error)]
pub enum CoreError {
    /// A strongly typed identifier failed validation.
    #[error("invalid {kind} {value:?}: {reason}")]
    InvalidId {
        /// Identifier type name (for example, `"TaskId"`).
        kind: &'static str,
        /// Rejected raw input.
        value: String,
        /// Human-readable validation failure reason.
        reason: &'static str,
    },

    /// A timestamp string was not valid canonical RFC 3339 UTC (`Z`).
    #[error("invalid RFC 3339 Z timestamp {value:?}: {reason}")]
    InvalidTimestamp {
        /// Rejected raw input.
        value: String,
        /// Failure reason.
        reason: String,
    },

    /// A conflict-group file path failed safety normalization.
    #[error("invalid conflict file path {path:?}: {reason}")]
    InvalidConflictPath {
        /// Rejected raw path.
        path: String,
        /// Failure reason.
        reason: &'static str,
    },

    /// A workspace or remote-host display label failed validation (never echoes raw input).
    #[error("invalid workspace label: {reason}")]
    InvalidWorkspaceLabel {
        /// Typed violation category for callers mapping to protocol error codes.
        kind: WorkspaceLabelViolation,
        /// Human-readable validation failure reason.
        reason: &'static str,
    },

    /// Canonical JSON encoding or domain-separated hashing failed.
    #[error(transparent)]
    CanonicalJson(#[from] CanonicalJsonError),

    /// A domain state transition or evidence gate failed.
    #[error(transparent)]
    Transition(#[from] TransitionError),

    /// Cryptographic signing, key storage, or verification failed.
    #[error(transparent)]
    Signing(#[from] SigningError),

    /// Independent command verification failed.
    #[error(transparent)]
    Verify(#[from] VerifyError),

    /// Bounded YAML configuration loading or validation failed.
    #[error(transparent)]
    Config(#[from] ConfigError),
}

/// Errors produced by canonical JSON encoding and domain-separated hashing.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CanonicalJsonError {
    /// Floating-point numbers are forbidden in canonical JSON.
    #[error("canonical JSON refused: float_forbidden at {path}")]
    FloatForbidden {
        /// JSON path where the float appeared.
        path: String,
    },

    /// Integer outside signed 64-bit range (`i64::MIN..=i64::MAX`).
    #[error("canonical JSON refused: integer_out_of_range at {path}")]
    IntegerOutOfRange {
        /// JSON path where the integer appeared.
        path: String,
    },

    /// Maximum nesting depth exceeded.
    #[error("canonical JSON refused: depth_exceeded ({limit}) at {path}")]
    DepthExceeded {
        /// JSON path where depth exceeded the ceiling.
        path: String,
        /// Configured depth limit.
        limit: usize,
    },

    /// Maximum JSON node budget exceeded.
    #[error("canonical JSON refused: node_limit_exceeded ({limit}) at {path}")]
    NodeLimitExceeded {
        /// JSON path where node count exceeded the ceiling.
        path: String,
        /// Configured node limit.
        limit: usize,
    },

    /// Maximum serialized byte size exceeded.
    #[error("canonical JSON refused: byte_limit_exceeded ({limit})")]
    ByteLimitExceeded {
        /// Configured byte limit.
        limit: usize,
    },

    /// Maximum single string byte size exceeded.
    #[error("canonical JSON refused: string_byte_limit_exceeded ({limit}) at {path}")]
    StringByteLimitExceeded {
        /// JSON path of the oversized string.
        path: String,
        /// Configured string byte limit.
        limit: usize,
    },

    /// Hash domain separator did not meet ASCII + single trailing NUL requirements.
    #[error("invalid hash domain: {reason}")]
    InvalidDomain {
        /// Failure reason.
        reason: &'static str,
    },

    /// Converting a Rust value into `serde_json::Value` failed.
    #[error("canonical JSON serialization failed: {0}")]
    SerializeFailed(String),
}

/// Errors produced by pure domain state-machine transitions and evidence gates.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum TransitionError {
    /// Requested task transition is not permitted from the current state.
    #[error("invalid task transition from {from} to {to}")]
    InvalidTaskTransition {
        /// Current status.
        from: String,
        /// Attempted target status.
        to: String,
    },

    /// Requested PRD transition is not permitted from the current state.
    #[error("invalid PRD transition from {from} to {to}")]
    InvalidPrdTransition {
        /// Current status.
        from: String,
        /// Attempted target status.
        to: String,
    },

    /// Task cannot become ready or be claimed unless its owning PRD is approved.
    #[error("owning PRD {prd_id} is {status}, must be approved")]
    OwningPrdNotApproved {
        /// Owning PRD ID.
        prd_id: String,
        /// Current PRD status.
        status: String,
    },

    /// Owning PRD is approved on an older or mismatched revision/digest lineage.
    #[error("owning PRD {prd_id} approval lineage mismatch: {reason}")]
    OwningPrdLineageMismatch {
        /// Owning PRD ID.
        prd_id: String,
        /// Specific revision or digest mismatch reason.
        reason: String,
    },

    /// Permanent PRD approval, task acceptance, or accepted-task invalidation requires
    /// explicit human confirmation authority.
    #[error("explicit human approval authority required for {operation}: {reason}")]
    HumanApprovalRequired {
        /// Operation name (for example, `"prd_approval"`, `"task_acceptance"`, `"invalidate_accepted"`).
        operation: String,
        /// Specific authorization failure reason.
        reason: String,
    },

    /// Delegated task acceptance policy was disabled, misconfigured, or lacked valid receipts.
    #[error("delegated approval denied: {reason}")]
    DelegatedApprovalDenied {
        /// Specific delegated policy or reviewer receipt failure reason.
        reason: String,
    },

    /// Accepted tasks remain immutable absent completion (`accepted -> done`) or explicit
    /// `invalidate-accepted` reopen.
    #[error(
        "accepted task {task_id} is immutable against direct transition to {attempted_target}; use explicit invalidate-accepted reopen"
    )]
    AcceptedTaskImmutable {
        /// Task identifier.
        task_id: String,
        /// Rejected target status.
        attempted_target: String,
    },

    /// Explicit `invalidate-accepted` reopen failed safety checks.
    #[error("invalidate-accepted reopen failed: {reason}")]
    AcceptanceInvalidationFailed {
        /// Specific invalidation failure reason.
        reason: String,
    },

    /// Audited non-success closure validation failed.
    #[error("task closure validation failed: {reason}")]
    ClosureValidationFailed {
        /// Specific closure validation failure reason.
        reason: String,
    },

    /// One or more task dependencies are not yet `done`.
    #[error("task dependencies not done: {unmet:?}")]
    UnmetDependencies {
        /// IDs of incomplete dependency tasks.
        unmet: Vec<String>,
    },

    /// Task failed readiness validation before moving to `ready`.
    #[error("readiness gate failed: {reason}")]
    ReadinessGateFailed {
        /// Specific missing readiness requirement.
        reason: String,
    },

    /// Task already has an active claim or lacks a required active claim.
    #[error("claim invariant failed: {reason}")]
    ClaimInvariantFailed {
        /// Specific claim mismatch or conflict.
        reason: String,
    },

    /// Strict evidence gate rejected submission or acceptance.
    #[error("strict evidence gate failed: {reason}")]
    EvidenceGateFailed {
        /// Specific evidence failure reason.
        reason: String,
    },

    /// Author attempted to approve their own claimed work.
    #[error("self-review forbidden: reviewer {reviewer} matches claim holder {holder}")]
    SelfReviewForbidden {
        /// Reviewer actor ID.
        reviewer: String,
        /// Claim holder actor ID.
        holder: String,
    },

    /// Cryptographic acceptance or verification proof failed trust/signature checks.
    #[error("proof verification failed: {problems:?}")]
    ProofVerificationFailed {
        /// All independent verification failures.
        problems: Vec<String>,
    },

    /// Explicit reason text is required for blocking, rejecting, or closing a task.
    #[error("reason is required for transition to {target}")]
    ReasonRequired {
        /// Target status requiring a non-empty reason.
        target: String,
    },
}

/// Errors produced by Ed25519 key management, signing, or trust verification.
#[derive(Debug, Error)]
pub enum SigningError {
    /// OS cryptographic random number generation failed.
    #[error("CSPRNG failure: {0}")]
    RandomFailure(String),

    /// PEM/PKCS#8 encoding or decoding failed.
    #[error("PKCS#8 PEM error: {0}")]
    Pkcs8Error(String),

    /// Public key hex encoding or length was invalid.
    #[error("invalid public key hex: {0}")]
    InvalidPublicKey(String),

    /// Key file I/O failed.
    #[error("key storage I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Key file violated Unix safety requirements (symlink or overly permissive mode).
    #[error("unsafe key file {path}: {reason}")]
    UnsafeKeyFile {
        /// Path that failed safety checks.
        path: String,
        /// Specific violation.
        reason: String,
    },

    /// Signing payload canonicalization failed.
    #[error(transparent)]
    Canonical(#[from] CanonicalJsonError),
}

/// Errors produced by the independent command verification engine.
#[derive(Debug, Error)]
pub enum VerifyError {
    /// No verification commands were available to execute.
    #[error("no verification commands specified")]
    NoCommands,

    /// A verification command string was empty, contained NUL bytes, or exceeded length bounds.
    #[error("invalid verification command: {reason}")]
    InvalidCommand {
        /// Secret-redacted validation failure reason.
        reason: String,
    },

    /// Command execution timeout was zero or exceeded the maximum permitted ceiling.
    #[error("invalid verification timeout: {reason}")]
    InvalidTimeout {
        /// Human-readable timeout validation failure reason.
        reason: String,
    },

    /// Working directory was invalid, missing, non-directory, or attempted path traversal/escape.
    #[error("invalid verification working directory {path:?}: {reason}")]
    InvalidWorkingDir {
        /// Secret-redacted rejected path.
        path: String,
        /// Specific safety or filesystem reason.
        reason: String,
    },

    /// Unique command count exceeded the verification ceiling.
    #[error("too many verification commands ({count}, maximum {limit})")]
    TooManyCommands {
        /// Observed unique command count.
        count: usize,
        /// Hard maximum permitted.
        limit: usize,
    },

    /// Subprocess spawn or pipe I/O failed.
    #[error("command execution I/O error for {command:?}: {source}")]
    CommandIo {
        /// Secret-redacted command string attempted.
        command: String,
        /// Underlying OS I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Signing the resulting `VerifiedProof` failed.
    #[error(transparent)]
    Signing(#[from] SigningError),
}

/// Kind of forbidden YAML reference construct encountered during event scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum YamlReferenceKind {
    /// Anchor definition (`&name`).
    Anchor,
    /// Alias reference (`*name`).
    Alias,
}

impl std::fmt::Display for YamlReferenceKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Anchor => f.write_str("anchor (&name)"),
            Self::Alias => f.write_str("alias (*name)"),
        }
    }
}

/// Errors produced by bounded `serde-saphyr` YAML configuration loading and validation.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    /// Required configuration file does not exist.
    #[error("configuration file not found: {path}")]
    FileNotFound {
        /// Missing file path.
        path: String,
    },

    /// Target configuration path is not a regular file (for example, directory, FIFO, or device).
    #[error("configuration path is not a regular file: {path}")]
    NotRegularFile {
        /// Rejected path.
        path: String,
    },

    /// Reading configuration bytes from disk failed.
    #[error("configuration I/O error for {path}: {reason}")]
    Io {
        /// File path being read.
        path: String,
        /// Sanitized I/O error reason.
        reason: String,
    },

    /// Configuration file or YAML input exceeded the maximum byte limit.
    #[error("YAML input exceeded maximum byte limit ({limit} bytes)")]
    InputTooLarge {
        /// Configured byte ceiling.
        limit: usize,
        /// Observed byte count (capped at `limit + 1` for streaming reads).
        observed: usize,
    },

    /// Configuration file was not valid UTF-8.
    #[error("configuration file is not valid UTF-8: {path}")]
    InvalidUtf8 {
        /// Path that failed UTF-8 decoding.
        path: String,
    },

    /// YAML anchor (`&name`) or alias (`*name`) was encountered and refused.
    #[error("YAML {kind} is forbidden at line {line}, column {column}")]
    YamlAliasOrAnchorForbidden {
        /// Whether an anchor or alias triggered the refusal.
        kind: YamlReferenceKind,
        /// 1-based line number (0 if unavailable).
        line: usize,
        /// 1-based column number (0 if unavailable).
        column: usize,
    },

    /// YAML nesting depth exceeded the configured ceiling (default `32`).
    #[error("YAML nesting depth exceeded limit ({limit} levels, observed {observed})")]
    NestingDepthExceeded {
        /// Maximum allowed container nesting depth.
        limit: usize,
        /// Depth reached when rejected.
        observed: usize,
    },

    /// A non-standard YAML tag (such as `!!omap`, `!!pairs`, `!!set`, `!custom`) was refused.
    #[error("unsupported YAML tag {tag:?} at line {line}, column {column}")]
    UnsupportedYamlTag {
        /// Rejected tag spelling.
        tag: String,
        /// 1-based line number (0 if unavailable).
        line: usize,
        /// 1-based column number (0 if unavailable).
        column: usize,
    },

    /// YAML merge key (`<<`) was encountered and refused.
    #[error("YAML merge key (<<) is forbidden at line {line}, column {column}")]
    MergeKeyForbidden {
        /// 1-based line number (0 if unavailable).
        line: usize,
        /// 1-based column number (0 if unavailable).
        column: usize,
    },

    /// Duplicate mapping key was encountered in YAML.
    #[error("duplicate YAML mapping key: {key}")]
    DuplicateKey {
        /// Duplicate key description.
        key: String,
    },

    /// Multiple YAML documents (`---`) are forbidden in single-document configuration files.
    #[error("multiple YAML documents are forbidden in configuration")]
    MultipleDocumentsForbidden,

    /// YAML event, node, or scalar-byte DoS budget was exceeded.
    #[error("YAML resource budget exceeded: {reason}")]
    BudgetExceeded {
        /// Human-readable budget failure reason.
        reason: String,
    },

    /// YAML syntax or deserialization failed (error text is secret-redacted).
    #[error("YAML parse/deserialize error: {reason}")]
    YamlParse {
        /// Redacted parse/deserialize diagnostic without raw source snippets.
        reason: String,
    },

    /// A git-tracked / repository-controlled config file attempted to set operator-only keys.
    #[error("git-tracked configuration {path} cannot set operator-only key(s): {keys:?}")]
    TrackedConfigForbiddenKeys {
        /// Path of the repository-controlled config file.
        path: String,
        /// Sorted list of forbidden keys present in the file.
        keys: Vec<String>,
    },

    /// A resolved configuration field violated domain bounds or safety invariants.
    #[error("invalid configuration value for {field}: {reason}")]
    InvalidValue {
        /// Field name.
        field: &'static str,
        /// Validation failure explanation.
        reason: String,
    },
}
