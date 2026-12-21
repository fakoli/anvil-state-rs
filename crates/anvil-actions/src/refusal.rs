use std::fmt;

use anvil_core::{ActorId, CoreError, TaskId, TransitionError};
use anvil_git::GitError;
use anvil_store::StoreError;

/// A stable cause, independent of the client displaying it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalKind {
    ClaimConflict,
    FileConflict,
    DirtySharedTree,
    UncommittedChanges,
    ClaimNotHolder,
    ForceReasonRequired,
    StaleClaim,
    PrdNotApproved,
    UnmetPrdPrerequisites,
    StaleRevision,
    StaleState,
    ApprovalRequired,
    MissingEvidence,
    ClaimNotActive,
    ClaimExpired,
    MaxClaimAgeExceeded,
    ClaimPreparationChanged,
    ClaimRollbackFailed,
    ClosingReviewReadOnly,
    GateRejected,
    InvalidInput,
    NotFound,
    NotInitialized,
    AlreadyExists,
    AlreadyInitialized,
    InvalidStateRoot,
    ConfigError,
    NotAGitRepository,
    BareRepositoryUnsupported,
    UnbornHead,
    InvalidGitRevision,
    NoMergeBase,
    WorktreeAlreadyExists,
    BranchAlreadyExists,
    DestructiveRemovalRefused,
    GitCommandTimedOut,
    GitCommandFailed,
    GitError,
    StoreError,
    CoreError,
    IoError,
}

/// Baseline situations exercised by all clients that support the action.
pub const COMMON_MISTAKES: [RefusalKind; 10] = [
    RefusalKind::ClaimConflict,
    RefusalKind::FileConflict,
    RefusalKind::DirtySharedTree,
    RefusalKind::ClaimNotHolder,
    RefusalKind::ForceReasonRequired,
    RefusalKind::StaleClaim,
    RefusalKind::PrdNotApproved,
    RefusalKind::StaleRevision,
    RefusalKind::ApprovalRequired,
    RefusalKind::MissingEvidence,
];

impl RefusalKind {
    const fn description(self) -> (&'static str, &'static str) {
        match self {
            Self::ClaimConflict => (
                "claim_conflict",
                "Another claim holds this task or conflict group.",
            ),
            Self::FileConflict => ("file_conflict", "Another claim holds an overlapping path."),
            Self::DirtySharedTree => (
                "dirty_shared_tree",
                "Commit or stash the changes in this worktree before claiming.",
            ),
            Self::UncommittedChanges => (
                "uncommitted_changes",
                "Commit your changes before submitting, or pass --check-only to check the working folder.",
            ),
            Self::ClaimNotHolder => (
                "claim_not_holder",
                "Only the current holder may change this claim.",
            ),
            Self::ForceReasonRequired => (
                "force_reason_required",
                "Provide a reason to force a release.",
            ),
            Self::StaleClaim => ("stale_claim", "This claim is no longer current."),
            Self::PrdNotApproved => (
                "prd_not_approved",
                "Approve the current PRD revision before planning.",
            ),
            Self::UnmetPrdPrerequisites => (
                "unmet_prd_prerequisites",
                "Complete prerequisite PRDs before approving this PRD, or pass --force on `anvil-rs prd approve`.",
            ),
            Self::StaleRevision => ("stale_revision", "The PRD changed after it was inspected."),
            Self::StaleState => (
                "stale_state",
                "State changed concurrently after it was inspected.",
            ),
            Self::ApprovalRequired => (
                "approval_required",
                "Approval requires an explicit decision.",
            ),
            Self::MissingEvidence => (
                "missing_evidence",
                "Provide evidence for the required checks.",
            ),
            Self::ClaimNotActive => ("claim_not_active", "The task has no active claim."),
            Self::ClaimExpired => ("claim_expired", "The claim has expired."),
            Self::MaxClaimAgeExceeded => (
                "max_claim_age_exceeded",
                "The claim reached its maximum age.",
            ),
            Self::ClaimPreparationChanged => (
                "claim_preparation_changed",
                "Claim conditions changed during preparation.",
            ),
            Self::ClaimRollbackFailed => (
                "claim_rollback_failed",
                "The worktree could not be safely removed.",
            ),
            Self::ClosingReviewReadOnly => (
                "closing_review_read_only",
                "State-changing Anvil commands are disabled during a closing review.",
            ),
            Self::GateRejected => (
                "evidence_gate_failed",
                "The evidence did not meet the task requirements.",
            ),
            Self::InvalidInput => ("invalid_input", "The supplied input is invalid."),
            Self::NotFound => ("not_found", "The requested item does not exist."),
            Self::NotInitialized => ("not_initialized", "This workspace has no Anvil state."),
            Self::AlreadyExists => (
                "already_exists",
                "An item with that identifier already exists.",
            ),
            Self::AlreadyInitialized => (
                "already_initialized",
                "This workspace already has Anvil state.",
            ),
            Self::ConfigError => ("config_error", "The workspace configuration is invalid."),
            Self::InvalidStateRoot => ("invalid_state_root", "The state directory is invalid."),
            Self::NotAGitRepository => (
                "not_a_git_repository",
                "This action requires a Git repository.",
            ),
            Self::BareRepositoryUnsupported => (
                "bare_repository_unsupported",
                "This action requires a Git checkout.",
            ),
            Self::UnbornHead => (
                "unborn_head",
                "Create a commit before claiming in this repository.",
            ),
            Self::InvalidGitRevision => ("invalid_git_revision", "The Git revision is invalid."),
            Self::NoMergeBase => ("no_merge_base", "The revisions have no common ancestor."),
            Self::WorktreeAlreadyExists => (
                "worktree_already_exists",
                "The worktree path is already in use.",
            ),
            Self::BranchAlreadyExists => (
                "branch_already_exists",
                "The requested branch already exists.",
            ),
            Self::DestructiveRemovalRefused => (
                "destructive_removal_refused",
                "Removing this worktree could lose changes.",
            ),
            Self::GitCommandTimedOut => ("git_command_timed_out", "Git did not finish in time."),
            Self::GitCommandFailed => ("git_command_failed", "Git could not complete the command."),
            Self::GitError => ("git_error", "Git could not prepare the checkout."),
            Self::StoreError => (
                "store_error",
                "The state store could not complete the action.",
            ),
            Self::CoreError => ("core_error", "The action failed validation."),
            Self::IoError => ("io_error", "The filesystem operation failed."),
        }
    }

    pub const fn code(self) -> &'static str {
        self.description().0
    }
    pub const fn message(self) -> &'static str {
        self.description().1
    }
    pub const fn next_command(self) -> Option<&'static str> {
        match self {
            Self::ClaimConflict
            | Self::FileConflict
            | Self::ClaimNotHolder
            | Self::ForceReasonRequired
            | Self::StaleClaim
            | Self::ClaimNotActive
            | Self::ClaimExpired
            | Self::ClaimPreparationChanged => Some("anvil-rs list"),
            Self::PrdNotApproved | Self::UnmetPrdPrerequisites | Self::StaleRevision => {
                Some("anvil-rs prd list")
            }
            Self::AlreadyInitialized | Self::StaleState => Some("anvil-rs status"),
            Self::NotInitialized => Some("anvil-rs init"),
            _ => None,
        }
    }
}

/// Keep untrusted diagnostic text separate from fixed advice and typed causes.
#[derive(Debug)]
pub struct Refusal {
    pub kind: RefusalKind,
    pub(crate) gate: Option<Box<crate::submit::GateDetail>>,
    detail: Option<String>,
    custom_next: Option<Box<str>>,
    holder: Option<ActorId>,
    created_task_id: Option<TaskId>,
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl Refusal {
    pub const fn new(kind: RefusalKind) -> Self {
        Self {
            kind,
            gate: None,
            detail: None,
            custom_next: None,
            holder: None,
            created_task_id: None,
            source: None,
        }
    }
    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }
    pub fn with_next(mut self, next: impl Into<String>) -> Self {
        self.custom_next = Some(next.into().into_boxed_str());
        self
    }
    pub fn next(&self) -> Option<&str> {
        self.custom_next
            .as_deref()
            .or_else(|| self.kind.next_command())
    }
    pub fn with_holder(mut self, holder: ActorId) -> Self {
        self.holder = Some(holder);
        self
    }
    pub(crate) fn with_created_task(mut self, task_id: TaskId) -> Self {
        let detail = self.detail().unwrap_or_default();
        self.detail = Some(format!("Created unplanned task {task_id}. {detail}"));
        self.created_task_id = Some(task_id);
        self
    }
    /// A successful add persists even if its optional claim was refused.
    pub fn created_task_id(&self) -> Option<&TaskId> {
        self.created_task_id.as_ref()
    }
    pub fn holder(&self) -> Option<&ActorId> {
        self.holder.as_ref()
    }
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }
    pub const fn message(&self) -> &'static str {
        self.kind.message()
    }
    pub const fn next_command(&self) -> Option<&'static str> {
        self.kind.next_command()
    }
    pub fn gate_detail(&self) -> Option<&crate::submit::GateDetail> {
        self.gate.as_deref()
    }
    pub fn detail(&self) -> Option<&str> {
        self.detail.as_deref()
    }

    fn caused_by(
        kind: RefusalKind,
        source: impl std::error::Error + Send + Sync + 'static,
    ) -> Self {
        // Clients borrow the diagnostic as text and downcast the original
        // error separately to expose structured fields such as dirty paths.
        let mut refusal = Self::new(kind).with_detail(source.to_string());
        refusal.source = Some(Box::new(source));
        refusal
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())?;
        if let Some(detail) = self.detail() {
            write!(f, " {detail}")?;
        }
        if let Some(command) = self.next() {
            write!(f, " Run `{command}`.")?;
        }
        Ok(())
    }
}

impl std::error::Error for Refusal {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source.as_deref().map(|source| source as _)
    }
}

impl From<&StoreError> for RefusalKind {
    fn from(error: &StoreError) -> Self {
        use RefusalKind as Kind;
        match error {
            StoreError::FileConflict { .. } => Kind::FileConflict,
            StoreError::ClaimConflict { .. } => Kind::ClaimConflict,
            StoreError::ClaimPreparationChanged => Kind::ClaimPreparationChanged,
            StoreError::ClaimGenerationMismatch { .. }
            | StoreError::ClaimSessionMismatch { .. } => Kind::StaleClaim,
            StoreError::ClaimExpired { .. } => Kind::ClaimExpired,
            StoreError::MaxClaimAgeExceeded { .. } => Kind::MaxClaimAgeExceeded,
            StoreError::NotFound { .. } => Kind::NotFound,
            StoreError::NotInitialized(_) => Kind::NotInitialized,
            StoreError::AlreadyInitialized(_) => Kind::AlreadyInitialized,
            StoreError::AlreadyExists { .. } => Kind::AlreadyExists,
            StoreError::SequenceConflict { .. } | StoreError::TaskRevisionConflict { .. } => {
                Kind::StaleState
            }
            StoreError::PrdPrerequisiteCycle { .. } | StoreError::IneffectivePrdChecks { .. } => {
                Kind::InvalidInput
            }
            StoreError::UnmetPrdPrerequisites { .. } => Kind::UnmetPrdPrerequisites,
            StoreError::Transition(TransitionError::InvalidTaskTransition { .. }) => {
                Kind::InvalidInput
            }
            StoreError::Transition(TransitionError::OwningPrdLineageMismatch { .. }) => {
                Kind::StaleRevision
            }
            StoreError::Transition(TransitionError::OwningPrdNotApproved { .. }) => {
                Kind::PrdNotApproved
            }
            StoreError::Transition(TransitionError::HumanApprovalRequired { .. }) => {
                Kind::ApprovalRequired
            }
            StoreError::Transition(TransitionError::EvidenceGateFailed { .. }) => {
                Kind::GateRejected
            }
            _ => Kind::StoreError,
        }
    }
}

impl From<StoreError> for Refusal {
    fn from(error: StoreError) -> Self {
        let kind = RefusalKind::from(&error);
        if matches!(error, StoreError::ClaimSessionMismatch { .. }) {
            // Session identifiers are authority metadata. Never echo them.
            return Self::new(kind).with_detail("Resume in the original claim session.");
        }
        let holder = error.conflict_holder().map(|holder| holder.actor.clone());
        let mut refusal = Self::caused_by(kind, error);
        refusal.holder = holder;
        refusal
    }
}

impl From<&GitError> for RefusalKind {
    fn from(error: &GitError) -> Self {
        use RefusalKind as Kind;
        match error {
            GitError::DirtySharedTree { .. } => Kind::DirtySharedTree,
            GitError::UncommittedChanges { .. } => Kind::UncommittedChanges,
            GitError::NotARepository { .. } => Kind::NotAGitRepository,
            GitError::BareRepositoryUnsupported { .. } => Kind::BareRepositoryUnsupported,
            GitError::UnbornHead { .. } => Kind::UnbornHead,
            GitError::InvalidRevision { .. } => Kind::InvalidGitRevision,
            GitError::NoMergeBase { .. } => Kind::NoMergeBase,
            GitError::WorktreeAlreadyExists { .. } => Kind::WorktreeAlreadyExists,
            GitError::BranchAlreadyExists { .. } => Kind::BranchAlreadyExists,
            GitError::DestructiveRemovalRefused { .. } => Kind::DestructiveRemovalRefused,
            GitError::GitCommandTimedOut { .. } => Kind::GitCommandTimedOut,
            GitError::GitCommandFailed { .. } => Kind::GitCommandFailed,
            GitError::InvalidInput(_) => Kind::InvalidInput,
            _ => Kind::GitError,
        }
    }
}

impl From<GitError> for Refusal {
    fn from(error: GitError) -> Self {
        let kind = RefusalKind::from(&error);
        Self::caused_by(kind, error)
    }
}

impl From<CoreError> for Refusal {
    fn from(error: CoreError) -> Self {
        Self::caused_by(RefusalKind::CoreError, error)
    }
}

impl From<std::io::Error> for Refusal {
    fn from(error: std::io::Error) -> Self {
        Self::caused_by(RefusalKind::IoError, error)
    }
}
