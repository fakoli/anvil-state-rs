//! Shared frozen API v2 DTOs, versioned domain enums, and canonical JSON/hash
//! helpers for Anvil State-RS (`R022`, `A003`).
//!
//! This crate forms the compile-time contract shared between headless Rust
//! crates (such as `anvil-server`) and the excluded `apps/desktop` Cargo
//! sub-workspace. It intentionally excludes GUI dependencies, database drivers,
//! CLI parsers, and `serde_json/preserve_order`.

pub mod canonical {
    pub use anvil_core::{
        CanonicalJsonError, CanonicalLimits, DOMAIN_ACCEPTANCE_PROOF, DOMAIN_EVENT_ID,
        DOMAIN_EVIDENCE_BUNDLE, DOMAIN_STATE_SNAPSHOT, DOMAIN_VERIFIED_PROOF, canonical_json_bytes,
        canonical_json_bytes_with_limits, canonical_json_value_bytes, domain_separated_sha256,
        sha256_hex,
    };
}
pub mod domain {
    pub use anvil_core::{
        AcceptanceDecision, ActorId, ClaimId, ClaimStatus, ClosingFindingStatus,
        ClosingFindingTestPhase, ClosingOwnerDecisionKind, ClosingRequirementResult,
        ClosingRequirementStatus, ClosingReviewStatus, ClosureResolution, EventId, PrdId,
        PrdStatus, ProjectId, ProofId, ProofKind, TaskId, TaskPriority, TaskStatus, TaskType,
    };
}
pub use canonical::*;
pub use domain::{AcceptanceDecision, ClosingReviewStatus, ClosureResolution, ProofKind};
pub use v2::*;

pub mod v2 {
    pub use anvil_core::{
        ClaimStatus, ClosingFindingStatus, ClosingFindingTestPhase, ClosingOwnerDecisionKind,
        ClosingRequirementResult, ClosingRequirementStatus, PrdCoverageReport, PrdParseNotice,
        PrdRevisionDiff, PrdStatus, TaskPriority, TaskStatus, TaskType, VerificationCheckWarning,
    };
    use anvil_core::{ReadinessFinding, prd_parser::PrdRichContext};
    use serde::{
        Deserialize, Deserializer, Serialize,
        de::{Error, Unexpected},
    };
    use serde_json::{Map, Value};
    use std::{collections::BTreeMap, fmt};

    pub const API_V2_ENDPOINT_COUNT: usize = 46;
    pub const API_V2_DTO_COUNT: usize = 116;
    pub const MAX_CLAIM_RENEW_LEASE_MINUTES: f64 = 1440.;

    macro_rules! fixed {
        ($constant:ident, $literal:literal, $factory:ident, $validator:ident) => {
            pub const $constant: &str = $literal;
            fn $factory() -> String {
                String::from($constant)
            }
            fn $validator<'a, D: Deserializer<'a>>(input: D) -> Result<String, D::Error> {
                match String::deserialize(input)? {
                    text if text != $constant => {
                        Err(D::Error::invalid_value(Unexpected::Str(&text), &$constant))
                    }
                    text => Ok(text),
                }
            }
        };
    }
    fixed!(API_V2_VERSION, "2.0", version, check_version);
    fixed!(API_V2_MACHINE_KIND_LOCAL, "local", local, check_local);
    fixed!(
        API_V2_HOSTS_SCHEMA_ID,
        "anvil.api.v2.hosts",
        hosts,
        check_hosts
    );
    fixed!(
        API_V2_REPOSITORY_CLOSED_ACTION,
        "closed",
        closed,
        check_closed
    );

    fn yes() -> bool {
        true
    }
    fn flag<'a, D: Deserializer<'a>, const WANT: bool>(input: D) -> Result<bool, D::Error> {
        match bool::deserialize(input)? {
            x if x == WANT => Ok(x),
            x => Err(D::Error::invalid_value(
                Unexpected::Bool(x),
                &if WANT { "true" } else { "false" },
            )),
        }
    }
    fn required<'a, D: Deserializer<'a>>(input: D) -> Result<String, D::Error> {
        let text = String::deserialize(input)?;
        match text.trim() {
            "" => Err(D::Error::custom("required field must not be blank")),
            _ => Ok(text),
        }
    }
    fn lease<'a, D: Deserializer<'a>>(input: D) -> Result<Option<f64>, D::Error> {
        Option::<f64>::deserialize(input)?
            .map(|duration| {
                if duration > 0. && duration <= MAX_CLAIM_RENEW_LEASE_MINUTES {
                    Ok(duration)
                } else {
                    Err(D::Error::invalid_value(
                        Unexpected::Float(duration),
                        &"finite lease_minutes in (0, 1440]",
                    ))
                }
            })
            .transpose()
    }

    macro_rules! choices {
        ($($(#[$attr:meta])* enum $kind:ident { $($items:tt)* })*) => {$(
            #[derive(Clone,Copy,Debug,Eq,PartialEq,Serialize,Deserialize)]
            #[serde(rename_all="snake_case")]
            $(#[$attr])*
            pub enum $kind { $($items)* }
        )*};
    }
    choices! {
        #[derive(Default,Hash)] enum HostLogLevelV2 { #[default] Info, Warn, Error }
        #[derive(Hash)] enum HostLogSourceV2 { Controller, Frontier }
        #[derive(Hash)] enum HostWriteModeV2 { ReadOnly, ReadWrite }
        #[derive(Hash)] enum HubApplyDecisionV2 { Approved, Rejected, Reopened }
        #[derive(Hash)] enum HubPrdApproveActionV2 { Approve, RequestChanges, Reject }
        #[derive(Hash)] enum HubPrdCloseResolutionV2 { Archived, Superseded }
        enum InboxClosingFindingKindV2 { HighImpactOutOfPlan, DisputedByAgent }
        #[derive(Hash)] enum PrdActionKind { Review, Approve, ResolveDecision }
        enum PrdDeliveryStateV2 { Building, WaitingToLand, InReview, OpenFindings, Delivered, NotReviewed }
        enum PrdRevisionPreviewStatusV2 { Available, NoApprovedRevision, Unavailable }
        #[derive(Hash)] enum PrdStatusFilter { Draft, Reviewed, Approved }
        enum QuestionAnswerDecisionV2 { Agree, Disagree }
        #[derive(Hash)] enum RepositoryOpenActionV2 { Opened, AlreadyOpen }
        #[derive(Default,Hash)] enum RepositorySourceV2 { #[default] Config, WebUi, AutoPrd }
        #[derive(Hash)] enum TaskActionKind { Ready, Backlog, Start, Block, Resume, Approve, Reject,
            Close, Claim, Release, DismissLabel, AcceptFailure }
        #[derive(Hash)] enum CloseResolution { Duplicate, Cancelled, WontDo, Obsolete, CannotReproduce }
        #[derive(Hash)] enum TaskLockActionKind { Claim, Release }
    }
    #[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
    #[serde(untagged)]
    pub enum ConfirmTaskActionOutcomeV2 {
        Lock(TaskLockOutcomeV2),
        Action(ActionOutcomeV2),
    }

    macro_rules! codes {
        ($($kind:ident => $text:literal),*) => {
            #[derive(Clone,Copy,Debug,Hash,Eq,PartialEq,Serialize,Deserialize)]
            pub enum HubErrorCodeV2 { $(#[serde(rename=$text)] $kind),* }
            impl HubErrorCodeV2 {
                #[must_use]
                pub const fn as_str(self)->&'static str {match self { $(Self::$kind=>$text),* }}
            }
        };
    }
    codes! {
        HubAuthFailed=>"hub_auth_failed", LeaseExpired=>"lease_expired", HostCustodyMismatch=>"host_custody_mismatch",
        CommitNotPushed=>"commit_not_pushed", ConflictLocked=>"conflict_locked", StaleState=>"stale_state",
        StateConflict=>"state_conflict", NotFound=>"not_found", InvalidRequest=>"invalid_request",
        ReadOnlySession=>"read_only_session", StoreError=>"store_error", Busy=>"busy"
    }
    impl fmt::Display for HubErrorCodeV2 {
        fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
            output.write_str(self.as_str())
        }
    }

    macro_rules! records {
        ($($(#[$extra:meta])* struct $name:ident { $($(#[$policy:meta])* $field:ident : $ty:ty),* })*) => {$(
            #[derive(Serialize,Deserialize,Clone,PartialEq)]
            $(#[$extra])*
            #[serde(deny_unknown_fields)]
            pub struct $name { $($(#[$policy])* pub $field:$ty),* }
        )*};
    }
    macro_rules! catalog {
        ($($(#[$extra:meta])* struct $name:ident $fields:tt)*) => {
            pub const API_V2_DTO_NAMES:[&str;API_V2_DTO_COUNT]=[$(stringify!($name)),*];
            records! { $($(#[$extra])* struct $name $fields)* }
        };
    }
    include!("messages.rs");

    impl fmt::Debug for CatalogResponseV2 {
        fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
            let Self {
                api_version,
                machine,
                repositories,
                workflow,
                csrf_token,
            } = self;
            let masked = csrf_token.as_ref().map(|_| "[REDACTED]");
            output
                .debug_struct("CatalogResponseV2")
                .field("api_version", api_version)
                .field("machine", machine)
                .field("repositories", repositories)
                .field("workflow", workflow)
                .field("csrf_token", &masked)
                .finish()
        }
    }

    impl PrdRevisionPreviewV2 {
        #[must_use]
        pub fn no_approved_revision() -> Self {
            Self {
                approved_revision: None,
                diff: None,
                unavailable_reason: None,
                status: PrdRevisionPreviewStatusV2::NoApprovedRevision,
            }
        }
        #[must_use]
        pub fn available(approved_revision: u64, diff: PrdRevisionDiff) -> Self {
            Self {
                diff: Some(diff),
                approved_revision: Some(approved_revision),
                status: PrdRevisionPreviewStatusV2::Available,
                ..Self::no_approved_revision()
            }
        }
        #[must_use]
        pub fn unavailable(approved_revision: Option<u64>, reason: impl Into<String>) -> Self {
            Self {
                approved_revision,
                unavailable_reason: Some(reason.into()),
                status: PrdRevisionPreviewStatusV2::Unavailable,
                ..Self::no_approved_revision()
            }
        }
        #[must_use]
        pub fn is_verified_empty(&self) -> bool {
            matches!((&self.status,&self.diff),(PrdRevisionPreviewStatusV2::Available,Some(changes)) if changes.is_empty())
        }
    }
}
