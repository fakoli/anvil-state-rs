//! Shared frozen API v2 DTOs, versioned domain enums, and canonical JSON/hash
//! helpers for Anvil State-RS (`R022`, `A003`).
//!
//! This crate forms the compile-time contract shared between headless Rust
//! crates (such as `anvil-server`) and the excluded `apps/desktop` Cargo
//! sub-workspace. It intentionally excludes GUI dependencies, database drivers,
//! CLI parsers, and `serde_json/preserve_order`.

pub mod v2;

/// Single canonical compact UTF-8 JSON encoder and domain-separated SHA-256
/// helpers re-exported from [`anvil_core`] (`R003`).
pub mod canonical {
    pub use anvil_core::{
        CanonicalJsonError, CanonicalLimits, DOMAIN_ACCEPTANCE_PROOF, DOMAIN_EVENT_ID,
        DOMAIN_EVIDENCE_BUNDLE, DOMAIN_STATE_SNAPSHOT, DOMAIN_VERIFIED_PROOF, canonical_json_bytes,
        canonical_json_bytes_with_limits, canonical_json_value_bytes, domain_separated_sha256,
        sha256_hex,
    };
}

/// Versioned core domain enums and validated identifiers re-exported from
/// [`anvil_core`].
pub mod domain {
    pub use anvil_core::{
        AcceptanceDecision, ActorId, ClaimId, ClaimStatus, ClosingFindingStatus,
        ClosingFindingTestPhase, ClosingOwnerDecisionKind, ClosingRequirementResult,
        ClosingRequirementStatus, ClosingReviewStatus, ClosureResolution, EventId, PrdId,
        PrdStatus, ProjectId, ProofId, ProofKind, TaskId, TaskPriority, TaskStatus, TaskType,
    };
}

pub use canonical::{
    CanonicalJsonError, CanonicalLimits, DOMAIN_ACCEPTANCE_PROOF, DOMAIN_EVENT_ID,
    DOMAIN_EVIDENCE_BUNDLE, DOMAIN_STATE_SNAPSHOT, DOMAIN_VERIFIED_PROOF, canonical_json_bytes,
    canonical_json_bytes_with_limits, canonical_json_value_bytes, domain_separated_sha256,
    sha256_hex,
};
pub use domain::{
    AcceptanceDecision, ClaimStatus, ClosingFindingStatus, ClosingFindingTestPhase,
    ClosingOwnerDecisionKind, ClosingRequirementResult, ClosingRequirementStatus,
    ClosingReviewStatus, ClosureResolution, PrdStatus, ProofKind, TaskStatus, TaskType,
};
pub use v2::*;
