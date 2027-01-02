//! Derive and validate structured task rejection provenance.

use crate::ids::ClaimId;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum distinct quality finding codes attached to one rejection provenance record.
pub const MAX_REJECTION_QUALITY_FINDINGS: usize = 32;

/// Typed rejection provenance validation errors.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RejectionError {
    /// Rejection provenance failed structural or domain invariant validation.
    #[error("invalid rejection provenance: {reason}")]
    InvalidRejectionProvenance {
        /// Failure reason.
        reason: &'static str,
    },
}

/// Engine-derived accounting class for a rejected task review.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectionCategory {
    /// Substantive defect or unverified omission.
    Quality,
    /// Evidence gate was demonstrably incomplete with zero quality findings.
    EvidenceResubmission,
    /// Verified stale or force-released claim.
    Process,
}

/// Bounded reviewer reason code independently verified by the engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectionReasonCode {
    /// Unspecified quality rejection.
    UnspecifiedQuality,
    /// Quality rejection backed by typed finding codes.
    QualityFindings,
    /// Reviewer asserts incomplete evidence gate (verified against gate result).
    EvidenceIncomplete,
    /// Reviewer asserts claim became stale (verified against persisted claim status).
    ClaimStale,
    /// Reviewer asserts claim was force-released (verified against persisted claim status).
    ClaimForceReleased,
}

/// Typed quality finding dimensions for rejected attempts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectionQualityFindingCode {
    /// Functional or logic defect.
    Correctness,
    /// Security or isolation defect.
    Security,
    /// Missing or broken test coverage.
    Tests,
    /// Out-of-scope or incomplete scope delivery.
    Scope,
    /// Maintainability or structural defect.
    Maintainability,
    /// Documentation mismatch or omission.
    Documentation,
    /// Performance or resource-bound regression.
    Performance,
    /// Other quality concern explained in review notes.
    Other,
}

/// Persisted engine predicate eligible for a non-quality process rejection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectionProcessPredicate {
    /// Claim status was stale/reaped.
    ClaimStatusStale,
    /// Claim status was force-released.
    ClaimStatusForceReleased,
}

/// Immutable engine-derived provenance for one rejected task review attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskRejectionProvenance {
    /// Schema version (`1`).
    pub schema_version: u8,
    /// Engine-derived accounting class.
    pub category: RejectionCategory,
    /// Bounded reason code supplied by reviewer and verified by engine.
    pub reason_code: RejectionReasonCode,
    /// Claim bound to the rejected attempt.
    pub claim_id: ClaimId,
    /// Review/evidence attempt identifier.
    pub review_attempt_id: String,
    /// Lowercase 64-hex SHA-256 binding the rejection to persisted evidence bytes.
    pub supporting_evidence_digest: String,
    /// Unique typed quality finding codes (empty for non-quality categories).
    #[serde(default)]
    pub quality_findings: Vec<RejectionQualityFindingCode>,
    /// Verified process predicate (present iff `category == Process`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_process_predicate: Option<RejectionProcessPredicate>,
    /// Schema v1 compatibility flag, true exactly when `category == Quality`.
    pub counts_toward_accept_rate: bool,
}

fn is_lower_hex_64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn process_predicate_for_reason(code: RejectionReasonCode) -> Option<RejectionProcessPredicate> {
    match code {
        RejectionReasonCode::ClaimStale => Some(RejectionProcessPredicate::ClaimStatusStale),
        RejectionReasonCode::ClaimForceReleased => {
            Some(RejectionProcessPredicate::ClaimStatusForceReleased)
        }
        RejectionReasonCode::UnspecifiedQuality
        | RejectionReasonCode::QualityFindings
        | RejectionReasonCode::EvidenceIncomplete => None,
    }
}

impl TaskRejectionProvenance {
    /// Validate all structural and cross-field invariants on a [`TaskRejectionProvenance`].
    pub fn validate(&self) -> Result<(), RejectionError> {
        use RejectionCategory::*;
        use RejectionReasonCode::EvidenceIncomplete;
        let findings = &self.quality_findings;
        let predicate = self.matched_process_predicate;
        let counts = self.counts_toward_accept_rate;
        let reason = match self.category {
            _ if self.schema_version != 1 => "unsupported rejection provenance schema_version",
            _ if !(1..=255).contains(&self.review_attempt_id.len())
                || self.review_attempt_id.chars().any(char::is_control) =>
            {
                "review_attempt_id must be 1..=255 non-control bytes"
            }
            _ if !is_lower_hex_64(&self.supporting_evidence_digest) => {
                "supporting_evidence_digest must be 64 lowercase hex characters"
            }
            _ if findings.len() > MAX_REJECTION_QUALITY_FINDINGS => {
                "quality_findings exceeds maximum length"
            }
            _ if findings
                .iter()
                .enumerate()
                .any(|(i, item)| findings[..i].contains(item)) =>
            {
                "rejection quality finding codes must be unique"
            }
            Quality if predicate.is_some() => "quality rejection cannot carry a process predicate",
            Quality if !counts => "quality rejection must count toward accept rate",
            EvidenceResubmission if self.reason_code != EvidenceIncomplete => {
                "evidence_resubmission rejection requires evidence_incomplete"
            }
            EvidenceResubmission if !findings.is_empty() || predicate.is_some() => {
                "evidence_resubmission rejection cannot carry findings or a process predicate"
            }
            EvidenceResubmission if counts => {
                "evidence_resubmission rejection cannot count toward accept rate"
            }
            Process if !findings.is_empty() => "process rejection cannot carry quality findings",
            Process
                if predicate.is_none()
                    || predicate != process_predicate_for_reason(self.reason_code) =>
            {
                "process rejection requires matching reason_code and predicate"
            }
            Process if counts => "process rejection cannot count toward accept rate",
            Quality | EvidenceResubmission | Process => return Ok(()),
        };
        Err(RejectionError::InvalidRejectionProvenance { reason })
    }
}

/// Persisted facts consumed by [`derive_task_rejection_provenance`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectionDerivationInput {
    /// Claim ID bound to the rejected attempt.
    pub claim_id: ClaimId,
    /// Attempt / evidence identifier.
    pub review_attempt_id: String,
    /// Lowercase 64-hex digest of supporting evidence.
    pub supporting_evidence_digest: String,
    /// Reviewer-asserted bounded reason code.
    pub reason_code: RejectionReasonCode,
    /// Reviewer-supplied typed quality finding codes.
    pub quality_findings: Vec<RejectionQualityFindingCode>,
    /// Engine-verified result of the evidence completeness gate on the attempt.
    pub evidence_gate_passed: bool,
    /// True iff the claim's persisted state is stale/reaped.
    pub claim_is_stale: bool,
    /// True iff the claim's persisted state is force-released.
    pub claim_is_force_released: bool,
}

/// Derive immutable engine-verified rejection provenance from persisted attempt facts.
///
/// Quality findings always take precedence over non-quality claims. Omission or unproven
/// assertions fail safe to [`RejectionCategory::Quality`] (`counts_toward_accept_rate = true`).
pub fn derive_task_rejection_provenance(
    request: &RejectionDerivationInput,
) -> Result<TaskRejectionProvenance, RejectionError> {
    use RejectionCategory::*;
    use RejectionProcessPredicate::*;
    use RejectionReasonCode::*;
    let (category, predicate) = match request.reason_code {
        _ if !request.quality_findings.is_empty() => (Quality, None),
        EvidenceIncomplete if !request.evidence_gate_passed => (EvidenceResubmission, None),
        ClaimStale if request.claim_is_stale => (Process, Some(ClaimStatusStale)),
        ClaimForceReleased if request.claim_is_force_released => {
            (Process, Some(ClaimStatusForceReleased))
        }
        _ => (Quality, None),
    };
    let record = TaskRejectionProvenance {
        schema_version: 1,
        category,
        reason_code: request.reason_code,
        claim_id: request.claim_id.clone(),
        review_attempt_id: request.review_attempt_id.clone(),
        supporting_evidence_digest: request.supporting_evidence_digest.clone(),
        quality_findings: request.quality_findings.clone(),
        matched_process_predicate: predicate,
        counts_toward_accept_rate: category == Quality,
    };
    record.validate().map(|()| record)
}
