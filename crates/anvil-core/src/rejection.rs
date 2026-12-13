//! Derive and validate structured task rejection provenance.

use std::collections::BTreeSet;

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
        if self.schema_version != 1 {
            return Err(RejectionError::InvalidRejectionProvenance {
                reason: "unsupported rejection provenance schema_version",
            });
        }
        if self.review_attempt_id.is_empty()
            || self.review_attempt_id.len() > 255
            || self.review_attempt_id.chars().any(char::is_control)
        {
            return Err(RejectionError::InvalidRejectionProvenance {
                reason: "review_attempt_id must be 1..=255 non-control bytes",
            });
        }
        if !is_lower_hex_64(&self.supporting_evidence_digest) {
            return Err(RejectionError::InvalidRejectionProvenance {
                reason: "supporting_evidence_digest must be 64 lowercase hex characters",
            });
        }
        if self.quality_findings.len() > MAX_REJECTION_QUALITY_FINDINGS {
            return Err(RejectionError::InvalidRejectionProvenance {
                reason: "quality_findings exceeds maximum length",
            });
        }
        let unique: BTreeSet<RejectionQualityFindingCode> =
            self.quality_findings.iter().copied().collect();
        if unique.len() != self.quality_findings.len() {
            return Err(RejectionError::InvalidRejectionProvenance {
                reason: "rejection quality finding codes must be unique",
            });
        }

        match self.category {
            RejectionCategory::Quality => {
                if self.matched_process_predicate.is_some() {
                    return Err(RejectionError::InvalidRejectionProvenance {
                        reason: "quality rejection cannot carry a process predicate",
                    });
                }
                if !self.counts_toward_accept_rate {
                    return Err(RejectionError::InvalidRejectionProvenance {
                        reason: "quality rejection must count toward accept rate",
                    });
                }
            }
            RejectionCategory::EvidenceResubmission => {
                if self.reason_code != RejectionReasonCode::EvidenceIncomplete {
                    return Err(RejectionError::InvalidRejectionProvenance {
                        reason: "evidence_resubmission rejection requires evidence_incomplete",
                    });
                }
                if !self.quality_findings.is_empty() || self.matched_process_predicate.is_some() {
                    return Err(RejectionError::InvalidRejectionProvenance {
                        reason: "evidence_resubmission rejection cannot carry findings or a process predicate",
                    });
                }
                if self.counts_toward_accept_rate {
                    return Err(RejectionError::InvalidRejectionProvenance {
                        reason: "evidence_resubmission rejection cannot count toward accept rate",
                    });
                }
            }
            RejectionCategory::Process => {
                if !self.quality_findings.is_empty() {
                    return Err(RejectionError::InvalidRejectionProvenance {
                        reason: "process rejection cannot carry quality findings",
                    });
                }
                let expected = process_predicate_for_reason(self.reason_code);
                if self.matched_process_predicate.is_none()
                    || self.matched_process_predicate != expected
                {
                    return Err(RejectionError::InvalidRejectionProvenance {
                        reason: "process rejection requires matching reason_code and predicate",
                    });
                }
                if self.counts_toward_accept_rate {
                    return Err(RejectionError::InvalidRejectionProvenance {
                        reason: "process rejection cannot count toward accept rate",
                    });
                }
            }
        }

        Ok(())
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
    input: &RejectionDerivationInput,
) -> Result<TaskRejectionProvenance, RejectionError> {
    let mut category = RejectionCategory::Quality;
    let mut matched_process_predicate = None;

    if input.quality_findings.is_empty() {
        if input.reason_code == RejectionReasonCode::EvidenceIncomplete
            && !input.evidence_gate_passed
        {
            category = RejectionCategory::EvidenceResubmission;
        } else if let Some(candidate) = process_predicate_for_reason(input.reason_code) {
            let matched = match candidate {
                RejectionProcessPredicate::ClaimStatusStale => input.claim_is_stale,
                RejectionProcessPredicate::ClaimStatusForceReleased => {
                    input.claim_is_force_released
                }
            };
            if matched {
                category = RejectionCategory::Process;
                matched_process_predicate = Some(candidate);
            }
        }
    }

    let counts_toward_accept_rate = category == RejectionCategory::Quality;
    let provenance = TaskRejectionProvenance {
        schema_version: 1,
        category,
        reason_code: input.reason_code,
        claim_id: input.claim_id.clone(),
        review_attempt_id: input.review_attempt_id.clone(),
        supporting_evidence_digest: input.supporting_evidence_digest.clone(),
        quality_findings: input.quality_findings.clone(),
        matched_process_predicate,
        counts_toward_accept_rate,
    };
    provenance.validate()?;
    Ok(provenance)
}
