//! Ordered lifecycle shared by the client test adapters. Each adapter supplies
//! its own transport and checks its actual responses, including remedies.
use anvil_actions::RefusalKind;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Situation {
    PlanDraft,
    ApproveWithoutConfirmation,
    Approve,
    PlanOtherRevision,
    Plan,
    PlanAgain,
    ClaimDirtyCheckout,
    Claim,
    CompetingClaim,
    OverlappingClaim,
    Renew,
    RenewByOther,
    ReleaseByOther,
    ForceWithoutReason,
    ForceRelease,
    StaleRenew,
    ReplacementClaim,
    Release,
    FreshClaim,
    SubmitWithoutChecks,
    Submit,
}

pub fn lifecycle() -> [(Situation, Option<RefusalKind>); 21] {
    use RefusalKind::*;
    use Situation::*;
    [
        (PlanDraft, Some(PrdNotApproved)),
        (ApproveWithoutConfirmation, Some(ApprovalRequired)),
        (Approve, None),
        (PlanOtherRevision, Some(StaleRevision)),
        (Plan, None),
        (PlanAgain, None),
        (ClaimDirtyCheckout, Some(DirtySharedTree)),
        (Claim, None),
        (CompetingClaim, Some(ClaimConflict)),
        (OverlappingClaim, Some(FileConflict)),
        (Renew, None),
        (RenewByOther, Some(ClaimNotHolder)),
        (ReleaseByOther, Some(ClaimNotHolder)),
        (ForceWithoutReason, Some(ForceReasonRequired)),
        (ForceRelease, None),
        (StaleRenew, Some(StaleClaim)),
        (ReplacementClaim, None),
        (Release, None),
        (FreshClaim, None),
        (SubmitWithoutChecks, Some(MissingEvidence)),
        (Submit, None),
    ]
}

/// Each adapter runs the same ordered cases for the operations it exposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Client {
    Cli,
    Mcp,
    Workbench,
}

pub fn for_client(client: Client) -> impl Iterator<Item = (Situation, Option<RefusalKind>)> {
    use Situation::*;
    lifecycle().into_iter().filter(move |(case, _)| match case {
        PlanDraft | Approve | PlanOtherRevision | Plan | PlanAgain => client != Client::Mcp,
        ApproveWithoutConfirmation => client == Client::Workbench,
        Renew | RenewByOther | StaleRenew => client != Client::Cli,
        ForceWithoutReason | ForceRelease | SubmitWithoutChecks | Submit => {
            client != Client::Workbench
        }
        ClaimDirtyCheckout | Claim | CompetingClaim | OverlappingClaim | ReleaseByOther
        | ReplacementClaim | Release | FreshClaim => true,
    })
}
