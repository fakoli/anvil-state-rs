use anvil_actions::{COMMON_MISTAKES, Refusal, RefusalKind};

#[test]
fn ten_common_mistakes_have_stable_codes_and_recovery_commands() {
    let expected = [
        (
            "claim_conflict",
            "Another claim holds this task or conflict group.",
            Some("anvil-rs list"),
        ),
        (
            "file_conflict",
            "Another claim holds an overlapping path.",
            Some("anvil-rs list"),
        ),
        (
            "dirty_shared_tree",
            "Commit or stash the changes in this worktree before claiming.",
            None,
        ),
        (
            "claim_not_holder",
            "Only the current holder may change this claim.",
            Some("anvil-rs list"),
        ),
        (
            "force_reason_required",
            "Provide a reason to force a release.",
            Some("anvil-rs list"),
        ),
        (
            "stale_claim",
            "This claim is no longer current.",
            Some("anvil-rs list"),
        ),
        (
            "prd_not_approved",
            "Approve the current PRD revision before planning.",
            Some("anvil-rs prd list"),
        ),
        (
            "stale_revision",
            "The PRD changed after it was inspected.",
            Some("anvil-rs prd list"),
        ),
        (
            "approval_required",
            "Approval requires an explicit decision.",
            None,
        ),
        (
            "missing_evidence",
            "Provide evidence for the required checks.",
            None,
        ),
    ];
    assert_eq!(expected.len(), COMMON_MISTAKES.len());
    for (kind, (code, message, command)) in COMMON_MISTAKES.into_iter().zip(expected) {
        let refusal = Refusal::new(kind);
        assert_eq!(refusal.code(), code);
        assert_eq!(refusal.message(), message);
        assert_eq!(refusal.next_command(), command);
    }
}

#[test]
fn diagnostic_text_is_never_a_recovery_command() {
    let refusal = Refusal::new(RefusalKind::InvalidInput).with_detail("anvil-rs delete");
    assert_eq!(refusal.detail(), Some("anvil-rs delete"));
    assert_eq!(refusal.next_command(), None);
}
