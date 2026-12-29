//! A retained reviewer commit can be written in uppercase even though Git prints lowercase.
#![allow(clippy::unwrap_used)]
#[path = "support/closing.rs"]
mod closing;
#[path = "support/project.rs"]
mod project;

use anvil_actions::{
    apply::apply_landed,
    closing::{prepare_closing_review_folder, record_due_reviews_if_landed},
    findings::{
        poll_closing_findings_once_with_config, route_confirmed_findings, verify_closing_report,
    },
};
use anvil_core::Timestamp;
use closing::{complete_task, git, prepare};
use project::{actor, fixture};
use std::fs;

#[test]
fn uppercase_reviewer_test_commit_replays_and_resolves_on_repair() {
    let (dir, store) = fixture();
    let repo = dir.path().join("repo");
    let task = prepare(&store, &repo, false).remove(0);
    fs::write(
        repo.join("Cargo.toml"),
        "[package]\nname = \"probe\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .unwrap();
    fs::write(
        repo.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"probe\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::create_dir(repo.join("src")).unwrap();
    fs::write(repo.join("src/lib.rs"), "pub const READY: bool = false;\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-qm", "initial implementation"]);
    let (head, _) = complete_task(&store, &repo, &task, &actor(), Timestamp::now(), true);
    apply_landed(&store, &task, Some(&head), None, &actor(), Timestamp::now()).unwrap();
    let review = record_due_reviews_if_landed(&store, &repo, "main", &actor(), Timestamp::now())
        .unwrap()
        .remove(0);
    let workspace =
        prepare_closing_review_folder(&store, &repo, &review, &Default::default()).unwrap();
    let copy = &workspace.copy_dir;
    fs::create_dir(copy.join("tests")).unwrap();
    fs::write(
        copy.join("tests/replay.rs"),
        "#[test]\nfn ready() {\n    assert!(probe::READY);\n}\n",
    )
    .unwrap();
    git(copy, &["add", "tests/replay.rs"]);
    git(copy, &["commit", "-qm", "test readiness"]);
    let test_commit = git(copy, &["rev-parse", "HEAD"]).to_ascii_uppercase();
    git(copy, &["checkout", "--detach", &head]);
    let report = serde_json::json!({
        "prd_id": review.prd_id, "review_id": review.review_id, "integrated_commit": head,
        "requirements": [{"req_id": "R001", "status": "not_met"}],
        "findings": [{
            "requirement_id": "R001", "title": "Not ready", "user_impact": "The probe is unavailable.",
            "test_command": "cargo test --locked --test replay", "test_commit": test_commit,
            "high_impact": false
        }]
    });
    let config = Default::default();
    let verified = verify_closing_report(
        &store,
        &repo,
        &workspace,
        &review,
        &report.to_string(),
        &config,
        &actor(),
        Timestamp::now(),
    )
    .unwrap();
    assert_eq!(verified.confirmed_count, 1, "{verified:?}");
    let finding = &verified.findings[0];
    assert_eq!(finding.runs.len(), 2);
    assert!(finding.runs.iter().all(|row| row.commit_sha == test_commit));
    let repair = route_confirmed_findings(&store, &review.review_id, &actor(), Timestamp::now())
        .unwrap()
        .created_tasks
        .remove(0);
    fs::write(repo.join("src/lib.rs"), "pub const READY: bool = true;\n").unwrap();
    git(&repo, &["commit", "-qam", "make ready"]);
    complete_task(&store, &repo, &repair, &actor(), Timestamp::now(), true);
    let result = poll_closing_findings_once_with_config(
        &store,
        &repo,
        "main",
        &config,
        &actor(),
        Timestamp::now(),
    )
    .unwrap();
    assert_eq!(result.resolved_count, 1, "{result:?}");
}
