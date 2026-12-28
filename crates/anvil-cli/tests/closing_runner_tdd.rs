//! Offline checks for the two-PRD installation rehearsal. This target never launches a model.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use serde_json::{Value, json};

fn preserves_restored_history(run: &Value) -> bool {
    let delivery = &run["delivery"];
    run["initial_review_id"]
        .as_str()
        .is_some_and(|id| !id.is_empty() && delivery["review_id"] == id)
        && run["restored_delivery"] == *delivery
}

fn accepts_run(run: &Value) -> bool {
    let delivery = &run["delivery"];
    let counts = &delivery["counts"];
    let Some(model) = run["model"].as_str().and_then(|s| s.strip_prefix("anvil/")) else {
        return false;
    };
    let Some(target) = run["target"].as_str() else {
        return false;
    };
    let Some(receipts) = run["receipts"].as_array() else {
        return false;
    };
    let Some(requirements) = delivery["requirements"].as_array() else {
        return false;
    };
    !model.is_empty()
        && !target.is_empty()
        && receipts.len() == 2
        && ["qualification", "review"]
            .iter()
            .zip(receipts)
            .all(|(phase, r)| {
                r["phase"] == *phase
                    && r["same_client"] == true
                    && r["requests"].as_u64().is_some_and(|n| n > 0)
                    && r["requested"] == json!([model])
                    && r["tiers"] == json!([target])
                    && r["served"] == r["tiers"]
                    && r["outcomes"] == json!(["success"])
            })
        && delivery["state"] == "delivered"
        && delivery["review_id"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
        && run["active_claims"] == 0
        && run["runner_running"] == false
        && delivery
            .get("progress")
            .is_none_or(|p| p["runner_running"] == false)
        && delivery["findings"] == json!([])
        && counts["resolved_findings"] == 0
        && counts["unconfirmed_findings"] == 0
        && counts["left_by_owner_findings"] == 0
        && counts["confirmed_open_findings"] == 0
        && counts["awaiting_owner_findings"] == 0
        && counts["requirements_shown"] == 3
        && counts["requirements_broken"] == 0
        && counts["requirements_not_shown"] == 0
        && counts["requirements_reported_not_met"] == 0
        && run["test_count"] == 3
        && run["command"]
            .as_str()
            .is_some_and(|s| s.starts_with("node --test tests/"))
        && requirements.len() == 3
        && ["R001", "R002", "R003"].iter().all(|id| {
            requirements.iter().any(|r| {
                r["requirement_id"] == *id
                    && r["status"] == "shown"
                    && r["test_command"] == run["command"]
            })
        })
}

#[test]
fn delivery_requires_matching_local_receipts_and_three_shown_requirements() {
    let command = "node --test tests/export.test.mjs";
    let receipts = ["qualification", "review"].map(|phase| {
        json!({
            "phase":phase, "same_client":true, "requests":1, "requested":["demo"],
            "tiers":["local-demo"], "served":["local-demo"], "outcomes":["success"]
        })
    });
    let requirements = ["R001", "R002", "R003"].map(|id| {
        json!({
            "requirement_id":id, "status":"shown", "test_command":command
        })
    });
    let run = json!({
        "model":"anvil/demo", "target":"local-demo", "receipts":receipts,
        "command":command, "test_count":3, "active_claims":0, "runner_running":false,
        "delivery":{
            "review_id":"review-example", "state":"delivered", "findings":[],
            "counts":{"requirements_shown":3,"requirements_not_shown":0,"requirements_broken":0,
                "requirements_reported_not_met":0,"confirmed_open_findings":0,"awaiting_owner_findings":0,
                "resolved_findings":0,"unconfirmed_findings":0,"left_by_owner_findings":0},
            "requirements":requirements
        }
    });
    assert!(accepts_run(&run));
    for path in [
        "/model",
        "/target",
        "/receipts",
        "/receipts/0/requested",
        "/receipts/1/served",
        "/delivery/counts/requirements_shown",
        "/delivery/counts/resolved_findings",
        "/delivery/counts/unconfirmed_findings",
        "/delivery/counts/left_by_owner_findings",
        "/active_claims",
        "/runner_running",
        "/delivery/findings",
    ] {
        let (parent, field) = path.rsplit_once('/').unwrap();
        let mut incomplete = run.clone();
        incomplete
            .pointer_mut(parent)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove(field)
            .unwrap();
        assert!(
            !accepts_run(&incomplete),
            "accepted missing evidence at {path}"
        );
    }
    for (path, invalid) in [
        ("/receipts", json!([receipts[0]])),
        ("/receipts/0/requests", json!(0)),
        ("/receipts/0/requested", json!(["other"])),
        ("/receipts/1/served", json!(["other"])),
        ("/receipts/1/same_client", json!(false)),
        ("/receipts/1/outcomes", json!(["error"])),
        ("/delivery/counts/requirements_shown", json!(2)),
        ("/delivery/counts/requirements_not_shown", json!(1)),
        ("/delivery/requirements/1/requirement_id", json!("R001")),
        ("/delivery/counts/confirmed_open_findings", json!(1)),
        ("/delivery/counts/resolved_findings", json!(1)),
        ("/delivery/counts/unconfirmed_findings", json!(1)),
        ("/delivery/counts/left_by_owner_findings", json!(1)),
        ("/delivery/findings", json!([{"status":"linked"}])),
        ("/active_claims", json!(1)),
        ("/runner_running", json!(true)),
        ("/test_count", json!(0)),
    ] {
        let mut changed = run.clone();
        *changed.pointer_mut(path).unwrap() = invalid;
        assert!(
            !accepts_run(&changed),
            "accepted invalid evidence at {path}"
        );
    }
    let mut contradictory = run.clone();
    contradictory["delivery"]["progress"] = json!({"runner_running": true});
    assert!(
        !accepts_run(&contradictory),
        "accepted contradictory progress.runner_running"
    );

    assert!(!preserves_restored_history(&run));
    let mut preserved = run.clone();
    preserved["initial_review_id"] = run["delivery"]["review_id"].clone();
    preserved["restored_delivery"] = run["delivery"].clone();
    assert!(preserves_restored_history(&preserved));
    for (path, invalid) in [
        ("/initial_review_id", json!("different")),
        ("/restored_delivery/review_id", json!("different")),
        ("/restored_delivery/counts/requirements_shown", json!(2)),
        ("/restored_delivery/requirements", json!([])),
    ] {
        let mut changed = preserved.clone();
        *changed.pointer_mut(path).unwrap() = invalid;
        assert!(
            !preserves_restored_history(&changed),
            "accepted mismatched history at {path}"
        );
    }
}

#[test]
#[ignore = "operator supplies the two local installation receipts on stdin"]
fn check_installed_runs() {
    let runs: [Value; 2] =
        serde_json::from_reader(std::io::stdin().lock()).expect("two run summaries");
    assert!(
        runs.iter()
            .all(|run| accepts_run(run) && preserves_restored_history(run))
    );
    assert_ne!(
        runs[0]["delivery"]["review_id"],
        runs[1]["delivery"]["review_id"]
    );
}
