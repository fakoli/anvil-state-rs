//! Unit tests for deterministic wave and stacked PR-slice planning (`anvil-core::waves`).
#![allow(clippy::expect_used)]

use anvil_core::{
    TaskId, TaskLayer, TaskStatus, WaveConfig, WaveInputTask, classify_task_layer, compute_waves,
};

fn tid(raw: &str) -> TaskId {
    TaskId::new(raw).expect("valid task id")
}

fn task(id: &str, status: TaskStatus, deps: &[&str], files: &[&str]) -> WaveInputTask {
    WaveInputTask {
        task_id: tid(id),
        title: format!("Task {id}"),
        status,
        depends_on: deps.iter().map(|d| tid(d)).collect(),
        target_files: files.iter().map(|f| (*f).to_owned()).collect(),
        conflict_groups: Vec::new(),
    }
}

#[test]
fn classifies_task_layers_deterministically() {
    assert_eq!(
        classify_task_layer(&["crates/anvil-core/src/models.rs".to_owned()]),
        TaskLayer::Rust
    );
    assert_eq!(
        classify_task_layer(&["apps/web/src/components/ReviewInbox.tsx".to_owned()]),
        TaskLayer::Web
    );
    assert_eq!(
        classify_task_layer(&[
            "docs/getting-started.md".to_owned(),
            "scripts/run_guide.py".to_owned(),
            ".github/workflows/ci.yml".to_owned(),
        ]),
        TaskLayer::DocsCi
    );
    assert_eq!(
        classify_task_layer(&[
            "crates/anvil-protocol/src/v2.rs".to_owned(),
            "contracts/api-v2.openapi.json".to_owned(),
        ]),
        TaskLayer::Mixed
    );
    assert_eq!(classify_task_layer(&[]), TaskLayer::Unknown);
}

#[test]
fn defers_overlapping_unblocked_tasks_to_subsequent_wave() {
    let tasks = vec![
        task(
            "T001",
            TaskStatus::Ready,
            &[],
            &["crates/anvil-core/src/lib.rs"],
        ),
        task(
            "T002",
            TaskStatus::Ready,
            &[],
            &["crates/anvil-core/src/lib.rs"],
        ),
        task("T003", TaskStatus::Ready, &[], &["docs/readme.md"]),
    ];
    let plan = compute_waves(&tasks, WaveConfig::default());
    assert_eq!(plan.open_task_count, 3);
    assert_eq!(plan.waves.len(), 2);
    let w1: Vec<_> = plan.waves[0]
        .tasks
        .iter()
        .map(|t| t.task_id.as_str())
        .collect();
    let w2: Vec<_> = plan.waves[1]
        .tasks
        .iter()
        .map(|t| t.task_id.as_str())
        .collect();
    assert_eq!(w1, vec!["T001", "T003"]);
    assert_eq!(w2, vec!["T002"]);
    assert!(plan.unschedulable.is_empty());
}

#[test]
fn respects_slice_caps_and_layer_separation() {
    let tasks = vec![
        task(
            "T001",
            TaskStatus::Ready,
            &[],
            &["crates/a/src/f1.rs", "crates/a/src/f2.rs"],
        ),
        task(
            "T002",
            TaskStatus::Ready,
            &["T001"],
            &["crates/a/src/f3.rs", "crates/a/src/f4.rs"],
        ),
        task(
            "T003",
            TaskStatus::Ready,
            &["T002"],
            &["crates/a/src/f5.rs"],
        ),
        task("T004", TaskStatus::Ready, &["T003"], &["docs/x.md"]),
    ];
    // Cap at 2 tasks and 4 files per slice: T001->T002 fits, T003 starts new slice, T004 stays separate (DocsCi).
    let plan = compute_waves(
        &tasks,
        WaveConfig {
            max_slice_tasks: 2,
            max_slice_files: 4,
            max_task_files_warning: 8,
        },
    );
    let chains: Vec<Vec<&str>> = plan
        .slices
        .iter()
        .map(|s| s.tasks.iter().map(TaskId::as_str).collect())
        .collect();
    assert_eq!(
        chains,
        vec![vec!["T001", "T002"], vec!["T003"], vec!["T004"]]
    );
    assert!(plan.slices[0].stacked);
    assert!(!plan.slices[1].stacked);
}

#[test]
fn emits_size_warnings_for_oversized_or_wide_scope_tasks() {
    let many_files: Vec<String> = (1..=9)
        .map(|i| format!("crates/anvil-core/src/f{i}.rs"))
        .collect();
    let tasks = vec![
        WaveInputTask {
            task_id: tid("T001"),
            title: "Too many files".to_owned(),
            status: TaskStatus::Ready,
            depends_on: vec![],
            target_files: many_files,
            conflict_groups: vec![],
        },
        task(
            "T002",
            TaskStatus::Ready,
            &[],
            &[
                "crates/anvil-core/src/a.rs",
                "crates/anvil-store/src/b.rs",
                "crates/anvil-cli/src/c.rs",
            ],
        ),
        task(
            "T003",
            TaskStatus::Ready,
            &[],
            &["crates/anvil-core/src/small.rs"],
        ),
    ];
    let plan = compute_waves(&tasks, WaveConfig::default());
    let warned: Vec<&str> = plan
        .size_warnings
        .iter()
        .map(|w| w.task_id.as_str())
        .collect();
    assert_eq!(warned, vec!["T001", "T002"]);
}

#[test]
fn handles_exact_daily_use_dag() {
    let tasks = vec![
        task(
            "T001",
            TaskStatus::Done,
            &["T102"],
            &["benchmarks/with_without/run.py"],
        ),
        task(
            "T101",
            TaskStatus::Done,
            &[],
            &["benchmarks/with_without/README.md"],
        ),
        task(
            "T102",
            TaskStatus::Done,
            &["T101"],
            &["benchmarks/with_without/results.json"],
        ),
        task(
            "T103",
            TaskStatus::Ready,
            &["T001"],
            &[
                "crates/anvil-core/src/models.rs",
                "crates/anvil-store/src/projection.rs",
                "crates/anvil-store/tests/store_tdd.rs",
            ],
        ),
        task(
            "T104",
            TaskStatus::Ready,
            &["T103"],
            &[
                "crates/anvil-actions/src/questions.rs",
                "crates/anvil-actions/tests/questions_tdd.rs",
            ],
        ),
        task(
            "T105",
            TaskStatus::Ready,
            &["T104"],
            &[
                "crates/anvil-core/src/packets.rs",
                "crates/anvil-cli/src/commands/questions.rs",
                "crates/anvil-cli/src/commands/mod.rs",
                "crates/anvil-cli/tests/cli_tdd.rs",
            ],
        ),
        task(
            "T003",
            TaskStatus::Ready,
            &["T105"],
            &[
                "crates/anvil-mcp/src/tools.rs",
                "crates/anvil-mcp/tests/mcp_tdd.rs",
            ],
        ),
        task(
            "T002",
            TaskStatus::Ready,
            &["T001", "T103"],
            &[
                "crates/anvil-actions/src/stats.rs",
                "crates/anvil-actions/tests/stats_tdd.rs",
                "crates/anvil-cli/src/commands/stats.rs",
                "crates/anvil-cli/src/commands/mod.rs",
            ],
        ),
        task(
            "T106",
            TaskStatus::Ready,
            &["T003"],
            &[
                "crates/anvil-protocol/src/v2.rs",
                "contracts/api-v2.openapi.json",
                "apps/web/src/api/schema.generated.ts",
                "apps/web/dist",
            ],
        ),
        task(
            "T107",
            TaskStatus::Ready,
            &["T106"],
            &[
                "crates/anvil-server/src/snapshot.rs",
                "crates/anvil-server/src/writer.rs",
                "crates/anvil-server/src/routes.rs",
                "crates/anvil-server/tests/server_api_tdd.rs",
            ],
        ),
        task(
            "T004",
            TaskStatus::Ready,
            &["T107"],
            &[
                "apps/web/src/components/ReviewInbox.tsx",
                "apps/web/src/api/client.ts",
                "apps/web/src/__tests__/inbox.test.tsx",
                "apps/web/dist",
            ],
        ),
        task(
            "T005",
            TaskStatus::Ready,
            &["T001"],
            &[
                "crates/anvil-actions/src/pr_status.rs",
                "crates/anvil-actions/tests/pr_status_tdd.rs",
                "crates/anvil-core/src/config.rs",
                "crates/anvil-actions/src/checks.rs",
            ],
        ),
        task(
            "T006",
            TaskStatus::Ready,
            &["T001"],
            &[
                "crates/anvil-cli/src/hooks.rs",
                "crates/anvil-cli/src/install.rs",
                "crates/anvil-cli/tests/hooks_tdd.rs",
                "crates/anvil-cli/tests/install_tdd.rs",
            ],
        ),
        task(
            "T108",
            TaskStatus::Ready,
            &["T001"],
            &[
                "docs/getting-started.md",
                "scripts/run_guide.py",
                "tests/run_guide_test.py",
            ],
        ),
        task(
            "T007",
            TaskStatus::Ready,
            &["T108"],
            &[".github/workflows/ci.yml", "README.md"],
        ),
    ];

    let plan = compute_waves(&tasks, WaveConfig::default());
    assert_eq!(plan.open_task_count, 12);
    assert!(plan.unschedulable.is_empty());

    let w1: Vec<&str> = plan.waves[0]
        .tasks
        .iter()
        .map(|t| t.task_id.as_str())
        .collect();
    assert_eq!(w1, vec!["T005", "T006", "T103", "T108"]);

    let chains: Vec<Vec<&str>> = plan
        .slices
        .iter()
        .map(|s| s.tasks.iter().map(TaskId::as_str).collect())
        .collect();
    assert!(
        chains.contains(&vec!["T103", "T104", "T105", "T003"]),
        "chains={chains:?}"
    );
    assert!(
        chains.contains(&vec!["T106", "T107", "T004"]),
        "chains={chains:?}"
    );
    assert!(chains.contains(&vec!["T108", "T007"]), "chains={chains:?}");
    assert!(chains.contains(&vec!["T002"]), "chains={chains:?}");
    assert!(chains.contains(&vec!["T005"]), "chains={chains:?}");
    assert!(chains.contains(&vec!["T006"]), "chains={chains:?}");
}

#[test]
fn defers_tasks_sharing_a_conflict_group_even_with_disjoint_files() {
    let mut t1 = task("T001", TaskStatus::Ready, &[], &["crates/a/src/one.rs"]);
    t1.conflict_groups = vec!["schema".to_owned()];
    let mut t2 = task("T002", TaskStatus::Ready, &[], &["crates/b/src/two.rs"]);
    t2.conflict_groups = vec!["schema".to_owned()];
    let t3 = task("T003", TaskStatus::Ready, &[], &["docs/notes.md"]);

    let plan = compute_waves(&[t1, t2, t3], WaveConfig::default());
    assert_eq!(plan.waves.len(), 2);
    let w1: Vec<_> = plan.waves[0]
        .tasks
        .iter()
        .map(|t| t.task_id.as_str())
        .collect();
    let w2: Vec<_> = plan.waves[1]
        .tasks
        .iter()
        .map(|t| t.task_id.as_str())
        .collect();
    assert_eq!(w1, vec!["T001", "T003"]);
    assert_eq!(w2, vec!["T002"]);
}
