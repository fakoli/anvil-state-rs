#![allow(clippy::unwrap_used)]

#[path = "support/project.rs"]
mod project;

use std::collections::BTreeSet;

use anvil_actions::{
    RefusalKind,
    add::{AddClaim, AddRequest, add},
};
use anvil_core::{
    ActorId, AnvilConfig, PrdId, TaskId, TaskStatus, Timestamp, VerificationContract,
};
use anvil_store::{ClaimIdentity, CreateTaskInput, Store};
use project::{SOURCE, actor, fixture, reviewed};

fn request(check: &str) -> AddRequest<'static> {
    AddRequest {
        title: "Repair parser".into(),
        check: check.into(),
        files: vec![],
        actor: actor(),
        now: Timestamp::now(),
        claim: None,
    }
}

#[test]
fn ready_without_prd_or_approval_and_replay_preserves_the_contract() {
    let (dir, store) = fixture();
    let mut input = request("cargo test");
    input.files = vec!["src/lib.rs".into(), "src/lib.rs".into()];
    let result = add(&store, input).unwrap();
    assert!(result.unplanned && result.claim.is_none());
    assert_eq!(result.task_id.as_str(), "small:T001");
    let task = store.get_task(&result.task_id).unwrap();
    assert!(task.unplanned);
    assert_eq!(task.status, TaskStatus::Ready);
    assert_eq!(task.conflict_files, ["src/lib.rs"]);
    assert_eq!(task.verification_contract.required_commands, ["cargo test"]);
    assert!(task.verification_contract.require_independent_verification);
    assert!(store.list_prds().unwrap().is_empty());
    assert!(store.get_prd(&task.prd_id).is_err());
    assert_eq!(store.status().unwrap().prd_count, 0);
    let source = store.inspect_evidence_source(&task, None).unwrap();
    assert!(source.approved_revision.is_none());
    let before = store.canonical_snapshot().unwrap();
    let (replayed, _) = Store::replay_from_empty(dir.path()).unwrap();
    assert_eq!(replayed.canonical_snapshot().unwrap(), before);
    assert_eq!(
        add(&replayed, request("test -f src/lib.rs"))
            .unwrap()
            .task_id
            .as_str(),
        "small:T002"
    );
}

const INEFFECTIVE_CHECKS: &[&str] = &[
    "",
    "  ",
    "true",
    "/bin/true",
    "echo OK",
    "echo cargo test",
    "test 1",
    "[ 1 = 1 ]",
    "false || (exit 0)",
    "false | cat",
    "python3",
    "node",
    "python3 --version",
    "python3 -cpass",
    "python3 -",
    "node --help",
    "cargo -V",
    "git version",
    "git --no-pager version",
    "npm --prefix apps/web run missing-check -v",
    "npm test --versions",
    r#"git "$@" version"#,
    "rustc -V src/main.rs",
    "rustc @options.rs",
    "rustc --edition=2024 @options.rs",
    "rustc -Whelp missing.rs",
    "rustc -W help missing.rs",
    "rustc -C help missing.rs",
    "[[ -h output ]]",
    "test -l output",
    "[ -l output ]",
    "[[ -L output ]]",
    "rustc -Chelp missing.rs",
    "rustc --warn=help missing.rs",
    "rustc --codegen=help missing.rs",
    "rustc -Cpasses=list missing.rs",
    "rustc -Cllvm-args=--version missing.rs",
    "rustc --emit=metadata",
    "rustc --out-dir fake.rs",
    "rustc --print=cfg src/main.rs",
    "cargo test -h",
    "cargo test -Zhelp",
    "cargo test -Z help",
    "cargo -Z help check",
    "cargo test -vZhelp",
    "cargo test -Z=help",
    "cargo test -qZ help",
    "cargo test --manifest-path ./missing/Cargo.toml -Zhelp",
    "cargo +nightly -Zhelp check",
    "cargo fmt -- --print-config current --check",
    "cargo clippy -- -W help",
    "cargo clippy -- -Chelp",
    "cargo miri --help",
    "cargo deny list",
    "cargo llvm-cov clean",
    "cargo test --no-run",
    "cargo run -- --listTests",
    "git --version",
    "cat",
    "cat -",
    "node ./apps/web/node_modules/.bin/vitest -v",
    "node ./node_modules/vitest/vitest.mjs list",
    "node ./node_modules/.bin/vitest",
    "sh ./gradlew -m test",
    "cmd gradlew.bat -v",
    "gradlew.bat -v",
    "vitest.cmd -v",
    "npm.cmd --prefix apps/web test -- -v",
    "npm.cmd -v",
    "npm.ps1 -v",
    "./gradlew.sh -v",
    "./scripts/check -v",
    "node ./scripts/check.js --listTests",
    "cat --vers missing",
    "cat missing --vers",
    "head --hel missing",
    "tail -n 1 file --vers",
    "wc -l missing --vers",
    "sha256sum --vers missing",
    "sha1sum missing --vers",
    "md5sum --hel missing",
    "git merge-base --is-ancestor HEAD HEAD",
    "git merge-base HEAD HEAD",
    "git merge-base --independent HEAD",
    "git merge-base HEAD~1 HEAD",
    "git diff --quiet HEAD..HEAD",
    "git diff --quiet HEAD..",
    "git diff --quiet ..HEAD",
    "git diff --check HEAD...HEAD",
    "git diff --quiet HEAD HEAD~0",
    "git diff --check HEAD @",
    "git diff --quiet --no-index -- file file",
    "git diff --quiet HEAD HEAD",
    "git diff --check main main -- README.md",
    "diff file file",
    "cmp file file",
    "cat /dev/null",
    "npm run",
    "npm run missing --if-present",
    "npm test --ignore-scripts",
    "cargo -qV test",
    "git --html-path diff",
    "make -v",
    "make .",
    "make ./.",
    "make -C . .",
    "make /",
    "make README.md",
    "ctest --help",
    "ninja -n test",
    "cargo nextest list",
    "cargo fmt --version --check",
    "cargo fmt -- --version --check",
    "vitest list",
    "./gradlew -m test",
    "./gradlew -v",
    "./gradlew.bat -m test",
    "./gradlew.BAT -v",
    "./node_modules/.bin/vitest.cmd list",
    "vitest.cmd list",
    "./mvnw --fail-never test",
    "./mvnw.cmd -fn test",
    "true.cmd",
    "./scripts/true.bat",
    "./apps/web/node_modules/.bin/vitest -v",
    "./apps/web/node_modules/.bin/vitest list",
    "./.venv/bin/ruff check --exit-zero",
    "./node_modules/.bin/vitest list",
    "./node_modules/.bin/jest --listTests",
    "npm --prefix apps/web test -- list",
    "npm --prefix apps/web test -- -v",
    "npm test -- -v",
    "pnpm run test -- --listTests",
    "yarn run test -- --passWithNoTests",
    "./true",
    "./scripts/true",
    "date",
    "uname -a",
    "wc -l",
    "head -n 5",
    "test -d ~",
    "test -f *.rs",
    "test -e file?.txt",
    "test -d [abc]",
    "git diff -S --exit-code",
    "git diff -G --check",
    "git ls-files --error-unmatch --exclude missing",
    "git ls-files --error-unmatch -x missing",
    "git diff",
    "git diff --name-only",
    "git diff -- --exit-code",
    "git diff --exit-code --no-exit-code",
    "git ls-files -- missing",
    "git ls-files -- --error-unmatch",
    "git ls-files --error-unmatch",
    "git --list-cmds=main diff --check",
    "make -sv test",
    "make -i test",
    "make -si test",
    "make --ignore-errors test",
    "make -t test",
    "make --touch test",
    "make -o test test",
    "MAKEFLAGS=-n make test",
    "make test MAKEFLAGS=-i",
    "make SHELL=/bin/true test",
    "GNUMAKEFLAGS=-n make test",
    "npm_config_ignore_scripts=true npm test",
    "make --dry-run test",
    "ctest -N",
    "ctest --help-command-list",
    "ninja -nv",
    "ninja -t list",
    "ruff check --exit-zero",
    "mvn --fail-never test",
    "mvn -fn test",
    "gradle -m test",
    "go test -n",
    "python -m this",
    "python -m platform",
    "git diff --check -G --exit-code",
    "npm --ver test",
    "npm run missing --if-present=true",
    "pytest --version",
    "pytest -V",
    "pytest --help",
    "tsc --showConfig",
    "npx jest --listTests",
    "ruff rule F401",
    "grep -iV example",
    "test -d ./.",
    "test -d .//.",
    "test -d ..",
    "[ -d /./ ]",
    "test -e /dev/./null",
    "git -v diff",
    "git --no-pager -v diff",
    "git --exec-path version",
    "git --exec-path diff",
    "cargo -vV test",
    "cargo -Vv test",
    "cargo -vh test",
    "cargo test --help",
    "git -C . version",
    "cargo -V test",
    "npm --prefix apps/web version",
    "cargo +stable version",
    "cargo --color always version",
    "npm --silent version",
    "cargo test -- --help",
    "git --no-pager help",
    "cargo test -- --list",
    "pytest --collect'-only'",
    "powershell Write-Output ok",
    "node -e0",
    "ruby -e0",
    "perl -e1",
    "sh -",
    "sh /dev/null",
    "python3 /dev/null",
    "python3.12 -cpass",
    "python3 -m pytest --help",
    "python3 -m pytest --collect-only",
    "export MODE=test && echo ok",
    "python3 -c 'pass'",
    "timeout 5 true",
    "node -e 'process.exit(0)'",
    "set -e && echo ok",
    r#"test "$?" -eq 0"#,
    "exec test -f Cargo.toml && test -f missing",
    "[ -f missing -o -d . ]",
    "test -f missing -o 1",
    "true.exe",
    "false # && echo ok",
    "command echo pass",
    "env -i true",
    "test -d . && echo ok",
    "test -f $0",
    "echo 'test -f missing'",
    r#"echo "a && b""#,
    r#"MODE="unit suite" true"#,
    "test -f missing -o -d .",
    "test -f missing -o $HOME",
    "test -n $HOME -o 1",
    "cargo test | tee results.log",
    "/usr/bin/env true",
    "/usr/bin/env echo ok",
    "test -d .",
    "test -d .\u{a0}",
    "test -f missing || (exit 0)",
    "command -v true && true",
    "2>/dev/null true",
    "2>/dev/null echo done",
    "! false",
    "sh -c 'echo ok'",
    "true && true",
    "printf ok",
    ":",
    "exit 0",
    "test -f missing &",
    "false || exit 00",
    "true # placeholder",
    "false || :",
    "test -f missing || exit 000",
    "env true",
    "FOO=bar command /bin/true >/dev/null",
    "echo>/dev/null",
    "e'c'ho ok",
    "sh -c 'true'",
    "pytest --co",
    "pytest --collect-only",
    "cargo test || true",
    "cargo test; echo done",
    "test -f file || exit 0",
    "exec test -d src && test -f missing",
];

#[test]
fn ineffective_checks_and_invalid_input_leave_no_task_or_list() {
    let (_dir, store) = fixture();
    assert!(anvil_core::gates::is_effective_small_check(
        "test -f output && echo done"
    ));
    for valid in [
        "test -h output",
        "test -L output",
        "[ -h output ]",
        "python3 -m pytest -q",
        "python3 -m pytest -p no:cacheprovider",
        "./scripts/check",
        "./scripts/test.sh",
        "./scripts/test.py",
        "./scripts/test",
        "tests/test.cmd",
        "./scripts/test.bat",
        "make test",
        "make -C . test",
        "pytest tests -q",
        "go test ./...",
        "npx jest",
        "ruff check .",
        "mvn test",
        "ninja test",
        "ctest --output-on-failure",
        "ctest -V",
        "cargo nextest run",
        "cargo fmt --all -- --check",
        "vitest run",
        "./gradlew test",
        "./gradlew.bat test",
        "./mvnw verify",
        "mvnw.cmd test",
        "./node_modules/.bin/vitest.cmd run",
        "scripts/check.bat",
        "check.cmd",
        "./node_modules/.bin/vitest run",
        "npm --prefix apps/web test -- --run",
        "make -C lib -j4 test",
        "make -f Makefile.check check",
        "cargo check --workspace",
        "cargo +stable test --locked -p my-project --test cli -- --nocapture",
        "cargo test --release --workspace --all-features",
        "cargo test --locked --workspace",
        "cargo test --lib matched_test -- --exact",
        "cargo clippy --locked --workspace --all-targets -- -D warnings",
        "cargo fmt --all --check",
        "cargo clippy -- -D warnings",
        "git ls-files --error-unmatch file",
        "git ls-files --error-unmatch -- file",
        "git diff --quiet HEAD -- file",
        "git diff --exit-code",
        "git diff --check HEAD~1 HEAD",
        "git diff --check HEAD~2 HEAD -- file",
        "git diff --check -- file..ext",
        "git diff-index --quiet HEAD",
        "npm run build",
        "npm --workspaces test",
        "rustc --edition=2024 --emit=metadata src/main.rs",
        "rustc src/main.rs --edition=2024 --emit=metadata",
        "cat output",
        "wc -l src/lib.rs",
        "head -n 5 output",
        "python3 tests/check.py",
        "node scripts/check.mjs",
        "sh ./checks.sh",
        "cargo test -p anvil-core",
        "cargo -v test",
        "cargo -vv --locked test",
        "git -C src --no-pager diff --check",
        "git --no-pager diff --check version",
        "npm --prefix apps/web test",
        "git --no-pager diff --check",
        "git diff --check -- version",
        "git diff --check",
        "node --test",
        "node --test tests/math.test.mjs",
        "bun test",
        "deno test tests/a.ts",
    ] {
        assert!(
            anvil_core::gates::is_effective_small_check(valid),
            "{valid}"
        );
    }
    for rejected in [
        "node --test -e \"0\"",
        "node --test --dry-run",
        "node --test --help",
        "node --test /dev/null",
        "node -e \"0\"",
    ] {
        assert!(
            !anvil_core::gates::is_effective_small_check(rejected),
            "expected rejected: {rejected}"
        );
    }
    let before = store.canonical_snapshot().unwrap();
    for &check in INEFFECTIVE_CHECKS {
        let refusal = add(&store, request(check)).unwrap_err();
        assert_eq!(refusal.kind, RefusalKind::InvalidInput, "{check}");
        assert!(refusal.created_task_id().is_none());
    }
    let mut input = request("cargo test");
    input.title = " ".into();
    assert!(add(&store, input).is_err());
    let mut input = request("cargo test");
    input.files = vec!["../outside".into()];
    assert!(add(&store, input).is_err());
    assert_eq!(store.canonical_snapshot().unwrap(), before);
}

#[test]
fn refused_overlap_reports_both_paths_holder_and_durable_new_id() {
    let (dir, store) = fixture();
    let config = AnvilConfig::default();
    let claimed = |who: &str, file: &str| AddRequest {
        files: vec![file.into()],
        actor: ActorId::new(who).unwrap(),
        claim: Some(AddClaim {
            identity: ClaimIdentity::default(),
            config: &config,
            working_dir: dir.path(),
        }),
        ..request("cargo test")
    };
    let first = add(&store, claimed("first", "src/"))
        .unwrap()
        .claim
        .unwrap();
    let refusal = add(&store, claimed("second", "src/lib.rs")).unwrap_err();
    assert_eq!(refusal.kind, RefusalKind::FileConflict);
    assert_eq!(refusal.holder(), Some(&first.claim.holder));
    let task_id = refusal.created_task_id().unwrap();
    assert_eq!(task_id.as_str(), "small:T002");
    let detail = refusal.detail().unwrap();
    assert!(
        detail.contains(task_id.as_str())
            && detail.contains("src/lib.rs")
            && detail.contains("\"src\"")
    );
    let (replayed, _) = Store::replay_from_empty(dir.path()).unwrap();
    let task = replayed.get_task(task_id).unwrap();
    assert!(task.unplanned && task.active_claim_id.is_none());
    assert_eq!(task.status, TaskStatus::Ready);
    assert_eq!(
        replayed.get_claim(&first.claim.claim_id).unwrap(),
        first.claim
    );
}

#[test]
fn existing_small_named_prd_and_task_never_gain_approval_or_get_overwritten() {
    let (_dir, store) = fixture();
    let now = Timestamp::now();
    let prd_id = PrdId::new("PRD-small").unwrap();
    let old_id = TaskId::new("small:T001").unwrap();
    store
        .create_prd(
            prd_id.clone(),
            "small",
            anvil_core::sha256_hex(b"small"),
            actor(),
            now,
        )
        .unwrap();
    let mut input = CreateTaskInput {
        task_id: old_id.clone(),
        prd_id: prd_id.clone(),
        title: "Planned task".into(),
        acceptance_criteria: vec!["A test passes".into()],
        conflict_files: vec![],
        conflict_groups: vec![],
        depends_on: vec![],
        verification_contract: VerificationContract {
            required_commands: vec!["cargo test".into()],
            ..Default::default()
        },
    };
    store.create_task(input.clone(), actor(), now).unwrap();
    store
        .transition_task(&old_id, TaskStatus::Reviewed, None, actor(), now)
        .unwrap();
    let before = store.get_prd(&prd_id).unwrap();
    let result = add(&store, request("cargo test")).unwrap();
    assert_eq!(result.task_id.as_str(), "small:T002");
    assert_eq!(store.list_prds().unwrap(), [before]);
    assert!(!store.get_task(&old_id).unwrap().unplanned);
    assert!(
        store
            .transition_task(&old_id, TaskStatus::Ready, None, actor(), now)
            .is_err()
    );
    // Both existing rows and two aliases in one batch must be checked
    // atomically, without confusing a different owner's small:T002.
    let mut other = input.clone();
    other.task_id = TaskId::new("PRD-small:T001").unwrap();
    assert!(store.create_task(other.clone(), actor(), now).is_err());
    other.task_id = TaskId::new("PRD-small:T002").unwrap();
    let mut bare = other.clone();
    bare.task_id = TaskId::new("T002").unwrap();
    assert!(
        store
            .create_tasks_batch(vec![other, bare], actor(), now)
            .is_err()
    );
    input.task_id = TaskId::new("small:T003").unwrap();
    input.prd_id = store.get_task(&result.task_id).unwrap().prd_id;
    assert!(store.create_task(input, actor(), now).is_err());
    assert_eq!(store.status().unwrap().task_count, 2);
}

#[test]
fn concurrent_allocations_are_unique_and_replay_with_managed_work() {
    let (dir, store) = fixture();
    let existing = reviewed(&store, SOURCE);
    let barrier = std::sync::Barrier::new(4);
    let ids = std::thread::scope(|scope| {
        let workers = (0..4)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    add(&store, request("cargo test")).unwrap().task_id
                })
            })
            .collect::<Vec<_>>();
        workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect::<BTreeSet<_>>()
    });
    assert_eq!(ids.len(), 4);
    let (replayed, _) = Store::replay_from_empty(dir.path()).unwrap();
    assert_eq!(replayed.list_prds().unwrap(), [existing]);
    assert_eq!(replayed.status().unwrap().task_count, ids.len());
    assert!(
        ids.iter()
            .all(|id| replayed.get_task(id).unwrap().status == TaskStatus::Ready)
    );
}

#[cfg(unix)]
#[test]
fn direct_submit_requires_the_exact_passing_check_after_replay() {
    use anvil_actions::submit::{Submission, submit};

    let (dir, store) = fixture();
    let config = AnvilConfig::default();
    let check = "test -f output";
    let task_id = add(
        &store,
        AddRequest {
            claim: Some(AddClaim {
                identity: ClaimIdentity::default(),
                config: &config,
                working_dir: dir.path(),
            }),
            ..request(check)
        },
    )
    .unwrap()
    .task_id;
    let (store, _) = Store::replay_from_empty(dir.path()).unwrap();
    let run = |command: &str| {
        submit(
            &store,
            Submission {
                task_id: &task_id,
                claim: None,
                actor: actor(),
                session_id: None,
                commands: vec![command.into()],
                diff_files: vec![],
                category: anvil_core::EvidenceCategory::Completion,
                timeout_secs: 5,
                working_dir: dir.path(),
                checkout_root: dir.path(),
                parsed_prd: None,
            },
            Timestamp::now(),
        )
    };
    assert_eq!(run("true").unwrap_err().kind, RefusalKind::GateRejected);
    assert_eq!(run(check).unwrap_err().kind, RefusalKind::GateRejected);
    assert_eq!(
        store.get_task(&task_id).unwrap().status,
        TaskStatus::Claimed
    );
    std::fs::write(dir.path().join("output"), "done").unwrap();
    run(check).unwrap();
    assert_eq!(
        store.get_task(&task_id).unwrap().status,
        TaskStatus::NeedsReview
    );
}

#[test]
fn revision_cannot_replace_a_small_check_with_a_masked_failure() {
    let (_dir, store) = fixture();
    let id = add(&store, request("cargo test")).unwrap().task_id;
    let revise = |commands, revision| {
        store.revise_task(
            anvil_store::ReviseTaskInput {
                task_id: id.clone(),
                expected_revision: revision,
                expected_status: None,
                expected_updated_at: None,
                title: None,
                description: None,
                priority: None,
                acceptance_criteria: None,
                verification_commands: Some(commands),
                likely_files: None,
                note: None,
            },
            actor(),
            Timestamp::now(),
        )
    };
    let task = store.get_task(&id).unwrap();
    for &check in INEFFECTIVE_CHECKS {
        let revised = revise(vec![check.into()], task.revision);
        assert!(
            matches!(
                revised,
                Err(anvil_store::StoreError::InvalidTaskRevision { .. })
            ),
            "{check}: {revised:?}"
        );
        assert_eq!(store.get_task(&id).unwrap(), task);
    }

    store
        .transition_task(
            &id,
            TaskStatus::Blocked,
            Some("waiting".into()),
            actor(),
            Timestamp::now(),
        )
        .unwrap();
    store
        .transition_task(&id, TaskStatus::Drafted, None, actor(), Timestamp::now())
        .unwrap();
    let draft = store.get_task(&id).unwrap();
    assert!(matches!(
        revise(Vec::new(), draft.revision),
        Err(anvil_store::StoreError::InvalidTaskRevision { .. })
    ));
    assert_eq!(store.get_task(&id).unwrap(), draft);
}
