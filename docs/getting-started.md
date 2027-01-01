# Getting Started

For a shared project, start with [Central Hub](hub-mode.md). This walkthrough
uses standalone mode in a shell with no Hub server configured.

Start in an empty folder. Add one task with `anvil-rs add` and plan a second
from a small PRD. For each task you’ll commit a file change and a unit test in
its worktree. Anvil runs the test in a clean copy.

## Prerequisites

- Git (`git`), Python 3 (`python3`), and [`anvil-rs`](installation.md) on your `PATH`
- A Git author identity configured (`git config --global user.name` and
  `git config --global user.email`)
- An empty folder (for example, `mkdir demo && cd demo`)

The 8 commands below run in under a minute and are executed verbatim in CI by
`scripts/run_guide.py`.

## 1. Initialize Git and Anvil

Anvil tracks task commits and isolates each claim in a linked Git worktree, so
the repository needs an initial commit before you claim a task.

```sh
git init -b main && git commit --allow-empty -m "Initial commit" && anvil-rs init --layout local
```

## 2. Add and claim a small task

Use `anvil-rs add` with `--check`, `--file`, and `--claim` to record a quick
task and immediately create its isolated worktree.

```sh
anvil-rs add "Add greet helper" --check "python3 -m unittest test_greet.py" --file greet.py --file test_greet.py --claim
```

## 3. Write the change, add a test, and commit

Make a real change and unit test inside the worktree created by `add --claim`,
then commit both files on the task branch.

```sh
wt="../$(basename "$PWD").anvil-rs-worktrees/wt-small-t001"
printf 'def greet(name: str) -> str:\n    return f"Hello, {name}!"\n' > "$wt/greet.py"
printf 'ut = __import__("unittest")\ngreet = __import__("greet").greet\n\nclass GreetTest(ut.TestCase):\n    def test_greet(self):\n        self.assertEqual(greet("Anvil"), "Hello, Anvil!")\n' > "$wt/test_greet.py"
git -C "$wt" add greet.py test_greet.py && git -C "$wt" commit -m "Add greet helper and test"
```

## 4. Submit the small task

`anvil-rs submit --wait` checks out the committed tree in a fresh copy, runs
`python3 -m unittest test_greet.py`, and marks `small:T001` as `done` when the
check passes.

```sh
anvil-rs submit small:T001 --cwd "../$(basename "$PWD").anvil-rs-worktrees/wt-small-t001" --wait
```

## 5. Save and parse a small PRD

Write a small PRD with one requirement, one feature, and one task, then sync it
into Anvil with `anvil-rs prd parse`.

```sh
cat <<'EOF' > prd.md
# Project: Greeting helpers

## Summary
Add a farewell helper function with a unit test.

## Goals
- Provide a reusable `farewell(name)` function.

## Requirements
- R001: `farewell(name)` returns `Goodbye, <name>!`.

## Features

### F001: Farewell function
**Requirements:** R001

## Tasks

### T001: Add farewell helper and test
**Feature:** F001
**Requirements:** R001
**Likely files:** farewell.py, test_farewell.py
**Acceptance criteria:**
- Calling `farewell("Anvil")` returns `Goodbye, Anvil!`.
**Verification:**
- `python3 -m unittest test_farewell.py` (covers 1)
EOF
anvil-rs prd parse --file prd.md --prd greeting
```

## 6. Approve and plan the PRD

Approve the parsed revision and create its ready task.

```sh
anvil-rs prd approve --prd greeting && anvil-rs plan --prd greeting
```

## 7. Claim the PRD task and commit the work

Claim `greeting:T001`, add `farewell.py` and `test_farewell.py` in its
worktree, and commit both files.

```sh
anvil-rs claim greeting:T001
wt="../$(basename "$PWD").anvil-rs-worktrees/wt-greeting-t001"
printf 'def farewell(name: str) -> str:\n    return f"Goodbye, {name}!"\n' > "$wt/farewell.py"
printf 'ut = __import__("unittest")\nfarewell = __import__("farewell").farewell\n\nclass FarewellTest(ut.TestCase):\n    def test_farewell(self):\n        self.assertEqual(farewell("Anvil"), "Goodbye, Anvil!")\n' > "$wt/test_farewell.py"
git -C "$wt" add farewell.py test_farewell.py && git -C "$wt" commit -m "Add farewell helper and test"
```

## 8. Submit the PRD task

Submit `greeting:T001`. Anvil verifies the committed tree in a clean copy,
executes `test_farewell.py`, and marks the task `done`.

```sh
anvil-rs submit greeting:T001 --cwd "../$(basename "$PWD").anvil-rs-worktrees/wt-greeting-t001" --wait
```

## What you finished

Both tasks are now `done`, each backed by a clean Git commit and an executed
unit test rather than a self-reported exit code:

- `small:T001` (added with `anvil-rs add`) committed `greet.py` and
  `test_greet.py` and passed `python3 -m unittest test_greet.py`.
- `greeting:T001` (planned from `prd.md`) committed `farewell.py` and
  `test_farewell.py` and passed `python3 -m unittest test_farewell.py`.

## Next steps

- Inspect state and evidence with `anvil-rs status`, `anvil-rs list`, and
  `anvil-rs show <task-id>`.
- Connect a coding-agent harness in [Installation & Harnesses](installation.md).
- Learn how Anvil stores and shares state across worktrees in [Where State Lives](state-location.md).
- Read what automatic proof guarantees and checks in [Automatic Proof](proof.md).
- Review canonical terms in the [Glossary](glossary.md) or read the
  [agent guide](https://github.com/fakoli/anvil-state-rs/blob/main/skills/anvil/SKILL.md).
