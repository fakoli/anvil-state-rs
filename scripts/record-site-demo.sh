#!/usr/bin/env bash
# record-site-demo.sh — record the REAL `anvil-rs` session that the website replays.
#
# The landing page plays `docs/demo/session.json` in an interactive terminal.
# This script regenerates that file by executing every command for real against
# a throwaway Git repository under a temporary directory, using an isolated
# `ANVIL_RS_HOME`.
#
# Nothing is hand-edited. Each step's `output` is the captured stdout+stderr;
# the only post-processing is mechanical path/ANSI scrubbing in build_json().
#
# Requirements: bash, git, jq, python3, and `anvil-rs` on PATH (or ANVIL_BIN).
#
# Usage:
#   scripts/record-site-demo.sh
#   ANVIL_BIN=./target/release/anvil-rs scripts/record-site-demo.sh

set -uo pipefail   # deliberately no -e: competing claim step is EXPECTED to fail

die() { printf 'record-site-demo: %s\n' "$*" >&2; exit 1; }

ANVIL_REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)" || die "cannot resolve repository root"
OUT_DIR="$ANVIL_REPO/docs/demo"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/anvil-site-demo.XXXXXX")" || die "failed to create temp directory"
[ -n "$WORK" ] && [ -d "$WORK" ] || die "invalid temp directory: $WORK"
PROJECT="$WORK/shortener"
RAW="$WORK/raw"

cleanup() { [ "${KEEP_WORK:-}" = 1 ] && printf 'kept %s\n' "$WORK" || rm -rf "$WORK"; }
trap cleanup EXIT

for tool in git jq python3; do
  command -v "$tool" >/dev/null || die "missing required tool: $tool"
done

ANVIL_BIN_PATH="${ANVIL_BIN:-$(command -v anvil-rs || true)}"
[ -n "$ANVIL_BIN_PATH" ] && [ -x "$ANVIL_BIN_PATH" ] \
  || die "anvil-rs binary not found; install anvil-rs or set ANVIL_BIN"
ANVIL_BIN_DIR="$(cd "$(dirname "$ANVIL_BIN_PATH")" && pwd)" || die "cannot resolve ANVIL_BIN directory: $ANVIL_BIN_PATH"
ANVIL_BIN_PATH="$ANVIL_BIN_DIR/$(basename "$ANVIL_BIN_PATH")"

mkdir -p "$OUT_DIR" "$RAW" "$WORK/home" || die "failed to create working directories"

# Isolate environment so state never leaves $WORK.
while IFS= read -r var; do unset "$var"; done < <(compgen -e | grep -E '^ANVIL_' | grep -vE '^(ANVIL_REPO|ANVIL_BIN_PATH)$')
export ANVIL_RS_HOME="$WORK/home"
export NO_COLOR=1
export GIT_CONFIG_GLOBAL=/dev/null
export GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME="Demo Engineer"
export GIT_AUTHOR_EMAIL="demo@example.test"
export GIT_COMMITTER_NAME="Demo Engineer"
export GIT_COMMITTER_EMAIL="demo@example.test"

anvil-rs() { "$ANVIL_BIN_PATH" "$@"; }

STEPS_FILE="$RAW/session.jsonl"
: >"$STEPS_FILE"
STEP_NO=0
LAST_RC=0
LAST_OUT=""

# step <act> <label> <comment> <cmd> [display_cmd] [first:last]
step() {
  local act="$1" label="$2" comment="$3" cmd="$4" display_cmd="${5:-$4}" lines="${6:-}" out rc
  STEP_NO=$((STEP_NO + 1))
  out="$RAW/step-$(printf '%02d' "$STEP_NO").out"
  printf '\n# %s\n$ %s\n' "$comment" "$display_cmd"
  eval "$cmd" >"$out" 2>&1
  rc=$?
  cat "$out"
  [ "$rc" -eq 0 ] || printf '[exit %d]\n' "$rc"
  jq -cn \
    --arg act "$act" \
    --arg label "$label" \
    --arg comment "$comment" \
    --arg cmd "$display_cmd" \
    --argjson exit "$rc" \
    --rawfile output "$out" \
    --arg lines "$lines" \
    '{act: $act, label: $label, comment: $comment, cmd: $cmd, exit: $exit, output: $output}
     + (if $lines == "" then {} else {display_lines: ($lines | split(":") | map(tonumber))} end)' >>"$STEPS_FILE"
  LAST_RC=$rc
  LAST_OUT="$out"
}

expect_exit() {
  [ "$LAST_RC" -eq "$1" ] || die "step $STEP_NO: expected exit $1, got $LAST_RC"
}

expect_nonzero() {
  [ "$LAST_RC" -ne 0 ] || die "step $STEP_NO: expected non-zero exit, got 0"
}

build_json() {
  jq -s \
    --arg project "$PROJECT" \
    --arg home "$ANVIL_RS_HOME" \
    --arg work "$WORK" \
    --arg user_home "${HOME:-/nonexistent}" '
    def scrub:
        gsub("\u001b\\[[0-?]*[ -/]*[@-~]"; "")
      | gsub("\u001b\\][^\u0007\u001b]*(\u0007|\u001b\\\\)"; "")
      | gsub("\r\n"; "\n")
      | split($project)   | join("~/shortener")
      | split($home)      | join("~/.anvil-rs")
      | split($work)      | join("~")
      | split($user_home) | join("~")
      | sub("\\s+\\z"; "");
    map(.output |= scrub)' "$1" >"$2"
}

# ---- Set up throwaway Git repository ----------------------------------------
mkdir -p "$PROJECT"
cd "$PROJECT" || die "cannot cd to $PROJECT"
git init -q -b main .
cat > shortener.py <<'PY'
def shorten(url: str) -> str:
    return url.strip().lower()
PY
cat > test_shortener.py <<'PY'
import unittest
from shortener import shorten


class TestShortener(unittest.TestCase):
    def test_shorten(self) -> None:
        self.assertEqual(shorten(" HTTPS://EXAMPLE.TEST "), "https://example.test")


if __name__ == "__main__":
    unittest.main()
PY
git add shortener.py test_shortener.py
git commit -q -m "Initial commit"

# ---- Act 1: Plan ------------------------------------------------------------
step "Plan" "Initialize state" \
  "Initialize an isolated event-sourced workspace for this repository." \
  "anvil-rs init"
expect_exit 0

step "Plan" "Add verified task" \
  "Create a task bound to its target file and executable check." \
  'anvil-rs add "Normalize trailing slashes" --file shortener.py --check "python3 -m unittest test_shortener.py"'
expect_exit 0

step "Plan" "Queue second task" \
  "Add an independent task on a separate file so agents can work in parallel." \
  'anvil-rs add "Add base62 slug generator" --file slugs.py --check "python3 -m unittest test_shortener.py"'
expect_exit 0

step "Plan" "Pick next ready task" \
  "Ask the state engine for the next claimable task." \
  "anvil-rs next"
expect_exit 0

# ---- Act 2: Coordinate ------------------------------------------------------
step "Coordinate" "Claim with lease" \
  "Agent A claims small:T001 and receives an exclusive lease and Git worktree." \
  "anvil-rs --actor agent-a claim small:T001"
expect_exit 0

step "Coordinate" "Refuse duplicate claim" \
  "Agent B tries to claim the same task; the lease guard refuses fail-closed." \
  "anvil-rs --actor agent-b claim small:T001"
expect_nonzero

step "Coordinate" "Inspect work packet" \
  "Agent A reads its bounded work packet and required verification check." \
  "anvil-rs --actor agent-a packet small:T001" \
  "anvil-rs --actor agent-a packet small:T001" \
  "0:18"
expect_exit 0

# ---- Act 3: Prove -----------------------------------------------------------
WT_PATH="$(python3 - "$LAST_OUT" <<'PY'
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
m = re.search(r"\*\*Worktree:\*\*\s+(\S+)", text)
if not m:
    raise SystemExit("could not locate worktree path in packet output")
print(m.group(1))
PY
)"
[ -d "$WT_PATH" ] || die "worktree path not found: $WT_PATH"

cat >> "$WT_PATH/shortener.py" <<'PY'


def strip_trailing_slash(url: str) -> str:
    return shorten(url).rstrip("/")
PY
git -C "$WT_PATH" add shortener.py
git -C "$WT_PATH" commit -q -m "feat: normalize trailing slashes"

step "Prove" "Automatic clean-copy proof" \
  "Submit runs the check itself in a clean checkout of the committed tree." \
  "anvil-rs --actor agent-a submit small:T001 --cwd \"$WT_PATH\" --wait" \
  "anvil-rs --actor agent-a submit small:T001 --wait"
expect_exit 0

step "Prove" "Inspect project status" \
  "Status reflects the verified completion and remaining ready queue." \
  "anvil-rs status"
expect_exit 0

step "Prove" "Verify ledger integrity" \
  "Doctor confirms the SHA-256 event log and SQLite projection are healthy." \
  "anvil-rs doctor"
expect_exit 0

TMP_SESSION="$RAW/session.json"
build_json "$STEPS_FILE" "$TMP_SESSION" || die "failed to render session JSON with jq"
mv "$TMP_SESSION" "$OUT_DIR/session.json" || die "failed to write $OUT_DIR/session.json"
printf '\nWrote %s (%d steps)\n' "$OUT_DIR/session.json" "$STEP_NO"
