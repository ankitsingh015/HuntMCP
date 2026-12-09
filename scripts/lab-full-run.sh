#!/usr/bin/env bash
# The full wiring-lab run (#163 step 4, T7): a headless `claude -p` /audit of the local lab, then the A0-A4
# assertions and a dated, local-only evidence directory. Started BY HAND (roughly quarterly, when usage is free);
# there is no schedule. A real run takes hours and uses a real usage window.
#
#   scripts/lab-full-run.sh                  # the real run
#   scripts/lab-full-run.sh --dry-run        # plumbing check: a recorded synthetic run, no claude, no lab-up
#   scripts/lab-full-run.sh --preflight-only # lab-up, Burp check, isolation, then stop (lab-down still runs)
#   options: --out-root DIR   evidence root (default data/lab-runs, gitignored)
#
# Behaves like a real engagement (plan §9): the real .claude/settings.json + the user's local settings, no
# lab allowlist, no permission-bypass flag, human gates stay real, default call/parallel limits, external
# lookups allowed. Permission mode is `auto`, the mode real engagements run in: headless -p has nobody to
# answer a prompt, so the default mode denied every non-allowlisted call on the first run (2026-12-08).
# `auto` still has the classifier judge every call; it is not a bypass. huntbrain is the session's main
# agent (--agent huntbrain): via /audit the main thread started it in the background, its own turn ended,
# -p exited and huntbrain was stopped after 10 minutes (third run, 2026-12-09). Run isolation: a private HUNTMCP_ACTIVE_POINTER (inside the run dir) selecting the
# huntmcp-lab engagement, private MEMORY_DIR and HUNTMCP_LESSONS_PATH, HUNTMCP_BENCH_NETWORK = the lab net.
# data/.active-engagement is never read or written. The previous run's engagement state is MOVED into
# <run dir>/previous-engagement-state/, never deleted. Nothing is committed.
#
# Exit: 0 all assertions pass (--dry-run: plumbing ok) · 1 an assertion failed · 2 setup/plumbing error
#       (a `timeout` stop of the claude run still writes evidence and is recorded as a limit).
# Test hooks (env): LAB_UP_CMD, LAB_DOWN_CMD, CLAUDE_BIN replace lab-up.sh, lab-down.sh and `claude`.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$SCRIPT_DIR/.." && pwd)"
PY="$SCRIPT_DIR/venv-python.sh"
HELPER="$REPO/tests/lab/lab_full_run.py"
[[ -n "${LAB_UP_CMD:-}" ]] && LAB_UP_CMD_OVERRIDDEN=1
LAB_UP_CMD="${LAB_UP_CMD:-$SCRIPT_DIR/lab-up.sh}"
LAB_DOWN_CMD="${LAB_DOWN_CMD:-$SCRIPT_DIR/lab-down.sh}"
CLAUDE_BIN="${CLAUDE_BIN:-claude}"
WALL_CLOCK="270m"   # 4h30m; GNU timeout takes one number + suffix, "4h30m" is rejected

DRY=0; PREFLIGHT_ONLY=0; OUT_ROOT="$REPO/data/lab-runs"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) DRY=1 ;;
    --preflight-only) PREFLIGHT_ONLY=1 ;;
    --out-root) OUT_ROOT="${2:?--out-root needs a directory}"; shift ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

umask 077   # the stream transcript and run records are local-only
OUT_ROOT="$(realpath -m -- "$OUT_ROOT")"   # absolute: the claude subshell cd's to the repo before redirecting
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p -m 700 "$OUT_ROOT" || exit 2
WORK="$OUT_ROOT/work-$STAMP-$$"
FINAL=0
LAB_STARTED_BY_US=0
RUN_STARTED=0
RUN_START=0
CLAUDE_RC=0
EVIDENCE=""
UNHEALTHY=""

say() { echo "[lab-full-run] $*" >&2; }
die() { say "$*"; FINAL=2; exit 2; }

# Evidence from whatever the run recorded (also after a failure, timeout or Ctrl-C), then lab-down.
cleanup() {
  trap - EXIT INT TERM
  if [[ $RUN_STARTED -eq 1 ]]; then
    local end; end=$(( $(date +%s) + 1 ))
    if [[ $DRY -eq 0 ]]; then
      UNHEALTHY="$("$PY" "$HELPER" health --work "$WORK" --label end 2>/dev/null || true)"
      "$PY" "$HELPER" collect --work "$WORK" --start "$RUN_START" --end "$end" \
        --exit-status "$CLAUDE_RC" --unhealthy "$UNHEALTHY" >&2 || say "collect failed"
    fi
    if EVIDENCE="$("$PY" "$REPO/tests/lab/lab_evidence.py" --run-dir "$WORK" --out-root "$OUT_ROOT")"; then
      for f in preflight.json health-start.json health-end.json; do
        [[ -f "$WORK/$f" ]] && install -m 600 "$WORK/$f" "$EVIDENCE/$f"
      done
      echo "evidence: $EVIDENCE"
      "$PY" "$HELPER" summary --evidence "$EVIDENCE"
      local sc=$?
      if [[ $FINAL -eq 0 && $DRY -eq 0 ]]; then FINAL=$sc; fi
    else
      say "evidence writer failed; the recorded files are in $WORK"
      FINAL=2
    fi
  fi
  if [[ $LAB_STARTED_BY_US -eq 1 ]]; then
    say "lab-down"
    "$LAB_DOWN_CMD" >&2 || say "lab-down reported a problem"
  fi
  say "run dir (kept, never deleted): $WORK"
  exit "$FINAL"
}
trap cleanup EXIT
# GNU timeout puts claude in its OWN process group, so a terminal Ctrl-C never reaches it: claude runs in the
# background here and a signal is forwarded to `timeout` (which passes it on) before the evidence is written.
CPID=""
on_signal() {
  FINAL=$1; CLAUDE_RC=$1
  if [[ -n "$CPID" ]]; then kill -TERM "$CPID" 2>/dev/null; wait "$CPID" 2>/dev/null; fi
  exit "$1"
}
trap 'on_signal 130' INT
trap 'on_signal 143' TERM

# --- run isolation (T6): private pointer / memory / lessons / lab net, never the global pointer
"$PY" "$HELPER" prepare --work "$WORK" >&2 || die "prepare failed"
"$PY" "$HELPER" preflight --work "$WORK" >&2 || die "preflight failed"
ENV_LINES="$("$PY" "$HELPER" env --work "$WORK")" || die "env failed"

if [[ $DRY -eq 1 ]]; then
  say "dry-run: synthetic recorded run, no claude, no lab-up"
  "$PY" "$HELPER" synthetic --work "$WORK" || die "synthetic run failed"
  RUN_STARTED=1
  exit 0
fi

# --- lab up (only tear down what we started)
if [[ -z "${LAB_UP_CMD_OVERRIDDEN:-}" && "$("$PY" "$HELPER" lab-running)" == "yes" ]]; then
  say "lab already running (started by someone else): will not stop it afterwards"
else
  LAB_STARTED_BY_US=1
fi
"$LAB_UP_CMD" >&2 || die "lab-up failed"
"$PY" "$HELPER" health --work "$WORK" --label start >/dev/null 2>&1 || true
say "burp on 127.0.0.1:9876: $("$PY" -c 'import json,sys;print(json.load(open(sys.argv[1]))["burp"])' "$WORK/preflight.json")"

if [[ $PREFLIGHT_ONLY -eq 1 ]]; then
  say "preflight-only: stopping before claude"
  exit 0
fi

# --- the run: real settings, no bypass flag, hard wall-clock stop
PROMPT="$("$PY" "$HELPER" prompt)" || die "prompt failed"
RUN_START="$(date +%s)"
RUN_STARTED=1
say "claude -p starting (hard stop 4h30m = $WALL_CLOCK); stream -> $WORK/stream.jsonl"
(
  while IFS= read -r line; do export "${line?}"; done <<<"$ENV_LINES"
  cd "$REPO" || exit 2
  exec timeout --signal=TERM --kill-after=60 "$WALL_CLOCK" \
    "$CLAUDE_BIN" -p "$PROMPT" --agent huntbrain --permission-mode auto --output-format stream-json --verbose \
    </dev/null >"$WORK/stream.jsonl" 2>"$WORK/claude.stderr"
) &
CPID=$!
wait "$CPID"
CLAUDE_RC=$?
CPID=""
[[ $CLAUDE_RC -eq 124 ]] && say "wall-clock limit reached: recorded as a limit"
exit 0
