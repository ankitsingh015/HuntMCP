#!/usr/bin/env bash
# Thin wrapper so a HUMAN -- never an agent, see mcp-servers/rce_confirm.py's isatty() refusal --
# can authorize ONE state-changing P3-VALAUTHZ replay (replay_authz_two_step with a POST/PUT/PATCH/
# DELETE step) against one host. Run it directly in your own terminal; it refuses if stdin is not a TTY.
# Usage: scripts/confirm-state-change.sh <host[:port]> <METHOD[,METHOD...]> [fingerprint | --class <id>]
#   e.g. scripts/confirm-state-change.sh api.target.com POST <32-hex fingerprint>
#   The tool's BLOCKED message prints the exact command, including the fingerprint of the exact
#   URLs / methods / body hash / accounts it will send; this prompt then shows what the tool wrote
#   for that fingerprint -- read it before you type the confirmation.
#
#   #132 fast path: for a pattern the engagement pre-authorized (engagement.yaml `preauthorized_classes`),
#   the tool's BLOCKED message instead prints `--class <id>` (e.g. --class own-account-credential-replay).
#   That skips only the fingerprint register round trip -- it STILL needs this interactive keystroke,
#   is STILL single-use, and is STILL audited. It is refused unless the engagement pre-authorized the class.
#
#   ONE APPROVAL PER ENGAGEMENT (instead of running this per request): run
#     scripts/grant-state-change.sh
#   once and press y. It writes `state_change: true` + `engagement: <slug>` into
#   data/engagements/<slug>/ui-walk-authorized.yaml (hook-protected, human-only). Then every
#   state-changing replay / teardown cleanup on an IN-SCOPE host is approved without this script
#   (optional `hosts: [...]` narrows it; every use is audited). A teardown that would delete your
#   own test account still needs this script each time.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "$SCRIPT_DIR/../mcp-servers/state_change_confirm.py" "$@"
