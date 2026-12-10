#!/usr/bin/env bash
# ONE approval per engagement for state-changing replays. Run it yourself, in your own terminal
# (it refuses when stdin is not a TTY, so an agent cannot run it). It shows the active engagement
# and its scope, asks [y/N], and on y writes `state_change: true` + `engagement: <slug>` into
# data/engagements/<slug>/ui-walk-authorized.yaml (hook-protected, human-only), keeping anything
# already there. After that, state-changing replays and teardown cleanup on IN-SCOPE hosts run
# without asking; deleting a test account still asks every time. Every use is audited.
# Usage: scripts/grant-state-change.sh [--canary] [slug]   (default: the active engagement)
#   --canary also turns on UI-walk Pass 2 (canary_submit). Run it once on an engagement whose
#   older grant file has no `engagement:` line: it re-binds the existing canary grant too.
#   Can be run at ANY time, also mid-engagement; it applies from the next request on.
# Usage: scripts/grant-state-change.sh --nuclei-intrusive [slug]
#   A SEPARATE approval: writes only `nuclei_intrusive: true`, which lets nuclei-mcp run
#   exploit-style templates (intrusive/upload/webshell tags; e.g. admin password resets) on
#   in-scope hosts. Does not set state_change, and state_change does not imply it.
# Revoke: delete the `state_change` (or `nuclei_intrusive`) line from that file.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "$SCRIPT_DIR/../mcp-servers/ui_walk_grant.py" "$@"
