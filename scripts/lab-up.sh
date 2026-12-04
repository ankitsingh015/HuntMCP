#!/usr/bin/env bash
# Start the local wiring lab (#163 step 2): juice-shop, mock OAuth IdP and the
# existing fixtures, all on 127.0.0.1. Idempotent. Prints a ready table.
# Usage: scripts/lab-up.sh [--only fixture|container] [--timeout SECONDS]
# Never touches the active-engagement pointer; see the hint it prints.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "$SCRIPT_DIR/venv-python.sh" "$SCRIPT_DIR/../tests/lab/lab_ctl.py" up "$@"
