#!/usr/bin/env bash
# Stop the local wiring lab and confirm nothing is left (processes, containers, ports).
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec "$SCRIPT_DIR/venv-python.sh" "$SCRIPT_DIR/../tests/lab/lab_ctl.py" down "$@"
