#!/usr/bin/env python3
"""Claude Code PostToolUse + PostToolUseFailure hook (#163 step 0): append one
names-only line per tool call that ran to flow_trace.jsonl. See mcp-servers/flow_trace.py for
the record format and the names-only security contract.

Observation only. It runs AFTER the tool call, so it can never
block or reorder anything, and it is a separate registration from the
scope-gate PreToolUse hook, which it does not touch. It always exits 0 with
empty stdout/stderr: any failure (bad JSON, unwritable path, missing module)
is swallowed, because a broken trace must never change a tool call's outcome
or show the model a hook error.

A thin entry-point wrapper kept next to scope_gate_hook.py (same precedent);
all logic lives in mcp-servers/flow_trace.py.
"""

import os
import sys


def main() -> None:
    try:
        import json

        sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__)))), "mcp-servers"))
        import flow_trace

        event = json.loads(sys.stdin.buffer.read())
        rec = flow_trace.build_record(event)
        if rec is not None:
            flow_trace.append(rec)
    except BaseException:  # noqa: BLE001, S110 -- fail silent by contract
        pass


if __name__ == "__main__":
    main()
    # os._exit: no atexit/flush path can raise or print after main().
    os._exit(0)
