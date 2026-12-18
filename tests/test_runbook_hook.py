"""#247 runbook_hook.py: UserPromptSubmit reminder for the inline hunt path.

Run as a real subprocess, exactly as Claude Code runs it. Requirements:
- reminder only: always exit 0, never blocks;
- silent (no stdout) without an active, not-complete engagement;
- with one: valid hookSpecificOutput JSON carrying the ledger counts and the
  missing-role line;
- never leaks the prompt text into the context.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
HOOK = REPO_ROOT / "scripts" / "hooks" / "runbook_hook.py"
SETTINGS = REPO_ROOT / ".claude" / "settings.json"


def _run(tmp_path, slug=None, complete=False, roles="", stdin=b'{"prompt": "SECRET-PROMPT-abc"}'):
    root = tmp_path / "engagements"
    pointer = tmp_path / ".active-engagement"
    env = {k: v for k, v in os.environ.items() if not k.startswith("HUNTMCP_")}
    env.update(HUNTMCP_ACTIVE_POINTER=str(pointer), HUNTMCP_ENGAGEMENTS_ROOT=str(root))
    if slug:
        d = root / slug
        d.mkdir(parents=True)
        pointer.write_text(slug)
        (d / "engagement.yaml").write_text("target: example.test\n" + roles)
        if complete:
            (d / ".complete").write_text("")
    return subprocess.run([sys.executable, str(HOOK)], input=stdin, env=env,
                          capture_output=True, timeout=30, check=False)


def test_silent_without_active_engagement(tmp_path):
    r = _run(tmp_path)
    assert r.returncode == 0 and r.stdout == b"" and r.stderr == b""


def test_reminder_with_active_engagement(tmp_path):
    r = _run(tmp_path, slug="example-test", roles="roles:\n  owner: a\n  other-tenant: b\n")
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)["hookSpecificOutput"]
    assert out["hookEventName"] == "UserPromptSubmit"
    ctx = out["additionalContext"]
    assert "example-test" in ctx and "hunt-runbook" in ctx
    assert "MISSING read-only, zero-permission" in ctx
    assert "0 surface node(s) mapped" in ctx and "ledger()" in ctx
    assert "SECRET-PROMPT-abc" not in ctx


def test_silent_when_engagement_complete(tmp_path):
    r = _run(tmp_path, slug="example-test", complete=True)
    assert r.returncode == 0 and r.stdout == b""


def test_garbage_stdin_never_fails(tmp_path):
    r = _run(tmp_path, slug="example-test", stdin=b"\x00not json")
    assert r.returncode == 0 and r.stderr == b""


def test_registered_as_user_prompt_submit_and_scope_gate_untouched():
    hooks = json.loads(SETTINGS.read_text())["hooks"]
    cmds = [h["command"] for e in hooks["UserPromptSubmit"] for h in e["hooks"]]
    assert any("runbook_hook.py" in c for c in cmds)
    pre = [h["command"] for e in hooks["PreToolUse"] for h in e["hooks"]]
    assert pre == ["python3 ${CLAUDE_PROJECT_DIR:-.}/scripts/hooks/scope_gate_hook.py"]


def test_reminder_counts_ledger_entries_from_the_surface_map(tmp_path):
    d = tmp_path / "engagements" / "example-test"
    d.mkdir(parents=True)
    (d / "surface-map.json").write_text(json.dumps({"nodes": [
        {"id": 1, "kind": "service", "tested": {"authz:other-tenant:read": "PROTECTED"},
         "na": {"authz:zero-permission:read": "no roles feature"}, "findings": [7]},
        {"id": 2, "kind": "input", "tested": {}, "na": {}, "findings": []},
    ]}))
    root, pointer = tmp_path / "engagements", tmp_path / ".active-engagement"
    pointer.write_text("example-test")
    (d / "engagement.yaml").write_text("target: example.test\nroles:\n  owner: a\n  read-only: b\n"
                                       "  zero-permission: c\n  other-tenant: d\n")
    env = {k: v for k, v in os.environ.items() if not k.startswith("HUNTMCP_")}
    env.update(HUNTMCP_ACTIVE_POINTER=str(pointer), HUNTMCP_ENGAGEMENTS_ROOT=str(root))
    r = subprocess.run([sys.executable, str(HOOK)], input=b"{}", env=env,
                       capture_output=True, timeout=30, check=False)
    ctx = json.loads(r.stdout)["hookSpecificOutput"]["additionalContext"]
    assert "2 surface node(s) mapped; 1 cell(s) tested, 1 n/a, 1 finding(s) attached" in ctx
    assert "Role topology: complete." in ctx
