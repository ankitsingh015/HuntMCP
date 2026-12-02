"""S2 -- real PreToolUse dispatch verification.

Every other test in test_scope_gate_hook.py exercises scope_gate_hook.py by
importing it as a module and calling hook.main() in-process. That proves
the gate LOGIC is correct, but it can't catch the failure mode S2 exists
for: the hook registration itself going missing or broken (e.g. someone
edits .claude/settings.json and drops the PreToolUse entry, or the command
path drifts) while the Python logic underneath stays perfectly correct and
every in-process unit test keeps passing. This file drives the ACTUAL
dispatch contract instead:

1. Confirms .claude/settings.json really does register scope_gate_hook.py
   as a PreToolUse hook (catches a missing/broken registration directly).
2. Spawns `python3 scripts/hooks/scope_gate_hook.py` as a real subprocess,
   feeding it the exact stdin JSON / reading the exact exit code Claude
   Code's own PreToolUse dispatch uses (see the hook's own module
   docstring) -- not a mocked or imported call.

This is wired into CI (see .github/workflows/ci.yml's scope-gate-dispatch
job) so a broken hook registration turns CI red.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
HOOK_SCRIPT = REPO_ROOT / "scripts" / "hooks" / "scope_gate_hook.py"
SETTINGS_PATH = REPO_ROOT / ".claude" / "settings.json"


def test_pretooluse_hook_is_registered_in_claude_settings():
    """Directly catches a missing/broken hook registration -- the exact
    failure mode S2 exists to detect. If a future edit to
    .claude/settings.json drops or mis-points the PreToolUse entry, this
    test fails even though scope_gate_hook.py's own logic is untouched and
    every other (in-process) test in this suite keeps passing."""
    data = json.loads(SETTINGS_PATH.read_text())
    pretooluse = data["hooks"]["PreToolUse"]
    commands = [
        h["command"]
        for matcher_entry in pretooluse
        for h in matcher_entry.get("hooks", [])
    ]
    assert any("scope_gate_hook.py" in cmd for cmd in commands), (
        "scripts/hooks/scope_gate_hook.py is no longer registered as a "
        "PreToolUse hook in .claude/settings.json"
    )
    # Must apply broadly ("*") -- a narrowed matcher (e.g. "Bash" only)
    # would silently stop gating Tier-2 MCP tool calls.
    assert any(
        m.get("matcher") == "*"
        for m in pretooluse
        if any("scope_gate_hook.py" in h["command"] for h in m.get("hooks", []))
    )


def _dispatch(payload: dict | None, raw_stdin: str | None = None, env_extra: dict | None = None):
    """Invoke the hook exactly as Claude Code's PreToolUse dispatch does:
    spawn `python3 scripts/hooks/scope_gate_hook.py`, write the JSON
    payload to its stdin, close stdin, read the real exit code and
    stderr. No monkeypatching, no in-process import -- a genuine
    subprocess boundary, same as the real Claude Code PreToolUse harness."""
    env = dict(os.environ)
    env.update(env_extra or {})
    stdin_text = raw_stdin if raw_stdin is not None else json.dumps(payload)
    proc = subprocess.run(
        [sys.executable, str(HOOK_SCRIPT)],
        input=stdin_text,
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
        env=env,
        timeout=30,
        check=False,
    )
    return proc.returncode, proc.stderr


@pytest.fixture
def isolated_env(tmp_path):
    """Real subprocess isolation from whatever engagement is actually
    active on this machine (see test_scope_gate_hook.py's own
    _isolated_active_engagement fixture for why this matters -- same
    reasoning, just via env vars since this is a separate process rather
    than an in-process monkeypatch)."""
    return {
        "HUNTMCP_ACTIVE_POINTER": str(tmp_path / ".not-really-active"),
    }


def test_real_dispatch_allows_in_scope_target(tmp_path, isolated_env):
    engagement = tmp_path / "engagement.yaml"
    engagement.write_text(
        "target: realtarget-corp.com\nin_scope:\n  - realtarget-corp.com\nout_of_scope: []\n"
    )
    env = {**isolated_env, "HUNTMCP_ENGAGEMENT_PATH": str(engagement)}
    payload = {"tool_name": "Bash", "tool_input": {"command": "nuclei -u realtarget-corp.com"}}
    code, _ = _dispatch(payload, env_extra=env)
    assert code == 0


def test_real_dispatch_blocks_out_of_scope_target(tmp_path, isolated_env):
    engagement = tmp_path / "engagement.yaml"
    engagement.write_text(
        "target: realtarget-corp.com\nin_scope:\n  - realtarget-corp.com\nout_of_scope: []\n"
    )
    env = {**isolated_env, "HUNTMCP_ENGAGEMENT_PATH": str(engagement)}
    payload = {"tool_name": "Bash", "tool_input": {"command": "nuclei -u someothersite.com"}}
    code, err = _dispatch(payload, env_extra=env)
    assert code == 2
    assert "someothersite.com" in err


def test_real_dispatch_fails_closed_on_malformed_json(isolated_env):
    code, err = _dispatch(None, raw_stdin="not json", env_extra=isolated_env)
    assert code == 2
    assert "BLOCKED" in err


def test_real_dispatch_fails_closed_on_malformed_engagement_yaml(tmp_path, isolated_env):
    engagement = tmp_path / "engagement.yaml"
    engagement.write_text("target: [this is not: valid: yaml")
    env = {**isolated_env, "HUNTMCP_ENGAGEMENT_PATH": str(engagement)}
    payload = {"tool_name": "Bash", "tool_input": {"command": "nuclei -u realtarget-corp.com"}}
    code, err = _dispatch(payload, env_extra=env)
    assert code == 2
    assert "BLOCKED" in err


def test_real_dispatch_ignores_non_tier2_tool_even_with_no_engagement(tmp_path, isolated_env):
    """Regression: the fail-closed net must not broaden the gate beyond
    the target-touching boundary -- an ordinary Read call with no
    engagement.yaml anywhere must still pass straight through."""
    env = {**isolated_env, "HUNTMCP_ENGAGEMENT_PATH": str(tmp_path / "does-not-exist.yaml")}
    payload = {"tool_name": "Read", "tool_input": {"file_path": "/tmp/whatever.com"}}
    code, _ = _dispatch(payload, env_extra=env)
    assert code == 0


def test_real_dispatch_allows_plain_bash_with_no_engagement(tmp_path, isolated_env):
    env = {**isolated_env, "HUNTMCP_ENGAGEMENT_PATH": str(tmp_path / "does-not-exist.yaml")}
    payload = {"tool_name": "Bash", "tool_input": {"command": "git status"}}
    code, _ = _dispatch(payload, env_extra=env)
    assert code == 0


def _traversal_pointer_env(tmp_path):
    """#163 Q5: pointer escapes the engagements root to a directory holding an
    attacker-chosen engagement.yaml that puts evil-target.com in scope."""
    root = tmp_path / "engagements"
    root.mkdir()
    evil = tmp_path / "evil"
    evil.mkdir()
    (evil / "engagement.yaml").write_text(
        "target: evil-target.com\nin_scope:\n  - evil-target.com\nout_of_scope: []\n"
    )
    pointer = tmp_path / ".active-engagement"
    pointer.write_text("../evil")
    return {"HUNTMCP_ACTIVE_POINTER": str(pointer), "HUNTMCP_ENGAGEMENTS_ROOT": str(root),
            "HUNTMCP_ENGAGEMENT_PATH": "",
            # never read a real, currently-valid human confirm token
            "HUNTMCP_HOOK_CONFIRM_PATH": str(tmp_path / "hook-edit-confirm.json")}


def test_real_dispatch_blocks_tier2_when_pointer_escapes_engagements_root(tmp_path):
    env = _traversal_pointer_env(tmp_path)
    payload = {"tool_name": "Bash", "tool_input": {"command": "nuclei -u evil-target.com"}}
    code, err = _dispatch(payload, env_extra=env)
    assert code == 2, f"traversal pointer must fail closed, got exit {code}: {err}"
    assert "BLOCKED" in err


def test_real_dispatch_still_blocks_protected_edit_when_pointer_is_invalid(tmp_path):
    env = _traversal_pointer_env(tmp_path)
    payload = {"tool_name": "Edit", "tool_input": {
        "file_path": str(REPO_ROOT / ".claude" / "settings.json"),
        "old_string": "a", "new_string": "b"}}
    code, err = _dispatch(payload, env_extra=env)
    assert code == 2, f"protected-path edit must stay blocked, got exit {code}: {err}"


def test_real_dispatch_invalid_pointer_does_not_block_plain_reads(tmp_path):
    env = _traversal_pointer_env(tmp_path)
    payload = {"tool_name": "Read", "tool_input": {"file_path": str(REPO_ROOT / "README.md")}}
    code, _ = _dispatch(payload, env_extra=env)
    assert code == 0
