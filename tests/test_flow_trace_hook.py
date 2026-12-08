"""#163 step 0 -- flow_trace_hook.py: names-only trace of every tool call.

audit.jsonl only sees external-binary calls (tool_resolver.run_tool /
job_runtime.start_job), so pure-Python MCP tools, skill loads and subagent
spawns were invisible to capability_utilization. This hook closes that gap
by appending one JSON line per completed tool call to flow_trace.jsonl.

Security requirements exercised here:
- names only: tool arguments, URLs, targets and tool output never reach the
  file, even when they contain secrets;
- never blocks / never changes the call's outcome: exit 0, empty stdout,
  on every input including garbage and an unwritable trace path;
- registered as a PostToolUse hook, separate from the scope-gate
  PreToolUse entry, which must stay exactly as it was.

The hook is invoked as a real subprocess, exactly as Claude Code runs it.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
HOOK = REPO_ROOT / "scripts" / "hooks" / "flow_trace_hook.py"
SETTINGS = REPO_ROOT / ".claude" / "settings.json"

SECRET = "sk-live-SECRET-TOKEN-1234567890"
TARGET = "https://victim.example.org/admin?id=42"


def _run(payload, trace_path: Path, raw: bytes | None = None, env_extra=None):
    env = dict(os.environ)
    env["HUNTMCP_FLOW_TRACE"] = str(trace_path)
    if env_extra:
        env.update(env_extra)
    data = raw if raw is not None else json.dumps(payload).encode()
    start = time.monotonic()
    proc = subprocess.run(
        [sys.executable, str(HOOK)], input=data, capture_output=True, env=env, timeout=10, check=False,
    )
    return proc, time.monotonic() - start


def _lines(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def _event(tool_name, tool_input=None, **extra):
    ev = {
        "session_id": "0b9c2f4e-1111-2222-3333-444455556666",
        "transcript_path": "/home/someone/.claude/projects/x/t.jsonl",
        "cwd": "/home/someone/HuntMCP",
        "hook_event_name": "PostToolUse",
        "tool_name": tool_name,
        "tool_input": tool_input or {},
        "tool_response": {"output": f"leaked {SECRET} from {TARGET}"},
    }
    ev.update(extra)
    return ev


def test_mcp_tool_call_is_recorded_with_server_and_tool_names_only(tmp_path):
    trace = tmp_path / "flow_trace.jsonl"
    proc, _ = _run(_event("mcp__idor-mcp__sweep_idor",
                          {"url": TARGET, "cookie": SECRET}), trace)
    assert proc.returncode == 0
    assert proc.stdout == b""
    [entry] = _lines(trace)
    assert entry["kind"] == "mcp_tool"
    assert entry["server"] == "idor-mcp"
    assert entry["tool"] == "sweep_idor"
    assert entry["name"] == "mcp__idor-mcp__sweep_idor"
    assert entry["session"] == "0b9c2f4e-1111-2222-3333-444455556666"
    assert entry["ts"].endswith("Z")


def test_skill_agent_and_builtin_kinds(tmp_path):
    trace = tmp_path / "flow_trace.jsonl"
    _run(_event("Skill", {"skill": "xss", "args": TARGET}), trace)
    _run(_event("Agent", {"subagent_type": "recon-agent", "prompt": f"hunt {TARGET} {SECRET}",
                          "description": "recon"}), trace)
    _run(_event("Task", {"subagent_type": "scan-agent", "prompt": "x"}), trace)
    _run(_event("Bash", {"command": f"curl -H 'Authorization: {SECRET}' {TARGET}"}), trace)
    entries = _lines(trace)
    assert [(e["kind"], e["name"]) for e in entries] == [
        ("skill", "xss"),
        ("agent_spawn", "recon-agent"),
        ("agent_spawn", "scan-agent"),
        ("builtin", "Bash"),
    ]


def test_calling_subagent_type_is_recorded_when_harness_provides_it(tmp_path):
    trace = tmp_path / "flow_trace.jsonl"
    _run(_event("mcp__katana-mcp__crawl", {"url": TARGET},
                agent_id="a1b2c3", agent_type="recon-agent"), trace)
    [entry] = _lines(trace)
    assert entry["agent"] == "recon-agent"


def test_no_argument_url_target_or_output_ever_reaches_the_trace(tmp_path):
    trace = tmp_path / "flow_trace.jsonl"
    for ev in (
        _event("mcp__browser-mcp__check_js_execution", {"url": TARGET, "session_file": SECRET}),
        _event("Skill", {"skill": "ssrf", "args": f"{TARGET} {SECRET}"}),
        _event("Agent", {"subagent_type": "exploit-agent", "prompt": f"{TARGET} {SECRET}"}),
        _event("WebFetch", {"url": TARGET, "prompt": SECRET}),
    ):
        _run(ev, trace)
    text = trace.read_text()
    for forbidden in (SECRET, "victim.example.org", "/admin", "id=42", "transcript_path",
                      "/home/someone", "leaked"):
        assert forbidden not in text, f"{forbidden!r} leaked into flow_trace.jsonl"
    allowed = {"ts", "session", "kind", "name", "server", "tool", "agent", "agent_id", "outcome"}
    for entry in _lines(trace):
        assert set(entry) <= allowed, f"unexpected field(s): {set(entry) - allowed}"


def test_model_controlled_names_carrying_data_are_not_written_verbatim(tmp_path):
    """skill/subagent_type are model-chosen strings; a name smuggling a URL or
    a secret must be replaced, not recorded."""
    trace = tmp_path / "flow_trace.jsonl"
    _run(_event("Skill", {"skill": f"{TARGET}"}), trace)
    _run(_event("Agent", {"subagent_type": f"x {SECRET} y"}), trace)
    _run(_event("Skill", {"skill": "a" * 500}), trace)
    _run(_event("Skill", {"skill": "victim.example.org"}), trace)   # bare hostname
    _run(_event("Agent", {"subagent_type": "10.0.0.5"}), trace)     # IP
    _run(_event("Skill", {"skill": "Sk_Live_AbC123XyZ"}), trace)     # mixed-case token
    _run(_event("Agent", {"subagent_type": "recon-agent"}, agent_type="https://victim.example.org"), trace)
    entries = _lines(trace)
    assert [e["name"] for e in entries] == ["<invalid>"] * 6 + ["recon-agent"]
    assert entries[-1]["agent"] == "<invalid>"
    text = trace.read_text()
    assert SECRET not in text
    assert "victim" not in text and "10.0.0.5" not in text and "AbC123" not in text


def test_builtin_capitalized_agent_types_are_kept(tmp_path):
    trace = tmp_path / "flow_trace.jsonl"
    _run(_event("Agent", {"subagent_type": "Explore"}), trace)
    _run(_event("Read", {"file_path": "/x"}, agent_type="Plan"), trace)
    entries = _lines(trace)
    assert entries[0]["name"] == "Explore"
    assert entries[1]["agent"] == "Plan"


def test_plugin_namespaced_skill_name_is_kept(tmp_path):
    trace = tmp_path / "flow_trace.jsonl"
    _run(_event("Skill", {"skill": "superpowers:brainstorming"}), trace)
    assert _lines(trace)[0]["name"] == "superpowers:brainstorming"


def test_outcome_distinguishes_success_and_failure(tmp_path):
    trace = tmp_path / "flow_trace.jsonl"
    _run(_event("mcp__case-mcp__case_summary"), trace)
    _run(_event("mcp__case-mcp__case_summary", hook_event_name="PostToolUseFailure"), trace)
    assert [e["outcome"] for e in _lines(trace)] == ["ok", "failed"]


def test_mcp_server_with_double_underscore_splits_on_last(tmp_path):
    trace = tmp_path / "flow_trace.jsonl"
    _run(_event("mcp__plugin_x__srv__do_thing"), trace)
    [entry] = _lines(trace)
    assert (entry["server"], entry["tool"]) == ("plugin_x__srv", "do_thing")


def test_garbage_input_exits_zero_silently_and_writes_nothing(tmp_path):
    trace = tmp_path / "flow_trace.jsonl"
    for raw in (b"", b"not json", b"[1,2,3]", b'{"tool_name": 7}', b"\xff\xfe\x00"):
        proc, _ = _run(None, trace, raw=raw)
        assert proc.returncode == 0
        assert proc.stdout == b""
        assert proc.stderr == b""
    assert not trace.exists()


def test_unwritable_trace_path_fails_silent_and_fast(tmp_path):
    blocker = tmp_path / "a-file"
    blocker.write_text("x")
    trace = blocker / "sub" / "flow_trace.jsonl"  # parent is a file -> cannot create
    proc, elapsed = _run(_event("mcp__case-mcp__case_summary"), trace)
    assert proc.returncode == 0
    assert proc.stdout == b"" and proc.stderr == b""
    assert elapsed < 5


def test_symlinked_trace_file_is_not_followed(tmp_path):
    victim = tmp_path / "victim.txt"
    victim.write_text("original\n")
    trace = tmp_path / "flow_trace.jsonl"
    trace.symlink_to(victim)
    proc, _ = _run(_event("Bash"), trace)
    assert proc.returncode == 0
    assert victim.read_text() == "original\n"


def test_trace_lands_next_to_active_engagement_audit_log(tmp_path):
    """No override: the file resolves into data/engagements/<slug>/ exactly
    like audit.jsonl (engagement_paths.resolve)."""
    pointer = tmp_path / ".active-engagement"
    pointer.write_text("lab-local")
    root = tmp_path / "engagements"
    (root / "lab-local").mkdir(parents=True)
    env = {"HUNTMCP_ACTIVE_POINTER": str(pointer), "HUNTMCP_ENGAGEMENTS_ROOT": str(root),
           "HUNTMCP_FLOW_TRACE": ""}
    proc, _ = _run(_event("Skill", {"skill": "xss"}), tmp_path / "unused", env_extra=env)
    assert proc.returncode == 0
    [entry] = _lines(root / "lab-local" / "flow_trace.jsonl")
    assert entry["name"] == "xss"


def test_trace_file_is_created_owner_only(tmp_path):
    trace = tmp_path / "flow_trace.jsonl"
    _run(_event("Bash"), trace)
    assert (trace.stat().st_mode & 0o777) == 0o600


def test_registered_as_posttooluse_and_scope_gate_untouched():
    data = json.loads(SETTINGS.read_text())
    hooks = data["hooks"]
    # scope gate: its PreToolUse entry is still first, matcher "*", unchanged.
    assert hooks["PreToolUse"][0] == {
        "matcher": "*",
        "hooks": [{
            "type": "command",
            "command": "python3 ${CLAUDE_PROJECT_DIR:-.}/scripts/hooks/scope_gate_hook.py",
        }],
    }, "the scope-gate PreToolUse registration must stay exactly as it was"
    assert "flow_trace_hook.py" not in json.dumps(hooks["PreToolUse"]), (
        "the trace hook must not run in PreToolUse next to the scope gate"
    )
    for event in ("PostToolUse", "PostToolUseFailure", "SubagentStart", "SubagentStop"):
        trace_entries = [
            (m, h) for m in hooks[event] for h in m.get("hooks", [])
            if "flow_trace_hook.py" in h.get("command", "")
        ]
        assert len(trace_entries) == 1, f"flow_trace_hook.py must be registered once as {event}"
        matcher, hook = trace_entries[0]
        assert matcher.get("matcher") == "*"
        assert hook["type"] == "command"
        assert isinstance(hook.get("timeout"), int) and hook["timeout"] <= 5


# ---------------------------------------------------------------------------
# #163 step 4 T1: per-instance subagent identity (agent_id) and exact
# SubagentStart/SubagentStop spans, so check A3 ("specialists really ran in
# parallel") can tell two instances of the same agent type apart and use real
# start/stop times instead of first/last tool call.
# ---------------------------------------------------------------------------

AGENT_ID = "a7f3c9e1b2d4"


def _subagent_event(hook_event_name, agent_id=AGENT_ID, agent_type="recon-agent", **extra):
    ev = {
        "session_id": "0b9c2f4e-1111-2222-3333-444455556666",
        "transcript_path": "/home/someone/.claude/projects/x/t.jsonl",
        "cwd": "/home/someone/HuntMCP",
        "hook_event_name": hook_event_name,
        "agent_id": agent_id,
        "agent_type": agent_type,
    }
    if hook_event_name == "SubagentStop":
        # Fields the harness sends on SubagentStop: never read into a record.
        ev["agent_transcript_path"] = "/home/someone/.claude/projects/x/agent-1.jsonl"
        ev["stop_hook_active"] = False
        ev["last_assistant_message"] = f"found {SECRET} on {TARGET}"
    ev.update(extra)
    return ev


def test_agent_id_is_recorded_on_tool_call_records_when_present(tmp_path):
    trace = tmp_path / "flow_trace.jsonl"
    _run(_event("mcp__katana-mcp__crawl", {"url": TARGET},
                agent_id=AGENT_ID, agent_type="recon-agent"), trace)
    _run(_event("Bash", {"command": "ls"}), trace)  # main thread: no agent_id
    first, second = _lines(trace)
    assert first["agent_id"] == AGENT_ID
    assert first["agent"] == "recon-agent"
    assert "agent_id" not in second


def test_invalid_agent_id_is_replaced_never_written_raw(tmp_path):
    trace = tmp_path / "flow_trace.jsonl"
    for bad in (TARGET, f"x {SECRET}", "a" * 500, "../../etc/passwd", "", 42, None, ["a"]):
        _run(_event("Bash", agent_id=bad, agent_type="recon-agent"), trace)
        _run(_subagent_event("SubagentStart", agent_id=bad), trace)
    entries = _lines(trace)
    assert len(entries) == 16
    assert {e["agent_id"] for e in entries} == {"<invalid>"}
    text = trace.read_text()
    assert SECRET not in text and "victim" not in text and "passwd" not in text


def test_subagent_start_and_stop_are_recorded_as_their_own_kinds(tmp_path):
    trace = tmp_path / "flow_trace.jsonl"
    _run(_subagent_event("SubagentStart"), trace)
    _run(_subagent_event("SubagentStop"), trace)
    start, stop = _lines(trace)
    for rec, kind in ((start, "subagent_start"), (stop, "subagent_stop")):
        assert rec["kind"] == kind
        assert rec["agent_id"] == AGENT_ID
        assert rec["agent"] == "recon-agent"
        assert rec["name"] == "recon-agent"
        assert rec["session"] == "0b9c2f4e-1111-2222-3333-444455556666"
        assert rec["ts"].endswith("Z")
        # names only: nothing else -- no outcome, no transcript path, no message
        assert set(rec) == {"ts", "session", "kind", "name", "agent", "agent_id"}


def test_subagent_events_never_leak_stop_message_or_paths(tmp_path):
    trace = tmp_path / "flow_trace.jsonl"
    _run(_subagent_event("SubagentStop", agent_type=TARGET), trace)
    _run(_subagent_event("SubagentStart", agent_type="10.0.0.5"), trace)
    text = trace.read_text()
    for forbidden in (SECRET, "victim", "10.0.0.5", "agent-1.jsonl", "/home/someone", "found"):
        assert forbidden not in text
    assert [(e["name"], e["agent"]) for e in _lines(trace)] == [("<invalid>", "<invalid>")] * 2


def test_subagent_event_hook_output_is_empty_and_exit_zero(tmp_path):
    """SubagentStart stdout would be injected as context and a SubagentStop
    exit 2 would block the subagent from stopping: the hook must do neither."""
    trace = tmp_path / "flow_trace.jsonl"
    for name in ("SubagentStart", "SubagentStop"):
        proc, _ = _run(_subagent_event(name), trace)
        assert proc.returncode == 0
        assert proc.stdout == b"" and proc.stderr == b""


def test_subagent_event_without_agent_id_still_recorded_as_invalid(tmp_path):
    trace = tmp_path / "flow_trace.jsonl"
    ev = _subagent_event("SubagentStart")
    del ev["agent_id"]
    _run(ev, trace)
    [rec] = _lines(trace)
    assert rec["kind"] == "subagent_start"
    assert rec["agent_id"] == "<invalid>"


def test_subagent_records_are_readable_by_flow_trace_read(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(REPO_ROOT / "mcp-servers"))
    import flow_trace
    trace = tmp_path / "flow_trace.jsonl"
    _run(_subagent_event("SubagentStart"), trace)
    _run(_subagent_event("SubagentStop"), trace)
    records, found = flow_trace.read(str(trace))
    assert found
    assert [r["kind"] for r in records] == ["subagent_start", "subagent_stop"]


def test_unhashable_hook_event_name_does_not_raise(monkeypatch):
    monkeypatch.syspath_prepend(str(REPO_ROOT / "mcp-servers"))
    import flow_trace
    for bad in (["SubagentStart"], {"a": 1}):
        rec = flow_trace.build_record({"hook_event_name": bad, "tool_name": "Bash"})
        assert rec["kind"] == "builtin" and "outcome" not in rec
        assert flow_trace.build_record({"hook_event_name": bad}) is None
