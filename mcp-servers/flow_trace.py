"""#163 step 0 -- names-only flow trace of every Claude Code tool call.

audit_log.py only sees calls routed through tool_resolver.run_tool() /
job_runtime.start_job() (external binaries). Pure-Python MCP tools, skill
loads and subagent spawns never reach that chokepoint, so
capability_utilization could not tell whether they were ever used. The
PostToolUse/PostToolUseFailure hook scripts/hooks/flow_trace_hook.py calls
build_record()+append() for every tool call that ran (succeeded or failed;
a failed call still proves the capability was reached) and appends one line
to flow_trace.jsonl. A call the scope gate blocks before it runs is not a
use and is expected not to appear.

Security contract (tests/test_flow_trace_hook.py):
- NAMES ONLY. A record holds ts, session id, kind, name, outcome (ok /
  failed) (+ server/tool for MCP calls, + the calling subagent type and its
  opaque per-instance agent_id when the harness gives them).
  tool_input, tool_response, cwd, transcript_path are never read into it.
- SubagentStart / SubagentStop (#163 step 4 T1) become kind
  "subagent_start" / "subagent_stop" holding only ts, session, name (= the
  agent type), agent, agent_id: exact per-instance spans for the lab run's
  parallelism check. agent_transcript_path, last_assistant_message and
  every other field of those events are never read. They are span markers,
  not capability use: capability_utilization counts only mcp_tool / skill /
  agent_spawn / builtin.
- Every recorded string must match a strict identifier pattern. A
  model-chosen name (skill, subagent_type) must be lowercase kebab with an
  optional "plugin:" prefix and no dots; anything else -- a URL, a hostname,
  free text -- is written as "<invalid>". (Claude Code also only fires
  these events for a skill/agent that exists, so a working call's name is a
  real registered name.)
- Append-only, O_NOFOLLOW, created 0600, one os.write() per line.

Location: next to the active engagement's audit.jsonl
(data/engagements/<slug>/flow_trace.jsonl), else data/flow_trace.jsonl
(gitignored); HUNTMCP_FLOW_TRACE overrides both.
"""

from __future__ import annotations

import json
import os
import re
import sys
import time

try:
    import engagement_paths
except ImportError:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import engagement_paths

FILENAME = "flow_trace.jsonl"
OVERRIDE_ENV = "HUNTMCP_FLOW_TRACE"
_LEGACY_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", FILENAME)

INVALID = "<invalid>"
# Harness-controlled names (built-in tool names, MCP tool names).
_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.:-]{0,127}$")
# Model-chosen names (skill, subagent_type): lowercase kebab, optional
# "plugin:" namespace, NO dots -- so a hostname, IP or URL can never pass.
# Built-in agent types are one capitalized word (Explore, Plan): allowed, but
# letters only, so no digits/dots/token shapes.
_MODEL_NAME_RE = re.compile(
    r"^(?:[a-z0-9]+(?:[-_][a-z0-9]+)*(?::[a-z0-9]+(?:[-_][a-z0-9]+)*)?|[A-Z][a-z]{1,31})$"
)
_MODEL_NAME_MAX = 64
_SESSION_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_MCP_RE = re.compile(r"^mcp__([A-Za-z0-9_.-]{1,128})__([A-Za-z0-9_.-]{1,128})$")
_OUTCOMES = {"PostToolUse": "ok", "PostToolUseFailure": "failed"}
_SUBAGENT_KINDS = {"SubagentStart": "subagent_start", "SubagentStop": "subagent_stop"}

AGENT_TOOLS = {"Agent", "Task"}
SKILL_TOOLS = {"Skill"}


def resolve_path(path: str | None = None) -> str:
    if path is not None:
        return path
    return engagement_paths.resolve(FILENAME, override_env=OVERRIDE_ENV, legacy_default=_LEGACY_PATH)


def _clean(value) -> str:
    if isinstance(value, str) and _NAME_RE.match(value):
        return value
    return INVALID


def _clean_model_name(value) -> str:
    if isinstance(value, str) and len(value) <= _MODEL_NAME_MAX and _MODEL_NAME_RE.match(value):
        return value
    return INVALID


def _clean_id(value) -> str:
    """Opaque harness id (session_id, agent_id): same shape check for both."""
    if isinstance(value, str) and _SESSION_RE.match(value):
        return value
    return INVALID


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _subagent_record(event: dict, kind: str) -> dict:
    agent = _clean_model_name(event.get("agent_type"))
    return {
        "ts": _now(),
        "session": _clean_id(event.get("session_id")),
        "kind": kind,
        "name": agent,
        "agent": agent,
        "agent_id": _clean_id(event.get("agent_id")),
    }


def build_record(event: dict) -> dict | None:
    """Map one PostToolUse(-Failure) / SubagentStart / SubagentStop hook event
    to a names-only record, or None when the event is not usable."""
    if not isinstance(event, dict):
        return None
    hook_event = event.get("hook_event_name")
    if not isinstance(hook_event, str):
        hook_event = ""
    sub_kind = _SUBAGENT_KINDS.get(hook_event)
    if sub_kind:
        return _subagent_record(event, sub_kind)
    tool_name = event.get("tool_name")
    if not isinstance(tool_name, str) or not tool_name:
        return None
    tool_input = event.get("tool_input")
    if not isinstance(tool_input, dict):
        tool_input = {}

    rec: dict = {"ts": _now(), "session": _clean_id(event.get("session_id"))}

    m = _MCP_RE.match(tool_name)
    if m:
        # Server and tool split on the LAST "__": the tool is the final segment.
        server, _, tool = tool_name[len("mcp__"):].rpartition("__")
        rec["kind"] = "mcp_tool"
        rec["name"] = tool_name
        rec["server"], rec["tool"] = server, tool
    elif tool_name in SKILL_TOOLS:
        rec["kind"] = "skill"
        rec["name"] = _clean_model_name(tool_input.get("skill", tool_input.get("command")))
    elif tool_name in AGENT_TOOLS:
        rec["kind"] = "agent_spawn"
        rec["name"] = _clean_model_name(tool_input.get("subagent_type") or "general-purpose")
    else:
        rec["kind"] = "builtin"
        rec["name"] = _clean(tool_name)

    outcome = _OUTCOMES.get(hook_event)
    if outcome:
        rec["outcome"] = outcome
    if "agent_type" in event:
        rec["agent"] = _clean_model_name(event.get("agent_type"))
    if "agent_id" in event:
        rec["agent_id"] = _clean_id(event.get("agent_id"))
    return rec


def append(rec: dict, path: str | None = None) -> None:
    path = resolve_path(path)
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, mode=0o700, exist_ok=True)
    line = (json.dumps(rec, separators=(",", ":")) + "\n").encode()
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.write(fd, line)
    finally:
        os.close(fd)


def read(path: str | None = None) -> tuple[list[dict], bool]:
    """Read-only. Returns (records, file_found). Garbage lines are skipped."""
    path = resolve_path(path)
    if not os.path.isfile(path):
        return [], False
    out = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for raw in f:
            raw = raw.strip()
            if not raw:
                continue
            try:
                rec = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if isinstance(rec, dict) and isinstance(rec.get("kind"), str) and isinstance(rec.get("name"), str):
                out.append(rec)
    return out, True
