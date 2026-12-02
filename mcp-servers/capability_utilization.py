"""P2-NK (part 2/2) -- capability-utilization signal: an offline,
read-only report of how often each known Tier-2 tool was actually invoked,
mined from the already-written audit_log.jsonl.

MASTER-ROADMAP-PROPOSAL.md P2-I3 ("Capability-utilization report", Opp-5):
"Offline mine of audit_log+inventory -> UNDERUSED/MISUSED/OVERUSED/GAP per
capability; eligibility signature per tool."

Honest v1 boundary, not silently overclaimed (same standard as every other
P2 module in this repo): this reports raw call counts per known tool --
which tools were NEVER called this session/engagement is a real, useful
signal on its own -- but does NOT attempt UNDERUSED/MISUSED/OVERUSED
classification. Those need judgment thresholds ("how many calls is too
many?") this repo has no calibrated data for yet; inventing arbitrary
numbers here would be confidence theater, not engineering (the same
reasoning case_store.py's own suggest_next_action()/suggest_root_cause()
docstring already gives for staying heuristic rather than inventing an
unscored formula). A future increment can add that classification once
real usage data across enough engagements exists to calibrate against.

#163 step 0 closes the coverage gap described next: compute_utilization()
also reads flow_trace.jsonl (flow_trace.py, written by the names-only
PostToolUse hook scripts/hooks/flow_trace_hook.py), so pure-Python MCP
tools, skill loads and agent spawns now count as used. Their inventory is
derived from the repo by wiring_graph.py (every registered server's
@app.tool() names, every .claude/skills/*, every .claude/agents/*), not a
hand-kept list. The paragraph below describes the audit-log half only.

Also honest about coverage: audit_log.jsonl only records calls routed
through tool_resolver.run_tool()/job_runtime.start_job() -- the external-
binary Tier-2 tools (subfinder/httpx/katana/nuclei/ffuf/dalfox/sqlmap/nmap/
curl/wget/gitleaks/impacket scripts). Pure-Python MCP tool calls (idor-mcp's
sweep_idor(), hackerone-mcp's scope sync, memory-mcp's save_hunt(), etc.)
never go through either chokepoint and are therefore invisible to this
signal -- a real architectural gap, not something this module can see
around, and out of scope to fix here (mirrors P2-TEL's own "0 hot-path
cost" decision not to add a new instrumentation hook).

The known-tool inventory is sandbox_runner._TOOL_MAP's own keys, not a
separately hand-maintained list -- reusing the SAME already-verified-
against-every-real-call-site allowlist S5 built, rather than a second copy
that could silently drift from it.
"""

from __future__ import annotations

import os
import sys

try:
    import flow_trace
    import sandbox_runner
    import telemetry
    import wiring_graph
except ImportError:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import flow_trace
    import sandbox_runner
    import telemetry
    import wiring_graph


def _flow_utilization(flow_trace_path: str | None) -> dict:
    """Per-kind counts from flow_trace.jsonl against the repo-derived
    inventory. Names seen in the trace but not in the inventory (another
    plugin's skill, a personal MCP server, a built-in agent type) go to
    unregistered_seen, never into the inventory."""
    records, found = flow_trace.read(flow_trace_path)
    try:
        g = wiring_graph.load()
    except Exception as exc:  # noqa: BLE001 -- never lose the audit-log half
        return {"trace_found": found, "error": f"wiring graph unreadable: {type(exc).__name__}: {exc}"}
    inventory = {
        "mcp_tool": {f"mcp__{srv}__{tool}" for srv, tools in g.mcp_tools.items() for tool in tools},
        "skill": set(g.skills),
        "agent_spawn": set(g.agents),
    }
    counts: dict[str, dict[str, int]] = {k: {} for k in ("mcp_tool", "skill", "agent_spawn", "builtin")}
    for rec in records:
        bucket = counts.get(rec["kind"])
        if bucket is not None:
            bucket[rec["name"]] = bucket.get(rec["name"], 0) + 1

    def section(kind: str) -> dict:
        by_name = {name: counts[kind].get(name, 0) for name in inventory[kind]}
        return {"by_name": by_name, "never_used": sorted(n for n, c in by_name.items() if c == 0)}

    return {
        "trace_found": found,
        "mcp_tools": section("mcp_tool"),
        "skills": section("skill"),
        "agents": section("agent_spawn"),
        "builtin": counts["builtin"],
        "unregistered_seen": {
            kind: {n: c for n, c in counts[kind].items() if n not in inventory[kind]}
            for kind in ("mcp_tool", "skill", "agent_spawn")
            if any(n not in inventory[kind] for n in counts[kind])
        },
    }


def compute_utilization(audit_log_path: str | None = None, flow_trace_path: str | None = None) -> dict:
    """Offline, read-only. Reuses telemetry.audit_log_totals() (P2-TEL,
    already read-only) for the raw per-tool call counts rather than
    re-parsing audit.jsonl a second time. Returns {"by_tool": {<tool>: N,
    ...}, "never_used": [...], "unregistered_tools_seen": {<tool>: N, ...}}
    -- by_tool always has one entry per KNOWN tool (0 if never called);
    unregistered_tools_seen holds any audit_log tool name outside the known
    inventory, reported separately rather than silently dropped or silently
    folded into the known set.

    "flow" (#163) is the flow_trace.jsonl half: {trace_found, mcp_tools,
    skills, agents: {by_name, never_used}, builtin: {name: N},
    unregistered_seen: {kind: {name: N}}}."""
    totals = telemetry.audit_log_totals(audit_log_path)
    observed_by_tool = totals["by_tool"]

    known_tools = set(sandbox_runner._TOOL_MAP.keys())
    by_tool = {tool: observed_by_tool.get(tool, 0) for tool in known_tools}
    never_used = sorted(tool for tool, count in by_tool.items() if count == 0)
    unregistered_tools_seen = {
        tool: count for tool, count in observed_by_tool.items() if tool not in known_tools
    }

    return {"by_tool": by_tool, "never_used": never_used, "unregistered_tools_seen": unregistered_tools_seen,
            "flow": _flow_utilization(flow_trace_path)}
