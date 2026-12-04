"""#163 step 3 (a) -- coverage: every capability wiring_graph knows either maps
to a lab target or sits on a documented exception list with a reason.

Capability = an MCP server, a skill or an agent. Tool-level: a lab-manifest
`server.tool` entry needs a direct-call case (tests/lab/lab_calls.py) or an
entry in the manifest's `no_direct_call` with a reason. Pure; no network.
"""
from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import lab_calls  # noqa: E402
import lab_manifest  # noqa: E402


def _universe(graph) -> set[str]:
    return set(graph.registered) | set(graph.skills) | set(graph.agents)


def check_coverage(data: dict, graph) -> list[str]:
    problems: list[str] = []
    idx = lab_manifest.capability_index(data)
    universe = _universe(graph)

    excepted: dict[str, str] = {}
    for i, ex in enumerate(data.get("capability_exceptions") or []):
        reason = str(ex.get("reason") or "").strip()
        if not reason:
            problems.append(f"capability_exceptions[{i}]: missing reason")
        for cap in ex.get("capabilities") or []:
            if cap in excepted:
                problems.append(f"exception {cap!r}: listed twice")
            excepted[cap] = reason
            if cap not in universe:
                problems.append(f"exception {cap!r}: not a capability wiring_graph knows (stale)")
            elif cap in idx:
                problems.append(f"exception {cap!r}: is mapped to a lab target, so the exception is stale")

    for cap in sorted(universe - set(idx) - set(excepted)):
        kind = "MCP server" if cap in graph.registered else "skill" if cap in graph.skills else "agent"
        problems.append(f"{kind} {cap!r}: no lab target and not on capability_exceptions")

    # tool level
    cases = lab_calls.covered_capabilities()
    no_direct = dict(data.get("no_direct_call") or {})
    for cap, why in no_direct.items():
        if not str(why).strip():
            problems.append(f"no_direct_call {cap!r}: missing reason")
        if cap in cases:
            problems.append(f"no_direct_call {cap!r}: has a direct-call case, so the entry is stale")
        if not lab_manifest.capability_exists(cap, graph) or "." not in cap:
            problems.append(f"no_direct_call {cap!r}: not a known server.tool (stale)")
    for t in data.get("targets") or []:
        for cap in t.get("capabilities") or []:
            if "." in cap and cap not in cases and cap not in no_direct:
                problems.append(f"tool {cap!r} (target {t['name']}): no direct-call case and not on no_direct_call")
    for c in lab_calls.CASES:
        if not lab_manifest.capability_exists(c.capability, graph):
            problems.append(f"case {c.id}: capability is unknown to wiring_graph")
        if c.target not in {t["name"] for t in data.get("targets") or []}:
            problems.append(f"case {c.id}: target is not in the lab manifest")
    return sorted(set(problems))
