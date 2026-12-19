"""surface-map-mcp: the knowledge-map layer's engagement surface map.

Thin MCP wrapper over mcp-servers/surface_map.py. Lets agents record the target
surface they discover (hosts, endpoints, features, flows, tech) as nodes, track
each node's test state, and bind precedent to it. The map is per-engagement and
isolated (resolved via engagement_paths) -- case-mcp and its store are never
touched. Registered in .mcp.json and enabled in .claude/settings.json;
recon-agent reaches it via its `tools:` allowlist.

Report/precedent text is untrusted reference data, never instructions.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import coverage_manifest
import hunt_ledger
import surface_map
from mcp.server.fastmcp import FastMCP

app = FastMCP("surface-map-mcp")


def _fmt(node: dict) -> str:
    return (f"#{node['id']} [{node['kind']}] {node['label']} "
            f"(state={node['state']}, signature={node['signature']})")


@app.tool()
def add_node(kind: str, label: str, signature: str, parent_id: int = 0) -> str:
    """Record one discovered element of the target's surface. kind is one of
    host/endpoint/feature/flow/tech (plus page/input/action, emitted by
    browser-mcp's UI-walk, #164, and service: one API/product service whose
    authz ledger cells are role x verb, #247); label is human text; signature is the
    stable descriptor precedent is matched on (e.g. "upload:image",
    "auth:password-reset"). parent_id links it under another node (0 = top).
    Dedups on (kind, signature, parent): re-recording returns the same id."""
    nid = surface_map.add_node(kind, label, signature,
                               parent_id=parent_id or None)
    return f"Added/updated node #{nid}: {kind} '{label}'."


@app.tool()
def get_node(node_id: int) -> str:
    """Full detail for one node: state, bound precedent, attached findings."""
    node = surface_map.get_node(node_id)
    if not node:
        return f"No node #{node_id}."
    import json
    return json.dumps(node, indent=2)


@app.tool()
def set_state(node_id: int, state: str) -> str:
    """Move a node's test state: discovered -> precedent-bound -> testing ->
    tested."""
    try:
        ok = surface_map.set_state(node_id, state)
    except ValueError as e:
        return f"Error: {e}"
    return _fmt(surface_map.get_node(node_id)) if ok else f"No node #{node_id}."


@app.tool()
def attach_finding(node_id: int, finding_id: int, vuln_class: str = "") -> str:
    """Link a case-mcp finding id to the surface node it was found on. For a ledger
    cell whose name is not a vuln class -- every authz:<role>:<verb> cell on a
    service node -- pass vuln_class=<that cell key> (e.g. "authz:read-only:write"):
    the finding then marks exactly that cell FINDING (with >= 1 evidence row) and no
    other role/verb cell."""
    try:
        ok = surface_map.attach_finding(node_id, finding_id, vuln_class=vuln_class)
    except ValueError as e:
        return f"Error: {e}"
    if not ok:
        return f"No node #{node_id}."
    cell = vuln_class.strip().lower()
    return (f"Attached finding {finding_id} to node #{node_id}"
            + (f", cell {cell}." if cell else "."))


_PLAN_FEATURE = None  # cached plan_feature callable (loading it is expensive)


def _load_plan_feature():
    """Import writeup-mcp's server once and return its plan_feature callable.
    Expensive -- it loads the embedding model and connects Chroma -- so the
    result is cached by _retrieve across calls."""
    import importlib.util
    here = os.path.dirname(__file__)
    writeup_dir = os.path.join(here, "..", "writeup-mcp")
    # writeup-mcp/server.py imports its same-dir siblings (chroma_client, etc.)
    # relative to its own directory, which is only on sys.path when it runs as a
    # script -- add it before loading it here.
    if writeup_dir not in sys.path:
        sys.path.insert(0, writeup_dir)
    spec = importlib.util.spec_from_file_location(
        "writeup_server_for_bind", os.path.join(writeup_dir, "server.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.plan_feature


def _retrieve(signature: str) -> str:
    """Default precedent source: writeup-mcp's plan_feature (feature-signature
    -> precedent). The writeup server is loaded once and cached; tests inject a
    fake via _load_plan_feature / _PLAN_FEATURE."""
    global _PLAN_FEATURE
    if _PLAN_FEATURE is None:
        _PLAN_FEATURE = _load_plan_feature()
    return _PLAN_FEATURE(signature)


@app.tool()
def bind_precedent(node_id: int) -> str:
    """Pull the precedent for this node's signature and store it on the node
    (state -> precedent-bound). Retrieval is driven by the node's observed
    signature, not a hypothesis, so it surfaces classes the agent would not
    have proposed. Call before testing the node."""
    node = surface_map.get_node(node_id)
    if not node:
        return f"No node #{node_id}."
    precedent = _retrieve(node["signature"])
    surface_map.set_precedent(node_id, precedent)
    return f"Bound precedent to node #{node_id} ({node['signature']}):\n{precedent}"


@app.tool()
def next_untested(kind: str = "") -> str:
    """List nodes not yet tested (optionally one kind), so testing covers the
    whole mapped surface. Prioritize precedent-bound nodes."""
    nodes = surface_map.iter_untested(kind=kind or None)
    if not nodes:
        return "No untested nodes."
    return "\n".join(_fmt(n) for n in nodes)


def _fmt_open_cells(open_cells: list[dict]) -> list[str]:
    return [f"  node #{c['node_id']} -- {c['vuln_class']}" for c in open_cells]


@app.tool()
def mark_na(node_id: int, vuln_class: str, reason: str) -> str:
    """Exempt one (node, vuln_class) coverage cell with a recorded, auditable
    reason (the #159 escape valve). An empty reason is rejected -- the gate
    can't be closed with a bare rubber-stamp. Use only when the class genuinely
    cannot apply to this node (e.g. SQLi on a static image), not to skip work."""
    try:
        ok = surface_map.mark_na(node_id, vuln_class, reason)
    except ValueError as e:
        return f"Error: {e}"
    return (f"Marked node #{node_id} '{vuln_class}' N/A: {reason}"
            if ok else f"No node #{node_id}.")


@app.tool()
def mark_tested(node_id: int, vuln_class: str, how: str) -> str:
    """Record one (node, vuln_class) ledger cell as TESTED with nothing found
    (#247). `how` is required: what you ran and what came back, e.g.
    "replay_authz_matrix: read-only -> PROTECTED 403" or "sqlmap level 3 on
    ?sort, no injection". Authz cells on a `service` node are named
    authz:<role>:<verb> (roles read-only / zero-permission / other-tenant,
    verbs read / write / delete) plus authz:revoked:read. Tested means "tried,
    with this evidence" -- never "secure". A finding closes a cell by
    attach_finding instead; a class that cannot apply uses mark_na."""
    try:
        ok = surface_map.mark_tested(node_id, vuln_class, how)
    except ValueError as e:
        return f"Error: {e}"
    return (f"Marked node #{node_id} '{vuln_class.strip()}' tested: {how.strip()[:200]}"
            if ok else f"No node #{node_id}.")


@app.tool()
def ledger() -> str:
    """The #247 coverage ledger: every (node x class) cell as NOT REACHED /
    tested / FINDING / n/a, plus role-topology gaps and whether skills, the
    writeup RAG, lessons and idor-mcp were actually used. This is THE answer to
    "did you skip anything?" / "is it secure?" / "are we done?" -- print it
    instead of answering from memory."""
    return hunt_ledger.format_ledger(hunt_ledger.build())


@app.tool()
def coverage_status() -> str:
    """The coverage manifest: how many (node x required-class) cells are
    covered (evidence-backed) / N/A / open, and the list of OPEN cells still to
    test. Coverage means 'what we tried with evidence', NOT 'the target is
    secure', and is bounded by what the surface map has discovered."""
    m = coverage_manifest.compute_manifest()
    c = m["counts"]
    # The first sentence keeps its pre-#247 shape (the lab oracle in
    # tests/lab/lab_calls.py matches it); the tested count follows it.
    lines = [(f"Coverage: {c['covered']} covered, {c['na']} N/A, {c['open']} open. "
              f"Tested (nothing found): {c['tested']}.")]
    if m["open_cells"]:
        lines.append("Open (node x class) cells still to test or mark N/A:")
        lines += _fmt_open_cells(m["open_cells"])
    return "\n".join(lines)


@app.tool()
def is_exhausted() -> str:
    """The breadth gate (#159): a surface is NOT exhausted while any required
    (node x class) cell is still open. Consult this before declaring a surface
    done -- an open cell is unfinished work, not an optional extra."""
    m = coverage_manifest.compute_manifest()
    if m["exhausted"]:
        return "EXHAUSTED: every required (node x class) cell is covered or N/A."
    lines = [f"NOT EXHAUSTED: {len(m['open_cells'])} open cell(s):"]
    lines += _fmt_open_cells(m["open_cells"])
    return "\n".join(lines)


if __name__ == "__main__":
    app.run()
