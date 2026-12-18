"""#247 hunt ledger: the one printable answer to "what was tested, what was skipped?".

Read-only view over what already exists -- no new store:
- coverage_manifest.compute_manifest(): (surface-map node x required class)
  cells, each covered / na / tested / open;
- engagement.yaml `roles:` (role name -> identity label) vs the required role
  topology (coverage_manifest.AUTHZ_ROLES);
- flow_trace.jsonl (names-only): were hunting skills, the writeup RAG, the
  lessons registry and idor-mcp actually used this engagement;
- case_store hypotheses still open.

"tested" is "tried, nothing found, with this evidence" -- never "secure".
Offline, no network, no scope/budget interaction.
"""

from __future__ import annotations

import json
import os
import sqlite3
import sys

try:
    import coverage_manifest
    import engagement_paths
    import flow_trace
except ImportError:  # pragma: no cover - path shim for direct execution
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import coverage_manifest
    import engagement_paths
    import flow_trace

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SKILLS_DIR = os.path.join(_ROOT, ".claude", "skills")

_RAG_TOOLS = {"query_rag", "plan_feature", "search_disclosed_reports", "bind_precedent"}
_LESSON_TOOLS = {"read_lessons"}
_OPEN_HYPOTHESIS = {"NEW", "TESTING", "SUPPORTED", "INCONCLUSIVE"}


def configured_roles(engagement_path: str | None = None) -> dict:
    """engagement.yaml `roles:` as {role: identity_label}. Missing file, no
    yaml, or a malformed value -> {} (never raises)."""
    path = engagement_path or engagement_paths.resolve(
        "engagement.yaml", override_env="HUNTMCP_ENGAGEMENT_PATH")
    if yaml is None or not os.path.isfile(path):
        return {}
    try:
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
    except (OSError, ValueError, yaml.YAMLError):
        return {}
    roles = data.get("roles") if isinstance(data, dict) else None
    if not isinstance(roles, dict):
        return {}
    return {str(k): str(v) for k, v in roles.items() if v}


def _hunting_skill_names() -> set[str]:
    try:
        return {d for d in os.listdir(_SKILLS_DIR) if os.path.isdir(os.path.join(_SKILLS_DIR, d))}
    except OSError:
        return set()


def knowledge_usage(flow_trace_path: str | None = None) -> dict:
    """Names-only usage counts from this engagement's flow trace."""
    recs, found = flow_trace.read(flow_trace_path)
    hunting = _hunting_skill_names()
    skills: set[str] = set()
    rag = lessons = idor = hypotheses = 0
    for r in recs:
        if r.get("kind") == "skill" and r.get("name") in hunting:
            skills.add(r["name"])
        elif r.get("kind") == "mcp_tool":
            tool, server = r.get("tool", ""), r.get("server", "")
            rag += tool in _RAG_TOOLS
            lessons += tool in _LESSON_TOOLS
            idor += server == "idor-mcp"
            hypotheses += tool == "log_hypothesis"
    return {"trace_found": found, "skills": sorted(skills), "rag": rag,
            "lessons": lessons, "idor": idor, "hypotheses_logged": hypotheses}


def open_hypotheses(db_path: str | None = None) -> int | None:
    """Count of hypotheses not yet REFUTED/CONFIRMED; None when no case.db."""
    try:
        import case_store
        resolved = case_store.resolve_db_path(db_path)
        if not os.path.isfile(resolved):
            return None
        raw = json.loads(case_store.case_export(db_path=resolved))
    except (ImportError, OSError, ValueError, sqlite3.Error):
        return None
    return sum(1 for h in raw.get("hypotheses", []) if h.get("status") in _OPEN_HYPOTHESIS)


def thinking_summary(assumptions_path: str | None = None) -> dict | None:
    """thinking-mcp (C1/C2) assumption ledger counts; None when nothing planned."""
    try:
        import assumption_loop
        st = assumption_loop.status(path=assumptions_path)
    except (ImportError, OSError, ValueError):
        return None
    return st if st["total"] else None


def build(map_path: str | None = None, db_path: str | None = None,
          engagement_path: str | None = None, flow_trace_path: str | None = None) -> dict:
    roles = configured_roles(engagement_path)
    return {
        "manifest": coverage_manifest.compute_manifest(db_path=db_path, map_path=map_path),
        "roles_present": sorted(r for r in roles if r != "owner"),
        "owner_set": "owner" in roles,
        "roles_missing": [r for r in coverage_manifest.AUTHZ_ROLES if r not in roles],
        "knowledge": knowledge_usage(flow_trace_path),
        "open_hypotheses": open_hypotheses(db_path),
        "thinking": thinking_summary(),
    }


def summary_lines(led: dict) -> list[str]:
    """The short header (also used by the UserPromptSubmit reminder hook)."""
    c = led["manifest"]["counts"]
    k = led["knowledge"]
    lines = [(f"Ledger cells: {c['open']} open (not reached), {c['tested']} tested (nothing found), "
              f"{c['covered']} finding, {c['na']} n/a.")]
    missing = list(led["roles_missing"]) + ([] if led["owner_set"] else ["owner"])
    lines.append("Role topology: " + ("complete." if not missing else
                 "MISSING " + ", ".join(missing) + " (engagement.yaml roles:) -- authz cells for "
                 "these stay open; can't build it -> ask the human, never 'not a blocker'."))
    if k["trace_found"]:
        lines.append(
            f"Used so far: hunting skills {len(k['skills'])}"
            + (f" ({', '.join(k['skills'][:8])})" if k["skills"] else "")
            + f", RAG lookups {k['rag']}, lessons reads {k['lessons']}, idor-mcp calls {k['idor']}, "
            f"hypotheses logged {k['hypotheses_logged']}.")
    if led["open_hypotheses"]:
        lines.append(f"Open hypotheses: {led['open_hypotheses']}.")
    t = led.get("thinking")
    if t:
        c = t["counts"]
        lines.append(f"Thinking core (thinking-mcp): {t['total']} assumptions, {len(t['open'])} open, "
                     f"{c['falsified']} falsified, {c['held']} held, {c['na']} n/a"
                     + (" -- DONE." if t["done"] else " -- not done until every one is run or n/a."))
    else:
        lines.append("Thinking core (thinking-mcp): not started -- UI-walk each role, then seed_provenance().")
    return lines


def format_ledger(led: dict, max_nodes: int = 200) -> str:
    """Full table: every node with each cell's state. Open cells first per node."""
    m = led["manifest"]
    out = summary_lines(led)
    if not m["nodes"]:
        out.append("No surface-map nodes yet: nothing is tested, so nothing may be called secure.")
        return "\n".join(out)
    order = {"open": 0, "tested": 1, "covered": 2, "na": 3}
    for node in m["nodes"][:max_nodes]:
        out.append(f"#{node['node_id']} [{node['kind']}] {node['label']}")
        for cell in sorted(node["cells"], key=lambda c: (order[c["state"]], c["vuln_class"])):
            label = {"open": "NOT REACHED", "tested": "tested", "covered": "FINDING",
                     "na": "n/a"}[cell["state"]]
            note = cell.get("how") or cell.get("reason") or ""
            out.append(f"    {cell['vuln_class']:<32} {label}" + (f" -- {note[:120]}" if note else ""))
    if len(m["nodes"]) > max_nodes:
        out.append(f"... {len(m['nodes']) - max_nodes} more node(s) not shown.")
    out.append("Rule: 'secure' / 'done' / 'nothing skipped' only for cells marked tested or n/a above.")
    return "\n".join(out)
