#!/usr/bin/env python3
"""Claude Code UserPromptSubmit hook (#247, the #208 inline-path fix): when an
engagement is active, add a short reminder to the prompt's context -- follow
the hunt-runbook skill, what the ledger holds, missing roles, and whether
skills / RAG / lessons / idor-mcp were used so far.

Reminder only. It never blocks a prompt: it always exits 0, prints nothing
when no engagement is active (or the engagement is marked complete), and any
error is swallowed.

SELF-CONTAINED ON PURPOSE (#163 Q3): every repo file a registered hook
executes must be in scope_gate_hook._PROTECTED_RELATIVE_PATHS, or an agent
editing it could run code inside the hook. This file imports only
engagement_paths and flow_trace (both protected) and reads the engagement's
surface-map.json / engagement.yaml as plain data. It does NOT import
hunt_ledger / coverage_manifest / surface_map / case_store, so those stay
freely editable; the full per-cell view is surface-map-mcp `ledger()`.
"""

import os
import sys

_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_AUTHZ_ROLES = ("read-only", "zero-permission", "other-tenant")  # mirrors coverage_manifest.AUTHZ_ROLES
_RAG_TOOLS = {"query_rag", "plan_feature", "search_disclosed_reports", "bind_precedent"}


def _load_json(path: str) -> dict:
    import json
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _roles(path: str) -> set[str]:
    try:
        import yaml
        with open(path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
    except Exception:  # noqa: BLE001 -- no yaml / bad file: treat as no roles
        return set()
    roles = data.get("roles") if isinstance(data, dict) else None
    return {str(k) for k, v in roles.items() if v} if isinstance(roles, dict) else set()


def build_context() -> str | None:
    sys.path.insert(0, os.path.join(_ROOT, "mcp-servers"))
    import engagement_paths
    import flow_trace

    slug = engagement_paths.get_active_target()
    if not slug or slug == engagement_paths.INVALID_POINTER_SLUG or engagement_paths.is_complete(slug):
        return None
    lines = [(f"[HuntMCP] Active engagement: {slug}. For hunt work, follow the hunt-runbook skill "
              "(do the next step; ask the human only for what only a human can do).")]

    nodes = _load_json(engagement_paths.resolve(
        "surface-map.json", override_env="HUNTMCP_SURFACE_MAP_PATH")).get("nodes") or []
    nodes = [n for n in nodes if isinstance(n, dict)]
    tested = sum(len(n.get("tested") or {}) for n in nodes)
    na = sum(len(n.get("na") or {}) for n in nodes)
    findings = sum(len(n.get("findings") or []) for n in nodes)
    lines.append(f"Ledger: {len(nodes)} surface node(s) mapped; {tested} cell(s) tested, {na} n/a, "
                 f"{findings} finding(s) attached. Open (not reached) cells: call ledger().")

    roles = _roles(engagement_paths.resolve("engagement.yaml", override_env="HUNTMCP_ENGAGEMENT_PATH"))
    missing = [r for r in _AUTHZ_ROLES if r not in roles] + ([] if "owner" in roles else ["owner"])
    lines.append("Role topology: " + ("complete." if not missing else
                 "MISSING " + ", ".join(missing) + " (engagement.yaml roles:) -- authz cells for "
                 "these stay open; can't build it -> ask the human, never 'not a blocker'."))

    recs, found = flow_trace.read()
    if found:
        try:
            hunting = set(os.listdir(os.path.join(_ROOT, ".claude", "skills")))
        except OSError:
            hunting = set()
        skills = sorted({r["name"] for r in recs if r.get("kind") == "skill" and r.get("name") in hunting})
        mcp = [r for r in recs if r.get("kind") == "mcp_tool"]
        rag = sum(r.get("tool") in _RAG_TOOLS for r in mcp)
        lessons = sum(r.get("tool") == "read_lessons" for r in mcp)
        idor = sum(r.get("server") == "idor-mcp" for r in mcp)
        hyp = sum(r.get("tool") == "log_hypothesis" for r in mcp)
        lines.append(f"Used so far: hunting skills {len(skills)}"
                     + (f" ({', '.join(skills[:8])})" if skills else "")
                     + f", RAG lookups {rag}, lessons reads {lessons}, idor-mcp calls {idor}, "
                     f"hypotheses logged {hyp}.")
    lines.append("'Secure' / 'done' / 'skipped anything?' -> answer with "
                 "mcp__surface-map-mcp ledger(), never from memory.")
    return "\n".join(lines)


def main() -> None:
    try:
        import json

        sys.stdin.buffer.read()  # the prompt itself is not needed
        ctx = build_context()
        if ctx:
            sys.stdout.write(json.dumps({"hookSpecificOutput": {
                "hookEventName": "UserPromptSubmit", "additionalContext": ctx}}))
            sys.stdout.flush()
    except BaseException:  # noqa: BLE001 -- reminder only, fail silent by contract
        return


if __name__ == "__main__":
    main()
    os._exit(0)
