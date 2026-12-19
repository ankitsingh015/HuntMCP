"""Isolated per-engagement surface map for the knowledge-map layer.

A living model of the target grown during an engagement: domains -> subdomains
-> features -> flows -> tech, each node carrying its test state, bound precedent
and findings. Stored as one JSON file per engagement, resolved through
engagement_paths (data/engagements/<slug>/surface-map.json) -- so switching or
pausing targets never mixes maps, and case-mcp's own store is never touched.

Design guarantees (see docs/superpowers/specs/2026-11-17-knowledge-map-layer-design.md):
- Absent/corrupt file -> empty map (never raises on read), so "empty == behaves
  like today" holds and a half-built layer cannot brick a run.
- Atomic writes (temp file + os.replace).
- No network, no scope/budget interaction -- pure local state.

Node shape:
  {id, kind, label, signature, parent_id, state, precedent, findings, meta, na, tested,
   cell_findings}
state in {discovered, precedent-bound, testing, tested}. na / tested map a
vuln_class (coverage cell) to its recorded reason (#159 / #247). cell_findings
(optional, absent on older maps) maps one exact cell key to the finding ids
linked to it (BROKEN-1: authz:<role>:<verb> cells).
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import tempfile

import engagement_paths

_OVERRIDE_ENV = "HUNTMCP_SURFACE_MAP_PATH"
_STATES = ("discovered", "precedent-bound", "testing", "tested")


def _resolve(path: str | None) -> str:
    if path is not None:
        return path
    return engagement_paths.resolve("surface-map.json", override_env=_OVERRIDE_ENV)


@contextlib.contextmanager
def _lock(path: str | None):
    """Serialize a read-modify-write across concurrent agent processes. Multiple
    sub-agents write the same per-engagement map; without this an interleaved
    load->save loses the other's node/state change (last write wins)."""
    p = _resolve(path)
    os.makedirs(os.path.dirname(os.path.abspath(p)), exist_ok=True)
    fh = open(os.path.abspath(p) + ".lock", "w")
    try:
        fcntl.flock(fh, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fh, fcntl.LOCK_UN)
        fh.close()


def load_map(path: str | None = None) -> dict:
    """Return the map ({"nodes": [...]}). Missing or corrupt file -> empty map;
    never raises, so a bad file never aborts an agent."""
    p = _resolve(path)
    try:
        with open(p) as fh:
            data = json.load(fh)
        if isinstance(data, dict) and isinstance(data.get("nodes"), list):
            return data
        return {"nodes": []}
    except (OSError, ValueError):
        return {"nodes": []}


def _save_map(data: dict, path: str | None = None) -> None:
    p = _resolve(path)
    os.makedirs(os.path.dirname(os.path.abspath(p)), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(p)), suffix=".tmp")
    try:
        with os.fdopen(fd, "w") as fh:
            json.dump(data, fh, indent=2)
        os.replace(tmp, p)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise


def add_node(kind: str, label: str, signature: str, parent_id: int | None = None,
             meta: dict | None = None, path: str | None = None) -> int:
    """Add a node, or return the existing id if (kind, signature, parent_id)
    already exists (dedup, so recon re-runs don't bloat the map)."""
    with _lock(path):
        data = load_map(path)
        key = (kind, signature, parent_id)
        for n in data["nodes"]:
            if (n["kind"], n["signature"], n.get("parent_id")) == key:
                return n["id"]
        nid = 1 + max((n["id"] for n in data["nodes"]), default=0)
        data["nodes"].append({
            "id": nid, "kind": kind, "label": label, "signature": signature,
            "parent_id": parent_id, "state": "discovered",
            "precedent": None, "findings": [], "meta": meta or {}, "na": {}, "tested": {},
        })
        _save_map(data, path)
        return nid


def get_node(node_id: int, path: str | None = None) -> dict | None:
    for n in load_map(path)["nodes"]:
        if n["id"] == node_id:
            return n
    return None


def _update(node_id: int, path: str | None, mutate) -> bool:
    with _lock(path):
        data = load_map(path)
        for n in data["nodes"]:
            if n["id"] == node_id:
                mutate(n)
                _save_map(data, path)
                return True
        return False


def set_state(node_id: int, state: str, path: str | None = None) -> bool:
    if state not in _STATES:
        raise ValueError(f"invalid state {state!r}; expected one of {_STATES}")
    return _update(node_id, path, lambda n: n.__setitem__("state", state))


def set_precedent(node_id: int, precedent, path: str | None = None) -> bool:
    def _m(n):
        n["precedent"] = precedent
        if n["state"] == "discovered":
            n["state"] = "precedent-bound"
    return _update(node_id, path, _m)


def attach_finding(node_id: int, finding_id: int, vuln_class: str = "", path: str | None = None) -> bool:
    """Link a case-mcp finding to a node. With `vuln_class` (a ledger cell key such
    as authz:other-tenant:read) the finding is also linked to that ONE cell, so it
    covers exactly that cell and no sibling role/verb cell (BROKEN-1). Only an
    authz:* cell the node really has is accepted (normalized to lower case); any
    other value raises ValueError, so a typo or a wrong class can never be stored
    as a dead link or close a cell it does not match. Returns False for an
    unknown node."""
    cell = (vuln_class or "").strip().lower()

    def _m(n):
        if cell:
            import coverage_manifest  # local: coverage_manifest imports this module
            valid = sorted(c for c in coverage_manifest.required_classes(n) if c.startswith("authz:"))
            if cell not in valid:
                raise ValueError(f"{vuln_class.strip()!r} is not an authz cell of node #{n['id']}; "
                                 f"valid cells: {', '.join(valid) or 'none (not a service node)'}. "
                                 "Other classes need no vuln_class: a plain attach is matched by class.")
        if finding_id not in n["findings"]:
            n["findings"].append(finding_id)
        if cell:
            ids = n.setdefault("cell_findings", {}).setdefault(cell, [])
            if finding_id not in ids:
                ids.append(finding_id)
    return _update(node_id, path, _m)


def mark_na(node_id: int, vuln_class: str, reason: str, path: str | None = None) -> bool:
    """Exempt one (node, vuln_class) coverage cell with a recorded reason (the
    #159 escape valve). The reason is mandatory and auditable: an empty/
    whitespace reason raises ValueError so the gate can't be closed with a bare
    rubber-stamp. Returns False for an unknown node."""
    if not reason or not reason.strip():
        raise ValueError("mark_na requires a non-empty reason")

    def _m(n):
        n.setdefault("na", {})[vuln_class] = reason.strip()
    return _update(node_id, path, _m)


def mark_tested(node_id: int, vuln_class: str, how: str, path: str | None = None) -> bool:
    """Record that one (node, vuln_class) coverage cell WAS tested and nothing
    was found (#247 ledger). `how` is mandatory: what was run and what came
    back (e.g. "replay_authz_matrix: read-only -> PROTECTED 403"). An empty
    `how` raises ValueError, same rule as mark_na. 'tested' means "tried with
    this evidence", never "secure". Returns False for an unknown node."""
    if not vuln_class or not vuln_class.strip():
        raise ValueError("mark_tested requires a vuln_class")
    if not how or not how.strip():
        raise ValueError("mark_tested requires a non-empty how (what was run, what came back)")

    def _m(n):
        n.setdefault("tested", {})[vuln_class.strip()] = how.strip()[:500]
    return _update(node_id, path, _m)


def clear_tested(node_id: int, vuln_class: str, path: str | None = None) -> bool:
    """Re-open one ledger cell (#247): drop its mark_tested entry, e.g. when a
    later run of the same test came back LEAKED. Returns False for an unknown
    node; a cell that was not marked is left as it is."""
    def _m(n):
        n.setdefault("tested", {}).pop(vuln_class.strip(), None)
    return _update(node_id, path, _m)


def iter_untested(kind: str | None = None, path: str | None = None) -> list[dict]:
    """Nodes not yet in state 'tested', optionally filtered by kind."""
    out = []
    for n in load_map(path)["nodes"]:
        if n["state"] == "tested":
            continue
        if kind and n["kind"] != kind:
            continue
        out.append(n)
    return out
