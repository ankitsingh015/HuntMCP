"""#159 coverage manifest: surface x vuln-class breadth gate.

Bridges the surface-map node inventory (surface_map.py -- "what exists") with
case_store's evidence-backed findings (coverage_signal.evidence_backed_findings
-- "what we tried, with evidence") to answer, per (discovered node x its
required vuln-class): covered / N-A / open. And a gate: a surface is not
"exhausted" while any cell is open.

Design + honest limits:
docs/superpowers/specs/2026-11-19-coverage-manifest-design.md

- Covered-ness is DERIVED from evidence (never a stored/self-written flag), so
  it cannot be gamed by empty finding declarations.
- The required battery is a fixed per-kind FLOOR unioned with classes the
  node's bound precedent surfaces -- the floor guarantees breadth even when
  precedent retrieval is thin; precedent only widens, never narrows.
- Class/endpoint matching is CONSERVATIVE: when unsure a finding maps to a
  battery class, it does NOT count covered -- a false "open" (re-check) is
  safe; a false "covered" would hide a real gap.
- Offline, read-only; no network/scope/budget interaction.
"""

from __future__ import annotations

import os
import re
import sys

try:
    import coverage_signal
    import surface_map
except ImportError:  # pragma: no cover - path shim for direct execution
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import coverage_signal
    import surface_map

# Canonical required-class FLOOR per surface-map node kind. Names are canonical
# battery keys; _class_matches maps free-form finding vuln_class values onto
# them. Reviewable + extendable in this one place.
BATTERY_BY_KIND: dict[str, set[str]] = {
    "endpoint": {"xss", "sqli", "idor", "access-control", "ssrf", "open-redirect", "csrf"},
    "feature": {"access-control", "business-logic", "auth", "idor"},
    "flow": {"access-control", "business-logic", "auth", "idor"},
    "host": {"info-disclosure", "security-misconfig", "subdomain-takeover"},
    "tech": {"known-cve"},
    # #164: the rendered page, each of its real inputs, and each state-changing
    # UI action (from the UI-walk) are first-class surface, not just URLs.
    "page": {"xss", "access-control", "csrf"},
    "input": {"xss", "sqli"},
    "action": {"csrf", "idor", "access-control", "business-logic"},
    # #247: one API/product service (e.g. "Orders API"). Its battery is the
    # authz ledger: every non-owner role x verb, plus revoke-then-retry.
    "service": set(),
}

# #247 role topology. The owner is the baseline every other role is compared
# against, so it has no cells of its own. A role the app genuinely lacks is
# closed with mark_na and a reason -- never silently dropped.
AUTHZ_ROLES: tuple[str, ...] = ("read-only", "zero-permission", "other-tenant")
AUTHZ_VERBS: tuple[str, ...] = ("read", "write", "delete")
REVOKED_CELL = "authz:revoked:read"


def authz_cell(role: str, verb: str) -> str:
    """Canonical authz ledger class key, e.g. authz:read-only:write."""
    return f"authz:{role}:{verb}"


def authz_battery() -> set[str]:
    return {authz_cell(r, v) for r in AUTHZ_ROLES for v in AUTHZ_VERBS} | {REVOKED_CELL}

# Alias groups: canonical key -> the surface forms (normalized) that mean it.
# Used both to match a finding's free-form vuln_class to a battery class and to
# detect classes named in precedent text. Conservative: only explicit members
# match, never a loose substring.
_ALIASES: dict[str, set[str]] = {
    "xss": {"xss", "cross-site-scripting", "reflected-xss", "stored-xss", "dom-xss", "xss-js-confirmation"},
    "sqli": {"sqli", "sql-injection", "sqlinjection"},
    # idor-multistep = idor-mcp's replay_authz_* finding class (authz_diff.emit_finding). It only
    # matches the plain `idor` cell; authz:<role>:<verb> cells are closed by an exact cell link.
    "idor": {"idor", "idor-bola", "bola", "insecure-direct-object-reference", "idor-multistep"},
    "access-control": {"access-control", "broken-access-control", "authz", "authorization", "privilege-escalation", "privesc"},
    "ssrf": {"ssrf", "server-side-request-forgery", "blind-ssrf-oob"},
    "open-redirect": {"open-redirect", "openredirect"},
    "csrf": {"csrf", "cross-site-request-forgery"},
    "auth": {"auth", "authentication", "session", "mfa", "oauth", "saml", "jwt"},
    "business-logic": {"business-logic", "logic-flaw", "race-condition", "race"},
    "info-disclosure": {"info-disclosure", "information-disclosure", "exposed-secrets", "source-leak-github"},
    "security-misconfig": {"security-misconfig", "misconfiguration", "cve-misconfig-nuclei"},
    "subdomain-takeover": {"subdomain-takeover", "subdomain-takeout"},
    "known-cve": {"known-cve", "cve", "cve-misconfig-nuclei"},
    "prototype-pollution": {"prototype-pollution", "prototype-pollution-xss"},
    "ssti": {"ssti", "server-side-template-injection", "template-injection"},
    "xxe": {"xxe", "xml-external-entity"},
    "rce": {"rce", "remote-code-execution", "command-injection"},
}


def _normalize_class(s: str) -> str:
    return s.strip().lower().replace("_", "-").replace(" ", "-")


def _canonical_classes(s: str) -> set[str]:
    """Every canonical battery key a free-form class string maps to. A class
    alias can legitimately belong to more than one group (e.g.
    'cve-misconfig-nuclei' is both security-misconfig AND known-cve), so this
    returns a set, not a first-match."""
    norm = _normalize_class(s)
    return {canon for canon, forms in _ALIASES.items() if norm == canon or norm in forms}


def _class_matches(finding_class: str, battery_class: str) -> bool:
    """Conservative: a finding's free-form vuln_class covers a battery class
    only if they are equal once normalized, or they share a canonical key. No
    loose substring matching."""
    if _normalize_class(finding_class) == _normalize_class(battery_class):
        return True
    return bool(_canonical_classes(finding_class) & _canonical_classes(battery_class))


def _classes_in_text(text: str | None) -> set[str]:
    """Canonical classes explicitly named in precedent text, matched on WORD
    boundaries (dash-delimited after normalizing every non-alphanumeric run to
    '-') so a class token is NEVER matched inside an unrelated word (e.g.
    'resource' must not yield 'rce', 'author' must not yield 'auth'). Used to
    widen a node's required battery from its bound precedent."""
    if not text:
        return set()
    norm = "-" + re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") + "-"
    found: set[str] = set()
    for canon, forms in _ALIASES.items():
        if f"-{canon}-" in norm or any(f"-{form}-" in norm for form in forms):
            found.add(canon)
    return found


def required_classes(node: dict) -> set[str]:
    """The required vuln-class battery for one surface node: the fixed per-kind
    FLOOR, UNIONed with classes the node's bound precedent surfaces. A node with
    no precedent still gets the floor; precedent only widens it."""
    floor = set(BATTERY_BY_KIND.get(node.get("kind", ""), set()))
    # Spec 2: an SSO endpoint / IdP page. For actions the SSO battery REPLACES
    # the generic one (idor/business-logic mean nothing on an authorize URL).
    sso_role = (node.get("meta") or {}).get("sso_role")
    if sso_role:
        if node.get("kind") == "action":
            floor = set()
        floor.add("auth")
        if sso_role in ("authorize", "callback", "logout"):
            floor.add("open-redirect")
        if sso_role in ("authorize", "login", "consent"):
            floor.add("csrf")
    # #164: a destructive control (delete/remove/revoke/cancel...) must have its
    # business logic tested (broken-delete / cancel-without-revoke live there),
    # whatever kind of node recorded it.
    if (node.get("meta") or {}).get("classification") == "destructive":
        floor.add("business-logic")
    if node.get("kind") == "service":
        floor |= authz_battery()
    return floor | _classes_in_text(node.get("precedent"))


def _normalize_endpoint(s: str) -> str:
    """Normalize an endpoint for joining: lowercase scheme+host, strip default
    ports (:80/:443), drop trailing slash, drop query+fragment. Keeps path
    case (paths can be case-sensitive)."""
    from urllib.parse import urlsplit

    s = (s or "").strip()
    parts = urlsplit(s)
    if parts.scheme or parts.netloc:
        scheme = parts.scheme.lower()
        host = parts.hostname or ""
        host = host.lower()
        port = parts.port
        if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
            host = f"{host}:{port}"
        path = parts.path.rstrip("/")
        return f"{scheme}://{host}{path}" if scheme or host else path
    # bare path (no scheme/host)
    return s.split("?", 1)[0].split("#", 1)[0].rstrip("/")


def _node_endpoint(node: dict) -> str:
    """The endpoint a node joins on: meta['endpoint'] if set, else its label,
    normalized. Empty string for nodes that carry no endpoint."""
    meta = node.get("meta") or {}
    return _normalize_endpoint(meta.get("endpoint") or node.get("label") or "")


def _recorded_reason(recorded: dict, cls: str) -> str | None:
    """The non-empty reason recorded for a class matching `cls`, else None."""
    return next(
        (r for k, r in recorded.items() if isinstance(r, str) and r.strip() and _class_matches(k, cls)),
        None,
    )


def compute_manifest(db_path: str | None = None, map_path: str | None = None) -> dict:
    """Join the surface-map node inventory with case_store's evidence-backed
    findings into a per-(node x required-class) coverage manifest + exhaustion
    verdict. Offline, read-only.

    A cell (node, class) is, in this order of precedence:
      - covered iff some evidence-backed finding F is linked to this exact
                cell (node['cell_findings'][class], from
                attach_finding(..., vuln_class=<cell>)), OR F matches the
                class AND is linked to the node -- either F.id is in
                node['findings'] (an explicit attach_finding link, the robust
                join) OR F's normalized endpoint equals the node's (the
                fallback join);
      - na      iff the node records an N/A for a matching class WITH a
                non-empty reason;
      - tested  iff the node records a mark_tested entry (#247) for a
                matching class WITH a non-empty `how` -- tried, nothing
                found; this is NOT "secure";
      - open    otherwise ("not reached").
    exhausted = no open cell across all nodes (vacuously True for an empty map).
    """
    nodes_in = surface_map.load_map(map_path).get("nodes", [])
    ebf = coverage_signal.evidence_backed_findings(db_path)

    out_nodes: list[dict] = []
    counts = {"covered": 0, "na": 0, "tested": 0, "open": 0}
    open_cells: list[dict] = []

    for node in nodes_in:
        nep = _node_endpoint(node)
        fids = set(node.get("findings") or [])
        cell_fids = node.get("cell_findings") or {}
        na = node.get("na") or {}
        tested = node.get("tested") or {}
        cells = []
        for cls in sorted(required_classes(node)):
            linked = set(cell_fids.get(cls) or [])
            covered = any(
                f["id"] in linked
                or (_class_matches(f["vuln_class"], cls)
                    and (f["id"] in fids or (nep and _normalize_endpoint(f["endpoint"]) == nep)))
                for f in ebf
            )
            reason = None if covered else _recorded_reason(na, cls)
            how = None if covered or reason is not None else _recorded_reason(tested, cls)
            if covered:
                state, extra = "covered", {}
            elif reason is not None:
                state, extra = "na", {"reason": reason}
            elif how is not None:
                state, extra = "tested", {"how": how}
            else:
                state, extra = "open", {}
            counts[state] += 1
            cells.append({"vuln_class": cls, "state": state, **extra})
            if state == "open":
                open_cells.append({"node_id": node["id"], "vuln_class": cls})
        out_nodes.append({
            "node_id": node["id"], "kind": node["kind"], "label": node["label"], "cells": cells,
        })

    return {
        "nodes": out_nodes,
        "open_cells": open_cells,
        "counts": counts,
        "exhausted": not open_cells,
    }
