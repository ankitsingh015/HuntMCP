"""Tests for the surface-map-mcp server wrappers and its registration.

Mirrors test_case_mcp_*: load the server via importlib and call tools directly
(this project's @app.tool() returns a callable). Isolation via the
HUNTMCP_SURFACE_MAP_PATH env the store honors.
"""
import importlib.util
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

_spec = importlib.util.spec_from_file_location(
    "surface_map_server", os.path.join(ROOT, "mcp-servers", "surface-map-mcp", "server.py"))
srv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(srv)


def test_mcp_add_then_next_untested(tmp_path, monkeypatch):
    monkeypatch.setenv("HUNTMCP_SURFACE_MAP_PATH", str(tmp_path / "m.json"))
    srv.add_node("feature", "file upload", "upload:image")
    out = srv.next_untested()
    assert "file upload" in out


def _mcp_json_servers():
    return set(json.load(open(os.path.join(ROOT, ".mcp.json")))["mcpServers"].keys())


def _enabled_servers():
    d = json.load(open(os.path.join(ROOT, ".claude", "settings.json")))
    return set(d.get("enabledMcpjsonServers", []))


def test_mcp_registration_present_and_enabled():
    # Claude Code single source of truth (#160/#161): surface-map-mcp is
    # registered in .mcp.json and enabled by default in the committed
    # .claude/settings.json, so it loads in every engagement.
    assert "surface-map-mcp" in _mcp_json_servers()
    assert "surface-map-mcp" in _enabled_servers()


# --- Task 4: bind_precedent ----------------------------------------------

def test_bind_precedent_stores_on_node(tmp_path, monkeypatch):
    monkeypatch.setenv("HUNTMCP_SURFACE_MAP_PATH", str(tmp_path / "m.json"))
    monkeypatch.setattr(srv, "_retrieve", lambda sig: f"PRECEDENT for {sig}: SSRF, IDOR")
    srv.add_node("feature", "webhook url", "ssrf:url-fetch")
    out = srv.bind_precedent(1)
    assert "PRECEDENT" in out
    import json
    node = json.loads(srv.get_node(1))
    assert "SSRF" in (node["precedent"] or "")
    assert node["state"] == "precedent-bound"


def test_bind_precedent_unknown_id(tmp_path, monkeypatch):
    monkeypatch.setenv("HUNTMCP_SURFACE_MAP_PATH", str(tmp_path / "m.json"))
    out = srv.bind_precedent(999)
    assert "No node" in out
    import surface_map
    assert surface_map.load_map(path=str(tmp_path / "m.json")) == {"nodes": []}


def test_retrieve_loads_writeup_server_only_once(monkeypatch):
    # _retrieve must not re-import writeup-mcp (reload the embedding model) on
    # every call -- the expensive load is cached after the first call
    calls = {"n": 0}

    def fake_load():
        calls["n"] += 1
        return lambda sig: f"plan for {sig}"

    monkeypatch.setattr(srv, "_load_plan_feature", fake_load)
    monkeypatch.setattr(srv, "_PLAN_FEATURE", None)
    assert srv._retrieve("ssrf:x") == "plan for ssrf:x"
    srv._retrieve("xss:y")
    assert calls["n"] == 1


# --- mark_na (#159 coverage N/A escape valve) ------------------------------

import surface_map  # noqa: E402


def test_mark_na_stores_reason(tmp_path, monkeypatch):
    p = str(tmp_path / "m.json")
    nid = surface_map.add_node("endpoint", "/x", "ep:x", path=p)
    assert surface_map.mark_na(nid, "sqli", "no backend DB on this route", path=p) is True
    assert surface_map.get_node(nid, path=p)["na"]["sqli"] == "no backend DB on this route"


def test_mark_na_rejects_empty_reason(tmp_path):
    p = str(tmp_path / "m.json")
    nid = surface_map.add_node("endpoint", "/x", "ep:x", path=p)
    import pytest
    with pytest.raises(ValueError):
        surface_map.mark_na(nid, "sqli", "   ", path=p)


def test_mark_na_unknown_node_returns_false(tmp_path):
    p = str(tmp_path / "m.json")
    assert surface_map.mark_na(999, "sqli", "reason", path=p) is False


# --- coverage gate tools (#159) --------------------------------------------

def test_tool_is_exhausted_true_on_empty_map(tmp_path, monkeypatch):
    monkeypatch.setenv("HUNTMCP_SURFACE_MAP_PATH", str(tmp_path / "m.json"))
    assert srv.is_exhausted().startswith("EXHAUSTED")


def test_tool_coverage_status_lists_open_cell_after_add_node(tmp_path, monkeypatch):
    monkeypatch.setenv("HUNTMCP_SURFACE_MAP_PATH", str(tmp_path / "m.json"))
    srv.add_node("endpoint", "/api/x", "ep:x")
    status = srv.coverage_status()
    assert "open" in status.lower()
    assert "sqli" in status  # an endpoint-floor class shows as an open cell


def test_tool_mark_na_then_cell_not_open(tmp_path, monkeypatch):
    monkeypatch.setenv("HUNTMCP_SURFACE_MAP_PATH", str(tmp_path / "m.json"))
    nid = int(srv.add_node("endpoint", "/api/x", "ep:x").split("#")[1].split(":")[0])
    for cls in ("xss", "sqli", "idor", "access-control", "ssrf", "open-redirect", "csrf"):
        srv.mark_na(nid, cls, "test harness: no live backend in this unit test")
    assert srv.is_exhausted().startswith("EXHAUSTED")  # all cells N/A -> exhausted


def test_tool_mark_na_rejects_empty_reason(tmp_path, monkeypatch):
    monkeypatch.setenv("HUNTMCP_SURFACE_MAP_PATH", str(tmp_path / "m.json"))
    nid = int(srv.add_node("endpoint", "/api/x", "ep:x").split("#")[1].split(":")[0])
    assert srv.mark_na(nid, "sqli", "  ").startswith("Error:")


# ---- #247 ledger tools ------------------------------------------------------

def _isolate_ledger(tmp_path, monkeypatch, roles=None, trace=None):
    monkeypatch.setenv("HUNTMCP_SURFACE_MAP_PATH", str(tmp_path / "m.json"))
    monkeypatch.setenv("HUNTMCP_CASE_DB_PATH", str(tmp_path / "case.db"))
    monkeypatch.setenv("HUNTMCP_FLOW_TRACE", str(tmp_path / "flow_trace.jsonl"))
    eng = tmp_path / "engagement.yaml"
    eng.write_text("target: example.test\n" + (roles or ""))
    monkeypatch.setenv("HUNTMCP_ENGAGEMENT_PATH", str(eng))
    if trace is not None:
        (tmp_path / "flow_trace.jsonl").write_text(
            "\n".join(json.dumps(r) for r in trace) + "\n")


def test_mcp_mark_tested_rejects_empty_how(tmp_path, monkeypatch):
    _isolate_ledger(tmp_path, monkeypatch)
    srv.add_node("input", "?q", "input:q")
    assert srv.mark_tested(1, "xss", "  ").startswith("Error")
    assert "tested" in srv.mark_tested(1, "xss", "dalfox, nothing")
    assert srv.mark_tested(42, "xss", "x") == "No node #42."


def test_ledger_shows_cells_roles_and_knowledge_use(tmp_path, monkeypatch):
    trace = [
        {"kind": "skill", "name": "access-control-and-idor"},
        {"kind": "skill", "name": "code-review"},  # not a hunting skill
        {"kind": "mcp_tool", "name": "mcp__writeup-mcp__query_rag", "server": "writeup-mcp", "tool": "query_rag"},
        {"kind": "mcp_tool", "name": "mcp__idor-mcp__sweep_idor", "server": "idor-mcp", "tool": "sweep_idor"},
    ]
    _isolate_ledger(tmp_path, monkeypatch,
                    roles="roles:\n  owner: alice\n  other-tenant: bob\n", trace=trace)
    srv.add_node("service", "Orders API", "svc:orders")
    srv.mark_tested(1, "authz:other-tenant:read", "matrix bob -> PROTECTED 404")
    out = srv.ledger()
    assert "9 open (not reached), 1 tested" in out
    assert "MISSING read-only, zero-permission" in out
    assert "hunting skills 1 (access-control-and-idor)" in out
    assert "RAG lookups 1" in out and "idor-mcp calls 1" in out
    assert "authz:read-only:read" in out and "NOT REACHED" in out
    assert "matrix bob -> PROTECTED 404" in out


def test_ledger_empty_map_never_implies_secure(tmp_path, monkeypatch):
    _isolate_ledger(tmp_path, monkeypatch)
    out = srv.ledger()
    assert "nothing may be called secure" in out
    assert "MISSING read-only, zero-permission, other-tenant, owner" in out


def test_attach_finding_with_cell_shows_finding_in_ledger(tmp_path, monkeypatch):
    # BROKEN-1: attach_finding(node, finding, vuln_class=<cell>) turns that exact cell FINDING
    import case_store
    _isolate_ledger(tmp_path, monkeypatch)
    db = str(tmp_path / "case.db")
    monkeypatch.setenv("HUNTMCP_CASE_DB_PATH", db)
    srv.add_node("service", "Orders API", "svc:orders")
    f = case_store.create_finding("idor", "/api/orders/{id}", db_path=db)
    case_store.add_evidence("response", "bob read alice's order", finding_id=f["id"], db_path=db)
    assert srv.attach_finding(1, f["id"]) == f"Attached finding {f['id']} to node #1."
    assert "0 finding" in srv.ledger()  # plain attach: no authz cell
    out = srv.attach_finding(1, f["id"], vuln_class="authz:other-tenant:read")
    assert "authz:other-tenant:read" in out
    led = srv.ledger()
    assert "1 finding" in led and "9 open" in led
    line = next(ln for ln in led.splitlines() if "authz:other-tenant:read" in ln)
    assert "FINDING" in line


def test_attach_finding_tool_reports_a_bad_cell_as_an_error(tmp_path, monkeypatch):
    _isolate_ledger(tmp_path, monkeypatch)
    srv.add_node("service", "Orders API", "svc:orders")
    out = srv.attach_finding(1, 3, vuln_class="authz:other_tenant:read")
    assert out.startswith("Error:") and "authz:other-tenant:read" in out  # lists the valid cells
    assert srv.attach_finding(9, 3, vuln_class="authz:other-tenant:read") == "No node #9."
