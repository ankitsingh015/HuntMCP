import os

import case_store
import coverage_manifest
import surface_map


def _node(kind, label="x", signature="sig", precedent=None, findings=None, na=None, nid=1, meta=None):
    return {
        "id": nid, "kind": kind, "label": label, "signature": signature,
        "parent_id": None, "state": "discovered", "precedent": precedent,
        "findings": findings or [], "meta": meta or {}, "na": na or {},
    }


# ---- required_classes: floor by kind, UNION precedent ---------------------

def test_required_classes_floor_by_kind():
    got = coverage_manifest.required_classes(_node("endpoint"))
    assert got == coverage_manifest.BATTERY_BY_KIND["endpoint"]
    assert "xss" in got and "sqli" in got and "access-control" in got


def test_required_classes_unknown_kind_is_empty():
    assert coverage_manifest.required_classes(_node("whatever-kind")) == set()


def test_required_classes_unions_precedent():
    # precedent text that surfaces a class NOT in the endpoint floor widens it.
    node = _node("endpoint", precedent="Prior report: a prototype pollution gadget chain...")
    got = coverage_manifest.required_classes(node)
    assert coverage_manifest.BATTERY_BY_KIND["endpoint"] <= got   # floor preserved
    assert "prototype-pollution" in got                            # precedent widened


# ---- endpoint normalization ----------------------------------------------

def test_normalize_endpoint_equates_trivially_different_forms():
    n = coverage_manifest._normalize_endpoint
    assert n("https://API.Example.com:443/users/5/") == n("https://api.example.com/users/5")
    assert n("http://a.com:80/x?q=1#f") == n("http://a.com/x")


# ---- conservative class matcher ------------------------------------------

def test_class_matches_aliases():
    m = coverage_manifest._class_matches
    assert m("xss-js-confirmation", "xss") is True
    assert m("sql-injection", "sqli") is True
    assert m("idor-bola", "idor") is True
    assert m("Cross-Site Scripting", "xss") is True


def test_class_matches_does_not_over_match():
    m = coverage_manifest._class_matches
    assert m("csrf", "sqli") is False
    assert m("open-redirect", "ssrf") is False   # different class, no loose substring match


# ---- compute_manifest: the join + exhaustion verdict ----------------------

def _mp(tmp_path):
    return str(tmp_path / "surface-map.json")


def _db(tmp_path):
    return str(tmp_path / "case.db")


def test_exhausted_true_when_empty_map(tmp_path):
    out = coverage_manifest.compute_manifest(db_path=_db(tmp_path), map_path=_mp(tmp_path))
    assert out["exhausted"] is True
    assert out["open_cells"] == []
    assert out["counts"] == {"covered": 0, "na": 0, "tested": 0, "open": 0}


def test_cell_covered_via_attached_finding(tmp_path):
    mp, db = _mp(tmp_path), _db(tmp_path)
    nid = surface_map.add_node("endpoint", "/api/users/5", "idor:user", path=mp)
    f = case_store.create_finding("idor-bola", "/api/users/5", db_path=db)
    case_store.add_evidence("response", "leaked other user", finding_id=f["id"], db_path=db)
    surface_map.attach_finding(nid, f["id"], path=mp)
    out = coverage_manifest.compute_manifest(db_path=db, map_path=mp)
    node = next(n for n in out["nodes"] if n["node_id"] == nid)
    idor = next(c for c in node["cells"] if c["vuln_class"] == "idor")
    assert idor["state"] == "covered"


def test_cell_covered_via_endpoint_match(tmp_path):
    mp, db = _mp(tmp_path), _db(tmp_path)
    # node label IS the endpoint; no attach link -- join falls back to endpoint.
    nid = surface_map.add_node("endpoint", "https://API.example.com/search", "xss:q", path=mp)
    f = case_store.create_finding("xss-js-confirmation", "https://api.example.com/search/", db_path=db)
    case_store.add_evidence("response", "alert fired", finding_id=f["id"], db_path=db)
    out = coverage_manifest.compute_manifest(db_path=db, map_path=mp)
    node = next(n for n in out["nodes"] if n["node_id"] == nid)
    xss = next(c for c in node["cells"] if c["vuln_class"] == "xss")
    assert xss["state"] == "covered"


def test_cell_open_when_finding_has_no_evidence(tmp_path):
    mp, db = _mp(tmp_path), _db(tmp_path)
    nid = surface_map.add_node("endpoint", "/api/x", "sqli:id", path=mp)
    f = case_store.create_finding("sql-injection", "/api/x", db_path=db)  # no evidence
    surface_map.attach_finding(nid, f["id"], path=mp)
    out = coverage_manifest.compute_manifest(db_path=db, map_path=mp)
    node = next(n for n in out["nodes"] if n["node_id"] == nid)
    sqli = next(c for c in node["cells"] if c["vuln_class"] == "sqli")
    assert sqli["state"] == "open"


def test_na_cell_closes_without_evidence(tmp_path):
    mp, db = _mp(tmp_path), _db(tmp_path)
    nid = surface_map.add_node("endpoint", "/static/logo.png", "asset:image", path=mp)
    surface_map.mark_na(nid, "sqli", "static image asset, no query path", path=mp)
    out = coverage_manifest.compute_manifest(db_path=db, map_path=mp)
    node = next(n for n in out["nodes"] if n["node_id"] == nid)
    sqli = next(c for c in node["cells"] if c["vuln_class"] == "sqli")
    assert sqli["state"] == "na"
    assert "static image" in sqli["reason"]


def test_exhausted_false_lists_open_cells(tmp_path):
    mp, db = _mp(tmp_path), _db(tmp_path)
    nid = surface_map.add_node("endpoint", "/api/y", "ep:y", path=mp)
    out = coverage_manifest.compute_manifest(db_path=db, map_path=mp)
    assert out["exhausted"] is False
    assert out["counts"]["open"] == len(coverage_manifest.BATTERY_BY_KIND["endpoint"])
    assert all(c["node_id"] == nid for c in out["open_cells"])
    assert {"node_id": nid, "vuln_class": "sqli"} in out["open_cells"]


# ---- regression: code-review findings 1 & 2 ------------------------------

def test_classes_in_text_matches_on_word_boundaries_not_substrings():
    # 'resource'/'author'/'embrace' must NOT yield rce/auth/race (substring bug).
    node = _node("endpoint", precedent="Prior work on resource limits by the author; embrace caution.")
    got = coverage_manifest.required_classes(node)
    assert "rce" not in got and "auth" not in got and "business-logic" not in got
    assert got == coverage_manifest.BATTERY_BY_KIND["endpoint"]  # floor only, no noise
    # a genuinely-named class (dash/space/punct delimited) still widens.
    node2 = _node("endpoint", precedent="Known SSTI on the template param.")
    assert "ssti" in coverage_manifest.required_classes(node2)


def test_class_matches_multi_group_alias():
    m = coverage_manifest._class_matches
    assert m("cve-misconfig-nuclei", "known-cve") is True       # finding 2
    assert m("cve-misconfig-nuclei", "security-misconfig") is True


# ---- #164: page / input / action node kinds --------------------------------
def test_required_classes_page_input_action_battery():
    assert coverage_manifest.required_classes(_node("page")) == {"xss", "access-control", "csrf"}
    assert coverage_manifest.required_classes(_node("input")) == {"xss", "sqli"}
    assert coverage_manifest.required_classes(_node("action")) == {"csrf", "idor", "access-control", "business-logic"}


def test_required_classes_destructive_meta_adds_business_logic_any_kind():
    n = _node("endpoint", meta={"classification": "destructive"})
    assert "business-logic" in coverage_manifest.required_classes(n)
    assert "business-logic" not in coverage_manifest.required_classes(_node("endpoint"))


def test_page_input_action_nodes_gate_exhaustion(tmp_path):
    mp = str(tmp_path / "map.json")
    db = str(tmp_path / "case.db")
    pid = surface_map.add_node("page", "http://app.test/items", "page:http://app.test/items",
                               meta={"endpoint": "http://app.test/items"}, path=mp)
    surface_map.add_node("input", "name", "input:x:name", parent_id=pid, path=mp)
    surface_map.add_node("action", "DELETE", "action:DELETE x", parent_id=pid,
                         meta={"classification": "destructive"}, path=mp)
    m = coverage_manifest.compute_manifest(db_path=db, map_path=mp)
    open_cells = {(c["node_id"], c["vuln_class"]) for c in m["open_cells"]}
    assert len(open_cells) == 3 + 2 + 4
    assert m["exhausted"] is False


# ---- #247 ledger: tested state + service authz cells ----------------------

def _cell(out, nid, cls):
    node = next(n for n in out["nodes"] if n["node_id"] == nid)
    return next(c for c in node["cells"] if c["vuln_class"] == cls)


def test_tested_cell_closes_without_finding(tmp_path):
    mp, db = _mp(tmp_path), _db(tmp_path)
    nid = surface_map.add_node("input", "?q", "input:q", path=mp)
    surface_map.mark_tested(nid, "xss", "dalfox + manual 12 payloads, encoded", path=mp)
    out = coverage_manifest.compute_manifest(db_path=db, map_path=mp)
    cell = _cell(out, nid, "xss")
    assert cell["state"] == "tested" and "dalfox" in cell["how"]
    assert _cell(out, nid, "sqli")["state"] == "open"
    assert out["exhausted"] is False
    surface_map.mark_tested(nid, "sqli", "sqlmap level 3, nothing", path=mp)
    out = coverage_manifest.compute_manifest(db_path=db, map_path=mp)
    assert out["exhausted"] is True
    assert out["counts"]["tested"] == 2 and out["counts"]["open"] == 0


def test_precedence_finding_over_na_over_tested(tmp_path):
    mp, db = _mp(tmp_path), _db(tmp_path)
    nid = surface_map.add_node("input", "?id", "input:id", path=mp)
    surface_map.mark_tested(nid, "xss", "tried", path=mp)
    surface_map.mark_na(nid, "xss", "numeric only, never rendered", path=mp)
    out = coverage_manifest.compute_manifest(db_path=db, map_path=mp)
    assert _cell(out, nid, "xss")["state"] == "na"
    f = case_store.create_finding("xss", "?id", db_path=db)
    case_store.add_evidence("response", "alert fired", finding_id=f["id"], db_path=db)
    surface_map.attach_finding(nid, f["id"], path=mp)
    out = coverage_manifest.compute_manifest(db_path=db, map_path=mp)
    assert _cell(out, nid, "xss")["state"] == "covered"


def test_service_node_gets_role_by_verb_authz_cells(tmp_path):
    mp, db = _mp(tmp_path), _db(tmp_path)
    nid = surface_map.add_node("service", "Orders API", "svc:orders", path=mp)
    out = coverage_manifest.compute_manifest(db_path=db, map_path=mp)
    classes = {c["vuln_class"] for c in out["nodes"][0]["cells"]}
    assert classes == coverage_manifest.authz_battery()
    assert "authz:read-only:write" in classes and "authz:zero-permission:delete" in classes
    assert "authz:other-tenant:read" in classes and "authz:revoked:read" in classes
    assert len(classes) == 10
    # an other-tenant read test does NOT close the read-only or write cells
    surface_map.mark_tested(nid, "authz:other-tenant:read", "matrix PROTECTED 404", path=mp)
    out = coverage_manifest.compute_manifest(db_path=db, map_path=mp)
    assert _cell(out, nid, "authz:other-tenant:read")["state"] == "tested"
    assert _cell(out, nid, "authz:read-only:read")["state"] == "open"
    assert _cell(out, nid, "authz:other-tenant:write")["state"] == "open"


def test_generic_class_does_not_close_authz_cells(tmp_path):
    # a broad "access-control" N/A or test must not silently close role cells
    mp, db = _mp(tmp_path), _db(tmp_path)
    nid = surface_map.add_node("service", "Storage API", "svc:storage", path=mp)
    surface_map.mark_na(nid, "access-control", "looked fine", path=mp)
    surface_map.mark_tested(nid, "idor", "A<->B swap 404", path=mp)
    out = coverage_manifest.compute_manifest(db_path=db, map_path=mp)
    assert out["counts"]["open"] == 10


# ---- BROKEN-1: a finding linked to one exact cell -------------------------

def _evidence_finding(db, cls="IDOR_MULTISTEP", endpoint="http://h/authz/ledger/{carried}"):
    f = case_store.create_finding(cls, endpoint, db_path=db)
    case_store.add_evidence("metadata", "{}", finding_id=f["id"], db_path=db)
    return f["id"]


def test_cell_linked_finding_covers_only_that_authz_cell(tmp_path):
    mp, db = _mp(tmp_path), _db(tmp_path)
    nid = surface_map.add_node("service", "Orders API", "svc:orders", path=mp)
    fid = _evidence_finding(db)
    surface_map.attach_finding(nid, fid, vuln_class="authz:other-tenant:read", path=mp)
    out = coverage_manifest.compute_manifest(db_path=db, map_path=mp)
    assert _cell(out, nid, "authz:other-tenant:read")["state"] == "covered"
    for other in ("authz:other-tenant:write", "authz:read-only:read", "authz:zero-permission:read",
                  "authz:revoked:read"):
        assert _cell(out, nid, other)["state"] == "open"
    assert out["counts"] == {"covered": 1, "na": 0, "tested": 0, "open": 9}


def test_cell_linked_finding_without_evidence_stays_open(tmp_path):
    mp, db = _mp(tmp_path), _db(tmp_path)
    nid = surface_map.add_node("service", "Orders API", "svc:orders", path=mp)
    f = case_store.create_finding("IDOR_MULTISTEP", "http://h/x", db_path=db)  # no evidence
    surface_map.attach_finding(nid, f["id"], vuln_class="authz:other-tenant:read", path=mp)
    out = coverage_manifest.compute_manifest(db_path=db, map_path=mp)
    assert _cell(out, nid, "authz:other-tenant:read")["state"] == "open"


def test_plain_attach_of_an_idor_finding_closes_no_authz_cell(tmp_path):
    # guard: no alias may let one IDOR finding cover role/verb cells nobody tested
    mp, db = _mp(tmp_path), _db(tmp_path)
    nid = surface_map.add_node("service", "Orders API", "svc:orders", path=mp)
    for cls in ("idor", "bola", "IDOR_MULTISTEP", "access-control"):
        surface_map.attach_finding(nid, _evidence_finding(db, cls), path=mp)
    out = coverage_manifest.compute_manifest(db_path=db, map_path=mp)
    assert out["counts"]["covered"] == 0 and out["counts"]["open"] == 10


def test_idor_multistep_covers_an_endpoint_idor_cell(tmp_path):
    mp, db = _mp(tmp_path), _db(tmp_path)
    nid = surface_map.add_node("endpoint", "/api/carts/{id}", "ep:carts", path=mp)
    surface_map.attach_finding(nid, _evidence_finding(db), path=mp)
    out = coverage_manifest.compute_manifest(db_path=db, map_path=mp)
    assert _cell(out, nid, "idor")["state"] == "covered"
    assert _cell(out, nid, "access-control")["state"] == "open"
