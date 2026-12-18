"""C1 Assumption Interrogation loop: planning from the provenance graph and
from field names, ranking (never drops), the replicate + control rule,
variant expansion and cross-engagement pattern memory."""
import json

import assumption_loop as A
import provenance_graph as P


def _graph(tmp_path):
    g = str(tmp_path / "prov.json")
    w_staff = P.add_writer("email", "POST", "http://h/staff/users/{id}/contact", "email", identity="staff1", path=g)
    w_self = P.add_writer("email", "POST", "http://h/settings/email", "email", identity="user1", path=g)
    P.set_verification(w_self, "confirm-new", "confirmation link sent to the new address", path=g)
    w_phone = P.add_writer("phone", "PATCH", "http://h/api/v1/users/{id}", "phone", identity="user1", path=g)
    r_login = P.add_reader("email", "POST", "http://h/login", "login", path=g)
    r_reset = P.add_reader("email", "POST", "http://h/forgot", "reset", path=g)
    r_otp = P.add_reader("phone", "POST", "http://h/otp/request", "otp-login", path=g)
    return g, dict(w_staff=w_staff, w_self=w_self, w_phone=w_phone, r_login=r_login,
                   r_reset=r_reset, r_otp=r_otp)


def _paths(tmp_path):
    return str(tmp_path / "assume.json"), str(tmp_path / "patterns.jsonl")


def test_plan_creates_one_assumption_per_writer_reader_pair(tmp_path):
    g, ids = _graph(tmp_path)
    a, pat = _paths(tmp_path)
    res = A.plan(P.load(path=g), path=a, patterns_path=pat)
    items = A.load(path=a)["items"]
    prov = [x for x in items if x["kind"] == "provenance"]
    # email: 2 writers x 2 readers, phone: 1 x 1
    assert len(prov) == 5 and res["added"] == 5
    for x in prov:
        assert x["status"] == "untested"
        assert x["oracle"] and x["control"] and len(x["steps"]) >= 2
        assert "roster" in " ".join(x["steps"]).lower()      # victim is always a test identity
    # idempotent
    assert A.plan(P.load(path=g), path=a, patterns_path=pat)["added"] == 0


def test_ranking_puts_unverified_staff_writer_to_login_first_and_never_drops(tmp_path):
    g, ids = _graph(tmp_path)
    a, pat = _paths(tmp_path)
    A.plan(P.load(path=g), path=a, patterns_path=pat)
    ranked = A.ranked(path=a, limit=0)
    assert len(ranked) == 5                                   # nothing dropped
    top = ranked[0]
    assert top["writer"]["id"] == ids["w_staff"]
    assert top["reader"]["purpose"] in ("login", "reset")
    last = ranked[-1]
    assert last["writer"]["id"] == ids["w_self"]              # confirmed self-service ranks last
    assert A.ranked(path=a, limit=2) == ranked[:2]


def test_verification_change_rescores_on_replan(tmp_path):
    g, ids = _graph(tmp_path)
    a, pat = _paths(tmp_path)
    A.plan(P.load(path=g), path=a, patterns_path=pat)
    before = {x["id"]: x["score"] for x in A.load(path=a)["items"]}
    P.set_verification(ids["w_staff"], "none", "email changed instantly, no mail sent", path=g)
    A.plan(P.load(path=g), path=a, patterns_path=pat)
    after = {x["id"]: (x["score"], x["writer"]["id"]) for x in A.load(path=a)["items"]}
    staff = [k for k, (s, w) in after.items() if w == ids["w_staff"]]
    assert all(after[k][0] > before[k] for k in staff)


def test_catalog_assumptions_from_field_names(tmp_path):
    a, pat = _paths(tmp_path)
    inv = {"walk_id": "w1", "identity_label": "user1", "pages": [{"url": "http://h/cart", "inputs": [
        {"name": "coupon_code", "type": "text", "form_action": "http://h/cart/coupon", "form_method": "post"}],
        "api_edges": [
            {"method": "POST", "url": "http://h/api/orders", "body_shape": {"json_keys": ["total", "org_id", "items"]}},
            {"method": "PUT", "url": "http://h/settings/profile", "body_shape": {"json_keys": ["role", "name"]}},
            {"method": "GET", "url": "http://h/api/orders?total=1", "body_shape": None}]}]}
    A.plan({"attributes": {}}, inventories=[inv], path=a, patterns_path=pat)
    keys = sorted(x["template"] for x in A.load(path=a)["items"] if x["kind"] == "catalog")
    assert keys == ["mass-assign-role", "price-recomputed", "single-use", "tenant-from-session"]
    for x in A.load(path=a)["items"]:
        assert x["oracle"] and x["control"]


def test_replicate_and_control_rule(tmp_path):
    g, ids = _graph(tmp_path)
    a, pat = _paths(tmp_path)
    A.plan(P.load(path=g), path=a, patterns_path=pat)
    aid = A.ranked(path=a, limit=1)[0]["id"]
    for _ in range(2):
        assert A.record_run(aid, "test", True, "got victim session", path=a, patterns_path=pat)["status"] == "testing"
    assert A.record_run(aid, "test", True, "got victim session", path=a, patterns_path=pat)["status"] == "testing"
    r = A.record_run(aid, "control", False, "no write -> own account only", path=a, patterns_path=pat)
    assert r["status"] == "falsified"


def test_control_hit_is_inconclusive_not_a_finding(tmp_path):
    g, _ = _graph(tmp_path)
    a, pat = _paths(tmp_path)
    A.plan(P.load(path=g), path=a, patterns_path=pat)
    aid = A.ranked(path=a, limit=1)[0]["id"]
    for _ in range(3):
        A.record_run(aid, "test", True, "x", path=a, patterns_path=pat)
    r = A.record_run(aid, "control", True, "attacker already had access", path=a, patterns_path=pat)
    assert r["status"] == "inconclusive"
    assert aid in [x["id"] for x in A.ranked(path=a, limit=0)]     # stays open, retried


def test_mixed_results_inconclusive_and_clean_miss_held(tmp_path):
    g, _ = _graph(tmp_path)
    a, pat = _paths(tmp_path)
    A.plan(P.load(path=g), path=a, patterns_path=pat)
    r = A.ranked(path=a, limit=0)
    A.record_run(r[0]["id"], "test", True, "x", path=a, patterns_path=pat)
    assert A.record_run(r[0]["id"], "test", False, "y", path=a, patterns_path=pat)["status"] == "inconclusive"
    # one miss never closes a gap (bad session, wrong identity): a second clean miss does
    assert A.record_run(r[1]["id"], "test", False, "login refused new email", path=a,
                        patterns_path=pat)["status"] == "testing"
    assert A.record_run(r[1]["id"], "test", False, "refused again", path=a,
                        patterns_path=pat)["status"] == "held"
    assert r[1]["id"] not in [x["id"] for x in A.ranked(path=a, limit=0)]
    # a later hit reopens a held assumption as inconclusive
    assert A.record_run(r[1]["id"], "test", True, "worked with fresh session", path=a,
                        patterns_path=pat)["status"] == "inconclusive"


def test_falsified_is_terminal_and_pattern_recorded_once(tmp_path):
    g, _ = _graph(tmp_path)
    a, pat = _paths(tmp_path)
    A.plan(P.load(path=g), path=a, patterns_path=pat)
    aid = A.ranked(path=a, limit=1)[0]["id"]
    for _ in range(3):
        A.record_run(aid, "test", True, "x", path=a, patterns_path=pat)
    A.record_run(aid, "control", False, "x", path=a, patterns_path=pat)
    assert A.record_run(aid, "test", False, "flaky", path=a, patterns_path=pat)["status"] == "falsified"
    for _ in range(3):
        A.record_run(aid, "test", True, "x", path=a, patterns_path=pat)
    assert len(open(pat).readlines()) == 1


def test_verdict_survives_evidence_cap(tmp_path):
    a, pat = _paths(tmp_path)
    aid = A.add("x holds", ["s"], "o", "c", path=a)
    A.record_run(aid, "test", False, "early miss", path=a, patterns_path=pat)
    for _ in range(60):
        A.record_run(aid, "test", True, "hit", path=a, patterns_path=pat)
    r = A.record_run(aid, "control", False, "c", path=a, patterns_path=pat)
    assert r["status"] == "inconclusive" and r["test_runs"] == 61


def test_falsified_boosts_variants_and_records_pattern(tmp_path):
    g, ids = _graph(tmp_path)
    # the staff panel also writes phone -> same weak subsystem, other attribute
    w_staff_phone = P.add_writer("phone", "POST", "http://h/staff/users/{id}/contact", "phone",
                                 identity="staff1", path=g)
    a, pat = _paths(tmp_path)
    A.plan(P.load(path=g), path=a, patterns_path=pat)
    items = {x["id"]: x for x in A.load(path=a)["items"]}
    hit = next(x for x in items.values() if x["writer"]["id"] == ids["w_staff"]
               and x["reader"]["id"] == ids["r_login"])
    for _ in range(3):
        A.record_run(hit["id"], "test", True, "victim session", path=a, patterns_path=pat)
    r = A.record_run(hit["id"], "control", False, "no", path=a, patterns_path=pat)
    assert r["status"] == "falsified"
    boosted = set(r["variants"])
    after = {x["id"]: x for x in A.load(path=a)["items"]}
    # same writer, other reader; same subsystem, other attribute; other writer, same reader
    want = {x["id"] for x in after.values() if x["id"] != hit["id"] and x["kind"] == "provenance" and (
        x["writer"]["id"] in (ids["w_staff"], w_staff_phone) or x["reader"]["id"] == ids["r_login"])}
    assert want and want <= boosted
    assert all(after[v]["variant_of"] == hit["id"] and after[v]["boost"] > 1 for v in want)
    rec = [json.loads(line) for line in open(pat)]
    assert rec == [{"attribute": "email", "writer_subsystem": "staff", "reader_purpose": "login",
                    "cross_account": True}]
    assert "h/" not in open(pat).read()                       # no target names in global memory


def test_pattern_memory_boosts_matching_pair_on_next_target(tmp_path):
    g, ids = _graph(tmp_path)
    pat = str(tmp_path / "patterns.jsonl")
    with open(pat, "w") as fh:
        fh.write(json.dumps({"attribute": "phone", "writer_subsystem": "legacy",
                             "reader_purpose": "otp-login", "cross_account": True}) + "\n")
    a = str(tmp_path / "assume.json")
    A.plan(P.load(path=g), path=a, patterns_path=pat)
    phone = next(x for x in A.load(path=a)["items"] if x["attribute"] == "phone")
    assert phone["pattern_hits"] == 1 and phone["score"] > 0
    a2 = str(tmp_path / "assume2.json")
    A.plan(P.load(path=g), path=a2, patterns_path=str(tmp_path / "none.jsonl"))
    phone2 = next(x for x in A.load(path=a2)["items"] if x["attribute"] == "phone")
    assert phone["score"] > phone2["score"]


def test_agent_assumption_mark_na_and_status_done(tmp_path):
    a, pat = _paths(tmp_path)
    aid = A.add("invite tokens are single-use", ["accept the invite twice as two roster users"],
                "second acceptance joins the org", "a fresh invite accepted once",
                path=a)
    st = A.status(path=a)
    assert st["done"] is False and st["counts"]["untested"] == 1
    A.mark_na(aid, "app has no invites", path=a)
    st = A.status(path=a)
    assert st["done"] is True and st["counts"]["na"] == 1
    for bad in (lambda: A.mark_na(aid, "", path=a), lambda: A.record_run(aid, "nope", True, "", path=a),
                lambda: A.record_run("A999", "test", True, "", path=a),
                lambda: A.add("", ["x"], "o", "c", path=a)):
        try:
            bad()
        except ValueError:
            continue
        raise AssertionError("expected ValueError")


def test_run_evidence_is_redacted(tmp_path):
    a, pat = _paths(tmp_path)
    aid = A.add("x holds", ["s1", "s2"], "o", "c", path=a)
    A.record_run(aid, "test", False, "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig12345678",  # gitleaks:allow
                 path=a, patterns_path=pat)
    assert "eyJhbGciOiJIUzI1NiJ9" not in open(a).read()  # gitleaks:allow


def test_default_paths_are_isolated(monkeypatch):
    monkeypatch.delenv("HUNTMCP_ASSUMPTIONS_PATH", raising=False)
    monkeypatch.delenv("HUNTMCP_THINKING_PATTERNS", raising=False)
    assert A.default_path().endswith("thinking/assumptions.json")
    import engagement_paths
    assert A.patterns_path().startswith(engagement_paths.ENGAGEMENTS_ROOT)
