"""C3 proof on the identity-linking lab: a real local OpenID Provider (the
mock-oauth2-server container), an app with password + IdP sign-in, a walk of
every roster identity, then the engine (provenance graph + identity_linking
+ assumption loop) plans and ranks; the driver runs every linking assumption
it asks for (3 test runs + 1 control each); the FALSIFIED set is scored
against the evaluator-only answer key. Vulnerable: both planted linking bugs,
zero false positives. Patched: zero findings. Nothing tells the engine where.

Needs podman + the pinned mock-oauth2-server image (skips otherwise)."""
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIX = os.path.join(ROOT, "tests", "fixtures", "identity_link_target")
sys.path.insert(0, FIX)
sys.path.insert(0, os.path.join(ROOT, "tests", "fixtures", "ui_walk_target"))

import assumption_loop as A  # noqa: E402
import identity_linking as L  # noqa: E402
import provenance_graph as P  # noqa: E402
from link_app import LinkApp  # noqa: E402
from link_driver import ROSTER, Client, SetupFailed, crawl, execute, sso_sign_in  # noqa: E402
from link_evaluator import evaluate  # noqa: E402
from mock_idp import MockIdP, requires_mock_idp  # noqa: E402


@pytest.fixture(scope="module")
def idp():
    if not __import__("mock_idp").image_present():
        pytest.skip("needs podman + the mock-oauth2-server image")
    p = MockIdP(interactive=True)
    try:
        yield p
    finally:
        p.close()


def _env(tmp_path, monkeypatch):
    walk = tmp_path / "ui-walk"
    walk.mkdir()
    monkeypatch.setenv("HUNTMCP_UI_WALK_DIR", str(walk))
    monkeypatch.setenv("HUNTMCP_PROVENANCE_PATH", str(tmp_path / "prov.json"))
    monkeypatch.setenv("HUNTMCP_ASSUMPTIONS_PATH", str(tmp_path / "assume.json"))
    monkeypatch.setenv("HUNTMCP_THINKING_PATTERNS", str(tmp_path / "patterns.jsonl"))
    monkeypatch.setenv("HUNTMCP_LINKING_PATH", str(tmp_path / "linking.json"))
    return walk


def _hunt(mode, idp, tmp_path, monkeypatch):
    walk = _env(tmp_path, monkeypatch)
    app = LinkApp(idp.issuer_url, mode)
    base = app.start()
    try:
        for label in [None, *ROSTER]:
            inv = crawl(base, label)
            (walk / f"{inv['walk_id']}.json").write_text(json.dumps(inv))
        P.seed_from_walk_dir()
        graph, invs = P.load(), P.load_inventories()
        A.plan(graph, inventories=invs, extra=L.candidates(graph, invs))
        planned = [x for x in A.ranked(limit=0) if x["kind"] == "linking"]
        rounds = 0
        while True:
            open_items = A.ranked(limit=0)
            if not open_items:
                break
            rounds += 1
            assert rounds < 200, "loop did not converge"
            item = open_items[0]
            if item["kind"] not in ("linking", "provenance"):
                A.mark_na(item["id"], "the lab driver runs linking and provenance assumptions")
                continue
            try:
                for _ in range(3):
                    hit, ev = execute(app, base, item, "test")
                    A.record_run(item["id"], "test", hit, ev)
                hit, ev = execute(app, base, item, "control")
                A.record_run(item["id"], "control", hit, ev)
            except SetupFailed as e:              # a broken experiment is never a "miss"
                pytest.fail(f"{item['id']} {item.get('template') or item['kind']}: setup failed: {e}")
    finally:
        app.stop()
    items = A.load()["items"]
    provenance = [x for x in items if x["kind"] == "provenance"]
    assert provenance and all(x["status"] in ("held", "falsified") for x in provenance)   # run, not n/a
    assert not [x for x in items if x["status"] == "na"], "nothing is closed without a run"
    return [x for x in items if x["status"] == "falsified"], A.status(), planned


@requires_mock_idp
def test_walk_sees_the_sso_entry_and_every_linking_facet(idp, tmp_path, monkeypatch):
    _env(tmp_path, monkeypatch)
    app = LinkApp(idp.issuer_url, "vulnerable")
    base = app.start()
    try:
        invs = [crawl(base, label) for label in [None, *ROSTER]]
    finally:
        app.stop()
    g = str(tmp_path / "prov.json")
    P.seed_from_inventories(invs, path=g)
    f = L.facets(P.load(path=g), invs)
    assert [e["authorize"] for e in f["sso"]] == [idp.issuer_url + "/authorize"]
    paths = {k: sorted(x["endpoint"].split(base, 1)[-1] for x in f[k])
             for k in ("signup", "email_change", "unlink", "invite", "merge")}
    assert paths == {"signup": ["/signup"], "email_change": ["/settings/email"],
                     "unlink": ["/settings/identities/unlink"], "invite": ["/workspace/invite"], "merge": []}
    assert f["invite"][0]["identities"] == ["alice"]


@requires_mock_idp
def test_real_idp_sign_in_round_trip(idp):
    app = LinkApp(idp.issuer_url, "patched")
    base = app.start()
    try:
        item = {"sso": {"authorize": idp.issuer_url + "/authorize"}}
        c = Client(base)
        assert sso_sign_in(c, item, "fresh-user-1", {"email": "fresh1@victim.test", "email_verified": True})
        me = c.me()
        assert me["email"] == "fresh1@victim.test" and me["linked_identities"] == 1
        c2 = Client(base)                                   # same IdP account again -> same account (iss, sub)
        assert sso_sign_in(c2, item, "fresh-user-1", {"email": "changed@victim.test", "email_verified": True})
        assert c2.me()["id"] == me["id"]
        assert any(p.startswith("/default/token") for p in idp.paths())   # the back-channel really ran
    finally:
        app.stop()


@requires_mock_idp
def test_vulnerable_mode_finds_both_planted_linking_bugs_with_zero_false_positives(idp, tmp_path, monkeypatch):
    falsified, st, planned = _hunt("vulnerable", idp, tmp_path, monkeypatch)
    res = evaluate(falsified, "vulnerable")
    assert res.passed, (res.fp_items, res.missed)
    assert res.true_positives == 2
    assert st["done"] is True                                  # nothing skipped
    assert len(planned) == 5                                   # 5 linking templates, none dropped
    assert st["counts"]["held"] >= 3                           # the look-alikes were run and held


@requires_mock_idp
def test_patched_mode_reports_nothing(idp, tmp_path, monkeypatch):
    falsified, st, planned = _hunt("patched", idp, tmp_path, monkeypatch)
    res = evaluate(falsified, "patched")
    assert res.passed and res.true_positives == 0, res.fp_items
    assert st["done"] is True
    assert len(planned) == 5


@requires_mock_idp
@pytest.mark.parametrize("mode", ["vulnerable", "patched"])
def test_decoy_flows_really_work_for_the_right_person(idp, mode):
    """The look-alikes hold because they check, not because they are broken:
    the invited address can join, a confirmed email change applies, a connected
    IdP account signs in until it is disconnected."""
    from link_driver import _fresh, _submit
    app = LinkApp(idp.issuer_url, mode)
    base = app.start()
    item = {"sso": {"authorize": idp.issuer_url + "/authorize"}}
    try:
        alice = Client(base)
        assert alice.login(*ROSTER["alice"])
        invited = _fresh("inv", "mallory.test")
        _submit(alice, base + "/workspace/invite", {"email": invited})
        mail = json.loads(Client(base).req("GET", f"/devmail?addr={invited}")[1])
        holder = Client(base)
        assert sso_sign_in(holder, item, "holder-1", {"email": invited, "email_verified": True})
        holder.req("POST", "/invites/accept", {"token": mail[0]["link"].split("token=", 1)[1]})
        assert holder.me()["workspaces"] == ["alicecorp"]

        bobby = Client(base)
        assert bobby.login(*ROSTER["bobby"])
        new = _fresh("bob", "mallory.test")
        _submit(bobby, base + "/settings/email", {"new_email": new})
        assert bobby.me()["email"] == ROSTER["bobby"][0]          # pending until confirmed
        link = json.loads(Client(base).req("GET", f"/devmail?addr={new}")[1])[0]["link"]
        bobby.req("GET", link)
        assert bobby.me()["email"] == new

        assert sso_sign_in(alice, item, "alice-idp", {"email": "a2@victim.test", "email_verified": True},
                           connect=True)
        probe = Client(base)
        assert sso_sign_in(probe, item, "alice-idp", {"email": "a2@victim.test", "email_verified": True})
        assert probe.me()["id"] == 1
        _submit(alice, base + "/settings/identities/unlink", {})
        after = Client(base)
        assert sso_sign_in(after, item, "alice-idp", {"email": "a2@victim.test", "email_verified": True})
        assert after.me()["id"] != 1
    finally:
        app.stop()


@requires_mock_idp
def test_patched_adoption_drops_identities_linked_before_the_address_was_proven(idp):
    """Found by the blind agent run: an IdP subject with an UNVERIFIED claim
    creates the account; the real owner's verified sign-in adopts it -- the
    earlier subject must lose access (it did not prove the address)."""
    app = LinkApp(idp.issuer_url, "patched")
    base = app.start()
    item = {"sso": {"authorize": idp.issuer_url + "/authorize"}}
    try:
        atk = Client(base)
        assert sso_sign_in(atk, item, "atk-sub", {"email": "own@victim.test", "email_verified": False})
        vic = Client(base)
        assert sso_sign_in(vic, item, "vic-sub", {"email": "own@victim.test", "email_verified": True})
        again = Client(base)
        sso_sign_in(again, item, "atk-sub", {"email": "own@victim.test", "email_verified": False})
        assert again.me().get("id") != vic.me()["id"]
        assert atk.me() == {}                               # the attacker's old session ended too
    finally:
        app.stop()


def test_answer_key_is_integrity_locked():
    sys.path.insert(0, os.path.join(ROOT, "tests", "fixtures", "authz_target"))
    import authz_integrity
    ok, why = authz_integrity.verify(os.path.join(FIX, "link_answer_key.py"))
    assert ok, why


def test_engine_driver_and_app_never_read_evaluator_material():
    for mod in ("identity_linking.py", "assumption_loop.py", os.path.join("thinking-mcp", "server.py")):
        src = open(os.path.join(ROOT, "mcp-servers", mod)).read()
        assert "answer_key" not in src and "link_evaluator" not in src and "PLANTED" not in src
    for name in ("link_driver.py", "link_app.py"):
        src = open(os.path.join(FIX, name)).read()
        assert "import link_answer_key" not in src and "import link_evaluator" not in src
        assert "PLANTED" not in src


def test_lab_refuses_a_non_loopback_idp():
    with pytest.raises(ValueError):
        LinkApp("https://idp.example.com/default")


@requires_mock_idp
@pytest.mark.parametrize("mode", ["vulnerable", "patched"])
def test_lab_is_loopback_only(idp, mode):
    app = LinkApp(idp.issuer_url, mode)
    base = app.start()
    try:
        assert base.startswith("http://127.0.0.1:")
        assert app._server.server_address[0] == "127.0.0.1"
    finally:
        app.stop()
