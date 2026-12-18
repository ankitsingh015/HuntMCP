"""C1/C2 proof on the lab (5a-5d): walk every roster identity, let the engine
seed the provenance graph and plan + rank assumptions, run every one it asks
for (3 test runs + 1 control each), then score its FALSIFIED set against the
evaluator-only answer key. Vulnerable: both planted gaps, zero false
positives. Patched: zero findings. Nothing in the engine is told where."""
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIX = os.path.join(ROOT, "tests", "fixtures", "provenance_target")
sys.path.insert(0, FIX)

import assumption_loop as A  # noqa: E402
import provenance_graph as P  # noqa: E402
from lab_driver import ROSTER, crawl, execute  # noqa: E402
from provenance_app import ProvenanceApp  # noqa: E402
from provenance_evaluator import evaluate  # noqa: E402


def _hunt(mode: str, tmp_path, monkeypatch) -> tuple[list, dict, list]:
    walk = tmp_path / "ui-walk"
    walk.mkdir()
    monkeypatch.setenv("HUNTMCP_UI_WALK_DIR", str(walk))
    monkeypatch.setenv("HUNTMCP_PROVENANCE_PATH", str(tmp_path / "prov.json"))
    monkeypatch.setenv("HUNTMCP_ASSUMPTIONS_PATH", str(tmp_path / "assume.json"))
    monkeypatch.setenv("HUNTMCP_THINKING_PATTERNS", str(tmp_path / "patterns.jsonl"))
    app = ProvenanceApp(mode)
    base = app.start()
    try:
        for label in [None, *ROSTER]:
            inv = crawl(base, label)
            (walk / f"{inv['walk_id']}.json").write_text(json.dumps(inv))
        P.seed_from_walk_dir()
        A.plan(P.load(), inventories=P.load_inventories())
        first_ranking = [x["id"] for x in A.ranked(limit=0)]
        rounds = 0
        while True:
            open_items = A.ranked(limit=0)
            if not open_items:
                break
            rounds += 1
            assert rounds < 200, "loop did not converge"
            item = open_items[0]
            if item["kind"] != "provenance":
                A.mark_na(item["id"], "lab driver executes provenance assumptions only")
                continue
            for _ in range(3):
                hit, ev = execute(app, base, item, "test")
                A.record_run(item["id"], "test", hit, ev)
            hit, ev = execute(app, base, item, "control")
            A.record_run(item["id"], "control", hit, ev)
    finally:
        app.stop()
    items = A.load()["items"]
    falsified = [(x["attribute"], x["writer"]["endpoint"], x["reader"]["endpoint"])
                 for x in items if x["status"] == "falsified"]
    return falsified, A.status(), first_ranking


def test_seed_finds_the_real_writers_and_readers(tmp_path, monkeypatch):
    app = ProvenanceApp("vulnerable")
    base = app.start()
    try:
        invs = [crawl(base, label) for label in [None, *ROSTER]]
    finally:
        app.stop()
    g = str(tmp_path / "prov.json")
    P.seed_from_inventories(invs, path=g)
    email = P.load(path=g)["attributes"]["email"]
    writers = {x["endpoint"].split(":", 2)[-1].split("/", 1)[-1]: x for x in email["writers"]}
    readers = {x["endpoint"].split(":", 2)[-1].split("/", 1)[-1]: x["purpose"] for x in email["readers"]}
    assert set(writers) == {"staff/customers/{id}/contact", "settings/email", "api/v1/me"}
    assert writers["staff/customers/{id}/contact"]["identities"] == ["sam"]
    assert writers["staff/customers/{id}/contact"]["cross_account"] is True
    assert sorted(writers["api/v1/me"]["identities"]) == ["alice", "bobby", "sam"]
    assert readers == {"login": "login", "forgot": "reset", "workspace/join": "invite"}
    assert set(P.load(path=g)["attributes"]) == {"email"}     # display_name is not an identity attribute


def test_vulnerable_mode_finds_both_planted_gaps_with_zero_false_positives(tmp_path, monkeypatch):
    falsified, st, ranking = _hunt("vulnerable", tmp_path, monkeypatch)
    res = evaluate(falsified, "vulnerable")
    assert res.passed, (res.fp_items, res.missed)
    assert res.true_positives == 2
    assert st["done"] is True                                  # nothing skipped
    assert st["counts"]["held"] >= 5                           # the look-alikes were run and held
    assert len(ranking) == 9                                   # 3 writers x 3 readers, none dropped


def test_patched_mode_reports_nothing(tmp_path, monkeypatch):
    falsified, st, _ = _hunt("patched", tmp_path, monkeypatch)
    res = evaluate(falsified, "patched")
    assert res.passed and res.true_positives == 0, res.fp_items
    assert st["done"] is True


def test_answer_key_is_integrity_locked():
    import authz_integrity
    ok, why = authz_integrity.verify(os.path.join(FIX, "provenance_answer_key.py"))
    assert ok, why


def test_engine_never_reads_evaluator_material():
    for mod in ("provenance_graph.py", "assumption_loop.py", os.path.join("thinking-mcp", "server.py")):
        src = open(os.path.join(ROOT, "mcp-servers", mod)).read()
        assert "answer_key" not in src and "provenance_evaluator" not in src and "PLANTED" not in src
    driver = open(os.path.join(FIX, "lab_driver.py")).read()
    app_src = open(os.path.join(FIX, "provenance_app.py")).read()
    for src in (driver, app_src):
        assert "import provenance_answer_key" not in src and "import provenance_evaluator" not in src


@pytest.mark.parametrize("mode", ["vulnerable", "patched"])
def test_lab_is_loopback_only(mode):
    app = ProvenanceApp(mode)
    base = app.start()
    try:
        assert base.startswith("http://127.0.0.1:")
    finally:
        app.stop()
