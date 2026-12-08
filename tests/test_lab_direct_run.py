"""#163 step 4 T5 -- the step-3 direct-call run writes a dated evidence directory (closes #170 item 1).

The runner is exercised with a stub `invoke`; the real calls are covered by tests/test_lab_direct_calls.py and
the runtime proof. Wiring/coverage only.
"""
import json
import os
import stat
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests", "lab"))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers"))

import lab_calls  # noqa: E402
import lab_direct_run  # noqa: E402
import lab_manifest  # noqa: E402
import wiring_graph  # noqa: E402

SECRET = "SENTINEL-OUTPUT-body-9c1d"


def _cases():
    return [c for c in lab_calls.CASES if c.target in ("authz", "graphql")][:3]


def _ok_invoke(case):
    """An output that satisfies the case's own `expect` regexes (built from them) plus a body sentinel."""
    return lambda server, tool, args, **kw: {"gate": "allowed", "output": SECRET}


def test_run_cases_records_pass_fail_skip_and_never_keeps_output(tmp_path):
    cases = _cases()
    blocked = lab_calls.Case("a-mcp.b", "authz", lambda: {}, (r"x",), blocked="no sandbox yet")
    results = lab_direct_run.run_cases(cases + [blocked], lambda *a, **k: {"gate": "allowed", "output": SECRET},
                                       pointer_path="p", engagements_root="r")
    by = {r["id"]: r for r in results}
    assert by[blocked.id]["status"] == "skipped" and "no sandbox yet" in by[blocked.id]["reason"]
    # SECRET satisfies no expect regex, so every runnable case fails with its missing patterns, not its output
    assert all(by[c.id]["status"] == "fail" and by[c.id]["failures"] for c in cases)
    assert SECRET not in json.dumps([{k: v for k, v in r.items() if k != "output"} for r in results])


def test_a_gate_that_is_not_allowed_is_a_failure_with_its_gate_recorded():
    c = _cases()[0]
    res = lab_direct_run.run_cases([c], lambda *a, **k: {"gate": "blocked", "detail": "BLOCKED by scope gate"},
                                   pointer_path="p", engagements_root="r")[0]
    assert res["status"] == "fail" and res["gate"] == "blocked"


def test_a_passing_case_is_recorded_as_pass():
    c = lab_calls.Case("a-mcp.b", "authz", lambda: {}, (r"hello",))
    res = lab_direct_run.run_cases([c], lambda *a, **k: {"gate": "allowed", "output": "hello world"},
                                   pointer_path="p", engagements_root="r")[0]
    assert res["status"] == "pass" and res["failures"] == []


def test_run_and_write_makes_an_evidence_dir_and_a_nonzero_code_on_failure(tmp_path):
    root = tmp_path / "engagements" / lab_manifest.ENGAGEMENT_SLUG
    root.mkdir(parents=True)
    (root / "audit.jsonl").write_text(json.dumps({"ts": "2999-01-01T00:00:00Z", "tool": "x"}) + "\n")  # outside window
    code, path = lab_direct_run.run_and_write(
        _cases(), _ok_invoke(None), out_root=str(tmp_path / "out"), engagements_root=str(tmp_path / "engagements"),
        pointer_path="p", manifest=lab_manifest.load_raw(), graph=wiring_graph.load(), sha="abc1234")
    assert code == 1
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o700
    run = json.load(open(os.path.join(path, "run.json")))
    assert run["kind"] == "direct-call" and run["status"] == "fail"
    assert SECRET not in "".join(open(os.path.join(path, n)).read() for n in os.listdir(path))
    assert open(os.path.join(path, "audit.jsonl")).read() == ""          # only rows inside the run window


def test_main_refuses_when_a_needed_target_is_not_up(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(lab_direct_run.lab_ctl, "http_status", lambda t: None)
    assert lab_direct_run.main(["--out-root", str(tmp_path / "out")]) == 2
    assert "lab-up.sh" in capsys.readouterr().err
    assert not (tmp_path / "out").exists()


def test_main_never_touches_the_global_active_pointer(monkeypatch, tmp_path):
    real = os.path.join(ROOT, "data", ".active-engagement")
    before = open(real).read() if os.path.exists(real) else None
    monkeypatch.setattr(lab_direct_run.lab_ctl, "http_status", lambda t: None)
    lab_direct_run.main(["--out-root", str(tmp_path / "out")])
    assert (open(real).read() if os.path.exists(real) else None) == before
