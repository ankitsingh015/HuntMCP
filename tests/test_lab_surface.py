"""#163 step 4 T2 -- the juice-shop safety-mode runtime check (plan 11 V2 / Q11).

Pure logic over a /api/Challenges payload; the live fetch is loopback/lab-only.
Wiring/coverage only: it says whether a class's surface is switched on, never
whether a bug is found.
"""
import copy
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests", "lab"))

import lab_manifest  # noqa: E402
import lab_surface  # noqa: E402


def _ch(key, disabled=None):
    return {"key": key, "name": key, "category": "x", "disabledEnv": disabled}


def _all_on():
    keys = [k for ks in lab_surface.SURFACE.values() for k in ks]
    return [_ch(k) for k in keys] + [_ch("scoreBoardChallenge")]


def test_all_enabled_means_every_surface_is_live():
    r = lab_surface.check_surface(_all_on())
    assert r["safety_mode_off"] is True
    assert set(r["classes"]) == set(lab_surface.SURFACE)
    assert all(v["live"] for v in r["classes"].values())


def test_a_disabled_challenge_is_reported_and_means_safety_mode_on():
    ch = _all_on()
    for c in ch:
        if c["key"] == "sstiChallenge":
            c["disabledEnv"] = "Docker"
    r = lab_surface.check_surface(ch)
    assert r["safety_mode_off"] is False
    assert r["classes"]["ssti"]["live"] is False
    assert r["classes"]["xxe"]["live"] is True      # other classes unaffected


def test_a_class_is_live_if_any_of_its_challenges_is_enabled():
    ch = [_ch("rceChallenge", "Docker"), _ch("rceOccupyChallenge")]
    assert lab_surface.check_surface(ch)["classes"]["deserialization"]["live"] is True


def test_a_missing_challenge_is_not_live_and_does_not_crash():
    r = lab_surface.check_surface([_ch("scoreBoardChallenge")])
    assert not any(v["live"] for v in r["classes"].values())


def test_garbage_payload_is_rejected():
    with pytest.raises(ValueError):
        lab_surface.challenges_from_payload({"nope": 1})
    with pytest.raises(ValueError):
        lab_surface.challenges_from_payload({"data": "x"})
    assert lab_surface.challenges_from_payload({"data": [_ch("a")]})[0]["key"] == "a"


def test_non_lab_url_is_refused_before_any_request():
    for bad in ("http://example.com:3000", "http://10.0.0.5:3000", "file:///etc/passwd",
                "http://hm-lab-juice-shop.evil.com:3000", "http://user:pw@127.0.0.1:3000"):
        with pytest.raises(ValueError):
            lab_surface.fetch_challenges(bad)


def test_manifest_status_must_match_the_live_result():
    data = copy.deepcopy(lab_manifest.load_raw())
    live = lab_surface.check_surface(_all_on())
    assert lab_surface.status_mismatches(data, live) == []
    data["class_matrix"]["ssti"]["status"] = "F"
    out = lab_surface.status_mismatches(data, live)
    assert any("ssti" in p and "live" in p for p in out)
    # a class that is NOT live must not be status T on juice-shop
    off = lab_surface.check_surface([_ch("scoreBoardChallenge")])
    data = copy.deepcopy(lab_manifest.load_raw())
    assert any("xxe" in p for p in lab_surface.status_mismatches(data, off))


def test_surface_classes_all_exist_in_the_matrix():
    data = lab_manifest.load_raw()
    assert set(lab_surface.SURFACE) <= set(data["class_matrix"])


# ---- lab_ctl wiring -----------------------------------------------------------

def test_lab_ctl_reports_the_surface_only_when_juice_shop_is_up():
    import lab_ctl
    ok = {"classes": {"xxe": {"live": True}, "ssti": {"live": False}}, "safety_mode_off": True,
          "disabled_count": 0, "total": 111}
    up = [{"name": "juice-shop", "status": 200}]
    info, probs = lab_ctl.surface_report(up, runner=lambda: (ok, []))
    assert probs == [] and "safety mode OFF" in info[0] and "xxe" in info[0]
    assert lab_ctl.surface_report([{"name": "juice-shop", "status": None}], runner=lambda: 1 / 0) == ([], [])
    _, probs = lab_ctl.surface_report(up, runner=lambda: (ok, ["class ssti: x"]))
    assert probs == ["class ssti: x"]


def test_lab_ctl_surface_check_failing_to_run_is_a_problem_not_a_pass():
    import lab_ctl

    def boom():
        raise OSError("connection refused")
    _, probs = lab_ctl.surface_report([{"name": "juice-shop", "status": 200}], runner=boom)
    assert probs and "could not run" in probs[0]


def test_redirects_are_not_followed():
    import http.server
    import threading

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "http://example.invalid/")
            self.end_headers()

        def log_message(self, *a):
            pass
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        with pytest.raises(OSError):
            lab_surface.fetch_challenges(f"http://127.0.0.1:{srv.server_address[1]}")
    finally:
        srv.shutdown()
        srv.server_close()
