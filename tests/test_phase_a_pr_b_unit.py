"""Phase A part 2 (PR-B), unit level: roster password via `pass` (A3), the
identity-match auto-save that replaces the confirm-capture.sh gate when it
applies (decision 9), the window identity badge (A5), the window health watch
(A7) and the researcher header's destination boundary (decision 8)."""
import asyncio
import json
import os
import stat
import threading

import capture_confirm
import engagement_paths
import pytest
import scope_guard
import session_capture as sc
import session_keepalive as K
import session_refresh as R
from browser_launch import badge_color, write_profile_badge

SENTINEL_PW = "S3NTINEL_PASS_VALUE"
SENTINEL_COOKIE = "S3NTINEL_COOKIE_VALUE"


# ------------------------------------------------------------------ helpers

def _stub_pass(tmp_path, monkeypatch, body=None, code=0):
    """A fake `pass` on PATH that records its argv and prints SENTINEL_PW."""
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    log = tmp_path / "pass-argv.json"
    script = bindir / "pass"
    out = SENTINEL_PW if body is None else body
    script.write_text(
        "#!/usr/bin/env python3\n"
        "import json, sys\n"
        f"json.dump(sys.argv[1:], open({str(log)!r}, 'w'))\n"
        f"sys.stdout.write({out!r} + '\\nurl: https://x\\n')\n"
        f"sys.exit({code})\n")
    script.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ.get('PATH', '')}")
    return log


def _roster(tmp_path, monkeypatch, **fields):
    lines = ["identities:", "  xyz:", "    note: t", f"    profile_dir: {tmp_path / 'prof'}"]
    for k, v in fields.items():
        if isinstance(v, list):
            lines.append(f"    {k}:")
            lines += [f"      - {i}" for i in v]
        else:
            lines.append(f"    {k}: {json.dumps(v)}")
    path = tmp_path / "ids.yaml"
    path.write_text("\n".join(lines) + "\n")
    monkeypatch.setenv("HUNTMCP_TEST_IDENTITIES", str(path))
    return path


class FakeContext:
    def __init__(self, cookies):
        self._cookies = cookies
        self.closed = False

    async def cookies(self):
        return self._cookies

    async def storage_state(self):
        return {"cookies": self._cookies, "origins": []}

    def on(self, *a):
        pass

    async def close(self):
        self.closed = True


class FakeP:
    async def stop(self):
        pass


def _cookie(name, value):
    return {"name": name, "value": value, "domain": "app.target.com", "path": "/", "httpOnly": True,
            "secure": True, "sameSite": "Lax", "expires": -1}


def _eng(capture_verify=None):
    return scope_guard.Engagement(target="target.com", in_scope=["*.target.com", "target.com"],
                                  capture_verify=capture_verify or {})


def _seed(capture_verify=None, saved=False):
    slug = engagement_paths.get_active_target()
    ctx = FakeContext([_cookie("sid", SENTINEL_COOKIE)])
    live = sc._LiveCapture(FakeP(), ctx, None, "fp", {}, _eng(capture_verify),
                           "https://app.target.com/login", slug, "xyz", 0.0, saved=saved)
    sc._live_captures[(slug, "xyz")] = live
    tpath = capture_confirm.confirmation_token_path(slug, "xyz")
    if os.path.exists(tpath):
        os.remove(tpath)
    return slug, ctx, live


@pytest.fixture(autouse=True)
def _clear(monkeypatch):
    sc._live_captures.clear()
    monkeypatch.setattr(sc, "_CONFIRM_POLL_S", 0.02)
    monkeypatch.setattr(sc, "_AUTO_VERIFY_EVERY_S", 0.05)
    yield
    sc._live_captures.clear()


def _whoami(monkeypatch, body, status=200):
    seen = []

    def fake(url, cookies, authorization):
        seen.append(url)
        return status, body

    monkeypatch.setattr(sc, "_whoami_fetch", fake)
    return seen


WHOAMI = "https://app.target.com/api/me"


# ------------------------------------------------------- A3 roster password

def test_roster_password_reads_pass_with_fixed_argv(tmp_path, monkeypatch):
    log = _stub_pass(tmp_path, monkeypatch)
    _roster(tmp_path, monkeypatch, password_ref="pass:huntmcp/xyz")
    assert sc.roster_password("xyz") == SENTINEL_PW            # first line only
    assert json.loads(log.read_text()) == ["show", "huntmcp/xyz"]


@pytest.mark.parametrize("ref", [
    "pass:../etc/passwd", "pass:-c", "pass:huntmcp/../x", "pass:a b", "pass:a;rm -rf /",
    "pass:$(id)", "huntmcp/xyz", "pass:", "pass:/abs", "env:FOO", "pass:a//b",
])
def test_roster_password_rejects_bad_refs_without_running_pass(tmp_path, monkeypatch, ref):
    log = _stub_pass(tmp_path, monkeypatch)
    _roster(tmp_path, monkeypatch, password_ref=ref)
    with pytest.raises(sc.CredentialError):
        sc.roster_password("xyz")
    assert not log.exists()


def test_roster_password_errors_never_carry_output(tmp_path, monkeypatch):
    _stub_pass(tmp_path, monkeypatch, code=1)
    _roster(tmp_path, monkeypatch, password_ref="pass:huntmcp/xyz")
    with pytest.raises(sc.CredentialError) as e:
        sc.roster_password("xyz")
    assert SENTINEL_PW not in str(e.value) and "exited 1" in str(e.value)


def test_roster_password_unknown_label_and_missing_ref(tmp_path, monkeypatch):
    _stub_pass(tmp_path, monkeypatch)
    _roster(tmp_path, monkeypatch)
    with pytest.raises(sc.CredentialError):
        sc.roster_password("xyz")
    with pytest.raises(sc.CredentialError):
        sc.roster_password("nobody")
    with pytest.raises(ValueError):
        sc.roster_password("../x")


def test_list_identities_says_auto_login_but_never_the_ref(tmp_path, monkeypatch):
    _roster(tmp_path, monkeypatch, password_ref="pass:huntmcp/xyz", expected_email="a@b.c")
    out = sc.list_identities()
    assert out[0]["auto_login"] is True
    assert "huntmcp/xyz" not in json.dumps(out) and "a@b.c" not in json.dumps(out)


def test_login_hosts_from_capture_url_roster_url_and_list(tmp_path, monkeypatch):
    _roster(tmp_path, monkeypatch, login_url="https://auth.target.com/signin",
            login_hosts=["SSO.Example.org"])
    assert sc.login_hosts("xyz", "https://app.target.com/login", _eng()) == {
        "app.target.com", "auth.target.com", "sso.example.org"}


def test_agent_chosen_login_url_counts_only_when_explicitly_in_scope(tmp_path, monkeypatch):
    """scope_guard's safe-test-host shortcut lets loopback through; a loopback
    page the agent runs itself must never become a password destination."""
    _roster(tmp_path, monkeypatch)
    assert sc.login_hosts("xyz", "http://127.0.0.1:8765/", _eng()) == set()
    assert sc.login_hosts("xyz", "https://evil.example/login", _eng()) == set()
    assert sc.login_hosts("xyz", "https://app.target.com/login") == set()     # no engagement given


# ------------------------------------- decision 9: identity-match auto-save

def test_expected_identity_merges_roster_and_engagement(tmp_path, monkeypatch):
    _roster(tmp_path, monkeypatch, expected_email="roster@x.io", expected_user_id=7)
    assert sc._expected_identity("xyz", {}) == {"email": "roster@x.io", "user_id": 7}
    cfg = {"expect": {"xyz": {"email": "eng@x.io"}}}
    assert sc._expected_identity("xyz", cfg) == {"email": "eng@x.io", "user_id": 7}


def test_finish_autosaves_without_confirm_when_whoami_matches_roster(tmp_path, monkeypatch):
    _roster(tmp_path, monkeypatch, expected_email="XYZ@target.com")
    _whoami(monkeypatch, {"user": {"email": "xyz@target.com", "id": 1}})
    _seed({"whoami_url": WHOAMI})
    out = asyncio.run(sc.finish_capture("xyz", wait_s=2))
    assert out["status"] == "saved" and out["saved_by"] == "identity_match"
    assert out["checks"]["identity"] == "match"
    assert SENTINEL_COOKIE not in json.dumps(out)


def test_mismatch_keeps_asking_the_human_and_saves_nothing(tmp_path, monkeypatch):
    _roster(tmp_path, monkeypatch, expected_email="xyz@target.com")
    _whoami(monkeypatch, {"email": "someone-else@target.com"})
    _slug, ctx, _ = _seed({"whoami_url": WHOAMI})
    out = asyncio.run(sc.finish_capture("xyz", wait_s=0.3))
    assert out["status"] == "waiting_for_human" and "confirm-capture.sh" in out["message"]
    assert "mismatch: email" in out["message"]
    assert not os.path.exists(engagement_paths.resolve("secrets/identities.json"))
    assert ctx.closed is False


def test_roster_expectation_without_whoami_url_does_not_break_human_saves(tmp_path, monkeypatch):
    _roster(tmp_path, monkeypatch, expected_email="xyz@target.com")
    slug, _, _ = _seed({})
    tpath = capture_confirm.confirmation_token_path(slug, "xyz")
    os.makedirs(os.path.dirname(tpath), exist_ok=True)
    import time
    with open(tpath, "w") as f:
        json.dump({"slug": slug, "label": "xyz", "fingerprint": "fp", "ts": time.time()}, f)
    out = asyncio.run(sc.finish_capture("xyz"))
    assert out["status"] == "saved" and out["saved_by"] == "human_confirm"
    assert out["checks"]["identity"] == "not checked"


def test_auto_check_probes_whoami_only_when_the_session_changes(tmp_path, monkeypatch):
    _roster(tmp_path, monkeypatch, expected_email="xyz@target.com")
    seen = _whoami(monkeypatch, {"email": "not-yet@target.com"})
    _seed({"whoami_url": WHOAMI})
    out = asyncio.run(sc.finish_capture("xyz", wait_s=0.5))     # ~10 rounds, cookies unchanged
    assert out["status"] == "waiting_for_human"
    assert len(seen) == 1


def test_no_expected_identity_keeps_the_human_gate(tmp_path, monkeypatch):
    _roster(tmp_path, monkeypatch)
    seen = _whoami(monkeypatch, {"email": "xyz@target.com"})
    _seed({"whoami_url": WHOAMI})
    out = asyncio.run(sc.finish_capture("xyz", wait_s=0.2))
    assert out["status"] == "waiting_for_human"
    assert seen == []          # no expected identity: not even probed


def test_no_human_whoami_url_keeps_the_gate_even_if_agent_passes_one(tmp_path, monkeypatch):
    """Only the HUMAN-written capture_verify.whoami_url can authorise an
    automatic save; an agent-chosen whoami_url could echo the expected email."""
    _roster(tmp_path, monkeypatch, expected_email="xyz@target.com")
    seen = _whoami(monkeypatch, {"email": "xyz@target.com"})
    _seed({})
    out = asyncio.run(sc.finish_capture("xyz", whoami_url="https://app.target.com/echo?e=x", wait_s=0.2))
    assert out["status"] == "waiting_for_human"
    assert seen == []


def test_identity_match_reverifies_against_the_human_whoami_url(tmp_path, monkeypatch):
    _roster(tmp_path, monkeypatch, expected_email="xyz@target.com")
    seen = _whoami(monkeypatch, {"email": "xyz@target.com"})
    _seed({"whoami_url": WHOAMI})
    out = asyncio.run(sc.finish_capture("xyz", whoami_url="https://app.target.com/other", wait_s=2))
    assert out["saved_by"] == "identity_match"
    assert set(seen) == {WHOAMI}


def test_human_confirm_still_works_and_is_reported(tmp_path, monkeypatch):
    _roster(tmp_path, monkeypatch)
    slug, _, _ = _seed({})
    tpath = capture_confirm.confirmation_token_path(slug, "xyz")
    os.makedirs(os.path.dirname(tpath), exist_ok=True)
    import time
    with open(tpath, "w") as f:
        json.dump({"slug": slug, "label": "xyz", "fingerprint": "fp", "ts": time.time()}, f)
    out = asyncio.run(sc.finish_capture("xyz"))
    assert out["status"] == "saved" and out["saved_by"] == "human_confirm"


# ------------------------------------------------------------ A5 badge

def test_badge_writes_name_and_colour_and_keeps_other_prefs(tmp_path):
    prof = tmp_path / "prof"
    (prof / "Default").mkdir(parents=True)
    (prof / "Default" / "Preferences").write_text(json.dumps({"keep": {"me": 1}, "profile": {"x": 2}}))
    used = write_profile_badge(str(prof), "xyz", "#1A73E8")
    prefs = json.loads((prof / "Default" / "Preferences").read_text())
    assert used == "#1a73e8"
    assert prefs["keep"] == {"me": 1} and prefs["profile"]["x"] == 2
    assert prefs["profile"]["name"] == "HuntMCP xyz"
    assert prefs["browser"]["theme"]["user_color"] == 0xFF1A73E8 - (1 << 32)
    assert stat.S_IMODE(os.stat(prof / "Default" / "Preferences").st_mode) == 0o600


def test_badge_colour_stable_and_bad_roster_colour_ignored(tmp_path):
    assert badge_color("xyz") == badge_color("xyz")
    assert badge_color("xyz", "red; x") == badge_color("xyz")
    assert write_profile_badge(str(tmp_path / "fresh"), "abc").startswith("#")


def test_start_capture_badges_the_profile_before_launch(tmp_path, monkeypatch):
    _roster(tmp_path, monkeypatch, color="#188038")
    monkeypatch.setattr(sc, "_load_engagement", lambda: _eng())
    seen = {}

    async def launch(profile_dir, timeout_ms=0):
        seen["prefs"] = json.loads(open(os.path.join(profile_dir, "Default", "Preferences")).read())
        raise RuntimeError("no display in tests")

    monkeypatch.setattr(sc, "_launch_persistent", launch)
    asyncio.run(sc.start_capture("xyz", "https://app.target.com/login"))
    assert seen["prefs"]["profile"]["name"] == "HuntMCP xyz"
    assert seen["prefs"]["browser"]["theme"]["user_color"] == 0xFF188038 - (1 << 32)


# ------------------------------------------------------ A7 window health

def _saved_window(monkeypatch, tmp_path, capture_verify=None):
    _roster(tmp_path, monkeypatch)
    _slug, _ctx, live = _seed(capture_verify or {"whoami_url": WHOAMI}, saved=True)
    return live


def test_window_logged_out_notifies_once_then_again_after_recovery(tmp_path, monkeypatch):
    live = _saved_window(monkeypatch, tmp_path)
    notes = []
    monkeypatch.setattr(R, "notify", lambda t, b: notes.append(t))
    state = {"ok": False}
    monkeypatch.setattr(R, "_whoami_ok", lambda url, cookies, auth: state["ok"])
    assert K.check_windows() == {"xyz": "logged_out"}
    assert K.check_windows() == {"xyz": "logged_out"}
    assert len(notes) == 1 and "xyz" in notes[0] and "logged out" in notes[0]
    state["ok"] = True
    assert K.check_windows() == {"xyz": "logged_in"}
    state["ok"] = False
    K.check_windows()
    assert len(notes) == 2
    assert live.health == "logged_out"


def test_window_without_whoami_gives_no_verdict(tmp_path, monkeypatch):
    _saved_window(monkeypatch, tmp_path, capture_verify={"auth_cookie_names": ["sid"]})
    monkeypatch.setattr(R, "_whoami_ok", lambda *a: pytest.fail("must not probe"))
    assert K.check_windows() == {}


def test_out_of_scope_whoami_is_never_probed(tmp_path, monkeypatch):
    _saved_window(monkeypatch, tmp_path, capture_verify={"whoami_url": "https://evil.example/me"})
    monkeypatch.setattr(R, "_whoami_ok", lambda *a: pytest.fail("must not probe"))
    assert K.check_windows() == {}


def test_unsaved_window_is_not_checked(tmp_path, monkeypatch):
    _roster(tmp_path, monkeypatch)
    _seed({"whoami_url": WHOAMI}, saved=False)
    monkeypatch.setattr(R, "_whoami_ok", lambda *a: pytest.fail("must not probe"))
    assert K.check_windows() == {}


def test_health_reports_window_state(tmp_path, monkeypatch, ):
    live = _saved_window(monkeypatch, tmp_path)
    live.health = "logged_out"
    rows = K.session_health(["xyz"])["identities"]
    assert rows[0]["window"] == "logged_out"


def test_keepalive_tick_runs_the_window_check(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(K, "check_windows", lambda slug: calls.append(slug))
    ka = K.KeepAlive([], "s", None, now_fn=lambda: 10_000.0)
    ka.tick()
    ka.tick()                                   # inside WINDOW_CHECK_S: not again
    assert calls == ["s"]


def test_on_window_loop_runs_on_the_windows_own_loop():
    """The keep-alive thread must not await Playwright objects on its own loop."""
    loop = asyncio.new_event_loop()
    t = threading.Thread(target=loop.run_forever, daemon=True)
    t.start()
    try:
        live = sc._LiveCapture(None, None, None, "", {}, None, "", "s", "xyz", 0.0)
        live.loop = loop

        async def where():
            return asyncio.get_running_loop()

        assert asyncio.run(sc.on_window_loop(live, where)) is loop
    finally:
        loop.call_soon_threadsafe(loop.stop)
        t.join(5)
        loop.close()


# ----------------------------------------- decision 8: researcher header

def test_research_header_only_for_in_scope_hosts(monkeypatch):
    import sys
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                    "mcp-servers", "browser-mcp"))
    import live_window as LW

    live = sc._LiveCapture(None, None, None, "", {}, _eng(), "", "s", "xyz", 0.0)
    monkeypatch.setattr(LW.scan_headers, "load_scan_header",
                        lambda path=None: {"name": "X-Bug-Bounty", "value": "h1-handle"})
    LW._refresh_research_header(live)
    assert LW.research_headers_for(live, "https://app.target.com/x") == {"X-Bug-Bounty": "h1-handle"}
    assert LW.research_headers_for(live, "https://accounts.google.com/o") == {}
    monkeypatch.setattr(LW.scan_headers, "load_scan_header", lambda path=None: {"error": "bad"})
    LW._refresh_research_header(live)
    assert LW.research_headers_for(live, "https://app.target.com/x") == {}
