"""#155: finish_manual_intervention must persist only in-scope cookies/origins
(including the sessionStorage sidecar) and fail closed with no engagement.
Loopback fixture, synthetic values; the "visible" window is forced headless."""

import asyncio
import json
import os
import stat
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers", "browser-mcp"))
sys.path.insert(0, os.path.join(ROOT, "tests", "fixtures", "ui_walk_target"))

import browser_confirm
import scope_guard
from ui_walk_app import requires_browser

FUTURE = int(time.time()) + 86400


def _eng():
    return scope_guard.Engagement(target="app.localhost", in_scope=["app.localhost"], out_of_scope=["sso.localhost"])


def _ck(domain, name="n"):
    return {"name": name, "value": "SYNTH", "domain": domain, "path": "/", "expires": FUTURE}


# ------------------------------------------------------------------ unit

def test_scope_filter_state_keeps_in_scope_only_incl_sidecar():
    state = {
        "cookies": [_ck("app.localhost", "keep"), _ck(".app.localhost", "keep_dot"), _ck(".google.com", "g"),
                    _ck("localhost", "loc"), _ck(".sso.localhost", "sso")],
        "origins": [{"origin": "http://app.localhost:1", "localStorage": []},
                    {"origin": "https://accounts.google.com", "localStorage": []},
                    {"origin": "http://localhost:3000", "localStorage": []}],
        browser_confirm.SESSION_STORAGE_KEY: {"http://app.localhost:1": {"a": "1"},
                                             "https://accounts.google.com": {"t": "X"},
                                             "http://localhost:3000": {"t": "X"}},
    }
    out = browser_confirm._scope_filter_state(state, _eng())
    assert {c["name"] for c in out["cookies"]} == {"keep", "keep_dot"}
    assert [o["origin"] for o in out["origins"]] == ["http://app.localhost:1"]
    assert list(out[browser_confirm.SESSION_STORAGE_KEY]) == ["http://app.localhost:1"]


# ------------------------------------------------------------------ browser

class _H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        body = (b"<script>localStorage.setItem('k','SYNTH-LS');"
                b"sessionStorage.setItem('s','SYNTH-SS')</script>ok")
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture
def port():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()
    srv.server_close()


@pytest.fixture(autouse=True)
def _seams(monkeypatch):
    monkeypatch.setattr(browser_confirm, "_enforce_budget", lambda *_a, **_k: {})
    real = browser_confirm._launch_kwargs
    monkeypatch.setattr(browser_confirm, "_launch_kwargs", lambda headless=False, **k: real(headless=True, **k))


async def _drive(port, session_file):
    r = await browser_confirm.start_manual_intervention(f"http://app.localhost:{port}/", session_file)
    assert r.get("status") == "open", r
    ctx = browser_confirm._live_interventions[session_file].context
    await ctx.add_cookies([
        {"name": "app_sid", "value": "SYNTH", "domain": "app.localhost", "path": "/", "expires": FUTURE},
        {"name": "google_sid", "value": "SYNTH", "domain": ".google.com", "path": "/", "expires": FUTURE},
        {"name": "local_dev", "value": "SYNTH", "domain": "localhost", "path": "/", "expires": FUTURE},
        {"name": "sso_sid", "value": "SYNTH", "domain": "sso.localhost", "path": "/", "expires": FUTURE},
    ])
    # the human passed through an out-of-scope IdP origin and a localhost dev app
    for host in ("sso.localhost", "localhost"):
        pg = await ctx.new_page()
        await pg.goto(f"http://{host}:{port}/")
        await pg.wait_for_function("localStorage.getItem('k') === 'SYNTH-LS'")
    raw = sorted(c["name"] for c in await ctx.cookies())
    raw_origins = sorted(o["origin"] for o in (await ctx.storage_state())["origins"])
    return raw, raw_origins, await browser_confirm.finish_manual_intervention(session_file)


@requires_browser
def test_manual_intervention_save_drops_third_party_and_localhost(monkeypatch, tmp_path, port):
    monkeypatch.setattr(browser_confirm, "_load_engagement", _eng)
    f = str(tmp_path / "s.json")
    raw, raw_origins, res = asyncio.run(_drive(port, f))
    assert res["error"] is None, res
    # non-vacuous: the unfiltered window really held the leftovers
    assert {"app_sid", "google_sid", "local_dev", "sso_sid"} <= set(raw)
    assert any("sso.localhost" in o for o in raw_origins) and any(o.startswith("http://localhost:") for o in raw_origins)
    with open(f) as fh:
        saved = json.load(fh)
    assert {c["name"] for c in saved["cookies"]} == {"app_sid"}
    assert [o["origin"] for o in saved["origins"]] == [f"http://app.localhost:{port}"]
    assert list(saved[browser_confirm.SESSION_STORAGE_KEY]) == [f"http://app.localhost:{port}"]
    assert stat.S_IMODE(os.stat(f).st_mode) == 0o600


@requires_browser
def test_manual_intervention_fails_closed_without_engagement(monkeypatch, tmp_path, port):
    def no_engagement():
        raise scope_guard.NoEngagementFile("none")

    monkeypatch.setattr(browser_confirm, "_load_engagement", no_engagement)
    f = str(tmp_path / "s.json")
    _raw, _origins, res = asyncio.run(_drive(port, f))
    assert res["error"] and "engagement" in res["error"]
    assert not os.path.exists(f)  # nothing unfiltered written
    assert f not in browser_confirm._live_interventions  # window still closed/cleaned up
