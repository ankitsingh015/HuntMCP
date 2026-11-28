"""#156: check_js_execution / fill_and_submit must not report "confirmed execution"
because the marker was reflected into document.title (an SPA setting
document.title from user input) or into a dialog the app itself raises
(alert('Saved: '+input)). Only an execution-only side effect confirms: the
per-call random nonce the tool exposes as window.__hmcp_nonce (never in the
URL/input/response), alert()ed or written into the title/DOM by the payload --
in the main frame or any frame.
"""

import asyncio
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers", "browser-mcp"))
sys.path.insert(0, os.path.join(ROOT, "tests", "fixtures", "ui_walk_target"))

import browser_confirm
from ui_walk_app import requires_browser

MARKER = "HMCPXSS156"

# The SPA-ish reflection: title <- user text, body shows it HTML-encoded.
_REFLECT = ("<!doctype html><title>x</title><body><div id=o></div><script>"
            "var q=new URLSearchParams(location.search).get('q')||'';"
            "document.title=q;document.getElementById('o').textContent=q;</script>")
# Real execution: the injected payload really runs JS and writes the nonce
# into the title, as a genuine XSS payload would.
_EXEC = ("<!doctype html><title>x</title><body><button id=go>go</button><script>"
         "document.title=window.__hmcp_nonce||'none';</script>")
# App echoing user text in an alert: marker in a dialog, zero attacker execution.
_ALERT_ECHO = ("<!doctype html><title>x</title><body><script>"
               "alert('Saved: '+new URLSearchParams(location.search).get('q'))</script>")
_ALERT_NONCE = "<!doctype html><title>x</title><body><script>alert(window.__hmcp_nonce)</script>"
# Generic window dump into the DOM (what a debug/telemetry script might do).
_DUMP = ("<!doctype html><title>x</title><body><pre id=o></pre><script>"
         "var s=JSON.stringify(Object.assign({}, window));var k=[];for(var i in window)"
         "k.push(i+'='+String(window[i]));document.getElementById('o').textContent=s+k.join();"
         "</script>")
# Async sink after load, as a real stored-XSS onerror would be.
_DELAYED = ("<!doctype html><title>r</title><body><img src='/x.png' "
            "onerror=\"setTimeout(function(){document.title=window.__hmcp_nonce},400)\">")
_FORM = ("<!doctype html><title>f</title><body><form action='/result' method='get'>"
         "<input name=q id=q><button id=go type=submit>go</button></form>")
_FORM_EXEC = _FORM.replace("/result'", "/result_exec'")
_FORM_SLOW = _FORM.replace("/result'", "/slow_result'")
# Payload executes inside a same-origin iframe; the top document never sees it.
_IFRAME = "<!doctype html><title>top</title><body><iframe src='/exec'></iframe>"


class _H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        u = urlsplit(self.path)
        page = {"/reflect": _REFLECT, "/result": _REFLECT, "/exec": _EXEC,
                "/alert_echo": _ALERT_ECHO, "/alert_nonce": _ALERT_NONCE,
                "/dump": _DUMP, "/form": _FORM, "/form_exec": _FORM_EXEC,
                "/result_exec": _DELAYED, "/form_slow": _FORM_SLOW,
                "/slow_result": _EXEC, "/iframe": _IFRAME}.get(u.path, "nope")
        if u.path == "/slow_result":
            time.sleep(1.5)  # navigation slower than the (patched) short nav wait
        body = page.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture(scope="module")
def base():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()
    t.join(timeout=5)


@pytest.fixture(autouse=True)
def _no_budget(monkeypatch):
    monkeypatch.setattr(browser_confirm, "_enforce_budget", lambda *_a, **_k: {})


def _check(url):
    return asyncio.run(browser_confirm.check_js_execution(url, MARKER, wait_ms=200))


@requires_browser
def test_title_reflection_alone_is_not_confirmed(base):
    r = _check(f"{base}/reflect?q={MARKER}%3Cimg%20src%3Dx%20onerror%3Dalert(1)%3E")
    assert r["error"] is None
    assert r["title_contains_marker"] is True       # still reported as a fact
    assert r["dialog_fired"] is False
    assert r["nonce_proof"] is False
    assert r["execution_confirmed"] is False


@requires_browser
def test_nonce_write_confirms_execution(base):
    r = _check(f"{base}/exec")
    assert r["nonce_proof"] is True
    assert r["execution_confirmed"] is True
    assert r["exec_nonce"] and r["exec_nonce"] not in r["url"]


@requires_browser
def test_nonce_is_fresh_per_call(base):
    assert _check(f"{base}/exec")["exec_nonce"] != _check(f"{base}/exec")["exec_nonce"]


@requires_browser
def test_app_echo_alert_with_marker_is_not_confirmed(base):
    r = _check(f"{base}/alert_echo?q={MARKER}")
    assert r["dialog_fired"] is True            # fact: a dialog carried the marker
    assert r["dialog_nonce"] is False
    assert r["execution_confirmed"] is False


@requires_browser
def test_alert_of_nonce_confirms_execution(base):
    r = _check(f"{base}/alert_nonce")
    assert r["dialog_nonce"] is True
    assert r["execution_confirmed"] is True


@requires_browser
def test_window_dump_does_not_leak_nonce_into_dom(base):
    r = _check(f"{base}/dump")
    assert r["error"] is None
    assert r["nonce_proof"] is False and r["execution_confirmed"] is False


@requires_browser
def test_guessing_the_nonce_in_input_does_not_confirm(base):
    # A caller who sneaks a nonce-looking string into the input proves nothing:
    # only the tool-held nonce counts.
    r = _check(f"{base}/reflect?q=deadbeefdeadbeefdeadbeefdeadbeef")
    assert r["nonce_proof"] is False and r["execution_confirmed"] is False


@requires_browser
def test_submit_path_title_reflection_not_confirmed(base):
    r = asyncio.run(browser_confirm.fill_and_submit(
        f"{base}/form", {"#q": MARKER}, "#go", then_check_marker=MARKER))
    assert r["error"] is None
    assert MARKER in r["title_after_submit"]
    assert r["dialog_fired"] is False
    assert r["nonce_proof"] is False
    assert r["execution_confirmed"] is False


@requires_browser
def test_submit_navigation_to_delayed_onerror_is_confirmed(base):
    r = asyncio.run(browser_confirm.fill_and_submit(
        f"{base}/form_exec", {"#q": "x"}, "#go", then_check_marker=MARKER, wait_ms=1200))
    assert r["error"] is None
    assert r["final_url_after_submit"].endswith("/result_exec?q=x")
    assert r["nonce_proof"] is True and r["execution_confirmed"] is True


@requires_browser
def test_submit_navigation_slower_than_nav_wait_is_still_followed(base, monkeypatch):
    # The short wait only exists so a NON-navigating click returns fast. A real
    # navigation that outlasts it must still be followed to the result page,
    # not read mid-navigation (error) or on the old form page (false negative).
    monkeypatch.setattr(browser_confirm, "_NAV_WAIT_MS", 300)
    r = asyncio.run(browser_confirm.fill_and_submit(
        f"{base}/form_slow", {"#q": "x"}, "#go", then_check_marker=MARKER, wait_ms=100))
    assert r["error"] is None
    assert r["final_url_after_submit"].endswith("/slow_result?q=x")
    assert r["nonce_proof"] is True and r["execution_confirmed"] is True


@requires_browser
def test_nonce_written_inside_iframe_confirms(base):
    r = _check(f"{base}/iframe")
    assert r["error"] is None
    assert r["nonce_proof"] is True and r["execution_confirmed"] is True


@requires_browser
def test_non_navigating_click_does_not_hang(base):
    t = time.monotonic()
    r = asyncio.run(browser_confirm.fill_and_submit(
        f"{base}/exec", {}, "#go", then_check_marker=MARKER, wait_ms=100))
    assert r["error"] is None and r["nonce_proof"] is True
    assert time.monotonic() - t < 15


def test_formatter_never_says_confirmed_for_title_only(monkeypatch):
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "browser_server", os.path.join(ROOT, "mcp-servers", "browser-mcp", "server.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    async def fake(*a, **k):
        return {"url": "u", "marker": MARKER, "dialog_fired": False, "dialog_text": None,
                "title_contains_marker": True, "raw_html_contains_marker": False,
                "nonce_proof": False, "execution_confirmed": False, "exec_nonce": "n" * 32,
                "console_errors": [], "error": None, "status": 200, "final_url": "u"}
    monkeypatch.setattr(mod.browser_confirm, "check_js_execution", fake)
    out = asyncio.run(mod.check_js_execution("u", MARKER))
    assert "confirmed execution" not in out.replace("NOT confirmed", "")
    assert "not proof of execution" in out


def _fmt_module():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "browser_server2", os.path.join(ROOT, "mcp-servers", "browser-mcp", "server.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _base_result(**kw):
    r = {"url": "u", "marker": MARKER, "dialog_fired": False, "dialog_text": None,
         "dialog_nonce": False, "title_contains_marker": False,
         "raw_html_contains_marker": False, "nonce_proof": False,
         "execution_confirmed": False, "exec_nonce": "abcd1234" * 4,
         "console_errors": [], "error": None, "status": 200, "final_url": "u"}
    r.update(kw)
    return r


def test_formatter_marker_dialog_is_separate_non_confirmed_and_hides_nonce(monkeypatch):
    mod = _fmt_module()

    async def fake(*a, **k):
        return _base_result(dialog_fired=True, dialog_text="Saved: " + MARKER)
    monkeypatch.setattr(mod.browser_confirm, "check_js_execution", fake)
    out = asyncio.run(mod.check_js_execution("u", MARKER))
    assert "dialog shows marker (may be the app echoing input) -- NOT confirmed" in out
    assert "confirmed execution" not in out.replace("NOT confirmed", "")
    assert "abcd1234" not in out                      # literal nonce never printed
    assert "window.__hmcp_nonce" in out               # symbolic hint is


def test_formatter_nonce_dialog_confirms(monkeypatch):
    mod = _fmt_module()

    async def fake(*a, **k):
        return _base_result(dialog_nonce=True, nonce_proof=True, execution_confirmed=True,
                            dialog_fired=False)
    monkeypatch.setattr(mod.browser_confirm, "check_js_execution", fake)
    out = asyncio.run(mod.check_js_execution("u", MARKER))
    assert "confirmed execution" in out and "abcd1234" not in out
