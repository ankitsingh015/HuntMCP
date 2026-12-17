"""Phase A live-window mode, black-box against a loopback stub with a real
Chromium: the "window" is a real browser context registered as a saved
capture window, exactly as finish_capture leaves it.

Covered: observe/act (refs, password masking, never-click), the one-time
state-change grant on AI-tab non-GETs, human-tab request recording (keys and
ids only, AI tabs excluded), CAPTCHA pause + auto-resume after the "human"
solves it, the Window-Repeater (in-window fetch with the window's cookies,
forbidden headers reported, non-GET needs the grant), no in-window scope
block, and the render_dom / screenshot live-window default."""

import asyncio
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers"))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers", "browser-mcp"))
sys.path.insert(0, os.path.join(ROOT, "tests", "fixtures", "ui_walk_target"))

import engagement_paths
import live_window as LW
import scope_guard
import server
import session_capture
import ui_walk_grant
from ui_walk_app import requires_browser

pytestmark = requires_browser

SENTINEL_PW = "S3NTINEL_PW_VALUE"
SENTINEL_COOKIE = "S3NTINEL_COOKIE_VALUE"

_HOME = """<!doctype html><html><head><title>Stub app</title></head><body>
<h1>Dashboard</h1>
<input aria-label="Password" type="password" id="pw">
<button id="logout" onclick="location='/logout'">Log out</button>
<button id="create" onclick="fetch('/api/items',{method:'POST',headers:{'Content-Type':'application/json'},
  body:JSON.stringify({name:'n',role:'admin'})}).then(r=>r.json()).then(j=>document.title='made '+j.id)">Create item</button>
<button id="peek" onclick="fetch('/api/me').then(r=>r.text()).then(t=>document.title='me '+t)">Load profile</button>
<a href="http://oos.test:{port}/elsewhere">Elsewhere</a>
<button id="pop" onclick="window.open('/popup')">Open popup</button>
</body></html>"""

_CAPTCHA = """<!doctype html><html><head><title>Check</title></head><body>
<div class="g-recaptcha" id="c">captcha</div>
<script>setTimeout(()=>document.getElementById('c').remove(), {ms});</script>
<p>after</p></body></html>"""


class _Stub:
    def __init__(self):
        self.posts = []
        self.cookie_seen = []
        stub = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, body, ctype="text/html"):
                data = body.encode()
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                stub.cookie_seen.append(SENTINEL_COOKIE in (self.headers.get("Cookie") or ""))
                if self.path == "/":
                    return self._send(200, _HOME.replace("{port}", str(stub.port)))
                if self.path.startswith("/captcha"):
                    ms = self.path.split("=", 1)[1] if "=" in self.path else "1500"
                    return self._send(200, _CAPTCHA.replace("{ms}", ms))
                if self.path == "/popup":
                    return self._send(200, "<title>popup</title><script>fetch('/api/items',"
                                           "{method:'POST',body:'{}'})</script>")
                if self.path == "/api/me":
                    return self._send(200, json.dumps({"user": "xyz", "has_cookie": stub.cookie_seen[-1]}),
                                      "application/json")
                return self._send(200, "<title>other</title><p>other page</p>")

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                stub.posts.append(self.rfile.read(n).decode())
                return self._send(201, json.dumps({"id": 4242}), "application/json")

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.httpd.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def stub():
    s = _Stub()
    yield s
    s.close()


@pytest.fixture(autouse=True)
def _quiet(monkeypatch):
    session_capture._live_captures.clear()
    notes = []
    monkeypatch.setattr(LW.session_refresh, "notify", lambda t, b: notes.append(t))
    monkeypatch.setattr(LW, "_pace", _no_pace)
    yield notes
    session_capture._live_captures.clear()


async def _no_pace():
    return None


def _run(stub, scenario, label="xyz"):
    """Open a real browser context, register it as the saved live window for
    `label`, run scenario(live, browser_context), then close everything."""
    from browser_launch import launch_kwargs
    from playwright.async_api import async_playwright

    async def main():
        async with async_playwright() as p:
            kw = launch_kwargs()
            # an out-of-scope host name that still resolves to this machine (no real network)
            kw["args"] = [*kw.get("args", []), "--host-resolver-rules=MAP oos.test 127.0.0.1"]
            browser = await p.chromium.launch(**kw)
            ctx = await browser.new_context()
            await ctx.add_cookies([{"name": "sid", "value": SENTINEL_COOKIE, "url": stub.base}])
            eng = scope_guard.Engagement(target="127.0.0.1", in_scope=["127.0.0.1"])
            slug = engagement_paths.get_active_target() or "default"
            live = session_capture._LiveCapture(None, ctx, None, "fp", {}, eng, stub.base + "/", slug,
                                                label, 0.0, saved=True)
            session_capture._live_captures[(slug, label)] = live
            LW.attach_human_recorder(live)
            try:
                return await scenario(live, ctx)
            finally:
                await browser.close()

    return asyncio.run(main())


def test_observe_gives_refs_and_masks_typed_password(stub):
    async def sc(live, ctx):
        await server.observe("xyz", url=stub.base + "/")
        page = live.agent_page
        await page.fill("#pw", SENTINEL_PW)
        return await server.observe("xyz")

    out = _run(stub, sc)
    assert "[ref=e" in out and 'button "Create item"' in out
    assert SENTINEL_PW not in out and "[MASKED]" in out
    assert SENTINEL_COOKIE not in out


def test_act_refuses_logout_and_never_navigates_there(stub):
    async def sc(live, ctx):
        tree = await server.observe("xyz", url=stub.base + "/")
        ref = _ref(tree, 'button "Log out"')
        out = await server.act("xyz", "click", ref=ref)
        return out, live.agent_page.url

    out, url = _run(stub, sc)
    assert out.startswith("Error: refused") and "logout" in out
    assert not url.endswith("/logout")


def test_ai_state_change_held_without_grant_then_sent_with_it(stub, monkeypatch):
    async def sc(live, ctx):
        tree = await server.observe("xyz", url=stub.base + "/")
        held = await server.act("xyz", "click", ref=_ref(tree, 'button "Create item"'))
        monkeypatch.setattr(ui_walk_grant, "state_change_granted", lambda host, slug=None: True)
        tree = await server.observe("xyz")
        sent = await server.act("xyz", "click", ref=_ref(tree, 'button "Create item"'))
        return held, sent

    held, sent = _run(stub, sc)
    assert "Held back" in held and "/api/items" in held
    assert len(stub.posts) == 1 and "Held back" not in sent


def test_popup_from_ai_tab_is_covered_from_its_first_request(stub):
    async def sc(live, ctx):
        tree = await server.observe("xyz", url=stub.base + "/")
        acted = await server.act("xyz", "click", ref=_ref(tree, 'button "Open popup"'))
        await asyncio.sleep(1.5)
        return server.human_activity("xyz"), acted + await server.observe("xyz")

    out, seen = _run(stub, sc)
    assert stub.posts == []                      # the popup's immediate POST was held
    assert "Held back" in seen and "POST" in seen and "/api/items" in seen
    assert "/api/items" not in out               # and it is not mistaken for a human lead


def test_human_tab_requests_recorded_as_leads_ai_tab_excluded(stub):
    async def sc(live, ctx):
        tree = await server.observe("xyz", url=stub.base + "/")
        await server.act("xyz", "click", ref=_ref(tree, 'button "Load profile"'))   # AI tab
        human = await ctx.new_page()                                                # the human's tab
        await human.goto(stub.base + "/")
        await human.fill("#pw", SENTINEL_PW)
        await human.click("#create")
        await human.wait_for_function("document.title.startsWith('made')")
        await asyncio.sleep(0.3)
        return server.human_activity("xyz")

    out = _run(stub, sc)
    assert '"method": "POST"' in out and "/api/items" in out
    assert '"created_ids": ["4242"]' in out and "own-object" in out
    assert "mass-assignment" in out and '"role"' in out
    assert "/api/me" not in out          # the AI tab's own request is not a human lead
    assert SENTINEL_PW not in out and SENTINEL_COOKIE not in out and '"admin"' not in out


def test_captcha_pauses_notifies_and_continues_after_human_solves(stub, _quiet):
    async def sc(live, ctx):
        return await server.observe("xyz", url=stub.base + "/captcha?ms=1500", wait_s=20)

    out = _run(stub, sc)
    assert "captcha solved by the human -- continued" in out
    assert _quiet and "CAPTCHA" in _quiet[0]


def test_captcha_still_there_reports_waiting(stub):
    async def sc(live, ctx):
        return await server.observe("xyz", url=stub.base + "/captcha?ms=60000", wait_s=2)

    out = _run(stub, sc)
    assert "WAITING FOR HUMAN: captcha" in out


def test_window_repeater_uses_window_cookies_and_reports_dropped_headers(stub):
    async def sc(live, ctx):
        get = await server.live_request("xyz", "GET", stub.base + "/api/me",
                                        headers={"Cookie": "x=1", "X-Test": "1"})
        post = await server.live_request("xyz", "POST", stub.base + "/api/items", body="{}")
        oos = await server.live_request("xyz", "GET", "http://oos.test/")
        return get, post, oos

    get, post, oos = _run(stub, sc)
    assert get.startswith("HTTP 200") and '"has_cookie": true' in get
    assert "Dropped by the browser" in get and "Cookie" in get
    assert SENTINEL_COOKIE not in get
    assert post.startswith("Error:") and "state_change" in post and stub.posts == []
    assert oos.startswith("Error:") and "out of scope" in oos


def test_out_of_scope_hop_in_ai_tab_is_noted_not_blocked(stub):
    async def sc(live, ctx):
        tree = await server.observe("xyz", url=stub.base + "/")
        out = await server.act("xyz", "click", ref=_ref(tree, 'link "Elsewhere"'))
        return out, live.agent_page.url

    out, url = _run(stub, sc)
    assert url.startswith("http://oos.test:")            # not blocked
    assert "out-of-scope hop in an AI tab (not blocked): oos.test" in out


def test_render_dom_and_screenshot_default_to_live_window(stub, monkeypatch):
    async def sc(live, ctx):
        r = await server.render_dom(stub.base + "/api/me", identity_label="xyz")
        s = await server.screenshot(stub.base + "/", identity_label="xyz")
        return r, s, len(live.ai_pages)

    r, s, open_tabs = _run(stub, sc)
    assert '"has_cookie": true' in r          # rendered with the window's own cookies
    assert "live window" in s and s.startswith("Screenshot saved:")
    assert open_tabs == 0                      # throwaway tabs are closed


def test_no_window_is_a_clear_error_not_headless(stub):
    out = asyncio.run(server.observe("nobody"))
    assert out.startswith("Error: no open capture window")   # observe also accepts a login in progress (PR-B)


def _ref(tree: str, needle: str) -> str:
    for line in tree.splitlines():
        if needle in line and "[ref=" in line:
            return line.split("[ref=", 1)[1].split("]", 1)[0]
    raise AssertionError(f"{needle!r} not in tree:\n{tree}")


def test_ui_walk_runs_in_live_window_and_leaves_human_tab_alone(monkeypatch, tmp_path):
    """The real walker (Pass 1) inside the live window: maps the logged-in
    fixture app from its own tab, sends nothing state-changing, closes only
    its own tabs, and the human's open tab is untouched."""
    from browser_launch import launch_kwargs, parse_cookie_header
    from playwright.async_api import async_playwright
    from ui_walk_app import serve

    monkeypatch.setenv("HUNTMCP_UI_WALK_DIR", str(tmp_path / "uw"))
    app = serve()
    app.seed_item("seed item")

    async def main():
        async with async_playwright() as p:
            browser = await p.chromium.launch(**launch_kwargs())
            ctx = await browser.new_context()
            await ctx.add_cookies(parse_cookie_header(app.login_cookie(), app.base_url + "/"))
            eng = scope_guard.Engagement(target="127.0.0.1", in_scope=["127.0.0.1"])
            slug = engagement_paths.get_active_target() or "default"
            live = session_capture._LiveCapture(p, ctx, None, "fp", {}, eng, app.base_url + "/", slug,
                                                "xyz", 0.0, saved=True)
            session_capture._live_captures[(slug, "xyz")] = live
            await server.observe("xyz", url=app.base_url + "/")   # an AI tab exists before the walk
            human = await ctx.new_page()
            await human.goto(app.base_url + "/items")
            human_url = human.url
            try:
                started = server.start_ui_walk(app.base_url + "/", identity_label="xyz", max_pages=8)
                assert "live window" in started, started
                job_id = started.split("job_id=")[1].split(".")[0]
                second = server.start_ui_walk(app.base_url + "/", identity_label="xyz")
                for _ in range(600):
                    await asyncio.sleep(0.5)
                    out = server.check_ui_walk(job_id)
                    if "running" not in out.splitlines()[0]:
                        break
                return out, second, human.is_closed(), human.url == human_url, len(live.ai_pages), \
                    len(ctx.pages)
            finally:
                await browser.close()

    try:
        out, second, human_closed, human_same, ai_left, ctx_pages = asyncio.run(main())
        non_get = app.non_get_requests()
    finally:
        app.close()
    assert "status=complete" in out, out[:2000]
    assert "Error: a UI-walk is already running" in second
    assert not human_closed and human_same
    assert ai_left == 1 and ctx_pages == 2           # the agent tab + the human's tab are left
    assert non_get == []                             # Pass 1 sent nothing state-changing


def test_never_click_also_blocks_press_and_logout_navigation(stub):
    async def sc(live, ctx):
        tree = await server.observe("xyz", url=stub.base + "/")
        ref = _ref(tree, 'button "Log out"')
        pressed = await server.act("xyz", "press", ref=ref, value="Enter")
        await live.agent_page.focus("#logout")
        focused = await server.act("xyz", "press", value="Enter")
        nav = await server.act("xyz", "navigate", value=stub.base + "/logout")
        return pressed, focused, nav, live.agent_page.url

    pressed, focused, nav, url = _run(stub, sc)
    assert pressed.startswith("Error: refused") and focused.startswith("Error: refused")
    assert nav.startswith("Error: refused")
    assert not url.endswith("/logout")


def test_ai_guard_removed_when_no_ai_tab_is_left(stub):
    async def sc(live, ctx):
        await server.render_dom(stub.base + "/", identity_label="xyz")
        return getattr(live, "_ai_guard", False), len(live.ai_pages)

    guard_on, tabs = _run(stub, sc)
    assert tabs == 0 and guard_on is False
