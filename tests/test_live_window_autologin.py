"""PR-B in a real Chromium against a loopback stub: the agent logs a roster
identity in by itself (A3) in a capture window whose login is still in
progress, the password comes from a stub `pass` and never reaches any output,
the login POST passes the state-change guard only after the password was
typed on the login host, and the program's researcher header (decision 8)
rides on AI-tab requests to in-scope hosts only."""

import asyncio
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
from ui_walk_app import requires_browser

pytestmark = requires_browser

SENTINEL_PW = "S3NTINEL_PW_FROM_PASS"

_LOGIN = """<!doctype html><html><head><title>Sign in</title></head><body>
<form method="post" action="/login">
<input aria-label="Email" name="email" type="email">
<input aria-label="Password" name="password" type="password">
<input aria-label="Nickname" name="nick" type="text">
<button type="submit">Sign in</button></form>
<button id="api" onclick="fetch('/api/items',{method:'POST',body:'{}'})">Create</button>
</body></html>"""

_SETTINGS = """<!doctype html><html><head><title>Settings</title></head><body>
<input aria-label="Current password" type="password" id="cur">
<button onclick="document.getElementById('cur').type='text'">Show password</button>
<button onclick="fetch('/api/danger',{method:'POST',body:'{}'})">Do it</button>
</body></html>"""


class _Stub:
    def __init__(self):
        self.posts = []
        self.hdr = []          # (path, has researcher header, has cookie)
        stub = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, body, ctype="text/html", extra=None):
                data = body.encode()
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                for k, v in (extra or {}).items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _note(self):
                stub.hdr.append((self.path, self.headers.get("X-Bug-Bounty"),
                                 "sid=" in (self.headers.get("Cookie") or "")))

            def do_GET(self):
                self._note()
                if self.path.startswith("/login"):
                    return self._send(200, _LOGIN)
                if self.path == "/settings":
                    return self._send(200, _SETTINGS)
                if self.path == "/home":
                    return self._send(200, "<title>Home</title><h1>Welcome</h1>")
                return self._send(200, "<title>x</title>")

            def do_POST(self):
                self._note()
                n = int(self.headers.get("Content-Length") or 0)
                stub.posts.append((self.path, self.rfile.read(n).decode()))
                if self.path == "/login":
                    return self._send(302, "", extra={"Location": "/home", "Set-Cookie": "sid=new; Path=/"})
                return self._send(201, "{}", "application/json")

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
def _env(monkeypatch, tmp_path):
    session_capture._live_captures.clear()
    monkeypatch.setattr(LW.session_refresh, "notify", lambda t, b: None)

    async def no_pace():
        return None

    monkeypatch.setattr(LW, "_pace", no_pace)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "pass").write_text("#!/bin/sh\n[ \"$1\" = show ] && [ \"$2\" = huntmcp/xyz ] || exit 3\n"
                                 f"echo '{SENTINEL_PW}'\n")
    (bindir / "pass").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    roster = tmp_path / "ids.yaml"
    roster.write_text("identities:\n  xyz:\n    note: t\n    profile_dir: " + str(tmp_path / "p") +
                      "\n    password_ref: pass:huntmcp/xyz\n")
    monkeypatch.setenv("HUNTMCP_TEST_IDENTITIES", str(roster))
    yield
    session_capture._live_captures.clear()


def _run(stub, scenario, saved=False, login_path="/login", in_scope=("127.0.0.1",)):
    from browser_launch import launch_kwargs
    from playwright.async_api import async_playwright

    async def main():
        async with async_playwright() as p:
            kw = launch_kwargs()
            kw["args"] = [*kw.get("args", []), "--host-resolver-rules=MAP oos.test 127.0.0.1"]
            browser = await p.chromium.launch(**kw)
            ctx = await browser.new_context()
            await ctx.add_cookies([{"name": "sid", "value": "old", "url": stub.base}])
            eng = scope_guard.Engagement(target=in_scope[0], in_scope=list(in_scope))
            slug = engagement_paths.get_active_target() or "default"
            live = session_capture._LiveCapture(None, ctx, None, "fp", {}, eng, stub.base + login_path,
                                                slug, "xyz", 0.0, saved=saved)
            session_capture._live_captures[(slug, "xyz")] = live
            try:
                return await scenario(live, ctx)
            finally:
                await browser.close()

    return asyncio.run(main())


def _ref(tree: str, needle: str) -> str:
    for line in tree.splitlines():
        if needle in line and "[ref=" in line:
            return line.split("[ref=", 1)[1].split("]", 1)[0]
    raise AssertionError(f"{needle!r} not in tree:\n{tree}")


def test_agent_logs_in_itself_during_capture_and_password_never_shown(stub):
    async def sc(live, ctx):
        outs = []
        tree = await server.observe("xyz", url=stub.base + "/login")
        outs.append(tree)
        outs.append(await server.act("xyz", "type", ref=_ref(tree, 'textbox "Email"'), value="xyz@t.io"))
        typed = await server.act("xyz", "type", ref=_ref(tree, 'textbox "Password"'), secret_ref="password")
        outs.append(typed)
        outs.append(await server.act("xyz", "click", ref=_ref(typed, 'button "Sign in"')))
        return outs, live.agent_page.url

    outs, url = _run(stub, sc, saved=False)
    blob = "\n".join(outs)
    assert "typed xyz's roster password into" in blob
    assert SENTINEL_PW not in blob                       # never in any tool output
    assert [p for p, _ in stub.posts] == ["/login"]       # the login POST went through
    assert f"password={SENTINEL_PW}" in stub.posts[0][1]  # ... with the real value typed
    assert url.endswith("/home")


def test_secret_ref_refuses_non_password_fields_and_value_mix(stub):
    async def sc(live, ctx):
        tree = await server.observe("xyz", url=stub.base + "/login")
        nick = await server.act("xyz", "type", ref=_ref(tree, 'textbox "Nickname"'), secret_ref="password")
        both = await server.act("xyz", "type", ref=_ref(tree, 'textbox "Password"'), value="x",
                                secret_ref="password")
        other = await server.act("xyz", "type", ref=_ref(tree, 'textbox "Password"'), secret_ref="token")
        click = await server.act("xyz", "click", ref=_ref(tree, 'textbox "Password"'), secret_ref="password")
        return nick, both, other, click

    for out in _run(stub, sc):
        assert out.startswith("Error:"), out
        assert SENTINEL_PW not in out


def test_secret_ref_refused_off_the_login_host(stub):
    """oos.test is not one of xyz's login hosts: the password is never typed there."""
    async def sc(live, ctx):
        page = await LW.agent_tab(live)
        await page.goto(f"http://oos.test:{stub.port}/login")
        tree = await server.observe("xyz")
        return await server.act("xyz", "type", ref=_ref(tree, 'textbox "Password"'), secret_ref="password"), \
            await page.input_value("input[type=password]")

    out, value = _run(stub, sc)
    assert out.startswith("Error: refused") and "not a login host" in out
    assert value == ""


def test_login_arming_is_host_and_time_bound(stub, monkeypatch):
    async def sc(live, ctx):
        tree = await server.observe("xyz", url=stub.base + "/login")
        held = await server.act("xyz", "click", ref=_ref(tree, 'button "Create"'))   # not armed: held
        await server.act("xyz", "type", ref=_ref(tree, 'textbox "Password"'), secret_ref="password")
        assert live.login_armed                                                    # armed now ...
        live.login_armed = {h: 0.0 for h in live.login_armed}                      # ... 60 s later
        tree = await server.observe("xyz")
        expired = await server.act("xyz", "click", ref=_ref(tree, 'button "Create"'))
        return held, expired

    held, expired = _run(stub, sc)
    assert "Held back" in held and "Held back" in expired
    assert stub.posts == []


def test_research_header_on_in_scope_ai_requests_only(stub, monkeypatch):
    eng_yaml = engagement_paths.resolve("engagement.yaml")
    os.makedirs(os.path.dirname(eng_yaml), exist_ok=True)
    with open(eng_yaml, "w") as f:
        f.write("target: 127.0.0.1\nin_scope:\n  - 127.0.0.1\n"
                "scan_header_name: X-Bug-Bounty\nscan_header_value: h1-tester\n")

    async def sc(live, ctx):
        await server.observe("xyz", url=stub.base + "/home")
        r = await server.live_request("xyz", "GET", stub.base + "/api/check")
        page = await LW.agent_tab(live)
        await page.goto(f"http://oos.test:{stub.port}/elsewhere")
        human = await ctx.new_page()
        await human.goto(stub.base + "/human")
        return r

    r = _run(stub, sc, saved=True)
    assert r.startswith("HTTP 200")
    seen = {path: (hdr, cookie) for path, hdr, cookie in stub.hdr}
    assert seen["/home"] == ("h1-tester", True)          # header added, cookie kept
    assert seen["/api/check"] == ("h1-tester", True)     # Window-Repeater too
    assert seen["/elsewhere"][0] is None                 # out of scope: never sent
    assert seen["/human"][0] is None                     # the human's tab is untouched


def test_live_request_still_needs_a_saved_window(stub):
    async def sc(live, ctx):
        return await server.live_request("xyz", "GET", stub.base + "/home")

    assert _run(stub, sc, saved=False).startswith("Error: no open, saved capture window")


def test_password_on_a_non_login_page_of_a_saved_window_does_not_arm(stub):
    """A 'confirm your password' field in settings must not unlock state change."""
    async def sc(live, ctx):
        tree = await server.observe("xyz", url=stub.base + "/settings")
        typed = await server.act("xyz", "type", ref=_ref(tree, 'textbox "Current password"'),
                                 secret_ref="password")
        done = await server.act("xyz", "click", ref=_ref(typed, 'button "Do it"'))
        return typed, done

    typed, done = _run(stub, sc, saved=True)
    assert "Not a login page" in typed
    assert "Held back" in done and stub.posts == []


def test_show_password_toggle_and_screenshot_never_reveal_it(stub):
    async def sc(live, ctx):
        tree = await server.observe("xyz", url=stub.base + "/settings")
        await server.act("xyz", "type", ref=_ref(tree, 'textbox "Current password"'), secret_ref="password")
        shown = await server.act("xyz", "click", ref=_ref(tree, 'button "Show password"'), screenshot=True)
        return shown, await live.agent_page.get_attribute("#cur", "type")

    shown, typ = _run(stub, sc, saved=True)
    assert typ == "text"                                   # the page now shows it in clear ...
    assert SENTINEL_PW not in shown and "[MASKED]" in shown  # ... but no tool output does
    assert "Screenshot skipped" in shown


def test_loopback_capture_login_url_is_not_a_password_destination(stub):
    """127.0.0.1 is reachable via scope_guard's safe-test-host shortcut but is
    not explicitly in scope: an agent-run local page must not get the password."""
    async def sc(live, ctx):
        tree = await server.observe("xyz", url=stub.base + "/login")
        return await server.act("xyz", "type", ref=_ref(tree, 'textbox "Password"'), secret_ref="password")

    out = _run(stub, sc, in_scope=("target.example",))
    assert out.startswith("Error: refused") and "not a login host" in out


def test_login_arm_is_consumed(stub):
    async def sc(live, ctx):
        tree = await server.observe("xyz", url=stub.base + "/login")
        await server.act("xyz", "type", ref=_ref(tree, 'textbox "Password"'), secret_ref="password")
        outs = []
        for _ in range(5):
            outs.append(await server.act("xyz", "click", ref=_ref(tree, 'button "Create"')))
            await asyncio.sleep(0.3)
        return outs

    outs = _run(stub, sc)
    assert len(stub.posts) == 3                          # LOGIN_ARM_MAX_REQUESTS, then held again
    assert "Held back" in outs[-1]


def test_refs_after_a_navigation_work(stub):
    """Playwright prefixes refs with f<N> once the tab navigated to a new
    document (found by the real headed run): act must accept them."""
    async def sc(live, ctx):
        await server.observe("xyz", url=stub.base + "/login")
        tree = await server.observe("xyz", url=stub.base + "/settings")
        ref = _ref(tree, 'textbox "Current password"')
        return ref, await server.act("xyz", "type", ref=ref, secret_ref="password")

    ref, out = _run(stub, sc, saved=True)
    assert ref.startswith("f") and "typed xyz's roster password" in out


def test_login_allowance_ends_when_the_login_redirects_into_the_app(stub):
    """Found by the real headed run: after a successful login the leftover
    allowance must not let an app POST through without the grant."""
    async def sc(live, ctx):
        tree = await server.observe("xyz", url=stub.base + "/login")
        typed = await server.act("xyz", "type", ref=_ref(tree, 'textbox "Password"'), secret_ref="password")
        await server.act("xyz", "click", ref=_ref(typed, 'button "Sign in"'))       # -> /home: disarmed
        tree = await server.observe("xyz", url=stub.base + "/settings")
        return await server.act("xyz", "click", ref=_ref(tree, 'button "Do it"')), dict(live.login_armed)

    out, armed = _run(stub, sc, saved=False)
    assert [p for p, _ in stub.posts] == ["/login"]
    assert "Held back" in out and armed == {}
