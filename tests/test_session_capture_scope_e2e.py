"""#155 verification: captured identity data must stay inside the engagement scope,
and an SPA's in-memory Authorization bearer must be captured and be usable by
idor-mcp. Synthetic credentials only; loopback fixture only (*.localhost names
resolve to loopback in Chromium and are NOT scope_guard safe-test hosts).

Layout:
  * unit tests   -- cookie-domain / origin / bearer filtering edge cases, for
                    both write paths (finish_capture and the keep-alive renewal).
  * browser e2e  -- a real Chromium persistent profile warmed with out-of-scope
                    leftovers, a SPA that mints its bearer in JS memory only, the
                    real start_capture/finish_capture, then idor-mcp's owner
                    baseline fed from the captured identity label.

Gaps A-C found while verifying #155 (leading-dot out_of_scope bypass, safe-test-host
leftovers, exact-host Domain= over-drop) are fixed in session_capture and pinned here.
"""

import asyncio
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests", "fixtures", "ui_walk_target"))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers", "idor-mcp"))

import capture_confirm
import engagement_paths
import identity_store
import scope_guard
import session_capture as sc
import session_refresh as sr
from ui_walk_app import requires_browser

# A domain that is NOT in scope_guard.SAFE_TEST_HOSTS (example.com/.net/.org are).
D = "acme-test.io"


def _load(path):
    with open(path) as f:
        return json.load(f)


def _eng(in_scope, out_of_scope=()):
    return scope_guard.Engagement(target=D, in_scope=list(in_scope), out_of_scope=list(out_of_scope))


def _ck(domain, name="n"):
    return {"name": name, "value": "SYNTH", "domain": domain, "path": "/", "httpOnly": False,
            "secure": False, "sameSite": "Lax", "expires": -1}


def _kept_by_capture(domain, eng):
    return bool(sc._filter_cookies_in_scope([_ck(domain)], eng))


def _kept_by_refresh(domain, eng):
    pol = sr.RenewalPolicy(engagement=eng, resolver=lambda h: False)
    return bool(sr._filter_state({"cookies": [_ck(domain)], "origins": []}, pol)["cookies"])


# ------------------------------------------------------------------ unit: cookies

def test_parent_domain_of_in_scope_wildcard_is_dropped():
    # scope *.app.acme-test.io; a cookie for the PARENT .acme-test.io belongs to
    # sibling hosts we are not authorized for
    eng = _eng([f"*.app.{D}"])
    assert not _kept_by_capture(f".{D}", eng)
    assert not _kept_by_refresh(f".{D}", eng)


def test_parent_domain_cookie_kept_when_exact_in_scope_host_is_under_it():
    # Layout seen on a live engagement: hosts listed one by one (apex NOT in scope), the
    # app's session cookie is Domain=.acme-test.io. Dropping it made every
    # capture of that app unauthenticated.
    eng = _eng([f"app.{D}", f"www.{D}"])
    assert _kept_by_capture(f".{D}", eng)
    assert _kept_by_refresh(f".{D}", eng)
    out = sc._filter_storage_state({"cookies": [_ck(f".{D}")], "origins": []}, eng)
    assert [c["domain"] for c in out["cookies"]] == [f".{D}"]


def test_parent_domain_cookie_kept_for_deeper_exact_host():
    eng = _eng([f"api.eu.{D}"])
    assert _kept_by_capture(f".{D}", eng)
    assert _kept_by_capture(f".eu.{D}", eng)


def test_parent_domain_cookie_dropped_when_out_of_scope_covers_the_parent():
    eng = _eng([f"app.{D}"], [f"*.{D}"])
    assert _kept_by_capture(f"app.{D}", eng)  # exact in_scope still wins for the host itself
    assert not _kept_by_capture(f".{D}", eng)
    assert not _kept_by_refresh(f".{D}", eng)
    eng2 = _eng([f"app.{D}"], [D])
    assert not _kept_by_capture(f".{D}", eng2)
    assert not _kept_by_refresh(f".{D}", eng2)


def test_parent_domain_rule_needs_a_leading_dot_and_a_real_parent():
    eng = _eng([f"app.{D}"])
    assert not _kept_by_capture(D, eng)        # host-only cookie for the apex host
    assert not _kept_by_capture(".io", eng)    # TLD-wide cookie
    assert not _kept_by_refresh(".io", eng)
    assert not _kept_by_capture(".other.io", eng)
    assert not _kept_by_capture(f".x{D}", eng)  # suffix but not a parent label


def test_wildcard_scope_keeps_leading_dot_domain_cookie_for_its_own_root():
    eng = _eng([f"*.{D}"])
    assert _kept_by_capture(f".{D}", eng)
    assert _kept_by_capture(f"app.{D}", eng)


@pytest.mark.parametrize("domain", ["accounts.google.com", ".google.com", "github.com", ".github.com",
                                    ".doubleclick.net", "idp.other-corp.com"])
def test_third_party_cookies_dropped(domain):
    eng = _eng([f"app.{D}"])
    assert not _kept_by_capture(domain, eng)
    assert not _kept_by_refresh(domain, eng)


def test_out_of_scope_exact_exclusion_dropped():
    eng = _eng([f"*.{D}"], [f"sso.{D}"])
    assert not _kept_by_capture(f"sso.{D}", eng)
    assert not _kept_by_refresh(f"sso.{D}", eng)


def test_out_of_scope_exclusion_survives_leading_dot_capture():
    eng = _eng([f"*.{D}"], [f"sso.{D}"])
    assert not _kept_by_capture(f".sso.{D}", eng)


def test_out_of_scope_exclusion_survives_leading_dot_refresh():
    # the renewal path already strips the dot (session_refresh._filter_state)
    eng = _eng([f"*.{D}"], [f"sso.{D}"])
    assert not _kept_by_refresh(f".sso.{D}", eng)


def test_exact_in_scope_host_keeps_its_own_domain_cookie_capture():
    assert _kept_by_capture(f".app.{D}", _eng([f"app.{D}"]))


def test_exact_in_scope_host_keeps_its_own_domain_cookie_refresh():
    assert _kept_by_refresh(f".app.{D}", _eng([f"app.{D}"]))


@pytest.mark.parametrize("domain", ["localhost", "127.0.0.1", ".example.com", "example.org"])
def test_safe_test_host_leftovers_not_captured_unless_explicitly_in_scope(domain):
    assert not _kept_by_capture(domain, _eng([f"app.{D}"]))


@pytest.mark.parametrize("domain", ["localhost", "127.0.0.1", ".example.com", "example.org"])
def test_refresh_path_never_keeps_safe_host_leftovers(domain):
    assert not _kept_by_refresh(domain, _eng([f"app.{D}"]))


# ------------------------------------------------------------ unit: origins/bearer

def test_storage_state_origins_filtered():
    eng = _eng([f"app.{D}"], [f"sso.{D}"])
    storage = {"cookies": [_ck(f"app.{D}"), _ck("github.com")],
               "origins": [{"origin": f"https://app.{D}", "localStorage": []},
                           {"origin": "https://github.com", "localStorage": [{"name": "t", "value": "X"}]},
                           {"origin": f"https://sso.{D}", "localStorage": [{"name": "t", "value": "X"}]}]}
    out = sc._filter_storage_state(storage, eng)
    assert [o["origin"] for o in out["origins"]] == [f"https://app.{D}"]
    assert [c["domain"] for c in out["cookies"]] == [f"app.{D}"]


def test_storage_state_drops_localhost_origin_unless_in_scope():
    storage = {"cookies": [], "origins": [{"origin": "http://localhost:3000", "localStorage": [{"name": "t", "value": "X"}]}]}
    assert sc._filter_storage_state(storage, _eng([f"app.{D}"]))["origins"] == []


class _Req:
    def __init__(self, url, auth):
        self.url, self.headers = url, ({"authorization": auth} if auth else {})


def test_bearer_sniffer_records_in_scope_only():
    eng = _eng([f"api.{D}"])
    seen: dict = {}
    sc._record_auth(seen, _Req(f"https://api.{D}/v1/me", "Bearer SYNTH-IN"), eng)
    sc._record_auth(seen, _Req("https://api.thirdparty.com/x", "Bearer SYNTH-OUT"), eng)
    sc._record_auth(seen, _Req(f"https://api.{D}/v1/none", None), eng)
    assert seen == {f"api.{D}": "Bearer SYNTH-IN"}
    assert sc._pick_authorization(seen, eng) == "Bearer SYNTH-IN"


def test_renewal_identity_update_keeps_filtered_cookies_and_bearer(monkeypatch):
    """session_refresh._update_identity persists exactly the (already filtered)
    state it is handed, never re-adding out-of-scope cookies, and keeps the
    bearer the renewal sniffed."""
    eng = _eng([f"app.{D}"])
    pol = sr.RenewalPolicy(engagement=eng, resolver=lambda h: False)
    raw = {"cookies": [_ck(f"app.{D}", "sid"), _ck("github.com", "gh"), _ck(".google.com", "g")], "origins": []}
    filtered = sr._filter_state(raw, pol)
    sr._update_identity("xyz", filtered, "Bearer SYNTH-RENEWED")
    entry = _load(engagement_paths.resolve("secrets/identities.json"))["xyz"]
    assert [c["name"] for c in entry["cookies"]] == ["sid"]
    assert entry["authorization"] == "Bearer SYNTH-RENEWED"


# ----------------------------------------------------------------- browser e2e

PORT_HOLDER: dict = {}
RAW: dict = {}
HITS: list = []  # (host, authorization) of every GET the fixture server saw
_FUTURE = int(time.time()) + 86400  # persistent cookies survive the profile close/reopen
BEARER = "SYNTH-SPA-MEMORY-TOKEN"
OTHER_BEARER = "SYNTH-OOS-TOKEN"

_SPA = """<!doctype html><html><body><div id=o>booting</div><script>
// the bearer lives ONLY in this closure: not a cookie, not localStorage/sessionStorage
(async () => {
  const P = location.port;
  const t = (await (await fetch('/api/login', {method: 'POST'})).json()).access_token;
  const api = await fetch('http://api.localhost:' + P + '/api/orders/1', {headers: {Authorization: 'Bearer ' + t}});
  await fetch('http://other.localhost:' + P + '/ping', {headers: {Authorization: 'Bearer __OTHER__'}}).catch(() => {});
  localStorage.setItem('theme', 'dark');
  document.getElementById('o').textContent = 'done ' + api.status;
})();
</script></body></html>""".replace("__OTHER__", OTHER_BEARER)


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json", extra=None):
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "authorization, content-type")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_OPTIONS(self):
        self._send(204, b"")

    def do_POST(self):
        # in-scope app sets a plain session cookie and mints the bearer
        self._send(200, json.dumps({"access_token": BEARER}),
                   extra={"Set-Cookie": "app_sid=SYNTH-APP-COOKIE; Path=/; Max-Age=86400"})

    def do_GET(self):
        host = (self.headers.get("Host") or "").split(":")[0]
        HITS.append((host, self.headers.get("Authorization")))
        if host == "app.localhost":
            self._send(200, _SPA, "text/html")
        elif host == "api.localhost" and self.path.startswith("/api/orders/"):
            if self.headers.get("Authorization") == f"Bearer {BEARER}":
                self._send(200, json.dumps({"id": 1, "owner": "alice"}))
            else:
                self._send(403, json.dumps({"error": "forbidden"}))
        elif host == "other.localhost" and self.path == "/warm":
            self._send(200, "<script>localStorage.setItem('tp','SYNTH-TP-LS')</script>ok", "text/html",
                       {"Set-Cookie": "tp_sid=SYNTH-TP-COOKIE; Path=/; Max-Age=86400"})
        else:
            self._send(200, "{}")


@pytest.fixture(scope="module")
def server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    PORT_HOLDER["p"] = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv.server_address[1]
    srv.shutdown()
    srv.server_close()


async def _warm_profile(profile_dir, port):
    """Stand-in for the leftovers of earlier, unrelated logins in a reused profile."""
    import browser_launch
    from playwright.async_api import async_playwright

    async with async_playwright() as p:
        ctx = await p.chromium.launch_persistent_context(
            **browser_launch.persistent_context_kwargs(profile_dir, headless=True))
        await ctx.add_cookies([
            {"name": "gh_session", "value": "SYNTH-GH", "domain": "github.com", "path": "/", "expires": _FUTURE},
            {"name": "google_sid", "value": "SYNTH-G", "domain": ".google.com", "path": "/", "expires": _FUTURE},
            {"name": "local_dev", "value": "SYNTH-LOCAL", "domain": "localhost", "path": "/", "expires": _FUTURE},
        ])
        page = await ctx.new_page()
        await page.goto(f"http://other.localhost:{port}/warm")  # out-of-scope cookie + localStorage
        await page.wait_for_function("localStorage.getItem('tp') === 'SYNTH-TP-LS'")
        await page.wait_for_timeout(1500)  # let Chromium flush localStorage to the profile
        await ctx.close()


def _write_token(path, obj):
    with open(path, "w") as f:
        json.dump(obj, f)


def _run_capture(tmp_path, monkeypatch, port):
    """Real start_capture -> real SPA traffic -> real finish_capture. Only the
    window is headless (a display-less runner) and the human gate token is
    written directly, the repo's existing test seam (see test_session_capture_core)."""
    import browser_launch

    prof = str(tmp_path / "prof")
    asyncio.run(_warm_profile(prof, port))
    roster = tmp_path / "ids.yaml"
    roster.write_text("identities:\n  alice:\n    note: t\n    profile_dir: " + prof + "\n")
    monkeypatch.setenv("HUNTMCP_TEST_IDENTITIES", str(roster))
    eng = _eng(["app.localhost", "api.localhost"], ["other.localhost"])
    monkeypatch.setattr(sc, "_load_engagement", lambda: eng)
    monkeypatch.setattr(sc, "enforce", lambda *a, **k: {"ok": True})

    async def launch_headless(profile_dir, timeout_ms=15000):
        from playwright.async_api import async_playwright
        p = await async_playwright().start()
        ctx = await p.chromium.launch_persistent_context(
            **browser_launch.persistent_context_kwargs(profile_dir, headless=True))
        return p, ctx, (ctx.pages[0] if ctx.pages else await ctx.new_page())

    monkeypatch.setattr(sc, "_launch_persistent", launch_headless)

    async def go():
        r = await sc.start_capture("alice", f"http://app.localhost:{port}/")
        assert r.get("status") == "open", r
        live = sc._live_captures[(sc._slug(None), "alice")]
        for _ in range(100):  # wait until the SPA finished (its API call carried the bearer)
            if "api.localhost" in live.auth_by_host and "done" in (await live.page.inner_text("#o")):
                break
            await asyncio.sleep(0.1)
        tp = capture_confirm.confirmation_token_path(live.slug, "alice")
        os.makedirs(os.path.dirname(tp), exist_ok=True)
        _write_token(tp, {"slug": live.slug, "label": "alice", "fingerprint": live.fingerprint, "ts": time.time()})
        # the human also has an unrelated out-of-scope tab open in the capture window
        # (storage_state only reports origins of loaded frames)
        extra = await live.context.new_page()
        await extra.goto(f"http://other.localhost:{port}/warm")
        await extra.wait_for_function("localStorage.getItem('tp') === 'SYNTH-TP-LS'")
        seen_hosts = sorted(live.auth_by_host)
        # non-vacuity: the leftovers really are in the window before filtering
        RAW["names"] = sorted(c["name"] for c in await live.context.cookies())
        RAW["origins"] = sorted(o["origin"] for o in (await live.context.storage_state())["origins"])
        return await sc.finish_capture("alice"), seen_hosts

    out, seen_hosts = asyncio.run(go())
    return out, seen_hosts


@pytest.fixture(scope="module")
def captured(server, tmp_path_factory):
    mp = pytest.MonkeyPatch()
    tmp = tmp_path_factory.mktemp("cap")
    # module-scoped: replicate the autouse engagement isolation by hand
    root = tmp / "engagements"
    (root / "t").mkdir(parents=True)
    ptr = tmp / ".active"
    ptr.write_text("t")
    mp.setattr(engagement_paths, "ACTIVE_POINTER", str(ptr))
    mp.setattr(engagement_paths, "ENGAGEMENTS_ROOT", str(root))
    mp.setenv("HUNTMCP_ACTIVE_POINTER", str(ptr))
    mp.setenv("HUNTMCP_ENGAGEMENTS_ROOT", str(root))
    try:
        out, seen_hosts = _run_capture(tmp, mp, server)
        ident = _load(engagement_paths.resolve("secrets/identities.json"))["alice"]
        sess = _load(engagement_paths.resolve("secrets/sessions/alice.json"))
        yield {"out": out, "seen_hosts": seen_hosts, "ident": ident, "sess": sess,
               "ipath": engagement_paths.resolve("secrets/identities.json"),
               "spath": engagement_paths.resolve("secrets/sessions/alice.json"),
               "headers": identity_store.get_headers("alice"), "port": server}
    finally:
        mp.undo()


@requires_browser
def test_e2e_fixture_is_not_vacuous(captured):
    # the unfiltered window really held the out-of-scope leftovers + the app cookie
    assert {"gh_session", "google_sid", "local_dev", "tp_sid", "app_sid"} <= set(RAW["names"])
    assert any("other.localhost" in o for o in RAW["origins"])


@requires_browser
def test_e2e_bearer_from_js_memory_captured_for_in_scope_api(captured):
    assert captured["out"]["captured"] is True and captured["out"]["has_bearer"] is True
    assert captured["ident"]["authorization"] == f"Bearer {BEARER}"
    assert "api.localhost" in captured["seen_hosts"]


@requires_browser
def test_e2e_bearer_sent_to_out_of_scope_host_not_recorded(captured):
    # non-vacuous: the SPA really did send a bearer to the out-of-scope host
    assert ("other.localhost", f"Bearer {OTHER_BEARER}") in HITS
    assert "other.localhost" not in captured["seen_hosts"]
    assert OTHER_BEARER not in json.dumps(captured["ident"]) + json.dumps(captured["sess"])


@requires_browser
def test_e2e_out_of_scope_cookies_and_origins_not_on_disk(captured):
    names = {c["name"] for c in captured["ident"]["cookies"]}
    assert "app_sid" in names
    assert not names & {"gh_session", "google_sid", "tp_sid"}
    blob = json.dumps(captured["ident"]) + json.dumps(captured["sess"])
    for needle in ("SYNTH-GH", "SYNTH-G\"", "SYNTH-TP-COOKIE", "SYNTH-TP-LS"):
        assert needle not in blob
    assert all("other.localhost" not in o["origin"] for o in captured["sess"]["origins"])
    assert any("app.localhost" in o["origin"] for o in captured["sess"]["origins"])


@requires_browser
def test_e2e_unrelated_localhost_cookie_not_on_disk(captured):
    blob = json.dumps(captured["ident"]) + json.dumps(captured["sess"])
    assert "SYNTH-LOCAL" not in blob


@requires_browser
def test_e2e_files_are_0600(captured):
    for k in ("ipath", "spath"):
        assert oct(os.stat(captured[k]).st_mode)[-3:] == "600"


@requires_browser
def test_e2e_idor_owner_baseline_uses_stored_bearer(captured):
    import idor_sweep

    url = f"http://api.localhost:{captured['port']}/api/orders/{{id}}"
    h = captured["headers"]
    assert h["Authorization"] == f"Bearer {BEARER}"
    # without the bearer the owner's own request is the 403 from the issue
    bare = idor_sweep.check_one_id(url, "1", "GET", {}, {}, None, 5.0)
    assert bare.verdict == "OWNER_BASELINE_FAILED"
    # with the captured identity's headers the baseline succeeds
    v = idor_sweep.check_one_id(url, "1", "GET", h, {"Authorization": "Bearer other"}, None, 5.0)
    assert v.verdict != "OWNER_BASELINE_FAILED", v
