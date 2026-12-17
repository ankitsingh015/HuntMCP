"""B3 in a real Chromium against a loopback stub: identity A fills a profile
form (fill_form mints one canary per field into the ledger, the create
response links the object id), identity B fetches A's profile through a
planted IDOR endpoint in its own window (the response tap records a
cross-tenant lead), an unauthenticated-looking public page renders A's value
inside an HTML attribute (context = attribute), and B's mailbox receives a
notification carrying A's value (mail sweep). A safe twin of the endpoint
(owner check) gives no lead. No body, cookie or password reaches the output."""

import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers"))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers", "browser-mcp"))
sys.path.insert(0, os.path.join(ROOT, "tests", "fixtures"))
sys.path.insert(0, os.path.join(ROOT, "tests", "fixtures", "ui_walk_target"))
sys.path.insert(0, os.path.join(ROOT, "tests"))

import canary_ledger as CL  # noqa: E402
import server  # noqa: E402
from imap_stub import ImapStub, make_mail  # noqa: E402
from test_phase_b_browser import PW_A, PW_B, _run, _setup  # noqa: E402
import ui_walk_grant  # noqa: E402
from ui_walk_app import requires_browser  # noqa: E402

pytestmark = requires_browser


class ProfileApp:
    """POST /api/profile (form) -> JSON {"id"}; GET /api/profiles/<id> returns
    any profile to any caller (planted IDOR); /api/safe/<id> checks the owner;
    /public/<id> renders the name in a title attribute."""

    def __init__(self):
        self.sessions: dict = {}
        self.profiles: dict = {}       # id -> {"owner", "name", "bio"}
        app = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, body, ctype="text/html"):
                b = body.encode()
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def _user(self):
                for part in (self.headers.get("Cookie") or "").split(";"):
                    k, _, v = part.strip().partition("=")
                    if k == "sid" and v in app.sessions:
                        return app.sessions[v]
                return None

            def do_GET(self):
                p = urlsplit(self.path).path
                if p == "/api/me":
                    u = self._user()
                    return self._send(200 if u else 401, json.dumps({"email": u}), "application/json")
                if p == "/profile/edit":
                    return self._send(200, "<html><body><form method=post action=/api/profile>"
                                           "<label>Display name <input name=display_name required></label>"
                                           "<label>Bio <textarea name=bio></textarea></label>"
                                           "<button type=submit>Save</button></form></body></html>")
                if p.startswith("/api/profiles/"):
                    prof = app.profiles.get(p.rsplit("/", 1)[-1])
                    return self._send(200 if prof else 404, json.dumps(prof or {}), "application/json")
                if p.startswith("/api/safe/"):
                    prof = app.profiles.get(p.rsplit("/", 1)[-1])
                    if not prof or prof["owner"] != self._user():
                        return self._send(404, "{}", "application/json")
                    return self._send(200, json.dumps(prof), "application/json")
                if p.startswith("/public/"):
                    prof = app.profiles.get(p.rsplit("/", 1)[-1]) or {}
                    return self._send(200, f'<html><body><div title="{prof.get("name", "")}">card</div></body></html>')
                return self._send(404, "nf")

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                form = dict(parse_qsl(self.rfile.read(n).decode()))
                if urlsplit(self.path).path == "/api/profile":
                    pid = f"p{len(app.profiles) + 1}"
                    app.profiles[pid] = {"owner": self._user(), "name": form.get("display_name", ""),
                                         "bio": form.get("bio", "")}
                    return self._send(201, json.dumps({"id": pid}), "application/json")
                return self._send(404, "nf")

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


@pytest.fixture
def imap():
    s = ImapStub()
    yield s
    s.close()


@pytest.fixture
def app():
    a = ProfileApp()
    yield a
    a.close()


def test_cross_tenant_leak_is_found_from_the_live_windows_and_mail(tmp_path, monkeypatch, imap, app):
    monkeypatch.setenv("HUNTMCP_CASE_DB_PATH", str(tmp_path / "case.db"))
    _setup(tmp_path, monkeypatch, imap, app)
    # A's profile save is a state change on A's own object: granted, as in the Phase B tests
    monkeypatch.setattr(ui_walk_grant, "state_change_granted", lambda host, slug=None: True)

    async def sc(lives):
        await server.observe("a", url=app.base + "/profile/edit")
        fill = await server.fill_form("a")
        a_name = app.profiles["p1"]["name"]
        tok = CL.TOKEN_RE.search(a_name).group(0)
        # B looks at A's profile: the safe endpoint first (no lead), then the IDOR one
        safe = await server.live_request("b", "GET", app.base + "/api/safe/p1")
        idor = await server.live_request("b", "GET", app.base + "/api/profiles/p1")
        await server.observe("b", url=app.base + "/public/p1")
        imap.messages.append(make_mail("base+b@mail.test", body=f"New teammate: {a_name}"))
        leads = server.canary_leads()
        return fill, safe, idor, leads, tok

    fill, safe, idor, leads, tok = _run(app, sc, windows=(("a", True, "base+a@mail.test"),
                                                         ("b", True, "base+b@mail.test")))
    prof = next(iter(app.profiles.values()))
    led = CL.load()
    # one canary per field, both owned by A, object linked from the create response
    toks = [t for t in led if led[t]["identity"] == "a"]
    assert {led[t]["field"] for t in toks} >= {"display_name", "bio"}
    assert len(set(toks)) == len(toks) >= 2
    assert prof["bio"] and CL.TOKEN_RE.search(prof["bio"]).group(0) != tok
    assert led[tok]["object"] == "p1"

    hits = CL.leads()
    kinds = {(h["kind"], h["viewer"], h["source"], h.get("context")) for h in hits if h["token"] == tok}
    assert ("cross-tenant", "b", "browser", None) in kinds                       # IDOR JSON
    assert len([h for h in hits if h["token"] == tok]) == 1      # one lead per (token, viewer, kind)
    assert all(h["viewer"] != "a" for h in hits)                                # A's own echoes are not leads
    assert not [h for h in hits if "/api/safe/" in h["where"]]                   # safe twin: nothing
    first = next(h for h in hits if h["token"] == tok)
    assert "/api/profiles/p1" in first["where"] and first["object"] == "p1" and first.get("hypothesis_id")
    # the bio token is a separate lead; mail to B carrying A's name is deduped
    # against the browser lead (same token, viewer, kind) -- the sweep still ran
    assert "b: 1 message(s) scanned" in leads
    assert "cross-tenant" in leads and "owner=a" in leads and "viewer=b" in leads
    assert "UNTRUSTED-DATA-BEGIN" in leads
    for out in (fill, safe, idor, leads):
        assert PW_A not in out and PW_B not in out
    assert '"owner"' not in leads                                    # no response body in the output


def test_mail_only_leak_is_a_lead(tmp_path, monkeypatch, imap, app):
    """A's value reaches B only by e-mail: the mailbox sweep finds it."""
    monkeypatch.setenv("HUNTMCP_CASE_DB_PATH", str(tmp_path / "case.db"))
    _setup(tmp_path, monkeypatch, imap, app)
    tok = CL.new_token()
    CL.record(tok, "a", "display_name", page=app.base + "/profile/edit")
    imap.messages.append(make_mail("base+b@mail.test", html=f"<p>Invoice for Hunt Tester {tok}</p>"))
    imap.messages.append(make_mail("base+a@mail.test", body=f"Welcome Hunt Tester {tok}"))   # own: no lead
    out = server.canary_leads()
    hits = CL.leads()
    assert [(h["kind"], h["viewer"], h["source"]) for h in hits] == [("cross-tenant", "b", "mail")]
    assert "a: 1 message(s) scanned, 0 new lead(s)" in out and "b: 1 message(s) scanned, 1 new lead(s)" in out
