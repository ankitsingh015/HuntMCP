"""Loopback stub app for Phase B (B1 fill_form, B2 provision, B6 reset battery).

Mail goes into an ImapStub (tests/fixtures/imap_stub.py). Two modes:
  vulnerable=True  -- reset link built from X-Forwarded-Host / Host, token in
                      the reset response, old tokens stay valid, a used token
                      stays valid, the reset page leaks the token to
                      thirdparty.test (an <img> with the token in its URL).
  vulnerable=False -- link from the configured base, newest token only,
                      single use, no leak.
Sign-up: /signup (email, password x2, name, username >= 12 chars checked
SERVER-side with aria-invalid + aria-describedby, country <select> with a
placeholder, required terms checkbox) -> /signup/verify (one-time code from
the mail) -> cookie sid -> /home. /api/me = whoami JSON.
Invite: /team/invite (logged in) -> mail /join?t=<token> -> /join form.
"""

from __future__ import annotations

import html
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlsplit

from imap_stub import make_mail

_PAGE = "<!doctype html><html><head><meta charset='utf-8'><title>{t}</title></head><body>{b}</body></html>"


class PhaseBApp:
    def __init__(self, imap, vulnerable: bool = True):
        self.imap = imap
        self.vulnerable = vulnerable
        self.users: dict = {}          # email -> {"password", "username", "verified"}
        self.pending: dict = {}        # email -> code
        self.sessions: dict = {}       # sid -> email
        self.reset_tokens: list = []   # [(token, email, used)]
        self.invites: dict = {}        # token -> email
        self.log: list = []            # (method, host header, path)
        self.thirdparty: list = []     # paths requested on thirdparty.test
        app = self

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

            def _redirect(self, loc, cookie=None):
                extra = {"Location": loc}
                if cookie:
                    extra["Set-Cookie"] = cookie
                self._send(303, "", extra=extra)

            def _form(self):
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n).decode()
                return {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}

            def _user(self):
                for part in (self.headers.get("Cookie") or "").split(";"):
                    k, _, v = part.strip().partition("=")
                    if k == "sid" and v in app.sessions:
                        return app.sessions[v]
                return None

            def _host(self):
                return (self.headers.get("Host") or "").split(":")[0]

            def do_GET(self):
                u = urlsplit(self.path)
                q = {k: v[0] for k, v in parse_qs(u.query).items()}
                app.log.append(("GET", self.headers.get("Host"), u.path))
                if self._host() == "thirdparty.test":
                    app.thirdparty.append(self.path)
                    return self._send(200, "", "image/gif")
                if u.path == "/signup":
                    return self._send(200, app.signup_page())
                if u.path == "/signup/verify":
                    return self._send(200, _PAGE.format(t="Verify", b=(
                        "<form method=post action=/signup/verify><label>Verification code "
                        "<input name=code autocomplete=one-time-code required></label>"
                        "<input type=hidden name=email value='" + html.escape(q.get("e", "")) + "'>"
                        "<button type=submit>Verify</button></form>")))
                if u.path == "/home":
                    who = self._user()
                    return self._send(200, _PAGE.format(t="Home", b=f"<h1>Welcome {html.escape(who or 'guest')}</h1>"
                                                                    "<form><input type=search name=q></form>"))
                if u.path == "/api/me":
                    who = self._user()
                    if not who:
                        return self._send(401, '{"error":"no"}', "application/json")
                    return self._send(200, '{"user":{"email":"%s","id":"u1"}}' % who, "application/json")
                if u.path == "/team/invite":
                    return self._send(200, _PAGE.format(t="Invite", b=(
                        "<form method=post action=/team/invite><label>Email <input type=email name=invitee "
                        "required></label><button type=submit>Send invite</button></form>")))
                if u.path == "/join":
                    if q.get("t") not in app.invites:
                        return self._send(404, "bad invite")
                    return self._send(200, _PAGE.format(t="Join", b=(
                        "<form method=post action=/join><input type=hidden name=t value='" + q["t"] + "'>"
                        "<label>Full name <input name=full_name required></label>"
                        "<label>Password <input type=password name=password required minlength=8></label>"
                        "<button type=submit>Join team</button></form>")))
                if u.path == "/spa-note":
                    return self._send(200, _PAGE.format(t="Notes", b=(
                        "<form id=f><label>Note <input name=note required></label>"
                        "<button type=submit>Save note</button></form><p id=st></p><script>"
                        "f.onsubmit=(e)=>{e.preventDefault();fetch('/api/note',{method:'POST',"
                        "body:new FormData(f)}).then(()=>{f.reset();st.textContent='Saved';});};</script>")))
                if u.path == "/login":
                    return self._send(200, _PAGE.format(t="Sign in", b=(
                        "<form method=post action=/login><input type=email name=email>"
                        "<input type=password name=password><button>Sign in</button></form>")))
                if u.path == "/forgot":
                    return self._send(200, _PAGE.format(t="Forgot", b=(
                        "<form method=post action=/forgot><label>Email <input type=email name=email required>"
                        "</label><button type=submit>Send reset link</button></form>")))
                if u.path == "/reset":
                    tok = q.get("t", "")
                    if not app.token_valid(tok):
                        return self._send(400, _PAGE.format(t="Reset", b="<p>This link has expired.</p>"))
                    leak = (f"<img src='http://thirdparty.test:{app.port}/pixel?ref={tok}'>" if app.vulnerable else "")
                    return self._send(200, _PAGE.format(t="Reset", b=(
                        "<form method=post action=/reset><input type=hidden name=t value='" + tok + "'>"
                        "<label>New password <input type=password name=p1 required minlength=8></label>"
                        "<label>Confirm password <input type=password name=p2 required minlength=8></label>"
                        "<button type=submit>Set password</button></form>" + leak)))
                return self._send(404, "nope")

            def do_POST(self):
                u = urlsplit(self.path)
                app.log.append(("POST", self.headers.get("Host"), u.path))
                f = self._form()
                if u.path == "/signup":
                    errs = {}
                    if len(f.get("username", "")) < 12:
                        errs["username"] = "Username must be at least 12 characters"
                    if f.get("password") != f.get("password2"):
                        errs["password2"] = "Passwords do not match"
                    if errs:
                        return self._send(422, app.signup_page(errs, f))
                    email = f["email"]
                    code = f"{secrets.randbelow(900000) + 100000}"
                    app.users[email] = {"password": f["password"], "username": f["username"], "verified": False}
                    app.pending[email] = code
                    app.mail(email, f"(c) 2026 Stub Inc.\nYour verification code is {code}.")
                    return self._redirect(f"/signup/verify?e={quote(email)}")
                if u.path == "/api/note":
                    return self._send(201, "{}", "application/json")
                if u.path == "/signup/verify":
                    email = f.get("email", "")
                    if app.pending.get(email) and app.pending[email] == f.get("code"):
                        app.users[email]["verified"] = True
                        sid = secrets.token_hex(8)
                        app.sessions[sid] = email
                        return self._redirect("/home", f"sid={sid}; Path=/")
                    return self._send(422, "<p role=alert>Wrong code</p>")
                if u.path == "/team/invite":
                    if not self._user():
                        return self._send(401, "login first")
                    tok = secrets.token_hex(16)
                    app.invites[tok] = f["invitee"]
                    app.mail(f["invitee"], f"You are invited: http://127.0.0.1:{app.port}/join?t={tok}")
                    return self._send(200, _PAGE.format(t="Sent", b="<p>Invite sent</p>"))
                if u.path == "/join":
                    email = app.invites.get(f.get("t", ""))
                    if not email:
                        return self._send(400, "bad")
                    app.users[email] = {"password": f["password"], "username": f.get("full_name"), "verified": True}
                    sid = secrets.token_hex(8)
                    app.sessions[sid] = email
                    return self._redirect("/home", f"sid={sid}; Path=/")
                if u.path == "/forgot":
                    email = f.get("email", "")
                    tok = secrets.token_hex(16)
                    if not app.vulnerable:
                        app.reset_tokens = [(t, e, True) if e == email else (t, e, used)
                                            for t, e, used in app.reset_tokens]
                    app.reset_tokens.append((tok, email, False))
                    host = (self.headers.get("X-Forwarded-Host") or self.headers.get("Host")) if app.vulnerable \
                        else f"127.0.0.1:{app.port}"
                    app.mail(email, f"Reset your password: http://{host}/reset?t={tok}")
                    body = "<p>If the account exists, a link was sent.</p>"
                    if app.vulnerable:
                        body += f"<!-- debug {tok} -->"
                    return self._send(200, _PAGE.format(t="Sent", b=body))
                if u.path == "/reset":
                    tok = f.get("t", "")
                    hit = next((r for r in app.reset_tokens if r[0] == tok), None)
                    if not app.token_valid(tok) or f.get("p1") != f.get("p2"):
                        return self._send(400, "<p role=alert>Invalid</p>")
                    app.users.setdefault(hit[1], {})["password"] = f["p1"]
                    if not app.vulnerable:
                        app.reset_tokens = [(t, e, True) if e == hit[1] else (t, e, u_)
                                            for t, e, u_ in app.reset_tokens]
                    return self._redirect("/login?reset=1")
                return self._send(404, "nope")

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.httpd.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def token_valid(self, tok: str) -> bool:
        return any(t == tok and not used for t, _e, used in self.reset_tokens)

    def mail(self, to: str, body: str) -> None:
        self.imap.messages.append(make_mail(to, body))

    def signup_page(self, errs=None, f=None) -> str:
        errs, f = errs or {}, f or {}

        def err(name):
            if name not in errs:
                return "", ""
            return (f" aria-invalid=true aria-describedby={name}-err",
                    f"<span id={name}-err class=error>{errs[name]}</span>")

        ua, ue = err("username")
        pa, pe = err("password2")
        return _PAGE.format(t="Sign up", b=(
            "<form method=post action=/signup>"
            "<label>Email <input type=email name=email required value='" + html.escape(f.get("email", "")) + "'></label>"
            "<label>Password <input type=password name=password required minlength=8></label>"
            f"<label>Confirm password <input type=password name=password2 required{pa}></label>{pe}"
            "<label>First name <input name=first_name required></label>"
            f"<label>Username <input name=username required{ua}></label>{ue}"
            "<label>Country <select name=country required><option value=''>Choose...</option>"
            "<option value=in>India</option><option value=us>USA</option></select></label>"
            "<label><input type=checkbox name=terms required> I accept the terms</label>"
            "<label><input type=checkbox name=news> Newsletter</label>"
            "<button type=submit>Create account</button></form>"))

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()
