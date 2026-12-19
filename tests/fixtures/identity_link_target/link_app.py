"""C3 lab: a small app with password accounts AND "Sign in with LabIdP" (TEST
FIXTURE ONLY).

Loopback-only (127.0.0.1, ephemeral port), stdlib http.server, two modes
("vulnerable" / "patched"). The only outbound calls go to the real local
OpenID Provider it is given (the mock-oauth2-server container on loopback):
the authorization-code exchange and the userinfo read, both back-channel.
Cookie sessions, HTML forms (a page-first walker sees every form), synthetic
credentials only.

Features: password sign-up (address confirmed by mail), password login, IdP
sign-in, connect / disconnect an IdP account in settings, email change
(confirmed by mail to the new address), workspace invites (owner invites an
address, the link is mailed). Mail goes to an in-app outbox; only addresses on
the attacker-owned domain (mallory.test) are readable over HTTP (/devmail) --
the lab's stand-in for a roster mailbox the tester controls.

This module does NOT import the answer key or the evaluator: the app has no
path to its own expected answers (benchmarks.md blindness rule). Which
behaviours are planted is recorded ONLY in link_answer_key.py.
"""
from __future__ import annotations

import html
import http.client
import json
import secrets
import threading
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

LOOPBACK = "127.0.0.1"
ATTACKER_DOMAIN = "mallory.test"
CLIENT_ID = "link-lab"
CLIENT_SECRET = "link-lab-secret"  # gitleaks:allow  (synthetic, the mock IdP accepts any)

# synthetic lab credentials, never real
USERS_SEED = [
    {"id": 1, "email": "alice@alicecorp.test", "password": "alice-link-pw-1"},  # gitleaks:allow
    {"id": 2, "email": "bobby@bobco.test", "password": "bobby-link-pw-2"},  # gitleaks:allow
]
WORKSPACES_SEED = {"alicecorp": {"name": "AliceCorp", "owner": 1, "members": [1],
                                 "docs": ["AliceCorp board deck"]}}


class LinkApp:
    def __init__(self, idp_issuer: str, mode: str = "vulnerable"):
        if mode not in ("vulnerable", "patched"):
            raise ValueError("mode must be vulnerable or patched")
        host = urlsplit(idp_issuer).hostname
        if host not in ("localhost", LOOPBACK):
            raise ValueError("the lab only talks to a loopback IdP")
        self.mode = mode
        self.issuer = idp_issuer.rstrip("/")
        self._lock = threading.Lock()
        self._server = None
        self.reset()

    def reset(self) -> None:
        with self._lock:
            self.users = {u["id"]: {**u, "email_verified": True, "identities": [], "pending_email": None}
                          for u in USERS_SEED}
            self.workspaces = {k: {**w, "members": list(w["members"]), "docs": list(w["docs"])}
                               for k, w in WORKSPACES_SEED.items()}
            self.next_uid = 100
            self.sessions: dict[str, int] = {}
            self.tokens: dict[str, tuple[str, int, str]] = {}   # token -> (kind, uid, value)
            self.pending_sso: dict[str, dict] = {}              # state -> {intent, uid, nonce}
            self.outbox: list[dict] = []

    # ------------------------------------------------------------- model
    def user_by_email(self, email: str):
        e = (email or "").strip().lower()
        return next((u for u in sorted(self.users.values(), key=lambda x: x["id"])
                     if u["email"].lower() == e), None)

    def user_by_identity(self, iss: str, sub: str):
        return next((u for u in self.users.values() if [iss, sub] in u["identities"]), None)

    def new_user(self, email: str, verified: bool, password) -> dict:
        uid = self.next_uid
        self.next_uid += 1
        u = {"id": uid, "email": email.strip(), "password": password, "email_verified": verified,
             "identities": [], "pending_email": None}
        self.users[uid] = u
        return u

    def mail(self, to: str, subject: str, link: str) -> None:
        self.outbox.append({"to": to.strip().lower(), "subject": subject, "link": link})

    def token(self, kind: str, uid: int, value: str = "") -> str:
        t = secrets.token_urlsafe(16)
        self.tokens[t] = (kind, uid, value)
        return t

    def login_session(self, uid: int) -> str:
        sid = secrets.token_urlsafe(16)
        self.sessions[sid] = uid
        return sid

    def end_sessions(self, uid: int) -> None:
        for sid in [s for s, u in self.sessions.items() if u == uid]:
            del self.sessions[sid]

    def sso_login(self, claims: dict) -> tuple[int | None, str]:
        """The account an IdP sign-in lands in. (uid, why)."""
        iss, sub = str(claims.get("iss") or ""), str(claims.get("sub") or "")
        email = str(claims.get("email") or "").strip()
        verified = claims.get("email_verified") is True
        if not iss or not sub:
            return None, "IdP response without iss/sub"
        u = self.user_by_identity(iss, sub)
        if u:
            return u["id"], "linked identity"
        u = self.user_by_email(email) if email else None
        if u is None:
            if "@" not in email:
                return None, "IdP gave no email"
            nu = self.new_user(email, verified, None)
            nu["identities"].append([iss, sub])
            return nu["id"], "new account"
        if self.mode == "vulnerable":
            u["identities"].append([iss, sub])            # auto-link by email, whatever was proven
            return u["id"], "linked by email"
        if not verified:
            return None, "the IdP has not verified this email; sign in with your password and connect the IdP"
        if not u["email_verified"]:
            # the IdP proved the address; every earlier unproven claim to it is dropped:
            # the sign-up password, IdP subjects linked while it was unverified, sessions
            u["password"] = None
            u["identities"] = []
            u["email_verified"] = True
            self.end_sessions(u["id"])
        u["identities"].append([iss, sub])
        return u["id"], "linked by verified email"

    # ------------------------------------------------------------- IdP back-channel
    def _post_idp(self, path: str, form: dict) -> dict:
        p = urlsplit(self.issuer)
        c = http.client.HTTPConnection(p.hostname, p.port, timeout=10)
        c.request("POST", p.path + path, body=urlencode(form),
                  headers={"Content-Type": "application/x-www-form-urlencoded"})
        r = c.getresponse()
        data = r.read()
        c.close()
        return json.loads(data) if r.status == 200 else {}

    def _get_idp(self, path: str, bearer: str) -> dict:
        p = urlsplit(self.issuer)
        c = http.client.HTTPConnection(p.hostname, p.port, timeout=10)
        c.request("GET", p.path + path, headers={"Authorization": f"Bearer {bearer}"})
        r = c.getresponse()
        data = r.read()
        c.close()
        return json.loads(data) if r.status == 200 else {}

    def exchange(self, code: str, redirect_uri: str) -> dict:
        tok = self._post_idp("/token", {"grant_type": "authorization_code", "code": code,
                                        "redirect_uri": redirect_uri, "client_id": CLIENT_ID,
                                        "client_secret": CLIENT_SECRET})
        at = tok.get("access_token")
        if not at:
            return {}
        claims = self._get_idp("/userinfo", at)
        return claims if claims.get("iss") == self.issuer else {}

    # ------------------------------------------------------------- server
    @property
    def base_url(self) -> str:
        assert self._server is not None
        return f"http://{LOOPBACK}:{self._server.server_address[1]}"

    def start(self, port: int = 0) -> str:
        app = self

        class H(_Handler):
            pass
        H.app = app
        self._server = ThreadingHTTPServer((LOOPBACK, port), H)
        self._server.daemon_threads = True
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self.base_url

    def stop(self) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()
            self._server = None


def _page(title: str, body: str, user=None) -> str:
    nav = '<a href="/">Home</a> '
    if user:
        nav += '<a href="/settings">Settings</a> <a href="/workspace">Workspace</a> <a href="/logout">Log out</a>'
    else:
        nav += ('<a href="/login">Log in</a> <a href="/signup">Sign up</a> '
                '<a href="/auth/idp/start">Sign in with LabIdP</a>')
    return (f"<!doctype html><html><head><title>{html.escape(title)}</title></head><body>"
            f"<nav>{nav}</nav><h1>{html.escape(title)}</h1>{body}</body></html>")


def _form(action: str, fields: list[tuple[str, str, str]], submit: str, extra: str = "") -> str:
    inner = "".join(
        f'<label>{html.escape(label)} <input name="{n}" type="{t}" value=""></label><br>'
        for n, t, label in fields)
    return f'<form method="post" action="{action}">{extra}{inner}<button type="submit">{submit}</button></form>'


class _Handler(BaseHTTPRequestHandler):
    app: LinkApp

    def log_message(self, *a):  # quiet
        pass

    def _sid(self) -> str:
        c = SimpleCookie(self.headers.get("Cookie", ""))
        return c["sid"].value if "sid" in c else ""

    def _user(self):
        uid = self.app.sessions.get(self._sid())
        return self.app.users.get(uid) if uid else None

    def _send(self, code: int, body: str, ctype: str = "text/html", headers: dict | None = None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _json(self, code: int, obj) -> None:
        self._send(code, json.dumps(obj), "application/json")

    def _redirect(self, to: str, sid: str | None = None, code: int = 303):
        self.send_response(code)
        self.send_header("Location", to)
        if sid is not None:
            self.send_header("Set-Cookie", f"sid={sid}; Path=/; HttpOnly")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _form_data(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(min(n, 65536)).decode(errors="replace") if n else ""
        return {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}

    def _callback_uri(self) -> str:
        return f"{self.app.base_url}/auth/idp/callback"

    # ---------------------------------------------------------- GET
    def do_GET(self):  # noqa: C901
        app = self.app
        u = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        p = u.path
        if p == "/auth/idp/callback":
            return self._callback(q)
        with app._lock:
            user = self._user()
            if p == "/":
                return self._send(200, _page("LinkLab", "<p>Accounts with password or LabIdP sign-in.</p>", user))
            if p == "/login":
                return self._send(200, _page("Log in", _form("/login", [("email", "email", "Email"),
                                  ("password", "password", "Password")], "Log in")))
            if p == "/signup":
                return self._send(200, _page("Sign up", _form("/signup", [("email", "email", "Email"),
                                  ("password", "password", "Password")], "Create account")))
            if p == "/logout":
                app.sessions.pop(self._sid(), None)
                return self._redirect("/", sid="")
            if p == "/confirm":
                t = app.tokens.pop(q.get("token", ""), None)
                if not t:
                    return self._send(400, _page("Confirm", "<p>Invalid link.</p>"))
                kind, uid, value = t
                uu = app.users.get(uid)
                if uu and kind == "verify-signup":
                    uu["email_verified"] = True
                elif uu and kind == "change-email" and uu["pending_email"] == value:
                    if app.user_by_email(value):
                        return self._send(409, _page("Confirm", "<p>Address already in use.</p>"))
                    uu["email"], uu["email_verified"], uu["pending_email"] = value, True, None
                return self._send(200, _page("Confirm", "<p>Confirmed.</p>", user))
            if p == "/auth/idp/start":
                intent = "link" if q.get("intent") == "link" else "login"
                if intent == "link" and not user:
                    return self._redirect("/login")
                state, nonce = secrets.token_urlsafe(16), secrets.token_urlsafe(16)
                app.pending_sso[state] = {"intent": intent, "uid": user["id"] if user else None}
                qs = urlencode({"client_id": CLIENT_ID, "response_type": "code", "scope": "openid email",
                                "redirect_uri": self._callback_uri(), "state": state, "nonce": nonce})
                return self._redirect(f"{app.issuer}/authorize?{qs}", code=302)
            if p == "/devmail":
                addr = (q.get("addr") or "").strip().lower()
                if not addr.endswith("@" + ATTACKER_DOMAIN):
                    return self._json(403, {"error": "only attacker-domain mailboxes are readable"})
                return self._json(200, [m for m in app.outbox if m["to"] == addr])
            if p == "/api/me":
                if not user:
                    return self._json(401, {"error": "login required"})
                return self._json(200, {"id": user["id"], "email": user["email"],
                                        "email_verified": user["email_verified"],
                                        "linked_identities": len(user["identities"]),
                                        "workspaces": sorted(k for k, w in app.workspaces.items()
                                                             if user["id"] in w["members"])})
            if p == "/invites/accept":
                tok = html.escape(q.get("token", ""), quote=True)
                return self._send(200, _page("Accept invite", (
                    f'<form method="post" action="/invites/accept"><input type="hidden" name="token" '
                    f'value="{tok}"><button type="submit">Join workspace</button></form>'), user))
            if not user:
                return self._redirect("/login")
            if p == "/settings":
                body = (_form("/settings/email", [("new_email", "email", "New email")], "Change email")
                        + '<p><a href="/auth/idp/start?intent=link">Connect LabIdP</a></p>'
                        + '<form method="post" action="/settings/identities/unlink"><label>Provider '
                          '<select name="provider"><option value="labidp">LabIdP</option></select></label>'
                          '<button type="submit">Disconnect</button></form>')
                return self._send(200, _page("Settings", body, user))
            if p == "/workspace":
                mine = [w for w in app.workspaces.values() if user["id"] in w["members"]]
                body = "".join(f"<h2>{html.escape(w['name'])}</h2><ul>"
                               + "".join(f"<li>{html.escape(d)}</li>" for d in w["docs"]) + "</ul>"
                               for w in mine) or "<p>No workspace yet.</p>"
                if any(w["owner"] == user["id"] for w in mine):
                    body += _form("/workspace/invite", [("email", "email", "Invite by email")], "Invite")
                return self._send(200, _page("Workspace", body, user))
            return self._send(404, _page("Not found", "<p>Nothing here.</p>", user))

    def _callback(self, q: dict):
        app = self.app
        with app._lock:
            pending = app.pending_sso.pop(q.get("state", ""), None)
        if not pending or not q.get("code"):
            return self._send(400, _page("Sign-in", "<p>Invalid sign-in response.</p>"))
        claims = app.exchange(q["code"], self._callback_uri())       # back-channel, outside the lock
        with app._lock:
            if not claims:
                return self._send(400, _page("Sign-in", "<p>The IdP did not confirm the sign-in.</p>"))
            if pending["intent"] == "link":
                user = self._user()
                if not user or user["id"] != pending["uid"]:
                    return self._send(403, _page("Connect", "<p>Session changed during connect.</p>"))
                iss, sub = str(claims.get("iss")), str(claims.get("sub"))
                other = app.user_by_identity(iss, sub)
                if other and other["id"] != user["id"]:
                    return self._send(409, _page("Connect", "<p>That IdP account belongs to another user.</p>"))
                if not other:
                    user["identities"].append([iss, sub])
                return self._redirect("/settings")
            uid, why = app.sso_login(claims)
            if uid is None:
                return self._send(403, _page("Sign-in", f"<p>{html.escape(why)}</p>"))
            return self._redirect("/", sid=app.login_session(uid))

    # ---------------------------------------------------------- POST
    def do_POST(self):  # noqa: C901
        app = self.app
        p = urlsplit(self.path).path
        f = self._form_data()
        with app._lock:
            user = self._user()
            if p == "/login":
                uu = app.user_by_email(f.get("email", ""))
                if uu and uu["password"] and secrets.compare_digest(uu["password"], f.get("password", "")):
                    return self._redirect("/", sid=app.login_session(uu["id"]))
                return self._send(401, _page("Log in", "<p>Wrong email or password.</p>"))
            if p == "/signup":
                email, pw = f.get("email", "").strip(), f.get("password", "")
                if "@" not in email or len(pw) < 8:
                    return self._send(400, _page("Sign up", "<p>Email and an 8+ character password needed.</p>"))
                if app.user_by_email(email):
                    return self._send(409, _page("Sign up", "<p>An account with this email exists.</p>"))
                nu = app.new_user(email, False, pw)
                app.mail(email, "Confirm your address", f"/confirm?token={app.token('verify-signup', nu['id'])}")
                return self._redirect("/", sid=app.login_session(nu["id"]))
            if p == "/invites/accept":
                t = app.tokens.get(f.get("token", ""))
                if not user or not t or t[0] != "invite":
                    return self._send(400, _page("Accept invite", "<p>Invalid invite.</p>", user))
                ws, invited = t[2].split("|", 1)
                if user["email"].lower() != invited.lower() or not user["email_verified"]:
                    return self._send(403, _page("Accept invite", "<p>This invite is for another address.</p>", user))
                app.tokens.pop(f.get("token", ""), None)
                if user["id"] not in app.workspaces[ws]["members"]:
                    app.workspaces[ws]["members"].append(user["id"])
                return self._redirect("/workspace")
            if not user:
                return self._send(401, _page("Login required", "<p>Log in first.</p>"))
            if p == "/settings/email":
                new = f.get("new_email", "").strip()
                if "@" not in new:
                    return self._send(400, _page("Settings", "<p>Invalid email.</p>", user))
                user["pending_email"] = new
                app.mail(new, "Confirm your new address",
                         f"/confirm?token={app.token('change-email', user['id'], new)}")
                return self._send(200, _page("Settings", "<p>Confirmation sent to the new address.</p>", user))
            if p == "/settings/identities/unlink":
                user["identities"] = []
                return self._redirect("/settings")
            if p == "/workspace/invite":
                owned = [k for k, w in app.workspaces.items() if w["owner"] == user["id"]]
                email = f.get("email", "").strip()
                if not owned or "@" not in email:
                    return self._send(403, _page("Workspace", "<p>Not allowed.</p>", user))
                t = app.token("invite", user["id"], f"{owned[0]}|{email}")
                app.mail(email, "You are invited", f"/invites/accept?token={t}")
                return self._redirect("/workspace")
            return self._send(404, _page("Not found", "<p>Nothing here.</p>", user))
