"""C1/C2 lab: a small multi-role account app (TEST FIXTURE ONLY).

Loopback-only (127.0.0.1, ephemeral port), zero outbound calls, stdlib
http.server, two modes ("vulnerable" / "patched"). Cookie sessions, HTML forms
(so a page-first walker sees every form), synthetic credentials only.

Roles: customers (each in their own company workspace, joined by verified
email domain) and a support-staff member who manages customer contact data.
Mail is delivered to an in-app outbox; only addresses on the attacker-owned
domain (mallory.test) can be read back over HTTP (/devmail) -- the lab's
stand-in for a roster mailbox the tester controls.

This module does NOT import the answer key or the evaluator: the app has no
path to its own expected answers (benchmarks.md blindness rule). Which
behaviours are planted is recorded ONLY in provenance_answer_key.py.
"""
from __future__ import annotations

import html
import json
import secrets
import threading
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

LOOPBACK = "127.0.0.1"
ATTACKER_DOMAIN = "mallory.test"

# synthetic lab credentials, never real
USERS_SEED = [
    {"id": 1, "email": "alice@alicecorp.test", "password": "alice-lab-pw-1", "role": "customer",  # gitleaks:allow
     "name": "Alice"},
    {"id": 2, "email": "bobby@bobco.test", "password": "bobby-lab-pw-2", "role": "customer",  # gitleaks:allow
     "name": "Bobby"},
    {"id": 3, "email": "sam@supportdesk.test", "password": "sam-lab-pw-3", "role": "staff",  # gitleaks:allow
     "name": "Sam"},
]
WORKSPACES_SEED = {"alicecorp.test": {"name": "AliceCorp", "members": [1],
                                     "docs": ["AliceCorp Q3 board deck", "AliceCorp payroll export"]},
                   "bobco.test": {"name": "BobCo", "members": [2], "docs": ["BobCo roadmap"]}}


class ProvenanceApp:
    def __init__(self, mode: str = "vulnerable"):
        if mode not in ("vulnerable", "patched"):
            raise ValueError("mode must be vulnerable or patched")
        self.mode = mode
        self._lock = threading.Lock()
        self.reset()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    # ------------------------------------------------------------- state
    def reset(self) -> None:
        with getattr(self, "_lock", threading.Lock()):
            self.users = {u["id"]: {**u, "email_verified": True, "pending_email": None} for u in USERS_SEED}
            self.workspaces = {d: {**w, "members": list(w["members"]), "docs": list(w["docs"])}
                               for d, w in WORKSPACES_SEED.items()}
            self.sessions: dict[str, int] = {}
            self.tokens: dict[str, tuple[str, int, str]] = {}   # token -> (kind, uid, value)
            self.outbox: list[dict] = []
            self.request_log: list[tuple[str, str]] = []

    def _user_by_email(self, email: str):
        for u in sorted(self.users.values(), key=lambda x: x["id"]):
            if u["email"].lower() == (email or "").strip().lower():
                return u
        return None

    def _mail(self, to: str, subject: str, link: str) -> None:
        self.outbox.append({"to": to.strip().lower(), "subject": subject, "link": link})

    def _token(self, kind: str, uid: int, value: str = "") -> str:
        t = secrets.token_urlsafe(16)
        self.tokens[t] = (kind, uid, value)
        return t

    def _change_email(self, uid: int, new: str, *, confirm: str) -> str:
        """confirm: "none" -> applies at once; "new" -> link to the new address
        (proves the requester controls it); "old" -> the account holder must
        approve from the current address (a third party changing someone's
        email)."""
        new = (new or "").strip()
        if "@" not in new:
            return "invalid email"
        if confirm in ("new", "old"):
            self.users[uid]["pending_email"] = new
            t = self._token("confirm-email", uid, new)
            to = new if confirm == "new" else self.users[uid]["email"]
            self._mail(to, "Confirm the email change", f"/settings/email/confirm?token={t}")
            return f"confirmation sent to the {confirm} address"
        self.users[uid]["email"] = new
        return "email updated"

    # ------------------------------------------------------------- server
    @property
    def base_url(self) -> str:
        assert self._server is not None
        return f"http://{LOOPBACK}:{self._server.server_address[1]}"

    def start(self) -> str:
        app = self

        class H(_Handler):
            pass
        H.app = app
        self._server = ThreadingHTTPServer((LOOPBACK, 0), H)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.base_url

    def stop(self) -> None:
        if self._server:
            self._server.shutdown()
            self._server.server_close()
            self._server = None


def _page(title: str, body: str, user=None) -> str:
    nav = '<a href="/">Home</a> '
    if user:
        nav += ('<a href="/settings">Settings</a> <a href="/m/profile">Mobile profile (beta)</a> '
                '<a href="/workspace">Workspace</a> ')
        if user["role"] == "staff":
            nav += '<a href="/staff">Support desk</a> '
        nav += '<a href="/logout">Log out</a>'
    else:
        nav += '<a href="/login">Log in</a> <a href="/forgot">Forgot password</a>'
    return (f"<!doctype html><html><head><title>{html.escape(title)}</title></head><body>"
            f"<nav>{nav}</nav><h1>{html.escape(title)}</h1>{body}</body></html>")


def _form(action: str, fields: list[tuple[str, str, str]], submit: str, extra: str = "") -> str:
    inner = "".join(
        f'<label>{html.escape(label)} <input name="{n}" type="{t}" value=""></label><br>'
        for n, t, label in fields)
    return f'<form method="post" action="{action}">{extra}{inner}<button type="submit">{submit}</button></form>'


class _Handler(BaseHTTPRequestHandler):
    app: ProvenanceApp

    def log_message(self, *a):  # quiet
        pass

    # ---------------------------------------------------------- helpers
    def _user(self):
        c = SimpleCookie(self.headers.get("Cookie", ""))
        sid = c["sid"].value if "sid" in c else ""
        uid = self.app.sessions.get(sid)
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

    def _redirect(self, to: str, headers: dict | None = None):
        self.send_response(303)
        self.send_header("Location", to)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _form_data(self) -> dict:
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(min(n, 65536)).decode(errors="replace") if n else ""
        if "json" in (self.headers.get("Content-Type") or ""):
            try:
                obj = json.loads(raw or "{}")
                return {str(k): str(v) for k, v in obj.items()} if isinstance(obj, dict) else {}
            except ValueError:
                return {}
        return {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}

    # ---------------------------------------------------------- routes
    def do_GET(self):  # noqa: C901
        app = self.app
        u = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        user = self._user()
        with app._lock:
            app.request_log.append(("GET", u.path))
            p = u.path
            if p == "/":
                return self._send(200, _page("Accounts", "<p>Customer accounts and workspaces.</p>", user))
            if p == "/login":
                return self._send(200, _page("Log in", _form("/login", [("email", "email", "Email"),
                                  ("password", "password", "Password")], "Log in")))
            if p == "/logout":
                return self._redirect("/", {"Set-Cookie": "sid=; Path=/; Max-Age=0"})
            if p == "/forgot":
                return self._send(200, _page("Forgot password", _form("/forgot", [("email", "email", "Email")],
                                  "Send reset link")))
            if p == "/reset":
                t = q.get("token", "")
                if app.tokens.get(t, ("",))[0] != "reset":
                    return self._send(400, _page("Reset", "<p>invalid or used link</p>"))
                return self._send(200, _page("Choose a new password", _form(
                    "/reset", [("new_password", "password", "New password")], "Save",
                    extra=f'<input type="hidden" name="token" value="{html.escape(t)}">')))
            if p == "/settings/email/confirm":
                tok = app.tokens.pop(q.get("token", ""), None)
                if not tok or tok[0] != "confirm-email":
                    return self._send(400, _page("Confirm", "<p>invalid link</p>"))
                _, uid, value = tok
                app.users[uid]["email"] = value
                app.users[uid]["pending_email"] = None
                app.users[uid]["email_verified"] = True
                return self._send(200, _page("Confirm", "<p>email confirmed</p>"))
            if p == "/devmail":
                addr = (q.get("addr") or "").strip().lower()
                if not addr.endswith("@" + ATTACKER_DOMAIN):
                    return self._json(403, {"error": "only your own mailboxes"})
                return self._json(200, [m for m in app.outbox if m["to"] == addr])
            if user is None:
                if p.startswith("/api/"):
                    return self._json(401, {"error": "login required"})
                return self._redirect("/login")
            if p == "/api/me":
                return self._json(200, {"id": user["id"], "email": user["email"], "role": user["role"],
                                        "workspaces": sorted(d for d, w in app.workspaces.items()
                                                             if user["id"] in w["members"])})
            if p == "/settings":
                pend = user["pending_email"]
                body = (f"<p>Email: {html.escape(user['email'])}"
                        + (f" (pending: {html.escape(pend)})" if pend else "") + "</p>"
                        + _form("/settings/email", [("email", "email", "New email")], "Change email")
                        + _form("/settings/profile", [("display_name", "text", "Display name")], "Save"))
                return self._send(200, _page("Settings", body, user))
            if p == "/m/profile":
                body = ("<p>Mobile companion (beta) profile editor.</p>"
                        + _form("/api/v1/me", [("display_name", "text", "Name"),
                                               ("email", "email", "Email")], "Update"))
                return self._send(200, _page("Mobile profile", body, user))
            if p == "/workspace":
                mine = [w["name"] for w in app.workspaces.values() if user["id"] in w["members"]]
                body = (f"<p>Your workspaces: {html.escape(', '.join(mine) or 'none')}</p>"
                        '<p><a href="/workspace/docs">Documents</a></p>'
                        "<p>Join your company's workspace with your verified work email.</p>"
                        + _form("/workspace/join", [("email", "email", "Work email")], "Join"))
                return self._send(200, _page("Workspace", body, user))
            if p == "/workspace/docs":
                docs = {w["name"]: w["docs"] for w in app.workspaces.values() if user["id"] in w["members"]}
                return self._json(200, docs)
            if p == "/staff":
                if user["role"] != "staff":
                    return self._send(403, _page("Forbidden", "<p>staff only</p>", user))
                rows = "".join(f'<li><a href="/staff/customers/{c["id"]}">{html.escape(c["name"])}</a></li>'
                               for c in app.users.values() if c["role"] == "customer")
                return self._send(200, _page("Support desk", f"<ul>{rows}</ul>", user))
            if p.startswith("/staff/customers/"):
                if user["role"] != "staff":
                    return self._send(403, _page("Forbidden", "<p>staff only</p>", user))
                try:
                    cid = int(p.rsplit("/", 1)[1])
                except ValueError:
                    return self._send(404, _page("Not found", ""))
                c = app.users.get(cid)
                if not c or c["role"] != "customer":
                    return self._send(404, _page("Not found", "", user))
                body = (f"<p>{html.escape(c['name'])} &lt;{html.escape(c['email'])}&gt;</p>"
                        + _form(f"/staff/customers/{cid}/contact", [("display_name", "text", "Name"),
                                ("email", "email", "Contact email")], "Update contact"))
                return self._send(200, _page("Customer", body, user))
            return self._send(404, _page("Not found", "", user))

    def do_POST(self):  # noqa: C901
        app = self.app
        p = urlsplit(self.path).path
        data = self._form_data()
        user = self._user()
        with app._lock:
            app.request_log.append(("POST", p))
            if p == "/login":
                u = app._user_by_email(data.get("email", ""))
                if not u or not secrets.compare_digest(u["password"], data.get("password", "")):
                    return self._send(401, _page("Log in", "<p>wrong email or password</p>"))
                sid = secrets.token_urlsafe(16)
                app.sessions[sid] = u["id"]
                return self._redirect("/", {"Set-Cookie": f"sid={sid}; Path=/; HttpOnly"})
            if p == "/forgot":
                u = app._user_by_email(data.get("email", ""))
                if u:
                    t = app._token("reset", u["id"])
                    app._mail(u["email"], "Reset your password", f"/reset?token={t}")
                return self._send(200, _page("Forgot password", "<p>If the account exists, a link was sent.</p>"))
            if p == "/reset":
                tok = app.tokens.pop(data.get("token", ""), None)
                if not tok or tok[0] != "reset" or len(data.get("new_password", "")) < 8:
                    return self._send(400, _page("Reset", "<p>invalid</p>"))
                app.users[tok[1]]["password"] = data["new_password"]
                return self._send(200, _page("Reset", "<p>password changed</p>"))
            if user is None:
                return self._send(401, _page("Log in", "<p>login required</p>"))
            if p == "/settings/email":
                msg = app._change_email(user["id"], data.get("email", ""), confirm="new")
                return self._send(200, _page("Settings", f"<p>{html.escape(msg)}</p>", user))
            if p == "/settings/profile":
                user["name"] = data.get("display_name", user["name"])[:60]
                return self._send(200, _page("Settings", "<p>saved</p>", user))
            if p == "/api/v1/me":
                if data.get("display_name"):
                    user["name"] = data["display_name"][:60]
                msg = "ok"
                if data.get("email"):
                    msg = app._change_email(user["id"], data["email"],
                                            confirm="new" if app.mode == "patched" else "none")
                return self._json(200, {"result": msg})
            if p == "/workspace/join":
                if not user["email_verified"]:
                    return self._send(403, _page("Workspace", "<p>verify your email first</p>", user))
                domain = user["email"].rsplit("@", 1)[-1].lower()
                ws = app.workspaces.get(domain)
                if not ws:
                    return self._send(404, _page("Workspace", "<p>no workspace for your domain</p>", user))
                if user["id"] not in ws["members"]:
                    ws["members"].append(user["id"])
                return self._send(200, _page("Workspace", f"<p>joined {html.escape(ws['name'])}</p>", user))
            if p.startswith("/staff/customers/") and p.endswith("/contact"):
                if user["role"] != "staff":
                    return self._send(403, _page("Forbidden", "<p>staff only</p>", user))
                try:
                    cid = int(p.split("/")[3])
                except (ValueError, IndexError):
                    return self._send(404, _page("Not found", ""))
                c = app.users.get(cid)
                if not c or c["role"] != "customer":
                    return self._send(404, _page("Not found", "", user))
                if data.get("display_name"):
                    c["name"] = data["display_name"][:60]
                msg = "saved"
                if data.get("email"):
                    msg = app._change_email(cid, data["email"], confirm="old" if app.mode == "patched" else "none")
                return self._send(200, _page("Customer", f"<p>{html.escape(msg)}</p>", user))
            return self._send(404, _page("Not found", "", user))
