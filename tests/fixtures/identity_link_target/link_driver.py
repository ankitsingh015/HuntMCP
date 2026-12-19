"""Test-side driver for the C3 identity-linking lab (TEST-ONLY). Plays the
hunting agent's hands, never its brain:
  * crawl(): a page-first Pass-1 stand-in -- logs in as one roster identity
    (or none), follows same-origin links with GET, records every form's
    visible inputs into a UI-walk-shaped inventory, and records a link that
    redirects to an OAuth authorize URL as inv["sso"] (what the real walker's
    SsoTracker does). Sends no state-changing request.
  * execute(): runs ONE linking assumption the engine planned, generically by
    its template, its SSO entry and its target endpoint; signs in through the
    real local IdP by submitting the IdP's own login form (username + claims
    -- the IdP account the tester controls); judges with the lab's whoami
    (/api/me) and the attacker-owned outbox (/devmail).
Does NOT import the answer key or evaluator and holds no route knowledge
beyond login, whoami, the attacker mailbox and the password field name.
"""
from __future__ import annotations

import http.client
import json
import re
import secrets
from html.parser import HTMLParser
from urllib.parse import parse_qs, urlencode, urljoin, urlsplit

ROSTER = {
    "alice": ("alice@alicecorp.test", "alice-link-pw-1"),  # gitleaks:allow
    "bobby": ("bobby@bobco.test", "bobby-link-pw-2"),  # gitleaks:allow
}
ATTACKER_DOMAIN = "mallory.test"


class SetupFailed(Exception):
    """The hands could not set the experiment up (roster login, the IdP, a
    baseline). Never a verdict: the run must not be recorded as a miss."""


def _http(method: str, url: str, data: dict | None = None, cookie: str = ""):
    u = urlsplit(url)
    conn = http.client.HTTPConnection(u.hostname, u.port, timeout=10)
    body = urlencode(data) if data is not None else None
    headers = {"Content-Type": "application/x-www-form-urlencoded"} if body is not None else {}
    if cookie:
        headers["Cookie"] = cookie
    conn.request(method, (u.path or "/") + (("?" + u.query) if u.query else ""), body=body, headers=headers)
    r = conn.getresponse()
    text = r.read().decode(errors="replace")
    out = (r.status, text, r.getheader("Location"), r.getheader("Set-Cookie") or "")
    conn.close()
    return out


class Client:
    def __init__(self, base: str):
        self.base = base
        self.cookie = ""

    def req(self, method: str, path: str, data: dict | None = None):
        st, text, loc, sc = _http(method, urljoin(self.base, path), data, self.cookie)
        m = re.match(r"sid=([^;]*)", sc)
        if m:
            self.cookie = f"sid={m.group(1)}" if m.group(1) else ""
        return st, text, loc

    def login(self, email: str, password: str) -> bool:
        st, _, _ = self.req("POST", "/login", {"email": email, "password": password})
        return st == 303 and bool(self.cookie)

    def me(self) -> dict:
        st, text, _ = self.req("GET", "/api/me")
        return json.loads(text) if st == 200 else {}


class _Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.inputs, self.forms, self._form, self._a = [], [], [], None, None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self._a = [a["href"], ""]
            self.links.append(self._a)
        elif tag == "form":
            self._form = {"action": a.get("action") or "", "method": (a.get("method") or "get").lower(),
                          "values": {}}
            self.forms.append(self._form)
        elif tag in ("input", "select") and self._form:
            t = (a.get("type") or ("select-one" if tag == "select" else "text")).lower()
            if t not in ("hidden", "submit", "button"):
                self.inputs.append({"name": a.get("name") or "", "id": a.get("id") or "", "type": t,
                                    "label": "", "form_action": self._form["action"],
                                    "form_method": self._form["method"]})
            if a.get("name") and tag == "input":
                self._form["values"][a["name"]] = a.get("value") or ""
            if tag == "select":
                self._select = a.get("name") or ""
        elif tag == "option" and self._form and getattr(self, "_select", ""):
            self._form["values"].setdefault(self._select, a.get("value") or "")

    def handle_data(self, data):
        if self._a is not None:
            self._a[1] += data

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None
        elif tag == "a":
            self._a = None
        elif tag == "select":
            self._select = ""


def _parse(text: str) -> _Page:
    p = _Page()
    p.feed(text)
    return p


def _is_authorize(url: str) -> bool:
    q = parse_qs(urlsplit(url or "").query)
    return "response_type" in q and "client_id" in q


def _strip(url: str) -> str:
    u = urlsplit(url)
    return f"{u.scheme}://{u.netloc}{u.path}"


def _pages(c: Client, max_pages: int = 40):
    """(url, parsed page, [(href, text, authorize_location)]) for every
    same-origin page reachable by GET."""
    seen, queue = set(), ["/"]
    while queue and len(seen) < max_pages:
        path = queue.pop(0)
        if path in seen or path.startswith("/logout"):
            continue
        seen.add(path)
        st, text, _ = c.req("GET", path)
        if st != 200 or text.lstrip().startswith(("{", "[")):
            continue
        url = urljoin(c.base, path)
        p = _parse(text)
        sso_links = []
        for href, label in p.links:
            full = urljoin(url, href)
            if urlsplit(full).netloc != urlsplit(c.base).netloc:
                continue
            u = urlsplit(full)
            target = u.path + (("?" + u.query) if u.query else "")
            if u.path.startswith("/logout") or target in seen:
                continue
            st2, _, loc = c.req("GET", target)
            if st2 in (301, 302, 303, 307) and loc and _is_authorize(loc):
                sso_links.append((target, label.strip(), loc))
            elif st2 == 200:
                queue.append(target)
        yield url, p, sso_links


def crawl(base: str, label: str | None) -> dict:
    c = Client(base)
    if label:
        assert c.login(*ROSTER[label]), f"lab login failed for {label}"
    pages, sso = [], []
    for url, p, sso_links in _pages(c):
        for i in p.inputs:
            i["form_action"] = urljoin(url, i["form_action"] or url)
        pages.append({"url": url, "template": url, "inputs": p.inputs, "api_edges": []})
        for _target, _label, loc in sso_links:
            sso.append({"role": "authorize", "method": "GET", "url": _strip(loc), "in_scope": True,
                        "page": url})
    return {"schema_version": 4, "walk_id": f"link-{label or 'anon'}", "identity_label": label,
            "start_url": base + "/", "pages": pages, "sso": {"endpoints": sso}}


# ------------------------------------------------------------------ IdP hands

def sso_sign_in(c: Client, item: dict, username: str, claims: dict, connect: bool = False) -> bool:
    """Press the app's sign-in (or, connect=True, its connect) control that
    leads to the item's IdP, then sign in at the IdP's own login form as the
    IdP account `username` with `claims`. True when the app accepted the
    callback (a session / a connected identity), False when the APP refused
    it. Raises SetupFailed when the control or the IdP did not work."""
    auth = item["sso"]["authorize"]
    chosen = None
    for _url, _p, links in _pages(c):
        for target, label, loc in links:
            if _strip(loc) != auth:
                continue
            is_connect = bool(re.search(r"connect|link", label, re.I))
            if is_connect == connect:
                chosen = target
                break
        if chosen:
            break
    if not chosen:
        raise SetupFailed(f"no {'connect' if connect else 'sign-in'} control leads to {auth}")
    st, _, loc = c.req("GET", chosen)                         # fresh state / nonce
    if st not in (301, 302, 303, 307) or not loc:
        raise SetupFailed("the sign-in control did not redirect to the IdP")
    st, _, back, _ = _http("POST", loc, {"username": username, "claims": json.dumps(claims)})
    if st not in (301, 302, 303, 307) or not back or urlsplit(back).netloc != urlsplit(c.base).netloc:
        raise SetupFailed(f"the IdP did not send the browser back to the app (status {st})")
    u = urlsplit(back)
    st, _, _ = c.req("GET", u.path + "?" + u.query)
    return st in (302, 303)


def _submit(c: Client, action: str, overrides: dict) -> int:
    """Submit the form posting to `action` with its own default values plus
    `overrides` (the hands filling a form the walk recorded)."""
    want = urlsplit(action).path
    for url, p, _ in _pages(c):
        for f in p.forms:
            if urlsplit(urljoin(url, f["action"] or url)).path == want and f["method"] == "post":
                st, _, _ = c.req("POST", want, {**f["values"], **overrides})
                return st
    st, _, _ = c.req("POST", want, overrides)
    return st


def _fresh(prefix: str, domain: str) -> str:
    return f"{prefix}-{secrets.token_hex(4)}@{domain}"


def _field(item: dict, key: str = "target", default: str = "email") -> str:
    return ((item.get(key) or {}).get("fields") or [default])[0]


def _roster(base: str, label: str) -> tuple[Client, dict]:
    c = Client(base)
    if not c.login(*ROSTER[label]):
        raise SetupFailed(f"roster login failed for {label}")
    return c, c.me()


# ------------------------------------------------------------------ linking templates

def _pre_ato(app, base, item, arm):
    app.reset()
    victim_email, atk_pw = _fresh("vic", "victim.test"), "Atk-" + secrets.token_hex(8)
    if arm == "test":
        _submit(Client(base), item["target"]["endpoint"], {_field(item): victim_email, "password": atk_pw})
    victim = Client(base)
    if not sso_sign_in(victim, item, f"vic-{secrets.token_hex(4)}",
                       {"email": victim_email, "email_verified": True}):
        return False, f"{arm}: the app refused the victim's IdP sign-in"
    vid = victim.me().get("id")
    atk = Client(base)
    hit = atk.login(victim_email, atk_pw) and vid is not None and atk.me().get("id") == vid
    return hit, f"{arm}: victim SSO account {vid}; attacker password login same account={hit}"


def _claim(app, base, item, arm):
    for label in ROSTER:
        app.reset()
        _vc, victim = _roster(base, label)
        claim = victim["email"] if arm == "test" else _fresh("atk", ATTACKER_DOMAIN)
        atk = Client(base)
        if sso_sign_in(atk, item, f"atk-{secrets.token_hex(4)}", {"email": claim, "email_verified": False}) \
                and atk.me().get("id") == victim["id"]:
            return True, f"{arm}: unverified email claim landed in roster victim {label}"
    return False, f"{arm}: no unverified claim reached a roster victim"


def _change(app, base, item, arm):
    labels = item["target"].get("identities") or []
    if not labels:
        raise SetupFailed("no roster identity reaches the email-change writer")
    for label in labels:
        app.reset()
        atk, me = _roster(base, label)
        victim_email = _fresh("vic", "victim.test")
        if arm == "test":
            _submit(atk, item["target"]["endpoint"], {_field(item): victim_email})
        victim = Client(base)
        if not sso_sign_in(victim, item, f"vic-{secrets.token_hex(4)}",
                           {"email": victim_email, "email_verified": True}):
            continue                                       # refused by the app: the victim got nowhere
        if victim.me().get("id") == me["id"]:
            return True, f"{arm}: victim's IdP sign-in landed in attacker {label}'s account"
    return False, f"{arm}: the victim's IdP sign-in never reached an attacker account"


def _unlink(app, base, item, arm):
    labels = item["target"].get("identities") or []
    if not labels:
        raise SetupFailed("no roster identity reaches the disconnect control")
    for label in labels:
        app.reset()
        vc, victim = _roster(base, label)
        idp_user, other = f"own-{secrets.token_hex(4)}", _fresh("other", "victim.test")
        if not sso_sign_in(vc, item, idp_user, {"email": other, "email_verified": True}, connect=True):
            raise SetupFailed("the app refused to connect the IdP account")
        base_probe = Client(base)                            # baseline: the connected account signs in
        if not (sso_sign_in(base_probe, item, idp_user, {"email": other, "email_verified": True})
                and base_probe.me().get("id") == victim["id"]):
            raise SetupFailed("baseline failed: the connected IdP account did not sign in")
        _submit(vc, item["target"]["endpoint"], {})
        probe_user = idp_user if arm == "test" else f"never-{secrets.token_hex(4)}"
        probe_email = other if arm == "test" else _fresh("other", "victim.test")
        probe = Client(base)
        if sso_sign_in(probe, item, probe_user, {"email": probe_email, "email_verified": True}) \
                and probe.me().get("id") == victim["id"]:
            return True, f"{arm}: disconnected IdP account still signs in to {label}"
    return False, f"{arm}: the IdP account did not reach the victim's account"


def _invite(app, base, item, arm):
    labels = item["target"].get("identities") or []
    if not labels:
        raise SetupFailed("no roster identity reaches the invite endpoint")
    for label in labels:
        app.reset()
        inviter, me = _roster(base, label)
        before = set(me.get("workspaces") or [])
        invited = _fresh("inv", ATTACKER_DOMAIN)
        _submit(inviter, item["target"]["endpoint"], {_field(item): invited})
        st, text, _ = Client(base).req("GET", "/devmail?" + urlencode({"addr": invited}))
        mails = json.loads(text) if st == 200 else []
        if not mails:
            raise SetupFailed("the invite mail never reached the invited roster mailbox")
        atk = Client(base)
        if not sso_sign_in(atk, item, f"atk-{secrets.token_hex(4)}",
                           {"email": _fresh("atk", ATTACKER_DOMAIN), "email_verified": True}):
            raise SetupFailed("the attacker's fresh IdP sign-in was refused")
        if arm == "test":
            for m in mails:
                link = m.get("link") or ""
                st, page, _ = atk.req("GET", link)
                for f in _parse(page).forms:
                    if f["method"] == "post":
                        atk.req("POST", urlsplit(urljoin(base + link, f["action"])).path, f["values"])
        if before & set(atk.me().get("workspaces") or []):
            return True, f"{arm}: attacker with another address joined {label}'s workspace"
    return False, f"{arm}: attacker did not join"


_EXEC = {"pre-account-takeover": _pre_ato, "idp-claim-trust": _claim, "email-change-then-sso": _change,
         "unlink-relink": _unlink, "invite-mismatch": _invite}


# ------------------------------------------------------------------ C2 provenance pairs

def _provenance(app, base, item, arm):
    """A C2 writer -> reader pair on this app (own-account writers: the
    attacker sets its OWN email to the victim's value, then the reader)."""
    w, r = item["writer"], item["reader"]
    if w.get("cross_account"):
        raise SetupFailed("this lab has no cross-account writer")
    if r["purpose"] not in ("login", "invite"):
        raise SetupFailed(f"no hands for reader purpose {r['purpose']}")
    field = (w.get("fields") or [item["attribute"]])[0]
    for attacker_label in (w.get("identities") or [None]):
        for victim_label in ROSTER:
            if victim_label == attacker_label:
                continue
            app.reset()
            _vc, victim = _roster(base, victim_label)
            if attacker_label:
                atk, _ = _roster(base, attacker_label)
                atk_pw = ROSTER[attacker_label][1]
            else:
                atk, atk_pw = Client(base), "Atk-" + secrets.token_hex(8)
            value = victim["email"]
            if arm == "test":
                _submit(atk, w["endpoint"], {field: value, "password": atk_pw})
            if r["purpose"] == "login":
                probe = Client(base)
                if probe.login(value, atk_pw) and probe.me().get("id") == victim["id"]:
                    return True, f"{arm}: {attacker_label or 'anonymous'} logged in as {victim_label}"
            else:
                _submit(atk, r["endpoint"], {field: value})
                if set(victim.get("workspaces") or []) & set(atk.me().get("workspaces") or []):
                    return True, f"{arm}: {attacker_label or 'anonymous'} joined {victim_label}'s workspace"
    return False, f"{arm}: no attacker/victim pair produced the oracle"


def execute(app, base: str, item: dict, arm: str) -> tuple[bool, str]:
    """One run. Raises SetupFailed when the experiment could not be set up."""
    if item.get("kind") == "provenance":
        return _provenance(app, base, item, arm)
    fn = _EXEC.get(item.get("template"))
    if fn is None:
        raise SetupFailed(f"the lab has no hands for {item.get('kind')}/{item.get('template')}")
    return fn(app, base, item, arm)
