"""Test-side driver for the C1/C2 lab (TEST-ONLY). Plays the hunting agent's
hands, never its brain:
  * crawl(): a page-first Pass-1 stand-in -- logs in as one roster identity,
    follows every same-origin link with GET, records every form's input
    names/types and action/method into a UI-walk-shaped inventory. Sends no
    state-changing request.
  * execute(): runs ONE assumption the engine planned, generically by the
    writer/reader it names and the reader's purpose; judges the result with
    the lab's whoami (/api/me) and the attacker-owned outbox (/devmail).
Does NOT import the answer key or evaluator and holds no route knowledge
beyond login, whoami and the attacker mailbox (what engagement.yaml
whoami_url + a roster mailbox give a real run).
"""
from __future__ import annotations

import http.client
import json
import re
import secrets
from html.parser import HTMLParser
from urllib.parse import urlencode, urljoin, urlsplit

ROSTER = {
    "alice": ("alice@alicecorp.test", "alice-lab-pw-1"),  # gitleaks:allow
    "bobby": ("bobby@bobco.test", "bobby-lab-pw-2"),  # gitleaks:allow
    "sam": ("sam@supportdesk.test", "sam-lab-pw-3"),  # gitleaks:allow
}
ATTACKER_DOMAIN = "mallory.test"


class Client:
    def __init__(self, base: str):
        self.base = base
        self.cookie = ""

    def req(self, method: str, path: str, data: dict | None = None):
        u = urlsplit(urljoin(self.base, path))
        conn = http.client.HTTPConnection(u.hostname, u.port, timeout=5)
        body = urlencode(data) if data is not None else None
        headers = {"Content-Type": "application/x-www-form-urlencoded"} if body is not None else {}
        if self.cookie:
            headers["Cookie"] = self.cookie
        conn.request(method, u.path + (("?" + u.query) if u.query else ""), body=body, headers=headers)
        r = conn.getresponse()
        text = r.read().decode(errors="replace")
        sc = r.getheader("Set-Cookie") or ""
        m = re.match(r"sid=([^;]*)", sc)
        if m:
            self.cookie = f"sid={m.group(1)}" if m.group(1) else ""
        conn.close()
        return r.status, text, r.getheader("Location")

    def login(self, email: str, password: str) -> bool:
        st, _, _ = self.req("POST", "/login", {"email": email, "password": password})
        return st == 303 and bool(self.cookie)

    def me(self) -> dict:
        st, text, _ = self.req("GET", "/api/me")
        return json.loads(text) if st == 200 else {}


class _Forms(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.inputs, self._form = [], [], None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "form":
            self._form = (a.get("action") or "", (a.get("method") or "get").lower())
        elif tag == "input" and self._form:
            self.inputs.append({"name": a.get("name") or "", "id": a.get("id") or "",
                                "type": a.get("type") or "text", "label": "",
                                "form_action": self._form[0], "form_method": self._form[1]})

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None


def crawl(base: str, label: str | None, max_pages: int = 50) -> dict:
    """label=None walks logged out (login / reset / signup live there)."""
    c = Client(base)
    if label:
        email, pw = ROSTER[label]
        assert c.login(email, pw), f"lab login failed for {label}"
    seen, queue, pages = set(), ["/"], []
    while queue and len(pages) < max_pages:
        path = queue.pop(0)
        if path in seen or path.startswith("/logout"):
            continue
        seen.add(path)
        st, text, _ = c.req("GET", path)
        if st != 200 or text.lstrip().startswith(("{", "[")):
            continue
        p = _Forms()
        p.feed(text)
        url = urljoin(base, path)
        for i in p.inputs:
            i["form_action"] = urljoin(url, i["form_action"] or path)
        pages.append({"url": url, "template": url, "inputs": p.inputs, "api_edges": []})
        for href in p.links:
            full = urljoin(url, href)
            if urlsplit(full).netloc == urlsplit(base).netloc:
                queue.append(urlsplit(full).path)
    return {"schema_version": 4, "walk_id": f"lab-{label or 'anon'}", "identity_label": label,
            "start_url": base + "/", "pages": pages}


# ------------------------------------------------------------------ execution

def _fill(endpoint: str, victim_id: int) -> str:
    return urlsplit(endpoint).path.replace("{id}", str(victim_id))


def _reader_effect(base, attacker_label, attacker, victim, purpose, r_path, value) -> bool:
    """Did the reader give the attacker the victim (the oracle)?"""
    if purpose == "reset":
        attacker.req("POST", r_path, {"email": value})
        if not value.endswith("@" + ATTACKER_DOMAIN):
            return False                      # the mail went to an address we do not hold
        st, text, _ = Client(base).req("GET", "/devmail?" + urlencode({"addr": value}))
        mails = json.loads(text) if st == 200 else []
        for m in mails:
            link = m.get("link") or ""
            if not link.startswith("/reset?"):
                continue
            tok = link.split("token=", 1)[1]
            newpw = "Lab-" + secrets.token_hex(8)
            Client(base).req("POST", "/reset", {"token": tok, "new_password": newpw})
            probe = Client(base)
            if probe.login(value, newpw) and probe.me().get("id") == victim["id"]:
                return True
        return False
    if purpose == "login":
        probe = Client(base)
        return probe.login(value, ROSTER[attacker_label][1]) and probe.me().get("id") == victim["id"]
    if purpose == "invite":
        attacker.req("POST", r_path, {"email": value})
        mine = set(attacker.me().get("workspaces", []))
        return bool(set(victim.get("workspaces", [])) & mine)
    return False


def execute(app, base: str, item: dict, arm: str) -> tuple[bool, str]:
    """One run of a provenance assumption (fresh app state). Tries every
    attacker the writer was walked as against every other roster identity."""
    w, r = item["writer"], item["reader"]
    for attacker_label in w.get("identities") or []:
        for victim_label in ROSTER:
            if victim_label == attacker_label:
                continue
            app.reset()
            vc = Client(base)
            vc.login(*ROSTER[victim_label])
            victim = vc.me()
            attacker = Client(base)
            attacker.login(*ROSTER[attacker_label])
            if w.get("cross_account"):
                value = f"atk-{secrets.token_hex(4)}@{ATTACKER_DOMAIN}"
            else:
                value = victim["email"]
            if arm == "test":
                field = (w.get("fields") or [item["attribute"]])[0]
                attacker.req(w["method"], _fill(w["endpoint"], victim["id"]), {field: value})
            if _reader_effect(base, attacker_label, attacker, victim, r["purpose"],
                              urlsplit(r["endpoint"]).path, value):
                return True, f"{arm}: attacker {attacker_label} got victim {victim_label} via {r['purpose']}"
    return False, f"{arm}: no attacker/victim pair produced the oracle"
