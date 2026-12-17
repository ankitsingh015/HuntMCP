"""B6 password-reset / account-takeover battery, verified through the
identity's OWN mailbox. Runs only against the roster identity's own account,
in its open capture window (the AI's own tabs).

Checks (each a LEAD / ok / inconclusive line -- never a token, link or
password value):
  1. token in the reset response -- the e-mailed token also appears in the
     reset request's response (body / headers).
  2. Host-header poisoning -- the reset request is replayed with
     X-Forwarded-Host & co. (in the window) and with a forged Host header
     (stdlib, same TLS host); does the link in the resulting mail point to our
     unique canary host (`hmc<hex>.invalid`, never resolvable)?
  3. old token after a newer one -- does the first link still show the
     new-password form after later resets were issued?
  4. token leakage -- while the reset page is open, does the token reach any
     other host (request URL or Referer)?
  5. token strength -- length bucket, charset, distinct, shared prefix.
  6. (change_password=True, needs the human's one-time `state_change` grant)
     set a NEW password through the newest link (staged in `pass` first,
     committed only on success), then: is the same link reusable, and is the
     old link still valid, after the password changed?

Sending the reset requests themselves is allowed without the grant (user
decision 2026-12-17: it only mails our own test account): the reset host is
armed for exactly the requests this battery sends.
"""

from __future__ import annotations

import asyncio
import http.client
import re
import secrets
import ssl
import time
from urllib.parse import urlsplit

import form_filler
import identity_mail
import live_window as LW
import self_provision as SP
import session_capture
import ui_walk_grant
from ui_walk_sso_logic import length_bucket, secret_strength

PROBE_TIMEOUT_S = 30
# the grant-free allowance is for a password-reset request only
_RESET_PATH_RE = re.compile(r"forgot|reset|recover|lost|password", re.IGNORECASE)


def looks_like_reset_form(infos: list[dict]) -> bool:
    """A forgot-password form: 1-3 fillable controls, one of them an email /
    username field, and no password field."""
    fillable = [i for i in infos if form_filler.F.kind_of(i) != "skip"]
    if not fillable or len(fillable) > 3:
        return False
    if any(form_filler.F.kind_of(i) == "password" for i in fillable):
        return False
    return any((i.get("type") or "").lower() == "email"
               or re.search(r"e-?mail|user|login|account", form_filler.F.describe(i), re.IGNORECASE)
               for i in fillable)


# ------------------------------------------------------------ pure helpers

def canary_host() -> str:
    return f"hmc{secrets.token_hex(4)}.invalid"


def mail_mentions(msgs, needle: str) -> bool:
    needle = needle.lower()
    return any(needle in (m.text or "").lower() or needle in (m.html or "").lower()
               or any(needle in u.lower() for u in m.links) for m in msgs)


def token_strength(tokens: list[str]) -> list[str]:
    """Non-secret facts about the reset tokens."""
    if not tokens:
        return []
    out = []
    for i, t in enumerate(tokens, 1):
        out.append(f"token {i}: length {length_bucket(t)}, {secret_strength(t)}"
                   + (", digits only" if t.isdigit() else ""))
    if len(set(tokens)) < len(tokens):
        out.append("LEAD: the same reset token was mailed more than once")
    if len(tokens) > 1:
        shared = min(len(_common_prefix(a, b)) for a, b in zip(tokens, tokens[1:]))
        shortest = min(len(t) for t in tokens)
        if shortest and shared >= shortest // 2:
            out.append(f"LEAD: consecutive tokens share a {shared}-char prefix (predictable-looking)")
    return out


def _common_prefix(a: str, b: str) -> str:
    n = 0
    while n < min(len(a), len(b)) and a[n] == b[n]:
        n += 1
    return a[:n]


def leaked_to(requests: list[tuple[str, str]], token: str, own_host: str) -> list[str]:
    """Hosts other than own_host whose request URL or Referer carried token.
    requests: [(url, referer)]."""
    hosts = []
    for url, ref in requests:
        host = (urlsplit(url).hostname or "").lower()
        if host and host != own_host and (token in url or token in (ref or "")) and host not in hosts:
            hosts.append(host)
    return hosts


# ------------------------------------------------------------ browser side

class _Recorder:
    """Requests an AI tab sends while the battery watches (in memory only)."""

    def __init__(self, page):
        self.page = page
        self.sent: list = []
        self.all: list[tuple[str, str]] = []
        page.on("request", self._on)

    def _on(self, req) -> None:
        try:
            self.all.append((req.url, req.headers.get("referer", "")))
            if req.method.upper() not in ("GET", "HEAD", "OPTIONS"):
                self.sent.append(req)
        except Exception:  # noqa: BLE001
            pass

    def stop(self) -> None:
        try:
            self.page.remove_listener("request", self._on)
        except Exception:  # noqa: BLE001
            pass


def _arm(live, host: str, n: int = 1) -> None:
    """Let exactly n reset requests to host through the state-change guard."""
    live.login_armed[host] = [time.monotonic() + LW.LOGIN_ARM_S, n]


async def _shows_new_password_form(page) -> bool:
    try:
        return await page.locator("input[type=password]:visible").count() > 0
    except Exception:  # noqa: BLE001
        return False


async def _token_link_state(live, url: str, token: str) -> tuple[bool, list[str]]:
    """Open a reset link in a throwaway AI tab: (form shown, hosts it leaked to)."""
    async with LW.temp_tab(live) as tab:
        rec = _Recorder(tab)
        try:
            await SP.open_link(live, tab, url)
            await asyncio.sleep(1.0)
            valid = await _shows_new_password_form(tab)
        finally:
            rec.stop()
        return valid, leaked_to(rec.all, token, (urlsplit(url).hostname or "").lower())


def _host_probe(url: str, method: str, headers: dict, body: str | None, forged_host: str,
                cookie: str) -> int:
    """Replay the reset request to the REAL host (TCP + TLS SNI) with a forged
    Host header. Returns the HTTP status (0 on a network error)."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    port = parts.port or (443 if parts.scheme == "https" else 80)
    conn = (http.client.HTTPSConnection(host, port, timeout=PROBE_TIMEOUT_S,
                                        context=ssl.create_default_context())
            if parts.scheme == "https" else http.client.HTTPConnection(host, port, timeout=PROBE_TIMEOUT_S))
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    try:
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", forged_host)
        for k, v in headers.items():
            if k.lower() not in ("host", "cookie", "content-length", "connection"):
                conn.putheader(k, v)
        if cookie:
            conn.putheader("Cookie", cookie)
        data = (body or "").encode()
        conn.putheader("Content-Length", str(len(data)))
        conn.endheaders(data)
        return conn.getresponse().status
    except Exception:  # noqa: BLE001
        return 0
    finally:
        conn.close()


async def _wait_token_mail(live, since: float, wait_s: float, engagement):
    """(link, token, msgs) of the newest reset mail since `since`, or None."""
    def pick(msgs):
        for url in SP.in_scope_links(msgs, engagement):
            tok = identity_mail.token_of(url)
            if tok:
                return url, tok, msgs
        return None

    return await SP.wait_mail(live.label, since, pick, wait_s)


async def run(label: str, reset_url: str, change_password: bool = False, wait_s: float = 120) -> dict:
    lines: list[str] = []
    leads: list[str] = []
    _entry, address = SP._check_roster(label)
    live = LW.require_live(label, allow_login=True)
    LW.entry_scope_check(live, reset_url)
    host = (urlsplit(reset_url).hostname or "").lower()
    engagement = live.engagement
    page = await LW.agent_tab(live)
    sent_count = 0

    # 1) the normal reset request, recorded
    if not _RESET_PATH_RE.search(urlsplit(reset_url).path or ""):
        raise LW.LiveWindowError("refused: reset_url must be the forgot-password page (its path names "
                                 "forgot / reset / recover / password) -- the battery's reset requests "
                                 "pass the state-change guard without the grant")
    await SP.open_link(live, page, reset_url)
    _container, fields = await form_filler._collect(page, "")
    if not looks_like_reset_form([i for _h, i in fields]):
        raise LW.LiveWindowError("refused: this page's form does not look like a forgot-password form "
                                 "(one email / username field, no password field, at most 3 fields) -- "
                                 "nothing sent")
    rec = _Recorder(page)
    since1 = time.time()
    _arm(live, host)
    try:
        r = await form_filler.fill_form(live, page, overrides={"email": address}, max_steps=1)
    finally:
        rec.stop()
    lines.extend(r["lines"][1:])
    reset_req = next((q for q in rec.sent if (urlsplit(q.url).hostname or "").lower() == host), None)
    live.login_armed.pop(host, None)
    if r["outcome"] not in ("submitted",) or reset_req is None:
        lines.append(f"reset request not sent ({r['outcome']}) -- nothing else tested")
        return {"lines": lines, "leads": leads, "requests": 0}
    sent_count += 1
    # what came back for the reset request: its headers, its body when
    # readable (a redirect's is not), and the page it landed on
    resp_text, resp_headers, resp_read = "", "", False
    try:
        resp = await reset_req.response()
        if resp is not None:
            resp_headers = " ".join(f"{k}: {v}" for k, v in (await resp.all_headers()).items())
            try:
                resp_text = (await resp.text())[:200000]
                resp_read = True
            except Exception:  # noqa: BLE001 -- a redirect has no readable body
                pass
    except Exception:  # noqa: BLE001
        pass
    try:
        landed = (await page.content())[:200000]
        resp_read = True
    except Exception:  # noqa: BLE001
        landed = ""
    req_method = reset_req.method.upper()
    req_url = reset_req.url
    if not _RESET_PATH_RE.search(urlsplit(req_url).path or ""):
        lines.append("the recorded request's path does not look like a password reset: no replays / "
                     "Host-header probes sent (they bypass the state-change guard only for a reset)")
        return {"lines": lines, "leads": leads, "requests": sent_count}
    req_body = reset_req.post_data
    req_headers = {k: v for k, v in (await reset_req.all_headers()).items()
                   if not k.startswith(":") and k.lower() in ("content-type", "accept", "x-requested-with",
                                                              "x-csrf-token", "x-xsrf-token")}

    got = await _wait_token_mail(live, since1, wait_s, engagement)
    if not got:
        lines.append(f"no reset mail with a token link for {label} within {int(wait_s)} s -- stopped")
        return {"lines": lines, "leads": leads, "requests": sent_count}
    link1, token1, _m = got
    tokens = [token1]
    lines.append("reset mail 1 received (token not shown)")

    # check 1: token in the reset response
    if token1 in resp_text or token1 in resp_headers or token1 in landed:
        leads.append("LEAD: the reset token is returned in the reset request's response")
    elif resp_read:
        lines.append("ok: reset token not in the reset response")
    else:
        lines.append("inconclusive: the reset response could not be read (token-in-response not checked)")

    # check 2: host-header poisoning (two probes, distinct canaries)
    xfh, forged = canary_host(), canary_host()
    await LW._pace()
    since2 = time.time()
    _arm(live, host)
    keep, _dropped = LW.split_headers({**req_headers, "X-Forwarded-Host": xfh, "X-Forwarded-Server": xfh,
                                       "X-Host": xfh, "X-Original-Host": xfh, "Forwarded": f"host={xfh}"})
    try:
        fr = await page.evaluate(LW._FETCH_JS, [req_url, req_method, keep, req_body])
        st1 = fr.get("status")
    except Exception as e:  # noqa: BLE001
        st1 = f"error {type(e).__name__}"
    live.login_armed.pop(host, None)
    sent_count += 1
    await LW._pace()
    try:
        cookie = "; ".join(f"{c['name']}={c['value']}" for c in await live.context.cookies(req_url))
    except Exception:  # noqa: BLE001
        cookie = ""
    hdrs = {**req_headers, **LW.research_headers_for(live, req_url)}
    st2 = await asyncio.to_thread(_host_probe, req_url, req_method, hdrs, req_body, forged, cookie)
    cookie = ""
    sent_count += 1

    probes = (("X-Forwarded-Host family", xfh, st1), ("Host header", forged, st2))
    seen: set = set()

    def poisoned(msgs):          # wait until BOTH probes are accounted for (or wait_s)
        seen.update(n for n, c, _st in probes if mail_mentions(msgs, c))
        return len(seen) == len(probes) or None

    await SP.wait_mail(label, since2, poisoned, wait_s)
    for name, _c, st in probes:
        if name in seen:
            leads.append(f"LEAD: Host-header poisoning -- the reset mail's link used our canary host ({name})")
        else:
            lines.append(f"ok/inconclusive: no canary host from the {name} probe (probe HTTP status {st})")
    # every later reset token counts for the comparisons (a poisoned mail's
    # link points at our canary host: its token is compared, never opened);
    # only in-scope links are ever opened
    links = {token1: link1}
    later = await SP.wait_mail(label, since2, lambda m: [(u, identity_mail.token_of(u)) for u in
                                                         identity_mail.find_links(m)
                                                         if identity_mail.token_of(u)] or None, 5)
    in_scope = set()
    if later:
        in_scope = set(SP.in_scope_links(await asyncio.to_thread(session_capture.identity_messages, label,
                                                                 since2), engagement))
    for u, t in reversed(later or []):          # oldest first
        if t not in tokens:
            tokens.append(t)
        if u in in_scope and t not in links:
            links[t] = u

    # check 3 + 4: old token after newer ones, leakage while the page is open
    valid1, leaks = await _token_link_state(live, link1, token1)
    if len(tokens) > 1:
        if valid1:
            leads.append("LEAD: the first reset link still works after newer reset tokens were issued")
        else:
            lines.append("ok: the first reset link is invalid once a newer one was issued")
    else:
        lines.append(f"inconclusive: no newer token to compare (first link {'valid' if valid1 else 'not valid'})")
    if leaks:
        leads.append("LEAD: the reset token reached other host(s) from the reset page: " + ", ".join(leaks))
    else:
        lines.append("ok: the reset token did not reach any other host from the reset page")

    # check 5: strength
    for ln in token_strength(tokens):
        (leads if ln.startswith("LEAD") else lines).append(ln)

    # check 6: password change (grant only)
    if change_password:
        if not ui_walk_grant.state_change_granted(host):
            lines.append("password change skipped: needs the engagement's one-time `state_change: true` grant "
                         "(ui-walk-authorized.yaml, written by the human)")
        else:
            await _change_password(live, page, label, tokens, links, lines, leads)
    lines.append(f"requests sent to {host}: {sent_count} reset request(s) + link opens")
    tokens.clear()
    links.clear()
    return {"lines": lines, "leads": leads, "requests": sent_count}


async def _change_password(live, page, label, tokens, links, lines, leads):
    """Set a new password via the newest link; then test link reuse and the
    old link. The new password is staged in pass first, committed on success."""
    token = next((t for t in reversed(tokens) if t in links), None)
    link = links.get(token)
    if not link:
        lines.append("password change skipped: no in-scope reset link")
        return
    new_pw = secrets.token_urlsafe(15) + "Aa1!"
    try:
        await asyncio.to_thread(session_capture.stage_roster_password, label, new_pw)
    except session_capture.CredentialError as e:
        lines.append(f"password change skipped: {e}")
        return
    await SP.open_link(live, page, link)
    r = await form_filler.fill_form(live, page, new_password=new_pw, max_steps=1)
    new_pw = None
    # Changed = the reset form went away (not "same form still shown"), the tab
    # left the token URL, and the page shows no error. A login page with its
    # own password field afterwards is normal. Clearly NOT changed = the form
    # never got submitted. Anything else is unclear: the staged password is
    # KEPT (never lose a password the account may already use).
    same_form = any("same form still shown" in ln for ln in r["lines"])
    if r["outcome"] in ("validation_failed", "held", "no_form", "needs_human", "needs_code") or \
            (same_form and token in page.url):
        await asyncio.to_thread(session_capture.drop_staged_password, label)
        lines.append(f"password change did not complete ({r['outcome']}); pass entry unchanged")
        return
    if r["outcome"] != "submitted" or same_form or token in page.url or r.get("errors"):
        lines.append("password change result unclear: the new password is KEPT in pass as "
                     f"<entry>.next (never shown) -- the human checks which one works and runs "
                     "`pass mv -f <entry>.next <entry>` if the new one does")
        return
    try:
        await asyncio.to_thread(session_capture.commit_roster_password, label)
        lines.append("password changed; the new one is in pass (never shown) -- auto-login uses it")
    except session_capture.CredentialError as e:
        lines.append(f"password changed BUT {e}")
    reuse, _l = await _token_link_state(live, link, token)
    if reuse:
        leads.append("LEAD: the reset link still works after it was used to change the password")
    else:
        lines.append("ok: the used reset link no longer works")
    if token != tokens[0]:
        old_ok, _l = await _token_link_state(live, links[tokens[0]], tokens[0])
        if old_ok:
            leads.append("LEAD: an older reset link still works after the password was changed")
        else:
            lines.append("ok: older reset links stop working after the password change")
