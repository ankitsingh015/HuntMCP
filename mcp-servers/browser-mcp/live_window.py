"""Phase A live-window mode: the AI works inside an identity's kept-open,
already-saved capture window (session_capture._live_captures).

- AI tabs: every AI action runs in a tab the AI opened in that window (a
  sticky "agent tab" for observe/act, throwaway tabs for render/screenshot/
  live_request). Every other tab is the human's and is never touched.
- No in-window scope block (user decision 2026-12-12): SSO, CDNs, Cloudflare
  and every other host load freely; an out-of-scope main-frame hop in an AI
  tab is only noted as a warning. The URL a tool is CALLED with is still
  scope-checked at the tool entry, as every browser-mcp tool already does.
- State change: an in-scope non-GET request from an AI tab is sent only
  under the human-written one-per-engagement grant (`state_change: true` in
  ui-walk-authorized.yaml); without it the request is held back and
  reported. Logout / account-delete / payment controls are never clicked.
- CAPTCHA / Cloudflare challenge / 2FA: the AI never solves them. It sends a
  desktop notification and waits; when the human has solved it in the
  window, the same call simply continues.
- Human clicks: in-scope API/document requests from the human's tabs are
  kept in memory (method, redacted URL, status, body KEY names, ids of
  created objects; never header, cookie or value data) as leads.

Playwright objects belong to the browser-mcp server's own event loop, so
everything here runs as plain coroutines on that loop (async MCP tools),
never in a worker thread.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import time
from contextlib import asynccontextmanager
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import redact
import scan_headers
import scope_guard
import session_capture
import session_refresh
import ui_walk_grant
import ui_walk_logic as L

HUMAN_LOG_MAX = 500
SNAPSHOT_MAX_CHARS = 15000
BODY_MAX_CHARS = 5000
DEFAULT_WAIT_S = 180
MAX_WAIT_S = 900
_POLL_S = 1.0
_SETTLE_MS = 600
_ACT_TIMEOUT_MS = 10000
# PR-B (A3): after the roster password was typed on a login host, an AI tab's
# non-GET to that host (the login POST, a follow-up MFA step) is let through
# the state-change guard for this long.
LOGIN_ARM_S = 60
SECRET_REFS = ("password",)

# Playwright's aria refs: "e12", or "f2e12" once the tab navigated to a new
# document / for an element inside a frame (the f<N> prefix names the frame).
_REF_RE = re.compile(r"^(?:f\d{1,6})?e\d{1,6}$")
ACTIONS = ("click", "type", "select", "press", "scroll", "navigate", "upload")
_API_TYPES = frozenset({"document", "xhr", "fetch"})
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_METHOD_RE = re.compile(r"^[A-Z]{3,10}$")

_CAPTCHA_SELECTOR = session_refresh._CAPTCHA_SELECTOR
_CF_SELECTOR = ("#challenge-form, #challenge-stage, #cf-challenge-running, "
                "iframe[src*='challenges.cloudflare.com']")
_CF_TITLE_RE = re.compile(r"^(just a moment|attention required)", re.IGNORECASE)
_TWOFA_SELECTOR = ("input[autocomplete='one-time-code'], input[name*='otp' i], input[id*='otp' i], "
                   "input[name*='totp' i], input[name*='2fa' i], input[id*='2fa' i]")

# Values to mask in anything returned: what is typed in password / one-time-code fields.
_SECRET_FIELD_JS = """() => {
  const out = [];
  const walk = (root) => {
    for (const el of root.querySelectorAll('input')) {
      const t = (el.getAttribute('type') || '').toLowerCase();
      const ac = (el.getAttribute('autocomplete') || '').toLowerCase();
      if ((t === 'password' || ac === 'one-time-code' || ac.endsWith('password')) && el.value) out.push(el.value);
    }
    for (const el of root.querySelectorAll('*')) if (el.shadowRoot) walk(el.shadowRoot);
  };
  walk(document);
  return out;
}"""

_CONTROL_JS = """(el) => ({
  text: (el.innerText || el.value || '').slice(0, 200),
  aria_label: el.getAttribute('aria-label') || el.getAttribute('title') || '',
  href: el.getAttribute('href') || '',
  tag: el.tagName.toLowerCase(),
  role: el.getAttribute('role') || '',
  type: el.getAttribute('type') || ''
})"""

# Headers a page's fetch() cannot set (the browser drops them silently).
_FORBIDDEN_HEADERS = frozenset({
    "accept-charset", "accept-encoding", "access-control-request-headers",
    "access-control-request-method", "connection", "content-length", "cookie", "cookie2",
    "date", "dnt", "expect", "host", "keep-alive", "origin", "referer", "set-cookie", "te",
    "trailer", "transfer-encoding", "upgrade", "via", "permissions-policy",
})

_FETCH_JS = """async ([url, method, headers, body]) => {
  const safe = method === 'GET' || method === 'HEAD' || method === 'OPTIONS';
  const init = {method, headers, credentials: 'include', redirect: safe ? 'follow' : 'manual'};
  if (body !== null && method !== 'GET' && method !== 'HEAD') init.body = body;
  const r = await fetch(url, init);
  const text = await r.text();
  const h = {};
  r.headers.forEach((v, k) => { h[k] = v; });
  return {status: r.status, url: r.url, redirected: r.redirected, headers: h, body: text.slice(0, 20000)};
}"""

_IDOR_PARAM_RE = re.compile(r"(^|_)(id|uuid|uid|user|account|org|team|tenant|owner|order|invoice|doc|file)s?(_?id)?$",
                            re.IGNORECASE)
_MASS_ASSIGN_RE = re.compile(r"role|admin|is_?staff|permission|privilege|price|amount|discount|owner|"
                             r"user_?id|org_?id|tenant|plan|credit|balance|verified|approved|status|scope",
                             re.IGNORECASE)
_REDIRECT_PARAM_RE = re.compile(r"^(redirect|redirect_uri|redirect_url|return|returnto|return_to|returnurl|"
                                r"next|url|callback|continue|dest|destination|goto|target)$", re.IGNORECASE)
_ID_SEGMENT_RE = re.compile(r"^(\d{1,19}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|"
                            r"[0-9a-f]{24})$", re.IGNORECASE)


class LiveWindowError(Exception):
    """A non-secret, agent-facing reason a live-window action cannot run."""


# ------------------------------------------------------------------ pure logic

def redact_url(url: str) -> str:
    """URL with secret-named query values (token, code, state, session, ...)
    replaced by a redaction marker; everything else kept for the lead."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "(unparseable URL)"
    if not parts.query:
        return url
    pairs = []
    for k, v in parse_qsl(parts.query, keep_blank_values=True):
        if v and (redact.is_secret_key(k) or k.lower() in ("code", "state", "sig", "signature", "key")):
            v = "REDACTED"
        pairs.append((k, v))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(pairs), ""))


def body_keys(post_data: str | None, content_type: str = "") -> list[str]:
    """Top-level (and one nested level of) KEY names of a JSON or form body.
    Never a value."""
    if not post_data:
        return []
    keys: list[str] = []
    try:
        obj = json.loads(post_data)
    except (ValueError, TypeError):
        obj = None
    if isinstance(obj, dict):
        for k, v in list(obj.items())[:60]:
            keys.append(str(k))
            if isinstance(v, dict):
                keys.extend(f"{k}.{kk}" for kk in list(v.keys())[:20])
        return keys
    if "json" in (content_type or "").lower():
        return []
    try:
        return [k for k, _ in parse_qsl(post_data, keep_blank_values=True)][:60]
    except ValueError:
        return []


def created_ids(body_obj) -> list[str]:
    """ids a create-style JSON response returned (top level or one level down)."""
    out: list[str] = []
    if not isinstance(body_obj, dict):
        return out
    candidates = [body_obj] + [v for v in body_obj.values() if isinstance(v, dict)][:5]
    for obj in candidates:
        for k in ("id", "uuid", "_id"):
            v = obj.get(k)
            if isinstance(v, (str, int)) and not isinstance(v, bool) and str(v):
                out.append(str(v)[:64])
    return out[:5]


def lead_hints(entry: dict) -> list[str]:
    """Cheap, explainable hints for what to test on a recorded human request.
    Hints only -- every claim still needs a real test + validator."""
    hints: list[str] = []
    try:
        parts = urlsplit(entry.get("url") or "")
    except ValueError:
        return hints
    segs = [s for s in parts.path.split("/") if s]
    qs = parse_qsl(parts.query, keep_blank_values=True)
    if any(_ID_SEGMENT_RE.match(s) for s in segs) or any(_IDOR_PARAM_RE.search(k) for k, _ in qs):
        hints.append("idor: object id in the request -- replay it as another roster identity")
    keys = entry.get("body_keys") or []
    mass = sorted({k for k in keys if _MASS_ASSIGN_RE.search(k)})
    if mass:
        hints.append(f"mass-assignment: privileged-looking fields {mass[:6]} -- try changing/adding them")
    if any(_IDOR_PARAM_RE.search(k.split(".")[-1]) for k in keys):
        hints.append("idor: id field in the body -- swap it for another identity's object")
    if any(_REDIRECT_PARAM_RE.match(k) for k, _ in qs):
        hints.append("open-redirect: redirect/callback parameter")
    if entry.get("created_ids"):
        hints.append("own-object: the human created this object (counts as own) -- "
                     "test read/edit/delete of it as another identity")
    return hints


def mask_values(text: str, values) -> str:
    """Mask typed secret field values (password / one-time-code fields), then
    run the shape-based redactor (JWTs, header/key=value secrets). A textbox
    line whose value IS a secret is masked whole-value; free-text occurrences
    (and JSON-escaped copies) are masked for values of 4+ characters, so a
    1-3 character value cannot garble the whole tree."""
    secrets = {v for v in values or [] if isinstance(v, str) and v}
    if secrets:
        out = []
        for line in text.split("\n"):
            head, sep, val = line.rpartition(": ")
            if sep and val.strip().strip('"') in secrets:
                line = f"{head}{sep}[MASKED]"
            out.append(line)
        text = "\n".join(out)
        for v in sorted((v for v in secrets if len(v) >= 4), key=len, reverse=True):
            for form in {v, json.dumps(v)[1:-1]}:
                text = text.replace(form, "[MASKED]")
    return redact.redact_text(text)


def check_ref(ref: str) -> str:
    if not isinstance(ref, str) or not _REF_RE.match(ref):
        raise LiveWindowError(f"invalid ref {ref!r} -- use a ref like 'e12' / 'f2e12' from observe()")
    return ref


def split_headers(headers: dict | None) -> tuple[dict, list[str]]:
    """(headers a page fetch can send, names the browser would drop)."""
    keep, dropped = {}, []
    for k, v in (headers or {}).items():
        name = str(k).strip()
        low = name.lower()
        if low in _FORBIDDEN_HEADERS or low.startswith(("sec-", "proxy-")):
            dropped.append(name)
        else:
            keep[name] = str(v)
    return keep, dropped


def is_cf_challenge(status: int | None, headers: dict | None, body: str = "") -> bool:
    h = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    if h.get("cf-mitigated", "").lower() == "challenge":
        return True
    return bool(status in (403, 503) and re.search(r"<title>\s*(Just a moment|Attention Required)", body or "", re.IGNORECASE))


def clamp_wait(wait_s) -> float:
    try:
        return max(0.0, min(float(wait_s), MAX_WAIT_S))
    except (TypeError, ValueError):
        return float(DEFAULT_WAIT_S)


# ------------------------------------------------------------ window lookup

def live_for(identity_label: str):
    """The saved, still-open capture window for identity_label, or None."""
    session_capture._safe_label(identity_label)
    live = session_capture.saved_live_window(identity_label)
    if live is None or live.closed:
        return None
    return live


def require_live(identity_label: str, allow_login: bool = False):
    """The identity's open, saved capture window. allow_login=True (observe /
    act only) also accepts a window whose login is still in progress, so the
    agent can log the identity in itself (A3) before finish_capture saves it."""
    try:
        live = live_for(identity_label)
        if live is None and allow_login:
            live = session_capture._live_or_none(identity_label, None)
    except ValueError as e:
        raise LiveWindowError(str(e)) from e
    if live is None:
        if allow_login:
            raise LiveWindowError(
                f"no open capture window for {identity_label!r} -- start_capture first (then "
                "observe/act can log in there; finish_capture saves it)")
        raise LiveWindowError(
            f"no open, saved capture window for {identity_label!r} -- start_capture + "
            "finish_capture first (the window stays open after saving)")
    ensure_canary_tap(live)
    return live


def ensure_canary_tap(live) -> None:
    """B3: every response this identity's window receives is scanned for
    other identities' canaries (idempotent; best-effort)."""
    try:
        import canary_tap
        canary_tap.attach(live.context, live.label)
    except Exception:  # noqa: BLE001, S110 -- the tap never breaks a window
        pass


def live_for_session_file(session_file: str | None):
    """Live-window default: a tool given a roster identity's session_file uses
    that identity's open window when there is one."""
    if not session_file:
        return None, None
    try:
        label = session_refresh.label_for_session_file(session_file)
    except Exception:  # noqa: BLE001 -- unknown file: no live window
        return None, None
    if not label:
        return None, None
    try:
        live = live_for(label)
        if live is not None:
            ensure_canary_tap(live)
        return live, label
    except ValueError:
        return None, None


def entry_scope_check(live, url: str) -> None:
    """The tool-entry scope check every browser-mcp tool already does."""
    if not isinstance(url, str) or not url.startswith(("http://", "https://")):
        raise LiveWindowError(f"not an http(s) URL: {url!r}")
    if not scope_guard.is_in_scope(url, live.engagement):
        raise LiveWindowError(f"{url!r} is out of scope for this engagement")


# ---------------------------------------------------------- human recorder

def attach_human_recorder(live) -> None:
    """Record in-scope API/document requests from the HUMAN's tabs (every tab
    the AI did not open). Idempotent per window."""
    if getattr(live, "_human_recorder", False):
        return
    live._human_recorder = True

    async def on_response(resp) -> None:
        try:
            await _record_human(live, resp)
        except Exception:  # noqa: BLE001 -- a recorder bug never breaks the window
            pass

    live.context.on("response", on_response)
    ensure_canary_tap(live)


async def _record_human(live, resp) -> None:
    req = resp.request
    if req.resource_type not in _API_TYPES:
        return
    try:
        page = req.frame.page
    except Exception:  # noqa: BLE001 -- service worker / detached frame
        page = None
    if page is not None and await owner_page(page, live.ai_pages) is not None:
        return
    url = req.url
    if not scope_guard.is_in_scope(url, live.engagement):
        return
    method = req.method.upper()
    ctype = ""
    try:
        ctype = (await req.all_headers()).get("content-type", "")
    except Exception:  # noqa: BLE001
        pass
    entry = {
        "method": method, "url": redact_url(url), "status": resp.status, "type": req.resource_type,
        "body_keys": [],
        "created_ids": [],
    }
    if method not in _SAFE_METHODS:
        try:
            entry["body_keys"] = body_keys(req.post_data, ctype)
        except Exception:  # noqa: BLE001 -- binary / undecodable body (e.g. an upload): keep the lead
            entry["body_keys"] = ["(binary body)"]
    if method in ("POST", "PUT") and 200 <= resp.status < 300:
        try:
            rtype = (await resp.all_headers()).get("content-type", "")
            if "json" in rtype:
                text = await resp.text()
                if len(text) <= 65536:
                    entry["created_ids"] = created_ids(json.loads(text))
        except Exception:  # noqa: BLE001
            pass
    live.human_seq += 1
    entry["seq"] = live.human_seq
    entry["ts"] = round(time.time(), 1)
    live.human_log.append(entry)
    if len(live.human_log) > HUMAN_LOG_MAX:
        del live.human_log[: len(live.human_log) - HUMAN_LOG_MAX]


def human_activity(live, since: int = 0, limit: int = 50) -> list[dict]:
    rows = [e for e in live.human_log if e.get("seq", 0) > int(since or 0)]
    rows = rows[-max(1, min(int(limit or 50), 200)):]
    return [{**e, "hints": lead_hints(e)} for e in rows]


# ---------------------------------------------------------------- AI tabs

def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


async def _register_ai_page(live, page) -> None:
    live.ai_pages.add(page)
    page._hm_live = live

    def on_nav(frame) -> None:
        try:
            if frame.parent_frame is None:
                url = frame.url or ""
                _disarm_after_login(live, url)
                if url.startswith("http") and not scope_guard.is_in_scope(url, live.engagement):
                    host = _host(url)
                    if host and host not in live.scope_notes:
                        live.scope_notes.append(host)
        except Exception:  # noqa: BLE001
            pass

    async def on_popup(popup) -> None:
        await _register_ai_page(live, popup)

    def on_close(*_a) -> None:
        live.ai_pages.discard(page)
        if live.agent_page is page:
            live.agent_page = None

    page.on("framenavigated", on_nav)
    page.on("popup", on_popup)
    page.on("close", on_close)
    page._hm_held = []


async def owner_page(page, owned) -> object | None:
    """The top-most page in `owned` among `page` and its openers (popup chain,
    depth 5), else None. Lets a WINDOW-level route govern a popup from its
    very first request, before any popup event could attach page-level hooks;
    held requests are reported on the tab the AI actually drives."""
    p, found = page, None
    for _ in range(5):
        if p is None:
            break
        if p in owned:
            found = p
        try:
            p = await p.opener()
        except Exception:  # noqa: BLE001 -- closed
            break
    return found


async def _request_page(route):
    try:
        return route.request.frame.page
    except Exception:  # noqa: BLE001 -- a service worker's own request has no page
        return None


async def ensure_ai_guard(live) -> None:
    """Install, once per window, the window-level route for AI tabs (and the
    popups they open): _state_change_route for those, untouched fallback for
    the human's tabs."""
    _refresh_research_header(live)
    if getattr(live, "_ai_guard", False):
        return
    live._ai_guard = True

    async def guard(route) -> None:
        owner = await owner_page(await _request_page(route), live.ai_pages)
        if owner is None or owner in live.walk_pages:
            await route.fallback()   # the human's tab, or a UI-walk tab (the walker's own guard decides)
            return
        await _state_change_route(live, owner, route)

    live._ai_guard_fn = guard
    await live.context.route("**/*", guard)


async def _drop_guard_if_idle(live) -> None:
    """No AI tab left: remove the window-level route again, so the human's
    tabs are no longer intercepted (Playwright routing disables the HTTP cache)."""
    guard = getattr(live, "_ai_guard_fn", None)
    if live.ai_pages or guard is None:
        return
    live._ai_guard, live._ai_guard_fn = False, None
    await _quiet(live.context.unroute("**/*", guard))


def _held(page) -> list:
    held = getattr(page, "_hm_held", None)
    if held is None:
        held = []
        page._hm_held = held
    return held


def _refresh_research_header(live) -> None:
    """Decision 8 (PR-B): the program's researcher header (engagement.yaml
    scan_header_name / scan_header_value -- the same one every scanner tool
    already sends) for AI-tab requests. Re-read once per tool call, not per
    request; an invalid config means no header (scan_headers' own rule)."""
    try:
        hdr = scan_headers.load_scan_header()
    except Exception:  # noqa: BLE001
        hdr = {}
    live._research_hdr = hdr if hdr and "error" not in hdr else None


def research_headers_for(live, url: str) -> dict:
    """{name: value} for an in-scope url (scan_headers' destination boundary:
    never sent to an out-of-scope host such as an IdP or CDN), else {}."""
    hdr = getattr(live, "_research_hdr", None)
    if not hdr:
        return {}
    try:
        if not scope_guard.is_in_scope(url, live.engagement):
            return {}
    except ValueError:
        return {}
    return {hdr["name"]: hdr["value"]}


async def _continue(live, route) -> None:
    extra = research_headers_for(live, route.request.url)
    if not extra:
        await route.continue_()
        return
    headers = dict(await route.request.all_headers())
    headers = {k: v for k, v in headers.items() if k.lower() not in {n.lower() for n in extra}}
    headers.update(extra)
    await route.continue_(headers=headers)


def _disarm_after_login(live, url: str) -> None:
    """An AI tab left the login page on an armed host (the login redirected
    to the app): the login is over, so its state-change allowance ends."""
    host = _host(url)
    if host in (getattr(live, "login_armed", None) or {}) and not _is_login_page(live, url):
        live.login_armed.pop(host, None)


def take_login_arm(live, host: str) -> bool:
    """True (and one use consumed) when host is armed for the login."""
    arm = (getattr(live, "login_armed", None) or {}).get(host)
    if not arm or time.monotonic() >= arm[0] or arm[1] <= 0:
        return False
    arm[1] -= 1
    return True


async def _state_change_route(live, page, route) -> None:
    """In-scope non-GET from an AI tab: sent only under the engagement's
    one-time state_change grant -- or, for LOGIN_ARM_S after the agent typed
    the roster password on that login host, as the login itself (A3). A
    payment-provider non-GET is never sent. Everything else (any host, any
    GET) goes through untouched, with the researcher header on in-scope hosts."""
    req = route.request
    try:
        method = req.method.upper()
        if method in _SAFE_METHODS:
            await _continue(live, route)
            return
        host = _host(req.url)
        if L.is_payment_host(host):
            _held(page).append(f"{method} {host} (payment provider -- never sent)")
            await route.abort()
            return
        if scope_guard.is_in_scope(req.url, live.engagement) \
                and not ui_walk_grant.state_change_granted(host) and not take_login_arm(live, host):
            _held(page).append(f"{method} {redact_url(req.url)}")
            await route.abort()
            return
        await _continue(live, route)
    except Exception:  # noqa: BLE001 -- page closed mid-request
        try:
            await route.abort()
        except Exception:  # noqa: BLE001
            pass


async def agent_tab(live):
    """The AI's sticky observe/act tab in this window (opened on first use)."""
    page = live.agent_page
    if page is not None:
        try:
            if not page.is_closed():
                return page
        except Exception:  # noqa: BLE001
            pass
    await ensure_ai_guard(live)
    page = await live.context.new_page()
    await _register_ai_page(live, page)
    live.agent_page = page
    return page


@asynccontextmanager
async def temp_tab(live):
    await ensure_ai_guard(live)
    page = await live.context.new_page()
    await _register_ai_page(live, page)
    try:
        yield page
    finally:
        try:
            await page.close()
        except Exception:  # noqa: BLE001
            pass
        live.ai_pages.discard(page)
        await _drop_guard_if_idle(live)


def take_held(page) -> list[str]:
    held = list(getattr(page, "_hm_held", []) or [])
    try:
        page._hm_held.clear()
    except Exception:  # noqa: BLE001
        pass
    return held


# ------------------------------------------------------- challenge handling

async def challenge_kind(page) -> str | None:
    """'captcha' / 'cloudflare' / '2fa' when the page needs the human, else None."""
    try:
        if await page.locator(_CAPTCHA_SELECTOR).count():
            return "captcha"
        if await page.locator(_CF_SELECTOR).count() or _CF_TITLE_RE.match((await page.title()) or ""):
            return "cloudflare"
        if await page.locator(_TWOFA_SELECTOR).count():
            return "2fa"
    except Exception:  # noqa: BLE001 -- navigating / closed: judge on the next poll
        return None
    return None


async def wait_for_human(live, page, wait_s: float) -> dict:
    """If the page shows a CAPTCHA / Cloudflare challenge / 2FA prompt: notify
    the human once and wait (polling every second) until it is gone or wait_s
    runs out. The AI never interacts with the challenge itself."""
    kind = await challenge_kind(page)
    if kind is None:
        return {"status": "clear"}
    what = {"captcha": "a CAPTCHA", "cloudflare": "a Cloudflare check", "2fa": "a 2FA / one-time code"}[kind]
    session_refresh.notify(f"HuntMCP: {what} in {live.label}'s window",
                           "Please solve it in that window; the agent continues by itself.")
    try:
        await page.bring_to_front()
    except Exception:  # noqa: BLE001
        pass
    deadline = time.monotonic() + clamp_wait(wait_s)
    while time.monotonic() < deadline:
        await asyncio.sleep(_POLL_S)
        if live.closed:
            raise LiveWindowError(f"the window for {live.label!r} was closed")
        try:
            if page.is_closed():
                raise LiveWindowError("the AI tab was closed")
        except LiveWindowError:
            raise
        except Exception:  # noqa: BLE001
            pass
        if await challenge_kind(page) is None:
            await _settle(page)
            return {"status": "solved", "kind": kind}
    return {"status": "waiting_for_human", "kind": kind}


async def _settle(page) -> None:
    try:
        await page.wait_for_load_state("domcontentloaded", timeout=5000)
    except Exception:  # noqa: BLE001
        pass
    await asyncio.sleep(_SETTLE_MS / 1000)


# ------------------------------------------------------------ observe / act

async def secret_values(page) -> list[str]:
    values: list[str] = []
    for frame in page.frames:
        try:
            values.extend(await frame.evaluate(_SECRET_FIELD_JS))
        except Exception:  # noqa: BLE001 -- cross-origin / detached frame
            continue
    return values


def typed_secrets_of(page) -> list[str]:
    live = getattr(page, "_hm_live", None)
    return list(getattr(live, "typed_secrets", None) or [])


_SHOWS_VALUE_JS = """(values) => {
  const hit = (root) => {
    for (const el of root.querySelectorAll('input, textarea')) if (values.includes(el.value)) return true;
    for (const el of root.querySelectorAll('*')) if (el.shadowRoot && hit(el.shadowRoot)) return true;
    return false;
  };
  return hit(document);
}"""


async def shows_typed_secret(page) -> bool:
    """True when a typed roster password sits in any field of the page (a
    screenshot would show it if the field is not a masked password input)."""
    values = typed_secrets_of(page)
    if not values:
        return False
    for frame in page.frames:
        try:
            if await frame.evaluate(_SHOWS_VALUE_JS, values):
                return True
        except Exception:  # noqa: BLE001
            continue
    return False


async def snapshot(page) -> str:
    """Accessibility tree with refs (Playwright mode='ai'), password / OTP
    field values masked, truncated."""
    try:
        text = await page.aria_snapshot(mode="ai")
    except Exception as e:  # noqa: BLE001
        return f"(no accessibility snapshot: {type(e).__name__})"
    text = mask_values(text, [*await secret_values(page), *typed_secrets_of(page)])
    if len(text) > SNAPSHOT_MAX_CHARS:
        text = text[:SNAPSHOT_MAX_CHARS] + "\n... [truncated]"
    return text


async def control_class(locator) -> str:
    try:
        ctrl = await locator.evaluate(_CONTROL_JS)
    except Exception:  # noqa: BLE001
        return "other"
    return L.classify_control(ctrl)


def _upload_dir() -> str:
    import engagement_paths

    return engagement_paths.resolve_dir("uploads")


def _check_upload_path(path: str) -> str:
    """Uploads come only from the engagement's own uploads/ directory."""
    base = os.path.realpath(_upload_dir())
    real = os.path.realpath(path if os.path.isabs(path) else os.path.join(base, path))
    if os.path.commonpath([base, real]) != base or not os.path.isfile(real):
        raise LiveWindowError(f"upload files must exist inside the engagement's uploads/ directory ({base})")
    return real


_PW_FIELD_JS = """(el) => ({
  tag: el.tagName.toLowerCase(),
  type: (el.getAttribute('type') || '').toLowerCase()
})"""
_LOGIN_PAGE_RE = L._LOGIN_PATH_RE
# Phase B (B2, user decision 2026-12-17): creating the identity's OWN test
# account is a login-like step -- in a window whose login is still in progress
# (the sign-up flow) a sign-up page counts as a login page, so the arm survives
# /signup -> /signup/verify. A SAVED window never gets it: there a settings page
# such as /account/registration must not unlock state change.
_SIGNUP_PAGE_RE = re.compile(r"/(sign-?up|sign_up|register|registration|create-account|join)\b", re.IGNORECASE)
LOGIN_ARM_MAX_REQUESTS = 3


def _is_login_page(live, url: str) -> bool:
    """A login page: a login- or sign-up-like path, or the capture's / roster's login_url path."""
    path = urlsplit(url).path or "/"
    if _LOGIN_PAGE_RE.search(path) or (not getattr(live, "saved", False) and _SIGNUP_PAGE_RE.search(path)):
        return True
    paths = {urlsplit(live.login_url or "").path or "/"}
    try:
        roster_url = session_capture.roster_entry(live.label).get("login_url")
        if roster_url:
            paths.add(urlsplit(str(roster_url)).path or "/")
    except (KeyError, ValueError):
        pass
    return path in paths


async def type_secret(live, page, ref: str, secret_ref: str) -> str:
    """A3 auto-login: type the identity's roster password (from `pass`) into
    the password field `ref` -- only an <input type=password>, only in a
    frame whose URL (read by Playwright, never by page JS) is on one of the
    identity's login hosts. The value is read in-process just before typing,
    never returned, logged or put in an error, and masked in every later
    snapshot of this window. On a login page (or while the window's login is
    still in progress) the host is armed: up to LOGIN_ARM_MAX_REQUESTS
    non-GETs to it within LOGIN_ARM_S pass the state-change guard as the login."""
    if secret_ref not in SECRET_REFS:
        raise LiveWindowError(f"unknown secret_ref {secret_ref!r}; expected one of {', '.join(SECRET_REFS)}")
    loc = page.locator(f"aria-ref={check_ref(ref)}")
    try:
        handle = await loc.element_handle(timeout=_ACT_TIMEOUT_MS)
    except Exception as e:  # noqa: BLE001
        raise LiveWindowError(f"could not find {ref} ({type(e).__name__}) -- observe() again") from None
    return await type_secret_handle(live, handle, ref)


async def type_secret_handle(live, handle, ref: str, value: str | None = None) -> str:
    """type_secret on an element handle. value=None: the roster password
    (read from `pass` here); a value: a NEW password the caller generated
    (B6 reset) -- same field / host checks, masked the same way."""
    try:
        frame = await handle.owner_frame()
        frame_url = frame.url if frame is not None else ""
        info = await handle.evaluate(_PW_FIELD_JS)
    except Exception as e:  # noqa: BLE001
        raise LiveWindowError(f"could not find {ref} ({type(e).__name__}) -- observe() again") from None
    if info.get("tag") != "input" or info.get("type") != "password":
        raise LiveWindowError(f"refused: secret_ref='password' is typed only into a password field "
                              f"(<input type=password>); {ref} is a {info.get('tag')}"
                              f"{'[type=' + info['type'] + ']' if info.get('type') else ''}")
    host = _host(frame_url)
    allowed = session_capture.login_hosts(live.label, live.login_url, live.engagement)
    if host not in allowed:
        raise LiveWindowError(f"refused: {host or '(no host)'} is not a login host for {live.label!r} "
                              f"(allowed: {', '.join(sorted(allowed)) or 'none'}; add it to the roster's "
                              "login_url / login_hosts if this is the identity's real login page)")
    if value is not None:
        password = value
    else:
        try:
            password = await asyncio.to_thread(session_capture.roster_password, live.label)
        except session_capture.CredentialError as e:
            raise LiveWindowError(str(e)) from None
    live.typed_secrets.add(password)
    try:
        await handle.fill(password, timeout=_ACT_TIMEOUT_MS)
        if await handle.evaluate(_PW_FIELD_JS) != info:      # the page swapped the field meanwhile
            await handle.fill("", timeout=_ACT_TIMEOUT_MS)
            raise LiveWindowError(f"refused: {ref} stopped being a password field while typing -- cleared")
    except LiveWindowError:
        raise
    except Exception as e:  # noqa: BLE001 -- never echo the exception text (could quote the value)
        raise LiveWindowError(f"could not type into {ref} ({type(e).__name__})") from None
    finally:
        password = None
    if not live.saved or _is_login_page(live, frame_url):
        live.login_armed[host] = [time.monotonic() + LOGIN_ARM_S, LOGIN_ARM_MAX_REQUESTS]
        return f"typed {live.label}'s roster password into {ref} (value never shown); login POST allowed"
    live.login_armed.pop(host, None)
    return (f"typed {live.label}'s roster password into {ref} (value never shown). Not a login page: "
            "a state-changing request it triggers still needs the state_change grant")


async def act(live, page, action: str, ref: str = "", value: str = "", secret_ref: str = "") -> str:
    """Perform one action in the agent tab. Returns a short non-secret note."""
    if action not in ACTIONS:
        raise LiveWindowError(f"unknown action {action!r}; expected one of {', '.join(ACTIONS)}")
    if secret_ref:
        if action != "type":
            raise LiveWindowError("secret_ref works only with action='type'")
        if value:
            raise LiveWindowError("pass either value or secret_ref, not both")
        return await type_secret(live, page, ref, secret_ref)
    if action == "navigate":
        entry_scope_check(live, value)
        if L.is_mutating_get_url(value):
            raise LiveWindowError("refused: that URL looks like logout / delete -- never opened by the AI")
        await page.goto(value, timeout=30000, wait_until="domcontentloaded")
        return f"navigated to {_host(value)}"
    if action == "scroll" and not ref:
        try:
            dy = int(value or 600)
        except ValueError:
            dy = 600
        await page.mouse.wheel(0, max(-5000, min(dy, 5000)))
        return "scrolled"
    if action == "press" and not ref:
        focused = page.locator("*:focus")
        if await focused.count() and await control_class(focused.first) in L.NEVER_CLICK:
            raise LiveWindowError("refused: the focused control looks like logout / account-delete / "
                                  "payment -- never pressed")
        await page.keyboard.press(str(value or "Enter")[:32])
        return "key pressed"
    loc = page.locator(f"aria-ref={check_ref(ref)}")
    if action in ("click", "press"):
        cls = await control_class(loc)
        if cls in L.NEVER_CLICK:
            raise LiveWindowError(f"refused: {ref} looks like a {cls} control -- never clicked "
                                  "(it would end the session or spend money)")
    if action == "click":
        await loc.click(timeout=_ACT_TIMEOUT_MS)
        return f"clicked {ref}"
    if action == "type":
        await loc.fill(str(value), timeout=_ACT_TIMEOUT_MS)
        return f"typed into {ref}"
    if action == "select":
        await loc.select_option(str(value), timeout=_ACT_TIMEOUT_MS)
        return f"selected in {ref}"
    if action == "press":
        await loc.press(str(value or "Enter")[:32], timeout=_ACT_TIMEOUT_MS)
        return f"key pressed in {ref}"
    if action == "scroll":
        await loc.scroll_into_view_if_needed(timeout=_ACT_TIMEOUT_MS)
        return f"scrolled to {ref}"
    # upload
    await loc.set_input_files(_check_upload_path(str(value)), timeout=_ACT_TIMEOUT_MS)
    return f"uploaded a file into {ref}"


# --------------------------------------------------------- window repeater

async def live_request(live, method: str, url: str, headers: dict | None = None,
                       body: str | None = None) -> dict:
    """Send one request from INSIDE the live window (the page's own fetch, so
    the browser attaches its cookies -- incl. a human-solved Cloudflare
    clearance -- and its real TLS/HTTP stack). Same-origin with the tab;
    headers the browser refuses to set are dropped and reported."""
    method = (method or "GET").upper()
    if not _METHOD_RE.match(method):
        raise LiveWindowError(f"invalid method {method!r}")
    entry_scope_check(live, url)
    host = _host(url)
    if method not in _SAFE_METHODS and not ui_walk_grant.state_change_granted(host):
        raise LiveWindowError(
            f"{method} changes state: needs the engagement's one-time grant (`state_change: true` in "
            "ui-walk-authorized.yaml, written by the human) -- nothing sent")
    keep, dropped = split_headers(headers)
    origin = f"{urlsplit(url).scheme}://{urlsplit(url).netloc}"
    await _pace()
    page = live.agent_page if live.agent_page is not None and _same_origin(live.agent_page, origin) else None
    if page is not None:
        r = await _fetch_in(page, url, method, keep, body, dropped)
    else:
        async with temp_tab(live) as tab:
            await tab.goto(origin + "/", timeout=30000, wait_until="domcontentloaded")
            r = await _fetch_in(tab, url, method, keep, body, dropped)
    _scan_canaries(live, url, r)
    return r


def _scan_canaries(live, url: str, r: dict) -> None:
    """B3: the body this fetch returned is scanned here, synchronously -- the
    window's response tap cannot read it once a temp tab has closed."""
    try:
        import canary_ledger
        ctype = str((r.get("headers") or {}).get("content-type") or "")
        canary_ledger.scan(r.get("body") or "", viewer=live.label, source="browser",
                           where=r.get("url") or url, ctype=ctype, status=r.get("status"))
    except Exception:  # noqa: BLE001, S110 -- the ledger never breaks a request
        pass


def _same_origin(page, origin: str) -> bool:
    try:
        if page.is_closed():
            return False
        u = urlsplit(page.url)
        return f"{u.scheme}://{u.netloc}" == origin
    except Exception:  # noqa: BLE001
        return False


async def _fetch_in(page, url, method, headers, body, dropped) -> dict:
    r = await page.evaluate(_FETCH_JS, [url, method, headers, body or None])
    r["dropped_headers"] = dropped
    r["cf_challenge"] = is_cf_challenge(r.get("status"), r.get("headers"), r.get("body") or "")
    return r


async def _pace() -> None:
    try:
        delay = float(scope_guard.load_engagement().min_request_interval_s or 0.0)
    except Exception:  # noqa: BLE001
        delay = 0.0
    if delay:
        await asyncio.sleep(min(delay, 30.0))


def take_scope_notes(live, before: int) -> list[str]:
    return [f"out-of-scope hop in an AI tab (not blocked): {h}" for h in live.scope_notes[before:]]


# ------------------------------------------------------- UI-walk in the window

class LiveContext:
    """A BrowserContext look-alike for the UI-walker that is limited to the
    walker's OWN tabs of the live window. Routes, listeners, bindings and init
    scripts go on those pages only (never the human's tabs); `pages` lists
    only them (the walker closes "every other page" after a click); close()
    closes only them. Cookie / storage / request access goes to the real
    window context (the walker only clears its own canary cookies there)."""

    def __init__(self, live, page):
        self._live = live
        self._ctx = live.context
        self._pages: list = []
        self._routes: list = []
        self._ws_routes: list = []
        self._listeners: list = []
        self._page_listeners: list = []
        self._bindings: list = []
        self._scripts: list = []
        self._headers: dict | None = None
        self._track(page)

    # -- page bookkeeping
    def _track(self, page) -> None:
        self._pages.append(page)
        self._live.ai_pages.add(page)
        self._live.walk_pages.add(page)
        page.on("popup", self._on_popup)
        page.on("close", lambda *_a: self._forget(page))

    def _forget(self, page) -> None:
        self._live.ai_pages.discard(page)
        self._live.walk_pages.discard(page)

    async def _on_popup(self, popup) -> None:
        await self._adopt(popup)

    async def _adopt(self, page) -> None:
        self._track(page)
        for event, handler in self._listeners:
            page.on(event, handler)
        for name, cb in self._bindings:
            await _quiet(page.expose_binding(name, cb))
        for kw in self._scripts:
            await _quiet(page.add_init_script(**kw))
        for url, handler in self._ws_routes:
            await _quiet(page.route_web_socket(url, handler))
        if self._headers:
            await _quiet(page.set_extra_http_headers(self._headers))
        for handler in self._page_listeners:
            res = handler(page)
            if asyncio.iscoroutine(res):
                await res

    @property
    def pages(self) -> list:
        return [p for p in self._pages if not p.is_closed()]

    # -- per-page hooks
    async def route(self, url, handler) -> None:
        """Window-level route limited to the walker's own pages AND the popups
        they open (opener chain) -- a popup is covered from its first request.
        Every other tab's request falls back untouched."""
        own = self._pages

        async def guard(route) -> None:
            if await owner_page(await _request_page(route), own) is None:
                await route.fallback()
                return
            res = handler(route)
            if asyncio.iscoroutine(res):
                await res

        self._routes.append((url, guard))
        await self._ctx.route(url, guard)

    async def route_web_socket(self, url, handler) -> None:
        self._ws_routes.append((url, handler))
        for p in self.pages:
            await p.route_web_socket(url, handler)

    def on(self, event: str, handler) -> None:
        if event == "page":
            self._page_listeners.append(handler)
            return
        self._listeners.append((event, handler))
        for p in self.pages:
            p.on(event, handler)

    async def expose_binding(self, name, callback) -> None:
        self._bindings.append((name, callback))
        for p in self.pages:
            await p.expose_binding(name, callback)

    async def add_init_script(self, script=None, path=None) -> None:
        kw = {"script": script} if script is not None else {"path": path}
        self._scripts.append(kw)
        for p in self.pages:
            await p.add_init_script(**kw)

    async def set_extra_http_headers(self, headers: dict) -> None:
        self._headers = dict(headers)
        for p in self.pages:
            await p.set_extra_http_headers(self._headers)

    async def new_page(self):
        page = await self._ctx.new_page()
        await self._adopt(page)
        return page

    async def new_cdp_session(self, page):
        return await self._ctx.new_cdp_session(page)

    # -- shared window state
    async def cookies(self, *a, **kw):
        return await self._ctx.cookies(*a, **kw)

    async def clear_cookies(self, **kw) -> None:
        if not kw.get("name"):
            raise LiveWindowError("refusing to clear all cookies of the human's live window")
        await self._ctx.clear_cookies(**kw)

    async def add_cookies(self, cookies) -> None:
        await self._ctx.add_cookies(cookies)

    async def storage_state(self, *a, **kw):
        return await self._ctx.storage_state(*a, **kw)

    @property
    def request(self):
        return self._ctx.request

    async def close(self) -> None:
        for url, guard in self._routes:
            await _quiet(self._ctx.unroute(url, guard))
        self._routes.clear()
        for p in list(self._pages):
            await _quiet(p.close())
            self._forget(p)
        self._pages.clear()


async def _quiet(aw) -> None:
    try:
        await aw
    except Exception:  # noqa: BLE001 -- a closed page / unsupported hook is not fatal
        return


async def open_walk_tab(live):
    """A new walker tab in the live window + its LiveContext (no AI-tab
    state-change route: the walker enforces its own send policy)."""
    page = await live.context.new_page()
    return LiveContext(live, page), page

