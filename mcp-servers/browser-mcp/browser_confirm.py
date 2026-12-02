"""Real-browser JS/DOM confirmation for exploit-agent -- closes a gap that
existed as a documented rationalization-to-reject with no actual tool
behind it: exploit-agent.md's Phase 1.5 says "the payload appears in the
raw HTTP response" is NOT confirmed XSS -- it has to execute in an actual
browser context. Until now there was no way to check that other than
manual PoC. This drives a real Chromium (via Playwright) to check.

Idea taken (not code -- this is a from-scratch Python/Playwright
implementation, not a port) from bugbase/pentest-copilot's
backend/src/tools/handlers/magnitude-browser.ts, which wraps the
magnitude-core TS library as a single natural-language-"goal"-driven tool
with its own nested LLM loop. Deliberately NOT that shape here: HuntMCP's
calling agent (exploit-agent, already an LLM) is the reasoning layer:
these tools are low-level, deterministic primitives it drives itself
(navigate, check-marker, screenshot) -- consistent with every other
MCP server in this repo (subprocess/API wrappers, no nested agent loop),
not a second LLM hidden inside the tool.

Prefers an existing system Chrome/Chromium install (via
../browser_launch.find_browser_executable, shared with playwright-mcp)
over Playwright's own bundled browser download -- lighter setup, most
machines already have one. Falls back to Playwright's default (its own
installed browser, if `playwright install chromium` was run) when no
system browser is found.

This is Tier-2 (target-touching, actually loads and executes a live
target's JS) -- callers MUST run scripts/check-scope.sh <host> first,
exactly like every other Tier-2 tool in this repo. Not enforced inside
this module itself (consistent with how other MCP servers work -- the
calling agent enforces scope, tool_resolver.run_tool()'s subprocess
callers enforce budget); budget AND audit are both enforced here
directly since these calls don't go through run_tool()'s subprocess
chokepoint at all.

Audit logging was a real gap here until 2026-08-30: playwright-mcp's
challenge_solver.py (built after this file, same direct-Playwright shape)
called both budget_guard.enforce() and audit_log.log_call(), while this
file only ever picked up the budget half -- every browser-mcp call was
invisible to the audit trail a real engagement gets reviewed against
afterward. Fixed by mirroring challenge_solver.py's pattern exactly
(time.monotonic() around the Playwright block, log_call() with the
result's url and a None block -- there's no rate-limit/WAF classification
to make here, this module isn't the one that inspects challenge/block
signatures) rather than reinventing it.

Uses Playwright's ASYNC API (async_playwright), not sync_playwright --
deliberately, and not optional. FastMCP dispatches tool handlers on the
already-running asyncio event loop (this server's own `app.run(...)`);
sync_playwright() tries to start/manage its own event loop internally and
raises "It looks like you are using Playwright Sync API inside the
asyncio loop. Please use the Async API instead." the moment it's actually
invoked through a live MCP tool call -- confirmed live 2026-08-28 (every
tool in this file, not just a new one, failed identically). This bug was
invisible to `tests/test_playwright_mcp.py`'s pure-logic unit tests
because they never actually invoke Playwright at all, only the
`_detect_challenge_type`/`_body_still_shows_challenge` helpers -- a real
end-to-end MCP tool call was the only thing that caught it.
"""

from __future__ import annotations

import base64
import json
import os
import sys
import time
from typing import NamedTuple
from urllib.parse import urljoin, urlsplit

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from audit_log import log_call as _log_call
from browser_launch import DEFAULT_TIMEOUT_MS
from browser_launch import launch_kwargs as _launch_kwargs
from browser_launch import parse_cookie_header as _parse_cookie_header
from budget_guard import enforce as _enforce_budget

# #164: sidecar key in a session_file holding sessionStorage per origin
# ({origin: {key: value}}); Playwright's storage_state has no sessionStorage.
SESSION_STORAGE_KEY = "huntmcp_session_storage"


async def _new_page(browser, url: str, cookie_header: str | None,
                     bearer_token: str | None = None,
                     local_storage: dict[str, str] | None = None,
                     session_file: str | None = None,
                     session_storage: dict[str, str] | None = None,
                     context_options: dict | None = None):
    """Shared context/page setup for every function below -- an explicit
    BrowserContext (not the implicit one `browser.new_page()` creates) is
    required to seed cookies/headers at all, since Playwright's
    add_cookies()/set_extra_http_headers() are context-level, not
    page-level, APIs. Without this, every tool in this module could only
    ever drive a page as a logged-out visitor -- no way to exercise an
    authenticated SPA flow, a role-diff IDOR check (load the same page as
    two different sessions and compare), or anything behind a login.

    Four independent, combinable auth-seeding mechanisms, because real
    targets split across all of them:
    - session_file -- a path to a Playwright storage_state JSON file
      (cookies + localStorage/origins together). If it already exists,
      the context resumes from it instead of starting logged-out. Added
      2026-08-29: previously every browser-mcp call launched a fresh
      browser AND a fresh context, so a cookie set mid-flow (a magic-
      link click, a login form submit) was gone the instant that one
      call ended -- the next call started logged-out again, no way to
      carry a session across separate tool calls at all. Every function
      below saves the context's current storage_state back to this same
      path in its `finally` block (if session_file was given) -- except
      start_manual_intervention(), which deliberately defers the save to
      a separate finish_manual_intervention() call, since its whole point
      is keeping the context open and unsaved across the gap where a
      human is still acting in it -- so passing the SAME path across
      multiple calls makes them share one continuously-updated session --
      log in once (e.g. via fill_and_submit with a session_file set), then
      every later call with that same session_file resumes already-
      authenticated. Use a
      different path per identity (e.g. one file per test account) for
      a role-diff check across full rendered pages, not just raw HTTP
      (idor-mcp's owner/other credentials cover the raw-HTTP case).
    - cookie_header ("name=value; name2=value2") -- traditional
      cookie-based sessions, applied on top of whatever session_file
      loaded (or standalone if no session_file is used at all). Same
      shape playwright-mcp's solve_js_challenge already outputs a
      clearance cookie in.
    - bearer_token -- sent as `Authorization: Bearer <token>` on every
      request via set_extra_http_headers(). Covers APIs/SPAs that use a
      bearer token instead of (or alongside) cookies. NOT captured by
      session_file (Playwright's storage_state only covers cookies/
      localStorage, not custom extra headers) -- pass it again on every
      call that needs it, same as before session_file existed.
    - local_storage -- a modern SPA storing its own session/JWT in
      localStorage (not a cookie, not a header the browser sends
      automatically) needs the token to already be *in* localStorage
      before the app's own JS runs and reads it. add_init_script() runs
      before any page script on every new document in this context, so
      the values are there the instant the app boots, on the correct
      origin, without needing a real login flow first. This was the
      gap cookie_header alone didn't close: a target authenticating via
      "JWT in localStorage read by the SPA's own fetch() calls" (common
      in modern Vue/React apps) has no cookie and no server-set header
      to seed -- localStorage is the only place the credential lives.
      IS captured by session_file (Playwright includes localStorage in
      storage_state), so this only needs to be passed once, on the
      first call that establishes the session."""
    context_kwargs = {}
    saved_session_storage: dict = {}
    if session_file and os.path.isfile(session_file):
        state = _load_session_state(session_file)
        saved_session_storage = state.pop(SESSION_STORAGE_KEY, {}) or {}
        context_kwargs["storage_state"] = state
    # #164: extra BrowserContext options (e.g. the UI-walker's
    # service_workers="block" and fixed viewport) -- opt-in, no default change.
    context_kwargs.update(context_options or {})
    context = await browser.new_context(**context_kwargs)
    # #164: restore sessionStorage (which Playwright's storage_state drops) and
    # apply an explicit session_storage seed, each guarded to its own origin so
    # one origin's token never leaks into another origin's page.
    restore = {o: dict(kv) for o, kv in saved_session_storage.items() if isinstance(kv, dict)}
    if session_storage:
        restore.setdefault(_origin_of(url), {}).update(session_storage)
    for origin, kv in restore.items():
        if kv:
            await context.add_init_script(_session_storage_script(origin, kv))
    if cookie_header:
        await context.add_cookies(_parse_cookie_header(cookie_header, url))
    if bearer_token:
        await context.set_extra_http_headers({"Authorization": f"Bearer {bearer_token}"})
    if local_storage:
        script = "".join(
            f"localStorage.setItem({json.dumps(k)}, {json.dumps(v)});"
            for k, v in local_storage.items()
        )
        await context.add_init_script(script)
    return context, await context.new_page()


def _load_engagement():
    """Indirection so tests can inject a scope_guard.Engagement."""
    import scope_guard

    return scope_guard.load_engagement()


def _scope_filter_state(state: dict, engagement) -> dict:
    """#155: keep only explicitly in-scope cookies/origins (leading dot stripped,
    out_of_scope wins, no safe-test-host shortcut) -- the same rule
    session_capture applies -- including the sessionStorage sidecar's origins."""
    import session_capture

    out = {**state, **session_capture._filter_storage_state(state, engagement)}
    side = state.get(SESSION_STORAGE_KEY)
    if isinstance(side, dict):
        out[SESSION_STORAGE_KEY] = {o: kv for o, kv in side.items()
                                    if session_capture._explicit_in_scope(o, engagement)}
    return out


async def _save_session(context, session_file: str | None, engagement=None) -> None:
    """Persist the context's current cookies/localStorage back to
    session_file, if one was given -- called from every function's
    `finally` block, right before the browser (and therefore the
    context) closes, so the NEXT call with the same session_file resumes
    from whatever state this call left the session in (a fresh login, a
    session that rotated, a logout). Silently does nothing if
    session_file wasn't provided -- session persistence is opt-in per
    call, not a hidden default."""
    if not session_file:
        return
    os.makedirs(os.path.dirname(os.path.abspath(session_file)) or ".", exist_ok=True)
    state = await context.storage_state()
    # #164: capture sessionStorage per visited origin into a sidecar key,
    # merged over whatever origins the file already had (an origin this call
    # never visited keeps its saved values).
    side = {}
    if os.path.isfile(session_file):
        side = _load_session_state(session_file).get(SESSION_STORAGE_KEY, {}) or {}
    for page in context.pages:
        try:
            origin = await page.evaluate("location.origin")
            entries = await page.evaluate("Object.fromEntries(Object.entries(sessionStorage))")
        except Exception:
            continue
        if origin and origin != "null" and isinstance(entries, dict):
            side[origin] = entries
    if side:
        state[SESSION_STORAGE_KEY] = side
    if engagement is not None:
        state = _scope_filter_state(state, engagement)
    _write_private_json(session_file, state)


def _origin_of(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


def _session_storage_script(origin: str, kv: dict) -> str:
    sets = "".join(f"sessionStorage.setItem({json.dumps(k)}, {json.dumps(v)});" for k, v in kv.items())
    return f"if (location.origin === {json.dumps(origin)}) {{ try {{ {sets} }} catch (e) {{}} }}"


def _load_session_state(session_file: str) -> dict:
    try:
        with open(session_file) as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_private_json(path: str, data: dict) -> None:
    """Atomic 0600 write -- a session file carries cookies/tokens."""
    import tempfile

    d = os.path.dirname(os.path.abspath(path)) or "."
    fd, tmp = tempfile.mkstemp(dir=d, suffix=".tmp")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump(data, fh)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise


NONCE_GLOBAL = "__hmcp_nonce"
_NAV_WAIT_MS = 5000  # how long fill_and_submit waits for a click-triggered navigation


def _new_exec_nonce() -> str:
    """Fresh per-call random token for the execution-only oracle (#156).
    It is never placed in the URL, the marker, or any request -- the only way
    it reaches the page is the init script below, so it can only show up in
    the DOM/title if JS actually ran in that page and wrote it there."""
    import secrets
    return secrets.token_hex(16)


def _record_dialog(result: dict, message: str | None, marker: str | None, nonce: str) -> None:
    """dialog_fired = a dialog carried the marker (fact only -- an app echoing
    input does this); dialog_nonce = it carried the per-call nonce (proof)."""
    message = message or ""
    if marker and marker in message:
        result["dialog_fired"] = True
        result["dialog_text"] = message
    if nonce in message:
        result["dialog_nonce"] = True
        result["dialog_text"] = result.get("dialog_text") or "<execution nonce>"


async def _install_nonce(context, nonce: str) -> None:
    # Non-enumerable/read-only so a generic `Object.assign({}, window)` /
    # `for (k in window)` / JSON.stringify(window)-style dump on the page does
    # not copy it into the DOM and fake proof. Limit: this does not stop a
    # script that names the property directly or uses getOwnPropertyNames --
    # that is still page JS executing, which is what the oracle asserts.
    await context.add_init_script(
        f"Object.defineProperty(window, {json.dumps(NONCE_GLOBAL)}, "
        f"{{value: {json.dumps(nonce)}, enumerable: false, writable: false, configurable: false}});")


_NONCE_PROBE_JS = (
    "n => document.title.includes(n) || document.documentElement.outerHTML"
    ".replace(/<script[\\s\\S]*?<\\/script>/gi, '').includes(n)")


async def _nonce_in_page(page, nonce: str) -> bool:
    """True if the per-call nonce was written into document.title or the DOM
    of the main frame or any child frame (the init script defines it in every
    frame, so a payload rendered in an iframe counts too) -- proof that script
    executed. Marker/title reflection is NOT proof. A frame that cannot be
    evaluated (detached, navigating) is skipped, never counted as proof."""
    for frame in page.frames:
        try:
            if await frame.evaluate(_NONCE_PROBE_JS, nonce):
                return True
        except Exception:
            continue
    return False


async def check_js_execution(url: str, marker: str, wait_ms: int = 2000,
                              timeout_ms: int = DEFAULT_TIMEOUT_MS,
                              cookie_header: str | None = None,
                              bearer_token: str | None = None,
                              local_storage: dict[str, str] | None = None,
                              session_file: str | None = None,
        session_storage: dict[str, str] | None = None) -> dict:
    """Navigate to url in a real headless browser and check whether marker
    actually executed as JS, vs. merely appearing in the raw response body.
    Execution is confirmed (execution_confirmed) ONLY by the per-call nonce:
    a fresh random token exposed to the page as window.__hmcp_nonce
    (returned as exec_nonce, never in the URL/input) that the payload's own
    JS either alert()ed (dialog_nonce) or wrote into document.title/the DOM
    (nonce_proof), e.g. onerror="alert(window.__hmcp_nonce)" or
    onerror="document.title=window.__hmcp_nonce". dialog_fired (a dialog
    carrying marker), title_contains_marker and raw_html_contains_marker are
    reflection facts only, never proof: an app can alert('Saved: '+input) or
    set document.title from user input with zero execution (#156).
    cookie_header/bearer_token/local_storage/session_file (see _new_page()) seed an authenticated
    session before navigating, for confirming XSS in a logged-in-only
    view."""
    _enforce_budget("browser-mcp")
    start = time.monotonic()
    from playwright.async_api import async_playwright

    nonce = _new_exec_nonce()
    result = {
        "url": url, "marker": marker,
        "dialog_fired": False, "dialog_text": None,
        "title_contains_marker": False, "raw_html_contains_marker": False,
        "exec_nonce": nonce, "dialog_nonce": False,
        "nonce_proof": False, "execution_confirmed": False,
        "console_errors": [], "error": None,
        "status": None, "final_url": None,
    }

    async with async_playwright() as p:
        browser = await p.chromium.launch(**_launch_kwargs())
        try:
            context, page = await _new_page(browser, url, cookie_header, bearer_token, local_storage, session_file,
                                            session_storage=session_storage)
            await _install_nonce(context, nonce)

            async def _on_dialog(dialog):
                _record_dialog(result, dialog.message, marker, nonce)
                await dialog.dismiss()

            page.on("dialog", _on_dialog)
            page.on("console", lambda msg: result["console_errors"].append(msg.text)
                     if msg.type == "error" else None)

            try:
                response = await page.goto(url, timeout=timeout_ms, wait_until="domcontentloaded")
                if response is not None:
                    result["status"] = response.status
                    result["final_url"] = response.url
                await page.wait_for_timeout(wait_ms)
                result["raw_html_contains_marker"] = marker in (await response.text() if response else "")
            except Exception:
                # response.text() can fail for non-text content types; fall
                # back to the rendered content, which still tells us about
                # execution even if we can't diff against the raw body
                pass

            result["title_contains_marker"] = marker in await page.title()
            result["nonce_proof"] = result["dialog_nonce"] or await _nonce_in_page(page, nonce)
            result["execution_confirmed"] = result["nonce_proof"]
        except Exception as e:
            result["error"] = str(e)
        finally:
            await _save_session(context, session_file)
            await browser.close()

    _log_call("browser-mcp", [url], returncode=None,
              duration_ms=(time.monotonic() - start) * 1000, block=None)
    return result


async def render_dom(url: str, wait_selector: str | None = None,
                      timeout_ms: int = DEFAULT_TIMEOUT_MS,
                      cookie_header: str | None = None,
                      bearer_token: str | None = None,
                      local_storage: dict[str, str] | None = None,
                      session_file: str | None = None,
        session_storage: dict[str, str] | None = None) -> dict:
    """Return the fully rendered (post-JS) HTML for comparison against the
    raw HTTP response -- surfaces client-side-injected content, DOM
    clobbering, and anything a raw curl request would never show.
    cookie_header/bearer_token/local_storage/session_file (see _new_page()) seed an authenticated
    session before navigating -- also what makes a role-diff IDOR check
    possible: render_dom the same url once per role's cookie_header and
    compare the two results yourself."""
    _enforce_budget("browser-mcp")
    start = time.monotonic()
    from playwright.async_api import async_playwright

    result = {"url": url, "html": None, "title": None, "error": None,
              "status": None, "final_url": None}
    async with async_playwright() as p:
        browser = await p.chromium.launch(**_launch_kwargs())
        try:
            context, page = await _new_page(browser, url, cookie_header, bearer_token, local_storage, session_file,
                                            session_storage=session_storage)
            response = await page.goto(url, timeout=timeout_ms, wait_until="domcontentloaded")
            if wait_selector:
                await page.wait_for_selector(wait_selector, timeout=timeout_ms)
            result["html"] = await page.content()
            result["title"] = await page.title()
            # C1a: the real HTTP status + final (post-redirect) URL this
            # navigation actually got -- response is None only if goto()
            # itself raised before a response arrived, which the except
            # branch below already handles by leaving these at None.
            if response is not None:
                result["status"] = response.status
                result["final_url"] = response.url
        except Exception as e:
            result["error"] = str(e)
        finally:
            await _save_session(context, session_file)
            await browser.close()
    _log_call("browser-mcp", [url], returncode=None,
              duration_ms=(time.monotonic() - start) * 1000, block=None)
    return result


def _normalize_links(base_url: str, raw_links: list[dict], max_links: int) -> list[dict]:
    """Resolve relative hrefs against base_url, drop non-navigable ones
    (javascript:/mailto:/tel:/bare-fragment anchors -- not real listing
    entries), dedupe by (text, href), and cap the count so a page with
    thousands of anchors doesn't blow out the tool's return size."""
    seen: set[tuple[str, str]] = set()
    out: list[dict] = []
    for link in raw_links:
        href = (link.get("href") or "").strip()
        text = (link.get("text") or "").strip()
        if not href or href.startswith(("javascript:", "mailto:", "tel:", "#")):
            continue
        absolute = urljoin(base_url, href)
        key = (text, absolute)
        if key in seen:
            continue
        seen.add(key)
        out.append({"text": text, "href": absolute})
        if len(out) >= max_links:
            break
    return out


async def extract_page_content(url: str, wait_selector: str | None = None,
                                max_links: int = 200,
                                timeout_ms: int = DEFAULT_TIMEOUT_MS,
                                cookie_header: str | None = None,
                                bearer_token: str | None = None,
                                local_storage: dict[str, str] | None = None,
                                session_file: str | None = None,
        session_storage: dict[str, str] | None = None) -> dict:
    """Navigate to url in a real headless browser and return its rendered,
    human-readable text plus every link on the page -- the general-purpose
    "browse this page and tell me what's actually on it" primitive that
    render_dom's raw HTML doesn't give you directly (raw HTML still needs a
    parser to get to plain text/listings, and render_dom is meant for
    diffing against the unrendered response, not reading content). Distinct
    from katana-mcp's crawl(), which discovers URLs/params across a site but
    never returns a single page's actual text -- this is for reading one
    already-known page's content, including anything only JS rendering
    produces (a static fetch/curl would miss it). Requires scope-gate
    clearance first (Tier-2), same as every other tool in this module.
    cookie_header/bearer_token/local_storage/session_file (see _new_page()) seed an authenticated
    session before navigating, for reading a logged-in-only page/listing."""
    _enforce_budget("browser-mcp")
    start = time.monotonic()
    from playwright.async_api import async_playwright

    result = {"url": url, "title": None, "text": None, "links": [], "error": None,
              "status": None, "final_url": None}
    async with async_playwright() as p:
        browser = await p.chromium.launch(**_launch_kwargs())
        try:
            context, page = await _new_page(browser, url, cookie_header, bearer_token, local_storage, session_file,
                                            session_storage=session_storage)
            response = await page.goto(url, timeout=timeout_ms, wait_until="domcontentloaded")
            if response is not None:
                result["status"] = response.status
                result["final_url"] = response.url
            if wait_selector:
                await page.wait_for_selector(wait_selector, timeout=timeout_ms)
            result["title"] = await page.title()
            result["text"] = await page.inner_text("body")
            raw_links = await page.eval_on_selector_all(
                "a[href]",
                "els => els.map(e => ({text: e.innerText.trim(), href: e.getAttribute('href')}))",
            )
            result["links"] = _normalize_links(url, raw_links, max_links)
        except Exception as e:
            result["error"] = str(e)
        finally:
            await _save_session(context, session_file)
            await browser.close()
    _log_call("browser-mcp", [url], returncode=None,
              duration_ms=(time.monotonic() - start) * 1000, block=None)
    return result


async def fill_and_submit(url: str, field_values: dict[str, str], submit_selector: str,
                           then_check_marker: str | None = None,
                           timeout_ms: int = DEFAULT_TIMEOUT_MS,
                           cookie_header: str | None = None,
                           bearer_token: str | None = None,
                           local_storage: dict[str, str] | None = None,
                           session_file: str | None = None,
        session_storage: dict[str, str] | None = None,
        wait_ms: int = 2000) -> dict:
    """Fill form fields (selector -> value) and click submit_selector --
    for stored-XSS/business-logic confirmation flows that need a real
    submission, not just a GET request. If then_check_marker is given,
    checks the resulting page the same way check_js_execution does: only the
    per-call nonce (window.__hmcp_nonce) alert()ed or written into the
    title/DOM by the payload confirms (execution_confirmed); a dialog or title
    merely carrying the marker (dialog_fired / title_after_submit) never does.
    After the click (waiting for the navigation if the click causes one, with
    a short fallback when it does not) it waits wait_ms for async sinks
    before reading the page.
    cookie_header/bearer_token/local_storage/session_file (see _new_page()) seed an authenticated
    session before navigating, for a form that only appears once logged in."""
    _enforce_budget("browser-mcp")
    start = time.monotonic()
    from playwright.async_api import async_playwright

    nonce = _new_exec_nonce()
    result = {"url": url, "submitted": False, "dialog_fired": False,
              "dialog_text": None, "title_after_submit": None, "error": None,
              "exec_nonce": nonce, "dialog_nonce": False, "nonce_proof": False,
              "execution_confirmed": False, "final_url_after_submit": None,
              "status": None, "final_url": None}

    async with async_playwright() as p:
        browser = await p.chromium.launch(**_launch_kwargs())
        try:
            context, page = await _new_page(browser, url, cookie_header, bearer_token, local_storage, session_file,
                                            session_storage=session_storage)
            await _install_nonce(context, nonce)

            async def _on_dialog(dialog):
                _record_dialog(result, dialog.message, then_check_marker, nonce)
                await dialog.dismiss()

            page.on("dialog", _on_dialog)
            # Captures the INITIAL (GET) navigation's response only -- the
            # click()-triggered submit below may itself navigate (a real
            # POST), but Playwright's click() doesn't return a Response the
            # way goto() does; getting that second response would need
            # page.expect_navigation() wrapping the click, deliberately not
            # added here (this tool's own evidence is "the form was
            # submitted and what happened after", not a second wire-level
            # request/response pair -- see IMPLEMENTATION-TASK-TRACKER.md's
            # C1a row).
            response = await page.goto(url, timeout=timeout_ms, wait_until="domcontentloaded")
            if response is not None:
                result["status"] = response.status
                result["final_url"] = response.url

            for selector, value in field_values.items():
                await page.fill(selector, value, timeout=timeout_ms)

            # Wrap the click in expect_navigation so we read the POST-submit
            # page, not the pre-navigation one. A click that does not navigate
            # (JS-handled submit) just times out the short wait below -- only
            # after the click itself succeeded, so a real click failure still
            # surfaces as an error.
            from playwright.async_api import TimeoutError as _PWTimeout
            clicked = False
            try:
                async with page.expect_navigation(wait_until="domcontentloaded",
                                                  timeout=min(timeout_ms, _NAV_WAIT_MS)):
                    await page.click(submit_selector, timeout=timeout_ms)
                    clicked = True
            except _PWTimeout:
                if not clicked:
                    raise
            result["submitted"] = True
            await page.wait_for_timeout(wait_ms)
            result["title_after_submit"] = await page.title()
            result["final_url_after_submit"] = page.url
            result["nonce_proof"] = result["dialog_nonce"] or await _nonce_in_page(page, nonce)
            result["execution_confirmed"] = result["nonce_proof"]
        except Exception as e:
            result["error"] = str(e)
        finally:
            await _save_session(context, session_file)
            await browser.close()
    # Log the url + submit selector only -- not field_values, which can
    # legitimately contain a password or other secret being tested and has
    # no business sitting in a plaintext audit log.
    _log_call("browser-mcp", [url, submit_selector], returncode=None,
              duration_ms=(time.monotonic() - start) * 1000, block=None)
    return result


class _LiveIntervention(NamedTuple):
    """One open start_manual_intervention() session, tracked by session_file
    in _live_interventions below -- a NamedTuple instead of a bare tuple so
    every read/write site is self-documenting instead of everyone having to
    remember (and get right) five positional slots."""
    playwright: object
    browser: object
    context: object
    page: object
    opened_at: float


# _PENDING is a reservation placeholder, not a real intervention -- see
# start_manual_intervention()'s own comment on why it's written into
# _live_interventions BEFORE the first `await`, synchronously.
_PENDING = object()

# Module-level registry of live interventions, keyed by session_file -- the
# ONLY state that needs to survive between two separate MCP tool calls
# (start_manual_intervention / finish_manual_intervention). Every other
# function in this module deliberately launches-and-closes a browser within
# a single call; this pair is the one legitimate exception, since the whole
# point is to leave a real window open across the gap where a human is
# doing something in it by hand. Lives only in this process's memory -- an
# MCP server restart loses track of (and orphans) any still-open window,
# same tradeoff as any other in-memory-only session state in this repo.
_live_interventions: dict[str, _LiveIntervention | object] = {}

# How long an open intervention is trusted before list_open_interventions()
# flags it as likely abandoned rather than genuinely still in progress --
# same STALE_AFTER_SECONDS pattern work_registry.py uses for the identical
# root problem (a human/process never called the completion function), but
# NOT auto-closed the way a stale work-registry lock is auto-excluded: a
# human is actively meant to be looking at this window, and force-closing
# it mid-CAPTCHA/mid-login would destroy real progress (and could itself
# look like automated tampering to the target's anti-bot layer). 30 minutes
# is generous for a genuine manual step while still flagging a window that
# was clearly left open and forgotten.
INTERVENTION_STALE_AFTER_SECONDS = 30 * 60


async def start_manual_intervention(url: str, session_file: str,
                                     timeout_ms: int = DEFAULT_TIMEOUT_MS) -> dict:
    """Launch a REAL, VISIBLE (non-headless) browser window and navigate to
    url, then leave it open for a human to interact with directly --
    for whatever blocks every other tool in this module: a CAPTCHA, an
    unusual multi-step login, anything that genuinely needs a human's own
    hands, not scripted automation pretending to be one. This tool does
    NOT solve anything itself; a human does, in the real window it opens.
    Its only job is keeping that window open across the gap between this
    call and finish_manual_intervention(session_file), which captures
    whatever session state the human's actions left behind.

    Before using this for a CAPTCHA/anti-bot challenge specifically, check
    the program's own scope policy first (same reasoning as playwright-
    mcp's solve_js_challenge -- CAPTCHA/Turnstile automation and bot-score
    disputes are frequently explicitly out of scope; the anti-bot layer is
    infrastructure the customer chose to deploy, not attack surface, unless
    the program says otherwise). "Blocked by an out-of-scope anti-bot
    layer" is itself a complete, valid, reportable outcome -- not something
    this tool exists to push past regardless of scope.

    Requires a real display on whatever machine actually runs this MCP
    server -- a headless CI box or remote dev sandbox has nowhere to show
    a window at all and this will fail there; run it from your own
    machine's session, same as scripts/connect-burp.sh's own
    "Burp must already be open" constraint.

    Call finish_manual_intervention(session_file) once the human is done
    -- every other browser-mcp/obscura-mcp tool that accepts session_file
    can then resume from exactly that state (see _new_page()'s docstring
    for the full session_file mechanism; this pair is the one exception to
    its "every function below saves in its own finally block" claim --
    saving is deliberately deferred to finish_manual_intervention here)."""
    _enforce_budget("browser-mcp")
    if session_file in _live_interventions:
        return {
            "error": (
                f"a manual intervention is already open for session_file={session_file!r} "
                "-- call finish_manual_intervention(session_file) first, or use a different "
                "session_file for a second, independent intervention"
            )
        }
    # Reserve the slot SYNCHRONOUSLY, before any `await` -- this is what
    # actually closes the race two concurrent calls for the same
    # session_file would otherwise hit (both could pass the membership
    # check above before either finished launching a browser, since
    # FastMCP dispatches tool calls as separate asyncio tasks on one loop;
    # nothing else here awaits between the check and this line, so no
    # other task can interleave in between).
    _live_interventions[session_file] = _PENDING
    start = time.monotonic()
    from playwright.async_api import async_playwright

    p = await async_playwright().start()
    browser = None
    try:
        browser = await p.chromium.launch(**_launch_kwargs(headless=False))
        context, page = await _new_page(browser, url, None, None, None, session_file)
        await page.goto(url, timeout=timeout_ms, wait_until="domcontentloaded")
    except Exception as e:
        del _live_interventions[session_file]  # release the reservation
        if browser is not None:
            try:
                await browser.close()
            except Exception:
                pass  # already dead / never fully came up -- nothing more to clean up
        await p.stop()
        return {"error": str(e)}

    _live_interventions[session_file] = _LiveIntervention(p, browser, context, page, time.monotonic())
    _log_call("browser-mcp", ["start_manual_intervention", url], returncode=None,
              duration_ms=(time.monotonic() - start) * 1000, block=None)
    return {
        "status": "open", "url": url, "session_file": session_file,
        "message": (
            "Browser window open. Solve whatever's blocking by hand, then call "
            f"finish_manual_intervention(session_file={session_file!r}) when done."
        ),
    }


async def finish_manual_intervention(session_file: str) -> dict:
    """Capture the current session state (cookies/localStorage) from a
    window opened by start_manual_intervention(session_file=...), save it
    to session_file, and close the window. Every other browser-mcp/
    obscura-mcp tool that accepts session_file resumes from exactly this
    state on its next call -- whatever the human's manual solving left
    behind (a cleared CAPTCHA cookie, a completed login, an MFA-passed
    session) is what those calls now see."""
    entry = _live_interventions.get(session_file)
    if entry is None:
        return {
            "error": (
                f"no open manual intervention for session_file={session_file!r} -- "
                "call start_manual_intervention(url, session_file) first"
            )
        }
    if entry is _PENDING:
        return {"error": f"session_file={session_file!r} is still starting up -- try again shortly"}
    p, browser, context, page, opened_at = _live_interventions.pop(session_file)
    start = time.monotonic()
    result = {"session_file": session_file, "final_url": None, "final_title": None, "error": None}
    try:
        result["final_url"] = page.url
        result["final_title"] = await page.title()
        # #155: a human-driven window may have passed through a third-party IdP;
        # persist only in-scope state, and fail CLOSED (write nothing) with no engagement
        try:
            engagement = _load_engagement()
        except Exception as e:
            result["error"] = ("no active engagement -- refusing to write an unfiltered session file "
                               f"(write engagement.yaml first): {e}")
        else:
            await _save_session(context, session_file, engagement)
    except Exception as e:
        result["error"] = str(e)
    # Close/stop guarded separately from the state-capture above -- a human
    # closing the real window by hand instead of leaving it open (a very
    # plausible thing to do once done) makes browser.close()/p.stop()
    # themselves raise on an already-dead connection. That must not skip
    # the other cleanup step or propagate out of this function -- the
    # _live_interventions entry is already popped either way, so silently
    # continuing past an already-closed browser is correct here, not a
    # swallowed real error.
    try:
        await browser.close()
    except Exception:
        pass
    try:
        await p.stop()
    except Exception:
        pass
    _log_call("browser-mcp", ["finish_manual_intervention", session_file], returncode=None,
              duration_ms=(time.monotonic() - start) * 1000, block=None)
    return result


async def list_open_interventions() -> list[dict]:
    """Every manual intervention currently open (started via
    start_manual_intervention, not yet finished) -- how long each has been
    open, and whether it's past INTERVENTION_STALE_AFTER_SECONDS and
    likely just forgotten rather than someone still actively working in
    it. Not auto-closed (see INTERVENTION_STALE_AFTER_SECONDS's own
    comment for why) -- this is a discoverability aid, so a genuinely
    stuck one doesn't blend in with a normal in-progress one."""
    now = time.monotonic()
    out = []
    for sf, entry in _live_interventions.items():
        if entry is _PENDING:
            out.append({"session_file": sf, "open_seconds": 0.0, "likely_abandoned": False, "status": "starting"})
            continue
        open_seconds = now - entry.opened_at
        out.append({
            "session_file": sf,
            "open_seconds": round(open_seconds, 1),
            "likely_abandoned": open_seconds > INTERVENTION_STALE_AFTER_SECONDS,
        })
    return out


async def screenshot_base64(url: str, wait_ms: int = 1000,
                             timeout_ms: int = DEFAULT_TIMEOUT_MS,
                             cookie_header: str | None = None,
                             bearer_token: str | None = None,
                             local_storage: dict[str, str] | None = None,
                             session_file: str | None = None,
        session_storage: dict[str, str] | None = None) -> dict:
    """Full-page screenshot as base64 PNG -- visual PoC evidence for the
    report's "screenshot + PoC" requirement.
    cookie_header/bearer_token/local_storage/session_file (see _new_page()) seed an
    authenticated session before navigating, for
    a screenshot of a logged-in-only view."""
    _enforce_budget("browser-mcp")
    start = time.monotonic()
    from playwright.async_api import async_playwright

    result = {"url": url, "screenshot_base64": None, "error": None}
    async with async_playwright() as p:
        browser = await p.chromium.launch(**_launch_kwargs())
        try:
            context, page = await _new_page(browser, url, cookie_header, bearer_token, local_storage, session_file,
                                            session_storage=session_storage)
            await page.goto(url, timeout=timeout_ms, wait_until="domcontentloaded")
            await page.wait_for_timeout(wait_ms)
            png_bytes = await page.screenshot(full_page=True)
            result["screenshot_base64"] = base64.b64encode(png_bytes).decode()
        except Exception as e:
            result["error"] = str(e)
        finally:
            await _save_session(context, session_file)
            await browser.close()
    _log_call("browser-mcp", [url], returncode=None,
              duration_ms=(time.monotonic() - start) * 1000, block=None)
    return result


# #164: viewable screenshots. A full-page PNG as base64 overflows the tool
# output limit, so the agent could never actually SEE the page it captured.
# Default now: a JPEG file (viewport 1280 wide, clipped to SCREENSHOT_MAX_HEIGHT)
# under the engagement's screenshots/ dir; the agent opens it with Read.
SCREENSHOT_VIEWPORT = {"width": 1280, "height": 800}
SCREENSHOT_MAX_HEIGHT = 4000
SCREENSHOT_JPEG_QUALITY = 70


def _screenshot_dir() -> str:
    import engagement_paths

    return engagement_paths.resolve_dir(
        "screenshots",
        legacy_default=os.path.join(engagement_paths.ENGAGEMENTS_ROOT, "_no-active-engagement", "screenshots"))


async def _capture_jpeg(page, out_dir: str) -> dict:
    """Screenshot an already-loaded page to a capped JPEG; returns
    {path, width, height}. Used by screenshot_to_file and by the UI-walker."""
    import secrets
    from datetime import datetime, timezone

    await page.set_viewport_size(SCREENSHOT_VIEWPORT)
    full_h = await page.evaluate("Math.max(document.documentElement.scrollHeight, document.body ? document.body.scrollHeight : 0)")
    height = max(1, min(int(full_h or SCREENSHOT_VIEWPORT["height"]), SCREENSHOT_MAX_HEIGHT))
    width = SCREENSHOT_VIEWPORT["width"]
    host = (urlsplit(page.url).hostname or "page").replace(":", "_")
    name = f"{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S')}-{host}-{secrets.token_hex(3)}.jpg"
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, name)
    await page.screenshot(path=path, type="jpeg", quality=SCREENSHOT_JPEG_QUALITY, full_page=True,
                          clip={"x": 0, "y": 0, "width": width, "height": height})
    return {"path": path, "width": width, "height": height}


async def screenshot_to_file(url: str, wait_ms: int = 1000,
                             timeout_ms: int = DEFAULT_TIMEOUT_MS,
                             cookie_header: str | None = None,
                             bearer_token: str | None = None,
                             local_storage: dict[str, str] | None = None,
                             session_file: str | None = None,
                             session_storage: dict[str, str] | None = None,
                             out_dir: str | None = None) -> dict:
    """Navigate and save a capped JPEG screenshot; returns
    {path, width, height, status, final_url, error}."""
    _enforce_budget("browser-mcp")
    start = time.monotonic()
    from playwright.async_api import async_playwright

    result = {"url": url, "path": None, "width": None, "height": None,
              "status": None, "final_url": None, "error": None}
    context = None
    async with async_playwright() as p:
        browser = await p.chromium.launch(**_launch_kwargs())
        try:
            context, page = await _new_page(browser, url, cookie_header, bearer_token, local_storage,
                                            session_file, session_storage=session_storage)
            response = await page.goto(url, timeout=timeout_ms, wait_until="domcontentloaded")
            await page.wait_for_timeout(wait_ms)
            if response is not None:
                result["status"] = response.status
                result["final_url"] = response.url
            result.update(await _capture_jpeg(page, out_dir or _screenshot_dir()))
        except Exception as e:
            result["error"] = str(e)
        finally:
            if context is not None:
                await _save_session(context, session_file)
            await browser.close()
    _log_call("browser-mcp", [url], returncode=None,
              duration_ms=(time.monotonic() - start) * 1000, block=None)
    return result
