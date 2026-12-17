"""B2 self-provisioning: the agent creates a roster identity's OWN test
account by itself, in that identity's capture window.

The HUMAN writes the roster entry (label, expected_email -- e.g. a
`base+label@domain` alias of a shared test mailbox -- mailbox, password_ref).
Then provision():
  1. makes sure the `pass` entry exists (`pass generate` when missing; the
     value is never read here),
  2. optionally has an INVITER identity (saved window) send the invite to
     this identity's address (B1 fill; its POST needs the state_change grant,
     because it changes the inviter's org),
  3. opens (or reuses) this identity's capture window, goes to the sign-up
     page -- or the invite link from this identity's own mail -- and fills the
     form with B1 (the roster password typed into the password fields arms the
     sign-up POST, user decision 2026-12-17),
  4. applies the e-mailed one-time code or opens the verification link (only
     mail to this identity's address, newer than the sign-up; links only on
     in-scope hosts),
  5. calls finish_capture, which saves by itself when whoami matches the
     roster's expected_email.

Never returned: the password, a code, a link or a token. CAPTCHA stays human.
"""

from __future__ import annotations

import asyncio
import time

import form_filler
import identity_mail
import live_window as LW
import scope_guard
import session_capture

MAIL_POLL_S = 3.0
MAX_MAIL_WAIT_S = 600


async def wait_mail(label: str, since_ts: float, pick, wait_s: float, poll_s: float = MAIL_POLL_S):
    """Poll identity `label`'s own mail (newer than since_ts) until pick(msgs)
    returns something, or wait_s ran out (-> None)."""
    deadline = time.monotonic() + max(0.0, min(float(wait_s), MAX_MAIL_WAIT_S))
    while True:
        try:
            msgs = await asyncio.to_thread(session_capture.identity_messages, label, since_ts)
        except session_capture.MailError as e:
            raise LW.LiveWindowError(f"mailbox: {e}") from None
        hit = pick(msgs)
        if hit:
            return hit
        if time.monotonic() >= deadline:
            return None
        await asyncio.sleep(poll_s)


def in_scope_links(msgs, engagement, link_host: str = "", used=()) -> list[str]:
    """Links from the mail that the agent may open: in scope (and on
    link_host when given), never an unsubscribe / logout / delete link, never
    one this flow already opened (`used`: links / their tokens -- mail dated a
    few seconds before an action still passes the clock-skew window)."""
    out = []
    for url in identity_mail.find_links(msgs, {link_host} if link_host else None):
        if not url.startswith(("http://", "https://")):
            continue
        if url in used or (identity_mail.token_of(url) or url) in used:
            continue
        low = url.lower()
        if "unsubscribe" in low or LW.L.is_mutating_get_url(url):
            continue
        # EXPLICIT scope only: the mail is sender-controlled, so scope_guard's
        # safe-test-host shortcut (loopback) must not apply to its links
        if session_capture._explicit_in_scope(url, engagement):
            out.append(url)
    # a token-bearing link (verify / invite / reset) first
    return sorted(out, key=lambda u: identity_mail.token_of(u) is None)


async def open_link(live, page, url: str) -> None:
    LW.entry_scope_check(live, url)
    tok = identity_mail.token_of(url)
    if tok:                       # masked in every later report of this tab's URL / tree
        live.typed_secrets.add(tok)
    await page.goto(url, timeout=30000, wait_until="domcontentloaded")
    await LW._settle(page)


async def apply_code(live, page, ref: str, code: str) -> None:
    """Type an e-mailed code into the AI tab's field `ref` (masked afterwards)."""
    loc = page.locator(f"aria-ref={LW.check_ref(ref)}")
    live.typed_secrets.add(code)
    try:
        await loc.fill(code, timeout=LW._ACT_TIMEOUT_MS)
    except Exception as e:  # noqa: BLE001 -- never echo exception text (could quote the code)
        raise LW.LiveWindowError(f"could not type into {ref} ({type(e).__name__})") from None


async def use_mail(live, page, ref: str = "", link_host: str = "", max_age_s: float = 600,
                   wait_s: float = 0) -> str:
    """The `use_mail` tool: ref -> type the newest e-mailed code into that
    field; link_host -> open the newest in-scope link on that host."""
    if bool(ref) == bool(link_host):
        raise LW.LiveWindowError("pass exactly one of ref (type a code) or link_host (open a link)")
    since = time.time() - max(0.0, min(float(max_age_s), 24 * 3600))
    if ref:
        code = await wait_mail(live.label, since, identity_mail.best_code, wait_s)
        if not code:
            return f"no code in {live.label}'s mail from the last {int(max_age_s)} s"
        await apply_code(live, page, ref, code)
        return f"typed the e-mailed code into {ref} (value never shown)"
    host = link_host.strip().lower()
    links = await wait_mail(live.label, since, lambda m: in_scope_links(m, live.engagement, host), wait_s)
    if not links:
        return f"no in-scope {host} link in {live.label}'s mail from the last {int(max_age_s)} s"
    await open_link(live, page, links[0])
    return f"opened the e-mailed {host} link (URL not shown)"


def _check_roster(label: str) -> tuple[dict, str]:
    session_capture._safe_label(label)
    try:
        entry = session_capture.roster_entry(label)
    except KeyError:
        raise LW.LiveWindowError(f"unknown identity label {label!r} -- the human adds it to the roster "
                                 "first (label, expected_email, mailbox, password_ref)") from None
    try:
        address = session_capture.identity_address(label)
    except session_capture.MailError as e:
        raise LW.LiveWindowError(str(e)) from None
    return entry, address


async def _window(label: str, signup_url: str, lines: list[str]):
    live = session_capture._live_or_none(label, None)
    if live is not None:
        lines.append(f"using {label}'s open capture window")
        return live
    res = await session_capture.start_capture(label, signup_url)
    if res.get("status") != "open":
        raise LW.LiveWindowError(f"could not open {label}'s capture window: {res.get('error')}")
    live = session_capture._live_or_none(label, None)
    if live is None:
        raise LW.LiveWindowError(f"{label}'s capture window closed right away")
    try:
        LW.attach_human_recorder(live)
    except Exception:  # noqa: BLE001 -- lead recording is best-effort
        pass
    lines.append(f"opened {label}'s capture window")
    return live


async def _verify_by_mail(live, page, since: float, wait_s: float, r: dict, lines: list[str],
                          used: set) -> bool:
    """After the sign-up submit: apply an e-mailed code (the page asks for one)
    or open the e-mailed verification link. Returns False when stuck."""
    if r["outcome"] == "needs_code":
        code = await wait_mail(live.label, since, identity_mail.best_code, wait_s)
        if not code:
            lines.append(f"no code arrived in {live.label}'s mail within {int(wait_s)} s")
            return False
        r2 = await form_filler.fill_form(live, page, secret_overrides={form_filler.OTP_KEY: code})
        lines.extend(r2["lines"][1:])
        lines.append(f"code step: {r2['outcome']}")
        if r2.get("errors"):
            lines.append("the page shows a message after the code step: " + " | ".join(r2["errors"]))
            return False
        return r2["outcome"] == "submitted"

    def pick(msgs):
        links = in_scope_links(msgs, live.engagement, used=used)
        if links:
            return ("link", links[0])
        code = identity_mail.best_code(msgs)
        return ("code", code) if code else None

    hit = await wait_mail(live.label, since, pick, wait_s)
    if not hit:
        lines.append(f"no verification mail within {int(wait_s)} s (maybe none is needed)")
        return True
    if hit[0] == "link":
        used.update({hit[1], identity_mail.token_of(hit[1]) or hit[1]})
        await open_link(live, page, hit[1])
        lines.append(f"opened the verification link from {live.label}'s mail (URL not shown)")
        return True
    lines.append("a code arrived but the page has no code field -- left for the agent (use_mail)")
    return True


async def provision(label: str, signup_url: str, inviter_label: str = "", invite_url: str = "",
                    wait_s: float = 120) -> dict:
    lines: list[str] = []
    _entry, address = _check_roster(label)
    try:
        how = await asyncio.to_thread(session_capture.ensure_roster_password, label)
    except session_capture.CredentialError as e:
        raise LW.LiveWindowError(str(e)) from None
    lines.append(f"password: {how} in pass (never shown)")
    engagement = scope_guard.load_engagement()
    for url in (signup_url, invite_url):
        if url and (not url.startswith(("http://", "https://")) or not scope_guard.is_in_scope(url, engagement)):
            raise LW.LiveWindowError(f"{url!r} is not an in-scope http(s) URL")
    since = time.time()
    if inviter_label:
        if not invite_url:
            raise LW.LiveWindowError("inviter_label needs invite_url (the inviter's invite page)")
        inviter = LW.require_live(inviter_label)
        ipage = await LW.agent_tab(inviter)
        await open_link(inviter, ipage, invite_url)
        r = await form_filler.fill_form(inviter, ipage, overrides={"email": address})
        lines += [f"invite ({inviter_label}): {ln}" for ln in r["lines"][1:]]
        if r["outcome"] == "held":
            lines.append("the invite was NOT sent: it changes the inviter's org, so it needs the engagement's "
                         "one-time `state_change: true` grant (ui-walk-authorized.yaml, written by the human)")
            return {"outcome": "held", "lines": lines}
        if r["outcome"] != "submitted":
            return {"outcome": f"invite_{r['outcome']}", "lines": lines}
        lines.append(f"invite sent by {inviter_label} to {label}'s address")
    live = await _window(label, signup_url, lines)
    page = await LW.agent_tab(live)
    used: set = set()
    if inviter_label:
        links = await wait_mail(label, since, lambda m: in_scope_links(m, engagement), wait_s)
        if not links:
            lines.append(f"no invite mail for {label} within {int(wait_s)} s")
            return {"outcome": "no_invite_mail", "lines": lines}
        used.update({links[0], identity_mail.token_of(links[0]) or links[0]})
        await open_link(live, page, links[0])
        lines.append(f"opened the invite link from {label}'s mail (URL not shown)")
    else:
        await open_link(live, page, signup_url)
    since = time.time()
    r = await form_filler.fill_form(live, page)
    lines.extend(r["lines"])
    if r["outcome"] in ("held", "signup_wall", "needs_human", "validation_failed", "no_form"):
        if r.get("held"):
            lines.append("held back: " + "; ".join(r["held"]))
        return {"outcome": r["outcome"], "lines": lines}
    if not await _verify_by_mail(live, page, since, wait_s, r, lines, used):
        return {"outcome": "verification_failed", "lines": lines}
    res = await session_capture.finish_capture(label, wait_s=min(float(wait_s), 60.0))
    status = res.get("status") or ("error" if res.get("error") else "?")
    lines.append(f"finish_capture: {status}" + (f" ({res['error']})" if res.get("error") else ""))
    return {"outcome": "provisioned" if res.get("captured") else "account_created_not_saved",
            "lines": lines, "capture": res}


