"""B1 smart form filler (browser side). Fills the form in an identity's AI tab
of its live window with valid harmless test data, submits it, reads the
validation result and retries; follows multi-step wizards.

- Values: form_fill_logic (type / constraint / label aware, canary in every
  free-text value). Email = the identity's roster expected_email.
- Password fields: the roster password via live_window.type_secret_handle
  (password input on a login host only; never shown) -- or a caller-given
  new password (B6). Plain-text overrides into a password field are refused.
- One-time-code fields: only via a secret override (the mail flow), masked.
- The submit goes through the window's state-change guard like any act():
  an in-scope non-GET is held back without the grant (or the login/sign-up
  arm) and the run stops there. Logout / account-delete / payment controls
  are never clicked. CAPTCHA / 2FA: the human (wait_for_human), never solved.
- The report shows field names, kinds and the generated test values only --
  never a password, code, or a value the page had prefilled.
"""

from __future__ import annotations

import asyncio
import re
from urllib.parse import urlsplit

import canary_ledger
import form_fill_logic as F
import live_window as LW
import session_capture
import signup_wall

_VIS = """const vis = (e) => { if (!e) return false; const r = e.getBoundingClientRect();
  const st = getComputedStyle(e); return (r.width > 0 || r.height > 0) && st.visibility !== 'hidden'
  && st.display !== 'none'; };"""

_FIELD_JS = """(el) => {
  %s
  const tag = el.tagName.toLowerCase();
  const type = tag === 'input' ? (el.getAttribute('type') || 'text').toLowerCase() : '';
  let label = '';
  if (el.labels && el.labels.length) label = Array.from(el.labels).map(l => l.innerText).join(' ');
  label = (el.getAttribute('aria-label') || label || '').trim().replace(/\\s+/g, ' ').slice(0, 80);
  const attr = (n) => { const v = el.getAttribute(n); return v === null || v === '' ? null : v; };
  let message = el.validationMessage || '';
  const ids = el.getAttribute('aria-describedby');
  if (ids) message += ' ' + ids.split(/\\s+/).map(i => (document.getElementById(i) || {}).innerText || '').join(' ');
  return {tag, type, name: el.getAttribute('name') || '', id: el.id || '', label,
    placeholder: el.getAttribute('placeholder') || '', autocomplete: el.getAttribute('autocomplete') || '',
    role: el.getAttribute('role') || '', visible: vis(el), disabled: !!el.disabled, readonly: !!el.readOnly,
    required: !!el.required || el.getAttribute('aria-required') === 'true', pattern: attr('pattern'),
    minlength: el.minLength > 0 ? el.minLength : null, maxlength: el.maxLength > 0 ? el.maxLength : null,
    min: attr('min'), max: attr('max'), step: attr('step'),
    has_value: (type === 'checkbox' || type === 'radio') ? !!el.checked : !!el.value,
    options: tag === 'select' ? Array.from(el.options).slice(0, 200).map(o => ({v: o.value,
      t: (o.text || '').trim().slice(0, 40), d: o.disabled})) : null,
    selected: tag === 'select' ? el.value : null,
    valid: el.validity ? el.validity.valid : true,
    aria_invalid: el.getAttribute('aria-invalid') === 'true',
    message: message.trim().slice(0, 200)};
}""" % _VIS

_PICK_FORM_JS = """() => {
  %s
  const fillable = (f) => Array.from(f.querySelectorAll('input, select, textarea')).filter(e => vis(e)
    && !['hidden', 'submit', 'button', 'reset', 'image'].includes((e.getAttribute('type') || '').toLowerCase())).length;
  let best = null, n = 0;
  for (const f of document.querySelectorAll('form')) { const c = fillable(f); if (c > n) { n = c; best = f; } }
  return best || document.body;
}""" % _VIS

_CONTAINER_OF_JS = "(el) => el.tagName === 'FORM' ? el : (el.closest('form') || document.body)"

_SUBMIT_JS = """(root) => {
  %s
  const cands = Array.from(root.querySelectorAll('button, input[type=submit], input[type=image], [role=button]'))
    .filter(b => vis(b) && !b.disabled);
  const t = (b) => ((b.innerText || b.value || b.getAttribute('aria-label') || '') + '').trim();
  let s = cands.find(b => b.tagName === 'INPUT' || (b.tagName === 'BUTTON' && b.form
    && (b.getAttribute('type') || 'submit').toLowerCase() === 'submit'));
  if (!s) s = cands.find(b => /^(next|continue|submit|sign ?up|register|create|save|send|invite|reset|join|get started|verify|confirm|done|finish|request)/i.test(t(b)));
  return s || null;
}""" % _VIS

_ERRORS_JS = """() => {
  %s
  const out = [];
  const sel = '[role=alert], [aria-live=assertive], .error, .errors, .invalid-feedback, .field-error, '
    + '[class*="error" i], [class*="invalid" i]';
  for (const el of document.querySelectorAll(sel)) {
    if (!vis(el)) continue;
    const t = (el.innerText || '').trim().replace(/\\s+/g, ' ');
    if (t && t.length < 200 && !out.includes(t)) out.push(t);
    if (out.length >= 6) break;
  }
  return out;
}""" % _VIS

MAX_STEPS = 5
# secret_overrides key: "the one-time-code field, whatever it is called"
OTP_KEY = "__otp__"
MAX_RETRIES = 3
# a changed page counts as the NEXT STEP of the same form only when it stayed
# on the same path or its path looks like a wizard / onboarding step -- never
# an unrelated app form (a "create project" box) after the sign-up landed
_WIZARD_PATH_RE = re.compile(r"step|onboard|setup|wizard|sign-?up|register|verif|welcome|profile|join",
                             re.IGNORECASE)


def _is_next_step(url_before: str, url_after: str) -> bool:
    a, b = urlsplit(url_before or ""), urlsplit(url_after or "")
    if (a.scheme, a.netloc) != (b.scheme, b.netloc):
        return False
    return a.path == b.path or bool(_WIZARD_PATH_RE.search(b.path))


async def _collect(page, ref: str):
    """(container handle, [(handle, info)]) of the form to fill."""
    if ref:
        try:
            el = await page.locator(f"aria-ref={LW.check_ref(ref)}").element_handle(timeout=LW._ACT_TIMEOUT_MS)
        except Exception as e:  # noqa: BLE001
            raise LW.LiveWindowError(f"could not find {ref} ({type(e).__name__}) -- observe() again") from None
        container = (await el.evaluate_handle(_CONTAINER_OF_JS)).as_element()
    else:
        container = (await page.evaluate_handle(_PICK_FORM_JS)).as_element()
    if container is None:
        return None, []
    out = []
    for h in await container.query_selector_all("input, select, textarea"):
        try:
            out.append((h, await h.evaluate(_FIELD_JS)))
        except Exception:  # noqa: BLE001 -- detached meanwhile
            continue
    return container, out


def _identity_ctx(live) -> dict:
    try:
        email = session_capture.roster_entry(live.label).get("expected_email")
    except (KeyError, ValueError):
        email = None
    try:
        oob = canary_ledger.oob_domain()
    except Exception:  # noqa: BLE001 -- no listener: the harmless example.com URL
        oob = None
    return {"canary": canary_ledger.new_token(), "email": email if isinstance(email, str) else None,
            "tokens": {}, "oob_domain": oob, "page_url": ""}


def _field_ctx(ctx: dict, key: str) -> dict:
    """B3: every field gets its own canary (same field on a retry: same token)."""
    tokens = ctx.setdefault("tokens", {})
    if key not in tokens:
        tokens[key] = canary_ledger.new_token()
    return {**ctx, "canary": tokens[key]}


def _ledger(live, ctx: dict, key: str, token: str, value: str) -> None:
    """Record the field's canary once it is actually typed (ledger: identity,
    field, page; the object id is linked later by the response tap)."""
    if token not in value:
        return
    try:
        canary_ledger.record(token, live.label, key, page=ctx.get("page_url") or "", source="fill_form")
    except Exception:  # noqa: BLE001, S110 -- the ledger never breaks a fill
        pass


async def _fill_fields(live, fields, ctx, attempts, overrides, secret_overrides, new_password,
                       retrying: set) -> tuple[list[str], list[str]]:
    """Fill every control. Returns (report lines, problems)."""
    lines, problems = [], []
    radio_done: set = set()
    groups_checked = {i.get("name") for _h, i in fields if i.get("type") == "radio" and i.get("has_value")}
    for h, info in fields:
        kind = F.kind_of(info)
        key = F.field_key(info)
        if kind == "skip":
            continue
        att = attempts.get(key, 0)
        try:
            hit, sval = F.match_override(info, secret_overrides)
            if not hit and kind == "otp" and secret_overrides.get(OTP_KEY):
                hit, sval = True, str(secret_overrides[OTP_KEY])
            if hit and kind != "password":
                await h.fill(sval, timeout=LW._ACT_TIMEOUT_MS)
                live.typed_secrets.add(sval)
                lines.append(f"{key}: {kind} <- [value from the identity's mailbox, not shown]")
                continue
            hit, oval = F.match_override(info, overrides)
            if hit and kind == "password":
                problems.append(f"{key}: refused a plain-text value for a password field")
                continue
            if kind == "password":
                if info.get("has_value") and key not in retrying:
                    continue
                note = await LW.type_secret_handle(live, h, key, value=new_password)
                lines.append(f"{key}: password <- {'the new password' if new_password else 'roster password'} "
                             f"(never shown){'; login/sign-up POST allowed' if 'allowed' in note else ''}")
                continue
            if kind == "otp":
                if hit:
                    await h.fill(oval, timeout=LW._ACT_TIMEOUT_MS)
                    lines.append(f"{key}: otp <- (override)")
                continue
            if kind == "checkbox":
                if (info.get("required") or hit) and not info.get("has_value"):
                    await h.check(timeout=LW._ACT_TIMEOUT_MS)
                    lines.append(f"{key}: checkbox <- checked (required)")
                continue
            if kind == "radio":
                name = info.get("name") or key
                if name in radio_done or name in groups_checked or not info.get("required"):
                    continue
                await h.check(timeout=LW._ACT_TIMEOUT_MS)
                radio_done.add(name)
                lines.append(f"{name}: radio <- first option")
                continue
            if kind == "select":
                if hit:
                    await h.select_option(oval, timeout=LW._ACT_TIMEOUT_MS)
                    lines.append(f"{key}: select <- {oval[:60]}")
                    continue
                if info.get("selected") and key not in retrying:
                    continue
                opt = F.pick_option(info.get("options") or [], att)
                if opt is None:
                    if info.get("required"):
                        problems.append(f"{key}: no selectable option")
                    continue
                await h.select_option(opt, timeout=LW._ACT_TIMEOUT_MS)
                lines.append(f"{key}: select <- {opt[:60]}")
                continue
            # value
            if hit:
                await h.fill(oval, timeout=LW._ACT_TIMEOUT_MS)
                lines.append(f"{key}: value <- {oval[:80]}")
                continue
            if info.get("has_value") and key not in retrying:
                continue
            fctx = _field_ctx(ctx, key)
            val = F.pick_value(info, fctx, att)
            if val is None:
                problems.append(f"{key}: no test value fits its constraints")
                continue
            await h.fill(val, timeout=LW._ACT_TIMEOUT_MS)
            _ledger(live, ctx, key, fctx["canary"], val)
            lines.append(f"{key}: {info.get('type') or info.get('tag')} <- {val[:80]}")
        except LW.LiveWindowError as e:
            problems.append(f"{key}: {e}")
        except Exception as e:  # noqa: BLE001 -- never echo exception text (could quote a value)
            problems.append(f"{key}: could not fill ({type(e).__name__})")
    return lines, problems


def _has_mailbox(live) -> bool:
    try:
        return bool(session_capture.roster_entry(live.label).get("mailbox"))
    except (KeyError, ValueError):
        return False


async def _human_wait(live, page, wait_s: float, have_code: bool) -> dict:
    """wait_for_human, except an e-mailed one-time-code step: that is not a
    challenge for the human when the identity has its own mailbox (the mail
    flow types it) -- CAPTCHA / Cloudflare always wait for the human."""
    if await LW.challenge_kind(page) == "2fa" and (have_code or _has_mailbox(live)):
        return {"status": "code"}
    return await LW.wait_for_human(live, page, wait_s)


async def _page_text(page) -> str:
    try:
        return (await page.inner_text("body", timeout=3000))[:20000]
    except Exception:  # noqa: BLE001
        return ""


async def _submit(live, page, container, fields) -> str:
    btn = (await container.evaluate_handle(_SUBMIT_JS)).as_element()
    if btn is not None:
        cls = await LW.control_class(btn)
        if cls in LW.L.NEVER_CLICK:
            raise LW.LiveWindowError(f"refused: the form's submit button looks like a {cls} control")
        await btn.click(timeout=LW._ACT_TIMEOUT_MS)
        return "clicked the submit button"
    last = next((h for h, i in reversed(fields) if F.kind_of(i) not in ("skip", "checkbox", "radio")), None)
    if last is None:
        raise LW.LiveWindowError("no submit button and no field to press Enter in")
    await last.press("Enter", timeout=LW._ACT_TIMEOUT_MS)
    return "pressed Enter (no submit button found)"


async def fill_form(live, page, ref: str = "", overrides: dict | None = None, submit: bool = True,
                    max_steps: int = MAX_STEPS, wait_s: float = LW.DEFAULT_WAIT_S,
                    secret_overrides: dict | None = None, new_password: str | None = None) -> dict:
    """Fill (and submit) the form in the AI tab. Returns {"outcome", "lines"}.
    outcome: no_form | filled (submit=False) | submitted | validation_failed |
    held | signup_wall | needs_human | needs_code."""
    ctx = _identity_ctx(live)
    lines: list[str] = ["canaries: one per field (hmc + 8 hex), recorded in the engagement's canary ledger"
                        + ("; URL fields point at the canary OOB listener" if ctx.get("oob_domain") else "")]
    max_steps = max(1, min(int(max_steps or 1), MAX_STEPS))
    step = 0
    while step < max_steps:
        step += 1
        attempts: dict = {}
        retrying: set = set()
        for attempt in range(MAX_RETRIES + 1):
            # the caller's ref names an element of the FIRST document only: a
            # retry after a server-side re-render must not look it up again
            container, fields = await _collect(page, ref if step == 1 and attempt == 0 else "")
            fillable = [f for f in fields if F.kind_of(f[1]) != "skip"]
            if not fillable:
                if step == 1:
                    return {"outcome": "no_form", "lines": lines + ["no fillable form on this page"]}
                return {"outcome": "submitted", "lines": lines}
            sig_before = F.signature([i for _h, i in fields])
            if all(F.kind_of(i) == "otp" for _h, i in fillable) and \
                    not (secret_overrides or {}).get(OTP_KEY) and \
                    not any(F.match_override(i, secret_overrides)[0] or F.match_override(i, overrides)[0]
                            for _h, i in fillable):
                return {"outcome": "needs_code", "lines": lines + [
                    "this step asks for a one-time code (use_mail with this field's ref, or the human)"]}
            ctx["page_url"] = page.url
            filled, problems = await _fill_fields(live, fields, ctx, attempts, overrides or {},
                                                  secret_overrides or {}, new_password, retrying)
            tag = f"step {step}" + (f", retry {attempt}" if attempt else "")
            lines.append(f"[{tag}] filled: " + ("; ".join(filled) if filled else "(nothing new)"))
            if problems:
                lines.append(f"[{tag}] problems: " + "; ".join(problems))
            if not submit:
                return {"outcome": "filled", "lines": lines}
            have_code = bool((secret_overrides or {}).get(OTP_KEY))
            w = await _human_wait(live, page, wait_s, have_code)
            if w["status"] == "waiting_for_human":
                return {"outcome": "needs_human", "lines": lines + [f"WAITING FOR HUMAN: {w['kind']}"]}
            url_before = page.url
            lines.append(f"[{tag}] " + await _submit(live, page, container, fields))
            await LW._settle(page)
            await asyncio.sleep(0.4)
            w = await _human_wait(live, page, wait_s, False)
            if w["status"] == "waiting_for_human":
                return {"outcome": "needs_human", "lines": lines + [f"WAITING FOR HUMAN: {w['kind']}"]}
            held = LW.take_held(page)
            if held:
                return {"outcome": "held", "lines": lines, "held": held}
            text = await _page_text(page)
            wall = signup_wall.classify_signup_response(None, text)
            if wall["blocked_reason"]:
                return {"outcome": "signup_wall", "lines": lines + [wall["recommendation"]]}
            _c2, after = await _collect(page, "")
            sig_after = F.signature([i for _h, i in after])
            # a field the page marked invalid, or one that still has a value the
            # browser rejects; an EMPTY field (the server did not echo it back)
            # is simply filled again, not counted as a wrong value
            invalid = [i for _h, i in after if F.kind_of(i) != "skip"
                       and (i.get("aria_invalid") or (i.get("has_value") and not i.get("valid", True)))]
            emptied = any(F.kind_of(i) not in ("skip", "otp") and not i.get("has_value") and i.get("required")
                          for _h, i in after)
            errors = await page.evaluate(_ERRORS_JS)
            # same form = same controls, whatever the URL (Rails / Devise re-render
            # POST /users errors at a different path than GET /users/sign_up);
            # required fields that merely came back empty count only next to an
            # error message -- an SPA form that clears itself after a SUCCESSFUL
            # submit must never be sent again
            same = sig_after == sig_before
            if same and (invalid or (emptied and errors)):
                retrying = {F.field_key(i) for i in invalid}
                for i in invalid:
                    attempts[F.field_key(i)] = attempts.get(F.field_key(i), 0) + 1
                lines.append(f"[{tag}] invalid after submit: " + ("; ".join(
                    f"{F.field_key(i)} ({(i.get('message') or 'invalid')[:80]})" for i in invalid)
                    or "(required fields came back empty -- filling them again)"))
                if attempt == MAX_RETRIES:
                    return {"outcome": "validation_failed", "lines": lines, "errors": errors}
                continue
            if same:
                return {"outcome": "submitted", "lines": lines + [f"[{tag}] same form still shown"],
                        "errors": errors}
            if sig_after and sig_after != sig_before and any(F.kind_of(i) != "skip" for _h, i in after) \
                    and step < max_steps and _is_next_step(url_before, page.url):
                lines.append(f"[{tag}] next step of the form")
                break
            return {"outcome": "submitted", "lines": lines, "errors": errors}
        else:
            return {"outcome": "validation_failed", "lines": lines}
    return {"outcome": "submitted", "lines": lines + [f"stopped after {max_steps} steps"]}
