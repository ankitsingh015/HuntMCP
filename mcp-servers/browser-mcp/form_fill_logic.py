"""B1 smart form filler: pure logic (no browser). Given what the page says
about a control (type, name/label/autocomplete, required, pattern, min/max/
step, minlength/maxlength, options, the validation message after a failed
submit), pick a valid harmless test value. Every free-text value embeds the
run's canary (`hmc<8 hex>`, decision 4: one short harmless format).

Kinds:
  skip      -- hidden/submit/button/file/disabled/readonly/captcha/search
  password  -- typed from the roster (`pass`) by the caller, never generated here
  otp       -- one-time code: only via an override (the mail flow), else skipped
  checkbox  -- checked only when required
  radio     -- the first option of an unchecked group
  select    -- the first real option (next one on retry)
  value     -- everything else: candidates filtered by the constraints
"""

from __future__ import annotations

import re

SKIP_TYPES = frozenset({"hidden", "submit", "button", "reset", "image", "file"})
_OTP_RE = re.compile(r"\b(otp|one[-_ ]?time|verification[-_ ]?code|verify[-_ ]?code|2fa|mfa|totp|"
                     r"security[-_ ]?code|passcode|pin)\b|^code$", re.IGNORECASE)
_CAPTCHA_RE = re.compile(r"captcha|recaptcha|hcaptcha|turnstile", re.IGNORECASE)

def _url(c: dict) -> str:
    """B3 decision 3A: a URL field carries the canary as a subdomain label of
    the engagement's canary OOB listener when one is up (a fetch of it is a
    data-flow lead mapped back to this identity + field), else example.com."""
    oob = c.get("oob_domain")
    if isinstance(oob, str) and re.fullmatch(r"[a-z0-9.-]{4,253}", oob):
        return f"https://{c['canary']}.{oob}/"
    return f"https://example.com/{c['canary']}"


# (regex over name/id/label/placeholder/autocomplete, candidate builder)
_SEMANTIC = [
    (re.compile(r"given[-_ ]?name|first[-_ ]?name|\bfname\b|forename", re.IGNORECASE), lambda c: ["Hunt", "Hunter"]),
    (re.compile(r"family[-_ ]?name|last[-_ ]?name|\blname\b|surname", re.IGNORECASE), lambda c: ["Tester", "Testing"]),
    (re.compile(r"user[-_ ]?name|\bhandle\b|nick[-_ ]?name|screen[-_ ]?name|\blogin\b", re.IGNORECASE),
     lambda c: [c["canary"], f"{c['canary']}x", f"user_{c['canary']}"]),
    (re.compile(r"organi[sz]ation|company|\borg\b|business|workspace|team[-_ ]?name|tenant", re.IGNORECASE),
     lambda c: [f"HMC Test {c['canary']}", c["canary"]]),
    (re.compile(r"\b(tel|phone|mobile|cell)", re.IGNORECASE),
     lambda c: ["+14155550123", "4155550123", "+1 415 555 0123", "04155550123", "14155550123"]),
    (re.compile(r"postal|\bzip|post[-_ ]?code", re.IGNORECASE), lambda c: ["10001", "94105", "SW1A 1AA", "110001", "1000"]),
    (re.compile(r"address[-_ ]?level2|\bcity\b|\btown\b", re.IGNORECASE), lambda c: ["Springfield"]),
    (re.compile(r"address[-_ ]?level1|\bstate\b|province|region", re.IGNORECASE), lambda c: ["CA", "California"]),
    (re.compile(r"street|address[-_ ]?line|\baddress\b", re.IGNORECASE), lambda c: [f"1 Test Street {c['canary']}", "1 Test Street"]),
    (re.compile(r"country", re.IGNORECASE), lambda c: ["US", "United States"]),
    (re.compile(r"website|homepage|\burl\b", re.IGNORECASE), lambda c: [_url(c)]),
    (re.compile(r"\bage\b", re.IGNORECASE), lambda c: ["30"]),
    (re.compile(r"\bfull[-_ ]?name\b|^name$|your[-_ ]?name|display[-_ ]?name|\bname\b", re.IGNORECASE),
     lambda c: [f"Hunt Tester {c['canary']}", "Hunt Tester"]),   # B3: canary first
    (re.compile(r"message|comment|description|\bbio\b|about|note|feedback|reason", re.IGNORECASE),
     lambda c: [f"Test note {c['canary']}", f"Test note {c['canary']} for a security test account."]),
    (re.compile(r"title|subject", re.IGNORECASE), lambda c: [f"Test {c['canary']}"]),
]

_TYPE_CANDIDATES = {
    "email": lambda c: [c["email"]] if c.get("email") else [f"{c['canary']}@example.com"],
    "url": lambda c: [_url(c)],
    "tel": lambda c: ["+14155550123", "4155550123", "+1 415 555 0123", "04155550123"],
    "date": lambda c: ["1990-01-15"],
    "datetime-local": lambda c: ["2030-01-15T10:30"],
    "month": lambda c: ["2030-01"],
    "week": lambda c: ["2030-W03"],
    "time": lambda c: ["10:30"],
    "color": lambda c: ["#336699"],
}
_ORDERED_TYPES = frozenset({"date", "datetime-local", "month", "week", "time"})
_MINLEN_HINT_RE = re.compile(r"(?:at least|minimum(?: of)?|min\.?|no (?:less|fewer) than)\s+(\d{1,3})", re.IGNORECASE)
_MAXLEN_HINT_RE = re.compile(r"(?:at most|maximum(?: of)?|max\.?|no more than|up to)\s+(\d{1,3})", re.IGNORECASE)


def describe(info: dict) -> str:
    """Words that say what the control is (for matching), lower-cased."""
    return " ".join(str(info.get(k) or "") for k in ("name", "id", "label", "placeholder", "autocomplete")).strip()


def field_key(info: dict) -> str:
    for k in ("name", "id", "label", "placeholder"):
        v = str(info.get(k) or "").strip()
        if v:
            return v[:60]
    return f"{info.get('tag') or 'input'}[{info.get('type') or 'text'}]"


def kind_of(info: dict) -> str:
    tag = (info.get("tag") or "").lower()
    typ = (info.get("type") or "").lower()
    if info.get("disabled") or info.get("readonly") or not info.get("visible", True):
        return "skip"
    if tag == "input" and typ in SKIP_TYPES:
        return "skip"
    words = describe(info)
    if _CAPTCHA_RE.search(words):
        return "skip"
    if typ == "password":
        return "password"
    if (info.get("autocomplete") or "").lower() == "one-time-code" or _OTP_RE.search(words):
        return "otp"
    if typ == "search" or (info.get("role") or "") == "searchbox":
        return "skip"
    if tag == "select":
        return "select"
    if typ == "checkbox":
        return "checkbox"
    if typ == "radio":
        return "radio"
    return "value"


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _fmt_num(x: float) -> str:
    return str(int(x)) if float(x).is_integer() else repr(x)


def number_candidates(info: dict) -> list[str]:
    lo, hi, step = _num(info.get("min")), _num(info.get("max")), _num(info.get("step"))
    base = lo if lo is not None else (min(1.0, hi) if hi is not None else 1.0)
    if lo is not None and step and step > 0:
        base = lo
    out = [base]
    if lo is None and (hi is None or hi >= 2):
        out.append(2.0)
    if hi is not None:
        out.append(hi)
    return [_fmt_num(x) for x in out]


def hinted_lengths(message: str) -> tuple[int | None, int | None]:
    lo = _MINLEN_HINT_RE.search(message or "")
    hi = _MAXLEN_HINT_RE.search(message or "")
    return (int(lo.group(1)) if lo else None, int(hi.group(1)) if hi else None)


def satisfies(info: dict, value: str) -> bool:
    typ = (info.get("type") or "").lower()
    if info.get("required") and value == "":
        return False
    minlen, maxlen = info.get("minlength"), info.get("maxlength")
    if isinstance(minlen, int) and minlen > 0 and len(value) < minlen:
        return False
    if isinstance(maxlen, int) and maxlen > 0 and len(value) > maxlen:
        return False
    pattern = info.get("pattern")
    if pattern:
        try:
            if not re.fullmatch(pattern, value):
                return False
        except re.error:
            pass                                    # a JS-only pattern: let the browser judge
    if typ == "email" and value and "@" not in value:
        return False
    if typ in ("number", "range"):
        x = _num(value)
        if x is None:
            return False
        lo, hi, step = _num(info.get("min")), _num(info.get("max")), _num(info.get("step"))
        if (lo is not None and x < lo) or (hi is not None and x > hi):
            return False
        if step and step > 0:
            origin = lo if lo is not None else 0.0
            k = (x - origin) / step
            if abs(k - round(k)) > 1e-9:
                return False
    if typ in _ORDERED_TYPES:
        lo, hi = info.get("min") or "", info.get("max") or ""
        if (lo and value < lo) or (hi and value > hi):
            return False
    return True


def _fit_length(info: dict, value: str, canary: str) -> str:
    minlen = info.get("minlength") if isinstance(info.get("minlength"), int) else 0
    maxlen = info.get("maxlength") if isinstance(info.get("maxlength"), int) else 0
    while minlen > 0 and len(value) < minlen:
        value += canary
    if maxlen > 0:
        value = value[:maxlen]
    return value


def candidates(info: dict, ctx: dict) -> list[str]:
    """Ordered valid candidates for a "value" control (may be empty)."""
    typ = (info.get("type") or "").lower()
    tag = (info.get("tag") or "").lower()
    canary = ctx["canary"]
    raw: list[str] = []
    if typ in ("number", "range"):
        raw = number_candidates(info)
    elif typ in _TYPE_CANDIDATES:
        raw = _TYPE_CANDIDATES[typ](ctx)
        if typ in _ORDERED_TYPES:
            raw += [v for v in (info.get("min"), info.get("max")) if v]
    else:
        words = describe(info)
        for rx, build in _SEMANTIC:
            if rx.search(words):
                raw = build(ctx)
                break
        if not raw and "email" in words.lower():
            raw = _TYPE_CANDIDATES["email"](ctx)
        if not raw:
            raw = [f"Test note {canary}"] if tag == "textarea" else [canary, f"Test {canary}", "test"]
    hint_min, hint_max = hinted_lengths(info.get("message") or "")
    if hint_min or hint_max:
        info = dict(info)
        info.setdefault("minlength", None)
        if hint_min and not (isinstance(info.get("minlength"), int) and info["minlength"] > hint_min):
            info["minlength"] = hint_min
        if hint_max and not (isinstance(info.get("maxlength"), int) and 0 < info["maxlength"] < hint_max):
            info["maxlength"] = hint_max
    out: list[str] = []
    for v in raw:
        for cand in (v, _fit_length(info, v, canary)):
            if cand not in out and satisfies(info, cand):
                out.append(cand)
    return out


def pick_value(info: dict, ctx: dict, attempt: int = 0) -> str | None:
    """The attempt-th valid candidate (wrapping), or None when none fits."""
    cands = candidates(info, ctx)
    if not cands:
        return None
    return cands[attempt % len(cands)]


def pick_option(options: list[dict], attempt: int = 0) -> str | None:
    """A <select>'s attempt-th real option value (skips disabled and empty
    placeholder options)."""
    real = [o for o in options or [] if not o.get("d") and str(o.get("v") or "") != ""]
    if not real:
        return None
    return str(real[attempt % len(real)]["v"])


def match_override(info: dict, overrides: dict | None) -> tuple[bool, str]:
    """(matched, value) for an override keyed by name / id / label /
    placeholder / autocomplete (case-insensitive, exact)."""
    if not overrides:
        return False, ""
    keys = {str(info.get(k) or "").strip().lower() for k in ("name", "id", "label", "placeholder", "autocomplete")}
    keys.discard("")
    for k, v in overrides.items():
        if str(k).strip().lower() in keys:
            return True, str(v)
    if (info.get("type") or "").lower() == "email" and "email" in {str(k).lower() for k in overrides}:
        return True, str(next(v for k, v in overrides.items() if str(k).lower() == "email"))
    return False, ""


def signature(infos: list[dict]) -> tuple:
    """What makes two form steps "the same form" (wizard detection)."""
    return tuple(sorted((i.get("tag") or "", i.get("type") or "", field_key(i))
                        for i in infos if kind_of(i) != "skip"))
