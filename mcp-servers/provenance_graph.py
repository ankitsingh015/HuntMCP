"""C2 -- Attribute Provenance Graph.

For every identity attribute (email, phone, role, org membership, payout
details, or a custom one the agent names) the graph records
  * WRITERS: which subsystem can change it (staff panel, legacy v1 / mobile API,
    self-service settings, signup, invite, ...), as which identity, whether it
    writes ANOTHER account's value (cross_account), and how strongly the change
    is verified (unknown until evidence says otherwise);
  * READERS: which subsystem later TRUSTS it (login, reset, OTP login, SSO,
    invite acceptance, ownership, billing).
assumption_loop.py turns every weak-writer -> strong-reader pair into a
falsifiable assumption.

Seeding reads UI-walk inventories only (page input NAMES/types/labels, form
action + method, api_edges method/url/body key NAMES) -- never the replay
store, never a submitted value. Pure local state: no network, no scope or
budget interaction. Free-text evidence is passed through redact_text.

Storage: data/engagements/<slug>/thinking/provenance.json (engagement_paths),
HUNTMCP_PROVENANCE_PATH overrides. Locked read-modify-write, atomic replace;
absent/corrupt file reads as an empty graph.
"""

from __future__ import annotations

import glob
import json
import os
import re
import tempfile
from urllib.parse import urlsplit

import engagement_paths
import file_lock
from endpoint_template import endpoint_template
from redact import redact_text

OVERRIDE_ENV = "HUNTMCP_PROVENANCE_PATH"

VERIFICATIONS = ("unknown", "none", "password", "confirm-new", "confirm-old", "mfa")
PURPOSES = ("login", "reset", "otp-login", "sso", "invite", "ownership", "billing", "other")
_WRITE_METHODS = {"POST", "PUT", "PATCH"}
_UPDATE_METHODS = {"PUT", "PATCH"}
_WRITABLE_PURPOSES = {"billing", "ownership", "invite", "other"}

# --------------------------------------------------------------- classification

_NEVER_TOKENS = {"password", "passwd", "pass", "pwd", "passcode", "secret", "token", "csrf",
                 "xsrf", "otp", "code", "pin", "captcha", "nonce"}


def _tokens(name: str) -> list[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
    return [t for t in re.split(r"[^a-z0-9]+", spaced.lower()) if t]


def _never(name: str, allow: frozenset = frozenset()) -> bool:
    """A secret-like field name (password, token, otp, code...). `allow` lifts
    a token for a caller that is not looking for identity attributes (a
    coupon_code is not a secret)."""
    return any((t in _NEVER_TOKENS and t not in allow) or t.startswith("password") for t in _tokens(name))


_ID_TOKENS = {"id", "ids", "uuid", "slug", "key", "ref"}


def _attr_of_tokens(toks: list[str]) -> str | None:
    """Whole-token rules, so organization_name / telemetry_opt_in / bank_name
    do not pass for identity attributes."""
    s = set(toks)
    joined = "_".join(toks)
    if s & {"email", "mail"} or any(t.startswith("email") for t in toks) or "e_mail" in joined:
        return "email"
    if s & {"phone", "mobile", "msisdn", "tel", "telephone", "cell"} or any(t.startswith("phone") for t in toks):
        return "phone"
    if (s & {"payout", "iban", "paypal", "routing", "swift", "upi", "bic"}
            or ("account" in s and "number" in s) or ("bank" in s and s & {"account", "number"})):
        return "payout"
    if (s & {"role", "roles", "permission", "permissions"} or ("is" in s and s & {"admin", "staff", "superuser"})
            or toks == ["admin"] or ("access" in s and "level" in s) or joined in ("user_type", "usertype")):
        return "role"
    if s & {"tenant", "workspace", "org", "organization", "organisation"} and s <= (
            {"tenant", "workspace", "org", "organization", "organisation", "current", "active"} | _ID_TOKENS):
        return "org"
    if s & {"team", "company"} and s & _ID_TOKENS:
        return "org"
    return None


_TYPE_ATTR = {"email": "email", "tel": "phone"}


def classify_field(name: str, input_type: str = "", label: str = "") -> str | None:
    """The identity attribute a form/body field holds, else None. Secret-like
    names (password, token, code, otp, csrf) are never attributes."""
    name = str(name or "")
    if name and _never(name):
        return None
    t = str(input_type or "").lower()
    if t == "password":
        return None
    if t in _TYPE_ATTR:
        return _TYPE_ATTR[t]
    for text in (name, str(label or "")):
        if text:
            attr = _attr_of_tokens(_tokens(text))
            if attr:
                return attr
    return None


_PURPOSE_RULES = (
    ("reset", re.compile(r"forgot|reset|recover", re.I)),
    ("otp-login", re.compile(r"otp|magic|passwordless|one[-_]?time|verify[-_]?code|login[-_]?code", re.I)),
    ("sso", re.compile(r"(^|/)(sso|oauth2?|saml|oidc)(/|$)", re.I)),
    ("invite", re.compile(r"invit|/join(/|$)|/accept(/|$)", re.I)),
    ("billing", re.compile(r"billing|payout|withdraw|invoice|checkout|payment", re.I)),
    ("ownership", re.compile(r"transfer|ownership|/owner(/|$)", re.I)),
    ("login", re.compile(r"(^|/)(log[-_]?in|sign[-_]?in|sessions?|auth/token)(/|$)", re.I)),
)


def reader_purpose(endpoint: str) -> str | None:
    """The trust decision an endpoint makes with an identity attribute, from
    its path alone; None when the path says nothing."""
    path = urlsplit(str(endpoint or "")).path or str(endpoint or "")
    for purpose, rx in _PURPOSE_RULES:
        if rx.search(path):
            return purpose
    return None


_SUBSYSTEM_RULES = (
    ("staff", re.compile(r"(^|/)(staff|admin|support|helpdesk|backoffice|back-office|internal|manage|ops|agent)(/|$)", re.I)),
    ("legacy", re.compile(r"(^|/)(v1|legacy|old|classic)(/|$)", re.I)),
    ("mobile", re.compile(r"(^|/)(m|mobile|app-api|ios|android)(/|$)", re.I)),
    ("signup", re.compile(r"sign[-_]?up|register|registration", re.I)),
    ("invite", re.compile(r"invit", re.I)),
    ("self-service", re.compile(r"(^|/)(settings|account|profile|me|preferences|user/self)(/|$)", re.I)),
)


def subsystem(endpoint: str) -> str:
    path = urlsplit(str(endpoint or "")).path or str(endpoint or "")
    for name, rx in _SUBSYSTEM_RULES:
        if rx.search(path):
            return name
    return "api"


_ACCOUNT_COLLECTION = re.compile(
    r"/(users|customers|accounts|members|people|profiles|employees|clients)/(?!me(/|$)|self(/|$)|current(/|$))[^/]+", re.I)


def _cross_account(template: str) -> bool:
    """The writer addresses an account by id or slug (/users/{id}/...,
    /support/users/jdoe/contact) instead of the caller's own (/me, /settings)
    -- it can change SOMEONE ELSE's value."""
    path = urlsplit(template).path
    if re.search(r"(^|/)(me|self)(/|$)", path):
        return False
    return "{id}" in path or bool(_ACCOUNT_COLLECTION.search(path))


# --------------------------------------------------------------- scoring

_VERIF_WEAKNESS = {"none": 1.0, "unknown": 0.7, "password": 0.4, "confirm-new": 0.3,
                   "confirm-old": 0.2, "mfa": 0.1}
_SUBSYSTEM_PRIOR = {"staff": 1.0, "legacy": 1.0, "mobile": 1.0, "invite": 0.9, "signup": 0.9,
                    "api": 0.8, "self-service": 0.6}
_TRUST = {"login": 1.0, "reset": 1.0, "otp-login": 1.0, "sso": 1.0, "ownership": 0.9,
          "billing": 0.9, "invite": 0.8, "other": 0.4}


def writer_weakness(w: dict) -> float:
    """0..1: how likely this writer lets an unverified value through. Unknown
    verification is scored optimistically (could be weak) -- never zero."""
    v = _VERIF_WEAKNESS.get(w.get("verification", "unknown"), 0.7)
    s = _SUBSYSTEM_PRIOR.get(w.get("subsystem", "api"), 0.8)
    score = v * s * (1.2 if w.get("cross_account") else 1.0)
    return round(min(1.0, max(0.01, score)), 4)


def reader_trust(r: dict) -> float:
    return _TRUST.get(r.get("purpose", "other"), 0.4)


# --------------------------------------------------------------- storage

def default_path() -> str:
    return engagement_paths.resolve(os.path.join("thinking", "provenance.json"), override_env=OVERRIDE_ENV)


def _p(path: str | None) -> str:
    return os.path.abspath(path or default_path())


def _empty() -> dict:
    return {"attributes": {}, "next_id": 1}


def load(path: str | None = None) -> dict:
    try:
        with open(_p(path), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return _empty()
    if not isinstance(data, dict) or not isinstance(data.get("attributes"), dict):
        return _empty()
    data.setdefault("next_id", 1)
    return data


def _save(data: dict, path: str) -> None:
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=1, sort_keys=True)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise


def _attr_name(attr: str) -> str:
    a = re.sub(r"[^a-z0-9]+", "-", str(attr or "").lower()).strip("-")[:40]
    if not a:
        raise ValueError("attribute must be a non-empty name")
    return a


def _endpoint(url: str) -> str:
    u = str(url or "")
    if not u.startswith(("http://", "https://")):
        raise ValueError(f"endpoint must be an http(s) URL, got {u[:60]!r}")
    return endpoint_template(u.split("#", 1)[0])


def _clean(s, n: int = 80) -> str:
    return re.sub(r"[^A-Za-z0-9_.:@+-]", "", str(s or ""))[:n]


def _slot(data: dict, attr: str) -> dict:
    return data["attributes"].setdefault(attr, {"writers": [], "readers": []})


def _new_id(data: dict, prefix: str) -> str:
    n = int(data.get("next_id", 1))
    data["next_id"] = n + 1
    return f"{prefix}{n}"


def _put_writer(data, attr, method, endpoint, field, identity, cross, source) -> tuple[str, bool]:
    slot = _slot(data, attr)
    for w in slot["writers"]:
        if (w["method"], w["endpoint"]) == (method, endpoint):
            if field and field not in w["fields"]:
                w["fields"].append(field)
            if identity and identity not in w["identities"]:
                w["identities"].append(identity)
            return w["id"], False
    wid = _new_id(data, "W")
    slot["writers"].append({
        "id": wid, "method": method, "endpoint": endpoint, "fields": [field] if field else [],
        "identities": [identity] if identity else [], "subsystem": subsystem(endpoint), "cross_account": bool(cross),
        "verification": "unknown", "evidence": "", "source": source})
    return wid, True


def _put_reader(data, attr, method, endpoint, purpose, source) -> tuple[str, bool]:
    slot = _slot(data, attr)
    for r in slot["readers"]:
        if (r["method"], r["endpoint"], r["purpose"]) == (method, endpoint, purpose):
            return r["id"], False
    rid = _new_id(data, "R")
    slot["readers"].append({"id": rid, "method": method, "endpoint": endpoint,
                            "purpose": purpose, "subsystem": subsystem(endpoint), "source": source})
    return rid, True


# --------------------------------------------------------------- seeding

def _observations(inv: dict):
    """(method, url, [(field, type, label)]) per form action / api edge."""
    pages = inv.get("pages")
    if not isinstance(pages, list):
        return
    for page in pages:
        if not isinstance(page, dict):
            continue
        forms: dict[tuple[str, str], list] = {}
        for i in page.get("inputs") or []:
            if not isinstance(i, dict):
                continue
            action = i.get("form_action") or page.get("url") or ""
            method = str(i.get("form_method") or "get").upper()
            forms.setdefault((method, action), []).append(
                (i.get("name") or i.get("id") or "", i.get("type") or "", i.get("label") or ""))
        for (method, action), fields in forms.items():
            yield method, action, fields
        for e in page.get("api_edges") or []:
            if not isinstance(e, dict):
                continue
            shape = e.get("body_shape") or {}
            keys = (shape.get("json_keys") or shape.get("form_keys") or []) if isinstance(shape, dict) else []
            yield str(e.get("method") or "GET").upper(), e.get("url") or "", [(k, "", "") for k in keys]


def seed_from_inventories(inventories, path: str | None = None) -> dict:
    """Add every writer/reader the inventories show. Idempotent; never changes
    a verification or evidence the agent already recorded."""
    p = _p(path)
    added_w = added_r = used = 0
    with file_lock.locked(p):
        data = load(p)
        for inv in inventories or []:
            if not isinstance(inv, dict) or not isinstance(inv.get("pages"), list):
                continue
            used += 1
            identity = _clean(inv.get("identity_label"))
            for method, url, fields in _observations(inv):
                try:
                    endpoint = _endpoint(url)
                except ValueError:
                    continue
                attrs = {}
                for name, typ, label in fields:
                    a = classify_field(name, typ, label)
                    if a:
                        attrs.setdefault(a, _clean(name, 60))
                if not attrs:
                    continue
                purpose = reader_purpose(endpoint)
                for attr, field in attrs.items():
                    if purpose:
                        _, new = _put_reader(data, attr, method, endpoint, purpose, "seed")
                        added_r += new
                    # an UPDATE under billing/ownership/invite paths also writes the value
                    # (PUT /billing/payout-details {iban}); sign-in style readers never do
                    if method in _WRITE_METHODS and (not purpose or (
                            method in _UPDATE_METHODS and purpose in _WRITABLE_PURPOSES)):
                        _, new = _put_writer(data, attr, method, endpoint, field, identity,
                                             _cross_account(endpoint), "seed")
                        added_w += new
        _save(data, p)
    return {"inventories": used, "writers_added": added_w, "readers_added": added_r}


def walk_dir() -> str:
    return engagement_paths.resolve_dir("ui-walk", override_env="HUNTMCP_UI_WALK_DIR")


def load_inventories(directory: str | None = None) -> list[dict]:
    """Every UI-walk inventory of this engagement (<walk_id>.json only; replay
    stores, the canary registry and counters are never opened)."""
    d = directory or walk_dir()
    invs = []
    for f in sorted(glob.glob(os.path.join(d, "*.json"))):
        base = os.path.basename(f)
        if base.count(".") != 1 or base == "canaries.json":
            continue
        try:
            with open(f, encoding="utf-8") as fh:
                inv = json.load(fh)
        except (OSError, ValueError):
            continue
        if isinstance(inv, dict) and inv.get("walk_id") and isinstance(inv.get("pages"), list):
            invs.append(inv)
    return invs


def seed_from_walk_dir(path: str | None = None, directory: str | None = None) -> dict:
    return seed_from_inventories(load_inventories(directory), path=path)


# --------------------------------------------------------------- agent edits

def add_writer(attribute: str, method: str, endpoint: str, field: str = "", identity: str = "",
               cross_account: bool | None = None, path: str | None = None) -> str:
    attr = _attr_name(attribute)
    ep = _endpoint(endpoint)
    m = str(method or "").upper()
    if m not in _WRITE_METHODS | {"DELETE"}:
        raise ValueError("writer method must be POST/PUT/PATCH/DELETE")
    cross = _cross_account(ep) if cross_account is None else bool(cross_account)
    p = _p(path)
    with file_lock.locked(p):
        data = load(p)
        wid, _ = _put_writer(data, attr, m, ep, _clean(field, 60), _clean(identity),
                             cross, "agent")
        _save(data, p)
    return wid


def add_reader(attribute: str, method: str, endpoint: str, purpose: str, path: str | None = None) -> str:
    attr = _attr_name(attribute)
    ep = _endpoint(endpoint)
    if purpose not in PURPOSES:
        raise ValueError(f"purpose must be one of {PURPOSES}")
    m = str(method or "GET").upper()
    if not re.fullmatch(r"[A-Z]{3,7}", m):
        raise ValueError("bad method")
    p = _p(path)
    with file_lock.locked(p):
        data = load(p)
        rid, _ = _put_reader(data, attr, m, ep, purpose, "agent")
        _save(data, p)
    return rid


def find(item_id: str, data: dict) -> tuple[str, str, dict] | None:
    """(attribute, 'writers'|'readers', item) for an id, else None."""
    for attr, slot in data.get("attributes", {}).items():
        for kind in ("writers", "readers"):
            for it in slot.get(kind, []):
                if it.get("id") == item_id:
                    return attr, kind, it
    return None


def set_verification(writer_id: str, verification: str, evidence: str, path: str | None = None) -> dict:
    """Record how strongly a writer verifies a change, with the evidence that
    showed it (redacted)."""
    if verification not in VERIFICATIONS:
        raise ValueError(f"verification must be one of {VERIFICATIONS}")
    p = _p(path)
    with file_lock.locked(p):
        data = load(p)
        hit = find(writer_id, data)
        if not hit or hit[1] != "writers":
            raise ValueError(f"unknown writer {writer_id!r}")
        w = hit[2]
        w["verification"] = verification
        w["evidence"] = redact_text(str(evidence or ""))[:2000]
        _save(data, p)
    return w
