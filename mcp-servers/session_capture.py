"""Browser-assisted identity/session capture (#128).

Turns a HUMAN-driven login in a real visible window into scoped, structured
identity data written to disk, such that no secret (cookie value, bearer
token, storage_state, OTP, mailbox password) ever passes through the agent's
tool inputs or outputs. The human always does the login/captcha/2FA/SSO by
hand; this module automates only the EXTRACTION afterwards.

SECURITY -- the invariants this module is built around (see the design doc
docs/superpowers/specs/2026-11-13-session-capture-design.md):
- Agent-facing return values carry ONLY allow-listed non-secret keys; the
  secret itself lands only in a 0600 file under data/engagements/<slug>/
  secrets/ (wholesale-gitignored).
- Captured output is domain-scoped to the active engagement's in-scope hosts
  -- unrelated cookies (Google/FB/LinkedIn) are never written to the file.
- Mail is read-only: this module never imports an SMTP sending library and
  exposes no send function (a test asserts the literal token is absent from the
  source). Report-sending stays 100% manual (the operator sends, never agent).

This task-1 slice implements the test-identity roster only; the capture flow,
human-gate, mail reader and OAuth capture are added by later tasks.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import secrets as _secrets
import shutil
import subprocess
import time
from dataclasses import dataclass, field

import yaml

import capture_confirm
import credential_lifecycle
import engagement_paths
import identity_mail
import scope_guard
from audit_log import log_call as _log_call
from injection_boundary import quarantine as _quarantine
from browser_launch import DEFAULT_TIMEOUT_MS
from browser_launch import (
    assert_dedicated_profile_dir,
    persistent_context_kwargs,
    resolve_executable_or_raise,
    write_profile_badge,
)

DEFAULT_ROSTER_PATH = "~/.config/huntmcp/test-identities.yaml"


def _roster_path(path: str | None = None) -> str:
    """Resolve the roster file path: explicit arg > $HUNTMCP_TEST_IDENTITIES >
    the default under ~/.config/huntmcp/."""
    chosen = path or os.getenv("HUNTMCP_TEST_IDENTITIES") or DEFAULT_ROSTER_PATH
    return os.path.expanduser(chosen)


def load_roster(path: str | None = None) -> dict:
    """Parsed roster YAML (the whole mapping), or {} if the file is absent.

    The roster holds NO secret values -- only labels, human notes, a
    per-label dedicated profile_dir, and an optional mailbox reference whose
    password is named by an ENV VAR (password_env), never stored inline.
    """
    resolved = _roster_path(path)
    if not os.path.isfile(resolved):
        return {}
    with open(resolved) as f:
        data = yaml.safe_load(f) or {}
    return data if isinstance(data, dict) else {}


def list_identities(path: str | None = None) -> list[dict]:
    """Agent-facing roster listing: [{"label", "note", "has_mailbox", "disposable"}] only.

    Deliberately omits profile_dir and the entire mailbox block (host,
    username, password_env) so nothing that could narrow a secret reaches the
    agent's context.
    """
    identities = load_roster(path).get("identities", {}) or {}
    return [
        {
            "label": label,
            "note": (entry or {}).get("note", ""),
            "has_mailbox": bool((entry or {}).get("mailbox")),
            # #164: only an identity the human marked disposable may run the
            # UI-walk teardown's account-deletion test.
            "disposable": (entry or {}).get("disposable") is True,
            # PR-B (A3): the agent may log this identity in itself
            # (act(..., secret_ref="password")); never the ref or the value.
            "auto_login": bool(_PASS_REF_RE.match(str((entry or {}).get("password_ref") or ""))),
        }
        for label, entry in identities.items()
    ]


def is_disposable(label: str, path: str | None = None) -> bool:
    """True only if the roster marks this identity `disposable: true` (the
    YAML boolean) -- the gate for the irreversible account-deletion test."""
    entry = (load_roster(path).get("identities", {}) or {}).get(label) or {}
    return isinstance(entry, dict) and entry.get("disposable") is True


def roster_entry(label: str, path: str | None = None) -> dict:
    """Full internal entry for label (profile_dir, optional mailbox). For
    in-process use by capture/mail flows only -- never returned to the agent.
    Raises KeyError for a label not on the roster (allowlist enforcement)."""
    identities = load_roster(path).get("identities", {}) or {}
    if label not in identities:
        raise KeyError(label)
    return identities[label] or {}


# ------------------------------------------- roster password (PR-B, A3)
#
# Every roster identity is a test-only account (user decision 2026-12-11), so
# the agent may log any of them in by itself. The password lives only in the
# user's `pass` store, named by the roster's `password_ref: pass:<entry>`. It is
# read just-in-time with a FIXED argv (no shell, validated entry name), typed
# in-process into a password field on the identity's own login host, and never
# returned, logged, stored or put in a summary.

_PASS_REF_RE = re.compile(r"^pass:([A-Za-z0-9_][A-Za-z0-9_.@+-]{0,63}"
                          r"(?:/[A-Za-z0-9_][A-Za-z0-9_.@+-]{0,63}){0,7})$")


class CredentialError(Exception):
    """Raised with a non-secret message only."""


def roster_password(label: str, path: str | None = None) -> str:
    """The roster identity's test password via `pass show <entry>`. In-process
    only -- callers must never return, log or persist it."""
    _safe_label(label)
    try:
        entry = roster_entry(label, path)
    except KeyError:
        raise CredentialError(f"unknown identity label {label!r} -- not on the test-identity roster")
    m = _PASS_REF_RE.match(str(entry.get("password_ref") or ""))
    if not m:
        raise CredentialError(f"identity {label!r} has no valid password_ref on the roster "
                              "(expected e.g. password_ref: pass:huntmcp/" + label + ")")
    exe = shutil.which("pass")
    if not exe:
        raise CredentialError("the `pass` password manager is not installed / not on PATH")
    try:
        r = subprocess.run([exe, "show", m.group(1)], capture_output=True, text=True, timeout=30,
                           stdin=subprocess.DEVNULL, check=False)
    except Exception as e:  # noqa: BLE001
        raise CredentialError(f"`pass show` failed to run ({type(e).__name__})") from None
    if r.returncode != 0:
        raise CredentialError(f"`pass show` exited {r.returncode} for identity {label!r} "
                              "(entry missing or the store is locked)")
    first = next((ln for ln in r.stdout.splitlines() if ln.strip()), "")
    if not first:
        raise CredentialError(f"`pass show` returned an empty password for identity {label!r}")
    return first.rstrip("\r\n")


GENERATED_PASSWORD_LEN = 20


def _pass_entry(label: str, path: str | None = None) -> str:
    _safe_label(label)
    try:
        entry = roster_entry(label, path)
    except KeyError:
        raise CredentialError(f"unknown identity label {label!r} -- not on the test-identity roster")
    m = _PASS_REF_RE.match(str(entry.get("password_ref") or ""))
    if not m:
        raise CredentialError(f"identity {label!r} has no valid password_ref on the roster "
                              "(expected e.g. password_ref: pass:huntmcp/" + label + ")")
    return m.group(1)


def _pass_exe() -> str:
    exe = shutil.which("pass")
    if not exe:
        raise CredentialError("the `pass` password manager is not installed / not on PATH")
    return exe


def _pass_run(args: list[str], stdin_text: str | None = None) -> int:
    """Run `pass <args>` with a fixed argv; stdout/stderr are DISCARDED (pass
    generate prints the new password) -- only the exit code comes back."""
    try:
        r = subprocess.run([_pass_exe(), *args], input=stdin_text, text=True, timeout=30,
                           stdin=None if stdin_text is not None else subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    except CredentialError:
        raise
    except Exception as e:  # noqa: BLE001
        raise CredentialError(f"`pass {args[0]}` failed to run ({type(e).__name__})") from None
    return r.returncode


def _pass_has(entry: str) -> bool:
    store = os.path.expanduser(os.getenv("PASSWORD_STORE_DIR") or "~/.password-store")
    return os.path.isfile(os.path.join(store, entry + ".gpg"))


def ensure_roster_password(label: str, path: str | None = None) -> str:
    """B2: make sure the identity's `pass` entry exists. Missing -> `pass
    generate <entry> 20` creates a random one (the value is never read here).
    Returns "existing" or "generated"."""
    entry = _pass_entry(label, path)
    if _pass_has(entry):
        return "existing"
    rc = _pass_run(["generate", entry, str(GENERATED_PASSWORD_LEN)])
    if rc != 0:
        raise CredentialError(f"`pass generate` exited {rc} for identity {label!r}")
    return "generated"


def stage_roster_password(label: str, value: str, path: str | None = None) -> str:
    """B6: write a NEW password to `<entry>.next` before the reset form is
    submitted (so it is never lost). Returns the staged entry name."""
    staged = _pass_entry(label, path) + ".next"
    rc = _pass_run(["insert", "-m", "-f", staged], stdin_text=value + "\n")
    if rc != 0:
        raise CredentialError(f"`pass insert` exited {rc} while staging the new password")
    return staged


def commit_roster_password(label: str, path: str | None = None) -> None:
    """The reset succeeded: `<entry>.next` becomes `<entry>`."""
    entry = _pass_entry(label, path)
    rc = _pass_run(["mv", "-f", entry + ".next", entry])
    if rc != 0:
        raise CredentialError(f"`pass mv` exited {rc}: the new password is still in {entry}.next")


def drop_staged_password(label: str, path: str | None = None) -> None:
    entry = _pass_entry(label, path)
    _pass_run(["rm", "-f", entry + ".next"])


def _url_host(url) -> str:
    from urllib.parse import urlsplit

    try:
        return (urlsplit(str(url or "")).hostname or "").lower()
    except ValueError:
        return ""


def login_hosts(label: str, capture_login_url: str = "", engagement=None) -> set[str]:
    """Hosts the roster password may be typed on for this identity: the
    roster's optional login_url host and login_hosts list (e.g. the program's
    SSO host for a test account), plus the capture's own login_url host when
    it is explicitly in the engagement's scope."""
    try:
        entry = roster_entry(label)
    except KeyError:
        entry = {}
    hosts = {_url_host(entry.get("login_url"))}           # human-written: trusted as is
    hosts.update(h.strip().lower() for h in _str_list(entry.get("login_hosts")))
    # the capture's login_url is chosen by the AGENT: it counts only when it is
    # EXPLICITLY in scope (never via scope_guard's safe-test-host shortcut,
    # which would let a loopback page the agent runs itself receive the password)
    if engagement is not None and capture_login_url and _explicit_in_scope(capture_login_url, engagement):
        hosts.add(_url_host(capture_login_url))
    hosts.discard("")
    return hosts


# Roster fields that name the account a capture must be logged in as
# (decision 9: a capture that verifies AND matches saves without the human gate).
_ROSTER_EXPECT = (("expected_email", "email"), ("expected_user_id", "user_id"))


def _expected_identity(label: str, cfg: dict) -> dict:
    """Expected whoami fields for label: the engagement's
    capture_verify.expect.<label> plus the roster's expected_email /
    expected_user_id (the engagement value wins on a field set in both)."""
    expect_all = cfg.get("expect") if isinstance(cfg, dict) else None
    expect = dict(expect_all.get(label) or {}) if isinstance(expect_all, dict) and \
        isinstance(expect_all.get(label), dict) else {}
    try:
        entry = roster_entry(label)
    except (KeyError, ValueError):
        entry = {}
    for key, fld in _ROSTER_EXPECT:
        value = entry.get(key) if isinstance(entry, dict) else None
        if isinstance(value, (str, int)) and str(value).strip() and fld not in expect:
            expect[fld] = value
    return expect


# --------------------------------------------------------------- capture core

# Allow-listed keys for every agent-facing return value. _safe_summary() fails
# closed on anything else, so a cookie value / bearer / storage_state / OTP /
# mailbox password can never be returned to the agent (invariant I1).
_ALLOWED_SUMMARY_KEYS = frozenset({
    "identity", "captured", "cookie_count", "has_bearer", "whoami",
    "otp_applied", "magic_link_opened", "captured_params", "callback_host",
    "status", "message", "error", "renewal_hosts",
    # #233/#206: verification verdict + completeness (names/yes-no only, never values)
    "verified", "checks", "problems", "window_open", "scope_warnings",
    # PR-B: how the save was authorised ("identity_match" | "human_confirm")
    "saved_by",
})

# Playwright cookie attributes carried into identities.json (solves the C2b
# multi-round-trip: SameSite/HttpOnly/Secure/Expires captured once).
_COOKIE_KEYS = ("name", "value", "domain", "path", "httpOnly", "secure", "sameSite", "expires")


@dataclass
class _LiveCapture:
    p: object
    context: object
    page: object
    fingerprint: str
    auth_by_host: dict
    engagement: object
    login_url: str
    slug: str
    label: str
    opened_at: float
    # session keep-alive: hosts of the human login's main-frame navigations
    # (incl. redirect hops), so a later silent renewal knows which login hosts
    # it may pass through. Default keeps positional constructions working.
    nav_hosts: list = field(default_factory=list)
    # set by the context's "close" event: the human closed the window or the
    # browser crashed. A closed entry is stale and never reused (#233 bundle).
    closed: bool = False
    # set once finish_capture has saved this window's session; the window is
    # then a kept-open logged-in window, not a login in progress.
    saved: bool = False
    # Phase A live-window mode (browser-mcp live_window.py): the tabs the AI
    # opened in this window (everything else is the human's), the AI's sticky
    # observe/act tab, and the in-scope requests the human's own clicks sent.
    ai_pages: set = field(default_factory=set)
    walk_pages: set = field(default_factory=set)   # the subset a UI-walk drives (its own send policy)
    agent_page: object = None
    human_log: list = field(default_factory=list)
    human_seq: int = 0
    scope_notes: list = field(default_factory=list)
    # PR-B: the event loop that owns this window's Playwright objects (the
    # keep-alive thread hands window reads to it), the login hosts armed for a
    # login POST after the roster password was typed (host -> monotonic
    # deadline), and the last window-health verdict ("", "logged_in",
    # "logged_out").
    loop: object = None
    login_armed: dict = field(default_factory=dict)
    health: str = ""
    # values the agent typed via secret_ref in this window: kept IN MEMORY only
    # so every snapshot from the window masks them even after a "show
    # password" toggle turned the field into plain text. Never returned.
    typed_secrets: set = field(default_factory=set, repr=False)


# Reservation placeholder + registry of open captures, keyed by (slug, label),
# mirroring browser_confirm._live_interventions' reserve-before-await pattern.
_PENDING = object()
_live_captures: dict = {}


_LABEL_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def _safe_label(label: str) -> str:
    """Reject any identity label that is not [A-Za-z0-9_-]{1,64}. Labels flow
    into on-disk paths (identities.json keys, session/oauth/confirm filenames),
    so an unvalidated label is a path-traversal / arbitrary-file-write vector --
    enforced here at the path-building layer, and at every agent entry point
    that names a label, so no caller (even a prompt-injected one) can traverse."""
    if not isinstance(label, str) or not _LABEL_RE.match(label):
        raise ValueError(f"invalid identity label {label!r} -- must match [A-Za-z0-9_-]{{1,64}}")
    return label


def _slug(slug: str | None = None) -> str:
    return slug or engagement_paths.get_active_target() or "default"


def _load_engagement():
    """Indirection so tests can inject a scope_guard.Engagement without an
    on-disk engagement.yaml."""
    return scope_guard.load_engagement()


def _safe_summary(label: str, **facts) -> str | dict:
    out: dict = {"identity": label}
    for key, value in facts.items():
        assert key in _ALLOWED_SUMMARY_KEYS, f"non-allowed summary key: {key!r}"
        out[key] = value
    return out


def _fingerprint(slug: str, label: str, login_url: str, nonce: str) -> str:
    raw = "|".join([slug, label, login_url, nonce])
    return hashlib.sha256(raw.encode()).hexdigest()[:32]


def _record_auth(auth_by_host: dict, request, engagement) -> None:
    """Request listener: remember the latest in-scope Authorization header per
    host, in process only -- never echoed anywhere the agent can read."""
    try:
        auth = request.headers.get("authorization")
        if not auth:
            return
        host = scope_guard._host_of(request.url)
        if _explicit_in_scope(host, engagement):
            auth_by_host[host] = auth
    except Exception:
        pass


MAX_LEARNED_HOSTS = 5


def _record_nav(nav_hosts: list, request, page=None) -> None:
    """Request listener: remember, in order, the host of every document
    navigation of the capture window's OWN main frame (each redirect hop is its
    own request). Subresources, iframes and popups are ignored. In process only."""
    try:
        if not request.is_navigation_request() or request.frame.parent_frame is not None:
            return
        if page is not None and request.frame != page.main_frame:
            return
        host = (scope_guard._host_of(request.url) or "").lower()
        if host and (not nav_hosts or nav_hosts[-1] != host):
            nav_hosts.append(host)
    except Exception:
        pass


def _explicit_in_scope(url_or_host: str, engagement) -> bool:
    """Explicit engagement.in_scope match (NOT scope_guard.is_in_scope's
    safe-test-host shortcut), out_of_scope still winning."""
    # strip the leading dot Chromium puts on Domain= cookies (".app.d" == "app.d")
    host = (scope_guard._host_of(url_or_host) or "").lower().strip(".")
    if not host:
        return False
    exact_in = host in engagement.in_scope
    if any(scope_guard._matches(host, p) and not (exact_in and "*" in p) for p in engagement.out_of_scope):
        return False
    return any(scope_guard._matches(host, p) for p in engagement.in_scope)


def _cookie_domain_in_scope(domain: str, engagement) -> bool:
    """Should a cookie with this Domain be kept in a capture?

    Yes if the domain itself is explicitly in scope (as before). Also yes for a
    leading-dot PARENT-domain cookie (".acme.io") when an EXACT in_scope host sits
    under it ("app.acme.io"): apps often put their session cookie on the parent
    domain, and a program that lists hosts one by one never puts the apex in
    scope, so dropping it made the capture unauthenticated. Kept narrow: a
    wildcard in_scope entry does not count (a "*.app.acme.io" scope still drops
    ".acme.io", which belongs to siblings), any out_of_scope pattern that
    matches the parent drops it, and a single-label parent (".io") never counts.
    Keeping the cookie does not change which hosts a tool may target (each tool
    still scope-gates its own requests); a browser loaded with this session
    sends it wherever the app's own pages send it, as the human's browser does."""
    if _explicit_in_scope(domain, engagement):
        return True
    raw = (domain or "").strip().lower()
    if not raw.startswith("."):
        return False
    parent = raw.strip(".")
    if "." not in parent:
        return False
    if any(scope_guard._matches(parent, p) for p in engagement.out_of_scope):
        return False
    suffix = "." + parent
    return any("*" not in p and p.strip().lower().rstrip(".").endswith(suffix)
               for p in engagement.in_scope)


def learned_renewal_hosts(nav_hosts, engagement) -> list[str]:
    """The login/IdP hosts of the human's login round trip: non-scope hosts the
    capture window went through BEFORE its last landing on an explicitly
    in-scope host (anything browsed after that is not part of the login), not
    excluded by out_of_scope, never an IP literal, at most MAX_LEARNED_HOSTS.
    Usable only by silent renewal -- never added to the engagement scope."""
    import ipaddress

    seq = list(nav_hosts or [])
    last_app = max((i for i, h in enumerate(seq) if _explicit_in_scope(h, engagement)), default=-1)
    out: list[str] = []
    for host in seq[:max(last_app, 0)]:
        if host in out or _explicit_in_scope(host, engagement) or scope_guard.is_in_scope(host, engagement):
            continue
        if any(scope_guard._matches(host, p) for p in engagement.out_of_scope):
            continue
        try:
            ipaddress.ip_address(host.strip("[]"))
            continue
        except ValueError:
            pass
        out.append(host)
    return sorted(out[:MAX_LEARNED_HOSTS])


def _app_url(page, login_url: str, engagement) -> str:
    url = getattr(page, "url", "") or ""
    if url.startswith(("http://", "https://")) and _explicit_in_scope(url, engagement):
        return url
    return login_url


def _pick_authorization(auth_by_host: dict, engagement) -> str | None:
    for host, value in auth_by_host.items():
        if _explicit_in_scope(host, engagement):
            return value
    return None


def _filter_cookies_in_scope(cookies: list[dict], engagement) -> list[dict]:
    """Keep only cookies whose domain is an in-scope host -- drops unrelated
    Google/FB/LinkedIn cookies (invariant I2). Explicit in_scope only (#155): the
    safe-test-host shortcut would keep stray localhost/example.* cookies."""
    out = []
    for c in cookies:
        if _cookie_domain_in_scope(c.get("domain", ""), engagement):
            out.append({k: c.get(k) for k in _COOKIE_KEYS})
    return out


def _filter_storage_state(storage: dict, engagement) -> dict:
    cookies = [c for c in storage.get("cookies", []) or []
               if _cookie_domain_in_scope(c.get("domain", ""), engagement)]
    origins = [o for o in storage.get("origins", []) or []
               if _explicit_in_scope(o.get("origin", ""), engagement)]
    return {"cookies": cookies, "origins": origins}


# whoami auto-labelling: map a configured identity endpoint's JSON body to the
# four non-secret labels the agent is allowed to see. The token/cookies are
# used to MAKE the call but never appear in the labels or the return value.
# Keys are tried in order at the top level first, then inside the usual
# wrapper objects (#233: e.g. {"data": {"personUuid": ..., "companyUuid": ...}}).
_WHOAMI_FIELDS = {
    "user_id": ("user_id", "userId", "id", "sub", "uuid", "uid", "personUuid", "personId",
                "person_id", "userUuid", "user_uuid"),
    "role": ("role", "roles", "userRole", "user_role", "isOwner", "is_owner", "isAdmin", "is_admin"),
    "org": ("org", "organization", "organization_id", "organizationId", "orgId", "org_id",
            "tenant", "tenantId", "tenant_id", "company", "companyId", "company_id",
            "companyUuid", "workspace", "workspaceId", "workspace_id", "accountId", "account_id"),
    "email": ("email", "emailAddress", "email_address", "primaryEmail", "mail"),
}
_WHOAMI_CONTAINERS = ("user", "data", "me", "account", "profile", "person", "currentUser",
                      "current_user", "viewer", "result")


def _whoami_scalar(value):
    """A label value as a short string: objects give their id/uuid/name, lists
    are comma-joined, None stays None."""
    if value is None:
        return None
    if isinstance(value, dict):
        for k in ("id", "uuid", "name", "slug"):
            if value.get(k) is not None:
                return str(value[k])
        return None
    if isinstance(value, list):
        parts = [_whoami_scalar(v) for v in value]
        parts = [p for p in parts if p]
        return ",".join(parts) if parts else None
    return str(value)


def _whoami_candidates(body) -> list[dict]:
    """The body, then its wrapper objects (one and two levels deep)."""
    if not isinstance(body, dict):
        return []
    out = [body]
    for k in _WHOAMI_CONTAINERS:
        inner = body.get(k)
        if isinstance(inner, dict):
            out.append(inner)
    for inner in list(out[1:]):
        for k in _WHOAMI_CONTAINERS:
            deeper = inner.get(k)
            if isinstance(deeper, dict):
                out.append(deeper)
    return out


def _dotted(body, path: str):
    cur = body
    for part in str(path).split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _extract_whoami(body, field_paths: dict | None = None) -> dict:
    """field_paths: optional engagement override {label: "dotted.path"} that
    wins over the built-in key list for that label."""
    out: dict = {}
    overrides = field_paths if isinstance(field_paths, dict) else {}
    cands = _whoami_candidates(body)
    for label, keys in _WHOAMI_FIELDS.items():
        value = None
        path = overrides.get(label)
        if isinstance(path, str) and path:
            value = _whoami_scalar(_dotted(body, path))
        if value is None:
            for cand in cands:
                for k in keys:
                    if cand.get(k) is not None:
                        value = _whoami_scalar(cand[k])
                        if value is not None:
                            break
                if value is not None:
                    break
        out[label] = value
    return out


def _whoami_fetch(url: str, cookies: list[dict], authorization: str | None):
    """GET the whoami endpoint with the captured identity -> (status, parsed
    JSON body or {}). Redirects are NOT followed: a logged-out session's 302 to
    the login page must read as a failure, not as an HTML 200 (#233). Uses the
    repo's http_probe primitive; the identity material is used only to make the
    request, never returned. Indirection so tests can inject a response."""
    from http_probe import fetch

    headers: dict[str, str] = {}
    cookie_header = "; ".join(f"{c['name']}={c['value']}" for c in cookies if c.get("name"))
    if cookie_header:
        headers["Cookie"] = cookie_header
    if authorization:
        headers["Authorization"] = authorization
    r = fetch(url, "GET", headers, None, 10.0, allow_redirects=False)
    if r.error:
        return None, {}
    try:
        body = json.loads(r.body) if r.body else {}
    except Exception:
        body = {}
    return r.status, body


def _quarantine_whoami(whoami: dict) -> dict:
    """whoami labels come from the TARGET's own whoami endpoint -- target-
    controlled free text (I7). Frame each non-null value as untrusted data
    before it reaches the agent, so an injected 'role'/'org' string can't be
    read as an instruction. The on-disk entry keeps the raw value (evidence)."""
    return {
        k: (_quarantine(v, source_label="whoami label") if isinstance(v, str) else v)
        for k, v in whoami.items()
    }


# --------------------------------------------- post-capture verification (#233)

# Fallback when the engagement names no auth cookie: a cookie whose NAME looks
# like a session/auth cookie. Reported as a hint only, never a failure on its own.
_SESSION_NAME_RE = re.compile(
    r"session|sessid"  # session, PHPSESSID, JSESSIONID, ASP.NET_SessionId
    r"|(?:^|[._-])(?:sid|auth|token|jwt|login|remember[_-]?me)(?:$|[._-])",  # whole name parts only
    re.IGNORECASE)
_EXPECT_FIELDS = frozenset(_WHOAMI_FIELDS)


def _capture_verify_cfg(live) -> dict:
    """The engagement's capture_verify block, re-read at finish time so a fix
    the human makes to engagement.yaml after a failed verification applies to
    the retry without a new login. Falls back to the start-time engagement."""
    try:
        fresh = _load_engagement()
        if fresh.target == live.engagement.target:
            cfg = getattr(fresh, "capture_verify", None)
            if isinstance(cfg, dict):
                return cfg
    except Exception:
        pass
    cfg = getattr(live.engagement, "capture_verify", None)
    return cfg if isinstance(cfg, dict) else {}


def _str_list(value) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(v) for v in value if isinstance(v, (str, int))]
    return []


def _verify_capture(label: str, cookies: list[dict], authorization: str | None,
                    whoami_url: str, engagement, cfg: dict, storage_origins: int = 0):
    """-> (whoami labels, checks, problems). checks/problems hold names,
    yes/no and status codes only -- never a cookie/token value, and never a
    target-supplied whoami value (those reach the agent only quarantined)."""
    problems: list[str] = []
    names = [c.get("name") or "" for c in cookies]
    wanted = _str_list(cfg.get("auth_cookie_names"))
    checks: dict = {"cookie_count": len(cookies), "bearer": "yes" if authorization else "no",
                    "storage_origins": storage_origins}
    if wanted:
        missing = [n for n in wanted if n not in names]
        checks["session_cookie_present"] = "no" if missing else "yes"
        checks["session_cookie_basis"] = "configured"
        checks["missing_cookie_names"] = missing
        if missing:
            problems.append("expected auth cookie(s) missing from the in-scope capture: "
                            + ", ".join(missing))
    else:
        checks["session_cookie_present"] = "yes" if any(_SESSION_NAME_RE.search(n) for n in names) else "no"
        checks["session_cookie_basis"] = "name heuristic"
    if not cookies and not authorization and not storage_origins:
        problems.append("no in-scope cookies, Authorization header or localStorage were captured -- "
                        "the login probably did not finish, or the session lives on a host "
                        "that is not in scope")

    whoami: dict = {}
    if not whoami_url:
        checks["whoami"] = "not configured"
    elif not _explicit_in_scope(whoami_url, engagement):
        # explicit scope only (as the cookie filter): the captured session is
        # sent to this URL, so the safe-test-host shortcut must not apply
        checks["whoami"] = "failed (out of scope)"
        problems.append("whoami_url is out of scope for this engagement")
    else:
        try:
            status, body = _whoami_fetch(whoami_url, cookies, authorization)
        except Exception:
            status, body = None, {}
        if status is not None and 200 <= status < 300:
            checks["whoami"] = f"ok (HTTP {status})"
            whoami = _extract_whoami(body, cfg.get("whoami_fields"))
        else:
            shown = f"HTTP {status}" if status is not None else "no response"
            checks["whoami"] = f"failed ({shown})"
            problems.append(f"whoami check failed ({shown}) -- the captured session is not "
                            "logged in (a 3xx usually means a redirect to the login page)")

    expect = _expected_identity(label, cfg)
    expect_all = cfg.get("expect") if isinstance(cfg, dict) else None
    engagement_expect = isinstance(expect_all, dict) and bool(expect_all.get(label))
    if not expect:
        checks["identity"] = "not configured"
    elif not whoami_url:
        checks["identity"] = "not checked"
        # a roster expected_* is cross-engagement: without a whoami_url it simply
        # cannot be checked (and the human gate stays); only an engagement's own
        # capture_verify.expect demands a whoami_url
        if engagement_expect:
            problems.append(f"capture_verify.expect.{label} is set but no whoami_url is configured")
    elif not whoami:
        checks["identity"] = "not checked"
    else:
        bad = []
        for fld, want in expect.items():
            if fld not in _EXPECT_FIELDS:
                bad.append(f"{fld} (unknown field)")
                continue
            got = whoami.get(fld)
            if got is None or str(got).strip().lower() != str(want).strip().lower():
                bad.append(str(fld))
        checks["identity"] = ("mismatch: " + ", ".join(bad)) if bad else "match"
        if bad:
            problems.append(f"captured identity does not match the expected identity for {label} "
                            f"({', '.join(bad)}; capture_verify.expect / roster expected_*) -- wrong "
                            "account in the window "
                            "(e.g. SSO sign-up vs email sign-up made two accounts)")
    return whoami, checks, problems


def _completeness_line(checks: dict) -> str:
    return (f"session cookie present: {checks.get('session_cookie_present')} "
            f"({checks.get('session_cookie_basis')}); bearer: {checks.get('bearer')}; "
            f"in-scope cookies: {checks.get('cookie_count')}; whoami: {checks.get('whoami')}; "
            f"identity: {checks.get('identity')}")


_NEVER_PASTE = ("Never paste cookie or token values into the chat -- this summary already "
                "reports what was captured.")


def _login_hops(nav_hosts, engagement) -> list[str]:
    """The login round trip: hosts before the window's LAST landing on an
    explicitly in-scope host (what the human browsed afterwards is not part of
    the login). No in-scope landing at all -> every host (the login never got
    back into scope, which is exactly what the human needs to hear)."""
    seq = list(nav_hosts or [])
    last_app = max((i for i, h in enumerate(seq) if _explicit_in_scope(h, engagement)), default=-1)
    return seq if last_app < 0 else seq[:last_app]


def _host_warnings(hosts, engagement) -> list[str]:
    """Human-readable notes for login-flow hosts that are not explicitly in
    scope. Cookies set on such a host are never saved by the capture."""
    try:
        from session_refresh import BUILTIN_IDP_PATTERNS
    except Exception:
        BUILTIN_IDP_PATTERNS = ()
    out: list[str] = []
    seen: set = set()
    for raw in hosts or []:
        host = (scope_guard._host_of(raw) or "").lower().strip(".")
        if not host or host in seen or _explicit_in_scope(host, engagement):
            continue
        seen.add(host)
        if any(scope_guard._matches(host, p) for p in BUILTIN_IDP_PATTERNS):
            out.append(f"{host}: identity provider (not in scope) -- expected for SSO; "
                       "its own cookies are not saved and not needed")
        else:
            out.append(f"{host}: login host is NOT in scope -- cookies the app sets there will "
                       "NOT be saved. If the session lives on this host, ask the human whether "
                       "the program allows adding it to in_scope")
    return out


def _build_identity_entry(cookies: list[dict], authorization: str | None,
                          login_url: str, whoami: dict | None, app_url: str | None = None,
                          renewal_hosts: list[str] | None = None, whoami_url: str = "",
                          verified: bool = True, verify_problems: list[str] | None = None) -> dict:
    return {
        "cookies": cookies,
        "authorization": authorization,
        "captured_at": time.time(),
        "source_login_url": login_url,
        "whoami": whoami or {},
        "app_url": app_url or login_url,
        "renewal_hosts": list(renewal_hosts or []),
        "whoami_url": whoami_url or "",
        "verified": bool(verified),
        "verify_problems": list(verify_problems or []),
    }


def _write_private(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.chmod(path, 0o600)


def _write_identity(label: str, entry: dict, storage: dict) -> str:
    _safe_label(label)
    import file_lock

    ipath = engagement_paths.resolve("secrets/identities.json")
    with file_lock.locked(ipath):  # same lock as session_refresh._update_identity
        data = {}
        if os.path.isfile(ipath):
            with open(ipath) as f:
                data = json.load(f) or {}
        data[label] = entry
        _write_private(ipath, json.dumps(data, indent=2))
    spath = engagement_paths.resolve(f"secrets/sessions/{label}.json")
    _write_private(spath, json.dumps(storage))
    return ipath


async def _close_live(live: _LiveCapture) -> None:
    try:
        await live.context.close()
    except Exception:
        pass
    try:
        await live.p.stop()
    except Exception:
        pass


async def _launch_persistent(profile_dir: str, timeout_ms: int = DEFAULT_TIMEOUT_MS):
    """Launch a dedicated, headed persistent-context browser and return
    (p, context, page) WITHOUT navigating. start_capture attaches the request
    listener and only THEN navigates, so an Authorization-bearing request fired
    on the very first (landing) navigation -- the SSO-reuse case, where the
    dedicated profile is already logged in -- is not missed. Isolated for test
    injection. resolve_executable_or_raise() turns a browser-revision drift into
    a clear message (#137)."""
    from playwright.async_api import async_playwright

    resolve_executable_or_raise()
    p = await async_playwright().start()
    context = await p.chromium.launch_persistent_context(**persistent_context_kwargs(profile_dir))
    page = context.pages[0] if context.pages else await context.new_page()
    return p, context, page


# ------------------------------------------- incoming-auth-mail (IMAP, READ-ONLY)
#
# This section reads OTP / verification codes / magic-links for a roster
# identity's OWN test mailbox so the human doesn't copy them out of their inbox
# by hand. It is READ-ONLY by construction: it never imports an SMTP sending
# library and exposes no send function. Report-sending stays 100% manual (the
# operator sends, never the agent). The mailbox password is read from the roster
# (password_env); it is never stored inline, never returned, and the OTP/link is
# applied into the open capture window, not returned to the agent.


class MailError(Exception):
    pass


def _message_text(msg) -> str:
    if msg.is_multipart():
        parts = []
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                try:
                    parts.append(part.get_payload(decode=True).decode(errors="replace"))
                except Exception:
                    continue
        return "\n".join(parts)
    try:
        payload = msg.get_payload(decode=True)
        return payload.decode(errors="replace") if payload else str(msg.get_payload())
    except Exception:
        return str(msg.get_payload())


def _mailbox_password(mailbox: dict) -> str:
    """Resolve the mailbox password WITHOUT ever storing it. Prefers a locker
    command (`password_cmd`, e.g. `pass show huntmcp/mail/xyz`) so the secret
    lives only in the user's encrypted password manager and is fetched
    just-in-time; falls back to `password_env`. The roster is the user's own
    trusted local file, so running its command is safe (same pattern as
    mbsync PassCmd / git credential helpers). Never logged or returned to the
    agent. Raises MailError if neither is configured or the command fails."""
    cmd = mailbox.get("password_cmd")
    if cmd:
        import shlex
        import subprocess
        try:
            r = subprocess.run(shlex.split(cmd), capture_output=True, text=True, timeout=30)
        except Exception as e:
            raise MailError(f"password_cmd failed to run: {e}") from e
        if r.returncode != 0:
            raise MailError(f"password_cmd exited {r.returncode}")
        lines = [ln for ln in r.stdout.splitlines() if ln.strip()]
        if not lines:
            raise MailError("password_cmd produced no output")
        return lines[0].strip()
    env = mailbox.get("password_env")
    password = os.getenv(env) if env else None
    if not password:
        raise MailError(
            f"no mailbox password: set password_cmd (e.g. a `pass show ...`) or the "
            f"env var named by password_env ({env!r})"
        )
    return password


def _imap_search_bodies(mailbox: dict, limit: int = 10) -> list[str]:
    """Return the text bodies of the most recent inbox messages (newest first),
    over IMAP-SSL, READ-ONLY. Raises MailError on misconfig/connection failure.
    Isolated so tests inject bodies without a network call."""
    password = _mailbox_password(mailbox)
    try:
        msgs = identity_mail.fetch_messages(mailbox, password, limit=limit)
    except identity_mail.MailError as e:
        raise MailError(str(e)) from None
    return ["\n".join([m.text, *m.links]) for m in msgs]


# ------------------------------------------------ Phase B: identity mail
# B2/B6 read only mail addressed to the identity's own address (roster
# expected_email, e.g. a +alias of a shared mailbox) and newer than the action
# that triggered it. The codes / links / tokens found are used in-process only.

def identity_address(label: str) -> str:
    entry = roster_entry(label)
    addr = entry.get("expected_email")
    if not isinstance(addr, str) or "@" not in addr:
        raise MailError(f"identity {label!r} has no expected_email on the roster (the address its "
                        "mail is sent to, e.g. base+{label}@your-domain)")
    if not entry.get("mailbox"):
        raise MailError(f"no mailbox configured for identity {label!r}")
    return addr.strip()


def identity_messages(label: str, since_ts: float = 0.0, limit: int = 20) -> list:
    """Mail for identity `label` (its own address, dated >= since_ts)."""
    _safe_label(label)
    try:
        entry = roster_entry(label)
    except KeyError:
        raise MailError(f"unknown identity label {label!r}") from None
    address = identity_address(label)
    mailbox = entry["mailbox"]
    password = _mailbox_password(mailbox)
    try:
        msgs = identity_mail.fetch_messages(mailbox, password, limit=limit)
    except identity_mail.MailError as e:
        raise MailError(str(e)) from None
    return identity_mail.for_identity(msgs, address, since_ts)


def _read_latest_code(mailbox: dict, pattern: str) -> str | None:
    import re

    for body in _imap_search_bodies(mailbox):
        m = re.search(pattern, body)
        if m:
            return m.group(0)
    return None


def _read_latest_link(mailbox: dict, link_host: str) -> str | None:
    import re
    from urllib.parse import urlparse

    for body in _imap_search_bodies(mailbox):
        for url in re.findall(r"https?://[^\s\"'<>]+", body):
            if urlparse(url).hostname == link_host:
                return url
    return None


def _live_or_none(identity_label: str, slug: str | None):
    key = (_slug(slug), identity_label)
    live = _live_captures.get(key)
    if live is None or live is _PENDING or getattr(live, "closed", False):
        return None
    return live


async def apply_pending_otp(identity_label: str, slug: str | None = None,
                            pattern: str = r"\b[0-9]{4,8}\b") -> dict:
    """Read the latest OTP/verification code for identity_label's own test
    mailbox (IMAP, read-only) and TYPE it into the open capture window's active
    field. Returns {otp_applied: bool} only -- never the code. The human still
    initiated the login and the OTP send; this only removes the mailbox round
    trip."""
    live = _live_or_none(identity_label, slug)
    if live is None:
        return _safe_summary(identity_label, otp_applied=False,
                             error="no open capture window -- start_capture first")
    if live.saved:
        return _safe_summary(identity_label, otp_applied=False,
                             error="this capture is already saved -- the window is a kept-open "
                                   "logged-in window, not a login in progress")
    try:
        entry = roster_entry(identity_label)
    except KeyError:
        return _safe_summary(identity_label, otp_applied=False,
                             error=f"unknown identity label {identity_label!r}")
    mailbox = entry.get("mailbox")
    if not mailbox:
        return _safe_summary(identity_label, otp_applied=False,
                             error="no mailbox configured for this identity")
    try:
        code = _read_latest_code(mailbox, pattern)
    except MailError as e:
        return _safe_summary(identity_label, otp_applied=False, error=str(e))
    if not code:
        return _safe_summary(identity_label, otp_applied=False)
    try:
        await live.page.keyboard.type(code)
    except Exception as e:
        return _safe_summary(identity_label, otp_applied=False,
                             error=f"could not type into the capture window: {e}")
    _log_call("browser-mcp", ["apply_pending_otp", identity_label], returncode=None,
              duration_ms=0.0, block=None)
    return _safe_summary(identity_label, otp_applied=True)


async def open_pending_magic_link(identity_label: str, link_host: str,
                                  slug: str | None = None) -> dict:
    """Read the latest magic-link for identity_label's own test mailbox (IMAP,
    read-only) whose host is link_host, and navigate the open capture window to
    it. Returns {magic_link_opened: bool} only. link_host is host-validated and
    must be in scope."""
    live = _live_or_none(identity_label, slug)
    if live is None:
        return _safe_summary(identity_label, magic_link_opened=False,
                             error="no open capture window -- start_capture first")
    if live.saved:
        return _safe_summary(identity_label, magic_link_opened=False,
                             error="this capture is already saved -- the window is a kept-open "
                                   "logged-in window, not a login in progress")
    try:
        entry = roster_entry(identity_label)
    except KeyError:
        return _safe_summary(identity_label, magic_link_opened=False,
                             error=f"unknown identity label {identity_label!r}")
    mailbox = entry.get("mailbox")
    if not mailbox:
        return _safe_summary(identity_label, magic_link_opened=False,
                             error="no mailbox configured for this identity")
    try:
        link = _read_latest_link(mailbox, link_host)
    except MailError as e:
        return _safe_summary(identity_label, magic_link_opened=False, error=str(e))
    if not link:
        return _safe_summary(identity_label, magic_link_opened=False)
    if scope_guard._host_of(link) != link_host or not scope_guard.is_in_scope(link, live.engagement):
        return _safe_summary(identity_label, magic_link_opened=False,
                             error="magic-link host mismatch or out of scope")
    try:
        await live.page.goto(link, wait_until="domcontentloaded")
    except Exception as e:
        return _safe_summary(identity_label, magic_link_opened=False,
                             error=f"could not navigate the capture window: {e}")
    _log_call("browser-mcp", ["open_pending_magic_link", identity_label], returncode=None,
              duration_ms=0.0, block=None)
    return _safe_summary(identity_label, magic_link_opened=True)


# -------------------------------------------------- OAuth redirect capture (#133)
#
# Ruling (vs plan): OAuth redirect-code capture does NOT use the two-phase TTY
# confirmation gate. The whole point (#133/#132) is to grab the provider code
# BEFORE the app consumes it and before it expires -- a gate round trip can
# exceed the code's lifetime. The human action here IS completing the consent in
# the visible window; capture is automatic on navigation to callback_host. The
# return stays non-secret (only a param COUNT), and the code is written 0600 and
# referenced by path, never returned.


def _extract_query_params(callback_url: str) -> dict:
    from urllib.parse import parse_qs, urlparse

    qs = parse_qs(urlparse(callback_url).query)
    return {k: (v[0] if len(v) == 1 else v) for k, v in qs.items()}


def _write_oauth_capture(label: str, callback_host: str, params: dict) -> str:
    _safe_label(label)
    path = engagement_paths.resolve(f"secrets/oauth/{label}-{int(time.time() * 1000)}.json")
    _write_private(path, json.dumps({"callback_host": callback_host, "params": params}))
    return path


async def _capture_callback_url(start_url: str, callback_host: str,
                                timeout_ms: int = 120_000) -> str | None:
    """Launch a FRESH, cookie-less browser (no stored app session), navigate to
    start_url, let the human consent by hand, and return the first URL that
    lands on callback_host. Isolated for test injection."""
    from browser_launch import launch_kwargs
    from playwright.async_api import async_playwright

    resolve_executable_or_raise()
    p = await async_playwright().start()
    browser = await p.chromium.launch(**launch_kwargs(headless=False))
    try:
        context = await browser.new_context()  # cookie-less: no app session
        page = await context.new_page()
        await page.goto(start_url, timeout=timeout_ms, wait_until="domcontentloaded")
        await page.wait_for_url(f"**{callback_host}**", timeout=timeout_ms)
        return page.url
    finally:
        try:
            await browser.close()
        except Exception:
            pass
        try:
            await p.stop()
        except Exception:
            pass


async def capture_oauth_redirect(identity_label: str, start_url: str,
                                 callback_host: str, slug: str | None = None) -> dict:
    """Capture an OAuth provider's redirect parameters (e.g. ?code=...) before
    the application consumes them (#133). Opens a fresh, cookie-less window; the
    human completes consent by hand; the tool extracts the callback query params
    and writes them to a 0600 file under secrets/oauth/. Returns ONLY a param
    count + the callback host -- never the code. Tier-2: scope-gate first."""
    try:
        _safe_label(identity_label)
    except ValueError as e:
        return {"error": str(e)}
    try:
        engagement = _load_engagement()
    except scope_guard.NoEngagementFile as e:
        return {"error": f"no active engagement -- write engagement.yaml (Phase 0) first: {e}"}
    if not scope_guard.is_in_scope(start_url, engagement):
        return {"error": f"start_url host is out of scope for this engagement: {start_url!r}"}
    try:
        callback_url = await _capture_callback_url(start_url, callback_host)
    except Exception as e:
        return {"error": "could not capture the OAuth callback (needs a real display on the "
                         f"machine running this MCP server): {e}"}
    if not callback_url:
        return _safe_summary(identity_label, captured_params=0, callback_host=callback_host)
    params = _extract_query_params(callback_url)
    _write_oauth_capture(identity_label, callback_host, params)
    _log_call("browser-mcp", ["capture_oauth_redirect", identity_label], returncode=None,
              duration_ms=0.0, block=None)
    return _safe_summary(identity_label, captured_params=len(params), callback_host=callback_host)


async def start_capture(identity_label: str, login_url: str, slug: str | None = None) -> dict:
    """Open a REAL, VISIBLE browser window (dedicated per-identity profile) at
    login_url for the human to log in by hand, and begin recording in-scope
    Authorization headers. Returns a non-secret status + the exact
    scripts/confirm-capture.sh command the HUMAN must run in their own
    terminal; the agent cannot complete the capture itself. Tier-2: scope-gate
    first. Never automates the login/captcha/2FA -- that is always the human."""
    slug = _slug(slug)
    key = (slug, identity_label)
    existing = _live_captures.get(key)
    if isinstance(existing, _LiveCapture) and existing.closed:
        # the human closed the window (or the browser crashed): stale entry,
        # drop it and open a fresh window instead of claiming one is open
        _live_captures.pop(key, None)
        await _close_live(existing)
    elif existing is not None:
        return {"error": f"a capture window is already open for {identity_label!r} -- "
                         "call finish_capture to save (or re-save) it, or close_capture "
                         "to close it before starting a fresh one"}
    try:
        _safe_label(identity_label)
    except ValueError as e:
        return {"error": str(e)}
    try:
        entry = roster_entry(identity_label)
    except KeyError:
        return {"error": f"unknown identity label {identity_label!r} -- not on the "
                         "test-identity roster (allowlist). Add it first."}
    try:
        profile_dir = assert_dedicated_profile_dir(entry.get("profile_dir", ""))
    except ValueError as e:
        return {"error": str(e)}
    try:
        engagement = _load_engagement()
    except scope_guard.NoEngagementFile as e:
        return {"error": f"no active engagement -- write engagement.yaml (Phase 0) first: {e}"}
    if not scope_guard.is_in_scope(login_url, engagement):
        return {"error": f"login_url host is out of scope for this engagement: {login_url!r}"}
    _live_captures[key] = _PENDING
    auth_by_host: dict = {}
    try:
        # A5: window identity badge (profile name + theme colour), best-effort
        write_profile_badge(profile_dir, identity_label, entry.get("color"))
    except Exception:  # noqa: BLE001 -- a badge never blocks a capture
        pass
    try:
        p, context, page = await _launch_persistent(profile_dir)
    except Exception as e:
        _live_captures.pop(key, None)
        return {"error": "could not open a capture window (needs a real display on the "
                         f"machine running this MCP server): {e}"}
    # Attach the request listener BEFORE navigating, so an Authorization-bearing
    # request on the very first (landing) navigation -- the SSO-reuse case, where
    # the dedicated profile is already logged in -- is captured, not missed.
    nav_hosts: list = []

    def _on_request(req) -> None:
        _record_auth(auth_by_host, req, engagement)
        _record_nav(nav_hosts, req, page)

    context.on("request", _on_request)
    try:
        await page.goto(login_url, timeout=DEFAULT_TIMEOUT_MS, wait_until="domcontentloaded")
    except Exception as e:
        _live_captures.pop(key, None)
        await _close_live(_LiveCapture(p, context, page, "", {}, engagement, login_url, slug, identity_label, 0.0))
        return {"error": f"could not navigate the capture window to {login_url!r}: {e}"}
    fingerprint = _fingerprint(slug, identity_label, login_url, _secrets.token_hex(8))
    live = _LiveCapture(
        p, context, page, fingerprint, auth_by_host, engagement,
        login_url, slug, identity_label, time.monotonic(), nav_hosts,
    )
    live.loop = asyncio.get_running_loop()

    def _on_close(*_args) -> None:
        live.closed = True

    try:
        context.on("close", _on_close)
    except Exception:
        pass
    _live_captures[key] = live
    landed = list(nav_hosts) + [getattr(page, "url", "") or ""]
    scope_warnings = _host_warnings(landed, engagement)
    _log_call("browser-mcp", ["start_capture", identity_label], returncode=None,
              duration_ms=0.0, block=None)
    return {
        "status": "open",
        "scope_warnings": scope_warnings,
        "message": (
            f"Capture window open for {identity_label!r}. "
            + (f"The agent can log in itself: observe({identity_label!r}) / act(...) in this "
               "window, typing the roster password with act(..., action='type', "
               "secret_ref='password') -- CAPTCHA / 2FA stay with the human. "
               if entry.get("password_ref") else "Log in by hand (captcha/2FA/SSO). ")
            + "If the roster/engagement names this identity's expected account and the "
              "engagement has a whoami_url, finish_capture saves by itself once the window "
              "is logged in as that account. Otherwise the human runs in their OWN terminal:\n"
            f"  scripts/confirm-capture.sh {slug} {identity_label} {fingerprint}\n"
            f"Call finish_capture({identity_label!r}) now: it waits for either and captures as "
            "soon as one is there, so nobody has to tell the agent. "
            + _NEVER_PASTE
        ),
    }


MAX_CONFIRM_WAIT_S = capture_confirm.CONFIRM_TTL_S
_CONFIRM_POLL_S = 1.0


_AUTO_VERIFY_EVERY_S = 3.0


async def _auto_identity_ok(live: _LiveCapture) -> bool:
    """Decision 9 (2026-12-12, replaces the confirm-capture.sh gate when it
    applies): the window's in-scope session passes verification with no
    problem AND whoami matches the identity's expected account (roster
    expected_email / expected_user_id or capture_verify.expect). No expected
    identity -> False (the human gate stays). Only the HUMAN-written
    capture_verify.whoami_url is used here, never an agent-supplied one, so
    the agent cannot pick an endpoint that echoes the expected account.
    Leaves the identity verdict (names only) on live.last_identity_check."""
    cfg = _capture_verify_cfg(live)
    whoami_url = cfg.get("whoami_url") if isinstance(cfg.get("whoami_url"), str) else ""
    if not whoami_url or not _expected_identity(live.label, cfg):
        return False
    cookies = _filter_cookies_in_scope(await live.context.cookies(), live.engagement)
    authorization = _pick_authorization(live.auth_by_host, live.engagement)
    try:
        storage = _filter_storage_state(await live.context.storage_state(), live.engagement)
    except Exception:
        storage = {"origins": []}
    _who, checks, problems = await asyncio.to_thread(
        _verify_capture, live.label, cookies, authorization, whoami_url, live.engagement, cfg,
        len(storage.get("origins") or []))
    live.last_identity_check = checks.get("identity", "")
    return not problems and checks.get("identity") == "match"


async def _session_fingerprint(live: _LiveCapture) -> str:
    """A hash of the window's in-scope cookies + sniffed Authorization (in
    process only), so the auto identity check probes whoami only on change."""
    cookies = _filter_cookies_in_scope(await live.context.cookies(), live.engagement)
    raw = json.dumps([sorted((c.get("name") or "", c.get("value") or "") for c in cookies),
                      _pick_authorization(live.auth_by_host, live.engagement) or ""])
    return hashlib.sha256(raw.encode()).hexdigest()


async def _wait_for_confirmation(live: _LiveCapture, wait_s: float) -> str | None:
    """Poll up to wait_s seconds for either the human's confirm-capture.sh
    token ("human") or, when the identity has an expected account, a session
    that verifies and matches it ("identity"). None on timeout / window
    closed. Stops early if the window is closed."""
    deadline = time.monotonic() + max(0.0, min(float(wait_s or 0), MAX_CONFIRM_WAIT_S))
    try:
        every = max(_AUTO_VERIFY_EVERY_S, float(getattr(live.engagement, "min_request_interval_s", 0) or 0))
    except (TypeError, ValueError):
        every = _AUTO_VERIFY_EVERY_S
    next_auto, last_seen = 0.0, None
    while True:
        if capture_confirm.verify_confirmation(live.slug, live.label, live.fingerprint):
            return "human"
        if time.monotonic() >= next_auto and not live.closed:
            next_auto = time.monotonic() + every
            try:
                # probe whoami only when the window's session actually changed
                seen = await _session_fingerprint(live)
                if seen != last_seen:
                    last_seen = seen
                    if await _auto_identity_ok(live):
                        return "identity"
            except Exception:  # noqa: BLE001 -- window busy/navigating: try again next round
                pass
        if live.closed or time.monotonic() >= deadline:
            return None
        await asyncio.sleep(_CONFIRM_POLL_S)


async def finish_capture(identity_label: str, slug: str | None = None,
                         whoami_url: str = "", *, keep_open: bool = True,
                         wait_s: float = 0, save_unverified: bool = False) -> dict:
    """After the human has logged in and confirmed via confirm-capture.sh,
    extract the in-scope cookies (full attributes) + the sniffed Authorization
    header, VERIFY them (#233), write them to a 0600 identities.json + a
    domain-scoped session file, and return ONLY a non-secret summary.

    wait_s: wait up to this long for the human's confirmation instead of
    failing at once. keep_open (default True, #206): leave the logged-in window
    open after saving; close it with close_capture. A failed verification
    saves nothing and always leaves the window open so the human can fix the
    login and call finish_capture again -- unless save_unverified=True, which
    saves the session marked verified=false."""
    slug = _slug(slug)
    key = (slug, identity_label)
    live = _live_captures.get(key)
    if live is None or live is _PENDING:
        return {"error": f"no open capture for {identity_label!r} -- call "
                         "start_capture(identity_label, login_url) first"}
    if live.closed:
        _live_captures.pop(key, None)
        await _close_live(live)
        return {"error": f"the capture window for {identity_label!r} was closed (by hand or a "
                         "browser crash) before it was saved -- call start_capture again"}
    saved_by = await _wait_for_confirmation(live, wait_s)
    if not saved_by:
        if _live_captures.get(key) is not live or live.closed:
            if _live_captures.get(key) is live:
                _live_captures.pop(key, None)
            await _close_live(live)
            return {"error": f"the capture window for {identity_label!r} was closed while "
                             "waiting for the human's confirmation -- call start_capture again"}
        cmd = f"scripts/confirm-capture.sh {live.slug} {identity_label} {live.fingerprint}"
        ident = getattr(live, "last_identity_check", "")
        why = (f" (automatic save not possible yet: identity check {ident})"
               if ident and ident != "match" else "")
        if wait_s:
            return _safe_summary(identity_label, status="waiting_for_human", captured=False,
                                 window_open=True,
                                 message=f"Still waiting{why}: either the window logs in as the "
                                         "identity's expected account (saves by itself), or the "
                                         f"human runs {cmd} in their OWN terminal. Call "
                                         "finish_capture again to keep waiting.")
        return {"error": "no fresh human confirmation for this capture" + why + " -- run "
                         f"{cmd} in your OWN terminal first (the agent cannot satisfy this "
                         "gate), or call finish_capture with wait_s to wait for it."}
    if _live_captures.get(key) is not live:
        return {"error": f"the capture for {identity_label!r} was closed or replaced meanwhile"}
    try:
        cookies = await live.context.cookies()
    except Exception as e:
        # don't leave a dangling window/registry entry on a read failure
        await _close_live(live)
        _live_captures.pop(key, None)
        return {"error": f"could not read cookies from the capture window: {e}"}
    in_scope = _filter_cookies_in_scope(cookies, live.engagement)
    authorization = _pick_authorization(live.auth_by_host, live.engagement)
    try:
        storage = await live.context.storage_state()
    except Exception:
        storage = {"cookies": [], "origins": []}
    cfg = _capture_verify_cfg(live)
    if (saved_by == "identity" or not whoami_url) and isinstance(cfg.get("whoami_url"), str):
        # an identity-match save is re-verified against the same human-written
        # whoami_url that matched, never an agent-supplied one
        whoami_url = cfg["whoami_url"]
    saved_storage = _filter_storage_state(storage, live.engagement)
    whoami, checks, problems = await asyncio.to_thread(
        _verify_capture, identity_label, in_scope, authorization, whoami_url, live.engagement, cfg,
        len(saved_storage["origins"]))
    renewal_hosts = learned_renewal_hosts(live.nav_hosts, live.engagement)
    scope_warnings = _host_warnings(_login_hops(live.nav_hosts, live.engagement), live.engagement)
    line = _completeness_line(checks)
    if problems and not save_unverified:
        _log_call("browser-mcp", ["finish_capture", identity_label, "verification_failed"],
                  returncode=None, duration_ms=0.0, block=None)
        return _safe_summary(
            identity_label, status="verification_failed", captured=False, verified=False,
            cookie_count=len(in_scope), has_bearer=bool(authorization),
            whoami=_quarantine_whoami(whoami), checks=checks, problems=problems,
            window_open=True, scope_warnings=scope_warnings,
            message=(f"{line}. NOT saved: the capture did not pass verification. Ask the human "
                     "to fix the login in the still-open window, then call finish_capture "
                     "again (or save_unverified=True to keep it anyway). " + _NEVER_PASTE))
    verified = not problems
    entry = _build_identity_entry(in_scope, authorization, live.login_url, whoami,
                                  app_url=_app_url(live.page, live.login_url, live.engagement),
                                  renewal_hosts=renewal_hosts, whoami_url=whoami_url,
                                  verified=verified, verify_problems=problems)
    _write_identity(identity_label, entry, saved_storage)
    live.saved = True
    live.login_armed.clear()   # the login is over: no more login-POST allowance
    # metadata only -- record_intake never stores the credential value itself, and
    # writes to its OWN intake-history file (no `path=` -- that param is its storage
    # path override, not the credential's location).
    try:
        credential_lifecycle.record_intake("session", obtained_via="session-capture")
    except Exception:
        pass
    if not keep_open:
        await _close_live(live)
        _live_captures.pop(key, None)
    _log_call("browser-mcp", ["finish_capture", identity_label,
                              "saved" if verified else "saved_unverified"],
              returncode=None, duration_ms=0.0, block=None)
    kept = (" The window stays open (close it with close_capture); silent renewal re-saves "
            "the session from it while it is open.") if keep_open else ""
    return _safe_summary(identity_label, status="saved" if verified else "saved_unverified",
                         saved_by="identity_match" if saved_by == "identity" else "human_confirm",
                         captured=True, verified=verified, cookie_count=len(in_scope),
                         has_bearer=bool(authorization), whoami=_quarantine_whoami(whoami),
                         checks=checks, problems=problems, window_open=keep_open,
                         renewal_hosts=renewal_hosts, scope_warnings=scope_warnings,
                         message=f"{line}.{kept} {_NEVER_PASTE}")


async def on_window_loop(live: _LiveCapture, make_coro):
    """Run make_coro() on the event loop that owns the window's Playwright
    objects (browser-mcp's main loop). The keep-alive runs on its own thread
    with its own loop, where awaiting those objects directly would fail."""
    loop = getattr(live, "loop", None)
    try:
        current = asyncio.get_running_loop()
    except RuntimeError:
        current = None
    if loop is None or loop is current or loop.is_closed():
        return await make_coro()
    return await asyncio.wrap_future(asyncio.run_coroutine_threadsafe(make_coro(), loop))


def saved_live_window(identity_label: str, slug: str | None = None):
    """The kept-open, already-saved capture window for this label, or None
    (no window, a login still in progress, or a window the human closed)."""
    live = _live_or_none(identity_label, slug)
    return live if live is not None and live.saved else None


async def live_window_state(live: _LiveCapture):
    """(scoped storage_state, sniffed Authorization) read from a kept-open
    capture window -- the app renews its own session there. In process only."""
    cookies = await live.context.cookies()
    try:
        storage = await live.context.storage_state()
    except Exception:
        storage = {"cookies": cookies, "origins": []}
    state = _filter_storage_state({**storage, "cookies": cookies}, live.engagement)
    return state, _pick_authorization(live.auth_by_host, live.engagement)


async def close_capture(identity_label: str, slug: str | None = None) -> dict:
    """Close a capture window (kept open after finish_capture, or abandoned)
    and forget it. Nothing is saved or deleted."""
    try:
        _safe_label(identity_label)
    except ValueError as e:
        return {"error": str(e)}
    key = (_slug(slug), identity_label)
    live = _live_captures.get(key)
    if live is None or live is _PENDING:
        return {"error": f"no open capture window for {identity_label!r}"}
    _live_captures.pop(key, None)
    await _close_live(live)
    _log_call("browser-mcp", ["close_capture", identity_label], returncode=None,
              duration_ms=0.0, block=None)
    return _safe_summary(identity_label, status="closed", window_open=False)
