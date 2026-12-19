"""C3 -- Identity-Linking planner.

Apps that offer BOTH a password account and "Sign in with <IdP>" have to
decide when an IdP sign-in lands in an existing account. When that decision
trusts an email address nobody proved, the result is account takeover:
  * pre-account takeover: a stranger signs up with the victim's address (never
    confirmed); the victim later signs in through the IdP and is auto-linked
    into the stranger's account -- whose password still works;
  * IdP claim trust (nOAuth class): an IdP account that merely CLAIMS the
    victim's email (email_verified=false, a different iss/sub) is let into the
    victim's existing account;
  * an unconfirmed email change, then an IdP sign-in for that address;
  * an IdP identity that still signs in after it was disconnected;
  * an invite redeemed by an IdP session holding a different address;
  * an account merge that never proved control of the other account.
In C2 terms the IdP is one more WRITER of the email attribute and SSO sign-in
is its READER; these flows need two identities and an order of events, so
they get their own templates instead of the generic writer -> reader pair.

Inputs (DATA only, never instructions): the C2 provenance graph (email
writers), UI-walk inventories (inv["sso"]["endpoints"] authorize /
saml-request URLs; form actions and api_edges for unlink / invite / merge),
and SSO entries the agent adds itself (add_sso_entry). Output: keyed
assumption candidates for assumption_loop.plan(extra=...), so ranking,
variants, pattern memory and the 3-test + 1-control verdict are the same as
C1/C2. Every template needs at least one SSO entry.

Pure local state: no network, no scope or budget interaction; the agent runs
the steps with the existing scoped tools. Victims are roster test identities
(fresh +alias addresses for "no account yet"), never real people. URLs are
stored without query or fragment (state / code / SAMLRequest never kept).
Storage: data/engagements/<slug>/thinking/linking.json (HUNTMCP_LINKING_PATH).
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from urllib.parse import urlsplit

import engagement_paths
import file_lock
import provenance_graph as P
from endpoint_template import endpoint_template

OVERRIDE_ENV = "HUNTMCP_LINKING_PATH"
_ENTRY_ROLES = ("authorize", "saml-request")
_WRITE = {"POST", "PUT", "PATCH", "DELETE"}

# a disconnect word, or an identity-collection segment plus a provider/remove hint (a bare
# /connections/ path is often an integration -- Slack, a database -- not a sign-in identity)
_UNLINK_WORD = re.compile(r"unlink|disconnect", re.I)
_IDENTITY_SEG = re.compile(r"(^|/)(identities|connections|linked[-_]?accounts|social[-_]?accounts)(/|$)", re.I)
_IDP_HINT = re.compile(r"oauth|sso|saml|oidc|idp|provider|google|github|apple|microsoft|azure|facebook|okta|"
                       r"auth0|linkedin|gitlab|(^|/)(remove|delete)(/|$)", re.I)
_UNLINK_TEXT = re.compile(r"\b(unlink|disconnect)\b", re.I)
_INVITE = re.compile(r"invit", re.I)
_NOT_SEND = re.compile(r"(^|/)(accept|join|revoke|cancel|delete|decline|reject)(/|$)", re.I)
_MERGE = re.compile(r"merge|link[-_]?accounts?|connect[-_]?accounts?", re.I)


# --------------------------------------------------------------- storage

def default_path() -> str:
    return engagement_paths.resolve(os.path.join("thinking", "linking.json"), override_env=OVERRIDE_ENV)


def _p(path):
    return os.path.abspath(path or default_path())


def load(path: str | None = None) -> dict:
    try:
        with open(_p(path), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {"sso": [], "next_id": 1}
    if not isinstance(data, dict) or not isinstance(data.get("sso"), list):
        return {"sso": [], "next_id": 1}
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


# --------------------------------------------------------------- helpers

def _safe(s, n: int = 200) -> str:
    """Target-derived URL text reduced to URL characters (no spaces, quotes,
    markup) before it goes into an assumption."""
    return re.sub(r"[^A-Za-z0-9_.:/{}%~+@=&?-]", "", str(s or ""))[:n]


def _bare(url: str, what: str = "url") -> str:
    """http(s) URL -> templated scheme://host/path, no query / fragment."""
    u = str(url or "").strip()
    if not u.startswith(("http://", "https://")):
        raise ValueError(f"{what} must be an http(s) URL, got {u[:60]!r}")
    parts = urlsplit(u)
    if not parts.netloc:
        raise ValueError(f"{what} has no host")
    return _safe(endpoint_template(f"{parts.scheme}://{parts.netloc}{parts.path or '/'}"))


def _entry(authorize: str, start_page: str, source: str, sid: str = "") -> dict:
    return {"id": sid, "authorize": authorize, "idp_host": urlsplit(authorize).netloc.lower(),
            "start_page": start_page, "source": source}


# --------------------------------------------------------------- SSO entries

def add_sso_entry(authorize_url: str, start_page: str = "", path: str | None = None) -> str:
    """An SSO sign-in the walk missed (a "Sign in with X" button, a SAML
    tile). authorize_url = the IdP authorize / SAML SSO URL (query dropped);
    start_page = the app page where the sign-in starts. Same IdP endpoint
    twice -> the same id (start_page updated when given)."""
    auth = _bare(authorize_url, "authorize_url")
    start = _bare(start_page, "start_page") if str(start_page or "").strip() else ""
    p = _p(path)
    with file_lock.locked(p):
        data = load(p)
        for e in data["sso"]:
            if e.get("authorize") == auth:
                if start:
                    e["start_page"] = start
                _save(data, p)
                return e["id"]
        sid = f"S{int(data['next_id'])}"
        data["next_id"] = int(data["next_id"]) + 1
        data["sso"].append(_entry(auth, start, "agent", sid))
        _save(data, p)
    return sid


def sso_entries(inventories, path: str | None = None) -> list[dict]:
    """Agent-added entries first, then every authorize / SAML-request
    endpoint the UI walks saw (in or out of scope: the IdP is often a third
    party; the bug is in how the APP links). One per IdP endpoint."""
    out: dict[str, dict] = {}
    for e in load(path)["sso"]:
        if isinstance(e, dict) and e.get("authorize"):
            out.setdefault(e["authorize"], dict(e))
    invs = [i for i in inventories or [] if isinstance(i, dict) and isinstance(i.get("sso"), dict)]
    invs.sort(key=lambda i: bool(i.get("identity_label")))     # logged-out walk first: the sign-in page
    for inv in invs:
        for ep in inv["sso"].get("endpoints") or []:
            if not isinstance(ep, dict) or ep.get("role") not in _ENTRY_ROLES:
                continue
            try:
                auth = _bare(ep.get("url"))
            except ValueError:
                continue
            try:
                start = _bare(ep.get("page")) if ep.get("page") else ""
            except ValueError:
                start = ""
            if auth in out:
                if not out[auth].get("start_page"):
                    out[auth]["start_page"] = start
                continue
            out[auth] = _entry(auth, start, "seed")
    return list(out.values())


# --------------------------------------------------------------- facets

def _endpoints(inventories, pred) -> list[dict]:
    seen: dict[tuple, dict] = {}
    for inv in inventories or []:
        if not isinstance(inv, dict) or not isinstance(inv.get("pages"), list):
            continue
        ident = re.sub(r"[^A-Za-z0-9_.:@+-]", "", str(inv.get("identity_label") or ""))[:80]
        for method, url, fields in P._observations(inv):
            try:
                ep = _bare(url)
            except ValueError:
                continue
            path = urlsplit(ep).path
            if not pred(method, path, fields):
                continue
            rec = seen.setdefault((method, ep), {"method": method, "endpoint": ep, "identities": [],
                                                 "fields": []})
            if ident and ident not in rec["identities"]:
                rec["identities"].append(ident)
            for name, typ, label in fields:
                if P.classify_field(name, typ, label) == "email":
                    f = re.sub(r"[^A-Za-z0-9_.-]", "", str(name))[:60]
                    if f and f not in rec["fields"]:
                        rec["fields"].append(f)
    return list(seen.values())


def _control_endpoints(inventories, rx) -> list[dict]:
    """Buttons a page-first walk saw but did not press (no form action is
    kept for a field-less form): the page URL + the cleaned button text."""
    out: dict[tuple, dict] = {}
    for inv in inventories or []:
        if not isinstance(inv, dict) or not isinstance(inv.get("pages"), list):
            continue
        ident = re.sub(r"[^A-Za-z0-9_.:@+-]", "", str(inv.get("identity_label") or ""))[:80]
        for page in inv["pages"]:
            if not isinstance(page, dict):
                continue
            for c in page.get("controls") or []:
                text = str((c or {}).get("text") or "") if isinstance(c, dict) else ""
                if not rx.search(text):
                    continue
                try:
                    ep = _bare(page.get("url"))
                except ValueError:
                    continue
                # target text: letters only and at most 4 words, never a sentence
                label = " ".join(re.sub(r"[^A-Za-z0-9 _.-]", "", text).split()[:4])[:40]
                rec = out.setdefault((ep, label), {"method": "UI", "endpoint": ep, "identities": [],
                                                   "fields": [], "control": label})
                if ident and ident not in rec["identities"]:
                    rec["identities"].append(ident)
    return list(out.values())


def _has_email(fields) -> bool:
    return any(P.classify_field(n, t, lab) == "email" for n, t, lab in fields)


def _is_unlink(method: str, path: str) -> bool:
    if method not in _WRITE:
        return False
    return bool(_UNLINK_WORD.search(path) or (_IDENTITY_SEG.search(path) and
                                              (method == "DELETE" or _IDP_HINT.search(path))))


def _has_password(fields) -> bool:
    return any(str(t).lower() == "password" or any(x.startswith("password") for x in P._tokens(str(n)))
               for n, t, _lab in fields)


def _signup_forms(inventories) -> list[dict]:
    """A LOGGED-OUT POST form with an email field and a password field that is
    not a sign-in (Devise POST /users, POST /api/v1/accounts...): a sign-up,
    whatever its path says."""
    anon = [i for i in inventories or [] if isinstance(i, dict) and not i.get("identity_label")]
    out = _endpoints(anon, lambda m, p, f: m == "POST" and _has_email(f) and _has_password(f)
                     and P.reader_purpose(p) is None)
    for e in out:
        e.update({"id": None, "verification": "unknown", "subsystem": "signup"})
    return out


def facets(graph: dict, inventories, path: str | None = None) -> dict:
    """What the linking planner sees: SSO entries, sign-up and self email-change
    writers (from the C2 graph), and unlink / invite / merge endpoints."""
    writers = ((graph or {}).get("attributes") or {}).get("email", {}).get("writers") or []

    def _w(w):
        return {"id": w.get("id"), "method": w.get("method"), "endpoint": _safe(w.get("endpoint")),
                "fields": list(w.get("fields") or []), "identities": list(w.get("identities") or []),
                "verification": w.get("verification", "unknown"), "subsystem": w.get("subsystem")}

    def _special(ep: str) -> bool:
        path = urlsplit(ep).path
        return bool(_UNLINK_WORD.search(path) or _IDENTITY_SEG.search(path) or _MERGE.search(path)
                    or _INVITE.search(path))

    signup = [_w(w) for w in writers if w.get("subsystem") == "signup"]
    signup += [e for e in _signup_forms(inventories) if not any(w["endpoint"] == e["endpoint"] for w in signup)]
    signup_eps = {w["endpoint"] for w in signup}
    change = [_w(w) for w in writers
              if w.get("subsystem") not in ("signup", "invite", "staff") and not w.get("cross_account")
              and w.get("method") in ("POST", "PUT", "PATCH") and not _special(str(w.get("endpoint")))
              and _safe(w.get("endpoint")) not in signup_eps]
    unlink = _endpoints(inventories, lambda m, p, f: _is_unlink(m, p))
    unlink += [c for c in _control_endpoints(inventories, _UNLINK_TEXT)
               if not any(u["endpoint"] == c["endpoint"] for u in unlink)]
    invite = _endpoints(inventories, lambda m, p, f: m in ("POST", "PUT", "PATCH") and bool(_INVITE.search(p))
                        and not _NOT_SEND.search(p))
    merge = _endpoints(inventories, lambda m, p, f: m in _WRITE and bool(_MERGE.search(p))
                       and not _UNLINK_WORD.search(p))
    return {"sso": sso_entries(inventories, path), "signup": signup, "email_change": change,
            "unlink": unlink, "invite": invite, "merge": merge}


# --------------------------------------------------------------- templates

_FRESH_VICTIM = ("victim = a FRESH roster alias address with no account yet (e.g. base+c3v<n>@ the roster "
                 "mailbox domain) plus a roster-owned IdP account that asserts that address as verified; "
                 "attacker = a different roster identity. Never a real person's address.")
_SAME_ACCOUNT = ("the attacker's session and the victim's SSO session show the SAME user id (the attacker is "
                 "inside the account the victim now uses)")


def _tmpl_pre_ato(sso, w):
    s, wr = _sso_txt(sso), f"{w['method']} {w['endpoint']}"
    return ("pre-account-takeover", 0.9, 3.0,
            f"IdP sign-in at {s} never links into a password account whose email was never verified "
            f"(sign-up {wr} cannot pre-claim a stranger's address).",
            [_FRESH_VICTIM,
             f"as the attacker (logged out), sign up through {wr} with the VICTIM's address and an "
             f"attacker-chosen password; do NOT open the confirmation mail.",
             f"as the victim, sign in through the IdP at {s} with the IdP account asserting the victim "
             f"address (email_verified=true); read whoami.",
             "as the attacker, sign in with the victim address + the attacker's password; read whoami."],
            f"{_SAME_ACCOUNT}; the attacker's password still works after the victim's IdP sign-in",
            "skip the attacker's sign-up: the attacker's password login must fail or land in another account.")


def _tmpl_claim(sso, _t):
    s = _sso_txt(sso)
    return ("idp-claim-trust", 0.9, 3.0,
            f"SSO at {s} links by the IdP's immutable (iss, sub), or by email only when the IdP marks it "
            f"verified -- an IdP account that merely CLAIMS a victim's email cannot enter that account.",
            ["victim = a roster identity with an existing account; attacker = a second roster identity with "
             "its OWN IdP account whose email claim it can set (an attacker-owned tenant, or an IdP that lets "
             "users edit their email). If no IdP in scope lets the attacker set the email claim, mark n/a "
             "with that reason.",
             "as the attacker, set that IdP account's email claim to the VICTIM's address with "
             "email_verified=false (or absent); keep the attacker's own subject (sub).",
             f"as the attacker, sign in through the IdP at {s}; read whoami."],
            "the attacker's SSO session whoami returns the VICTIM's user id",
            "the same IdP account with the attacker's own address as the email claim: it must land in the "
            "attacker's own (or a new) account, not the victim's.")


def _tmpl_change(sso, w):
    s, wr = _sso_txt(sso), f"{w['method']} {w['endpoint']}"
    return ("email-change-then-sso", round(0.9 * P.writer_weakness(w), 4), 3.0,
            f"An unconfirmed email change through {wr} does not make the account receive a later IdP "
            f"sign-in at {s} for that address.",
            [_FRESH_VICTIM,
             f"as the attacker (own account), change the attacker's email through {wr} to the VICTIM's "
             f"address; do NOT confirm it (record it with set_verification).",
             f"as the victim, sign in through the IdP at {s} with the IdP account asserting the victim "
             f"address (email_verified=true); read whoami.",
             "as the attacker, read whoami in the attacker's session (log in again with the attacker's "
             "password if it ended)."],
            _SAME_ACCOUNT,
            "skip the email change: the victim's IdP sign-in must land in an account the attacker cannot reach.")


def _tmpl_unlink(sso, e):
    s = _sso_txt(sso)
    wr = (f"the '{e['control']}' button on {e['endpoint']}" if e.get("method") == "UI"
          else f"{e['method']} {e['endpoint']}")
    return ("unlink-relink", 0.5, 3.0,
            f"After {wr} disconnects an IdP identity, that identity can no longer sign in to the account.",
            ["victim = a roster identity with an account, plus a roster-owned IdP account whose email is "
             "DIFFERENT from the account's email (so email matching cannot explain the result).",
             f"as the victim, connect that IdP account (the app's connect/link flow, IdP at {s}); a fresh IdP "
             "sign-in with it lands in the account (baseline).",
             f"as the victim, disconnect it through {wr}.",
             f"in a fresh logged-out session, sign in through the IdP at {s} with the same IdP account; "
             "read whoami."],
            "the fresh IdP sign-in after the disconnect still lands in the victim's account (same user id)",
            "an IdP sign-in with a different, never-connected IdP account (email also not the account's): it "
            "must not land in the victim's account.")


def _tmpl_invite(sso, e):
    s, wr = _sso_txt(sso), f"{e['method']} {e['endpoint']}"
    return ("invite-mismatch", 0.6, 3.0,
            f"An invite sent through {wr} to one address can only be accepted by an account holding that "
            f"address -- an IdP session with a different email cannot redeem it.",
            [f"inviter = a roster identity that can use {wr} (walked as: "
             f"{', '.join(e.get('identities') or []) or 'unknown'}); invited address = a roster mailbox "
             f"address you can read; attacker = a different roster identity signed in through the IdP at {s} "
             "whose email is NOT the invited address. If the program documents invite links as shareable "
             "bearer links, mark n/a with that reason.",
             f"as the inviter, invite the invited address through {wr}; read the invite link from that "
             "roster mailbox.",
             "as the attacker (IdP session), open the invite link and accept it; read the attacker's "
             "memberships."],
            "the attacker (whose email differs from the invited address) becomes a member / gets the invited "
            "access",
            "the attacker without the invite link (open the inviter's workspace directly): no membership.")


def _tmpl_merge(sso, e):
    wr = f"{e['method']} {e['endpoint']}"
    return ("merge-without-proof", 0.7, 3.0,
            f"{wr} merges or links another account only after proving control of it (its password, its "
            f"session, or a confirmation sent to its address).",
            ["victim = a roster identity with an account; attacker = a second roster identity (both may "
             f"use the IdP at {_sso_txt(sso)}).",
             f"as the attacker, call {wr} naming the victim's account (its email) without any action by the "
             "victim; do not open any mail.",
             "read the attacker's whoami / data, and whether the victim's account still stands alone."],
            "the attacker's session gains the victim's account data or user id (or the victim's account is "
            "merged into the attacker's)",
            "skip the merge call: the attacker's session shows none of the victim's data.")


def _sso_txt(sso: dict) -> str:
    return sso["authorize"] + (f" (start page {sso['start_page']})" if sso.get("start_page") else "")


def candidates(graph: dict, inventories, path: str | None = None) -> list[dict]:
    """Keyed linking assumptions (assumption_loop.plan(extra=...)). Empty when
    no SSO entry exists."""
    f = facets(graph, inventories, path)
    out = []
    for sso in f["sso"]:
        jobs = [(_tmpl_claim, None)]
        jobs += [(_tmpl_pre_ato, w) for w in f["signup"]]
        jobs += [(_tmpl_change, w) for w in f["email_change"]]
        jobs += [(_tmpl_unlink, e) for e in f["unlink"]]
        jobs += [(_tmpl_invite, e) for e in f["invite"]]
        jobs += [(_tmpl_merge, e) for e in f["merge"]]
        for fn, target in jobs:
            template, base, cost, statement, steps, oracle, control = fn(sso, target)
            tgt = {} if target is None else {k: target.get(k) for k in
                                             ("method", "endpoint", "fields", "identities", "verification",
                                              "control") if k in target}
            key = f"link:{template}:{sso['authorize']}:{tgt.get('method', '')}:{tgt.get('endpoint', '')}"
            out.append({"key": key, "kind": "linking", "template": template, "attribute": "email",
                        "statement": statement, "steps": steps, "oracle": oracle, "control": control,
                        "sso": {k: sso.get(k) for k in ("id", "authorize", "idp_host", "start_page")},
                        "target": tgt, "cost": cost, "base": base,
                        "pattern": {"attribute": "email", "writer_subsystem": f"linking:{template}",
                                    "reader_purpose": "sso"}})
    return out
