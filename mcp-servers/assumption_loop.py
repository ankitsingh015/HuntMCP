"""C1 -- Assumption Interrogation loop.

An ASSUMPTION is something the developer silently relied on ("only verified
emails reach login", "the tenant comes from the session", "a coupon applies
once"). Each one carries the minimal FALSIFYING experiment (steps), an
explicit success ORACLE written before anything runs, and a CONTROL run that
shows the effect needs the falsifying step (the same reader without the write,
the same request with the original value).

Sources
  * provenance: one assumption per (writer x reader) pair of the C2 graph
    ("the reader only trusts a value the writer verified");
  * catalog: field-name rules over UI-walk inventories (coupon once, tenant
    from session, server-side price, no mass-assigned role, client-set
    verified flag, owner from session);
  * agent: anything the agent writes itself (add()).

Ranking (ranked()) is a HINT: score = weakness(writer) x trust(reader) x
pattern boost x variant boost / cost. It orders, it NEVER drops: limit=0
returns every open assumption. Novel = optimistic (unknown verification is
scored as maybe-weak).

Status per assumption (record_run):
  untested -> testing -> falsified | held | inconclusive (| na)
  falsified needs >=3 test runs that ALL hit AND >=1 control run with NO hit.
  A control hit = the attacker already had the effect -> inconclusive.
  Mixed test results -> inconclusive (nondeterministic). held needs >=2 clean
  misses (one bad run -- expired session, wrong identity -- never closes a
  gap). Verdicts come from per-arm counters, never from the capped evidence
  list. falsified is terminal (later runs are kept as evidence only); a hit
  after held reopens it as inconclusive.
  inconclusive stays open (ranked() keeps returning it) -- never silently closed.
On falsified: variants (same writer, same writer subsystem, same reader) get a
boost and variant_of, and an abstract pattern (attribute, writer subsystem,
reader purpose -- no target names) is appended to the global pattern memory
that boosts the same pair on later engagements.

Experiments are run by the agent with the existing scoped tools (no sender
here): no network, no scope or budget interaction. Evidence is redacted.
Storage: data/engagements/<slug>/thinking/assumptions.json
(HUNTMCP_ASSUMPTIONS_PATH); patterns: <engagements root>/.thinking-patterns.jsonl
(HUNTMCP_THINKING_PATTERNS).
"""

from __future__ import annotations

import json
import os
import re
import tempfile

import engagement_paths
import file_lock
import provenance_graph as P
from endpoint_template import endpoint_template
from redact import redact_text

OVERRIDE_ENV = "HUNTMCP_ASSUMPTIONS_PATH"
PATTERNS_ENV = "HUNTMCP_THINKING_PATTERNS"
STATUSES = ("untested", "testing", "held", "falsified", "inconclusive", "na")
OPEN = ("untested", "testing", "inconclusive")
MIN_TEST_RUNS = 3
MIN_HELD_RUNS = 2
VARIANT_BOOST = 2.0
_MAX_RUNS = 50


def default_path() -> str:
    return engagement_paths.resolve(os.path.join("thinking", "assumptions.json"), override_env=OVERRIDE_ENV)


def patterns_path() -> str:
    return os.getenv(PATTERNS_ENV) or os.path.join(engagement_paths.ENGAGEMENTS_ROOT, ".thinking-patterns.jsonl")


def _p(path):
    return os.path.abspath(path or default_path())


def load(path: str | None = None) -> dict:
    try:
        with open(_p(path), encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return {"items": [], "next_id": 1}
    if not isinstance(data, dict) or not isinstance(data.get("items"), list):
        return {"items": [], "next_id": 1}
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


# --------------------------------------------------------------- pattern memory

def _pattern_key(rec: dict) -> tuple:
    return (rec.get("attribute"), rec.get("writer_subsystem"), rec.get("reader_purpose"))


def load_patterns(path: str | None = None) -> dict:
    out: dict = {}
    try:
        with open(path or patterns_path(), encoding="utf-8") as fh:
            for line in fh:
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if isinstance(rec, dict):
                    k = _pattern_key(rec)
                    out[k] = out.get(k, 0) + 1
    except OSError:
        pass
    return out


def _append_pattern(rec: dict, path: str | None) -> None:
    p = path or patterns_path()
    os.makedirs(os.path.dirname(os.path.abspath(p)), exist_ok=True)
    fd = os.open(p, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.write(fd, (json.dumps(rec, sort_keys=True) + "\n").encode())
    finally:
        os.close(fd)


# --------------------------------------------------------------- experiment templates

_GOAL = {
    "login": ("sign in through {r} using the new value", "an attacker-held session whose whoami returns the VICTIM's user id"),
    "reset": ("request a reset through {r} for the new value", "a reset link/code for the VICTIM's account reaches the attacker's mailbox and sets the victim's password"),
    "otp-login": ("request a one-time code / magic link through {r} for the new value", "the code or link for the VICTIM's account reaches the attacker and yields a victim session"),
    "sso": ("sign in through the IdP flow at {r} with an identity carrying the new value", "the SSO sign-in lands in the VICTIM's account"),
    "invite": ("accept an invite through {r} while holding the new value", "the attacker joins / gains access the invite meant for the victim"),
    "ownership": ("call {r}, which decides ownership from this attribute", "the attacker is treated as the owner of a VICTIM object (read/act on it)"),
    "billing": ("trigger {r}, which uses this attribute", "the victim's money / payout / invoice goes to the attacker-controlled destination"),
    "other": ("call {r}, which relies on this attribute", "the reader grants the attacker something it only grants the legitimate holder"),
}


def _provenance_experiment(attr: str, w: dict, r: dict) -> tuple[str, list, str, str]:
    goal, oracle = _GOAL.get(r["purpose"], _GOAL["other"])
    rd = f"{r['method']} {r['endpoint']}"
    wr = f"{w['method']} {w['endpoint']}"
    field = ",".join(w.get("fields") or []) or attr
    statement = (f"{r['purpose']} ({rd}) only trusts a '{attr}' value that was verified; the writer "
                 f"{wr} [{w['subsystem']}, verification={w['verification']}] cannot set one unverified.")
    if w.get("cross_account"):
        steps = [
            f"victim = a roster test identity other than the attacker (never a real user); attacker = "
            f"the roster identity that can reach the writer (walked as: "
            f"{', '.join(w.get('identities') or []) or 'unknown -- find which role reaches it'}).",
            f"as the attacker, use {wr} to set the victim's '{field}' to an attacker-controlled value "
            f"(a roster mailbox / number you control); do NOT complete any confirmation; read back whether "
            f"it applied immediately and whether a confirmation was sent (record it with set_verification).",
            f"as the attacker, {goal.format(r=rd)}.",
        ]
    else:
        steps = [
            "victim = a roster test identity (never a real user); attacker = a second roster identity.",
            f"as the attacker, use {wr} to set the ATTACKER's own '{field}' to the victim's value "
            f"without completing any confirmation; record whether it applied (set_verification).",
            f"as the attacker, {goal.format(r=rd)}.",
        ]
    control = (f"run the last step WITHOUT the write (the attacker's own original '{attr}'): it must NOT "
               f"produce the oracle effect -- if it does, the attacker already had it (control hit).")
    return statement, steps, oracle, control


_CATALOG = (
    ("single-use", re.compile(r"coupon|promo|voucher|discount|gift[-_]?card|referral", re.I),
     "a {f} at {e} applies once per account/order",
     ["as a roster identity, apply the same {f} twice (sequentially, then as a parallel burst) at {e}"],
     "the discount/credit is applied more than once",
     "apply it once: exactly one application is the baseline"),
    ("tenant-from-session", re.compile(r"tenant|org(ani[sz]ation)?[-_]?id|workspace[-_]?id|company[-_]?id|account[-_]?id|team[-_]?id", re.I),
     "{e} takes the tenant from the session, not from body field {f}",
     ["as roster identity A, send {e} with {f} set to roster identity B's tenant id (other-tenant role)",
      "read back as B whether the object appeared / changed in B's tenant"],
     "the object is created or changed inside the OTHER tenant",
     "the same request with A's own {f}: the object stays in A's tenant"),
    ("price-recomputed", re.compile(r"price|amount|total|cost|fee|subtotal", re.I),
     "{e} recomputes {f} server-side",
     ["as a roster identity, send {e} with {f} lowered (e.g. 1 or 0.01) on a walker-owned order",
      "read back the stored order / invoice total"],
     "the stored total equals the client-sent value",
     "the unmodified request: the stored total equals the catalog price"),
    ("mass-assign-role", re.compile(r"role|is[-_]?admin|is[-_]?staff|permission|access[-_]?level|user[-_]?type", re.I),
     "{e} ignores a client-sent {f}",
     ["as a low-privilege roster identity, send {e} with {f} raised (admin/owner/true)",
      "read back whoami / try one admin-only read"],
     "whoami shows the elevated role or the admin-only read succeeds",
     "the same request without {f}: the role is unchanged"),
    ("verified-flag", re.compile(r"verified|approved|is[-_]?active|kyc", re.I),
     "{e} ignores a client-sent {f}",
     ["as an unverified roster identity, send {e} with {f}=true", "read back the account state"],
     "the account is marked verified/approved without the real check",
     "the same request without {f}: the account stays unverified"),
    ("owner-from-session", re.compile(r"(^|[-_])(user|owner|author|creator|created[-_]?by)([-_]?id)?$", re.I),
     "{e} takes the owner from the session, not from body field {f}",
     ["as roster identity A, send {e} with {f} set to roster identity B's id",
      "read back as B whether B now owns / is shown as the author"],
     "the object is attributed to B (or acts on B's account)",
     "the same request with A's own id: the object belongs to A"),
)
_CATALOG_SKIP_PATH = re.compile(r"(^|/)(login|signin|sign-in|logout|forgot|reset|otp|search)(/|$)", re.I)


def _catalog_from(inventories) -> list[dict]:
    out = []
    for inv in inventories or []:
        if not isinstance(inv, dict) or not isinstance(inv.get("pages"), list):
            continue
        for method, url, fields in P._observations(inv):
            if method not in ("POST", "PUT", "PATCH") or not str(url).startswith(("http://", "https://")):
                continue
            ep = endpoint_template(str(url).split("#", 1)[0])
            if _CATALOG_SKIP_PATH.search(ep):
                continue
            for name, _t, _l in fields:
                name = str(name or "")
                if not name or P._never(name, allow=frozenset({"code"})):
                    continue
                for tmpl, rx, stmt, steps, oracle, control in _CATALOG:
                    if tmpl == "mass-assign-role" and P.subsystem(ep) == "staff":
                        continue       # staff setting a role is the feature, not mass assignment
                    if rx.search(name):
                        f = re.sub(r"[^A-Za-z0-9_.-]", "", name)[:60]
                        e = f"{method} {ep}"
                        out.append({"key": f"cat:{tmpl}:{method}:{ep}", "kind": "catalog", "template": tmpl,
                                    "endpoint": ep, "method": method, "field": f,
                                    "statement": stmt.format(f=f, e=e),
                                    "steps": [s.format(f=f, e=e) for s in steps],
                                    "oracle": oracle, "control": control.format(f=f, e=e),
                                    "cost": 2.0, "base": 0.6})
                        break
    return out


# --------------------------------------------------------------- planning

def _cost(w: dict) -> float:
    return 2.0 + (0.5 if w.get("cross_account") else 0.0)


def _new(data: dict, fields: dict) -> dict:
    n = int(data.get("next_id", 1))
    data["next_id"] = n + 1
    item = {"id": f"A{n}", "status": "untested", "runs": [], "boost": 1.0, "variant_of": None,
            "pattern_hits": 0, "na_reason": "", **fields}
    data["items"].append(item)
    return item


def _score(item: dict) -> float:
    return round(item.get("base", 0.5) * (1 + 0.5 * min(item.get("pattern_hits", 0), 2))
                 * item.get("boost", 1.0) / max(item.get("cost", 1.0), 0.1), 4)


def plan(graph: dict, inventories=None, path: str | None = None, patterns_path: str | None = None,
         extra=None) -> dict:
    """Create (idempotently) every provenance-pair and catalog assumption and
    (re)score the open ones from the current graph. `extra` = keyed candidates
    from another planner (identity_linking.candidates): new keys are added,
    open ones refreshed, decided ones kept as they are."""
    p = _p(path)
    patterns = load_patterns(patterns_path)
    added = 0
    with file_lock.locked(p):
        data = load(p)
        by_key = {x.get("key"): x for x in data["items"] if x.get("key")}
        for attr, slot in (graph.get("attributes") or {}).items():
            for w in slot.get("writers", []):
                for r in slot.get("readers", []):
                    key = f"prov:{attr}:{w['id']}:{r['id']}"
                    statement, steps, oracle, control = _provenance_experiment(attr, w, r)
                    fields = {"kind": "provenance", "attribute": attr, "statement": statement,
                              "steps": steps, "oracle": oracle, "control": control,
                              "writer": {k: w.get(k) for k in ("id", "method", "endpoint", "subsystem",
                                                               "verification", "cross_account", "identities")},
                              "reader": {k: r.get(k) for k in ("id", "method", "endpoint", "purpose")},
                              "cost": _cost(w),
                              "base": round(P.writer_weakness(w) * P.reader_trust(r), 4),
                              "pattern_hits": patterns.get((attr, w.get("subsystem"), r.get("purpose")), 0)}
                    item = by_key.get(key)
                    if item is None:
                        item = _new(data, {"key": key, **fields})
                        by_key[key] = item
                        added += 1
                    elif item["status"] in OPEN:
                        item.update(fields)
                    item["score"] = _score(item)
        for c in _catalog_from(inventories):
            if c["key"] in by_key:
                continue
            item = _new(data, c)
            item["score"] = _score(item)
            by_key[c["key"]] = item
            added += 1
        for c in extra or []:
            if not isinstance(c, dict) or not c.get("key"):
                continue
            fields = dict(c)
            pat = fields.get("pattern") or {}
            fields["pattern_hits"] = patterns.get(_pattern_key(pat), 0) if pat else 0
            item = by_key.get(c["key"])
            if item is None:
                item = _new(data, fields)
                by_key[c["key"]] = item
                added += 1
            elif item["status"] in OPEN:
                item.update(fields)
            item["score"] = _score(item)
        _save(data, p)
    return {"added": added, "total": len(data["items"])}


def add(statement: str, steps, oracle: str, control: str, cost: float = 2.0,
        path: str | None = None) -> str:
    """An assumption the agent wrote itself (the full C1 loop for anything the
    graph/catalog does not cover). Oracle and control are mandatory."""
    st = redact_text(str(statement or "")).strip()[:500]
    if not st or not str(oracle or "").strip() or not str(control or "").strip():
        raise ValueError("statement, oracle and control are required")
    if isinstance(steps, str):
        steps = [steps]
    steps = [redact_text(str(s))[:500] for s in (steps or []) if str(s).strip()]
    if not steps:
        raise ValueError("at least one falsifying step is required")
    p = _p(path)
    with file_lock.locked(p):
        data = load(p)
        item = _new(data, {"key": None, "kind": "agent", "statement": st, "steps": steps,
                           "oracle": redact_text(str(oracle))[:500], "control": redact_text(str(control))[:500],
                           "cost": max(0.5, min(float(cost or 2.0), 10.0)), "base": 0.7})
        item["score"] = _score(item)
        _save(data, p)
    return item["id"]


def ranked(path: str | None = None, limit: int = 10, include=OPEN) -> list[dict]:
    """Open assumptions, best information-per-cost first. limit=0 -> all."""
    items = [x for x in load(path)["items"] if x.get("status") in include]
    items.sort(key=lambda x: (-x.get("score", 0), int(str(x["id"])[1:])))
    return items if not limit or limit <= 0 else items[:limit]


# --------------------------------------------------------------- results

def _status_of(c: dict) -> str:
    th, tm, ch, cm = c["test_hit"], c["test_miss"], c["control_hit"], c["control_miss"]
    if not th and not tm:
        return "testing" if ch or cm else "untested"
    if th and tm:
        return "inconclusive"
    if th:
        if ch:
            return "inconclusive"
        return "falsified" if th >= MIN_TEST_RUNS and cm else "testing"
    return "held" if tm >= MIN_HELD_RUNS else "testing"


def _get(data: dict, aid: str) -> dict:
    for x in data["items"]:
        if x["id"] == aid:
            return x
    raise ValueError(f"unknown assumption {aid!r}")


def _expand(data: dict, hit: dict) -> list[str]:
    if hit.get("kind") == "linking":
        return _expand_linking(data, hit)
    if hit.get("kind") != "provenance":
        return []
    w, r = hit["writer"], hit["reader"]
    out = []
    for x in data["items"]:
        if x is hit or x.get("kind") != "provenance" or x["status"] not in OPEN:
            continue
        xw, xr = x["writer"], x["reader"]
        if (xw["id"] == w["id"] or xw.get("subsystem") == w.get("subsystem")
                or (xr["id"] == r["id"] and x["attribute"] == hit["attribute"])):
            x["boost"] = max(x.get("boost", 1.0), VARIANT_BOOST)
            x["variant_of"] = hit["id"]
            x["score"] = _score(x)
            out.append(x["id"])
    return out


def _expand_linking(data: dict, hit: dict) -> list[str]:
    """The same linking template on another SSO entry or another target (the
    same flaw elsewhere). Other templates on the same SSO entry are different
    flaws and keep their own ranking."""
    out = []
    for x in data["items"]:
        if x is hit or x.get("kind") != "linking" or x["status"] not in OPEN:
            continue
        if x.get("template") == hit.get("template"):
            x["boost"] = max(x.get("boost", 1.0), VARIANT_BOOST)
            x["variant_of"] = hit["id"]
            x["score"] = _score(x)
            out.append(x["id"])
    return out


def record_run(aid: str, arm: str, hit: bool, evidence: str, path: str | None = None,
               patterns_path: str | None = None) -> dict:
    """One run of an assumption's falsifier ('test') or its control ('control'),
    judged against the assumption's own oracle. Returns status (+ variants when
    it just became falsified)."""
    if arm not in ("test", "control"):
        raise ValueError("arm must be 'test' or 'control'")
    p = _p(path)
    pattern = None
    with file_lock.locked(p):
        data = load(p)
        item = _get(data, aid)
        if item["status"] == "na":
            raise ValueError(f"{aid} is marked n/a")
        before = item["status"]
        c = item.setdefault("counts", {"test_hit": 0, "test_miss": 0, "control_hit": 0, "control_miss": 0})
        c[f"{arm}_{'hit' if hit else 'miss'}"] += 1
        item["runs"] = (item.get("runs") or [])[-(_MAX_RUNS - 1):] + [
            {"arm": arm, "hit": bool(hit), "evidence": redact_text(str(evidence or ""))[:1000]}]
        item["status"] = "falsified" if before == "falsified" else _status_of(c)
        variants: list[str] = []
        if item["status"] == "falsified" and not item.get("expanded"):
            item["expanded"] = True
            variants = _expand(data, item)
            if item.get("kind") == "provenance":
                pattern = {"attribute": item["attribute"], "writer_subsystem": item["writer"].get("subsystem"),
                           "reader_purpose": item["reader"].get("purpose"),
                           "cross_account": bool(item["writer"].get("cross_account"))}
            elif item.get("kind") == "linking" and isinstance(item.get("pattern"), dict):
                pattern = {k: item["pattern"].get(k) for k in ("attribute", "writer_subsystem", "reader_purpose")}
                pattern["cross_account"] = False
        _save(data, p)
    if pattern:
        _append_pattern(pattern, patterns_path)
    return {"id": aid, "status": item["status"], "test_runs": c["test_hit"] + c["test_miss"],
            "control_runs": c["control_hit"] + c["control_miss"], "variants": variants}


def mark_na(aid: str, reason: str, path: str | None = None) -> dict:
    reason = redact_text(str(reason or "")).strip()[:500]
    if not reason:
        raise ValueError("a reason is required for n/a")
    p = _p(path)
    with file_lock.locked(p):
        data = load(p)
        item = _get(data, aid)
        item["status"], item["na_reason"] = "na", reason
        _save(data, p)
    return {"id": aid, "status": "na"}


def status(path: str | None = None) -> dict:
    """Ledger view: counts per status; done only when nothing is open."""
    items = load(path)["items"]
    counts = {s: 0 for s in STATUSES}
    for x in items:
        counts[x.get("status", "untested")] = counts.get(x.get("status", "untested"), 0) + 1
    open_ids = [x["id"] for x in items if x.get("status") in OPEN]
    return {"counts": counts, "total": len(items), "done": bool(items) and not open_ids,
            "open": open_ids, "falsified": [x["id"] for x in items if x.get("status") == "falsified"]}
