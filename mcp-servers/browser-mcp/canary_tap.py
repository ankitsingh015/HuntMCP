"""B3 browser response tap: every response an identity's window (human tabs,
AI tabs, live_request fetches) or a UI-walk context receives is scanned for
FOREIGN canaries (canary_ledger.scan), with the exact viewer identity.

Nothing about the response is kept except what canary_ledger keeps for a hit
(token, redacted URL, status, ~60 redacted chars). Bodies are read in memory
only, capped at canary_ledger.MAX_SCAN_BYTES, and only for text-like / PDF /
zip-based content types. A create response (POST/PUT/PATCH 2xx JSON) whose
request carried the viewer's OWN canary links that token to the returned
object id. A tap error never reaches the page or the tool.
"""

from __future__ import annotations

import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(_HERE))

import canary_ledger as CL

_WRITE_METHODS = {"POST", "PUT", "PATCH"}
_TAPPED_ATTR = "_hm_canary_tap"


def attach(context, viewer: str) -> bool:
    """Idempotent per context. False when there is no identity to attribute."""
    if not viewer or getattr(context, _TAPPED_ATTR, False):
        return False
    try:
        setattr(context, _TAPPED_ATTR, True)
    except Exception:  # noqa: BLE001, S110 -- an object that refuses attributes still gets one tap per call site
        pass

    async def on_response(resp) -> None:
        try:
            await scan_response(resp, viewer)
        except Exception:  # noqa: BLE001, S110 -- a tap bug never breaks the window
            pass

    context.on("response", on_response)
    return True


async def scan_response(resp, viewer: str) -> list[dict]:
    if not CL.has_ledger():
        return []
    if 300 <= resp.status < 400:
        return []                       # redirects carry no readable body
    headers = await resp.all_headers()
    ctype = headers.get("content-type", "")
    try:
        clen = int(headers.get("content-length") or -1)
    except ValueError:
        clen = -1
    if clen > CL.MAX_SCAN_BYTES:
        return []
    if ctype and not CL.scannable(ctype):
        return []
    if clen < 0 and not CL.is_text_type(ctype):
        return []                       # a binary download of unknown size is never buffered
    body = await resp.body()
    text = CL.extract_text(body, ctype)
    hits = CL.scan(text, viewer=viewer, source="browser", where=resp.url, ctype=ctype, status=resp.status)
    _link_objects(resp.request, resp.status, ctype, text, viewer)
    return hits


def _link_objects(req, status: int, ctype: str, text: str, viewer: str) -> None:
    if req.method.upper() not in _WRITE_METHODS or not (200 <= status < 300) or "json" not in ctype.lower():
        return
    try:
        sent = req.post_data or ""
    except Exception:  # noqa: BLE001 -- binary body
        return
    toks = set(CL.TOKEN_RE.findall(sent))
    if not toks:
        return
    ledger = CL.load()
    own = [t for t in toks if ledger.get(t, {}).get("identity") == viewer and "object" not in ledger.get(t, {})]
    if not own:
        return
    try:
        import live_window
        ids = live_window.created_ids(json.loads(text))
    except (ValueError, ImportError):
        return
    if ids:
        for t in own:
            CL.link_object(t, ids[0])


# ------------------------------------------------------------ sweeps

def sweep_mailboxes(limit: int = 30) -> tuple[list[dict], list[str]]:
    """Scan every roster identity's OWN mail (its expected_email address only)
    for other identities' canaries. Returns (new hits, per-identity notes);
    a note never carries mail content or a secret."""
    import session_capture

    hits: list[dict] = []
    notes: list[str] = []
    if not CL.has_ledger():
        return hits, ["no canary minted yet in this engagement"]
    for ident in session_capture.list_identities():
        label = ident.get("label")
        if not ident.get("has_mailbox") or not isinstance(label, str):
            continue
        try:
            msgs = session_capture.identity_messages(label, since_ts=0.0, limit=limit)
        except Exception as e:  # noqa: BLE001 -- MailError text is non-secret; anything else: class name only
            notes.append(f"{label}: mailbox not read ({e if isinstance(e, session_capture.MailError) else type(e).__name__})")
            continue
        found: list[dict] = []
        for m in msgs:
            text = "\n".join([m.text or "", m.html or "", *(m.links or [])])
            found += CL.scan(text, viewer=label, source="mail", where=f"mailbox of {label}")
        hits += found
        n = len(found)
        notes.append(f"{label}: {len(msgs)} message(s) scanned, {n} new lead(s)")
    return hits, notes
