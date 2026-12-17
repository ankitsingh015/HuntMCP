"""Phase B3 -- engagement-wide Canary Taint Ledger.

Every value the AI types into a field carries its own canary: one short
harmless format, ``hmc`` + 8 hex (roadmap decision 4). The ledger records who
minted it (identity, field, page host/path, object id once known, time). Every
response the browser windows receive, every tool's output (PostToolUse hook
catch-all), every roster mailbox and every OOB callback is scanned for these
tokens. A token seen by a viewer that is NOT its owner is a lead:

  cross-tenant  owner A's token seen by identity B
  exposure      seen without any login (viewer "anonymous")
  data-flow     an OOB callback carried the token (something fetched A's URL)
  unattributed  seen in a tool's output that names no identity (curl, scanners)

A foreign token inside HTML also gets its render context (text / attribute /
script): a candidate stored-XSS sink -- the canary itself never executes, so
confirming XSS stays with UI-walk Pass 2 under the grant.

Leads only. A new cross-tenant / exposure / data-flow lead also logs a
case-mcp hypothesis with the mint + hit records as evidence; promoting it to a
finding stays with the validator (cross-cutting rule 6).

Storage: data/engagements/<slug>/canary/{canary-ledger,canary-hits}.jsonl,
append-only, 0600, O_NOFOLLOW. Never stored: bodies, query strings, cookie or
token values; a hit keeps only ~60 redacted characters around the token.

Standard library only.
"""

from __future__ import annotations

import io
import json
import os
import re
import secrets
import sys
import time
import zipfile
import zlib
from urllib.parse import urlsplit

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import engagement_paths
import file_lock
import redact

TOKEN_RE = re.compile(r"hmc[0-9a-f]{8}")
LEDGER = "canary-ledger.jsonl"
HITS = "canary-hits.jsonl"
DIR_ENV = "HUNTMCP_CANARY_DIR"
OOB_LABEL = "canary-ledger"           # the oob-mcp listener label B3 uses for URL fields
MAX_SCAN_BYTES = 5 * 1024 * 1024
SNIPPET_SIDE = 30
ANONYMOUS = "anonymous"
CASE_KINDS = {"cross-tenant", "exposure", "data-flow"}

_IDENT_RE = re.compile(r"^[A-Za-z0-9_.@+-]{1,64}$")
_OBJ_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_FIELD_MAX = 80

_TEXT_TYPES = ("text/", "json", "xml", "javascript", "csv", "html", "x-www-form-urlencoded")
_BINARY_DOC_TYPES = ("pdf", "zip", "officedocument", "opendocument", "octet-stream", "ms-excel", "msword")


# ------------------------------------------------------------------ paths

def _dir() -> str:
    return engagement_paths.resolve_dir(
        "canary", override_env=DIR_ENV,
        legacy_default=os.path.join(engagement_paths.ENGAGEMENTS_ROOT, "_no-active-engagement", "canary"))


def ledger_path() -> str:
    override = os.getenv(DIR_ENV)
    if override:
        return os.path.join(override, LEDGER)
    return os.path.join(_dir(), LEDGER)


def hits_path() -> str:
    return os.path.join(os.path.dirname(ledger_path()), HITS)


def _append(path: str, rec: dict) -> None:
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    line = (json.dumps(rec, separators=(",", ":")) + "\n").encode()
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        os.write(fd, line)
    finally:
        os.close(fd)


def _read(path: str) -> list[dict]:
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return []
    out = []
    with os.fdopen(fd, encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            try:
                rec = json.loads(raw)
            except ValueError:
                continue
            if isinstance(rec, dict):
                out.append(rec)
    return out


# ------------------------------------------------------------------ mint

def new_token() -> str:
    return "hmc" + secrets.token_hex(4)


def _clean_ident(value) -> str:
    return value if isinstance(value, str) and _IDENT_RE.match(value) else "unknown"


def _page_parts(page: str) -> tuple[str, str]:
    """(host, path) -- the query string and fragment are never kept."""
    try:
        parts = urlsplit(page or "")
    except ValueError:
        return "", ""
    return (parts.hostname or "").lower(), (parts.path or "")[:200]


def redact_where(where: str) -> str:
    """A URL without its query/fragment; any other label kept short."""
    if not isinstance(where, str):
        return ""
    if "://" in where:
        try:
            p = urlsplit(where)
            return f"{p.scheme}://{p.netloc.rsplit('@', 1)[-1]}{p.path}"[:300]
        except ValueError:
            return ""
    return where[:120]


def record(token: str, identity: str, field: str, page: str = "", source: str = "fill_form",
           obj: str = "") -> bool:
    """Register a minted canary. False for a non-canary or an already owned token."""
    if not isinstance(token, str) or not TOKEN_RE.fullmatch(token):
        return False
    path = ledger_path()
    with file_lock.locked(path):
        if token in load():
            return False
        host, ppath = _page_parts(page)
        rec = {"t": "mint", "token": token, "identity": _clean_ident(identity),
               "field": str(field or "")[:_FIELD_MAX], "host": host, "path": ppath,
               "source": str(source or "")[:40], "ts": round(time.time(), 1)}
        if obj and _OBJ_RE.match(str(obj)):
            rec["object"] = str(obj)
        _append(path, rec)
    return True


def link_object(token: str, obj: str) -> None:
    """Attach the object id the server returned for the submit that carried `token`."""
    if TOKEN_RE.fullmatch(token or "") and _OBJ_RE.match(str(obj or "")):
        _append(ledger_path(), {"t": "obj", "token": token, "object": str(obj)})


def load() -> dict[str, dict]:
    out: dict[str, dict] = {}
    for rec in _read(ledger_path()):
        tok = rec.get("token")
        if not isinstance(tok, str):
            continue
        if rec.get("t") == "mint" and tok not in out:
            out[tok] = rec
        elif rec.get("t") == "obj" and tok in out and "object" not in out[tok]:
            out[tok] = {**out[tok], "object": rec.get("object")}
    return out


def has_ledger() -> bool:
    try:
        return os.path.getsize(ledger_path()) > 0
    except OSError:
        return False


# ------------------------------------------------------------------ scan

def is_text_type(ctype: str) -> bool:
    c = (ctype or "").lower()
    return any(t in c for t in _TEXT_TYPES)


def scannable(ctype: str) -> bool:
    c = (ctype or "").lower()
    return any(t in c for t in _TEXT_TYPES) or any(t in c for t in _BINARY_DOC_TYPES)


_PDF_STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.DOTALL)
_TJ_GAP_RE = re.compile(r"\)\s*-?\d+(?:\.\d+)?\s*\(")


def _pdf_text(body: bytes) -> str:
    chunks = [body.decode("latin-1", errors="replace")]
    for m in _PDF_STREAM_RE.finditer(body):
        try:
            chunks.append(zlib.decompressobj().decompress(m.group(1), MAX_SCAN_BYTES).decode("latin-1", "replace"))
        except zlib.error:
            continue
    text = "\n".join(chunks)
    return text + "\n" + _TJ_GAP_RE.sub("", text)   # join kerning-split strings: (hmc12)-20(345678)


def _zip_text(body: bytes) -> str:
    out, total = [], 0
    try:
        with zipfile.ZipFile(io.BytesIO(body)) as z:
            for info in z.infolist()[:200]:
                if total >= MAX_SCAN_BYTES:
                    break
                try:
                    with z.open(info) as fh:
                        data = fh.read(MAX_SCAN_BYTES - total)
                except (NotImplementedError, RuntimeError, OSError, zipfile.BadZipFile, zlib.error):
                    continue                    # one unreadable member never hides the others
                total += len(data)
                out.append(data.decode("utf-8", errors="replace"))
    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError):
        return ""
    return "\n".join(out)


def extract_text(body: bytes, ctype: str = "") -> str:
    """Best-effort text of a response body / export (PDF Flate streams,
    zip-based office files, anything else decoded as UTF-8)."""
    if not isinstance(body, (bytes, bytearray)):
        return str(body or "")
    body = bytes(body[:MAX_SCAN_BYTES])
    if body.startswith(b"%PDF") or "pdf" in (ctype or "").lower():
        return _pdf_text(body)
    if body.startswith(b"PK\x03\x04"):
        return _zip_text(body)
    return body.decode("utf-8", errors="replace")


def _context(text: str, pos: int) -> str:
    """Where a token sits in an HTML document: script / attribute / html-text."""
    before = text[max(0, pos - 20000):pos].lower()
    if before.rfind("<script") > before.rfind("</script"):
        return "script"
    if before.rfind("<") > before.rfind(">"):
        return "attribute"
    return "html-text"


def _snippet(text: str, pos: int, tok: str) -> str:
    s = text[max(0, pos - SNIPPET_SIDE):pos + len(tok) + SNIPPET_SIDE]
    s = " ".join(s.split())
    try:
        s = redact.redact_text(s)
    except Exception:  # noqa: BLE001 -- redaction must not stop a lead; fail closed on the snippet
        s = tok
    # beyond the shape rules: a code or opaque token that just sits next to
    # the canary (JSON "accessToken": "...", an e-mailed OTP) is masked too
    s = _LONG_RUN_RE.sub(lambda m: m.group(0) if TOKEN_RE.fullmatch(m.group(0)) else "[masked]", s)
    s = _CODE_RE.sub("[n]", s)
    return s if tok in s else tok


_LONG_RUN_RE = re.compile(r"[A-Za-z0-9_\-+/=]{16,}")
_CODE_RE = re.compile(r"\b\d{4,10}\b")


def classify(owner: str, viewer: str, source: str) -> str | None:
    if source == "oob":
        return "data-flow"
    if not viewer or viewer == "unknown":
        return "unattributed"
    if viewer == ANONYMOUS:
        return "exposure"
    if viewer != owner:
        return "cross-tenant"
    return None


def _note(kind: str, mint: dict, viewer: str, context: str | None) -> str:
    owner, field = mint.get("identity"), mint.get("field")
    base = {
        "cross-tenant": f"{owner}'s value from field '{field}' was returned to {viewer}: possible cross-tenant leak / IDOR",
        "exposure": f"{owner}'s value from field '{field}' was returned without login: possible data exposure",
        "data-flow": f"something fetched {owner}'s URL from field '{field}' (OOB callback): server-side fetch / unexpected data flow",
        "unattributed": f"{owner}'s value from field '{field}' appeared in a tool output with no identity: check who made that request",
    }[kind]
    if context and kind != "unattributed":
        base += (f"; rendered raw in HTML ({context}) -- candidate stored-XSS sink, "
                 "confirm with UI-walk Pass 2 under the grant")
    return base


def _log_case(hit: dict, mint: dict) -> int | None:
    try:
        import case_store
        h = case_store.log_hypothesis(
            observation=f"canary {hit['token']} ({hit['kind']}) seen by {hit['viewer']} at {hit['where']}",
            hypothesis=hit["note"])
        hid = h.get("id")
        if hid:
            case_store.add_evidence("metadata", json.dumps({"mint": mint, "hit": hit}, sort_keys=True),
                                    hypothesis_id=hid)
        return hid
    except Exception:  # noqa: BLE001 -- the lead file is the source of truth; case-mcp is a convenience
        return None


def scan(text, viewer: str, source: str, where: str = "", ctype: str = "",
         status: int | None = None, case: bool = True) -> list[dict]:
    """Record every NEW foreign sighting in `text`; return the new hits.
    case=False: never import case_store (the PostToolUse hook path -- only
    hook-protected modules may run inside a hook)."""
    if not isinstance(text, str) or "hmc" not in text or not has_ledger():
        return []
    text = text[:MAX_SCAN_BYTES]
    found = {}
    for m in TOKEN_RE.finditer(text):
        found.setdefault(m.group(0), m.start())
    if not found:
        return []
    ledger = load()
    viewer = viewer if viewer in ("", ANONYMOUS) else _clean_ident(viewer)
    if viewer == "unknown":
        viewer = ""
    html = "html" in (ctype or "").lower()
    new: list[dict] = []
    path = hits_path()
    candidates = []
    for tok, pos in found.items():
        mint = ledger.get(tok)
        if not mint:
            continue
        kind = classify(mint.get("identity", ""), viewer, source)
        if kind is None:
            continue
        context = _context(text, pos) if html else None
        hit = {"t": "hit", "token": tok, "kind": kind, "owner": mint.get("identity"),
               "viewer": viewer or "unknown", "field": mint.get("field"), "object": mint.get("object"),
               "source": str(source)[:80], "where": redact_where(where), "status": status,
               "context": context, "snippet": _snippet(text, pos, tok),
               "ts": round(time.time(), 1)}
        hit["note"] = _note(kind, mint, hit["viewer"], context)
        candidates.append((hit, mint))
    if not candidates:
        return []
    with file_lock.locked(path):
        seen = {(h.get("token"), h.get("viewer"), h.get("kind")) for h in _read(path)}
        for hit, mint in candidates:
            key = (hit["token"], hit["viewer"], hit["kind"])
            if key in seen:
                continue
            seen.add(key)
            if case and hit["kind"] in CASE_KINDS:
                hid = _log_case(hit, mint)
                if hid:
                    hit["hypothesis_id"] = hid
            _append(path, hit)
            new.append(hit)
    return new


def leads(since: int = 0, limit: int = 50) -> list[dict]:
    rows = _read(hits_path())
    for i, r in enumerate(rows, 1):
        r["seq"] = i
    rows = [r for r in rows if r["seq"] > int(since or 0)]
    return rows[-max(1, min(int(limit or 50), 500)):]


# ------------------------------------------------------------------ OOB

def scan_oob_hit(hit: dict) -> list[dict]:
    """An interactsh record: the token is a subdomain label of full-id."""
    if not isinstance(hit, dict):
        return []
    text = " ".join(str(hit.get(k) or "") for k in ("full-id", "unique-id", "raw-request"))
    where = f"oob {hit.get('protocol') or '?'} from {hit.get('remote-address') or '?'}"
    return scan(text, viewer="", source="oob", where=where)


OOB_REGISTRY = os.path.join(_HERE, "..", "data", "oob-sessions", "registry.json")   # oob-mcp's own


def _oob_registry() -> dict:
    try:
        with open(OOB_REGISTRY) as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _alive(pid) -> bool:
    try:
        os.kill(int(pid), 0)
        return True
    except (OSError, ValueError, TypeError):
        return False


def oob_domain() -> str | None:
    """The callback domain of a live oob-mcp listener labelled 'canary-ledger'."""
    for url, entry in _oob_registry().items():
        if isinstance(entry, dict) and entry.get("label") == OOB_LABEL and _alive(entry.get("pid")):
            d = str(url).split("://")[-1].strip("/").lower()
            if re.fullmatch(r"[a-z0-9.-]{4,253}", d):
                return d
    return None


def sweep_oob() -> list[dict]:
    new = []
    for entry in _oob_registry().values():
        if not isinstance(entry, dict) or entry.get("label") != OOB_LABEL:
            continue
        for rec in _read(str(entry.get("interactions_file") or "")):
            new.extend(scan_oob_hit(rec))
    return new


# ------------------------------------------------------------------ hook catch-all

# Tools whose output only echoes our own records/notes, or that the browser
# tap / OOB sweep already covers with exact attribution.
_SKIP_BUILTINS = {"Read", "Write", "Edit", "MultiEdit", "NotebookEdit", "Grep", "Glob", "Agent", "Task",
                  "Skill", "TodoWrite", "ToolSearch", "SendMessage"}
# browser-mcp: its windows / UI-walks are tapped with the exact viewer
# (canary_tap) and live_request scans its own body; its other outputs
# (check_ui_walk inventories, fill_form reports) only echo our own tokens.
_SKIP_SERVERS = {"case-mcp", "memory-mcp", "lessons-mcp", "writeup-mcp", "oob-mcp", "surface-map-mcp",
                 "chainer-mcp", "second-opinion-mcp", "browser-mcp"}
_SKIP_MCP_TOOLS = {"canary_leads", "fill_form"}
_VIEWER_KEYS = ("identity_label", "identity")


def scan_tool_event(event: dict) -> list[dict]:
    if not isinstance(event, dict) or event.get("hook_event_name") != "PostToolUse":
        return []
    if not has_ledger():
        return []
    tool = event.get("tool_name")
    if not isinstance(tool, str) or tool in _SKIP_BUILTINS:
        return []
    tin = event.get("tool_input") if isinstance(event.get("tool_input"), dict) else {}
    if tool.startswith("mcp__"):
        server, _, name = tool[len("mcp__"):].rpartition("__")
        if server in _SKIP_SERVERS or name in _SKIP_MCP_TOOLS:
            return []
    elif tool == "Bash":
        cmd = str(tin.get("command") or "")
        # our own engagement records (ledger, ui-walk registry/inventories) echo our own tokens
        if any(w in cmd for w in ("canar", "engagements", "ui-walk")) or TOKEN_RE.search(cmd):
            return []
    elif tool != "WebFetch":
        return []
    resp = event.get("tool_response")
    text = resp if isinstance(resp, str) else json.dumps(resp, default=str)
    viewer = next((tin[k] for k in _VIEWER_KEYS if isinstance(tin.get(k), str) and tin.get(k)), "")
    return scan(text, viewer=viewer, source=f"tool:{tool}", where=tool, case=False)
