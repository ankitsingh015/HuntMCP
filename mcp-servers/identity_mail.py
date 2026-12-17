"""Phase B: read an identity's OWN test mailbox (IMAP, read-only) for the
self-provisioning (B2) and password-reset battery (B6) flows.

- Only mail addressed to the identity's address (the roster's
  `expected_email`, e.g. a `base+b@domain` alias of a shared mailbox) and
  dated after the action that triggered it is used, so a stale code / link,
  or one meant for another identity on the same mailbox, is never applied.
- HTML-only mail is supported: codes are searched in the visible text (tags,
  <style> and <script> removed), links in the hrefs too (entities decoded).
- IMAP over TLS always, except `imap_tls: false` on a LOOPBACK imap_host
  (a local stub for tests); `imap_port` is optional.
- Nothing here sends mail, and nothing here returns a code, link or token to
  the agent: callers use them in-process only.

Standard library only.
"""

from __future__ import annotations

import datetime
import email
import email.utils
import html as _html
import ipaddress
import re
import time
from dataclasses import dataclass, field

_LINK_RE = re.compile(r"https?://[^\s\"'<>]+")
_TAG_RE = re.compile(r"<[^>]+>")
_DROP_BLOCK_RE = re.compile(r"<(style|script|head)\b[^>]*>.*?</\1\s*>", re.IGNORECASE | re.DOTALL)
# allowed slack between our clock and the mail's Date header
CLOCK_SKEW_S = 30


class MailError(Exception):
    """Non-secret message only."""


@dataclass
class Msg:
    to: list = field(default_factory=list)   # lower-cased To / Cc / Delivered-To / X-Original-To addresses
    date_ts: float = 0.0         # 0 = unknown
    text: str = ""               # visible text (plain part, or the HTML part stripped)
    html: str = ""
    links: list = field(default_factory=list)


def _decode(part) -> str:
    try:
        payload = part.get_payload(decode=True)
        if payload is None:
            return str(part.get_payload() or "")
        return payload.decode(part.get_content_charset() or "utf-8", errors="replace")
    except Exception:  # noqa: BLE001
        return ""


def html_to_text(raw: str) -> str:
    text = _DROP_BLOCK_RE.sub(" ", raw or "")
    text = _TAG_RE.sub(" ", text)
    return re.sub(r"[ \t\r\f\v]+", " ", _html.unescape(text))


def parse_message(raw: bytes) -> Msg:
    msg = email.message_from_bytes(raw)
    plain, html = [], []
    parts = msg.walk() if msg.is_multipart() else [msg]
    for part in parts:
        ctype = part.get_content_type()
        if ctype == "text/plain":
            plain.append(_decode(part))
        elif ctype == "text/html":
            html.append(_decode(part))
    html_raw = "\n".join(html)
    text = "\n".join(plain) if plain else html_to_text(html_raw)
    heads = [str(v) for h in ("To", "Cc", "Delivered-To", "X-Original-To") for v in (msg.get_all(h) or [])]
    to = sorted({a.strip().lower() for _n, a in email.utils.getaddresses(heads) if a and "@" in a})
    date_ts = 0.0
    try:
        dt = email.utils.parsedate_to_datetime(msg.get("Date") or "")
        if dt is not None and dt.tzinfo is None:          # "-0000": UTC, not local time
            dt = dt.replace(tzinfo=datetime.UTC)
        date_ts = dt.timestamp() if dt is not None else 0.0
    except (TypeError, ValueError, IndexError):
        date_ts = 0.0
    links: list[str] = []
    for src in (text, _html.unescape(html_raw)):
        for url in _LINK_RE.findall(src):
            url = url.rstrip(").,;]")
            if url not in links:
                links.append(url)
    return Msg(to=to, date_ts=date_ts, text=text, html=html_raw, links=links)


def _is_loopback(host: str) -> bool:
    if (host or "").lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def fetch_messages(mailbox: dict, password: str, limit: int = 20) -> list[Msg]:
    """The newest `limit` INBOX messages (newest first), read-only."""
    import imaplib
    import ssl

    host = str(mailbox.get("imap_host") or "")
    user = mailbox.get("username")
    if not host or not user:
        raise MailError("mailbox config incomplete (needs imap_host and username)")
    tls = mailbox.get("imap_tls", True) is not False
    if not tls and not _is_loopback(host):
        raise MailError("imap_tls: false is allowed only for a loopback imap_host (local test stub)")
    port = mailbox.get("imap_port")
    try:
        port = int(port) if port else (993 if tls else 143)
    except (TypeError, ValueError):
        raise MailError("imap_port must be a number") from None
    try:
        conn = (imaplib.IMAP4_SSL(host, port, ssl_context=ssl.create_default_context(), timeout=30)
                if tls else imaplib.IMAP4(host, port, timeout=30))
    except Exception as e:  # noqa: BLE001
        raise MailError(f"IMAP connect failed ({type(e).__name__})") from None
    out: list[Msg] = []
    try:
        conn.login(user, password)
        conn.select("INBOX", readonly=True)
        _typ, data = conn.search(None, "ALL")
        ids = data[0].split()[-limit:] if data and data[0] else []
        for mid in reversed(ids):
            _typ, msgdata = conn.fetch(mid, "(BODY.PEEK[])")
            raw = next((x[1] for x in (msgdata or []) if isinstance(x, tuple) and len(x) > 1), None)
            if raw:
                out.append(parse_message(raw))
    except Exception as e:  # noqa: BLE001 -- never echo server text (could quote mail)
        raise MailError(f"IMAP read failed ({type(e).__name__})") from None
    finally:
        try:
            conn.logout()
        except Exception:  # noqa: BLE001
            pass
    return out


def for_identity(msgs: list[Msg], address: str, since_ts: float = 0.0) -> list[Msg]:
    """Messages addressed to `address` and dated at/after since_ts (minus a
    small clock skew). A message without a parsable Date only counts when no
    since_ts was asked for."""
    addr = (address or "").strip().lower()
    out = []
    for m in msgs:
        if addr and addr not in m.to:
            continue
        if since_ts and (not m.date_ts or m.date_ts < since_ts - CLOCK_SKEW_S):
            continue
        out.append(m)
    return out


def find_code(msgs: list[Msg], pattern: str = r"\b[0-9]{4,8}\b") -> str | None:
    rx = re.compile(pattern)
    for m in msgs:
        hit = rx.search(m.text)
        if hit:
            return hit.group(0)
    return None


def find_links(msgs: list[Msg], hosts=None) -> list[str]:
    """Links (newest message first) whose host is in `hosts` (all when None)."""
    from urllib.parse import urlsplit

    want = {h.lower() for h in hosts} if hosts else None
    out = []
    for m in msgs:
        for url in m.links:
            try:
                h = (urlsplit(url).hostname or "").lower()
            except ValueError:
                continue
            if want is None or h in want:
                out.append(url)
    return out


def wait_for(read, check, wait_s: float, poll_s: float = 3.0, sleep=time.sleep):
    """Call read() until check(result) is truthy or wait_s elapsed. Returns
    the truthy check value or None."""
    deadline = time.monotonic() + max(0.0, wait_s)
    while True:
        hit = check(read())
        if hit:
            return hit
        if time.monotonic() >= deadline:
            return None
        sleep(poll_s)


_CODE_NEAR_WORD_RE = re.compile(r"(?i)\b(?:code|otp|pin|passcode)\b[^0-9\n]{0,40}\b([0-9]{4,8})\b")
_SIX_DIGITS_RE = re.compile(r"\b[0-9]{6}\b")


def best_code(msgs: list[Msg]) -> str | None:
    """The newest message's one-time code: a 4-8 digit number right after the
    word code / otp / pin, else a lone 6-digit number. (A bare 4-digit number
    is often a year, so it only counts next to the word.)"""
    for m in msgs:
        hit = _CODE_NEAR_WORD_RE.search(m.text)
        if hit:
            return hit.group(1)
        hit = _SIX_DIGITS_RE.search(m.text)
        if hit:
            return hit.group(0)
    return None


_TOKENISH_RE = re.compile(r"[A-Za-z0-9_\-.~%]{16,}")


def token_of(url: str) -> str | None:
    """The longest token-like piece (>= 16 chars) of a link's query values or
    path segments -- the reset / verify token. In-process use only."""
    from urllib.parse import parse_qsl, urlsplit

    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    pieces = [v for _k, v in parse_qsl(parts.query, keep_blank_values=True)]
    pieces += [seg for seg in parts.path.split("/") if seg]
    pieces += [v for _k, v in parse_qsl(parts.fragment, keep_blank_values=True)] if "=" in parts.fragment else []
    toks = [p for p in pieces if _TOKENISH_RE.fullmatch(p)]
    return max(toks, key=len) if toks else None
