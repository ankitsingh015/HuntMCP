"""Raw-socket stand-in for a front-end/back-end pair, for spec 3c (smuggling timing).

One TCP server simulates BOTH tiers of a proxy chain by header recognition: the
"front" frames the request body by Transfer-Encoding or Content-Length and forwards
only that many bytes; the "back" re-frames what it was forwarded. If the back still
needs bytes the front never forwarded, the request STALLS (nothing is written back
until the client gives up) -- exactly the timing signal a CL.TE / TE.CL probe looks for.

Modes
  cl_te      front: Content-Length only        back: Transfer-Encoding    (CL.TE vulnerable)
  te_cl      front: Transfer-Encoding          back: Content-Length only  (TE.CL vulnerable)
  cl_te_obf  front: only an exact `Transfer-Encoding: chunked` is TE; back: lenient TE
             (so only an OBFUSCATED TE header desyncs it)
  patched    both tiers honour TE and reject CL+TE with 400
  slow       patched, but every answer takes `delay` seconds (baseline is slow too)
  flaky      like cl_te, but only the FIRST stalling request really stalls

Every connection is recorded (header names, whether more than one request was seen,
whether it asked to close, whether it stalled) so tests can assert one-request-per-
connection and that no credentials were sent.
"""

from __future__ import annotations

import socket
import threading
import time

STALL_MAX_S = 30.0
MODES = ("cl_te", "te_cl", "cl_te_obf", "patched", "slow", "flaky")


def parse_chunked(data: bytes):
    """-> ("complete", consumed) | ("incomplete", None) | ("bad", None)."""
    i = 0
    while True:
        j = data.find(b"\r\n", i)
        if j < 0:
            return "incomplete", None
        size_s = data[i:j].split(b";")[0].strip()
        try:
            size = int(size_s, 16)
        except ValueError:
            return "bad", None
        if size == 0:
            # last-chunk then trailer section ending in an empty line
            k = j + 2
            if data[k:k + 2] == b"\r\n":
                return "complete", k + 2
            return ("incomplete", None) if b"\r\n\r\n" not in data[k:] else ("complete", len(data))
        end = j + 2 + size
        if len(data) < end + 2:
            return "incomplete", None
        if data[end:end + 2] != b"\r\n":
            return "bad", None
        i = end + 2


class SmuggleServer:
    def __init__(self, mode: str = "patched", *, delay: float = 3.0):
        assert mode in MODES
        self.mode, self.delay = mode, delay
        self.conns: list[dict] = []
        self._lock = threading.Lock()
        self._stalled_once = False
        self._stop = threading.Event()
        self._sock = socket.socket()
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self.port = self._sock.getsockname()[1]
        self._thread: threading.Thread | None = None

    # -- lifecycle
    def start(self) -> "SmuggleServer":
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        try:
            socket.create_connection(("127.0.0.1", self.port), timeout=1).close()
        except OSError:
            pass
        self._sock.close()
        if self._thread:
            self._thread.join(timeout=2)

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except OSError:
                return
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    # -- header helpers
    @staticmethod
    def _headers(head: bytes) -> list[tuple[str, str]]:
        out = []
        for line in head.split(b"\r\n")[1:]:
            if b":" in line:
                n, _, v = line.partition(b":")
                out.append((n.decode("latin-1"), v.decode("latin-1")))
        return out

    @staticmethod
    def _strict_te(h: list[tuple[str, str]]) -> bool:
        tes = [(n, v) for n, v in h if n.lower().strip() == "transfer-encoding"]
        return len(tes) == 1 and tes[0][0] == "Transfer-Encoding" and tes[0][1] == " chunked"

    @staticmethod
    def _lenient_te(h: list[tuple[str, str]]) -> bool:
        return any(n.strip().lower() == "transfer-encoding" and "chunked" in v.lower() for n, v in h)

    @staticmethod
    def _cl(h: list[tuple[str, str]]) -> int | None:
        for n, v in h:
            if n.strip().lower() == "content-length":
                try:
                    return int(v.strip())
                except ValueError:
                    return None
        return None

    # -- one connection == one request
    def _handle(self, conn: socket.socket) -> None:
        conn.settimeout(STALL_MAX_S)
        rec = {"names": [], "stalled": False, "close": False, "extra": 0, "head": b"", "status": None}
        with self._lock:
            self.conns.append(rec)
        try:
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf += chunk
            head, _, rest = buf.partition(b"\r\n\r\n")
            h = self._headers(head)
            rec["head"] = head
            rec["names"] = [n for n, _ in h]
            rec["close"] = any(n.lower() == "connection" and "close" in v.lower() for n, v in h)
            cl = self._cl(h)
            front_te, back_te = self._framing(h)
            if self.mode in ("patched", "slow") and cl is not None and self._lenient_te(h):
                return self._reply(conn, rec, 400)
            if self.mode == "slow":
                time.sleep(self.delay)
            # front: read + frame the body
            if front_te:
                data = rest
                while True:
                    state, used = parse_chunked(data)
                    if state == "bad":
                        return self._reply(conn, rec, 400)
                    if state == "complete":
                        forwarded, rest = data[:used], data[used:]
                        break
                    more = conn.recv(4096)
                    if not more:
                        return
                    data += more
            else:
                need = cl or 0
                data = rest
                while len(data) < need:
                    more = conn.recv(4096)
                    if not more:
                        return
                    data += more
                forwarded, rest = data[:need], data[need:]
            # back: does it have what it needs?
            complete = (parse_chunked(forwarded)[0] == "complete") if back_te else (len(forwarded) >= (cl or 0))
            if not complete and self._should_stall():
                rec["stalled"] = True
                try:
                    while conn.recv(4096):   # wait for the client to give up
                        pass
                except OSError:
                    pass
                return
            self._reply(conn, rec, 200, html=head.startswith(b"GET "))
        except OSError:
            pass
        finally:
            try:
                # one request per connection: anything more the client sends is counted
                conn.settimeout(0.3)
                rec["extra"] = len(conn.recv(4096) or b"")
            except OSError:
                pass
            conn.close()

    def _framing(self, h):
        m = self.mode
        if m in ("cl_te", "flaky"):
            return False, self._lenient_te(h)
        if m == "te_cl":
            return self._lenient_te(h), False
        if m == "cl_te_obf":
            return self._strict_te(h), self._lenient_te(h)
        te = self._lenient_te(h)   # patched / slow: both tiers agree
        return te, te

    def _should_stall(self) -> bool:
        if self.mode != "flaky":
            return True
        with self._lock:
            if self._stalled_once:
                return False
            self._stalled_once = True
            return True

    def _reply(self, conn: socket.socket, rec: dict, status: int, html: bool = False) -> None:
        rec["status"] = status
        body = b"ok" if status == 200 else b"bad"
        ctype = ""
        if html and status == 200:   # a GET gets a tiny page so a UI-walk can record this host
            body = b'<html><head><title>smuggle fixture</title></head><body><a href="/next?lang=en">next</a></body></html>'
            ctype = "Content-Type: text/html\r\n"
        conn.sendall(f"HTTP/1.1 {status} X\r\n{ctype}Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)
