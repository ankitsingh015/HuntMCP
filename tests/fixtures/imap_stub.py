"""Minimal plain-IMAP4 loopback stub for Phase B tests (identity_mail).

Supports exactly what identity_mail.fetch_messages uses: CAPABILITY, LOGIN,
SELECT/EXAMINE, SEARCH ALL, FETCH n (BODY.PEEK[]), LOGOUT. Messages are raw
RFC822 bytes appended to `stub.messages` (thread-safe enough for tests).
"""

from __future__ import annotations

import socketserver
import threading
import time
from email.message import EmailMessage
from email.utils import formatdate


def make_mail(to: str, body: str = "", html: str = "", subject: str = "test", date_ts: float | None = None,
              sender: str = "noreply@app.test") -> bytes:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = to
    msg["Subject"] = subject
    msg["Date"] = formatdate(date_ts if date_ts is not None else time.time())
    if body:
        msg.set_content(body)
    if html:
        if body:
            msg.add_alternative(html, subtype="html")
        else:
            msg.set_content(html, subtype="html")
    return bytes(msg)


class ImapStub:
    def __init__(self, user: str = "u@mail.test", password: str = "mailpw"):
        self.messages: list[bytes] = []
        self.logins: list[str] = []
        self.user, self.password = user, password
        stub = self

        class H(socketserver.StreamRequestHandler):
            def _w(self, line: str) -> None:
                self.wfile.write(line.encode() + b"\r\n")

            def handle(self):
                self._w("* OK stub ready")
                authed = False
                while True:
                    raw = self.rfile.readline()
                    if not raw:
                        return
                    parts = raw.decode(errors="replace").strip().split(" ")
                    tag, cmd = parts[0], (parts[1].upper() if len(parts) > 1 else "")
                    args = parts[2:]
                    if cmd == "CAPABILITY":
                        self._w("* CAPABILITY IMAP4rev1 AUTH=PLAIN")
                        self._w(f"{tag} OK done")
                    elif cmd == "LOGIN":
                        u, p = (a.strip('"') for a in (args + ["", ""])[:2])
                        stub.logins.append(u)
                        if u == stub.user and p == stub.password:
                            authed = True
                            self._w(f"{tag} OK logged in")
                        else:
                            self._w(f"{tag} NO bad login")
                    elif cmd in ("SELECT", "EXAMINE") and authed:
                        self._w(f"* {len(stub.messages)} EXISTS")
                        self._w(f"{tag} OK [READ-ONLY] done")
                    elif cmd == "SEARCH" and authed:
                        ids = " ".join(str(i + 1) for i in range(len(stub.messages)))
                        self._w(f"* SEARCH {ids}".rstrip())
                        self._w(f"{tag} OK done")
                    elif cmd == "FETCH" and authed:
                        n = int(args[0])
                        data = stub.messages[n - 1]
                        self.wfile.write(f"* {n} FETCH (BODY[] {{{len(data)}}}\r\n".encode() + data + b")\r\n")
                        self._w(f"{tag} OK done")
                    elif cmd == "LOGOUT":
                        self._w("* BYE")
                        self._w(f"{tag} OK bye")
                        return
                    else:
                        self._w(f"{tag} BAD unsupported")

        class S(socketserver.ThreadingTCPServer):
            daemon_threads = True
            allow_reuse_address = True

        self.server = S(("127.0.0.1", 0), H)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def mailbox(self, **extra) -> dict:
        return {"imap_host": "127.0.0.1", "imap_port": self.port, "imap_tls": False,
                "username": self.user, **extra}

    def close(self):
        self.server.shutdown()
        self.server.server_close()


if __name__ == "__main__":   # manual runtime proof: python imap_stub.py <portfile>
    import sys

    s = ImapStub()
    if len(sys.argv) > 1:
        with open(sys.argv[1], "w") as f:
            f.write(str(s.port))
    threading.Event().wait()
