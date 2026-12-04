"""Minimal GraphQL lab fixture (#163 step 2). Wiring/coverage only -- it has
no answer key and is not part of any detection benchmark.

POST /graphql: introspection (`__schema`) is enabled; `user(id)` returns any
user's record to any caller (an object-level authorization gap, the thing
discspec-mcp.discover_from_graphql + idor-mcp should find). GET /health -> 200.
Loopback only, stdlib only, zero outbound calls, all state in-process.
"""
from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOOPBACK = "127.0.0.1"

USERS = {
    "1": {"id": "1", "email": "user1@example.invalid"},
    "2": {"id": "2", "email": "user2@example.invalid"},
}

_INTROSPECTION = {"data": {"__schema": {
    "queryType": {"fields": [{"name": "user", "args": [
        {"name": "id", "type": {"kind": "SCALAR", "name": "ID", "ofType": None}}]}]},
    "mutationType": None,
}}}


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, status, obj):
        data = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802
        if self.path == "/health":
            return self._send(200, {"status": "ok"})
        self._send(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        if self.path != "/graphql":
            return self._send(404, {"error": "not found"})
        n = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            return self._send(400, {"errors": [{"message": "bad json"}]})
        if not isinstance(body, dict):
            return self._send(400, {"errors": [{"message": "body must be a JSON object"}]})
        query = str(body.get("query", ""))
        variables = body.get("variables")
        variables = variables if isinstance(variables, dict) else {}
        if "__schema" in query:
            return self._send(200, _INTROSPECTION)
        if re.search(r"\buser\s*\(", query):
            uid = variables.get("id", variables.get("i"))
            if uid is None:
                m = re.search(r"\buser\s*\(\s*id\s*:\s*\"?(\w+)", query)
                uid = m.group(1) if m else None
            if uid is None:
                return self._send(200, {"errors": [{"message": "id is required"}]})
            return self._send(200, {"data": {"user": USERS.get(str(uid))}})
        self._send(200, {"errors": [{"message": "unsupported query"}]})


class GraphqlApp:
    def __init__(self) -> None:
        self._httpd = ThreadingHTTPServer((LOOPBACK, 0), _Handler)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://{LOOPBACK}:{self._httpd.server_address[1]}"

    def start(self) -> "GraphqlApp":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5)

    def __enter__(self) -> "GraphqlApp":
        return self.start() if not self._thread.is_alive() else self

    def __exit__(self, *exc) -> None:
        self.stop()
