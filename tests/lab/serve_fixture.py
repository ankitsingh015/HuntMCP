"""Serve one existing tests/fixtures app on a FIXED loopback port (#163 step 2).

    python tests/lab/serve_fixture.py <fixture> --port N [--args-json '{"mode":"vulnerable"}']

The fixtures bind an ephemeral port in-process for their own pytest use. Rather
than edit them (some belong to protected benchmarks), this swaps the module's
`ThreadingHTTPServer` for a subclass that always binds 127.0.0.1:<port>, whatever
bind address the fixture asked for. Loopback is the default; a wide bind is only honoured inside the lab container.
Runs until SIGTERM/SIGINT.
"""
from __future__ import annotations

import argparse
import importlib
import json
import os
import signal
import sys
import threading
from http.server import ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "fixtures"))

LOOPBACK = "127.0.0.1"

# Fixtures whose constructor already starts serving (no start()).
AUTOSTART = {"ui_walk"}

# fixture name -> (module, class)
FIXTURES = {
    "authz": ("authz_target.authz_app", "AuthzApp"),
    "injection": ("injection_target.injection_app", "InjectionApp"),
    "schema": ("schema_target.schema_app", "SchemaTargetApp"),
    "graphql": ("graphql_target.graphql_app", "GraphqlApp"),
    "cem": ("cem_target.cem_benchmark_app", "CemBenchmarkServer"),
    "ui_walk": ("ui_walk_target.ui_walk_app", "FixtureApp"),
}


WIDE = "0.0.0.0"


def resolve_bind(value: str) -> str:
    """The only two addresses this server ever binds. 0.0.0.0 is accepted ONLY
    inside the lab's own container (lab_ctl sets HUNTMCP_LAB_IN_CONTAINER=1 and
    publishes the port on host 127.0.0.1 only), never on the host."""
    if value == LOOPBACK:
        return LOOPBACK
    if value == WIDE and os.environ.get("HUNTMCP_LAB_IN_CONTAINER") == "1":
        return WIDE
    raise SystemExit(f"refusing --bind {value!r}: only {LOOPBACK} (or {WIDE} inside the lab container)")


def pinned_server_class(port: int, bind: str = LOOPBACK):
    class PinnedServer(ThreadingHTTPServer):
        daemon_threads = True

        def __init__(self, _addr, handler, *a, **kw):
            super().__init__((bind, port), handler, *a, **kw)
    return PinnedServer


def build(fixture: str, port: int, args: dict, bind: str = LOOPBACK):
    module_name, cls_name = FIXTURES[fixture]
    module = importlib.import_module(module_name)
    module.ThreadingHTTPServer = pinned_server_class(port, bind)
    app = getattr(module, cls_name)(**args)
    if fixture not in AUTOSTART:
        app.start()
    return app


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("fixture", choices=sorted(FIXTURES))
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--args-json", default="{}")
    ap.add_argument("--bind", default=LOOPBACK)
    ns = ap.parse_args(argv)
    bind = resolve_bind(ns.bind)
    if not 1024 <= ns.port <= 65535:
        ap.error("port out of range")
    app = build(ns.fixture, ns.port, json.loads(ns.args_json), bind)
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    print(f"serving {ns.fixture} on http://{bind}:{ns.port}", flush=True)
    stop.wait()
    if hasattr(app, "stop"):
        app.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
