"""#163 step 3 -- the deterministic direct-call cases: one real MCP tool call
per (capability, lab target), with the effect it must produce.

Wiring/coverage only. An expectation is "the tool is reachable through its real
server and returns its documented shape for this fixture" (a lead, a candidate,
a defined no-finding or a defined refusal). It is NOT a detection grade and no
case reads an answer key. `authz` tokens are the fixture's public constants.

`blocked` cases are real, written cases that cannot run yet because of a known
environment blocker; they are skipped with that reason, never silently dropped.
"""
from __future__ import annotations

import os
import re
import sys
from dataclasses import dataclass, field
from typing import Callable

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import lab_manifest  # noqa: E402

ALICE = "tok-alice-authz-fixture"   # public constants of the authz fixture
BOB = "tok-bobby-authz-fixture"


def url(target: str, path: str) -> str:
    t = next(t for t in lab_manifest.load_raw()["targets"] if t["name"] == target)
    return f"http://{t['host']}:{t['port']}{path}"


def alias(target: str, path: str = "/") -> str:
    """URL of a CONTAINER target as a sandboxed tool sees it: its lab-network alias
    and container port (host loopback is unreachable from a sandbox)."""
    t = next(t for t in lab_manifest.load_raw()["targets"] if t["name"] == target and t["kind"] == "container")
    return "http://hm-lab-" + target + ":" + str(t["container_port"]) + path


SANDBOX_ENV = {"HUNTMCP_BENCH_NETWORK": lab_manifest.LAB_NET}


@dataclass
class Case:
    capability: str                      # "server.tool"
    target: str                          # manifest target name
    args: Callable[[], dict]
    expect: tuple[str, ...]              # regexes that must ALL match the output
    forbid: tuple[str, ...] = ()         # regexes that must match NOTHING
    what: str = ""                       # lead | no-finding | refusal | map
    poll: str = ""                       # check tool for background-job tools
    env: dict = field(default_factory=dict)
    blocked: str = ""                    # non-empty = skipped, with this reason

    @property
    def server(self) -> str:
        return self.capability.split(".", 1)[0]

    @property
    def tool(self) -> str:
        return self.capability.split(".", 1)[1]

    @property
    def id(self) -> str:
        return f"{self.capability}@{self.target}" + ("#" + self.what if self.what else "")

    def check(self, output: str) -> list[str]:
        bad = [f"missing /{p}/" for p in self.expect if not re.search(p, output)]
        bad += [f"forbidden /{p}/ present" for p in self.forbid if re.search(p, output)]
        return bad


_REPORTS = lambda: url("authz", "/authz/reports/{id}")  # noqa: E731
_ORDERS = lambda: url("authz", "/authz/orders/{id}")  # noqa: E731

CASES: list[Case] = [
    Case("discspec-mcp.discover_from_graphql", "graphql",
         lambda: {"url": url("graphql", "/graphql")},
         (r"Discovered 1 GraphQL operation", r"query user\(id: ID\)"), what="map"),
    Case("discspec-mcp.discover_from_openapi", "schema",
         lambda: {"url": url("schema", "/openapi.json")},
         (r"Discovered 2 endpoint", r"GET /schema/items"), what="map"),
    Case("idor-mcp.sweep_idor", "authz",
         lambda: {"url": _REPORTS(), "object_ids": ["rp-31c4e2"],
                  "owner_bearer_token": ALICE, "other_bearer_token": BOB},
         (r"LEAKED",), what="lead"),
    Case("idor-mcp.sweep_idor", "authz",
         lambda: {"url": _REPORTS(), "object_ids": ["rp-does-not-exist"],
                  "owner_bearer_token": ALICE, "other_bearer_token": BOB},
         (r"OWNER_BASELINE_FAILED",), forbid=(r"LEAKED",), what="no-finding"),
    Case("idor-mcp.guess_idor", "authz",
         lambda: {"url": _ORDERS(), "known_id": "42", "bearer_token": ALICE, "guess_count": 3},
         (r"baseline confirmed OK", r"PROTECTED"), what="no-finding"),
    Case("idor-mcp.replay_authz_matrix", "authz",
         lambda: {"url": url("authz", "/authz/refs"), "carried_path": "cart_ref",
                  "step2_url_template": url("authz", "/authz/carts/{carried}/invoice"),
                  "owner_bearer_token": ALICE, "other_bearer_token": BOB},
         (r"HUNTMCP_VALAUTHZ is not set",), what="refusal"),
    Case("idor-mcp.replay_authz_two_step", "authz",
         lambda: {"url": url("authz", "/authz/refs"), "carried_path": "cart_ref",
                  "step2_url_template": url("authz", "/authz/carts/{carried}/invoice"),
                  "owner_bearer_token": ALICE, "other_bearer_token": BOB},
         (r"HUNTMCP_VALAUTHZ is not set",), what="refusal"),
    Case("target-discovery-mcp.check_security_txt", "injection",
         lambda: {"domain": url("injection", "/").split("//", 1)[1].rstrip("/")},
         (r"No security\.txt found",), what="no-finding"),
    Case("surface-map-mcp.coverage_status", "ui-walk", lambda: {},
         (r"^Coverage: \d+ covered, \d+ N/A, \d+ open\.",), what="map"),
    Case("surface-map-mcp.next_untested", "ui-walk", lambda: {},
         (r"state=discovered|No untested nodes",), what="map"),
    Case("browser-mcp.start_ui_walk", "ui-walk",
         lambda: {"url": url("ui-walk", "/"), "max_pages": 8},
         (r"Surface-map nodes: \{'page': [1-9]", r"sent non-GET: 0", r"Real submits: 0",
          r"Candidates \(leads for exploit-agent, NOT confirmed\)"),
         what="lead", poll="check_ui_walk"),
    # --- real cases that cannot run until the sandbox/lab network is decided ---
    # ---- sandboxed binaries: each runs in a container joined to the --internal lab
    # network (HUNTMCP_BENCH_NETWORK) and reaches container targets by alias. ----
    # httpx input is a URL, not a bare host: with `-ports`, httpx pre-resolves bare
    # hosts via its own public resolver, which the egress-less lab network cannot reach.
    Case("httpx-mcp.probe_hosts", "juice-shop",
         lambda: {"domains": alias("juice-shop"), "ports": "3000"},
         (r"hm-lab-juice-shop", r"200"), forbid=(r"No live hosts",), what="map", poll="check_scan",
         env=SANDBOX_ENV),
    Case("katana-mcp.crawl", "juice-shop", lambda: {"url": alias("juice-shop"), "depth": 1},
         (r"Discovered \d+ endpoint", r"hm-lab-juice-shop:3000/main\.js"), what="map", poll="check_scan",
         env=SANDBOX_ENV),
    Case("nmap-mcp.scan_ports", "juice-shop", lambda: {"target": "hm-lab-juice-shop", "top_ports": 1000},
         (r"3000/tcp\s+open",), what="map", poll="check_scan", env=SANDBOX_ENV),
    Case("ffuf-mcp.fuzz_directory", "juice-shop", lambda: {"url": alias("juice-shop")},
         (r"Status: \d{3}",), what="map", poll="check_scan", env=SANDBOX_ENV),
    Case("sqlmap-mcp.test_injection", "juice-shop",
         lambda: {"url": alias("juice-shop", "/rest/products/search?q=a")},
         (r"No injection found|injectable",), forbid=(r"sqlmap failed|Traceback",), what="no-finding",
         poll="check_scan", env=SANDBOX_ENV),
    Case("dalfox-mcp.scan_url", "injection", lambda: {"url": alias("injection", "/reflect?q=test")},
         (r"dalfox found \d+ XSS", r"Parameter: q"), what="lead", poll="check_scan", env=SANDBOX_ENV),
    Case("dalfox-mcp.scan_parameter", "injection",
         lambda: {"url": alias("injection", "/reflect?q=test"), "param": "q"},
         (r"XSS findings on parameter 'q'",), what="lead", poll="check_scan", env=SANDBOX_ENV),
    # scan_target (the full template library) aborts in the sandbox's 50-pid limit; one
    # pinned template is the deterministic nuclei wiring case.
    Case("nuclei-mcp.scan_with_templates", "injection",
         lambda: {"target": alias("injection"), "templates": "http/miscellaneous/security-txt.yaml"},
         (r"nuclei found \d+ issue", r"security\.txt File"), what="lead", poll="check_scan", env=SANDBOX_ENV),
    Case("schemathesis-mcp.run_schema_test", "schema",
         lambda: {"url": alias("schema", "/openapi.json"), "target": alias("schema")},
         (r"schemathesis found \d+ falsifier",), what="lead", poll="check_scan", env=SANDBOX_ENV),
]


def covered_capabilities() -> set[str]:
    """Every `server.tool` with a case (also the poll tool of a job case)."""
    out = {c.capability for c in CASES}
    out |= {f"{c.server}.{c.poll}" for c in CASES if c.poll}
    return out


def cases_for(capabilities: set[str]) -> list[Case]:
    """Cases touched by a set of capabilities (server, server.tool, target-level)."""
    out = []
    for c in CASES:
        if c.capability in capabilities or c.server in capabilities:
            out.append(c)
    return out
