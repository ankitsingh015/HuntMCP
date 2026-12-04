"""Load and validate tests/lab/lab_manifest.yaml (#163 step 2).

Pure logic, no network. `validate()` returns a list of human-readable
problems; empty means the manifest is consistent with the repo
(mcp-servers/wiring_graph.py) and with the lab's localhost-only rule.
"""
from __future__ import annotations

import ipaddress
import os
import re

import yaml

LAB_DIR = os.path.dirname(os.path.abspath(__file__))
MANIFEST_PATH = os.path.join(LAB_DIR, "lab_manifest.yaml")
ENGAGEMENT_TEMPLATE = os.path.join(LAB_DIR, "lab_engagement.yaml")
ENGAGEMENT_SLUG = "huntmcp-lab"
# Private --internal podman network for container targets (prefix is allowed by
# sandbox_runner._BENCH_NETWORK_PREFIXES). Aliases are `hm-lab-<target name>`.
LAB_NET = "huntmcp-lab-net-lab"

KINDS = {"container", "fixture"}
# Names serve_fixture.py knows how to serve.
FIXTURE_NAMES = {"authz", "injection", "schema", "graphql", "cem", "ui_walk"}
_PINNED_IMAGE = re.compile(r"^[\w./-]+:[\w][\w.-]*$|^[\w./-]+@sha256:[0-9a-f]{64}$")


def is_loopback_host(host: str) -> bool:
    """127.0.0.0/8, ::1, `localhost` or `<x>.localhost` only. A literal match
    on the *name* -- nothing is resolved, so DNS can never widen it."""
    h = str(host).strip().lower().rstrip(".")
    if h == "localhost" or h.endswith(".localhost"):
        return True   # also covers the scope pattern "*.localhost"
    try:
        return ipaddress.ip_address(h.strip("[]")).is_loopback
    except ValueError:
        return False


def lab_aliases(data: dict | None = None) -> set[str]:
    """Container-target aliases (only resolvable inside LAB_NET, which has no egress)."""
    data = data or load_raw()
    return {f"hm-lab-{t['name']}" for t in data.get("targets", []) if t.get("kind") == "container"}


def is_lab_host(host: str, data: dict | None = None) -> bool:
    """Loopback, or exactly one of the lab's own container aliases."""
    return is_loopback_host(host) or str(host).strip().lower() in lab_aliases(data)


def load_raw(path: str | None = None) -> dict:
    with open(path or MANIFEST_PATH, encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def capability_exists(cap: str, graph) -> bool:
    """A capability is an MCP server, `server.tool`, a skill or an agent."""
    if "." in cap:
        server, tool = cap.split(".", 1)
        return tool in graph.mcp_tools.get(server, set())
    return cap in graph.registered or cap in graph.skills or cap in graph.agents


def capability_index(data: dict) -> dict[str, list[str]]:
    """capability -> names of the targets that exercise it (a bare server name
    also lists targets that only name one of its tools)."""
    idx: dict[str, list[str]] = {}
    for t in data.get("targets", []):
        for cap in t.get("capabilities", []):
            idx.setdefault(cap, []).append(t["name"])
            if "." in cap:
                idx.setdefault(cap.split(".", 1)[0], []).append(t["name"])
    return {k: sorted(set(v)) for k, v in idx.items()}


def health_url(t: dict) -> str:
    return f"http://{t['host']}:{t['port']}{t['health']['path']}"


def validate(data: dict, graph) -> list[str]:
    problems: list[str] = []
    vocab = list(data.get("classes") or [])
    no_target = dict(data.get("no_target") or {})
    targets = data.get("targets") or []
    seen_names: set[str] = set()
    seen_ports: set[int] = set()
    covered: set[str] = set()

    for i, t in enumerate(targets):
        name = t.get("name") or f"#{i}"
        if not t.get("name"):
            problems.append(f"target {name}: missing name")
        elif name in seen_names:
            problems.append(f"target {name}: duplicate name")
        seen_names.add(name)

        kind = t.get("kind")
        if kind not in KINDS:
            problems.append(f"target {name}: kind must be one of {sorted(KINDS)}")
        if kind == "container":
            if not _PINNED_IMAGE.match(str(t.get("image", ""))) or str(t.get("image", "")).endswith(":latest"):
                problems.append(f"target {name}: image must be pinned by tag or digest (not :latest)")
            if not isinstance(t.get("container_port"), int):
                problems.append(f"target {name}: container_port must be an int")
            if t.get("fixture") is not None and t.get("fixture") not in FIXTURE_NAMES:
                problems.append(f"target {name}: unknown fixture {t.get('fixture')!r}")
        if kind == "fixture" and t.get("fixture") not in FIXTURE_NAMES:
            problems.append(f"target {name}: unknown fixture {t.get('fixture')!r}")

        if not is_loopback_host(t.get("host", "")) or "*" in str(t.get("host", "")):
            problems.append(f"target {name}: host {t.get('host')!r} is not loopback-only")
        port = t.get("port")
        if not isinstance(port, int) or not 1024 <= port <= 65535:
            problems.append(f"target {name}: port must be an int in 1024-65535")
        elif port in seen_ports:
            problems.append(f"target {name}: duplicate port {port}")
        else:
            seen_ports.add(port)

        path = (t.get("health") or {}).get("path")
        if not isinstance(path, str) or not path.startswith("/"):
            problems.append(f"target {name}: health.path must start with '/'")

        for cls in t.get("classes") or []:
            if cls not in vocab:
                problems.append(f"target {name}: class {cls!r} not in the class vocabulary")
            covered.add(cls)
        for cap in t.get("capabilities") or []:
            if not capability_exists(cap, graph):
                problems.append(f"target {name}: capability {cap!r} is unknown to wiring_graph")

    for cls in vocab:
        if cls in covered and cls in no_target:
            problems.append(f"class {cls}: has a target AND a no_target entry")
        if cls not in covered and cls not in no_target:
            problems.append(f"class {cls}: no target and no no_target reason")
    for cls in no_target:
        if cls not in vocab:
            problems.append(f"no_target {cls}: not in the class vocabulary")
    return sorted(problems)
