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


STATUSES = {"T", "F", "O"}
TIERS = {"A", "B"}
_RETIRED_KEYS = ("classes", "no_target")


def _text(v) -> str:
    return v.strip() if isinstance(v, str) else ""


def _names(v) -> list:
    return list(v) if isinstance(v, list) else []


def validate_matrix(data: dict, graph) -> list[str]:
    """The vuln-class matrix: a status per class; T needs a target that agrees
    with the targets' own `classes` lists; F/O need a reason; every tool, skill
    and agent named must exist in wiring_graph; the attempt signal is well formed."""
    problems: list[str] = []
    for key in _RETIRED_KEYS:
        if key in data:
            problems.append(f"{key}: retired key, use class_matrix")
    matrix = data.get("class_matrix")
    if not isinstance(matrix, dict) or not matrix:
        return problems + ["class_matrix: missing or empty"]
    target_names = {t.get("name") for t in data.get("targets") or []}
    claimed: dict[str, set[str]] = {}
    for t in data.get("targets") or []:
        for cls in t.get("classes") or []:
            claimed.setdefault(cls, set()).add(t.get("name"))

    for cls, c in matrix.items():
        tag = f"class {cls}"
        if not isinstance(c, dict):
            problems.append(f"{tag}: record must be a mapping")
            continue
        status = c.get("status")
        if status not in STATUSES:
            problems.append(f"{tag}: status must be one of {sorted(STATUSES)}")
        listed = set(_names(c.get("targets")))
        if status == "T":
            if not listed:
                problems.append(f"{tag}: status T but no target")
            for n in sorted(listed - target_names):
                problems.append(f"{tag}: target {n!r} is not in the lab manifest")
            for n in sorted((listed & target_names) - claimed.get(cls, set())):
                problems.append(f"{tag}: target {n!r} does not list this class in its own classes")
            for n in sorted(claimed.get(cls, set()) - listed):
                problems.append(f"{tag}: target {n!r} lists the class but the matrix does not")
        elif status in ("F", "O"):
            if not _text(c.get("reason")):
                problems.append(f"{tag}: status {status} needs a reason")
            if listed or claimed.get(cls):
                problems.append(f"{tag}: status {status} must not have a target")

        agents, skills = _names(c.get("owner_agent")), _names(c.get("skill"))
        for a in agents:
            if a not in graph.agents:
                problems.append(f"{tag}: owner_agent {a!r} is unknown to wiring_graph")
        for k in skills:
            if k not in graph.skills:
                problems.append(f"{tag}: skill {k!r} is unknown to wiring_graph")

        if status == "O":
            continue                                   # no attempt signal is asked of an out-of-scope class
        sig = c.get("signals")
        tier = sig.get("tier") if isinstance(sig, dict) else None
        if tier not in TIERS:
            problems.append(f"{tag}: signals.tier must be A or B")
            continue
        tools, aliases = _names(sig.get("tools")), _names(sig.get("aliases"))
        for tool in tools:
            if not capability_exists(tool, graph):
                problems.append(f"{tag}: signal tool {tool!r} is unknown to wiring_graph")
        if tier == "A" and not tools:
            problems.append(f"{tag}: tier A signal needs at least one tool")
        if tier == "B":
            if not [a for a in aliases if _text(a)]:
                problems.append(f"{tag}: tier B signal needs at least one alias")
            if not skills:
                problems.append(f"{tag}: tier B signal needs an owning skill")
            if not agents:
                problems.append(f"{tag}: tier B signal needs an owner agent")
    return problems


def _target_class_ties(data: dict) -> tuple[set[str], set[str]]:
    """(capabilities a target class must USE, servers they belong to): tier A
    signal tools and the owning skills of every status-T class."""
    used: set[str] = set()
    for c in (data.get("class_matrix") or {}).values():
        if isinstance(c, dict) and c.get("status") == "T":
            used |= set(_names((c.get("signals") or {}).get("tools")))
            used |= set(_names(c.get("skill")))
    return used, {u.split(".", 1)[0] for u in used if "." in u}


def validate_full_run_exceptions(data: dict, graph) -> list[str]:
    """Capabilities the full run may legitimately never reach. Each group needs a
    reason; a name must exist; and an entry is stale when it is listed twice, is
    redundant under an excepted server, or is something a status-T class must use."""
    problems: list[str] = []
    entries = data.get("full_run_exceptions")
    if not isinstance(entries, list) or not entries:
        return ["full_run_exceptions: missing or empty"]
    used, _ = _target_class_ties(data)
    seen: set[str] = set()
    for i, ex in enumerate(entries):
        tag = f"full_run_exceptions[{i}]"
        ex = ex if isinstance(ex, dict) else {}
        if not _text(ex.get("reason")):
            problems.append(f"{tag}: missing reason")
        caps = _names(ex.get("capabilities"))
        if not caps:
            problems.append(f"{tag}: capabilities is empty")
        for cap in caps:
            if cap in seen:
                problems.append(f"exception {cap!r}: listed twice")
            seen.add(cap)
            if not capability_exists(cap, graph):
                problems.append(f"exception {cap!r}: unknown to wiring_graph (stale)")
            if cap in used:
                problems.append(f"exception {cap!r}: a target class must use it, so the exception is stale")
            elif "." not in cap and any(u.split(".", 1)[0] == cap for u in used):
                problems.append(f"exception {cap!r}: a target class must use one of its tools, so the exception is stale")
    for cap in sorted(seen):
        if "." in cap and cap.split(".", 1)[0] in seen:
            problems.append(f"exception {cap!r}: its whole server is already excepted, so the entry is stale")
    return problems


def validate(data: dict, graph) -> list[str]:
    problems: list[str] = []
    vocab = list((data.get("class_matrix") or {}).keys())
    targets = data.get("targets") or []
    seen_names: set[str] = set()
    seen_ports: set[int] = set()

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
        for cap in t.get("capabilities") or []:
            if not capability_exists(cap, graph):
                problems.append(f"target {name}: capability {cap!r} is unknown to wiring_graph")

    problems += validate_matrix(data, graph)
    problems += validate_full_run_exceptions(data, graph)
    return sorted(problems)
