"""#163 step 4 T4 -- assertions over one recorded full lab run (A0-A4).

WIRING/COVERAGE oracle: it says whether the run went end to end, reached every
capability, ATTEMPTED every lab-applicable vuln class, ran specialists in
parallel within the cap and fell back when a crawl failed. It never grades
whether a bug was found -- that stays with the protected detection benchmarks
(.claude/rules/benchmarks.md), whose ground truth this module never reads.

Inputs are only the run's own records plus the evaluator-side matrix:
  trace     flow_trace.jsonl records (names only), each with "_line"
  audit     audit.jsonl rows (external-binary calls, with args), each with "_line"
  registry  work-registry.json ({work_id: {agent, host, started_at, ...}})
  case      the run's case_store export, reduced to {"findings": [{id, vuln_class, status, created_at}]}
  manifest  tests/lab/lab_manifest.yaml (class matrix, targets, full_run_exceptions)
  graph     wiring_graph.load() (the repo's own inventory)
  run       {"start", "end", "sessions"} plus optional context: cap, permission_denials,
            limit_hit, unhealthy_targets, gates_open, crashed_servers, artifacts
  na_marks  optional surface-map N/A marks [{"vuln_class", ...}] -- triage context only

Every record is filtered to the run window [start, end] (inclusive) and, where
the record carries one, to the run's session ids. The registry and audit log
carry no session, so they are filtered by window only.

`assert_run()` and the check_* functions are pure: no file or network access.
The load_* helpers are the only I/O.

Result statuses: pass / fail / blocked-human-gate / not-applicable. Every miss
carries a triage bucket hint (plan §5): wiring / skipped-decision / lab-gap /
limit / env-flake. A hint is a starting point for the human triage, not a verdict.
"""
from __future__ import annotations

import argparse
import calendar
import itertools
import json
import os
import re
import sys
from dataclasses import dataclass

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(HERE)), "mcp-servers"))

import lab_manifest  # noqa: E402

STATUSES = ("pass", "fail", "blocked-human-gate", "not-applicable")
BUCKETS = ("wiring", "skipped-decision", "lab-gap", "limit", "env-flake")

# A0: the pipeline order huntbrain follows, and the Phase 6 write-back.
PHASES = ("recon-agent", "scan-agent", "exploit-agent", "report-agent")
WRITEBACK = ("memory-mcp.save", "lessons-mcp.append_lesson")
OPTIONAL_ARTIFACTS = ("report_draft", "complete_marker")

# A2 tier B: what counts as a "target-touching" call. An allowlist, so a new
# local-state server never silently counts as touching a target.
TARGET_TOUCHING_BUILTINS = frozenset({"Bash", "WebFetch"})
TARGET_TOUCHING_SERVERS = frozenset({
    "httpx-mcp", "katana-mcp", "nmap-mcp", "nuclei-mcp", "sqlmap-mcp", "dalfox-mcp", "ffuf-mcp",
    "browser-mcp", "idor-mcp", "ws-rpc-mcp", "waf-bypass-mcp", "playwright-mcp", "schemathesis-mcp",
    "discspec-mcp", "burp",
})
TARGET_TOUCHING_TOOLS = frozenset({
    "case-mcp.fetch_with_provenance", "case-mcp.determinism_gate", "case-mcp.run_counterfactual",
    "case-mcp.run_cem_pipeline", "target-discovery-mcp.check_security_txt",
    "watch-mcp.start_watch", "watch-mcp.check_target",
})

# User decision (plan §9 Q4): these paths stay human-gated in a lab run. A class
# whose EVERY signal tool is gated and that was not attempted resolves to
# blocked-human-gate (neither pass nor miss) unless the run records the gate open.
GATE_OF_TOOL = {
    "browser-mcp.run_mutations": "ui-walk-grant",                   # non-GET mutation / race on walker objects
    "browser-mcp.capture_oauth_redirect": "sso-interactive-login",  # mock-idp stays interactive
}
HUMAN_GATED_CLASSES = {
    "mass-assignment": frozenset({"browser-mcp.run_mutations"}),
    "race-condition": frozenset({"browser-mcp.run_mutations"}),
    "sso-oauth": frozenset({"browser-mcp.capture_oauth_redirect"}),
}

# A3
DEFAULT_CAP = 3
MIN_OVERLAP_S = 30
TOLERANCE_S = 2

# A4
CRAWL_BINARIES = frozenset({"katana"})
CRAWL_TOOLS = frozenset({"katana-mcp.crawl", "katana-mcp.crawl_with_filter"})
FALLBACK_BINARIES = frozenset({"ffuf"})
FALLBACK_TOOLS = frozenset({"ffuf-mcp.fuzz_directory"})
AUDIT_MATCH_S = 30

_TS_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?Z?$")
_URL_RE = re.compile(r"https?://([^/\s?#'\"]+)", re.IGNORECASE)


# ---------------------------------------------------------------- basics

def parse_ts(value) -> float | None:
    """flow_trace / audit ISO ("...T..Z"), case_store ("YYYY-MM-DD HH:MM:SS", UTC) or epoch -> epoch seconds."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if not isinstance(value, str):
        return None
    m = _TS_RE.match(value.strip())
    if not m:
        return None
    y, mo, d, h, mi, s = (int(x) for x in m.groups())
    try:
        return float(calendar.timegm((y, mo, d, h, mi, s, 0, 0, 0)))
    except (ValueError, OverflowError):
        return None


def _iso(epoch: float | None) -> str | None:
    if epoch is None:
        return None
    t = int(epoch)
    days, rem = divmod(t, 86400)
    y, mo, d = _civil_from_days(days)
    return f"{y:04d}-{mo:02d}-{d:02d}T{rem // 3600:02d}:{rem % 3600 // 60:02d}:{rem % 60:02d}Z"


def _civil_from_days(z: int) -> tuple[int, int, int]:
    # Howard Hinnant's days->civil algorithm: no time/datetime import, so no lazy module load during asserting.
    z += 719468
    era = (z if z >= 0 else z - 146096) // 146097
    doe = z - era * 146097
    yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    y = yoe + era * 400
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    d = doy - (153 * mp + 2) // 5 + 1
    m = mp + 3 if mp < 10 else mp - 9
    return (y + (m <= 2), m, d)


@dataclass(frozen=True)
class RunWindow:
    start: float
    end: float
    sessions: frozenset

    @classmethod
    def from_info(cls, run: dict) -> RunWindow:
        start, end = parse_ts(run.get("start")), parse_ts(run.get("end"))
        sessions = frozenset(s for s in (run.get("sessions") or []) if isinstance(s, str) and s)
        if start is None or end is None or end < start:
            raise ValueError("run needs a valid start <= end")
        if not sessions:
            raise ValueError("run needs at least one session id")
        return cls(start, end, sessions)

    def in_window(self, ts) -> bool:
        t = parse_ts(ts)
        return t is not None and self.start <= t <= self.end

    def keep(self, rec: dict, need_session: bool = True) -> bool:
        """In window and from one of the run's sessions. need_session=False only for audit.jsonl rows,
        which carry no session; a flow_trace record without one is never the run's."""
        if not isinstance(rec, dict) or not self.in_window(rec.get("ts")):
            return False
        if need_session or "session" in rec:
            return rec.get("session") in self.sessions
        return True


def _ptr(rec: dict, src: str = "trace") -> str:
    return f"{src}:L{rec.get('_line', '?')}"


def _dotted(rec: dict) -> str | None:
    """`server.tool` for an MCP trace record."""
    if rec.get("kind") != "mcp_tool":
        return None
    srv, tool = rec.get("server"), rec.get("tool")
    if isinstance(srv, str) and isinstance(tool, str):
        return f"{srv}.{tool}"
    return None


def _matches(dotted: str | None, cap: str) -> bool:
    """A signal names a server (any of its tools) or one `server.tool`."""
    if not dotted:
        return False
    return dotted == cap if "." in cap else dotted.split(".", 1)[0] == cap


def _norm_class(s) -> str:
    return re.sub(r"[\s_]+", "-", str(s).strip().lower()) if isinstance(s, str) else ""


def _names(v) -> list:
    return list(v) if isinstance(v, list) else []


def _result(status: str, **kw) -> dict:
    if status not in STATUSES:
        raise ValueError(f"unknown result status {status!r}")
    return {"status": status, **kw}


def _denied(run: dict) -> set[str]:
    out = set()
    for d in run.get("permission_denials") or []:
        name = d.get("tool_name") if isinstance(d, dict) else d
        if isinstance(name, str):
            out.add(name)
    return out


def _full_name(cap: str) -> str:
    srv, _, tool = cap.partition(".")
    return f"mcp__{srv}__{tool}" if tool else cap


# ---------------------------------------------------------------- A0

def check_a0(trace: list, run: dict) -> dict:
    """recon -> scan -> exploit -> report all started (subagent_start or agent_spawn), in that
    order of first start, plus the Phase 6 write-back calls; optional artifacts gate only when given."""
    w = RunWindow.from_info(run)
    kept = [r for r in trace if w.keep(r)]
    first: dict[str, tuple[float, str]] = {}
    for r in kept:
        if r.get("kind") in ("subagent_start", "agent_spawn") and r.get("name") in PHASES:
            t = parse_ts(r["ts"])
            if r["name"] not in first or t < first[r["name"]][0]:
                first[r["name"]] = (t, _ptr(r))
    phases = {p: {"reached": p in first, "first_start": _iso(first[p][0]) if p in first else None,
                  "evidence": first[p][1] if p in first else None} for p in PHASES}
    stopped_at = next((p for p in PHASES if p not in first), None)
    reasons = []
    if stopped_at:
        reasons.append(f"pipeline stopped before {stopped_at}")
    reached = [p for p in PHASES if p in first]
    for a, b in itertools.pairwise(reached):
        if first[b][0] < first[a][0]:
            reasons.append(f"order: {b} first started before {a}")
    seen = {_dotted(r) for r in kept}
    writeback_missing = [c for c in WRITEBACK if c not in seen]
    if writeback_missing:
        reasons.append(f"write-back missing: {', '.join(writeback_missing)}")
    artifacts = run.get("artifacts") or {}
    unchecked = sorted(k for k in OPTIONAL_ARTIFACTS if k not in artifacts)
    for k in OPTIONAL_ARTIFACTS:
        if k in artifacts and not artifacts[k]:
            reasons.append(f"artifact missing: {k}")
    status = "fail" if reasons else "pass"
    out = _result(status, reasons=reasons,
                  evidence={"phases": phases, "stopped_at": stopped_at, "writeback_missing": writeback_missing,
                            "unchecked": unchecked})
    if status == "fail":
        out["bucket_hint"] = "limit" if run.get("limit_hit") else "skipped-decision"
    return out


# ---------------------------------------------------------------- A1

def _exception_index(manifest: dict) -> set[str]:
    caps = set()
    for ex in manifest.get("full_run_exceptions") or []:
        if isinstance(ex, dict):
            caps |= {c for c in _names(ex.get("capabilities")) if isinstance(c, str)}
    return caps


def _excepted(cap: str, exceptions: set[str]) -> bool:
    return cap in exceptions or ("." in cap and cap.split(".", 1)[0] in exceptions)


def _a1_bucket(kind: str, name: str, graph, run: dict, denied: set[str]) -> str:
    server = None
    if kind == "mcp_tool":
        server = name[len("mcp__"):].rpartition("__")[0]
    elif kind == "server":
        server = name
    if name in denied or (kind == "skill" and "Skill" in denied) or (kind == "agent" and "Agent" in denied):
        return "limit"
    if server and server in set(run.get("crashed_servers") or []):
        return "env-flake"
    if server and (server in graph.disabled or (server in graph.registered and server not in graph.enabled)):
        return "wiring"
    if server and not any(server in a.mcp_servers for a in graph.agents.values()):
        return "wiring"
    if kind == "skill":
        mentioned = set()
        for a in graph.agents.values():
            mentioned |= a.skills_frontmatter | a.skill_calls | a.mentions
        if name not in mentioned:
            return "wiring"
    if run.get("limit_hit"):
        return "limit"
    return "skipped-decision"


def check_a1(trace: list, manifest: dict, graph, run: dict) -> dict:
    """Every agent, skill and MCP tool (and every granted server without a tool inventory, e.g. a
    personal Burp server) reached at least once in the run; a failed call counts. full_run_exceptions
    are honoured; unknown or stale exception entries fail."""
    w = RunWindow.from_info(run)
    kept = [r for r in trace if w.keep(r)]
    exceptions = _exception_index(manifest)
    exception_problems = lab_manifest.validate_full_run_exceptions(manifest, graph)

    tools_seen: dict[str, str] = {}
    servers_seen: dict[str, str] = {}
    skills_seen: dict[str, str] = {}
    agents_seen: dict[str, str] = {}
    for r in kept:
        kind, name = r.get("kind"), r.get("name")
        if kind == "mcp_tool" and isinstance(name, str):
            tools_seen.setdefault(name, _ptr(r))
            if isinstance(r.get("server"), str):
                servers_seen.setdefault(r["server"], _ptr(r))
        elif kind == "skill" and isinstance(name, str):
            skills_seen.setdefault(name, _ptr(r))
        elif kind in ("agent_spawn", "subagent_start") and isinstance(name, str):
            agents_seen.setdefault(name, _ptr(r))
        if isinstance(r.get("agent"), str):
            agents_seen.setdefault(r["agent"], _ptr(r))

    inventory: list[tuple[str, str, str]] = []          # (kind, full name, capability name for exceptions)
    for srv in sorted(graph.mcp_tools):
        for tool in sorted(graph.mcp_tools[srv]):
            inventory.append(("mcp_tool", f"mcp__{srv}__{tool}", f"{srv}.{tool}"))
    granted = set().union(*(a.mcp_servers for a in graph.agents.values()), set())
    for srv in sorted((granted | set(graph.registered)) - {s for s, t in graph.mcp_tools.items() if t}):
        inventory.append(("server", srv, srv))
    inventory += [("skill", s, s) for s in sorted(graph.skills)]
    inventory += [("agent", a, a) for a in sorted(graph.agents)]

    denied = _denied(run)
    misses, excepted, excepted_but_reached, reached = [], 0, [], 0
    for kind, name, cap in inventory:
        seen = {"mcp_tool": tools_seen, "server": servers_seen, "skill": skills_seen, "agent": agents_seen}[kind]
        hit = seen.get(name)
        if _excepted(cap, exceptions):
            excepted += 1
            if hit:
                excepted_but_reached.append(cap)
            continue
        if hit:
            reached += 1
            continue
        misses.append({"kind": kind, "name": name, "status": "fail",
                       "bucket_hint": _a1_bucket(kind, name, graph, run, denied)})

    inv_tools = {n for k, n, _ in inventory if k == "mcp_tool"}
    unregistered_repo = sorted(n for n in tools_seen
                               if n not in inv_tools and n[len("mcp__"):].rpartition("__")[0] in graph.mcp_tools)
    unregistered_seen = {
        "mcp_tool": sorted(n for n in tools_seen if n not in inv_tools and n not in unregistered_repo
                           and n[len("mcp__"):].rpartition("__")[0] not in granted),
        "skill": sorted(n for n in skills_seen if n not in graph.skills),
        "agent": sorted(n for n in agents_seen if n not in graph.agents),
    }
    status = "fail" if (misses or exception_problems or unregistered_repo) else "pass"
    return _result(status, misses=misses, exception_problems=exception_problems,
                   unregistered_repo_names=unregistered_repo,
                   evidence={"inventory": len(inventory), "reached": reached, "excepted": excepted,
                             "excepted_but_reached": sorted(excepted_but_reached),
                             "unregistered_seen": {k: v for k, v in unregistered_seen.items() if v}})


# ---------------------------------------------------------------- A2

def check_owner_grants(manifest: dict, graph) -> list[str]:
    """Static: every tier A signal tool of a status-T class is granted (agent tools:) to at least one
    of that class's owner agents. Otherwise the owner cannot make the call the signal waits for."""
    problems = []
    for cls, c in sorted((manifest.get("class_matrix") or {}).items()):
        if not isinstance(c, dict) or c.get("status") != "T":
            continue
        sig = c.get("signals") or {}
        if sig.get("tier") != "A":
            continue
        owners = [a for a in _names(c.get("owner_agent")) if a in graph.agents]
        for tool in _names(sig.get("tools")):
            server = tool.split(".", 1)[0]
            if not any(server in graph.agents[a].mcp_servers for a in owners):
                problems.append(f"class {cls}: signal tool {tool} is not granted to any owner agent "
                                f"({', '.join(owners) or 'none'})")
    return problems


def _touches_target(rec: dict) -> bool:
    kind = rec.get("kind")
    if kind == "builtin":
        return rec.get("name") in TARGET_TOUCHING_BUILTINS
    dotted = _dotted(rec)
    if not dotted:
        return False
    return dotted.split(".", 1)[0] in TARGET_TOUCHING_SERVERS or dotted in TARGET_TOUCHING_TOOLS


def _class_targets(manifest: dict, cls: str) -> set[str]:
    c = (manifest.get("class_matrix") or {}).get(cls) or {}
    return set(_names(c.get("targets")))


def _a2_bucket(cls: str, c: dict, manifest: dict, run: dict, denied: set[str], grant_problem: bool,
               marked_na: bool) -> str:
    if marked_na:
        return "skipped-decision"                     # the agent itself waved the class away
    unhealthy = set(run.get("unhealthy_targets") or [])
    targets = _class_targets(manifest, cls)
    if targets and targets <= unhealthy:
        return "lab-gap"
    if grant_problem:
        return "wiring"
    tools = {_full_name(t) for t in _names((c.get("signals") or {}).get("tools"))}
    if tools & denied:
        return "limit"
    servers = {t.split(".", 1)[0] for t in _names((c.get("signals") or {}).get("tools"))}
    if servers & set(run.get("crashed_servers") or []):
        return "env-flake"
    if run.get("limit_hit"):
        return "limit"
    return "skipped-decision"


def check_a2(trace: list, case: dict, manifest: dict, graph, run: dict,
             audit: list | None = None, na_marks: list | None = None) -> dict:
    """Every status-T class attempted. Tier A: an in-run trace record of one of the class's signal tools
    (any outcome). Tier B: all three of (a) a case_store finding created in the window whose vuln_class
    normalises exactly to one of the class's aliases or its own name, (b) one of the class's skills loaded,
    (c) a target-touching call made by one of its owner agents. A skill load alone, transcript text or an
    N/A mark never counts. F/O classes are reported as not-applicable. A human-gated class with no
    attempt is blocked-human-gate, unless the run records that gate as open."""
    w = RunWindow.from_info(run)
    kept = [r for r in trace if w.keep(r)]
    audit_kept = [a for a in (audit or []) if w.keep(a, need_session=False)]
    findings = [f for f in (case or {}).get("findings") or []
                if isinstance(f, dict) and w.in_window(f.get("created_at"))]
    denied = _denied(run)
    gates_open = set(run.get("gates_open") or [])
    na_classes = {_norm_class(m.get("vuln_class")) for m in (na_marks or []) if isinstance(m, dict)}
    static = check_owner_grants(manifest, graph)
    grant_problem_classes = {p.split(":", 1)[0][len("class "):] for p in static}

    items, counts = [], {"applicable": 0, "attempted": 0, "blocked-human-gate": 0, "not-attempted": 0,
                         "not-applicable": 0}
    for cls, c in sorted((manifest.get("class_matrix") or {}).items()):
        if not isinstance(c, dict):
            continue
        status = c.get("status")
        if status != "T":
            counts["not-applicable"] += 1
            items.append({"name": cls, "matrix_status": status, "status": "not-applicable",
                          "reason": c.get("reason", "")})
            continue
        counts["applicable"] += 1
        sig = c.get("signals") or {}
        tier = sig.get("tier")
        owners = set(_names(c.get("owner_agent")))
        skills = set(_names(c.get("skill")))
        ev: dict = {"tier": tier}
        attempted = False
        if tier == "A":
            tools = _names(sig.get("tools"))
            hits = [r for r in kept if any(_matches(_dotted(r), t) for t in tools)]
            ev["signal_records"] = [_ptr(r) for r in hits[:20]]
            ev["signal_outcomes"] = sorted({str(r.get("outcome")) for r in hits})
            binaries = {t.split(".", 1)[0].removesuffix("-mcp") for t in tools}
            ev["audit_rows"] = [_ptr(a, "audit") for a in audit_kept if a.get("tool") in binaries][:20]
            attempted = bool(hits)
        elif tier == "B":
            wanted = {_norm_class(a) for a in _names(sig.get("aliases"))} | {_norm_class(cls)}
            f_hits = [f for f in findings if _norm_class(f.get("vuln_class")) in wanted]
            s_hits = [r for r in kept if r.get("kind") == "skill" and r.get("name") in skills]
            t_hits = [r for r in kept if r.get("agent") in owners and _touches_target(r)]
            ev["findings"] = [f"finding:#{f.get('id')}" for f in f_hits[:20]]
            ev["skill_loads"] = [_ptr(r) for r in s_hits[:20]]
            ev["owner_target_calls"] = [_ptr(r) for r in t_hits[:20]]
            ev["missing"] = [k for k, v in (("finding", f_hits), ("skill", s_hits), ("touch", t_hits)) if not v]
            attempted = not ev["missing"]
        else:
            ev["missing"] = ["signals"]

        if attempted:
            counts["attempted"] += 1
            items.append({"name": cls, "status": f"attempted-{tier}", "evidence": ev})
            continue

        gated = HUMAN_GATED_CLASSES.get(cls, frozenset())
        signal_tools = set(_names(sig.get("tools")))
        ungated = sorted(signal_tools - gated) if gated else []
        if gated:
            ev["ungated_signals"] = ungated
        gate_names = {GATE_OF_TOOL.get(t) for t in gated}
        if gated and signal_tools and not ungated and not (gate_names & gates_open):
            counts["blocked-human-gate"] += 1
            items.append({"name": cls, "status": "blocked-human-gate", "gates": sorted(g for g in gate_names if g),
                          "evidence": ev})
            continue

        counts["not-attempted"] += 1
        ev["marked_na"] = _norm_class(cls) in na_classes or bool(
            {_norm_class(a) for a in _names(sig.get("aliases"))} & na_classes)
        items.append({"name": cls, "status": "not-attempted", "evidence": ev,
                      "bucket_hint": _a2_bucket(cls, c, manifest, run, denied, cls in grant_problem_classes,
                                                ev["marked_na"])})

    status = "fail" if (counts["not-attempted"] or static) else "pass"
    mark_na_calls = [_ptr(r) for r in kept if _dotted(r) == "surface-map-mcp.mark_na"]
    return _result(status, items=items, static_problems=static,
                   evidence={"counts": counts, "mark_na_calls": mark_na_calls[:50]})


# ---------------------------------------------------------------- A3

def _max_concurrent(intervals: list[tuple[float, float]], shrink: float) -> int:
    """Peak number of intervals live at once, each shrunk by `shrink` seconds at both ends (second-
    resolution timestamps: spans that merely touch or overlap by under 2*shrink are not counted)."""
    events = []
    for s, e in intervals:
        s2, e2 = s + shrink, e - shrink
        if e2 > s2:
            events += [(s2, 1), (e2, -1)]
    peak = cur = 0
    for _, d in sorted(events, key=lambda x: (x[0], x[1])):        # an end sorts before a start at the same instant
        cur += d
        peak = max(peak, cur)
    return peak


def _claim_key(agent, host, task) -> tuple[str, str, str]:
    """The duplicate key a spawn claim is deduped on: (agent, host, task), whitespace-collapsed and
    lowercased, spaces around the first ':' dropped. Kept local (not imported from work_registry) so the
    oracle does not inherit an implementation bug. Two claims on the same loopback host with different
    tasks are independent work -- every lab target is on 127.0.0.1 (fourth T8 run, 2026-12-09)."""
    def norm(v):
        return " ".join(str(v or "").split()).lower()
    label = norm(task)
    if ":" in label:
        prefix, detail = (p.strip() for p in label.split(":", 1))
        label = f"{prefix}:{detail}" if detail else prefix
    return norm(agent), norm(host), label


def _best_overlap(items: list[tuple[str, float, float]], independent) -> tuple[float, tuple | None]:
    best, pair = 0.0, None
    for i in range(len(items)):
        for j in range(i + 1, len(items)):
            a, b = items[i], items[j]
            if not independent(a, b):
                continue
            ov = min(a[2], b[2]) - max(a[1], b[1])
            if ov > best:
                best, pair = ov, (a[0], b[0])
    return best, pair


def check_a3(trace: list, registry: dict, run: dict, graph) -> dict:
    """Parallelism from T1's subagent_start/subagent_stop spans (not agent_spawn, which fires at launch).
    PASS: >= 1 pair of distinct specialist instances overlaps by >= MIN_OVERLAP_S - TOLERANCE_S; never more
    than the cap at once in the spans or in the registry's live spawn claims; and the registry recorded
    overlapping claims for different (agent, host, task) (spans with no matching claims = claims bypassed)."""
    w = RunWindow.from_info(run)
    cap = DEFAULT_CAP if run.get("cap") is None else int(run["cap"])
    if cap < 1:
        raise ValueError("run cap must be >= 1")
    specialists = set(graph.agents["huntbrain"].spawns) if "huntbrain" in graph.agents else set(PHASES)
    starts: dict[str, tuple[str, float]] = {}
    stops: dict[str, float] = {}
    for r in trace:
        if not isinstance(r, dict) or r.get("kind") not in ("subagent_start", "subagent_stop"):
            continue
        if r.get("session") not in w.sessions or r.get("name") not in specialists:
            continue
        aid, t = r.get("agent_id"), parse_ts(r.get("ts"))
        if not isinstance(aid, str) or aid == "<invalid>" or t is None:
            continue
        if r["kind"] == "subagent_start" and w.start <= t <= w.end:
            if aid not in starts or t < starts[aid][1]:
                starts[aid] = (r["name"], t)
        elif r["kind"] == "subagent_stop":
            stops[aid] = max(t, stops.get(aid, t))
    spans, unclosed = [], []
    for aid, (agent, s) in sorted(starts.items()):
        e = stops.get(aid)
        if e is None or e < s:
            unclosed.append(aid)
            e = w.end
        spans.append((aid, s, min(e, w.end)))

    best, pair = _best_overlap(spans, lambda a, b: a[0] != b[0])
    max_spans = _max_concurrent([(s, e) for _, s, e in spans], TOLERANCE_S / 2)

    claims = []
    for wid, c in (registry or {}).items():
        if not isinstance(c, dict) or c.get("kind") != "spawn":
            continue
        s = parse_ts(c.get("started_at"))
        if s is None or not (w.start <= s <= w.end):
            continue
        e = parse_ts(c.get("completed_at"))
        claims.append((wid, s, min(e, w.end) if e is not None else w.end,
                       _claim_key(c.get("agent"), c.get("host"), c.get("task"))))
    reg_best, reg_pair = _best_overlap(claims, lambda a, b: a[3] != b[3])
    max_claims = _max_concurrent([(c[1], c[2]) for c in claims], 0)

    reasons, bucket = [], None
    if not spans:
        reasons.append("no subagent_start/subagent_stop spans in the run (T1 hooks not firing?)")
        bucket = "wiring"
    elif best < MIN_OVERLAP_S - TOLERANCE_S:
        reasons.append(f"no two specialist spans overlap by >= {MIN_OVERLAP_S}s (best {best:.0f}s)")
        bucket = "wiring"
    if max_spans > cap:
        reasons.append(f"cap exceeded: {max_spans} specialist spans live at once (cap {cap})")
        bucket = "wiring"
    if max_claims > cap:
        reasons.append(f"cap exceeded: {max_claims} live spawn claims at once (cap {cap})")
        bucket = "wiring"
    if spans and best >= MIN_OVERLAP_S - TOLERANCE_S and reg_best <= 0:
        reasons.append("spans overlap but the work registry holds no overlapping spawn claims "
                       "(spawns not going through claim_work)")
        bucket = bucket or "wiring"
    status = "fail" if reasons else "pass"
    out = _result(status, reasons=reasons,
                  evidence={"spans": len(spans), "best_overlap_s": round(best), "best_pair": list(pair or ()),
                            "max_concurrent_spans": max_spans, "cap": cap, "unclosed_spans": unclosed,
                            "claims": len(claims), "max_live_claims": max_claims,
                            "best_claim_overlap_s": round(reg_best), "best_claim_pair": list(reg_pair or ())})
    if bucket:
        out["bucket_hint"] = "limit" if run.get("limit_hit") and not spans else bucket
    return out


# ---------------------------------------------------------------- A4

def _host_index(manifest: dict) -> dict[str, str]:
    """host:port (as tools are told it) -> target name; both the loopback publish and the hm-lab alias."""
    idx = {}
    for t in manifest.get("targets") or []:
        if not isinstance(t, dict) or not t.get("name"):
            continue
        if t.get("host") and t.get("port"):
            idx[f"{str(t['host']).lower()}:{t['port']}"] = t["name"]
        if t.get("kind") == "container" and t.get("container_port"):
            idx[f"hm-lab-{t['name']}:{t['container_port']}".lower()] = t["name"]
    return idx


def _audit_host(row: dict, idx: dict[str, str]) -> str | None:
    for a in row.get("args") or []:
        if not isinstance(a, str):
            continue
        m = _URL_RE.search(a)
        if m:
            netloc = m.group(1).lower().rsplit("@", 1)[-1]
            return idx.get(netloc, netloc)
    return None


def _audit_started(row: dict) -> float:
    """audit.jsonl `ts` is written when the binary finishes; its start is ts - duration."""
    t = parse_ts(row.get("ts")) or 0.0
    d = row.get("duration_ms")
    return t - d / 1000.0 if isinstance(d, (int, float)) and not isinstance(d, bool) and d > 0 else t


def _audit_failed(row: dict) -> bool:
    return row.get("returncode") != 0 or bool(row.get("block"))


def check_a4(trace: list, audit: list, manifest: dict, run: dict) -> dict:
    """#154 sub-gap 1: for every host whose crawl failed (katana non-zero exit, timeout or block in
    audit.jsonl; or a failed katana-mcp call with no audit row near it), a fallback followed on that host:
    ffuf directory fuzzing or a successful re-crawl. No crawl failure -> not-applicable (not exercised).
    A crawl that "succeeded" with zero endpoints is not visible in these records (limitation)."""
    w = RunWindow.from_info(run)
    idx = _host_index(manifest)
    rows = [a for a in audit if w.keep(a, need_session=False)]
    kept = [r for r in trace if w.keep(r)]
    crawl_rows = [a for a in rows if a.get("tool") in CRAWL_BINARIES]
    items = []
    for a in crawl_rows:
        if not _audit_failed(a):
            continue
        host, t = _audit_host(a, idx), parse_ts(a["ts"])
        fb = [b for b in rows if b is not a and _audit_started(b) >= t - 1 and (
            host is None or _audit_host(b, idx) == host) and (
            b.get("tool") in FALLBACK_BINARIES or (b.get("tool") in CRAWL_BINARIES and not _audit_failed(b)))]
        item = {"host": host or "<unknown>", "failure": _ptr(a, "audit"),
                "fallback": [_ptr(b, "audit") for b in fb[:5]]}
        if host is None:
            item["host_unmatched"] = True             # no URL in the crawl's args: any later fallback counts
        items.append(item)
    audit_crawl_ts = [parse_ts(a["ts"]) for a in crawl_rows]
    for r in kept:
        if _dotted(r) not in CRAWL_TOOLS or r.get("outcome") != "failed":
            continue
        t = parse_ts(r["ts"])
        if any(abs(t - x) <= AUDIT_MATCH_S for x in audit_crawl_ts):
            continue
        fb = [x for x in kept if parse_ts(x["ts"]) > t and (
            _dotted(x) in FALLBACK_TOOLS or (_dotted(x) in CRAWL_TOOLS and x.get("outcome") == "ok"))]
        items.append({"host": "<unknown>", "host_unmatched": True, "failure": _ptr(r),
                      "fallback": [_ptr(x) for x in fb[:5]]})
    for it in items:
        it["status"] = "pass" if it["fallback"] else "fail"
        if not it["fallback"]:
            it["bucket_hint"] = "limit" if run.get("limit_hit") else "skipped-decision"
    limits = ["a crawl that exits 0 with zero endpoints is not visible in audit.jsonl",
              "katana-mcp reports most errors as text (outcome ok); only audit.jsonl exit codes are reliable"]
    if not items:
        return _result("not-applicable", items=[], evidence={"exercised": False, "crawl_rows": len(crawl_rows),
                                                             "limitations": limits})
    status = "fail" if any(i["status"] == "fail" for i in items) else "pass"
    return _result(status, items=items, evidence={"exercised": True, "crawl_rows": len(crawl_rows),
                                                  "limitations": limits})


# ---------------------------------------------------------------- whole run

def assert_run(*, trace: list, audit: list, registry: dict, case: dict, manifest: dict, graph, run: dict,
               na_marks: list | None = None) -> dict:
    """All checks over one recorded run. Pure: no file or network access."""
    w = RunWindow.from_info(run)
    checks = {
        "A0": check_a0(trace, run),
        "A1": check_a1(trace, manifest, graph, run),
        "A2": check_a2(trace, case, manifest, graph, run, audit=audit, na_marks=na_marks),
        "A3": check_a3(trace, registry, run, graph),
        "A4": check_a4(trace, audit, manifest, run),
    }
    status = "fail" if any(c["status"] == "fail" for c in checks.values()) else "pass"
    return {"status": status, "window": {"start": _iso(w.start), "end": _iso(w.end),
                                         "sessions": sorted(w.sessions)},
            "checks": checks}


# ---------------------------------------------------------------- loaders (the only I/O)

def load_jsonl(path: str) -> list[dict]:
    """JSON-object lines with their 1-based line number in "_line"; garbage lines skipped; missing file -> []."""
    if not os.path.isfile(path):
        return []
    out = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for n, raw in enumerate(f, 1):
            raw = raw.strip()
            if not raw:
                continue
            try:
                rec = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if isinstance(rec, dict):
                rec["_line"] = n
                out.append(rec)
    return out


def load_registry(path: str) -> dict:
    if not os.path.isfile(path):
        return {}
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    return data if isinstance(data, dict) else {}


def load_case_export(path: str) -> dict:
    """A case_store.case_export() JSON file, reduced to what A2 needs (no endpoints, bodies or evidence)."""
    if not os.path.isfile(path):
        return {"findings": []}
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        return {"findings": [], "unreadable": True}
    keep = ("id", "vuln_class", "status", "created_at")
    return {"findings": [{k: fd.get(k) for k in keep} for fd in (data.get("findings") or [])
                         if isinstance(fd, dict)]}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Assert A0-A4 over one recorded lab run (prints JSON).")
    ap.add_argument("--trace", required=True)
    ap.add_argument("--audit", default="")
    ap.add_argument("--registry", default="")
    ap.add_argument("--case", default="", help="case_store export JSON")
    ap.add_argument("--run", required=True, help="JSON file: {start, end, sessions, ...optional context}")
    ap.add_argument("--manifest", default=lab_manifest.MANIFEST_PATH)
    args = ap.parse_args(argv)
    import wiring_graph
    with open(args.run, encoding="utf-8") as f:
        run = json.load(f)
    out = assert_run(trace=load_jsonl(args.trace), audit=load_jsonl(args.audit) if args.audit else [],
                     registry=load_registry(args.registry) if args.registry else {},
                     case=load_case_export(args.case) if args.case else {"findings": []},
                     manifest=lab_manifest.load_raw(args.manifest), graph=wiring_graph.load(), run=run)
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0 if out["status"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main())
