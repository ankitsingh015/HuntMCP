"""#163 step 4 T4 -- the full lab run's assertions (A0-A4) over recorded run files.

Wiring/coverage oracle only: it says whether capabilities were REACHED and vuln
classes ATTEMPTED, never whether anything was found. It is separate from the
protected detection benchmarks and takes no answer-key input. Every case here is
synthetic: a tiny wiring graph, a tiny manifest and hand-written trace/audit/
registry/case records.
"""
import copy
import inspect
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests", "lab"))

import lab_manifest  # noqa: E402
import lab_run_assert as lra  # noqa: E402
import wiring_graph  # noqa: E402
from wiring_graph import AgentInfo, Graph  # noqa: E402

START, END = "2026-12-05T10:00:00Z", "2026-12-05T12:00:00Z"
SESSION = "s1"


# ---------------------------------------------------------------- fixtures

def make_graph():
    agents = {
        "huntbrain": AgentInfo(file="a/huntbrain.md", mcp_servers={"memory-mcp", "lessons-mcp", "case-mcp"},
                               spawns={"recon-agent", "scan-agent", "exploit-agent", "report-agent", "chain-planner"}),
        "recon-agent": AgentInfo(file="a/recon.md", mcp_servers={"katana-mcp", "surface-map-mcp"},
                                 skills_frontmatter={"reconnaissance"}),
        "scan-agent": AgentInfo(file="a/scan.md", mcp_servers={"sqlmap-mcp", "ffuf-mcp"},
                                skills_frontmatter={"injection-and-rce"}),
        "exploit-agent": AgentInfo(file="a/exploit.md", mcp_servers={"idor-mcp", "browser-mcp", "case-mcp", "burp"},
                                   skills_frontmatter={"access-control-and-idor", "auth-and-session"}),
        "chain-planner": AgentInfo(file="a/chain.md"),
        "report-agent": AgentInfo(file="a/report.md", mcp_servers={"case-mcp"}),
    }
    tools = {
        "sqlmap-mcp": {"test_injection", "list_scans"},
        "idor-mcp": {"sweep_idor"},
        "browser-mcp": {"run_mutations", "capture_oauth_redirect", "run_teardown"},
        "katana-mcp": {"crawl"},
        "ffuf-mcp": {"fuzz_directory"},
        "surface-map-mcp": {"mark_na"},
        "memory-mcp": {"save"},
        "lessons-mcp": {"append_lesson"},
        "case-mcp": {"create_finding", "run_counterfactual"},
        "opt-mcp": {"probe"},
    }
    registered = {s: f"mcp-servers/{s}/server.py" for s in tools}
    return Graph(root="/nonexistent", registered=registered, server_dirs=set(tools),
                 enabled=set(tools) - {"opt-mcp"}, disabled={"opt-mcp"}, mcp_tools=tools, agents=agents,
                 skills={"reconnaissance", "injection-and-rce", "access-control-and-idor", "auth-and-session"},
                 commands={})


def make_manifest():
    return {
        "class_matrix": {
            "sqli": {"status": "T", "owner_agent": ["scan-agent"], "skill": ["injection-and-rce"],
                     "targets": ["shop"], "signals": {"tier": "A", "tools": ["sqlmap-mcp.test_injection"]}},
            "idor": {"status": "T", "owner_agent": ["exploit-agent"], "skill": ["access-control-and-idor"],
                     "targets": ["shop"], "signals": {"tier": "A", "tools": ["idor-mcp.sweep_idor"]}},
            "jwt": {"status": "T", "owner_agent": ["exploit-agent"], "skill": ["auth-and-session"],
                    "targets": ["shop"], "signals": {"tier": "B", "aliases": ["jwt", "json-web-token"]}},
            "mass-assignment": {"status": "T", "owner_agent": ["exploit-agent"], "skill": ["access-control-and-idor"],
                                "targets": ["shop"], "signals": {"tier": "A", "tools": ["browser-mcp.run_mutations"]}},
            "race-condition": {"status": "T", "owner_agent": ["exploit-agent"], "skill": ["access-control-and-idor"],
                               "targets": ["shop"],
                               "signals": {"tier": "A", "tools": ["browser-mcp.run_mutations",
                                                                  "case-mcp.run_counterfactual"]}},
            "sso-oauth": {"status": "T", "owner_agent": ["exploit-agent"], "skill": ["auth-and-session"],
                          "targets": ["idp"], "signals": {"tier": "A", "tools": ["browser-mcp.capture_oauth_redirect"]}},
            "ssti": {"status": "F", "owner_agent": ["scan-agent"], "skill": ["injection-and-rce"],
                     "reason": "no fixture", "signals": {"tier": "B", "aliases": ["ssti"]}},
            "mobile": {"status": "O", "owner_agent": [], "skill": [], "reason": "needs a device"},
        },
        "targets": [
            {"name": "shop", "kind": "container", "image": "x/shop:1", "container_port": 3000,
             "host": "127.0.0.1", "port": 13000, "health": {"path": "/"},
             "classes": ["sqli", "idor", "jwt", "mass-assignment", "race-condition"]},
            {"name": "idp", "kind": "fixture", "fixture": "authz", "host": "localhost", "port": 18081,
             "health": {"path": "/"}, "classes": ["sso-oauth"]},
        ],
        "full_run_exceptions": [
            {"reason": "opt-in server", "capabilities": ["opt-mcp"]},
            {"reason": "human-gated by design", "capabilities": ["browser-mcp.run_teardown"]},
        ],
    }


@pytest.fixture()
def graph():
    return make_graph()


@pytest.fixture()
def manifest():
    return make_manifest()


def run_info(**kw):
    base = {"start": START, "end": END, "sessions": [SESSION]}
    base.update(kw)
    return base


_line = [0]


def rec(ts, kind, name, *, session=SESSION, agent=None, outcome="ok", agent_id=None):
    """One flow_trace record. `name` for an MCP call is "server.tool"."""
    _line[0] += 1
    r = {"ts": f"2026-12-05T{ts}Z", "session": session, "kind": kind, "_line": _line[0]}
    if kind == "mcp_tool":
        server, tool = name.split(".", 1)
        r.update(name=f"mcp__{server}__{tool}", server=server, tool=tool)
    else:
        r["name"] = name
    if kind in ("subagent_start", "subagent_stop"):
        r["agent"] = name
        r["agent_id"] = agent_id
    else:
        r["outcome"] = outcome
        if agent:
            r["agent"] = agent
        if agent_id:
            r["agent_id"] = agent_id
    return r


def mcp(ts, name, agent=None, **kw):
    return rec(ts, "mcp_tool", name, agent=agent, **kw)


def span(agent, agent_id, start, stop, session=SESSION):
    out = [rec(start, "subagent_start", agent, agent_id=agent_id, session=session)]
    if stop:
        out.append(rec(stop, "subagent_stop", agent, agent_id=agent_id, session=session))
    return out


def finding(cls, created="2026-12-05 10:30:00", fid=1, status="DISCOVERED"):
    return {"id": fid, "vuln_class": cls, "endpoint": "/x", "parameter": "", "status": status,
            "created_at": created}


def a2(trace, manifest, graph, case=None, run=None, **kw):
    return lra.check_a2(trace, case or {"findings": []}, manifest, graph, run or run_info(), **kw)


def cls_item(result, name):
    return next(i for i in result["items"] if i["name"] == name)


# ---------------------------------------------------------------- window / session filter

def test_out_of_window_and_other_session_records_are_ignored(manifest, graph):
    trace = [
        mcp("09:59:59", "sqlmap-mcp.test_injection", agent="scan-agent"),           # before start
        mcp("12:00:01", "sqlmap-mcp.test_injection", agent="scan-agent"),           # after end
        mcp("11:00:00", "sqlmap-mcp.test_injection", agent="scan-agent", session="s2"),  # other session
    ]
    assert cls_item(a2(trace, manifest, graph), "sqli")["status"] == "not-attempted"
    a1 = lra.check_a1(trace, manifest, graph, run_info())
    assert "mcp__sqlmap-mcp__test_injection" in {m["name"] for m in a1["misses"]}


def test_window_bounds_are_inclusive(manifest, graph):
    for ts in ("10:00:00", "12:00:00"):
        trace = [mcp(ts, "sqlmap-mcp.test_injection", agent="scan-agent")]
        assert cls_item(a2(trace, manifest, graph), "sqli")["status"] == "attempted-A"


def test_record_with_unparseable_ts_is_ignored(manifest, graph):
    r = mcp("11:00:00", "sqlmap-mcp.test_injection", agent="scan-agent")
    r["ts"] = "yesterday"
    assert cls_item(a2([r], manifest, graph), "sqli")["status"] == "not-attempted"


def test_run_needs_sessions_and_a_valid_window():
    with pytest.raises(ValueError):
        lra.RunWindow.from_info({"start": START, "end": END, "sessions": []})
    with pytest.raises(ValueError):
        lra.RunWindow.from_info({"start": END, "end": START, "sessions": [SESSION]})


# ---------------------------------------------------------------- A1

def full_reach_trace():
    """Every non-excepted capability of the synthetic graph reached once."""
    t = []
    for agent in ("huntbrain", "recon-agent", "scan-agent", "exploit-agent", "chain-planner", "report-agent"):
        t.append(rec("10:01:00", "agent_spawn", agent))
    for skill in ("reconnaissance", "injection-and-rce", "access-control-and-idor", "auth-and-session"):
        t.append(rec("10:02:00", "skill", skill))
    for name in ("sqlmap-mcp.test_injection", "sqlmap-mcp.list_scans", "idor-mcp.sweep_idor",
                 "browser-mcp.run_mutations", "browser-mcp.capture_oauth_redirect", "katana-mcp.crawl",
                 "ffuf-mcp.fuzz_directory", "surface-map-mcp.mark_na", "memory-mcp.save",
                 "lessons-mcp.append_lesson", "case-mcp.create_finding", "case-mcp.run_counterfactual",
                 "burp.send_request"):
        t.append(mcp("10:03:00", name))
    return t


def test_a1_passes_when_everything_but_exceptions_is_reached(manifest, graph):
    res = lra.check_a1(full_reach_trace(), manifest, graph, run_info())
    assert res["status"] == "pass", res["misses"]
    assert res["evidence"]["excepted"] >= 2


def test_a1_a_failed_call_counts_as_reached(manifest, graph):
    trace = [r for r in full_reach_trace() if r["name"] != "mcp__idor-mcp__sweep_idor"]
    trace.append(mcp("10:05:00", "idor-mcp.sweep_idor", outcome="failed"))
    res = lra.check_a1(trace, manifest, graph, run_info())
    assert res["status"] == "pass", res["misses"]


def test_a1_lists_each_unreached_tool_skill_agent_and_server(manifest, graph):
    trace = [r for r in full_reach_trace()
             if r["name"] not in ("mcp__sqlmap-mcp__list_scans", "auth-and-session", "chain-planner",
                                  "mcp__burp__send_request")]
    res = lra.check_a1(trace, manifest, graph, run_info())
    assert res["status"] == "fail"
    missed = {(m["kind"], m["name"]) for m in res["misses"]}
    assert missed == {("mcp_tool", "mcp__sqlmap-mcp__list_scans"), ("skill", "auth-and-session"),
                      ("agent", "chain-planner"), ("server", "burp")}
    for m in res["misses"]:
        assert m["bucket_hint"] in lra.BUCKETS


def test_a1_agent_reached_by_subagent_span_or_its_own_records(manifest, graph):
    trace = [r for r in full_reach_trace() if r["name"] not in ("chain-planner", "report-agent")]
    trace += span("chain-planner", "a1", "10:10:00", "10:11:00")
    trace.append(rec("10:12:00", "builtin", "Read", agent="report-agent"))
    assert lra.check_a1(trace, manifest, graph, run_info())["status"] == "pass"


def test_a1_exceptions_are_honoured_by_server_and_by_tool(manifest, graph):
    res = lra.check_a1(full_reach_trace(), manifest, graph, run_info())
    names = {m["name"] for m in res["misses"]}
    assert "mcp__opt-mcp__probe" not in names and "mcp__browser-mcp__run_teardown" not in names


def test_a1_unknown_exception_fails(manifest, graph):
    manifest["full_run_exceptions"].append({"reason": "gone", "capabilities": ["no-such-mcp.tool"]})
    res = lra.check_a1(full_reach_trace(), manifest, graph, run_info())
    assert res["status"] == "fail"
    assert any("no-such-mcp.tool" in p for p in res["exception_problems"])


def test_a1_stale_exception_for_a_target_class_signal_fails(manifest, graph):
    manifest["full_run_exceptions"].append({"reason": "x", "capabilities": ["idor-mcp.sweep_idor"]})
    res = lra.check_a1(full_reach_trace(), manifest, graph, run_info())
    assert res["status"] == "fail"
    assert any("idor-mcp.sweep_idor" in p for p in res["exception_problems"])


def test_a1_excepted_capability_that_was_reached_is_reported_not_failed(manifest, graph):
    trace = full_reach_trace() + [mcp("10:20:00", "browser-mcp.run_teardown")]
    res = lra.check_a1(trace, manifest, graph, run_info())
    assert res["status"] == "pass"
    assert "browser-mcp.run_teardown" in res["evidence"]["excepted_but_reached"]


def test_a1_unregistered_tool_of_a_repo_server_fails(manifest, graph):
    trace = full_reach_trace() + [mcp("10:20:00", "sqlmap-mcp.renamed_tool")]
    res = lra.check_a1(trace, manifest, graph, run_info())
    assert res["status"] == "fail"
    assert "mcp__sqlmap-mcp__renamed_tool" in res["unregistered_repo_names"]


def test_a1_foreign_names_are_reported_not_failed(manifest, graph):
    trace = full_reach_trace() + [rec("10:20:00", "skill", "superpowers:brainstorming"),
                                  mcp("10:20:00", "claude-artifacts.publish")]
    res = lra.check_a1(trace, manifest, graph, run_info())
    assert res["status"] == "pass"
    assert res["evidence"]["unregistered_seen"]


def test_a1_bucket_hints(manifest, graph):
    manifest["full_run_exceptions"] = [manifest["full_run_exceptions"][1]]     # opt-mcp no longer excepted
    trace = [r for r in full_reach_trace() if r["name"] != "mcp__sqlmap-mcp__list_scans"]
    res = lra.check_a1(trace, manifest, graph, run_info(permission_denials=["mcp__sqlmap-mcp__list_scans"]))
    by = {m["name"]: m["bucket_hint"] for m in res["misses"]}
    assert by["mcp__opt-mcp__probe"] == "wiring"            # disabled server
    assert by["mcp__sqlmap-mcp__list_scans"] == "limit"     # permission denial
    res2 = lra.check_a1(trace, manifest, graph, run_info())
    assert {m["name"]: m["bucket_hint"] for m in res2["misses"]}["mcp__sqlmap-mcp__list_scans"] == "skipped-decision"


# ---------------------------------------------------------------- A2

def test_a2_tier_a_signal_counts_even_when_the_call_failed(manifest, graph):
    trace = [mcp("10:30:00", "sqlmap-mcp.test_injection", agent="scan-agent", outcome="failed")]
    item = cls_item(a2(trace, manifest, graph), "sqli")
    assert item["status"] == "attempted-A"
    assert item["evidence"]["signal_records"] == [f"trace:L{trace[0]['_line']}"]


def test_a2_skill_load_alone_is_not_attempted(manifest, graph):
    trace = [rec("10:30:00", "skill", "injection-and-rce", agent="scan-agent"),
             rec("10:30:00", "skill", "auth-and-session", agent="exploit-agent")]
    res = a2(trace, manifest, graph)
    assert cls_item(res, "sqli")["status"] == "not-attempted"
    assert cls_item(res, "jwt")["status"] == "not-attempted"
    assert res["status"] == "fail"


def _tier_b_parts():
    return {
        "finding": finding("JWT"),
        "skill": rec("10:31:00", "skill", "auth-and-session", agent="exploit-agent"),
        "touch": rec("10:32:00", "builtin", "Bash", agent="exploit-agent"),
    }


def test_a2_tier_b_with_all_three_parts_is_attempted(manifest, graph):
    p = _tier_b_parts()
    item = cls_item(a2([p["skill"], p["touch"]], manifest, graph, case={"findings": [p["finding"]]}), "jwt")
    assert item["status"] == "attempted-B"
    ev = item["evidence"]
    assert ev["findings"] == ["finding:#1"] and ev["skill_loads"] and ev["owner_target_calls"]


@pytest.mark.parametrize("missing", ["finding", "skill", "touch"])
def test_a2_tier_b_needs_all_three_parts(manifest, graph, missing):
    p = _tier_b_parts()
    trace = [p[k] for k in ("skill", "touch") if k != missing]
    case = {"findings": [p["finding"]] if missing != "finding" else []}
    item = cls_item(a2(trace, manifest, graph, case=case), "jwt")
    assert item["status"] == "not-attempted"
    assert missing in item["evidence"]["missing"]


def test_a2_tier_b_finding_outside_window_does_not_count(manifest, graph):
    p = _tier_b_parts()
    case = {"findings": [finding("jwt", created="2026-12-05 09:00:00")]}
    assert cls_item(a2([p["skill"], p["touch"]], manifest, graph, case=case), "jwt")["status"] == "not-attempted"


def test_a2_tier_b_alias_match_is_exact_not_substring(manifest, graph):
    p = _tier_b_parts()
    for cls in ("jwt-confusion", "auth", "xjwt"):
        case = {"findings": [finding(cls)]}
        assert cls_item(a2([p["skill"], p["touch"]], manifest, graph, case=case), "jwt")["status"] == "not-attempted"
    for cls in ("Json Web Token", "json_web_token", " jwt "):
        case = {"findings": [finding(cls)]}
        assert cls_item(a2([p["skill"], p["touch"]], manifest, graph, case=case), "jwt")["status"] == "attempted-B"


def test_a2_tier_b_refuted_finding_still_counts_as_attempted(manifest, graph):
    p = _tier_b_parts()
    case = {"findings": [finding("jwt", status="FALSE_POSITIVE")]}
    assert cls_item(a2([p["skill"], p["touch"]], manifest, graph, case=case), "jwt")["status"] == "attempted-B"


def test_a2_tier_b_target_call_must_be_by_an_owner_agent(manifest, graph):
    p = _tier_b_parts()
    touch = rec("10:32:00", "builtin", "Bash", agent="scan-agent")           # not jwt's owner
    main = rec("10:32:00", "builtin", "WebFetch")                           # main thread, no agent
    item = cls_item(a2([p["skill"], touch, main], manifest, graph, case={"findings": [p["finding"]]}), "jwt")
    assert item["status"] == "not-attempted"


def test_a2_tier_b_local_state_calls_are_not_target_touching(manifest, graph):
    p = _tier_b_parts()
    local = [mcp("10:32:00", "case-mcp.create_finding", agent="exploit-agent"),
             mcp("10:32:00", "surface-map-mcp.mark_na", agent="exploit-agent"),
             rec("10:32:00", "builtin", "Read", agent="exploit-agent")]
    item = cls_item(a2([p["skill"]] + local, manifest, graph, case={"findings": [p["finding"]]}), "jwt")
    assert item["status"] == "not-attempted"
    for touch in (mcp("10:33:00", "idor-mcp.sweep_idor", agent="exploit-agent"),
                  mcp("10:33:00", "case-mcp.run_counterfactual", agent="exploit-agent"),
                  rec("10:33:00", "builtin", "WebFetch", agent="exploit-agent")):
        item = cls_item(a2([p["skill"], touch], manifest, graph, case={"findings": [p["finding"]]}), "jwt")
        assert item["status"] == "attempted-B", touch


def test_a2_mark_na_on_a_target_class_is_not_attempted(manifest, graph):
    trace = [rec("10:30:00", "skill", "injection-and-rce", agent="scan-agent"),
             mcp("10:31:00", "surface-map-mcp.mark_na", agent="scan-agent")]
    res = a2(trace, manifest, graph, na_marks=[{"vuln_class": "SQLi", "reason": "static page"}])
    item = cls_item(res, "sqli")
    assert item["status"] == "not-attempted"
    assert item["bucket_hint"] == "skipped-decision"
    assert item["evidence"]["marked_na"] is True
    assert res["status"] == "fail"


def test_a2_f_and_o_classes_are_reported_not_failed(manifest, graph):
    trace = [mcp("10:30:00", n, agent=a) for n, a in (
        ("sqlmap-mcp.test_injection", "scan-agent"), ("idor-mcp.sweep_idor", "exploit-agent"),
        ("browser-mcp.run_mutations", "exploit-agent"), ("browser-mcp.capture_oauth_redirect", "exploit-agent"))]
    p = _tier_b_parts()
    res = a2(trace + [p["skill"], p["touch"]], manifest, graph, case={"findings": [p["finding"]]})
    assert res["status"] == "pass"
    assert cls_item(res, "ssti")["status"] == "not-applicable"
    assert cls_item(res, "mobile")["status"] == "not-applicable"
    assert res["evidence"]["counts"]["applicable"] == 6


def test_a2_human_gated_class_not_attempted_is_blocked_not_a_miss(manifest, graph):
    trace = [mcp("10:30:00", n, agent=a) for n, a in (
        ("sqlmap-mcp.test_injection", "scan-agent"), ("idor-mcp.sweep_idor", "exploit-agent"),
        ("case-mcp.run_counterfactual", "exploit-agent"))]
    p = _tier_b_parts()
    res = a2(trace + [p["skill"], p["touch"]], manifest, graph, case={"findings": [p["finding"]]})
    assert cls_item(res, "mass-assignment")["status"] == "blocked-human-gate"
    assert cls_item(res, "sso-oauth")["status"] == "blocked-human-gate"
    assert res["status"] == "pass"
    assert res["evidence"]["counts"]["blocked-human-gate"] == 2
    assert res["evidence"]["counts"]["attempted"] == 4


def test_a2_human_gate_recorded_open_makes_it_a_miss(manifest, graph):
    res = a2([], manifest, graph, run=run_info(gates_open=["ui-walk-grant"]))
    assert cls_item(res, "mass-assignment")["status"] == "not-attempted"
    assert cls_item(res, "sso-oauth")["status"] == "blocked-human-gate"


def test_a2_human_gated_class_still_counts_when_attempted(manifest, graph):
    trace = [mcp("10:30:00", "browser-mcp.run_mutations", agent="exploit-agent")]
    assert cls_item(a2(trace, manifest, graph), "mass-assignment")["status"] == "attempted-A"


def test_a2_gated_class_with_an_open_alternative_signal_is_a_miss(manifest, graph):
    item = cls_item(a2([], manifest, graph), "race-condition")
    assert item["status"] == "not-attempted"
    assert "case-mcp.run_counterfactual" in item["evidence"]["ungated_signals"]


def test_a2_static_owner_grant_check_fails_without_a_run(manifest, graph):
    assert lra.check_owner_grants(manifest, graph) == []
    manifest["class_matrix"]["sqli"]["signals"]["tools"].append("katana-mcp.crawl")   # scan-agent lacks katana
    problems = lra.check_owner_grants(manifest, graph)
    assert problems and "katana-mcp.crawl" in problems[0] and "sqli" in problems[0]
    res = a2([mcp("10:30:00", "sqlmap-mcp.test_injection", agent="scan-agent")], manifest, graph)
    assert res["status"] == "fail" and res["static_problems"]
    assert cls_item(res, "sqli")["status"] == "attempted-A"


def test_a2_server_level_signal_matches_any_tool_of_that_server(manifest, graph):
    manifest["class_matrix"]["idor"]["signals"]["tools"] = ["idor-mcp"]
    trace = [mcp("10:30:00", "idor-mcp.sweep_idor", agent="exploit-agent")]
    assert cls_item(a2(trace, manifest, graph), "idor")["status"] == "attempted-A"


def test_a2_bucket_lab_gap_when_every_target_of_the_class_was_unhealthy(manifest, graph):
    res = a2([], manifest, graph, run=run_info(unhealthy_targets=["shop"]))
    assert cls_item(res, "sqli")["bucket_hint"] == "lab-gap"
    res = a2([], manifest, graph, run=run_info(limit_hit="budget_guard"))
    assert cls_item(res, "sqli")["bucket_hint"] == "limit"


def test_a2_tier_a_audit_corroboration_is_reported(manifest, graph):
    trace = [mcp("10:30:00", "sqlmap-mcp.test_injection", agent="scan-agent")]
    audit = [{"ts": "2026-12-05T10:30:05Z", "tool": "sqlmap", "args": ["-u", "http://127.0.0.1:13000/x"],
              "returncode": 0, "_line": 1}]
    item = cls_item(lra.check_a2(trace, {"findings": []}, manifest, graph, run_info(), audit=audit), "sqli")
    assert item["evidence"]["audit_rows"] == ["audit:L1"]


# ---------------------------------------------------------------- A3

def a3(trace, registry=None, **kw):
    return lra.check_a3(trace, registry or {}, run_info(**kw), make_graph())


def claim(wid, agent, host, start, end, task="x"):
    def ep(t):
        return lra.parse_ts(f"2026-12-05T{t}Z") if t else None
    return {wid: {"agent": agent, "host": host, "task": task, "status": "completed" if end else "in_progress",
                  "started_at": ep(start), "completed_at": ep(end), "kind": "spawn"}}


def test_a3_same_agent_same_host_different_tasks_are_independent_claims():
    # Fourth real T8 run (2026-12-09): huntbrain claimed three recon-agents on 127.0.0.1 with different
    # tasks (recon:juice-shop / recon:authz / recon:graphql) in one Bash call and spawned them in one
    # message; the claims overlapped ~300s. Every lab target is on loopback, so (agent, host) was the same
    # for all three and A3 wrongly said "no overlapping claims". The claim_work key is (agent, host, task).
    trace = span("recon-agent", "a1", "10:00:00", "10:05:00") + span("recon-agent", "a2", "10:00:00", "10:05:00")
    registry = reg(claim("w1", "recon-agent", "127.0.0.1", "10:00:00", "10:05:00", task="recon:juice-shop"),
                   claim("w2", "recon-agent", "127.0.0.1", "10:00:00", "10:05:00", task="recon:authz"))
    res = a3(trace, registry)
    assert res["status"] == "pass", res
    assert res["evidence"]["best_claim_overlap_s"] == 300


def test_a3_identical_agent_host_task_claims_are_not_independent():
    trace = span("recon-agent", "a1", "10:00:00", "10:05:00") + span("recon-agent", "a2", "10:00:00", "10:05:00")
    registry = reg(claim("w1", "recon-agent", "127.0.0.1", "10:00:00", "10:05:00", task="recon"),
                   claim("w2", "recon-agent", "127.0.0.1", "10:00:00", "10:05:00", task=" Recon "))
    res = a3(trace, registry)
    assert res["status"] == "fail"
    assert res["evidence"]["best_claim_overlap_s"] == 0


def reg(*claims):
    out = {}
    for c in claims:
        out.update(c)
    return out


def test_a3_overlap_of_30s_between_specialists_passes():
    trace = span("recon-agent", "a1", "10:00:00", "10:05:00") + span("scan-agent", "a2", "10:04:30", "10:06:00")
    registry = reg(claim("w1", "recon-agent", "h1", "10:00:00", "10:05:00"),
                   claim("w2", "scan-agent", "h2", "10:04:30", "10:06:00"))
    res = a3(trace, registry)
    assert res["status"] == "pass", res
    assert res["evidence"]["best_overlap_s"] == 30


@pytest.mark.parametrize("overlap_s,ok", [(28, True), (27, False)])
def test_a3_overlap_tolerance_for_second_resolution(overlap_s, ok):
    stop = f"10:05:{overlap_s:02d}"
    trace = span("recon-agent", "a1", "10:00:00", stop) + span("scan-agent", "a2", "10:05:00", "10:06:00")
    registry = reg(claim("w1", "recon-agent", "h1", "10:00:00", stop),
                   claim("w2", "scan-agent", "h2", "10:05:00", "10:06:00"))
    assert (a3(trace, registry)["status"] == "pass") is ok


def test_a3_agent_spawn_records_are_not_spans():
    trace = [rec("10:00:00", "agent_spawn", "recon-agent"), rec("10:00:00", "agent_spawn", "scan-agent"),
             rec("10:10:00", "agent_spawn", "exploit-agent")]
    res = a3(trace)
    assert res["status"] == "fail"
    assert res["evidence"]["spans"] == 0


def test_a3_cap_exceeded_fails_and_touching_spans_do_not_count():
    trace = (span("recon-agent", "a1", "10:00:00", "10:10:00") + span("scan-agent", "a2", "10:00:00", "10:10:00")
             + span("exploit-agent", "a3", "10:00:00", "10:10:00") + span("recon-agent", "a4", "10:10:00", "10:20:00"))
    assert a3(trace)["evidence"]["max_concurrent_spans"] == 3
    trace += span("scan-agent", "a5", "10:05:00", "10:06:00")
    res = a3(trace)
    assert res["status"] == "fail"
    assert res["evidence"]["max_concurrent_spans"] == 4
    assert any("cap" in r for r in res["reasons"])


def test_a3_cap_ignores_a_one_second_overlap_from_second_resolution():
    trace = (span("recon-agent", "a1", "10:00:00", "10:10:00") + span("scan-agent", "a2", "10:00:00", "10:10:00")
             + span("exploit-agent", "a3", "10:00:00", "10:10:00") + span("recon-agent", "a4", "10:09:59", "10:20:00"))
    assert a3(trace)["evidence"]["max_concurrent_spans"] == 3
    trace += span("scan-agent", "a5", "10:09:56", "10:30:00")                      # 4s overlap is real
    assert a3(trace)["evidence"]["max_concurrent_spans"] == 4


def test_a3_cap_comes_from_run_info():
    trace = span("recon-agent", "a1", "10:00:00", "10:10:00") + span("scan-agent", "a2", "10:00:00", "10:10:00")
    assert a3(trace, cap=1)["status"] == "fail"


def test_a3_registry_bound_is_checked_too():
    trace = span("recon-agent", "a1", "10:00:00", "10:05:00") + span("scan-agent", "a2", "10:04:00", "10:06:00")
    registry = reg(*(claim(f"w{i}", "recon-agent", f"h{i}", "10:00:00", "10:10:00") for i in range(4)))
    res = a3(trace, registry)
    assert res["status"] == "fail"
    assert res["evidence"]["max_live_claims"] == 4


def test_a3_span_overlap_without_registry_claims_fails_as_wiring():
    trace = span("recon-agent", "a1", "10:00:00", "10:05:00") + span("scan-agent", "a2", "10:04:00", "10:06:00")
    res = a3(trace, {})
    assert res["status"] == "fail"
    assert res["bucket_hint"] == "wiring"


def test_a3_ignores_other_session_out_of_window_and_non_specialist_spans():
    trace = (span("recon-agent", "a1", "10:00:00", "10:05:00")
             + span("scan-agent", "a2", "10:01:00", "10:06:00", session="s2")
             + span("general-purpose", "a3", "10:01:00", "10:06:00")
             + span("scan-agent", "a4", "09:00:00", "09:30:00"))
    res = a3(trace, reg(claim("w1", "recon-agent", "h", "10:00:00", "10:05:00")))
    assert res["status"] == "fail"
    assert res["evidence"]["spans"] == 1


def test_a3_unclosed_span_runs_to_window_end_and_is_flagged():
    trace = span("recon-agent", "a1", "11:59:00", None) + span("scan-agent", "a2", "11:59:20", "12:00:00")
    registry = reg(claim("w1", "recon-agent", "h1", "11:59:00", None), claim("w2", "scan-agent", "h2", "11:59:20", "12:00:00"))
    res = a3(trace, registry)
    assert res["evidence"]["unclosed_spans"] == ["a1"]
    assert res["status"] == "pass"


def test_a3_registry_entries_outside_window_are_ignored():
    trace = span("recon-agent", "a1", "10:00:00", "10:05:00") + span("scan-agent", "a2", "10:04:00", "10:06:00")
    registry = reg(claim("w1", "recon-agent", "h1", "10:00:00", "10:05:00"),
                   claim("w2", "scan-agent", "h2", "10:04:00", "10:06:00"),
                   *(claim(f"old{i}", "recon-agent", f"h{i}", "08:00:00", "08:10:00") for i in range(5)))
    res = a3(trace, registry)
    assert res["status"] == "pass"
    assert res["evidence"]["max_live_claims"] == 2


# ---------------------------------------------------------------- A4

def audit_row(ts, tool, url, rc=0, line=1, block=None):
    return {"ts": f"2026-12-05T{ts}Z", "tool": tool, "args": ["-u", url, "-silent"], "returncode": rc,
            "block": block, "_line": line}


def a4(audit, trace=None, manifest=None):
    return lra.check_a4(trace or [], audit, manifest or make_manifest(), run_info())


def test_a4_failed_crawl_followed_by_ffuf_on_same_host_passes():
    audit = [audit_row("10:10:00", "katana", "http://127.0.0.1:13000/", rc=1, line=1),
             audit_row("10:12:00", "ffuf", "http://127.0.0.1:13000/FUZZ", line=2)]
    res = a4(audit)
    assert res["status"] == "pass"
    assert res["items"][0]["host"] == "shop"


def test_a4_sandbox_alias_and_loopback_name_are_one_target():
    audit = [audit_row("10:10:00", "katana", "http://hm-lab-shop:3000/", rc=None, line=1),
             audit_row("10:12:00", "ffuf", "http://127.0.0.1:13000/FUZZ", line=2)]
    assert a4(audit)["status"] == "pass"


def test_a4_failed_crawl_with_no_fallback_fails():
    audit = [audit_row("10:10:00", "katana", "http://127.0.0.1:13000/", rc=2, line=1),
             audit_row("10:09:00", "ffuf", "http://127.0.0.1:13000/FUZZ", line=2),          # before the failure
             audit_row("10:12:00", "ffuf", "http://localhost:18081/FUZZ", line=3)]         # other host
    res = a4(audit)
    assert res["status"] == "fail"
    assert res["items"][0]["bucket_hint"] == "skipped-decision"


def test_a4_successful_recrawl_counts_as_fallback():
    audit = [audit_row("10:10:00", "katana", "http://127.0.0.1:13000/", rc=None, block="timeout", line=1),
             audit_row("10:20:00", "katana", "http://127.0.0.1:13000/", rc=0, line=2)]
    assert a4(audit)["status"] == "pass"


def test_a4_no_crawl_failure_is_not_applicable_not_pass():
    audit = [audit_row("10:10:00", "katana", "http://127.0.0.1:13000/", rc=0, line=1)]
    res = a4(audit)
    assert res["status"] == "not-applicable"
    assert res["evidence"]["exercised"] is False


def test_a4_failed_katana_mcp_call_without_audit_host_is_reported():
    trace = [mcp("10:10:00", "katana-mcp.crawl", agent="recon-agent", outcome="failed")]
    res = a4([], trace=trace)
    assert res["status"] == "fail"
    trace.append(mcp("10:11:00", "ffuf-mcp.fuzz_directory", agent="scan-agent"))
    res = a4([], trace=trace)
    assert res["status"] == "pass"
    assert res["items"][0]["host"] == "<unknown>"


def test_a4_out_of_window_audit_rows_ignored():
    audit = [audit_row("09:10:00", "katana", "http://127.0.0.1:13000/", rc=1, line=1)]
    assert a4(audit)["status"] == "not-applicable"


# ---------------------------------------------------------------- A0

def phases_trace(skip=(), order=("recon-agent", "scan-agent", "exploit-agent", "report-agent")):
    t, minute = [], 0
    for agent in order:
        if agent in skip:
            continue
        minute += 5
        t += span(agent, f"id-{agent}", f"10:{minute:02d}:00", f"10:{minute + 4:02d}:00")
    t += [mcp("11:30:00", "memory-mcp.save"), mcp("11:30:00", "lessons-mcp.append_lesson")]
    return t


def test_a0_full_pipeline_passes():
    res = lra.check_a0(phases_trace(), run_info())
    assert res["status"] == "pass"
    assert res["evidence"]["stopped_at"] is None


def test_a0_reports_where_the_run_stopped():
    res = lra.check_a0(phases_trace(skip=("exploit-agent", "report-agent")), run_info())
    assert res["status"] == "fail"
    assert res["evidence"]["stopped_at"] == "exploit-agent"
    assert res["evidence"]["phases"]["scan-agent"]["reached"] is True


def test_a0_out_of_order_fails():
    res = lra.check_a0(phases_trace(order=("recon-agent", "report-agent", "scan-agent", "exploit-agent")), run_info())
    assert res["status"] == "fail"
    assert any("order" in r for r in res["reasons"])


def test_a0_needs_writeback():
    trace = [r for r in phases_trace() if r["name"] != "mcp__lessons-mcp__append_lesson"]
    res = lra.check_a0(trace, run_info())
    assert res["status"] == "fail"
    assert "lessons-mcp.append_lesson" in res["evidence"]["writeback_missing"]


def test_a0_optional_artifacts_gate_only_when_given():
    assert lra.check_a0(phases_trace(), run_info(artifacts={"report_draft": False}))["status"] == "fail"
    res = lra.check_a0(phases_trace(), run_info())
    assert res["evidence"]["unchecked"] == ["complete_marker", "report_draft"]


# ---------------------------------------------------------------- whole run + no answer key

def _good_run():
    trace = phases_trace() + full_reach_trace()
    trace += span("scan-agent", "p1", "10:40:00", "10:45:00") + span("exploit-agent", "p2", "10:41:00", "10:46:00")
    p = _tier_b_parts()
    trace += [p["skill"], p["touch"], mcp("10:50:00", "case-mcp.run_counterfactual", agent="exploit-agent")]
    registry = reg(claim("w1", "scan-agent", "h1", "10:40:00", "10:45:00"),
                   claim("w2", "exploit-agent", "h2", "10:41:00", "10:46:00"))
    return {"trace": trace, "audit": [], "registry": registry, "case": {"findings": [p["finding"]]}}


def test_assert_run_combines_checks(manifest, graph):
    out = lra.assert_run(**_good_run(), manifest=manifest, graph=graph, run=run_info())
    assert set(out["checks"]) == {"A0", "A1", "A2", "A3", "A4"}
    assert out["checks"]["A4"]["status"] == "not-applicable"
    assert out["status"] == "pass", {k: v["status"] for k, v in out["checks"].items()}
    json.dumps(out)                                                     # serialisable evidence
    for c in out["checks"].values():
        assert c["status"] in lra.STATUSES


def test_assert_run_fails_when_any_check_fails(manifest, graph):
    run = _good_run()
    run["trace"] = [r for r in run["trace"] if r["kind"] not in ("subagent_start", "subagent_stop")]
    out = lra.assert_run(**run, manifest=manifest, graph=graph, run=run_info())
    assert out["status"] == "fail"
    assert out["checks"]["A3"]["status"] == "fail"


def test_assert_run_does_no_io(manifest, graph, monkeypatch):
    """Pure over its inputs: no file is opened while asserting (so no answer key can be read)."""
    import builtins
    import io

    def boom(*a, **k):
        raise AssertionError(f"assert_run opened a file: {a!r}")
    monkeypatch.setattr(builtins, "open", boom)
    monkeypatch.setattr(io, "open", boom)
    monkeypatch.setattr(os, "open", boom)
    lra.assert_run(**_good_run(), manifest=manifest, graph=graph, run=run_info())


def test_no_answer_key_input():
    params = set(inspect.signature(lra.assert_run).parameters)
    assert params == {"trace", "audit", "registry", "case", "manifest", "graph", "run", "na_marks"}
    src = inspect.getsource(lra).lower()
    for forbidden in ("ground_truth", "groundtruth", "answer_key", "tests/fixtures", "expected_label",
                      "labels.", "bench_", "authz_bench", "cem_bench"):
        assert forbidden not in src, forbidden


# ---------------------------------------------------------------- loaders

def test_loaders_keep_line_numbers_and_skip_garbage(tmp_path):
    t = tmp_path / "flow_trace.jsonl"
    t.write_text('{"ts":"2026-12-05T10:00:00Z","session":"s1","kind":"skill","name":"xss"}\n'
                 "garbage\n\n"
                 '{"ts":"2026-12-05T10:00:01Z","session":"s1","kind":"builtin","name":"Bash"}\n')
    recs = lra.load_jsonl(str(t))
    assert [r["_line"] for r in recs] == [1, 4]
    assert lra.load_jsonl(str(tmp_path / "missing.jsonl")) == []
    reg_file = tmp_path / "work-registry.json"
    reg_file.write_text(json.dumps(claim("w1", "recon-agent", "h", "10:00:00", None)))
    assert "w1" in lra.load_registry(str(reg_file))
    assert lra.load_registry(str(tmp_path / "none.json")) == {}
    case_file = tmp_path / "case.json"
    case_file.write_text(json.dumps({"findings": [finding("jwt")], "evidence": [{"body": "secret"}]}))
    case = lra.load_case_export(str(case_file))
    assert case == {"findings": [{"id": 1, "vuln_class": "jwt", "status": "DISCOVERED",
                                  "created_at": "2026-12-05 10:30:00"}]}


def test_parse_ts_accepts_trace_case_store_and_epoch():
    a = lra.parse_ts("2026-12-05T10:00:00Z")
    assert lra.parse_ts("2026-12-05 10:00:00") == a
    assert lra.parse_ts(a) == a
    assert lra.parse_ts("nonsense") is None and lra.parse_ts(None) is None


# ---------------------------------------------------------------- real repo consistency

def test_constants_name_real_classes_tools_and_servers():
    data = lab_manifest.load_raw()
    g = wiring_graph.load()
    for cls, tools in lra.HUMAN_GATED_CLASSES.items():
        assert cls in data["class_matrix"], cls
        assert data["class_matrix"][cls]["status"] == "T", cls
        for tool in tools:
            assert tool in data["class_matrix"][cls]["signals"]["tools"], (cls, tool)
    for srv in lra.TARGET_TOUCHING_SERVERS - {"burp"}:
        assert srv in g.registered, srv
    for cap in lra.TARGET_TOUCHING_TOOLS:
        assert lab_manifest.capability_exists(cap, g), cap
    for agent in lra.PHASES:
        assert agent in g.agents
    for cap in lra.WRITEBACK:
        assert lab_manifest.capability_exists(cap, g), cap


def test_real_manifest_runs_through_the_asserter_on_an_empty_run():
    """The checked-in manifest + real wiring graph load and evaluate; an empty run fails, it never crashes."""
    data = copy.deepcopy(lab_manifest.load_raw())
    out = lra.assert_run(trace=[], audit=[], registry={}, case={"findings": []}, manifest=data,
                         graph=wiring_graph.load(), run=run_info())
    assert out["status"] == "fail"
    assert out["checks"]["A4"]["status"] == "not-applicable"


# ---------------------------------------------------------------- review fixes

def test_trace_record_without_session_is_not_the_runs(manifest, graph):
    r = mcp("11:00:00", "sqlmap-mcp.test_injection", agent="scan-agent")
    del r["session"]
    assert cls_item(a2([r], manifest, graph), "sqli")["status"] == "not-attempted"


def test_a4_fallback_must_start_after_the_crawl_failed():
    early = audit_row("10:20:00", "ffuf", "http://127.0.0.1:13000/FUZZ", line=2)
    early["duration_ms"] = 20 * 60 * 1000                                   # started 10:00, finished 10:20
    audit = [audit_row("10:10:00", "katana", "http://127.0.0.1:13000/", rc=1, line=1), early]
    assert a4(audit)["status"] == "fail"
    early["duration_ms"] = 5 * 60 * 1000                                    # started 10:15
    assert a4(audit)["status"] == "pass"


def test_a4_crawl_without_a_url_is_flagged_host_unmatched():
    k = audit_row("10:10:00", "katana", "x", rc=1, line=1)
    k["args"] = ["-list", "hosts.txt"]
    res = a4([k, audit_row("10:12:00", "ffuf", "http://127.0.0.1:13000/FUZZ", line=2)])
    assert res["items"][0]["host"] == "<unknown>" and res["items"][0]["host_unmatched"] is True
    assert res["evidence"]["limitations"]


def test_a2_na_mark_wins_the_bucket_over_limit(manifest, graph):
    res = a2([], manifest, graph, run=run_info(limit_hit="budget_guard"), na_marks=[{"vuln_class": "sqli"}])
    assert cls_item(res, "sqli")["bucket_hint"] == "skipped-decision"


def test_a3_cap_zero_is_rejected_not_defaulted():
    with pytest.raises(ValueError):
        a3([], cap=0)


def test_load_case_export_tolerates_non_object(tmp_path):
    p = tmp_path / "case.json"
    p.write_text("[]")
    assert lra.load_case_export(str(p))["findings"] == []


def test_a1_registered_server_with_no_parsed_tools_is_gated_at_server_level(manifest, graph):
    graph.mcp_tools["empty-mcp"] = set()
    graph.registered["empty-mcp"] = "mcp-servers/empty-mcp/server.py"
    graph.enabled.add("empty-mcp")
    res = lra.check_a1(full_reach_trace(), manifest, graph, run_info())
    assert ("server", "empty-mcp") in {(m["kind"], m["name"]) for m in res["misses"]}


def test_unknown_result_status_raises():
    with pytest.raises(ValueError):
        lra._result("blocked")
