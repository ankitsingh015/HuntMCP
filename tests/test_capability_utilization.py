import json
import os

import capability_utilization


def _audit_log(tmp_path, entries):
    path = str(tmp_path / "audit.jsonl")
    with open(path, "w") as f:
        f.writelines(json.dumps(e) + "\n" for e in entries)
    return path


def test_compute_utilization_reports_call_count_per_known_tool(tmp_path):
    path = _audit_log(tmp_path, [
        {"tool": "nuclei", "duration_ms": 100},
        {"tool": "nuclei", "duration_ms": 50},
        {"tool": "sqlmap", "duration_ms": 200},
    ])
    report = capability_utilization.compute_utilization(audit_log_path=path)
    assert report["by_tool"]["nuclei"] == 2
    assert report["by_tool"]["sqlmap"] == 1


def test_compute_utilization_includes_never_called_known_tools_at_zero(tmp_path):
    path = _audit_log(tmp_path, [{"tool": "nuclei", "duration_ms": 1}])
    report = capability_utilization.compute_utilization(audit_log_path=path)
    assert report["by_tool"]["dalfox"] == 0
    assert "dalfox" in report["never_used"]
    assert "nuclei" not in report["never_used"]


def test_compute_utilization_known_tools_matches_sandbox_runner_tool_map(tmp_path):
    """Reuses sandbox_runner._TOOL_MAP as the canonical known-tool inventory
    rather than a separately hand-maintained list, so the two never drift."""
    path = _audit_log(tmp_path, [])
    report = capability_utilization.compute_utilization(audit_log_path=path)
    import sandbox_runner
    assert set(report["by_tool"].keys()) == set(sandbox_runner._TOOL_MAP.keys())


def test_compute_utilization_ignores_a_tool_not_in_the_known_inventory(tmp_path):
    """A call for a tool name outside _TOOL_MAP (e.g. a future addition not
    yet registered there) is reported separately, not silently dropped and
    not silently added to the known-tool inventory either."""
    path = _audit_log(tmp_path, [{"tool": "some-future-tool", "duration_ms": 5}])
    report = capability_utilization.compute_utilization(audit_log_path=path)
    assert "some-future-tool" not in report["by_tool"]
    assert report["unregistered_tools_seen"] == {"some-future-tool": 1}


def test_compute_utilization_missing_audit_log_reports_all_known_tools_never_used(tmp_path):
    path = str(tmp_path / "does-not-exist.jsonl")
    report = capability_utilization.compute_utilization(audit_log_path=path)
    assert all(count == 0 for count in report["by_tool"].values())
    assert set(report["never_used"]) == set(report["by_tool"].keys())


def test_capability_utilization_module_is_offline_read_only():
    """Same structural no-write/no-tool-call proof as every other P2 signal
    module in this repo -- this must never call a tool or mutate state."""
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                         "mcp-servers", "capability_utilization.py")
    with open(path) as f:
        src = f.read()
    if src.lstrip().startswith('"""'):
        first = src.index('"""')
        second = src.index('"""', first + 3)
        src = src[second + 3:]
    forbidden = ["tool_resolver", "job_runtime", "subprocess", "Popen", "scope_guard", "budget_guard"]
    for name in forbidden:
        assert name not in src, f"capability_utilization.py must not reference {name!r}"


# ---------------------------------------------------------------------------
# #163 step 0: flow_trace.jsonl (names-only PostToolUse trace) makes pure-
# Python MCP tools, skills and agent spawns visible -- audit.jsonl cannot.
# ---------------------------------------------------------------------------

def _flow_trace(tmp_path, entries):
    path = str(tmp_path / "flow_trace.jsonl")
    with open(path, "w") as f:
        f.writelines(json.dumps(e) + "\n" for e in entries)
        f.write("not json\n")  # a torn/garbage line is skipped, not fatal
    return path


def test_flow_trace_counts_pure_python_mcp_tools_skills_and_agents(tmp_path):
    audit = _audit_log(tmp_path, [])
    trace = _flow_trace(tmp_path, [
        {"kind": "mcp_tool", "name": "mcp__idor-mcp__sweep_idor", "server": "idor-mcp", "tool": "sweep_idor"},
        {"kind": "mcp_tool", "name": "mcp__idor-mcp__sweep_idor", "server": "idor-mcp", "tool": "sweep_idor"},
        {"kind": "skill", "name": "xss"},
        {"kind": "agent_spawn", "name": "recon-agent"},
        {"kind": "builtin", "name": "Bash"},
    ])
    report = capability_utilization.compute_utilization(audit_log_path=audit, flow_trace_path=trace)
    flow = report["flow"]
    assert flow["mcp_tools"]["by_name"]["mcp__idor-mcp__sweep_idor"] == 2
    assert "mcp__idor-mcp__sweep_idor" not in flow["mcp_tools"]["never_used"]
    assert "mcp__browser-mcp__start_ui_walk" in flow["mcp_tools"]["never_used"]
    assert flow["skills"]["by_name"]["xss"] == 1
    assert "xss" not in flow["skills"]["never_used"]
    assert "ssrf" in flow["skills"]["never_used"]
    assert flow["agents"]["by_name"]["recon-agent"] == 1
    assert "scan-agent" in flow["agents"]["never_used"]
    assert flow["builtin"] == {"Bash": 1}
    # the audit-log half of the report is unchanged
    assert "nuclei" in report["never_used"]


def test_flow_trace_inventory_is_derived_from_the_repo(tmp_path):
    audit = _audit_log(tmp_path, [])
    report = capability_utilization.compute_utilization(
        audit_log_path=audit, flow_trace_path=str(tmp_path / "missing.jsonl"))
    import wiring_graph
    g = wiring_graph.load()
    flow = report["flow"]
    assert set(flow["skills"]["by_name"]) == g.skills
    assert set(flow["agents"]["by_name"]) == set(g.agents)
    expected = {f"mcp__{s}__{t}" for s, tools in g.mcp_tools.items() for t in tools}
    assert set(flow["mcp_tools"]["by_name"]) == expected
    assert flow["trace_found"] is False


def test_flow_trace_names_outside_inventory_are_reported_separately(tmp_path):
    audit = _audit_log(tmp_path, [])
    trace = _flow_trace(tmp_path, [
        {"kind": "mcp_tool", "name": "mcp__burp__send_http1_request"},
        {"kind": "skill", "name": "superpowers:brainstorming"},
        {"kind": "agent_spawn", "name": "general-purpose"},
    ])
    flow = capability_utilization.compute_utilization(audit_log_path=audit, flow_trace_path=trace)["flow"]
    assert flow["unregistered_seen"] == {
        "mcp_tool": {"mcp__burp__send_http1_request": 1},
        "skill": {"superpowers:brainstorming": 1},
        "agent_spawn": {"general-purpose": 1},
    }
    assert "mcp__burp__send_http1_request" not in flow["mcp_tools"]["by_name"]


def test_unreadable_wiring_graph_keeps_the_audit_log_half(tmp_path, monkeypatch):
    import wiring_graph

    def boom(*a, **k):
        raise ValueError("bad frontmatter")
    monkeypatch.setattr(wiring_graph, "load", boom)
    audit = _audit_log(tmp_path, [{"tool": "nuclei", "duration_ms": 1}])
    report = capability_utilization.compute_utilization(
        audit_log_path=audit, flow_trace_path=str(tmp_path / "none.jsonl"))
    assert report["by_tool"]["nuclei"] == 1
    assert "wiring graph unreadable" in report["flow"]["error"]


def test_subagent_lifecycle_records_are_not_counted_as_usage(tmp_path):
    """#163 step 4 T1: subagent_start/subagent_stop are span markers, not
    capability use -- they must not count as an agent spawn or a builtin."""
    audit = _audit_log(tmp_path, [])
    trace = _flow_trace(tmp_path, [
        {"kind": "subagent_start", "name": "recon-agent", "agent": "recon-agent", "agent_id": "a1"},
        {"kind": "subagent_stop", "name": "recon-agent", "agent": "recon-agent", "agent_id": "a1"},
    ])
    flow = capability_utilization.compute_utilization(audit_log_path=audit, flow_trace_path=trace)["flow"]
    assert flow["agents"]["by_name"]["recon-agent"] == 0
    assert "recon-agent" in flow["agents"]["never_used"]
    assert flow["builtin"] == {}
    assert flow["unregistered_seen"] == {}
