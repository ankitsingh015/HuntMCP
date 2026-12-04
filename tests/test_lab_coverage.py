"""#163 step 3 -- (a) every wiring_graph capability maps to a lab target or is
on a documented exception list, and (b) the diff -> slice lookup.

Wiring/coverage only: no answer keys, no detection grading.
"""
import copy
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests", "lab"))

import lab_coverage  # noqa: E402
import lab_manifest  # noqa: E402
import lab_slice  # noqa: E402
import wiring_graph  # noqa: E402


@pytest.fixture(scope="module")
def graph():
    return wiring_graph.load()


@pytest.fixture()
def data():
    return copy.deepcopy(lab_manifest.load_raw())


# ---- (a) coverage ---------------------------------------------------------

def test_checked_in_manifest_covers_every_capability(data, graph):
    assert lab_coverage.check_coverage(data, graph) == []


def test_an_unmapped_server_without_exception_is_reported(data, graph):
    for ex in data["capability_exceptions"]:
        if "watch-mcp" in ex["capabilities"]:
            ex["capabilities"].remove("watch-mcp")
    out = lab_coverage.check_coverage(data, graph)
    assert any("watch-mcp" in p and "no lab target" in p for p in out)


def test_unmapped_skill_and_agent_are_reported(data, graph):
    for ex in data["capability_exceptions"]:
        ex["capabilities"] = [c for c in ex["capabilities"] if c not in ("report-agent", "xssi-and-client-framework")]
    out = lab_coverage.check_coverage(data, graph)
    assert any("report-agent" in p for p in out)
    assert any("xssi-and-client-framework" in p for p in out)


def test_exception_without_reason_is_rejected(data, graph):
    data["capability_exceptions"][0]["reason"] = "  "
    assert any("reason" in p for p in lab_coverage.check_coverage(data, graph))


def test_stale_exception_is_rejected(data, graph):
    # idor-mcp is mapped to a target AND listed as an exception -> stale
    data["capability_exceptions"][0]["capabilities"].append("idor-mcp")
    data["capability_exceptions"][0]["capabilities"].append("no-such-capability")
    out = lab_coverage.check_coverage(data, graph)
    assert any("idor-mcp" in p and "stale" in p for p in out)
    assert any("no-such-capability" in p for p in out)


# ---- (b) diff -> slice ----------------------------------------------------

def _slice(files, graph, data):
    return lab_slice.slice_for(files, graph, data)


def test_server_change_maps_to_its_server_and_targets(data, graph):
    s = _slice(["mcp-servers/idor-mcp/server.py"], graph, data)
    assert "idor-mcp" in s.capabilities
    assert {"authz", "graphql", "juice-shop"} <= set(s.targets)


def test_shared_module_change_fans_out_to_importing_servers(data, graph):
    s = _slice(["mcp-servers/scope_guard.py"], graph, data)
    assert {"idor-mcp", "discspec-mcp"} <= set(s.capabilities)


def test_agent_skill_and_command_changes(data, graph):
    assert "recon-agent" in _slice([".claude/agents/recon-agent.md"], graph, data).capabilities
    assert "xss" in _slice([".claude/skills/xss/SKILL.md"], graph, data).capabilities
    assert _slice([".claude/commands/audit.md"], graph, data).capabilities  # its agents


def test_fixture_change_maps_to_the_targets_serving_it(data, graph):
    s = _slice(["tests/fixtures/authz_target/authz_app.py"], graph, data)
    assert "authz" in s.targets
    assert "idor-mcp.sweep_idor" in s.capabilities


def test_lab_or_wiring_change_runs_everything(data, graph):
    for f in ("tests/lab/lab_manifest.yaml", "mcp-servers/wiring_graph.py", ".mcp.json"):
        s = _slice([f], graph, data)
        assert s.full
        assert set(s.targets) == {t["name"] for t in data["targets"]}


def test_unrelated_file_yields_empty_slice(data, graph):
    s = _slice(["README.md", "backend/cmd/server/main.go"], graph, data)
    assert not s.capabilities and not s.targets and not s.full


def test_slice_lists_direct_call_cases_for_its_capabilities(data, graph):
    s = _slice(["mcp-servers/discspec-mcp/server.py"], graph, data)
    assert any(c.startswith("discspec-mcp.") for c in s.cases)


# ---- direct-call case contract ---------------------------------------------

def test_case_check_flags_missing_and_forbidden_output():
    import lab_calls
    c = lab_calls.Case("idor-mcp.sweep_idor", "authz", lambda: {}, (r"LEAKED",), forbid=(r"ERROR",))
    assert c.check("1: LEAKED") == []
    assert c.check("1: PROTECTED") == ["missing /LEAKED/"]
    assert c.check("LEAKED ERROR") == ["forbidden /ERROR/ present"]


SANDBOXED = {"httpx-mcp", "katana-mcp", "nmap-mcp", "ffuf-mcp", "sqlmap-mcp", "dalfox-mcp",
             "nuclei-mcp", "schemathesis-mcp"}


def test_sandboxed_cases_join_only_the_lab_network_and_use_aliases():
    import lab_calls
    import lab_manifest
    for c in lab_calls.CASES:
        if c.blocked:
            assert len(c.blocked) > 20, c.id
        if c.server in SANDBOXED:
            assert c.env == {"HUNTMCP_BENCH_NETWORK": lab_manifest.LAB_NET}, c.id
            text = str(c.args())
            assert "127.0.0.1" not in text and "localhost" not in text, c.id
            assert "hm-lab-" in text, c.id
        else:
            assert "HUNTMCP_BENCH_NETWORK" not in c.env, c.id
    assert {c.server for c in lab_calls.CASES if c.server in SANDBOXED} == SANDBOXED


def test_slice_cli_prints_json(capsys):
    assert lab_slice.main(["mcp-servers/idor-mcp/server.py"]) == 0
    import json
    out = json.loads(capsys.readouterr().out)
    assert "idor-mcp" in out["capabilities"] and out["full"] is False


def test_containerized_fixture_change_maps_to_its_target(data, graph):
    # injection/schema are `kind: container` now; the slice must still follow the fixture dir
    s = _slice(["tests/fixtures/injection_target/injection_app.py"], graph, data)
    assert "injection" in s.targets and "dalfox-mcp.scan_url" in s.capabilities
    assert any(c.startswith("dalfox-mcp.scan_url") for c in s.cases)
    s = _slice(["tests/fixtures/schema_target/schema_app.py"], graph, data)
    assert "schema" in s.targets and "schemathesis-mcp.run_schema_test" in s.capabilities
