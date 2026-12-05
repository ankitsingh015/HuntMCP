"""#163 step 2 -- the local wiring lab's manifest and engagement.

This is a wiring/coverage lab, separate from the protected detection
benchmarks: nothing here reads an answer key.
"""
import copy
import os
import sys

import pytest
import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests", "lab"))

import lab_manifest  # noqa: E402
import scope_guard  # noqa: E402
import wiring_graph  # noqa: E402


@pytest.fixture(scope="module")
def graph():
    return wiring_graph.load()


@pytest.fixture()
def data():
    return copy.deepcopy(lab_manifest.load_raw())


def problems(data, graph):
    return lab_manifest.validate(data, graph)


def test_checked_in_manifest_is_valid(data, graph):
    assert problems(data, graph) == []


def test_every_tier_a_signal_tool_is_granted_to_an_owner_agent(data, graph):
    """A2 can never pass for a class whose signal tool its owner agents are not granted."""
    import lab_run_assert
    assert lab_run_assert.check_owner_grants(data, graph) == []


def test_manifest_has_the_required_targets(data):
    names = {t["name"] for t in data["targets"]}
    assert {"juice-shop", "mock-idp", "authz", "injection", "schema", "graphql",
            "cem", "ui-walk"} <= names


# ---- negative cases: one break per check --------------------------------

def test_non_loopback_host_is_rejected(data, graph):
    data["targets"][0]["host"] = "192.168.1.5"
    assert any("host" in p for p in problems(data, graph))
    data["targets"][0]["host"] = "example.com"
    assert any("host" in p for p in problems(data, graph))


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "lab.localhost"])
def test_loopback_hosts_are_accepted(data, graph, host):
    data["targets"][0]["host"] = host
    assert not any("host" in p for p in problems(data, graph))


def test_unpinned_image_is_rejected(data, graph):
    t = next(t for t in data["targets"] if t["kind"] == "container")
    for bad in ("docker.io/bkimminich/juice-shop", "docker.io/bkimminich/juice-shop:latest"):
        t["image"] = bad
        assert any("pinned" in p for p in problems(data, graph)), bad


def test_unknown_capability_is_rejected(data, graph):
    data["targets"][0]["capabilities"].append("nonexistent-mcp")
    data["targets"][0]["capabilities"].append("idor-mcp.no_such_tool")
    out = problems(data, graph)
    assert sum("capability" in p for p in out) == 2


def test_unknown_class_is_rejected(data, graph):
    data["targets"][0]["classes"].append("made-up-class")
    assert any("made-up-class" in p for p in problems(data, graph))


def test_duplicate_port_and_name_are_rejected(data, graph):
    data["targets"][1]["port"] = data["targets"][0]["port"]
    assert any("port" in p for p in problems(data, graph))
    data["targets"][1]["name"] = data["targets"][0]["name"]
    assert any("name" in p for p in problems(data, graph))


def test_unknown_fixture_is_rejected(data, graph):
    t = next(t for t in data["targets"] if t["kind"] == "fixture")
    t["fixture"] = "no_such_fixture"
    assert any("fixture" in p for p in problems(data, graph))


def test_missing_health_path_is_rejected(data, graph):
    del data["targets"][0]["health"]
    assert any("health" in p for p in problems(data, graph))


# ---- capability naming: server, server.tool, skill, agent ---------------

def test_capability_kinds_resolve(graph):
    assert lab_manifest.capability_exists("idor-mcp", graph)
    assert lab_manifest.capability_exists("idor-mcp.sweep_idor", graph)
    assert lab_manifest.capability_exists("xss", graph)
    assert lab_manifest.capability_exists("recon-agent", graph)
    assert not lab_manifest.capability_exists("idor-mcp.nope", graph)
    assert not lab_manifest.capability_exists("nope", graph)


def test_capability_to_targets_lookup(data):
    m = lab_manifest.capability_index(data)
    assert "authz" in m["idor-mcp.sweep_idor"] or "authz" in m["idor-mcp"]
    assert "juice-shop" in m["sqlmap-mcp"]


# ---- the lab engagement -------------------------------------------------

def _engagement():
    return scope_guard.load_engagement(lab_manifest.ENGAGEMENT_TEMPLATE)


def test_lab_engagement_is_localhost_only():
    eng = _engagement()
    assert eng.target == "huntmcp-lab"
    assert eng.in_scope
    # loopback, or exactly one of the lab's own container aliases (resolvable only
    # inside the --internal lab network); anything else is a failure.
    for entry in eng.in_scope:
        assert lab_manifest.is_lab_host(entry), entry
    assert {e for e in eng.in_scope if not lab_manifest.is_loopback_host(e)} == lab_manifest.lab_aliases()


def test_scope_gate_allows_every_lab_host_and_blocks_others(data):
    eng = _engagement()
    for t in data["targets"]:
        assert scope_guard.is_in_scope(f"http://{t['host']}:{t['port']}/", eng), t["name"]
    for outside in ("https://realtarget-corp.com/x", "http://10.0.0.5:3000/",
                    "http://192.168.1.10/", "https://bentley.com/"):
        assert not scope_guard.is_in_scope(outside, eng), outside


def test_lab_engagement_leaves_the_bounded_defaults_on(data):
    eng = _engagement()
    # No blanket override: a rate floor is set, and no state-change class is pre-authorized.
    assert eng.min_request_interval_s > 0
    assert eng.preauthorized_classes == []


def test_lab_aliases_and_network_name(data):
    assert {"hm-lab-juice-shop", "hm-lab-mock-idp"} <= lab_manifest.lab_aliases(data)
    assert lab_manifest.LAB_NET.startswith("huntmcp-lab-net-")
    assert lab_manifest.is_lab_host("hm-lab-juice-shop") and not lab_manifest.is_lab_host("hm-lab-other")
    assert not lab_manifest.is_lab_host("hm-lab-juice-shop.evil.com")


def test_alias_hosts_are_in_scope_but_lookalikes_are_not(data):
    eng = _engagement()
    assert scope_guard.is_in_scope("http://hm-lab-juice-shop:3000/", eng)
    assert not scope_guard.is_in_scope("http://hm-lab-juice-shop.evil.com/", eng)
    assert not scope_guard.is_in_scope("http://hm-lab-other:3000/", eng)


# ---- #163 step 3 (narrow A): fixtures served from a container ----------------

def _fixture_containers(data):
    return [t for t in data["targets"] if t["kind"] == "container" and t.get("fixture")]


def test_injection_and_schema_are_containerized_fixtures(data):
    assert {t["name"] for t in _fixture_containers(data)} == {"injection", "schema"}
    # the others stay host-only: only these two were approved
    assert all(t["kind"] == "fixture" for t in data["targets"] if t["name"] in
               {"authz", "graphql", "cem", "ui-walk"})


def test_container_fixture_needs_a_known_fixture_name(data, graph):
    t = _fixture_containers(data)[0]
    t["fixture"] = "not-a-fixture"
    assert any("unknown fixture" in p for p in problems(data, graph))


def test_container_fixture_image_must_be_pinned(data, graph):
    t = _fixture_containers(data)[0]
    t["image"] = "docker.io/library/python:latest"
    assert any("pinned" in p for p in problems(data, graph))


def test_lab_aliases_include_container_fixtures(data):
    assert lab_manifest.lab_aliases(data) == {"hm-lab-juice-shop", "hm-lab-mock-idp",
                                              "hm-lab-injection", "hm-lab-schema"}


# ---- #163 step 4 T2: the vuln-class matrix --------------------------------

M = "class_matrix"


def _cls(data, status):
    return next(n for n, c in data[M].items() if c["status"] == status)


def test_retired_vocabulary_keys_are_rejected(data, graph):
    data["classes"] = ["sqli"]
    data["no_target"] = {"x": "y"}
    out = problems(data, graph)
    assert any("classes" in p and "retired" in p for p in out)
    assert any("no_target" in p and "retired" in p for p in out)


def test_matrix_size_and_decided_out_of_scope_set(data):
    by = {}
    for n, c in data[M].items():
        by.setdefault(c["status"], set()).add(n)
    assert len(data[M]) == 61
    # the 14 O classes were decided by the user (plan 9, Q6); changing them needs a decision
    assert by["O"] == {
        "oob-blind-callback", "subdomain-takeover", "email-security", "passive-recon-osint",
        "cloud-misconfig", "k8s-container", "ad-pivot-privesc-postexploit", "cicd-supply-chain",
        "mobile", "baas", "cms-specific", "microservices-internal-api", "dos-resilience",
        "misc-deep-cuts"}


def test_every_class_needs_a_status(data, graph):
    n = _cls(data, "T")
    del data[M][n]["status"]
    assert any(n in p and "status" in p for p in problems(data, graph))
    data[M][n]["status"] = "maybe"
    assert any(n in p and "status" in p for p in problems(data, graph))


def test_target_class_without_a_target_is_rejected(data, graph):
    n = _cls(data, "T")
    data[M][n]["targets"] = []
    for t in data["targets"]:
        t["classes"] = [c for c in t.get("classes", []) if c != n]
    assert any(n in p and "target" in p for p in problems(data, graph))


def test_matrix_targets_must_agree_with_target_class_lists(data, graph):
    n = _cls(data, "T")
    t = next(t for t in data["targets"] if n in t["classes"])
    t["classes"].remove(n)            # target no longer claims the class
    assert any(n in p and t["name"] in p for p in problems(data, graph))
    t["classes"].append(n)
    data[M][n]["targets"].append("no-such-target")
    assert any(n in p and "no-such-target" in p for p in problems(data, graph))


@pytest.mark.parametrize("status", ["F", "O"])
def test_fixture_or_out_of_scope_class_needs_a_reason(data, graph, status):
    n = _cls(data, status)
    data[M][n]["reason"] = "  "
    assert any(n in p and "reason" in p for p in problems(data, graph))
    del data[M][n]["reason"]
    assert any(n in p and "reason" in p for p in problems(data, graph))


@pytest.mark.parametrize("status", ["F", "O"])
def test_fixture_or_out_of_scope_class_must_not_claim_a_target(data, graph, status):
    n = _cls(data, status)
    t = data["targets"][0]
    t["classes"].append(n)
    assert any(n in p and "target" in p for p in problems(data, graph))


def test_matrix_references_must_exist_in_wiring_graph(data, graph):
    n = "sqli"
    data[M][n]["signals"]["tools"].append("sqlmap-mcp.no_such_tool")
    data[M][n]["skill"].append("no-such-skill")
    data[M][n]["owner_agent"].append("no-such-agent")
    out = [p for p in problems(data, graph) if p.startswith(f"class {n}")]
    assert any("no_such_tool" in p for p in out)
    assert any("no-such-skill" in p for p in out)
    assert any("no-such-agent" in p for p in out)


def test_tier_a_needs_tools_and_tier_b_needs_aliases_skill_and_agent(data, graph):
    a = next(n for n, c in data[M].items() if c["status"] != "O" and c["signals"]["tier"] == "A")
    data[M][a]["signals"]["tools"] = []
    assert any(a in p and "tier A" in p for p in problems(data, graph))
    b = next(n for n, c in data[M].items() if c["status"] != "O" and c["signals"]["tier"] == "B")
    for key, word in (("aliases", "alias"), ("skill", "skill"), ("owner_agent", "agent")):
        saved = data[M][b].get("signals", {}).get(key) if key == "aliases" else data[M][b][key]
        if key == "aliases":
            data[M][b]["signals"]["aliases"] = []
        else:
            data[M][b][key] = []
        assert any(b in p and word in p for p in problems(data, graph)), key
        if key == "aliases":
            data[M][b]["signals"]["aliases"] = saved
        else:
            data[M][b][key] = saved


def test_bad_signal_tier_is_rejected(data, graph):
    data[M]["sqli"]["signals"]["tier"] = "C"
    assert any("sqli" in p and "tier" in p for p in problems(data, graph))


def test_matrix_holds_no_endpoints_or_urls(data):
    """Evaluator-only file, but the agent could still read it: class names only,
    never a URL or an endpoint path (plan: no class hints / answers in the run)."""
    def walk(v):
        if isinstance(v, dict):
            for x in v.values():
                yield from walk(x)
        elif isinstance(v, list):
            for x in v:
                yield from walk(x)
        elif isinstance(v, str):
            yield v
    for n, c in data[M].items():
        for s in walk(c):
            assert "://" not in s and not s.startswith("/"), (n, s)


# ---- juice-shop safety mode (plan 11 V2 / Q11) ----------------------------

def test_juice_shop_safety_mode_is_off_and_contained(data):
    import json
    t = next(t for t in data["targets"] if t["name"] == "juice-shop")
    assert json.loads(t["env"]["NODE_CONFIG"]) == {"challenges": {"safetyMode": "disabled"}}
    import lab_ctl
    args = lab_ctl.container_run_args(t)
    assert f"127.0.0.1:{t['port']}:{t['container_port']}" in args     # loopback-only publish
    assert lab_manifest.LAB_NET in args                                # internal lab net
    assert "NODE_CONFIG=" + t["env"]["NODE_CONFIG"] in args


# ---- #163 step 4 T3: full_run_exceptions ----------------------------------

FX = "full_run_exceptions"


def test_full_run_exceptions_exist_and_have_reasons(data):
    assert data[FX]
    for ex in data[FX]:
        assert str(ex["reason"]).strip() and ex["capabilities"]


def test_full_run_exception_missing_reason_or_empty(data, graph):
    data[FX][0]["reason"] = " "
    assert any("full_run_exceptions[0]" in p and "reason" in p for p in problems(data, graph))
    data[FX][0]["reason"] = "x"
    data[FX][0]["capabilities"] = []
    assert any("full_run_exceptions[0]" in p and "capabilities" in p for p in problems(data, graph))


def test_full_run_exception_unknown_entry_is_rejected(data, graph):
    data[FX][0]["capabilities"].append("no-such-capability")
    data[FX][0]["capabilities"].append("idor-mcp.no_such_tool")
    assert sum("unknown to wiring_graph" in p for p in problems(data, graph)) == 2


def test_full_run_exception_listed_twice_is_rejected(data, graph):
    cap = data[FX][0]["capabilities"][0]
    data[FX][1]["capabilities"].append(cap)
    assert any(cap in p and "twice" in p for p in problems(data, graph))


def test_full_run_exception_tool_under_an_excepted_server_is_stale(data, graph):
    server = next(c for ex in data[FX] for c in ex["capabilities"] if "." not in c and c in graph.mcp_tools)
    tool = sorted(graph.mcp_tools[server])[0]
    data[FX][0]["capabilities"].append(f"{server}.{tool}")
    assert any(f"{server}.{tool}" in p and "stale" in p for p in problems(data, graph))


def test_full_run_exception_for_a_target_class_signal_is_stale(data, graph):
    # sqlmap-mcp.test_injection is the Tier A signal of a T class: it must be USED, not excepted
    data[FX][0]["capabilities"].append("sqlmap-mcp.test_injection")
    data[FX][0]["capabilities"].append("injection-and-rce")   # owning skill of a T class
    out = problems(data, graph)
    assert any("sqlmap-mcp.test_injection" in p and "stale" in p for p in out)
    assert any("injection-and-rce" in p and "stale" in p for p in out)


def test_full_run_exceptions_do_not_excuse_burp_or_core_agents(data, graph):
    flat = {c for ex in data[FX] for c in ex["capabilities"]}
    assert "burp" not in flat                      # plan 9 Q9: Burp must be up, not an exception
    assert not flat & {"huntbrain", "recon-agent", "scan-agent", "exploit-agent",
                       "chain-planner", "report-agent"}
