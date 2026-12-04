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


def test_class_with_target_and_no_target_entry_is_rejected(data, graph):
    covered = data["targets"][0]["classes"][0]
    data["no_target"][covered] = "oops"
    assert any(covered in p for p in problems(data, graph))


def test_vocabulary_class_with_neither_target_nor_reason_is_rejected(data, graph):
    data["classes"].append("orphan-class")
    assert any("orphan-class" in p for p in problems(data, graph))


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
