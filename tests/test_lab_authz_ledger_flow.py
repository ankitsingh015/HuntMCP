"""BROKEN-1 real-flow check: the hunt-runbook authz path, through the REAL MCP servers.

Each step is a separate `lab_call.invoke` (own process, real server, real scope-gate hook,
audit log on) under one isolated `huntmcp-lab` engagement, so the steps share ONLY the
on-disk surface map and case.db -- exactly like an agent calling the tools one by one:

    surface-map-mcp.add_node(service)
    -> idor-mcp.replay_authz_matrix(node_id, emit_finding=True, role=other-tenant)
    -> surface-map-mcp.ledger  => authz:other-tenant:read is FINDING

Unit tests were green while this flow was broken (the matrix's finding never reached the
ledger cell), so this case exists on purpose. The lab loads servers in-process and does not
read .mcp.json, so HUNTMCP_VALAUTHZ=1 is passed here explicitly (the shipped config sets it
for idor-mcp). The protected refusal cases in tests/lab/lab_calls.py are untouched.
"""
import json
import os
import re
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests", "lab"))

import engagement_paths  # noqa: E402
import lab_call  # noqa: E402
import lab_calls  # noqa: E402
import lab_ctl  # noqa: E402
import lab_manifest  # noqa: E402

TARGET = next(t for t in lab_manifest.load_raw()["targets"] if t["name"] == "authz")


@pytest.fixture(scope="module")
def lab(tmp_path_factory):
    """The authz fixture up (unless already healthy), an ISOLATED engagements root, a
    per-process pointer. Stops only what it started."""
    started = lab_ctl.http_status(TARGET) != 200
    old_root = engagement_paths.ENGAGEMENTS_ROOT
    old_state = os.environ.get("HUNTMCP_LAB_STATE_DIR")
    root = str(tmp_path_factory.mktemp("engagements"))
    try:
        if started:
            if lab_ctl.port_in_use(TARGET["port"]):
                pytest.skip(f"authz lab port busy and not healthy: {TARGET['port']}")
            os.environ["HUNTMCP_LAB_STATE_DIR"] = str(tmp_path_factory.mktemp("labstate"))
            rows = lab_ctl.up(names=["authz"], timeout=60)
            assert all(r["status"] == 200 for r in rows), rows
        engagement_paths.ENGAGEMENTS_ROOT = root
        lab_ctl.ensure_engagement()
        pointer = tmp_path_factory.mktemp("ptr") / ".active"
        pointer.write_text(lab_manifest.ENGAGEMENT_SLUG)
        yield {"pointer": str(pointer), "root": root}
    finally:
        engagement_paths.ENGAGEMENTS_ROOT = old_root
        if started:
            lab_ctl._stop_fixture(TARGET)
        if old_state is None:
            os.environ.pop("HUNTMCP_LAB_STATE_DIR", None)
        else:
            os.environ["HUNTMCP_LAB_STATE_DIR"] = old_state


def _call(lab, server, tool, args, env=None):
    res = lab_call.invoke(server, tool, args, pointer_path=lab["pointer"], engagements_root=lab["root"],
                          extra_env=env)
    assert res["gate"] == "allowed", res
    return res["output"]


def test_matrix_leak_shows_as_finding_in_the_ledger(lab):
    out = _call(lab, "surface-map-mcp", "add_node",
                {"kind": "service", "label": "Ledger API", "signature": "svc:ledger"})
    nid = int(re.search(r"#(\d+)", out).group(1))

    out = _call(lab, "idor-mcp", "replay_authz_matrix", {
        "url": lab_calls.url("authz", "/authz/refs"), "carried_path": "ledger_ref",
        "step2_url_template": lab_calls.url("authz", "/authz/ledger/{carried}"),
        "owner_bearer_token": lab_calls.ALICE,
        "identities_json": json.dumps([{"name": "bobby", "bearer_token": lab_calls.BOB,
                                        "role": "other-tenant"}]),
        "emit_finding": True, "node_id": nid,
    }, env={"HUNTMCP_VALAUTHZ": "1"})
    assert "bobby: LEAKED" in out, out[:1500]
    assert re.search(rf"node #{nid} authz:other-tenant:read -> FINDING #\d+", out), out[:1500]
    assert "left OPEN" not in out

    led = _call(lab, "surface-map-mcp", "ledger", {})
    assert re.search(r"\b1 finding\b", led), led[:1500]
    line = next(ln for ln in led.splitlines() if "authz:other-tenant:read" in ln)
    assert "FINDING" in line, led[:1500]
    others = [ln for ln in led.splitlines() if "authz:read-only:read" in ln]
    assert others and all("NOT REACHED" in ln for ln in others), led[:1500]
