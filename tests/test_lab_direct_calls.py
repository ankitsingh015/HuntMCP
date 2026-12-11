"""#163 step 3 -- deterministic direct-call layer: each lab_calls case calls the
REAL MCP tool through its REAL server under the `huntmcp-lab` engagement (a
per-process pointer file; the global pointer is never touched) with the scope
gate hook in front and the budget guard / audit log left on.

Wiring/coverage only; no answer keys. Fixture targets are started by the test
(and stopped again) unless a lab is already up.
"""
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests", "lab"))

import engagement_paths  # noqa: E402
import lab_call  # noqa: E402
import lab_calls  # noqa: E402
import lab_ctl  # noqa: E402
import lab_manifest  # noqa: E402

DATA = lab_manifest.load_raw()
TARGETS = {t["name"]: t for t in DATA["targets"]}


# ---- runner safety (no lab needed) ----------------------------------------

def _pointer(tmp_path, slug):
    p = tmp_path / "ptr"
    p.write_text(slug)
    return str(p)


def test_runner_refuses_when_pointer_is_not_the_lab_engagement(tmp_path):
    why = lab_call.refuse_reason({"url": "http://127.0.0.1:18085/graphql"}, _pointer(tmp_path, "bentley"))
    assert why and "not the lab engagement" in why
    assert lab_call.refuse_reason({}, str(tmp_path / "missing")) is not None


@pytest.mark.parametrize("arg", [{"url": "https://example.org/x"}, {"target": "http://10.0.0.5/"},
                                 {"domain": "evil.test.example.com"}, {"url": "http://127.0.0.1.evil.com/"},
                                 {"domains": "127.0.0.1,example.org"}, {"hosts": ["127.0.0.1", "8.8.8.8"]},
                                 {"note": "see https://example.org/x"}])
def test_runner_refuses_non_loopback_hosts(tmp_path, arg):
    why = lab_call.refuse_reason(arg, _pointer(tmp_path, "huntmcp-lab"))
    assert why and "not loopback" in why


def test_lab_aliases_are_only_accepted_for_sandboxed_calls(tmp_path):
    """An alias resolves only inside the --internal lab network. A host-side tool would
    resolve it through the host's DNS (search domains) -> possibly a real host."""
    ptr = _pointer(tmp_path, "huntmcp-lab")
    arg = {"url": "http://hm-lab-juice-shop:3000/"}
    assert "not loopback" in lab_call.refuse_reason(arg, ptr)
    assert lab_call.refuse_reason(arg, ptr, sandboxed=True) is None
    # sandboxed does not widen anything else
    assert lab_call.refuse_reason({"url": "http://hm-lab-other:3000/"}, ptr, sandboxed=True)
    assert lab_call.refuse_reason({"url": "https://example.org/"}, ptr, sandboxed=True)


def test_runner_treats_only_the_lab_network_env_as_sandboxed(tmp_path, monkeypatch):
    monkeypatch.setenv("HUNTMCP_ACTIVE_POINTER", _pointer(tmp_path, "huntmcp-lab"))
    monkeypatch.setattr(lab_call, "run_gate", lambda *a: (False, "blocked"))
    arg = {"url": "http://hm-lab-juice-shop:3000/"}
    monkeypatch.delenv("HUNTMCP_BENCH_NETWORK", raising=False)
    assert lab_call.runner("idor-mcp", "sweep_idor", arg)["gate"] == "refused"
    monkeypatch.setenv("HUNTMCP_BENCH_NETWORK", "huntmcp-bench-net-x")
    assert lab_call.runner("idor-mcp", "sweep_idor", arg)["gate"] == "refused"
    monkeypatch.setenv("HUNTMCP_BENCH_NETWORK", lab_manifest.LAB_NET)
    assert lab_call.runner("httpx-mcp", "probe_hosts", arg)["gate"] == "blocked"   # got past the host check


def test_runner_accepts_loopback_with_lab_pointer(tmp_path):
    ok = {"url": "http://127.0.0.1:18085/graphql", "domain": "localhost:1", "target": "http://a.localhost/"}
    assert lab_call.refuse_reason(ok, _pointer(tmp_path, "huntmcp-lab")) is None


def test_a_gate_block_means_the_tool_is_never_loaded_or_called(tmp_path, monkeypatch):
    monkeypatch.setenv("HUNTMCP_ACTIVE_POINTER", _pointer(tmp_path, "huntmcp-lab"))
    monkeypatch.setattr(lab_call, "run_gate", lambda *a: (False, "BLOCKED by scope gate: test"))
    monkeypatch.setattr(lab_call, "_load_server", lambda s: pytest.fail("server must not load after a block"))
    out = lab_call.runner("idor-mcp", "sweep_idor", {"url": "http://127.0.0.1:1/{id}"})
    assert out["gate"] == "blocked" and "BLOCKED" in out["detail"]


def test_real_scope_gate_hook_is_what_runs_first(tmp_path, monkeypatch):
    """The hook is executed as a subprocess exactly as Claude Code does; loopback
    is allowed by the hook's own policy, so this proves it ran and exited 0."""
    monkeypatch.setenv("HUNTMCP_ACTIVE_POINTER", _pointer(tmp_path, "huntmcp-lab"))
    ok, _ = lab_call.run_gate("discspec-mcp", "discover_from_graphql", {"url": "http://127.0.0.1:18085/graphql"})
    assert ok
    ok, detail = lab_call.run_gate("discspec-mcp", "discover_from_graphql", {"url": "https://not-in-scope.invalid/x"})
    assert not ok and "scope" in detail.lower()


# ---- the cases ---------------------------------------------------------------

def _runnable():
    return [c for c in lab_calls.CASES if not c.blocked]


@pytest.fixture(scope="module")
def lab(tmp_path_factory):
    """Fixtures up (unless already healthy), an ISOLATED engagements root (never the
    real data/engagements), a per-process pointer file. Always torn down."""
    needed = sorted({c.target for c in _runnable()})
    containers = [n for n in needed if TARGETS[n]["kind"] == "container"]
    missing = [TARGETS[n]["image"] for n in containers if not lab_ctl.image_present(TARGETS[n]["image"])]
    if missing:
        pytest.skip(f"container images not present locally: {missing}")
    todo = [n for n in needed if lab_ctl.http_status(TARGETS[n]) != 200]
    old_root = engagement_paths.ENGAGEMENTS_ROOT
    old_state = os.environ.get("HUNTMCP_LAB_STATE_DIR")
    root = str(tmp_path_factory.mktemp("engagements"))
    try:
        busy = [TARGETS[n]["port"] for n in todo if lab_ctl.port_in_use(TARGETS[n]["port"])]
        if busy:
            pytest.skip(f"lab ports busy and not healthy: {busy}")
        if todo:
            os.environ["HUNTMCP_LAB_STATE_DIR"] = str(tmp_path_factory.mktemp("labstate"))
            rows = lab_ctl.up(names=todo, timeout=120)
            bad = [r["name"] for r in rows if r["status"] != 200]
            assert not bad, f"lab targets not ready: {bad}"
        engagement_paths.ENGAGEMENTS_ROOT = root
        lab_ctl.ensure_engagement()
        pointer = tmp_path_factory.mktemp("ptr") / ".active"
        pointer.write_text(lab_manifest.ENGAGEMENT_SLUG)
        yield {"pointer": str(pointer), "root": root}
    finally:
        engagement_paths.ENGAGEMENTS_ROOT = old_root
        # stop only what THIS fixture started; a lab the user brought up stays up
        for n in todo:
            t = TARGETS[n]
            (lab_ctl._stop_fixture if t["kind"] == "fixture" else lab_ctl._stop_container)(t)
        if any(TARGETS[n]["kind"] == "container" for n in todo):
            lab_ctl.remove_network()
        if old_state is None:
            os.environ.pop("HUNTMCP_LAB_STATE_DIR", None)
        else:
            os.environ["HUNTMCP_LAB_STATE_DIR"] = old_state


@pytest.mark.parametrize("case", lab_calls.CASES, ids=lambda c: c.id)
def test_direct_call(case, lab):
    if case.blocked:
        pytest.skip("BLOCKED: " + case.blocked)
    res = lab_call.invoke(case.server, case.tool, case.args(), pointer_path=lab["pointer"],
                          engagements_root=lab["root"], poll=case.poll, extra_env=case.env)
    assert res["gate"] == "allowed", res
    assert case.check(res["output"]) == [], res["output"][:1500]


def test_audit_stays_on_during_direct_calls(lab):
    audit = os.path.join(lab["root"], lab_manifest.ENGAGEMENT_SLUG, "audit.jsonl")
    before = sum(1 for _ in open(audit)) if os.path.exists(audit) else 0
    case = next(c for c in lab_calls.CASES if c.capability == "idor-mcp.sweep_idor")
    res = lab_call.invoke(case.server, case.tool, case.args(), pointer_path=lab["pointer"],
                          engagements_root=lab["root"])
    assert res["gate"] == "allowed"
    lines = [json.loads(line) for line in open(audit)]
    assert len(lines) > before, "the audit log recorded nothing: audit guard bypassed?"
    # #180: the tool-call budget is gone -- a real Tier-2 call must not write budget.json.
    assert not os.path.exists(os.path.join(lab["root"], lab_manifest.ENGAGEMENT_SLUG, "budget.json"))


def test_global_pointer_is_never_touched(lab):
    real = os.path.join(ROOT, "data", ".active-engagement")
    before = open(real).read() if os.path.exists(real) else None
    case = _runnable()[0]
    lab_call.invoke(case.server, case.tool, case.args(), pointer_path=lab["pointer"], engagements_root=lab["root"])
    after = open(real).read() if os.path.exists(real) else None
    assert before == after


def test_cases_never_write_into_the_real_lab_engagement(lab):
    real = os.path.join(ROOT, "data", "engagements", lab_manifest.ENGAGEMENT_SLUG, "audit.jsonl")
    before = os.path.getmtime(real) if os.path.exists(real) else None
    case = next(c for c in lab_calls.CASES if c.capability == "idor-mcp.sweep_idor")
    lab_call.invoke(case.server, case.tool, case.args(), pointer_path=lab["pointer"], engagements_root=lab["root"])
    assert (os.path.getmtime(real) if os.path.exists(real) else None) == before
