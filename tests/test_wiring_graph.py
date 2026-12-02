"""#163 step 1 -- each wiring check fires on its own class of breakage.

Builds a tiny synthetic repo in tmp_path (one command, two agents, one skill,
two servers) that is fully wired, proves it passes, then breaks one edge at a
time and asserts the matching check reports it.
"""
from __future__ import annotations

import json
import textwrap
from pathlib import Path

import wiring_graph


def _write(p: Path, text: str):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(textwrap.dedent(text).lstrip())


def _repo(tmp_path: Path, *, mcp=None, enabled=None, disabled=None, brain_tools=None,
          worker_tools="Read, mcp__alpha-mcp", worker_body="Call `Skill` `xss`.\n",
          command_body="Invoke the `brain` agent.\n") -> Path:
    root = tmp_path / "repo"
    servers = mcp if mcp is not None else {"alpha-mcp": "alpha-mcp", "beta-mcp": "beta-mcp"}
    _write(root / ".mcp.json", json.dumps({"mcpServers": {
        name: {"command": "x", "args": [f"${{CLAUDE_PROJECT_DIR:-.}}/mcp-servers/{d}/server.py"]}
        for name, d in servers.items()
    }}))
    for d in ("alpha-mcp", "beta-mcp"):
        _write(root / "mcp-servers" / d / "server.py", """
            app = object()
            @app.tool()
            def ping(x: str) -> str:
                return x
        """)
    _write(root / ".claude" / "settings.json", json.dumps({
        "enabledMcpjsonServers": enabled if enabled is not None else ["alpha-mcp", "beta-mcp"],
        "disabledMcpjsonServers": disabled or [],
    }))
    _write(root / ".claude" / "skills" / "xss" / "SKILL.md", "---\nname: xss\ndescription: d\n---\n")
    _write(root / ".claude" / "agents" / "brain.md",
           "---\nname: brain\ndescription: d\ntools: "
           + (brain_tools or "Read, Agent(worker), mcp__beta-mcp")
           + "\n---\nUse `mcp__beta-mcp` `ping(x)`.\n")
    _write(root / ".claude" / "agents" / "worker.md",
           f"---\nname: worker\ndescription: d\ntools: {worker_tools}\n---\n{worker_body}")
    _write(root / ".claude" / "commands" / "go.md", f"---\ndescription: d\n---\n{command_body}")
    return root


def _all(root, personal=frozenset(), known_disabled=frozenset()):
    g = wiring_graph.load(str(root))
    return (wiring_graph.check_registry(g, set(known_disabled))
            + wiring_graph.check_dangling(g, set(personal))
            + wiring_graph.check_body_refs_granted(g, set())
            + wiring_graph.check_orphans(g, set(), set(), set(), set(personal)))


def test_fully_wired_synthetic_repo_passes(tmp_path):
    root = _repo(tmp_path)
    assert _all(root) == []
    g = wiring_graph.load(str(root))
    assert g.agents["brain"].spawns == {"worker"}
    assert g.commands["go"].agents == {"brain"}
    assert g.mcp_tools["alpha-mcp"] == {"ping"}


def test_dangling_server_in_agent_tools(tmp_path):
    root = _repo(tmp_path, worker_tools="Read, mcp__alpha-mcp, mcp__ghost-mcp")
    probs = wiring_graph.check_dangling(wiring_graph.load(str(root)), set())
    assert any("mcp__ghost-mcp" in p and "worker.md" in p for p in probs)


def test_dangling_skill_and_agent_and_tool(tmp_path):
    root = _repo(tmp_path, brain_tools="Read, Agent(worker, phantom), mcp__beta-mcp",
                 worker_body="Call `Skill` `nope`. Then `mcp__alpha-mcp` `missing_tool(a)`.\n")
    probs = wiring_graph.check_dangling(wiring_graph.load(str(root)), set())
    assert any("'phantom'" in p for p in probs)
    assert any("`Skill` `nope`" in p for p in probs)
    assert any("missing_tool" in p for p in probs)


def test_dangling_command_agent_and_server(tmp_path):
    root = _repo(tmp_path, command_body="Invoke the `ghost` agent, then gamma-mcp.\n")
    probs = wiring_graph.check_dangling(wiring_graph.load(str(root)), set())
    assert any("`ghost` agent" in p for p in probs)
    assert any("gamma-mcp" in p for p in probs)


def test_orphan_server_skill_and_agent(tmp_path):
    root = _repo(tmp_path, brain_tools="Read, mcp__alpha-mcp", worker_body="nothing\n")
    probs = wiring_graph.check_orphans(wiring_graph.load(str(root)), set(), set(), set(), set())
    assert any("'beta-mcp'" in p and "orphan" in p for p in probs)
    assert any("skill 'xss'" in p for p in probs)
    assert any("agent 'worker'" in p for p in probs)


def test_orphan_allowlist_suppresses_and_goes_stale(tmp_path):
    root = _repo(tmp_path, worker_body="nothing\n")
    g = wiring_graph.load(str(root))
    assert wiring_graph.check_orphans(g, set(), {"xss"}, set(), set()) == []
    root2 = _repo(tmp_path / "b")
    stale = wiring_graph.check_orphans(wiring_graph.load(str(root2)), set(), {"xss"}, set(), set())
    assert any("stale" in p and "'xss'" in p for p in stale)


def test_enabled_but_unregistered_and_registered_but_disabled(tmp_path):
    root = _repo(tmp_path, enabled=["alpha-mcp", "zombie-mcp"], disabled=["beta-mcp"])
    probs = wiring_graph.check_registry(wiring_graph.load(str(root)), set())
    assert any("'zombie-mcp'" in p and "not in .mcp.json" in p for p in probs)
    assert any("'beta-mcp'" in p and "not enabled" in p for p in probs)
    # documented disabled-by-default: accepted
    assert not any("beta-mcp" in p for p in
                   wiring_graph.check_registry(wiring_graph.load(str(root)), {"beta-mcp"}))


def test_registered_server_with_missing_script_and_double_listed(tmp_path):
    root = _repo(tmp_path, mcp={"alpha-mcp": "alpha-mcp", "beta-mcp": "beta-mcp",
                                "lost-mcp": "lost-mcp"},
                 enabled=["alpha-mcp", "beta-mcp", "lost-mcp"], disabled=["alpha-mcp"])
    probs = wiring_graph.check_registry(wiring_graph.load(str(root)), set())
    assert any("'lost-mcp'" in p and "missing server script" in p for p in probs)
    assert any("'alpha-mcp'" in p and "BOTH" in p for p in probs)


def test_body_ref_not_granted(tmp_path):
    root = _repo(tmp_path, worker_body="Call `Skill` `xss`, then use `mcp__beta-mcp`.\n")
    g = wiring_graph.load(str(root))
    probs = wiring_graph.check_body_refs_granted(g, set())
    assert any("worker" in p and "mcp__beta-mcp" in p for p in probs)
    assert wiring_graph.check_body_refs_granted(g, {("worker", "beta-mcp")}) == []


def test_personal_server_allowlist_goes_stale_when_unreferenced(tmp_path):
    root = _repo(tmp_path)
    probs = wiring_graph.check_orphans(wiring_graph.load(str(root)), set(), set(), set(), {"burp"})
    assert any("'burp'" in p and "stale" in p for p in probs)


def test_hard_wrapped_skill_name_is_joined(tmp_path):
    """recon-agent.md hard-wraps `Skill` `information-\n   disclosure`."""
    root = _repo(tmp_path, worker_body="Call `Skill` `xss` and `Skill` `information-\n   disclosure`.\n")
    g = wiring_graph.load(str(root))
    assert "information-disclosure" in g.agents["worker"].skill_calls


def test_registered_server_without_repo_script_is_reported(tmp_path):
    root = _repo(tmp_path)
    data = json.loads((root / ".mcp.json").read_text())
    data["mcpServers"]["npx-mcp"] = {"command": "npx", "args": ["@vendor/some-mcp"]}
    (root / ".mcp.json").write_text(json.dumps(data))
    probs = wiring_graph.check_registry(wiring_graph.load(str(root)), set())
    assert any("'npx-mcp'" in p and "no *.py arg" in p for p in probs)
