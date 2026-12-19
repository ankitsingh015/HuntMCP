"""thinking-mcp (C1 + C2) server wrappers and registration."""
import importlib.util
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

_spec = importlib.util.spec_from_file_location(
    "thinking_server", os.path.join(ROOT, "mcp-servers", "thinking-mcp", "server.py"))
srv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(srv)


def _env(tmp_path, monkeypatch):
    walk = tmp_path / "ui-walk"
    walk.mkdir()
    monkeypatch.setenv("HUNTMCP_UI_WALK_DIR", str(walk))
    monkeypatch.setenv("HUNTMCP_PROVENANCE_PATH", str(tmp_path / "prov.json"))
    monkeypatch.setenv("HUNTMCP_ASSUMPTIONS_PATH", str(tmp_path / "assume.json"))
    monkeypatch.setenv("HUNTMCP_THINKING_PATTERNS", str(tmp_path / "patterns.jsonl"))
    monkeypatch.setenv("HUNTMCP_LINKING_PATH", str(tmp_path / "linking.json"))
    return walk


def _inv(walk_id, identity, forms):
    return {"walk_id": walk_id, "identity_label": identity, "pages": [
        {"url": action, "inputs": [{"name": n, "type": t, "label": "", "form_action": action,
                                    "form_method": "post"} for n, t in fields], "api_edges": []}
        for action, fields in forms]}


def test_seed_then_next_then_record_to_falsified(tmp_path, monkeypatch):
    walk = _env(tmp_path, monkeypatch)
    (walk / "w1.json").write_text(json.dumps(_inv("w1", "staff1", [
        ("http://127.0.0.1:9/staff/users/5/contact", [("email", "email")])])))
    (walk / "w2.json").write_text(json.dumps(_inv("w2", "user1", [
        ("http://127.0.0.1:9/login", [("email", "email"), ("password", "password")])])))
    out = srv.seed_provenance()
    assert "writers +1" in out and "readers +1" in out and "assumptions +1" in out
    nxt = srv.next_assumptions(limit=1)
    assert "A1" in nxt and "ORACLE" in nxt and "CONTROL" in nxt
    for _ in range(3):
        srv.record_run("A1", "test", True, "attacker session whoami = victim id")
    out = srv.record_run("A1", "control", False, "own account only")
    assert "falsified" in out and "create_finding" in out
    st = srv.thinking_status()
    assert "falsified: 1" in st and "DONE" in st


def test_agent_edits_replan_and_errors_are_text(tmp_path, monkeypatch):
    _env(tmp_path, monkeypatch)
    out = srv.add_writer("payout", "PUT", "http://127.0.0.1:9/support/accounts/3/payout", "iban", "support1")
    assert out.startswith("writer W")
    out = srv.add_reader("payout", "POST", "http://127.0.0.1:9/billing/withdraw", "billing")
    assert out.startswith("reader R") and "assumptions +1" in out
    assert srv.add_reader("payout", "POST", "http://127.0.0.1:9/x", "bogus").startswith("error:")
    assert srv.set_verification("W404", "none", "x").startswith("error:")
    assert srv.record_run("A404", "test", True, "x").startswith("error:")
    g = srv.provenance_graph()
    assert "payout" in g and "support" in g and "billing" in g
    aid = srv.add_assumption("invites are single-use", '["accept one invite twice"]',
                             "second accept succeeds", "a single accept")
    assert aid.startswith("assumption A")
    assert srv.add_assumption("x", '{"1": "login as A"}', "o", "c").startswith("error:")
    assert srv.add_assumption("x", "one plain step", "o", "c").startswith("assumption A")
    assert "n/a" in srv.mark_assumption_na(aid.split()[1], "no invites in this app")
    st = srv.thinking_status()
    assert "OPEN" in st                       # the payout pair is still untested


def test_sso_walk_seeds_linking_assumptions_c3(tmp_path, monkeypatch):
    walk = _env(tmp_path, monkeypatch)
    inv = _inv("w1", None, [("http://127.0.0.1:9/signup", [("email", "email"), ("password", "password")])])
    inv["sso"] = {"endpoints": [{"role": "authorize", "method": "GET", "in_scope": True,
                                 "url": "http://127.0.0.1:8/idp/authorize?client_id=c&state=SECRET",
                                 "page": "http://127.0.0.1:9/"}]}
    (walk / "w1.json").write_text(json.dumps(inv))
    out = srv.seed_provenance()
    assert "assumptions +2" in out                    # idp-claim-trust + pre-account-takeover
    nxt = srv.next_assumptions(limit=0)
    assert "[linking/pre-account-takeover]" in nxt and "[linking/idp-claim-trust]" in nxt
    assert "SECRET" not in nxt
    g = srv.provenance_graph()
    assert "identity linking (C3)" in g and "SSO http://127.0.0.1:8/idp/authorize" in g
    assert "sign-up writer" in g


def test_add_sso_entry_tool_replans_and_validates(tmp_path, monkeypatch):
    _env(tmp_path, monkeypatch)
    assert srv.add_sso_entry("not-a-url").startswith("error:")
    out = srv.add_sso_entry("https://accounts.idp.test/o/oauth2/auth?client_id=x", "http://127.0.0.1:9/login")
    assert out.startswith("SSO entry S1") and "assumptions +1" in out      # idp-claim-trust needs nothing else
    g = srv.provenance_graph()
    assert "SSO https://accounts.idp.test/o/oauth2/auth" in g and "(agent)" in g
    assert "missing" in g                              # tells the agent which facets were not seen


def test_thinking_status_empty_is_not_done(tmp_path, monkeypatch):
    _env(tmp_path, monkeypatch)
    assert "NOT STARTED" in srv.thinking_status()


def test_registered_and_enabled():
    servers = json.load(open(os.path.join(ROOT, ".mcp.json")))["mcpServers"]
    assert "thinking-mcp" in servers
    assert servers["thinking-mcp"]["args"][0].endswith("mcp-servers/thinking-mcp/server.py")
    settings = json.load(open(os.path.join(ROOT, ".claude", "settings.json")))
    assert "thinking-mcp" in settings["enabledMcpjsonServers"]


def test_hunting_agents_can_reach_it():
    for agent in ("huntbrain", "exploit-agent"):
        text = open(os.path.join(ROOT, ".claude", "agents", f"{agent}.md")).read()
        head = text.split("---")[1]
        assert "mcp__thinking-mcp" in head, agent
    runbook = open(os.path.join(ROOT, ".claude", "skills", "hunt-runbook", "SKILL.md")).read()
    assert "seed_provenance" in runbook and "next_assumptions" in runbook


def test_hunt_ledger_shows_thinking_core(tmp_path, monkeypatch):
    _env(tmp_path, monkeypatch)
    import hunt_ledger
    led = {"manifest": {"counts": {"open": 0, "tested": 0, "covered": 0, "na": 0}, "nodes": []},
           "roles_missing": [], "owner_set": True, "open_hypotheses": None,
           "knowledge": {"trace_found": False}, "thinking": hunt_ledger.thinking_summary()}
    assert any("not started" in line for line in hunt_ledger.summary_lines(led))
    srv.add_assumption("invites are single-use", "accept twice", "second accept works", "accept once")
    led["thinking"] = hunt_ledger.thinking_summary()
    line = next(x for x in hunt_ledger.summary_lines(led) if x.startswith("Thinking core"))
    assert "1 assumptions, 1 open" in line and "not done" in line
