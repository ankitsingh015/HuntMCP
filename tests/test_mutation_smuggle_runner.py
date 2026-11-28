"""Spec 3c, Task 4: Runner.run_smuggling -- the gates around the probes (grant, scope,
payment host, host cap, cumulative cap, budget, block signal), browser-free."""

import asyncio
import os
import sys
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers"))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers", "browser-mcp"))
sys.path.insert(0, os.path.join(ROOT, "tests", "fixtures", "ui_walk_target"))

import browser_confirm  # noqa: E402
import mutation_runner as MR  # noqa: E402
import mutation_smuggle as S  # noqa: E402
from budget_guard import BudgetExceeded  # noqa: E402
from smuggle_server import SmuggleServer  # noqa: E402
from ui_walk_grant import Grant  # noqa: E402

GRANT = Grant(canary_submit=True, real_submit_cap_per_walk=200)
STALL, TIMEOUT = 0.6, 1.2


@pytest.fixture(autouse=True)
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("HUNTMCP_UI_WALK_DIR", str(tmp_path))
    monkeypatch.setattr(browser_confirm, "_enforce_budget", lambda *_a, **_k: {})
    monkeypatch.setattr(S, "TIMEOUT_S", TIMEOUT)
    made = []

    def make(mode, **kw):
        s = SmuggleServer(mode, **kw).start()
        made.append(s)
        return s

    yield make
    for s in made:
        s.stop()


def entries(*urls):
    return [{"replay_id": f"r{i}", "method": "GET", "url": u, "headers": {}, "body": None}
            for i, u in enumerate(urls)]


def runner(urls, *, grant=GRANT, scope=lambda u: True, max_sent=400, delay=0.0):
    rep = {"entries": entries(*urls), "self_ids": []}
    plan = {"walk_id": "w1", "plan_id": "p1", "requests": []}
    return MR.Runner(plan, rep, scope=scope, grant=grant, max_sent=max_sent, delay=delay, wall_clock_s=600)


def go(r, **kw):
    return asyncio.run(r.run_smuggling(stall_s=STALL, timeout_s=TIMEOUT, **kw))


def hosts(r):
    return {h["host"]: h for h in r.res["smuggling"]["hosts"]}


def test_disabled_by_default_writes_nothing():
    r = runner(["http://127.0.0.1:1/x"])
    assert r.res.get("smuggling", {}).get("enabled", False) is False


def test_no_grant_opens_no_socket(env):
    s = env("cl_te")
    r = runner([f"http://127.0.0.1:{s.port}/x"], grant=None)
    go(r)
    h = hosts(r)["127.0.0.1"]
    assert h["why_not"] == "needs grant" and h["sends"] == 0
    time.sleep(0.2)
    assert s.conns == [] and r.res["sent"] == 0 and r.res["candidates"] == []


def test_grant_host_subset_is_honoured(env):
    s = env("cl_te")
    g = Grant(canary_submit=True, hosts=["other.example.com"], real_submit_cap_per_walk=200)
    r = runner([f"http://127.0.0.1:{s.port}/x"], grant=g)
    go(r)
    assert hosts(r)["127.0.0.1"]["why_not"] == "needs grant" and s.conns == []


def test_out_of_scope_host_never_probed(env):
    s = env("cl_te")
    r = runner([f"http://127.0.0.1:{s.port}/x"], scope=lambda u: False)
    go(r)
    assert hosts(r)["127.0.0.1"]["why_not"] == "out of scope" and s.conns == []


def test_payment_host_never_probed(env):
    s = env("cl_te")
    r = runner([f"http://127.0.0.1:{s.port}/x"])
    import ui_walk_logic as L
    orig = L.is_payment_host
    L.is_payment_host = lambda h: True
    try:
        go(r)
    finally:
        L.is_payment_host = orig
    assert hosts(r)["127.0.0.1"]["why_not"] == "payment host" and s.conns == []


def test_vulnerable_gives_candidate_patched_none(env):
    v, p = env("cl_te"), env("patched")
    r = runner([f"http://127.0.0.1:{v.port}/a"])
    go(r)
    h = hosts(r)["127.0.0.1"]
    assert h["verdict"] == "positive" and h["probe"] == "CL.TE"
    assert [c["type"] for c in r.res["candidates"]] == ["smuggling-candidate"]
    assert r.res["sent"] == 3 and r.counter.used() == 3          # baseline + probe + replicate, all counted
    r2 = runner([f"http://127.0.0.1:{p.port}/a"])
    go(r2)
    assert hosts(r2)["127.0.0.1"]["verdict"] == "negative" and r2.res["candidates"] == []


def test_wire_hygiene_one_request_per_connection_no_credentials(env):
    p = env("patched")
    r = runner([f"http://127.0.0.1:{p.port}/a"])
    go(r)
    time.sleep(0.4)
    assert len(p.conns) == r.res["sent"] == 1 + 2 * len(S.TE_VARIANTS)
    assert all(c["close"] and c["extra"] == 0 for c in p.conns)
    names = {n.lower() for c in p.conns for n in c["names"]}
    assert not names & {"cookie", "authorization"}
    assert all(c["head"].startswith(b"POST / HTTP/1.1") for c in p.conns)   # never a recorded path


def test_slow_server_is_inconclusive_not_negative_and_no_candidate(env):
    s = env("slow", delay=0.5)
    r = runner([f"http://127.0.0.1:{s.port}/a"])
    asyncio.run(r.run_smuggling(stall_s=0.8, timeout_s=TIMEOUT))
    h = hosts(r)["127.0.0.1"]
    assert h["verdict"] == "inconclusive" and r.res["candidates"] == []


def test_max_three_hosts_and_distinct(env):
    servers = [env("patched") for _ in range(5)]
    urls = [f"http://127.0.0.1:{s.port}/a" for s in servers] + [f"http://127.0.0.1:{servers[0].port}/b"]
    r = runner(urls)
    go(r)
    probed = [h for h in r.res["smuggling"]["hosts"] if h["verdict"]]
    assert len(probed) == 3
    assert sum(1 for h in r.res["smuggling"]["hosts"] if h["why_not"] == "host cap (3)") == 2
    assert all(not s.conns for s in servers[3:])


def test_cumulative_cap_stops_probes(env):
    s = env("patched")
    g = Grant(canary_submit=True, real_submit_cap_per_walk=20)   # try_take limit = 20 - reserve(5) = 15
    r = runner([f"http://127.0.0.1:{s.port}/a"], grant=g)
    r.counter.record(14)
    go(r)
    h = hosts(r)["127.0.0.1"]
    assert h["sends"] == 1 and h["verdict"] == "inconclusive" and "cap" in h["why"]
    assert r.counter.used() == 15


def test_max_sent_stops_probes(env):
    s = env("patched")
    r = runner([f"http://127.0.0.1:{s.port}/a"], max_sent=2)
    go(r)
    assert r.res["sent"] == 2 and hosts(r)["127.0.0.1"]["verdict"] == "inconclusive"
    assert r.res["status"] == "max_sent"


def test_budget_exhausted_stops_and_sets_status(env, monkeypatch):
    s = env("patched")
    calls = {"n": 0}

    def enforce(*_a, **_k):
        calls["n"] += 1
        if calls["n"] > 2:
            raise BudgetExceeded("budget gone")
        return {}

    monkeypatch.setattr(browser_confirm, "_enforce_budget", enforce)
    r = runner([f"http://127.0.0.1:{s.port}/a"])
    go(r)
    assert r.res["sent"] == 2 and r.res["status"] == "budget_exhausted"


def test_429_stops_the_host_as_blocked(env, monkeypatch):
    s = env("patched")
    monkeypatch.setattr(S, "send_raw", lambda *a, **k: S.Outcome(0.01, "response", 429))
    r = runner([f"http://127.0.0.1:{s.port}/a"])
    go(r)
    assert "127.0.0.1" in r.res["blocked_hosts"]
    assert hosts(r)["127.0.0.1"]["verdict"] == "inconclusive" and "block" in hosts(r)["127.0.0.1"]["why"]
    assert r.res["sent"] == 1


def test_probe_is_pinned_to_the_resolved_policy_checked_ip(env, monkeypatch):
    import scope_guard
    s = env("patched")
    seen = {}
    real = S.send_raw

    def spy(host, port, tls, data, **k):
        seen["ip"] = k.get("connect_ip")
        return real(host, port, tls, data, **k)

    monkeypatch.setattr(S, "send_raw", spy)
    monkeypatch.setattr(scope_guard, "resolve_and_pin", lambda h: ("127.0.0.1", None))
    go(runner([f"http://127.0.0.1:{s.port}/a"]))
    assert seen["ip"] == "127.0.0.1"
    monkeypatch.setattr(scope_guard, "resolve_and_pin", lambda h: (None, "link-local refused"))
    r = runner([f"http://127.0.0.1:{s.port}/a"])
    go(r)
    assert "link-local" in hosts(r)["127.0.0.1"]["why_not"]


def test_results_hold_timings_not_secrets(env):
    s = env("cl_te")
    r = runner([f"http://127.0.0.1:{s.port}/a?token=SECRETVALUE"])
    go(r)
    import json
    assert "SECRETVALUE" not in json.dumps(r.res)


def test_waf_block_page_stops_the_host_not_a_clean_negative(env, monkeypatch):
    s = env("patched")
    page = "<html><title>Attention Required! | Cloudflare</title>Sorry, you have been blocked</html>"
    monkeypatch.setattr(S, "send_raw", lambda *a, **k: S.Outcome(0.02, "response", 403, body=page))
    r = runner([f"http://127.0.0.1:{s.port}/a"])
    go(r)
    h = hosts(r)["127.0.0.1"]
    assert "127.0.0.1" in r.res["blocked_hosts"] and h["verdict"] == "inconclusive"
    assert r.res["sent"] == 1 and "block" in h["why"]


def test_plain_json_403_is_not_a_block(env, monkeypatch):
    s = env("patched")
    monkeypatch.setattr(S, "send_raw", lambda *a, **k: S.Outcome(0.02, "response", 403, body='{"error":"forbidden"}'))
    r = runner([f"http://127.0.0.1:{s.port}/a"])
    go(r)
    assert r.res["blocked_hosts"] == [] and hosts(r)["127.0.0.1"]["verdict"] == "negative"


def test_ipv6_literal_host_builds_a_valid_scope_url(env):
    seen = []
    r = runner(["http://[::1]:8080/a"], scope=lambda u: seen.append(u) or False)
    go(r)
    assert seen and seen[0].startswith("http://[::1]:8080")
