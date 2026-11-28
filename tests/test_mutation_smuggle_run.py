"""Spec 3c, Task 4 (black box): run() end to end -- a real browser map walk of the fixture, then
the opt-in smuggling step over the walk's recorded host."""

import os
import sys
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers", "browser-mcp"))

import mutation_smuggle as S  # noqa: E402
from test_mutation_runner import GRANT, Env, requires_browser  # noqa: E402
from ui_walk_grant import Grant  # noqa: E402

pytestmark = requires_browser
BIG = Grant(canary_submit=True, real_submit_cap_per_walk=5000)


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    e = Env(tmp_path_factory, True)
    yield e
    e.close()


def test_default_run_sends_no_probe_and_says_disabled(env):
    res = env.run(grant=GRANT)
    assert res["smuggling"] == {"enabled": False}
    assert not any(c["type"] == "smuggling-candidate" for c in res["candidates"])


def test_smuggling_flag_without_grant_holds_every_host(env):
    res = env.run(grant=None, smuggling=True)
    hs = res["smuggling"]["hosts"]
    assert hs and all(h["why_not"] == "needs grant" and h["sends"] == 0 for h in hs)


def test_smuggling_flag_with_grant_probes_the_recorded_host_only(env, monkeypatch):
    monkeypatch.setattr(S, "STALL_S", 0.6)
    seen = []
    real = S.send_raw

    def spy(host, port, tls, data, **k):
        seen.append((host, port, data.split(b"\r\n", 1)[0]))
        return real(host, port, tls, data, **k)

    monkeypatch.setattr(S, "send_raw", spy)
    t0 = time.monotonic()
    res = env.run(grant=BIG, smuggling=True)   # the walk-wide cap is cumulative: earlier runs spent some
    assert res["smuggling"]["enabled"] and res["smuggling"]["hosts"]
    assert {h for h, _p, _l in seen} == {"127.0.0.1"} and {p for _h, p, _l in seen} == {env.app.port}
    assert {l for _h, _p, l in seen} == {b"POST / HTTP/1.1"}
    assert not any(c["type"] == "smuggling-candidate" for c in res["candidates"])   # the fixture app is not desynced
    assert time.monotonic() - t0 < 120
