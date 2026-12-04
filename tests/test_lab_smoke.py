"""#163 step 2 -- bring the lab up, hit every health URL, tear it down.

Runs lab_ctl as a subprocess (as scripts/lab-up.sh does) with an isolated state
dir and engagements root, so it never touches a real engagement. Container
targets are gated on the IMAGES being present locally, not just on podman.
"""
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests", "lab"))

import lab_ctl  # noqa: E402
import lab_manifest  # noqa: E402

DATA = lab_manifest.load_raw()
CTL = os.path.join(ROOT, "tests", "lab", "lab_ctl.py")


def _ports_busy():
    return [t["port"] for t in DATA["targets"] if lab_ctl.port_in_use(t["port"])]


def _missing_images():
    try:
        return [t["image"] for t in DATA["targets"]
                if t["kind"] == "container" and not lab_ctl.image_present(t["image"])]
    except Exception:  # noqa: BLE001
        return ["podman"]


@pytest.fixture()
def env(tmp_path):
    e = dict(os.environ, HUNTMCP_LAB_STATE_DIR=str(tmp_path / "lab"),
             HUNTMCP_ENGAGEMENTS_ROOT=str(tmp_path / "engagements"))
    yield e
    subprocess.run([sys.executable, CTL, "down"], env=e, capture_output=True, timeout=120)


def _ctl(env, *args, timeout=300):
    return subprocess.run([sys.executable, CTL, *args], env=env, capture_output=True, text=True, timeout=timeout)


def _skip_if_ports_busy():
    busy = _ports_busy()
    if busy:
        pytest.skip(f"lab ports already in use (a lab is probably running): {busy}")


def test_fixture_targets_come_up_serve_200_and_go_down(env):
    _skip_if_ports_busy()
    r = _ctl(env, "up", "--only", "fixture", "--timeout", "60")
    assert r.returncode == 0, r.stdout + r.stderr
    fixtures = [t for t in DATA["targets"] if t["kind"] == "fixture"]
    for t in fixtures:
        assert lab_ctl.http_status(t) == 200, t["name"]
        assert t["name"] in r.stdout
    # idempotent: a second up changes nothing and still succeeds
    assert _ctl(env, "up", "--only", "fixture", "--timeout", "30").returncode == 0
    d = _ctl(env, "down")
    assert d.returncode == 0, d.stdout + d.stderr
    assert not [t["port"] for t in fixtures if lab_ctl.port_in_use(t["port"])]


def test_lab_engagement_written_under_its_own_slug_only(env, tmp_path):
    _skip_if_ports_busy()
    assert _ctl(env, "up", "--only", "fixture", "--timeout", "60").returncode == 0
    root = tmp_path / "engagements"
    assert [p.name for p in root.iterdir()] == [lab_manifest.ENGAGEMENT_SLUG]
    assert not (tmp_path / ".active-engagement").exists()


def test_foreign_listener_on_a_lab_port_is_an_error_and_is_not_killed(env):
    import socket
    t = next(t for t in DATA["targets"] if t["kind"] == "fixture")
    if lab_ctl.port_in_use(t["port"]):
        pytest.skip("lab port already in use")
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)   # a just-stopped fixture leaves TIME_WAIT
    s.bind(("127.0.0.1", t["port"]))
    s.listen(1)
    try:
        r = _ctl(env, "up", "--only", "fixture", "--timeout", "10")
        assert r.returncode != 0
        assert "not the lab" in r.stdout
        assert lab_ctl.port_in_use(t["port"])           # still ours to close, not killed
    finally:
        s.close()


def test_down_only_signals_processes_that_are_serve_fixture(env, tmp_path):
    # a stale pidfile naming an unrelated live process must not get it killed
    sleeper = subprocess.Popen(["sleep", "30"])
    try:
        t = next(t for t in DATA["targets"] if t["kind"] == "fixture")
        pids = tmp_path / "lab" / "pids"
        pids.mkdir(parents=True)
        (pids / f"{t['name']}.json").write_text('{"pid": %d, "port": %d}' % (sleeper.pid, t["port"]))
        assert _ctl(env, "down").returncode == 0
        assert sleeper.poll() is None
    finally:
        sleeper.kill()
        sleeper.wait()


def test_full_lab_including_containers_comes_up_and_goes_down(env):
    missing = _missing_images()
    if missing:
        pytest.skip(f"needs podman and these local images: {missing}")
    _skip_if_ports_busy()
    r = _ctl(env, "up", "--timeout", "180", timeout=400)
    assert r.returncode == 0, r.stdout + r.stderr
    for t in DATA["targets"]:
        assert lab_ctl.http_status(t) == 200, t["name"]
    d = _ctl(env, "down")
    assert d.returncode == 0, d.stdout + d.stderr
    ps = subprocess.run(["podman", "ps", "-a", "--filter", f"label={lab_ctl.LABEL}", "-q"],
                        capture_output=True, text=True)
    assert ps.stdout.strip() == ""
