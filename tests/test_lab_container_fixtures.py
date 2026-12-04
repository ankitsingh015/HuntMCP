"""#163 step 3 (narrow A): the injection and schema fixtures run in a locked-down
python:3.12-slim container on the --internal lab network. Pure argv/guard tests
(no podman); the live proof is in test_lab_direct_calls.py.
"""
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests", "lab"))

import lab_ctl  # noqa: E402
import lab_manifest  # noqa: E402
import serve_fixture  # noqa: E402

DATA = lab_manifest.load_raw()
FIX = {t["name"]: t for t in DATA["targets"] if t["kind"] == "container" and t.get("fixture")}
JUICE = next(t for t in DATA["targets"] if t["name"] == "juice-shop")


@pytest.mark.parametrize("name", sorted(FIX))
def test_fixture_container_argv_is_locked_down(name):
    t = FIX[name]
    argv = lab_ctl.container_run_args(t)
    joined = " ".join(argv)
    for must in ("--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                 "--network " + lab_manifest.LAB_NET, f"--network-alias hm-lab-{name}",
                 f"-p 127.0.0.1:{t['port']}:{t['container_port']}", "--label huntmcp-lab=1"):
        assert must in joined, must
    assert argv[-1].startswith("--args-json") or "serve_fixture.py" in joined
    assert t["image"] in argv
    # never privileged, never host/none networking, never published beyond loopback
    for bad in ("--privileged", "--network host", "--network=host", "--userns=host"):
        assert bad not in joined, bad
    assert not any(a == "--pid" or a.startswith("--pid=") for a in argv)
    pubs = [argv[i + 1] for i, a in enumerate(argv) if a == "-p"]
    assert pubs and all(p.startswith("127.0.0.1:") for p in pubs)


@pytest.mark.parametrize("name", sorted(FIX))
def test_fixture_mounts_are_read_only_and_repo_scoped(name):
    argv = lab_ctl.container_run_args(FIX[name])
    mounts = [argv[i + 1] for i, a in enumerate(argv) if a == "-v"]
    assert mounts, "fixtures must be mounted"
    for m in mounts:
        src, dst, mode = m.split(":")
        assert mode == "ro", m
        assert os.path.realpath(src).startswith(os.path.join(ROOT, "tests") + os.sep), m
    assert not any("data/" in m or ".env" in m or ".claude" in m for m in mounts)


def test_container_without_fixture_has_no_mounts_or_readonly_fs_change():
    argv = lab_ctl.container_run_args(JUICE)
    assert "-v" not in argv and "--read-only" not in argv      # juice-shop unchanged
    assert "--network" in argv and lab_manifest.LAB_NET in argv


def test_serve_fixture_wide_bind_only_inside_the_lab_container(monkeypatch):
    monkeypatch.delenv("HUNTMCP_LAB_IN_CONTAINER", raising=False)
    assert serve_fixture.resolve_bind("127.0.0.1") == "127.0.0.1"
    with pytest.raises(SystemExit):
        serve_fixture.resolve_bind("0.0.0.0")
    for other in ("8.8.8.8", "192.168.1.5", "::", ""):
        monkeypatch.setenv("HUNTMCP_LAB_IN_CONTAINER", "1")
        with pytest.raises(SystemExit):
            serve_fixture.resolve_bind(other)
    monkeypatch.setenv("HUNTMCP_LAB_IN_CONTAINER", "1")
    assert serve_fixture.resolve_bind("0.0.0.0") == "0.0.0.0"


def test_serve_fixture_cli_refuses_wide_bind_on_the_host():
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tests", "lab", "serve_fixture.py"), "injection",
                        "--port", "18999", "--bind", "0.0.0.0"],
                       capture_output=True, text=True, timeout=20, env={k: v for k, v in os.environ.items()
                                                                        if k != "HUNTMCP_LAB_IN_CONTAINER"})
    assert r.returncode != 0 and "0.0.0.0" in r.stderr


# ---- ensure_network must not trust a pre-existing network of the same name ----

class _Fake:
    """Stand-in for lab_ctl._podman: records calls, answers `network exists`/`inspect`."""
    def __init__(self, exists, internal=None, label=None):
        self.exists, self.internal, self.label, self.calls = exists, internal, label, []

    def __call__(self, *args, timeout=60):
        self.calls.append(args)
        out, rc = "", 0
        if args[:2] == ("network", "exists"):
            rc = 0 if self.exists else 1
        elif args[:2] == ("network", "inspect"):
            out = f"{str(self.internal).lower()} {self.label or ''}"
        return subprocess.CompletedProcess(args, rc, out, "")


def test_ensure_network_creates_an_internal_labelled_network_when_absent(monkeypatch):
    fake = _Fake(exists=False)
    monkeypatch.setattr(lab_ctl, "_podman", fake)
    lab_ctl.ensure_network()
    create = [c for c in fake.calls if c[:2] == ("network", "create")][0]
    assert "--internal" in create and "--label" in create and lab_ctl.LABEL in create


def test_ensure_network_reuses_an_internal_labelled_network(monkeypatch):
    fake = _Fake(exists=True, internal=True, label="1")
    monkeypatch.setattr(lab_ctl, "_podman", fake)
    lab_ctl.ensure_network()
    assert not [c for c in fake.calls if c[:2] in (("network", "create"), ("network", "rm"))]


@pytest.mark.parametrize("internal,label", [(False, "1"), (True, ""), (False, ""), (True, "0")])
def test_ensure_network_refuses_a_lookalike_and_never_deletes_it(monkeypatch, internal, label):
    fake = _Fake(exists=True, internal=internal, label=label)
    monkeypatch.setattr(lab_ctl, "_podman", fake)
    with pytest.raises(RuntimeError, match="refusing"):
        lab_ctl.ensure_network()
    assert not [c for c in fake.calls if c[:2] in (("network", "create"), ("network", "rm"))]


def test_container_start_aborts_before_podman_run_when_network_is_untrusted(monkeypatch):
    fake = _Fake(exists=True, internal=False, label="1")
    monkeypatch.setattr(lab_ctl, "_podman", fake)
    with pytest.raises(RuntimeError, match="refusing"):
        lab_ctl._start_container(JUICE)
    assert not [c for c in fake.calls if c and c[0] == "run"]
