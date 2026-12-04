"""A slow or broken podman at COLLECTION time must mean "image unavailable -> skip",
never a collection error. Found on PR #203's CI run: a cold podman on the runner took
over 10 s for `podman image exists`, and the unguarded subprocess.run in
tests/test_fanout_nuclei_e2e.py raised TimeoutExpired while pytest was collecting, which
failed the whole Unit Tests job. Every test module now probes through podman_probe.
"""
import glob
import os
import subprocess

import podman_probe
import pytest

HERE = os.path.dirname(os.path.abspath(__file__))


def _run_raising(exc):
    def run(*a, **k):
        raise exc
    return run


def test_timeout_means_unavailable(monkeypatch):
    monkeypatch.setattr(subprocess, "run", _run_raising(subprocess.TimeoutExpired(["podman"], 10)))
    assert podman_probe.image_exists("localhost/x:1") is False


@pytest.mark.parametrize("exc", [FileNotFoundError("no podman"), PermissionError("denied"),
                                 subprocess.SubprocessError("boom")])
def test_other_failures_mean_unavailable(monkeypatch, exc):
    monkeypatch.setattr(subprocess, "run", _run_raising(exc))
    assert podman_probe.image_exists("localhost/x:1") is False


@pytest.mark.parametrize("rc,expected", [(0, True), (1, False), (125, False)])
def test_exit_code_decides(monkeypatch, rc, expected):
    monkeypatch.setattr(subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, rc))
    assert podman_probe.image_exists("localhost/x:1") is expected


def test_probe_has_a_generous_timeout_and_asks_podman_about_the_image(monkeypatch):
    seen = {}

    def run(argv, **kw):
        seen["argv"], seen["kw"] = argv, kw
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(subprocess, "run", run)
    assert podman_probe.image_exists("localhost/x:1")
    assert seen["argv"] == ["podman", "image", "exists", "localhost/x:1"]
    assert seen["kw"]["timeout"] >= 30


def test_no_test_module_probes_podman_images_directly():
    """New test files must use podman_probe, not a bare subprocess.run at collection."""
    offenders = []
    for path in sorted(glob.glob(os.path.join(HERE, "test_*.py"))):
        if os.path.basename(path) == os.path.basename(__file__):
            continue
        with open(path, encoding="utf-8") as f:
            if '"image", "exists"' in f.read():
                offenders.append(os.path.basename(path))
    assert offenders == [], f"use podman_probe.image_exists instead: {offenders}"
