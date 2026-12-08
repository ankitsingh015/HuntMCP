"""Start / stop / inspect the local wiring lab (#163 step 2).

    lab_ctl.py up [--only fixture|container] [--timeout S]
    lab_ctl.py down
    lab_ctl.py status

Everything binds 127.0.0.1. `up` is idempotent: a target that is already ours
and healthy is left alone; a port held by something that is NOT ours is a hard
error (never killed). `down` only signals processes whose /proc cmdline still
names serve_fixture.py and only removes containers carrying our label.
It never touches the active-engagement pointer.
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(REPO, "mcp-servers"))

import lab_manifest  # noqa: E402
import serve_fixture  # noqa: E402

LABEL = "huntmcp-lab=1"
# Private, --internal podman network (no egress, no host route). Sandboxed tool
# containers join it via HUNTMCP_BENCH_NETWORK (prefix allowed in sandbox_runner)
# to reach container targets by alias. Host-only fixtures are NOT on it.
LAB_NET = lab_manifest.LAB_NET
SERVE = os.path.join(HERE, "serve_fixture.py")
_NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def engagement_dir() -> str:
    import engagement_paths
    return os.path.join(engagement_paths.ENGAGEMENTS_ROOT, lab_manifest.ENGAGEMENT_SLUG)


def state_dir() -> str:
    return os.environ.get("HUNTMCP_LAB_STATE_DIR") or os.path.join(engagement_dir(), "lab")


def ensure_engagement() -> str:
    """Write the lab's own engagement.yaml (its own slug; the active pointer is
    never touched). Returns the path."""
    d = engagement_dir()
    os.makedirs(d, exist_ok=True)
    dest = os.path.join(d, "engagement.yaml")
    with open(lab_manifest.ENGAGEMENT_TEMPLATE, encoding="utf-8") as f:
        want = f.read()
    try:
        with open(dest, encoding="utf-8") as f:
            have = f.read()
    except FileNotFoundError:
        have = None
    if have != want:
        with open(dest, "w", encoding="utf-8") as f:
            f.write(want)
    return dest


def container_name(t: dict) -> str:
    return f"hm-lab-{t['name']}"


def port_in_use(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


def http_status(t: dict) -> int | None:
    req = urllib.request.Request(lab_manifest.health_url(t), headers=t["health"].get("headers") or {})
    try:
        with _NO_PROXY.open(req, timeout=3) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except (OSError, ValueError):
        return None


# ---- fixture processes ----------------------------------------------------

def _pidfile(t: dict) -> str:
    return os.path.join(state_dir(), "pids", f"{t['name']}.json")


def _pid_is_ours(pid: int) -> bool:
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            return b"serve_fixture.py" in f.read()
    except OSError:
        return False


def _fixture_pid(t: dict) -> int | None:
    try:
        with open(_pidfile(t)) as f:
            pid = int(json.load(f)["pid"])
    except (OSError, ValueError, KeyError):
        return None
    return pid if _pid_is_ours(pid) else None


def _start_fixture(t: dict) -> None:
    os.makedirs(os.path.join(state_dir(), "pids"), exist_ok=True)
    os.makedirs(os.path.join(state_dir(), "logs"), exist_ok=True)
    log = open(os.path.join(state_dir(), "logs", f"{t['name']}.log"), "ab")
    p = subprocess.Popen(
        [sys.executable, SERVE, t["fixture"], "--port", str(t["port"]),
         "--args-json", json.dumps(t.get("args") or {})],
        stdout=log, stderr=log, stdin=subprocess.DEVNULL, start_new_session=True)
    log.close()
    with open(_pidfile(t), "w") as f:
        json.dump({"pid": p.pid, "port": t["port"]}, f)


def _stop_fixture(t: dict) -> None:
    pid = _fixture_pid(t)
    if pid:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
        end = time.monotonic() + 5
        while time.monotonic() < end and _pid_is_ours(pid):
            time.sleep(0.1)
        if _pid_is_ours(pid):
            os.kill(pid, signal.SIGKILL)
    try:
        os.remove(_pidfile(t))
    except OSError:
        pass


# ---- containers -----------------------------------------------------------

def _podman(*args: str, timeout: int = 60) -> subprocess.CompletedProcess:
    return subprocess.run(["podman", *args], capture_output=True, text=True, timeout=timeout)


def image_present(image: str) -> bool:
    try:
        return _podman("image", "exists", image, timeout=20).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _container_running(t: dict) -> bool:
    try:
        r = _podman("ps", "--filter", f"name=^{container_name(t)}$", "--filter", f"label={LABEL}",
                    "--format", "{{.Names}}", timeout=20)
    except (OSError, subprocess.SubprocessError):
        return False
    return container_name(t) in r.stdout.split()


def ensure_network() -> None:
    if _podman("network", "exists", LAB_NET, timeout=20).returncode == 0:
        # sandbox_runner trusts this name's prefix, so a stale or hand-made network
        # of the same name (e.g. non-internal = host/egress reach) must never be
        # reused. Refuse; do not delete it (it is not ours to remove).
        r = _podman("network", "inspect", LAB_NET, "--format",
                    '{{.Internal}} {{index .Labels "huntmcp-lab"}}', timeout=20)
        internal, _, label = r.stdout.strip().partition(" ")
        if r.returncode != 0 or internal != "true" or label != "1":
            raise RuntimeError(
                f"refusing to use existing podman network {LAB_NET!r}: it is not an internal network "
                f"labelled {LABEL}. Remove it yourself (podman network rm {LAB_NET}) and re-run.")
        return
    r = _podman("network", "create", "--internal", "--label", LABEL, LAB_NET, timeout=30)
    if r.returncode != 0:
        raise RuntimeError(f"podman network create failed: {r.stderr.strip()[:300]}")


def remove_network() -> None:
    """Only ever removes a network that carries our label."""
    try:
        r = _podman("network", "ls", "--filter", f"label={LABEL}", "--format", "{{.Name}}", timeout=20)
    except (OSError, subprocess.SubprocessError):
        return
    if LAB_NET in r.stdout.split():
        _podman("network", "rm", LAB_NET, timeout=30)   # no -f: never takes containers with it


def container_run_args(t: dict) -> list[str]:
    """`podman run` argv for a container target. A target with a `fixture` key is
    one of our own Python fixtures served from a locked-down python image: read-only
    root, no capabilities, only that fixture's directory and serve_fixture.py
    mounted read-only. Pure (no podman call) so it is unit-tested."""
    cmd = ["run", "-d", "--rm", "--name", container_name(t), "--label", LABEL,
           "--network", LAB_NET, "--network-alias", container_name(t),
           "-p", f"127.0.0.1:{t['port']}:{t['container_port']}"]
    for k, v in (t.get("env") or {}).items():
        cmd += ["-e", f"{k}={v}"]
    tail: list[str] = []
    if t.get("fixture"):
        pkg = serve_fixture.FIXTURES[t["fixture"]][0].split(".")[0]
        cmd += ["--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                "--pids-limit=64", "--memory=256m", "--tmpfs", "/tmp:rw,size=16m",
                "-e", "HUNTMCP_LAB_IN_CONTAINER=1", "-e", "PYTHONDONTWRITEBYTECODE=1",
                "-v", f"{os.path.join(REPO, 'tests', 'fixtures', pkg)}:/fixtures/{pkg}:ro",
                "-v", f"{SERVE}:/lab/serve_fixture.py:ro", "-w", "/lab"]
        tail = ["python", "/lab/serve_fixture.py", t["fixture"], "--port", str(t["container_port"]),
                "--bind", serve_fixture.WIDE, "--args-json", json.dumps(t.get("args") or {})]
    return [*cmd, t["image"], *tail]


def _start_container(t: dict) -> None:
    ensure_network()
    r = _podman(*container_run_args(t))
    if r.returncode != 0:
        raise RuntimeError(f"podman run failed for {t['name']}: {r.stderr.strip()[:300]}")


def _stop_container(t: dict) -> None:
    _podman("rm", "-f", "-t", "2", container_name(t))


# ---- orchestration --------------------------------------------------------

def is_ours(t: dict) -> bool:
    return bool(_fixture_pid(t)) if t["kind"] == "fixture" else _container_running(t)


def _select(data: dict, only: str | None, names: list[str] | None = None) -> list[dict]:
    return [t for t in data["targets"] if only in (None, t["kind"]) and (names is None or t["name"] in names)]


def up(only: str | None = None, timeout: float = 120.0, names: list[str] | None = None) -> list[dict]:
    data = lab_manifest.load_raw()
    ensure_engagement()
    targets = _select(data, only, names)
    errors: dict[str, str] = {}
    for t in targets:
        try:
            if is_ours(t):
                # Ours and running: leave it. A target that never turns healthy
                # is reported by the wait below, not killed mid-boot.
                continue
            if port_in_use(t["port"]):
                raise RuntimeError(f"port {t['port']} is already in use by something that is not the lab")
            if t["kind"] == "container":
                if not image_present(t["image"]):
                    raise RuntimeError(f"image {t['image']} not present; run: podman pull {t['image']}")
                _start_container(t)
            else:
                _start_fixture(t)
        except (RuntimeError, OSError, subprocess.SubprocessError) as e:
            errors[t["name"]] = str(e)
    end = time.monotonic() + timeout
    status: dict[str, int | None] = {}
    pending = [t for t in targets if t["name"] not in errors]
    while pending and time.monotonic() < end:
        for t in list(pending):
            status[t["name"]] = http_status(t)
            if status[t["name"]] == 200:
                pending.remove(t)
        if pending:
            time.sleep(0.5)
    return [{"name": t["name"], "url": lab_manifest.health_url(t), "kind": t["kind"],
             "status": status.get(t["name"]), "error": errors.get(t["name"]),
             "classes": t.get("classes", [])} for t in targets]


def down() -> list[str]:
    """Stop everything the lab started; returns problems still left (empty = clean)."""
    data = lab_manifest.load_raw()
    for t in data["targets"]:
        if t["kind"] == "fixture":
            _stop_fixture(t)
    try:
        ids = _podman("ps", "-a", "--filter", f"label={LABEL}", "--format", "{{.Names}}", timeout=20).stdout.split()
    except (OSError, subprocess.SubprocessError):
        ids = []
    for name in ids:
        _podman("rm", "-f", "-t", "2", name)
    remove_network()
    left = []
    for t in data["targets"]:
        if t["kind"] == "fixture" and _fixture_pid(t):
            left.append(f"{t['name']}: process still running")
        if port_in_use(t["port"]):
            left.append(f"{t['name']}: port {t['port']} still listening")
    try:
        if LAB_NET in _podman("network", "ls", "--format", "{{.Name}}", timeout=20).stdout.split():
            left.append(f"network {LAB_NET} still exists")
    except (OSError, subprocess.SubprocessError):
        pass
    return left


def table(rows: list[dict]) -> str:
    lines = [f"{'TARGET':<12} {'KIND':<10} {'HTTP':<5} URL / CLASSES"]
    for r in rows:
        http = str(r["status"]) if r["status"] else "-"
        lines.append(f"{r['name']:<12} {r['kind']:<10} {http:<5} {r['url']}")
        lines.append(f"{'':<29}{', '.join(r['classes'])}" + (f"   ERROR: {r['error']}" if r["error"] else ""))
    return "\n".join(lines)


def surface_report(rows: list[dict], runner=None) -> tuple[list[str], list[str]]:
    """(info lines, problems) from the juice-shop safety-mode check, run only when
    juice-shop is up. A failure to ask is a problem too: never a silent pass."""
    if not any(r["name"] == "juice-shop" and r["status"] == 200 for r in rows):
        return [], []
    import lab_surface
    try:
        result, problems = (runner or lab_surface.run)()
    except (OSError, ValueError) as e:
        return [], [f"juice-shop surface check could not run: {e}"]
    live = [c for c, r in result["classes"].items() if r["live"]]
    line = (f"juice-shop safety mode {'OFF' if result['safety_mode_off'] else 'ON'} "
            f"({result['disabled_count']}/{result['total']} challenges disabled); live surface: {', '.join(live) or 'none'}")
    return [line], problems


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("up")
    p.add_argument("--only", choices=["fixture", "container"])
    p.add_argument("--timeout", type=float, default=120.0)
    sub.add_parser("down")
    sub.add_parser("status")
    ns = ap.parse_args(argv)
    if ns.cmd == "up":
        rows = up(ns.only, ns.timeout)
        print(table(rows))
        bad = [r["name"] for r in rows if r["status"] != 200]
        if bad:
            print(f"\nNOT READY: {', '.join(bad)}", file=sys.stderr)
            return 1
        info, problems = surface_report(rows)
        for line in info:
            print("\n" + line)
        if problems:
            print("\nSURFACE NOT AS DECLARED: " + "; ".join(problems), file=sys.stderr)
            return 1
        print("\nLAB READY. Select the lab engagement for a run WITHOUT touching the global pointer:\n"
              f"  source scripts/new-target-session.sh {lab_manifest.ENGAGEMENT_SLUG}   # then launch claude from that shell")
        return 0
    if ns.cmd == "down":
        left = down()
        if left:
            print("LEFT RUNNING:\n  " + "\n  ".join(left), file=sys.stderr)
            return 1
        print("lab down: no lab process, container or listening port remains")
        return 0
    data = lab_manifest.load_raw()
    rows = [{"name": t["name"], "url": lab_manifest.health_url(t), "kind": t["kind"],
             "status": http_status(t) if is_ours(t) else None, "error": None,
             "classes": t.get("classes", [])} for t in data["targets"]]
    print(table(rows))
    return 0


if __name__ == "__main__":
    sys.exit(main())
