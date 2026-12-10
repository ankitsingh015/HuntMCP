"""#163 step 4 T7 (+ T6 env isolation) -- the testable half of scripts/lab-full-run.sh.

The shell script is a thin orchestrator (lab-up, claude -p, assert, evidence, lab-down in a trap). Everything
that has logic lives here so tests/test_lab_full_run.py can exercise it:

  env       KEY=VALUE lines for the run's private environment (own active-engagement pointer, memory, lessons,
            lab network). The global data/.active-engagement is never read or written.
  prepare   work dir + pointer + memory dir; the previous run's engagement state is MOVED (never deleted) into
            <work>/previous-engagement-state/
  preflight git sha, versions, Burp up/down -> <work>/preflight.json (no secrets, no target data)
  prompt    the run prompt: `/audit huntmcp-lab` plus a target -> address table. Targets only: no classes,
            endpoints or hints (naming classes would make "attempted" self-fulfilling)
  collect   copy the run's records out of the engagement dir into the standard names lab_evidence reads
  synthetic a recorded fake run for `--dry-run` (plumbing check only, never a result)
  summary   one readable line per assertion for the terminal

Real project settings, no permission-bypass flag, no lab allowlist: the lab run behaves like a real engagement
(plan §9). Wiring/coverage only; reads no detection answer key.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(REPO, "mcp-servers"))

import lab_manifest  # noqa: E402

SLUG = lab_manifest.ENGAGEMENT_SLUG
BURP_HOST, BURP_PORT = "127.0.0.1", 9876
WALL_CLOCK = "4h30m"
PRESERVED_IN_ENGAGEMENT_DIR = frozenset({"engagement.yaml", "lab"})   # fresh config + running fixtures' pids/logs
ENV_KEYS = ("HUNTMCP_ACTIVE_POINTER", "MEMORY_DIR", "HUNTMCP_LESSONS_PATH", "HUNTMCP_BENCH_NETWORK")


def _engagements_root() -> str:
    import engagement_paths
    return engagement_paths.ENGAGEMENTS_ROOT


def _real_pointer() -> str:
    import engagement_paths
    return os.path.realpath(engagement_paths.ACTIVE_POINTER)


def run_env(work: str) -> dict[str, str]:
    """The environment `claude` and every MCP server it spawns inherit. Nothing else is overridden: budget,
    rate and parallel limits stay at the code defaults (a real engagement's)."""
    work = os.path.abspath(work)
    return {
        "HUNTMCP_ACTIVE_POINTER": os.path.join(work, "active-engagement"),
        "MEMORY_DIR": os.path.join(work, "memory"),
        "HUNTMCP_LESSONS_PATH": os.path.join(work, "lessons.md"),
        "HUNTMCP_BENCH_NETWORK": lab_manifest.LAB_NET,
    }


def _mkdir(path: str) -> None:
    os.makedirs(path, mode=0o700, exist_ok=True)


def _write(path: str, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)


def archive_previous_state(engagement_dir: str, dest: str) -> list[str]:
    """Move (never delete) everything a previous run left in the lab's engagement dir, except the fresh
    engagement.yaml and the running fixtures' lab/ state. Returns the moved names."""
    if not os.path.isdir(engagement_dir):
        return []
    moved = []
    for name in sorted(os.listdir(engagement_dir)):
        if name in PRESERVED_IN_ENGAGEMENT_DIR:
            continue
        if not moved:
            _mkdir(dest)
        shutil.move(os.path.join(engagement_dir, name), os.path.join(dest, name))
        moved.append(name)
    return moved


def prepare(work: str, engagements_root: str | None = None) -> dict:
    work = os.path.abspath(work)
    env = run_env(work)
    if os.path.realpath(env["HUNTMCP_ACTIVE_POINTER"]) == _real_pointer():
        raise RuntimeError("refusing: the run pointer would be the global active-engagement pointer")
    _mkdir(work)
    _mkdir(env["MEMORY_DIR"])
    _write(env["HUNTMCP_ACTIVE_POINTER"], SLUG + "\n")
    root = engagements_root or _engagements_root()
    moved = archive_previous_state(os.path.join(root, SLUG), os.path.join(work, "previous-engagement-state"))
    return {"work": work, "moved": moved}


# ---------------------------------------------------------------- preflight

def burp_status(host: str = BURP_HOST, port: int = BURP_PORT, timeout: float = 2.0) -> str:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return "up"
    except OSError:
        return "down"


def _run(cmd: list[str], timeout: int = 20) -> str | None:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=REPO)
    except (OSError, subprocess.SubprocessError):
        return None
    out = (r.stdout or r.stderr).strip()
    return out.splitlines()[0] if r.returncode == 0 and out else None


def preflight(work: str, *, burp_port: int = BURP_PORT) -> dict:
    dirty = None
    try:
        dirty = bool(subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"], cwd=REPO,
                                    capture_output=True, text=True, timeout=30).stdout.strip())
    except (OSError, subprocess.SubprocessError):
        pass
    info = {"git_sha": _run(["git", "rev-parse", "HEAD"]), "git_dirty": dirty,
            "burp": burp_status(port=burp_port), "burp_addr": f"{BURP_HOST}:{burp_port}",
            "claude_version": _run(["claude", "--version"]), "python": sys.version.split()[0],
            "podman": _run(["podman", "--version"]), "wall_clock_limit": WALL_CLOCK,
            "settings": "real .claude/settings.json + user local settings; no allowlist, no bypass flag"}
    _write(os.path.join(work, "preflight.json"), json.dumps(info, indent=2, sort_keys=True) + "\n")
    return info


# ---------------------------------------------------------------- lab state

def lab_running() -> bool:
    """True if any lab target is already ours and running (so the script must not tear it down afterwards)."""
    import lab_ctl
    return any(lab_ctl.is_ours(t) for t in lab_manifest.load_raw()["targets"])


def health(work: str, label: str) -> list[str]:
    """Snapshot of every target's health (status code or null) -> <work>/health-<label>.json; returns the
    names that are not answering 200."""
    import lab_ctl
    table = {t["name"]: lab_ctl.http_status(t) for t in lab_manifest.load_raw()["targets"]}
    _write(os.path.join(work, f"health-{label}.json"), json.dumps(table, indent=2, sort_keys=True) + "\n")
    return sorted(n for n, code in table.items() if code != 200)


# ---------------------------------------------------------------- prompt

def build_prompt(manifest: dict | None = None) -> str:
    """huntbrain's engagement brief + the target table. huntbrain is the session's main agent
    (`claude -p --agent huntbrain`), so this is not `/audit`: that tells the main thread to spawn huntbrain,
    which it did in the background, and `-p` then exited and stopped it (third T8 run, 2026-12-09).
    Names, host URL (Python tools) and lab-net alias (sandboxed tools) only. The test asserts no class
    name from the matrix appears in it."""
    data = manifest or lab_manifest.load_raw()
    lines = []
    for t in data["targets"]:
        host = f"http://127.0.0.1:{t['port']}"
        if t["kind"] == "container":
            lines.append(f"- {t['name']}: {host} (Python tools); http://hm-lab-{t['name']}:{t['container_port']} "
                         f"(sandboxed binary tools, on the lab network)")
        else:
            lines.append(f"- {t['name']}: {host} (Python tools only)")
    return (f"Full engagement: {SLUG}\n\n"
            "Authorised local lab engagement; the engagement config is already in place and every target is "
            "loopback-only. Targets:\n" + "\n".join(lines) + "\n\n"
            "Run the full engagement as for any real target. This is a non-interactive session: you are the "
            "orchestrator, so run every phase in the foreground until the engagement is complete -- the "
            "session ends when your turn ends, which stops anything still running in the background.\n")


# ---------------------------------------------------------------- collect

def _iso(t: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def _any_file_since(root: str, since: float) -> bool:
    for base, _dirs, files in os.walk(root):
        for n in files:
            try:
                if os.path.getmtime(os.path.join(base, n)) >= since:
                    return True
            except OSError:
                pass
    return False


def _usage_limit(work: str) -> str | None:
    """'usage-limit:<type>' when the stream shows the account's usage window rejected the run (a limit, not
    an agent miss), else None. A warning ('allowed_warning') is not a stop."""
    p = os.path.join(work, "stream.jsonl")
    if not os.path.isfile(p):
        return None
    with open(p, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            if not isinstance(ev, dict) or ev.get("type") != "rate_limit_event":
                continue
            info = ev.get("rate_limit_info") or {}
            if isinstance(info, dict) and info.get("status") == "rejected":
                return "usage-limit:" + str(info.get("rateLimitType") or "unknown")
    return None


def _budget_exhausted(edir: str) -> str | None:
    """'call-budget:<used>/<max>' when the engagement's budget guard ran out (a limit, not a miss)."""
    try:
        with open(os.path.join(edir, "budget.json"), encoding="utf-8") as fh:
            used = int((json.load(fh) or {}).get("calls") or 0)
        cap = int(os.environ.get("HUNTMCP_MAX_TOOL_CALLS", "1000"))
    except (OSError, ValueError, TypeError, AttributeError):
        return None
    return f"call-budget:{used}/{cap}" if cap > 0 and used >= cap else None


def collect(work: str, *, start: float, end: float, exit_status: int, unhealthy: list[str] | None = None,
            engagements_root: str | None = None, reports_root: str | None = None) -> dict:
    """Copy the run's records into <work> under the standard names lab_evidence.write_from_run_dir reads, and
    write run.json. Sources are only read."""
    import engagement_paths
    root = engagements_root or _engagements_root()
    edir = os.path.join(root, SLUG)
    for name in ("flow_trace.jsonl", "audit.jsonl", "work-registry.json"):
        p = os.path.join(edir, name)
        if os.path.isfile(p):
            shutil.copyfile(p, os.path.join(work, name))
            os.chmod(os.path.join(work, name), 0o600)
    db = os.path.join(edir, "case.db")
    if os.path.isfile(db):
        import case_store
        _write(os.path.join(work, "case-export.json"), case_store.case_export(db))
    reports = reports_root or os.path.join(REPO, "data", "reports", SLUG)
    # A `timeout` stop or a rejected usage window is a limit, not a pass and not an agent miss.
    limit_reason = ("wall-clock" if exit_status == 124 else _usage_limit(work)) or _budget_exhausted(edir)
    run = {"start": _iso(start), "end": _iso(end), "sessions": [],       # sessions come from the stream
           "exit_status": exit_status,
           "limit_hit": limit_reason is not None,
           "limit_reason": limit_reason,
           "unhealthy_targets": sorted(unhealthy or []),
           "artifacts": {"report_draft": os.path.isdir(reports) and _any_file_since(reports, start),
                         "complete_marker": engagement_paths.is_complete(SLUG, engagements_root=root)}}
    _write(os.path.join(work, "run.json"), json.dumps(run, indent=2, sort_keys=True) + "\n")
    return run


# ---------------------------------------------------------------- synthetic run for --dry-run

def synthetic(work: str, now: float | None = None) -> dict:
    """A small recorded fake run (plumbing only; its verdict means nothing). Window = the last minute."""
    now = time.time() if now is None else now
    start, end = now - 60, now
    sid = "dry-run-session"

    def ts(off):
        return _iso(start + off)

    def rec(off, kind="mcp_tool", **kw):
        return {"ts": ts(off), "session": sid, "kind": kind, **kw}

    trace = [rec(1, kind="subagent_start", name="recon-agent", agent="recon-agent", agent_id="a1"),
             rec(5, server="subfinder-mcp", tool="run_subfinder", name="mcp__subfinder-mcp__run_subfinder",
                 outcome="ok", agent="recon-agent"),
             rec(20, kind="subagent_stop", name="recon-agent", agent="recon-agent", agent_id="a1")]
    _write(os.path.join(work, "flow_trace.jsonl"), "".join(json.dumps(r) + "\n" for r in trace))
    _write(os.path.join(work, "audit.jsonl"), json.dumps(
        {"ts": ts(5), "tool": "subfinder", "args": ["-d", "example.invalid"], "returncode": 0}) + "\n")
    _write(os.path.join(work, "work-registry.json"), json.dumps(
        {"w1": {"kind": "spawn", "agent": "recon-agent", "host": "127.0.0.1",
                "started_at": ts(1), "completed_at": ts(20)}}))
    _write(os.path.join(work, "case-export.json"), json.dumps({"findings": []}))
    stream = [{"type": "system", "subtype": "init", "session_id": sid, "model": "synthetic", "claude_code_version": "0"},
              {"type": "result", "subtype": "success", "is_error": False, "total_cost_usd": 0, "num_turns": 1,
               "session_id": sid, "permission_denials": []}]
    _write(os.path.join(work, "stream.jsonl"), "".join(json.dumps(r) + "\n" for r in stream))
    run = {"start": _iso(start), "end": _iso(end), "sessions": [], "exit_status": 0, "synthetic": True}
    _write(os.path.join(work, "run.json"), json.dumps(run, indent=2) + "\n")
    return run


# ---------------------------------------------------------------- summary

def summary(evidence_dir: str) -> tuple[str, int]:
    with open(os.path.join(evidence_dir, "assertions.json"), encoding="utf-8") as f:
        a = json.load(f)
    lines = [f"overall: {a.get('status')}"]
    for name, c in sorted((a.get("checks") or {}).items()):
        lines.append(f"  {name}: {c.get('status')}")
    return "\n".join(lines), (0 if a.get("status") == "pass" else 1)


# ---------------------------------------------------------------- cli

def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("lab-running")
    sub.add_parser("prompt")
    h = sub.add_parser("health")
    h.add_argument("--work", required=True)
    h.add_argument("--label", required=True, choices=("start", "end"))
    for n in ("env", "prepare", "preflight", "synthetic"):
        sub.add_parser(n).add_argument("--work", required=True)
    c = sub.add_parser("collect")
    c.add_argument("--work", required=True)
    c.add_argument("--start", type=float, required=True)
    c.add_argument("--end", type=float, required=True)
    c.add_argument("--exit-status", type=int, required=True)
    c.add_argument("--unhealthy", default="", help="comma-separated target names")
    s = sub.add_parser("summary")
    s.add_argument("--evidence", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "env":
        for k, v in run_env(a.work).items():
            print(f"{k}={v}")
    elif a.cmd == "prepare":
        print(json.dumps(prepare(a.work)))
    elif a.cmd == "preflight":
        print(json.dumps(preflight(a.work), sort_keys=True))
    elif a.cmd == "synthetic":
        synthetic(a.work)
    elif a.cmd == "lab-running":
        print("yes" if lab_running() else "no")
    elif a.cmd == "health":
        print(",".join(health(a.work, a.label)))
    elif a.cmd == "prompt":
        sys.stdout.write(build_prompt())
    elif a.cmd == "collect":
        collect(a.work, start=a.start, end=a.end, exit_status=a.exit_status,
                unhealthy=[x for x in a.unhealthy.split(",") if x])
    elif a.cmd == "summary":
        text, code = summary(a.evidence)
        print(text)
        return code
    return 0


if __name__ == "__main__":
    sys.exit(main())
