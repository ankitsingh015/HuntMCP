"""#163 step 3 -- call a REAL MCP tool through its REAL server, under the lab
engagement, with the scope gate in front of it.

    lab_call.py <server> <tool> '<json args>' [--poll <check_tool>]   # the subprocess runner

`invoke()` is the in-process entry point the tests use; it always spawns the
runner as a subprocess so the engagement pointer (HUNTMCP_ACTIVE_POINTER) is
per-process and the global pointer is never read or written.

Order of defence, none of it optional:
  1. the runner refuses unless the pointer names the `huntmcp-lab` engagement;
  2. it refuses any URL/host-looking argument that is not loopback;
  3. scripts/hooks/scope_gate_hook.py runs first, exactly as Claude Code feeds
     it (exit 2 = blocked, the tool is then NOT called);
  4. the server's own scope check, budget guard, rate floor and audit log run
     unchanged inside the tool.
No server is ever called directly without 1-3.
"""
from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import subprocess
import sys
from urllib.parse import urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
HOOK = os.path.join(REPO, "scripts", "hooks", "scope_gate_hook.py")
sys.path.insert(0, HERE)

import lab_manifest  # noqa: E402

_HOST_KEYS = ("url", "target", "domain", "domains", "host", "hosts", "step2_url_template")


def _hosts_in(args: dict) -> list[str]:
    """Every host an argument could point a tool at: the host-ish keys (string,
    comma-separated string or list) plus ANY string holding a URL scheme."""
    out: list[str] = []

    def add(v: str) -> None:
        raw = v if "://" in v else "//" + v
        out.append(urlparse(raw.replace("{id}", "x").replace("{carried}", "x")).hostname or v)

    for k, v in args.items():
        vals = v if isinstance(v, list) else [v]
        for item in vals:
            if not isinstance(item, str) or not item:
                continue
            if k in _HOST_KEYS:
                for part in item.replace(",", " ").split():
                    add(part)
            elif "://" in item:
                for part in item.split():
                    if "://" in part:
                        add(part)
    return out


def refuse_reason(args: dict, pointer_path: str, sandboxed: bool = False) -> str | None:
    """Why this call must not run, or None. Pure; no network. A lab container alias is
    accepted only for a sandboxed call (it resolves inside the --internal lab network;
    the host resolver could map the same name elsewhere)."""
    try:
        with open(pointer_path) as f:
            slug = f.read().strip()
    except OSError:
        slug = ""
    if slug != lab_manifest.ENGAGEMENT_SLUG:
        return f"active pointer {slug!r} is not the lab engagement {lab_manifest.ENGAGEMENT_SLUG!r}"
    for h in _hosts_in(args):
        if not (lab_manifest.is_lab_host(h) if sandboxed else lab_manifest.is_loopback_host(h)):
            return f"host {h!r} is not loopback"
    return None


def _load_server(server: str):
    base = os.path.join(REPO, "mcp-servers")
    sdir = os.path.join(base, server)
    sys.path[:0] = [sdir, base]
    spec = importlib.util.spec_from_file_location("lab_server_" + server.replace("-", "_"),
                                                  os.path.join(sdir, "server.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _text(result) -> str:
    blocks = result[0] if isinstance(result, tuple) else result
    if isinstance(blocks, dict):
        return json.dumps(blocks)
    return "\n".join(getattr(b, "text", str(b)) for b in blocks)


def run_gate(server: str, tool: str, args: dict) -> tuple[bool, str]:
    p = subprocess.run([sys.executable, HOOK], input=json.dumps(
        {"tool_name": f"mcp__{server}__{tool}", "tool_input": args}),
        capture_output=True, text=True, timeout=60)
    return p.returncode == 0, (p.stderr or p.stdout).strip()


def _poll(mod, tool: str, first_output: str, timeout_s: float) -> str:
    """Background-job tools (start_ui_walk, ...) return `job_id=<id>`; poll the
    named check tool in THIS process until it stops saying `still running`."""
    import re
    import time
    m = re.search(r"job_id\W+([0-9a-f]+)", first_output)
    if not m:
        return first_output
    end = time.monotonic() + timeout_s
    while True:
        out = _text(asyncio.run(mod.app.call_tool(tool, {"job_id": m.group(1)})))
        head = out[:120].lower()
        if ("still running" not in head and "status: running" not in head) or time.monotonic() > end:
            return out
        time.sleep(1.5)


def runner(server: str, tool: str, args: dict, poll: str = "", poll_timeout: float = 150) -> dict:
    pointer = os.environ.get("HUNTMCP_ACTIVE_POINTER", "")
    why = refuse_reason(args, pointer, os.environ.get("HUNTMCP_BENCH_NETWORK") == lab_manifest.LAB_NET)
    if why:
        return {"gate": "refused", "detail": why}
    allowed, detail = run_gate(server, tool, args)
    if not allowed:
        return {"gate": "blocked", "detail": detail[:500]}
    mod = _load_server(server)
    out = asyncio.run(mod.app.call_tool(tool, args))
    text = _text(out)
    if poll:
        text = _poll(mod, poll, text, poll_timeout)
    return {"gate": "allowed", "output": text}


def invoke(server: str, tool: str, args: dict, *, pointer_path: str, engagements_root: str,
           timeout: int = 240, extra_env: dict | None = None, poll: str = "") -> dict:
    env = dict(os.environ, HUNTMCP_ACTIVE_POINTER=pointer_path, HUNTMCP_ENGAGEMENTS_ROOT=engagements_root,
               **(extra_env or {}))
    p = subprocess.run([sys.executable, os.path.abspath(__file__), server, tool, json.dumps(args),
                        *(["--poll", poll] if poll else [])],
                       capture_output=True, text=True, timeout=timeout, env=env, cwd=REPO)
    try:
        return json.loads(p.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {"gate": "error", "detail": (p.stderr or p.stdout)[-800:]}


def main(argv=None) -> int:
    a = argv if argv is not None else sys.argv[1:]
    poll = ""
    if "--poll" in a:
        i = a.index("--poll")
        poll = a[i + 1]
        a = a[:i] + a[i + 2:]
    if len(a) != 3:
        print("usage: lab_call.py <server> <tool> '<json args>' [--poll <check_tool>]", file=sys.stderr)
        return 2
    print(json.dumps(runner(a[0], a[1], json.loads(a[2]), poll)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
