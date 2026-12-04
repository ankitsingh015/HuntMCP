"""#163 step 3 (b) -- diff -> slice: given changed files, which capabilities,
lab targets and direct-call cases must run.

    lab_slice.py [--base REF] [file ...]      # no files: git diff --name-only REF...HEAD + worktree

Uses the lab manifest + mcp-servers/wiring_graph. A change to the lab, the
wiring graph or the registry/settings runs everything (`full`).
"""
from __future__ import annotations

import ast
import json
import os
import subprocess
import sys
from dataclasses import dataclass, field

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(REPO, "mcp-servers"))

import lab_calls  # noqa: E402
import lab_manifest  # noqa: E402
import serve_fixture  # noqa: E402

FULL_TRIGGERS = ("tests/lab/", "mcp-servers/wiring_graph.py", ".mcp.json", ".claude/settings.json",
                 "scripts/lab-up.sh", "scripts/lab-down.sh", "tests/test_lab_")


@dataclass
class Slice:
    capabilities: list[str] = field(default_factory=list)
    targets: list[str] = field(default_factory=list)
    cases: list[str] = field(default_factory=list)
    full: bool = False

    def as_dict(self) -> dict:
        return {"full": self.full, "capabilities": self.capabilities,
                "targets": self.targets, "cases": self.cases}


def _imports(path: str) -> set[str]:
    try:
        with open(path, encoding="utf-8") as f:
            tree = ast.parse(f.read())
    except (OSError, SyntaxError):
        return set()
    out = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            out |= {a.name.split(".")[0] for a in n.names}
        elif isinstance(n, ast.ImportFrom) and n.module and n.level == 0:
            out.add(n.module.split(".")[0])
    return out


def _module_users(root: str, module: str) -> set[str]:
    """Servers (`*-mcp`) that import `module` directly or through other shared
    modules in mcp-servers/ (transitive)."""
    base = os.path.join(root, "mcp-servers")
    shared = {f[:-3]: os.path.join(base, f) for f in os.listdir(base) if f.endswith(".py")}
    changed = {module}
    grew = True
    while grew:
        grew = False
        for name, path in shared.items():
            if name not in changed and _imports(path) & changed:
                changed.add(name)
                grew = True
    users = set()
    for d in os.listdir(base):
        sd = os.path.join(base, d)
        if d.endswith("-mcp") and os.path.isdir(sd):
            for f in os.listdir(sd):
                if f.endswith(".py") and _imports(os.path.join(sd, f)) & changed:
                    users.add(d)
    return users


def _fixture_names_for_dir(dirname: str) -> set[str]:
    return {name for name, (mod, _cls) in serve_fixture.FIXTURES.items() if mod.split(".")[0] == dirname}


def slice_for(files: list[str], graph, data: dict) -> Slice:
    caps: set[str] = set()
    fixtures: set[str] = set()
    full = False
    for raw in files:
        f = raw.replace("\\", "/")
        f = f[2:] if f.startswith("./") else f
        parts = f.split("/")
        if any(f.startswith(t) for t in FULL_TRIGGERS):
            full = True
        elif parts[0] == "mcp-servers" and len(parts) >= 3 and parts[1].endswith("-mcp"):
            caps.add(parts[1])
        elif parts[0] == "mcp-servers" and len(parts) == 2 and parts[1].endswith(".py"):
            caps |= _module_users(graph.root, parts[1][:-3])
        elif f.startswith(".claude/agents/") and f.endswith(".md"):
            caps.add(parts[-1][:-3])
        elif f.startswith(".claude/skills/") and len(parts) >= 3:
            caps.add(parts[2])
        elif f.startswith(".claude/commands/") and f.endswith(".md"):
            cmd = graph.commands.get(parts[-1][:-3])
            if cmd:
                caps |= cmd.agents
        elif f.startswith("tests/fixtures/") and len(parts) >= 3:
            fixtures |= _fixture_names_for_dir(parts[2])
        elif f.startswith("scripts/hooks/"):
            caps |= {s for s in graph.registered}   # the gate/hooks sit in front of every server
    targets_by_name = {t["name"]: t for t in data["targets"]}
    if full:
        return Slice(capabilities=sorted(set(lab_manifest.capability_index(data))),
                     targets=sorted(targets_by_name),
                     cases=sorted(c.id for c in lab_calls.CASES), full=True)
    # fixtures -> the capabilities mapped to the targets serving them
    for t in data["targets"]:
        if t.get("fixture") in fixtures:
            caps |= set(t.get("capabilities") or [])
    idx = lab_manifest.capability_index(data)
    targets: set[str] = set()
    for c in caps:
        for tname in idx.get(c, []):
            targets.add(tname)
    for t in data["targets"]:
        if t.get("fixture") in fixtures:
            targets.add(t["name"])
    cases = {c.id for c in lab_calls.cases_for(caps)}
    return Slice(capabilities=sorted(caps), targets=sorted(targets), cases=sorted(cases))


def changed_files(base: str) -> list[str]:
    def git(*a):
        return subprocess.run(["git", "-C", REPO, *a], capture_output=True, text=True, timeout=30).stdout.split("\n")
    out = set(git("diff", "--name-only", f"{base}...HEAD")) | set(git("diff", "--name-only", "HEAD"))
    out |= {line[3:] for line in git("status", "--porcelain") if line[:2] == "??" and "hexbrain" not in line}
    return sorted(f for f in out if f)


def main(argv=None) -> int:
    import argparse
    import wiring_graph
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="main")
    ap.add_argument("files", nargs="*")
    ns = ap.parse_args(argv)
    files = ns.files or changed_files(ns.base)
    s = slice_for(files, wiring_graph.load(), lab_manifest.load_raw())
    print(json.dumps(s.as_dict(), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
