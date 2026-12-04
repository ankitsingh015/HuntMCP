"""#163 step 1 -- the capability wiring graph, derived from the repo itself.

Nothing here is hand-maintained: every node and edge is read from the files
Claude Code itself loads.

    command (.claude/commands/*.md)  --invokes-->  agent
    agent   (.claude/agents/*.md)    --tools:-->   mcp__<server>
                                     --skills:/`Skill` `x`/`x`--> skill
                                     --Agent(...)--> agent (spawn)
    mcp__<server> --> .mcp.json entry --> mcp-servers/<server>/server.py
                  --> enabled/disabled in .claude/settings.json
    server.py     --@app.tool()--> tool names

tests/test_agent_mcp_registry_drift.py runs the check_* functions below in
CI with its explicit, commented allowlists. capability_utilization.py reuses
the inventory (agents, skills, MCP tools) to tell which capabilities a
flow_trace.jsonl never reached.

Read-only: parses files, never imports or runs a server.
"""

from __future__ import annotations

import ast
import json
import os
import re
from dataclasses import dataclass, field

import yaml

_DEFAULT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# kebab-case identifier as used for agent, skill and server names.
_KEBAB = r"[a-z0-9]+(?:-[a-z0-9]+)*"
_MCP_SERVER_REF = re.compile(r"mcp__(" + _KEBAB + r")")
# `mcp__srv` `tool(`  and  mcp__srv__tool
_MCP_TOOL_CALL = re.compile(r"`mcp__(" + _KEBAB + r")`\s*`([a-z_][a-z0-9_]*)\(")
_MCP_FULL_NAME = re.compile(r"mcp__(" + _KEBAB + r")__([a-z_][a-z0-9_]*)")
_SKILL_CALL = re.compile(r"`Skill`\s+`(" + _KEBAB + r")`")
_BACKTICKED = re.compile(r"`(" + _KEBAB + r")`")
_COMMAND_AGENT = re.compile(r"`(" + _KEBAB + r")`\s+agent\b")
_COMMAND_SERVER = re.compile(r"\b(" + _KEBAB + r"-mcp)\b")
_AGENT_SPAWN = re.compile(r"Agent\(([^)]*)\)")


@dataclass
class AgentInfo:
    file: str
    mcp_servers: set[str] = field(default_factory=set)      # from tools:
    skills_frontmatter: set[str] = field(default_factory=set)
    skill_calls: set[str] = field(default_factory=set)      # `Skill` `x`
    mentions: set[str] = field(default_factory=set)         # any `kebab-name`
    spawns: set[str] = field(default_factory=set)           # Agent(a, b)
    body_mcp_servers: set[str] = field(default_factory=set)  # mcp__x in body
    body_tool_refs: set[tuple[str, str]] = field(default_factory=set)


@dataclass
class CommandInfo:
    file: str
    agents: set[str] = field(default_factory=set)
    mcp_servers: set[str] = field(default_factory=set)
    mentions: set[str] = field(default_factory=set)


@dataclass
class Graph:
    root: str
    registered: dict[str, str]          # .mcp.json name -> server.py path (repo-relative)
    server_dirs: set[str]
    enabled: set[str]
    disabled: set[str]
    mcp_tools: dict[str, set[str]]      # registered server -> @app.tool() names
    agents: dict[str, AgentInfo]
    skills: set[str]
    commands: dict[str, CommandInfo]


def _unwrap(text: str) -> str:
    """Join a kebab name hard-wrapped across lines (`information-\\n   disclosure`)."""
    return re.sub(r"-\n\s*", "-", text)


def _split_frontmatter(path: str) -> tuple[dict, str]:
    with open(path, encoding="utf-8") as f:
        text = f.read()
    m = re.match(r"^---\s*\n(.*?)\n---\s*\n?(.*)$", text, re.DOTALL)
    if not m:
        return {}, text
    return (yaml.safe_load(m.group(1)) or {}), m.group(2)


def _tool_tokens(tools) -> list[str]:
    """tools: is a comma-separated string, but Agent(a, b) holds commas too."""
    if isinstance(tools, list):
        return [str(t).strip() for t in tools]
    if not isinstance(tools, str):
        return []
    out, depth, cur = [], 0, ""
    for ch in tools:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def _server_script(entry: dict) -> str | None:
    for arg in entry.get("args", []) or []:
        if isinstance(arg, str) and arg.endswith(".py"):
            return re.sub(r"^\$\{CLAUDE_PROJECT_DIR(:-[^}]*)?\}/", "", arg)
    return None


def _app_tools(path: str) -> set[str]:
    with open(path, encoding="utf-8") as f:
        tree = ast.parse(f.read(), filename=path)
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                func = dec.func if isinstance(dec, ast.Call) else dec
                if isinstance(func, ast.Attribute) and func.attr == "tool":
                    names.add(node.name)
    return names


def _md(directory: str) -> list[str]:
    if not os.path.isdir(directory):
        return []
    return [os.path.join(directory, f) for f in sorted(os.listdir(directory)) if f.endswith(".md")]


def load(root: str | None = None) -> Graph:
    root = root or _DEFAULT_ROOT
    with open(os.path.join(root, ".mcp.json"), encoding="utf-8") as f:
        mcp = json.load(f).get("mcpServers", {})
    registered = {name: _server_script(entry) or "" for name, entry in mcp.items()}

    base = os.path.join(root, "mcp-servers")
    server_dirs = {
        d for d in os.listdir(base)
        if os.path.isdir(os.path.join(base, d)) and d.endswith("-mcp")
    } if os.path.isdir(base) else set()

    with open(os.path.join(root, ".claude", "settings.json"), encoding="utf-8") as f:
        settings = json.load(f)
    enabled = set(settings.get("enabledMcpjsonServers", []))
    disabled = set(settings.get("disabledMcpjsonServers", []))

    mcp_tools = {}
    for name, script in registered.items():
        path = os.path.join(root, script) if script else ""
        if path and os.path.isfile(path):
            mcp_tools[name] = _app_tools(path)

    skills_dir = os.path.join(root, ".claude", "skills")
    skills = {
        d for d in (os.listdir(skills_dir) if os.path.isdir(skills_dir) else [])
        if os.path.isfile(os.path.join(skills_dir, d, "SKILL.md"))
    }

    agents: dict[str, AgentInfo] = {}
    for path in _md(os.path.join(root, ".claude", "agents")):
        fm, body = _split_frontmatter(path)
        name = fm.get("name") or os.path.basename(path)[:-3]
        body = _unwrap(body)
        info = AgentInfo(file=os.path.relpath(path, root))
        for tok in _tool_tokens(fm.get("tools", "")):
            if tok.startswith("mcp__"):
                info.mcp_servers.add(tok[len("mcp__"):].split("__", 1)[0])
            m = re.match(r"^Agent\((.*)\)$", tok)
            if m:
                info.spawns |= {a.strip() for a in m.group(1).split(",") if a.strip()}
        info.skills_frontmatter = {str(s) for s in (fm.get("skills") or [])}
        info.skill_calls = set(_SKILL_CALL.findall(body))
        info.mentions = set(_BACKTICKED.findall(body))
        info.body_mcp_servers = set(_MCP_SERVER_REF.findall(body))
        info.body_tool_refs = set(_MCP_TOOL_CALL.findall(body)) | set(_MCP_FULL_NAME.findall(body))
        agents[name] = info

    commands: dict[str, CommandInfo] = {}
    for path in _md(os.path.join(root, ".claude", "commands")):
        _, body = _split_frontmatter(path)
        body = _unwrap(body)
        commands[os.path.basename(path)[:-3]] = CommandInfo(
            file=os.path.relpath(path, root),
            agents=set(_COMMAND_AGENT.findall(body)),
            mcp_servers=set(_COMMAND_SERVER.findall(body)),
            mentions=set(_BACKTICKED.findall(body)),
        )

    return Graph(root, registered, server_dirs, enabled, disabled, mcp_tools,
                 agents, skills, commands)


# ---------------------------------------------------------------- checks
# Each returns a sorted list of human-readable problems; empty == wired.

def check_registry(g: Graph, known_disabled: set[str]) -> list[str]:
    problems = []
    for name, script in sorted(g.registered.items()):
        if not script:
            problems.append(f".mcp.json server {name!r} does not run a repo mcp-servers/<name>/server.py "
                            "(no *.py arg); every tracked server must, personal ones go in --scope local")
        elif not os.path.isfile(os.path.join(g.root, script)):
            problems.append(f".mcp.json server {name!r} points at a missing server script {script!r}")
    for name in sorted((g.enabled | g.disabled) - set(g.registered)):
        problems.append(f".claude/settings.json enables/disables {name!r}, which is not in .mcp.json")
    for name in sorted(g.enabled & g.disabled):
        problems.append(f"{name!r} is in BOTH enabledMcpjsonServers and disabledMcpjsonServers")
    for name in sorted(set(g.registered) - g.enabled - known_disabled):
        problems.append(f".mcp.json server {name!r} is registered but not enabled in .claude/settings.json "
                        "(and not a documented disabled-by-default server)")
    for name in sorted(known_disabled & g.enabled):
        problems.append(f"{name!r} is documented as disabled-by-default but is enabled")
    for name in sorted(known_disabled - set(g.registered)):
        problems.append(f"documented disabled server {name!r} is no longer in .mcp.json (stale allowlist)")
    return problems


def check_dangling(g: Graph, personal_servers: set[str]) -> list[str]:
    problems = []
    known_servers = set(g.registered) | personal_servers
    for name, a in sorted(g.agents.items()):
        for s in sorted(a.mcp_servers - known_servers):
            problems.append(f"{a.file}: tools: lists mcp__{s}, but no such MCP server is registered")
        for s in sorted(a.skills_frontmatter - g.skills):
            problems.append(f"{a.file}: skills: lists {s!r}, but .claude/skills/{s}/SKILL.md does not exist")
        for s in sorted(a.skill_calls - g.skills):
            problems.append(f"{a.file}: body calls `Skill` `{s}`, but that skill does not exist")
        for s in sorted(a.spawns - set(g.agents)):
            problems.append(f"{a.file}: tools: Agent(...) lists {s!r}, but no such agent exists")
        for srv, tool in sorted(a.body_tool_refs):
            if srv in g.mcp_tools and tool not in g.mcp_tools[srv]:
                problems.append(f"{a.file}: body calls mcp__{srv} {tool}(), but {srv} has no such @app.tool()")
            elif srv not in known_servers:
                problems.append(f"{a.file}: body calls mcp__{srv} {tool}(), but no such MCP server is registered")
    for name, c in sorted(g.commands.items()):
        for ag in sorted(c.agents - set(g.agents)):
            problems.append(f"{c.file}: invokes the `{ag}` agent, which does not exist")
        for s in sorted(c.mcp_servers - known_servers):
            problems.append(f"{c.file}: references {s}, which is not registered in .mcp.json")
    return problems


def check_body_refs_granted(g: Graph, allowed: set[tuple[str, str]]) -> list[str]:
    """An agent's body telling it to use mcp__<server> it is not granted in
    tools: is an instruction it cannot follow."""
    problems = []
    for name, a in sorted(g.agents.items()):
        for s in sorted(a.body_mcp_servers - a.mcp_servers):
            if (name, s) not in allowed:
                problems.append(f"{a.file}: body refers to mcp__{s}, but {name}'s tools: does not grant it")
    for pair in sorted(allowed):
        a = g.agents.get(pair[0])
        if a is None or pair[1] not in a.body_mcp_servers or pair[1] in a.mcp_servers:
            problems.append(f"body-ref allowlist entry {pair} is stale")
    return problems


def check_orphans(g: Graph, allowed_servers: set[str], allowed_skills: set[str],
                  allowed_agents: set[str], personal_servers: set[str]) -> list[str]:
    problems = []
    used_servers = set().union(*(a.mcp_servers for a in g.agents.values()), set())
    used_servers |= set().union(*(c.mcp_servers for c in g.commands.values()), set())
    for s in sorted(set(g.registered) - used_servers - allowed_servers):
        problems.append(f"MCP server {s!r} is registered but no agent tools: or command references it (orphan)")
    for s in sorted(allowed_servers & used_servers):
        problems.append(f"orphan-server allowlist entry {s!r} is stale: it is referenced now")
    for s in sorted(personal_servers - used_servers):
        problems.append(f"personal-server allowlist entry {s!r} is stale: no agent references it")

    mentioned = set()
    for a in g.agents.values():
        mentioned |= a.skills_frontmatter | a.skill_calls | a.mentions
    for c in g.commands.values():
        mentioned |= c.mentions
    for s in sorted(g.skills - mentioned - allowed_skills):
        problems.append(f"skill {s!r} is not referenced by any agent or command (orphan)")
    for s in sorted(allowed_skills & mentioned):
        problems.append(f"orphan-skill allowlist entry {s!r} is stale: it is referenced now")
    for s in sorted(allowed_skills - g.skills):
        problems.append(f"orphan-skill allowlist entry {s!r} is stale: the skill no longer exists")

    reached = set().union(*(a.spawns for a in g.agents.values()), set())
    reached |= set().union(*(c.agents for c in g.commands.values()), set())
    for s in sorted(set(g.agents) - reached - allowed_agents):
        problems.append(f"agent {s!r} is neither spawned by another agent nor invoked by a command (orphan)")
    for s in sorted(allowed_agents & reached):
        problems.append(f"orphan-agent allowlist entry {s!r} is stale: it is reached now")
    return problems
