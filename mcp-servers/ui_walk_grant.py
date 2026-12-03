"""#164: the human-owned grant that enables the UI-walk's Pass 2 (real canary
submits + create->destroy->verify on walker-owned objects).

User decision (spec decision 3, option B): the human grants canary mode ONCE
per engagement, with no terminal keystroke per walk. The grant lives in its
own file, data/engagements/<slug>/ui-walk-authorized.yaml, NOT in
engagement.yaml: huntbrain itself writes engagement.yaml at engagement start,
so a grant there could be self-issued by an agent (or by prompt-injected target
text steering one). This file -- and this module, which decides how it is
parsed -- are on scripts/hooks/scope_gate_hook.py's protected-path list, so an
agent's Write/Edit/Bash to either is blocked; the human creates the file by
hand in their own terminal, e.g.

    scripts/grant-state-change.sh --canary      (y/n; writes the lines below for you)
    # or by hand:
    printf 'canary_submit: true\\nengagement: <slug>\\n' > data/engagements/<slug>/ui-walk-authorized.yaml

Fields:
  canary_submit: true            # must be the YAML boolean true, nothing else
  hosts: [app.example.com]       # optional subset of scope; empty = any in-scope host
  real_submit_cap_per_walk: 200  # optional, positive int
  state_change: true             # optional: ONE approval for the whole engagement's
                                 # state-changing replays (idor-mcp two-step, teardown
                                 # cleanup), instead of a confirm-state-change.sh run per
                                 # request. In-scope hosts only; every use is audited.
  engagement: <slug>             # REQUIRED (both grants): this directory's own slug, so a
                                 # grant cloned into another engagement is refused

Absent / unparsable / not literally true -> no grant (Pass 1 still allowed).
canary_submit and state_change are independent: either can be set alone.

HONEST LIMIT (same class as state_change_confirm): an agent that escapes the
hook entirely (its own pty, a write the hook cannot see) is outside this
module's reach.
"""

from __future__ import annotations

import fnmatch
import os
import re
import sys
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import engagement_paths

try:
    import yaml
except ImportError:  # pragma: no cover - PyYAML is a repo dependency
    yaml = None

GRANT_FILENAME = "ui-walk-authorized.yaml"
DEFAULT_REAL_SUBMIT_CAP = 200


@dataclass
class Grant:
    canary_submit: bool
    hosts: list[str] = field(default_factory=list)
    real_submit_cap_per_walk: int = DEFAULT_REAL_SUBMIT_CAP


def grant_path(slug: str | None = None) -> str:
    slug = slug or engagement_paths.get_active_target()
    if not slug:
        raise RuntimeError("no active engagement -- the UI-walk grant is per engagement")
    return os.path.join(engagement_paths.ENGAGEMENTS_ROOT, slug, GRANT_FILENAME)


def _is_real_grant_file(path: str) -> bool:
    """The grant must be a regular file sitting directly in a real (non-symlink)
    engagement directory under the engagements root. A symlinked grant or slug
    dir could point at a file the agent wrote anywhere (the hook only guards
    writes to the real data/engagements/<slug>/ path), so it is never honored."""
    try:
        slug_dir = os.path.dirname(path)
        if os.path.islink(path) or os.path.islink(slug_dir) or not os.path.isfile(path):
            return False
        root = os.path.realpath(engagement_paths.ENGAGEMENTS_ROOT)
        return os.path.dirname(os.path.realpath(path)) == os.path.join(root, os.path.basename(slug_dir))
    except OSError:
        return False


def load_grant(slug: str | None = None) -> Grant | None:
    try:
        path = grant_path(slug)
    except RuntimeError:
        return None
    if yaml is None or not _is_real_grant_file(path):
        return None
    try:
        with open(path) as fh:
            data = yaml.safe_load(fh)
    except (OSError, yaml.YAMLError):
        return None
    if not isinstance(data, dict) or data.get("canary_submit") is not True:
        return None
    # 2026-12-04: bound to its own engagement, like state_change -- a grant
    # cloned into another slug directory (then made active) is refused
    if str(data.get("engagement", "")).strip() != os.path.basename(os.path.dirname(path)):
        return None
    hosts = data.get("hosts") or []
    if not isinstance(hosts, list):
        return None
    cap = data.get("real_submit_cap_per_walk", DEFAULT_REAL_SUBMIT_CAP)
    if not isinstance(cap, int) or isinstance(cap, bool) or cap <= 0:
        cap = DEFAULT_REAL_SUBMIT_CAP
    return Grant(canary_submit=True, hosts=[str(h).lower() for h in hosts], real_submit_cap_per_walk=cap)


def grant_allows(grant: Grant | None, host: str) -> bool:
    if grant is None or grant.canary_submit is not True:
        return False
    return not grant.hosts or (host or "").lower() in grant.hosts


def _bare_host(host: str) -> str:
    """host[:port] / [v6]:port -> lowercase hostname without port or brackets ("" if unparsable)."""
    try:
        return (urlsplit("//" + (host or "").strip()).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def state_change_granted(host: str, slug: str | None = None) -> bool:
    """One-approval-per-engagement grant for state-changing replays.

    True iff the ACTIVE engagement's human-only grant file has
    `state_change: true` (the YAML boolean, nothing else) and, when it lists
    `hosts:`, `host` matches one of them (wildcards like `*.target.com` allowed). Scope is NOT checked here; the caller
    (state_change_confirm.consume_approval) checks it against engagement.yaml.
    Parsed independently of load_grant(), so a state_change-only file never
    turns on canary submits."""
    try:
        path = grant_path(slug)
    except RuntimeError:
        return False
    if yaml is None or not _is_real_grant_file(path):
        return False
    try:
        with open(path) as fh:
            data = yaml.safe_load(fh)
    except (OSError, yaml.YAMLError):
        return False
    if not isinstance(data, dict) or data.get("state_change") is not True:
        return False
    # Bound to its own engagement: a copy of a real grant cloned into another
    # slug directory (then made active) names the wrong engagement and is refused.
    if str(data.get("engagement", "")).strip() != os.path.basename(os.path.dirname(path)):
        return False
    hosts = data.get("hosts") or []
    if not isinstance(hosts, list):
        return False
    bare = _bare_host(host)
    if not bare:
        return False
    # same case-insensitive wildcard rule as engagement.yaml scope (`*.target.com`)
    patterns = [str(h).strip().lower().rstrip(".") for h in hosts]
    return not hosts or any(fnmatch.fnmatchcase(bare, p) for p in patterns if p)


def _is_yes(text: str) -> bool:
    return (text or "").strip().lower() in {"y", "yes"}


def request_state_change_grant(slug: str | None = None, stdin=None, stdout=None,
                               canary: bool = False) -> bool:
    """Human-only (scripts/grant-state-change.sh): ONE y/n in a real terminal
    writes `state_change: true` + `engagement: <slug>` into the active
    engagement's grant file, keeping anything already there (canary_submit,
    hosts, cap). Refuses without a TTY, on anything but y/yes, and when the
    grant file or its directory is a symlink or the existing file is not a
    YAML mapping."""
    stdin = sys.stdin if stdin is None else stdin
    out = sys.stdout if stdout is None else stdout
    if not getattr(stdin, "isatty", lambda: False)():
        print("Refusing: this must be run by a human in a real terminal (stdin is not a TTY).", file=out)
        return False
    name = slug if slug is not None else engagement_paths.get_active_target()
    if not name or name in (".", "..") or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name):
        print(f"Refusing: {name!r} is not a plain engagement slug.", file=out)
        return False
    try:
        path = grant_path(name)
    except RuntimeError as e:
        print(f"Refusing: {e}", file=out)
        return False
    slug_name = os.path.basename(os.path.dirname(path))
    if os.path.islink(path) or os.path.islink(os.path.dirname(path)):
        print(f"Refusing: {path} (or its directory) is a symlink.", file=out)
        return False
    if yaml is None:
        print("Refusing: PyYAML is not installed.", file=out)
        return False
    data: dict = {}
    if os.path.exists(path):
        try:
            with open(path) as fh:
                loaded = yaml.safe_load(fh)
        except (OSError, yaml.YAMLError) as e:
            print(f"Refusing: cannot read the existing grant file ({e}).", file=out)
            return False
        if loaded is not None and not isinstance(loaded, dict):
            print("Refusing: the existing grant file is not a YAML mapping.", file=out)
            return False
        data = loaded or {}
    scope = "(engagement.yaml not readable)"
    try:
        eng_file = os.path.join(os.path.dirname(path), "engagement.yaml")
        with open(eng_file) as fh:
            eng = yaml.safe_load(fh) or {}
        scope = ", ".join(str(h) for h in (eng.get("in_scope") or [])) or "(empty in_scope)"
    except (OSError, yaml.YAMLError, AttributeError):
        pass
    print(f"Engagement: {slug_name}\n"
          f"In scope:   {''.join(c if c.isprintable() else '?' for c in scope)[:2000]}\n"
          "This approves ALL state-changing replays (POST/PUT/PATCH/DELETE) and teardown cleanup on\n"
          "in-scope hosts for this engagement, with no further prompts (account deletion still asks)."
          + ("\nIt ALSO turns on UI-walk Pass 2 (real canary form submits)." if canary else "")
          + ("\nYour existing canary_submit grant is kept (and re-bound to this engagement)."
             if data.get("canary_submit") is True and not canary else ""),
          file=out)
    print("Approve? [y/N]: ", file=out)
    try:
        answer = stdin.readline()
    except (OSError, ValueError):
        return False
    if not _is_yes(answer):
        print("Not approved -- nothing written.", file=out)
        return False
    data["state_change"] = True
    if canary:
        data["canary_submit"] = True
    data["engagement"] = slug_name
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        yaml.safe_dump(data, fh, default_flow_style=False, sort_keys=False)
    print(f"Approved. Wrote {path}. Remove the `state_change` line to revoke.", file=out)
    return True


if __name__ == "__main__":
    _args = [a for a in sys.argv[1:] if a != "--canary"]
    sys.exit(0 if request_state_change_grant(_args[0] if _args else None,
                                             canary="--canary" in sys.argv[1:]) else 1)
