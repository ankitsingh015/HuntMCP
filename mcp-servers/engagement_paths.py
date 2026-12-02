"""Per-target engagement state resolution -- lets HuntBrain run multiple
targets without one target's paused state getting mixed with another's.

Why this exists: engagement.yaml/budget.json/work-registry.json/
findings-seen.json/audit.jsonl were originally single flat files (repo
root / data/), reset by deleting them at the start of "a fresh
engagement." That's fine for exactly one target at a time, but pausing a
hunt on target A to start target B -- then coming back to A later -- would
silently reset or overwrite A's scope, budget, and dedup state with B's.

Fix: every guard module resolves its state file against the CURRENTLY
ACTIVE target's own directory under data/engagements/<slug>/ instead of a
shared flat path. Switching targets never touches another target's files;
resuming a paused target is just switching back, with its state exactly as
the engagement left it.

Active target is tracked via a small pointer file (data/.active-engagement,
gitignored), not an environment variable -- env vars exported inside one
Bash tool call do not persist into the next call in this harness, but a
file on disk does.

Explicit HUNTMCP_*_PATH overrides (already used by tests and for advanced
use) always win over auto-resolution -- see resolve()'s override_env param,
used by every caller in scope_guard.py/budget_guard.py/work_registry.py/
dedupe_check.py/audit_log.py.

CLI usage (what HuntBrain runs via Bash at Phase 0):
    python3 mcp-servers/engagement_paths.py check <target>
        -> run BEFORE `set`, in the SAME chat session. Prints a warning and
           exits 3 on EITHER of two conditions (the stderr message says
           which, and both are printed if both apply):
             (1) a different target is currently active and hasn't been
                 marked complete -- the conversational signal that this chat
                 is already mid-hunt on another target, so HuntBrain should
                 ask the user whether to continue here anyway or start a
                 fresh chat session for the new target (state isolation via
                 per-target directories doesn't by itself stop one CHAT from
                 narrating two targets at once; this check is what does); and
             (2) the engagement.yaml scope_guard would actually LOAD right
                 now is for a DIFFERENT target than <target> -- a stale,
                 left-over config (a repo-root engagement.yaml, or a
                 completed-but-still-pointed engagement) that would make
                 scope checks and audit reference the wrong engagement until
                 `set` + a fresh engagement.yaml replace it (issue #145).
           Exits 0 ("ok") only when NEITHER fires -- no active target yet, or
           the active target IS this target with a matching in-force config
           (a resume) -- so a completed-but-stale previous config still
           exits 3 under (2), not 0.
    python3 mcp-servers/engagement_paths.py set <target>
        -> creates data/engagements/<slug>/ if needed, points the active
           pointer at it, prints the slug. Idempotent -- calling this again
           for a target that already has a directory (a resume, not a
           fresh start) does NOT touch its existing budget/work-registry/
           findings-seen/engagement.yaml; it only switches the pointer.
    python3 mcp-servers/engagement_paths.py complete [<target>]
        -> marks the CURRENTLY active target's directory complete (Phase 6
           write-back). Lets a later `check` on a different target proceed
           without a warning, since this target's hunt is genuinely done.
           Pass <target> (the one YOU believe is active) so this refuses
           (exit 3) instead of silently completing a DIFFERENT engagement
           if a concurrent session switched the pointer since you last
           checked it -- always pass it; the no-arg form is kept only for
           backward compatibility with callers that haven't been updated.
    python3 mcp-servers/engagement_paths.py current
        -> prints the active slug and its directory, or "none" if unset
    python3 mcp-servers/engagement_paths.py list
        -> JSON array of every known engagement directory with its target
           name (from engagement.yaml, if present), Tier-2 call count
           (from budget.json, if present), and whether it's marked complete
           -- a quick "what's paused vs. finished" view
    python3 mcp-servers/engagement_paths.py sessions
        -> human-facing companion to `list`: prints one ready-to-copy
           `source scripts/new-target-session.sh "<target>"` line per
           known engagement (active or paused), so resuming/parallelizing
           a past target never requires typing or remembering its exact
           name/slug by hand -- copy the line, paste it into a new
           terminal, launch Claude Code from there.
    python3 mcp-servers/engagement_paths.py downloads-dir
        -> prints (creating if needed) data/engagements/<slug>/downloads/
           for the active target, or data/downloads (legacy, no active
           target) otherwise. recon-agent uses this so raw curl/wget JS-
           bundle/dump downloads land under the current target's own
           directory instead of an unscoped /tmp path -- see
           .claude/agents/recon-agent.md's Phase 3 for the calling convention.
"""

from __future__ import annotations

import json
import os
import re
import sys

import file_lock

# Anchored to the repo root, NOT the caller's cwd. Bug found live
# (2026-08-31, coderabbit.ai engagement): a subagent whose cwd had drifted
# into a tool's own mcp-servers/<tool>/ subdirectory (working around the
# separate MCP-binding issue by importing server.py directly) silently
# resolved these to mcp-servers/<tool>/data/.active-engagement and
# mcp-servers/<tool>/data/engagements -- neither existed, so
# get_active_target() quietly returned None instead of erroring, and every
# guard module fell back to "no active target," writing budget.json.lock
# files straight into mcp-servers/<tool>/ instead of the real per-engagement
# directory. Repo-root-anchoring makes the default correct regardless of
# the caller's cwd; HUNTMCP_ACTIVE_POINTER/HUNTMCP_ENGAGEMENTS_ROOT (used by
# tests and advanced manual use) still override it exactly as before.
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ACTIVE_POINTER = os.getenv("HUNTMCP_ACTIVE_POINTER", os.path.join(_REPO_ROOT, "data/.active-engagement"))
ENGAGEMENTS_ROOT = os.getenv("HUNTMCP_ENGAGEMENTS_ROOT", os.path.join(_REPO_ROOT, "data/engagements"))

# Legacy single-target engagement.yaml location -- the repo-root file that
# scope_guard.load_engagement() falls back to when NO per-target pointer is
# active (resolve()'s bare-filename fallback). HuntBrain is told never to
# write here, but a left-over one from a prior single-target workflow is
# exactly the stale config issue #145 is about, so the engagement-start
# `check` consults it explicitly to warn. Env-overridable (like the two
# above) purely so tests can point it at an isolated path instead of the
# real repo-root file.
LEGACY_ENGAGEMENT_CONFIG = os.getenv(
    "HUNTMCP_LEGACY_ENGAGEMENT_CONFIG", os.path.join(_REPO_ROOT, "engagement.yaml")
)


class ActiveEngagementConflict(Exception):
    """Raised by set_active_target() when switching would silently drop a
    different, not-yet-complete engagement without the caller deciding
    that's what they want. .args[0] is the human-readable warning."""


class ActiveEngagementMismatch(Exception):
    """Raised by mark_complete() when the caller's expected_target doesn't
    match whatever the global pointer currently points at -- the signal
    that a concurrent session changed the pointer since this caller last
    checked it. .args[0] is the human-readable warning."""


def slugify(target: str) -> str:
    # Strip scheme/www/path/query/port before slugifying -- otherwise
    # "iisc.ac.in", "https://iisc.ac.in", "www.iisc.ac.in", and
    # "http://iisc.ac.in/" each produced a DIFFERENT slug (confirmed live:
    # "https-iisc-ac-in" vs "iisc-ac-in"), silently fragmenting one real
    # target's case.db/budget/scope state across multiple engagement
    # folders depending on exactly how it was typed. This only normalizes
    # the host part -- a genuinely different host (a subdomain, a
    # different TLD) still gets its own distinct slug, since that may be a
    # deliberately separate scope, not typo/variant noise.
    host = target.strip().lower()
    host = re.sub(r"^[a-z][a-z0-9+.-]*://", "", host)  # strip any scheme, not just http(s)
    host = host.split("/", 1)[0].split("?", 1)[0]        # drop path/query
    host = host.split(":", 1)[0]                          # drop :port
    if host.startswith("www."):
        host = host[len("www."):]
    slug = re.sub(r"[^a-z0-9]+", "-", host).strip("-")
    return slug or "unnamed-target"


# Exactly the shape slugify() produces: lowercase alphanumeric runs joined by
# single hyphens -- no "/", "..", ".", whitespace or leading/trailing "-".
_SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")

# Returned for a pointer holding anything set_active_target() could never
# have written (e.g. "../../x"). Contains "_", so slugify() can never produce
# it and no real target ever lives there. Deliberately a value, NOT an
# exception: audit_log.py and other modules resolve paths at IMPORT time,
# before scope_gate_hook.py's fail-closed net exists, so raising here would
# crash the gate (exit 1 == allow). With this slug, resolve() stays inside
# the engagements root and engagement.yaml resolves to a file that does not
# exist -> the gate blocks every real target host (fail closed). And not
# None: None would silently fall back to the repo-root legacy
# engagement.yaml, a possibly different scope.
INVALID_POINTER_SLUG = "_invalid-active-pointer"


def get_active_target(pointer_path: str | None = None) -> str | None:
    pointer_path = ACTIVE_POINTER if pointer_path is None else pointer_path
    if not os.path.isfile(pointer_path):
        return None
    with open(pointer_path) as f:
        slug = f.read().strip()
    if not slug:
        return None
    if not _SLUG_RE.match(slug):
        return INVALID_POINTER_SLUG
    return slug


def set_active_target(target: str, pointer_path: str | None = None,
                       engagements_root: str | None = None, force: bool = False) -> str:
    """Point the active pointer at target's directory, creating it if new.
    Never touches files already inside an existing target directory --
    switching back to a paused target is always safe.

    Refuses (raises ActiveEngagementConflict) instead of silently
    overwriting the pointer when a DIFFERENT, not-yet-complete target is
    already active -- this used to be a separate `check` step callers had
    to remember to run before `set`, which meant it was easy to skip
    (confirmed live: a session switched straight to a new target with
    `set`, no `check`, silently pointing every subsequent tool call at the
    wrong engagement's state until this was noticed by hand). Pass
    force=True to switch anyway once you've decided that's what you want.

    The check-then-write is done under file_lock on the pointer path, the
    same protection budget_guard.py/work_registry.py/dedupe_check.py
    already use for their own read-modify-write state -- without it, two
    processes calling set_active_target() at nearly the same instant could
    both pass the conflict check before either writes, and one write
    silently clobbers the other (this file was the one piece of shared
    state in this module that didn't already have this)."""
    pointer_path = ACTIVE_POINTER if pointer_path is None else pointer_path
    engagements_root = ENGAGEMENTS_ROOT if engagements_root is None else engagements_root
    with file_lock.locked(pointer_path):
        if not force:
            warning = check_conflict(target, pointer_path, engagements_root)
            if warning:
                raise ActiveEngagementConflict(warning)
        slug = slugify(target)
        os.makedirs(os.path.dirname(pointer_path) or ".", exist_ok=True)
        with open(pointer_path, "w") as f:
            f.write(slug)
        os.makedirs(os.path.join(engagements_root, slug), exist_ok=True)
    return slug


def resolve(filename: str, override_env: str | None = None,
            pointer_path: str | None = None,
            engagements_root: str | None = None,
            legacy_default: str | None = None) -> str:
    """Resolve filename to its actual on-disk path for the active target.

    Priority: an explicit HUNTMCP_*_PATH env var (override_env) always wins
    -- this is what tests and advanced manual use rely on. Otherwise, if a
    target is currently active, resolve inside its per-target directory.
    Otherwise fall back to legacy_default (or, if not given, the bare
    filename) -- so a single-target workflow that never calls `set` behaves
    exactly as it did before this module existed.

    pointer_path/engagements_root default to None (not ACTIVE_POINTER/
    ENGAGEMENTS_ROOT bound as literal parameter defaults) specifically so a
    test can `monkeypatch.setattr(engagement_paths, "ACTIVE_POINTER", ...)`
    and have every caller actually pick it up -- a bound-at-definition-time
    default would freeze in whatever ACTIVE_POINTER was at import time,
    silently ignoring a later monkeypatch of the module attribute."""
    pointer_path = ACTIVE_POINTER if pointer_path is None else pointer_path
    engagements_root = ENGAGEMENTS_ROOT if engagements_root is None else engagements_root
    if override_env:
        override = os.getenv(override_env)
        if override:
            return override
    slug = get_active_target(pointer_path)
    if slug:
        return os.path.join(engagements_root, slug, filename)
    return legacy_default if legacy_default is not None else filename


def resolve_dir(dirname: str, override_env: str | None = None,
                 pointer_path: str | None = None,
                 engagements_root: str | None = None,
                 legacy_default: str | None = None) -> str:
    """Like resolve(), but for a subdirectory rather than a single file --
    e.g. sqlmap-mcp's scratch dir, or recon-agent's JS-download directory.
    Creates the directory (and any missing parents) if it doesn't exist yet
    -- resolve() only returns a path string, which is fine for a file a
    caller is about to open() itself, but a directory needs to actually
    exist before curl/sqlmap/etc. can write into it."""
    path = resolve(dirname, override_env=override_env, pointer_path=pointer_path,
                    engagements_root=engagements_root, legacy_default=legacy_default)
    os.makedirs(path, exist_ok=True)
    return path


def _complete_marker(slug: str, engagements_root: str | None = None) -> str:
    engagements_root = ENGAGEMENTS_ROOT if engagements_root is None else engagements_root
    return os.path.join(engagements_root, slug, ".complete")


def is_complete(slug: str, engagements_root: str | None = None) -> bool:
    return os.path.isfile(_complete_marker(slug, engagements_root))


def mark_complete(pointer_path: str | None = None, engagements_root: str | None = None,
                   *, expected_target: str | None = None) -> str | None:
    """Mark the currently active target's directory complete. Returns the
    slug marked, or None if no target is active.

    This is a target-LESS terminal action by default -- it acts on
    whatever the global pointer currently says, which is exactly the bug
    reported live (twice, independently) in real engagements: a concurrent
    session changed the pointer mid-hunt, and a `complete` call intended
    for one engagement silently marked a DIFFERENT one complete instead.

    Pass expected_target (the target the CALLER believes is active) to
    close that gap -- if the pointer doesn't match, this raises
    ActiveEngagementMismatch instead of silently acting on the wrong
    engagement. The check-then-write happens under the same pointer-path
    lock set_active_target() uses, so a concurrent switch can't land
    between the check and the write either.

    expected_target defaults to None (old, unguarded behavior) only for
    backward compatibility with any caller that hasn't been updated yet --
    every caller should pass it."""
    with file_lock.locked(ACTIVE_POINTER if pointer_path is None else pointer_path):
        slug = get_active_target(pointer_path)
        if not slug:
            return None
        if expected_target is not None:
            expected_slug = slugify(expected_target)
            if expected_slug != slug:
                raise ActiveEngagementMismatch(
                    f"Refusing to mark {expected_slug!r} complete: the active pointer currently "
                    f"points at {slug!r} instead (a concurrent session likely switched it since "
                    "you last checked). No action taken -- re-run "
                    f"`scripts/switch-engagement.sh set {expected_target!r}` first if you still "
                    "want to complete your own engagement, or investigate the concurrent session."
                )
        with open(_complete_marker(slug, engagements_root), "w") as f:
            f.write("")
        return slug


def check_conflict(target: str, pointer_path: str | None = None,
                    engagements_root: str | None = None) -> str | None:
    """Returns a warning message if starting `target` would conflict with
    an already-active, not-yet-complete DIFFERENT target in this same chat
    session -- None if there's no conflict (nothing active, this target IS
    the active one, or the active one is already marked complete)."""
    new_slug = slugify(target)
    active_slug = get_active_target(pointer_path)
    if not active_slug or active_slug == new_slug:
        return None
    if is_complete(active_slug, engagements_root):
        return None
    return (
        f"This chat is already mid-hunt on {active_slug!r} (not yet marked "
        f"complete). Starting {new_slug!r} here would narrate two targets "
        "in one conversation -- recommend continuing this chat with the "
        f"existing target, or opening a NEW chat session for {new_slug!r} "
        "instead. Their on-disk state is already isolated either way; this "
        "is about keeping the conversation itself to one target per chat."
    )


def active_config_target(pointer_path: str | None = None,
                          engagements_root: str | None = None,
                          legacy_config: str | None = None) -> str | None:
    """Return the `target:` field of the engagement.yaml that
    scope_guard.load_engagement() would CURRENTLY load -- i.e. the config
    actually in force for scope checks and audit right now -- or None if no
    such file exists, it can't be parsed, or it has no target.

    Resolution mirrors scope_guard exactly (same resolve() call, same
    HUNTMCP_ENGAGEMENT_PATH override, same pointer->per-target-dir mapping)
    so this reflects the real enforced file, not a guess. The one addition:
    when nothing else resolves (no override, no active pointer), it falls
    back to `legacy_config` -- the repo-root engagement.yaml -- rather than
    resolve()'s bare cwd-relative filename, so a caller (the `check` CLI)
    can point it at the real left-over file deterministically while tests
    isolate it. legacy_config=None means "don't consult any legacy fallback"
    (returns None when nothing is actively pointed), which keeps in-process
    callers from accidentally reading the real repo-root file.

    Never raises -- this is a diagnostic for the engagement-start staleness
    warning, not an enforcement path; load_engagement() remains the thing
    that actually parses and enforces the file."""
    legacy_default = legacy_config if legacy_config is not None else os.devnull
    path = resolve("engagement.yaml", override_env="HUNTMCP_ENGAGEMENT_PATH",
                   pointer_path=pointer_path, engagements_root=engagements_root,
                   legacy_default=legacy_default)
    if not os.path.isfile(path):
        return None
    try:
        import yaml
        with open(path) as f:
            data = yaml.safe_load(f) or {}
    except Exception:
        return None
    target = data.get("target") if isinstance(data, dict) else None
    return target or None


def check_stale_config(target: str, pointer_path: str | None = None,
                       engagements_root: str | None = None,
                       legacy_config: str | None = None) -> str | None:
    """Returns a warning if the engagement config CURRENTLY IN FORCE belongs
    to a DIFFERENT target than `target` -- None when there's no in-force
    config (a genuinely fresh start) or it already matches `target`.

    This closes the gap behind issue #145: check_conflict() above only
    compares the active POINTER slug, so an engagement could start while the
    file scope_guard would actually load still belonged to a previous target
    (a left-over root engagement.yaml, or a completed-but-still-pointed
    engagement) with no warning at all -- scope checks and audit silently
    referencing the wrong engagement. Comparing against the in-force config's
    own `target` field catches exactly that, by slug so URL/scheme/www
    variants of the same target don't false-positive."""
    cfg_target = active_config_target(pointer_path, engagements_root, legacy_config)
    if cfg_target is None:
        return None
    if slugify(cfg_target) == slugify(target):
        return None
    return (
        f"The engagement config currently in force is for {cfg_target!r} "
        f"(slug {slugify(cfg_target)!r}), NOT {target!r} -- scope checks and "
        "audit would reference the WRONG engagement until it is replaced. "
        "This looks like a stale/left-over config from a different target. "
        f"Before testing {target!r}, write {target!r}'s own engagement.yaml "
        "and `set` it (switch-engagement.sh set), so the in-force config "
        "matches the target you intend to hunt."
    )


def list_engagements(engagements_root: str | None = None) -> list[dict]:
    engagements_root = ENGAGEMENTS_ROOT if engagements_root is None else engagements_root
    if not os.path.isdir(engagements_root):
        return []
    out = []
    for slug in sorted(os.listdir(engagements_root)):
        d = os.path.join(engagements_root, slug)
        if not os.path.isdir(d):
            continue
        entry = {"slug": slug, "target": None, "tier2_calls": None,
                  "complete": is_complete(slug, engagements_root)}
        eng_path = os.path.join(d, "engagement.yaml")
        if os.path.isfile(eng_path):
            try:
                import yaml
                with open(eng_path) as f:
                    data = yaml.safe_load(f) or {}
                entry["target"] = data.get("target")
            except Exception:
                pass
        budget_path = os.path.join(d, "budget.json")
        if os.path.isfile(budget_path):
            try:
                with open(budget_path) as f:
                    entry["tier2_calls"] = json.load(f).get("calls")
            except Exception:
                pass
        out.append(entry)
    return out


def format_session_commands(engagements_root: str | None = None,
                             active_slug: str | None = None) -> str:
    """Human-facing, copy-paste-ready companion to list_engagements() --
    for every known engagement (active or paused), print the exact
    `source scripts/new-target-session.sh <target>` line that opens it in
    its own isolated parallel session, so the user never has to type or
    remember a target name/slug by hand to resume or parallelize a hunt.
    Passing the ORIGINAL target string (not the slug) here still resolves
    to the same existing directory -- set_active_target()/slugify() are
    idempotent for an already-slug-shaped input, and new-target-session.sh
    itself calls `engagement_paths.py set <target>`, which only points the
    pointer at an existing directory rather than recreating it."""
    engagements = list_engagements(engagements_root)
    if not engagements:
        return "No engagements yet -- nothing to copy."
    lines = []
    for e in engagements:
        target = e["target"] or e["slug"]
        status = "COMPLETE" if e["complete"] else "open"
        calls = e["tier2_calls"] if e["tier2_calls"] is not None else "?"
        marker = " (this terminal's active target)" if e["slug"] == active_slug else ""
        lines.append(
            f'source scripts/new-target-session.sh "{target}"'
            f"   # {e['slug']}, {calls} Tier-2 calls, {status}{marker}"
        )
    return "\n".join(lines)


def _cli() -> None:
    if len(sys.argv) < 2:
        print(
            "usage: engagement_paths.py <check|set|complete|current|list|sessions|downloads-dir> ...",
            file=sys.stderr,
        )
        sys.exit(2)

    cmd = sys.argv[1]
    if cmd == "check":
        if len(sys.argv) < 3:
            print("usage: engagement_paths.py check <target>", file=sys.stderr)
            sys.exit(2)
        warnings = []
        conflict = check_conflict(sys.argv[2])
        if conflict:
            warnings.append(conflict)
        stale = check_stale_config(sys.argv[2], legacy_config=LEGACY_ENGAGEMENT_CONFIG)
        if stale:
            warnings.append(stale)
        if warnings:
            for w in warnings:
                print(w, file=sys.stderr)
            sys.exit(3)
        print("ok")
    elif cmd == "set":
        if len(sys.argv) < 3:
            print("usage: engagement_paths.py set <target> [--force]", file=sys.stderr)
            sys.exit(2)
        force = "--force" in sys.argv[3:]
        try:
            slug = set_active_target(sys.argv[2], force=force)
        except ActiveEngagementConflict as e:
            print(e.args[0], file=sys.stderr)
            print(f"\nRun with --force if you're sure: engagement_paths.py set {sys.argv[2]!r} --force",
                  file=sys.stderr)
            sys.exit(3)
        print(slug)
    elif cmd == "complete":
        expected_target = sys.argv[2] if len(sys.argv) > 2 else None
        try:
            slug = mark_complete(expected_target=expected_target)
        except ActiveEngagementMismatch as e:
            print(e.args[0], file=sys.stderr)
            sys.exit(3)
        if slug:
            print(f"marked {slug} complete")
        else:
            print("no active target to mark complete", file=sys.stderr)
            sys.exit(1)
    elif cmd == "current":
        slug = get_active_target()
        if slug:
            print(f"{slug} ({os.path.join(ENGAGEMENTS_ROOT, slug)})")
        else:
            print("none")
    elif cmd == "list":
        print(json.dumps(list_engagements(), indent=2))
    elif cmd == "sessions":
        print(format_session_commands(active_slug=get_active_target()))
    elif cmd == "downloads-dir":
        print(resolve_dir("downloads", override_env="HUNTMCP_DOWNLOADS_DIR",
                           legacy_default="data/downloads"))
    else:
        print(f"unknown command {cmd!r}", file=sys.stderr)
        sys.exit(2)


if __name__ == "__main__":
    _cli()
