import json
import os
import subprocess
import sys
import threading
import time

import pytest

import engagement_paths

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_ENGAGEMENT_PATHS_CLI = os.path.join(_REPO_ROOT, "mcp-servers", "engagement_paths.py")


def test_slugify_normalizes_target():
    assert engagement_paths.slugify("Example.com") == "example-com"
    assert engagement_paths.slugify("  api.Target.io  ") == "api-target-io"
    assert engagement_paths.slugify("***") == "unnamed-target"


def test_get_active_target_none_when_no_pointer(tmp_path):
    pointer = str(tmp_path / ".active-engagement")
    assert engagement_paths.get_active_target(pointer) is None


def test_set_active_target_creates_dir_and_pointer(tmp_path):
    pointer = str(tmp_path / ".active-engagement")
    root = str(tmp_path / "engagements")
    slug = engagement_paths.set_active_target("example.com", pointer, root)
    assert slug == "example-com"
    assert os.path.isfile(pointer)
    assert os.path.isdir(os.path.join(root, "example-com"))
    assert engagement_paths.get_active_target(pointer) == "example-com"


def test_switching_target_does_not_touch_other_targets_files(tmp_path):
    pointer = str(tmp_path / ".active-engagement")
    root = str(tmp_path / "engagements")

    engagement_paths.set_active_target("target-a.com", pointer, root)
    a_budget = engagement_paths.resolve("budget.json", pointer_path=pointer, engagements_root=root)
    os.makedirs(os.path.dirname(a_budget), exist_ok=True)
    with open(a_budget, "w") as f:
        json.dump({"calls": 42}, f)

    # force=True: these are deliberate switches this test is exercising --
    # target-a is never marked complete, so without force the conflict
    # guard below would (correctly) refuse both of these.
    engagement_paths.set_active_target("target-b.com", pointer, root, force=True)
    b_budget = engagement_paths.resolve("budget.json", pointer_path=pointer, engagements_root=root)
    assert b_budget != a_budget
    assert not os.path.isfile(b_budget)

    # resuming target-a later is just switching the pointer back --
    # its budget.json is untouched by anything that happened on target-b
    engagement_paths.set_active_target("target-a.com", pointer, root, force=True)
    resumed_budget = engagement_paths.resolve("budget.json", pointer_path=pointer, engagements_root=root)
    assert resumed_budget == a_budget
    with open(resumed_budget) as f:
        assert json.load(f)["calls"] == 42


# ---- URL/target-string normalization -----------------------------------------
# Regression: "iisc.ac.in", "https://iisc.ac.in", "www.iisc.ac.in", and
# "http://iisc.ac.in/" each used to produce a DIFFERENT slug, silently
# fragmenting one real target's case.db/budget/scope state across multiple
# engagement folders depending on exactly how it was typed.

def test_slugify_collapses_url_variants_to_the_same_slug():
    variants = [
        "iisc.ac.in",
        "https://iisc.ac.in",
        "http://iisc.ac.in/",
        "www.iisc.ac.in",
        "IISC.AC.IN",
        "https://iisc.ac.in:443/some/path?x=1",
    ]
    slugs = {engagement_paths.slugify(v) for v in variants}
    assert slugs == {"iisc-ac-in"}


def test_slugify_keeps_a_genuinely_different_subdomain_distinct():
    # A subdomain may deliberately be a separate scope -- normalization
    # only collapses scheme/www/path/port noise, never a different host.
    assert engagement_paths.slugify("ee.iisc.ac.in") != engagement_paths.slugify("iisc.ac.in")


# ---- set_active_target() conflict guard ---------------------------------------
# Regression: `set` used to switch the pointer unconditionally, with no
# warning, even when a different not-yet-complete engagement was active --
# check_conflict() existed but only ran if a caller remembered to invoke
# `check` separately first, which was easy to skip (confirmed live).

def test_set_active_target_refuses_when_different_target_active(tmp_path):
    pointer = str(tmp_path / ".active-engagement")
    root = str(tmp_path / "engagements")
    engagement_paths.set_active_target("target-a.com", pointer, root)
    try:
        engagement_paths.set_active_target("target-b.com", pointer, root)
        assert False, "expected ActiveEngagementConflict"
    except engagement_paths.ActiveEngagementConflict as e:
        assert "target-a-com" in str(e)
    # The pointer must be untouched -- the refused switch never happened.
    assert engagement_paths.get_active_target(pointer) == "target-a-com"


def test_set_active_target_force_switches_despite_conflict(tmp_path):
    pointer = str(tmp_path / ".active-engagement")
    root = str(tmp_path / "engagements")
    engagement_paths.set_active_target("target-a.com", pointer, root)
    engagement_paths.set_active_target("target-b.com", pointer, root, force=True)
    assert engagement_paths.get_active_target(pointer) == "target-b-com"


def test_set_active_target_allows_resuming_the_same_target_without_force(tmp_path):
    pointer = str(tmp_path / ".active-engagement")
    root = str(tmp_path / "engagements")
    engagement_paths.set_active_target("target-a.com", pointer, root)
    # Same target again -- not a real conflict, must not raise.
    engagement_paths.set_active_target("target-a.com", pointer, root)
    assert engagement_paths.get_active_target(pointer) == "target-a-com"


def test_set_active_target_allows_switching_after_previous_marked_complete(tmp_path):
    pointer = str(tmp_path / ".active-engagement")
    root = str(tmp_path / "engagements")
    engagement_paths.set_active_target("target-a.com", pointer, root)
    engagement_paths.mark_complete(pointer, root)
    # target-a is done -- switching away without force must be allowed.
    engagement_paths.set_active_target("target-b.com", pointer, root)
    assert engagement_paths.get_active_target(pointer) == "target-b-com"


def test_set_active_target_is_safe_under_concurrent_calls(monkeypatch, tmp_path):
    """Regression for the check-then-write race: without file_lock around
    the whole check_conflict()+write critical section, two threads calling
    set_active_target() for two DIFFERENT targets at nearly the same
    instant could both pass the "nothing active yet" check before either
    writes -- both would believe they succeeded cleanly with no conflict,
    even though only one target can really be active. Widen the race
    window artificially (like test_work_registry.py's own concurrency
    test) so this fails reliably without file_lock: sleep inside
    check_conflict, after it has read state but before set_active_target
    writes anything.
    """
    pointer = str(tmp_path / ".active-engagement")
    root = str(tmp_path / "engagements")
    orig_check_conflict = engagement_paths.check_conflict

    def slow_check_conflict(*args, **kwargs):
        result = orig_check_conflict(*args, **kwargs)
        time.sleep(0.02)
        return result

    monkeypatch.setattr(engagement_paths, "check_conflict", slow_check_conflict)

    n = 20
    successes: list[str] = []
    conflicts: list[str] = []
    lock = threading.Lock()

    def _try_set(i):
        try:
            slug = engagement_paths.set_active_target(f"target-{i}.com", pointer, root)
            with lock:
                successes.append(slug)
        except engagement_paths.ActiveEngagementConflict:
            with lock:
                conflicts.append(f"target-{i}-com")

    threads = [threading.Thread(target=_try_set, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    # Exactly one thread should win the race and set the pointer (nothing
    # was active before any of them ran) -- every other thread must
    # correctly see that winner as already-active and refuse, never both
    # silently "succeeding" for two different targets at once.
    assert len(successes) == 1, f"expected exactly 1 success, got {successes}"
    assert len(conflicts) == n - 1
    assert engagement_paths.get_active_target(pointer) == successes[0]


def test_cli_set_refuses_without_force_and_exits_3(tmp_path):
    pointer = "data/.active-engagement"
    root = str(tmp_path / "engagements")
    env = {"HUNTMCP_ACTIVE_POINTER": pointer, "HUNTMCP_ENGAGEMENTS_ROOT": root}
    _run_cli(["set", "target-a.com"], env, cwd=tmp_path)
    result = subprocess.run(
        [sys.executable, _ENGAGEMENT_PATHS_CLI, "set", "target-b.com"],
        cwd=tmp_path, env={**os.environ, **env}, capture_output=True, text=True,
    )
    assert result.returncode == 3
    assert "target-a-com" in result.stderr
    assert "--force" in result.stderr


def test_cli_set_force_flag_switches_despite_conflict(tmp_path):
    pointer = "data/.active-engagement"
    root = str(tmp_path / "engagements")
    env = {"HUNTMCP_ACTIVE_POINTER": pointer, "HUNTMCP_ENGAGEMENTS_ROOT": root}
    _run_cli(["set", "target-a.com"], env, cwd=tmp_path)
    result = _run_cli(["set", "target-b.com", "--force"], env, cwd=tmp_path)
    assert "target-b-com" in result.stdout


def test_resolve_falls_back_to_legacy_when_no_active_target(tmp_path):
    pointer = str(tmp_path / ".active-engagement")
    assert engagement_paths.resolve("budget.json", pointer_path=pointer) == "budget.json"
    assert engagement_paths.resolve(
        "budget.json", pointer_path=pointer, legacy_default="/some/legacy/path.json"
    ) == "/some/legacy/path.json"


def test_resolve_env_override_wins_over_active_target(tmp_path, monkeypatch):
    pointer = str(tmp_path / ".active-engagement")
    root = str(tmp_path / "engagements")
    engagement_paths.set_active_target("example.com", pointer, root)
    monkeypatch.setenv("HUNTMCP_TEST_OVERRIDE", "/explicit/override.json")
    resolved = engagement_paths.resolve(
        "budget.json", override_env="HUNTMCP_TEST_OVERRIDE",
        pointer_path=pointer, engagements_root=root,
    )
    assert resolved == "/explicit/override.json"


def test_list_engagements_empty_when_no_root(tmp_path):
    root = str(tmp_path / "nope")
    assert engagement_paths.list_engagements(root) == []


def test_check_conflict_none_when_nothing_active(tmp_path):
    pointer = str(tmp_path / ".active-engagement")
    assert engagement_paths.check_conflict("example.com", pointer_path=pointer) is None


def test_check_conflict_none_when_same_target(tmp_path):
    pointer = str(tmp_path / ".active-engagement")
    root = str(tmp_path / "engagements")
    engagement_paths.set_active_target("example.com", pointer, root)
    assert engagement_paths.check_conflict(
        "example.com", pointer_path=pointer, engagements_root=root
    ) is None


def test_check_conflict_warns_on_different_incomplete_target(tmp_path):
    pointer = str(tmp_path / ".active-engagement")
    root = str(tmp_path / "engagements")
    engagement_paths.set_active_target("target-a.com", pointer, root)
    warning = engagement_paths.check_conflict(
        "target-b.com", pointer_path=pointer, engagements_root=root
    )
    assert warning is not None
    assert "target-a-com" in warning
    assert "target-b-com" in warning


def test_check_conflict_none_when_active_target_marked_complete(tmp_path):
    pointer = str(tmp_path / ".active-engagement")
    root = str(tmp_path / "engagements")
    engagement_paths.set_active_target("target-a.com", pointer, root)
    engagement_paths.mark_complete(pointer, root)
    warning = engagement_paths.check_conflict(
        "target-b.com", pointer_path=pointer, engagements_root=root
    )
    assert warning is None


# ---- stale in-force engagement.yaml detection (issue #145) --------------------
# Regression: the pointer-level check_conflict() only compares the active
# POINTER slug; it never reads the engagement.yaml that scope_guard would
# actually LOAD. So an engagement could start while the in-force config still
# belonged to a PREVIOUS target (a left-over root engagement.yaml, or a
# completed-but-still-pointed engagement) with no warning -- scope checks and
# audit silently referencing the wrong engagement. check_stale_config()
# compares the requested target against the in-force config's own `target`.

def _write_config(root, slug, target):
    d = os.path.join(root, slug)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "engagement.yaml"), "w") as f:
        f.write(f"target: {target}\nin_scope:\n  - {target}\n")


def test_active_config_target_none_when_no_config(tmp_path, monkeypatch):
    monkeypatch.delenv("HUNTMCP_ENGAGEMENT_PATH", raising=False)
    pointer = str(tmp_path / ".active-engagement")
    root = str(tmp_path / "engagements")
    # No pointer, no legacy config supplied -> nothing in force.
    assert engagement_paths.active_config_target(
        pointer_path=pointer, engagements_root=root
    ) is None


def test_active_config_target_reads_pointed_dir_config(tmp_path):
    pointer = str(tmp_path / ".active-engagement")
    root = str(tmp_path / "engagements")
    engagement_paths.set_active_target("target-a.com", pointer, root)
    _write_config(root, "target-a-com", "target-a.com")
    assert engagement_paths.active_config_target(
        pointer_path=pointer, engagements_root=root
    ) == "target-a.com"


def test_active_config_target_reads_legacy_config_when_no_pointer(tmp_path):
    pointer = str(tmp_path / ".active-engagement")
    root = str(tmp_path / "engagements")
    legacy = tmp_path / "root-engagement.yaml"
    legacy.write_text("target: old-target.com\nin_scope:\n  - old-target.com\n")
    assert engagement_paths.active_config_target(
        pointer_path=pointer, engagements_root=root, legacy_config=str(legacy)
    ) == "old-target.com"


def test_active_config_target_none_on_unparseable_or_targetless_config(tmp_path):
    pointer = str(tmp_path / ".active-engagement")
    root = str(tmp_path / "engagements")
    legacy = tmp_path / "root-engagement.yaml"
    legacy.write_text("in_scope:\n  - x.com\n")  # no target field
    assert engagement_paths.active_config_target(
        pointer_path=pointer, engagements_root=root, legacy_config=str(legacy)
    ) is None


def test_check_stale_config_none_on_fresh_start(tmp_path, monkeypatch):
    monkeypatch.delenv("HUNTMCP_ENGAGEMENT_PATH", raising=False)
    pointer = str(tmp_path / ".active-engagement")
    root = str(tmp_path / "engagements")
    # Nothing in force -> starting any target is a clean start, no warning.
    assert engagement_paths.check_stale_config(
        "new-target.com", pointer_path=pointer, engagements_root=root
    ) is None


def test_check_stale_config_none_when_config_matches_requested(tmp_path):
    pointer = str(tmp_path / ".active-engagement")
    root = str(tmp_path / "engagements")
    engagement_paths.set_active_target("target-a.com", pointer, root)
    _write_config(root, "target-a-com", "https://target-a.com/")  # URL variant
    assert engagement_paths.check_stale_config(
        "target-a.com", pointer_path=pointer, engagements_root=root
    ) is None


def test_check_stale_config_warns_when_in_force_config_is_a_different_target(tmp_path):
    # The #145 incident: a prior engagement's config is still what would be
    # loaded, but the operator is now starting a different target.
    pointer = str(tmp_path / ".active-engagement")
    root = str(tmp_path / "engagements")
    engagement_paths.set_active_target("target-a.com", pointer, root)
    engagement_paths.mark_complete(pointer, root)  # a is done but still pointed
    _write_config(root, "target-a-com", "target-a.com")
    warning = engagement_paths.check_stale_config(
        "target-b.com", pointer_path=pointer, engagements_root=root
    )
    assert warning is not None
    assert "target-a.com" in warning
    assert "target-b.com" in warning


def test_check_stale_config_warns_on_stale_legacy_root_config(tmp_path):
    # No active pointer at all, but a left-over root engagement.yaml for a
    # previous target would silently be the in-force config.
    pointer = str(tmp_path / ".active-engagement")
    root = str(tmp_path / "engagements")
    legacy = tmp_path / "root-engagement.yaml"
    legacy.write_text("target: old-target.com\nin_scope:\n  - old-target.com\n")
    warning = engagement_paths.check_stale_config(
        "new-target.com", pointer_path=pointer, engagements_root=root,
        legacy_config=str(legacy),
    )
    assert warning is not None
    assert "old-target.com" in warning
    assert "new-target.com" in warning


def test_cli_check_exits_3_on_stale_in_force_config(tmp_path):
    pointer = "data/.active-engagement"
    root = str(tmp_path / "engagements")
    legacy = tmp_path / "root-engagement.yaml"
    legacy.write_text("target: old-target.com\nin_scope:\n  - old-target.com\n")
    env = {
        "HUNTMCP_ACTIVE_POINTER": pointer,
        "HUNTMCP_ENGAGEMENTS_ROOT": root,
        "HUNTMCP_LEGACY_ENGAGEMENT_CONFIG": str(legacy),
    }
    result = subprocess.run(
        [sys.executable, _ENGAGEMENT_PATHS_CLI, "check", "new-target.com"],
        cwd=tmp_path, env={**os.environ, **env}, capture_output=True, text=True,
    )
    assert result.returncode == 3
    assert "old-target.com" in result.stderr
    assert "new-target.com" in result.stderr


def test_cli_check_ok_when_in_force_config_matches_requested(tmp_path):
    pointer = "data/.active-engagement"
    root = str(tmp_path / "engagements")
    env = {"HUNTMCP_ACTIVE_POINTER": pointer, "HUNTMCP_ENGAGEMENTS_ROOT": root,
           "HUNTMCP_LEGACY_ENGAGEMENT_CONFIG": str(tmp_path / "nonexistent.yaml")}
    _run_cli(["set", "target-a.com"], env, cwd=tmp_path)
    _write_config(root, "target-a-com", "target-a.com")
    result = _run_cli(["check", "target-a.com"], env, cwd=tmp_path)
    assert "ok" in result.stdout


def test_cli_check_still_exits_3_on_pointer_conflict(tmp_path):
    # The existing pointer-level conflict must still be reported.
    pointer = "data/.active-engagement"
    root = str(tmp_path / "engagements")
    env = {"HUNTMCP_ACTIVE_POINTER": pointer, "HUNTMCP_ENGAGEMENTS_ROOT": root,
           "HUNTMCP_LEGACY_ENGAGEMENT_CONFIG": str(tmp_path / "nonexistent.yaml")}
    _run_cli(["set", "target-a.com"], env, cwd=tmp_path)
    result = subprocess.run(
        [sys.executable, _ENGAGEMENT_PATHS_CLI, "check", "target-b.com"],
        cwd=tmp_path, env={**os.environ, **env}, capture_output=True, text=True,
    )
    assert result.returncode == 3
    assert "target-a-com" in result.stderr


def test_mark_complete_returns_none_when_nothing_active(tmp_path):
    pointer = str(tmp_path / ".active-engagement")
    root = str(tmp_path / "engagements")
    assert engagement_paths.mark_complete(pointer, root) is None


def test_mark_complete_refuses_when_expected_target_does_not_match_pointer(tmp_path):
    """Regression test for the concurrent-session pointer race reported
    live (independently, twice) in real engagements: session A sets the
    pointer to target-a, a concurrent session B switches it to target-b,
    and session A's `complete` call -- believing it's still completing
    target-a -- must refuse rather than silently marking target-b
    complete."""
    pointer = str(tmp_path / ".active-engagement")
    root = str(tmp_path / "engagements")
    engagement_paths.set_active_target("target-a.com", pointer, root)
    # A concurrent session switches the shared pointer to a different target.
    engagement_paths.set_active_target("target-b.com", pointer, root, force=True)

    with pytest.raises(engagement_paths.ActiveEngagementMismatch) as exc_info:
        engagement_paths.mark_complete(pointer, root, expected_target="target-a.com")
    assert "target-a-com" in str(exc_info.value)
    assert "target-b-com" in str(exc_info.value)
    # And target-b must NOT have been silently marked complete.
    assert engagement_paths.is_complete("target-b-com", root) is False


def test_mark_complete_succeeds_when_expected_target_matches_pointer(tmp_path):
    pointer = str(tmp_path / ".active-engagement")
    root = str(tmp_path / "engagements")
    engagement_paths.set_active_target("target-a.com", pointer, root)
    slug = engagement_paths.mark_complete(pointer, root, expected_target="target-a.com")
    assert slug == "target-a-com"
    assert engagement_paths.is_complete("target-a-com", root) is True


def test_mark_complete_without_expected_target_keeps_old_unguarded_behavior(tmp_path):
    """Backward compatibility: omitting expected_target preserves the old
    behavior (act on whatever the pointer says) for any caller not yet
    updated to pass it."""
    pointer = str(tmp_path / ".active-engagement")
    root = str(tmp_path / "engagements")
    engagement_paths.set_active_target("target-a.com", pointer, root)
    slug = engagement_paths.mark_complete(pointer, root)
    assert slug == "target-a-com"


def test_cli_complete_refuses_on_pointer_mismatch_and_exits_3(tmp_path):
    pointer = "data/.active-engagement"
    root = str(tmp_path / "engagements")
    env = {"HUNTMCP_ACTIVE_POINTER": pointer, "HUNTMCP_ENGAGEMENTS_ROOT": root}
    _run_cli(["set", "target-a.com"], env, cwd=tmp_path)
    _run_cli(["set", "target-b.com", "--force"], env, cwd=tmp_path)
    result = subprocess.run(
        [sys.executable, _ENGAGEMENT_PATHS_CLI, "complete", "target-a.com"],
        cwd=tmp_path, env={**os.environ, **env}, capture_output=True, text=True,
    )
    assert result.returncode == 3
    assert "target-a-com" in result.stderr
    assert "target-b-com" in result.stderr


def test_cli_complete_with_matching_target_succeeds(tmp_path):
    pointer = "data/.active-engagement"
    root = str(tmp_path / "engagements")
    env = {"HUNTMCP_ACTIVE_POINTER": pointer, "HUNTMCP_ENGAGEMENTS_ROOT": root}
    _run_cli(["set", "target-a.com"], env, cwd=tmp_path)
    result = _run_cli(["complete", "target-a.com"], env, cwd=tmp_path)
    assert "target-a-com" in result.stdout


def test_is_complete_false_until_marked(tmp_path):
    pointer = str(tmp_path / ".active-engagement")
    root = str(tmp_path / "engagements")
    engagement_paths.set_active_target("example.com", pointer, root)
    assert engagement_paths.is_complete("example-com", root) is False
    engagement_paths.mark_complete(pointer, root)
    assert engagement_paths.is_complete("example-com", root) is True


def test_list_engagements_includes_complete_flag(tmp_path):
    root = str(tmp_path / "engagements")
    pointer = str(tmp_path / ".active-engagement")
    engagement_paths.set_active_target("example.com", pointer, root)
    result = engagement_paths.list_engagements(root)
    assert result[0]["complete"] is False
    engagement_paths.mark_complete(pointer, root)
    result = engagement_paths.list_engagements(root)
    assert result[0]["complete"] is True


def test_list_engagements_reports_target_and_calls(tmp_path):
    root = str(tmp_path / "engagements")
    slug_dir = os.path.join(root, "example-com")
    os.makedirs(slug_dir)
    with open(os.path.join(slug_dir, "engagement.yaml"), "w") as f:
        f.write("target: example.com\nin_scope:\n  - example.com\n")
    with open(os.path.join(slug_dir, "budget.json"), "w") as f:
        json.dump({"calls": 7}, f)

    result = engagement_paths.list_engagements(root)
    assert len(result) == 1
    assert result[0]["slug"] == "example-com"
    assert result[0]["target"] == "example.com"
    assert result[0]["tier2_calls"] == 7


def test_resolve_dir_creates_and_scopes_under_active_target(tmp_path):
    pointer = str(tmp_path / ".active-engagement")
    root = str(tmp_path / "engagements")
    engagement_paths.set_active_target("example.com", pointer, root)

    downloads = engagement_paths.resolve_dir(
        "downloads", pointer_path=pointer, engagements_root=root
    )
    assert downloads == os.path.join(root, "example-com", "downloads")
    assert os.path.isdir(downloads)


def test_resolve_dir_falls_back_to_legacy_when_no_active_target(tmp_path):
    pointer = str(tmp_path / ".active-engagement")
    legacy = str(tmp_path / "legacy-downloads")
    result = engagement_paths.resolve_dir(
        "downloads", pointer_path=pointer, legacy_default=legacy
    )
    assert result == legacy
    assert os.path.isdir(legacy)


def _run_cli(args, env_extra, cwd):
    env = {**os.environ, **env_extra}
    return subprocess.run(
        [sys.executable, _ENGAGEMENT_PATHS_CLI, *args],
        cwd=cwd, env=env, capture_output=True, text=True, check=True,
    )


def test_format_session_commands_empty_when_no_engagements(tmp_path):
    root = str(tmp_path / "engagements")
    assert engagement_paths.format_session_commands(root) == "No engagements yet -- nothing to copy."


def test_format_session_commands_prints_one_ready_line_per_engagement(tmp_path):
    root = str(tmp_path / "engagements")
    for slug, target, calls, complete in [
        ("target-a-com", "target-a.com", 12, False),
        ("target-b-com", "target-b.com", 54, True),
    ]:
        d = os.path.join(root, slug)
        os.makedirs(d)
        with open(os.path.join(d, "engagement.yaml"), "w") as f:
            f.write(f"target: {target}\nin_scope:\n  - {target}\n")
        with open(os.path.join(d, "budget.json"), "w") as f:
            json.dump({"calls": calls}, f)
        if complete:
            open(os.path.join(d, ".complete"), "w").close()

    output = engagement_paths.format_session_commands(root, active_slug="target-a-com")
    lines = output.splitlines()
    assert len(lines) == 2
    assert 'source scripts/new-target-session.sh "target-a.com"' in lines[0]
    assert "12 Tier-2 calls" in lines[0]
    assert "open" in lines[0]
    assert "(this terminal's active target)" in lines[0]
    assert 'source scripts/new-target-session.sh "target-b.com"' in lines[1]
    assert "54 Tier-2 calls" in lines[1]
    assert "COMPLETE" in lines[1]
    assert "(this terminal's active target)" not in lines[1]


def test_format_session_commands_falls_back_to_slug_when_no_engagement_yaml(tmp_path):
    root = str(tmp_path / "engagements")
    os.makedirs(os.path.join(root, "mystery-target"))
    output = engagement_paths.format_session_commands(root)
    assert 'source scripts/new-target-session.sh "mystery-target"' in output


def test_active_pointer_env_var_isolates_concurrent_sessions(tmp_path):
    """Regression for scripts/new-target-session.sh's whole premise: two
    real, separate processes (as two concurrent Claude Code sessions
    actually are) each pointed at their own HUNTMCP_ACTIVE_POINTER must
    never see or overwrite each other's active target, even though both
    share the exact same data/engagements/ root underneath. Runs the
    actual CLI as a subprocess (not just calling the Python function
    in-process) because ACTIVE_POINTER's env-var default is itself bound
    at import time -- the real guarantee only holds if each session is a
    genuinely separate process, which this test exercises for real."""
    # ENGAGEMENTS_ROOT is repo-root-anchored by default now (not resolved
    # against the process's cwd -- that used to silently break whenever a
    # caller's cwd wasn't the repo root, confirmed live on 2026-08-31), so
    # it must be pointed at tmp_path explicitly here too, same as
    # HUNTMCP_ACTIVE_POINTER, or both subprocesses would share the REAL
    # repo's data/engagements/ instead of an isolated one -- deliberately
    # THE SAME root for both, since the whole point of this test is that
    # two sessions sharing one engagements root stay isolated purely by
    # which pointer file each uses.
    pointer_a = "data/.active-engagement-a"
    pointer_b = "data/.active-engagement-b"
    shared_root = str(tmp_path / "engagements")
    env_a = {"HUNTMCP_ACTIVE_POINTER": pointer_a, "HUNTMCP_ENGAGEMENTS_ROOT": shared_root}
    env_b = {"HUNTMCP_ACTIVE_POINTER": pointer_b, "HUNTMCP_ENGAGEMENTS_ROOT": shared_root}

    _run_cli(["set", "company-a.com"], env_a, cwd=tmp_path)
    _run_cli(["set", "company-b.com"], env_b, cwd=tmp_path)

    current_a = _run_cli(["current"], env_a, cwd=tmp_path)
    current_b = _run_cli(["current"], env_b, cwd=tmp_path)

    assert "company-a-com" in current_a.stdout
    assert "company-b-com" in current_b.stdout
    assert "company-b-com" not in current_a.stdout
    assert "company-a-com" not in current_b.stdout


def test_resolve_dir_env_override_wins_over_active_target(tmp_path, monkeypatch):
    pointer = str(tmp_path / ".active-engagement")
    root = str(tmp_path / "engagements")
    engagement_paths.set_active_target("example.com", pointer, root)

    override_dir = str(tmp_path / "override-downloads")
    monkeypatch.setenv("HUNTMCP_TEST_DOWNLOADS_DIR", override_dir)
    result = engagement_paths.resolve_dir(
        "downloads", override_env="HUNTMCP_TEST_DOWNLOADS_DIR",
        pointer_path=pointer, engagements_root=root,
    )
    assert result == override_dir
    assert result != os.path.join(root, "example-com", "downloads")
    assert os.path.isdir(override_dir)


# #163 follow-up (Q5): the pointer file's content becomes a path component
# for audit.jsonl, flow_trace.jsonl, engagement.yaml, budget state, etc. A
# pointer that is not a slug set_active_target() could have written (e.g.
# "../../tmp/x" or "/etc") must never resolve outside the engagements root,
# must not fall back to the legacy repo-root engagement.yaml, and must not
# raise (modules resolve at import time inside the scope gate). It resolves
# to a quarantine slug that holds no engagement.yaml -> the gate fails closed.

_BAD_POINTERS = ["../../tmp/x", "..", "/etc", "a/b", "Bentley.com", "x y", "foo/../bar", "-lead", "a--b"]


@pytest.mark.parametrize("bad", _BAD_POINTERS)
def test_get_active_target_quarantines_a_non_slug_pointer(tmp_path, bad):
    pointer = tmp_path / ".active-engagement"
    pointer.write_text(bad)
    assert engagement_paths.get_active_target(str(pointer)) == engagement_paths.INVALID_POINTER_SLUG


@pytest.mark.parametrize("bad", _BAD_POINTERS)
def test_resolve_never_returns_a_path_outside_the_engagements_root(tmp_path, bad):
    pointer = tmp_path / ".active-engagement"
    pointer.write_text(bad)
    root = tmp_path / "engagements"
    path = engagement_paths.resolve("audit.jsonl", pointer_path=str(pointer), engagements_root=str(root),
                                    legacy_default=str(tmp_path / "legacy-audit.jsonl"))
    assert os.path.realpath(path).startswith(os.path.realpath(str(root)) + os.sep)
    assert engagement_paths.INVALID_POINTER_SLUG in path


def test_slugify_can_never_produce_the_quarantine_slug():
    for t in ("_invalid-active-pointer", "invalid active pointer", "_x_"):
        assert engagement_paths.slugify(t) != engagement_paths.INVALID_POINTER_SLUG


@pytest.mark.parametrize("good", ["bentley-com", "19pine-ai", "unnamed-target", "lab-local", "a"])
def test_get_active_target_accepts_every_slug_slugify_can_produce(tmp_path, good):
    pointer = tmp_path / ".active-engagement"
    pointer.write_text(good + "\n")
    assert engagement_paths.get_active_target(str(pointer)) == good
    assert engagement_paths.slugify(good) == good


def test_set_active_target_output_always_passes_validation(tmp_path):
    pointer = tmp_path / ".active-engagement"
    root = tmp_path / "engagements"
    for target in ("https://www.Bentley.com:443/x?y", "10.88.0.5", "api.example.org", "!!!"):
        slug = engagement_paths.set_active_target(target, str(pointer), str(root), force=True)
        assert engagement_paths.get_active_target(str(pointer)) == slug
