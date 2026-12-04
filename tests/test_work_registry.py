import threading
import time

import work_registry


def test_start_and_complete_work(tmp_path):
    p = str(tmp_path / "work-registry.json")
    work_id = work_registry.start_work("scan-agent", "example.com", "nuclei scan", path=p)
    active = work_registry.list_active_work(path=p)
    assert len(active) == 1
    assert active[0]["id"] == work_id
    assert active[0]["status"] == "in_progress"

    assert work_registry.complete_work(work_id, "3 findings", path=p) is True
    assert work_registry.list_active_work(path=p) == []

    all_work = work_registry.list_all_work(path=p)
    assert all_work[0]["status"] == "completed"
    assert all_work[0]["outcome"] == "3 findings"


def test_complete_unknown_work_id_returns_false(tmp_path):
    p = str(tmp_path / "work-registry.json")
    assert work_registry.complete_work("doesnotexist", path=p) is False


def test_active_work_filtered_by_host(tmp_path):
    p = str(tmp_path / "work-registry.json")
    id_a = work_registry.start_work("scan-agent", "a.example.com", path=p)
    work_registry.start_work("scan-agent", "b.example.com", path=p)

    only_a = work_registry.list_active_work(host="a.example.com", path=p)
    assert len(only_a) == 1
    assert only_a[0]["id"] == id_a


def test_two_specialists_same_host_both_tracked_independently(tmp_path):
    p = str(tmp_path / "work-registry.json")
    id1 = work_registry.start_work("scan-agent", "example.com", path=p)
    id2 = work_registry.start_work("exploit-agent", "example.com", path=p)
    assert len(work_registry.list_active_work(host="example.com", path=p)) == 2

    work_registry.complete_work(id1, path=p)
    remaining = work_registry.list_active_work(host="example.com", path=p)
    assert len(remaining) == 1
    assert remaining[0]["id"] == id2


def test_stale_in_progress_entry_excluded_from_active_work(monkeypatch, tmp_path):
    """Regression test for the permanent-lock bug: a process that dies
    mid-work (network hang, kill, crash) never calls complete_work(), so
    the entry stayed "in_progress" forever, and a resumed session (which
    deliberately does NOT reset this registry on resume) would see that
    host as permanently already-being-worked-on and never retry it."""
    p = str(tmp_path / "work-registry.json")
    monkeypatch.setattr(work_registry, "STALE_AFTER_SECONDS", 100)

    work_id = work_registry.start_work("scan-agent", "example.com", path=p)
    # Still fresh -- must show up as active.
    assert len(work_registry.list_active_work(path=p)) == 1

    # Simulate the starting process having died 2 hours ago (well past the
    # 100s threshold) without ever calling complete_work().
    state = work_registry._load(p)
    state[work_id]["started_at"] = time.time() - 7200
    work_registry._save(state, p)

    assert work_registry.list_active_work(path=p) == []
    assert work_registry.list_active_work(host="example.com", path=p) == []

    # The stale entry is still on disk (for audit/list_all_work), just no
    # longer treated as a live lock.
    all_work = work_registry.list_all_work(path=p)
    assert all_work[0]["id"] == work_id
    assert all_work[0]["status"] == "in_progress"


def test_start_work_is_safe_under_concurrent_calls(monkeypatch, tmp_path):
    """Regression test for the lost-update race: start_work() used to
    load-mutate-save with no locking, so concurrent spawns could clobber
    each other's registry entry. Widen the race window artificially so
    this fails reliably without file_lock."""
    p = str(tmp_path / "work-registry.json")
    orig_load = work_registry._load

    def slow_load(path):
        state = orig_load(path)
        time.sleep(0.01)
        return state

    monkeypatch.setattr(work_registry, "_load", slow_load)

    n = 20
    ids: list[str] = []
    lock = threading.Lock()

    def _spawn(i):
        work_id = work_registry.start_work("scan-agent", f"host{i}.example.com", path=p)
        with lock:
            ids.append(work_id)

    threads = [threading.Thread(target=_spawn, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(ids) == len(set(ids)) == n
    all_work = work_registry.list_all_work(path=p)
    assert len(all_work) == n


# --- #162: atomic claim keyed on (agent, host, task) -----------------------
# HuntBrain fans independent specialists out in ONE message, so it claims
# every spawn first. The dedup key is (agent, host, task): a second claim
# for the same triple is refused while the first is live, but a different
# host or a different task on the same host is NOT blocked.


def test_claim_refuses_duplicate_same_agent_host_task(tmp_path):
    p = str(tmp_path / "work-registry.json")
    first = work_registry.claim_work("recon-agent", "a.example.com", "recon", path=p)
    assert first["claimed"] is True
    dup = work_registry.claim_work("recon-agent", "a.example.com", "recon", path=p)
    assert dup["claimed"] is False
    assert dup["duplicate_of"] == first["work_id"]
    assert len(work_registry.list_active_work(path=p)) == 1


def test_claim_dedup_normalizes_host_and_task_text(tmp_path):
    p = str(tmp_path / "work-registry.json")
    first = work_registry.claim_work("scan-agent", "A.Example.com", "scan:Nuclei  scan", path=p)
    dup = work_registry.claim_work("scan-agent", " a.example.com ", "scan: nuclei scan", path=p)
    assert dup["claimed"] is False
    assert dup["duplicate_of"] == first["work_id"]


def test_claim_allows_independent_hosts_and_tasks_in_parallel(tmp_path):
    p = str(tmp_path / "work-registry.json")
    claims = [
        work_registry.claim_work("recon-agent", "a.example.com", "recon", path=p),
        work_registry.claim_work("recon-agent", "b.example.com", "recon", path=p),
        work_registry.claim_work("scan-agent", "a.example.com", "scan:nuclei", path=p),
    ]
    assert all(c["claimed"] for c in claims)
    assert len(work_registry.list_active_work(path=p)) == 3


def test_claim_allowed_again_after_complete_or_stale(monkeypatch, tmp_path):
    p = str(tmp_path / "work-registry.json")
    first = work_registry.claim_work("recon-agent", "a.example.com", "recon", path=p)
    work_registry.complete_work(first["work_id"], path=p)
    again = work_registry.claim_work("recon-agent", "a.example.com", "recon", path=p)
    assert again["claimed"] is True

    monkeypatch.setattr(work_registry, "STALE_AFTER_SECONDS", 100)
    state = work_registry._load(p)
    state[again["work_id"]]["started_at"] = time.time() - 7200
    work_registry._save(state, p)
    third = work_registry.claim_work("recon-agent", "a.example.com", "recon", path=p)
    assert third["claimed"] is True


def test_claim_is_atomic_under_concurrent_duplicate_claims(monkeypatch, tmp_path):
    """Parallel fan-out makes check-then-start racy: two claims for the same
    triple at once must yield exactly ONE winner."""
    p = str(tmp_path / "work-registry.json")
    orig_load = work_registry._load

    def slow_load(path):
        state = orig_load(path)
        time.sleep(0.01)
        return state

    monkeypatch.setattr(work_registry, "_load", slow_load)
    results: list[dict] = []
    lock = threading.Lock()

    def _claim():
        r = work_registry.claim_work("recon-agent", "a.example.com", "recon", path=p)
        with lock:
            results.append(r)

    threads = [threading.Thread(target=_claim) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sum(1 for r in results if r["claimed"]) == 1
    assert len(work_registry.list_active_work(path=p)) == 1


def test_cli_claim_exit_codes(tmp_path):
    import os
    import subprocess

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    script = os.path.join(root, "scripts", "check-work.sh")
    env = dict(os.environ, HUNTMCP_WORK_REGISTRY_PATH=str(tmp_path / "wr.json"))

    def run(*args):
        return subprocess.run(["bash", script, *args], env=env, capture_output=True, text=True, timeout=30, check=False)

    ok = run("claim", "recon-agent", "a.example.com", "recon")
    assert ok.returncode == 0, ok.stderr
    work_id = ok.stdout.strip()
    assert len(work_id) == 8

    dup = run("claim", "recon-agent", "a.example.com", "recon")
    assert dup.returncode == 3
    assert "DUPLICATE" in dup.stderr and work_id in dup.stderr

    other = run("claim", "recon-agent", "b.example.com", "recon")
    assert other.returncode == 0


def test_active_host_filter_matches_claim_normalization(tmp_path):
    """claim_work dedups on a normalized host, so the `active <host>` lookup
    huntbrain runs after a DUPLICATE must find that same entry."""
    p = str(tmp_path / "work-registry.json")
    first = work_registry.claim_work("recon-agent", "A.Example.com", "recon", path=p)
    found = work_registry.list_active_work(host="a.example.com ", path=p)
    assert [w["id"] for w in found] == [first["work_id"]]


# --- #162 follow-up: bounded fan-out, at most MAX_PARALLEL_SPAWNS live ----


def test_claim_refuses_spawn_beyond_parallel_cap(tmp_path):
    p = str(tmp_path / "work-registry.json")
    assert work_registry.MAX_PARALLEL_SPAWNS == 3
    ids = [
        work_registry.claim_work("recon-agent", f"h{i}.example.com", "recon", path=p)["work_id"]
        for i in range(3)
    ]
    fourth = work_registry.claim_work("recon-agent", "h3.example.com", "recon", path=p)
    assert fourth["claimed"] is False
    assert fourth.get("busy") is True
    assert sorted(fourth["active"]) == sorted(ids)
    assert len(work_registry.list_active_work(path=p)) == 3

    work_registry.complete_work(ids[0], path=p)
    assert work_registry.claim_work("recon-agent", "h3.example.com", "recon", path=p)["claimed"] is True


def test_duplicate_reported_before_busy(tmp_path):
    """At the cap, a re-claim of running work must still say DUPLICATE (do not
    spawn it at all), not BUSY (spawn it later)."""
    p = str(tmp_path / "work-registry.json")
    first = work_registry.claim_work("recon-agent", "h0.example.com", "recon", path=p)
    for i in (1, 2):
        work_registry.claim_work("recon-agent", f"h{i}.example.com", "recon", path=p)
    again = work_registry.claim_work("recon-agent", "h0.example.com", "recon", path=p)
    assert again == {"claimed": False, "duplicate_of": first["work_id"]}


def test_parallel_cap_ignores_fanout_and_stale_entries(monkeypatch, tmp_path):
    """fanout.py's own start_work() rows are not specialist spawns, and a
    stale (dead) claim must not hold a slot forever."""
    p = str(tmp_path / "work-registry.json")
    for i in range(5):
        work_registry.start_work("fanout", f"f{i}.example.com", "scan_target", path=p)
    monkeypatch.setattr(work_registry, "STALE_AFTER_SECONDS", 100)
    stale = work_registry.claim_work("recon-agent", "old.example.com", "recon", path=p)
    state = work_registry._load(p)
    state[stale["work_id"]]["started_at"] -= 7200
    work_registry._save(state, p)
    got = [work_registry.claim_work("recon-agent", f"h{i}.example.com", "recon", path=p) for i in range(3)]
    assert all(c["claimed"] for c in got)


def test_parallel_cap_env_override(monkeypatch, tmp_path):
    import importlib

    monkeypatch.setenv("HUNTMCP_MAX_PARALLEL_SPAWNS", "1")
    mod = importlib.reload(work_registry)
    try:
        p = str(tmp_path / "work-registry.json")
        assert mod.claim_work("recon-agent", "a.example.com", "recon", path=p)["claimed"] is True
        assert mod.claim_work("recon-agent", "b.example.com", "recon", path=p).get("busy") is True
    finally:
        monkeypatch.delenv("HUNTMCP_MAX_PARALLEL_SPAWNS")
        importlib.reload(work_registry)


def test_cli_claim_busy_exit_code(tmp_path):
    import os
    import subprocess

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    script = os.path.join(root, "scripts", "check-work.sh")
    env = dict(os.environ, HUNTMCP_WORK_REGISTRY_PATH=str(tmp_path / "wr.json"))
    env.pop("HUNTMCP_MAX_PARALLEL_SPAWNS", None)

    def run(*args):
        return subprocess.run(["bash", script, *args], env=env, capture_output=True, text=True, timeout=30, check=False)

    for i in range(3):
        assert run("claim", "recon-agent", f"h{i}.example.com", "recon").returncode == 0
    busy = run("claim", "recon-agent", "h3.example.com", "recon")
    assert busy.returncode == 4
    assert "BUSY" in busy.stderr


# --- #162 follow-up: task labels = fixed prefix per known agent, free detail --
# Known specialists must start their label with one of their fixed prefixes
# (optionally ":<free detail>"), so a retry after compaction can't drift from
# "recon" to "recon pass" and dodge dedup. Unknown/new agents stay free text.


def test_known_agent_label_must_use_its_prefix(tmp_path):
    p = str(tmp_path / "work-registry.json")
    bad = work_registry.claim_work("recon-agent", "a.example.com", "recon pass", path=p)
    assert bad["claimed"] is False
    assert bad.get("invalid_label") is True
    assert "recon" in bad["allowed"]
    assert work_registry.list_active_work(path=p) == []


def test_prefix_with_free_detail_is_accepted(tmp_path):
    p = str(tmp_path / "work-registry.json")
    ok = work_registry.claim_work("scan-agent", "a.example.com", "scan:nuclei cves", path=p)
    assert ok["claimed"] is True
    ok2 = work_registry.claim_work("exploit-agent", "a.example.com", "exploit:C1", path=p)
    assert ok2["claimed"] is True


def test_label_prefix_and_colon_spacing_normalized_for_dedup(tmp_path):
    p = str(tmp_path / "work-registry.json")
    first = work_registry.claim_work("scan-agent", "a.example.com", "scan:nuclei", path=p)
    dup = work_registry.claim_work("scan-agent", "a.example.com", "SCAN : Nuclei", path=p)
    assert dup == {"claimed": False, "duplicate_of": first["work_id"]}


def test_wrong_agents_prefix_is_rejected(tmp_path):
    p = str(tmp_path / "work-registry.json")
    bad = work_registry.claim_work("scan-agent", "a.example.com", "exploit:C1", path=p)
    assert bad.get("invalid_label") is True


def test_unknown_agent_label_stays_free(tmp_path):
    p = str(tmp_path / "work-registry.json")
    ok = work_registry.claim_work("graphql-agent", "a.example.com", "introspection + batching", path=p)
    assert ok["claimed"] is True


def test_every_known_prefix_is_claimable(tmp_path):
    p = str(tmp_path / "work-registry.json")
    for agent, prefixes in work_registry.TASK_PREFIXES.items():
        for i, prefix in enumerate(sorted(prefixes)):
            r = work_registry.claim_work(agent, f"{agent}-{i}.example.com", prefix, path=p)
            assert r.get("invalid_label") is not True, (agent, prefix)
            if r["claimed"]:
                work_registry.complete_work(r["work_id"], path=p)


def test_cli_invalid_label_exit_code(tmp_path):
    import os
    import subprocess

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    script = os.path.join(root, "scripts", "check-work.sh")
    env = dict(os.environ, HUNTMCP_WORK_REGISTRY_PATH=str(tmp_path / "wr.json"))
    r = subprocess.run(["bash", script, "claim", "recon-agent", "a.example.com", "recon pass"],
                       env=env, capture_output=True, text=True, timeout=30, check=False)
    assert r.returncode == 5
    assert "INVALID LABEL" in r.stderr and "recon" in r.stderr


def test_bad_parallel_cap_env_falls_back_to_default(monkeypatch):
    """A typo in HUNTMCP_MAX_PARALLEL_SPAWNS must not break importing
    work_registry (fanout.py / nuclei-mcp import it too)."""
    import importlib

    for bad in ("three", "", "0", "-2"):
        monkeypatch.setenv("HUNTMCP_MAX_PARALLEL_SPAWNS", bad)
        mod = importlib.reload(work_registry)
        assert mod.MAX_PARALLEL_SPAWNS == (3 if bad in ("three", "") else 1)
    monkeypatch.delenv("HUNTMCP_MAX_PARALLEL_SPAWNS")
    importlib.reload(work_registry)
