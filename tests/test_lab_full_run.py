"""#163 step 4 T7 (+ T6 env isolation) -- scripts/lab-full-run.sh and its helper tests/lab/lab_full_run.py.

Wiring/coverage only. No real `claude`, no real lab and no real engagement state is touched: the engagements
root is redirected to a tmp dir, lab-up/lab-down/claude are replaced by tiny fakes through the script's test
hooks, and the global data/.active-engagement is checked byte-for-byte before and after.
"""
import json
import os
import signal
import socket
import stat
import subprocess
import sys
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests", "lab"))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers"))

import lab_full_run  # noqa: E402
import lab_manifest  # noqa: E402

SCRIPT = os.path.join(ROOT, "scripts", "lab-full-run.sh")
GLOBAL_POINTER = os.path.join(ROOT, "data", ".active-engagement")


def _fingerprint(path):
    try:
        st = os.stat(path)
        with open(path, "rb") as f:
            return (st.st_mtime_ns, f.read())
    except FileNotFoundError:
        return None


@pytest.fixture()
def pointer_guard():
    before = _fingerprint(GLOBAL_POINTER)
    yield
    assert _fingerprint(GLOBAL_POINTER) == before, "data/.active-engagement was touched"


# ---------------------------------------------------------------- isolation env

def test_run_env_is_a_private_pointer_memory_lessons_and_the_lab_net(tmp_path):
    env = lab_full_run.run_env(str(tmp_path))
    assert set(env) == set(lab_full_run.ENV_KEYS)
    work = str(tmp_path)
    assert env["HUNTMCP_ACTIVE_POINTER"].startswith(work)
    assert env["MEMORY_DIR"].startswith(work)
    assert env["HUNTMCP_LESSONS_PATH"].startswith(work)
    assert env["HUNTMCP_BENCH_NETWORK"] == lab_manifest.LAB_NET
    assert os.path.realpath(env["HUNTMCP_ACTIVE_POINTER"]) != os.path.realpath(GLOBAL_POINTER)


def test_run_env_overrides_no_limit_or_safety_setting(tmp_path):
    # real-engagement parity (plan §9): budget, rate and parallel limits stay at the code defaults
    assert not [k for k in lab_full_run.run_env(str(tmp_path)) if "MAX" in k or "BUDGET" in k or "RATE" in k]


def test_prepare_writes_the_lab_pointer_and_memory_dir_and_nothing_global(tmp_path, pointer_guard):
    work = tmp_path / "work"
    lab_full_run.prepare(str(work), engagements_root=str(tmp_path / "eng"))
    assert (work / "active-engagement").read_text().strip() == lab_manifest.ENGAGEMENT_SLUG
    assert (work / "memory").is_dir()
    assert stat.S_IMODE(os.stat(work).st_mode) == 0o700


def test_prepare_refuses_when_the_run_pointer_would_be_the_global_one(tmp_path, monkeypatch):
    import engagement_paths
    monkeypatch.setattr(engagement_paths, "ACTIVE_POINTER", str(tmp_path / "work" / "active-engagement"))
    with pytest.raises(RuntimeError, match="global"):
        lab_full_run.prepare(str(tmp_path / "work"), engagements_root=str(tmp_path / "eng"))


def test_previous_state_is_moved_never_deleted_and_config_and_fixture_state_stay(tmp_path):
    root = tmp_path / "eng"
    edir = root / lab_manifest.ENGAGEMENT_SLUG
    (edir / "lab" / "pids").mkdir(parents=True)
    (edir / "lab" / "pids" / "authz.json").write_text("{}")
    (edir / "engagement.yaml").write_text("target: huntmcp-lab\n")
    (edir / "flow_trace.jsonl").write_text('{"old": 1}\n')
    (edir / "budget.json").write_text("{}")
    (edir / "case.db").write_bytes(b"SQLite format 3\x00")
    (edir / "ui-walk" / "w1").mkdir(parents=True)
    (edir / "ui-walk" / "w1" / "x").write_text("keep me")
    work = tmp_path / "work"
    out = lab_full_run.prepare(str(work), engagements_root=str(root))
    dest = work / "previous-engagement-state"
    assert sorted(out["moved"]) == ["budget.json", "case.db", "flow_trace.jsonl", "ui-walk"]
    assert (dest / "flow_trace.jsonl").read_text() == '{"old": 1}\n'
    assert (dest / "case.db").read_bytes() == b"SQLite format 3\x00"
    assert (dest / "ui-walk" / "w1" / "x").read_text() == "keep me"
    assert not (edir / "flow_trace.jsonl").exists() and not (edir / "case.db").exists()
    assert (edir / "engagement.yaml").exists() and (edir / "lab" / "pids" / "authz.json").exists()


def test_prepare_with_no_previous_state_moves_nothing(tmp_path):
    out = lab_full_run.prepare(str(tmp_path / "work"), engagements_root=str(tmp_path / "eng"))
    assert out["moved"] == []
    assert not (tmp_path / "work" / "previous-engagement-state").exists()


# ---------------------------------------------------------------- burp, prompt

def test_burp_status_up_when_something_listens_and_down_when_not():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    try:
        assert lab_full_run.burp_status(port=port) == "up"
    finally:
        srv.close()
    assert lab_full_run.burp_status(port=port) == "down"


def test_preflight_records_sha_versions_and_burp_without_secrets(tmp_path):
    info = lab_full_run.preflight(str(tmp_path), burp_port=1)
    assert info["burp"] == "down" and info["burp_addr"].endswith(":1")
    assert len(info["git_sha"]) == 40
    assert info["wall_clock_limit"] == "4h30m"
    assert json.loads((tmp_path / "preflight.json").read_text()) == info
    assert stat.S_IMODE(os.stat(tmp_path / "preflight.json").st_mode) == 0o600
    assert not any(k in json.dumps(info).lower() for k in ("token", "password", "api_key"))


def _has_word(word, text):
    import re
    return re.search(rf"(?<![\w-]){re.escape(word.lower())}(?![\w-])", text) is not None


def test_prompt_is_the_engagement_brief_and_names_targets_only():
    # huntbrain is the session's main agent (--agent huntbrain), so the prompt is its engagement brief,
    # not `/audit` (which tells the main thread to spawn huntbrain -- in the background, see the argv test).
    data = lab_manifest.load_raw()
    p = lab_full_run.build_prompt(data)
    assert p.startswith("Full engagement: huntmcp-lab")
    assert "/audit" not in p
    assert "foreground" in p.lower()
    for t in data["targets"]:
        assert t["name"] in p and str(t["port"]) in p
    assert "hm-lab-juice-shop:3000" in p            # sandboxed-tool alias for container targets
    low = p.lower()
    for t in data["targets"]:                       # a target may share a word with a class (graphql): naming it is fine
        low = low.replace(t["name"].lower(), "")
    for cls, rec in data["class_matrix"].items():   # no class hint: it would make "attempted" self-fulfilling
        assert not _has_word(cls, low), cls
        for alias in (rec.get("signals") or {}).get("aliases") or []:
            assert not _has_word(alias, low), alias
    for word in ("sqli", "xss", "idor", "ssrf", "injection", "vulnerab"):
        assert word not in low, word


# ---------------------------------------------------------------- collect + evidence (plumbing)

def test_collect_copies_records_and_writes_run_json(tmp_path):
    root = tmp_path / "eng"
    edir = root / lab_manifest.ENGAGEMENT_SLUG
    edir.mkdir(parents=True)
    (edir / "flow_trace.jsonl").write_text('{"a": 1}\n')
    (edir / "audit.jsonl").write_text('{"b": 1}\n')
    (edir / "work-registry.json").write_text("{}")
    work = tmp_path / "work"
    work.mkdir()
    run = lab_full_run.collect(str(work), start=1000.0, end=2000.0, exit_status=124, unhealthy=["authz"],
                               engagements_root=str(root), reports_root=str(tmp_path / "reports"))
    assert (work / "flow_trace.jsonl").read_text() == '{"a": 1}\n'
    assert (edir / "flow_trace.jsonl").exists()                    # sources are only read
    assert run["limit_hit"] is True and run["unhealthy_targets"] == ["authz"]
    assert run["artifacts"] == {"report_draft": False, "complete_marker": False}
    assert json.loads((work / "run.json").read_text())["exit_status"] == 124


def test_collect_sees_a_report_draft_written_in_the_window(tmp_path):
    root = tmp_path / "eng"
    (root / lab_manifest.ENGAGEMENT_SLUG).mkdir(parents=True)
    reports = tmp_path / "reports" / "2026-12-05"
    reports.mkdir(parents=True)
    (reports / "draft.md").write_text("x")
    work = tmp_path / "work"
    work.mkdir()
    now = time.time()
    run = lab_full_run.collect(str(work), start=now - 5, end=now + 5, exit_status=0,
                               engagements_root=str(root), reports_root=str(tmp_path / "reports"))
    assert run["artifacts"]["report_draft"] is True
    assert run["limit_hit"] is False


def _collect_with_stream(tmp_path, lines, exit_status=1):
    root = tmp_path / "eng"
    (root / lab_manifest.ENGAGEMENT_SLUG).mkdir(parents=True)
    work = tmp_path / "work"
    work.mkdir()
    (work / "stream.jsonl").write_text("".join(json.dumps(x) + "\n" for x in lines) + "not json\n")
    return lab_full_run.collect(str(work), start=1000.0, end=2000.0, exit_status=exit_status,
                                engagements_root=str(root), reports_root=str(tmp_path / "reports"))


def test_collect_marks_a_usage_limit_stop_as_a_limit(tmp_path):
    # Second real T8 run (2026-12-08): claude exited 1 after 12 min because the 5-hour usage window was
    # used up. That is a `limit`, not an agent miss -- every unreached check must bucket as limit.
    run = _collect_with_stream(tmp_path, [
        {"type": "rate_limit_event", "rate_limit_info": {"status": "allowed_warning"}},
        {"type": "rate_limit_event", "rate_limit_info": {"status": "rejected", "rateLimitType": "five_hour"}},
        {"type": "result", "subtype": "success", "is_error": True,
         "result": "You've hit your 5-hour limit · resets 12am"}])
    assert run["limit_hit"] is True
    assert run["limit_reason"] == "usage-limit:five_hour"


def test_collect_does_not_call_a_warning_or_a_clean_run_a_limit(tmp_path):
    run = _collect_with_stream(tmp_path, [
        {"type": "rate_limit_event", "rate_limit_info": {"status": "allowed_warning"}},
        {"type": "result", "subtype": "success", "is_error": False, "result": "done"}], exit_status=0)
    assert run["limit_hit"] is False and run["limit_reason"] is None


def test_collect_marks_an_exhausted_call_budget_as_a_limit(tmp_path, monkeypatch):
    # Fourth real T8 run (2026-12-09): huntbrain went recon -> report in 53 min and stopped on the
    # 500-call budget guard (budget.json calls=501). That stop is a limit, not an agent miss.
    monkeypatch.delenv("HUNTMCP_MAX_TOOL_CALLS", raising=False)
    root = tmp_path / "eng"
    edir = root / lab_manifest.ENGAGEMENT_SLUG
    edir.mkdir(parents=True)
    (edir / "budget.json").write_text(json.dumps({"calls": 1001, "by_tool": {}}))
    work = tmp_path / "work"
    work.mkdir()
    run = lab_full_run.collect(str(work), start=1000.0, end=2000.0, exit_status=0,
                               engagements_root=str(root), reports_root=str(tmp_path / "reports"))
    assert run["limit_hit"] is True and run["limit_reason"] == "call-budget:1001/1000"
    (edir / "budget.json").write_text(json.dumps({"calls": 501}))  # over the old 500 cap, under 1000
    run = lab_full_run.collect(str(work), start=1000.0, end=2000.0, exit_status=0,
                               engagements_root=str(root), reports_root=str(tmp_path / "reports"))
    assert run["limit_hit"] is False


def test_collect_timeout_stop_is_still_a_wall_clock_limit(tmp_path):
    run = _collect_with_stream(tmp_path, [], exit_status=124)
    assert run["limit_hit"] is True and run["limit_reason"] == "wall-clock"


def test_synthetic_run_goes_through_the_real_evidence_writer(tmp_path):
    import lab_evidence
    work = tmp_path / "work"
    work.mkdir()
    lab_full_run.synthetic(str(work))
    out = lab_evidence.write_from_run_dir(str(work), out_root=str(tmp_path / "out"), sha="abc1234")
    for name in ("run.json", "assertions.json", "matrix.md", "triage.md", "permission-friction.md",
                 "flow_trace.jsonl", "case-summary.json"):
        assert os.path.isfile(os.path.join(out, name)), name
    a = json.load(open(os.path.join(out, "assertions.json")))
    assert set(a["checks"]) >= {"A0", "A1", "A2", "A3", "A4"}


# ---------------------------------------------------------------- the script

def _env(tmp_path, **extra):
    env = dict(os.environ)
    env.pop("HUNTMCP_ACTIVE_POINTER", None)
    env["HUNTMCP_ENGAGEMENTS_ROOT"] = str(tmp_path / "eng")
    env.update(extra)
    return env


def _fake(tmp_path, name, body):
    p = tmp_path / name
    p.write_text("#!/usr/bin/env bash\n" + body)
    p.chmod(0o755)
    return str(p)


def _run(args, env, timeout=300):
    return subprocess.run(["bash", SCRIPT, *args], env=env, capture_output=True, text=True, timeout=timeout)


def _evidence_dir(out_root):
    dirs = [d for d in os.listdir(out_root) if not d.startswith("work-")]
    assert len(dirs) == 1, dirs
    return os.path.join(out_root, dirs[0])


def test_script_is_valid_bash_and_has_no_bypass_flag_or_global_pointer_write():
    assert subprocess.run(["bash", "-n", SCRIPT]).returncode == 0
    text = open(SCRIPT).read()
    for bad in ("dangerously-skip-permissions", "bypassPermissions", "dontAsk", "--allowedTools",
                "--settings", "--max-budget-usd", "switch-engagement.sh set"):
        assert bad not in text, bad
    # Headless -p has nobody to answer a prompt, so the default mode denies every non-allowlisted call
    # (first real T8 run, 2026-12-08: setup scripts, memory, httpx all denied; nothing reached a target).
    # The run uses the same `auto` mode the user's real engagements run in -- the classifier still
    # judges every call; it is not a bypass. Exactly one --permission-mode, and it must be auto.
    import re as _re
    modes = _re.findall(r"--permission-mode[ =](\S+)", text)
    assert modes == ["auto"], modes
    assert "timeout" in text and "4h30m" in text
    import re
    dur = re.search(r'^WALL_CLOCK="(\w+)"', text, re.M).group(1)
    assert dur == "270m"                                                # = 4h30m
    assert subprocess.run(["timeout", dur, "true"]).returncode == 0     # GNU timeout must accept the value
    assert "--output-format stream-json" in text
    assert ">data/.active-engagement" not in text.replace(" ", "")


def test_dry_run_produces_evidence_without_claude_or_lab(tmp_path, pointer_guard):
    out = tmp_path / "out"
    env = _env(tmp_path, CLAUDE_BIN="/nonexistent/claude", LAB_UP_CMD="/nonexistent/up", LAB_DOWN_CMD="/nonexistent/down")
    r = _run(["--dry-run", "--out-root", str(out)], env)
    assert r.returncode == 0, r.stderr
    ev = _evidence_dir(str(out))
    assert r.stdout.count("evidence:") == 1 and ev in r.stdout
    for name in ("assertions.json", "permission-friction.md", "preflight.json", "run.json", "matrix.md"):
        assert os.path.isfile(os.path.join(ev, name)), name
    assert stat.S_IMODE(os.stat(os.path.join(ev, "preflight.json")).st_mode) == 0o600
    assert "overall:" in r.stdout
    assert len([d for d in os.listdir(out) if d.startswith("work-")]) == 1   # the run dir is kept, never deleted


def test_dry_run_moves_previous_engagement_state_into_the_run_dir_not_away(tmp_path):
    eng = tmp_path / "eng" / lab_manifest.ENGAGEMENT_SLUG
    eng.mkdir(parents=True)
    (eng / "flow_trace.jsonl").write_text("previous run\n")
    r = _run(["--dry-run", "--out-root", str(tmp_path / "out")], _env(tmp_path))
    assert r.returncode == 0, r.stderr
    work = [d for d in os.listdir(tmp_path / "out") if d.startswith("work-")][0]
    moved = tmp_path / "out" / work / "previous-engagement-state" / "flow_trace.jsonl"
    assert moved.read_text() == "previous run\n"
    assert not (eng / "flow_trace.jsonl").exists()


def _fake_claude(tmp_path):
    return _fake(tmp_path, "claude", r'''
case "$1" in --version) echo "9.9.9 (fake)"; exit 0;; esac
printf '%s\n' "$@" > "$FAKE_OUT/argv.txt"
readlink /proc/self/fd/0 > "$FAKE_OUT/stdin.txt"
env > "$FAKE_OUT/env.txt"
d="$HUNTMCP_ENGAGEMENTS_ROOT/huntmcp-lab"; mkdir -p "$d"
now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
echo "{\"ts\":\"$now\",\"session\":\"fake-sess\",\"kind\":\"builtin\",\"name\":\"Bash\"}" > "$d/flow_trace.jsonl"
echo '{"type":"system","subtype":"init","session_id":"fake-sess","model":"fake","claude_code_version":"9"}'
echo '{"type":"result","subtype":"success","is_error":false,"total_cost_usd":0,"num_turns":1,"session_id":"fake-sess","permission_denials":[]}'
if [ -n "$FAKE_SLEEP" ]; then echo $$ > "$FAKE_OUT/started"; sleep "$FAKE_SLEEP"; fi
exit "${FAKE_RC:-0}"
''')


def _lab_fakes(tmp_path, up_rc=0):
    up = _fake(tmp_path, "fake-up", f'echo up >> "$FAKE_OUT/lab.log"; exit {up_rc}\n')
    down = _fake(tmp_path, "fake-down", 'echo down >> "$FAKE_OUT/lab.log"; exit 0\n')
    return up, down


def test_full_flow_with_a_fake_claude_isolates_env_and_leaves_no_bypass_flag(tmp_path, pointer_guard):
    fo = tmp_path / "fo"
    fo.mkdir()
    up, down = _lab_fakes(tmp_path)
    out = tmp_path / "out"
    env = _env(tmp_path, FAKE_OUT=str(fo), CLAUDE_BIN=_fake_claude(tmp_path), LAB_UP_CMD=up, LAB_DOWN_CMD=down)
    r = _run(["--out-root", str(out)], env)
    assert r.returncode in (0, 1), r.stderr                     # assertions on a fake run fail; plumbing worked
    argv = (fo / "argv.txt").read_text().split("\n")
    assert argv[0] == "-p" and argv[1].startswith("Full engagement: huntmcp-lab")
    # Third real T8 run (2026-12-09): the main thread started huntbrain as a BACKGROUND agent, its own turn
    # ended, `claude -p` exited and huntbrain was stopped after 10 minutes. huntbrain must be the main agent.
    j = argv.index("--agent")
    assert argv[j + 1] == "huntbrain" and argv.count("--agent") == 1
    assert "--output-format" in argv and "stream-json" in argv and "--verbose" in argv
    assert not [a for a in argv if "dangerously" in a or "bypass" in a.lower() or a == "--settings"]
    i = argv.index("--permission-mode")
    assert argv[i + 1] == "auto" and argv.count("--permission-mode") == 1
    cenv = dict(ln.split("=", 1) for ln in (fo / "env.txt").read_text().splitlines() if "=" in ln)
    wp = str(out / [d for d in os.listdir(out) if d.startswith("work-")][0])
    assert cenv["HUNTMCP_ACTIVE_POINTER"] == wp + "/active-engagement"
    assert cenv["MEMORY_DIR"] == wp + "/memory" and cenv["HUNTMCP_LESSONS_PATH"] == wp + "/lessons.md"
    assert cenv["HUNTMCP_BENCH_NETWORK"] == lab_manifest.LAB_NET
    assert (fo / "lab.log").read_text().split() == ["up", "down"]    # lab-down ran after the run
    ev = _evidence_dir(str(out))
    assert os.path.isfile(os.path.join(ev, "assertions.json"))
    assert "fake-sess" in json.load(open(os.path.join(ev, "run.json")))["sessions"]
    assert os.path.isfile(os.path.join(ev, "health-start.json"))
    assert os.path.isfile(os.path.join(wp, "stream.jsonl"))


def test_lab_down_runs_after_a_claude_failure_and_evidence_is_still_written(tmp_path):
    fo = tmp_path / "fo"
    fo.mkdir()
    up, down = _lab_fakes(tmp_path)
    out = tmp_path / "out"
    env = _env(tmp_path, FAKE_OUT=str(fo), FAKE_RC="7", CLAUDE_BIN=_fake_claude(tmp_path), LAB_UP_CMD=up, LAB_DOWN_CMD=down)
    _run(["--out-root", str(out)], env)
    assert (fo / "lab.log").read_text().split() == ["up", "down"]
    assert os.path.isfile(os.path.join(_evidence_dir(str(out)), "assertions.json"))


def test_preflight_only_stops_before_claude_and_still_tears_the_lab_down(tmp_path, pointer_guard):
    fo = tmp_path / "fo"
    fo.mkdir()
    up, down = _lab_fakes(tmp_path)
    env = _env(tmp_path, FAKE_OUT=str(fo), CLAUDE_BIN="/nonexistent/claude", LAB_UP_CMD=up, LAB_DOWN_CMD=down)
    r = _run(["--preflight-only", "--out-root", str(tmp_path / "out")], env)
    assert r.returncode == 0, r.stderr
    assert (fo / "lab.log").read_text().split() == ["up", "down"]
    assert not (fo / "argv.txt").exists()
    assert "burp on 127.0.0.1:9876:" in r.stderr


def test_a_failing_lab_up_exits_2_and_tears_down(tmp_path):
    fo = tmp_path / "fo"
    fo.mkdir()
    up, down = _lab_fakes(tmp_path, up_rc=1)
    env = _env(tmp_path, FAKE_OUT=str(fo), CLAUDE_BIN=_fake_claude(tmp_path), LAB_UP_CMD=up, LAB_DOWN_CMD=down)
    r = _run(["--out-root", str(tmp_path / "out")], env)
    assert r.returncode == 2
    assert (fo / "lab.log").read_text().split() == ["up", "down"]
    assert not (fo / "argv.txt").exists()


def test_ctrl_c_mid_run_still_tears_the_lab_down(tmp_path):
    fo = tmp_path / "fo"
    fo.mkdir()
    up, down = _lab_fakes(tmp_path)
    env = _env(tmp_path, FAKE_OUT=str(fo), FAKE_SLEEP="60", CLAUDE_BIN=_fake_claude(tmp_path), LAB_UP_CMD=up, LAB_DOWN_CMD=down)
    p = subprocess.Popen(["bash", SCRIPT, "--out-root", str(tmp_path / "out")], env=env,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
    try:
        for _ in range(1200):
            if (fo / "started").exists():
                break
            time.sleep(0.1)
        assert (fo / "started").exists()
        os.killpg(p.pid, signal.SIGINT)
        p.communicate(timeout=120)
    finally:
        if p.poll() is None:
            os.killpg(p.pid, signal.SIGKILL)
    assert p.returncode == 130
    assert (fo / "lab.log").read_text().split() == ["up", "down"]
    pid = int((fo / "started").read_text())
    time.sleep(0.5)
    with pytest.raises(ProcessLookupError):                  # the claude run was stopped, not left running
        os.kill(pid, 0)


def test_unknown_argument_is_rejected(tmp_path):
    assert _run(["--bogus"], _env(tmp_path)).returncode == 2


def test_a_relative_out_root_works_and_the_stream_is_private_and_stdin_is_closed(tmp_path):
    fo = tmp_path / "fo"
    fo.mkdir()
    up, down = _lab_fakes(tmp_path)
    env = _env(tmp_path, FAKE_OUT=str(fo), CLAUDE_BIN=_fake_claude(tmp_path), LAB_UP_CMD=up, LAB_DOWN_CMD=down)
    r = subprocess.run(["bash", SCRIPT, "--out-root", "rel-out"], env=env, cwd=tmp_path, capture_output=True,
                       text=True, timeout=300)
    assert r.returncode in (0, 1), r.stderr
    out = tmp_path / "rel-out"
    work = out / [d for d in os.listdir(out) if d.startswith("work-")][0]
    assert "fake-sess" in (work / "stream.jsonl").read_text()          # the redirect survived the `cd` to the repo
    assert stat.S_IMODE(os.stat(work / "stream.jsonl").st_mode) == 0o600   # transcript is local-only
    assert (fo / "stdin.txt").read_text().strip() == "/dev/null"       # a headless run never waits on a terminal


def test_an_interrupted_run_is_recorded_with_its_signal_exit_status(tmp_path):
    fo = tmp_path / "fo"
    fo.mkdir()
    up, down = _lab_fakes(tmp_path)
    env = _env(tmp_path, FAKE_OUT=str(fo), FAKE_SLEEP="60", CLAUDE_BIN=_fake_claude(tmp_path), LAB_UP_CMD=up, LAB_DOWN_CMD=down)
    p = subprocess.Popen(["bash", SCRIPT, "--out-root", str(tmp_path / "out")], env=env,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
    try:
        for _ in range(1200):
            if (fo / "started").exists():
                break
            time.sleep(0.1)
        os.killpg(p.pid, signal.SIGINT)
        p.communicate(timeout=120)
    finally:
        if p.poll() is None:
            os.killpg(p.pid, signal.SIGKILL)
    work = tmp_path / "out" / [d for d in os.listdir(tmp_path / "out") if d.startswith("work-")][0]
    assert json.loads((work / "run.json").read_text())["exit_status"] != 0
