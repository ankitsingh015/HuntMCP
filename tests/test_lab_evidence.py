"""#163 step 4 T5 -- the evidence writer (shared by the full-run asserter and the step-3 direct-call run).

Wiring/coverage only; no detection answer key. The writer takes any recorded run (lab or real, #205), so
every test feeds it synthetic recorded files and inspects what lands on disk.
"""
import json
import os
import stat
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests", "lab"))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers"))

import lab_evidence  # noqa: E402
import lab_manifest  # noqa: E402
import wiring_graph  # noqa: E402

SECRET = "SENTINEL-BODY-do-not-persist-7f3a"
RUN = {"start": "2026-12-05T10:00:00Z", "end": "2026-12-05T12:00:00Z", "sessions": ["s1"]}


@pytest.fixture(scope="module")
def graph():
    return wiring_graph.load()


@pytest.fixture(scope="module")
def manifest():
    return lab_manifest.load_raw()


def _jsonl(path, rows):
    with open(path, "w") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    return str(path)


def _rec(ts, session="s1", **kw):
    return {"ts": ts, "session": session, "kind": "mcp_tool", "server": "sqlmap-mcp", "tool": "test_injection",
            "name": "mcp__sqlmap-mcp__test_injection", "outcome": "ok", **kw}


@pytest.fixture()
def recorded(tmp_path):
    d = tmp_path / "recorded"
    d.mkdir()
    trace = _jsonl(d / "flow_trace.jsonl", [
        _rec("2026-12-05T10:30:00Z", agent="scan-agent"),
        _rec("2026-12-05T10:31:00Z", session="other"),          # another session
        _rec("2026-12-05T09:00:00Z"),                           # before the window
        _rec("2026-12-05T13:00:00Z"),                           # after the window
    ])
    audit = _jsonl(d / "audit.jsonl", [
        {"ts": "2026-12-05T10:30:05Z", "tool": "sqlmap", "args": ["http://127.0.0.1:13000/x"], "returncode": 0},
        {"ts": "2026-12-04T10:30:05Z", "tool": "sqlmap", "args": ["http://old"], "returncode": 0},
    ])
    registry = d / "work-registry.json"
    registry.write_text(json.dumps({
        "w1": {"kind": "spawn", "agent": "scan-agent", "host": "127.0.0.1",
               "started_at": "2026-12-05T10:30:00Z", "completed_at": "2026-12-05T10:40:00Z"},
        "w0": {"kind": "spawn", "agent": "scan-agent", "host": "old",
               "started_at": "2026-12-01T10:30:00Z", "completed_at": "2026-12-01T10:40:00Z"}}))
    case = d / "case-export.json"
    case.write_text(json.dumps({"findings": [
        {"id": 1, "vuln_class": "jwt", "status": "REFUTED", "created_at": "2026-12-05 10:35:00",
         "title": SECRET, "evidence": [{"request": SECRET, "response": SECRET}], "endpoint": "http://x/" + SECRET},
    ]}))
    stream = _jsonl(d / "stream.jsonl", [
        {"type": "system", "subtype": "init", "session_id": "s1", "model": "m", "claude_code_version": "2.1.0"},
        {"type": "assistant", "parent_tool_use_id": None, "message": {"content": [
            {"type": "tool_use", "id": "tu_agent", "name": "Agent", "input": {"subagent_type": "scan-agent"}},
            {"type": "tool_use", "id": "tu_main", "name": "Bash", "input": {"command": "echo " + SECRET}}]}},
        {"type": "assistant", "parent_tool_use_id": "tu_agent", "message": {"content": [
            {"type": "tool_use", "id": "tu_sub1", "name": "mcp__ffuf-mcp__fuzz_directory", "input": {"url": SECRET}},
            {"type": "tool_use", "id": "tu_sub2", "name": "mcp__ffuf-mcp__fuzz_directory", "input": {}}]}},
        {"type": "result", "subtype": "success", "is_error": False, "total_cost_usd": 1.5, "num_turns": 7,
         "session_id": "s1", "permission_denials": [
             {"tool_name": "Bash", "tool_use_id": "tu_main", "tool_input": {"command": "echo " + SECRET}},
             {"tool_name": "mcp__ffuf-mcp__fuzz_directory", "tool_use_id": "tu_sub1", "tool_input": {"url": SECRET}},
             {"tool_name": "mcp__ffuf-mcp__fuzz_directory", "tool_use_id": "tu_sub2", "tool_input": {}},
             {"tool_name": "WebFetch", "tool_use_id": "tu_unknown", "tool_input": {}}]},
    ])
    return {"trace": trace, "audit": audit, "registry": str(registry), "case": str(case), "stream": stream}


def write(recorded, out, graph, manifest, **kw):
    args = dict(run=dict(RUN), trace_path=recorded["trace"], audit_path=recorded["audit"],
                registry_path=recorded["registry"], case_path=recorded["case"], stream_path=recorded["stream"],
                manifest=manifest, graph=graph, out_root=str(out), sha="abc1234")
    args.update(kw)
    return lab_evidence.write_evidence(**args)


def walk(path):
    for dp, dn, fn in os.walk(path):
        for n in dn:
            yield os.path.join(dp, n), True
        for n in fn:
            yield os.path.join(dp, n), False


def read_all(path):
    out = []
    for p, is_dir in walk(path):
        if not is_dir:
            out.append(open(p, errors="replace").read())
    return "\n".join(out)


# ---- layout, naming, permissions ------------------------------------------------------------------

def test_dated_run_directory_named_by_date_and_sha(recorded, tmp_path, graph, manifest):
    d = write(recorded, tmp_path / "out", graph, manifest)
    assert os.path.basename(d) == "2026-12-05-abc1234"
    assert os.path.dirname(d) == str(tmp_path / "out")


def test_a_second_run_with_the_same_date_and_sha_never_overwrites(recorded, tmp_path, graph, manifest):
    a = write(recorded, tmp_path / "out", graph, manifest)
    b = write(recorded, tmp_path / "out", graph, manifest)
    c = write(recorded, tmp_path / "out", graph, manifest)
    assert [os.path.basename(x) for x in (a, b, c)] == ["2026-12-05-abc1234", "2026-12-05-abc1234-2",
                                                        "2026-12-05-abc1234-3"]


def test_directories_are_0700_and_files_0600_even_under_a_permissive_umask(recorded, tmp_path, graph, manifest):
    old = os.umask(0o000)
    try:
        d = write(recorded, tmp_path / "out", graph, manifest)
    finally:
        os.umask(old)
    bad = []
    for p, is_dir in walk(d):
        mode = stat.S_IMODE(os.stat(p).st_mode)
        if mode != (0o700 if is_dir else 0o600):
            bad.append((p, oct(mode)))
    assert not bad
    assert stat.S_IMODE(os.stat(d).st_mode) == 0o700


def test_the_expected_files_are_written(recorded, tmp_path, graph, manifest):
    d = write(recorded, tmp_path / "out", graph, manifest)
    names = set(os.listdir(d))
    assert {"run.json", "assertions.json", "assertions.md", "matrix.md", "triage.md", "permission-friction.md",
            "case-summary.json", "flow_trace.jsonl", "work-registry.json", "audit.jsonl"} <= names


# ---- run metadata and the T4 results --------------------------------------------------------------------

def test_run_json_has_the_window_sha_manifest_hash_and_stream_facts(recorded, tmp_path, graph, manifest):
    d = write(recorded, tmp_path / "out", graph, manifest, meta={"exit_status": 0})
    run = json.load(open(os.path.join(d, "run.json")))
    assert run["kind"] == "full-run" and run["git_sha"] == "abc1234"
    assert run["window"] == {"start": "2026-12-05T10:00:00Z", "end": "2026-12-05T12:00:00Z"}
    assert run["sessions"] == ["s1"] and run["exit_status"] == 0
    assert len(run["manifest_sha256"]) == 64
    assert run["stream"]["total_cost_usd"] == 1.5 and run["stream"]["num_turns"] == 7
    assert run["stream"]["model"] == "m" and run["permission_denials"] == 4
    assert run["files_mode"] == "0600" and run["dirs_mode"] == "0700"


def test_assertions_json_holds_the_t4_check_results_and_a_readable_summary(recorded, tmp_path, graph, manifest):
    d = write(recorded, tmp_path / "out", graph, manifest)
    a = json.load(open(os.path.join(d, "assertions.json")))
    assert set(a["checks"]) == {"A0", "A1", "A2", "A3", "A4"}
    assert a["status"] == "fail"                       # one sqlmap call is nowhere near a full run
    md = open(os.path.join(d, "assertions.md")).read()
    for k in ("A0", "A1", "A2", "A3", "A4"):
        assert k in md
    assert "fail" in md


def test_matrix_md_is_the_class_matrix_filled_with_this_runs_result(recorded, tmp_path, graph, manifest):
    d = write(recorded, tmp_path / "out", graph, manifest)
    md = open(os.path.join(d, "matrix.md")).read()
    sqli = next(line for line in md.splitlines() if line.startswith("| sqli "))
    assert "attempted-A" in sqli
    assert "not-applicable" in next(line for line in md.splitlines() if line.startswith("| subdomain-takeover "))
    assert "not-attempted" in next(line for line in md.splitlines() if line.startswith("| xxe "))


def test_triage_template_has_one_section_per_miss_with_blank_fields(recorded, tmp_path, graph, manifest):
    d = write(recorded, tmp_path / "out", graph, manifest)
    md = open(os.path.join(d, "triage.md")).read()
    assert "A2 / xxe" in md and "bucket:" in md and "evidence:" in md and "fix path:" in md
    assert "A3" in md
    assert "A2 / sqli" not in md                       # attempted classes are not triage items


def test_precomputed_assertions_are_used_as_given(recorded, tmp_path, graph, manifest):
    fake = {"status": "pass", "window": {}, "checks": {"A0": {"status": "pass"}}}
    d = write(recorded, tmp_path / "out", graph, manifest, assertions=fake)
    assert json.load(open(os.path.join(d, "assertions.json")))["status"] == "pass"


# ---- copies of the run's own records ---------------------------------------------------------------------

def test_trace_copy_holds_only_the_runs_window_and_sessions_without_loader_fields(recorded, tmp_path, graph,
                                                                                  manifest):
    d = write(recorded, tmp_path / "out", graph, manifest)
    rows = [json.loads(x) for x in open(os.path.join(d, "flow_trace.jsonl"))]
    assert [r["ts"] for r in rows] == ["2026-12-05T10:30:00Z"]
    assert all("_line" not in r for r in rows)


def test_audit_and_registry_copies_are_window_filtered(recorded, tmp_path, graph, manifest):
    d = write(recorded, tmp_path / "out", graph, manifest)
    audit = [json.loads(x) for x in open(os.path.join(d, "audit.jsonl"))]
    assert [a["ts"] for a in audit] == ["2026-12-05T10:30:05Z"]
    assert set(json.load(open(os.path.join(d, "work-registry.json")))) == {"w1"}


def test_the_source_files_are_never_modified(recorded, tmp_path, graph, manifest):
    before = {k: open(v).read() for k, v in recorded.items()}
    write(recorded, tmp_path / "out", graph, manifest)
    assert {k: open(v).read() for k, v in recorded.items()} == before


# ---- case summary: no bodies ------------------------------------------------------------------------------

def test_case_summary_keeps_only_class_status_counts(recorded, tmp_path, graph, manifest):
    d = write(recorded, tmp_path / "out", graph, manifest)
    s = json.load(open(os.path.join(d, "case-summary.json")))
    assert s["findings"] == [{"id": 1, "vuln_class": "jwt", "status": "REFUTED"}]
    assert s["by_class"] == {"jwt": {"REFUTED": 1}}


def test_no_request_response_or_tool_input_body_reaches_the_evidence_dir(recorded, tmp_path, graph, manifest):
    d = write(recorded, tmp_path / "out", graph, manifest)
    assert SECRET not in read_all(d)


# ---- permission friction -----------------------------------------------------------------------------------

def test_permission_friction_lists_tool_agent_and_count(recorded, tmp_path, graph, manifest):
    d = write(recorded, tmp_path / "out", graph, manifest)
    md = open(os.path.join(d, "permission-friction.md")).read()
    rows = {tuple(c.strip() for c in line.strip("|").split("|")) for line in md.splitlines()
            if line.startswith("|") and "---" not in line}
    assert ("mcp__ffuf-mcp__fuzz_directory", "scan-agent", "2") in rows
    assert ("Bash", "main", "1") in rows
    assert ("WebFetch", "unknown", "1") in rows


def test_permission_friction_without_a_stream_says_so(recorded, tmp_path, graph, manifest):
    d = write(recorded, tmp_path / "out", graph, manifest, stream_path=None)
    assert "no stream-json" in open(os.path.join(d, "permission-friction.md")).read().lower()
    assert json.load(open(os.path.join(d, "run.json")))["permission_denials"] is None


def test_denials_listed_in_the_run_dict_are_used_when_there_is_no_stream(recorded, tmp_path, graph, manifest):
    run = dict(RUN, permission_denials=["Bash", {"tool_name": "Bash"}])
    d = write(recorded, tmp_path / "out", graph, manifest, run=run, stream_path=None)
    md = open(os.path.join(d, "permission-friction.md")).read()
    assert "| Bash | unknown | 2 |" in md


# ---- never write inside a tracked path --------------------------------------------------------------------

def test_default_out_root_is_the_gitignored_lab_runs_dir():
    assert lab_evidence.DEFAULT_OUT_ROOT == os.path.join(ROOT, "data", "lab-runs")
    p = subprocess.run(["git", "check-ignore", "-q", "data/lab-runs/x/run.json"], cwd=ROOT)
    assert p.returncode == 0, "add data/lab-runs/ to .gitignore"


@pytest.mark.parametrize("rel", ["tests", "tests/lab", "docs", "data/writeups", "scripts/lab-evidence-x", "."])
def test_refuses_an_out_root_inside_the_repo_that_is_tracked_or_not_ignored(rel, recorded, graph, manifest):
    target = os.path.join(ROOT, rel)
    with pytest.raises(ValueError, match="tracked|ignored"):
        write(recorded, target, graph, manifest)
    # nothing was created under the refused path
    assert not [n for n in os.listdir(target) if n.startswith("2026-12-05")] if os.path.isdir(target) else True


def test_refuses_a_symlinked_out_root_that_points_into_a_tracked_dir(recorded, tmp_path, graph, manifest):
    link = tmp_path / "link"
    os.symlink(os.path.join(ROOT, "tests"), link)
    with pytest.raises(ValueError):
        write(recorded, link, graph, manifest)


def test_an_out_root_outside_the_repo_is_fine(recorded, tmp_path, graph, manifest):
    assert os.path.isdir(write(recorded, tmp_path / "elsewhere", graph, manifest))


# ---- generic: any recorded run directory ------------------------------------------------------------------

def test_write_from_run_dir_uses_the_standard_file_names(recorded, tmp_path, graph, manifest):
    d = tmp_path / "recorded"
    os.rename(d / "work-registry.json", d / "work-registry.json")
    (d / "run.json").write_text(json.dumps(RUN))
    out = lab_evidence.write_from_run_dir(str(d), out_root=str(tmp_path / "out"), manifest=manifest, graph=graph,
                                          sha="abc1234")
    assert os.path.basename(out) == "2026-12-05-abc1234"
    assert json.load(open(os.path.join(out, "assertions.json")))["checks"]["A2"]["items"]
    assert os.path.exists(os.path.join(out, "permission-friction.md"))


# ---- direct-call runs (closes #170 item 1) -------------------------------------------------------------------

CASE_RESULTS = [
    {"id": "idor-mcp.sweep_idor@authz#lead", "capability": "idor-mcp.sweep_idor", "target": "authz",
     "what": "lead", "gate": "allowed", "status": "pass", "failures": [], "output": SECRET,
     "args": {"url": "http://127.0.0.1:18082/authz/reports/" + SECRET}},
    {"id": "katana-mcp.crawl@juice-shop#map", "capability": "katana-mcp.crawl", "target": "juice-shop",
     "what": "map", "gate": "allowed", "status": "fail", "failures": ["missing /Discovered \\d+ endpoint/"],
     "output": SECRET},
    {"id": "x.y@z", "capability": "x.y", "target": "z", "what": "", "gate": "", "status": "skipped",
     "failures": [], "reason": "BLOCKED: no sandbox"},
]


def test_direct_call_evidence_summarises_cases_without_bodies(tmp_path, graph, manifest):
    d = lab_evidence.write_evidence(kind="direct-call", run={"start": "2026-12-05T10:00:00Z",
                                                             "end": "2026-12-05T10:05:00Z"},
                                    cases=CASE_RESULTS, manifest=manifest, graph=graph,
                                    out_root=str(tmp_path / "out"), sha="abc1234")
    names = set(os.listdir(d))
    assert {"run.json", "cases.json", "cases.md", "audit.jsonl", "permission-friction.md"} <= names
    cases = json.load(open(os.path.join(d, "cases.json")))
    assert [c["status"] for c in cases["cases"]] == ["pass", "fail", "skipped"]
    assert cases["counts"] == {"pass": 1, "fail": 1, "skipped": 1}
    c0 = cases["cases"][0]
    assert set(c0) <= {"id", "capability", "target", "host", "what", "gate", "status", "failures", "reason"}
    assert c0["host"] == "127.0.0.1"                   # host name only, never the path
    assert SECRET not in read_all(d)
    assert "assertions.json" not in names              # A0-A4 describe a full run, not this
    run = json.load(open(os.path.join(d, "run.json")))
    assert run["kind"] == "direct-call" and run["status"] == "fail"


def test_direct_call_evidence_uses_the_same_modes(tmp_path, graph, manifest):
    old = os.umask(0)
    try:
        d = lab_evidence.write_evidence(kind="direct-call", run={"start": "2026-12-05T10:00:00Z",
                                                                 "end": "2026-12-05T10:05:00Z"},
                                        cases=CASE_RESULTS, manifest=manifest, graph=graph,
                                        out_root=str(tmp_path / "out"), sha="abc1234")
    finally:
        os.umask(old)
    for p, is_dir in walk(d):
        assert stat.S_IMODE(os.stat(p).st_mode) == (0o700 if is_dir else 0o600), p


def test_unknown_kind_is_rejected(tmp_path, graph, manifest):
    with pytest.raises(ValueError):
        lab_evidence.write_evidence(kind="nope", run=dict(RUN), manifest=manifest, graph=graph,
                                    out_root=str(tmp_path), sha="abc1234")


def test_a_denial_whose_issuing_message_has_no_parent_field_is_unknown_not_main(tmp_path):
    p = _jsonl(tmp_path / "s.jsonl", [
        {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": "t1", "name": "Bash", "input": {}}]}},
        {"type": "result", "permission_denials": [{"tool_name": "Bash", "tool_use_id": "t1"}]}])
    assert lab_evidence.parse_stream(p)["denials"] == [("Bash", "unknown")]


def test_a_failed_write_leaves_no_half_filled_evidence_dir(recorded, tmp_path, graph, manifest, monkeypatch):
    monkeypatch.setattr(lab_evidence, "matrix_md", lambda *a: (_ for _ in ()).throw(RuntimeError("boom")))
    with pytest.raises(RuntimeError):
        write(recorded, tmp_path / "out", graph, manifest)
    assert os.listdir(tmp_path / "out") == []
