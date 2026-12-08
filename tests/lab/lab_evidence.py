"""#163 step 4 T5 -- the evidence writer for one recorded run (#170 item 1).

Generic on purpose: it takes ANY recorded run (a lab full run, the step-3 direct-call run, later a real
engagement via /retro, #205) and writes a dated, local-only evidence directory

    data/lab-runs/<YYYY-MM-DD>-<shortsha>[-n]/          dirs 0700, files 0600, gitignored

holding run metadata, the T4 A0-A4 results (JSON + readable summary), the filled class matrix, a triage
template, a case summary, `permission-friction.md` (stream-json `permission_denials`: tool, agent, count) and
window-filtered copies of the run's own trace / registry / audit records.

Hard rules (tests/test_lab_evidence.py):
  * no request or response bodies, no tool inputs, no target data beyond host names -- the case summary keeps
    finding id / class / status only; permission friction keeps tool names only;
  * never writes inside a tracked path: an out_root inside the repo must be git-ignored and hold no tracked file;
  * source files are only read; a second run of the same date+sha gets a new `-n` directory, never an overwrite.

Wiring/coverage only; reads no detection answer key (.claude/rules/benchmarks.md).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(REPO, "mcp-servers"))

import lab_manifest  # noqa: E402
import lab_run_assert  # noqa: E402

DEFAULT_OUT_ROOT = os.path.join(REPO, "data", "lab-runs")
KINDS = ("full-run", "direct-call")
STANDARD_NAMES = {"trace_path": "flow_trace.jsonl", "audit_path": "audit.jsonl", "registry_path": "work-registry.json",
                  "case_path": "case-export.json", "stream_path": "stream.jsonl"}
CASE_KEYS = ("id", "capability", "target", "what", "gate", "status", "failures", "reason")
_AGENT_TOOLS = ("Agent", "Task")
_SAFE_NAME = re.compile(r"[^\w.\-:*/]")
_NO_PARENT_FIELD = object()          # an event without the field: attribution unknown, not `main`
_CORE_RUN_KEYS = {"kind", "git_sha", "window", "sessions", "status", "stream", "permission_denials", "manifest_sha256"}


# ---------------------------------------------------------------- safe output location

def _git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=REPO, capture_output=True, text=True, timeout=30)


def _inside(path: str, root: str) -> bool:
    return os.path.commonpath([path, root]) == root


def _check_out_root(out_root: str) -> str:
    """Resolve out_root; if it lies inside the repo it must be git-ignored and hold no tracked file."""
    real = os.path.realpath(out_root)
    repo = os.path.realpath(REPO)
    if not _inside(real, repo):
        return real
    probe = os.path.join(real, "x", "run.json")
    try:
        ignored = _git("check-ignore", "-q", "--", probe).returncode == 0
        tracked = _git("ls-files", "--", real).stdout.strip()
    except (OSError, subprocess.SubprocessError) as e:
        raise ValueError(f"cannot verify {out_root!r} is untracked: {e}") from e
    if tracked:
        raise ValueError(f"refusing to write evidence into a tracked path: {out_root!r}")
    if not ignored:
        raise ValueError(f"refusing to write evidence inside the repo at a path that is not git-ignored: {out_root!r}")
    return real


def _git_sha() -> tuple[str, bool | None]:
    try:
        sha = _git("rev-parse", "--short", "HEAD").stdout.strip() or "nogit"
        dirty = _git("diff", "--quiet", "HEAD").returncode != 0
    except (OSError, subprocess.SubprocessError):
        return "nogit", None
    return sha, dirty


def _make_run_dir(out_root: str, date: str, sha: str) -> str:
    os.makedirs(out_root, mode=0o700, exist_ok=True)
    base = f"{date}-{sha}"
    n = 1
    while True:
        path = os.path.join(out_root, base if n == 1 else f"{base}-{n}")
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            n += 1
            continue
        os.chmod(path, 0o700)                      # mkdir honours the umask; this does not
        return path


class _Dir:
    """Creates files 0600 and subdirectories 0700 regardless of umask; never overwrites."""

    def __init__(self, path: str):
        self.path = path

    def write(self, name: str, text: str) -> None:
        fd = os.open(os.path.join(self.path, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(text)

    def write_json(self, name: str, obj) -> None:
        self.write(name, json.dumps(obj, indent=2, sort_keys=True) + "\n")

    def write_jsonl(self, name: str, rows: list) -> None:
        self.write(name, "".join(json.dumps(r, sort_keys=True) + "\n" for r in rows))


# ---------------------------------------------------------------- stream-json

def _clean(s, limit: int = 200) -> str:
    return _SAFE_NAME.sub("_", str(s))[:limit] or "unknown"


def parse_stream(path: str) -> dict:
    """The facts evidence keeps from a `claude -p --output-format stream-json` transcript: cost, turns, model,
    session ids and the permission denials attributed to an agent. The transcript itself (prompts, tool inputs,
    responses) is never copied. A denied call's agent comes from the assistant message that issued it:
    no parent -> `main`; a parent that is an Agent call -> that call's subagent_type; otherwise `unknown`."""
    out = {"denials": [], "sessions": [], "total_cost_usd": None, "num_turns": None, "model": None,
           "claude_code_version": None, "is_error": None, "subtype": None}
    parent: dict[str, object] = {}
    agent_of: dict[str, str] = {}
    denials = []
    for ev in lab_run_assert.load_jsonl(path):
        t = ev.get("type")
        if isinstance(ev.get("session_id"), str) and ev["session_id"] not in out["sessions"]:
            out["sessions"].append(ev["session_id"])
        if t == "system" and ev.get("subtype") == "init":
            out["model"] = ev.get("model") if isinstance(ev.get("model"), str) else out["model"]
            out["claude_code_version"] = ev.get("claude_code_version") or out["claude_code_version"]
        elif t == "assistant":
            content = (ev.get("message") or {}).get("content")
            for b in content if isinstance(content, list) else []:
                if isinstance(b, dict) and b.get("type") == "tool_use" and isinstance(b.get("id"), str):
                    parent[b["id"]] = ev.get("parent_tool_use_id", _NO_PARENT_FIELD)
                    sub = (b.get("input") or {}).get("subagent_type") if isinstance(b.get("input"), dict) else None
                    if b.get("name") in _AGENT_TOOLS and isinstance(sub, str):
                        agent_of[b["id"]] = _clean(sub, 64)
        elif t == "result":
            for k in ("total_cost_usd", "num_turns", "is_error", "subtype"):
                out[k] = ev.get(k, out[k])
            denials += [d for d in ev.get("permission_denials") or [] if isinstance(d, dict)]
    for d in denials:
        tuid = d.get("tool_use_id")
        if tuid not in parent or parent[tuid] is _NO_PARENT_FIELD:
            agent = "unknown"
        elif parent[tuid] is None:
            agent = "main"
        else:
            agent = agent_of.get(parent[tuid], "unknown")
        out["denials"].append((_clean(d.get("tool_name")), agent))
    return out


def friction_md(denials: list[tuple[str, str]] | None) -> str:
    head = ("# Permission friction\n\nCalls the headless run was denied (stream-json `permission_denials`). "
            "Tool names only; no inputs. A permission rule that appears here costs a real run time.\n\n")
    if denials is None:
        return head + "No stream-json for this run (no denials recorded).\n"
    if not denials:
        return head + "No permission denials.\n"
    counts: dict[tuple[str, str], int] = {}
    for d in denials:
        counts[d] = counts.get(d, 0) + 1
    rows = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
    return head + "| tool | agent | denials |\n|---|---|---|\n" + "".join(
        f"| {t} | {a} | {n} |\n" for (t, a), n in rows)


# ---------------------------------------------------------------- records of the run

def _window_rows(rows: list, w, need_session: bool) -> list:
    return [{k: v for k, v in r.items() if k != "_line"} for r in rows if w.keep(r, need_session=need_session)]


def _case_summary(case: dict) -> dict:
    """Finding id / class / status only: no title, endpoint, evidence, request or response."""
    findings = [{"id": f.get("id"), "vuln_class": f.get("vuln_class"), "status": f.get("status")}
                for f in (case or {}).get("findings") or []]
    by_class: dict[str, dict[str, int]] = {}
    for f in findings:
        by_class.setdefault(str(f["vuln_class"]), {}).setdefault(str(f["status"]), 0)
        by_class[str(f["vuln_class"])][str(f["status"])] += 1
    return {"findings": findings, "by_class": by_class}


def _sha256(path: str) -> str | None:
    try:
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()
    except OSError:
        return None


# ---------------------------------------------------------------- readable summaries

def _a2_by_name(assertions: dict) -> dict:
    return {i["name"]: i for i in (assertions.get("checks", {}).get("A2", {}).get("items") or [])}


def assertions_md(a: dict) -> str:
    lines = [f"# Assertions: {a.get('status', '?')}\n", f"window: {a.get('window')}\n"]
    for key, c in sorted((a.get("checks") or {}).items()):
        lines.append(f"## {key}: {c.get('status')}\n")
        for r in c.get("reasons") or []:
            lines.append(f"- {r}")
        if c.get("misses"):
            lines.append(f"- {len(c['misses'])} capabilities never reached (see assertions.json)")
        if c.get("static_problems"):
            lines += [f"- static: {p}" for p in c["static_problems"]]
        if c.get("exception_problems"):
            lines += [f"- exception: {p}" for p in c["exception_problems"]]
        if key == "A2":
            counts = (c.get("evidence") or {}).get("counts") or {}
            lines.append(f"- classes: {counts}")
        lines.append("")
    return "\n".join(lines) + "\n"


def matrix_md(assertions: dict, manifest: dict) -> str:
    items = _a2_by_name(assertions)
    lines = ["# Class matrix (this run)\n", "Attempted, not found: wiring/coverage only.\n",
             "| class | matrix | result | note |", "|---|---|---|---|"]
    for cls, c in sorted((manifest.get("class_matrix") or {}).items()):
        it = items.get(cls, {})
        note = it.get("reason") or ",".join(it.get("gates") or []) or ",".join(
            (it.get("evidence") or {}).get("missing") or [])
        lines.append(f"| {cls} | {c.get('status') if isinstance(c, dict) else '?'} | {it.get('status', 'no-result')} | "
                     f"{str(note).replace('|', '/')[:120]} |")
    return "\n".join(lines) + "\n"


_TRIAGE_FIELDS = "bucket: \nevidence: \nfix path: \n"


def triage_md(assertions: dict) -> str:
    checks = assertions.get("checks") or {}
    out = ["# Triage (fill in after the run)\n",
           "One bucket per miss: wiring | skipped-decision | lab-gap | limit | env-flake. "
           "`hint` is the asserter's starting point, not a verdict.\n"]
    for key in ("A0", "A3"):
        c = checks.get(key) or {}
        if c.get("status") == "fail":
            out.append(f"## {key}\nhint: {c.get('bucket_hint', '-')}\nreasons: {'; '.join(c.get('reasons') or [])}\n"
                       + _TRIAGE_FIELDS)
    a1 = checks.get("A1") or {}
    if a1.get("misses"):
        out.append(f"## A1 never-used ({len(a1['misses'])})\n" + "".join(
            f"- {m['kind']} {m['name']} (hint: {m.get('bucket_hint', '-')}) -> bucket: \n" for m in a1["misses"]))
    for p in (a1.get("exception_problems") or []) + ((checks.get("A2") or {}).get("static_problems") or []):
        out.append(f"## A1/A2 manifest problem\n{p}\n" + _TRIAGE_FIELDS)
    for it in (checks.get("A2") or {}).get("items") or []:
        if it.get("status") == "not-attempted":
            out.append(f"## A2 / {it['name']}\nhint: {it.get('bucket_hint', '-')}\n" + _TRIAGE_FIELDS)
    for i, it in enumerate((checks.get("A4") or {}).get("items") or [], 1):
        if it.get("status") == "fail":
            out.append(f"## A4 / crawl failure {i} ({it.get('host')})\nhint: {it.get('bucket_hint', '-')}\n"
                       + _TRIAGE_FIELDS)
    if len(out) == 2:
        out.append("No misses.\n")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------- direct-call runs

def _host_of(manifest: dict, target: str) -> str | None:
    for t in manifest.get("targets") or []:
        if t.get("name") == target:
            return str(t.get("host")) if t.get("host") else None
    return None


def _summarise_cases(cases: list[dict], manifest: dict) -> dict:
    out, counts = [], {}
    for c in cases:
        rec = {k: c[k] for k in CASE_KEYS if k in c}
        if isinstance(rec.get("failures"), list):
            rec["failures"] = [str(x)[:200] for x in rec["failures"]]
        rec["host"] = _host_of(manifest, c.get("target", ""))
        if isinstance(c.get("reason"), str):
            rec["reason"] = c["reason"][:300]
        counts[rec.get("status", "?")] = counts.get(rec.get("status", "?"), 0) + 1
        out.append(rec)
    return {"cases": out, "counts": counts}


def cases_md(summary: dict) -> str:
    lines = ["# Direct-call cases\n", f"counts: {summary['counts']}\n", "| case | target | host | status | note |",
             "|---|---|---|---|---|"]
    for c in summary["cases"]:
        note = "; ".join(c.get("failures") or []) or c.get("reason", "")
        lines.append(f"| {c.get('id')} | {c.get('target')} | {c.get('host')} | {c.get('status')} | "
                     f"{note.replace('|', '/')[:160]} |")
    return "\n".join(lines) + "\n"


def _in_times(rows: list, start: float, end: float) -> list:
    return [{k: v for k, v in r.items() if k != "_line"} for r in rows
            if (t := lab_run_assert.parse_ts(r.get("ts"))) is not None and start <= t <= end]


# ---------------------------------------------------------------- the writer

def write_evidence(*, run: dict, manifest: dict, graph, kind: str = "full-run", out_root: str | None = None,
                   sha: str | None = None, trace_path: str = "", audit_path: str = "", registry_path: str = "",
                   case_path: str = "", stream_path: str = "", assertions: dict | None = None,
                   cases: list[dict] | None = None, meta: dict | None = None, na_marks: list | None = None,
                   manifest_path: str = lab_manifest.MANIFEST_PATH) -> str:
    """Write one evidence directory for a recorded run and return its path. See the module docstring."""
    if kind not in KINDS:
        raise ValueError(f"kind must be one of {KINDS}")
    start, end = lab_run_assert.parse_ts(run.get("start")), lab_run_assert.parse_ts(run.get("end"))
    if start is None or end is None or end < start:
        raise ValueError("run needs a valid start <= end")
    root = _check_out_root(out_root or DEFAULT_OUT_ROOT)

    stream = parse_stream(stream_path) if stream_path and os.path.isfile(stream_path) else None
    run = dict(run)
    if kind == "full-run":
        if not run.get("sessions") and stream:
            run["sessions"] = stream["sessions"]
        if stream and not run.get("permission_denials"):
            run["permission_denials"] = [{"tool_name": t} for t, _ in stream["denials"]]
        w = lab_run_assert.RunWindow.from_info(run)          # validates sessions before anything is written
        trace = lab_run_assert.load_jsonl(trace_path) if trace_path else []
        audit = lab_run_assert.load_jsonl(audit_path) if audit_path else []
        registry = lab_run_assert.load_registry(registry_path) if registry_path else {}
        case = lab_run_assert.load_case_export(case_path) if case_path else {"findings": []}
        if assertions is None:
            assertions = lab_run_assert.assert_run(trace=trace, audit=audit, registry=registry, case=case,
                                                   manifest=manifest, graph=graph, run=run, na_marks=na_marks)
        denial_pairs = stream["denials"] if stream else None
    else:
        audit = lab_run_assert.load_jsonl(audit_path) if audit_path else []
        trace, registry, case, w = [], {}, {"findings": []}, None
        denial_pairs = stream["denials"] if stream else None
    if denial_pairs is None and run.get("permission_denials"):
        denial_pairs = [(_clean(d.get("tool_name") if isinstance(d, dict) else d), "unknown")
                        for d in run["permission_denials"]]

    if sha is None:
        sha, dirty = _git_sha()
    else:
        dirty = None
    date = lab_run_assert._iso(end)[:10]
    out = _Dir(_make_run_dir(root, date, sha))

    info = {"kind": kind, "git_sha": sha, "git_dirty": dirty,
            "window": {"start": lab_run_assert._iso(start), "end": lab_run_assert._iso(end)},
            "sessions": sorted(run.get("sessions") or []), "manifest_sha256": _sha256(manifest_path),
            "permission_denials": len(denial_pairs) if denial_pairs is not None else None,
            "files_mode": "0600", "dirs_mode": "0700", "writer": "tests/lab/lab_evidence.py"}
    if stream:
        info["stream"] = {k: stream[k] for k in ("total_cost_usd", "num_turns", "model", "claude_code_version",
                                                 "is_error", "subtype")}
    for k, v in (meta or {}).items():
        if k not in _CORE_RUN_KEYS and isinstance(v, (str, int, float, bool, type(None))):
            info.setdefault(k, v)

    try:
        if kind == "full-run":
            info["status"] = assertions.get("status")
            out.write_json("assertions.json", assertions)
            out.write("assertions.md", assertions_md(assertions))
            out.write("matrix.md", matrix_md(assertions, manifest))
            out.write("triage.md", triage_md(assertions))
            out.write_json("case-summary.json", _case_summary(case))
            out.write_jsonl("flow_trace.jsonl", _window_rows(trace, w, need_session=True))
            out.write_jsonl("audit.jsonl", _window_rows(audit, w, need_session=False))
            out.write_json("work-registry.json", {
                k: v for k, v in registry.items() if isinstance(v, dict)
                and (s := lab_run_assert.parse_ts(v.get("started_at"))) is not None and start <= s <= end})
        else:
            summary = _summarise_cases(cases or [], manifest)
            info["status"] = "fail" if summary["counts"].get("fail") else "pass"
            out.write_json("cases.json", summary)
            out.write("cases.md", cases_md(summary))
            out.write_jsonl("audit.jsonl", _in_times(audit, start, end))
        out.write("permission-friction.md", friction_md(denial_pairs))
        out.write_json("run.json", info)
    except BaseException:
        shutil.rmtree(out.path, ignore_errors=True)      # never leave a half-filled evidence dir
        raise
    return out.path


def write_from_run_dir(run_dir: str, *, out_root: str | None = None, manifest: dict | None = None, graph=None,
                       sha: str | None = None, **kw) -> str:
    """Evidence for a recorded run kept as one directory with the standard file names (run.json,
    flow_trace.jsonl, audit.jsonl, work-registry.json, case-export.json, stream.jsonl). Lab or real."""
    with open(os.path.join(run_dir, "run.json"), encoding="utf-8") as f:
        run = json.load(f)
    paths = {k: os.path.join(run_dir, n) for k, n in STANDARD_NAMES.items() if os.path.exists(os.path.join(run_dir, n))}
    if graph is None:
        import wiring_graph
        graph = wiring_graph.load()
    return write_evidence(run=run, manifest=manifest or lab_manifest.load_raw(), graph=graph, out_root=out_root,
                          sha=sha, **paths, **kw)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Write the evidence directory for one recorded run.")
    ap.add_argument("--run-dir", required=True, help="dir with run.json + flow_trace/audit/work-registry/case-export/stream")
    ap.add_argument("--out-root", default=None, help=f"default {DEFAULT_OUT_ROOT}")
    args = ap.parse_args(argv)
    print(write_from_run_dir(args.run_dir, out_root=args.out_root))
    return 0


if __name__ == "__main__":
    sys.exit(main())
