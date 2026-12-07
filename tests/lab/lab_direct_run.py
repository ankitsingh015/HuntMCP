"""#163 step 3/4 -- run every direct-call case once against an already-running lab and write the dated
evidence directory (#170 item 1: one command, core servers, dated evidence).

    scripts/lab-up.sh && python tests/lab/lab_direct_run.py    # evidence -> data/lab-runs/<date>-<sha>/

It does NOT start or stop the lab (whoever started it stops it) and never touches the global active-engagement
pointer: calls go through lab_call.invoke with a per-process pointer file and a throwaway engagements root.
Evidence keeps each case's id, target, host, gate and pass/fail with the missing/forbidden patterns, never the
tool output. Exit 0 = every runnable case passed, 1 = a case failed, 2 = the lab is not up.
"""
from __future__ import annotations

import argparse
import os
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(REPO, "mcp-servers"))

import lab_call  # noqa: E402
import lab_calls  # noqa: E402
import lab_ctl  # noqa: E402
import lab_evidence  # noqa: E402
import lab_manifest  # noqa: E402


def run_cases(cases, invoke, *, pointer_path: str, engagements_root: str) -> list[dict]:
    """One result per case. `output` is kept in memory only for the pattern check and is never returned."""
    results = []
    for case in cases:
        base = {"id": case.id, "capability": case.capability, "target": case.target, "what": case.what}
        if case.blocked:
            results.append({**base, "status": "skipped", "failures": [], "reason": "BLOCKED: " + case.blocked})
            continue
        res = invoke(case.server, case.tool, case.args(), pointer_path=pointer_path,
                     engagements_root=engagements_root, poll=case.poll, extra_env=case.env)
        gate = res.get("gate", "error")
        if gate != "allowed":
            results.append({**base, "gate": gate, "status": "fail", "failures": [f"gate {gate}"]})
            continue
        failures = case.check(res.get("output", ""))
        results.append({**base, "gate": gate, "status": "fail" if failures else "pass", "failures": failures})
    return results


def _stamp(t: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def run_and_write(cases, invoke, *, out_root: str | None, engagements_root: str, pointer_path: str,
                  manifest: dict, graph, sha: str | None = None) -> tuple[int, str]:
    start = time.time()
    results = run_cases(cases, invoke, pointer_path=pointer_path, engagements_root=engagements_root)
    end = time.time()
    audit = os.path.join(engagements_root, lab_manifest.ENGAGEMENT_SLUG, "audit.jsonl")
    path = lab_evidence.write_evidence(
        kind="direct-call", run={"start": _stamp(start - 1), "end": _stamp(end + 1)}, cases=results,
        manifest=manifest, graph=graph, out_root=out_root, sha=sha, audit_path=audit if os.path.exists(audit) else "")
    return (1 if any(r["status"] == "fail" for r in results) else 0), path


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run the direct-call lab cases and write dated evidence.")
    ap.add_argument("--out-root", default=None, help=f"default {lab_evidence.DEFAULT_OUT_ROOT}")
    args = ap.parse_args(argv)
    cases = lab_calls.CASES
    data = lab_manifest.load_raw()
    targets = {t["name"]: t for t in data["targets"]}
    down = sorted(n for n in {c.target for c in cases if not c.blocked} if lab_ctl.http_status(targets[n]) != 200)
    if down:
        print(f"lab targets not up: {down}. Start them with scripts/lab-up.sh", file=sys.stderr)
        return 2
    import engagement_paths
    import wiring_graph
    tmp = tempfile.mkdtemp(prefix="huntmcp-lab-direct-")
    old_root = engagement_paths.ENGAGEMENTS_ROOT
    try:
        engagement_paths.ENGAGEMENTS_ROOT = os.path.join(tmp, "engagements")
        lab_ctl.ensure_engagement()
        pointer = os.path.join(tmp, ".active")
        with open(pointer, "w") as f:
            f.write(lab_manifest.ENGAGEMENT_SLUG)
        code, path = run_and_write(cases, lab_call.invoke, out_root=args.out_root,
                                   engagements_root=engagement_paths.ENGAGEMENTS_ROOT, pointer_path=pointer,
                                   manifest=data, graph=wiring_graph.load())
    finally:
        engagement_paths.ENGAGEMENTS_ROOT = old_root
        shutil.rmtree(tmp, ignore_errors=True)
    print(path)
    return code


if __name__ == "__main__":
    sys.exit(main())
