# Archived planning documents

These were the planning and tracking documents from Aug–Nov 2026. They are kept for history only.
They are **not** a source of truth any more. Current direction lives in [`/ROADMAP.md`](../../ROADMAP.md).

| File | What it was |
|---|---|
| `XYZ.md` | Counterfactual Evidence Minimization (CEM) thesis and the 5-phase plan built around it |
| `PHASE1-PLAN.md` | Phase-1 CEM vertical-slice spec |
| `PHASE1-EXECUTION-PLAN.md` | Phase-1 task-by-task plan and acceptance gates (finished 2026-09-11, CEM frozen) |
| `MASTER-ROADMAP-FINAL-v3.md` | Reconciled master roadmap (S/P2–P5 work packages) |
| `IMPLEMENTATION-TASK-TRACKER.md` | Per-item status for the master roadmap |
| `INTELLIGENCE-ALLOCATION-MEMO.md` | Research memo on model/cost allocation (design only) |

Code comments that cite these files by name (for example `IMPLEMENTATION-TASK-TRACKER.md`) now refer to the
copies in this folder.

## Why they were archived (2026-12-17)

The old thesis was "HuntMCP is a proof engine, not a discovery engine". Real engagement results showed the
opposite: the bottleneck was finding and covering the attack surface, not proving bugs. The roadmap now puts
discovery coverage first and uses CEM only to strengthen a confirmed finding.

## What was still unbuilt, and what happened to it

| Item | Decision |
|---|---|
| P3-VALAUTHZ (role-matrix / two-step authz replay) | Built but flag-gated off. Tracked in #245 (turn on and use) |
| P5-VARIANT (variant discovery) | Simple version tracked in #246 |
| C3 (delta re-validation, patch-bypass retest) | Covered by #177 (retest agent) |
| P3-SCHEMA benchmark gate, C1b research manifest | Not pursued. Tools exist (`schemathesis-mcp`, `research_manifest.py`); the academic promotion gates are dropped |
| P5 allocation program (A0, A1, ALLOC, T1, AMORT, XTARGET, ANTIANCHOR, ROUTER) | Not pursued. Research with no effect on finding bugs |
| P4-VALCOND, PHASE1 I1, P5-TOOLKIT growth | Not pursued now. Revisit only if a hunt shows the need |
| ROADMAP "Phase 2: XBOW-class discovery breadth" | Never started. It is now the main direction in `/ROADMAP.md` |
