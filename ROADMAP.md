# ROADMAP.md — HuntMCP direction

This is the single plan file. A new session reads this file, then works on the current step.
Older plans (the CEM thesis, Phase-1 plans, master roadmap, task tracker) are in
[`docs/archive/`](docs/archive/README.md) for history only.

## Goal

HuntMCP finds **real, reportable bugs on programs that pay or respond**, mostly on its own, like a strong human
hunter.

## Thesis (changed 2026-12-17)

**Find first, prove second.** The bottleneck is discovery and coverage, not proof:
- Engagements were stopped early on a sample ("looks secure").
- Whole assets and services were never touched.
- Many findings were low-value noise.

CEM (Counterfactual Evidence Minimization) stays as it is, frozen and verified. It is used only to strengthen a
finding that is already confirmed, never as the main goal.

## How work is split

**Hunt 70 / build 30.** Most time goes into real authorised engagements. Build work comes only from problems
those engagements hit (the friction list), not from new ideas on paper.

## Steps

### Step 0 — Cleanup (done 2026-12-17)
- One plan file (this one). Old plans archived.
- Issue triage. Unbuilt items from the old plans were raised as #245 (role-matrix authz on by default) and #246
  (variant hunt). Research items were parked.
- Rules added: hunt and build in separate sessions, report filter, `SUBMITTED.md`, paid/responsive target
  check.

### Step 1 — Make the agent use what already exists (next)
- A short hunt runbook with fixed steps:
  - **Asset sweep**: acquisitions and brands, internet-exposure search, ports, fingerprint, then known-CVE checks.
  - **Role-topology gate** before authz testing: owner, read-only, zero-permission and a second tenant.
  - **Service × role × verb coverage ledger**, including a revoke-then-retry pass.
  - **Matching skill and writeup lookup** for each technology found.
- "Secure" or "done" may only be claimed for ledger cells that were actually tested.
- Friction fixes so the agent is not blocked mid-hunt: one approval per engagement, scope-hook false
  positives, the Cloudflare stop-and-ask policy.

### Step 2 — Hunt
Real engagements on paid or responsive programs. After each one, record three numbers: ledger coverage,
findings, and findings accepted by the program. The friction list from that engagement becomes the next
build session.

## Standing rules
1. Security controls are product behaviour. Scope, rate limits and human gates for state-changing actions
   are not removed to save time. Friction is reduced by asking once per engagement instead of per request,
   never by dropping the control.
2. CEM methodology and protected benchmarks are not weakened to hit a metric (see
   `.claude/rules/benchmarks.md`).
3. A hunt session does not edit repo code. Problems go into `data/engagements/<target>/friction.md` and are
   fixed in a later build session.
4. Every report needs real impact. Low/info classes are dropped unless the program asks for them, and one
   target gets at most 3 reports, strongest first.
5. A new feature is built only when a real engagement needed it.
