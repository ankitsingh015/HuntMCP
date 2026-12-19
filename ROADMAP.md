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

## Steps

### Step 0 — Cleanup (done 2026-12-17)
- One plan file (this one). Old plans archived.
- Issue triage. Unbuilt items from the old plans were raised as #245 (role-matrix authz on by default) and #246
  (variant hunt). Research items were parked.
- Rules added: hunt and build in separate sessions, report filter, `SUBMITTED.md`, paid/responsive target
  check.

### Step 1 — Make the agent use what already exists (partly done 2026-12-18)
- A short hunt runbook with fixed steps:
  - **Asset sweep**: acquisitions and brands, internet-exposure search, ports, fingerprint, then known-CVE checks.
  - **Role-topology gate** before authz testing: owner, read-only, zero-permission and a second tenant.
  - **Service × role × verb coverage ledger**, including a revoke-then-retry pass.
  - **Matching skill and writeup lookup** for each technology found.
- "Secure" or "done" may only be claimed for ledger cells that were actually tested.
- Friction fixes so the agent is not blocked mid-hunt: one approval per engagement, scope-hook false
  positives, the Cloudflare stop-and-ask policy.
- Done: the runbook and coverage ledger (PR #251). The friction fixes were not done; they moved to Step 2,
  Batch 3.

### Step 2 — Pre-hunt fixes (2026-12-19) (current)
Fixes from the 2026-12-19 review, in this order. One item per session. Details, codes and the reasons
for the order are in the private file `docs/private/final-order-2026-12-19.md` (not in git).
**Time box:** if this step is not done by **2027-01-05**, hunt anyway with what works.

- **Phase 0 — setup:** C3 merged (#255); hexbrain writeups gitignored; merged branches deleted; this
  ROADMAP update; target scorecard and the first hunt target picked.
- **Batch 1 — clean data, then a baseline:** tests and lab runs never touch the real active engagement
  or a real engagement folder; then one baseline lab run with no code changes.
- **Batch 2 — discovery depth (top priority):** a short hunt brief instead of the full build context; a
  core tool set by default, the rest on demand (#179); a scoped `send_as` tool for hand-written
  authenticated requests (#231); core tools mark ledger cells themselves; every confirmed low/info goes
  to the chainer; then re-run the lab and compare with the baseline. Not better → stop and rethink.
- **Batch 3 — nothing blocks mid-hunt:** small tool bugs (#218, ws-rpc `call_ddp_method` crash, #229);
  one approval per engagement (#213, #222); third-party bot challenge pauses and asks (#204).
- **Batch 4 — logged-in surface:** role-matrix authz on by default (#245) and a day-1 mailbox check
  (#230); #209, #210, #234 and #217 only if the first target needs them.
- **Batch 5 — outcome side:** submissions ledger with replies, bounty-shape report template, the real
  report path, the 48-hour rule, the right channel.
- **Batch 6 — dress rehearsal:** a full lab run against pass criteria written before the run. Pass → hunt.

### Step 3 — Hunt
Starts when Step 2 passes, or on 2027-01-05 at the latest. First target: the one picked in Phase 0, plus
re-checking old open leads.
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
4. Every report needs real impact. Low/info findings are kept as chain material for a High/Critical, and
   are reported alone only if the program asks for that class. One target gets at most 3 reports,
   strongest first.
5. Entry rule for build work: a build item must cite a ROADMAP step or a line in some
   `data/engagements/<target>/friction.md`. Only one build item is in flight at a time.
6. Each merge updates the matching step status in this file.

## Later, after hunting is steady
Not started before hunting is steady. Each needs its own discuss-first session.
- Parked enhancement issues: #171–#190, #196, #224.
- From the private ideas file (`docs/private/next-level-roadmap.md`, which has the full design):
  - **Authorization depth**
    - Causal authorization fingerprint: per endpoint, drop or swap one auth ingredient at a time
      (cookie, bearer, tenant header, object id, CSRF token, role claim) between identities to learn
      what the server really checks.
    - A/B IDOR orchestrator: account A creates objects, account B probes them, and a validator
      confirms before anything becomes a finding.
    - Action transplant: find actions the low role's UI hides and run them in the low role's own
      browser, so the app's code builds valid tokens and signatures.
    - BaaS RLS matrix: test every Supabase/Firebase table, bucket and RPC as anonymous and as each
      identity.
  - **Differential, race and workflow**
    - Differential oracle battery: parser differentials, Unicode variants, ORM filter operators,
      error polyglots, ETag/length side channels.
    - Single-packet HTTP/2 races (h2spacex) for limit overruns, on own objects only.
    - Workflow state learning (AALpy): learn flows like cart → coupon → pay, then test skipped,
      reordered or replayed steps.
  - **Planner, continuous and AI-native**
    - Capability planner: aim for goals such as "read another tenant's data", and when one route is
      blocked, try other primitives that give the same capability.
    - Negative-day watch: diff JS bundles, source maps and changelogs over time, and hunt variants of
      silent fixes.
    - AI-feature testing: indirect prompt injection through user fields, with success rates measured
      over repeated runs.
    - Continuous learning: each engagement's outcome updates lessons and negative knowledge.
  - **Big-tech track** (Google / Microsoft cloud and identity programs)
    - Our own multi-tenant lab (own GCP orgs and Entra tenants only).
    - Spec-driven API authz matrix from Google Discovery docs and MS Graph metadata.
    - Cloud IAM reasoning graph.
    - Identity-linking tests for Entra/Google.
    - Long-running research mode.
    - Per-program rules gate enforced in code.
