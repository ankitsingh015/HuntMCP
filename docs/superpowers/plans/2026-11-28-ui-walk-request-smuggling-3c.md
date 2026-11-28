# UI-walk request mutation — Part 3c (timing-only request smuggling) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans (inline). Steps use checkbox (`- [ ]`) syntax.

**Goal:** Detect CL.TE / TE.CL HTTP/1.1 request-smuggling *timing* signals on the in-scope hosts of a UI-walk's recorded requests, emitting a `smuggling-candidate` lead for exploit-agent. Detection only: no desync of other users' traffic, nothing beyond a stalled-vs-normal timing delta.

**Architecture:** One new module `mcp-servers/browser-mcp/mutation_smuggle.py` holds (a) pure logic — raw probe builders, TE obfuscation list, timing classification (`classify`), the probe ladder (`detect`) with an injectable sender — and (b) a stdlib `socket`/`ssl` sender (`send_raw`) that opens a fresh connection per probe and closes it. `mutation_runner.run()` gets a post-step `Runner.run_smuggling()` that applies the gates (grant, scope, payment host, cumulative cap, budget_guard, per-run cap, block signals) and records the candidate. `server.run_mutations` gets one opt-in flag `smuggling: bool = False`.

**Spec:** `docs/superpowers/specs/2026-11-25-ui-walk-request-mutation-design.md`, section "3c" + decisions 3 and 8. Not redesigned.

## Global constraints

- No new dependency (stdlib only); browser never sends probes.
- Gate = same `ui_walk_grant.grant_allows(grant, host)` (`canary_submit: true`); no new grant field; `ui_walk_grant.py` untouched.
- Hosts: in-scope (`scope_check`), not payment hosts, taken from recorded requests' hosts only, at most 3 per run, never changed. Port/scheme as recorded. TLS verified (default context; failure = inconclusive, never disabled).
- One fresh connection per probe, `Connection: close`, closed after; exactly one request written per connection. No cookies/Authorization/session data in probes (unauthenticated `POST /`).
- Order: CL.TE (plain, then TE-obfuscation variants) first; TE.CL only if every CL.TE probe was **negative** (an *inconclusive* CL.TE blocks TE.CL, because a TE.CL probe on a CL.TE stack can poison the next request).
- Each probe (baseline, probe, replicate) is one send: `budget_guard` per send (`browser_confirm._enforce_budget`), counted in the cumulative per-walk cap (`SendCounter.try_take`, non-restore), and in the per-run `max_sent`. Cap or budget exhausted → stop, status says why.
- Evidence = timings (baseline vs probe vs replicate) + probe type; verdicts `positive` / `negative` / `inconclusive` (distinct). Positive needs the replicate to stall too; first stall but replicate fast = inconclusive. Slow baseline = inconclusive.
- Never `rm`. Never stage `data/writeups/hexbrain-*` or `oom`. Commit/PR only on user's OK, no attribution lines. Branch `feat/ui-walk-request-smuggling-3c`.

## Plan-level decisions (builder calls)

1. **Opt-in `smuggling=False`** on `run_mutations` (grant still required): smuggling probes against infra are a different risk class than parameter mutations, so a normal run never does them implicitly. (Spec lists no tool-signature change; this is additive.)
2. Stall threshold `STALL_S=5.0`, socket read timeout `TIMEOUT_S=8.0` (module constants, overridable per call for tests). Stall = no complete response before the timeout, or response/close arriving at ≥ `STALL_S`. Baseline must answer in `< STALL_S/2`.
3. Probe path is `/` (POST, tiny body, no credentials) — never a recorded path, so no application state is touched.
4. TE obfuscations: `Transfer-Encoding : chunked` (space before colon), `Transfer-Encoding: xchunked`, tab-prefixed value, duplicate TE (`chunked` + `identity`).

## File structure

| File | Change |
|---|---|
| `mcp-servers/browser-mcp/mutation_smuggle.py` | create: probes, classify, `detect`, `send_raw`, `candidate` |
| `mcp-servers/browser-mcp/mutation_runner.py` | `Runner.run_smuggling`, `run(smuggling=…)`, honest-limit line, result key `smuggling` |
| `mcp-servers/browser-mcp/server.py` | `run_mutations(smuggling=False)` + docstring; `_format_mutations` shows smuggling block |
| `tests/fixtures/ui_walk_target/smuggle_server.py` | create: raw-socket front/back simulation (vulnerable CL.TE, TE.CL, obf CL.TE, patched, slow, flaky) |
| `tests/test_mutation_smuggle_logic.py`, `test_mutation_smuggle_sender.py`, `test_mutation_smuggle_runner.py` | create |
| `.claude/agents/exploit-agent.md`, `huntbrain.md`, `CLAUDE.md`, `tests/test_ui_walk_agent_wiring.py`, `tests/test_mutation_tools.py` | docs + wiring tests |

## Tasks

### Task 1: Fixture `smuggle_server.py`
Threaded TCP server simulating a front/back pair by header-recognition predicates: front frames the body by TE or CL, back re-frames the forwarded bytes; if the back needs more bytes than were forwarded it stalls (waits for client close / 30 s). Modes: `cl_te` (front CL-only, back TE), `te_cl` (front TE, back CL-only), `cl_te_obf` (front recognises only exact `Transfer-Encoding: chunked`, back lenient), `patched` (400 on CL+TE), `slow` (every response delayed), `flaky` (first stall only). Records per connection: request count, raw header names, whether `Connection: close`, arrival order of probe kinds.
Tests (`test_mutation_smuggle_sender.py`, fixture-level): each mode's expected stall/fast behaviour using raw probes; fixture sees ≤1 request per connection.

### Task 2: Pure logic (`mutation_smuggle.py` part 1)
`build_probe(kind, variant, host) -> bytes`, `build_baseline(host)`, `TE_VARIANTS`, `classify(baseline_s, probe_s, stalled, *, stall_s)`, `detect(send, host, *, stall_s, take) -> Result` (ladder + replicate + TE.CL-only-if-CL.TE-negative), `candidate(result)`.
Tests: `test_probe_bytes_cl_te_shape`, `test_probe_never_carries_cookie_or_auth`, `test_te_obfuscation_variants_are_distinct`, `test_classify_*` (positive/negative/inconclusive-slow-baseline), `test_detect_positive_needs_replicate`, `test_detect_first_stall_replicate_fast_is_inconclusive`, `test_te_cl_not_run_when_cl_te_positive`, `test_te_cl_not_run_when_cl_te_inconclusive`, `test_te_cl_runs_when_cl_te_negative`, `test_detect_stops_when_take_refuses`, `test_candidate_evidence_has_timings_only`.

### Task 3: Sender (`send_raw`)
stdlib; one connection, write, read until first response bytes/close/timeout; returns `(elapsed_s, outcome, status|None)` with outcome `response|timeout|closed|error`; no reuse; closes in `finally`; TLS via `ssl.create_default_context()`.
Tests against the fixture: response fast on patched, timeout on `cl_te`; connection closed after each call (fixture sees EOF); TLS cert failure → `error` outcome (self-signed local TLS server).

### Task 4: Runner integration
`Runner.run_smuggling(hosts)` — hosts from recorded entries (distinct, ≤3, in-scope, non-payment), grant required, `_take` + `_budget` + `max_sent` for each send, block-signal (429 / WAF-looking response) stops the host; result `res["smuggling"] = {"enabled", "hosts":[{host, verdict, probe, timings, why_not}], "candidates"}` and candidates appended to `res["candidates"]` as type `smuggling-candidate`. Without grant: held with `why_not "needs grant"`, zero sockets opened.
Tests (browser-free: runner method driven directly with an injected sender where possible + one black-box against the fixture): `test_no_grant_opens_no_socket`, `test_out_of_scope_host_never_probed`, `test_payment_host_never_probed`, `test_max_three_hosts`, `test_cap_stops_probes_and_reports`, `test_budget_exhausted_stops`, `test_vulnerable_fixture_candidate_patched_none`, `test_slow_server_inconclusive_not_negative_not_candidate`.

### Task 5: Tool + docs
`run_mutations(…, smuggling=False)`, docstring, `_format_mutations` shows smuggling verdicts (quarantined, provenance last). exploit-agent/huntbrain/CLAUDE.md lines. Tests: `test_run_mutations_has_smuggling_flag`, `test_agent_prompts_mention_smuggling_candidate`.

### Task 6: Verify + review + runtime proof
Focused + `-k "mutation or ui_walk"` + full suite + ruff + py_compile. `/code-review` AND `/security-review`, fix test-first. Runtime proof only after asking the user (switch to `ui-walk-proof.localhost`, restart browser-mcp, real `mcp__browser-mcp__run_mutations(smuggling=True)` against the fixture smuggle server, then patched, switch back to bentley.com). Ask about commit/PR.

## Review focus
1. TE.CL ever sent after a positive/inconclusive CL.TE. 2. Any connection written to twice or reused. 3. Probe to a host not in recorded requests / out of scope / payment host. 4. Probe run without grant or beyond the cap/budget. 5. Timeout treated as negative or as positive without a replicate. 6. Cookies/Authorization/session data on the wire.
