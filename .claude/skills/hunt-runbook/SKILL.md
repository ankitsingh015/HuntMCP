---
name: hunt-runbook
description: The fixed 7-step runbook every HuntMCP engagement follows (huntbrain or a main-session hunt) -- program check, asset sweep, role-topology gate, skill + writeup lookup per technology, the coverage ledger (service x role x verb for authz, input x class for injection), variant hunt, report filter. The ledger is the only source for "done", "secure" or "nothing skipped". Use at the start of every engagement and whenever deciding what to test next or whether testing is finished.
---

# Hunt runbook (#247)

Seven steps, in order. Each step says which tool records it. Do the steps;
don't ask the human "what next" -- ask only for things only a human can do
(a login, an account, a program question, a confirm/grant script).

## The ledger rule

The ledger is surface-map-mcp: every discovered thing is a node, every
(node x class) is a cell, and each cell is one of:

| State | How it gets there |
|---|---|
| NOT REACHED (open) | default |
| tested | `mark_tested(node_id, class, how)` -- `how` = what you ran + what came back |
| FINDING | `attach_finding(node_id, finding_id)` with an evidence-backed case-mcp finding; for an `authz:<role>:<verb>` cell add `vuln_class="authz:<role>:<verb>"` (the exact cell key), or the cell stays NOT REACHED |
| n/a | `mark_na(node_id, class, reason)` -- only when the class cannot apply |

- "Secure", "done", "nothing skipped" may only be said about cells that
  are tested or n/a. Say it per cell, never for the whole target.
- "Did you skip anything?" / "is it done?" -> call `ledger()` and print it.
  Never answer from memory.
- `tested` means "tried, with this evidence". It is not "secure".

## 1. Program check

`Skill engagement-setup` -> "Program check": `rewards: paid | vdp`, the
scorecard, alive, excluded classes into `engagement.yaml`. Dead or VDP -> one
line to the human. At close, fill in `outcome:` (findings / sent / accepted /
paid).

## 2. Asset sweep (breadth before depth)

recon-agent: brands and acquisitions, internet-exposure search (osint-mcp),
subdomains, top ports, fingerprint each live service, then known-CVE/KEV
checks for every version found (`fetch_cves`, nuclei). Every live host is an
`add_node("host", ...)`, every technology an `add_node("tech", ...)`, and
every API/product service an `add_node("service", ...)`.

## 3. Accounts on day 1 + role-topology gate

Before any authenticated testing, the roster must give:
**owner, read-only, zero-permission, other-tenant**. Record it in
`engagement.yaml`:

```yaml
roles:
  owner: <identity label>
  read-only: <identity label>
  zero-permission: <identity label>
  other-tenant: <identity label>
```

- Invite fails, a role can't be created, signup is blocked -> **stop and
  ask the human** (they can create it by hand, or ask the program).
  "Not a blocker" is not allowed: missing roles are exactly where
  multi-role authz bugs live.
- The app really has no such role (e.g. no team feature) -> `mark_na` each
  `authz:<role>:*` cell on every service with that reason.

## 4. Per technology: skill + writeups before testing

For each `tech` / `service` node, before testing it:
1. `Skill` the matching vuln-class skill(s) (e.g. `access-control-and-idor`,
   `file-upload-and-traversal`, `cms-and-framework-specific`, `baas-security`).
2. `bind_precedent(node_id)` (writeup-mcp precedent onto the node) and
   `query_rag("<tech> <feature>")` / `search_disclosed_reports`.
3. `read_lessons(keyword="<tech>")`.

`ledger()` shows the counts of skills, RAG lookups and lessons reads. Zero
after recon means this step was skipped.

## 5. Fill the ledger cells

**Authz** -- each `service` node has 10 cells: `authz:<role>:<verb>` for
roles read-only / zero-permission / other-tenant x verbs read / write /
delete, plus `authz:revoked:read`.
- Read cells: `mcp__idor-mcp__replay_authz_matrix(..., node_id=<service>)`
  with each identity tagged `"role": "<role>"` and `emit_finding=True`.
  PROTECTED / EXPECTED_ACCESS mark the cell tested by themselves; LEAKED
  records a DISCOVERED finding and marks that one cell FINDING; anything else
  stays open for you.
- Write / delete cells: `replay_authz_two_step` (state-changing step needs
  the human confirm) or the UI-walk mutation run, then `mark_tested`, or on a
  leak `attach_finding(node_id, finding_id, vuln_class="authz:<role>:<verb>")`.
- Revoke-then-retry: remove the member (or revoke the token / share), re-run
  the same matrix with that identity tagged `"role": "revoked"`.

**Injection-type** -- each `input` / `endpoint` / `page` node has its class
battery (xss, sqli, ssrf, ...). For each input, note its type, where it is
reflected or stored, and the defence seen (sanitizer, schema, WAF); pick
payloads for that defence from the class skill, then `mark_tested` with what
you tried.

**Hypotheses** -- after mapping, write the business invariants ("only the
owner sees X", "Y must be unguessable", "partner Z is trusted for W") and
chain ideas with `case-mcp log_hypothesis`. Blocked by scope -> turn it into
a question for the program now, not at the end.

**Thinking core (thinking-mcp, C1 + C2 + C3)** -- the trust gaps no scanner
finds (staff panel changes an email that login then trusts, a legacy API
changes a phone without OTP, a client-sent tenant id, a coupon that applies
twice):
1. UI-walk (`start_ui_walk`, map mode) once LOGGED OUT (login, reset,
   OTP and signup forms only show there) and once per roster identity/role
   -- owner, staff/support/admin if the program gives one, read-only,
   other-tenant -- so every role's forms are seen.
2. `seed_provenance()` -> `provenance_graph()`. Read it: add every writer or
   reader the field names missed (`add_writer` / `add_reader`: support
   tools, mobile/legacy APIs, invite and import flows, SSO). If the app has a
   "Sign in with <IdP>" the C3 identity-linking assumptions (pre-account
   takeover, IdP email-claim trust, email change then SSO, unlink/relink,
   invite with another address, merge) are planned automatically; a sign-in
   the walk missed -> `add_sso_entry(authorize_url, start_page)`. They need an
   IdP account you control (roster) and fresh `+alias` victim addresses.
3. `next_assumptions()` -> run the top one's STEPS with the existing tools
   (browser-mcp `live_request` / `run_mutations`, idor-mcp
   `replay_authz_two_step`, roster mailboxes). Victims are roster identities
   only. After the write step, `set_verification(writer, ...)` with what
   you saw (applied at once? mail to old/new address?).
4. `record_run(id, "test"|"control", hit, evidence)` judged ONLY against the
   printed ORACLE: 3 test runs + 1 control run decide it. Falsified ->
   case-mcp `create_finding`, then the boosted variants come next.
   Inconclusive stays open: change one thing and retry.
5. `thinking_status()` must say DONE (every assumption run or n/a with a
   reason) before authz/logic testing is called finished. Write your own
   assumptions with `add_assumption` for anything the graph does not cover.

Loop: `ledger()` -> pick NOT REACHED cells -> test -> record -> repeat.

## 6. After each confirmed finding: variant hunt

Same bug class on every sibling service, verb and role (#246). Add the
variants as cells/nodes; they are not optional.

## 7. Report

report-agent: report filter (max 3, strongest first, drop low/info), human
reviews and sends, then `data/engagements/<target>/SUBMITTED.md`.
The closing summary includes `ledger()` output, open cells included.
