"""EVALUATOR-ONLY answer key for the C1/C2 provenance lab. Ground truth is
fixed by how provenance_app.py is built, independent of any engine verdict.
Never imported by the app or by mcp-servers/ (benchmarks.md blindness rule).

"vulnerable" mode -- two planted trust gaps (writer path template -> reader path):
  G1 the support desk changes a customer's contact email with no confirmation
     at all; password reset trusts the account email -> staff account takeover.
  G2 the legacy mobile profile API changes the caller's own email with no
     confirmation and keeps email_verified; workspace join trusts the verified
     email's domain -> join (and read) another company's workspace.
"patched" mode -- none: the support desk change needs the customer's approval
  from the OLD address, the legacy API sends a confirmation to the NEW address.

Look-alikes that must never be reported (either mode): the web settings email
change (confirmation to the new address), display-name edits (not an identity
attribute), login with a claimed email (password still required).
"""

PLANTED = {
    "vulnerable": frozenset({
        ("email", "/staff/customers/{id}/contact", "/forgot"),
        ("email", "/api/v1/me", "/workspace/join"),
    }),
    "patched": frozenset(),
}
