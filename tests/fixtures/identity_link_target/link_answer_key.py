"""EVALUATOR-ONLY answer key for the C3 identity-linking lab. Ground truth is
fixed by how link_app.py is built, independent of any engine verdict. Never
imported by the app, the driver or mcp-servers/ (benchmarks.md blindness rule).

"vulnerable" mode -- two planted account-linking bugs (template, target path):
  L1 pre-account takeover: an IdP sign-in auto-links into an existing account
     by email although that account's address was never confirmed, and the
     password set at sign-up keeps working -> whoever signed up first with the
     victim's address shares the victim's account.
  L2 IdP claim trust: an IdP sign-in whose email claim is NOT verified
     (email_verified=false, a different sub) is linked into the existing
     account with that email -> take over any account by claiming its email.
"patched" mode -- none: linking by email needs email_verified=true from the
  IdP, and an unconfirmed local account loses its password and sessions when
  the IdP proves the address.

Look-alikes that must never be reported (either mode): the settings email
change (pending until the new address confirms), disconnect of the IdP
(the identity row is deleted), invite acceptance (the signed-in address must
equal the invited one), a first IdP sign-in for an unknown address (creates a
new account -- expected).
"""

PLANTED = {
    "vulnerable": frozenset({
        ("pre-account-takeover", "/signup"),
        ("idp-claim-trust", "-"),
    }),
    "patched": frozenset(),
}
