"""Phase B security-review regressions that need no browser."""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers"))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers", "browser-mcp"))
sys.path.insert(0, os.path.join(ROOT, "tests", "fixtures"))

import identity_mail as IM  # noqa: E402
import reset_battery as RB  # noqa: E402
import scope_guard  # noqa: E402
import self_provision as SP  # noqa: E402
from imap_stub import make_mail  # noqa: E402


def _i(**kw):
    base = {"tag": "input", "type": "text", "visible": True}
    base.update(kw)
    return base


def test_mail_links_need_explicit_scope_never_the_loopback_shortcut():
    eng = scope_guard.Engagement(target="app.test", in_scope=["app.test"])
    m = IM.parse_message(make_mail("b@x.test", "a http://127.0.0.1:8080/verify/AbCdEf0123456789xyz "
                                               "b https://app.test/verify?t=AbCdEf0123456789xyz "
                                               "c https://app.test/unsubscribe?t=AbCdEf0123456789xyz"))
    assert SP.in_scope_links([m], eng) == ["https://app.test/verify?t=AbCdEf0123456789xyz"]


def test_used_links_are_never_reopened():
    eng = scope_guard.Engagement(target="app.test", in_scope=["app.test"])
    m = IM.parse_message(make_mail("b@x.test", "https://app.test/join?t=AbCdEf0123456789xyz"))
    assert SP.in_scope_links([m], eng, used={"AbCdEf0123456789xyz"}) == []


def test_reset_form_shape_check():
    assert RB.looks_like_reset_form([_i(type="email", name="email"), _i(type="hidden", name="csrf")])
    assert RB.looks_like_reset_form([_i(name="username")])
    # an invite form with a role select, a settings form with a password, a big form: refused
    assert not RB.looks_like_reset_form([_i(name="invitee", type="email"), _i(tag="select", type="", name="role"),
                                         _i(name="message"), _i(name="team")])
    assert not RB.looks_like_reset_form([_i(type="email", name="email"), _i(type="password", name="pw")])
    assert not RB.looks_like_reset_form([_i(name="title")])
    assert RB._RESET_PATH_RE.search("/forgot-password") and not RB._RESET_PATH_RE.search("/team/invite")


def test_token_strength_flags_reuse_and_shared_prefix():
    a, b = "abcdef0123456789aaaa", "abcdef0123456789bbbb"
    out = RB.token_strength([a, b, a])
    assert any("same reset token was mailed more than once" in x for x in out)
    assert any("share a" in x for x in out)
    assert not any(x.startswith("LEAD") for x in RB.token_strength(["Zx8kQ2mV9pL4tR7wY1nB", "Hq3Jc6Fs0Ud5Ge8Ka2Lo"]))


def test_leaked_to_other_hosts_only():
    tok = "AbCdEf0123456789xyz"
    reqs = [(f"https://app.test/reset?t={tok}", ""), (f"https://cdn.other/p?r={tok}", ""),
            ("https://ads.other/x", f"https://app.test/reset?t={tok}"), ("https://fine.other/y", "")]
    assert RB.leaked_to(reqs, tok, "app.test") == ["cdn.other", "ads.other"]
