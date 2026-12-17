"""B1 smart form filler -- pure value logic."""

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers", "browser-mcp"))

import form_fill_logic as F  # noqa: E402

CTX = {"canary": "hmc1a2b3c4d", "email": "base+b@mail.test"}


def _i(**kw):
    base = {"tag": "input", "type": "text", "visible": True}
    base.update(kw)
    return base


def test_kinds():
    assert F.kind_of(_i(type="hidden")) == "skip"
    assert F.kind_of(_i(type="password")) == "password"
    assert F.kind_of(_i(name="otp")) == "otp"
    assert F.kind_of(_i(autocomplete="one-time-code")) == "otp"
    assert F.kind_of(_i(name="g-recaptcha-response")) == "skip"
    assert F.kind_of(_i(disabled=True)) == "skip"
    assert F.kind_of(_i(visible=False)) == "skip"
    assert F.kind_of(_i(type="search")) == "skip"
    assert F.kind_of(_i(tag="select", type="")) == "select"
    assert F.kind_of(_i(type="checkbox")) == "checkbox"
    assert F.kind_of(_i(name="company")) == "value"


def test_email_uses_identity_address():
    assert F.pick_value(_i(type="email", required=True), CTX) == "base+b@mail.test"
    assert F.pick_value(_i(name="email"), CTX) == "base+b@mail.test"


def test_semantic_values_and_canary():
    assert F.pick_value(_i(name="first_name"), CTX) == "Hunt"
    assert F.pick_value(_i(label="Last name"), CTX) == "Tester"
    assert "hmc1a2b3c4d" in F.pick_value(_i(name="company"), CTX)
    assert F.pick_value(_i(name="username"), CTX) == "hmc1a2b3c4d"
    assert F.pick_value(_i(tag="textarea", type=""), CTX).endswith("hmc1a2b3c4d")


def test_b3_free_text_fields_try_the_canary_value_first():
    # display name / street: the canary-bearing value first, the plain one on a retry
    assert F.pick_value(_i(name="display_name"), CTX) == "Hunt Tester hmc1a2b3c4d"
    assert F.pick_value(_i(name="display_name"), CTX, attempt=1) == "Hunt Tester"
    assert F.pick_value(_i(name="street"), CTX) == "1 Test Street hmc1a2b3c4d"


def test_pattern_and_lengths():
    v = F.pick_value(_i(name="phone", type="tel", pattern=r"[0-9]{10}"), CTX)
    assert re.fullmatch(r"[0-9]{10}", v)
    assert F.pick_value(_i(name="zip", pattern=r"[A-Z]{1,2}[0-9][A-Z0-9]? ?[0-9][A-Z]{2}"), CTX) == "SW1A 1AA"
    v = F.pick_value(_i(name="nick", minlength=20), CTX)
    assert len(v) >= 20
    v = F.pick_value(_i(name="code_name", maxlength=4), CTX)
    assert len(v) <= 4


def test_number_constraints():
    assert F.pick_value(_i(type="number", min="18", max="99"), CTX) == "18"
    assert F.pick_value(_i(type="number", min="5", step="5"), CTX) == "5"
    v = F.pick_value(_i(type="number", max="0"), CTX)
    assert float(v) <= 0


def test_date_bounds():
    assert F.pick_value(_i(type="date"), CTX) == "1990-01-15"
    assert F.pick_value(_i(type="date", min="2025-01-01"), CTX) == "2025-01-01"


def test_retry_uses_next_candidate():
    info = _i(name="phone", type="tel")
    first, second = F.pick_value(info, CTX, 0), F.pick_value(info, CTX, 1)
    assert first != second


def test_validation_message_min_length_hint():
    v = F.pick_value(_i(name="nickname", message="Must be at least 15 characters"), CTX)
    assert len(v) >= 15


def test_unsatisfiable_pattern_gives_none():
    assert F.pick_value(_i(name="weird", pattern=r"ZZZ[0-9]{40}"), CTX) is None


def test_select_options():
    opts = [{"v": "", "t": "Choose"}, {"v": "x", "t": "X", "d": True}, {"v": "a", "t": "A"}, {"v": "b", "t": "B"}]
    assert F.pick_option(opts) == "a"
    assert F.pick_option(opts, 1) == "b"
    assert F.pick_option([{"v": ""}]) is None


def test_overrides():
    assert F.match_override(_i(name="invitee"), {"Invitee": "x@y"}) == (True, "x@y")
    assert F.match_override(_i(type="email", name="addr"), {"email": "b@y"}) == (True, "b@y")
    assert F.match_override(_i(name="other"), {"email": "b@y"}) == (False, "")


def test_signature_ignores_skipped():
    a = [_i(name="email", type="email"), _i(type="hidden", name="csrf")]
    b = [_i(name="email", type="email")]
    assert F.signature(a) == F.signature(b)
    assert F.signature(a) != F.signature([_i(name="code")])


def test_url_fields_use_the_canary_oob_domain_when_a_listener_is_up():
    ctx = {**CTX, "oob_domain": "abc123.oast.fun"}
    assert F.pick_value(_i(type="url"), ctx) == "https://hmc1a2b3c4d.abc123.oast.fun/"
    assert F.pick_value(_i(name="website"), ctx) == "https://hmc1a2b3c4d.abc123.oast.fun/"
    # no listener: the harmless example.com form, unchanged
    assert F.pick_value(_i(type="url"), CTX) == "https://example.com/hmc1a2b3c4d"
