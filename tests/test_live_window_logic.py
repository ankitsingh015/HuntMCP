"""Phase A live-window mode: the pure helpers (no browser)."""

import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers"))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers", "browser-mcp"))

import live_window as LW


def test_redact_url_masks_secret_query_values_only():
    out = LW.redact_url("https://app.t.com/cb?code=SECRETCODE&state=S1&page=2&access_token=TOK")
    assert "SECRETCODE" not in out and "S1" not in out and "TOK" not in out
    assert "page=2" in out and out.startswith("https://app.t.com/cb?")


def test_redact_url_without_query_is_unchanged():
    assert LW.redact_url("https://a.t.com/api/items/42") == "https://a.t.com/api/items/42"


def test_body_keys_json_and_form_never_values():
    keys = LW.body_keys('{"email": "a@b.c", "password": "PW1", "profile": {"role": "user"}}', "application/json")
    assert keys == ["email", "password", "profile", "profile.role"]
    assert LW.body_keys("a=1&role=admin", "application/x-www-form-urlencoded") == ["a", "role"]
    assert LW.body_keys(None) == []
    assert LW.body_keys("not json", "application/json") == []


def test_created_ids_top_level_and_nested():
    assert LW.created_ids({"id": 42, "name": "x"}) == ["42"]
    assert LW.created_ids({"data": {"uuid": "u-1"}}) == ["u-1"]
    assert LW.created_ids({"ok": True}) == []
    assert LW.created_ids([1, 2]) == []
    assert LW.created_ids({"id": True}) == []


def test_lead_hints_cover_the_main_classes():
    e = {"url": "https://a.t.com/api/orders/1234?next=/home", "body_keys": ["role", "org_id"],
         "created_ids": ["99"]}
    hints = " | ".join(LW.lead_hints(e))
    assert "idor: object id in the request" in hints
    assert "mass-assignment" in hints and "role" in hints
    assert "idor: id field in the body" in hints
    assert "open-redirect" in hints
    assert "own-object" in hints


def test_lead_hints_quiet_on_plain_request():
    assert LW.lead_hints({"url": "https://a.t.com/about", "body_keys": [], "created_ids": []}) == []


def test_mask_values_hides_typed_secrets_and_jwts():
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJlc2lnbmF0dXJl"
    text = f'- textbox "Pw" [ref=e3]: SENTINELPW\n- text: {jwt}'
    out = LW.mask_values(text, ["SENTINELPW", ""])
    assert "SENTINELPW" not in out and jwt not in out and "[MASKED]" in out


@pytest.mark.parametrize("bad", ["", "e", "x12", "e1234567", "e1 >> css=a", None, 3, "f", "f2", "fe1",
                                 "f1e1 >> css=a", "f1234567e1", "e1f2"])
def test_check_ref_rejects_anything_but_eN(bad):
    with pytest.raises(LW.LiveWindowError):
        LW.check_ref(bad)


def test_check_ref_accepts_eN():
    assert LW.check_ref("e12") == "e12"
    assert LW.check_ref("f2e12") == "f2e12"      # Playwright's ref after a navigation / in a frame


def test_split_headers_reports_what_a_page_cannot_send():
    keep, dropped = LW.split_headers({"Cookie": "x", "X-Forwarded-Host": "evil", "Host": "h",
                                      "Content-Type": "application/json", "Sec-Fetch-Site": "x"})
    assert keep == {"X-Forwarded-Host": "evil", "Content-Type": "application/json"}
    assert sorted(dropped) == ["Cookie", "Host", "Sec-Fetch-Site"]


def test_is_cf_challenge():
    assert LW.is_cf_challenge(403, {"cf-mitigated": "challenge"})
    assert LW.is_cf_challenge(503, {}, "<html><title>Just a moment...</title>")
    assert not LW.is_cf_challenge(200, {}, "<title>Just a moment</title>")
    assert not LW.is_cf_challenge(403, {}, "<title>Forbidden</title>")


def test_clamp_wait():
    assert LW.clamp_wait(10) == 10
    assert LW.clamp_wait(10**6) == LW.MAX_WAIT_S
    assert LW.clamp_wait(-5) == 0
    assert LW.clamp_wait("x") == LW.DEFAULT_WAIT_S


def test_require_live_without_window_is_a_clear_error():
    with pytest.raises(LW.LiveWindowError, match="no open, saved capture window"):
        LW.require_live("xyz")
    with pytest.raises(LW.LiveWindowError, match="invalid identity label"):
        LW.require_live("../etc")


def test_mask_values_short_secret_masks_its_line_without_garbling_the_tree():
    text = '- textbox "PIN" [ref=e3]: "12"\n- text: page 12 of 40'
    out = LW.mask_values(text, ["12"])
    assert out.splitlines()[0].endswith(": [MASKED]")
    assert "page 12 of 40" in out


def test_mask_values_masks_json_escaped_copy():
    out = LW.mask_values('- text: {"p": "a\\"bcd"}', ['a"bcd'])
    assert 'a\\"bcd' not in out


def test_signup_pages_count_as_login_pages_for_the_password_arm():
    """Phase B (B2): the roster password typed on a sign-up page arms the
    sign-up POST like a login page; an ordinary app page does not."""
    from types import SimpleNamespace

    live = SimpleNamespace(login_url="https://app.example/login", label="nobody-on-roster", saved=False)
    for path in ("/signup", "/sign-up", "/register", "/users/registration", "/join", "/create-account"):
        assert LW._is_login_page(live, "https://app.example" + path), path
    for path in ("/settings", "/joint-venture", "/team/invite", "/registered-devices"):
        assert not LW._is_login_page(live, "https://app.example" + path), path
    # a saved (logged-in) window: a settings page like /account/registration
    # must not unlock state change -- only real login pages do
    saved = SimpleNamespace(login_url="https://app.example/login", label="nobody-on-roster", saved=True)
    assert not LW._is_login_page(saved, "https://app.example/account/registration")
    assert LW._is_login_page(saved, "https://app.example/login")
