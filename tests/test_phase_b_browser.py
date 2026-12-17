"""Phase B part 1 in a real Chromium against a loopback stub app + a loopback
IMAP stub: B1 fill_form (server-side validation retry, wizard, code step),
B2 provision_identity (sign-up -> e-mailed code -> auto-save; invite flow),
B6 run_reset_battery (vulnerable app -> leads, safe app -> no leads). No
password, code, token or link value may reach any tool output."""

import asyncio
import os
import re
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers"))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers", "browser-mcp"))
sys.path.insert(0, os.path.join(ROOT, "tests", "fixtures", "ui_walk_target"))
sys.path.insert(0, os.path.join(ROOT, "tests", "fixtures"))

import engagement_paths  # noqa: E402
import live_window as LW  # noqa: E402
import scope_guard  # noqa: E402
import server  # noqa: E402
import session_capture  # noqa: E402
import ui_walk_grant  # noqa: E402
from imap_stub import ImapStub  # noqa: E402
from phase_b_app import PhaseBApp  # noqa: E402
from ui_walk_app import requires_browser  # noqa: E402

pytestmark = requires_browser

PW_B = "Sentinel-B-pw-1234"
PW_A = "Sentinel-A-pw-1234"


@pytest.fixture
def imap():
    s = ImapStub()
    yield s
    s.close()


@pytest.fixture(params=[True], ids=["vulnerable"])
def app(request, imap):
    a = PhaseBApp(imap, vulnerable=request.param)
    yield a
    a.close()


@pytest.fixture
def safe_app(imap):
    a = PhaseBApp(imap, vulnerable=False)
    yield a
    a.close()


def _setup(tmp_path, monkeypatch, imap, app, b_pw=True):
    session_capture._live_captures.clear()
    monkeypatch.setattr(LW.session_refresh, "notify", lambda t, b: None)

    async def no_pace():
        return None

    monkeypatch.setattr(LW, "_pace", no_pace)
    store = tmp_path / "store"
    (store / "huntmcp").mkdir(parents=True)
    (store / "huntmcp" / "a.gpg").write_text(PW_A + "\n")
    if b_pw:
        (store / "huntmcp" / "b.gpg").write_text(PW_B + "\n")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "pass").write_text(
        "#!/bin/sh\nS=\"$PASSWORD_STORE_DIR\"\n"
        "case \"$1\" in\n"
        "  generate) mkdir -p \"$S/$(dirname $2)\"; echo GENERATED-Pw-77x > \"$S/$2.gpg\"; echo printed-secret;;\n"
        "  insert) cat > \"$S/$4.gpg\";;\n"
        "  mv) mv \"$S/$3.gpg\" \"$S/$4.gpg\";;\n"
        "  rm) rm -f \"$S/$3.gpg\";;\n"
        "  show) cat \"$S/$2.gpg\" 2>/dev/null || exit 1;;\n"
        "esac\n")
    (bindir / "pass").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("PASSWORD_STORE_DIR", str(store))
    monkeypatch.setenv("HMC_T_MAIL", "mailpw")
    mb = (f"    mailbox:\n      imap_host: 127.0.0.1\n      imap_port: {imap.port}\n      imap_tls: false\n"
          "      username: u@mail.test\n      password_env: HMC_T_MAIL\n")
    roster = tmp_path / "ids.yaml"
    roster.write_text("identities:\n"
                      f"  a:\n    note: t\n    profile_dir: {tmp_path / 'pa'}\n    expected_email: base+a@mail.test\n"
                      f"    password_ref: pass:huntmcp/a\n{mb}"
                      f"  b:\n    note: t\n    profile_dir: {tmp_path / 'pb'}\n    expected_email: base+b@mail.test\n"
                      f"    password_ref: pass:huntmcp/b\n{mb}")
    monkeypatch.setenv("HUNTMCP_TEST_IDENTITIES", str(roster))
    eng_yaml = engagement_paths.resolve("engagement.yaml")
    os.makedirs(os.path.dirname(eng_yaml), exist_ok=True)
    with open(eng_yaml, "w") as f:
        f.write(f"target: 127.0.0.1\nin_scope:\n  - 127.0.0.1\ncapture_verify:\n  whoami_url: {app.base}/api/me\n")
    return store


def _run(app, scenario, windows=(("b", False, None),)):
    """windows: (label, saved, logged-in email or None)."""
    from browser_launch import launch_kwargs
    from playwright.async_api import async_playwright

    async def main():
        async with async_playwright() as p:
            browser = await p.chromium.launch(**launch_kwargs())
            eng = scope_guard.load_engagement()
            slug = engagement_paths.get_active_target() or "default"
            lives = {}
            for label, saved, email in windows:
                ctx = await browser.new_context()
                if email:
                    sid = "s" + label
                    app.sessions[sid] = email
                    await ctx.add_cookies([{"name": "sid", "value": sid, "url": app.base}])
                live = session_capture._LiveCapture(None, ctx, await ctx.new_page(), "fp", {}, eng,
                                                    app.base + "/login", slug, label, 0.0, saved=saved)
                session_capture._live_captures[(slug, label)] = live
                lives[label] = live
            try:
                return await scenario(lives)
            finally:
                await browser.close()

    return asyncio.run(main())


def _no_secrets(text, app, extra=()):
    for v in (PW_A, PW_B, "GENERATED-Pw-77x", *extra, *app.pending.values(),
              *(t for t, _e, _u in app.reset_tokens), *app.invites):
        assert v not in text, "a secret value reached a tool output"


# ------------------------------------------------------------------ B1

def test_fill_form_retries_server_validation_and_stops_at_the_code_step(tmp_path, monkeypatch, imap, app):
    _setup(tmp_path, monkeypatch, imap, app)

    async def sc(lives):
        await server.observe("b", url=app.base + "/signup")
        return await server.fill_form("b")

    out = _run(app, sc)
    _no_secrets(out, app)
    assert "Outcome: needs_code" in out
    u = app.users["base+b@mail.test"]
    assert u["password"] == PW_B and len(u["username"]) >= 12 and u["username"].startswith("hmc")
    assert "invalid after submit: username" in out          # the server said no, then the retry passed
    assert "Newsletter" not in out and "news" not in out.split("Outcome")[1].split("canary")[0]


def test_fill_form_submit_false_and_password_override_refused(tmp_path, monkeypatch, imap, app):
    _setup(tmp_path, monkeypatch, imap, app)

    async def sc(lives):
        await server.observe("b", url=app.base + "/signup")
        return await server.fill_form("b", submit=False, overrides={"password": "plain"})

    out = _run(app, sc)
    assert "Outcome: filled" in out and "refused a plain-text value for a password field" in out
    assert not [x for x in app.log if x[0] == "POST"]


def test_fill_form_on_a_saved_window_app_form_is_held_without_grant(tmp_path, monkeypatch, imap, app):
    _setup(tmp_path, monkeypatch, imap, app)

    async def sc(lives):
        await server.observe("a", url=app.base + "/team/invite")
        return await server.fill_form("a", overrides={"invitee": "x@mail.test"})

    out = _run(app, sc, windows=(("a", True, "base+a@mail.test"),))
    assert "Outcome: held" in out
    assert not [x for x in app.log if x[0] == "POST"]


# ------------------------------------------------------------------ B2

def test_provision_signs_up_applies_the_mailed_code_and_auto_saves(tmp_path, monkeypatch, imap, app):
    _setup(tmp_path, monkeypatch, imap, app, b_pw=False)
    # a stale code for b and a fresh one for another alias must never be used
    app.mail("base+b@mail.test", "Your verification code is 111111.")
    app.imap.messages[-1] = app.imap.messages[-1].replace(b"Date: ", b"Date: Mon, 01 Jan 2024 00:00:00 -0000\nX-Old: ")

    async def sc(lives):
        return await server.provision_identity("b", app.base + "/signup", wait_s=20)

    out = _run(app, sc)
    _no_secrets(out, app, extra=("111111",))
    assert "password: generated in pass" in out
    assert "Outcome: provisioned" in out, out
    assert '"captured": true' in out and "identity_match" in out
    assert app.users["base+b@mail.test"]["verified"] is True
    assert app.users["base+b@mail.test"]["password"] == "GENERATED-Pw-77x"
    assert "printed-secret" not in out


def test_provision_via_invite_needs_the_grant_then_works(tmp_path, monkeypatch, imap, app):
    _setup(tmp_path, monkeypatch, imap, app)
    windows = (("a", True, "base+a@mail.test"), ("b", False, None))

    async def sc(lives):
        return await server.provision_identity("b", app.base + "/signup", inviter_label="a",
                                               invite_url=app.base + "/team/invite", wait_s=20)

    held = _run(app, sc, windows=windows)
    assert "Outcome: held" in held and "state_change: true" in held and not app.invites
    monkeypatch.setattr(ui_walk_grant, "state_change_granted", lambda host, slug=None: True)
    out = _run(app, sc, windows=windows)
    _no_secrets(out, app)
    assert "Outcome: provisioned" in out, out
    assert app.users["base+b@mail.test"]["password"] == PW_B
    # the invite mail (seconds old) must not be reopened as a "verification link"
    assert "opened the verification link" not in out


# ------------------------------------------------------------------ B6

def test_reset_battery_finds_the_planted_bugs(tmp_path, monkeypatch, imap, app):
    store = _setup(tmp_path, monkeypatch, imap, app)
    app.users["base+b@mail.test"] = {"password": PW_B, "verified": True}
    monkeypatch.setattr(ui_walk_grant, "state_change_granted", lambda host, slug=None: True)

    async def sc(lives):
        return await server.run_reset_battery("b", app.base + "/forgot", change_password=True, wait_s=20)

    out = _run(app, sc, windows=(("b", True, "base+b@mail.test"),))
    _no_secrets(out, app)
    assert "LEAD: the reset token is returned in the reset request's response" in out
    assert re.search(r"LEAD: Host-header poisoning .*X-Forwarded-Host", out)
    assert re.search(r"LEAD: Host-header poisoning .*Host header\)", out)
    assert "LEAD: the first reset link still works after newer reset tokens were issued" in out
    assert "LEAD: the reset token reached other host(s) from the reset page: thirdparty.test" in out
    assert "LEAD: the reset link still works after it was used to change the password" in out
    new_pw = (store / "huntmcp" / "b.gpg").read_text().strip()
    assert new_pw != PW_B and app.users["base+b@mail.test"]["password"] == new_pw   # pass kept in sync
    assert new_pw not in out
    assert not (store / "huntmcp" / "b.next.gpg").exists()


def test_reset_battery_safe_app_has_no_leads(tmp_path, monkeypatch, imap, safe_app):
    store = _setup(tmp_path, monkeypatch, imap, safe_app)
    safe_app.users["base+b@mail.test"] = {"password": PW_B, "verified": True}
    monkeypatch.setattr(ui_walk_grant, "state_change_granted", lambda host, slug=None: True)

    async def sc(lives):
        return await server.run_reset_battery("b", safe_app.base + "/forgot", change_password=True, wait_s=10)

    out = _run(safe_app, sc, windows=(("b", True, "base+b@mail.test"),))
    _no_secrets(out, safe_app)
    assert "LEAD" not in out, out
    assert "ok: the first reset link is invalid once a newer one was issued" in out
    assert "ok: the used reset link no longer works" in out
    assert (store / "huntmcp" / "b.gpg").read_text().strip() == safe_app.users["base+b@mail.test"]["password"]


def test_reset_battery_without_grant_skips_the_password_change(tmp_path, monkeypatch, imap, app):
    store = _setup(tmp_path, monkeypatch, imap, app)
    app.users["base+b@mail.test"] = {"password": PW_B, "verified": True}

    async def sc(lives):
        return await server.run_reset_battery("b", app.base + "/forgot", change_password=True, wait_s=20)

    out = _run(app, sc, windows=(("b", True, "base+b@mail.test"),))
    assert "password change skipped: needs the engagement's one-time `state_change: true` grant" in out
    assert (store / "huntmcp" / "b.gpg").read_text().strip() == PW_B
    assert not [x for x in app.log if x[0] == "POST" and x[2] == "/reset"]


def test_fill_form_never_resubmits_an_spa_form_that_cleared_after_success(tmp_path, monkeypatch, imap, app):
    """Review finding: a form that resets itself after a SUCCESSFUL submit is
    not a validation failure -- it must be sent exactly once."""
    _setup(tmp_path, monkeypatch, imap, app)
    monkeypatch.setattr(ui_walk_grant, "state_change_granted", lambda host, slug=None: True)

    async def sc(lives):
        await server.observe("a", url=app.base + "/spa-note")
        return await server.fill_form("a")

    out = _run(app, sc, windows=(("a", True, "base+a@mail.test"),))
    assert "Outcome: submitted" in out, out
    assert [x for x in app.log if x[0] == "POST" and x[2] == "/api/note"] == [("POST", f"127.0.0.1:{app.port}",
                                                                               "/api/note")]


def test_reset_battery_refuses_a_non_reset_form_without_the_grant(tmp_path, monkeypatch, imap, app):
    """Security review: reset_url pointed at an in-scope state-changing form
    (an invite) must not use the battery's grant-free reset allowance."""
    _setup(tmp_path, monkeypatch, imap, app)

    async def sc(lives):
        a = await server.run_reset_battery("a", app.base + "/team/invite", wait_s=2)
        app.log.clear()
        return a

    out = _run(app, sc, windows=(("a", True, "base+a@mail.test"),))
    assert out.startswith("Error: refused") and "forgot-password page" in out
    assert not app.invites
