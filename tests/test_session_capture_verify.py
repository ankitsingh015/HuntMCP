"""#233 + #206 bundle: post-capture verification, wider whoami mapping, identity
check, completeness line, login-host scope warnings, keep-open capture window,
stale-window detection, and finish_capture waiting for the human's confirm."""
import asyncio
import json
import os
import time

import pytest

import capture_confirm
import engagement_paths
import scope_guard
import session_capture as sc

SENTINEL_COOKIE = "S3NTINEL_COOKIE_VALUE"
SENTINEL_BEARER = "Bearer S3NTINEL_TOKEN"


class FakeContext:
    def __init__(self, cookies):
        self._cookies = cookies
        self.closed = False
        self.handlers: dict = {}

    async def cookies(self):
        return self._cookies

    async def storage_state(self):
        return {"cookies": self._cookies, "origins": []}

    def on(self, event, handler):
        self.handlers.setdefault(event, []).append(handler)

    async def close(self):
        self.closed = True


class FakeP:
    async def stop(self):
        pass


class FakePage:
    def __init__(self, land_url=None):
        self.url = ""
        self._land = land_url

    async def goto(self, url, **kwargs):
        self.url = self._land or url


@pytest.fixture(autouse=True)
def _clear_registry(monkeypatch):
    sc._live_captures.clear()
    monkeypatch.setattr(sc, "_CONFIRM_POLL_S", 0.02)
    yield
    sc._live_captures.clear()


def _cookie(name, value, domain="app.target.com"):
    return {"name": name, "value": value, "domain": domain, "path": "/", "httpOnly": True,
            "secure": True, "sameSite": "Lax", "expires": -1}


def _eng(capture_verify=None):
    return scope_guard.Engagement(target="target.com", in_scope=["*.target.com", "target.com"],
                                  capture_verify=capture_verify or {})


def _write_token(slug, label="xyz", fp="fp"):
    tpath = capture_confirm.confirmation_token_path(slug, label)
    os.makedirs(os.path.dirname(tpath), exist_ok=True)
    with open(tpath, "w") as f:
        json.dump({"slug": slug, "label": label, "fingerprint": fp, "ts": time.time()}, f)


def _seed(cookies, auth=None, capture_verify=None, confirm=True):
    slug = engagement_paths.get_active_target()
    ctx = FakeContext(list(cookies))
    live = sc._LiveCapture(FakeP(), ctx, None, "fp", dict(auth or {}), _eng(capture_verify),
                           "https://app.target.com/login", slug, "xyz", 0.0)
    sc._live_captures[(slug, "xyz")] = live
    tpath = capture_confirm.confirmation_token_path(slug, "xyz")
    if os.path.exists(tpath):
        os.remove(tpath)
    if confirm:
        _write_token(slug)
    return slug, ctx, live


def _ident_on_disk():
    p = engagement_paths.resolve("secrets/identities.json")
    if not os.path.isfile(p):
        return {}
    return json.loads(open(p).read())


@pytest.fixture
def no_identity_file():
    p = engagement_paths.resolve("secrets/identities.json")
    if os.path.isfile(p):
        os.remove(p)
    yield


def _whoami(monkeypatch, status, body):
    seen = {}

    def fake(url, cookies, authorization):
        seen["url"] = url
        return status, body

    monkeypatch.setattr(sc, "_whoami_fetch", fake)
    return seen


def _no_secret(out):
    blob = json.dumps(out)
    assert SENTINEL_COOKIE not in blob and "S3NTINEL_TOKEN" not in blob
    assert set(out) <= sc._ALLOWED_SUMMARY_KEYS | {"identity"}


# ------------------------------------------------------------ whoami mapping

def test_extract_whoami_nested_and_wider_keys():
    body = {"data": {"personUuid": "p-1", "companyUuid": "c-1", "isOwner": True,
                     "email": "a@target.com"}}
    out = sc._extract_whoami(body)
    assert out == {"user_id": "p-1", "role": "True", "org": "c-1", "email": "a@target.com"}


def test_extract_whoami_object_and_list_values():
    body = {"user": {"id": 7, "roles": ["admin", "billing"], "organization": {"id": "o-9", "name": "Acme"}}}
    out = sc._extract_whoami(body)
    assert out["user_id"] == "7" and out["role"] == "admin,billing" and out["org"] == "o-9"


def test_extract_whoami_configured_dotted_paths_override():
    body = {"me": {"person": {"ref": "P"}}, "id": "top"}
    out = sc._extract_whoami(body, {"user_id": "me.person.ref"})
    assert out["user_id"] == "P"


def test_extract_whoami_top_level_still_wins():
    assert sc._extract_whoami({"id": "1", "data": {"id": "2"}})["user_id"] == "1"


def test_load_engagement_reads_capture_verify(tmp_path):
    p = tmp_path / "engagement.yaml"
    p.write_text("target: t.com\nin_scope: [t.com]\ncapture_verify:\n"
                 "  auth_cookie_names: [sid]\n  expect:\n    alice: {email: a@t.com}\n")
    eng = scope_guard.load_engagement(str(p))
    assert eng.capture_verify["auth_cookie_names"] == ["sid"]
    p.write_text("target: t.com\nin_scope: [t.com]\ncapture_verify: [oops]\n")
    assert scope_guard.load_engagement(str(p)).capture_verify == {}


# --------------------------------------------------------------- verification

def test_whoami_redirect_fails_verification_and_saves_nothing(monkeypatch, no_identity_file):
    _whoami(monkeypatch, 302, {})
    slug, ctx, _ = _seed([_cookie("tracking", SENTINEL_COOKIE)])
    out = asyncio.run(sc.finish_capture("xyz", whoami_url="https://app.target.com/api/me"))
    _no_secret(out)
    assert out["status"] == "verification_failed" and out["captured"] is False
    assert out["verified"] is False
    assert any("whoami" in p and "302" in p for p in out["problems"])
    assert "xyz" not in _ident_on_disk()
    # the human's window stays open so they can fix it and call finish_capture again
    assert out["window_open"] is True and ctx.closed is False
    assert (slug, "xyz") in sc._live_captures


def test_whoami_url_comes_from_engagement_config(monkeypatch, no_identity_file):
    seen = _whoami(monkeypatch, 200, {"id": "u1"})
    _seed([_cookie("sid", SENTINEL_COOKIE)],
          capture_verify={"whoami_url": "https://app.target.com/api/me"})
    out = asyncio.run(sc.finish_capture("xyz"))
    assert seen["url"] == "https://app.target.com/api/me"
    assert out["verified"] is True and out["checks"]["whoami"].startswith("ok")
    assert _ident_on_disk()["xyz"]["whoami_url"] == "https://app.target.com/api/me"


def test_out_of_scope_whoami_url_is_a_failure(monkeypatch, no_identity_file):
    _whoami(monkeypatch, 200, {"id": "u1"})
    _seed([_cookie("sid", "v")])
    out = asyncio.run(sc.finish_capture("xyz", whoami_url="https://evil.example.org/me"))
    assert out["status"] == "verification_failed"
    assert any("scope" in p for p in out["problems"])


def test_missing_auth_cookie_names_fail_and_are_named(monkeypatch, no_identity_file):
    _seed([_cookie("tracking", SENTINEL_COOKIE)],
          capture_verify={"auth_cookie_names": ["sid", "tracking"]})
    out = asyncio.run(sc.finish_capture("xyz"))
    _no_secret(out)
    assert out["status"] == "verification_failed"
    assert out["checks"]["session_cookie_present"] == "no"
    assert out["checks"]["missing_cookie_names"] == ["sid"]
    assert "session cookie present: no" in out["message"]


def test_configured_auth_cookie_present_verifies(monkeypatch, no_identity_file):
    _seed([_cookie("sid", SENTINEL_COOKIE)], capture_verify={"auth_cookie_names": ["sid"]})
    out = asyncio.run(sc.finish_capture("xyz"))
    _no_secret(out)
    assert out["verified"] is True and out["captured"] is True
    assert out["checks"]["session_cookie_present"] == "yes"
    assert out["checks"]["session_cookie_basis"] == "configured"
    assert "session cookie present: yes" in out["message"]
    assert _ident_on_disk()["xyz"]["verified"] is True


def test_no_cookies_and_no_bearer_fails_without_any_config(no_identity_file):
    _seed([_cookie("SID", "x", domain="accounts.google.com")])
    out = asyncio.run(sc.finish_capture("xyz"))
    assert out["status"] == "verification_failed"
    assert any("no in-scope cookies" in p for p in out["problems"])


def test_bearer_only_capture_still_verifies_with_heuristic_no(no_identity_file):
    _seed([], auth={"api.target.com": SENTINEL_BEARER})
    out = asyncio.run(sc.finish_capture("xyz"))
    _no_secret(out)
    assert out["verified"] is True and out["has_bearer"] is True
    assert out["checks"]["session_cookie_basis"] == "name heuristic"


def test_identity_mismatch_fails(monkeypatch, no_identity_file):
    _whoami(monkeypatch, 200, {"email": "someone-else@target.com"})
    _seed([_cookie("sid", "v")],
          capture_verify={"whoami_url": "https://app.target.com/me",
                          "expect": {"xyz": {"email": "Me+bb@target.com"}}})
    out = asyncio.run(sc.finish_capture("xyz"))
    assert out["status"] == "verification_failed"
    assert out["checks"]["identity"] == "mismatch: email"
    assert "xyz" not in _ident_on_disk()


def test_identity_match_is_case_insensitive(monkeypatch, no_identity_file):
    _whoami(monkeypatch, 200, {"user": {"email": "me+bb@target.com"}})
    _seed([_cookie("sid", "v")],
          capture_verify={"whoami_url": "https://app.target.com/me",
                          "expect": {"xyz": {"email": "Me+BB@target.com"}}})
    out = asyncio.run(sc.finish_capture("xyz"))
    assert out["verified"] is True and out["checks"]["identity"] == "match"


def test_expect_without_whoami_url_is_a_failure(no_identity_file):
    _seed([_cookie("sid", "v")], capture_verify={"expect": {"xyz": {"org": "o1"}}})
    out = asyncio.run(sc.finish_capture("xyz"))
    assert out["status"] == "verification_failed"
    assert any("whoami_url" in p for p in out["problems"])


def test_save_unverified_saves_marked_unverified(monkeypatch, no_identity_file):
    _whoami(monkeypatch, 401, {})
    _seed([_cookie("sid", SENTINEL_COOKIE)])
    out = asyncio.run(sc.finish_capture("xyz", whoami_url="https://app.target.com/me",
                                        save_unverified=True))
    _no_secret(out)
    assert out["status"] == "saved_unverified" and out["captured"] is True
    entry = _ident_on_disk()["xyz"]
    assert entry["verified"] is False and entry["verify_problems"]


# ----------------------------------------------------------- keep-open (#206)

def test_success_keeps_window_open_by_default(no_identity_file):
    slug, ctx, _ = _seed([_cookie("sid", "v")])
    out = asyncio.run(sc.finish_capture("xyz"))
    assert out["captured"] is True and out["window_open"] is True
    assert ctx.closed is False and (slug, "xyz") in sc._live_captures


def test_keep_open_false_closes(no_identity_file):
    slug, ctx, _ = _seed([_cookie("sid", "v")])
    out = asyncio.run(sc.finish_capture("xyz", keep_open=False))
    assert out["window_open"] is False and ctx.closed is True
    assert (slug, "xyz") not in sc._live_captures


def test_close_capture(no_identity_file):
    slug, ctx, _ = _seed([_cookie("sid", "v")])
    out = asyncio.run(sc.close_capture("xyz"))
    assert out["status"] == "closed" and ctx.closed is True
    assert (slug, "xyz") not in sc._live_captures
    assert "error" in asyncio.run(sc.close_capture("xyz"))


# ------------------------------------------------------- stale window detection

def test_finish_on_closed_window_errors_and_clears(no_identity_file):
    slug, _, live = _seed([_cookie("sid", "v")])
    live.closed = True
    out = asyncio.run(sc.finish_capture("xyz"))
    assert "error" in out and "closed" in out["error"]
    assert (slug, "xyz") not in sc._live_captures


def _setup_start(monkeypatch, tmp_path, land_url=None, capture_verify=None):
    roster = tmp_path / "ids.yaml"
    roster.write_text("identities:\n  xyz:\n    note: t\n    profile_dir: " + str(tmp_path / "prof") + "\n")
    monkeypatch.setenv("HUNTMCP_TEST_IDENTITIES", str(roster))
    monkeypatch.setattr(sc, "_load_engagement", lambda: _eng(capture_verify))
    made = []

    async def fake_launch(profile_dir, timeout_ms=15000):
        ctx = FakeContext([])
        made.append(ctx)
        return FakeP(), ctx, FakePage(land_url)

    monkeypatch.setattr(sc, "_launch_persistent", fake_launch)
    return made


def test_window_closed_by_hand_lets_start_capture_reopen(monkeypatch, tmp_path):
    made = _setup_start(monkeypatch, tmp_path)
    assert asyncio.run(sc.start_capture("xyz", "https://app.target.com/login"))["status"] == "open"
    # still open -> refuse a second window
    assert "error" in asyncio.run(sc.start_capture("xyz", "https://app.target.com/login"))
    # the human closes the window (or Chrome crashes): the context's close event fires
    for h in made[0].handlers.get("close", []):
        h(made[0])
    r = asyncio.run(sc.start_capture("xyz", "https://app.target.com/login"))
    assert r["status"] == "open" and len(made) == 2


# ------------------------------------------------ wait for the human's confirm

def test_finish_waits_for_confirmation(no_identity_file):
    slug, _, _ = _seed([_cookie("sid", "v")], confirm=False)

    async def go():
        async def later():
            await asyncio.sleep(0.15)
            _write_token(slug)
        t = asyncio.create_task(later())
        out = await sc.finish_capture("xyz", wait_s=5)
        await t
        return out

    out = asyncio.run(go())
    assert out["captured"] is True


def test_finish_wait_times_out_and_keeps_window(no_identity_file):
    slug, ctx, _ = _seed([_cookie("sid", "v")], confirm=False)
    t0 = time.monotonic()
    out = asyncio.run(sc.finish_capture("xyz", wait_s=0.2))
    assert time.monotonic() - t0 < 3
    assert out["status"] == "waiting_for_human" and "confirm-capture.sh" in out["message"]
    assert ctx.closed is False and (slug, "xyz") in sc._live_captures


def test_finish_without_wait_and_no_confirm_errors(no_identity_file):
    _seed([_cookie("sid", "v")], confirm=False)
    out = asyncio.run(sc.finish_capture("xyz"))
    assert "error" in out


# ------------------------------------------------------- start-capture warnings

def test_start_capture_warns_on_out_of_scope_login_host(monkeypatch, tmp_path):
    _setup_start(monkeypatch, tmp_path, land_url="https://login.othervendor.net/signin")
    r = asyncio.run(sc.start_capture("xyz", "https://app.target.com/login"))
    assert r["status"] == "open"
    assert any("login.othervendor.net" in w and "NOT be saved" in w for w in r["scope_warnings"])
    assert "never paste" in r["message"].lower()


def test_start_capture_idp_host_is_informational(monkeypatch, tmp_path):
    _setup_start(monkeypatch, tmp_path, land_url="https://accounts.google.com/o/oauth2")
    r = asyncio.run(sc.start_capture("xyz", "https://app.target.com/login"))
    assert any("identity provider" in w for w in r["scope_warnings"])


def test_start_capture_in_scope_landing_has_no_warning(monkeypatch, tmp_path):
    _setup_start(monkeypatch, tmp_path)
    r = asyncio.run(sc.start_capture("xyz", "https://app.target.com/login"))
    assert r.get("scope_warnings", []) == []


def test_finish_reports_out_of_scope_login_hops(no_identity_file):
    _, _, live = _seed([_cookie("sid", "v")])
    live.nav_hosts[:] = ["app.target.com", "login.othervendor.net", "app.target.com"]
    out = asyncio.run(sc.finish_capture("xyz"))
    assert any("login.othervendor.net" in w for w in out["scope_warnings"])


def test_finish_ignores_hosts_browsed_after_login(no_identity_file):
    _, _, live = _seed([_cookie("sid", "v")])
    live.nav_hosts[:] = ["login.othervendor.net", "app.target.com", "news.unrelated.org"]
    out = asyncio.run(sc.finish_capture("xyz"))
    assert any("login.othervendor.net" in w for w in out["scope_warnings"])
    assert not any("news.unrelated.org" in w for w in out["scope_warnings"])


# ------------------------------------------------- review follow-ups (#233)

def test_localstorage_only_capture_is_not_refused(no_identity_file):
    slug, ctx, _ = _seed([])

    async def storage_state():
        return {"cookies": [], "origins": [{"origin": "https://app.target.com",
                                            "localStorage": [{"name": "jwt", "value": SENTINEL_COOKIE}]}]}

    ctx.storage_state = storage_state
    out = asyncio.run(sc.finish_capture("xyz"))
    _no_secret(out)
    assert out["captured"] is True and out["checks"]["storage_origins"] == 1


@pytest.mark.parametrize("name,expected", [
    ("session_id", "yes"), ("PHPSESSID", "yes"), ("JSESSIONID", "yes"), ("connect.sid", "yes"),
    ("auth_token", "yes"), ("jwt", "yes"),
    ("oauth_state", "no"), ("consider_banner", "no"), ("theme", "no"),
])
def test_session_cookie_heuristic_boundaries(name, expected, no_identity_file):
    _seed([_cookie(name, "v")])
    out = asyncio.run(sc.finish_capture("xyz"))
    assert out["checks"]["session_cookie_present"] == expected


def test_whoami_on_safe_test_host_not_in_scope_is_refused(monkeypatch, no_identity_file):
    seen = _whoami(monkeypatch, 200, {"id": "u"})
    _seed([_cookie("sid", "v")])
    out = asyncio.run(sc.finish_capture("xyz", whoami_url="http://localhost:8080/me"))
    assert out["status"] == "verification_failed" and "url" not in seen


def test_mail_helpers_refused_after_save(no_identity_file):
    _seed([_cookie("sid", "v")])
    asyncio.run(sc.finish_capture("xyz"))
    out = asyncio.run(sc.apply_pending_otp("xyz"))
    assert out["otp_applied"] is False and "already saved" in out["error"]
    out = asyncio.run(sc.open_pending_magic_link("xyz", "app.target.com"))
    assert out["magic_link_opened"] is False and "already saved" in out["error"]


def test_refresh_resaves_from_open_capture_window(monkeypatch, tmp_path, no_identity_file):
    import session_refresh

    roster = tmp_path / "ids.yaml"
    roster.write_text("identities:\n  xyz:\n    note: t\n    profile_dir: " + str(tmp_path / "prof") + "\n")
    monkeypatch.setenv("HUNTMCP_TEST_IDENTITIES", str(roster))
    monkeypatch.setattr(sc, "_load_engagement", lambda: _eng())
    slug, ctx, live = _seed([_cookie("sid", "old")])
    assert asyncio.run(sc.finish_capture("xyz"))["captured"] is True
    ctx._cookies = [_cookie("sid", SENTINEL_COOKIE)]  # the app renewed itself in the window
    out = asyncio.run(session_refresh.refresh_session("xyz"))
    assert SENTINEL_COOKIE not in json.dumps(out)
    assert out["status"] == "refreshed" and out["layer"] == "capture_window"
    with open(session_refresh.session_file_for("xyz")) as fh:
        assert SENTINEL_COOKIE in fh.read()
    assert any(c["value"] == SENTINEL_COOKIE for c in _ident_on_disk()["xyz"]["cookies"])


def test_refresh_still_busy_while_capture_not_yet_saved(monkeypatch, tmp_path, no_identity_file):
    import session_refresh

    roster = tmp_path / "ids.yaml"
    roster.write_text("identities:\n  xyz:\n    note: t\n    profile_dir: " + str(tmp_path / "prof") + "\n")
    monkeypatch.setenv("HUNTMCP_TEST_IDENTITIES", str(roster))
    monkeypatch.setattr(sc, "_load_engagement", lambda: _eng())
    _seed([_cookie("sid", "v")])
    assert asyncio.run(sc.finish_capture("xyz", keep_open=False))["captured"] is True
    _seed([_cookie("sid", "v2")])  # a fresh, not-yet-saved capture window
    out = asyncio.run(session_refresh.refresh_session("xyz"))
    assert out["status"] == "busy"


def test_refresh_from_window_refuses_wrong_identity(monkeypatch, tmp_path, no_identity_file):
    import session_refresh

    roster = tmp_path / "ids.yaml"
    roster.write_text("identities:\n  xyz:\n    note: t\n    profile_dir: " + str(tmp_path / "prof") + "\n")
    monkeypatch.setenv("HUNTMCP_TEST_IDENTITIES", str(roster))
    cfg = {"whoami_url": "https://app.target.com/me", "expect": {"xyz": {"email": "me@target.com"}}}
    monkeypatch.setattr(sc, "_load_engagement", lambda: _eng(cfg))
    who = {"email": "me@target.com"}
    monkeypatch.setattr(sc, "_whoami_fetch", lambda url, cookies, authorization: (200, dict(who)))
    monkeypatch.setattr(session_refresh, "_whoami_ok", lambda *a: True)
    _, ctx, _ = _seed([_cookie("sid", "old")], capture_verify=cfg)
    assert asyncio.run(sc.finish_capture("xyz"))["verified"] is True
    # the human switches to another account in the kept-open window
    who["email"] = "other@target.com"
    ctx._cookies = [_cookie("sid", "other-account")]
    out = asyncio.run(session_refresh.refresh_session("xyz"))
    assert out["refreshed"] is False and out["status"] == "busy"
    assert all(c["value"] == "old" for c in _ident_on_disk()["xyz"]["cookies"])
