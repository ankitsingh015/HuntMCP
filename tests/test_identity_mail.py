"""Phase B mail reader: alias + time filtering, HTML mail, loopback-only plain
IMAP, and the session_capture identity_messages / pass helpers."""

import os
import sys
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers"))
sys.path.insert(0, os.path.join(ROOT, "tests", "fixtures"))

import identity_mail as IM  # noqa: E402
import session_capture  # noqa: E402
from imap_stub import ImapStub, make_mail  # noqa: E402


@pytest.fixture
def imap():
    s = ImapStub()
    yield s
    s.close()


def test_parse_html_only_mail_code_and_link():
    raw = make_mail("base+b@mail.test", html=(
        "<html><head><style>.x{color:#333333}</style></head><body>"
        "<p>Your code is <b>482913</b></p>"
        "<a href=\"https://app.test/verify?t=abc&amp;u=1\">Verify</a></body></html>"))
    m = IM.parse_message(raw)
    assert "333333" not in m.text                      # CSS never counts as a code
    assert IM.find_code([m]) == "482913"
    assert "https://app.test/verify?t=abc&u=1" in m.links
    assert m.to == ["base+b@mail.test"]


def test_alias_filter_is_exact_and_time_bound():
    now = time.time()
    a = IM.parse_message(make_mail("base+b@mail.test", "code 111111", date_ts=now))
    other = IM.parse_message(make_mail("xbase+b@mail.test", "code 222222", date_ts=now))
    other2 = IM.parse_message(make_mail("base+bc@mail.test", "code 333333", date_ts=now))
    old = IM.parse_message(make_mail("base+b@mail.test", "code 444444", date_ts=now - 3600))
    got = IM.for_identity([other, other2, old, a], "Base+B@mail.test", since_ts=now - 5)
    assert [IM.find_code([m]) for m in got] == ["111111"]


def test_find_links_by_host():
    m = IM.parse_message(make_mail("a@x.test", "go https://evil.test/x and https://app.test/r?t=1."))
    assert IM.find_links([m], {"app.test"}) == ["https://app.test/r?t=1"]
    assert len(IM.find_links([m])) == 2


def test_plain_imap_refused_off_loopback():
    with pytest.raises(IM.MailError, match="loopback"):
        IM.fetch_messages({"imap_host": "imap.example.com", "username": "u", "imap_tls": False}, "pw")


def test_fetch_from_loopback_stub_newest_first(imap):
    imap.messages += [make_mail("u@mail.test", "first 101010"), make_mail("u@mail.test", "second 202020")]
    msgs = IM.fetch_messages(imap.mailbox(), "mailpw")
    assert [IM.find_code([m]) for m in msgs] == ["202020", "101010"]


def test_bad_login_error_has_no_server_text(imap):
    with pytest.raises(IM.MailError) as e:
        IM.fetch_messages(imap.mailbox(), "wrong")
    assert "bad login" not in str(e.value)


def test_wait_for_polls_until_hit():
    calls = []

    def read():
        calls.append(1)
        return len(calls)

    assert IM.wait_for(read, lambda n: n if n >= 3 else None, wait_s=10, poll_s=0, sleep=lambda s: None) == 3


def _roster(tmp_path, monkeypatch, imap, extra=""):
    roster = tmp_path / "ids.yaml"
    roster.write_text(
        "identities:\n  b:\n    note: t\n    profile_dir: " + str(tmp_path / "p") + "\n"
        "    expected_email: base+b@mail.test\n    password_ref: pass:huntmcp/b\n"
        "    mailbox:\n      imap_host: 127.0.0.1\n      imap_port: " + str(imap.port) + "\n"
        "      imap_tls: false\n      username: u@mail.test\n      password_env: HMC_T_MAILPW\n" + extra)
    monkeypatch.setenv("HUNTMCP_TEST_IDENTITIES", str(roster))
    monkeypatch.setenv("HMC_T_MAILPW", "mailpw")


def test_identity_messages_only_own_alias_and_new(tmp_path, monkeypatch, imap):
    _roster(tmp_path, monkeypatch, imap)
    t0 = time.time()
    imap.messages += [make_mail("base+a@mail.test", "code 999999"),
                      make_mail("base+b@mail.test", "old 777777", date_ts=t0 - 600),
                      make_mail("base+b@mail.test", "code 123123")]
    msgs = session_capture.identity_messages("b", since_ts=t0)
    assert IM.find_code(msgs) == "123123" and len(msgs) == 1


def test_identity_messages_needs_expected_email(tmp_path, monkeypatch, imap):
    _roster(tmp_path, monkeypatch, imap)
    (tmp_path / "ids.yaml").write_text((tmp_path / "ids.yaml").read_text().replace(
        "    expected_email: base+b@mail.test\n", ""))
    with pytest.raises(session_capture.MailError, match="expected_email"):
        session_capture.identity_messages("b")


# ------------------------------------------------------------- pass helpers

def _fake_pass(tmp_path, monkeypatch):
    store = tmp_path / "store"
    store.mkdir()
    log = tmp_path / "pass.log"
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "pass").write_text(
        "#!/bin/sh\n"
        f"echo \"$@\" >> {log}\n"
        "S=\"$PASSWORD_STORE_DIR\"\n"
        "case \"$1\" in\n"
        "  generate) mkdir -p \"$S/$(dirname $2)\"; echo GENERATED-SECRET > \"$S/$2.gpg\";"
        " echo 'The generated password is GENERATED-SECRET';;\n"
        "  insert) mkdir -p \"$S/$(dirname $4)\"; cat > \"$S/$4.gpg\";;\n"
        "  mv) mv \"$S/$3.gpg\" \"$S/$4.gpg\";;\n"
        "  rm) rm -f \"$S/$3.gpg\";;\n"
        "  show) cat \"$S/$2.gpg\" || exit 1;;\n"
        "esac\n")
    (bindir / "pass").chmod(0o755)
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("PASSWORD_STORE_DIR", str(store))
    return store, log


def test_ensure_password_generates_only_when_missing(tmp_path, monkeypatch, imap, capfd):
    _roster(tmp_path, monkeypatch, imap)
    store, log = _fake_pass(tmp_path, monkeypatch)
    assert session_capture.ensure_roster_password("b") == "generated"
    assert session_capture.ensure_roster_password("b") == "existing"
    assert log.read_text().count("generate") == 1
    assert "GENERATED-SECRET" not in capfd.readouterr().out    # pass's stdout is discarded
    assert session_capture.roster_password("b") == "GENERATED-SECRET"


def test_stage_commit_and_drop_password(tmp_path, monkeypatch, imap):
    _roster(tmp_path, monkeypatch, imap)
    store, _log = _fake_pass(tmp_path, monkeypatch)
    session_capture.ensure_roster_password("b")
    session_capture.stage_roster_password("b", "NEWPW-1")
    assert (store / "huntmcp" / "b.next.gpg").exists()
    session_capture.commit_roster_password("b")
    assert session_capture.roster_password("b") == "NEWPW-1"
    session_capture.stage_roster_password("b", "NEWPW-2")
    session_capture.drop_staged_password("b")
    assert not (store / "huntmcp" / "b.next.gpg").exists()
    assert session_capture.roster_password("b") == "NEWPW-1"


def test_best_code_prefers_the_code_word_over_a_year():
    m = IM.parse_message(make_mail("a@x.test", "(c) 2026 Acme. Your verification code: 4821. Bye"))
    assert IM.best_code([m]) == "4821"
    m2 = IM.parse_message(make_mail("a@x.test", "(c) 2026 Acme\n\n  739201  \n"))
    assert IM.best_code([m2]) == "739201"
    m3 = IM.parse_message(make_mail("a@x.test", "(c) 2026 Acme, 1 Main St"))
    assert IM.best_code([m3]) is None


def test_token_of_link():
    assert IM.token_of("https://app.test/reset?token=AbCdEf0123456789xyz&u=5") == "AbCdEf0123456789xyz"
    assert IM.token_of("https://app.test/reset/AbCdEf0123456789xyzQ") == "AbCdEf0123456789xyzQ"
    assert IM.token_of("https://app.test/login") is None
