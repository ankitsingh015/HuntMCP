"""One human approval per engagement for state-changing replays.

The human adds `state_change: true` to the hook-protected, human-only
data/engagements/<slug>/ui-walk-authorized.yaml ONCE. After that,
state_change_confirm.consume_approval() returns an approval for any IN-SCOPE
host (optionally narrowed by `hosts:`) without a per-request terminal token.
Every use is still audited. A caller can opt out (allow_grant=False), e.g. a
teardown plan that would delete the researcher's own test account.
"""
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers"))

import engagement_paths  # noqa: E402
import state_change_confirm as scc  # noqa: E402
import ui_walk_grant as G  # noqa: E402


def _eng_dir():
    return os.path.join(engagement_paths.ENGAGEMENTS_ROOT, engagement_paths.get_active_target())


@pytest.fixture
def engagement(tmp_path, monkeypatch):
    # no per-request token exists anywhere: only the grant can approve
    monkeypatch.setenv("HUNTMCP_STATE_CHANGE_CONFIRM_PATH", str(tmp_path / "no-token.json"))
    monkeypatch.delenv("HUNTMCP_ENGAGEMENT_PATH", raising=False)
    with open(os.path.join(_eng_dir(), "engagement.yaml"), "w") as fh:
        fh.write("target: target-corp.com\nin_scope:\n  - target-corp.com\n  - '*.target-corp.com'\n"
                 "out_of_scope:\n  - admin.target-corp.com\n")


def _grant(text):
    # a state_change grant is bound to its own slug (engagement: <slug>)
    if "state_change: true" in text and "engagement:" not in text:
        text = text.rstrip("\n") + f"\nengagement: {engagement_paths.get_active_target()}\n"
    with open(G.grant_path(), "w") as fh:
        fh.write(text)


# ---- no grant: behaviour unchanged ------------------------------------------

def test_no_grant_file_still_needs_a_token(engagement):
    assert scc.consume_approval("api.target-corp.com", ["POST"], "a" * 32) is None


def test_canary_only_grant_does_not_cover_state_change(engagement):
    _grant("canary_submit: true\n")
    assert scc.consume_approval("api.target-corp.com", ["POST"], "a" * 32) is None


# (a bare `yes` IS the YAML 1.1 boolean true in PyYAML, same as canary_submit, so it is not here)
@pytest.mark.parametrize("value", ["'true'", "1", "\"yes\"", "[true]", "false"])
def test_state_change_must_be_literal_true(engagement, value):
    _grant(f"state_change: {value}\n")
    assert scc.consume_approval("api.target-corp.com", ["POST"], "a" * 32) is None


# ---- grant present: one approval covers the engagement ----------------------

def test_grant_approves_in_scope_host_without_token(engagement):
    _grant("state_change: true\n")
    approval = scc.consume_approval("api.target-corp.com", ["POST", "DELETE"], "a" * 32)
    assert approval is not None
    assert approval["methods"] == ["DELETE", "POST"]
    assert "engagement grant" in approval["authorized_by"]


def test_grant_is_reusable_across_requests(engagement):
    _grant("state_change: true\n")
    for _ in range(3):
        assert scc.consume_approval("api.target-corp.com", ["PUT"], "b" * 32) is not None


def test_grant_covers_fast_path_and_plain_calls(engagement):
    _grant("state_change: true\n")
    assert scc.consume_approval("api.target-corp.com", ["POST"]) is not None
    assert scc.consume_approval("api.target-corp.com", ["POST"],
                                preauth_class="own-account-credential-replay") is not None


def test_grant_accepts_host_with_port(engagement):
    _grant("state_change: true\n")
    assert scc.consume_approval("api.target-corp.com:8443", ["PATCH"], "c" * 32) is not None


def test_grant_combines_with_canary_in_one_file(engagement):
    _grant("canary_submit: true\nstate_change: true\n")
    assert scc.consume_approval("api.target-corp.com", ["POST"], "a" * 32) is not None
    assert G.load_grant() is not None  # canary grant still loads as before


# ---- grant never widens scope, methods, or engagement -----------------------

def test_grant_refuses_out_of_scope_host(engagement):
    _grant("state_change: true\n")
    assert scc.consume_approval("evil-corp.com", ["POST"], "a" * 32) is None


def test_grant_refuses_explicit_out_of_scope_entry(engagement):
    _grant("state_change: true\n")
    assert scc.consume_approval("admin.target-corp.com", ["POST"], "a" * 32) is None


def test_grant_refuses_metadata_ip(engagement):
    _grant("state_change: true\n")
    assert scc.consume_approval("169.254.169.254", ["POST"], "a" * 32) is None


def test_grant_hosts_list_narrows(engagement):
    _grant("state_change: true\nhosts: [api.target-corp.com]\n")
    assert scc.consume_approval("api.target-corp.com", ["POST"], "a" * 32) is not None
    assert scc.consume_approval("www.target-corp.com", ["POST"], "a" * 32) is None


def test_grant_refuses_non_state_changing_or_empty_methods(engagement):
    _grant("state_change: true\n")
    assert scc.consume_approval("api.target-corp.com", ["TRACE"], "a" * 32) is None
    assert scc.consume_approval("api.target-corp.com", [], "a" * 32) is None


def test_grant_refuses_unknown_preauth_class(engagement):
    _grant("state_change: true\n")
    assert scc.consume_approval("api.target-corp.com", ["POST"], preauth_class="made-up-class") is None


def test_grant_refuses_empty_host(engagement):
    _grant("state_change: true\n")
    assert scc.consume_approval("", ["POST"], "a" * 32) is None


def test_caller_can_opt_out_of_grant(engagement):
    _grant("state_change: true\n")
    assert scc.consume_approval("api.target-corp.com", ["DELETE"], "a" * 32, allow_grant=False) is None


def test_grant_without_engagement_yaml_is_refused(engagement):
    _grant("state_change: true\n")
    os.replace(os.path.join(_eng_dir(), "engagement.yaml"), os.path.join(_eng_dir(), "moved.yaml"))
    assert scc.consume_approval("api.target-corp.com", ["POST"], "a" * 32) is None


def test_grant_of_another_engagement_does_not_apply(engagement):
    other = os.path.join(engagement_paths.ENGAGEMENTS_ROOT, "other-target")
    os.makedirs(other)
    with open(os.path.join(other, G.GRANT_FILENAME), "w") as fh:
        fh.write("state_change: true\n")
    assert scc.consume_approval("api.target-corp.com", ["POST"], "a" * 32) is None


def test_grant_use_is_audited(engagement, monkeypatch):
    calls = []
    monkeypatch.setattr(scc.audit_log, "log_call", lambda *a, **k: calls.append(a))
    _grant("state_change: true\n")
    assert scc.consume_approval("api.target-corp.com", ["POST"], "a" * 32) is not None
    assert calls and calls[0][0] == "state-change-confirm:engagement-grant"


# ---- grant helper in ui_walk_grant ------------------------------------------

def test_state_change_granted_helper(engagement):
    assert G.state_change_granted("api.target-corp.com") is False
    _grant("state_change: true\nhosts: [API.Target-Corp.com]\n")
    assert G.state_change_granted("api.target-corp.com") is True
    assert G.state_change_granted("api.target-corp.com:443") is True
    assert G.state_change_granted("www.target-corp.com") is False


def test_state_change_granted_bad_hosts_type_is_refused(engagement):
    _grant("state_change: true\nhosts: api.target-corp.com\n")
    assert G.state_change_granted("api.target-corp.com") is False


def test_token_approval_is_not_logged_as_grant_use(engagement, monkeypatch):
    import io

    class _TTY(io.StringIO):
        def isatty(self):
            return True

    calls = []
    monkeypatch.setattr(scc.audit_log, "log_call", lambda *a, **k: calls.append(a[0]))
    _grant("state_change: true\n")
    phrase = scc.target_string("api.target-corp.com", ["POST"], "d" * 32)
    assert scc.request_confirmation("api.target-corp.com", ["POST"], "d" * 32,
                                    stdin=_TTY(phrase + "\n"), stdout=io.StringIO())
    approval = scc.consume_approval("api.target-corp.com", ["POST"], "d" * 32)
    assert approval["reason"].startswith("human-confirmed")
    assert "state-change-confirm:engagement-grant" not in calls


def test_grant_hosts_accept_wildcards_like_scope(engagement):
    _grant("state_change: true\nhosts: ['*.Target-Corp.com']\n")
    assert scc.consume_approval("api.target-corp.com", ["POST"], "a" * 32) is not None
    assert scc.consume_approval("api.evil-corp.com", ["POST"], "a" * 32) is None


def test_grant_hosts_wildcard_never_widens_scope(engagement):
    _grant("state_change: true\nhosts: ['*']\n")
    assert scc.consume_approval("evil-corp.com", ["POST"], "a" * 32) is None
    assert scc.consume_approval("admin.target-corp.com", ["POST"], "a" * 32) is None


def test_grant_drops_the_pending_summary(engagement):
    scc.write_pending("api.target-corp.com", ["POST"], "e" * 32, "POST /x")
    assert os.path.isfile(scc._pending_path("e" * 32))
    _grant("state_change: true\n")
    assert scc.consume_approval("api.target-corp.com", ["POST"], "e" * 32) is not None
    assert not os.path.isfile(scc._pending_path("e" * 32))


def test_appended_grant_line_keeps_canary_grant(engagement):
    _grant("canary_submit: true")  # no trailing newline
    with open(G.grant_path(), "a") as fh:
        fh.write(f"\nstate_change: true\nengagement: {engagement_paths.get_active_target()}\n")
    assert G.load_grant() is not None
    assert scc.consume_approval("api.target-corp.com", ["POST"], "a" * 32) is not None


# ---- scripts/grant-state-change.sh: the one-keystroke way to write the grant ----

class _TTYIn(__import__("io").StringIO):
    def isatty(self):
        return True


def test_grant_cli_writes_the_bound_grant_on_y(engagement):
    import io
    out = io.StringIO()
    assert G.request_state_change_grant(stdin=_TTYIn("y\n"), stdout=out) is True
    assert "target-corp.com" in out.getvalue() and "[y/N]" in out.getvalue()
    assert scc.consume_approval("api.target-corp.com", ["POST"], "a" * 32) is not None


def test_grant_cli_keeps_an_existing_canary_grant(engagement):
    import io
    _grant("canary_submit: true\nreal_submit_cap_per_walk: 50\n")
    assert G.request_state_change_grant(stdin=_TTYIn("yes\n"), stdout=io.StringIO()) is True
    g = G.load_grant()
    assert g is not None and g.real_submit_cap_per_walk == 50


@pytest.mark.parametrize("answer", ["\n", "n\n", "no\n"])
def test_grant_cli_declines(engagement, answer):
    import io
    assert G.request_state_change_grant(stdin=_TTYIn(answer), stdout=io.StringIO()) is False
    assert not os.path.exists(G.grant_path())


def test_grant_cli_refuses_without_a_terminal(engagement):
    import io
    assert G.request_state_change_grant(stdin=io.StringIO("y\n"), stdout=io.StringIO()) is False
    assert not os.path.exists(G.grant_path())


def test_grant_cli_refuses_a_symlinked_grant(engagement, tmp_path):
    import io
    target = tmp_path / "elsewhere.yaml"
    target.write_text("canary_submit: true\n")
    os.symlink(target, G.grant_path())
    assert G.request_state_change_grant(stdin=_TTYIn("y\n"), stdout=io.StringIO()) is False
    assert target.read_text() == "canary_submit: true\n"
