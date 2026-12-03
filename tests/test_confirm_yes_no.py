"""User decision 2026-12-03: every human confirm prompt is a simple y/n.

The human still has to be at a real terminal (isatty), the token is still
single-use / time-limited / bound to what the prompt showed. Only the long
type-it-back phrase is gone. Anything other than y/yes (including a bare
Enter) declines. The old typed phrase keeps working.
"""
import io
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers"))

import hook_confirm  # noqa: E402
import rce_confirm  # noqa: E402
import state_change_confirm as scc  # noqa: E402


class _TTY(io.StringIO):
    def isatty(self):
        return True


YES = ["y\n", "Y\n", "yes\n", "YES\n", "  y  \n"]
NO = ["\n", "n\n", "no\n", "yes please\n", "yy\n", "nope\n", ""]


@pytest.mark.parametrize("answer", YES)
def test_rce_confirm_accepts_y(tmp_path, answer):
    path = str(tmp_path / "t.json")
    assert rce_confirm.request_confirmation("example.com", stdin=_TTY(answer), stdout=io.StringIO(), path=path)
    assert rce_confirm.check_and_consume("example.com", path=path)


@pytest.mark.parametrize("answer", NO)
def test_rce_confirm_declines_anything_else(tmp_path, answer):
    path = str(tmp_path / "t.json")
    assert not rce_confirm.request_confirmation("example.com", stdin=_TTY(answer), stdout=io.StringIO(), path=path)
    assert not os.path.exists(path)


def test_rce_confirm_still_accepts_typed_target(tmp_path):
    path = str(tmp_path / "t.json")
    assert rce_confirm.request_confirmation("example.com", stdin=_TTY("example.com\n"), stdout=io.StringIO(),
                                            path=path)


def test_rce_confirm_y_still_needs_a_real_terminal(tmp_path):
    path = str(tmp_path / "t.json")
    assert not rce_confirm.request_confirmation("example.com", stdin=io.StringIO("y\n"), stdout=io.StringIO(),
                                                path=path)


def test_rce_confirm_prompt_shows_target_and_y_n(tmp_path):
    out = io.StringIO()
    rce_confirm.request_confirmation("example.com", stdin=_TTY("n\n"), stdout=out, path=str(tmp_path / "t"))
    text = out.getvalue()
    assert "example.com" in text and "[y/N]" in text


@pytest.mark.parametrize("answer", YES)
def test_hook_confirm_accepts_y(tmp_path, answer):
    path = str(tmp_path / "h.json")
    assert hook_confirm.request_confirmation(stdin=_TTY(answer), stdout=io.StringIO(), path=path)


@pytest.mark.parametrize("answer", NO)
def test_hook_confirm_declines_anything_else(tmp_path, answer):
    path = str(tmp_path / "h.json")
    assert not hook_confirm.request_confirmation(stdin=_TTY(answer), stdout=io.StringIO(), path=path)


def test_hook_confirm_y_still_needs_a_real_terminal(tmp_path):
    assert not hook_confirm.request_confirmation(stdin=io.StringIO("y\n"), stdout=io.StringIO(),
                                                 path=str(tmp_path / "h.json"))


def test_state_change_confirm_accepts_y_and_stays_bound(tmp_path, monkeypatch):
    monkeypatch.setenv("HUNTMCP_STATE_CHANGE_CONFIRM_PATH", str(tmp_path / "s.json"))
    assert scc.request_confirmation("api.example.com", ["POST"], "a" * 32, stdin=_TTY("y\n"),
                                    stdout=io.StringIO())
    # bound to exactly what was shown: other host / method / fingerprint not approved
    assert scc.consume_approval("other.example.com", ["POST"], "a" * 32, allow_grant=False) is None
    assert scc.consume_approval("api.example.com", ["DELETE"], "a" * 32, allow_grant=False) is None
    assert scc.consume_approval("api.example.com", ["POST"], "b" * 32, allow_grant=False) is None
    assert scc.consume_approval("api.example.com", ["POST"], "a" * 32, allow_grant=False) is not None
    assert scc.consume_approval("api.example.com", ["POST"], "a" * 32, allow_grant=False) is None  # single use


def test_capture_confirm_accepts_y(monkeypatch):
    import capture_confirm
    assert capture_confirm.is_yes("y") and capture_confirm.is_yes("YES")
    assert not capture_confirm.is_yes("") and not capture_confirm.is_yes("no")
