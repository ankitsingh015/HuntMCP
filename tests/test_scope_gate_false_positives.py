"""Scope-gate false-positive fixes, each paired with the true positive of the
same shape that must stay BLOCKED.

Every case runs through scope_gate_hook.main() (the real PreToolUse entry
point) against a real engagement.yaml, so a fix that only changed a helper
but not the decision would fail here. Exit 0 = allowed, 2 = blocked.
"""

import io
import json

import engagement_paths
import pytest
import scope_gate_hook as hook
from scope_guard import Engagement, detect_scope_conflicts, is_in_scope

ENGAGEMENT = """target: app.target-corp.com
in_scope:
  - "*.target-corp.com"
  - "Api.Partner-Corp.com"
  - "2001:db8::10"
out_of_scope:
  - "Admin.Target-Corp.com"
"""


@pytest.fixture(autouse=True)
def _engagement(monkeypatch, tmp_path):
    # Same isolation as tests/test_scope_gate_hook.py: no active pointer, so
    # load_engagement() reads ./engagement.yaml from this test's tmp_path.
    monkeypatch.setattr(engagement_paths, "ACTIVE_POINTER", str(tmp_path / ".not-really-active"))
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text(ENGAGEMENT)


def _bash(monkeypatch, command):
    payload = {"tool_name": "Bash", "tool_input": {"command": command}}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
    return hook.main()


def _mcp(monkeypatch, tool, tool_input):
    payload = {"tool_name": tool, "tool_input": tool_input}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
    return hook.main()


# --- FP1: a URL-ish regex next to a curl used to crash urlsplit -------------
# `https://[^"]+` is not a valid URL (bracket that is not IPv6), urlsplit
# raised ValueError and the whole command was blocked as "internal error".
# Reproduced live in this repo's own session (JS mining pipeline).

@pytest.mark.parametrize("command", [
    "curl -s https://app.target-corp.com/main.js | grep -oE 'https://[^\"]+'",
    "curl -s https://app.target-corp.com/main.js | grep -o \"https://[a-z0-9.-]*\\.target-corp\\.com\"",
    "curl -s https://app.target-corp.com/ | sed -n 's#https://[^/]*##p'",
])
def test_fp_url_regex_in_grep_after_curl_is_allowed(monkeypatch, command):
    assert _bash(monkeypatch, command) == 0


@pytest.mark.parametrize("command", [
    # curl's own URL globbing makes `[a-z]` real: it contacts a.evil-corp.com..
    "curl 'https://[a-z].evil-corp.com/x'",
    "curl -s https://app.target-corp.com/ | grep x && curl 'https://[0-9].evil-corp.com/'",
    # Unbalanced bracket: still names evil-corp.com.
    "curl 'https://[evil-corp.com/x'",
    # A malformed URL inside a scanner's host flag still reaches the
    # position-aware scan.
    "nuclei -u 'https://[x].evil-corp.com'",
    # curl range globs that expand to an out-of-scope host / metadata IP
    # with no host-shaped text left for HOSTNAME_RE to find:
    "curl 'https://evil-cor[p-p].com/'",
    "curl 'https://[1-1]69.254.169.254/latest/meta-data/'",
    "curl 'https://u:p@evil-cor[p-p].com/'",
    "curl 'https://evil-cor[p-p].com$x/'",
    # a curl {set} can delete the regex-looking character again
    "curl 'https://evil-cor[p-p].com{^,}/'",
    # quote-misaligned piece split must not hide it (URL_RE is position-free)
    "curl -A 'x;' 'https://evil-cor[p-p].com/'",
])

def test_tp_unparsable_url_naming_out_of_scope_host_still_blocked(monkeypatch, command):
    assert _bash(monkeypatch, command) == 2



# --- FP2: host case and trailing dot ----------------------------------------

@pytest.mark.parametrize("command", [
    "curl APP.Target-Corp.com/x",
    "curl https://app.target-corp.com./x",
    "curl https://api.partner-corp.com/x",  # in_scope entry written Api.Partner-Corp.com
])
def test_fp_case_and_trailing_dot_in_scope_allowed(monkeypatch, command):
    assert _bash(monkeypatch, command) == 0


def test_fp_mcp_uppercase_in_scope_target_allowed(monkeypatch):
    assert _mcp(monkeypatch, "mcp__nuclei-mcp__scan_target", {"target": "APP.TARGET-CORP.COM"}) == 0


@pytest.mark.parametrize("command", [
    "curl EVIL-CORP.COM/x",
    "curl https://evil-corp.com./x",
    "curl https://www.partner-corp.com/x",  # only Api.Partner-Corp.com is in scope
])
def test_tp_case_and_trailing_dot_out_of_scope_still_blocked(monkeypatch, command):
    assert _bash(monkeypatch, command) == 2


@pytest.mark.parametrize("command", [
    "curl https://admin.target-corp.com/x",
    "curl https://ADMIN.target-corp.com/x",
    "curl https://admin.target-corp.com./x",
])
def test_tp_mixed_case_out_of_scope_entry_now_excludes(monkeypatch, command):
    # Was a FAIL-OPEN bypass: fnmatch is case-sensitive on POSIX, so
    # `out_of_scope: Admin.Target-Corp.com` excluded nothing and the
    # `*.target-corp.com` wildcard let admin.target-corp.com through.
    assert _bash(monkeypatch, command) == 2


def test_tp_mixed_case_out_of_scope_entry_excludes_mcp(monkeypatch):
    assert _mcp(monkeypatch, "mcp__nuclei-mcp__scan_target", {"target": "admin.target-corp.com"}) == 2


# --- FP3: IPv6 literal in scope ---------------------------------------------

@pytest.mark.parametrize("command", [
    "nmap -sV 2001:db8::10",
    "curl -g 'https://[2001:db8::10]/x'",
])
def test_fp_in_scope_ipv6_allowed(monkeypatch, command):
    assert _bash(monkeypatch, command) == 0


def test_fp_in_scope_ipv6_mcp_bracket_port_allowed(monkeypatch):
    assert _mcp(monkeypatch, "mcp__nuclei-mcp__scan_target", {"target": "[2001:db8::10]:443"}) == 0


@pytest.mark.parametrize("command", [
    "nmap -sV 2001:db8::11",
    "curl -g 'https://[2001:db8::bad]/x'",
    "nmap -sV 2001:4860:4860::8888",
])
def test_tp_out_of_scope_ipv6_still_blocked(monkeypatch, command):
    assert _bash(monkeypatch, command) == 2


def test_tp_out_of_scope_ipv6_mcp_still_blocked(monkeypatch):
    assert _mcp(monkeypatch, "mcp__nuclei-mcp__scan_target", {"target": "[2001:db8::11]:443"}) == 2


# --- FP4: curl/wget local-file flag values read as hosts --------------------

@pytest.mark.parametrize("command", [
    "curl -s https://app.target-corp.com/ -c cookies.jar",
    "curl -s https://app.target-corp.com/ --cacert burp.der",
    "curl -s https://app.target-corp.com/ -D resp.headers",
    "curl -s https://app.target-corp.com/ --cert client.pem --key client.key",
    "curl -K req.conf https://app.target-corp.com/",
    "wget -o fetch.log https://app.target-corp.com/x",
    "wget --save-cookies jar.cookies https://app.target-corp.com/x",
])
def test_fp_curl_wget_local_file_flag_values_allowed(monkeypatch, command):
    assert _bash(monkeypatch, command) == 0


@pytest.mark.parametrize("command", [
    # The real destination after a file flag is still checked...
    "curl -c cookies.jar evil-corp.com/x",
    "curl --cacert burp.der https://evil-corp.com/x",
    "wget -o fetch.log evil-corp.com/x",
    # ...and flags that DO name a contacted host were not added to the skip.
    "curl -x evil-corp.com:8080 https://app.target-corp.com/",
    "curl --preproxy evil-corp.com https://app.target-corp.com/",
])
def test_tp_destination_next_to_file_flags_still_blocked(monkeypatch, command):
    assert _bash(monkeypatch, command) == 2


# --- FP5: watch-mcp local-only tools ----------------------------------------

@pytest.mark.parametrize("tool", ["stop_watch", "get_watch_history"])
def test_fp_watch_mcp_local_tools_not_gated(monkeypatch, tool):
    # Pure SQLite UPDATE/SELECT -- pausing a watch left over from a previous
    # engagement must not need that domain to be in the CURRENT scope.
    assert _mcp(monkeypatch, f"mcp__watch-mcp__{tool}", {"target": "old-engagement-corp.com"}) == 0


@pytest.mark.parametrize("tool", ["start_watch", "check_target", "some_future_tool"])
def test_tp_watch_mcp_network_and_unknown_tools_still_gated(monkeypatch, tool):
    assert _mcp(monkeypatch, f"mcp__watch-mcp__{tool}", {"target": "old-engagement-corp.com"}) == 2


def test_tp_local_only_name_on_other_server_still_gated(monkeypatch):
    # The exemption is per server: a same-named tool elsewhere is not exempt.
    assert _mcp(monkeypatch, "mcp__nuclei-mcp__stop_watch", {"target": "evil-corp.com"}) == 2


# --- scope_guard unit level (used by every MCP server's in-code check too) --

def _eng(in_scope, out_of_scope=()):
    return Engagement(target="t", in_scope=list(in_scope), out_of_scope=list(out_of_scope))


def test_is_in_scope_normalises_case_and_trailing_dot_both_sides():
    eng = _eng(["App.Target-Corp.com.", "*.Wild-Corp.com"])
    assert is_in_scope("app.target-corp.com", eng)
    assert is_in_scope("APP.TARGET-CORP.COM.", eng)
    assert is_in_scope("https://X.wild-corp.com/a", eng)
    assert not is_in_scope("evil-corp.com", eng)
    assert not is_in_scope("app.target-corp.com.evil-corp.com", eng)


def test_is_in_scope_out_of_scope_case_insensitive_and_exact_in_scope_still_wins():
    eng = _eng(["*.target-corp.com", "Shop.Target-Corp.com"], ["Admin.Target-Corp.com", "*.TARGET-CORP.COM"])
    assert not is_in_scope("admin.target-corp.com", eng)
    # exact in_scope literal beats a WILDCARD out_of_scope (existing rule),
    # now also when the two differ only in case
    assert is_in_scope("shop.target-corp.com", eng)
    assert not is_in_scope("other.target-corp.com", eng)


def test_is_in_scope_ipv6_forms():
    eng = _eng(["2001:db8::10"])
    assert is_in_scope("2001:db8::10", eng)
    assert is_in_scope("[2001:db8::10]:443", eng)
    assert is_in_scope("http://[2001:db8::10]:8080/x", eng)
    assert not is_in_scope("2001:db8::11", eng)
    assert not is_in_scope("[2001:db8::11]:443", eng)
    # the old split-on-first-colon bug reduced every IPv6 to its first group
    assert not is_in_scope("2001:db8::10", _eng(["2001"]))


# --- code-review follow-ups -------------------------------------------------

def test_tp_non_bracket_urlsplit_error_still_fails_closed(monkeypatch):
    # urlsplit also raises when the host's NFKC form contains / ? # @ :
    # (fullwidth U+FF0F here). The bracket fallback must not apply: its raw
    # host text `evil-corp.com\uff0fx.json` ends in .json and would be
    # exempted as a "filename".
    # The `-A 'x;'` quote-split hides the URL from the position-aware scan,
    # so URL_RE is the only thing that sees it.
    assert _bash(monkeypatch, "curl 'https://evil-corp.com\uff0fx.json'") == 2
    assert _bash(monkeypatch, "curl -A 'x;' 'https://evil-corp.com\uff0fx.json'") == 2


def test_tp_glob_candidate_not_truncated_to_bracket_content(monkeypatch, tmp_path):
    # An in_scope pattern that matches only the bracket CONTENT ("1-1"), not
    # the whole glob text, must not let a curl glob to the metadata IP through.
    (tmp_path / "engagement.yaml").write_text("target: t\nin_scope:\n  - '*-1'\nout_of_scope: []\n")
    assert _bash(monkeypatch, "curl 'https://[1-1]69.254.169.254/latest/meta-data/'") == 2
    assert not is_in_scope("[a-z].evil-corp.com", _eng(["a*"]))


def test_detect_scope_conflicts_sees_mixed_case_entries():
    eng = _eng(["App.Target-Corp.com"], ["app.target-corp.com"])
    assert len(detect_scope_conflicts(eng)) == 1
    eng = _eng(["App.Target-Corp.com"], ["*.TARGET-CORP.COM"])
    assert len(detect_scope_conflicts(eng)) == 1


# --- security-review follow-ups --------------------------------------------

@pytest.mark.parametrize("command", [
    # IPv6 zone id: curl accepts any zone text, so the regex-looking `*` is
    # not proof this is a grep pattern; the address is the metadata IP.
    'curl "http://[::ffff:a9fe:a9fe%*%]/latest/meta-data/"',
    'curl -g "http://[2001:db8::1%25+%]/"',
    # Shell pathname globbing can turn `...*` into a real host for curl.
    "curl http://16[9-9].254.169.254*/latest/meta-data/",
    "curl http://evil[a-a].com*/x",
])
def test_tp_regex_looking_but_real_curl_destination_still_blocked(monkeypatch, command):
    assert _bash(monkeypatch, command) == 2


# ---- 2026-12-04: only the host the tool really contacts is scope-checked ------
# User decision: a correct in-scope command must never be blocked because some
# OTHER URL appears in its request data, a header value, an echo/grep, or a
# redirect target. The real destination is still checked, every time.

@pytest.mark.parametrize("command", [
    """curl -s -X POST https://app.target-corp.com/api/fetch -d '{"url":"http://abc123.oast.fun/x"}'""",
    """curl https://app.target-corp.com/xml -H 'Content-Type: application/xml' --data '<a xmlns="http://www.w3.org/1999/xhtml"/>'""",
    """curl -A "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)" https://app.target-corp.com/""",
    """curl -e https://www.google.com/ https://app.target-corp.com/""",
    """curl -H 'Referer: https://www.google.com/' -H 'Origin: https://other-site.com' https://app.target-corp.com/""",
    """curl https://app.target-corp.com/ ; echo "docs: https://docs.other.com/page" """,
    """curl -s https://app.target-corp.com/ | grep -o 'https://cdn.other.com/[a-z.]*'""",
    """curl -s https://app.target-corp.com/ > notes.md""",
    """curl -s https://app.target-corp.com/ -o out.html && grep https://cdn.other.com out.html""",
    """wget --post-data 'u=http://abc.oast.fun' https://app.target-corp.com/form""",
    """curl -s 'https://crt.sh/?q=%25.target-corp.com&output=json'""",
    """curl -s 'https://web.archive.org/cdx/search/cdx?url=target-corp.com/*&output=json'""",
    """curl -s https://abc123.oast.fun/""",
    """curl -s https://xyz.oastify.com/""",
    """nuclei -u https://app.target-corp.com -t https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/http/x.yaml""",
])
def test_fp_only_the_contacted_host_is_checked(monkeypatch, command):
    assert _bash(monkeypatch, command) == 0, command


@pytest.mark.parametrize("command", [
    """curl -d 'x=1' https://evil-corp.com/""",
    """curl -d 'u=http://abc.oast.fun' https://evil-corp.com/""",
    """echo https://evil-corp.com | xargs curl""",
    """echo https://evil-corp.com | curl -K -""",
    """curl https://app.target-corp.com/ ; bash -c "curl https://evil-corp.com" """,
    """curl https://app.target-corp.com/ ; python3 -c "import urllib.request as u; u.urlopen('https://evil-corp.com')" """,
    """curl -H "Host: evil-corp.com" https://app.target-corp.com/""",
    """curl -d "$(curl -s https://evil-corp.com)" https://app.target-corp.com/""",
    """curl `echo https://evil-corp.com`""",
    """curl 'z -d ' https://evil-corp.com ''""",
    """curl -d @- https://app.target-corp.com/ ; curl https://evil-corp.com/""",
    """nuclei -u https://app.target-corp.com -t https://evil-corp.com/t.yaml""",
    """nuclei -u https://crt.sh""",
    """curl -x http://evil-corp.com:8080 https://app.target-corp.com/""",
    """curl --url https://evil-corp.com/ https://app.target-corp.com/""",
    """curl https://evil-corp.com/ > notes.md""",
    """curl -s https://169.254.169.254/latest/meta-data/""",
])
def test_tp_the_contacted_host_is_still_blocked(monkeypatch, command):
    assert _bash(monkeypatch, command) == 2, command


@pytest.mark.parametrize("command", [
    "echo https://evil-corp.com > urls.txt && curl -K urls.txt",
    "echo url=https://evil-corp.com > c.cfg; curl --config c.cfg",
    "echo https://evil-corp.com > u.txt; wget -i u.txt",
    "echo https://evil-corp.com > u.txt; wget --input-file=u.txt",
    "echo https://evil-corp.com > t.txt; nuclei -l t.txt",
    "echo https://evil-corp.com > t.txt; httpx -list t.txt",
    "curl -H 'host : evil-corp.com' https://app.target-corp.com/",
    "curl -H 'HOST:\tevil-corp.com' https://app.target-corp.com/",
])
def test_tp_file_fed_targets_and_host_header_variants_still_blocked(monkeypatch, command):
    assert _bash(monkeypatch, command) == 2, command


def test_fp_tool_name_only_echoed_does_not_cancel_passive_exemption(monkeypatch):
    assert _bash(monkeypatch, "echo 'running nuclei next'; curl -s 'https://crt.sh/?q=target-corp.com'") == 0


@pytest.mark.parametrize("command", [
    "curl -sL https://app.target-corp.com/ ; echo 'see https://docs.other.com'",
    "curl -s https://app.target-corp.com/ | grep -i 'https://cdn.other.com'",
])
def test_fp_common_flags_do_not_force_the_old_strict_scan(monkeypatch, command):
    assert _bash(monkeypatch, command) == 0, command


@pytest.mark.parametrize("command", [
    "curl <&0 https://evil-corp.com/",
    "curl 2>&0 https://evil-corp.com/",
    "wget >&3 https://evil-corp.com/ 3>/dev/null",
    "<&0 nuclei -u https://github.com/",
    "curl --variable u=https://evil-corp.com/ --expand-url '{{u}}'",
    "echo https://evil-corp.com/ > /tmp/u.txt && xargs -a /tmp/u.txt curl",
    "echo https://evil-corp.com/ > /tmp/u.txt && xargs --arg-file=/tmp/u.txt curl",
    "nuclei -t https://raw.githubusercontent.com/a.yaml,https://evil-corp.com/t.yaml -u https://app.target-corp.com",
])
def test_tp_security_review_round6_still_blocked(monkeypatch, command):
    assert _bash(monkeypatch, command) == 2, command


@pytest.mark.parametrize("command", [
    "curl -s https://app.target-corp.com/ 2>&1 | grep 'https://cdn.other.com'",
    "curl -s https://app.target-corp.com/ > out.html 2>/dev/null",
])
def test_fp_ordinary_redirects_still_allowed(monkeypatch, command):
    assert _bash(monkeypatch, command) == 0, command
