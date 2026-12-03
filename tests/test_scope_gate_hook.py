import io
import json

import engagement_paths
import pytest
import rce_confirm
import scope_gate_hook as hook


class _FakeTTY(io.StringIO):
    """Same stand-in as tests/test_rce_confirm.py's -- a stdin that
    reports itself as a real interactive terminal, the one property an
    agent's own Bash tool call can never satisfy."""

    def isatty(self):
        return True


@pytest.fixture(autouse=True)
def _isolated_active_engagement(monkeypatch, tmp_path):
    """Every test in this file must be isolated from whatever real
    engagement (if any) is actually active in this repo right now.
    scope_guard/budget_guard/audit_log/etc. correctly follow WHICHEVER
    engagement is currently active (by design -- confirmed live: a real
    active engagement correctly overrides a test's own chdir()'d
    engagement.yaml, exactly as intended). That means a stale
    data/.active-engagement pointer left behind by a real audit would
    otherwise silently make every "in scope" test below see the wrong
    engagement instead of the one it writes into its own tmp_path --
    this is exactly what caused this file's 5 hardest-to-diagnose
    failures (2026-08-31): they looked like "no engagement.yaml found"
    but were actually "found the WRONG one, frozen in from whatever was
    active when this module first imported." Point ACTIVE_POINTER at a
    path inside this test's own tmp_path that deliberately never has a
    file written to it, so every test here starts from a guaranteed
    "no active engagement" regardless of real repo state."""
    monkeypatch.setattr(engagement_paths, "ACTIVE_POINTER", str(tmp_path / ".not-really-active"))


def test_safe_test_host_recognized():
    assert hook._is_safe_test_host("example.com") is True
    assert hook._is_safe_test_host("localhost") is True
    assert hook._is_safe_test_host("127.0.0.1") is True
    assert hook._is_safe_test_host("evil-target.com") is False


def test_safe_test_host_private_ip_ranges_are_not_exempt():
    # 2026-11-22 scope-bypass fix: RFC1918/link-local IPs used to be exempt
    # here, letting any Tier-2 tool reach the operator's LAN or the cloud
    # metadata endpoint under an unrelated engagement. They now need an
    # explicit in_scope entry; only loopback stays exempt.
    assert hook._is_safe_test_host("192.168.1.1") is False
    assert hook._is_safe_test_host("10.0.0.5") is False
    assert hook._is_safe_test_host("169.254.169.254") is False
    assert hook._is_safe_test_host("8.8.8.8") is False


def test_extract_hosts_from_bash_ignores_non_tier2_binary():
    assert hook._extract_hosts_from_bash("go install github.com/foo/bar@latest") == []


def test_extract_hosts_from_bash_flags_tier2_binary():
    hosts = hook._extract_hosts_from_bash("subfinder -d realtarget-corp.com -silent")
    assert "realtarget-corp.com" in hosts


def test_extract_hosts_from_bash_exempts_safe_hosts():
    assert hook._extract_hosts_from_bash("subfinder -d example.com") == []


def test_extract_hosts_from_tool_input_known_keys():
    hosts = hook._extract_hosts_from_tool_input({"domains": "realtarget-corp.com,example.com"})
    assert hosts == ["realtarget-corp.com"]


def test_extract_hosts_from_tool_input_ignores_unknown_keys():
    assert hook._extract_hosts_from_tool_input({"keyword": "apache.example.com"}) == []


def test_extract_hosts_from_bash_flags_raw_curl():
    """Regression: curl had no dedicated MCP wrapper, so it was previously
    invisible to this hook entirely -- the exact bypass path an external
    curl-heavy skill library's procedures would have exploited by
    construction (see the recon-skills content review)."""
    hosts = hook._extract_hosts_from_bash("curl https://realtarget-corp.com/api")
    assert "realtarget-corp.com" in hosts


def test_extract_hosts_from_bash_flags_raw_wget():
    hosts = hook._extract_hosts_from_bash("wget https://realtarget-corp.com/file")
    assert "realtarget-corp.com" in hosts


def test_extract_hosts_from_bash_flags_curl_rl_wrapper():
    """Regression: scripts/curl-rl.sh (the 429-retry curl wrapper) must
    get identical scope treatment to raw curl -- calling it instead of
    curl must never be a way to silently skip host extraction just
    because the binary name changed."""
    hosts = hook._extract_hosts_from_bash("scripts/curl-rl.sh https://realtarget-corp.com/api")
    assert "realtarget-corp.com" in hosts


def test_extract_hosts_from_bash_curl_exempts_dev_infra():
    assert hook._extract_hosts_from_bash(
        "curl -sL https://raw.githubusercontent.com/foo/bar/main/README.md"
    ) == []


def test_extract_hosts_from_bash_curl_does_not_flag_url_path_as_a_second_host():
    """Regression: a blanket hostname regex over the whole command matches
    'file.txt' inside a URL path as if it were a second hostname. Real URL
    parsing (urlsplit) must be used so only the actual host is extracted."""
    hosts = hook._extract_hosts_from_bash(
        "curl -sL https://realtarget-corp.com/downloads/wordlist.txt"
    )
    assert hosts == ["realtarget-corp.com"]


def test_extract_hosts_from_bash_curl_does_not_flag_output_filename():
    """Regression: curl -o results.json / -d @payload.json are the single
    most common curl invocation shapes -- the bare-hostname fallback scan
    must not treat a file argument as a second host to scope-check."""
    hosts = hook._extract_hosts_from_bash("curl -o results.json https://realtarget-corp.com/data")
    assert hosts == ["realtarget-corp.com"]

    hosts = hook._extract_hosts_from_bash("curl -d @payload.json https://realtarget-corp.com/submit")
    assert hosts == ["realtarget-corp.com"]


def test_extract_hosts_from_bash_does_not_flag_email_domain_in_request_body():
    """Regression test reported live, independently, across two engagement
    retrospectives: a curl POST whose JSON body contained a free-text email
    address was blocked as "host not in scope" even though the actual
    request target was fully in scope -- an email address's domain is data
    being SENT, not a destination being contacted."""
    hosts = hook._extract_hosts_from_bash(
        "curl -X POST https://realtarget-corp.com/signup -d '{\"email\":\"tester@notarealhost.com\"}'"
    )
    assert hosts == ["realtarget-corp.com"]
    assert "notarealhost.com" not in hosts


def test_extract_hosts_from_bash_curl_exempts_attacker_origin_placeholder():
    """Regression: a CORS/CSRF PoC's -H 'Origin: https://evil.com' names the
    attacker's own probe origin, not a live target -- evil.com must not be
    treated as a second host requiring engagement.yaml scope."""
    hosts = hook._extract_hosts_from_bash(
        'curl https://realtarget-corp.com/api -H "Origin: https://evil.com"'
    )
    assert hosts == ["realtarget-corp.com"]


def test_extract_hosts_from_bash_does_not_flag_real_domain_in_header_value():
    """Regression test reported live across engagement retrospectives: a
    genuine (non-placeholder) domain in a header VALUE -- e.g. a Host-
    header-injection test's -H "X-Forwarded-Host: internal.example.org" --
    was still flagged as a second host requiring its own in_scope entry,
    even though it's data being sent, not the request's actual
    destination. Only realtarget-corp.com (the actual curl target) should
    be extracted."""
    hosts = hook._extract_hosts_from_bash(
        'curl https://realtarget-corp.com/api -H "X-Forwarded-Host: internal.example.org"'
    )
    assert hosts == ["realtarget-corp.com"]
    assert "internal.example.org" not in hosts


def test_extract_hosts_from_bash_does_not_flag_full_url_inside_header_value():
    """Same false-positive class as above, but the header value is a full
    URL (e.g. a Referer header for an open-redirect/CSRF PoC) rather than a
    bare hostname -- URL_RE itself would otherwise match it directly as if
    it were the request's real target."""
    hosts = hook._extract_hosts_from_bash(
        'curl https://realtarget-corp.com/api -H "Referer: https://otherdomain.com/page"'
    )
    assert hosts == ["realtarget-corp.com"]
    assert "otherdomain.com" not in hosts


def test_extract_hosts_from_bash_still_flags_out_of_scope_url_target():
    """The header-value fix must not swallow a genuine out-of-scope
    request target -- only the flag's OWN argument value is blanked, not
    the rest of the command."""
    hosts = hook._extract_hosts_from_bash(
        'curl https://out-of-scope-corp.com/api -H "X-Custom: some-value"'
    )
    assert hosts == ["out-of-scope-corp.com"]


def test_extract_hosts_from_bash_catches_command_substitution_inside_header_value():
    """Code-review finding #1: HEADER_VALUE_RE blanks a flag's WHOLE
    argument value before URL_RE/HOSTNAME_RE ever run -- including a
    command substitution smuggled inside it. `-H "X-Forwarded-Host:
    $(curl evil-exfil.com/x)"` is a REAL network call hidden inside what
    looks like inert header data; blanking it entirely hid that call from
    this hook's own scope check. A header value containing `$(` must be
    left exposed to normal host extraction instead of blanked."""
    hosts = hook._extract_hosts_from_bash(
        'curl https://realtarget-corp.com/api -H "X-Forwarded-Host: $(curl evil-exfil.com/x)"'
    )
    assert "evil-exfil.com" in hosts
    assert "realtarget-corp.com" in hosts


def test_extract_hosts_from_bash_still_flags_host_header_value_as_a_target():
    """Code-review finding #2: a `Host:` header's value is not inert data
    being SENT -- for vhost-routed backends it IS the effective
    destination (`curl https://allowed-corp.com -H "Host:
    internal-admin.example.org"` connects to allowed-corp.com's IP but
    routes to internal-admin.example.org's vhost). The blanket header-
    value exemption must carve the literal Host header name out so its
    value still reaches normal host extraction."""
    hosts = hook._extract_hosts_from_bash(
        'curl https://allowed-corp.com/api -H "Host: internal-admin.example.org"'
    )
    assert "internal-admin.example.org" in hosts
    assert "allowed-corp.com" in hosts


# GitHub issue #129 (recurring across engagements -- a past engagement 2026-11-05,
# behindthename.com 2026-11-12): the old bare-hostname fallback scanned the
# ENTIRE command string with HOSTNAME_RE and treated any word.word token as a
# host candidate, so dotted code identifiers (json.load, sys.path.insert,
# subprocess.run, api.hdr), bare filenames (login.php, add.php, A.jar) and
# $-variable strings -- appearing in an UNRELATED part of a command (a piped
# `python3 -c "..."`, a `for p in ...` loop, a `-o <file>` output arg) -- were
# mistaken for out-of-scope hostnames and blocked. The fix extracts a
# schemeless host only from a real network-destination argument of the Tier-2
# tool actually being invoked. These assert the false positives are NOT
# extracted while a genuine in-scope host in the SAME command still is, and
# that a bare out-of-scope host in a real host-arg position STILL blocks.

@pytest.mark.parametrize(
    "command",
    [
        # dotted code identifiers in a piped python one-liner (the original
        # an engagement json.load report) -- the curl target is in scope, the python
        # attribute/module access must not be read as a second host.
        'curl -s https://realtarget-corp.com/api | python3 -c "import sys, json; print(json.load(sys.stdin))"',
        'curl -s https://realtarget-corp.com/api | python3 -c "import subprocess; subprocess.run([1])"',
        'curl -s https://realtarget-corp.com/api | python3 -c "import sys; sys.path.insert(0, 1)"',
        # bare filenames enumerated in a shell loop (behindthename login.php/
        # add.php report) -- the `for` piece has no Tier-2 tool at all.
        'for p in login.php add.php; do curl "https://realtarget-corp.com/$p"; done',
        # a $-variable in the request path.
        'curl "https://realtarget-corp.com/api?u=$USER_ID"',
    ],
)
def test_issue129_does_not_flag_non_host_tokens_but_keeps_real_target(command):
    hosts = hook._extract_hosts_from_bash(command)
    assert hosts == ["realtarget-corp.com"], hosts


def test_issue129_does_not_flag_output_filename_with_uncommon_extension():
    """A.jar from the behindthename report: an output filename whose
    extension is NOT in NON_TLD_FILE_EXTENSIONS (so the existing exemption
    does not cover it) -- the curl -o/-O destination is never a scope-check
    candidate."""
    hosts = hook._extract_hosts_from_bash("curl -o A.jar https://realtarget-corp.com/app")
    assert hosts == ["realtarget-corp.com"], hosts
    hosts = hook._extract_hosts_from_bash("wget -O A.jar https://realtarget-corp.com/app")
    assert hosts == ["realtarget-corp.com"], hosts


def test_issue129_does_not_flag_dollar_var_host_token():
    """A $-containing token is a shell variable this hook cannot resolve --
    it must never be treated as a literal hostname to scope-check."""
    assert hook._extract_hosts_from_bash("subfinder -d $TARGET_DOMAIN") == []
    assert hook._extract_hosts_from_bash("nuclei -u $TARGET.example") == []


@pytest.mark.parametrize(
    "command",
    [
        "subfinder -d evilcorp.com",
        "httpx -u evilcorp.com",
        "katana -u evilcorp.com",
        "nuclei -u evilcorp.com",
        "sqlmap -u evilcorp.com",
        "ffuf -u evilcorp.com",
        "nmap -p 80 evilcorp.com",
        "curl evilcorp.com/admin",
        "curl -sL evilcorp.com/admin",
        "dalfox url evilcorp.com",
    ],
)
def test_issue129_still_extracts_bare_out_of_scope_host_in_a_real_host_arg(command):
    """The position-aware fix must NOT weaken real enforcement: a bare,
    schemeless out-of-scope host passed as an actual network-destination
    argument of any Tier-2 tool must still be extracted (and therefore
    scope-blocked)."""
    assert hook._extract_hosts_from_bash(command) == ["evilcorp.com"], command


def test_issue129_still_blocks_bare_out_of_scope_host_end_to_end(monkeypatch, tmp_path):
    """End-to-end companion: a bare out-of-scope host in a host-arg position
    must still fail closed (exit 2) through main()."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text(
        "target: realtarget-corp.com\nin_scope:\n  - realtarget-corp.com\nout_of_scope: []\n"
    )
    payload = {"tool_name": "Bash", "tool_input": {"command": "subfinder -d evilcorp.com"}}
    assert _run_main(monkeypatch, payload) == 2


def test_issue129_allows_in_scope_curl_piped_into_python(monkeypatch, tmp_path):
    """End-to-end companion to the unit tests above: the exact observed shape
    (an in-scope curl piped into a python one-liner using json.load) must be
    allowed, not blocked on the dotted identifier."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text(
        "target: realtarget-corp.com\nin_scope:\n  - realtarget-corp.com\nout_of_scope: []\n"
    )
    monkeypatch.setattr(hook, "_enforce_budget", lambda name: None)
    monkeypatch.setattr(hook, "_log_call", lambda *a, **k: None)
    payload = {"tool_name": "Bash", "tool_input": {
        "command": 'curl -s https://realtarget-corp.com/api | python3 -c "import sys, json; print(json.load(sys.stdin))"',
    }}
    assert _run_main(monkeypatch, payload) == 0


# Review follow-ups (code + security review of the #129 fix): the
# position-aware extractor must not itself fail OPEN on a valid flag form it
# didn't list, nor fail CLOSED (over-block) on a non-host argument.

@pytest.mark.parametrize(
    "command",
    [
        # ProjectDiscovery tools use SINGLE-dash long flags; the first draft
        # listed only the double-dash form, so `-domain`/`-target`/`-url`
        # silently escaped the scope check (fail-open regression).
        "subfinder -domain evilcorp.com",
        "subfinder --domain evilcorp.com",
        "nuclei -target evilcorp.com",
        "httpx -target evilcorp.com",
        "katana -url evilcorp.com",
    ],
)
def test_issue129_review_single_and_double_dash_long_host_flags_block(command):
    assert hook._extract_hosts_from_bash(command) == ["evilcorp.com"], command


def test_issue129_review_dalfox_sxss_subcommand_blocks():
    """dalfox's sxss subcommand takes a target just like url -- a bare
    out-of-scope host there must still be extracted (fail-open otherwise)."""
    assert hook._extract_hosts_from_bash("dalfox sxss evilcorp.com") == ["evilcorp.com"]


def test_issue129_review_nmap_value_flag_values_not_flagged_as_host():
    """A dotted value of an nmap value-flag (--script http-enum.nse, -oN
    scan.report) must not be mistaken for a second host (false-positive
    over-block of a legitimate in-scope scan)."""
    assert hook._extract_hosts_from_bash(
        "nmap --script http-enum.nse realtarget-corp.com"
    ) == ["realtarget-corp.com"]
    assert hook._extract_hosts_from_bash(
        "nmap -oN scan.report realtarget-corp.com"
    ) == ["realtarget-corp.com"]


def test_issue129_review_nmap_boolean_flag_before_host_still_extracts():
    """Guard against the obvious wrong fix for the above (skip every
    post-flag token): a boolean nmap flag before the target must NOT cause
    the real host to be skipped (that would be a fail-open regression)."""
    assert hook._extract_hosts_from_bash("nmap -sV realtarget-corp.com") == ["realtarget-corp.com"]
    assert hook._extract_hosts_from_bash("nmap -Pn -sV realtarget-corp.com") == ["realtarget-corp.com"]


def test_issue129_review_list_file_argument_is_not_a_host():
    """-l/-list/-dL/-iL point at a FILE of hosts, not a host -- the filename
    (even one with a non-exempt extension like .lst) must never itself be
    scope-checked as a host, or the fix re-introduces the #129 over-block
    class for a bread-and-butter recon command."""
    assert hook._extract_hosts_from_bash("httpx -l targets.lst") == []
    assert hook._extract_hosts_from_bash("nuclei -l targets.lst") == []
    assert hook._extract_hosts_from_bash("subfinder -dL domains.lst") == []
    assert hook._extract_hosts_from_bash("nmap -iL targets.lst") == []


def test_mcp_server_name_parses_correctly():
    assert hook._mcp_server_name("mcp__httpx-mcp__screenshot_hosts") == "httpx-mcp"
    assert hook._mcp_server_name("Bash") == ""


@pytest.mark.parametrize(
    "command",
    [
        "rm -rf scratch-test-dir/foo.txt",
        "rm foo",
        "rm",
        "/bin/rm -f x",
        "sudo rm -rf /tmp/x",
        "curl https://example.com && rm -rf data/",
        "rm -rf x; ls",
        "echo hi | rm -f x",
        "$(rm -rf x)",
    ],
)
def test_is_rm_command_detects_rm(command):
    assert hook._is_rm_command(command) is True


@pytest.mark.parametrize(
    "command",
    [
        "cat rm.log",
        "rmdir foo",
        "ls -la",
        "mv foo bar",
        'echo "do not rm this"',
        # Regression: a bare ')' from unrelated command text (e.g. a Python
        # tuple literal passed via python3 -c) must not be treated as a
        # sub-command boundary -- that would put whatever follows it into
        # its own piece and false-positive-block on an unrelated later "rm".
        "python3 -c \"print(('rm -rf x', True))\"",
        # Regression: a lone backtick from markdown inline code in a PR
        # body/commit message (e.g. `gh pr create --body "$(cat <<'EOF'
        # ... `rm -f file.txt` ... EOF)"`) must not be treated as opening a
        # command substitution -- caught this live 2026-08-26 writing this
        # very PR's own body text.
        "gh pr create --body \"See `rm -f scratch-file.txt` in the docs\"",
    ],
)
def test_is_rm_command_ignores_non_rm(command):
    assert hook._is_rm_command(command) is False


@pytest.mark.parametrize(
    "command",
    [
        "cat .env",
        "cat ./.env",
        "head -5 .env",
        "cat /home/ankit/HuntMCP/.env",
        "grep TOKEN .env",
        "less .env",
        "curl https://example.com && cat .env",
        "cat .env; ls",
        "echo hi | cat .env",
        # Regressions (code-review findings, CONFIRMED) -- found live,
        # none require adversarial cleverness:
        "echo $(cat .env)",  # ordinary command substitution, not evasion
        "echo $(head -c 100 .env)",
        "cp .env /tmp/x",  # stages exfiltration without an interpreter
        "mv .env /tmp/x",
        "sudo env cat .env",  # doubled sudo/env prefix
    ],
)
def test_reads_env_file_detects_direct_reads(command):
    assert hook._reads_env_file(command) is True


@pytest.mark.parametrize(
    "command",
    [
        "cat .env.example",  # documented, no real secrets, must stay readable
        "cat .envrc",  # a different tool's file, not this repo's secrets
        "cat keys.env",  # a differently-named file, not the real .env
        "ls -la",
        "echo hello",
        'echo "the file is called .env"',  # a string mentioning it, not a read
        "cp keys.env /tmp/x",  # differently-named file through a now-gated command
        "cp .env.example /tmp/x",  # documented file, no real secrets
        "mv notes.txt archive/",
    ],
)
def test_reads_env_file_ignores_non_matches(command):
    assert hook._reads_env_file(command) is False


def test_reads_env_file_ignores_prose_mentioning_env_in_a_heredoc():
    """Regression: found live writing this very fix's own commit message.
    git commit -m "$(cat <<'EOF' ... EOF)" is a common pattern in this
    repo's own workflow (see .claude/skills instructions for git commits);
    _CHAIN_SPLIT_RE splits on newlines, so a heredoc's multi-line PROSE
    BODY gets torn into one piece per line -- a documentation line that
    merely mentions ".env" as a word (not an actual file read) must not
    trip this, the same way _is_rm_command's own first-word-only check
    already protects against prose mentioning "rm"."""
    command = (
        "git commit -m \"$(cat <<'EOF'\n"
        "fix: scope secrets out of untrusted execution\n"
        "\n"
        "dotenv_loader.load_dotenv_if_present() dumped every key in .env into\n"
        "the process environment. Replaced with get_secret(), which falls\n"
        "back to .env only for the one requested key.\n"
        "EOF\n"
        ")\""
    )
    assert hook._reads_env_file(command) is False


def _run_main(monkeypatch, payload):
    # scope_guard.DEFAULT_PATH is bound from HUNTMCP_ENGAGEMENT_PATH once at
    # import time (same pattern as budget_guard.MAX_CALLS), so it can't be
    # overridden per-test via env var after the fact -- tests that need a
    # real engagement.yaml instead chdir into a tmp_path containing one at
    # the literal default relative name, which open() resolves at call time.
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
    return hook.main()


def test_main_blocks_rm_with_no_engagement_and_no_scope_check(monkeypatch, tmp_path):
    """rm is a blanket "never run, never ask" rule, not a scope rule -- must
    block even with no engagement.yaml and no in-scope host anywhere in the
    command, unlike every other Tier-2 check in this file which requires a
    real-looking target host to trigger at all."""
    monkeypatch.chdir(tmp_path)
    payload = {"tool_name": "Bash", "tool_input": {"command": "rm -rf scratch-test-dir/foo.txt"}}
    assert _run_main(monkeypatch, payload) == 2


def test_main_blocks_rm_even_with_in_scope_engagement(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text(
        "target: realtarget-corp.com\nin_scope:\n  - realtarget-corp.com\nout_of_scope: []\n"
    )
    payload = {"tool_name": "Bash", "tool_input": {"command": "rm -rf data/engagements/realtarget-corp"}}
    assert _run_main(monkeypatch, payload) == 2


def test_main_blocks_env_file_read_with_no_engagement_and_no_scope_check(monkeypatch, tmp_path, capsys):
    """S3 (secrets scoped out of untrusted execution): reading .env
    directly is a blanket 'never run, never ask' rule, same category as
    the rm-block above -- must block even with no engagement.yaml and no
    in-scope host anywhere in the command."""
    monkeypatch.chdir(tmp_path)
    payload = {"tool_name": "Bash", "tool_input": {"command": "cat .env"}}
    assert _run_main(monkeypatch, payload) == 2
    assert "BLOCKED" in capsys.readouterr().err


def test_main_blocks_env_file_read_even_with_in_scope_engagement(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text(
        "target: realtarget-corp.com\nin_scope:\n  - realtarget-corp.com\nout_of_scope: []\n"
    )
    payload = {"tool_name": "Bash", "tool_input": {"command": "cat .env"}}
    assert _run_main(monkeypatch, payload) == 2


# S-GATE adversarial-regression finding: _is_rm_command()/_reads_env_file()
# share _strip_prefix_words() with _writes_protected_path() -- the same
# wrapper-word fix that closed the S6 hook-tamper-resistance bypass (see
# test_hook_tamper_resistance.py) closes the identical bypass shape here.
@pytest.mark.parametrize("wrapped_command", [
    "timeout 5 rm -rf scratch-test-dir/foo.txt",
    "nice rm -rf scratch-test-dir/foo.txt",
    "timeout --signal=KILL 5 rm -rf scratch-test-dir/foo.txt",
])
def test_main_blocks_rm_behind_a_wrapper(monkeypatch, tmp_path, wrapped_command):
    monkeypatch.chdir(tmp_path)
    assert _run_main(monkeypatch, {"tool_name": "Bash", "tool_input": {"command": wrapped_command}}) == 2


@pytest.mark.parametrize("wrapped_command", [
    "timeout 5 cat .env",
    "nice cat .env",
    "timeout --signal=KILL 5 cat .env",
])
def test_main_blocks_env_file_read_behind_a_wrapper(monkeypatch, tmp_path, wrapped_command):
    monkeypatch.chdir(tmp_path)
    assert _run_main(monkeypatch, {"tool_name": "Bash", "tool_input": {"command": wrapped_command}}) == 2


def test_main_allows_reading_env_example_file(monkeypatch, tmp_path):
    """Regression: .env.example is documented, contains no real secrets,
    and is referenced by name elsewhere in this codebase -- must stay
    readable, not swept up by the .env block."""
    monkeypatch.chdir(tmp_path)
    payload = {"tool_name": "Bash", "tool_input": {"command": "cat .env.example"}}
    assert _run_main(monkeypatch, payload) == 0


def test_main_allows_plain_bash(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)  # no engagement.yaml here -- must not matter for a plain command
    assert _run_main(monkeypatch, {"tool_name": "Bash", "tool_input": {"command": "git status"}}) == 0


def test_main_allows_safe_host_with_no_engagement(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    payload = {"tool_name": "Bash", "tool_input": {"command": "subfinder -d example.com"}}
    assert _run_main(monkeypatch, payload) == 0


def test_main_blocks_real_target_with_no_engagement(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    payload = {"tool_name": "Bash", "tool_input": {"command": "subfinder -d realtarget-corp.com"}}
    assert _run_main(monkeypatch, payload) == 2


def test_main_allows_in_scope_target(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text(
        "target: realtarget-corp.com\nin_scope:\n  - realtarget-corp.com\nout_of_scope: []\n"
    )
    payload = {"tool_name": "Bash", "tool_input": {"command": "nuclei -u realtarget-corp.com"}}
    assert _run_main(monkeypatch, payload) == 0


def test_main_blocks_out_of_scope_target(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text(
        "target: realtarget-corp.com\nin_scope:\n  - realtarget-corp.com\nout_of_scope: []\n"
    )
    payload = {"tool_name": "Bash", "tool_input": {"command": "nuclei -u someothersite.com"}}
    assert _run_main(monkeypatch, payload) == 2


# C1a: fetch_with_provenance is case-mcp's third TIER2_MCP_TOOLS entry
# (alongside determinism_gate/run_counterfactual) -- unlike those two, its
# own `url` arg IS the exact URL it fetches (no base_request indirection),
# so this hook's early-filter check on it is a real pre-check, not just a
# label. These three tests prove the mixed-server dispatch (TIER2_MCP_TOOLS)
# actually gates it, and that it did NOT accidentally widen the gate to
# every tool on case-mcp.

def test_main_blocks_fetch_with_provenance_out_of_scope_url(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text(
        "target: realtarget-corp.com\nin_scope:\n  - realtarget-corp.com\nout_of_scope: []\n"
    )
    payload = {"tool_name": "mcp__case-mcp__fetch_with_provenance",
               "tool_input": {"finding_id": 1, "url": "https://someothersite.com/x"}}
    assert _run_main(monkeypatch, payload) == 2


def test_main_allows_fetch_with_provenance_in_scope_url(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text(
        "target: realtarget-corp.com\nin_scope:\n  - realtarget-corp.com\nout_of_scope: []\n"
    )
    payload = {"tool_name": "mcp__case-mcp__fetch_with_provenance",
               "tool_input": {"finding_id": 1, "url": "https://realtarget-corp.com/x"}}
    assert _run_main(monkeypatch, payload) == 0


def test_main_does_not_gate_other_case_mcp_tools(monkeypatch, tmp_path):
    """add_evidence() is a purely local write (no real request) -- the
    mixed-server mechanism must leave it ungated even though it happens to
    take string args, same as log_experiment()/check_experiment_exists()
    already relied on before fetch_with_provenance existed."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text(
        "target: realtarget-corp.com\nin_scope:\n  - realtarget-corp.com\nout_of_scope: []\n"
    )
    payload = {"tool_name": "mcp__case-mcp__add_evidence",
               "tool_input": {"type": "request", "content": "x", "finding_id": 1}}
    assert _run_main(monkeypatch, payload) == 0


# S-GATE adversarial-regression finding (CONFIRMED, 4 independent
# verification passes, 9/10 confidence each -- see IMPLEMENTATION-TASK-
# TRACKER.md's S-GATE row): _extract_hosts_from_bash() used to gate Tier-2
# binary recognition on a bare `_first_word(command) not in
# TIER2_BASH_TOOLS` check -- unlike every other blanket check in this file
# (_is_rm_command/_reads_env_file/_is_persistent_rce_command/
# _writes_protected_path), which all already chain-split the command and
# strip a leading wrapper before checking. Any wrapper word ahead of the
# real binary, or a chained sub-command, made the WHOLE out-of-scope-target
# check silently no-op (candidates == [], main() returns 0) -- live-
# reproduced for `env curl`, `timeout 30 curl`, `nice curl`, and
# `echo hi && curl`, all against the SAME out-of-scope host a bare
# `curl <host>` correctly blocks.
@pytest.mark.parametrize(
    "wrapped_command",
    [
        "env curl https://someothersite.com",
        "timeout 30 curl https://someothersite.com",
        "nice curl https://someothersite.com",
        "nohup curl https://someothersite.com",
        "sudo curl https://someothersite.com",
        "echo hi && curl https://someothersite.com",
        "true; curl https://someothersite.com",
    ],
)
def test_main_blocks_out_of_scope_target_behind_a_wrapper_or_chain(monkeypatch, tmp_path, wrapped_command):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text(
        "target: realtarget-corp.com\nin_scope:\n  - realtarget-corp.com\nout_of_scope: []\n"
    )
    payload = {"tool_name": "Bash", "tool_input": {"command": wrapped_command}}
    assert _run_main(monkeypatch, payload) == 2, f"{wrapped_command!r} should still be scope-checked"


@pytest.mark.parametrize(
    "wrapped_command",
    [
        "env curl https://realtarget-corp.com",
        "timeout 30 curl https://realtarget-corp.com",
        "nice curl https://realtarget-corp.com",
    ],
)
def test_main_allows_in_scope_target_behind_a_wrapper(monkeypatch, tmp_path, wrapped_command):
    """Utility sibling of the wrapper-bypass regression above: the fix must
    not turn every wrapped curl call into a false block -- an in-scope
    target behind the identical wrappers must still be allowed."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text(
        "target: realtarget-corp.com\nin_scope:\n  - realtarget-corp.com\nout_of_scope: []\n"
    )
    payload = {"tool_name": "Bash", "tool_input": {"command": wrapped_command}}
    assert _run_main(monkeypatch, payload) == 0, f"{wrapped_command!r} should still be allowed"


def test_main_still_audits_and_budgets_a_wrapped_curl_call(monkeypatch, tmp_path):
    """The curl/wget budget-enforcement+audit-logging block at the end of
    main() reused the same unwrapped _first_word() check -- a wrapped call
    that reached the scope check successfully (fixed above) must also still
    hit budget_guard/audit_log, not just the scope decision."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text(
        "target: realtarget-corp.com\nin_scope:\n  - realtarget-corp.com\nout_of_scope: []\n"
    )
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("HUNTMCP_AUDIT_LOG", str(audit_path))
    payload = {"tool_name": "Bash", "tool_input": {"command": "timeout 30 curl https://realtarget-corp.com"}}
    assert _run_main(monkeypatch, payload) == 0
    assert audit_path.exists(), "a wrapped curl call must still be audit-logged"
    entry = json.loads(audit_path.read_text().splitlines()[-1])
    assert entry["tool"] == "curl"


def test_main_blocks_a_bare_unquoted_tool_name_mention_even_with_no_real_invocation(monkeypatch, tmp_path):
    """ACCEPTED, DELIBERATE trade-off (S-GATE round-2 adversarial-
    regression finding, Low severity): _bash_basenames() scans every
    shlex-split word of the WHOLE command for a Tier-2 binary name,
    anywhere, not just in a position that could plausibly be an actual
    invocation -- so a command that merely MENTIONS a tool name as a bare,
    unquoted word (e.g. in an `echo` status line) now also triggers the
    full scope check, where before the fix only the command's own literal
    first word mattered. This is fail-closed (the safe direction, same
    "blocks more, never fewer" bias as every other blanket check in this
    file) rather than a security hole: worst case, an unusual echo/status
    command needs rephrasing or an in-scope host, it never silently allows
    an actual out-of-scope contact. A QUOTED mention (`echo "curl is a
    tool"`, an ordinary git commit message, etc.) is NOT affected --
    shlex.split collapses a quoted string into one token that can't
    equal a bare "curl"/"nmap"/etc. This test documents the accepted
    behavior rather than leaving it to be silently assumed either way."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text(
        "target: realtarget-corp.com\nin_scope:\n  - realtarget-corp.com\nout_of_scope: []\n"
    )
    # 2026-12-04 (user decision): this used to be BLOCKED as an accepted false
    # positive. A plain `echo` (output not piped onward) contacts nothing, so
    # only-the-contacted-host scanning now ALLOWS it; `echo URL | xargs curl`
    # is still blocked (tests/test_scope_gate_false_positives.py).
    payload = {"tool_name": "Bash", "tool_input": {
        "command": "echo curl https://totally-unrelated-external-site.com is a tool",
    }}
    assert _run_main(monkeypatch, payload) == 0


def test_main_allows_a_quoted_tool_name_mention(monkeypatch, tmp_path):
    """Utility sibling of the test above: the overwhelmingly common real
    case -- a quoted commit message / echoed sentence mentioning a tool
    name -- must stay unaffected."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text(
        "target: realtarget-corp.com\nin_scope:\n  - realtarget-corp.com\nout_of_scope: []\n"
    )
    payload = {"tool_name": "Bash", "tool_input": {
        "command": 'git commit -m "mention curl and https://totally-unrelated-external-site.com in prose"',
    }}
    assert _run_main(monkeypatch, payload) == 0


@pytest.mark.parametrize(
    "command",
    [
        "sqlmap -u https://target.com/page?id=1 --os-shell",
        "sqlmap -u https://target.com/page?id=1 --os-pwn",
        "sqlmap -u https://target.com/page?id=1 --os-cmd=whoami",
        "sqlmap -u https://target.com/page?id=1 --os-bof",
        "sudo sqlmap -u https://target.com --os-shell",
        "curl https://x.com && sqlmap -u https://target.com --os-shell",
        "sqlmap -u https://target.com --os-shell; ls",
        # Regressions (code-review findings, CONFIRMED, found by 2
        # independent angles): the sub-command's FIRST word being "sqlmap"
        # was too narrow -- a wrapper that puts other words before it
        # (a timer, a loop tool) previously evaded detection entirely.
        "timeout 600 sqlmap -u https://target.com --os-shell",
        "xargs -I{} sqlmap {} --os-shell",
    ],
)
def test_is_persistent_rce_command_detects_os_shell_flags(command):
    assert hook._is_persistent_rce_command(command) is True


@pytest.mark.parametrize(
    "command",
    [
        "sqlmap -u https://target.com/page?id=1 --batch",
        "sqlmap -u https://target.com --level 3 --risk 2",
        "echo '--os-shell is dangerous'",  # prose, not an actual sqlmap call
        "nuclei -u https://target.com --os-shell",  # not sqlmap at all
    ],
)
def test_is_persistent_rce_command_ignores_non_matches(command):
    assert hook._is_persistent_rce_command(command) is False


def test_main_blocks_os_shell_with_no_engagement_and_no_confirmation(monkeypatch, tmp_path):
    """Blanket 'never run without explicit human confirm' rule, same
    category as the rm-block and .env-block above -- must block even with
    no engagement.yaml at all, since this isn't a scope rule."""
    monkeypatch.setenv("HUNTMCP_RCE_CONFIRM_PATH", str(tmp_path / "os-shell-confirm.json"))
    monkeypatch.chdir(tmp_path)
    payload = {"tool_name": "Bash", "tool_input": {"command": "sqlmap -u https://target.com --os-shell"}}
    assert _run_main(monkeypatch, payload) == 2


def test_main_blocks_os_shell_even_with_in_scope_engagement_and_no_confirmation(monkeypatch, tmp_path):
    monkeypatch.setenv("HUNTMCP_RCE_CONFIRM_PATH", str(tmp_path / "os-shell-confirm.json"))
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text(
        "target: realtarget-corp.com\nin_scope:\n  - realtarget-corp.com\nout_of_scope: []\n"
    )
    payload = {"tool_name": "Bash", "tool_input": {"command": "sqlmap -u https://realtarget-corp.com --os-shell"}}
    assert _run_main(monkeypatch, payload) == 2


def test_main_allows_os_shell_with_a_fresh_confirmation_token(monkeypatch, tmp_path):
    token_path = str(tmp_path / "os-shell-confirm.json")
    monkeypatch.setenv("HUNTMCP_RCE_CONFIRM_PATH", token_path)
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text(
        "target: realtarget-corp.com\nin_scope:\n  - realtarget-corp.com\nout_of_scope: []\n"
    )
    ok = rce_confirm.request_confirmation(
        "realtarget-corp.com", stdin=_FakeTTY("realtarget-corp.com\n"),
        stdout=io.StringIO(), path=token_path,
    )
    assert ok is True
    payload = {"tool_name": "Bash", "tool_input": {"command": "sqlmap -u https://realtarget-corp.com --os-shell"}}
    assert _run_main(monkeypatch, payload) == 0


def test_main_os_shell_confirmation_is_single_use(monkeypatch, tmp_path):
    """The whole point of consuming (not just checking) the token: a second
    --os-shell attempt must need its own fresh human confirm, not ride the
    first one indefinitely."""
    token_path = str(tmp_path / "os-shell-confirm.json")
    monkeypatch.setenv("HUNTMCP_RCE_CONFIRM_PATH", token_path)
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text(
        "target: realtarget-corp.com\nin_scope:\n  - realtarget-corp.com\nout_of_scope: []\n"
    )
    rce_confirm.request_confirmation(
        "realtarget-corp.com", stdin=_FakeTTY("realtarget-corp.com\n"),
        stdout=io.StringIO(), path=token_path,
    )
    payload = {"tool_name": "Bash", "tool_input": {"command": "sqlmap -u https://realtarget-corp.com --os-shell"}}
    assert _run_main(monkeypatch, payload) == 0
    assert _run_main(monkeypatch, payload) == 2


def test_main_fails_closed_when_rce_confirm_raises_internal_error(monkeypatch, tmp_path):
    """Regression (code-review finding, CONFIRMED): the S4 check previously
    sat OUTSIDE main()'s fail-closed try/except net -- an internal error
    here (a permissions error, a disk-full write, a lock-file problem)
    would propagate uncaught out of main(), and since only exit 2 is this
    harness's documented block signal, the real caller (Claude Code's
    PreToolUse dispatch) would treat that as an implicit ALLOW,
    letting a persistent-RCE command straight through
    on an internal error, the exact fail-open class S1 exists to close."""
    monkeypatch.setenv("HUNTMCP_RCE_CONFIRM_PATH", str(tmp_path / "os-shell-confirm.json"))
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text(
        "target: realtarget-corp.com\nin_scope:\n  - realtarget-corp.com\nout_of_scope: []\n"
    )

    def _boom(*a, **k):
        raise OSError("simulated disk error")

    monkeypatch.setattr(rce_confirm, "check_and_consume", _boom)
    payload = {"tool_name": "Bash", "tool_input": {"command": "sqlmap -u https://realtarget-corp.com --os-shell"}}
    assert _run_main(monkeypatch, payload) == 2


def test_main_blocks_os_shell_confirmed_for_a_different_target(monkeypatch, tmp_path):
    """Regression (code-review finding, CONFIRMED, corroborated by 5
    independent review angles): a confirmation for one target must not
    silently authorize --os-shell against a different one, even within
    the same TTL window."""
    token_path = str(tmp_path / "os-shell-confirm.json")
    monkeypatch.setenv("HUNTMCP_RCE_CONFIRM_PATH", token_path)
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text(
        "target: realtarget-corp.com\nin_scope:\n  - realtarget-corp.com\nout_of_scope: []\n"
    )
    rce_confirm.request_confirmation(
        "a-different-target.com", stdin=_FakeTTY("a-different-target.com\n"),
        stdout=io.StringIO(), path=token_path,
    )
    payload = {"tool_name": "Bash", "tool_input": {"command": "sqlmap -u https://realtarget-corp.com --os-shell"}}
    assert _run_main(monkeypatch, payload) == 2


def test_main_os_shell_confirmed_action_logs_an_audit_entry(monkeypatch, tmp_path):
    """The one action S4 exists to gate must leave an audit trail once
    allowed -- unlike curl/wget, raw-Bash sqlmap calls have no other
    audit_log wiring anywhere in this file (they're normally assumed to be
    audited via sqlmap-mcp's own run_tool(), which a raw Bash call never
    goes through)."""
    token_path = str(tmp_path / "os-shell-confirm.json")
    monkeypatch.setenv("HUNTMCP_RCE_CONFIRM_PATH", token_path)
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text(
        "target: realtarget-corp.com\nin_scope:\n  - realtarget-corp.com\nout_of_scope: []\n"
    )
    rce_confirm.request_confirmation(
        "realtarget-corp.com", stdin=_FakeTTY("realtarget-corp.com\n"),
        stdout=io.StringIO(), path=token_path,
    )
    audit_calls = []
    monkeypatch.setattr(
        hook, "_log_call",
        lambda tool, args, returncode, duration_ms, block: audit_calls.append(
            (tool, args, returncode, duration_ms, block)
        ),
    )
    payload = {"tool_name": "Bash", "tool_input": {"command": "sqlmap -u https://realtarget-corp.com --os-shell"}}
    assert _run_main(monkeypatch, payload) == 0
    assert len(audit_calls) == 1
    assert audit_calls[0][0] == "sqlmap-os-shell-confirmed"


def test_main_ordinary_sqlmap_call_unaffected_by_confirm_gate(monkeypatch, tmp_path):
    """Regression: the confirm gate must be scoped to the persistent-RCE
    flags only -- an ordinary --batch injection test against an in-scope
    target must keep working exactly as before, with no confirmation step
    at all."""
    monkeypatch.setenv("HUNTMCP_RCE_CONFIRM_PATH", str(tmp_path / "os-shell-confirm.json"))
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text(
        "target: realtarget-corp.com\nin_scope:\n  - realtarget-corp.com\nout_of_scope: []\n"
    )
    payload = {"tool_name": "Bash", "tool_input": {"command": "sqlmap -u https://realtarget-corp.com --batch"}}
    assert _run_main(monkeypatch, payload) == 0


def test_main_blocks_raw_curl_to_out_of_scope_target(monkeypatch, tmp_path):
    """End-to-end regression for the curl bypass: previously invisible to
    this hook entirely (curl was not a Tier-2 binary), a plain curl at an
    unauthorized host must now be blocked exactly like the wrapped tools."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text(
        "target: realtarget-corp.com\nin_scope:\n  - realtarget-corp.com\nout_of_scope: []\n"
    )
    payload = {"tool_name": "Bash", "tool_input": {"command": "curl https://someothersite.com/api"}}
    assert _run_main(monkeypatch, payload) == 2


def test_main_blocks_curl_rl_wrapper_to_out_of_scope_target(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text(
        "target: realtarget-corp.com\nin_scope:\n  - realtarget-corp.com\nout_of_scope: []\n"
    )
    payload = {"tool_name": "Bash", "tool_input": {"command": "scripts/curl-rl.sh https://someothersite.com/api"}}
    assert _run_main(monkeypatch, payload) == 2


def test_main_curl_rl_wrapper_in_scope_enforces_budget_and_logs_audit(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text(
        "target: realtarget-corp.com\nin_scope:\n  - realtarget-corp.com\nout_of_scope: []\n"
    )
    budget_calls = []
    monkeypatch.setattr(hook, "_enforce_budget", lambda name: budget_calls.append(name))
    audit_calls = []
    monkeypatch.setattr(
        hook, "_log_call",
        lambda tool, args, returncode, duration_ms, block: audit_calls.append(
            (tool, args, returncode, duration_ms, block)
        ),
    )
    payload = {"tool_name": "Bash", "tool_input": {"command": "scripts/curl-rl.sh -s https://realtarget-corp.com/api"}}
    assert _run_main(monkeypatch, payload) == 0
    assert budget_calls == ["curl-rl.sh"]
    assert audit_calls == [("curl-rl.sh", ["-s", "https://realtarget-corp.com/api"], None, 0.0, None)]


def test_main_allows_raw_curl_to_in_scope_target(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text(
        "target: realtarget-corp.com\nin_scope:\n  - realtarget-corp.com\nout_of_scope: []\n"
    )
    # audit_log.LOG_PATH's no-active-engagement fallback is anchored to
    # __file__, not cwd, so it survives monkeypatch.chdir(tmp_path) -- must
    # be stubbed explicitly here or this test would append a real line to
    # the repo's own data/audit.jsonl on every test run.
    monkeypatch.setattr(hook, "_enforce_budget", lambda name: None)
    monkeypatch.setattr(hook, "_log_call", lambda *a, **k: None)
    payload = {"tool_name": "Bash", "tool_input": {"command": "curl https://realtarget-corp.com/api"}}
    assert _run_main(monkeypatch, payload) == 0


def test_main_curl_in_scope_enforces_budget_and_logs_audit(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text(
        "target: realtarget-corp.com\nin_scope:\n  - realtarget-corp.com\nout_of_scope: []\n"
    )
    budget_calls = []
    monkeypatch.setattr(hook, "_enforce_budget", lambda name: budget_calls.append(name))
    audit_calls = []
    monkeypatch.setattr(
        hook, "_log_call",
        lambda tool, args, returncode, duration_ms, block: audit_calls.append(
            (tool, args, returncode, duration_ms, block)
        ),
    )
    payload = {"tool_name": "Bash", "tool_input": {"command": "curl -s https://realtarget-corp.com/api"}}
    assert _run_main(monkeypatch, payload) == 0
    assert budget_calls == ["curl"]
    assert audit_calls == [("curl", ["-s", "https://realtarget-corp.com/api"], None, 0.0, None)]


def test_main_curl_budget_exceeded_blocks(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text(
        "target: realtarget-corp.com\nin_scope:\n  - realtarget-corp.com\nout_of_scope: []\n"
    )

    def _raise(name):
        raise hook.BudgetExceeded("500/500 Tier-2 calls used")

    monkeypatch.setattr(hook, "_enforce_budget", _raise)
    logged = []
    monkeypatch.setattr(hook, "_log_call", lambda *a, **k: logged.append(a))
    payload = {"tool_name": "Bash", "tool_input": {"command": "curl https://realtarget-corp.com/api"}}
    assert _run_main(monkeypatch, payload) == 2
    assert logged == []  # budget block happens before the audit-log call


def test_main_nmap_in_scope_does_not_double_count_budget_or_audit(monkeypatch, tmp_path):
    """Regression: nmap/nuclei/etc. already get budgeted/audited exactly
    once via their own MCP server's tool_resolver.run_tool() call -- the
    hook must not also call budget_guard/audit_log for them, or every raw-
    Bash invocation of a wrapped tool would double-count against the shared
    Tier-2 budget."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text(
        "target: realtarget-corp.com\nin_scope:\n  - realtarget-corp.com\nout_of_scope: []\n"
    )
    called = []
    monkeypatch.setattr(hook, "_enforce_budget", lambda name: called.append(("budget", name)))
    monkeypatch.setattr(hook, "_log_call", lambda *a, **k: called.append(("audit", a)))
    payload = {"tool_name": "Bash", "tool_input": {"command": "nmap -p 80 realtarget-corp.com"}}
    assert _run_main(monkeypatch, payload) == 0
    assert called == []


def test_main_curl_dev_infra_host_does_not_call_budget_or_audit(monkeypatch, tmp_path):
    """A curl with no real, non-exempt host (dev-infra allowlist) has empty
    candidates and returns before ever reaching the budget/audit insertion
    point -- ordinary package-fetching curls must never count against the
    Tier-2 budget or appear in the audit trail."""
    monkeypatch.chdir(tmp_path)
    called = []
    monkeypatch.setattr(hook, "_enforce_budget", lambda name: called.append(("budget", name)))
    monkeypatch.setattr(hook, "_log_call", lambda *a, **k: called.append(("audit", a)))
    payload = {
        "tool_name": "Bash",
        "tool_input": {"command": "curl -sL https://raw.githubusercontent.com/foo/bar/main/README.md"},
    }
    assert _run_main(monkeypatch, payload) == 0
    assert called == []


def test_main_exempts_non_tier2_mcp_server(monkeypatch):
    payload = {"tool_name": "mcp__writeup-mcp__fetch_cves", "tool_input": {"keyword": "apache"}}
    assert _run_main(monkeypatch, payload) == 0


def test_main_gates_tier2_mcp_server(monkeypatch):
    payload = {"tool_name": "mcp__httpx-mcp__screenshot_hosts", "tool_input": {"domains": "realtarget-corp.com"}}
    assert _run_main(monkeypatch, payload) == 2


def test_schemathesis_mcp_is_a_tier2_server():
    assert "schemathesis-mcp" in hook.TIER2_MCP_SERVERS


def test_main_gates_obscura_mcp(monkeypatch):
    # Regression: obscura-mcp touches the live target the same way
    # browser-mcp/playwright-mcp already do (browser_navigate(url) etc.),
    # so it must get the identical structural scope-gate, not just the
    # documented-convention one.
    payload = {"tool_name": "mcp__obscura-mcp__browser_navigate", "tool_input": {"url": "https://realtarget-corp.com"}}
    assert _run_main(monkeypatch, payload) == 2


def test_main_gates_ws_rpc_mcp_call_ddp_method(monkeypatch):
    # ws-rpc-mcp's call_ddp_method(url, ...) sends a real WebSocket
    # connection to the live target, same live-target-touching role as
    # idor-mcp -- must get the same structural scope-gate.
    payload = {"tool_name": "mcp__ws-rpc-mcp__call_ddp_method",
               "tool_input": {"url": "wss://realtarget-corp.com/websocket", "method": "getUserProfile"}}
    assert _run_main(monkeypatch, payload) == 2


def test_main_does_not_gate_ws_rpc_mcp_enumerate_ddp_methods(monkeypatch):
    # enumerate_ddp_methods(js_file_path) is local-file-only (no
    # HOST_ARG_KEYS-matching arg) -- whole-server Tier-2 registration must
    # not force a scope check onto a call that carries no host candidate.
    payload = {"tool_name": "mcp__ws-rpc-mcp__enumerate_ddp_methods",
               "tool_input": {"js_file_path": "/tmp/downloaded/app.min.js"}}
    assert _run_main(monkeypatch, payload) == 0


@pytest.mark.parametrize("tool_name", ["WebFetch", "webfetch"])
def test_main_never_gates_webfetch_regardless_of_scope_or_host(monkeypatch, tmp_path, tool_name):
    """Regression: WebFetch was briefly scope-gated the same way as Bash's
    curl/wget (2026-08-29), then reverted the same day -- its real use in
    this agent system is read-only research (CVE pages, writeups, vendor
    docs), and gating it identically to curl blocked any research URL that
    wasn't the target itself or on the dev-infra allowlist as "not in
    scope," which isn't a meaningful authorization boundary for reading a
    public webpage. WebFetch must never be blocked by this hook, with or
    without an engagement.yaml, in scope or out."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text(
        "target: realtarget-corp.com\nin_scope:\n  - realtarget-corp.com\nout_of_scope: []\n"
    )
    payload = {"tool_name": tool_name, "tool_input": {"url": "https://someothersite.com/page"}}
    assert _run_main(monkeypatch, payload) == 0


def test_main_never_gates_webfetch_with_no_engagement_at_all(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)  # no engagement.yaml -- must not matter for WebFetch
    payload = {"tool_name": "WebFetch", "tool_input": {"url": "https://someothersite.com/page"}}
    assert _run_main(monkeypatch, payload) == 0


def test_main_fails_closed_on_malformed_json(monkeypatch, capsys):
    """S1 (fail-closed): malformed stdin means this hook cannot determine
    which tool call it's guarding -- it might be a Tier-2 target-touching
    call this hook exists to block. Contract change from the prior
    fail-open behavior (see MASTER-ROADMAP-FINAL-v3.md / IMPLEMENTATION-
    TASK-TRACKER.md S1): 'internal error blocks the gated call, not the
    session' -- this blocks only the one tool call the hook was invoked
    for (exit 2, with a clear stderr reason), it does not crash or hang
    the session. In real operation Claude Code always constructs
    this payload itself as well-formed JSON, so this path is not
    expected to fire on ordinary Read/Edit/git-status traffic -- it exists
    for the tamper/corruption/hook-invocation-bug case, where failing
    closed is the safe default."""
    monkeypatch.setattr("sys.stdin", io.StringIO("not json"))
    assert hook.main() == 2
    assert "BLOCKED" in capsys.readouterr().err


def test_main_fails_closed_on_malformed_engagement_yaml(monkeypatch, tmp_path, capsys):
    """S1 (fail-closed): engagement.yaml exists but is not valid YAML --
    load_engagement() raises yaml.YAMLError, which is neither
    NoEngagementFile nor RuntimeError. This must not propagate as an
    uncaught exception (which would fail open on this harness's exit-code
    contract, since only exit 2 is recognized as a block) -- it must
    deterministically block the Tier-2 call that triggered it."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text("target: [this is not: valid: yaml")
    payload = {"tool_name": "Bash", "tool_input": {"command": "nuclei -u realtarget-corp.com"}}
    assert _run_main(monkeypatch, payload) == 2
    assert "BLOCKED" in capsys.readouterr().err


def test_main_fails_closed_on_unexpected_error_during_scope_check(monkeypatch, tmp_path, capsys):
    """S1 (fail-closed): any unexpected exception raised while evaluating
    an already-identified Tier-2 candidate (here, is_in_scope itself)
    must block that call, not silently let it through via an uncaught
    exception."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text(
        "target: realtarget-corp.com\nin_scope:\n  - realtarget-corp.com\nout_of_scope: []\n"
    )

    def _boom(host, engagement):
        raise ValueError("simulated internal scope-check failure")

    monkeypatch.setattr(hook, "is_in_scope", _boom)
    payload = {"tool_name": "Bash", "tool_input": {"command": "nuclei -u realtarget-corp.com"}}
    assert _run_main(monkeypatch, payload) == 2
    assert "BLOCKED" in capsys.readouterr().err


@pytest.mark.parametrize("tool_name", ["Read", "Write", "Grep"])
def test_main_ignores_non_bash_non_mcp_tools(monkeypatch, tool_name):
    payload = {"tool_name": tool_name, "tool_input": {"file_path": "/tmp/whatever.com"}}
    assert _run_main(monkeypatch, payload) == 0


# S1 follow-up (code-review finding, CONFIRMED): the malformed-JSON fix above
# only covers JSON that fails to *parse*. Syntactically valid JSON with the
# wrong *shape* (a bare `null`/list/string at the top level, a non-string
# tool_name, a non-dict tool_input, a non-string command on a Bash call)
# reached past the new try/except entirely and crashed with an uncaught
# AttributeError/TypeError -- exit code 1, which the real caller
# (.claude/settings.json's PreToolUse dispatch) treats as an implicit
# allow. Verified live before this fix:
# `echo 'null' | python3 scripts/hooks/scope_gate_hook.py` exited 1 with an
# unhandled traceback. These tests close that gap without widening the gate
# to non-Tier2 tools -- a malformed tool_input on a tool_name this hook
# never inspects tool_input for at all (see
# test_main_ignores_malformed_tool_input_on_non_tier2_tool below) must
# still pass straight through.
#
# S6 (hook tamper-resistance) NARROWED this exemption: Edit/Write/
# NotebookEdit are no longer in that "never inspects tool_input" set (S6
# needs their file_path/notebook_path to detect a protected-path write),
# so a malformed tool_input on one of THOSE three now correctly fails
# closed instead -- see test_main_fails_closed_on_malformed_tool_input_for_write
# below, which replaced "Write" in this parametrize list for exactly that
# reason. Read/Grep/WebFetch remain genuinely untouched by this hook.


@pytest.mark.parametrize("raw_stdin", ["null", "[1, 2, 3]", '"just a string"', "42"])
def test_main_fails_closed_on_non_object_json_payload(monkeypatch, capsys, raw_stdin):
    monkeypatch.setattr("sys.stdin", io.StringIO(raw_stdin))
    assert hook.main() == 2
    assert "BLOCKED" in capsys.readouterr().err


def test_main_fails_closed_on_non_string_tool_name(monkeypatch, capsys):
    payload = {"tool_name": None, "tool_input": {"command": "curl https://realtarget-corp.com"}}
    assert _run_main(monkeypatch, payload) == 2
    assert "BLOCKED" in capsys.readouterr().err


def test_main_fails_closed_on_non_dict_tool_input_for_bash(monkeypatch, capsys):
    payload = {"tool_name": "Bash", "tool_input": "not-a-dict"}
    assert _run_main(monkeypatch, payload) == 2
    assert "BLOCKED" in capsys.readouterr().err


def test_main_fails_closed_on_non_dict_tool_input_for_tier2_mcp(monkeypatch, capsys):
    payload = {"tool_name": "mcp__httpx-mcp__screenshot_hosts", "tool_input": ["not", "a", "dict"]}
    assert _run_main(monkeypatch, payload) == 2
    assert "BLOCKED" in capsys.readouterr().err


def test_main_fails_closed_on_non_string_command_for_bash(monkeypatch, capsys):
    """Regression for the exact crash found live: {"command": 123} used to
    raise TypeError inside _is_rm_command's regex .split() call, uncaught,
    exit code 1 -- defeating both the rm-block and the scope gate for this
    call shape."""
    payload = {"tool_name": "Bash", "tool_input": {"command": 123}}
    assert _run_main(monkeypatch, payload) == 2
    assert "BLOCKED" in capsys.readouterr().err


@pytest.mark.parametrize("tool_name", ["Read", "Grep", "WebFetch"])
def test_main_ignores_malformed_tool_input_on_non_tier2_tool(monkeypatch, tool_name):
    """Narrow-boundary regression: tool_name is checked BEFORE tool_input is
    ever inspected, so a definitely-non-Tier2 tool with a garbage tool_input
    shape must still pass straight through -- the fail-closed net for
    payload shape must not widen the gate to tools this hook never gated.
    Write is deliberately NOT in this list (see the test below) -- S6 made
    it one of the tools this hook DOES inspect tool_input for."""
    payload = {"tool_name": tool_name, "tool_input": "totally-not-a-dict"}
    assert _run_main(monkeypatch, payload) == 0


def test_main_fails_closed_on_malformed_tool_input_for_write(monkeypatch, capsys):
    """S6 (hook tamper-resistance) contract change: Write is now one of the
    tools this hook inspects tool_input for (to detect a protected-path
    write), so a garbage tool_input shape on a Write call is exactly the
    'a call this hook could not inspect' case S1's fail-closed philosophy
    exists for -- it must now BLOCK, not silently pass through. Before S6,
    Write fell into the same bucket as Read/Grep/WebFetch above; this test
    replaces its former membership in that parametrized list."""
    payload = {"tool_name": "Write", "tool_input": "totally-not-a-dict"}
    assert _run_main(monkeypatch, payload) == 2
    assert "BLOCKED" in capsys.readouterr().err


def test_129_dollar_suffix_on_network_target_still_scope_checks_literal_host():
    """Issue #129 regression: appending an unresolved shell variable to a
    network tool's target must NOT smuggle an out-of-scope host past the gate.
    `curl out-of-scope-corp.com$x` contacts the literal `out-of-scope-corp.com`
    at runtime when `$x` is empty/expands, so the literal prefix is extracted
    and scope-checked. The first #129 fix dropped any host containing `$`,
    which silently ALLOWED this (the base version blocked it)."""
    assert hook._extract_hosts_from_bash(
        "curl out-of-scope-corp.com$x"
    ) == ["out-of-scope-corp.com"]
    assert hook._extract_hosts_from_bash(
        "subfinder -d out-of-scope-corp.com$x"
    ) == ["out-of-scope-corp.com"]
    # scheme-URL variant: the host portion itself carries the `$`
    assert hook._extract_hosts_from_bash(
        "curl https://out-of-scope-corp.com$x/p"
    ) == ["out-of-scope-corp.com"]


def test_129_pure_shell_variable_target_has_no_literal_host():
    """The legitimate false-positive case the #129 fix preserves: a target that
    is ITSELF a variable (`$TARGET`, `$BASEURL/path`) has no statically
    checkable literal host, so nothing is extracted -- only a `$`-suffix on a
    real literal host resolves to that literal prefix."""
    assert hook._extract_hosts_from_bash('curl "$TARGET/path"') == []
    assert hook._extract_hosts_from_bash("curl $BASEURL") == []


# ---------------------------------------------------------------------------
# Scope-bypass fix (2026-11-22). Before: real TLDs that look like file
# extensions (evil.sh), RFC1918/link-local/metadata IPs and dev-infra hosts
# were filtered out of the candidate list entirely, so a Tier-2 scanner could
# be pointed at them under an unrelated engagement and the hook allowed it.
# ---------------------------------------------------------------------------
def _write_target_engagement(tmp_path):
    (tmp_path / "engagement.yaml").write_text(
        "target: realtarget-corp.com\nin_scope:\n  - realtarget-corp.com\nout_of_scope: []\n"
    )


_BYPASS_HOSTS = ["evil.sh", "attacker.zip", "x.py", "evil.md", "github.com",
                 "10.0.0.5", "192.168.1.1", "169.254.169.254"]


@pytest.mark.parametrize("host", _BYPASS_HOSTS)
def test_bypass_host_in_tier2_mcp_arg_is_blocked(monkeypatch, tmp_path, host):
    monkeypatch.chdir(tmp_path)
    _write_target_engagement(tmp_path)
    payload = {"tool_name": "mcp__httpx-mcp__screenshot_hosts", "tool_input": {"domains": host}}
    assert _run_main(monkeypatch, payload) == 2, host


@pytest.mark.parametrize("command", [
    "nuclei -u evil.sh",
    "subfinder -d attacker.zip",
    # (A BARE IP in a Bash scanner arg -- `nmap 10.0.0.5` -- is a separate,
    # pre-existing gap: HOSTNAME_RE never extracts bare IPs at all, public or
    # private. Tracked as a follow-up, not part of this fix.)
    "nmap -p 80 evil.md",
    "nuclei -u https://github.com/",
    "curl http://169.254.169.254/latest/meta-data/",
    "curl http://192.168.1.1/admin",
    "curl https://evil.sh/x",
    # dev infra is exempt only when every Tier-2 binary in the command is a
    # plain download tool -- chaining a scanner onto it removes the exemption.
    "curl -sL https://raw.githubusercontent.com/a/b/main/x && nuclei -u https://github.com/",
])
def test_bypass_host_in_bash_is_blocked(monkeypatch, tmp_path, command):
    monkeypatch.chdir(tmp_path)
    _write_target_engagement(tmp_path)
    payload = {"tool_name": "Bash", "tool_input": {"command": command}}
    assert _run_main(monkeypatch, payload) == 2, command


@pytest.mark.parametrize("command", [
    "curl -sL https://raw.githubusercontent.com/foo/bar/main/README.md",
    "wget https://files.pythonhosted.org/packages/x.tar.gz",
    "curl http://127.0.0.1:8000/health",
    "curl http://localhost:3000/",
    "curl -o results.json https://realtarget-corp.com/api",
    "ffuf -w wordlist.txt -u https://realtarget-corp.com/FUZZ",
])
def test_legit_dev_and_filename_commands_still_pass(monkeypatch, tmp_path, command):
    monkeypatch.chdir(tmp_path)
    _write_target_engagement(tmp_path)
    monkeypatch.setattr(hook, "_enforce_budget", lambda name: None)
    monkeypatch.setattr(hook, "_log_call", lambda *a, **k: None)
    payload = {"tool_name": "Bash", "tool_input": {"command": command}}
    assert _run_main(monkeypatch, payload) == 0, command


def test_private_ip_passes_hook_when_explicitly_in_scope(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text(
        "target: lab\nin_scope:\n  - '10.88.0.*'\nout_of_scope: []\n"
    )
    monkeypatch.setattr(hook, "_enforce_budget", lambda name: None)
    monkeypatch.setattr(hook, "_log_call", lambda *a, **k: None)
    payload = {"tool_name": "mcp__httpx-mcp__screenshot_hosts", "tool_input": {"domains": "10.88.0.7"}}
    assert _run_main(monkeypatch, payload) == 0


def test_extract_hosts_keeps_real_tld_lookalikes():
    assert hook._extract_hosts_from_bash("nuclei -u evil.sh") == ["evil.sh"]
    assert hook._extract_hosts_from_bash("curl https://x.py/") == ["x.py"]


# ---------------------------------------------------------------------------
# Host-extraction gaps (2026-11-22, follow-up to the bypass fix above):
# (1) a bare, schemeless IP in a Bash Tier-2 destination argument was never
#     extracted (HOSTNAME_RE only matches names), so `nmap 8.8.8.8` or
#     `curl 169.254.169.254/latest/meta-data/` was never scope-checked;
# (2) a Tier-2 MCP arg value was checked by its FIRST hostname-shaped match,
#     so `http://example.com@evilcorp.com/` hid the real host evilcorp.com.
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("command,expected", [
    ("curl 169.254.169.254/latest/meta-data/", ["169.254.169.254"]),
    ("nmap 8.8.8.8", ["8.8.8.8"]),
    ("nmap -sV -p 80 8.8.8.8", ["8.8.8.8"]),
    ("httpx -u 8.8.8.8", ["8.8.8.8"]),
    ("nuclei -u 8.8.8.8:8443", ["8.8.8.8"]),
    ("curl -s 8.8.8.8:8080/x?y=1", ["8.8.8.8"]),
    # alternate numeric encodings glibc/curl resolve to the metadata address
    ("curl 2852039166/latest", ["169.254.169.254"]),
    ("curl 0xa9fea9fe/latest", ["169.254.169.254"]),
    ("curl 0251.0376.0251.0376/latest", ["169.254.169.254"]),
    ("curl [fe80::1]/x", ["fe80::1"]),
    ("curl 169.254.169.254./latest/meta-data/", ["169.254.169.254"]),  # trailing dot
])
def test_bare_ip_in_bash_destination_is_extracted(command, expected):
    assert hook._extract_hosts_from_bash(command) == expected, command


@pytest.mark.parametrize("command,expected", [
    # security-review regression: an `@` in the PATH/query/fragment is not
    # userinfo -- the real host must still be checked (old candidate kept).
    ("curl evilcorp.com/x@127.0.0.1", ["evilcorp.com"]),
    ("nuclei -u evilcorp.com/@127.0.0.1", ["evilcorp.com"]),
    ("httpx -u evilcorp.com/@127.0.0.1", ["evilcorp.com"]),
    ("curl evilcorp.com#@127.0.0.1", ["evilcorp.com"]),
    ("curl 'evilcorp.com?a=@127.0.0.1'", ["evilcorp.com"]),
    ("curl evilcorp.com/@[::1]", ["evilcorp.com"]),
    ("curl evilcorp.com/@2130706433", ["evilcorp.com"]),
    ("wget evilcorp.com/a@127.0.0.1", ["evilcorp.com"]),
    # curl treats `\` as a userinfo char: this contacts 8.8.8.8 (re-review)
    ("curl '127.0.0.1\\@8.8.8.8/'", ["8.8.8.8"]),
    ("curl '127.0.0.1\\@169.254.169.254/latest/meta-data/'", ["169.254.169.254"]),
    ("curl '//0xa9fea9fe/latest'", ["169.254.169.254"]),   # protocol-relative
])
def test_at_sign_in_path_does_not_hide_real_host(command, expected):
    assert hook._extract_hosts_from_bash(command) == expected, command


@pytest.mark.parametrize("command", [
    "curl -m 30 --retry 3 https://realtarget-corp.com/",   # small numbers are not IPs
    "nmap -p 8080 realtarget-corp.com",
    "curl -o 2026.11.22.json https://realtarget-corp.com/",  # output filename
])
def test_numeric_non_host_tokens_are_not_extracted_as_ips(command):
    assert hook._extract_hosts_from_bash(command) == ["realtarget-corp.com"], command


def test_loopback_bare_ip_in_bash_still_exempt():
    assert hook._extract_hosts_from_bash("curl 127.0.0.1:8000/health") == []


@pytest.mark.parametrize("command", [
    "curl 169.254.169.254/latest/meta-data/",
    "nmap 8.8.8.8",
    "curl 2852039166/latest",
    "nmap 10.0.0.5",
])
def test_bare_ip_in_bash_is_blocked_end_to_end(monkeypatch, tmp_path, command):
    monkeypatch.chdir(tmp_path)
    _write_target_engagement(tmp_path)
    payload = {"tool_name": "Bash", "tool_input": {"command": command}}
    assert _run_main(monkeypatch, payload) == 2, command


def test_in_scope_bare_ip_in_bash_passes(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "engagement.yaml").write_text("target: lab\nin_scope:\n  - '10.88.0.*'\nout_of_scope: []\n")
    monkeypatch.setattr(hook, "_enforce_budget", lambda name: None)
    monkeypatch.setattr(hook, "_log_call", lambda *a, **k: None)
    payload = {"tool_name": "Bash", "tool_input": {"command": "nmap -sV 10.88.0.7"}}
    assert _run_main(monkeypatch, payload) == 0


@pytest.mark.parametrize("value,expected", [
    ("http://example.com@evilcorp.com/", ["evilcorp.com"]),
    ("http://results.json@evilcorp.com/", ["evilcorp.com"]),
    ("https://user:pw@evilcorp.com:8443/x", ["evilcorp.com"]),
    ("example.com@evilcorp.com", ["evilcorp.com"]),
    ("http://[fe80::1]/", ["fe80::1"]),
    ("http://169.254.169.254./", ["169.254.169.254"]),
    ("0x0a580007:80", ["10.88.0.7"]),
    ("2852039166/x", ["169.254.169.254"]),
    # security-review regression: Chromium (WHATWG) treats `\` as `/`, so
    # this loads evilcorp.com even though Python's urlsplit says 127.0.0.1.
    ("http://evilcorp.com\\@127.0.0.1/", ["evilcorp.com"]),
    ("evilcorp.com\\@127.0.0.1", ["evilcorp.com"]),
    ("evilcorp.com/x@127.0.0.1", ["evilcorp.com"]),
    # ...while curl/urllib3 read `\` as userinfo: check that host too (re-review)
    ("http://127.0.0.1\\@8.8.8.8/", ["8.8.8.8"]),
    ("http://127.0.0.1\\@169.254.169.254/latest/meta-data/", ["169.254.169.254"]),
    ("http://localhost\\@8.8.8.8/", ["8.8.8.8"]),
    ("http://0x7f000001\\@8.8.8.8/", ["8.8.8.8"]),
    ("127.0.0.1\\@8.8.8.8", ["8.8.8.8"]),
    ("http://example.com\\@evilcorp.com/", ["evilcorp.com"]),
    # protocol-relative value: its authority is right after the leading //
    ("//0xa9fea9fe/@example.com/", ["169.254.169.254"]),
    ("//evilcorp.com/x@127.0.0.1", ["evilcorp.com"]),
    # Chromium deletes tab/newline inside a URL: this loads 127.0.0.1example.com
    ("//127.0.0.1\texample.com/", ["127.0.0.1example.com"]),
    ("http://127.0.0.1\nexample.com/", ["127.0.0.1example.com"]),
    # unchanged shapes
    ("realtarget-corp.com", ["realtarget-corp.com"]),
    ("https://realtarget-corp.com/api/v1/file.txt", ["realtarget-corp.com"]),
    ("8.8.8.8", ["8.8.8.8"]),
    ("example.com", []),
])
def test_mcp_arg_userinfo_does_not_hide_real_host(value, expected):
    assert hook._extract_hosts_from_tool_input({"url": value}) == expected, value


def test_newline_separated_host_list_is_not_joined():
    # Plain host lists keep their normal splitting -- no a.comb.com false positive.
    assert hook._extract_hosts_from_tool_input({"domains": "realtarget-corp.com\napp.realtarget-corp.com"}) == [
        "realtarget-corp.com", "app.realtarget-corp.com"]
    assert hook._extract_hosts_from_tool_input(
        {"url": "https://realtarget-corp.com/\nhttps://app.realtarget-corp.com/"}) == [
        "realtarget-corp.com", "app.realtarget-corp.com"]


# ---------------------------------------------------------------------------
# Email-strip gap (2026-11-22): the hook used to blank every email-shaped span
# out of the command before the schemeless scan, so a DESTINATION written as
# `user@host` -- which curl/wget/nuclei read as userinfo + host -- vanished
# and was never scope-checked. Emails inside request DATA must still be ignored.
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("command", [
    "curl 'admin@evilcorp.com/'",
    "curl admin@evilcorp.com/x",
    "curl -s admin:pw@evilcorp.com/x",
    "nuclei -u user@evilcorp.com",
    "httpx -u user@evilcorp.com",
    "wget user@evilcorp.com/file",
    "subfinder -d a@evilcorp.com",
    "sqlmap -u 'user@evilcorp.com/x.php?id=1'",
    # wget's -b/-d/-F are booleans: the next token IS the destination (re-review)
    "wget -b evilcorp.com/x",
    "wget -d evilcorp.com/x",
    "wget -F evilcorp.com/x",
    # wget -e runs a wgetrc command; http_proxy= is a host that is contacted
    "wget -e http_proxy=evilcorp.com:8080 http://example.com/",
])
def test_userinfo_destination_in_bash_is_extracted(command):
    assert hook._extract_hosts_from_bash(command) == ["evilcorp.com"], command


@pytest.mark.parametrize("command", [
    "curl -X POST https://realtarget-corp.com/signup -d '{\"email\":\"tester@notarealhost.com\"}'",  # gitleaks:allow
    "curl --data 'email=tester@notarealhost.com' https://realtarget-corp.com/signup",
    "curl --data-urlencode email=tester@notarealhost.com https://realtarget-corp.com/signup",
    "curl -F 'email=tester@notarealhost.com' https://realtarget-corp.com/signup",
    "curl --json '{\"e\":\"tester@notarealhost.com\"}' https://realtarget-corp.com/signup",
    "curl -u tester@notarealhost.com:pw https://realtarget-corp.com/api",  # gitleaks:allow
    "curl -b 'last=tester@notarealhost.com' https://realtarget-corp.com/api",
    "curl -A 'bot tester@notarealhost.com' https://realtarget-corp.com/api",
    "wget --post-data 'email=tester@notarealhost.com' https://realtarget-corp.com/signup",
    "wget --user tester@notarealhost.com https://realtarget-corp.com/api",
    "curl --url-query email=tester@notarealhost.com https://realtarget-corp.com/api",
    "curl --variable email=tester@notarealhost.com https://realtarget-corp.com/api",
])
def test_email_in_request_data_is_still_ignored(command):
    assert hook._extract_hosts_from_bash(command) == ["realtarget-corp.com"], command


@pytest.mark.parametrize("command", ["curl admin@evilcorp.com/x", "nuclei -u user@evilcorp.com"])
def test_userinfo_destination_in_bash_is_blocked_end_to_end(monkeypatch, tmp_path, command):
    monkeypatch.chdir(tmp_path)
    _write_target_engagement(tmp_path)
    payload = {"tool_name": "Bash", "tool_input": {"command": command}}
    assert _run_main(monkeypatch, payload) == 2, command


@pytest.mark.parametrize("value", ["http://example.com@evilcorp.com/", "example.com@evilcorp.com"])
def test_mcp_arg_userinfo_is_blocked_end_to_end(monkeypatch, tmp_path, value):
    monkeypatch.chdir(tmp_path)
    _write_target_engagement(tmp_path)
    payload = {"tool_name": "mcp__httpx-mcp__screenshot_hosts", "tool_input": {"domains": value}}
    assert _run_main(monkeypatch, payload) == 2, value
