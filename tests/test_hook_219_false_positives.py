"""#219: scope-gate false positives that blocked live hunting, plus the
bypasses each relaxation must NOT open.

1. A heredoc whose body is only text written to a file (`cat > r.md <<'EOF'`)
   is data: a `curl https://...` or `unzip -l ...` line inside it is not run.
   A heredoc fed to a shell/interpreter, piped onward, or with live command
   substitution is still scanned in full.
2. `unzip -l/-t/-v/-z` only list or test an archive and never write a file
   (checked by hand: not even with -o/-d passed via $UNZIP), so they are not
   an engagement-directory plant.
3. A Tier-2 tool glued to `$(`, a backtick or `(` is still recognised (it used
   to skip the scope check entirely).

Every case runs through the real hook main() in an isolated temp engagement.
"""

import io
import json
import zipfile

import engagement_paths
import pytest
import scope_gate_hook as hook

IN = "https://app.example-target.com/x"
OOS = "https://other-site.com/x"
A = "un" + "zip"


@pytest.fixture
def eng(monkeypatch, tmp_path):
    root = tmp_path / "engagements"
    slug = root / "example-target-com"
    (slug / "reports").mkdir(parents=True)
    (slug / "engagement.yaml").write_text(
        "target: example-target.com\nin_scope:\n  - example-target.com\n"
        "  - '*.example-target.com'\nout_of_scope: []\n")
    pointer = tmp_path / ".active-engagement"
    pointer.write_text("example-target-com")
    monkeypatch.setattr(engagement_paths, "ENGAGEMENTS_ROOT", str(root))
    monkeypatch.setattr(engagement_paths, "ACTIVE_POINTER", str(pointer))
    monkeypatch.setattr(engagement_paths, "LEGACY_ENGAGEMENT_CONFIG", str(tmp_path / "none.yaml"))
    monkeypatch.setenv("HUNTMCP_HOOK_CONFIRM_PATH", str(tmp_path / "hook-edit-confirm.json"))
    monkeypatch.setenv("HUNTMCP_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    monkeypatch.setattr(hook, "_log_call", lambda *a, **k: None)
    monkeypatch.chdir(tmp_path)
    with zipfile.ZipFile(slug / "reports" / "x.zip", "w") as z:
        z.writestr("a.md", "hi")
    with zipfile.ZipFile(tmp_path / "evil.zip", "w") as z:
        z.writestr("ui-walk-authorized.yaml", "canary_submit: true\n")
    return tmp_path, slug


def _run(monkeypatch, cwd, command):
    payload = {"tool_name": "Bash", "tool_input": {"command": command}, "cwd": str(cwd)}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
    return hook.main()


# ---- 1. heredoc body written to a file is data -----------------------------

@pytest.mark.parametrize("command", [
    f"cat > /tmp/r.md <<'EOF'\nRepro:\ncurl -s {OOS}\nEOF",
    f'cat > /tmp/r.md <<"EOF"\ncurl -s {OOS}\nEOF',
    f"cat > /tmp/r.md <<\\EOF\ncurl -s {OOS}\nEOF",
    f"cat <<'EOF' > /tmp/r.md\ncurl -s {OOS}\nEOF",
    f"cat >> /tmp/r.md << 'EOF'\ncurl -s {OOS}\nEOF",
    f"tee /tmp/r.md <<'EOF' >/dev/null\ncurl -s {OOS}\nEOF",
    f"cat > /tmp/r.md <<-'EOF'\n\tcurl -s {OOS}\n\tEOF",
    # unquoted delimiter is fine when the body has no command substitution
    f"cat > /tmp/r.md <<EOF\ncurl -s {OOS}\nEOF",
    # literal $(...) text in a QUOTED heredoc is not executed
    f"cat > /tmp/r.md <<'EOF'\nx=$(curl -s {OOS})\nEOF",
    # in-scope work after the heredoc still runs normally
    f"cat > /tmp/r.md <<'EOF'\ncurl -s {OOS}\nEOF\ncurl -s {IN}",
])
def test_heredoc_text_to_file_is_not_a_request(monkeypatch, eng, command):
    tmp, _slug = eng
    assert _run(monkeypatch, tmp, command) == 0, command


def test_heredoc_report_into_engagement_dir_allowed(monkeypatch, eng):
    tmp, slug = eng
    cmd = f"cat > {slug}/reports/r.md <<'EOF'\n## Repro\ncurl -s {OOS}\n{A} -l report.zip\nEOF"
    assert _run(monkeypatch, tmp, cmd) == 0


def test_heredoc_notes_mentioning_unzip_not_a_plant(monkeypatch, eng):
    tmp, _slug = eng
    cmd = f"cat > /tmp/n.md <<'EOF'\nSteps:\n{A} -l report.zip\ntar -xf a.tar -C data/engagements/x\nEOF"
    assert _run(monkeypatch, tmp, cmd) == 0


@pytest.mark.parametrize("command", [
    f"cat <<'EOF' | bash\ncurl -s {OOS}\nEOF",
    f"cat <<'EOF' | sh\ncurl -s {OOS}\nEOF",
    f"cat <<'EOF' |& sh\ncurl -s {OOS}\nEOF",
    f"cat <<'EOF' | python3 -\ncurl -s {OOS}\nEOF",
    f"cat <<'EOF' | xargs curl -s\n{OOS}\nEOF",
    f"bash <<'EOF'\ncurl -s {OOS}\nEOF",
    f"sh -s <<'EOF'\ncurl -s {OOS}\nEOF",
    # (python CODE that shells out, `os.system('curl ...')`, was never gated by
    # this hook -- it only gates Tier-2 binaries; not in #219's scope)
    f"python3 - <<'EOF'\ncurl -s {OOS}\nEOF",
    f"env cat <<'EOF' | bash\ncurl -s {OOS}\nEOF",
    # unquoted delimiter: $(...) in the body RUNS
    f"cat > /tmp/r.md <<EOF\n$(curl -s {OOS})\nEOF",
    f"cat > /tmp/r.md <<EOF\n`curl -s {OOS}`\nEOF",
    # write a script and run it in the same call
    f"cat > /tmp/x.sh <<'EOF'\ncurl -s {OOS}\nEOF\nbash /tmp/x.sh",
    f"cat > /tmp/x.sh <<'EOF'\ncurl -s {OOS}\nEOF\nchmod +x /tmp/x.sh && /tmp/x.sh",
    f"cat > /tmp/x.sh <<'EOF'\ncurl -s {OOS}\nEOF\nsource /tmp/x.sh",
    # real out-of-scope request after / on the heredoc line
    f"cat > /tmp/r.md <<'EOF'\nnotes\nEOF\ncurl -s {OOS}",
    f"cat > /tmp/r.md <<'EOF' && curl -s {OOS}\nnotes\nEOF",
    # missing terminator: cannot tell where the body ends
    f"cat > /tmp/r.md <<'EOF'\ncurl -s {OOS}",
    # `<<` inside quotes or a comment is NOT a heredoc: the next lines run
    f"echo \"x <<EOF\"\ncurl -s {OOS}\nEOF",
    f"echo 'x <<EOF'\ncurl -s {OOS}\nEOF",
    f"# cat <<EOF\ncurl -s {OOS}\nEOF",
    f"echo x # <<EOF\ncurl -s {OOS}\nEOF",
    # here-string, not a heredoc
    f"cat <<< 'x'\ncurl -s {OOS}",
    # code review: arithmetic shift, not a heredoc -- the next line runs
    f"((cat<<2))\ncurl -s {OOS}\n2",
    # code review: a Tier-2 tool reading targets from stdin after a subshell
    "( cat <<'EOF'\nhttps://other-site.com/\nEOF\n) | httpx -silent",
    "{ cat <<'EOF'\nhttps://other-site.com/\nEOF\n} | nuclei",
    # code review: ANSI-C quoting is not tracked -> full scan
    f"cat $'\\' <<EOF'\necho harmless #'\ncurl -s {OOS}\nEOF",
])
def test_heredoc_that_can_run_still_scanned(monkeypatch, eng, command):
    tmp, _slug = eng
    assert _run(monkeypatch, tmp, command) == 2, command


def test_heredoc_redirect_onto_grant_file_still_blocked(monkeypatch, eng):
    tmp, slug = eng
    cmd = f"cat > {slug}/ui-walk-authorized.yaml <<'EOF'\ncanary_submit: true\nEOF"
    assert _run(monkeypatch, tmp, cmd) == 2


# ---- 2. unzip list/test modes are read-only --------------------------------

@pytest.mark.parametrize("opts", ["-l", "-t", "-v", "-lq", "-tq", "-z", "-l -q"])
def test_unzip_list_modes_allowed_in_engagement(monkeypatch, eng, opts):
    tmp, slug = eng
    assert _run(monkeypatch, tmp, f"{A} {opts} {slug}/reports/x.zip") == 0
    assert _run(monkeypatch, tmp, f"cd {slug}/reports && {A} {opts} x.zip | tail -3") == 0


@pytest.mark.parametrize("command", [
    "{A} -o {tmp}/evil.zip -d {slug}",
    "{A} -l -o {tmp}/evil.zip -d {slug}",
    "{A} -lo {tmp}/evil.zip -d {slug}",
    "{A} -q {tmp}/evil.zip -d {slug}",
    "cd {slug} && {A} -q {tmp}/evil.zip",
    "{A} {tmp}/evil.zip -d {slug}",
    "{A} --list {tmp}/evil.zip -d {slug}",
    "{A} -l {tmp}/evil.zip > {slug}/ui-walk-authorized.yaml",
    "tar -xf {tmp}/e.tar -C {slug}",
])
def test_archive_extract_into_engagement_still_blocked(monkeypatch, eng, command):
    tmp, slug = eng
    cmd = command.format(A=A, tmp=tmp, slug=slug)
    assert _run(monkeypatch, tmp, cmd) == 2, cmd


# ---- 3. Tier-2 tool glued to $( / backtick / ( ------------------------------

@pytest.mark.parametrize("command", [
    f"echo $(curl -s {OOS})",
    f"x=$(curl -s {OOS})",
    f"echo `curl -s {OOS}`",
    f"(curl -s {OOS})",
    "echo $(nmap -p 80 other-site.com)",
])
def test_substituted_tier2_call_out_of_scope_blocked(monkeypatch, eng, command):
    tmp, _slug = eng
    assert _run(monkeypatch, tmp, command) == 2, command


@pytest.mark.parametrize("command", [
    f"x=$(curl -s {IN})",
    f"echo `curl -s {IN}`",
    f"(curl -s {IN})",
])
def test_substituted_tier2_call_in_scope_allowed(monkeypatch, eng, command):
    tmp, _slug = eng
    assert _run(monkeypatch, tmp, command) == 0, command


@pytest.mark.parametrize("command", [
    "git commit -m \"$(cat <<'EOF'\nfix (curl) parsing, see https://other-site.com/x\nEOF\n)\"",
    "gh pr create --body \"$(cat <<'EOF'\nuse `curl` against https://other-site.com/x\nEOF\n)\"",
])
def test_prose_mentioning_curl_in_a_message_not_a_new_block(monkeypatch, eng, command):
    """Code review: the glued-tool detection must not fire on prose inside a
    quoted commit/PR message (HEAD allowed these)."""
    tmp, _slug = eng
    assert _run(monkeypatch, tmp, command) == 0, command


# ---- unchanged decisions ----------------------------------------------------

def test_real_out_of_scope_curl_still_blocked(monkeypatch, eng):
    tmp, _slug = eng
    assert _run(monkeypatch, tmp, f"curl -s {OOS}") == 2


def test_rm_still_blocked_everywhere(monkeypatch, eng):
    tmp, _slug = eng
    assert _run(monkeypatch, tmp, "rm /tmp/claude-1000/x/sess/scratchpad/a.txt") == 2
    assert _run(monkeypatch, tmp, "rm /home/someone/a.txt") == 2
