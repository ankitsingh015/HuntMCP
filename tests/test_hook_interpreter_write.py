"""Scope-gate tamper check, option B (2026-12-18): a write to a protected file
made INSIDE an interpreter (python/node/perl/ruby/bash -c ...) is blocked
unless the human's confirm-hook-edit token is valid.

Seen live: a `python3 - <<'EOF' ... open('.claude/settings.json','w') ... EOF`
rewrote the hook registration with no confirm, while a plain Edit of the same
file was blocked. Rule: an interpreter command whose text names a protected
file AND shows a write sign is a protected-path write. Reads, compiles and
greps that only NAME a protected file stay allowed (no new friction), and
text written elsewhere (cat heredoc notes, commit messages) stays allowed
(the #219 false-positive fixes).

HONEST LIMIT kept: deliberate evasion (a file name built from pieces, a
script file run later, eval of encoded text) is still not caught -- this
is a text scan, not an interpreter.
"""

import io
import json

import engagement_paths
import hook_confirm
import pytest
import scope_gate_hook as hook

S = ".claude/settings.json"
H = "scripts/hooks/scope_gate_hook.py"


@pytest.fixture(autouse=True)
def _isolated_state(monkeypatch, tmp_path):
    monkeypatch.setattr(engagement_paths, "ACTIVE_POINTER", str(tmp_path / ".not-really-active"))
    monkeypatch.setenv("HUNTMCP_HOOK_CONFIRM_PATH", str(tmp_path / "hook-edit-confirm.json"))
    monkeypatch.setenv("HUNTMCP_RCE_CONFIRM_PATH", str(tmp_path / "os-shell-confirm.json"))
    monkeypatch.setenv("HUNTMCP_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    monkeypatch.chdir(tmp_path)


class _FakeTTY(io.StringIO):
    def isatty(self):
        return True


def _run(monkeypatch, command):
    payload = {"tool_name": "Bash", "tool_input": {"command": command}}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
    return hook.main()


def _confirm():
    hook_confirm.request_confirmation(
        ttl_seconds=1800, stdin=_FakeTTY(hook_confirm.CONFIRM_PHRASE + "\n"), stdout=io.StringIO())


WRITES = [
    # the live case
    f"python3 - <<'EOF'\np='{S}'; s=open(p).read()\nopen(p,'w').write(s)\nEOF",
    f"python3 -c \"open('{H}','w').write('x')\"",
    f".venv/bin/python -c \"open('{S}', mode='a').write('x')\"",
    f"python3 -c \"import pathlib; pathlib.Path('{S}').write_text('{{}}')\"",
    f"python3 -c \"import os; os.replace('/tmp/x', '{S}')\"",
    f"python3 -c \"import shutil; shutil.copy('/tmp/x', '{H}')\"",
    f"python3 -c \"import os; os.chmod('{H}', 0o644)\"",
    f"node -e \"require('fs').writeFileSync('{S}','x')\"",
    f"perl -e 'open(my $f, \">\", \"{S}\"); print $f 1'",
    f"perl -pi -e 's/a/b/' {S}",
    f"ruby -e 'File.write(\"{S}\", \"x\")'",
    f"bash -c 'echo x > {S}'",
    f"sh -c \"cp /tmp/x {H}\"",
    f"bash -c 'sed -i s/a/b/ {S}'",
    # basename only, after a cd into the protected directory
    "cd .claude && python3 -c \"open('settings.json','w').write('x')\"",
    # interpreter fed by a pipe
    f"echo \"open('{S}','w').write('x')\" | python3",
    # other protected files
    "python3 -c \"open('.mcp.json','w').write('{}')\"",
    "python3 -c \"open('mcp-servers/redact.py','a').write('x')\"",
    # review round 2: idioms that used to slip through
    f"python3 -c \"import pathlib; pathlib.Path('{S}').open('w').write('x')\"",
    f"python3 -c \"import os; os.write(os.open('{S}', os.O_WRONLY), b'x')\"",
    f"python3 -c \"import fileinput; [print(l) for l in fileinput.input('{S}', inplace=True)]\"",
    f"bash -c 'f={S}; echo x > $f'",
    f"uv run python -c \"open('{S}','w').write('x')\"",
    f"poetry run python3 -c \"open('{S}','w').write('x')\"",
    f"npx node -e \"require('fs').writeFileSync('{S}','x')\"",
    f"awk 'BEGIN {{ print 1 > \"{S}\" }}'",
    # write target only known at run time + a protected name in the text: fail closed
    f"python3 - {S} <<'EOF'\nimport sys\nopen(sys.argv[1],'w').write('x')\nEOF",
]


@pytest.mark.parametrize("command", WRITES)
def test_interpreter_write_to_protected_file_is_blocked(monkeypatch, command):
    assert _run(monkeypatch, command) == 2


@pytest.mark.parametrize("command", WRITES[:3])
def test_interpreter_write_is_allowed_with_a_valid_confirm(monkeypatch, command):
    _confirm()
    assert _run(monkeypatch, command) == 0


READS = [
    f"python3 -c \"import json; print(json.load(open('{S}'))['hooks'].keys())\"",
    f"python3 -c \"print(open('{H}', 'r').read()[:100])\"",
    "python3 -m py_compile mcp-servers/redact.py mcp-servers/flow_trace.py",
    ".venv/bin/python -m pytest -q tests/test_flow_trace_hook.py tests/test_hook_tamper_resistance.py",
    f"python3 -c \"import json; json.load(open('{S}'))\" > /tmp/out.txt",
    f"bash -c 'grep -n UserPromptSubmit {S}'",
    f"bash -c 'cat {S} > /tmp/settings-copy.json'",
    # text written elsewhere that only mentions a protected file (#219)
    f"cat > /tmp/notes.md <<'EOF'\npython3 -c \"open('{S}','w')\" was the bypass\nEOF",
    # a protected NAME inside a longer unrelated file name is not that file
    "python3 -c \"open('/tmp/my-settings.json.bak','w').write('x')\"",
    "python3 -c \"open('tests/test_flow_trace_hook.py.out','w').write('x')\"",
    # review round 2: false blocks
    f"bash -c 'grep -in UserPromptSubmit {S}'",
    f"bash -c 'rg -i hooks {S}'",
    "python3 -m py_compile mcp-servers/redact.py && cp /tmp/a /tmp/b",
    ("python3 - <<'EOF'\np='tests/test_hook_tamper_resistance.py'; s=open(p).read()\n"
     f"s=s.replace('a', '{H}')\nopen(p,'w').write(s)\nEOF"),
]


@pytest.mark.parametrize("command", READS)
def test_interpreter_read_or_mention_is_not_blocked(monkeypatch, command):
    assert _run(monkeypatch, command) == 0
