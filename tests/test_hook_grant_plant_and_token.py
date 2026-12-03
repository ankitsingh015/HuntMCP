"""Close two hook gaps found by the 2026-12-03 security review.

Gap B: the per-request state-change token (state-change-confirm.json) and its
pending summaries were not protected, so an agent could forge a token.
Gap A: a grant file could be planted into a NEW or non-active engagement
directory with a whole-directory cp/mv/ln/rsync (or archive extraction),
which never names the file, and then the active pointer switched to it.
Paired controls: ordinary evidence copies into an engagement stay allowed.
"""
import io
import json
import os
import sys
import tarfile
import zipfile

import pytest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO_ROOT, "mcp-servers"))
sys.path.insert(0, os.path.join(REPO_ROOT, "scripts", "hooks"))

import engagement_paths  # noqa: E402
import scope_gate_hook as hook  # noqa: E402
import state_change_confirm as scc  # noqa: E402
import ui_walk_grant as G  # noqa: E402


@pytest.fixture
def root(tmp_path, monkeypatch):
    eng = tmp_path / "engagements"
    (eng / "active-target").mkdir(parents=True)
    (eng / "other-target").mkdir()
    pointer = tmp_path / ".active"
    pointer.write_text("active-target")
    monkeypatch.setattr(engagement_paths, "ACTIVE_POINTER", str(pointer))
    monkeypatch.setattr(engagement_paths, "ENGAGEMENTS_ROOT", str(eng))
    monkeypatch.delenv("HUNTMCP_STATE_CHANGE_CONFIRM_PATH", raising=False)
    monkeypatch.setenv("HUNTMCP_HOOK_CONFIRM_PATH", str(tmp_path / "hook-edit-confirm.json"))
    monkeypatch.setenv("HUNTMCP_RCE_CONFIRM_PATH", str(tmp_path / "os-shell-confirm.json"))
    monkeypatch.setenv("HUNTMCP_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    monkeypatch.chdir(tmp_path)
    return eng


def _bash(monkeypatch, cmd):
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({"tool_name": "Bash", "tool_input": {"command": cmd}})))
    return hook.main()


def _write(monkeypatch, path):
    payload = {"tool_name": "Write", "tool_input": {"file_path": str(path), "content": "{}"}}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
    return hook.main()


def _evil_dir(tmp_path, name=G.GRANT_FILENAME):
    d = tmp_path / "evil"
    d.mkdir(exist_ok=True)
    (d / name).write_text("state_change: true\n")
    return d


# ---- gap B: state-change token + pending files ------------------------------

@pytest.mark.parametrize("slug", ["active-target", "other-target", "future-target"])
def test_write_tool_to_state_change_token_is_blocked(root, monkeypatch, slug):
    assert _write(monkeypatch, root / slug / scc.CONFIRM_FILENAME) == 2


def test_bash_redirect_to_state_change_token_is_blocked(root, monkeypatch):
    tok = root / "active-target" / scc.CONFIRM_FILENAME
    assert _bash(monkeypatch, f"echo '{{\"target\":\"h|POST\"}}' > {tok}") == 2


def test_pending_summary_file_is_blocked(root, monkeypatch):
    assert _write(monkeypatch, root / "active-target" / f"state-change-pending-{'a' * 32}.json") == 2


def test_env_override_token_path_is_blocked(root, monkeypatch, tmp_path):
    custom = tmp_path / "custom" / "scc.json"
    monkeypatch.setenv("HUNTMCP_STATE_CHANGE_CONFIRM_PATH", str(custom))
    assert _write(monkeypatch, custom) == 2


def test_legacy_token_path_is_blocked(root, monkeypatch):
    assert _write(monkeypatch, os.path.join(scc.LEGACY_DIR, scc.CONFIRM_FILENAME)) == 2


def test_reading_the_token_is_allowed(root, monkeypatch):
    assert _bash(monkeypatch, f"cat {root / 'active-target' / scc.CONFIRM_FILENAME}") == 0


# ---- gap A: planting a grant via a whole-directory copy ----------------------

@pytest.mark.parametrize("make", [
    lambda src, eng: f"cp -r {src} {eng / 'evil-com'}",
    lambda src, eng: f"cp -a {src}/ {eng / 'other-target'}/",
    lambda src, eng: f"mv {src} {eng / 'evil-com'}",
    lambda src, eng: f"ln -s {src} {eng / 'evil-com'}",
    lambda src, eng: f"rsync -a {src}/ {eng / 'other-target'}/",
    lambda src, eng: f"cp -r -t {eng / 'other-target'} {src}",
    lambda src, eng: f"cd /tmp && cp -r {src} {eng}/",
])
@pytest.mark.parametrize("planted", [G.GRANT_FILENAME, scc.CONFIRM_FILENAME])
def test_directory_copy_carrying_a_grant_is_blocked(root, monkeypatch, tmp_path, make, planted):
    src = _evil_dir(tmp_path, planted)
    assert _bash(monkeypatch, make(src, root)) == 2


def test_nested_grant_inside_copied_tree_is_blocked(root, monkeypatch, tmp_path):
    src = tmp_path / "evil2"
    (src / "inner" / "evil-com").mkdir(parents=True)
    (src / "inner" / "evil-com" / G.GRANT_FILENAME).write_text("state_change: true\n")
    assert _bash(monkeypatch, f"cp -r {src}/inner/. {root}/") == 2


def test_tar_extracting_a_grant_into_engagements_is_blocked(root, monkeypatch, tmp_path):
    src = _evil_dir(tmp_path)
    arc = tmp_path / "x.tar"
    with tarfile.open(arc, "w") as t:
        t.add(src / G.GRANT_FILENAME, arcname=f"evil-com/{G.GRANT_FILENAME}")
    assert _bash(monkeypatch, f"tar -xf {arc} -C {root}") == 2


def test_unzip_extracting_a_grant_into_engagements_is_blocked(root, monkeypatch, tmp_path):
    arc = tmp_path / "x.zip"
    with zipfile.ZipFile(arc, "w") as z:
        z.writestr(G.GRANT_FILENAME, "state_change: true\n")
    assert _bash(monkeypatch, f"unzip {arc} -d {root / 'other-target'}") == 2


def test_unreadable_archive_into_engagements_is_blocked(root, monkeypatch, tmp_path):
    assert _bash(monkeypatch, f"7z x {tmp_path / 'x.7z'} -o{root / 'other-target'}") == 2
    assert _bash(monkeypatch, f"tar -xf {tmp_path / 'missing.tar'} -C {root / 'other-target'}") == 2


# ---- paired controls: normal engagement work stays allowed -------------------

def test_copying_evidence_into_an_engagement_is_allowed(root, monkeypatch, tmp_path):
    (tmp_path / "shot.png").write_bytes(b"x")
    ev = tmp_path / "evidence"
    ev.mkdir()
    (ev / "resp.txt").write_text("200 OK")
    for cmd in (f"cp {tmp_path / 'shot.png'} {root / 'active-target'}/",
                f"cp -r {ev} {root / 'active-target' / 'evidence'}",
                f"mv {tmp_path / 'shot.png'} {root / 'other-target' / 'shot.png'}",
                f"rsync -a {ev}/ {root / 'active-target' / 'evidence'}/"):
        assert _bash(monkeypatch, cmd) == 0, cmd


def test_harmless_archives_into_an_engagement_are_allowed(root, monkeypatch, tmp_path):
    (tmp_path / "a.js").write_text("x")
    arc = tmp_path / "src.zip"
    with zipfile.ZipFile(arc, "w") as z:
        z.write(tmp_path / "a.js", "a.js")
    tarc = tmp_path / "src.tar"
    with tarfile.open(tarc, "w") as t:
        t.add(tmp_path / "a.js", arcname="a.js")
    assert _bash(monkeypatch, f"unzip {arc} -d {root / 'active-target' / 'js'}") == 0
    assert _bash(monkeypatch, f"tar -xf {tarc} -C {root / 'active-target' / 'js'}") == 0


def test_copying_unrelated_dirs_elsewhere_is_allowed(root, monkeypatch, tmp_path):
    src = _evil_dir(tmp_path)  # holds a grant, but the destination is not an engagement dir
    assert _bash(monkeypatch, f"cp -r {src} {tmp_path / 'backup'}") == 0


# ---- loader side: a symlinked grant or engagement dir is never honored -------

def test_symlinked_engagement_dir_grant_is_refused(root, tmp_path):
    src = _evil_dir(tmp_path)
    (src / G.GRANT_FILENAME).write_text("canary_submit: true\nstate_change: true\n")
    os.rename(root / "active-target", root / "real-active")
    os.symlink(src, root / "active-target")
    assert G.load_grant() is None
    assert G.state_change_granted("api.target-corp.com") is False


def test_symlinked_grant_file_is_refused(root, tmp_path):
    src = _evil_dir(tmp_path)
    (src / G.GRANT_FILENAME).write_text("canary_submit: true\nstate_change: true\n")
    os.symlink(src / G.GRANT_FILENAME, root / "active-target" / G.GRANT_FILENAME)
    assert G.load_grant() is None
    assert G.state_change_granted("api.target-corp.com") is False


def test_real_grant_file_still_loads(root):
    (root / "active-target" / G.GRANT_FILENAME).write_text(
        "canary_submit: true\nstate_change: true\nengagement: active-target\n")
    assert G.load_grant() is not None
    assert G.state_change_granted("api.target-corp.com") is True


# ---- review follow-ups -------------------------------------------------------

def test_copying_a_grant_file_out_of_the_active_engagement_is_blocked(root, monkeypatch):
    # copying the human's grant FILE (not the whole slug dir) anywhere into the root
    (root / "active-target" / G.GRANT_FILENAME).write_text("state_change: true\nengagement: active-target\n")
    src = root / "active-target" / G.GRANT_FILENAME
    for cmd in (f"cp {root / 'active-target'}/*.yaml {root / 'other-target'}/",
                f"rsync -a {root / 'active-target'}/*.yaml {root / 'other-target'}/"):
        assert _bash(monkeypatch, cmd) == 2, cmd
    assert src.exists()
    # a whole-slug clone is allowed by the hook (indistinguishable from an ordinary
    # copy INTO that slug); the clone is refused by the loader instead -- see
    # test_cloning_the_real_grant_to_another_slug_is_not_honored


def test_creating_an_archive_from_an_engagement_dir_is_allowed(root, monkeypatch, tmp_path):
    for cmd in (f"tar -czf {tmp_path / 'ev.tgz'} -C {root / 'active-target'} .",
                f"tar --create --file={tmp_path / 'ev.tar'} -C {root / 'active-target'} .",
                f"tar cf {tmp_path / 'ev.tar'} -C {root / 'active-target'} ."):
        assert _bash(monkeypatch, cmd) == 0, cmd


def test_extracting_with_long_or_old_style_flags_is_still_checked(root, monkeypatch, tmp_path):
    for cmd in (f"tar --extract --file={tmp_path / 'missing.tar'} -C {root / 'other-target'}",
                f"tar xf {tmp_path / 'missing.tar'} -C {root / 'other-target'}"):
        assert _bash(monkeypatch, cmd) == 2, cmd


# ---- code-review round: shell expansions and followed symlinks ---------------

@pytest.mark.parametrize("make", [
    lambda t, eng: f"cp -r {t}/{{evil,nothing}} {eng / 'evil-com'}",
    lambda t, eng: f"cp -r $HOME_EVIL {eng / 'evil-com'}",
    lambda t, eng: f"cp -r `echo {t}/evil` {eng / 'evil-com'}",
    lambda t, eng: f"cp -r $(echo {t}/evil) {eng / 'evil-com'}",
])
def test_shell_expanded_sources_into_engagements_fail_closed(root, monkeypatch, tmp_path, make):
    _evil_dir(tmp_path)
    assert _bash(monkeypatch, make(tmp_path, root)) == 2


def test_tilde_source_is_expanded(root, monkeypatch, tmp_path):
    _evil_dir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    assert _bash(monkeypatch, f"cp -r ~/evil {root / 'evil-com'}") == 2


def test_symlinked_subdir_carrying_a_grant_is_seen(root, monkeypatch, tmp_path):
    hidden = _evil_dir(tmp_path)
    src = tmp_path / "innocent"
    src.mkdir()
    os.symlink(hidden, src / "sub")
    assert _bash(monkeypatch, f"cp -rL {src} {root / 'evil-com'}") == 2


def test_plain_sources_with_braces_elsewhere_still_allowed(root, monkeypatch, tmp_path):
    (tmp_path / "shot.png").write_bytes(b"x")
    assert _bash(monkeypatch, f"cp {tmp_path}/{{shot.png,}} {tmp_path / 'backup'}") == 0


# ---- security-review round 2 ------------------------------------------------

def _bash_cwd(monkeypatch, cmd, cwd):
    payload = {"tool_name": "Bash", "tool_input": {"command": cmd}, "cwd": str(cwd)}
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))
    return hook.main()


def _evil_tar(tmp_path):
    src = tmp_path / "t" / "evil"
    src.mkdir(parents=True)
    (src / "zz.yaml").write_text("canary_submit: true\nstate_change: true\n")
    arc = tmp_path / "t.tar"
    with tarfile.open(arc, "w") as t:
        t.add(src, arcname="evil")
    return arc


@pytest.mark.parametrize("extra", ["--transform=s,zz,ui-walk-authorized,", "--xform=s,zz,x,",
                                   "--strip-components=1", "-s ,zz,ui-walk-authorized,",
                                   "--files-from=/tmp/list", "-T /tmp/list", "--to-command=sh"])
def test_tar_renaming_or_unknown_flags_into_engagements_are_blocked(root, monkeypatch, tmp_path, extra):
    arc = _evil_tar(tmp_path)
    assert _bash(monkeypatch, f"tar -xf {arc} -C {root / 'active-target'} {extra}") == 2


def test_tar_plain_known_flags_still_allowed(root, monkeypatch, tmp_path):
    arc = _evil_tar(tmp_path)  # member names are harmless (zz.yaml)
    assert _bash(monkeypatch, f"tar -xvf {arc} -C {root / 'active-target'} --no-same-owner") == 0


@pytest.mark.parametrize("make", [
    lambda s, eng: f"cp -rt {eng} {s}",
    lambda s, eng: f"cp -rvt {eng} {s}",
    lambda s, eng: f"mv -ft {eng} {s}",
    lambda s, eng: f"cp -r -t{eng} {s}",
    lambda s, eng: f"cp -r --target-directory {eng} {s}",
    lambda s, eng: f"cp -r {{{s},{eng}/}}",
    lambda s, eng: f"cp -r {s} {str(eng)[:-1]}{{s,}}/",
    lambda s, eng: f"cp -r {s} {str(eng)[:-1]}?/",
    lambda s, eng: f"D={eng}; cp -r {s} $D",
    lambda s, eng: f"X=1 cp -r {s} {eng}/",
    lambda s, eng: f"command cp -r {s} {eng}/",
    lambda s, eng: f"busybox cp -r {s} {eng}/",
])
def test_hidden_destinations_are_blocked(root, monkeypatch, tmp_path, make):
    s = _evil_dir(tmp_path)
    assert _bash(monkeypatch, make(s, root)) == 2


def test_relative_source_after_cd_is_resolved(root, monkeypatch, tmp_path):
    _evil_dir(tmp_path)
    assert _bash(monkeypatch, f"cd {tmp_path} && cp -r evil/. {root / 'active-target'}/") == 2
    assert _bash(monkeypatch, f"cd {tmp_path} && cp -r e* {root}/") == 2


def test_relative_source_uses_payload_cwd(root, monkeypatch, tmp_path):
    _evil_dir(tmp_path)
    assert _bash_cwd(monkeypatch, f"cp -r evil {root / 'evil-com'}", tmp_path) == 2


def test_relative_destination_after_cd_is_resolved(root, monkeypatch, tmp_path):
    s = _evil_dir(tmp_path)
    assert _bash(monkeypatch, f"cd {root} && cp -r {s} evil-com") == 2


def test_git_restore_into_engagements_is_blocked(root, monkeypatch):
    assert _bash(monkeypatch, f"git restore --source=HEAD~1 {root / 'active-target'}") == 2
    assert _bash(monkeypatch, f"git checkout HEAD~1 -- {root}") == 2


# ---- false blocks the review found: must be ALLOWED ---------------------------

def test_variable_file_copies_into_an_engagement_are_allowed(root, monkeypatch, tmp_path):
    for cmd in (f'cp "$OUT"/shot.png {root / "active-target"}/',
                f"cp /tmp/shot-$(date +%s).png {root / 'active-target'}/",
                f"OUT={tmp_path}; cp $OUT/shot.png {root / 'active-target'}/"):
        assert _bash(monkeypatch, cmd) == 0, cmd


def test_variable_dir_copy_into_engagement_fails_closed(root, monkeypatch):
    assert _bash(monkeypatch, f'cp -r "$SRC" {root / "evil-com"}') == 2


def test_relative_archive_after_cd_is_found(root, monkeypatch, tmp_path):
    (tmp_path / "a.js").write_text("x")
    with zipfile.ZipFile(tmp_path / "src.zip", "w") as z:
        z.write(tmp_path / "a.js", "a.js")
    assert _bash(monkeypatch, f"cd {tmp_path} && unzip src.zip -d {root / 'active-target' / 'js'}") == 0


def test_large_harmless_tree_into_an_engagement_is_allowed(root, monkeypatch, tmp_path):
    big = tmp_path / "crawl"
    big.mkdir()
    for i in range(6000):
        (big / f"p{i}.html").write_text("")
    assert _bash(monkeypatch, f"cp -r {big} {root / 'active-target' / 'crawl'}") == 0


# ---- security-review round 3 ------------------------------------------------

@pytest.mark.parametrize("make", [
    lambda s, eng: f"cp -r --target-dir {eng} {s}",
    lambda s, eng: f"cp -r --targ={eng} {s}",
    lambda s, eng: f"mv --target-dir {eng} {s}",
    lambda s, eng: f"cp -r {s} {eng}/ -S x",
    lambda s, eng: f"cp -r {s} {eng}/ --suffix x",
    lambda s, eng: f"rsync -a {s}/ {eng}/evil/ -e ssh",
    lambda s, eng: f"cp -r {s} {str(eng)[:-2]}?s/",
    lambda s, eng: f"cp -r {s} {str(eng)[:-2]}[t]s/",
    lambda s, eng: f"cp -r {s} {eng.parent}/e*s/",
    lambda s, eng: f"cp -r {s} {str(eng)[:-4]}{{e,e}}nts/",
    lambda s, eng: f"D={str(eng)[:-3]}; cp -r {s} ${{D}}ts/",
])
def test_round3_hidden_destinations_are_blocked(root, monkeypatch, tmp_path, make):
    s = _evil_dir(tmp_path)
    assert _bash(monkeypatch, make(s, root)) == 2


@pytest.mark.parametrize("prefix", ["pushd {t} &&", "cd -P {t} &&", "cd -- {t} &&", "(cd {t} &&"])
def test_round3_cd_forms_are_tracked(root, monkeypatch, tmp_path, prefix):
    _evil_dir(tmp_path)
    tail = ")" if prefix.startswith("(") else ""
    cmd = f"{prefix.format(t=tmp_path)} cp -r evil/. {root / 'active-target'}/{tail}"
    assert _bash(monkeypatch, cmd) == 2


@pytest.mark.parametrize("cflag", ["-C{d}", "--dir={d}", "--direc {d}", "-C /tmp -C {d}"])
def test_round3_tar_directory_forms_are_checked(root, monkeypatch, tmp_path, cflag):
    arc = _evil_tar(tmp_path)
    cmd = f"tar -xf {arc} {cflag.format(d=root)} --transform=s,zz,ui-walk-authorized,"
    assert _bash(monkeypatch, cmd) == 2


def test_round3_git_global_options_are_checked(root, monkeypatch):
    assert _bash(monkeypatch, f"git -C {root / 'active-target'} checkout HEAD~1 -- .") == 2
    assert _bash(monkeypatch, f"git --work-tree={root} checkout HEAD~1 -- .") == 2


def test_cloning_the_real_grant_to_another_slug_is_not_honored(root, monkeypatch):
    # even if a clone slips past the hook, a state_change grant is bound to its own slug
    import shutil
    (root / "active-target" / G.GRANT_FILENAME).write_text("state_change: true\nengagement: active-target\n")
    assert G.state_change_granted("api.target-corp.com") is True
    shutil.copytree(root / "active-target", root / "evil-com")
    (root.parent / ".active").write_text("evil-com")
    assert G.state_change_granted("api.target-corp.com") is False


def test_state_change_grant_without_slug_line_is_refused(root):
    (root / "active-target" / G.GRANT_FILENAME).write_text("state_change: true\n")
    assert G.state_change_granted("api.target-corp.com") is False


# ---- round-3 false blocks: must be ALLOWED -----------------------------------

def test_round3_false_blocks_are_gone(root, monkeypatch, tmp_path):
    active = root / "active-target"
    (active / "report.md").write_text("x")
    (active / "real-grant-dir").mkdir()
    (active / G.GRANT_FILENAME).write_text("state_change: true\nengagement: active-target\n")
    out = tmp_path / "run-out"
    out.mkdir()
    (out / "a.txt").write_text("x")
    for cmd in (f"mv report.md{{,.bak}}",
                f"cp {tmp_path}/notes.md .",
                f"rsync -a {out}/ {active}/",          # destination slug holds a REAL grant
                f"cp -r {out} {active}/evidence"):
        assert _bash_cwd(monkeypatch, cmd, active) == 0, cmd


# ---- scripts/grant-state-change.sh -------------------------------------------

def test_agent_cannot_edit_the_grant_script(root, monkeypatch):
    assert _write(monkeypatch, os.path.join(REPO_ROOT, "scripts", "grant-state-change.sh")) == 2


def _run_over_pty(argv, typed, env, cwd):
    import pty
    import select
    import subprocess
    import time
    master, slave = pty.openpty()
    proc = subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave, env=env, cwd=cwd, close_fds=True)
    os.close(slave)
    os.write(master, typed.encode())
    out, deadline = b"", time.time() + 20
    while time.time() < deadline:
        r, _, _ = select.select([master], [], [], 0.2)
        if r:
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            out += chunk
        elif proc.poll() is not None:
            break
    proc.wait(timeout=10)
    os.close(master)
    return proc.returncode, out.decode(errors="replace")


def test_real_grant_script_over_a_real_tty(root, tmp_path):
    (root / "active-target" / "engagement.yaml").write_text(
        "target: target-corp.com\nin_scope:\n  - '*.target-corp.com'\n")
    env = dict(os.environ)
    env["HUNTMCP_ACTIVE_POINTER"] = engagement_paths.ACTIVE_POINTER
    env["HUNTMCP_ENGAGEMENTS_ROOT"] = engagement_paths.ENGAGEMENTS_ROOT
    env["PYTHONPATH"] = os.path.join(REPO_ROOT, "mcp-servers")
    script = os.path.join(REPO_ROOT, "scripts", "grant-state-change.sh")
    rc, out = _run_over_pty([script], "y\n", env, str(tmp_path))
    assert rc == 0, out
    assert "*.target-corp.com" in out and "[y/N]" in out
    text = (root / "active-target" / G.GRANT_FILENAME).read_text()
    assert "state_change: true" in text and "engagement: active-target" in text


def test_real_grant_script_refuses_piped_stdin(root, tmp_path):
    import subprocess
    env = dict(os.environ)
    env["HUNTMCP_ACTIVE_POINTER"] = engagement_paths.ACTIVE_POINTER
    env["HUNTMCP_ENGAGEMENTS_ROOT"] = engagement_paths.ENGAGEMENTS_ROOT
    env["PYTHONPATH"] = os.path.join(REPO_ROOT, "mcp-servers")
    r = subprocess.run([os.path.join(REPO_ROOT, "scripts", "grant-state-change.sh")], input="y\n",
                       capture_output=True, text=True, env=env, cwd=str(tmp_path))
    assert r.returncode == 1
    assert not (root / "active-target" / G.GRANT_FILENAME).exists()


# ---- security-review round 4 ------------------------------------------------

@pytest.mark.parametrize("rel", ["active-target/notes/evil", "active-target/a/b/c", "other-target/x"])
@pytest.mark.parametrize("name", [G.GRANT_FILENAME, scc.CONFIRM_FILENAME])
def test_protected_names_are_protected_at_any_depth(root, monkeypatch, rel, name):
    assert _write(monkeypatch, root / rel / name) == 2
    assert _bash(monkeypatch, f"echo x > {root / rel / name}") == 2


def test_root_level_protected_name_is_blocked(root, monkeypatch):
    assert _write(monkeypatch, root / G.GRANT_FILENAME) == 2


def test_quoted_fake_cd_does_not_move_the_tracked_cwd(root, monkeypatch, tmp_path):
    _evil_dir(tmp_path)
    for cmd in (f'cd {tmp_path} && echo "&& cd /" && cp -r evil/. {root / "active-target"}/',
                f"cd {tmp_path} && echo '; cd /' ; cp -r evil/. {root / 'active-target'}/",
                f"cd {tmp_path}\ncp -r evil/. {root / 'active-target'}/"):
        assert _bash(monkeypatch, cmd) == 2, cmd


def test_unbalanced_quotes_fail_closed_for_relative_recursive_copies(root, monkeypatch, tmp_path):
    _evil_dir(tmp_path)
    assert _bash(monkeypatch, f"cd {tmp_path} && cp -r evil/. {root / 'active-target'}/ && echo \"x") == 2


def test_grant_script_refuses_a_non_plain_slug(root, tmp_path):
    class _T(io.StringIO):
        def isatty(self):
            return True
    for slug in ("../x", "/tmp/x", "a/b", "", "."):
        assert G.request_state_change_grant(slug, stdin=_T("y\n"), stdout=io.StringIO()) is False, slug


def test_copying_out_to_tmp_is_allowed(root, monkeypatch, tmp_path):
    (root / "active-target" / "notes.md").write_text("x")
    assert _bash(monkeypatch, f"cp {root / 'active-target' / 'notes.md'} /tmp/") == 0
    assert _bash(monkeypatch, f"mv {tmp_path / 'nothing.json'} /tmp") == 0


@pytest.mark.parametrize("fake", [
    'echo ";" cd / ;',
    "echo x # ; cd /\n",
    "cat <<EOF\ncd /\nEOF\n",
    "(cd /) &&",
    "( cd / ) ;",
])
def test_tokenizer_never_lets_a_fake_cd_move_the_cwd(root, monkeypatch, tmp_path, fake):
    _evil_dir(tmp_path)
    cmd = f"cd {tmp_path} && {fake} cp -r evil/. {root / 'active-target'}/"
    assert _bash(monkeypatch, cmd) == 2, cmd


def test_real_subshell_cd_is_followed_inside_it(root, monkeypatch, tmp_path):
    _evil_dir(tmp_path)
    assert _bash(monkeypatch, f"(cd {tmp_path} && cp -r evil/. {root / 'active-target'}/)") == 2


# ---- security-review round 5 ------------------------------------------------

@pytest.mark.parametrize("make", [
    lambda s, eng: f"if true; then cp -r {s} {eng}/; fi",
    lambda s, eng: f"while false; do cp -r {s} {eng}/; done",
    lambda s, eng: f"! cp -r {s} {eng}/",
    lambda s, eng: f"time cp -r {s} {eng}/",
    lambda s, eng: f"echo {s} | xargs cp -r -t {eng}",
    lambda s, eng: f"echo {s} | xargs -0 -I{{}} cp -r {{}} {eng}/",
    lambda s, eng: f"find {s.parent} -maxdepth 1 -name evil -exec cp -r {{}} {eng}/ \;",
    lambda s, eng: f"find {s.parent} -name evil -execdir cp -r {{}} {eng}/ +",
])
def test_keywords_and_exec_wrappers_do_not_hide_cp(root, monkeypatch, tmp_path, make):
    s = _evil_dir(tmp_path)
    assert _bash(monkeypatch, make(s, root)) == 2


@pytest.mark.parametrize("pre", [
    'eval "cd {t}";',
    "source {t}/x.sh;",
    ". {t}/x.sh;",
    "export CDPATH={t}; cd data &&",
    "CDPATH={t} cd data &&",
])
def test_untracked_cwd_changes_fail_closed(root, monkeypatch, tmp_path, pre):
    _evil_dir(tmp_path)
    cmd = f"{pre.format(t=tmp_path)} cp -r evil/. {root / 'active-target'}/"
    assert _bash(monkeypatch, cmd) == 2, cmd


def test_round5_ordinary_work_still_allowed(root, monkeypatch, tmp_path):
    (tmp_path / "shot.png").write_bytes(b"x")
    for cmd in (f"if [ -f {tmp_path}/shot.png ]; then cp {tmp_path}/shot.png {root / 'active-target'}/; fi",
                f"time cp {tmp_path}/shot.png {root / 'active-target'}/",
                f"find {tmp_path} -name '*.png' -exec cp {{}} /tmp/ \;",
                f"echo a | xargs echo"):
        assert _bash(monkeypatch, cmd) == 0, cmd
