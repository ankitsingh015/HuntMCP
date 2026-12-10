"""nuclei-mcp gates exploit-style (state-changing) templates behind a human grant.

Some pinned nuclei templates perform the bug instead of only detecting it:
CVE-2024-12824 resets user 1's (usually the admin's) WordPress password to a
random value, CVE-2021-20158 changes a router admin password, file-upload
templates leave files on the target. nuclei sends these requests itself, so
the state-change gate (state_change_confirm) never sees them.

nuclei-mcp therefore excludes every template carrying one of the GATED tags
(the upstream `intrusive` tag, its upstream typo `instrusive`, and the
upload/write/webshell tags) unless the ACTIVE engagement's human-only,
hook-protected ui-walk-authorized.yaml has `nuclei_intrusive: true`, bound to
that engagement, and the target is in engagement scope (and in the grant's
`hosts:` when listed). Gating is by tag only, by design: untagged templates
are not second-guessed here.
"""
import importlib.util
import inspect
import io
import os
import shutil
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers"))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers", "nuclei-mcp"))
import engagement_paths  # noqa: E402
import fanout  # noqa: E402
import sandbox_runner  # noqa: E402
import templates_pin  # noqa: E402
import ui_walk_grant as G  # noqa: E402
import work_registry  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "nuclei_mcp_server_intrusive_gate", os.path.join(ROOT, "mcp-servers", "nuclei-mcp", "server.py")
)
nuclei_server = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(nuclei_server)

# Written out independently of the server's constants, so a failure means the
# server's exclusion really shrank.
REQUIRED_GATED_TAGS = {"intrusive", "instrusive", "file-upload", "fileupload",
                       "file-write", "filewrite", "webshell"}
REQUIRED_ALWAYS_EXCLUDED = {"dos", "fuzz", "bruteforce", "local", "txt-service"}

PASSWORD_RESET_TEMPLATE = "http/cves/2024/CVE-2024-12824.yaml"     # tags: intrusive
TYPO_TAG_TEMPLATE = "http/misconfiguration/nacos/nacos-create-user.yaml"  # tags: instrusive

IN_SCOPE = "api.target-corp.com"


def _eng_dir():
    return os.path.join(engagement_paths.ENGAGEMENTS_ROOT, engagement_paths.get_active_target())


@pytest.fixture(autouse=True)
def _isolate(monkeypatch):
    nuclei_server._jobs.clear()
    nuclei_server._batches.clear()
    nuclei_server._batch_no_findings.clear()
    nuclei_server._targets.clear()
    monkeypatch.setattr(nuclei_server.scope_guard, "resolve_and_pin",
                        lambda host: ("93.184.216.34", None))
    monkeypatch.setattr(templates_pin, "templates_available", lambda: True)
    monkeypatch.setattr(fanout, "_effective_cap", lambda tool_name, path=None: 5)
    monkeypatch.setattr(fanout, "_record_block", lambda tool_name, path=None: None)
    monkeypatch.setattr(work_registry, "list_active_work", lambda host=None, path=None: [])
    monkeypatch.setattr(work_registry, "start_work", lambda agent, host, task="", path=None: f"w-{host}")
    monkeypatch.setattr(work_registry, "complete_work", lambda work_id, outcome="", path=None: True)
    # The active engagement (conftest points it at a tmp dir) has a real
    # engagement.yaml; scan_headers reads it too but configures nothing here.
    os.makedirs(_eng_dir(), exist_ok=True)
    eng = os.path.join(_eng_dir(), "engagement.yaml")
    with open(eng, "w") as fh:
        fh.write("target: target-corp.com\nin_scope:\n  - target-corp.com\n  - '*.target-corp.com'\n"
                 "out_of_scope:\n  - admin.target-corp.com\n")
    monkeypatch.setenv("HUNTMCP_ENGAGEMENT_PATH", eng)


@pytest.fixture
def audit_calls(monkeypatch):
    calls = []
    monkeypatch.setattr(nuclei_server.audit_log, "log_call",
                        lambda tool, args, **kw: calls.append((tool, list(args))))
    return calls


@pytest.fixture
def captured(monkeypatch):
    calls = []

    def fake_start_job(tool, args=None, timeout=None, jobs=None, **kwargs):
        args = args if args is not None else kwargs.get("args")
        jobs = jobs if jobs is not None else kwargs.get("jobs")
        job_id = f"job-{len(calls)}"
        calls.append(list(args))
        if isinstance(jobs, dict):
            jobs[job_id] = {"status": "running", "tool_name": tool}
        return {"job_id": job_id, "status": "running", "tool": tool}

    monkeypatch.setattr(nuclei_server.job_runtime, "start_job", fake_start_job)
    return calls


def _grant(text, bind=True):
    if bind and "engagement:" not in text:
        text = text.rstrip("\n") + f"\nengagement: {engagement_paths.get_active_target()}\n"
    with open(G.grant_path(), "w") as fh:
        fh.write(text)


def _excluded_tags(args):
    assert args.count("-exclude-tags") == 1, args
    return {t.strip() for t in args[args.index("-exclude-tags") + 1].split(",")}


def _assert_gated(args):
    tags = _excluded_tags(args)
    assert REQUIRED_GATED_TAGS <= tags, tags
    assert REQUIRED_ALWAYS_EXCLUDED <= tags, tags


def _assert_lifted(args):
    tags = _excluded_tags(args)
    assert not REQUIRED_GATED_TAGS & tags, tags
    assert REQUIRED_ALWAYS_EXCLUDED <= tags, tags  # the grant never lifts dos/bruteforce


ALL_ENTRY_POINTS = [
    lambda t: nuclei_server.scan_target(t),
    lambda t: nuclei_server.scan_with_templates(t, "http/cves/2024"),
    lambda t: nuclei_server.scan_batch_target(t),
    lambda t: nuclei_server.scan_batch_with_templates(t, "http/cves/2024"),
]


# ---- no grant: gated tags excluded everywhere --------------------------------

@pytest.mark.parametrize("call", ALL_ENTRY_POINTS)
def test_without_grant_every_entry_point_excludes_gated_tags(captured, call):
    call(IN_SCOPE)
    assert len(captured) == 1
    _assert_gated(captured[0])


@pytest.mark.parametrize("templates", [
    PASSWORD_RESET_TEMPLATE,
    TYPO_TAG_TEMPLATE,
    f"http/exposed-panels,{PASSWORD_RESET_TEMPLATE}",
    os.path.join(templates_pin.TEMPLATES_DIR, PASSWORD_RESET_TEMPLATE),
])
def test_naming_an_intrusive_template_does_not_lift_the_gate(captured, templates):
    nuclei_server.scan_with_templates(IN_SCOPE, templates)
    nuclei_server.scan_batch_with_templates(IN_SCOPE, templates)
    for args in captured:
        _assert_gated(args)


def test_start_message_says_intrusive_templates_were_skipped(captured):
    out = nuclei_server.scan_target(IN_SCOPE)
    assert "nuclei_intrusive" in out and "excluded" in out


def test_batch_start_message_names_the_gated_targets(captured):
    _grant("nuclei_intrusive: true\nhosts:\n  - api.target-corp.com\n")
    out = nuclei_server.scan_batch_target(f"{IN_SCOPE},www.target-corp.com")
    assert "nuclei_intrusive" in out
    assert "Gated targets: www.target-corp.com" in out
    assert f"Gated targets: {IN_SCOPE}" not in out and f", {IN_SCOPE}" not in out


def test_granted_scan_has_no_gated_note(captured):
    _grant("nuclei_intrusive: true\n")
    assert "nuclei_intrusive" not in nuclei_server.scan_target(IN_SCOPE)
    assert "nuclei_intrusive" not in nuclei_server.scan_batch_target(IN_SCOPE)


@pytest.mark.parametrize("value", ["'true'", "1", "\"yes\"", "[true]", "false", "null"])
def test_grant_value_must_be_literal_true(captured, value):
    _grant(f"nuclei_intrusive: {value}\n")
    nuclei_server.scan_target(IN_SCOPE)
    _assert_gated(captured[0])


def test_state_change_or_canary_grant_does_not_lift_the_gate(captured):
    """state_change means reversible, walker-owned changes; it must not
    authorize exploit templates (admin password reset, webshell upload)."""
    _grant("state_change: true\ncanary_submit: true\n")
    nuclei_server.scan_target(IN_SCOPE)
    _assert_gated(captured[0])


def test_unbound_grant_is_refused(captured):
    _grant("nuclei_intrusive: true\n", bind=False)
    nuclei_server.scan_target(IN_SCOPE)
    _assert_gated(captured[0])


def test_grant_naming_another_engagement_is_refused(captured):
    _grant("nuclei_intrusive: true\nengagement: some-other-slug\n")
    nuclei_server.scan_target(IN_SCOPE)
    _assert_gated(captured[0])


def test_symlinked_grant_is_refused(captured, tmp_path):
    real = tmp_path / "planted.yaml"
    real.write_text(f"nuclei_intrusive: true\nengagement: {engagement_paths.get_active_target()}\n")
    os.symlink(real, G.grant_path())
    nuclei_server.scan_target(IN_SCOPE)
    _assert_gated(captured[0])


def test_engagement_yaml_cannot_lift_the_gate(captured, monkeypatch, tmp_path):
    """engagement.yaml is agent-writable, so it is never an opt-in source."""
    eng = tmp_path / "engagement.yaml"
    eng.write_text("target: target-corp.com\nin_scope:\n  - '*.target-corp.com'\n"
                   "nuclei_intrusive: true\nintrusive: true\n")
    monkeypatch.setenv("HUNTMCP_ENGAGEMENT_PATH", str(eng))
    nuclei_server.scan_target(IN_SCOPE)
    _assert_gated(captured[0])


def test_no_active_engagement_means_gated(captured, monkeypatch, tmp_path):
    _grant("nuclei_intrusive: true\n")
    monkeypatch.setattr(engagement_paths, "ACTIVE_POINTER", str(tmp_path / "none"))
    monkeypatch.setenv("HUNTMCP_ACTIVE_POINTER", str(tmp_path / "none"))
    nuclei_server.scan_target(IN_SCOPE)
    _assert_gated(captured[0])


def test_scan_tools_take_no_argument_that_could_lift_the_gate():
    for fn in (nuclei_server.scan_target, nuclei_server.scan_with_templates,
               nuclei_server.scan_batch_target, nuclei_server.scan_batch_with_templates):
        params = set(inspect.signature(fn).parameters)
        bad = {p for p in params if any(k in p for k in ("intrus", "grant", "tag", "exclude", "allow"))}
        assert not bad, (fn.__name__, params)


# ---- valid grant: gate lifted, only for in-scope / granted hosts --------------

@pytest.mark.parametrize("call", ALL_ENTRY_POINTS)
def test_valid_grant_lifts_the_gate_on_every_entry_point(captured, audit_calls, call):
    _grant("nuclei_intrusive: true\n")
    call(IN_SCOPE)
    _assert_lifted(captured[0])
    assert any(tool == "nuclei-mcp:intrusive-grant" and IN_SCOPE in args for tool, args in audit_calls)


def test_valid_grant_with_url_target(captured):
    _grant("nuclei_intrusive: true\n")
    nuclei_server.scan_target(f"https://{IN_SCOPE.upper()}:8443/wp-admin/")
    _assert_lifted(captured[0])


def test_grant_never_covers_an_out_of_scope_host(captured):
    _grant("nuclei_intrusive: true\n")
    nuclei_server.scan_target("admin.target-corp.com")   # explicit out_of_scope
    nuclei_server.scan_target("unrelated.example.org")
    for args in captured:
        _assert_gated(args)


def test_grant_hosts_list_narrows_it(captured):
    _grant("nuclei_intrusive: true\nhosts:\n  - api.target-corp.com\n")
    nuclei_server.scan_target(IN_SCOPE)
    nuclei_server.scan_target("www.target-corp.com")
    _assert_lifted(captured[0])
    _assert_gated(captured[1])


@pytest.mark.parametrize("target", [
    "https://api.target-corp.com/,https://www.target-corp.com",
    "api.target-corp.com/,www.target-corp.com",
    "api.target-corp.com,www.target-corp.com",
    "https://api.target-corp.com/,https://api.target-corp.com/x",
])
def test_comma_target_never_lifts_the_gate(captured, target):
    """nuclei splits -u on commas into several targets, but the host parser
    sees only the first one, so a granted first host must not smuggle an
    ungranted second host past the `hosts:` list (security-review finding)."""
    _grant("nuclei_intrusive: true\nhosts:\n  - api.target-corp.com\n")
    nuclei_server.scan_target(target)
    nuclei_server.scan_with_templates(target, PASSWORD_RESET_TEMPLATE)
    for args in captured:
        _assert_gated(args)


def test_grant_with_malformed_hosts_is_refused(captured):
    _grant("nuclei_intrusive: true\nhosts: api.target-corp.com\n")
    nuclei_server.scan_target(IN_SCOPE)
    _assert_gated(captured[0])


def test_batch_decides_per_target(captured):
    _grant("nuclei_intrusive: true\nhosts:\n  - api.target-corp.com\n")
    nuclei_server.scan_batch_target(f"{IN_SCOPE},www.target-corp.com")
    by_target = {a[a.index("-u") + 1]: a for a in captured}
    _assert_lifted(by_target[IN_SCOPE])
    _assert_gated(by_target["www.target-corp.com"])


def test_unreadable_engagement_scope_means_gated(captured, monkeypatch, tmp_path):
    _grant("nuclei_intrusive: true\n")
    monkeypatch.setenv("HUNTMCP_ENGAGEMENT_PATH", str(tmp_path / "missing.yaml"))
    nuclei_server.scan_target(IN_SCOPE)
    _assert_gated(captured[0])


# ---- the human-only grant script ----------------------------------------------

class _TTY(io.StringIO):
    def isatty(self):
        return True


def test_grant_script_writes_only_the_nuclei_key_and_keeps_the_rest():
    _grant("canary_submit: true\nreal_submit_cap_per_walk: 7\n")
    out = io.StringIO()
    assert G.request_nuclei_intrusive_grant(stdin=_TTY("y\n"), stdout=out) is True
    import yaml
    with open(G.grant_path()) as fh:
        data = yaml.safe_load(fh)
    assert data["nuclei_intrusive"] is True
    assert data["canary_submit"] is True and data["real_submit_cap_per_walk"] == 7
    assert "state_change" not in data
    assert data["engagement"] == engagement_paths.get_active_target()
    assert G.nuclei_intrusive_granted(IN_SCOPE) is True
    assert "password" in out.getvalue().lower()  # the prompt names the real risk


def test_grant_script_refuses_without_a_tty():
    assert G.request_nuclei_intrusive_grant(stdin=io.StringIO("y\n"), stdout=io.StringIO()) is False
    assert not os.path.exists(G.grant_path())


def test_grant_script_writes_nothing_on_no():
    assert G.request_nuclei_intrusive_grant(stdin=_TTY("n\n"), stdout=io.StringIO()) is False
    assert not os.path.exists(G.grant_path())


def test_state_change_grant_script_does_not_set_nuclei_key():
    assert G.request_state_change_grant(stdin=_TTY("y\n"), stdout=io.StringIO()) is True
    assert G.nuclei_intrusive_granted(IN_SCOPE) is False


def test_grant_cli_flag_reaches_the_nuclei_grant():
    """The shell wrapper passes --nuclei-intrusive through; non-TTY stdin
    makes it refuse, which proves the flag routes to a TTY-gated writer."""
    r = subprocess.run([sys.executable, os.path.join(ROOT, "mcp-servers", "ui_walk_grant.py"),
                        "--nuclei-intrusive"], check=False, input="y\n", capture_output=True, text=True,
                       env={**os.environ}, timeout=30)
    assert r.returncode == 1
    assert "TTY" in r.stdout


# ---- live: real nuclei honours the gate (lists only, sends nothing) -----------

def _host_nuclei_template_list(tmp_path, extra):
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path),
           "XDG_CONFIG_HOME": str(tmp_path / ".config")}
    r = subprocess.run(["nuclei", "-duc", "-tl", *extra], check=False, capture_output=True,
                       text=True, timeout=180, env=env)
    return r.stdout + r.stderr


_requires_host_nuclei = pytest.mark.skipif(
    not (shutil.which("nuclei")
         and os.path.isfile(os.path.join(templates_pin.TEMPLATES_DIR, PASSWORD_RESET_TEMPLATE))
         and os.path.isfile(os.path.join(templates_pin.TEMPLATES_DIR, TYPO_TAG_TEMPLATE))),
    reason="nuclei binary or pinned templates snapshot not available",
)


@_requires_host_nuclei
def test_live_gate_flags_stop_nuclei_loading_intrusive_templates(tmp_path, captured):
    files = [os.path.join(templates_pin.TEMPLATES_DIR, p) for p in (PASSWORD_RESET_TEMPLATE, TYPO_TAG_TEMPLATE)]
    control = _host_nuclei_template_list(tmp_path, ["-t", ",".join(files)])
    assert "CVE-2024-12824.yaml" in control and "nacos-create-user.yaml" in control
    nuclei_server.scan_with_templates(IN_SCOPE, f"{PASSWORD_RESET_TEMPLATE},{TYPO_TAG_TEMPLATE}")
    args = captured[0]
    i = args.index("-exclude-tags")
    out = _host_nuclei_template_list(tmp_path, ["-t", ",".join(files), *args[i:i + 2]])
    assert "CVE-2024-12824.yaml" not in out
    assert "nacos-create-user.yaml" not in out


@_requires_host_nuclei
def test_live_granted_flags_let_nuclei_load_them(tmp_path, captured):
    _grant("nuclei_intrusive: true\n")
    nuclei_server.scan_with_templates(IN_SCOPE, PASSWORD_RESET_TEMPLATE)
    args = captured[0]
    i = args.index("-exclude-tags")
    out = _host_nuclei_template_list(
        tmp_path, ["-t", os.path.join(templates_pin.TEMPLATES_DIR, PASSWORD_RESET_TEMPLATE), *args[i:i + 2]])
    assert "CVE-2024-12824.yaml" in out


def _podman_and_image_available():
    if not shutil.which("podman"):
        return False
    import podman_probe
    return podman_probe.image_exists(sandbox_runner.SANDBOX_IMAGE)


@pytest.mark.skipif(
    not (_podman_and_image_available()
         and os.path.isfile(os.path.join(templates_pin.TEMPLATES_DIR, PASSWORD_RESET_TEMPLATE))),
    reason="podman/huntmcp-sandbox image or pinned templates not available",
)
def test_live_sandboxed_nuclei_does_not_load_the_password_reset_template(captured):
    nuclei_server.scan_with_templates(IN_SCOPE, "http/cves/2024")
    args = [a for a in captured[0] if a != "-silent"]
    args[args.index("-u") + 1] = "http://127.0.0.1:1"
    args.append("-tl")
    scratch = sandbox_runner.new_scratch_dir()
    name = sandbox_runner.new_container_name()
    try:
        argv = sandbox_runner.build_argv(
            "nuclei", args, scratch, env={"PATH": "/usr/bin:/bin"},
            extra_mounts=[templates_pin.TEMPLATES_DIR], container_name=name,
        )
        r = subprocess.run(argv, check=False, capture_output=True, text=True, timeout=180)
    finally:
        sandbox_runner.remove_container(name)
        sandbox_runner.cleanup_scratch_dir(scratch)
    out = r.stdout + r.stderr
    assert "http/cves/2024/" in out, out[-2000:]
    assert "CVE-2024-12824.yaml" not in out
