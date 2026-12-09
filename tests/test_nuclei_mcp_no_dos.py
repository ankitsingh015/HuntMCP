"""#216: nuclei-mcp must never send DoS/crash templates by default.

Root cause (confirmed live): nuclei's own default exclusion list lives in
`.nuclei-ignore` (tags dos/fuzz/bruteforce/local/txt-service), which nuclei
reads from ITS OWN config/default-templates directory -- never from the
`-t` directory. The sandbox runs nuclei with HOME=/tmp on a fresh tmpfs,
so that file never exists there and nothing was excluded: the 2026-12-09
lab run sent CVE-2019-5544's heap-overflow crash payload (tags include
`dos`). nuclei-mcp now passes the same tags itself via `-exclude-tags` on
every scan entry point, and no tool argument can re-include them.
"""
import importlib.util
import os
import shutil
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers"))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers", "nuclei-mcp"))
import fanout  # noqa: E402
import sandbox_runner  # noqa: E402
import templates_pin  # noqa: E402
import work_registry  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "nuclei_mcp_server_no_dos", os.path.join(ROOT, "mcp-servers", "nuclei-mcp", "server.py")
)
nuclei_server = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(nuclei_server)

# The tags nuclei's own pinned .nuclei-ignore excludes by default. Written
# out here independently of the server's constant so a test failure means
# the server's exclusion really shrank.
REQUIRED_EXCLUDED_TAGS = {"dos", "fuzz", "bruteforce", "local", "txt-service"}

CRASH_TEMPLATE = "network/cves/2019/CVE-2019-5544.yaml"

# nuclei flags that would re-include excluded templates if they ever made it
# into the argv.
_REINCLUDE_FLAGS = {"-itags", "-include-tags", "-it", "-include-templates",
                    "-tags", "-id", "-template-id"}


@pytest.fixture(autouse=True)
def _isolate(monkeypatch, tmp_path):
    nuclei_server._jobs.clear()
    nuclei_server._batches.clear()
    nuclei_server._batch_no_findings.clear()
    monkeypatch.setattr(nuclei_server.scope_guard, "resolve_and_pin",
                        lambda host: ("93.184.216.34", None))
    monkeypatch.setattr(templates_pin, "templates_available", lambda: True)
    # No engagement.yaml -> no scan header, and nothing real touched.
    monkeypatch.setenv("HUNTMCP_ENGAGEMENT_PATH", str(tmp_path / "absent.yaml"))
    monkeypatch.setattr(fanout, "_effective_cap", lambda tool_name, path=None: 5)
    monkeypatch.setattr(fanout, "_record_block", lambda tool_name, path=None: None)
    monkeypatch.setattr(work_registry, "list_active_work", lambda host=None, path=None: [])
    monkeypatch.setattr(work_registry, "start_work", lambda agent, host, task="", path=None: f"w-{host}")
    monkeypatch.setattr(work_registry, "complete_work", lambda work_id, outcome="", path=None: True)


@pytest.fixture
def captured(monkeypatch):
    calls = []

    def fake_start_job(tool, args=None, timeout=None, jobs=None, **kwargs):
        # single-target path passes args positionally; fanout passes kwargs.
        args = args if args is not None else kwargs.get("args")
        jobs = jobs if jobs is not None else kwargs.get("jobs")
        job_id = f"job-{len(calls)}"
        calls.append(list(args))
        if isinstance(jobs, dict):
            jobs[job_id] = {"status": "running", "tool_name": tool}
        return {"job_id": job_id, "status": "running", "tool": tool}

    monkeypatch.setattr(nuclei_server.job_runtime, "start_job", fake_start_job)
    return calls


def _excluded_tags(args: list[str]) -> set[str]:
    assert "-exclude-tags" in args, f"no -exclude-tags in argv: {args}"
    assert args.count("-exclude-tags") == 1
    return {t.strip() for t in args[args.index("-exclude-tags") + 1].split(",")}


def _assert_no_dos(args: list[str]) -> None:
    assert REQUIRED_EXCLUDED_TAGS <= _excluded_tags(args)
    assert not _REINCLUDE_FLAGS & set(args), f"re-include flag in argv: {args}"


def test_scan_target_excludes_dos_templates(captured):
    nuclei_server.scan_target("target.com")
    assert len(captured) == 1
    _assert_no_dos(captured[0])


def test_scan_with_templates_excludes_dos_templates(captured):
    nuclei_server.scan_with_templates("target.com", "http/exposed-panels")
    _assert_no_dos(captured[0])


def test_scan_batch_target_excludes_dos_templates_for_every_target(captured):
    nuclei_server.scan_batch_target("a.target.com,b.target.com")
    assert len(captured) == 2
    for args in captured:
        _assert_no_dos(args)


def test_scan_batch_with_templates_excludes_dos_templates_for_every_target(captured):
    nuclei_server.scan_batch_with_templates("a.target.com\nb.target.com", "http/cves/2021")
    assert len(captured) == 2
    for args in captured:
        _assert_no_dos(args)


@pytest.mark.parametrize("templates", [
    CRASH_TEMPLATE,                                   # the exact #216 template, by file
    "network/cves/2019",                              # its directory
    f"http/exposed-panels,{CRASH_TEMPLATE}",          # smuggled into a list
    os.path.join(templates_pin.TEMPLATES_DIR, CRASH_TEMPLATE),  # absolute path
])
def test_explicit_crash_template_does_not_lift_the_exclusion(captured, templates):
    """Naming a dos-tagged template directly must not bring it back: the
    exclusion is still in the argv (nuclei applies -exclude-tags even to a
    template passed by file -- pinned live by
    test_live_nuclei_honours_exclusion_for_an_explicit_crash_template)."""
    nuclei_server.scan_with_templates("target.com", templates)
    _assert_no_dos(captured[0])
    nuclei_server.scan_batch_with_templates("target.com", templates)
    _assert_no_dos(captured[1])


@pytest.mark.parametrize("severity", [
    "critical -itags dos", "critical,-include-tags,dos", "info,low,medium,high,critical",
])
def test_severity_argument_cannot_reinclude_dos(captured, severity):
    """severity is passed as ONE argv element; it can never become a flag."""
    nuclei_server.scan_target("target.com", severity=severity)
    args = captured[0]
    _assert_no_dos(args)
    assert args[args.index("-severity") + 1] == severity


def test_engagement_yaml_cannot_turn_dos_templates_back_on(captured, monkeypatch, tmp_path):
    """No opt-in exists: engagement.yaml is agent-writable (agents write it
    at Phase 0 and the scope hook does not protect it), so a dos_allowed
    flag there would let an agent authorize DoS for itself."""
    eng = tmp_path / "engagement.yaml"
    eng.write_text("target: target.com\nin_scope:\n  - target.com\n"
                   "dos_allowed: true\nallow_dos: true\n")
    monkeypatch.setenv("HUNTMCP_ENGAGEMENT_PATH", str(eng))
    nuclei_server.scan_target("target.com")
    _assert_no_dos(captured[0])


def test_scan_tools_take_no_argument_that_could_enable_dos():
    import inspect
    for fn in (nuclei_server.scan_target, nuclei_server.scan_with_templates,
               nuclei_server.scan_batch_target, nuclei_server.scan_batch_with_templates):
        params = set(inspect.signature(fn).parameters)
        assert not {p for p in params if "dos" in p or "tag" in p or "exclude" in p}, (fn.__name__, params)


@pytest.mark.skipif(not os.path.isfile(os.path.join(templates_pin.TEMPLATES_DIR, ".nuclei-ignore")),
                    reason="pinned templates snapshot not fetched")
def test_exclusion_covers_every_tag_in_the_pinned_nuclei_ignore():
    """If a templates re-pin adds a tag to nuclei's own default ignore list,
    this fails until the server's exclusion picks it up too."""
    yaml = pytest.importorskip("yaml")
    with open(os.path.join(templates_pin.TEMPLATES_DIR, ".nuclei-ignore")) as f:
        upstream = set((yaml.safe_load(f) or {}).get("tags") or [])
    assert upstream, "pinned .nuclei-ignore lists no tags"
    assert upstream <= set(nuclei_server.EXCLUDED_TAGS)


def _host_nuclei_template_list(tmp_path, extra: list[str]) -> str:
    """Run the host nuclei's -tl (list templates that WOULD run, after
    filters) with a fresh HOME so no user-level .nuclei-ignore is picked up
    -- the same situation as inside the sandbox (HOME=/tmp tmpfs). Lists
    only; sends nothing."""
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path),
           "XDG_CONFIG_HOME": str(tmp_path / ".config")}
    r = subprocess.run(["nuclei", "-duc", "-tl", *extra], check=False, capture_output=True,
                       text=True, timeout=120, env=env)
    return r.stdout + r.stderr


_requires_host_nuclei = pytest.mark.skipif(
    not (shutil.which("nuclei")
         and os.path.isfile(os.path.join(templates_pin.TEMPLATES_DIR, CRASH_TEMPLATE))),
    reason="nuclei binary or pinned templates snapshot not available",
)


@_requires_host_nuclei
def test_live_root_cause_crash_template_loads_without_the_exclusion(tmp_path):
    """Control: without nuclei-mcp's exclusion, a fresh-HOME nuclei does load
    the crash template -- i.e. nuclei's own default ignore list is NOT in
    effect in this setup, which is the #216 root cause."""
    out = _host_nuclei_template_list(tmp_path, ["-t", os.path.join(templates_pin.TEMPLATES_DIR, "network/cves/2019")])
    assert "CVE-2019-5544.yaml" in out


@_requires_host_nuclei
def test_live_nuclei_honours_exclusion_for_an_explicit_crash_template(tmp_path, captured):
    """Real nuclei, the server's real exclusion flags, the crash template
    named directly by file: nuclei must not load it."""
    nuclei_server.scan_with_templates("target.com", CRASH_TEMPLATE)
    args = captured[0]
    i = args.index("-exclude-tags")
    flags = args[i:i + 2]
    out = _host_nuclei_template_list(
        tmp_path, ["-t", os.path.join(templates_pin.TEMPLATES_DIR, CRASH_TEMPLATE), *flags])
    assert "CVE-2019-5544.yaml" not in out
    out_dir = _host_nuclei_template_list(
        tmp_path, ["-t", os.path.join(templates_pin.TEMPLATES_DIR, "network/cves/2019"), *flags])
    assert "CVE-2019-5544.yaml" not in out_dir
    # sanity: the directory still lists other templates
    assert "network/cves/2019/" in out_dir


def _podman_and_image_available() -> bool:
    if not shutil.which("podman"):
        return False
    import podman_probe
    return podman_probe.image_exists(sandbox_runner.SANDBOX_IMAGE)


@pytest.mark.skipif(
    not (_podman_and_image_available()
         and os.path.isfile(os.path.join(templates_pin.TEMPLATES_DIR, CRASH_TEMPLATE))),
    reason="podman/huntmcp-sandbox image or pinned templates not available",
)
def test_live_sandboxed_nuclei_does_not_load_the_crash_template(captured):
    """Same check inside the real sandbox (HOME=/tmp tmpfs, read-only
    templates mount) using the exact argv scan_with_templates() builds,
    with -tl so nothing is sent anywhere."""
    nuclei_server.scan_with_templates("target.com", "network/cves/2019")
    args = [a for a in captured[0] if a not in ("-silent",)]
    args[args.index("-u") + 1] = "http://127.0.0.1:1"
    args.append("-tl")
    scratch = sandbox_runner.new_scratch_dir()
    name = sandbox_runner.new_container_name()
    try:
        argv = sandbox_runner.build_argv(
            "nuclei", args, scratch, env={"PATH": "/usr/bin:/bin"},
            extra_mounts=[templates_pin.TEMPLATES_DIR], container_name=name,
        )
        r = subprocess.run(argv, check=False, capture_output=True, text=True, timeout=120)
    finally:
        sandbox_runner.remove_container(name)
        sandbox_runner.cleanup_scratch_dir(scratch)
    out = r.stdout + r.stderr
    assert "network/cves/2019/" in out, out[-2000:]
    assert "CVE-2019-5544.yaml" not in out
