"""B4: run_schema_test(spec_file=..., session_file=...) -- a locally built spec
(only from the engagement's api-spec/ dir), cookie auth from a storage-state
file that never reaches argv/output, and GET/HEAD-only whenever either is used."""
import importlib.util
import json
import os
import stat
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers"))

_spec = importlib.util.spec_from_file_location(
    "schemathesis_mcp_server_b4", os.path.join(ROOT, "mcp-servers", "schemathesis-mcp", "server.py"))
srv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(srv)

COOKIE_VALUE = "s3cr3t-session-value"  # gitleaks:allow


@pytest.fixture
def env(tmp_path, monkeypatch):
    eng = tmp_path / "engagement.yaml"
    eng.write_text("target: t.example\nin_scope:\n  - t.example\nout_of_scope: []\n")
    monkeypatch.setenv("HUNTMCP_ENGAGEMENT_PATH", str(eng))
    monkeypatch.setenv("HUNTMCP_SCHEMATHESIS_TMP", str(tmp_path / "tmp-schemathesis"))
    monkeypatch.setenv("HUNTMCP_API_SPEC_DIR", str(tmp_path / "api-spec"))
    (tmp_path / "api-spec").mkdir()
    spec = tmp_path / "api-spec" / "w1.openapi.json"
    spec.write_text(json.dumps({"openapi": "3.0.3", "info": {"title": "x", "version": "1"}, "paths": {}}))
    sess = tmp_path / "session.json"
    sess.write_text(json.dumps({"cookies": [
        {"name": "sid", "value": COOKIE_VALUE, "domain": "t.example", "path": "/", "expires": -1,
         "secure": False},
        {"name": "pref", "value": "dark", "domain": ".t.example", "path": "/", "expires": -1, "secure": False},
        {"name": "other", "value": "nope", "domain": "evil.example", "path": "/", "expires": -1, "secure": False},
        {"name": "old", "value": "gone", "domain": "t.example", "path": "/", "expires": 1, "secure": False},
    ], "origins": []}))
    captured = {}

    def fake_start_job(tool_name, args, max_wall_seconds, jobs, extra_mounts=None, extra_mounts_rw=None,
                       extra_hosts=None):
        captured.update(tool=tool_name, args=list(args), mounts=extra_mounts, mounts_rw=extra_mounts_rw)
        # snapshot the auth config the run would read (deleted by check_scan later)
        if "--config-file" in args:
            p = args[args.index("--config-file") + 1]
            with open(p) as fh:
                captured["config"] = fh.read()
            captured["config_mode"] = stat.S_IMODE(os.stat(p).st_mode)
        return {"job_id": "job-b4"}

    monkeypatch.setattr(srv.scope_guard, "resolve_and_pin", lambda host: ("93.184.216.34", None))
    monkeypatch.setattr(srv.job_runtime, "start_job", fake_start_job)
    return {"tmp": tmp_path, "spec": str(spec), "session": str(sess), "cap": captured}


def _read_only_filter(args):
    assert "--include-method-regex" in args
    assert args[args.index("--include-method-regex") + 1] == "^(GET|HEAD)$"
    # review fix: the coverage phase's "unspecified HTTP method" probes ignore
    # include filters and honour only EXCLUDE filters -- both are required.
    import re
    assert "--exclude-method-regex" in args
    rx = re.compile(args[args.index("--exclude-method-regex") + 1])
    for m in ("POST", "put", "PATCH", "delete", "QUERY", "options", "TRACE"):
        assert rx.search(m), m
    for m in ("GET", "get", "HEAD", "head"):
        assert not rx.search(m), m


def test_spec_file_runs_a_private_copy_and_get_only(env):
    out = srv.run_schema_test(spec_file=env["spec"], target="https://t.example/")
    assert "job-b4" in out
    a = env["cap"]["args"]
    spec_arg = a[a.index("run") + 1]
    scratch = env["cap"]["mounts_rw"][0]
    assert spec_arg.startswith(scratch + os.sep)           # a copy inside the run's scratch dir
    with open(spec_arg) as fh, open(env["spec"]) as orig:
        assert fh.read() == orig.read()
    assert env["cap"]["mounts"] is None                     # the original is never mounted (stays 0600)
    _read_only_filter(a)
    assert a[a.index("--max-redirects") + 1] == "0"


def test_spec_file_outside_api_spec_dir_refused(env):
    other = env["tmp"] / "elsewhere.openapi.json"
    other.write_text("{}")
    out = srv.run_schema_test(spec_file=str(other), target="https://t.example/")
    assert out.startswith("Error") and "api-spec" in out
    assert env["cap"] == {}


def test_spec_file_symlink_escape_refused(env):
    outside = env["tmp"] / "secret.openapi.json"
    outside.write_text("{}")
    link = env["tmp"] / "api-spec" / "link.openapi.json"
    os.symlink(outside, link)
    out = srv.run_schema_test(spec_file=str(link), target="https://t.example/")
    assert out.startswith("Error")
    assert env["cap"] == {}


def test_spec_file_wrong_suffix_or_missing_refused(env):
    bad = env["tmp"] / "api-spec" / "x.yaml"
    bad.write_text("{}")
    assert srv.run_schema_test(spec_file=str(bad), target="https://t.example/").startswith("Error")
    assert srv.run_schema_test(spec_file=str(env["tmp"] / "api-spec" / "no.openapi.json"),
                               target="https://t.example/").startswith("Error")
    assert env["cap"] == {}


def test_url_and_spec_file_together_or_neither_refused(env):
    assert srv.run_schema_test("https://t.example/o.json", "https://t.example/",
                               spec_file=env["spec"]).startswith("Error")
    assert srv.run_schema_test(target="https://t.example/").startswith("Error")
    assert env["cap"] == {}


def test_spec_file_still_scope_checks_target(env):
    out = srv.run_schema_test(spec_file=env["spec"], target="https://evil.example/")
    assert "BLOCKED" in out
    assert env["cap"] == {}


def test_session_file_cookies_only_for_target_host_never_in_argv_or_output(env):
    out = srv.run_schema_test(spec_file=env["spec"], target="https://t.example/", session_file=env["session"])
    cap = env["cap"]
    assert "job-b4" in out
    assert COOKIE_VALUE not in out and COOKIE_VALUE not in " ".join(cap["args"])
    assert "2 cookie" in out
    cfg = cap["config"]
    assert COOKIE_VALUE in cfg and "pref=dark" in cfg
    assert "nope" not in cfg and "gone" not in cfg
    assert cap["config_mode"] == 0o640
    assert cap["args"][0] == "--config-file" and cap["args"][2] == "run"
    cfg_path = cap["args"][1]
    assert cfg_path.startswith(cap["mounts_rw"][0] + os.sep)   # inside the run's own scratch dir


def test_session_file_alone_with_url_mode_forces_get_only(env):
    srv.run_schema_test("https://t.example/openapi.json", "https://t.example/", session_file=env["session"])
    _read_only_filter(env["cap"]["args"])


def test_url_mode_without_session_unchanged(env):
    srv.run_schema_test("https://t.example/openapi.json", "https://t.example/")
    a = env["cap"]["args"]
    assert "--include-method-regex" not in a and "--config-file" not in a
    assert env["cap"]["mounts"] is None


def test_session_file_with_no_matching_cookie_refused(env):
    s = env["tmp"] / "s2.json"
    s.write_text(json.dumps({"cookies": [{"name": "a", "value": "b", "domain": "evil.example", "path": "/",
                                          "expires": -1}]}))
    out = srv.run_schema_test(spec_file=env["spec"], target="https://t.example/", session_file=str(s))
    assert out.startswith("Error") and "cookie" in out.lower()
    assert env["cap"] == {}


@pytest.mark.parametrize("content", ["not json", json.dumps({"cookies": "x"}), json.dumps([1])])
def test_session_file_malformed_refused(env, content):
    s = env["tmp"] / "bad.json"
    s.write_text(content)
    out = srv.run_schema_test(spec_file=env["spec"], target="https://t.example/", session_file=str(s))
    assert out.startswith("Error")
    assert env["cap"] == {}


def test_cookie_value_with_toml_or_placeholder_chars_is_escaped(env):
    s = env["tmp"] / "s3.json"
    s.write_text(json.dumps({"cookies": [
        {"name": "q", "value": 'a"b\\c${HOME}', "domain": "t.example", "path": "/", "expires": -1},
        {"name": "bad", "value": "x\r\nInjected: 1", "domain": "t.example", "path": "/", "expires": -1},
    ]}))
    out = srv.run_schema_test(spec_file=env["spec"], target="https://t.example/", session_file=str(s))
    assert "job-b4" in out and "1 cookie" in out
    cfg = env["cap"]["config"]
    assert "Injected" not in cfg
    import tomllib
    parsed = tomllib.loads(cfg)
    assert parsed["headers"]["Cookie"] == 'q=a"b\\c$${HOME}'   # $${ = literal ${ for schemathesis


def test_secure_cookie_not_sent_over_http(env):
    s = env["tmp"] / "s4.json"
    s.write_text(json.dumps({"cookies": [
        {"name": "sec", "value": "v1", "domain": "t.example", "path": "/", "expires": -1, "secure": True},
        {"name": "plain", "value": "v2", "domain": "t.example", "path": "/", "expires": -1, "secure": False},
    ]}))
    srv.run_schema_test(spec_file=env["spec"], target="http://t.example/", session_file=str(s))
    cfg = env["cap"]["config"]
    assert "plain=v2" in cfg and "sec=v1" not in cfg


def _finish(env, monkeypatch, stdout, stderr, write_report=True):
    """Drive check_scan on the job the last run_schema_test registered."""
    job = "job-b4"
    scratch = srv._meta[job]["scratch_dir"]
    if write_report:
        with open(os.path.join(scratch, "json-1.json"), "w") as fh:
            json.dump({"failures": [{"type": "ServerError", "title": "Server error", "severity": "high",
                                     "operations": ["GET /api/search"]}]}, fh)
    monkeypatch.setattr(srv.job_runtime, "poll_job", lambda j, jobs: {
        "status": "done", "returncode": 1, "stdout": stdout, "stderr": stderr, "block": None})
    return srv.check_scan(job), scratch


def test_check_scan_redacts_cookie_values_from_raw_output(env, monkeypatch):
    srv.run_schema_test(spec_file=env["spec"], target="https://t.example/", session_file=env["session"])
    leak = f"Reproduce with:\n  curl -X GET -H 'Cookie: sid={COOKIE_VALUE}; pref=dark' https://t.example/x"
    out, scratch = _finish(env, monkeypatch, leak, f"stderr also {COOKIE_VALUE}")
    assert COOKIE_VALUE not in out
    assert "Server error" in out and "raw schemathesis output omitted" in out
    assert not os.path.exists(scratch)   # auth config deleted with the scratch dir


def test_check_scan_no_report_shows_redacted_stderr_tail(env, monkeypatch):
    srv.run_schema_test(spec_file=env["spec"], target="https://t.example/", session_file=env["session"])
    out, _ = _finish(env, monkeypatch, "", f"Failed to load configuration: boom {COOKIE_VALUE}",
                     write_report=False)
    assert out.startswith("Error") and "Failed to load configuration" in out
    assert COOKIE_VALUE not in out


def test_check_scan_redacts_cookie_split_by_line_wrapping(env, monkeypatch):
    """review fix: schemathesis renders via Rich at 80 columns and wraps long
    curl repro lines -- an exact-substring redaction would miss a split value."""
    s = env["tmp"] / "long.json"
    long_val = "eyJ" + "a1B2c3D4" * 15   # gitleaks:allow
    s.write_text(json.dumps({"cookies": [{"name": "sid", "value": long_val, "domain": "t.example",
                                          "path": "/", "expires": -1}]}))
    srv.run_schema_test(spec_file=env["spec"], target="https://t.example/", session_file=str(s))
    line = f"  curl -X GET -H 'Cookie: sid={long_val}' https://t.example/x"
    wrapped = "\n".join(line[i:i + 80] for i in range(0, len(line), 80)).replace("\n", "\n     ")
    out, _ = _finish(env, monkeypatch, wrapped, "", write_report=False)
    flat = "".join(out.split())
    assert long_val not in flat
    assert long_val[:40] not in flat and long_val[-40:] not in flat


def test_successful_authenticated_run_omits_raw_output(env, monkeypatch):
    srv.run_schema_test(spec_file=env["spec"], target="https://t.example/", session_file=env["session"])
    out, _ = _finish(env, monkeypatch, "some raw schemathesis output", "")
    assert "Server error" in out and "Falsifiers (for case-mcp" in out
    assert "some raw schemathesis output" not in out


def test_host_only_cookie_not_sent_to_subdomain(env, monkeypatch):
    eng = env["tmp"] / "engagement.yaml"
    eng.write_text("target: t.example\nin_scope:\n  - t.example\n  - '*.t.example'\nout_of_scope: []\n")
    s = env["tmp"] / "hostonly.json"
    s.write_text(json.dumps({"cookies": [
        {"name": "hostonly", "value": "h1h1h1", "domain": "t.example", "path": "/", "expires": -1},
        {"name": "dom", "value": "d1d1d1", "domain": ".t.example", "path": "/", "expires": -1},
    ]}))
    out = srv.run_schema_test(spec_file=env["spec"], target="https://api.t.example/", session_file=str(s))
    assert "1 cookie" in out
    cfg = env["cap"]["config"]
    assert "dom=d1d1d1" in cfg and "hostonly" not in cfg
