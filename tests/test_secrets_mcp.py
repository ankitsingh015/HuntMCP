"""Regression test for secrets-mcp's public-build-env-var noise filtering.

Bug found live (2026-08-31, coderabbit.ai engagement): gitleaks flagged 17
VITE_-prefixed Vite build-time env vars as "secrets" in a crawled JS bundle
-- all 17 were intentionally public (feature flags / allowlisted IDs),
0 real leaks. gitleaks has no framework awareness of this, so scan_directory
now labels (never drops) matches that look like a public build-time env var,
sorting them after anything that still needs real investigation.
"""
import importlib.util
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers", "secrets-mcp"))  # server.py imports sibling js_endpoints
_spec = importlib.util.spec_from_file_location(
    "secrets_server", os.path.join(ROOT, "mcp-servers", "secrets-mcp", "server.py"),
)
secrets_server = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(secrets_server)


def _fake_run_tool_factory(findings):
    """Returns a run_tool stand-in that, instead of actually invoking
    gitleaks, writes `findings` to whatever --report-path was requested --
    same contract the real gitleaks binary fulfills."""
    def _fake_run_tool(name, args, retry_on_rate_limit=False, timeout=None,
                        extra_mounts=None, extra_mounts_rw=None):
        report_path = args[args.index("--report-path") + 1]
        with open(report_path, "w") as f:
            json.dump(findings, f)
        return subprocess.CompletedProcess(args=args, returncode=0, stdout="", stderr="")
    return _fake_run_tool


def test_scan_directory_declares_both_scan_target_and_report_dir_as_mounts(tmp_path, monkeypatch):
    """Regression test for a real bug found in review: gitleaks now runs
    inside an S5 sandboxed container that sees nothing from the host by
    default. An earlier version relied on the sandbox layer
    auto-detecting the report path as an existing file, which it never
    was (mkstemp()+unlink() reserves a path that doesn't exist at
    build_argv() time) -- gitleaks silently wrote its report inside the
    container's own private tmpfs, and scan_directory() reported "No
    findings" on every single scan regardless of what gitleaks actually
    found. `path` (so gitleaks can even read the target directory, read-only)
    and the report's own directory (read-write, since gitleaks must WRITE
    its report there) must be explicitly passed via extra_mounts=/
    extra_mounts_rw= respectively."""
    captured = {}

    def _fake_run_tool(name, args, retry_on_rate_limit=False, timeout=None,
                        extra_mounts=None, extra_mounts_rw=None):
        captured["extra_mounts"] = extra_mounts
        captured["extra_mounts_rw"] = extra_mounts_rw
        report_path = args[args.index("--report-path") + 1]
        with open(report_path, "w") as f:
            json.dump([], f)
        return subprocess.CompletedProcess(args=args, returncode=0, stdout="", stderr="")

    monkeypatch.setattr(secrets_server, "run_tool", _fake_run_tool)
    target_dir = str(tmp_path)
    secrets_server.scan_directory(target_dir, redact=False)

    assert captured["extra_mounts"] == [target_dir]
    assert captured["extra_mounts_rw"] is not None
    assert len(captured["extra_mounts_rw"]) == 1
    assert captured["extra_mounts_rw"][0] != target_dir


def test_public_build_env_vars_are_labeled_not_dropped(tmp_path, monkeypatch):
    findings = [
        {
            "RuleID": "generic-api-key",
            "File": "bundle.js",
            "StartLine": 42,
            "Match": "VITE_SECURITY_ALLOWLIST_ORG_IDS=org_123,org_456",
        },
        {
            "RuleID": "aws-access-token",
            "File": "bundle.js",
            "StartLine": 100,
            "Match": "AKIAABCDEFGHIJKLMNOP",
        },
    ]
    monkeypatch.setattr(secrets_server, "run_tool", _fake_run_tool_factory(findings))

    target_dir = str(tmp_path)
    output = secrets_server.scan_directory(target_dir, redact=False)

    assert "2 potential secret(s) found" in output
    assert "1 to actually investigate" in output
    assert "AKIAABCDEFGHIJKLMNOP" in output
    assert "1 likely PUBLIC build-time env var" in output
    assert "VITE_SECURITY_ALLOWLIST_ORG_IDS" in output
    # The real finding must not be buried inside the public-env section.
    real_idx = output.index("AKIAABCDEFGHIJKLMNOP")
    public_header_idx = output.index("likely PUBLIC build-time env var")
    assert real_idx < public_header_idx


def test_all_public_env_vars_still_reported_just_relabeled(tmp_path, monkeypatch):
    findings = [
        {"RuleID": "generic-api-key", "File": "a.js", "StartLine": 1, "Match": "NEXT_PUBLIC_FEATURE_FLAG=true"},
    ]
    monkeypatch.setattr(secrets_server, "run_tool", _fake_run_tool_factory(findings))

    output = secrets_server.scan_directory(str(tmp_path), redact=False)

    assert "NEXT_PUBLIC_FEATURE_FLAG" in output
    assert "likely PUBLIC build-time env var" in output
    assert "to actually investigate" not in output


def test_no_findings_still_reports_cleanly(tmp_path, monkeypatch):
    monkeypatch.setattr(secrets_server, "run_tool", _fake_run_tool_factory([]))
    output = secrets_server.scan_directory(str(tmp_path), redact=False)
    assert "No secrets found" in output


# --- BROKEN-3: extract_endpoints = jsluice + regex union ----------------------

def _jsluice_fake(rows, calls=None, returncode=0, stderr=""):
    """run_tool stand-in for `jsluice urls <files>`: records the call and
    prints `rows` as JSON lines, same shape as the real binary."""
    def _fake(name, args, retry_on_rate_limit=False, timeout=None,
              extra_mounts=None, extra_mounts_rw=None, **kw):
        if calls is not None:
            calls.append({"name": name, "args": list(args), "extra_mounts": extra_mounts})
        out = "\n".join(json.dumps(r) for r in rows)
        return subprocess.CompletedProcess(args=args, returncode=returncode, stdout=out, stderr=stderr)
    return _fake


def _no_engagement(monkeypatch, tmp_path):
    monkeypatch.setenv("HUNTMCP_ENGAGEMENT_PATH", str(tmp_path / "missing-engagement.yaml"))


def test_extract_endpoints_unions_jsluice_and_regex_with_tags(tmp_path, monkeypatch):
    _no_engagement(monkeypatch, tmp_path)
    js = tmp_path / "js"
    js.mkdir()
    bundle = js / "app.js"
    bundle.write_text('const g="/graphql"; fetch("/api/v1/users");')
    (js / "notes.md").write_text('"/api/not-js"')
    calls = []
    monkeypatch.setattr(secrets_server, "run_tool", _jsluice_fake([
        {"url": "/api/v1/users", "method": "POST", "bodyParams": ["name"], "filename": str(bundle)},
        {"url": "EXPR/api/orgs/EXPR/members", "method": "GET", "filename": str(bundle)},
    ], calls))

    out = secrets_server.extract_endpoints(str(js))

    assert calls and calls[0]["name"] == "jsluice" and calls[0]["args"][0] == "urls"
    assert calls[0]["extra_mounts"] == [os.path.realpath(str(js))]
    assert str(bundle) in calls[0]["args"] and not any(a.endswith(".md") for a in calls[0]["args"])
    assert "/api/v1/users [jsluice+regex] POST (params: name)" in out
    assert "/api/orgs/{EXPR}/members [jsluice] GET" in out
    assert "/graphql [regex]" in out
    assert "WARNING" not in out


def test_extract_endpoints_falls_back_to_regex_loudly_when_jsluice_missing(tmp_path, monkeypatch):
    _no_engagement(monkeypatch, tmp_path)
    (tmp_path / "app.js").write_text('fetch("/api/v1/users")')

    def _missing(*a, **kw):
        raise FileNotFoundError("jsluice")
    monkeypatch.setattr(secrets_server, "run_tool", _missing)

    out = secrets_server.extract_endpoints(str(tmp_path))
    assert out.startswith("WARNING: jsluice did not run")
    assert "regex fallback only" in out
    assert "/api/v1/users [regex]" in out


def test_extract_endpoints_warns_on_jsluice_nonzero_exit(tmp_path, monkeypatch):
    _no_engagement(monkeypatch, tmp_path)
    (tmp_path / "app.js").write_text('fetch("/api/v1/users")')
    monkeypatch.setattr(secrets_server, "run_tool", _jsluice_fake([], returncode=2, stderr="boom"))
    out = secrets_server.extract_endpoints(str(tmp_path))
    assert out.startswith("WARNING: jsluice did not run")
    assert "/api/v1/users [regex]" in out


def test_extract_endpoints_never_says_none_found_when_jsluice_failed(tmp_path, monkeypatch):
    _no_engagement(monkeypatch, tmp_path)
    (tmp_path / "app.js").write_text("var x = 1;")
    monkeypatch.setattr(secrets_server, "run_tool", _jsluice_fake([], returncode=1, stderr="x"))
    out = secrets_server.extract_endpoints(str(tmp_path))
    assert out.startswith("WARNING: jsluice did not run")


def test_extract_endpoints_groups_absolute_urls_by_engagement_scope(tmp_path, monkeypatch):
    eng = tmp_path / "engagement.yaml"
    eng.write_text("target: example.test\nin_scope:\n  - '*.example.test'\nout_of_scope: []\n")
    monkeypatch.setenv("HUNTMCP_ENGAGEMENT_PATH", str(eng))
    js = tmp_path / "js"
    js.mkdir()
    (js / "app.js").write_text(
        'a="https://api.example.test/internal/export";'
        'b="https://hooks.slack.com/services/T0/B0/x";'
        'c="https://react.dev/errors/418";'
    )
    monkeypatch.setattr(secrets_server, "run_tool", _jsluice_fake([]))

    out = secrets_server.extract_endpoints(str(js))
    inscope = out.index("In-scope absolute URLs")
    third = out.index("Third-party / out-of-scope hosts")
    assert inscope < out.index("https://api.example.test/internal/export") < third
    assert third < out.index("https://hooks.slack.com/services/T0/B0/x")
    assert "Spec/doc links not listed: 1" in out
    assert "react.dev/errors" not in out


def test_extract_endpoints_marks_absolute_urls_unknown_without_engagement(tmp_path, monkeypatch):
    _no_engagement(monkeypatch, tmp_path)
    (tmp_path / "app.js").write_text('a="https://api.example.test/internal/export";')
    monkeypatch.setattr(secrets_server, "run_tool", _jsluice_fake([]))
    out = secrets_server.extract_endpoints(str(tmp_path))
    assert "Scope unknown (no active engagement file)" in out
    assert "https://api.example.test/internal/export" in out


def test_extract_endpoints_truncation_note_only_when_something_was_cut(tmp_path, monkeypatch):
    _no_engagement(monkeypatch, tmp_path)
    (tmp_path / "app.js").write_text('"/api/a" "/api/b"')
    monkeypatch.setattr(secrets_server, "run_tool", _jsluice_fake([]))
    assert "stopped at max_results" not in secrets_server.extract_endpoints(str(tmp_path), max_results=2)
    monkeypatch.setattr(secrets_server, "run_tool", _jsluice_fake([
        {"url": "/api/c", "type": "fetch", "filename": str(tmp_path / "app.js")}]))
    assert "stopped at max_results=2" in secrets_server.extract_endpoints(str(tmp_path), max_results=2)


def test_extract_endpoints_skips_symlinks_leaving_the_mount_for_jsluice(tmp_path, monkeypatch):
    _no_engagement(monkeypatch, tmp_path)
    outside = tmp_path / "outside.js"
    outside.write_text('"/api/outside"')
    js = tmp_path / "js"
    js.mkdir()
    (js / "app.js").write_text('"/api/in"')
    (js / "link.js").symlink_to(outside)
    calls = []
    monkeypatch.setattr(secrets_server, "run_tool", _jsluice_fake([], calls))
    secrets_server.extract_endpoints(str(js))
    assert [os.path.basename(a) for a in calls[0]["args"][1:]] == ["app.js"]


def test_extract_endpoints_truncation_note_when_regex_alone_overflows(tmp_path, monkeypatch):
    _no_engagement(monkeypatch, tmp_path)
    (tmp_path / "app.js").write_text('"/api/a" "/api/b" "/api/c"')
    monkeypatch.setattr(secrets_server, "run_tool", _jsluice_fake([]))
    out = secrets_server.extract_endpoints(str(tmp_path), max_results=2)
    assert "stopped at max_results=2" in out
    assert out.count("[regex]") == 2
