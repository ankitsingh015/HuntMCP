import json
import os
import re
import shutil
import sys
import tempfile
import time
from urllib.parse import urlsplit

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import job_runtime  # noqa: E402
import openapi_build  # noqa: E402
import scope_check
import scope_guard  # noqa: E402
from engagement_paths import resolve_dir  # noqa: E402
from injection_boundary import quarantine as _quarantine

from mcp.server.fastmcp import FastMCP

app = FastMCP("schemathesis-mcp")

_jobs: dict = {}
_meta: dict[str, dict] = {}

# Validated against the real schemathesis==4.30.1 CLI's own --help output
# (not guessed). "stateful" is deliberately excluded from _ALLOWED_PHASES:
# unlike examples/coverage/fuzzing (which each send one request per
# declared operation), stateful chases links between operations into
# multi-step, write-chasing chains -- a materially more aggressive mode
# than this tool's own fixture-validated default, and security.md's own
# rule ("state-changing security tests require explicit authorization")
# means a tool parameter alone should not unlock it. "all" is deliberately
# excluded from _ALLOWED_CHECKS: it is an unbounded shortcut that would
# silently pull in whatever checks a future schemathesis version adds,
# never vetted here -- every check this tool permits must be named
# explicitly. Every sibling scanner in this repo confines its own
# aggressiveness knob the same way (sqlmap-mcp hardcodes --threads 5;
# nuclei-mcp resolves `templates` through a pinned allow-list) rather than
# trusting a caller-supplied string outright.
_ALLOWED_PHASES = frozenset({"examples", "coverage", "fuzzing"})
_ALLOWED_CHECKS = frozenset({
    "not_a_server_error", "status_code_conformance", "content_type_conformance",
    "response_headers_conformance", "response_schema_conformance",
    "negative_data_rejection", "positive_data_acceptance", "missing_required_header",
    "unsupported_method", "allow_header_conformance", "use_after_free",
    "ensure_resource_availability", "ignored_auth",
})
# A small fixed set rather than a numeric parser: "auto" backs off
# automatically on a target's own Retry-After header (the most
# conservative option, always permitted); the two numeric options are
# deliberately pre-chosen rather than letting a caller supply an arbitrary
# "<N>/<unit>" string, since rate_limit is the one parameter whose entire
# purpose is to be a safety control -- it must not itself be the thing an
# attacker-steered call disables.
_ALLOWED_RATE_LIMITS = frozenset({"auto", "10/s", "60/m"})
_MAX_EXAMPLES_CEILING = 1000
# B4: whenever the run uses a locally built spec (spec_file) or a logged-in
# identity (session_file), only read-only operations are exercised. Random
# bodies/ids against POST/PUT/PATCH/DELETE could change objects that are not
# ours, with no read-back/restore -- state changes stay with browser-mcp's
# mutation runner (grant + own objects + restore). Not a caller knob.
# BOTH flags are required (review finding, verified in schemathesis 4.30.1
# source): the coverage phase's "Unspecified HTTP method" probes
# (coverage/_operation.py _unexpected_methods: put/post/delete/patch/...) skip a
# method only when an EXCLUDE filter matches -- include filters are ignored there.
_READ_ONLY_FILTER = ("--include-method-regex", "^(GET|HEAD)$",
                     "--exclude-method-regex", "(?i)^(?!(GET|HEAD)$)")
_SESSION_FILE_MAX = 5 * 1024 * 1024
# Cookie values shorter than this are not redacted from output (a 1-char
# value like "1" would blank every digit; such a value is no secret anyway).
_REDACT_MIN_LEN = 6
_TIMEOUT_CEILING = 1800


def _output_dir() -> str:
    return resolve_dir("tmp-schemathesis", override_env="HUNTMCP_SCHEMATHESIS_TMP",
                        legacy_default="/tmp/huntmcp-schemathesis")


def _resolve_engagement():
    """Mirrors case-mcp's own _resolve_engagement: NoEngagementFile -> an
    empty Engagement (a safe test host still passes via is_in_scope's
    is_safe_test_host branch; a real host does not)."""
    return scope_check.resolve_engagement()


def _scope_or_error(label: str, value: str, engagement) -> str | None:
    """Checks ONE value against both the outbound SSRF policy and the
    active engagement's scope. Returns an error string, or None if
    permissible. Called independently for `url` and `target` -- either
    one failing refuses the whole call. `engagement` is resolved ONCE by
    the caller and passed in -- resolving it separately per value meant
    run_schema_test did two full file-read-and-YAML-parse passes over the
    identical engagement.yaml for data that can't change within one call."""
    refusal = scope_check.check_url(value, engagement)
    if refusal is None:
        return None
    if refusal.kind == scope_check.EMPTY:
        return f"Error: {label} must be a non-empty string."
    if refusal.kind == scope_check.POLICY:
        return f"BLOCKED by outbound policy: {label} {value!r} -- {refusal.detail}."
    if refusal.kind == scope_check.VERIFY_FAILED:
        return (f"BLOCKED by scope gate: could not verify {label} {value!r} is in "
                f"scope ({refusal.detail}); refusing to run.")
    return (f"BLOCKED by scope gate: {label} {value!r} is not in the active "
            "engagement's in_scope list -- refusing to run.")


def _validate_run_params(phases: str, checks: str, max_examples: int,
                          rate_limit: str, timeout: int) -> str | None:
    """Validates the non-host parameters that still reach the real
    subprocess argv -- found in security review: a prompt-injected agent
    (steered by hostile content on the target) could otherwise set
    max_examples/rate_limit/phases/checks to defeat the one control
    (rate_limit) whose entire purpose is to throttle traffic against a
    live, in-scope target, since the scope check alone only verifies
    WHICH host is hit, never how aggressively. Returns an error string,
    or None if every value is permitted."""
    phase_list = [p.strip() for p in phases.split(",") if p.strip()]
    bad_phases = sorted(set(phase_list) - _ALLOWED_PHASES)
    if not phase_list or bad_phases:
        return (f"Error: phases must be a non-empty comma-separated list drawn "
                f"only from {sorted(_ALLOWED_PHASES)} (got {phases!r}, "
                f"unsupported: {bad_phases}). 'stateful' is deliberately excluded "
                "-- it chains multi-step, write-seeking requests, a materially "
                "more aggressive mode than this tool's fixture-validated default.")
    check_list = [c.strip() for c in checks.split(",") if c.strip()]
    bad_checks = sorted(set(check_list) - _ALLOWED_CHECKS)
    if not check_list or bad_checks:
        return (f"Error: checks must be a non-empty comma-separated list drawn "
                f"only from {sorted(_ALLOWED_CHECKS)} (got {checks!r}, "
                f"unsupported: {bad_checks}). 'all' is deliberately excluded -- "
                "it would silently pull in whatever checks a future schemathesis "
                "version adds, never vetted here.")
    if not (1 <= max_examples <= _MAX_EXAMPLES_CEILING):
        return f"Error: max_examples must be between 1 and {_MAX_EXAMPLES_CEILING} (got {max_examples})."
    if rate_limit not in _ALLOWED_RATE_LIMITS:
        return f"Error: rate_limit must be one of {sorted(_ALLOWED_RATE_LIMITS)} (got {rate_limit!r})."
    if not (1 <= timeout <= _TIMEOUT_CEILING):
        return f"Error: timeout must be between 1 and {_TIMEOUT_CEILING} seconds (got {timeout})."
    return None


def _spec_file_or_error(spec_file: str) -> tuple[str | None, str | None]:
    """B4: a spec_file must be a regular *.openapi.json file whose REAL path is
    inside the engagement's api-spec/ dir (browser-mcp build_openapi output) --
    never an arbitrary host file mounted into the sandbox."""
    root = os.path.realpath(openapi_build.api_spec_dir())
    real = os.path.realpath(spec_file)
    if not real.startswith(root + os.sep) or not real.endswith(openapi_build.SPEC_SUFFIX):
        return None, (f"Error: spec_file must be a *{openapi_build.SPEC_SUFFIX} file in the engagement's "
                      f"api-spec/ directory ({root}) -- build one with browser-mcp build_openapi(walk_id).")
    if not os.path.isfile(real):
        return None, f"Error: spec_file {spec_file!r} does not exist."
    return real, None


def _cookie_header_or_error(session_file: str, target: str) -> tuple[str | None, int, str | None]:
    """Cookie header for `target`'s host from a Playwright storage-state file.
    Only cookies whose domain matches the target host, not expired, and not
    `secure` over plain http. Values with control characters are skipped (no
    header injection). Returns (header, count, error); the header is only ever
    written to a 0640 config file (never world-readable), never to argv or tool output."""
    try:
        if os.path.getsize(session_file) > _SESSION_FILE_MAX:
            return None, 0, "Error: session_file is too large to be a storage-state file."
        with open(session_file) as fh:
            data = json.load(fh)
    except (OSError, ValueError) as e:
        return None, 0, f"Error: session_file unreadable ({e.__class__.__name__})."
    cookies = data.get("cookies") if isinstance(data, dict) else None
    if not isinstance(cookies, list):
        return None, 0, "Error: session_file is not a storage-state file (no cookies list)."
    parts = urlsplit(target)
    host = (parts.hostname or "").lower()
    now = time.time()
    pairs = []
    for c in cookies:
        if not isinstance(c, dict):
            continue
        name, value = c.get("name"), c.get("value")
        raw_dom = str(c.get("domain") or "").lower()
        dom = raw_dom.lstrip(".")
        if not isinstance(name, str) or not isinstance(value, str) or not name or not dom:
            continue
        # Playwright storage state: a leading dot = domain cookie (sent to
        # subdomains too); no dot = host-only (exact host only), as a browser does.
        if not (host == dom or (raw_dom.startswith(".") and host.endswith("." + dom))):
            continue
        exp = c.get("expires")
        if isinstance(exp, (int, float)) and not isinstance(exp, bool) and 0 < exp < now:
            continue
        if c.get("secure") and parts.scheme != "https":
            continue
        if any(ord(ch) < 0x20 or ord(ch) == 0x7f or ch in ";=" for ch in name) or \
                any(ord(ch) < 0x20 or ord(ch) == 0x7f or ch == ";" for ch in value):
            continue
        pairs.append(f"{name}={value}")
    if not pairs:
        return None, 0, (f"Error: session_file has no usable cookie for {host!r} -- refusing to run "
                         "unauthenticated by surprise (omit session_file for an anonymous run).")
    return "; ".join(pairs), len(pairs), None


def _toml_basic_string(v: str) -> str:
    v = v.replace("${", "$${")    # schemathesis config: `${NAME}` is an env placeholder, `$${` a literal
    return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _write_auth_config(scratch_dir: str, cookie: str) -> str:
    """0640, never world-readable. Group read is REQUIRED: the sandbox runs
    with --userns=keep-id and reads mounts through the invoking user's GROUP
    (sandbox_runner._ensure_group_accessible) -- found live, a 0600 file here
    made schemathesis exit 2 with "Permission denied". Same exposure as the
    scratch dir it lives in (group rwx), deleted by check_scan."""
    path = os.path.join(scratch_dir, "auth.toml")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
    os.fchmod(fd, 0o640)   # umask-independent
    with os.fdopen(fd, "w") as fh:
        fh.write("[headers]\nCookie = " + _toml_basic_string(cookie) + "\n")
    return path


@app.tool()
def run_schema_test(url: str = "", target: str = "", phases: str = "examples",
                     checks: str = "not_a_server_error,status_code_conformance,response_schema_conformance",
                     max_examples: int = 100, rate_limit: str = "60/m",
                     timeout: int = 300, spec_file: str = "", session_file: str = "") -> str:
    """Start a schemathesis run against an OpenAPI spec in the background,
    returning immediately with a job_id. `url` is where to fetch the
    OpenAPI spec from. `target` is the REAL base URL every generated
    request is sent to (required -- schemathesis is never allowed to use
    the spec's own declared `servers[]` host instead; see this tool's own
    design spec, docs/superpowers/specs/2026-10-20-schemathesis-mcp-design.md,
    section 3, for why). Both `url` and `target` must be in the active
    engagement's scope, and both hosts are resolved and DNS-pinned for the
    run's duration (see `scope_guard.pin_hosts_or_error`). `phases`/`checks` are
    restricted to a vetted allow-list (no `stateful` phase, no `all`
    checks-shortcut); `max_examples`/`rate_limit`/`timeout` are bounded --
    see `_validate_run_params`. Defaults are the combination already
    verified live against a real planted bug (see
    tests/fixtures/schema_target/). Poll check_scan(job_id) for the
    result.

    B4: instead of `url`, pass `spec_file` -- a spec browser-mcp
    build_openapi(walk_id) wrote to the engagement's api-spec/ dir (nothing
    else is accepted). `session_file` (the walk's Playwright storage state)
    sends that identity's cookies for `target`'s host; the values go only to a
    0640 config in the run's scratch dir, never to argv or this output.
    With spec_file or session_file, ONLY GET/HEAD operations are exercised."""
    url = url.strip() if isinstance(url, str) else url
    target = target.strip() if isinstance(target, str) else target
    spec_file = spec_file.strip() if isinstance(spec_file, str) else ""
    session_file = session_file.strip() if isinstance(session_file, str) else ""

    if bool(url) == bool(spec_file):
        return "Error: pass exactly one of `url` (spec over HTTP) or `spec_file` (built by build_openapi)."

    param_err = _validate_run_params(phases, checks, max_examples, rate_limit, timeout)
    if param_err:
        return param_err

    spec_real = None
    if spec_file:
        spec_real, err = _spec_file_or_error(spec_file)
        if err:
            return err

    engagement = _resolve_engagement()
    checked = (("target", target),) if spec_real else (("url", url), ("target", target))
    for label, value in checked:
        err = _scope_or_error(label, value, engagement)
        if err:
            return err

    cookie, n_cookies = None, 0
    if session_file:
        cookie, n_cookies, err = _cookie_header_or_error(session_file, target)
        if err:
            return err

    extra_hosts, pin_err = scope_guard.pin_hosts_or_error(*((target,) if spec_real else (url, target)))
    if pin_err:
        return f"BLOCKED by scope gate: {pin_err}"

    scratch_dir = tempfile.mkdtemp(dir=_output_dir())
    read_only = bool(spec_real or session_file)
    args = []
    spec_arg = url
    try:
        if cookie:
            args += ["--config-file", _write_auth_config(scratch_dir, cookie)]
        if spec_real:
            # Run a copy inside the run's own scratch dir (already mounted, deleted
            # by check_scan): the 0600 original is never mounted, so the sandbox's
            # group-access chmod never touches it.
            # In a subdir: _find_report_file picks the top-level *.json report.
            spec_dir = os.path.join(scratch_dir, "spec")
            os.mkdir(spec_dir, 0o750)
            os.chmod(spec_dir, 0o750)
            spec_arg = os.path.join(spec_dir, "spec" + openapi_build.SPEC_SUFFIX)
            shutil.copyfile(spec_real, spec_arg)
            os.chmod(spec_arg, 0o640)
    except OSError as e:
        shutil.rmtree(scratch_dir, ignore_errors=True)
        return f"Error: could not prepare the run's files ({e.__class__.__name__})."
    args += [
        "run", spec_arg,
        "--url", target,
        "--phases", phases,
        "--checks", checks,
        "--max-examples", str(max_examples),
        "--rate-limit", rate_limit,
        # Security review finding: `target`'s own HTTP responses could
        # otherwise redirect generated requests to an arbitrary, unchecked
        # host (e.g. a cloud metadata endpoint) -- resolve_and_pin() only
        # ever validated url/target's OWN hosts, never a host a redirect
        # might point at. --max-redirects 0 closes that vector entirely by
        # never following any redirect, matching this repo's own existing
        # precedent (http_probe.fetch's allow_redirects=False for CEM).
        # Not exposed as a tunable -- like rate_limit, this is a safety
        # control, not something a caller should be able to loosen.
        "--max-redirects", "0",
        "--report", "json",
        "--report-dir", scratch_dir,
    ]
    if read_only:
        args += list(_READ_ONLY_FILTER)
    try:
        result = job_runtime.start_job("schemathesis", args, timeout, _jobs,
                                        extra_mounts_rw=[scratch_dir],
                                        extra_hosts=extra_hosts or None)
    except FileNotFoundError:
        shutil.rmtree(scratch_dir, ignore_errors=True)
        return ("Error: schemathesis not found. The sandbox image must be rebuilt "
                "with schemathesis installed -- see mcp-servers/sandbox/Dockerfile.")
    except Exception as e:  # noqa: BLE001
        shutil.rmtree(scratch_dir, ignore_errors=True)
        return f"Error: {e}"
    job_id = result["job_id"]
    # In-memory only (never output): the values check_scan must redact.
    redact = [cookie] + [p.split("=", 1)[1] for p in cookie.split("; ")] if cookie else []
    _meta[job_id] = {"url": url or spec_real, "target": target, "scratch_dir": scratch_dir,
                     "redact": [v for v in redact if len(v) >= _REDACT_MIN_LEN]}
    notes = ""
    if cookie:
        notes += f"Auth: {n_cookies} cookie(s) for the target host from session_file (values not shown). "
    if read_only:
        notes += "Read-only: only GET/HEAD operations are exercised. "
    return (f"{notes}Started schemathesis run (job_id=\"{job_id}\"). "
            f"Poll check_scan(\"{job_id}\") until it reports status=done "
            f"(allow up to {timeout}s).")


def _find_report_file(report_dir: str) -> str | None:
    """schemathesis names its JSON report file with a timestamp
    (json-<UTC timestamp>.json) inside --report-dir, so the exact filename
    isn't known in advance -- find the one .json file actually written."""
    if not os.path.isdir(report_dir):
        return None
    candidates = [f for f in os.listdir(report_dir) if f.endswith(".json")]
    if not candidates:
        return None
    return os.path.join(report_dir, max(candidates))


def _redact(text: str, values: list[str]) -> str:
    """B4: schemathesis prints `curl` reproduction commands WITH request
    headers -- with session_file that is the identity's Cookie. Every cookie
    value (and the whole header) is replaced before any output leaves.
    Whitespace-tolerant: schemathesis renders via Rich at 80 columns and wraps
    long lines, splitting a value with a newline + indentation (review finding)."""
    text = text if isinstance(text, str) else str(text)
    for v in sorted(values, key=len, reverse=True):
        if v:
            pattern = r"\s*".join(re.escape(ch) for ch in v if not ch.isspace())
            text = re.sub(pattern, "<redacted>", text)
    return text


def _format_report(report: dict, stdout: str, stderr: str) -> str:
    failures = report.get("failures", [])
    examples_phase = (report.get("phases") or {}).get("examples") or {}
    skip_reasons = (report.get("operations") or {}).get("skip_reasons") or []

    lines = []
    if not failures:
        if skip_reasons:
            lines.append(
                f"No falsifiers found, but schemathesis skipped testing "
                f"entirely for: {', '.join(skip_reasons)} -- this is NOT the "
                f"same as a tested-and-clean result."
            )
        else:
            lines.append("No falsifiers found (examples phase: "
                         f"{examples_phase.get('status', 'unknown')}).")
    else:
        lines.append(f"schemathesis found {len(failures)} falsifier(s):")
        lines.append("")
        for f in failures:
            ops = ", ".join(f.get("operations", []))
            lines.append(f"  [{f.get('severity', '?')}] {f.get('title', f.get('type', '?'))} -- {ops}")

    tail = (stdout + stderr).strip()
    if tail:
        lines.append("")
        lines.append("Raw output (truncated):")
        lines.append(_quarantine(tail[:2000], source_label="schemathesis output"))

    lines.append("")
    lines.append(f"Falsifiers (for case-mcp/P3-ADAPTER): {json.dumps(failures)}")
    return "\n".join(lines)


@app.tool()
def check_scan(job_id: str) -> str:
    """Poll a run started by run_schema_test(). Returns "status: running
    (Xs elapsed)" while schemathesis is still working. Once done, parses
    the schemathesis JSON report and returns the falsifier contract (a
    final "Falsifiers (for case-mcp/P3-ADAPTER): <json>" line) -- feed that
    JSON array straight into case-mcp's ingest_schemathesis_falsifiers()
    to turn it into candidate findings."""
    result = job_runtime.poll_job(job_id, _jobs)
    if "status" not in result:
        return result["error"]
    if result["status"] == "running":
        return f"Still running -- {result['elapsed_s']}s elapsed so far. Poll again shortly."

    meta = _meta.pop(job_id, None)
    scratch_dir = meta["scratch_dir"] if meta else None
    secret_values = (meta or {}).get("redact") or []
    if result["status"] == "timeout":
        if scratch_dir:
            shutil.rmtree(scratch_dir, ignore_errors=True)
        return _redact(result["error"], secret_values)
    if meta is None:
        return "schemathesis finished, but this job's metadata was already collected."

    try:
        report_file = _find_report_file(scratch_dir)
        if report_file is None:
            tail = _redact((result["stdout"] + result["stderr"]).strip(), secret_values)
            return (f"{job_runtime.block_prefix(result)}Error: schemathesis finished "
                     f"(exit code {result['returncode']}) but no JSON report file was "
                     f"found in {scratch_dir!r} -- cannot determine falsifiers."
                     + ("\n" + _quarantine(tail[-2000:], source_label="schemathesis output") if tail else ""))
        try:
            with open(report_file) as f:
                report = json.load(f)
        except (OSError, json.JSONDecodeError) as e:
            return (f"{job_runtime.block_prefix(result)}Error: schemathesis finished "
                     f"but its report file was unreadable/malformed "
                     f"({e.__class__.__name__}: {e}).")

        if secret_values:
            # Authenticated run: the falsifiers come from the JSON report; the raw
            # console output (curl repros WITH the Cookie header) is not returned.
            formatted = _format_report(report, "", "") + (
                "\n(raw schemathesis output omitted: authenticated run)")
        else:
            formatted = _format_report(report, result["stdout"], result["stderr"])
        return f"{job_runtime.block_prefix(result)}{_redact(formatted, secret_values)}"
    finally:
        if scratch_dir:
            shutil.rmtree(scratch_dir, ignore_errors=True)


@app.tool()
def list_scans() -> str:
    """List schemathesis runs still running in this session."""
    jobs = job_runtime.list_jobs(_jobs)
    if not jobs:
        return "No schemathesis runs currently running."
    lines = ["Running schemathesis runs:", ""]
    for j in jobs:
        marker = " [LIKELY ABANDONED]" if j["likely_abandoned"] else ""
        lines.append(f"  {j['job_id']}  {j['elapsed_s']}s{marker}")
    return "\n".join(lines)


if __name__ == "__main__":
    print("schemathesis-mcp starting...", file=sys.stderr)
    app.run(transport="stdio")
