"""Background subprocess execution for scan tools whose runs can
legitimately take minutes -- nuclei, sqlmap, nmap, dalfox, ffuf, httpx,
subfinder, katana. Also provides a thread-based variant (start_thread_job/
poll_thread_job/list_thread_jobs) for a composite operation that chains
several such calls together rather than being a single subprocess -- see
watch-mcp's start_watch()/check_target(), which run subfinder -> httpx ->
katana as one logical unit.

## Why this exists

Every one of those servers used to call tool_resolver.run_tool(), which
blocks on subprocess.run(timeout=...) until the tool finishes or the
tool's OWN timeout fires. That races the MCP client's own protocol-level
per-call timeout, which is shorter and not configurable from here. When
the client gives up first, the agent sees an opaque "-32001 Request timed
out" -- but the server was never told to stop, so the scan keeps running
in the background anyway. Seeing what looks like a failed call, the
agent's natural next move is to retry -- launching a SECOND scan against
the same live target while the first is still running underneath it.
Confirmed live: a dalfox scan_url() call against a staging target hit
exactly this.

## The fix

scan_*() launches the tool via start_job() and returns a job_id
immediately -- fast enough that no client-side timeout can plausibly fire
on the launch call itself. The agent then polls check_scan(job_id)
(wired up per-server as a thin MCP tool) until status is "done". Polling
is a local status read with zero target contact.

## What's deliberately NOT preserved from run_tool()

run_tool() auto-retries once (after a 5s sleep) when its output signals a
rate limit. Replicating that here would mean sleeping inside a poll call
(reintroducing the exact blocking this module exists to avoid) or a more
elaborate deferred-relaunch scheduler for a corner case that isn't the
one actually reported. Instead, a rate-limit signal on a finished job is
surfaced via `block` in poll_job()'s return, same as a WAF block already
is -- the caller decides whether to relaunch, matching how run_tool()
itself already treats WAF blocks ("returns as-is so the calling MCP
server or agent can escalate", per its own docstring) rather than
silently retrying.

## Job storage

Each MCP server module owns its own `jobs: dict[str, _Job | _ThreadJob]`
and passes it into every call here -- job ids are therefore scoped per
server process, never shared or persisted across a restart. A Popen
handle, open file paths, and a live Thread object aren't meaningfully
picklable to disk anyway (browser-mcp's _live_interventions dict uses the
same in-process-only pattern for its own long-lived-across-calls state,
for the same reason). A server should use one dict per job KIND (all
_Job, or all _ThreadJob) rather than mixing both in one dict -- poll_job()/
poll_thread_job() each assume every entry they see is their own kind.
"""

from __future__ import annotations

import asyncio
import os
import subprocess
import tempfile
import threading
import time
import uuid
from typing import Any, Callable, NamedTuple

import sandbox_runner
from audit_log import log_call as _log_call
from tool_resolver import CF_ROUTE_HINT, classify_block, is_cf_challenge, minimal_subprocess_env

# Past this many seconds since the last poll saw it running, list_jobs()
# flags a job as likely-abandoned -- informational only, never auto-killed
# here (that's still poll_job()'s own max_wall_seconds ceiling, which DOES
# kill, but only gets evaluated when someone actually polls). Mirrors
# browser-mcp's INTERVENTION_STALE_AFTER_SECONDS convention.
JOB_STALE_AFTER_SECONDS = 30 * 60


class _Job(NamedTuple):
    proc: subprocess.Popen
    tool_name: str
    args: list[str]
    stdout_path: str
    stderr_path: str
    started_monotonic: float
    max_wall_seconds: int
    scratch_dir: str
    container_name: str


def start_job(tool_name: str, args: list[str], max_wall_seconds: int, jobs: dict,
              cwd: str | None = None, extra_mounts: list[str] | None = None,
              extra_mounts_rw: list[str] | None = None,
              extra_hosts: dict[str, str] | None = None) -> dict:
    """Launch `tool_name` with `args` in the background and return
    immediately. Stores the live handle in the caller's `jobs` dict under
    a fresh uuid4 job_id (collision-proof by construction, unlike
    caller-supplied keys -- no TOCTOU reservation dance needed here).

    `extra_mounts`, if given, is a list of host paths the CALLER
    explicitly, deliberately wants bind-mounted READ-ONLY into the sandbox
    at the same path -- e.g. httpx-mcp's own domains file. `extra_mounts_rw`
    is the same, mounted READ-WRITE, for the rarer case where the
    sandboxed process must also write there -- e.g. sqlmap-mcp's own
    `--output-dir <tmpdir>` or secrets-mcp's gitleaks report directory.

    `extra_hosts`, if given, is passed straight through to
    sandbox_runner.build_argv()'s own `extra_hosts` param -- see its
    docstring for the DNS-rebinding-pinning rationale (schemathesis-mcp's
    own use case: resolve once via scope_guard.resolve_and_pin(), pin here
    for the whole sandboxed run).
    Read-only is the safer default: a real, demonstrated data-loss risk
    (an unnecessary `:rw` mount let a sandboxed process delete a real host
    file during this feature's own testing) is why write access is a
    separate, deliberate opt-in rather than the default. See
    sandbox_runner.build_argv()'s own docstring for why this must always
    be an explicit, named choice by this codebase's calling code, never a
    path scraped generically out of `args` (an MCP tool parameter an
    agent controls, like ffuf-mcp's `wordlist`, could otherwise steer an
    arbitrary host path into being mounted).

    Output is redirected to temp files rather than PIPE: a Popen with
    stdout=PIPE/stderr=PIPE deadlocks if the child writes enough output to
    fill the OS pipe buffer before anyone reads it, since nothing reads
    from a background job until poll_job() finds it finished. Files have
    no such limit.
    """
    # S5 (rootless per-run execution boundary): the actual tool now runs
    # inside a fresh, ephemeral, isolated container rather than directly
    # on the host -- see sandbox_runner.py's own module docstring for
    # exactly what this does and does NOT provide (notably: no per-target
    # network egress restriction in V1). This is the PRIMARY execution
    # path -- httpx-mcp/nuclei-mcp/katana-mcp/nmap-mcp/dalfox-mcp/
    # ffuf-mcp/sqlmap-mcp/subfinder-mcp's real enumeration all call
    # start_job(), not tool_resolver.run_tool() -- so without this, S5
    # would sandbox almost nothing that actually matters.
    #
    # Everything from here down is inside one try/except so that ANY
    # failure -- including sandbox_runner.new_scratch_dir() itself raising
    # (e.g. disk full), not just the podman/build_argv steps below --
    # cleans up whatever was already created rather than leaking it
    # (found in review: an earlier version created the two tempfiles
    # BEFORE this try started, so a scratch-dir failure leaked them).
    stdout_path = stderr_path = None
    scratch_dir = None
    try:
        stdout_fd, stdout_path = tempfile.mkstemp(prefix=f"{tool_name}-out-", suffix=".log")
        stderr_fd, stderr_path = tempfile.mkstemp(prefix=f"{tool_name}-err-", suffix=".log")
        os.close(stdout_fd)
        os.close(stderr_fd)

        scratch_dir = sandbox_runner.new_scratch_dir()
        container_name = sandbox_runner.new_container_name()

        if not sandbox_runner.podman_available():
            raise FileNotFoundError(
                "podman not found -- S5 sandboxing requires it. Install with: "
                "sudo apt install podman (see IMPLEMENTATION-TASK-TRACKER.md S5)."
            )
        try:
            argv = sandbox_runner.build_argv(
                tool_name, args, scratch_dir, env=minimal_subprocess_env(), cwd=cwd,
                extra_mounts=extra_mounts, extra_mounts_rw=extra_mounts_rw,
                extra_hosts=extra_hosts, container_name=container_name,
            )
        except sandbox_runner.UnknownSandboxTool as e:
            # Re-raised as FileNotFoundError (not the original type) so
            # every existing caller's own `except FileNotFoundError:`
            # handling (the same shape as "binary not found on host" used
            # to raise) keeps working completely unchanged.
            raise FileNotFoundError(str(e)) from e

        with open(stdout_path, "wb") as out, open(stderr_path, "wb") as err:
            proc = subprocess.Popen(
                argv,
                stdout=out, stderr=err, stdin=subprocess.DEVNULL,
                # NOT cwd=cwd here -- cwd is now handled INSIDE the
                # container via build_argv()'s own --workdir, since the
                # actual tool runs in the container, not as this Popen's
                # direct child (that child is now `podman run` itself,
                # whose own host-side working directory doesn't matter).
                env=minimal_subprocess_env(),
            )
    except Exception:
        # Launch itself failed (e.g. podman missing, unknown tool) --
        # nothing was started, so clean up whatever was already created
        # (temp files, scratch dir) rather than leaking it, and let the
        # caller's own FileNotFoundError/Exception handling produce the
        # usual "tool not found" message.
        if scratch_dir:
            sandbox_runner.cleanup_scratch_dir(scratch_dir)
        for p in (stdout_path, stderr_path):
            if p is None:
                continue
            try:
                os.unlink(p)
            except OSError:
                pass
        raise

    job_id = _new_job_id()
    jobs[job_id] = _Job(
        proc=proc, tool_name=tool_name, args=args,
        stdout_path=stdout_path, stderr_path=stderr_path,
        started_monotonic=time.monotonic(), max_wall_seconds=max_wall_seconds,
        scratch_dir=scratch_dir, container_name=container_name,
    )
    return {"job_id": job_id, "status": "running", "tool": tool_name}


def _read_and_cleanup(job: _Job) -> tuple[str, str]:
    stdout = stderr = ""
    try:
        with open(job.stdout_path, errors="replace") as f:
            stdout = f.read()
    except OSError:
        pass
    try:
        with open(job.stderr_path, errors="replace") as f:
            stderr = f.read()
    except OSError:
        pass
    for p in (job.stdout_path, job.stderr_path):
        try:
            os.unlink(p)
        except OSError:
            pass
    sandbox_runner.cleanup_scratch_dir(job.scratch_dir)
    return stdout, stderr


def _kill_and_collect(job_id: str, job: _Job, elapsed: float, jobs: dict) -> dict:
    job.proc.kill()
    job.proc.wait()
    # Safety net: kill() is SIGKILL to the `podman run` wrapper process
    # directly -- uncatchable, so it can skip Podman's normal
    # cleanup-on-graceful-exit and leave the container running. Targets
    # ONLY this job's own, precisely-named container (never a blind sweep
    # by label -- see sandbox_runner.remove_container()'s own docstring
    # for why that's unsafe with concurrent engagements) -- a cheap no-op
    # if it already exited normally.
    sandbox_runner.remove_container(job.container_name)
    stdout, stderr = _read_and_cleanup(job)
    jobs.pop(job_id, None)
    _log_call(job.tool_name, job.args, returncode=-9, duration_ms=elapsed * 1000, block=None)
    return {
        "status": "timeout", "job_id": job_id,
        "error": f"{job.tool_name} timed out after {job.max_wall_seconds}s "
                 f"and was killed -- partial output below, if any",
        "stdout": stdout, "stderr": stderr, "elapsed_s": round(elapsed, 1),
    }


# Reaped-but-not-yet-collected results, keyed by job_id -- see
# _reap_other_stale_jobs()'s own docstring for why this exists. Module-level
# and in-process only, same scoping assumption as every `jobs` dict a caller
# owns (one MCP server process, never shared/persisted across a restart).
_reaped_results: dict[str, dict] = {}


def _reap_other_stale_jobs(jobs: dict, skip_job_id: str) -> None:
    """Piggyback on every real poll_job() call to also kill+collect any
    OTHER job in this same dict that's been running past its own
    max_wall_seconds -- not just the one job_id being polled.

    Why this exists: max_wall_seconds was only ever enforced by the
    branch below when THAT job's own job_id got polled again. A job an
    agent starts and then never checks back on (moves on to other work,
    the session ends, it just forgets) would keep running against the
    live target indefinitely, and its temp files/scratch dirs would never
    get cleaned up -- nothing else in this per-process, in-memory design
    can reap it. This doesn't fully close that gap (a session that starts
    exactly one job and polls nothing else, ever, still leaks that one
    job), but it means any ongoing agent activity against this same MCP
    server -- even polling a completely different, unrelated job --
    now also sweeps up abandoned siblings instead of leaving them running
    forever.

    The reaped job's real result is stashed in `_reaped_results` rather
    than discarded: a caller polling several jobs sharing one `jobs` dict
    in sequence (e.g. fanout.check_batch() over a batch's in_flight
    targets) would otherwise have an EARLIER poll in the same loop
    silently kill+collect a LATER target's job as this side effect, and
    that target's own subsequent poll_job() call would then find nothing
    in `jobs` and report a generic "no job" error -- destroying a real
    (possibly finding-bearing) timeout result instead of ever surfacing
    it. poll_job() checks this stash on a `jobs` miss before falling back
    to that generic error."""
    now = time.monotonic()
    for other_id, other_job in list(jobs.items()):
        if other_id == skip_job_id:
            continue
        elapsed = now - other_job.started_monotonic
        if elapsed > other_job.max_wall_seconds and other_job.proc.poll() is None:
            _reaped_results[other_id] = _kill_and_collect(other_id, other_job, elapsed, jobs)


def poll_job(job_id: str, jobs: dict) -> dict:
    """Check on a job started by start_job(). Never blocks: reads
    Popen.poll() (a plain waitpid(WNOHANG), non-blocking) rather than
    Popen.wait(). Pops the job out of `jobs` once it's done/timed-out/
    errored, so a second poll on the same job_id cleanly reports "no job"
    instead of re-returning stale results. Also opportunistically reaps
    any OTHER stale job in `jobs` -- see _reap_other_stale_jobs()."""
    _reap_other_stale_jobs(jobs, skip_job_id=job_id)

    job = jobs.get(job_id)
    if job is None:
        reaped = _reaped_results.pop(job_id, None)
        if reaped is not None:
            return reaped
        return {"error": f"no job with job_id={job_id!r} -- either it was already "
                          f"collected by an earlier check_scan() call, or this "
                          f"job_id was never started"}

    elapsed = time.monotonic() - job.started_monotonic
    returncode = job.proc.poll()

    if returncode is None:
        if elapsed > job.max_wall_seconds:
            return _kill_and_collect(job_id, job, elapsed, jobs)
        return {"status": "running", "job_id": job_id, "elapsed_s": round(elapsed, 1)}

    stdout, stderr = _read_and_cleanup(job)
    jobs.pop(job_id, None)
    block = classify_block(stdout + stderr)
    _log_call(job.tool_name, job.args, returncode=returncode,
              duration_ms=elapsed * 1000, block=block)
    return {
        "status": "done", "job_id": job_id, "returncode": returncode,
        "stdout": stdout, "stderr": stderr, "elapsed_s": round(elapsed, 1),
        "block": block, "cf_challenge": is_cf_challenge(stdout + stderr),
    }


def _snapshot_jobs(jobs: dict) -> list[dict]:
    """Shared elapsed/likely_abandoned computation for list_jobs()/
    list_thread_jobs() -- both _Job and _ThreadJob expose the same
    tool_name/started_monotonic fields, so one implementation covers
    either job kind (never mixed in the same dict -- see this module's
    "Job storage" docstring section).

    Iterates over a snapshot copy (list(...)), not `jobs` itself: this can
    run concurrently with poll_job()/poll_thread_job() popping a DIFFERENT
    job_id out of the same dict from another thread if the MCP transport
    ever dispatches two tool calls in parallel (plausible now that
    check_status()/check_scan() polling and other tool calls can genuinely
    overlap in time, unlike before this module existed) -- iterating the
    live dict directly would risk "RuntimeError: dictionary changed size
    during iteration" if that happens mid-loop."""
    now = time.monotonic()
    out = []
    for job_id, job in list(jobs.items()):
        elapsed = now - job.started_monotonic
        out.append({
            "job_id": job_id,
            "tool": job.tool_name,
            "elapsed_s": round(elapsed, 1),
            "likely_abandoned": elapsed > JOB_STALE_AFTER_SECONDS,
        })
    return out


def list_jobs(jobs: dict) -> list[dict]:
    """Non-destructive snapshot of everything still running -- does not
    poll/collect/kill anything, just reports elapsed time so an abandoned
    job (agent stopped polling, session ended) is discoverable instead of
    silently running against the target forever with nobody watching."""
    return _snapshot_jobs(jobs)


def _new_job_id() -> str:
    return uuid.uuid4().hex[:12]


class _ThreadJob(NamedTuple):
    tool_name: str
    started_monotonic: float
    result: dict  # mutable holder: {"done": bool, "value": Any, "error": str | None}
    # No Thread object stored here -- nothing ever reads it (the thread is
    # daemonic and self-contained; its outcome is read via `result`, not
    # by holding a reference to the Thread itself), so keeping one around
    # was dead state.


def start_thread_job(tool_name: str, fn: Callable[..., Any], jobs: dict,
                      *args, **kwargs) -> dict:
    """Like start_job() above, but for a job whose work is an arbitrary
    Python callable rather than a single subprocess -- e.g. watch-mcp's
    check_target()/start_watch(), each of which chains several sequential
    tool_resolver.run_tool() calls (subfinder -> httpx -> katana) into one
    logical operation, too composite to represent as a single Popen the
    way start_job() wants.

    Why a thread instead of the Popen approach: `fn` isn't one external
    process this module can hold a handle to and kill -- it's Python code
    that makes its OWN run_tool() calls internally. A background thread
    lets it keep running exactly as it would synchronously, just off the
    calling MCP request. There's no wall-clock kill ceiling here the way
    poll_job() enforces one for a real subprocess (Python threads can't be
    safely force-killed) -- instead this relies on `fn` already being
    self-bounding, since each run_tool() call inside it carries its own
    `timeout=`. That means the thread is guaranteed to finish on its own
    even if nobody ever polls it, just without an externally-imposed cap
    on the total.

    Considered and rejected: chaining watch-mcp's three sub-calls through
    start_job()/poll_job() directly instead (three separate Popen-backed
    jobs, with the calling agent or a `next_step` field in watch.db driving
    the handoff between them) -- that would have reused the actually-
    killable, already-audited Popen path instead of introducing threading
    (a first for this otherwise single-threaded-per-process codebase).
    Rejected because it pushes a 3-stage state machine onto every caller
    (the interactive agent AND scripts/setup-watch.sh's cron wrapper), for
    a chain that's cheap and safe to run as a single Python function given
    it's already subprocess-timeout-bounded at every step -- the actual
    concurrency risks that introduces (shared-dict mutation, real
    concurrent SQLite writers) are addressed directly (see watch-mcp/
    server.py's per-target in-flight guard and get_db()'s busy timeout)
    rather than by avoiding threads altogether."""
    result = {"done": False, "value": None, "error": None}

    def _run():
        try:
            result["value"] = fn(*args, **kwargs)
        except Exception as e:
            result["error"] = str(e)
        finally:
            result["done"] = True

    job_id = _new_job_id()
    jobs[job_id] = _ThreadJob(tool_name, time.monotonic(), result)
    threading.Thread(target=_run, daemon=True).start()
    return {"job_id": job_id, "status": "running", "tool": tool_name}


_TASKS: set = set()   # strong refs: an un-referenced asyncio task can be garbage-collected mid-run


def start_task_job(tool_name: str, coro_fn: Callable[..., Any], jobs: dict,
                   *args, **kwargs) -> dict:
    """Like start_thread_job(), but runs the coroutine coro_fn(*args, **kwargs)
    as an asyncio task on the CURRENT event loop instead of in a thread. For
    work that must use objects owned by this loop -- e.g. browser-mcp's
    live-window UI-walk, which drives Playwright objects of the open capture
    window (they cannot be used from another thread or loop). Same job record
    and result holder as a thread job, so poll_thread_job()/list_thread_jobs()
    work unchanged. Must be called from inside a running loop (an async tool)."""
    result = {"done": False, "value": None, "error": None}

    async def _run():
        try:
            result["value"] = await coro_fn(*args, **kwargs)
        except Exception as e:
            result["error"] = str(e)
        finally:
            result["done"] = True

    job_id = _new_job_id()
    jobs[job_id] = _ThreadJob(tool_name, time.monotonic(), result)
    task = asyncio.get_running_loop().create_task(_run())
    _TASKS.add(task)
    task.add_done_callback(_TASKS.discard)
    return {"job_id": job_id, "status": "running", "tool": tool_name}


def poll_thread_job(job_id: str, jobs: dict) -> dict:
    """Check on a job started by start_thread_job(). Never blocks: checks
    Thread.is_alive() (via the result holder's "done" flag) rather than
    Thread.join(). Pops the job out of `jobs` once it's done, so a second
    poll on the same job_id cleanly reports "no job" instead of
    re-returning a stale result."""
    job = jobs.get(job_id)
    if job is None:
        return {"error": f"no job with job_id={job_id!r} -- either it was already "
                          f"collected by an earlier poll, or this job_id was never started"}

    elapsed = time.monotonic() - job.started_monotonic
    if not job.result["done"]:
        return {"status": "running", "job_id": job_id, "elapsed_s": round(elapsed, 1)}

    jobs.pop(job_id, None)
    if job.result["error"] is not None:
        return {"status": "error", "job_id": job_id, "error": job.result["error"],
                "elapsed_s": round(elapsed, 1)}
    return {"status": "done", "job_id": job_id, "value": job.result["value"],
            "elapsed_s": round(elapsed, 1)}


def list_thread_jobs(jobs: dict) -> list[dict]:
    """Non-destructive snapshot, same shape/purpose as list_jobs() above."""
    return _snapshot_jobs(jobs)


def peek_thread_job_done(job_id: str, jobs: dict) -> bool | None:
    """Non-destructive check of whether a thread job has finished, WITHOUT
    popping it out of `jobs` the way poll_thread_job() does. Returns None
    if job_id isn't in `jobs` at all (already collected via a real poll,
    or never started). Lets a caller (e.g. a per-target in-flight guard
    like watch-mcp's) distinguish "genuinely still running" from "finished
    but nobody has called poll_thread_job() to collect it yet" without
    accidentally collecting it itself as a side effect of checking."""
    job = jobs.get(job_id)
    if job is None:
        return None
    return job.result["done"]


def block_prefix(result: dict) -> str:
    """A finished poll_job() result carries `block` ("rate_limit"/"waf"/
    None) from classify_block() -- this turns a truthy value into a
    prefix line, or "" when there's nothing to flag. Every server's
    check_scan() should prepend this to its formatted output: without it,
    a run that actually got rate-limited or WAF-blocked mid-scan (exit 0,
    little/no real output) is indistinguishable from a genuine clean "no
    findings" result. run_tool() used to auto-retry once on a rate limit;
    the background-job path deliberately doesn't (see this module's own
    docstring) specifically because the caller is meant to see this
    signal and decide whether to relaunch -- silently dropping it here
    would make backgrounding strictly worse than the old blocking calls,
    not just differently shaped."""
    block = result.get("block")
    cf = CF_ROUTE_HINT + "\n" if result.get("cf_challenge") else ""
    if not block:
        return cf
    return f"{cf}[{block.upper()} BLOCK DETECTED -- results below may be incomplete]\n"
