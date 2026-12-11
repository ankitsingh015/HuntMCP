"""Spec 3c (UI-walk request mutation): timing-only HTTP request-smuggling DETECTION.

Safe order (PortSwigger): CL.TE timing first -- plain Transfer-Encoding, then a few
TE obfuscations -- and TE.CL only when every CL.TE probe was clearly NEGATIVE (a
TE.CL probe sent to a CL.TE stack can poison the next request on a shared back-end
connection, so an inconclusive CL.TE blocks TE.CL too).

Each probe is a request that is internally a COMPLETE chunked message but whose
Content-Length cuts it mid-chunk (CL.TE), or a chunked message that ends before its
Content-Length does (TE.CL). A stack whose two tiers disagree on the framing makes the
back tier wait for bytes the front never forwarded: the request STALLS. Stacks that
agree answer at once. That timing delta -- against a normal-request baseline, repeated
once to confirm -- is the whole evidence. Nothing is captured, nothing is queued for
another user; capturing other users' requests / response-queue poisoning stays manual.

Sender: stdlib socket/ssl, ONE fresh connection per probe, `Connection: close`, closed
in `finally`, never reused. Probes carry no cookie, no Authorization, no session data
and go to `POST /` -- never a recorded path -- so no application state is touched.
Pure logic + a small sender; the gates (grant, scope, caps, time) live in
mutation_runner.Runner.run_smuggling.
"""

from __future__ import annotations

import re
import socket
import ssl
import time
from dataclasses import dataclass, field

STALL_S = 5.0        # a probe that has not been answered after this long counts as stalled
TIMEOUT_S = 8.0      # socket read timeout (> STALL_S)
CONNECT_TIMEOUT_S = 5.0

# (name, header lines) -- the TE header exactly as sent
TE_VARIANTS: tuple[tuple[str, bytes], ...] = (
    ("plain", b"Transfer-Encoding: chunked"),
    ("space-colon", b"Transfer-Encoding : chunked"),
    ("xchunked", b"Transfer-Encoding: xchunked"),
    ("tab", b"Transfer-Encoding:\tchunked"),
    ("dup-te", b"Transfer-Encoding: chunked\r\nTransfer-Encoding: identity"),
)
_VARIANT_LINES = dict(TE_VARIANTS)

# kind -> (Content-Length, body, label)
_PROBES = {
    "cl_te": (4, b"1\r\nA\r\n0\r\n\r\n", "CL.TE"),   # CL stops mid-chunk; a TE parser needs the rest
    "te_cl": (6, b"0\r\n\r\nX", "TE.CL"),            # TE ends after 5 bytes; a CL parser waits for the 6th
}
_HOST_OK = re.compile(r"^[A-Za-z0-9.\-:\[\]]{1,255}$")


def _host_header(host: str) -> bytes:
    if not _HOST_OK.match(host or ""):
        raise ValueError("bad host for a probe")
    return b"Host: " + host.encode("ascii")


def build_baseline(host: str) -> bytes:
    """A normal, unambiguous POST of the same size class -- the timing reference."""
    body = b"hm=1"
    return (b"POST / HTTP/1.1\r\n" + _host_header(host) + b"\r\nUser-Agent: huntmcp-timing\r\n"
            b"Connection: close\r\nContent-Type: application/x-www-form-urlencoded\r\n"
            b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)


def build_probe(kind: str, variant: str, host: str) -> bytes:
    cl, body, _label = _PROBES[kind]
    te = _VARIANT_LINES[variant]
    return (b"POST / HTTP/1.1\r\n" + _host_header(host) + b"\r\nUser-Agent: huntmcp-timing\r\n"
            b"Connection: close\r\nContent-Type: application/x-www-form-urlencoded\r\n"
            + te + b"\r\nContent-Length: " + str(cl).encode() + b"\r\n\r\n" + body)


def describe(data: bytes) -> str:
    """'baseline' or '<kind>/<variant>' for bytes built here (tests, logs)."""
    head, _, body = data.partition(b"\r\n\r\n")
    if b"transfer-encoding" not in head.lower():
        return "baseline"
    kind = "cl_te" if body.startswith(b"1\r\nA") else "te_cl"
    variant = "unknown"
    for name, line in TE_VARIANTS:
        if line in head:
            variant = name   # later (longer) lines such as dup-te override the plain one they contain
    return f"{kind}/{variant}"


@dataclass
class Outcome:
    elapsed_s: float
    outcome: str            # response | timeout | closed | error
    status: int | None = None
    error: str = ""         # exception class name only
    body: str = ""          # first bytes of the response (block-signal check only; never stored in results)


def stalled(o: Outcome, stall_s: float = STALL_S) -> bool:
    """No answer (or an answer only after giving up) by `stall_s`. A fast close/reject is not a stall."""
    if o.outcome == "timeout":
        return True
    return o.outcome in ("response", "closed") and o.elapsed_s >= stall_s


@dataclass
class Result:
    verdict: str = "inconclusive"    # positive | negative | inconclusive
    probe: str = ""                  # "CL.TE" | "TE.CL" (positive / the blocking probe)
    variant: str = ""
    why: str = ""
    stopped: str | None = None       # "cap" | other stop reason from take()
    sends: int = 0
    timings: list = field(default_factory=list)


def send_raw(host: str, port: int, tls: bool, data: bytes, *, timeout_s: float = TIMEOUT_S,
             connect_ip: str | None = None) -> Outcome:
    """One fresh connection, one request, closed afterwards. `connect_ip` pins the address
    (the caller resolved + policy-checked it); TLS always verifies against `host`."""
    t0 = time.monotonic()
    sock = raw = None
    sent = False   # only a read timeout AFTER the request was fully written is a stall
    try:
        raw = socket.create_connection((connect_ip or host, port), timeout=min(CONNECT_TIMEOUT_S, timeout_s))
        sock = raw
        if tls:
            raw.settimeout(min(CONNECT_TIMEOUT_S, timeout_s))
            sock = ssl.create_default_context().wrap_socket(raw, server_hostname=host)
        sock.settimeout(timeout_s)
        sock.sendall(data)
        sent = True
        buf = sock.recv(4096)
        elapsed = time.monotonic() - t0
        if not buf:
            return Outcome(elapsed, "closed")
        m = re.match(rb"HTTP/1\.[01] (\d{3})", buf)
        return Outcome(elapsed, "response", int(m.group(1)) if m else None, body=buf.decode("latin-1")[:2048])
    except TimeoutError as e:
        if sent:
            return Outcome(time.monotonic() - t0, "timeout")
        return Outcome(time.monotonic() - t0, "error", error=type(e).__name__ + "-before-send")
    except (ConnectionError, ssl.SSLError, OSError) as e:
        return Outcome(time.monotonic() - t0, "error", error=type(e).__name__)
    finally:
        for s in (sock, raw):   # the TLS wrapper and the raw socket (a failed handshake leaves only raw)
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass


def detect(send, host: str, *, stall_s: float = STALL_S, take=None) -> Result:
    """Run the ladder against `host` (a Host-header value) through `send(bytes) -> Outcome`.
    `take()` (optional) is called before EVERY send and returns False when a cap or the time limit is spent."""
    res = Result()

    def step(name: str, kind: str, variant: str, data: bytes) -> Outcome | None:
        if take is not None and not take():
            res.stopped = "cap"
            return None
        o = send(data)
        res.sends += 1
        res.timings.append({"step": name, "kind": kind, "variant": variant,
                            "elapsed_s": round(o.elapsed_s, 3), "outcome": o.outcome, "status": o.status})
        return o

    base = step("baseline", "", "", build_baseline(host))
    if base is None:
        res.why = "stopped before the baseline (cap/time)"
        return res
    if base.outcome in ("error", "timeout") or base.elapsed_s >= stall_s / 2:
        res.why = f"baseline not usable ({base.outcome}, {base.elapsed_s:.2f}s): timing would prove nothing"
        return res
    for kind in ("cl_te", "te_cl"):
        label = _PROBES[kind][2]
        for variant, _line in TE_VARIANTS:
            data = build_probe(kind, variant, host)
            o = step("probe", kind, variant, data)
            if o is None:
                res.why = f"stopped during {label} probes (cap/time); TE.CL not run"
                return res
            if o.outcome == "error":
                res.probe, res.variant = label, variant
                res.why = f"{label}/{variant} probe failed to connect or complete ({o.error}); no further probes"
                return res
            if not stalled(o, stall_s):
                continue
            o2 = step("replicate", kind, variant, data)
            if o2 is None:
                res.probe, res.variant = label, variant
                res.why = f"{label}/{variant} stalled once; replicate not allowed (cap/time)"
                return res
            res.probe, res.variant = label, variant
            if stalled(o2, stall_s):
                res.verdict, res.why = "positive", f"{label}/{variant} stalled twice vs a {base.elapsed_s:.2f}s baseline"
            else:
                res.why = f"{label}/{variant} stalled once but the replicate answered at once (replicate negative)"
            return res
    res.verdict, res.why = "negative", "every CL.TE then TE.CL probe was answered at once"
    return res


def candidate(host: str, res: Result) -> dict | None:
    """A LEAD for exploit-agent -- only for a positive; timings only, never a confirmed finding."""
    if res.verdict != "positive":
        return None
    probes = [t for t in res.timings if t["step"] in ("probe", "replicate")]
    base = next(t for t in res.timings if t["step"] == "baseline")
    return {
        "type": "smuggling-candidate", "family": "smuggling", "origin": "rule", "host": host,
        "probe": res.probe, "variant": res.variant,
        "reason": (f"{res.probe} timing probe ({res.variant}) stalled and the replicate stalled again, "
                   "while a normal request on a fresh connection was answered at once"),
        "persisted": False,
        "evidence": {"baseline_s": base["elapsed_s"], "probe_s": probes[0]["elapsed_s"],
                     "replicate_s": probes[1]["elapsed_s"] if len(probes) > 1 else None,
                     "probe_outcome": probes[0]["outcome"], "timings": res.timings},
    }
