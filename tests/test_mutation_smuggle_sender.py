"""Spec 3c, Tasks 1+3: the raw-socket fixture and the stdlib sender, end to end on loopback."""

import os
import sys
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers"))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers", "browser-mcp"))
sys.path.insert(0, os.path.join(ROOT, "tests", "fixtures", "ui_walk_target"))

import mutation_smuggle as S  # noqa: E402
from smuggle_server import SmuggleServer  # noqa: E402

STALL, TIMEOUT = 0.6, 1.2


@pytest.fixture
def srv():
    made = []

    def make(mode, **kw):
        s = SmuggleServer(mode, **kw).start()
        made.append(s)
        return s

    yield make
    for s in made:
        s.stop()


def send(s, data):
    return S.send_raw("127.0.0.1", s.port, False, data, timeout_s=TIMEOUT)


def test_baseline_is_fast_in_every_mode(srv):
    for mode in ("cl_te", "te_cl", "cl_te_obf", "patched"):
        s = srv(mode)
        o = send(s, S.build_baseline("127.0.0.1"))
        assert o.outcome == "response" and o.status == 200 and o.elapsed_s < STALL, mode


@pytest.mark.parametrize("mode,kind,variant,stalls", [
    ("cl_te", "cl_te", "plain", True),
    ("cl_te", "te_cl", "plain", False),
    ("te_cl", "te_cl", "plain", True),
    ("te_cl", "cl_te", "plain", False),
    ("cl_te_obf", "cl_te", "plain", False),     # exact TE: both tiers honour it, no desync
    ("cl_te_obf", "cl_te", "space-colon", True),
    ("patched", "cl_te", "plain", False),
    ("patched", "te_cl", "plain", False),
])
def test_probe_stalls_only_where_the_stack_desyncs(srv, mode, kind, variant, stalls):
    s = srv(mode)
    o = send(s, S.build_probe(kind, variant, "127.0.0.1"))
    assert S.stalled(o, STALL) is stalls, (mode, kind, variant, o)


def test_each_send_is_one_request_on_its_own_connection_and_closed(srv):
    s = srv("patched")
    for _ in range(3):
        send(s, S.build_baseline("127.0.0.1"))
    time.sleep(0.5)
    assert len(s.conns) == 3
    assert all(c["close"] and c["extra"] == 0 for c in s.conns)


def test_stalled_connection_is_closed_by_the_sender(srv):
    s = srv("cl_te")
    o = send(s, S.build_probe("cl_te", "plain", "127.0.0.1"))
    assert o.outcome == "timeout"
    time.sleep(0.5)
    assert s.conns[0]["stalled"] and len(s.conns) == 1   # server saw EOF and unblocked (thread exited)


def test_no_cookie_or_auth_on_the_wire(srv):
    s = srv("patched")
    send(s, S.build_probe("cl_te", "plain", "127.0.0.1"))
    time.sleep(0.3)
    names = [n.lower() for c in s.conns for n in c["names"]]
    assert "cookie" not in names and "authorization" not in names


def test_connection_refused_is_error_not_a_stall():
    o = S.send_raw("127.0.0.1", 1, False, S.build_baseline("127.0.0.1"), timeout_s=1)
    assert o.outcome == "error" and not S.stalled(o, STALL)


def test_detect_end_to_end_vulnerable_vs_patched(srv):
    v = srv("cl_te")
    vuln = S.detect(lambda d: send(v, d), "127.0.0.1", stall_s=STALL)
    assert vuln.verdict == "positive" and vuln.probe == "CL.TE"
    p = srv("patched")
    r = S.detect(lambda d: send(p, d), "127.0.0.1", stall_s=STALL)
    assert r.verdict == "negative"


def test_detect_te_cl_vulnerable(srv):
    s = srv("te_cl")
    r = S.detect(lambda d: send(s, d), "127.0.0.1", stall_s=STALL)
    assert r.verdict == "positive" and r.probe == "TE.CL"


def test_detect_obfuscated_cl_te(srv):
    s = srv("cl_te_obf")
    r = S.detect(lambda d: send(s, d), "127.0.0.1", stall_s=STALL)
    assert r.verdict == "positive" and r.probe == "CL.TE" and r.variant != "plain"


def test_detect_slow_server_is_inconclusive(srv):
    s = srv("slow", delay=0.5)
    r = S.detect(lambda d: send(s, d), "127.0.0.1", stall_s=0.8)
    assert r.verdict == "inconclusive" and "baseline" in r.why


def test_detect_flaky_stall_is_inconclusive(srv):
    s = srv("flaky")
    r = S.detect(lambda d: send(s, d), "127.0.0.1", stall_s=STALL)
    assert r.verdict == "inconclusive"


def test_tls_certificate_is_verified_self_signed_is_error_not_stall(tmp_path):
    import shutil
    import socket
    import ssl
    import subprocess
    import threading

    if not shutil.which("openssl"):
        pytest.skip("openssl missing")
    key, crt = str(tmp_path / "k.pem"), str(tmp_path / "c.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt,
                    "-days", "1", "-subj", "/CN=localhost"], check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    ls = socket.socket()
    ls.bind(("127.0.0.1", 0))
    ls.listen(2)
    port = ls.getsockname()[1]

    def serve():
        try:
            c, _ = ls.accept()
            try:
                ctx.wrap_socket(c, server_side=True)
            except (ssl.SSLError, OSError):
                pass
            c.close()
        except OSError:
            pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        o = S.send_raw("localhost", port, True, S.build_baseline("localhost"), timeout_s=3)
    finally:
        ls.close()
        t.join(timeout=2)
    assert o.outcome == "error" and o.error == "SSLCertVerificationError"


def test_tls_handshake_hang_is_error_not_a_stall():
    import socket
    import threading

    ls = socket.socket()
    ls.bind(("127.0.0.1", 0))
    ls.listen(2)
    port = ls.getsockname()[1]
    held = []

    def serve():
        try:
            c, _ = ls.accept()
            held.append(c)   # accepts, never speaks TLS
        except OSError:
            pass

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    try:
        o = S.send_raw("127.0.0.1", port, True, S.build_baseline("127.0.0.1"), timeout_s=0.8)
    finally:
        for c in held:
            c.close()
        ls.close()
        t.join(timeout=2)
    assert o.outcome == "error" and not S.stalled(o, 0.5)


def test_response_body_snippet_is_captured(srv):
    s = srv("patched")
    o = send(s, S.build_baseline("127.0.0.1"))
    assert o.outcome == "response" and "ok" in o.body


def test_describe_unknown_te_does_not_raise():
    raw = (b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: weird\r\nContent-Length: 4\r\n\r\n1\r\nA")
    assert S.describe(raw).endswith("/unknown")


def test_fixture_serves_a_walkable_html_page_on_get(srv):
    s = srv("cl_te")
    o = send(s, b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
    assert o.status == 200 and "text/html" in o.body.lower() and "<a href" in o.body
