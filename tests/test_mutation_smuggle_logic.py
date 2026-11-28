"""Spec 3c, Task 2: pure smuggling-timing logic (probe bytes, classification, the ladder)."""

import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers"))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers", "browser-mcp"))

import mutation_smuggle as S  # noqa: E402

STALL = 5.0


def out(elapsed, outcome="response", status=200):
    return S.Outcome(elapsed_s=elapsed, outcome=outcome, status=status)


class Script:
    """A fake sender: answers by what the probe bytes say, and records every send."""

    def __init__(self, stalls=(), slow_baseline=False, first_only=False, error_on=()):
        self.stalls, self.slow_baseline, self.first_only, self.error_on = set(stalls), slow_baseline, first_only, set(error_on)
        self.sent = []
        self._stalled = 0

    def __call__(self, data: bytes) -> S.Outcome:
        self.sent.append(data)
        label = S.describe(data)
        if label == "baseline":
            return out(6.0) if self.slow_baseline else out(0.02)
        if label in self.error_on:
            return out(0.01, "error", None)
        if label in self.stalls:
            if self.first_only and self._stalled >= 1:
                return out(0.03)
            self._stalled += 1
            return out(8.0, "timeout", None)
        return out(0.03, "response", 400)


def labels(sender):
    return [S.describe(d) for d in sender.sent]


def test_probe_bytes_cl_te_shape():
    raw = S.build_probe("cl_te", "plain", "example.com")
    head, _, body = raw.partition(b"\r\n\r\n")
    assert head.startswith(b"POST / HTTP/1.1\r\n")
    assert b"Host: example.com" in head and b"Connection: close" in head
    assert b"Content-Length: 4" in head and b"Transfer-Encoding: chunked" in head
    assert body == b"1\r\nA\r\n0\r\n\r\n"   # a complete chunked message; CL=4 cuts it mid-chunk


def test_probe_bytes_te_cl_shape():
    head, _, body = S.build_probe("te_cl", "plain", "example.com").partition(b"\r\n\r\n")
    assert b"Content-Length: 6" in head and b"Transfer-Encoding: chunked" in head
    assert body == b"0\r\n\r\nX" and len(body) == 6


def test_probe_never_carries_cookie_or_auth():
    for kind in ("cl_te", "te_cl"):
        for var, _line in S.TE_VARIANTS:
            raw = S.build_probe(kind, var, "example.com").lower()
            assert b"cookie" not in raw and b"authorization" not in raw
    assert b"cookie" not in S.build_baseline("example.com").lower()


def test_te_obfuscation_variants_are_distinct_and_cover_spec():
    names = [v for v, _ in S.TE_VARIANTS]
    assert names[0] == "plain" and len(set(names)) == len(names)
    lines = [l for _, l in S.TE_VARIANTS]
    assert len(set(lines)) == len(lines)
    assert any(b"Transfer-Encoding :" in l for l in lines)           # space before the colon
    assert any(b"xchunked" in l for l in lines)
    assert any(b"\tchunked" in l or b":\t" in l for l in lines)       # tab
    assert any(l.count(b"Transfer-Encoding") == 2 for l in lines)     # duplicate TE


def test_describe_roundtrip():
    assert S.describe(S.build_baseline("h")) == "baseline"
    assert S.describe(S.build_probe("cl_te", "xchunked", "h")) == "cl_te/xchunked"


def test_stalled_rules():
    assert S.stalled(out(8.0, "timeout", None), STALL)
    assert S.stalled(out(5.5, "closed", None), STALL)
    assert not S.stalled(out(0.05, "response"), STALL)
    assert not S.stalled(out(0.05, "closed", None), STALL)   # fast reject is not a stall


def test_detect_negative_runs_every_variant_and_both_kinds():
    s = Script()
    r = S.detect(s, "h", stall_s=STALL)
    assert r.verdict == "negative"
    n = len(S.TE_VARIANTS)
    assert labels(s)[0] == "baseline" and len(s.sent) == 1 + 2 * n


def test_detect_positive_needs_replicate_and_stops():
    s = Script(stalls={"cl_te/plain"})
    r = S.detect(s, "h", stall_s=STALL)
    assert r.verdict == "positive" and r.probe == "CL.TE" and r.variant == "plain"
    assert labels(s) == ["baseline", "cl_te/plain", "cl_te/plain"]
    assert [t["step"] for t in r.timings] == ["baseline", "probe", "replicate"]


def test_detect_first_stall_replicate_fast_is_inconclusive():
    s = Script(stalls={"cl_te/plain"}, first_only=True)
    r = S.detect(s, "h", stall_s=STALL)
    assert r.verdict == "inconclusive" and "replicate" in r.why
    assert not any(l.startswith("te_cl") for l in labels(s))


def test_te_cl_not_run_when_cl_te_positive():
    s = Script(stalls={"cl_te/xchunked"})
    assert S.detect(s, "h", stall_s=STALL).verdict == "positive"
    assert not any(l.startswith("te_cl") for l in labels(s))


def test_te_cl_not_run_when_cl_te_inconclusive():
    s = Script(error_on={"cl_te/plain"})
    r = S.detect(s, "h", stall_s=STALL)
    assert r.verdict == "inconclusive"
    assert not any(l.startswith("te_cl") for l in labels(s))


def test_te_cl_runs_only_after_all_cl_te_negative_and_can_be_positive():
    s = Script(stalls={"te_cl/plain"})
    r = S.detect(s, "h", stall_s=STALL)
    assert r.verdict == "positive" and r.probe == "TE.CL"
    seq = labels(s)
    first_te_cl = next(i for i, l in enumerate(seq) if l.startswith("te_cl"))
    assert all(l.startswith("cl_te") or l == "baseline" for l in seq[:first_te_cl])
    assert sum(l.startswith("cl_te") for l in seq) == len(S.TE_VARIANTS)


def test_slow_baseline_is_inconclusive_and_sends_no_probe():
    s = Script(slow_baseline=True)
    r = S.detect(s, "h", stall_s=STALL)
    assert r.verdict == "inconclusive" and "baseline" in r.why
    assert labels(s) == ["baseline"]


def test_detect_stops_when_take_refuses():
    s = Script()
    calls = {"n": 0}

    def take():
        calls["n"] += 1
        return calls["n"] <= 3

    r = S.detect(s, "h", stall_s=STALL, take=take)
    assert len(s.sent) == 3 and r.stopped == "cap" and r.verdict == "inconclusive"


def test_detect_never_reuses_a_sender_call_for_two_requests():
    s = Script(stalls={"cl_te/plain"})
    S.detect(s, "h", stall_s=STALL)
    assert all(d.count(b"HTTP/1.1\r\n") == 1 for d in s.sent)   # one request per send (one connection each)


def test_candidate_only_for_positive_and_holds_timings_only():
    s = Script(stalls={"cl_te/plain"})
    r = S.detect(s, "app.example.com", stall_s=STALL)
    c = S.candidate("app.example.com", r)
    assert c["type"] == "smuggling-candidate" and c["family"] == "smuggling"
    assert c["host"] == "app.example.com" and c["probe"] == "CL.TE"
    assert c["evidence"]["baseline_s"] < 1 and c["evidence"]["probe_s"] >= STALL
    assert "cookie" not in repr(c).lower()
    for verdict in ("negative", "inconclusive"):
        assert S.candidate("h", S.Result(verdict=verdict)) is None


@pytest.mark.parametrize("bad", ["", "a b", "a\r\nX: y", "exa mple.com", "ex\x00.com"])
def test_build_rejects_bad_host(bad):
    with pytest.raises(ValueError):
        S.build_baseline(bad)
