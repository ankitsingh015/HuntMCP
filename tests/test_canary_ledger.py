"""B3 -- engagement-wide canary taint ledger (mcp-servers/canary_ledger.py).

One short harmless format (hmc + 8 hex), a per-engagement append-only ledger
(who minted which token in which field) and a hits file of FOREIGN sightings
(another identity's token seen by this viewer). Leads only: a hypothesis plus
evidence goes to case-mcp, never a finding.
"""
from __future__ import annotations

import io
import json
import os
import stat
import zipfile
import zlib

import pytest

import canary_ledger as CL


@pytest.fixture(autouse=True)
def _case_db(monkeypatch, tmp_path):
    monkeypatch.setenv("HUNTMCP_CASE_DB_PATH", str(tmp_path / "case.db"))


def _mint(identity="alice", field="display_name", page="https://app.test/profile"):
    tok = CL.new_token()
    assert CL.record(tok, identity, field, page=page)
    return tok


def test_token_format_is_one_short_harmless_shape():
    t = CL.new_token()
    assert CL.TOKEN_RE.fullmatch(t)
    assert t.startswith("hmc") and len(t) == 11
    assert CL.new_token() != t


def test_record_and_load_round_trip_and_files_are_private():
    tok = _mint()
    led = CL.load()
    assert led[tok]["identity"] == "alice"
    assert led[tok]["field"] == "display_name"
    assert led[tok]["host"] == "app.test"
    mode = stat.S_IMODE(os.stat(CL.ledger_path()).st_mode)
    assert mode == 0o600


def test_record_rejects_non_canary_tokens_and_is_idempotent():
    assert CL.record("not-a-token", "alice", "x") is False
    tok = _mint()
    assert CL.record(tok, "bob", "other") is False   # first owner wins
    assert CL.load()[tok]["identity"] == "alice"


def test_record_never_stores_query_strings():
    tok = CL.new_token()
    CL.record(tok, "alice", "f", page="https://app.test/p?session=SECRETVALUE#frag")
    raw = open(CL.ledger_path()).read()
    assert "SECRETVALUE" not in raw


def test_link_object():
    tok = _mint()
    CL.link_object(tok, "4711")
    assert CL.load()[tok]["object"] == "4711"


def test_own_canary_echo_is_not_a_lead():
    tok = _mint()
    assert CL.scan(f"<p>Hello {tok}</p>", viewer="alice", source="browser",
                   where="https://app.test/profile", ctype="text/html") == []
    assert CL.leads() == []


def test_foreign_canary_is_a_cross_tenant_lead_with_evidence_chain():
    tok = _mint()
    hits = CL.scan('{"name": "Test ' + tok + '"}', viewer="bob", source="browser",
                   where="https://app.test/api/users/9?token=SECRETQ", ctype="application/json", status=200)
    assert len(hits) == 1
    h = hits[0]
    assert h["kind"] == "cross-tenant"
    assert h["owner"] == "alice" and h["viewer"] == "bob"
    assert h["token"] == tok and h["field"] == "display_name"
    assert "SECRETQ" not in json.dumps(h)          # query redacted
    assert tok in h["snippet"]
    assert h.get("hypothesis_id")                  # case-mcp hypothesis logged
    assert CL.leads()[0]["token"] == tok


def test_same_lead_is_recorded_once():
    tok = _mint()
    for _ in range(3):
        CL.scan(tok, viewer="bob", source="browser", where="https://app.test/a")
    assert len(CL.leads()) == 1


def test_anonymous_viewer_is_exposure_and_unknown_viewer_is_unattributed():
    tok = _mint()
    assert CL.scan(tok, viewer="anonymous", source="browser", where="https://app.test/x")[0]["kind"] == "exposure"
    h = CL.scan(tok, viewer="", source="tool:Bash", where="Bash")[0]
    assert h["kind"] == "unattributed"
    assert "hypothesis_id" not in h                # low-value: no case-mcp noise


def test_foreign_canary_in_html_marks_xss_sink_context():
    tok = _mint()
    h = CL.scan(f'<div title="x {tok}">hi</div>', viewer="bob", source="browser",
                where="https://app.test/team", ctype="text/html")[0]
    assert h["context"] == "attribute"
    assert "xss" in h["note"].lower()
    tok2 = _mint(field="bio")
    h2 = CL.scan(f"<script>var u='{tok2}';</script>", viewer="bob", source="browser",
                 where="https://app.test/team2", ctype="text/html")[0]
    assert h2["context"] == "script"


def test_unknown_tokens_are_ignored():
    assert CL.scan("hmc0123abcd and hmcdeadbeef", viewer="bob", source="browser", where="x") == []


def test_snippet_redacts_secrets_next_to_the_token():
    tok = _mint()
    h = CL.scan(f"token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl {tok}", viewer="bob",  # gitleaks:allow (synthetic JWT)
                source="browser", where="https://app.test/z")[0]
    assert "eyJhbGciOiJIUzI1NiJ9" not in h["snippet"]


def test_oob_callback_is_a_data_flow_lead_even_for_the_owner_token():
    tok = _mint(field="website")
    h = CL.scan_oob_hit({"full-id": f"{tok}.c0ffee1234567890abcdefghijklmnop", "protocol": "http",
                         "remote-address": "203.0.113.9"})
    assert h and h[0]["kind"] == "data-flow" and h[0]["owner"] == "alice"


def test_extract_text_pdf_flate_and_tj_split():
    tok = CL.new_token()
    content = f"BT ({tok[:5]})-20({tok[5:]}) Tj ET".encode()
    pdf = b"%PDF-1.4\n1 0 obj<</Filter/FlateDecode>>stream\n" + zlib.compress(content) + b"\nendstream\n%%EOF"
    assert tok in CL.extract_text(pdf, "application/pdf")


def test_extract_text_zip_export():
    tok = CL.new_token()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("xl/sharedStrings.xml", f"<si><t>{tok}</t></si>")
    assert tok in CL.extract_text(buf.getvalue(), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")


def test_scannable_content_types():
    assert CL.scannable("text/html; charset=utf-8")
    assert CL.scannable("application/json")
    assert CL.scannable("application/pdf")
    assert not CL.scannable("image/png")
    assert not CL.scannable("font/woff2")


def test_no_ledger_means_scan_is_a_cheap_no_op():
    assert not os.path.exists(CL.ledger_path())
    assert CL.scan("hmc0123abcd", viewer="bob", source="browser", where="x") == []
    assert not os.path.exists(CL.hits_path())


# ---------------------------------------------------- hook catch-all

def _event(tool, tool_input, response, hook="PostToolUse"):
    return {"hook_event_name": hook, "tool_name": tool, "tool_input": tool_input, "tool_response": response}


def test_hook_event_scans_tool_output_with_identity_label_as_viewer():
    tok = _mint()
    hits = CL.scan_tool_event(_event("mcp__idor-mcp__guess_idor", {"identity_label": "bob"},
                                     {"content": [{"type": "text", "text": f"row: {tok}"}]}))
    assert hits and hits[0]["kind"] == "cross-tenant" and hits[0]["viewer"] == "bob"
    assert hits[0]["source"] == "tool:mcp__idor-mcp__guess_idor"
    assert "hypothesis_id" not in hits[0]            # the hook path never imports case_store


def test_hook_skips_tools_that_only_echo_our_own_records():
    tok = _mint()
    for tool, inp in [("Read", {"file_path": "/x/canary-ledger.jsonl"}),
                      ("mcp__case-mcp__case_summary", {}),
                      ("mcp__browser-mcp__canary_leads", {}),
                      ("Agent", {"prompt": "x"}),
                      ("Bash", {"command": "cat data/engagements/x/canary/canary-hits.jsonl"}),
                      ("Bash", {"command": f"grep {tok} -r ."})]:
        assert CL.scan_tool_event(_event(tool, inp, f"{tok}")) == [], tool
    assert CL.scan_tool_event(_event("Bash", {"command": "curl https://app.test/x"}, f"{tok}", hook="PostToolUseFailure")) == []


def test_hook_bash_output_is_unattributed():
    tok = _mint()
    hits = CL.scan_tool_event(_event("Bash", {"command": "curl -s https://app.test/api/x"},
                                     {"stdout": f'{{"n":"{tok}"}}', "stderr": ""}))
    assert hits and hits[0]["kind"] == "unattributed"


def test_real_hook_subprocess_records_a_foreign_canary_and_stays_silent():
    import subprocess
    import sys
    from pathlib import Path

    hook = Path(__file__).resolve().parents[1] / "scripts" / "hooks" / "flow_trace_hook.py"
    tok = _mint()
    ev = _event("mcp__idor-mcp__guess_idor", {"identity_label": "bob"}, f"leak {tok}")
    ev["session_id"] = "s1"
    r = subprocess.run([sys.executable, str(hook)], input=json.dumps(ev).encode(), capture_output=True,
                       timeout=30, env={**os.environ})
    assert r.returncode == 0 and r.stdout == b"" and r.stderr == b""
    assert [h["viewer"] for h in CL.leads()] == ["bob"]


def test_oob_domain_and_sweep_use_only_the_live_canary_listener(monkeypatch, tmp_path):
    tok = _mint(field="website")
    inter = tmp_path / "interactions.jsonl"
    inter.write_text(json.dumps({"full-id": f"{tok}.c0ffeeabcdefabcdefabcdefabcdefabc", "protocol": "dns",
                                 "remote-address": "198.51.100.7"}) + "\n")
    other = tmp_path / "other.jsonl"
    other.write_text(json.dumps({"full-id": f"{tok}.x", "protocol": "http"}) + "\n")
    reg = tmp_path / "registry.json"
    reg.write_text(json.dumps({
        "abcdefabcdefabcdefabc.oast.fun": {"pid": os.getpid(), "label": "canary-ledger",
                                            "interactions_file": str(inter)},
        "zzzzzzzzzzzzzzzzzzzzz.oast.fun": {"pid": os.getpid(), "label": "ssrf test", "interactions_file": str(other)},
    }))
    monkeypatch.setattr(CL, "OOB_REGISTRY", str(reg))
    assert CL.oob_domain() == "abcdefabcdefabcdefabc.oast.fun"
    hits = CL.sweep_oob()
    assert len(hits) == 1 and hits[0]["kind"] == "data-flow" and "dns" in hits[0]["where"]
    assert CL.sweep_oob() == []            # deduped


def test_oob_domain_none_without_a_live_listener(monkeypatch, tmp_path):
    reg = tmp_path / "registry.json"
    reg.write_text(json.dumps({"abcdefabcdef.oast.fun": {"pid": 999999999, "label": "canary-ledger"}}))
    monkeypatch.setattr(CL, "OOB_REGISTRY", str(reg))
    assert CL.oob_domain() is None


def test_snippet_masks_codes_and_long_tokens_next_to_the_canary():
    tok = _mint()
    h = CL.scan(f'{{"accessToken":"Zk3QmP9xVb7Lr2TnWq8Y","name":"{tok}","otp":"482913"}}', viewer="bob",  # gitleaks:allow (synthetic token)
                source="mail", where="mailbox of bob")[0]
    assert tok in h["snippet"]
    assert "Zk3QmP9xVb7Lr2TnWq8Y" not in h["snippet"] and "482913" not in h["snippet"]


def test_zip_member_with_unsupported_compression_does_not_hide_other_members(monkeypatch):
    tok = CL.new_token()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.xml", "first")
        z.writestr("b.xml", f"<t>{tok}</t>")
    real_open = zipfile.ZipFile.open

    def fake_open(self, info, *a, **kw):
        if getattr(info, "filename", info) == "a.xml":
            raise NotImplementedError("compression type 93")
        return real_open(self, info, *a, **kw)

    monkeypatch.setattr(zipfile.ZipFile, "open", fake_open)
    assert tok in CL.extract_text(buf.getvalue(), "application/zip")


def test_hook_skips_canary_registry_reads_and_browser_tools():
    tok = _mint()
    for tool, inp in [("Bash", {"command": "cat data/engagements/x/ui-walk/canaries.json"}),
                      ("Bash", {"command": "jq . data/engagements/x/ui-walk/w1.json"}),
                      ("mcp__browser-mcp__check_ui_walk", {"walk_id": "w1"}),
                      ("mcp__browser-mcp__render_dom", {"identity_label": "bob"})]:
        assert CL.scan_tool_event(_event(tool, inp, f"{tok}")) == [], tool


def test_tap_never_buffers_a_binary_body_of_unknown_size_but_scans_typed_ones():
    import asyncio
    import sys as _sys
    _sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                     "mcp-servers", "browser-mcp"))
    import canary_tap

    tok = _mint()
    reads = []

    class Req:
        method, post_data = "GET", None

    class Resp:
        def __init__(self, headers, body):
            self.status, self.url, self.request = 200, "https://app.test/export", Req()
            self._h, self._b = headers, body

        async def all_headers(self):
            return self._h

        async def body(self):
            reads.append(self._h)
            return self._b

    payload = f"x {tok} y".encode()
    chunked_bin = Resp({"content-type": "application/octet-stream"}, payload)
    assert asyncio.run(canary_tap.scan_response(chunked_bin, "bob")) == [] and reads == []
    sized_bin = Resp({"content-type": "application/octet-stream", "content-length": str(len(payload))}, payload)
    assert asyncio.run(canary_tap.scan_response(sized_bin, "bob"))[0]["kind"] == "cross-tenant"
    chunked_json = Resp({"content-type": "application/json"}, payload)
    asyncio.run(canary_tap.scan_response(chunked_json, "carol"))
    assert len(reads) == 2
