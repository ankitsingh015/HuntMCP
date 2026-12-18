"""B4: our own small replay-store -> OpenAPI 3 converter (no mitmproxy2swagger).

Pure-function tests: the converter turns a UI-walk replay store's entries into
an OpenAPI spec -- templated paths, inferred params/body schemas, no
credentials, no withheld values -- and the store writes it 0600 under the
engagement's api-spec/ directory."""
import json
import os
import stat
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers"))
sys.path.insert(0, os.path.join(ROOT, "mcp-servers", "browser-mcp"))

import openapi_build as OB  # noqa: E402

W = "<hm-withheld>"


def _e(method, url, body=None, ctype=None, status=200, rkeys=(), rctype="application/json", headers=None):
    h = dict(headers or {})
    if ctype:
        h["Content-Type"] = ctype
    return {"method": method, "url": url, "headers": h, "body": body, "body_truncated": False,
            "withheld_fields": [], "response_keys": list(rkeys),
            "response_meta": {"status": status, "content_type": rctype} if status else {}}


def _ops(spec):
    return {(m.upper(), p) for p, item in spec["paths"].items() for m in item}


# --------------------------------------------------------------- templating

@pytest.mark.parametrize("seg,expect", [
    ("42", True), ("0", True), ("3fa85f64-5717-4562-b3fc-2c963f66afa6", True),
    ("5f2b9c1e8a7d", True), ("a1b2c3d4e5f6a7b8c9d0", True),
    ("users", False), ("v2", False), ("me", False), ("profile-settings", False), ("abc123", False),
])
def test_id_like_segment(seg, expect):
    assert OB.is_id_segment(seg) is expect


def test_paths_are_templated_and_merged():
    spec = OB.build_spec([
        _e("GET", "https://app.t.example/api/users/42"),
        _e("GET", "https://app.t.example/api/users/43"),
        _e("GET", "https://app.t.example/api/users/42/orders/3fa85f64-5717-4562-b3fc-2c963f66afa6"),
    ], host="app.t.example")
    assert _ops(spec) == {("GET", "/api/users/{users_id}"),
                          ("GET", "/api/users/{users_id}/orders/{orders_id}")}
    params = spec["paths"]["/api/users/{users_id}"]["get"]["parameters"]
    p = next(x for x in params if x["in"] == "path")
    assert p == {"name": "users_id", "in": "path", "required": True,
                 "schema": {"type": "integer"}, "example": 42}
    uuid_p = next(x for x in spec["paths"]["/api/users/{users_id}/orders/{orders_id}"]["get"]["parameters"]
                  if x["name"] == "orders_id")
    assert uuid_p["schema"] == {"type": "string"}


def test_duplicate_template_names_get_unique_suffix():
    spec = OB.build_spec([_e("GET", "https://h.t.example/a/1/2")], host="h.t.example")
    assert _ops(spec) == {("GET", "/a/{a_id}/{a_id2}")}


def test_only_the_chosen_host_and_default_is_most_common_host():
    entries = [_e("GET", "https://a.t.example/x"), _e("GET", "https://b.t.example/y"),
               _e("GET", "https://b.t.example/z")]
    assert OB.pick_host(entries) == "b.t.example"
    spec = OB.build_spec(entries, host="a.t.example")
    assert _ops(spec) == {("GET", "/x")}


def test_no_servers_block_target_is_supplied_at_run_time():
    spec = OB.build_spec([_e("GET", "https://h.t.example/x")], host="h.t.example")
    assert "servers" not in spec
    assert spec["openapi"].startswith("3.0")


def test_path_with_brace_is_skipped():
    spec = OB.build_spec([_e("GET", "https://h.t.example/a%7Bb%7D"), _e("GET", "https://h.t.example/ok")],
                         host="h.t.example")
    assert _ops(spec) == {("GET", "/ok")}


# --------------------------------------------------------------- query params

def test_query_params_types_required_and_examples():
    spec = OB.build_spec([
        _e("GET", "https://h.t.example/s?q=shoes&page=2&exact=true"),
        _e("GET", "https://h.t.example/s?q=hats&page=3&price=9.5"),
    ], host="h.t.example")
    params = {p["name"]: p for p in spec["paths"]["/s"]["get"]["parameters"]}
    assert params["q"]["schema"] == {"type": "string"} and params["q"]["required"] is True
    assert params["page"]["schema"] == {"type": "integer"} and params["page"]["required"] is True
    assert params["exact"]["schema"] == {"type": "boolean"} and params["exact"]["required"] is False
    assert params["price"]["schema"] == {"type": "number"}
    assert params["q"]["example"] == "shoes"


def test_mixed_types_fall_back_to_string():
    spec = OB.build_spec([_e("GET", "https://h.t.example/s?x=1"), _e("GET", "https://h.t.example/s?x=abc")],
                         host="h.t.example")
    p = spec["paths"]["/s"]["get"]["parameters"][0]
    assert p["schema"] == {"type": "string"}


def test_withheld_query_value_never_becomes_an_example():
    spec = OB.build_spec([_e("GET", f"https://h.t.example/s?token={W}&q=a")], host="h.t.example")
    params = {p["name"]: p for p in spec["paths"]["/s"]["get"]["parameters"]}
    assert "example" not in params["token"]
    assert W not in json.dumps(spec)


# --------------------------------------------------------------- bodies

def test_json_body_schema_inferred_with_required_and_nesting():
    spec = OB.build_spec([
        _e("POST", "https://h.t.example/api/items", json.dumps({"name": "a", "qty": 1, "tags": ["x"],
                                                                "meta": {"color": "red"}}),
           ctype="application/json", status=201),
        _e("POST", "https://h.t.example/api/items", json.dumps({"name": "b", "qty": 2, "note": None}),
           ctype="application/json; charset=utf-8", status=201),
    ], host="h.t.example")
    rb = spec["paths"]["/api/items"]["post"]["requestBody"]
    sch = rb["content"]["application/json"]["schema"]
    assert sch["type"] == "object"
    assert sorted(sch["required"]) == ["name", "qty"]
    assert sch["properties"]["qty"]["type"] == "integer"
    assert sch["properties"]["tags"] == {"type": "array", "items": {"type": "string"}}
    assert sch["properties"]["meta"]["properties"]["color"]["type"] == "string"
    assert sch["properties"]["note"].get("nullable") is True
    assert "201" in spec["paths"]["/api/items"]["post"]["responses"]


def test_withheld_body_field_has_no_example_value():
    spec = OB.build_spec([_e("POST", "https://h.t.example/login", json.dumps({"email": "a@t.example",
                                                                             "password": W}),
                             ctype="application/json")], host="h.t.example")
    assert W not in json.dumps(spec)
    sch = spec["paths"]["/login"]["post"]["requestBody"]["content"]["application/json"]["schema"]
    assert sch["properties"]["password"] == {"type": "string"}


def test_form_body():
    spec = OB.build_spec([_e("POST", "https://h.t.example/f", "a=1&b=x",
                             ctype="application/x-www-form-urlencoded")], host="h.t.example")
    sch = spec["paths"]["/f"]["post"]["requestBody"]["content"]["application/x-www-form-urlencoded"]["schema"]
    assert sch["properties"]["a"]["type"] == "integer" and sch["properties"]["b"]["type"] == "string"


def test_truncated_or_unparsed_body_is_left_out():
    e = _e("POST", "https://h.t.example/u", "{not json", ctype="application/json")
    t = _e("POST", "https://h.t.example/v", "{}", ctype="application/json")
    t["body_truncated"] = True
    spec = OB.build_spec([e, t], host="h.t.example")
    assert "requestBody" not in spec["paths"]["/u"]["post"]
    assert "requestBody" not in spec["paths"]["/v"]["post"]


def test_json_depth_is_bounded():
    node = "leaf"
    for _ in range(50):
        node = {"k": node}
    spec = OB.build_spec([_e("POST", "https://h.t.example/d", json.dumps(node), ctype="application/json")],
                         host="h.t.example")
    assert json.dumps(spec).count('"k": {') <= OB.MAX_DEPTH + 1   # property nesting levels


# --------------------------------------------------------------- secrets / headers

def test_no_headers_or_credentials_in_spec():
    spec = OB.build_spec([_e("GET", "https://h.t.example/me",
                             headers={"Authorization": "Bearer abc", "Cookie": "sid=zzz", "X-CSRF-Token": "c1",
                                      "X-Api-Key": W})], host="h.t.example")
    dumped = json.dumps(spec)
    for s in ("Bearer abc", "sid=zzz", "c1", "securitySchemes", "Authorization", "Cookie"):
        assert s not in dumped
    assert all(p["in"] != "header" and p["in"] != "cookie"
               for p in spec["paths"]["/me"]["get"].get("parameters", []))


def test_response_keys_become_loose_object_schema():
    spec = OB.build_spec([_e("GET", "https://h.t.example/me", rkeys=("id", "email"))], host="h.t.example")
    r = spec["paths"]["/me"]["get"]["responses"]["200"]
    sch = r["content"]["application/json"]["schema"]
    assert sch["type"] == "object" and set(sch["properties"]) == {"id", "email"}
    assert "required" not in sch   # never assert more than we observed


def test_no_response_meta_gives_default_response():
    spec = OB.build_spec([_e("GET", "https://h.t.example/x", status=0)], host="h.t.example")
    assert list(spec["paths"]["/x"]["get"]["responses"]) == ["default"]


def test_operation_ids_unique_and_safe():
    spec = OB.build_spec([_e("GET", "https://h.t.example/a-b"), _e("GET", "https://h.t.example/a_b")],
                         host="h.t.example")
    ids = [op["operationId"] for item in spec["paths"].values() for op in item.values()]
    assert len(ids) == len(set(ids))
    assert all(OB._OPID_RE.match(i) for i in ids)


def test_long_example_values_are_capped():
    spec = OB.build_spec([_e("GET", "https://h.t.example/s?q=" + "a" * 5000)], host="h.t.example")
    assert len(spec["paths"]["/s"]["get"]["parameters"][0]["example"]) <= OB.MAX_EXAMPLE_LEN


def test_non_http_and_garbage_entries_are_ignored():
    spec = OB.build_spec([{"method": "GET"}, {"url": 5}, "x", _e("GET", "ftp://h.t.example/x"),
                          _e("GET", "https://h.t.example/ok")], host="h.t.example")
    assert _ops(spec) == {("GET", "/ok")}


# --------------------------------------------------------------- store

def test_save_spec_is_private_and_under_api_spec(tmp_path, monkeypatch):
    monkeypatch.setenv("HUNTMCP_API_SPEC_DIR", str(tmp_path / "api-spec"))
    path = OB.save_spec("w1", {"openapi": "3.0.3", "info": {}, "paths": {}})
    assert path == os.path.join(str(tmp_path / "api-spec"), "w1.openapi.json")
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    with pytest.raises(ValueError):
        OB.save_spec("../x", {})


def test_summary_counts_methods():
    spec = OB.build_spec([_e("GET", "https://h.t.example/a"), _e("POST", "https://h.t.example/a"),
                          _e("DELETE", "https://h.t.example/b/1")], host="h.t.example")
    s = OB.summary(spec)
    assert s["operations"] == 3 and s["read_only_operations"] == 1
    assert ("DELETE", "/b/{b_id}") in [tuple(x) for x in s["listing"]]
