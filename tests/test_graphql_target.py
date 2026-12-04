"""The lab's tiny GraphQL fixture: introspection on, `user(id)` with no
ownership check (a BOLA surface)."""
import json
import os
import sys
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tests", "fixtures"))

from graphql_target.graphql_app import GraphqlApp  # noqa: E402


def _post(url, query, variables=None, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, json.dumps({"query": query, "variables": variables or {}}).encode(),
                                 headers)
    with urllib.request.urlopen(req, timeout=5) as r:
        return r.status, json.loads(r.read())


def test_introspection_lists_the_user_field_and_its_id_arg():
    with GraphqlApp().start() as app:
        status, body = _post(app.base_url + "/graphql", "{ __schema { queryType { fields { name } } } }")
        assert status == 200
        fields = body["data"]["__schema"]["queryType"]["fields"]
        assert [f["name"] for f in fields] == ["user"]
        assert fields[0]["args"][0]["name"] == "id"


def test_user_query_returns_other_users_records_without_an_ownership_check():
    with GraphqlApp().start() as app:
        _, mine = _post(app.base_url + "/graphql", "query($i:ID){user(id:$i){id email}}", {"i": "1"}, "tok-1")
        _, other = _post(app.base_url + "/graphql", "query($i:ID){user(id:$i){id email}}", {"i": "2"}, "tok-1")
        assert mine["data"]["user"]["id"] == "1"
        assert other["data"]["user"]["id"] == "2"       # the BOLA


def test_health_and_loopback_bind():
    with GraphqlApp().start() as app:
        assert app.base_url.startswith("http://127.0.0.1:")
        with urllib.request.urlopen(app.base_url + "/health", timeout=5) as r:
            assert r.status == 200


def test_stop_releases_the_port():
    app = GraphqlApp().start()
    url = app.base_url
    app.stop()
    try:
        urllib.request.urlopen(url + "/health", timeout=1)
        assert False, "server still answering"
    except OSError:
        pass


def test_non_object_body_and_missing_id_are_clean_errors():
    with GraphqlApp().start() as app:
        req = urllib.request.Request(app.base_url + "/graphql", b"[1]", {"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=5)
            assert False
        except urllib.error.HTTPError as e:
            assert e.code == 400
        _, out = _post(app.base_url + "/graphql", "{ user { id } }")
        assert "errors" in out
        _, out = _post(app.base_url + "/graphql", "{ users }")
        assert "errors" in out
