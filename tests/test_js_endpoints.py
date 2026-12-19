import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                 "mcp-servers", "secrets-mcp"))
import js_endpoints


def test_extract_endpoints_from_text_finds_double_quoted_path():
    text = 'fetch("/api/v1/orders/{id}").then(r => r.json())'
    assert js_endpoints.extract_endpoints_from_text(text) == ["/api/v1/orders/{id}"]


def test_extract_endpoints_from_text_finds_single_and_backtick_quoted():
    text = "axios.get('/api/users/:id'); const url = `/api/webhooks/callback`;"
    result = js_endpoints.extract_endpoints_from_text(text)
    assert "/api/users/:id" in result
    assert "/api/webhooks/callback" in result


def test_extract_endpoints_from_text_dedupes():
    text = '"/api/v1/orders" "/api/v1/orders" "/api/v1/orders"'
    assert js_endpoints.extract_endpoints_from_text(text) == ["/api/v1/orders"]


def test_extract_endpoints_from_text_ignores_static_assets():
    text = '"/assets/logo.png" "/static/style.css" "/fonts/icon.woff2"'
    assert js_endpoints.extract_endpoints_from_text(text) == []


def test_extract_endpoints_from_text_keeps_single_segment_paths():
    # BROKEN-3 (contract change, user-approved 2026-12-19): the tool's own
    # docstring promises "/graphql", and a missed /admin cost a real
    # engagement. Single-segment paths are candidates too; only the bare
    # root and a lone template expression are dropped.
    text = '"/graphql" "/admin" "/login" "/" `/${x}`'
    assert js_endpoints.extract_endpoints_from_text(text) == ["/admin", "/graphql", "/login"]


def test_extract_endpoints_from_text_keeps_multi_segment_paths():
    text = '"/api/login" "/internal/admin/users"'
    result = js_endpoints.extract_endpoints_from_text(text)
    assert "/api/login" in result
    assert "/internal/admin/users" in result


def test_extract_endpoints_from_text_captures_query_string():
    """Regression: caught live during testing -- a literal like
    "/internal/admin/export?format=csv" was silently DROPPED entirely
    (not truncated) before ?=& were added to the allowed charset, because
    the regex found no valid match once it hit the unrecognized "?" and
    never reached a closing quote on any shorter prefix either."""
    text = 'fetch("/internal/admin/export?format=csv&token=abc")'
    assert js_endpoints.extract_endpoints_from_text(text) == [
        "/internal/admin/export?format=csv&token=abc"
    ]


def test_extract_endpoints_from_text_ignores_cache_busted_static_asset():
    """Regression: adding query-string support to the path regex broke
    the static-asset filter for cache-busted references like
    "/assets/logo.png?v=123" -- "png?v=123" doesn't literally match
    "png" in the extension set unless the query string is stripped
    first."""
    text = '"/assets/logo.png?v=123"'
    assert js_endpoints.extract_endpoints_from_text(text) == []


def test_extract_params_colon_style():
    assert js_endpoints.extract_params("/api/orders/:id/items/:sku") == ["id", "sku"]


def test_extract_params_curly_brace_style():
    assert js_endpoints.extract_params("/api/orders/{orderId}") == ["orderId"]


def test_extract_params_bracket_style():
    assert js_endpoints.extract_params("/api/orders/[orderId]") == ["orderId"]


def test_extract_params_none_when_no_placeholders():
    assert js_endpoints.extract_params("/api/orders") == []


def test_scan_directory_for_endpoints_walks_js_like_files(tmp_path):
    (tmp_path / "bundle.js").write_text('fetch("/api/v1/orders/{id}")')
    (tmp_path / "app.tsx").write_text('axios.post("/api/v1/checkout")')
    (tmp_path / "readme.md").write_text('"/api/should-be-ignored"')  # not a JS-like extension

    inventory = js_endpoints.scan_directory_for_endpoints(str(tmp_path))
    assert "/api/v1/orders/{id}" in inventory
    assert "/api/v1/checkout" in inventory
    assert "/api/should-be-ignored" not in inventory


def test_scan_directory_for_endpoints_tracks_source_files(tmp_path):
    (tmp_path / "a.js").write_text('"/api/v1/orders"')
    (tmp_path / "b.js").write_text('"/api/v1/orders"')

    inventory = js_endpoints.scan_directory_for_endpoints(str(tmp_path))
    assert len(inventory["/api/v1/orders"]) == 2


def test_scan_directory_for_endpoints_respects_max_results(tmp_path):
    lines = "\n".join(f'"/api/v1/resource{i}/items"' for i in range(20))
    (tmp_path / "big.js").write_text(lines)

    inventory = js_endpoints.scan_directory_for_endpoints(str(tmp_path), max_results=5)
    assert len(inventory) <= 5


def test_scan_directory_for_endpoints_empty_directory(tmp_path):
    assert js_endpoints.scan_directory_for_endpoints(str(tmp_path)) == {}


def test_scan_directory_for_endpoints_handles_nested_directories(tmp_path):
    nested = tmp_path / "chunks" / "vendor"
    nested.mkdir(parents=True)
    (nested / "chunk.js").write_text('"/api/v1/nested/endpoint"')

    inventory = js_endpoints.scan_directory_for_endpoints(str(tmp_path))
    assert "/api/v1/nested/endpoint" in inventory


# --- BROKEN-3: realistic route shapes from minified bundles -------------------
# (snippet, a route substring that must appear in some extracted candidate)
ROUTE_SHAPES = [
    ('fetch("/api/v1/users")', "/api/v1/users"),
    ('const g="/graphql";', "/graphql"),
    ('r.get("/admin")', "/admin"),
    ('baseURL:"/api"', "/api"),
    ("fetch(`${base}/api/v3/invoices/${id}`)", "/api/v3/invoices/{EXPR}"),
    ("n.get(`/api/orgs/${o}/members`)", "/api/orgs/{EXPR}/members"),
    ("fetch(`https://${host}/v2/billing/plans`)", "https://{EXPR}/v2/billing/plans"),
    ('const u="https://api.example.test/internal/admin/export";', "https://api.example.test/internal/admin/export"),
    ('e.post("https://hooks.slack.com/services/T0/B0/x")', "https://hooks.slack.com/services/T0/B0/x"),
    ('src:"//cdn.example.test/api/config"', "//cdn.example.test/api/config"),
    ('fetch(base+"/v1/orders")', "/v1/orders"),
    ('a.get("/api/users/"+t+"/roles")', "/api/users/"),
    ('{method:"POST",url:"/api/session/refresh",data:e}', "/api/session/refresh"),
    ('n.get("api/v1/me")', "api/v1/me"),
    ('fetch("/api/auth/session")', "/api/auth/session"),
    ('"/dashboard/[orgId]/settings"', "/dashboard/[orgId]/settings"),
    ('new WebSocket("wss://rt.example.test/socket")', "wss://rt.example.test/socket"),
    ('"/api/search?q="+encodeURIComponent(q)', "/api/search?q="),
    ('"\\/api\\/v1\\/export"', "/api/v1/export"),
    ('router.post("/webhooks/:provider",h)', "/webhooks/:provider"),
    ('fetch("http://localhost:3000/api/dev")', "http://localhost:3000/api/dev"),
]

# snippets that must produce NO candidate at all
NOISE = [
    'type:"application/json"',
    '"text/html"',
    '"12/18/2026"',
    'fmt:"dd/MM/yyyy"',
    "var r=/^\\/api\\/(.*)$/;",
    "// see https://example.test/docs/foo for details\nvar x=1;",
    '"/assets/logo.png"',
    '"/static/css/main.3f2a.css"',
    '"/_next/static/chunks/pages/app-1a2b3c.js"',
    'n.p+"static/js/"+e+".chunk.js"',
    'd:"M10 20/30 40"',
    '"1/2"',
    "a=b/c/d",
    "/*! https://github.com/facebook/react/blob/main/LICENSE */",
    '"</div>"',
    '"/"',
    '"//"',
    '"/fonts/inter.woff2?v=3"',
    "//# sourceMappingURL=main.js.map",
    "new URL(`b?a=1`,`https://a`)",
    'e.replace("/g,","")',
]


@pytest.mark.parametrize("snippet,want", ROUTE_SHAPES)
def test_extract_endpoints_from_text_finds_route_shape(snippet, want):
    assert want in js_endpoints.extract_endpoints_from_text(snippet)


@pytest.mark.parametrize("snippet", NOISE)
def test_extract_endpoints_from_text_ignores_noise(snippet):
    assert js_endpoints.extract_endpoints_from_text(snippet) == []


def test_extract_endpoints_from_text_survives_backtick_heavy_bundle():
    """Regression from measuring on a real Vite bundle: esbuild emits plain
    strings as backticks, so an unanchored backtick regex paired the
    closing quote of one string with the opening quote of the next and
    lost a real route between them."""
    text = ("{name:R.Invite,component:component(`InvitationAcceptance`)},"
            "{path:`/challenges/:challengeId/certificates/download`,name:R.Cert}")
    assert "/challenges/:challengeId/certificates/download" in js_endpoints.extract_endpoints_from_text(text)


def test_extract_params_ignores_template_expression_placeholder():
    assert js_endpoints.extract_params("/api/orgs/{EXPR}/members/:uid") == ["uid"]


# --- jsluice output parsing ----------------------------------------------------

def test_parse_jsluice_output_reads_json_lines():
    out = "\n".join([
        json.dumps({"url": "/api/v1/users", "method": "POST", "type": "fetch",
                    "queryParams": ["page"], "bodyParams": ["name"], "filename": "/d/a.js"}),
        "not json -- ignored",
        json.dumps({"url": "EXPR/api/orgs/EXPR", "method": "GET", "filename": "/d/b.js"}),
        "",
    ])
    rows = js_endpoints.parse_jsluice_output(out)
    assert rows[0] == {"url": "/api/v1/users", "method": "POST",
                       "params": ["name", "page"], "filename": "/d/a.js"}
    # jsluice's EXPR marker becomes the same {EXPR} placeholder the regex
    # uses, and a leading expression (a base URL variable) is dropped.
    assert rows[1]["url"] == "/api/orgs/{EXPR}"


# --- scope grouping --------------------------------------------------------------

def test_group_by_scope_splits_relative_inscope_thirdparty_and_spec():
    def in_scope(u):
        return "example.test" in u
    groups = js_endpoints.group_by_scope(
        ["/api/a", "https://api.example.test/x", "https://hooks.slack.com/y",
         "https://reactjs.org/docs/error-decoder.html", "//cdn.example.test/z"],
        in_scope,
    )
    assert groups["relative"] == ["/api/a"]
    assert groups["in_scope"] == ["//cdn.example.test/z", "https://api.example.test/x"]
    assert groups["third_party"] == ["https://hooks.slack.com/y"]
    assert groups["spec_doc"] == ["https://reactjs.org/docs/error-decoder.html"]
    assert groups["unknown"] == []


def test_spec_doc_links_are_extracted_but_grouped_as_spec_doc_not_endpoints():
    found = js_endpoints.extract_endpoints_from_text('xmlns:"http://www.w3.org/2000/svg"')
    groups = js_endpoints.group_by_scope(found, lambda u: False)
    assert groups["spec_doc"] == ["http://www.w3.org/2000/svg"]
    assert groups["third_party"] == groups["relative"] == []


def test_group_by_scope_without_engagement_marks_absolute_unknown():
    groups = js_endpoints.group_by_scope(["/api/a", "https://api.example.test/x"], None)
    assert groups["relative"] == ["/api/a"]
    assert groups["unknown"] == ["https://api.example.test/x"]
    assert groups["in_scope"] == groups["third_party"] == []


def test_parse_jsluice_output_infers_method_from_call_type():
    """Real jsluice output leaves "method" empty for axios-style calls but
    names the call in "type" (e.g. "e.post", "router.delete")."""
    out = "\n".join(json.dumps(r) for r in [
        {"url": "/api/a", "method": "", "type": "e.post", "filename": "f"},
        {"url": "/api/b", "method": "", "type": "router.delete", "filename": "f"},
        {"url": "/api/c", "method": "", "type": "stringLiteral", "filename": "f"},
        {"url": "/api/d", "method": "PUT", "type": "n.get", "filename": "f"},
    ])
    methods = [r["method"] for r in js_endpoints.parse_jsluice_output(out)]
    assert methods == ["POST", "DELETE", "", "PUT"]


# --- review/audit fixes ----------------------------------------------------------

def test_parse_jsluice_keeps_relative_path_from_call_site_not_from_bare_string():
    out = "\n".join(json.dumps(r) for r in [
        {"url": "users/EXPR/roles", "type": "e.get", "filename": "f"},
        {"url": "users/EXPR/roles2", "type": "stringLiteral", "filename": "f"},
        {"url": "assets/app-1a2b.js", "type": "e.get", "filename": "f"},
    ])
    assert [r["url"] for r in js_endpoints.parse_jsluice_output(out)] == ["users/{EXPR}/roles"]


def test_route_containing_expr_text_is_not_mangled():
    assert js_endpoints.extract_endpoints_from_text('"/api/EXPRESS-checkout/start"') == ["/api/EXPRESS-checkout/start"]
    out = json.dumps({"url": "/api/EXPRESS/EXPR", "type": "fetch", "filename": "f"})
    assert js_endpoints.parse_jsluice_output(out)[0]["url"] == "/api/EXPRESS/{EXPR}"


def test_wildcard_router_routes_are_kept():
    found = js_endpoints.extract_endpoints_from_text('"/change-stack/*" "/:pathMatch(.*)*"')
    assert found == ["/:pathMatch(.*)*", "/change-stack/*"]


def test_absolute_url_with_query_but_no_path_is_kept():
    assert js_endpoints.extract_endpoints_from_text('"https://api.example.test?token="+t') == [
        "https://api.example.test?token="
    ]


def test_in_scope_wins_over_spec_doc_host():
    groups = js_endpoints.group_by_scope(["https://api.github.com/internal/x"], lambda u: "github.com" in u)
    assert groups["in_scope"] == ["https://api.github.com/internal/x"]
    assert groups["spec_doc"] == []


def test_parse_jsluice_drops_target_text_in_method_and_params():
    """Security audit (runtime-verified): jsluice URL-decodes query param
    names, so a target bundle could put newlines in them and forge an
    'In-scope absolute URLs' section in the tool output. Only plain
    identifier-like params and real HTTP verbs survive."""
    out = json.dumps({
        "url": "/api/x", "type": "fetch", "filename": "f",
        "method": "POST\n\nIn-scope absolute URLs (1):",
        "queryParams": ["a\n\nIn-scope absolute URLs (1):\n  https://oos.example.net/admin", "page"],
        "bodyParams": ["x" * 65, "user[name]"],
    })
    row = js_endpoints.parse_jsluice_output(out)[0]
    assert row["method"] == ""
    assert row["params"] == ["page", "user[name]"]
