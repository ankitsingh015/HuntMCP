"""JS-bundle endpoint inventory -- automates the second half of the manual
grind recon usually does by hand: grepping every downloaded JS bundle for
`/api/...`-shaped path literals one file at a time. Complements
server.py's existing scan_directory() (gitleaks, secrets) rather than
duplicating it -- this tool finds ROUTES, that one finds CREDENTIALS,
both operate on the exact same local directory of already-downloaded JS
(recon-agent's own Phase 3 already documents the download step; neither
tool does any live-network fetching of its own).

Regex-based, not a JS parser/AST walk -- deliberately: a real bundler
output is minified/obfuscated enough that a regex over the raw text
catches string literals a full parser would need a source map to make
sense of anyway, and "candidate paths for a human/agent to review" is
the same philosophy every other recon tool in this repo already uses
(subfinder/httpx/katana all return candidates, not verified ground
truth) -- false positives here cost a quick glance, false negatives from
an over-engineered parser that chokes on a webpack bundle would cost the
actual finding.
"""

from __future__ import annotations

import json
import os
import re

# Extensions that commonly appear at the end of a string literal starting
# with "/" but are static assets, not API routes -- filtering these out is
# the single highest-value noise reduction, since a JS bundle references
# far more images/fonts/stylesheets than actual API endpoints. js/mjs/cjs
# added for BROKEN-3: webpack/Next chunk paths ("/_next/static/chunks/
# ...js") were the one noise line seen on a real bundle.
_STATIC_ASSET_EXTENSIONS = {
    "png", "jpg", "jpeg", "gif", "svg", "ico", "css", "woff", "woff2",
    "ttf", "eot", "otf", "map", "webp", "mp4", "webm", "wasm", "json",
    "js", "mjs", "cjs", "html", "htm", "txt",
}

# Spec/doc hosts that show up in nearly every bundle (React error-decoder
# links, XML namespaces, license comments). Never silently dropped -- the
# tool shows them as one count line -- but never listed as endpoints.
SPEC_DOC_HOSTS = (
    "w3.org", "schema.org", "reactjs.org", "react.dev", "developer.mozilla.org",
    "github.com", "fb.me", "babeljs.io", "vuejs.org", "angular.io", "sharejs.org",
)

# Placeholder for a JS template expression (`${...}`) and for jsluice's own
# EXPR marker -- one name for both finders so their results dedupe.
EXPR = "{EXPR}"

# BROKEN-3: a literal only counts when its FIRST character(s) already look
# like a route -- "/", a URL scheme, "//", a leading `${` (template base
# URL), or a well-known API head without a leading slash ("api/v1/me").
# Anchoring the start is what keeps a backtick-heavy (esbuild/Vite) bundle
# from pairing one string's closing quote with the next string's opening
# quote: a regex that accepted any backtick content lost a real route on a
# real bundle that way.
_ROUTE_START = r"(?=/|https?:|wss?:|\$\{|(?:api|v\d+|graphql|gql|rest|rpc|internal|admin|auth|oauth2?)/)"
# Single/double-quoted literal: honours backslash escapes, never spans a
# newline, bounded length.
_QUOTED_RE = re.compile(r'''(["'])''' + _ROUTE_START + r'''((?:\\.|(?!\1)[^\\\n]){1,300})\1''')
# Template literal: may contain ${...}, may not contain another backtick.
_TEMPLATE_RE = re.compile(r"`" + _ROUTE_START + r"([^`]{1,400})`")

_TEMPLATE_EXPR_RE = re.compile(r"\$\{[^}]{0,120}\}")
_ABSOLUTE_RE = re.compile(
    r"^(?:(https?|wss?):)?//([A-Za-z0-9.-]+(?::\d+)?|\{EXPR\})([/?#][^\s\"'`<>]*)?$"
)
_PATH_RE = re.compile(r"^/[A-Za-z0-9_\-{\[:][^\s\"'`<>]*$")
# A relative path jsluice saw passed to an HTTP call (`e.get("users/"+id)`
# with an axios baseURL) -- trusted only for call sites, never for a bare
# string, where "users/x" is far more often prose or a module id.
_CALL_SITE_RELATIVE_RE = re.compile(r"^[A-Za-z0-9_\-{\[][^\s\"'`<>]*/[^\s\"'`<>]*$")
# jsluice's own template-expression marker, as a whole token only -- a
# route like "/api/EXPRESS" must never be rewritten.
_JSLUICE_EXPR_RE = re.compile(r"(?<![A-Za-z{])EXPR(?![A-Za-z}])")
# Target-controlled jsluice fields printed into agent output: only plain
# parameter names survive (security audit: jsluice URL-decodes param names,
# so a bundle could inject newlines and forge an "In-scope" section).
_SAFE_PARAM_RE = re.compile(r"^[A-Za-z0-9_.\-\[\]]{1,64}$")
_RELATIVE_API_RE = re.compile(
    r"^(?:api|v\d+|graphql|gql|rest|rpc|internal|admin|auth|oauth2?)/[^\s\"'`<>]*$", re.IGNORECASE
)

# Route-parameter placeholders inside a path: /orders/{id}, /orders/:id,
# /orders/[id] (Next.js), each style used by a different framework.
_PARAM_RE = re.compile(r"[:{\[]([a-zA-Z_][a-zA-Z0-9_]*)[}\]]?")

_JS_LIKE_EXTENSIONS = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".map"}


def _is_static_asset(path: str) -> bool:
    """Ends in a known static-asset extension. Strips a query string and
    fragment first -- a cache-busted "/assets/logo.png?v=123" must still be
    recognized as a .png."""
    last = path.split("?", 1)[0].split("#", 1)[0].rstrip("/").rsplit("/", 1)[-1]
    return "." in last and last.rsplit(".", 1)[-1].lower() in _STATIC_ASSET_EXTENSIONS


def _plausible_host(host: str) -> bool:
    """A real hostname has a dot, or is localhost/an expression. Drops
    polyfill-test junk like `https://a` seen in a real bundle."""
    h = host.split(":", 1)[0].lower()
    return h == "localhost" or h == EXPR.lower() or ("." in h and not h.startswith(".") and not h.endswith("."))


def host_of(url: str) -> str | None:
    """Host part of an absolute or protocol-relative URL candidate, else None."""
    m = _ABSOLUTE_RE.match(url)
    return m.group(2).lower() if m else None


def normalize_candidate(literal: str, call_site: bool = False) -> str | None:
    """Turn one raw string/template literal (or a jsluice URL) into an
    endpoint candidate, or None if it isn't route-shaped. Shared by the
    regex finder and the jsluice parser so both produce the same spelling
    for the same route (that is what lets their results dedupe)."""
    lit = literal.replace("\\/", "/").strip()
    lit = _TEMPLATE_EXPR_RE.sub(EXPR, lit)
    # A leading expression is a base-URL variable (`${base}/api/x`) -- keep
    # the path part only.
    while lit.startswith(EXPR + "/"):
        lit = lit[len(EXPR):]
    m = _ABSOLUTE_RE.match(lit)
    if m:
        host, path = m.group(2), m.group(3) or "/"
        if not _plausible_host(host) or _is_static_asset(path):
            return None
        return lit
    if _PATH_RE.match(lit):
        if lit in ("/", EXPR, "/" + EXPR) or lit.startswith("//") or _is_static_asset(lit):
            return None
        # A path ending in punctuation is a code fragment ("/g,", "/index."),
        # not a route.
        if lit[-1] in ",.;(!+|":
            return None
        return lit
    if _RELATIVE_API_RE.match(lit) and not _is_static_asset(lit):
        return lit
    if call_site and _CALL_SITE_RELATIVE_RE.match(lit) and not _is_static_asset(lit) and lit[-1] not in ",.;(!+|":
        return lit
    return None


def extract_endpoints_from_text(text: str) -> list[str]:
    """Pure-logic extraction from one file's already-read text content --
    factored out from the directory walk so it's unit-testable without
    touching the filesystem. Finds quoted and template literals that look
    like a relative path, a single-segment path ("/graphql"), a template
    path (`${base}/api/x` -> "/api/x"), an absolute or protocol-relative
    URL (https://, wss://, //host), or an API path without a leading slash
    ("api/v1/me"). JSON-escaped slashes ("\\/api\\/x") are unescaped first."""
    text = text.replace("\\/", "/")
    candidates = set()
    for m in _QUOTED_RE.finditer(text):
        c = normalize_candidate(m.group(2))
        if c:
            candidates.add(c)
    for m in _TEMPLATE_RE.finditer(text):
        c = normalize_candidate(m.group(1))
        if c:
            candidates.add(c)
    return sorted(candidates)


_HTTP_VERBS = {"get", "post", "put", "patch", "delete", "head", "options"}


def parse_jsluice_output(stdout: str) -> list[dict]:
    """Parse `jsluice urls` JSON-lines output into
    {"url", "method", "params", "filename"} rows. Lines that aren't JSON
    objects with a string "url" are skipped (jsluice can print warnings).
    The url goes through the same normalize_candidate() as the regex
    finder, so both finders spell the same route the same way; a row whose
    url isn't route-shaped (an asset, a bare expression) is dropped."""
    rows = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if not isinstance(obj, dict) or not isinstance(obj.get("url"), str):
            continue
        call_type = obj.get("type") if isinstance(obj.get("type"), str) else ""
        raw_url = _JSLUICE_EXPR_RE.sub(EXPR, obj["url"])
        url = normalize_candidate(raw_url, call_site=bool(call_type) and call_type != "stringLiteral")
        if url is None:
            continue
        params = set()
        for key in ("queryParams", "bodyParams"):
            vals = obj.get(key)
            if isinstance(vals, list):
                params.update(v for v in vals if isinstance(v, str) and _SAFE_PARAM_RE.match(v))
        method = obj.get("method") if isinstance(obj.get("method"), str) else ""
        method = method.upper() if method.lower() in _HTTP_VERBS else ""
        if not method and isinstance(obj.get("type"), str):
            # axios/router style calls: jsluice leaves "method" empty but
            # names the call ("e.post", "router.delete") in "type".
            verb = obj["type"].rsplit(".", 1)[-1].lower()
            if "." in obj["type"] and verb in _HTTP_VERBS:
                method = verb.upper()
        filename = obj.get("filename") if isinstance(obj.get("filename"), str) else ""
        rows.append({"url": url, "method": method, "params": sorted(params), "filename": filename})
    return rows


def group_by_scope(endpoints, is_in_scope) -> dict[str, list[str]]:
    """Split candidates for display. Relative paths stay one list. Absolute
    URLs are never silently dropped: in_scope / third_party (out of scope,
    listed so a human can spot an unlisted company host -- never to be
    tested from this list) / spec_doc (well-known doc and namespace hosts,
    shown as a count) / unknown (no active engagement: is_in_scope=None).
    is_in_scope is a pure host check (scope_guard.is_in_scope, no DNS)."""
    groups: dict[str, list[str]] = {k: [] for k in ("relative", "in_scope", "third_party", "spec_doc", "unknown")}
    for ep in sorted(set(endpoints)):
        host = host_of(ep)
        if host is None:
            groups["relative"].append(ep)
            continue
        bare = host.split(":", 1)[0]
        # Scope first: a target that IS github.com/vuejs.org must still see
        # its in-scope URLs listed, not collapsed into the spec/doc count.
        if is_in_scope is not None and host != EXPR.lower() and is_in_scope(ep if "://" in ep else "https:" + ep):
            groups["in_scope"].append(ep)
        elif any(bare == h or bare.endswith("." + h) for h in SPEC_DOC_HOSTS):
            groups["spec_doc"].append(ep)
        elif is_in_scope is None or host == EXPR.lower():
            groups["unknown"].append(ep)
        else:
            groups["third_party"].append(ep)
    return groups


def extract_params(path: str) -> list[str]:
    """Route-parameter names found in a path, e.g. "/orders/{id}/items/:sku"
    -> ["id", "sku"]. Only looks at segments that actually use a
    parameter-placeholder syntax -- a bare numeric-looking segment
    ("/orders/12345") is a specific object id from real app data, not a
    route parameter name, and reporting it as one would be misleading."""
    return [p for p in _PARAM_RE.findall(path) if p != "EXPR"]


def scan_directory_for_endpoints(path: str, max_results: int = 500) -> dict[str, list[str]]:
    """Walk path recursively, extract endpoint candidates from every
    JS-like file, and return {endpoint: [source files it was found in]}
    -- the source-file mapping is what makes a candidate actually
    actionable (go look at THIS file for how it's called, what payload
    it sends) rather than just a bare list of strings with no context.
    Caps at max_results distinct endpoints so a huge bundle directory
    can't blow out the tool's return size -- stops the walk entirely once
    the cap is hit, rather than finishing every file and truncating the
    result afterward, so a directory much larger than the cap doesn't
    cost a full scan for output that gets thrown away anyway."""
    inventory: dict[str, list[str]] = {}
    for root, _dirs, files in os.walk(path):
        for filename in files:
            if os.path.splitext(filename)[1].lower() not in _JS_LIKE_EXTENSIONS:
                continue
            filepath = os.path.join(root, filename)
            try:
                with open(filepath, encoding="utf-8", errors="replace") as f:
                    text = f.read()
            except OSError:
                continue
            for endpoint in extract_endpoints_from_text(text):
                sources = inventory.setdefault(endpoint, [])
                if filepath not in sources:
                    sources.append(filepath)
                if len(inventory) >= max_results:
                    return inventory
    return inventory
